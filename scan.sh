#!/bin/bash

# Scan RKE2's shipped container images with vexscan (github.com/cwayne18/vexscan)
# and emit a JSON report -- but always at each image's own LATEST published
# tag, not whatever tag the scanned branch currently pins.
#
# rke2-vexscan (github.com/cwayne18/rke2-vexscan) answers "what does rke2
# master/a release actually ship right now?". That is a moving target that
# lags behind reality the moment a component cuts a new build: rke2-patcher
# lets customers pull the latest image-build-<name> tag for any component
# independent of what rancher/rke2 itself has bumped to, so a pinned-tag scan
# can show CVEs a user's actual fleet does not have, or silently miss ones a
# newer tag reintroduces. This repo answers the other question: "of the
# images RKE2 *can* ship, what does the single latest published tag of each
# one look like?" -- i.e. do not report CVEs in the klipper-helm version
# referenced by rke2's own branch if a newer klipper-helm image has since
# been tagged.
#
# How it gets there:
#   1. Clone the given ref (default "master") and run the upstream
#      scripts/build-images, exactly like rke2-vexscan, to learn which
#      images this ref ships and how it starts them. This only determines
#      the *set* of images and their entrypoints/commands -- never the tags
#      that get scanned.
#   2. ./gen-rke2-vexscan turns that bare list into a fleet list (how RKE2
#      actually starts each image) the same way rke2-vexscan does.
#   3. ./check-latest-tags resolves, per image, the latest tag its build
#      repo (image-build-<name>, with the same per-image overrides
#      rke2-toolbox's check_images.sh uses) has published on GitHub.
#   4. Every image is rewritten to that latest tag before scanning, keeping
#      whichever entrypoint=/cmd=/roots= assertion step 2 generated for it
#      (those describe how the *component* runs, not its version). An image
#      whose latest tag cannot be resolved falls back to the ref's own
#      pinned tag, flagged as such in the report's "component_versions"
#      field, rather than being silently dropped.
#   5. vexscan scans that latest-tag fleet list and does its own triage and
#      VEX resolution; contrib/vexscan-dashboard.py renders the HTML pages.
#
# rke2-runtime is excluded: it is not an independently-versioned component
# with its own "latest build" -- it is rke2 itself, built from this same
# checkout, so there is nothing for "latest" to mean here that isn't already
# the subject of rke2-vexscan's own scan.

set -o pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

output_file="scan.json"
branch=""
use_prime_ingress="false"
prime_explicit=""
vexhub="https://github.com/rancher/vexhub"
prefer_vendor="suse"
severity_filter="CRITICAL,HIGH"
fixed_only="true"
# Registry used to reproduce PRIME builds. build-images emits the PRIME/hardened
# image variants only when REGISTRY != docker.io; the final scan targets
# registry.rancher.com.
prime_registry="registry.rancher.com"

usage() {
    echo "Usage: $0 [branch] [--prime] [--no-prime] [--vexhub <url>]"
    echo "          [--prefer-vendor <vendor>] [--severity <list>]"
    echo "          [--fixed-only] [--no-fixed-only] [--output <file>]"
    echo ""
    echo "Examples:"
    echo "  $0                         # scan every image master ships, at its"
    echo "                             # own latest published tag"
    echo "  $0 release-1.35            # same, for the images release-1.35 ships"
    echo "  $0 --prime                 # rewrite images to the prime registry"
    echo "  $0 --severity ''           # report every severity (default: CRITICAL,HIGH)"
    echo "  $0 --no-fixed-only         # include CVEs with no fix (default: fixed only)"
    echo "  $0 --output rke2-latest.json"
    echo ""
    echo "By default the report is limited to CRITICAL/HIGH findings that have a fix."
    echo "Every image is scanned at the latest tag its build repo has published,"
    echo "not at whatever tag 'branch' currently pins -- see ./check-latest-tags."
    echo "Note: scheduled scans run '$0 master --prime'."
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --prime)
            use_prime_ingress="true"
            prime_explicit="true"
            shift
            ;;
        --no-prime)
            use_prime_ingress="false"
            prime_explicit="true"
            shift
            ;;
        --vexhub)
            if [[ -z "$2" ]]; then
                echo "Error: --vexhub requires a URL value"
                usage
                exit 1
            fi
            vexhub="$2"
            shift 2
            ;;
        --prefer-vendor)
            if [[ -z "$2" ]]; then
                echo "Error: --prefer-vendor requires a value"
                usage
                exit 1
            fi
            prefer_vendor="$2"
            shift 2
            ;;
        --severity)
            # Empty string is allowed and means "all severities".
            severity_filter="$2"
            shift 2
            ;;
        --fixed-only)
            fixed_only="true"
            shift
            ;;
        --no-fixed-only)
            fixed_only="false"
            shift
            ;;
        -o|--output)
            if [[ -z "$2" ]]; then
                echo "Error: --output requires a file value"
                usage
                exit 1
            fi
            output_file="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            # Backward-compatible positional branch argument.
            if [[ -z "$branch" ]]; then
                branch="$1"
                shift
            else
                echo "Error: Unknown argument '$1'"
                usage
                exit 1
            fi
            ;;
    esac
done

if [[ -z "$branch" ]]; then
    branch="master"
fi

source_desc="branch '${branch}'"

if ! command -v vexscan >/dev/null 2>&1; then
    echo "Error: vexscan CLI not found in PATH." >&2
    echo "       Install with: go install github.com/cwayne18/vexscan@latest" >&2
    exit 1
fi

# generate_fleet_list runs ./gen-rke2-vexscan for $1 (a branch) against the
# image list already on disk at $2, and prints the fleet-list path on
# success. On any failure -- missing python3/PyYAML/helm, network trouble, a
# chart that won't render, whatever -- it warns on stderr and returns
# non-zero, so the caller falls back to scanning the bare image list instead
# of aborting.
generate_fleet_list() {
    local ref="$1" images_file="$2" out="fleet.txt"

    if ! command -v python3 >/dev/null 2>&1 || ! python3 -c 'import yaml' >/dev/null 2>&1; then
        echo "Note: python3/PyYAML not available; scanning without entrypoint=/roots= assertions" >&2
        return 1
    fi
    if ! command -v helm >/dev/null 2>&1; then
        echo "Note: helm not found; scanning without entrypoint=/roots= assertions" >&2
        return 1
    fi

    echo "Generating a fleet list (how RKE2 starts each image) for ${ref}..." >&2
    local gen_log
    gen_log=$(mktemp)
    if "$script_dir/gen-rke2-vexscan" "$ref" --images-from "$images_file" -o "$out" 2>"$gen_log"; then
        rm -f "$gen_log"
        echo "$out"
        return 0
    fi
    echo "Warning: gen-rke2-vexscan failed; scanning without entrypoint=/roots= assertions" >&2
    cat "$gen_log" >&2
    rm -f "$gen_log"
    return 1
}

# prime_rewrite_fleet_list applies the same docker.io -> registry.rancher.com
# rewrite as images.txt's, but only to the leading image-ref token of each
# fleet-list line -- comments and entrypoint=/cmd=/roots= assertions are left
# untouched, unlike images.txt where the whole line is a bare ref.
prime_rewrite_fleet_list() {
    python3 - "$1" <<'PY'
import re
import sys

path = sys.argv[1]


def rewrite(ref):
    if ref.startswith("docker.io/"):
        ref = "registry.rancher.com/" + ref[len("docker.io/"):]
    first = ref.split("/", 1)[0]
    if not re.search(r"[.:]", first):
        ref = "registry.rancher.com/" + ref
    return ref


with open(path, encoding="utf-8") as fh:
    lines = fh.read().split("\n")

out = []
for line in lines:
    if line == "" or line.startswith("#"):
        out.append(line)
        continue
    parts = line.split(None, 1)
    ref = rewrite(parts[0])
    out.append(ref if len(parts) == 1 else f"{ref} {parts[1]}")

with open(path, "w", encoding="utf-8") as fh:
    fh.write("\n".join(out))
PY
}

rm -f images.txt fleet.txt latest-tags.json latest-images.txt

echo "Building the image list for ${source_desc}..."

work_dir=$(mktemp -d)
cleanup() {
    rm -rf "$work_dir"
}
trap cleanup EXIT

mkdir -p "$work_dir/build"

raw_repo="rancher/rke2"
clone_dir="$work_dir/rke2"

echo "Cloning rancher/rke2 (${source_desc}) to reproduce its build..."
if ! git clone --quiet --depth 1 --branch "$branch" \
    "https://github.com/${raw_repo}.git" "$clone_dir" 2>"$work_dir/clone.log"; then
    cat "$work_dir/clone.log" >&2
    echo "Error: failed to clone ${raw_repo} at ${source_desc}"
    exit 1
fi

ingress_nginx_hardened_tag=""
ingress_nginx_prime_tag=""
if [[ "$use_prime_ingress" == "true" ]]; then
    ingress_nginx_hardened_tag=$(sed -n 's/^INGRESS_NGINX_HARDENED_TAG=//p' "$clone_dir/scripts/build-images" | head -n 1)
    ingress_nginx_prime_tag=$(sed -n 's/^INGRESS_NGINX_PRIME_TAG=//p' "$clone_dir/scripts/build-images" | head -n 1)

    if [[ -z "$ingress_nginx_hardened_tag" || -z "$ingress_nginx_prime_tag" ]]; then
        # rancher/rke2 dropped ingress-nginx from build-images on master (it now
        # ships hardened-traefik instead); older release branches still define
        # these tags. Skip the ingress-nginx hardened->prime rewrite below
        # instead of failing the scan.
        echo "Notice: build-images defines no ingress-nginx hardened/prime tags; skipping ingress-nginx prime rewrite"
        ingress_nginx_hardened_tag=""
        ingress_nginx_prime_tag=""
    fi
fi

# Run scripts/build-images with scan-specific controls. Image lists are
# generated without pulling anything (PULL_CMD stubbed) and without building
# the runtime image (we never scan it -- see the header comment).
run_build_images() {
    local out_dir="$1"
    local registry_override="$2"
    (
        export GOARCH="${GOARCH:-$(go env GOARCH)}"
        export GOOS="${GOOS:-$(go env GOOS)}"
        export BUILD_DIR="$out_dir"
        export SKIP_BUILD_IMAGE_RUNTIME=1
        export PULL_CMD=echo
        export PULL_CMD_CORE=echo
        [[ -n "$registry_override" ]] && export REGISTRY="$registry_override"
        bash "$clone_dir/scripts/build-images"
    )
}

if ! run_build_images "$work_dir/build" "" \
    > /dev/null 2> "$work_dir/build-images.log"; then
    cat "$work_dir/build-images.log"
    exit 1
fi

if [[ -n "$ingress_nginx_hardened_tag" ]]; then
    ingress_images_file="$work_dir/build/images-ingress-nginx.txt"

    if [[ ! -f "$ingress_images_file" ]]; then
        echo "Error: expected ingress-nginx image list was not generated"
        exit 1
    fi

    sed -i.bak "s/:${ingress_nginx_hardened_tag}$/:${ingress_nginx_prime_tag}/" "$ingress_images_file"
    rm -f "${ingress_images_file}.bak"
fi

if [[ "$use_prime_ingress" == "true" ]]; then
    # PRIME-only hardened vsphere/calico images are emitted only when
    # REGISTRY != docker.io. Regenerate just those lists against the prime
    # registry and swap them in so the scan reflects the hardened images
    # shipped in PRIME builds. On branches predating the relevant PR, a given
    # group's list is identical regardless of the registry, so this is
    # effectively a no-op there.
    prime_hardened_groups="vsphere calico"
    prime_build_dir="$work_dir/build-prime"
    mkdir -p "$prime_build_dir"
    if ! run_build_images "$prime_build_dir" "$prime_registry" \
        > /dev/null 2> "$work_dir/build-images-prime.log"; then
        cat "$work_dir/build-images-prime.log"
        exit 1
    fi
    for grp in $prime_hardened_groups; do
        if [[ -f "$prime_build_dir/images-${grp}.txt" ]]; then
            cp "$prime_build_dir/images-${grp}.txt" "$work_dir/build/images-${grp}.txt"
        fi
    done
fi

# Full image list: every generated list, de-duplicated. The historical
# "mirrored-" passthrough entries are dropped, as is rke2-runtime (see the
# header comment -- it is not an independently-versioned component, and in
# branch mode its reference points at a dev tag that is never pushed to a
# registry anyway). Harvester images are excluded.
find "$work_dir/build" -maxdepth 1 -type f -name 'images-*.txt' \
    ! -name 'images-harvester.txt' -print0 \
    | xargs -0 cat \
    | grep -vE 'mirrored' \
    | grep -vE '(^|/)rke2-runtime:' \
    | awk 'NF && !seen[$0]++' \
    > images.txt

if [[ ! -s images.txt ]]; then
    echo "Error: no images were generated for ${source_desc}"
    exit 1
fi

echo "Built image list with $(wc -l < images.txt | tr -d ' ') images"

# Try to generate a fleet list before any --prime rewrite: gen-rke2-vexscan
# resolves entrypoints/roots by pulling each image from its home registry
# (docker.io), which the prime-rewritten refs below no longer point at. These
# assertions describe how the component is started, not which tag it is at,
# so they are reused unchanged for whatever tag the image ends up scanned at.
fleet_list=$(generate_fleet_list "$branch" images.txt) || fleet_list=""

# When --prime is set, rewrite image references to registry.rancher.com
# instead of docker.io (or an implicit docker.io with no registry prefix).
if [[ "$use_prime_ingress" == "true" ]]; then
    awk '
        {
            line = $0
            if (line == "") { print; next }
            sub(/^docker\.io\//, "registry.rancher.com/", line)
            n = index(line, "/")
            first = (n > 0) ? substr(line, 1, n - 1) : line
            if (first !~ /[.:]/) {
                line = "registry.rancher.com/" line
            }
            print line
        }
    ' images.txt > images.txt.tmp && mv images.txt.tmp images.txt

    if [[ -n "$fleet_list" ]]; then
        prime_rewrite_fleet_list "$fleet_list"
    fi
fi

# ---------------------------------------------------------------------------
# The step that makes this repo different from rke2-vexscan: resolve every
# image's absolute latest published tag and scan that instead of whatever
# images.txt pinned. An image whose latest tag can't be resolved (status
# UNKNOWN -- no build repo found, or a GitHub API hiccup) falls back to its
# pinned tag rather than being dropped, and is flagged as such below.
# ---------------------------------------------------------------------------
echo "Resolving each image's latest published tag..."
prime_flag=()
[[ "$use_prime_ingress" == "true" ]] && prime_flag=(--prime)

tags_log=$(mktemp)
tags_json=""
if tags_json=$("$script_dir/check-latest-tags" images.txt "${prime_flag[@]}" 2>"$tags_log"); then
    cat "$tags_log" >&2
else
    echo "Warning: check-latest-tags failed; falling back to each image's pinned tag" >&2
    cat "$tags_log" >&2
    tags_json=""
fi
rm -f "$tags_log"

if [[ -z "$tags_json" ]]; then
    tags_json="[]"
fi
printf '%s' "$tags_json" > latest-tags.json

python3 - latest-tags.json images.txt "${fleet_list:-}" latest-images.txt <<'PY'
import json
import os
import sys

tags_path, images_path, fleet_path, out_path = sys.argv[1:5]

with open(tags_path, encoding="utf-8") as fh:
    entries = json.load(fh)

with open(images_path, encoding="utf-8") as fh:
    all_images = [line.strip() for line in fh if line.strip() and not line.startswith("#")]

by_image = {e["image"]: e for e in entries}

# entrypoint=/cmd=/roots= assertions, keyed by the exact pinned ref the fleet
# list was generated against -- these describe how RKE2 starts the
# component, which does not change across tags of the same image.
assertions = {}
if fleet_path and os.path.isfile(fleet_path):
    with open(fleet_path, encoding="utf-8") as fh:
        for line in fh:
            parts = line.strip().split(maxsplit=1)
            if parts and not parts[0].startswith("#"):
                assertions[parts[0]] = " " + parts[1] if len(parts) > 1 else ""

lines = []
for image in all_images:
    entry = by_image.get(image)
    scanned_ref = (entry or {}).get("latest_image") or image
    lines.append(scanned_ref + assertions.get(image, ""))

with open(out_path, "w", encoding="utf-8") as fh:
    fh.writelines(line + "\n" for line in lines)
PY

if [[ ! -s latest-images.txt ]]; then
    echo "Error: could not build a latest-tag image list to scan"
    exit 1
fi

images_source="./latest-images.txt"

echo "Running vexscan (vexhub=${vexhub}, prefer-vendor=${prefer_vendor}, severity=${severity_filter:-all})..."
vexscan_args=(
    --images-from "$images_source"
    --all --triage
    --vexhub "$vexhub"
    --prefer-vendor "$prefer_vendor"
)
if [[ -n "$severity_filter" ]]; then
    vexscan_args+=(--severity "$severity_filter")
fi
vexscan_args+=(--format json)

vexscan "${vexscan_args[@]}" > "$output_file"

if [[ ! -s "$output_file" ]]; then
    echo "Error: vexscan produced no output"
    exit 1
fi

# vexscan has no "fixed only" flag, so drop findings with no published fix here.
# A finding is fixable when it carries a fixed_version (or fixed_versions list).
if [[ "$fixed_only" == "true" ]]; then
    echo "Filtering report to findings with a published fix..."
    python3 - "$output_file" <<'PY'
import json
import sys

path = sys.argv[1]
with open(path, encoding="utf-8") as fh:
    doc = json.load(fh)


def has_fix(finding):
    if finding.get("fixed_version"):
        return True
    return bool(finding.get("fixed_versions"))


def filter_result(result):
    findings = result.get("findings") or []
    result["findings"] = [f for f in findings if has_fix(f)]


if isinstance(doc.get("results"), list):
    for result in doc["results"]:
        if result:
            filter_result(result)
elif "findings" in doc:
    filter_result(doc)

with open(path, "w", encoding="utf-8") as fh:
    json.dump(doc, fh)
PY
fi

# Record, per image, the pinned tag (what rancher/rke2 ${branch} currently
# references) alongside the tag actually scanned (its latest published tag,
# or the pinned tag itself when no latest could be resolved), so the report
# and dashboard can show that provenance without affecting the findings
# above -- those are already computed entirely from the latest tag.
echo "Recording component version provenance into ${output_file}..."
python3 - "$output_file" latest-tags.json images.txt "$branch" <<'PY'
import json
import sys
from datetime import datetime, timezone

main_path, tags_path, images_path, branch = sys.argv[1:5]

with open(main_path, encoding="utf-8") as fh:
    main = json.load(fh)
with open(tags_path, encoding="utf-8") as fh:
    entries = json.load(fh)
with open(images_path, encoding="utf-8") as fh:
    all_images = [line.strip() for line in fh if line.strip() and not line.startswith("#")]

by_image = {e["image"]: e for e in entries}

components = []
resolved = unresolved = 0
for image in all_images:
    entry = by_image.get(image)
    status = (entry or {}).get("status") or "UNKNOWN"
    scanned_image = (entry or {}).get("latest_image") or image
    if status == "UNKNOWN":
        unresolved += 1
    else:
        resolved += 1
    components.append({
        "image_name": (entry or {}).get("image_name"),
        "build_repo": (entry or {}).get("build_repo"),
        "pinned_ref": image,
        "pinned_tag": (entry or {}).get("current_tag"),
        "scanned_ref": scanned_image,
        "scanned_tag": scanned_image.rsplit(":", 1)[-1] if ":" in scanned_image else None,
        "status": status,
    })

main["component_versions"] = {
    "branch": branch,
    "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "summary": {
        "total": len(components),
        "resolved": resolved,
        "unresolved": unresolved,
    },
    "components": components,
}

with open(main_path, "w", encoding="utf-8") as fh:
    json.dump(main, fh)
PY

echo "Wrote scan report to ${output_file}"
