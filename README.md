# rke2-cves

Daily vulnerability triage of the container images [RKE2](https://github.com/rancher/rke2)
can ship, using [`vexscan`](https://github.com/cwayne18/vexscan) as the scan engine --
but scanning each image at its own **latest published tag**, not whatever tag
the scanned branch currently pins.

## Why this exists, and how it differs from rke2-vexscan

[`rke2-vexscan`](https://github.com/cwayne18/rke2-vexscan) answers *"what does
rke2 master/a release actually ship right now?"* That used to be a reasonable
proxy for "what is actually running out there" -- but it no longer is.
[`rke2-patcher`](https://github.com/rancher/rke2-patcher) lets customers pull
the latest `image-build-<name>` tag for any component independent of what
`rancher/rke2` itself has bumped to, so a pinned-tag scan can show CVEs a
user's actual fleet does not have (already fixed upstream), or miss ones a
newer tag reintroduces.

This repo answers a different question: *of the images RKE2 **can** ship,
what does the single latest published tag of each one look like?* Do not
report CVEs in the `klipper-helm` version referenced by rke2's own `master`
branch if a newer `klipper-helm` image has since been tagged -- report the
newer one instead.

It reuses rke2-vexscan's and [`rke2-toolbox`](https://github.com/cwayne18/rke2-toolbox)'s
machinery almost entirely unchanged; the only structural difference is
*which tag of each image gets scanned*.

## How it works

- **`scan.sh`** builds the list of images a given `rancher/rke2` ref ships
  (default `master`) by running the upstream `scripts/build-images` in a
  sandbox, the same way rke2-vexscan does, then:
  1. Runs `./gen-rke2-vexscan` to turn that bare list into a *fleet list* --
     the image list plus, per image, how RKE2 actually starts it (see below).
     If that fails for any reason it warns and falls back to the bare list
     rather than aborting.
  2. Runs `./check-latest-tags` to resolve, per image, the **latest tag its
     build repo has published on GitHub** -- this is the primary tag source
     for the whole report, not a side comparison.
  3. Rewrites every image to that latest tag before scanning, keeping
     whichever `entrypoint=`/`cmd=`/`roots=` assertion step 1 generated for
     it (those describe how the *component* runs, not its version, so they
     carry over unchanged across tags of the same image). An image whose
     latest tag cannot be resolved falls back to the ref's own pinned tag,
     recorded as such rather than silently dropped.
  4. Scans the resulting latest-tag fleet list with `vexscan` and writes the
     report, including a `component_versions` field recording the pinned vs.
     scanned tag (and resolution status) for every image, for transparency.
- **`.github/workflows/scan-report.yml`** runs the scan daily (and on
  demand), renders each run into `reports/html/<scan-id>/` with
  `vexscan-dashboard.py`, records its metrics into `reports/scan_metrics.db`,
  rebuilds the landing page, and commits the results.
- **`reports/scan_metrics.db`** is a small sqlite database (two tables,
  `scan_metrics` and `scan_cves`) that `.github/scripts/update_metrics_db.py`
  appends to after every run: one aggregate row per scan (severity counts,
  affected/vexed/undetermined totals, images-newer-than-pin, unresolved
  tags) plus one row per `affected`/`vexed`/`undetermined` CVE finding
  (`ruled-out` findings carry no signal and are skipped). It's what lets the
  landing page show trends across runs instead of only the latest one.
- **`.github/scripts/generate_index.py`** builds `reports/html/index.html`,
  the landing page. It opens `reports/scan_metrics.db` (if present) to
  render a "CVE statistics" section -- a severity breakdown, trend charts
  for Critical/High counts and images newer than their pin over the last 30
  runs, and a table of the current top CVEs by affected image count --
  above the existing per-run cards, each with a badge (and the specific
  images and tag changes behind it) for any run where an image was scanned
  at a tag newer than the one the source ref currently pins.
- **`.github/scripts/_findings.py`** centralizes the finding-classification
  logic (severity bucket, display severity, CVE id, package name) shared by
  `generate_index.py` and `update_metrics_db.py`, so the landing page and
  the metrics database never disagree about how a finding is categorized.
- **`.github/workflows/deploy-pages.yml`** publishes `reports/html/` to
  GitHub Pages.
- **`gen-rke2-vexscan`** builds a *fleet list* for a branch -- the image list
  plus, per image, how RKE2 actually starts it. `scan.sh` runs it
  automatically. See below. Copied unchanged from rke2-vexscan.
- **`check-latest-tags`** resolves, for a bare image list, the latest tag
  each image's build repo has published on GitHub. In rke2-vexscan this is
  an optional side `--staleness-check`; here it is load-bearing -- `scan.sh`
  always runs it, and its result **is** the tag that gets scanned. Copied
  from rke2-vexscan with only its header comment updated to reflect that.

## `gen-rke2-vexscan` -- saying how each image is started

`scan.sh` would otherwise hand vexscan a bare list of image references, so
every image would be scanned as if its own `ENTRYPOINT` is what runs. For
most of RKE2's images that is wrong, and wrong in the direction that costs
you answers:

| image | its config says | RKE2 actually runs |
|---|---|---|
| `hardened-flannel` | `CMD ["/bin/sh"]` | `/opt/bin/flanneld --ip-masq …` |
| `hardened-etcd` | no ENTRYPOINT, no CMD | `etcd` |
| `hardened-kubernetes` | no ENTRYPOINT, no CMD | four static pods |
| `hardened-calico` | `CMD ["/bin/bash"]` | three canal containers |

vexscan roots its reachability closure on the command that runs, so an image
whose declared command is `/bin/sh` gets a shell-entrypoint taint and rules
out nothing. Telling it the truth is what `entrypoint=`, `cmd=` and `roots=`
are for -- and since these assertions describe how the *component* is
started, not its version, `scan.sh` reattaches the same ones to whatever
latest tag `check-latest-tags` resolves.

```
Usage: gen-rke2-vexscan <tag> [-o FILE] [--images-from FILE]
                              [--lists default,ingress-nginx]
                              [--chart-repo URL] [--cache DIR] [--no-cache]
                              [--source-refs FILE]
```

Requirements: `python3` (stdlib + PyYAML) and `helm`. No Docker, no cluster.
Registry blobs are cached under `~/.cache/rke2-vexscan/<tag>/`; `--no-cache`
clears it first. Full behavior (chart resolution, static pod commands, path
resolution against image layers, the `--source-refs` cross-referencing mode)
is documented in [rke2-vexscan's README](https://github.com/cwayne18/rke2-vexscan#gen-rke2-vexscan--saying-how-each-image-is-started);
this repo only uses the branch/`--images-from` mode and never passes
`--source-refs`.

### Not covered here

Two things rke2-vexscan does that this repo deliberately does not:

- **`rke2-runtime`**. It is not an independently-versioned component with its
  own "latest build" -- it is rke2 itself, built from the same checkout, so
  there is nothing for "latest" to mean here that isn't already the subject
  of rke2-vexscan's own scan. `scan.sh` drops it from the image list before
  any tag resolution happens.
- **`--release <version>` mode and `--source-xref`**. Both describe a single
  pinned build in detail; neither one is meaningful when the whole point of
  this report is "ignore what's pinned, scan the latest tag of everything".

## Running locally

Install the scan engine and fetch the dashboard renderer:

```sh
go install github.com/cwayne18/vexscan@latest
curl -fsSL https://raw.githubusercontent.com/cwayne18/vexscan/main/contrib/vexscan-dashboard.py -o vexscan-dashboard.py
```

Scan master (every image at its own latest published tag) and render it:

```sh
./scan.sh master --prime --output scan.json
python3 vexscan-dashboard.py scan.json -o reports/html/scan-local/
python3 .github/scripts/generate_index.py reports/html
```

### `scan.sh` options

```
Usage: scan.sh [branch] [--prime] [--no-prime] [--vexhub <url>]
               [--prefer-vendor <vendor>] [--severity <list>]
               [--fixed-only] [--no-fixed-only] [--output <file>]
```

- `branch` -- read the image *list* from this RKE2 branch (default `master`).
  This only determines which images and entrypoints/commands are in scope;
  it never determines which *tag* of an image gets scanned -- that's always
  the latest one `./check-latest-tags` can resolve.
- `--prime` / `--no-prime` -- rewrite images to the prime registry
  (`registry.rancher.com`) and use the PRIME/hardened image variants.
  Scheduled scans use `--prime`.
- `--vexhub <url>` -- VEX hub to resolve statements from (default
  `https://github.com/rancher/vexhub`).
- `--prefer-vendor <vendor>` -- preferred VEX vendor (default `suse`).
- `--severity <list>` -- comma-separated severities to report (default
  `CRITICAL,HIGH`). Pass `--severity ''` to report every severity.
- `--fixed-only` / `--no-fixed-only` -- keep only CVEs that have a published
  fix. On by default; `--no-fixed-only` includes findings with no fix yet.
- `--output <file>` -- JSON output path (default `scan.json`).

GitHub API calls in `./check-latest-tags` are authenticated with `GH_TOKEN`
when set, to avoid the 60/hour anonymous rate limit against a fleet of
~40+ images -- the scheduled workflow sets this from `secrets.GITHUB_TOKEN`.

## License

MIT -- see [LICENSE](LICENSE).
