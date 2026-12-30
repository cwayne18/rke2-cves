import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "generate_index", ROOT / ".github/scripts/generate_index.py")
index = importlib.util.module_from_spec(spec)
spec.loader.exec_module(index)


def _extract_python_block(script_text, marker):
    """Pull one `python3 - ... <<'PY' ... PY` heredoc body out of scan.sh so
    it can be exercised directly with subprocess, without needing vexscan,
    helm or go installed."""
    start = script_text.index(marker)
    body_start = script_text.index("<<'PY'\n", start) + len("<<'PY'\n")
    body_end = script_text.index("\nPY", body_start)
    return script_text[body_start:body_end]


SCAN_SH = (ROOT / "scan.sh").read_text()
LATEST_IMAGES_BLOCK = _extract_python_block(
    SCAN_SH, "python3 - latest-tags.json images.txt")
COMPONENT_VERSIONS_BLOCK = _extract_python_block(
    SCAN_SH, 'python3 - "$output_file" latest-tags.json images.txt "$branch"')


def run_python_block(test, block, argv, files):
    """Write `files` into a fresh temp dir (cleaned up via test.addCleanup),
    run `block` as a script with the given argv (file names are resolved
    relative to that dir), and return the directory as a Path so the caller
    can read back whatever the block wrote."""
    directory = tempfile.mkdtemp()
    test.addCleanup(shutil.rmtree, directory, ignore_errors=True)
    path = Path(directory)
    for name, content in files.items():
        (path / name).write_text(content)
    script = path / "_block.py"
    script.write_text(block)
    result = subprocess.run(
        ["python3", str(script), *argv], cwd=directory,
        capture_output=True, text=True)
    if result.returncode != 0:
        raise AssertionError(result.stderr)
    return path


class LatestImagesBlockTests(unittest.TestCase):
    """The step that rewrites images.txt to each image's resolved latest tag
    while reattaching the fleet list's entrypoint=/cmd=/roots= assertions,
    keyed by the original pinned ref."""

    def test_resolved_image_is_rewritten_and_keeps_its_assertion(self):
        tags = [{
            "image": "docker.io/rancher/klipper-helm:v0.14.3-build1",
            "latest_image": "docker.io/rancher/klipper-helm:v0.14.5-build2",
            "status": "NEEDS_UPDATE",
        }]
        images = "docker.io/rancher/klipper-helm:v0.14.3-build1\n"
        fleet = "docker.io/rancher/klipper-helm:v0.14.3-build1 roots=/bin/helm\n"
        directory = run_python_block(
            self, LATEST_IMAGES_BLOCK,
            ["latest-tags.json", "images.txt", "fleet.txt", "latest-images.txt"],
            {
                "latest-tags.json": json.dumps(tags),
                "images.txt": images,
                "fleet.txt": fleet,
            },
        )
        out = (directory / "latest-images.txt").read_text()
        self.assertEqual(
            out,
            "docker.io/rancher/klipper-helm:v0.14.5-build2 roots=/bin/helm\n")

    def test_unresolved_image_falls_back_to_pinned_ref(self):
        images = "docker.io/rancher/mystery-image:v1\n"
        directory = run_python_block(
            self, LATEST_IMAGES_BLOCK,
            ["latest-tags.json", "images.txt", "", "latest-images.txt"],
            {"latest-tags.json": "[]", "images.txt": images},
        )
        out = (directory / "latest-images.txt").read_text()
        self.assertEqual(out, "docker.io/rancher/mystery-image:v1\n")

    def test_already_latest_image_is_unchanged(self):
        tags = [{
            "image": "docker.io/rancher/hardened-coredns:v1.14.7",
            "latest_image": "docker.io/rancher/hardened-coredns:v1.14.7",
            "status": "UP_TO_DATE",
        }]
        directory = run_python_block(
            self, LATEST_IMAGES_BLOCK,
            ["latest-tags.json", "images.txt", "", "latest-images.txt"],
            {
                "latest-tags.json": json.dumps(tags),
                "images.txt": "docker.io/rancher/hardened-coredns:v1.14.7\n",
            },
        )
        out = (directory / "latest-images.txt").read_text()
        self.assertEqual(out, "docker.io/rancher/hardened-coredns:v1.14.7\n")


class ComponentVersionsBlockTests(unittest.TestCase):
    """The step that records pinned-vs-scanned tag provenance into the
    report's "component_versions" field, without touching the findings."""

    def test_summary_counts_and_per_image_status(self):
        tags = [
            {
                "image": "docker.io/rancher/hardened-calico:v3.33.1-old",
                "image_name": "hardened-calico",
                "current_tag": "v3.33.1-old",
                "latest_image": "docker.io/rancher/hardened-calico:v3.33.1-new",
                "status": "NEEDS_UPDATE",
            },
            {
                "image": "docker.io/rancher/hardened-coredns:v1.14.7",
                "image_name": "hardened-coredns",
                "current_tag": "v1.14.7",
                "latest_image": "docker.io/rancher/hardened-coredns:v1.14.7",
                "status": "UP_TO_DATE",
            },
        ]
        images = (
            "docker.io/rancher/hardened-calico:v3.33.1-old\n"
            "docker.io/rancher/hardened-coredns:v1.14.7\n"
            "docker.io/rancher/mystery-image:v1\n"
        )
        directory = run_python_block(
            self, COMPONENT_VERSIONS_BLOCK,
            ["scan.json", "latest-tags.json", "images.txt", "master"],
            {
                "scan.json": json.dumps({"results": []}),
                "latest-tags.json": json.dumps(tags),
                "images.txt": images,
            },
        )
        doc = json.loads((directory / "scan.json").read_text())
        versions = doc["component_versions"]
        self.assertEqual(versions["branch"], "master")
        self.assertEqual(versions["summary"],
                         {"total": 3, "resolved": 2, "unresolved": 1})
        statuses = {c["image_name"]: c["status"] for c in versions["components"]
                    if c.get("image_name")}
        self.assertEqual(statuses["hardened-calico"], "NEEDS_UPDATE")
        self.assertEqual(statuses["hardened-coredns"], "UP_TO_DATE")
        mystery = next(c for c in versions["components"]
                       if c["pinned_ref"] == "docker.io/rancher/mystery-image:v1")
        self.assertEqual(mystery["status"], "UNKNOWN")
        self.assertEqual(mystery["scanned_tag"], "v1")

    def test_findings_are_left_untouched(self):
        original = {"results": [{"target": "a", "findings": [
            {"status": "linked", "severity": "HIGH"}]}]}
        directory = run_python_block(
            self, COMPONENT_VERSIONS_BLOCK,
            ["scan.json", "latest-tags.json", "images.txt", "master"],
            {
                "scan.json": json.dumps(original),
                "latest-tags.json": "[]",
                "images.txt": "",
            },
        )
        doc = json.loads((directory / "scan.json").read_text())
        self.assertEqual(doc["results"], original["results"])


class CheckLatestTagsTests(unittest.TestCase):
    """check-latest-tags is copied verbatim from rke2-vexscan; this is a
    minimal regression check that its tag-picking logic (prime vs. hardened
    tag family, build-date-wins-over-version-number) still behaves the same
    now that it's the primary tag source rather than a side staleness check.
    """

    def test_prime_tag_is_selected_across_minor_versions(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "images.txt").write_text(
                "registry.rancher.com/rancher/nginx-ingress-controller:v1.15.2-prime4\n")
            gh = path / "gh"
            gh.write_text(
                '#!/bin/sh\n'
                'if [ "$1" = auth ]; then exit 0; fi\n'
                'printf \'%s\\n\' '
                "'{\"name\":\"v1.14.5-prime7\"}' "
                "'{\"name\":\"v1.15.2-prime5\"}' "
                "'{\"name\":\"v1.15.2-hardened9\"}'\n"
            )
            gh.chmod(0o755)
            env = dict(os.environ, PATH=directory + os.pathsep + os.environ["PATH"])
            result = subprocess.run(
                [str(ROOT / "check-latest-tags"), str(path / "images.txt"), "--prime"],
                env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)[0]["latest_tag"], "v1.15.2-prime5")
            self.assertEqual(json.loads(result.stdout)[0]["status"], "NEEDS_UPDATE")

    def test_build_date_wins_over_a_higher_but_stale_version(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "images.txt").write_text(
                "registry.rancher.com/rancher/hardened-csi-node-driver-registrar"
                ":v2.14.0-build20261110\n")
            gh = path / "gh"
            gh.write_text(
                '#!/bin/sh\n'
                'if [ "$1" = auth ]; then exit 0; fi\n'
                'printf \'%s\\n\' '
                "'{\"name\":\"v2.14.0-build20261026\"}' "
                "'{\"name\":\"v2.14.0-build20261110\"}' "
                "'{\"name\":\"v2.17.0-build20260722\"}'\n"
            )
            gh.chmod(0o755)
            env = dict(os.environ, PATH=directory + os.pathsep + os.environ["PATH"])
            result = subprocess.run(
                [str(ROOT / "check-latest-tags"), str(path / "images.txt")],
                env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                json.loads(result.stdout)[0]["latest_tag"], "v2.14.0-build20261110")
            self.assertEqual(json.loads(result.stdout)[0]["status"], "UP_TO_DATE")


class RenderCardTests(unittest.TestCase):
    """generate_index.render_card's "newer than pin" badge, built from the
    report's component_versions field rather than a staleness field."""

    def test_badge_and_detail_for_images_newer_than_pin(self):
        card = index.render_card("scan-20261230-1", {
            "affected": 12, "targets": 21, "vexed": 3, "worst": "HIGH",
            "branch": "master",
            "newer_images": [
                {"name": "hardened-calico", "pinned_tag": "v3.33.1-old",
                 "scanned_tag": "v3.33.1-new"},
            ],
        })
        self.assertIn("1 newer than master pin", card)
        self.assertIn("hardened-calico", card)
        self.assertIn("v3.33.1-old", card)
        self.assertIn("v3.33.1-new", card)

    def test_no_badge_when_everything_matches_the_pin(self):
        card = index.render_card("scan-20261230-1", {
            "affected": 0, "targets": 21, "vexed": 0, "worst": None,
            "branch": "master", "newer_images": [],
        })
        self.assertNotIn("newer than", card)
        self.assertIn("badge-clear", card)


if __name__ == "__main__":
    unittest.main()
