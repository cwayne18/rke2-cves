import importlib.util
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "generate_index", ROOT / ".github/scripts/generate_index.py")
index = importlib.util.module_from_spec(spec)
spec.loader.exec_module(index)

metrics_spec = importlib.util.spec_from_file_location(
    "update_metrics_db", ROOT / ".github/scripts/update_metrics_db.py")
metrics_db = importlib.util.module_from_spec(metrics_spec)
metrics_spec.loader.exec_module(metrics_db)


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


def _sample_scan_doc():
    """A tiny but representative scan JSON: one affected (HIGH), one vexed
    (suppressed), one undetermined, one ruled-out finding, across two
    images, plus a component_versions block with one NEEDS_UPDATE image."""
    return {
        "targets": 2,
        "results": [
            {
                "target": "registry.rancher.com/rancher/hardened-calico:v1",
                "findings": [
                    {
                        "cve": "CVE-2026-1", "severity": "HIGH",
                        "package": "golang.org/x/net", "fixed_version": "0.64.0",
                        "status": "linked",
                    },
                    {
                        "cve": "CVE-2026-2", "severity": "CRITICAL",
                        "package": "foo", "fixed_version": "1.2.3",
                        "status": "linked",
                        "vex": {"status": "not_affected"},
                    },
                    {
                        "cve": "CVE-2026-3", "severity": "MEDIUM",
                        "package": "bar", "status": "unknown",
                    },
                    {
                        "cve": "CVE-2026-4", "severity": "LOW",
                        "package": "baz", "status": "not_present",
                    },
                ],
            },
            {
                "target": "registry.rancher.com/rancher/hardened-flannel:v2",
                "findings": [
                    {
                        "cve": "CVE-2026-1", "severity": "HIGH",
                        "package": "golang.org/x/net", "fixed_version": "0.64.0",
                        "status": "linked",
                    },
                ],
            },
        ],
        "component_versions": {
            "branch": "master",
            "checked_at": "2026-12-30T06:00:00Z",
            "summary": {"total": 2, "resolved": 1, "unresolved": 1},
            "components": [
                {"image_name": "hardened-calico", "status": "NEEDS_UPDATE"},
                {"image_name": "hardened-flannel", "status": "UNKNOWN"},
            ],
        },
    }


class UpdateMetricsDbTests(unittest.TestCase):
    """update_metrics_db.py: only affected/vexed/undetermined findings are
    recorded, bucketed into the right severity columns, and component
    NEEDS_UPDATE images feed newer_than_pin -- all read back from a real
    sqlite file, matching how generate_index.py will later query it."""

    def _write_doc_and_update(self, doc, scan_id="scan-20261230-1"):
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        scan_json = directory / "scan.json"
        scan_json.write_text(json.dumps(doc))
        db_path = directory / "reports" / "scan_metrics.db"
        metrics, cve_row_count = metrics_db.update_db(str(db_path), str(scan_json), scan_id)
        return db_path, metrics, cve_row_count

    def test_build_rows_counts_and_buckets(self):
        metrics, cve_rows = metrics_db.build_rows(_sample_scan_doc())
        self.assertEqual(metrics["affected_findings"], 2)  # CVE-2026-1 x2 images
        self.assertEqual(metrics["vexed_findings"], 1)
        self.assertEqual(metrics["undetermined_findings"], 1)
        self.assertEqual(metrics["high_count"], 2)
        self.assertEqual(metrics["critical_count"], 0)  # the CRITICAL finding was vexed
        self.assertEqual(metrics["images_with_findings"], 2)
        self.assertEqual(metrics["newer_than_pin"], 1)
        self.assertEqual(metrics["unresolved_tags"], 1)
        # ruled-out (CVE-2026-4) is intentionally dropped.
        self.assertEqual(len(cve_rows), 4)
        self.assertNotIn("CVE-2026-4", [r[1] for r in cve_rows])

    def test_update_db_persists_and_is_queryable(self):
        db_path, metrics, cve_row_count = self._write_doc_and_update(_sample_scan_doc())
        self.assertEqual(cve_row_count, 4)
        conn = sqlite3.connect(str(db_path))
        row = conn.execute(
            "SELECT critical_count, high_count, newer_than_pin FROM scan_metrics "
            "WHERE scan_id = ?", ("scan-20261230-1",)).fetchone()
        self.assertEqual(row, (0, 2, 1))
        affected_cves = conn.execute(
            "SELECT cve_id FROM scan_cves WHERE scan_id = ? AND bucket = 'affected'",
            ("scan-20261230-1",)).fetchall()
        self.assertEqual(affected_cves, [("CVE-2026-1",), ("CVE-2026-1",)])
        conn.close()

    def test_rerun_replaces_rather_than_duplicates(self):
        db_path, _, _ = self._write_doc_and_update(_sample_scan_doc())
        db_path, _, cve_row_count = self._write_doc_and_update(
            _sample_scan_doc(), scan_id="scan-20261230-1")
        self.assertEqual(cve_row_count, 4)
        conn = sqlite3.connect(str(db_path))
        total = conn.execute(
            "SELECT count(*) FROM scan_cves WHERE scan_id = ?",
            ("scan-20261230-1",)).fetchone()[0]
        conn.close()
        self.assertEqual(total, 4)


class StatsSectionTests(unittest.TestCase):
    """generate_index.py's CVE-statistics section, read back from a real
    sqlite file built the same way update_metrics_db.py builds one."""

    def _seed_db(self, rows):
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        db_path = directory / "scan_metrics.db"
        conn = sqlite3.connect(str(db_path))
        conn.executescript(metrics_db.SCHEMA)
        for scan_id, scanned_at, crit, high in rows:
            conn.execute(
                """INSERT INTO scan_metrics
                   (scan_id, scanned_at, branch, total_images, images_with_findings,
                    affected_findings, vexed_findings, undetermined_findings,
                    critical_count, high_count, medium_count, low_count,
                    unknown_count, newer_than_pin, unresolved_tags)
                   VALUES (?, ?, 'master', 10, 5, ?, 0, 0, ?, ?, 0, 0, 0, 1, 0)""",
                (scan_id, scanned_at, crit + high, crit, high),
            )
        conn.commit()
        conn.close()
        return directory

    def test_missing_db_renders_nothing(self):
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        self.assertEqual(index.render_stats_section(str(directory), None), "")

    def test_single_run_has_no_trend_but_has_severity_breakdown(self):
        directory = self._seed_db([("scan-20261230-1", "2026-12-30T06:00:00Z", 1, 3)])
        section = index.render_stats_section(str(directory), "scan-20261230-1")
        self.assertIn("CVE statistics", section)
        self.assertIn("Need at least two recorded runs", section)
        self.assertIn('sev-bar-count">3<', section)  # high count

    def test_multi_run_renders_trend_polyline(self):
        directory = self._seed_db([
            ("scan-20261228-1", "2026-12-28T06:00:00Z", 0, 2),
            ("scan-20261229-1", "2026-12-29T06:00:00Z", 1, 3),
            ("scan-20261230-1", "2026-12-30T06:00:00Z", 0, 4),
        ])
        section = index.render_stats_section(str(directory), "scan-20261230-1")
        self.assertIn("<polyline", section)
        self.assertIn("Dec 28", section)
        self.assertIn("Dec 30", section)

    def test_trend_polyline_handles_flat_and_single_values(self):
        self.assertEqual(index._trend_polyline([], 100, 50), "")
        # All-equal values must not divide by zero.
        points = index._trend_polyline([5, 5, 5], 100, 50)
        self.assertEqual(len(points.split(" ")), 3)


if __name__ == "__main__":
    unittest.main()
