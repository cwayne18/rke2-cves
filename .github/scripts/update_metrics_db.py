#!/usr/bin/env python3
"""update_metrics_db.py -- record one run's results into reports/scan_metrics.db.

This is the rke2-cves counterpart to rke2-toolbox's sqlite tracking in
scan.sh/init_metrics_db(): every run appends an aggregate row to
scan_metrics and a row per actionable CVE to scan_cves, so the landing page
(generate_index.py) can show real history and statistics instead of just
linking to each run's own report.

Unlike rke2-toolbox, this repo already has the full finished JSON report in
hand with structured findings (no trivy-text parsing needed), and each run
is already assigned a stable scan_id (scan-YYYYMMDD-N) by the workflow
before this script runs -- so scan_id is the natural primary key here
instead of an autoincrement id plus a run-signature uniqueness check.

Only "affected", "vexed" and "undetermined" findings are recorded in
scan_cves; "ruled-out" findings (the component isn't even present/reachable)
are the bulk of vexscan's raw output and carry no actionable signal, so
storing them would bloat the database for no benefit.

Re-running this script for a scan_id that was already recorded (e.g. the
commit step's retry loop) replaces that scan_id's rows rather than
duplicating them, so it is safe to call more than once per run.

    python3 .github/scripts/update_metrics_db.py <db-path> <scan-json> <scan-id>
"""

import json
import os
import sqlite3
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _findings import (  # noqa: E402
    BUCKET_AFFECTED,
    BUCKET_UNDETERMINED,
    BUCKET_VEXED,
    bucket_of,
    cve_id_of,
    display_severity,
    iter_results,
    package_of,
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS scan_metrics (
    scan_id TEXT PRIMARY KEY,
    scanned_at TEXT NOT NULL,
    branch TEXT,
    total_images INTEGER NOT NULL DEFAULT 0,
    images_with_findings INTEGER NOT NULL DEFAULT 0,
    affected_findings INTEGER NOT NULL DEFAULT 0,
    vexed_findings INTEGER NOT NULL DEFAULT 0,
    undetermined_findings INTEGER NOT NULL DEFAULT 0,
    critical_count INTEGER NOT NULL DEFAULT 0,
    high_count INTEGER NOT NULL DEFAULT 0,
    medium_count INTEGER NOT NULL DEFAULT 0,
    low_count INTEGER NOT NULL DEFAULT 0,
    unknown_count INTEGER NOT NULL DEFAULT 0,
    newer_than_pin INTEGER NOT NULL DEFAULT 0,
    unresolved_tags INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_scan_metrics_scanned_at ON scan_metrics(scanned_at);

CREATE TABLE IF NOT EXISTS scan_cves (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scan_metrics(scan_id),
    image TEXT NOT NULL,
    cve_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    package TEXT NOT NULL DEFAULT '',
    fixed_version TEXT NOT NULL DEFAULT '',
    bucket TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_scan_cves_identity
    ON scan_cves(scan_id, image, cve_id, package);
CREATE INDEX IF NOT EXISTS idx_scan_cves_scan_id ON scan_cves(scan_id);
CREATE INDEX IF NOT EXISTS idx_scan_cves_cve_id ON scan_cves(cve_id);
"""


def _severity_bucket_key(sev):
    sev = (sev or "UNKNOWN").upper()
    if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        return sev.lower() + "_count"
    return "unknown_count"


def build_rows(doc):
    """Return (metrics dict, list-of-cve-row-tuples) for one scan JSON doc."""
    counts = {
        "critical_count": 0, "high_count": 0, "medium_count": 0,
        "low_count": 0, "unknown_count": 0,
    }
    affected = vexed = undetermined = 0
    images_with_findings = set()
    cve_rows = []

    for res in iter_results(doc):
        image = res.get("target") or ""
        for finding in res.get("findings") or []:
            bucket = bucket_of(finding)
            if bucket == BUCKET_AFFECTED:
                affected += 1
                images_with_findings.add(image)
                counts[_severity_bucket_key(display_severity(finding))] += 1
            elif bucket == BUCKET_VEXED:
                vexed += 1
            elif bucket == BUCKET_UNDETERMINED:
                undetermined += 1
            else:
                continue  # ruled-out: not persisted, see module docstring.

            cve_rows.append((
                image,
                cve_id_of(finding),
                display_severity(finding),
                package_of(finding),
                finding.get("fixed_version") or "",
                bucket,
            ))

    versions = doc.get("component_versions") or {}
    components = versions.get("components") or []
    newer_than_pin = sum(1 for c in components if c.get("status") == "NEEDS_UPDATE")

    metrics = {
        "branch": versions.get("branch"),
        "scanned_at": versions.get("checked_at")
        or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total_images": doc.get("targets") or len(iter_results(doc)),
        "images_with_findings": len(images_with_findings),
        "affected_findings": affected,
        "vexed_findings": vexed,
        "undetermined_findings": undetermined,
        "newer_than_pin": newer_than_pin,
        "unresolved_tags": (versions.get("summary") or {}).get("unresolved", 0),
    }
    metrics.update(counts)
    return metrics, cve_rows


def update_db(db_path, scan_json_path, scan_id):
    with open(scan_json_path, "r", encoding="utf-8") as fh:
        doc = json.load(fh)

    metrics, cve_rows = build_rows(doc)

    db_dir = os.path.dirname(os.path.abspath(db_path))
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)

    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(SCHEMA)
        conn.execute(
            """
            INSERT OR REPLACE INTO scan_metrics (
                scan_id, scanned_at, branch, total_images, images_with_findings,
                affected_findings, vexed_findings, undetermined_findings,
                critical_count, high_count, medium_count, low_count, unknown_count,
                newer_than_pin, unresolved_tags
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id, metrics["scanned_at"], metrics["branch"],
                metrics["total_images"], metrics["images_with_findings"],
                metrics["affected_findings"], metrics["vexed_findings"],
                metrics["undetermined_findings"], metrics["critical_count"],
                metrics["high_count"], metrics["medium_count"],
                metrics["low_count"], metrics["unknown_count"],
                metrics["newer_than_pin"], metrics["unresolved_tags"],
            ),
        )
        # Re-running for the same scan_id (e.g. a retried commit) should not
        # accumulate duplicate CVE rows alongside the replaced metrics row.
        conn.execute("DELETE FROM scan_cves WHERE scan_id = ?", (scan_id,))
        conn.executemany(
            """
            INSERT OR IGNORE INTO scan_cves
                (scan_id, image, cve_id, severity, package, fixed_version, bucket)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            [(scan_id,) + row for row in cve_rows],
        )
        conn.commit()
    finally:
        conn.close()

    return metrics, len(cve_rows)


def main():
    if len(sys.argv) != 4:
        print(
            "Usage: %s <db-path> <scan-json> <scan-id>" % sys.argv[0],
            file=sys.stderr,
        )
        sys.exit(2)
    db_path, scan_json_path, scan_id = sys.argv[1:4]
    metrics, cve_row_count = update_db(db_path, scan_json_path, scan_id)
    print(
        "Recorded %s in %s (%d affected, %d vexed, %d undetermined, "
        "%d CVE rows)"
        % (
            scan_id, db_path, metrics["affected_findings"],
            metrics["vexed_findings"], metrics["undetermined_findings"],
            cve_row_count,
        )
    )


if __name__ == "__main__":
    main()
