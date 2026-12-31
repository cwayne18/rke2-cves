"""_findings.py -- shared finding/bucket helpers for the rke2-cves report
scripts (generate_index.py, update_metrics_db.py).

Both scripts need to agree on exactly what counts as "affected" vs. "vexed"
vs. everything else, so the landing page's statistics match what each run's
own dashboard (contrib/vexscan-dashboard.py) shows. Keeping this logic in
one place avoids the two scripts drifting apart.
"""

BUCKET_AFFECTED = "affected"
BUCKET_VEXED = "vexed"
BUCKET_UNDETERMINED = "undetermined"
BUCKET_RULED_OUT = "ruled-out"

EXCULPATORY = ("not_affected", "fixed")

SEVERITY_RANK = {
    "CRITICAL": 0, "HIGH": 1, "UNKNOWN": 2, "MEDIUM": 3, "LOW": 4, "NONE": 5,
}


def bucket_of(finding):
    status = finding.get("status", "")
    if status in ("linked", "reachable"):
        vex = finding.get("vex") or {}
        return BUCKET_VEXED if vex.get("status") in EXCULPATORY else BUCKET_AFFECTED
    if status in ("not_present", "not_in_execute_path"):
        return BUCKET_RULED_OUT
    return BUCKET_UNDETERMINED


def display_severity(finding):
    sev = (finding.get("severity") or "").strip()
    return sev if sev else "UNKNOWN"


def iter_results(doc):
    if isinstance(doc.get("results"), list):
        return [r for r in doc["results"] if r]
    if "findings" in doc:
        return [doc]
    return []


def cve_id_of(finding):
    """The finding's CVE/advisory identifier. vexscan findings for Go modules
    may only carry a GHSA/GO id (no CVE assigned yet), so fall back through
    the alternatives in the same preference order vexscan-dashboard.py uses."""
    return (
        finding.get("cve")
        or finding.get("id")
        or finding.get("go_id")
        or "UNKNOWN"
    )


def package_of(finding):
    return finding.get("package") or finding.get("module") or ""
