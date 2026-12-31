#!/usr/bin/env python3
"""generate_index.py -- build the landing page for the rke2-cves report site.

Each daily run renders a vexscan batch report into its own directory under
reports/html/<scan-id>/ (an index plus one page per image, written by
contrib/vexscan-dashboard.py). This script writes the top-level
reports/html/index.html that lists every one of those runs, newest first,
with a per-run summary read out of the sibling reports/<scan-id>.json.

Unlike rke2-vexscan, every run here already scans each image at its own
latest published tag (see scan.sh and ./check-latest-tags), so there is no
"behind latest" badge to render. Instead each card shows how many of the
scanned images were bumped past whatever tag rancher/rke2 currently pins,
read from the report's "component_versions" field -- purely informational,
it does not affect the CVE counts, which are already computed entirely at
the latest tag.

The look is lifted from github.com/cwayne18/rke2-vexscan's own
generate_index.py (MIT, same author), which itself followed
github.com/cwayne18/rke2-toolbox's scan_to_html.py: the Rancher Dashboard
"Modern Light" palette, the same header, card grid and dark-mode toggle.
Standard library only; no network.

    python3 .github/scripts/generate_index.py reports/html
"""

import json
import os
import re
import sqlite3
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _findings import (  # noqa: E402
    BUCKET_AFFECTED,
    BUCKET_VEXED,
    SEVERITY_RANK,
    bucket_of,
    display_severity,
    iter_results,
)

# ---------------------------------------------------------------------------
# Styling -- Rancher Dashboard "Modern Light" palette + dark mode.
# ---------------------------------------------------------------------------

CSS = """
@import url('https://fonts.googleapis.com/css2?family=Poppins:wght@400;600&family=Lato:ital,wght@0,400;0,700;1,400&family=Roboto+Mono:wght@400;500&display=swap');

:root {
  --body-bg:         #FFFFFF;
  --body-text:       #141419;
  --muted:           #6C6C76;
  --border:          #DCDEE7;
  --box-bg:          #F4F5FA;
  --header-bg:       #FFFFFF;
  --link:            #1F67DB;
  --card-bg:         #FFFFFF;
  --sev-critical:    #B13333;
  --sev-high:        #E45C1E;
  --sev-medium:      #E5A200;
  --sev-low:         #1F67DB;
  --ok:              #1A7A41;
  --badge-scheduled: #1F67DB;
  --badge-release:   #6A4CC7;
}

*, *::before, *::after { box-sizing: border-box; }

html, body {
  margin: 0; padding: 0;
  background: var(--body-bg);
  color: var(--body-text);
  font-family: 'Lato', -apple-system, BlinkMacSystemFont, 'Segoe UI', Arial, sans-serif;
  font-size: 14px;
  line-height: 1.6;
}

.page-header {
  background: var(--header-bg);
  border-bottom: 1px solid var(--border);
  padding: 0 32px;
  height: 55px;
  display: flex;
  align-items: center;
  gap: 12px;
  position: sticky;
  top: 0;
  z-index: 100;
  box-shadow: 0 1px 4px rgba(0,0,0,.06);
}
.page-header .brand {
  font-family: 'Poppins', sans-serif;
  font-weight: 600;
  font-size: 17px;
  display: flex;
  align-items: center;
  gap: 10px;
  color: var(--body-text);
  text-decoration: none;
}
.page-header .brand svg { width: 26px; height: 26px; flex-shrink: 0; }
.page-header .subtitle {
  font-size: 13px;
  color: var(--muted);
  margin-left: 4px;
}

.page-content { max-width: 1200px; margin: 0 auto; padding: 28px 24px 64px; }

h1 { font-family: 'Poppins', sans-serif; font-size: 22px; font-weight: 600; margin: 0 0 4px; }
.page-sub { color: var(--muted); font-size: 13px; margin: 0 0 24px; }
h2 {
  font-family: 'Poppins', sans-serif;
  font-size: 16px; font-weight: 600; margin: 32px 0 12px;
  display: flex; align-items: baseline; gap: 10px;
}
h2 .sub-count {
  font-size: 12px; font-weight: 600; color: var(--muted);
  background: var(--box-bg); border: 1px solid var(--border);
  border-radius: 999px; padding: 1px 9px;
}

.filter-bar { margin: 0 0 20px; }
.filter-bar input {
  width: 100%; max-width: 420px;
  padding: 8px 12px;
  font: inherit; font-size: 13px;
  color: var(--body-text); background: var(--body-bg);
  border: 1px solid var(--border); border-radius: 6px;
}
.filter-bar input:focus { outline: 2px solid var(--link); outline-offset: -1px; }

.reports-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
  gap: 12px;
}

.report-card {
  display: block;
  border: 1px solid var(--border);
  border-left-width: 4px;
  border-radius: 8px;
  padding: 14px 16px;
  background: var(--card-bg);
  text-decoration: none;
  color: inherit;
  transition: border-color .15s ease, box-shadow .15s ease;
}
.report-card:hover { border-color: var(--link); box-shadow: 0 2px 10px rgba(0,0,0,.08); }
.report-card.kind-scheduled { border-left-color: var(--badge-scheduled); }
.report-card.kind-release   { border-left-color: var(--badge-release); }

.rc-top { display: flex; align-items: flex-start; justify-content: space-between; gap: 8px; }
.rc-name { font-family: 'Roboto Mono', monospace; font-weight: 500; font-size: 14px; word-break: break-all; }
.rc-date { color: var(--muted); font-size: 12px; margin-top: 2px; }
.rc-arrow { color: var(--muted); font-size: 16px; flex: 0 0 auto; }

.rc-badges { margin-top: 10px; display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
.badge {
  display: inline-flex; align-items: center;
  padding: 1px 8px; border-radius: 999px;
  font-size: 11px; font-weight: 700; letter-spacing: .03em;
  border: 1px solid transparent;
}
.badge-scheduled { background: rgba(31,103,219,.12); color: var(--badge-scheduled); border-color: rgba(31,103,219,.35); }
.badge-release   { background: rgba(106,76,199,.12); color: var(--badge-release);   border-color: rgba(106,76,199,.35); }
.badge-clear     { background: rgba(26,122,65,.12);  color: var(--ok);              border-color: rgba(26,122,65,.35); }
.badge-affected  { background: var(--sev-critical);  color: #FFFFFF;                border-color: #7C0015; }
.badge-worst-CRITICAL { background: var(--sev-critical); color:#FFF; border-color:#7C0015; }
.badge-worst-HIGH     { background: var(--sev-high);     color:#FFF; border-color:#B03A0A; }
.badge-worst-MEDIUM   { background: var(--sev-medium);   color:#473900; border-color:#E5A200; }
.badge-worst-LOW      { background: rgba(31,103,219,.15); color: var(--sev-low); border-color: rgba(31,103,219,.4); }
.badge-worst-UNKNOWN  { background: #6C6C76; color:#FFF; border-color:#4A4A52; }
.badge-newer      { background: rgba(31,103,219,.15); color: var(--link); border-color: rgba(31,103,219,.4); }
.rc-meta { color: var(--muted); font-size: 12px; }
.rc-version-detail { margin-top: 8px; font-size: 12px; color: var(--muted); }
.rc-version-detail div { margin-top: 2px; }
.rc-version-detail .tag { font-family: 'Roboto Mono', monospace; }

.empty-state { color: var(--muted); font-style: italic; }

/* CVE statistics section (reads reports/scan_metrics.db; see
   update_metrics_db.py). */
.stats-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
  gap: 16px;
  margin-bottom: 28px;
}
.stats-card {
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 14px 16px;
  background: var(--card-bg);
}
.stats-card h3 {
  font-family: 'Poppins', sans-serif;
  font-size: 13px; font-weight: 600; margin: 0 0 10px;
  color: var(--muted); text-transform: uppercase; letter-spacing: .03em;
}
.sev-bars { display: flex; flex-direction: column; gap: 6px; }
.sev-bar-row { display: grid; grid-template-columns: 70px 1fr 28px; align-items: center; gap: 8px; }
.sev-bar-label { font-size: 12px; color: var(--muted); }
.sev-bar-track { height: 10px; border-radius: 5px; background: var(--box-bg); overflow: hidden; }
.sev-bar-fill { height: 100%; border-radius: 5px; }
.sev-bar-fill.sev-critical { background: var(--sev-critical); }
.sev-bar-fill.sev-high     { background: var(--sev-high); }
.sev-bar-fill.sev-medium   { background: var(--sev-medium); }
.sev-bar-fill.sev-low      { background: var(--sev-low); }
.sev-bar-count { font-size: 12px; font-weight: 600; text-align: right; }
.trend-chart-wrap { width: 100%; }
.trend-chart-wrap svg { width: 100%; height: 90px; display: block; }
.trend-caption { display: flex; justify-content: space-between; font-size: 11px; color: var(--muted); margin-top: 4px; }
.trend-legend { display: flex; gap: 14px; font-size: 11px; color: var(--muted); margin-top: 6px; }
.trend-legend span { display: inline-flex; align-items: center; gap: 4px; }
.trend-legend i { width: 9px; height: 9px; border-radius: 2px; display: inline-block; }
.cve-table { width: 100%; border-collapse: collapse; font-size: 12px; }
.cve-table th, .cve-table td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--border); }
.cve-table th { color: var(--muted); font-weight: 600; font-size: 11px; text-transform: uppercase; }
.cve-table td.cve-id { font-family: 'Roboto Mono', monospace; }
.cve-table td.cve-images { color: var(--muted); }
.stats-empty { color: var(--muted); font-style: italic; font-size: 13px; }

.page-footer {
  margin-top: 44px; padding-top: 16px;
  border-top: 1px solid var(--border);
  color: var(--muted); font-size: 12px;
}

.theme-toggle {
  margin-left: auto;
  display: inline-flex; align-items: center; justify-content: center;
  width: 34px; height: 34px; padding: 0;
  font-size: 15px; line-height: 1; cursor: pointer;
  background: var(--box-bg); color: var(--body-text);
  border: 1px solid var(--border); border-radius: 8px;
}
.theme-toggle:hover { border-color: var(--link); }
.theme-toggle .icon-dark { display: none; }
:root[data-theme="dark"] .theme-toggle .icon-light { display: none; }
:root[data-theme="dark"] .theme-toggle .icon-dark { display: inline; }

:root[data-theme="dark"] {
  --body-bg:   #16171C;
  --body-text: #E6E6EC;
  --muted:     #9B9BA6;
  --border:    #2D2F39;
  --box-bg:    #1E1F26;
  --header-bg: #1A1B21;
  --link:      #5B9BFF;
  --card-bg:   #1A1B21;
}
:root[data-theme="dark"] .page-header { box-shadow: 0 1px 4px rgba(0,0,0,.4); }
"""

THEME_HEAD = """<script>
(function () {
  try {
    var stored = localStorage.getItem('rke2-cves-theme');
    var prefersDark = window.matchMedia &&
      window.matchMedia('(prefers-color-scheme: dark)').matches;
    if (stored === 'dark' || (!stored && prefersDark)) {
      document.documentElement.setAttribute('data-theme', 'dark');
    }
  } catch (e) {}
})();
</script>"""

PAGE_SCRIPT = """<script>
function toggleTheme() {
  var d = document.documentElement;
  var dark = d.getAttribute('data-theme') === 'dark';
  if (dark) { d.removeAttribute('data-theme'); }
  else { d.setAttribute('data-theme', 'dark'); }
  try { localStorage.setItem('rke2-cves-theme', dark ? 'light' : 'dark'); } catch (e) {}
}
function filterReports(input) {
  var q = input.value.trim().toLowerCase();
  var cards = document.querySelectorAll('.report-card');
  for (var i = 0; i < cards.length; i++) {
    var hit = !q || cards[i].dataset.search.indexOf(q) !== -1;
    cards[i].style.display = hit ? '' : 'none';
  }
}
</script>"""

LOGO_SVG = (
    '<svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg" '
    'aria-hidden="true">'
    '<rect x="2" y="2" width="28" height="28" rx="7" fill="#1F67DB"/>'
    '<path d="M9 16.2l4.6 4.6L23 11.4" stroke="white" stroke-width="2.6" '
    'stroke-linecap="round" stroke-linejoin="round"/>'
    "</svg>"
)

THEME_TOGGLE = (
    '<button type="button" class="theme-toggle" aria-label="Toggle dark mode" '
    'title="Toggle dark mode" onclick="toggleTheme()">'
    '<span class="icon-light" aria-hidden="true">&#127769;</span>'
    '<span class="icon-dark" aria-hidden="true">&#9728;</span>'
    "</button>"
)


def esc(text):
    import html
    return html.escape("" if text is None else str(text), quote=True)


# ---------------------------------------------------------------------------
# Reading a run's summary
# ---------------------------------------------------------------------------


def summarize_run(json_path):
    """Return a summary dict for a batch JSON, or None."""
    try:
        with open(json_path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError):
        return None
    results = iter_results(doc)
    affected = 0
    vexed = 0
    worst = None
    for res in results:
        for finding in res.get("findings") or []:
            b = bucket_of(finding)
            if b == BUCKET_AFFECTED:
                affected += 1
                sev = display_severity(finding)
                if worst is None or SEVERITY_RANK.get(sev, 6) < SEVERITY_RANK.get(worst, 6):
                    worst = sev
            elif b == BUCKET_VEXED:
                vexed += 1
    targets = doc.get("targets") or len(results)

    # component_versions comes from scan.sh: which images this run scanned at
    # a newer tag than the one rancher/rke2 currently pins. Purely
    # informational -- the CVE counts above are already computed entirely at
    # the scanned (latest) tag, whether or not it differs from the pin.
    versions_doc = doc.get("component_versions") or {}
    versions_summary = versions_doc.get("summary") or {}

    return {
        "targets": targets,
        "affected": affected,
        "vexed": vexed,
        "worst": worst,
        "branch": versions_doc.get("branch"),
        "newer_images": _newer_image_details(versions_doc.get("components") or []),
        "unresolved": versions_summary.get("unresolved", 0),
    }


def _newer_image_details(components):
    """Per-image breakdown for images scanned at a tag newer than the one
    rancher/rke2 currently pins (status NEEDS_UPDATE), for display on the
    landing-page card."""
    details = []
    for comp in components:
        if comp.get("status") != "NEEDS_UPDATE":
            continue
        details.append({
            "name": comp.get("image_name") or comp.get("pinned_ref") or "?",
            "pinned_tag": comp.get("pinned_tag") or "?",
            "scanned_tag": comp.get("scanned_tag") or "?",
        })
    return details


_DATE_RE = re.compile(r"(\d{8})")


def parse_date(scan_id):
    m = _DATE_RE.search(scan_id)
    if m:
        try:
            return datetime.strptime(m.group(1), "%Y%m%d")
        except ValueError:
            pass
    return None


def run_kind(scan_id):
    return "scheduled" if re.match(r"scan-\d{8}-\d+$", scan_id) else "release"


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def render_card(scan_id, summary):
    kind = run_kind(scan_id)
    date = parse_date(scan_id)
    date_str = date.strftime("%B %d, %Y") if date else ""
    badge_label = "Scheduled" if kind == "scheduled" else "Release"

    badges = ['<span class="badge badge-%s">%s</span>' % (kind, badge_label)]
    meta = ""
    version_detail = ""
    if summary:
        if summary["affected"] > 0:
            badges.append('<span class="badge badge-affected">%d affected</span>' % summary["affected"])
            if summary["worst"]:
                badges.append('<span class="badge badge-worst-%s">%s</span>'
                              % (esc(summary["worst"]), esc(summary["worst"])))
        else:
            badges.append('<span class="badge badge-clear">clear</span>')
        meta = '<span class="rc-meta">%d images · %d vexed</span>' % (
            summary["targets"], summary["vexed"])

        newer_images = summary.get("newer_images") or []
        if newer_images:
            branch = summary.get("branch") or "rke2"
            label = "%d newer than %s pin" % (len(newer_images), branch)
            title = "Scanned at a tag newer than the one rancher/rke2 %s currently references" % branch
            badges.append('<span class="badge badge-newer" title="%s">%s</span>' % (esc(title), esc(label)))
            version_detail = _render_newer_detail(newer_images)

    search_key = ("%s %s %s" % (scan_id, date_str, badge_label)).lower()
    return (
        '<a id="%s" class="report-card kind-%s" href="%s/index.html" data-search="%s">'
        '<div class="rc-top"><div>'
        '<div class="rc-name">%s</div>'
        '%s'
        "</div><span class=\"rc-arrow\">&#8594;</span></div>"
        '<div class="rc-badges">%s %s</div>'
        "%s"
        "</a>"
    ) % (
        esc(scan_id), kind, esc(scan_id), esc(search_key), esc(scan_id),
        ('<div class="rc-date">%s</div>' % esc(date_str)) if date_str else "",
        " ".join(badges), meta, version_detail,
    )


_VERSION_DETAIL_LIMIT = 4


def _render_newer_detail(newer_images):
    """Compact per-image breakdown shown under the "newer than pin" badge:
    name and tag change (pinned -> scanned)."""
    if not newer_images:
        return ""
    lines = []
    for img in newer_images[:_VERSION_DETAIL_LIMIT]:
        lines.append(
            '<div><strong>%s</strong> <span class="tag">%s &#8594; %s</span></div>'
            % (esc(img["name"]), esc(img["pinned_tag"]), esc(img["scanned_tag"]))
        )
    remaining = len(newer_images) - _VERSION_DETAIL_LIMIT
    if remaining > 0:
        lines.append('<div>+%d more</div>' % remaining)
    return '<div class="rc-version-detail">%s</div>' % "".join(lines)


# ---------------------------------------------------------------------------
# CVE statistics section -- reads reports/scan_metrics.db (written by
# update_metrics_db.py after every run) to show real history instead of just
# a grid of per-run cards. Degrades gracefully (renders nothing) if the
# database doesn't exist yet, e.g. the very first run before its workflow
# step has completed, or a local checkout that predates this feature.
# ---------------------------------------------------------------------------

_TREND_WINDOW_DEFAULT = 30
METRICS_DB_FILENAME = "scan_metrics.db"

_TREND_COLORS = {
    "critical": "var(--sev-critical)",
    "high": "var(--sev-high)",
    "newer": "var(--link)",
}


def _metrics_db_path(reports_dir):
    return os.path.join(reports_dir, METRICS_DB_FILENAME)


def _load_metrics_history(db_path, limit=_TREND_WINDOW_DEFAULT):
    """Return up to the `limit` most recent scan_metrics rows, oldest first
    (the order a trend chart plots left-to-right), or [] if the database
    doesn't exist or has no rows."""
    if not os.path.isfile(db_path):
        return []
    try:
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM scan_metrics ORDER BY scanned_at DESC, scan_id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        conn.close()
    except sqlite3.DatabaseError:
        return []
    return [dict(r) for r in reversed(rows)]


def _load_top_cves(db_path, scan_id, limit=10):
    """Most commonly affected CVEs in one run: cve id, worst severity seen,
    and how many distinct images carry it."""
    if not scan_id or not os.path.isfile(db_path):
        return []
    try:
        conn = sqlite3.connect(db_path)
        rows = conn.execute(
            "SELECT cve_id, severity, image FROM scan_cves "
            "WHERE scan_id = ? AND bucket = 'affected'",
            (scan_id,),
        ).fetchall()
        conn.close()
    except sqlite3.DatabaseError:
        return []

    by_cve = {}
    for cve_id, severity, image in rows:
        entry = by_cve.setdefault(
            cve_id, {"cve_id": cve_id, "severity": severity, "images": set()}
        )
        entry["images"].add(image)
        if SEVERITY_RANK.get((severity or "").upper(), 6) < \
                SEVERITY_RANK.get((entry["severity"] or "").upper(), 6):
            entry["severity"] = severity

    ranked = sorted(
        by_cve.values(),
        key=lambda e: (
            -len(e["images"]),
            SEVERITY_RANK.get((e["severity"] or "").upper(), 6),
            e["cve_id"],
        ),
    )
    return ranked[:limit]


def _render_severity_counts(latest):
    if not latest:
        return '<p class="stats-empty">No scan data recorded yet.</p>'
    rows = [
        ("Critical", "sev-critical", latest.get("critical_count") or 0),
        ("High", "sev-high", latest.get("high_count") or 0),
        ("Medium", "sev-medium", latest.get("medium_count") or 0),
        ("Low", "sev-low", latest.get("low_count") or 0),
    ]
    total = sum(c for _, _, c in rows) or 1
    bars = []
    for label, cls, count in rows:
        pct = round(100.0 * count / total) if count else 0
        bars.append(
            '<div class="sev-bar-row"><span class="sev-bar-label">%s</span>'
            '<span class="sev-bar-track"><span class="sev-bar-fill %s" '
            'style="width:%d%%"></span></span>'
            '<span class="sev-bar-count">%d</span></div>'
            % (esc(label), cls, max(pct, 2) if count else 0, count)
        )
    return '<div class="sev-bars">%s</div>' % "".join(bars)


def _format_scanned_at(value):
    if not value:
        return ""
    try:
        return datetime.strptime(value[:10], "%Y-%m-%d").strftime("%b %d")
    except ValueError:
        return value[:10]


def _trend_polyline(values, width, height, pad=6):
    n = len(values)
    vmax = max(values) if values else 0
    vmax = vmax or 1
    step = (width - 2 * pad) / max(n - 1, 1)
    points = []
    for i, v in enumerate(values):
        x = pad + i * step
        y = height - pad - (v / vmax) * (height - 2 * pad)
        points.append("%.1f,%.1f" % (x, y))
    return " ".join(points)


def _render_trend_chart(history, series):
    """series: [(column, color-key, legend-label), ...] plotted as polylines
    sharing one y-scale, so e.g. Critical and High stay comparable."""
    if len(history) < 2:
        return '<p class="stats-empty">Need at least two recorded runs to chart a trend.</p>'

    width, height = 560, 90
    lines = []
    for key, color_key, _label in series:
        values = [h.get(key) or 0 for h in history]
        color = _TREND_COLORS.get(color_key, "var(--link)")
        points = _trend_polyline(values, width, height)
        lines.append(
            '<polyline fill="none" stroke="%s" stroke-width="2" points="%s" />'
            % (color, points)
        )
    svg = '<svg viewBox="0 0 %d %d" preserveAspectRatio="none">%s</svg>' % (
        width, height, "".join(lines),
    )
    legend = "".join(
        '<span><i style="background:%s"></i>%s</span>'
        % (_TREND_COLORS.get(ck, "var(--link)"), esc(label))
        for _k, ck, label in series
    )
    first_date = _format_scanned_at(history[0].get("scanned_at"))
    last_date = _format_scanned_at(history[-1].get("scanned_at"))
    return (
        '<div class="trend-chart-wrap">%s'
        '<div class="trend-caption"><span>%s</span><span>%s</span></div>'
        '<div class="trend-legend">%s</div></div>'
    ) % (svg, esc(first_date), esc(last_date), legend)


def _render_top_cves_table(rows):
    if not rows:
        return '<p class="stats-empty">No outstanding CVEs in the latest run.</p>'
    body = []
    for r in rows:
        images = sorted(r["images"])
        shown = ", ".join(images[:2])
        if len(images) > 2:
            shown += " +%d more" % (len(images) - 2)
        body.append(
            '<tr><td class="cve-id">%s</td><td>%s</td><td>%d</td>'
            '<td class="cve-images">%s</td></tr>'
            % (esc(r["cve_id"]), esc(r["severity"] or "UNKNOWN"), len(images), esc(shown))
        )
    return (
        '<table class="cve-table"><thead><tr>'
        "<th>CVE</th><th>Severity</th><th>Images</th><th>Affected images</th>"
        "</tr></thead><tbody>%s</tbody></table>" % "".join(body)
    )


def render_stats_section(reports_dir, latest_scan_id, trend_window=_TREND_WINDOW_DEFAULT):
    db_path = _metrics_db_path(reports_dir)
    history = _load_metrics_history(db_path, limit=trend_window)
    if not history:
        return ""

    latest = history[-1]
    top_cves = _load_top_cves(db_path, latest_scan_id or latest.get("scan_id"))

    cards = [
        '<div class="stats-card"><h3>Latest run severity breakdown</h3>%s</div>'
        % _render_severity_counts(latest),
        '<div class="stats-card"><h3>Critical/High trend (last %d runs)</h3>%s</div>'
        % (
            len(history),
            _render_trend_chart(
                history,
                [("critical_count", "critical", "Critical"), ("high_count", "high", "High")],
            ),
        ),
        '<div class="stats-card"><h3>Images newer than branch pin</h3>%s</div>'
        % _render_trend_chart(history, [("newer_than_pin", "newer", "Newer than pin")]),
        '<div class="stats-card"><h3>Most common CVEs right now</h3>%s</div>'
        % _render_top_cves_table(top_cves),
    ]
    return '<h2>CVE statistics</h2><div class="stats-grid">%s</div>' % "".join(cards)


def render_section(title, ids, summaries):
    if not ids:
        return ""
    cards = "\n".join(render_card(sid, summaries.get(sid)) for sid in ids)
    return (
        '<h2>%s<span class="sub-count">%d</span></h2>'
        '<div class="reports-grid">\n%s\n</div>'
    ) % (esc(title), len(ids), cards)


def generate_index(html_dir):
    html_dir = os.path.abspath(html_dir)
    reports_dir = os.path.dirname(html_dir)

    run_ids = []
    for entry in os.listdir(html_dir):
        full = os.path.join(html_dir, entry)
        if os.path.isdir(full) and os.path.isfile(os.path.join(full, "index.html")):
            run_ids.append(entry)

    def sort_key(sid):
        date = parse_date(sid)
        return (date or datetime.min, sid)

    run_ids.sort(key=sort_key, reverse=True)

    summaries = {}
    for sid in run_ids:
        summaries[sid] = summarize_run(os.path.join(reports_dir, sid + ".json"))

    scheduled = [s for s in run_ids if run_kind(s) == "scheduled"]
    releases = [s for s in run_ids if run_kind(s) == "release"]

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    body = [
        "<h1>RKE2 Latest-Tag CVE Reports</h1>",
        '<p class="page-sub">Daily vexscan triage of the container images RKE2 can ship, '
        "each scanned at its own latest published tag rather than whatever tag "
        "rancher/rke2 currently pins. %d runs.</p>" % len(run_ids),
    ]
    latest_scan_id = run_ids[0] if run_ids else None
    body.append(render_stats_section(reports_dir, latest_scan_id))
    if run_ids:
        body.append(
            '<div class="filter-bar">'
            '<input type="search" placeholder="Filter reports by date, name or type…" '
            'oninput="filterReports(this)" aria-label="Filter reports"></div>'
        )
        body.append(render_section("Scheduled scans", scheduled, summaries))
        body.append(render_section("Other scans", releases, summaries))
    else:
        body.append('<p class="empty-state">No reports yet. The first scheduled scan '
                     "will populate this page.</p>")

    body.append('<div class="page-footer">Generated %s · '
                'reports rendered by contrib/vexscan-dashboard.py</div>' % esc(now))

    html_doc = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>RKE2 Latest-Tag CVE Reports</title>
<style>%s</style>
%s
</head>
<body>
<header class="page-header">
  <div class="brand">%s RKE2 CVEs</div>
  <span class="subtitle">— Latest-tag vulnerability triage reports</span>
  %s
</header>
<main class="page-content">
%s
</main>
%s
</body>
</html>
""" % (CSS, THEME_HEAD, LOGO_SVG, THEME_TOGGLE, "\n".join(body), PAGE_SCRIPT)

    index_path = os.path.join(html_dir, "index.html")
    with open(index_path, "w", encoding="utf-8") as fh:
        fh.write(html_doc)
    return index_path


def main():
    if len(sys.argv) != 2:
        print("Usage: %s <html-dir>" % sys.argv[0], file=sys.stderr)
        sys.exit(2)
    out = generate_index(sys.argv[1])
    print("Wrote %s" % out)


if __name__ == "__main__":
    main()
