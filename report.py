"""
Generates a self-contained HTML report styled after commercial scanner output
(Acunetix-style severity banding, executive summary, per-finding detail cards).
"""
import html
import datetime
from models import SEVERITY_ORDER, SEVERITY_COLORS, SEVERITY_TEXT_COLORS

CSS = """
:root{
  --crit:#7b0d0d; --high:#c0392b; --med:#e67e22; --low:#f1c40f; --info:#3498db;
  --bg:#0f1115; --panel:#161a21; --panel2:#1d222b; --text:#e6e9ef; --muted:#9aa4b2;
  --border:#2a2f3a;
}
*{box-sizing:border-box;}
body{
  margin:0; font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;
  background:var(--bg); color:var(--text); line-height:1.5;
}
.container{max-width:1100px; margin:0 auto; padding:32px 24px 80px;}
header.report-header{
  background:linear-gradient(135deg,#1a1f2b,#12151c); border:1px solid var(--border);
  border-radius:10px; padding:28px 32px; margin-bottom:28px;
}
header.report-header h1{margin:0 0 6px; font-size:26px;}
header.report-header .sub{color:var(--muted); font-size:14px;}
.meta-grid{display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:14px; margin-top:20px;}
.meta-item{background:var(--panel2); border:1px solid var(--border); border-radius:8px; padding:12px 14px;}
.meta-item .label{color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.05em;}
.meta-item .value{font-size:18px; font-weight:600; margin-top:4px;}

.severity-summary{display:flex; gap:10px; flex-wrap:wrap; margin:24px 0;}
.sev-pill{
  flex:1; min-width:110px; border-radius:8px; padding:14px 16px; text-align:center;
  border:1px solid var(--border);
}
.sev-pill .count{font-size:26px; font-weight:700;}
.sev-pill .label{font-size:11px; text-transform:uppercase; letter-spacing:.06em; opacity:.9;}

section.category-block{margin-top:32px;}
section.category-block > h2{
  font-size:15px; text-transform:uppercase; letter-spacing:.06em; color:var(--muted);
  border-bottom:1px solid var(--border); padding-bottom:8px; margin-bottom:16px;
}

.finding{
  background:var(--panel); border:1px solid var(--border); border-left-width:5px;
  border-radius:8px; padding:18px 20px; margin-bottom:14px;
}
.finding-head{display:flex; justify-content:space-between; align-items:flex-start; gap:12px; flex-wrap:wrap;}
.finding-title{font-size:16px; font-weight:600; margin:0;}
.badge{
  display:inline-block; padding:3px 10px; border-radius:999px; font-size:11px;
  font-weight:700; text-transform:uppercase; letter-spacing:.04em; white-space:nowrap;
}
.status-tag{font-size:11px; color:var(--muted); margin-top:4px;}
.finding-body{margin-top:12px; font-size:14px; color:var(--text);}
.finding-body .field-label{color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.05em; margin-top:12px;}
.finding-body p{margin:6px 0 0;}
.evidence{
  background:#0b0d11; border:1px solid var(--border); border-radius:6px; padding:10px 12px;
  font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:12.5px;
  white-space:pre-wrap; word-break:break-word; margin-top:6px; color:#c7d0dc;
}
.owasp-tag{
  display:inline-block; margin-top:10px; font-size:11px; color:#8fb8ff;
  background:#12203a; border:1px solid #24406e; padding:3px 8px; border-radius:5px;
}
.errors-box{
  background:#231616; border:1px solid #5c2626; border-radius:8px; padding:14px 18px;
  margin-top:24px; font-size:13px; color:#f2c9c9;
}
footer{margin-top:48px; color:var(--muted); font-size:12px; text-align:center;}
"""

CATEGORY_ORDER_HINT = [
    "TLS/SSL", "Security Headers", "OWASP A01", "OWASP A03", "OWASP A05",
    "Exposed Files", "Component Fingerprinting", "Component Vulnerability Candidates", "Information Disclosure",
    "Access Control", "Vibe-Coded App Risk", "Connectivity",
]


def _sev_pill(label, count, key):
    return f"""
    <div class="sev-pill" style="background:{SEVERITY_COLORS[key]}22; border-color:{SEVERITY_COLORS[key]}66;">
      <div class="count" style="color:{SEVERITY_COLORS[key]};">{count}</div>
      <div class="label">{label}</div>
    </div>"""


def _finding_html(f):
    sev = f.severity
    color = SEVERITY_COLORS.get(sev, "#888")
    text_color = SEVERITY_TEXT_COLORS.get(sev, "#fff")
    evidence_html = ""
    if f.evidence:
        evidence_html = f"""
        <div class="field-label">Evidence</div>
        <div class="evidence">{html.escape(f.evidence)}</div>"""
    owasp_html = f'<div class="owasp-tag">{html.escape(f.owasp)}</div>' if f.owasp else ""
    remediation_html = ""
    if f.remediation:
        remediation_html = f"""
        <div class="field-label">Remediation</div>
        <p>{html.escape(f.remediation)}</p>"""

    tag_items = [("CWE", f.cwe), ("CVSS", f.cvss), ("Evidence", f.evidence_label), ("Validation", f.validation_status)]
    tags_html = "".join(f'<span class="owasp-tag" style="margin-right:6px;">{label}: {html.escape(val)}</span>'
                        for label, val in tag_items if val)
    return f"""
    <div class="finding" style="border-left-color:{color};">
      <div class="finding-head">
        <div>
          <p class="finding-title">{html.escape(f.title)}</p>
          <div class="status-tag">{html.escape(f.status)}{" &middot; " + html.escape(f.target) if f.target else ""}</div>
        </div>
        <span class="badge" style="background:{color}; color:{text_color};">{sev}</span>
      </div>
      <div class="finding-body">
        <div class="field-label">Description</div>
        <p>{html.escape(f.description)}</p>
        <div class="field-label">Impact</div>
        <p>{html.escape(f.impact)}</p>
        {evidence_html}
        {remediation_html}
        {owasp_html}
        <div>{tags_html}</div>
      </div>
    </div>"""


def generate_html_report(scan_results, out_path, report_title="Web Vulnerability Assessment Report"):
    """
    scan_results: a single ScanResult, or a list of ScanResult (multi-target report).
    """
    if not isinstance(scan_results, list):
        scan_results = [scan_results]

    generated_at = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")

    # aggregate severity counts across all targets
    totals = {k: 0 for k in SEVERITY_ORDER}
    for r in scan_results:
        for k, v in r.counts_by_severity().items():
            totals[k] += v

    targets_meta = "".join(f"""
      <div class="meta-item">
        <div class="label">Target</div>
        <div class="value" style="font-size:14px;">{html.escape(r.target)}</div>
      </div>""" for r in scan_results)

    summary_html = "".join(
        _sev_pill(label, totals[key], key)
        for key, label in [("CRITICAL", "Critical"), ("HIGH", "High"), ("MEDIUM", "Medium"),
                            ("LOW", "Low"), ("INFO", "Info")]
    )

    body_sections = ""
    for r in scan_results:
        counts = r.counts_by_severity()
        target_summary = "".join(
            _sev_pill(label, counts[key], key)
            for key, label in [("CRITICAL", "Critical"), ("HIGH", "High"), ("MEDIUM", "Medium"),
                                ("LOW", "Low"), ("INFO", "Info")]
        ) if len(scan_results) > 1 else ""

        # group findings by category, ordered by severity within category
        by_category = {}
        for f in r.sorted_findings():
            by_category.setdefault(f.category, []).append(f)

        ordered_categories = sorted(
            by_category.keys(),
            key=lambda c: CATEGORY_ORDER_HINT.index(c) if c in CATEGORY_ORDER_HINT else 999
        )

        cat_html = ""
        for cat in ordered_categories:
            findings_html = "".join(_finding_html(f) for f in by_category[cat])
            cat_html += f"""
            <section class="category-block">
              <h2>{html.escape(cat)} ({len(by_category[cat])})</h2>
              {findings_html}
            </section>"""

        errors_html = ""
        if r.errors:
            error_lines = "<br>".join(html.escape(e) for e in r.errors)
            errors_html = f'<div class="errors-box"><strong>Scan notes / stage errors:</strong><br>{error_lines}</div>'

        body_sections += f"""
        <div style="margin-top:40px; padding-top:24px; border-top:2px solid var(--border);">
          <h2 style="font-size:20px; margin-bottom:4px;">{html.escape(r.target)}</h2>
          <div class="sub" style="color:var(--muted); font-size:13px; margin-bottom:16px;">
            Scanned {html.escape(r.started_at)} &rarr; {html.escape(r.finished_at)}
          </div>
          {'<div class="severity-summary">' + target_summary + '</div>' if target_summary else ''}
          {cat_html if cat_html else '<p style="color:var(--muted);">No findings recorded.</p>'}
          {errors_html}
        </div>"""

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>{html.escape(report_title)}</title>
<style>{CSS}</style>
</head>
<body>
<div class="container">
  <header class="report-header">
    <h1>{html.escape(report_title)}</h1>
    <div class="sub">Generated {generated_at} &middot; Automated scan - all findings should be
      validated before remediation prioritization or client delivery.</div>
    <div class="meta-grid">
      {targets_meta}
      <div class="meta-item">
        <div class="label">Targets Scanned</div>
        <div class="value">{len(scan_results)}</div>
      </div>
      <div class="meta-item">
        <div class="label">Total Findings</div>
        <div class="value">{sum(totals.values())}</div>
      </div>
    </div>
  </header>

  <div class="severity-summary">
    {summary_html}
  </div>

  {body_sections}

  <footer>
    Generated by WebSec Scanner &middot; Automated results require manual validation before being
    reported as confirmed to a client. Items marked "Inconclusive" are signals, not proof.
  </footer>
</div>
</body>
</html>"""

    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html_doc)
    return out_path
