"""Optional stage: map banner-derived component versions to candidate CVEs using an offline index.
Passive: no extra requests beyond one GET of the target's start page; all CVE data comes from the local index."""
import html
from models import Finding
from http_client import safe_get
from components import extract_components
from cvematch import match, index_info

CATEGORY = "Component Vulnerability Candidates"
OWASP = "A06:2021 - Vulnerable and Outdated Components"
CAVEAT = ("The version comes from a self-reported banner. Vendors often backport fixes without changing the visible version, "
          "and banners can be hidden or altered, so each candidate must be validated (package inventory or authenticated scan).")
MAX_ROWS = 15


def _band(score):
    if score is None:
        return None
    return "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW" if score > 0 else "INFO"


_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _table(cands):
    lines = [f"{'CVE':<17}{'CVSS':<11}{'CWE':<12}{'KEV':<5}{'Evidence / status'}"]
    for c in cands[:MAX_ROWS]:
        cvss = f"{c['cvss_version']} {c['cvss_score']}" if c["cvss_vector"] else "Not provided"
        lines.append(f"{c['cve']:<17}{cvss:<11}{(c['cwe'] or 'Not provided'):<12}{('KEV' if c['kev'] else ''):<5}{c['label']} / {c['status']}")
    if len(cands) > MAX_ROWS:
        lines.append(f"... and {len(cands) - MAX_ROWS} more (full list in the JSON output)")
    return "\n".join(lines)


def check_component_cves(session, base_url, findings, db_path, include_inferred=False):
    resp = safe_get(session, base_url)
    if resp is None:
        return
    for comp in extract_components(resp.headers, resp.text):
        n_idx, first, last = index_info(db_path)
        cands = match(db_path, comp.family, comp.version, include_inferred=include_inferred)
        label = f"{comp.product} {comp.version}"
        if not cands:
            findings.append(Finding(
                title=f"No candidate CVEs in the local index for {label}",
                severity="INFO", category=CATEGORY, status="Inconclusive - needs manual follow-up",
                description=(f"No CVE in the offline index ({n_idx} CVEs published {first} to {last}) matches {label}. "
                             "This is NOT evidence that the component is free of vulnerabilities: the index covers only some products and "
                             "publication years."),
                impact="A missing match can be a false negative.",
                evidence=f"{comp.source}: {comp.raw}", remediation="Verify the installed version and check the vendor's advisories.",
                owasp=OWASP, evidence_label="Unknown", validation_status="Not provided"))
            continue
        likely = [c for c in cands if c["status"] == "Likely"]
        kev = [c for c in cands if c["kev"]]
        conflicts = [c for c in cands if c["conflict"]]
        top = max((_band(c["cvss_score"]) for c in cands if c["cvss_score"] is not None), key=lambda b: _RANK[b], default="INFO")
        sev = "HIGH" if _RANK[top] >= 3 else top      # capped: banner-only evidence cannot support CRITICAL
        desc = (f"The {comp.source} reports {label}. In the offline index, {len(cands)} CVE(s) have a version range covering it "
                f"({len(likely)} Likely, {len(cands) - len(likely)} Unconfirmed). ")
        if kev:
            desc += f"{len(kev)} of them appear in CISA's Known Exploited Vulnerabilities catalogue. "
        if conflicts:
            desc += f"{len(conflicts)} have sources that disagree about this version and are marked Unconfirmed. "
        desc += "Severity shown is capped at HIGH because the evidence is banner-only. " + CAVEAT
        findings.append(Finding(
            title=f"{len(cands)} candidate CVE(s) for {label} (banner-based)", severity=sev, category=CATEGORY,
            status="Inconclusive - needs manual follow-up", description=desc,
            impact="If the banner is accurate, the listed weaknesses may be exploitable; scanner severity is technical severity, not business risk.",
            evidence=f"{comp.source}: {comp.raw}\n\n" + _table(cands),
            remediation="Confirm the real version (package manager or authenticated check), then upgrade to a release that fixes each applicable CVE.",
            owasp=OWASP, evidence_label="Observed" if not conflicts else "Observed (some conflicts)",
            validation_status="Likely" if len(likely) == len(cands) else "Unconfirmed (mixed)",
            details=[{k: v for k, v in c.items()} for c in cands]))
