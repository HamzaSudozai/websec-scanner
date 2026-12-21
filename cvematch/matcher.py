"""Evidence-graded matching of a banner version against an offline SQLite CVE index.

Evidence labels:  Observed  - a structured source (NVD CPE, CNA affected data, CISA-ADP) covers the version
                  Inferred  - only description text suggests it (experimental; excluded unless requested)
Statuses:         Likely      - Observed, sources agree
                  Unconfirmed - sources CONFLICT, or Inferred
A banner version is never 'Confirmed': it is self-reported, and vendors backport fixes without changing it.
"""
import sqlite3
from .versions import Rng, branch, valid


def _eval(ranges, v, branch_aware=False, positive_only=False):
    """True = covered, False = source says not affected, None = no usable statement about this version."""
    if not ranges:
        return None
    aff = [r for r in ranges if r.status == "affected"]
    un = [r for r in ranges if r.status == "unaffected"]
    if any(r.contains(v) for r in un):
        return False
    if any(r.contains(v) for r in aff):
        return True
    if positive_only or not aff:
        return None
    if branch_aware:  # silence is not denial: CNAs often list only supported release lines
        lines = {branch(e) for r in ranges for e in (r.lo, r.hi) if e is not None and valid(e)}
        return False if branch(v) in lines else None
    return False


def _decide(srcs, v):
    per = {
        "NVD": _eval(srcs.get("NVD"), v),
        "CNA": _eval((srcs.get("CNA") or []) + (srcs.get("CNA_DER") or []), v, branch_aware=True),
        "ADP": _eval((srcs.get("ADP") or []) + (srcs.get("ADP_DER") or []), v, positive_only=True),
    }
    inferred = (srcs.get("DESC") or []) + (srcs.get("CNA_OPEN") or []) + (srcs.get("ADP_OPEN") or [])
    per["DESC"] = _eval(inferred, v, branch_aware=True)
    known = {k: d for k, d in per.items() if k != "DESC" and d is not None}
    if known:
        vals = set(known.values())
        if vals == {True}:
            return True, "Observed", "Likely", False, per
        if vals == {False}:
            return False, "Observed", "", False, per
        return True, "Observed (conflict)", "Unconfirmed", True, per
    if per["DESC"] is True:
        return True, "Inferred", "Unconfirmed", False, per
    if per["DESC"] is False:
        return False, "Inferred", "", False, per
    return None, "Unknown", "", False, per


def match(db_path, family, version, include_inferred=False):
    """Candidate CVEs for (family, version). family: apache_httpd | nginx | php | openssl | wordpress."""
    con = sqlite3.connect(db_path)
    con.row_factory = sqlite3.Row
    try:
        meta = {r["cve_id"]: r for r in con.execute("SELECT * FROM cves")}
        by_cve = {}
        for r in con.execute("SELECT cve_id,source,lo,lo_inc,hi,hi_inc,status,basis FROM ranges WHERE family=?", (family,)):
            by_cve.setdefault(r["cve_id"], {}).setdefault(r["source"], []).append(
                Rng(r["lo"], bool(r["lo_inc"]), r["hi"], bool(r["hi_inc"]), r["status"], r["basis"]))
    finally:
        con.close()
    out = []
    for cve, srcs in by_cve.items():
        affected, label, status, conflict, per = _decide(srcs, version)
        if not affected or (label == "Inferred" and not include_inferred):
            continue
        m = meta[cve]
        out.append(dict(cve=cve, label=label, status=status, conflict=conflict, per_source=per, published=m["published"],
                        cwe=m["cwe"], cwe_source=m["cwe_source"], cvss_version=m["cvss_version"], cvss_vector=m["cvss_vector"],
                        cvss_score=m["cvss_score"], cvss_source=m["cvss_source"], kev=bool(m["kev"]), nvd_status=m["nvd_status"],
                        title=m["title"]))
    out.sort(key=lambda r: (not r["kev"], r["status"] != "Likely", -(r["cvss_score"] or 0), r["cve"]))
    return out


def index_info(db_path):
    """(number of CVEs, earliest publish date, latest publish date) covered by the index."""
    con = sqlite3.connect(db_path)
    try:
        return con.execute("SELECT COUNT(*), MIN(published), MAX(published) FROM cves").fetchone()
    finally:
        con.close()
