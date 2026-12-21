"""
Core data models used across all scanner modules.
"""
from dataclasses import dataclass, field
from typing import List

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

SEVERITY_COLORS = {
    "CRITICAL": "#7b0d0d",
    "HIGH": "#c0392b",
    "MEDIUM": "#e67e22",
    "LOW": "#f1c40f",
    "INFO": "#3498db",
}

SEVERITY_TEXT_COLORS = {
    "CRITICAL": "#ffffff",
    "HIGH": "#ffffff",
    "MEDIUM": "#ffffff",
    "LOW": "#3a3000",
    "INFO": "#ffffff",
}


@dataclass
class Finding:
    """A single vulnerability / observation."""
    title: str
    severity: str          # CRITICAL / HIGH / MEDIUM / LOW / INFO
    category: str          # e.g. "TLS/SSL", "Security Headers", "OWASP A05"
    status: str            # "Confirmed" or "Inconclusive - needs manual follow-up"
    description: str
    impact: str
    evidence: str = ""
    remediation: str = ""
    owasp: str = ""        # e.g. "A05:2021 - Security Misconfiguration"
    target: str = ""       # specific host/subdomain/endpoint this applies to
    # --- optional, used by the CVE-candidate stage (all default to empty) ---
    cwe: str = ""
    cvss: str = ""
    evidence_label: str = ""      # Observed / Observed (conflict) / Inferred / Unknown
    validation_status: str = ""   # Likely / Unconfirmed / Not provided (never 'Confirmed' from a banner)
    details: list = field(default_factory=list)   # structured per-CVE candidates, exported to JSON

    def sort_key(self):
        return SEVERITY_ORDER.get(self.severity, 99)


@dataclass
class ScanResult:
    target: str
    started_at: str = ""
    finished_at: str = ""
    findings: List[Finding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    def add(self, finding: Finding):
        finding.target = finding.target or self.target
        self.findings.append(finding)

    def sorted_findings(self):
        return sorted(self.findings, key=lambda f: f.sort_key())

    def counts_by_severity(self):
        counts = {k: 0 for k in SEVERITY_ORDER}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts
