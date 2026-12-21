# WebSec Scanner

A lightweight Python vulnerability scanner that automates first-pass web
application security checks and outputs a client-ready, HTML
(and optionally PDF) report. Covers TLS/SSL issues, missing security headers,
CMS fingerprinting, exposed sensitive files, CORS misconfiguration, OWASP Top
10 (2021) heuristics, and common issues found in fast-shipped ("vibe-coded")
apps — hardcoded secrets in JS bundles, tokens in `localStorage`, exposed
source maps, and more.

> ⚠️ **Only run this against systems you have explicit, written authorization
> to test.** See [Legal / Authorization](#-legal--authorization) below.

## Table of Contents
- [Features](#features)
- [Installation](#installation)
- [Usage](#usage)
- [What it checks](#what-it-checks)
- [What it deliberately does NOT do](#what-it-deliberately-does-not-do)
- [Report output](#report-output)
- [PDF export](#pdf-export)
- [Project structure](#project-structure)
- [Extending it](#extending-it)
- [Legal / Authorization](#-legal--authorization)
- [License](#license)

## Features

- Single-target or multi-target (consolidated) scans
- HTML report with severity summary, categorized findings, evidence, impact,
  and remediation guidance for each item
- Optional PDF export
- Optional JSON export for feeding into other tooling
- Deliberately conservative: passive/heuristic checks only, no active
  exploitation. Anything that can't be fully proven is flagged
  `Inconclusive - needs manual follow-up` rather than `Confirmed`

## Installation

```bash
git clone https://github.com/<your-username>/websec-scanner.git
cd websec-scanner
pip install -r requirements.txt
```

**On Kali / Debian / other "externally managed" systems**, plain `pip
install` may refuse with `error: externally-managed-environment` (PEP 668).
Either:

```bash
# Option A - virtual environment (cleanest)
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Option B - force it into system Python (fine on a dedicated pentest box)
pip install -r requirements.txt --break-system-packages
```

If `requests`/`beautifulsoup4` are already present system-wide (common on
Kali via `apt`), the tool will just run without either step — try running it
first.

## Usage

Single target:
```bash
python3 main.py -u https://example.com -o report.html --i-am-authorized
```

Multiple targets, consolidated into one report (`targets.txt`, one URL per
line, `#` comments allowed — see `targets.txt.example`):
```bash
cp targets.txt.example targets.txt   # edit with your real, authorized targets
python3 main.py -f targets.txt -o consolidated_report.html --i-am-authorized
```

Export JSON and/or PDF alongside the HTML:
```bash
python3 main.py -u example.com -o report.html --json report.json --pdf report.pdf --i-am-authorized
```

| Flag | Description |
|---|---|
| `-u, --url` | Single target URL/hostname |
| `-f, --file` | Path to a file of targets, one per line |
| `-o, --output` | HTML report output path (default `vulnerability_report.html`) |
| `--json` | Also write raw findings as JSON |
| `--pdf` | Also export the report as PDF (see [PDF export](#pdf-export)) |
| `--timeout` | Per-request timeout in seconds (default 10) |
| `--threads` | Concurrent targets when using `-f` (default 4) |
| `--title` | Custom report title |
| `--verbose` | Print each check stage as it runs |
| `--i-am-authorized` | **Required.** Confirms you have written authorization to test every target |

## What it checks

**TLS/SSL**
- Certificate expiry (expired / expiring within 30 days)
- Legacy protocol support (TLS 1.0 / 1.1 still accepted)
- CAA DNS record presence

**HTTP security headers**
- HSTS (missing, missing `includeSubDomains`, low `max-age`)
- CSP (missing, `unsafe-inline`/`unsafe-eval`, missing `frame-ancestors`)
- `X-Content-Type-Options`, `Permissions-Policy`, `Referrer-Policy`
- `Server`/`X-Powered-By` version disclosure
- Cookie flags (`Secure`, `HttpOnly`, `SameSite`)
- CORS misconfiguration (wildcard + credentials, arbitrary origin reflection)

**Exposed files & fingerprinting**
- `.git/config`, `.env`, `.htaccess`, config backups, backup archives
- `security.txt` presence, `xmlrpc.php` reachability
- WordPress detection + version, `wp-json` username disclosure, exposed
  `wp-admin`
- Publicly exposed JS source maps

**"Vibe-coded app" risk heuristics**
- Hardcoded API keys / secrets pattern-matched in shipped JS (AWS, GCP,
  Stripe, GitHub, OpenAI-style, generic `secret=`/`token=` assignments, raw
  JWTs)
- Auth/session tokens being written to `localStorage` (static pattern match)
- Missing Subresource Integrity on third-party scripts
- Verbose error / stack trace disclosure
- Directory listing enabled

**OWASP Top 10 (2021) heuristics**
- **A01** Broken Access Control — robots.txt sensitive-path disclosure,
  missing CSRF token fields, open-redirect parameter heuristic
- **A02** Cryptographic Failures — TLS findings above, secrets-in-JS
- **A03** Injection — safe, inert reflected-parameter probe (no real
  payloads)
- **A05** Security Misconfiguration — headers, CORS, exposed files, unsafe
  HTTP methods (TRACE/PUT/DELETE), directory listing
- **A06** Vulnerable/Outdated Components — WordPress version fingerprinting
- **A07** Identification & Auth Failures — cookie flags, localStorage tokens
- **A08** Software/Data Integrity Failures — missing SRI

## What it deliberately does NOT do

These need a dedicated tool and explicit scope under the same
authorization — this scanner won't attempt them:
- Active SQL injection / command injection (use `sqlmap` under authorization)
- Authenticated testing (role/privilege escalation, IDOR/BOLA — needs valid
  session credentials)
- Full cipher-suite/forward-secrecy audit (use `testssl.sh` or `sslyze` for
  depth beyond the basic TLS 1.0/1.1 check here)
- Business-logic flaws (rate limiting, workflow bypass) — these require
  manual, contextual testing

## Report output

A single self-contained HTML file: executive severity summary, per-target
sections, findings grouped by category and sorted by severity, each with
description / impact / evidence / remediation / OWASP mapping — styled to
read like a commercial scanner (Acunetix/Nessus-style) report.

## PDF export

`--pdf` converts the HTML report to PDF using
[WeasyPrint](https://weasyprint.org/), not installed by default:
```bash
pip install weasyprint --break-system-packages
```
On Debian/Kali it also needs a few system libraries:
```bash
sudo apt install libpango-1.0-0 libpangocairo-1.0-0 libgdk-pixbuf2.0-0 libffi-dev shared-mime-info
```
If PDF generation fails (commonly a version mismatch between an apt-installed
`weasyprint` and a pip-installed `pydyf`), the tool prints a clear warning
and the HTML report is still written normally. You can always fall back to
opening the HTML in a browser and using Print → Save as PDF (Ctrl+P) — zero
extra dependencies.

## Project structure

```
websec-scanner/
├── main.py              # CLI entry point
├── scanner.py            # Orchestrates all checks against a target
├── models.py              # Finding / ScanResult data models
├── http_client.py          # Shared HTTP session config
├── checks_tls.py            # TLS/SSL + CAA checks
├── checks_headers.py         # Security headers + CORS checks
├── checks_content.py          # Exposed files, CMS fingerprinting, JS analysis
├── checks_owasp.py             # OWASP Top 10 heuristics
├── report.py                    # HTML report generator
├── requirements.txt
├── targets.txt.example
└── README.md
```

## Extending it

Each check lives in its own module and appends `Finding` objects (see
`models.py`) to a shared list. To add a new check: write a function in the
relevant `checks_*.py` module, then register it in the `stages` list inside
`scanner.py`'s `run()` method. `main.py` and `report.py` don't need to
change.

## 🔒 Legal / Authorization

This tool is intended strictly for **authorized security assessments** —
engagements where you have explicit, written permission (a signed engagement
letter, rules of authorization, or a bug bounty program's published scope)
to test the target(s).

The CLI requires `--i-am-authorized` and refuses to run without it. This
flag is a reminder, not a legal safeguard — **you are responsible for
verifying your own authorization before scanning anything.** Unauthorized
scanning is a criminal offense in most jurisdictions (e.g. the U.S. Computer
Fraud and Abuse Act, Pakistan's PECA) even when no data is modified.

All checks in this tool are passive/heuristic by design — no SQL injection,
command injection, brute-forcing, or authentication-bypass payloads are
sent. Findings the tool can't fully prove are marked "Inconclusive" rather
than "Confirmed."

## License

[MIT](LICENSE) — see the LICENSE file.

---

## CVE candidate matching (optional)

With `--cve-db`, the scanner turns the product versions it already sees in `Server` / `X-Powered-By` headers and the
WordPress generator tag into **candidate CVEs**, using an **offline** SQLite index (no lookups at scan time, so the scan
stays passive and reproducible).

```bash
python3 main.py -u https://target.example --i-am-authorized --cve-db cveindex.db -o report.html --json results.json
```

**Why it exists.** In 2026 NIST narrowed NVD enrichment, so many new CVEs lack the CPE data that version-matching depends on.
The index merges NVD CPE ranges, CNA-supplied affected-version data and CISA-ADP data, so matching still works when NVD is silent.

**How findings are graded (never "Confirmed" from a banner):**

| Label | Meaning | Status |
|---|---|---|
| Observed | NVD, the CNA or CISA-ADP gives a version range covering the banner version, and the sources agree | Likely |
| Observed (conflict) | Sources disagree about this version | Unconfirmed |
| Inferred | Only advisory text suggests it (experimental; off unless `--cve-include-inferred`) | Unconfirmed |

Design choices: one grouped finding per component (full structured list in the JSON `details` field); severity is the CVSS
band **capped at HIGH** because the evidence is banner-only; KEV-listed CVEs sort first; missing CVSS/CWE shows "Not provided";
"no match" is reported as *not found in this index*, never as "safe" (the index covers only some products and years).

**Known limits.** Banners can be hidden or spoofed and distributions backport fixes without changing the version string.
The index covers Apache HTTP Server, nginx (open source; NGINX Plus is indistinguishable by banner), PHP, OpenSSL and WordPress core.

**Index schema** (built by the companion research project): `cves(cve_id, published, assigner, nvd_status, kev, cwe, cwe_source,
cvss_version, cvss_vector, cvss_score, cvss_source, title, description)` and `ranges(cve_id, family, source, lo, lo_inc, hi, hi_inc,
status, basis)` where `source` is one of NVD, CNA, CNA_DER, CNA_OPEN, ADP, ADP_DER, DESC.

**Demo without any target software:** `python3 tools/banner_stub.py --server "Apache/2.4.59 (Unix)" --powered "PHP/8.3.7"`, then scan
`http://127.0.0.1:8080`.

**Tests (offline, standard library only):** `python3 -m unittest discover -s . -p "test_*.py" -t .`
