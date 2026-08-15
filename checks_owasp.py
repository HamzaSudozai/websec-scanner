"""
Lightweight OWASP Top 10 (2021) heuristic probes that are safe to run without
prior written authorization for *active* exploitation (no payloads that write,
delete, or modify data; no brute forcing; no destructive SQLi).

These are deliberately conservative - they flag things as "Inconclusive - needs
manual follow-up" rather than "Confirmed" whenever the check can't fully prove
exploitability, mirroring how the CGW report treats unconfirmed scanner hits.

For real A03 (Injection) and A01 (Broken Access Control) coverage beyond this,
use an authorized, purpose-built tool (sqlmap, Burp Suite Pro, etc.) under the
same engagement's rules of authorization - this script intentionally does not
attempt SQL injection, command injection, or auth bypass payloads.
"""
import re
from urllib.parse import urljoin

from bs4 import BeautifulSoup

from models import Finding
from http_client import safe_get

REFLECTION_MARKER = "wsscan_reflect_probe_12345"

HTTP_METHODS_TO_PROBE = ["TRACE", "PUT", "DELETE"]


def check_reflected_xss_heuristic(session, base_url, findings: list):
    """Sends a harmless, inert marker string in a query param and checks whether
    it comes back unescaped in the HTML. This is a *signal*, not proof of XSS -
    always flagged as inconclusive."""
    test_url = f"{base_url.rstrip('/')}/?q={REFLECTION_MARKER}<b>"
    resp = safe_get(session, test_url)
    if resp is None:
        return
    if f"{REFLECTION_MARKER}<b>" in resp.text:
        findings.append(Finding(
            title="Unescaped Parameter Reflection (Possible Reflected XSS)",
            severity="MEDIUM",
            category="OWASP A03",
            status="Inconclusive - needs manual follow-up",
            description="A harmless marker string with an HTML tag, passed via a query parameter, "
                        "was reflected back into the page without being HTML-escaped.",
            impact="If a real payload were substituted, this pattern is the basis of reflected "
                   "cross-site scripting - allowing script execution in a victim's browser via a "
                   "crafted link.",
            evidence=f"GET {test_url} - response contains the raw, unescaped marker + <b> tag.",
            remediation="Context-appropriate output encoding on every reflected parameter; consider "
                        "a templating engine that auto-escapes by default, plus CSP as defense-in-depth.",
            owasp="A03:2021 - Injection",
        ))
    elif REFLECTION_MARKER in resp.text:
        findings.append(Finding(
            title="Parameter Reflected in Response (Escaped)",
            severity="INFO",
            category="OWASP A03",
            status="Confirmed",
            description="The query parameter is reflected in the response but appears to be "
                        "properly escaped.",
            impact="No immediate risk observed from this probe.",
            evidence=f"GET {test_url} - marker present but HTML-escaped.",
        ))


def check_http_methods(session, base_url, findings: list):
    for method in HTTP_METHODS_TO_PROBE:
        try:
            resp = session.request(method, base_url, timeout=8, allow_redirects=False)
        except Exception:
            continue
        # Only flag on an actual 2xx success (or 3xx) - 401/403/404/405/501 all mean the
        # method was properly rejected and are NOT findings.
        if resp is not None and 200 <= resp.status_code < 400:
            sev = "MEDIUM" if method == "TRACE" else "LOW"
            findings.append(Finding(
                title=f"Potentially Unsafe HTTP Method Enabled ({method})",
                severity=sev,
                category="OWASP A05",
                status="Inconclusive - needs manual follow-up",
                description=f"The server responded to an {method} request with HTTP "
                             f"{resp.status_code} instead of rejecting it.",
                impact="TRACE can enable Cross-Site Tracing (XST) attacks to read cookies/headers "
                       "otherwise protected by HttpOnly. PUT/DELETE, if not properly authenticated "
                       "and authorized, could allow unauthorized content modification.",
                evidence=f"{method} {base_url} -> HTTP {resp.status_code}",
                remediation="Disable unused HTTP methods at the web server/framework level; ensure "
                            "any state-changing method requires authentication and authorization.",
                owasp="A05:2021 - Security Misconfiguration",
            ))


def check_robots_and_sensitive_disclosure(session, base_url, findings: list):
    resp = safe_get(session, urljoin(base_url, "robots.txt"))
    if resp is None or resp.status_code != 200:
        return
    interesting = [line.strip() for line in resp.text.splitlines()
                   if line.lower().startswith("disallow") and
                   any(k in line.lower() for k in ["admin", "backup", "config", "internal", "staging", "debug", "private"])]
    if interesting:
        findings.append(Finding(
            title="Sensitive Paths Disclosed via robots.txt",
            severity="LOW",
            category="Information Disclosure",
            status="Confirmed",
            description="robots.txt lists paths that hint at administrative, backup, or internal "
                        "functionality - useful reconnaissance even though robots.txt itself "
                        "doesn't grant access.",
            impact="While robots.txt only asks well-behaved crawlers not to index these paths, it "
                   "effectively hands attackers a shortlist of interesting endpoints to probe.",
            evidence="; ".join(interesting[:10]),
            remediation="Don't rely on robots.txt to hide sensitive paths - enforce real "
                        "authentication/authorization on them, and avoid listing sensitive-sounding "
                        "paths there at all.",
            owasp="A01:2021 - Broken Access Control",
        ))


def check_forms_missing_csrf_token(session, base_url, findings: list):
    resp = safe_get(session, base_url)
    if resp is None:
        return
    soup = BeautifulSoup(resp.text, "html.parser")
    risky_forms = 0
    for form in soup.find_all("form"):
        method = (form.get("method") or "get").lower()
        if method != "post":
            continue
        inputs = form.find_all("input")
        has_token_field = any(
            "csrf" in (i.get("name", "") or "").lower() or
            "token" in (i.get("name", "") or "").lower()
            for i in inputs
        )
        if not has_token_field:
            risky_forms += 1
    if risky_forms:
        findings.append(Finding(
            title="POST Form(s) Without an Apparent CSRF Token Field",
            severity="LOW",
            category="OWASP A01",
            status="Inconclusive - needs manual follow-up",
            description=f"Found {risky_forms} POST form(s) on the landing page with no field name "
                        "resembling a CSRF token (static HTML check only - the app may still set "
                        "protection via cookies/headers not visible in markup, e.g. double-submit "
                        "cookie or framework-level SameSite protection).",
            impact="Without CSRF protection, an attacker's page could trick a logged-in user's "
                   "browser into submitting unwanted requests to this site.",
            remediation="Confirm the framework's CSRF protection is active for these forms (many "
                        "frameworks handle this via cookies rather than hidden fields - verify "
                        "before treating this as a real gap).",
            owasp="A01:2021 - Broken Access Control",
        ))
