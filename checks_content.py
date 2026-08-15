"""
Content/behavioral checks:
 - exposed sensitive files (.git, .env, backups, wp-admin, xmlrpc.php, security.txt)
 - CMS/component fingerprinting (WordPress version disclosure)
 - publicly exposed source maps
 - hardcoded secrets / API keys in JS bundles
 - tokens stored in localStorage (heuristic, static analysis of JS)
 - directory listing enabled
 - missing Subresource Integrity (SRI) on third-party scripts
 - open redirect heuristic (safe - inspects Location header only, never follows externally)
"""
import re
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from models import Finding
from http_client import safe_get

SENSITIVE_PATHS = [
    (".git/config", "Exposed .git Directory", "CRITICAL",
     "The .git/config file is publicly accessible, which usually means the entire git repository "
     "(including full source history) can be reconstructed."),
    (".env", "Exposed .env File", "CRITICAL",
     "A .env file is publicly accessible. These commonly contain database credentials, API keys, "
     "and other secrets."),
    (".htaccess", "Exposed .htaccess File", "LOW",
     "The Apache .htaccess configuration file is publicly readable."),
    ("wp-config.php.bak", "Exposed WordPress Config Backup", "CRITICAL",
     "A backup of wp-config.php is accessible, which typically contains database credentials."),
    ("backup.zip", "Exposed Backup Archive", "HIGH",
     "A backup archive appears to be publicly downloadable."),
    (".well-known/security.txt", "No Published Security Disclosure Policy", "INFO",
     "There is no published, standard way for a security researcher to responsibly report a "
     "vulnerability they find."),
    ("xmlrpc.php", "WordPress XML-RPC Enabled", "LOW",
     "xmlrpc.php is reachable, which historically has been abused for amplification (pingback) "
     "DDoS and brute-force attacks."),
]

SECRET_PATTERNS = [
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS Access Key ID"),
    (re.compile(r"AIza[0-9A-Za-z\-_]{35}"), "Google API Key"),
    (re.compile(r"sk_live_[0-9a-zA-Z]{24,}"), "Stripe Live Secret Key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "Hardcoded JWT"),
    (re.compile(r"(?i)(api[_-]?key|secret|token)[\"']?\s*[:=]\s*[\"'][0-9a-zA-Z\-_]{16,}[\"']"),
     "Generic hardcoded secret-like assignment"),
    (re.compile(r"ghp_[0-9a-zA-Z]{36}"), "GitHub Personal Access Token"),
    (re.compile(r"sk-[a-zA-Z0-9]{20,}"), "OpenAI-style API Key"),
]

LOCALSTORAGE_TOKEN_PATTERN = re.compile(
    r"localStorage\.setItem\(\s*[\"'](?:[a-zA-Z_]*token[a-zA-Z_]*|jwt|auth|session)[\"']",
    re.IGNORECASE,
)

DIR_LISTING_MARKERS = ["Index of /", "<title>Index of", "Directory Listing For"]


def check_exposed_paths(session, base_url, findings: list):
    for path, title, sev, desc in SENSITIVE_PATHS:
        url = urljoin(base_url, path)
        resp = safe_get(session, url, allow_redirects=False)
        if resp is None:
            continue
        if resp.status_code == 200 and len(resp.content) > 0:
            body_sample = resp.text[:300].lower()
            # crude false-positive guard: many sites return a normal 200 SPA/catch-all page
            looks_like_real_hit = (
                path.endswith((".git/config", ".env", ".bak", ".zip"))
                and ("<html" not in body_sample or path == "xmlrpc.php")
            ) or path in (".well-known/security.txt", "xmlrpc.php")
            findings.append(Finding(
                title=title,
                severity=sev if looks_like_real_hit else "INFO",
                category="Exposed Files",
                status="Confirmed" if looks_like_real_hit else "Inconclusive - needs manual follow-up",
                description=desc,
                impact="See description." if sev in ("CRITICAL", "HIGH") else
                       "Informational unless combined with other issues.",
                evidence=f"GET {url} -> HTTP {resp.status_code}, {len(resp.content)} bytes"
                         + ("" if looks_like_real_hit else " (verify manually - response may be a generic catch-all page)"),
                remediation="Block access to this path at the web server / reverse proxy level, "
                            "or remove the file from the public webroot entirely.",
                owasp="A05:2021 - Security Misconfiguration",
            ))


def check_wordpress(session, base_url, findings: list):
    resp = safe_get(session, base_url)
    if resp is None:
        return
    soup = BeautifulSoup(resp.text, "html.parser")
    generator = soup.find("meta", attrs={"name": "generator"})
    is_wp = False
    version = None
    if generator and "wordpress" in generator.get("content", "").lower():
        is_wp = True
        m = re.search(r"([\d.]+)", generator.get("content", ""))
        version = m.group(1) if m else None

    readme = safe_get(session, urljoin(base_url, "readme.html"))
    if readme is not None and readme.status_code == 200 and "wordpress" in readme.text.lower():
        is_wp = True
        m = re.search(r"[Vv]ersion\s+([\d.]+)", readme.text)
        if m and not version:
            version = m.group(1)

    if is_wp:
        detail = f" (version {version})" if version else " (version could not be confirmed from this page)"
        findings.append(Finding(
            title=f"WordPress Detected{detail}",
            severity="LOW" if version else "INFO",
            category="Component Fingerprinting",
            status="Confirmed",
            description=f"The site is running WordPress{detail}. Cross-check the detected version "
                        "against the current WordPress release and any CVEs for that version.",
            impact="Outdated core software is a well-documented entry point since public "
                   "vulnerabilities exist for old versions and are actively scanned for by attackers.",
            evidence=f"generator meta tag / readme.html" + (f": {version}" if version else ""),
            remediation="Keep WordPress core, themes, and plugins current; enable auto-updates for "
                        "security releases.",
            owasp="A06:2021 - Vulnerable and Outdated Components",
        ))

        # WordPress REST API user enumeration / host header trust
        wp_json = safe_get(session, urljoin(base_url, "wp-json/wp/v2/users"))
        if wp_json is not None and wp_json.status_code == 200 and "slug" in wp_json.text:
            findings.append(Finding(
                title="WordPress Username Disclosure via REST API",
                severity="LOW",
                category="Information Disclosure",
                status="Confirmed",
                description="The wp-json/wp/v2/users endpoint publicly discloses valid usernames.",
                impact="Knowing a valid username removes half of what an attacker needs to guess "
                       "in a brute-force or credential-stuffing attack.",
                evidence="GET /wp-json/wp/v2/users returned user data.",
                remediation="Restrict or disable the users endpoint for unauthenticated requests.",
                owasp="A01:2021 - Broken Access Control",
            ))

        wp_admin = safe_get(session, urljoin(base_url, "wp-admin/"), allow_redirects=False)
        if wp_admin is not None and wp_admin.status_code in (200, 302):
            findings.append(Finding(
                title="WordPress Admin Login Publicly Reachable",
                severity="LOW",
                category="Access Control",
                status="Confirmed",
                description="The wp-admin login page is reachable with no additional access "
                            "restriction (IP allow-list, additional auth layer, etc.) in front of it.",
                impact="Normal for WordPress, but leaves the login page fully exposed to automated "
                       "password-guessing attempts unless separately protected.",
                remediation="Add rate limiting / IP restriction / an additional auth layer in front "
                            "of wp-admin and wp-login.php, and enforce strong passwords + MFA.",
                owasp="A07:2021 - Identification and Authentication Failures",
            ))

    # PHP version disclosure via header, regardless of CMS
    if "x-powered-by" in {k.lower() for k in resp.headers}:
        pass  # already covered in checks_headers


def find_js_assets(session, base_url, max_assets=15):
    resp = safe_get(session, base_url)
    if resp is None:
        return []
    soup = BeautifulSoup(resp.text, "html.parser")
    scripts = []
    for tag in soup.find_all("script", src=True):
        scripts.append(urljoin(base_url, tag["src"]))
    return scripts[:max_assets], soup


def check_js_assets(session, base_url, findings: list):
    result = find_js_assets(session, base_url)
    if not result:
        return
    scripts, soup = result

    secrets_found = []
    localstorage_hit = False
    source_maps_found = []

    for script_url in scripts:
        resp = safe_get(session, script_url)
        if resp is None or resp.status_code != 200:
            continue
        body = resp.text

        for pattern, label in SECRET_PATTERNS:
            if pattern.search(body):
                secrets_found.append((script_url, label))

        if LOCALSTORAGE_TOKEN_PATTERN.search(body):
            localstorage_hit = True

        map_url = script_url + ".map"
        map_resp = safe_get(session, map_url)
        if map_resp is not None and map_resp.status_code == 200 and '"sources"' in map_resp.text[:2000]:
            source_maps_found.append((map_url, len(map_resp.content)))

        # Missing SRI: only meaningful for cross-origin scripts
        src_host = urlparse(script_url).netloc
        base_host = urlparse(base_url).netloc
        if src_host and src_host != base_host:
            tag = soup.find("script", src=lambda s: s and script_url.endswith(s.split("?")[0].split("/")[-1]))
            if tag and not tag.get("integrity"):
                findings.append(Finding(
                    title="Missing Subresource Integrity (SRI) on Third-Party Script",
                    severity="INFO",
                    category="OWASP A08",
                    status="Confirmed",
                    description=f"A third-party script ({src_host}) is loaded without a checksum "
                                "(integrity attribute) that would verify its contents haven't been "
                                "tampered with.",
                    impact="If that third-party host/CDN were ever compromised, the site would load "
                           "and run the modified script with no way to detect tampering.",
                    evidence=f"<script src=\"{script_url}\"> (no integrity attribute)",
                    remediation="Add `integrity` and `crossorigin` attributes, or self-host critical "
                                "third-party scripts.",
                    owasp="A08:2021 - Software and Data Integrity Failures",
                ))

    if secrets_found:
        evidence_lines = "; ".join(f"{url}: {label}" for url, label in secrets_found[:5])
        findings.append(Finding(
            title="Possible Hardcoded Secret/API Key in Client-Side JavaScript",
            severity="HIGH",
            category="Vibe-Coded App Risk",
            status="Inconclusive - needs manual follow-up",
            description="Pattern-matching found string(s) resembling API keys, tokens, or secrets "
                        "embedded directly in JavaScript shipped to the browser.",
            impact="Anything present in client-side JS is visible to every visitor. If these are "
                   "live, non-restricted credentials, they can be extracted and abused directly.",
            evidence=evidence_lines,
            remediation="Move secrets server-side; use short-lived, scope-restricted tokens for any "
                        "credential that must reach the browser; rotate anything confirmed exposed.",
            owasp="A02:2021 - Cryptographic Failures / CWE-798 Hardcoded Credentials",
        ))

    if localstorage_hit:
        findings.append(Finding(
            title="Authentication Tokens Possibly Stored in Browser localStorage",
            severity="LOW",
            category="Vibe-Coded App Risk",
            status="Inconclusive - needs manual follow-up",
            description="JavaScript was found calling localStorage.setItem with a key name "
                        "suggesting a token/session/JWT is being stored there (static pattern match "
                        "- confirm manually via browser devtools during an authenticated session).",
            impact="Any JavaScript running on the page - including malicious injected script via "
                   "XSS - can read localStorage directly. If confirmed, an XSS bug anywhere on the "
                   "site could be used to fully hijack a logged-in user's session.",
            evidence="Matched pattern: localStorage.setItem(\"...token...\", ...) in a JS bundle.",
            remediation="Store session/refresh tokens in an HttpOnly, Secure, SameSite cookie "
                        "instead of localStorage so client-side JS (and XSS) cannot read them.",
            owasp="A07:2021 - Identification and Authentication Failures",
        ))

    for map_url, size in source_maps_found:
        findings.append(Finding(
            title="Publicly Exposed Production Source Map",
            severity="LOW",
            category="Vibe-Coded App Risk",
            status="Confirmed",
            description=f"A source map ({size/1024:.1f} KB) is publicly accessible with no "
                        "authentication, mapping compiled code back to original source.",
            impact="Anyone can reconstruct the application's original source code - a detailed "
                   "blueprint of internal logic, API routes, and code structure that significantly "
                   "eases reconnaissance for further attacks.",
            evidence=f"GET {map_url} -> 200",
            remediation="Exclude .map files from production builds/deploys, or block them at the "
                        "web server level.",
            owasp="A05:2021 - Security Misconfiguration",
        ))


def check_directory_listing(session, base_url, findings: list, common_dirs=("uploads/", "images/", "assets/", "files/", "backup/")):
    for d in common_dirs:
        url = urljoin(base_url, d)
        resp = safe_get(session, url)
        if resp is None:
            continue
        if resp.status_code == 200 and any(m in resp.text for m in DIR_LISTING_MARKERS):
            findings.append(Finding(
                title="Directory Listing Enabled",
                severity="MEDIUM",
                category="OWASP A05",
                status="Confirmed",
                description=f"Directory listing is enabled for {url}, exposing the raw file listing "
                            "instead of a normal page or 403/404.",
                impact="Attackers can browse the full contents of the directory, potentially "
                       "discovering backup files, config files, or other unintended exposures.",
                evidence=f"GET {url} returned a directory index.",
                remediation="Disable directory indexing at the web server level "
                            "(e.g. `Options -Indexes` for Apache, `autoindex off;` for nginx).",
                owasp="A05:2021 - Security Misconfiguration",
            ))


def check_verbose_errors(session, base_url, findings: list):
    """Requests an intentionally-invalid path/param to see if the app leaks stack traces."""
    probe_url = base_url.rstrip("/") + "/%00/nonexistent-diagnostic-probe"
    resp = safe_get(session, probe_url, allow_redirects=False)
    if resp is None:
        return
    body = resp.text.lower()
    markers = ["traceback (most recent call last)", "stack trace", "at System.", "fatal error:",
               "warning: include", "django.db", "org.springframework", "unhandled exception",
               "internal server error</h1>\n<pre>"]
    if resp.status_code >= 500 and any(m.lower() in body for m in markers):
        findings.append(Finding(
            title="Verbose Error Messages / Stack Trace Disclosure",
            severity="MEDIUM",
            category="Vibe-Coded App Risk",
            status="Confirmed",
            description="An error response included a stack trace or framework debug output "
                        "instead of a generic error page.",
            impact="Stack traces routinely reveal file paths, library versions, and internal logic "
                   "that materially help an attacker plan further attacks.",
            evidence=f"GET {probe_url} -> HTTP {resp.status_code} with debug output in body.",
            remediation="Disable debug/development mode in production; return generic error pages "
                        "and log full details server-side only.",
            owasp="A05:2021 - Security Misconfiguration",
        ))


def check_open_redirect_params(session, base_url, findings: list,
                                param_names=("redirect", "url", "next", "return", "returnUrl", "continue")):
    """Safe check: sends an external target in common redirect params and inspects the
    Location header WITHOUT following it. Never actually navigates to the external site."""
    external_target = "https://example.com/websec-scanner-redirect-check"
    for param in param_names:
        test_url = f"{base_url.rstrip('/')}/?{param}={external_target}"
        resp = safe_get(session, test_url, allow_redirects=False)
        if resp is None:
            continue
        location = resp.headers.get("Location", "")
        if resp.status_code in (301, 302, 303, 307, 308) and "example.com/websec-scanner-redirect-check" in location:
            findings.append(Finding(
                title=f"Possible Open Redirect via '{param}' Parameter",
                severity="LOW",
                category="OWASP A01",
                status="Inconclusive - needs manual follow-up",
                description=f"Passing an external URL in the `{param}` query parameter produced a "
                            f"redirect pointing at that external destination.",
                impact="Commonly used in phishing: a link that looks legitimate (real domain, "
                       "trusted login page) but redirects the victim to an attacker's site.",
                evidence=f"GET {test_url} -> {resp.status_code} Location: {location}",
                remediation="Validate redirect targets against an allow-list of internal paths, or "
                            "require an indirection/confirmation step for external destinations.",
                owasp="A01:2021 - Broken Access Control",
            ))
            break  # one confirmed hit is enough evidence, avoid noisy duplicate findings
