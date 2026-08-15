"""
HTTP security header checks, CORS misconfiguration, and cookie flag checks.
Mirrors the header findings seen repeatedly across the CGW report
(HSTS, CSP, CORS, Permissions-Policy, Referrer-Policy, X-Frame-Options).
"""
from models import Finding
from http_client import safe_get


def check_security_headers(session, base_url, findings: list):
    resp = safe_get(session, base_url)
    if resp is None:
        findings.append(Finding(
            title="Target Unreachable",
            severity="INFO",
            category="Connectivity",
            status="Confirmed",
            description=f"Could not reach {base_url} over HTTP(S).",
            impact="No further HTTP-based checks could run.",
        ))
        return None

    headers = {k.lower(): v for k, v in resp.headers.items()}

    # --- HSTS ---
    hsts = headers.get("strict-transport-security")
    if base_url.startswith("https") and not hsts:
        findings.append(Finding(
            title="HTTP Strict Transport Security (HSTS) Not Enabled",
            severity="MEDIUM",
            category="Security Headers",
            status="Confirmed",
            description="The site does not send a Strict-Transport-Security header, so a user's "
                        "first connection can be sent over plain, unencrypted HTTP.",
            impact="An attacker positioned on the network (public Wi-Fi, a compromised router) can "
                   "intercept that first connection and strip encryption.",
            remediation='Send `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`.',
            owasp="A05:2021 - Security Misconfiguration",
        ))
    elif hsts:
        if "includesubdomains" not in hsts.lower():
            findings.append(Finding(
                title="HSTS Missing includeSubDomains",
                severity="LOW",
                category="Security Headers",
                status="Confirmed",
                description="HSTS is present but does not extend to subdomains.",
                impact="Any subdomain created now or later falls outside HSTS protection and could "
                       "be served over plain HTTP if misconfigured or DNS is manipulated.",
                evidence=f"Strict-Transport-Security: {hsts}",
                remediation="Add `includeSubDomains` to the HSTS header.",
                owasp="A05:2021 - Security Misconfiguration",
            ))
        try:
            max_age = int([p.split("=")[1] for p in hsts.split(";") if "max-age" in p][0].strip())
            if max_age < 31536000:
                findings.append(Finding(
                    title="HSTS Max-Age Below Recommended Duration",
                    severity="INFO",
                    category="Security Headers",
                    status="Confirmed",
                    description=f"HSTS max-age is set to {max_age} seconds "
                                 f"(~{max_age // 86400} days), below the recommended one year.",
                    impact="A returning visitor whose browser hasn't seen the site within that "
                           "window loses HSTS protection until the next HTTPS visit re-establishes it.",
                    evidence=f"Strict-Transport-Security: {hsts}",
                    remediation="Set max-age to at least 31536000 (one year).",
                    owasp="A05:2021 - Security Misconfiguration",
                ))
        except (IndexError, ValueError):
            pass

    # --- CSP ---
    csp = headers.get("content-security-policy")
    if not csp:
        findings.append(Finding(
            title="No Content Security Policy (CSP)",
            severity="INFO",
            category="Security Headers",
            status="Confirmed",
            description="The site does not send a Content-Security-Policy header.",
            impact="If any script-injection vulnerability is ever introduced, there is no "
                   "browser-level backstop to limit the damage it could do.",
            remediation="Define a CSP restricting script/style/frame sources to trusted origins.",
            owasp="A05:2021 - Security Misconfiguration",
        ))
    else:
        if "unsafe-inline" in csp or "unsafe-eval" in csp:
            findings.append(Finding(
                title="Permissive Content-Security-Policy (unsafe-inline / unsafe-eval)",
                severity="MEDIUM",
                category="Security Headers",
                status="Confirmed",
                description="The CSP allows 'unsafe-inline' and/or 'unsafe-eval', which "
                            "significantly weakens its protective value.",
                impact="If a script-injection vulnerability is found anywhere in the application, "
                       "this weaker policy would do little to contain it - worsening the impact of "
                       "any future XSS bug.",
                evidence=f"Content-Security-Policy: {csp[:300]}",
                remediation="Remove unsafe-inline/unsafe-eval; use nonces/hashes for required inline "
                            "scripts and refactor eval-dependent code.",
                owasp="A05:2021 - Security Misconfiguration",
            ))
        if "frame-ancestors" not in csp:
            xfo = headers.get("x-frame-options")
            findings.append(Finding(
                title="Missing frame-ancestors CSP Directive",
                severity="LOW" if xfo else "MEDIUM",
                category="Security Headers",
                status="Confirmed",
                description="CSP does not set frame-ancestors." + (
                    f" Mitigated by X-Frame-Options: {xfo}." if xfo else " No X-Frame-Options fallback either."
                ),
                impact="Without clickjacking protection, the site could be embedded in a hidden "
                       "iframe on an attacker's page to trick users into unintended actions.",
                remediation="Add `frame-ancestors 'self'` (or an explicit allow-list) to the CSP.",
                owasp="A05:2021 - Security Misconfiguration",
            ))

    # --- X-Content-Type-Options ---
    if not headers.get("x-content-type-options"):
        findings.append(Finding(
            title="Missing X-Content-Type-Options Header",
            severity="LOW",
            category="Security Headers",
            status="Confirmed",
            description="The site does not send `X-Content-Type-Options: nosniff`.",
            impact="Browsers may MIME-sniff responses, potentially executing content as a "
                   "different type than intended (e.g. treating an upload as HTML/JS).",
            remediation='Send `X-Content-Type-Options: nosniff` on all responses.',
            owasp="A05:2021 - Security Misconfiguration",
        ))

    # --- Permissions-Policy ---
    if not headers.get("permissions-policy"):
        findings.append(Finding(
            title="Missing Permissions-Policy Header",
            severity="INFO",
            category="Security Headers",
            status="Confirmed",
            description="No policy restricts which browser features (camera, microphone, "
                        "geolocation, etc.) pages may request.",
            impact="Embedded or injected content has more access to sensitive browser features "
                   "than necessary.",
            remediation="Define a Permissions-Policy restricting unused browser features.",
            owasp="A05:2021 - Security Misconfiguration",
        ))

    # --- Referrer-Policy ---
    if not headers.get("referrer-policy"):
        findings.append(Finding(
            title="Missing Referrer-Policy Header",
            severity="INFO",
            category="Security Headers",
            status="Confirmed",
            description="No policy limits how much of the visited URL is shared with other sites "
                        "via the Referer header on outbound links.",
            impact="Potentially sensitive URL information (search terms, internal paths, tokens in "
                   "query strings) can leak to third-party sites a visitor clicks through to.",
            remediation='Send `Referrer-Policy: strict-origin-when-cross-origin` (or stricter).',
            owasp="A05:2021 - Security Misconfiguration",
        ))

    # --- Server / X-Powered-By version disclosure ---
    for hdr in ("server", "x-powered-by"):
        val = headers.get(hdr)
        if val and any(c.isdigit() for c in val):
            findings.append(Finding(
                title=f"Version Disclosed via {hdr.title()} Header",
                severity="LOW",
                category="Information Disclosure",
                status="Confirmed",
                description=f"The `{hdr}` response header discloses specific software/version "
                            f"information: `{val}`.",
                impact="Advertising exact versions makes it trivial for an attacker to match the "
                       "software against known, public vulnerabilities.",
                evidence=f"{hdr}: {val}",
                remediation="Suppress or generalize this header at the web server/framework level.",
                owasp="A05:2021 - Security Misconfiguration",
            ))

    # --- Cookie flags ---
    set_cookie_headers = resp.raw.headers.get_all("Set-Cookie") if hasattr(resp.raw.headers, "get_all") else None
    if not set_cookie_headers:
        sc = resp.headers.get("Set-Cookie")
        set_cookie_headers = [sc] if sc else []
    for cookie in set_cookie_headers:
        missing = []
        low = cookie.lower()
        if "secure" not in low:
            missing.append("Secure")
        if "httponly" not in low:
            missing.append("HttpOnly")
        if "samesite" not in low:
            missing.append("SameSite")
        if missing:
            cookie_name = cookie.split("=")[0]
            findings.append(Finding(
                title=f"Cookie Missing {', '.join(missing)} Attribute(s)",
                severity="MEDIUM" if "HttpOnly" in missing or "Secure" in missing else "LOW",
                category="Security Headers",
                status="Confirmed",
                description=f"The cookie `{cookie_name}` is missing: {', '.join(missing)}.",
                impact="Missing Secure/HttpOnly/SameSite flags increase exposure to interception "
                       "over plain HTTP, theft via XSS, and cross-site request forgery respectively.",
                evidence=cookie[:200],
                remediation="Set Secure, HttpOnly, and SameSite=Lax/Strict on all session cookies.",
                owasp="A07:2021 - Identification and Authentication Failures",
            ))

    return resp


def check_cors(session, base_url, findings: list):
    """Sends a spoofed Origin header and checks whether it's reflected/credentials allowed."""
    fake_origin = "https://evil-attacker-test.example"
    resp = safe_get(session, base_url, headers={"Origin": fake_origin})
    if resp is None:
        return
    acao = resp.headers.get("Access-Control-Allow-Origin")
    acac = resp.headers.get("Access-Control-Allow-Credentials", "").lower()

    if acao == "*" and acac == "true":
        findings.append(Finding(
            title="Misconfigured CORS: Wildcard Origin with Credentials",
            severity="HIGH",
            category="OWASP A05",
            status="Confirmed",
            description="The server sends `Access-Control-Allow-Origin: *` together with "
                        "`Access-Control-Allow-Credentials: true`, which is an invalid and "
                        "dangerous combination (browsers should reject it, but implementations "
                        "and older clients vary).",
            impact="If reachable, this could allow any website to read authenticated responses "
                   "from a visitor's session.",
            evidence=f"ACAO: {acao}, ACAC: {acac}",
            remediation="Never combine wildcard origins with credentialed requests. Use an explicit "
                        "allow-list validated server-side.",
            owasp="A05:2021 - Security Misconfiguration",
        ))
    elif acao == fake_origin:
        findings.append(Finding(
            title="Misconfigured CORS: Arbitrary Origin Reflected",
            severity="MEDIUM",
            category="OWASP A05",
            status="Confirmed",
            description="The API reflects back whatever Origin header is sent, rather than only "
                        "trusting a specific, approved list of origins.",
            impact="Other websites can make browsers pull data from this API on a visitor's "
                   "behalf. Combined with any credential/session exposure, this widens the pool of "
                   "sites that could read data intended only for this application.",
            evidence=f"Sent Origin: {fake_origin} -> Access-Control-Allow-Origin: {acao}",
            remediation="Validate Origin against an explicit allow-list server-side instead of "
                        "reflecting the request header.",
            owasp="A05:2021 - Security Misconfiguration",
        ))
    elif acao == "*":
        findings.append(Finding(
            title="CORS Wildcard Origin Allowed",
            severity="LOW",
            category="OWASP A05",
            status="Confirmed",
            description="The server sends `Access-Control-Allow-Origin: *`.",
            impact="Low risk on its own for public/non-credentialed endpoints, but confirm no "
                   "sensitive or authenticated data is served from these routes.",
            evidence=f"ACAO: {acao}",
            remediation="Scope CORS to only the origins that legitimately need access.",
            owasp="A05:2021 - Security Misconfiguration",
        ))
