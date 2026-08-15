"""
TLS/SSL checks: certificate expiry, weak protocol versions, CAA DNS record.

Note: for a thorough cipher-suite audit (forward secrecy, CBC/RC4 detection,
Lucky Thirteen-style weaknesses etc.) a dedicated tool like `testssl.sh` or
`sslyze` will do a much more complete job than raw ssl/socket calls. This
module gives a reasonable first pass: cert expiry + legacy protocol support.
"""
import datetime
import socket
import ssl
import subprocess
from urllib.parse import urlparse

from models import Finding

LEGACY_PROTOCOLS = [
    ("TLSv1", ssl.TLSVersion.TLSv1 if hasattr(ssl.TLSVersion, "TLSv1") else None),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1 if hasattr(ssl.TLSVersion, "TLSv1_1") else None),
]


def _get_cert(hostname, port=443, timeout=8):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((hostname, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
            return ssock.getpeercert()


def check_certificate(hostname, findings: list, port=443):
    try:
        cert = _get_cert(hostname, port)
    except Exception as e:
        findings.append(Finding(
            title="TLS Certificate Could Not Be Retrieved",
            severity="INFO",
            category="TLS/SSL",
            status="Inconclusive - needs manual follow-up",
            description=f"Could not establish a TLS connection to {hostname}:{port} to inspect the certificate.",
            impact="Unknown - may indicate the port is closed, filtered, or non-HTTPS.",
            evidence=str(e),
            remediation="Verify manually with `openssl s_client -connect {}:{}`.".format(hostname, port),
        ))
        return

    not_after = cert.get("notAfter")
    if not_after:
        try:
            expiry = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            days_left = (expiry - datetime.datetime.utcnow()).days
            if days_left < 0:
                findings.append(Finding(
                    title="Expired TLS Certificate",
                    severity="HIGH",
                    category="TLS/SSL",
                    status="Confirmed",
                    description=f"The certificate for {hostname} expired on {expiry.date()} "
                                 f"({abs(days_left)} days ago).",
                    impact="Browsers show hard security warnings and encrypted connections may fail "
                           "outright, effectively taking the site offline for most visitors. Any "
                           "data sent to/from this host no longer has a valid trust guarantee.",
                    evidence=f"notAfter={not_after}",
                    remediation="Renew and deploy a valid certificate immediately. Automate renewal "
                                "(e.g. Let's Encrypt + certbot/ACME) to prevent recurrence.",
                    owasp="A02:2021 - Cryptographic Failures",
                ))
            elif days_left < 30:
                findings.append(Finding(
                    title="TLS Certificate Nearing Expiration",
                    severity="MEDIUM",
                    category="TLS/SSL",
                    status="Confirmed",
                    description=f"The certificate for {hostname} expires on {expiry.date()} "
                                 f"({days_left} days from now).",
                    impact="If it lapses, browsers will show hard security warnings and encrypted "
                           "connections will fail until renewed.",
                    evidence=f"notAfter={not_after}",
                    remediation="Renew the certificate and set up automated renewal / expiry alerting.",
                    owasp="A02:2021 - Cryptographic Failures",
                ))
        except ValueError:
            pass

    # Wildcard / subject check is informational context, not a finding by itself.


def check_legacy_protocols(hostname, findings: list, port=443, timeout=6):
    for name, version in LEGACY_PROTOCOLS:
        if version is None:
            continue
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = version
            ctx.maximum_version = version
            with socket.create_connection((hostname, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    negotiated = ssock.version()
            findings.append(Finding(
                title=f"Outdated TLS Protocol Accepted ({negotiated})",
                severity="MEDIUM",
                category="TLS/SSL",
                status="Confirmed",
                description=f"The server accepted a connection using {negotiated}, a deprecated "
                             "protocol version with known weaknesses.",
                impact="Connections forced down to a legacy protocol are more vulnerable to "
                       "interception and tampering, undermining the guarantees TLS is meant to provide.",
                evidence=f"Handshake succeeded while pinned to {name}.",
                remediation="Disable TLS 1.0 and 1.1 on the server; require TLS 1.2 or 1.3 only.",
                owasp="A02:2021 - Cryptographic Failures",
            ))
        except Exception:
            # Good outcome - the legacy protocol was rejected.
            continue


def check_caa_record(hostname, findings: list):
    """Best-effort CAA lookup using `dig` if available, otherwise skipped."""
    try:
        result = subprocess.run(
            ["dig", "+short", "CAA", hostname],
            capture_output=True, text=True, timeout=6
        )
        output = result.stdout.strip()
        if not output:
            findings.append(Finding(
                title="No CAA DNS Record Configured",
                severity="INFO",
                category="TLS/SSL",
                status="Confirmed",
                description=f"No CAA record restricts which certificate authorities may issue "
                             f"certificates for {hostname}.",
                impact="A wider range of certificate authorities could technically be tricked or "
                       "compromised into mis-issuing a certificate for the domain.",
                remediation="Add a CAA DNS record restricting issuance to your chosen CA(s), e.g. "
                            '`example.com. CAA 0 issue "letsencrypt.org"`.',
                owasp="A05:2021 - Security Misconfiguration",
            ))
    except (FileNotFoundError, subprocess.TimeoutExpired):
        # dig not available in this environment - not a finding, just skip silently.
        pass
