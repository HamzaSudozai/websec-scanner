"""
Orchestrates all check modules against a single target and produces a ScanResult.
"""
import datetime
from urllib.parse import urlparse

from models import ScanResult, Finding
from http_client import build_session
import checks_tls
import checks_headers
import checks_content
import checks_owasp


class WebSecScanner:
    def __init__(self, target_url, timeout=10):
        if not target_url.startswith(("http://", "https://")):
            target_url = "https://" + target_url
        self.target_url = target_url.rstrip("/")
        self.hostname = urlparse(self.target_url).hostname
        self.timeout = timeout
        self.session = build_session(timeout=timeout)
        self.result = ScanResult(target=self.target_url)

    def run(self, verbose=False):
        self.result.started_at = datetime.datetime.utcnow().isoformat() + "Z"

        stages = [
            ("TLS certificate", self._stage_tls_cert),
            ("Legacy TLS protocols", self._stage_tls_legacy),
            ("CAA DNS record", self._stage_caa),
            ("Security headers", self._stage_headers),
            ("CORS configuration", self._stage_cors),
            ("Exposed sensitive paths", self._stage_exposed_paths),
            ("CMS / WordPress fingerprinting", self._stage_wordpress),
            ("JavaScript asset analysis (secrets, source maps, SRI)", self._stage_js),
            ("Directory listing", self._stage_dirlisting),
            ("Verbose error disclosure", self._stage_verbose_errors),
            ("Open redirect heuristic", self._stage_open_redirect),
            ("Reflected parameter heuristic", self._stage_reflection),
            ("Unsafe HTTP methods", self._stage_http_methods),
            ("robots.txt disclosure", self._stage_robots),
            ("CSRF token presence (static)", self._stage_csrf),
        ]

        for label, fn in stages:
            if verbose:
                print(f"[*] Running: {label} ...")
            try:
                fn()
            except Exception as e:
                self.result.errors.append(f"{label} stage failed: {e}")

        self.result.finished_at = datetime.datetime.utcnow().isoformat() + "Z"
        return self.result

    # ---- stages ----
    def _stage_tls_cert(self):
        if self.target_url.startswith("https://"):
            checks_tls.check_certificate(self.hostname, self.result.findings)

    def _stage_tls_legacy(self):
        if self.target_url.startswith("https://"):
            checks_tls.check_legacy_protocols(self.hostname, self.result.findings)

    def _stage_caa(self):
        checks_tls.check_caa_record(self.hostname, self.result.findings)

    def _stage_headers(self):
        checks_headers.check_security_headers(self.session, self.target_url, self.result.findings)

    def _stage_cors(self):
        checks_headers.check_cors(self.session, self.target_url, self.result.findings)

    def _stage_exposed_paths(self):
        checks_content.check_exposed_paths(self.session, self.target_url, self.result.findings)

    def _stage_wordpress(self):
        checks_content.check_wordpress(self.session, self.target_url, self.result.findings)

    def _stage_js(self):
        checks_content.check_js_assets(self.session, self.target_url, self.result.findings)

    def _stage_dirlisting(self):
        checks_content.check_directory_listing(self.session, self.target_url, self.result.findings)

    def _stage_verbose_errors(self):
        checks_content.check_verbose_errors(self.session, self.target_url, self.result.findings)

    def _stage_open_redirect(self):
        checks_content.check_open_redirect_params(self.session, self.target_url, self.result.findings)

    def _stage_reflection(self):
        checks_owasp.check_reflected_xss_heuristic(self.session, self.target_url, self.result.findings)

    def _stage_http_methods(self):
        checks_owasp.check_http_methods(self.session, self.target_url, self.result.findings)

    def _stage_robots(self):
        checks_owasp.check_robots_and_sensitive_disclosure(self.session, self.target_url, self.result.findings)

    def _stage_csrf(self):
        checks_owasp.check_forms_missing_csrf_token(self.session, self.target_url, self.result.findings)
