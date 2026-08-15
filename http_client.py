"""
Shared HTTP client configuration: sane timeouts, limited retries,
a real-looking (but honest) User-Agent, and no automatic redirect
following where we specifically need to inspect the first response.
"""
import requests
import urllib3
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

# We intentionally scan with verify=False (many targets have expired/self-signed
# certs, which is itself one of the things we're checking for) - suppress the
# resulting noisy per-request warning rather than spamming the terminal.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

DEFAULT_UA = "WebSecScanner/1.0 (+authorized-security-assessment)"


def build_session(timeout=10, verify=False):
    session = requests.Session()
    retries = Retry(
        total=2,
        backoff_factor=0.5,
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["GET", "HEAD", "OPTIONS"],
    )
    adapter = HTTPAdapter(max_retries=retries)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    session.headers.update({"User-Agent": DEFAULT_UA})
    session.verify = verify
    session.request_timeout = timeout
    return session


def safe_get(session, url, timeout=10, allow_redirects=True, headers=None, **kwargs):
    try:
        return session.get(
            url, timeout=timeout, allow_redirects=allow_redirects,
            headers=headers, **kwargs
        )
    except requests.exceptions.RequestException:
        return None
