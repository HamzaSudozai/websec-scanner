"""Pure (network-free) extraction of product/version evidence from HTTP headers and page HTML."""
import re
from dataclasses import dataclass

_BANNERS = [
    ("apache_httpd", "Apache HTTP Server", re.compile(r"\bApache/(\d+(?:\.\d+)+)", re.I)),
    ("nginx", "nginx", re.compile(r"\bnginx/(\d+(?:\.\d+)+)", re.I)),
    ("openssl", "OpenSSL", re.compile(r"\bOpenSSL/(\d+(?:\.\d+)+[a-z]{0,2})", re.I)),
    ("php", "PHP", re.compile(r"\bPHP/(\d+(?:\.\d+)+)", re.I)),
]
_WP_GENERATOR = re.compile(r"WordPress\s+(\d+(?:\.\d+)+)", re.I)


@dataclass
class Component:
    family: str      # key used by the CVE index
    product: str     # display name
    version: str
    source: str      # where the evidence came from
    raw: str         # the exact text matched


def parse_banner(value, source):
    found = []
    for family, product, rx in _BANNERS:
        m = rx.search(value or "")
        if m:
            found.append(Component(family, product, m.group(1), source, m.group(0)))
    return found


def wordpress_from_html(html_text):
    for m in re.finditer(r'<meta[^>]+name=["\']generator["\'][^>]*>', html_text or "", re.I):
        w = _WP_GENERATOR.search(m.group(0))
        if w:
            return w.group(1)
    return None


def extract_components(headers, html_text=""):
    """Components evidenced by Server / X-Powered-By headers and the WordPress generator meta tag. De-duplicated."""
    low = {k.lower(): v for k, v in dict(headers).items()}
    comps = []
    for hdr in ("server", "x-powered-by"):
        comps += parse_banner(low.get(hdr, ""), f"{hdr} header")
    wp = wordpress_from_html(html_text)
    if wp:
        comps.append(Component("wordpress", "WordPress", wp, "generator meta tag", f"WordPress {wp}"))
    seen, out = set(), []
    for c in comps:
        if (c.family, c.version) not in seen:
            seen.add((c.family, c.version))
            out.append(c)
    return out
