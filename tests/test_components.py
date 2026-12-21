import unittest
from components import parse_banner, wordpress_from_html, extract_components


class BannerParsing(unittest.TestCase):
    def test_apache_with_openssl(self):
        c = parse_banner("Apache/2.4.58 (Unix) OpenSSL/3.0.2", "server header")
        self.assertEqual([(x.family, x.version) for x in c], [("apache_httpd", "2.4.58"), ("openssl", "3.0.2")])

    def test_nginx_and_php(self):
        self.assertEqual(parse_banner("nginx/1.24.0 (Ubuntu)", "h")[0].version, "1.24.0")
        self.assertEqual(parse_banner("PHP/8.2.10-2ubuntu2", "h")[0].version, "8.2.10")

    def test_openssl_letter_suffix(self):
        self.assertEqual(parse_banner("Apache/2.4.57 OpenSSL/1.1.1w", "h")[1].version, "1.1.1w")

    def test_no_version_no_component(self):
        self.assertEqual(parse_banner("Apache", "h"), [])
        self.assertEqual(parse_banner("cloudflare", "h"), [])
        self.assertEqual(parse_banner("openresty/1.21.4.1", "h"), [])   # not nginx's own version number

    def test_wordpress_generator(self):
        html = '<html><head><meta name="generator" content="WordPress 6.5.2" /></head></html>'
        self.assertEqual(wordpress_from_html(html), "6.5.2")
        self.assertIsNone(wordpress_from_html("<html></html>"))

    def test_extract_dedupes_and_is_case_insensitive(self):
        comps = extract_components({"SERVER": "nginx/1.24.0", "X-Powered-By": "PHP/8.3.7"}, "")
        self.assertEqual(sorted((c.family, c.version) for c in comps), [("nginx", "1.24.0"), ("php", "8.3.7")])
        self.assertEqual(len(extract_components({"Server": "nginx/1.24.0", "X-Powered-By": "nginx/1.24.0"}, "")), 1)


if __name__ == "__main__":
    unittest.main()
