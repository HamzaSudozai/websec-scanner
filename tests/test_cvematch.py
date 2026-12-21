import os, sqlite3, tempfile, unittest
from cvematch import match, index_info
from cvematch.versions import cmp, branch

SCHEMA = """CREATE TABLE cves(cve_id TEXT PRIMARY KEY, published TEXT, assigner TEXT, nvd_status TEXT, kev INT, cwe TEXT, cwe_source TEXT,
 cvss_version TEXT, cvss_vector TEXT, cvss_score REAL, cvss_source TEXT, title TEXT, description TEXT);
CREATE TABLE ranges(cve_id TEXT, family TEXT, source TEXT, lo TEXT, lo_inc INT, hi TEXT, hi_inc INT, status TEXT, basis TEXT);"""


def make_db(cves, ranges):
    fd, path = tempfile.mkstemp(suffix=".db"); os.close(fd)
    con = sqlite3.connect(path); con.executescript(SCHEMA)
    for c in cves: con.execute("INSERT INTO cves VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", c)
    for r in ranges: con.execute("INSERT INTO ranges VALUES(?,?,?,?,?,?,?,?,?)", r)
    con.commit(); con.close()
    return path


def cve(cid, kev=0, score=7.5):
    return (cid, "2026-01-01", "x", "Analyzed", kev, "CWE-79", "CNA", "3.1", "AV:N", score, "CNA", "t", "d")


class Versions(unittest.TestCase):
    def test_order(self):
        self.assertEqual(cmp("2.4.7", "2.4.10"), -1)
        self.assertEqual(cmp("1.1.1w", "1.1.1"), 1)
        self.assertEqual(cmp("8.1.0rc1", "8.1.0"), -1)
        self.assertEqual(branch("3.0.2"), (3, 0))


class Matching(unittest.TestCase):
    def tearDown(self):
        for p in getattr(self, "paths", []): os.remove(p)

    def db(self, cves, ranges):
        p = make_db(cves, ranges); self.paths = getattr(self, "paths", []) + [p]; return p

    def test_agree_is_likely_and_boundaries(self):
        p = self.db([cve("CVE-1")], [("CVE-1", "apache_httpd", s, "2.4.0", 1, "2.4.60", 0, "affected", "") for s in ("NVD", "CNA")])
        r = match(p, "apache_httpd", "2.4.59")
        self.assertEqual((r[0]["label"], r[0]["status"], r[0]["conflict"]), ("Observed", "Likely", False))
        self.assertEqual(match(p, "apache_httpd", "2.4.60"), [])          # fixed version
        self.assertEqual(match(p, "apache_httpd", "2.3.9"), [])           # below range
        self.assertEqual(match(p, "nginx", "2.4.59"), [])                 # other product

    def test_conflict_is_unconfirmed_not_dropped(self):
        p = self.db([cve("CVE-2")], [("CVE-2", "openssl", "NVD", "3.0.0", 1, "3.0.18", 0, "affected", ""),
                                     ("CVE-2", "openssl", "CNA", "3.0.16", 1, "3.0.18", 0, "affected", "")])
        r = match(p, "openssl", "3.0.2")
        self.assertEqual((r[0]["status"], r[0]["conflict"]), ("Unconfirmed", True))

    def test_cna_silence_is_not_denial(self):
        # CNA lists only 8.x; NVD covers 7.4. A banner of 7.4.33 must stay a clean Likely match.
        p = self.db([cve("CVE-3")], [("CVE-3", "php", "NVD", "7.4.15", 1, "7.4.33", 1, "affected", ""),
                                     ("CVE-3", "php", "CNA", "8.1.0", 1, "8.1.29", 0, "affected", "")])
        r = match(p, "php", "7.4.33")
        self.assertEqual((r[0]["status"], r[0]["conflict"]), ("Likely", False))

    def test_inferred_excluded_by_default(self):
        p = self.db([cve("CVE-4")], [("CVE-4", "php", "DESC", None, 1, "8.5.13", 0, "affected", "description")])
        self.assertEqual(match(p, "php", "8.2.10"), [])
        r = match(p, "php", "8.2.10", include_inferred=True)
        self.assertEqual((r[0]["label"], r[0]["status"]), ("Inferred", "Unconfirmed"))

    def test_kev_first_then_score(self):
        p = self.db([cve("CVE-A", 0, 9.8), cve("CVE-B", 1, 5.0), cve("CVE-C", 0, 7.0)],
                    [(c, "nginx", "CNA", "1.0.0", 1, "2.0.0", 0, "affected", "") for c in ("CVE-A", "CVE-B", "CVE-C")])
        self.assertEqual([x["cve"] for x in match(p, "nginx", "1.5.0")], ["CVE-B", "CVE-A", "CVE-C"])

    def test_index_info(self):
        p = self.db([cve("CVE-1")], [])
        self.assertEqual(index_info(p), (1, "2026-01-01", "2026-01-01"))


if __name__ == "__main__":
    unittest.main()
