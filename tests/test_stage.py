import os, unittest
from tests.test_cvematch import make_db, cve
from checks_components import check_component_cves
from scanner import WebSecScanner


class FakeResp:
    def __init__(self, headers, text=""): self.headers, self.text = headers, text


class StageTests(unittest.TestCase):
    def setUp(self):
        self.db = make_db([cve("CVE-9", 1, 9.8)], [("CVE-9", "apache_httpd", "CNA", "2.4.0", 1, "2.4.60", 0, "affected", "")])

    def tearDown(self): os.remove(self.db)

    def run_stage(self, headers, text=""):
        import checks_components as cc
        orig = cc.safe_get
        cc.safe_get = lambda *a, **k: FakeResp(headers, text)
        try:
            out = []; check_component_cves(None, "http://x", out, self.db); return out
        finally: cc.safe_get = orig

    def test_candidate_finding_is_capped_and_inconclusive(self):
        f = self.run_stage({"Server": "Apache/2.4.59"})[0]
        self.assertEqual((f.severity, f.category), ("HIGH", "Component Vulnerability Candidates"))   # CVSS 9.8 capped at HIGH
        self.assertTrue(f.status.startswith("Inconclusive"))
        self.assertEqual(f.validation_status, "Likely"); self.assertEqual(f.details[0]["cve"], "CVE-9")
        self.assertIn("KEV", f.evidence); self.assertIn("backport", f.description)

    def test_no_match_is_not_reported_as_safe(self):
        f = self.run_stage({"Server": "Apache/2.4.61"})[0]
        self.assertEqual(f.severity, "INFO"); self.assertIn("NOT evidence", f.description)

    def test_stage_skipped_without_db(self):
        s = WebSecScanner("http://127.0.0.1:9"); self.assertIsNone(s.cve_db); s._stage_components()
        self.assertEqual(s.result.findings, [])


if __name__ == "__main__":
    unittest.main()
