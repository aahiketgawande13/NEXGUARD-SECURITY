import unittest
from cve_sync import _extract

class CVEExtractTests(unittest.TestCase):
    def test_extracts_description_cvss_cwe_and_products(self):
        item={"cve":{"id":"CVE-2026-12345","sourceIdentifier":"nvd@example.test","published":"2026-01-01T00:00:00.000","lastModified":"2026-01-02T00:00:00.000","descriptions":[{"lang":"en","value":"Example vulnerability"}],"metrics":{"cvssMetricV31":[{"cvssData":{"version":"3.1","baseScore":8.8},"baseSeverity":"HIGH"}]},"weaknesses":[{"description":[{"lang":"en","value":"CWE-79"}]}],"configurations":[{"nodes":[{"cpeMatch":[{"criteria":"cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*"}]}]}],"references":[{"url":"https://example.test/advisory"}]}}
        row=_extract(item)
        self.assertEqual(row[0],"CVE-2026-12345")
        self.assertEqual(row[4],"Example vulnerability")
        self.assertEqual(row[5],"HIGH")
        self.assertEqual(row[6],8.8)
        self.assertIn("CWE-79",row[8])
        self.assertIn("vendor:product",row[9])
        self.assertIn("https://example.test/advisory",row[10])

    def test_unknown_score_is_supported(self):
        row=_extract({"cve":{"id":"CVE-2026-99999","descriptions":[]}})
        self.assertEqual(row[0],"CVE-2026-99999")
        self.assertEqual(row[5],"UNKNOWN")
        self.assertIsNone(row[6])

if __name__=="__main__": unittest.main()
