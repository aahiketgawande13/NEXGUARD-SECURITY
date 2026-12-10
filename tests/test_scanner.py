import unittest
from unittest.mock import patch
from scanner import normalize_target, validate_target_url, ScanError, _advanced_safe_audit

class ScannerSafetyTests(unittest.TestCase):
    def test_adds_https_when_scheme_missing(self):
        self.assertEqual(normalize_target('example.com'), 'https://example.com')

    def test_rejects_unsupported_scheme(self):
        with self.assertRaises(ScanError):
            normalize_target('ftp://example.com')

    def test_rejects_embedded_credentials(self):
        with self.assertRaises(ScanError):
            normalize_target('https://user:pass@example.com')

    def test_rejects_unapproved_port(self):
        with self.assertRaises(ScanError):
            normalize_target('https://example.com:4444')

    @patch('scanner.socket.getaddrinfo')
    def test_blocks_private_destination(self, mocked_dns):
        mocked_dns.return_value=[(2,1,6,'',('127.0.0.1',443))]
        with self.assertRaises(ScanError):
            validate_target_url('https://example.com')

    @patch('scanner.socket.getaddrinfo')
    def test_blocks_cross_host(self, mocked_dns):
        with self.assertRaises(ScanError):
            validate_target_url('https://other.example/', expected_host='example.com')
        mocked_dns.assert_not_called()

    def test_advanced_triage_reports_candidates_without_active_payloads(self):
        findings=[]
        audit=_advanced_safe_audit(
            'https://example.com', 'example.com',
            {'https://example.com/items?id=42&callback=https%3A%2F%2Fexample.org'},
            [{'method':'POST','password':False}],
            {'https://example.com/admin','https://example.com/api/orders/123','https://example.com/soap.xml'},
            findings, {}, {'Via':'proxy/1.0','X-RateLimit-Limit':'10'})
        self.assertIn('callback', audit['ssrf']['candidates'])
        self.assertEqual(audit['stored_xss']['candidate_forms'], 1)
        self.assertTrue(audit['xxe']['candidates'])
        self.assertTrue(audit['rce']['candidates'])
        self.assertFalse(audit['blind_sqli']['tested'])
        self.assertFalse(audit['stored_xss']['tested'])

    @patch('scanner._request')
    @patch('scanner.validate_target_url')
    def test_privileged_route_check_is_read_only_and_does_not_store_cookie(self, validate, req):
        class Response:
            status_code=200
        req.return_value=Response()
        findings=[]
        audit=_advanced_safe_audit('https://example.com','example.com',set(),[],set(),findings,
            {'low_priv_cookie':'sid=temporary-test','privileged_url':'https://example.com/admin',
             'access_test_authorized':True,'request_budget':5})
        self.assertTrue(audit['privilege_escalation']['tested'])
        self.assertEqual(audit['privilege_escalation']['status'],'potential_access_control_issue')
        self.assertNotIn('temporary-test', str(audit))
        self.assertTrue(any('restricted route' in f['title'] for f in findings))

if __name__ == '__main__':
    unittest.main()
