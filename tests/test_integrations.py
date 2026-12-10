import unittest
from unittest.mock import patch
from integrations import tool_status, run_nmap

class IntegrationTests(unittest.TestCase):
    def test_tool_status_has_optional_integrations(self):
        status = tool_status()
        self.assertEqual(set(status), {"nmap", "nuclei", "zap"})
        self.assertIn("available", status["nmap"])

    @patch("integrations.shutil.which", return_value=None)
    def test_missing_nmap_is_reported_not_crashed(self, _which):
        result = run_nmap("example.com", "203.0.113.10")
        self.assertEqual(result["status"], "not_installed")

    @patch("integrations._run")
    @patch("integrations.shutil.which", return_value="/usr/bin/nmap")
    def test_full_nmap_uses_full_port_range_when_explicit(self, _which, mocked_run):
        mocked_run.return_value=(0, "<nmaprun></nmaprun>", "")
        result=run_nmap("example.com", "203.0.113.10", full_scan=True)
        command=mocked_run.call_args.args[0]
        self.assertIn("-p-", command)
        self.assertEqual(result["status"], "completed")

if __name__ == "__main__":
    unittest.main()
