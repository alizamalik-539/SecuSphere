import unittest
from unittest.mock import Mock, patch

from vulnscanner.models import ReconResult
from vulnscanner.scanner import ScanOptions, run_scan


class TestScannerEngine(unittest.TestCase):
    @patch("vulnscanner.scanner.count_risks")
    @patch("vulnscanner.scanner.apply_risk_scores")
    @patch("vulnscanner.scanner.check_http_metadata")
    @patch("vulnscanner.scanner.check_cookie_security")
    @patch("vulnscanner.scanner.check_security_headers")
    @patch("vulnscanner.scanner.collect_http_metadata")
    @patch("vulnscanner.scanner.collect_basic_recon")
    @patch("vulnscanner.scanner.fetch_url")
    def test_basic_passive_scan_returns_structured_result(
        self,
        mock_fetch_url,
        mock_collect_basic_recon,
        mock_collect_http_metadata,
        mock_check_security_headers,
        mock_check_cookie_security,
        mock_check_http_metadata,
        mock_apply_risk_scores,
        mock_count_risks,
    ):
        response = Mock()
        mock_fetch_url.return_value = response

        mock_collect_basic_recon.return_value = ReconResult(
            final_url="http://example.com/",
            status_code=200,
            scheme="http",
            hostname="example.com",
            port=80,
            path="/",
            query_params={},
            page_title="Example",
            links=[],
            forms=[],
        )

        mock_collect_http_metadata.return_value = {
            "server": "test",
            "content_type": "text/html",
            "content_length": "10",
            "redirects": [],
        }

        mock_check_security_headers.return_value = []
        mock_check_cookie_security.return_value = []
        mock_check_http_metadata.return_value = []
        mock_count_risks.return_value = {
            "Critical": 0,
            "High": 0,
            "Medium": 0,
            "Low": 0,
            "Informational": 0,
        }

        result = run_scan("http://example.com")

        self.assertEqual(result.target, "http://example.com")
        self.assertEqual(result.recon.hostname, "example.com")
        self.assertEqual(result.findings, [])
        self.assertEqual(result.risk_counts["High"], 0)
        mock_apply_risk_scores.assert_called_once_with([])

    @patch("vulnscanner.scanner.enumerate_directories")
    @patch("vulnscanner.scanner.count_risks")
    @patch("vulnscanner.scanner.apply_risk_scores")
    @patch("vulnscanner.scanner.check_http_metadata", return_value=[])
    @patch("vulnscanner.scanner.check_cookie_security", return_value=[])
    @patch("vulnscanner.scanner.check_security_headers", return_value=[])
    @patch(
        "vulnscanner.scanner.collect_http_metadata",
        return_value={},
    )
    @patch("vulnscanner.scanner.collect_basic_recon")
    @patch("vulnscanner.scanner.fetch_url")
    def test_enumeration_is_opt_in(
        self,
        mock_fetch_url,
        mock_collect_basic_recon,
        _mock_collect_http_metadata,
        _mock_check_security_headers,
        _mock_check_cookie_security,
        _mock_check_http_metadata,
        _mock_apply_risk_scores,
        mock_count_risks,
        mock_enumerate_directories,
    ):
        mock_fetch_url.return_value = Mock()
        mock_collect_basic_recon.return_value = ReconResult(
            final_url="http://example.com/",
            status_code=200,
            scheme="http",
            hostname="example.com",
            port=80,
            path="/",
            query_params={},
            page_title=None,
            links=[],
            forms=[],
        )
        mock_count_risks.return_value = {
            "Critical": 0,
            "High": 0,
            "Medium": 0,
            "Low": 0,
            "Informational": 0,
        }
        mock_enumerate_directories.return_value = []

        run_scan(
            "http://example.com",
            ScanOptions(enumerate=True),
        )

        mock_enumerate_directories.assert_called_once_with(
            "http://example.com/"
        )


if __name__ == "__main__":
    unittest.main()
