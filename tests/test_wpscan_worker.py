import unittest
from unittest.mock import Mock, patch

from vulnscanner.wpscan import (
    WPScanExecutionError,
    run_wpscan_worker,
)


class TestWPScanWorker(unittest.TestCase):
    @patch("vulnscanner.wpscan.requests.post")
    def test_worker_result_is_converted_to_findings(self, mock_post):
        response = Mock()
        response.status_code = 200
        response.json.return_value = {
            "status": "completed",
            "result": {
                "target_url": "http://wordpress/",
                "interesting_findings": [
                    {
                        "type": "readme",
                        "url": "http://wordpress/readme.html",
                        "found_by": "Direct Access",
                        "confidence": 100,
                        "interesting_entries": [],
                    }
                ],
                "main_theme": None,
                "plugins": {},
            },
        }
        mock_post.return_value = response

        findings = run_wpscan_worker(
            "http://worker.test/scan"
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(
            findings[0].title,
            "WordPress Readme Exposed",
        )

    @patch("vulnscanner.wpscan.requests.post")
    def test_worker_http_error_is_rejected(self, mock_post):
        response = Mock()
        response.status_code = 502
        response.json.return_value = {
            "error": "WPScan execution failed",
            "details": "scanner error",
        }
        response.text = ""
        mock_post.return_value = response

        with self.assertRaisesRegex(
            WPScanExecutionError,
            "scanner error",
        ):
            run_wpscan_worker(
                "http://worker.test/scan"
            )

    @patch("vulnscanner.wpscan.requests.post")
    def test_worker_missing_result_is_rejected(self, mock_post):
        response = Mock()
        response.status_code = 200
        response.json.return_value = {
            "status": "completed"
        }
        mock_post.return_value = response

        with self.assertRaisesRegex(
            WPScanExecutionError,
            "did not contain a result",
        ):
            run_wpscan_worker(
                "http://worker.test/scan"
            )


if __name__ == "__main__":
    unittest.main()
