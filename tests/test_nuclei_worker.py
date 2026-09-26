import unittest
from unittest.mock import Mock, patch

from vulnscanner.nuclei import (
    NucleiExecutionError,
    run_nuclei_worker,
)


class TestNucleiWorker(unittest.TestCase):
    @patch("vulnscanner.nuclei.requests.post")
    def test_worker_results_are_converted_to_findings(self, mock_post):
        response = Mock()
        response.status_code = 200
        response.json.return_value = {
            "status": "completed",
            "target": "http://dvwa-dvwa-1/",
            "results": [
                {
                    "template-id": "robots-txt-endpoint",
                    "template-url": "https://example.test/template",
                    "info": {
                        "name": "robots.txt endpoint prober",
                        "severity": "info",
                        "classification": {},
                    },
                    "url": "http://dvwa-dvwa-1/",
                    "matched-at": "http://dvwa-dvwa-1/robots.txt",
                }
            ],
        }
        mock_post.return_value = response

        findings = run_nuclei_worker(
            "http://worker.test/scan"
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(
            findings[0].title,
            "robots.txt endpoint prober",
        )
        self.assertEqual(
            findings[0].category,
            "Nuclei",
        )

    @patch("vulnscanner.nuclei.requests.post")
    def test_worker_http_error_is_rejected(self, mock_post):
        response = Mock()
        response.status_code = 502
        response.json.return_value = {
            "error": "Nuclei execution failed",
            "details": "scanner error",
        }
        response.text = ""
        mock_post.return_value = response

        with self.assertRaisesRegex(
            NucleiExecutionError,
            "scanner error",
        ):
            run_nuclei_worker(
                "http://worker.test/scan"
            )

    @patch("vulnscanner.nuclei.requests.post")
    def test_worker_missing_results_is_rejected(self, mock_post):
        response = Mock()
        response.status_code = 200
        response.json.return_value = {
            "status": "completed"
        }
        mock_post.return_value = response

        with self.assertRaisesRegex(
            NucleiExecutionError,
            "did not contain results",
        ):
            run_nuclei_worker(
                "http://worker.test/scan"
            )


if __name__ == "__main__":
    unittest.main()
