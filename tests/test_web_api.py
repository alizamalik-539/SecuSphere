import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from vulnscanner.http_client import HttpClientError
from vulnscanner.models import Finding, ReconResult
from vulnscanner.scanner import ScanResult
from vulnscanner.web_api import app


client = TestClient(app)


def build_result() -> ScanResult:
    finding = Finding(
        title="Missing Content-Security-Policy",
        url="https://example.com/",
        severity="Medium",
        confidence="High",
        evidence="Header is missing",
        remediation="Add a Content-Security-Policy header",
        cwe="CWE-693",
        category="Security Headers",
        risk_score=6.0,
        risk_label="Medium",
    )

    recon = ReconResult(
        final_url="https://example.com/",
        status_code=200,
        scheme="https",
        hostname="example.com",
        port=443,
        path="/",
        query_params={},
        page_title="Example",
        links=[],
        forms=[],
    )

    return ScanResult(
        target="https://example.com",
        recon=recon,
        http_metadata={},
        findings=[finding],
        risk_counts={
            "Critical": 0,
            "High": 0,
            "Medium": 1,
            "Low": 0,
            "Informational": 0,
        },
    )


class TestWebApi(unittest.TestCase):

    def test_health(self):
        response = client.get("/health")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {"status": "ok"},
        )

    @patch("vulnscanner.web_api.run_scan")
    def test_scan_returns_structured_result(
        self,
        mock_run_scan,
    ):
        mock_run_scan.return_value = build_result()

        response = client.post(
            "/api/scans",
            json={
                "target": "https://example.com",
            },
        )

        self.assertEqual(response.status_code, 200)

        body = response.json()

        self.assertEqual(body["status"], "completed")
        self.assertEqual(body["summary"]["total"], 1)
        self.assertEqual(body["summary"]["Medium"], 1)
        self.assertEqual(
            body["recon"]["hostname"],
            "example.com",
        )
        self.assertEqual(
            body["findings"][0]["risk_label"],
            "Medium",
        )

        args, kwargs = mock_run_scan.call_args

        self.assertEqual(
            args[0],
            "https://example.com",
        )
        self.assertFalse(args[1].enumerate)
        self.assertFalse(args[1].ai)
        self.assertEqual(
            kwargs["fetcher"].__name__,
            "fetch_public_url",
        )

    @patch("vulnscanner.web_api.run_scan")
    def test_invalid_target_returns_400(
        self,
        mock_run_scan,
    ):
        mock_run_scan.side_effect = ValueError(
            "Private target blocked"
        )

        response = client.post(
            "/api/scans",
            json={
                "target": "http://127.0.0.1",
            },
        )

        self.assertEqual(response.status_code, 400)

    @patch("vulnscanner.web_api.run_scan")
    def test_unreachable_target_returns_502(
        self,
        mock_run_scan,
    ):
        mock_run_scan.side_effect = HttpClientError(
            "Unable to reach target"
        )

        response = client.post(
            "/api/scans",
            json={
                "target": "https://example.com",
            },
        )

        self.assertEqual(response.status_code, 502)


if __name__ == "__main__":
    unittest.main()
