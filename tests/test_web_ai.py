import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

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
        category="Security Headers",
        risk_score=6.0,
        risk_label="Medium",
        ai_explanation="The policy is missing.",
        ai_potential_impact="Browser-side protections are reduced.",
        ai_recommended_remediation="Deploy a restrictive policy and test it.",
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
        ai_enriched_count=1,
        ai_errors=[],
    )


class TestWebAi(unittest.TestCase):
    @patch("vulnscanner.web_api.run_scan")
    def test_ai_enabled_is_forwarded_to_scanner(self, mock_run_scan):
        mock_run_scan.return_value = build_result()

        response = client.post(
            "/api/scans",
            json={
                "target": "https://example.com",
                "ai": True,
            },
        )

        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertTrue(body["ai"]["enabled"])
        self.assertEqual(body["ai"]["enriched"], 1)
        self.assertEqual(body["ai"]["errors"], [])
        self.assertEqual(
            body["findings"][0]["ai_explanation"],
            "The policy is missing.",
        )

        args, _kwargs = mock_run_scan.call_args
        self.assertTrue(args[1].ai)

    @patch("vulnscanner.web_api.run_scan")
    def test_ai_defaults_to_disabled(self, mock_run_scan):
        result = build_result()
        result.ai_enriched_count = 0
        result.findings[0].ai_explanation = None
        result.findings[0].ai_potential_impact = None
        result.findings[0].ai_recommended_remediation = None
        mock_run_scan.return_value = result

        response = client.post(
            "/api/scans",
            json={"target": "https://example.com"},
        )

        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertFalse(body["ai"]["enabled"])

        args, _kwargs = mock_run_scan.call_args
        self.assertFalse(args[1].ai)


if __name__ == "__main__":
    unittest.main()
