import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from vulnscanner.models import Finding, ReconResult
from vulnscanner.scanner import ScanResult
from vulnscanner.web_api import app


client = TestClient(app)


def build_result() -> ScanResult:
    return ScanResult(
        target="http://127.0.0.1:4280/login.php",
        recon=ReconResult(
            final_url="http://127.0.0.1:4280/login.php",
            status_code=200,
            scheme="http",
            hostname="127.0.0.1",
            port=4280,
            path="/login.php",
            query_params={},
            page_title="DVWA",
            links=[],
            forms=[],
        ),
        http_metadata={},
        findings=[],
        risk_counts={
            "Critical": 0,
            "High": 0,
            "Medium": 0,
            "Low": 0,
            "Informational": 0,
        },
    )


class TestWebActiveModes(unittest.TestCase):
    def test_active_mode_requires_authorization_confirmation(self):
        response = client.post(
            "/api/scans",
            json={
                "target": "http://127.0.0.1:4280/login.php",
                "mode": "authorized_active",
                "active_profile": "dvwa",
                "authorization_confirmed": False,
            },
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn(
            "authorization",
            response.json()["detail"].lower(),
        )

    def test_active_mode_requires_profile(self):
        response = client.post(
            "/api/scans",
            json={
                "target": "http://127.0.0.1:4280/login.php",
                "mode": "authorized_active",
                "authorization_confirmed": True,
            },
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn(
            "profile",
            response.json()["detail"].lower(),
        )

    def test_passive_mode_rejects_active_profile(self):
        response = client.post(
            "/api/scans",
            json={
                "target": "https://example.com",
                "mode": "passive",
                "active_profile": "dvwa",
                "authorization_confirmed": True,
            },
        )

        self.assertEqual(response.status_code, 400)

    def test_unknown_active_profile_is_rejected(self):
        response = client.post(
            "/api/scans",
            json={
                "target": "http://127.0.0.1:4280/login.php",
                "mode": "authorized_active",
                "active_profile": "unknown",
                "authorization_confirmed": True,
            },
        )

        self.assertEqual(response.status_code, 422)

    def test_dvwa_profile_rejects_wrong_port(self):
        response = client.post(
            "/api/scans",
            json={
                "target": "http://127.0.0.1:8081/wp-login.php",
                "mode": "authorized_active",
                "active_profile": "dvwa",
                "authorization_confirmed": True,
            },
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn("4280", response.json()["detail"])


    def test_nuclei_is_cli_only_in_web_mode(self):
        response = client.post(
            "/api/scans",
            json={
                "target": "http://127.0.0.1:4280/login.php",
                "mode": "authorized_active",
                "active_profile": "nuclei",
                "authorization_confirmed": True,
            },
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn(
            "cli-only",
            response.json()["detail"].lower(),
        )

    def test_wpscan_is_cli_only_in_web_mode(self):
        response = client.post(
            "/api/scans",
            json={
                "target": "http://127.0.0.1:8081/wp-login.php",
                "mode": "authorized_active",
                "active_profile": "wpscan",
                "authorization_confirmed": True,
            },
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn(
            "cli-only",
            response.json()["detail"].lower(),
        )

    @patch("vulnscanner.web_api.run_scan")
    @patch("vulnscanner.web_api.run_authorized_active_profile")
    def test_authorized_active_findings_are_merged_into_scan(
        self,
        mock_active,
        mock_run_scan,
    ):
        active_finding = Finding(
            title="Potential SQL Injection",
            url="http://127.0.0.1:4280/vulnerabilities/sqli/",
            severity="High",
            confidence="High",
            evidence="Controlled local-lab evidence",
            remediation="Use parameterized queries",
            cwe="CWE-89",
            category="Injection",
        )

        mock_active.return_value = [active_finding]
        mock_run_scan.return_value = build_result()

        response = client.post(
            "/api/scans",
            json={
                "target": "http://127.0.0.1:4280/login.php",
                "mode": "authorized_active",
                "active_profile": "dvwa",
                "authorization_confirmed": True,
            },
        )

        self.assertEqual(response.status_code, 200)

        body = response.json()
        self.assertEqual(body["mode"], "authorized_active")
        self.assertEqual(body["active_profile"], "dvwa")

        mock_active.assert_called_once_with(
            "http://127.0.0.1:4280/login.php",
            "dvwa",
        )

        args, kwargs = mock_run_scan.call_args
        self.assertEqual(
            args[1].extra_findings,
            [active_finding],
        )
        self.assertEqual(
            kwargs["fetcher"].__name__,
            "fetch_local_lab_url",
        )

    @patch("vulnscanner.web_api.run_scan")
    def test_passive_scan_keeps_public_fetcher(
        self,
        mock_run_scan,
    ):
        result = build_result()
        result.target = "https://example.com"
        result.recon.final_url = "https://example.com/"
        result.recon.hostname = "example.com"
        result.recon.scheme = "https"
        result.recon.port = 443

        mock_run_scan.return_value = result

        response = client.post(
            "/api/scans",
            json={
                "target": "https://example.com",
                "mode": "passive",
            },
        )

        self.assertEqual(response.status_code, 200)

        args, kwargs = mock_run_scan.call_args
        self.assertEqual(args[1].extra_findings, [])
        self.assertEqual(
            kwargs["fetcher"].__name__,
            "fetch_public_url",
        )


if __name__ == "__main__":
    unittest.main()
