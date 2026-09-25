import unittest

from fastapi.testclient import TestClient

from vulnscanner.web_api import app


client = TestClient(app)


class TestWebUi(unittest.TestCase):
    def test_home_serves_dashboard(self):
        response = client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertIn(
            "AI Web Vulnerability Scanner",
            response.text,
        )
        self.assertIn(
            "Scan Website",
            response.text,
        )

    def test_stylesheet_is_served(self):
        response = client.get("/static/app.css")

        self.assertEqual(response.status_code, 200)
        self.assertIn(".summary-grid", response.text)

    def test_javascript_is_served(self):
        response = client.get("/static/app.js")

        self.assertEqual(response.status_code, 200)
        self.assertIn('fetch("/api/scans"', response.text)
        self.assertIn("finding.owasp_top10", response.text)
        self.assertIn("OWASP ${finding.owasp_top10}", response.text)


if __name__ == "__main__":
    unittest.main()
