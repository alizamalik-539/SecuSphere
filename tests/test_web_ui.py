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
        self.assertIn("Passive Scan", response.text)
        self.assertIn("Authorized Active Scan", response.text)
        self.assertIn('id="active-profile"', response.text)
        self.assertIn('value="dvwa"', response.text)
        self.assertIn('value="nuclei"', response.text)
        self.assertIn('value="second_order"', response.text)
        self.assertIn('value="wpscan"', response.text)
        self.assertIn('id="authorization-confirmed"', response.text)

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
        self.assertIn("authorization_confirmed", response.text)
        self.assertIn("active_profile", response.text)
        self.assertIn("authorized_active", response.text)
        self.assertIn("ACTIVE_PROFILE_TARGETS", response.text)
        self.assertIn("127.0.0.1:4280/login.php", response.text)
        self.assertIn("127.0.0.1:9001/", response.text)
        self.assertIn("127.0.0.1:8081/wp-login.php", response.text)


if __name__ == "__main__":
    unittest.main()
