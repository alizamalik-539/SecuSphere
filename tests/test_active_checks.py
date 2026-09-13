import unittest

from vulnscanner.checks.sqli import check_dvwa_sqli
from vulnscanner.checks.xss import check_dvwa_reflected_xss


class FakeResponse:

    def __init__(self, text):
        self.text = text


class FakeSQLiClient:

    def __init__(self, vulnerable=True):
        self.vulnerable = vulnerable

    def get(self, url, params=None):
        if params["id"] == "1":
            return FakeResponse(
                "Normal application response"
            )

        if self.vulnerable:
            return FakeResponse(
                "You have an error in your SQL syntax"
            )

        return FakeResponse(
            "Normal application response"
        )


class FakeXSSClient:

    def __init__(self, vulnerable=True):
        self.vulnerable = vulnerable

    def get(self, url, params=None):
        value = params["name"]

        if "<script>" in value:
            if self.vulnerable:
                return FakeResponse(value)

            return FakeResponse(
                "Encoded or filtered response"
            )

        return FakeResponse(value)


class TestActiveChecks(unittest.TestCase):

    def test_sqli_detects_database_error(self):
        findings = check_dvwa_sqli(
            FakeSQLiClient(vulnerable=True),
            "http://127.0.0.1:4280",
        )

        self.assertEqual(
            len(findings),
            1,
        )
        self.assertEqual(
            findings[0].title,
            "Potential SQL Injection",
        )
        self.assertEqual(
            findings[0].cwe,
            "CWE-89",
        )
        self.assertEqual(
            findings[0].parameter,
            "id",
        )

    def test_sqli_returns_no_finding_without_marker(self):
        findings = check_dvwa_sqli(
            FakeSQLiClient(vulnerable=False),
            "http://127.0.0.1:4280",
        )

        self.assertEqual(
            findings,
            [],
        )

    def test_xss_detects_raw_reflection(self):
        findings = check_dvwa_reflected_xss(
            FakeXSSClient(vulnerable=True),
            "http://127.0.0.1:4280",
        )

        self.assertEqual(
            len(findings),
            1,
        )
        self.assertEqual(
            findings[0].title,
            "Potential Reflected XSS",
        )
        self.assertEqual(
            findings[0].cwe,
            "CWE-79",
        )
        self.assertEqual(
            findings[0].parameter,
            "name",
        )

    def test_xss_returns_no_finding_without_raw_reflection(self):
        findings = check_dvwa_reflected_xss(
            FakeXSSClient(vulnerable=False),
            "http://127.0.0.1:4280",
        )

        self.assertEqual(
            findings,
            [],
        )


if __name__ == "__main__":
    unittest.main()
