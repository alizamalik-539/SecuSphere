import unittest

from vulnscanner.checks.cookies import check_cookie_security
from vulnscanner.checks.security_headers import check_security_headers


BASE_HEADERS = {
    "Content-Security-Policy": "default-src 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=()",
}


class FakeRawHeaders:

    def __init__(self, set_cookie_headers=None):
        self.set_cookie_headers = (
            set_cookie_headers or []
        )

    def getlist(self, name):
        if name.lower() == "set-cookie":
            return self.set_cookie_headers

        return []


class FakeRaw:

    def __init__(self, set_cookie_headers=None):
        self.headers = FakeRawHeaders(
            set_cookie_headers
        )


class FakeResponse:

    def __init__(
        self,
        url,
        headers=None,
        set_cookie_headers=None,
    ):
        self.url = url
        self.headers = headers or {}
        self.raw = FakeRaw(
            set_cookie_headers
        )


class TestHttpSecurityChecks(unittest.TestCase):

    def test_missing_http_security_headers(self):
        response = FakeResponse(
            "http://example.test"
        )

        findings = check_security_headers(
            response
        )

        self.assertEqual(
            len(findings),
            5,
        )

        titles = {
            finding.title
            for finding in findings
        }

        self.assertNotIn(
            "Missing Security Header: "
            "Strict-Transport-Security",
            titles,
        )

    def test_present_http_security_headers(self):
        response = FakeResponse(
            "http://example.test",
            headers=dict(BASE_HEADERS),
        )

        findings = check_security_headers(
            response
        )

        self.assertEqual(
            findings,
            [],
        )

    def test_https_requires_hsts(self):
        response = FakeResponse(
            "https://example.test",
            headers=dict(BASE_HEADERS),
        )

        findings = check_security_headers(
            response
        )

        self.assertEqual(
            len(findings),
            1,
        )

        self.assertEqual(
            findings[0].title,
            "Missing Security Header: "
            "Strict-Transport-Security",
        )

    def test_insecure_cookie_produces_three_findings(self):
        response = FakeResponse(
            "http://example.test",
            set_cookie_headers=[
                "PHPSESSID=abc123; Path=/"
            ],
        )

        findings = check_cookie_security(
            response
        )

        titles = {
            finding.title
            for finding in findings
        }

        self.assertEqual(
            len(findings),
            3,
        )

        self.assertIn(
            "Cookie Missing HttpOnly: PHPSESSID",
            titles,
        )
        self.assertIn(
            "Cookie Missing Secure: PHPSESSID",
            titles,
        )
        self.assertIn(
            "Cookie Missing SameSite: PHPSESSID",
            titles,
        )

    def test_duplicate_cookie_headers_are_deduplicated(self):
        response = FakeResponse(
            "http://example.test",
            set_cookie_headers=[
                (
                    "PHPSESSID=abc123; Path=/; "
                    "HttpOnly; SameSite=Strict"
                ),
                (
                    "PHPSESSID=def456; Path=/; "
                    "HttpOnly; SameSite=Strict"
                ),
            ],
        )

        findings = check_cookie_security(
            response
        )

        self.assertEqual(
            len(findings),
            1,
        )

        self.assertEqual(
            findings[0].title,
            "Cookie Missing Secure: PHPSESSID",
        )

    def test_secure_cookie_produces_no_findings(self):
        response = FakeResponse(
            "https://example.test",
            set_cookie_headers=[
                (
                    "PHPSESSID=abc123; Path=/; "
                    "HttpOnly; Secure; SameSite=Lax"
                )
            ],
        )

        findings = check_cookie_security(
            response
        )

        self.assertEqual(
            findings,
            [],
        )


if __name__ == "__main__":
    unittest.main()
