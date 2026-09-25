import unittest

from vulnscanner.checks.second_order_sqli import (
    LocalLabOnlyError,
    check_second_order_sqli,
)


class FakeResponse:
    def __init__(self, data):
        self.data = data

    def json(self):
        return self.data


class FakeSecondOrderClient:
    def __init__(self, vulnerable=True):
        self.vulnerable = vulnerable
        self.next_id = 1
        self.values = {}

    def post(self, url, json=None):
        record_id = self.next_id
        self.next_id += 1

        self.values[record_id] = json["value"]

        return FakeResponse(
            {
                "status": "stored",
                "record_id": record_id,
            }
        )

    def get(self, url):
        record_id = int(url.rstrip("/").split("/")[-1])
        value = self.values[record_id]

        if (
            self.vulnerable
            and value == "VULNSCAN_SECOND_ORDER'"
        ):
            return FakeResponse(
                {
                    "status": "database_error",
                    "error": "SQL syntax error",
                }
            )

        return FakeResponse(
            {
                "status": "ok",
                "results": [],
            }
        )


class TestSecondOrderSQLi(unittest.TestCase):
    def test_detects_second_order_sqli(self):
        findings = check_second_order_sqli(
            FakeSecondOrderClient(vulnerable=True),
            "http://127.0.0.1:9001",
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(
            findings[0].title,
            "Potential Second-Order SQL Injection",
        )
        self.assertEqual(findings[0].cwe, "CWE-89")
        self.assertEqual(findings[0].parameter, "value")

    def test_returns_no_finding_when_safe(self):
        findings = check_second_order_sqli(
            FakeSecondOrderClient(vulnerable=False),
            "http://127.0.0.1:9001",
        )

        self.assertEqual(findings, [])

    def test_rejects_external_target(self):
        with self.assertRaises(LocalLabOnlyError):
            check_second_order_sqli(
                object(),
                "https://example.com",
            )

    def test_rejects_localhost_lookalike(self):
        with self.assertRaises(LocalLabOnlyError):
            check_second_order_sqli(
                object(),
                "http://localhost.evil.com",
            )


if __name__ == "__main__":
    unittest.main()
