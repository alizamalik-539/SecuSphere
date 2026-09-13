import unittest

from vulnscanner.tls import (
    TLSError,
    TLSInfo,
    check_tls_security,
    inspect_tls,
)


class TestTLSChecks(unittest.TestCase):

    def _tls_info(
        self,
        days_remaining=90,
        protocol="TLSv1.3",
    ):
        return TLSInfo(
            hostname="example.com",
            port=443,
            protocol=protocol,
            cipher="TEST-CIPHER",
            certificate_subject="CN=example.com",
            certificate_issuer="CN=Test CA",
            valid_from="2026-01-01T00:00:00+00:00",
            valid_until="2027-01-01T00:00:00+00:00",
            days_remaining=days_remaining,
        )

    def test_expired_certificate(self):
        findings = check_tls_security(
            "https://example.com",
            self._tls_info(
                days_remaining=-5
            ),
        )

        self.assertEqual(
            len(findings),
            1,
        )
        self.assertEqual(
            findings[0].title,
            "Expired TLS Certificate",
        )
        self.assertEqual(
            findings[0].severity,
            "High",
        )

    def test_certificate_expiring_soon(self):
        findings = check_tls_security(
            "https://example.com",
            self._tls_info(
                days_remaining=10
            ),
        )

        self.assertEqual(
            len(findings),
            1,
        )
        self.assertEqual(
            findings[0].title,
            "TLS Certificate Expiring Soon",
        )

    def test_deprecated_tls_protocol(self):
        findings = check_tls_security(
            "https://example.com",
            self._tls_info(
                days_remaining=90,
                protocol="TLSv1.1",
            ),
        )

        self.assertEqual(
            len(findings),
            1,
        )
        self.assertEqual(
            findings[0].title,
            "Deprecated TLS Protocol",
        )
        self.assertEqual(
            findings[0].severity,
            "Medium",
        )

    def test_expiring_and_deprecated_produce_two_findings(self):
        findings = check_tls_security(
            "https://example.com",
            self._tls_info(
                days_remaining=15,
                protocol="TLSv1",
            ),
        )

        self.assertEqual(
            len(findings),
            2,
        )

    def test_healthy_tls_produces_no_findings(self):
        findings = check_tls_security(
            "https://example.com",
            self._tls_info(
                days_remaining=120,
                protocol="TLSv1.3",
            ),
        )

        self.assertEqual(
            findings,
            [],
        )

    def test_inspect_tls_rejects_http(self):
        with self.assertRaises(TLSError):
            inspect_tls(
                "http://example.com"
            )


if __name__ == "__main__":
    unittest.main()
