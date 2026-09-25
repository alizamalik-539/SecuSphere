import unittest

from vulnscanner.models import Finding
from vulnscanner.owasp import (
    OWASP_A02,
    OWASP_A05,
    apply_owasp_mappings,
    map_finding_to_owasp,
)


def make_finding(
    *,
    title="Test",
    cwe=None,
    category=None,
):
    return Finding(
        title=title,
        url="http://127.0.0.1",
        severity="Medium",
        confidence="High",
        evidence="test",
        remediation="test",
        cwe=cwe,
        category=category,
    )


class TestOwaspMapping(unittest.TestCase):

    def test_sqli_maps_to_injection(self):
        finding = make_finding(
            cwe="CWE-89",
            category="Injection",
        )

        self.assertEqual(
            map_finding_to_owasp(finding),
            OWASP_A05,
        )

    def test_xss_maps_to_injection(self):
        finding = make_finding(
            cwe="CWE-79",
            category="Cross-Site Scripting",
        )

        self.assertEqual(
            map_finding_to_owasp(finding),
            OWASP_A05,
        )

    def test_security_headers_map_to_misconfiguration(self):
        finding = make_finding(
            category="Security Headers",
        )

        self.assertEqual(
            map_finding_to_owasp(finding),
            OWASP_A02,
        )

    def test_cookie_security_maps_to_misconfiguration(self):
        finding = make_finding(
            category="Cookie Security",
        )

        self.assertEqual(
            map_finding_to_owasp(finding),
            OWASP_A02,
        )

    def test_technology_detection_is_not_forced(self):
        finding = make_finding(
            title="PHP Detect",
            category="Nuclei",
        )

        self.assertIsNone(
            map_finding_to_owasp(finding)
        )

    def test_apply_mapping_updates_findings(self):
        findings = [
            make_finding(cwe="CWE-89"),
            make_finding(category="Security Headers"),
        ]

        apply_owasp_mappings(findings)

        self.assertEqual(
            findings[0].owasp_top10,
            OWASP_A05,
        )
        self.assertEqual(
            findings[1].owasp_top10,
            OWASP_A02,
        )


if __name__ == "__main__":
    unittest.main()
