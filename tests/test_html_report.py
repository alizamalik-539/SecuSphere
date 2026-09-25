import tempfile
import unittest
from pathlib import Path

from vulnscanner.models import Finding
from vulnscanner.reporting.html_report import generate_html_report


class TestHtmlReport(unittest.TestCase):

    def _finding(
        self,
        title="Test Finding",
        risk_score=5.0,
        risk_label="Medium",
    ):
        return Finding(
            title=title,
            url="http://127.0.0.1/test",
            severity="Medium",
            confidence="High",
            evidence="Test evidence",
            remediation="Test remediation",
            category="Test",
            cwe="CWE-79",
            cve="CVE-2026-12345",
            description="Test vulnerability description",
            owasp_top10="A05:2025 - Injection",
            parameter="q",
            risk_score=risk_score,
            risk_label=risk_label,
        )

    def test_report_file_is_created(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.html"

            result = generate_html_report(
                target="http://127.0.0.1",
                findings=[self._finding()],
                output_path=str(path),
            )

            self.assertTrue(result.exists())
            self.assertGreater(
                result.stat().st_size,
                0,
            )

    def test_untrusted_html_is_escaped(self):
        finding = self._finding()
        finding.evidence = (
            "<script>alert(1)</script>"
        )
        finding.ai_explanation = (
            "<b>unsafe AI HTML</b>"
        )
        finding.ai_potential_impact = (
            "Conditional impact"
        )
        finding.ai_recommended_remediation = (
            "Safe remediation"
        )

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.html"

            generate_html_report(
                target="http://127.0.0.1",
                findings=[finding],
                output_path=str(path),
            )

            content = path.read_text(
                encoding="utf-8"
            )

            self.assertNotIn(
                "<script>alert(1)</script>",
                content,
            )
            self.assertIn(
                "&lt;script&gt;alert(1)&lt;/script&gt;",
                content,
            )
            self.assertNotIn(
                "<b>unsafe AI HTML</b>",
                content,
            )

    def test_findings_are_sorted_by_risk_score(self):
        low = self._finding(
            title="Lower Risk Finding",
            risk_score=3.0,
            risk_label="Low",
        )

        high = self._finding(
            title="Higher Risk Finding",
            risk_score=8.0,
            risk_label="High",
        )

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.html"

            generate_html_report(
                target="http://127.0.0.1",
                findings=[low, high],
                output_path=str(path),
            )

            content = path.read_text(
                encoding="utf-8"
            )

            self.assertLess(
                content.index(
                    "Higher Risk Finding"
                ),
                content.index(
                    "Lower Risk Finding"
                ),
            )

    def test_owasp_mapping_is_displayed(self):
        finding = self._finding()

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.html"

            generate_html_report(
                target="http://127.0.0.1",
                findings=[finding],
                output_path=str(path),
            )

            content = path.read_text(
                encoding="utf-8"
            )

            self.assertIn(
                "OWASP Top 10:",
                content,
            )
            self.assertIn(
                "A05:2025 - Injection",
                content,
            )


    def test_cve_and_description_are_displayed(self):
        finding = self._finding()

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.html"

            generate_html_report(
                target="http://127.0.0.1",
                findings=[finding],
                output_path=str(path),
            )

            content = path.read_text(
                encoding="utf-8"
            )

            self.assertIn(
                "CVE:",
                content,
            )
            self.assertIn(
                "CVE-2026-12345",
                content,
            )
            self.assertIn(
                "Test vulnerability description",
                content,
            )

    def test_ai_section_is_optional(self):
        finding = self._finding()

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.html"

            generate_html_report(
                target="http://127.0.0.1",
                findings=[finding],
                output_path=str(path),
            )

            content = path.read_text(
                encoding="utf-8"
            )

            self.assertNotIn(
                "<h4>AI Analysis</h4>",
                content,
            )


if __name__ == "__main__":
    unittest.main()
