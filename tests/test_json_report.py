import json
import tempfile
import unittest
from pathlib import Path

from vulnscanner.models import Finding
from vulnscanner.reporting.json_report import generate_json_report


class TestJsonReport(unittest.TestCase):

    def _finding(
        self,
        title,
        risk_score,
        risk_label,
    ):
        return Finding(
            title=title,
            url="http://127.0.0.1/test",
            severity="High",
            confidence="High",
            evidence="Test evidence",
            remediation="Test remediation",
            cwe="CWE-89",
            cve="CVE-2026-12345",
            description="Test vulnerability description",
            owasp_top10="A05:2025 - Injection",
            category="Injection",
            parameter="id",
            risk_score=risk_score,
            risk_label=risk_label,
        )

    def test_json_report_is_created(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"

            result = generate_json_report(
                target="http://127.0.0.1",
                findings=[
                    self._finding(
                        "Test Finding",
                        8.0,
                        "High",
                    )
                ],
                output_path=str(path),
            )

            self.assertTrue(
                result.exists()
            )

    def test_json_schema_and_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"

            generate_json_report(
                target="http://127.0.0.1",
                findings=[
                    self._finding(
                        "High Finding",
                        8.0,
                        "High",
                    ),
                    self._finding(
                        "Low Finding",
                        3.0,
                        "Low",
                    ),
                ],
                output_path=str(path),
            )

            data = json.loads(
                path.read_text(
                    encoding="utf-8"
                )
            )

            self.assertEqual(
                data["schema_version"],
                "1.1",
            )
            self.assertEqual(
                data["total_findings"],
                2,
            )
            self.assertEqual(
                data["risk_summary"]["High"],
                1,
            )
            self.assertEqual(
                data["risk_summary"]["Low"],
                1,
            )

            self.assertEqual(
                data["findings"][0]["owasp_top10"],
                "A05:2025 - Injection",
            )
            self.assertEqual(
                data["findings"][0]["cve"],
                "CVE-2026-12345",
            )
            self.assertEqual(
                data["findings"][0]["description"],
                "Test vulnerability description",
            )

    def test_findings_are_sorted_by_risk_score(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"

            generate_json_report(
                target="http://127.0.0.1",
                findings=[
                    self._finding(
                        "Low Finding",
                        3.0,
                        "Low",
                    ),
                    self._finding(
                        "High Finding",
                        8.0,
                        "High",
                    ),
                ],
                output_path=str(path),
            )

            data = json.loads(
                path.read_text(
                    encoding="utf-8"
                )
            )

            self.assertEqual(
                data["findings"][0]["title"],
                "High Finding",
            )


if __name__ == "__main__":
    unittest.main()
