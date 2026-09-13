import unittest

from vulnscanner.models import Finding
from vulnscanner.risk import (
    apply_risk_score,
    calculate_risk_score,
    classify_risk_score,
)


class TestRiskEngine(unittest.TestCase):

    def test_high_high_score(self):
        self.assertEqual(
            calculate_risk_score(
                "High",
                "High",
            ),
            8.0,
        )

    def test_medium_medium_score(self):
        self.assertEqual(
            calculate_risk_score(
                "Medium",
                "Medium",
            ),
            5.1,
        )

    def test_critical_high_score(self):
        self.assertEqual(
            calculate_risk_score(
                "Critical",
                "High",
            ),
            10.0,
        )

    def test_risk_classification_boundaries(self):
        self.assertEqual(
            classify_risk_score(9.0),
            "Critical",
        )
        self.assertEqual(
            classify_risk_score(7.0),
            "High",
        )
        self.assertEqual(
            classify_risk_score(4.0),
            "Medium",
        )
        self.assertEqual(
            classify_risk_score(2.0),
            "Low",
        )
        self.assertEqual(
            classify_risk_score(1.0),
            "Informational",
        )

    def test_rejects_invalid_severity(self):
        with self.assertRaises(ValueError):
            calculate_risk_score(
                "Unknown",
                "High",
            )

    def test_rejects_invalid_confidence(self):
        with self.assertRaises(ValueError):
            calculate_risk_score(
                "High",
                "Unknown",
            )

    def test_apply_risk_score_updates_finding(self):
        finding = Finding(
            title="Risk Test",
            url="http://example.com",
            severity="High",
            confidence="High",
            evidence="Test evidence",
            remediation="Test remediation",
        )

        result = apply_risk_score(
            finding
        )

        self.assertEqual(
            result.risk_score,
            8.0,
        )
        self.assertEqual(
            result.risk_label,
            "High",
        )


if __name__ == "__main__":
    unittest.main()
