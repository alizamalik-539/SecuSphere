import unittest

from vulnscanner.models import Finding
from vulnscanner.risk_gate import (
    count_risks,
    meets_risk_threshold,
)


def make_finding(
    title,
    risk_score,
    risk_label,
):
    return Finding(
        title=title,
        url="http://127.0.0.1/test",
        severity=risk_label,
        confidence="High",
        evidence="Test evidence",
        remediation="Test remediation",
        risk_score=risk_score,
        risk_label=risk_label,
    )


class TestRiskGate(unittest.TestCase):

    def test_count_risks(self):
        findings = [
            make_finding(
                "High Finding",
                8.0,
                "High",
            ),
            make_finding(
                "Medium Finding",
                5.0,
                "Medium",
            ),
            make_finding(
                "Low Finding",
                3.0,
                "Low",
            ),
        ]

        counts = count_risks(
            findings
        )

        self.assertEqual(
            counts["High"],
            1,
        )
        self.assertEqual(
            counts["Medium"],
            1,
        )
        self.assertEqual(
            counts["Low"],
            1,
        )
        self.assertEqual(
            counts["Critical"],
            0,
        )

    def test_high_threshold_is_met(self):
        findings = [
            make_finding(
                "High Finding",
                8.0,
                "High",
            )
        ]

        self.assertTrue(
            meets_risk_threshold(
                findings,
                "High",
            )
        )

    def test_critical_threshold_is_not_met(self):
        findings = [
            make_finding(
                "High Finding",
                8.0,
                "High",
            )
        ]

        self.assertFalse(
            meets_risk_threshold(
                findings,
                "Critical",
            )
        )

    def test_lower_threshold_is_met_by_higher_risk(self):
        findings = [
            make_finding(
                "High Finding",
                8.0,
                "High",
            )
        ]

        self.assertTrue(
            meets_risk_threshold(
                findings,
                "Medium",
            )
        )

    def test_invalid_threshold_is_rejected(self):
        with self.assertRaises(
            ValueError
        ):
            meets_risk_threshold(
                [],
                "Unknown",
            )


if __name__ == "__main__":
    unittest.main()
