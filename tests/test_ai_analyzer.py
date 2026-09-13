import unittest
from unittest.mock import patch

import requests

from vulnscanner.ai.analyzer import (
    AIAnalysis,
    AIAnalysisError,
    analyze_finding,
    enrich_finding,
)
from vulnscanner.models import Finding


def make_finding():
    return Finding(
        title="Potential SQL Injection",
        url="http://127.0.0.1/test",
        severity="High",
        confidence="High",
        evidence="Database error indicator observed.",
        remediation="Use parameterized queries.",
        cwe="CWE-89",
        category="Injection",
        parameter="id",
        risk_score=8.0,
        risk_label="High",
    )


class FakeResponse:

    def __init__(self, payload):
        self.payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self.payload


class TestAIAnalyzer(unittest.TestCase):

    @patch(
        "vulnscanner.ai.analyzer.requests.post"
    )
    def test_analyze_finding_parses_structured_response(
        self,
        mock_post,
    ):
        mock_post.return_value = FakeResponse(
            {
                "message": {
                    "content": (
                        '{"explanation":"Observed evidence.",'
                        '"potential_impact":"If exploitable, '
                        'this could affect data.",'
                        '"recommended_remediation":'
                        '"Use parameterized queries."}'
                    )
                }
            }
        )

        result = analyze_finding(
            make_finding()
        )

        self.assertEqual(
            result.explanation,
            "Observed evidence.",
        )
        self.assertIn(
            "If exploitable",
            result.potential_impact,
        )
        self.assertEqual(
            result.recommended_remediation,
            "Use parameterized queries.",
        )

    @patch(
        "vulnscanner.ai.analyzer.requests.post"
    )
    def test_timeout_raises_ai_analysis_error(
        self,
        mock_post,
    ):
        mock_post.side_effect = requests.Timeout()

        with self.assertRaises(
            AIAnalysisError
        ):
            analyze_finding(
                make_finding()
            )

    @patch(
        "vulnscanner.ai.analyzer.requests.post"
    )
    def test_invalid_ai_response_raises_error(
        self,
        mock_post,
    ):
        mock_post.return_value = FakeResponse(
            {
                "message": {
                    "content": "not valid json"
                }
            }
        )

        with self.assertRaises(
            AIAnalysisError
        ):
            analyze_finding(
                make_finding()
            )

    @patch(
        "vulnscanner.ai.analyzer.analyze_finding"
    )
    def test_enrich_finding_stores_ai_fields(
        self,
        mock_analyze,
    ):
        mock_analyze.return_value = AIAnalysis(
            explanation="Explanation",
            potential_impact="Potential impact",
            recommended_remediation="Remediation",
        )

        finding = make_finding()

        result = enrich_finding(
            finding
        )

        self.assertEqual(
            result.ai_explanation,
            "Explanation",
        )
        self.assertEqual(
            result.ai_potential_impact,
            "Potential impact",
        )
        self.assertEqual(
            result.ai_recommended_remediation,
            "Remediation",
        )


if __name__ == "__main__":
    unittest.main()
