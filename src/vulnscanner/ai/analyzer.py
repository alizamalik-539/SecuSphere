import json
import os
from dataclasses import dataclass

import requests

from vulnscanner.ai.prompt import build_ai_messages
from vulnscanner.models import Finding


OLLAMA_URL = os.getenv(
    "OLLAMA_URL",
    "http://127.0.0.1:11434/api/chat",
)

OLLAMA_MODEL = os.getenv(
    "OLLAMA_MODEL",
    "qwen3.5:4b",
)


class AIAnalysisError(RuntimeError):
    pass


@dataclass(slots=True)
class AIAnalysis:
    explanation: str
    potential_impact: str
    recommended_remediation: str


ANALYSIS_SCHEMA = {
    "type": "object",
    "properties": {
        "explanation": {
            "type": "string",
        },
        "potential_impact": {
            "type": "string",
        },
        "recommended_remediation": {
            "type": "string",
        },
    },
    "required": [
        "explanation",
        "potential_impact",
        "recommended_remediation",
    ],
    "additionalProperties": False,
}


def analyze_finding(
    finding: Finding,
    model: str | None = None,
    timeout: int = 300,
) -> AIAnalysis:
    messages = build_ai_messages(
        finding
    )

    body = {
        "model": model or OLLAMA_MODEL,
        "messages": messages,
        "stream": False,
        "think": False,
        "format": ANALYSIS_SCHEMA,
        "options": {
            "temperature": 0,
            "num_predict": 400,
        },
    }

    try:
        response = requests.post(
            OLLAMA_URL,
            json=body,
            timeout=timeout,
        )

        response.raise_for_status()

    except requests.Timeout as exc:
        raise AIAnalysisError(
            "Local Ollama inference timed out"
        ) from exc

    except requests.RequestException as exc:
        raise AIAnalysisError(
            "Unable to communicate with local Ollama"
        ) from exc

    try:
        ollama_response = response.json()

        content = (
            ollama_response["message"]["content"]
        )

        data = json.loads(content)

        return AIAnalysis(
            explanation=data["explanation"],
            potential_impact=data[
                "potential_impact"
            ],
            recommended_remediation=data[
                "recommended_remediation"
            ],
        )

    except (
        KeyError,
        TypeError,
        json.JSONDecodeError,
    ) as exc:
        raise AIAnalysisError(
            "Ollama returned an invalid structured response"
        ) from exc


def enrich_finding(
    finding: Finding,
    model: str | None = None,
    timeout: int = 300,
) -> Finding:
    analysis = analyze_finding(
        finding,
        model=model,
        timeout=timeout,
    )

    finding.ai_explanation = (
        analysis.explanation
    )
    finding.ai_potential_impact = (
        analysis.potential_impact
    )
    finding.ai_recommended_remediation = (
        analysis.recommended_remediation
    )

    return finding
