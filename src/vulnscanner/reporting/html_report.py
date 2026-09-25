from datetime import datetime, timezone
from html import escape
from pathlib import Path

from vulnscanner.models import Finding


def _safe(value) -> str:
    if value is None:
        return "-"

    return escape(
        str(value),
        quote=True,
    )


def _sorted_findings(
    findings: list[Finding],
) -> list[Finding]:
    return sorted(
        findings,
        key=lambda finding: (
            finding.risk_score
            if finding.risk_score is not None
            else -1
        ),
        reverse=True,
    )


def generate_html_report(
    target: str,
    findings: list[Finding],
    output_path: str,
) -> Path:
    output = Path(output_path)

    output.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    generated_at = datetime.now(
        timezone.utc
    ).strftime(
        "%Y-%m-%d %H:%M:%S UTC"
    )

    ordered_findings = _sorted_findings(
        findings
    )

    risk_counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Informational": 0,
    }

    for finding in ordered_findings:
        if finding.risk_label in risk_counts:
            risk_counts[finding.risk_label] += 1

    highest_finding = (
        ordered_findings[0]
        if ordered_findings
        else None
    )

    if highest_finding:
        highest_summary = (
            f"The highest project-defined Risk Score observed was "
            f"{_safe(highest_finding.risk_score)} "
            f"({_safe(highest_finding.risk_label)}) for "
            f"{_safe(highest_finding.title)}."
        )
    else:
        highest_summary = (
            "No security findings were produced by the scan."
        )

    finding_blocks = []

    for finding in ordered_findings:
        ai_section = ""

        if finding.ai_explanation:
            ai_section = f"""
            <div class="ai-section">
                <h4>AI Analysis</h4>

                <p>
                    <strong>Explanation:</strong><br>
                    {_safe(finding.ai_explanation)}
                </p>

                <p>
                    <strong>Potential Impact:</strong><br>
                    {_safe(finding.ai_potential_impact)}
                </p>

                <p>
                    <strong>Recommended Remediation:</strong><br>
                    {_safe(finding.ai_recommended_remediation)}
                </p>
            </div>
            """

        finding_blocks.append(
            f"""
            <article class="finding">
                <div class="finding-header">
                    <h3>{_safe(finding.title)}</h3>

                    <span class="risk">
                        {_safe(finding.risk_label)}
                        ({_safe(finding.risk_score)})
                    </span>
                </div>

                <div class="metadata">
                    <div>
                        <strong>Category:</strong>
                        {_safe(finding.category)}
                    </div>

                    <div>
                        <strong>Severity:</strong>
                        {_safe(finding.severity)}
                    </div>

                    <div>
                        <strong>Confidence:</strong>
                        {_safe(finding.confidence)}
                    </div>

                    <div>
                        <strong>CWE:</strong>
                        {_safe(finding.cwe)}
                    </div>

                    <div>
                        <strong>CVE:</strong>
                        {_safe(finding.cve)}
                    </div>

                    <div>
                        <strong>OWASP Top 10:</strong>
                        {_safe(finding.owasp_top10)}
                    </div>

                    <div>
                        <strong>Parameter:</strong>
                        {_safe(finding.parameter)}
                    </div>

                    <div>
                        <strong>URL:</strong>
                        {_safe(finding.url)}
                    </div>
                </div>

                <h4>Description</h4>
                <p>{_safe(finding.description)}</p>

                <h4>Evidence</h4>
                <pre>{_safe(finding.evidence)}</pre>

                <h4>Scanner Remediation</h4>
                <p>{_safe(finding.remediation)}</p>

                {ai_section}
            </article>
            """
        )

    findings_html = "\n".join(
        finding_blocks
    )

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">

    <meta
        name="viewport"
        content="width=device-width, initial-scale=1.0"
    >

    <title>
        AI Web Vulnerability Scanner Report
    </title>

    <style>
        * {{
            box-sizing: border-box;
        }}

        body {{
            margin: 0;
            background: #f5f7fa;
            color: #1f2937;
            font-family: Arial, sans-serif;
            line-height: 1.6;
        }}

        .container {{
            width: min(1100px, 92%);
            margin: 40px auto;
        }}

        header {{
            background: #111827;
            color: white;
            padding: 30px;
            border-radius: 12px;
        }}

        header h1 {{
            margin-top: 0;
        }}

        .summary {{
            display: grid;
            grid-template-columns:
                repeat(auto-fit, minmax(140px, 1fr));
            gap: 12px;
            margin: 24px 0;
        }}

        .summary-card {{
            background: white;
            border-radius: 10px;
            padding: 18px;
            text-align: center;
            border: 1px solid #e5e7eb;
        }}

        .summary-card strong {{
            display: block;
            font-size: 24px;
        }}

        .section-card {{
            background: white;
            border: 1px solid #e5e7eb;
            border-radius: 12px;
            margin-bottom: 24px;
            padding: 24px;
        }}

        .finding {{
            background: white;
            border: 1px solid #e5e7eb;
            border-radius: 12px;
            margin-bottom: 20px;
            padding: 24px;
        }}

        .finding-header {{
            display: flex;
            justify-content: space-between;
            gap: 20px;
            align-items: center;
        }}

        .finding-header h3 {{
            margin: 0;
        }}

        .risk {{
            background: #e5e7eb;
            border-radius: 999px;
            padding: 6px 12px;
            white-space: nowrap;
            font-weight: bold;
        }}

        .metadata {{
            display: grid;
            grid-template-columns:
                repeat(auto-fit, minmax(260px, 1fr));
            gap: 8px 20px;
            margin: 20px 0;
        }}

        pre {{
            white-space: pre-wrap;
            overflow-wrap: anywhere;
            background: #f3f4f6;
            padding: 14px;
            border-radius: 8px;
        }}

        .ai-section {{
            margin-top: 22px;
            padding: 18px;
            background: #f0f7ff;
            border-left: 4px solid #2563eb;
            border-radius: 8px;
        }}

        .notice {{
            background: #fff7ed;
            border-left: 4px solid #f59e0b;
        }}

        footer {{
            margin: 30px 0;
            text-align: center;
            color: #6b7280;
        }}
    </style>
</head>

<body>
    <main class="container">
        <header>
            <h1>
                AI Web Vulnerability Scanner
            </h1>

            <p>
                <strong>Target:</strong>
                {_safe(target)}
            </p>

            <p>
                <strong>Generated:</strong>
                {_safe(generated_at)}
            </p>

            <p>
                <strong>Total findings:</strong>
                {len(ordered_findings)}
            </p>
        </header>

        <section class="summary">
            <div class="summary-card">
                <strong>
                    {risk_counts["Critical"]}
                </strong>
                Critical
            </div>

            <div class="summary-card">
                <strong>
                    {risk_counts["High"]}
                </strong>
                High
            </div>

            <div class="summary-card">
                <strong>
                    {risk_counts["Medium"]}
                </strong>
                Medium
            </div>

            <div class="summary-card">
                <strong>
                    {risk_counts["Low"]}
                </strong>
                Low
            </div>

            <div class="summary-card">
                <strong>
                    {risk_counts["Informational"]}
                </strong>
                Informational
            </div>
        </section>

        <section class="section-card">
            <h2>Executive Summary</h2>

            <p>
                This automated assessment produced
                <strong>{len(ordered_findings)}</strong>
                security findings for the assessed target.
            </p>

            <p>
                {highest_summary}
            </p>

            <p>
                Risk Scores in this report are project-defined
                prioritization values and are not CVSS scores.
            </p>
        </section>

        <section>
            <h2>Security Findings</h2>

            {findings_html}
        </section>

        <section class="section-card notice">
            <h2>Scope and Limitations</h2>

            <ul>
                <li>
                    This report represents an automated security
                    assessment, not a complete penetration test.
                </li>

                <li>
                    Missing security controls do not automatically
                    prove that an exploitable vulnerability exists.
                </li>

                <li>
                    SQL injection and reflected XSS active checks
                    are restricted to the explicitly enabled local
                    lab workflow.
                </li>

                <li>
                    Reflected XSS detection is based on controlled
                    HTTP reflection evidence and does not validate
                    browser-side script execution.
                </li>

                <li>
                    AI-generated content explains deterministic
                    scanner findings and is not authoritative for
                    vulnerability detection or risk classification.
                </li>
            </ul>
        </section>

        <section class="section-card notice">
            <h2>Ethical Use Disclaimer</h2>

            <p>
                This scanner is intended only for systems owned by
                the operator or systems for which explicit
                authorization to perform security testing has been
                obtained.
            </p>
        </section>

        <footer>
            Generated by AI Web Vulnerability Scanner
        </footer>
    </main>
</body>
</html>
"""

    output.write_text(
        html,
        encoding="utf-8",
    )

    return output
