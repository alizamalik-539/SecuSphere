# AI Web Vulnerability Scanner

[![Tests](https://github.com/Akhyame/ai-web-vulnerability-scanner/actions/workflows/tests.yml/badge.svg)](https://github.com/Akhyame/ai-web-vulnerability-scanner/actions/workflows/tests.yml)

An AI-assisted Python web vulnerability scanner for controlled security assessment, risk scoring, remediation guidance, and structured reporting.

The project combines deterministic security checks with optional local AI enrichment while keeping vulnerability detection separate from AI-generated explanations.

## Features

- URL validation and basic reconnaissance
- HTTP metadata analysis
- Security header checks
- Cookie security checks
- TLS and certificate inspection
- Controlled directory enumeration
- Local-lab SQL injection detection
- Local-lab reflected XSS detection
- CWE metadata
- Custom deterministic Risk Score
- Optional local AI analysis with Ollama
- Secure HTML security reports
- Machine-readable JSON export
- CLI scan summary
- CI/CD-friendly risk threshold gate
- Automated test suite with GitHub Actions

## Security Model

The scanner separates deterministic vulnerability detection from AI-assisted analysis.

~~~text
Target
  |
  v
Reconnaissance
  |
  v
Deterministic Security Checks
  |
  v
Findings + Risk Scoring
  |
  +------> Optional Local AI Enrichment
  |
  v
HTML / JSON Reporting
~~~

The AI component does not decide whether a vulnerability exists and cannot modify severity, confidence, CWE, Risk Score, or vulnerability status.

AI is used only to provide finding explanations, potential impact context, and remediation guidance.

## Safety Controls

Active vulnerability checks are intentionally restricted.

SQL injection and reflected XSS checks require the --active-lab option and are accepted only for localhost or 127.0.0.1.

External targets are rejected by the active-check guard.

The active checks are designed for intentionally vulnerable local labs such as DVWA.

## Project Architecture

~~~text
src/
+-- vulnscanner/
    +-- ai/
    ¦   +-- analyzer.py
    ¦   +-- prompt.py
    +-- checks/
    ¦   +-- cookies.py
    ¦   +-- http_metadata.py
    ¦   +-- security_headers.py
    ¦   +-- sqli.py
    ¦   +-- xss.py
    +-- reporting/
    ¦   +-- html_report.py
    ¦   +-- json_report.py
    +-- directory_enum.py
    +-- dvwa_auth.py
    +-- http_client.py
    +-- main.py
    +-- models.py
    +-- recon.py
    +-- risk.py
    +-- risk_gate.py
    +-- tls.py
    +-- url_utils.py
~~~

## Requirements

- Python 3.12+
- pip
- Optional: Ollama for local AI enrichment
- Optional: DVWA or another explicitly authorized local lab for active testing

## Installation

Clone the repository:

~~~bash
git clone https://github.com/Akhyame/ai-web-vulnerability-scanner.git
cd ai-web-vulnerability-scanner
~~~

Create a virtual environment:

### Windows PowerShell

~~~powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
$env:PYTHONPATH="src"
~~~

### Linux / macOS

~~~bash
python3 -m venv .venv
source .venv/bin/activate
export PYTHONPATH=src
~~~

Install dependencies:

~~~bash
python -m pip install -r requirements.txt
~~~

## Basic Usage

Run a basic scan:

~~~bash
python -m vulnscanner.main https://example.com
~~~

Show all CLI options:

~~~bash
python -m vulnscanner.main --help
~~~

Run controlled directory enumeration:

~~~bash
python -m vulnscanner.main http://localhost:4280 --enumerate
~~~

Run controlled active checks against the local lab:

~~~bash
python -m vulnscanner.main http://localhost:4280 --active-lab
~~~

## Local AI Enrichment

The scanner supports optional local AI analysis through Ollama.

Example:

~~~bash
ollama pull qwen3.5:4b
~~~

Run the scanner with AI enrichment:

~~~bash
python -m vulnscanner.main http://localhost:4280 --active-lab --ai
~~~

AI enrichment is applied only to eligible Medium, High, and Critical findings.

The scanner continues to operate if the local AI service is unavailable.

## Reporting

Generate an HTML report:

~~~bash
python -m vulnscanner.main http://localhost:4280 --active-lab --report reports/scan.html
~~~

Generate a JSON report:

~~~bash
python -m vulnscanner.main http://localhost:4280 --active-lab --json reports/scan.json
~~~

## Full Scan Example

Run all implemented modules together:

~~~bash
python -m vulnscanner.main http://localhost:4280 --enumerate --active-lab --ai --report reports/final.html --json reports/final.json
~~~

## Risk Gate

The scanner can return a non-zero exit code when a finding meets or exceeds a selected risk threshold.

Example:

~~~bash
python -m vulnscanner.main http://localhost:4280 --active-lab --fail-on-risk high
~~~

Available thresholds:

~~~text
informational
low
medium
high
critical
~~~

When the threshold is met, the scanner returns exit code 3.

This makes the scanner suitable for CI/CD security gates.

## Risk Scoring

The project uses a custom deterministic Risk Score.

It is not CVSS.

Risk scoring combines finding severity and detection confidence.

Example:

~~~text
Potential SQL Injection
Severity: High
Confidence: High
Risk Score: 8.0
Risk Label: High
~~~

## Automated Testing

Run the complete test suite:

~~~bash
python -m unittest discover -s tests -v
~~~

Current validation:

~~~text
50 automated tests
~~~

The test suite covers URL validation, HTTP security checks, cookie security, TLS analysis, directory enumeration, SQL injection detection, reflected XSS detection, local-target guards, AI handling, HTML reporting, JSON reporting, risk scoring, and risk thresholds.

## Continuous Integration

GitHub Actions automatically runs the test suite on pushes to main and pull requests targeting main.

The CI environment uses Python 3.12 on Ubuntu.

## Validated Local Lab

The scanner was validated against a local DVWA environment.

A complete validation run produced:

~~~text
Total findings: 12
Critical: 0
High: 1
Medium: 3
Low: 6
Informational: 2
AI enriched: 4
~~~

The validation covered reconnaissance, HTTP analysis, directory enumeration, controlled SQL injection detection, controlled reflected XSS detection, deterministic risk scoring, local AI enrichment, HTML reporting, JSON reporting, and risk-gate evaluation.

## Current Scope

This project intentionally does not implement mass scanning, port scanning, subdomain enumeration, credential brute forcing, automatic exploitation, WAF bypass, stored XSS exploitation, DOM XSS execution, SSRF exploitation, XXE exploitation, command injection exploitation, CVE matching, or full browser automation.

The goal is a controlled, explainable, portfolio-oriented web security scanner rather than an autonomous exploitation framework.

## Ethical Use

Use this scanner only against systems you own, intentionally vulnerable labs, or systems for which you have explicit authorization to test.

Unauthorized security testing may violate laws, contracts, or organizational policies.

## Project Status

Core implementation complete.

Current capabilities include deterministic scanning, optional local AI enrichment, structured HTML and JSON reporting, automated testing, GitHub Actions CI, and CI/CD-compatible risk gating.
