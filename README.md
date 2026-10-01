# AI Web Vulnerability Scanner

[![Tests](https://github.com/Akhyame/ai-web-vulnerability-scanner/actions/workflows/tests.yml/badge.svg)](https://github.com/Akhyame/ai-web-vulnerability-scanner/actions/workflows/tests.yml)

An AI-assisted Python web vulnerability scanner for controlled security assessment, deterministic risk scoring, remediation guidance, structured reporting, browser-based passive scanning, and explicitly authorized local active testing.

The project keeps vulnerability detection deterministic and uses local AI only to explain eligible findings and improve remediation guidance.

## Highlights

- Browser-based Web Scanner MVP
- FastAPI backend and responsive dashboard
- Passive scanning for public HTTP(S) targets
- Authorized Active Web mode for DVWA SQLi/reflected XSS, Nuclei, second-order SQLi, and WPScan
- SSRF-oriented target validation and redirect revalidation
- URL validation and reconnaissance
- HTTP metadata analysis
- Security header checks
- Cookie security checks
- TLS and certificate inspection
- Controlled directory enumeration
- Local-lab SQL injection detection
- Local-lab second-order SQL injection detection
- Local-lab reflected XSS detection
- Local WordPress security assessment with WPScan
- Browser-based authorized WPScan execution through an isolated WPScan worker
- CWE metadata
- OWASP Top 10:2025 mapping
- Custom deterministic Risk Score
- Optional local AI analysis with Ollama
- Secure HTML security reports
- Machine-readable JSON export
- Recent scan history
- Delete saved scans from the dashboard
- Docker and Docker Compose support
- CLI scan summary
- CI/CD-friendly risk threshold gate
- Automated test suite with GitHub Actions

## Screenshots

### Web Dashboard

![AI Web Vulnerability Scanner Web Dashboard](docs/assets/web-dashboard.png)

### DVWA Active Scan with Local AI Analysis

![DVWA active scan report with AI-assisted analysis](docs/assets/dvwa-ai-report.png)

### WordPress Assessment with WPScan

![WordPress WPScan security report](docs/assets/wpscan-report.png)

## Web MVP

The Web MVP provides a browser interface with two clearly separated modes: passive scanning for public HTTP(S) targets and explicitly authorized active scanning against dedicated local labs.

Open the dashboard at:

```text
http://localhost:8000
```

The dashboard supports:

- target URL input
- passive public-target scan execution
- authorized active DVWA SQLi + reflected XSS scanning
- authorized active Nuclei scanning with an allowlisted local template set
- authorized active second-order SQLi lab scanning
- authorized active WordPress assessment with WPScan
- automatic local target selection for each active profile
- explicit authorization confirmation for active scans
- strict local-lab hostname and port allowlisting
- active-scan audit logging
- optional AI-assisted analysis
- risk summary cards
- reconnaissance data
- detailed findings and evidence
- HTML report download
- JSON report download
- recent scan history
- deletion of saved scans

Active Web checks are restricted to explicitly authorized dedicated local labs. The API validates the exact loopback hostname and profile-specific port before an active profile runs.

## Security Model

```text
Target
  |
  v
Target Validation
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
```

The AI component does not decide whether a vulnerability exists and cannot modify severity, confidence, CWE, Risk Score, or vulnerability status.

AI is used only to provide finding explanations, potential impact context, and remediation guidance.

AI enrichment is limited to eligible Medium, High, and Critical findings.

## Web Security Controls

The Web MVP includes defensive controls intended for a local/demo SaaS-style interface:

- public HTTP(S) targets only
- rejection of private, loopback, link-local, multicast, reserved, and unspecified target addresses
- rejection of mixed public/private DNS resolutions
- redirect target revalidation
- request body size limit
- per-client in-memory scan rate limiting
- security response headers
- API cache disabling
- saved-report retention limit
- strict request model with unknown-field rejection

These controls improve the safety of the MVP, but this project is not presented as a production multi-tenant scanner. A production deployment would require stronger outbound network isolation, authentication, authorization, persistent rate limiting, and additional operational controls.

## Active-Check Safety Controls

SQL injection and reflected XSS checks require the `--active-lab` option and are accepted only for `localhost` or `127.0.0.1`.

Second-order SQL injection testing uses the dedicated `--second-order-lab` option and is restricted to `localhost` or `127.0.0.1`. It is validated against the dedicated FastAPI lab under `lab/second_order_sqli/`.

External targets are rejected by the active-check guard.

The Web UI exposes the following authorized active profiles:

- DVWA SQL injection + reflected XSS on port `4280`
- Nuclei allowlisted template scan against DVWA on port `4280`
- dedicated second-order SQL injection lab on port `9001`
- WordPress WPScan assessment on port `8081`

Web active scans require explicit authorization confirmation and accept only exact `localhost` or `127.0.0.1` lab targets on the profile-specific port. When the Web application runs inside Docker, validated loopback lab requests are transported through Docker Desktop's `host.docker.internal` bridge while report URLs remain normalized to the user-facing local target.

WPScan Web execution uses a dedicated isolated worker based on the official WPScan image. The FastAPI Web container communicates with that worker over HTTP and does not receive Docker daemon or Docker socket access.

Nuclei Web execution uses a dedicated isolated worker based on the official ProjectDiscovery Nuclei image. The Web container communicates with the worker over HTTP and does not receive Docker daemon or Docker socket access.

Completed Web scans are appended to `reports/web/audit.jsonl` with scan mode, active profile, authorization state, target, timestamp, AI state, scan ID, and finding count.

The active checks are designed for intentionally vulnerable local labs such as DVWA.

Nuclei integration supports both CLI and Web workflows against the local DVWA lab. The CLI uses the `--nuclei-lab` option, while the Web workflow uses the dedicated `nuclei-worker` service. The allowlisted template set covers PHP detection, Apache detection, `robots.txt` discovery, and PHPinfo exposure detection.

When available, Nuclei metadata is preserved in the unified Finding model, including CWE, CVE, description, remediation, matched endpoint, and template URL evidence.

WPScan integration supports both CLI and Web workflows against the dedicated local WordPress Docker lab. Execution is restricted to `localhost` or `127.0.0.1` on port `8081`. The Web workflow uses a dedicated `wpscan-worker` service, while the CLI keeps the existing `--wpscan-lab` integration. WPScan JSON results are normalized into the unified `Finding` model and included in risk scoring and HTML/JSON reports.

## Project Architecture

```text
src/
`-- vulnscanner/
    |-- ai/
    |   |-- analyzer.py
    |   `-- prompt.py
    |-- checks/
    |   |-- cookies.py
    |   |-- http_metadata.py
    |   |-- security_headers.py
    |   |-- sqli.py
    |   `-- xss.py
    |-- reporting/
    |   |-- html_report.py
    |   `-- json_report.py
    |-- web/
    |   |-- index.html
    |   `-- static/
    |       |-- app.css
    |       |-- app.js
    |       `-- ai.css
    |-- directory_enum.py
    |-- dvwa_auth.py
    |-- http_client.py
    |-- main.py
    |-- models.py
    |-- nuclei.py
    |-- recon.py
    |-- risk.py
    |-- risk_gate.py
    |-- scanner.py
    |-- tls.py
    |-- url_utils.py
    |-- web_active.py
    |-- web_api.py
    |-- web_http.py
    `-- web_target.py
```

Repository-level Web MVP files include:

```text
Dockerfile
compose.yaml
pyproject.toml
.dockerignore
```

## Requirements

- Python 3.12+
- pip
- Optional: Docker Desktop / Docker Engine
- Optional: Ollama for local AI enrichment
- Optional: DVWA or another explicitly authorized local lab for active testing
- Optional: ProjectDiscovery Nuclei Docker image
- Optional: official `nuclei-templates` repository under `~/Tools/nuclei-templates`

## Local Python Installation

Clone the repository:

```bash
git clone https://github.com/Akhyame/ai-web-vulnerability-scanner.git
cd ai-web-vulnerability-scanner
```

Create and activate a virtual environment.

### Windows PowerShell

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### Linux / macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies and the package in editable mode:

```bash
python -m pip install -r requirements.txt
python -m pip install -e .
```

## Docker Web MVP

Build and start the web scanner:

```bash
docker compose build
docker compose up -d
```

Open:

```text
http://localhost:8000
```

Check container health:

```bash
docker compose ps
docker inspect --format='{{json .State.Health}}' ai-web-vulnerability-scanner
```

The Compose configuration publishes port `8000` and persists generated reports under the local `reports/` directory.

### Local Ollama with Docker

The container is configured to reach a host Ollama instance through:

```text
http://host.docker.internal:11434/api/chat
```

The default configured model is:

```text
qwen3.5:4b
```

Ollama must be running on the host if AI-assisted analysis is enabled.

## CLI Usage

Run a basic scan:

```bash
python -m vulnscanner.main https://example.com
```

Show all CLI options:

```bash
python -m vulnscanner.main --help
```

Run controlled directory enumeration:

```bash
python -m vulnscanner.main http://localhost:4280 --enumerate
```

Run controlled active checks against the local lab:

```bash
python -m vulnscanner.main http://localhost:4280 --active-lab
```

Run the dedicated second-order SQL injection lab:

```bash
python -m uvicorn lab.second_order_sqli.app:app --host 127.0.0.1 --port 9001
```

In another terminal, run the controlled scanner check:

```bash
python -m vulnscanner.main http://127.0.0.1:9001 --second-order-lab
```

Run selected Nuclei checks against local DVWA:

```bash
python -m vulnscanner.main http://localhost:4280/login.php --nuclei-lab
```

Start the dedicated local WordPress lab and WPScan worker:

```bash
docker compose -f lab/wordpress/compose.yml up -d --build
```

Start the dedicated Nuclei worker after the DVWA lab is running:

```bash
docker compose -f lab/nuclei/compose.yml up -d --build
```

The Nuclei worker uses the local template repository mounted from `~/Tools/nuclei-templates` and communicates with the dedicated DVWA Docker network.

Run WPScan against the local WordPress lab:

```bash
python -m vulnscanner.main http://127.0.0.1:8081/wp-login.php --wpscan-lab
```

WPScan results are converted into the project's unified `Finding` model. The current local validation includes WordPress security observations and component detection.

## Local AI Enrichment

Pull the local model:

```bash
ollama pull qwen3.5:4b
```

Run the CLI with AI enrichment:

```bash
python -m vulnscanner.main http://localhost:4280 --active-lab --ai
```

The scanner continues to operate if the local AI service is unavailable.

## Reporting

Generate an HTML report:

```bash
python -m vulnscanner.main http://localhost:4280 --active-lab --report reports/scan.html
```

Generate a JSON report:

```bash
python -m vulnscanner.main http://localhost:4280 --active-lab --json reports/scan.json
```

The Web MVP generates both report formats automatically for each saved scan.

Relevant findings can include CWE and OWASP Top 10:2025 mappings. Nuclei findings can additionally preserve CVE identifiers, descriptions, remediation guidance, matched endpoints, and template references when supplied by the template.

## Risk Gate

The scanner can return a non-zero exit code when a finding meets or exceeds a selected risk threshold.

```bash
python -m vulnscanner.main http://localhost:4280 --active-lab --fail-on-risk high
```

Available thresholds:

```text
informational
low
medium
high
critical
```

When the threshold is met, the scanner returns exit code `3`.

## Risk Scoring

The project uses a custom deterministic Risk Score. It is not CVSS.

Risk scoring combines finding severity and detection confidence.

Example:

```text
Potential SQL Injection
Severity: High
Confidence: High
Risk Score: 8.0
Risk Label: High
```

## Automated Testing

Run the complete test suite:

```bash
python -m unittest discover -s tests -v
```

Current validation:

```text
138 automated tests
138 passed
```

The suite covers core scanning logic, active-lab guards, first-order and second-order SQL injection checks, dedicated second-order SQLi lab behavior, WPScan parsing, WordPress finding conversion, WPScan local-target guards, WPScan worker integration, Nuclei worker integration, AI parsing and enrichment, reports, risk scoring, TLS, URL validation, passive and authorized-active Web API behavior, authorization and target guards, Web audit logging, downloads, history, scan deletion, redirect handling, security headers, request hardening, report cleanup, and the Web UI.

## Continuous Integration

GitHub Actions runs the automated test suite on pushes to `main`, pushes to `feat/web-mvp`, and pull requests targeting `main`.

The CI environment uses Python 3.12 on Ubuntu and installs the package with editable `src/`-layout packaging.

The final Web MVP validation run completed successfully in GitHub Actions.

## Validated Local Lab

The scanner was validated against controlled local environments, including DVWA and a dedicated Docker-based WordPress lab.

A complete CLI validation run produced:

```text
Total findings: 12
Critical: 0
High: 1
Medium: 3
Low: 6
Informational: 2
AI enriched: 4
```

The validation covered reconnaissance, HTTP analysis, directory enumeration, controlled SQL injection detection, controlled second-order SQL injection detection, controlled reflected XSS detection, Nuclei integration, WPScan WordPress assessment, deterministic risk scoring, local AI enrichment, HTML reporting, JSON reporting, and risk-gate evaluation.

## Current Project Validation

The current project state was validated with:

```text
138/138 automated tests passing
Docker container healthy
Healthcheck failing streak: 0
Web UI available on port 8000
HTML and JSON report downloads working
Recent scan history working
Saved scan deletion working
Local AI enrichment working
Private/loopback target blocking covered
Unreachable target handling covered
GitHub Actions passing
```

## Current Scope

This project intentionally does not implement mass scanning, port scanning, subdomain enumeration, credential brute forcing, automatic exploitation, WAF bypass, stored XSS exploitation, DOM XSS execution, SSRF exploitation, XXE exploitation, command injection exploitation, CVE matching, or full browser automation.

The goal is a controlled, explainable, portfolio-oriented web security scanner rather than an autonomous exploitation framework.

## Ethical Use

Use this scanner only against systems you own, intentionally vulnerable labs, or systems for which you have explicit authorization to test.

Unauthorized security testing may violate laws, contracts, or organizational policies.

## Project Status

**v1.1.1 Web MVP: complete and validated.**

Current capabilities include deterministic scanning, browser-based passive public-target scanning, explicitly authorized local active scanning for DVWA SQLi/reflected XSS, Nuclei allowlisted templates, the dedicated second-order SQLi lab, and WPScan WordPress assessment, isolated external-scanner workers without Docker socket exposure, Web audit logging, optional local AI enrichment, structured HTML and JSON reporting, scan history, Docker deployment, automated testing, GitHub Actions CI, and CI/CD-compatible risk gating.
