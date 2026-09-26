import json
import os
import subprocess
from urllib.parse import urlparse

import requests

from vulnscanner.models import Finding


class WPScanExecutionError(RuntimeError):
    pass


def validate_wpscan_lab_target(target_url: str) -> None:
    parsed = urlparse(target_url)

    if parsed.hostname not in {"localhost", "127.0.0.1"}:
        raise WPScanExecutionError(
            "WPScan lab checks are restricted "
            "to the local WordPress lab"
        )

    if parsed.port != 8081:
        raise WPScanExecutionError(
            "WPScan lab target must use local WordPress "
            "lab port 8081"
        )


def _confidence_label(value: int | None) -> str:
    if value is None:
        return "Medium"

    if value >= 90:
        return "High"

    if value >= 60:
        return "Medium"

    return "Low"


def _interesting_finding_to_finding(data: dict) -> Finding:
    finding_type = data.get("type", "unknown")

    titles = {
        "headers": "WordPress HTTP Headers Disclosed",
        "robots_txt": "WordPress robots.txt Discovered",
        "xmlrpc": "WordPress XML-RPC Enabled",
        "readme": "WordPress Readme Exposed",
        "wp_cron": "WordPress External WP-Cron Enabled",
    }

    severities = {
        "headers": "Informational",
        "robots_txt": "Informational",
        "xmlrpc": "Informational",
        "readme": "Low",
        "wp_cron": "Informational",
    }

    remediation = {
        "headers": (
            "Review unnecessary server and technology disclosure "
            "headers and minimize exposed version information."
        ),
        "robots_txt": (
            "Review robots.txt entries and ensure they do not expose "
            "sensitive or unintended application paths."
        ),
        "xmlrpc": (
            "Disable or restrict XML-RPC if it is not required by the "
            "WordPress deployment."
        ),
        "readme": (
            "Remove or restrict public access to unnecessary WordPress "
            "readme files."
        ),
        "wp_cron": (
            "Review whether public WP-Cron access is required and "
            "consider a controlled server-side cron configuration."
        ),
    }

    entries = data.get("interesting_entries") or []
    found_by = data.get("found_by", "WPScan")

    evidence_parts = [f"Detected by WPScan via {found_by}"]

    if entries:
        evidence_parts.append(
            "observed: " + "; ".join(str(item) for item in entries)
        )

    return Finding(
        title=titles.get(
            finding_type,
            data.get("to_s") or f"WPScan Finding: {finding_type}",
        ),
        url=data.get("url", ""),
        severity=severities.get(
            finding_type,
            "Informational",
        ),
        confidence=_confidence_label(data.get("confidence")),
        evidence="; ".join(evidence_parts),
        remediation=remediation.get(
            finding_type,
            (
                "Review the WordPress condition identified by WPScan "
                "and apply appropriate hardening."
            ),
        ),
        category="WordPress Security",
    )


def _component_finding(
    component_type: str,
    slug: str,
    data: dict,
) -> Finding:
    version_data = data.get("version") or {}
    version = version_data.get("number")
    confidence = (
        version_data.get("confidence")
        or data.get("confidence")
    )

    outdated = bool(data.get("outdated"))

    evidence_parts = [
        f"WPScan detected WordPress {component_type}: {slug}"
    ]

    if version:
        evidence_parts.append(f"version: {version}")

    if outdated:
        evidence_parts.append("component marked outdated by WPScan")

    return Finding(
        title=(
            f"WordPress {component_type.title()} Detected: {slug}"
        ),
        url=data.get("location", ""),
        severity="Low" if outdated else "Informational",
        confidence=_confidence_label(confidence),
        evidence="; ".join(evidence_parts),
        remediation=(
            f"Keep the WordPress {component_type} updated and remove "
            "it if it is not required."
        ),
        category="WordPress Component",
    )


def parse_wpscan_output(output: str) -> dict:
    try:
        data = json.loads(output)
    except json.JSONDecodeError as exc:
        raise WPScanExecutionError(
            "WPScan returned invalid JSON output"
        ) from exc

    if data.get("not_fully_configured"):
        raise WPScanExecutionError(
            data["not_fully_configured"]
        )

    return data


def wpscan_data_to_findings(data: dict) -> list[Finding]:
    findings: list[Finding] = []

    for item in data.get("interesting_findings") or []:
        findings.append(
            _interesting_finding_to_finding(item)
        )

    version = data.get("version")

    if isinstance(version, dict) and version.get("number"):
        findings.append(
            Finding(
                title=(
                    "WordPress Version Detected: "
                    f"{version['number']}"
                ),
                url=data.get("target_url", ""),
                severity=(
                    "Low"
                    if version.get("status") == "outdated"
                    else "Informational"
                ),
                confidence=_confidence_label(
                    version.get("confidence")
                ),
                evidence=(
                    "WPScan detected WordPress core version "
                    f"{version['number']}"
                ),
                remediation=(
                    "Keep WordPress core updated to a supported "
                    "version."
                ),
                category="WordPress Component",
            )
        )

    theme = data.get("main_theme")

    if isinstance(theme, dict) and theme.get("slug"):
        findings.append(
            _component_finding(
                "theme",
                theme["slug"],
                theme,
            )
        )

    plugins = data.get("plugins") or {}

    if isinstance(plugins, dict):
        for slug, plugin in plugins.items():
            if isinstance(plugin, dict):
                findings.append(
                    _component_finding(
                        "plugin",
                        slug,
                        plugin,
                    )
                )

    return findings


def run_wpscan_docker(
    target_url: str,
    docker_network: str | None = None,
    timeout_seconds: int = 120,
) -> list[Finding]:
    command = [
        "docker",
        "run",
        "--rm",
    ]

    if docker_network:
        command.extend(
            [
                "--network",
                docker_network,
            ]
        )

    command.extend(
        [
            "wpscanteam/wpscan:latest",
            "--url",
            target_url,
            "--format",
            "json",
            "--no-update",
        ]
    )

    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise WPScanExecutionError(
            "WPScan scan timed out"
        ) from exc
    except OSError as exc:
        raise WPScanExecutionError(
            "Unable to start Docker/WPScan"
        ) from exc

    if completed.returncode != 0:
        error = (
            completed.stderr.strip()
            or completed.stdout.strip()
            or "Unknown WPScan error"
        )
        raise WPScanExecutionError(error)

    data = parse_wpscan_output(completed.stdout)

    return wpscan_data_to_findings(data)

def run_wpscan_worker(
    worker_url: str | None = None,
    timeout_seconds: int = 130,
) -> list[Finding]:
    url = worker_url or os.getenv(
        "WPSCAN_WORKER_URL",
        "http://host.docker.internal:8787/scan",
    )

    try:
        response = requests.post(
            url,
            json={},
            timeout=timeout_seconds,
        )
    except requests.RequestException as exc:
        raise WPScanExecutionError(
            "Unable to reach WPScan worker"
        ) from exc

    if response.status_code != 200:
        try:
            payload = response.json()
        except ValueError:
            payload = {}

        detail = (
            payload.get("details")
            or payload.get("error")
            or response.text.strip()
            or f"HTTP {response.status_code}"
        )

        raise WPScanExecutionError(
            f"WPScan worker failed: {detail}"
        )

    try:
        payload = response.json()
    except ValueError as exc:
        raise WPScanExecutionError(
            "WPScan worker returned invalid JSON"
        ) from exc

    result = payload.get("result")

    if not isinstance(result, dict):
        raise WPScanExecutionError(
            "WPScan worker response did not contain a result"
        )

    return wpscan_data_to_findings(result)
