import json
import os
import subprocess

import requests
from dataclasses import dataclass, field
from pathlib import Path

from vulnscanner.models import Finding


@dataclass(slots=True)
class NucleiResult:
    template_id: str
    name: str
    severity: str
    url: str
    matched_at: str
    extracted_results: list[str]
    cwe_ids: list[str]
    cve_ids: list[str] = field(default_factory=list)
    description: str = ""
    remediation: str = ""
    template_url: str = ""


class NucleiExecutionError(RuntimeError):
    pass


NUCLEI_SEVERITY_MAP = {
    "info": "Informational",
    "low": "Low",
    "medium": "Medium",
    "high": "High",
    "critical": "Critical",
}


def parse_nuclei_line(line: str) -> NucleiResult:
    data = json.loads(line)

    info = data.get("info", {})
    classification = info.get("classification", {})

    cwe_ids = classification.get("cwe-id") or []
    cve_ids = classification.get("cve-id") or []

    if isinstance(cwe_ids, str):
        cwe_ids = [cwe_ids]

    if isinstance(cve_ids, str):
        cve_ids = [cve_ids]

    return NucleiResult(
        template_id=data.get("template-id", ""),
        name=info.get("name", ""),
        severity=info.get("severity", "info"),
        url=data.get("url", ""),
        matched_at=data.get("matched-at", ""),
        extracted_results=data.get("extracted-results") or [],
        cwe_ids=cwe_ids,
        cve_ids=cve_ids,
        description=info.get("description", ""),
        remediation=info.get("remediation", ""),
        template_url=data.get("template-url", ""),
    )


def parse_nuclei_output(output: str) -> list[NucleiResult]:
    results: list[NucleiResult] = []

    for line in output.splitlines():
        line = line.strip()

        if not line:
            continue

        results.append(parse_nuclei_line(line))

    return results


def nuclei_result_to_finding(result: NucleiResult) -> Finding:
    severity = NUCLEI_SEVERITY_MAP.get(
        result.severity.lower(),
        "Informational",
    )

    evidence_parts = [
        f"Nuclei template {result.template_id} matched",
    ]

    if result.matched_at:
        evidence_parts.append(f"at {result.matched_at}")

    if result.extracted_results:
        evidence_parts.append(
            "extracted: " + ", ".join(result.extracted_results)
        )

    if result.template_url:
        evidence_parts.append(
            f"template: {result.template_url}"
        )

    return Finding(
        title=result.name or result.template_id,
        url=result.matched_at or result.url,
        severity=severity,
        confidence="Medium",
        evidence="; ".join(evidence_parts),
        remediation=(
            result.remediation
            or (
                "Review the condition identified by the Nuclei template "
                "and apply the appropriate security remediation."
            )
        ),
        cwe=", ".join(result.cwe_ids) if result.cwe_ids else None,
        cve=", ".join(result.cve_ids) if result.cve_ids else None,
        description=result.description or None,
        category="Nuclei",
    )


def run_nuclei_docker(
    target_url: str,
    template_path: str | list[str],
    docker_network: str | None = None,
    templates_host_dir: str | Path | None = None,
    timeout_seconds: int = 30,
) -> list[Finding]:
    if templates_host_dir is None:
        templates_host_dir = Path.home() / "Tools" / "nuclei-templates"

    templates_host_dir = Path(templates_host_dir).expanduser().resolve()

    if not templates_host_dir.exists():
        raise NucleiExecutionError(
            f"Nuclei templates directory not found: {templates_host_dir}"
        )

    command = [
        "docker",
        "run",
        "--rm",
    ]

    if docker_network:
        command.extend(["--network", docker_network])

    command.extend(
        [
            "-v",
            f"{templates_host_dir}:/root/nuclei-templates:ro",
            "projectdiscovery/nuclei:latest",
            "-duc",
            "-u",
            target_url,
        ]
    )

    template_paths = (
        [template_path]
        if isinstance(template_path, str)
        else template_path
    )

    for item in template_paths:
        command.extend(
            [
                "-t",
                f"/root/nuclei-templates/{item}",
            ]
        )

    command.extend(
        [
            "-fr",
            "-timeout",
            "3",
            "-retries",
            "0",
            "-j",
            "-or",
            "-ot",
            "-silent",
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
        raise NucleiExecutionError("Nuclei scan timed out") from exc
    except OSError as exc:
        raise NucleiExecutionError(
            "Unable to start Docker/Nuclei"
        ) from exc

    if completed.returncode != 0:
        error = completed.stderr.strip() or "Unknown Nuclei error"
        raise NucleiExecutionError(error)

    results = parse_nuclei_output(completed.stdout)

    return [
        nuclei_result_to_finding(result)
        for result in results
    ]


def get_docker_container_ip(
    container_name: str = "dvwa-dvwa-1",
    network: str = "dvwa_dvwa",
) -> str:
    try:
        completed = subprocess.run(
            ["docker", "inspect", container_name],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise NucleiExecutionError(
            "Docker inspect timed out"
        ) from exc
    except OSError as exc:
        raise NucleiExecutionError(
            "Unable to inspect Docker container"
        ) from exc

    if completed.returncode != 0:
        error = completed.stderr.strip() or "Docker inspect failed"
        raise NucleiExecutionError(error)

    try:
        data = json.loads(completed.stdout)
        ip_address = (
            data[0]["NetworkSettings"]["Networks"][network]["IPAddress"]
        )
    except (KeyError, IndexError, TypeError, json.JSONDecodeError) as exc:
        raise NucleiExecutionError(
            "Unable to resolve DVWA container IP"
        ) from exc

    if not ip_address:
        raise NucleiExecutionError(
            "DVWA container has no IP address"
        )

    return ip_address

def run_nuclei_worker(
    worker_url: str | None = None,
    timeout_seconds: int = 100,
) -> list[Finding]:
    url = worker_url or os.getenv(
        "NUCLEI_WORKER_URL",
        "http://host.docker.internal:8788/scan",
    )

    try:
        response = requests.post(
            url,
            json={},
            timeout=timeout_seconds,
        )
    except requests.RequestException as exc:
        raise NucleiExecutionError(
            "Unable to reach Nuclei worker"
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

        raise NucleiExecutionError(
            f"Nuclei worker failed: {detail}"
        )

    try:
        payload = response.json()
    except ValueError as exc:
        raise NucleiExecutionError(
            "Nuclei worker returned invalid JSON"
        ) from exc

    results = payload.get("results")

    if not isinstance(results, list):
        raise NucleiExecutionError(
            "Nuclei worker response did not contain results"
        )

    try:
        parsed_results = [
            parse_nuclei_line(json.dumps(item))
            for item in results
        ]
    except (TypeError, json.JSONDecodeError) as exc:
        raise NucleiExecutionError(
            "Nuclei worker returned invalid result data"
        ) from exc

    return [
        nuclei_result_to_finding(result)
        for result in parsed_results
    ]
