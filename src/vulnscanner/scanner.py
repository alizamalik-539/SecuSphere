from collections.abc import Callable
from dataclasses import dataclass, field

from requests import Response

from vulnscanner.ai.analyzer import AIAnalysisError, enrich_finding
from vulnscanner.checks.cookies import check_cookie_security
from vulnscanner.checks.http_metadata import check_http_metadata, collect_http_metadata
from vulnscanner.checks.security_headers import check_security_headers
from vulnscanner.directory_enum import DirectoryResult, enumerate_directories
from vulnscanner.http_client import fetch_url
from vulnscanner.models import Finding, ReconResult
from vulnscanner.recon import collect_basic_recon
from vulnscanner.reporting.html_report import generate_html_report
from vulnscanner.reporting.json_report import generate_json_report
from vulnscanner.risk import apply_risk_scores
from vulnscanner.owasp import apply_owasp_mappings
from vulnscanner.risk_gate import count_risks
from vulnscanner.tls import TLSInfo, TLSError, check_tls_security, inspect_tls
from vulnscanner.url_utils import validate_url


AI_SEVERITIES = {"Medium", "High", "Critical"}
Fetcher = Callable[[str], Response]


@dataclass(slots=True)
class ScanOptions:
    enumerate: bool = False
    ai: bool = False
    html_report_path: str | None = None
    json_report_path: str | None = None
    extra_findings: list[Finding] = field(default_factory=list)


@dataclass(slots=True)
class ScanResult:
    target: str
    recon: ReconResult
    http_metadata: dict[str, object]
    findings: list[Finding]
    risk_counts: dict[str, int]
    tls_info: TLSInfo | None = None
    tls_error: str | None = None
    directory_results: list[DirectoryResult] = field(default_factory=list)
    ai_enriched_count: int = 0
    ai_errors: list[str] = field(default_factory=list)
    html_report_path: str | None = None
    json_report_path: str | None = None


def run_scan(
    target_url: str,
    options: ScanOptions | None = None,
    fetcher: Fetcher = fetch_url,
) -> ScanResult:
    options = options or ScanOptions()
    target = validate_url(target_url)
    response = fetcher(target)

    recon = collect_basic_recon(response)
    http_metadata = collect_http_metadata(response)

    findings: list[Finding] = []
    findings.extend(check_security_headers(response))
    findings.extend(check_cookie_security(response))
    findings.extend(check_http_metadata(response))
    findings.extend(options.extra_findings)

    tls_info = None
    tls_error = None

    if recon.scheme == "https":
        try:
            tls_info = inspect_tls(recon.final_url)
            findings.extend(check_tls_security(recon.final_url, tls_info))
        except TLSError as exc:
            tls_error = str(exc)

    directory_results: list[DirectoryResult] = []
    if options.enumerate:
        directory_results = enumerate_directories(recon.final_url)

    apply_risk_scores(findings)
    apply_owasp_mappings(findings)

    ai_enriched_count = 0
    ai_errors: list[str] = []

    if options.ai:
        eligible_findings = [
            finding
            for finding in findings
            if finding.severity in AI_SEVERITIES
        ]

        for finding in eligible_findings:
            try:
                enrich_finding(finding)
                ai_enriched_count += 1
            except AIAnalysisError as exc:
                ai_errors.append(f"{finding.title}: {exc}")

    html_report_path = None
    json_report_path = None

    if options.html_report_path:
        html_report_path = str(
            generate_html_report(
                target=recon.final_url,
                findings=findings,
                output_path=options.html_report_path,
            )
        )

    if options.json_report_path:
        json_report_path = str(
            generate_json_report(
                target=recon.final_url,
                findings=findings,
                output_path=options.json_report_path,
            )
        )

    return ScanResult(
        target=target,
        recon=recon,
        http_metadata=http_metadata,
        findings=findings,
        risk_counts=count_risks(findings),
        tls_info=tls_info,
        tls_error=tls_error,
        directory_results=directory_results,
        ai_enriched_count=ai_enriched_count,
        ai_errors=ai_errors,
        html_report_path=html_report_path,
        json_report_path=json_report_path,
    )
