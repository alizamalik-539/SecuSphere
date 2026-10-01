import argparse
from urllib.parse import urlparse

from vulnscanner.ai.analyzer import AIAnalysisError, enrich_finding
from vulnscanner.checks.cookies import check_cookie_security
from vulnscanner.checks.http_metadata import (
    check_http_metadata,
    collect_http_metadata,
)
from vulnscanner.checks.security_headers import check_security_headers
from vulnscanner.checks.sqli import check_dvwa_sqli
from vulnscanner.checks.second_order_sqli import check_second_order_sqli
from vulnscanner.checks.xss import check_dvwa_reflected_xss
from vulnscanner.directory_enum import enumerate_directories
from vulnscanner.dvwa_auth import DVWAAuthError, login_dvwa
from vulnscanner.nuclei import (
    NucleiExecutionError,
    get_docker_container_ip,
    run_nuclei_docker,
)
from vulnscanner.wpscan import (
    WPScanExecutionError,
    run_wpscan_docker,
    validate_wpscan_lab_target,
)
from vulnscanner.http_client import (
    HttpClient,
    HttpClientError,
    fetch_url,
)
from vulnscanner.recon import collect_basic_recon
from vulnscanner.reporting.html_report import generate_html_report
from vulnscanner.reporting.json_report import generate_json_report
from vulnscanner.risk import apply_risk_scores
from vulnscanner.owasp import apply_owasp_mappings
from vulnscanner.risk_gate import count_risks, meets_risk_threshold
from vulnscanner.tls import TLSError, check_tls_security, inspect_tls
from vulnscanner.url_utils import validate_url


AI_SEVERITIES = {
    "Medium",
    "High",
    "Critical",
}


def parse_args():
    parser = argparse.ArgumentParser(
        description="AI Web Vulnerability Scanner"
    )

    parser.add_argument(
        "target",
        help="Target URL to scan",
    )

    parser.add_argument(
        "--enumerate",
        action="store_true",
        help="Run controlled directory enumeration",
    )

    parser.add_argument(
        "--active-lab",
        action="store_true",
        help=(
            "Run controlled SQLi and reflected XSS checks "
            "against the local DVWA lab only"
        ),
    )

    parser.add_argument(
        "--second-order-lab",
        action="store_true",
        help=(
            "Run controlled second-order SQL injection check "
            "against the dedicated local lab only"
        ),
    )

    parser.add_argument(
        "--nuclei-lab",
        action="store_true",
        help=(
            "Run selected Nuclei checks against "
            "the local DVWA lab only"
        ),
    )

    parser.add_argument(
        "--wpscan-lab",
        action="store_true",
        help=(
            "Run WPScan against the dedicated local "
            "WordPress lab only"
        ),
    )

    parser.add_argument(
        "--ai",
        action="store_true",
        help=(
            "Enrich Medium, High, and Critical findings "
            "using the local Ollama model"
        ),
    )

    parser.add_argument(
        "--report",
        metavar="PATH",
        help=(
            "Generate an HTML security report "
            "at the specified path"
        ),
    )

    parser.add_argument(
        "--json",
        metavar="PATH",
        help=(
            "Generate a machine-readable JSON report "
            "at the specified path"
        ),
    )

    parser.add_argument(
        "--fail-on-risk",
        choices=[
            "informational",
            "low",
            "medium",
            "high",
            "critical",
        ],
        help=(
            "Return a non-zero exit code when a finding "
            "meets or exceeds the selected risk level"
        ),
    )

    return parser.parse_args()


def has_active_execution_error(*errors: str | None) -> bool:
    return any(error is not None for error in errors)


def build_origin(url: str) -> str:
    parsed = urlparse(url)

    origin = f"{parsed.scheme}://{parsed.hostname}"

    if parsed.port:
        origin += f":{parsed.port}"

    return origin


def main() -> int:
    args = parse_args()

    try:
        target = validate_url(args.target)
    except ValueError as exc:
        print(f"Error: {exc}")
        return 2

    try:
        response = fetch_url(target)
    except HttpClientError as exc:
        print(f"Error: {exc}")
        return 1

    recon = collect_basic_recon(response)
    http_metadata = collect_http_metadata(response)

    findings = []
    findings.extend(check_security_headers(response))
    findings.extend(check_cookie_security(response))
    findings.extend(check_http_metadata(response))

    tls_info = None
    tls_error = None

    if recon.scheme == "https":
        try:
            tls_info = inspect_tls(recon.final_url)
            findings.extend(
                check_tls_security(
                    recon.final_url,
                    tls_info,
                )
            )
        except TLSError as exc:
            tls_error = str(exc)

    directory_results = []

    if args.enumerate:
        directory_results = enumerate_directories(
            recon.final_url
        )

    active_findings = []
    active_error = None
    active_base = None

    if args.active_lab:
        parsed_target = urlparse(target)

        if parsed_target.hostname not in {
            "localhost",
            "127.0.0.1",
        }:
            active_error = (
                "Active checks are restricted to the local lab"
            )
        else:
            client = HttpClient()

            try:
                origin = build_origin(target)

                active_base = login_dvwa(
                    client,
                    origin,
                )

                active_findings.extend(
                    check_dvwa_sqli(
                        client,
                        active_base,
                    )
                )

                active_findings.extend(
                    check_dvwa_reflected_xss(
                        client,
                        active_base,
                    )
                )

                findings.extend(active_findings)

            except (
                HttpClientError,
                DVWAAuthError,
            ) as exc:
                active_error = str(exc)

            finally:
                client.close()

    second_order_findings = []
    second_order_error = None
    second_order_base = None

    if args.second_order_lab:
        parsed_target = urlparse(target)

        if parsed_target.hostname not in {
            "localhost",
            "127.0.0.1",
        }:
            second_order_error = (
                "Second-order SQLi checks are restricted "
                "to the local lab"
            )
        else:
            client = HttpClient()

            try:
                second_order_base = build_origin(target)

                second_order_findings = check_second_order_sqli(
                    client,
                    second_order_base,
                )

                findings.extend(second_order_findings)

            except HttpClientError as exc:
                second_order_error = str(exc)

            finally:
                client.close()

    nuclei_findings = []
    nuclei_error = None

    if args.nuclei_lab:
        parsed_target = urlparse(target)

        if parsed_target.hostname not in {
            "localhost",
            "127.0.0.1",
        }:
            nuclei_error = (
                "Nuclei lab checks are restricted to the local DVWA lab"
            )
        else:
            try:
                dvwa_ip = get_docker_container_ip()
                nuclei_target = f"http://{dvwa_ip}/"

                nuclei_findings = run_nuclei_docker(
                    target_url=nuclei_target,
                    template_path=[
                        "http/technologies/php-detect.yaml",
                        "http/technologies/apache/apache-detect.yaml",
                        "http/miscellaneous/robots-txt-endpoint.yaml",
                        "http/exposures/configs/phpinfo-files.yaml",
                    ],
                    docker_network="dvwa_dvwa",
                )

                internal_base = f"http://{dvwa_ip}"
                public_base = (
                    f"{parsed_target.scheme}://{parsed_target.netloc}"
                )

                for finding in nuclei_findings:
                    finding.url = finding.url.replace(
                        internal_base,
                        public_base,
                    )
                    finding.evidence = finding.evidence.replace(
                        internal_base,
                        public_base,
                    )

                findings.extend(nuclei_findings)

            except NucleiExecutionError as exc:
                nuclei_error = str(exc)

    wpscan_findings = []
    wpscan_error = None

    if args.wpscan_lab:
        parsed_target = urlparse(target)

        try:
            validate_wpscan_lab_target(target)

            wpscan_findings = run_wpscan_docker(
                target_url="http://wordpress",
                docker_network="wordpress_default",
            )

            public_base = (
                f"{parsed_target.scheme}://{parsed_target.netloc}"
            )

            for finding in wpscan_findings:
                finding.url = finding.url.replace(
                    "http://wordpress",
                    public_base,
                )
                finding.evidence = finding.evidence.replace(
                    "http://wordpress",
                    public_base,
                )

            findings.extend(wpscan_findings)

        except WPScanExecutionError as exc:
            wpscan_error = str(exc)

    apply_risk_scores(findings)
    apply_owasp_mappings(findings)

    ai_enriched_count = 0
    ai_errors = []

    if args.ai:
        print("\n=== Local AI Enrichment ===")

        eligible_findings = [
            finding
            for finding in findings
            if finding.severity in AI_SEVERITIES
        ]

        print(
            f"Eligible findings: "
            f"{len(eligible_findings)}"
        )

        for finding in eligible_findings:
            print(
                f"Analyzing: {finding.title}"
            )

            try:
                enrich_finding(finding)
                ai_enriched_count += 1

            except AIAnalysisError as exc:
                error = (
                    f"{finding.title}: {exc}"
                )
                ai_errors.append(error)
                print(f"AI Error: {error}")

        print(
            f"AI findings enriched: "
            f"{ai_enriched_count}"
        )

    print("\n=== Reconnaissance ===")
    print(f"Final URL: {recon.final_url}")
    print(f"HTTP Status: {recon.status_code}")
    print(f"Scheme: {recon.scheme}")
    print(f"Hostname: {recon.hostname}")
    print(f"Port: {recon.port}")
    print(f"Path: {recon.path}")
    print(f"Query params: {recon.query_params}")
    print(f"Page title: {recon.page_title}")
    print(f"Links found: {len(recon.links)}")
    print(f"Forms found: {len(recon.forms)}")

    for form in recon.forms:
        print(
            f"- Form: {form.method} | "
            f"{form.action} | "
            f"Inputs: {form.inputs}"
        )

    print("\n=== HTTP Metadata ===")
    print(f"Server: {http_metadata['server']}")
    print(f"Content-Type: {http_metadata['content_type']}")
    print(f"Content-Length: {http_metadata['content_length']}")
    print(f"Redirects: {http_metadata['redirects']}")

    print("\n=== TLS Analysis ===")

    if tls_info:
        print(f"Hostname: {tls_info.hostname}")
        print(f"Port: {tls_info.port}")
        print(f"Protocol: {tls_info.protocol}")
        print(f"Cipher: {tls_info.cipher}")
        print(f"Subject: {tls_info.certificate_subject}")
        print(f"Issuer: {tls_info.certificate_issuer}")
        print(f"Valid from: {tls_info.valid_from}")
        print(f"Valid until: {tls_info.valid_until}")
        print(f"Days remaining: {tls_info.days_remaining}")
    elif tls_error:
        print(f"TLS Error: {tls_error}")
    else:
        print("Skipped: target is not using HTTPS")

    if args.enumerate:
        print("\n=== Directory Enumeration ===")
        print(f"Paths checked: {len(directory_results)}")

        for result in directory_results:
            line = (
                f"- {result.status_code} | "
                f"{result.classification} | "
                f"{result.path}"
            )

            if result.location:
                line += f" | Location: {result.location}"

            print(line)

    if args.active_lab:
        print("\n=== Controlled Active Lab Checks ===")

        if active_error:
            print(f"Error: {active_error}")
        else:
            print(f"DVWA Base: {active_base}")
            print(
                f"Active findings added: "
                f"{len(active_findings)}"
            )

    if args.second_order_lab:
        print("\n=== Second-Order SQLi Local Lab ===")

        if second_order_error:
            print(f"Error: {second_order_error}")
        else:
            print(f"Lab Base: {second_order_base}")
            print(
                f"Second-order SQLi findings added: "
                f"{len(second_order_findings)}"
            )

    if args.nuclei_lab:
        print("\n=== Nuclei Local Lab ===")

        if nuclei_error:
            print(f"Error: {nuclei_error}")
        else:
            print(
                f"Nuclei findings added: "
                f"{len(nuclei_findings)}"
            )

    if args.wpscan_lab:
        print("\n=== WPScan Local WordPress Lab ===")

        if wpscan_error:
            print(f"Error: {wpscan_error}")
        else:
            print(
                f"WPScan findings added: "
                f"{len(wpscan_findings)}"
            )

    print("\n=== Security Findings ===")
    print(f"Findings: {len(findings)}")

    for finding in findings:
        cwe = (
            f" | {finding.cwe}"
            if finding.cwe
            else ""
        )

        category = finding.category or "Uncategorized"
        parameter = finding.parameter or "-"
        owasp = finding.owasp_top10 or "N/A"

        print(
            f"- {finding.title} | "
            f"Category: {category} | "
            f"Parameter: {parameter} | "
            f"{finding.severity} | "
            f"{finding.confidence}"
            f"{cwe} | "
            f"OWASP: {owasp} | "
            f"Risk Score: {finding.risk_score} | "
            f"{finding.risk_label}"
        )

        if finding.ai_explanation:
            print(
                f"  AI Explanation: "
                f"{finding.ai_explanation}"
            )
            print(
                f"  AI Potential Impact: "
                f"{finding.ai_potential_impact}"
            )
            print(
                f"  AI Remediation: "
                f"{finding.ai_recommended_remediation}"
            )

    if args.ai and ai_errors:
        print("\n=== AI Errors ===")

        for error in ai_errors:
            print(f"- {error}")

    if args.report:
        report_path = generate_html_report(
            target=recon.final_url,
            findings=findings,
            output_path=args.report,
        )

        print("\n=== HTML Report ===")
        print(f"Report generated: {report_path}")

    if args.json:
        json_path = generate_json_report(
            target=recon.final_url,
            findings=findings,
            output_path=args.json,
        )

        print("\n=== JSON Report ===")
        print(f"JSON report generated: {json_path}")

    risk_counts = count_risks(
        findings
    )

    print("\n=== Scan Summary ===")
    print(f"Total findings: {len(findings)}")
    print(f"Critical: {risk_counts['Critical']}")
    print(f"High: {risk_counts['High']}")
    print(f"Medium: {risk_counts['Medium']}")
    print(f"Low: {risk_counts['Low']}")
    print(
        f"Informational: "
        f"{risk_counts['Informational']}"
    )

    if args.ai:
        print(
            f"AI enriched: "
            f"{ai_enriched_count}"
        )

    active_execution_failed = has_active_execution_error(
        active_error,
        second_order_error,
        nuclei_error,
        wpscan_error,
    )

    if active_execution_failed:
        print("Scan status: completed with active-scan errors")
        return 2

    print("Scan status: completed")

    if args.fail_on_risk:
        threshold = args.fail_on_risk.capitalize()

        threshold_met = meets_risk_threshold(
            findings,
            threshold,
        )

        print("\n=== Risk Gate ===")
        print(f"Threshold: {threshold}")

        if threshold_met:
            print("Result: threshold met")
            return 3

        print("Result: threshold not met")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
