import argparse

from vulnscanner.checks.security_headers import check_security_headers
from vulnscanner.http_client import HttpClientError, fetch_url
from vulnscanner.recon import collect_basic_recon
from vulnscanner.url_utils import validate_url


def parse_args():
    parser = argparse.ArgumentParser(
        description="AI Web Vulnerability Scanner"
    )

    parser.add_argument(
        "target",
        help="Target URL to scan"
    )

    return parser.parse_args()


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
    findings = check_security_headers(response)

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

    print("\n=== Security Findings ===")
    print(f"Findings: {len(findings)}")

    for finding in findings:
        print(
            f"- {finding.title} | "
            f"{finding.severity} | "
            f"{finding.confidence}"
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
