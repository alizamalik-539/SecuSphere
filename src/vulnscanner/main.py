import argparse

from vulnscanner.http_client import fetch_url
from vulnscanner.checks.security_headers import check_security_headers


def parse_args():
    parser = argparse.ArgumentParser(
        description="AI Web Vulnerability Scanner"
    )

    parser.add_argument(
        "target",
        help="Target URL to scan"
    )

    return parser.parse_args()


def main():
    args = parse_args()

    response = fetch_url(args.target)
    findings = check_security_headers(response)

    print(f"Target: {response.url}")
    print(f"HTTP Status: {response.status_code}")
    print(f"Findings: {len(findings)}")

    for finding in findings:
        print(
            f"- {finding.title} | "
            f"{finding.severity} | "
            f"{finding.confidence}"
        )


if __name__ == "__main__":
    main()
