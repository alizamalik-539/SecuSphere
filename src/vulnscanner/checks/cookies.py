from http.cookies import SimpleCookie

from requests import Response

from vulnscanner.models import Finding


def check_cookie_security(
    response: Response,
) -> list[Finding]:
    findings = []

    set_cookie_headers = response.raw.headers.getlist(
        "Set-Cookie"
    )

    for header in set_cookie_headers:
        cookies = SimpleCookie()
        cookies.load(header)

        for cookie_name, morsel in cookies.items():
            if not morsel["httponly"]:
                findings.append(
                    Finding(
                        title=(
                            f"Cookie Missing HttpOnly: "
                            f"{cookie_name}"
                        ),
                        url=response.url,
                        severity="Medium",
                        confidence="High",
                        evidence=(
                            f"Cookie '{cookie_name}' was set "
                            "without the HttpOnly attribute."
                        ),
                        remediation=(
                            "Set the HttpOnly attribute on "
                            "session and sensitive cookies."
                        ),
                        category="Cookie Security",
                    )
                )

            if not morsel["secure"]:
                findings.append(
                    Finding(
                        title=(
                            f"Cookie Missing Secure: "
                            f"{cookie_name}"
                        ),
                        url=response.url,
                        severity="Low",
                        confidence="High",
                        evidence=(
                            f"Cookie '{cookie_name}' was set "
                            "without the Secure attribute."
                        ),
                        remediation=(
                            "Serve the application over HTTPS "
                            "and set the Secure attribute on "
                            "sensitive cookies."
                        ),
                        category="Cookie Security",
                    )
                )

            if not morsel["samesite"]:
                findings.append(
                    Finding(
                        title=(
                            f"Cookie Missing SameSite: "
                            f"{cookie_name}"
                        ),
                        url=response.url,
                        severity="Low",
                        confidence="High",
                        evidence=(
                            f"Cookie '{cookie_name}' was set "
                            "without the SameSite attribute."
                        ),
                        remediation=(
                            "Set an appropriate SameSite policy, "
                            "such as Lax or Strict, based on "
                            "application needs."
                        ),
                        category="Cookie Security",
                    )
                )

    deduplicated = []
    seen = set()

    for finding in findings:
        key = (
            finding.title,
            finding.url,
            finding.evidence,
        )

        if key in seen:
            continue

        seen.add(key)
        deduplicated.append(finding)

    return deduplicated
