"""HTTP security header audit from supplied header text."""

from __future__ import annotations

from .findings import Finding

_REQUIRED = {
    "strict-transport-security": ("high", "Add Strict-Transport-Security with a long max-age and includeSubDomains."),
    "content-security-policy": (
        "medium",
        "Add a restrictive Content-Security-Policy; avoid unsafe-inline where possible.",
    ),
    "x-content-type-options": ("low", "Set X-Content-Type-Options: nosniff."),
    "referrer-policy": ("low", "Set a privacy-preserving Referrer-Policy such as strict-origin-when-cross-origin."),
    "permissions-policy": ("low", "Set Permissions-Policy to disable unused browser features."),
}


def parse_headers(text: str) -> dict[str, str]:
    """Parse header text into a lowercase name-to-value mapping.

    A repeated header keeps every value, joined with ", " in the
    order seen, instead of silently dropping all but the last one:
    audits that read the combined value (for example a second
    Content-Security-Policy line) must not miss it. A line starting
    with whitespace continues the previous header's value.
    """
    headers: dict[str, str] = {}
    current: str | None = None
    for line in text.splitlines():
        if line[:1] in (" ", "\t") and current is not None:
            headers[current] = f"{headers[current]} {line.strip()}".strip()
            continue
        if ":" not in line:
            current = None
            continue
        name, value = line.split(":", 1)
        name = name.strip().lower()
        if not name:
            current = None
            continue
        value = value.strip()
        if name in headers:
            headers[name] = f"{headers[name]}, {value}" if value else headers[name]
        else:
            headers[name] = value
        current = name
    return headers


def audit_headers(text: str) -> list[Finding]:
    headers = parse_headers(text)
    findings: list[Finding] = []
    for name, (severity, fix) in _REQUIRED.items():
        if name not in headers:
            findings.append(Finding("headers", f"Missing {name} header", severity, f"{name} not present", fix))
    hsts = headers.get("strict-transport-security", "")
    if hsts:
        max_age = None
        for directive in hsts.replace(",", ";").split(";"):
            directive = directive.strip().lower()
            if directive.startswith("max-age="):
                try:
                    max_age = int(directive.removeprefix("max-age=").strip().strip('"'))
                except ValueError:
                    max_age = None
        if max_age is None or max_age < 31_536_000:
            findings.append(
                Finding(
                    "headers",
                    "HSTS max-age is missing or under one year",
                    "medium",
                    f"Strict-Transport-Security: {hsts}",
                    "Set Strict-Transport-Security with max-age of at least 31536000 and includeSubDomains.",
                )
            )
    xcto = headers.get("x-content-type-options", "")
    if xcto and xcto.strip().lower() != "nosniff":
        findings.append(
            Finding(
                "headers",
                "X-Content-Type-Options is not nosniff",
                "low",
                f"X-Content-Type-Options: {xcto}",
                "Set X-Content-Type-Options: nosniff.",
            )
        )
    csp = headers.get("content-security-policy", "")
    # CSP directive names and keyword sources are case-insensitive,
    # so the keyword checks run on a lowercased copy: a policy
    # written as "Script-Src 'Unsafe-Inline'" must not slip past.
    csp_lower = csp.lower()
    if "unsafe-inline" in csp_lower:
        findings.append(
            Finding(
                "headers",
                "CSP allows unsafe-inline",
                "medium",
                "Content-Security-Policy contains unsafe-inline",
                "Remove unsafe-inline; use nonces or hashes.",
            )
        )
    if "unsafe-eval" in csp_lower:
        findings.append(
            Finding(
                "headers",
                "CSP allows unsafe-eval",
                "medium",
                "Content-Security-Policy contains unsafe-eval",
                "Remove unsafe-eval and refactor eval-like code.",
            )
        )
    if "x-frame-options" not in headers and "frame-ancestors" not in csp_lower:
        findings.append(
            Finding(
                "headers",
                "Missing clickjacking protection",
                "medium",
                "No X-Frame-Options and no CSP frame-ancestors",
                "Set X-Frame-Options or CSP frame-ancestors.",
            )
        )
    server = headers.get("server", "")
    if any(ch.isdigit() for ch in server):
        findings.append(
            Finding(
                "headers",
                "Server header discloses version",
                "low",
                f"Server: {server}",
                "Remove version details from the Server header.",
            )
        )
    return findings
