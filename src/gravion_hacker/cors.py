"""CORS policy audit from supplied headers."""

from __future__ import annotations

from .findings import Finding
from .headers import parse_headers


def audit_cors(text: str) -> list[Finding]:
    headers = parse_headers(text)
    findings: list[Finding] = []
    origin = headers.get("access-control-allow-origin", "")
    credentials = headers.get("access-control-allow-credentials", "").lower()
    # A repeated Access-Control-Allow-Origin header arrives
    # joined with ", ", so read the value as origin tokens
    # instead of one exact string: a wildcard hiding beside
    # another origin must not slip past the checks below.
    origin_tokens = {token.strip().lower() for token in origin.split(",") if token.strip()}
    if "null" in origin_tokens:
        # Sandboxed frames and file pages send "Origin: null";
        # allowing that origin lets any such context read the
        # response, which is critical when credentials ride along.
        findings.append(
            Finding(
                "cors",
                "CORS allows null origin",
                "high" if credentials == "true" else "medium",
                "Access-Control-Allow-Origin: null",
                "Never allow the null origin; allow-list exact origins.",
            )
        )
    if "*" in origin_tokens and credentials == "true":
        findings.append(
            Finding(
                "cors",
                "Wildcard CORS with credentials",
                "high",
                "Access-Control-Allow-Origin: * with credentials enabled",
                "Never combine wildcard origin with credentials; allow-list exact origins.",
            )
        )
    elif "*" in origin_tokens:
        findings.append(
            Finding(
                "cors",
                "Wildcard CORS origin",
                "low",
                "Access-Control-Allow-Origin: *",
                "Restrict CORS to trusted origins if the API returns sensitive data.",
            )
        )
    vary_tokens = {
        token.strip().lower()
        for token in headers.get("vary", "").split(",")
        if token.strip()
    }
    if origin and origin_tokens != {"*"} and not ({"origin", "*"} & vary_tokens):
        findings.append(
            Finding(
                "cors",
                "CORS response missing Vary: Origin",
                "low",
                "Specific CORS origin without Vary: Origin",
                "Add Vary: Origin to prevent cache confusion.",
            )
        )
    methods = headers.get("access-control-allow-methods", "")
    # Method names are whole comma-separated tokens: a custom
    # method such as DELETEX is not DELETE.
    method_tokens = {token.strip().upper() for token in methods.split(",") if token.strip()}
    if "DELETE" in method_tokens and "*" in origin_tokens:
        findings.append(
            Finding(
                "cors",
                "Wildcard CORS allows DELETE",
                "medium",
                "DELETE allowed for wildcard origin",
                "Limit methods per origin and require authorization checks server-side.",
            )
        )
    return findings
