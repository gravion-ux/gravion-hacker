"""Offline JWT audit. Decodes only; never cracks or forges tokens."""

from __future__ import annotations

import base64
import json
import math
import time

from .findings import Finding


def _b64url_decode(segment: str) -> dict:
    padding = "=" * (-len(segment) % 4)
    raw = base64.urlsafe_b64decode(segment + padding)
    decoded = json.loads(raw.decode("utf-8"))
    if not isinstance(decoded, dict):
        raise ValueError("JWT header and payload must be JSON objects")
    return decoded


def _numeric_date(value: object) -> int | None:
    """Return a JWT NumericDate as int seconds, or None if not numeric.

    Booleans are rejected even though bool is an int subclass, so a
    crafted ``"exp": true`` cannot pass as a valid expiry.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return int(value)


def decode_jwt(token: str) -> tuple[dict, dict]:
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("JWT must have three segments")
    return _b64url_decode(parts[0]), _b64url_decode(parts[1])


def audit_jwt(token: str, *, now: int | None = None) -> list[Finding]:
    findings: list[Finding] = []
    try:
        header, payload = decode_jwt(token)
    except Exception as exc:  # noqa: BLE001 - report parse failure as finding
        return [
            Finding(
                "jwt",
                "JWT could not be decoded",
                "info",
                str(exc),
                "Provide a valid three-segment JWT for offline review.",
            )
        ]
    raw_alg = header.get("alg", "")
    if "alg" in header and not isinstance(raw_alg, str):
        findings.append(
            Finding(
                "jwt",
                "JWT alg header is not a string",
                "medium",
                f"alg={raw_alg!r}",
                "Require alg to be a single string naming a strong signing algorithm; reject malformed headers.",
            )
        )
    alg = str(raw_alg).strip().lower()
    if alg in ("none", ""):
        findings.append(
            Finding(
                "jwt",
                "JWT uses alg=none or missing alg",
                "critical",
                f"alg={header.get('alg')}",
                "Reject alg=none; require a strong signing algorithm.",
            )
        )
    if alg.startswith("hs"):
        findings.append(
            Finding(
                "jwt",
                "JWT uses HMAC signing",
                "low",
                f"alg={header.get('alg')}",
                "Ensure the HMAC secret is long, random and rotated; prefer asymmetric signing.",
            )
        )
    current = int(time.time()) if now is None else now
    exp = _numeric_date(payload.get("exp"))
    if "exp" not in payload:
        findings.append(
            Finding(
                "jwt",
                "JWT has no expiry",
                "medium",
                "exp claim missing",
                "Set a short exp claim and enforce it server-side.",
            )
        )
    elif exp is None:
        findings.append(
            Finding(
                "jwt",
                "JWT exp claim is not a numeric date",
                "medium",
                f"exp={payload.get('exp')!r}",
                "Set exp as a NumericDate (seconds since the epoch) and enforce it server-side.",
            )
        )
    elif exp <= current:
        findings.append(
            Finding(
                "jwt",
                "JWT is expired",
                "info",
                f"exp={exp}",
                "Expired tokens must be rejected; issue a fresh token after re-authentication.",
            )
        )
    nbf = _numeric_date(payload.get("nbf"))
    if "nbf" in payload and nbf is None:
        findings.append(
            Finding(
                "jwt",
                "JWT nbf claim is not a numeric date",
                "medium",
                f"nbf={payload.get('nbf')!r}",
                "Set nbf as a NumericDate (seconds since the epoch) and enforce it server-side.",
            )
        )
    if nbf is not None and nbf > current:
        findings.append(
            Finding(
                "jwt",
                "JWT is not yet valid",
                "info",
                f"nbf={nbf}",
                "Tokens must be rejected before their nbf time; check issuer and verifier clocks.",
            )
        )
    iat = _numeric_date(payload.get("iat"))
    if "iat" in payload and iat is None:
        findings.append(
            Finding(
                "jwt",
                "JWT iat claim is not a numeric date",
                "medium",
                f"iat={payload.get('iat')!r}",
                "Set iat as a NumericDate (seconds since the epoch) and validate it server-side.",
            )
        )
    if iat is not None and iat > current:
        findings.append(
            Finding(
                "jwt",
                "JWT issued-at time is in the future",
                "low",
                f"iat={iat}",
                "Investigate clock skew or a forged iat claim; validate iat server-side.",
            )
        )
    # Inverted lifetime (30 Nov 2026 cycle): a token whose
    # expiry is at or before its issued-at or not-before
    # time can never be valid, which points at a broken
    # issuer clock or a hand-built token.
    if exp is not None and iat is not None and exp <= iat:
        findings.append(
            Finding(
                "jwt",
                "JWT expiry is at or before its issued-at time",
                "medium",
                f"exp={exp} iat={iat}",
                "Issue tokens with exp after iat and reject inverted lifetimes server-side.",
            )
        )
    if exp is not None and nbf is not None and exp <= nbf:
        findings.append(
            Finding(
                "jwt",
                "JWT expiry is at or before its not-before time",
                "medium",
                f"exp={exp} nbf={nbf}",
                "Issue tokens with exp after nbf and reject inverted lifetimes server-side.",
            )
        )
    for claim in ("iss", "aud", "sub"):
        if claim not in payload:
            findings.append(
                Finding(
                    "jwt",
                    f"JWT missing {claim} claim",
                    "low",
                    f"{claim} claim missing",
                    f"Include and validate the {claim} claim.",
                )
            )
    if "typ" in header and (
        not isinstance(header.get("typ"), str) or not header["typ"].strip()
    ):
        findings.append(
            Finding(
                "jwt",
                "JWT typ header is not a non-empty string",
                "medium",
                f"typ={header.get('typ')!r}",
                "Require typ, when present, to be a single non-empty string; reject malformed headers.",
            )
        )
    for claim in ("iss", "sub"):
        if claim in payload and (
            not isinstance(payload.get(claim), str) or not payload[claim].strip()
        ):
            findings.append(
                Finding(
                    "jwt",
                    f"JWT {claim} claim is empty or not a string",
                    "medium",
                    f"{claim}={payload.get(claim)!r}",
                    f"Set {claim} to a non-empty string and validate it server-side; an empty claim must not pass as present.",
                )
            )
    if "aud" in payload:
        aud = payload.get("aud")
        aud_values = aud if isinstance(aud, list) else [aud]
        if not aud_values or any(
            not isinstance(value, str) or not value.strip() for value in aud_values
        ):
            findings.append(
                Finding(
                    "jwt",
                    "JWT aud claim is empty or not a string list",
                    "medium",
                    f"aud={aud!r}",
                    "Set aud to a non-empty string or list of audience strings and validate it server-side; an empty audience must not pass as present.",
                )
            )
    for url_header in ("jku", "x5u"):
        if url_header in header:
            findings.append(
                Finding(
                    "jwt",
                    f"JWT {url_header} header points at a remote key URL",
                    "high",
                    f"{url_header}={header.get(url_header)!r}",
                    "Never fetch verification keys from a token-supplied URL; pin keys server-side and reject jku/x5u headers.",
                )
            )
    if "jwk" in header:
        findings.append(
            Finding(
                "jwt",
                "JWT jwk header embeds a verification key",
                "critical",
                "jwk header present",
                "Never trust a key embedded in the token itself; verify only against server-pinned keys and reject jwk headers.",
            )
        )
    if "x5c" in header:
        findings.append(
            Finding(
                "jwt",
                "JWT x5c header embeds a certificate chain",
                "high",
                "x5c header present",
                "Never trust a certificate chain embedded in the token itself; pin trusted certificates server-side and reject x5c headers.",
            )
        )
    if "crit" in header:
        crit = header.get("crit")
        if (
            not isinstance(crit, list)
            or not crit
            or any(not isinstance(name, str) or not name.strip() for name in crit)
        ):
            findings.append(
                Finding(
                    "jwt",
                    "JWT crit header is malformed",
                    "medium",
                    f"crit={crit!r}",
                    "crit must be a non-empty list of extension names; reject tokens whose crit header is malformed.",
                )
            )
        else:
            findings.append(
                Finding(
                    "jwt",
                    "JWT crit header declares critical extensions",
                    "medium",
                    f"crit extensions: {', '.join(crit)}",
                    "Reject tokens with crit extensions the verifier does not understand and enforce.",
                )
            )
    kid = header.get("kid")
    if "kid" in header and not isinstance(kid, str):
        findings.append(
            Finding(
                "jwt",
                "JWT kid header is not a string",
                "medium",
                f"kid={kid!r}",
                "Require kid to be a single opaque string from an allowlist; reject malformed headers.",
            )
        )
    if isinstance(kid, str) and any(
        marker in kid for marker in ("..", "/", "\\", "'", '"', ";", "\x00")
    ):
        findings.append(
            Finding(
                "jwt",
                "JWT kid header carries injection-shaped characters",
                "high",
                f"kid={kid!r}",
                "Treat kid as an opaque allowlisted key identifier; never use it as a path or query fragment.",
            )
        )
    sensitive_words = {"password", "secret", "token", "ssn", "card", "passwd", "pwd"}
    sensitive = [
        key
        for key in payload
        if sensitive_words.intersection(
            part for part in "".join(
                char if char.isalnum() else " " for char in key.lower()
            ).split()
        )
    ]
    if sensitive:
        findings.append(
            Finding(
                "jwt",
                "JWT payload contains sensitive-looking claims",
                "high",
                f"claims: {', '.join(sorted(sensitive))}",
                "Remove secrets and sensitive personal data from JWT payloads.",
            )
        )
    return findings
