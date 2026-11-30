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
    # Excessive lifetime (30 Nov 2026 cycle): a token
    # valid for months stays usable long after a leak,
    # so lifetimes beyond thirty days are flagged even
    # when every individual claim looks well formed.
    if exp is not None and iat is not None and exp - iat > 30 * 86400:
        findings.append(
            Finding(
                "jwt",
                "JWT lifetime is excessively long",
                "medium",
                f"exp={exp} iat={iat} lifetime_days={(exp - iat) // 86400}",
                "Issue short-lived tokens and use refresh rotation; "
                "reject lifetimes beyond the service policy server-side.",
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
    # Unexpected token type (30 Nov 2026 cycle): typ
    # separates access tokens from other JWT uses, so a
    # well-formed but unexpected typ invites cross-use
    # of a token minted for another purpose.
    if isinstance(header.get("typ"), str) and header["typ"].strip().lower() not in (
        "jwt",
        "at+jwt",
    ):
        findings.append(
            Finding(
                "jwt",
                "JWT typ header names an unexpected token type",
                "low",
                f"typ={header.get('typ')!r}",
                "Require typ to name the expected token type for this verifier; "
                "reject tokens minted for another purpose.",
            )
        )
    # Distant expiry without issued-at (30 Nov 2026
    # cycle): without iat the lifetime check has no
    # start point, so an expiry far in the future is
    # flagged on remaining validity alone.
    if exp is not None and iat is None and exp - current > 30 * 86400:
        findings.append(
            Finding(
                "jwt",
                "JWT expiry is excessively far in the future",
                "medium",
                f"exp={exp} remaining_days={(exp - current) // 86400}",
                "Issue short-lived tokens with iat and exp together; reject "
                "distant expiries beyond the service policy server-side.",
            )
        )
    # Content type (30 Nov 2026 cycle): cty is typ's
    # sibling header, so a non-string or empty cty is
    # the same malformed-header signal as a bad typ.
    if "cty" in header and (
        not isinstance(header.get("cty"), str) or not header["cty"].strip()
    ):
        findings.append(
            Finding(
                "jwt",
                "JWT cty header is not a non-empty string",
                "medium",
                f"cty={header.get('cty')!r}",
                "Require cty, when present, to be a single non-empty string; reject malformed headers.",
            )
        )
    # Certificate thumbprints (30 Nov 2026 cycle): x5t
    # and x5t#S256 name the verification certificate by
    # thumbprint, so a non-string or empty value names
    # no certificate and must not pass as present.
    for thumbprint_header in ("x5t", "x5t#S256"):
        if thumbprint_header in header and (
            not isinstance(header.get(thumbprint_header), str)
            or not header[thumbprint_header].strip()
        ):
            findings.append(
                Finding(
                    "jwt",
                    f"JWT {thumbprint_header} header is not a non-empty string",
                    "medium",
                    f"{thumbprint_header}={header.get(thumbprint_header)!r}",
                    "Require certificate thumbprints, when present, to be non-empty "
                    "strings matching a pinned certificate; reject malformed headers.",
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
                    f"Set {claim} to a non-empty string and validate it server-side; "
                    "an empty claim must not pass as present.",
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
                    "Set aud to a non-empty string or list of audience strings and validate it server-side; "
                    "an empty audience must not pass as present.",
                )
            )
    # Token id (30 Nov 2026 cycle): jti is the replay
    # handle verifiers remember, so an empty or
    # non-string jti gives replay tracking nothing
    # stable to remember and must not pass as present.
    if "jti" in payload and (
        not isinstance(payload.get("jti"), str) or not payload["jti"].strip()
    ):
        findings.append(
            Finding(
                "jwt",
                "JWT jti claim is empty or not a string",
                "medium",
                f"jti={payload.get('jti')!r}",
                "Set jti to a unique non-empty string and track it server-side; "
                "an empty token id defeats replay detection.",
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
                    "Never fetch verification keys from a token-supplied URL; "
                    "pin keys server-side and reject jku/x5u headers.",
                )
            )
    if "jwk" in header:
        findings.append(
            Finding(
                "jwt",
                "JWT jwk header embeds a verification key",
                "critical",
                "jwk header present",
                "Never trust a key embedded in the token itself; "
                "verify only against server-pinned keys and reject jwk headers.",
            )
        )
    if "x5c" in header:
        findings.append(
            Finding(
                "jwt",
                "JWT x5c header embeds a certificate chain",
                "high",
                "x5c header present",
                "Never trust a certificate chain embedded in the token itself; "
                "pin trusted certificates server-side and reject x5c headers.",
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
            # crit names must name extension parameters
            # actually present in the header, and must
            # not name standard parameters; a crit entry
            # pointing nowhere is malformed even when the
            # list itself is well formed.
            standard_names = {
                "alg", "jku", "jwk", "kid", "x5u", "x5c",
                "x5t", "x5t#S256", "typ", "cty", "crit",
            }
            dangling = [
                name
                for name in crit
                if name in standard_names or name not in header
            ]
            if dangling:
                findings.append(
                    Finding(
                        "jwt",
                        "JWT crit header names missing or standard parameters",
                        "medium",
                        f"crit entries: {', '.join(dangling)}",
                        "crit must name non-standard extension parameters present in the header; "
                        "reject tokens whose crit entries point nowhere.",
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
    # Empty kid (30 Nov 2026 cycle): a blank key id names
    # no key at all, so a verifier that falls back to a
    # default key would accept a token that never named
    # its key.
    if isinstance(kid, str) and not kid.strip():
        findings.append(
            Finding(
                "jwt",
                "JWT kid header is empty",
                "medium",
                f"kid={kid!r}",
                "Require kid to name an allowlisted key; "
                "reject empty key ids instead of falling back to a default key.",
            )
        )
    # Unsigned token (30 Nov 2026 cycle): a signing alg
    # with an empty signature segment carries no proof
    # of issuance, whatever the header claims.
    signature_segment = token.strip().split(".")[2] if token.strip().count(".") == 2 else ""
    if alg not in ("none", "") and not signature_segment.strip():
        findings.append(
            Finding(
                "jwt",
                "JWT signature segment is empty",
                "critical",
                f"alg={header.get('alg')}",
                "Reject tokens with an empty signature segment; a signing alg without a signature proves nothing.",
            )
        )
    # Signature encoding (30 Nov 2026 cycle): the
    # signature segment must be base64url text; a
    # segment carrying other characters was never
    # produced by a real signer and marks a hand-built
    # or corrupted token.
    if signature_segment.strip() and any(
        char
        not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_="
        for char in signature_segment.strip()
    ):
        findings.append(
            Finding(
                "jwt",
                "JWT signature segment is not base64url text",
                "medium",
                f"signature segment length={len(signature_segment.strip())}",
                "Reject tokens whose signature segment is not base64url text; "
                "verify signatures only over well-formed segments.",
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
