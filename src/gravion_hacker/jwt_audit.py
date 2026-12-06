"""Offline JWT audit. Decodes only; never cracks or forges tokens."""

from __future__ import annotations

import base64
import json
import math
import re
import time

from .findings import Finding


def _b64url_decode_pairs(segment: str) -> tuple[dict, list[str]]:
    """Decode one segment, also naming any duplicate JSON keys.

    A plain dict decode silently keeps only the last value of a
    repeated key, so a token carrying ``"alg"`` twice can read
    one way here and another way in a verifier whose parser
    keeps the first. The duplicates are reported, not hidden.
    """
    duplicates: list[str] = []

    def _hook(pairs: list) -> dict:
        seen: dict = {}
        for key, value in pairs:
            if key in seen and key not in duplicates:
                duplicates.append(key)
            seen[key] = value
        return seen

    padding = "=" * (-len(segment) % 4)
    raw = base64.urlsafe_b64decode(segment + padding)
    decoded = json.loads(raw.decode("utf-8"), object_pairs_hook=_hook)
    if not isinstance(decoded, dict):
        raise ValueError("JWT header and payload must be JSON objects")
    return decoded, duplicates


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


def _decode_jwt_with_duplicates(
    token: str,
) -> tuple[dict, dict, list[str], list[str]]:
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("JWT must have three segments")
    header, header_duplicates = _b64url_decode_pairs(parts[0])
    payload, payload_duplicates = _b64url_decode_pairs(parts[1])
    return header, payload, header_duplicates, payload_duplicates


def audit_jwt(token: str, *, now: int | None = None) -> list[Finding]:
    findings: list[Finding] = []
    try:
        header, payload, header_duplicates, payload_duplicates = (
            _decode_jwt_with_duplicates(token)
        )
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
    # Duplicate keys (30 Nov 2026 cycle): a repeated JSON
    # key reads one way in a last-value-wins parser and
    # another way in a first-value-wins parser, so a
    # token carrying "alg" or "sub" twice is ambiguous
    # by construction and must not pass as well formed.
    if header_duplicates:
        findings.append(
            Finding(
                "jwt",
                "JWT header contains duplicate keys",
                "medium",
                f"keys: {', '.join(sorted(header_duplicates))}",
                "Reject tokens whose header repeats a JSON key; "
                "parsers disagree on which value wins.",
            )
        )
    if payload_duplicates:
        findings.append(
            Finding(
                "jwt",
                "JWT payload contains duplicate keys",
                "medium",
                f"keys: {', '.join(sorted(payload_duplicates))}",
                "Reject tokens whose payload repeats a JSON key; "
                "parsers disagree on which value wins.",
            )
        )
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
    # Padded alg (30 Nov 2026 cycle): an alg wrapped in
    # whitespace names one algorithm to a verifier that
    # trims and no algorithm to one that compares
    # exactly, so the padded form must not pass as the
    # bare algorithm name.
    if isinstance(raw_alg, str) and raw_alg.strip() and raw_alg != raw_alg.strip():
        findings.append(
            Finding(
                "jwt",
                "JWT alg header is padded with whitespace",
                "medium",
                f"alg={raw_alg!r}",
                "Require alg to match a recognized algorithm name exactly; "
                "reject whitespace-padded algorithm names.",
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
    # Unrecognized algorithm (30 Nov 2026 cycle): JWA
    # algorithm names are a fixed, case-sensitive set,
    # so a value outside it (an invented name, or a
    # lowercase "rs256") names no real signing method
    # and only passes a verifier that guesses.
    known_algs = {
        "HS256", "HS384", "HS512",
        "RS256", "RS384", "RS512",
        "ES256", "ES384", "ES512", "ES256K",
        "PS256", "PS384", "PS512",
        "EdDSA",
    }
    if (
        isinstance(raw_alg, str)
        and raw_alg.strip()
        and raw_alg.strip().lower() != "none"
        and raw_alg.strip() not in known_algs
    ):
        findings.append(
            Finding(
                "jwt",
                "JWT alg header names an unrecognized algorithm",
                "medium",
                f"alg={raw_alg!r}",
                "Require alg to name a recognized signing algorithm exactly; "
                "reject invented or mis-cased algorithm names.",
            )
        )
    current = int(time.time()) if now is None else now
    exp = _numeric_date(payload.get("exp"))
    # Negative NumericDate (30 Nov 2026 cycle): a date
    # before the epoch is never a real issue or expiry
    # time, so negative exp/nbf/iat values are named as
    # malformed instead of passing as ordinary dates.
    for _claim in ("exp", "nbf", "iat"):
        _value = _numeric_date(payload.get(_claim))
        if _value is not None and _value < 0:
            findings.append(
                Finding(
                    "jwt",
                    f"JWT {_claim} claim is a negative numeric date",
                    "medium",
                    f"{_claim}={_value}",
                    f"Set {_claim} as a NumericDate at or after the epoch and reject negative dates server-side.",
                )
            )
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
    # Padded typ/cty (30 Nov 2026 cycle): a typ or cty
    # wrapped in whitespace names one token type to a
    # verifier that trims and no type to one that
    # compares exactly, so the padded form must not
    # pass as the bare type name, as with alg and kid.
    for type_header in ("typ", "cty"):
        type_value = header.get(type_header)
        if (
            isinstance(type_value, str)
            and type_value.strip()
            and type_value != type_value.strip()
        ):
            findings.append(
                Finding(
                    "jwt",
                    f"JWT {type_header} header is padded with whitespace",
                    "medium",
                    f"{type_header}={type_value!r}",
                    f"Require {type_header} to match the expected token type exactly; "
                    "reject whitespace-padded type names.",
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
    # Padded thumbprints (30 Nov 2026 cycle): a
    # thumbprint wrapped in whitespace names one
    # certificate to a verifier that trims and no
    # certificate to one that compares exactly, so
    # the padded form must not pass as the bare
    # thumbprint, as with padded alg and kid.
    for thumbprint_header in ("x5t", "x5t#S256"):
        thumbprint_value = header.get(thumbprint_header)
        if (
            isinstance(thumbprint_value, str)
            and thumbprint_value.strip()
            and thumbprint_value != thumbprint_value.strip()
        ):
            findings.append(
                Finding(
                    "jwt",
                    f"JWT {thumbprint_header} header is padded with whitespace",
                    "medium",
                    f"{thumbprint_header}={thumbprint_value!r}",
                    "Require certificate thumbprints to match a pinned "
                    "certificate exactly; reject whitespace-padded thumbprints.",
                )
            )
    # Thumbprint values name the certificate by hash:
    # x5t carries the base64url SHA-1 thumbprint (20
    # bytes) and x5t#S256 the SHA-256 thumbprint (32
    # bytes), so a value that is not unpadded
    # base64url of exactly that length names no
    # certificate a verifier could pin, however
    # present the header looks. Values already named
    # above (non-string, empty, whitespace-padded)
    # are not measured again.
    for thumbprint_header, thumbprint_bytes in (("x5t", 20), ("x5t#S256", 32)):
        thumbprint_value = header.get(thumbprint_header)
        if not isinstance(thumbprint_value, str) or not thumbprint_value:
            continue
        if thumbprint_value != thumbprint_value.strip():
            continue
        decoded = None
        if len(thumbprint_value) % 4 != 1 and all(
            char
            in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
            for char in thumbprint_value
        ):
            decoded = base64.urlsafe_b64decode(
                thumbprint_value + "=" * (-len(thumbprint_value) % 4)
            )
        if decoded is None or len(decoded) != thumbprint_bytes:
            findings.append(
                Finding(
                    "jwt",
                    f"JWT {thumbprint_header} header is not a valid certificate thumbprint",
                    "medium",
                    f"{thumbprint_header}={thumbprint_value!r}",
                    "Require x5t to be the base64url SHA-1 thumbprint (20 bytes) and "
                    "x5t#S256 the base64url SHA-256 thumbprint (32 bytes) of a pinned "
                    "certificate; reject malformed thumbprints.",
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
    # Padded identity claims (30 Nov 2026 cycle): an
    # iss, sub, jti or aud value wrapped in whitespace
    # names one identity to a verifier that trims and
    # another (or none) to one that compares exactly,
    # so padded claim values must not pass as the bare
    # values, as with padded alg and kid headers.
    for claim in ("iss", "sub", "jti"):
        claim_value = payload.get(claim)
        if (
            isinstance(claim_value, str)
            and claim_value.strip()
            and claim_value != claim_value.strip()
        ):
            findings.append(
                Finding(
                    "jwt",
                    f"JWT {claim} claim is padded with whitespace",
                    "medium",
                    f"{claim}={claim_value!r}",
                    f"Require {claim} to match the expected value exactly; "
                    "reject whitespace-padded claim values.",
                )
            )
    if "aud" in payload:
        aud_claim = payload.get("aud")
        aud_entries = aud_claim if isinstance(aud_claim, list) else [aud_claim]
        if any(
            isinstance(value, str) and value.strip() and value != value.strip()
            for value in aud_entries
        ):
            findings.append(
                Finding(
                    "jwt",
                    "JWT aud claim is padded with whitespace",
                    "medium",
                    f"aud={aud_claim!r}",
                    "Require aud values to match expected audiences exactly; "
                    "reject whitespace-padded audience values.",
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
    if "zip" in header:
        # zip declares payload compression, a JWE-only
        # header: in a signed token it invites verifiers
        # that honour it to decompress attacker-sized
        # payloads, and verifiers that ignore it read a
        # different payload than the signer compressed.
        findings.append(
            Finding(
                "jwt",
                "JWT zip header declares payload compression",
                "medium",
                f"zip={header.get('zip')!r}",
                "Reject signed tokens that declare compression; "
                "verify the payload exactly as received.",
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
            # Padded crit entries (30 Nov 2026 cycle):
            # a crit name wrapped in whitespace names
            # one extension to a verifier that trims
            # and no extension to one that compares
            # exactly, so the padded form must not
            # pass as the bare extension name.
            padded = sorted(
                {name for name in crit if name != name.strip()}
            )
            if padded:
                findings.append(
                    Finding(
                        "jwt",
                        "JWT crit header names are padded with whitespace",
                        "medium",
                        f"crit entries: {', '.join(padded)}",
                        "crit must name extension parameters exactly; "
                        "reject tokens whose crit names are padded.",
                    )
                )
            # Duplicate crit entries (30 Nov 2026 cycle):
            # crit values must be unique, so a repeated
            # extension name is malformed even when the
            # named parameter is present.
            repeated = sorted({name for name in crit if crit.count(name) > 1})
            if repeated:
                findings.append(
                    Finding(
                        "jwt",
                        "JWT crit header repeats extension names",
                        "medium",
                        f"crit entries: {', '.join(repeated)}",
                        "crit must list each extension name once; "
                        "reject tokens whose crit header repeats a name.",
                    )
                )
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
    # Padded kid (30 Nov 2026 cycle): a kid wrapped in
    # whitespace names one key to a verifier that trims
    # and another (or none) to one that does not, so
    # the padded form must not pass as the bare id.
    if isinstance(kid, str) and kid.strip() and kid != kid.strip():
        findings.append(
            Finding(
                "jwt",
                "JWT kid header is padded with whitespace",
                "medium",
                f"kid={kid!r}",
                "Require kid to match an allowlisted key id exactly; "
                "reject whitespace-padded key ids.",
            )
        )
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
    # Canonical encoding (30 Nov 2026 cycle): JWS
    # compact segments are unpadded base64url, but a
    # lenient decoder also reads padded segments,
    # standard-alphabet characters and lengths no
    # encoder can produce. A token only a lenient
    # decoder accepts reads differently across
    # verifiers, so non-canonical segments are named
    # instead of passing as well formed.
    _b64url_alphabet = (
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    )
    for segment_name, segment in zip(
        ("header", "payload", "signature"),
        token.strip().split("."),
        strict=True,
    ):
        if segment_name == "signature" and not segment.strip():
            continue
        noncanonical = (
            len(segment) % 4 == 1
            or any(char not in _b64url_alphabet for char in segment)
        )
        if segment_name == "signature":
            # Characters outside the wider alphabet are
            # already named above; here only padding
            # and impossible lengths are new signal.
            noncanonical = len(segment) % 4 == 1 or "=" in segment
        if noncanonical:
            findings.append(
                Finding(
                    "jwt",
                    f"JWT {segment_name} segment is not canonical base64url",
                    "medium",
                    f"{segment_name} segment length={len(segment)}",
                    "Reject tokens whose segments are not unpadded base64url; "
                    "verify only the canonical compact form.",
                )
            )
    # Signature length: the fixed-length algorithms
    # produce exactly one signature size (an ES256
    # signature is the 64-byte r||s pair, an HS256 MAC
    # is 32 bytes), so a segment decoding to any other
    # length was never produced by a signer using the
    # named algorithm. RSA-family lengths follow the
    # key size, so they stay unjudged here. Segments
    # outside the base64url alphabet are already named
    # above, so only clean segments are measured.
    _signature_bytes = {
        "HS256": 32,
        "HS384": 48,
        "HS512": 64,
        "ES256": 64,
        "ES256K": 64,
        "ES384": 96,
        "ES512": 132,
        "EdDSA": 64,
    }
    expected_signature = (
        _signature_bytes.get(raw_alg.strip()) if isinstance(raw_alg, str) else None
    )
    signature_text = signature_segment.strip()
    if (
        expected_signature is not None
        and signature_text
        and len(signature_text) % 4 != 1
        and all(char in _b64url_alphabet for char in signature_text)
    ):
        decoded_signature = base64.urlsafe_b64decode(
            signature_text + "=" * (-len(signature_text) % 4)
        )
        if len(decoded_signature) != expected_signature:
            findings.append(
                Finding(
                    "jwt",
                    "JWT signature length does not match its algorithm",
                    "medium",
                    f"alg={header.get('alg')} signature_bytes={len(decoded_signature)}",
                    "Reject tokens whose signature length does not match the named "
                    "algorithm; no real signer produces such a segment.",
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
    # Compound sensitive keys (30 Nov 2026 cycle): a
    # claim named "api_key" splits into parts that match
    # no single sensitive word, yet it carries the same
    # readable secret as a "secret" claim, so joined
    # compound names are matched as whole names too.
    sensitive_compounds = {
        "apikey",
        "privatekey",
        "secretkey",
        "accesskey",
        "sessionid",
        "sessiontoken",
    }

    def _sensitive_paths(value: object, prefix: str = "") -> list[str]:
        # Nested sensitive claims (30 Nov 2026 cycle):
        # the payload is only encoded, never encrypted,
        # so a secret buried in a nested object or list
        # is just as readable as a top-level claim and
        # the scan must walk the whole payload.
        paths: list[str] = []
        if isinstance(value, dict):
            for key, child in value.items():
                path = f"{prefix}.{key}" if prefix else str(key)
                key_text = str(key)
                joined = "".join(
                    char for char in key_text.lower() if char.isalnum()
                )
                # Camel-case claim names split at case
                # boundaries, so userPassword, passwordHash
                # and SSNValue match whole sensitive words
                # while passwordless and cardinality stay
                # single parts.
                spaced = re.sub(
                    r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])",
                    " ",
                    key_text,
                )
                parts = [
                    part.lower()
                    for part in re.split(r"[^A-Za-z0-9]+", spaced)
                    if part
                ]
                if sensitive_words.intersection(parts) or joined in sensitive_compounds:
                    paths.append(path)
                paths.extend(_sensitive_paths(child, path))
        elif isinstance(value, list):
            for child in value:
                paths.extend(_sensitive_paths(child, prefix))
        return paths

    sensitive = _sensitive_paths(payload)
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
