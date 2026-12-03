"""CORS policy audit from supplied headers."""

from __future__ import annotations

import ipaddress
import re

from .findings import Finding
from .headers import is_loopback_host, parse_headers

# A serialized origin is scheme plus host (with an
# optional port): wildcard-subdomain forms such as
# https://*.example.com and userinfo forms such as
# https://user@example.com never equal a real Origin
# header, so they are malformed here, not scoped
# allowances.
_SERIALIZED_ORIGIN = re.compile(r"^[a-z][a-z0-9+.-]*://[^\s/*@?#]+$")


def _is_loopback_origin(origin: str) -> bool:
    """Return True for loopback http origins browsers trust locally."""
    host = origin.split("://", 1)[1] if "://" in origin else origin
    if host.startswith("["):
        host = host.split("]", 1)[0] + "]"
    else:
        host = host.split(":", 1)[0]
    return is_loopback_host(host)


def audit_cors(text: str) -> list[Finding]:
    headers = parse_headers(text)
    findings: list[Finding] = []
    origin = headers.get("access-control-allow-origin", "")
    credentials = headers.get("access-control-allow-credentials", "").lower()
    # A repeated Access-Control-Allow-Origin header arrives
    # joined with ", ", so read the value as origin tokens
    # instead of one exact string: a wildcard hiding beside
    # another origin must not slip past the checks below.
    origin_values = [token.strip().lower() for token in origin.split(",") if token.strip()]
    origin_tokens = set(origin_values)
    if len(origin_values) > 1:
        # The allow-origin value must be one serialized
        # origin, "*" or "null"; several distinct origins
        # make browsers reject the response outright, so
        # the policy never works as written. Repeated
        # copies of one value ("*, *" from an app and a
        # proxy both setting the header) are rejected the
        # same way: exactly one value is allowed, however
        # often the same one is repeated, so the values
        # are counted, not deduplicated.
        findings.append(
            Finding(
                "cors",
                "CORS allows multiple origins",
                "medium",
                "Access-Control-Allow-Origin carries more than one value",
                "Send one exact origin per response, chosen from an allow-list.",
            )
        )
    def _bad_port(token: str) -> bool:
        # A serialized origin's port, when present, is
        # decimal digits in range; a word or out-of-range
        # port never equals a real Origin header. A
        # serialized origin also omits the scheme's
        # default port and never carries leading zeros,
        # so https://app.example:443 and
        # https://app.example:08443 never match the
        # Origin header browsers actually send.
        scheme = token.split("://", 1)[0] if "://" in token else ""
        authority = token.split("://", 1)[1] if "://" in token else ""
        if authority.startswith("["):
            closing = authority.find("]")
            rest = authority[closing + 1:] if closing != -1 else ""
            port = rest[1:] if rest.startswith(":") else ""
        elif ":" in authority:
            port = authority.rsplit(":", 1)[1]
        else:
            port = ""
        if not port:
            return False
        if not (port.isascii() and port.isdigit()):
            return True
        # A digit string too long to convert still
        # names a port past the valid range, so it is
        # judged by length instead of failing: a
        # magnitude past five digits exceeds 65535.
        magnitude = port.lstrip("0") or "0"
        if len(magnitude) > 5 or int(magnitude) > 65535:
            return True
        if len(port) > 1 and port.startswith("0"):
            return True
        default_ports = {"http": 80, "https": 443, "ws": 80, "wss": 443, "ftp": 21}
        return default_ports.get(scheme) == int(magnitude)

    def _bad_authority(token: str) -> bool:
        # A serialized origin's authority is one host
        # with an optional port: an empty host, an
        # empty port, a second colon outside brackets,
        # or a bracketed host that is not a closed
        # IPv6 literal never equals a real Origin
        # header, however valid the port digits look.
        # A "%" never appears either: host
        # serialisation emits the decoded name, so a
        # percent-encoded authority cannot match.
        # The host itself must be the canonical form
        # host serialisation emits: unicode names
        # serialise as punycode, IPv6 literals in
        # compressed form, and a host ending in a
        # number is read as an IPv4 address, which
        # serialises as a plain dotted quad. A
        # leading-zero, short, hex or out-of-range
        # IPv4 spelling therefore serialises to a
        # different origin (or fails to parse), so it
        # never equals a real Origin header either.
        authority = token.split("://", 1)[1] if "://" in token else ""
        if not authority or "%" in authority:
            return True
        if authority.startswith("["):
            closing = authority.find("]")
            if closing == -1:
                return True
            rest = authority[closing + 1 :]
            if rest and not rest.startswith(":"):
                return True
            if rest == ":":
                return True
            try:
                parsed = ipaddress.IPv6Address(authority[1:closing])
            except ValueError:
                return True
            # Serialise the address the way host
            # serialisation does -- hex pieces with
            # the longest zero run compressed -- by
            # hand, because the standard library's
            # compressed form keeps a dotted tail
            # for IPv4-mapped addresses on some
            # versions, and a dotted tail never
            # appears in a serialised origin.
            pieces = [
                int.from_bytes(parsed.packed[offset : offset + 2], "big")
                for offset in range(0, 16, 2)
            ]
            run_start = None
            run_length = 1
            start = None
            for index, piece in enumerate(pieces + [1]):
                if piece == 0:
                    if start is None:
                        start = index
                elif start is not None:
                    if index - start > run_length:
                        run_start, run_length = start, index - start
                    start = None
            if run_start is None:
                serialised = ":".join(format(piece, "x") for piece in pieces)
            else:
                left = ":".join(format(piece, "x") for piece in pieces[:run_start])
                right = ":".join(
                    format(piece, "x") for piece in pieces[run_start + run_length :]
                )
                serialised = f"{left}::{right}"
            return authority[1:closing] != serialised
        if "[" in authority or "]" in authority:
            return True
        if authority.count(":") > 1 or authority.endswith(":"):
            return True
        host = authority.split(":", 1)[0]
        if not host or not host.isascii():
            return True

        def _ipv4_number(label: str) -> bool:
            # IPv4 number forms: hex behind a 0x
            # prefix, octal behind a leading 0, else
            # decimal digits.
            if label.startswith("0x"):
                return all(
                    char in "0123456789abcdef" for char in label[2:]
                )
            if len(label) > 1 and label.startswith("0"):
                return all(char in "01234567" for char in label)
            return bool(label) and label.isdigit()

        labels = host.split(".")
        last = labels[-2] if labels[-1] == "" and len(labels) > 1 else labels[-1]
        if not (last.isdigit() or _ipv4_number(last)):
            return False
        parts = labels[:-1] if host.endswith(".") else labels
        if host.endswith(".") or len(parts) != 4:
            return True
        for part in parts:
            magnitude = part.lstrip("0") or "0"
            if (
                part != magnitude
                or not part.isdigit()
                or len(magnitude) > 3
                or int(magnitude) > 255
            ):
                return True
        return False

    malformed = {
        token
        for token in origin_tokens
        if token not in {"*", "null"}
        and (
            not _SERIALIZED_ORIGIN.match(token)
            or _bad_port(token)
            or _bad_authority(token)
        )
    }
    if malformed:
        # A value that is not a serialized origin (scheme
        # plus host, no path, wildcard or userinfo) never
        # matches a real Origin header, so the intended
        # allowance silently fails.
        findings.append(
            Finding(
                "cors",
                "CORS origin is malformed",
                "low",
                "Access-Control-Allow-Origin is not a serialized origin",
                "Use a serialized origin such as https://app.example with no path.",
            )
        )
    insecure_origins = {
        token
        for token in origin_tokens
        if token.startswith("http://") and not _is_loopback_origin(token)
    }
    if insecure_origins:
        # An http origin is served over plaintext, so a
        # network attacker who can rewrite that page can
        # make it read this response; with credentials the
        # response carries the victim's session data. Only
        # loopback origins stay exempt, since browsers
        # treat them as trustworthy local development.
        findings.append(
            Finding(
                "cors",
                "CORS allows insecure http origin",
                "high" if credentials == "true" else "medium",
                f"Access-Control-Allow-Origin: {sorted(insecure_origins)[0]}",
                "Allow only https origins; never let a plaintext origin read responses.",
            )
        )
    credentials_raw = headers.get("access-control-allow-credentials", "").strip()
    if credentials_raw and credentials_raw.lower() not in {"true", "false"}:
        # Browsers honour only the exact value "true"
        # (case-insensitive); a value such as "yes" or
        # "1" reads as no credentials allowance at all,
        # so credentialed reads the author intended to
        # allow silently fail.
        findings.append(
            Finding(
                "cors",
                "CORS credentials value is malformed",
                "low",
                f"Access-Control-Allow-Credentials: {credentials_raw}",
                'Send exactly "true" to allow credentialed reads, or omit the header.',
            )
        )
    max_age_raw = headers.get("access-control-max-age", "").strip()
    if max_age_raw and not (max_age_raw.isascii() and max_age_raw.isdigit()):
        # The preflight cache lifetime is 1*DIGIT
        # seconds: a signed, fractional or word value
        # makes browsers discard the header and cache
        # the preflight for the short default instead
        # of the lifetime the author chose.
        findings.append(
            Finding(
                "cors",
                "CORS max-age is malformed",
                "low",
                f"Access-Control-Max-Age: {max_age_raw}",
                "Send a whole number of seconds, such as 86400.",
            )
        )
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
    private_network = headers.get("access-control-allow-private-network", "").strip().lower()
    if private_network == "true" and ({"*", "null"} & origin_tokens or insecure_origins):
        # Private-network access lets a public page reach
        # loopback or intranet services; combined with a
        # wildcard, null or plaintext origin any such page
        # can probe the visitor's local network.
        findings.append(
            Finding(
                "cors",
                "CORS allows private-network access from untrusted origin",
                "high",
                "Access-Control-Allow-Private-Network: true with an untrusted origin",
                "Allow private-network access only for exact trusted https origins.",
            )
        )
    methods = headers.get("access-control-allow-methods", "")
    # Method names are whole comma-separated tokens: a custom
    # method such as DELETEX is not DELETE.
    method_tokens = {token.strip().upper() for token in methods.split(",") if token.strip()}
    # Method and header names must be HTTP tokens; a value
    # such as "GET POST" (space-joined, no comma) or a header
    # name carrying spaces or separators is not a token, so
    # browsers discard that entry and the preflight fails.
    _http_token = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
    if any(not _http_token.match(token) for token in method_tokens):
        findings.append(
            Finding(
                "cors",
                "CORS method list is malformed",
                "low",
                f"Access-Control-Allow-Methods: {methods.strip()}",
                "List comma-separated method names, such as GET, POST.",
            )
        )
    if "*" in method_tokens:
        # A wildcard method token allows every method for
        # non-credentialed requests, including DELETE, so
        # the DELETE check below never sees the exposure;
        # credentialed requests read "*" as a literal method
        # name, which also means the policy cannot work as
        # its author likely intended.
        findings.append(
            Finding(
                "cors",
                "CORS allows wildcard methods",
                "medium",
                "Access-Control-Allow-Methods: *",
                "List the exact methods each origin needs instead of a wildcard.",
            )
        )
    allow_headers = headers.get("access-control-allow-headers", "")
    header_tokens = {token.strip().lower() for token in allow_headers.split(",") if token.strip()}
    if "*" in header_tokens:
        # A wildcard header token lets any request header
        # through preflight for non-credentialed requests,
        # so custom headers the API treats as trusted
        # signals reach it from any allowed origin.
        findings.append(
            Finding(
                "cors",
                "CORS allows wildcard headers",
                "low",
                "Access-Control-Allow-Headers: *",
                "List the exact request headers each origin needs instead of a wildcard.",
            )
        )
    if any(not _http_token.match(token) for token in header_tokens):
        findings.append(
            Finding(
                "cors",
                "CORS header list is malformed",
                "low",
                f"Access-Control-Allow-Headers: {allow_headers.strip()}",
                "List comma-separated header names, such as X-Request-Id.",
            )
        )
    expose_headers = headers.get("access-control-expose-headers", "")
    expose_tokens = {
        token.strip().lower() for token in expose_headers.split(",") if token.strip()
    }
    if any(not _http_token.match(token) for token in expose_tokens):
        findings.append(
            Finding(
                "cors",
                "CORS expose list is malformed",
                "low",
                f"Access-Control-Expose-Headers: {expose_headers.strip()}",
                "List comma-separated header names, such as X-Total-Count.",
            )
        )
    if "*" in expose_tokens:
        # A wildcard expose token lets scripts from an
        # allowed origin read every response header for
        # non-credentialed requests, including headers
        # the API never meant to publish cross-origin.
        findings.append(
            Finding(
                "cors",
                "CORS exposes wildcard headers",
                "low",
                "Access-Control-Expose-Headers: *",
                "List the exact response headers scripts may read instead of a wildcard.",
            )
        )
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
