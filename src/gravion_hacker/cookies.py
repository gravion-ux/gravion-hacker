"""Cookie flag audit from supplied Set-Cookie header text."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

from .findings import Finding
from .scope import SHARED_SUFFIXES

# A cookie Domain naming a public suffix itself
# ("com", "co.uk", "github.io") is rejected by
# browsers: no site may set a cookie for every
# registrant or tenant under the suffix. The
# shared-suffix set covers the multi-label cases;
# these common top-level labels cover the
# single-label ones. "localhost" and intranet
# names stay allowed, as browsers accept them.
_PUBLIC_SUFFIX_LABELS = frozenset(
    {
        "com", "net", "org", "io", "co", "dev", "app", "ai", "me",
        "tv", "cc", "biz", "info", "xyz", "site", "online", "top",
        "uk", "us", "de", "fr", "jp", "cn", "in", "au", "ca", "br",
        "ru", "it", "nl", "es", "se", "no", "fi", "dk", "pl", "be",
        "ch", "at", "nz", "za", "kr", "tw", "hk", "sg", "mx", "ar",
        "id", "vn", "th", "my", "ph", "pk", "bd", "lk", "np", "eg",
        "ng", "ke", "il", "ae", "sa", "tr", "gr", "pt", "ie", "cz",
        "hu", "ro", "ua", "edu", "gov", "mil", "int",
    }
)


def _cookie_lines(text: str) -> list[str]:
    lines = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("set-cookie:"):
            lines.append(stripped.split(":", 1)[1].strip())
            continue
        if "=" not in stripped:
            continue
        name_candidate = stripped.split("=", 1)[0]
        # A header line ("Cache-Control: max-age=3600;
        # public") carries its ":" before any "=", while
        # a cookie pair never does: the name before the
        # first "=" cannot contain ":". Without this, a
        # full header block audits ordinary headers as
        # cookies and reports flags they never claimed.
        if ":" in name_candidate:
            continue
        if ";" in stripped:
            lines.append(stripped)
        elif _valid_cookie_name(name_candidate.strip()):
            # A bare cookie pair with no attributes at all
            # ("session=abc") is still a cookie: requiring a
            # ";" would let the least-hardened cookies evade
            # the audit entirely. The token-name check keeps
            # prose lines carrying "=" out.
            lines.append(stripped)
    return lines


def _cookie_attributes(cookie: str) -> dict[str, str]:
    """Parse Set-Cookie attributes into a lowercase name-to-value map.

    Attributes are the ``;``-separated parts after the cookie pair.
    Matching whole attribute names (instead of searching the raw
    text) keeps a value such as ``session=insecurevalue`` from
    passing the Secure check on the strength of a substring, and
    tolerates spacing such as ``SameSite = None``.
    """
    attributes: dict[str, str] = {}
    for part in cookie.split(";")[1:]:
        attr_name, _, attr_value = part.partition("=")
        attr_name = attr_name.strip().lower()
        if attr_name:
            attributes[attr_name] = attr_value.strip().lower()
    return attributes


def _duplicate_attributes(cookie: str) -> list[str]:
    """Return attribute names set more than once on one cookie.

    A repeated attribute reads one way in a last-value-wins
    parser and another in a first-value-wins parser, so
    ``SameSite=Lax; SameSite=None`` is ambiguous by
    construction and must not pass as either value.
    """
    seen: set[str] = set()
    duplicates: list[str] = []
    for part in cookie.split(";")[1:]:
        attr_name = part.partition("=")[0].strip().lower()
        if not attr_name:
            continue
        if attr_name in seen and attr_name not in duplicates:
            duplicates.append(attr_name)
        seen.add(attr_name)
    return duplicates


# RFC 7230 token characters: a cookie name carrying any
# other character (a space, a separator, a control) is not
# a token, and browsers reject the whole cookie, so its
# Secure/HttpOnly flags never take effect.
_TOKEN_CHARS = frozenset(
    "!#$%&'*+-.^_`|~"
    "0123456789"
    "abcdefghijklmnopqrstuvwxyz"
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
)


def _valid_cookie_name(name: str) -> bool:
    return bool(name) and all(char in _TOKEN_CHARS for char in name)


def _cookie_identity(cookie: str) -> tuple[str, str]:
    """Return the (domain, path) half of a cookie's identity.

    Browsers key stored cookies by name, domain and path
    together, so the same name under another Domain or
    Path is a distinct cookie, not a shadow. An explicit
    Domain is canonicalised (lowercase, one leading dot
    dropped); an absent one stays host-only, which header
    text alone cannot equate with a named domain. A Path
    counts only when it starts with "/": any other value
    is ignored and the cookie takes the default path,
    which header text alone cannot name, so absent and
    invalid paths share the default identity. Path values
    keep their case, since paths are case-sensitive. A
    repeated attribute keeps its last value, as in
    _cookie_attributes.
    """
    domain = ""
    path = ""
    for part in cookie.split(";")[1:]:
        attr_name, _, attr_value = part.partition("=")
        attr_name = attr_name.strip().lower()
        if attr_name == "domain":
            domain = attr_value.strip().lower()
        elif attr_name == "path":
            path = attr_value.strip()
    if domain.startswith("."):
        domain = domain[1:]
    if not path.startswith("/"):
        path = ""
    return domain, path


def audit_cookies(text: str) -> list[Finding]:
    findings: list[Finding] = []
    # The same cookie set more than once in one header
    # block shadows itself: browsers keep the last
    # value, so an earlier hardened cookie must not
    # read as the one in force. Identity is name,
    # domain and path together, though: the same name
    # under another Path or Domain is a distinct
    # cookie browsers store and send beside the
    # first, so only a repeated identity shadows.
    seen_identities: set[tuple[str, str, str]] = set()
    repeated_names: list[str] = []
    cookie_lines = _cookie_lines(text)
    for cookie in cookie_lines:
        cookie_name = cookie.split("=", 1)[0].strip()
        identity = (cookie_name, *_cookie_identity(cookie))
        if identity in seen_identities and cookie_name not in repeated_names:
            repeated_names.append(cookie_name)
        seen_identities.add(identity)
    for cookie_name in repeated_names:
        findings.append(
            Finding(
                "cookies",
                f"Cookie {cookie_name} is set more than once",
                "medium",
                f"{cookie_name} is set more than once for the same domain and path",
                "Set each cookie once; browsers keep only the last value.",
            )
        )
    for cookie in cookie_lines:
        raw_name = cookie.split("=", 1)[0].strip()
        name = raw_name or "cookie"
        attributes = _cookie_attributes(cookie)
        if not _valid_cookie_name(raw_name):
            findings.append(
                Finding(
                    "cookies",
                    f"Cookie {name} has an invalid name",
                    "medium",
                    f"{name} is not a valid cookie name token",
                    "Use a cookie name made only of token characters; browsers reject other names.",
                )
            )
        # A cookie value may carry only cookie-octet
        # characters (optionally wrapped in double
        # quotes): a space, comma, backslash, control
        # or non-ASCII character makes browsers ignore
        # the whole Set-Cookie line, so the cookie's
        # Secure and HttpOnly flags never take effect
        # however hardened the attributes look.
        raw_value = cookie.split(";", 1)[0].partition("=")[2].strip()
        value_text = (
            raw_value[1:-1]
            if len(raw_value) >= 2 and raw_value.startswith('"') and raw_value.endswith('"')
            else raw_value
        )
        if any(
            not (
                char == "!"
                or "#" <= char <= "+"
                or "-" <= char <= ":"
                or "<" <= char <= "["
                or "]" <= char <= "~"
            )
            for char in value_text
        ):
            findings.append(
                Finding(
                    "cookies",
                    f"Cookie {name} has an invalid value",
                    "medium",
                    f"{name} value carries characters outside the cookie-octet set",
                    "Percent-encode the cookie value; browsers ignore a cookie "
                    "whose value carries other characters.",
                )
            )
        # A Path value that does not start with "/" is
        # ignored by browsers, which fall back to the
        # default path; the attribute alone must not read
        # as the intended scoping.
        path = attributes.get("path")
        if path is not None and not path.startswith("/"):
            findings.append(
                Finding(
                    "cookies",
                    f"Cookie {name} has an invalid Path",
                    "medium",
                    f"{name} sets Path={path or '(empty)'}",
                    "Set Path to a value starting with /; other values are ignored.",
                )
            )
        # A Domain value that is not a plain host name (a
        # port, a path, whitespace, an empty label) is
        # ignored by browsers, which fall back to a
        # host-only cookie; the attribute alone must not
        # read as the intended domain scoping. One leading
        # dot is allowed and ignored by browsers.
        domain = attributes.get("domain")
        if domain is not None:
            host = domain[1:] if domain.startswith(".") else domain
            labels = host.split(".")
            if (
                not host
                or any(not label for label in labels)
                or any(
                    char not in "abcdefghijklmnopqrstuvwxyz0123456789-"
                    for label in labels
                    for char in label
                )
                or any(
                    label.startswith("-") or label.endswith("-")
                    for label in labels
                )
            ):
                findings.append(
                    Finding(
                        "cookies",
                        f"Cookie {name} has an invalid Domain",
                        "medium",
                        f"{name} sets Domain={domain or '(empty)'}",
                        "Set Domain to a plain host name; other values are ignored.",
                    )
                )
            elif host in SHARED_SUFFIXES or host in _PUBLIC_SUFFIX_LABELS:
                # A well-formed Domain can still name a
                # public suffix ("com", "co.uk",
                # "github.io"): browsers reject the
                # cookie outright, so the attribute must
                # not read as working domain scoping,
                # while a registrable domain under the
                # same suffix ("example.co.uk") stays
                # accepted.
                findings.append(
                    Finding(
                        "cookies",
                        f"Cookie {name} Domain is a public suffix",
                        "medium",
                        f"{name} sets Domain={domain}",
                        "Set Domain to a registrable domain you own; "
                        "browsers reject cookies for a public suffix.",
                    )
                )
        if "secure" not in attributes:
            findings.append(
                Finding(
                    "cookies",
                    f"Cookie {name} missing Secure",
                    "medium",
                    f"{name} has no Secure attribute",
                    "Add Secure so the cookie is sent only over HTTPS.",
                )
            )
        if "httponly" not in attributes:
            findings.append(
                Finding(
                    "cookies",
                    f"Cookie {name} missing HttpOnly",
                    "medium",
                    f"{name} has no HttpOnly attribute",
                    "Add HttpOnly for session/auth cookies.",
                )
            )
        if "samesite" not in attributes:
            findings.append(
                Finding(
                    "cookies",
                    f"Cookie {name} missing SameSite",
                    "low",
                    f"{name} has no SameSite attribute",
                    "Set SameSite=Lax or Strict as appropriate.",
                )
            )
        # Judge SameSite on every stated value, not the
        # last one alone: parsers disagree on which
        # repeated value wins, so a value hidden behind
        # a duplicate still decides the cookie for some
        # of them.
        samesite_values = [
            part.partition("=")[2].strip().lower()
            for part in cookie.split(";")[1:]
            if part.partition("=")[0].strip().lower() == "samesite"
        ]
        # An unrecognized SameSite value is ignored by
        # browsers, so the cookie behaves as if SameSite
        # were absent; the attribute name alone must not
        # read as CSRF protection. A first-value-wins
        # parser stops at an unrecognized first value,
        # so "SameSite=Banana; SameSite=Lax" must flag
        # beside the duplicate-attribute finding instead
        # of reading as the later Lax.
        unrecognized_samesite = [
            value for value in samesite_values if value not in ("lax", "strict", "none")
        ]
        if unrecognized_samesite:
            findings.append(
                Finding(
                    "cookies",
                    f"Cookie {name} has an unrecognized SameSite value",
                    "medium",
                    f"{name} sets SameSite={unrecognized_samesite[0] or '(empty)'}",
                    "Set SameSite to Lax, Strict or None; other values are ignored.",
                )
            )
        duplicates = _duplicate_attributes(cookie)
        if duplicates:
            findings.append(
                Finding(
                    "cookies",
                    f"Cookie {name} repeats attributes",
                    "medium",
                    f"{name} repeats: {', '.join(sorted(duplicates))}",
                    "Set each cookie attribute once; parsers disagree on which repeated value wins.",
                )
            )
        # With "SameSite=None; SameSite=Lax" a
        # first-value-wins parser enforces None, so the
        # high-severity combination must not hide behind
        # the duplicate-attribute finding.
        if "none" in samesite_values and "secure" not in attributes:
            findings.append(
                Finding(
                    "cookies",
                    f"Cookie {name} uses SameSite=None without Secure",
                    "high",
                    f"{name} combines SameSite=None with no Secure",
                    "SameSite=None cookies must also be Secure.",
                )
            )
        # Partitioned cookies (CHIPS) are only accepted by
        # browsers when they also carry Secure and
        # SameSite=None; a Partitioned cookie missing either
        # is rejected outright, so the attribute alone must
        # not read as working cross-site state.
        if "partitioned" in attributes:
            partitioned_problems = []
            if "secure" not in attributes:
                partitioned_problems.append("no Secure attribute")
            if set(samesite_values) != {"none"}:
                partitioned_problems.append("SameSite is not None")
            if partitioned_problems:
                findings.append(
                    Finding(
                        "cookies",
                        f"Cookie {name} breaks the Partitioned rules",
                        "high",
                        f"{name} sets Partitioned with " + ", ".join(partitioned_problems),
                        "Partitioned cookies must set Secure and SameSite=None.",
                    )
                )
        # A Max-Age that is not an integer is ignored by
        # browsers, so the cookie silently falls back to
        # Expires or session lifetime; the attribute name
        # alone must not read as a bounded lifetime. A
        # negative Max-Age is a valid integer, though: it
        # puts the expiry in the past, so the browser
        # deletes the cookie on arrival instead of storing
        # it, exactly like a past Expires date.
        max_age = attributes.get("max-age")
        max_age_seconds: int | None = None
        if max_age is not None:
            # Only ASCII digits form a Max-Age value:
            # other digit characters are ignored by
            # browsers, so they must not read as a valid
            # lifetime (or take precedence over Expires).
            # A digit string too long to convert still
            # names a lifetime past the 400-day cap, so
            # it is judged by length instead of failing.
            digits = max_age[1:] if max_age.startswith("-") else max_age
            if digits and all(char in "0123456789" for char in digits):
                magnitude = digits.lstrip("0") or "0"
                if len(magnitude) > 8:
                    max_age_seconds = -1 if max_age.startswith("-") else 34_560_001
                else:
                    max_age_seconds = int(max_age)
        if max_age is not None and max_age_seconds is None:
            findings.append(
                Finding(
                    "cookies",
                    f"Cookie {name} has an invalid Max-Age",
                    "medium",
                    f"{name} sets Max-Age={max_age or '(empty)'}",
                    "Set Max-Age to a non-negative number of seconds; other values are ignored.",
                )
            )
        if max_age_seconds is not None and max_age_seconds <= 0:
            findings.append(
                Finding(
                    "cookies",
                    f"Cookie {name} Max-Age deletes the cookie",
                    "medium",
                    f"{name} sets Max-Age={max_age}",
                    "Set Max-Age to a positive number of seconds; zero or negative values delete the cookie.",
                )
            )
        # Browsers cap cookie lifetimes at 400 days: a
        # longer Max-Age is silently shortened, so the
        # stated lifetime must not read as the one kept.
        if max_age_seconds is not None and max_age_seconds > 34_560_000:
            findings.append(
                Finding(
                    "cookies",
                    f"Cookie {name} lifetime exceeds 400 days",
                    "low",
                    f"{name} sets Max-Age={max_age}",
                    "Set Max-Age to at most 34560000 seconds (400 days); longer values are capped.",
                )
            )
        # An Expires value that is not a parseable HTTP date
        # is ignored by browsers, so the cookie silently
        # becomes a session cookie; the attribute name alone
        # must not read as a persistent lifetime. A valid
        # Max-Age takes precedence over Expires, though:
        # browsers ignore Expires entirely beside one, so a
        # past or unparseable Expires next to a valid
        # Max-Age neither deletes nor unbounds the cookie
        # and must not flag. An invalid Max-Age is itself
        # ignored, so Expires is judged again beside one.
        expires = attributes.get("expires")
        valid_max_age = max_age_seconds is not None
        if expires is not None and not valid_max_age:
            try:
                parsed = parsedate_to_datetime(expires)
            except (TypeError, ValueError):
                parsed = None
            if parsed is None:
                findings.append(
                    Finding(
                        "cookies",
                        f"Cookie {name} has an invalid Expires",
                        "medium",
                        f"{name} sets Expires={expires or '(empty)'}",
                        "Set Expires to a valid HTTP date; unparseable values are ignored.",
                    )
                )
            else:
                # An Expires date in the past deletes the
                # cookie on arrival, so a cookie meant to
                # persist never takes effect; the attribute
                # alone must not read as a stored lifetime.
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                now = datetime.now(timezone.utc)
                if parsed <= now:
                    findings.append(
                        Finding(
                            "cookies",
                            f"Cookie {name} Expires is in the past",
                            "medium",
                            f"{name} sets Expires={expires}",
                            "Set Expires to a future date; a past date deletes the cookie immediately.",
                        )
                    )
                elif parsed > now + timedelta(days=400):
                    # Browsers cap cookie lifetimes at 400
                    # days from receipt: a later Expires is
                    # silently shortened, so the stated
                    # lifetime must not read as the one kept.
                    findings.append(
                        Finding(
                            "cookies",
                            f"Cookie {name} lifetime exceeds 400 days",
                            "low",
                            f"{name} sets Expires={expires}",
                            "Set Expires within 400 days; longer lifetimes are capped.",
                        )
                    )
        # A Priority value outside Low/Medium/High is
        # ignored by browsers, so the cookie keeps the
        # default priority; the attribute name alone must
        # not read as the intended eviction order.
        priority = attributes.get("priority")
        if priority is not None and priority not in ("low", "medium", "high"):
            findings.append(
                Finding(
                    "cookies",
                    f"Cookie {name} has an unrecognized Priority value",
                    "low",
                    f"{name} sets Priority={priority or '(empty)'}",
                    "Set Priority to Low, Medium or High; other values are ignored.",
                )
            )
        # The __Secure- and __Host- name prefixes carry browser
        # enforced rules: a cookie whose name claims the prefix
        # but breaks the rules is rejected outright, so the
        # prefix alone must not read as hardened. __Secure-
        # requires Secure; __Host- additionally requires
        # Path=/ and no Domain attribute.
        # Prefix matching is case-sensitive in browsers:
        # "__secure-foo" is an ordinary cookie name with
        # no prefix enforcement, so only the exact
        # "__Secure-" and "__Host-" spellings claim the
        # prefix rules.
        if name.startswith("__Secure-") and "secure" not in attributes:
            findings.append(
                Finding(
                    "cookies",
                    f"Cookie {name} breaks the __Secure- prefix rules",
                    "high",
                    f"{name} uses the __Secure- prefix without Secure",
                    "__Secure- cookies must set Secure.",
                )
            )
        if name.startswith("__Host-"):
            host_problems = []
            if "secure" not in attributes:
                host_problems.append("no Secure attribute")
            if attributes.get("path") != "/":
                host_problems.append("Path is not /")
            if "domain" in attributes:
                host_problems.append("a Domain attribute is present")
            if host_problems:
                findings.append(
                    Finding(
                        "cookies",
                        f"Cookie {name} breaks the __Host- prefix rules",
                        "high",
                        f"{name} uses the __Host- prefix with " + ", ".join(host_problems),
                        "__Host- cookies must set Secure and Path=/ and must not set Domain.",
                    )
                )
    return findings
