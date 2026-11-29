"""Cookie flag audit from supplied Set-Cookie header text."""

from __future__ import annotations

from .findings import Finding


def _cookie_lines(text: str) -> list[str]:
    lines = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("set-cookie:"):
            lines.append(stripped.split(":", 1)[1].strip())
        elif "=" in stripped and ";" in stripped:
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


def audit_cookies(text: str) -> list[Finding]:
    findings: list[Finding] = []
    for cookie in _cookie_lines(text):
        name = cookie.split("=", 1)[0].strip() or "cookie"
        attributes = _cookie_attributes(cookie)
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
        if attributes.get("samesite") == "none" and "secure" not in attributes:
            findings.append(
                Finding(
                    "cookies",
                    f"Cookie {name} uses SameSite=None without Secure",
                    "high",
                    f"{name} combines SameSite=None with no Secure",
                    "SameSite=None cookies must also be Secure.",
                )
            )
        # The __Secure- and __Host- name prefixes carry browser
        # enforced rules: a cookie whose name claims the prefix
        # but breaks the rules is rejected outright, so the
        # prefix alone must not read as hardened. __Secure-
        # requires Secure; __Host- additionally requires
        # Path=/ and no Domain attribute.
        lowered_name = name.lower()
        if lowered_name.startswith("__secure-") and "secure" not in attributes:
            findings.append(
                Finding(
                    "cookies",
                    f"Cookie {name} breaks the __Secure- prefix rules",
                    "high",
                    f"{name} uses the __Secure- prefix without Secure",
                    "__Secure- cookies must set Secure.",
                )
            )
        if lowered_name.startswith("__host-"):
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
