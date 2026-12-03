"""Password policy strength checker (policy review only, no cracking)."""

from __future__ import annotations

from itertools import pairwise

from .findings import Finding


def _whole_number(value: object) -> int | None:
    """Return a policy count as an int, or None if it is not whole.

    Booleans are rejected even though bool is an int subclass,
    and text such as "20" is rejected even though int() would
    read it: a JSON policy declares counts as numbers, so a
    value of another type is a malformed declaration, not a
    count the audit may credit. An integral float (20.0 from
    a JSON number) still names a whole count.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return None


def _enabled(policy: dict, key: str) -> bool:
    """Return True only when a policy flag is the boolean True.

    A text value such as "false" is truthy in Python, so a
    plain truthiness check reads a policy that declares MFA
    off as MFA on; only a real boolean true declares a
    feature available.
    """
    return policy.get(key) is True


def audit_password_policy(policy: dict) -> list[Finding]:
    findings: list[Finding] = []
    if not isinstance(policy, dict):
        return [
            Finding(
                "password-policy",
                "Password policy is not an object",
                "medium",
                f"policy type={type(policy).__name__}",
                "Declare the password policy as an object of named settings.",
            )
        ]
    min_length = _whole_number(policy.get("min_length"))
    if policy.get("min_length") is not None and min_length is None:
        findings.append(
            Finding(
                "password-policy",
                "Minimum length value is not a whole number",
                "medium",
                f"min_length={policy.get('min_length')!r}",
                "Set min_length to a whole number of at least 12.",
            )
        )
    elif (min_length or 0) < 12:
        findings.append(
            Finding(
                "password-policy",
                "Minimum length below 12",
                "medium",
                f"min_length={min_length or 0}",
                "Require at least 12 characters; encourage passphrases.",
            )
        )
    max_length = policy.get("max_length")
    max_length_value = _whole_number(max_length)
    if max_length is not None and max_length_value is None:
        findings.append(
            Finding(
                "password-policy",
                "Maximum length value is not a whole number",
                "medium",
                f"max_length={max_length!r}",
                "Set max_length to a whole number of at least 64.",
            )
        )
    elif max_length_value is not None and max_length_value < 64:
        findings.append(
            Finding(
                "password-policy",
                "Maximum length below 64 truncates passphrases",
                "medium",
                f"max_length={max_length}",
                "Allow at least 64 characters so long passphrases are not truncated.",
            )
        )
    # A minimum above the maximum admits no password at
    # all: each bound can look sound alone (a minimum of
    # 70 and a maximum of 64 both pass their own checks)
    # while the pair is impossible to satisfy.
    if (
        min_length is not None
        and max_length_value is not None
        and min_length > max_length_value
    ):
        findings.append(
            Finding(
                "password-policy",
                "Minimum length exceeds maximum length",
                "medium",
                f"min_length={min_length} max_length={max_length_value}",
                "Set max_length at or above min_length so a valid password exists.",
            )
        )
    if not _enabled(policy, "allow_passphrases"):
        findings.append(
            Finding(
                "password-policy",
                "Passphrases not explicitly allowed",
                "low",
                "allow_passphrases=false",
                "Allow long passphrases and spaces.",
            )
        )
    if not _enabled(policy, "breached_password_check"):
        findings.append(
            Finding(
                "password-policy",
                "No breached-password screening",
                "medium",
                "breached_password_check=false",
                "Screen new passwords against known breached corpora.",
            )
        )
    if not _enabled(policy, "mfa_available"):
        findings.append(
            Finding(
                "password-policy",
                "MFA not available",
                "high",
                "mfa_available=false",
                "Offer MFA, preferably phishing-resistant options.",
            )
        )
    # A rotation count is judged as a whole day count:
    # the text "0" is truthy, so a truthiness check
    # reports forced rotation for a policy that declares
    # none, and a malformed count must not read as a
    # schedule either.
    rotation_days = _whole_number(policy.get("forced_rotation_days"))
    if policy.get("forced_rotation_days") is not None and (
        rotation_days is None or rotation_days < 0
    ):
        findings.append(
            Finding(
                "password-policy",
                "Forced rotation value is not a valid day count",
                "low",
                f"forced_rotation_days={policy.get('forced_rotation_days')!r}",
                "Set forced_rotation_days to a whole number of days, or 0 for no forced rotation.",
            )
        )
    elif rotation_days:
        findings.append(
            Finding(
                "password-policy",
                "Forced periodic rotation",
                "low",
                f"forced_rotation_days={policy['forced_rotation_days']}",
                "Rotate on evidence of compromise rather than on a fixed schedule.",
            )
        )
    # A declared reuse history is judged as a whole
    # count: history 0 or 1 lets a user rotate straight
    # back to a compromised password, and a malformed
    # count must not read as protection either. An
    # undeclared history stays unjudged, like an
    # undeclared maximum length.
    history = _whole_number(policy.get("password_history_count"))
    if policy.get("password_history_count") is not None and (
        history is None or history < 0
    ):
        findings.append(
            Finding(
                "password-policy",
                "Password history value is not a valid count",
                "low",
                f"password_history_count={policy.get('password_history_count')!r}",
                "Set password_history_count to a whole number of at least 5.",
            )
        )
    elif history is not None and history < 5:
        findings.append(
            Finding(
                "password-policy",
                "Password reuse history below 5",
                "low",
                f"password_history_count={history}",
                "Block reuse of at least the last 5 passwords.",
            )
        )
    if not _enabled(policy, "rate_limiting"):
        findings.append(
            Finding(
                "password-policy",
                "No login rate limiting declared",
                "high",
                "rate_limiting=false",
                "Rate-limit and monitor authentication attempts.",
            )
        )
    return findings


# Keyboard rows in typing order. An ordinal-sequence check
# cannot see "qwerty" or "asdfgh": neighbouring keys are
# not neighbouring code points, yet a cracker tries row
# walks as early as alphabetical runs.
_KEYBOARD_ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890")


def _has_keyboard_walk(lowered: str) -> bool:
    """Return True when 4+ characters walk one keyboard row."""
    for start in range(len(lowered) - 3):
        window = lowered[start : start + 4]
        if any(window in row or window in row[::-1] for row in _KEYBOARD_ROWS):
            return True
    return False


def _has_obvious_pattern(password: str) -> bool:
    """Return True for a repeated or sequential run of 4+ characters.

    Composition checks alone call "Abcdefghij12" strong:
    it is long and mixes cases with digits, yet most of
    it is one keyboard walk. A run of the same character
    four times, or four letters/digits in ascending or
    descending order, is guessed early by every cracker,
    so it caps the hint below strong.
    """
    lowered = password.lower()
    if _has_keyboard_walk(lowered):
        return True
    run = 1
    ascending = 1
    descending = 1
    for previous, current in pairwise(lowered):
        run = run + 1 if current == previous else 1
        step = ord(current) - ord(previous)
        same_class = (previous.isalpha() and current.isalpha()) or (
            previous.isdigit() and current.isdigit()
        )
        ascending = ascending + 1 if same_class and step == 1 else 1
        descending = descending + 1 if same_class and step == -1 else 1
        if run >= 4 or ascending >= 4 or descending >= 4:
            return True
    return False


# Notorious passwords and their letter cores. Composition
# checks alone call "Password1!" strong (mixed case, a
# digit, a symbol), yet it sits at the top of every
# breached corpus and is tried in the first seconds of a
# dictionary attack, so a common-password core caps the
# hint at weak however the composition points add up.
_COMMON_PASSWORDS = frozenset(
    {
        "123456",
        "1234567",
        "12345678",
        "123456789",
        "1234567890",
        "12345",
        "123123",
        "111111",
        "654321",
        "abc123",
        "qwerty123",
        "password123",
        "1q2w3e4r",
    }
)
_COMMON_CORES = frozenset(
    {
        "password",
        "passwd",
        "letmein",
        "welcome",
        "admin",
        "administrator",
        "login",
        "changeme",
        "default",
        "secret",
        "guest",
        "qwerty",
        "football",
        "baseball",
        "monkey",
        "dragon",
        "master",
        "sunshine",
        "princess",
        "superman",
        "batman",
        "iloveyou",
        "trustno",
        "starwars",
        "whatever",
        "freedom",
        "shadow",
        "ashley",
        "michael",
        "ninja",
        "mustang",
        "charlie",
        "jordan",
        "hunter",
        "ranger",
        "buster",
        "soccer",
        "hockey",
        "killer",
        "george",
        "crazy",
        "pepper",
        "ginger",
        "marlboro",
        "diamond",
        "golden",
        "silver",
        "summer",
        "winter",
        "spring",
        "autumn",
        "test",
        "demo",
        "user",
    }
)
_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})


def _is_common_password(password: str) -> bool:
    """Return True when the password is a notorious common one.

    Trailing digits and symbols are decoration a cracker
    strips first ("Password1!", "Summer2024!"), and leet
    spellings ("P@ssw0rd") name the same dictionary word,
    so the comparison runs on the letter core left after
    both are folded away. The whole core must match: a
    passphrase that merely contains a common word keeps
    its composition score.
    """
    lowered = password.strip().lower()
    if lowered in _COMMON_PASSWORDS:
        return True
    core = lowered
    while core and not core[-1].isalpha():
        core = core[:-1]
    letters = "".join(ch for ch in core.translate(_LEET) if ch.isalpha())
    return letters in _COMMON_CORES


def password_strength_hint(password: str) -> dict:
    """Rough local strength hint for a user-typed sample; stores nothing."""
    checks = {
        "length_12_plus": len(password) >= 12,
        "has_lower": any(ch.islower() for ch in password),
        "has_upper": any(ch.isupper() for ch in password),
        "has_digit": any(ch.isdigit() for ch in password),
        # Whitespace is padding, not a symbol: a trailing
        # space must not earn the symbol point that lifts
        # an otherwise plain password to strong.
        "has_symbol": any(
            not ch.isalnum() and not ch.isspace() for ch in password
        ),
        "no_obvious_pattern": not _has_obvious_pattern(password),
        "not_common_password": not _is_common_password(password),
    }
    score = sum(checks.values())
    label = "weak" if score <= 2 else "fair" if score <= 4 else "strong"
    if not checks["no_obvious_pattern"] and label == "strong":
        label = "fair"
    if not checks["not_common_password"]:
        label = "weak"
    return {"score": score, "label": label, "checks": checks}
