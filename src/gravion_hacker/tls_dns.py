"""TLS/certificate and DNS snapshot audits from supplied data only."""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone

from .findings import Finding


def _san_names(raw: object) -> list[str]:
    """Return certificate SAN entries as normalised names.

    SANs arrive either as a JSON list or as comma/space separated
    text, sometimes with "DNS:" prefixes; each entry is one name,
    never a substring of another.
    """
    # Only real strings name SANs: str() coercion
    # turned 123, null and true into the names
    # "123", "none" and "true", and a nested list
    # into its element, so a snapshot naming no SAN
    # at all invented a high-severity coverage
    # finding (or invented coverage). Non-string
    # entries are ignored, and a non-string,
    # non-list value names no SANs at all.
    if isinstance(raw, list):
        items = [item for item in raw if isinstance(item, str)]
    elif isinstance(raw, str):
        items = re.split(r"[,\s]+", raw)
    else:
        items = []
    names = []
    for item in items:
        name = item.strip().strip("[]'\"").lower()
        # SAN entries are typed ("DNS:example.com",
        # "IP:127.0.0.1"): the type prefix is not part
        # of the name, so an IP entry kept whole would
        # never equal the IP hostname it covers.
        if name.startswith("dns:"):
            name = name[4:]
        elif name.startswith("ip:"):
            name = name[3:]
        name = name.rstrip(".")
        # IP spellings are canonicalised so an expanded
        # IPv6 SAN still equals the compressed hostname.
        try:
            name = ipaddress.ip_address(name).compressed
        except ValueError:
            pass
        if name:
            names.append(name)
    return names


def _first_string(data: dict, keys: tuple[str, ...]) -> str:
    """Return the first non-empty string among alias keys.

    Only a real string names a value: str() coercion
    of a list or object invented text the snapshot
    never stated (a list holding "sha1..." read as
    a weak signature, an object naming "rsa" set a
    key threshold), so a non-string alias is
    missing and the next spelling is judged instead.
    """
    for key in keys:
        value = data.get(key)
        if isinstance(value, str) and value:
            return value
    return ""


def _hostname_covered(hostname: str, sans: list[str]) -> bool:
    """Check whole-name SAN coverage, with single-label wildcards."""
    host = hostname.strip().lower().rstrip(".")
    # A bracketed IPv6 host may carry a port
    # ("[::1]:443") and a bare IPv6 host carries its
    # own colons, so only a single-colon host is cut
    # at the colon as a port separator.
    if host.startswith("["):
        host = host[1:].split("]", 1)[0]
    elif host.count(":") == 1:
        host = host.split(":", 1)[0]
    try:
        host = ipaddress.ip_address(host).compressed
    except ValueError:
        pass
    for san in sans:
        if san == host:
            return True
        if san.startswith("*."):
            suffix = san[1:]
            if host.endswith(suffix):
                label = host[: -len(suffix)]
                if label and "." not in label:
                    return True
    return False


def audit_tls_snapshot(text: str) -> list[Finding]:
    """Audit a supplied certificate summary (JSON or key: value text)."""
    findings: list[Finding] = []
    data: dict = {}
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            data = {str(k).lower(): v for k, v in parsed.items()}
    # A number too long to convert raises a plain
    # ValueError from the JSON parser rather than a
    # JSONDecodeError; it is still unparseable input
    # for this audit, not a crash.
    except ValueError:
        for line in text.splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                data[key.strip().lower()] = value.strip()
    # Protocol names arrive in many spellings ("TLSv1.0",
    # "TLS 1.0", "tls1_1", a JSON list), so judge squashed
    # name-and-version tokens instead of substrings: a
    # substring list misses every spelling it does not
    # name, and SSLv2 must not pass as modern either.
    # Only real strings name protocols: str()
    # coercion of an object or nested list invented
    # protocol text the snapshot never stated, so
    # {"tlsv1.0": true} and [["tls1.0"]] flagged a
    # weak protocol nobody enabled. Non-string
    # entries are ignored; a non-string, non-list
    # value stays unjudged.
    raw_protocols = data.get("protocols", "")
    if isinstance(raw_protocols, list):
        protocols_text = ",".join(
            item for item in raw_protocols if isinstance(item, str)
        )
    elif isinstance(raw_protocols, str):
        protocols_text = raw_protocols
    else:
        protocols_text = ""
    weak_protocol = None
    for segment in re.split(r"[,;]", protocols_text):
        squashed = re.sub(r"[^a-z0-9]", "", segment.lower())
        for match in re.finditer(r"(ssl|tls)v?(\d)(\d)?", squashed):
            family, major, minor = match.groups()
            if family == "ssl":
                weak_protocol = f"sslv{major}"
            elif major == "1" and minor in ("0", "1", None):
                # A bare "TLSv1" names TLS 1.0: the
                # version carries no minor digit, so
                # requiring one lets the oldest TLS
                # spelling pass as modern.
                weak_protocol = f"tls 1.{minor or '0'}"
            if weak_protocol:
                break
        if weak_protocol:
            break
    if weak_protocol:
        findings.append(
            Finding(
                "tls",
                f"Weak protocol enabled: {weak_protocol}",
                "medium",
                f"protocols include {weak_protocol}",
                "Disable SSLv2/SSLv3/TLS 1.0/TLS 1.1; require TLS 1.2+.",
            )
        )
    # Only a real string names a date: str()
    # coercion turned 123, a list, an object and
    # true into unparseable text inventing a parse
    # finding, and the number 20200101 into an
    # expired certificate nobody stated. A
    # non-string alias is missing, so the next
    # spelling is judged instead; a real string
    # that does not parse still flags.
    expiry = _first_string(data, ("not_after", "expiry", "expires"))
    expiry_dt: datetime | None = None
    if expiry:
        try:
            expiry_dt = datetime.fromisoformat(expiry.replace("Z", "+00:00"))
            if expiry_dt.tzinfo is None:
                expiry_dt = expiry_dt.replace(tzinfo=timezone.utc)
            days = (expiry_dt - datetime.now(timezone.utc)).days
            if days < 0:
                findings.append(
                    Finding(
                        "tls",
                        "Certificate expired",
                        "high",
                        f"not_after={expiry}",
                        "Renew the certificate immediately.",
                    )
                )
            elif days < 30:
                findings.append(
                    Finding(
                        "tls",
                        "Certificate expires soon",
                        "medium",
                        f"expires in {days} days",
                        "Renew the certificate before expiry and automate renewal.",
                    )
                )
        except ValueError:
            findings.append(
                Finding(
                    "tls",
                    "Certificate expiry could not be parsed",
                    "info",
                    f"expiry={expiry}",
                    "Provide expiry in ISO-8601 format for automated checks.",
                )
            )
    # A certificate whose validity has not started yet
    # is rejected by clients exactly like an expired
    # one, so a future not-before date must not read as
    # a usable certificate beside a sound expiry.
    not_before = _first_string(
        data,
        ("not_before", "notbefore", "not before", "valid_from", "validfrom"),
    )
    start_dt: datetime | None = None
    if not_before:
        try:
            start_dt = datetime.fromisoformat(not_before.replace("Z", "+00:00"))
            if start_dt.tzinfo is None:
                start_dt = start_dt.replace(tzinfo=timezone.utc)
            if start_dt > datetime.now(timezone.utc):
                findings.append(
                    Finding(
                        "tls",
                        "Certificate is not yet valid",
                        "high",
                        f"not_before={not_before}",
                        "Serve a certificate whose validity has started; clients reject one dated in the future.",
                    )
                )
        except ValueError:
            findings.append(
                Finding(
                    "tls",
                    "Certificate start date could not be parsed",
                    "info",
                    f"not_before={not_before}",
                    "Provide the start date in ISO-8601 format for automated checks.",
                )
            )
    # A validity window whose start falls after its
    # expiry is empty: no instant exists at which the
    # certificate is usable, so it is rejected at all
    # times rather than merely before its start or
    # after its expiry.
    if start_dt is not None and expiry_dt is not None and start_dt > expiry_dt:
        findings.append(
            Finding(
                "tls",
                "Certificate validity window is inverted",
                "high",
                f"not_before={not_before} not_after={expiry}",
                "Reissue the certificate with a start date before its expiry; "
                "an inverted window is never valid.",
            )
        )
    # A validity window longer than 398 days is
    # rejected for publicly trusted certificates, so
    # a multi-year window must not read as a sound
    # certificate beside an expiry that is merely far
    # away. The window is judged only when both
    # dates parse: an expiry alone names no window
    # length.
    if (
        start_dt is not None
        and expiry_dt is not None
        and expiry_dt - start_dt > timedelta(days=398)
    ):
        findings.append(
            Finding(
                "tls",
                "Certificate validity window exceeds 398 days",
                "medium",
                f"not_before={not_before} not_after={expiry}",
                "Reissue the certificate with a validity window of at most 398 days; "
                "publicly trusted certificates with longer windows are rejected.",
            )
        )
    # Only a real string names a hostname: str()
    # coercion turned a null hostname into "None"
    # and a list into "['example.com']", neither
    # covered by any SAN, so a snapshot that named
    # no host at all invented a high-severity
    # coverage finding. A non-string hostname is
    # missing, so the coverage check stays unjudged.
    raw_hostname = data.get("hostname", "")
    hostname = raw_hostname if isinstance(raw_hostname, str) else ""
    # Snapshots name the SAN list many ways ("san:",
    # "subjectAltNames" in JSON); reading only "sans"
    # would silently skip the hostname coverage check
    # for every other spelling.
    # The first spelling that names real SANs
    # decides: a spelling holding only non-string
    # entries names none, so it must not shadow a
    # later spelling that does.
    sans: list[str] = []
    for san_key in (
        "sans",
        "san",
        "subject_alt_names",
        "subjectaltnames",
        "alt_names",
    ):
        sans = _san_names(data.get(san_key))
        if sans:
            break
    if hostname and sans and not _hostname_covered(hostname, sans):
        findings.append(
            Finding(
                "tls",
                "Hostname not covered by certificate SANs",
                "high",
                f"hostname {hostname} not in SANs",
                "Issue a certificate covering every served hostname.",
            )
        )
    # Padded spellings (" yes ", "True ") state the
    # same verdict as bare ones; normalise case and
    # surrounding whitespace so they still flag,
    # while "no"/" false " and non-string containers
    # stay unflagged.
    if str(data.get("self_signed", "")).strip().lower() in ("true", "yes", "1"):
        findings.append(
            Finding(
                "tls",
                "Self-signed certificate",
                "medium",
                "self_signed=true",
                "Use a publicly trusted CA certificate for production.",
            )
        )
    # A certificate signed with MD5 or SHA-1 rests on a
    # broken hash: collisions let an attacker forge a
    # certificate for another name, so modern clients
    # reject such signatures outright. Judge the
    # squashed algorithm name so spellings such as
    # "sha1WithRSAEncryption" and "SHA-1" both flag,
    # while SHA-256 and stronger stay unflagged.
    signature = _first_string(
        data,
        (
            "signature_algorithm",
            "signaturealgorithm",
            "signature algorithm",
            "sig_alg",
        ),
    )
    squashed_signature = re.sub(r"[^a-z0-9]", "", signature.lower())
    if re.search(r"md5(?!\d)", squashed_signature) or re.search(
        r"sha1(?!\d)", squashed_signature
    ):
        findings.append(
            Finding(
                "tls",
                "Weak certificate signature algorithm",
                "medium",
                f"signature_algorithm={signature}",
                "Reissue the certificate with a SHA-256 or stronger signature.",
            )
        )
    # A short key can be factored or brute-forced
    # offline: RSA and DSA keys need at least 2048
    # bits and elliptic-curve keys at least 256. An
    # unlabelled size under 256 bits is weak for every
    # family, but an unlabelled mid-range size could
    # be a sound curve key, so it stays unjudged
    # rather than risk a false positive.
    # Only a genuine integer or a string names a
    # key size: str() coercion read the first
    # digits out of a list, an object and a float,
    # so [512], {"bits": 512} and 512.9 flagged a
    # small key the snapshot never stated as a
    # size. A non-integer, non-string alias is
    # missing, so the next spelling is judged.
    raw_key_size = None
    for size_key in (
        "key_size",
        "keysize",
        "key size",
        "key_bits",
        "keybits",
        "public_key_size",
        "publickeysize",
    ):
        value = data.get(size_key)
        if value and (
            isinstance(value, str)
            or (isinstance(value, int) and not isinstance(value, bool))
        ):
            raw_key_size = value
            break
    key_bits: int | None = None
    if isinstance(raw_key_size, int):
        key_bits = raw_key_size
    elif isinstance(raw_key_size, str):
        size_match = re.search(r"\d+", raw_key_size)
        if size_match:
            # A digit string too long to convert
            # still names a size past every
            # threshold, so it is judged by length
            # instead of failing.
            magnitude = size_match.group().lstrip("0") or "0"
            key_bits = int(magnitude) if len(magnitude) <= 6 else 1_000_000
    key_algorithm = _first_string(
        data,
        (
            "key_algorithm",
            "keyalgorithm",
            "key algorithm",
            "key_type",
            "keytype",
            "public_key_algorithm",
            "publickeyalgorithm",
        ),
    ).lower()
    key_threshold: int | None = None
    if key_bits is not None:
        if "ed25519" in key_algorithm or "ed448" in key_algorithm:
            key_threshold = None
        elif (
            "ecdsa" in key_algorithm
            or "elliptic" in key_algorithm
            or "secp" in key_algorithm
            or re.search(r"\bec\b", key_algorithm)
            or key_algorithm.startswith("p-")
        ):
            key_threshold = 256
        elif "rsa" in key_algorithm or "dsa" in key_algorithm:
            key_threshold = 2048
        elif key_bits < 256:
            key_threshold = 256
    if key_bits is not None and key_threshold is not None and key_bits < key_threshold:
        findings.append(
            Finding(
                "tls",
                "Certificate key is too small",
                "medium",
                f"key_algorithm={key_algorithm or 'unknown'} key_bits={key_bits}",
                "Reissue the certificate with an RSA key of at least 2048 bits "
                "or an elliptic-curve key of at least 256 bits.",
            )
        )
    return findings


def _spf_permissive_finding(line: str) -> Finding | None:
    """Flag an SPF record that does not restrict unlisted senders.

    Mechanisms are whole space-separated tokens judged left
    to right, so the first "all" decides: "+" (including a
    bare "all", which defaults to "+") passes every sender
    and "?" stays neutral, while "-" and "~" restrict. An
    "all" inside another mechanism's domain, such as
    include:all.example.test, is not the all mechanism. A
    record with no "all" at all leaves unlisted senders
    neutral by default, exactly like "?all", unless a
    redirect modifier delegates the policy elsewhere.
    """
    match = re.search(r"v=spf1\b", line, re.IGNORECASE)
    if not match:
        return None
    record = line[match.start() :].replace('"', " ").strip()
    redirected = False
    for token in record.split():
        qualifier = token[0] if token[:1] in "+-~?" else "+"
        mechanism = re.split(r"[:/=]", token[1:] if token[:1] in "+-~?" else token, maxsplit=1)[0].lower()
        if mechanism == "redirect":
            redirected = True
            continue
        # A pass-qualified network mechanism with a /0
        # prefix (ip4:0.0.0.0/0, ip6:::/0, a/0, mx/0)
        # authorises every sender of that family before
        # a later -all is ever reached, exactly like
        # +all: mechanisms are judged left to right and
        # the first match wins, so a /0 beside a strict
        # -all still passes everyone. A /0 after the
        # first all is unreachable and stays unflagged.
        if qualifier == "+" and mechanism in {"ip4", "ip6", "a", "mx"}:
            body = token[1:] if token[:1] in "+-~?" else token
            cidrs = re.findall(r"/(\d+)", body)
            # A prefix of nothing but zeros is the /0
            # case, judged on the digits themselves so
            # an oversized digit string cannot fail
            # conversion instead of flagging.
            if any(not cidr.lstrip("0") for cidr in cidrs):
                return Finding(
                    "dns",
                    "SPF record authorises any sender (/0 network)",
                    "high",
                    record,
                    "Remove the /0 network mechanism and end the SPF record with -all "
                    "so only listed senders pass.",
                )
        if mechanism != "all":
            continue
        if qualifier == "+":
            return Finding(
                "dns",
                "SPF record authorises any sender (+all)",
                "high",
                record,
                "End the SPF record with -all so only listed senders pass.",
            )
        if qualifier == "?":
            return Finding(
                "dns",
                "SPF record uses neutral all (?all)",
                "medium",
                record,
                "Replace ?all with -all so unlisted senders fail SPF.",
            )
        return None
    if redirected:
        return None
    return Finding(
        "dns",
        "SPF record has no all mechanism",
        "medium",
        record,
        "End the SPF record with -all; without one, unlisted senders stay neutral instead of failing.",
    )


def _spf_permerror_finding(line: str) -> Finding | None:
    """Flag an SPF record receivers treat as a permanent error.

    Mechanisms are whole space-separated tokens: a token
    naming no recognised mechanism (all, include, a, mx,
    ptr, ip4, ip6, exists) makes receivers fail the whole
    record with a permanent error instead of authorising
    the listed senders, and more than ten DNS-querying
    mechanisms or modifiers (include, a, mx, ptr, exists,
    redirect) exceed the lookup limit receivers enforce,
    with the same result. Modifiers (name=value tokens)
    are not mechanisms: unrecognised modifiers are
    ignored, so only redirect counts toward the limit.
    An ip4/ip6 mechanism whose address does not parse,
    or whose prefix runs past the address length, is
    likewise a permanent error. The include and exists
    mechanisms and the redirect modifier name their
    target with a required domain-spec, and a/mx/ptr
    require one whenever the colon is written, so a
    missing domain is a permanent error too. A
    strict-looking -all beside any of these faults
    enforces nothing, because the record errors before
    it is evaluated.
    """
    match = re.search(r"v=spf1\b", line, re.IGNORECASE)
    if not match:
        return None
    record = line[match.start() :].replace('"', " ").strip()
    known = {"all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"}
    lookup_mechanisms = {"include", "a", "mx", "ptr", "exists"}

    def _network_valid(mechanism: str, token: str) -> bool:
        # ip4/ip6 mechanisms carry one network each
        # (ip4:192.0.2.0/24, ip6:2001:db8::/32): the
        # address must parse and the prefix must stay
        # within the address length, or receivers fail
        # the whole record before the -all is reached.
        body = token[1:] if token[:1] in "+-~?" else token
        rest = body[len(mechanism) :]
        if not rest.startswith(":"):
            return False
        address, slash, prefix = rest[1:].partition("/")
        if not address or "%" in address:
            return False
        try:
            if mechanism == "ip4":
                ipaddress.IPv4Address(address)
                limit = 32
            else:
                ipaddress.IPv6Address(address)
                limit = 128
        except ValueError:
            return False
        # A prefix too long to convert still runs
        # past the address length, so it is judged
        # by magnitude length instead of failing.
        magnitude = prefix.lstrip("0") or "0"
        if slash and not (
            prefix.isascii()
            and prefix.isdigit()
            and len(magnitude) <= 3
            and int(magnitude) <= limit
        ):
            return False
        return True

    def _domain_present(domain: str, *, allow_cidr: bool) -> bool:
        # A domain-spec may be built from macros alone
        # ("%{d}"), so macros count as domain text; an
        # empty string or a bare "/" names no domain.
        # Only a/mx/ptr carry a CIDR suffix, so a "/"
        # in an include or exists domain is invalid.
        without_macros = re.sub(r"%\{[^}]*\}", "x", domain)
        if not allow_cidr and "/" in without_macros:
            return False
        return bool(without_macros.split("/", 1)[0])

    def _missing_domain() -> Finding:
        return Finding(
            "dns",
            "SPF record is missing a required domain",
            "medium",
            record,
            "Give include, exists and redirect a domain (for example include:mail.example.test) "
            "and drop the colon after a/mx/ptr when no domain follows; "
            "receivers treat a missing domain as a permanent error.",
        )

    lookups = 0
    for token in record.split():
        if "=" in token:
            if token.partition("=")[0].lower() == "redirect":
                if not _domain_present(
                    token.partition("=")[2], allow_cidr=False
                ):
                    return _missing_domain()
                lookups += 1
            continue
        mechanism = re.split(
            r"[:/]", token[1:] if token[:1] in "+-~?" else token, maxsplit=1
        )[0].lower()
        if mechanism not in known:
            return Finding(
                "dns",
                "SPF record names an unknown mechanism",
                "medium",
                record,
                "Use only recognised SPF mechanisms (all, include, a, mx, ptr, ip4, ip6, exists); "
                "receivers treat an unknown mechanism as a permanent error.",
            )
        if mechanism in {"ip4", "ip6"} and not _network_valid(mechanism, token):
            return Finding(
                "dns",
                "SPF record has an invalid network mechanism",
                "medium",
                record,
                "Use valid ip4/ip6 networks (for example ip4:192.0.2.0/24); "
                "receivers treat an invalid network as a permanent error.",
            )
        body = token[1:] if token[:1] in "+-~?" else token
        rest = body[len(mechanism) :]
        if mechanism in {"include", "exists"}:
            domain = rest[1:] if rest.startswith(":") else ""
            if not _domain_present(domain, allow_cidr=False):
                return _missing_domain()
        elif mechanism in {"a", "mx", "ptr"} and rest.startswith(":"):
            if not _domain_present(rest[1:], allow_cidr=True):
                return _missing_domain()
        if mechanism in lookup_mechanisms:
            lookups += 1
    if lookups > 10:
        return Finding(
            "dns",
            "SPF record exceeds the DNS lookup limit",
            "medium",
            record,
            "Keep DNS-querying SPF mechanisms and modifiers to ten or fewer; "
            "receivers treat a record past the limit as a permanent error.",
        )
    return None


def _dmarc_none_finding(line: str) -> Finding | None:
    """Flag a DMARC record that enforces nothing.

    Tags are judged by whole tag name, so sp=none beside
    p=reject is not read as the domain policy. The p tag
    is required: a record without one, or with a value
    outside none/quarantine/reject, is ignored by
    receivers, and pct=0 applies even a reject policy
    to no mail at all, so each must not read as enforced.
    An explicit sp=none leaves subdomains unenforced
    even when the domain policy itself enforces. A tag
    set more than once makes receivers ignore the whole
    record, so a strict first p must not read as the
    policy in force beside a repeated tag. The version
    tag must come first: receivers discard a record
    whose first tag is not v=DMARC1, so an enforcing p
    behind another tag enforces nothing.
    """
    match = re.search(r"v\s*=\s*dmarc1\b", line, re.IGNORECASE)
    if not match:
        return None
    record = line[match.start() :].replace('"', " ").strip()
    # The first tag in the line decides: a record
    # prefix such as "_dmarc.example.test TXT" carries
    # no "=", so the last word before the first "=" is
    # the first tag name.
    first_tag = ""
    for segment in line.replace('"', " ").split(";"):
        if "=" in segment:
            words = segment.partition("=")[0].split()
            first_tag = words[-1].lower() if words else ""
            break
    if first_tag != "v":
        return Finding(
            "dns",
            "DMARC version tag is not first",
            "medium",
            record,
            "Publish v=DMARC1 as the first tag; receivers discard a DMARC record whose version tag is not first.",
        )
    tags: dict[str, str] = {}
    repeated = False
    for tag in record.split(";"):
        name, separator, value = tag.partition("=")
        if separator:
            name = name.strip().lower()
            if name in tags:
                repeated = True
            tags.setdefault(name, value.strip().lower())
    if repeated:
        return Finding(
            "dns",
            "DMARC record repeats a tag",
            "medium",
            record,
            "Publish each DMARC tag once; receivers ignore a record that repeats a tag.",
        )
    policy = tags.get("p")
    if policy is None:
        return Finding(
            "dns",
            "DMARC record has no policy tag",
            "medium",
            record,
            "Add a p tag (quarantine or reject); a DMARC record without one is ignored.",
        )
    if policy not in ("none", "quarantine", "reject"):
        return Finding(
            "dns",
            "DMARC policy value is not recognised",
            "medium",
            record,
            "Set p to quarantine or reject; other values make receivers ignore the record.",
        )
    if policy == "none":
        return Finding(
            "dns",
            "DMARC policy is none (monitoring only)",
            "medium",
            record,
            "Move DMARC from p=none to quarantine or reject once reports look clean.",
        )
    pct = tags.get("pct", "")
    if pct and all(char in "0123456789" for char in pct) and not pct.lstrip("0"):
        return Finding(
            "dns",
            "DMARC policy applies to no mail (pct=0)",
            "medium",
            record,
            "Raise pct to 100; pct=0 applies the policy to no mail.",
        )
    # A partial pct leaves the rest of the mail outside
    # the policy: receivers apply quarantine or reject
    # to only that share, so spoofed mail still has a
    # clear path most of the time. Values above 100 are
    # invalid and receivers treat them as 100, so only
    # an in-range partial value flags. The range is
    # judged by magnitude length (one or two
    # significant digits name 1-99), so a digit string
    # too long to convert reads as past 100 instead of
    # failing.
    if pct and all(char in "0123456789" for char in pct) and 0 < len(pct.lstrip("0")) <= 2:
        return Finding(
            "dns",
            "DMARC policy applies to only part of the mail (partial pct)",
            "low",
            record,
            "Raise pct to 100 so the policy covers all mail, not only part of it.",
        )
    # The sp tag sets the policy for subdomains: sp=none
    # beside an enforcing p leaves every subdomain at
    # monitoring only, so mail spoofing a subdomain is
    # never quarantined or rejected despite the domain
    # policy looking enforced. Without sp, subdomains
    # inherit p, and an unrecognised sp value is ignored
    # the same way, so only an explicit none flags.
    if tags.get("sp") == "none":
        return Finding(
            "dns",
            "DMARC subdomain policy is none (sp=none)",
            "low",
            record,
            "Set sp to quarantine or reject (or drop it to inherit p) so subdomains are enforced too.",
        )
    return None


def _dkim_unenforced_finding(line: str) -> Finding | None:
    """Flag a DKIM record that cannot authenticate mail.

    Tags are judged by whole tag name, as in the DMARC
    audit. The p tag carries the public key and is
    required: a record without one, or with an empty
    value, names a revoked key, so every signature made
    with it fails verification. The t tag carries
    colon-separated flags, and its y flag marks the
    domain as testing DKIM: verifiers treat mail from a
    testing domain as unsigned, so even a valid key
    beside t=y authenticates nothing. The version tag
    must come first and no tag may repeat: verifiers
    discard a record whose first tag is not v=DKIM1 or
    that sets a tag twice, so a sound key behind either
    fault authenticates nothing. The key itself is
    base64 text: a p value that does not decode names
    no usable key, however present the tag looks.
    """
    match = re.search(r"v\s*=\s*dkim1\b", line, re.IGNORECASE)
    if not match:
        return None
    record = line[match.start() :].replace('"', " ").strip()
    # The first tag in the line decides, as in the
    # DMARC audit: a record prefix such as
    # "s._domainkey.example.test TXT" carries no "=",
    # so the last word before the first "=" is the
    # first tag name.
    first_tag = ""
    for segment in line.replace('"', " ").split(";"):
        if "=" in segment:
            words = segment.partition("=")[0].split()
            first_tag = words[-1].lower() if words else ""
            break
    if first_tag != "v":
        return Finding(
            "dns",
            "DKIM version tag is not first",
            "medium",
            record,
            "Publish v=DKIM1 as the first tag; verifiers discard a DKIM record whose version tag is not first.",
        )
    tags: dict[str, str] = {}
    repeated = False
    raw_key = ""
    for tag in record.split(";"):
        name, separator, value = tag.partition("=")
        if separator:
            name = name.strip().lower()
            if name in tags:
                repeated = True
            tags.setdefault(name, value.strip().lower())
            if name == "p" and not raw_key:
                raw_key = value.strip()
    if repeated:
        return Finding(
            "dns",
            "DKIM record repeats a tag",
            "medium",
            record,
            "Publish each DKIM tag once; verifiers ignore a record that repeats a tag.",
        )
    if not tags.get("p"):
        return Finding(
            "dns",
            "DKIM key is revoked (empty p tag)",
            "medium",
            record,
            "Publish a DKIM record with the selector's public key in p; an empty or missing p revokes the key.",
        )
    if not _valid_dkim_key(raw_key):
        return Finding(
            "dns",
            "DKIM key is not valid base64",
            "medium",
            record,
            "Publish the selector's public key as base64 in p; a key that does not decode cannot verify signatures.",
        )
    if "y" in tags.get("t", "").split(":"):
        return Finding(
            "dns",
            "DKIM record is in testing mode (t=y)",
            "low",
            record,
            "Remove the y flag from the DKIM t tag once signing works; testing mode is treated as unsigned.",
        )
    return None


def _valid_dkim_key(value: str) -> bool:
    """Return True when a DKIM p value is decodable base64.

    Whitespace inside the value is folding, not key
    text, so it is removed before judging. Padding
    only trails the payload, at most twice, and a
    length no encoder can produce (a remainder of one
    past a whole group of four) never decodes.
    """
    compact = "".join(value.split())
    core = compact.rstrip("=")
    if not core or len(compact) - len(core) > 2:
        return False
    if any(
        char
        not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        for char in core
    ):
        return False
    if len(compact) % 4 == 1:
        return False
    if "=" in compact and len(compact) % 4 != 0:
        return False
    padded = core + "=" * (-len(core) % 4)
    try:
        base64.b64decode(padded, validate=True)
    except (ValueError, binascii.Error):
        return False
    return True


def _wrong_version_findings(line: str) -> dict[str, Finding]:
    """Flag records whose version tag names no recognised version.

    Receivers recognise exactly one version per record
    type, so a TXT record carrying v=spf2, v=DMARC2
    or v=DKIM2 is not an SPF, DMARC or DKIM record at
    all: its strict-looking policy enforces nothing,
    and the version text alone must not read as a
    published record. Near-miss spellings (v=spf1x,
    v=DMARC10) name no recognised version either.
    SPF carries its version as one exact token, so a
    spaced or semicolon-terminated form is not an SPF
    record; DMARC and DKIM tags allow spacing around
    the "=", so only their version value decides.
    """
    findings: dict[str, Finding] = {}
    spf_match = re.search(r"\bv\s*=\s*spf[^\s\"']*", line, re.IGNORECASE)
    if spf_match is not None and spf_match.group(0).lower() != "v=spf1":
        findings["spf"] = Finding(
            "dns",
            "SPF record version is not recognised",
            "medium",
            line.strip(),
            "Publish v=spf1 as the version; receivers ignore an SPF record with any other version.",
        )
    for family, pattern, expected in (
        ("dmarc", r"\bv\s*=\s*dmarc([^\s;\"']*)", "v=DMARC1"),
        ("dkim", r"\bv\s*=\s*dkim([^\s;\"']*)", "v=DKIM1"),
    ):
        match = re.search(pattern, line, re.IGNORECASE)
        if match is not None and match.group(1) != "1":
            label = family.upper()
            findings[family] = Finding(
                "dns",
                f"{label} record version is not recognised",
                "medium",
                line.strip(),
                f"Publish {expected} as the version; receivers ignore a {label} record with any other version.",
            )
    return findings


def audit_dns_snapshot(text: str) -> list[Finding]:
    """Audit supplied DNS records text (one record per line)."""
    findings: list[Finding] = []
    upper = text.upper()
    if "SPF" not in upper:
        findings.append(
            Finding(
                "dns",
                "No SPF record found in snapshot",
                "medium",
                "SPF record absent",
                "Publish an SPF record listing authorised senders.",
            )
        )
    if "DMARC" not in upper:
        findings.append(
            Finding(
                "dns",
                "No DMARC record found in snapshot",
                "medium",
                "DMARC record absent",
                "Publish a DMARC record, starting with p=none and moving to quarantine/reject.",
            )
        )
    if "DKIM" not in upper:
        findings.append(
            Finding(
                "dns",
                "No DKIM record found in snapshot",
                "low",
                "DKIM record absent",
                "Enable DKIM signing for outbound mail.",
            )
        )
    # A domain publishes exactly one SPF record and one
    # DMARC record: receivers treat several SPF records
    # as a permanent error and ignore a DMARC policy
    # published more than once, so duplicated records
    # protect nothing even when each copy looks strict.
    # DKIM is exempt, since each selector legitimately
    # publishes its own record.
    spf_records = sum(
        1 for line in text.splitlines() if re.search(r"v=spf1\b", line, re.IGNORECASE)
    )
    if spf_records > 1:
        findings.append(
            Finding(
                "dns",
                "Multiple SPF records in snapshot",
                "medium",
                f"{spf_records} SPF records found",
                "Publish exactly one SPF record; receivers treat several as a permanent error.",
            )
        )
    dmarc_records = sum(
        1 for line in text.splitlines() if re.search(r"v\s*=\s*dmarc1\b", line, re.IGNORECASE)
    )
    if dmarc_records > 1:
        findings.append(
            Finding(
                "dns",
                "Multiple DMARC records in snapshot",
                "medium",
                f"{dmarc_records} DMARC records found",
                "Publish exactly one DMARC record; receivers ignore a policy published more than once.",
            )
        )
    for line in text.splitlines():
        wrong_versions = _wrong_version_findings(line)
        findings.extend(wrong_versions.values())
        if "spf" not in wrong_versions:
            spf_finding = _spf_permerror_finding(line) or _spf_permissive_finding(line)
            if spf_finding:
                findings.append(spf_finding)
        if "dmarc" not in wrong_versions:
            dmarc_finding = _dmarc_none_finding(line)
            if dmarc_finding:
                findings.append(dmarc_finding)
        if "dkim" not in wrong_versions:
            dkim_finding = _dkim_unenforced_finding(line)
            if dkim_finding:
                findings.append(dkim_finding)
        if "CNAME" in line.upper() and any(
            word in line.lower() for word in ("nxdomain", "not found", "dangling", "unclaimed")
        ):
            findings.append(
                Finding(
                    "dns",
                    "Possible dangling CNAME",
                    "high",
                    line.strip(),
                    "Remove or repoint CNAMEs whose targets no longer exist to prevent subdomain takeover.",
                )
            )
    return findings
