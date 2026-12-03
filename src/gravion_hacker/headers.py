"""HTTP security header audit from supplied header text."""

from __future__ import annotations

import base64
import binascii
import ipaddress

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
        # Whitespace before the colon (or any non-token
        # character) makes the field line invalid:
        # recipients reject or ignore it, so a header
        # written "Strict-Transport-Security : ..." must
        # not read as the protection it names.
        if not name or name != name.strip() or any(
            char not in "!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
            for char in name
        ):
            current = None
            continue
        name = name.lower()
        value = value.strip()
        if name in headers:
            # An empty first value must not leave a
            # leading ", " when a later line carries
            # the real value: the stray comma would
            # corrupt directive parsing downstream.
            if value:
                headers[name] = f"{headers[name]}, {value}" if headers[name] else value
        else:
            headers[name] = value
        current = name
    return headers


def is_loopback_host(host: str) -> bool:
    """Return True for loopback hosts browsers trust locally.

    The whole 127.0.0.0/8 block and every spelling of the
    IPv6 loopback address count, not just 127.0.0.1 and
    [::1]: a development origin on 127.0.0.2 or
    [0:0:0:0:0:0:0:1] is still local, so flagging it as a
    plaintext remote origin would be a false positive.
    """
    name = host.strip().lower().rstrip(".")
    if name.startswith("[") and name.endswith("]"):
        name = name[1:-1]
    if name == "localhost" or name.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(name).is_loopback
    except ValueError:
        return False


def _hsts_max_age_seconds(value: str) -> int | None:
    """Return an HSTS max-age in seconds, or None if not 1*DIGIT.

    Only ASCII digits form a max-age value: other digit
    characters, signs and digit separators are ignored by
    browsers, so they must not read as a valid lifetime.
    A digit string too long to convert still names a
    lifetime past one year, so it is judged by length
    instead of failing.
    """
    value = value.strip()
    if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
        value = value[1:-1]
    if not value or any(char not in "0123456789" for char in value):
        return None
    magnitude = value.lstrip("0") or "0"
    if len(magnitude) > 8:
        return 31_536_000
    return int(magnitude)


def audit_headers(text: str) -> list[Finding]:
    headers = parse_headers(text)
    findings: list[Finding] = []
    # A required header sent with an empty value is
    # ignored by browsers, so the header name alone
    # must not read as protection.
    for name, (severity, fix) in _REQUIRED.items():
        if not headers.get(name, "").strip():
            findings.append(
                Finding("headers", f"Missing {name} header", severity, f"{name} not present or empty", fix)
            )
    hsts = headers.get("strict-transport-security", "")
    if hsts:
        # Repeated headers arrive joined with ", ", but
        # browsers process only the first
        # Strict-Transport-Security header field, so
        # directives are read from the first value only:
        # an includeSubDomains or preload token carried
        # by a later header must not complete a first
        # header that lacks it.
        hsts_directives = [
            directive.strip().lower()
            for directive in hsts.split(",", 1)[0].split(";")
        ]
        max_age = None
        max_age_seen = False
        include_subdomains = False
        for directive in hsts_directives:
            # Directive names and values may be spaced
            # ("max-age = 31536000"); normalise the spacing
            # around "=" so a valid long max-age is not
            # reported as missing. Only the first max-age
            # directive is processed by browsers, so a leading
            # max-age=0 (which removes HSTS) must not be masked
            # by a later long value, nor a leading long value
            # undone by a later max-age=0.
            name, sep, value = directive.partition("=")
            if sep and name.strip() == "max-age":
                if not max_age_seen:
                    max_age_seen = True
                    max_age = _hsts_max_age_seconds(value)
            elif directive == "includesubdomains":
                include_subdomains = True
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
        if not include_subdomains:
            findings.append(
                Finding(
                    "headers",
                    "HSTS includeSubDomains is missing",
                    "low",
                    f"Strict-Transport-Security: {hsts}",
                    "Add includeSubDomains so subdomains are covered by HSTS.",
                )
            )
        # The preload directive only takes effect when
        # includeSubDomains is set and max-age is at
        # least one year; a preload token without both
        # is ignored by preload lists, so the header
        # must not read as preload-ready.
        preload = any(directive == "preload" for directive in hsts_directives)
        if preload and (not include_subdomains or max_age is None or max_age < 31_536_000):
            findings.append(
                Finding(
                    "headers",
                    "HSTS preload requirements are not met",
                    "low",
                    f"Strict-Transport-Security: {hsts}",
                    "Preload needs includeSubDomains and max-age of at least 31536000; add both or drop preload.",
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
    # A Content-Security-Policy-Report-Only header only
    # reports violations; it blocks nothing. When it is
    # the only policy present, the page has no enforcing
    # CSP despite a policy-looking header being set.
    if not csp and headers.get("content-security-policy-report-only"):
        findings.append(
            Finding(
                "headers",
                "CSP is report-only and does not block",
                "medium",
                "Only Content-Security-Policy-Report-Only is present",
                "Add an enforcing Content-Security-Policy; report-only never blocks content.",
            )
        )
    # CSP directive names and keyword sources are case-insensitive,
    # so the checks run on a lowercased copy: a policy written
    # as "Script-Src 'Unsafe-Inline'" must not slip past. The
    # keyword checks match whole source tokens, so a host such
    # as unsafe-inline.example.com is not mistaken for the
    # keyword, and frame-ancestors counts only as a directive
    # name, not as text inside another directive's value.
    csp_lower = csp.lower()
    csp_directives: dict[str, list[str]] = {}
    for segment in csp_lower.split(";"):
        tokens = segment.split()
        # Browsers ignore a directive whose name already
        # appeared in the policy, so only the first
        # occurrence counts: merging a second script-src
        # would let an ignored 'unsafe-inline' flag a
        # scoped policy, or an ignored nonce clear one
        # that still allows inline script.
        if tokens and tokens[0] not in csp_directives:
            csp_directives[tokens[0]] = tokens[1:]
    # Browsers ignore 'unsafe-inline' in a directive
    # whose source list also carries a nonce or hash
    # source, so that directive no longer allows
    # arbitrary inline content. Flag only a directive
    # holding unsafe-inline without such a source.
    # 'unsafe-inline' is only meaningful in script and
    # style sources: the same token in img-src or
    # connect-src is inert and must not flag, while in
    # default-src it reaches scripts and styles through
    # the fallback. The elem/attr variants fall back
    # through script-src/style-src to default-src.
    # A nonce or hash source only counts when its
    # value is a real base64 payload: a bare
    # 'nonce-' or a hash of the wrong length is an
    # invalid source expression browsers ignore, so
    # it must not clear a directive that still
    # allows inline content. The source must also
    # carry its single quotes: an unquoted
    # nonce-abc123 parses as a host source, not a
    # nonce, so it leaves 'unsafe-inline' in force.
    def _valid_nonce_or_hash(token: str) -> bool:
        if len(token) < 2 or not token.startswith("'") or not token.endswith("'"):
            return False
        text = token[1:-1]
        if "'" in text:
            return False
        for prefix, digest_bytes in (
            ("nonce-", None),
            ("sha256-", 32),
            ("sha384-", 48),
            ("sha512-", 64),
        ):
            if not text.startswith(prefix):
                continue
            value = text[len(prefix) :]
            # The payload is a base64-value, not
            # base64url text: "-" and "_" never appear
            # in it, and "=" padding only trails the
            # payload, at most twice. A nonce spelled
            # with base64url characters or misplaced
            # padding is an invalid source expression
            # browsers ignore, so it must not clear a
            # directive that still allows inline code.
            core = value.rstrip("=")
            if (
                not core
                or len(value) - len(core) > 2
                or any(
                    char
                    not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
                    for char in core
                )
            ):
                return False
            if digest_bytes is None:
                return True
            padded = value.rstrip("=")
            padded += "=" * (-len(padded) % 4)
            try:
                decoded = base64.b64decode(padded, validate=True)
            except (ValueError, binascii.Error):
                return False
            return len(decoded) == digest_bytes
        return False

    def _has_nonce_or_hash(sources: list[str]) -> bool:
        return any(_valid_nonce_or_hash(token) for token in sources)

    def _effective_sources(*names: str) -> list[str]:
        # A directive named with an empty source list
        # restricts nothing and is ignored, so the
        # fallback chain continues past it: an empty
        # script-src beside a default-src leaves the
        # default list in force for scripts.
        for name in names:
            sources = csp_directives.get(name)
            if sources:
                return sources
        return []

    _inline_lists = (
        _effective_sources("script-src-elem", "script-src", "default-src"),
        _effective_sources("script-src-attr", "script-src", "default-src"),
        _effective_sources("style-src-elem", "style-src", "default-src"),
        _effective_sources("style-src-attr", "style-src", "default-src"),
    )
    # Only the quoted keyword forms count: an unquoted
    # unsafe-inline parses as a host source naming a
    # host called "unsafe-inline", not as the keyword,
    # so it allows no inline content, exactly as an
    # unquoted nonce- value is a host source rather
    # than a nonce.
    if any(
        "'unsafe-inline'" in sources and not _has_nonce_or_hash(sources)
        for sources in _inline_lists
    ):
        findings.append(
            Finding(
                "headers",
                "CSP allows unsafe-inline",
                "medium",
                "Content-Security-Policy contains unsafe-inline",
                "Remove unsafe-inline; use nonces or hashes.",
            )
        )
    # 'unsafe-eval' only enables eval-like script
    # execution in script sources (script-src, the
    # script-src-elem variant it falls back through,
    # or default-src); the same token in another
    # directive such as style-src grants no script
    # execution, so flag it only in script sources.
    script_sources = _effective_sources("script-src", "default-src")
    # Script elements follow script-src-elem when it is
    # present, falling back through script-src to
    # default-src: a data:, blob: or bare scheme source
    # there lets element scripts load from inline
    # payloads or any origin even when script-src looks
    # scoped, so the scheme checks below judge the
    # element list beside script-src.
    element_sources = _effective_sources(
        "script-src-elem", "script-src", "default-src"
    )
    # Inline event handlers follow script-src-attr the
    # same way, falling back through script-src to
    # default-src, so the keyword checks below judge
    # the attribute list beside script-src too: an
    # 'unsafe-hashes' carried only by script-src-attr
    # still lets hashed handlers run.
    attr_sources = _effective_sources(
        "script-src-attr", "script-src", "default-src"
    )
    if any(
        "'unsafe-eval'" in sources
        for sources in (script_sources, element_sources)
    ):
        findings.append(
            Finding(
                "headers",
                "CSP allows unsafe-eval",
                "medium",
                "Content-Security-Policy contains unsafe-eval",
                "Remove unsafe-eval and refactor eval-like code.",
            )
        )
    # 'unsafe-hashes' lets hash sources allow inline
    # event handlers and javascript: URLs, so hashed
    # inline code still runs; it only has that effect
    # in script sources, like 'unsafe-eval', including
    # the elem and attr variants those sources fall
    # back through.
    if any(
        "'unsafe-hashes'" in sources
        for sources in (script_sources, element_sources, attr_sources)
    ):
        findings.append(
            Finding(
                "headers",
                "CSP allows unsafe-hashes",
                "medium",
                "Content-Security-Policy contains unsafe-hashes",
                "Remove unsafe-hashes; move inline handlers to external scripts.",
            )
        )
    # A bare "*" source token allows content from any origin,
    # which removes most of the policy's protection. Tokenise
    # on directive separators so a host pattern such as
    # "*.example.com" is not mistaken for the wildcard.
    if "*" in csp_lower.replace(";", " ").split():
        findings.append(
            Finding(
                "headers",
                "CSP allows any origin",
                "medium",
                "Content-Security-Policy contains a bare * source",
                "Replace * with 'self' and the exact origins the page needs.",
            )
        )
    # A data: or blob: source in script-src (or in the
    # default-src it falls back to) lets injected markup
    # run script from an inline payload, which removes
    # most of the policy's script protection. The same
    # schemes in img-src are ordinary and stay unflagged.
    # A policy with neither script-src nor default-src
    # places no restriction on scripts at all: script-src
    # falls back to default-src, and with both absent any
    # origin may serve script, so the header alone must
    # not read as script protection.
    if csp and not _effective_sources("script-src", "default-src"):
        findings.append(
            Finding(
                "headers",
                "CSP does not restrict scripts",
                "medium",
                "Content-Security-Policy has no script-src or default-src directive",
                "Add script-src (or default-src) so script sources are restricted.",
            )
        )
    # object-src falls back to default-src the same way:
    # a policy with neither lets any origin serve plugin
    # and object content, so the header alone must not
    # read as object protection.
    if csp and not _effective_sources("object-src", "default-src"):
        findings.append(
            Finding(
                "headers",
                "CSP does not restrict objects",
                "low",
                "Content-Security-Policy has no object-src or default-src directive",
                "Add object-src 'none' (or default-src) so object sources are restricted.",
            )
        )
    # An effective object source list holding a bare
    # scheme source (https: or http:) lets any origin
    # using that scheme serve plugin and object
    # content, so the directive's presence alone must
    # not read as a restriction, as with base-uri and
    # form-action below. The bare "*" token already
    # flags as "CSP allows any origin"; a host source
    # such as https://partner.example.com names one
    # origin and stays unflagged. Object sources fall
    # back to default-src, so the effective list is
    # judged, not object-src alone.
    if csp and {"https:", "http:"} & set(
        _effective_sources("object-src", "default-src")
    ):
        findings.append(
            Finding(
                "headers",
                "CSP allows objects from any origin",
                "medium",
                "Content-Security-Policy allows https: or http: objects",
                "Replace scheme sources with 'none' or exact origins "
                "so only trusted origins may serve objects.",
            )
        )
    # A bare scheme source in the effective connect
    # list lets page script open fetch, XHR and
    # WebSocket connections to every origin using
    # that scheme, so injected script keeps an
    # exfiltration channel even when script sources
    # are scoped. connect-src falls back to
    # default-src, so the effective list is judged,
    # not connect-src alone. A host source such as
    # https://api.example.com names one origin and
    # stays unflagged, as does a scheme source in a
    # directive that opens no connections, such as
    # img-src.
    if csp and {"https:", "http:", "wss:", "ws:"} & set(
        _effective_sources("connect-src", "default-src")
    ):
        findings.append(
            Finding(
                "headers",
                "CSP allows connections to any origin",
                "medium",
                "Content-Security-Policy allows scheme connect sources",
                "Replace scheme sources with 'self' and the exact API origins the page needs.",
            )
        )
    # base-uri and form-action do not fall back to
    # default-src: a policy without base-uri lets injected
    # markup rebase every relative URL with a <base> tag,
    # and without form-action a form may submit to any
    # origin, so the header alone must not read as
    # covering either.
    # A directive named with an empty source list
    # ("base-uri;") restricts nothing: browsers ignore
    # it, so the directive name alone must not read as
    # the restriction.
    if csp and not csp_directives.get("base-uri"):
        findings.append(
            Finding(
                "headers",
                "CSP does not restrict base URI",
                "low",
                "Content-Security-Policy has no base-uri directive",
                "Add base-uri 'self' (or 'none') so injected markup cannot rebase relative URLs.",
            )
        )
    if csp and not csp_directives.get("form-action"):
        findings.append(
            Finding(
                "headers",
                "CSP does not restrict form targets",
                "low",
                "Content-Security-Policy has no form-action directive",
                "Add form-action 'self' so forms cannot submit to other origins.",
            )
        )
    # A base-uri or form-action directive whose source
    # list holds the bare "*" token or a bare scheme
    # source (https: or http:) grants the widest
    # access instead of restricting it: injected
    # markup may rebase relative URLs or submit forms
    # to any origin using that scheme, so the
    # directive's presence alone must not read as a
    # restriction. A host source such as
    # https://partner.example.com names one origin
    # and stays unflagged.
    for directive_name, title, detail in (
        (
            "base-uri",
            "CSP base-uri allows any origin",
            "Content-Security-Policy allows * or scheme base URIs",
        ),
        (
            "form-action",
            "CSP form-action allows any origin",
            "Content-Security-Policy allows * or scheme form targets",
        ),
    ):
        sources = csp_directives.get(directive_name)
        if sources is not None and {"*", "https:", "http:"} & set(sources):
            findings.append(
                Finding(
                    "headers",
                    title,
                    "medium",
                    detail,
                    "Replace * and scheme sources with 'self' or 'none' "
                    "so only trusted origins are allowed.",
                )
            )
    if any(
        scheme in sources
        for sources in (script_sources, element_sources)
        for scheme in ("data:", "blob:")
    ):
        findings.append(
            Finding(
                "headers",
                "CSP allows inline script schemes",
                "medium",
                "Content-Security-Policy allows data: or blob: scripts",
                "Remove data: and blob: from script sources; serve scripts from 'self' or exact origins.",
            )
        )
    # A bare scheme source (https: or http:) in script
    # sources allows script from every origin using that
    # scheme, which removes the allowlist just as surely
    # as a bare "*" while looking scoped. A host source
    # such as https://cdn.example.com names one origin
    # and stays unflagged, as does a scheme source in a
    # non-script directive such as img-src.
    if any(
        scheme in sources
        for sources in (script_sources, element_sources)
        for scheme in ("https:", "http:")
    ):
        findings.append(
            Finding(
                "headers",
                "CSP allows scripts from any origin",
                "medium",
                "Content-Security-Policy allows https: or http: scripts",
                "Replace scheme sources with 'self' and the exact script origins the page needs.",
            )
        )
    # A plaintext http host source (http://cdn.example)
    # in script sources lets a network attacker rewrite
    # the script in transit, which removes the policy's
    # script protection while looking scoped to one
    # origin. An https host source names one origin
    # over TLS and stays unflagged, as does an http
    # source in a non-script directive such as img-src.
    # Loopback http origins stay exempt, since browsers
    # treat them as trustworthy local development, as
    # in the CORS audit.
    def _plaintext_script_host(token: str) -> bool:
        if not token.startswith("http://"):
            return False
        rest = token[len("http://") :]
        if rest.startswith("["):
            host = rest.split("]", 1)[0] + "]"
        else:
            host = rest.split("/", 1)[0].split(":", 1)[0]
        return not is_loopback_host(host)

    if any(
        _plaintext_script_host(token)
        for sources in (script_sources, element_sources)
        for token in sources
    ):
        findings.append(
            Finding(
                "headers",
                "CSP allows plaintext http scripts",
                "medium",
                "Content-Security-Policy allows http: script origins",
                "Replace http script origins with https origins; "
                "plaintext scripts can be rewritten in transit.",
            )
        )
    referrer = headers.get("referrer-policy", "")
    # A Referrer-Policy list is a fallback list: the
    # browser uses the last recognised token, so an
    # early unsafe-url followed by a safe token does
    # not leak, while a trailing unsafe-url does.
    _referrer_recognised = {
        "no-referrer",
        "no-referrer-when-downgrade",
        "origin",
        "origin-when-cross-origin",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
        "unsafe-url",
    }
    # Policy tokens are comma-separated: a value such
    # as "no-referrer unsafe-url" (space, no comma) is
    # one unrecognised token browsers ignore, not a
    # fallback list ending in unsafe-url, so tokens
    # split on commas only, as the recognised-value
    # check below already does.
    _referrer_tokens = [
        token.strip() for token in referrer.lower().split(",") if token.strip()
    ]
    _effective_referrer = next(
        (token for token in reversed(_referrer_tokens) if token in _referrer_recognised),
        None,
    )
    if _effective_referrer == "unsafe-url":
        findings.append(
            Finding(
                "headers",
                "Referrer-Policy leaks full URLs",
                "low",
                f"Referrer-Policy: {referrer}",
                "Use strict-origin-when-cross-origin or no-referrer instead of unsafe-url.",
            )
        )
    # A frame-ancestors directive whose source list holds
    # the bare "*" token lets any origin frame the page:
    # the directive is present, but it grants the widest
    # access instead of restricting it, so it must not
    # count as clickjacking protection. A bare scheme
    # source (https: or http:) does the same for every
    # origin using that scheme, and frame-ancestors
    # overrides X-Frame-Options where supported, so even
    # DENY does not restore protection beside one. A host
    # source such as https://partner.example.com names
    # one origin and stays unflagged.
    frame_ancestors = csp_directives.get("frame-ancestors")
    if frame_ancestors is not None and (
        {"*", "https:", "http:"} & set(frame_ancestors)
    ):
        findings.append(
            Finding(
                "headers",
                "CSP frame-ancestors allows any origin",
                "medium",
                "Content-Security-Policy allows * or scheme frame ancestors",
                "Replace * and scheme sources with 'self' or 'none' so only trusted origins may frame the page.",
            )
        )
    # An empty frame-ancestors source list restricts
    # nothing, like the empty base-uri and form-action
    # lists above, so it does not count as clickjacking
    # protection either.
    frame_restricted = bool(frame_ancestors) and not (
        {"*", "https:", "http:"} & set(frame_ancestors)
    )
    # An empty X-Frame-Options value restricts
    # nothing, so it counts as absent here.
    if not headers.get("x-frame-options", "").strip() and not frame_restricted:
        findings.append(
            Finding(
                "headers",
                "Missing clickjacking protection",
                "medium",
                "No X-Frame-Options and no CSP frame-ancestors",
                "Set X-Frame-Options or CSP frame-ancestors.",
            )
        )
    # A present X-Frame-Options only protects when its value is
    # DENY or SAMEORIGIN: values such as ALLOWALL are ignored by
    # browsers, so the page stays frameable despite the header.
    # Repeated headers arrive joined with ", " and browsers
    # judge the value set, not the joined string: a repeated
    # DENY (an app and a proxy both setting it) restricts
    # framing exactly like one, and a set carrying DENY or
    # SAMEORIGIN blocks framing, so only a set with no
    # restricting value leaves the page frameable.
    xfo = headers.get("x-frame-options", "")
    xfo_values = {value.strip().lower() for value in xfo.split(",") if value.strip()}
    if xfo_values and not ({"deny", "sameorigin"} & xfo_values):
        findings.append(
            Finding(
                "headers",
                "X-Frame-Options value does not restrict framing",
                "medium",
                f"X-Frame-Options: {xfo}",
                "Set X-Frame-Options to DENY or SAMEORIGIN.",
            )
        )
    # A Referrer-Policy whose tokens are none of the
    # recognised values is ignored by browsers, so the
    # page falls back to the default policy despite the
    # header looking set. Recognised tokens are matched
    # whole, comma-separated, case-insensitively.
    if referrer:
        tokens = [t.strip() for t in referrer.lower().split(",") if t.strip()]
        if tokens and not any(t in _referrer_recognised for t in tokens):
            findings.append(
                Finding(
                    "headers",
                    "Referrer-Policy value is not recognised",
                    "low",
                    f"Referrer-Policy: {referrer}",
                    "Set a recognised Referrer-Policy such as strict-origin-when-cross-origin.",
                )
            )
    # A Permissions-Policy that grants a powerful feature
    # to every origin ("camera=*") hands the feature to
    # any embedded frame; the header then reads as a
    # restriction while granting the widest access. The
    # wildcard may also hide inside an allowlist beside
    # scoped origins ("camera=(self *)"), where it still
    # grants the feature to every origin.
    permissions = headers.get("permissions-policy", "")
    if permissions:
        granted: list[str] = []
        for directive in permissions.split(","):
            name, sep, value = directive.partition("=")
            if not sep:
                continue
            tokens = value.strip().strip("()").replace('"', " ").split()
            if "*" in tokens:
                granted.append(name.strip().lower())
        if granted:
            findings.append(
                Finding(
                    "headers",
                    "Permissions-Policy grants features to any origin",
                    "medium",
                    f"Permissions-Policy grants {', '.join(granted)} to *",
                    "Restrict each Permissions-Policy feature to 'self' or disable it with ().",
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
    # X-Powered-By and the ASP.NET version headers name
    # the server stack (and often its exact version)
    # even when Server is clean, so their mere presence
    # discloses technology an attacker can target.
    for name, label in (
        ("x-powered-by", "X-Powered-By"),
        ("x-aspnet-version", "X-AspNet-Version"),
        ("x-aspnetmvc-version", "X-AspNetMvc-Version"),
    ):
        value = headers.get(name, "")
        if value:
            findings.append(
                Finding(
                    "headers",
                    f"{label} header discloses technology",
                    "low",
                    f"{label}: {value}",
                    f"Remove the {label} header so the server stack is not disclosed.",
                )
            )
    # Cross-Origin-Opener-Policy: unsafe-none is the
    # explicit opt-out of cross-origin isolation: any
    # opener keeps a window reference to the page, so
    # the header reads as an isolation policy while
    # granting none. same-origin and same-origin-allow-
    # popups are the isolating values. A value outside
    # the recognised set is ignored by browsers, so the
    # page gets no isolation despite the header looking
    # set. Either policy may carry a report-to
    # parameter after ";", which is not part of the
    # policy value itself.
    coop = headers.get("cross-origin-opener-policy", "")
    coop_value = coop.split(";", 1)[0].strip().lower()
    if coop_value == "unsafe-none":
        findings.append(
            Finding(
                "headers",
                "Cross-Origin-Opener-Policy does not isolate",
                "low",
                f"Cross-Origin-Opener-Policy: {coop}",
                "Set Cross-Origin-Opener-Policy to same-origin so openers cannot keep a window reference.",
            )
        )
    elif coop_value and coop_value not in (
        "same-origin",
        "same-origin-allow-popups",
        "noopener-allow-popups",
    ):
        findings.append(
            Finding(
                "headers",
                "Cross-Origin-Opener-Policy value is not recognised",
                "low",
                f"Cross-Origin-Opener-Policy: {coop}",
                "Set a recognised Cross-Origin-Opener-Policy such as same-origin.",
            )
        )
    # Cross-Origin-Embedder-Policy: unsafe-none is the
    # explicit opt-out of cross-origin embedding
    # checks: cross-origin resources load without
    # CORP or CORS opt-in, so the header reads as an
    # isolation policy while granting none. require-
    # corp and credentialless are the enforcing
    # values; an unrecognised value is ignored.
    coep = headers.get("cross-origin-embedder-policy", "")
    coep_value = coep.split(";", 1)[0].strip().lower()
    if coep_value == "unsafe-none":
        findings.append(
            Finding(
                "headers",
                "Cross-Origin-Embedder-Policy does not isolate",
                "low",
                f"Cross-Origin-Embedder-Policy: {coep}",
                "Set Cross-Origin-Embedder-Policy to require-corp or credentialless "
                "so cross-origin embeds need opt-in.",
            )
        )
    elif coep_value and coep_value not in ("require-corp", "credentialless"):
        findings.append(
            Finding(
                "headers",
                "Cross-Origin-Embedder-Policy value is not recognised",
                "low",
                f"Cross-Origin-Embedder-Policy: {coep}",
                "Set a recognised Cross-Origin-Embedder-Policy such as require-corp.",
            )
        )
    # Cross-Origin-Resource-Policy: cross-origin lets
    # any origin embed the resource without CORS, so
    # the header reads as an embedding control while
    # granting the widest access. same-site and
    # same-origin are the restricting values; an
    # unrecognised value is ignored by browsers.
    corp = headers.get("cross-origin-resource-policy", "")
    corp_value = corp.strip().lower()
    if corp_value == "cross-origin":
        findings.append(
            Finding(
                "headers",
                "Cross-Origin-Resource-Policy allows any origin",
                "low",
                f"Cross-Origin-Resource-Policy: {corp}",
                "Set Cross-Origin-Resource-Policy to same-origin or same-site unless public embedding is intended.",
            )
        )
    elif corp_value and corp_value not in ("same-site", "same-origin"):
        findings.append(
            Finding(
                "headers",
                "Cross-Origin-Resource-Policy value is not recognised",
                "low",
                f"Cross-Origin-Resource-Policy: {corp}",
                "Set a recognised Cross-Origin-Resource-Policy such as same-origin.",
            )
        )
    # The legacy X-XSS-Protection auditor was removed
    # from modern browsers and could itself be abused
    # to block legitimate scripts; current guidance is
    # to disable it (0) or omit it and rely on CSP. An
    # enabled value (1, with or without mode=block)
    # must not read as protection.
    xxss = headers.get("x-xss-protection", "")
    if xxss and xxss.strip().lower().startswith("1"):
        findings.append(
            Finding(
                "headers",
                "Legacy X-XSS-Protection auditor is enabled",
                "low",
                f"X-XSS-Protection: {xxss}",
                "Set X-XSS-Protection to 0 or remove it; rely on Content-Security-Policy instead.",
            )
        )
    return findings
