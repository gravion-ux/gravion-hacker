"""Scope inventory and authorization record helpers."""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass, field

_SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*://")

# Common shared suffixes: a wildcard directly
# over one of these spans every registrant or
# tenant beneath it, exactly like a wildcard over
# a bare top-level label. The second group is
# shared hosting suffixes, where each tenant
# holds one label and no tenant holds the suffix
# itself. Not an exhaustive public-suffix list;
# the single-label rule below is the floor.
_SHARED_SUFFIXES = frozenset(
    {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au",
        "org.au", "co.nz", "com.br", "co.in", "com.cn", "co.jp",
        "co.kr", "com.mx", "co.za", "com.sg", "com.hk", "com.tw",
        "com.ar", "com.co", "com.pl", "com.tr", "co.id", "com.vn",
        "github.io", "gitlab.io", "appspot.com", "herokuapp.com",
        "netlify.app", "vercel.app", "s3.amazonaws.com",
        "azurewebsites.net", "cloudfront.net", "firebaseapp.com",
        "web.app", "pages.dev", "workers.dev", "blogspot.com",
        "wordpress.com",
    }
)

# Shared with the cookie audit, which rejects the
# same suffixes as a cookie Domain.
SHARED_SUFFIXES = _SHARED_SUFFIXES

# Common top-level labels: naming one alone
# ("com", "io") names every registrant under it,
# exactly like a shared suffix above, while a
# single intranet label ("localhost", a lab host
# name) names one host the owner holds. Shared
# with the cookie audit, which rejects the same
# labels as a cookie Domain. Not an exhaustive
# public-suffix list; the shared-suffix set above
# is the multi-label floor.
PUBLIC_SUFFIX_LABELS = frozenset(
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


# Segment-routing, multicast, link-local,
# unique-local, site-local, multicast-relay,
# direct-delegation name-service,
# protocol-assignment pool, withdrawn
# host-identifier, entity-tag and dummy
# prefixes are set aside for those uses
# and hold no owned host
# at their base, whole or half width, however
# a host-scoped address inside one stays
# scoped. Each entry is the prefix base
# address and its width.
_SPECIAL_USE_IPV6_PREFIXES = tuple(
    (int(ipaddress.IPv6Address(base)), prefixlen)
    for base, prefixlen in (
        ("5f00::", 16),
        ("ff00::", 8),
        ("fe80::", 10),
        ("fc00::", 7),
        ("fec0::", 10),
        ("2001:3::", 32),
        ("2620:4f:8000::", 48),
        ("2001::", 23),
        ("2001:10::", 28),
        ("2001:30::", 28),
        ("100:0:0:1::", 64),
    )
)

# The this-network, reserved, link-local,
# benchmarking,
# shared-address, protocol-assignment,
# documentation, anycast-service and
# deprecated-relay IPv4 prefixes are set
# aside the same way
# and hold no owned host at their base,
# whole or half width, however a
# host-scoped address inside one stays
# scoped.
_SPECIAL_USE_IPV4_PREFIXES = tuple(
    (int(ipaddress.IPv4Address(base)), prefixlen)
    for base, prefixlen in (
        ("0.0.0.0", 8),
        ("240.0.0.0", 4),
        ("169.254.0.0", 16),
        ("198.18.0.0", 15),
        ("100.64.0.0", 10),
        ("192.0.0.0", 24),
        ("192.0.2.0", 24),
        ("198.51.100.0", 24),
        ("203.0.113.0", 24),
        ("192.31.196.0", 24),
        ("192.52.193.0", 24),
        ("192.175.48.0", 24),
        ("192.88.99.0", 24),
    )
)

# Single addresses set aside with a
# protocol role of their own name no
# owned host either, however small the
# span: the dummy, port-control anycast,
# traversal anycast and name-service
# discovery addresses inside the
# protocol-assignment prefix, the
# limited broadcast naming every host
# on the link, and the port-control and
# traversal anycast addresses inside
# the protocol-assignment pool, and the
# deprecated relay anycast host
# "192.88.99.1", whose prefix is set
# aside as deprecated relay anycast and
# must not be reassigned, so it names
# that relay service, not an owned
# unicast host. A span
# made only of those addresses, and any
# span naming the limited broadcast, is
# broad; a wider network or range that
# merely contains an anycast or
# discovery address among ordinary
# addresses, and the loopback block,
# which names the owner's own host,
# stay scoped.
_SPECIAL_USE_IPV4_ADDRESSES = frozenset(
    int(ipaddress.IPv4Address(address))
    for address in (
        "192.0.0.8",
        "192.0.0.9",
        "192.0.0.10",
        "192.0.0.170",
        "192.0.0.171",
        "192.88.99.1",
        "255.255.255.255",
    )
)
_SPECIAL_USE_IPV6_ADDRESSES = frozenset(
    int(ipaddress.IPv6Address(address))
    for address in ("2001:1::1", "2001:1::2")
)
_LIMITED_BROADCAST = int(ipaddress.IPv4Address("255.255.255.255"))

# The highest 128 interface identifiers
# ("fdff:ffff:ffff:ff80" through
# "fdff:ffff:ffff:ffff") are reserved
# subnet anycast identifiers under any
# subnet prefix: each names an anycast
# service on the subnet, not an owned
# unicast host, however ordinary the
# prefix beside it reads. Unlike a bare
# subnet-router form, whose all-zero
# identifier also spells an ordinary
# "::" address and names no subnet
# boundary without a prefix length,
# this identifier is reserved for the
# anycast role alone, so it is rejected
# on its shape. A wider network or
# range merely containing those
# identifiers among ordinary addresses,
# the identifier just below the
# reserved span and an ordinary host
# identifier stay scoped.
_RESERVED_SUBNET_ANYCAST_IID_BASE = 0xFDFFFFFFFFFFFF80
_RESERVED_SUBNET_ANYCAST_IID_TOP = 0xFDFFFFFFFFFFFFFF


def _is_reserved_subnet_anycast(address: int) -> bool:
    return (
        _RESERVED_SUBNET_ANYCAST_IID_BASE
        <= (address & ((1 << 64) - 1))
        <= _RESERVED_SUBNET_ANYCAST_IID_TOP
    )


def _embedded_ipv4(address: int) -> tuple[str, int, int] | None:
    # The translation and tunnelling prefixes
    # embed an IPv4 address in a fixed field:
    # the well-known NAT64 prefix in its last
    # 32 bits, the local-use NAT64 prefix in
    # the 32 bits after it, the 6to4 prefix in
    # the 32 bits after it and the Teredo
    # prefix in its server-address field.
    # The IPv4-translated prefix and the
    # deprecated IPv4-compatible prefix
    # embed the address in their last 32
    # bits the same way, so
    # "::ffff:0:c000:aa" and "::c000:aa"
    # name the dummy address exactly as
    # the mapped spelling does, while the
    # compatible loopback "::1" stays the
    # owner's own host. An ISATAP interface
    # identifier ("0000:5efe:" plus the IPv4
    # address) embeds the address in its
    # last 32 bits the same way, under any
    # subnet prefix, so
    # "2001:4860:1234:5678:0:5efe:c000:aa"
    # and "fe80::5efe:c000:aa" name the
    # dummy address exactly as the mapped
    # spelling does, while an owned or
    # loopback embedded address stays the
    # owner's host. Each form decodes
    # to exactly the IPv4 address its
    # field carries, so an embedded
    # dummy, anycast, discovery or
    # limited-broadcast address names that
    # same protocol-role address, however
    # the IPv6 spelling wraps it. Returns
    # the form, the embedded address and
    # the bit position where the embedded
    # field ends.
    if address >> 32 == 0x0064FF9B0000000000000000:
        return ("nat64", address & 0xFFFFFFFF, 128)
    if address >> 80 == 0x0064FF9B0001:
        return ("local-nat64", (address >> 48) & 0xFFFFFFFF, 80)
    if address >> 112 == 0x2002:
        return ("6to4", (address >> 80) & 0xFFFFFFFF, 48)
    if address >> 96 == 0x20010000:
        return ("teredo", (address >> 64) & 0xFFFFFFFF, 64)
    if (address >> 32) & 0xFFFFFFFF == 0x00005EFE:
        return ("isatap", address & 0xFFFFFFFF, 128)
    if address >> 32 == 0xFFFF0000:
        return ("translated", address & 0xFFFFFFFF, 128)
    if address >> 32 == 0:
        return ("compatible", address & 0xFFFFFFFF, 128)
    return None


def _teredo_client_ipv4(address: int) -> int | None:
    # A Teredo address carries a second
    # embedded IPv4 address in its last
    # 32 bits: the client's external
    # address, stored obfuscated as its
    # one's complement, so a stored field
    # of "3fff:ff55" names the dummy
    # address and a stored field of zero
    # names the limited broadcast. No
    # client holds a dummy, anycast,
    # discovery or broadcast address as
    # its external address, however the
    # server field beside it reads, while
    # an owned or loopback external
    # address stays the owner's host.
    if address >> 96 == 0x20010000:
        return (~address) & 0xFFFFFFFF
    return None


def _parse_ipv4_number(part: str) -> int | None:
    # One numeric IPv4 part in the spellings a host
    # parser accepts beside plain decimal: a "0x"
    # prefix reads hexadecimal and a leading zero
    # reads octal, so "0x80", "0200" and "128" all
    # name the same first octet.
    if part.startswith("0x"):
        digits = part[2:]
        if digits and all(char in "0123456789abcdef" for char in digits):
            return int(digits, 16)
        return None
    if not part.isdigit():
        return None
    if len(part) > 1 and part.startswith("0") and all(
        char in "01234567" for char in part
    ):
        return int(part, 8)
    return int(part, 10)


def _parse_numeric_ipv4(host: str) -> int | None:
    # A numeric IPv4 authority in one to four parts:
    # the last part spans the remaining octets, so
    # "2147483648", "0x80000000", "0200.0.0.0" and
    # "128.1" each name an address in the upper half
    # exactly as "128.0.0.0" does, yet none of them
    # parses as a dotted address or network, so a
    # broad prefix or range in those spellings
    # passed as one scoped target. A part that is
    # not numeric, an early part above one octet or
    # a last part wider than the octets it spans
    # names no address here, so ordinary host names
    # stay host names.
    parts = host.split(".")
    if len(parts) > 1 and parts[-1] == "":
        parts.pop()
    if not 1 <= len(parts) <= 4:
        return None
    numbers = []
    for part in parts:
        number = _parse_ipv4_number(part)
        if number is None:
            return None
        numbers.append(number)
    if any(number > 255 for number in numbers[:-1]):
        return None
    if numbers[-1] >= 256 ** (5 - len(numbers)):
        return None
    address = numbers[-1]
    for index, number in enumerate(numbers[:-1]):
        address += number << (8 * (3 - index))
    return address


def _is_overly_broad(target: str) -> bool:
    # A bare wildcard, an unspecified address or a
    # /0 network names every host there is, so it
    # scopes nothing: accepting it would let a
    # record that authorizes the whole internet
    # pass the gate meant to keep testing inside
    # an owned, named scope. A wildcard subdomain
    # of a named domain ("*.example.com") stays
    # scoped to that domain and is not broad.
    # A URL parser removes every tab, carriage
    # return and line feed before it reads the
    # authority, and strips leading or trailing
    # control characters, so "github\t.io",
    # "git\nhub.io", "*.co\t.uk",
    # "128.0.0.0\t/1" and a control-wrapped
    # "github.io" name the same broad span as
    # the plain spelling, yet the host read
    # kept the control glued to a label and
    # each passed as a named target. Remove
    # exactly those characters first; a scoped
    # authority carrying the same controls
    # ("example\t.com", "*.example\t.com",
    # "10.0.0.0\t/8"), a query or path value
    # naming a broad span behind them and
    # userinfo naming one stay scoped, since
    # only the authority itself is judged.
    # Compatibility characters name the same
    # authority too: a host parser maps the
    # fullwidth spellings ("ｇｉｔｈｕｂ．ｉｏ",
    # "＊．ｃｏｍ", "１２８．０．０．０／１",
    # "https：／／github.io", "％２ａ．ｃｏｍ")
    # onto the plain letters, dot, wildcard,
    # digits, slash, colon and percent sign, so
    # each spans exactly what its plain spelling
    # spans, yet the host read kept the fullwidth
    # characters glued to the labels and each
    # passed as a named target. Normalize
    # compatibility characters before anything is
    # read; a scoped authority in the same
    # spelling ("ｅｘａｍｐｌｅ．ｃｏｍ",
    # "*.ｅｘａｍｐｌｅ．ｃｏｍ",
    # "１０．０．０．０／８"), a query or path
    # value naming a broad span and userinfo
    # naming one stay scoped, since only the
    # authority itself is judged.
    # Invisible format characters name the same
    # authority too: IDNA nameprep maps the soft
    # hyphen, the combining grapheme joiner, the
    # Mongolian vowel separators, the zero-width
    # space, joiner and non-joiner, the word
    # joiner, the variation selectors and the
    # byte-order mark to nothing, so
    # "github\u200b.io", "git\u00adhub.io",
    # "*.co\u200b.uk" and "128.0.0.0\u200b/1"
    # encode to exactly the broad spans their
    # plain spellings name, yet the host read
    # kept the invisible character glued to a
    # label and each passed as a named target.
    # Remove exactly the characters nameprep
    # drops; a scoped authority carrying the
    # same characters ("example\u200b.com",
    # "*.example\u200b.com", "10.0.0.0\u200b/8"),
    # a query or path value naming a broad span
    # behind them and userinfo naming one stay
    # scoped, since only the authority itself
    # is judged.
    cleaned = unicodedata.normalize("NFKC", target)
    cleaned = re.sub(
        "[\u00ad\u034f\u180b-\u180d\u200b-\u200d\u2060\ufe00-\ufe0f\ufeff]",
        "",
        cleaned,
    )
    cleaned = cleaned.strip().strip(
        "".join(chr(code) for code in range(0x21))
    )
    cleaned = re.sub(r"[\t\r\n]", "", cleaned)
    cleaned = _SCHEME.sub("", cleaned.casefold())
    # A protocol-relative target ("//github.io")
    # and a special scheme missing its slashes
    # ("https:github.io", "https:/github.io")
    # name the same authority as the full URL
    # spelling, yet the host read stopped at the
    # first slash and saw an empty host, so the
    # broad span passed as a named target. Strip
    # the scheme colon of the special schemes and
    # a leading run of two or more slashes or
    # backslashes so the authority itself is read;
    # a single leading slash stays a path, and a
    # scoped authority behind the same prefixes
    # ("//example.com", "https:example.com")
    # stays scoped. The strip runs again after
    # the encoded-delimiter normalization below,
    # so an encoded protocol-relative prefix
    # ("%2f%2fgithub.io") is read the same way.
    cleaned = re.sub(r"^(?:https?|wss?|ftp):[/\\]*", "", cleaned)
    cleaned = re.sub(r"^[/\\]{2,}", "", cleaned)
    # An encoded or unicode delimiter names the
    # same host or network as the plain spelling:
    # a percent-encoded dot in the authority is
    # decoded before labels are read, the unicode
    # full stops are label separators under IDNA,
    # and a percent-encoded slash still carries
    # the network prefix, so "github%2eio",
    # "github。io" and "128.0.0.0%2f1" span
    # exactly what "github.io" and "128.0.0.0/1"
    # span, yet each passed as a named target.
    # The same spellings also made a scoped
    # wildcard ("*.example%2ecom") read as a
    # wildcard over one label. Normalize only the
    # segment before the first query, fragment or
    # parameter delimiter, so a query value naming
    # a suffix or a broad network
    # ("example.com?next=github%2eio") never
    # becomes the authority and stays scoped.
    split_at = re.search(r"[?#;\\]", cleaned)
    if split_at:
        head = cleaned[: split_at.start()]
        delimiter, tail = cleaned[split_at.start()], cleaned[split_at.start() + 1 :]
    else:
        head, delimiter, tail = cleaned, "", ""
    head = (
        head.replace("%2e", ".")
        .replace("。", ".")
        .replace("．", ".")
        .replace("｡", ".")
    )
    # Percent-encoding the authority's own
    # characters names the same span too: a host
    # parser decodes "%67ithub.io" to the shared
    # suffix and "%2a.com" to the wildcard over
    # it, and encoded digits, a port colon or a
    # range hyphen ("github.io%3a443",
    # "%31%32%38.0.0.0/1",
    # "0.0.0.0%2d255.255.255.255") carry the
    # same network or range, yet only the dot
    # and slash spellings decoded, so each
    # passed as a named target. Decode only the
    # characters that can stand in the authority
    # itself; an encoded "@" stays encoded,
    # since it is userinfo data, not the
    # delimiter, and a scoped authority behind
    # the same encoding ("%2a.example.com")
    # stays scoped. The scheme strip runs again
    # after decoding, so an encoded scheme
    # spelling ("%68ttps://github.io",
    # "https%3a//github.io") is read the same
    # way as the plain one.
    # Percent-encoded UTF-8 names the same
    # authority too: a host parser decodes the
    # percent-encoded bytes as UTF-8 before it
    # reads the host, so "github%e3%80%82io"
    # (the ideographic full stop),
    # "%ef%bc%8a.com" (the fullwidth wildcard),
    # "github%e2%80%8b.io" (the zero-width
    # space), "git%c2%adhub.io" (the soft
    # hyphen) and "128.0.0.0%ef%bc%8f1" (the
    # fullwidth slash) span exactly what their
    # plain spellings span, yet only single-byte
    # percent spellings decoded, so each passed
    # as a named target. Decode only runs of
    # percent-encoded bytes at or above 0x80,
    # which is where every multi-byte UTF-8
    # sequence lives, and only when the run is
    # valid UTF-8, so an overlong spelling
    # ("github%c0%afio") stays encoded; then
    # read the decoded characters through the
    # same compatibility, invisible-character
    # and label-separator normalization as the
    # literal spellings. A scoped authority in
    # the same encoding
    # ("example%e3%80%82com",
    # "%2a.example%e3%80%82com",
    # "10.0.0.0%ef%bc%8f8"), a query or path
    # value naming a broad span and userinfo
    # naming one stay scoped, since only the
    # authority itself is judged.
    def _decode_utf8_percent(match: re.Match[str]) -> str:
        raw = bytes(
            int(part, 16)
            for part in re.findall(r"%([0-9a-f]{2})", match.group(0))
        )
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return match.group(0)

    head = re.sub(r"(?:%[89a-f][0-9a-f])+", _decode_utf8_percent, head)
    head = unicodedata.normalize("NFKC", head).casefold()
    head = re.sub(
        "[\u00ad\u034f\u180b-\u180d\u200b-\u200d\u2060\ufe00-\ufe0f\ufeff]",
        "",
        head,
    )
    head = (
        head.replace("%2e", ".")
        .replace("。", ".")
        .replace("．", ".")
        .replace("｡", ".")
    )

    def _decode_authority_char(match: re.Match[str]) -> str:
        char = chr(int(match.group(1), 16))
        if char.isascii() and (char.isalnum() or char in "*-_:."):
            return char
        return match.group(0)

    head = re.sub(r"%([0-9a-f]{2})", _decode_authority_char, head)
    # A percent-encoded slash inside userinfo is
    # part of the user name, not a path delimiter:
    # decoding it there would move the host behind
    # a "/" the host read stops at, so only the
    # segment after the authority's last "@"
    # decodes it.
    authority_part = head.split("/", 1)[0]
    at = authority_part.rfind("@")
    if at == -1:
        head = head.replace("%2f", "/")
    else:
        head = head[: at + 1] + head[at + 1 :].replace("%2f", "/")
    cleaned = _SCHEME.sub("", head + delimiter + tail)
    cleaned = re.sub(r"^(?:https?|wss?|ftp):[/\\]*", "", cleaned)
    cleaned = re.sub(r"^[/\\]{2,}", "", cleaned).rstrip(".")
    # The authority ends at the first path, query or
    # fragment delimiter, not only at "/":
    # "https://github.io?x=1" and "*.co.uk#frag"
    # name the same suffix span as the bare target,
    # yet a host read up to "/" alone kept the
    # "?x=1" glued to the last label and passed.
    # Splitting at every delimiter also keeps a
    # query value ("example.com?next=@github.io")
    # from being misread as the host.
    host = re.split(r"[/\\?#;]", cleaned, maxsplit=1)[0]
    host = host.rsplit("@", 1)[-1]
    if host.startswith("[") and "]" in host:
        host = host[1 : host.index("]")]
    elif host.count(":") == 1:
        host = host.split(":", 1)[0]
    if host in {"*", "*.*"}:
        return True
    # A bare public or shared suffix as the whole
    # target ("com", "co.uk", "github.io") names
    # every registrant or tenant beneath it, not a
    # host the owner holds, so it scopes nothing
    # either: the wildcard spellings over the same
    # suffixes already read as overly broad, and
    # dropping the wildcard must not make the same
    # span pass. A registrable domain under the
    # suffix ("example.co.uk",
    # "myproject.github.io") and a single intranet
    # label ("localhost") stay scoped.
    if host.strip(".") in _SHARED_SUFFIXES or host.strip(
        "."
    ) in PUBLIC_SUFFIX_LABELS:
        return True
    labels = [label for label in host.split(".") if label]
    if any("*" in label for label in labels):
        # A wildcard over a single remaining label
        # ("*.com", "*.*.io") names every registrant
        # under that suffix, not a domain the owner
        # holds, and a wildcard over a shared
        # second-level suffix ("*.co.uk") does the
        # same one level down. Only a wildcard that
        # still leaves a named domain of the owner's
        # ("*.example.com") stays scoped. What counts
        # is the suffix standing after the last
        # wildcard label, not every named label in the
        # host: "foo.*.com" and "foo.*.github.io"
        # carry named labels, yet the wildcard still
        # ranges over every registrant or tenant
        # under the suffix, while "api.*.example.com"
        # stays inside the owner's named domain.
        last_wildcard = max(
            index for index, label in enumerate(labels) if "*" in label
        )
        suffix = labels[last_wildcard + 1 :]
        if len(suffix) < 2 or ".".join(suffix) in _SHARED_SUFFIXES:
            return True
    # A network target keeps its prefix only in the
    # full cleaned spelling, so a delimiter after
    # the prefix ("128.0.0.0/1?x=1",
    # "8000::/1#frag", "128.0.0.0/1/path") made the
    # network parse fail while the host alone read
    # as one scoped address, and the half-internet
    # span passed. Read the network from the
    # authority-plus-prefix segment instead: cut at
    # the first query, fragment or parameter
    # delimiter, drop any userinfo, keep only a
    # numeric prefix segment, and unwrap a
    # bracketed address. A query or path value
    # naming a broad network
    # ("example.com?next=128.0.0.0/1",
    # "example.com/128.0.0.0/1") never becomes the
    # authority, so it stays scoped.
    authority = re.split(r"[?#;\\]", cleaned, maxsplit=1)[0]
    authority = authority.rsplit("@", 1)[-1]
    segments = authority.split("/")
    if len(segments) >= 2 and segments[1].isdigit():
        authority = "/".join(segments[:2])
    # A hyphen range names the same span as the
    # network spelling: "0.0.0.0-255.255.255.255"
    # is the whole address space and
    # "128.0.0.0-255.255.255.255" the half a /1
    # names, yet neither endpoint alone parses as
    # a network, so the range passed as one scoped
    # address. A range covering at least half its
    # address space is broad, whichever endpoint
    # comes first; an owned range such as
    # "10.0.0.0-10.0.0.255" and a hyphenated host
    # name stay scoped, since only two endpoints
    # that both parse as addresses of one family
    # count.
    range_parts = re.split(r"\s*-\s*", authority.split("/", 1)[0])
    if len(range_parts) == 2:
        endpoints = []
        for part in range_parts:
            part = part.strip().strip("[]")
            try:
                endpoints.append(ipaddress.ip_address(part))
            except ValueError:
                # A range endpoint in a numeric IPv4
                # spelling ("0x0-0xffffffff") names the
                # same endpoint as its dotted form.
                numeric = _parse_numeric_ipv4(part)
                if numeric is None:
                    endpoints = []
                    break
                endpoints.append(ipaddress.IPv4Address(numeric))
        if len(endpoints) == 2 and endpoints[0].version == endpoints[1].version:
            span = abs(int(endpoints[1]) - int(endpoints[0])) + 1
            if span >= 2 ** (endpoints[0].max_prefixlen - 1):
                return True
            # A range made only of dummy,
            # anycast or discovery addresses
            # ("192.0.0.170-192.0.0.171",
            # "2001:1::1-2001:1::2") and a
            # range naming the limited
            # broadcast
            # ("255.255.255.254-255.255.255.255",
            # also in mapped spelling) name
            # no owned host, however small the
            # span, yet each endpoint alone
            # read as one scoped address. A
            # range that merely contains an
            # anycast or discovery address
            # among ordinary addresses
            # ("2001:1::1-2001:1::ff",
            # "192.0.0.169-192.0.0.171"), an
            # owned subnet range
            # ("10.0.0.1-10.0.0.255") and the
            # loopback block stay scoped.
            low, high = sorted(int(endpoint) for endpoint in endpoints)
            if endpoints[0].version == 4 and (
                low <= _LIMITED_BROADCAST <= high
                or all(
                    int(endpoint) in _SPECIAL_USE_IPV4_ADDRESSES
                    for endpoint in endpoints
                )
            ):
                return True
            if endpoints[0].version == 6 and (
                all(
                    int(endpoint) in _SPECIAL_USE_IPV6_ADDRESSES
                    for endpoint in endpoints
                )
                or all(
                    endpoint.ipv4_mapped is not None
                    and int(endpoint.ipv4_mapped)
                    in _SPECIAL_USE_IPV4_ADDRESSES
                    for endpoint in endpoints
                )
                or any(
                    endpoint.ipv4_mapped is not None
                    and int(endpoint.ipv4_mapped) == _LIMITED_BROADCAST
                    for endpoint in endpoints
                )
            ):
                return True
            # A range inside one embedded form
            # names the same span as its dotted
            # range: a NAT64, 6to4 or Teredo
            # range made only of embedded
            # dummy, anycast or discovery
            # addresses
            # ("64:ff9b::c000:aa-64:ff9b::c000:ab",
            # "2002:c000:aa::-2002:c000:ab::",
            # "2001:0:c000:aa::-2001:0:c000:ab::")
            # and a range naming the embedded
            # limited broadcast
            # ("64:ff9b::ffff:fffe-64:ff9b::ffff:ffff")
            # name no owned host, however small
            # the span, yet each endpoint alone
            # read as one scoped address. A
            # range that merely contains an
            # embedded anycast or discovery
            # address among ordinary addresses
            # ("64:ff9b::c000:a9-64:ff9b::c000:ab"),
            # an owned embedded range
            # ("64:ff9b::a00:1-64:ff9b::a00:ff")
            # and the embedded loopback
            # ("64:ff9b::7f00:1") stay scoped.
            embedded_range = [
                _embedded_ipv4(int(endpoint))
                if endpoint.version == 6
                else None
                for endpoint in endpoints
            ]
            if (
                embedded_range[0] is not None
                and embedded_range[1] is not None
                and embedded_range[0][0] == embedded_range[1][0]
            ):
                embedded_values = [
                    embedded_range[0][1],
                    embedded_range[1][1],
                ]
                if min(embedded_values) <= _LIMITED_BROADCAST <= max(
                    embedded_values
                ) or all(
                    value in _SPECIAL_USE_IPV4_ADDRESSES
                    for value in embedded_values
                ):
                    return True
            # An ISATAP range names the same
            # span again: the identifier embeds
            # the IPv4 space in its last 32
            # bits, so a range from
            # "2001:4860:1234:5678:0:5efe:0:0"
            # to the top of the identifier is
            # the whole embedded IPv4 space
            # and the "0:5efe:0:0" to
            # "0:5efe:7fff:ffff" spelling its
            # low half, yet measured against
            # the IPv6 space each span read as
            # a tiny owned range. An owned
            # embedded range such as
            # "2001:4860:1234:5678:0:5efe:a00:0-"
            # "2001:4860:1234:5678:0:5efe:a00:ff"
            # stays scoped.
            if (
                embedded_range[0] is not None
                and embedded_range[1] is not None
                and embedded_range[0][0] == "isatap"
                and embedded_range[1][0] == "isatap"
                and abs(embedded_range[1][1] - embedded_range[0][1]) + 1
                >= 2**31
            ):
                return True
            # A range made only of reserved
            # subnet anycast identifiers in
            # one subnet
            # ("2001:4860:1234:5678:fdff:ffff:"
            # "ffff:ff80-2001:4860:1234:5678:"
            # "fdff:ffff:ffff:ffff") names no
            # owned host, however small the
            # span, yet each endpoint alone
            # read as one scoped address. A
            # range merely containing a
            # reserved identifier among
            # ordinary addresses, a range
            # crossing into another subnet
            # and an owned subnet range stay
            # scoped.
            if (
                all(
                    endpoint.version == 6
                    and _is_reserved_subnet_anycast(
                        int(endpoint)
                    )
                    for endpoint in endpoints
                )
                and int(endpoints[0]) >> 64
                == int(endpoints[1]) >> 64
            ):
                return True
            # A Teredo range also names the
            # client external addresses its
            # obfuscated last field decodes
            # to: a range made only of dummy,
            # anycast or discovery clients
            # ("2001:0:a00:1:0:ffff:3fff:ff54-"
            # "2001:0:a00:1:0:ffff:3fff:ff55")
            # and a range naming the broadcast
            # client ("2001:0:a00:1:0:ffff:0:1-"
            # "2001:0:a00:1:0:ffff::") name no
            # owned host, however owned the
            # server field reads. A range
            # merely containing a discovery
            # client among ordinary clients
            # and an owned client range stay
            # scoped.
            client_values = [
                _teredo_client_ipv4(int(endpoint))
                if endpoint.version == 6
                else None
                for endpoint in endpoints
            ]
            if all(value is not None for value in client_values) and (
                _LIMITED_BROADCAST in client_values
                or all(
                    value in _SPECIAL_USE_IPV4_ADDRESSES
                    for value in client_values
                )
            ):
                return True
            # An IPv4-mapped IPv6 range names the
            # same span as its dotted range:
            # "::ffff:0.0.0.0-::ffff:255.255.255.255"
            # is the whole IPv4 space and the
            # "::ffff:128.0.0.0" spelling its half,
            # yet measured against the IPv6 space
            # each span read as a tiny owned range.
            # A mapped owned range such as
            # "::ffff:10.0.0.0-::ffff:10.0.0.255"
            # stays scoped.
            if all(
                endpoint.version == 6
                and endpoint.ipv4_mapped is not None
                for endpoint in endpoints
            ) and span >= 2**31:
                return True
            # A range inside the well-known NAT64
            # prefix names the same span again:
            # "64:ff9b::-64:ff9b::ffff:ffff" is the
            # whole embedded IPv4 space and the
            # "64:ff9b::8000:0" spelling its half,
            # yet measured against the IPv6 space
            # each span read as a tiny owned range.
            # An owned embedded range such as
            # "64:ff9b::a00:0-64:ff9b::a00:ff"
            # stays scoped.
            if all(
                endpoint.version == 6
                and int(endpoint) >> 32
                == 0x0064FF9B0000000000000000
                for endpoint in endpoints
            ) and span >= 2**31:
                return True
            # A range inside the IPv4-translated
            # prefix names the same span again:
            # "::ffff:0:0:0-::ffff:0:ffff:ffff"
            # is the whole embedded IPv4 space
            # and the "::ffff:0:8000:0" spelling
            # its half, yet measured against the
            # IPv6 space each span read as a
            # tiny owned range. An owned embedded
            # range such as
            # "::ffff:0:a00:0-::ffff:0:a00:ff"
            # stays scoped.
            if all(
                endpoint.version == 6
                and int(endpoint) >> 32 == 0xFFFF0000
                for endpoint in endpoints
            ) and span >= 2**31:
                return True
            # A range inside the 6to4 prefix names
            # the same span again: that prefix
            # embeds the IPv4 space in the 32 bits
            # after it, so a range from "2002::" to
            # the top of the prefix is the whole
            # embedded IPv4 space and the
            # "2002:8000::" spelling its half, yet
            # measured against the IPv6 space each
            # span read as a tiny owned range. An
            # owned embedded range such as
            # "2002:0a00::-2002:0a00:00ff::" stays
            # scoped.
            if all(
                endpoint.version == 6
                and int(endpoint) >> 112 == 0x2002
                for endpoint in endpoints
            ):
                embedded = [
                    (int(endpoint) >> 80) & 0xFFFFFFFF
                    for endpoint in endpoints
                ]
                if abs(embedded[1] - embedded[0]) + 1 >= 2**31:
                    return True
            # A range in the IPv4-compatible
            # prefix names the same span again:
            # that prefix is the low 32 bits
            # alone, so "::-::ffff:ffff" is the
            # whole embedded IPv4 space and the
            # "::8000:0" spelling its half, yet
            # measured against the IPv6 space
            # each span read as a tiny owned
            # range. An owned embedded range
            # such as "::a00:0-::a00:ff" and
            # the loopback "::1" stay scoped.
            if all(
                endpoint.version == 6
                and int(endpoint) >> 32 == 0
                for endpoint in endpoints
            ) and span >= 2**31:
                return True
            # A range inside the Teredo prefix
            # names the same span again: that
            # prefix embeds the server IPv4
            # address in the 32 bits after it,
            # so a range from "2001::" to the
            # top of the prefix is the whole
            # embedded IPv4 space and the
            # "2001:0:8000::" spelling its
            # half, yet measured against the
            # IPv6 space each span read as a
            # tiny owned range. An owned
            # embedded range such as
            # "2001:0:a00:0:0:ffff:f5ff:fffd-2001:0:a00:ff:0:ffff:f5ff:fffd"
            # stays scoped.
            if all(
                endpoint.version == 6
                and int(endpoint) >> 96 == 0x20010000
                for endpoint in endpoints
            ):
                embedded = [
                    (int(endpoint) >> 64) & 0xFFFFFFFF
                    for endpoint in endpoints
                ]
                if abs(embedded[1] - embedded[0]) + 1 >= 2**31:
                    return True
            # A range inside the local-use NAT64
            # prefix names the same span again:
            # that prefix embeds the IPv4 space
            # in the 32 bits after it, so a range
            # from "64:ff9b:1::" to the top of
            # the prefix is the whole embedded
            # IPv4 space and the
            # "64:ff9b:1:8000::" spelling its
            # half, yet measured against the
            # IPv6 space each span read as a
            # tiny owned range. An owned
            # embedded range such as
            # "64:ff9b:1:a00::-64:ff9b:1:a00:ff:ffff:ffff:ffff:ffff"
            # stays scoped.
            if all(
                endpoint.version == 6
                and int(endpoint) >> 80 == 0x0064FF9B0001
                for endpoint in endpoints
            ):
                embedded = [
                    (int(endpoint) >> 48) & 0xFFFFFFFF
                    for endpoint in endpoints
                ]
                if abs(embedded[1] - embedded[0]) + 1 >= 2**31:
                    return True
            # A range inside the discard-only
            # prefix names the same span again:
            # that prefix is set aside for
            # discard use and holds no owned
            # host, so a range from "100::" to
            # the top of the prefix is the whole
            # discard space and the
            # "100:0:0:0:8000::" spelling its
            # half, yet measured against the
            # IPv6 space each span read as a
            # tiny owned range. A host-scoped
            # range such as "100::1-100::ff"
            # stays scoped.
            if all(
                endpoint.version == 6
                and int(endpoint) >> 64 == 0x0100000000000000
                for endpoint in endpoints
            ) and span >= 2**63:
                return True
            # A range inside the benchmarking
            # prefix names the same span again:
            # that prefix is set aside for
            # benchmarking and holds no owned
            # host, so a range from "2001:2::"
            # to the top of the prefix is the
            # whole benchmarking space and the
            # "2001:2:0:8000::" spelling its
            # half, yet measured against the
            # IPv6 space each span read as a
            # tiny owned range. A host-scoped
            # range such as
            # "2001:2::1-2001:2::ff" stays
            # scoped.
            if all(
                endpoint.version == 6
                and int(endpoint) >> 80 == 0x200100020000
                for endpoint in endpoints
            ) and span >= 2**79:
                return True
            # A range inside the documentation
            # prefix names the same span again:
            # that prefix is set aside for
            # documentation examples and holds
            # no owned host, so a range from
            # "2001:db8::" to the top of the
            # prefix is the whole documentation
            # space and the "2001:db8:8000::"
            # spelling its half, yet measured
            # against the IPv6 space each span
            # read as a tiny owned range. A
            # host-scoped range such as
            # "2001:db8::1-2001:db8::ff" stays
            # scoped.
            if all(
                endpoint.version == 6
                and int(endpoint) >> 96 == 0x20010DB8
                for endpoint in endpoints
            ) and span >= 2**95:
                return True
            # A range inside the identifier
            # prefix names the same span again:
            # that prefix is set aside for
            # cryptographic host identifiers
            # and holds no owned host, so a
            # range from "2001:20::" to the
            # top of the prefix is the whole
            # identifier space and the
            # "2001:28::" spelling its half,
            # yet measured against the IPv6
            # space each span read as a tiny
            # owned range. A host-scoped range
            # such as "2001:20::1-2001:20::ff"
            # stays scoped.
            if all(
                endpoint.version == 6
                and int(endpoint) >> 100 == 0x2001002
                for endpoint in endpoints
            ) and span >= 2**99:
                return True
            # A range inside the second
            # documentation prefix names the
            # same span again: that prefix is
            # set aside for documentation
            # examples and holds no owned
            # host, so a range from "3fff::"
            # to the top of the prefix is the
            # whole documentation space and
            # the "3fff:800::" spelling its
            # half, yet measured against the
            # IPv6 space each span read as a
            # tiny owned range. A host-scoped
            # range such as "3fff::1-3fff::ff"
            # stays scoped.
            if all(
                endpoint.version == 6
                and int(endpoint) >> 108 == 0x3FFF0
                for endpoint in endpoints
            ) and span >= 2**107:
                return True
            # A range inside the anycast
            # name-service prefix names the
            # same span again: that prefix is
            # set aside for anycast name
            # service and holds no owned
            # host, so a range from
            # "2001:4:112::" to the top of
            # the prefix is the whole anycast
            # space and the
            # "2001:4:112:8000::" spelling its
            # half, yet measured against the
            # IPv6 space each span read as a
            # tiny owned range. A host-scoped
            # range such as
            # "2001:4:112::1-2001:4:112::ff"
            # stays scoped.
            if all(
                endpoint.version == 6
                and int(endpoint) >> 80 == 0x200100040112
                for endpoint in endpoints
            ) and span >= 2**79:
                return True
            # A range inside a segment-routing,
            # multicast, link-local, unique-local,
            # site-local, multicast-relay,
            # direct-delegation name-service,
            # protocol-assignment pool, withdrawn
            # host-identifier, entity-tag or
            # dummy prefix names the same
            # span again: those prefixes are set
            # aside for those uses and hold no
            # owned host, so a range covering the
            # whole prefix or its half is broad,
            # yet measured against the IPv6 space
            # each span read as a tiny owned
            # range. A host-scoped range such as
            # "5f00::1-5f00::ff",
            # "ff00::1-ff00::ff",
            # "fe80::1-fe80::ff",
            # "fc00::1-fc00::ff",
            # "fec0::1-fec0::ff",
            # "2001:3::1-2001:3::ff",
            # "2620:4f:8000::1-2620:4f:8000::ff",
            # "2001:1::1-2001:1::ff",
            # "2001:10::1-2001:10::ff",
            # "2001:30::1-2001:30::ff" or
            # "100:0:0:1::1-100:0:0:1::ff"
            # stays scoped.
            if all(
                endpoint.version == 6 for endpoint in endpoints
            ):
                for base, prefixlen in _SPECIAL_USE_IPV6_PREFIXES:
                    size = 1 << (128 - prefixlen)
                    if all(
                        base <= int(endpoint) < base + size
                        for endpoint in endpoints
                    ) and span >= size // 2:
                        return True
            # A range inside a this-network,
            # reserved, link-local, benchmarking,
            # shared-address,
            # protocol-assignment,
            # documentation, anycast-service or
            # deprecated-relay IPv4 prefix
            # names the same span again: those
            # prefixes are set aside for those
            # uses and hold no owned host, so a
            # range covering the whole prefix
            # or its half is broad, yet
            # measured against the IPv4 space
            # each span read as a tiny owned
            # range. A host-scoped range such
            # as "0.0.0.1-0.0.0.255",
            # "240.0.0.1-240.0.0.255",
            # "169.254.0.1-169.254.0.255",
            # "198.18.0.1-198.18.0.255",
            # "100.64.0.1-100.64.0.255",
            # "192.0.0.1-192.0.0.100",
            # "192.0.2.1-192.0.2.100",
            # "198.51.100.1-198.51.100.100",
            # "203.0.113.1-203.0.113.100",
            # "192.31.196.1-192.31.196.100",
            # "192.52.193.1-192.52.193.100",
            # "192.175.48.1-192.175.48.100" or
            # "192.88.99.1-192.88.99.100"
            # stays scoped.
            if all(
                endpoint.version == 4 for endpoint in endpoints
            ):
                for base, prefixlen in _SPECIAL_USE_IPV4_PREFIXES:
                    size = 1 << (32 - prefixlen)
                    if all(
                        base <= int(endpoint) < base + size
                        for endpoint in endpoints
                    ) and span >= size // 2:
                        return True
    # A numeric IPv4 authority carries its span in
    # the same prefix spelling as a dotted network:
    # "0x80000000/1", "2147483648/1", "0200.0.0.0/1"
    # and "128.1/1" each name half the address space
    # and "0x0" the unspecified address, yet the
    # network parse below reads none of them, so
    # each passed as one scoped target. Only the
    # authority itself counts: a query or path value
    # naming the same span, a numeric userinfo and a
    # scoped numeric authority ("0x0a000000/8",
    # "10.1") stay scoped.
    numeric_address = _parse_numeric_ipv4(host)
    if numeric_address is not None:
        if numeric_address == 0:
            return True
        if len(segments) >= 2 and segments[1].isdigit() and int(segments[1]) <= 1:
            return True
        # A numeric spelling of a dummy,
        # anycast, discovery or limited
        # broadcast address ("0xc00000aa",
        # "0xffffffff", "4294967295") or of
        # a network naming the broadcast
        # ("0xfffffffe/31") names the same
        # span as its dotted form, yet the
        # network parse below reads none of
        # them. A host-scoped numeric
        # address beside them ("0xc0000001",
        # "0x7f000001") stays scoped.
        if numeric_address in _SPECIAL_USE_IPV4_ADDRESSES:
            return True
        if (
            len(segments) >= 2
            and segments[1].isdigit()
            and int(segments[1]) <= 32
            and numeric_address
            <= _LIMITED_BROADCAST
            < numeric_address + (1 << (32 - int(segments[1])))
        ):
            return True
        # A numeric spelling of a this-network,
        # reserved, link-local, benchmarking,
        # shared-address,
        # protocol-assignment, documentation,
        # anycast-service or deprecated-relay
        # prefix base
        # ("0x00000000", "0xf0000000",
        # "0xa9fe0000",
        # "0xc6120000", "0x64400000",
        # "0xc0000000", "0xc0000200",
        # "0xc6336400", "0xcb007100",
        # "0xc01fc400", "0xc034c100",
        # "0xc0af3000", "0xc0586300") or of
        # a network at
        # its whole or half width names the
        # same span as its dotted form, yet
        # the network parse below reads
        # none of them. A host-scoped
        # numeric address inside one of
        # them ("0x00000001", "0xf0000001",
        # "0xa9fe0001",
        # "0xc6120001", "0x64400001",
        # "0xc0000001", "0xc0000201",
        # "0xc6336401", "0xcb007101",
        # "0xc01fc401", "0xc034c101",
        # "0xc0af3001")
        # stays scoped, while "0xc0586301"
        # names the deprecated relay
        # anycast host and is broad above.
        for base, prefixlen in _SPECIAL_USE_IPV4_PREFIXES:
            size = 1 << (32 - prefixlen)
            if numeric_address == base or (
                base <= numeric_address < base + size
                and len(segments) >= 2
                and segments[1].isdigit()
                and int(segments[1]) <= prefixlen + 1
            ):
                return True
    if authority.startswith("[") and "]" in authority:
        closing = authority.index("]")
        authority = authority[1:closing] + authority[closing + 1 :]
    # When the authority carries a numeric
    # prefix, the network spelling is the
    # target: judging the bare host beside
    # it as a single address would read a
    # wider network whose base happens to
    # name a special address
    # ("2001:0:a00::/40", whose base
    # decodes to a broadcast client) as
    # that one address, though the span
    # merely contains it among ordinary
    # addresses and stays scoped.
    candidates = (
        (cleaned, authority)
        if len(segments) >= 2 and segments[1].isdigit()
        else (cleaned, host, authority)
    )
    for candidate in candidates:
        try:
            network = ipaddress.ip_network(candidate, strict=False)
        except ValueError:
            continue
        # A /1 network is half of the whole address
        # space, which no single owner holds, exactly
        # like the /0 beside it: "128.0.0.0/1" and
        # "8000::/1" scope nothing owned, however the
        # unspecified-address spelling of the same
        # span already read. A real owned range such
        # as "10.0.0.0/8" stays scoped.
        if network.prefixlen <= 1 or network.network_address.is_unspecified:
            return True
        # A network made only of dummy,
        # anycast or discovery addresses
        # ("192.0.0.170/31", "192.0.0.9",
        # "2001:1::1", "2001:1::2", also in
        # mapped spelling) and a network
        # naming the limited broadcast
        # ("255.255.255.255",
        # "255.255.255.254/31",
        # "255.255.255.0/24") name no owned
        # host, however small the span, yet
        # none read as unspecified or as a
        # /1, so each passed as one scoped
        # target. A wider network that
        # merely contains an anycast or
        # discovery address among ordinary
        # addresses ("2001:1::/48",
        # "192.0.0.168/29"), an owned subnet
        # ("10.0.0.0/24"), the loopback
        # block ("127.0.0.0/8", "::1") and a
        # query, path or userinfo value
        # naming the same span stay scoped.
        address = int(network.network_address)
        size = 1 << (network.max_prefixlen - network.prefixlen)
        if network.version == 4 and (
            address <= _LIMITED_BROADCAST < address + size
            or (
                size <= len(_SPECIAL_USE_IPV4_ADDRESSES)
                and all(
                    address + offset in _SPECIAL_USE_IPV4_ADDRESSES
                    for offset in range(size)
                )
            )
        ):
            return True
        if network.version == 6 and (
            size <= len(_SPECIAL_USE_IPV6_ADDRESSES)
            and all(
                address + offset in _SPECIAL_USE_IPV6_ADDRESSES
                for offset in range(size)
            )
        ):
            return True
        if network.version == 6 and network.prefixlen >= 96:
            mapped = network.network_address.ipv4_mapped
            if mapped is not None and (
                int(mapped) <= _LIMITED_BROADCAST < int(mapped) + size
                or (
                    size <= len(_SPECIAL_USE_IPV4_ADDRESSES)
                    and all(
                        int(mapped) + offset
                        in _SPECIAL_USE_IPV4_ADDRESSES
                        for offset in range(size)
                    )
                )
            ):
                return True
        # An embedded-form authority names the
        # same span as its dotted spelling: a
        # NAT64, 6to4 or Teredo address or
        # network made only of embedded dummy,
        # anycast or discovery addresses
        # ("64:ff9b::c000:aa",
        # "64:ff9b::c000:aa/127",
        # "2002:c000:aa::/47",
        # "2001:0:c000:aa::/63") and a network
        # naming the embedded limited
        # broadcast ("64:ff9b::ffff:ffff",
        # "64:ff9b::ffff:ff00/120",
        # "2002:ffff:ffff::") name no owned
        # host, however small the span, yet
        # none read as a special address in
        # the IPv6 space, so each passed as
        # one scoped target. A wider network
        # that merely contains an embedded
        # anycast or discovery address among
        # ordinary addresses
        # ("64:ff9b::c000:a8/125",
        # "2002:c000:a8::/45"), an owned
        # embedded address or network
        # ("64:ff9b::a00:1",
        # "64:ff9b::a00:0/104"), the embedded
        # loopback ("64:ff9b::7f00:1") and a
        # query, path or userinfo value
        # naming the same span stay scoped.
        if network.version == 6:
            embedded_network = _embedded_ipv4(address)
            if embedded_network is not None:
                _, embedded_base, field_end = embedded_network
                if network.prefixlen >= field_end - 32:
                    if network.prefixlen < field_end:
                        embedded_size = 1 << (
                            field_end - network.prefixlen
                        )
                    else:
                        embedded_size = 1
                    if (
                        embedded_base
                        <= _LIMITED_BROADCAST
                        < embedded_base + embedded_size
                        or (
                            embedded_size
                            <= len(_SPECIAL_USE_IPV4_ADDRESSES)
                            and all(
                                embedded_base + offset
                                in _SPECIAL_USE_IPV4_ADDRESSES
                                for offset in range(embedded_size)
                            )
                        )
                    ):
                        return True
            # The Teredo client field names
            # the same span again once the
            # prefix reaches it: an address
            # or network made only of dummy,
            # anycast or discovery clients
            # ("2001:0:a00:1:0:ffff:3fff:ff55",
            # "2001:0:a00:1:0:ffff:3fff:ff54/127")
            # and a network naming the
            # broadcast client
            # ("2001:0:a00:1:0:ffff::",
            # "2001:0:a00:1:0:ffff::/120")
            # name no owned host. The stored
            # field is the complement of the
            # client address, so a network
            # segment decodes in reverse. A
            # wider network merely containing
            # a discovery client among
            # ordinary clients
            # ("2001:0:a00:1:0:ffff:3fff:ff50/125"),
            # an owned client address or
            # network and the loopback client
            # stay scoped.
            if network.prefixlen >= 96:
                client = _teredo_client_ipv4(address)
                if client is not None:
                    client_size = 1 << (128 - network.prefixlen)
                    client_base = (
                        client - client_size + 1
                    ) & 0xFFFFFFFF
                    if (
                        client_base
                        <= _LIMITED_BROADCAST
                        < client_base + client_size
                        or (
                            client_size
                            <= len(_SPECIAL_USE_IPV4_ADDRESSES)
                            and all(
                                client_base + offset
                                in _SPECIAL_USE_IPV4_ADDRESSES
                                for offset in range(client_size)
                            )
                        )
                    ):
                        return True
        # An IPv4-mapped IPv6 authority names the
        # same span as its dotted spelling:
        # "::ffff:0.0.0.0" is the unspecified
        # address, "::ffff:0.0.0.0/96" the whole
        # IPv4 space and "::ffff:128.0.0.0/97"
        # its half, yet none read as unspecified
        # or as a /1 in the IPv6 space, so each
        # passed as one scoped target. A mapped
        # owned address or range
        # ("::ffff:10.0.0.1",
        # "::ffff:10.0.0.0/104") stays scoped,
        # and only the authority itself counts,
        # so a query, path or userinfo value
        # naming the same span stays scoped.
        if network.version == 6 and network.prefixlen >= 96:
            mapped = network.network_address.ipv4_mapped
            if mapped is not None and (
                mapped.is_unspecified or network.prefixlen <= 97
            ):
                return True
        # The well-known NAT64 prefix embeds the
        # IPv4 space in its last 32 bits, so
        # "64:ff9b::" is the unspecified embedded
        # address, "64:ff9b::/96" the whole IPv4
        # space and "64:ff9b::8000:0/97" its
        # half, yet none read as unspecified or
        # as a /1 in the IPv6 space, so each
        # passed as one scoped target. An owned
        # embedded address or network
        # ("64:ff9b::a00:1",
        # "64:ff9b::a00:0/104") stays scoped,
        # and only the authority itself counts,
        # so a query, path or userinfo value
        # naming the same span stays scoped.
        if (
            network.version == 6
            and network.prefixlen >= 96
            and int(network.network_address) >> 32
            == 0x0064FF9B0000000000000000
            and (
                int(network.network_address) & 0xFFFFFFFF == 0
                or network.prefixlen <= 97
            )
        ):
            return True
        # The IPv4-translated prefix embeds the
        # IPv4 space in its last 32 bits the
        # same way, so "::ffff:0:0:0" is the
        # unspecified embedded address,
        # "::ffff:0:0:0/96" the whole IPv4
        # space and "::ffff:0:8000:0/97" its
        # half, yet none read as unspecified
        # or as a /1 in the IPv6 space, and the
        # mapped-address read above does not
        # see this prefix, so each passed as
        # one scoped target. An owned embedded
        # address or network
        # ("::ffff:0:a00:1",
        # "::ffff:0:a00:0/104") stays scoped,
        # and only the authority itself counts,
        # so a query, path or userinfo value
        # naming the same span stays scoped.
        if (
            network.version == 6
            and network.prefixlen >= 96
            and int(network.network_address) >> 32 == 0xFFFF0000
            and (
                int(network.network_address) & 0xFFFFFFFF == 0
                or network.prefixlen <= 97
            )
        ):
            return True
        # The 6to4 prefix embeds the IPv4 space
        # in the 32 bits after it, so "2002::"
        # is the unspecified embedded address,
        # "2002::/16" the whole IPv4 space and
        # "2002:8000::/17" its half, yet none
        # read as unspecified or as a /1 in the
        # IPv6 space, so each passed as one
        # scoped target. An owned embedded
        # address or network
        # ("2002:0a00:0001::", "2002:0a00::/24")
        # stays scoped, and only the authority
        # itself counts, so a query, path or
        # userinfo value naming the same span
        # stays scoped.
        if (
            network.version == 6
            and network.prefixlen >= 16
            and int(network.network_address) >> 112 == 0x2002
            and (
                (int(network.network_address) >> 80) & 0xFFFFFFFF == 0
                or network.prefixlen <= 17
            )
        ):
            return True
        # The IPv4-compatible prefix embeds
        # the IPv4 space in the low 32 bits
        # alone, so "::8000:0/97" (also
        # spelled "::128.0.0.0/97") is half
        # the embedded IPv4 space, yet it
        # reads neither as unspecified nor
        # as a /1 in the IPv6 space, so it
        # passed as one scoped target. An
        # owned embedded address or network
        # ("::a00:1", "::a00:0/104"), the
        # loopback "::1", and a query, path
        # or userinfo value naming the same
        # span stay scoped.
        if (
            network.version == 6
            and network.prefixlen >= 96
            and int(network.network_address) >> 32 == 0
            and (
                int(network.network_address) & 0xFFFFFFFF == 0
                or network.prefixlen <= 97
            )
        ):
            return True
        # The ISATAP identifier embeds the
        # IPv4 space in its last 32 bits the
        # same way, so
        # "2001:4860:1234:5678:0:5efe:0:0" is
        # the unspecified embedded address,
        # "2001:4860:1234:5678:0:5efe:0:0/96"
        # the whole embedded IPv4 space and
        # "2001:4860:1234:5678:0:5efe:0:0/97"
        # its low half, yet none read as
        # unspecified or as a /1 in the IPv6
        # space, so each passed as one scoped
        # target. An owned embedded address
        # or network
        # ("2001:4860:1234:5678:0:5efe:a00:1",
        # "2001:4860:1234:5678:0:5efe:a00:0/104"),
        # the embedded loopback, a wider
        # network merely containing the
        # identifier
        # ("2001:4860:1234:5678::/64") and a
        # query, path or userinfo value
        # naming the same span stay scoped.
        # A bare subnet-router form
        # ("2001:4860:1234:5678::") names no
        # subnet boundary without a prefix
        # length, so it stays scoped like
        # the other ordinary "::" guards;
        # only a special-prefix base
        # ("fe80::", "fc00::") is broad.
        if (
            network.version == 6
            and network.prefixlen >= 96
            and (int(network.network_address) >> 32) & 0xFFFFFFFF
            == 0x00005EFE
            and (
                int(network.network_address) & 0xFFFFFFFF == 0
                or network.prefixlen <= 97
            )
        ):
            return True
        # A reserved subnet anycast
        # identifier names an anycast
        # service on its subnet, not an
        # owned host, so an address or a
        # network made only of those
        # identifiers
        # ("2001:4860:1234:5678:fdff:ffff:"
        # "ffff:ff80",
        # "2001:4860:1234:5678:fdff:ffff:"
        # "ffff:ff80/121" and its
        # "ffff:ff80/122" half) is broad
        # under any subnet prefix, yet
        # none read as unspecified or as a
        # /1 in the IPv6 space, so each
        # passed as one scoped target. A
        # wider network merely containing
        # the reserved identifiers among
        # ordinary addresses
        # ("2001:4860:1234:5678::/64",
        # "2001:4860:1234:5678:fdff:ffff:"
        # "ffff:ff00/120"), the identifier
        # just below the reserved span, an
        # ordinary host identifier and a
        # query, path or userinfo value
        # naming the same span stay scoped.
        if (
            network.version == 6
            and network.prefixlen >= 121
            and _is_reserved_subnet_anycast(
                int(network.network_address)
            )
        ):
            return True
        # The Teredo prefix embeds the server
        # IPv4 address in the 32 bits after
        # it, so "2001::" is the unspecified
        # embedded address, "2001::/32" the
        # whole IPv4 space and
        # "2001:0:8000::/33" its half, yet
        # none read as unspecified or as a
        # /1 in the IPv6 space, so each
        # passed as one scoped target. An
        # owned embedded address or network
        # ("2001:0:a00:1:0:ffff:f5ff:fffd",
        # "2001:0:a00::/40"), an ordinary
        # address under the neighbouring
        # prefix ("2001:4860::8888"), and a
        # query, path or userinfo value
        # naming the same span stay scoped.
        if (
            network.version == 6
            and network.prefixlen >= 32
            and int(network.network_address) >> 96 == 0x20010000
            and (
                (int(network.network_address) >> 64) & 0xFFFFFFFF == 0
                or network.prefixlen <= 33
            )
        ):
            return True
        # The local-use NAT64 prefix embeds
        # the IPv4 space in the 32 bits after
        # it, so "64:ff9b:1::" is the
        # unspecified embedded address,
        # "64:ff9b:1::/48" the whole IPv4
        # space and "64:ff9b:1:8000::/49" its
        # half, yet none read as unspecified
        # or as a /1 in the IPv6 space, so
        # each passed as one scoped target.
        # An owned embedded address or
        # network ("64:ff9b:1::a00:1",
        # "64:ff9b:1:a00::/56"), an ordinary
        # address under the neighbouring
        # prefix ("64:ff9b:2::"), and a
        # query, path or userinfo value
        # naming the same span stay scoped.
        if (
            network.version == 6
            and network.prefixlen >= 48
            and int(network.network_address) >> 80 == 0x0064FF9B0001
            and (
                int(network.network_address) & ((1 << 80) - 1) == 0
                or network.prefixlen <= 49
            )
        ):
            return True
        # The discard-only prefix is set
        # aside for discard use and holds no
        # owned host, so "100::" is its base
        # address, "100::/64" the whole
        # discard space and
        # "100:0:0:0:8000::/65" its half,
        # yet none read as unspecified or as
        # a /1 in the IPv6 space, so each
        # passed as one scoped target. A
        # host-scoped address or network
        # ("100::1", "100:0:0:0:1::/80"), an
        # ordinary address under the
        # neighbouring prefix
        # ("100:0:0:2::"), and a query, path
        # or userinfo value naming the same
        # span stay scoped.
        if (
            network.version == 6
            and network.prefixlen >= 64
            and int(network.network_address) >> 64
            == 0x0100000000000000
            and (
                int(network.network_address) & ((1 << 64) - 1) == 0
                or network.prefixlen <= 65
            )
        ):
            return True
        # The benchmarking prefix is set
        # aside for benchmarking and holds
        # no owned host, so "2001:2::" is
        # its base address, "2001:2::/48"
        # the whole benchmarking space and
        # "2001:2:0:8000::/49" its half,
        # yet none read as unspecified or
        # as a /1 in the IPv6 space, so
        # each passed as one scoped
        # target. A host-scoped address or
        # network ("2001:2::1",
        # "2001:2:0:1::/64"), an ordinary
        # address under the neighbouring
        # prefix ("2001:4860::8888"), and a
        # query, path or userinfo value
        # naming the same span stay scoped.
        if (
            network.version == 6
            and int(network.network_address) >> 80
            == 0x200100020000
            and (
                int(network.network_address) & ((1 << 80) - 1) == 0
                or network.prefixlen <= 49
            )
        ):
            return True
        # The documentation prefix is set
        # aside for documentation examples
        # and holds no owned host, so
        # "2001:db8::" is its base address,
        # "2001:db8::/32" the whole
        # documentation space and
        # "2001:db8:8000::/33" its half,
        # yet none read as unspecified or
        # as a /1 in the IPv6 space, so
        # each passed as one scoped
        # target. A host-scoped address or
        # network ("2001:db8::1",
        # "2001:db8:1::/64"), an ordinary
        # address under the neighbouring
        # prefix ("2001:db9::"), and a
        # query, path or userinfo value
        # naming the same span stay scoped.
        if (
            network.version == 6
            and int(network.network_address) >> 96
            == 0x20010DB8
            and (
                int(network.network_address) & ((1 << 96) - 1) == 0
                or network.prefixlen <= 33
            )
        ):
            return True
        # The identifier prefix is set
        # aside for cryptographic host
        # identifiers and holds no owned
        # host, so "2001:20::" is its base
        # address, "2001:20::/28" the whole
        # identifier space and
        # "2001:28::/29" its half, yet none
        # read as unspecified or as a /1 in
        # the IPv6 space, so each passed as
        # one scoped target. A host-scoped
        # address or network
        # ("2001:20::1",
        # "2001:20:0:1::/64"), an ordinary
        # address under the neighbouring
        # prefix ("2001:40::"), and a
        # query, path or userinfo value
        # naming the same span stay scoped.
        if (
            network.version == 6
            and int(network.network_address) >> 100
            == 0x2001002
            and (
                int(network.network_address) & ((1 << 100) - 1) == 0
                or network.prefixlen <= 29
            )
        ):
            return True
        # The second documentation prefix
        # is set aside for documentation
        # examples and holds no owned
        # host, so "3fff::" is its base
        # address, "3fff::/20" the whole
        # documentation space and
        # "3fff:800::/21" its half, yet
        # none read as unspecified or as a
        # /1 in the IPv6 space, so each
        # passed as one scoped target. A
        # host-scoped address or network
        # ("3fff::1", "3fff:0:1::/64"), an
        # ordinary address under the
        # neighbouring prefix
        # ("3fff:1000::"), and a query,
        # path or userinfo value naming
        # the same span stay scoped.
        if (
            network.version == 6
            and int(network.network_address) >> 108
            == 0x3FFF0
            and (
                int(network.network_address) & ((1 << 108) - 1) == 0
                or network.prefixlen <= 21
            )
        ):
            return True
        # The anycast name-service prefix
        # is set aside for anycast name
        # service and holds no owned host,
        # so "2001:4:112::" is its base
        # address, "2001:4:112::/48" the
        # whole anycast space and
        # "2001:4:112:8000::/49" its half,
        # yet none read as unspecified or
        # as a /1 in the IPv6 space, so
        # each passed as one scoped
        # target. A host-scoped address or
        # network ("2001:4:112::1",
        # "2001:4:112:1::/64"), an ordinary
        # address under the neighbouring
        # prefix ("2001:4:113::"), and a
        # query, path or userinfo value
        # naming the same span stay scoped.
        if (
            network.version == 6
            and int(network.network_address) >> 80
            == 0x200100040112
            and (
                int(network.network_address) & ((1 << 80) - 1) == 0
                or network.prefixlen <= 49
            )
        ):
            return True
        # The segment-routing, multicast,
        # link-local, unique-local,
        # site-local, multicast-relay,
        # direct-delegation name-service,
        # protocol-assignment pool, withdrawn
        # host-identifier, entity-tag and
        # dummy prefixes are set aside for
        # those uses and hold no owned host, so
        # "5f00::", "ff00::", "fe80::",
        # "fc00::", "fec0::", "2001:3::",
        # "2620:4f:8000::", "2001::",
        # "2001:10::", "2001:30::" and
        # "100:0:0:1::" are their base
        # addresses, "5f00::/16",
        # "ff00::/8", "fe80::/10",
        # "fc00::/7", "fec0::/10",
        # "2001:3::/32", "2620:4f:8000::/48",
        # "2001::/23", "2001:10::/28",
        # "2001:30::/28" and
        # "100:0:0:1::/64" the whole
        # spaces, the
        # one-bit-wider spellings their
        # halves and a wider network naming
        # one of them a span covering it
        # whole, yet none read as unspecified
        # or as a /1 in the IPv6 space, so
        # each passed as one scoped target.
        # A host-scoped address or network
        # ("5f00::1", "5f00:1::/64",
        # "ff02::1", "ff00:1::/64",
        # "fe80::1", "fe80:0:0:1::/64",
        # "fc00::1", "fd12:3456::/64",
        # "fec0::1", "fec0:0:0:1::/64",
        # "2001:3::1", "2001:3:1::/64",
        # "2620:4f:8000::1",
        # "2620:4f:8000:1::/64", "2001:1::3",
        # "2001:1::/48", "2001:10::1",
        # "2001:10:0:1::/64", "2001:30::1",
        # "2001:30:0:1::/64", "100:0:0:1::1",
        # "100:0:0:1:1::/80"), an
        # ordinary address outside them, and
        # a query, path or userinfo value
        # naming the same span stay scoped.
        if network.version == 6:
            address = int(network.network_address)
            network_end = address + (1 << (128 - network.prefixlen))
            for base, prefixlen in _SPECIAL_USE_IPV6_PREFIXES:
                size = 1 << (128 - prefixlen)
                if (
                    address < base + size
                    and base < network_end
                    and (
                        address == base
                        or network.prefixlen <= prefixlen + 1
                    )
                ):
                    return True
        # The this-network, reserved,
        # link-local, benchmarking,
        # shared-address,
        # protocol-assignment, documentation,
        # anycast-service and deprecated-relay
        # IPv4 prefixes
        # are set aside the same way and
        # hold no owned host, so
        # "0.0.0.0", "240.0.0.0",
        # "169.254.0.0",
        # "198.18.0.0", "100.64.0.0",
        # "192.0.0.0", "192.0.2.0",
        # "198.51.100.0", "203.0.113.0",
        # "192.31.196.0", "192.52.193.0",
        # "192.175.48.0" and "192.88.99.0"
        # are their base
        # addresses, "0.0.0.0/8",
        # "240.0.0.0/4",
        # "169.254.0.0/16", "198.18.0.0/15",
        # "100.64.0.0/10", "192.0.0.0/24",
        # "192.0.2.0/24", "198.51.100.0/24",
        # "203.0.113.0/24",
        # "192.31.196.0/24",
        # "192.52.193.0/24",
        # "192.175.48.0/24" and
        # "192.88.99.0/24" the whole
        # spaces,
        # the one-bit-wider spellings their
        # halves and a wider network naming
        # one of them a span covering it
        # whole, yet none read as
        # unspecified or as a /1 in the IPv4
        # space, so each passed as one
        # scoped target. A host-scoped
        # address or network
        # ("0.0.0.1", "0.0.1.0/24",
        # "240.0.0.1", "240.0.1.0/24",
        # "169.254.0.1", "169.254.1.0/24",
        # "198.18.0.1", "198.18.1.0/24",
        # "100.64.0.1", "100.65.0.0/24",
        # "192.0.0.1", "192.0.0.192/26",
        # "192.0.2.1", "192.0.2.192/26",
        # "198.51.100.1",
        # "198.51.100.192/26",
        # "203.0.113.1",
        # "203.0.113.192/26",
        # "192.31.196.1",
        # "192.31.196.192/26",
        # "192.52.193.1",
        # "192.52.193.192/26",
        # "192.175.48.1",
        # "192.175.48.192/26",
        # "192.88.99.192/26"),
        # an ordinary address outside
        # them, and a query, path or
        # userinfo value naming the same
        # span stay scoped.
        if network.version == 4:
            address = int(network.network_address)
            network_end = address + (1 << (32 - network.prefixlen))
            for base, prefixlen in _SPECIAL_USE_IPV4_PREFIXES:
                size = 1 << (32 - prefixlen)
                if (
                    address < base + size
                    and base < network_end
                    and (
                        address == base
                        or network.prefixlen <= prefixlen + 1
                    )
                ):
                    return True
    return False


@dataclass
class AuthorizationRecord:
    scope_name: str
    owner: str
    targets: list[str] = field(default_factory=list)
    authorized: bool = False
    notes: str = ""

    def normalized_targets(self) -> list[str]:
        """Return in-scope targets stripped, blank-free and de-duplicated."""
        seen: set[str] = set()
        normalized: list[str] = []
        # A tuple of targets is the same inventory as a
        # list: rejecting it would report a scoped
        # record as target-less. A bare string stays
        # rejected, since iterating it would scope its
        # characters one by one.
        if not isinstance(self.targets, (list, tuple)):
            return normalized
        for target in self.targets:
            if not isinstance(target, str):
                continue
            cleaned = target.strip()
            if not cleaned:
                continue
            key = cleaned.casefold()
            if key in seen:
                continue
            seen.add(key)
            normalized.append(cleaned)
        return normalized

    def validate(self) -> list[str]:
        problems: list[str] = []
        if not isinstance(self.scope_name, str) or not self.scope_name.strip():
            problems.append("scope name is required")
        if not isinstance(self.owner, str) or not self.owner.strip():
            problems.append("asset owner is required")
        if not isinstance(self.targets, (list, tuple)) or not self.normalized_targets():
            problems.append("at least one in-scope target is required")
        else:
            for target in self.normalized_targets():
                if _is_overly_broad(target):
                    problems.append(
                        f"overly broad target is not a scoped authorization: {target}"
                    )
        if not isinstance(self.notes, str):
            # Notes ride into the authorization record
            # verbatim: a non-string value would
            # serialize as a structure no reviewer wrote,
            # instead of failing as the caller error it
            # is, as non-string scope names already do.
            problems.append("notes must be a string")
        if self.authorized is not True:
            problems.append("explicit authorization confirmation is required")
        return problems

    def to_dict(self) -> dict:
        return {
            "scope_name": self.scope_name,
            "owner": self.owner,
            "targets": self.normalized_targets(),
            "authorized": self.authorized is True,
            "notes": self.notes,
        }


def require_authorization(record: AuthorizationRecord) -> None:
    problems = record.validate()
    if problems:
        raise PermissionError("Authorization gate: " + "; ".join(problems))
