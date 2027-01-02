import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gravion_hacker.scope import AuthorizationRecord


class ScopeValidationEdgeTests(unittest.TestCase):
    def test_blank_targets_do_not_satisfy_scope(self):
        rec = AuthorizationRecord(scope_name="lab", owner="me", targets=["  ", ""], authorized=True)
        self.assertIn("at least one in-scope target is required", rec.validate())

    def test_valid_record_passes(self):
        rec = AuthorizationRecord(scope_name="lab", owner="me", targets=["example.com"], authorized=True)
        self.assertEqual(rec.validate(), [])

    def test_non_string_fields_report_problems_instead_of_crashing(self):
        rec = AuthorizationRecord(scope_name=None, owner=None, targets=None, authorized=True)
        problems = rec.validate()
        self.assertIn("scope name is required", problems)
        self.assertIn("asset owner is required", problems)
        self.assertIn("at least one in-scope target is required", problems)

    def test_truthy_non_true_authorization_is_rejected(self):
        rec = AuthorizationRecord(scope_name="lab", owner="me", targets=["example.com"], authorized="yes")
        self.assertIn("explicit authorization confirmation is required", rec.validate())
        self.assertIs(rec.to_dict()["authorized"], False)

    def test_targets_are_normalized_and_deduplicated(self):
        rec = AuthorizationRecord(
            scope_name="lab",
            owner="me",
            targets=[" Example.com ", "example.com", "", "api.example.com"],
            authorized=True,
        )
        self.assertEqual(rec.normalized_targets(), ["Example.com", "api.example.com"])
        self.assertEqual(rec.to_dict()["targets"], ["Example.com", "api.example.com"])
        self.assertEqual(rec.validate(), [])

    def test_tuple_targets_are_accepted(self):
        rec = AuthorizationRecord(
            scope_name="lab",
            owner="me",
            targets=("example.com", "api.example.com"),
            authorized=True,
        )
        self.assertEqual(rec.normalized_targets(), ["example.com", "api.example.com"])
        self.assertEqual(rec.validate(), [])

    def test_bare_string_targets_are_rejected(self):
        rec = AuthorizationRecord(
            scope_name="lab", owner="me", targets="example.com", authorized=True
        )
        self.assertEqual(rec.normalized_targets(), [])
        self.assertIn("at least one in-scope target is required", rec.validate())

    def test_overly_broad_targets_are_not_a_scoped_authorization(self):
        # A bare wildcard, an unspecified address or a
        # /0 network names every host there is, so it
        # scopes nothing: the gate must not pass a
        # record that authorizes the whole internet.
        for target in ("*", "*.*", "https://*", "*:8080", "0.0.0.0/0",
                       "10.0.0.0/0", "::/0", "0.0.0.0", "::",
                       # A /1 is half the address space: no
                       # single owner holds it, whichever
                       # half is spelled.
                       "128.0.0.0/1", "8000::/1"):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                target,
            )

    def test_scoped_wildcard_and_network_targets_still_pass(self):
        # A wildcard subdomain of a named domain and a
        # real network range stay scoped to what the
        # owner named, so they keep passing the gate.
        for target in ("*.example.com", "10.0.0.0/8", "192.168.1.10",
                       "https://api.example.com:8443"):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], target)

    def test_wildcard_over_suffix_is_not_a_scoped_authorization(self):
        # A wildcard over a bare top-level label or a
        # shared second-level suffix names every
        # registrant beneath it, not a domain the owner
        # holds, so it scopes nothing either.
        for target in (
            "*.com",
            "*.*.io",
            "https://*.co.uk",
            "*.com.au:8443",
            "*.github.io",
            # Named labels before the wildcard do not
            # scope it: the suffix after the wildcard
            # is what the wildcard ranges over, so a
            # mid-host wildcard over a top-level or
            # shared suffix still names every
            # registrant or tenant beneath it.
            "foo.*.com",
            "foo.*.co.uk",
            "foo.*.github.io",
            "example.*.com",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                target,
            )
        for target in (
            "*.example.com",
            "*.api.example.co.uk",
            "example.co.uk",
            "*.myproject.github.io",
            # A mid-host wildcard whose suffix is the
            # owner's named domain stays inside it.
            "api.*.example.com",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], target)

    def test_bare_public_suffix_is_not_a_scoped_authorization(self):
        # A bare public or shared suffix as the whole
        # target names every registrant or tenant
        # beneath it: dropping the wildcard from
        # "*.com" must not make the same span pass.
        # A registrable domain under the suffix and a
        # single intranet label stay scoped.
        for target in (
            "com",
            "io",
            "co.uk",
            "github.io",
            "https://github.io",
            "netlify.app:8443",
            ".com",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                target,
            )
        for target in (
            "example.com",
            "example.co.uk",
            "myproject.github.io",
            "localhost",
            "lab-server",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], target)

    def test_query_or_fragment_does_not_narrow_a_broad_target(self):
        # The authority ends at a query or fragment
        # delimiter, not only at "/": gluing "?x=1"
        # onto the last label must not turn a bare
        # suffix or a wildcard over one into a named
        # domain. A registrable domain carrying a
        # query, and a query value naming a suffix,
        # stay scoped.
        for target in (
            "https://github.io?x=1",
            "https://github.io#frag",
            "github.io?x=1",
            "*.co.uk?x=1",
            "*.github.io#frag",
            "com?x=1",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                target,
            )
        for target in (
            "https://example.com?x=1",
            "https://myproject.github.io?x=1",
            "*.example.com?x=1",
            "https://example.com?next=@github.io",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], target)

    def test_delimiter_after_prefix_does_not_narrow_a_broad_network(self):
        # A network target keeps its prefix only in
        # the full spelling, so a query, fragment or
        # path after the prefix made the network
        # parse fail while the host alone read as
        # one scoped address, and a half-internet
        # /1 span passed. An owned range carrying
        # the same delimiters, and a query or path
        # value naming a broad network, stay scoped.
        for target in (
            "128.0.0.0/1?x=1",
            "128.0.0.0/1#frag",
            "128.0.0.0/1/path",
            "https://128.0.0.0/1?x=1",
            "8000::/1#frag",
            "[8000::]/1?x=1",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                target,
            )
        for target in (
            "10.0.0.0/8?x=1",
            "192.168.1.0/24/path",
            "example.com?next=128.0.0.0/1",
            "example.com/128.0.0.0/1",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], target)

    def test_encoded_or_unicode_delimiter_does_not_narrow_a_broad_target(self):
        # A percent-encoded dot in the authority is
        # decoded before labels are read, the unicode
        # full stops are label separators, and a
        # percent-encoded slash still carries the
        # network prefix, so each spelling below
        # spans the same suffix or half-internet
        # network as its plain form. The scoped
        # spellings of the same shapes, a query value
        # naming a suffix or a broad network, and an
        # encoded slash inside userinfo stay scoped.
        for target in (
            "github%2eio",
            "*.co.uk%2e",
            "https://user@github%2eio:443/x",
            "github。io",
            "github．io",
            "128.0.0.0%2f1",
            "0.0.0.0%2F0",
            "https://user%2fname@github.io/x",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                target,
            )
        for target in (
            "example%2ecom",
            "*.example%2ecom",
            "myproject.github%2eio",
            "example。com",
            "*.example。com",
            "myproject。github。io",
            "10.0.0.0%2f8",
            "example.com%2f128.0.0.0%2f1",
            "example.com?next=github%2eio",
            "example.com?next=128.0.0.0%2f1",
            "https://user%2fname@example.com/x",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], target)

    def test_authority_prefix_spelling_does_not_narrow_a_broad_target(self):
        # A protocol-relative target and a special
        # scheme missing its slashes name the same
        # authority as the full URL spelling, yet
        # the host read stopped at the first slash
        # and saw an empty host, so each broad span
        # below passed as a named target. The
        # scoped authorities behind the same
        # prefixes, a query or path value naming a
        # broad span, an encoded slash inside
        # userinfo and a single leading slash stay
        # scoped.
        for target in (
            "//github.io",
            "//*.com",
            "//128.0.0.0/1",
            "///github.io",
            "\\\\github.io",
            "/\\github.io",
            "https:/github.io",
            "https:github.io",
            "ws:*.co.uk",
            "ftp:/com",
            "%2f%2fgithub.io",
            "https:%2f%2fgithub.io",
            "//user@github.io",
            "//user%2fname@github.io",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                target,
            )
        for target in (
            "//example.com",
            "//*.example.com",
            "//example.com?next=github.io",
            "//example.com/128.0.0.0/1",
            "https:example.com",
            "https:/example.com/path",
            "//user@example.com",
            "https://user%2fname@example.com/x",
            "/github.io",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], target)

    def test_hyphen_range_spanning_half_the_space_is_not_scoped(self):
        # A hyphen range names the same span as
        # the network spelling: the whole-space
        # and half-space ranges below passed as
        # one scoped address, since neither
        # endpoint alone parses as a network. An
        # owned range and a hyphenated host name
        # stay scoped.
        for target in (
            "0.0.0.0-255.255.255.255",
            "128.0.0.0-255.255.255.255",
            "255.255.255.255-128.0.0.0",
            "128.0.0.0 - 255.255.255.255",
            "0.0.0.0-255.255.255.255?x=1",
            "::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "8000::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                target,
            )
        for target in (
            "10.0.0.0-10.0.0.255",
            "10.0.0.0-10.255.255.255",
            "192.168.1.10-192.168.1.20",
            "2001:db8::-2001:db8::ffff",
            "my-lab-host.example.com",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], target)

    def test_percent_encoded_authority_does_not_narrow_a_broad_target(self):
        # Percent-encoding the authority's own
        # characters names the same span as the
        # plain spelling: a host parser decodes
        # "%67ithub.io" to the shared suffix and
        # "%2a.com" to the wildcard over it, and
        # encoded digits, a port colon, a range
        # hyphen or the scheme itself carry the
        # same network, range or authority, yet
        # only the dot and slash spellings
        # decoded, so each passed as a named
        # target. A scoped authority behind the
        # same encoding, a query or path value
        # naming a broad span and an encoded "@"
        # inside userinfo stay scoped.
        for target in (
            "%2a.com",
            "%2A.github.io",
            "%67ithub.io",
            "github.i%6f",
            "%2a%2ecom",
            "github.io%3a443",
            "%31%32%38.0.0.0/1",
            "0.0.0.0%2d255.255.255.255",
            "%68ttps://github.io",
            "https%3a//github.io",
            "https%3agithub.io",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                target,
            )
        for target in (
            "%2a.example.com",
            "%65xample.com",
            "example.com%3a443",
            "10.0.0.0%2d10.0.0.255",
            "example.com?next=%2a.com",
            "example.com/%67ithub.io",
            "user%40name@example.com",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], target)

    def test_numeric_ipv4_spelling_does_not_narrow_a_broad_target(self):
        # A numeric IPv4 authority in hexadecimal,
        # octal, single-integer or shorthand spelling
        # names the same address as its dotted form,
        # yet none of them parses as a dotted network,
        # so a half-space prefix, the unspecified
        # address and a whole-space range in those
        # spellings passed as one scoped target. A
        # scoped numeric authority, a query or path
        # value naming the same span, numeric userinfo
        # and an ordinary host name stay scoped.
        for target in (
            "0x80000000/1",
            "2147483648/1",
            "0x80.0.0.0/1",
            "0200.0.0.0/1",
            "128.1/1",
            "0x7f000001/0",
            "0x0",
            "0",
            "0.0",
            "https://0x0:8080/x",
            "0x0-0xffffffff",
            "2147483648-4294967295",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                target,
            )
        for target in (
            "0x0a000000/8",
            "10.1",
            "0177.0.0.1",
            "0300.0250.0001.0001",
            "0x0a000000-0x0a0000ff",
            "example.com?next=0x80000000/1",
            "example.com/0x80000000/1",
            "https://0x80000000@example.com/",
            "0xdead.example.com",
            "123.example.com",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], target)

    def test_control_characters_do_not_narrow_a_broad_target(self):
        # A URL parser removes every tab, carriage
        # return and line feed before reading the
        # authority and strips leading or trailing
        # control characters, so those spellings
        # name the same broad span as the plain
        # one, yet each passed as a named target.
        # A scoped authority carrying the same
        # controls, a query or path value naming a
        # broad span and userinfo naming one stay
        # scoped.
        for target in (
            "github\t.io",
            "git\nhub.io",
            "github\r.io",
            "*.co\t.uk",
            "128.0.0.0\t/1",
            "https://github\t.io",
            "ht\ttps://github.io",
            "\x01github.io",
            "github.io\x01",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "example\t.com",
            "*.example\t.com",
            "10.0.0.0\t/8",
            "example.com?next=github\t.io",
            "example.com/github\t.io",
            "https://github\t.io@example.com/",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))

    def test_compatibility_characters_do_not_narrow_a_broad_target(self):
        # A host parser maps fullwidth spellings
        # onto the plain letters, dot, wildcard,
        # digits, slash, colon and percent sign, so
        # those spellings name the same broad span
        # as the plain one, yet each passed as a
        # named target. A scoped authority in the
        # same spelling, a query or path value
        # naming a broad span and userinfo naming
        # one stay scoped.
        for target in (
            "ｇｉｔｈｕｂ．ｉｏ",
            "＊．ｃｏｍ",
            "*.ｃｏ．ｕｋ",
            "１２８．０．０．０／１",
            "https：／／github.io",
            "％２ａ．ｃｏｍ",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "ｅｘａｍｐｌｅ．ｃｏｍ",
            "*.ｅｘａｍｐｌｅ．ｃｏｍ",
            "１０．０．０．０／８",
            "example.com?next=ｇｉｔｈｕｂ．ｉｏ",
            "example.com/ｇｉｔｈｕｂ．ｉｏ",
            "https://ｇｉｔｈｕｂ．ｉｏ@example.com/",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))

    def test_invisible_format_characters_do_not_narrow_a_broad_target(self):
        # IDNA nameprep maps the soft hyphen, the
        # combining grapheme joiner, the Mongolian
        # vowel separators, the zero-width space,
        # joiner and non-joiner, the word joiner,
        # the variation selectors and the byte-order
        # mark to nothing, so a broad span carrying
        # one encodes to exactly the plain span, yet
        # each passed as a named target. A scoped
        # authority carrying the same characters, a
        # query or path value naming a broad span
        # and userinfo naming one stay scoped.
        for target in (
            "github\u200b.io",
            "git\u00adhub.io",
            "git\u034fhub.io",
            "git\u180bhub.io",
            "github\u200c.io",
            "github\u200d.io",
            "github\u2060.io",
            "github\ufe0f.io",
            "\ufeffgithub.io",
            "*.co\u200b.uk",
            "128.0.0.0\u200b/1",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "example\u200b.com",
            "*.example\u200b.com",
            "10.0.0.0\u200b/8",
            "example.com?next=github\u200b.io",
            "example.com/github\u200b.io",
            "https://github\u200b.io@example.com/",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))

    def test_utf8_percent_encoded_authority_does_not_narrow_a_broad_target(self):
        # A host parser decodes percent-encoded
        # bytes as UTF-8 before it reads the host,
        # so the ideographic full stop, the
        # fullwidth wildcard, letter, slash and
        # colon, the zero-width space and the
        # soft hyphen in that spelling name the
        # same broad span as the plain one, yet
        # only single-byte percent spellings
        # decoded and each passed as a named
        # target. A scoped authority in the same
        # encoding, an overlong spelling, a query
        # or path value naming a broad span and
        # userinfo naming one stay scoped.
        for target in (
            "github%e3%80%82io",
            "%ef%bc%8a.com",
            "%ef%bd%87ithub.io",
            "github%e2%80%8b.io",
            "git%c2%adhub.io",
            "128.0.0.0%ef%bc%8f1",
            "https%ef%bc%9a%ef%bc%8f%ef%bc%8fgithub.io",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "example%e3%80%82com",
            "%2a.example%e3%80%82com",
            "10.0.0.0%ef%bc%8f8",
            "github%c0%afio",
            "example.com?next=github%e3%80%82io",
            "example.com/github%e3%80%82io",
            "https://github%e3%80%82io@example.com/",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))

    def test_ipv4_mapped_ipv6_does_not_narrow_a_broad_target(self):
        # An IPv4-mapped IPv6 authority names the
        # same span as its dotted spelling:
        # "::ffff:0.0.0.0" is the unspecified
        # address, "::ffff:0.0.0.0/96" the whole
        # IPv4 space, "::ffff:128.0.0.0/97" its
        # half and the mapped range spellings
        # the same spans again, yet none read as
        # unspecified or as a /1 in the IPv6
        # space, so each passed as one scoped
        # target. A mapped owned address, range
        # or network, and a query, path or
        # userinfo value naming the same span,
        # stay scoped.
        for target in (
            "::ffff:0.0.0.0",
            "[::ffff:0.0.0.0]",
            "::ffff:0:0",
            "::ffff:0.0.0.0/96",
            "::ffff:128.0.0.0/97",
            "::ffff:0.0.0.0/97",
            "::ffff:0.0.0.0-::ffff:255.255.255.255",
            "::ffff:128.0.0.0-::ffff:255.255.255.255",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "::ffff:10.0.0.1",
            "::ffff:10.0.0.0/104",
            "::ffff:10.0.0.0-::ffff:10.0.0.255",
            "example.com?next=::ffff:0.0.0.0/96",
            "example.com/::ffff:0.0.0.0/96",
            "https://::ffff:0.0.0.0@example.com/",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))

    def test_nat64_prefix_does_not_narrow_a_broad_target(self):
        # The well-known NAT64 prefix embeds the
        # IPv4 space in its last 32 bits, so
        # "64:ff9b::" is the unspecified embedded
        # address, "64:ff9b::/96" the whole IPv4
        # space, "64:ff9b::8000:0/97" its half
        # and the embedded range spellings the
        # same spans again, yet none read as
        # unspecified or as a /1 in the IPv6
        # space, so each passed as one scoped
        # target. An owned embedded address,
        # range or network, and a query, path or
        # userinfo value naming the same span,
        # stay scoped.
        for target in (
            "64:ff9b::",
            "64:ff9b::0.0.0.0",
            "[64:ff9b::]",
            "64:ff9b::/96",
            "64:ff9b::8000:0/97",
            "64:ff9b::0.0.0.0/97",
            "64:ff9b::-64:ff9b::ffff:ffff",
            "64:ff9b::8000:0-64:ff9b::ffff:ffff",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "64:ff9b::a00:1",
            "64:ff9b::10.0.0.1",
            "64:ff9b::a00:0/104",
            "64:ff9b::a00:0-64:ff9b::a00:ff",
            "example.com?next=64:ff9b::/96",
            "example.com/64:ff9b::/96",
            "https://64:ff9b::@example.com/",
            "64:ff9b:1::a00:1",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))

    def test_ipv4_translated_prefix_does_not_narrow_a_broad_target(self):
        # The IPv4-translated prefix embeds the
        # IPv4 space in its last 32 bits, so
        # "::ffff:0:0:0" is the unspecified
        # embedded address, "::ffff:0:0:0/96"
        # the whole IPv4 space,
        # "::ffff:0:8000:0/97" its half and
        # the embedded range spellings the
        # same spans again, yet none read as
        # unspecified or as a /1 in the IPv6
        # space, so each passed as one scoped
        # target. An owned embedded address,
        # range or network, a mapped owned
        # address, and a query, path or
        # userinfo value naming the same span,
        # stay scoped.
        for target in (
            "::ffff:0:0:0",
            "::ffff:0:0.0.0.0",
            "[::ffff:0:0:0]",
            "::ffff:0:0:0/96",
            "::ffff:0:8000:0/97",
            "::ffff:0:0:0-::ffff:0:ffff:ffff",
            "::ffff:0:8000:0-::ffff:0:ffff:ffff",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "::ffff:0:a00:1",
            "::ffff:0:10.0.0.1",
            "::ffff:0:a00:0/104",
            "::ffff:0:a00:0-::ffff:0:a00:ff",
            "::ffff:10.0.0.1",
            "example.com?next=::ffff:0:0:0/96",
            "example.com/::ffff:0:0:0/96",
            "https://::ffff:0:0:0@example.com/",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))

    def test_6to4_prefix_does_not_narrow_a_broad_target(self):
        # The 6to4 prefix embeds the IPv4 space
        # in the 32 bits after it, so "2002::"
        # is the unspecified embedded address,
        # "2002::/16" the whole IPv4 space,
        # "2002:8000::/17" its half and the
        # embedded range spellings the same
        # spans again, yet none read as
        # unspecified or as a /1 in the IPv6
        # space, so each passed as one scoped
        # target. An owned embedded address,
        # range or network, and a query, path
        # or userinfo value naming the same
        # span, stay scoped.
        for target in (
            "2002::",
            "2002:0000:0000::",
            "[2002::]",
            "https://[2002::]/",
            "2002::/16",
            "2002:8000::/17",
            "2002::-2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "2002:8000::-2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "2002:0a00:0001::",
            "2002:0a00:0001:2:3:4:5:6",
            "2002:0a00::/24",
            "2002:8000::/24",
            "2002:0a00::-2002:0a00:00ff::",
            "2001:db8::1",
            "example.com?next=2002::/16",
            "example.com/2002::/16",
            "https://2002::@example.com/",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))

    def test_ipv4_compatible_prefix_does_not_narrow_a_broad_target(self):
        # The IPv4-compatible prefix embeds the
        # IPv4 space in the low 32 bits alone,
        # so "::8000:0/97" is half that space
        # and the embedded range spellings the
        # same spans again, yet none read as
        # unspecified or as a /1 in the IPv6
        # space, so each passed as one scoped
        # target. An owned embedded address,
        # range or network, the loopback, and
        # a query, path or userinfo value
        # naming the same span, stay scoped.
        for target in (
            "::8000:0/97",
            "::128.0.0.0/97",
            "[::8000:0]/97",
            "::-::ffff:ffff",
            "::8000:0-::ffff:ffff",
            "::0.0.0.0-::255.255.255.255",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "::a00:1",
            "::a00:0/104",
            "::a00:0-::a00:ff",
            "::1",
            "2001:db8::1",
            "example.com?next=::8000:0/97",
            "example.com/::8000:0/97",
            "https://::8000:0@example.com/",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))

    def test_teredo_prefix_does_not_narrow_a_broad_target(self):
        # The Teredo prefix embeds the server
        # IPv4 address in the 32 bits after
        # it, so "2001::/32" is the whole
        # embedded IPv4 space,
        # "2001:0:8000::/33" its half and
        # the embedded range spellings the
        # same spans again, yet none read as
        # unspecified or as a /1 in the IPv6
        # space, so each passed as one scoped
        # target. An owned embedded address,
        # range or network, an ordinary
        # address under the neighbouring
        # prefix, and a query, path or
        # userinfo value naming the same
        # span, stay scoped.
        for target in (
            "2001::",
            "2001::/32",
            "2001:0:8000::/33",
            "[2001::]/32",
            "2001::-2001:0:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:0:8000::-2001:0:ffff:ffff:ffff:ffff:ffff:ffff",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "2001:0:a00:1:0:ffff:f5ff:fffd",
            "2001:0:a00::/40",
            "2001:0:a00:0:0:ffff:f5ff:fffd-2001:0:a00:ff:0:ffff:f5ff:fffd",
            "2001:4860::8888",
            "2001:db8::1",
            "example.com?next=2001::/32",
            "example.com/2001::/32",
            "https://2001::@example.com/",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))

    def test_local_nat64_prefix_does_not_narrow_a_broad_target(self):
        # The local-use NAT64 prefix embeds
        # the IPv4 space in the 32 bits after
        # it, so "64:ff9b:1::" is the
        # unspecified embedded address,
        # "64:ff9b:1::/48" the whole IPv4
        # space, "64:ff9b:1:8000::/49" its
        # half and the embedded range
        # spellings the same spans again, yet
        # none read as unspecified or as a
        # /1 in the IPv6 space, so each
        # passed as one scoped target. An
        # owned embedded address, range or
        # network, an ordinary address under
        # the neighbouring prefix, and a
        # query, path or userinfo value
        # naming the same span, stay scoped.
        for target in (
            "64:ff9b:1::",
            "64:ff9b:1:0:0:0:0:0",
            "[64:ff9b:1::]/48",
            "64:ff9b:1::/48",
            "64:ff9b:1:8000::/49",
            "64:ff9b:1::-64:ff9b:1:ffff:ffff:ffff:ffff:ffff",
            "64:ff9b:1:8000::-64:ff9b:1:ffff:ffff:ffff:ffff:ffff",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "64:ff9b:1::a00:1",
            "64:ff9b:1:a00:1::",
            "64:ff9b:1:a00::/56",
            "64:ff9b:1:a00::-64:ff9b:1:a00:ff:ffff:ffff:ffff:ffff",
            "64:ff9b:2::",
            "64:ff9b::a00:1",
            "example.com?next=64:ff9b:1::/48",
            "example.com/64:ff9b:1::/48",
            "https://64:ff9b:1::@example.com/",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))

    def test_discard_only_prefix_does_not_narrow_a_broad_target(self):
        # The discard-only prefix is set
        # aside for discard use and holds no
        # owned host, so "100::" is its base
        # address, "100::/64" the whole
        # discard space, "100:0:0:0:8000::/65"
        # its half and the range spellings
        # the same spans again, yet none read
        # as unspecified or as a /1 in the
        # IPv6 space, so each passed as one
        # scoped target. A host-scoped
        # address, range or network, an
        # ordinary address under the
        # neighbouring prefix, and a query,
        # path or userinfo value naming the
        # same span, stay scoped.
        for target in (
            "100::",
            "100:0:0:0:0:0:0:0",
            "[100::]",
            "100::/64",
            "100:0:0:0:8000::/65",
            "100::-100::ffff:ffff:ffff:ffff",
            "100:0:0:0:8000::-100::ffff:ffff:ffff:ffff",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "100::1",
            "100:0:0:0:1::/80",
            "100::1-100::ff",
            "100:0:0:2::",
            "::1",
            "example.com?next=100::/64",
            "example.com/100::/64",
            "https://100::@example.com/",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))

    def test_benchmarking_prefix_does_not_narrow_a_broad_target(self):
        # The benchmarking prefix is set
        # aside for benchmarking and holds
        # no owned host, so "2001:2::" is
        # its base address, "2001:2::/48"
        # the whole benchmarking space,
        # "2001:2:0:8000::/49" its half and
        # the range spellings the same
        # spans again, yet none read as
        # unspecified or as a /1 in the
        # IPv6 space, so each passed as
        # one scoped target. A host-scoped
        # address, range or network, an
        # ordinary address under the
        # neighbouring prefix, and a
        # query, path or userinfo value
        # naming the same span, stay
        # scoped.
        for target in (
            "2001:2::",
            "2001:2:0:0:0:0:0:0",
            "[2001:2::]",
            "2001:2::/48",
            "2001:2::/47",
            "2001:2:0:8000::/49",
            "2001:2::-2001:2:0:ffff:ffff:ffff:ffff:ffff",
            "2001:2:0:8000::-2001:2:0:ffff:ffff:ffff:ffff:ffff",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "2001:2::1",
            "2001:2:0:1::/64",
            "2001:2::1-2001:2::ff",
            "2001:4860::8888",
            "::1",
            "example.com?next=2001:2::/48",
            "example.com/2001:2::/48",
            "https://2001:2::@example.com/",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))

    def test_documentation_prefix_does_not_narrow_a_broad_target(self):
        # The documentation prefix is set
        # aside for documentation examples
        # and holds no owned host, so
        # "2001:db8::" is its base address,
        # "2001:db8::/32" the whole
        # documentation space,
        # "2001:db8:8000::/33" its half and
        # the range spellings the same
        # spans again, yet none read as
        # unspecified or as a /1 in the
        # IPv6 space, so each passed as
        # one scoped target. A host-scoped
        # address, range or network, an
        # ordinary address under the
        # neighbouring prefix, and a
        # query, path or userinfo value
        # naming the same span, stay
        # scoped.
        for target in (
            "2001:db8::",
            "2001:db8:0:0:0:0:0:0",
            "[2001:db8::]",
            "2001:db8::/32",
            "2001:db8::/31",
            "2001:db8:8000::/33",
            "2001:db8::-2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:db8:8000::-2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "2001:db8::1",
            "2001:db8:1::/64",
            "2001:db8::1-2001:db8::ff",
            "2001:db9::",
            "::1",
            "example.com?next=2001:db8::/32",
            "example.com/2001:db8::/32",
            "https://2001:db8::@example.com/",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))

    def test_identifier_prefix_does_not_narrow_a_broad_target(self):
        # The identifier prefix is set
        # aside for cryptographic host
        # identifiers and holds no owned
        # host, so "2001:20::" is its base
        # address, "2001:20::/28" the whole
        # identifier space, "2001:28::/29"
        # its half and the range spellings
        # the same spans again, yet none
        # read as unspecified or as a /1 in
        # the IPv6 space, so each passed as
        # one scoped target. A host-scoped
        # address, range or network, an
        # ordinary address under the
        # neighbouring prefix, and a
        # query, path or userinfo value
        # naming the same span, stay
        # scoped.
        for target in (
            "2001:20::",
            "2001:20:0:0:0:0:0:0",
            "[2001:20::]",
            "2001:20::/28",
            "2001:20::/27",
            "2001:28::/29",
            "2001:20::-2001:2f:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:28::-2001:2f:ffff:ffff:ffff:ffff:ffff:ffff",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "2001:20::1",
            "2001:20:0:1::/64",
            "2001:20::1-2001:20::ff",
            "2001:40::",
            "::1",
            "example.com?next=2001:20::/28",
            "example.com/2001:20::/28",
            "https://2001:20::@example.com/",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))

    def test_second_documentation_prefix_does_not_narrow_a_broad_target(self):
        # The second documentation prefix
        # is set aside for documentation
        # examples and holds no owned
        # host, so "3fff::" is its base
        # address, "3fff::/20" the whole
        # documentation space,
        # "3fff:800::/21" its half and the
        # range spellings the same spans
        # again, yet none read as
        # unspecified or as a /1 in the
        # IPv6 space, so each passed as
        # one scoped target. A host-scoped
        # address, range or network, an
        # ordinary address under the
        # neighbouring prefix, and a
        # query, path or userinfo value
        # naming the same span, stay
        # scoped.
        for target in (
            "3fff::",
            "3fff:0:0:0:0:0:0:0",
            "[3fff::]",
            "3fff::/20",
            "3fff::/19",
            "3fff:800::/21",
            "3fff::-3fff:0fff:ffff:ffff:ffff:ffff:ffff:ffff",
            "3fff:800::-3fff:0fff:ffff:ffff:ffff:ffff:ffff:ffff",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "3fff::1",
            "3fff:0:1::/64",
            "3fff::1-3fff::ff",
            "3fff:1000::",
            "::1",
            "example.com?next=3fff::/20",
            "example.com/3fff::/20",
            "https://3fff::@example.com/",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))

    def test_anycast_name_service_prefix_does_not_narrow_a_broad_target(self):
        # The anycast name-service prefix
        # is set aside for anycast name
        # service and holds no owned
        # host, so "2001:4:112::" is its
        # base address, "2001:4:112::/48"
        # the whole anycast space,
        # "2001:4:112:8000::/49" its half
        # and the range spellings the
        # same spans again, yet none read
        # as unspecified or as a /1 in the
        # IPv6 space, so each passed as
        # one scoped target. A host-scoped
        # address, range or network, an
        # ordinary address under the
        # neighbouring prefix, and a
        # query, path or userinfo value
        # naming the same span, stay
        # scoped.
        for target in (
            "2001:4:112::",
            "2001:4:112:0:0:0:0:0",
            "[2001:4:112::]",
            "2001:4:112::/48",
            "2001:4:112::/47",
            "2001:4:112:8000::/49",
            "2001:4:112::-2001:4:112:ffff:ffff:ffff:ffff:ffff",
            "2001:4:112:8000::-2001:4:112:ffff:ffff:ffff:ffff:ffff",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "2001:4:112::1",
            "2001:4:112:1::/64",
            "2001:4:112::1-2001:4:112::ff",
            "2001:4:113::",
            "::1",
            "example.com?next=2001:4:112::/48",
            "example.com/2001:4:112::/48",
            "https://2001:4:112::@example.com/",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))

    def test_special_use_prefixes_do_not_narrow_a_broad_target(self):
        # The segment-routing, multicast
        # and link-local prefixes are set
        # aside for those uses and hold no
        # owned host, so "5f00::",
        # "ff00::" and "fe80::" are their
        # base addresses, "5f00::/16",
        # "ff00::/8" and "fe80::/10" the
        # whole spaces, the half and
        # wider spellings the same spans
        # again and the range spellings
        # the whole and half spans, yet
        # none read as unspecified or as a
        # /1 in the IPv6 space, so each
        # passed as one scoped target. A
        # host-scoped address, range or
        # network, an ordinary address
        # outside them, and a query, path
        # or userinfo value naming the
        # same span, stay scoped.
        for target in (
            "5f00::",
            "5f00:0:0:0:0:0:0:0",
            "[5f00::]",
            "5f00::/16",
            "5f00::/15",
            "5f00:8000::/17",
            "5f00::-5f00:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "5f00:8000::-5f00:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "ff00::",
            "ff00:0:0:0:0:0:0:0",
            "[ff00::]",
            "ff00::/8",
            "ff00::/7",
            "ff80::/9",
            "ff00::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "ff80::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fe80::",
            "fe80:0:0:0:0:0:0:0",
            "[fe80::]",
            "fe80::/10",
            "fe80::/9",
            "fea0::/11",
            "fe80::-febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fea0::-febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "5f00::1",
            "5f00:1::/64",
            "5f00::1-5f00::ff",
            "5f01::",
            "ff00::1",
            "ff02::1",
            "ff00:1::/64",
            "ff00::1-ff00::ff",
            "fd00::1",
            "fe80::1",
            "fe80:0:0:1::/64",
            "fe80::1-fe80::ff",
            "fe00::",
            "::1",
            "example.com?next=5f00::/16",
            "example.com/5f00::/16",
            "https://5f00::@example.com/",
            "example.com?next=ff00::/8",
            "example.com/ff00::/8",
            "https://ff00::@example.com/",
            "example.com?next=fe80::/10",
            "example.com/fe80::/10",
            "https://fe80::@example.com/",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))

    def test_unique_site_local_and_reserved_prefixes_do_not_narrow_a_broad_target(self):
        # The unique-local, site-local and
        # reserved prefixes are set aside
        # for those uses and hold no owned
        # host, so "fc00::", "fec0::" and
        # "240.0.0.0" are their base
        # addresses, "fc00::/7",
        # "fec0::/10" and "240.0.0.0/4"
        # the whole spaces, the half and
        # wider spellings the same spans
        # again, the range spellings the
        # whole and half spans and the
        # numeric spellings of the reserved
        # base the same address again, yet
        # none read as unspecified or as a
        # /1 in their address space, so
        # each passed as one scoped target.
        # A host-scoped address, range or
        # network, an ordinary address
        # outside them, and a query, path
        # or userinfo value naming the
        # same span, stay scoped.
        for target in (
            "fc00::",
            "fc00:0:0:0:0:0:0:0",
            "[fc00::]",
            "fc00::/7",
            "fc00::/6",
            "fd00::/8",
            "fc00::-fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fd00::-fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fec0::",
            "fec0:0:0:0:0:0:0:0",
            "[fec0::]",
            "fec0::/10",
            "fec0::/9",
            "fee0::/11",
            "fec0::-feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fee0::-feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "240.0.0.0",
            "240.0.0.0/4",
            "240.0.0.0/3",
            "248.0.0.0/5",
            "240.0.0.0-255.255.255.255",
            "248.0.0.0-255.255.255.255",
            "0xf0000000",
            "0xf0000000/4",
            "0xf8000000/5",
            "0xf0000000-0xffffffff",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "fc00::1",
            "fd12:3456::1",
            "fd12:3456::/64",
            "fc00::1-fc00::ff",
            "fbff::",
            "fec0::1",
            "fec0:0:0:1::/64",
            "fec0::1-fec0::ff",
            "fe00::",
            "240.0.0.1",
            "240.0.1.0/24",
            "240.0.0.1-240.0.0.255",
            "0xf0000001",
            "10.0.0.0/8",
            "example.com",
            "*.example.com",
            "example.com?next=fc00::/7",
            "example.com/fec0::/10",
            "https://240.0.0.0@example.com/",
            "example.com?next=240.0.0.0/4",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))

    def test_link_local_benchmarking_shared_and_protocol_prefixes_do_not_narrow_a_broad_target(self):
        # The link-local, benchmarking,
        # shared-address and
        # protocol-assignment prefixes are
        # set aside for those uses and hold
        # no owned host, so "169.254.0.0",
        # "198.18.0.0", "100.64.0.0" and
        # "192.0.0.0" are their base
        # addresses, "169.254.0.0/16",
        # "198.18.0.0/15", "100.64.0.0/10"
        # and "192.0.0.0/24" the whole
        # spaces, the half and wider
        # spellings the same spans again,
        # the range spellings the whole and
        # half spans and the numeric
        # spellings of their bases the same
        # addresses again, yet none read as
        # unspecified or as a /1 in the
        # IPv4 space, so each passed as one
        # scoped target. A host-scoped
        # address, range or network, an
        # ordinary address outside them,
        # and a query, path or userinfo
        # value naming the same span, stay
        # scoped.
        for target in (
            "169.254.0.0",
            "169.254.0.0/16",
            "169.254.0.0/15",
            "169.254.128.0/17",
            "169.254.0.0-169.254.255.255",
            "169.254.128.0-169.254.255.255",
            "0xa9fe0000",
            "0xa9fe0000/16",
            "0xa9fe8000/17",
            "0xa9fe0000-0xa9feffff",
            "198.18.0.0",
            "198.18.0.0/15",
            "198.18.0.0/14",
            "198.19.0.0/16",
            "198.18.0.0-198.19.255.255",
            "198.19.0.0-198.19.255.255",
            "0xc6120000",
            "0xc6120000/15",
            "0xc6130000/16",
            "0xc6120000-0xc613ffff",
            "100.64.0.0",
            "100.64.0.0/10",
            "100.64.0.0/9",
            "100.96.0.0/11",
            "100.64.0.0-100.127.255.255",
            "100.96.0.0-100.127.255.255",
            "0x64400000",
            "0x64400000/10",
            "0x64600000/11",
            "0x64400000-0x647fffff",
            "192.0.0.0",
            "192.0.0.0/24",
            "192.0.0.0/23",
            "192.0.0.128/25",
            "192.0.0.0-192.0.0.255",
            "192.0.0.128-192.0.0.255",
            "0xc0000000",
            "0xc0000000/24",
            "0xc0000080/25",
            "0xc0000000-0xc00000ff",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "169.254.0.1",
            "169.254.1.0/24",
            "169.254.0.1-169.254.0.255",
            "0xa9fe0001",
            "169.253.0.0",
            "169.255.0.0",
            "198.18.0.1",
            "198.18.1.0/24",
            "198.18.0.1-198.18.0.255",
            "0xc6120001",
            "198.17.0.0",
            "198.20.0.0",
            "100.64.0.1",
            "100.65.0.0/24",
            "100.64.0.1-100.64.0.255",
            "0x64400001",
            "100.63.0.0",
            "100.128.0.0",
            "192.0.0.1",
            "192.0.0.192/26",
            "192.0.0.1-192.0.0.100",
            "0xc0000001",
            "192.0.1.0",
            "191.255.255.0",
            "10.0.0.0/8",
            "example.com",
            "*.example.com",
            "example.com?next=169.254.0.0/16",
            "example.com/198.18.0.0/15",
            "https://100.64.0.0@example.com/",
            "example.com?next=192.0.0.0/24",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))

    def test_documentation_prefixes_do_not_narrow_a_broad_target(self):
        # The documentation prefixes are
        # set aside for documentation
        # examples and hold no owned host,
        # so "192.0.2.0", "198.51.100.0"
        # and "203.0.113.0" are their base
        # addresses, "192.0.2.0/24",
        # "198.51.100.0/24" and
        # "203.0.113.0/24" the whole
        # spaces, the half and wider
        # spellings the same spans again,
        # the range spellings the whole and
        # half spans and the numeric
        # spellings of their bases the same
        # addresses again, yet none read as
        # unspecified or as a /1 in the
        # IPv4 space, so each passed as one
        # scoped target. A host-scoped
        # address, range or network, an
        # ordinary address outside them,
        # and a query, path or userinfo
        # value naming the same span, stay
        # scoped.
        for target in (
            "192.0.2.0",
            "192.0.2.0/24",
            "192.0.2.0/23",
            "192.0.2.128/25",
            "192.0.2.0-192.0.2.255",
            "192.0.2.128-192.0.2.255",
            "0xc0000200",
            "0xc0000200/24",
            "0xc0000280/25",
            "0xc0000200-0xc00002ff",
            "198.51.100.0",
            "198.51.100.0/24",
            "198.51.100.0/23",
            "198.51.100.128/25",
            "198.51.100.0-198.51.100.255",
            "198.51.100.128-198.51.100.255",
            "0xc6336400",
            "0xc6336400/24",
            "0xc6336480/25",
            "0xc6336400-0xc63364ff",
            "203.0.113.0",
            "203.0.113.0/24",
            "203.0.113.0/23",
            "203.0.113.128/25",
            "203.0.113.0-203.0.113.255",
            "203.0.113.128-203.0.113.255",
            "0xcb007100",
            "0xcb007100/24",
            "0xcb007180/25",
            "0xcb007100-0xcb0071ff",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "192.0.2.1",
            "192.0.2.192/26",
            "192.0.2.1-192.0.2.100",
            "0xc0000201",
            "192.0.1.0",
            "192.0.3.0",
            "198.51.100.1",
            "198.51.100.192/26",
            "198.51.100.1-198.51.100.100",
            "0xc6336401",
            "198.51.99.0",
            "198.51.101.0",
            "203.0.113.1",
            "203.0.113.192/26",
            "203.0.113.1-203.0.113.100",
            "0xcb007101",
            "203.0.112.0",
            "203.0.114.0",
            "10.0.0.0/8",
            "example.com",
            "*.example.com",
            "example.com?next=192.0.2.0/24",
            "example.com/198.51.100.0/24",
            "https://203.0.113.0@example.com/",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))

    def test_anycast_service_prefixes_do_not_narrow_a_broad_target(self):
        # The anycast-service prefixes are
        # set aside for shared anycast
        # service and hold no owned host,
        # so "192.31.196.0", "192.52.193.0"
        # and "192.175.48.0" are their base
        # addresses, "192.31.196.0/24",
        # "192.52.193.0/24" and
        # "192.175.48.0/24" the whole
        # spaces, the half and wider
        # spellings the same spans again,
        # the range spellings the whole and
        # half spans and the numeric
        # spellings of their bases the same
        # addresses again, yet none read as
        # unspecified or as a /1 in the
        # IPv4 space, so each passed as one
        # scoped target. A host-scoped
        # address, range or network, an
        # ordinary address outside them,
        # and a query, path or userinfo
        # value naming the same span, stay
        # scoped.
        for target in (
            "192.31.196.0",
            "192.31.196.0/24",
            "192.31.196.0/23",
            "192.31.196.128/25",
            "192.31.196.0-192.31.196.255",
            "192.31.196.128-192.31.196.255",
            "0xc01fc400",
            "0xc01fc400/24",
            "0xc01fc480/25",
            "0xc01fc400-0xc01fc4ff",
            "192.52.193.0",
            "192.52.193.0/24",
            "192.52.193.0/23",
            "192.52.193.128/25",
            "192.52.193.0-192.52.193.255",
            "192.52.193.128-192.52.193.255",
            "0xc034c100",
            "0xc034c100/24",
            "0xc034c180/25",
            "0xc034c100-0xc034c1ff",
            "192.175.48.0",
            "192.175.48.0/24",
            "192.175.48.0/23",
            "192.175.48.128/25",
            "192.175.48.0-192.175.48.255",
            "192.175.48.128-192.175.48.255",
            "0xc0af3000",
            "0xc0af3000/24",
            "0xc0af3080/25",
            "0xc0af3000-0xc0af30ff",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "192.31.196.1",
            "192.31.196.192/26",
            "192.31.196.1-192.31.196.100",
            "0xc01fc401",
            "192.31.195.0",
            "192.31.197.0",
            "192.52.193.1",
            "192.52.193.192/26",
            "192.52.193.1-192.52.193.100",
            "0xc034c101",
            "192.52.192.0",
            "192.52.194.0",
            "192.175.48.1",
            "192.175.48.192/26",
            "192.175.48.1-192.175.48.100",
            "0xc0af3001",
            "192.175.47.0",
            "192.175.49.0",
            "10.0.0.0/8",
            "example.com",
            "*.example.com",
            "example.com?next=192.31.196.0/24",
            "example.com/192.52.193.0/24",
            "https://192.175.48.0@example.com/",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))

    def test_deprecated_relay_and_multicast_relay_prefixes_do_not_narrow_a_broad_target(self):
        # The deprecated-relay prefix, the
        # multicast-relay prefix and the
        # direct-delegation name-service
        # prefix are set aside for those
        # uses and hold no owned host, so
        # "192.88.99.0", "2001:3::" and
        # "2620:4f:8000::" are their base
        # addresses, "192.88.99.0/24",
        # "2001:3::/32" and
        # "2620:4f:8000::/48" the whole
        # spaces, the half and wider
        # spellings the same spans again,
        # the range spellings the whole and
        # half spans and the numeric
        # spellings of the deprecated-relay
        # base the same address again, yet
        # none read as unspecified or as a
        # /1 in its address space, so each
        # passed as one scoped target. A
        # host-scoped address, range or
        # network, an ordinary address
        # outside them (including the
        # unregistered neighbouring
        # spellings), a mapped host address,
        # and a query, path or userinfo
        # value naming the same span, stay
        # scoped.
        for target in (
            "192.88.99.0",
            "192.88.99.0/24",
            "192.88.99.0/23",
            "192.88.99.128/25",
            "192.88.99.0-192.88.99.255",
            "192.88.99.128-192.88.99.255",
            "0xc0586300",
            "0xc0586300/24",
            "0xc0586380/25",
            "0xc0586300-0xc05863ff",
            "2001:3::",
            "2001:3:0:0:0:0:0:0",
            "[2001:3::]",
            "2001:3::/32",
            "2001:3::/31",
            "2001:3:8000::/33",
            "2001:3::-2001:3:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:3:8000::-2001:3:ffff:ffff:ffff:ffff:ffff:ffff",
            "2620:4f:8000::",
            "2620:4f:8000:0:0:0:0:0",
            "[2620:4f:8000::]",
            "2620:4f:8000::/48",
            "2620:4f:8000::/47",
            "2620:4f:8000:8000::/49",
            "2620:4f:8000::-2620:4f:8000:ffff:ffff:ffff:ffff:ffff",
            "2620:4f:8000:8000::-2620:4f:8000:ffff:ffff:ffff:ffff:ffff",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "192.88.99.192/26",
            "192.88.99.1-192.88.99.100",
            "192.88.98.0",
            "192.88.100.0",
            "192.12.109.0",
            "192.12.109.0/24",
            "2001:3::1",
            "2001:3:1::/64",
            "2001:3::1-2001:3::ff",
            "2001:4::",
            "2001:1::/48",
            "2620:4f:8000::1",
            "2620:4f:8000:1::/64",
            "2620:4f:8000::1-2620:4f:8000::ff",
            "2620:4f:8001::",
            "2620:4f:7fff::",
            "2001:4860::8888",
            "10.0.0.0/8",
            "example.com",
            "*.example.com",
            "example.com?next=192.88.99.0/24",
            "example.com/2001:3::/32",
            "https://192.88.99.0@example.com/",
            "https://2001:3::@example.com/",
            "example.com?next=2620:4f:8000::/48",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))

    def test_protocol_pool_entity_tag_and_dummy_prefixes_do_not_narrow_a_broad_target(self):
        # The protocol-assignment pool, the
        # entity-tag prefix and the dummy
        # prefix are set aside for those uses
        # and hold no owned host, so
        # "2001::", "2001:30::" and
        # "100:0:0:1::" are their base
        # addresses, "2001::/23",
        # "2001:30::/28" and
        # "100:0:0:1::/64" the whole spaces,
        # the half and wider spellings the
        # same spans again and the range
        # spellings the whole and half
        # spans, yet none read as unspecified
        # or as a /1 in the IPv6 space, so
        # each passed as one scoped target.
        # A host-scoped address, range or
        # network, an ordinary address
        # outside them, and a query, path or
        # userinfo value naming the same
        # span, stay scoped.
        for target in (
            "2001::",
            "2001:0:0:0:0:0:0:0",
            "[2001::]",
            "2001::/23",
            "2001::/22",
            "2001:100::/24",
            "2001::-2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:100::-2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:30::",
            "2001:30:0:0:0:0:0:0",
            "[2001:30::]",
            "2001:30::/28",
            "2001:30::/27",
            "2001:38::/29",
            "2001:30::-2001:3f:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:38::-2001:3f:ffff:ffff:ffff:ffff:ffff:ffff",
            "100:0:0:1::",
            "100:0:0:1:0:0:0:0",
            "[100:0:0:1::]",
            "100:0:0:1::/64",
            "100:0:0:1::/63",
            "100:0:0:1:8000::/65",
            "100:0:0:1::-100:0:0:1:ffff:ffff:ffff:ffff",
            "100:0:0:1:8000::-100:0:0:1:ffff:ffff:ffff:ffff",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "2001:1::/48",
            "2001:1::1-2001:1::ff",
            "2001:4::",
            "2001:200::",
            "2001:30::1",
            "2001:30:0:1::/64",
            "2001:30::1-2001:30::ff",
            "2001:40::",
            "100:0:0:1::1",
            "100:0:0:1:1::/80",
            "100:0:0:1::1-100:0:0:1::ff",
            "100:0:0:2::",
            "2001:4860::8888",
            "example.com",
            "example.com?next=2001::/23",
            "example.com/2001:30::/28",
            "https://100:0:0:1::@example.com/",
            "example.com?next=100:0:0:1::/64",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))

    def test_withdrawn_identifier_and_this_network_prefixes_do_not_narrow_a_broad_target(self):
        # The withdrawn host-identifier
        # prefix sits inside the
        # protocol-assignment pool yet is no
        # named exception to it, and the
        # this-network prefix is set aside
        # the same way, so "2001:10::" and
        # "0.0.0.0" are their base
        # addresses, "2001:10::/28" and
        # "0.0.0.0/8" the whole spaces, the
        # half and wider spellings the same
        # spans again and the range and
        # numeric spellings the whole and
        # half spans, yet none read as
        # unspecified or as a /1, so each
        # passed as one scoped target. A
        # host-scoped address, range or
        # network, an ordinary address
        # outside them, the unverified
        # "3ffe::/16" space, which no local
        # record sets aside, and a query,
        # path or userinfo value naming the
        # same span, stay scoped.
        for target in (
            "2001:10::",
            "2001:10:0:0:0:0:0:0",
            "[2001:10::]",
            "https://[2001:10::]/x",
            "2001:10::/28",
            "2001:10::/27",
            "2001:18::/29",
            "2001:10::-2001:1f:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:18::-2001:1f:ffff:ffff:ffff:ffff:ffff:ffff",
            "0.0.0.0",
            "0.0.0.0/8",
            "0.0.0.0/7",
            "0.128.0.0/9",
            "0.128.0.0/9?x=1",
            "0.0.0.0-0.255.255.255",
            "0.128.0.0-0.255.255.255",
            "0x00000000",
            "0x00800000/9",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "2001:10::1",
            "2001:10:0:1::/64",
            "2001:10::1-2001:10::ff",
            "2001:40::",
            "2001:4860::8888",
            "3ffe::",
            "3ffe::/16",
            "3ffe:8000::/17",
            "3ffe::1",
            "3ffe:0:1::/64",
            "3ffe::-3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "0.0.0.1",
            "0.0.1.0/24",
            "0.0.0.1-0.0.0.255",
            "0x00000001",
            "10.0.0.0/8",
            "127.0.0.1",
            "127.0.0.0/8",
            "example.com",
            "example.com?next=2001:10::/28",
            "example.com/0.128.0.0/9",
            "https://2001:10::@example.com/",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))

    def test_anycast_discovery_and_broadcast_addresses_do_not_narrow_a_broad_target(self):
        # Single addresses set aside with a
        # protocol role of their own name no
        # owned host: the dummy, port-control
        # anycast, traversal anycast and
        # name-service discovery addresses
        # inside the protocol-assignment
        # prefix, the port-control and
        # traversal anycast addresses inside
        # the protocol-assignment pool and
        # the limited broadcast naming every
        # host on the link, in address,
        # network, range, numeric and mapped
        # spellings, yet each passed as one
        # scoped target. A wider network or
        # range that merely contains an
        # anycast or discovery address among
        # ordinary addresses, an owned subnet,
        # the loopback block, which names
        # the owner's own host, and a query,
        # path or userinfo value naming the
        # same span stay scoped.
        for target in (
            "192.0.0.8",
            "192.0.0.9",
            "192.0.0.10",
            "192.0.0.170",
            "192.0.0.171",
            "192.0.0.170/31",
            "192.0.0.170-192.0.0.171",
            "2001:1::1",
            "2001:1::2",
            "2001:1::1-2001:1::2",
            "[2001:1::1]",
            "https://[2001:1::2]/x",
            "255.255.255.255",
            "255.255.255.254/31",
            "255.255.255.0/24",
            "255.255.255.254-255.255.255.255",
            "0xffffffff",
            "4294967295",
            "0xc00000aa",
            "0xc00000aa/31",
            "0xfffffffe/31",
            "::ffff:255.255.255.255",
            "::ffff:192.0.0.170",
            "::ffff:192.0.0.170-::ffff:192.0.0.171",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "127.0.0.0",
            "127.0.0.0/8",
            "127.128.0.0/9",
            "127.0.0.1",
            "127.0.0.53",
            "::1",
            "2001:1::/48",
            "2001:1::1-2001:1::ff",
            "2001:1::3",
            "192.0.0.1",
            "192.0.0.192/26",
            "192.0.0.168/29",
            "192.0.0.169-192.0.0.171",
            "255.255.255.254",
            "10.0.0.255",
            "10.0.0.0/24",
            "10.0.0.1-10.0.0.255",
            "::ffff:10.0.0.1",
            "0x7f000001",
            "2001:4860::8888",
            "example.com?next=255.255.255.255",
            "example.com/192.0.0.170/31",
            "https://2001:1::1@example.com/",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))

    def test_embedded_anycast_and_broadcast_do_not_narrow_a_broad_target(self):
        # The NAT64, 6to4 and Teredo prefixes
        # embed an IPv4 address in a fixed
        # field, so an embedded dummy, anycast
        # or discovery address and the embedded
        # limited broadcast name that same
        # protocol-role address, in address,
        # network and range spellings, yet
        # each passed as one scoped target. A
        # wider network or range that merely
        # contains an embedded anycast or
        # discovery address among ordinary
        # addresses, an owned embedded address
        # or network, the embedded loopback,
        # which names the owner's own host,
        # and a query, path or userinfo value
        # naming the same span stay scoped.
        for target in (
            "64:ff9b::c000:aa",
            "64:ff9b::c000:ab",
            "64:ff9b::c000:aa/127",
            "64:ff9b::c000:8",
            "64:ff9b::c000:9",
            "64:ff9b::c000:a",
            "64:ff9b::ffff:ffff",
            "64:ff9b::ffff:fffe/127",
            "64:ff9b::ffff:ff00/120",
            "64:ff9b::c000:aa-64:ff9b::c000:ab",
            "64:ff9b::ffff:fffe-64:ff9b::ffff:ffff",
            "[64:ff9b::c000:aa]",
            "https://[64:ff9b::ffff:ffff]/x",
            "64:ff9b:1:c000:aa::",
            "64:ff9b:1:ffff:ffff::",
            "64:ff9b:1:c000:aa::-64:ff9b:1:c000:ab::",
            "64:ff9b:1:c000:aa::/79",
            "2002:c000:aa::",
            "2002:c000:ab::",
            "2002:c000:aa::/47",
            "2002:ffff:ffff::",
            "2002:ffff:fffe::/47",
            "2002:c000:aa::-2002:c000:ab::",
            "2002:ffff:fffe::-2002:ffff:ffff::",
            "2002:c000:8::",
            "2001:0:c000:aa::",
            "2001:0:c000:ab::",
            "2001:0:ffff:ffff::",
            "2001:0:c000:aa::-2001:0:c000:ab::",
            "2001:0:c000:aa::/63",
            "2001:0:ffff:fffe::/63",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "64:ff9b::a00:1",
            "64:ff9b::a00:0/104",
            "64:ff9b::7f00:1",
            "64:ff9b::7f00:0/104",
            "64:ff9b::c000:a9-64:ff9b::c000:ab",
            "64:ff9b::c000:a8/125",
            "64:ff9b::ffff:fffe",
            "64:ff9b:1:a00:1::",
            "64:ff9b:1:7f00:1::",
            "64:ff9b:1:c000:a8::/77",
            "2002:a00:1::",
            "2002:7f00:1::",
            "2002:c000:a9::-2002:c000:ab::",
            "2002:c000:a8::/45",
            "2002:ffff:fffe::",
            "2001:0:a00:1:0:ffff:f5ff:fffd",
            "2001:0:7f00:1:0:ffff:f5ff:fffd",
            "2001:0:c000:a9:0:ffff:f5ff:fffd-2001:0:c000:ab:0:ffff:f5ff:fffd",
            "2001:0:c000:a8::/61",
            "2001:4860::8888",
            "127.0.0.1",
            "::1",
            "example.com?next=64:ff9b::c000:aa",
            "example.com/2002:c000:aa::",
            "https://2002:c000:aa::@example.com/",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))


    def test_translated_compatible_and_teredo_client_do_not_narrow_a_broad_target(self):
        # The IPv4-translated and deprecated
        # IPv4-compatible prefixes embed an
        # IPv4 address in their last 32 bits,
        # and a Teredo address embeds its
        # client external address obfuscated
        # in its last 32 bits, so an embedded
        # dummy, anycast or discovery address
        # and the embedded limited broadcast
        # name that same protocol-role
        # address in address, network and
        # range spellings, yet each passed as
        # one scoped target. A wider network
        # or range that merely contains an
        # embedded anycast or discovery
        # address among ordinary addresses,
        # an owned embedded address or
        # network, the embedded loopback and
        # a query, path or userinfo value
        # naming the same span stay scoped.
        for target in (
            "::ffff:0:c000:aa",
            "::ffff:0:c000:ab",
            "::ffff:0:c000:aa/127",
            "::ffff:0:c000:8",
            "::ffff:0:c000:9",
            "::ffff:0:c000:a",
            "::ffff:0:ffff:ffff",
            "::ffff:0:ffff:fffe/127",
            "::ffff:0:ffff:ff00/120",
            "::ffff:0:c000:aa-::ffff:0:c000:ab",
            "::ffff:0:ffff:fffe-::ffff:0:ffff:ffff",
            "[::ffff:0:c000:aa]",
            "https://[::ffff:0:ffff:ffff]/x",
            "::c000:aa",
            "::c000:ab",
            "::c000:aa/127",
            "::c000:8",
            "::c000:9",
            "::c000:a",
            "::192.0.0.170",
            "::ffff:ffff",
            "::ffff:fffe/127",
            "::ffff:ff00/120",
            "::c000:aa-::c000:ab",
            "::ffff:fffe-::ffff:ffff",
            "2001:0:a00:1:0:ffff:3fff:ff55",
            "2001:0:a00:1:0:ffff:3fff:ff54",
            "2001:0:a00:1:0:ffff:3fff:ff54/127",
            "2001:0:a00:1:0:ffff:3fff:fff7",
            "2001:0:a00:1:0:ffff:3fff:fff6",
            "2001:0:a00:1:0:ffff:3fff:fff5",
            "2001:0:a00:1:0:ffff::",
            "2001:0:a00:1:0:ffff::/120",
            "2001:0:a00:1:0:ffff:3fff:ff54-2001:0:a00:1:0:ffff:3fff:ff55",
            "2001:0:a00:1:0:ffff:0:1-2001:0:a00:1:0:ffff::",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "::ffff:0:a00:1",
            "::ffff:0:a00:0/104",
            "::ffff:0:7f00:1",
            "::ffff:0:c000:a9-::ffff:0:c000:ab",
            "::ffff:0:c000:a8/125",
            "::ffff:0:c000:aa/125",
            "::ffff:0:ffff:fffe",
            "::a00:1",
            "::a00:0/104",
            "::1",
            "::c000:a9-::c000:ab",
            "::c000:a8/125",
            "::c000:aa/125",
            "::ffff:fffe",
            "2001:0:a00:1:0:ffff:f5ff:fffd",
            "2001:0:a00:1:0:ffff:f5ff:0/104",
            "2001:0:a00:1:0:ffff:80ff:fffe",
            "2001:0:a00:1:0:ffff:3fff:ff56-2001:0:a00:1:0:ffff:3fff:ff54",
            "2001:0:a00:1:0:ffff:3fff:ff50/125",
            "2001:0:a00:1:0:ffff:3fff:ff55/125",
            "2001:0:a00:1:0:ffff:0:1",
            "127.0.0.1",
            "example.com?next=::ffff:0:c000:aa",
            "example.com/::c000:aa",
            "https://2001:0:a00:1:0:ffff:3fff:ff55@example.com/",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))

    def test_isatap_embedded_do_not_narrow_a_broad_target(self):
        # An ISATAP interface identifier
        # ("0000:5efe:" plus an IPv4 address)
        # embeds that address in its last 32
        # bits under any subnet prefix, so an
        # embedded dummy, anycast or
        # discovery address, the embedded
        # limited broadcast, the unspecified
        # embedded address and a whole or
        # half embedded space name that same
        # protocol-role span in address,
        # network and range spellings, yet
        # each passed as one scoped target.
        # A wider network or range that
        # merely contains an embedded
        # anycast or discovery address among
        # ordinary addresses, an owned
        # embedded address or network, the
        # embedded loopback, a non-ISATAP
        # identifier beside it and a query,
        # path or userinfo value naming the
        # same span stay scoped. A bare
        # subnet-router form names no subnet
        # boundary without a prefix length,
        # so an ordinary "::" address stays
        # scoped; only a special-prefix base
        # is broad.
        for target in (
            "2001:4860:1234:5678:0:5efe:c000:aa",
            "2001:4860:1234:5678::5efe:c000:ab",
            "2001:4860:1234:5678:0:5efe:192.0.0.170",
            "2001:4860:1234:5678:0:5efe:c000:aa/127",
            "2001:4860:1234:5678:0:5efe:c000:8",
            "2001:4860:1234:5678:0:5efe:c000:9",
            "2001:4860:1234:5678:0:5efe:c000:a",
            "2001:4860:1234:5678:0:5efe:ffff:ffff",
            "2001:4860:1234:5678:0:5efe:ffff:fffe/127",
            "2001:4860:1234:5678:0:5efe:ffff:ff00/120",
            "2001:4860:1234:5678:0:5efe:c000:aa-2001:4860:1234:5678:0:5efe:c000:ab",
            "2001:4860:1234:5678:0:5efe:ffff:fffe-2001:4860:1234:5678:0:5efe:ffff:ffff",
            "fe80::5efe:c000:aa",
            "fd12:3456::5efe:ffff:ffff",
            "::5efe:c000:aa",
            "2001:4860:1234:5678:0:5efe:0:0",
            "2001:4860:1234:5678:0:5efe:0:0/96",
            "2001:4860:1234:5678:0:5efe:0:0/97",
            "2001:4860:1234:5678:0:5efe:8000:0/97",
            "2001:4860:1234:5678:0:5efe:0:0-2001:4860:1234:5678:0:5efe:ffff:ffff",
            "2001:4860:1234:5678:0:5efe:0:0-2001:4860:1234:5678:0:5efe:7fff:ffff",
            "2001:4860:1234:5678:0:5efe:8000:0-2001:4860:1234:5678:0:5efe:ffff:ffff",
            "[2001:4860:1234:5678:0:5efe:c000:aa]",
            "https://[2001:4860:1234:5678:0:5efe:ffff:ffff]/x",
            "fe80::",
            "fc00::",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "2001:4860:1234:5678:0:5efe:a00:1",
            "2001:4860:1234:5678:0:5efe:a00:0/104",
            "2001:4860:1234:5678:0:5efe:7f00:1",
            "2001:4860:1234:5678:0:5efe:ffff:fffe",
            "2001:4860:1234:5678:0:5efe:c000:a9-2001:4860:1234:5678:0:5efe:c000:ab",
            "2001:4860:1234:5678:0:5efe:c000:a8/125",
            "2001:4860:1234:5678:0:5efe:c000:aa/125",
            "2001:4860:1234:5678::/64",
            "2001:4860:1234:5678:1:5efe:c000:aa",
            "2001:4860:1234:5678:0:5eff:c000:aa",
            "2001:4860:1234:5678::",
            "2001:4860::",
            "2001:db8:1::",
            "fd12:3456::",
            "2001:40::",
            "64:ff9b:2::",
            "example.com?next=2001:4860:1234:5678:0:5efe:c000:aa",
            "example.com/2001:4860:1234:5678:0:5efe:c000:aa",
            "https://2001:4860:1234:5678:0:5efe:c000:aa@example.com/",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))

    def test_reserved_subnet_anycast_do_not_narrow_a_broad_target(self):
        # The highest 128 interface
        # identifiers ("fdff:ffff:ffff:ff80"
        # through "fdff:ffff:ffff:ffff") are
        # reserved subnet anycast
        # identifiers under any subnet
        # prefix, so each names an anycast
        # service on the subnet, not an
        # owned unicast host, in address,
        # network and range spellings, yet
        # each passed as one scoped target.
        # Unlike a bare subnet-router form,
        # whose all-zero identifier also
        # spells an ordinary "::" address
        # and names no subnet boundary
        # without a prefix length, this
        # identifier is reserved for the
        # anycast role alone. A wider
        # network or range merely
        # containing a reserved identifier
        # among ordinary addresses, a range
        # crossing into another subnet, the
        # identifier just below the
        # reserved span, an ordinary host
        # identifier and a query, path or
        # userinfo value naming the same
        # span stay scoped.
        for target in (
            "2001:4860:1234:5678:fdff:ffff:ffff:ff80",
            "2001:4860:1234:5678:fdff:ffff:ffff:ffff",
            "2001:4860:1234:5678:fdff:ffff:ffff:fffe",
            "2001:4860:1234:5678:fdff:ffff:ffff:ff80/121",
            "2001:4860:1234:5678:fdff:ffff:ffff:ff80/122",
            "2001:4860:1234:5678:fdff:ffff:ffff:ffc0/122",
            "2001:4860:1234:5678:fdff:ffff:ffff:fffe/127",
            "2001:4860:1234:5678:fdff:ffff:ffff:ff80-2001:4860:1234:5678:fdff:ffff:ffff:ffff",
            "fe80::fdff:ffff:ffff:ff80",
            "fd12:3456::fdff:ffff:ffff:ffff",
            "[2001:4860:1234:5678:fdff:ffff:ffff:ff80]",
            "https://[2001:4860:1234:5678:fdff:ffff:ffff:ff80]/x",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "2001:4860:1234:5678:fdff:ffff:ffff:ff7f",
            "2001:4860:1234:5678:fdff:ffff:ffff:ff00/120",
            "2001:4860:1234:5678::/64",
            "2001:4860:1234:5678::1",
            "2001:4860:1234:5678::",
            "2001:4860:1234:5678:fdff:ffff:ffff:ff7f-2001:4860:1234:5678:fdff:ffff:ffff:ff81",
            "2001:4860:1234:5678:fdff:ffff:ffff:ff80-2001:4860:1234:5679:fdff:ffff:ffff:ffff",
            "example.com?next=2001:4860:1234:5678:fdff:ffff:ffff:ff80",
            "example.com/2001:4860:1234:5678:fdff:ffff:ffff:ff80",
            "https://2001:4860:1234:5678:fdff:ffff:ffff:ff80@example.com/",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))

    def test_deprecated_relay_anycast_host_do_not_narrow_a_broad_target(self):
        # "192.88.99.1" is the deprecated
        # relay anycast host: its prefix is
        # set aside as deprecated relay
        # anycast and must not be
        # reassigned, so it names that
        # relay service, not an owned
        # unicast host, in address,
        # network, range, numeric, mapped
        # and URL spellings, yet each
        # passed as one scoped target. A
        # neighbouring host-scoped address
        # or network, a range merely
        # containing the relay host among
        # ordinary addresses, the loopback
        # and an owned host, and a query,
        # path or userinfo value naming
        # the same host stay scoped.
        for target in (
            "192.88.99.1",
            "192.88.99.1/32",
            "192.88.99.1-192.88.99.1",
            "0xc0586301",
            "::ffff:192.88.99.1",
            "https://192.88.99.1/",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertTrue(
                any("overly broad" in problem for problem in rec.validate()),
                repr(target),
            )
        for target in (
            "192.88.99.2",
            "192.88.99.192/26",
            "192.88.99.1-192.88.99.100",
            "192.88.99.1-192.88.99.2",
            "127.0.0.1",
            "10.0.0.1",
            "example.com?next=192.88.99.1",
            "example.com/192.88.99.1",
            "https://192.88.99.1@example.com/",
        ):
            rec = AuthorizationRecord(
                scope_name="lab", owner="me", targets=[target], authorized=True
            )
            self.assertEqual(rec.validate(), [], repr(target))

    def test_non_string_notes_are_flagged(self):
        rec = AuthorizationRecord(
            scope_name="lab",
            owner="me",
            targets=["example.com"],
            authorized=True,
            notes=["lab only"],
        )
        self.assertIn("notes must be a string", rec.validate())


if __name__ == "__main__":
    unittest.main()
