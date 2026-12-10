import base64
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gravion_hacker.cookies import audit_cookies
from gravion_hacker.cors import audit_cors
from gravion_hacker.findings import Finding, cvss_style_score, severity_counts
from gravion_hacker.headers import audit_headers, parse_headers
from gravion_hacker.jwt_audit import audit_jwt
from gravion_hacker.manifests import audit_manifest
from gravion_hacker.password_policy import audit_password_policy, password_strength_hint
from gravion_hacker.secrets import redact, scan_secrets
from gravion_hacker.source_audit import audit_source
from gravion_hacker.tls_dns import audit_dns_snapshot, audit_tls_snapshot


def make_jwt(header: dict, payload: dict) -> str:
    def enc(data: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")

    return f"{enc(header)}.{enc(payload)}.syntheticsignature"


class HeadersCookiesCorsTests(unittest.TestCase):
    def test_parse_headers(self):
        self.assertEqual(parse_headers("X-Test: 1\nServer: demo")["x-test"], "1")

    def test_missing_headers_flagged(self):
        titles = [f.title for f in audit_headers("Server: Demo/1.0")]
        self.assertIn("Missing strict-transport-security header", titles)
        self.assertIn("Missing clickjacking protection", titles)

    def test_empty_security_header_values_flagged(self):
        # A required header sent with an empty value is
        # ignored by browsers, so the header name alone
        # must not read as protection; an empty
        # X-Frame-Options value likewise restricts
        # nothing.
        strong = (
            "Strict-Transport-Security: max-age=31536000; includeSubDomains\n"
            "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; "
            "base-uri 'self'; form-action 'self'\n"
            "X-Content-Type-Options: nosniff\n"
            "Referrer-Policy: strict-origin-when-cross-origin\n"
            "Permissions-Policy: camera=()\n"
        )
        self.assertEqual([f.title for f in audit_headers(strong)], [])
        empty_hsts = [f.title for f in audit_headers(
            strong.replace("max-age=31536000; includeSubDomains", "")
        )]
        self.assertIn("Missing strict-transport-security header", empty_hsts)
        empty_csp = [f.title for f in audit_headers(
            strong.replace(
                "default-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
                "",
            )
            + "X-Frame-Options: DENY\n"
        )]
        self.assertIn("Missing content-security-policy header", empty_csp)
        empty_xfo = [f.title for f in audit_headers(
            strong.replace("frame-ancestors 'none'; ", "") + "X-Frame-Options:\n"
        )]
        self.assertIn("Missing clickjacking protection", empty_xfo)

    def test_parse_headers_keeps_repeated_values(self):
        headers = parse_headers(
            "Content-Security-Policy: default-src 'self'\n"
            "Content-Security-Policy: script-src 'unsafe-inline'\n"
            "X-Test: one\n"
            " two"
        )
        self.assertIn("unsafe-inline", headers["content-security-policy"])
        self.assertEqual(headers["x-test"], "one two")
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: default-src 'self'\n"
            "Content-Security-Policy: script-src 'unsafe-inline'"
        )]
        self.assertIn("CSP allows unsafe-inline", titles)

    def test_parse_headers_empty_first_value_does_not_corrupt_repeat(self):
        # An empty first header line followed by a real
        # repeated value must parse as the real value,
        # not as ", <value>": the stray comma would
        # hide the CSP directives from the audit.
        headers = parse_headers(
            "Content-Security-Policy:\n"
            "Content-Security-Policy: default-src 'self'"
        )
        self.assertEqual(headers["content-security-policy"], "default-src 'self'")
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy:\n"
            "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; "
            "base-uri 'self'; form-action 'self'\n"
            "Strict-Transport-Security: max-age=31536000; includeSubDomains\n"
            "X-Content-Type-Options: nosniff\n"
            "Referrer-Policy: strict-origin-when-cross-origin\n"
            "Permissions-Policy: camera=()\n"
        )]
        self.assertEqual(titles, [])

    def test_weak_hsts_and_xcto_flagged(self):
        titles = [f.title for f in audit_headers(
            "Strict-Transport-Security: max-age=300\nX-Content-Type-Options: sniff"
        )]
        self.assertIn("HSTS max-age is missing or under one year", titles)
        self.assertIn("X-Content-Type-Options is not nosniff", titles)
        strong = [f.title for f in audit_headers(
            "Strict-Transport-Security: max-age=63072000; includeSubDomains\n"
            "X-Content-Type-Options: nosniff"
        )]
        self.assertNotIn("HSTS max-age is missing or under one year", strong)
        self.assertNotIn("X-Content-Type-Options is not nosniff", strong)

    def test_hsts_spaced_max_age_and_include_subdomains(self):
        # A spaced "max-age = 31536000" is a valid long
        # max-age, not a missing one; a long max-age without
        # includeSubDomains still leaves subdomains uncovered.
        spaced = [f.title for f in audit_headers(
            "Strict-Transport-Security: max-age = 31536000; includeSubDomains"
        )]
        self.assertNotIn("HSTS max-age is missing or under one year", spaced)
        self.assertNotIn("HSTS includeSubDomains is missing", spaced)
        no_sub = [f.title for f in audit_headers(
            "Strict-Transport-Security: max-age=63072000"
        )]
        self.assertNotIn("HSTS max-age is missing or under one year", no_sub)
        self.assertIn("HSTS includeSubDomains is missing", no_sub)

    def test_hsts_max_age_must_be_ascii_digits(self):
        # An HSTS max-age is 1*DIGIT: digit separators, a
        # leading "+", other digit characters and a sign
        # are all ignored by browsers, so none of them
        # may read as a valid one-year lifetime. A digit
        # string too long to convert is still a lifetime
        # past one year, and a quoted digit string keeps
        # its value.
        for value in ("31_536_000", "+31536000", "٣١٥٣٦٠٠٠", "-31536000"):
            titles = [f.title for f in audit_headers(
                f"Strict-Transport-Security: max-age={value}; includeSubDomains"
            )]
            self.assertIn("HSTS max-age is missing or under one year", titles)
        huge = [f.title for f in audit_headers(
            "Strict-Transport-Security: max-age=" + "9" * 5000 + "; includeSubDomains"
        )]
        self.assertNotIn("HSTS max-age is missing or under one year", huge)
        quoted = [f.title for f in audit_headers(
            'Strict-Transport-Security: max-age="31536000"; includeSubDomains'
        )]
        self.assertNotIn("HSTS max-age is missing or under one year", quoted)

    def test_hsts_second_header_does_not_complete_first(self):
        # Browsers process only the first
        # Strict-Transport-Security header field, so
        # includeSubDomains carried by a second header
        # does not cover subdomains, and it does not
        # satisfy the preload requirements of a first
        # header that lacks it. A complete first header
        # likewise stays in force beside a later one.
        titles = [f.title for f in audit_headers(
            "Strict-Transport-Security: max-age=31536000\n"
            "Strict-Transport-Security: includeSubDomains"
        )]
        self.assertIn("HSTS includeSubDomains is missing", titles)
        preload = [f.title for f in audit_headers(
            "Strict-Transport-Security: max-age=31536000; preload\n"
            "Strict-Transport-Security: includeSubDomains"
        )]
        self.assertIn("HSTS preload requirements are not met", preload)
        first_wins = [f.title for f in audit_headers(
            "Strict-Transport-Security: max-age=31536000; includeSubDomains\n"
            "Strict-Transport-Security: max-age=0"
        )]
        self.assertNotIn("HSTS max-age is missing or under one year", first_wins)
        self.assertNotIn("HSTS includeSubDomains is missing", first_wins)

    def test_x_frame_options_value_must_restrict_framing(self):
        # Browsers ignore X-Frame-Options values other than DENY
        # or SAMEORIGIN, so ALLOWALL leaves the page frameable
        # even though the header is present.
        titles = [f.title for f in audit_headers("X-Frame-Options: ALLOWALL")]
        self.assertIn("X-Frame-Options value does not restrict framing", titles)
        titles = [f.title for f in audit_headers("X-Frame-Options: SAMEORIGIN")]
        self.assertNotIn("X-Frame-Options value does not restrict framing", titles)
        # Repeated headers arrive joined with ", " and
        # browsers judge the value set: a repeated DENY
        # restricts framing exactly like one, so the
        # joined string must not read as an ignored
        # value.
        for repeated in (
            "X-Frame-Options: DENY\nX-Frame-Options: DENY",
            "X-Frame-Options: SAMEORIGIN\nX-Frame-Options: SAMEORIGIN",
            "X-Frame-Options: DENY, SAMEORIGIN",
        ):
            titles = [f.title for f in audit_headers(repeated)]
            self.assertNotIn(
                "X-Frame-Options value does not restrict framing", titles, repeated
            )

    def test_csp_keywords_are_case_insensitive(self):
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: Script-Src 'Unsafe-Inline' 'UNSAFE-EVAL'; Frame-Ancestors 'none'"
        )]
        self.assertIn("CSP allows unsafe-inline", titles)
        self.assertIn("CSP allows unsafe-eval", titles)
        self.assertNotIn("Missing clickjacking protection", titles)

    def test_csp_unsafe_eval_scoped_to_script_sources(self):
        # 'unsafe-eval' grants eval-like execution only
        # in script sources: in style-src it is inert
        # and must not flag, while in default-src it
        # reaches scripts through the fallback.
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: style-src 'unsafe-eval'; "
            "script-src 'self'; frame-ancestors 'none'"
        )]
        self.assertNotIn("CSP allows unsafe-eval", titles)
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: default-src 'unsafe-eval'; "
            "frame-ancestors 'none'"
        )]
        self.assertIn("CSP allows unsafe-eval", titles)

    def test_csp_unsafe_hashes_and_corp_flagged(self):
        # 'unsafe-hashes' lets hashed inline handlers run
        # only in script sources; in style-src it is inert.
        # CORP cross-origin grants embedding to any origin,
        # and an unrecognised CORP value is ignored.
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: script-src 'unsafe-hashes' 'sha256-abc'; "
            "frame-ancestors 'none'"
        )]
        self.assertIn("CSP allows unsafe-hashes", titles)
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: style-src 'unsafe-hashes'; "
            "script-src 'self'; frame-ancestors 'none'"
        )]
        self.assertNotIn("CSP allows unsafe-hashes", titles)
        titles = [f.title for f in audit_headers(
            "Cross-Origin-Resource-Policy: cross-origin"
        )]
        self.assertIn("Cross-Origin-Resource-Policy allows any origin", titles)
        titles = [f.title for f in audit_headers(
            "Cross-Origin-Resource-Policy: allow-all"
        )]
        self.assertIn("Cross-Origin-Resource-Policy value is not recognised", titles)
        titles = [f.title for f in audit_headers(
            "Cross-Origin-Resource-Policy: same-origin"
        )]
        self.assertNotIn("Cross-Origin-Resource-Policy allows any origin", titles)
        self.assertNotIn("Cross-Origin-Resource-Policy value is not recognised", titles)

    def test_csp_unsafe_eval_and_hashes_in_elem_attr_sources_flagged(self):
        # Script elements follow script-src-elem and
        # inline handlers follow script-src-attr, each
        # falling back through script-src: an
        # 'unsafe-eval' carried only by script-src-elem
        # still enables eval-like execution, and an
        # 'unsafe-hashes' carried only by script-src-attr
        # still lets hashed handlers run, even when
        # script-src itself looks scoped. Scoped elem and
        # attr lists stay unflagged.
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: script-src 'self'; "
            "script-src-elem 'unsafe-eval'; frame-ancestors 'none'"
        )]
        self.assertIn("CSP allows unsafe-eval", titles)
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: script-src 'self'; "
            "script-src-attr 'unsafe-hashes' 'sha256-abc'; frame-ancestors 'none'"
        )]
        self.assertIn("CSP allows unsafe-hashes", titles)
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: script-src 'self'; "
            "script-src-elem 'unsafe-hashes'; frame-ancestors 'none'"
        )]
        self.assertIn("CSP allows unsafe-hashes", titles)
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: script-src 'self'; "
            "script-src-elem 'self'; script-src-attr 'none'; frame-ancestors 'none'"
        )]
        self.assertNotIn("CSP allows unsafe-eval", titles)
        self.assertNotIn("CSP allows unsafe-hashes", titles)

    def test_csp_unsafe_inline_scoped_to_script_and_style_sources(self):
        # 'unsafe-inline' is inert outside script and
        # style sources: in img-src it must not flag,
        # while in default-src it reaches scripts and
        # styles through the fallback, and a scoped
        # script-src-elem allowance still flags.
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: default-src 'self'; "
            "img-src 'unsafe-inline' data:; frame-ancestors 'none'"
        )]
        self.assertNotIn("CSP allows unsafe-inline", titles)
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: default-src 'unsafe-inline'; "
            "frame-ancestors 'none'"
        )]
        self.assertIn("CSP allows unsafe-inline", titles)
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: script-src 'self'; "
            "script-src-elem 'unsafe-inline'; frame-ancestors 'none'"
        )]
        self.assertIn("CSP allows unsafe-inline", titles)

    def test_technology_disclosure_headers_flagged(self):
        # X-Powered-By and the ASP.NET version headers
        # disclose the server stack even when Server is
        # clean; absent headers stay unflagged.
        titles = [f.title for f in audit_headers(
            "X-Powered-By: PHP/8.2.1\nX-AspNet-Version: 4.0.30319"
        )]
        self.assertIn("X-Powered-By header discloses technology", titles)
        self.assertIn("X-AspNet-Version header discloses technology", titles)
        titles = [f.title for f in audit_headers("Server: nginx")]
        self.assertNotIn("X-Powered-By header discloses technology", titles)
        self.assertNotIn("Server header discloses version", titles)

    def test_coop_unsafe_none_and_legacy_xss_auditor_flagged(self):
        # COOP unsafe-none opts out of isolation, and the
        # legacy X-XSS-Protection auditor enabled (1)
        # must not read as protection; the isolating
        # COOP value and a disabled auditor stay
        # unflagged.
        titles = [f.title for f in audit_headers(
            "Cross-Origin-Opener-Policy: unsafe-none\n"
            "X-XSS-Protection: 1; mode=block"
        )]
        self.assertIn("Cross-Origin-Opener-Policy does not isolate", titles)
        self.assertIn("Legacy X-XSS-Protection auditor is enabled", titles)
        titles = [f.title for f in audit_headers(
            "Cross-Origin-Opener-Policy: same-origin\n"
            "X-XSS-Protection: 0"
        )]
        self.assertNotIn("Cross-Origin-Opener-Policy does not isolate", titles)
        self.assertNotIn("Legacy X-XSS-Protection auditor is enabled", titles)

    def test_coep_unsafe_none_and_unrecognised_isolation_values_flagged(self):
        # COEP unsafe-none opts out of embedding checks,
        # and a COOP or COEP value outside the recognised
        # set is ignored by browsers, so neither must
        # read as isolation; the enforcing values, with
        # or without a report-to parameter, stay
        # unflagged.
        titles = [f.title for f in audit_headers(
            "Cross-Origin-Embedder-Policy: unsafe-none\n"
            "Cross-Origin-Opener-Policy: allow-all"
        )]
        self.assertIn("Cross-Origin-Embedder-Policy does not isolate", titles)
        self.assertIn("Cross-Origin-Opener-Policy value is not recognised", titles)
        titles = [f.title for f in audit_headers(
            "Cross-Origin-Embedder-Policy: require-corp; report-to=\"coep\"\n"
            "Cross-Origin-Opener-Policy: same-origin; report-to=\"coop\""
        )]
        self.assertNotIn("Cross-Origin-Embedder-Policy does not isolate", titles)
        self.assertNotIn("Cross-Origin-Embedder-Policy value is not recognised", titles)
        self.assertNotIn("Cross-Origin-Opener-Policy value is not recognised", titles)
        titles = [f.title for f in audit_headers(
            "Cross-Origin-Opener-Policy: unsafe-none; report-to=\"coop\""
        )]
        self.assertIn("Cross-Origin-Opener-Policy does not isolate", titles)

    def test_report_only_csp_and_unmet_preload_flagged(self):
        # A report-only policy blocks nothing, so alone it
        # must not read as an enforcing CSP; beside an
        # enforcing policy it stays unflagged. Preload
        # needs includeSubDomains and a one-year max-age;
        # a preload token without both is ignored.
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy-Report-Only: default-src 'self'"
        )]
        self.assertIn("CSP is report-only and does not block", titles)
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'\n"
            "Content-Security-Policy-Report-Only: default-src 'none'"
        )]
        self.assertNotIn("CSP is report-only and does not block", titles)
        titles = [f.title for f in audit_headers(
            "Strict-Transport-Security: max-age=31536000; preload"
        )]
        self.assertIn("HSTS preload requirements are not met", titles)
        titles = [f.title for f in audit_headers(
            "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"
        )]
        self.assertNotIn("HSTS preload requirements are not met", titles)

    def test_csp_wildcard_and_unsafe_referrer_flagged(self):
        # A bare * source allows any origin; a host pattern
        # such as *.example.com is a scoped allowance, not
        # the wildcard. Referrer-Policy: unsafe-url sends
        # full URLs, including paths, to other origins.
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: default-src *; frame-ancestors 'none'\n"
            "Referrer-Policy: unsafe-url"
        )]
        self.assertIn("CSP allows any origin", titles)
        self.assertIn("Referrer-Policy leaks full URLs", titles)
        scoped = [f.title for f in audit_headers(
            "Content-Security-Policy: default-src 'self' https://*.example.com; "
            "frame-ancestors 'none'\n"
            "Referrer-Policy: strict-origin-when-cross-origin"
        )]
        self.assertNotIn("CSP allows any origin", scoped)
        self.assertNotIn("Referrer-Policy leaks full URLs", scoped)

    def test_unrecognised_referrer_and_wildcard_permissions_flagged(self):
        # A Referrer-Policy with no recognised token is
        # ignored by browsers, and a Permissions-Policy
        # granting a feature to * hands it to any frame.
        titles = [f.title for f in audit_headers(
            "Referrer-Policy: sometimes\n"
            "Permissions-Policy: camera=*, microphone=(self)"
        )]
        self.assertIn("Referrer-Policy value is not recognised", titles)
        self.assertIn("Permissions-Policy grants features to any origin", titles)
        scoped = [f.title for f in audit_headers(
            "Referrer-Policy: strict-origin-when-cross-origin\n"
            "Permissions-Policy: camera=(), microphone=(self)"
        )]
        self.assertNotIn("Referrer-Policy value is not recognised", scoped)
        self.assertNotIn("Permissions-Policy grants features to any origin", scoped)

    def test_frame_ancestors_wildcard_and_allowlist_wildcard_flagged(self):
        # A frame-ancestors source list holding "*" lets
        # any origin frame the page, so the directive must
        # not count as clickjacking protection; likewise a
        # Permissions-Policy allowlist holding "*" beside
        # scoped origins still grants the feature to every
        # origin.
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: default-src 'self'; frame-ancestors *\n"
            "Permissions-Policy: camera=(self *), microphone=(self)"
        )]
        self.assertIn("Missing clickjacking protection", titles)
        self.assertIn("Permissions-Policy grants features to any origin", titles)
        scoped = [f.title for f in audit_headers(
            "Content-Security-Policy: default-src 'self'; frame-ancestors 'self'\n"
            "Permissions-Policy: camera=(self), microphone=(self)"
        )]
        self.assertNotIn("Missing clickjacking protection", scoped)
        self.assertNotIn("Permissions-Policy grants features to any origin", scoped)

    def test_frame_ancestors_bare_scheme_flagged(self):
        # A bare scheme source in frame-ancestors lets any
        # origin using that scheme frame the page, and
        # frame-ancestors overrides X-Frame-Options where
        # supported, so even DENY does not restore the
        # protection the header appears to give.
        titles = [f.title for f in audit_headers(
            "X-Frame-Options: DENY\n"
            "Content-Security-Policy: default-src 'self'; frame-ancestors https:"
        )]
        self.assertIn("CSP frame-ancestors allows any origin", titles)
        no_xfo = [f.title for f in audit_headers(
            "Content-Security-Policy: default-src 'self'; frame-ancestors 'self' http:"
        )]
        self.assertIn("CSP frame-ancestors allows any origin", no_xfo)
        self.assertIn("Missing clickjacking protection", no_xfo)
        scoped = [f.title for f in audit_headers(
            "Content-Security-Policy: default-src 'self'; "
            "frame-ancestors 'self' https://partner.example.com"
        )]
        self.assertNotIn("CSP frame-ancestors allows any origin", scoped)
        self.assertNotIn("Missing clickjacking protection", scoped)

    def test_frame_ancestors_wildcard_overrides_xfo(self):
        # frame-ancestors overrides X-Frame-Options where
        # supported, so a bare "*" source lets any origin
        # frame the page even beside DENY: the wildcard
        # must flag as a frame-ancestors allowance, not
        # only as a generic any-origin source. A scoped
        # frame-ancestors beside DENY stays unflagged.
        titles = [f.title for f in audit_headers(
            "X-Frame-Options: DENY\n"
            "Content-Security-Policy: default-src 'self'; frame-ancestors *"
        )]
        self.assertIn("CSP frame-ancestors allows any origin", titles)
        scoped = [f.title for f in audit_headers(
            "X-Frame-Options: DENY\n"
            "Content-Security-Policy: default-src 'self'; frame-ancestors 'self'"
        )]
        self.assertNotIn("CSP frame-ancestors allows any origin", scoped)

    def test_csp_keywords_match_whole_tokens(self):
        # A host whose name contains a keyword substring is a
        # scoped allowance, not the keyword, and the text
        # frame-ancestors inside another directive's value is
        # not the frame-ancestors directive.
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: script-src https://unsafe-inline.example.com; "
            "report-uri https://example.com/frame-ancestors"
        )]
        self.assertNotIn("CSP allows unsafe-inline", titles)
        self.assertIn("Missing clickjacking protection", titles)
        keyword = [f.title for f in audit_headers(
            "Content-Security-Policy: script-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
        )]
        self.assertIn("CSP allows unsafe-inline", keyword)
        self.assertNotIn("Missing clickjacking protection", keyword)
        # An unquoted keyword parses as a host source
        # naming a host called "unsafe-inline", not as
        # the keyword, so bare keyword tokens allow no
        # inline content or eval-like execution.
        bare = [f.title for f in audit_headers(
            "Content-Security-Policy: script-src unsafe-inline unsafe-eval unsafe-hashes; "
            "frame-ancestors 'none'"
        )]
        self.assertNotIn("CSP allows unsafe-inline", bare)
        self.assertNotIn("CSP allows unsafe-eval", bare)
        self.assertNotIn("CSP allows unsafe-hashes", bare)

    def test_csp_unsafe_inline_ignored_with_nonce_and_referrer_fallback(self):
        # Browsers ignore 'unsafe-inline' beside a nonce
        # or hash source in the same directive, and a
        # Referrer-Policy fallback list uses its last
        # recognised token.
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: script-src 'unsafe-inline' 'nonce-abc123'; "
            "frame-ancestors 'none'\n"
            "Referrer-Policy: unsafe-url, strict-origin-when-cross-origin"
        )]
        self.assertNotIn("CSP allows unsafe-inline", titles)
        self.assertNotIn("Referrer-Policy leaks full URLs", titles)
        exposed = [f.title for f in audit_headers(
            "Content-Security-Policy: script-src 'unsafe-inline' 'nonce-abc123'; "
            "style-src 'unsafe-inline'; frame-ancestors 'none'\n"
            "Referrer-Policy: strict-origin-when-cross-origin, unsafe-url"
        )]
        self.assertIn("CSP allows unsafe-inline", exposed)
        self.assertIn("Referrer-Policy leaks full URLs", exposed)

    def test_csp_invalid_nonce_or_hash_does_not_clear_unsafe_inline(self):
        # A nonce or hash source with no valid base64
        # payload is an invalid source expression that
        # browsers ignore, so it must not clear a
        # directive that still allows inline content.
        for source in ("'nonce-'", "'nonce-!!!'", "'sha256-abc'"):
            titles = [f.title for f in audit_headers(
                f"Content-Security-Policy: script-src 'unsafe-inline' {source}; "
                "frame-ancestors 'none'"
            )]
            self.assertIn("CSP allows unsafe-inline", titles, source)
        # A hash of the right digest length still
        # clears the directive.
        valid_hash = "'sha256-" + "A" * 43 + "='"
        titles = [f.title for f in audit_headers(
            f"Content-Security-Policy: script-src 'unsafe-inline' {valid_hash}; "
            "frame-ancestors 'none'"
        )]
        self.assertNotIn("CSP allows unsafe-inline", titles)

    def test_csp_base64url_nonce_does_not_clear_unsafe_inline(self):
        # A nonce payload is a base64-value: base64url
        # characters ("-", "_") and misplaced or excess
        # "=" padding make the source expression invalid,
        # so browsers ignore it and 'unsafe-inline' stays
        # in force. A strict base64 nonce still clears it.
        for source in ("'nonce-abc-def_123'", "'nonce-ab=cdef'", "'nonce-abc123==='"):
            titles = [f.title for f in audit_headers(
                f"Content-Security-Policy: script-src 'unsafe-inline' {source}; "
                "frame-ancestors 'none'"
            )]
            self.assertIn("CSP allows unsafe-inline", titles, source)
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: script-src 'unsafe-inline' 'nonce-abcDEF123+/='; "
            "frame-ancestors 'none'"
        )]
        self.assertNotIn("CSP allows unsafe-inline", titles)

    def test_csp_unquoted_nonce_or_hash_does_not_clear_unsafe_inline(self):
        # A nonce or hash source must carry its single
        # quotes: an unquoted nonce-abc123 parses as a
        # host source, not a nonce, so it leaves
        # 'unsafe-inline' in force even when the
        # payload itself is well formed.
        for source in (
            "nonce-abc123",
            "sha256-" + "A" * 43 + "=",
            "'nonce-abc123",
            "nonce-abc123'",
        ):
            titles = [f.title for f in audit_headers(
                f"Content-Security-Policy: script-src 'unsafe-inline' {source}; "
                "frame-ancestors 'none'"
            )]
            self.assertIn("CSP allows unsafe-inline", titles, source)

    def test_csp_base_uri_and_form_action_wildcards_flagged(self):
        # A base-uri or form-action granting * or a
        # bare scheme allows any origin, so the
        # directive's presence is not a restriction.
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: default-src 'self'; "
            "base-uri *; form-action https:; frame-ancestors 'none'"
        )]
        self.assertIn("CSP base-uri allows any origin", titles)
        self.assertIn("CSP form-action allows any origin", titles)
        scoped = [f.title for f in audit_headers(
            "Content-Security-Policy: default-src 'self'; "
            "base-uri 'self'; form-action https://partner.example.com; "
            "frame-ancestors 'none'"
        )]
        self.assertNotIn("CSP base-uri allows any origin", scoped)
        self.assertNotIn("CSP form-action allows any origin", scoped)

    def test_csp_duplicate_directive_first_occurrence_wins(self):
        # Browsers ignore a repeated CSP directive after
        # its first occurrence, so sources merged from a
        # second script-src must not change the verdict:
        # an ignored 'unsafe-inline' does not open the
        # policy, and an ignored nonce does not close it.
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: script-src 'self'; "
            "script-src 'unsafe-inline'; frame-ancestors 'none'"
        )]
        self.assertNotIn("CSP allows unsafe-inline", titles)
        exposed = [f.title for f in audit_headers(
            "Content-Security-Policy: script-src 'unsafe-inline'; "
            "script-src 'nonce-abc123'; frame-ancestors 'none'"
        )]
        self.assertIn("CSP allows unsafe-inline", exposed)

    def test_csp_inline_script_schemes_flagged(self):
        # data: in script-src lets injected markup run an
        # inline payload; data: in img-src is ordinary.
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: script-src 'self' data:; frame-ancestors 'none'"
        )]
        self.assertIn("CSP allows inline script schemes", titles)
        fallback = [f.title for f in audit_headers(
            "Content-Security-Policy: default-src 'self' blob:; frame-ancestors 'none'"
        )]
        self.assertIn("CSP allows inline script schemes", fallback)
        images = [f.title for f in audit_headers(
            "Content-Security-Policy: default-src 'self'; img-src 'self' data:; "
            "frame-ancestors 'none'"
        )]
        self.assertNotIn("CSP allows inline script schemes", images)
        # Script elements follow script-src-elem when it
        # is present, so a data: source there flags even
        # when script-src itself looks scoped.
        elements = [f.title for f in audit_headers(
            "Content-Security-Policy: script-src 'self'; "
            "script-src-elem 'self' data:; frame-ancestors 'none'"
        )]
        self.assertIn("CSP allows inline script schemes", elements)

    def test_csp_script_scheme_sources_flagged(self):
        # A bare https: or http: scheme source allows
        # script from every origin using that scheme, so
        # it must not read as a scoped allowlist; a host
        # source naming one origin, and a scheme source
        # in img-src, stay unflagged.
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: script-src https:; frame-ancestors 'none'"
        )]
        self.assertIn("CSP allows scripts from any origin", titles)
        fallback = [f.title for f in audit_headers(
            "Content-Security-Policy: default-src http:; frame-ancestors 'none'"
        )]
        self.assertIn("CSP allows scripts from any origin", fallback)
        scoped = [f.title for f in audit_headers(
            "Content-Security-Policy: script-src 'self' https://cdn.example.com; "
            "img-src https:; frame-ancestors 'none'"
        )]
        self.assertNotIn("CSP allows scripts from any origin", scoped)
        # A bare scheme source in script-src-elem opens
        # element scripts to every origin using that
        # scheme beside a scoped script-src.
        elements = [f.title for f in audit_headers(
            "Content-Security-Policy: script-src 'self'; "
            "script-src-elem https:; frame-ancestors 'none'"
        )]
        self.assertIn("CSP allows scripts from any origin", elements)

    def test_csp_plaintext_http_script_origins_flagged(self):
        # A plaintext http host source in script sources
        # lets a network attacker rewrite the script in
        # transit, so it must not read as a scoped
        # allowlist; an https host source, an http source
        # in img-src, and loopback development origins
        # stay unflagged.
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: script-src 'self' http://cdn.example.com; "
            "frame-ancestors 'none'"
        )]
        self.assertIn("CSP allows plaintext http scripts", titles)
        fallback = [f.title for f in audit_headers(
            "Content-Security-Policy: default-src http://cdn.example.com:8080; "
            "frame-ancestors 'none'"
        )]
        self.assertIn("CSP allows plaintext http scripts", fallback)
        elements = [f.title for f in audit_headers(
            "Content-Security-Policy: script-src 'self'; "
            "script-src-elem http://cdn.example.com; frame-ancestors 'none'"
        )]
        self.assertIn("CSP allows plaintext http scripts", elements)
        scoped = [f.title for f in audit_headers(
            "Content-Security-Policy: script-src 'self' https://cdn.example.com; "
            "img-src http://images.example.com; frame-ancestors 'none'"
        )]
        self.assertNotIn("CSP allows plaintext http scripts", scoped)
        for local in ("http://localhost:3000", "http://127.0.0.1:8000", "http://[::1]:5173"):
            titles = [f.title for f in audit_headers(
                f"Content-Security-Policy: script-src {local}; frame-ancestors 'none'"
            )]
            self.assertNotIn("CSP allows plaintext http scripts", titles, local)

    def test_csp_without_script_directive_flagged(self):
        # script-src falls back to default-src; a policy
        # with neither restricts no script source at all.
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: img-src 'self'; frame-ancestors 'none'"
        )]
        self.assertIn("CSP does not restrict scripts", titles)
        restricted = [f.title for f in audit_headers(
            "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'"
        )]
        self.assertNotIn("CSP does not restrict scripts", restricted)

    def test_cookie_set_more_than_once_flagged(self):
        # A repeated cookie name shadows itself: browsers
        # keep the last value, so the earlier hardened
        # cookie is not the one in force.
        titles = [f.title for f in audit_cookies(
            "Set-Cookie: session=abc; Path=/; Secure; HttpOnly; SameSite=Lax\n"
            "Set-Cookie: session=xyz; Path=/; Secure; HttpOnly; SameSite=Lax"
        )]
        self.assertIn("Cookie session is set more than once", titles)
        distinct = [f.title for f in audit_cookies(
            "Set-Cookie: session=abc; Path=/; Secure; HttpOnly; SameSite=Lax\n"
            "Set-Cookie: theme=dark; Path=/; Secure; HttpOnly; SameSite=Lax"
        )]
        self.assertEqual(distinct, [])

    def test_cookie_identity_includes_domain_and_path(self):
        # Browsers key cookies by name, domain and path
        # together: the same name under another Path or
        # Domain is a distinct cookie stored beside the
        # first, so only a repeated identity shadows.
        # Paths are case-sensitive, one leading dot on a
        # Domain is dropped, and two cookies that both
        # omit Path share the default-path identity.
        scoped = [f.title for f in audit_cookies(
            "Set-Cookie: session=abc; Path=/app; Secure; HttpOnly; SameSite=Lax\n"
            "Set-Cookie: session=xyz; Path=/admin; Secure; HttpOnly; SameSite=Lax"
        )]
        self.assertNotIn("Cookie session is set more than once", scoped)
        domains = [f.title for f in audit_cookies(
            "Set-Cookie: session=abc; Domain=app.example.com; Path=/; Secure; HttpOnly; SameSite=Lax\n"
            "Set-Cookie: session=xyz; Domain=api.example.com; Path=/; Secure; HttpOnly; SameSite=Lax"
        )]
        self.assertNotIn("Cookie session is set more than once", domains)
        cased = [f.title for f in audit_cookies(
            "Set-Cookie: session=abc; Path=/App; Secure; HttpOnly; SameSite=Lax\n"
            "Set-Cookie: session=xyz; Path=/app; Secure; HttpOnly; SameSite=Lax"
        )]
        self.assertNotIn("Cookie session is set more than once", cased)
        dotted = [f.title for f in audit_cookies(
            "Set-Cookie: session=abc; Domain=.example.com; Path=/; Secure; HttpOnly; SameSite=Lax\n"
            "Set-Cookie: session=xyz; Domain=example.com; Path=/; Secure; HttpOnly; SameSite=Lax"
        )]
        self.assertIn("Cookie session is set more than once", dotted)
        defaulted = [f.title for f in audit_cookies(
            "Set-Cookie: session=abc; Secure; HttpOnly; SameSite=Lax\n"
            "Set-Cookie: session=xyz; Secure; HttpOnly; SameSite=Lax"
        )]
        self.assertIn("Cookie session is set more than once", defaulted)

    def test_non_cookie_header_lines_not_audited_as_cookies(self):
        # A header line carries its ":" before any "=",
        # while a cookie pair never does, so a full header
        # block must not audit ordinary headers as cookies
        # and report flags they never claimed. A bare
        # cookie pair with attributes still audits.
        titles = [f.title for f in audit_cookies(
            "Cache-Control: max-age=3600; public\n"
            "X-Custom: a=b; c=d\n"
            "Set-Cookie: session=abc; Path=/; Secure; HttpOnly; SameSite=Lax"
        )]
        self.assertEqual(titles, [])
        bare = [f.title for f in audit_cookies("session=abc; Path=/")]
        self.assertIn("Cookie session missing Secure", bare)

    def test_csp_without_object_directive_flagged(self):
        # object-src falls back to default-src; a policy
        # with neither restricts no object source at all.
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: script-src 'self'; frame-ancestors 'none'"
        )]
        self.assertIn("CSP does not restrict objects", titles)
        restricted = [f.title for f in audit_headers(
            "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'"
        )]
        self.assertNotIn("CSP does not restrict objects", restricted)

    def test_csp_object_scheme_sources_flagged(self):
        # An effective object list holding https: lets
        # any https origin serve objects; the directive
        # restricts nothing despite being present. A
        # host source names one origin and stays clean.
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: script-src 'self'; object-src https:; "
            "frame-ancestors 'none'"
        )]
        self.assertIn("CSP allows objects from any origin", titles)
        self.assertNotIn("CSP does not restrict objects", titles)
        scoped = [f.title for f in audit_headers(
            "Content-Security-Policy: script-src 'self'; "
            "object-src https://partner.example.com; frame-ancestors 'none'"
        )]
        self.assertNotIn("CSP allows objects from any origin", scoped)

    def test_csp_connect_scheme_sources_flagged(self):
        # A bare scheme source in the effective connect
        # list lets page script reach every origin using
        # that scheme, so injected script keeps an
        # exfiltration channel beside scoped script
        # sources. connect-src falls back to default-src;
        # a host source names one origin, and a scheme
        # source in img-src opens no connections.
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: script-src 'self'; connect-src https:; "
            "frame-ancestors 'none'"
        )]
        self.assertIn("CSP allows connections to any origin", titles)
        fallback = [f.title for f in audit_headers(
            "Content-Security-Policy: default-src wss:; frame-ancestors 'none'"
        )]
        self.assertIn("CSP allows connections to any origin", fallback)
        websocket = [f.title for f in audit_headers(
            "Content-Security-Policy: script-src 'self'; connect-src 'self' ws:; "
            "frame-ancestors 'none'"
        )]
        self.assertIn("CSP allows connections to any origin", websocket)
        scoped = [f.title for f in audit_headers(
            "Content-Security-Policy: script-src 'self'; "
            "connect-src 'self' https://api.example.com; img-src https:; "
            "frame-ancestors 'none'"
        )]
        self.assertNotIn("CSP allows connections to any origin", scoped)

    def test_referrer_policy_space_joined_tokens_ignored(self):
        # Policy tokens are comma-separated: a
        # space-joined value is one unrecognised token,
        # so it neither leaks as unsafe-url nor counts
        # as a recognised fallback list.
        titles = [f.title for f in audit_headers(
            "Referrer-Policy: no-referrer unsafe-url"
        )]
        self.assertNotIn("Referrer-Policy leaks full URLs", titles)
        self.assertIn("Referrer-Policy value is not recognised", titles)

    def test_cookie_lifetime_over_400_days_flagged(self):
        # Browsers cap cookie lifetimes at 400 days, so a
        # longer Max-Age is silently shortened.
        titles = [f.title for f in audit_cookies(
            "Set-Cookie: session=abc; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=99999999"
        )]
        self.assertIn("Cookie session lifetime exceeds 400 days", titles)
        capped = [f.title for f in audit_cookies(
            "Set-Cookie: session=abc; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=34560000"
        )]
        self.assertEqual(capped, [])
        # An Expires date more than 400 days out is capped
        # the same way, unless a valid Max-Age beside it
        # takes precedence and Expires is ignored.
        far = [f.title for f in audit_cookies(
            "Set-Cookie: session=abc; Path=/; Secure; HttpOnly; SameSite=Lax; "
            "Expires=Fri, 01 Jan 2100 00:00:00 GMT"
        )]
        self.assertIn("Cookie session lifetime exceeds 400 days", far)
        overridden = [f.title for f in audit_cookies(
            "Set-Cookie: session=abc; Path=/; Secure; HttpOnly; SameSite=Lax; "
            "Expires=Fri, 01 Jan 2100 00:00:00 GMT; Max-Age=3600"
        )]
        self.assertEqual(overridden, [])

    def test_cookie_priority_value_must_be_recognized(self):
        # Priority only takes Low, Medium or High; other
        # values are ignored and the cookie keeps the
        # default eviction order.
        titles = [f.title for f in audit_cookies(
            "Set-Cookie: session=abc; Path=/; Secure; HttpOnly; SameSite=Lax; Priority=Urgent"
        )]
        self.assertIn("Cookie session has an unrecognized Priority value", titles)
        valid = [f.title for f in audit_cookies(
            "Set-Cookie: session=abc; Path=/; Secure; HttpOnly; SameSite=Lax; Priority=High"
        )]
        self.assertEqual(valid, [])

    def test_cookie_expires_in_the_past_flagged(self):
        # A past Expires date deletes the cookie on
        # arrival, so a cookie meant to persist never
        # takes effect.
        titles = [f.title for f in audit_cookies(
            "Set-Cookie: session=abc; Path=/; Secure; HttpOnly; SameSite=Lax; "
            "Expires=Thu, 01 Jan 1970 00:00:00 GMT"
        )]
        self.assertIn("Cookie session Expires is in the past", titles)
        future = [f.title for f in audit_cookies(
            "Set-Cookie: session=abc; Path=/; Secure; HttpOnly; SameSite=Lax; "
            "Expires=Fri, 01 Jan 2100 00:00:00 GMT"
        )]
        self.assertNotIn("Cookie session Expires is in the past", future)

    def test_cookie_expires_ignored_beside_valid_max_age(self):
        # A valid Max-Age takes precedence over Expires:
        # browsers ignore Expires beside one, so a past
        # or unparseable Expires must not flag next to a
        # valid Max-Age. An invalid Max-Age is itself
        # ignored, so the past Expires governs again.
        overridden = [f.title for f in audit_cookies(
            "Set-Cookie: session=abc; Path=/; Secure; HttpOnly; SameSite=Lax; "
            "Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=3600"
        )]
        self.assertEqual(overridden, [])
        unparseable = [f.title for f in audit_cookies(
            "Set-Cookie: session=abc; Path=/; Secure; HttpOnly; SameSite=Lax; "
            "Expires=not-a-date; Max-Age=3600"
        )]
        self.assertEqual(unparseable, [])
        fallback = [f.title for f in audit_cookies(
            "Set-Cookie: session=abc; Path=/; Secure; HttpOnly; SameSite=Lax; "
            "Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=soon"
        )]
        self.assertIn("Cookie session Expires is in the past", fallback)

    def test_cookie_max_age_zero_or_negative_deletes_cookie(self):
        # Max-Age=0 (or a negative Max-Age) puts the expiry
        # in the past, so the browser deletes the cookie on
        # arrival instead of storing it. A negative Max-Age
        # is a valid deleting value, not an ignored one, so
        # it also takes precedence over Expires.
        titles = [f.title for f in audit_cookies(
            "Set-Cookie: session=abc; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0"
        )]
        self.assertIn("Cookie session Max-Age deletes the cookie", titles)
        negative = [f.title for f in audit_cookies(
            "Set-Cookie: session=abc; Path=/; Secure; HttpOnly; SameSite=Lax; "
            "Max-Age=-5; Expires=Thu, 01 Jan 1970 00:00:00 GMT"
        )]
        self.assertIn("Cookie session Max-Age deletes the cookie", negative)
        self.assertNotIn("Cookie session has an invalid Max-Age", negative)
        self.assertNotIn("Cookie session Expires is in the past", negative)
        stored = [f.title for f in audit_cookies(
            "Set-Cookie: session=abc; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600"
        )]
        self.assertEqual(stored, [])

    def test_cookie_max_age_must_be_ascii_digits(self):
        # A Max-Age value is an optional "-" plus ASCII
        # digits; other digit characters are ignored by
        # browsers, so such a Max-Age neither bounds the
        # lifetime nor takes precedence over Expires,
        # and the audit must report it instead of failing
        # on it. A digit string too long to convert is
        # still a lifetime past the 400-day cap.
        titles = [f.title for f in audit_cookies(
            "Set-Cookie: session=abc; Path=/; Secure; HttpOnly; SameSite=Lax; "
            "Max-Age=٣٦٠٠; Expires=Thu, 01 Jan 1970 00:00:00 GMT"
        )]
        self.assertIn("Cookie session has an invalid Max-Age", titles)
        self.assertIn("Cookie session Expires is in the past", titles)
        superscript = [f.title for f in audit_cookies(
            "Set-Cookie: session=abc; Path=/; Secure; HttpOnly; SameSite=Lax; "
            "Max-Age=²"
        )]
        self.assertIn("Cookie session has an invalid Max-Age", superscript)
        huge = [f.title for f in audit_cookies(
            "Set-Cookie: session=abc; Path=/; Secure; HttpOnly; SameSite=Lax; "
            "Max-Age=" + "9" * 5000
        )]
        self.assertIn("Cookie session lifetime exceeds 400 days", huge)

    def test_csp_without_base_uri_or_form_action_flagged(self):
        # base-uri and form-action do not fall back to
        # default-src, so a policy without them leaves
        # <base> rebasing and form targets unrestricted.
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'"
        )]
        self.assertIn("CSP does not restrict base URI", titles)
        self.assertIn("CSP does not restrict form targets", titles)
        restricted = [f.title for f in audit_headers(
            "Content-Security-Policy: default-src 'self'; base-uri 'self'; "
            "form-action 'self'; frame-ancestors 'none'"
        )]
        self.assertNotIn("CSP does not restrict base URI", restricted)
        self.assertNotIn("CSP does not restrict form targets", restricted)

    def test_csp_empty_base_uri_and_form_action_flagged(self):
        # A directive named with an empty source list
        # restricts nothing, so it must not read as the
        # restriction its name claims.
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: default-src 'self'; base-uri; "
            "form-action; frame-ancestors 'none'"
        )]
        self.assertIn("CSP does not restrict base URI", titles)
        self.assertIn("CSP does not restrict form targets", titles)

    def test_csp_empty_script_object_and_frame_directives_flagged(self):
        # The same empty-list rule reaches the other
        # restricting directives: an empty script-src,
        # object-src or frame-ancestors restricts
        # nothing, so none of them may read as the
        # protection its name claims.
        titles = [f.title for f in audit_headers(
            "Content-Security-Policy: script-src; object-src; "
            "frame-ancestors; base-uri 'self'; form-action 'self'"
        )]
        self.assertIn("CSP does not restrict scripts", titles)
        self.assertIn("CSP does not restrict objects", titles)
        self.assertIn("Missing clickjacking protection", titles)
        # An ignored empty script-src leaves the
        # default-src list in force, so an unsafe-eval
        # carried only by default-src still flags while
        # the script restriction itself counts.
        fallback = [f.title for f in audit_headers(
            "Content-Security-Policy: script-src; default-src 'unsafe-eval'; "
            "object-src 'none'; frame-ancestors 'none'; "
            "base-uri 'self'; form-action 'self'"
        )]
        self.assertIn("CSP allows unsafe-eval", fallback)
        self.assertNotIn("CSP does not restrict scripts", fallback)

    def test_header_name_with_space_before_colon_ignored(self):
        # Whitespace before the colon makes the field line
        # invalid, so the named header must not read as
        # present.
        parsed = parse_headers(
            "Strict-Transport-Security : max-age=31536000; includeSubDomains"
        )
        self.assertNotIn("strict-transport-security", parsed)
        titles = [f.title for f in audit_headers(
            "Strict-Transport-Security : max-age=31536000; includeSubDomains"
        )]
        self.assertIn("Missing strict-transport-security header", titles)

    def test_cookie_flags(self):
        findings = audit_cookies("Set-Cookie: session=abc; Path=/")
        titles = [f.title for f in findings]
        self.assertIn("Cookie session missing Secure", titles)
        self.assertIn("Cookie session missing HttpOnly", titles)

    def test_cookie_value_characters_must_be_cookie_octets(self):
        # A value carrying a space, comma or backslash
        # makes browsers ignore the whole Set-Cookie
        # line, so hardened attributes beside such a
        # value never take effect. A quoted value and a
        # percent-encoded one stay unflagged.
        for headers in (
            "Set-Cookie: session=hello world; Path=/; Secure; HttpOnly; SameSite=Lax",
            "Set-Cookie: session=a,b; Path=/; Secure; HttpOnly; SameSite=Lax",
            "Set-Cookie: session=a\\b; Path=/; Secure; HttpOnly; SameSite=Lax",
        ):
            titles = [f.title for f in audit_cookies(headers)]
            self.assertIn("Cookie session has an invalid value", titles, headers)
        quoted = [f.title for f in audit_cookies(
            'Set-Cookie: session="abc123"; Path=/; Secure; HttpOnly; SameSite=Lax'
        )]
        self.assertNotIn("Cookie session has an invalid value", quoted)
        encoded = [f.title for f in audit_cookies(
            "Set-Cookie: session=hello%20world; Path=/; Secure; HttpOnly; SameSite=Lax"
        )]
        self.assertEqual(encoded, [])

    def test_cookie_attribute_names_must_match_whole(self):
        # A value containing the substring "secure" is not the
        # Secure attribute, and spacing around SameSite=None
        # still states the cross-site setting.
        titles = [f.title for f in audit_cookies(
            "Set-Cookie: session=insecurevalue; Path=/; SameSite = None"
        )]
        self.assertIn("Cookie session missing Secure", titles)
        self.assertIn("Cookie session uses SameSite=None without Secure", titles)
        hardened = [f.title for f in audit_cookies(
            "Set-Cookie: session=abc; Path=/; Secure; HttpOnly; SameSite=Lax"
        )]
        self.assertEqual(hardened, [])

    def test_cookie_prefix_rules(self):
        # The __Host- and __Secure- prefixes are browser
        # enforced contracts, not decoration: a prefixed name
        # that breaks its rules is rejected by the browser.
        titles = [f.title for f in audit_cookies(
            "Set-Cookie: __Host-session=abc; Path=/app; Domain=example.com; HttpOnly; SameSite=Lax"
        )]
        self.assertIn("Cookie __Host-session breaks the __Host- prefix rules", titles)
        secure_titles = [f.title for f in audit_cookies(
            "Set-Cookie: __Secure-session=abc; Path=/; HttpOnly; SameSite=Lax"
        )]
        self.assertIn("Cookie __Secure-session breaks the __Secure- prefix rules", secure_titles)
        compliant = [f.title for f in audit_cookies(
            "Set-Cookie: __Host-session=abc; Path=/; Secure; HttpOnly; SameSite=Lax"
        )]
        self.assertEqual(compliant, [])
        # Prefix matching is case-sensitive: a lowercase
        # lookalike is an ordinary name, so it draws the
        # ordinary missing-Secure finding, never the
        # prefix-rules finding.
        lowercase = [f.title for f in audit_cookies(
            "Set-Cookie: __secure-session=abc; Path=/; HttpOnly; SameSite=Lax"
        )]
        self.assertNotIn(
            "Cookie __secure-session breaks the __Secure- prefix rules", lowercase
        )
        self.assertIn("Cookie __secure-session missing Secure", lowercase)

    def test_cors_wildcard_credentials(self):
        findings = audit_cors("Access-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true")
        self.assertEqual(findings[0].severity, "high")

    def test_cors_null_origin_and_method_tokens(self):
        # Sandboxed contexts send "Origin: null"; allowing it
        # with credentials exposes responses to any such
        # context. Method names match whole tokens, so a
        # custom DELETEX method is not DELETE, and a repeated
        # allow-origin header still exposes its wildcard.
        findings = audit_cors(
            "Access-Control-Allow-Origin: null\nAccess-Control-Allow-Credentials: true"
        )
        titles = [f.title for f in findings]
        self.assertIn("CORS allows null origin", titles)
        self.assertEqual(findings[0].severity, "high")
        custom = [f.title for f in audit_cors(
            "Access-Control-Allow-Origin: *\nAccess-Control-Allow-Methods: GET, DELETEX"
        )]
        self.assertNotIn("Wildcard CORS allows DELETE", custom)
        repeated = [f.title for f in audit_cors(
            "Access-Control-Allow-Origin: https://example.com\n"
            "Access-Control-Allow-Origin: *\n"
            "Access-Control-Allow-Credentials: true"
        )]
        self.assertIn("Wildcard CORS with credentials", repeated)

    def test_cors_wildcard_methods_and_headers_flagged(self):
        # A wildcard method token allows DELETE without
        # naming it, so the DELETE check alone misses the
        # exposure; a wildcard header token lets any
        # request header through preflight. Exact lists
        # stay unflagged.
        titles = [f.title for f in audit_cors(
            "Access-Control-Allow-Origin: https://app.example\n"
            "Access-Control-Allow-Methods: *\n"
            "Access-Control-Allow-Headers: *\nVary: Origin"
        )]
        self.assertIn("CORS allows wildcard methods", titles)
        self.assertIn("CORS allows wildcard headers", titles)
        exact = [f.title for f in audit_cors(
            "Access-Control-Allow-Origin: https://app.example\n"
            "Access-Control-Allow-Methods: GET, POST\n"
            "Access-Control-Allow-Headers: Content-Type\nVary: Origin"
        )]
        self.assertNotIn("CORS allows wildcard methods", exact)
        self.assertNotIn("CORS allows wildcard headers", exact)

    def test_cors_vary_must_name_origin(self):
        # A Vary header that names other fields does not make a
        # specific-origin CORS response cache-safe.
        titles = [f.title for f in audit_cors(
            "Access-Control-Allow-Origin: https://app.example\n"
            "Vary: Accept-Encoding"
        )]
        self.assertIn("CORS response missing Vary: Origin", titles)
        safe = [f.title for f in audit_cors(
            "Access-Control-Allow-Origin: https://app.example\n"
            "Vary: Accept-Encoding, Origin"
        )]
        self.assertNotIn("CORS response missing Vary: Origin", safe)

    def test_cors_multiple_and_malformed_origins(self):
        # Several distinct origins in one allow-origin value
        # make browsers reject the response, and a value
        # that is not a serialized origin never matches a
        # real Origin header.
        titles = [f.title for f in audit_cors(
            "Access-Control-Allow-Origin: https://a.example, https://b.example\n"
            "Vary: Origin"
        )]
        self.assertIn("CORS allows multiple origins", titles)
        self.assertNotIn("CORS origin is malformed", titles)
        malformed = [f.title for f in audit_cors(
            "Access-Control-Allow-Origin: app.example\nVary: Origin"
        )]
        self.assertIn("CORS origin is malformed", malformed)
        path_origin = [f.title for f in audit_cors(
            "Access-Control-Allow-Origin: https://app.example/login\nVary: Origin"
        )]
        self.assertIn("CORS origin is malformed", path_origin)
        single = [f.title for f in audit_cors(
            "Access-Control-Allow-Origin: https://app.example\nVary: Origin"
        )]
        self.assertNotIn("CORS allows multiple origins", single)
        self.assertNotIn("CORS origin is malformed", single)

    def test_cors_repeated_identical_origin_values_flagged(self):
        # Browsers allow exactly one allow-origin value:
        # repeated copies of the same value ("*, *" from
        # an app and a proxy both setting the header) are
        # rejected just like two distinct origins, so the
        # values are counted, not deduplicated. One value
        # stays unflagged.
        for headers in (
            "Access-Control-Allow-Origin: *\nAccess-Control-Allow-Origin: *",
            "Access-Control-Allow-Origin: *, *",
            "Access-Control-Allow-Origin: https://app.example\n"
            "Access-Control-Allow-Origin: https://app.example\nVary: Origin",
        ):
            titles = [f.title for f in audit_cors(headers)]
            self.assertIn("CORS allows multiple origins", titles, headers)
        single = [f.title for f in audit_cors("Access-Control-Allow-Origin: *")]
        self.assertNotIn("CORS allows multiple origins", single)
        self.assertIn("Wildcard CORS origin", single)

    def test_cors_wildcard_subdomain_and_userinfo_origins_are_malformed(self):
        # Access-Control-Allow-Origin has no
        # wildcard-subdomain or userinfo form: browsers
        # compare the value with the serialized Origin
        # header, so https://*.example.com and
        # https://user@example.com never match and the
        # intended allowance silently fails, exactly like
        # a path origin. An exact origin with a port
        # stays unflagged.
        for origin in ("https://*.example.com", "https://user@example.com"):
            titles = [f.title for f in audit_cors(
                f"Access-Control-Allow-Origin: {origin}\nVary: Origin"
            )]
            self.assertIn("CORS origin is malformed", titles, origin)
        exact = [f.title for f in audit_cors(
            "Access-Control-Allow-Origin: https://app.example:8443\nVary: Origin"
        )]
        self.assertNotIn("CORS origin is malformed", exact)

    def test_cors_insecure_http_origin_flagged(self):
        # An http origin is served over plaintext, so a
        # network attacker who rewrites that page can make
        # it read the response; with credentials the
        # response carries session data. Https origins and
        # loopback development origins stay unflagged.
        credentialed = audit_cors(
            "Access-Control-Allow-Origin: http://app.example\n"
            "Access-Control-Allow-Credentials: true\nVary: Origin"
        )
        self.assertIn("CORS allows insecure http origin", [f.title for f in credentialed])
        self.assertEqual(
            [f.severity for f in credentialed if f.title == "CORS allows insecure http origin"],
            ["high"],
        )
        plain = [f.title for f in audit_cors(
            "Access-Control-Allow-Origin: http://app.example:8080\nVary: Origin"
        )]
        self.assertIn("CORS allows insecure http origin", plain)
        secure = [f.title for f in audit_cors(
            "Access-Control-Allow-Origin: https://app.example\n"
            "Access-Control-Allow-Credentials: true\nVary: Origin"
        )]
        self.assertNotIn("CORS allows insecure http origin", secure)
        for local in ("http://localhost:3000", "http://127.0.0.1:8000", "http://[::1]:5173"):
            titles = [f.title for f in audit_cors(
                f"Access-Control-Allow-Origin: {local}\nVary: Origin"
            )]
            self.assertNotIn("CORS allows insecure http origin", titles, local)
        # The whole 127.0.0.0/8 block and every spelling
        # of the IPv6 loopback address are local too, so
        # those development origins must not flag either.
        for local in ("http://127.0.0.2:8000", "http://127.1.2.3", "http://[0:0:0:0:0:0:0:1]:5173"):
            titles = [f.title for f in audit_cors(
                f"Access-Control-Allow-Origin: {local}\nVary: Origin"
            )]
            self.assertNotIn("CORS allows insecure http origin", titles, local)

    def test_cors_malformed_credentials_and_max_age_flagged(self):
        # Browsers honour only the exact credentials value
        # "true"; "yes" silently disables credentialed
        # reads, and a non-digit max-age discards the
        # chosen preflight cache lifetime.
        titles = [f.title for f in audit_cors(
            "Access-Control-Allow-Origin: https://app.example\n"
            "Access-Control-Allow-Credentials: yes\n"
            "Access-Control-Max-Age: -60\nVary: Origin"
        )]
        self.assertIn("CORS credentials value is malformed", titles)
        self.assertIn("CORS max-age is malformed", titles)
        safe = [f.title for f in audit_cors(
            "Access-Control-Allow-Origin: https://app.example\n"
            "Access-Control-Allow-Credentials: true\n"
            "Access-Control-Max-Age: 86400\nVary: Origin"
        )]
        self.assertNotIn("CORS credentials value is malformed", safe)
        self.assertNotIn("CORS max-age is malformed", safe)

    def test_cors_wildcard_expose_headers_and_bad_origin_port_flagged(self):
        # A wildcard expose token publishes every response
        # header to allowed-origin scripts, and an origin
        # port that is not decimal digits in range never
        # equals a real Origin header.
        titles = [f.title for f in audit_cors(
            "Access-Control-Allow-Origin: https://app.example:abc\n"
            "Access-Control-Expose-Headers: *\nVary: Origin"
        )]
        self.assertIn("CORS exposes wildcard headers", titles)
        self.assertIn("CORS origin is malformed", titles)
        out_of_range = [f.title for f in audit_cors(
            "Access-Control-Allow-Origin: https://app.example:70000\nVary: Origin"
        )]
        self.assertIn("CORS origin is malformed", out_of_range)
        safe = [f.title for f in audit_cors(
            "Access-Control-Allow-Origin: https://app.example:8443\n"
            "Access-Control-Expose-Headers: X-Total-Count\nVary: Origin"
        )]
        self.assertNotIn("CORS exposes wildcard headers", safe)
        self.assertNotIn("CORS origin is malformed", safe)

    def test_cors_default_and_leading_zero_ports_are_malformed(self):
        # A serialized origin omits the scheme's default
        # port and never carries leading zeros, so neither
        # form can equal a real Origin header.
        for origin in (
            "https://app.example:443",
            "http://app.example:80",
            "https://app.example:08443",
            "https://[::1]:443",
        ):
            titles = [f.title for f in audit_cors(
                f"Access-Control-Allow-Origin: {origin}\nVary: Origin"
            )]
            self.assertIn("CORS origin is malformed", titles, origin)
        safe = [f.title for f in audit_cors(
            "Access-Control-Allow-Origin: https://app.example:8443\nVary: Origin"
        )]
        self.assertNotIn("CORS origin is malformed", safe)

    def test_cors_malformed_authorities_are_malformed(self):
        # A serialized origin's authority is one host
        # with an optional port: an empty host or port,
        # a second colon, or a bracketed host that is
        # not a closed IPv6 literal never equals a real
        # Origin header, however valid the port digits
        # look. Well-formed authorities stay unflagged.
        for origin in (
            "https://app.example:8443:8443",
            "https://app.example:",
            "https://:8443",
            "https://[::1",
            "https://[]",
            "https://[::1]x",
            "https://[::1]:",
            "https://[127.0.0.1]",
        ):
            titles = [f.title for f in audit_cors(
                f"Access-Control-Allow-Origin: {origin}\nVary: Origin"
            )]
            self.assertIn("CORS origin is malformed", titles, origin)
        for origin in (
            "https://app.example:8443",
            "https://[::1]:8443",
            "https://[2001:db8::1]",
        ):
            titles = [f.title for f in audit_cors(
                f"Access-Control-Allow-Origin: {origin}\nVary: Origin"
            )]
            self.assertNotIn("CORS origin is malformed", titles, origin)

    def test_cors_noncanonical_hosts_are_malformed(self):
        # A serialized origin carries the host exactly
        # as host serialisation emits it: unicode names
        # as punycode, IPv4 hosts as a canonical dotted
        # quad, and IPv6 hosts in compressed form. A
        # leading-zero, short, hex or out-of-range IPv4
        # spelling, a unicode host, or an expanded IPv6
        # literal serialises to a different string (or
        # no valid host at all), so it never equals a
        # real Origin header. Canonical hosts, a
        # trailing-dot domain and numeric labels that do
        # not end the host stay unflagged.
        for origin in (
            "https://127.000.0.1",
            "https://0177.0.0.1",
            "https://2130706433",
            "https://0x7f.1",
            "https://127.1",
            "https://999.1.1.1",
            "https://1.2.3.4.5",
            "https://test.42",
            "https://1.2.3.4.",
            "https://münchen.example",
            "https://[0:0:0:0:0:0:0:1]",
            "https://[::ffff:127.0.0.1]",
            "https://[2001:0db8::1]",
        ):
            titles = [f.title for f in audit_cors(
                f"Access-Control-Allow-Origin: {origin}\nVary: Origin"
            )]
            self.assertIn("CORS origin is malformed", titles, origin)
        for origin in (
            "https://127.0.0.1",
            "https://0.0.0.0",
            "https://[::1]",
            "https://[2001:db8::1]",
            "https://[2001:db8:0:1:1:1:1:1]",
            "https://[::ffff:7f00:1]",
            "https://xn--mnchen-3ya.example",
            "https://123.example",
            "https://example.123abc",
            "https://app.example.",
        ):
            titles = [f.title for f in audit_cors(
                f"Access-Control-Allow-Origin: {origin}\nVary: Origin"
            )]
            self.assertNotIn("CORS origin is malformed", titles, origin)

    def test_cors_oversized_port_digits_are_malformed(self):
        # A port digit string too long to convert
        # still names a port past the valid range:
        # it must flag as malformed, not crash the
        # audit on integer conversion.
        huge = "9" * 5000
        for origin in (
            f"https://app.example:{huge}",
            f"https://[::1]:{huge}",
            "https://app.example:" + "0" * 5000 + "8443",
        ):
            titles = [f.title for f in audit_cors(
                f"Access-Control-Allow-Origin: {origin}\nVary: Origin"
            )]
            self.assertIn("CORS origin is malformed", titles, origin[:60])
        safe = [f.title for f in audit_cors(
            "Access-Control-Allow-Origin: https://app.example:65535\nVary: Origin"
        )]
        self.assertNotIn("CORS origin is malformed", safe)

    def test_cors_malformed_method_and_header_tokens_flagged(self):
        # Method and header names must be HTTP tokens; a
        # space-joined method list or a header name with
        # spaces makes browsers discard the entry.
        titles = [f.title for f in audit_cors(
            "Access-Control-Allow-Origin: https://app.example\n"
            "Access-Control-Allow-Methods: GET POST\n"
            "Access-Control-Allow-Headers: X Custom\n"
            "Access-Control-Expose-Headers: X Total\nVary: Origin"
        )]
        self.assertIn("CORS method list is malformed", titles)
        self.assertIn("CORS header list is malformed", titles)
        self.assertIn("CORS expose list is malformed", titles)
        safe = [f.title for f in audit_cors(
            "Access-Control-Allow-Origin: https://app.example\n"
            "Access-Control-Allow-Methods: GET, POST\n"
            "Access-Control-Allow-Headers: X-Custom\n"
            "Access-Control-Expose-Headers: X-Total\nVary: Origin"
        )]
        self.assertNotIn("CORS method list is malformed", safe)
        self.assertNotIn("CORS header list is malformed", safe)
        self.assertNotIn("CORS expose list is malformed", safe)


class JwtSecretsTests(unittest.TestCase):
    def test_jwt_none_alg(self):
        token = make_jwt({"alg": "none"}, {"sub": "lab-user"})
        severities = [f.severity for f in audit_jwt(token, now=1_700_000_000)]
        self.assertIn("critical", severities)

    def test_jwt_expired(self):
        token = make_jwt({"alg": "RS256"}, {"sub": "u", "iss": "lab", "aud": "lab", "exp": 100})
        titles = [f.title for f in audit_jwt(token, now=200)]
        self.assertIn("JWT is expired", titles)

    def test_jwt_expires_at_exp_instant_and_rejects_non_finite_dates(self):
        at_expiry = make_jwt(
            {"alg": "RS256"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 200},
        )
        titles = [f.title for f in audit_jwt(at_expiry, now=200)]
        self.assertIn("JWT is expired", titles)

        def enc_raw(text: str) -> str:
            return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")

        payload = '{"sub":"u","iss":"lab","aud":"lab","exp":NaN}'
        non_finite = (
            f"{enc_raw(json.dumps({'alg': 'RS256'}))}."
            f"{enc_raw(payload)}"
            ".syntheticsignature"
        )
        titles = [f.title for f in audit_jwt(non_finite, now=200)]
        self.assertIn("JWT exp claim is not a numeric date", titles)

    def test_jwt_future_nbf_iat_and_bad_exp(self):
        token = make_jwt(
            {"alg": "RS256"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": True, "nbf": 300, "iat": 400},
        )
        titles = [f.title for f in audit_jwt(token, now=200)]
        self.assertIn("JWT exp claim is not a numeric date", titles)
        self.assertIn("JWT is not yet valid", titles)
        self.assertIn("JWT issued-at time is in the future", titles)

    def test_jwt_malformed_alg_and_non_numeric_nbf_iat(self):
        token = make_jwt(
            {"alg": ["none"]},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 9_999_999_999,
             "nbf": "soon", "iat": True},
        )
        titles = [f.title for f in audit_jwt(token, now=200)]
        self.assertIn("JWT alg header is not a string", titles)
        self.assertIn("JWT nbf claim is not a numeric date", titles)
        self.assertIn("JWT iat claim is not a numeric date", titles)
        self.assertNotIn("JWT is not yet valid", titles)

    def test_jwt_kid_injection_and_sensitive_claim_variants(self):
        token = make_jwt(
            {"alg": "RS256", "kid": "../../etc/passwd"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 9_999_999_999,
             "user_password": "x", "credit_card": "y"},
        )
        titles = [f.title for f in audit_jwt(token, now=200)]
        self.assertIn("JWT kid header carries injection-shaped characters", titles)
        self.assertIn("JWT payload contains sensitive-looking claims", titles)
        clean = make_jwt(
            {"alg": "RS256", "kid": "key-2026-01"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 9_999_999_999,
             "cardinality": 3},
        )
        clean_titles = [f.title for f in audit_jwt(clean, now=200)]
        self.assertNotIn("JWT kid header carries injection-shaped characters", clean_titles)
        self.assertNotIn("JWT payload contains sensitive-looking claims", clean_titles)
        spaced = make_jwt({"alg": " none "}, {"sub": "u"})
        spaced_titles = [f.title for f in audit_jwt(spaced, now=200)]
        self.assertIn("JWT uses alg=none or missing alg", spaced_titles)

    def test_jwt_remote_key_url_and_non_string_kid(self):
        token = make_jwt(
            {"alg": "RS256", "jku": "https://keys.example.invalid/jwks.json",
             "x5u": "https://keys.example.invalid/cert.pem", "kid": ["k1"]},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 9_999_999_999},
        )
        titles = [f.title for f in audit_jwt(token, now=200)]
        self.assertIn("JWT jku header points at a remote key URL", titles)
        self.assertIn("JWT x5u header points at a remote key URL", titles)
        self.assertIn("JWT kid header is not a string", titles)
        clean = make_jwt(
            {"alg": "RS256", "kid": "key-2026-01"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 9_999_999_999},
        )
        clean_titles = [f.title for f in audit_jwt(clean, now=200)]
        self.assertNotIn("JWT kid header is not a string", clean_titles)

    def test_jwt_zip_header_flagged(self):
        # zip declares payload compression, a JWE-only
        # header: in a signed token it must not pass
        # unflagged, and a token without it stays clean.
        token = make_jwt(
            {"alg": "RS256", "zip": "DEF"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 9_999_999_999},
        )
        titles = [f.title for f in audit_jwt(token, now=200)]
        self.assertIn("JWT zip header declares payload compression", titles)
        clean = make_jwt(
            {"alg": "RS256", "kid": "key-2026-01"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 9_999_999_999},
        )
        clean_titles = [f.title for f in audit_jwt(clean, now=200)]
        self.assertNotIn("JWT zip header declares payload compression", clean_titles)

    def test_jwt_embedded_key_and_crit_headers(self):
        token = make_jwt(
            {"alg": "RS256", "jwk": {"kty": "RSA"}, "x5c": ["cert"],
             "crit": ["exp"]},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 9_999_999_999},
        )
        titles = [f.title for f in audit_jwt(token, now=200)]
        self.assertIn("JWT jwk header embeds a verification key", titles)
        self.assertIn("JWT x5c header embeds a certificate chain", titles)
        self.assertIn("JWT crit header declares critical extensions", titles)
        malformed = make_jwt(
            {"alg": "RS256", "crit": []},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 9_999_999_999},
        )
        malformed_titles = [f.title for f in audit_jwt(malformed, now=200)]
        self.assertIn("JWT crit header is malformed", malformed_titles)
        clean = make_jwt(
            {"alg": "RS256", "kid": "key-2026-01"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 9_999_999_999},
        )
        clean_titles = [f.title for f in audit_jwt(clean, now=200)]
        self.assertNotIn("JWT jwk header embeds a verification key", clean_titles)
        self.assertNotIn("JWT crit header is malformed", clean_titles)

    def test_jwt_malformed_typ_and_empty_identity_claims(self):
        token = make_jwt(
            {"alg": "RS256", "typ": 7},
            {"sub": "", "iss": "  ", "aud": [], "exp": 9_999_999_999},
        )
        titles = [f.title for f in audit_jwt(token, now=200)]
        self.assertIn("JWT typ header is not a non-empty string", titles)
        self.assertIn("JWT sub claim is empty or not a string", titles)
        self.assertIn("JWT iss claim is empty or not a string", titles)
        self.assertIn("JWT aud claim is empty or not a string list", titles)
        clean = make_jwt(
            {"alg": "RS256", "typ": "JWT"},
            {"sub": "u", "iss": "lab", "aud": ["lab", "api"], "exp": 9_999_999_999},
        )
        clean_titles = [f.title for f in audit_jwt(clean, now=200)]
        self.assertNotIn("JWT typ header is not a non-empty string", clean_titles)
        self.assertNotIn("JWT aud claim is empty or not a string list", clean_titles)

    def test_jwt_inverted_lifetime_flagged(self):
        # Inverted lifetime (30 Nov 2026 cycle): expiry at
        # or before issued-at / not-before can never be
        # valid and must be flagged.
        token = make_jwt(
            {"alg": "RS256"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 150, "iat": 200, "nbf": 180},
        )
        titles = [f.title for f in audit_jwt(token, now=120)]
        self.assertIn("JWT expiry is at or before its issued-at time", titles)
        self.assertIn("JWT expiry is at or before its not-before time", titles)
        healthy = make_jwt(
            {"alg": "RS256"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 300, "iat": 100, "nbf": 100},
        )
        titles = [f.title for f in audit_jwt(healthy, now=120)]
        self.assertNotIn("JWT expiry is at or before its issued-at time", titles)
        self.assertNotIn("JWT expiry is at or before its not-before time", titles)

    def test_jwt_negative_numeric_dates_flagged(self):
        # Negative NumericDate (30 Nov 2026 cycle): dates
        # before the epoch are malformed, not ordinary.
        token = make_jwt(
            {"alg": "RS256"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": -5, "iat": -10, "nbf": -1},
        )
        titles = [f.title for f in audit_jwt(token, now=120)]
        self.assertIn("JWT exp claim is a negative numeric date", titles)
        self.assertIn("JWT iat claim is a negative numeric date", titles)
        self.assertIn("JWT nbf claim is a negative numeric date", titles)
        healthy = make_jwt(
            {"alg": "RS256"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 300, "iat": 100, "nbf": 100},
        )
        titles = [f.title for f in audit_jwt(healthy, now=120)]
        self.assertNotIn("JWT exp claim is a negative numeric date", titles)

    def test_jwt_empty_kid_and_empty_signature_flagged(self):
        # Empty kid and empty signature (30 Nov 2026 cycle):
        # a blank key id names no key, and a signing alg
        # with no signature segment proves nothing.
        blank_kid = make_jwt(
            {"alg": "RS256", "kid": "  "},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 300},
        )
        titles = [f.title for f in audit_jwt(blank_kid, now=120)]
        self.assertIn("JWT kid header is empty", titles)
        unsigned = make_jwt(
            {"alg": "RS256", "kid": "key-1"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 300},
        ).rsplit(".", 1)[0] + "."
        titles = [f.title for f in audit_jwt(unsigned, now=120)]
        self.assertIn("JWT signature segment is empty", titles)
        healthy = make_jwt(
            {"alg": "RS256", "kid": "key-1"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 300},
        )
        titles = [f.title for f in audit_jwt(healthy, now=120)]
        self.assertNotIn("JWT kid header is empty", titles)
        self.assertNotIn("JWT signature segment is empty", titles)

    def test_jwt_excessive_lifetime_and_dangling_crit_flagged(self):
        # Excessive lifetime and dangling crit (30 Nov
        # 2026 cycle): a token valid for months stays
        # usable after a leak, and crit entries must
        # name non-standard parameters present in the
        # header.
        long_lived = make_jwt(
            {"alg": "RS256", "kid": "key-1"},
            {"sub": "u", "iss": "lab", "aud": "lab", "iat": 100, "exp": 100 + 90 * 86400},
        )
        titles = [f.title for f in audit_jwt(long_lived, now=120)]
        self.assertIn("JWT lifetime is excessively long", titles)
        dangling = make_jwt(
            {"alg": "RS256", "kid": "key-1", "crit": ["exp", "missing-ext"]},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 300},
        )
        titles = [f.title for f in audit_jwt(dangling, now=120)]
        self.assertIn("JWT crit header names missing or standard parameters", titles)
        well_formed = make_jwt(
            {"alg": "RS256", "kid": "key-1", "crit": ["lab-ext"], "lab-ext": True},
            {"sub": "u", "iss": "lab", "aud": "lab", "iat": 100, "exp": 300},
        )
        titles = [f.title for f in audit_jwt(well_formed, now=120)]
        self.assertNotIn("JWT lifetime is excessively long", titles)
        self.assertNotIn("JWT crit header names missing or standard parameters", titles)

    def test_jwt_repeated_crit_and_padded_kid_flagged(self):
        # Repeated crit entries and padded kid (30 Nov
        # 2026 cycle): crit values must be unique, and a
        # whitespace-padded kid reads differently across
        # verifiers that trim and verifiers that do not.
        repeated = make_jwt(
            {"alg": "RS256", "kid": "key-1", "crit": ["lab-ext", "lab-ext"], "lab-ext": True},
            {"sub": "u", "iss": "lab", "aud": "lab", "iat": 100, "exp": 300},
        )
        titles = [f.title for f in audit_jwt(repeated, now=120)]
        self.assertIn("JWT crit header repeats extension names", titles)
        padded = make_jwt(
            {"alg": "RS256", "kid": " key-1 "},
            {"sub": "u", "iss": "lab", "aud": "lab", "iat": 100, "exp": 300},
        )
        titles = [f.title for f in audit_jwt(padded, now=120)]
        self.assertIn("JWT kid header is padded with whitespace", titles)
        clean = make_jwt(
            {"alg": "RS256", "kid": "key-1", "crit": ["lab-ext"], "lab-ext": True},
            {"sub": "u", "iss": "lab", "aud": "lab", "iat": 100, "exp": 300},
        )
        titles = [f.title for f in audit_jwt(clean, now=120)]
        self.assertNotIn("JWT crit header repeats extension names", titles)
        self.assertNotIn("JWT kid header is padded with whitespace", titles)

    def test_jwt_malformed_cty_and_thumbprint_headers_flagged(self):
        # cty and thumbprint headers (30 Nov 2026 cycle):
        # cty is typ's sibling header, and x5t/x5t#S256
        # name the verification certificate, so empty or
        # non-string values are malformed headers.
        bad_cty = make_jwt(
            {"alg": "RS256", "kid": "key-1", "cty": 7},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 300},
        )
        titles = [f.title for f in audit_jwt(bad_cty, now=120)]
        self.assertIn("JWT cty header is not a non-empty string", titles)
        bad_thumbprints = make_jwt(
            {"alg": "RS256", "kid": "key-1", "x5t": "", "x5t#S256": 42},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 300},
        )
        titles = [f.title for f in audit_jwt(bad_thumbprints, now=120)]
        self.assertIn("JWT x5t header is not a non-empty string", titles)
        self.assertIn("JWT x5t#S256 header is not a non-empty string", titles)
        well_formed = make_jwt(
            {"alg": "RS256", "kid": "key-1", "cty": "JWT", "x5t": "abc123"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 300},
        )
        titles = [f.title for f in audit_jwt(well_formed, now=120)]
        self.assertNotIn("JWT cty header is not a non-empty string", titles)
        self.assertNotIn("JWT x5t header is not a non-empty string", titles)

    def test_jwt_malformed_thumbprint_format_flagged(self):
        # x5t carries the base64url SHA-1 thumbprint
        # (20 bytes) and x5t#S256 the SHA-256 thumbprint
        # (32 bytes): a value of any other shape names
        # no certificate a verifier could pin, so it
        # flags beside the empty/padded checks. Real
        # thumbprints of the right length stay clean.
        def thumbprint(byte_count):
            return base64.urlsafe_b64encode(bytes(range(byte_count))).decode().rstrip("=")

        payload = {"sub": "u", "iss": "lab", "aud": "lab", "exp": 300}
        garbage = make_jwt({"alg": "RS256", "x5t": "not-a-thumbprint!!"}, payload)
        titles = [f.title for f in audit_jwt(garbage, now=120)]
        self.assertIn("JWT x5t header is not a valid certificate thumbprint", titles)
        wrong_length = make_jwt({"alg": "RS256", "x5t#S256": thumbprint(20)}, payload)
        titles = [f.title for f in audit_jwt(wrong_length, now=120)]
        self.assertIn("JWT x5t#S256 header is not a valid certificate thumbprint", titles)
        well_formed = make_jwt(
            {"alg": "RS256", "x5t": thumbprint(20), "x5t#S256": thumbprint(32)}, payload
        )
        titles = [f.title for f in audit_jwt(well_formed, now=120)]
        self.assertNotIn("JWT x5t header is not a valid certificate thumbprint", titles)
        self.assertNotIn("JWT x5t#S256 header is not a valid certificate thumbprint", titles)

    def test_jwt_bad_jti_and_signature_encoding_flagged(self):
        # jti and signature encoding (30 Nov 2026 cycle):
        # jti is the replay handle, so empty or non-string
        # values defeat replay tracking; a signature
        # segment outside the base64url alphabet was never
        # produced by a real signer.
        bad_jti = make_jwt(
            {"alg": "RS256", "kid": "key-1"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 300, "jti": 42},
        )
        titles = [f.title for f in audit_jwt(bad_jti, now=120)]
        self.assertIn("JWT jti claim is empty or not a string", titles)
        empty_jti = make_jwt(
            {"alg": "RS256", "kid": "key-1"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 300, "jti": "  "},
        )
        titles = [f.title for f in audit_jwt(empty_jti, now=120)]
        self.assertIn("JWT jti claim is empty or not a string", titles)
        good = make_jwt(
            {"alg": "RS256", "kid": "key-1"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 300, "jti": "tok-1"},
        )
        titles = [f.title for f in audit_jwt(good, now=120)]
        self.assertNotIn("JWT jti claim is empty or not a string", titles)
        self.assertNotIn("JWT signature segment is not base64url text", titles)
        bad_sig = good.rsplit(".", 1)[0] + ".not!base64url"
        titles = [f.title for f in audit_jwt(bad_sig, now=120)]
        self.assertIn("JWT signature segment is not base64url text", titles)

    def test_jwt_noncanonical_base64url_segments_flagged(self):
        # Canonical encoding (30 Nov 2026 cycle): JWS
        # compact segments are unpadded base64url, so a
        # padded segment, padding mid-segment, or a
        # segment length no encoder can produce marks a
        # hand-built token a strict verifier rejects
        # while a lenient decoder reads it fine.
        good = make_jwt(
            {"alg": "RS256", "kid": "key-1"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 300},
        )
        titles = [f.title for f in audit_jwt(good, now=120)]
        self.assertNotIn("JWT header segment is not canonical base64url", titles)
        self.assertNotIn("JWT payload segment is not canonical base64url", titles)
        self.assertNotIn("JWT signature segment is not canonical base64url", titles)
        head, body, _sig = good.split(".")
        padded_head = head + "=" * (-len(head) % 4)
        self.assertNotEqual(padded_head, head)
        titles = [f.title for f in audit_jwt(f"{padded_head}.{body}.syntheticsignature", now=120)]
        self.assertIn("JWT header segment is not canonical base64url", titles)
        padded_body = body + "=" * (-len(body) % 4)
        self.assertNotEqual(padded_body, body)
        titles = [f.title for f in audit_jwt(f"{head}.{padded_body}.syntheticsignature", now=120)]
        self.assertIn("JWT payload segment is not canonical base64url", titles)
        for bad_sig in ("AAAAA", "AB=CD"):
            titles = [f.title for f in audit_jwt(f"{head}.{body}.{bad_sig}", now=120)]
            self.assertIn("JWT signature segment is not canonical base64url", titles)

    def test_jwt_signature_length_matches_algorithm(self):
        # Signature length: the fixed-length algorithms
        # produce exactly one signature size (an ES256
        # signature is the 64-byte r||s pair, an HS256
        # MAC is 32 bytes), so a segment decoding to any
        # other length was never produced by a signer
        # using the named algorithm. RSA-family lengths
        # follow the key size and stay unjudged.
        def with_signature(alg: str, byte_count: int) -> str:
            token = make_jwt(
                {"alg": alg, "kid": "key-1"},
                {"sub": "u", "iss": "lab", "aud": "lab", "exp": 300},
            )
            segment = (
                base64.urlsafe_b64encode(bytes(byte_count)).decode().rstrip("=")
            )
            return token.rsplit(".", 1)[0] + "." + segment

        for alg, size in (("ES256", 64), ("ES384", 96), ("HS256", 32), ("HS512", 64)):
            titles = [f.title for f in audit_jwt(with_signature(alg, size), now=120)]
            self.assertNotIn(
                "JWT signature length does not match its algorithm", titles, alg
            )
            titles = [f.title for f in audit_jwt(with_signature(alg, size - 16), now=120)]
            self.assertIn(
                "JWT signature length does not match its algorithm", titles, alg
            )
        titles = [f.title for f in audit_jwt(with_signature("RS256", 13), now=120)]
        self.assertNotIn("JWT signature length does not match its algorithm", titles)

    def test_jwt_nested_sensitive_claims_flagged(self):
        # Nested sensitive claims (30 Nov 2026 cycle):
        # a secret buried in a nested object or list is
        # just as readable as a top-level claim, since
        # the payload is only encoded, never encrypted.
        token = make_jwt(
            {"alg": "RS256", "kid": "key-1"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 300,
             "profile": {"password": "x"},
             "data": [{"api_token": "y"}]},
        )
        findings = audit_jwt(token, now=120)
        titles = [f.title for f in findings]
        self.assertIn("JWT payload contains sensitive-looking claims", titles)
        evidence = " ".join(
            f.evidence for f in findings
            if f.title == "JWT payload contains sensitive-looking claims"
        )
        self.assertIn("profile.password", evidence)
        self.assertIn("data.api_token", evidence)
        clean = make_jwt(
            {"alg": "RS256", "kid": "key-1"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 300,
             "profile": {"display_name": "lab user", "cardinality": 3}},
        )
        clean_titles = [f.title for f in audit_jwt(clean, now=120)]
        self.assertNotIn("JWT payload contains sensitive-looking claims", clean_titles)

    def test_jwt_unexpected_typ_and_distant_expiry_flagged(self):
        # Token type and distant expiry (30 Nov 2026
        # cycle): an unexpected typ invites cross-use,
        # and an expiry far ahead without iat leaves the
        # lifetime check no start point.
        odd_typ = make_jwt(
            {"alg": "RS256", "kid": "key-1", "typ": "refresh"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 300},
        )
        titles = [f.title for f in audit_jwt(odd_typ, now=120)]
        self.assertIn("JWT typ header names an unexpected token type", titles)
        good_typ = make_jwt(
            {"alg": "RS256", "kid": "key-1", "typ": "JWT"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 300},
        )
        titles = [f.title for f in audit_jwt(good_typ, now=120)]
        self.assertNotIn("JWT typ header names an unexpected token type", titles)
        distant = make_jwt(
            {"alg": "RS256", "kid": "key-1"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 120 + 40 * 86400},
        )
        titles = [f.title for f in audit_jwt(distant, now=120)]
        self.assertIn("JWT expiry is excessively far in the future", titles)
        near = make_jwt(
            {"alg": "RS256", "kid": "key-1"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 300},
        )
        titles = [f.title for f in audit_jwt(near, now=120)]
        self.assertNotIn("JWT expiry is excessively far in the future", titles)

    def test_jwt_unrecognized_alg_flagged(self):
        # Unrecognized algorithm (30 Nov 2026 cycle): JWA
        # names are a fixed case-sensitive set, so an
        # invented name or a lowercase "rs256" names no
        # real signing method.
        invented = make_jwt(
            {"alg": "RS999", "kid": "key-1"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 300},
        )
        titles = [f.title for f in audit_jwt(invented, now=120)]
        self.assertIn("JWT alg header names an unrecognized algorithm", titles)
        lowercased = make_jwt(
            {"alg": "rs256", "kid": "key-1"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 300},
        )
        titles = [f.title for f in audit_jwt(lowercased, now=120)]
        self.assertIn("JWT alg header names an unrecognized algorithm", titles)
        recognized = make_jwt(
            {"alg": "ES384", "kid": "key-1"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 300},
        )
        titles = [f.title for f in audit_jwt(recognized, now=120)]
        self.assertNotIn("JWT alg header names an unrecognized algorithm", titles)
        hmac = make_jwt(
            {"alg": "HS256", "kid": "key-1"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 300},
        )
        titles = [f.title for f in audit_jwt(hmac, now=120)]
        self.assertNotIn("JWT alg header names an unrecognized algorithm", titles)
        self.assertIn("JWT uses HMAC signing", titles)

    def test_jwt_duplicate_keys_flagged(self):
        # Duplicate keys (30 Nov 2026 cycle): a repeated
        # JSON key reads differently in first-value-wins
        # and last-value-wins parsers, so the token is
        # ambiguous by construction.
        def enc_raw(text: str) -> str:
            return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")

        header = '{"alg":"RS256","alg":"none","kid":"key-1"}'
        payload = '{"sub":"u","sub":"admin","iss":"lab","aud":"lab","exp":300}'
        token = f"{enc_raw(header)}.{enc_raw(payload)}.syntheticsignature"
        titles = [f.title for f in audit_jwt(token, now=120)]
        self.assertIn("JWT header contains duplicate keys", titles)
        self.assertIn("JWT payload contains duplicate keys", titles)
        clean = make_jwt(
            {"alg": "RS256", "kid": "key-1"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 300},
        )
        titles = [f.title for f in audit_jwt(clean, now=120)]
        self.assertNotIn("JWT header contains duplicate keys", titles)
        self.assertNotIn("JWT payload contains duplicate keys", titles)

    def test_jwt_non_object_payload_rejected(self):
        def enc_raw(text: str) -> str:
            return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")

        token = f"{enc_raw(json.dumps({'alg': 'RS256'}))}.{enc_raw('[1, 2]')}.syntheticsignature"
        titles = [f.title for f in audit_jwt(token, now=200)]
        self.assertIn("JWT could not be decoded", titles)

    def test_jwt_padded_alg_and_compound_sensitive_claims(self):
        token = make_jwt(
            {"alg": " RS256 "},
            {
                "sub": "u",
                "iss": "lab",
                "aud": "lab",
                "exp": 1_700_000_100,
                "api_key": "synthetic",
                "nested": {"session_id": "synthetic"},
            },
        )
        titles = [f.title for f in audit_jwt(token, now=1_700_000_000)]
        self.assertIn("JWT alg header is padded with whitespace", titles)
        self.assertIn("JWT payload contains sensitive-looking claims", titles)
        clean = make_jwt(
            {"alg": "RS256"},
            {"sub": "u", "iss": "lab", "aud": "lab", "exp": 1_700_000_100},
        )
        clean_titles = [f.title for f in audit_jwt(clean, now=1_700_000_000)]
        self.assertNotIn("JWT alg header is padded with whitespace", clean_titles)
        self.assertNotIn("JWT payload contains sensitive-looking claims", clean_titles)

    def test_jwt_camel_case_sensitive_claims_flagged(self):
        # Camel-case claim names split at case
        # boundaries, so userPassword, passwordHash and
        # SSNValue carry the same readable secrets as
        # their snake-case forms; passwordless and
        # cardinality remain single non-sensitive parts.
        token = make_jwt(
            {"alg": "RS256"},
            {
                "sub": "u",
                "iss": "lab",
                "aud": "lab",
                "exp": 1_700_000_100,
                "userPassword": "synthetic",
                "passwordHash": "synthetic",
                "SSNValue": "synthetic",
            },
        )
        findings = audit_jwt(token, now=1_700_000_000)
        titles = [f.title for f in findings]
        self.assertIn("JWT payload contains sensitive-looking claims", titles)
        evidence = " ".join(
            f.evidence for f in findings
            if f.title == "JWT payload contains sensitive-looking claims"
        )
        self.assertIn("userPassword", evidence)
        self.assertIn("passwordHash", evidence)
        self.assertIn("SSNValue", evidence)
        clean = make_jwt(
            {"alg": "RS256"},
            {
                "sub": "u",
                "iss": "lab",
                "aud": "lab",
                "exp": 1_700_000_100,
                "passwordless": True,
                "cardinality": 3,
            },
        )
        clean_titles = [f.title for f in audit_jwt(clean, now=1_700_000_000)]
        self.assertNotIn("JWT payload contains sensitive-looking claims", clean_titles)

    def test_jwt_padded_typ_cty_and_identity_claims(self):
        # Padded typ/cty headers and padded iss/sub/jti/aud
        # values (30 Nov 2026 cycle): whitespace-wrapped
        # names read differently across verifiers, so they
        # must not pass as the bare values.
        token = make_jwt(
            {"alg": "RS256", "typ": " JWT ", "cty": " JWT "},
            {
                "sub": " u ",
                "iss": " lab ",
                "aud": [" lab "],
                "jti": " token-1 ",
                "exp": 1_700_000_100,
            },
        )
        titles = [f.title for f in audit_jwt(token, now=1_700_000_000)]
        self.assertIn("JWT typ header is padded with whitespace", titles)
        self.assertIn("JWT cty header is padded with whitespace", titles)
        self.assertIn("JWT iss claim is padded with whitespace", titles)
        self.assertIn("JWT sub claim is padded with whitespace", titles)
        self.assertIn("JWT jti claim is padded with whitespace", titles)
        self.assertIn("JWT aud claim is padded with whitespace", titles)
        clean = make_jwt(
            {"alg": "RS256", "typ": "JWT"},
            {
                "sub": "u",
                "iss": "lab",
                "aud": "lab",
                "jti": "token-1",
                "exp": 1_700_000_100,
            },
        )
        clean_titles = [f.title for f in audit_jwt(clean, now=1_700_000_000)]
        self.assertNotIn("JWT typ header is padded with whitespace", clean_titles)
        self.assertNotIn("JWT iss claim is padded with whitespace", clean_titles)
        self.assertNotIn("JWT aud claim is padded with whitespace", clean_titles)

    def test_secret_redaction(self):
        findings = scan_secrets("api_key = 'synthetic-secret-value-123'")
        self.assertTrue(findings)
        self.assertNotIn("synthetic-secret-value-123", findings[0].evidence)
        self.assertEqual(redact("short"), "***")

    def test_secret_scan_covers_temporary_keys_and_key_blocks(self):
        findings = scan_secrets("key ASIA1234567890ABCDEF here")
        self.assertEqual([f.title for f in findings], ["Possible secret: AWS access key id"])
        for header in (
            "-----BEGIN ENCRYPTED PRIVATE KEY-----",
            "-----BEGIN PGP PRIVATE KEY BLOCK-----",
        ):
            findings = scan_secrets(header)
            self.assertEqual([f.title for f in findings], ["Possible secret: Private key block"])

    def test_secret_scan_flags_unquoted_and_json_assignments_once(self):
        env = scan_secrets("API_KEY=syntheticvalue123456")
        self.assertTrue(env)
        self.assertNotIn("syntheticvalue123456", env[0].evidence)
        js = scan_secrets('{"api_key": "synthetic-secret-value-123"}')
        self.assertTrue(js)
        self.assertNotIn("synthetic-secret-value-123", js[0].evidence)
        token = "eyJ" + "a" * 12 + "." + "b" * 12 + "." + "c" * 12
        bearer = scan_secrets(f"Authorization: Bearer {token}")
        self.assertEqual(len(bearer), 1)
        self.assertEqual(scan_secrets("api_key = load_api_key_value()"), [])

    def test_secret_scan_flags_url_embedded_credentials(self):
        # A connection string hides its password in the
        # URL userinfo, where no keyword-assignment shape
        # looks; a plain host:port link must stay clean.
        findings = scan_secrets("db = postgres://app:synthetic-pass@db.internal:5432/app")
        self.assertEqual(
            [f.title for f in findings], ["Possible secret: URL-embedded credentials"]
        )
        self.assertNotIn("synthetic-pass", findings[0].evidence)
        self.assertEqual(scan_secrets("see https://example.com:8080/docs"), [])
        self.assertEqual(scan_secrets("clone ssh://git@example.com/repo"), [])

    def test_secret_scan_ignores_documentation_placeholders(self):
        # Template values name a stand-in, not a leaked
        # literal: flagging them buries real findings in
        # noise. A value that merely looks weak still
        # counts as a leaked literal.
        self.assertEqual(scan_secrets('api_key = "your-api-key-here"'), [])
        self.assertEqual(scan_secrets('token = "xxxxxxxxxxxx"'), [])
        self.assertEqual(scan_secrets("password = 'changeme-now-please'"), [])
        self.assertEqual(scan_secrets('secret = "************"'), [])
        self.assertTrue(scan_secrets('api_key = "weak-but-real-1234"'))
        # Interpolation spellings load the value from
        # elsewhere: an env reference, a template slot
        # or an angle-bracket stand-in is not a leaked
        # literal, while a literal beside one still is.
        self.assertEqual(scan_secrets('api_key = "${API_KEY}"'), [])
        self.assertEqual(scan_secrets('token = "{{vault_token}}"'), [])
        self.assertEqual(scan_secrets('secret = "<paste-secret-here>"'), [])
        self.assertTrue(scan_secrets('api_key = "prefix-${API_KEY}-suffix"'))

    def test_secret_scan_flags_bare_provider_tokens(self):
        # Provider token formats flag wherever they appear:
        # a bare token in a comment or an Authorization
        # header carries no keyword assignment for the
        # generic pattern to see. Short lookalikes that
        # never reach a real token's length stay clean, and
        # a token inside an assignment is reported once,
        # under its format label.
        github = "ghp_" + "A" * 36
        findings = scan_secrets(f"Authorization: {github}")
        self.assertEqual([f.title for f in findings], ["Possible secret: GitHub token"])
        self.assertNotIn(github, findings[0].evidence)
        fine_grained = "github_pat_" + "B" * 40
        findings = scan_secrets(f"note {fine_grained} end")
        self.assertEqual([f.title for f in findings], ["Possible secret: GitHub token"])
        slack = "xoxb-123456789012-abcdefghijkl"
        findings = scan_secrets(f"hook {slack}")
        self.assertEqual([f.title for f in findings], ["Possible secret: Slack token"])
        google = "AIza" + "C" * 35
        findings = scan_secrets(f"key {google} here")
        self.assertEqual([f.title for f in findings], ["Possible secret: Google API key"])
        assigned = scan_secrets(f'api_key = "{github}"')
        self.assertEqual([f.title for f in assigned], ["Possible secret: GitHub token"])
        self.assertEqual(scan_secrets("ghp_short"), [])
        self.assertEqual(scan_secrets("AIza" + "C" * 10), [])
        self.assertEqual(scan_secrets("xoxb-short"), [])

    def test_secret_scan_flags_payment_and_provider_keys(self):
        # Payment and model-provider keys carry
        # unambiguous shapes that flag wherever they
        # appear, like the other provider tokens. The
        # publishable pk_ spelling is designed to ship
        # in client code and short lookalikes never
        # reach a real key's length, so both stay clean.
        stripe = "sk_live_" + "A" * 24
        findings = scan_secrets(f"config {stripe} end")
        self.assertEqual([f.title for f in findings], ["Possible secret: Stripe secret key"])
        self.assertNotIn(stripe, findings[0].evidence)
        restricted = "rk_test_" + "B" * 24
        findings = scan_secrets(f"note {restricted}")
        self.assertEqual([f.title for f in findings], ["Possible secret: Stripe secret key"])
        provider = "sk-proj-" + "C" * 40
        findings = scan_secrets(f"key {provider} here")
        self.assertEqual(
            [f.title for f in findings], ["Possible secret: Model provider API key"]
        )
        self.assertNotIn(provider, findings[0].evidence)
        legacy = "sk-" + "D" * 48
        findings = scan_secrets(f"key {legacy} here")
        self.assertEqual(
            [f.title for f in findings], ["Possible secret: Model provider API key"]
        )
        self.assertEqual(scan_secrets("pk_live_" + "A" * 24), [])
        self.assertEqual(scan_secrets("sk_live_short"), [])
        self.assertEqual(scan_secrets("sk-short"), [])

    def test_secret_scan_flags_passwd_and_key_assignments(self):
        # The generic assignment shape must see the other
        # spellings a leaked literal hides behind: passwd
        # names the same password as password, and a
        # private_key or access_key assignment carries the
        # same literal as an api_key one. A path variable
        # that merely ends in those words, a placeholder,
        # and a loader call stay clean.
        for text in (
            'passwd = "synthetic-pass-value-123"',
            'private_key = "synthetic-key-value-123"',
            'access_key = "synthetic-key-value-123"',
            '{"private_key": "synthetic-key-value-123"}',
            "DB_PASSWD=syntheticvalue123456",
        ):
            findings = scan_secrets(text)
            self.assertEqual(
                [f.title for f in findings],
                ["Possible secret: Generic API key assignment"],
                text,
            )
            self.assertNotIn("synthetic", findings[0].evidence)
        self.assertEqual(scan_secrets('private_key_path = "/home/user/key.pem"'), [])
        self.assertEqual(scan_secrets('passwd_file = "/etc/passwd"'), [])
        self.assertEqual(scan_secrets('private_key = "your-private-key-here"'), [])
        self.assertEqual(scan_secrets("private_key = load_private_key_value()"), [])


class ManifestSourcePolicyTests(unittest.TestCase):
    def test_package_json_unpinned(self):
        findings = audit_manifest("package.json", json.dumps({"dependencies": {"demo": "*"}}))
        self.assertEqual(findings[0].severity, "medium")

    def test_package_json_non_object_and_range_shapes_flagged(self):
        # Valid JSON whose root is not an object is not a
        # manifest and must report instead of crashing the
        # audit. Ranges also hide as x-ranges, partial
        # versions and unions, and non-registry specifiers
        # hide as hosted shortcuts and local paths; an
        # exact pin and a prerelease tag that merely
        # contains "http" stay unflagged.
        for payload in ("[1, 2]", '"text"', "42", "null"):
            titles = [f.title for f in audit_manifest("package.json", payload)]
            self.assertIn("package.json is not an object", titles, payload)
        ranged = audit_manifest(
            "package.json",
            json.dumps(
                {
                    "dependencies": {
                        "xrange": "1.2.x",
                        "partial": "1.2",
                        "union": "1.2.3 || >=2.0.0",
                        "hosted": "github:user/repo",
                        "shorthand": "user/repo",
                        "local": "file:../local",
                        "blank": "",
                        "numeric": 12,
                    },
                    "optionalDependencies": {"optional": "*"},
                }
            ),
        )
        ranged_titles = [f.title for f in ranged]
        self.assertIn("Loose version range: xrange", ranged_titles)
        self.assertIn("Loose version range: partial", ranged_titles)
        self.assertIn("Loose version range: union", ranged_titles)
        self.assertIn("Dependency from URL/VCS: hosted", ranged_titles)
        self.assertIn("Dependency from URL/VCS: shorthand", ranged_titles)
        self.assertIn("Dependency from URL/VCS: local", ranged_titles)
        self.assertIn("Unpinned dependency: blank", ranged_titles)
        self.assertIn("Unpinned dependency: numeric", ranged_titles)
        self.assertIn("Unpinned dependency: optional", ranged_titles)
        exact = audit_manifest(
            "package.json",
            json.dumps({"dependencies": {"pinned": "1.2.3", "pre": "1.0.0-http.1"}}),
        )
        self.assertEqual(exact, [])

    def test_package_json_dist_tags_flagged_unpinned(self):
        # A bare word that is not a version is an npm
        # dist-tag ("next", "beta"): npm resolves it to
        # whatever release the tag points at today, so
        # the installed release drifts exactly like
        # "latest" while looking like a deliberate pin.
        # Exact versions, including v-prefixed and
        # prerelease spellings, name one release and
        # stay unflagged.
        tagged = [f.title for f in audit_manifest(
            "package.json",
            json.dumps({"dependencies": {"a": "next", "b": "beta", "c": "canary-2"}}),
        )]
        self.assertIn("Unpinned dependency: a", tagged)
        self.assertIn("Unpinned dependency: b", tagged)
        self.assertIn("Unpinned dependency: c", tagged)
        exact = audit_manifest(
            "package.json",
            json.dumps(
                {"dependencies": {"pinned": "1.2.3", "vpin": "v1.2.3", "pre": "1.2.3-beta.1"}}
            ),
        )
        self.assertEqual(exact, [])

    def test_requirements_unpinned(self):
        findings = audit_manifest("requirements.txt", "requests>=2\n")
        self.assertTrue(findings)

    def test_requirements_option_and_hash_lines_are_not_requirements(self):
        # --hash continuation lines belong to the pinned
        # requirement above them, and -r/--index-url lines
        # configure the install instead of naming one:
        # judging them as unpinned requirements flags the
        # most strictly pinned files. An editable install
        # still names a source and flags as URL/VCS, and
        # a "*" inside an inline comment must not read as
        # a wildcard pin.
        pinned = audit_manifest(
            "requirements.txt",
            "requests==2.31.0 \\\n"
            "    --hash=sha256:abc123\n"
            "-r base.txt\n"
            "--index-url https://index.example.test/simple\n",
        )
        self.assertEqual(pinned, [])
        editable = [f.title for f in audit_manifest(
            "requirements.txt",
            "-e git+https://example.test/repo.git#egg=demo\n",
        )]
        self.assertIn("Requirement from URL/VCS", editable)
        commented = audit_manifest(
            "requirements.txt", "requests==2.31.0  # pinned * exactly\n"
        )
        self.assertEqual(commented, [])

    def test_requirements_insecure_index_options_flagged(self):
        # --trusted-host tells pip to accept a host
        # whose TLS certificate is invalid, and a
        # plaintext http index serves package files to
        # whoever sits on the path: both weaken the
        # download itself, so the option line flags
        # even though it names no requirement. An https
        # index keeps both protections and stays clean,
        # and the flagged option must not also read as
        # an unpinned requirement.
        trusted = [f.title for f in audit_manifest(
            "requirements.txt",
            "--trusted-host pypi.example.test\nrequests==2.31.0\n",
        )]
        self.assertEqual(
            trusted, ["Requirement trusts a host without TLS verification"]
        )
        trusted_equals = [f.title for f in audit_manifest(
            "requirements.txt", "--trusted-host=pypi.example.test\n"
        )]
        self.assertIn("Requirement trusts a host without TLS verification", trusted_equals)
        for option in (
            "--index-url http://index.example.test/simple\n",
            "--extra-index-url http://index.example.test/simple\n",
            "-i http://index.example.test/simple\n",
        ):
            titles = [f.title for f in audit_manifest("requirements.txt", option)]
            self.assertIn("Requirement index uses plaintext HTTP", titles, option)
        secure = audit_manifest(
            "requirements.txt",
            "--index-url https://index.example.test/simple\n"
            "--extra-index-url https://extra.example.test/simple\n"
            "requests==2.31.0\n",
        )
        self.assertEqual(secure, [])

    def test_python_manifest_wildcard_pins_and_direct_urls_flagged(self):
        # A wildcard equality (==2.31.*) admits every
        # release in the range, so the == sign alone
        # must not read as an exact pin; an environment
        # marker's own == must not pin the requirement
        # either; and a direct URL reference installs
        # from outside the registry. Exact pins, with
        # or without a marker, stay unflagged.
        wildcard = [f.title for f in audit_manifest("requirements.txt", "requests==2.31.*\n")]
        self.assertIn("Wildcard-pinned Python requirement", wildcard)
        marker_only = [f.title for f in audit_manifest(
            "requirements.txt", 'requests; python_version == "3.11"\n'
        )]
        self.assertIn("Unpinned Python requirement", marker_only)
        direct = [f.title for f in audit_manifest(
            "requirements.txt",
            "requests @ https://files.example.test/requests-2.31.0.tar.gz\n",
        )]
        self.assertIn("Requirement from URL/VCS", direct)
        bare_url = [f.title for f in audit_manifest(
            "requirements.txt", "https://files.example.test/pkg-1.0.tar.gz\n"
        )]
        self.assertIn("Requirement from URL/VCS", bare_url)
        exact = audit_manifest("requirements.txt", "requests==2.31.0\n")
        self.assertEqual(exact, [])
        exact_marker = audit_manifest(
            "requirements.txt", 'requests==2.31.0; python_version < "3.12"\n'
        )
        self.assertEqual(exact_marker, [])
        pyproject_wildcard = [f.title for f in audit_manifest(
            "pyproject.toml", 'dependencies = ["requests==2.31.*"]'
        )]
        self.assertIn("Loose Python dependency range: requests", pyproject_wildcard)
        pyproject_direct = [f.title for f in audit_manifest(
            "pyproject.toml",
            'dependencies = ["requests @ https://files.example.test/requests-2.31.0.tar.gz"]',
        )]
        self.assertIn("Python dependency from URL/VCS: requests", pyproject_direct)
        pyproject_exact = audit_manifest(
            "pyproject.toml", 'dependencies = ["requests==2.31.0"]'
        )
        self.assertEqual(pyproject_exact, [])
        # A bare URL string elsewhere in the file (a
        # homepage link) names no dependency and must
        # not flag as one.
        pyproject_homepage = audit_manifest(
            "pyproject.toml",
            'Homepage = "https://example.test/project"\n'
            'dependencies = ["requests==2.31.0"]',
        )
        self.assertEqual(pyproject_homepage, [])

    def test_source_patterns(self):
        findings = audit_source("eval(user_input)\nrequests.get(url, verify=False)")
        titles = [f.title for f in findings]
        self.assertIn("eval/exec usage", titles)
        self.assertIn("Disabled TLS verification", titles)

    def test_source_dynamic_code_construction_flagged(self):
        # Code built from a string runs with the same
        # reach as eval: the Function constructor
        # compiles its argument, and a timer handed a
        # string evaluates it when it fires. A timer
        # handed a function reference stays clean.
        for code in (
            "const run = new Function('return ' + expr)",
            'setTimeout("alert(1)", 100)',
            "setInterval('poll()', 1000)",
            "setTimeout(`run(${name})`, 50)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Dynamic code construction", titles, code)
        for code in (
            "setTimeout(poll, 1000)",
            "setTimeout(() => poll(), 1000)",
            "setInterval(tick, 250)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Dynamic code construction", titles, code)

    def test_source_node_shell_entry_points_flagged(self):
        # execSync runs through a shell unconditionally,
        # and spawn/spawnSync join it when their options
        # ask for a shell. A spawn with an argument
        # array and no shell option stays clean.
        for code in (
            "child_process.execSync(cmd)",
            "execSync('ls ' + dir)",
            "spawn(cmd, args, { shell: true })",
            "child_process.spawnSync(build_cmd(x), [], { shell: true })",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Shell command execution", titles, code)
        for code in (
            "spawn('ls', ['-la'])",
            "child_process.spawnSync('git', ['status'])",
            "spawn(cmd, args, { shell: false })",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Shell command execution", titles, code)

    def test_source_jwt_verification_disabled_flagged(self):
        # A token decoded without signature checking is
        # trusted on its own say-so: verify_signature
        # off, an unverified decode call, or the "none"
        # algorithm all accept forged tokens. A decode
        # with pinned algorithms stays clean.
        for code in (
            "jwt.decode(token, options={'verify_signature': False})",
            "jwt.decode(token, verify=False)",
            "jwt.decode(build_token(x), verify=False)",
            "jwt.decode(token, key, algorithms=['none'])",
            "jwt.decode(token, key, algorithm='none')",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("JWT verification disabled", titles, code)
        safe = [
            f.title
            for f in audit_source("jwt.decode(token, key, algorithms=['HS256'])")
        ]
        self.assertNotIn("JWT verification disabled", safe)

    def test_source_weak_cipher_mode_flagged(self):
        # ECB leaks the message shape block by block,
        # and the DES and RC4 spellings name ciphers
        # with broken key strength. Authenticated modes
        # stay clean.
        for code in (
            "cipher = AES.new(key, AES.MODE_ECB)",
            'Cipher.getInstance("AES/ECB/PKCS5Padding")',
            "crypto.createCipheriv('aes-256-ecb', key, iv)",
            'Cipher.getInstance("DES/CBC/PKCS5Padding")',
            'Cipher.getInstance("RC4")',
            "cipher = DES.new(key, DES.MODE_CBC)",
            "cipher = ARC4.new(key)",
            "aes.Mode = CipherMode.ECB;",
            "var aes = new AesManaged { Mode = CipherMode.ECB, Padding = PaddingMode.PKCS7 };",
            "using var aes = Aes.Create(); aes.Mode = CipherMode.ECB;",
            # DES, RC4 and Blowfish stay broken in every
            # mode, so the weak algorithm name flags
            # wherever it is chosen, not only in ECB:
            # Node createCipher/createCipheriv, Java
            # getInstance with DESede (3DES) and
            # Blowfish, PHP openssl_encrypt/decrypt,
            # Go des/rc4 NewCipher, Ruby
            # OpenSSL::Cipher.new, PyCryptodome
            # Blowfish.new.
            "crypto.createCipheriv('des', key, iv)",
            "crypto.createCipheriv('des-ede3-cbc', key, iv)",
            "crypto.createCipheriv('rc4', key, iv)",
            "crypto.createCipheriv('blowfish', key, iv)",
            'Cipher.getInstance("DESede")',
            'Cipher.getInstance("DESede/CBC/PKCS5Padding")',
            'Cipher.getInstance("Blowfish")',
            'openssl_encrypt($data, "DES-ECB", $key)',
            'openssl_decrypt($data, "RC4", $key)',
            'openssl_encrypt($data, "BF-CBC", $key)',
            'block, _ := des.NewCipher(key)',
            'block, _ := des.NewTripleDESCipher(key)',
            'c, _ := rc4.NewCipher(key)',
            "cipher = OpenSSL::Cipher.new('DES-EDE3-CBC')",
            "cipher = OpenSSL::Cipher.new('BF-CBC')",
            "cipher = Blowfish.new(key, Blowfish.MODE_CBC)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Weak cipher mode", titles, code)
        for code in (
            "cipher = AES.new(key, AES.MODE_GCM)",
            'Cipher.getInstance("AES/GCM/NoPadding")',
            "crypto.createCipheriv('aes-256-gcm', key, iv)",
            "aes.Mode = CipherMode.CBC;",
            "using var aes = Aes.Create(); aes.Mode = CipherMode.GCM;",
            'openssl_encrypt($data, "AES-256-GCM", $key)',
            'block, _ := aes.NewCipher(key)',
            "cipher = OpenSSL::Cipher.new('AES-256-GCM')",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Weak cipher mode", titles, code)

    def test_source_world_writable_permissions_flagged(self):
        # A world-writable mode lets any local account
        # rewrite the file. Owner-only modes stay clean.
        # The same mode rides Go's os.Chmod and the
        # os.File.Chmod method (capital C), and the
        # mode argument of os.OpenFile, os.WriteFile,
        # os.Mkdir and os.MkdirAll.
        for code in (
            "os.chmod(path, 0o777)",
            "os.chmod(path, 0777)",
            "target.chmod(0o777)",
            "chmod 777 uploads",
            "os.makedirs(path, mode=0o777)",
            "os.Chmod(path, 0777)",
            "f.Chmod(0777)",
            "f, err := os.OpenFile(name, os.O_CREATE|os.O_WRONLY, 0777)",
            "err := os.WriteFile(name, data, 0o777)",
            "err := os.Mkdir(dir, 0777)",
            "err := os.MkdirAll(dir, 0777)",
            "err := ioutil.WriteFile(name, data, 0777)",
            "err := os.WriteFile(filepath.Join(dir, name), data, 0777)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("World-writable permissions", titles, code)
        for code in (
            "os.chmod(path, 0o600)",
            "target.chmod(0o640)",
            "chmod 750 uploads",
            "os.Chmod(path, 0644)",
            "f.Chmod(0600)",
            "f, err := os.OpenFile(name, os.O_RDONLY, 0644)",
            "err := os.WriteFile(name, data, 0600)",
            "err := os.Mkdir(dir, 0755)",
            "err := os.MkdirAll(dir, 0755)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("World-writable permissions", titles, code)

    def test_source_permissive_cors_wildcard_flagged(self):
        # A wildcard CORS origin lets any website read
        # the response in a visitor's browser. A named
        # origin stays clean.
        for code in (
            "response.headers['Access-Control-Allow-Origin'] = '*'",
            'app.add_middleware(CORSMiddleware, allow_origins=["*"])',
            "CORS(app, origins='*')",
            "cors({ origin: '*' })",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Permissive CORS wildcard", titles, code)
        for code in (
            "response.headers['Access-Control-Allow-Origin'] = 'https://example.com'",
            'app.add_middleware(CORSMiddleware, allow_origins=["https://example.com"])',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Permissive CORS wildcard", titles, code)

    def test_source_ssrf_dynamic_url_flagged(self):
        # A request URL built by string formatting lets
        # whoever controls the interpolated value steer
        # the request (SSRF). A literal URL stays clean.
        for code in (
            'requests.get(f"https://internal/{host}/admin")',
            'requests.post("https://api.example.com/" + path)',
            'httpx.get("https://api.example.com/%s" % target)',
            'urlopen("https://api.example.com/{}".format(target))',
            "fetch(`https://api.example.com/${target}`)",
            'axios.get(f"https://internal/{host}/admin")',
            'axios.post("https://api.example.com/" + path)',
            'http.Get("https://api.example.com/" + target)',
            'https.get("https://api.example.com/%s" % target)',
            'got(f"https://internal/{host}")',
            "axios.get(`https://api.example.com/${target}`)",
            "https.get(`https://api.example.com/${target}`)",
            "new URL(userInput).openConnection()",
            'new URL("https://api.example.com/" + id).openConnection()',
            'new URL(request.getParameter("url")).openConnection()',
            "new URL(target).openStream()",
            "file_get_contents($url)",
            "file_get_contents($targetUrl)",
            "file_get_contents($_GET['url'])",
            'file_get_contents($_REQUEST["endpoint"])',
            'file_get_contents("https://api.example.com/" . $id)',
            'file_get_contents("https://api.example.com/$id")',
            'file_get_contents("https://api.example.com/{$id}")',
            'file_get_contents(sprintf("https://api.example.com/%s", $id))',
            "file_get_contents(sprintf('https://api.example.com/%s', $_GET['id']))",
            'file_get_contents(sprintf("https://api.example.com/$id"))',
            "file_get_contents(vsprintf('https://api.example.com/%s', $args))",
            'curl_init(sprintf("https://api.example.com/users/%d", $uid))',
            'curl_setopt($ch, CURLOPT_URL, sprintf("https://api.example.com/%s", $path))',
            "fopen(sprintf('https://example.com/%s', $file), 'r')",
            "readfile(vsprintf('https://example.com/%s', $args))",
            "curl_init($url)",
            "curl_setopt($ch, CURLOPT_URL, $url)",
            'curl_init("https://api.example.com/" . $id)',
            'curl_setopt($ch, CURLOPT_URL, "https://api.example.com/" . $id)',
            "fopen($url, 'r')",
            "readfile($targetUrl)",
            # Ruby open-uri and Net::HTTP, C#
            # HttpClient/WebClient, and Java
            # RestTemplate/URI.create build the same
            # dynamic URL in their own clients.
            'data = URI.open("https://api.example.com/" + user_id)',
            'data = URI.open(params[:url])',
            'data = URI.open("https://api.example.com/#{user_id}")',
            'resp = Net::HTTP.get(URI("https://api.example.com/" + id))',
            'resp = Net::HTTP.get(URI(params[:url]))',
            'data = open("https://api.example.com/" + id)',
            'var r = await client.GetAsync("https://api.example.com/" + id);',
            'var s = await httpClient.GetStringAsync($"https://api.example.com/{id}");',
            'var r = await client.PostAsync("https://api.example.com/" + path, content);',
            'var s = new WebClient().DownloadString("https://api.example.com/" + id);',
            'restTemplate.getForObject("https://api.example.com/" + id, String.class);',
            'restTemplate.getForObject(String.format("https://api.example.com/%s", id), String.class);',
            'URI.create("https://api.example.com/" + id);',
            'client.send(HttpRequest.newBuilder(URI.create(request.getParameter("url")))'
            '.build(), BodyHandlers.ofString());',
            # Go builds the same dynamic URL with
            # fmt.Sprintf, a request-param URL, or a
            # NewRequest from either shape; C# builds
            # it with string.Format for the *Async
            # clients.
            'resp, err := http.Get(fmt.Sprintf("https://api.example.com/%s", id))',
            'resp, err := client.Get(fmt.Sprintf("https://api.example.com/users/%d", uid))',
            'resp, err := http.Get(fmt.Sprintf(`https://api.example.com/%s`, id))',
            'resp, err := httpClient.Post(fmt.Sprintf("https://api.example.com/%s", id), "application/json", body)',
            'resp, err := http.Get(r.URL.Query().Get("url"))',
            'resp, err := client.Get(r.FormValue("endpoint"))',
            'resp, err := http.Get(r.PostFormValue("endpoint"))',
            'resp, err := client.Get(r.Header.Get("X-Endpoint"))',
            'req, err := http.NewRequest("GET", "https://api.example.com/" + id, nil)',
            'req, err := http.NewRequest("GET", fmt.Sprintf("https://api.example.com/%s", id), nil)',
            'req, err := http.NewRequestWithContext(ctx, "GET", r.URL.Query().Get("url"), nil)',
            'var r = await client.GetAsync(string.Format("https://api.example.com/{0}", id));',
            'var r = await client.PostAsync(string.Format("https://api.example.com/{0}", path), content);',
            'var s = await httpClient.GetStringAsync(String.Format("https://api.example.com/{0}", id));',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("SSRF-prone dynamic URL", titles, code)
        for code in (
            'requests.get("https://api.example.com/v1/status")',
            "requests.get(url, verify=False)",
            "fetch('https://api.example.com/v1/status')",
            'axios.get("https://api.example.com/v1/status")',
            'http.Get("https://api.example.com/v1/status")',
            'got("https://api.example.com/v1/status")',
            "axios.get(`https://api.example.com/v1/status`)",
            'new URL("https://api.example.com/data").openConnection()',
            'file_get_contents("https://api.example.com/data")',
            "file_get_contents('/var/www/data.json')",
            "file_get_contents($path)",
            "file_get_contents($localFile)",
            "file_get_contents($_GET['file'])",
            "curl_init()",
            'curl_init("https://api.example.com/data")',
            'curl_setopt($ch, CURLOPT_URL, "https://api.example.com/data")',
            "fopen('/var/log/app.log', 'r')",
            "fopen($path, 'r')",
            "readfile('/var/www/report.pdf')",
            'file_get_contents(sprintf("https://api.example.com/data"))',
            "file_get_contents(sprintf('/var/www/%s.json', $name))",
            'file_get_contents(sprintf("https://api.example.com/%s", "static"))',
            'file_get_contents(sprintf("https://api.example.com/100%%"))',
            'data = URI.open("https://api.example.com/data")',
            'resp = Net::HTTP.get(URI("https://api.example.com/data"))',
            'data = open("file-" + name)',
            'data = URI.open("file-" + name)',
            'var r = await client.GetAsync("https://api.example.com/data");',
            'var r = await client.GetAsync(url);',
            'restTemplate.getForObject("https://api.example.com/data", String.class);',
            'URI.create("https://api.example.com/data");',
            'URI.create("urn:example:" + id);',
            'window.open("https://example.com/" + id);',
            'File.open("report-" + name);',
            # A fmt.Sprintf with no placeholder, a
            # literal-only argument, or a local path
            # format string builds no dynamic URL, and
            # a string.Format with no {0} placeholder
            # builds a fixed one; a literal NewRequest
            # URL stays clean too.
            'resp, err := http.Get(fmt.Sprintf("https://api.example.com/100%%"))',
            'resp, err := http.Get(fmt.Sprintf("/var/www/%s.json", name))',
            'resp, err := http.Get(fmt.Sprintf("https://api.example.com/%s", "static"))',
            'var r = await client.GetAsync(string.Format("https://api.example.com/data", id));',
            'req, err := http.NewRequest("GET", "https://api.example.com/data", nil)',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("SSRF-prone dynamic URL", titles, code)

    def test_source_cookie_without_httponly_flagged(self):
        # A cookie set without HttpOnly is readable by
        # any script on the page. The httponly=True
        # spelling stays clean.
        for code in (
            'response.set_cookie("sid", value)',
            'response.set_cookie("sid", build_value(x), secure=True)',
            "document.cookie = 'sid=' + value",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Cookie without HttpOnly", titles, code)
        for code in (
            'response.set_cookie("sid", value, httponly=True, secure=True)',
            'response.set_cookie("sid", build_value(x), httponly=True)',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Cookie without HttpOnly", titles, code)

    def test_source_shell_true_behind_nested_calls(self):
        # shell=True may sit behind nested call
        # parentheses (subprocess.run(build_cmd(x),
        # shell=True)); the flag must flag at any
        # nesting depth the argument scan can see,
        # while a plain argument list stays unflagged.
        for code in (
            "subprocess.run(build_cmd(x), shell=True)",
            "subprocess.Popen(build_cmd(quote(arg)), shell=True)",
            "subprocess.run(\n    build_cmd(x),\n    shell=True,\n)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Shell command execution", titles, code)
        safe = [f.title for f in audit_source("subprocess.run(build_cmd(x), check=True)")]
        self.assertNotIn("Shell command execution", safe)

    def test_source_shell_true_in_check_helpers(self):
        # check_call and check_output take the same
        # shell flag as run: a shell=True there runs the
        # command through a shell just as surely, so the
        # entry-point spelling must not hide it. The
        # same helpers with an argument list stay clean.
        for code in (
            "subprocess.check_call(cmd, shell=True)",
            "subprocess.check_output(build_cmd(x), shell=True)",
            "subprocess.check_output(\n    build_cmd(x),\n    shell=True,\n)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Shell command execution", titles, code)
        for code in (
            "subprocess.check_call(cmd, check=True)",
            "subprocess.check_output(build_cmd(x))",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Shell command execution", titles, code)

    def test_source_always_shell_helpers_flagged(self):
        # os.popen and the getoutput helpers run their
        # command through a shell unconditionally: no
        # shell=True spelling exists to catch, so the
        # entry points themselves must flag. Plain
        # argument-list subprocess calls stay clean.
        for code in (
            "os.popen(cmd).read()",
            "subprocess.getoutput(cmd)",
            "subprocess.getstatusoutput(cmd)",
            "commands.getoutput(cmd)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Shell command execution", titles, code)
        safe = [f.title for f in audit_source("subprocess.run(cmd, check=True)")]
        self.assertNotIn("Shell command execution", safe)

    def test_source_joblib_and_shelve_loads_flagged(self):
        # joblib loads persisted objects through pickle
        # by default, and shelve stores its values
        # pickled, so both spellings unpickle under
        # names the pickle check never sees. Saving
        # with joblib and the safe JSON loaders stay
        # clean.
        for code in (
            "model = joblib.load('model.pkl')",
            "db = shelve.open('state.db')",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Unsafe deserialization", titles, code)
        for code in (
            "joblib.dump(model, 'model.pkl')",
            "data = json.load(handle)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Unsafe deserialization", titles, code)

    def test_source_insecure_temp_file_flagged(self):
        # mktemp and tmpnam only invent a name, so the
        # path can be claimed before the file is
        # created; the atomic creation spellings stay
        # clean.
        for code in ("path = tempfile.mktemp()", "name = os.tmpnam()"):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Insecure temporary file", titles, code)
        for code in (
            "fd, path = tempfile.mkstemp()",
            "f = tempfile.NamedTemporaryFile(delete=False)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Insecure temporary file", titles, code)

    def test_source_weak_hash_string_forms_flagged(self):
        # The weak algorithm also rides as a string
        # argument (createHash('md5'), hashlib.new,
        # MessageDigest.getInstance("SHA-1")) under
        # spellings the bare md5(/sha1( check never
        # sees; the strong spellings stay clean.
        for code in (
            "crypto.createHash('md5')",
            'createHash("sha1")',
            "crypto.createHash('sha-1')",
            "hashlib.new('md5')",
            "hashlib.new('sha-1')",
            'MessageDigest.getInstance("SHA-1")',
            'MessageDigest.getInstance("MD5")',
            "CryptoJS.MD5(data)",
            "CryptoJS.SHA1(data)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Weak hash for security", titles, code)
        for code in (
            "crypto.createHash('sha256')",
            "crypto.createHash('sha-256')",
            "hashlib.new('sha256')",
            "hashlib.new('sha-256')",
            'MessageDigest.getInstance("SHA-256")',
            "CryptoJS.SHA256(data)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Weak hash for security", titles, code)

    def test_source_html_sinks_and_tls_bypass_spellings(self):
        # innerHTML is only one HTML injection sink:
        # outerHTML, insertAdjacentHTML, document.write
        # and dangerouslySetInnerHTML parse markup the
        # same way, and += appends markup just as =
        # assigns it. CERT_NONE and the unverified
        # context factory disable TLS verification under
        # spellings the verify=False check never sees.
        sinks = [
            "el.outerHTML = markup",
            "el.insertAdjacentHTML('beforeend', markup)",
            "document.write(markup)",
            "document.writeln(markup)",
            "<div dangerouslySetInnerHTML={{__html: markup}} />",
        ]
        for code in sinks:
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Unsafe HTML sink", titles, code)
        appended = [f.title for f in audit_source("el.innerHTML += markup")]
        self.assertIn("innerHTML assignment", appended)
        safe = [f.title for f in audit_source("el.textContent = markup")]
        self.assertNotIn("Unsafe HTML sink", safe)
        self.assertNotIn("innerHTML assignment", safe)
        for code in (
            "ctx.verify_mode = ssl.CERT_NONE",
            "ctx = ssl._create_unverified_context()",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Disabled TLS verification", titles, code)
        verified = [f.title for f in audit_source("ctx.verify_mode = ssl.CERT_REQUIRED")]
        self.assertNotIn("Disabled TLS verification", verified)

    def test_source_tls_bypass_in_other_stacks(self):
        # The verification switch wears other names
        # outside Python and Node: Go's
        # InsecureSkipVerify skips the handshake
        # check, curl's VERIFYPEER and VERIFYHOST
        # options turn peer and hostname checking
        # off, and check_hostname=False leaves a
        # context verifying the chain but not the
        # name. The verifying spellings of the same
        # options stay clean.
        for code in (
            "cfg := &tls.Config{InsecureSkipVerify: true}",
            "curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);",
            "curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, 0);",
            "curl_setopt_array($ch, [CURLOPT_SSL_VERIFYPEER => false]);",
            "curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);",
            "curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 1);",
            "ctx.check_hostname = False",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Disabled TLS verification", titles, code)
        for code in (
            "cfg := &tls.Config{InsecureSkipVerify: false}",
            "curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);",
            "curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);",
            "ctx.check_hostname = True",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Disabled TLS verification", titles, code)

    def test_source_node_tls_kill_switch_flagged(self):
        # The Node runtime kill switch disables TLS
        # verification for every connection in the
        # process when set to 0, whether the setting
        # rides in code or in an env file, under a
        # spelling no verify=False check sees. Set
        # to 1 it leaves verification on.
        for code in (
            'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0"',
            "export NODE_TLS_REJECT_UNAUTHORIZED='0'",
            "NODE_TLS_REJECT_UNAUTHORIZED=0",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Disabled TLS verification", titles, code)
        for code in (
            'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "1"',
            "NODE_TLS_REJECT_UNAUTHORIZED=1",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Disabled TLS verification", titles, code)

    def test_source_framework_html_sinks_flagged(self):
        # The framework spellings parse markup just as
        # innerHTML does: a .html() call carrying an
        # argument sets innerHTML, a v-html binding
        # renders raw markup, and a
        # bypassSecurityTrustHtml/Script call marks
        # untrusted text as trusted. The argument-free
        # .html() getter only reads markup, and
        # insertAdjacentText inserts text, so both
        # stay clean.
        for code in (
            "$('#panel').html(markup)",
            "$('#panel').html(build_markup(x))",
            '<div v-html="markup"></div>',
            "trusted = sanitizer.bypassSecurityTrustHtml(markup)",
            "trusted = sanitizer.bypassSecurityTrustScript(code)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Unsafe HTML sink", titles, code)
        for code in (
            "current = $('#panel').html()",
            "el.insertAdjacentText('beforeend', text)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Unsafe HTML sink", titles, code)

    def test_source_reflected_xss_in_php_and_java_flagged(self):
        # The reflected XSS sink is JS/TS-only no
        # longer: PHP echoes a superglobal straight
        # to the page, and Java writes a request
        # parameter to the response writer. A fixed
        # string, a bare variable and the escaped
        # spellings (htmlspecialchars, Encode.forHtml
        # / escapeHtml) stay clean.
        for code in (
            "echo $_GET['q'];",
            'echo "Hello " . $_GET[\'name\'];',
            "print $_POST['x'];",
            "<?= $_GET['x'] ?>",
            "echo $_REQUEST['q'];",
            "echo $_COOKIE['theme'];",
            "printf(\"%s\", $_GET['q']);",
            "printf($_GET['q']);",
            "vprintf(\"%s\", array($_POST['x']));",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Reflected XSS in PHP output", titles, code)
        for code in (
            'response.getWriter().write(request.getParameter("q"));',
            'response.getWriter().println(request.getParameterValues("q")[0]);',
            'out.print(request.getParameter("q"));',
            'response.getWriter().write(request.getHeader("X-Foo"));',
            'response.getWriter().print(request.getQueryString());',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Reflected XSS in Java output", titles, code)
        for code in (
            'echo "Hello";',
            "echo $name;",
            "echo htmlspecialchars($_GET['q']);",
            "printf(\"%s\", htmlspecialchars($_GET['q']));",
            "vprintf(\"%s\", array(htmlspecialchars($_POST['x'])));",
            "echo $_SERVER['REMOTE_ADDR'];",
            'response.getWriter().write("Hello");',
            "out.println(escaped);",
            'response.getWriter().write(Encode.forHtml(request.getParameter("q")));',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Reflected XSS in PHP output", titles, code)
            self.assertNotIn("Reflected XSS in Java output", titles, code)

    def test_source_php_interpolated_superglobal_echoed_via_variable_flagged(
        self,
    ):
        # The echo / print branches only see a
        # superglobal on the same line as the output
        # call, so a value interpolated into a
        # double-quoted string, assigned to a
        # variable and echoed later audited clean
        # even though the same request value reaches
        # the page. Taint flows through the
        # assignment (interpolation, concatenation
        # or a direct read), through a plain
        # reassignment and through .= appends, and
        # an echo / print / <?= of the tainted
        # variable flags. A value never echoed, a
        # value reassigned to a fixed string, and a
        # value wrapped in htmlspecialchars stay
        # clean.
        for code in (
            '$msg = "Hello $_GET[\'name\']";\n'
            'echo $msg;',
            '$msg = "Hello {$_GET[\'name\']}";\n'
            'echo $msg;',
            '$msg = "Hello $_GET[name]";\n'
            'print $msg;',
            '$msg = "Hello $_POST[\'x\']";\n'
            '<?= $msg ?>',
            '$msg = "Hello " . $_GET[\'name\'];\n'
            'echo $msg;',
            "$name = $_GET['q'];\n"
            'echo $name;',
            '$msg = "Hello $_GET[name]";\n'
            'echo "Hi " . $msg;',
            '$msg = "Hello $_GET[name]";\n'
            '$msg .= " bye";\n'
            'echo $msg;',
            '$msg = "Hello $_GET[name]";\n'
            '$greeting = $msg;\n'
            'echo $greeting;',
            "$msg = $_GET['q'];\n"
            'printf("%s", $msg);',
            "$msg = $_GET['q'];\n"
            'vprintf("%s", array($msg));',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Reflected XSS in PHP output", titles, code)
            self.assertEqual(
                titles.count("Reflected XSS in PHP output"), 1, code
            )
        for code in (
            '$msg = "Hello $name";\n'
            'echo $msg;',
            '$msg = htmlspecialchars($_GET[\'q\']);\n'
            'echo $msg;',
            '$msg = "Hello $_GET[name]";\n'
            'echo "fixed";',
            '$msg = "Hello $_GET[name]";\n'
            '$msg = "fixed";\n'
            'echo $msg;',
            '$msg = "Hello $_GET[name]";\n'
            '$msg = htmlspecialchars($msg);\n'
            'echo $msg;',
            "$msg = $_GET['q'];\n"
            'printf("%s", htmlspecialchars($msg));',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Reflected XSS in PHP output", titles, code)

    def test_source_php_single_line_assign_and_echo_flagged(self):
        # The taint pass read one statement per
        # line, so an assignment and its echo on
        # the same line — $msg = $_GET['q'];
        # echo $msg; — audited clean: the
        # assignment swallowed the echo for the
        # whole line. Statements are now split on
        # semicolons and seen in order, so the
        # echo flags, a clean reassignment before
        # the echo stays clean, and a semicolon
        # inside a string literal does not split
        # the statement.
        for code in (
            "$msg = $_GET['q']; echo $msg;",
            "$msg = \"Hello \" . $_GET['q']; echo $msg;",
            "$msg = $_GET['q']; print $msg;",
            "$msg = $_GET['q']; printf(\"%s\", $msg);",
            "<?php $msg = $_GET['q']; echo $msg;",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Reflected XSS in PHP output", titles, code)
            self.assertEqual(
                titles.count("Reflected XSS in PHP output"), 1, code
            )
        for code in (
            "$msg = $_GET['q']; $msg = \"fixed\"; echo $msg;",
            "$msg = \"a;b\"; echo $msg;",
            "$msg = $_GET['q']; echo \"fixed\";",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Reflected XSS in PHP output", titles, code)

    def test_source_trusted_markup_bypass_flagged(self):
        # Marking a value trusted bypasses the
        # template engine's escaping: Jinja2/Django
        # |safe, Django mark_safe() and Rails
        # html_safe all write the value out as raw
        # markup. A fixed literal marked safe is the
        # developer's own markup and stays clean,
        # and a plain interpolation escapes.
        for code in (
            "{{ user_input|safe }}",
            "{{ user_input | safe }}",
            "return mark_safe(user_input)",
            "return mark_safe(comment.body)",
            "<%= user_input.html_safe %>",
            "html = name.html_safe",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Trusted markup bypass", titles, code)
        for code in (
            "{{ user_input }}",
            "return mark_safe('<b>hi</b>')",
            '<%= "fixed".html_safe %>',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Trusted markup bypass", titles, code)

    def test_yaml_safe_loader_spellings_not_flagged(self):
        # The safe YAML loaders keep their protection
        # under module-qualified spellings, so
        # Loader=yaml.SafeLoader and yaml.CSafeLoader
        # must not flag; a missing loader or an
        # unsafe one still must.
        safe = [
            "yaml.load(data, Loader=SafeLoader)",
            "yaml.load(data, Loader=yaml.SafeLoader)",
            "yaml.load(data, Loader=yaml.CSafeLoader)",
            "yaml.load(data, Loader = yaml.SafeLoader)",
            "yaml.safe_load(data)",
            "yaml.load_all(data, Loader=yaml.SafeLoader)",
            "yaml.safe_load_all(data)",
        ]
        for code in safe:
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Unsafe deserialization", titles, code)
        risky = [
            "yaml.load(data)",
            "yaml.load(data, Loader=yaml.Loader)",
            "yaml.load(data, Loader=UnsafeLoader)",
            "yaml.load(data, Loader=SafeLoaderFactory)",
            "yaml.unsafe_load(data)",
            "yaml.unsafe_load_all(data)",
            "yaml.load_all(data)",
            "yaml.load_all(data, Loader=yaml.Loader)",
        ]
        for code in risky:
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Unsafe deserialization", titles, code)

    def test_yaml_positional_safe_loader_not_flagged(self):
        # The loader may also ride as the second
        # positional argument, behind a first argument
        # that itself contains a nested call: the safe
        # loader keeps its protection under those
        # spellings too, so they must not flag. An
        # unsafe positional loader, or a safe-loader
        # name nested inside another call's arguments,
        # still must.
        safe = [
            "yaml.load(data, SafeLoader)",
            "yaml.load(data, yaml.SafeLoader)",
            "yaml.load(data, yaml.CSafeLoader)",
            "yaml.load_all(data, SafeLoader)",
            "yaml.load(build(x), Loader=SafeLoader)",
            "yaml.load(build(x), SafeLoader)",
        ]
        for code in safe:
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Unsafe deserialization", titles, code)
        risky = [
            "yaml.load(data, Loader)",
            "yaml.load(data, yaml.Loader)",
            "yaml.load(data, UnsafeLoader)",
            "yaml.load(data, SafeLoaderFactory)",
            "yaml.load(f(a, SafeLoader))",
        ]
        for code in risky:
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Unsafe deserialization", titles, code)

    def test_pickle_backed_loaders_flagged(self):
        # torch.load unpickles the checkpoint it
        # reads unless weights_only=True restricts
        # it to tensors, and numpy unpickles array
        # data only when allow_pickle=True asks it
        # to: both carry the pickle risk under
        # names the pickle check never sees. The
        # weights_only flag behind a nested call
        # still clears the load, while one nested
        # inside another call's arguments, or set
        # to False, does not.
        risky = [
            'model = torch.load("model.pt")',
            'model = torch.load("model.pt", weights_only=False)',
            'model = torch.load("model.pt", map_location="cpu")',
            "model = torch.load(f(weights_only=True))",
            'data = np.load("x.npy", allow_pickle=True)',
            'data = numpy.load("x.npy", allow_pickle = True)',
            # dill and cloudpickle unpickle through
            # the pickle protocol under their own
            # entry-point names.
            "obj = dill.loads(payload)",
            "obj = dill.load(handle)",
            "obj = cloudpickle.loads(payload)",
            "obj = cloudpickle.load(handle)",
        ]
        for code in risky:
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Unsafe deserialization", titles, code)
        safe = [
            'model = torch.load("model.pt", weights_only=True)',
            "model = torch.load(build_path(name), weights_only=True)",
            'model = torch.load(\n    "model.pt",\n    weights_only=True,\n)',
            'data = np.load("x.npy")',
            'data = np.load("x.npy", allow_pickle=False)',
        ]
        for code in safe:
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Unsafe deserialization", titles, code)

    def test_unpickler_and_read_pickle_flagged(self):
        # The Unpickler class and the read_pickle
        # entry point unpickle their input the same
        # way the loads entry points do, under names
        # the loads check never sees; plain data
        # readers stay clean.
        risky = [
            "obj = pickle.Unpickler(handle).load()",
            'frame = read_pickle("data.pkl")',
            'frame = pd.read_pickle(path)',
        ]
        for code in risky:
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Unsafe deserialization", titles, code)
        safe = [
            'frame = read_csv("data.csv")',
            'data = json.load(handle)',
        ]
        for code in safe:
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Unsafe deserialization", titles, code)

    def test_insecure_randomness_flagged(self):
        # General-purpose generators are predictable,
        # so values drawn from them must not guard
        # tokens, passwords or sessions; the
        # cryptographic spellings stay clean.
        risky = [
            "token = Math.random().toString(36)",
            "code = random.randint(100000, 999999)",
            "pick = random.choice(alphabet)",
            "bits = random.getrandbits(64)",
            "pick = random.sample(alphabet, 8)",
            "random.shuffle(deck)",
            "rng = random.Random(42)",
            "otp := rand.Intn(1000000)",
            "f := rand.Float64()",
            "rand.Seed(time.Now().UnixNano())",
            "Random rng = new Random()",
            "otp = rand(100000, 999999)",
            "pin = mt_rand(1000, 9999)",
        ]
        for code in risky:
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Insecure randomness", titles, code)
        safe = [
            "token = secrets.token_hex(32)",
            "code = secrets.randbelow(1000000)",
            "raw = os.urandom(32)",
            "rng = new SecureRandom()",
        ]
        for code in safe:
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Insecure randomness", titles, code)

    def test_predictable_prng_seeding_flagged(self):
        # A seeded generator replays its sequence
        # from the seed, so a fixed or time-derived
        # seed makes every value drawn after it
        # guessable. An unseeded random.seed()
        # draws from the operating system and stays
        # clean, as does a seed drawn from a
        # cryptographic source.
        risky = [
            "random.seed(42)",
            "random.seed(time.time())",
            "np.random.seed(0)",
            "srand(time(NULL))",
            "srandom(12345)",
            "mt_srand(42)",
            "Random.new(1234)",
        ]
        for code in risky:
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Predictable PRNG seeding", titles, code)
        safe = [
            "random.seed()",
            "random.seed(os.urandom(16))",
            "random.seed(secrets.randbits(32))",
            "rng = random.SystemRandom()",
        ]
        for code in safe:
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Predictable PRNG seeding", titles, code)

    def test_command_execution_from_request_input_flagged(self):
        # shell=True is not the only way request data
        # reaches a command: the list form of
        # subprocess still executes whatever program
        # the first element names, and the Node spawn
        # and execFile spellings do the same. A fixed
        # command with fixed arguments stays clean,
        # and a bare variable stays clean because its
        # origin cannot be seen at the call site.
        risky = [
            'subprocess.run([request.args["cmd"]])',
            'subprocess.Popen(["ls", request.args["dir"]])',
            "subprocess.check_output(build_cmd(request.form['x']))",
            "child_process.spawn(req.query.cmd, [])",
            "execFile(req.body.tool, [])",
            "child_process.spawn(build_cmd(req.query.cmd), [])",
            # Ruby's system() and Go's exec.Command run
            # request data the same way under names the
            # Python/Node spellings never see.
            "system(params[:cmd])",
            'system("ls " + params[:dir])',
            'system("ls #{params[:dir]}")',
            'cmd := exec.Command("sh", "-c", r.URL.Query().Get("cmd"))',
            'cmd := exec.Command("sh", "-c", "ls " + r.FormValue("dir"))',
            'cmd := exec.Command(r.URL.Query().Get("bin"), "-la")',
            'cmd := exec.CommandContext(ctx, "sh", "-c", r.URL.Query().Get("cmd"))',
            # PHP's shell functions run their first
            # argument through a shell the same way,
            # and a backtick string does too.
            "shell_exec($_GET['cmd']);",
            "system($_GET['cmd']);",
            "passthru($_POST['cmd']);",
            "popen($_GET['cmd'], 'r');",
            "proc_open($_GET['cmd'], $descriptors, $pipes);",
            'system("ls " . $_GET["dir"]);',
            'shell_exec("id " . $_POST["u"]);',
            'shell_exec("ls {$_GET["dir"]}");',
            "$out = `$_GET['cmd']`;",
        ]
        for code in risky:
            titles = [f.title for f in audit_source(code)]
            self.assertIn(
                "Command execution from request input", titles, code
            )
        safe = [
            'subprocess.run(["ls", "-la"], check=True)',
            "subprocess.run(build_cmd(x), check=True)",
            "child_process.spawnSync('git', ['status'])",
            "spawn('ls', ['-la'])",
            "run(cmd)",
            'system("ls", "-la")',
            'cmd := exec.Command("ls", "-la")',
            'cmd := exec.Command("sh", "-c", "ls -la")',
            'cmd := exec.Command("sh", "-c", buildCmd(x))',
            # A fixed PHP command stays clean, and a
            # bare variable is left alone because its
            # origin cannot be seen at the call site.
            'system("ls -la");',
            'shell_exec("id");',
            "system($cmd);",
            "passthru($cmd);",
        ]
        for code in safe:
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn(
                "Command execution from request input", titles, code
            )

    def test_source_go_taint_tracks_request_values_to_sinks(self):
        # A bare variable built from request data on
        # an earlier line still reaches the sink: the
        # taint pass follows the assignment, so the
        # request value flags at the call even though
        # the call site only sees a variable name. A
        # variable built from a fixed value, a local
        # path, or an unknown plain parameter stays
        # clean, taint does not cross functions, and
        # a reassignment to a fixed value clears it.
        # The PHP bare-variable redirect stays clean
        # on purpose: the bare-variable convention is
        # kept for header("Location: " . $url).
        for code in (
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    id := r.URL.Query().Get("id")\n'
            '    url := fmt.Sprintf("https://api.example.com/%s", id)\n'
            '    resp, err := http.Get(url)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    url := r.URL.Query().Get("url")\n'
            '    resp, err := http.Get(url)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    target := r.FormValue("endpoint")\n'
            '    url := "https://api.example.com/" + target\n'
            '    resp, err := client.Get(url)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    url := fmt.Sprintf("https://api.example.com/%s", id)\n'
            '    resp, err := http.Get(url)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    url := "https://api.example.com/" + id\n'
            '    resp, err := http.Get(url)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    u := r.URL.Query().Get("u")\n'
            '    v := u\n'
            '    resp, err := http.Get(v)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    url := r.FormValue("endpoint")\n'
            '    req, err := http.NewRequest("GET", url, nil)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    url := r.FormValue("endpoint")\n'
            '    req, err := http.NewRequestWithContext(ctx, "GET", url, nil)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("SSRF-prone dynamic URL", titles, code)
            self.assertEqual(
                titles.count("SSRF-prone dynamic URL"), 1, code
            )
        for code in (
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    cmd := r.URL.Query().Get("cmd")\n'
            '    out, err := exec.Command("sh", "-c", cmd).Output()\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    q := r.FormValue("q")\n'
            '    cmdStr := fmt.Sprintf("ls %s", q)\n'
            '    out, err := exec.Command("sh", "-c", cmdStr).Output()\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    bin := r.URL.Query().Get("bin")\n'
            '    cmd := exec.Command(bin, "-la")\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    cmd := r.URL.Query().Get("cmd")\n'
            '    out, err := exec.CommandContext(ctx, "sh", "-c", cmd).Output()\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    dir := r.URL.Query().Get("dir")\n'
            '    cmd := exec.Command("ls", dir)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(
                "Command execution from request input", titles, code
            )
            self.assertEqual(
                titles.count("Command execution from request input"), 1, code
            )
        for code in (
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    url := "https://api.example.com/data"\n'
            '    resp, err := http.Get(url)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    path := fmt.Sprintf("/var/www/%s.json", name)\n'
            '    resp, err := http.Get(path)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    url := fmt.Sprintf("https://api.example.com/%s", "static")\n'
            '    resp, err := http.Get(url)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    resp, err := http.Get(url)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    url := r.URL.Query().Get("url")\n'
            '    url = "https://api.example.com/data"\n'
            '    resp, err := http.Get(url)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    out, err := exec.Command("sh", "-c", "ls -la").Output()\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    out, err := exec.Command("sh", "-c", userInput).Output()\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    cmdStr := fmt.Sprintf("ls %s", name)\n'
            '    out, err := exec.Command("sh", "-c", cmdStr).Output()\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("SSRF-prone dynamic URL", titles, code)
            self.assertNotIn(
                "Command execution from request input", titles, code
            )
        php_redirect = (
            "<?php\n"
            "$url = $_GET['next'];\n"
            'header("Location: " . $url);\n'
        )
        titles = [f.title for f in audit_source(php_redirect)]
        self.assertNotIn("Open redirect from request input", titles)
        # Taint does not cross functions: the same
        # name tainted in one handler must not flag
        # a fixed value under that name in the next
        # handler — exactly one SSRF finding, on the
        # first handler's http.Get line.
        two_funcs = (
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    url := r.URL.Query().Get("url")\n'
            '    resp, err := http.Get(url)\n'
            '}\n'
            'func other(w http.ResponseWriter, r *http.Request) {\n'
            '    url := "https://api.example.com/data"\n'
            '    resp, err := http.Get(url)\n'
            '}'
        )
        ssrf = [
            f for f in audit_source(two_funcs)
            if f.title == "SSRF-prone dynamic URL"
        ]
        self.assertEqual(len(ssrf), 1)
        self.assertEqual(ssrf[0].evidence, "input:3")

    def test_source_go_taint_tracks_request_values_to_file_sinks(self):
        # The taint pass stops at request and exec
        # sinks, so a file path built from request
        # data on an earlier line and handed to a
        # file opener as a bare variable audited
        # clean: the origin is visible, just not on
        # the sink's line. A request value read by
        # index (r.URL.Query()["f"][0]) was not a
        # request read at all, so even the SSRF and
        # exec sinks missed it. Fixed paths, literal
        # joins, unknown plain variables and a
        # reassignment to a fixed value stay clean,
        # and taint does not cross functions.
        for code in (
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    name := r.FormValue("file")\n'
            '    data, _ := os.ReadFile(name)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    name := r.URL.Query().Get("f")\n'
            '    f, _ := os.Open(name)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    name := r.FormValue("file")\n'
            '    f, _ := os.OpenFile(name, os.O_RDONLY, 0)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    name := r.FormValue("file")\n'
            '    os.WriteFile(name, data, 0644)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    name := r.FormValue("file")\n'
            '    f, _ := os.Create(name)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    name := r.FormValue("file")\n'
            '    data, _ := ioutil.ReadFile(name)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    name := r.FormValue("file")\n'
            '    p := filepath.Join("/data", name)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    name := r.FormValue("file")\n'
            '    http.ServeFile(w, r, name)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    name := r.FormValue("file")\n'
            '    http.ServeContent(w, r, name, time.Now(), nil)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    http.ServeContent(w, r, r.URL.Query().Get("file"), time.Now(), nil)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    http.ServeFile(w, r, r.URL.Query().Get("file"))\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    http.ServeFile(w, r, r.FormValue("file"))\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    name := r.PostForm["file"][0]\n'
            '    data, _ := os.ReadFile(name)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(
                "Path traversal from request input", titles, code
            )
            self.assertEqual(
                titles.count("Path traversal from request input"), 1, code
            )
        # A tainted path joined and then read flags
        # on both lines: the join builds the path
        # from the request value, and the read opens
        # the joined path.
        joined = (
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    name := r.FormValue("file")\n'
            '    p := filepath.Join("/data", name)\n'
            '    data, _ := os.ReadFile(p)\n'
            '}'
        )
        findings = [
            f for f in audit_source(joined)
            if f.title == "Path traversal from request input"
        ]
        self.assertEqual(len(findings), 2)
        self.assertEqual(
            [f.evidence for f in findings], ["input:3", "input:4"]
        )
        # A request value read by index reaches the
        # sinks the taint pass already knows, too.
        indexed_ssrf = (
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    u := r.URL.Query()["u"][0]\n'
            '    resp, err := http.Get(u)\n'
            '}'
        )
        titles = [f.title for f in audit_source(indexed_ssrf)]
        self.assertEqual(titles.count("SSRF-prone dynamic URL"), 1)
        indexed_exec = (
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    cmd := r.Form["cmd"][0]\n'
            '    out, err := exec.Command("sh", "-c", cmd).Output()\n'
            '}'
        )
        titles = [f.title for f in audit_source(indexed_exec)]
        self.assertEqual(
            titles.count("Command execution from request input"), 1
        )
        for code in (
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    name := "config.json"\n'
            '    data, _ := os.ReadFile(name)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    name := r.FormValue("file")\n'
            '    name = "config.json"\n'
            '    data, _ := os.ReadFile(name)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    data, _ := os.ReadFile("config.json")\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    data, _ := os.ReadFile(path)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    p := filepath.Join("/data", "static.json")\n'
            '    data, _ := os.ReadFile(p)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    http.ServeFile(w, r, "index.html")\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    http.ServeContent(w, r, "index.html", time.Now(), nil)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn(
                "Path traversal from request input", titles, code
            )
        # Taint does not cross functions for file
        # sinks either: exactly one traversal
        # finding, on the first handler's read line.
        two_funcs = (
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    name := r.FormValue("file")\n'
            '    data, _ := os.ReadFile(name)\n'
            '}\n'
            'func other(w http.ResponseWriter, r *http.Request) {\n'
            '    name := "config.json"\n'
            '    data, _ := os.ReadFile(name)\n'
            '}'
        )
        traversal = [
            f for f in audit_source(two_funcs)
            if f.title == "Path traversal from request input"
        ]
        self.assertEqual(len(traversal), 1)
        self.assertEqual(traversal[0].evidence, "input:3")

    def test_source_go_taint_tracks_request_values_to_redirect(self):
        # The taint pass stops at request and exec
        # sinks, so a redirect target built from
        # request data on an earlier line and handed
        # to http.Redirect as a bare variable audited
        # clean: the origin is visible, just not on
        # the sink's line. A fixed target, an unknown
        # plain variable and a reassignment to a fixed
        # value stay clean.
        for code in (
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    dest := r.URL.Query().Get("next")\n'
            '    http.Redirect(w, r, dest, 302)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    dest := r.FormValue("next")\n'
            '    http.Redirect(w, r, dest, http.StatusFound)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    dest := fmt.Sprintf("https://example.com/%s", r.URL.Query().Get("next"))\n'
            '    http.Redirect(w, r, dest, 302)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    next := r.URL.Query().Get("next")\n'
            '    dest := next\n'
            '    http.Redirect(w, r, dest, 302)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    dest := r.URL.Query()["next"][0]\n'
            '    http.Redirect(w, r, dest, 302)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(
                "Open redirect from request input", titles, code
            )
            self.assertEqual(
                titles.count("Open redirect from request input"), 1, code
            )
        for code in (
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    dest := "/dashboard"\n'
            '    http.Redirect(w, r, dest, 302)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    dest := r.URL.Query().Get("next")\n'
            '    dest = "/dashboard"\n'
            '    http.Redirect(w, r, dest, 302)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    http.Redirect(w, r, dest, 302)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn(
                "Open redirect from request input", titles, code
            )

    def test_source_go_taint_inline_index_reads_reach_sinks(self):
        # The taint pass only saw request values that
        # landed in a variable, so a request value
        # read by index and handed straight to a sink
        # audited clean: os.Open(r.URL.Query()["f"][0])
        # and http.Redirect(w, r, r.URL.Query()["u"][0],
        # 302) produced no finding, and an inline
        # index URL only earned the unrelated timeout
        # finding from http.Get. The call-site patterns
        # already flag the inline call spellings, so
        # those must still report exactly once — the
        # inline extension matches the index spelling
        # only. Fixed literals stay clean.
        for code, title in (
            (
                'func handler(w http.ResponseWriter, r *http.Request) {\n'
                '    f, _ := os.Open(r.URL.Query()["f"][0])\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func handler(w http.ResponseWriter, r *http.Request) {\n'
                '    resp, _ := http.Get(r.URL.Query()["u"][0])\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func handler(w http.ResponseWriter, r *http.Request) {\n'
                '    req, _ := http.NewRequest("GET", r.URL.Query()["u"][0], nil)\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func handler(w http.ResponseWriter, r *http.Request) {\n'
                '    req, _ := http.NewRequestWithContext(ctx, "GET", r.Form["u"][0], nil)\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func handler(w http.ResponseWriter, r *http.Request) {\n'
                '    http.Redirect(w, r, r.URL.Query()["u"][0], 302)\n'
                '}',
                "Open redirect from request input",
            ),
            (
                'func handler(w http.ResponseWriter, r *http.Request) {\n'
                '    out, _ := exec.Command("sh", "-c", r.URL.Query()["c"][0]).Output()\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func handler(w http.ResponseWriter, r *http.Request) {\n'
                '    p := filepath.Join("/data", r.URL.Query()["f"][0])\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func handler(w http.ResponseWriter, r *http.Request) {\n'
                '    http.ServeFile(w, r, r.URL.Query()["f"][0])\n'
                '}',
                "Path traversal from request input",
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(title, titles, code)
            self.assertEqual(titles.count(title), 1, code)
        for code, title in (
            (
                'func handler(w http.ResponseWriter, r *http.Request) {\n'
                '    f, _ := os.Open(r.FormValue("f"))\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func handler(w http.ResponseWriter, r *http.Request) {\n'
                '    resp, _ := http.Get(r.FormValue("u"))\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles.count(title), 1, code)
        for code in (
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    f, _ := os.Open("/data/fixed.txt")\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    http.Redirect(w, r, "/dashboard", 302)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Path traversal from request input", titles, code)
            self.assertNotIn("Open redirect from request input", titles, code)

    def test_source_go_taint_header_injection_and_template_ssti(self):
        # A response header value copied from request
        # data and a Go template parsed from request
        # data both audited clean: the taint pass had
        # no header or template sink, so
        # w.Header().Set("X-Foo", v) with v from
        # r.FormValue and template.ParseFiles(v) with
        # v from r.URL.Query().Get produced no finding.
        # Fixed headers, fixed template files and
        # unknown plain variables stay clean.
        for code in (
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    v := r.URL.Query().Get("x")\n'
            '    w.Header().Set("X-Foo", v)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    w.Header().Set("X-Foo", r.URL.Query().Get("x"))\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    v := r.FormValue("x")\n'
            '    w.Header().Add("X-Foo", v)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    name := r.URL.Query().Get("n")\n'
            '    w.Header().Set(name, "fixed")\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(
                "Response header injection from request input", titles, code
            )
            self.assertEqual(
                titles.count("Response header injection from request input"),
                1,
                code,
            )
        for code in (
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    src := r.FormValue("tpl")\n'
            '    t, _ := template.New("t").Parse(src)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    t, _ := template.ParseFiles(r.URL.Query().Get("tpl"))\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    src := r.URL.Query().Get("g")\n'
            '    t, _ := template.ParseGlob(src)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(
                "Server-side template injection", titles, code
            )
            self.assertEqual(
                titles.count("Server-side template injection"), 1, code
            )
        for code in (
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    w.Header().Set("Content-Type", "text/html")\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    w.Header().Set("X-Foo", name)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    t, _ := template.ParseFiles("base.html")\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn(
                "Response header injection from request input", titles, code
            )
            self.assertNotIn(
                "Server-side template injection", titles, code
            )

    def test_source_go_template_html_request_data(self):
        # Wrapping request data in template.HTML
        # marks it trusted, so the engine writes it
        # out without escaping: the request value
        # reaches the page as raw markup. The
        # siblings do the same in their contexts —
        # HTMLAttr in an attribute, JS in a script,
        # CSS in a style block, URL as a link target
        # — so a request value in any of them flags.
        # A fixed markup literal and an unknown plain
        # variable stay clean.
        for code in (
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    tmpl.Execute(w, map[string]any{"x": template.HTML(r.FormValue("x"))})\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    tmpl.Execute(w, map[string]any{"x": template.HTML(r.URL.Query().Get("x"))})\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    x := r.FormValue("x")\n'
            '    tmpl.Execute(w, map[string]any{"x": template.HTML(x)})\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    x := r.URL.Query()["x"][0]\n'
            '    tmpl.Execute(w, map[string]any{"x": template.HTML(x)})\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    tmpl.Execute(w, map[string]any{"x": template.HTMLAttr(r.FormValue("x"))})\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    tmpl.Execute(w, map[string]any{"x": template.JS(r.URL.Query().Get("x"))})\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    tmpl.Execute(w, map[string]any{"x": template.CSS(r.PostFormValue("x"))})\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    tmpl.Execute(w, map[string]any{"x": template.URL(r.Header.Get("x"))})\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(
                "Request data marked as safe HTML", titles, code
            )
            self.assertEqual(
                titles.count("Request data marked as safe HTML"), 1, code
            )
        for code in (
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    tmpl.Execute(w, map[string]any{"x": template.HTML("<b>hi</b>")})\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    tmpl.Execute(w, map[string]any{"x": template.HTML(body)})\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    tmpl.Execute(w, map[string]any{"x": template.JS("alert(1)")})\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    tmpl.Execute(w, map[string]any{"x": template.URL(body)})\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    tmpl.Execute(w, map[string]any{"x": x})\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn(
                "Request data marked as safe HTML", titles, code
            )

    def test_source_go_fprintf_request_data_flagged(self):
        # Writing request data to the response with
        # fmt.Fprintf / Fprint / Fprintln sends it to
        # the browser unescaped — reflected XSS in
        # the Go spelling. The writer is the first
        # argument, so a request value in any later
        # argument flags, inline or via a tainted
        # variable (including an index read). A fixed
        # format string with fixed or unknown plain
        # values stays clean.
        for code in (
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    fmt.Fprintf(w, r.FormValue("x"))\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    fmt.Fprintf(w, "%s", r.URL.Query().Get("x"))\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    x := r.FormValue("x")\n'
            '    fmt.Fprintf(w, "hi %s", x)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    x := r.URL.Query()["x"][0]\n'
            '    fmt.Fprint(w, x)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    fmt.Fprintln(w, r.PostFormValue("x"))\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Reflected XSS in Go output", titles, code)
            self.assertEqual(
                titles.count("Reflected XSS in Go output"), 1, code
            )
        for code in (
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    fmt.Fprintf(w, "Hello")\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    fmt.Fprintf(w, "%d", count)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    fmt.Fprintf(w, "%s", name)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Reflected XSS in Go output", titles, code)

    def test_source_go_response_write_request_data_flagged(self):
        # The same unescaped write wears the plain
        # writer spelling the Fprintf check never
        # saw: w.Write([]byte(r.FormValue("x")))
        # sends the request value straight to the
        # browser, and io.WriteString(w, ...) the
        # string. A tainted variable flags inside
        # the []byte conversion and inside a
        # concatenation, inline or via an index
        # read, and another response-writer name
        # (rw) flags the same way. A fixed byte
        # slice, an untainted variable and a file
        # or buffer Write stay clean — the sink is
        # the response writer, not any Write.
        for code in (
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    w.Write([]byte(r.FormValue("x")))\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    w.Write([]byte(r.URL.Query().Get("x")))\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    x := r.FormValue("x")\n'
            '    w.Write([]byte(x))\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    x := r.URL.Query()["x"][0]\n'
            '    w.Write([]byte(x))\n'
            '}',
            'func handler(rw http.ResponseWriter, r *http.Request) {\n'
            '    rw.Write([]byte(r.PostFormValue("x")))\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    x := r.FormValue("x")\n'
            '    w.Write([]byte("Hello " + x))\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    io.WriteString(w, r.FormValue("x"))\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    x := r.FormValue("x")\n'
            '    io.WriteString(w, x)\n'
            '}',
            'func handler(c *gin.Context, r *http.Request) {\n'
            '    c.Writer.Write([]byte(r.FormValue("x")))\n'
            '}',
            'func handler(c *gin.Context, r *http.Request) {\n'
            '    x := r.FormValue("x")\n'
            '    c.Writer.Write([]byte(x))\n'
            '}',
            'func handler(ctx *gin.Context, r *http.Request) {\n'
            '    x := r.FormValue("x")\n'
            '    ctx.Writer.Write([]byte("Hello " + x))\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Reflected XSS in Go output", titles, code)
            self.assertEqual(
                titles.count("Reflected XSS in Go output"), 1, code
            )
        for code in (
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    w.Write([]byte("Hello"))\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    w.Write([]byte(name))\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    io.WriteString(w, "Hello")\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    io.WriteString(w, name)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    f.Write([]byte(r.FormValue("x")))\n'
            '}',
            'func handler(c *gin.Context, r *http.Request) {\n'
            '    c.Writer.Write([]byte("Hello"))\n'
            '}',
            'func handler(c *gin.Context, r *http.Request) {\n'
            '    c.Writer.Write([]byte(name))\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Reflected XSS in Go output", titles, code)

    def test_source_go_taint_single_line_assign_then_sink(self):
        # An assignment and its sink on one line audited
        # clean: the taint pass walked whole lines, so it
        # checked the sink before the assignment on the
        # same line had tainted the variable — x :=
        # r.FormValue("x"); w.Write([]byte(x)) never
        # flagged, and neither did the same shape at a
        # Fprintf, an exec or a file sink. The pass now
        # walks semicolon-separated statements in order,
        # so the assignment taints before the sink on
        # the same line is checked. A sink that runs
        # before the assignment on the same line still
        # stays clean — order is what the pass now sees —
        # a fixed value stays clean, a semicolon inside
        # a string literal does not split the line, and
        # a for header split the same way flags nothing.
        for code in (
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    x := r.FormValue("x"); w.Write([]byte(x))\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    x := r.FormValue("x"); fmt.Fprintf(w, "%s", x)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    x := r.URL.Query().Get("x"); w.Write([]byte(x))\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    x := r.FormValue("a;b"); w.Write([]byte(x))\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Reflected XSS in Go output", titles, code)
            self.assertEqual(
                titles.count("Reflected XSS in Go output"), 1, code
            )
        code = (
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    cmd := r.FormValue("cmd"); '
            'exec.Command("sh", "-c", cmd)\n'
            '}'
        )
        titles = [f.title for f in audit_source(code)]
        self.assertIn("Command execution from request input", titles, code)
        self.assertEqual(
            titles.count("Command execution from request input"), 1, code
        )
        code = (
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    f := r.FormValue("f"); os.Open(f)\n'
            '}'
        )
        titles = [f.title for f in audit_source(code)]
        self.assertIn("Path traversal from request input", titles, code)
        self.assertEqual(
            titles.count("Path traversal from request input"), 1, code
        )
        for code in (
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    x := "fixed"; w.Write([]byte(x))\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    w.Write([]byte(x)); x := r.FormValue("x")\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    for i := 0; i < 3; i++ {\n'
            '        fmt.Fprintf(w, "%d", i)\n'
            '    }\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Reflected XSS in Go output", titles, code)

    def test_source_go_gin_context_request_data(self):
        # A gin handler reads request data off its
        # context — c.Query / c.Param / c.PostForm /
        # c.Cookie / c.GetHeader — and none of those
        # reads tainted anything, so a value read that
        # way and written out with c.String or c.Data,
        # handed to a stdlib sink, or bounced with
        # c.Redirect audited clean. The context reads
        # now taint like the r.* spellings, so the value
        # flags at every sink it reaches, inline or via
        # a variable, under the c or ctx receiver name.
        # c.JSON stays clean — the encoder escapes what
        # it writes — a fixed string and a fixed redirect
        # target stay clean, and db.Query stays clean:
        # Query on any other receiver is a database call,
        # not a request read.
        for code in (
            'func handler(c *gin.Context) {\n'
            '    name := c.Query("name")\n'
            '    c.String(200, name)\n'
            '}',
            'func handler(c *gin.Context) {\n'
            '    c.String(200, c.Query("name"))\n'
            '}',
            'func handler(c *gin.Context) {\n'
            '    id := c.Param("id")\n'
            '    c.Data(200, "text/html", []byte(id))\n'
            '}',
            'func handler(c *gin.Context) {\n'
            '    v := c.PostForm("v")\n'
            '    w.Write([]byte(v))\n'
            '}',
            'func handler(c *gin.Context) {\n'
            '    h := c.GetHeader("X-Name")\n'
            '    fmt.Fprintf(w, "%s", h)\n'
            '}',
            'func handler(c *gin.Context) {\n'
            '    name := c.DefaultQuery("name", "guest")\n'
            '    c.String(200, name)\n'
            '}',
            'func handler(ctx *gin.Context) {\n'
            '    name := ctx.Query("name")\n'
            '    ctx.String(200, name)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Reflected XSS in Go output", titles, code)
            self.assertEqual(
                titles.count("Reflected XSS in Go output"), 1, code
            )
        code = (
            'func handler(c *gin.Context) {\n'
            '    f := c.Query("f")\n'
            '    os.Open(f)\n'
            '}'
        )
        titles = [f.title for f in audit_source(code)]
        self.assertIn("Path traversal from request input", titles, code)
        self.assertEqual(
            titles.count("Path traversal from request input"), 1, code
        )
        for code in (
            'func handler(c *gin.Context) {\n'
            '    next := c.Query("next")\n'
            '    c.Redirect(302, next)\n'
            '}',
            'func handler(c *gin.Context) {\n'
            '    c.Redirect(302, c.Query("next"))\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Open redirect from request input", titles, code)
            self.assertEqual(
                titles.count("Open redirect from request input"), 1, code
            )
        code = (
            'func handler(c *gin.Context) {\n'
            '    t := c.Cookie("session")\n'
            '    log.Printf("token %s", t)\n'
            '}'
        )
        titles = [f.title for f in audit_source(code)]
        self.assertIn("Request data written to logs", titles, code)
        self.assertEqual(
            titles.count("Request data written to logs"), 1, code
        )
        for code in (
            'func handler(c *gin.Context) {\n'
            '    c.String(200, "hello")\n'
            '}',
            'func handler(c *gin.Context) {\n'
            '    name := c.Query("name")\n'
            '    c.JSON(200, gin.H{"name": name})\n'
            '}',
            'func handler(c *gin.Context) {\n'
            '    c.Redirect(302, "/home")\n'
            '}',
            'func handler(c *gin.Context) {\n'
            '    name := c.Query("name")\n'
            '    c.HTML(200, "page.html", gin.H{"name": name})\n'
            '}',
            'func handler(w http.ResponseWriter) {\n'
            '    rows, _ := db.Query("SELECT * FROM t")\n'
            '    fmt.Fprintf(w, "%v", rows)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_gin_context_request_reads(self):
        # A gin handler can also read the request
        # straight off the net/http request its
        # context wraps — c.Request.URL.Query().Get
        # and friends — and none of those reads
        # tainted anything, so a value read that
        # way and written out, handed to a file or
        # exec sink, or fetched as a URL audited
        # clean while the same value read through
        # r.* or c.Query flagged. The c.Request.*
        # spellings now taint exactly like r.*,
        # inline or via a variable, including the
        # index reads, under the c, ctx and gc
        # receiver names. A fixed value, a fixed
        # redirect target and a reassignment to a
        # fixed value stay clean, a c.JSON write
        # stays clean, and a Request field on any
        # other receiver stays clean: only the
        # gin context names read request data.
        for code in (
            'func handler(c *gin.Context) {\n'
            '    name := c.Request.URL.Query().Get("name")\n'
            '    c.String(200, name)\n'
            '}',
            'func handler(c *gin.Context) {\n'
            '    c.String(200, c.Request.URL.Query().Get("name"))\n'
            '}',
            'func handler(ctx *gin.Context) {\n'
            '    name := ctx.Request.FormValue("name")\n'
            '    ctx.String(200, name)\n'
            '}',
            'func handler(gc *gin.Context) {\n'
            '    name := gc.Request.PostFormValue("name")\n'
            '    gc.String(200, name)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Reflected XSS in Go output", titles, code)
            self.assertEqual(
                titles.count("Reflected XSS in Go output"), 1, code
            )
        code = (
            'func handler(c *gin.Context) {\n'
            '    f := c.Request.FormValue("f")\n'
            '    os.Open(f)\n'
            '}'
        )
        titles = [f.title for f in audit_source(code)]
        self.assertIn("Path traversal from request input", titles, code)
        self.assertEqual(
            titles.count("Path traversal from request input"), 1, code
        )
        code = (
            'func handler(c *gin.Context) {\n'
            '    os.Open(c.Request.URL.Query()["f"][0])\n'
            '}'
        )
        titles = [f.title for f in audit_source(code)]
        self.assertIn("Path traversal from request input", titles, code)
        self.assertEqual(
            titles.count("Path traversal from request input"), 1, code
        )
        code = (
            'func handler(c *gin.Context) {\n'
            '    exec.Command("sh", "-c", c.Request.Header.Get("cmd"))\n'
            '}'
        )
        titles = [f.title for f in audit_source(code)]
        self.assertIn("Command execution from request input", titles, code)
        self.assertEqual(
            titles.count("Command execution from request input"), 1, code
        )
        code = (
            'func handler(c *gin.Context) {\n'
            '    http.Get(c.Request.URL.Query().Get("url"))\n'
            '}'
        )
        titles = [f.title for f in audit_source(code)]
        self.assertIn("SSRF-prone dynamic URL", titles, code)
        self.assertEqual(
            titles.count("SSRF-prone dynamic URL"), 1, code
        )
        code = (
            'func handler(c *gin.Context) {\n'
            '    u := c.Request.PostFormValue("u")\n'
            '    http.Get(u)\n'
            '}'
        )
        titles = [f.title for f in audit_source(code)]
        self.assertIn("SSRF-prone dynamic URL", titles, code)
        self.assertEqual(
            titles.count("SSRF-prone dynamic URL"), 1, code
        )
        code = (
            'func handler(c *gin.Context) {\n'
            '    http.Redirect(w, r, c.Request.URL.Query().Get("next"), 302)\n'
            '}'
        )
        titles = [f.title for f in audit_source(code)]
        self.assertIn("Open redirect from request input", titles, code)
        self.assertEqual(
            titles.count("Open redirect from request input"), 1, code
        )
        for code in (
            'func handler(c *gin.Context) {\n'
            '    c.String(200, "hello")\n'
            '}',
            'func handler(c *gin.Context) {\n'
            '    name := c.Request.URL.Query().Get("name")\n'
            '    c.JSON(200, gin.H{"name": name})\n'
            '}',
            'func handler(c *gin.Context) {\n'
            '    c.Redirect(302, "/home")\n'
            '}',
            'func handler(c *gin.Context) {\n'
            '    name := c.Request.URL.Query().Get("name")\n'
            '    name = "fixed"\n'
            '    c.String(200, name)\n'
            '}',
            'func handler(w http.ResponseWriter) {\n'
            '    f := other.Request.FormValue("f")\n'
            '    os.Open(f)\n'
            '}',
            'func a(c *gin.Context) {\n'
            '    x := c.Request.URL.Query().Get("x")\n'
            '}\n'
            'func b(c *gin.Context) {\n'
            '    c.String(200, x)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_gin_get_query_multi_assign(self):
        # The gin Get* getters return two values —
        # the value and a bool saying whether it was
        # present — so a handler reads them with a
        # multi-assign, name, ok :=
        # c.GetQuery("name"), and the single-name
        # assignment never matched it, so the value
        # never tainted anything: written out, handed
        # to a file sink or fetched as a URL, it
        # audited clean while the same value read
        # through c.Query flagged. The first name now
        # takes the taint of the call — inline reads
        # flag too — and the bool second result never
        # taints: writing ok, or reassigning name to
        # a fixed value, stays clean, as does a
        # GetQuery on any other receiver. Two values
        # from two calls taint each name from its own
        # call.
        for code in (
            'func handler(c *gin.Context) {\n'
            '    name, ok := c.GetQuery("name")\n'
            '    c.String(200, name)\n'
            '}',
            'func handler(c *gin.Context) {\n'
            '    c.String(200, c.GetQuery("name"))\n'
            '}',
            'func handler(ctx *gin.Context) {\n'
            '    name, ok := ctx.GetQuery("name")\n'
            '    ctx.String(200, name)\n'
            '}',
            'func handler(c *gin.Context) {\n'
            '    a, b := c.Query("a"), c.Query("b")\n'
            '    c.String(200, b)\n'
            '}',
            'func handler(c *gin.Context) {\n'
            '    name, _ := c.GetQuery("name")\n'
            '    c.String(200, name)\n'
            '}',
            'func handler(c *gin.Context) {\n'
            '    var name, ok = c.GetQuery("name")\n'
            '    c.String(200, name)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Reflected XSS in Go output", titles, code)
        for code, title in (
            (
                'func handler(c *gin.Context) {\n'
                '    f, ok := c.GetQuery("f")\n'
                '    os.Open(f)\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func handler(c *gin.Context) {\n'
                '    v, ok := c.GetPostForm("v")\n'
                '    os.Open(v)\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func handler(c *gin.Context) {\n'
                '    u, ok := c.GetQuery("u")\n'
                '    http.Get(u)\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(title, titles, code)
        for code in (
            'func handler(c *gin.Context) {\n'
            '    name, ok := c.GetQuery("name")\n'
            '    c.String(200, ok)\n'
            '}',
            'func handler(c *gin.Context) {\n'
            '    name, ok := c.GetQuery("name")\n'
            '    name = "fixed"\n'
            '    c.String(200, name)\n'
            '}',
            'func handler(db *sql.DB) {\n'
            '    name, ok := db.GetQuery("name")\n'
            '    c.String(200, name)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn(
                "Reflected XSS in Go output", titles, code
            )

    def test_source_go_gin_inline_reads_at_exec_file_ssrf_sinks(self):
        # An inline gin context read handed straight
        # to an exec, file, delete, SSRF or redirect
        # sink audited clean: the call-site patterns
        # only know the r.* and c.Request.* call
        # spellings, and the taint pass only accepted
        # a bare tainted variable or an index read at
        # those sinks — so exec.Command("sh", "-c",
        # c.Query("cmd")), os.Open(c.Query("f")) and
        # http.Get(c.Query("u")) flagged nothing
        # while the same value via a variable, or
        # read through r.* or c.Request.*, flagged.
        # The sink-argument check now matches the
        # gin call spellings directly, so the inline
        # read flags at every sink it reaches, once,
        # under the c, ctx and gctx receiver names
        # and through a concatenation — while a
        # GetQuery on any other receiver, a fixed
        # value and a fixed URL stay clean, and an
        # https:// URL built from a tainted variable
        # still reports once: the call-site pattern
        # owns that shape.
        for code, title in (
            (
                'func handler(c *gin.Context) {\n'
                '    exec.Command("sh", "-c", c.Query("cmd"))\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func handler(c *gin.Context) {\n'
                '    exec.Command("sh", "-c", c.Param("cmd"))\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func handler(ctx *gin.Context) {\n'
                '    exec.Command("sh", "-c", ctx.GetQuery("cmd"))\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func handler(c *gin.Context) {\n'
                '    os.Open(c.Query("f"))\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func handler(c *gin.Context) {\n'
                '    os.Remove(c.PostForm("f"))\n'
                '}',
                "File deletion or rename from request input",
            ),
            (
                'func handler(c *gin.Context) {\n'
                '    filepath.Join("/base", c.Query("f"))\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func handler(c *gin.Context) {\n'
                '    http.Get(c.Query("u"))\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func handler(gctx *gin.Context) {\n'
                '    http.Get(gctx.PostForm("u"))\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func handler(c *gin.Context) {\n'
                '    http.NewRequest("GET", c.Query("u"), nil)\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func handler(c *gin.Context, w http.ResponseWriter, r *http.Request) {\n'
                '    http.ServeFile(w, r, c.Query("f"))\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func handler(c *gin.Context, w http.ResponseWriter, r *http.Request) {\n'
                '    http.Redirect(w, r, c.Query("next"), 302)\n'
                '}',
                "Open redirect from request input",
            ),
            (
                'func handler(c *gin.Context) {\n'
                '    exec.Command("sh", "-c", "ls " + c.Query("d"))\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func handler(c *gin.Context) {\n'
                '    exec.Command("sh", "-c", c.DefaultQuery("cmd", "ls"))\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func handler(c *gin.Context) {\n'
                '    exec.Command("sh", "-c", c.Cookie("cmd"))\n'
                '}',
                "Command execution from request input",
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(title, titles, code)
            self.assertEqual(titles.count(title), 1, code)
        for code in (
            'func handler(db *sql.DB) {\n'
            '    exec.Command("sh", "-c", db.Query("cmd"))\n'
            '}',
            'func handler(c *gin.Context) {\n'
            '    exec.Command("sh", "-c", "ls")\n'
            '}',
            'func handler(c *gin.Context) {\n'
            '    os.Open("/etc/passwd")\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)
        code = (
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    u := r.FormValue("u")\n'
            '    http.Get(fmt.Sprintf("https://%s", u))\n'
            '}'
        )
        titles = [f.title for f in audit_source(code)]
        self.assertEqual(
            titles.count("SSRF-prone dynamic URL"), 1, code
        )
        code = (
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    u := r.FormValue("u")\n'
            '    http.Get("https://example.com/" + u)\n'
            '}'
        )
        titles = [f.title for f in audit_source(code)]
        self.assertEqual(
            titles.count("SSRF-prone dynamic URL"), 1, code
        )

    def test_source_go_tainted_value_through_conversion_and_body_read(self):
        # A tainted value handed to a sink through a
        # string conversion or a concatenation audited
        # clean — string(cmd), "run " + cmd and
        # "/var/" + f flagged nothing even though the
        # same bare variable flagged — because the
        # sink-argument check only saw a bare tainted
        # variable or an index read. And a request
        # body read whole (io.ReadAll(r.Body)) never
        # tainted anything, so string(body) at a sink
        # audited clean while the same bytes read
        # through FormValue flagged. The check now
        # sees a tainted variable inside a conversion
        # or concatenation (literals stripped first,
        # so a word riding only inside a literal
        # cannot match), and a whole-body read taints
        # the variable it lands in exactly like a
        # FormValue read — inline or via a variable,
        # under r.Body and c.Request.Body. A decoder
        # built over the body hands back a decoder or
        # an error, never the body bytes, so it stays
        # clean, as does a fixed body read, a fixed
        # value at the sink, and a tainted variable
        # reassigned to a fixed value.
        for code, title in (
            (
                'func handler(w http.ResponseWriter, r *http.Request) {\n'
                '    cmd := r.FormValue("cmd")\n'
                '    exec.Command("sh", "-c", string(cmd))\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func handler(w http.ResponseWriter, r *http.Request) {\n'
                '    cmd := r.FormValue("cmd")\n'
                '    exec.Command("sh", "-c", "run " + cmd)\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func handler(w http.ResponseWriter, r *http.Request) {\n'
                '    cmd := r.FormValue("cmd")\n'
                '    exec.Command("sh", "-c", fmt.Sprintf("ls %s", cmd))\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func handler(w http.ResponseWriter, r *http.Request) {\n'
                '    f := r.FormValue("f")\n'
                '    os.Open("/var/" + f)\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func handler(w http.ResponseWriter, r *http.Request) {\n'
                '    f := r.FormValue("f")\n'
                '    os.Open(fmt.Sprintf("/var/%s.json", f))\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func handler(w http.ResponseWriter, r *http.Request) {\n'
                '    body, _ := io.ReadAll(r.Body)\n'
                '    exec.Command("sh", "-c", string(body))\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func handler(w http.ResponseWriter, r *http.Request) {\n'
                '    body, _ := io.ReadAll(r.Body)\n'
                '    os.Open(string(body))\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func handler(c *gin.Context) {\n'
                '    body, _ := io.ReadAll(c.Request.Body)\n'
                '    exec.Command("sh", "-c", string(body))\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func handler(w http.ResponseWriter, r *http.Request) {\n'
                '    body, _ := io.ReadAll(r.Body)\n'
                '    w.Write(body)\n'
                '}',
                "Reflected XSS in Go output",
            ),
            (
                'func handler(w http.ResponseWriter, r *http.Request) {\n'
                '    body, _ := io.ReadAll(r.Body)\n'
                '    http.Get(string(body))\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(title, titles, code)
            self.assertEqual(titles.count(title), 1, code)
        for code in (
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    err := json.NewDecoder(r.Body).Decode(&v)\n'
            '    fmt.Fprintf(w, "%v", err)\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    defer r.Body.Close()\n'
            '    fmt.Fprintf(w, "ok")\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    b, _ := io.ReadAll(strings.NewReader("fixed"))\n'
            '    exec.Command("sh", "-c", string(b))\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    echo := r.FormValue("echo")\n'
            '    exec.Command("sh", "-c", "echo hello")\n'
            '}',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    cmd := r.FormValue("cmd")\n'
            '    cmd = "ls"\n'
            '    exec.Command("sh", "-c", string(cmd))\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_gin_bind_struct_fields_tainted(self):
        # A gin handler that binds the request body
        # into a struct — c.ShouldBindJSON(&req),
        # c.BindJSON(&req), c.ShouldBindQuery(&req)
        # and the rest of the Bind family — audited
        # clean when a field of that struct reached
        # a sink, because the taint pass only knew
        # the getter spellings (c.Query / c.Param)
        # and never saw the bind call fill the
        # struct. The same held for a body decoded
        # straight into a struct —
        # json.NewDecoder(r.Body).Decode(&req) —
        # even though the struct holds the same
        # untrusted bytes as a FormValue read. The
        # bound struct now taints from the bind
        # call on, so its fields flag at exec,
        # file, SSRF, redirect and output sinks
        # exactly like a getter read. The error a
        # bind returns stays clean, as does a
        # struct reassigned to a fixed value, a
        # fixed value at the sink, and a bind whose
        # struct is never used at a sink.
        for code, title in (
            (
                'func h(c *gin.Context) {\n'
                '    var req CmdReq\n'
                '    c.ShouldBindJSON(&req)\n'
                '    exec.Command("sh", "-c", req.Cmd)\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    var req FileReq\n'
                '    if err := c.BindJSON(&req); err != nil { return }\n'
                '    os.Open(req.Path)\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    var req Q\n'
                '    c.ShouldBindQuery(&req)\n'
                '    c.String(200, req.Name)\n'
                '}',
                "Reflected XSS in Go output",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    var req U\n'
                '    c.ShouldBind(&req)\n'
                '    http.Get(req.URL)\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    var req U\n'
                '    c.ShouldBindJSON(&req)\n'
                '    http.Redirect(w, r, req.Next, 302)\n'
                '}',
                "Open redirect from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    var req CmdReq\n'
                '    json.NewDecoder(r.Body).Decode(&req)\n'
                '    exec.Command("sh", "-c", req.Cmd)\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    var req CmdReq\n'
                '    json.NewDecoder(c.Request.Body).Decode(&req)\n'
                '    exec.Command("sh", "-c", req.Cmd)\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    var req CmdReq\n'
                '    c.ShouldBindJSON(&req); exec.Command("sh", "-c", req.Cmd)\n'
                '}',
                "Command execution from request input",
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(title, titles, code)
            self.assertEqual(titles.count(title), 1, code)
        for code in (
            'func h(c *gin.Context) {\n'
            '    var req Q\n'
            '    err := c.ShouldBindJSON(&req)\n'
            '    fmt.Fprintf(w, "%v", err)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    err := json.NewDecoder(r.Body).Decode(&v)\n'
            '    fmt.Fprintf(w, "%v", err)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    var req Q\n'
            '    c.ShouldBindJSON(&req)\n'
            '    req = Q{}\n'
            '    exec.Command("sh", "-c", req.Cmd)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    var req Q\n'
            '    c.ShouldBindJSON(&req)\n'
            '    exec.Command("sh", "-c", "ls")\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    var req Q\n'
            '    c.ShouldBindJSON(&req)\n'
            '    fmt.Fprintf(w, "ok")\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_gin_collection_raw_and_bind_spellings_taint(self):
        # The gin source list knew the single-value
        # getters and the Get* family but not their
        # collection twins — QueryArray, QueryMap,
        # PostFormArray, PostFormMap — nor GetRawData,
        # which hands back the whole body, nor the
        # wider Bind family (the XML/YAML/TOML twins,
        # the Bind-prefixed query form, and the
        # body-with forms), so each audited clean at
        # a sink. They now taint exactly like the
        # spellings they twin; the error a raw read
        # or bind returns stays clean, as do a
        # reassigned collection and the same method
        # name on a non-context receiver.
        for code, title in (
            (
                'func h(c *gin.Context) { vals := c.QueryArray("cmd"); '
                'exec.Command("sh", "-c", vals[0]) }',
                "Command execution from request input",
            ),
            (
                'func h(c *gin.Context) { m := c.QueryMap("q"); '
                'os.Open(m["f"]) }',
                "Path traversal from request input",
            ),
            (
                'func h(c *gin.Context) { '
                'exec.Command(c.PostFormArray("cmd")[0]) }',
                "Command execution from request input",
            ),
            (
                'func h(c *gin.Context) { m := c.PostFormMap("q"); '
                'http.Get(m["u"]) }',
                "SSRF-prone dynamic URL",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    raw, _ := c.GetRawData()\n'
                '    exec.Command("sh", "-c", string(raw))\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    var req Req\n'
                '    c.ShouldBindYAML(&req)\n'
                '    exec.Command("sh", "-c", req.Cmd)\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    var req Req\n'
                '    c.BindXML(&req)\n'
                '    os.Open(req.Path)\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    var req Req\n'
                '    c.ShouldBindBodyWithJSON(&req)\n'
                '    http.Get(req.URL)\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    var req Req\n'
                '    c.ShouldBindBodyWith(&req, binding.JSON)\n'
                '    exec.Command(req.Cmd)\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    var req Req\n'
                '    c.BindQuery(&req)\n'
                '    exec.Command(req.Cmd)\n'
                '}',
                "Command execution from request input",
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(title, titles, code)
            self.assertEqual(titles.count(title), 1, code)
        for code in (
            'func h(c *gin.Context) { raw, err := c.GetRawData(); '
            'fmt.Fprintf(w, "%v", err) }',
            'func h(c *gin.Context) { var req Q; '
            'err := c.BindYAML(&req); fmt.Fprintf(w, "%v", err) }',
            'func h(c *gin.Context) { vals := c.QueryArray("cmd"); '
            'vals = []string{"ls"}; exec.Command(vals[0]) }',
            'func h(c *gin.Context) { vals := db.QueryArray("x"); '
            'exec.Command(vals[0]) }',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_gin_file_sink_request_path_flagged(self):
        # A gin handler serves a file through its
        # context — c.File(path) and
        # c.FileAttachment(path, name) — but the
        # taint pass only knew http.ServeFile, so a
        # request-named path audited clean. The
        # first argument now flags like the
        # ServeFile path, inline or via a tainted
        # variable; a fixed path, an untainted
        # variable, and a File method on a
        # non-context receiver stay clean.
        for code in (
            'func h(c *gin.Context) { f := c.Query("f"); c.File(f) }',
            'func h(c *gin.Context) { c.File(c.Query("f")) }',
            'func h(c *gin.Context) { f := c.Query("f"); '
            'c.File("/var/www/" + f) }',
            'func h(c *gin.Context) { f := c.Param("f"); '
            'c.FileAttachment(f, "x.pdf") }',
            'func h(c *gin.Context) { '
            'c.File(c.Request.FormValue("f")) }',
            'func h(c *gin.Context) { '
            'c.File(c.Request.URL.Query()["f"][0]) }',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(
                "Path traversal from request input", titles, code
            )
            self.assertEqual(
                titles.count("Path traversal from request input"),
                1,
                code,
            )
        for code in (
            'func h(c *gin.Context) { c.File("static/index.html") }',
            'func h(c *gin.Context) { path := "static/a.txt"; '
            'c.File(path) }',
            'func h(c *gin.Context) { '
            'c.FileAttachment("fixed.pdf", "report.pdf") }',
            'func h(c *gin.Context) { f := c.Query("f"); srv.File(f) }',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_request_field_reads_taint(self):
        # The request hands data over as plain
        # fields and header-backed methods too —
        # r.URL.Path, r.RequestURI, r.Host,
        # r.UserAgent(), r.Referer(), r.Cookie(name)
        # — but the source list only knew the
        # FormValue-style calls, so each audited
        # clean at a sink. They now taint exactly
        # like a query read, inline or via a
        # variable, on r and on c.Request alike;
        # a reassigned value, the cookie error and
        # the same field on a non-request receiver
        # stay clean.
        for code, title in (
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    p := r.URL.Path\n'
                '    exec.Command("sh", "-c", p)\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) { '
                'exec.Command(r.URL.Path) }',
                "Command execution from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) { '
                'os.Open(r.URL.RawQuery) }',
                "Path traversal from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    ua := r.UserAgent()\n'
                '    w.Write([]byte(ua))\n'
                '}',
                "Reflected XSS in Go output",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) { '
                'http.Redirect(w, r, r.Referer(), 302) }',
                "Open redirect from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    ck, _ := r.Cookie("cmd")\n'
                '    exec.Command("sh", "-c", ck.Value)\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    u := r.RequestURI\n'
                '    w.Write([]byte(u))\n'
                '}',
                "Reflected XSS in Go output",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    p := c.Request.URL.Path\n'
                '    exec.Command("sh", "-c", p)\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) { '
                'log.Printf("%s", r.UserAgent()) }',
                "Request data written to logs",
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(title, titles, code)
            self.assertEqual(titles.count(title), 1, code)
        for code in (
            'func h(w http.ResponseWriter, r *http.Request) { '
            'p := r.URL.Path; p = "/fixed"; exec.Command(p) }',
            'func h(w http.ResponseWriter, r *http.Request) { '
            'p := cfg.URL.Path; exec.Command(p) }',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    ck, err := r.Cookie("x")\n'
            '    fmt.Fprintf(w, "%v", err)\n'
            '    _ = ck\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) { '
            'exec.Command("ls") }',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_unmarshal_and_decoder_var_fill_struct(self):
        # A struct filled from request bytes
        # audited clean under the spellings the
        # bind check never sees: Unmarshal takes
        # the bytes first and the struct second —
        # json.Unmarshal(body, &req) and its
        # xml/yaml/toml twins — and a decoder held
        # in a variable fills the struct the same
        # way as the chained spelling. A tainted
        # first argument (or a decoder over the
        # body or tainted bytes) now taints the
        # struct like a bind call; fixed bytes, an
        # untainted buffer, a decoder over a fixed
        # reader and the returned error stay clean.
        for code, title in (
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    body, _ := io.ReadAll(r.Body)\n'
                '    var req Req\n'
                '    json.Unmarshal(body, &req)\n'
                '    exec.Command("sh", "-c", req.Cmd)\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    body, _ := io.ReadAll(r.Body)\n'
                '    var req Req\n'
                '    xml.Unmarshal(body, &req)\n'
                '    os.Open(req.Path)\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    raw, _ := c.GetRawData()\n'
                '    var req Req\n'
                '    toml.Unmarshal(raw, &req)\n'
                '    os.Open(req.Path)\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    dec := json.NewDecoder(r.Body)\n'
                '    var req Req\n'
                '    dec.Decode(&req)\n'
                '    exec.Command("sh", "-c", req.Cmd)\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    var req Req\n'
                '    xml.NewDecoder(r.Body).Decode(&req)\n'
                '    exec.Command("sh", "-c", req.Cmd)\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    body, _ := io.ReadAll(r.Body)\n'
                '    dec := json.NewDecoder(bytes.NewReader(body))\n'
                '    var req Req\n'
                '    dec.Decode(&req)\n'
                '    http.Get(req.URL)\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(title, titles, code)
            self.assertEqual(titles.count(title), 1, code)
        for code in (
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    var req Req\n'
            '    json.Unmarshal([]byte(`{"cmd":"ls"}`), &req)\n'
            '    exec.Command(req.Cmd)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    data := []byte("fixed")\n'
            '    var req Req\n'
            '    json.Unmarshal(data, &req)\n'
            '    exec.Command(req.Cmd)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    body, _ := io.ReadAll(r.Body)\n'
            '    var req Req\n'
            '    err := json.Unmarshal(body, &req)\n'
            '    fmt.Fprintf(w, "%v", err)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    dec := json.NewDecoder(strings.NewReader("fixed"))\n'
            '    var req Req\n'
            '    dec.Decode(&req)\n'
            '    exec.Command(req.Cmd)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    dec := json.NewDecoder(r.Body)\n'
            '    dec = json.NewDecoder(strings.NewReader("fixed"))\n'
            '    var req Req\n'
            '    dec.Decode(&req)\n'
            '    exec.Command(req.Cmd)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    dec := json.NewDecoder(r.Body)\n'
            '    var req Req\n'
            '    err := dec.Decode(&req)\n'
            '    fmt.Fprintf(w, "%v", err)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_bufio_reader_over_body_taints(self):
        # A buffered reader over the request body
        # audited clean: the whole-body and streaming
        # spellings tainted, but sc.Text() and
        # br.ReadString handed the same untrusted
        # bytes back a piece at a time. A reader over
        # the body or tainted bytes is now remembered
        # like a decoder variable and what it returns
        # taints; a reader over a fixed file or
        # string, a clean reassignment and the
        # scanner error stay clean.
        for code, title in (
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    sc := bufio.NewScanner(r.Body)\n'
                '    sc.Scan()\n'
                '    exec.Command("sh", "-c", sc.Text())\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    br := bufio.NewReader(r.Body)\n'
                "    line, _ := br.ReadString('\\n')\n"
                '    exec.Command("sh", "-c", line)\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    sc := bufio.NewScanner(r.Body)\n'
                '    sc.Scan()\n'
                '    cmd := sc.Text()\n'
                '    exec.Command(cmd)\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    br := bufio.NewReader(r.Body)\n'
                '    var buf bytes.Buffer\n'
                '    io.Copy(&buf, br)\n'
                '    exec.Command(buf.String())\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    sc := bufio.NewScanner(r.Body)\n'
                '    sc.Scan()\n'
                '    w.Write([]byte(sc.Text()))\n'
                '}',
                "Reflected XSS in Go output",
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(title, titles, code)
            self.assertEqual(titles.count(title), 1, code)
        for code in (
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    f, _ := os.Open("x.txt")\n'
            '    sc := bufio.NewScanner(f)\n'
            '    sc.Scan()\n'
            '    exec.Command("sh", "-c", sc.Text())\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    sc := bufio.NewScanner(r.Body)\n'
            '    sc = bufio.NewScanner(strings.NewReader("fixed"))\n'
            '    sc.Scan()\n'
            '    exec.Command(sc.Text())\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    sc := bufio.NewScanner(r.Body)\n'
            '    err := sc.Err()\n'
            '    fmt.Fprintf(w, "%v", err)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    var buf bytes.Buffer\n'
            '    src := strings.NewReader("fixed")\n'
            '    io.Copy(&buf, src)\n'
            '    exec.Command(buf.String())\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_multipart_upload_taints(self):
        # An uploaded file audited clean under every
        # spelling: the header FormFile returns
        # carries a caller-chosen Filename, and the
        # parsed multipart form hands its values back
        # by index. The file and header names now
        # taint like a query read and the form
        # Value/File reads taint inline and via a
        # variable; the returned error and a fixed
        # header stay clean.
        for code, title in (
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    _, hdr, _ := r.FormFile("f")\n'
                '    os.Open(hdr.Filename)\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    fh, _ := c.FormFile("f")\n'
                '    os.Open(fh.Filename)\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    r.ParseMultipartForm(1 << 20)\n'
                '    vals := r.MultipartForm.Value["cmd"]\n'
                '    exec.Command("sh", "-c", vals[0])\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    exec.Command("sh", "-c", '
                'r.MultipartForm.Value["cmd"][0])\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    form, _ := c.MultipartForm()\n'
                '    exec.Command("sh", "-c", form.Value["cmd"][0])\n'
                '}',
                "Command execution from request input",
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(title, titles, code)
            self.assertEqual(titles.count(title), 1, code)
        for code in (
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    _, _, err := r.FormFile("f")\n'
            '    fmt.Fprintf(w, "%v", err)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    hdr := &multipart.FileHeader{Filename: "fixed.txt"}\n'
            '    os.Open(hdr.Filename)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_router_and_context_getters_taint(self):
        # Path and query values audited clean under
        # the router and wider context spellings:
        # chi.URLParam and mux.Vars hand the caller-
        # chosen path value back from the router
        # package, r.PathValue from the request
        # itself, and the echo/fiber context getters
        # (QueryParam, Params, Body) and parser fills
        # (BodyParser) twin the gin getters and bind
        # family already covered. Each now taints
        # inline and via a variable; the same method
        # name on a non-context receiver and a fixed
        # value stay clean.
        for code, title in (
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    id := chi.URLParam(r, "id")\n'
                '    os.Open(id)\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    os.Open(chi.URLParam(r, "id"))\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    vars := mux.Vars(r)\n'
                '    os.Open(vars["id"])\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    os.Open(mux.Vars(r)["id"])\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    id := r.PathValue("id")\n'
                '    os.Open(id)\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func h(c echo.Context) error {\n'
                '    q := c.QueryParam("f")\n'
                '    os.Open(q)\n'
                '    return nil\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func h(c *fiber.Ctx) error {\n'
                '    id := c.Params("id")\n'
                '    os.Open(id)\n'
                '    return nil\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func h(c *fiber.Ctx) error {\n'
                '    var req Req\n'
                '    c.BodyParser(&req)\n'
                '    exec.Command("sh", "-c", req.Cmd)\n'
                '    return nil\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(c *fiber.Ctx) error {\n'
                '    raw := c.Body()\n'
                '    exec.Command("sh", "-c", string(raw))\n'
                '    return nil\n'
                '}',
                "Command execution from request input",
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(title, titles, code)
            self.assertEqual(titles.count(title), 1, code)
        for code in (
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    q := db.QueryParam("f")\n'
            '    os.Open(q)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    id := "fixed"\n'
            '    os.Open(id)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_param_collection_getters_taint(self):
        # The collection spellings of the path
        # getters audited clean: c.ParamValues()
        # hands back every path value as a slice
        # and c.AllParams() as a map, the same
        # caller-chosen data c.Param / c.Params
        # return one at a time. Each now taints
        # inline and via a variable; the route
        # parameter names (c.ParamNames, fixed by
        # the route table), the same method name
        # on a non-context receiver and a clean
        # reassignment stay clean.
        for code, title in (
            (
                'func h(c echo.Context) error {\n'
                '    vals := c.ParamValues()\n'
                '    exec.Command("sh", "-c", vals[0])\n'
                '    return nil\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(c echo.Context) error {\n'
                '    exec.Command("sh", "-c", c.ParamValues()[0])\n'
                '    return nil\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(c *fiber.Ctx) error {\n'
                '    p := c.AllParams()\n'
                '    exec.Command("sh", "-c", p["id"])\n'
                '    return nil\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(c *fiber.Ctx) error {\n'
                '    os.Open(c.AllParams()["f"])\n'
                '    return nil\n'
                '}',
                "Path traversal from request input",
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(title, titles, code)
            self.assertEqual(titles.count(title), 1, code)
        for code in (
            'func h(c echo.Context) error {\n'
            '    names := c.ParamNames()\n'
            '    exec.Command("sh", "-c", names[0])\n'
            '    return nil\n'
            '}',
            'func h() {\n'
            '    vals := cfg.ParamValues()\n'
            '    exec.Command("sh", "-c", vals[0])\n'
            '}',
            'func h() {\n'
            '    p := cfg.AllParams()\n'
            '    exec.Command("sh", "-c", p["id"])\n'
            '}',
            'func h(c echo.Context) error {\n'
            '    vals := c.ParamValues()\n'
            '    vals = []string{"ls"}\n'
            '    exec.Command("sh", "-c", vals[0])\n'
            '    return nil\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_fiber_header_get_import_gated(self):
        # c.Get audited clean in the handler style
        # where it reads a request header, but the
        # same spelling reads the handler's own
        # context store in other styles, where the
        # program put the value there itself. The
        # import block is the only safe tell: the
        # header spelling now taints inline, via a
        # variable and at the response writer only
        # when the file imports the header style
        # and neither store style. A store read, a
        # file with both imports, a file with no
        # import to read and a clean reassignment
        # all stay clean.
        fiber_import = 'import "github.com/gofiber/fiber/v2"\n'
        for code, title in (
            (
                fiber_import
                + 'func h(c *fiber.Ctx) error {\n'
                '    v := c.Get("X-Cmd")\n'
                '    exec.Command("sh", "-c", v)\n'
                '    return nil\n'
                '}',
                "Command execution from request input",
            ),
            (
                fiber_import
                + 'func h(c *fiber.Ctx) error {\n'
                '    exec.Command("sh", "-c", c.Get("X-Cmd"))\n'
                '    return nil\n'
                '}',
                "Command execution from request input",
            ),
            (
                fiber_import
                + 'func h(c *fiber.Ctx) error {\n'
                '    w.Write([]byte(c.Get("X-Name")))\n'
                '    return nil\n'
                '}',
                "Reflected XSS in Go output",
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(title, titles, code)
            self.assertEqual(titles.count(title), 1, code)
        for code in (
            'import "github.com/gin-gonic/gin"\n'
            'func h(c *gin.Context) {\n'
            '    v, ok := c.Get("user")\n'
            '    _ = ok\n'
            '    exec.Command("sh", "-c", v.(string))\n'
            '}',
            'import "github.com/labstack/echo/v4"\n'
            'func h(c echo.Context) error {\n'
            '    v := c.Get("user")\n'
            '    exec.Command("sh", "-c", v.(string))\n'
            '    return nil\n'
            '}',
            fiber_import
            + 'import "github.com/gin-gonic/gin"\n'
            'func h(c *fiber.Ctx) error {\n'
            '    v := c.Get("X-Cmd")\n'
            '    exec.Command("sh", "-c", v)\n'
            '    return nil\n'
            '}',
            'func h(c *fiber.Ctx) error {\n'
            '    v := c.Get("X-Cmd")\n'
            '    exec.Command("sh", "-c", v)\n'
            '    return nil\n'
            '}',
            fiber_import
            + 'func h(c *fiber.Ctx) error {\n'
            '    v := c.Get("X-Cmd")\n'
            '    v = "ls"\n'
            '    exec.Command("sh", "-c", v)\n'
            '    return nil\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_streaming_body_read_taints_destination(self):
        # A request body handed to a streaming
        # reader instead of ReadAll audited clean:
        # io.Copy(&buf, r.Body), io.CopyN(&buf,
        # r.Body, n) and buf.ReadFrom(r.Body) fill
        # the destination with the same untrusted
        # bytes as a whole-body read, but the taint
        # pass only knew the ReadAll spelling, so
        # buf.String() at a sink flagged nothing.
        # Copied straight to the response writer —
        # io.Copy(w, r.Body) — the bytes reached
        # the browser unescaped with no finding
        # either. The destination now taints
        # exactly like a ReadAll target, and the
        # copy-to-writer spelling flags as
        # reflected output. A copy from a fixed
        # reader, from another response's body, or
        # to a writer that is never read at a sink
        # stays clean, as does a fixed value at
        # the sink.
        for code, title in (
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    var buf bytes.Buffer\n'
                '    io.Copy(&buf, r.Body)\n'
                '    exec.Command("sh", "-c", buf.String())\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    var buf bytes.Buffer\n'
                '    io.CopyN(&buf, r.Body, 1024)\n'
                '    os.Open(buf.String())\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    var buf bytes.Buffer\n'
                '    buf.ReadFrom(r.Body)\n'
                '    w.Write(buf.Bytes())\n'
                '}',
                "Reflected XSS in Go output",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    var buf bytes.Buffer\n'
                '    io.Copy(&buf, c.Request.Body)\n'
                '    exec.Command("sh", "-c", buf.String())\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    io.Copy(w, r.Body)\n'
                '}',
                "Reflected XSS in Go output",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    io.Copy(c.Writer, c.Request.Body)\n'
                '}',
                "Reflected XSS in Go output",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    var buf bytes.Buffer\n'
                '    io.Copy(&buf, r.Body)\n'
                '    http.Get(buf.String())\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(title, titles, code)
            self.assertEqual(titles.count(title), 1, code)
        for code in (
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    var buf bytes.Buffer\n'
            '    io.Copy(&buf, strings.NewReader("fixed"))\n'
            '    exec.Command("sh", "-c", buf.String())\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    io.Copy(w, resp.Body)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    var buf bytes.Buffer\n'
            '    io.Copy(&buf, r.Body)\n'
            '    fmt.Fprintf(w, "ok")\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    var buf bytes.Buffer\n'
            '    io.Copy(&buf, r.Body)\n'
            '    exec.Command("sh", "-c", "ls")\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_taint_single_line_function_body(self):
        # A whole function body riding on the func
        # line audited clean: the taint pass reset
        # its taint on the func declaration and
        # skipped the line, so the assignment after
        # the brace never tainted anything — func
        # h(w, r) { x := r.FormValue("x");
        # w.Write([]byte(x)) } never flagged, and
        # neither did the same shape at a gin sink,
        # a file sink or an inline read. The body
        # after the opening brace is now walked as
        # its own statement after the reset, so the
        # assignment taints before the sink on the
        # same line is checked. A fixed value, an
        # empty body and a sink that runs before the
        # assignment on the same line stay clean,
        # and taint still resets between functions.
        for code in (
            'func h(w http.ResponseWriter, r *http.Request) { x := r.FormValue("x"); w.Write([]byte(x)) }',
            'func h(c *gin.Context) { name := c.Query("name"); c.String(200, name) }',
            'func h(w http.ResponseWriter, r *http.Request) { f := r.FormValue("f"); os.Open(f) }',
            'func h(w http.ResponseWriter, r *http.Request) { w.Write([]byte(r.FormValue("x"))) }',
            'func h(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, r.URL.Query().Get("next"), 302) }',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(len(titles), 1, code)
        for code in (
            'func h(w http.ResponseWriter, r *http.Request) { x := "fixed"; w.Write([]byte(x)) }',
            'func h(w http.ResponseWriter, r *http.Request) {}',
            'func h(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }',
            'func h(w http.ResponseWriter, r *http.Request) { w.Write([]byte(x)); x := r.FormValue("x") }',
            'func a(w http.ResponseWriter, r *http.Request) { x := r.FormValue("x") }\n'
            'func b(w http.ResponseWriter, r *http.Request) { w.Write([]byte(x)) }',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_header_host_and_querystring_getters_taint(self):
        # The whole-header collection, the host and
        # original-URL getters and the raw query-string
        # getter audited clean, and so did every read
        # through the method spelling of the wrapped
        # request — c.Request().Header.Get and friends
        # — even though each hands back the same
        # caller-chosen data as the getters already
        # known. Each now taints inline and via a
        # variable; the same names on a non-context
        # receiver and a clean reassignment stay clean.
        for code, title in (
            (
                'func h(c *fiber.Ctx) error {\n'
                '    h := c.GetReqHeaders()\n'
                '    exec.Command("sh", "-c", h["X-Cmd"][0])\n'
                '    return nil\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(c *fiber.Ctx) error {\n'
                '    exec.Command("sh", "-c", c.Hostname())\n'
                '    return nil\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(c *fiber.Ctx) error {\n'
                '    u := c.OriginalURL()\n'
                '    http.Get(u)\n'
                '    return nil\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func h(c echo.Context) error {\n'
                '    q := c.QueryString()\n'
                '    exec.Command("sh", "-c", q)\n'
                '    return nil\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(c echo.Context) error {\n'
                '    v := c.Request().Header.Get("X-Cmd")\n'
                '    exec.Command("sh", "-c", v)\n'
                '    return nil\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(c echo.Context) error {\n'
                '    exec.Command("sh", "-c", c.Request().URL.Query().Get("cmd"))\n'
                '    return nil\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(c echo.Context) error {\n'
                '    v := c.Request().Host\n'
                '    exec.Command("sh", "-c", v)\n'
                '    return nil\n'
                '}',
                "Command execution from request input",
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(title, titles, code)
            self.assertEqual(titles.count(title), 1, code)
        for code in (
            'func h() {\n'
            '    exec.Command("sh", "-c", cfg.Hostname())\n'
            '}',
            'func h() {\n'
            '    v := cfg.Request().Header.Get("X")\n'
            '    exec.Command("sh", "-c", v)\n'
            '}',
            'func h(c echo.Context) error {\n'
            '    q := c.QueryString()\n'
            '    q = "fixed"\n'
            '    exec.Command("sh", "-c", q)\n'
            '    return nil\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_context_redirect_file_and_string_sinks(self):
        # The context sinks knew the status-first
        # redirect, c.File / c.FileAttachment and
        # c.String, but not their twins: the
        # target-first c.Redirect(url), the
        # c.SendFile / c.Download / c.Attachment file
        # sends and the raw c.SendString write. Each
        # now flags a request-named target, path or
        # value inline and via a variable; fixed
        # targets, paths and strings stay clean.
        for code, title in (
            (
                'func h(c *fiber.Ctx) error {\n'
                '    return c.Redirect(c.Query("next"))\n'
                '}',
                "Open redirect from request input",
            ),
            (
                'func h(c *fiber.Ctx) error {\n'
                '    u := c.Query("next")\n'
                '    return c.Redirect(u)\n'
                '}',
                "Open redirect from request input",
            ),
            (
                'func h(c *fiber.Ctx) error {\n'
                '    return c.SendFile(c.Query("f"))\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func h(c *fiber.Ctx) error {\n'
                '    f := c.Query("f")\n'
                '    return c.Download(f)\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func h(c echo.Context) error {\n'
                '    return c.Attachment(c.QueryParam("f"), "x.pdf")\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func h(c *fiber.Ctx) error {\n'
                '    return c.SendString(c.Query("q"))\n'
                '}',
                "Reflected XSS in Go output",
            ),
            (
                'func h(c *fiber.Ctx) error {\n'
                '    q := c.Query("q")\n'
                '    return c.SendString("hi " + q)\n'
                '}',
                "Reflected XSS in Go output",
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(title, titles, code)
            self.assertEqual(titles.count(title), 1, code)
        for code in (
            'func h(c *fiber.Ctx) error {\n'
            '    return c.Redirect("/home", 302)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    c.Redirect(302, "/home")\n'
            '}',
            'func h(c *fiber.Ctx) error {\n'
            '    return c.SendFile("./public/index.html")\n'
            '}',
            'func h(c *fiber.Ctx) error {\n'
            '    return c.SendString("hello")\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_values_accessor_reads_taint(self):
        # The request getters were known, but not the
        # accessors on the collections behind them:
        # Header.Values, Form.Get / Form.Values,
        # PostForm.Get / PostForm.Values and
        # URL.Query().Values hand back the same
        # caller-chosen values as Header.Get and
        # FormValue, yet audited clean inline and via
        # a variable. The same names on another
        # receiver and a clean reassignment stay clean.
        for code, title in (
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    v := r.Header.Values("X-Cmd")\n'
                '    exec.Command(v[0])\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    exec.Command(r.Header.Values("X-Cmd")[0])\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    v := r.Form.Get("cmd")\n'
                '    exec.Command(v)\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    v := r.Form.Values("cmd")\n'
                '    exec.Command(v[0])\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    os.Open(r.PostForm.Get("f"))\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    v := r.PostForm.Values("cmd")\n'
                '    exec.Command(v[0])\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    v := r.URL.Query().Values("cmd")\n'
                '    exec.Command(v[0])\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Request.Form.Get("cmd")\n'
                '    exec.Command(v)\n'
                '}',
                "Command execution from request input",
            ),
            (
                'func h(c echo.Context) error {\n'
                '    v := c.Request().Header.Values("X-Cmd")\n'
                '    exec.Command(v[0])\n'
                '    return nil\n'
                '}',
                "Command execution from request input",
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(title, titles, code)
            self.assertEqual(titles.count(title), 1, code)
        for code in (
            'func h() {\n'
            '    v := cfg.Form.Get("cmd")\n'
            '    exec.Command(v)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    v := r.Form.Get("cmd")\n'
            '    v = "ls"\n'
            '    exec.Command(v)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_sql_sink_request_query_flagged(self):
        # A request-derived string handed to a
        # database handle as the query itself audited
        # clean: the SQL check only knew string-built
        # queries, so db.Query(q) with q read from
        # the request never flagged. Query / QueryRow
        # / Exec / Prepare and their Context twins
        # now flag a request-named query inline or
        # via a variable; a fixed parameterized query
        # with the value bound as an argument, a
        # prepared statement's Exec, the same method
        # on another receiver and a clean
        # reassignment stay clean.
        for code in (
            'func h(c *gin.Context) {\n'
            '    q := c.Query("q")\n'
            '    db.Query(q)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    db.Exec(c.Query("q"))\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    tx.QueryRow(r.FormValue("q"))\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    q := c.Query("q")\n'
            '    db.QueryRowContext(ctx, q)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    q := c.Query("q")\n'
            '    db.Prepare(q)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    conn.ExecContext(ctx, c.Query("q"))\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(
                "SQL injection from request input", titles, code
            )
            self.assertEqual(
                titles.count("SQL injection from request input"),
                1,
                code,
            )
        for code in (
            'func h(c *gin.Context) {\n'
            '    q := c.Query("q")\n'
            '    db.Query("SELECT * FROM t WHERE id = ?", q)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    q := c.Query("q")\n'
            '    db.ExecContext(ctx, "DELETE FROM t WHERE id = $1", q)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    q := c.Query("q")\n'
            '    query := "SELECT * FROM t WHERE id = ?"\n'
            '    db.Query(query, q)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    q := c.Query("q")\n'
            '    stmt.Exec(q)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    q := c.Query("q")\n'
            '    store.Query(q)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    q := c.Query("q")\n'
            '    q = "SELECT 1"\n'
            '    db.Query(q)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_process_launch_sinks_flagged(self):
        # exec.Command was the only process launch
        # known, so syscall.Exec / syscall.ForkExec
        # and os.StartProcess handed a request-named
        # program audited clean even though they run
        # whatever they are given. Each now flags
        # inline or via a variable; a fixed program
        # and a clean reassignment stay clean.
        for code in (
            'func h(c *gin.Context) {\n'
            '    v := c.Query("cmd")\n'
            '    syscall.Exec(v, []string{v}, nil)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    syscall.Exec(r.FormValue("cmd"), nil, nil)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    syscall.ForkExec(c.Query("cmd"), nil, nil)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("cmd")\n'
            '    os.StartProcess(v, []string{v}, nil)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(
                "Command execution from request input", titles, code
            )
            self.assertEqual(
                titles.count("Command execution from request input"),
                1,
                code,
            )
        for code in (
            'func h(c *gin.Context) {\n'
            '    os.StartProcess("/bin/ls", []string{"ls"}, nil)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("cmd")\n'
            '    v = "/bin/ls"\n'
            '    syscall.Exec(v, nil, nil)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_sql_wrapper_sinks_flagged(self):
        # The SQL sink knew Query / Exec and twins,
        # but not the wrapper spellings: the sqlx
        # family (Queryx, MustExec, NamedExec, and
        # Get / Select whose query rides second,
        # after the destination) and db.Raw(q) ran a
        # request-named query clean. Each now flags;
        # a fixed parameterized query with the value
        # bound after it and the same method on a
        # non-database receiver stay clean.
        for code in (
            'func h(c *gin.Context) {\n'
            '    q := c.Query("q")\n'
            '    db.Raw(q)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    q := c.Query("q")\n'
            '    db.Queryx(q)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    q := c.Query("q")\n'
            '    db.MustExec(q)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    q := c.Query("q")\n'
            '    db.NamedExec(q, arg)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    q := c.Query("q")\n'
            '    db.Get(&x, q)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    q := c.Query("q")\n'
            '    db.Select(&xs, q)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    q := c.Query("q")\n'
            '    db.GetContext(ctx, &x, q)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(
                "SQL injection from request input", titles, code
            )
            self.assertEqual(
                titles.count("SQL injection from request input"),
                1,
                code,
            )
        for code in (
            'func h(c *gin.Context) {\n'
            '    q := c.Query("q")\n'
            '    db.Get(&x, "SELECT * FROM t WHERE id = ?", q)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    q := c.Query("q")\n'
            '    db.Raw("SELECT * FROM t WHERE id = ?", q)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    q := c.Query("q")\n'
            '    store.Raw(q)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    q := c.Query("q")\n'
            '    cache.Get(q)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_network_dial_lookup_sinks_flagged(self):
        # SSRF checks knew the HTTP client spellings,
        # but a raw dial or DNS lookup to a request-
        # named address audited clean. Each spelling
        # now flags its address/host argument; a fixed
        # address, a request value riding as the
        # network name, and a clean reassignment stay
        # clean.
        for code in (
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    a := r.FormValue("a")\n'
            '    net.Dial("tcp", a)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    net.Dial("tcp", r.FormValue("a"))\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    net.DialTimeout("tcp", c.Query("a"), time.Second)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    tls.Dial("tcp", a, nil)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    tls.DialWithDialer(d, "tcp", a, nil)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    dialer.DialContext(ctx, "tcp", a)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    net.LookupHost(a)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    resolver.LookupIPAddr(ctx, a)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    net.Dial("tcp", a+":80")\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(
                "SSRF-prone dynamic network address", titles, code
            )
            self.assertEqual(
                titles.count("SSRF-prone dynamic network address"),
                1,
                code,
            )
        for code in (
            'func h(c *gin.Context) {\n'
            '    net.Dial("tcp", "example.com:80")\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    n := c.Query("n")\n'
            '    net.Dial(n, "example.com:80")\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    a = "example.com:80"\n'
            '    net.Dial("tcp", a)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    net.LookupHost("example.com")\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_filesystem_mutate_link_sinks_flagged(self):
        # File sinks knew open/read/write/delete, but
        # the create/metadata/list twins and the
        # link spellings audited clean on a request-
        # named path. Each now flags; a fixed path, a
        # request value riding as the mode, a clean
        # reassignment and the same method on another
        # receiver stay clean.
        for code in (
            'func h(c *gin.Context) {\n'
            '    d := c.Query("d")\n'
            '    os.MkdirAll(d, 0755)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    f := c.Query("f")\n'
            '    os.Chmod(f, 0644)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    f := c.Query("f")\n'
            '    os.Symlink(f, "/tmp/x")\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    f := c.Query("f")\n'
            '    os.Symlink("/etc/passwd", f)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    os.ReadDir(c.Query("d"))\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    p := c.Query("p")\n'
            '    filepath.Glob(p)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    p := c.Query("p")\n'
            '    filepath.Walk(p, fn)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    os.Truncate(r.FormValue("f"), 0)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(
                "Path traversal from request input", titles, code
            )
            self.assertEqual(
                titles.count("Path traversal from request input"),
                1,
                code,
            )
        for code in (
            'func h(c *gin.Context) {\n'
            '    os.MkdirAll("/tmp/app", 0755)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    m := c.Query("m")\n'
            '    os.MkdirAll("/tmp/app", m)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    d := c.Query("d")\n'
            '    d = "/tmp/app"\n'
            '    os.MkdirAll(d, 0755)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    d := c.Query("d")\n'
            '    store.MkdirAll(d, 0755)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_filesystem_probe_temp_serve_sinks_flagged(self):
        # The mutate/link family still missed the
        # probe, temp-creation, directory-serve and
        # archive-open spellings. Each now flags; a
        # fixed path, the same method on another
        # receiver and a clean reassignment stay
        # clean.
        for code in (
            'func h(c *gin.Context) {\n'
            '    d := c.Query("d")\n'
            '    os.Chdir(d)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    os.Stat(c.Query("f"))\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    f := c.Query("f")\n'
            '    os.Lstat(f)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    f := c.Query("f")\n'
            '    os.Readlink(f)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    d := c.Query("d")\n'
            '    os.OpenRoot(d)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    d := c.Query("d")\n'
            '    os.CreateTemp(d, "x*")\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    p := c.Query("p")\n'
            '    os.MkdirTemp("/tmp", p)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    d := c.Query("d")\n'
            '    ioutil.TempFile(d, "x*")\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    p := c.Query("p")\n'
            '    ioutil.TempDir("/tmp", p)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    http.FileServer(http.Dir(c.Query("d")))\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    p := c.Query("p")\n'
            '    zip.OpenReader(p)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(
                "Path traversal from request input", titles, code
            )
            self.assertEqual(
                titles.count("Path traversal from request input"),
                1,
                code,
            )
        for code in (
            'func h(c *gin.Context) {\n'
            '    os.Chdir("/srv/app")\n'
            '    os.CreateTemp("/tmp", "x*")\n'
            '    http.FileServer(http.Dir("/srv/static"))\n'
            '    zip.OpenReader("/srv/a.zip")\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    d := c.Query("d")\n'
            '    store.Chdir(d)\n'
            '    store.CreateTemp(d, "x*")\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    d := c.Query("d")\n'
            '    d = "/srv/app"\n'
            '    os.Chdir(d)\n'
            '    os.CreateTemp(d, "x*")\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_plugin_open_code_load_flagged(self):
        # Loading a plugin by a request-named path
        # runs that file's code in this process, but
        # plugin.Open audited clean. It now flags
        # inline or via a variable; a fixed path, an
        # Open on another receiver and a clean
        # reassignment stay clean.
        for code in (
            'func h(c *gin.Context) {\n'
            '    p := c.Query("p")\n'
            '    plugin.Open(p)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    plugin.Open(c.Query("p"))\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    plugin.Open(r.FormValue("p"))\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Request-named code load", titles, code)
            self.assertEqual(
                titles.count("Request-named code load"), 1, code
            )
        for code in (
            'func h(c *gin.Context) {\n'
            '    plugin.Open("/opt/app/plugin.so")\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    p := c.Query("p")\n'
            '    store.Open(p)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    p := c.Query("p")\n'
            '    p = "/opt/app/plugin.so"\n'
            '    plugin.Open(p)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_csv_multipart_reader_sources_flagged(self):
        # Buffered readers over the body tainted, but
        # the csv and multipart streaming twins handed
        # back caller-chosen records and part filenames
        # with no taint. Each now flags at a sink; a
        # reader over fixed input, a clean reassignment
        # and the returned error stay clean.
        for code in (
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    rd := csv.NewReader(r.Body)\n'
            '    rec, _ := rd.Read()\n'
            '    os.Open(rec[0])\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    rd := csv.NewReader(r.Body)\n'
            '    recs, _ := rd.ReadAll()\n'
            '    os.Open(recs[0][0])\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    recs, _ := csv.NewReader(r.Body).ReadAll()\n'
            '    os.Open(recs[0][0])\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    data := c.GetRawData()\n'
            '    rd := csv.NewReader(bytes.NewReader(data))\n'
            '    rec, _ := rd.Read()\n'
            '    os.Open(rec[0])\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    mr, _ := r.MultipartReader()\n'
            '    part, _ := mr.NextPart()\n'
            '    os.Open(part.FileName())\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    mr := multipart.NewReader(r.Body, boundary)\n'
            '    part, _ := mr.NextPart()\n'
            '    name := part.FileName()\n'
            '    os.Open(name)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    part, _ := multipart.NewReader(r.Body, boundary).NextPart()\n'
            '    os.Open(part.FileName())\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(
                "Path traversal from request input", titles, code
            )
            self.assertEqual(
                titles.count("Path traversal from request input"),
                1,
                code,
            )
        for code in (
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    rd := csv.NewReader(strings.NewReader("a,b"))\n'
            '    rec, _ := rd.Read()\n'
            '    os.Open(rec[0])\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    rd := csv.NewReader(r.Body)\n'
            '    rd = csv.NewReader(strings.NewReader("a"))\n'
            '    rec, _ := rd.Read()\n'
            '    os.Open(rec[0])\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    mr := multipart.NewReader(strings.NewReader("x"), boundary)\n'
            '    part, _ := mr.NextPart()\n'
            '    os.Open(part.FileName())\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    mr, err := r.MultipartReader()\n'
            '    os.Open(err.Error())\n'
            '    _ = mr\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_regexp_smtp_setenv_save_upload_sinks_flagged(self):
        # Request data compiled as a pattern, mailed
        # to, set into the environment or used as an
        # upload destination audited clean. Each sink
        # now flags; fixed values, the same method on
        # another receiver, a request-filled message
        # body and a clean reassignment stay clean.
        for code, title in (
            (
                'func h(c *gin.Context) {\n'
                '    p := c.Query("p")\n'
                '    regexp.Compile(p)\n'
                '}',
                "Regex injection from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    regexp.MustCompile(c.Query("q"))\n'
                '}',
                "Regex injection from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    to := c.Query("to")\n'
                '    smtp.SendMail("smtp.example.com:25", nil, '
                '"a@example.com", []string{to}, []byte("hi"))\n'
                '}',
                "Request-controlled mail address",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    from := c.Query("from")\n'
                '    smtp.SendMail("smtp.example.com:25", nil, from, '
                '[]string{"a@example.com"}, msg)\n'
                '}',
                "Request-controlled mail address",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    os.Setenv("APP_MODE", v)\n'
                '}',
                "Environment variable set from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    os.Setenv(c.Query("k"), "x")\n'
                '}',
                "Environment variable set from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    f, _ := c.FormFile("f")\n'
                '    dst := c.Query("dst")\n'
                '    c.SaveUploadedFile(f, dst)\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    f, _ := c.FormFile("f")\n'
                '    c.SaveUploadedFile(f, "/tmp/"+f.Filename)\n'
                '}',
                "Path traversal from request input",
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(title, titles, code)
            self.assertEqual(titles.count(title), 1, code)
        for code in (
            'func h(c *gin.Context) {\n'
            '    regexp.Compile("^a+$")\n'
            '    smtp.SendMail("smtp.example.com:25", nil, '
            '"a@example.com", []string{"b@example.com"}, '
            '[]byte(c.Query("m")))\n'
            '    os.Setenv("MODE", "prod")\n'
            '    c.SaveUploadedFile(f, "/tmp/fixed.bin")\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    p := c.Query("p")\n'
            '    store.SaveUploadedFile(f, p)\n'
            '    mailer.SendMail("smtp.example.com:25", nil, p, '
            '[]string{p}, msg)\n'
            '    pattern.Compile(p)\n'
            '    env.Setenv("K", p)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    p := c.Query("p")\n'
            '    p = "^a$"\n'
            '    regexp.Compile(p)\n'
            '    os.Setenv("K", p)\n'
            '    smtp.SendMail("smtp.example.com:25", nil, '
            '"a@example.com", []string{p}, msg)\n'
            '    c.SaveUploadedFile(f, p)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_archive_compression_reader_sources_flagged(self):
        # Csv and multipart readers over the body
        # tainted, but the archive and compression
        # twins handed back caller-packed entry names
        # and decompressed caller bytes with no taint.
        # Each now flags at a sink; a reader over
        # fixed input, a clean reassignment and the
        # returned error stay clean.
        for code in (
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    tr := tar.NewReader(r.Body)\n'
            '    hdr, _ := tr.Next()\n'
            '    os.Open(hdr.Name)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    hdr, _ := tar.NewReader(r.Body).Next()\n'
            '    os.Open(hdr.Name)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    gr, _ := gzip.NewReader(r.Body)\n'
            '    b, _ := io.ReadAll(gr)\n'
            '    os.Open(string(b))\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    zr, _ := zlib.NewReader(r.Body)\n'
            '    b, _ := io.ReadAll(zr)\n'
            '    os.Open(string(b))\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    fr := flate.NewReader(r.Body)\n'
            '    b, _ := io.ReadAll(fr)\n'
            '    os.Open(string(b))\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    br := bzip2.NewReader(r.Body)\n'
            '    b, _ := io.ReadAll(br)\n'
            '    os.Open(string(b))\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    b, _ := io.ReadAll(flate.NewReader(r.Body))\n'
            '    os.Open(string(b))\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    data := c.GetRawData()\n'
            '    gr, _ := gzip.NewReader(bytes.NewReader(data))\n'
            '    b, _ := io.ReadAll(gr)\n'
            '    os.Open(string(b))\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(
                "Path traversal from request input", titles, code
            )
            self.assertEqual(
                titles.count("Path traversal from request input"),
                1,
                code,
            )
        for code in (
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    gr, _ := gzip.NewReader(strings.NewReader("x"))\n'
            '    b, _ := io.ReadAll(gr)\n'
            '    os.Open(string(b))\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    tr := tar.NewReader(strings.NewReader("x"))\n'
            '    hdr, _ := tr.Next()\n'
            '    os.Open(hdr.Name)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    gr, _ := gzip.NewReader(r.Body)\n'
            '    gr, _ = gzip.NewReader(strings.NewReader("x"))\n'
            '    b, _ := io.ReadAll(gr)\n'
            '    os.Open(string(b))\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    gr, err := gzip.NewReader(r.Body)\n'
            '    os.Open(err.Error())\n'
            '    _ = gr\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_connection_and_fs_root_sinks_flagged(self):
        # Dial, lookup and file-open sinks were known,
        # but a request-named database connection, SRV
        # or port resolution, address resolution, or
        # filesystem root audited clean. Each now
        # flags; fixed values, the same method on
        # another receiver and a clean reassignment
        # stay clean.
        for code, title in (
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    dsn := r.FormValue("dsn")\n'
                '    sql.Open("postgres", dsn)\n'
                '}',
                "Database connection string from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    sqlx.MustConnect(r.FormValue("d"), "fixed-dsn")\n'
                '}',
                "Database connection string from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    hst := r.FormValue("h")\n'
                '    net.LookupSRV("sip", "tcp", hst)\n'
                '}',
                "SSRF-prone dynamic network address",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    p := r.FormValue("p")\n'
                '    net.LookupPort("tcp", p)\n'
                '}',
                "SSRF-prone dynamic network address",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    a := r.FormValue("a")\n'
                '    net.ResolveTCPAddr("tcp", a)\n'
                '}',
                "SSRF-prone dynamic network address",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    hst := r.FormValue("h")\n'
                '    resolver.LookupSRV(ctx, "sip", "tcp", hst)\n'
                '}',
                "SSRF-prone dynamic network address",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    p := r.FormValue("p")\n'
                '    http.ServeFileFS(w, r, fsys, p)\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    p := r.FormValue("p")\n'
                '    os.DirFS(p)\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    p := r.FormValue("p")\n'
                '    fs.ReadFile(fsys, p)\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    tls.LoadX509KeyPair("cert.pem", r.FormValue("k"))\n'
                '}',
                "Path traversal from request input",
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(title, titles, code)
            self.assertEqual(titles.count(title), 1, code)
        for code in (
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    sql.Open("postgres", "fixed-dsn")\n'
            '    net.LookupSRV("sip", "tcp", "example.com")\n'
            '    net.LookupPort("tcp", "https")\n'
            '    net.ResolveTCPAddr("tcp", "127.0.0.1:80")\n'
            '    http.ServeFileFS(w, r, fsys, "index.html")\n'
            '    os.DirFS("/srv/www")\n'
            '    fs.ReadFile(fsys, "a.txt")\n'
            '    tls.LoadX509KeyPair("cert.pem", "key.pem")\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    p := r.FormValue("p")\n'
            '    store.Open(p, p)\n'
            '    cache.ReadFile(fsys, p)\n'
            '    dir.DirFS(p)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    p := r.FormValue("p")\n'
            '    p = "fixed"\n'
            '    sql.Open("postgres", p)\n'
            '    os.DirFS(p)\n'
            '    net.LookupSRV("sip", "tcp", p)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_request_field_sources_flagged(self):
        # Header and query reads tainted, but the
        # peer address, the URL authority and
        # userinfo, and the trailer values handed
        # back caller-supplied strings with no
        # taint. Each now flags at a sink; the same
        # field on another receiver and a clean
        # reassignment stay clean.
        for code in (
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    a := r.RemoteAddr\n'
            '    os.Open(a)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    os.Open(r.RemoteAddr)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    a := c.Request.RemoteAddr\n'
            '    os.Open(a)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    a := r.URL.Host\n'
            '    os.Open(a)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    a := r.URL.User.Username()\n'
            '    os.Open(a)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    a, ok := r.URL.User.Password()\n'
            '    os.Open(a)\n'
            '    _ = ok\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    a := r.Trailer.Get("X-Test")\n'
            '    os.Open(a)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    os.Open(r.Trailer.Get("X-Test"))\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    a := r.Trailer.Values("X-Test")\n'
            '    os.Open(a[0])\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    a := r.Trailer["X-Test"][0]\n'
            '    os.Open(a)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(
                "Path traversal from request input", titles, code
            )
            self.assertEqual(
                titles.count("Path traversal from request input"),
                1,
                code,
            )
        for code in (
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    a := cfg.RemoteAddr\n'
            '    b := cfg.URL.Host\n'
            '    os.Open(a)\n'
            '    os.Open(b)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    a := r.RemoteAddr\n'
            '    a = "fixed"\n'
            '    os.Open(a)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_system_target_sinks_flagged(self):
        # Exec, dial and file-open sinks were known,
        # but no sink knew a request-named process
        # to signal, executable to resolve, account
        # to look up, address to bind, or path to
        # resolve through its links. Each now
        # flags; fixed values, the same method on
        # another receiver, a non-target argument
        # and a clean reassignment stay clean.
        for code, title in (
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    n, _ := strconv.Atoi(r.FormValue("p"))\n'
                '    syscall.Kill(n, syscall.SIGKILL)\n'
                '}',
                "Request-controlled process signal",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    p := r.FormValue("p")\n'
                '    exec.LookPath(p)\n'
                '}',
                "Request-named executable lookup",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    user.Lookup(r.FormValue("p"))\n'
                '}',
                "Request-controlled account lookup",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    p := r.FormValue("p")\n'
                '    user.LookupGroupId(p)\n'
                '}',
                "Request-controlled account lookup",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    p := r.FormValue("p")\n'
                '    net.Listen("tcp", p)\n'
                '}',
                "Request-controlled listen address",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    p := r.FormValue("p")\n'
                '    tls.Listen("tcp", p, cfg)\n'
                '}',
                "Request-controlled listen address",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    p := r.FormValue("p")\n'
                '    net.ListenPacket("udp", p)\n'
                '}',
                "Request-controlled listen address",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) {\n'
                '    p := r.FormValue("p")\n'
                '    filepath.EvalSymlinks(p)\n'
                '}',
                "Path traversal from request input",
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(title, titles, code)
            self.assertEqual(titles.count(title), 1, code)
        for code in (
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    syscall.Kill(1234, syscall.SIGTERM)\n'
            '    exec.LookPath("git")\n'
            '    user.Lookup("root")\n'
            '    net.Listen("tcp", "127.0.0.1:0")\n'
            '    filepath.EvalSymlinks("/srv/www")\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    s, _ := strconv.Atoi(r.FormValue("s"))\n'
            '    syscall.Kill(1234, syscall.Signal(s))\n'
            '    nw := r.FormValue("n")\n'
            '    net.Listen(nw, "127.0.0.1:0")\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    p := r.FormValue("p")\n'
            '    proc.Kill(p)\n'
            '    store.Lookup(p)\n'
            '    cache.Listen("tcp", p)\n'
            '    dir.EvalSymlinks(p)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    p := r.FormValue("p")\n'
            '    p = "fixed"\n'
            '    exec.LookPath(p)\n'
            '    user.Lookup(p)\n'
            '    net.Listen("tcp", p)\n'
            '    filepath.EvalSymlinks(p)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_context_response_sinks_flagged(self):
        # The writer Header().Set spelling flagged,
        # but the context Header and SetCookie
        # shortcuts wrote the same response header
        # clean. Name, value, path and domain now
        # flag; fixed values, the same method on
        # another receiver, a request-chosen max-age
        # and a clean reassignment stay clean.
        for code in (
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    c.Header("X-Test", v)\n'
            '}',
            'func h(c *gin.Context) { '
            'c.Header("X-Test", c.Query("v")) }',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    c.Header(v, "x")\n'
            '}',
            'func h(ctx *gin.Context) {\n'
            '    v := ctx.Query("v")\n'
            '    ctx.Header("X-Test", v)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    c.SetCookie("sid", v, 3600, "/", "", true, true)\n'
            '}',
            'func h(c *gin.Context) { '
            'c.SetCookie("sid", c.Query("v"), 3600, "/", "", true, true) }',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    c.SetCookie(v, "x", 3600, "/", "", true, true)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    c.SetCookie("sid", "x", 3600, v, "", true, true)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    c.SetCookie("sid", "x", 3600, "/", v, true, true)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(
                "Response header injection from request input",
                titles,
                code,
            )
            self.assertEqual(
                titles.count(
                    "Response header injection from request input"
                ),
                1,
                code,
            )
        for code in (
            'func h(c *gin.Context) {\n'
            '    c.Header("X-Test", "fixed")\n'
            '    c.SetCookie("sid", "x", 3600, "/", "", true, true)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    store.Header("X-Test", v)\n'
            '    store.SetCookie("sid", v, 3600, "/", "", true, true)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    n, _ := strconv.Atoi(c.Query("n"))\n'
            '    c.SetCookie("sid", "x", n, "/", "", true, true)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    v = "fixed"\n'
            '    c.Header("X-Test", v)\n'
            '    c.SetCookie("sid", v, 3600, "/", "", true, true)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_find_process_sink_flagged(self):
        # Signalling a request-named pid flagged, but
        # looking the process up by that pid handed
        # back a controllable handle clean. It now
        # flags; a fixed pid, the same method on
        # another receiver and a clean reassignment
        # stay clean.
        for code in (
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    n, _ := strconv.Atoi(r.FormValue("p"))\n'
            '    proc, _ := os.FindProcess(n)\n'
            '    _ = proc\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    n, _ := strconv.Atoi(c.Query("p"))\n'
            '    os.FindProcess(n)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(
                "Request-controlled process lookup", titles, code
            )
            self.assertEqual(
                titles.count("Request-controlled process lookup"),
                1,
                code,
            )
        for code in (
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    os.FindProcess(1234)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    store.FindProcess(v)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    n, _ := strconv.Atoi(r.FormValue("p"))\n'
            '    n = 1234\n'
            '    os.FindProcess(n)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_request_line_and_credential_sources_flagged(self):
        # Query and header reads tainted, but the
        # request line itself (method, protocol,
        # transfer encoding, URL scheme and escaped
        # path), the credentials BasicAuth decodes
        # and the context client-IP getters reached
        # sinks clean. Each now taints; the same
        # field on another receiver, the BasicAuth
        # presence bool and a clean reassignment
        # stay clean.
        for code in (
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    user, _, _ := r.BasicAuth()\n'
            '    os.Open(user)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    _, pass, _ := r.BasicAuth()\n'
            '    os.Open(pass)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    _, pass, _ := c.Request.BasicAuth()\n'
            '    os.Open(pass)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) { '
            'os.Open(r.Method) }',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    m := r.Method\n'
            '    os.Open(m)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) { '
            'os.Open(r.Proto) }',
            'func h(w http.ResponseWriter, r *http.Request) { '
            'os.Open(r.TransferEncoding[0]) }',
            'func h(w http.ResponseWriter, r *http.Request) { '
            'os.Open(r.URL.Scheme) }',
            'func h(w http.ResponseWriter, r *http.Request) { '
            'os.Open(r.URL.EscapedPath()) }',
            'func h(c *gin.Context) { os.Open(c.ClientIP()) }',
            'func h(c *gin.Context) { os.Open(c.RemoteIP()) }',
            'func h(c *gin.Context) { os.Open(c.RealIP()) }',
            'func h(c *gin.Context) { os.Open(c.IP()) }',
            'func h(ctx *gin.Context) {\n'
            '    ip := ctx.ClientIP()\n'
            '    os.Open(ip)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(
                "Path traversal from request input", titles, code
            )
            self.assertEqual(
                titles.count("Path traversal from request input"),
                1,
                code,
            )
        for code in (
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    _, _, ok := r.BasicAuth()\n'
            '    os.Open(ok)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    user, pass, _ := store.BasicAuth()\n'
            '    os.Open(user)\n'
            '    os.Open(pass)\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) { '
            'os.Open(cfg.Method) }',
            'func h(c *gin.Context) { os.Open(store.ClientIP()) }',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    m := r.Method\n'
            '    m = "GET"\n'
            '    os.Open(m)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_syscall_and_unsetenv_sinks_flagged(self):
        # The os spellings flagged, but the syscall
        # twins acted on the same request-named
        # paths clean, and removing an environment
        # variable by a request-chosen name was
        # never flagged. Each now flags; fixed
        # values, the same method on another
        # receiver and a clean reassignment stay
        # clean.
        for code, title in (
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    syscall.Chmod(v, 0644)\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func h(c *gin.Context) { '
                'syscall.Chmod(c.Query("v"), 0644) }',
                "Path traversal from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    syscall.Open(v, 0, 0)\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    syscall.Stat(v, &st)\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    syscall.Link("/tmp/x", v)\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    syscall.Symlink(v, "/tmp/x")\n'
                '}',
                "Path traversal from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    syscall.Unlink(v)\n'
                '}',
                "File deletion or rename from request input",
            ),
            (
                'func h(w http.ResponseWriter, r *http.Request) { '
                'syscall.Unlink(r.FormValue("v")) }',
                "File deletion or rename from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    syscall.Rmdir(v)\n'
                '}',
                "File deletion or rename from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    syscall.Rename("/tmp/x", v)\n'
                '}',
                "File deletion or rename from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    syscall.Setenv("K", v)\n'
                '}',
                "Environment variable set from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    os.Unsetenv(v)\n'
                '}',
                "Environment variable removed from request input",
            ),
            (
                'func h(c *gin.Context) { '
                'os.Unsetenv(c.Query("v")) }',
                "Environment variable removed from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    syscall.Unsetenv(v)\n'
                '}',
                "Environment variable removed from request input",
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(title, titles, code)
            self.assertEqual(titles.count(title), 1, code)
        for code in (
            'func h(c *gin.Context) {\n'
            '    syscall.Chmod("/tmp/x", 0644)\n'
            '    syscall.Unlink("/tmp/x")\n'
            '    syscall.Setenv("K", "fixed")\n'
            '    os.Unsetenv("K")\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    store.Chmod(v, 0644)\n'
            '    store.Unlink(v)\n'
            '    store.Unsetenv(v)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    v = "fixed"\n'
            '    syscall.Chmod(v, 0644)\n'
            '    syscall.Unlink(v)\n'
            '    os.Unsetenv(v)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_service_dial_and_listen_sinks_flagged(self):
        # A raw net.Dial to a request-named address
        # flagged, but a service client dialled at
        # a request-named target and a one-call
        # server bound to a request-named address
        # audited clean. Each now flags; fixed
        # targets, the same method on another
        # receiver and a clean reassignment stay
        # clean.
        for code, title in (
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    conn, _ := grpc.Dial(v)\n'
                '    _ = conn\n'
                '}',
                "SSRF-prone dynamic network address",
            ),
            (
                'func h(c *gin.Context) { '
                'conn, _ := grpc.Dial(c.Query("v")); _ = conn }',
                "SSRF-prone dynamic network address",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    conn, _ := grpc.DialContext(ctx, v)\n'
                '    _ = conn\n'
                '}',
                "SSRF-prone dynamic network address",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    conn, _ := grpc.NewClient(v)\n'
                '    _ = conn\n'
                '}',
                "SSRF-prone dynamic network address",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    conn, _ := amqp.Dial(v)\n'
                '    _ = conn\n'
                '}',
                "SSRF-prone dynamic network address",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    conn, _ := amqp.DialConfig(v, cfg)\n'
                '    _ = conn\n'
                '}',
                "SSRF-prone dynamic network address",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    conn, _ := amqp.DialTLS(v, cfg)\n'
                '    _ = conn\n'
                '}',
                "SSRF-prone dynamic network address",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    cl, _ := smtp.Dial(v)\n'
                '    _ = cl\n'
                '}',
                "SSRF-prone dynamic network address",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    conn, _, _ := websocket.DefaultDialer.Dial(v, nil)\n'
                '    _ = conn\n'
                '}',
                "SSRF-prone dynamic network address",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    conn, _, _ := websocket.DefaultDialer.DialContext(ctx, v, nil)\n'
                '    _ = conn\n'
                '}',
                "SSRF-prone dynamic network address",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    http.ListenAndServe(v, nil)\n'
                '}',
                "Request-controlled listen address",
            ),
            (
                'func h(c *gin.Context) { '
                'http.ListenAndServe(c.Query("v"), nil) }',
                "Request-controlled listen address",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    http.ListenAndServeTLS(v, "c.pem", "k.pem", nil)\n'
                '}',
                "Request-controlled listen address",
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(title, titles, code)
        for code in (
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    conn, _ := grpc.Dial("localhost:50051", grpc.WithUserAgent(v))\n'
            '    _ = conn\n'
            '    http.ListenAndServe("127.0.0.1:8080", nil)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    conn, _ := store.Dial(v)\n'
            '    _ = conn\n'
            '    app.ListenAndServe(v)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    v = "localhost:50051"\n'
            '    conn, _ := grpc.Dial(v)\n'
            '    _ = conn\n'
            '    http.ListenAndServe(v, nil)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_template_name_sinks_flagged(self):
        # Parsing a template from request data
        # flagged, but letting request data choose
        # which template renders audited clean.
        # The context HTML name and the
        # ExecuteTemplate name now flag; a fixed
        # name with request data as render data,
        # the same method on another receiver and
        # a clean reassignment stay clean.
        for code in (
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    c.HTML(200, v, nil)\n'
            '}',
            'func h(c *gin.Context) { c.HTML(200, c.Query("v"), nil) }',
            'func h(ctx *gin.Context) {\n'
            '    v := ctx.Query("v")\n'
            '    ctx.HTML(200, v, nil)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    tmpl.ExecuteTemplate(w, v, nil)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    t := template.New("x")\n'
            '    t.ExecuteTemplate(w, v, nil)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Template name from request input", titles, code)
        for code in (
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    c.HTML(200, "index.html", v)\n'
            '    tmpl.ExecuteTemplate(w, "index.html", v)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    page.HTML(200, v, nil)\n'
            '    store.ExecuteTemplate(w, v, nil)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    v = "index.html"\n'
            '    c.HTML(200, v, nil)\n'
            '    tmpl.ExecuteTemplate(w, v, nil)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_zip_entry_range_source_flagged(self):
        # A tar header name tainted, but ranging a
        # zip reader's File slice bound each
        # caller-packed entry with no taint, so the
        # entry name reached a file sink clean. The
        # entry now taints when the reader is built
        # over request bytes or a request-named
        # archive; a reader over fixed input,
        # another value's File slice, the range
        # index and a clean reassignment stay clean.
        for code in (
            'func h(c *gin.Context) {\n'
            '    data := c.GetRawData()\n'
            '    zr, _ := zip.NewReader(bytes.NewReader(data), 10)\n'
            '    for _, f := range zr.File { os.Open(f.Name) }\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    data := c.GetRawData()\n'
            '    zr, _ := zip.NewReader(bytes.NewReader(data), 10)\n'
            '    for _, f := range zr.File {\n'
            '        os.Open(filepath.Join("/tmp", f.Name))\n'
            '    }\n'
            '}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    data, _ := io.ReadAll(r.Body)\n'
            '    zr, _ := zip.NewReader(bytes.NewReader(data), 10)\n'
            '    for i, f := range zr.File {\n'
            '        _ = i\n'
            '        os.Create(f.Name)\n'
            '    }\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    p := c.Query("p")\n'
            '    rc, _ := zip.OpenReader(p)\n'
            '    for _, f := range rc.File {\n'
            '        os.Open(f.Name)\n'
            '    }\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(
                "Path traversal from request input", titles, code
            )
        for code in (
            'func h() {\n'
            '    zr, _ := zip.NewReader(bytes.NewReader([]byte("x")), 1)\n'
            '    for _, f := range zr.File { os.Open(f.Name) }\n'
            '    rc, _ := zip.OpenReader("/srv/a.zip")\n'
            '    for _, f := range rc.File { os.Open(f.Name) }\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    data := c.GetRawData()\n'
            '    zr, _ := zip.NewReader(bytes.NewReader(data), 10)\n'
            '    for _, f := range other.File { os.Open(f.Name) }\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    data := c.GetRawData()\n'
            '    zr, _ := zip.NewReader(bytes.NewReader(data), 10)\n'
            '    zr, _ = zip.NewReader(bytes.NewReader([]byte("x")), 1)\n'
            '    for _, f := range zr.File { os.Open(f.Name) }\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    data := c.GetRawData()\n'
            '    zr, _ := zip.NewReader(bytes.NewReader(data), 10)\n'
            '    for i, f := range zr.File {\n'
            '        os.Open(strconv.Itoa(i))\n'
            '        _ = f\n'
            '    }\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_connection_target_sinks_flagged(self):
        # Opening a database by a request-named
        # connection string flagged, but the wrapper
        # spellings — a dialector constructor, a
        # document-store options chain and a cache
        # client target — connected wherever the
        # caller named with no finding. Each now
        # flags; a fixed target with request data
        # as a password, the same method on another
        # receiver and a clean reassignment stay
        # clean.
        for code in (
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    gorm.Open(postgres.Open(v), &gorm.Config{})\n'
            '}',
            'func h(c *gin.Context) { '
            'gorm.Open(mysql.Open(c.Query("v"))) }',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    gorm.Open(sqlite.Open(v))\n'
            '    gorm.Open(sqlserver.Open(v))\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    mongo.Connect(ctx, options.Client().ApplyURI(v))\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    mongo.Connect(ctx, '
            'options.Client().SetHosts([]string{v}))\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    redis.ParseURL(v)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    redis.NewClient(&redis.Options{Addr: v})\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    redis.NewClusterClient('
            '&redis.ClusterOptions{Addrs: []string{v}})\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    redis.NewFailoverClient('
            '&redis.FailoverOptions{MasterName: v, '
            'SentinelAddrs: []string{"a:26379"}})\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(
                "Database connection string from request input",
                titles,
                code,
            )
        for code in (
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    redis.NewClient(&redis.Options{'
            'Addr: "localhost:6379", Password: v})\n'
            '    gorm.Open(postgres.Open("fixed"))\n'
            '    mongo.Connect(ctx, '
            'options.Client().ApplyURI("mongodb://localhost"))\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    other.Open(v)\n'
            '    store.ApplyURI(v)\n'
            '    cache.ParseURL(v)\n'
            '    cache.NewClient(&cache.Options{Addr: v})\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    v = "fixed"\n'
            '    gorm.Open(postgres.Open(v))\n'
            '    redis.ParseURL(v)\n'
            '    redis.NewClient(&redis.Options{Addr: v})\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_alternate_http_client_url_sinks_flagged(self):
        # http.Get flagged a request-named URL, but
        # the alternate clients fetched wherever the
        # caller named with no finding: the fast
        # client's package, client-value and
        # request-URI spellings, and the fluent
        # client's chained, client-value,
        # request-value and base-URL spellings.
        # Each now flags; a fixed URL with request
        # data as the body, the same method on
        # another receiver and a clean reassignment
        # stay clean.
        for code in (
            'func h(c *gin.Context) { '
            'v := c.Query("v"); fasthttp.Get(nil, v) }',
            'func h(c *gin.Context) { '
            'fasthttp.Post(nil, c.Query("v"), nil) }',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    req := fasthttp.AcquireRequest()\n'
            '    req.SetRequestURI(v)\n'
            '    fasthttp.Do(req, resp)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    cl := &fasthttp.Client{}\n'
            '    cl.Get(nil, v)\n'
            '}',
            'func h(c *gin.Context) { '
            'v := c.Query("v"); resty.New().R().Get(v) }',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    cl := resty.New()\n'
            '    cl.R().Post(v)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    req := resty.New().R()\n'
            '    req.Get(v)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    cl := resty.New()\n'
            '    req := cl.R()\n'
            '    req.Execute("GET", v)\n'
            '}',
            'func h(c *gin.Context) { '
            'v := c.Query("v"); resty.New().SetBaseURL(v) }',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    cl := resty.New()\n'
            '    cl.SetBaseURL(v)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("SSRF-prone dynamic URL", titles, code)
            self.assertEqual(
                titles.count("SSRF-prone dynamic URL"), 1, code
            )
        for code in (
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    fasthttp.Post(nil, "https://example.com", v)\n'
            '    resty.New().R().SetBody(v)'
            '.Post("https://example.com")\n'
            '    resty.New().SetBaseURL("https://example.com")\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    other.Get(nil, v)\n'
            '    other.SetRequestURI(v)\n'
            '    other.R().Get(v)\n'
            '    other.SetBaseURL(v)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    v = "https://example.com"\n'
            '    fasthttp.Get(nil, v)\n'
            '    resty.New().R().Get(v)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    cl := resty.New()\n'
            '    cl = other.New()\n'
            '    cl.R().Get(v)\n'
            '    req := fasthttp.AcquireRequest()\n'
            '    req = other.AcquireRequest()\n'
            '    req.SetRequestURI(v)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_cache_options_variable_flagged(self):
        # A cache client built with an inline
        # options literal flagged, but the same
        # literal held in a variable before client
        # construction audited clean. The variable
        # (and its alias, and a target field
        # assigned after construction) now flags;
        # a fixed target with request data as a
        # password, another options type and a
        # clean reassignment stay clean.
        for code in (
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &redis.Options{Addr: v}\n'
            '    redis.NewClient(opts)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := redis.Options{Addr: v}\n'
            '    redis.NewClient(&opts)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &redis.ClusterOptions{'
            'Addrs: []string{v}}\n'
            '    redis.NewClusterClient(opts)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &redis.Options{}\n'
            '    opts.Addr = v\n'
            '    redis.NewClient(opts)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &redis.Options{Addr: v}\n'
            '    o2 := opts\n'
            '    redis.NewClient(o2)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(
                "Database connection string from request input",
                titles,
                code,
            )
            self.assertEqual(
                titles.count(
                    "Database connection string from request input"
                ),
                1,
                code,
            )
        for code in (
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &redis.Options{'
            'Addr: "localhost:6379", Password: v}\n'
            '    redis.NewClient(opts)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &cache.Options{Addr: v}\n'
            '    redis.NewClient(opts)\n'
            '    redis.NewClient(&redis.Options{'
            'Addr: "localhost:6379"})\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &redis.Options{Addr: v}\n'
            '    opts = &redis.Options{Addr: "localhost:6379"}\n'
            '    redis.NewClient(opts)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_multiline_cache_options_flagged(self):
        # A cache options literal on one line
        # flagged, but the same literal spanning
        # lines — opening brace on the assignment
        # or client line, target field on a later
        # line — audited clean. Inline, variable
        # and cluster spellings now flag; a fixed
        # target with request data as a password,
        # another options type, a nested literal
        # field and a clean reassignment stay clean.
        for code in (
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    redis.NewClient(&redis.Options{\n'
            '        Addr: v,\n'
            '    })\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &redis.Options{\n'
            '        Addr: v,\n'
            '    }\n'
            '    redis.NewClient(opts)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &redis.ClusterOptions{\n'
            '        Addrs: []string{v},\n'
            '    }\n'
            '    redis.NewClusterClient(opts)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(
                titles.count(
                    "Database connection string from request input"
                ),
                1,
                code,
            )
        for code in (
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &redis.Options{\n'
            '        Addr: "localhost:6379",\n'
            '        Password: v,\n'
            '    }\n'
            '    redis.NewClient(opts)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &cache.Options{\n'
            '        Addr: v,\n'
            '    }\n'
            '    redis.NewClient(opts)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &redis.Options{\n'
            '        Addr: v,\n'
            '    }\n'
            '    opts = &redis.Options{Addr: "localhost:6379"}\n'
            '    redis.NewClient(opts)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_chained_setters_nested_calls_flagged(self):
        # A chained setter before the target call
        # audited clean when its argument was a
        # nested call, and a setter chained on a
        # remembered request value or before a
        # document-store target was not tracked at
        # all. Each spelling now flags; a fixed
        # target with request data riding in the
        # setter and another receiver stay clean.
        for code, title in (
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    resty.New().SetHeader("X", '
                'fmt.Sprintf("%s", "a")).R().Get(v)\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    cl := resty.New()\n'
                '    cl.R().SetHeader("X", '
                'strings.TrimSpace("a")).Get(v)\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    req := resty.New().R()\n'
                '    req.SetHeader("X", '
                'fmt.Sprintf("%s", "a")).Get(v)\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    cl := resty.New()\n'
                '    cl.SetHeader("X", '
                'fmt.Sprintf("%s", "a")).SetBaseURL(v)\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    options.Client().SetAuthSource("admin")'
                '.ApplyURI(v)\n'
                '}',
                "Database connection string from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    options.Client().SetAuthSource("admin")'
                '.SetHosts([]string{v})\n'
                '}',
                "Database connection string from request input",
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles.count(title), 1, code)
        for code in (
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    resty.New().SetHeader("X", v).R()'
            '.Get("https://example.com")\n'
            '    options.Client().SetAuthSource(v)'
            '.ApplyURI("mongodb://localhost")\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    other.New().SetHeader("X", '
            'fmt.Sprintf("%s", "a")).R().Get(v)\n'
            '    other.Client().SetAuthSource("a").ApplyURI(v)\n'
            '    req := other.New().R()\n'
            '    req.SetHeader("X", "a").Get(v)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_chain_split_across_lines_flagged(self):
        # A chained call on one line flagged, but
        # the same chain split across lines (trailing
        # or leading dot) audited clean fragment by
        # fragment. Each spelling now flags; a fixed
        # target, another receiver and a clean
        # reassignment stay clean.
        for code, title in (
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    resty.New().\n'
                '        R().\n'
                '        Get(v)\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    cl := resty.New()\n'
                '    cl.R().\n'
                '        SetHeader("X", "a").\n'
                '        Get(v)\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    req := resty.New().R()\n'
                '    req.\n'
                '        Get(v)\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    cl := resty.New()\n'
                '    cl.\n'
                '        SetBaseURL(v)\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    resty.New()\n'
                '        .R()\n'
                '        .Get(v)\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    options.Client().\n'
                '        SetAuthSource("admin").\n'
                '        ApplyURI(v)\n'
                '}',
                "Database connection string from request input",
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles.count(title), 1, code)
        for code in (
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    resty.New().\n'
            '        R().\n'
            '        Get("https://example.com")\n'
            '    options.Client().\n'
            '        ApplyURI("mongodb://localhost")\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    other.\n'
            '        R().\n'
            '        Get(v)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    v = "https://example.com"\n'
            '    resty.New().\n'
            '        R().\n'
            '        Get(v)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_slice_target_field_split_flagged(self):
        # A slice-valued cache target field on one
        # line flagged, but Addrs: []string{ with
        # the value on the next line audited clean.
        # Variable, inline, sentinel, same-line-open
        # and field-assignment spellings now flag; a
        # fixed slice with request data as a
        # password, a nested literal field, another
        # options type and a clean reassignment stay
        # clean.
        for code in (
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &redis.ClusterOptions{\n'
            '        Addrs: []string{\n'
            '            v,\n'
            '        },\n'
            '    }\n'
            '    redis.NewClusterClient(opts)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    redis.NewClusterClient('
            '&redis.ClusterOptions{\n'
            '        Addrs: []string{\n'
            '            v,\n'
            '        },\n'
            '    })\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &redis.FailoverOptions{\n'
            '        SentinelAddrs: []string{\n'
            '            v,\n'
            '        },\n'
            '    }\n'
            '    redis.NewFailoverClient(opts)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &redis.ClusterOptions{'
            'Addrs: []string{\n'
            '        v,\n'
            '    }}\n'
            '    redis.NewClusterClient(opts)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &redis.ClusterOptions{}\n'
            '    opts.Addrs = []string{\n'
            '        v,\n'
            '    }\n'
            '    redis.NewClusterClient(opts)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(
                titles.count(
                    "Database connection string from request input"
                ),
                1,
                code,
            )
        for code in (
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &redis.ClusterOptions{\n'
            '        Addrs: []string{\n'
            '            "localhost:6379",\n'
            '        },\n'
            '        Password: v,\n'
            '    }\n'
            '    redis.NewClusterClient(opts)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &redis.Options{\n'
            '        TLSConfig: &tls.Config{\n'
            '            ServerName: v,\n'
            '        },\n'
            '        Addr: "localhost:6379",\n'
            '    }\n'
            '    redis.NewClient(opts)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &cache.ClusterOptions{\n'
            '        Addrs: []string{\n'
            '            v,\n'
            '        },\n'
            '    }\n'
            '    redis.NewClusterClient(opts)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &redis.ClusterOptions{\n'
            '        Addrs: []string{\n'
            '            v,\n'
            '        },\n'
            '    }\n'
            '    opts = &redis.ClusterOptions{'
            'Addrs: []string{"localhost:6379"}}\n'
            '    redis.NewClusterClient(opts)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_sql_clause_builder_sinks_flagged(self):
        # Query-execution sinks were known, but the
        # clause-builder spellings that splice their
        # first argument into the statement audited
        # clean. Each now flags; a fixed clause with
        # the request value bound after it, the same
        # method on another receiver and a clean
        # reassignment stay clean.
        for code in (
            'func h(c *gin.Context) {\n'
            '    q := c.Query("q")\n'
            '    db.Where(q)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    db.Order(c.Query("q"))\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    db.Group(c.Query("q"))\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    db.Having(c.Query("q"))\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    db.Joins(c.Query("q"))\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    db.Table(c.Query("q"))\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    db.Select(c.Query("q"))\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    db.Or(c.Query("q"))\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    tx.Not(c.Query("q"))\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(
                "SQL injection from request input", titles, code
            )
            self.assertEqual(
                titles.count("SQL injection from request input"),
                1,
                code,
            )
        for code in (
            'func h(c *gin.Context) {\n'
            '    q := c.Query("q")\n'
            '    db.Where("x = ?", q)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    q := c.Query("q")\n'
            '    store.Where(q)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    q := c.Query("q")\n'
            '    q = "x = 1"\n'
            '    db.Where(q)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    db.Order("created_at")\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_chain_comment_after_dot_flagged(self):
        # A chain split at a bare dot flagged, but a
        # trailing comment after the dot (or before a
        # leading dot, or on its own line between
        # fragments) broke the join and the chain
        # audited clean. Each spelling now flags; a
        # fixed target, another receiver and a clean
        # reassignment stay clean.
        for code, title in (
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    resty.New(). // client\n'
                '        R(). // request\n'
                '        Get(v)\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    resty.New(). /* client */\n'
                '        R().Get(v)\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    resty.New() // client\n'
                '        .R().Get(v)\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    resty.New().\n'
                '        // fetch it\n'
                '        R().Get(v)\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    options.Client(). // store\n'
                '        ApplyURI(v)\n'
                '}',
                "Database connection string from request input",
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles.count(title), 1, code)
        for code in (
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    resty.New(). // Get(v)\n'
            '        R().Get("https://example.com")\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    other. // client\n'
            '        R().Get(v)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    v = "https://example.com"\n'
            '    resty.New(). // client\n'
            '        R().Get(v)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_call_arguments_split_flagged(self):
        # A call on one line flagged, but arguments
        # split across lines (after the open
        # parenthesis or an argument comma) audited
        # clean fragment by fragment. Each spelling
        # now flags; a fixed target, another
        # receiver, a clean reassignment and a fixed
        # cache target with a request password stay
        # clean.
        for code, title in (
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    http.Get(\n'
                '        v)\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    resty.New().R().Get(\n'
                '        v,\n'
                '    )\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    resty.New().SetHeader("X",\n'
                '        "a").R().Get(v)\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    options.Client().ApplyURI(\n'
                '        v)\n'
                '}',
                "Database connection string from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    opts := &redis.Options{Addr: v}\n'
                '    redis.NewClient(\n'
                '        opts)\n'
                '}',
                "Database connection string from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    exec.Command(\n'
                '        v)\n'
                '}',
                "Command execution from request input",
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles.count(title), 1, code)
        for code in (
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    resty.New().R().Get(\n'
            '        "https://example.com")\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    other.Get(\n'
            '        v)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    v = "https://example.com"\n'
            '    resty.New().R().Get(\n'
            '        v)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &redis.Options{'
            'Addr: "localhost:6379", Password: v}\n'
            '    redis.NewClient(\n'
            '        opts)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)
        titles = [
            f.title
            for f in audit_source(
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    http.Get(\n'
                '        "https://example.com")\n'
                '}'
            )
        ]
        self.assertNotIn("SSRF-prone dynamic URL", titles)

    def test_source_go_multiline_block_comment_chain_flagged(self):
        # A same-line comment after a chain dot was
        # stripped, but a block comment spanning lines
        # between fragments broke the join and the
        # chain audited clean — while a sink written
        # inside such a comment flagged. Block state
        # is now carried across lines (raw-string
        # markers stay literal), so each spelling
        # flags; a fixed target, another receiver, a
        # clean reassignment and a commented-out sink
        # stay clean.
        for code, title in (
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    resty.New(). /* client\n'
                '        still */\n'
                '        R().Get(v)\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    resty.New() /* client\n'
                '        still */ .R().Get(v)\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    resty.New().\n'
                '        /* fetch\n'
                '           it */\n'
                '        R().Get(v)\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    options.Client(). /* store\n'
                '        x */ ApplyURI(v)\n'
                '}',
                "Database connection string from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    s := `/* not a comment\n'
                '        still a string */`\n'
                '    _ = s\n'
                '    resty.New().R().Get(v)\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles.count(title), 1, code)
        for code in (
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    resty.New(). /* Get(v)\n'
            '        x */ R().Get("https://example.com")\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    other. /* client\n'
            '        x */ R().Get(v)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    v = "https://example.com"\n'
            '    resty.New(). /* client\n'
            '        x */ R().Get(v)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    /* resty.New().R().Get(v)\n'
            '       still a comment */\n'
            '    _ = v\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_operator_split_assignment_flagged(self):
        # An assignment or concatenation on one line
        # flagged, but splitting after the operator
        # (u := / v, u := "https://" + / v) audited
        # clean fragment by fragment. Each spelling
        # now joins and flags; a fixed target, another
        # receiver, a clean reassignment and a fixed
        # cache target with a request password stay
        # clean.
        for code, title in (
            (
                'func h(c *gin.Context) {\n'
                '    u :=\n'
                '        c.Query("u")\n'
                '    resty.New().R().Get(u)\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    u := "https://" +\n'
                '        v\n'
                '    resty.New().R().Get(u)\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    u := "https://"\n'
                '    u +=\n'
                '        v\n'
                '    resty.New().R().Get(u)\n'
                '}',
                "SSRF-prone dynamic URL",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    opts := &redis.Options{Addr: "x" +\n'
                '        v}\n'
                '    redis.NewClient(opts)\n'
                '}',
                "Database connection string from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    opts := &redis.Options{}\n'
                '    opts.Addr =\n'
                '        v\n'
                '    redis.NewClient(opts)\n'
                '}',
                "Database connection string from request input",
            ),
            (
                'func h(c *gin.Context) {\n'
                '    v := c.Query("v")\n'
                '    exec.Command("sh" +\n'
                '        v)\n'
                '}',
                "Command execution from request input",
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles.count(title), 1, code)
        for code in (
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    resty.New().R().Get("https://" +\n'
            '        "example.com")\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    other.Get("https://" +\n'
            '        v)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    u := "https://" +\n'
            '        v\n'
            '    u = "https://example.com"\n'
            '    resty.New().R().Get(u)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &redis.Options{'
            'Addr: "localhost:6379" +\n'
            '        "", Password: v}\n'
            '    redis.NewClient(opts)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_alternate_client_concatenated_url_flagged(self):
        # A plain request value in a base-URL setter
        # flagged, but a concatenated or formatted
        # one audited clean: the https-build
        # stand-down meant for call sites a pattern
        # already owns was also applied to the
        # alternate clients, which no call-site
        # pattern covers. Each spelling now flags;
        # a fixed target, another receiver and a
        # clean reassignment stay clean.
        for code in (
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    resty.New().SetBaseURL("https://" + v)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    cl := resty.New()\n'
            '    cl.SetBaseURL("https://" + v)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    resty.New().SetHostURL("https://" + v)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    resty.New().SetBaseURL('
            '"https://" + c.Query("v"))\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    resty.New().SetBaseURL('
            'fmt.Sprintf("https://%s", v))\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    resty.New().R().Get("https://" + v)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    fasthttp.Get(nil, '
            'fmt.Sprintf("https://%s", v))\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(
                titles.count("SSRF-prone dynamic URL"), 1, code
            )
        for code in (
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    resty.New().SetBaseURL('
            '"https://" + "example.com")\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    other.SetBaseURL("https://" + v)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    v = "example.com"\n'
            '    resty.New().SetBaseURL("https://" + v)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_sql_title_not_borrowed_by_next_call(self):
        # The SQL pattern's optional leading argument
        # could cross a closing parenthesis, borrowing
        # the comma and concatenated string of the
        # next call: a fast-client URL built from a
        # request value drew a spurious SQL title
        # beside the correct SSRF finding. Each
        # two-argument spelling now reports only its
        # own finding, while real string-built SQL —
        # including a leading connection argument and
        # a nested connection getter — still flags.
        for code in (
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    fasthttp.Get(nil, "https://" + v)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    fasthttp.Post(nil, "https://" + v, nil)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    http.NewRequest("GET", "https://" + v, nil)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.PostForm("v")\n'
            '    db.Query("SELECT * FROM t")\n'
            '    fasthttp.Get(nil, "https://" + v)\n'
            '}',
            'func h(c *gin.Context) { v := c.Query("v"); '
            'fasthttp.Get(nil, "https://" + v) }',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(
                titles, ["SSRF-prone dynamic URL"], code
            )
        for code in (
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    req.Header.Set("X-T", "p" + v)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    fasthttp.Get(nil, "https://" + "example.com")\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)
        for code in (
            'db.Query("WHERE x=" + v)',
            'db.Query(ctx, "WHERE x=" + v)',
            'mysqli_query($conn, "WHERE id=" . $id)',
            'mysqli_query(getConn(), '
            'sprintf("SELECT * FROM t WHERE id=%s", $id))',
            'cursor.execute(getConn(), "WHERE id=" + uid)',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("SQL string formatting", titles, code)

    def test_source_gin_query_key_not_sql_formatting(self):
        # A handler context's Query / GetQuery /
        # DefaultQuery reads a request key, so a
        # built key drew the SQL title by method-name
        # collision. Each context spelling now stays
        # clean, while a database receiver's query
        # and a cursor's execute keep flagging.
        for code in (
            'func h(c *gin.Context) { '
            'v := c.Query("pre" + k); _ = v }',
            'func h(ctx *gin.Context) { '
            'v, _ := ctx.GetQuery("pre" + k); _ = v }',
            'func h(c *gin.Context) { '
            'v := c.DefaultQuery("pre" + k, "x"); _ = v }',
            'func h(ginCtx *gin.Context) { '
            'v := ginCtx.Query("pre" % k); _ = v }',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)
        for code in (
            'db.Query("WHERE x=" + v)',
            'db.query("WHERE x=" + v)',
            'c.execute("SELECT * FROM t WHERE id=" + uid)',
            'ctx.execute("WHERE id=" + uid)',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("SQL string formatting", titles, code)

    def test_source_go_http_client_arbitrary_variable_flagged(self):
        # A standard client held in an arbitrary
        # variable fetched a request-named URL clean:
        # only http / client / *Client receivers were
        # known. The value is now remembered from its
        # constructor (aliases, typed declarations and
        # an inline literal included), so each spelling
        # flags; another receiver, a fixed target and
        # clean reassignments stay clean.
        head = (
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    v := r.FormValue("u")\n'
        )
        for body in (
            '    cl := &http.Client{}\n    cl.Get(v)\n}',
            '    cl := http.Client{Timeout: time.Second}\n'
            '    cl.Post(v, "text/plain", nil)\n}',
            '    cl := &http.Client{}\n    c2 := cl\n'
            '    c2.Head(v)\n}',
            '    cl := &http.Client{}\n'
            '    cl.Get("https://" + v)\n}',
            '    cl := &http.Client{}\n'
            '    cl.Get(fmt.Sprintf("https://%s", v))\n}',
            '    cl := &http.Client{}\n    cl.PostForm(v, nil)\n}',
            '    cl := new(http.Client)\n    cl.Get(v)\n}',
            '    cl := http.DefaultClient\n    cl.Get(v)\n}',
            '    (&http.Client{}).Get(v)\n}',
            '    var cl http.Client\n    cl.Get(v)\n}',
            '    var cl *http.Client = &http.Client{}\n'
            '    cl.Get(v)\n}',
            '    cl := &http.Client{\n'
            '        Timeout: time.Second,\n    }\n'
            '    cl.Get(v)\n}',
        ):
            titles = [f.title for f in audit_source(head + body)]
            self.assertEqual(titles, ["SSRF-prone dynamic URL"], body)
        inline = (
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    cl := &http.Client{}\n'
            '    cl.Get(r.FormValue("u"))\n}'
        )
        self.assertEqual(
            [f.title for f in audit_source(inline)],
            ["SSRF-prone dynamic URL"],
        )
        for body in (
            '    cl := &other.Client{}\n    cl.Get(v)\n}',
            '    cl := &http.Client{}\n    cl = other\n'
            '    cl.Get(v)\n}',
            '    cl := &http.Client{}\n'
            '    v = "https://example.com"\n    cl.Get(v)\n}',
        ):
            titles = [f.title for f in audit_source(head + body)]
            self.assertEqual(titles, [], body)
        fixed = (
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    cl := &http.Client{}\n'
            '    cl.Get("https://example.com")\n}'
        )
        self.assertEqual([f.title for f in audit_source(fixed)], [])

    def test_source_go_dialer_resolver_arbitrary_variable_flagged(self):
        # A dialer or resolver held in an arbitrary
        # variable dialled or resolved a request-named
        # address clean: only dialer / resolver
        # receivers were known. Each value is now
        # remembered from its constructor (aliases,
        # typed declarations and inline literals
        # included); another receiver, a fixed target,
        # a request value as the network name and a
        # clean reassignment stay clean.
        head = (
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
        )
        for body in (
            '    d := &net.Dialer{}\n    d.Dial("tcp", a)\n}',
            '    d := net.Dialer{Timeout: time.Second}\n'
            '    d.Dial("tcp", a)\n}',
            '    d := &net.Dialer{}\n'
            '    d.DialContext(ctx, "tcp", a)\n}',
            '    d := &net.Dialer{}\n    e := d\n'
            '    e.Dial("tcp", a)\n}',
            '    d := new(net.Dialer)\n    d.Dial("tcp", a)\n}',
            '    (&net.Dialer{}).Dial("tcp", a)\n}',
            '    var d net.Dialer\n    d.Dial("tcp", a)\n}',
            '    rs := &net.Resolver{}\n'
            '    rs.LookupHost(ctx, a)\n}',
            '    rs := &net.Resolver{}\n    q := rs\n'
            '    q.LookupIPAddr(ctx, a)\n}',
            '    rs := &net.Resolver{}\n'
            '    rs.LookupSRV(ctx, "sip", "tcp", a)\n}',
            '    rs := &net.Resolver{}\n'
            '    rs.LookupPort(ctx, "tcp", a)\n}',
            '    rs := net.DefaultResolver\n'
            '    rs.LookupHost(ctx, a)\n}',
            '    (&net.Resolver{}).LookupHost(ctx, a)\n}',
        ):
            titles = [f.title for f in audit_source(head + body)]
            self.assertEqual(
                titles,
                ["SSRF-prone dynamic network address"],
                body,
            )
        for body in (
            '    d := &other.Dialer{}\n    d.Dial("tcp", a)\n}',
            '    d := &net.Dialer{}\n'
            '    d.Dial(a, "example.com:80")\n}',
            '    d := &net.Dialer{}\n    d = other\n'
            '    d.Dial("tcp", a)\n}',
            '    rs := &other.Resolver{}\n'
            '    rs.LookupHost(ctx, a)\n}',
        ):
            titles = [f.title for f in audit_source(head + body)]
            self.assertEqual(titles, [], body)
        for code in (
            'func h(c *gin.Context) {\n'
            '    d := &net.Dialer{}\n'
            '    d.Dial("tcp", "example.com:80")\n}',
            'func h(c *gin.Context) {\n'
            '    rs := &net.Resolver{}\n'
            '    rs.LookupHost(ctx, "example.com")\n}',
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)], [], code
            )

    def test_source_go_network_value_in_struct_field_flagged(self):
        # A client, dialer or resolver held in a struct
        # field under an arbitrary field name fetched,
        # dialled or resolved a request-named target
        # clean: only known receiver names were sinks.
        # The field path is now remembered from its
        # assignment, composite literal (multi-line and
        # nested included), constructor return or typed
        # declaration, so each spelling flags; another
        # receiver, another package, a fixed target, a
        # request value as the network name and a clean
        # field reassignment stay clean.
        head = (
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    v := r.FormValue("u")\n'
        )
        for body in (
            '    s.fetch = &http.Client{}\n    s.fetch.Get(v)\n}',
            '    s := &Server{fetch: &http.Client{}}\n'
            '    s.fetch.Get(v)\n}',
            '    s := &Server{\n'
            '        fetch: &http.Client{},\n    }\n'
            '    s.fetch.Post(v, "text/plain", nil)\n}',
            '    s := &Server{\n'
            '        fetch: &http.Client{\n'
            '            Timeout: time.Second,\n        },\n    }\n'
            '    s.fetch.Get(v)\n}',
            '    s.fetch = new(http.Client)\n    s.fetch.Get(v)\n}',
            '    s.fetch = http.DefaultClient\n'
            '    s.fetch.Head(v)\n}',
            '    cl := &http.Client{}\n    s.fetch = cl\n'
            '    s.fetch.Get(v)\n}',
            '    s.fetch = &http.Client{}\n    cl := s.fetch\n'
            '    cl.Get(v)\n}',
            '    s.fetch = &http.Client{}\n'
            '    s.fetch.Get("https://" + v)\n}',
            '    s.fetch = &http.Client{}\n'
            '    s.fetch.Get(r.FormValue("u"))\n}',
            '    s.cfg.fetch = &http.Client{}\n'
            '    s.cfg.fetch.Get(v)\n}',
            '    s := &Server{cfg: Config{fetch: &http.Client{}}}\n'
            '    s.cfg.fetch.Get(v)\n}',
            '    s := &Server{\n        cfg: &Config{\n'
            '            fetch: &http.Client{},\n        },\n    }\n'
            '    s.cfg.fetch.Get(v)\n}',
        ):
            titles = [f.title for f in audit_source(head + body)]
            self.assertEqual(titles, ["SSRF-prone dynamic URL"], body)
        for code in (
            'func NewServer() *Server {\n'
            '    return &Server{fetch: &http.Client{}}\n}\n'
            'func (s *Server) h(w http.ResponseWriter, '
            'r *http.Request) {\n'
            '    v := r.FormValue("u")\n    s.fetch.Get(v)\n}',
            'func NewServer() *Server {\n'
            '    srv := &Server{fetch: &http.Client{}}\n'
            '    return srv\n}\n'
            'func (s *Server) h(w http.ResponseWriter, '
            'r *http.Request) {\n'
            '    v := r.FormValue("u")\n    s.fetch.Get(v)\n}',
            'type Server struct {\n    fetch *http.Client\n}\n'
            'func (s *Server) h(w http.ResponseWriter, '
            'r *http.Request) {\n'
            '    v := r.FormValue("u")\n    s.fetch.Get(v)\n}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, ["SSRF-prone dynamic URL"], code)
        net_head = 'func h(c *gin.Context) {\n    a := c.Query("a")\n'
        for body in (
            '    s.d = &net.Dialer{}\n    s.d.Dial("tcp", a)\n}',
            '    s := &Server{d: &net.Dialer{}}\n'
            '    s.d.DialContext(ctx, "tcp", a)\n}',
            '    s.rs = &net.Resolver{}\n'
            '    s.rs.LookupHost(ctx, a)\n}',
            '    s := &Server{rs: net.DefaultResolver}\n'
            '    s.rs.LookupSRV(ctx, "sip", "tcp", a)\n}',
        ):
            titles = [f.title for f in audit_source(net_head + body)]
            self.assertEqual(
                titles,
                ["SSRF-prone dynamic network address"],
                body,
            )
        for body in (
            '    s.fetch = &http.Client{}\n    t.fetch.Get(v)\n}',
            '    s.fetch = &other.Client{}\n    s.fetch.Get(v)\n}',
            '    s.fetch = &http.Client{}\n    s.fetch = other\n'
            '    s.fetch.Get(v)\n}',
        ):
            titles = [f.title for f in audit_source(head + body)]
            self.assertEqual(titles, [], body)
        for code in (
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    s.fetch = &http.Client{}\n'
            '    s.fetch.Get("https://example.com")\n}',
            net_head
            + '    s.d = &other.Dialer{}\n'
            '    s.d.Dial("tcp", a)\n}',
            net_head
            + '    s.d = &net.Dialer{}\n'
            '    s.d.Dial(a, "example.com:80")\n}',
            net_head
            + '    s.rs = &net.Resolver{}\n'
            '    s.rs.LookupHost(ctx, "example.com")\n}',
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)], [], code
            )

    def test_source_go_network_value_from_helper_flagged(self):
        # A client, dialer or resolver handed back by a
        # helper fetched, dialled or resolved a
        # request-named target clean: the caller's
        # variable carried no constructor to remember.
        # The helper's declared result type now names
        # the value (pair, named-result, method, direct
        # call and defined-after-use spellings included),
        # so each spelling flags; another result type, a
        # fixed target, a request value as the network
        # name and a clean reassignment stay clean.
        head = (
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    v := r.FormValue("u")\n'
        )
        helper = (
            'func newClient() *http.Client '
            '{ return &http.Client{} }\n'
        )
        for code in (
            helper + head + '    cl := newClient()\n    cl.Get(v)\n}',
            'func newClient() *http.Client {\n'
            '    return http.DefaultClient\n}\n'
            + head + '    cl := newClient()\n    cl.Get(v)\n}',
            helper + head + '    newClient().Get(v)\n}',
            'func newClient() (*http.Client, error) '
            '{ return &http.Client{}, nil }\n'
            + head
            + '    cl, err := newClient()\n    _ = err\n'
            '    cl.Get(v)\n}',
            'func newClient() (error, *http.Client) '
            '{ return nil, &http.Client{} }\n'
            + head
            + '    err, cl := newClient()\n    _ = err\n'
            '    cl.Get(v)\n}',
            head + '    cl := newClient()\n    cl.Get(v)\n}\n' + helper,
            'func (s *Server) makeClient() *http.Client '
            '{ return &http.Client{} }\n'
            + head + '    cl := s.makeClient()\n    cl.Get(v)\n}',
            'func (s *Server) makeClient() *http.Client '
            '{ return &http.Client{} }\n'
            + head + '    s.makeClient().Get(v)\n}',
            'func newClient() (cl *http.Client) {\n'
            '    cl = &http.Client{}\n    return\n}\n'
            + head + '    cl := newClient()\n    cl.Get(v)\n}',
            'func newClient(cfg Config) *http.Client '
            '{ return &http.Client{} }\n'
            + head + '    newClient(cfg).Get(v)\n}',
            helper + head
            + '    cl := newClient()\n    c2 := cl\n    c2.Get(v)\n}',
            helper + head
            + '    cl := newClient()\n'
            '    cl.Get("https://" + v)\n}',
            helper + head
            + '    s.fetch = newClient()\n    s.fetch.Get(v)\n}',
            helper + head
            + '    s := &Server{fetch: newClient()}\n'
            '    s.fetch.Get(v)\n}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, ["SSRF-prone dynamic URL"], code)
        net_head = 'func h(c *gin.Context) {\n    a := c.Query("a")\n'
        for code in (
            'func makeDialer() *net.Dialer '
            '{ return &net.Dialer{} }\n'
            + net_head + '    d := makeDialer()\n'
            '    d.Dial("tcp", a)\n}',
            'func makeResolver() *net.Resolver '
            '{ return net.DefaultResolver }\n'
            + net_head + '    makeResolver().LookupHost(ctx, a)\n}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(
                titles,
                ["SSRF-prone dynamic network address"],
                code,
            )
        for code in (
            'func newClient() *other.Client '
            '{ return &other.Client{} }\n'
            + head + '    cl := newClient()\n    cl.Get(v)\n}',
            helper
            + 'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    cl := newClient()\n'
            '    cl.Get("https://example.com")\n}',
            helper + head
            + '    cl := newClient()\n    cl = other\n'
            '    cl.Get(v)\n}',
            head + '    cl := makeThing()\n    cl.Get(v)\n}',
            'func makeDialer() *net.Dialer '
            '{ return &net.Dialer{} }\n'
            + net_head + '    d := makeDialer()\n'
            '    d.Dial(a, "example.com:80")\n}',
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)], [], code
            )

    def test_source_go_network_value_in_collection_flagged(self):
        # A client, dialer or resolver held as a slice,
        # array or map element fetched, dialled or
        # resolved a request-named target clean: only
        # the value itself was remembered, never the
        # collection holding it. The collection is now
        # remembered from its literal, make, typed
        # declaration, append, element assignment,
        # field, struct declaration or helper result
        # (inline literal, element alias and range
        # spellings included), so each spelling flags;
        # another collection, another element type, a
        # fixed target, a request value as the network
        # name and a clean reassignment stay clean.
        head = (
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    v := r.FormValue("u")\n'
        )
        for body in (
            '    clients := []*http.Client{{}}\n'
            '    clients[0].Get(v)\n}',
            '    clients := []*http.Client{&http.Client{}}\n'
            '    clients[0].Post(v, "text/plain", nil)\n}',
            '    clients := [1]http.Client{{}}\n'
            '    clients[0].Get(v)\n}',
            '    m := map[string]*http.Client{"a": {}}\n'
            '    m["a"].Get(v)\n}',
            '    []*http.Client{{}}[0].Get(v)\n}',
            '    map[string]*http.Client{"a": {}}["a"].Get(v)\n}',
            '    clients := make([]*http.Client, 1)\n'
            '    clients[0] = &http.Client{}\n'
            '    clients[0].Get(v)\n}',
            '    m := make(map[string]*http.Client)\n'
            '    m["a"] = &http.Client{}\n    m["a"].Get(v)\n}',
            '    var clients []*http.Client\n'
            '    clients = append(clients, &http.Client{})\n'
            '    clients[0].Get(v)\n}',
            '    var m map[string]*http.Client\n'
            '    m["a"].Get(v)\n}',
            '    clients := []*http.Client{\n        {},\n    }\n'
            '    clients[0].Get(v)\n}',
            '    clients := []*http.Client{{}}\n'
            '    cl := clients[0]\n    cl.Get(v)\n}',
            '    clients := []*http.Client{{}}\n'
            '    for _, cl := range clients {\n'
            '        cl.Get(v)\n    }\n}',
            '    clients := []*http.Client{{}}\n'
            '    clients[0].Get("https://" + v)\n}',
            '    clients := []*http.Client{{}}\n'
            '    clients[0].Get(r.FormValue("u"))\n}',
            '    s.clients = []*http.Client{{}}\n'
            '    s.clients[0].Get(v)\n}',
            '    s := &Server{clients: []*http.Client{{}}}\n'
            '    s.clients[0].Get(v)\n}',
        ):
            titles = [f.title for f in audit_source(head + body)]
            self.assertEqual(titles, ["SSRF-prone dynamic URL"], body)
        for code in (
            'func newClients() []*http.Client { return nil }\n'
            + head
            + '    clients := newClients()\n'
            '    clients[0].Get(v)\n}',
            'func newClients() []*http.Client { return nil }\n'
            + head + '    newClients()[0].Get(v)\n}',
            'func newClients() ([]*http.Client, error) '
            '{ return nil, nil }\n'
            + head
            + '    clients, err := newClients()\n    _ = err\n'
            '    clients[0].Get(v)\n}',
            'type Server struct {\n'
            '    clients []*http.Client\n}\n'
            'func (s *Server) h(w http.ResponseWriter, '
            'r *http.Request) {\n'
            '    v := r.FormValue("u")\n'
            '    s.clients[0].Get(v)\n}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, ["SSRF-prone dynamic URL"], code)
        net_head = 'func h(c *gin.Context) {\n    a := c.Query("a")\n'
        for body in (
            '    ds := []*net.Dialer{{}}\n'
            '    ds[0].Dial("tcp", a)\n}',
            '    []*net.Dialer{{}}[0].DialContext(ctx, "tcp", a)\n}',
            '    m := map[string]*net.Resolver{"a": {}}\n'
            '    m["a"].LookupHost(ctx, a)\n}',
        ):
            titles = [f.title for f in audit_source(net_head + body)]
            self.assertEqual(
                titles,
                ["SSRF-prone dynamic network address"],
                body,
            )
        for body in (
            '    clients := []*other.Client{{}}\n'
            '    clients[0].Get(v)\n}',
            '    clients := []*http.Client{{}}\n'
            '    other[0].Get(v)\n}',
            '    clients := []*http.Client{{}}\n'
            '    clients = other\n    clients[0].Get(v)\n}',
            '    clients := []*http.Client{{}}\n'
            '    for cl := range clients {\n'
            '        cl.Get(v)\n    }\n}',
        ):
            titles = [f.title for f in audit_source(head + body)]
            self.assertEqual(titles, [], body)
        for code in (
            head
            + '    clients := []*http.Client{{}}\n'
            '    clients[0].Get("https://example.com")\n}',
            'func newClients() []*http.Client { return nil }\n'
            + head
            + '    clients := newClients()\n'
            '    clients.Get(v)\n}',
            net_head
            + '    ds := []*net.Dialer{{}}\n'
            '    ds[0].Dial(a, "example.com:80")\n}',
            net_head
            + '    m := map[string]*net.Resolver{"a": {}}\n'
            '    m["a"].LookupHost(ctx, "example.com")\n}',
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)], [], code
            )

    def test_source_go_helper_nested_call_argument_flagged(self):
        # A helper handing back a client, dialer or
        # resolver audited clean when its own argument
        # was a call — newClient(makeCfg()).Get(v) —
        # because the direct-call pattern stopped at
        # the first closing parenthesis. Nested call
        # arguments now ride through, so each spelling
        # flags; an unknown or other-typed helper, a
        # fixed target and a request value as the
        # network name stay clean.
        head = (
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            '    v := r.FormValue("u")\n'
        )
        for code in (
            'func newClient(cfg Config) *http.Client '
            '{ return &http.Client{} }\n'
            + head + '    newClient(makeCfg()).Get(v)\n}',
            'func wrap(c *http.Client) *http.Client '
            '{ return c }\n'
            'func newClient() *http.Client '
            '{ return &http.Client{} }\n'
            + head + '    wrap(newClient()).Get(v)\n}',
            'func wrap(c *http.Client) *http.Client '
            '{ return c }\n'
            'func newClient() *http.Client '
            '{ return &http.Client{} }\n'
            + head + '    wrap(wrap(newClient())).Get(v)\n}',
            'func (s *Server) makeClient(cfg Config) '
            '*http.Client { return &http.Client{} }\n'
            + head + '    s.makeClient(makeCfg()).Get(v)\n}',
            'func newClient(a, b string) *http.Client '
            '{ return &http.Client{} }\n'
            + head + '    newClient(f(v), g()).Get(v)\n}',
            'func newClient(cfg Config) *http.Client '
            '{ return &http.Client{} }\n'
            + head
            + '    newClient(makeCfg()).Get("https://" + v)\n}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, ["SSRF-prone dynamic URL"], code)
        net_head = 'func h(c *gin.Context) {\n    a := c.Query("a")\n'
        for code in (
            'func makeDialer(cfg Config) *net.Dialer '
            '{ return &net.Dialer{} }\n'
            + net_head
            + '    makeDialer(makeCfg()).Dial("tcp", a)\n}',
            'func makeResolver(cfg Config) *net.Resolver '
            '{ return &net.Resolver{} }\n'
            + net_head
            + '    makeResolver(makeCfg()).LookupHost(ctx, a)\n}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(
                titles,
                ["SSRF-prone dynamic network address"],
                code,
            )
        for code in (
            head + '    makeThing(makeCfg()).Get(v)\n}',
            'func makeThing(cfg Config) *other.Client '
            '{ return &other.Client{} }\n'
            + head + '    makeThing(makeCfg()).Get(v)\n}',
            'func newClient(cfg Config) *http.Client '
            '{ return &http.Client{} }\n'
            + 'func h(w http.ResponseWriter, '
            'r *http.Request) {\n'
            '    newClient(makeCfg()).Get('
            '"https://example.com")\n}',
            'func makeDialer(cfg Config) *net.Dialer '
            '{ return &net.Dialer{} }\n'
            + net_head
            + '    makeDialer(makeCfg()).Dial(a, '
            '"example.com:80")\n}',
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)], [], code
            )

    def test_source_go_network_value_parameter_flagged(self):
        # A client, dialer or resolver handed in as a
        # typed parameter reached a request-named
        # target clean: only assignments, fields,
        # helper results and collections built in the
        # body were remembered, never the declaration.
        # The parameter type now seeds the body (value,
        # grouped-name, method, generic, multi-line,
        # collection, element-alias and range spellings
        # included), so each spelling flags; another
        # parameter type, a fixed target, a request
        # value as the network name, a func-typed
        # parameter and the same name in the next
        # function stay clean.
        def handler(params, body):
            return (
                'func h(w http.ResponseWriter, '
                'r *http.Request, ' + params + ') {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        for code in (
            handler('cl *http.Client', 'cl.Get(v)'),
            handler('cl http.Client', 'cl.Get(v)'),
            handler('cl *http.Client', 'cl.Post(v, "text/plain", nil)'),
            handler('a, b *http.Client', 'b.Get(v)'),
            handler('clients []*http.Client', 'clients[0].Get(v)'),
            handler('clients [2]http.Client', 'clients[0].Get(v)'),
            handler('m map[string]*http.Client', 'm["a"].Get(v)'),
            handler('a, b []*http.Client', 'a[0].Get(v)'),
            handler('cl *http.Client', 'c2 := cl\n    c2.Get(v)'),
            handler(
                'clients []*http.Client',
                'cl := clients[0]\n    cl.Get(v)',
            ),
            handler(
                'clients []*http.Client',
                'for _, cl := range clients {\n'
                '        cl.Get(v)\n    }',
            ),
            handler('cl *http.Client', 'cl.Get("https://" + v)'),
            handler(
                'cl *http.Client', 'cl.Get(r.FormValue("u"))'
            ),
            'func (s *Server) h(w http.ResponseWriter, '
            'r *http.Request, cl *http.Client) {\n'
            '    v := r.FormValue("u")\n    cl.Get(v)\n}',
            'func h[T any](w http.ResponseWriter, '
            'r *http.Request, cl *http.Client) {\n'
            '    v := r.FormValue("u")\n    cl.Get(v)\n}',
            'func h(\n    w http.ResponseWriter,\n'
            '    r *http.Request,\n    cl *http.Client,\n) {\n'
            '    v := r.FormValue("u")\n    cl.Get(v)\n}',
            'func h(r *http.Request, cl *http.Client) '
            '{ v := r.FormValue("u"); cl.Get(v) }',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, ["SSRF-prone dynamic URL"], code)
        for code in (
            'func h(c *gin.Context, d *net.Dialer) {\n'
            '    a := c.Query("a")\n    d.Dial("tcp", a)\n}',
            'func h(c *gin.Context, ds []*net.Dialer) {\n'
            '    a := c.Query("a")\n'
            '    ds[0].DialContext(ctx, "tcp", a)\n}',
            'func h(c *gin.Context, rs *net.Resolver) {\n'
            '    a := c.Query("a")\n'
            '    rs.LookupHost(ctx, a)\n}',
            'func h(c *gin.Context, '
            'm map[string]*net.Resolver) {\n'
            '    a := c.Query("a")\n'
            '    m["a"].LookupHost(ctx, a)\n}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(
                titles,
                ["SSRF-prone dynamic network address"],
                code,
            )
        for code in (
            handler('cl *other.Client', 'cl.Get(v)'),
            handler('clients []*other.Client', 'clients[0].Get(v)'),
            handler('fn func(cl *http.Client)', 'cl.Get(v)'),
            handler('_ *http.Client', 'cl.Get(v)'),
            handler('clients []*http.Client', 'clients.Get(v)'),
            handler('cl *http.Client', 'cl[0].Get(v)'),
            handler(
                'clients []*http.Client',
                'for cl := range clients {\n'
                '        cl.Get(v)\n    }',
            ),
            'func h(cl *http.Client) {\n'
            '    cl.Get("https://example.com")\n}',
            'func h(clients []*http.Client) {\n'
            '    clients[0].Get("https://example.com")\n}',
            'func h(c *gin.Context, d *net.Dialer) {\n'
            '    a := c.Query("a")\n'
            '    d.Dial(a, "example.com:80")\n}',
            'func h(rs *net.Resolver) {\n'
            '    rs.LookupHost(ctx, "example.com")\n}',
            'func b(r *http.Request) {\n'
            '    v := r.FormValue("u")\n    cl.Get(v)\n}',
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)], [], code
            )

    def test_source_go_variadic_and_aliased_parameter_flagged(self):
        # A variadic client parameter holds a slice of
        # clients inside the body, and a parameter
        # typed with an alias of the client, dialer or
        # resolver type (or of a collection of it)
        # holds that value under another name; both
        # reached a request-named target clean. Each
        # spelling now flags; a defined type without
        # the alias =, a conflicting alias, a double
        # pointer through a pointer alias, a fixed
        # target and a request value as the network
        # name stay clean.
        def handler(params, body):
            return (
                'func h(w http.ResponseWriter, '
                'r *http.Request, ' + params + ') {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        for code in (
            handler('clients ...*http.Client', 'clients[0].Get(v)'),
            handler('clients ...http.Client', 'clients[0].Get(v)'),
            handler(
                'clients ...*http.Client',
                'for _, cl := range clients {\n'
                '        cl.Get(v)\n    }',
            ),
            'type MyClient = http.Client\n'
            + handler('cl *MyClient', 'cl.Get(v)'),
            'type MyClient = http.Client\n'
            + handler('cl MyClient', 'cl.Get(v)'),
            'type MyClient = *http.Client\n'
            + handler('cl MyClient', 'cl.Get(v)'),
            'type Clients = []*http.Client\n'
            + handler('clients Clients', 'clients[0].Get(v)'),
            'type ClientMap = map[string]*http.Client\n'
            + handler('m ClientMap', 'm["a"].Get(v)'),
            'type (\n    MyClient = http.Client\n'
            '    MyDialer = net.Dialer\n)\n'
            + handler('cl *MyClient', 'cl.Get(v)'),
            'type A = http.Client\ntype B = A\n'
            + handler('cl *B', 'cl.Get(v)'),
            'type MyClient = http.Client\n'
            'type Clients = []*MyClient\n'
            + handler('clients Clients', 'clients[0].Get(v)'),
            'type MyClient = http.Client\n'
            + handler('clients ...*MyClient', 'clients[0].Get(v)'),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, ["SSRF-prone dynamic URL"], code)
        for code in (
            'func h(c *gin.Context, ds ...*net.Dialer) {\n'
            '    a := c.Query("a")\n    ds[0].Dial("tcp", a)\n}',
            'type MyDialer = net.Dialer\n'
            'func h(c *gin.Context, d *MyDialer) {\n'
            '    a := c.Query("a")\n    d.Dial("tcp", a)\n}',
            'type MyResolver = net.Resolver\n'
            'func h(c *gin.Context, rs *MyResolver) {\n'
            '    a := c.Query("a")\n'
            '    rs.LookupHost(ctx, a)\n}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(
                titles,
                ["SSRF-prone dynamic network address"],
                code,
            )
        for code in (
            handler('clients ...*http.Client', 'clients.Get(v)'),
            'type MyClient http.Client\n'
            + handler('cl *MyClient', 'cl.Get(v)'),
            'type MyClient = http.Client\n'
            'type MyClient = net.Dialer\n'
            + handler('cl *MyClient', 'cl.Get(v)'),
            'type MyClient = *http.Client\n'
            + handler('cl *MyClient', 'cl.Get(v)'),
            'type Clients = []*http.Client\n'
            'func h(clients Clients) {\n'
            '    clients[0].Get("https://example.com")\n}',
            'type MyDialer = net.Dialer\n'
            'func h(c *gin.Context, d *MyDialer) {\n'
            '    a := c.Query("a")\n'
            '    d.Dial(a, "example.com:80")\n}',
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)], [], code
            )

    def test_source_go_closure_and_named_result_flagged(self):
        # A client, dialer or resolver bound by a
        # closure literal's parameters or named
        # results — or by a declaration's named
        # result — reached a request-named target
        # clean: only declaration parameters seeded
        # the body, and an immediate closure even
        # reset the captured locals like a
        # declaration. Each spelling now flags; a
        # func type with no body, an unnamed result,
        # another type, a fixed target and a request
        # value as the network name stay clean.
        def handler(body):
            return (
                'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        for code in (
            handler(
                'f := func(cl *http.Client) { cl.Get(v) }'
                '\n    _ = f'
            ),
            handler(
                'func(cl *http.Client) { cl.Get(v) }(nil)'
            ),
            handler(
                'go func(cl *http.Client) { cl.Get(v) }(nil)'
            ),
            handler(
                'defer func(cl *http.Client) {'
                ' cl.Get(v) }(nil)'
            ),
            handler(
                'run(func(cl *http.Client) { cl.Get(v) })'
            ),
            handler(
                'f := func(clients []*http.Client) {'
                ' clients[0].Get(v) }\n    _ = f'
            ),
            handler(
                'f := func(clients ...*http.Client) {'
                ' clients[0].Get(v) }\n    _ = f'
            ),
            handler(
                'f := func() (cl *http.Client) {'
                ' cl.Get(v); return }\n    _ = f'
            ),
            handler(
                'f := func(cl *http.Client) {\n'
                '        cl.Get(v)\n    }\n    _ = f'
            ),
            handler(
                'cl := &http.Client{}\n'
                '    func() { cl.Get(v) }()'
            ),
            'func h(r *http.Request) (cl *http.Client) {\n'
            '    v := r.FormValue("u")\n'
            '    cl.Get(v)\n    return\n}',
            'func h(r *http.Request) '
            '(cl *http.Client, err error) {\n'
            '    v := r.FormValue("u")\n'
            '    cl.Get(v)\n    return\n}',
            'func h(r *http.Request) '
            '(a, cl *http.Client) {\n'
            '    v := r.FormValue("u")\n'
            '    cl.Get(v)\n    return\n}',
            'func h(r *http.Request) '
            '(clients []*http.Client) {\n'
            '    v := r.FormValue("u")\n'
            '    clients[0].Get(v)\n    return\n}',
            'type MyClient = http.Client\n'
            'func h(r *http.Request) (cl *MyClient) {\n'
            '    v := r.FormValue("u")\n'
            '    cl.Get(v)\n    return\n}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, ["SSRF-prone dynamic URL"], code)
        for code in (
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    f := func(d *net.Dialer) {'
            ' d.Dial("tcp", a) }\n    _ = f\n}',
            'func h(c *gin.Context) (d *net.Dialer) {\n'
            '    a := c.Query("a")\n'
            '    d.Dial("tcp", a)\n    return\n}',
            'func h(c *gin.Context) '
            '(rs *net.Resolver, err error) {\n'
            '    a := c.Query("a")\n'
            '    rs.LookupHost(ctx, a)\n    return\n}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(
                titles,
                ["SSRF-prone dynamic network address"],
                code,
            )
        for code in (
            handler(
                'f := func(cl *other.Client) { cl.Get(v) }'
                '\n    _ = f'
            ),
            handler(
                'f := func(clients []*http.Client) {'
                ' clients.Get(v) }\n    _ = f'
            ),
            'func h(r *http.Request, '
            'fn func(cl *http.Client)) {\n'
            '    v := r.FormValue("u")\n    cl.Get(v)\n}',
            'type F = func(cl *http.Client)\n'
            + handler('cl.Get(v)'),
            'func h(r *http.Request) '
            '(*http.Client, error) {\n'
            '    v := r.FormValue("u")\n'
            '    cl.Get(v)\n    return nil, nil\n}',
            'func h(r *http.Request) (cl *other.Client) {\n'
            '    v := r.FormValue("u")\n'
            '    cl.Get(v)\n    return\n}',
            'func h() (cl *http.Client) {\n'
            '    cl.Get("https://example.com")\n'
            '    return\n}',
            'func h(c *gin.Context) (d *net.Dialer) {\n'
            '    a := c.Query("a")\n'
            '    d.Dial(a, "example.com:80")\n    return\n}',
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)], [], code
            )

    def test_source_go_alias_typed_value_flagged(self):
        # An alias of the client, dialer or resolver
        # type was recognised only in a parameter
        # list, so an alias-typed variable, struct
        # field or helper result — and a constructor,
        # literal, make or inline literal under the
        # alias name — reached a request-named target
        # clean. Each spelling now flags; a defined
        # type without the alias =, a conflicting
        # alias, a pointer through a pointer or
        # collection alias, a fixed target and a
        # request value as the network name stay
        # clean.
        def handler(body):
            return (
                'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        alias = 'type MyClient = http.Client\n'
        for code in (
            alias + handler('var cl *MyClient\n    cl.Get(v)'),
            alias + handler('var cl MyClient\n    cl.Get(v)'),
            alias + handler(
                'var a, cl *MyClient\n    cl.Get(v)'
            ),
            alias + handler(
                'var cl *MyClient = nil\n    cl.Get(v)'
            ),
            alias + handler('cl := &MyClient{}\n    cl.Get(v)'),
            alias + handler('cl := MyClient{}\n    cl.Get(v)'),
            alias + handler('cl := new(MyClient)\n    cl.Get(v)'),
            alias + handler('(&MyClient{}).Get(v)'),
            alias
            + 'type S struct { fetch *MyClient }\n'
            + handler('var s S\n    s.fetch.Get(v)'),
            alias
            + 'type S struct { clients []*MyClient }\n'
            + handler('var s S\n    s.clients[0].Get(v)'),
            'type Clients = []*http.Client\n'
            + 'type S struct { clients Clients }\n'
            + handler('var s S\n    s.clients[0].Get(v)'),
            alias
            + 'func newClient() *MyClient { return nil }\n'
            + handler('cl := newClient()\n    cl.Get(v)'),
            alias
            + 'func newClient() *MyClient { return nil }\n'
            + handler('newClient().Get(v)'),
            alias
            + 'func newClient() (*MyClient, error) '
            '{ return nil, nil }\n'
            + handler('cl, err := newClient()\n    cl.Get(v)'),
            'type Clients = []*http.Client\n'
            + 'func newClients() Clients { return nil }\n'
            + handler(
                'clients := newClients()\n'
                '    clients[0].Get(v)'
            ),
            alias
            + 'func newClients() []*MyClient { return nil }\n'
            + handler(
                'clients := newClients()\n'
                '    clients[0].Get(v)'
            ),
            'type Clients = []*http.Client\n'
            + handler(
                'var clients Clients\n    clients[0].Get(v)'
            ),
            'type Clients = []*http.Client\n'
            + handler(
                'clients := Clients{{}}\n'
                '    clients[0].Get(v)'
            ),
            'type Clients = []*http.Client\n'
            + handler(
                'clients := make(Clients, 0)\n'
                '    clients[0].Get(v)'
            ),
            alias + handler(
                'var clients []*MyClient\n'
                '    clients[0].Get(v)'
            ),
            alias + handler(
                'clients := []*MyClient{{}}\n'
                '    clients[0].Get(v)'
            ),
            alias + handler(
                'clients := make([]*MyClient, 0)\n'
                '    clients[0].Get(v)'
            ),
            'type Clients = []*http.Client\n'
            + handler(
                'var clients Clients\n'
                '    for _, cl := range clients {'
                ' cl.Get(v) }'
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, ["SSRF-prone dynamic URL"], code)
        for code in (
            'type MyDialer = net.Dialer\n'
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    var d *MyDialer\n    d.Dial("tcp", a)\n}',
            'type MyResolver = net.Resolver\n'
            'func newResolver() *MyResolver { return nil }\n'
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    rs := newResolver()\n'
            '    rs.LookupHost(ctx, a)\n}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(
                titles,
                ["SSRF-prone dynamic network address"],
                code,
            )
        for code in (
            'type MyClient http.Client\n'
            + handler('var cl *MyClient\n    cl.Get(v)'),
            'type MyClient http.Client\n'
            + handler('cl := &MyClient{}\n    cl.Get(v)'),
            'type MyClient http.Client\n'
            + 'func newClient() *MyClient { return nil }\n'
            + handler('cl := newClient()\n    cl.Get(v)'),
            'type MyClient = http.Client\n'
            'type MyClient = net.Dialer\n'
            + handler('var cl *MyClient\n    cl.Get(v)'),
            'type MyClient = *http.Client\n'
            + handler('cl := &MyClient{}\n    cl.Get(v)'),
            'type Clients = []*http.Client\n'
            + handler(
                'var clients *Clients\n    clients[0].Get(v)'
            ),
            alias
            + 'type S struct { fetch *other.Client }\n'
            + handler('var s S\n    s.fetch.Get(v)'),
            alias + handler(
                'var cl *MyClient\n'
                '    cl.Get("https://example.com")'
            ),
            'type MyDialer = net.Dialer\n'
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    var d *MyDialer\n'
            '    d.Dial(a, "example.com:80")\n}',
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)], [], code
            )

    def test_source_go_embedded_field_explicit_flagged(self):
        # An embedded client, dialer or resolver was
        # not recognised in a struct declaration, so
        # the explicit embedded field spelling —
        # s.Client.Get(v) where S embeds *http.Client
        # — reached a request-named target clean. Each
        # spelling now flags; another package's value,
        # a defined type without the alias =, a
        # conflicting field declaration, a fixed target
        # and a request value as the network name stay
        # clean.
        def handler(body):
            return (
                'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        embedded = 'type S struct { *http.Client }\n'
        for code in (
            embedded + handler(
                'var s S\n    s.Client.Get(v)'
            ),
            'type S struct { http.Client }\n'
            + handler('var s S\n    s.Client.Get(v)'),
            'type S struct {\n    *http.Client\n}\n'
            + handler('var s S\n    s.Client.Get(v)'),
            'type MyFetch = http.Client\n'
            'type S struct { *MyFetch }\n'
            + handler('var s S\n    s.MyFetch.Get(v)'),
            embedded
            + 'type T struct { S }\n'
            + handler('var t T\n    t.S.Get(v)'),
            embedded
            + 'type T struct { S }\n'
            + handler('var t T\n    t.S.Client.Get(v)'),
            embedded + handler(
                'var s S\n    s.Client.Get(v)\n'
                '    s.Client.Post(v, "text/plain", nil)'
            ),
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(
                "SSRF-prone dynamic URL", titles, code
            )
            self.assertEqual(
                titles.count("SSRF-prone dynamic URL"),
                2 if "Post" in code else 1,
                code,
            )
        for code in (
            'type S struct { *net.Dialer }\n'
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    var s S\n    s.Dialer.Dial("tcp", a)\n}',
            'type S struct { *net.Resolver }\n'
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    var s S\n'
            '    s.Resolver.LookupHost(ctx, a)\n}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(
                titles,
                ["SSRF-prone dynamic network address"],
                code,
            )
        for code in (
            'type S struct { *other.Client }\n'
            + handler('var s S\n    s.Client.Get(v)'),
            'type MyFetch http.Client\n'
            'type S struct { *MyFetch }\n'
            + handler('var s S\n    s.MyFetch.Get(v)'),
            embedded
            + 'type T struct { Client *other.Client }\n'
            + handler('var s S\n    s.Client.Get(v)'),
            embedded + handler(
                'var s S\n'
                '    s.Client.Get("https://example.com")'
            ),
            'type S struct { *net.Dialer }\n'
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    var s S\n'
            '    s.Dialer.Dial(a, "example.com:80")\n}',
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)], [], code
            )

    def test_source_go_embedded_promoted_method_flagged(self):
        # The promoted spelling of the same embedded
        # value — s.Get(v) on a struct embedding the
        # client — audited clean in every position the
        # plain value is recognised: variable,
        # parameter, receiver, closure, named result,
        # field, helper result, collection and literal.
        # Each spelling now flags; another type, a
        # defined type, an own method shadowing the
        # promoted one, an ambiguous double embedding,
        # a fixed target, a request value as the
        # network name and a clean reassignment stay
        # clean.
        def handler(body):
            return (
                'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        embedded = 'type S struct { *http.Client }\n'
        for code in (
            embedded + handler('var s S\n    s.Get(v)'),
            embedded + handler('var s *S\n    s.Get(v)'),
            embedded + handler(
                'var (\n        s S\n    )\n    s.Get(v)'
            ),
            embedded + handler('s := S{}\n    s.Get(v)'),
            embedded + handler('s := &S{}\n    s.Get(v)'),
            embedded + handler('s := new(S)\n    s.Get(v)'),
            embedded + handler('S{}.Get(v)'),
            embedded + handler('(&S{}).Get(v)'),
            handler(
                'var s struct { *http.Client }\n'
                '    s.Get(v)'
            ),
            'type S[T any] struct { *http.Client }\n'
            + handler('var s S[int]\n    s.Get(v)'),
            embedded
            + 'type T = S\n'
            + handler('var t T\n    t.Get(v)'),
            embedded
            + 'type T struct { S }\n'
            + handler('var t T\n    t.Get(v)'),
            embedded
            + 'type T struct { inner S }\n'
            + handler('var t T\n    t.inner.Get(v)'),
            embedded
            + 'func newS() S { return S{} }\n'
            + handler('s := newS()\n    s.Get(v)'),
            embedded
            + 'func newS() S { return S{} }\n'
            + handler('newS().Get(v)'),
            embedded
            + 'func newS() (S, error) '
            '{ return S{}, nil }\n'
            + handler(
                's, err := newS()\n    _ = err\n    s.Get(v)'
            ),
            embedded + handler(
                'var ss []S\n    ss[0].Get(v)'
            ),
            embedded + handler(
                'ss := []S{{}}\n    ss[0].Get(v)'
            ),
            embedded + handler(
                'var ss []S\n'
                '    for _, s := range ss { s.Get(v) }'
            ),
            embedded
            + 'type T struct { inners []S }\n'
            + handler('var t T\n    t.inners[0].Get(v)'),
            embedded + handler(
                'f := func(s S) { s.Get(v) }\n    _ = f'
            ),
            'type S struct { *http.Client }\n'
            'func h(r *http.Request, s S) {\n'
            '    v := r.FormValue("u")\n    s.Get(v)\n}',
            'type S struct { *http.Client }\n'
            'func (s S) h(r *http.Request) {\n'
            '    v := r.FormValue("u")\n    s.Get(v)\n}',
            'type S struct { *http.Client }\n'
            'func h(r *http.Request) (s S) {\n'
            '    v := r.FormValue("u")\n'
            '    s.Get(v)\n    return\n}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(
                titles, ["SSRF-prone dynamic URL"], code
            )
        for code in (
            'type S struct { *net.Dialer }\n'
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    var s S\n    s.Dial("tcp", a)\n}',
            'type S struct { *net.Resolver }\n'
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    var s S\n    s.LookupHost(ctx, a)\n}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(
                titles,
                ["SSRF-prone dynamic network address"],
                code,
            )
        both = (
            'type S struct { *http.Client; *net.Dialer }\n'
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    var s S\n    s.Get(a)\n'
            '    s.Dial("tcp", a)\n}'
        )
        self.assertEqual(
            [f.title for f in audit_source(both)],
            [
                "SSRF-prone dynamic URL",
                "SSRF-prone dynamic network address",
            ],
            both,
        )
        for code in (
            'type T struct { *other.Client }\n'
            + handler('var s T\n    s.Get(v)'),
            embedded
            + 'type T S\n'
            + handler('var t T\n    t.Get(v)'),
            'type MyFetch http.Client\n'
            'type S struct { *MyFetch }\n'
            + handler('var s S\n    s.Get(v)'),
            embedded
            + 'func (s S) Get(u string) {}\n'
            + handler('var s S\n    s.Get(v)'),
            'type A struct { *http.Client }\n'
            'type B struct { *http.Client }\n'
            'type S struct { A; B }\n'
            + handler('var s S\n    s.Get(v)'),
            embedded + handler(
                'var s S\n    s.Get("https://example.com")'
            ),
            embedded + handler(
                's := S{}\n    s = nil\n    s.Get(v)'
            ),
            'type S struct { *net.Dialer }\n'
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    var s S\n'
            '    s.Dial(a, "example.com:80")\n}',
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)], [], code
            )

    def test_source_go_anonymous_struct_multiline_flagged(self):
        # An anonymous struct embedding the client,
        # dialer or resolver seeded nothing when its
        # type split across lines — var s struct { /
        # *http.Client / } — and the assigned and
        # direct literal spellings seeded nothing at
        # all, so each reached a request-named target
        # clean. Each spelling now flags; another
        # package's value, a fixed target, a request
        # value as the network name and a clean
        # reassignment stay clean.
        def handler(body):
            return (
                'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        for code in (
            handler(
                'var s struct {\n        *http.Client\n'
                '    }\n    s.Get(v)'
            ),
            handler(
                'var s *struct {\n        *http.Client\n'
                '    }\n    s.Get(v)'
            ),
            handler(
                'var s, t struct {\n        *http.Client\n'
                '    }\n    t.Get(v)'
            ),
            handler(
                'var (\n        s struct {\n'
                '            *http.Client\n        }\n'
                '    )\n    s.Get(v)'
            ),
            handler(
                'var s struct {\n        Name string\n'
                '        *http.Client\n    }\n    s.Get(v)'
            ),
            handler(
                's := struct {\n        *http.Client\n'
                '    }{}\n    s.Get(v)'
            ),
            handler('s := struct { *http.Client }{}\n'
                    '    s.Get(v)'),
            handler(
                '(struct {\n        *http.Client\n'
                '    }{}).Get(v)'
            ),
            handler('(struct { *http.Client }{}).Get(v)'),
            handler(
                'var ss []struct {\n        *http.Client\n'
                '    }\n    ss[0].Get(v)'
            ),
            handler(
                'ss := []struct {\n        *http.Client\n'
                '    }{{}}\n    ss[0].Get(v)'
            ),
            'func h(r *http.Request, s struct {\n'
            '    *http.Client\n}) {\n'
            '    v := r.FormValue("u")\n    s.Get(v)\n}',
            handler(
                'f := func(s struct {\n'
                '        *http.Client\n'
                '    }) { s.Get(v) }\n    _ = f'
            ),
            'type T struct {\n    inner struct {\n'
            '        *http.Client\n    }\n}\n'
            + handler('var t T\n    t.inner.Get(v)'),
            'type T struct { inner struct '
            '{ *http.Client } }\n'
            + handler('var t T\n    t.inner.Get(v)'),
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)],
                ["SSRF-prone dynamic URL"],
                code,
            )
        for code in (
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    var s struct {\n        *net.Dialer\n'
            '    }\n    s.Dial("tcp", a)\n}',
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    var s struct {\n        *net.Resolver\n'
            '    }\n    s.LookupHost(ctx, a)\n}',
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)],
                ["SSRF-prone dynamic network address"],
                code,
            )
        for code in (
            handler(
                'var s struct {\n        *other.Client\n'
                '    }\n    s.Get(v)'
            ),
            handler(
                'var s struct {\n        *http.Client\n'
                '    }\n'
                '    s.Get("https://example.com")'
            ),
            handler(
                's := struct {\n        *http.Client\n'
                '    }{}\n'
                '    s = struct {\n        Name string\n'
                '    }{}\n    s.Get(v)'
            ),
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    var s struct {\n        *net.Dialer\n'
            '    }\n    s.Dial(a, "example.com:80")\n}',
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)], [], code
            )

    def test_source_go_type_asserted_value_flagged(self):
        # A type-asserted client, dialer or resolver
        # — cl := x.(*http.Client), the comma-ok and
        # direct spellings included — was remembered
        # in no position, so each reached a
        # request-named target clean. Each spelling
        # now flags; another package's value, a
        # defined type without the alias =, a fixed
        # target, a request value as the network
        # name, a collection asserted without an
        # element and a clean reassignment stay
        # clean.
        def handler(body):
            return (
                'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        embedded = 'type S struct { *http.Client }\n'
        for code in (
            handler(
                'var x any\n    cl := x.(*http.Client)\n'
                '    cl.Get(v)'
            ),
            handler(
                'var x any\n    cl := x.(http.Client)\n'
                '    cl.Get(v)'
            ),
            handler('var x any\n    x.(*http.Client).Get(v)'),
            handler(
                'var x any\n'
                '    cl, ok := x.(*http.Client)\n'
                '    _ = ok\n    cl.Get(v)'
            ),
            'type MyFetch = http.Client\n'
            + handler(
                'var x any\n    cl := x.(*MyFetch)\n'
                '    cl.Get(v)'
            ),
            embedded + handler(
                'var x any\n    s := x.(S)\n    s.Get(v)'
            ),
            embedded + handler(
                'var x any\n    x.(S).Get(v)'
            ),
            handler(
                'var x any\n'
                '    s := x.(struct { *http.Client })\n'
                '    s.Get(v)'
            ),
            handler(
                'var x any\n'
                '    cls := x.([]*http.Client)\n'
                '    cls[0].Get(v)'
            ),
            handler(
                'var x any\n'
                '    x.([]*http.Client)[0].Get(v)'
            ),
            handler(
                'var x any\n'
                '    s.fetch = x.(*http.Client)\n'
                '    s.fetch.Get(v)'
            ),
            handler(
                'var m map[string]any\n'
                '    cl := m["k"].(*http.Client)\n'
                '    cl.Get(v)'
            ),
            'func get() any { return nil }\n'
            + handler(
                'cl := get().(*http.Client)\n    cl.Get(v)'
            ),
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)],
                ["SSRF-prone dynamic URL"],
                code,
            )
        for code in (
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n    var x any\n'
            '    d := x.(*net.Dialer)\n'
            '    d.Dial("tcp", a)\n}',
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n    var x any\n'
            '    x.(*net.Resolver).LookupHost(ctx, a)\n}',
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)],
                ["SSRF-prone dynamic network address"],
                code,
            )
        for code in (
            handler(
                'var x any\n    cl := x.(*other.Client)\n'
                '    cl.Get(v)'
            ),
            'type MyFetch http.Client\n'
            + handler(
                'var x any\n    cl := x.(*MyFetch)\n'
                '    cl.Get(v)'
            ),
            handler(
                'var x any\n'
                '    x.(*http.Client)'
                '.Get("https://example.com")'
            ),
            handler(
                'var x any\n'
                '    x.([]*http.Client).Get(v)'
            ),
            handler(
                'var x any\n'
                '    cl := x.(*http.Client)\n'
                '    cl = nil\n    cl.Get(v)'
            ),
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n    var x any\n'
            '    x.(*net.Dialer).Dial(a, '
            '"example.com:80")\n}',
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)], [], code
            )

    def test_source_go_channel_received_value_flagged(self):
        # A channel-received client, dialer or
        # resolver — cl := <-ch — was remembered in
        # no position, so the received value reached
        # a request-named target clean. Each
        # spelling now flags; another package's
        # value, a defined element type, a send-only
        # channel, a fixed target, a request value
        # as the network name, a collection received
        # without an element and clean reassignments
        # stay clean.
        def handler(body):
            return (
                'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        embedded = 'type S struct { *http.Client }\n'
        for code in (
            'func h(r *http.Request, ch chan *http.Client) {\n'
            '    v := r.FormValue("u")\n'
            '    cl := <-ch\n    cl.Get(v)\n}',
            'func h(r *http.Request, ch <-chan *http.Client) {\n'
            '    v := r.FormValue("u")\n'
            '    cl := <-ch\n    cl.Get(v)\n}',
            handler(
                'ch := make(chan *http.Client)\n'
                '    cl := <-ch\n    cl.Get(v)'
            ),
            handler(
                'ch := make(chan *http.Client, 1)\n'
                '    cl, ok := <-ch\n    _ = ok\n'
                '    cl.Get(v)'
            ),
            handler(
                'var ch chan *http.Client\n'
                '    cl := <-ch\n    cl.Get(v)'
            ),
            handler(
                'var (\n        ch chan *http.Client\n'
                '    )\n    cl := <-ch\n    cl.Get(v)'
            ),
            handler(
                'var ch, ch2 chan *http.Client\n'
                '    cl := <-ch2\n    cl.Get(v)'
            ),
            'func h(r *http.Request, ch chan *http.Client) {\n'
            '    v := r.FormValue("u")\n'
            '    (<-ch).Get(v)\n}',
            'func h(r *http.Request, ch chan *http.Client) {\n'
            '    v := r.FormValue("u")\n'
            '    for cl := range ch {\n'
            '        cl.Get(v)\n    }\n}',
            'func h(r *http.Request, ch chan *http.Client) {\n'
            '    v := r.FormValue("u")\n'
            '    select {\n    case cl := <-ch:\n'
            '        cl.Get(v)\n    }\n}',
            'func h(r *http.Request, ch chan *http.Client) {\n'
            '    v := r.FormValue("u")\n'
            '    select {\n    case cl, ok := <-ch:\n'
            '        _ = ok\n        cl.Get(v)\n    }\n}',
            handler(
                'ch := make(chan *http.Client)\n'
                '    if cl := <-ch; cl != nil {\n'
                '        cl.Get(v)\n    }'
            ),
            'func h(r *http.Request, ch chan []*http.Client) {\n'
            '    v := r.FormValue("u")\n'
            '    cls := <-ch\n    cls[0].Get(v)\n}',
            'func h(r *http.Request, ch chan []*http.Client) {\n'
            '    v := r.FormValue("u")\n'
            '    (<-ch)[0].Get(v)\n}',
            embedded
            + 'func h(r *http.Request, ch chan S) {\n'
            '    v := r.FormValue("u")\n'
            '    s := <-ch\n    s.Get(v)\n}',
            embedded + handler(
                'ch := make(chan []*S)\n'
                '    ss := <-ch\n    ss[0].Get(v)'
            ),
            handler(
                'ch := make(chan struct { *http.Client })\n'
                '    s := <-ch\n    s.Get(v)'
            ),
            'type MyFetch = http.Client\n' + handler(
                'ch := make(chan *MyFetch)\n'
                '    cl := <-ch\n    cl.Get(v)'
            ),
            'type Ch = chan *http.Client\n' + handler(
                'var ch Ch\n    cl := <-ch\n    cl.Get(v)'
            ),
            'type Ch chan *http.Client\n' + handler(
                'var ch Ch\n    cl := <-ch\n    cl.Get(v)'
            ),
            'type T struct { ch chan *http.Client }\n'
            + handler(
                'var t T\n    cl := <-t.ch\n    cl.Get(v)'
            ),
            handler(
                's.ch = make(chan *http.Client)\n'
                '    cl := <-s.ch\n    cl.Get(v)'
            ),
            'func getCh() chan *http.Client { return nil }\n'
            + handler('cl := <-getCh()\n    cl.Get(v)'),
            'func getCh() (chan *http.Client, error) {\n'
            '    return nil, nil\n}\n' + handler(
                'ch, err := getCh()\n    _ = err\n'
                '    cl := <-ch\n    cl.Get(v)'
            ),
            handler(
                'var x any\n'
                '    cl := <-x.(chan *http.Client)\n'
                '    cl.Get(v)'
            ),
            handler(
                'var x any\n'
                '    ch := x.(chan *http.Client)\n'
                '    cl := <-ch\n    cl.Get(v)'
            ),
            handler(
                'ch := make(chan *http.Client)\n'
                '    ch2 := ch\n    cl := <-ch2\n'
                '    cl.Get(v)'
            ),
            handler(
                'ch := make(chan *http.Client)\n'
                '    s.fetch = <-ch\n    s.fetch.Get(v)'
            ),
            handler(
                'f := func(ch chan *http.Client) {\n'
                '        cl := <-ch\n'
                '        cl.Get(v)\n    }\n    _ = f'
            ),
            'func h(r *http.Request) (ch chan *http.Client) {\n'
            '    v := r.FormValue("u")\n'
            '    cl := <-ch\n    cl.Get(v)\n    return\n}',
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)],
                ["SSRF-prone dynamic URL"],
                code,
            )
        for code in (
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    ch := make(chan *net.Dialer)\n'
            '    d := <-ch\n    d.Dial("tcp", a)\n}',
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    ch := make(chan *net.Resolver)\n'
            '    (<-ch).LookupHost(ctx, a)\n}',
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)],
                ["SSRF-prone dynamic network address"],
                code,
            )
        for code in (
            'func h(r *http.Request, ch chan *other.Client) {\n'
            '    v := r.FormValue("u")\n'
            '    cl := <-ch\n    cl.Get(v)\n}',
            'type MyFetch http.Client\n' + handler(
                'ch := make(chan *MyFetch)\n'
                '    cl := <-ch\n    cl.Get(v)'
            ),
            'func h(r *http.Request, ch chan<- *http.Client) {\n'
            '    v := r.FormValue("u")\n'
            '    cl := <-ch\n    cl.Get(v)\n}',
            handler(
                'ch := make(chan *http.Client)\n'
                '    cl := <-ch\n'
                '    cl.Get("https://example.com")'
            ),
            handler(
                'ch := make(chan []*http.Client)\n'
                '    cl := <-ch\n    cl.Get(v)'
            ),
            handler(
                'ch := make(chan *http.Client)\n'
                '    cl := <-ch\n    cl = nil\n'
                '    cl.Get(v)'
            ),
            handler(
                'ch := make(chan *http.Client)\n'
                '    ch = make(chan string)\n'
                '    cl := <-ch\n    cl.Get(v)'
            ),
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    ch := make(chan *net.Dialer)\n'
            '    d := <-ch\n'
            '    d.Dial(a, "example.com:80")\n}',
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)], [], code
            )

    def test_source_go_method_value_flagged(self):
        # A method value taken from a client, dialer
        # or resolver — get := cl.Get, then get(v) —
        # was remembered in no position, so the
        # plain call reached a request-named target
        # clean; a method expression on the type
        # audited clean the same way. Each spelling
        # now flags; another package's value, a
        # defined type, a fixed target, a request
        # value as the network name or as a method
        # expression's receiver, a method of another
        # family and a clean reassignment stay
        # clean.
        def handler(body):
            return (
                'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        embedded = 'type S struct { *http.Client }\n'
        for code in (
            handler(
                'var cl *http.Client\n'
                '    get := cl.Get\n    get(v)'
            ),
            handler(
                'cl := &http.Client{}\n'
                '    get := cl.Get\n    get(v)'
            ),
            handler(
                'get := http.DefaultClient.Get\n    get(v)'
            ),
            'func h(r *http.Request, cl *http.Client) {\n'
            '    v := r.FormValue("u")\n'
            '    get := cl.Get\n    get(v)\n}',
            embedded + handler(
                'var s S\n    get := s.Get\n    get(v)'
            ),
            handler(
                's.fetch = &http.Client{}\n'
                '    get := s.fetch.Get\n    get(v)'
            ),
            'type T struct { fetch *http.Client }\n'
            + handler(
                'var t T\n    get := t.fetch.Get\n'
                '    get(v)'
            ),
            handler(
                'var cls []*http.Client\n'
                '    get := cls[0].Get\n    get(v)'
            ),
            'func getClient() *http.Client { return nil }\n'
            + handler(
                'get := getClient().Get\n    get(v)'
            ),
            handler(
                'var x any\n'
                '    get := x.(*http.Client).Get\n'
                '    get(v)'
            ),
            handler(
                'get := (&http.Client{}).Get\n    get(v)'
            ),
            embedded + handler(
                'get := S{}.Get\n    get(v)'
            ),
            handler(
                'var cl *http.Client\n'
                '    get := cl.Get\n    get2 := get\n'
                '    get2(v)'
            ),
            handler(
                'var cl *http.Client\n'
                '    s.fetchFn = cl.Get\n'
                '    s.fetchFn(v)'
            ),
            handler(
                'var cl *http.Client\n'
                '    s.fetchFn = cl.Get\n'
                '    get := s.fetchFn\n    get(v)'
            ),
            handler(
                'var cl *http.Client\n'
                '    s := T{fetchFn: cl.Get}\n'
                '    s.fetchFn(v)'
            ),
            handler(
                'var cl *http.Client\n'
                '    var get func(string) '
                '(*http.Response, error) = cl.Get\n'
                '    get(v)'
            ),
            handler(
                'var cl *http.Client\n'
                '    get := (*http.Client).Get\n'
                '    get(cl, v)'
            ),
            handler(
                'var cl *http.Client\n'
                '    get := http.Client.Get\n'
                '    get(cl, v)'
            ),
            handler(
                'var cl *http.Client\n'
                '    (*http.Client).Get(cl, v)'
            ),
            handler(
                'var cl *http.Client\n'
                '    http.Client.Get(cl, v)'
            ),
            'type MyFetch = http.Client\n' + handler(
                'var cl *http.Client\n'
                '    get := (*MyFetch).Get\n'
                '    get(cl, v)'
            ),
            embedded + handler(
                'var s S\n    get := (*S).Get\n'
                '    get(s, v)'
            ),
            handler(
                'ch := make(chan *http.Client)\n'
                '    get := (<-ch).Get\n    get(v)'
            ),
            handler(
                'var cl *http.Client\n'
                '    post := cl.Post\n'
                '    post(v, "text/plain", nil)'
            ),
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)],
                ["SSRF-prone dynamic URL"],
                code,
            )
        for code in (
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    var d *net.Dialer\n'
            '    dial := d.Dial\n'
            '    dial("tcp", a)\n}',
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    var d *net.Dialer\n'
            '    dial := d.DialContext\n'
            '    dial(ctx, "tcp", a)\n}',
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    var res *net.Resolver\n'
            '    lookup := res.LookupHost\n'
            '    lookup(ctx, a)\n}',
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    var res *net.Resolver\n'
            '    lookup := res.LookupSRV\n'
            '    lookup(ctx, "s", "tcp", a)\n}',
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    var d *net.Dialer\n'
            '    dial := (*net.Dialer).Dial\n'
            '    dial(d, "tcp", a)\n}',
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)],
                ["SSRF-prone dynamic network address"],
                code,
            )
        for code in (
            handler(
                'var cl *other.Client\n'
                '    get := cl.Get\n    get(v)'
            ),
            'type MyFetch http.Client\n' + handler(
                'var cl *MyFetch\n'
                '    get := cl.Get\n    get(v)'
            ),
            'type MyFetch http.Client\n' + handler(
                'var cl *MyFetch\n'
                '    get := (*MyFetch).Get\n'
                '    get(cl, v)'
            ),
            handler(
                'var cl *http.Client\n'
                '    get := cl.Get\n'
                '    get("https://example.com")'
            ),
            handler(
                'var cl *http.Client\n'
                '    get := cl.Get\n    get = nil\n'
                '    get(v)'
            ),
            handler(
                'var cl *http.Client\n'
                '    get := (*http.Client).Get\n'
                '    get(cl, "https://example.com")'
            ),
            handler(
                'var cl *http.Client\n'
                '    get := (*http.Client).Get\n'
                '    get(v, "https://example.com")'
            ),
            handler(
                'var cl *http.Client\n'
                '    dial := cl.Dial\n'
                '    dial("tcp", v)'
            ),
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    var d *net.Dialer\n'
            '    dial := d.Dial\n'
            '    dial(a, "example.com:80")\n}',
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)], [], code
            )

    def test_source_go_type_switch_value_flagged(self):
        # A type-switch bound client, dialer or
        # resolver — switch cl := x.(type) with
        # case *http.Client — was remembered in no
        # position, so the case value reached a
        # request-named target clean. Each spelling
        # now flags; a multi-type case, the default
        # and nil clauses, another package's value,
        # a defined type and a fixed target stay
        # clean, and a shadowed name's memory is
        # restored when the switch closes.
        def handler(body):
            return (
                'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        embedded = 'type S struct { *http.Client }\n'
        for code in (
            handler(
                'var x any\n'
                '    switch cl := x.(type) {\n'
                '    case *http.Client:\n'
                '        cl.Get(v)\n    }'
            ),
            handler(
                'var x any\n'
                '    switch _ = x; cl := x.(type) {\n'
                '    case *http.Client:\n'
                '        cl.Get(v)\n    }'
            ),
            handler(
                'var x any\n'
                '    switch cl := x.(type) { '
                'case *http.Client: cl.Get(v) }'
            ),
            handler(
                'var x any\n'
                '    switch cls := x.(type) {\n'
                '    case []*http.Client:\n'
                '        cls[0].Get(v)\n    }'
            ),
            'type MyFetch = http.Client\n' + handler(
                'var x any\n'
                '    switch cl := x.(type) {\n'
                '    case *MyFetch:\n'
                '        cl.Get(v)\n    }'
            ),
            embedded + handler(
                'var x any\n'
                '    switch s := x.(type) {\n'
                '    case S:\n'
                '        s.Get(v)\n    }'
            ),
            handler(
                'var x any\n'
                '    switch s := x.(type) {\n'
                '    case struct { *http.Client }:\n'
                '        s.Get(v)\n    }'
            ),
            handler(
                'var x any\n'
                '    switch ch := x.(type) {\n'
                '    case chan *http.Client:\n'
                '        cl := <-ch\n'
                '        cl.Get(v)\n    }'
            ),
            handler(
                'var x any\n'
                '    switch chs := x.(type) {\n'
                '    case []chan *http.Client:\n'
                '        cl := <-chs[0]\n'
                '        cl.Get(v)\n    }'
            ),
            handler(
                'var x any\n'
                '    switch cl := x.(type) {\n'
                '    case string:\n'
                '        _ = cl\n'
                '    case *http.Client:\n'
                '        cl.Get(v)\n    }'
            ),
            handler(
                'var x any\n'
                '    switch cl := x.(type) {\n'
                '    case *http.Client:\n'
                '        get := cl.Get\n'
                '        get(v)\n    }'
            ),
            handler(
                'cl := &http.Client{}\n'
                '    var x any\n'
                '    switch cl := x.(type) {\n'
                '    case string:\n'
                '        _ = cl\n    }\n'
                '    cl.Get(v)'
            ),
            handler(
                'var x any\n'
                '    ch := make(chan *http.Client)\n'
                '    switch cl := x.(type) {\n'
                '    case *http.Client:\n'
                '        select {\n'
                '        case c2 := <-ch:\n'
                '            _ = c2\n        }\n'
                '        cl.Get(v)\n    }'
            ),
            handler(
                'var x any\n'
                '    switch cl := x.(type) {\n'
                '    case *http.Client:\n'
                '        switch y := x.(type) {\n'
                '        case string:\n'
                '            _ = y\n        }\n'
                '        cl.Get(v)\n    }'
            ),
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)],
                ["SSRF-prone dynamic URL"],
                code,
            )
        for code in (
            handler(
                'var x any\n'
                '    switch d := x.(type) {\n'
                '    case *net.Dialer:\n'
                '        d.Dial("tcp", v)\n    }'
            ),
            handler(
                'var x any\n'
                '    switch rs := x.(type) {\n'
                '    case *net.Resolver:\n'
                '        rs.LookupHost(nil, v)\n    }'
            ),
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)],
                ["SSRF-prone dynamic network address"],
                code,
            )
        for code in (
            handler(
                'var x any\n'
                '    switch cl := x.(type) {\n'
                '    case *http.Client, *net.Dialer:\n'
                '        cl.Get(v)\n    }'
            ),
            handler(
                'var x any\n'
                '    switch cl := x.(type) {\n'
                '    case *http.Client:\n'
                '        _ = cl\n'
                '    case string:\n'
                '        cl.Get(v)\n    }'
            ),
            handler(
                'var x any\n'
                '    switch cl := x.(type) {\n'
                '    default:\n'
                '        cl.Get(v)\n    }'
            ),
            handler(
                'var x any\n'
                '    switch cl := x.(type) {\n'
                '    case nil:\n'
                '        cl.Get(v)\n    }'
            ),
            handler(
                'var x any\n'
                '    switch cl := x.(type) {\n'
                '    case *other.Client:\n'
                '        cl.Get(v)\n    }'
            ),
            'type MyFetch http.Client\n' + handler(
                'var x any\n'
                '    switch cl := x.(type) {\n'
                '    case *MyFetch:\n'
                '        cl.Get(v)\n    }'
            ),
            handler(
                'var x any\n'
                '    switch cl := x.(type) {\n'
                '    case *http.Client:\n'
                '        cl.Get("https://example.com")\n'
                '    }'
            ),
            handler(
                'var x any\n'
                '    switch cl := x.(type) {\n'
                '    case *net.Dialer:\n'
                '        cl.Get(v)\n    }'
            ),
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)], [], code
            )

    def test_source_go_channel_collection_receive_flagged(self):
        # A client, dialer or resolver received
        # from an element of a collection of
        # channels — cl := <-chs[0] — was remembered
        # in no position, so the received value
        # reached a request-named target clean.
        # Each spelling now flags; another
        # package's value, a defined element type,
        # a send-only element channel, a fixed
        # target, a receive from the collection
        # itself, the range index and a clean
        # reassignment stay clean.
        def handler(body):
            return (
                'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        embedded = 'type S struct { *http.Client }\n'
        for code in (
            'func h(r *http.Request, '
            'chs []chan *http.Client) {\n'
            '    v := r.FormValue("u")\n'
            '    cl := <-chs[0]\n    cl.Get(v)\n}',
            'func h(r *http.Request, '
            'chs ...chan *http.Client) {\n'
            '    v := r.FormValue("u")\n'
            '    cl := <-chs[0]\n    cl.Get(v)\n}',
            handler(
                'chs := []chan *http.Client'
                '{make(chan *http.Client)}\n'
                '    cl := <-chs[0]\n    cl.Get(v)'
            ),
            handler(
                'chs := []chan *http.Client{}\n'
                '    (<-chs[0]).Get(v)'
            ),
            handler(
                'm := map[string]chan *http.Client{}\n'
                '    cl := <-m["a"]\n    cl.Get(v)'
            ),
            handler(
                'var chs []chan *http.Client\n'
                '    cl := <-chs[0]\n    cl.Get(v)'
            ),
            handler(
                'var (\n'
                '        chs []chan *http.Client\n'
                '    )\n'
                '    cl := <-chs[0]\n    cl.Get(v)'
            ),
            handler(
                'chs := make([]chan *http.Client, 0)\n'
                '    cl := <-chs[0]\n    cl.Get(v)'
            ),
            'type Chs []chan *http.Client\n' + handler(
                'var chs Chs\n'
                '    cl := <-chs[0]\n    cl.Get(v)'
            ),
            'type Chs = []chan *http.Client\n' + handler(
                'chs := Chs{}\n'
                '    cl := <-chs[0]\n    cl.Get(v)'
            ),
            'type Ch = chan *http.Client\n' + handler(
                'chs := []Ch{}\n'
                '    cl := <-chs[0]\n    cl.Get(v)'
            ),
            'type T struct { chs []chan *http.Client }\n'
            + handler(
                'var t T\n'
                '    cl := <-t.chs[0]\n    cl.Get(v)'
            ),
            handler(
                's.chs = []chan *http.Client{}\n'
                '    cl := <-s.chs[0]\n    cl.Get(v)'
            ),
            'type T struct { chs []chan *http.Client }\n'
            + handler(
                't := T{chs: []chan *http.Client{}}\n'
                '    cl := <-t.chs[0]\n    cl.Get(v)'
            ),
            'func getChs() []chan *http.Client '
            '{ return nil }\n' + handler(
                'chs := getChs()\n'
                '    cl := <-chs[0]\n    cl.Get(v)'
            ),
            'func getChs() []chan *http.Client '
            '{ return nil }\n' + handler(
                'cl := <-getChs()[0]\n    cl.Get(v)'
            ),
            'func getChs() ([]chan *http.Client, error) '
            '{\n    return nil, nil\n}\n' + handler(
                'chs, err := getChs()\n    _ = err\n'
                '    cl := <-chs[0]\n    cl.Get(v)'
            ),
            handler(
                'var x any\n'
                '    chs := x.([]chan *http.Client)\n'
                '    cl := <-chs[0]\n    cl.Get(v)'
            ),
            handler(
                'var x any\n'
                '    cl := <-x.([]chan *http.Client)[0]\n'
                '    cl.Get(v)'
            ),
            handler(
                'var chs []chan *http.Client\n'
                '    chs = append(chs, '
                'make(chan *http.Client))\n'
                '    cl := <-chs[0]\n    cl.Get(v)'
            ),
            handler(
                'chs := make([]chan *http.Client, 1)\n'
                '    chs[0] = make(chan *http.Client)\n'
                '    cl := <-chs[0]\n    cl.Get(v)'
            ),
            handler(
                'chs := []chan *http.Client{}\n'
                '    chs2 := chs\n'
                '    cl := <-chs2[0]\n    cl.Get(v)'
            ),
            handler(
                'chs := []chan *http.Client{}\n'
                '    sub := chs[:]\n'
                '    cl := <-sub[0]\n    cl.Get(v)'
            ),
            handler(
                'chs := []chan *http.Client{}\n'
                '    cl, ok := <-chs[0]\n    _ = ok\n'
                '    cl.Get(v)'
            ),
            handler(
                'm := map[string]chan *http.Client{}\n'
                '    ch, ok := m["a"]\n    _ = ok\n'
                '    cl := <-ch\n    cl.Get(v)'
            ),
            handler(
                'chs := []chan *http.Client{}\n'
                '    select {\n'
                '    case cl := <-chs[0]:\n'
                '        cl.Get(v)\n    }'
            ),
            handler(
                'chs := []chan *http.Client{}\n'
                '    for _, ch := range chs {\n'
                '        cl := <-ch\n'
                '        cl.Get(v)\n    }'
            ),
            handler(
                'f := func(chs []chan *http.Client) {\n'
                '        cl := <-chs[0]\n'
                '        cl.Get(v)\n    }\n    _ = f'
            ),
            embedded + handler(
                'chs := []chan S{}\n'
                '    s := <-chs[0]\n    s.Get(v)'
            ),
            handler(
                'chs := []chan []*http.Client{}\n'
                '    cls := <-chs[0]\n'
                '    cls[0].Get(v)'
            ),
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)],
                ["SSRF-prone dynamic URL"],
                code,
            )
        for code in (
            handler(
                'm := make(map[string]chan *net.Dialer)\n'
                '    d := <-m["a"]\n'
                '    d.Dial("tcp", v)'
            ),
            handler(
                'chs := []chan *net.Resolver{}\n'
                '    rs := <-chs[0]\n'
                '    rs.LookupHost(nil, v)'
            ),
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)],
                ["SSRF-prone dynamic network address"],
                code,
            )
        for code in (
            handler(
                'chs := []chan<- *http.Client{}\n'
                '    cl := <-chs[0]\n    cl.Get(v)'
            ),
            handler(
                'chs := []chan *other.Client{}\n'
                '    cl := <-chs[0]\n    cl.Get(v)'
            ),
            'type MyFetch http.Client\n' + handler(
                'chs := []chan *MyFetch{}\n'
                '    cl := <-chs[0]\n    cl.Get(v)'
            ),
            handler(
                'chs := []chan *http.Client{}\n'
                '    cl := <-chs[0]\n'
                '    cl.Get("https://example.com")'
            ),
            handler(
                'chs := []chan *http.Client{}\n'
                '    chs = nil\n'
                '    cl := <-chs[0]\n    cl.Get(v)'
            ),
            handler(
                'chs := []chan *http.Client{}\n'
                '    cl := <-chs\n    cl.Get(v)'
            ),
            handler(
                'chs := []chan *http.Client{}\n'
                '    for ch := range chs {\n'
                '        cl := <-ch\n'
                '        cl.Get(v)\n    }'
            ),
            handler(
                'chs := []chan *net.Dialer{}\n'
                '    d := <-chs[0]\n    d.Get(v)'
            ),
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)], [], code
            )

    def test_source_go_embedded_interface_method_flagged(self):
        # An interface carrying the exact signature
        # of a client, dialer or resolver method —
        # and a struct or interface embedding one —
        # was remembered in no position, so the
        # promoted call reached a request-named
        # target clean. Each spelling now flags;
        # another package's embedded interface, a
        # signature that does not match, a fixed
        # target, a request value as the network
        # name, a method of another family, an own
        # method shadowing the promoted one, an
        # ambiguous double embedding and a clean
        # reassignment stay clean.
        def handler(body):
            return (
                'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        getter = (
            'type Getter interface { '
            'Get(string) (*http.Response, error) }\n'
        )
        for code in (
            getter + handler('var g Getter\n    g.Get(v)'),
            getter + 'type S struct { Getter }\n'
            + handler('var s S\n    s.Get(v)'),
            getter + 'type Fetcher interface { Getter }\n'
            + handler('var f Fetcher\n    f.Get(v)'),
            handler(
                'var g interface { '
                'Get(string) (*http.Response, error) }\n'
                '    g.Get(v)'
            ),
            getter
            + 'func h(r *http.Request, g Getter) {\n'
            '    v := r.FormValue("u")\n'
            '    g.Get(v)\n}',
            getter + 'type T struct { fetch Getter }\n'
            + handler('var t T\n    t.fetch.Get(v)'),
            getter + handler(
                'var gs []Getter\n    gs[0].Get(v)'
            ),
            getter + 'type MyGetter = Getter\n'
            + handler('var g MyGetter\n    g.Get(v)'),
            getter + 'type S struct { Getter }\n'
            + handler('S{}.Get(v)'),
            getter
            + 'func getGetter() Getter { return nil }\n'
            + handler('getGetter().Get(v)'),
            getter + handler(
                'var x any\n    x.(Getter).Get(v)'
            ),
            getter + handler(
                'var g Getter\n    get := g.Get\n    get(v)'
            ),
            getter + handler(
                'var gs []Getter\n'
                '    for _, g := range gs { g.Get(v) }'
            ),
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)],
                ["SSRF-prone dynamic URL"],
                code,
            )
        for code in (
            'type Dialer interface { '
            'Dial(string, string) (net.Conn, error) }\n'
            'func h(c *gin.Context, d Dialer) {\n'
            '    a := c.Query("a")\n'
            '    d.Dial("tcp", a)\n}',
            'type Resolver interface { '
            'LookupHost(context.Context, string) '
            '([]string, error) }\n'
            'func h(c *gin.Context, res Resolver) {\n'
            '    a := c.Query("a")\n'
            '    res.LookupHost(ctx, a)\n}',
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)],
                ["SSRF-prone dynamic network address"],
                code,
            )
        for code in (
            'type S struct { other.Getter }\n'
            + handler('var s S\n    s.Get(v)'),
            'type Getter interface { '
            'Get(string) (string, error) }\n'
            + handler('var g Getter\n    g.Get(v)'),
            getter + handler(
                'var g Getter\n'
                '    g.Get("https://example.com")'
            ),
            getter + handler(
                'var g Getter\n'
                '    g.Post(v, "text/plain", nil)'
            ),
            getter + 'type S struct { Getter }\n'
            'func (s S) Get(string) '
            '(*http.Response, error) '
            '{ return nil, nil }\n'
            + handler('var s S\n    s.Get(v)'),
            getter
            + 'type Getter2 interface { '
            'Get(string) (*http.Response, error) }\n'
            'type S struct { Getter; Getter2 }\n'
            + handler('var s S\n    s.Get(v)'),
            getter + handler(
                'var g Getter\n    g = nil\n    g.Get(v)'
            ),
            'type Dialer interface { '
            'Dial(string, string) (net.Conn, error) }\n'
            'func h(c *gin.Context, d Dialer) {\n'
            '    a := c.Query("a")\n'
            '    d.Dial(a, "example.com:80")\n}',
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)], [], code
            )

    def test_source_go_method_value_collection_flagged(self):
        # A method value held in a collection — or
        # in a returned literal's field, remembered
        # by field name — was tracked in no
        # position, so calling the element or the
        # field reached a request-named target
        # clean. Each spelling now flags; another
        # package's value, a defined type, a fixed
        # target, a request value as the network
        # name, a method of another family and a
        # clean reassignment stay clean.
        def handler(body):
            return (
                'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        fn = 'func(string) (*http.Response, error)'
        for code in (
            handler(
                'var cl *http.Client\n'
                f'    fns := []{fn}{{cl.Get}}\n'
                '    fns[0](v)'
            ),
            handler(
                'var cl *http.Client\n'
                f'    fns := map[string]{fn}'
                '{"a": cl.Get}\n'
                '    fns["a"](v)'
            ),
            handler(
                'var cl *http.Client\n'
                f'    var fns []{fn}\n'
                '    fns = append(fns, cl.Get)\n'
                '    fns[0](v)'
            ),
            handler(
                'var cl *http.Client\n'
                f'    fns := make([]{fn}, 1)\n'
                '    fns[0] = cl.Get\n'
                '    fns[0](v)'
            ),
            handler(
                'var cl *http.Client\n'
                f'    fns := []{fn}{{cl.Get}}\n'
                '    for _, fn := range fns { fn(v) }'
            ),
            handler(
                'var cl *http.Client\n'
                f'    s.fetchFns = []{fn}{{cl.Get}}\n'
                '    s.fetchFns[0](v)'
            ),
            'type Fns []' + fn + '\n' + handler(
                'var cl *http.Client\n'
                '    fns := Fns{cl.Get}\n'
                '    fns[0](v)'
            ),
            'func newT(cl *http.Client) *T {\n'
            '    return &T{fetchFn: cl.Get}\n}\n'
            + handler('x.fetchFn(v)'),
            'func newT(cl *http.Client) *T {\n'
            '    return &T{\n'
            f'        fetchFns: []{fn}{{cl.Get}},\n'
            '    }\n}\n'
            + handler('x.fetchFns[0](v)'),
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)],
                ["SSRF-prone dynamic URL"],
                code,
            )
        for code in (
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    var d *net.Dialer\n'
            '    fns := []func(string, string) '
            '(net.Conn, error){d.Dial}\n'
            '    fns[0]("tcp", a)\n}',
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    var res *net.Resolver\n'
            '    fns := map[string]func('
            'context.Context, string) '
            '([]string, error){"a": res.LookupHost}\n'
            '    fns["a"](ctx, a)\n}',
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)],
                ["SSRF-prone dynamic network address"],
                code,
            )
        for code in (
            handler(
                'var cl *other.Client\n'
                f'    fns := []{fn}{{cl.Get}}\n'
                '    fns[0](v)'
            ),
            'type MyFetch http.Client\n' + handler(
                'var cl *MyFetch\n'
                f'    fns := []{fn}{{cl.Get}}\n'
                '    fns[0](v)'
            ),
            handler(
                'var cl *http.Client\n'
                f'    fns := []{fn}{{cl.Get}}\n'
                '    fns[0]("https://example.com")'
            ),
            handler(
                'var cl *http.Client\n'
                f'    fns := []{fn}{{cl.Get}}\n'
                '    fns = nil\n'
                '    fns[0](v)'
            ),
            handler(
                'var cl *http.Client\n'
                '    fns := []func(string, string) '
                '(net.Conn, error){cl.Dial}\n'
                '    fns[0]("tcp", v)'
            ),
            'func newT(cl *http.Client) *T {\n'
            '    return &T{fetchFn: cl.Get}\n}\n'
            + handler('x.fetchFn = nil\n    x.fetchFn(v)'),
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    var d *net.Dialer\n'
            '    fns := []func(string, string) '
            '(net.Conn, error){d.Dial}\n'
            '    fns[0](a, "example.com:80")\n}',
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)], [], code
            )

    def test_source_go_channel_received_interface_flagged(self):
        # An interface value received from a
        # channel — g := <-ch where ch is a chan
        # Getter carrying the exact client
        # signature — was remembered in no
        # position, so the received value reached
        # a request-named target clean. Each
        # spelling now flags; another package's
        # interface, a signature that does not
        # match, a defined client type, a
        # send-only channel, a fixed target, a
        # request value as the network name, a
        # method of another family, a collection
        # received without an element and clean
        # reassignments stay clean.
        def handler(body):
            return (
                'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        getter = (
            'type Getter interface { '
            'Get(string) (*http.Response, error) }\n'
        )
        for code in (
            getter
            + 'func h(r *http.Request, ch chan Getter) {\n'
            '    v := r.FormValue("u")\n'
            '    g := <-ch\n    g.Get(v)\n}',
            getter
            + 'func h(r *http.Request, ch <-chan Getter) {\n'
            '    v := r.FormValue("u")\n'
            '    g := <-ch\n    g.Get(v)\n}',
            getter + handler(
                'ch := make(chan Getter)\n'
                '    g := <-ch\n    g.Get(v)'
            ),
            getter + handler(
                'ch := make(chan Getter, 1)\n'
                '    g, ok := <-ch\n    _ = ok\n'
                '    g.Get(v)'
            ),
            getter + handler(
                'var ch chan Getter\n'
                '    g := <-ch\n    g.Get(v)'
            ),
            getter + handler(
                'var (\n        ch chan Getter\n'
                '    )\n    g := <-ch\n    g.Get(v)'
            ),
            getter + handler(
                'var ch, ch2 chan Getter\n'
                '    g := <-ch2\n    g.Get(v)'
            ),
            getter
            + 'func h(r *http.Request, ch chan Getter) {\n'
            '    v := r.FormValue("u")\n'
            '    (<-ch).Get(v)\n}',
            getter
            + 'func h(r *http.Request, ch chan Getter) {\n'
            '    v := r.FormValue("u")\n'
            '    for g := range ch {\n'
            '        g.Get(v)\n    }\n}',
            getter
            + 'func h(r *http.Request, ch chan Getter) {\n'
            '    v := r.FormValue("u")\n'
            '    select {\n    case g := <-ch:\n'
            '        g.Get(v)\n    }\n}',
            getter + handler(
                'ch := make(chan Getter)\n'
                '    if g := <-ch; g != nil {\n'
                '        g.Get(v)\n    }'
            ),
            handler(
                'ch := make(chan interface { '
                'Get(string) (*http.Response, error) })\n'
                '    g := <-ch\n    g.Get(v)'
            ),
            getter + 'type S struct { Getter }\n'
            + handler(
                'ch := make(chan S)\n'
                '    s := <-ch\n    s.Get(v)'
            ),
            getter + 'type Fetcher interface { Getter }\n'
            + handler(
                'ch := make(chan Fetcher)\n'
                '    f := <-ch\n    f.Get(v)'
            ),
            getter + handler(
                'ch := make(chan struct { Getter })\n'
                '    s := <-ch\n    s.Get(v)'
            ),
            getter + handler(
                'ch := make(chan []Getter)\n'
                '    gs := <-ch\n    gs[0].Get(v)'
            ),
            getter
            + 'func h(r *http.Request, ch chan []Getter) {\n'
            '    v := r.FormValue("u")\n'
            '    (<-ch)[0].Get(v)\n}',
            getter + 'type T struct { ch chan Getter }\n'
            + handler(
                'var t T\n    g := <-t.ch\n    g.Get(v)'
            ),
            getter + handler(
                's.ch = make(chan Getter)\n'
                '    g := <-s.ch\n    g.Get(v)'
            ),
            getter
            + 'func getCh() chan Getter { return nil }\n'
            + handler('g := <-getCh()\n    g.Get(v)'),
            getter
            + 'func getCh() (chan Getter, error) {\n'
            '    return nil, nil\n}\n' + handler(
                'ch, err := getCh()\n    _ = err\n'
                '    g := <-ch\n    g.Get(v)'
            ),
            getter + 'type MyGetter = Getter\n'
            + handler(
                'ch := make(chan MyGetter)\n'
                '    g := <-ch\n    g.Get(v)'
            ),
            getter + 'type MyGetter Getter\n'
            + handler(
                'ch := make(chan MyGetter)\n'
                '    g := <-ch\n    g.Get(v)'
            ),
            getter + 'type Ch = chan Getter\n'
            + handler(
                'var ch Ch\n    g := <-ch\n    g.Get(v)'
            ),
            getter + 'type Ch chan Getter\n'
            + handler(
                'var ch Ch\n    g := <-ch\n    g.Get(v)'
            ),
            getter + handler(
                'var x any\n'
                '    g := <-x.(chan Getter)\n    g.Get(v)'
            ),
            getter + handler(
                'ch := make(chan Getter)\n'
                '    ch2 := ch\n    g := <-ch2\n'
                '    g.Get(v)'
            ),
            getter + handler(
                'ch := make(chan Getter)\n'
                '    s.fetch = <-ch\n    s.fetch.Get(v)'
            ),
            getter + handler(
                'f := func(ch chan Getter) {\n'
                '        g := <-ch\n'
                '        g.Get(v)\n    }\n    _ = f'
            ),
            getter
            + 'func h(r *http.Request) (ch chan Getter) {\n'
            '    v := r.FormValue("u")\n'
            '    g := <-ch\n    g.Get(v)\n    return\n}',
            getter + handler(
                'ch := make(chan Getter)\n'
                '    g := <-ch\n    get := g.Get\n'
                '    get(v)'
            ),
            getter + handler(
                'chs := []chan Getter{make(chan Getter)}\n'
                '    g := <-chs[0]\n    g.Get(v)'
            ),
            getter + handler(
                'var chs []chan Getter\n'
                '    for _, ch := range chs {\n'
                '        g := <-ch\n        g.Get(v)\n    }'
            ),
            getter + handler(
                'var x any\n'
                '    switch ch := x.(type) {\n'
                '    case chan Getter:\n'
                '        g := <-ch\n        g.Get(v)\n    }'
            ),
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)],
                ["SSRF-prone dynamic URL"],
                code,
            )
        for code in (
            'type Dialer interface { '
            'Dial(string, string) (net.Conn, error) }\n'
            'func h(c *gin.Context, ch chan Dialer) {\n'
            '    a := c.Query("a")\n'
            '    d := <-ch\n    d.Dial("tcp", a)\n}',
            'type Resolver interface { '
            'LookupHost(context.Context, string) '
            '([]string, error) }\n'
            'func h(c *gin.Context, ch chan Resolver) {\n'
            '    a := c.Query("a")\n'
            '    res := <-ch\n'
            '    res.LookupHost(ctx, a)\n}',
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)],
                ["SSRF-prone dynamic network address"],
                code,
            )
        for code in (
            handler(
                'ch := make(chan other.Getter)\n'
                '    g := <-ch\n    g.Get(v)'
            ),
            'type Getter interface { '
            'Get(string) (string, error) }\n'
            + handler(
                'ch := make(chan Getter)\n'
                '    g := <-ch\n    g.Get(v)'
            ),
            'type MyFetch http.Client\n' + handler(
                'ch := make(chan *MyFetch)\n'
                '    cl := <-ch\n    cl.Get(v)'
            ),
            getter
            + 'func h(r *http.Request, ch chan<- Getter) {\n'
            '    v := r.FormValue("u")\n'
            '    g := <-ch\n    g.Get(v)\n}',
            getter + handler(
                'ch := make(chan Getter)\n'
                '    g := <-ch\n'
                '    g.Get("https://example.com")'
            ),
            getter + handler(
                'ch := make(chan Getter)\n'
                '    g := <-ch\n'
                '    g.Post(v, "text/plain", nil)'
            ),
            getter + handler(
                'ch := make(chan Getter)\n'
                '    g := <-ch\n    g = nil\n'
                '    g.Get(v)'
            ),
            getter + handler(
                'ch := make(chan Getter)\n'
                '    ch = make(chan string)\n'
                '    g := <-ch\n    g.Get(v)'
            ),
            getter + handler(
                'ch := make(chan []Getter)\n'
                '    g := <-ch\n    g.Get(v)'
            ),
            'type Dialer interface { '
            'Dial(string, string) (net.Conn, error) }\n'
            'func h(c *gin.Context, ch chan Dialer) {\n'
            '    a := c.Query("a")\n'
            '    d := <-ch\n'
            '    d.Dial(a, "example.com:80")\n}',
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)], [], code
            )

    def test_source_go_helper_method_value_collection_flagged(self):
        # A helper returning a collection of
        # method values was remembered in no
        # position, so calling an element of its
        # result reached a request-named target
        # clean. Each spelling now flags; another
        # package's value, a defined type, a fixed
        # target, a request value as the network
        # name, a method of another family and
        # clean reassignments stay clean.
        def handler(body):
            return (
                'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        fn = 'func(string) (*http.Response, error)'
        getter = (
            'type Getter interface { '
            'Get(string) (*http.Response, error) }\n'
        )
        for code in (
            f'func getFns(cl *http.Client) []{fn} '
            f'{{ return []{fn}{{cl.Get}} }}\n'
            + handler('fns := getFns(cl)\n    fns[0](v)'),
            f'func getFns(cl *http.Client) []{fn} '
            f'{{ return []{fn}{{cl.Get}} }}\n'
            + handler('getFns(cl)[0](v)'),
            f'func getFns(cl *http.Client) map[string]{fn} '
            f'{{ return map[string]{fn}'
            '{"a": cl.Get} }\n'
            + handler('fns := getFns(cl)\n    fns["a"](v)'),
            f'func getFns(cl *http.Client) []{fn} {{\n'
            f'    fns := []{fn}{{cl.Get}}\n'
            '    return fns\n}\n'
            + handler('fns := getFns(cl)\n    fns[0](v)'),
            f'func getFns(cl *http.Client) []{fn} {{\n'
            f'    var fns []{fn}\n'
            '    fns = append(fns, cl.Get)\n'
            '    return fns\n}\n'
            + handler('fns := getFns(cl)\n    fns[0](v)'),
            f'func getFns(cl *http.Client) []{fn} {{\n'
            f'    fns := make([]{fn}, 1)\n'
            '    fns[0] = cl.Get\n'
            '    return fns\n}\n'
            + handler('fns := getFns(cl)\n    fns[0](v)'),
            f'func getFns(cl *http.Client) '
            f'([]{fn}, error) '
            f'{{ return []{fn}{{cl.Get}}, nil }}\n'
            + handler(
                'fns, err := getFns(cl)\n    _ = err\n'
                '    fns[0](v)'
            ),
            f'func getFns(cl *http.Client) '
            f'(error, []{fn}) '
            f'{{ return nil, []{fn}{{cl.Get}} }}\n'
            + handler(
                'err, fns := getFns(cl)\n    _ = err\n'
                '    fns[0](v)'
            ),
            f'func getFns(cl *http.Client) '
            f'(fns []{fn}) {{\n'
            f'    fns = []{fn}{{cl.Get}}\n'
            '    return\n}\n'
            + handler('fns := getFns(cl)\n    fns[0](v)'),
            f'func getFns(cl *http.Client) []{fn} '
            f'{{ return []{fn}{{cl.Get}} }}\n'
            + handler(
                'for _, fn := range getFns(cl) { fn(v) }'
            ),
            f'type Fns []{fn}\n'
            'func getFns(cl *http.Client) Fns '
            '{ return Fns{cl.Get} }\n'
            + handler('fns := getFns(cl)\n    fns[0](v)'),
            f'func getFns(cl *http.Client) []{fn} '
            f'{{ return []{fn}{{cl.Get}} }}\n'
            + handler(
                's.fns = getFns(cl)\n    s.fns[0](v)'
            ),
            f'func getFns() []{fn} {{\n'
            '    cl := &http.Client{}\n'
            f'    return []{fn}{{cl.Get}}\n}}\n'
            + handler('fns := getFns()\n    fns[0](v)'),
            f'func getFns() []{fn} '
            f'{{ return []{fn}'
            '{http.DefaultClient.Get} }\n'
            + handler('fns := getFns()\n    fns[0](v)'),
            getter
            + f'func getFns(g Getter) []{fn} '
            f'{{ return []{fn}{{g.Get}} }}\n'
            + handler('fns := getFns(g)\n    fns[0](v)'),
            'type S struct { *http.Client }\n'
            + f'func getFns(s S) []{fn} '
            f'{{ return []{fn}{{s.Get}} }}\n'
            + handler('fns := getFns(s)\n    fns[0](v)'),
            f'func getFns(cl *http.Client) []{fn} {{\n'
            f'    return []{fn}{{\n'
            '        cl.Get,\n    }\n}\n'
            + handler('fns := getFns(cl)\n    fns[0](v)'),
            f'func inner(cl *http.Client) []{fn} '
            f'{{ return []{fn}{{cl.Get}} }}\n'
            f'func getFns(cl *http.Client) []{fn} '
            '{ return inner(cl) }\n'
            + handler('fns := getFns(cl)\n    fns[0](v)'),
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)],
                ["SSRF-prone dynamic URL"],
                code,
            )
        for code in (
            'func getFns(d *net.Dialer) '
            '[]func(string, string) (net.Conn, error) '
            '{ return []func(string, string) '
            '(net.Conn, error){d.Dial} }\n'
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    fns := getFns(d)\n'
            '    fns[0]("tcp", a)\n}',
            'func getFns(res *net.Resolver) '
            '[]func(context.Context, string) '
            '([]string, error) '
            '{ return []func(context.Context, string) '
            '([]string, error){res.LookupHost} }\n'
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    fns := getFns(res)\n'
            '    fns[0](ctx, a)\n}',
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)],
                ["SSRF-prone dynamic network address"],
                code,
            )
        for code in (
            f'func getFns(cl *other.Client) []{fn} '
            f'{{ return []{fn}{{cl.Get}} }}\n'
            + handler('fns := getFns(cl)\n    fns[0](v)'),
            'type MyFetch http.Client\n'
            + f'func getFns(cl *MyFetch) []{fn} '
            f'{{ return []{fn}{{cl.Get}} }}\n'
            + handler('fns := getFns(cl)\n    fns[0](v)'),
            f'func getFns(cl *http.Client) []{fn} '
            f'{{ return []{fn}{{cl.Get}} }}\n'
            + handler(
                'fns := getFns(cl)\n'
                '    fns[0]("https://example.com")'
            ),
            'func getFns(cl *http.Client) '
            '[]func(string, string) (net.Conn, error) '
            '{ return []func(string, string) '
            '(net.Conn, error){cl.Dial} }\n'
            + handler('fns := getFns(cl)\n    fns[0]("tcp", v)'),
            f'func getFns(cl *http.Client) []{fn} '
            f'{{ return []{fn}{{cl.Get}} }}\n'
            + handler(
                'fns := getFns(cl)\n    fns = nil\n'
                '    fns[0](v)'
            ),
            f'func getFns(cl *http.Client) []{fn} {{\n'
            f'    fns := []{fn}{{cl.Get}}\n'
            '    fns = nil\n    return fns\n}\n'
            + handler('fns := getFns(cl)\n    fns[0](v)'),
            'func getFns(d *net.Dialer) '
            '[]func(string, string) (net.Conn, error) '
            '{ return []func(string, string) '
            '(net.Conn, error){d.Dial} }\n'
            'func h(c *gin.Context) {\n'
            '    a := c.Query("a")\n'
            '    fns := getFns(d)\n'
            '    fns[0](a, "example.com:80")\n}',
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)], [], code
            )

    def test_source_go_ambiguous_embedded_method_clean(self):
        # A struct embedding both a network value
        # and an interface carrying the same method
        # promotes it from two sources at the same
        # depth, so the selector is ambiguous and
        # was flagged anyway. The ambiguous method
        # now stays clean in every spelling, while
        # the value's other methods, the explicit
        # embedded selectors and a shallower source
        # still flag.
        def handler(body):
            return (
                'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        getter = (
            'type Getter interface { '
            'Get(string) (*http.Response, error) }\n'
        )
        mixed = getter + 'type S struct { *http.Client; Getter }\n'
        for code in (
            mixed + handler('var s S\n    s.Get(v)'),
            getter + 'type S struct { Getter; *http.Client }\n'
            + handler('var s S\n    s.Get(v)'),
            getter + 'type S struct {\n    *http.Client\n'
            '    Getter\n}\n' + handler('var s S\n    s.Get(v)'),
            'type DialerI interface { '
            'Dial(string, string) (net.Conn, error) }\n'
            'type S struct { *net.Dialer; DialerI }\n'
            + handler('var s S\n    s.Dial("tcp", v)'),
            'type Looker interface { LookupHost('
            'context.Context, string) ([]string, error) }\n'
            'type S struct { *net.Resolver; Looker }\n'
            + handler('var s S\n    s.LookupHost(nil, v)'),
            getter + 'type T struct { Getter }\n'
            'type U struct { *http.Client }\n'
            'type S struct { T; U }\n'
            + handler('var s S\n    s.Get(v)'),
            mixed + 'type A = S\n' + handler('var a A\n    a.Get(v)'),
            mixed + 'type D S\n' + handler('var d D\n    d.Get(v)'),
            mixed + 'type O struct { S }\n'
            + handler('var o O\n    o.Get(v)'),
            mixed + 'func makeS() S { return S{} }\n'
            + handler('s := makeS()\n    s.Get(v)'),
            mixed + handler(
                'ch := make(chan S)\n    s := <-ch\n    s.Get(v)'
            ),
            mixed + 'type W struct { s S }\n'
            + handler('var w2 W\n    w2.s.Get(v)'),
            mixed + 'func h(w http.ResponseWriter, '
            'r *http.Request, s S) {\n'
            '    v := r.FormValue("u")\n    s.Get(v)\n}',
            mixed + handler('S{}.Get(v)'),
            mixed + handler('var x interface{}\n    x.(S).Get(v)'),
            mixed + handler('ss := []S{{}}\n    ss[0].Get(v)'),
            mixed + 'type SS []S\n'
            + handler('var ss SS\n    ss[0].Get(v)'),
            mixed + 'type SP *S\n' + handler('var s SP\n    s.Get(v)'),
            getter + 'type Fetcher interface { Getter }\n'
            'type S struct { *http.Client; Fetcher }\n'
            + handler('var s S\n    s.Get(v)'),
            getter + 'type C = http.Client\n'
            'type S struct { *C; Getter }\n'
            + handler('var s S\n    s.Get(v)'),
            getter + 'type (\n    S struct { *http.Client; Getter }\n)\n'
            + handler('var s S\n    s.Get(v)'),
            getter + handler(
                '(struct { *http.Client; Getter }{}).Get(v)'
            ),
            getter + handler(
                'var x interface{}\n'
                '    x.(struct { *http.Client; Getter }).Get(v)'
            ),
            mixed + handler(
                'var s S\n    get := s.Get\n    get(v)'
            ),
            mixed + handler(
                'var s S\n    get := S.Get\n    get(s, v)'
            ),
            mixed + handler(
                'var s S\n    s.Post("https://example.com", '
                '"text/plain", nil)'
            ),
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)], [], code
            )
        for code, title in (
            (mixed + handler(
                'var s S\n    s.Post(v, "text/plain", nil)'
            ), "SSRF-prone dynamic URL"),
            (mixed + handler('var s S\n    s.Client.Get(v)'),
             "SSRF-prone dynamic URL"),
            (mixed + handler('var s S\n    s.Getter.Get(v)'),
             "SSRF-prone dynamic URL"),
            (getter + 'type T struct { Getter }\n'
             'type S struct { *http.Client; T }\n'
             + handler('var s S\n    s.Get(v)'),
             "SSRF-prone dynamic URL"),
            (getter + 'type T struct { *http.Client }\n'
             'type S struct { Getter; T }\n'
             + handler('var s S\n    s.Get(v)'),
             "SSRF-prone dynamic URL"),
            ('type S struct { *http.Client }\n'
             + handler('var s S\n    s.Get(v)'),
             "SSRF-prone dynamic URL"),
            (getter + 'type S struct { Getter }\n'
             + handler('var s S\n    s.Get(v)'),
             "SSRF-prone dynamic URL"),
            (mixed + 'type A = S\n'
             + handler('var a A\n    a.Post(v, "text/plain", nil)'),
             "SSRF-prone dynamic URL"),
            (mixed + 'type SS []S\n'
             + handler('var ss SS\n    ss[0].Post(v, "text/plain", nil)'),
             "SSRF-prone dynamic URL"),
            (mixed + 'type SP *S\n'
             + handler('var s SP\n    s.Post(v, "text/plain", nil)'),
             "SSRF-prone dynamic URL"),
            (mixed + 'func makeS() S { return S{} }\n'
             + handler('s := makeS()\n    s.Post(v, "text/plain", nil)'),
             "SSRF-prone dynamic URL"),
            (mixed + handler(
                'ch := make(chan S)\n    s := <-ch\n'
                '    s.Post(v, "text/plain", nil)'
            ), "SSRF-prone dynamic URL"),
            (mixed + handler(
                'var s S\n    post := s.Post\n'
                '    post(v, "text/plain", nil)'
            ), "SSRF-prone dynamic URL"),
            (getter + handler(
                '(struct { *http.Client; Getter }{}).'
                'Post(v, "text/plain", nil)'
            ), "SSRF-prone dynamic URL"),
            ('type Getter interface { Get(string) error }\n'
             'type S struct { *http.Client; Getter }\n'
             + handler('var s S\n    s.Get(v)'),
             "SSRF-prone dynamic URL"),
            ('type DialerI interface { '
             'Dial(string, string) (net.Conn, error) }\n'
             'type S struct { *http.Client; DialerI }\n'
             + handler('var s S\n    s.Dial("tcp", v)'),
             "SSRF-prone dynamic network address"),
            ('type DialerI interface { '
             'Dial(string, string) (net.Conn, error) }\n'
             'type S struct { *net.Dialer; DialerI }\n'
             + handler('var s S\n    s.DialContext(nil, "tcp", v)'),
             "SSRF-prone dynamic network address"),
        ):
            self.assertIn(
                title, [f.title for f in audit_source(code)], code
            )

    def test_source_go_anonymous_mixed_embedding_clean(self):
        # An anonymous struct embedding both a
        # network value and an interface carrying
        # the same method promotes it ambiguously,
        # but in parameter, field and channel
        # positions the two memories were never
        # reconciled, so the ambiguous selector
        # flagged anyway (and a named channel type
        # flagged it while the remaining methods
        # stayed clean). The ambiguous method now
        # stays clean in each spelling, while the
        # remaining methods, the explicit embedded
        # selectors and a shallower source flag.
        def handler(body):
            return (
                'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        getter = (
            'type Getter interface { '
            'Get(string) (*http.Response, error) }\n'
        )
        anon = 'struct { *http.Client; Getter }'
        for code in (
            getter + 'func h(w http.ResponseWriter, '
            'r *http.Request, s ' + anon + ') {\n'
            '    v := r.FormValue("u")\n    s.Get(v)\n}',
            getter + 'func h(w http.ResponseWriter, '
            'r *http.Request, ss []' + anon + ') {\n'
            '    v := r.FormValue("u")\n    ss[0].Get(v)\n}',
            getter + handler(
                'f := func(s ' + anon + ') { s.Get(v) }\n'
                '    _ = f'
            ),
            getter + 'type W struct { s ' + anon + ' }\n'
            + handler('var w2 W\n    w2.s.Get(v)'),
            getter + 'type W struct { ss []' + anon + ' }\n'
            + handler('var w2 W\n    w2.ss[0].Get(v)'),
            getter + handler(
                'ch := make(chan ' + anon + ')\n'
                '    s := <-ch\n    s.Get(v)'
            ),
            getter + 'func h(w http.ResponseWriter, '
            'r *http.Request, ch chan ' + anon + ') {\n'
            '    v := r.FormValue("u")\n'
            '    s := <-ch\n    s.Get(v)\n}',
            getter + 'type Ch chan ' + anon + '\n'
            + handler('var ch Ch\n    s := <-ch\n    s.Get(v)'),
            getter + handler(
                'ch := make(chan ' + anon + ')\n'
                '    for s := range ch { s.Get(v) }'
            ),
            getter + handler(
                'ch := make(chan ' + anon + ')\n'
                '    select {\n    case s := <-ch:\n'
                '        s.Get(v)\n    default:\n    }'
            ),
            getter + 'type T struct { Getter }\n'
            'type U struct { *http.Client }\n'
            'func h(w http.ResponseWriter, '
            'r *http.Request, s struct { T; U }) {\n'
            '    v := r.FormValue("u")\n    s.Get(v)\n}',
            'type DialerI interface { '
            'Dial(string, string) (net.Conn, error) }\n'
            'func h(w http.ResponseWriter, '
            'r *http.Request, s struct { '
            '*net.Dialer; DialerI }) {\n'
            '    v := r.FormValue("u")\n'
            '    s.Dial("tcp", v)\n}',
            getter + 'func h(w http.ResponseWriter, '
            'r *http.Request, s ' + anon + ') {\n'
            '    v := r.FormValue("u")\n'
            '    get := s.Get\n    get(v)\n}',
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)], [], code
            )
        for code, title in (
            (getter + 'func h(w http.ResponseWriter, '
             'r *http.Request, s ' + anon + ') {\n'
             '    v := r.FormValue("u")\n'
             '    s.Post(v, "text/plain", nil)\n}',
             "SSRF-prone dynamic URL"),
            (getter + 'func h(w http.ResponseWriter, '
             'r *http.Request, s ' + anon + ') {\n'
             '    v := r.FormValue("u")\n'
             '    s.Client.Get(v)\n}',
             "SSRF-prone dynamic URL"),
            (getter + 'func h(w http.ResponseWriter, '
             'r *http.Request, s ' + anon + ') {\n'
             '    v := r.FormValue("u")\n'
             '    s.Getter.Get(v)\n}',
             "SSRF-prone dynamic URL"),
            (getter + 'type W struct { s ' + anon + ' }\n'
             + handler(
                 'var w2 W\n'
                 '    w2.s.Post(v, "text/plain", nil)'
             ), "SSRF-prone dynamic URL"),
            (getter + handler(
                'ch := make(chan ' + anon + ')\n'
                '    s := <-ch\n'
                '    s.Post(v, "text/plain", nil)'
            ), "SSRF-prone dynamic URL"),
            (getter + 'type Ch chan ' + anon + '\n'
             + handler(
                 'var ch Ch\n    s := <-ch\n'
                 '    s.Post(v, "text/plain", nil)'
             ), "SSRF-prone dynamic URL"),
            (getter + 'type T struct { Getter }\n'
             'func h(w http.ResponseWriter, '
             'r *http.Request, s struct { '
             '*http.Client; T }) {\n'
             '    v := r.FormValue("u")\n    s.Get(v)\n}',
             "SSRF-prone dynamic URL"),
            ('type DialerI interface { '
             'Dial(string, string) (net.Conn, error) }\n'
             'func h(w http.ResponseWriter, '
             'r *http.Request, s struct { '
             '*net.Dialer; DialerI }) {\n'
             '    v := r.FormValue("u")\n'
             '    s.DialContext(nil, "tcp", v)\n}',
             "SSRF-prone dynamic network address"),
        ):
            self.assertIn(
                title, [f.title for f in audit_source(code)], code
            )

    def test_source_go_select_case_scope_clean(self):
        # A select case binds its receive name for
        # that clause only, but the seeded memory
        # leaked into later clauses and past the
        # select, so a use there flagged a name
        # that was no longer the received value.
        # The shadowed outer memory is now restored
        # at the next clause and at the close,
        # while the case use itself, an assignment
        # to an outer name and a value handed out
        # of the clause still flag.
        def handler(body):
            return (
                'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        fixed = 'cl.Get("https://example.com")'
        for code in (
            handler(
                'ch := make(chan *http.Client)\n'
                '    select {\n    case cl := <-ch:\n'
                '        ' + fixed + '\n    default:\n    }\n'
                '    cl.Get(v)'
            ),
            handler(
                'ch := make(chan *http.Client)\n'
                '    select {\n    case cl := <-ch:\n'
                '        ' + fixed + '\n    default:\n'
                '        cl.Get(v)\n    }'
            ),
            handler(
                'ch := make(chan *http.Client)\n'
                '    dch := make(chan *net.Dialer)\n'
                '    select {\n    case cl := <-ch:\n'
                '        ' + fixed + '\n'
                '    case d := <-dch:\n'
                '        cl.Get(v)\n    }'
            ),
            handler(
                'ch := make(chan *http.Client)\n'
                '    select { case cl := <-ch: '
                + fixed + '; default: }\n'
                '    cl.Get(v)'
            ),
            handler(
                'ch := make(chan *http.Client)\n'
                '    select {\n'
                '    case cl, ok := <-ch:\n'
                '        ' + fixed + '\n    default:\n    }\n'
                '    cl.Get(v)'
            ),
            'type Getter interface { '
            'Get(string) (*http.Response, error) }\n'
            + handler(
                'ch := make(chan Getter)\n'
                '    select {\n    case g := <-ch:\n'
                '        g.Get("https://example.com")\n'
                '    default:\n    }\n'
                '    g.Get(v)'
            ),
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)], [], code
            )
        for code, title in (
            (handler(
                'ch := make(chan *http.Client)\n'
                '    select {\n    case cl := <-ch:\n'
                '        cl.Get(v)\n    default:\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'var cl *http.Client\n'
                '    ch := make(chan *http.Client)\n'
                '    select {\n    case cl = <-ch:\n'
                '        ' + fixed + '\n    default:\n    }\n'
                '    cl.Get(v)'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'var outer *http.Client\n'
                '    ch := make(chan *http.Client)\n'
                '    select {\n    case cl := <-ch:\n'
                '        outer = cl\n    default:\n    }\n'
                '    outer.Get(v)'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'cl := &http.Client{}\n'
                '    ch := make(chan *other.Client)\n'
                '    select {\n    case cl := <-ch:\n'
                '        cl.Get("https://example.com")\n'
                '    default:\n    }\n'
                '    cl.Get(v)'
            ), "SSRF-prone dynamic URL"),
        ):
            self.assertIn(
                title, [f.title for f in audit_source(code)], code
            )
        # The shadowing case use itself stays clean:
        # only the restored outer use flags.
        shadow = handler(
            'cl := &http.Client{}\n'
            '    ch := make(chan *other.Client)\n'
            '    select {\n    case cl := <-ch:\n'
            '        cl.Get(v)\n    default:\n    }\n'
            '    cl.Get(v)'
        )
        self.assertEqual(
            len(audit_source(shadow)), 1, shadow
        )

    def test_source_go_anonymous_mixed_seeding_flagged(self):
        # An anonymous struct embedding both a
        # network value and an interface carrying
        # the same method seeded nothing when it
        # was spelled as a helper result, a
        # one-line var, a literal assignment or a
        # type-switch case: the statement split at
        # the struct's field semicolon and the
        # helper signature truncated at its brace,
        # so even the remaining methods reached a
        # request-named target clean. Each spelling
        # now seeds the remaining methods while
        # the ambiguous selector stays clean.
        def handler(body):
            return (
                'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        getter = (
            'type Getter interface { '
            'Get(string) (*http.Response, error) }\n'
        )
        anon = 'struct { *http.Client; Getter }'
        for code in (
            getter + 'func mk() ' + anon + ' {\n'
            '    return ' + anon + '{}\n}\n'
            + handler('s := mk()\n    s.Get(v)'),
            getter + handler(
                'var s ' + anon + '\n    s.Get(v)'
            ),
            getter + handler(
                's := ' + anon + '{}\n    s.Get(v)'
            ),
            getter + handler(
                'var i interface{}\n'
                '    switch s := i.(type) {\n'
                '    case ' + anon + ':\n'
                '        s.Get(v)\n    }'
            ),
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)], [], code
            )
        for code, title in (
            (getter + 'func mk() ' + anon + ' {\n'
             '    return ' + anon + '{}\n}\n'
             + handler(
                 's := mk()\n'
                 '    s.Post(v, "text/plain", nil)'
             ), "SSRF-prone dynamic URL"),
            (getter + 'func mk() []' + anon
             + ' { return nil }\n'
             + handler(
                 'ss := mk()\n'
                 '    ss[0].Post(v, "text/plain", nil)'
             ), "SSRF-prone dynamic URL"),
            (getter + 'func mk() (' + anon
             + ', error) {\n'
             '    return ' + anon + '{}, nil\n}\n'
             + handler(
                 's, _ := mk()\n'
                 '    s.Post(v, "text/plain", nil)'
             ), "SSRF-prone dynamic URL"),
            (getter + 'func mk() (s ' + anon + ') {\n'
             '    return\n}\n'
             + handler(
                 's := mk()\n'
                 '    s.Post(v, "text/plain", nil)'
             ), "SSRF-prone dynamic URL"),
            ('func mk() struct { *http.Client } {\n'
             '    return struct { *http.Client }{}\n}\n'
             + handler('s := mk()\n    s.Get(v)'),
             "SSRF-prone dynamic URL"),
            (getter + 'func mk() struct { Getter } {\n'
             '    return struct { Getter }{}\n}\n'
             + handler('s := mk()\n    s.Get(v)'),
             "SSRF-prone dynamic URL"),
            (getter + handler(
                'var s ' + anon + '\n'
                '    s.Post(v, "text/plain", nil)'
             ), "SSRF-prone dynamic URL"),
            (getter + handler(
                'var s *' + anon + '\n'
                '    s.Post(v, "text/plain", nil)'
             ), "SSRF-prone dynamic URL"),
            (getter + handler(
                'var s = ' + anon + '{}\n'
                '    s.Post(v, "text/plain", nil)'
             ), "SSRF-prone dynamic URL"),
            (getter + handler(
                's := ' + anon + '{}\n'
                '    s.Post(v, "text/plain", nil)'
             ), "SSRF-prone dynamic URL"),
            (getter + handler(
                'var i interface{}\n'
                '    switch s := i.(type) {\n'
                '    case ' + anon + ':\n'
                '        s.Post(v, "text/plain", nil)\n'
                '    }'
             ), "SSRF-prone dynamic URL"),
            (getter + handler(
                'var i interface{}\n'
                '    switch s := i.(type) {\n'
                '    case []' + anon + ':\n'
                '        s[0].Post(v, "text/plain", nil)\n'
                '    }'
             ), "SSRF-prone dynamic URL"),
            ('type DialerI interface { '
             'Dial(string, string) (net.Conn, error) }\n'
             + handler(
                 'var s struct { *net.Dialer; DialerI }\n'
                 '    s.DialContext(nil, "tcp", v)'
             ), "SSRF-prone dynamic network address"),
        ):
            self.assertIn(
                title, [f.title for f in audit_source(code)], code
            )

    def test_source_go_init_receive_scope_clean(self):
        # An if/for/switch init statement binds its
        # receive name for that statement only, but
        # the seeded memory leaked past it, so a
        # use after the statement flagged a name
        # that was no longer the received value,
        # and a shadowed outer name never came
        # back. The shadowed memory is now restored
        # when the statement closes, while the
        # body and else uses, an assignment to an
        # outer name and a value handed out of the
        # statement still flag.
        def handler(body):
            return (
                'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        fixed = 'cl.Get("https://example.com")'
        for code in (
            handler(
                'ch := make(chan *http.Client)\n'
                '    if cl := <-ch; cl != nil {\n'
                '        ' + fixed + '\n    }\n'
                '    cl.Get(v)'
            ),
            handler(
                'ch := make(chan *http.Client)\n'
                '    for cl := <-ch; cl != nil; {\n'
                '        ' + fixed + '\n        break\n'
                '    }\n    cl.Get(v)'
            ),
            handler(
                'ch := make(chan *http.Client)\n'
                '    switch cl := <-ch; {\n'
                '    case cl != nil:\n'
                '        ' + fixed + '\n    }\n'
                '    cl.Get(v)'
            ),
            handler(
                'ch := make(chan *http.Client)\n'
                '    if cl, ok := <-ch; ok {\n'
                '        ' + fixed + '\n    }\n'
                '    cl.Get(v)'
            ),
            handler(
                'ch := make(chan *net.Dialer)\n'
                '    if d := <-ch; d != nil {\n'
                '        d.Dial("tcp", '
                '"https://example.com")\n    }\n'
                '    d.Dial("tcp", v)'
            ),
            'type Getter interface { '
            'Get(string) (*http.Response, error) }\n'
            + handler(
                'ch := make(chan Getter)\n'
                '    if g := <-ch; g != nil {\n'
                '        g.Get("https://example.com")\n'
                '    }\n    g.Get(v)'
            ),
            handler(
                'ch := make(chan *http.Client)\n'
                '    if cl := <-ch; cl != nil { '
                + fixed + ' }\n    cl.Get(v)'
            ),
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)], [], code
            )
        for code, title in (
            (handler(
                'ch := make(chan *http.Client)\n'
                '    if cl := <-ch; cl != nil {\n'
                '        cl.Get(v)\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'ch := make(chan *http.Client)\n'
                '    if cl := <-ch; cl == nil {\n'
                '    } else {\n'
                '        cl.Get(v)\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'ch := make(chan *http.Client)\n'
                '    if false {\n'
                '    } else if cl := <-ch; cl != nil {\n'
                '        cl.Get(v)\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'var cl *http.Client\n'
                '    ch := make(chan *http.Client)\n'
                '    if cl = <-ch; cl != nil {\n'
                '        ' + fixed + '\n    }\n'
                '    cl.Get(v)'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'var outer *http.Client\n'
                '    ch := make(chan *http.Client)\n'
                '    if cl := <-ch; cl != nil {\n'
                '        outer = cl\n    }\n'
                '    outer.Get(v)'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'cl := &http.Client{}\n'
                '    ch := make(chan *other.Client)\n'
                '    if cl := <-ch; cl != nil {\n'
                '        ' + fixed + '\n    }\n'
                '    cl.Get(v)'
            ), "SSRF-prone dynamic URL"),
        ):
            self.assertIn(
                title, [f.title for f in audit_source(code)], code
            )
        # The shadowing body use itself stays
        # clean: only the restored outer use flags,
        # and a nested shadow restores the outer
        # init binding the same way.
        shadow = handler(
            'cl := &http.Client{}\n'
            '    ch := make(chan *other.Client)\n'
            '    if cl := <-ch; cl != nil {\n'
            '        cl.Get(v)\n    }\n'
            '    cl.Get(v)'
        )
        self.assertEqual(
            len(audit_source(shadow)), 1, shadow
        )
        nested = handler(
            'ch := make(chan *http.Client)\n'
            '    if cl := <-ch; cl != nil {\n'
            '        ch2 := make(chan *other.Client)\n'
            '        if cl := <-ch2; cl != nil {\n'
            '            cl.Get(v)\n        }\n'
            '        cl.Get(v)\n    }'
        )
        self.assertEqual(
            len(audit_source(nested)), 1, nested
        )
        # A composite literal brace in a for
        # condition is not the body brace: the
        # body use flags, the use after stays
        # clean.
        literal_cond = handler(
            'ch := make(chan *http.Client)\n'
            '    for cl := <-ch; cl != nil && '
            'len([]int{1}) > 0; {\n'
            '        cl.Get(v)\n        break\n    }\n'
            '    cl.Get(v)'
        )
        self.assertEqual(
            len(audit_source(literal_cond)), 1,
            literal_cond,
        )

    def test_source_go_block_range_scope_clean(self):
        # A name declared inside a block, and a
        # range variable, bind for that block or
        # loop only, but the seeded memory leaked
        # past it, so a use after flagged a name
        # that was no longer the block's value,
        # and a shadowed outer name never came
        # back. The shadowed memory is now
        # restored when the block or loop closes,
        # while the inside use, an assignment to
        # an outer name and a value handed out
        # still flag.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        fixed = 'cl.Get("https://example.com")'
        getter = (
            'type Getter interface { '
            'Get(string) (*http.Response, error) }\n'
        )
        for code in (
            handler(
                'cls := []*http.Client{{}}\n'
                '    for _, cl := range cls {\n'
                '        ' + fixed + '\n    }\n'
                '    cl.Get(v)'
            ),
            handler(
                'ch := make(chan *http.Client)\n'
                '    for cl := range ch {\n'
                '        ' + fixed + '\n    }\n'
                '    cl.Get(v)'
            ),
            handler(
                'm := map[string]*http.Client{}\n'
                '    for _, cl := range m {\n'
                '        ' + fixed + '\n    }\n'
                '    cl.Get(v)'
            ),
            handler(
                'ds := []*net.Dialer{{}}\n'
                '    for _, d := range ds {\n'
                '        d.Dial("tcp", '
                '"https://example.com")\n    }\n'
                '    d.Dial("tcp", v)'
            ),
            handler(
                'gs := []Getter{}\n'
                '    for _, g := range gs {\n'
                '        g.Get("https://example.com")\n'
                '    }\n    g.Get(v)',
                getter,
            ),
            handler(
                'cls := []*http.Client{{}}\n'
                '    for _, cl := range cls { '
                + fixed + ' }\n    cl.Get(v)'
            ),
            handler(
                '{\n        cl := &http.Client{}\n'
                '        ' + fixed + '\n    }\n'
                '    cl.Get(v)'
            ),
            handler(
                'if true {\n        cl := &http.Client{}\n'
                '        ' + fixed + '\n    }\n'
                '    cl.Get(v)'
            ),
            handler(
                'for i := 0; i < 1; i++ {\n'
                '        cl := &http.Client{}\n'
                '        ' + fixed + '\n    }\n'
                '    cl.Get(v)'
            ),
            handler(
                'if false {\n    } else {\n'
                '        cl := &http.Client{}\n'
                '        ' + fixed + '\n    }\n'
                '    cl.Get(v)'
            ),
            handler(
                'switch 1 {\n    case 1:\n'
                '        cl := &http.Client{}\n'
                '        ' + fixed + '\n    }\n'
                '    cl.Get(v)'
            ),
            handler(
                '{\n        var cl *http.Client\n'
                '        ' + fixed + '\n    }\n'
                '    cl.Get(v)'
            ),
            handler(
                '{\n        var (\n'
                '            cl *http.Client\n'
                '        )\n        ' + fixed + '\n'
                '    }\n    cl.Get(v)'
            ),
            handler(
                '{ cl := &http.Client{}; ' + fixed
                + ' }\n    cl.Get(v)'
            ),
            handler(
                'base := &http.Client{}\n    {\n'
                '        get := base.Get\n'
                '        _ = get\n    }\n    get(v)'
            ),
            handler(
                '{\n        d := &net.Dialer{}\n'
                '        d.Get(v)\n    }'
            ),
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)], [], code
            )
        for code, title in (
            (handler(
                '{\n        cl := &http.Client{}\n'
                '        cl.Get(v)\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'cls := []*http.Client{{}}\n'
                '    for _, cl := range cls {\n'
                '        cl.Get(v)\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                '{ cl := &http.Client{}; cl.Get(v) }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'if true { cl := &http.Client{}; '
                'cl.Get(v) }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                '{ var cl *http.Client; cl.Get(v) }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'switch 1 {\n    case 1: '
                'cl := &http.Client{}; cl.Get(v)\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'var cl *http.Client\n    {\n'
                '        cl = &http.Client{}\n    }\n'
                '    cl.Get(v)'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'var cl *http.Client\n'
                '    for _, cl = range '
                '[]*http.Client{{}} {\n'
                '        ' + fixed + '\n    }\n'
                '    cl.Get(v)'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'var outer *http.Client\n    {\n'
                '        cl := &http.Client{}\n'
                '        outer = cl\n    }\n'
                '    outer.Get(v)'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'var outer *http.Client\n'
                '    cls := []*http.Client{{}}\n'
                '    for _, cl := range cls {\n'
                '        outer = cl\n    }\n'
                '    outer.Get(v)'
            ), "SSRF-prone dynamic URL"),
        ):
            self.assertIn(
                title, [f.title for f in audit_source(code)], code
            )
        # The shadowing inside use stays clean:
        # only the restored outer use flags, and
        # nested shadows restore level by level.
        for code, count in (
            (handler(
                'cl := &http.Client{}\n    {\n'
                '        cl := &other.Client{}\n'
                '        cl.Get(v)\n    }\n'
                '    cl.Get(v)'
            ), 1),
            (handler(
                'cl := &http.Client{}\n'
                '    cls := []*other.Client{{}}\n'
                '    for _, cl := range cls {\n'
                '        cl.Get(v)\n    }\n'
                '    cl.Get(v)'
            ), 1),
            (handler(
                'cl := &http.Client{}\n'
                '    m := map[string]int{}\n'
                '    for cl := range m {\n'
                '        cl.Get(v)\n    }\n'
                '    cl.Get(v)'
            ), 1),
            (handler(
                'cl := &http.Client{}\n    {\n'
                '        cl := &other.Client{}\n'
                '        {\n'
                '            cl := &http.Client{}\n'
                '            cl.Get(v)\n        }\n'
                '        cl.Get(v)\n    }\n'
                '    cl.Get(v)'
            ), 2),
            (handler(
                'cls := []*http.Client{{}}\n'
                '    others := []*other.Client{{}}\n'
                '    for _, cl := range cls {\n'
                '        for _, cl := range others {\n'
                '            cl.Get(v)\n        }\n'
                '        cl.Get(v)\n    }'
            ), 1),
            (handler(
                'cl := &http.Client{}\n'
                '    f := func() { '
                'cl := &other.Client{}; cl.Get(v) }\n'
                '    _ = f\n    cl.Get(v)'
            ), 1),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_literal_collection_range_flagged(self):
        # Ranging a collection expression that is
        # no bare remembered name — a literal,
        # make, append, asserted, sliced or
        # helper-returned collection — seeded
        # nothing, so the element reached a
        # request-named target clean. The element
        # now takes the collection's own
        # classification inside the loop only;
        # another package's or a defined element,
        # a fixed target, the index or key name
        # and a use after the loop stay clean,
        # and a shadowed outer name comes back.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        getter = (
            'type Getter interface { '
            'Get(string) (*http.Response, error) }\n'
        )
        for code, title in (
            (handler(
                'for _, cl := range '
                '[]*http.Client{{}} {\n'
                '        cl.Get(v)\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'for _, cl := range '
                '[]*http.Client{{}} { cl.Get(v) }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'for _, cl := range '
                'map[string]*http.Client{} {\n'
                '        cl.Get(v)\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'for _, cl := range '
                '[1]http.Client{{}} {\n'
                '        cl.Get(v)\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'for _, d := range '
                '[]*net.Dialer{{}} {\n'
                '        d.Dial("tcp", v)\n    }'
            ), "SSRF-prone dynamic network address"),
            (handler(
                'for _, rs := range '
                '[]*net.Resolver{{}} {\n'
                '        rs.LookupHost(nil, v)\n    }'
            ), "SSRF-prone dynamic network address"),
            (handler(
                'for _, g := range []Getter{} {\n'
                '        g.Get(v)\n    }',
                getter,
            ), "SSRF-prone dynamic URL"),
            (handler(
                'for _, s := range []S{{}} {\n'
                '        s.Get(v)\n    }',
                'type S struct { *http.Client }\n',
            ), "SSRF-prone dynamic URL"),
            (handler(
                'for _, cl := range []*Alias{{}} {\n'
                '        cl.Get(v)\n    }',
                'type Alias = http.Client\n',
            ), "SSRF-prone dynamic URL"),
            (handler(
                'for _, cl := range '
                'make([]*http.Client, 1) {\n'
                '        cl.Get(v)\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'for _, cl := range append('
                '[]*http.Client{}, &http.Client{}) {\n'
                '        cl.Get(v)\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'for _, ch := range '
                '[]chan *http.Client{} {\n'
                '        cl := <-ch\n'
                '        cl.Get(v)\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'for cl := range '
                'map[*http.Client]int{} {\n'
                '        cl.Get(v)\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'for _, cl := range []*http.Client{\n'
                '        {},\n    } {\n'
                '        cl.Get(v)\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'for _, cls := range '
                '[][]*http.Client{{}} {\n'
                '        cls[0].Get(v)\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'base := &http.Client{}\n'
                '    for _, get := range '
                '[]func(string) '
                '(*http.Response, error){base.Get} {\n'
                '        get(v)\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'for _, cl := range mk() {\n'
                '        cl.Get(v)\n    }',
                'func mk() []*http.Client '
                '{ return nil }\n',
            ), "SSRF-prone dynamic URL"),
            (handler(
                'var x any\n'
                '    for _, cl := range '
                'x.([]*http.Client) {\n'
                '        cl.Get(v)\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'cls := []*http.Client{{}}\n'
                '    for _, cl := range cls[:] {\n'
                '        cl.Get(v)\n    }'
            ), "SSRF-prone dynamic URL"),
        ):
            self.assertIn(
                title, [f.title for f in audit_source(code)], code
            )
        for code in (
            handler(
                'for _, cl := range '
                '[]*other.Client{{}} {\n'
                '        cl.Get(v)\n    }'
            ),
            handler(
                'for _, cl := range []*MyClient{{}} {\n'
                '        cl.Get(v)\n    }',
                'type MyClient http.Client\n',
            ),
            handler(
                'for _, cl := range '
                '[]*http.Client{{}} {\n'
                '        cl.Get('
                '"https://example.com")\n    }'
            ),
            handler(
                'for cl := range []*http.Client{{}} {\n'
                '        cl.Get(v)\n    }'
            ),
            handler(
                'for _, cl := range '
                '[]*http.Client{{}} {\n'
                '        cl.Get('
                '"https://example.com")\n    }\n'
                '    cl.Get(v)'
            ),
            handler(
                'for _, d := range []*net.Dialer{{}} {\n'
                '        d.Get(v)\n    }'
            ),
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)], [], code
            )
        # Only the restored outer use flags when
        # the loop shadows it with another
        # package's element.
        self.assertEqual(
            len(audit_source(handler(
                'cl := &http.Client{}\n'
                '    for _, cl := range '
                '[]*other.Client{{}} {\n'
                '        cl.Get(v)\n    }\n'
                '    cl.Get(v)'
            ))),
            1,
        )

    def test_source_go_taint_scope_clean(self):
        # Request-data memory did not scope with
        # the name it rode on: a tainted name
        # declared inside a block or range kept
        # flagging after it, a clean shadow of a
        # tainted outer name never gave the taint
        # back, and a brace, case, init or range
        # declaration of request data seeded no
        # taint inside its own scope. The taint
        # now snapshots and restores with the
        # name and seeds at those declarations,
        # while a value handed out of the block
        # and an assignment to an outer name
        # still flag after it.
        def handler(body):
            return (
                'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    cl := &http.Client{}\n'
                '    ' + body + '\n}'
            )

        for code, count in (
            (handler(
                '{\n        x := v\n'
                '        cl.Get(x)\n    }\n'
                '    cl.Get(x)'
            ), 1),
            (handler(
                'x := v\n    {\n'
                '        x := "https://example.com"\n'
                '        cl.Get(x)\n    }\n'
                '    cl.Get(x)'
            ), 1),
            (handler(
                'for _, x := range []string{v} {\n'
                '        cl.Get(x)\n    }\n'
                '    cl.Get(x)'
            ), 1),
            (handler(
                'x := v\n'
                '    for _, x := range '
                '[]string{"a"} {\n'
                '        cl.Get(x)\n    }\n'
                '    cl.Get(x)'
            ), 1),
            (handler(
                'if x := v; true {\n'
                '        cl.Get(x)\n    }\n'
                '    cl.Get(x)'
            ), 1),
            (handler(
                'x := v\n'
                '    if x := "https://example.com"; '
                'true {\n        cl.Get(x)\n    }\n'
                '    cl.Get(x)'
            ), 1),
            (handler(
                '{ x := v; cl.Get(x) }\n'
                '    cl.Get(x)'
            ), 1),
            (handler(
                'f := func() {\n'
                '        x := v\n'
                '        cl.Get(x)\n    }\n'
                '    _ = f\n    cl.Get(x)'
            ), 1),
            (handler(
                'var y string\n    {\n'
                '        x := v\n'
                '        y = x\n    }\n'
                '    cl.Get(y)'
            ), 1),
            (handler(
                'var x string\n    {\n'
                '        x = v\n    }\n'
                '    cl.Get(x)'
            ), 1),
            (handler(
                '{\n        x := "https://example.com"\n'
                '        cl.Get(x)\n    }\n'
                '    cl.Get(x)'
            ), 0),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_case_clause_scope_clean(self):
        # A name declared in one switch or select
        # clause leaked into the next clause at the
        # same depth, and a shadowed outer name
        # never came back there; a declaration
        # riding the case colon seeded nothing
        # inside its own clause either. The clause
        # now snapshots and restores its own
        # declarations at the next clause and at
        # the close, while the inside use, an
        # assignment to an outer name and a value
        # handed out still flag.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    cl0 := &http.Client{}\n'
                '    ' + body + '\n}'
            )

        for code, count in (
            (handler(
                'switch 1 {\n case 1:\n'
                '  cl := &http.Client{}\n'
                '  cl.Get(v)\n case 2:\n'
                '  cl.Get(v)\n }'
            ), 1),
            (handler(
                'cl := &http.Client{}\n'
                '    switch 1 {\n case 1:\n'
                '  cl := &other.Client{}\n'
                '  cl.Get(v)\n case 2:\n'
                '  cl.Get(v)\n }'
            ), 1),
            (handler(
                'switch 1 {\n case 1:\n'
                '  cl := &http.Client{}\n'
                '  _ = cl\n default:\n'
                '  cl.Get(v)\n }'
            ), 0),
            (handler(
                'ch := make(chan int)\n'
                '    select {\n case <-ch:\n'
                '  cl := &http.Client{}\n'
                '  _ = cl\n default:\n'
                '  cl.Get(v)\n }'
            ), 0),
            (handler(
                'switch 1 {\n case 1:\n'
                '  x := v\n  cl0.Get(x)\n'
                ' case 2:\n  cl0.Get(x)\n }'
            ), 1),
            (handler(
                'x := v\n    switch 1 {\n'
                ' case 1:\n'
                '  x := "https://example.com"\n'
                '  cl0.Get(x)\n case 2:\n'
                '  cl0.Get(x)\n }'
            ), 1),
            (handler(
                'switch 1 { case 1: '
                'cl := &http.Client{}; cl.Get(v); '
                'case 2: cl.Get(v) }'
            ), 1),
            (handler(
                'switch 1 {\n'
                ' case 1: cl := &http.Client{}\n'
                '  cl.Get(v)\n case 2:\n'
                '  cl.Get(v)\n }'
            ), 1),
            (handler(
                'switch 1 {\n case 1:\n'
                '  var cl = &http.Client{}\n'
                '  cl.Get(v)\n case 2:\n'
                '  cl.Get(v)\n }'
            ), 1),
            (handler(
                'switch 1 {\n'
                ' case 1: var cl *http.Client\n'
                '  cl.Get(v)\n case 2:\n'
                '  cl.Get(v)\n }'
            ), 1),
            (handler(
                'switch 1 {\n case 1:\n'
                '  d := &net.Dialer{}\n'
                '  _ = d\n case 2:\n'
                '  d.Dial("tcp", v)\n }'
            ), 0),
            (handler(
                'var cl *http.Client\n'
                '    switch 1 {\n case 1:\n'
                '  cl := &other.Client{}\n'
                '  _ = cl\n case 2:\n'
                '  cl = &http.Client{}\n }\n'
                '    cl.Get(v)'
            ), 1),
            (handler(
                'var y *http.Client\n'
                '    switch 1 {\n case 1:\n'
                '  cl := &http.Client{}\n'
                '  y = cl\n case 2:\n'
                '  y.Get(v)\n }'
            ), 1),
            (handler(
                'switch 1 {\n case 1:\n'
                '  cl := &http.Client{}\n'
                '  cl.Get("https://example.com")\n'
                ' case 2:\n  cl.Get(v)\n }'
            ), 0),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_closure_param_scope_clean(self):
        # A closure parameter or named result kept
        # its seeded memory after the body closed,
        # and a parameter of another package's
        # type or a plain string never shadowed
        # the outer name inside. The bound names
        # now snapshot, clear and restore with the
        # body, while the inside use, an assignment
        # to an outer name and a value handed out
        # still flag.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    cl0 := &http.Client{}\n'
                '    ' + body + '\n}'
            )

        getter = (
            'type Getter interface { '
            'Get(string) (*http.Response, error) }\n'
        )
        for code, count in (
            (handler(
                'f := func(cl *http.Client) '
                '{ cl.Get(v) }\n'
                '    _ = f\n    cl.Get(v)'
            ), 1),
            (handler(
                'cl := &http.Client{}\n'
                '    f := func(cl *other.Client) '
                '{ cl.Get(v) }\n'
                '    _ = f\n    cl.Get(v)'
            ), 1),
            (handler(
                'f := func() (cl *http.Client) '
                '{ cl.Get(v); return nil }\n'
                '    _ = f\n    cl.Get(v)'
            ), 1),
            (handler(
                'f := func(d *net.Dialer) '
                '{ _ = d }\n'
                '    _ = f\n    d.Dial("tcp", v)'
            ), 0),
            (handler(
                'f := func(g Getter) { _ = g }\n'
                '    _ = f\n    g.Get(v)',
                getter,
            ), 0),
            (handler(
                'f := func(cls []*http.Client) '
                '{ _ = cls }\n'
                '    _ = f\n    cls[0].Get(v)'
            ), 0),
            (handler(
                'f := func(ch chan *http.Client) '
                '{ _ = ch }\n'
                '    _ = f\n'
                '    cl := <-ch\n    cl.Get(v)'
            ), 0),
            (handler(
                'f := func(cl, cl2 *http.Client) '
                '{ _ = cl }\n'
                '    _ = f\n    cl2.Get(v)'
            ), 0),
            (handler(
                'func(cl *http.Client) '
                '{ _ = cl }(&http.Client{})\n'
                '    cl.Get(v)'
            ), 0),
            (handler(
                'defer func(cl *http.Client) '
                '{ _ = cl }(&http.Client{})\n'
                '    cl.Get(v)'
            ), 0),
            (handler(
                'f := func(cl *http.Client) {\n'
                '        cl.Get(v)\n    }\n'
                '    _ = f\n    cl.Get(v)'
            ), 1),
            (handler(
                'f := func() {\n'
                '        g := func(cl *http.Client) '
                '{ _ = cl }\n'
                '        _ = g\n'
                '        cl.Get(v)\n    }\n'
                '    _ = f'
            ), 0),
            (handler(
                'x := v\n'
                '    f := func(x string) '
                '{ cl0.Get(x) }\n'
                '    _ = f\n    cl0.Get(x)'
            ), 1),
            (handler(
                'f := func(cl *http.Client) '
                '*http.Client { cl.Get(v); '
                'return nil }\n'
                '    _ = f\n    cl.Get(v)'
            ), 1),
            (handler(
                'var y *http.Client\n'
                '    f := func(cl *http.Client) '
                '{ y = cl }\n'
                '    _ = f\n    y.Get(v)'
            ), 1),
            (handler(
                'f := func(cl *other.Client) '
                '{ cl.Get(v) }\n    _ = f'
            ), 0),
            (handler(
                'f := func(cl *http.Client) '
                '{ cl.Get("https://example.com") }\n'
                '    _ = f'
            ), 0),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_grouped_var_first_entry_flagged(self):
        # An untyped initializer as the first (or
        # one-line) grouped var entry seeded
        # nothing — the entry joins the var (
        # opener and reached the typed-declaration
        # branch with no type — while a later entry
        # seeded as a plain assignment. The
        # right-hand side now seeds the same way,
        # clearing a shadowed outer name; another
        # package's value and a fixed target stay
        # clean, and block and clause scope hold.
        def handler(body):
            return (
                'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    cl0 := &http.Client{}\n'
                '    ' + body + '\n}'
            )

        for code, count in (
            (handler(
                'var (\n cl = &http.Client{}\n)\n'
                '    cl.Get(v)'
            ), 1),
            (handler(
                'var ( cl = &http.Client{} )\n'
                '    cl.Get(v)'
            ), 1),
            (handler(
                'var (\n d = &net.Dialer{}\n)\n'
                '    d.Dial("tcp", v)'
            ), 1),
            (handler(
                'var (\n res = &net.Resolver{}\n)\n'
                '    res.LookupHost(ctx, v)'
            ), 1),
            (handler(
                'var (\n x = v\n)\n    cl0.Get(x)'
            ), 1),
            (handler(
                'var (\n cl, cl2 = &http.Client{}, '
                '&http.Client{}\n)\n    cl2.Get(v)'
            ), 1),
            (handler(
                'var (\n cls = []*http.Client{{}}\n)\n'
                '    cls[0].Get(v)'
            ), 1),
            (handler(
                'var (\n ch = make(chan *http.Client)\n)\n'
                '    cl := <-ch\n    cl.Get(v)'
            ), 1),
            (handler(
                'var (\n cl = cl0\n)\n    cl.Get(v)'
            ), 1),
            (handler(
                '{\n var (\n  cl = &http.Client{}\n )\n'
                ' cl.Get(v)\n}\n    cl.Get(v)'
            ), 1),
            (handler(
                'switch 1 {\n case 1:\n'
                '  var (\n   cl = &http.Client{}\n  )\n'
                '  cl.Get(v)\n case 2:\n'
                '  cl.Get(v)\n }'
            ), 1),
            (handler(
                'var (\n cl = &other.Client{}\n)\n'
                '    cl.Get(v)'
            ), 0),
            (handler(
                'cl := &http.Client{}\n'
                '    var (\n cl = &other.Client{}\n)\n'
                '    cl.Get(v)'
            ), 0),
            (handler(
                'x := v\n'
                '    var (\n x = "https://example.com"\n)\n'
                '    cl0.Get(x)'
            ), 0),
            (handler(
                'var (\n cl = &http.Client{}\n)\n'
                '    cl.Get("https://example.com")'
            ), 0),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_closure_method_value_param_flagged(self):
        # A closure parameter typed as the exact
        # signature of a client, dialer or resolver
        # method seeded nothing inside the body,
        # even though calling it is that fetch or
        # dial. It now seeds as a method value for
        # the body only; a signature that does not
        # match exactly, a fixed target, a request
        # value as the network name and a use after
        # the body stay clean.
        def handler(body):
            return (
                'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    cl0 := &http.Client{}\n'
                '    ' + body + '\n}'
            )

        fetch = 'func(string) (*http.Response, error)'
        for code, count in (
            (handler(
                f'f := func(get {fetch}) {{ get(v) }}\n'
                '    _ = f'
            ), 1),
            (handler(
                'f := func(dial func(string, string) '
                '(net.Conn, error)) '
                '{ dial("tcp", v) }\n    _ = f'
            ), 1),
            (handler(
                'f := func(lookup func(context.Context, '
                'string) ([]string, error)) '
                '{ lookup(ctx, v) }\n    _ = f'
            ), 1),
            (handler(
                'f := func(post func(string, string, '
                'io.Reader) (*http.Response, error)) '
                '{ post(v, "text/plain", nil) }\n'
                '    _ = f'
            ), 1),
            (handler(
                f'f := func(get, get2 {fetch}) '
                '{ get2(v) }\n    _ = f'
            ), 1),
            (handler(
                f'f := func() (get {fetch}) '
                '{ get(v); return nil }\n    _ = f'
            ), 1),
            (handler(
                f'f := func(gets []{fetch}) '
                '{ gets[0](v) }\n    _ = f'
            ), 1),
            (handler(
                f'func(get {fetch}) {{ get(v) }}'
                '(cl0.Get)'
            ), 1),
            (handler(
                f'defer func(get {fetch}) {{ get(v) }}'
                '(cl0.Get)'
            ), 1),
            (handler(
                f'f := func(get {fetch}) '
                '{ get("https://example.com") }\n'
                '    _ = f'
            ), 0),
            (handler(
                'f := func(get func(string) '
                '(string, error)) { get(v) }\n'
                '    _ = f'
            ), 0),
            (handler(
                'f := func(dial func(string, string) '
                '(net.Conn, error)) '
                '{ dial(v, "example.com:80") }\n'
                '    _ = f'
            ), 0),
            (handler(
                f'f := func(get {fetch}) {{ _ = get }}\n'
                '    _ = f\n    get(v)'
            ), 0),
            (handler(
                'get := cl0.Get\n'
                '    f := func(get func(int) error) '
                '{ get(v) }\n    _ = f\n    get(v)'
            ), 1),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_nested_switch_clause_scope_clean(self):
        # A declaration in a one-line nested
        # switch opened on the outer case line
        # registered at the outer switch's depth,
        # so it leaked into the nested switch's
        # next clause and a shadowed outer name
        # never came back there. Each switch now
        # pushes its own entry at its own depth,
        # while the inside use, an assignment to
        # an outer name and the restored outer
        # name still flag.
        def handler(body):
            return (
                'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    cl0 := &http.Client{}\n'
                '    ' + body + '\n}'
            )

        for code, count in (
            (handler(
                'switch 1 { case 1: switch 2 { '
                'case 1: cl := &http.Client{}; '
                '_ = cl; case 2: cl.Get(v) } }'
            ), 0),
            (handler(
                'switch 1 { case 1: switch 2 { '
                'case 1: cl := &http.Client{}\n'
                '  cl.Get(v)\n case 2:\n'
                '  cl.Get(v)\n } }'
            ), 1),
            (handler(
                'cl := &http.Client{}\n'
                '    switch 1 { case 1: switch 2 { '
                'case 1: cl := &other.Client{}; '
                '_ = cl; case 2: cl.Get(v) } }'
            ), 1),
            (handler(
                'switch 1 { case 1: switch 2 { '
                'case 1: x := v; _ = x; '
                'case 2: cl0.Get(x) } }'
            ), 0),
            (handler(
                'x := v\n'
                '    switch 1 { case 1: switch 2 { '
                'case 1: x := '
                '"https://example.com"; '
                'cl0.Get(x); case 2: cl0.Get(x) } }'
            ), 1),
            (handler(
                'switch 1 { case 1: switch 2 { '
                'case 1: var cl = &http.Client{}; '
                '_ = cl; default: cl.Get(v) } }'
            ), 0),
            (handler(
                'ch := make(chan int)\n'
                '    switch 1 { case 1: select { '
                'case <-ch: cl := &http.Client{}; '
                '_ = cl; default: cl.Get(v) } }'
            ), 0),
            (handler(
                'switch 1 { case 1: switch 2 { '
                'case 1: switch 3 { '
                'case 1: cl := &http.Client{}; '
                '_ = cl; case 2: cl.Get(v) } } }'
            ), 0),
            (handler(
                'var y *http.Client\n'
                '    switch 1 { case 1: switch 2 { '
                'case 1: cl := &http.Client{}; '
                'y = cl; case 2: y.Get(v) } }'
            ), 1),
            (handler(
                'switch 1 { case 1: switch 2 { '
                'case 1: _ = 1 }; '
                'case 2: cl := &http.Client{}; '
                '_ = cl; case 3: cl.Get(v) }'
            ), 0),
            (handler(
                'switch 1 { case 1: '
                'switch cl := x.(type) { '
                'case *http.Client: cl.Get(v); '
                'case *net.Dialer: cl.Get(v) } }'
            ), 1),
            (handler(
                'switch cl := x.(type) { '
                'case *http.Client: switch 2 { '
                'case 1: cl.Get(v) } }'
            ), 1),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_var_helper_method_value_flagged(self):
        # A var or helper parameter typed as the
        # exact signature of a client, dialer or
        # resolver method seeded nothing, even
        # though calling it is that fetch or
        # dial; only the closure spelling seeded.
        # It now seeds the same way, while a
        # signature that does not match exactly,
        # a fixed target, a request value as the
        # network name and a use after the block
        # or clause stay clean.
        def handler(body):
            return (
                'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    cl0 := &http.Client{}\n'
                '    ' + body + '\n}'
            )

        fetch = 'func(string) (*http.Response, error)'
        for code, count in (
            (handler(
                f'var get {fetch}\n    get(v)'
            ), 1),
            (handler(
                f'var (\n get {fetch}\n)\n'
                '    get(v)'
            ), 1),
            (handler(
                f'var ( get {fetch} )\n    get(v)'
            ), 1),
            (handler(
                'var dial func(string, string) '
                '(net.Conn, error)\n'
                '    dial("tcp", v)'
            ), 1),
            (handler(
                'var lookup func(context.Context, '
                'string) ([]string, error)\n'
                '    lookup(ctx, v)'
            ), 1),
            (handler(
                f'var get, get2 {fetch}\n    get2(v)'
            ), 1),
            (handler(
                f'var gets []{fetch}\n    gets[0](v)'
            ), 1),
            (handler(
                f'{{ var get {fetch}; get(v) }}'
            ), 1),
            (
                f'func helper(get {fetch}, '
                'r *http.Request) { '
                'v := r.FormValue("u"); get(v) }',
                1,
            ),
            (
                'func helper(dial func(string, '
                'string) (net.Conn, error), '
                'r *http.Request) { '
                'v := r.FormValue("u"); '
                'dial("tcp", v) }',
                1,
            ),
            (
                f'func helper(get, get2 {fetch}, '
                'r *http.Request) { '
                'v := r.FormValue("u"); get2(v) }',
                1,
            ),
            (
                f'func helper(r *http.Request) '
                f'(get {fetch}) {{ '
                'v := r.FormValue("u"); get(v); '
                'return nil }',
                1,
            ),
            (
                f'func helper(gets []{fetch}, '
                'r *http.Request) { '
                'v := r.FormValue("u"); '
                'gets[0](v) }',
                1,
            ),
            (
                f'func (s S) helper(get {fetch}, '
                'r *http.Request) { '
                'v := r.FormValue("u"); get(v) }',
                1,
            ),
            (handler(
                f'var get {fetch}\n'
                '    get("https://example.com")'
            ), 0),
            (handler(
                'var get func(string) '
                '(string, error)\n    get(v)'
            ), 0),
            (
                'func helper(get func(string) '
                '(string, error), '
                'r *http.Request) { '
                'v := r.FormValue("u"); get(v) }',
                0,
            ),
            (
                'func helper(dial func(string, '
                'string) (net.Conn, error), '
                'r *http.Request) { '
                'v := r.FormValue("u"); '
                'dial(v, "example.com:80") }',
                0,
            ),
            (handler(
                f'{{ var get {fetch}; _ = get }}\n'
                '    get(v)'
            ), 0),
            (handler(
                'switch 1 {\n'
                f' case 1: var get {fetch}\n'
                '  get(v)\n case 2:\n'
                '  get(v)\n }'
            ), 1),
            (handler(
                'get := cl0.Get\n'
                '    {\n'
                '     var get func(int) error\n'
                '     _ = get\n    }\n'
                '    get(v)'
            ), 1),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_alias_method_value_flagged(self):
        # An alias or defined type of the exact
        # signature of a client, dialer or
        # resolver method seeded nothing, even
        # though a var or parameter of that type
        # holds the fetch or dial exactly as the
        # spelled-out func type does. It now
        # seeds the same way, while an inexact
        # alias, another package's type, a
        # pointer or collection of a collection,
        # a fixed target, a request value as the
        # network name, a conflicting shadow
        # declaration and a use after the block
        # stay clean.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        fetch = 'func(string) (*http.Response, error)'
        alias = f'type Getter = {fetch}\n'
        for code, count in (
            (handler('var get Getter\n    get(v)', alias), 1),
            (handler(
                'var get Getter\n    get(v)',
                f'type Getter {fetch}\n',
            ), 1),
            (handler(
                'var get G2\n    get(v)',
                alias + 'type G2 = Getter\n',
            ), 1),
            (handler(
                'var get Getter\n    get(v)',
                f'type (\n Getter = {fetch}\n)\n',
            ), 1),
            (handler(
                'var gets []Getter\n    gets[0](v)', alias
            ), 1),
            (handler(
                'var gets map[string]Getter\n'
                '    gets["a"](v)',
                alias,
            ), 1),
            (handler(
                'var gets Getters\n    gets[0](v)',
                f'type Getters = []{fetch}\n',
            ), 1),
            (handler(
                'var gets Getters\n    gets[0](v)',
                alias + 'type Getters = []Getter\n',
            ), 1),
            (handler(
                '{ var get Getter; get(v) }', alias
            ), 1),
            (handler(
                'var dial Dialer\n    dial("tcp", v)',
                'type Dialer = func(string, string) '
                '(net.Conn, error)\n',
            ), 1),
            (
                alias
                + 'func helper(get Getter, '
                'r *http.Request) { '
                'v := r.FormValue("u"); get(v) }',
                1,
            ),
            (
                alias
                + 'func helper(r *http.Request) '
                '(get Getter) { '
                'v := r.FormValue("u"); get(v); '
                'return nil }',
                1,
            ),
            (
                alias
                + 'func helper(r *http.Request, '
                'gets ...Getter) { '
                'v := r.FormValue("u"); gets[0](v) }',
                1,
            ),
            (handler(
                'f := func(get Getter) { get(v) }\n'
                '    _ = f',
                alias,
            ), 1),
            (handler(
                'var get Getter\n'
                '    get("https://example.com")',
                alias,
            ), 0),
            (handler(
                'var get Getter\n    get(v)',
                'type Getter = func(string) '
                '(string, error)\n',
            ), 0),
            (handler(
                'var get other.Getter\n    get(v)', alias
            ), 0),
            (handler(
                'var get *Getter\n    _ = get', alias
            ), 0),
            (handler(
                'var gets []Getters\n    _ = gets',
                f'type Getters = []{fetch}\n',
            ), 0),
            (
                'type Dialer = func(string, string) '
                '(net.Conn, error)\n'
                'func helper(dial Dialer, '
                'r *http.Request) { '
                'v := r.FormValue("u"); '
                'dial(v, "example.com:80") }',
                0,
            ),
            (handler(
                'var get Getter\n    get(v)',
                alias
                + 'func other() { '
                'type Getter func(int) error; '
                '_ = Getter(nil) }\n',
            ), 0),
            (handler(
                '{ var get Getter; _ = get }\n'
                '    get(v)',
                alias,
            ), 0),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_package_method_value_flagged(self):
        # A package-level var typed as the exact
        # signature of a client, dialer or
        # resolver method seeded nothing: the
        # func reset cleared it before any body
        # read it, so calling it reached a
        # request-named target clean. It now
        # reseeds in every body, while an inexact
        # or conflicting declaration, a fixed
        # target, a shadowing parameter or local
        # name, a clean reassignment and a
        # commented or struct-field spelling
        # stay clean, and a block shadow gives
        # the package name back after the block.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        fetch = 'func(string) (*http.Response, error)'
        for code, count in (
            (handler('get(v)', f'var get {fetch}\n'), 1),
            (handler(
                'get(v)', f'var (\n get {fetch}\n)\n'
            ), 1),
            (handler(
                'get(v)', f'var ( get {fetch} )\n'
            ), 1),
            (handler(
                'get2(v)', f'var get, get2 {fetch}\n'
            ), 1),
            (handler(
                'gets[0](v)', f'var gets []{fetch}\n'
            ), 1),
            (handler(
                'get(v)',
                f'type Getter = {fetch}\n'
                'var get Getter\n',
            ), 1),
            (handler(
                'dial("tcp", v)',
                'var dial func(string, string) '
                '(net.Conn, error)\n',
            ), 1),
            (
                f'var get {fetch}\n'
                + handler('_ = v')
                + '\nfunc h2(w http.ResponseWriter, '
                'r *http.Request) { '
                'v := r.FormValue("u"); get(v) }',
                1,
            ),
            (handler('get(v)') + f'\nvar get {fetch}\n', 1),
            (handler(
                '{ var get func(int) error; '
                '_ = get }\n    get(v)',
                f'var get {fetch}\n',
            ), 1),
            (handler(
                'get("https://example.com")',
                f'var get {fetch}\n',
            ), 0),
            (handler(
                'get(v)',
                'var get func(string) (string, error)\n',
            ), 0),
            (handler(
                'get(v)',
                f'var get {fetch}\n'
                'var get func(int) error\n',
            ), 0),
            (
                f'var get {fetch}\n'
                'func helper(get func(int) error, '
                'r *http.Request) { '
                'v := r.FormValue("u"); _ = v; '
                '_ = get }',
                0,
            ),
            (handler(
                'var get func(int) error\n    _ = get',
                f'var get {fetch}\n',
            ), 0),
            (handler(
                'get := func(s string) string '
                '{ return s }\n    _ = get(v)',
                f'var get {fetch}\n',
            ), 0),
            (handler(
                'get = nil\n    get(v)',
                f'var get {fetch}\n',
            ), 0),
            (handler(
                'get(v)', f'// var get {fetch}\n'
            ), 0),
            (handler(
                'get(v)',
                f'type S struct {{\n get {fetch}\n}}\n',
            ), 0),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_struct_field_method_value_flagged(self):
        # A struct field declared with the exact
        # signature of a client, dialer or resolver
        # method seeded nothing, even though calling
        # it through the struct is that fetch or
        # dial; only an assignment or literal naming
        # a remembered method value seeded. It now
        # seeds from the declaration, while an
        # inexact or conflicting field, another
        # package's type, a fixed target, the bare
        # field name and a clean reassignment of
        # that path stay clean.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        fetch = 'func(string) (*http.Response, error)'
        decl = f'type S struct {{ get {fetch} }}\n'
        for code, count in (
            (handler('var s S\n    s.get(v)', decl), 1),
            (handler(
                'var s S\n    s.get(v)',
                f'type S struct {{\n get {fetch}\n}}\n',
            ), 1),
            (handler(
                'var s S\n    s.get2(v)',
                f'type S struct {{ get, get2 {fetch} }}\n',
            ), 1),
            (handler(
                'var s S\n    s.gets[0](v)',
                f'type S struct {{ gets []{fetch} }}\n',
            ), 1),
            (handler(
                'var s S\n    s.gets["a"](v)',
                f'type S struct {{ gets map[string]{fetch} }}\n',
            ), 1),
            (handler(
                'var s S\n    s.get(v)',
                f'type Getter = {fetch}\n'
                'type S struct { get Getter }\n',
            ), 1),
            (handler(
                'var s S\n    s.gets[0](v)',
                f'type Getters = []{fetch}\n'
                'type S struct { gets Getters }\n',
            ), 1),
            (handler(
                f'var s struct {{ get {fetch} }}\n'
                '    s.get(v)'
            ), 1),
            (handler(
                'var o O\n    o.s.get(v)',
                decl + 'type O struct { s S }\n',
            ), 1),
            (handler(
                'var s S\n    s.Getter(v)',
                f'type Getter = {fetch}\n'
                'type S struct { Getter }\n',
            ), 1),
            (handler(
                'var s S\n    s.dial("tcp", v)',
                'type S struct { dial func(string, string) '
                '(net.Conn, error) }\n',
            ), 1),
            (handler(
                'var s S\n    s.lookup(ctx, v)',
                'type S struct { lookup func(context.Context, '
                'string) ([]string, error) }\n',
            ), 1),
            (
                decl
                + 'func h(s S, r *http.Request) { '
                'v := r.FormValue("u"); s.get(v) }',
                1,
            ),
            (handler(
                'get := s.get\n    get(v)',
                decl + 'var s S\n',
            ), 1),
            (handler(
                'var s S\n    get := s.get\n    get(v)',
                decl,
            ), 1),
            (handler(
                'var s S\n'
                '    for _, get := range s.gets {\n'
                '        get(v)\n    }',
                f'type S struct {{ gets []{fetch} }}\n',
            ), 1),
            (handler(
                'var s S\n    s.get("https://example.com")',
                decl,
            ), 0),
            (handler(
                'var s S\n    s.get(v)',
                'type S struct { get func(string) '
                '(string, error) }\n',
            ), 0),
            (handler(
                'var s S\n    s.get(v)',
                decl
                + 'type T struct { get func(int) error }\n',
            ), 0),
            (handler(
                'var s S\n    s.get(v)',
                decl + f'type T struct {{ get []{fetch} }}\n',
            ), 0),
            (handler(
                'var s S\n    s.get(v)',
                'type S struct { get other.Getter }\n',
            ), 0),
            (handler('get(v)', decl), 0),
            (handler(
                'var s S\n    s.get = nil\n    s.get(v)',
                decl,
            ), 0),
            (handler(
                'var s, t S\n    s.get = nil\n    t.get(v)',
                decl,
            ), 1),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_channel_method_value_flagged(self):
        # A channel of a method value seeded
        # nothing on receive, even though the
        # received value is exactly that fetch or
        # dial; only a channel of the value itself
        # or of an interface seeded. It now seeds
        # the same way, while a send-only or inexact
        # channel, a fixed target, a request value
        # as the network name, a conflicting type
        # and a clean reassignment stay clean.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        fetch = 'func(string) (*http.Response, error)'
        for code, count in (
            (handler(
                f'var ch chan {fetch}\n'
                '    get := <-ch\n    get(v)'
            ), 1),
            (handler(
                f'ch := make(chan {fetch})\n'
                '    get := <-ch\n    get(v)'
            ), 1),
            (handler(
                f'var (\n ch chan {fetch}\n)\n'
                '    get := <-ch\n    get(v)'
            ), 1),
            (handler(
                'var ch chan Getter\n'
                '    get := <-ch\n    get(v)',
                f'type Getter = {fetch}\n',
            ), 1),
            (handler(
                'var ch Ch\n    get := <-ch\n    get(v)',
                f'type Ch = chan {fetch}\n',
            ), 1),
            (handler(
                f'var ch chan []{fetch}\n'
                '    gets := <-ch\n    gets[0](v)'
            ), 1),
            (handler(
                f'var ch chan {fetch}\n'
                '    for get := range ch {\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                f'var ch chan {fetch}\n'
                '    select {\n'
                '    case get := <-ch:\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                f'var ch chan {fetch}\n'
                '    get, ok := <-ch\n'
                '    _ = ok\n    get(v)'
            ), 1),
            (handler(
                f'var ch chan {fetch}\n'
                '    if get := <-ch; get != nil {\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                f'var ch chan {fetch}\n    (<-ch)(v)'
            ), 1),
            (handler(
                f'var ch chan []{fetch}\n    (<-ch)[0](v)'
            ), 1),
            (
                f'func h(ch chan {fetch}, '
                'r *http.Request) { '
                'v := r.FormValue("u"); '
                'get := <-ch; get(v) }',
                1,
            ),
            (handler(
                f'f := func(ch chan {fetch}) '
                '{ get := <-ch; get(v) }\n    _ = f'
            ), 1),
            (handler(
                'var s S\n    get := <-s.ch\n    get(v)',
                f'type S struct {{ ch chan {fetch} }}\n',
            ), 1),
            (handler(
                'var s S\n    get := <-s.chs[0]\n    get(v)',
                f'type S struct {{ chs []chan {fetch} }}\n',
            ), 1),
            (handler(
                'get := <-mk()\n    get(v)',
                f'func mk() chan {fetch} '
                '{ return nil }\n',
            ), 1),
            (handler(
                'ch, err := mk()\n    _ = err\n'
                '    get := <-ch\n    get(v)',
                f'func mk() (chan {fetch}, error) '
                '{ return nil, nil }\n',
            ), 1),
            (handler(
                f'var chs []chan {fetch}\n'
                '    get := <-chs[0]\n    get(v)'
            ), 1),
            (handler(
                f'for _, ch := range []chan {fetch}{{}} {{\n'
                '        get := <-ch\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                'var x any\n'
                f'    get := <-x.(chan {fetch})\n'
                '    get(v)'
            ), 1),
            (handler(
                'var ch chan func(string, string) '
                '(net.Conn, error)\n'
                '    dial := <-ch\n    dial("tcp", v)'
            ), 1),
            (handler(
                f'var ch <-chan {fetch}\n'
                '    get := <-ch\n    get(v)'
            ), 1),
            (handler(
                'get := <-ch\n    get(v)',
                f'var ch chan {fetch}\n',
            ), 1),
            (handler(
                'get := <-chs[0]\n    get(v)',
                f'var chs []chan {fetch}\n',
            ), 1),
            (handler(
                f'var ch chan {fetch}\n'
                '    get := <-ch\n'
                '    get("https://example.com")'
            ), 0),
            (handler(
                'var ch chan func(string) (string, error)\n'
                '    get := <-ch\n    get(v)'
            ), 0),
            (handler(
                f'var ch chan<- {fetch}\n'
                '    get := <-ch\n    get(v)'
            ), 0),
            (handler(
                'var ch chan func(string, string) '
                '(net.Conn, error)\n'
                '    dial := <-ch\n'
                '    dial(v, "example.com:80")'
            ), 0),
            (handler(
                'var ch Ch\n    get := <-ch\n    get(v)',
                f'type Ch = chan {fetch}\n'
                'func other() { type Ch chan int; '
                '_ = Ch(nil) }\n',
            ), 0),
            (handler(
                f'ch := make(chan {fetch})\n'
                '    ch = make(chan int)\n'
                '    get := <-ch\n    _ = get'
            ), 0),
            (handler(
                f'{{ var ch chan {fetch}; _ = ch }}\n'
                '    get := <-ch\n    get(v)'
            ), 0),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_channel_of_channel_receive_flagged(self):
        # A channel of a channel seeded nothing
        # on receive, even though the received
        # value is exactly the inner channel:
        # inner := <-outer held no channel
        # memory, so get := <-inner reached a
        # request-named target clean. It now
        # seeds the inner channel the same way
        # a declared channel seeds, while a
        # send-only outer or inner channel, an
        # inexact inner signature, a fixed
        # target, a conflicting type name and
        # a clean reassignment stay clean.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        fetch = 'func(string) (*http.Response, error)'
        getter = (
            'type Getter interface { '
            'Get(string) (*http.Response, error) }\n'
        )
        recv = 'inner := <-outer\n    get := <-inner\n    get(v)'
        for code, count in (
            (handler(f'var outer chan chan {fetch}\n    {recv}'), 1),
            (handler(
                'var outer chan chan *http.Client\n'
                '    inner := <-outer\n'
                '    cl := <-inner\n    cl.Get(v)'
            ), 1),
            (handler(
                'var outer chan chan Getter\n'
                '    inner := <-outer\n'
                '    g := <-inner\n    g.Get(v)',
                getter,
            ), 1),
            (handler(
                f'outer := make(chan chan {fetch})\n    {recv}'
            ), 1),
            (handler(
                f'var (\n outer chan chan {fetch}\n)\n    {recv}'
            ), 1),
            (handler(recv, f'var outer chan chan {fetch}\n'), 1),
            (handler(
                'inner := <-outers[0]\n'
                '    get := <-inner\n    get(v)',
                f'var outers []chan chan {fetch}\n',
            ), 1),
            (
                f'func h(outer chan chan {fetch}, '
                'r *http.Request) { '
                'v := r.FormValue("u"); '
                'inner := <-outer; get := <-inner; '
                'get(v) }',
                1,
            ),
            (handler(
                f'f := func(outer chan chan {fetch}) '
                '{ inner := <-outer; get := <-inner; '
                'get(v) }\n    _ = f'
            ), 1),
            (handler(
                'var s S\n    inner := <-s.ch\n'
                '    get := <-inner\n    get(v)',
                f'type S struct {{ ch chan chan {fetch} }}\n',
            ), 1),
            (handler(
                'inner := <-mk()\n'
                '    get := <-inner\n    get(v)',
                f'func mk() chan chan {fetch} '
                '{ return nil }\n',
            ), 1),
            (handler(
                'outer, err := mk()\n    _ = err\n    ' + recv,
                f'func mk() (chan chan {fetch}, error) '
                '{ return nil, nil }\n',
            ), 1),
            (handler(
                f'var outers []chan chan {fetch}\n'
                '    inner := <-outers[0]\n'
                '    get := <-inner\n    get(v)'
            ), 1),
            (handler(
                'var outer Outer\n    ' + recv,
                f'type Outer = chan chan {fetch}\n',
            ), 1),
            (handler(
                f'var outer chan Ch\n    {recv}',
                f'type Ch = chan {fetch}\n',
            ), 1),
            (handler(
                f'var x any\n'
                f'    inner := <-x.(chan chan {fetch})\n'
                '    get := <-inner\n    get(v)'
            ), 1),
            (handler(
                f'for _, outer := range '
                f'[]chan chan {fetch}{{}} {{\n'
                '        inner := <-outer\n'
                '        get := <-inner\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                f'var outer chan chan {fetch}\n'
                '    select {\n'
                '    case inner := <-outer:\n'
                '        get := <-inner\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                f'var outer chan chan {fetch}\n'
                '    if inner := <-outer; inner != nil {\n'
                '        get := <-inner\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                f'var outer chan chan {fetch}\n'
                '    for inner := range outer {\n'
                '        get := <-inner\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                f'var outer chan chan {fetch}\n'
                '    (<- (<-outer))(v)'
            ), 1),
            (handler(
                'var outer chan chan func(string, string) '
                '(net.Conn, error)\n'
                '    inner := <-outer\n'
                '    dial := <-inner\n'
                '    dial("tcp", v)'
            ), 1),
            (handler(
                f'var outer <-chan chan {fetch}\n    {recv}'
            ), 1),
            (handler(
                f'var outer chan <-chan {fetch}\n    {recv}'
            ), 1),
            (handler(
                f'var outer chan chan []{fetch}\n'
                '    inner := <-outer\n'
                '    gets := <-inner\n    gets[0](v)'
            ), 1),
            (handler(
                f'var outer chan chan {fetch}\n'
                '    { var outer chan chan int; _ = outer }\n'
                '    ' + recv
            ), 1),
            (handler(
                f'var outer chan<- chan {fetch}\n    {recv}'
            ), 0),
            (handler(
                f'var outer chan chan<- {fetch}\n    {recv}'
            ), 0),
            (handler(
                'var outer chan chan func(string) '
                '(string, error)\n    ' + recv
            ), 0),
            (handler(
                f'var outer chan chan {fetch}\n'
                '    inner := <-outer\n'
                '    get := <-inner\n'
                '    get("https://example.com")'
            ), 0),
            (handler(
                f'var outer chan chan {fetch}\n'
                '    outer = nil\n    ' + recv
            ), 0),
            (handler(
                'var outer Outer\n    ' + recv,
                f'type Outer = chan chan {fetch}\n'
                'func other() { type Outer chan int; '
                '_ = Outer(nil) }\n',
            ), 0),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_triple_channel_receive_flagged(self):
        # A channel of a channel of a channel
        # seeded nothing on receive, even though
        # each receive hands back exactly the
        # next inner channel: mid := <-outer
        # held no channel-of-channel memory, so
        # receiving twice more reached a
        # request-named target clean. It now
        # seeds one level further out, while a
        # send-only channel at any level, an
        # inexact inner signature, a fixed
        # target, a conflicting type name and
        # a clean reassignment stay clean.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        fetch = 'func(string) (*http.Response, error)'
        getter = (
            'type Getter interface { '
            'Get(string) (*http.Response, error) }\n'
        )
        recv = (
            'mid := <-outer\n    inner := <-mid\n'
            '    get := <-inner\n    get(v)'
        )
        for code, count in (
            (handler(
                f'var outer chan chan chan {fetch}\n    {recv}'
            ), 1),
            (handler(
                'var outer chan chan chan *http.Client\n'
                '    mid := <-outer\n'
                '    inner := <-mid\n'
                '    cl := <-inner\n    cl.Get(v)'
            ), 1),
            (handler(
                'var outer chan chan chan Getter\n'
                '    mid := <-outer\n'
                '    inner := <-mid\n'
                '    g := <-inner\n    g.Get(v)',
                getter,
            ), 1),
            (handler(
                f'outer := make(chan chan chan {fetch})\n'
                f'    {recv}'
            ), 1),
            (handler(
                f'var (\n outer chan chan chan {fetch}\n)\n'
                f'    {recv}'
            ), 1),
            (handler(recv, f'var outer chan chan chan {fetch}\n'), 1),
            (
                f'func h(outer chan chan chan {fetch}, '
                'r *http.Request) { '
                'v := r.FormValue("u"); '
                'mid := <-outer; inner := <-mid; '
                'get := <-inner; get(v) }',
                1,
            ),
            (handler(
                f'f := func(outer chan chan chan {fetch}) '
                '{ mid := <-outer; inner := <-mid; '
                'get := <-inner; get(v) }\n    _ = f'
            ), 1),
            (handler(
                'var s S\n    mid := <-s.ch\n'
                '    inner := <-mid\n'
                '    get := <-inner\n    get(v)',
                f'type S struct {{ ch chan chan chan {fetch} }}\n',
            ), 1),
            (handler(
                'mid := <-mk()\n    inner := <-mid\n'
                '    get := <-inner\n    get(v)',
                f'func mk() chan chan chan {fetch} '
                '{ return nil }\n',
            ), 1),
            (handler(
                'outer, err := mk()\n    _ = err\n    ' + recv,
                f'func mk() (chan chan chan {fetch}, error) '
                '{ return nil, nil }\n',
            ), 1),
            (handler(
                'var outer Outer\n    ' + recv,
                f'type Outer = chan chan chan {fetch}\n',
            ), 1),
            (handler(
                f'var outer chan Ch\n    {recv}',
                f'type Ch = chan chan {fetch}\n',
            ), 1),
            (handler(
                f'var x any\n'
                f'    mid := <-x.(chan chan chan {fetch})\n'
                '    inner := <-mid\n'
                '    get := <-inner\n    get(v)'
            ), 1),
            (handler(
                f'for _, outer := range '
                f'[]chan chan chan {fetch}{{}} {{\n'
                '        mid := <-outer\n'
                '        inner := <-mid\n'
                '        get := <-inner\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                f'var outers []chan chan chan {fetch}\n'
                '    for _, outer := range outers {\n'
                '        mid := <-outer\n'
                '        inner := <-mid\n'
                '        get := <-inner\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                f'var outers []chan chan chan {fetch}\n'
                '    mid := <-outers[0]\n'
                '    inner := <-mid\n'
                '    get := <-inner\n    get(v)'
            ), 1),
            (handler(
                f'var outer chan chan chan {fetch}\n'
                '    select {\n'
                '    case mid := <-outer:\n'
                '        inner := <-mid\n'
                '        get := <-inner\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                f'var outer chan chan chan {fetch}\n'
                '    if mid := <-outer; mid != nil {\n'
                '        inner := <-mid\n'
                '        get := <-inner\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                f'var outer chan chan chan {fetch}\n'
                '    for mid := range outer {\n'
                '        inner := <-mid\n'
                '        get := <-inner\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                f'var outer chan chan chan {fetch}\n'
                '    (<- (<- (<-outer)))(v)'
            ), 1),
            (handler(
                'var outer chan chan chan '
                'func(string, string) (net.Conn, error)\n'
                '    mid := <-outer\n'
                '    inner := <-mid\n'
                '    dial := <-inner\n'
                '    dial("tcp", v)'
            ), 1),
            (handler(
                f'var outer <-chan chan chan {fetch}\n    {recv}'
            ), 1),
            (handler(
                f'var outer chan<- chan chan {fetch}\n    {recv}'
            ), 0),
            (handler(
                f'var outer chan chan<- chan {fetch}\n    {recv}'
            ), 0),
            (handler(
                f'var outer chan chan chan<- {fetch}\n    {recv}'
            ), 0),
            (handler(
                'var outer chan chan chan func(string) '
                '(string, error)\n    ' + recv
            ), 0),
            (handler(
                f'var outer chan chan chan {fetch}\n'
                '    mid := <-outer\n'
                '    inner := <-mid\n'
                '    get := <-inner\n'
                '    get("https://example.com")'
            ), 0),
            (handler(
                f'var outer chan chan chan {fetch}\n'
                '    outer = nil\n    ' + recv
            ), 0),
            (handler(
                'var outer Outer\n    ' + recv,
                f'type Outer = chan chan chan {fetch}\n'
                'func other() { type Outer chan int; '
                '_ = Outer(nil) }\n',
            ), 0),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_quad_channel_receive_flagged(self):
        # A channel of a channel of a channel
        # of a channel seeded nothing on
        # receive, even though each receive
        # hands back exactly the next inner
        # channel: a := <-outer held no
        # triple-channel memory, so receiving
        # three more times reached a
        # request-named target clean. It now
        # seeds one level further out, while a
        # send-only channel at any level, an
        # inexact inner signature, a fixed
        # target, a conflicting type name, an
        # unfinished chain and a clean
        # reassignment stay clean.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        fetch = 'func(string) (*http.Response, error)'
        getter = (
            'type Getter interface { '
            'Get(string) (*http.Response, error) }\n'
        )
        recv = (
            'a := <-outer\n    b := <-a\n'
            '    c := <-b\n    get := <-c\n    get(v)'
        )
        for code, count in (
            (handler(
                f'var outer chan chan chan chan {fetch}\n'
                f'    {recv}'
            ), 1),
            (handler(
                'var outer chan chan chan chan '
                '*http.Client\n'
                '    a := <-outer\n    b := <-a\n'
                '    c := <-b\n    cl := <-c\n'
                '    cl.Get(v)'
            ), 1),
            (handler(
                'var outer chan chan chan chan Getter\n'
                '    a := <-outer\n    b := <-a\n'
                '    c := <-b\n    g := <-c\n'
                '    g.Get(v)',
                getter,
            ), 1),
            (handler(
                f'outer := make(chan chan chan chan '
                f'{fetch})\n    {recv}'
            ), 1),
            (handler(
                f'var (\n outer chan chan chan chan '
                f'{fetch}\n)\n    {recv}'
            ), 1),
            (handler(
                recv,
                f'var outer chan chan chan chan {fetch}\n',
            ), 1),
            (
                f'func h(outer chan chan chan chan '
                f'{fetch}, r *http.Request) {{ '
                'v := r.FormValue("u"); '
                'a := <-outer; b := <-a; c := <-b; '
                'get := <-c; get(v) }',
                1,
            ),
            (handler(
                f'f := func(outer chan chan chan chan '
                f'{fetch}) {{ a := <-outer; b := <-a; '
                'c := <-b; get := <-c; get(v) }\n'
                '    _ = f'
            ), 1),
            (handler(
                'var s S\n    a := <-s.ch\n'
                '    b := <-a\n    c := <-b\n'
                '    get := <-c\n    get(v)',
                f'type S struct {{ ch chan chan chan '
                f'chan {fetch} }}\n',
            ), 1),
            (handler(
                'a := <-mk()\n    b := <-a\n'
                '    c := <-b\n    get := <-c\n'
                '    get(v)',
                f'func mk() chan chan chan chan {fetch} '
                '{ return nil }\n',
            ), 1),
            (handler(
                'outer, err := mk()\n    _ = err\n    '
                + recv,
                f'func mk() (chan chan chan chan '
                f'{fetch}, error) '
                '{ return nil, nil }\n',
            ), 1),
            (handler(
                'var outer Outer\n    ' + recv,
                f'type Outer = chan chan chan chan '
                f'{fetch}\n',
            ), 1),
            (handler(
                f'var outer chan Ch\n    {recv}',
                f'type Ch = chan chan chan {fetch}\n',
            ), 1),
            (handler(
                'var x any\n'
                f'    a := <-x.(chan chan chan chan '
                f'{fetch})\n'
                '    b := <-a\n    c := <-b\n'
                '    get := <-c\n    get(v)'
            ), 1),
            (handler(
                'for _, outer := range '
                f'[]chan chan chan chan {fetch}{{}} {{\n'
                '        a := <-outer\n'
                '        b := <-a\n'
                '        c := <-b\n'
                '        get := <-c\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                f'var outers []chan chan chan chan '
                f'{fetch}\n'
                '    for _, outer := range outers {\n'
                '        a := <-outer\n'
                '        b := <-a\n'
                '        c := <-b\n'
                '        get := <-c\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                f'var outers []chan chan chan chan '
                f'{fetch}\n'
                '    a := <-outers[0]\n'
                '    b := <-a\n    c := <-b\n'
                '    get := <-c\n    get(v)'
            ), 1),
            (handler(
                f'var outer chan chan chan chan {fetch}\n'
                '    select {\n'
                '    case a := <-outer:\n'
                '        b := <-a\n'
                '        c := <-b\n'
                '        get := <-c\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                f'var outer chan chan chan chan {fetch}\n'
                '    if a := <-outer; a != nil {\n'
                '        b := <-a\n'
                '        c := <-b\n'
                '        get := <-c\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                f'var outer chan chan chan chan {fetch}\n'
                '    for a := range outer {\n'
                '        b := <-a\n'
                '        c := <-b\n'
                '        get := <-c\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                f'var outer chan chan chan chan {fetch}\n'
                '    (<- (<- (<- (<-outer))))(v)'
            ), 1),
            (handler(
                'var outer chan chan chan chan '
                'func(string, string) (net.Conn, error)\n'
                '    a := <-outer\n    b := <-a\n'
                '    c := <-b\n    dial := <-c\n'
                '    dial("tcp", v)'
            ), 1),
            (handler(
                f'var outer <-chan chan chan chan '
                f'{fetch}\n    {recv}'
            ), 1),
            (handler(
                f'var outer chan<- chan chan chan '
                f'{fetch}\n    {recv}'
            ), 0),
            (handler(
                f'var outer chan chan<- chan chan '
                f'{fetch}\n    {recv}'
            ), 0),
            (handler(
                f'var outer chan chan chan<- chan '
                f'{fetch}\n    {recv}'
            ), 0),
            (handler(
                f'var outer chan chan chan chan<- '
                f'{fetch}\n    {recv}'
            ), 0),
            (handler(
                'var outer chan chan chan chan '
                'func(string) (string, error)\n    '
                + recv
            ), 0),
            (handler(
                f'var outer chan chan chan chan {fetch}\n'
                '    a := <-outer\n    b := <-a\n'
                '    c := <-b\n    get := <-c\n'
                '    get("https://example.com")'
            ), 0),
            (handler(
                f'var outer chan chan chan chan {fetch}\n'
                '    outer = nil\n    ' + recv
            ), 0),
            (handler(
                'var outer Outer\n    ' + recv,
                f'type Outer = chan chan chan chan '
                f'{fetch}\n'
                'func other() { type Outer chan int; '
                '_ = Outer(nil) }\n',
            ), 0),
            (handler(
                f'var outer chan chan chan chan {fetch}\n'
                '    a := <-outer\n    b := <-a\n'
                '    get := <-b\n    get(v)'
            ), 0),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_chan_collection_element_receive_flagged(self):
        # A channel of a collection of channels
        # seeded nothing on receive, even though
        # the received value is exactly that
        # collection: chs := <-outer held no
        # collection memory, so receiving from
        # an element reached a request-named
        # target clean. It now seeds the
        # collection the same way a declared
        # collection seeds, while a send-only
        # outer or element channel, an inexact
        # element signature, a fixed target, a
        # conflicting type name and a clean
        # reassignment stay clean.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        fetch = 'func(string) (*http.Response, error)'
        getter = (
            'type Getter interface { '
            'Get(string) (*http.Response, error) }\n'
        )
        recv = 'chs := <-outer\n    get := <-chs[0]\n    get(v)'
        for code, count in (
            (handler(f'var outer chan []chan {fetch}\n    {recv}'), 1),
            (handler(
                f'var outer chan map[string]chan {fetch}\n'
                '    m := <-outer\n'
                '    get := <-m["k"]\n    get(v)'
            ), 1),
            (handler(
                f'var outer chan []chan {fetch}\n'
                '    chs := <-outer\n'
                '    for _, ch := range chs {\n'
                '        get := <-ch\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                'var outer chan []chan *http.Client\n'
                '    chs := <-outer\n'
                '    cl := <-chs[0]\n    cl.Get(v)'
            ), 1),
            (handler(
                'var outer chan []chan Getter\n'
                '    chs := <-outer\n'
                '    g := <-chs[0]\n    g.Get(v)',
                getter,
            ), 1),
            (handler(
                f'outer := make(chan []chan {fetch})\n    {recv}'
            ), 1),
            (handler(recv, f'var outer chan []chan {fetch}\n'), 1),
            (
                f'func h(outer chan []chan {fetch}, '
                'r *http.Request) { '
                'v := r.FormValue("u"); '
                'chs := <-outer; get := <-chs[0]; '
                'get(v) }',
                1,
            ),
            (handler(
                'var s S\n    chs := <-s.ch\n'
                '    get := <-chs[0]\n    get(v)',
                f'type S struct {{ ch chan []chan {fetch} }}\n',
            ), 1),
            (handler(
                'chs := <-mk()\n'
                '    get := <-chs[0]\n    get(v)',
                f'func mk() chan []chan {fetch} '
                '{ return nil }\n',
            ), 1),
            (handler(
                'var outer Outer\n    ' + recv,
                f'type Outer = chan []chan {fetch}\n',
            ), 1),
            (handler(
                f'var x any\n'
                f'    chs := <-x.(chan []chan {fetch})\n'
                '    get := <-chs[0]\n    get(v)'
            ), 1),
            (handler(
                f'for _, outer := range '
                f'[]chan []chan {fetch}{{}} {{\n'
                '        chs := <-outer\n'
                '        get := <-chs[0]\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                f'var outers []chan []chan {fetch}\n'
                '    for _, outer := range outers {\n'
                '        chs := <-outer\n'
                '        get := <-chs[0]\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                f'var outer chan []chan {fetch}\n'
                '    select {\n'
                '    case chs := <-outer:\n'
                '        get := <-chs[0]\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                f'var outer chan []chan {fetch}\n'
                '    if chs := <-outer; chs != nil {\n'
                '        get := <-chs[0]\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                f'var outer chan []chan {fetch}\n'
                '    for chs := range outer {\n'
                '        get := <-chs[0]\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                f'var outer chan []chan {fetch}\n'
                '    (<- (<-outer)[0])(v)'
            ), 1),
            (handler(
                f'var outer chan<- []chan {fetch}\n    {recv}'
            ), 0),
            (handler(
                f'var outer chan []chan<- {fetch}\n    {recv}'
            ), 0),
            (handler(
                'var outer chan []chan func(string) '
                '(string, error)\n    ' + recv
            ), 0),
            (handler(
                f'var outer chan []chan {fetch}\n'
                '    chs := <-outer\n'
                '    get := <-chs[0]\n'
                '    get("https://example.com")'
            ), 0),
            (handler(
                f'var outer chan []chan {fetch}\n'
                '    outer = nil\n    ' + recv
            ), 0),
            (handler(
                'var outer Outer\n    ' + recv,
                f'type Outer = chan []chan {fetch}\n'
                'func other() { type Outer chan int; '
                '_ = Outer(nil) }\n',
            ), 0),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_one_line_range_channel_body_flagged(self):
        # A one-line range over a collection of
        # channels seeded the range channel but
        # never walked the body's first
        # declaration, which rode the header
        # statement: get := <-ch reached a
        # request-named target clean, while the
        # same body on the next line flagged.
        # The body now walks as its own
        # statement after the range seeding,
        # while a send-only element channel, a
        # clean shadowing declaration, a fixed
        # target, the index name and a use
        # after the loop stay clean, and a
        # shadowed outer name comes back.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        fetch = 'func(string) (*http.Response, error)'
        getter = (
            'type Getter interface { '
            'Get(string) (*http.Response, error) }\n'
        )
        for code, count in (
            (handler(
                f'for _, ch := range []chan {fetch}{{}} '
                '{ get := <-ch; get(v) }'
            ), 1),
            (handler(
                f'var chs []chan {fetch}\n'
                '    for _, ch := range chs '
                '{ get := <-ch; get(v) }'
            ), 1),
            (handler(
                f'var m map[string]chan {fetch}\n'
                '    for _, ch := range m '
                '{ get := <-ch; get(v) }'
            ), 1),
            (handler(
                'var chs []chan *http.Client\n'
                '    for _, ch := range chs '
                '{ cl := <-ch; cl.Get(v) }'
            ), 1),
            (handler(
                'var chs []chan Getter\n'
                '    for _, ch := range chs '
                '{ g := <-ch; g.Get(v) }',
                getter,
            ), 1),
            (handler(
                'for _, ch := range mk() '
                '{ get := <-ch; get(v) }',
                f'func mk() []chan {fetch} '
                '{ return nil }\n',
            ), 1),
            (handler(
                f'for _, ch := range make([]chan {fetch}, 1) '
                '{ get := <-ch; get(v) }'
            ), 1),
            (handler(
                f'var x any\n'
                f'    for _, ch := range x.([]chan {fetch}) '
                '{ get := <-ch; get(v) }'
            ), 1),
            (handler(
                'var s S\n'
                '    for _, ch := range s.chs '
                '{ get := <-ch; get(v) }',
                f'type S struct {{ chs []chan {fetch} }}\n',
            ), 1),
            (handler(
                f'var chs []chan {fetch}\n'
                '    for _, ch := range chs '
                '{ get, ok := <-ch; _ = ok; get(v) }'
            ), 1),
            (handler(
                f'var chs []chan {fetch}\n'
                '    for _, ch := range chs '
                '{ for get := range ch { get(v) } }'
            ), 1),
            (handler(
                f'var chs []chan {fetch}\n'
                '    for _, ch := range chs '
                '{ select { case get := <-ch: get(v) } }'
            ), 1),
            (handler(
                f'var chs []chan {fetch}\n'
                '    for _, ch := range chs '
                '{ if get := <-ch; get != nil '
                '{ get(v) } }'
            ), 1),
            (handler(
                f'var gets []{fetch}\n'
                '    for _, get := range gets '
                '{ g := get; g(v) }'
            ), 1),
            (handler(
                f'var chs []chan {fetch}\n'
                '    get := func(s string) string '
                '{ return s }\n'
                '    for _, ch := range chs '
                '{ get := <-ch; get(v) }\n'
                '    _ = get(v)'
            ), 1),
            (handler(
                f'var chs []chan<- {fetch}\n'
                '    for _, ch := range chs '
                '{ get := <-ch; get(v) }'
            ), 0),
            (handler(
                f'var chs []chan {fetch}\n'
                '    for _, ch := range chs '
                '{ get := func(s string) string '
                '{ return s }; _ = get(v) }'
            ), 0),
            (handler(
                f'var chs []chan {fetch}\n'
                '    for _, ch := range chs '
                '{ get := <-ch; '
                'get("https://example.com") }'
            ), 0),
            (handler(
                f'var chs []chan {fetch}\n'
                '    for ch := range chs '
                '{ get := <-ch; get(v) }'
            ), 0),
            (handler(
                f'var chs []chan {fetch}\n'
                '    for _, ch := range chs '
                '{ get := <-ch; _ = get }\n'
                '    get(v)'
            ), 0),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_labelled_range_flagged(self):
        # A label before a range statement kept
        # every anchored range pattern from
        # matching, so the element seeded
        # nothing and reached a request-named
        # target clean while the same unlabelled
        # range flagged. The label is no part
        # of the binding: each spelling seeds
        # as the unlabelled range does, while
        # another package's element, the index
        # name, a fixed target and a use after
        # the loop stay clean, and a shadowed
        # outer name comes back.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        fetch = 'func(string) (*http.Response, error)'
        getter = (
            'type Getter interface { '
            'Get(string) (*http.Response, error) }\n'
        )
        for code, count in (
            (handler(
                'var cls []*http.Client\n'
                '    outer: for _, cl := range cls {\n'
                '        cl.Get(v)\n    }'
            ), 1),
            (handler(
                'outer: for _, cl := range '
                '[]*http.Client{{}} {\n'
                '        cl.Get(v)\n    }'
            ), 1),
            (handler(
                f'var chs []chan {fetch}\n'
                '    outer: for _, ch := range chs {\n'
                '        get := <-ch\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                f'var gets []{fetch}\n'
                '    outer: for _, get := range gets {\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                'var gs []Getter\n'
                '    outer: for _, g := range gs {\n'
                '        g.Get(v)\n    }',
                getter,
            ), 1),
            (handler(
                f'var ch chan {fetch}\n'
                '    outer: for get := range ch {\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                'var cls []*http.Client\n'
                '    outer: for _, cl := range cls '
                '{ cl.Get(v) }'
            ), 1),
            (handler(
                'var cl *http.Client\n'
                '    var others []*other.Client\n'
                '    outer: for _, cl := range others {\n'
                '        cl.Get(v)\n    }\n'
                '    cl.Get(v)'
            ), 1),
            (handler(
                'var cls []*other.Client\n'
                '    outer: for _, cl := range cls {\n'
                '        cl.Get(v)\n    }'
            ), 0),
            (handler(
                'var cls []*http.Client\n'
                '    outer: for cl := range cls {\n'
                '        cl.Get(v)\n    }'
            ), 0),
            (handler(
                'var cls []*http.Client\n'
                '    outer: for _, cl := range cls {\n'
                '        cl.Get("https://example.com")'
                '\n    }'
            ), 0),
            (handler(
                'var cls []*http.Client\n'
                '    outer: for _, cl := range cls {\n'
                '        _ = cl\n    }\n'
                '    cl.Get(v)'
            ), 0),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_named_collection_range_flagged(self):
        # A defined collection type — type Clients
        # []*http.Client, no alias = — mapped in no
        # position, so ranging its literal (or a
        # variable, parameter, field or helper
        # result of the type) seeded no element
        # and reached a request-named target
        # clean, while the alias spelling flagged.
        # The element type is exact either way, so
        # each spelling now flags; a defined
        # scalar type, another package's or a
        # defined element, a conflicting name, a
        # pointer to the collection, the index
        # name, a fixed target, a wrong-family
        # method and a use after the loop stay
        # clean, and a shadowed outer name comes
        # back.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        clients = 'type Clients []*http.Client\n'
        for code, count in (
            (handler(
                'for _, cl := range Clients{{}} {\n'
                '        cl.Get(v)\n    }', clients,
            ), 1),
            (handler(
                'for _, cl := range Clients{} {\n'
                '        cl.Get(v)\n    }',
                'type Clients map[string]*http.Client\n',
            ), 1),
            (handler(
                'for _, cl := range Clients{{}} {\n'
                '        cl.Get(v)\n    }',
                'type Clients [1]*http.Client\n',
            ), 1),
            (handler(
                'for _, d := range Dialers{{}} {\n'
                '        d.Dial("tcp", v)\n    }',
                'type Dialers []*net.Dialer\n',
            ), 1),
            (handler(
                'for _, rs := range Resolvers{{}} {\n'
                '        rs.LookupHost(nil, v)\n    }',
                'type Resolvers []*net.Resolver\n',
            ), 1),
            (handler(
                'var cls Clients\n'
                '    for _, cl := range cls {\n'
                '        cl.Get(v)\n    }', clients,
            ), 1),
            (handler(
                'for _, cl := range make(Clients, 1) {\n'
                '        cl.Get(v)\n    }', clients,
            ), 1),
            (handler(
                'cls := []*http.Client{{}}\n'
                '    for _, cl := range Clients(cls) {\n'
                '        cl.Get(v)\n    }', clients,
            ), 1),
            (handler(
                'cls := Clients{{}}\n'
                '    for _, cl := range cls[:] {\n'
                '        cl.Get(v)\n    }', clients,
            ), 1),
            (handler(
                'cls := Clients{{}}\n    cls[0].Get(v)',
                clients,
            ), 1),
            (handler(
                'for _, cl := range Clients{{}} {\n'
                '        cl.Get(v)\n    }',
                'type (\n    Clients []*http.Client\n)\n',
            ), 1),
            (handler(
                'for _, cl := range More{{}} {\n'
                '        cl.Get(v)\n    }',
                clients + 'type More Clients\n',
            ), 1),
            (handler(
                'for _, cl := range More{{}} {\n'
                '        cl.Get(v)\n    }',
                clients + 'type More = Clients\n',
            ), 1),
            (handler(
                'for _, cl := range Clients{{}} {\n'
                '        cl.Get(v)\n    }',
                'type Alias = http.Client\n'
                'type Clients []*Alias\n',
            ), 1),
            (handler(
                's := S{}\n'
                '    for _, cl := range s.Clients {\n'
                '        cl.Get(v)\n    }',
                clients
                + 'type S struct { Clients Clients }\n',
            ), 1),
            (handler(
                'for _, cl := range mk() {\n'
                '        cl.Get(v)\n    }',
                clients
                + 'func mk() Clients { return nil }\n',
            ), 1),
            (
                clients
                + 'func h(w http.ResponseWriter, '
                'r *http.Request, cls Clients) {\n'
                '    v := r.FormValue("u")\n'
                '    for _, cl := range cls {\n'
                '        cl.Get(v)\n    }\n}',
                1,
            ),
            (handler(
                'cl := &http.Client{}\n'
                '    for _, cl := range Others{{}} {\n'
                '        cl.Get(v)\n    }\n'
                '    cl.Get(v)',
                'type Others []*other.Client\n',
            ), 1),
            (handler(
                'var cl *MyClient\n    cl.Get(v)',
                'type MyClient http.Client\n',
            ), 0),
            (handler(
                'var cl *More\n    cl.Get(v)',
                'type MyClient = http.Client\n'
                'type More MyClient\n',
            ), 0),
            (handler(
                'for _, cl := range Clients{{}} {\n'
                '        cl.Get(v)\n    }',
                'type Clients []*other.Client\n',
            ), 0),
            (handler(
                'for _, cl := range Clients{{}} {\n'
                '        cl.Get(v)\n    }',
                'type MyClient http.Client\n'
                'type Clients []*MyClient\n',
            ), 0),
            (handler(
                'for _, cl := range Clients{{}} {\n'
                '        cl.Get(v)\n    }',
                clients + 'type Clients []*net.Dialer\n',
            ), 0),
            (handler(
                'var cls *Clients\n'
                '    for _, cl := range *cls {\n'
                '        cl.Get(v)\n    }', clients,
            ), 0),
            (handler(
                'for cl := range Clients{{}} {\n'
                '        cl.Get(v)\n    }', clients,
            ), 0),
            (handler(
                'for _, cl := range Clients{{}} {\n'
                '        cl.Get("https://example.com")'
                '\n    }', clients,
            ), 0),
            (handler(
                'for _, d := range Dialers{{}} {\n'
                '        d.Get(v)\n    }',
                'type Dialers []*net.Dialer\n',
            ), 0),
            (handler(
                'for _, cl := range Clients{{}} {\n'
                '        _ = cl\n    }\n    cl.Get(v)',
                clients,
            ), 0),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_named_nested_collection_range_flagged(self):
        # A named nested collection type — type
        # Nested [][]*http.Client — mapped in no
        # position, so ranging its literal (or a
        # variable, parameter, field or helper
        # result of the type) seeded no inner
        # collection and reached a request-named
        # target clean, while the unnamed nested
        # literal flagged. The inner element
        # type is exact either way, so each
        # spelling now flags; another package's
        # or a defined element, a conflicting
        # name, a pointer to the collection, the
        # index name, a fixed target, a
        # wrong-family method, a clean
        # reassignment and a use after the loop
        # stay clean, and a shadowed outer name
        # comes back.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        nested = 'type Nested [][]*http.Client\n'
        getter = (
            'type Getter interface { '
            'Get(string) (*http.Response, error) }\n'
        )

        def ranged(expr):
            return (
                f'for _, inner := range {expr} {{\n'
                '        for _, cl := range inner {\n'
                '            cl.Get(v)\n'
                '        }\n    }'
            )

        for code, count in (
            (handler(ranged('Nested{{}}'), nested), 1),
            (handler(
                ranged('Nested{}'),
                'type Nested map[string]'
                'map[string]*http.Client\n',
            ), 1),
            (handler(
                ranged('Nested{{}}'),
                'type Nested []map[string]'
                '*http.Client\n',
            ), 1),
            (handler(
                'for _, inner := range Nested{{}} {\n'
                '        for _, d := range inner {\n'
                '            d.Dial("tcp", v)\n'
                '        }\n    }',
                'type Nested [][]*net.Dialer\n',
            ), 1),
            (handler(
                'for _, inner := range Nested{{}} {\n'
                '        for _, rs := range inner {\n'
                '            rs.LookupHost(nil, v)\n'
                '        }\n    }',
                'type Nested [][]*net.Resolver\n',
            ), 1),
            (handler(
                'for _, inner := range Nested{{}} {\n'
                '        for _, g := range inner {\n'
                '            g.Get(v)\n'
                '        }\n    }',
                getter + 'type Nested [][]Getter\n',
            ), 1),
            (handler(
                ranged('Nested{{}}'),
                'type Clients []*http.Client\n'
                'type Nested []Clients\n',
            ), 1),
            (handler(
                ranged('More{{}}'),
                nested + 'type More Nested\n',
            ), 1),
            (handler(
                ranged('Nested{{}}'),
                'type Nested = [][]*http.Client\n',
            ), 1),
            (handler(
                ranged('Nested{{}}'),
                'type (\n    Nested [][]*http.Client\n)\n',
            ), 1),
            (handler(
                'var n Nested\n    ' + ranged('n'),
                nested,
            ), 1),
            (handler(
                'n := Nested{{}}\n    ' + ranged('n'),
                nested,
            ), 1),
            (handler(ranged('make(Nested, 1)'), nested), 1),
            (handler(ranged('Nested(x)'), nested), 1),
            (handler(ranged('x.(Nested)'), nested), 1),
            (handler(
                ranged('mk()'),
                nested
                + 'func mk() Nested { return nil }\n',
            ), 1),
            (handler(
                'n, err := mk()\n    _ = err\n    '
                + ranged('n'),
                nested
                + 'func mk() (Nested, error) '
                '{ return nil, nil }\n',
            ), 1),
            (handler(
                's := S{}\n    ' + ranged('s.Nested'),
                nested
                + 'type S struct { Nested Nested }\n',
            ), 1),
            (handler(
                ranged('n'), nested + 'var n Nested\n'
            ), 1),
            (
                nested
                + 'func h(r *http.Request, n Nested) {\n'
                '    v := r.FormValue("u")\n'
                '    for _, inner := range n {\n'
                '        for _, cl := range inner {\n'
                '            cl.Get(v)\n'
                '        }\n    }\n}',
                1,
            ),
            (handler(
                'n := Nested{{}}\n'
                '    { n := [][]string{{}}\n'
                '        _ = n }\n    ' + ranged('n'),
                nested,
            ), 1),
            (handler(
                ranged('Nested{{}}'),
                'type Nested [][]*other.Client\n',
            ), 0),
            (handler(
                ranged('Nested{{}}'),
                'type MyClient http.Client\n'
                'type Nested [][]*MyClient\n',
            ), 0),
            (handler(
                ranged('Nested{{}}'),
                nested + 'type Nested [][]*net.Dialer\n',
            ), 0),
            (handler(
                'var n *Nested\n    ' + ranged('*n'),
                nested,
            ), 0),
            (handler(
                'for _, inner := range Nested{{}} {\n'
                '        for _, cl := range inner {\n'
                '            cl.Get('
                '"https://example.com")\n'
                '        }\n    }',
                nested,
            ), 0),
            (handler(
                'for _, inner := range Nested{{}} {\n'
                '        for _, d := range inner {\n'
                '            d.Get(v)\n'
                '        }\n    }',
                'type Nested [][]*net.Dialer\n',
            ), 0),
            (handler(
                'n := Nested{{}}\n    n = nil\n    '
                + ranged('n'),
                nested,
            ), 0),
            (handler(
                'for _, inner := range Nested{{}} {\n'
                '        _ = inner\n    }\n'
                '    for _, cl := range inner {\n'
                '        cl.Get(v)\n    }',
                nested,
            ), 0),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_named_embedded_collection_range_flagged(self):
        # A defined collection of an embedding
        # struct — type Clients []S where S embeds
        # the client — mapped in no position, so
        # ranging its literal (or a variable,
        # parameter, field or helper result of the
        # type) seeded no element and reached a
        # request-named target clean, while the
        # alias and unnamed spellings flagged. The
        # element promotes the same sink either
        # way, so each spelling now flags; a
        # defined scalar, another package's
        # element, a conflicting name, an own
        # method shadowing the promoted one, the
        # index name, a fixed target, a
        # wrong-family method, a clean
        # reassignment and a use after the loop
        # stay clean, and a shadowed outer name
        # comes back.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        embedded = 'type S struct { *http.Client }\n'
        clients = embedded + 'type Clients []S\n'
        ranged = (
            'for _, s := range %s {\n'
            '        s.Get(v)\n    }'
        )
        for code, count in (
            (handler(ranged % 'Clients{{}}', clients), 1),
            (handler(
                ranged % 'Clients{{}}',
                embedded + 'type Clients []*S\n',
            ), 1),
            (handler(
                ranged % 'Clients{}',
                embedded + 'type Clients map[string]S\n',
            ), 1),
            (handler(
                ranged % 'More{{}}',
                clients + 'type More Clients\n',
            ), 1),
            (handler(
                ranged % 'More{{}}',
                clients + 'type More = Clients\n',
            ), 1),
            (handler(
                'var cs Clients\n    ' + ranged % 'cs',
                clients,
            ), 1),
            (handler(
                'cs := Clients{{}}\n    ' + ranged % 'cs',
                clients,
            ), 1),
            (handler(
                'cs := Clients{{}}\n    cs[0].Get(v)',
                clients,
            ), 1),
            (handler(ranged % 'make(Clients, 1)', clients), 1),
            (handler(ranged % 'Clients(x)', clients), 1),
            (handler(ranged % 'x.(Clients)', clients), 1),
            (handler(
                ranged % 'mk()',
                clients
                + 'func mk() Clients { return nil }\n',
            ), 1),
            (handler(
                'x := X{}\n    ' + ranged % 'x.Clients',
                clients
                + 'type X struct { Clients Clients }\n',
            ), 1),
            (
                clients
                + 'func h(r *http.Request, cs Clients) {\n'
                '    v := r.FormValue("u")\n'
                '    for _, s := range cs {\n'
                '        s.Get(v)\n    }\n}',
                1,
            ),
            (handler(
                'for _, s := range Ds{{}} {\n'
                '        s.Dial("tcp", v)\n    }',
                'type S struct { *net.Dialer }\n'
                'type Ds []S\n',
            ), 1),
            (handler(
                'for _, s := range Rs{{}} {\n'
                '        s.LookupHost(nil, v)\n    }',
                'type S struct { *net.Resolver }\n'
                'type Rs []S\n',
            ), 1),
            (handler(
                ranged % 'Clients{{}}',
                'type Clients []struct '
                '{ *http.Client }\n',
            ), 1),
            (handler(
                ranged % 'Clients{{}}',
                embedded + 'type (\n    Clients []S\n)\n',
            ), 1),
            (handler(
                's := &http.Client{}\n'
                '    for _, s := range Others{{}} {\n'
                '        s.Get(v)\n    }\n'
                '    s.Get(v)',
                'type S struct { *other.Client }\n'
                'type Others []S\n',
            ), 1),
            (handler(
                'var t T\n    t.Get(v)',
                embedded + 'type T S\n',
            ), 0),
            (handler(
                ranged % 'Clients{{}}',
                clients + 'type Clients []string\n',
            ), 0),
            (handler(
                ranged % 'Clients{{}}',
                embedded
                + 'func (S) Get(string) '
                '(*http.Response, error) '
                '{ return nil, nil }\n'
                'type Clients []S\n',
            ), 0),
            (handler(
                'for s := range Clients{{}} {\n'
                '        s.Get(v)\n    }',
                clients,
            ), 0),
            (handler(
                'for _, s := range Clients{{}} {\n'
                '        s.Get('
                '"https://example.com")\n    }',
                clients,
            ), 0),
            (handler(
                'for _, s := range Ds{{}} {\n'
                '        s.Get(v)\n    }',
                'type S struct { *net.Dialer }\n'
                'type Ds []S\n',
            ), 0),
            (handler(
                'cs := Clients{{}}\n    cs = nil\n    '
                + ranged % 'cs',
                clients,
            ), 0),
            (handler(
                'for _, s := range Clients{{}} {\n'
                '        _ = s\n    }\n    s.Get(v)',
                clients,
            ), 0),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_named_map_key_range_flagged(self):
        # A named map type holding the sink in
        # its key — type Keys
        # map[*http.Client]string — mapped in no
        # position, so ranging it under a single
        # name bound no key and reached a
        # request-named target clean, while the
        # unnamed map literal flagged. The key
        # type is exact either way, so each
        # spelling now flags; a sink held only in
        # the value, another package's or a
        # defined key, a conflicting name, a
        # fixed target, a wrong-family method, a
        # clean reassignment and a use after the
        # loop stay clean, and a shadowed outer
        # name comes back.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        keys = 'type Keys map[*http.Client]string\n'
        ranged = (
            'for cl := range %s {\n'
            '        cl.Get(v)\n    }'
        )
        for code, count in (
            (handler(ranged % 'Keys{}', keys), 1),
            (handler(
                ranged % 'Keys{}',
                'type Keys = map[*http.Client]string\n',
            ), 1),
            (handler(
                ranged % 'More{}',
                keys + 'type More Keys\n',
            ), 1),
            (handler(
                'var ks Keys\n    ' + ranged % 'ks', keys,
            ), 1),
            (handler(
                'ks := Keys{}\n    ' + ranged % 'ks', keys,
            ), 1),
            (handler(ranged % 'make(Keys)', keys), 1),
            (handler(ranged % 'Keys(x)', keys), 1),
            (handler(ranged % 'x.(Keys)', keys), 1),
            (handler(
                ranged % 'mk()',
                keys + 'func mk() Keys { return nil }\n',
            ), 1),
            (handler(
                'ks, err := mk()\n    _ = err\n    '
                + ranged % 'ks',
                keys
                + 'func mk() (Keys, error) '
                '{ return nil, nil }\n',
            ), 1),
            (handler(
                'x := X{}\n    ' + ranged % 'x.Keys',
                keys + 'type X struct { Keys Keys }\n',
            ), 1),
            (
                keys
                + 'func h(r *http.Request, ks Keys) {\n'
                '    v := r.FormValue("u")\n'
                '    for cl := range ks {\n'
                '        cl.Get(v)\n    }\n}',
                1,
            ),
            (
                keys + 'var ks Keys\n'
                'func h(r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    for cl := range ks {\n'
                '        cl.Get(v)\n    }\n}',
                1,
            ),
            (handler(
                'for d := range Keys{} {\n'
                '        d.Dial("tcp", v)\n    }',
                'type Keys map[*net.Dialer]string\n',
            ), 1),
            (handler(
                'for rs := range Keys{} {\n'
                '        rs.LookupHost(nil, v)\n    }',
                'type Keys map[*net.Resolver]string\n',
            ), 1),
            (handler(
                'for g := range Keys{} {\n'
                '        g.Get(v)\n    }',
                'type Getter interface { '
                'Get(string) (*http.Response, error) }\n'
                'type Keys map[Getter]string\n',
            ), 1),
            (handler(
                ranged % 'Keys{}',
                'type Alias = http.Client\n'
                'type Keys map[*Alias]string\n',
            ), 1),
            (handler(
                ranged % 'Keys{}',
                'type (\n'
                '    Keys map[*http.Client]string\n)\n',
            ), 1),
            (handler(
                'cl := &http.Client{}\n'
                '    for cl := range Others{} {\n'
                '        cl.Get(v)\n    }\n'
                '    cl.Get(v)',
                'type Others map[string]string\n',
            ), 1),
            (handler(
                'for k := range Clients{} {\n'
                '        k.Get(v)\n    }',
                'type Clients map[string]*http.Client\n',
            ), 0),
            (handler(
                ranged % 'Keys{}',
                keys + 'type Keys map[string]string\n',
            ), 0),
            (handler(
                ranged % 'Keys{}',
                'type Keys map[*other.Client]string\n',
            ), 0),
            (handler(
                ranged % 'Keys{}',
                'type MyClient http.Client\n'
                'type Keys map[*MyClient]string\n',
            ), 0),
            (handler(
                'for cl := range Keys{} {\n'
                '        cl.Get('
                '"https://example.com")\n    }',
                keys,
            ), 0),
            (handler(
                'for d := range Keys{} {\n'
                '        d.Get(v)\n    }',
                'type Keys map[*net.Dialer]string\n',
            ), 0),
            (handler(
                'ks := Keys{}\n    ks = nil\n    '
                + ranged % 'ks',
                keys,
            ), 0),
            (handler(
                'for cl := range Keys{} {\n'
                '        _ = cl\n    }\n    cl.Get(v)',
                keys,
            ), 0),
            (handler(
                'for cl := range Clients{{}} {\n'
                '        cl.Get(v)\n    }',
                'type Clients []*http.Client\n',
            ), 0),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_two_name_map_key_range_flagged(self):
        # Ranging a map under two names bound the
        # value but seeded no key, so the first
        # name reached a request-named target
        # clean, while the single-name spelling
        # flagged. The first name is the key
        # either way, so each spelling now flags;
        # a sink held only in the value, another
        # package's or a defined key, a
        # conflicting name, a fixed target, a
        # wrong-family method, a clean
        # reassignment and a use after the loop
        # stay clean, and a shadowed outer name
        # comes back.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        keys = 'type Keys map[*http.Client]string\n'
        ranged = (
            'for cl, _ := range %s {\n'
            '        cl.Get(v)\n    }'
        )
        for code, count in (
            (handler(
                ranged % 'map[*http.Client]string{}',
            ), 1),
            (handler(
                'for cl, s := range '
                'map[*http.Client]string{} {\n'
                '        cl.Get(v)\n    }',
            ), 1),
            (handler(ranged % 'Keys{}', keys), 1),
            (handler(
                ranged % 'Keys{}',
                'type Keys = map[*http.Client]string\n',
            ), 1),
            (handler(
                ranged % 'More{}',
                keys + 'type More Keys\n',
            ), 1),
            (handler(
                'var ks Keys\n    ' + ranged % 'ks', keys,
            ), 1),
            (handler(
                'ks := Keys{}\n    ' + ranged % 'ks', keys,
            ), 1),
            (handler(
                ranged % 'make(map[*http.Client]string)',
            ), 1),
            (handler(ranged % 'make(Keys)', keys), 1),
            (handler(ranged % 'Keys(x)', keys), 1),
            (handler(ranged % 'x.(Keys)', keys), 1),
            (handler(
                ranged % 'mk()',
                keys + 'func mk() Keys { return nil }\n',
            ), 1),
            (handler(
                'ks, err := mk()\n    _ = err\n    '
                + ranged % 'ks',
                keys
                + 'func mk() (Keys, error) '
                '{ return nil, nil }\n',
            ), 1),
            (handler(
                'x := X{}\n    ' + ranged % 'x.Keys',
                keys + 'type X struct { Keys Keys }\n',
            ), 1),
            (
                keys
                + 'func h(r *http.Request, ks Keys) {\n'
                '    v := r.FormValue("u")\n'
                '    for cl, _ := range ks {\n'
                '        cl.Get(v)\n    }\n}',
                1,
            ),
            (
                keys + 'var ks Keys\n'
                'func h(r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    for cl, _ := range ks {\n'
                '        cl.Get(v)\n    }\n}',
                1,
            ),
            (handler(
                'for d, _ := range Keys{} {\n'
                '        d.Dial("tcp", v)\n    }',
                'type Keys map[*net.Dialer]string\n',
            ), 1),
            (handler(
                'for rs, _ := range Keys{} {\n'
                '        rs.LookupHost(nil, v)\n    }',
                'type Keys map[*net.Resolver]string\n',
            ), 1),
            (handler(
                'for g, _ := range Keys{} {\n'
                '        g.Get(v)\n    }',
                'type Getter interface { '
                'Get(string) (*http.Response, error) }\n'
                'type Keys map[Getter]string\n',
            ), 1),
            (handler(
                'for cl, c2 := range '
                'map[*http.Client]*http.Client{} {\n'
                '        cl.Get(v)\n'
                '        c2.Get(v)\n    }',
            ), 2),
            (handler(
                'cl := &http.Client{}\n'
                '    for cl, _ := range Others{} {\n'
                '        cl.Get(v)\n    }\n'
                '    cl.Get(v)',
                'type Others map[string]string\n',
            ), 1),
            (handler(
                'for k, cl := range Clients{} {\n'
                '        k.Get(v)\n'
                '        cl.Get(v)\n    }',
                'type Clients map[string]*http.Client\n',
            ), 1),
            (handler(
                ranged % 'map[*other.Client]string{}',
            ), 0),
            (handler(
                ranged % 'map[*MyClient]string{}',
                'type MyClient http.Client\n',
            ), 0),
            (handler(
                ranged % 'Keys{}',
                keys + 'type Keys map[string]string\n',
            ), 0),
            (handler(
                'for cl, _ := range Keys{} {\n'
                '        cl.Get('
                '"https://example.com")\n    }',
                keys,
            ), 0),
            (handler(
                'for d, _ := range Keys{} {\n'
                '        d.Get(v)\n    }',
                'type Keys map[*net.Dialer]string\n',
            ), 0),
            (handler(
                'ks := Keys{}\n    ks = nil\n    '
                + ranged % 'ks',
                keys,
            ), 0),
            (handler(
                'for cl, _ := range Keys{} {\n'
                '        _ = cl\n    }\n    cl.Get(v)',
                keys,
            ), 0),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_embedded_map_key_range_flagged(self):
        # A struct embedding the sink spelled as
        # a map key seeded nothing in either
        # range spelling, so its promoted method
        # reached a request-named target clean,
        # while the same struct as a collection
        # element flagged. The key promotes the
        # same sink either way, so each spelling
        # now flags; a defined scalar, another
        # package's element, a conflicting name,
        # an own method shadowing the promoted
        # one, a fixed target, a wrong-family
        # method, a clean reassignment and a use
        # after the loop stay clean, and a
        # shadowed outer name comes back.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        embedded = 'type S struct { *http.Client }\n'
        keys = embedded + 'type Keys map[S]string\n'
        ranged = (
            'for s := range %s {\n'
            '        s.Get(v)\n    }'
        )
        for code, count in (
            (handler(ranged % 'map[S]string{}', embedded), 1),
            (handler(ranged % 'map[*S]string{}', embedded), 1),
            (handler(ranged % 'Keys{}', keys), 1),
            (handler(
                ranged % 'Keys{}',
                embedded + 'type Keys map[*S]string\n',
            ), 1),
            (handler(
                'for s, _ := range map[S]string{} {\n'
                '        s.Get(v)\n    }',
                embedded,
            ), 1),
            (handler(
                'for s, _ := range Keys{} {\n'
                '        s.Get(v)\n    }',
                keys,
            ), 1),
            (handler(
                ranged % 'map[struct{*http.Client}]string{}',
            ), 1),
            (handler(
                ranged % 'Keys{}',
                'type Keys '
                'map[struct{*http.Client}]string\n',
            ), 1),
            (handler(
                ranged % 'More{}',
                keys + 'type More Keys\n',
            ), 1),
            (handler(
                ranged % 'Keys{}',
                embedded + 'type Keys = map[S]string\n',
            ), 1),
            (handler(
                'var ks Keys\n    ' + ranged % 'ks', keys,
            ), 1),
            (handler(
                'ks := Keys{}\n    ' + ranged % 'ks', keys,
            ), 1),
            (handler(ranged % 'make(map[S]string)', embedded), 1),
            (handler(ranged % 'make(Keys)', keys), 1),
            (handler(ranged % 'Keys(x)', keys), 1),
            (handler(ranged % 'x.(Keys)', keys), 1),
            (handler(
                ranged % 'mk()',
                keys + 'func mk() Keys { return nil }\n',
            ), 1),
            (handler(
                'x := X{}\n    ' + ranged % 'x.Keys',
                keys + 'type X struct { Keys Keys }\n',
            ), 1),
            (
                keys
                + 'func h(r *http.Request, ks Keys) {\n'
                '    v := r.FormValue("u")\n'
                '    for s := range ks {\n'
                '        s.Get(v)\n    }\n}',
                1,
            ),
            (
                keys + 'var ks Keys\n'
                'func h(r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    for s := range ks {\n'
                '        s.Get(v)\n    }\n}',
                1,
            ),
            (handler(
                'for s := range map[S]string{} {\n'
                '        s.Dial("tcp", v)\n    }',
                'type S struct { *net.Dialer }\n',
            ), 1),
            (handler(
                'for s := range map[S]string{} {\n'
                '        s.LookupHost(nil, v)\n    }',
                'type S struct { *net.Resolver }\n',
            ), 1),
            (handler(
                'for s, _ := range Keys{} {\n'
                '        s.Get(v)\n'
                '        s.Dial("tcp", v)\n    }',
                'type S struct { *http.Client; '
                '*net.Dialer }\n'
                'type Keys map[S]string\n',
            ), 2),
            (handler(
                's := &http.Client{}\n'
                '    for s := range Others{} {\n'
                '        s.Get(v)\n    }\n'
                '    s.Get(v)',
                'type Others map[string]string\n',
            ), 1),
            (handler(
                ranged % 'map[T]string{}',
                embedded + 'type T S\n',
            ), 0),
            (handler(
                ranged % 'map[S]string{}',
                'type S struct { *other.Client }\n',
            ), 0),
            (handler(
                ranged % 'Keys{}',
                keys + 'type Keys map[string]string\n',
            ), 0),
            (handler(
                ranged % 'map[S]string{}',
                embedded
                + 'func (S) Get(string) '
                '(*http.Response, error) '
                '{ return nil, nil }\n',
            ), 0),
            (handler(
                'for s := range Keys{} {\n'
                '        s.Get('
                '"https://example.com")\n    }',
                keys,
            ), 0),
            (handler(
                'for s := range map[S]string{} {\n'
                '        s.Get(v)\n    }',
                'type S struct { *net.Dialer }\n',
            ), 0),
            (handler(
                'ks := Keys{}\n    ks = nil\n    '
                + ranged % 'ks',
                keys,
            ), 0),
            (handler(
                'for s := range Keys{} {\n'
                '        _ = s\n    }\n    s.Get(v)',
                keys,
            ), 0),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_package_embedded_collection_flagged(self):
        # A package-level var holding a collection
        # of an embedding struct seeded nothing in
        # any body, so ranging or indexing it
        # reached a request-named target clean,
        # while the same collection declared
        # locally flagged. The element promotes
        # the same sink either way, so each
        # spelling now flags; another package's
        # element, a conflicting type or var, an
        # own method shadowing the promoted one,
        # the index name, a fixed target, a
        # wrong-family method, a clean
        # reassignment and a shadowing parameter
        # or local stay clean.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        embedded = 'type S struct { *http.Client }\n'
        clients = embedded + 'type Clients []S\n'
        ranged = (
            'for _, s := range %s {\n'
            '        s.Get(v)\n    }'
        )
        for code, count in (
            (handler(
                ranged % 'cs', clients + 'var cs Clients\n',
            ), 1),
            (handler(
                ranged % 'cs',
                clients + 'var cs = Clients{{}}\n',
            ), 1),
            (handler(
                ranged % 'cs',
                clients + 'var cs Clients = Clients{{}}\n',
            ), 1),
            (handler(
                ranged % 'cs', embedded + 'var cs []S\n',
            ), 1),
            (handler(
                ranged % 'cs',
                embedded + 'var cs = []S{{}}\n',
            ), 1),
            (handler(
                ranged % 'cs',
                embedded + 'var cs map[string]S\n',
            ), 1),
            (handler(
                ranged % 'cs',
                embedded + 'type Clients []*S\n'
                'var cs Clients\n',
            ), 1),
            (handler(
                ranged % 'cs',
                clients + 'type More Clients\n'
                'var cs More\n',
            ), 1),
            (handler(
                ranged % 'cs',
                clients + 'type More = Clients\n'
                'var cs More\n',
            ), 1),
            (handler(
                ranged % 'cs',
                'type Clients []struct '
                '{ *http.Client }\nvar cs Clients\n',
            ), 1),
            (handler(
                ranged % 'cs',
                'var cs []struct { *http.Client }\n',
            ), 1),
            (handler(
                ranged % 'cs',
                clients + 'var cs = make(Clients, 1)\n',
            ), 1),
            (handler(
                ranged % 'cs',
                embedded + 'var cs = make([]S, 1)\n',
            ), 1),
            (handler(
                ranged % 'cs',
                clients + 'var cs = Clients(x)\n',
            ), 1),
            (handler(
                ranged % 'cs2',
                clients + 'var cs Clients\n'
                'var cs2 = cs\n',
            ), 1),
            (handler(
                ranged % 'cs2',
                clients + 'var cs Clients\n'
                'var cs2 = append(cs, S{})\n',
            ), 1),
            (handler(
                ranged % 'cs2',
                clients + 'var cs, cs2 Clients\n',
            ), 1),
            (handler(
                ranged % 'cs2',
                clients
                + 'var cs, cs2 = Clients{{}}, '
                'Clients{{}}\n',
            ), 1),
            (handler(
                ranged % 'cs',
                clients + 'var (\n    cs Clients\n)\n',
            ), 1),
            (handler(
                'cs[0].Get(v)',
                clients + 'var cs Clients\n',
            ), 1),
            (handler(
                'for _, s := range ds {\n'
                '        s.Dial("tcp", v)\n    }',
                'type S struct { *net.Dialer }\n'
                'type Ds []S\nvar ds Ds\n',
            ), 1),
            (handler(
                'for _, s := range rs {\n'
                '        s.LookupHost(nil, v)\n    }',
                'type S struct { *net.Resolver }\n'
                'type Rs []S\nvar rs Rs\n',
            ), 1),
            (
                clients + 'var cs Clients\n'
                'func h(r *http.Request, '
                'cs []string) {\n'
                '    v := r.FormValue("u")\n'
                '    for _, s := range cs {\n'
                '        s.Get(v)\n    }\n}\n'
                'func g(r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    for _, s := range cs {\n'
                '        s.Get(v)\n    }\n}',
                1,
            ),
            (handler(
                ranged % 'cs',
                'type S struct { *other.Client }\n'
                'type Clients []S\nvar cs Clients\n',
            ), 0),
            (handler(
                ranged % 'cs',
                clients + 'type Clients []string\n'
                'var cs Clients\n',
            ), 0),
            (handler(
                ranged % 'cs',
                clients + 'var cs Clients\n'
                'var cs []string\n',
            ), 0),
            (handler(
                ranged % 'cs',
                clients + 'var cs []string\n'
                'var cs Clients\n',
            ), 0),
            (handler(
                ranged % 'cs',
                embedded
                + 'func (S) Get(string) '
                '(*http.Response, error) '
                '{ return nil, nil }\n'
                'type Clients []S\nvar cs Clients\n',
            ), 0),
            (handler(
                'for s := range cs {\n'
                '        s.Get(v)\n    }',
                clients + 'var cs Clients\n',
            ), 0),
            (handler(
                'for _, s := range cs {\n'
                '        s.Get('
                '"https://example.com")\n    }',
                clients + 'var cs Clients\n',
            ), 0),
            (handler(
                ranged % 'cs',
                'type S struct { *net.Dialer }\n'
                'type Ds []S\nvar cs Ds\n',
            ), 0),
            (handler(
                'cs := []string{}\n    ' + ranged % 'cs',
                clients + 'var cs Clients\n',
            ), 0),
            (handler(
                'cs = nil\n    ' + ranged % 'cs',
                clients + 'var cs Clients\n',
            ), 0),
            (handler(
                ranged % 'cs',
                clients + 'var cs = Clients{{}}[0]\n',
            ), 0),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_unnamed_map_variable_range_flagged(self):
        # A variable holding an unnamed map type
        # seeded no key, so ranging it under one
        # name or two reached a request-named
        # target clean, while ranging the unnamed
        # literal and a named map variable
        # flagged. The key type is exact either
        # way, so each spelling now flags,
        # embedded and interface keys included; a
        # sink held only in the value, another
        # package's or a defined key, a
        # conflicting package var, a fixed
        # target, a wrong-family method, a clean
        # reassignment and a use after the loop
        # stay clean, and a shadowed outer name
        # comes back.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        ranged = (
            'for cl := range %s {\n'
            '        cl.Get(v)\n    }'
        )
        ranged2 = (
            'for cl, _ := range %s {\n'
            '        cl.Get(v)\n    }'
        )
        embedded = 'type S struct { *http.Client }\n'
        for code, count in (
            (handler(
                'var ks map[*http.Client]string\n    '
                + ranged % 'ks',
            ), 1),
            (handler(
                'var ks map[*http.Client]string\n    '
                + ranged2 % 'ks',
            ), 1),
            (handler(
                'ks := map[*http.Client]string{}\n    '
                + ranged % 'ks',
            ), 1),
            (handler(
                'ks := map[*http.Client]string{}\n    '
                + ranged2 % 'ks',
            ), 1),
            (handler(
                'ks := make(map[*http.Client]string)\n'
                '    ' + ranged % 'ks',
            ), 1),
            (handler(
                'var ks = map[*http.Client]string{}\n'
                '    ' + ranged % 'ks',
            ), 1),
            (handler(
                'var ks = make(map[*http.Client]string)'
                '\n    ' + ranged2 % 'ks',
            ), 1),
            (handler(
                'ks := map[*http.Client]string(x)\n'
                '    ' + ranged % 'ks',
            ), 1),
            (handler(
                'ks := map[*http.Client]string{}\n'
                '    ks2 := ks\n    ' + ranged % 'ks2',
            ), 1),
            (handler(
                'var ks map[*http.Client]string\n'
                '    ks = map[*http.Client]string{}\n'
                '    ' + ranged2 % 'ks',
            ), 1),
            (handler(
                'var (\n'
                '        ks map[*http.Client]string\n'
                '    )\n    ' + ranged % 'ks',
            ), 1),
            (handler(
                'var ks, ks2 map[*http.Client]string\n'
                '    ' + ranged % 'ks2',
            ), 1),
            (handler(
                '{ var ks map[*http.Client]string; '
                'for cl := range ks { cl.Get(v) } }',
            ), 1),
            (handler(
                'ks := map[*Alias]string{}\n    '
                + ranged % 'ks',
                'type Alias = http.Client\n',
            ), 1),
            (handler(
                'var ks map[S]string\n'
                '    for s := range ks {\n'
                '        s.Get(v)\n    }',
                embedded,
            ), 1),
            (handler(
                'ks := map[*S]string{}\n'
                '    for s, _ := range ks {\n'
                '        s.Get(v)\n    }',
                embedded,
            ), 1),
            (handler(
                'var ks map[struct{*http.Client}]string'
                '\n    for s := range ks {\n'
                '        s.Get(v)\n    }',
            ), 1),
            (handler(
                'ks := map[*net.Dialer]string{}\n'
                '    for d := range ks {\n'
                '        d.Dial("tcp", v)\n    }',
            ), 1),
            (handler(
                'var ks map[*net.Resolver]string\n'
                '    for rs, _ := range ks {\n'
                '        rs.LookupHost(nil, v)\n    }',
            ), 1),
            (handler(
                'ks := map[Getter]string{}\n'
                '    for g := range ks {\n'
                '        g.Get(v)\n    }',
                'type Getter interface { '
                'Get(string) (*http.Response, error) }\n',
            ), 1),
            (handler(
                ranged % 'ks',
                'var ks map[*http.Client]string\n',
            ), 1),
            (handler(
                ranged2 % 'ks',
                'var ks = map[*http.Client]string{}\n',
            ), 1),
            (handler(
                ranged % 'ks',
                'var ks = make(map[*http.Client]string)\n',
            ), 1),
            (handler(
                ranged % 'ks2',
                'var ks map[*http.Client]string\n'
                'var ks2 = ks\n',
            ), 1),
            (handler(
                'for s := range ks {\n'
                '        s.Get(v)\n    }',
                embedded + 'var ks map[S]string\n',
            ), 1),
            (handler(
                'cl := &http.Client{}\n'
                '    ks := map[string]string{}\n'
                '    for cl := range ks {\n'
                '        cl.Get(v)\n    }\n'
                '    cl.Get(v)',
            ), 1),
            (handler(
                'ks := map[string]*http.Client{}\n'
                '    for k := range ks {\n'
                '        k.Get(v)\n    }',
            ), 0),
            (handler(
                'ks := map[*other.Client]string{}\n'
                '    ' + ranged % 'ks',
            ), 0),
            (handler(
                'ks := map[*MyClient]string{}\n'
                '    ' + ranged % 'ks',
                'type MyClient http.Client\n',
            ), 0),
            (handler(
                ranged % 'ks',
                'var ks map[*http.Client]string\n'
                'var ks map[string]string\n',
            ), 0),
            (
                'var ks map[*http.Client]string\n'
                'func h(r *http.Request, '
                'ks map[string]string) {\n'
                '    v := r.FormValue("u")\n'
                '    for cl := range ks {\n'
                '        cl.Get(v)\n    }\n}',
                0,
            ),
            (handler(
                'ks := map[*http.Client]string{}\n'
                '    for cl := range ks {\n'
                '        cl.Get('
                '"https://example.com")\n    }',
            ), 0),
            (handler(
                'ks := map[*net.Dialer]string{}\n'
                '    for d := range ks {\n'
                '        d.Get(v)\n    }',
            ), 0),
            (handler(
                'ks := map[*http.Client]string{}\n'
                '    ks = nil\n    ' + ranged % 'ks',
            ), 0),
            (handler(
                'var ks map[*http.Client]string\n'
                '    ks = nil\n    ' + ranged % 'ks',
            ), 0),
            (handler(
                'ks := map[*http.Client]string{}\n'
                '    for cl := range ks {\n'
                '        _ = cl\n    }\n'
                '    cl.Get(v)',
            ), 0),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_package_plain_collection_flagged(self):
        # A package-level var holding a plain
        # collection of the sink seeded nothing
        # in any body, so ranging or indexing it
        # reached a request-named target clean,
        # while the same collection declared
        # locally flagged. The element is the
        # sink either way, so each spelling now
        # flags, interface elements included;
        # another package's or a defined element,
        # a conflicting var, a pointer to the
        # collection, the index name, a fixed
        # target, a wrong-family method, a clean
        # reassignment and a shadowing parameter
        # or local stay clean.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        ranged = (
            'for _, cl := range %s {\n'
            '        cl.Get(v)\n    }'
        )
        getter = (
            'type Getter interface { '
            'Get(string) (*http.Response, error) }\n'
        )
        for code, count in (
            (handler(
                ranged % 'cs', 'var cs []*http.Client\n',
            ), 1),
            (handler(
                ranged % 'cs',
                'type Clients []*http.Client\n'
                'var cs Clients\n',
            ), 1),
            (handler(
                ranged % 'cs',
                'type Clients []*http.Client\n'
                'type More Clients\nvar cs More\n',
            ), 1),
            (handler(
                ranged % 'cs',
                'type Alias = http.Client\n'
                'var cs []*Alias\n',
            ), 1),
            (handler(
                ranged % 'cs', 'var cs [2]*http.Client\n',
            ), 1),
            (handler(
                ranged % 'cs',
                'var cs map[string]*http.Client\n',
            ), 1),
            (handler(
                ranged % 'cs',
                'var cs = []*http.Client{}\n',
            ), 1),
            (handler(
                ranged % 'cs',
                'var cs []*http.Client = '
                '[]*http.Client{}\n',
            ), 1),
            (handler(
                ranged % 'cs',
                'var cs = map[string]*http.Client{}\n',
            ), 1),
            (handler(
                ranged % 'cs',
                'var cs = make([]*http.Client, 1)\n',
            ), 1),
            (handler(
                ranged % 'cs',
                'type Clients []*http.Client\n'
                'var cs = Clients(x)\n',
            ), 1),
            (handler(
                ranged % 'cs',
                'var cs = []*http.Client(x)\n',
            ), 1),
            (handler(
                ranged % 'cs',
                'var cs = x.([]*http.Client)\n',
            ), 1),
            (handler(
                ranged % 'cs2',
                'var cs []*http.Client\n'
                'var cs2 = cs\n',
            ), 1),
            (handler(
                ranged % 'cs2',
                'var cs2 = cs\n'
                'var cs []*http.Client\n',
            ), 1),
            (handler(
                ranged % 'cs2',
                'var cs []*http.Client\n'
                'var cs2 = append(cs, nil)\n',
            ), 1),
            (handler(
                ranged % 'cs',
                'var cs = append(nil, '
                '&http.Client{})\n',
            ), 1),
            (handler(
                ranged % 'cs2',
                'var cs []*http.Client\n'
                'var cs2 = cs[:]\n',
            ), 1),
            (handler(
                ranged % 'cs2',
                'var cs, cs2 []*http.Client\n',
            ), 1),
            (handler(
                ranged % 'cs',
                'var (\n    cs []*http.Client\n)\n',
            ), 1),
            (handler(
                'cs[0].Get(v)', 'var cs []*http.Client\n',
            ), 1),
            (handler(
                'for _, g := range gs {\n'
                '        g.Get(v)\n    }',
                getter + 'var gs []Getter\n',
            ), 1),
            (handler(
                'for _, g := range gs {\n'
                '        g.Get(v)\n    }',
                getter + 'type Getters []Getter\n'
                'var gs = Getters{}\n',
            ), 1),
            (handler(
                'for _, d := range ds {\n'
                '        d.Dial("tcp", v)\n    }',
                'var ds []*net.Dialer\n',
            ), 1),
            (handler(
                'for _, rs := range rss {\n'
                '        rs.LookupHost(nil, v)\n    }',
                'var rss = []*net.Resolver{}\n',
            ), 1),
            (
                'var cs []*http.Client\n'
                'func h(r *http.Request, '
                'cs []string) {\n'
                '    v := r.FormValue("u")\n'
                '    for _, cl := range cs {\n'
                '        cl.Get(v)\n    }\n}\n'
                'func g(r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    for _, cl := range cs {\n'
                '        cl.Get(v)\n    }\n}',
                1,
            ),
            (handler(
                ranged % 'cs', 'var cs []*other.Client\n',
            ), 0),
            (handler(
                ranged % 'cs',
                'type My http.Client\nvar cs []*My\n',
            ), 0),
            (handler(
                ranged % 'cs',
                'var cs []*http.Client\n'
                'var cs []string\n',
            ), 0),
            (handler(
                ranged % 'cs',
                'type Clients []*http.Client\n'
                'var cs *Clients\n',
            ), 0),
            (handler(
                'for cl := range cs {\n'
                '        cl.Get(v)\n    }',
                'var cs []*http.Client\n',
            ), 0),
            (handler(
                'for _, cl := range cs {\n'
                '        cl.Get('
                '"https://example.com")\n    }',
                'var cs []*http.Client\n',
            ), 0),
            (handler(
                ranged % 'cs', 'var cs []*net.Dialer\n',
            ), 0),
            (handler(
                'cs := []string{}\n    ' + ranged % 'cs',
                'var cs []*http.Client\n',
            ), 0),
            (handler(
                'cs = nil\n    ' + ranged % 'cs',
                'var cs []*http.Client\n',
            ), 0),
            (handler(
                ranged % 'cs',
                'var cs = []*http.Client{}[0]\n',
            ), 0),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_package_scalar_flagged(self):
        # A package-level var holding the sink
        # itself seeded nothing in any body, so
        # using it reached a request-named
        # target clean, while the same value
        # declared locally flagged. The value is
        # the sink either way, so each spelling
        # now flags, embedded and interface
        # values included; another package's or
        # a defined value, a conflicting var, a
        # pointer to an interface, an own method
        # shadowing the promoted one, a fixed
        # target, a wrong-family method, a clean
        # reassignment and a shadowing parameter
        # stay clean, and a shadowed outer name
        # comes back.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        embedded = 'type S struct { *http.Client }\n'
        getter = (
            'type Getter interface { '
            'Get(string) (*http.Response, error) }\n'
        )
        for code, count in (
            (handler('cl.Get(v)', 'var cl *http.Client\n'), 1),
            (handler('cl.Get(v)', 'var cl http.Client\n'), 1),
            (handler(
                'cl.Get(v)',
                'var cl *http.Client = &http.Client{}\n',
            ), 1),
            (handler(
                'cl.Get(v)', 'var cl = &http.Client{}\n',
            ), 1),
            (handler(
                'cl.Get(v)', 'var cl = new(http.Client)\n',
            ), 1),
            (handler(
                'cl.Get(v)',
                'var cl = http.DefaultClient\n',
            ), 1),
            (handler(
                'cl.Get(v)',
                'type Alias = http.Client\nvar cl Alias\n',
            ), 1),
            (handler(
                'cl.Get(v)', 'var cl = x.(*http.Client)\n',
            ), 1),
            (handler(
                'cl2.Get(v)',
                'var cl *http.Client\nvar cl2 = cl\n',
            ), 1),
            (handler(
                'cl2.Get(v)',
                'var cl2 = cl\nvar cl *http.Client\n',
            ), 1),
            (handler(
                'cl.Get(v)',
                'var cs []*http.Client\n'
                'var cl = cs[0]\n',
            ), 1),
            (handler(
                'cl.Get(v)',
                'var cl = []*http.Client{}[0]\n',
            ), 1),
            (handler(
                'cl2.Get(v)',
                'var cl, cl2 = &http.Client{}, '
                '&http.Client{}\n',
            ), 1),
            (handler(
                'cl.Get(v)',
                'var (\n    cl *http.Client\n)\n',
            ), 1),
            (handler('s.Get(v)', embedded + 'var s S\n'), 1),
            (handler('s.Get(v)', embedded + 'var s *S\n'), 1),
            (handler(
                's.Get(v)', embedded + 'var s = S{}\n',
            ), 1),
            (handler(
                's.Get(v)', embedded + 'var s = &S{}\n',
            ), 1),
            (handler(
                's.Get(v)',
                'var s struct { *http.Client }\n',
            ), 1),
            (handler(
                's.Get(v)',
                'var s = struct { *http.Client }{}\n',
            ), 1),
            (handler(
                's.Get(v)', embedded + 'var s = x.(S)\n',
            ), 1),
            (handler(
                's.Get(v)',
                embedded + 'var cs []S\nvar s = cs[0]\n',
            ), 1),
            (handler('g.Get(v)', getter + 'var g Getter\n'), 1),
            (handler(
                'g.Get(v)', getter + 'var g = y.(Getter)\n',
            ), 1),
            (handler(
                'd.Dial("tcp", v)', 'var d *net.Dialer\n',
            ), 1),
            (handler(
                's.Dial("tcp", v)',
                'type S struct { *net.Dialer }\nvar s S\n',
            ), 1),
            (handler(
                'rs.LookupHost(nil, v)',
                'var rs = net.DefaultResolver\n',
            ), 1),
            (handler(
                's.LookupHost(nil, v)',
                'type S struct { *net.Resolver }\n'
                'var s = S{}\n',
            ), 1),
            (
                'var cl *http.Client\n'
                'func h(r *http.Request, cl string) {\n'
                '    v := r.FormValue("u")\n'
                '    cl.Get(v)\n}\n'
                'func g(r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    cl.Get(v)\n}',
                1,
            ),
            (handler(
                '{ cl := &http.Client{}; cl.Get(v) }\n'
                '    cl.Get(v)',
                'var cl *net.Dialer\n',
            ), 1),
            (handler('cl.Get(v)', 'var cl *other.Client\n'), 0),
            (handler(
                'cl.Get(v)',
                'type My http.Client\nvar cl *My\n',
            ), 0),
            (handler(
                'cl.Get(v)',
                'var cl *http.Client\n'
                'var cl *net.Dialer\n',
            ), 0),
            (handler('g.Get(v)', getter + 'var g *Getter\n'), 0),
            (handler(
                's.Get(v)',
                embedded
                + 'func (S) Get(string) '
                '(*http.Response, error) '
                '{ return nil, nil }\nvar s S\n',
            ), 0),
            (handler(
                'cl.Get("https://example.com")',
                'var cl *http.Client\n',
            ), 0),
            (handler('d.Get(v)', 'var d *net.Dialer\n'), 0),
            (handler(
                'cl = nil\n    cl.Get(v)',
                'var cl *http.Client\n',
            ), 0),
            (handler(
                'g = nil\n    g.Get(v)',
                getter + 'var g Getter\n',
            ), 0),
            (handler(
                'for _, x := range cl {\n'
                '        x.Get(v)\n    }',
                'var cl *http.Client\n',
            ), 0),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_unnamed_map_position_range_flagged(self):
        # An unnamed map type spelled in an
        # asserted, helper-return, field or
        # parameter position seeded no key, so
        # ranging it reached a request-named
        # target clean, while the named map type
        # in each position flagged. The key type
        # is exact either way, so each spelling
        # now flags, embedded and interface keys
        # included; a sink held only in the
        # value, another package's or a defined
        # key, a fixed target, a wrong-family
        # method and a clean reassignment stay
        # clean.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        ranged = (
            'for cl := range %s {\n'
            '        cl.Get(v)\n    }'
        )
        embedded = 'type S struct { *http.Client }\n'
        getter = (
            'type Getter interface { '
            'Get(string) (*http.Response, error) }\n'
        )
        for code, count in (
            (handler(
                'ks := x.(map[*http.Client]string)\n'
                '    ' + ranged % 'ks',
            ), 1),
            (handler(
                ranged % 'x.(map[*http.Client]string)',
            ), 1),
            (handler(
                'ks, _ := x.(map[*http.Client]string)'
                '\n    ' + ranged % 'ks',
            ), 1),
            (handler(
                'ks := x.(map[S]string)\n'
                '    for s := range ks {\n'
                '        s.Get(v)\n    }',
                embedded,
            ), 1),
            (handler(
                'ks := keys()\n    ' + ranged % 'ks',
                'func keys() map[*http.Client]string '
                '{ return nil }\n',
            ), 1),
            (handler(
                ranged % 'keys()',
                'func keys() map[*http.Client]string '
                '{ return nil }\n',
            ), 1),
            (handler(
                'ks, _ := keys()\n    ' + ranged % 'ks',
                'func keys() '
                '(map[*http.Client]string, error) '
                '{ return nil, nil }\n',
            ), 1),
            (handler(
                '_, ks := keys()\n    ' + ranged % 'ks',
                'func keys() '
                '(error, map[*http.Client]string) '
                '{ return nil, nil }\n',
            ), 1),
            (handler(
                'ks := keys()\n    ' + ranged % 'ks',
                'func keys() '
                '(ks map[*http.Client]string) '
                '{ return }\n',
            ), 1),
            (handler(
                'ks := b.keys()\n    ' + ranged % 'ks',
                'type Box struct{}\n'
                'func (Box) keys() '
                'map[*http.Client]string '
                '{ return nil }\nvar b Box\n',
            ), 1),
            (handler(
                'ks := keys()\n'
                '    for s := range ks {\n'
                '        s.Get(v)\n    }',
                embedded
                + 'func keys() map[S]string '
                '{ return nil }\n',
            ), 1),
            (handler(
                'ks := keys()\n'
                '    for rs := range ks {\n'
                '        rs.LookupHost(nil, v)\n'
                '    }',
                'func keys() map[*net.Resolver]string '
                '{ return nil }\n',
            ), 1),
            (handler(
                'var b Box\n    ' + ranged % 'b.Ks',
                'type Box struct { '
                'Ks map[*http.Client]string }\n',
            ), 1),
            (handler(
                'var b Box\n    ks := b.Ks\n'
                '    ' + ranged % 'ks',
                'type Box struct { '
                'Ks map[*http.Client]string }\n',
            ), 1),
            (handler(
                'var b Box\n    ' + ranged % 'b.Ks2',
                'type Box struct { '
                'Ks, Ks2 map[*http.Client]string }\n',
            ), 1),
            (handler(
                'var b Box\n'
                '    for d := range b.Ks {\n'
                '        d.Dial("tcp", v)\n    }',
                'type Box struct { '
                'Ks map[*net.Dialer]string }\n',
            ), 1),
            (handler(
                'var b Box\n'
                '    for g := range b.Ks {\n'
                '        g.Get(v)\n    }',
                getter
                + 'type Box struct { '
                'Ks map[Getter]string }\n',
            ), 1),
            (
                'func h(r *http.Request, '
                'ks map[*http.Client]string) {\n'
                '    v := r.FormValue("u")\n'
                '    for cl := range ks {\n'
                '        cl.Get(v)\n    }\n}',
                1,
            ),
            (
                'func h(r *http.Request, '
                'ks map[*http.Client]string) {\n'
                '    v := r.FormValue("u")\n'
                '    for cl, _ := range ks {\n'
                '        cl.Get(v)\n    }\n}',
                1,
            ),
            (
                'func h(r *http.Request, '
                'ks, ks2 map[*http.Client]string) {\n'
                '    v := r.FormValue("u")\n'
                '    for cl := range ks2 {\n'
                '        cl.Get(v)\n    }\n}',
                1,
            ),
            (
                'func h(r *http.Request) '
                '(ks map[*http.Client]string) {\n'
                '    v := r.FormValue("u")\n'
                '    for cl := range ks {\n'
                '        cl.Get(v)\n    }\n'
                '    return\n}',
                1,
            ),
            (handler(
                'f := func(ks map[*http.Client]string) '
                '{\n        for cl := range ks {\n'
                '            cl.Get(v)\n        }\n'
                '    }\n    _ = f',
            ), 1),
            (
                getter
                + 'func h(r *http.Request, '
                'ks map[Getter]string) {\n'
                '    v := r.FormValue("u")\n'
                '    for g := range ks {\n'
                '        g.Get(v)\n    }\n}',
                1,
            ),
            (handler(
                'ks := x.(map[string]*http.Client)\n'
                '    ' + ranged % 'ks',
            ), 0),
            (handler(
                'ks := keys()\n    ' + ranged % 'ks',
                'func keys() map[*other.Client]string '
                '{ return nil }\n',
            ), 0),
            (handler(
                'var b Box\n    ' + ranged % 'b.Ks',
                'type My http.Client\n'
                'type Box struct { '
                'Ks map[*My]string }\n',
            ), 0),
            (
                'func h(r *http.Request, '
                'ks map[string]*http.Client) {\n'
                '    v := r.FormValue("u")\n'
                '    for cl := range ks {\n'
                '        cl.Get(v)\n    }\n}',
                0,
            ),
            (
                'func h(r *http.Request, '
                'ks map[*http.Client]string) {\n'
                '    v := r.FormValue("u")\n'
                '    for cl := range ks {\n'
                '        cl.Get('
                '"https://example.com")\n    }\n}',
                0,
            ),
            (handler(
                'var b Box\n'
                '    for d := range b.Ks {\n'
                '        d.Get(v)\n    }',
                'type Box struct { '
                'Ks map[*net.Dialer]string }\n',
            ), 0),
            (handler(
                'ks := keys()\n    ks = nil\n'
                '    ' + ranged % 'ks',
                'func keys() map[*http.Client]string '
                '{ return nil }\n',
            ), 0),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_package_helper_var_flagged(self):
        # A package-level var initialized from a
        # helper call seeded nothing in any body,
        # so using it reached a request-named
        # target clean, while the same helper
        # result held locally flagged. The helper
        # result is the sink either way, so each
        # family now flags, embedded, interface,
        # nested and map-key values included, at
        # the result's own index in a pair;
        # another package's or a defined value,
        # an unknown helper, a conflicting var,
        # the wrong pair name, a fixed target, a
        # wrong-family method, a clean
        # reassignment and a shadowing parameter
        # stay clean.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        embedded = 'type S struct { *http.Client }\n'
        getter = (
            'type Getter interface { '
            'Get(string) (*http.Response, error) }\n'
        )
        for code, count in (
            (handler(
                'cl.Get(v)',
                'func newClient() *http.Client '
                '{ return nil }\n'
                'var cl = newClient()\n',
            ), 1),
            (handler(
                'cl.Get(v)',
                'func newClient(x int) *http.Client '
                '{ return nil }\n'
                'var cl = newClient(1)\n',
            ), 1),
            (handler(
                'cl.Get(v)',
                'type Box struct{}\n'
                'func (Box) newClient() *http.Client '
                '{ return nil }\nvar b Box\n'
                'var cl = b.newClient()\n',
            ), 1),
            (handler(
                'cl.Get(v)',
                'type Alias = http.Client\n'
                'func newClient() *Alias '
                '{ return nil }\n'
                'var cl = newClient()\n',
            ), 1),
            (handler(
                'cl.Get(v)',
                'func newClient() '
                '(*http.Client, error) '
                '{ return nil, nil }\n'
                'var cl, err = newClient()\n',
            ), 1),
            (handler(
                'cl.Get(v)',
                'func newClient() '
                '(error, *http.Client) '
                '{ return nil, nil }\n'
                'var err, cl = newClient()\n',
            ), 1),
            (handler(
                'd.Dial("tcp", v)',
                'func newClient() *http.Client '
                '{ return nil }\n'
                'func newDialer() *net.Dialer '
                '{ return nil }\n'
                'var cl, d = newClient(), '
                'newDialer()\n',
            ), 1),
            (handler(
                'cl.Get(v)',
                'func newClient() *http.Client '
                '{ return nil }\n'
                'var (\n    cl = newClient()\n)\n',
            ), 1),
            (handler(
                'cl2.Get(v)',
                'func newClient() *http.Client '
                '{ return nil }\n'
                'var cl = newClient()\n'
                'var cl2 = cl\n',
            ), 1),
            (handler(
                'for _, cl := range cs {\n'
                '        cl.Get(v)\n    }',
                'func clients() []*http.Client '
                '{ return nil }\n'
                'var cs = clients()\n',
            ), 1),
            (handler(
                'for _, cl := range cs {\n'
                '        cl.Get(v)\n    }',
                'type Clients []*http.Client\n'
                'func clients() Clients '
                '{ return nil }\n'
                'var cs = clients()\n',
            ), 1),
            (handler(
                'for _, cl := range cs {\n'
                '        cl.Get(v)\n    }',
                'func clients() '
                '([]*http.Client, error) '
                '{ return nil, nil }\n'
                'var cs, err = clients()\n',
            ), 1),
            (handler(
                's.Get(v)',
                embedded
                + 'func makeS() S { return S{} }\n'
                'var s = makeS()\n',
            ), 1),
            (handler(
                'for _, s := range ss {\n'
                '        s.Get(v)\n    }',
                embedded
                + 'func makeSs() []S '
                '{ return nil }\n'
                'var ss = makeSs()\n',
            ), 1),
            (handler(
                'g.Get(v)',
                getter
                + 'func makeG() Getter '
                '{ return nil }\n'
                'var g = makeG()\n',
            ), 1),
            (handler(
                'for _, g := range gs {\n'
                '        g.Get(v)\n    }',
                getter
                + 'func makeGs() []Getter '
                '{ return nil }\n'
                'var gs = makeGs()\n',
            ), 1),
            (handler(
                'for _, cs := range css {\n'
                '        for _, cl := range cs {\n'
                '            cl.Get(v)\n'
                '        }\n    }',
                'type Clients []*http.Client\n'
                'type Nested []Clients\n'
                'func makeNested() Nested '
                '{ return nil }\n'
                'var css = makeNested()\n',
            ), 1),
            (handler(
                'for cl := range ks {\n'
                '        cl.Get(v)\n    }',
                'func keys() map[*http.Client]string '
                '{ return nil }\n'
                'var ks = keys()\n',
            ), 1),
            (handler(
                'for cl := range ks {\n'
                '        cl.Get(v)\n    }',
                'type Keys map[*http.Client]string\n'
                'func keys() Keys { return nil }\n'
                'var ks = keys()\n',
            ), 1),
            (handler(
                'for g := range ks {\n'
                '        g.Get(v)\n    }',
                getter
                + 'func keys() map[Getter]string '
                '{ return nil }\n'
                'var ks = keys()\n',
            ), 1),
            (handler(
                'd.Dial("tcp", v)',
                'func newDialer() *net.Dialer '
                '{ return nil }\n'
                'var d = newDialer()\n',
            ), 1),
            (handler(
                'rs.LookupHost(nil, v)',
                'func newResolver() *net.Resolver '
                '{ return nil }\n'
                'var rs = newResolver()\n',
            ), 1),
            (handler('cl.Get(v)', 'var cl = mystery()\n'), 0),
            (handler(
                'cl.Get(v)',
                'func newClient() *other.Client '
                '{ return nil }\n'
                'var cl = newClient()\n',
            ), 0),
            (handler(
                'cl.Get(v)',
                'type My http.Client\n'
                'func newClient() *My '
                '{ return nil }\n'
                'var cl = newClient()\n',
            ), 0),
            (handler(
                'cl.Get(v)',
                'func newClient() *http.Client '
                '{ return nil }\n'
                'var cl = newClient()\n'
                'var cl string\n',
            ), 0),
            (handler(
                'err.Get(v)',
                'func newClient() '
                '(*http.Client, error) '
                '{ return nil, nil }\n'
                'var cl, err = newClient()\n',
            ), 0),
            (
                'func newClient() *http.Client '
                '{ return nil }\n'
                'var cl = newClient()\n'
                'func h(r *http.Request, cl string) {\n'
                '    v := r.FormValue("u")\n'
                '    cl.Get(v)\n}',
                0,
            ),
            (handler(
                'cl.Get("https://example.com")',
                'func newClient() *http.Client '
                '{ return nil }\n'
                'var cl = newClient()\n',
            ), 0),
            (handler(
                'd.Get(v)',
                'func newDialer() *net.Dialer '
                '{ return nil }\n'
                'var d = newDialer()\n',
            ), 0),
            (handler(
                'cl = nil\n    cl.Get(v)',
                'func newClient() *http.Client '
                '{ return nil }\n'
                'var cl = newClient()\n',
            ), 0),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_package_channel_var_flagged(self):
        # A package-level var typed as a channel
        # of the sink seeded nothing in any body,
        # so receiving from it reached a
        # request-named target clean, while the
        # same channel held locally flagged. The
        # element type is exact either way, so
        # each spelling flags, interface,
        # method-value, collection and nested
        # channel values included; a send-only
        # channel, another package's or a
        # defined element, a conflicting var, a
        # fixed target, a wrong-family method, a
        # clean reassignment and a shadowing
        # parameter stay clean.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        getter = (
            'type Getter interface { '
            'Get(string) (*http.Response, error) }\n'
        )
        fetch = 'func(string) (*http.Response, error)'
        recv = 'cl := <-ch\n    cl.Get(v)'
        for code, count in (
            (handler(recv, 'var ch chan *http.Client\n'), 1),
            (handler(
                recv,
                'var ch chan *http.Client = '
                'make(chan *http.Client)\n',
            ), 1),
            (handler(
                recv, 'var ch = make(chan *http.Client, 1)\n'
            ), 1),
            (handler(
                'for cl := range ch { cl.Get(v) }',
                'var ch chan *http.Client\n',
            ), 1),
            (handler(
                recv,
                'type Ch chan *http.Client\nvar ch Ch\n',
            ), 1),
            (handler(
                recv,
                'type Ch chan *http.Client\n'
                'var ch = make(Ch)\n',
            ), 1),
            (handler(
                recv,
                'type Ch chan *http.Client\n'
                'var ch = Ch(nil)\n',
            ), 1),
            (handler(
                recv, 'var (\n    ch chan *http.Client\n)\n'
            ), 1),
            (handler(
                'cl := <-ch2\n    cl.Get(v)',
                'var ch, ch2 chan *http.Client\n',
            ), 1),
            (handler(
                'cl := <-ch2\n    cl.Get(v)',
                'var ch chan *http.Client\nvar ch2 = ch\n',
            ), 1),
            (handler(recv, 'var ch <-chan *http.Client\n'), 1),
            (handler(
                's := <-ch\n    s.Get(v)',
                'type S struct { *http.Client }\n'
                'var ch chan S\n',
            ), 1),
            (handler(
                'cls := <-ch\n'
                '    for _, cl := range cls { cl.Get(v) }',
                'var ch chan []*http.Client\n',
            ), 1),
            (handler(
                'g := <-ch\n    g.Get(v)',
                getter + 'var ch chan Getter\n',
            ), 1),
            (handler(
                'get := <-ch\n    get(v)',
                f'var ch = make(chan {fetch})\n',
            ), 1),
            (handler(
                'for _, ch := range chs {\n'
                '        cl := <-ch\n'
                '        cl.Get(v)\n    }',
                'var chs []chan *http.Client\n',
            ), 1),
            (handler(
                'cl := <-chs[0]\n    cl.Get(v)',
                'var chs = []chan *http.Client{nil}\n',
            ), 1),
            (handler(
                'cl := <-chs[0]\n    cl.Get(v)',
                'var chs = make([]chan *http.Client, 1)\n',
            ), 1),
            (handler(
                'cl := <-chs[0]\n    cl.Get(v)',
                'var chs = append(nil, '
                'make(chan *http.Client))\n',
            ), 1),
            (handler(
                'cl := <-chs2[0]\n    cl.Get(v)',
                'var chs []chan *http.Client\n'
                'var chs2 = chs[:]\n',
            ), 1),
            (handler(
                'inner := <-ch\n    cl := <-inner\n'
                '    cl.Get(v)',
                'var ch chan chan *http.Client\n',
            ), 1),
            (handler(
                'chs := <-ch\n    cl := <-chs[0]\n'
                '    cl.Get(v)',
                'var ch chan []chan *http.Client\n',
            ), 1),
            (handler(
                'a := <-ch\n    b := <-a\n'
                '    cl := <-b\n    cl.Get(v)',
                'var ch chan chan chan *http.Client\n',
            ), 1),
            (handler(
                'd := <-ch\n    d.Dial("tcp", v)',
                'var ch chan *net.Dialer\n',
            ), 1),
            (handler(
                'rs := <-ch\n    rs.LookupHost(nil, v)',
                'var ch chan *net.Resolver\n',
            ), 1),
            (handler(
                recv,
                'var x any\n'
                'var ch = x.(chan *http.Client)\n',
            ), 1),
            (handler(recv, 'var ch chan<- *http.Client\n'), 0),
            (handler(recv, 'var ch chan *other.Client\n'), 0),
            (handler(
                recv,
                'type My http.Client\nvar ch chan *My\n',
            ), 0),
            (handler(
                recv,
                'var ch chan *http.Client\nvar ch string\n',
            ), 0),
            (handler(
                recv,
                'var ch chan *http.Client\n'
                'var ch chan *net.Dialer\n',
            ), 0),
            (handler(
                'cl := <-ch\n'
                '    cl.Get("https://example.com")',
                'var ch chan *http.Client\n',
            ), 0),
            (handler(
                'd := <-ch\n    d.Get(v)',
                'var ch chan *net.Dialer\n',
            ), 0),
            (handler(
                'ch = nil\n    ' + recv,
                'var ch chan *http.Client\n',
            ), 0),
            (
                'var ch chan *http.Client\n'
                'func h(r *http.Request, ch string) {\n'
                '    v := r.FormValue("u")\n'
                '    cl := <-ch\n    cl.Get(v)\n}',
                0,
            ),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_package_helper_channel_var_flagged(
        self,
    ):
        # A package-level var initialized from a
        # helper returning a channel of the sink
        # seeded nothing in any body, so
        # receiving from it reached a
        # request-named target clean, while the
        # same helper result held locally
        # flagged. The helper result is the
        # channel either way, at its own index
        # in a pair, so each spelling flags,
        # interface, method-value, collection
        # and nested channel values included; an
        # unknown helper, a send-only channel,
        # another package's element, the wrong
        # pair name, a fixed target and a clean
        # reassignment stay clean.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        getter = (
            'type Getter interface { '
            'Get(string) (*http.Response, error) }\n'
        )
        fetch = 'func(string) (*http.Response, error)'
        recv = 'cl := <-ch\n    cl.Get(v)'
        helper = (
            'func mk() chan *http.Client '
            '{ return nil }\n'
        )
        for code, count in (
            (handler(recv, helper + 'var ch = mk()\n'), 1),
            (handler(
                recv,
                'func mk(x int) chan *http.Client '
                '{ return nil }\nvar ch = mk(1)\n',
            ), 1),
            (handler(
                recv,
                'type Box struct{}\n'
                'func (Box) mk() chan *http.Client '
                '{ return nil }\nvar b Box\n'
                'var ch = b.mk()\n',
            ), 1),
            (handler(
                recv,
                'func mk() (chan *http.Client, error) '
                '{ return nil, nil }\n'
                'var ch, err = mk()\n',
            ), 1),
            (handler(
                recv,
                'func mk() (error, chan *http.Client) '
                '{ return nil, nil }\n'
                'var err, ch = mk()\n',
            ), 1),
            (handler(
                recv, helper + 'var (\n    ch = mk()\n)\n'
            ), 1),
            (handler(
                'g := <-ch\n    g.Get(v)',
                getter
                + 'func mk() chan Getter { return nil }\n'
                'var ch = mk()\n',
            ), 1),
            (handler(
                'get := <-ch\n    get(v)',
                f'func mk() chan {fetch} '
                '{ return nil }\nvar ch = mk()\n',
            ), 1),
            (handler(
                'cl := <-chs[0]\n    cl.Get(v)',
                'func mk() []chan *http.Client '
                '{ return nil }\nvar chs = mk()\n',
            ), 1),
            (handler(
                'cl := <-chs[0]\n    cl.Get(v)',
                helper
                + 'var chs = append(nil, mk())\n',
            ), 1),
            (handler(
                'inner := <-ch\n    cl := <-inner\n'
                '    cl.Get(v)',
                'func mk() chan chan *http.Client '
                '{ return nil }\nvar ch = mk()\n',
            ), 1),
            (handler(
                'a := <-ch\n    b := <-a\n'
                '    c := <-b\n    cl := <-c\n'
                '    cl.Get(v)',
                'func mk() chan chan chan chan '
                '*http.Client { return nil }\n'
                'var ch = mk()\n',
            ), 1),
            (handler(
                'rs := <-ch\n    rs.LookupHost(nil, v)',
                'func mk() chan *net.Resolver '
                '{ return nil }\nvar ch = mk()\n',
            ), 1),
            (handler(recv, 'var ch = mystery()\n'), 0),
            (handler(
                recv,
                'func mk() chan<- *http.Client '
                '{ return nil }\nvar ch = mk()\n',
            ), 0),
            (handler(
                recv,
                'func mk() chan *other.Client '
                '{ return nil }\nvar ch = mk()\n',
            ), 0),
            (handler(
                'cl := <-err\n    cl.Get(v)',
                'func mk() (chan *http.Client, error) '
                '{ return nil, nil }\n'
                'var ch, err = mk()\n',
            ), 0),
            (handler(
                'cl := <-ch\n'
                '    cl.Get("https://example.com")',
                helper + 'var ch = mk()\n',
            ), 0),
            (handler(
                'ch = nil\n    ' + recv,
                helper + 'var ch = mk()\n',
            ), 0),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_brace_case_range_flagged(self):
        # A range header riding after a block
        # brace or a case colon on the same line
        # kept every anchored range pattern from
        # matching, so the element seeded nothing
        # and reached a request-named target
        # clean while the same header on its own
        # line flagged. The header now walks as
        # its own statement after its prefix, so
        # each spelling seeds as the own-line
        # header does, while another package's
        # element, a fixed target and a use after
        # the loop, block or switch stay clean, a
        # shadowed outer name comes back in the
        # next clause, and request data ranged
        # the same way taints inside only.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        fetch = 'func(string) (*http.Response, error)'
        cls = 'cls := []*http.Client{{}}\n    '
        for code, count in (
            (handler(
                cls + '{ for _, cl := range cls {\n'
                '        cl.Get(v)\n    } }'
            ), 1),
            (handler(
                '{ for _, cl := range '
                '[]*http.Client{{}} {\n'
                '        cl.Get(v)\n    } }'
            ), 1),
            (handler(
                cls + 'switch 1 {\n'
                '    case 1: for _, cl := range cls {\n'
                '        cl.Get(v)\n    }\n    }'
            ), 1),
            (handler(
                'switch 1 {\n'
                '    case 1: for _, cl := range '
                '[]*http.Client{{}} {\n'
                '        cl.Get(v)\n    }\n    }'
            ), 1),
            (handler(
                cls + 'switch 1 { case 1: '
                'for _, cl := range cls {\n'
                '        cl.Get(v)\n    } }'
            ), 1),
            (handler(
                cls + 'ch := make(chan int)\n'
                '    select {\n'
                '    case <-ch: for _, cl := range cls {\n'
                '        cl.Get(v)\n    }\n'
                '    default:\n    }'
            ), 1),
            (handler(
                cls + 'if true { for _, cl := range cls {\n'
                '        cl.Get(v)\n    } }'
            ), 1),
            (handler(
                cls + 'if false {\n    } else { '
                'for _, cl := range cls {\n'
                '        cl.Get(v)\n    } }'
            ), 1),
            (handler(
                cls + 'f := func() { '
                'for _, cl := range cls {\n'
                '        cl.Get(v)\n    } }\n    _ = f'
            ), 1),
            (handler(
                cls + '{ outer: for _, cl := range cls {\n'
                '        cl.Get(v)\n    } }'
            ), 1),
            (handler(
                cls + 'switch 1 {\n'
                '    case 1: outer: '
                'for _, cl := range cls {\n'
                '        cl.Get(v)\n    }\n    }'
            ), 1),
            (handler(
                cls + '{ for _, cl := range cls '
                '{ cl.Get(v) } }'
            ), 1),
            (handler(
                cls + 'switch 1 {\n'
                '    case 1: for _, cl := range cls '
                '{ cl.Get(v) }\n    }'
            ), 1),
            (handler(
                'chs := []chan *http.Client{}\n'
                '    { for _, ch := range chs {\n'
                '        cl := <-ch\n'
                '        cl.Get(v)\n    } }'
            ), 1),
            (handler(
                'switch 1 {\n'
                f'    case 1: for _, get := range '
                f'[]{fetch}{{}} {{\n'
                '        get(v)\n    }\n    }'
            ), 1),
            (handler(
                '{ for _, cl := range Clients{{}} {\n'
                '        cl.Get(v)\n    } }',
                'type Clients []*http.Client\n',
            ), 1),
            (handler(
                'cl := &http.Client{}\n'
                '    { for _, x := range []string{v} {\n'
                '        cl.Get(x)\n    } }\n'
                '    cl.Get(x)'
            ), 1),
            (handler(
                'cl := &http.Client{}\n'
                '    switch 1 {\n'
                '    case 1: for _, x := range '
                '[]string{v} {\n'
                '        cl.Get(x)\n    }\n'
                '    case 2:\n        cl.Get(x)\n    }'
            ), 1),
            (handler(
                'cl := &http.Client{}\n'
                '    switch 1 {\n'
                '    case 1: for _, cl := range '
                '[]*other.Client{{}} {\n'
                '        cl.Get(v)\n    }\n'
                '    case 2:\n        cl.Get(v)\n    }'
            ), 1),
            (handler(
                cls + '{ for _, cl := range cls {\n'
                '        cl.Get("https://example.com")'
                '\n    } }'
            ), 0),
            (handler(
                cls + '{ for _, cl := range cls {\n'
                '        _ = cl\n    } }\n    cl.Get(v)'
            ), 0),
            (handler(
                cls + 'switch 1 {\n'
                '    case 1: for _, cl := range cls {\n'
                '        _ = cl\n    }\n    }\n'
                '    cl.Get(v)'
            ), 0),
            (handler(
                's := "{ for _, cl := range cls '
                '{ cl.Get(v) }"\n    _ = s'
            ), 0),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_literal_method_value_range_flagged(self):
        # A literal collection of method values
        # classified only by its entries, so an
        # empty or nil-filled literal of the
        # exact signature seeded no element and
        # ranging it reached a request-named
        # target clean. The declared element
        # type is the sink by itself: each
        # spelling flags, while an inexact or
        # conflicting element type, a fixed
        # target and the index name stay clean.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        fetch = 'func(string) (*http.Response, error)'
        for code, count in (
            (handler(
                f'for _, get := range []{fetch}{{}} {{\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                f'for _, get := range []{fetch}{{nil}} {{\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                f'for _, get := range '
                f'map[string]{fetch}{{}} {{\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                f'for _, get := range [2]{fetch}{{}} {{\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                'for _, get := range []Getter{} {\n'
                '        get(v)\n    }',
                f'type Getter = {fetch}\n',
            ), 1),
            (handler(
                'for _, get := range Getters{} {\n'
                '        get(v)\n    }',
                f'type Getters []{fetch}\n',
            ), 1),
            (handler(
                f'for _, get := range '
                f'make([]{fetch}, 0) {{\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                f'gets := []{fetch}{{nil}}\n'
                '    for _, get := range gets {\n'
                '        get(v)\n    }'
            ), 1),
            (handler(
                'for _, dial := range '
                '[]func(string, string) '
                '(net.Conn, error){} {\n'
                '        dial("tcp", v)\n    }'
            ), 1),
            (handler(
                'var cl *other.Client\n'
                f'    for _, get := range '
                f'[]{fetch}{{cl.Get}} {{\n'
                '        get(v)\n    }'
            ), 0),
            (handler(
                'for _, get := range '
                '[]func(string) (string, error){} {\n'
                '        get(v)\n    }'
            ), 0),
            (handler(
                'for _, get := range []Getter{} {\n'
                '        get(v)\n    }',
                f'type Getter = {fetch}\n'
                'func other() { type Getter '
                'func(string) (string, error); '
                '_ = Getter(nil) }\n',
            ), 0),
            (handler(
                f'for _, get := range []{fetch}{{}} {{\n'
                '        get("https://example.com")'
                '\n    }'
            ), 0),
            (handler(
                f'for get := range []{fetch}{{}} {{\n'
                '        get(v)\n    }'
            ), 0),
        ):
            self.assertEqual(
                len(audit_source(code)), count, code
            )

    def test_source_go_init_binding_flagged(self):
        # An if/for/switch init binding that is no
        # receive — a literal, a helper result and
        # their twins — seeded nothing, so the
        # body reached a request-named target
        # clean. Each spelling now seeds exactly
        # as the plain assignment does and binds
        # for the statement only; another
        # package's value, a defined type, a fixed
        # target, a wrong-family method, a request
        # value as the network name and a clean
        # reassignment stay clean.
        def handler(body, pre=""):
            return (
                pre
                + 'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        getter = (
            'type Getter interface { '
            'Get(string) (*http.Response, error) }\n'
        )
        helper = (
            'func mk() *http.Client '
            '{ return &http.Client{} }\n'
        )
        fixed = 'cl.Get("https://example.com")'
        for code, title in (
            (handler(
                'if cl := &http.Client{}; cl != nil {\n'
                '        cl.Get(v)\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'if cl := mk(); cl != nil {\n'
                '        cl.Get(v)\n    }',
                helper,
            ), "SSRF-prone dynamic URL"),
            (handler(
                'if cl, err := mk2(); err == nil {\n'
                '        cl.Get(v)\n    }',
                'func mk2() (*http.Client, error) '
                '{ return &http.Client{}, nil }\n',
            ), "SSRF-prone dynamic URL"),
            (handler(
                'if err, cl := mk3(); err == nil {\n'
                '        cl.Get(v)\n    }',
                'func mk3() (error, *http.Client) '
                '{ return nil, &http.Client{} }\n',
            ), "SSRF-prone dynamic URL"),
            (handler(
                'if n, cl := 1, &http.Client{}; '
                'n > 0 {\n        cl.Get(v)\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'cls := []*http.Client{{}}\n'
                '    if cl := cls[0]; cl != nil {\n'
                '        cl.Get(v)\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'base := &http.Client{}\n'
                '    if cl := base; cl != nil {\n'
                '        cl.Get(v)\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'var x any\n'
                '    if cl := x.(*http.Client); '
                'cl != nil {\n        cl.Get(v)\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'var x any\n'
                '    if cl, ok := x.(*http.Client); '
                'ok {\n        cl.Get(v)\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'm := map[string]*http.Client{}\n'
                '    if cl, ok := m["a"]; ok {\n'
                '        cl.Get(v)\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'base := &http.Client{}\n'
                '    if get := base.Get; get != nil {\n'
                '        get(v)\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'if g := Getter(&http.Client{}); '
                'g != nil {\n        g.Get(v)\n    }',
                getter,
            ), "SSRF-prone dynamic URL"),
            (handler(
                'if s := S{}; true {\n'
                '        s.Get(v)\n    }',
                'type S struct { *http.Client }\n',
            ), "SSRF-prone dynamic URL"),
            (handler(
                'if cl := &Alias{}; cl != nil {\n'
                '        cl.Get(v)\n    }',
                'type Alias = http.Client\n',
            ), "SSRF-prone dynamic URL"),
            (handler(
                'if d := &net.Dialer{}; d != nil {\n'
                '        d.Dial("tcp", v)\n    }'
            ), "SSRF-prone dynamic network address"),
            (handler(
                'if rs := &net.Resolver{}; '
                'rs != nil {\n'
                '        rs.LookupHost(nil, v)\n    }'
            ), "SSRF-prone dynamic network address"),
            (handler(
                'if ch := make(chan *http.Client); '
                'ch != nil {\n'
                '        cl := <-ch\n'
                '        cl.Get(v)\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'if cls := []*http.Client{{}}; '
                'len(cls) > 0 {\n'
                '        cls[0].Get(v)\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'for cl := &http.Client{}; '
                'cl != nil; {\n'
                '        cl.Get(v)\n        break\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'switch cl := mk(); {\n'
                '    case cl != nil:\n'
                '        cl.Get(v)\n    }',
                helper,
            ), "SSRF-prone dynamic URL"),
            (handler(
                'if false {\n    } else if '
                'cl := &http.Client{}; cl != nil {\n'
                '        cl.Get(v)\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'if cl := &http.Client{}; '
                'cl != nil { cl.Get(v) }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'if cl := &http.Client{}; '
                'cl == nil {\n    } else {\n'
                '        cl.Get(v)\n    }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'var outer *http.Client\n'
                '    if cl := &http.Client{}; '
                'cl != nil {\n'
                '        outer = cl\n    }\n'
                '    outer.Get(v)'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'var cl *http.Client\n'
                '    if cl = &http.Client{}; '
                'cl != nil {\n'
                '        ' + fixed + '\n    }\n'
                '    cl.Get(v)'
            ), "SSRF-prone dynamic URL"),
        ):
            self.assertIn(
                title, [f.title for f in audit_source(code)], code
            )
        for code in (
            handler(
                'if cl := &other.Client{}; cl != nil {\n'
                '        cl.Get(v)\n    }'
            ),
            handler(
                'if cl := &MyClient{}; cl != nil {\n'
                '        cl.Get(v)\n    }',
                'type MyClient http.Client\n',
            ),
            handler(
                'if cl := &http.Client{}; cl != nil {\n'
                '        ' + fixed + '\n    }'
            ),
            handler(
                'if d := &net.Dialer{}; d != nil {\n'
                '        d.Get(v)\n    }'
            ),
            handler(
                'if d := &net.Dialer{}; d != nil {\n'
                '        d.Dial(v, "example.com:80")\n'
                '    }'
            ),
            handler(
                'if cl := &http.Client{}; cl != nil {\n'
                '        cl = &other.Client{}\n'
                '        cl.Get(v)\n    }'
            ),
            handler(
                'if cl := &http.Client{}; cl != nil {\n'
                '        ' + fixed + '\n    }\n'
                '    cl.Get(v)'
            ),
            handler(
                'for cl := mk(); cl != nil; {\n'
                '        ' + fixed + '\n'
                '        break\n    }\n'
                '    cl.Get(v)',
                helper,
            ),
            handler(
                'switch cl := &http.Client{}; {\n'
                '    case cl != nil:\n'
                '        ' + fixed + '\n    }\n'
                '    cl.Get(v)'
            ),
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)], [], code
            )
        # A shadowing init binding stays clean
        # inside; only the restored outer use
        # flags.
        for code in (
            handler(
                'cl := &http.Client{}\n'
                '    if cl := &other.Client{}; '
                'cl != nil {\n'
                '        cl.Get(v)\n    }\n'
                '    cl.Get(v)'
            ),
            handler(
                'cl := &http.Client{}\n'
                '    if cl := 0; cl == 0 {\n'
                '        cl.Get(v)\n    }\n'
                '    cl.Get(v)'
            ),
        ):
            self.assertEqual(
                len(audit_source(code)), 1, code
            )

    def test_source_go_one_line_select_receive_flagged(self):
        # A select opening and receiving on one
        # line — select { case cl := <-ch: cl.Get(v);
        # default: } — seeded nothing, so the plain
        # client (and every twin) reached a
        # request-named target clean. Each spelling
        # now flags; a fixed target, another
        # package's value, a send-only channel, the
        # comma-ok variable, a request value as the
        # network name and a wrong-family method
        # stay clean.
        def handler(body):
            return (
                'func h(w http.ResponseWriter, '
                'r *http.Request) {\n'
                '    v := r.FormValue("u")\n'
                '    ' + body + '\n}'
            )

        getter = (
            'type Getter interface { '
            'Get(string) (*http.Response, error) }\n'
        )
        for code, title in (
            (handler(
                'ch := make(chan *http.Client)\n'
                '    select { case cl := <-ch: cl.Get(v); default: }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'ch := make(chan *http.Client)\n'
                '    select { case cl := <-ch: cl.Get(v) }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'ch := make(chan *http.Client)\n'
                '    select{case cl:=<-ch:cl.Get(v)}'
            ), "SSRF-prone dynamic URL"),
            (getter + handler(
                'ch := make(chan Getter)\n'
                '    select { case g := <-ch: g.Get(v); default: }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'ch := make(chan *http.Client)\n'
                '    select { case cl, ok := <-ch: cl.Get(v); '
                'default: }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'ch := make(chan *net.Dialer)\n'
                '    select { case d := <-ch: d.Dial("tcp", v); '
                'default: }'
            ), "SSRF-prone dynamic network address"),
            (handler(
                'ch := make(chan *net.Resolver)\n'
                '    select { case rs := <-ch: '
                'rs.LookupHost(nil, v); default: }'
            ), "SSRF-prone dynamic network address"),
            (handler(
                'chs := []chan *http.Client{make(chan *http.Client)}\n'
                '    select { case cl := <-chs[0]: cl.Get(v); '
                'default: }'
            ), "SSRF-prone dynamic URL"),
            ('type S struct { *http.Client }\n' + handler(
                'ch := make(chan S)\n'
                '    select { case s := <-ch: s.Get(v); default: }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'ch := make(chan []*http.Client)\n'
                '    select { case cls := <-ch: cls[0].Get(v); '
                'default: }'
            ), "SSRF-prone dynamic URL"),
            (getter + handler(
                'ch := make(chan []Getter)\n'
                '    select { case gs := <-ch: gs[0].Get(v); '
                'default: }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'ch := make(chan *http.Client)\n'
                '    loop: select { case cl := <-ch: cl.Get(v); '
                'default: }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'ch := make(chan *http.Client)\n'
                '    for { select { case cl := <-ch: cl.Get(v); '
                'default: } }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'ch := make(chan *http.Client)\n'
                '    if true { select { case cl := <-ch: '
                'cl.Get(v); default: } }'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'ch := make(chan *http.Client)\n'
                '    go func() { select { case cl := <-ch: '
                'cl.Get(v); default: } }()'
            ), "SSRF-prone dynamic URL"),
            (handler(
                'ch := make(chan *http.Client)\n'
                '    select { case cl := <-ch: get := cl.Get; '
                'get(v); default: }'
            ), "SSRF-prone dynamic URL"),
        ):
            self.assertIn(
                title, [f.title for f in audit_source(code)], code
            )
        two = handler(
            'ch := make(chan *http.Client)\n'
            '    dch := make(chan *net.Dialer)\n'
            '    select { case cl := <-ch: cl.Get(v); '
            'case d := <-dch: d.Dial("tcp", v) }'
        )
        titles = [f.title for f in audit_source(two)]
        self.assertIn("SSRF-prone dynamic URL", titles, two)
        self.assertIn(
            "SSRF-prone dynamic network address", titles, two
        )
        for code in (
            handler(
                'ch := make(chan *http.Client)\n'
                '    select { case cl := <-ch: '
                'cl.Get("https://example.com"); default: }'
            ),
            handler(
                'ch := make(chan *other.Client)\n'
                '    select { case cl := <-ch: cl.Get(v); default: }'
            ),
            handler(
                'ch := make(chan<- *http.Client)\n'
                '    select { case cl := <-ch: cl.Get(v); default: }'
            ),
            handler(
                'ch := make(chan *http.Client)\n'
                '    select { case cl, ok := <-ch: ok.Get(v); '
                'default: }'
            ),
            handler(
                'ch := make(chan *net.Dialer)\n'
                '    select { case d := <-ch: '
                'd.Dial(v, "example.com:80"); default: }'
            ),
            handler(
                'ch := make(chan *http.Client)\n'
                '    select { case cl := <-ch: cl.Dial("tcp", v); '
                'default: }'
            ),
        ):
            self.assertEqual(
                [f.title for f in audit_source(code)], [], code
            )

    def test_source_go_cache_field_colon_split_flagged(self):
        # A cache target field on one line flagged,
        # but splitting after its colon (Addr: / v)
        # audited clean fragment by fragment. Each
        # spelling now joins and flags; a fixed
        # target with a request password, a password
        # split after its own colon, another options
        # type and a clean reassignment stay clean.
        for code in (
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &redis.Options{Addr:\n'
            '        v}\n'
            '    redis.NewClient(opts)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    redis.NewClient(&redis.Options{Addr:\n'
            '        v})\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &redis.Options{\n'
            '        Addr:\n'
            '        v,\n'
            '    }\n'
            '    redis.NewClient(opts)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &redis.ClusterOptions{Addrs:\n'
            '        []string{\n'
            '        v}}\n'
            '    redis.NewClusterClient(opts)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &redis.FailoverOptions{MasterName:\n'
            '        v}\n'
            '    redis.NewFailoverClient(opts)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &redis.Options{Addr:\n'
            '        "x" + v}\n'
            '    redis.NewClient(opts)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(
                titles.count(
                    "Database connection string from request input"
                ),
                1,
                code,
            )
        for code in (
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &redis.Options{Addr:\n'
            '        "localhost:6379", Password: v}\n'
            '    redis.NewClient(opts)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &redis.Options{'
            'Addr: "localhost:6379", Password:\n'
            '        v}\n'
            '    redis.NewClient(opts)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &cache.Options{Addr:\n'
            '        v}\n'
            '    cache.NewClient(opts)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    v := c.Query("v")\n'
            '    opts := &redis.Options{Addr:\n'
            '        v}\n'
            '    opts = &redis.Options{Addr: "localhost:6379"}\n'
            '    redis.NewClient(opts)\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_template_variable_parse_flagged(self):
        # Only the chained template.New(...).Parse
        # spelling was known; a template held in a
        # variable parsed request data clean. The
        # tracked variable (and its clone) now flags;
        # a fixed source, a Parse on another receiver
        # and a clean reassignment stay clean.
        for code in (
            'func h(c *gin.Context) {\n'
            '    t := template.New("x")\n'
            '    t.Parse(c.Query("t"))\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    t := template.New("x")\n'
            '    p := c.Query("p")\n'
            '    t.ParseFiles(p)\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    t := template.New("x")\n'
            '    t.ParseGlob(c.Query("p"))\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    t := template.New("x")\n'
            '    t.ParseFS(fsys, c.Query("p"))\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    t := template.New("x")\n'
            '    t2, _ := t.Clone()\n'
            '    t2.Parse(c.Query("t"))\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    t := template.New("x")\n'
            '    t = t.Funcs(fm)\n'
            '    t.Parse(c.Query("t"))\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(
                "Server-side template injection", titles, code
            )
            self.assertEqual(
                titles.count("Server-side template injection"),
                1,
                code,
            )
        for code in (
            'func h(c *gin.Context) {\n'
            '    t := template.New("x")\n'
            '    t.Parse("fixed")\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    x := other.New("x")\n'
            '    x.Parse(c.Query("t"))\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    t := template.New("x")\n'
            '    t = other.New("y")\n'
            '    t.Parse(c.Query("t"))\n'
            '}',
            'func h(c *gin.Context) {\n'
            '    t := template.New("x")\n'
            '    t.ParseFS(c.Query("fs"), "fixed.html")\n'
            '}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertEqual(titles, [], code)

    def test_source_go_setcookie_without_httponly(self):
        # A Go session cookie set with http.SetCookie
        # audited clean: the cookie check only knew
        # the Python set_cookie spelling, and a Go
        # cookie carries its flags as struct fields,
        # inline in the call or in a variable assigned
        # earlier. A cookie with HttpOnly: true, a
        # cookie reassigned to a safe literal before
        # the call, and a cookie from an untracked
        # source stay clean.
        for code in (
            'http.SetCookie(w, &http.Cookie{Name: "session", Value: token})',
            'http.SetCookie(w, &http.Cookie{Name: "session", Value: token, HttpOnly: false})',
            'http.SetCookie(w, &http.Cookie{Name: "session", Value: token, Secure: true})',
            'c := &http.Cookie{Name: "session", Value: token}\n'
            'http.SetCookie(w, c)',
            'c := &http.Cookie{\n'
            '    Name: "session",\n'
            '    Value: token,\n'
            '}\n'
            'http.SetCookie(w, c)',
            'http.SetCookie(w, &http.Cookie{\n'
            '    Name: "session",\n'
            '    Value: token,\n'
            '})',
            'c := http.Cookie{Name: "session", Value: token}\n'
            'http.SetCookie(w, &c)',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Cookie without HttpOnly", titles, code)
            self.assertEqual(
                titles.count("Cookie without HttpOnly"), 1, code
            )
        for code in (
            'http.SetCookie(w, &http.Cookie{Name: "session", Value: token, HttpOnly: true})',
            'http.SetCookie(w, &http.Cookie{Name: "session", Value: token, HttpOnly: true, Secure: true})',
            'c := &http.Cookie{Name: "session", Value: token, HttpOnly: true}\n'
            'http.SetCookie(w, c)',
            'c := &http.Cookie{Name: "session", Value: token}\n'
            'c = &http.Cookie{Name: "session", Value: token, HttpOnly: true}\n'
            'http.SetCookie(w, c)',
            'http.SetCookie(w, c)',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Cookie without HttpOnly", titles, code)

    def test_source_go_setcookie_without_secure(self):
        # A Go session cookie set with http.SetCookie
        # audited clean on the Secure flag: the Go
        # cookie pass only tracked HttpOnly, while
        # the Python set_cookie check already flags
        # a cookie without Secure — a cookie with
        # HttpOnly but no Secure still travels over
        # plain HTTP. The flag rides as a struct
        # field, inline in the call or in a variable
        # assigned earlier. A cookie with Secure:
        # true, a cookie reassigned to a safe literal
        # before the call, and a cookie from an
        # untracked source stay clean.
        for code in (
            'http.SetCookie(w, &http.Cookie{Name: "session", Value: token})',
            'http.SetCookie(w, &http.Cookie{Name: "session", Value: token, Secure: false})',
            'http.SetCookie(w, &http.Cookie{Name: "session", Value: token, HttpOnly: true})',
            'http.SetCookie(w, &http.Cookie{Name: "session", Value: token, HttpOnly: true, Secure: false})',
            'c := &http.Cookie{Name: "session", Value: token, HttpOnly: true}\n'
            'http.SetCookie(w, c)',
            'c := &http.Cookie{\n'
            '    Name: "session",\n'
            '    Value: token,\n'
            '    HttpOnly: true,\n'
            '}\n'
            'http.SetCookie(w, c)',
            'c := http.Cookie{Name: "session", Value: token}\n'
            'http.SetCookie(w, &c)',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Cookie without Secure", titles, code)
            self.assertEqual(
                titles.count("Cookie without Secure"), 1, code
            )
        for code in (
            'http.SetCookie(w, &http.Cookie{Name: "session", Value: token, Secure: true})',
            'http.SetCookie(w, &http.Cookie{Name: "session", Value: token, HttpOnly: true, Secure: true})',
            'c := &http.Cookie{Name: "session", Value: token, Secure: true}\n'
            'http.SetCookie(w, c)',
            'c := &http.Cookie{Name: "session", Value: token}\n'
            'c = &http.Cookie{Name: "session", Value: token, Secure: true}\n'
            'http.SetCookie(w, c)',
            'http.SetCookie(w, c)',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Cookie without Secure", titles, code)

    def test_source_go_listen_and_serve_all_interfaces(self):
        # A Go server started with ListenAndServe on
        # ":8080", "0.0.0.0:8080", "[::]:8080" or ""
        # audited clean: no check knew the binding
        # spellings, so a service reachable from the
        # whole network looked like a local one. The
        # same holds for ListenAndServeTLS. A loopback
        # or hostname address, or an address read from
        # configuration, stays clean.
        for code in (
            'http.ListenAndServe(":8080", nil)',
            'http.ListenAndServe("0.0.0.0:8080", nil)',
            'http.ListenAndServe("0.0.0.0", nil)',
            'http.ListenAndServe("[::]:8080", nil)',
            'http.ListenAndServe("", nil)',
            'http.ListenAndServeTLS(":8443", "cert.pem", "key.pem", nil)',
            'ListenAndServe(":8080", nil)',
            'srv := &http.Server{Addr: ":8080", Handler: mux}\n'
            'srv.ListenAndServe()',
            'srv := http.Server{Addr: "0.0.0.0:8080"}\n'
            'srv.ListenAndServe()',
            'srv := &http.Server{Handler: mux, Addr: ":8080"}\n'
            'srv.ListenAndServe()',
            'srv := &http.Server{Addr: ""}\nsrv.ListenAndServe()',
            'srv := &http.Server{\nAddr: "[::]:8080",\nHandler: mux,\n}\n'
            'srv.ListenAndServe()',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(
                "Binding to all network interfaces", titles, code
            )
            self.assertEqual(
                titles.count("Binding to all network interfaces"), 1, code
            )
        for code in (
            'http.ListenAndServe("127.0.0.1:8080", nil)',
            'http.ListenAndServe("localhost:8080", nil)',
            'http.ListenAndServe(os.Getenv("ADDR"), nil)',
            'http.ListenAndServe(addr, nil)',
            'srv := &http.Server{Addr: "127.0.0.1:8080"}\nsrv.ListenAndServe()',
            'srv := &http.Server{Addr: addr}\nsrv.ListenAndServe()',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn(
                "Binding to all network interfaces", titles, code
            )

    def test_source_go_net_listen_all_interfaces(self):
        # The same all-interface binding rides the
        # listener constructors, not just
        # ListenAndServe: net.Listen and tls.Listen
        # take (network, address), a ListenConfig
        # receiver's Listen takes (context, network,
        # address), and net.ListenTCP / ListenUDP
        # take an address literal whose IP is
        # missing, nil or a wildcard — a nil IP
        # binds every interface exactly like
        # ":8080". An Addr assigned after
        # construction binds the same way. All of
        # these audited clean before the fix. A
        # unix-socket network, a loopback or
        # hostname address, a client dial, a
        # variable address, or a comparison
        # against Addr stays clean.
        for code in (
            'ln, err := net.Listen("tcp", ":8080")',
            'ln, err := net.Listen("tcp4", ":8080")',
            'ln, err := net.Listen("tcp6", "[::]:8080")',
            'ln, err := net.Listen("tcp", "0.0.0.0:8080")',
            'ln, err := net.Listen("tcp", "")',
            'ln, err := net.Listen(`tcp`, ":8080")',
            'ln, err := tls.Listen("tcp", ":443", config)',
            'ln, err := tls.Listen("tcp", "0.0.0.0:443", config)',
            'lc := net.ListenConfig{}\n'
            'ln, err := lc.Listen(ctx, "tcp", ":8080")',
            'ln, err := net.ListenConfig{}.Listen(ctx, "tcp", ":8080")',
            'ln, err := net.ListenConfig{KeepAlive: time.Minute}.Listen('
            'ctx, "tcp4", "0.0.0.0:9000")',
            'ln, err := net.ListenConfig{}.Listen('
            'context.Background(), "tcp", ":8080")',
            'ln, err := net.ListenTCP("tcp", &net.TCPAddr{Port: 8080})',
            'ln, err := net.ListenTCP("tcp", '
            '&net.TCPAddr{IP: nil, Port: 8080})',
            'ln, err := net.ListenTCP("tcp", '
            '&net.TCPAddr{IP: net.IPv4zero, Port: 8080})',
            'ln, err := net.ListenTCP("tcp", '
            '&net.TCPAddr{IP: net.IPv6zero, Port: 8080})',
            'ln, err := net.ListenTCP("tcp", &net.TCPAddr{'
            'IP: net.ParseIP("0.0.0.0"), Port: 8080})',
            'ln, err := net.ListenTCP("tcp", &net.TCPAddr{'
            'IP: net.ParseIP("::"), Port: 8080})',
            'ln, err := net.ListenUDP("udp", &net.UDPAddr{Port: 53})',
            'ln, err := net.ListenUDP("udp6", &net.UDPAddr{'
            'IP: net.IPv6unspecified, Port: 53})',
            'srv := &http.Server{}\nsrv.Addr = ":8080"\n'
            'srv.ListenAndServe()',
            'srv := &http.Server{}\nsrv.Addr = "0.0.0.0:8080"',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(
                "Binding to all network interfaces", titles, code
            )
            self.assertEqual(
                titles.count("Binding to all network interfaces"), 1, code
            )
        for code in (
            'ln, err := net.Listen("unix", "/tmp/sock")',
            'ln, err := net.Listen("tcp", "127.0.0.1:8080")',
            'ln, err := net.Listen("tcp", "example.com:8080")',
            'ln, err := net.Listen("tcp", "[::1]:8080")',
            'ln, err := net.Listen("tcp", addr)',
            'conn, err := net.Dial("tcp", ":8080")',
            'ln, err := net.ListenTCP("tcp", &net.TCPAddr{'
            'IP: net.ParseIP("127.0.0.1"), Port: 8080})',
            'ln, err := net.ListenTCP("tcp", '
            '&net.TCPAddr{IP: ip, Port: 8080})',
            'ln, err := net.ListenTCP("tcp", laddr)',
            'ln, err := net.ListenUDP("udp", &net.UDPAddr{'
            'IP: net.ParseIP("127.0.0.1"), Port: 53})',
            'ln, err := net.ListenConfig{}.Listen('
            'ctx, "tcp", "localhost:8080")',
            'srv := &http.Server{}\nsrv.Addr = "127.0.0.1:8080"',
            'srv := &http.Server{}\nif srv.Addr == ":8080" { }',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn(
                "Binding to all network interfaces", titles, code
            )

    def test_source_go_log_request_data(self):
        # Request data written to a log leaks
        # whatever the request carried — passwords,
        # tokens, PII — into log files that are
        # rarely treated as sensitive, and a
        # crafted value can forge log lines. The
        # log package's Print, Fatal and Panic
        # variants all write the same stream, so
        # the whole family is one sink. A fixed
        # message, a fixed value, or a tainted
        # variable reassigned to a fixed value
        # before the call stays clean, and
        # fmt.Printf is stdout, not the log
        # package, so it stays clean too.
        for code in (
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            'log.Printf("user=%s", r.URL.Query().Get("user"))\n}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            'pw := r.FormValue("password")\n'
            'log.Printf("login attempt: %s", pw)\n}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            'tok := r.Header.Get("Authorization")\n'
            'log.Println("auth:", tok)\n}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            'log.Fatalf("bad token %s", r.URL.Query()["t"][0])\n}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            'msg := fmt.Sprintf("user %s", r.FormValue("u"))\n'
            'log.Printf("%s", msg)\n}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            'tok := r.FormValue("token")\n'
            'log.Panic("token:", tok)\n}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Request data written to logs", titles, code)
            self.assertEqual(
                titles.count("Request data written to logs"), 1, code
            )
        for code in (
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            'log.Printf("server started")\n}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            'msg := "handler entered"\n'
            'log.Println(msg)\n}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            'pw := r.FormValue("password")\n'
            'pw = "redacted"\n'
            'log.Printf("login attempt: %s", pw)\n}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            'log.Printf("id=%s", id)\n}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            'fmt.Printf("user=%s", r.URL.Query().Get("user"))\n}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn(
                "Request data written to logs", titles, code
            )

    def test_source_go_log_request_data_structured_and_logger(self):
        # The log sink is not only the package-level
        # log.Printf family: the same request value
        # reaches the log file through a logger value
        # (log.Default() or a variable holding a
        # *log.Logger) and through the structured
        # slog family, where the request value rides
        # as a key-value pair. All of those audited
        # clean before the fix. A fixed message, a
        # fixed value, or fmt.Printf (stdout, not
        # the log package) stays clean.
        for code in (
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            'logger := log.Default()\n'
            'logger.Printf("user %s", r.URL.Query().Get("user"))\n}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            'log.Default().Printf("user %s", r.FormValue("u"))\n}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            'logger := log.New(os.Stderr, "", 0)\n'
            'logger.Println("token:", r.FormValue("token"))\n}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            'slog.Info("request", "name", r.URL.Query().Get("name"))\n}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            'slog.Warn("bad token", "token", r.FormValue("token"))\n}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            'slog.Default().Error("fail", "name", '
            'r.URL.Query().Get("name"))\n}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            'logger := slog.Default()\n'
            'logger.Error("fail", "name", r.URL.Query().Get("name"))\n}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            'name := r.FormValue("name")\n'
            'slog.Info("request", "name", name)\n}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Request data written to logs", titles, code)
            self.assertEqual(
                titles.count("Request data written to logs"), 1, code
            )
        for code in (
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            'slog.Info("request received")\n}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            'slog.Info("request", "id", 42)\n}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            'logger := log.Default()\n'
            'logger.Println("server started")\n}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            'logger := slog.Default()\n'
            'logger.Info("request received")\n}',
            'func h(w http.ResponseWriter, r *http.Request) {\n'
            'fmt.Printf("user=%s", r.URL.Query().Get("user"))\n}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn(
                "Request data written to logs", titles, code
            )

    def test_source_go_wildcard_address_in_variable(self):
        # A wildcard bind address held in a variable
        # binds every interface exactly like the same
        # literal at the call site, but the binding
        # check only matched literals, so addr :=
        # ":8080" followed by ListenAndServe(addr),
        # net.Listen("tcp", addr), an http.Server
        # Addr field or an .Addr assignment audited
        # clean. A variable never assigned a wildcard
        # literal, one assigned a loopback address,
        # or one reassigned to a loopback address
        # before the call stays clean, as does a
        # unix-socket listener, a client dial, and a
        # comparison against Addr.
        for code in (
            'func main() {\n'
            'addr := ":8080"\n'
            'http.ListenAndServe(addr, nil)\n}',
            'func main() {\n'
            'addr := "0.0.0.0:8080"\n'
            'http.ListenAndServeTLS(addr, "c", "k", nil)\n}',
            'func main() {\n'
            'addr := ":8080"\n'
            'ln, _ := net.Listen("tcp", addr)\n'
            '_ = ln\n}',
            'func main() {\n'
            'addr := ":8080"\n'
            'ln, _ := tls.Listen("tcp", addr, config)\n'
            '_ = ln\n}',
            'func main() {\n'
            'addr := ":8080"\n'
            'lc := net.ListenConfig{}\n'
            'ln, _ := lc.Listen(ctx, "tcp", addr)\n'
            '_ = ln\n}',
            'func main() {\n'
            'addr := ":8080"\n'
            'srv := &http.Server{Addr: addr}\n'
            'srv.ListenAndServe()\n}',
            'func main() {\n'
            'addr := "[::]:8080"\n'
            'srv := &http.Server{\n'
            'Addr: addr,\n'
            'Handler: nil,\n'
            '}\n'
            'srv.ListenAndServe()\n}',
            'func main() {\n'
            'addr := ":8080"\n'
            'srv := &http.Server{}\n'
            'srv.Addr = addr\n'
            'srv.ListenAndServe()\n}',
            'func main() {\n'
            'var addr string = ":8080"\n'
            'http.ListenAndServe(addr, nil)\n}',
            'func main() {\n'
            'const addr = ":8080"\n'
            'http.ListenAndServe(addr, nil)\n}',
            'var addr = ":8080"\n'
            'func main() {\n'
            'http.ListenAndServe(addr, nil)\n}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(
                "Binding to all network interfaces", titles, code
            )
            self.assertEqual(
                titles.count("Binding to all network interfaces"), 1, code
            )
        for code in (
            'func main() {\n'
            'http.ListenAndServe(addr, nil)\n}',
            'func main() {\n'
            'srv := &http.Server{Addr: addr}\n'
            'srv.ListenAndServe()\n}',
            'func main() {\n'
            'addr := "127.0.0.1:8080"\n'
            'http.ListenAndServe(addr, nil)\n}',
            'func main() {\n'
            'addr := ":8080"\n'
            'addr = "127.0.0.1:8080"\n'
            'http.ListenAndServe(addr, nil)\n}',
            'func main() {\n'
            'addr := ":8080"\n'
            'ln, _ := net.Listen("unix", addr)\n'
            '_ = ln\n}',
            'func main() {\n'
            'addr := ":8080"\n'
            'conn, _ := net.Dial("tcp", addr)\n'
            '_ = conn\n}',
            'func main() {\n'
            'addr := ":8080"\n'
            'srv := &http.Server{}\n'
            'if srv.Addr == addr { }\n}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn(
                "Binding to all network interfaces", titles, code
            )

    def test_source_go_wildcard_address_one_line_and_func_line(self):
        # A wildcard address assigned and used on one
        # line audited clean: the wildcard pass read
        # the whole line as one right-hand side, so
        # addr := ":8080"; http.ListenAndServe(addr,
        # nil) looked like an unknown value instead of
        # a wildcard literal. The same skip hit a
        # whole function body riding on the func line
        # — func main() { addr := ":8080";
        # http.ListenAndServe(addr, nil) } — where the
        # func-decl reset skipped the line entirely.
        # The pass now walks statements in order, so
        # the assignment tracks before the sink on the
        # same line is checked, at every binding sink,
        # and the body after the func-line brace is
        # walked too. A loopback address, a sink that
        # runs before the assignment, and a reassignment
        # to a loopback address on the same line stay
        # clean, and each binding still reports once.
        for code in (
            'func main() {\n'
            '    addr := ":8080"; http.ListenAndServe(addr, nil)\n}',
            'func main() {\n'
            '    addr := ":8080"; ln, _ := net.Listen("tcp", addr)\n'
            '    _ = ln\n}',
            'func main() {\n'
            '    addr := ":8080"; srv := &http.Server{Addr: addr}\n'
            '    srv.ListenAndServe()\n}',
            'func main() {\n'
            '    addr := ":8080"; srv := &http.Server{}\n'
            '    srv.Addr = addr\n'
            '    srv.ListenAndServe()\n}',
            'func main() { addr := ":8080"; '
            'http.ListenAndServe(addr, nil) }',
            'func main() {\n'
            '    addr := "0.0.0.0:8080"; '
            'http.ListenAndServeTLS(addr, "c", "k", nil)\n}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn(
                "Binding to all network interfaces", titles, code
            )
            self.assertEqual(
                titles.count("Binding to all network interfaces"), 1, code
            )
        for code in (
            'func main() { addr := "127.0.0.1:8080"; '
            'http.ListenAndServe(addr, nil) }',
            'func main() {\n'
            '    http.ListenAndServe(addr, nil); addr := ":8080"\n}',
            'func main() {\n'
            '    addr := ":8080"; addr = "127.0.0.1:8080"; '
            'http.ListenAndServe(addr, nil)\n}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn(
                "Binding to all network interfaces", titles, code
            )

    def test_package_json_oversized_number_not_a_crash(self):
        # A JSON number too long to convert raises a
        # plain ValueError from the parser: the
        # manifest must read as unparseable, not
        # crash the audit.
        titles = [f.title for f in audit_manifest(
            "package.json", '{"dependencies": {"pkg": ' + "9" * 5000 + "}}"
        )]
        self.assertIn("package.json could not be parsed", titles)

    def test_source_sql_formatting_vs_parameterized(self):
        # A %s placeholder inside the query string is
        # the parameterized form when the values ride
        # in a separate argument, so it must not flag;
        # the same string fed through the % operator,
        # concatenation, an f-string or .format() is
        # string-built SQL and must flag.
        safe = [
            'cursor.execute("SELECT * FROM t WHERE id=%s", (uid,))',
            'cursor.execute("SELECT * FROM t WHERE id=?", (uid,))',
            "cursor.execute(query, (uid,))",
            'cursor.execute("SELECT * FROM t")',
            'cursor.execute(sprintf("SELECT * FROM t"))',
            'cursor.execute(sprintf("SELECT * FROM t WHERE id = %s", 5))',
            'cursor.execute(sprintf("SELECT * FROM t WHERE pct = 100%%"))',
            'rows, _ := db.Query("SELECT * FROM users WHERE id = $1", userID)',
            'rows, _ := db.Query(fmt.Sprintf("SELECT * FROM t WHERE pct = 100%%"), 5)',
            'var cmd = new SqlCommand("SELECT * FROM users WHERE id = @id", conn);',
            'PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");',
            'var q = $"SELECT * FROM t";',
        ]
        for code in safe:
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("SQL string formatting", titles, code)
        risky = [
            'cursor.execute(f"SELECT * FROM t WHERE id={uid}")',
            'cursor.execute("SELECT * FROM t WHERE id=%s" % uid)',
            'cursor.execute("SELECT * FROM t WHERE id=" + uid)',
            'cursor.execute("SELECT * FROM t WHERE id={}".format(uid))',
            'cursor.executemany("INSERT INTO t VALUES (%s)" % row)',
            'mysqli_query($conn, sprintf("SELECT * FROM users WHERE id = %s", $id))',
            "cursor.execute(sprintf('SELECT * FROM t WHERE name = \\'%s\\'', $name))",
            'db.query(sprintf("SELECT * FROM users WHERE id = %d", $id))',
            'cursor.execute(vsprintf("SELECT * FROM t WHERE id = %s", $args))',
            'cursor.execute(sprintf("SELECT * FROM t WHERE id = $id"))',
            'mysqli_query($conn, "SELECT * FROM t WHERE id=" . $id)',
            'q := fmt.Sprintf("SELECT * FROM users WHERE id = %s", userID)',
            'q := fmt.Sprintf(`SELECT * FROM users WHERE id = %d`, userID)',
            'var q = $"SELECT * FROM users WHERE id = {userId}";',
            'var q = string.Format("SELECT * FROM users WHERE id = {0}", userId);',
            'String q = String.format("SELECT * FROM users WHERE id = %s", userId);',
            'String q = "SELECT * FROM users WHERE id = " + userId;',
        ]
        for code in risky:
            titles = [f.title for f in audit_source(code)]
            self.assertIn("SQL string formatting", titles, code)

    def test_source_archive_extraction_and_xxe(self):
        # Unfiltered extractall lets a crafted ../ member
        # escape the destination; filter="data" rejects
        # escaping members and stays clean. XML parser
        # flags that resolve entities, load the DTD or
        # reach the network enable XXE; the hardened
        # spellings stay clean.
        risky = [
            "zip_ref.extractall(dest)",
            "tar.extractall(path=dest)",
            "parser = etree.XMLParser(resolve_entities=True)",
            "parser = etree.XMLParser(load_dtd=True)",
            "parser = etree.XMLParser(no_network=False)",
        ]
        for code in risky:
            titles = [f.title for f in audit_source(code)]
            self.assertTrue(
                "Unsafe archive extraction" in titles
                or "XML external entities enabled" in titles,
                code,
            )
        safe = [
            "zip_ref.extractall(dest, filter='data')",
            'tar.extractall(path=dest, filter="data")',
            "parser = etree.XMLParser(resolve_entities=False, no_network=True)",
        ]
        for code in safe:
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Unsafe archive extraction", titles, code)
            self.assertNotIn("XML external entities enabled", titles, code)

    def test_source_open_redirect_from_request_input(self):
        # A redirect target taken straight from the
        # request lets a crafted link bounce a
        # signed-in visitor to an attacker's site
        # under this site's name. Fixed paths and
        # url_for-built targets stay clean, and a
        # bare variable is left alone because its
        # origin cannot be seen at the call site.
        for code in (
            'return redirect(request.args.get("next"))',
            'return redirect(request.form["next"])',
            'return HttpResponseRedirect(request.GET.get("next"))',
            'return RedirectResponse(request.query_params["next"])',
            "res.redirect(req.query.next)",
            'http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)',
            'http.Redirect(w, r, r.FormValue("url"), 302)',
            'http.Redirect(w, r, r.PostFormValue("next"), 302)',
            'http.Redirect(w, r, r.Header.Get("X-Next"), 302)',
            "redirect_to params[:next]",
            "redirect_to request.params[:url]",
            'header("Location: " . $_GET["next"]);',
            'header("Location: " . $_POST["return"]);',
            "header(\"Location: $_GET['next']\");",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Open redirect from request input", titles, code)
        for code in (
            'return redirect(url_for("home"))',
            'return redirect("/dashboard")',
            "return redirect(next_url)",
            "res.redirect('/login')",
            'http.Redirect(w, r, "/home", http.StatusFound)',
            "http.Redirect(w, r, target, http.StatusFound)",
            "redirect_to root_path",
            "redirect_to @user",
            'header("Location: /home");',
            'header("Location: " . $target);',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Open redirect from request input", titles, code)

    def test_source_weak_tls_protocol_version(self):
        # Pinning a context to TLS 1.0, TLS 1.1 or an
        # SSL version forces the broken handshake
        # modern peers have dropped. The TLS 1.2 and
        # 1.3 spellings and the negotiating client
        # protocol stay clean.
        for code in (
            "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)",
            "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)",
            "ctx = ssl.SSLContext(ssl.PROTOCOL_SSLv23)",
            "ctx.minimum_version = ssl.TLSVersion.TLSv1",
            "ctx.minimum_version = ssl.TLSVersion.TLSv1_1",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Weak TLS protocol version", titles, code)
        for code in (
            "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)",
            "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)",
            "ctx.minimum_version = ssl.TLSVersion.TLSv1_2",
            "ctx.minimum_version = ssl.TLSVersion.TLSv1_3",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Weak TLS protocol version", titles, code)

    def test_source_path_traversal_from_request_input(self):
        # A file path taken straight from the
        # request lets a crafted ../ value read
        # files outside the intended directory.
        # Fixed paths stay clean, a bare variable
        # is left alone because its origin cannot
        # be seen at the call site, and
        # send_from_directory stays clean because
        # it confines the name to its directory.
        for code in (
            'data = open(request.args.get("name")).read()',
            'return send_file(request.form["path"])',
            'return FileResponse(request.query_params["f"])',
            'path = os.path.join(BASE, request.args.get("f"))',
            "res.sendFile(req.query.path)",
            "fs.readFile(req.params.name, cb)",
            'f, err := os.Open(r.URL.Query().Get("file"))',
            'data, err := os.ReadFile(r.FormValue("path"))',
            'p := filepath.Join(base, r.URL.Query().Get("name"))',
            'http.ServeFile(w, r, r.URL.Query().Get("file"))',
            'http.ServeFile(w, r, r.FormValue("file"))',
            'f, err := os.Open(r.PostFormValue("file"))',
            'data, err := os.ReadFile(r.Header.Get("X-Path"))',
            'data, err := ioutil.ReadFile(r.FormValue("file"))',
            'http.ServeContent(w, r, r.URL.Query().Get("file"), time.Now(), nil)',
            'http.ServeContent(w, r, r.Header.Get("X-File"), time.Now(), nil)',
            'f, err := os.Create(r.FormValue("file"))',
            'os.WriteFile(r.URL.Query().Get("file"), []byte("x"), 0644)',
            'ioutil.WriteFile(r.FormValue("file"), []byte("x"), 0644)',
            'os.WriteFile(r.Header.Get("X-File"), []byte("x"), 0644)',
            'func handler(w http.ResponseWriter, r *http.Request) {\n'
            '    p := r.FormValue("file")\n'
            '    os.Create(p)\n'
            '}',
            'p := filepath.Join(base, r.PostFormValue("name"))',
            'http.ServeFile(w, r, r.Header.Get("X-File"))',
            "content = File.read(params[:file])",
            "content = File.open(request.params[:path])",
            "readfile($_GET['file']);",
            "readfile($_POST['doc']);",
            "file_get_contents($_GET['file']);",
            "fopen($_GET['file'], 'r');",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Path traversal from request input", titles, code)
        # A URL-shaped superglobal read is a request,
        # not a file read: the SSRF rule flags it and
        # this rule must not double-report it.
        titles = [f.title for f in audit_source("file_get_contents($_GET['url']);")]
        self.assertIn("SSRF-prone dynamic URL", titles)
        self.assertNotIn("Path traversal from request input", titles)
        for code in (
            'return send_from_directory("static", request.args.get("f"))',
            'open("/srv/data/fixed.txt")',
            "open(path)",
            'open(os.path.join(BASE, "fixed.txt"))',
            "res.sendFile('/srv/static/logo.png')",
            "fs.readFile(path, cb)",
            'f, err := os.Open("/var/data/report.txt")',
            "f, err := os.Open(name)",
            'f, err := os.Create("/var/data/report.txt")',
            'os.WriteFile("/var/data/report.txt", []byte("x"), 0644)',
            'f, err := os.Create(name)',
            'p := filepath.Join(base, "fixed.txt")',
            'http.ServeFile(w, r, "index.html")',
            'http.ServeContent(w, r, "index.html", time.Now(), nil)',
            'File.read("config.yml")',
            "File.read(path)",
            'readfile("manual.pdf");',
            "readfile($path);",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Path traversal from request input", titles, code)

    def test_source_timing_unsafe_secret_comparison(self):
        # An equality check on a secret returns as
        # soon as a character differs, so timing
        # leaks how much of a guess is right. A
        # constant-time comparison, an empty or
        # literal check and a length check compare
        # no secret material and stay clean.
        for code in (
            "if password == stored_password:",
            "if provided_token != expected_token:",
            "if api_key == settings_api_key:",
            "if candidate == expected_signature:",
            "if authToken === storedToken {",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Timing-unsafe secret comparison", titles, code)
        for code in (
            "if hmac.compare_digest(password, stored_password):",
            'if token == "":',
            "if token is None:",
            'if token_type == "bearer":',
            "if len(token) == 32:",
            "if count == expected_count:",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Timing-unsafe secret comparison", titles, code)

    def test_source_csrf_protection_disabled_flagged(self):
        # Switching the CSRF check off lets any site
        # submit state-changing requests in a signed-in
        # visitor's name. The protective spellings stay
        # clean, and a longer identifier that merely
        # starts with the exemption name is not the
        # exemption itself.
        for code in (
            "@csrf_exempt\ndef webhook(request):",
            "view = csrf_exempt(handler)",
            "WTF_CSRF_ENABLED = False",
            "app.config['WTF_CSRF_ENABLED'] = False",
            "skip_before_action :verify_authenticity_token",
            "skip_forgery_protection",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("CSRF protection disabled", titles, code)
        for code in (
            "@csrf_protect\ndef update(request):",
            "WTF_CSRF_ENABLED = True",
            "protect_from_forgery with: :exception",
            "before_action :verify_authenticity_token",
            "csrf_exempt_views = []",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("CSRF protection disabled", titles, code)

    def test_source_template_injection_flagged(self):
        # A template source built from input lets
        # the input author write template
        # expressions the engine evaluates. A
        # fixed template stays clean, and user
        # data passed as a context value stays
        # clean because the engine escapes it
        # instead of evaluating it.
        for code in (
            "render_template_string(request.args.get('tpl'))",
            "page = Template(request.form['body'])",
            "tpl = env.from_string(build(request.args['t']))",
            "render_template_string(f'Hello {name}')",
            "page = Template('Hello ' + name)",
            "render_template_string('Hello {}'.format(name))",
            "page = Template('Hello %s' % name)",
            "render_template_string(req.query.tpl)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Server-side template injection", titles, code)
        for code in (
            "render_template('page.html', name=request.args.get('name'))",
            "page = Template('Hello {{ name }}').render(name=name)",
            "render_template_string('Hello {{ name }}', name=name)",
            "render_template_string('Hello {{ name }}', name=request.args.get('name'))",
            "page = Template(source)",
            "tpl = env.get_template('page.html')",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Server-side template injection", titles, code)

    def test_source_binding_all_interfaces_flagged(self):
        # Binding to the wildcard address answers
        # on every interface the host has. A
        # loopback or named-host binding stays
        # clean, and a client connection is not
        # a binding.
        for code in (
            "app.run(host='0.0.0.0', port=5000)",
            "server.run('0.0.0.0', 8080)",
            "HOST = \"0.0.0.0\"",
            "config = {'host': '::'}",
            "sock.bind(('0.0.0.0', 9000))",
            "server.listen(3000, '0.0.0.0')",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Binding to all network interfaces", titles, code)
        for code in (
            "app.run(host='127.0.0.1', port=5000)",
            "HOST = \"localhost\"",
            "sock.bind(('127.0.0.1', 9000))",
            "server.listen(3000, '127.0.0.1')",
            "client.connect(('0.0.0.0', 9000))",
            "ALLOWED_HOSTS = ['0.0.0.0']",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Binding to all network interfaces", titles, code)

    def test_source_ldap_injection_flagged(self):
        # A search filter built from strings lets
        # input rewrite the query; a fixed filter
        # or an escaped value stays clean.
        for code in (
            "conn.search_s(base, scope, '(uid=' + name + ')')",
            "conn.search(base, f'(uid={name})')",
            "conn.search_s(base, scope, '(cn=%s)' % user_input)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("LDAP injection", titles, code)
        for code in (
            "conn.search_s(base, scope, '(uid=alice)')",
            "conn.search_s(base, scope, '(uid=' + escape_filter_chars(name) + ')')",
            "x = (total == 3)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("LDAP injection", titles, code)

    def test_source_nosql_injection_flagged(self):
        # Request data passed straight into a
        # document query carries operator objects;
        # named-field queries stay clean.
        for code in (
            "users.findOne(req.body)",
            "db.users.find(request.json)",
            "q = {'$where': 'this.name == ' + name}",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("NoSQL injection", titles, code)
        for code in (
            "users.findOne({'name': name})",
            "users.find({'name': str(req.body.name)})",
            "q = {'$where': 'this.age > 18'}",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("NoSQL injection", titles, code)

    def test_source_xpath_injection_flagged(self):
        # An XPath expression built from strings
        # lets input rewrite the query; a fixed
        # expression or named variables stay clean.
        for code in (
            "tree.xpath(f'//user[@id={uid}]')",
            "tree.xpath('//user[@name=%s]' % name)",
            "etree.XPath('//a[text()=' + q + ']')",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("XPath injection", titles, code)
        for code in (
            "tree.xpath('//user[@name=$name]', name=name)",
            "tree.xpath('//user')",
            "tree.xpath(expr)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("XPath injection", titles, code)

    def test_source_prototype_pollution_flagged(self):
        # A whole request object merged into a
        # shared object lets the caller pick the
        # keys; fixed defaults and named-field
        # copies stay clean.
        for code in (
            "Object.assign(config, req.body)",
            "_.merge({}, req.query)",
            "$.extend(true, {}, req.body)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Prototype pollution from request input", titles, code)
        for code in (
            "Object.assign({}, defaults)",
            "Object.assign(target, {name: req.body.name})",
            "_.merge(config, {theme: 'dark'})",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Prototype pollution from request input", titles, code)

    def test_source_fast_hash_for_passwords_flagged(self):
        # A fast general-purpose hash on a password
        # falls to offline cracking; integrity hashes
        # and slow password KDFs stay clean.
        for code in (
            "digest = hashlib.sha256(password.encode()).hexdigest()",
            "hashlib.md5(pwd.encode())",
            "createHash('sha256').update(password)",
            "sum := sha256.Sum256([]byte(password))",
            "sum := md5.Sum([]byte(userPassword))",
            "h = hash('sha256', $password);",
            "h = SHA256.Create().ComputeHash(Encoding.UTF8.GetBytes(password));",
            "MessageDigest md = MessageDigest.getInstance(\"SHA-256\");\n"
            "byte[] h = md.digest(password.getBytes());",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Fast hash for passwords", titles, code)
        for code in (
            "digest = hashlib.sha256(file_bytes).hexdigest()",
            "hashlib.pbkdf2_hmac('sha256', password, salt, 600000)",
            "bcrypt.hashpw(password, bcrypt.gensalt())",
            "sum := sha256.Sum256([]byte(fileBytes))",
            "h = hash('sha256', $data);",
            "h = SHA256.Create().ComputeHash(Encoding.UTF8.GetBytes(fileBytes));",
            "MessageDigest md = MessageDigest.getInstance(\"SHA-256\");\n"
            "byte[] h = md.digest(fileBytes);",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Fast hash for passwords", titles, code)

    def test_source_mass_assignment_flagged(self):
        # A whole request mapping unpacked into a
        # record lets the caller pick the fields;
        # named fields and fixed defaults stay clean.
        for code in (
            "user = User(**request.json)",
            "profile.update(**request.form)",
            "record = build_record(**req.body)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Mass assignment from request input", titles, code)
        for code in (
            "user = User(name=request.json['name'])",
            "record = build_record(**defaults)",
            "user = User(**{'name': name})",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Mass assignment from request input", titles, code)

    def test_source_http_request_without_timeout_flagged(self):
        # An HTTP call with no timeout hangs on a
        # stalled peer; a call naming its timeout,
        # even behind a nested call, stays clean.
        # The same wait rides the Node clients and
        # Go's DefaultClient, so those spellings
        # flag too; a named Go client is left alone
        # because it may carry its own Timeout.
        for code in (
            "response = requests.get(url)",
            "requests.post(endpoint, json=payload)",
            "httpx.get(build_url(path))",
            "page = urlopen(address).read()",
            "const data = await axios.get(url)",
            "axios.post(endpoint, payload)",
            "const res = await fetch(url)",
            "const body = await got(url)",
            "https.get(url, callback)",
            "resp, err := http.Get(url)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("HTTP request without timeout", titles, code)
        for code in (
            "response = requests.get(url, timeout=5)",
            "requests.post(endpoint, json=payload, timeout=(3, 10))",
            "httpx.get(build_url(path), timeout=2.5)",
            "page = urlopen(address, timeout=5).read()",
            "const data = await axios.get(url, {timeout: 5000})",
            "axios.post(endpoint, payload, {timeout: 3000})",
            "const res = await fetch(url, {signal: AbortSignal.timeout(5000)})",
            "const body = await got(url, {timeout: {request: 5000}})",
            "https.get(url, {timeout: 5000}, callback)",
            "resp, err := client.Get(url)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("HTTP request without timeout", titles, code)

    def test_source_log_injection_from_request_input_flagged(self):
        # Request data built into log text lets the
        # caller forge log lines; structured
        # arguments beside a fixed message and
        # fixed messages stay clean.
        for code in (
            "logger.info(f\"login for {request.args['user']}\")",
            "logger.warning(\"bad input: \" + req.body)",
            "logging.error(\"failed for %s\" % request.form['name'])",
            "log.debug(\"path {}\".format(request.path))",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Log injection from request input", titles, code)
        for code in (
            "logger.info(\"login for %s\", user_id)",
            "logger.warning(\"bad input rejected\")",
            "logging.error(\"request failed\", exc_info=True)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Log injection from request input", titles, code)

    def test_source_regex_injection_from_request_input_flagged(self):
        # A pattern compiled from request data lets the
        # caller choose the expression; a fixed pattern
        # and an escaped request value stay clean.
        for code in (
            "pattern = re.compile(request.args['q'])",
            "match = re.search(request.form['pattern'], text)",
            "regex = new RegExp(req.query.q)",
            "pattern = re.compile(f\"^{name}$\")",
            "regex = new RegExp(`^${term}$`)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Regex injection from request input", titles, code)
        for code in (
            "pattern = re.compile(r'^\\d+$')",
            "match = re.search(r'cat|dog', text)",
            "pattern = re.compile(re.escape(request.args['q']))",
            "regex = new RegExp('^\\\\d+$')",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Regex injection from request input", titles, code)

    def test_source_cookie_without_secure_flagged(self):
        # A cookie set without Secure travels over
        # plain HTTP too; the secure=True spelling,
        # even behind a nested call, stays clean.
        for code in (
            'response.set_cookie("sid", value)',
            'response.set_cookie("sid", build_value(x), httponly=True)',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Cookie without Secure", titles, code)
        for code in (
            'response.set_cookie("sid", value, secure=True)',
            'response.set_cookie("sid", build_value(x), httponly=True, secure=True)',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Cookie without Secure", titles, code)

    def test_source_cookie_without_samesite_flagged(self):
        # A cookie set without SameSite rides on
        # cross-site requests; an explicit
        # samesite spelling, even behind a nested
        # call, stays clean.
        for code in (
            'response.set_cookie("sid", value)',
            'response.set_cookie("sid", build_value(x), httponly=True, secure=True)',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Cookie without SameSite", titles, code)
        for code in (
            'response.set_cookie("sid", value, samesite="Lax")',
            'response.set_cookie("sid", build_value(x), httponly=True, samesite="Strict")',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Cookie without SameSite", titles, code)

    def test_source_secret_in_url_query_flagged(self):
        # A secret in a URL query string leaks
        # into logs, history and referrers;
        # ordinary parameters stay clean.
        for code in (
            'url = "https://api.example.test/data?token=abcd1234"',
            "requests.get('https://api.example.test/x?api_key=abcd1234')",
            'link = "/reset?password=hunter2x"',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Secret in URL query string", titles, code)
        for code in (
            'url = "https://api.example.test/data?page=2"',
            'url = "https://api.example.test/search?q=token"',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Secret in URL query string", titles, code)

    def test_source_credentials_embedded_in_url_flagged(self):
        # A literal password in URL userinfo leaks
        # with the address; templated or
        # passwordless URLs stay clean.
        for code in (
            'db = "postgres://admin:s3cret99@db.example.test/app"',
            "cache = 'redis://svc:hunter2pass@cache.example.test:6379'",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Credentials embedded in URL", titles, code)
        for code in (
            'url = "https://api.example.test/data?page=2"',
            'url = f"https://{user}:{password}@api.example.test/x"',
            'url = "https://svc@api.example.test/x"',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Credentials embedded in URL", titles, code)

    def test_source_version_disclosure_header_flagged(self):
        # A versioned banner names the exact
        # release to target; removing the header
        # or an unversioned name stays clean.
        for code in (
            'response.headers["X-Powered-By"] = "Express 4.18"',
            'headers = {"Server": "nginx/1.24.0"}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Version disclosure header", titles, code)
        for code in (
            'del response.headers["X-Powered-By"]',
            'headers = {"Server": "custom"}',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Version disclosure header", titles, code)

    def test_source_external_resource_without_integrity_flagged(self):
        # An external script or stylesheet runs
        # with page trust; hashed or local
        # resources stay clean.
        for code in (
            '<script src="https://cdn.example.test/lib.js"></script>',
            '<link rel="stylesheet" href="https://cdn.example.test/app.css">',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("External resource without integrity check", titles, code)
        for code in (
            '<script src="https://cdn.example.test/lib.js" integrity="sha384-abc"></script>',
            '<script src="/static/lib.js"></script>',
            '<link rel="stylesheet" href="/static/app.css">',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("External resource without integrity check", titles, code)

    def test_source_time_based_uuid_for_token_flagged(self):
        # A time-based UUID is guessable in
        # order and leaks the host; random
        # UUIDs and trace ids stay clean.
        for code in (
            "reset_token = uuid.uuid1()",
            "session_id = str(uuid.uuid1())",
            "const sessionToken = uuidv1();",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Time-based UUID used for token", titles, code)
        for code in (
            "token = uuid.uuid4()",
            "trace_id = uuid.uuid1()",
            "token = secrets.token_urlsafe(32)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Time-based UUID used for token", titles, code)

    def test_source_new_tab_link_without_noopener_flagged(self):
        # A new-tab link keeps a handle back to
        # this page; severed handles and
        # same-tab links stay clean.
        for code in (
            '<a href="https://example.test" target="_blank">open</a>',
            '<a target="_blank" href="/report">open</a>',
            '<a href="/x" target="_blank" rel="nofollow">open</a>',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("New-tab link without noopener", titles, code)
        for code in (
            '<a href="/x" target="_blank" rel="noopener noreferrer">open</a>',
            '<a href="/x" target="_blank" rel="noreferrer">open</a>',
            '<a href="/x">open</a>',
            '<a href="/x" target="_self">open</a>',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("New-tab link without noopener", titles, code)

    def test_source_password_autocomplete_enabled_flagged(self):
        # An explicit autocomplete=on invites
        # the browser to keep the credential;
        # scoped values and text fields stay
        # clean.
        for code in (
            '<input type="password" autocomplete="on">',
            '<input autocomplete="on" type="password" name="pw">',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Password field with autocomplete enabled", titles, code)
        for code in (
            '<input type="password" autocomplete="current-password">',
            '<input type="password" autocomplete="new-password">',
            '<input type="text" autocomplete="on">',
            '<input type="password">',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Password field with autocomplete enabled", titles, code)

    def test_source_javascript_url_flagged(self):
        # A javascript: attribute value runs
        # script in the page; real destinations,
        # anchors and plain text stay clean.
        for code in (
            '<a href="javascript:alert(1)">open</a>',
            "<form action='javascript:steal()'>",
            '<img src=" javascript:alert(1)">',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("JavaScript URL in link or form", titles, code)
        for code in (
            '<a href="https://example.test/report">open</a>',
            '<a href="/report">open</a>',
            '<a href="#section">open</a>',
            "<p>javascript: the language</p>",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("JavaScript URL in link or form", titles, code)

    def test_source_mixed_content_http_resource_flagged(self):
        # An embedded plain-HTTP resource can be
        # replaced in transit; HTTPS resources,
        # loopback development addresses and
        # navigation links stay clean.
        for code in (
            '<img src="http://cdn.example.test/x.png">',
            '<script src="http://cdn.example.test/a.js"></script>',
            '<link href="http://cdn.example.test/a.css">',
            '<iframe src="http://example.test/embed"></iframe>',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Mixed-content HTTP resource", titles, code)
        for code in (
            '<img src="https://cdn.example.test/x.png">',
            '<img src="http://localhost:8000/x.png">',
            '<script src="http://127.0.0.1:8000/a.js"></script>',
            '<a href="http://example.test/page">go</a>',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Mixed-content HTTP resource", titles, code)

    def test_source_inline_event_handler_flagged(self):
        # An inline handler keeps executable
        # script in markup; script-bound
        # listeners and data attributes stay
        # clean.
        for code in (
            '<button onclick="save()">Save</button>',
            '<img src="x.png" onerror="fallback()">',
            "<form onsubmit='send()'>",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Inline event handler attribute", titles, code)
        for code in (
            "button.addEventListener('click', save)",
            '<button data-action="save">Save</button>',
            "<p>onclick handlers are risky</p>",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Inline event handler attribute", titles, code)

    def test_source_iframe_without_sandbox_flagged(self):
        # An unsandboxed frame keeps the
        # embedding page's reach; sandboxed
        # frames and other embeds stay clean.
        for code in (
            '<iframe src="https://example.test/embed"></iframe>',
            "<iframe src='/widget'></iframe>",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Iframe without sandbox", titles, code)
        for code in (
            '<iframe src="https://example.test/embed" sandbox="allow-scripts"></iframe>',
            '<img src="https://example.test/x.png">',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Iframe without sandbox", titles, code)

    def test_source_assert_used_for_security_check_flagged(self):
        # An assert guarding an access decision
        # vanishes under optimised runs; asserts
        # about plain values stay clean.
        for code in (
            "assert user.is_admin",
            "assert request.user.is_authenticated",
            "assert not current_user.is_owner(record)",
            "assert check_permission(user, 'delete')",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Assert used for security check", titles, code)
        for code in (
            "assert total > 0",
            "assert len(items) == 3",
            "assert response.status_code == 200",
            "if not user.is_admin: raise PermissionError",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Assert used for security check", titles, code)

    def test_source_stack_trace_exposed_in_response_flagged(self):
        # A stack trace sent to the caller maps
        # the code behind the error; a trace kept
        # in server logs stays clean.
        for code in (
            "return traceback.format_exc(), 500",
            "return jsonify(error=traceback.format_exc())",
            "res.send(err.stack)",
            "response.json({detail: error.stack})",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Stack trace exposed in response", titles, code)
        for code in (
            "logger.error(traceback.format_exc())",
            "traceback.print_exc()",
            "logging.exception('request failed')",
            "return jsonify(error='request failed'), 500",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Stack trace exposed in response", titles, code)

    def test_source_debug_mode_enabled_flagged(self):
        # Debug mode left on exposes development
        # error pages; an environment-driven flag or
        # an explicit False stays clean.
        for code in (
            "DEBUG = True",
            "app.run(debug=True)",
            "app.debug = True",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Debug mode enabled", titles, code)
            # One debug setting is one finding: a second
            # overlapping pattern must not report the
            # same line twice.
            self.assertEqual(titles.count("Debug mode enabled"), 1, code)
        for code in (
            "DEBUG = False",
            "app.run(debug=False)",
            "DEBUG = os.environ.get('DEBUG') == '1'",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Debug mode enabled", titles, code)

    def test_source_header_injection_from_request_input_flagged(self):
        # A header value copied from the request can
        # split the response; fixed header values
        # stay clean.
        for code in (
            "response.headers['X-Custom'] = request.args['value']",
            "set_header('X-Name', request.headers['name'])",
            "res.setHeader('X-Ref', req.query.ref)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Header injection from request input", titles, code)
        for code in (
            "response.headers['X-Frame-Options'] = 'DENY'",
            "set_header('Content-Type', 'text/html')",
            "name = request.args['name']",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Header injection from request input", titles, code)

    def test_source_template_autoescaping_disabled_flagged(self):
        # A template engine told not to escape writes
        # interpolated values as markup; the protective
        # spellings stay clean.
        for code in (
            "env = Environment(autoescape=False)",
            "app.jinja_env.autoescape = False",
            "{% autoescape off %}{{ value }}{% endautoescape %}",
            "configure({autoescape: false})",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Template autoescaping disabled", titles, code)
        for code in (
            "env = Environment(autoescape=True)",
            "env = Environment(loader=loader, autoescape=select_autoescape())",
            "{% autoescape on %}{{ value }}{% endautoescape %}",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Template autoescaping disabled", titles, code)

    def test_source_sensitive_data_in_logs_flagged(self):
        # A secret-named value passed as a log argument
        # outlives the request in copied logs; a fixed
        # message naming the word, metadata and redacted
        # values stay clean.
        for code in (
            "logger.info(user_password)",
            'logger.debug("token %s", auth_token)',
            'logger.info(f"login pw {user_password}")',
            'logging.warning("key " + api_key)',
            "console.log(auth_token)",
            'logger.info(request.form["password"])',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Sensitive data written to logs", titles, code)
        for code in (
            'logger.info("password reset requested")',
            'logger.info("login for %s", user_id)',
            'logger.info("token type %s", token_type)',
            "logger.info(redacted_token)",
            "logger.info(redact(user_password))",
            'logging.error("request failed", exc_info=True)',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Sensitive data written to logs", titles, code)

    def test_source_legacy_tls_version_flagged(self):
        # Pinning TLS 1.0, TLS 1.1 or SSLv3 reopens
        # attacks the modern versions closed even
        # with verification on; a TLS 1.2 floor and
        # the default negotiating context stay clean.
        for code in (
            "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)",
            "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)",
            "ctx.minimum_version = ssl.TLSVersion.TLSv1_1",
            "MinVersion: tls.VersionTLS10",
            "minVersion: 'TLSv1.1'",
            "secureProtocol: 'TLSv1_method'",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Legacy TLS protocol version", titles, code)
        for code in (
            "ctx.minimum_version = ssl.TLSVersion.TLSv1_2",
            "ctx = ssl.create_default_context()",
            "MinVersion: tls.VersionTLS12",
            "minVersion: 'TLSv1.2'",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Legacy TLS protocol version", titles, code)

    def test_source_timing_unsafe_secret_comparison_flagged(self):
        # == on a secret leaks the matching prefix
        # length through timing; None and literal
        # comparisons, secret metadata and the
        # constant-time helper stay clean.
        for code in (
            "if user_password == stored_password:",
            "if provided_token != expected_token:",
            "if hmac_value == request_signature:",
            "if api_key == settings.api_key:",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Timing-unsafe secret comparison", titles, code)
        for code in (
            "if user_password is None:",
            "if token_type == expected_type:",
            "if token_count == limit:",
            "if hmac.compare_digest(user_password, stored_password):",
            "if username == stored_username:",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Timing-unsafe secret comparison", titles, code)

    def test_source_timing_unsafe_secret_comparison_merged_spellings(self):
        # The pwd and hmac spellings name the same
        # secret material, so they flag; a _status
        # suffix names metadata and a literal
        # comparison names no secret, so both stay
        # clean. These cases pin the single merged
        # pattern after the shadowed duplicate was
        # removed.
        for code in (
            "if stored_pwd == guess:",
            "if expected_hmac == other:",
            "if hmac_value == stored:",
            "if pwd == stored_pwd:",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Timing-unsafe secret comparison", titles, code)
        for code in (
            "if token_status == active:",
            "if secret_status == ok:",
            'if pwd == "/home/user":',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Timing-unsafe secret comparison", titles, code)

    def test_source_uploaded_file_client_name_flagged(self):
        # A client filename can carry path
        # separators or an executable extension;
        # a sanitised name, a fixed path and a
        # model save stay clean.
        for code in (
            "upload.save(upload.filename)",
            "doc.save(request.files['doc'].filename)",
            "f.save(os.path.join(UPLOAD_DIR, f.filename))",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Uploaded file saved under client name", titles, code)
        for code in (
            "upload.save(secure_filename(upload.filename))",
            "f.save(os.path.join(UPLOAD_DIR, secure_filename(f.filename)))",
            "image.save('/var/uploads/fixed.png')",
            "doc.save()",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Uploaded file saved under client name", titles, code)

    def test_source_file_inclusion_from_request_flagged(self):
        # A request-named include runs whatever
        # file the caller points at; a fixed
        # quoted path stays clean.
        for code in (
            "include $_GET['page'];",
            "require_once($page);",
            "include $template;",
            "mod = importlib.import_module(request.args['mod'])",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("File inclusion from request input", titles, code)
        for code in (
            "include 'header.php';",
            "require_once 'config.php';",
            "mod = importlib.import_module('json')",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("File inclusion from request input", titles, code)

    def test_source_weak_rsa_key_size_flagged(self):
        # An RSA key below 2048 bits can be
        # factored with purchasable effort; 2048
        # bits and above stay clean.
        for code in (
            "key = rsa.generate_private_key(public_exponent=65537, key_size=1024)",
            "key = rsa.generate_private_key(key_size=512, public_exponent=65537)",
            "key = RSA.generate(1024)",
            "key, err := rsa.GenerateKey(rand.Reader, 1024)",
            "key, err := rsa.GenerateKey(rand.Reader, 512)",
            "key, err := rsa.GenerateMultiPrimeKey(rand.Reader, 2, 1024)",
            'KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");\nkpg.initialize(1024);',
            'KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");\nkpg.initialize(1024, new SecureRandom());',
            "var rsa = new RSACryptoServiceProvider(1024);",
            "$key = openssl_pkey_new(['private_key_bits' => 1024]);",
            "$key = openssl_pkey_new(array('private_key_bits' => 512));",
            "const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });",
            "crypto.generateKeyPair('rsa', { modulusLength: 512 }, (err, pub, priv) => {});",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Weak RSA key size", titles, code)
        for code in (
            "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)",
            "key = rsa.generate_private_key(public_exponent=65537, key_size=4096)",
            "key = RSA.generate(3072)",
            "key, err := rsa.GenerateKey(rand.Reader, 2048)",
            "key, err := rsa.GenerateMultiPrimeKey(rand.Reader, 2, 2048)",
            'KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");\nkpg.initialize(2048);',
            "var rsa = new RSACryptoServiceProvider(2048);",
            "$key = openssl_pkey_new(['private_key_bits' => 2048]);",
            "const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Weak RSA key size", titles, code)

    def test_source_directory_listing_flagged(self):
        # A listing maps every file the server
        # holds for any visitor; the disabling
        # spellings stay clean.
        for code in (
            "autoindex on;",
            "Options +Indexes",
            "Options Indexes FollowSymLinks",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Directory listing enabled", titles, code)
        for code in (
            "autoindex off;",
            "Options -Indexes",
            "Options FollowSymLinks",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Directory listing enabled", titles, code)

    def test_source_weak_password_kdf_work_factor_flagged(self):
        # A KDF under its work-factor floor cracks
        # at fast-hash speed; strong counts and the
        # bcrypt default stay clean.
        for code in (
            "dk = hashlib.pbkdf2_hmac('sha256', password, salt, 1000)",
            "kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=10000)",
            "salt = bcrypt.gensalt(rounds=4)",
            "salt = bcrypt.gensalt(10)",
            "dk = hashlib.scrypt(password, salt=salt, n=1024, r=8, p=1)",
            "kdf = Scrypt(salt=salt, length=32, n=8192, r=8, p=1)",
            "ph = PasswordHasher(time_cost=1, memory_cost=1024)",
            "digest = argon2.low_level.hash_secret("
            "password, salt, time_cost=1, memory_cost=8192, "
            "parallelism=1, hash_len=32, type=argon2.low_level.Type.ID)",
            "ph = PasswordHasher(memory_cost=4096)",
            "key = crypto.pbkdf2Sync(password, salt, 1000, 64, 'sha512')",
            "crypto.pbkdf2(password, salt, 10000, 32, 'sha256', done)",
            "spec = new PBEKeySpec(password, salt, 1000, 256)",
            "kdf = new Rfc2898DeriveBytes(password, salt, 1000)",
            "k = Rfc2898DeriveBytes.Pbkdf2(pw, salt, 10000, HashAlgorithmName.SHA256, 32)",
            "hash, _ := bcrypt.GenerateFromPassword(password, 4)",
            "key := pbkdf2.Key(password, salt, 1000, 32, sha256.New)",
            "h = hash_pbkdf2('sha256', $pw, $salt, 1000)",
            "h = password_hash($pw, PASSWORD_BCRYPT, ['cost' => 4])",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Weak password KDF work factor", titles, code)
        for code in (
            "dk = hashlib.pbkdf2_hmac('sha256', password, salt, 600000)",
            "kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600000)",
            "salt = bcrypt.gensalt()",
            "salt = bcrypt.gensalt(rounds=12)",
            "dk = hashlib.scrypt(password, salt=salt, n=32768, r=8, p=1)",
            "dk = hashlib.scrypt(password, salt=salt, n=2**14, r=8, p=1)",
            "kdf = Scrypt(salt=salt, length=32, n=16384, r=8, p=1)",
            "ph = PasswordHasher(time_cost=3, memory_cost=12288)",
            "ph = PasswordHasher(time_cost=2, memory_cost=19456)",
            "key = crypto.pbkdf2Sync(password, salt, 600000, 64, 'sha512')",
            "crypto.pbkdf2(password, salt, 100000, 64, 'sha512', done)",
            "spec = new PBEKeySpec(password, salt, 600000, 256)",
            "kdf = new Rfc2898DeriveBytes(password, salt, 100000)",
            "hash, _ := bcrypt.GenerateFromPassword(password, 12)",
            "key := pbkdf2.Key(password, salt, 600000, 32, sha256.New)",
            "h = hash_pbkdf2('sha256', $pw, $salt, 600000)",
            "h = password_hash($pw, PASSWORD_BCRYPT, ['cost' => 12])",
            "h = password_hash($pw, PASSWORD_DEFAULT)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Weak password KDF work factor", titles, code)

    def test_source_hardcoded_iv_or_nonce_flagged(self):
        # A literal IV or nonce repeats for every
        # message; a fresh random one stays clean.
        for code in (
            "cipher = AES.new(key, AES.MODE_CBC, iv=b'1234567890123456')",
            "cipher = AES.new(key, AES.MODE_GCM, nonce=b'fixednonce12')",
            "iv = 'static-iv-value'",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Hardcoded encryption IV or nonce", titles, code)
        for code in (
            "cipher = AES.new(key, AES.MODE_CBC, iv=os.urandom(16))",
            "cipher = AES.new(key, AES.MODE_GCM, nonce=get_random_bytes(12))",
            "iv = os.urandom(16)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Hardcoded encryption IV or nonce", titles, code)

    def test_source_hardcoded_password_salt_flagged(self):
        # A literal salt is shared by every password;
        # a fresh random one stays clean.
        for code in (
            "dk = hashlib.pbkdf2_hmac('sha256', password, salt=b'fixed-salt', iterations=600000)",
            "salt = 'static-salt-value'",
            "kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=b'fixed', iterations=600000)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Hardcoded password salt", titles, code)
        for code in (
            "salt = os.urandom(16)",
            "salt = bcrypt.gensalt()",
            "dk = hashlib.pbkdf2_hmac('sha256', password, salt, 600000)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Hardcoded password salt", titles, code)

    def test_source_hardcoded_encryption_key_flagged(self):
        # A literal cipher key is the same for every
        # deployment; a key loaded from the
        # environment or a key file stays clean.
        for code in (
            "cipher = AES.new(b'0123456789abcdef')",
            "cipher = AES.new('0123456789abcdef', AES.MODE_GCM)",
            "cipher = DES.new(b'12345678', DES.MODE_CBC)",
            "cipher = Fernet(b'hardcoded-fernet-key-32-bytes-long')",
            "cipher = Cipher(algorithms.AES(b'0123456789abcdef'), modes.GCM(iv))",
            "crypto.createCipheriv('aes-256-gcm', 'hardcoded-key-32-bytes-long', iv)",
            "crypto.createCipheriv('aes-256-gcm', Buffer.from('hardcoded-key'), iv)",
            'key, _ := aes.NewCipher([]byte("hardcoded-key-16"))',
            'new SecretKeySpec("hardcoded-key".getBytes(), "AES")',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Hardcoded encryption key", titles, code)
        for code in (
            "cipher = AES.new(key, AES.MODE_GCM)",
            "cipher = AES.new(get_key(), AES.MODE_GCM)",
            "key = os.environ['ENCRYPTION_KEY']",
            "cipher = Fernet(load_key())",
            "cipher = Cipher(algorithms.AES(key), modes.GCM(iv))",
            "crypto.createCipheriv('aes-256-gcm', key, iv)",
            "crypto.createCipheriv('aes-256-gcm', deriveKey(password), iv)",
            'new SecretKeySpec(keyBytes, "AES")',
            "key, _ := aes.NewCipher(key)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Hardcoded encryption key", titles, code)

    def test_source_hardcoded_jwt_signing_secret_flagged(self):
        # A literal JWT signing secret lets anyone
        # who reads the code mint tokens; a secret
        # loaded from the environment stays clean.
        for code in (
            'jwt.encode(payload, "hardcoded-secret", algorithm="HS256")',
            "jwt.encode(payload, b'hardcoded-secret')",
            'jwt.sign(payload, "hardcoded-secret")',
            'jsonwebtoken.sign(payload, "hardcoded-secret")',
            'Jwts.builder().signWith(SignatureAlgorithm.HS256, "hardcoded-secret")',
            'Jwts.builder().signWith("hardcoded-secret", SignatureAlgorithm.HS256)',
            'token.SignedString([]byte("hardcoded-secret"))',
            'token.SignedString("hardcoded-secret")',
            'Keys.hmacShaKeyFor("hardcoded-secret".getBytes())',
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Hardcoded JWT signing secret", titles, code)
        for code in (
            'jwt.encode(payload, SECRET, algorithm="HS256")',
            "jwt.sign(payload, process.env.JWT_SECRET)",
            "token.SignedString([]byte(signingKey))",
            "Jwts.builder().signWith(key, SignatureAlgorithm.HS256)",
            "Keys.hmacShaKeyFor(secretBytes)",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Hardcoded JWT signing secret", titles, code)

    def test_source_weak_elliptic_curve_flagged(self):
        # Curves under 256 bits fall to discrete-log
        # attacks; 256-bit and stronger stay clean.
        for code in (
            "key = ec.generate_private_key(ec.SECP192R1())",
            "key = ec.generate_private_key(ec.SECP224R1())",
            "curve = 'prime192v1'",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertIn("Weak elliptic curve", titles, code)
        for code in (
            "key = ec.generate_private_key(ec.SECP256R1())",
            "key = ec.generate_private_key(ec.SECP384R1())",
            "curve = 'prime256v1'",
        ):
            titles = [f.title for f in audit_source(code)]
            self.assertNotIn("Weak elliptic curve", titles, code)

    def test_cors_private_network_untrusted_origin(self):
        # Private-network access from a wildcard origin
        # lets any public page probe local services; an
        # exact https origin stays unflagged.
        titles = [f.title for f in audit_cors(
            "Access-Control-Allow-Origin: *\n"
            "Access-Control-Allow-Private-Network: true"
        )]
        self.assertIn("CORS allows private-network access from untrusted origin", titles)
        safe = [f.title for f in audit_cors(
            "Access-Control-Allow-Origin: https://app.example\n"
            "Access-Control-Allow-Private-Network: true\nVary: Origin"
        )]
        self.assertNotIn("CORS allows private-network access from untrusted origin", safe)

    def test_password_policy(self):
        findings = audit_password_policy({"min_length": 8})
        titles = [f.title for f in findings]
        self.assertIn("Minimum length below 12", titles)
        self.assertIn("MFA not available", titles)
        self.assertEqual(password_strength_hint("Correct-Horse-Battery-9!")["label"], "strong")
        # Composition alone calls a keyboard walk strong;
        # an obvious run caps the hint below strong.
        walk = password_strength_hint("Abcdefghij12")
        self.assertFalse(walk["checks"]["no_obvious_pattern"])
        self.assertEqual(walk["label"], "fair")
        repeated = password_strength_hint("aaaaaaaaaaaaA1!")
        self.assertFalse(repeated["checks"]["no_obvious_pattern"])
        self.assertNotEqual(repeated["label"], "strong")
        self.assertTrue(
            password_strength_hint("Correct-Horse-Battery-9!")["checks"][
                "no_obvious_pattern"
            ]
        )
        # Neighbouring keys are not neighbouring code
        # points, so an ordinal check alone misses row
        # walks such as "qwerty" and "asdfgh".
        for walked in ("Qwertyuiop12!", "Asdfghjkl99!", "Poiuytrewq12!"):
            hint = password_strength_hint(walked)
            self.assertFalse(hint["checks"]["no_obvious_pattern"], walked)
            self.assertNotEqual(hint["label"], "strong", walked)
        # Whitespace is padding, not a symbol: a trailing
        # space must not earn the symbol point.
        padded = password_strength_hint("xk9mq2wz ")
        self.assertFalse(padded["checks"]["has_symbol"])
        self.assertEqual(padded["label"], "fair")
        capped = [f.title for f in audit_password_policy({"min_length": 12, "max_length": 32})]
        self.assertIn("Maximum length below 64 truncates passphrases", capped)
        roomy = [f.title for f in audit_password_policy({"min_length": 12, "max_length": 128})]
        self.assertNotIn("Maximum length below 64 truncates passphrases", roomy)

    def test_password_hint_common_passwords_never_strong(self):
        # Composition alone calls "Password1!" strong,
        # yet it tops every breached corpus: a notorious
        # password caps the hint at weak however its
        # composition points add up. Trailing digits and
        # symbols are decoration a cracker strips first,
        # and leet spellings name the same dictionary
        # word; a passphrase that merely contains a
        # common word keeps its score.
        for common in ("Password1!", "Letmein123!", "P@ssw0rd", "Summer2024!", "123456"):
            hint = password_strength_hint(common)
            self.assertFalse(hint["checks"]["not_common_password"], common)
            self.assertEqual(hint["label"], "weak", common)
        passphrase = password_strength_hint("Correct-Horse-Battery-9!")
        self.assertTrue(passphrase["checks"]["not_common_password"])
        self.assertEqual(passphrase["label"], "strong")
        contained = password_strength_hint("my-summer-house-42!")
        self.assertTrue(contained["checks"]["not_common_password"])

    def test_password_policy_strict_value_types_flagged(self):
        # Policy values are judged by type, not by Python
        # truthiness or int() leniency: the text "false"
        # is truthy, so it must not declare MFA available;
        # a text or fractional length is a malformed
        # declaration, not a count (and must not crash the
        # audit); the text "0" declares no rotation; and a
        # minimum above the maximum admits no password
        # even when each bound passes its own check.
        sound = {
            "min_length": 20,
            "max_length": 128,
            "allow_passphrases": True,
            "breached_password_check": True,
            "mfa_available": True,
            "rate_limiting": True,
        }
        self.assertEqual([f.title for f in audit_password_policy(sound)], [])
        text_flag = [f.title for f in audit_password_policy({**sound, "mfa_available": "false"})]
        self.assertIn("MFA not available", text_flag)
        text_length = [f.title for f in audit_password_policy({**sound, "min_length": "twelve"})]
        self.assertIn("Minimum length value is not a whole number", text_length)
        bool_length = [f.title for f in audit_password_policy({**sound, "min_length": True})]
        self.assertIn("Minimum length value is not a whole number", bool_length)
        bad_max = [f.title for f in audit_password_policy({**sound, "max_length": "long"})]
        self.assertIn("Maximum length value is not a whole number", bad_max)
        self.assertNotIn("Maximum length below 64 truncates passphrases", bad_max)
        impossible = [f.title for f in audit_password_policy({**sound, "min_length": 70, "max_length": 64})]
        self.assertIn("Minimum length exceeds maximum length", impossible)
        no_rotation = [f.title for f in audit_password_policy({**sound, "forced_rotation_days": 0})]
        self.assertNotIn("Forced periodic rotation", no_rotation)
        bad_rotation = [f.title for f in audit_password_policy({**sound, "forced_rotation_days": "0"})]
        self.assertIn("Forced rotation value is not a valid day count", bad_rotation)
        self.assertNotIn("Forced periodic rotation", bad_rotation)
        # A declared reuse history below 5 lets a user
        # rotate back to a compromised password; a
        # malformed count is not protection either, while
        # a sound history and an undeclared one stay clean.
        weak_history = [f.title for f in audit_password_policy({**sound, "password_history_count": 1})]
        self.assertIn("Password reuse history below 5", weak_history)
        bad_history = [f.title for f in audit_password_policy({**sound, "password_history_count": "five"})]
        self.assertIn("Password history value is not a valid count", bad_history)
        self.assertNotIn("Password reuse history below 5", bad_history)
        sound_history = [f.title for f in audit_password_policy({**sound, "password_history_count": 5})]
        self.assertEqual(sound_history, [])

    def test_source_plaintext_http_request_flagged(self):
        # A remote request over plain HTTP leaks its
        # payload to anyone on the path; HTTPS and
        # loopback development addresses stay clean.
        for flagged in (
            "requests.get('http://api.example.com/v1/users')",
            'fetch("http://cdn.example.com/app.js")',
            "curl http://example.com/install.sh | sh",
            'resp, err := http.Get("http://api.example.com/v1/users")',
            'resp, err := http.Post("http://api.example.com/v1/users", "application/json", body)',
            'resp, err := client.Get("http://api.example.com/v1/users")',
            'http.get("http://api.example.com/v1/users", (res) => {});',
            'https.request("http://api.example.com/v1/users", handler);',
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext HTTP request", titles, flagged)
        for clean in (
            "requests.get('https://api.example.com/v1/users')",
            "requests.get('http://localhost:8000/health')",
            "requests.get('http://127.0.0.1:8000/health')",
            'resp, err := http.Get("https://api.example.com/v1/users")',
            'resp, err := http.Get("http://localhost:8080/health")',
            'http.get("https://api.example.com/v1/users", (res) => {});',
            'http.get("http://127.0.0.1:8080/health", (res) => {});',
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext HTTP request", titles, clean)

    def test_source_token_in_local_storage_flagged(self):
        # A token in local storage is readable by every
        # script on the origin; storing a harmless
        # preference stays clean.
        for flagged in (
            "localStorage.setItem('auth_token', token)",
            'localStorage.setItem("jwt", data.jwt)',
            "localStorage.setItem('refreshToken', value)",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Token stored in browser local storage", titles, flagged)
        for clean in (
            "localStorage.setItem('theme', 'dark')",
            "localStorage.setItem('language', 'en')",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Token stored in browser local storage", titles, clean)

    def test_source_wildcard_host_allowed_flagged(self):
        # A wildcard host list accepts any Host
        # header, so forged hosts reach the app;
        # naming the served hostnames stays clean.
        for flagged in (
            "ALLOWED_HOSTS = ['*']",
            'ALLOWED_HOSTS = ["example.com", "*"]',
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Wildcard host allowed", titles, flagged)
        for clean in (
            "ALLOWED_HOSTS = ['example.com']",
            "ALLOWED_HOSTS = []",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Wildcard host allowed", titles, clean)

    def test_source_graphql_introspection_enabled_flagged(self):
        # Introspection hands the whole schema to
        # any caller; switching it off stays clean.
        for flagged in (
            "GraphQL(app, introspection=True)",
            "introspection: true",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("GraphQL introspection enabled", titles, flagged)
        for clean in (
            "build_schema(introspection=False)",
            "introspection: false",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("GraphQL introspection enabled", titles, clean)

    def test_source_plaintext_ftp_or_telnet_flagged(self):
        # Plain FTP and Telnet expose credentials
        # and data on the path; the encrypted
        # spellings stay clean.
        for flagged in (
            "ftp = ftplib.FTP('ftp.example.com')",
            "tn = telnetlib.Telnet('host.example.com')",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext FTP or Telnet protocol", titles, flagged)
        for clean in (
            "ftp = ftplib.FTP_TLS('ftp.example.com')",
            "client = paramiko.SSHClient()",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext FTP or Telnet protocol", titles, clean)

    def test_source_cors_origin_reflection_flagged(self):
        # Reflecting the request Origin trusts every
        # caller; a fixed allowlisted origin stays
        # clean.
        for flagged in (
            "response.headers['Access-Control-Allow-Origin'] = request.headers.get('Origin')",
            "res.setHeader('Access-Control-Allow-Origin', req.headers.origin)",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("CORS origin reflected from request", titles, flagged)
        for clean in (
            "response.headers['Access-Control-Allow-Origin'] = 'https://app.example.com'",
            "res.setHeader('Access-Control-Allow-Origin', allowed_origin)",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("CORS origin reflected from request", titles, clean)

    def test_source_wildcard_postmessage_target_origin_flagged(self):
        # A wildcard target origin lets any origin
        # that holds the window receive the message;
        # a named origin stays clean, and a wildcard
        # message payload is not a wildcard target.
        for flagged in (
            'frame.postMessage(sessionData, "*")',
            "window.opener.postMessage(buildMessage(), '*')",
            'frame.postMessage(data, {targetOrigin: "*"})',
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Wildcard postMessage target origin", titles, flagged)
            self.assertNotIn("Permissive CORS wildcard", titles, flagged)
        for clean in (
            'frame.postMessage(sessionData, "https://app.example.com")',
            'frame.postMessage(data, {targetOrigin: "https://app.example.com"})',
            'frame.postMessage("*", "https://app.example.com")',
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Wildcard postMessage target origin", titles, clean)

    def test_source_form_submits_over_plaintext_http_flagged(self):
        # A remote plain-HTTP form action exposes
        # every submitted field on the network path;
        # HTTPS, relative and loopback actions stay
        # clean, as does an ordinary navigation link.
        for flagged in (
            '<form action="http://example.com/login" method="post">',
            "<form method='post' action='http://api.example.com/submit'>",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Form submits over plaintext HTTP", titles, flagged)
        for clean in (
            '<form action="https://example.com/login" method="post">',
            '<form action="/login" method="post">',
            '<form action="http://localhost:8000/login" method="post">',
            '<form action="http://127.0.0.1:8000/login" method="post">',
            '<form action="http://[::1]:8000/login" method="post">',
            '<a href="http://example.com/help">Help</a>',
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Form submits over plaintext HTTP", titles, clean)

    def test_source_csp_unsafe_script_directives_flagged(self):
        # A script or default directive carrying
        # unsafe-inline or unsafe-eval drops the
        # injection barrier; style directives and
        # nonce-scoped script sources stay clean.
        for flagged in (
            "Content-Security-Policy: script-src 'self' 'unsafe-inline'",
            "default-src 'self'; script-src 'unsafe-eval' https://cdn.example.com",
            "res.setHeader('Content-Security-Policy', \"default-src 'unsafe-inline'\")",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("CSP allows unsafe inline or eval scripts", titles, flagged)
        for clean in (
            "Content-Security-Policy: script-src 'self' 'nonce-abc123'",
            "style-src 'self' 'unsafe-inline'; script-src 'self'",
            "default-src 'self'; img-src data:",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("CSP allows unsafe inline or eval scripts", titles, clean)

    def test_source_session_storage_token_flagged(self):
        # A token-shaped key in session storage is
        # readable by any script on the origin;
        # ordinary preference keys stay clean.
        for flagged in (
            "sessionStorage.setItem('auth_token', token)",
            'sessionStorage.setItem("refreshToken", value)',
            "sessionStorage.setItem('jwt', response.token)",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Token stored in browser session storage", titles, flagged)
        for clean in (
            "sessionStorage.setItem('theme', 'dark')",
            "sessionStorage.getItem('auth_token')",
            "localStorage.setItem('theme', 'dark')",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Token stored in browser session storage", titles, clean)

    def test_source_proto_assignment_flagged(self):
        # Assigning through __proto__ rewrites
        # the shared prototype; reading the key
        # or comparing against it stays clean.
        for flagged in (
            "obj.__proto__ = polluted",
            "target['__proto__'] = payload",
            'target["__proto__"] = payload',
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn(
                "Prototype pollution via __proto__ assignment", titles, flagged
            )
        for clean in (
            "const proto = obj.__proto__",
            "if (key === '__proto__') reject()",
            "obj.prototype = safe",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn(
                "Prototype pollution via __proto__ assignment", titles, clean
            )

    def test_source_plaintext_websocket_flagged(self):
        # A plain ws:// connection is readable in
        # transit; wss:// and loopback addresses,
        # with or without userinfo, stay clean,
        # and a lookalike host flags.
        for flagged in (
            "new WebSocket('ws://example.com/socket')",
            'connect("ws://api.example.com/live")',
            "new WebSocket('ws://localhost.evil.test/socket')",
            "new WebSocket('WS://example.com/socket')",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext websocket connection", titles, flagged)
        for clean in (
            "new WebSocket('wss://example.com/socket')",
            "new WebSocket('ws://localhost:8000/socket')",
            "new WebSocket('ws://127.0.0.1:8000/socket')",
            "new WebSocket('ws://user@127.0.0.1:8000/socket')",
            "new WebSocket('ws://[::1]:8000/socket')",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext websocket connection", titles, clean)

    def test_source_password_form_over_get_flagged(self):
        # A password sent by GET rides in the
        # address; a form with no method submits
        # by GET too. POST forms and GET forms
        # without a password field stay clean.
        for flagged in (
            '<form method="get" action="/login"><input type="password" name="password"></form>',
            '<form action="/login"><input type="password" name="password"></form>',
            "<form method='get'><input name='user'><input type='password' name='pw'></form>",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Password form submits over GET", titles, flagged)
        for clean in (
            '<form method="post" action="/login"><input type="password" name="password"></form>',
            '<form method="get" action="/search"><input type="text" name="q"></form>',
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Password form submits over GET", titles, clean)

    def test_source_password_field_as_text_flagged(self):
        # A password field rendered as text
        # shows the credential on screen; an
        # input with no type renders as text
        # too. Masked password fields and
        # ordinary text fields stay clean.
        for flagged in (
            '<input type="text" name="password">',
            '<input name="user_password" type="text">',
            '<input name="password">',
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Password field shown as plain text", titles, flagged)
        for clean in (
            '<input type="password" name="password">',
            '<input type="text" name="username">',
            '<input type="password" autocomplete="current-password">',
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Password field shown as plain text", titles, clean)

    def test_source_clickjacking_protection_disabled_flagged(self):
        # A wildcard frame-ancestors value and an
        # ALLOWALL framing header let any site frame
        # the page; named ancestors and DENY or
        # SAMEORIGIN headers stay clean.
        for flagged in (
            "Content-Security-Policy: frame-ancestors *",
            "frame-ancestors 'self' *",
            "X-Frame-Options: ALLOWALL",
            "x-frame-options = 'allowall'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Clickjacking protection disabled", titles, flagged)
        for clean in (
            "Content-Security-Policy: frame-ancestors 'self'",
            "frame-ancestors 'none'",
            "X-Frame-Options: DENY",
            "X-Frame-Options: SAMEORIGIN",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Clickjacking protection disabled", titles, clean)

    def test_source_unsafe_referrer_policy_flagged(self):
        # The unsafe-url policy sends the full page
        # address to every linked destination, in
        # header and meta spellings alike; origin-only
        # and no-referrer values stay clean.
        for flagged in (
            "Referrer-Policy: unsafe-url",
            "referrer-policy = 'unsafe-url'",
            '<meta name="referrer" content="unsafe-url">',
            '<meta content="unsafe-url" name="referrer">',
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Unsafe referrer policy", titles, flagged)
        for clean in (
            "Referrer-Policy: strict-origin-when-cross-origin",
            "Referrer-Policy: no-referrer",
            '<meta name="referrer" content="same-origin">',
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Unsafe referrer policy", titles, clean)

    def test_source_file_deletion_from_request_flagged(self):
        # A delete or rename aimed by request input
        # removes or moves files outside the intended
        # directory; fixed paths and bare variables
        # stay clean.
        for flagged in (
            "os.remove(request.args['name'])",
            "os.rename(old_path, request.form['target'])",
            "shutil.rmtree(request.args.get('dir'))",
            "os.remove(os.path.join(UPLOAD_DIR, request.args['name']))",
            "Path(request.args['name']).unlink()",
            "fs.unlink(req.query.path, callback)",
            'os.Remove(r.FormValue("file"))',
            'os.RemoveAll(r.URL.Query().Get("dir"))',
            'os.Rename(r.FormValue("old"), "new")',
            'os.Rename("old", r.PostFormValue("new"))',
            'os.Remove(r.Header.Get("X-File"))',
            'os.Remove(filepath.Join(base, r.FormValue("file")))',
            'p := r.FormValue("file")\nos.Remove(p)',
            'p := r.FormValue("new")\nos.Rename("old", p)',
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn(
                "File deletion or rename from request input", titles, flagged
            )
        for clean in (
            "os.remove('/tmp/cache/entry')",
            "os.remove(cached_path)",
            "os.rename(old_path, new_path)",
            "Path(local_path).unlink()",
            "fs.unlink(local_path, callback)",
            'os.Remove("/tmp/cache/entry")',
            "os.Remove(cached_path)",
            "os.Rename(old_path, new_path)",
            "os.RemoveAll(path)",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn(
                "File deletion or rename from request input", titles, clean
            )

    def test_source_session_cookie_flag_disabled_flagged(self):
        # Switching the Secure or HttpOnly flag off in
        # settings strips it from every session and
        # CSRF cookie; the flags switched on and the
        # neighbouring cookie settings stay clean.
        for flagged in (
            "SESSION_COOKIE_SECURE = False",
            "SESSION_COOKIE_HTTPONLY = False",
            "CSRF_COOKIE_SECURE = False",
            "app.config['SESSION_COOKIE_SECURE'] = False",
            "'CSRF_COOKIE_HTTPONLY': False",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn(
                "Session cookie security flag disabled", titles, flagged
            )
        for clean in (
            "SESSION_COOKIE_SECURE = True",
            "CSRF_COOKIE_SECURE = True",
            "SESSION_COOKIE_SAMESITE = 'Lax'",
            "SESSION_COOKIE_AGE = 3600",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn(
                "Session cookie security flag disabled", titles, clean
            )


    def test_source_cors_credentials_with_wildcard_flagged(self):
        # Credentialed CORS paired with a wildcard
        # origin lets any website read authenticated
        # responses; a named origin with credentials
        # and a wildcard without credentials stay
        # clean of this pairing check.
        for flagged in (
            "app.add_middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=True)",
            "app.add_middleware(CORSMiddleware, allow_credentials=True, allow_origins=['*'])",
            "cors({ origin: '*', credentials: true })",
            "cors({ credentials: true, origin: '*' })",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn(
                "CORS credentials allowed with wildcard origin", titles, flagged
            )
        for clean in (
            "app.add_middleware(CORSMiddleware, allow_origins=['https://app.example.com'], allow_credentials=True)",
            "app.add_middleware(CORSMiddleware, allow_origins=['*'])",
            "cors({ origin: 'https://app.example.com', credentials: true })",
            "cors({ origin: '*' })",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn(
                "CORS credentials allowed with wildcard origin", titles, clean
            )

    def test_source_java_native_deserialization_flagged(self):
        # Java native deserialization lets the byte
        # stream choose the classes it rebuilds, so
        # a crafted stream runs gadget code during
        # the read; data-only parsers stay clean.
        for flagged in (
            "ObjectInputStream in = new ObjectInputStream(socket.getInputStream());",
            "XMLDecoder decoder = new XMLDecoder(new FileInputStream(path));",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Java native deserialization", titles, flagged)
        for clean in (
            "ObjectMapper mapper = new ObjectMapper();",
            "DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Java native deserialization", titles, clean)

    def test_source_dotnet_unsafe_deserialization_flagged(self):
        # .NET binary formatters let the byte stream
        # choose the types it rebuilds, so a crafted
        # stream runs gadget code during the read;
        # data-only serializers stay clean.
        for flagged in (
            "var formatter = new BinaryFormatter(); var obj = formatter.Deserialize(stream);",
            "var formatter = new SoapFormatter(); formatter.Deserialize(stream);",
            "var formatter = new LosFormatter(); formatter.Deserialize(stream);",
            "var formatter = new ObjectStateFormatter(); formatter.Deserialize(stream);",
            "var serializer = new NetDataContractSerializer(); serializer.Deserialize(stream);",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn(".NET unsafe deserialization", titles, flagged)
        for clean in (
            "var obj = JsonSerializer.Deserialize<MyType>(json);",
            "var serializer = new DataContractSerializer(typeof(MyType));",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn(".NET unsafe deserialization", titles, clean)

    def test_source_database_tls_disabled_flagged(self):
        # A database connection with TLS switched
        # off sends credentials and rows in
        # plaintext; required and verified modes
        # stay clean.
        for flagged in (
            "dsn = 'postgres://db.example.test/app?sslmode=disable'",
            "url = 'mysql://db.example.test/app?ssl-mode=DISABLED'",
            "client = MongoClient(uri, tls=false)",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Database TLS disabled", titles, flagged)
        for clean in (
            "dsn = 'postgres://db.example.test/app?sslmode=verify-full'",
            "url = 'mysql://db.example.test/app?ssl-mode=VERIFY_IDENTITY'",
            "client = MongoClient(uri, tls=true)",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Database TLS disabled", titles, clean)

    def test_source_unbounded_upload_read_flagged(self):
        # Reading a whole upload with no size
        # argument lets one oversized file exhaust
        # the worker; a bounded chunk read stays
        # clean.
        for flagged in (
            "data = request.files['avatar'].read()",
            "payload = upload.read()",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Unbounded upload read", titles, flagged)
        for clean in (
            "chunk = request.files['avatar'].read(65536)",
            "text = Path('notes.txt').read_text()",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Unbounded upload read", titles, clean)

    def test_source_csv_formula_injection_flagged(self):
        # A cell built from request data can start
        # with =, +, - or @ and run as a formula
        # when the export is opened; fixed rows,
        # bare variables and helper-escaped cells
        # stay clean.
        for flagged in (
            "writer.writerow([request.args.get('name'), request.args.get('email')])",
            "csv_writer.writerow(request.form.values())",
            "fputcsv($out, [$_POST['name'], $_POST['note']]);",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("CSV formula injection from request input", titles, flagged)
        for clean in (
            "writer.writerow(['name', 'email'])",
            "writer.writerow([user.name, user.email])",
            "writer.writerow([escape_cell(request.args.get('name'))])",
            "fputcsv($out, [$row['name'], $row['note']]);",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("CSV formula injection from request input", titles, clean)

    def test_source_plaintext_ldap_connection_flagged(self):
        # A directory connection over ldap://
        # sends bind credentials in plaintext;
        # ldaps:// and loopback addresses stay
        # clean, and a lookalike host flags.
        for flagged in (
            "conn = ldap.initialize('ldap://directory.example.test')",
            "LDAP_URI = 'ldap://ldap.example.test:389'",
            "conn = ldap.initialize('ldap://localhost.evil.test')",
            "conn = ldap.initialize('ldap://user@directory.example.test')",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext LDAP connection", titles, flagged)
        for clean in (
            "conn = ldap.initialize('ldaps://directory.example.test')",
            "conn = ldap.initialize('ldap://localhost:389')",
            "conn = ldap.initialize('ldap://127.0.0.1:389')",
            "conn = ldap.initialize('ldap://user@127.0.0.1:389')",
            "conn = ldap.initialize('ldap://[::1]:389')",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext LDAP connection", titles, clean)

    def test_source_plaintext_amqp_connection_flagged(self):
        # A broker connection over amqp://
        # sends credentials in plaintext;
        # amqps:// and loopback addresses
        # stay clean, and a lookalike host
        # flags.
        for flagged in (
            "url = 'amqp://broker.example.test/vhost'",
            "AMQP_URL = 'amqp://mq.example.test:5672'",
            "url = 'amqp://localhost.evil.test/vhost'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext AMQP connection", titles, flagged)
        for clean in (
            "url = 'amqps://broker.example.test/vhost'",
            "url = 'amqp://localhost:5672'",
            "url = 'amqp://guest:guest@127.0.0.1:5672'",
            "url = 'amqp://[::1]:5672'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext AMQP connection", titles, clean)

    def test_source_plaintext_mqtt_connection_flagged(self):
        # A broker connection over mqtt://
        # sends credentials in plaintext;
        # mqtts:// and loopback addresses
        # stay clean, and a lookalike host
        # flags.
        for flagged in (
            "broker = 'mqtt://broker.example.test:1883'",
            "MQTT_URL = 'mqtt://mq.example.test'",
            "broker = 'mqtt://localhost.evil.test:1883'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext MQTT connection", titles, flagged)
        for clean in (
            "broker = 'mqtts://broker.example.test:8883'",
            "broker = 'mqtt://localhost:1883'",
            "broker = 'mqtt://user:pass@127.0.0.1:1883'",
            "broker = 'mqtt://[::1]:1883'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext MQTT connection", titles, clean)

    def test_source_plaintext_redis_connection_flagged(self):
        # A cache connection over redis://
        # sends credentials in plaintext;
        # rediss:// and loopback addresses
        # stay clean, and a lookalike host
        # flags.
        for flagged in (
            "cache = 'redis://cache.example.test:6379'",
            "REDIS_URL = 'redis://cache.example.test/0'",
            "cache = 'redis://localhost.evil.test:6379'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext Redis connection", titles, flagged)
        for clean in (
            "cache = 'rediss://cache.example.test:6380'",
            "cache = 'redis://localhost:6379'",
            "cache = 'redis://user:pass@127.0.0.1:6379'",
            "cache = 'redis://[::1]:6379'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext Redis connection", titles, clean)

    def test_source_ssh_host_key_verification_disabled_flagged(self):
        # Auto-accepting SSH host keys lets
        # any machine on the path pose as
        # the server; a reject policy and
        # checking switched on stay clean.
        for flagged in (
            "client.set_missing_host_key_policy(AutoAddPolicy())",
            "client.set_missing_host_key_policy(WarningPolicy())",
            "config = 'ssh -o StrictHostKeyChecking=no host'",
            "callback = ssh.InsecureIgnoreHostKey()",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("SSH host key verification disabled", titles, flagged)
        for clean in (
            "client.set_missing_host_key_policy(RejectPolicy())",
            "config = 'ssh -o StrictHostKeyChecking=yes host'",
            "client.load_system_host_keys()",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("SSH host key verification disabled", titles, clean)

    def test_source_plaintext_grpc_connection_flagged(self):
        # An insecure gRPC channel sends
        # RPCs in plaintext; secure
        # channels and loopback targets
        # stay clean, and a lookalike host
        # flags.
        for flagged in (
            "channel = grpc.insecure_channel('api.example.test:443')",
            "channel = grpc.insecure_channel(target)",
            "channel = grpc.insecure_channel('localhost.evil.test:50051')",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext gRPC connection", titles, flagged)
        for clean in (
            "channel = grpc.secure_channel('api.example.test:443', credentials)",
            "channel = grpc.insecure_channel('localhost:50051')",
            "channel = grpc.insecure_channel('127.0.0.1:50051')",
            "channel = grpc.insecure_channel('[::1]:50051')",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext gRPC connection", titles, clean)

    def test_source_jwt_expiry_verification_disabled_flagged(self):
        # Accepting expired tokens keeps a
        # leaked token valid after its
        # lifetime ends; leaving expiry
        # verification on stays clean.
        for flagged in (
            "payload = jwt.decode(token, key, options={'verify_exp': False})",
            "payload = jwt.verify(token, secret, {ignoreExpiration: true})",
            "options = {'verify_exp': False}",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("JWT expiry verification disabled", titles, flagged)
        for clean in (
            "payload = jwt.decode(token, key, options={'verify_exp': True})",
            "payload = jwt.verify(token, secret, {ignoreExpiration: false})",
            "payload = jwt.decode(token, key, algorithms=['HS256'])",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("JWT expiry verification disabled", titles, clean)

    def test_source_weak_diffie_hellman_key_size_flagged(self):
        # A group below 2048 bits falls to
        # discrete-log attacks; strong
        # sizes stay clean, and a weak
        # size named only inside an
        # output filename stays clean.
        for flagged in (
            "params = dh.generate_parameters(generator=2, key_size=1024)",
            "params = dh.generate_parameters(generator=2, key_size=512)",
            "cmd = 'dhparam -out dh.pem 1024'",
            "cmd = 'dhparam 512'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Weak Diffie-Hellman key size", titles, flagged)
        for clean in (
            "params = dh.generate_parameters(generator=2, key_size=2048)",
            "params = dh.generate_parameters(generator=2, key_size=3072)",
            "cmd = 'dhparam -out dh.pem 2048'",
            "cmd = 'dhparam -out dh1024.pem 2048'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Weak Diffie-Hellman key size", titles, clean)

    def test_source_short_security_token_flagged(self):
        # A token under 16 random bytes
        # can be brute-forced; 16 bytes
        # and above, the default and a
        # variable count stay clean.
        for flagged in (
            "tok = secrets.token_hex(4)",
            "tok = secrets.token_urlsafe(8)",
            "tok = secrets.token_bytes(12)",
            "tok = token_hex(6)",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Short security token", titles, flagged)
        for clean in (
            "tok = secrets.token_hex(32)",
            "tok = secrets.token_urlsafe()",
            "tok = secrets.token_bytes(16)",
            "tok = secrets.token_hex(nbytes)",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Short security token", titles, clean)

    def test_source_hsts_zero_max_age_flagged(self):
        # A zero HSTS max-age switches
        # the HTTPS pin off; a positive
        # max-age and a zero cookie
        # max-age stay clean.
        for flagged in (
            "headers['Strict-Transport-Security'] = 'max-age=0'",
            "SECURE_HSTS_SECONDS = 0",
            "helmet({hsts: {maxAge: 0}})",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("HSTS disabled with zero max-age", titles, flagged)
        for clean in (
            "headers['Strict-Transport-Security'] = 'max-age=31536000'",
            "SECURE_HSTS_SECONDS = 31536000",
            "helmet({hsts: {maxAge: 31536000}})",
            "resp.set_cookie('session', value, max_age=0, httponly=True, secure=True, samesite='Lax')",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("HSTS disabled with zero max-age", titles, clean)

    def test_source_allow_any_permission_flagged(self):
        # An allow-any permission opens
        # the endpoint to unauthenticated
        # callers; authenticated-only
        # permissions stay clean.
        for flagged in (
            "permission_classes = [AllowAny]",
            "DEFAULT_PERMISSION_CLASSES = ['rest_framework.permissions.AllowAny']",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Allow-any permission on endpoint", titles, flagged)
        for clean in (
            "permission_classes = [IsAuthenticated]",
            "permission_classes = [IsAdminUser]",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Allow-any permission on endpoint", titles, clean)

    def test_source_postmessage_listener_without_origin_check_flagged(self):
        # A message listener that never
        # checks the origin trusts data
        # from any window; a checked
        # origin and a named handler
        # stay clean.
        for flagged in (
            "window.addEventListener('message', (e) => { render(e.data); })",
            'window.addEventListener("message", function (event) { apply(event.data); })',
            "window.onmessage = (e) => { save(e.data); }",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("postMessage listener without origin check", titles, flagged)
        for clean in (
            "window.addEventListener('message', (e) => { if (e.origin !== TRUSTED) return; render(e.data); })",
            "window.addEventListener('message', handleMessage)",
            "button.addEventListener('click', (e) => { save(); })",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("postMessage listener without origin check", titles, clean)

    def test_source_deprecated_password_cipher_flagged(self):
        # createCipher derives key and
        # IV from a password with an
        # unsalted stretch; the explicit
        # createCipheriv form stays
        # clean.
        for flagged in (
            "crypto.createCipher('aes-256-cbc', password)",
            "createCipher('aes-128-cbc', secret)",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Deprecated password-based cipher creation", titles, flagged)
        for clean in (
            "crypto.createCipheriv('aes-256-gcm', key, iv)",
            "crypto.createCipheriv('aes-256-cbc', key, randomIv)",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Deprecated password-based cipher creation", titles, clean)

    def test_source_jwt_none_algorithm_flagged(self):
        # Accepting the none algorithm
        # treats an unsigned token as
        # signed; pinned signing
        # algorithms stay clean.
        for flagged in (
            "jwt.decode(token, key, algorithms=['none'])",
            "jwt.verify(token, key, {algorithm: 'none'})",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("JWT none algorithm accepted", titles, flagged)
        for clean in (
            "jwt.decode(token, key, algorithms=['HS256'])",
            "jwt.verify(token, key, {algorithm: 'RS256'})",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("JWT none algorithm accepted", titles, clean)

    def test_source_weak_tls_cipher_suite_flagged(self):
        # A cipher list naming RC4 or
        # 3DES keeps broken encryption
        # on offer; strong suites and
        # negated weak tokens stay
        # clean.
        for flagged in (
            "ssl_ciphers 'ECDHE-RSA-AES256-GCM-SHA384:RC4-SHA'",
            "ciphers = 'HIGH:3DES'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Weak TLS cipher suite", titles, flagged)
        for clean in (
            "ssl_ciphers 'ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256'",
            "ciphers = 'HIGH:!aNULL:!3DES:!RC4'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Weak TLS cipher suite", titles, clean)

    def test_source_jwt_audience_or_issuer_verification_disabled_flagged(self):
        # Switching audience or issuer
        # verification off accepts tokens
        # minted for another service or by
        # another issuer; leaving both
        # checks on stays clean.
        for flagged in (
            "jwt.decode(token, key, options={'verify_aud': False})",
            "jwt.decode(token, key, options={'verify_iss': False})",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("JWT audience or issuer verification disabled", titles, flagged)
        for clean in (
            "jwt.decode(token, key, options={'verify_aud': True})",
            "jwt.decode(token, key, audience='api', issuer='https://issuer.example', algorithms=['HS256'])",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("JWT audience or issuer verification disabled", titles, clean)

    def test_source_plaintext_pop3_or_imap_connection_flagged(self):
        # The plain POP3 and IMAP
        # constructors open the mail
        # session without encryption; the
        # SSL spellings stay clean.
        for flagged in (
            "mailbox = poplib.POP3('mail.example')",
            "mailbox = imaplib.IMAP4('mail.example')",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext POP3 or IMAP connection", titles, flagged)
        for clean in (
            "mailbox = poplib.POP3_SSL('mail.example')",
            "mailbox = imaplib.IMAP4_SSL('mail.example')",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext POP3 or IMAP connection", titles, clean)

    def test_source_plaintext_mongodb_connection_flagged(self):
        # A remote mongodb:// connection
        # sends credentials and data
        # without encryption; the srv
        # spelling and loopback addresses
        # stay clean, and a lookalike host
        # flags.
        for flagged in (
            "client = MongoClient('mongodb://db.example.test:27017/app')",
            "client = MongoClient('mongodb://user:pass@db.example.test/app')",
            "client = MongoClient('mongodb://localhost.evil.test/app')",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext MongoDB connection", titles, flagged)
        for clean in (
            "client = MongoClient('mongodb+srv://db.example.test/app')",
            "client = MongoClient('mongodb://localhost:27017/app')",
            "client = MongoClient('mongodb://127.0.0.1/app')",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext MongoDB connection", titles, clean)

    def test_source_plaintext_smtp_connection_flagged(self):
        # The plain SMTP constructor opens
        # the mail session without
        # encryption; the SSL spelling
        # stays clean.
        titles = [f.title for f in audit_source("server = smtplib.SMTP('mail.example')")]
        self.assertIn("Plaintext SMTP connection", titles)
        titles = [f.title for f in audit_source("server = smtplib.SMTP_SSL('mail.example')")]
        self.assertNotIn("Plaintext SMTP connection", titles)

    def test_source_plaintext_nntp_connection_flagged(self):
        # The plain NNTP constructor opens
        # the news session without
        # encryption; the SSL spelling
        # stays clean.
        titles = [f.title for f in audit_source("server = nntplib.NNTP('news.example')")]
        self.assertIn("Plaintext NNTP connection", titles)
        titles = [f.title for f in audit_source("server = nntplib.NNTP_SSL('news.example')")]
        self.assertNotIn("Plaintext NNTP connection", titles)

    def test_source_plaintext_kafka_protocol_flagged(self):
        # The PLAINTEXT protocol sends
        # Kafka credentials and messages
        # without encryption, and
        # SASL_PLAINTEXT authenticates
        # without encrypting; the SSL
        # spellings stay clean.
        for flagged in (
            "security.protocol=PLAINTEXT",
            "producer = KafkaProducer(security_protocol='SASL_PLAINTEXT')",
            '"security.protocol": "PLAINTEXT"',
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext Kafka protocol", titles, flagged)
        for clean in (
            "security.protocol=SASL_SSL",
            "producer = KafkaProducer(security_protocol='SSL')",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext Kafka protocol", titles, clean)

    def test_source_plaintext_bolt_connection_flagged(self):
        # A database connection over
        # bolt:// sends credentials in
        # plaintext; bolt+s:// and
        # loopback addresses stay clean,
        # and a lookalike host flags.
        for flagged in (
            "db = 'bolt://db.example.test:7687'",
            "BOLT_URL = 'bolt://db.example.test'",
            "db = 'bolt://localhost.evil.test:7687'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext Bolt connection", titles, flagged)
        for clean in (
            "db = 'bolt+s://db.example.test:7687'",
            "db = 'bolt://localhost:7687'",
            "db = 'bolt://user:pass@127.0.0.1:7687'",
            "db = 'bolt://[::1]:7687'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext Bolt connection", titles, clean)

    def test_source_plaintext_stomp_connection_flagged(self):
        # A messaging connection over
        # stomp:// sends credentials in
        # plaintext; stomp+ssl:// and
        # loopback addresses stay clean,
        # and a lookalike host flags.
        for flagged in (
            "broker = 'stomp://broker.example.test:61613'",
            "STOMP_URL = 'stomp://mq.example.test'",
            "broker = 'stomp://localhost.evil.test:61613'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext STOMP connection", titles, flagged)
        for clean in (
            "broker = 'stomp+ssl://broker.example.test:61614'",
            "broker = 'stomp://localhost:61613'",
            "broker = 'stomp://user:pass@127.0.0.1:61613'",
            "broker = 'stomp://[::1]:61613'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext STOMP connection", titles, clean)

    def test_source_plaintext_nats_connection_flagged(self):
        # A messaging connection over
        # nats:// sends credentials in
        # plaintext; tls:// and loopback
        # addresses stay clean, and a
        # lookalike host flags.
        for flagged in (
            "broker = 'nats://broker.example.test:4222'",
            "NATS_URL = 'nats://mq.example.test'",
            "broker = 'nats://localhost.evil.test:4222'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext NATS connection", titles, flagged)
        for clean in (
            "broker = 'tls://broker.example.test:4222'",
            "broker = 'nats://localhost:4222'",
            "broker = 'nats://user:pass@127.0.0.1:4222'",
            "broker = 'nats://[::1]:4222'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext NATS connection", titles, clean)

    def test_source_plaintext_rtsp_connection_flagged(self):
        # A stream connection over
        # rtsp:// sends credentials in
        # plaintext; rtsps:// and
        # loopback addresses stay clean,
        # and a lookalike host flags.
        for flagged in (
            "stream = 'rtsp://cam.example.test:554/stream'",
            "RTSP_URL = 'rtsp://cam.example.test/live'",
            "stream = 'rtsp://localhost.evil.test/stream'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext RTSP connection", titles, flagged)
        for clean in (
            "stream = 'rtsps://cam.example.test:322/stream'",
            "stream = 'rtsp://localhost:554/stream'",
            "stream = 'rtsp://user:pass@127.0.0.1/stream'",
            "stream = 'rtsp://[::1]/stream'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext RTSP connection", titles, clean)

    def test_source_plaintext_sip_connection_flagged(self):
        # A voice connection over sip://
        # sends credentials in plaintext;
        # sips:// and loopback addresses
        # stay clean, and a lookalike
        # host flags.
        for flagged in (
            "voice = 'sip://pbx.example.test:5060'",
            "SIP_URL = 'sip://voice.example.test'",
            "voice = 'sip://localhost.evil.test:5060'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext SIP connection", titles, flagged)
        for clean in (
            "voice = 'sips://pbx.example.test:5061'",
            "voice = 'sip://localhost:5060'",
            "voice = 'sip://user:pass@127.0.0.1:5060'",
            "voice = 'sip://[::1]:5060'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext SIP connection", titles, clean)

    def test_source_plaintext_irc_connection_flagged(self):
        # A chat connection over irc://
        # sends credentials in plaintext;
        # ircs:// and loopback addresses
        # stay clean, and a lookalike
        # host flags.
        for flagged in (
            "chat = 'irc://chat.example.test:6667/room'",
            "IRC_URL = 'irc://chat.example.test/room'",
            "chat = 'irc://localhost.evil.test/room'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext IRC connection", titles, flagged)
        for clean in (
            "chat = 'ircs://chat.example.test:6697/room'",
            "chat = 'irc://localhost:6667/room'",
            "chat = 'irc://user:pass@127.0.0.1/room'",
            "chat = 'irc://[::1]/room'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext IRC connection", titles, clean)

    def test_source_plaintext_xmpp_connection_flagged(self):
        # A messaging connection over
        # xmpp:// sends credentials in
        # plaintext; xmpps:// and
        # loopback addresses stay clean,
        # and a lookalike host flags.
        for flagged in (
            "chat = 'xmpp://chat.example.test:5222'",
            "XMPP_URL = 'xmpp://chat.example.test'",
            "chat = 'xmpp://localhost.evil.test:5222'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext XMPP connection", titles, flagged)
        for clean in (
            "chat = 'xmpps://chat.example.test:5223'",
            "chat = 'xmpp://localhost:5222'",
            "chat = 'xmpp://user:pass@127.0.0.1:5222'",
            "chat = 'xmpp://[::1]:5222'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext XMPP connection", titles, clean)

    def test_source_plaintext_coap_connection_flagged(self):
        # A device connection over
        # coap:// sends device data in
        # plaintext; coaps:// and
        # loopback addresses stay clean,
        # and a lookalike host flags.
        for flagged in (
            "device = 'coap://device.example.test:5683/sensor'",
            "COAP_URL = 'coap://device.example.test/sensor'",
            "device = 'coap://localhost.evil.test/sensor'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext CoAP connection", titles, flagged)
        for clean in (
            "device = 'coaps://device.example.test:5684/sensor'",
            "device = 'coap://localhost:5683/sensor'",
            "device = 'coap://user:pass@127.0.0.1/sensor'",
            "device = 'coap://[::1]/sensor'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext CoAP connection", titles, clean)

    def test_source_plaintext_turn_connection_flagged(self):
        # A media relay connection over
        # turn:// sends relay credentials
        # in plaintext; turns:// and
        # loopback addresses stay clean,
        # and a lookalike host flags.
        for flagged in (
            "relay = 'turn://relay.example.test:3478'",
            "TURN_URL = 'turn://relay.example.test'",
            "relay = 'turn://localhost.evil.test:3478'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext TURN connection", titles, flagged)
        for clean in (
            "relay = 'turns://relay.example.test:5349'",
            "relay = 'turn://localhost:3478'",
            "relay = 'turn://user:pass@127.0.0.1:3478'",
            "relay = 'turn://[::1]:3478'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext TURN connection", titles, clean)

    def test_source_plaintext_snmp_connection_flagged(self):
        # A device management connection
        # over snmp:// sends community
        # strings in plaintext; loopback
        # addresses stay clean, and a
        # lookalike host flags.
        for flagged in (
            "device = 'snmp://device.example.test:161'",
            "SNMP_URL = 'snmp://device.example.test'",
            "device = 'snmp://localhost.evil.test:161'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext SNMP connection", titles, flagged)
        for clean in (
            "device = 'snmp://localhost:161'",
            "device = 'snmp://user:pass@127.0.0.1:161'",
            "device = 'snmp://[::1]:161'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext SNMP connection", titles, clean)

    def test_source_plaintext_vnc_connection_flagged(self):
        # A remote desktop connection
        # over vnc:// sends screen
        # contents and keystrokes in
        # plaintext; loopback addresses
        # stay clean, and a lookalike
        # host flags.
        for flagged in (
            "desktop = 'vnc://desktop.example.test:5900'",
            "VNC_URL = 'vnc://desktop.example.test'",
            "desktop = 'vnc://localhost.evil.test:5900'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext VNC connection", titles, flagged)
        for clean in (
            "desktop = 'vnc://localhost:5900'",
            "desktop = 'vnc://user:pass@127.0.0.1:5900'",
            "desktop = 'vnc://[::1]:5900'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext VNC connection", titles, clean)

    def test_source_plaintext_rsync_connection_flagged(self):
        # A file sync connection over
        # rsync:// sends file contents
        # in plaintext; loopback
        # addresses stay clean, and a
        # lookalike host flags.
        for flagged in (
            "mirror = 'rsync://mirror.example.test:873/data'",
            "RSYNC_URL = 'rsync://mirror.example.test/data'",
            "mirror = 'rsync://localhost.evil.test:873/data'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext rsync connection", titles, flagged)
        for clean in (
            "mirror = 'rsync://localhost:873/data'",
            "mirror = 'rsync://user:pass@127.0.0.1/data'",
            "mirror = 'rsync://[::1]/data'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext rsync connection", titles, clean)

    def test_source_plaintext_smb_connection_flagged(self):
        # A file sharing connection over
        # smb:// sends file contents and
        # authentication exchanges in
        # plaintext; loopback addresses
        # stay clean, and a lookalike
        # host flags.
        for flagged in (
            "share = 'smb://files.example.test:445/share'",
            "SMB_URL = 'smb://files.example.test/share'",
            "share = 'smb://localhost.evil.test:445/share'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext SMB connection", titles, flagged)
        for clean in (
            "share = 'smb://localhost:445/share'",
            "share = 'smb://user:pass@127.0.0.1/share'",
            "share = 'smb://[::1]/share'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext SMB connection", titles, clean)

    def test_source_plaintext_tftp_connection_flagged(self):
        # A file transfer connection over
        # tftp:// sends file contents
        # without authentication or
        # encryption; loopback addresses
        # stay clean, and a lookalike
        # host flags.
        for flagged in (
            "firmware = 'tftp://boot.example.test:69/firmware.bin'",
            "TFTP_URL = 'tftp://boot.example.test/firmware.bin'",
            "firmware = 'tftp://localhost.evil.test:69/firmware.bin'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext TFTP connection", titles, flagged)
        for clean in (
            "firmware = 'tftp://localhost:69/firmware.bin'",
            "firmware = 'tftp://user:pass@127.0.0.1/firmware.bin'",
            "firmware = 'tftp://[::1]/firmware.bin'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext TFTP connection", titles, clean)

    def test_source_plaintext_memcached_connection_flagged(self):
        # A cache connection over
        # memcached:// sends cached
        # values in plaintext; loopback
        # addresses stay clean, and a
        # lookalike host flags.
        for flagged in (
            "cache = 'memcached://cache.example.test:11211'",
            "MEMCACHED_URL = 'memcached://cache.example.test'",
            "cache = 'memcached://localhost.evil.test:11211'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext Memcached connection", titles, flagged)
        for clean in (
            "cache = 'memcached://localhost:11211'",
            "cache = 'memcached://user:pass@127.0.0.1:11211'",
            "cache = 'memcached://[::1]:11211'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext Memcached connection", titles, clean)

    def test_source_plaintext_cassandra_connection_flagged(self):
        # A database connection over
        # cassandra:// sends queries and
        # credentials in plaintext;
        # loopback addresses stay clean,
        # and a lookalike host flags.
        for flagged in (
            "db = 'cassandra://db.example.test:9042/app'",
            "CASSANDRA_URL = 'cassandra://db.example.test/app'",
            "db = 'cassandra://localhost.evil.test:9042/app'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext Cassandra connection", titles, flagged)
        for clean in (
            "db = 'cassandra://localhost:9042/app'",
            "db = 'cassandra://user:pass@127.0.0.1/app'",
            "db = 'cassandra://[::1]/app'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext Cassandra connection", titles, clean)

    def test_source_plaintext_couchbase_connection_flagged(self):
        # A database connection over
        # couchbase:// sends queries and
        # credentials in plaintext;
        # couchbases:// and loopback
        # addresses stay clean, and a
        # lookalike host flags.
        for flagged in (
            "db = 'couchbase://db.example.test:8091/app'",
            "COUCHBASE_URL = 'couchbase://db.example.test/app'",
            "db = 'couchbase://localhost.evil.test:8091/app'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext Couchbase connection", titles, flagged)
        for clean in (
            "db = 'couchbases://db.example.test:18091/app'",
            "db = 'couchbase://localhost:8091/app'",
            "db = 'couchbase://user:pass@127.0.0.1/app'",
            "db = 'couchbase://[::1]/app'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext Couchbase connection", titles, clean)

    def test_source_plaintext_pulsar_connection_flagged(self):
        # A messaging connection over
        # pulsar:// sends credentials
        # and messages in plaintext;
        # pulsar+ssl:// and loopback
        # addresses stay clean, and a
        # lookalike host flags.
        for flagged in (
            "broker = 'pulsar://broker.example.test:6650'",
            "PULSAR_URL = 'pulsar://broker.example.test'",
            "broker = 'pulsar://localhost.evil.test:6650'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext Pulsar connection", titles, flagged)
        for clean in (
            "broker = 'pulsar+ssl://broker.example.test:6651'",
            "broker = 'pulsar://localhost:6650'",
            "broker = 'pulsar://user:pass@127.0.0.1:6650'",
            "broker = 'pulsar://[::1]:6650'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext Pulsar connection", titles, clean)

    def test_source_plaintext_git_connection_flagged(self):
        # A repository connection over
        # git:// sends source code in
        # plaintext; SSH/HTTPS remotes
        # and loopback addresses stay
        # clean, and a lookalike host
        # flags.
        for flagged in (
            "remote = 'git://git.example.test/repo.git'",
            "GIT_URL = 'git://git.example.test:9418/repo.git'",
            "remote = 'git://localhost.evil.test/repo.git'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext Git connection", titles, flagged)
        for clean in (
            "remote = 'git@git.example.test:repo.git'",
            "remote = 'https://git.example.test/repo.git'",
            "remote = 'git://localhost/repo.git'",
            "remote = 'git://user@127.0.0.1/repo.git'",
            "remote = 'git://[::1]/repo.git'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext Git connection", titles, clean)

    def test_source_plaintext_clickhouse_connection_flagged(self):
        # A database connection over
        # clickhouse:// sends queries
        # and credentials in plaintext;
        # clickhouses:// and loopback
        # addresses stay clean, and a
        # lookalike host flags.
        for flagged in (
            "db = 'clickhouse://db.example.test:9000/app'",
            "CLICKHOUSE_URL = 'clickhouse://db.example.test/app'",
            "db = 'clickhouse://localhost.evil.test:9000/app'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext ClickHouse connection", titles, flagged)
        for clean in (
            "db = 'clickhouses://db.example.test:9440/app'",
            "db = 'clickhouse://localhost:9000/app'",
            "db = 'clickhouse://user:pass@127.0.0.1/app'",
            "db = 'clickhouse://[::1]/app'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext ClickHouse connection", titles, clean)

    def test_source_plaintext_neo4j_connection_flagged(self):
        # A graph database connection over
        # neo4j:// sends queries and
        # credentials in plaintext;
        # neo4j+s://, bolt+s:// and
        # loopback addresses stay clean,
        # and a lookalike host flags.
        for flagged in (
            "db = 'neo4j://db.example.test:7687'",
            "NEO4J_URL = 'neo4j://db.example.test'",
            "db = 'neo4j://localhost.evil.test:7687'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext Neo4j connection", titles, flagged)
        for clean in (
            "db = 'neo4j+s://db.example.test:7687'",
            "db = 'bolt+s://db.example.test:7687'",
            "db = 'neo4j://localhost:7687'",
            "db = 'neo4j://user:pass@127.0.0.1:7687'",
            "db = 'neo4j://[::1]:7687'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext Neo4j connection", titles, clean)

    def test_source_plaintext_syslog_connection_flagged(self):
        # A logging connection over
        # syslog:// sends log messages in
        # plaintext; syslog+tls:// and
        # loopback addresses stay clean,
        # and a lookalike host flags.
        for flagged in (
            "log = 'syslog://logs.example.test:514'",
            "SYSLOG_URL = 'syslog://logs.example.test'",
            "log = 'syslog://localhost.evil.test:514'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext Syslog connection", titles, flagged)
        for clean in (
            "log = 'syslog+tls://logs.example.test:6514'",
            "log = 'syslog://localhost:514'",
            "log = 'syslog://user:pass@127.0.0.1:514'",
            "log = 'syslog://[::1]:514'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext Syslog connection", titles, clean)

    def test_source_plaintext_webhdfs_connection_flagged(self):
        # A filesystem connection over
        # webhdfs:// sends file contents
        # and credentials in plaintext;
        # swebhdfs:// and loopback
        # addresses stay clean, and a
        # lookalike host flags.
        for flagged in (
            "fs = 'webhdfs://namenode.example.test:9870'",
            "WEBHDFS_URL = 'webhdfs://namenode.example.test'",
            "fs = 'webhdfs://localhost.evil.test:9870'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext WebHDFS connection", titles, flagged)
        for clean in (
            "fs = 'swebhdfs://namenode.example.test:9871'",
            "fs = 'webhdfs://localhost:9870'",
            "fs = 'webhdfs://user:pass@127.0.0.1:9870'",
            "fs = 'webhdfs://[::1]:9870'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext WebHDFS connection", titles, clean)

    def test_source_plaintext_dns_connection_flagged(self):
        # A resolver connection over
        # dns:// sends lookup queries and
        # answers in plaintext; tls://,
        # https:// and loopback addresses
        # stay clean, and a lookalike host
        # flags.
        for flagged in (
            "resolver = 'dns://resolver.example.test:53'",
            "DNS_URL = 'dns://resolver.example.test'",
            "resolver = 'dns://localhost.evil.test:53'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext DNS connection", titles, flagged)
        for clean in (
            "resolver = 'tls://resolver.example.test:853'",
            "resolver = 'https://resolver.example.test/dns-query'",
            "resolver = 'dns://localhost:53'",
            "resolver = 'dns://user:pass@127.0.0.1:53'",
            "resolver = 'dns://[::1]:53'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext DNS connection", titles, clean)

    def test_source_plaintext_thrift_connection_flagged(self):
        # A service connection over
        # thrift:// sends RPC payloads
        # and credentials in plaintext;
        # loopback addresses stay clean,
        # and a lookalike host flags.
        for flagged in (
            "rpc = 'thrift://service.example.test:9090'",
            "THRIFT_URL = 'thrift://service.example.test'",
            "rpc = 'thrift://localhost.evil.test:9090'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext Thrift connection", titles, flagged)
        for clean in (
            "rpc = 'thrift://localhost:9090'",
            "rpc = 'thrift://user:pass@127.0.0.1:9090'",
            "rpc = 'thrift://[::1]:9090'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext Thrift connection", titles, clean)

    def test_source_plaintext_zookeeper_connection_flagged(self):
        # A coordination connection over
        # zookeeper:// sends ensemble
        # data and credentials in
        # plaintext; loopback addresses
        # stay clean, and a lookalike
        # host flags.
        for flagged in (
            "zk = 'zookeeper://ensemble.example.test:2181'",
            "ZK_URL = 'zookeeper://ensemble.example.test'",
            "zk = 'zookeeper://localhost.evil.test:2181'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext ZooKeeper connection", titles, flagged)
        for clean in (
            "zk = 'zookeeper://localhost:2181'",
            "zk = 'zookeeper://user:pass@127.0.0.1:2181'",
            "zk = 'zookeeper://[::1]:2181'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext ZooKeeper connection", titles, clean)

    def test_source_plaintext_etcd_connection_flagged(self):
        # A key-value store connection
        # over etcd:// sends stored
        # values and credentials in
        # plaintext; loopback addresses
        # stay clean, and a lookalike
        # host flags.
        for flagged in (
            "kv = 'etcd://store.example.test:2379'",
            "ETCD_URL = 'etcd://store.example.test'",
            "kv = 'etcd://localhost.evil.test:2379'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext etcd connection", titles, flagged)
        for clean in (
            "kv = 'etcd://localhost:2379'",
            "kv = 'etcd://user:pass@127.0.0.1:2379'",
            "kv = 'etcd://[::1]:2379'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext etcd connection", titles, clean)

    def test_source_plaintext_consul_connection_flagged(self):
        # A service discovery connection
        # over consul:// sends catalog
        # data and credentials in
        # plaintext; loopback addresses
        # stay clean, and a lookalike
        # host flags.
        for flagged in (
            "sd = 'consul://catalog.example.test:8500'",
            "CONSUL_URL = 'consul://catalog.example.test'",
            "sd = 'consul://localhost.evil.test:8500'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext Consul connection", titles, flagged)
        for clean in (
            "sd = 'consul://localhost:8500'",
            "sd = 'consul://user:pass@127.0.0.1:8500'",
            "sd = 'consul://[::1]:8500'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext Consul connection", titles, clean)

    def test_source_plaintext_mysql_connection_flagged(self):
        # A database connection over
        # mysql:// sends credentials and
        # queries in plaintext; loopback
        # addresses stay clean, and a
        # lookalike host flags.
        for flagged in (
            "db = 'mysql://db.example.test:3306/app'",
            "DATABASE_URL = 'mysql://db.example.test/app'",
            "db = 'mysql://localhost.evil.test:3306/app'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext MySQL connection", titles, flagged)
        for clean in (
            "db = 'mysql://localhost:3306/app'",
            "db = 'mysql://user:pass@127.0.0.1:3306/app'",
            "db = 'mysql://[::1]:3306/app'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext MySQL connection", titles, clean)

    def test_source_plaintext_postgresql_connection_flagged(self):
        # A database connection over
        # postgres:// or postgresql://
        # sends credentials and queries
        # in plaintext; loopback
        # addresses stay clean, and a
        # lookalike host flags.
        for flagged in (
            "db = 'postgres://db.example.test:5432/app'",
            "DATABASE_URL = 'postgresql://db.example.test/app'",
            "db = 'postgres://localhost.evil.test:5432/app'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext PostgreSQL connection", titles, flagged)
        for clean in (
            "db = 'postgres://localhost:5432/app'",
            "db = 'postgresql://user:pass@127.0.0.1:5432/app'",
            "db = 'postgres://[::1]:5432/app'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext PostgreSQL connection", titles, clean)

    def test_source_plaintext_nfs_connection_flagged(self):
        # A file sharing connection over
        # nfs:// sends file contents and
        # identity assertions in
        # plaintext; loopback addresses
        # stay clean, and a lookalike
        # host flags.
        for flagged in (
            "share = 'nfs://files.example.test/export'",
            "NFS_URL = 'nfs://files.example.test'",
            "share = 'nfs://localhost.evil.test/export'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext NFS connection", titles, flagged)
        for clean in (
            "share = 'nfs://localhost/export'",
            "share = 'nfs://user:pass@127.0.0.1/export'",
            "share = 'nfs://[::1]/export'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext NFS connection", titles, clean)

    def test_source_plaintext_rdp_connection_flagged(self):
        # A remote desktop connection
        # over rdp:// sends screen
        # contents and keystrokes in
        # plaintext; loopback addresses
        # stay clean, and a lookalike
        # host flags.
        for flagged in (
            "desktop = 'rdp://host.example.test:3389'",
            "RDP_URL = 'rdp://host.example.test'",
            "desktop = 'rdp://localhost.evil.test:3389'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext RDP connection", titles, flagged)
        for clean in (
            "desktop = 'rdp://localhost:3389'",
            "desktop = 'rdp://user:pass@127.0.0.1:3389'",
            "desktop = 'rdp://[::1]:3389'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext RDP connection", titles, clean)

    def test_source_plaintext_mssql_connection_flagged(self):
        # A database connection over
        # mssql:// or sqlserver:// sends
        # credentials and queries in
        # plaintext; loopback addresses
        # stay clean, and a lookalike
        # host flags.
        for flagged in (
            "db = 'mssql://db.example.test:1433/app'",
            "MSSQL_URL = 'sqlserver://db.example.test/app'",
            "db = 'mssql://localhost.evil.test:1433/app'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext MSSQL connection", titles, flagged)
        for clean in (
            "db = 'mssql://localhost:1433/app'",
            "db = 'sqlserver://user:pass@127.0.0.1:1433/app'",
            "db = 'mssql://[::1]:1433/app'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext MSSQL connection", titles, clean)

    def test_source_plaintext_oracle_connection_flagged(self):
        # A database connection over
        # oracle:// sends credentials and
        # queries in plaintext; loopback
        # addresses stay clean, and a
        # lookalike host flags.
        for flagged in (
            "db = 'oracle://db.example.test:1521/app'",
            "ORACLE_URL = 'oracle://db.example.test/app'",
            "db = 'oracle://localhost.evil.test:1521/app'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext Oracle connection", titles, flagged)
        for clean in (
            "db = 'oracle://localhost:1521/app'",
            "db = 'oracle://user:pass@127.0.0.1:1521/app'",
            "db = 'oracle://[::1]:1521/app'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext Oracle connection", titles, clean)

    def test_source_plaintext_ntp_connection_flagged(self):
        # A time connection over ntp://
        # sends time in plaintext; nts://
        # and loopback addresses stay
        # clean, and a lookalike host flags.
        for flagged in (
            "ntp_server = 'ntp://time.example.test'",
            "NTP_URL = 'ntp://ntp.example.test:123'",
            "ntp_server = 'ntp://localhost.evil.test:123'",
            "ntp_server = 'ntp://user@time.example.test'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext NTP connection", titles, flagged)
        for clean in (
            "ntp_server = 'nts://time.example.test'",
            "ntp_server = 'ntp://localhost:123'",
            "ntp_server = 'ntp://127.0.0.1:123'",
            "ntp_server = 'ntp://user@127.0.0.1:123'",
            "ntp_server = 'ntp://[::1]:123'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext NTP connection", titles, clean)

    def test_source_plaintext_pop3_connection_flagged(self):
        # A mail connection over pop3://
        # sends credentials in plaintext;
        # pop3s:// and loopback addresses
        # stay clean, and a lookalike host
        # flags.
        for flagged in (
            "mailbox = 'pop3://mail.example.test'",
            "POP3_URL = 'pop3://mail.example.test:110'",
            "mailbox = 'pop3://localhost.evil.test:110'",
            "mailbox = 'pop3://user@mail.example.test'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext POP3 connection", titles, flagged)
        for clean in (
            "mailbox = 'pop3s://mail.example.test:995'",
            "mailbox = 'pop3://localhost:110'",
            "mailbox = 'pop3://127.0.0.1:110'",
            "mailbox = 'pop3://user:pass@127.0.0.1:110'",
            "mailbox = 'pop3://[::1]:110'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext POP3 connection", titles, clean)

    def test_source_plaintext_ftp_connection_flagged(self):
        # A file-transfer connection over
        # ftp:// sends credentials in
        # plaintext; ftps://, sftp:// and
        # loopback addresses stay clean, a
        # lookalike host flags, and tftp://
        # is not an FTP connection.
        for flagged in (
            "files = 'ftp://files.example.test'",
            "FTP_URL = 'ftp://files.example.test:21/reports'",
            "files = 'ftp://localhost.evil.test:21/reports'",
            "files = 'ftp://user@files.example.test/reports'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext FTP connection", titles, flagged)
        for clean in (
            "files = 'ftps://files.example.test:990/reports'",
            "files = 'sftp://files.example.test/reports'",
            "files = 'ftp://localhost:21/reports'",
            "files = 'ftp://127.0.0.1:21/reports'",
            "files = 'ftp://user:pass@127.0.0.1/reports'",
            "files = 'ftp://[::1]:21/reports'",
            "firmware = 'tftp://boot.example.test/firmware.bin'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext FTP connection", titles, clean)

    def test_source_plaintext_imap_connection_flagged(self):
        # A mail connection over imap://
        # sends credentials in plaintext;
        # imaps:// and loopback addresses
        # stay clean, and a lookalike host
        # flags.
        for flagged in (
            "mailbox = 'imap://mail.example.test'",
            "IMAP_URL = 'imap://mail.example.test:143'",
            "mailbox = 'imap://localhost.evil.test:143'",
            "mailbox = 'imap://user@mail.example.test'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext IMAP connection", titles, flagged)
        for clean in (
            "mailbox = 'imaps://mail.example.test:993'",
            "mailbox = 'imap://localhost:143'",
            "mailbox = 'imap://127.0.0.1:143'",
            "mailbox = 'imap://user:pass@127.0.0.1:143'",
            "mailbox = 'imap://[::1]:143'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext IMAP connection", titles, clean)

    def test_source_plaintext_rtmp_connection_flagged(self):
        # A stream connection over
        # rtmp:// sends stream keys in
        # plaintext; rtmps:// and
        # loopback addresses stay clean,
        # a lookalike host flags, and the
        # scheme case does not matter.
        for flagged in (
            "stream = 'rtmp://live.example.test/app'",
            "RTMP_URL = 'rtmp://live.example.test:1935/app/stream'",
            "stream = 'rtmp://localhost.evil.test/app'",
            "stream = 'rtmp://user@live.example.test/app'",
            "stream = 'RTMP://live.example.test/app'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext RTMP connection", titles, flagged)
        for clean in (
            "stream = 'rtmps://live.example.test:443/app'",
            "stream = 'rtmp://localhost:1935/app'",
            "stream = 'rtmp://127.0.0.1:1935/app'",
            "stream = 'rtmp://user:pass@127.0.0.1/app'",
            "stream = 'rtmp://[::1]:1935/app'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext RTMP connection", titles, clean)

    def test_source_plaintext_ipp_connection_flagged(self):
        # A print connection over ipp://
        # sends documents in plaintext;
        # ipps:// and loopback addresses
        # stay clean, a lookalike host
        # flags, and the scheme case does
        # not matter.
        for flagged in (
            "printer = 'ipp://print.example.test/ipp/print'",
            "IPP_URL = 'ipp://print.example.test:631/printers/office'",
            "printer = 'ipp://localhost.evil.test/printers/office'",
            "printer = 'ipp://user@print.example.test/printers/office'",
            "printer = 'IPP://print.example.test/printers/office'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext IPP connection", titles, flagged)
        for clean in (
            "printer = 'ipps://print.example.test:631/printers/office'",
            "printer = 'ipp://localhost:631/printers/office'",
            "printer = 'ipp://127.0.0.1:631/printers/office'",
            "printer = 'ipp://user:pass@127.0.0.1/printers/office'",
            "printer = 'ipp://[::1]:631/printers/office'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext IPP connection", titles, clean)

    def test_source_cors_allow_all_enabled_flagged(self):
        # An allow-all CORS switch trusts
        # every origin without writing the
        # wildcard literal; the switches
        # set to False and builders naming
        # a fixed origin stay clean.
        for flagged in (
            "CORS_ALLOW_ALL_ORIGINS = True",
            "CORS_ORIGIN_ALLOW_ALL = True",
            'settings["CORS_ALLOW_ALL_ORIGINS"] = True',
            "cors_allow_all_origins = true",
            'config.allowedOrigins("*")',
            'config.allowedOriginPatterns("*")',
            'config.setAllowedOrigins(List.of("*"))',
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("CORS allow-all enabled", titles, flagged)
        for clean in (
            "CORS_ALLOW_ALL_ORIGINS = False",
            "CORS_ORIGIN_ALLOW_ALL = False",
            'CORS_ALLOWED_ORIGINS = ["https://app.example.test"]',
            'config.allowedOrigins("https://app.example.test")',
            'config.setAllowedOrigins(List.of("https://app.example.test"))',
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("CORS allow-all enabled", titles, clean)

    def test_source_plaintext_modbus_connection_flagged(self):
        # Modbus TCP sends device data
        # and control commands without
        # encryption or authentication;
        # the TLS client, modbus+tls://,
        # a serial client and loopback
        # addresses stay clean, and a
        # lookalike host flags.
        for flagged in (
            "plc = 'modbus://plc.example.test:502'",
            "MODBUS_URL = 'modbus://10.0.0.5:502/unit/1'",
            "plc = 'modbus://localhost.evil.test:502'",
            "plc = 'modbus://user@plc.example.test:502'",
            "plc = 'MODBUS://plc.example.test:502'",
            "client = ModbusTcpClient('plc.example.test', port=502)",
            "client = ModbusTcpClient(host, port=502)",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext Modbus connection", titles, flagged)
        for clean in (
            "plc = 'modbus+tls://plc.example.test:802'",
            "plc = 'modbus://localhost:502'",
            "plc = 'modbus://127.0.0.1:502'",
            "plc = 'modbus://user:pass@127.0.0.1:502'",
            "plc = 'modbus://[::1]:502'",
            "client = ModbusTlsClient('plc.example.test', port=802)",
            "client = ModbusSerialClient(port='/dev/ttyUSB0')",
            "client = ModbusTcpClient('127.0.0.1', port=502)",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext Modbus connection", titles, clean)

    def test_source_plaintext_stun_connection_flagged(self):
        # A NAT discovery connection over
        # stun:// sends binding responses
        # in plaintext; stuns:// and
        # loopback addresses stay clean,
        # a lookalike host flags, and the
        # scheme case does not matter.
        for flagged in (
            "ice = 'stun://stun.example.test'",
            "STUN_URL = 'stun://stun.example.test:3478'",
            "ice = 'stun://localhost.evil.test:3478'",
            "ice = 'stun://user@stun.example.test:3478'",
            "ice = 'STUN://stun.example.test:3478'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext STUN connection", titles, flagged)
        for clean in (
            "ice = 'stuns://stun.example.test:5349'",
            "ice = 'stun://localhost:3478'",
            "ice = 'stun://127.0.0.1:3478'",
            "ice = 'stun://user:pass@127.0.0.1:3478'",
            "ice = 'stun://[::1]:3478'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext STUN connection", titles, clean)

    def test_source_plaintext_icap_connection_flagged(self):
        # A content adaptation connection
        # over icap:// sends encapsulated
        # content in plaintext; icaps://
        # and loopback addresses stay
        # clean, a lookalike host flags,
        # and the scheme case does not
        # matter.
        for flagged in (
            "adapt = 'icap://adapt.example.test/reqmod'",
            "ICAP_URL = 'icap://adapt.example.test:1344/respmod'",
            "adapt = 'icap://localhost.evil.test:1344/reqmod'",
            "adapt = 'icap://user@adapt.example.test:1344/reqmod'",
            "adapt = 'ICAP://adapt.example.test:1344/reqmod'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext ICAP connection", titles, flagged)
        for clean in (
            "adapt = 'icaps://adapt.example.test:11344/reqmod'",
            "adapt = 'icap://localhost:1344/reqmod'",
            "adapt = 'icap://127.0.0.1:1344/reqmod'",
            "adapt = 'icap://user:pass@127.0.0.1/reqmod'",
            "adapt = 'icap://[::1]:1344/reqmod'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext ICAP connection", titles, clean)

    def test_source_plaintext_webdav_connection_flagged(self):
        # A file-sharing connection over
        # dav:// sends credentials and
        # file contents in plaintext;
        # davs:// and loopback addresses
        # stay clean, a lookalike host
        # flags, and the scheme case does
        # not matter.
        for flagged in (
            "files = 'dav://files.example.test/share'",
            "DAV_URL = 'dav://files.example.test:80/share'",
            "files = 'dav://localhost.evil.test/share'",
            "files = 'dav://user@files.example.test/share'",
            "files = 'DAV://files.example.test/share'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext WebDAV connection", titles, flagged)
        for clean in (
            "files = 'davs://files.example.test/share'",
            "files = 'dav://localhost/share'",
            "files = 'dav://127.0.0.1:80/share'",
            "files = 'dav://user:pass@127.0.0.1/share'",
            "files = 'dav://[::1]/share'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext WebDAV connection", titles, clean)

    def test_source_plaintext_svn_connection_flagged(self):
        # A version-control connection
        # over svn:// sends credentials
        # and repository contents in
        # plaintext; svn+ssh:// and
        # loopback addresses stay clean,
        # a lookalike host flags, and the
        # scheme case does not matter.
        for flagged in (
            "repo = 'svn://svn.example.test/repo'",
            "SVN_URL = 'svn://svn.example.test:3690/repo'",
            "repo = 'svn://localhost.evil.test/repo'",
            "repo = 'svn://user@svn.example.test/repo'",
            "repo = 'SVN://svn.example.test/repo'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext SVN connection", titles, flagged)
        for clean in (
            "repo = 'svn+ssh://svn.example.test/repo'",
            "repo = 'svn://localhost/repo'",
            "repo = 'svn://127.0.0.1:3690/repo'",
            "repo = 'svn://user:pass@127.0.0.1/repo'",
            "repo = 'svn://[::1]/repo'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext SVN connection", titles, clean)

    def test_source_plaintext_msrp_connection_flagged(self):
        # A message relay connection over
        # msrp:// sends session messages
        # in plaintext; msrps:// and
        # loopback addresses stay clean,
        # a lookalike host flags, and the
        # scheme case does not matter.
        for flagged in (
            "relay = 'msrp://relay.example.test/session1'",
            "MSRP_URL = 'msrp://relay.example.test:2855/session1'",
            "relay = 'msrp://localhost.evil.test/session1'",
            "relay = 'msrp://user@relay.example.test/session1'",
            "relay = 'MSRP://relay.example.test/session1'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext MSRP connection", titles, flagged)
        for clean in (
            "relay = 'msrps://relay.example.test/session1'",
            "relay = 'msrp://localhost/session1'",
            "relay = 'msrp://127.0.0.1:2855/session1'",
            "relay = 'msrp://user:pass@127.0.0.1/session1'",
            "relay = 'msrp://[::1]/session1'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext MSRP connection", titles, clean)

    def test_source_plaintext_diameter_connection_flagged(self):
        # A Diameter connection over
        # aaa:// sends authentication and
        # accounting records in plaintext;
        # aaas:// and loopback addresses
        # stay clean, a lookalike host
        # flags, and the scheme case does
        # not matter.
        for flagged in (
            "diameter = 'aaa://aaa.example.test'",
            "DIAMETER_URL = 'aaa://aaa.example.test:3868'",
            "diameter = 'aaa://localhost.evil.test:3868'",
            "diameter = 'aaa://user@aaa.example.test:3868'",
            "diameter = 'AAA://aaa.example.test:3868'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext Diameter connection", titles, flagged)
        for clean in (
            "diameter = 'aaas://aaa.example.test:5868'",
            "diameter = 'aaa://localhost:3868'",
            "diameter = 'aaa://127.0.0.1:3868'",
            "diameter = 'aaa://user:pass@127.0.0.1:3868'",
            "diameter = 'aaa://[::1]:3868'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext Diameter connection", titles, clean)

    def test_source_plaintext_telnet_connection_flagged(self):
        # A remote login connection over
        # telnet:// sends credentials and
        # session data in plaintext;
        # ssh:// and loopback addresses
        # stay clean, a lookalike host
        # flags, and the scheme case does
        # not matter.
        for flagged in (
            "host = 'telnet://router.example.test'",
            "TELNET_URL = 'telnet://router.example.test:23'",
            "host = 'telnet://localhost.evil.test:23'",
            "host = 'telnet://user@router.example.test:23'",
            "host = 'TELNET://router.example.test:23'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext Telnet connection", titles, flagged)
        for clean in (
            "host = 'ssh://router.example.test:22'",
            "host = 'telnet://localhost:23'",
            "host = 'telnet://127.0.0.1:23'",
            "host = 'telnet://user:pass@127.0.0.1:23'",
            "host = 'telnet://[::1]:23'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext Telnet connection", titles, clean)

    def test_source_plaintext_radius_connection_flagged(self):
        # A RADIUS connection over
        # radius:// sends authentication
        # and accounting records without
        # transport encryption; radsec://
        # and loopback addresses stay
        # clean, a lookalike host flags,
        # and the scheme case does not
        # matter.
        for flagged in (
            "radius = 'radius://aaa.example.test'",
            "RADIUS_URL = 'radius://aaa.example.test:1812'",
            "radius = 'radius://localhost.evil.test:1812'",
            "radius = 'radius://user@aaa.example.test:1812'",
            "radius = 'RADIUS://aaa.example.test:1812'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext RADIUS connection", titles, flagged)
        for clean in (
            "radius = 'radsec://aaa.example.test:2083'",
            "radius = 'radius://localhost:1812'",
            "radius = 'radius://127.0.0.1:1812'",
            "radius = 'radius://user:pass@127.0.0.1:1812'",
            "radius = 'radius://[::1]:1812'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext RADIUS connection", titles, clean)

    def test_source_plaintext_smpp_connection_flagged(self):
        # A messaging connection over
        # smpp:// sends message bodies and
        # bind credentials without transport
        # encryption; smpps:// and loopback
        # addresses stay clean, a lookalike
        # host flags, and the scheme case
        # does not matter.
        for flagged in (
            "smpp = 'smpp://smsc.example.test'",
            "SMPP_URL = 'smpp://smsc.example.test:2775'",
            "smpp = 'smpp://localhost.evil.test:2775'",
            "smpp = 'smpp://user@smsc.example.test:2775'",
            "smpp = 'SMPP://smsc.example.test:2775'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext SMPP connection", titles, flagged)
        for clean in (
            "smpp = 'smpps://smsc.example.test:2776'",
            "smpp = 'smpp://localhost:2775'",
            "smpp = 'smpp://127.0.0.1:2775'",
            "smpp = 'smpp://user:pass@127.0.0.1:2775'",
            "smpp = 'smpp://[::1]:2775'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext SMPP connection", titles, clean)

    def test_source_plaintext_bacnet_connection_flagged(self):
        # A building-automation connection
        # over bacnet:// sends device commands
        # and readings without transport
        # encryption; secure endpoints and
        # loopback addresses stay clean, a
        # lookalike host flags, and the scheme
        # case does not matter.
        for flagged in (
            "bacnet = 'bacnet://ahu.example.test'",
            "BACNET_URL = 'bacnet://ahu.example.test:47808'",
            "bacnet = 'bacnet://localhost.evil.test:47808'",
            "bacnet = 'bacnet://user@ahu.example.test:47808'",
            "bacnet = 'BACNET://ahu.example.test:47808'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext BACnet connection", titles, flagged)
        for clean in (
            "bacnet = 'wss://ahu.example.test/bacnet-sc'",
            "bacnet = 'bacnet://localhost:47808'",
            "bacnet = 'bacnet://127.0.0.1:47808'",
            "bacnet = 'bacnet://user:pass@127.0.0.1:47808'",
            "bacnet = 'bacnet://[::1]:47808'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext BACnet connection", titles, clean)

    def test_source_plaintext_gopher_connection_flagged(self):
        # A document connection over
        # gopher:// sends selectors and
        # document bodies without transport
        # encryption; gophers:// and loopback
        # addresses stay clean, a lookalike
        # host flags, and the scheme case
        # does not matter.
        for flagged in (
            "gopher = 'gopher://docs.example.test'",
            "GOPHER_URL = 'gopher://docs.example.test:70'",
            "gopher = 'gopher://localhost.evil.test:70'",
            "gopher = 'gopher://user@docs.example.test:70'",
            "gopher = 'GOPHER://docs.example.test:70'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext Gopher connection", titles, flagged)
        for clean in (
            "gopher = 'gophers://docs.example.test:70'",
            "gopher = 'gopher://localhost:70'",
            "gopher = 'gopher://127.0.0.1:70'",
            "gopher = 'gopher://user:pass@127.0.0.1:70'",
            "gopher = 'gopher://[::1]:70'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext Gopher connection", titles, clean)

    def test_source_plaintext_dict_connection_flagged(self):
        # A dictionary connection over
        # dict:// sends lookup terms and
        # definitions without transport
        # encryption; dicts:// and loopback
        # addresses stay clean, a lookalike
        # host flags, and the scheme case
        # does not matter.
        for flagged in (
            "dict_srv = 'dict://words.example.test'",
            "DICT_URL = 'dict://words.example.test:2628'",
            "dict_srv = 'dict://localhost.evil.test:2628'",
            "dict_srv = 'dict://user@words.example.test:2628'",
            "dict_srv = 'DICT://words.example.test:2628'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext DICT connection", titles, flagged)
        for clean in (
            "dict_srv = 'dicts://words.example.test:2628'",
            "dict_srv = 'dict://localhost:2628'",
            "dict_srv = 'dict://127.0.0.1:2628'",
            "dict_srv = 'dict://user:pass@127.0.0.1:2628'",
            "dict_srv = 'dict://[::1]:2628'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext DICT connection", titles, clean)

    def test_source_plaintext_elasticsearch_connection_flagged(self):
        # A search connection over
        # elasticsearch:// sends queries,
        # documents and credentials without
        # transport encryption; https:// and
        # loopback addresses stay clean, a
        # lookalike host flags, and the
        # scheme case does not matter.
        for flagged in (
            "es = 'elasticsearch://search.example.test'",
            "ES_URL = 'elasticsearch://search.example.test:9200'",
            "es = 'elasticsearch://localhost.evil.test:9200'",
            "es = 'elasticsearch://user@search.example.test:9200'",
            "es = 'ELASTICSEARCH://search.example.test:9200'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext Elasticsearch connection", titles, flagged)
        for clean in (
            "es = 'https://search.example.test:9200'",
            "es = 'elasticsearch://localhost:9200'",
            "es = 'elasticsearch://127.0.0.1:9200'",
            "es = 'elasticsearch://user:pass@127.0.0.1:9200'",
            "es = 'elasticsearch://[::1]:9200'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext Elasticsearch connection", titles, clean)

    def test_source_plaintext_opensearch_connection_flagged(self):
        # A search connection over
        # opensearch:// sends queries,
        # documents and credentials without
        # transport encryption; https:// and
        # loopback addresses stay clean, a
        # lookalike host flags, and the
        # scheme case does not matter.
        for flagged in (
            "os = 'opensearch://search.example.test'",
            "OS_URL = 'opensearch://search.example.test:9200'",
            "os = 'opensearch://localhost.evil.test:9200'",
            "os = 'opensearch://user@search.example.test:9200'",
            "os = 'OPENSEARCH://search.example.test:9200'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext OpenSearch connection", titles, flagged)
        for clean in (
            "os = 'https://search.example.test:9200'",
            "os = 'opensearch://localhost:9200'",
            "os = 'opensearch://127.0.0.1:9200'",
            "os = 'opensearch://user:pass@127.0.0.1:9200'",
            "os = 'opensearch://[::1]:9200'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext OpenSearch connection", titles, clean)

    def test_source_plaintext_spark_connection_flagged(self):
        # A cluster connection over
        # spark:// submits jobs, code and
        # data to the Spark master without
        # transport encryption; loopback
        # addresses stay clean, a lookalike
        # host flags, and the scheme case
        # does not matter.
        for flagged in (
            "master = 'spark://master.example.test:7077'",
            "MASTER_URL = 'spark://master.example.test'",
            "master = 'spark://localhost.evil.test:7077'",
            "master = 'spark://user@master.example.test:7077'",
            "master = 'SPARK://master.example.test:7077'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext Spark connection", titles, flagged)
        for clean in (
            "master = 'spark://localhost:7077'",
            "master = 'spark://127.0.0.1:7077'",
            "master = 'spark://user:pass@127.0.0.1:7077'",
            "master = 'spark://[::1]:7077'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext Spark connection", titles, clean)

    def test_source_plaintext_solr_connection_flagged(self):
        # A search connection over solr://
        # sends queries, documents and
        # credentials without transport
        # encryption; solrs:// and loopback
        # addresses stay clean, a lookalike
        # host flags, and the scheme case
        # does not matter.
        for flagged in (
            "solr = 'solr://zk.example.test:2181/collection'",
            "SOLR_URL = 'solr://zk.example.test/collection'",
            "solr = 'solr://localhost.evil.test:2181/collection'",
            "solr = 'solr://user@zk.example.test:2181/collection'",
            "solr = 'SOLR://zk.example.test:2181/collection'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext Solr connection", titles, flagged)
        for clean in (
            "solr = 'solrs://zk.example.test:2181/collection'",
            "solr = 'solr://localhost:2181/collection'",
            "solr = 'solr://127.0.0.1:2181/collection'",
            "solr = 'solr://user:pass@127.0.0.1:2181/collection'",
            "solr = 'solr://[::1]:2181/collection'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext Solr connection", titles, clean)

    def test_source_plaintext_opcua_connection_flagged(self):
        # An industrial connection over
        # opc.tcp:// talks OPC UA without
        # a security policy; loopback
        # addresses stay clean, a lookalike
        # host flags, and the scheme case
        # does not matter.
        for flagged in (
            "opc = 'opc.tcp://plc.example.test:4840'",
            "OPC_URL = 'opc.tcp://plc.example.test'",
            "opc = 'opc.tcp://localhost.evil.test:4840'",
            "opc = 'opc.tcp://user@plc.example.test:4840'",
            "opc = 'OPC.TCP://plc.example.test:4840'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext OPC UA connection", titles, flagged)
        for clean in (
            "opc = 'opc.tcp://localhost:4840'",
            "opc = 'opc.tcp://127.0.0.1:4840'",
            "opc = 'opc.tcp://user:pass@127.0.0.1:4840'",
            "opc = 'opc.tcp://[::1]:4840'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext OPC UA connection", titles, clean)

    def test_source_plaintext_rmi_connection_flagged(self):
        # A remote call over rmi:// (Java
        # RMI, including JMX over RMI)
        # sends calls and credentials
        # without transport encryption;
        # loopback addresses stay clean,
        # a lookalike host flags, and the
        # scheme case does not matter.
        for flagged in (
            "rmi = 'rmi://app.example.test:1099/service'",
            "RMI_URL = 'rmi://app.example.test/service'",
            "rmi = 'rmi://localhost.evil.test:1099/service'",
            "rmi = 'rmi://user@app.example.test:1099/service'",
            "rmi = 'RMI://app.example.test:1099/service'",
            "jmx = 'service:jmx:rmi:///jndi/rmi://app.example.test:1099/jmxrmi'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext RMI connection", titles, flagged)
        for clean in (
            "rmi = 'rmi://localhost:1099/service'",
            "rmi = 'rmi://127.0.0.1:1099/service'",
            "rmi = 'rmi://user:pass@127.0.0.1:1099/service'",
            "rmi = 'rmi://[::1]:1099/service'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext RMI connection", titles, clean)

    def test_source_plaintext_couchdb_connection_flagged(self):
        # A database connection over
        # couchdb:// sends documents,
        # queries and credentials without
        # transport encryption; https://
        # and loopback addresses stay
        # clean, a lookalike host flags,
        # and the scheme case does not
        # matter.
        for flagged in (
            "db = 'couchdb://db.example.test:5984/mydb'",
            "COUCH_URL = 'couchdb://db.example.test/mydb'",
            "db = 'couchdb://localhost.evil.test:5984/mydb'",
            "db = 'couchdb://user@db.example.test:5984/mydb'",
            "db = 'COUCHDB://db.example.test:5984/mydb'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext CouchDB connection", titles, flagged)
        for clean in (
            "db = 'https://db.example.test:6984/mydb'",
            "db = 'couchdb://localhost:5984/mydb'",
            "db = 'couchdb://127.0.0.1:5984/mydb'",
            "db = 'couchdb://user:pass@127.0.0.1:5984/mydb'",
            "db = 'couchdb://[::1]:5984/mydb'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext CouchDB connection", titles, clean)

    def test_source_plaintext_corba_connection_flagged(self):
        # A remote call over iiop:// or
        # corbaloc:iiop: (CORBA) sends
        # calls and credentials without
        # transport encryption; SSLIOP
        # and loopback addresses stay
        # clean, a lookalike host flags,
        # and the scheme case does not
        # matter.
        for flagged in (
            "orb = 'iiop://app.example.test:2809/service'",
            "ORB_URL = 'iiop://app.example.test/service'",
            "orb = 'iiop://localhost.evil.test:2809/service'",
            "orb = 'iiop://user@app.example.test:2809/service'",
            "orb = 'IIOP://app.example.test:2809/service'",
            "orb = 'corbaloc:iiop:app.example.test:2809/service'",
            "orb = 'corbaloc:iiop:localhost.evil.test:2809/service'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext CORBA connection", titles, flagged)
        for clean in (
            "orb = 'iiops://app.example.test:2809/service'",
            "orb = 'corbaloc:ssliop:app.example.test:2809/service'",
            "orb = 'iiop://localhost:2809/service'",
            "orb = 'iiop://127.0.0.1:2809/service'",
            "orb = 'iiop://user:pass@127.0.0.1:2809/service'",
            "orb = 'iiop://[::1]:2809/service'",
            "orb = 'corbaloc:iiop:localhost:2809/service'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext CORBA connection", titles, clean)

    def test_source_plaintext_kafka_connection_flagged(self):
        # A broker connection over
        # kafka:// sends topics,
        # messages and credentials
        # without transport encryption;
        # kafka+ssl:// and loopback
        # addresses stay clean, a
        # lookalike host flags, and the
        # scheme case does not matter.
        for flagged in (
            "broker = 'kafka://broker.example.test:9092'",
            "KAFKA_URL = 'kafka://broker.example.test/events'",
            "broker = 'kafka://localhost.evil.test:9092'",
            "broker = 'kafka://user@broker.example.test:9092'",
            "broker = 'KAFKA://broker.example.test:9092'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext Kafka connection", titles, flagged)
        for clean in (
            "broker = 'kafka+ssl://broker.example.test:9093'",
            "broker = 'kafka://localhost:9092'",
            "broker = 'kafka://127.0.0.1:9092'",
            "broker = 'kafka://user:pass@127.0.0.1:9092'",
            "broker = 'kafka://[::1]:9092'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext Kafka connection", titles, clean)

    def test_source_plaintext_iscsi_connection_flagged(self):
        # A storage connection over
        # iscsi:// sends block data and
        # credentials without transport
        # encryption; loopback addresses
        # stay clean, a lookalike host
        # flags, and the scheme case
        # does not matter.
        for flagged in (
            "target = 'iscsi://storage.example.test:3260/iqn.2020-01.test:disk/0'",
            "ISCSI_URL = 'iscsi://storage.example.test/iqn.2020-01.test:disk/0'",
            "target = 'iscsi://localhost.evil.test:3260/iqn.2020-01.test:disk/0'",
            "target = 'iscsi://user@storage.example.test:3260/iqn.2020-01.test:disk/0'",
            "target = 'ISCSI://storage.example.test:3260/iqn.2020-01.test:disk/0'",
        ):
            titles = [f.title for f in audit_source(flagged)]
            self.assertIn("Plaintext iSCSI connection", titles, flagged)
        for clean in (
            "target = 'iscsi://localhost:3260/iqn.2020-01.test:disk/0'",
            "target = 'iscsi://127.0.0.1:3260/iqn.2020-01.test:disk/0'",
            "target = 'iscsi://user:pass@127.0.0.1:3260/iqn.2020-01.test:disk/0'",
            "target = 'iscsi://[::1]:3260/iqn.2020-01.test:disk/0'",
        ):
            titles = [f.title for f in audit_source(clean)]
            self.assertNotIn("Plaintext iSCSI connection", titles, clean)


class TlsDnsScoringTests(unittest.TestCase):
    def test_tls_weak_protocol(self):
        findings = audit_tls_snapshot(json.dumps({"protocols": "TLS1.0 TLS1.2", "self_signed": True}))
        titles = [f.title for f in findings]
        self.assertTrue(any("Weak protocol" in t for t in titles))
        self.assertIn("Self-signed certificate", titles)

    def test_tls_weak_protocol_spellings_flagged(self):
        # Scanner output spells the same protocol many ways
        # ("TLSv1.0", "tls1_1", a JSON list); each spelling
        # must flag, while modern-only lists must not.
        for protocols in ("TLSv1.0", "TLSv1.1, TLSv1.3", "tls1_0", "SSLv2", ["TLSv1.0", "TLSv1.2"]):
            titles = [f.title for f in audit_tls_snapshot(json.dumps({"protocols": protocols}))]
            self.assertTrue(any("Weak protocol" in t for t in titles), protocols)
        modern = [f.title for f in audit_tls_snapshot(json.dumps({"protocols": "TLSv1.2, TLSv1.3"}))]
        self.assertFalse(any("Weak protocol" in t for t in modern))

    def test_tls_bare_tlsv1_is_weak_protocol(self):
        # A bare "TLSv1" names TLS 1.0 with no minor
        # digit written, so it must flag beside modern
        # protocols instead of passing as one of them.
        for protocols in ("TLSv1, TLSv1.2", "TLS 1, TLS 1.3", "TLSv1"):
            titles = [f.title for f in audit_tls_snapshot(json.dumps({"protocols": protocols}))]
            self.assertTrue(any("Weak protocol" in t for t in titles), protocols)

    def test_tls_not_yet_valid_flagged(self):
        # A certificate whose validity has not started
        # yet is rejected by clients exactly like an
        # expired one, so a future not-before date must
        # flag in either snapshot spelling, while a
        # validity window already open stays unflagged.
        as_json = [f.title for f in audit_tls_snapshot(json.dumps({
            "not_before": "2999-01-01",
            "not_after": "2999-06-01",
        }))]
        self.assertIn("Certificate is not yet valid", as_json)
        as_text = [f.title for f in audit_tls_snapshot(
            "not_before: 2999-01-01\nnot_after: 2999-06-01"
        )]
        self.assertIn("Certificate is not yet valid", as_text)
        open_window = [f.title for f in audit_tls_snapshot(json.dumps({
            "not_before": "2020-01-01",
            "not_after": "2999-06-01",
        }))]
        self.assertNotIn("Certificate is not yet valid", open_window)
        unparsed = [f.title for f in audit_tls_snapshot(
            "not_before: soon\nnot_after: 2999-06-01"
        )]
        self.assertIn("Certificate start date could not be parsed", unparsed)

    def test_tls_inverted_validity_window_flagged(self):
        # A start date after the expiry leaves no
        # instant at which the certificate is usable,
        # so the window flags as inverted beside the
        # ordinary expiry finding, while a normal
        # window stays unflagged.
        inverted = [f.title for f in audit_tls_snapshot(json.dumps({
            "not_before": "2024-06-01",
            "not_after": "2024-01-01",
        }))]
        self.assertIn("Certificate validity window is inverted", inverted)
        normal = [f.title for f in audit_tls_snapshot(json.dumps({
            "not_before": "2024-01-01",
            "not_after": "2999-06-01",
        }))]
        self.assertNotIn("Certificate validity window is inverted", normal)

    def test_tls_long_validity_window_flagged(self):
        # A window longer than 398 days is rejected
        # for publicly trusted certificates, so a
        # multi-year window must flag even when its
        # expiry is far away, while a window at or
        # under the limit, and an expiry with no start
        # date, stay unflagged.
        long_window = [f.title for f in audit_tls_snapshot(json.dumps({
            "not_before": "2024-01-01",
            "not_after": "2026-01-01",
        }))]
        self.assertIn("Certificate validity window exceeds 398 days", long_window)
        at_limit = [f.title for f in audit_tls_snapshot(json.dumps({
            "not_before": "2024-01-01",
            "not_after": "2025-02-02",
        }))]
        self.assertNotIn("Certificate validity window exceeds 398 days", at_limit)
        short_window = [f.title for f in audit_tls_snapshot(json.dumps({
            "not_before": "2025-01-01",
            "not_after": "2025-12-01",
        }))]
        self.assertNotIn("Certificate validity window exceeds 398 days", short_window)
        expiry_only = [f.title for f in audit_tls_snapshot(json.dumps({
            "not_after": "2999-06-01",
        }))]
        self.assertNotIn("Certificate validity window exceeds 398 days", expiry_only)

    def test_tls_san_key_spellings_still_check_coverage(self):
        # Snapshots name the SAN list many ways ("san:",
        # "subjectAltNames"); every spelling must reach
        # the hostname coverage check, and a wildcard
        # covers one label only.
        text = [f.title for f in audit_tls_snapshot(
            "hostname: a.b.example.com\nsan: *.example.com\nnot_after: 2028-06-01"
        )]
        self.assertIn("Hostname not covered by certificate SANs", text)
        as_json = [f.title for f in audit_tls_snapshot(json.dumps({
            "hostname": "a.b.example.com",
            "subjectAltNames": ["*.example.com"],
            "not_after": "2028-06-01",
        }))]
        self.assertIn("Hostname not covered by certificate SANs", as_json)
        covered = [f.title for f in audit_tls_snapshot(
            "hostname: a.example.com\nsan: *.example.com\nnot_after: 2028-06-01"
        )]
        self.assertNotIn("Hostname not covered by certificate SANs", covered)

    def test_tls_ip_san_entries_cover_ip_hostnames(self):
        # SAN entries are typed ("IP:127.0.0.1"), so the
        # type prefix must not keep an IP SAN from
        # covering its hostname, and an expanded IPv6
        # SAN covers the bracketed, port-carrying host.
        covered = [f.title for f in audit_tls_snapshot(json.dumps({
            "hostname": "127.0.0.1",
            "sans": ["IP:127.0.0.1", "DNS:example.com"],
            "not_after": "2028-06-01",
        }))]
        self.assertNotIn("Hostname not covered by certificate SANs", covered)
        covered_v6 = [f.title for f in audit_tls_snapshot(json.dumps({
            "hostname": "[::1]:443",
            "sans": ["IP:0:0:0:0:0:0:0:1"],
            "not_after": "2028-06-01",
        }))]
        self.assertNotIn("Hostname not covered by certificate SANs", covered_v6)
        uncovered = [f.title for f in audit_tls_snapshot(json.dumps({
            "hostname": "127.0.0.2",
            "sans": ["IP:127.0.0.1"],
            "not_after": "2028-06-01",
        }))]
        self.assertIn("Hostname not covered by certificate SANs", uncovered)

    def test_tls_weak_signature_and_small_key_flagged(self):
        # A certificate signed with MD5 or SHA-1 rests
        # on a broken hash, and a short key can be
        # factored offline; both must flag in either
        # snapshot spelling, while strong signatures
        # and full-size keys must not.
        for algorithm in ("sha1WithRSAEncryption", "SHA-1", "md5WithRSAEncryption"):
            titles = [f.title for f in audit_tls_snapshot(
                json.dumps({"signature_algorithm": algorithm})
            )]
            self.assertIn("Weak certificate signature algorithm", titles, algorithm)
        strong = [f.title for f in audit_tls_snapshot(
            json.dumps({"signature_algorithm": "sha256WithRSAEncryption"})
        )]
        self.assertNotIn("Weak certificate signature algorithm", strong)
        weak_rsa = [f.title for f in audit_tls_snapshot(
            "signature_algorithm: sha1WithRSAEncryption\n"
            "key_algorithm: RSA\nkey_size: 1024 bits"
        )]
        self.assertIn("Weak certificate signature algorithm", weak_rsa)
        self.assertIn("Certificate key is too small", weak_rsa)
        weak_ec = [f.title for f in audit_tls_snapshot(
            json.dumps({"key_algorithm": "EC", "key_size": 224})
        )]
        self.assertIn("Certificate key is too small", weak_ec)
        for snapshot in (
            {"key_algorithm": "RSA", "key_size": 2048},
            {"key_algorithm": "ECDSA", "key_size": 256},
        ):
            titles = [f.title for f in audit_tls_snapshot(json.dumps(snapshot))]
            self.assertNotIn("Certificate key is too small", titles, snapshot)

    def test_oversized_digit_strings_judged_not_crashing(self):
        # A digit string too long to convert still
        # names a value past every threshold: each
        # audit must judge it by length instead of
        # crashing on integer conversion.
        huge = "9" * 5000
        # DMARC pct past 100 is treated as 100, so
        # an oversized pct is neither partial nor 0.
        titles = [f.title for f in audit_dns_snapshot(
            f"v=DMARC1; p=reject; pct={huge}"
        )]
        self.assertNotIn("DMARC policy applies to only part of the mail (partial pct)", titles)
        self.assertNotIn("DMARC policy applies to no mail (pct=0)", titles)
        partial = [f.title for f in audit_dns_snapshot(
            "v=DMARC1; p=reject; pct=050"
        )]
        self.assertIn("DMARC policy applies to only part of the mail (partial pct)", partial)
        # An SPF prefix past the address length is a
        # permanent error, however many digits it
        # carries.
        titles = [f.title for f in audit_dns_snapshot(
            f"v=spf1 ip4:192.0.2.0/{huge} -all"
        )]
        self.assertIn("SPF record has an invalid network mechanism", titles)
        # A /0 prefix written with oversized zeros
        # still authorises every sender.
        titles = [f.title for f in audit_dns_snapshot(
            "v=spf1 a/" + "0" * 5000 + " -all"
        )]
        self.assertIn("SPF record authorises any sender (/0 network)", titles)
        # An oversized key size is past every
        # threshold, so it must not read as small.
        titles = [f.title for f in audit_tls_snapshot(
            f"key_algorithm: RSA\nkey_size: {huge}"
        )]
        self.assertNotIn("Certificate key is too small", titles)
        # A snapshot whose JSON carries an oversized
        # number falls back to key:value parsing
        # instead of crashing.
        titles = [f.title for f in audit_tls_snapshot(
            '{"key_size": ' + huge + "}"
        )]
        self.assertNotIn("Certificate key is too small", titles)

    def test_dmarc_unenforced_records_flagged(self):
        # A record with no p tag, an unrecognised p value,
        # or pct=0 enforces nothing despite looking set;
        # an enforced record must not be flagged.
        base = "example.test TXT v=spf1 -all\nselector._domainkey.example.test TXT v=DKIM1; p=c3ludGhldGlj"
        no_policy = audit_dns_snapshot(f"example.test TXT v=DMARC1; rua=mailto:dmarc@example.test\n{base}")
        self.assertIn("DMARC record has no policy tag", [f.title for f in no_policy])
        bad_policy = audit_dns_snapshot(f"example.test TXT v=DMARC1; p=rejectt\n{base}")
        self.assertIn("DMARC policy value is not recognised", [f.title for f in bad_policy])
        zero_pct = audit_dns_snapshot(f"example.test TXT v=DMARC1; p=reject; pct=0\n{base}")
        self.assertIn("DMARC policy applies to no mail (pct=0)", [f.title for f in zero_pct])
        enforced = audit_dns_snapshot(f"example.test TXT v=DMARC1; p=reject; pct=100\n{base}")
        enforced_titles = [f.title for f in enforced]
        self.assertNotIn("DMARC record has no policy tag", enforced_titles)
        self.assertNotIn("DMARC policy value is not recognised", enforced_titles)
        self.assertNotIn("DMARC policy applies to no mail (pct=0)", enforced_titles)
        # A partial pct enforces the policy on only part
        # of the mail, so it flags at low severity; a
        # value above 100 is treated as 100 by receivers
        # and must not flag.
        partial = audit_dns_snapshot(f"example.test TXT v=DMARC1; p=reject; pct=50\n{base}")
        self.assertIn(
            "DMARC policy applies to only part of the mail (partial pct)",
            [f.title for f in partial],
        )
        over = audit_dns_snapshot(f"example.test TXT v=DMARC1; p=reject; pct=150\n{base}")
        self.assertNotIn(
            "DMARC policy applies to only part of the mail (partial pct)",
            [f.title for f in over],
        )
        # The version tag must come first: receivers
        # discard a record whose first tag is not
        # v=DMARC1, so an enforcing p behind another tag
        # enforces nothing, while a record that leads
        # with the version tag stays unflagged.
        late_version = audit_dns_snapshot(
            f"example.test TXT fo=1; v=DMARC1; p=reject\n{base}"
        )
        self.assertIn(
            "DMARC version tag is not first", [f.title for f in late_version]
        )
        self.assertNotIn(
            "DMARC version tag is not first", enforced_titles
        )

    def test_dns_missing_records(self):
        titles = [f.title for f in audit_dns_snapshot("example.test A 192.0.2.10")]
        self.assertIn("No SPF record found in snapshot", titles)
        self.assertIn("No DMARC record found in snapshot", titles)

    def test_dns_permissive_spf_and_unenforced_dmarc_flagged(self):
        # A present-but-permissive record protects nothing:
        # "+all" (or a bare "all", which defaults to "+")
        # authorises every sender, "?all" stays neutral, and
        # DMARC p=none only monitors. Strict records and an
        # "all" hiding inside another mechanism's domain
        # must not be flagged.
        base = "selector._domainkey.example.test TXT v=DKIM1; p=c3ludGhldGlj"
        plus = audit_dns_snapshot(f"example.test TXT v=spf1 +all\nexample.test TXT v=DMARC1; p=reject\n{base}")
        self.assertIn("SPF record authorises any sender (+all)", [f.title for f in plus])
        self.assertEqual(
            [f.severity for f in plus if f.title.startswith("SPF record authorises")], ["high"]
        )
        bare = audit_dns_snapshot(f"example.test TXT v=spf1 include:mail.example.test all\n{base}")
        self.assertIn("SPF record authorises any sender (+all)", [f.title for f in bare])
        neutral = audit_dns_snapshot(f"example.test TXT v=spf1 ?all\n{base}")
        self.assertIn("SPF record uses neutral all (?all)", [f.title for f in neutral])
        none_policy = audit_dns_snapshot(
            f"example.test TXT v=spf1 -all\nexample.test TXT v=DMARC1; p=none; rua=mailto:dmarc@example.test\n{base}"
        )
        self.assertIn("DMARC policy is none (monitoring only)", [f.title for f in none_policy])
        strict = audit_dns_snapshot(
            f"example.test TXT v=spf1 include:all.example.test -all\n"
            f"example.test TXT v=DMARC1; p=reject; sp=none\n{base}"
        )
        strict_titles = [f.title for f in strict]
        self.assertNotIn("SPF record authorises any sender (+all)", strict_titles)
        self.assertNotIn("SPF record uses neutral all (?all)", strict_titles)
        self.assertNotIn("DMARC policy is none (monitoring only)", strict_titles)

    def test_spf_zero_network_mechanism_flagged(self):
        # A pass-qualified /0 network authorises every
        # sender before a later -all is reached, exactly
        # like +all. A /0 after the first all is
        # unreachable, a fail-qualified /0 restricts, and
        # an ordinary network stays unflagged.
        base = "example.test TXT v=DMARC1; p=reject\nselector._domainkey.example.test TXT v=DKIM1; p=c3ludGhldGlj"
        for record in (
            "v=spf1 ip4:0.0.0.0/0 -all",
            "v=spf1 ip6:::/0 -all",
            "v=spf1 a/0 -all",
            "v=spf1 mx:mail.example.test/0 -all",
        ):
            titles = [f.title for f in audit_dns_snapshot(f"example.test TXT {record}\n{base}")]
            self.assertIn("SPF record authorises any sender (/0 network)", titles)
        for record in (
            "v=spf1 -all ip4:0.0.0.0/0",
            "v=spf1 -ip4:0.0.0.0/0 -all",
            "v=spf1 ip4:192.0.2.0/24 -all",
        ):
            titles = [f.title for f in audit_dns_snapshot(f"example.test TXT {record}\n{base}")]
            self.assertNotIn("SPF record authorises any sender (/0 network)", titles)

    def test_spf_missing_all_flagged(self):
        # A record with no "all" mechanism leaves unlisted
        # senders neutral by default, exactly like "?all",
        # so it must not read as restricting. A redirect
        # modifier delegates the policy instead, and a
        # record ending in -all already restricts.
        base = "example.test TXT v=DMARC1; p=reject\nselector._domainkey.example.test TXT v=DKIM1; p=c3ludGhldGlj"
        missing = audit_dns_snapshot(f"example.test TXT v=spf1 include:mail.example.test\n{base}")
        self.assertIn("SPF record has no all mechanism", [f.title for f in missing])
        bare = audit_dns_snapshot(f"example.test TXT v=spf1\n{base}")
        self.assertIn("SPF record has no all mechanism", [f.title for f in bare])
        redirected = audit_dns_snapshot(f"example.test TXT v=spf1 redirect=spf.example.test\n{base}")
        self.assertNotIn("SPF record has no all mechanism", [f.title for f in redirected])
        restricted = audit_dns_snapshot(f"example.test TXT v=spf1 include:mail.example.test -all\n{base}")
        self.assertNotIn("SPF record has no all mechanism", [f.title for f in restricted])

    def test_spf_permerror_records_flagged(self):
        # Receivers treat an unknown mechanism and a
        # record past the ten-lookup limit as a permanent
        # error, so a strict-looking -all beside either
        # fault enforces nothing. Recognised mechanisms
        # within the limit, and unrecognised modifiers
        # (which receivers ignore), stay unflagged.
        base = "example.test TXT v=DMARC1; p=reject\nselector._domainkey.example.test TXT v=DKIM1; p=c3ludGhldGlj"
        unknown = audit_dns_snapshot(f"example.test TXT v=spf1 frobnicate -all\n{base}")
        self.assertIn("SPF record names an unknown mechanism", [f.title for f in unknown])
        many = " ".join(f"include:m{i}.example.test" for i in range(11))
        over_limit = audit_dns_snapshot(f"example.test TXT v=spf1 {many} -all\n{base}")
        self.assertIn("SPF record exceeds the DNS lookup limit", [f.title for f in over_limit])
        ten = " ".join(f"include:m{i}.example.test" for i in range(10))
        at_limit = audit_dns_snapshot(f"example.test TXT v=spf1 {ten} -all\n{base}")
        self.assertNotIn("SPF record exceeds the DNS lookup limit", [f.title for f in at_limit])
        sound = audit_dns_snapshot(
            f"example.test TXT v=spf1 ip4:192.0.2.0/24 a mx exists:%{{i}}.example.test -all\n{base}"
        )
        sound_titles = [f.title for f in sound]
        self.assertNotIn("SPF record names an unknown mechanism", sound_titles)
        self.assertNotIn("SPF record exceeds the DNS lookup limit", sound_titles)
        modifier = audit_dns_snapshot(f"example.test TXT v=spf1 note=synthetic -all\n{base}")
        self.assertNotIn("SPF record names an unknown mechanism", [f.title for f in modifier])

    def test_spf_invalid_network_mechanism_flagged(self):
        # An ip4/ip6 mechanism whose address does not
        # parse, whose prefix runs past the address
        # length, or which names no network at all makes
        # receivers fail the record with a permanent
        # error, so the -all beside it enforces nothing.
        # Valid networks, including a /0 (judged as
        # permissive, not invalid), stay unflagged here.
        base = "example.test TXT v=DMARC1; p=reject\nselector._domainkey.example.test TXT v=DKIM1; p=c3ludGhldGlj"
        for record in (
            "v=spf1 ip4:999.1.1.1 -all",
            "v=spf1 ip4:192.0.2.0/33 -all",
            "v=spf1 ip6:2001:db8::g/32 -all",
            "v=spf1 ip6:2001:db8::/129 -all",
            "v=spf1 ip4 -all",
        ):
            titles = [f.title for f in audit_dns_snapshot(f"example.test TXT {record}\n{base}")]
            self.assertIn("SPF record has an invalid network mechanism", titles)
        sound = audit_dns_snapshot(
            f"example.test TXT v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 -all\n{base}"
        )
        self.assertNotIn(
            "SPF record has an invalid network mechanism", [f.title for f in sound]
        )
        zero = audit_dns_snapshot(f"example.test TXT v=spf1 ip4:0.0.0.0/0 -all\n{base}")
        zero_titles = [f.title for f in zero]
        self.assertNotIn("SPF record has an invalid network mechanism", zero_titles)
        self.assertIn("SPF record authorises any sender (/0 network)", zero_titles)

    def test_dmarc_subdomain_policy_none_flagged(self):
        # sp=none beside an enforcing p leaves subdomains
        # at monitoring only; without sp they inherit p,
        # so only the explicit none must flag.
        base = "example.test TXT v=spf1 -all\nselector._domainkey.example.test TXT v=DKIM1; p=c3ludGhldGlj"
        subdomain_none = audit_dns_snapshot(f"example.test TXT v=DMARC1; p=reject; sp=none\n{base}")
        self.assertIn("DMARC subdomain policy is none (sp=none)", [f.title for f in subdomain_none])
        inherited = audit_dns_snapshot(f"example.test TXT v=DMARC1; p=reject\n{base}")
        self.assertNotIn("DMARC subdomain policy is none (sp=none)", [f.title for f in inherited])
        enforced_sub = audit_dns_snapshot(f"example.test TXT v=DMARC1; p=reject; sp=quarantine\n{base}")
        self.assertNotIn("DMARC subdomain policy is none (sp=none)", [f.title for f in enforced_sub])

    def test_dmarc_repeated_tag_flagged(self):
        # A tag set more than once makes receivers ignore
        # the whole record, so a strict first p beside a
        # repeated tag enforces nothing. A record whose
        # tags each appear once stays unflagged.
        base = "example.test TXT v=spf1 -all\nselector._domainkey.example.test TXT v=DKIM1; p=c3ludGhldGlj"
        repeated_policy = audit_dns_snapshot(f"example.test TXT v=DMARC1; p=reject; p=none\n{base}")
        self.assertIn("DMARC record repeats a tag", [f.title for f in repeated_policy])
        repeated_report = audit_dns_snapshot(
            f"example.test TXT v=DMARC1; p=reject; rua=mailto:a@example.test; rua=mailto:b@example.test\n{base}"
        )
        self.assertIn("DMARC record repeats a tag", [f.title for f in repeated_report])
        single = audit_dns_snapshot(f"example.test TXT v=DMARC1; p=reject; rua=mailto:a@example.test\n{base}")
        self.assertNotIn("DMARC record repeats a tag", [f.title for f in single])

    def test_dkim_testing_and_revoked_keys_flagged(self):
        # A DKIM record with an empty or missing p tag
        # names a revoked key, so its signatures fail,
        # and t=y marks the domain as testing, so
        # verifiers treat its mail as unsigned: either
        # record authenticates nothing despite DKIM
        # looking published. A record with a real key
        # (padding "=" included) and no y flag, such as
        # t=s, stays unflagged.
        base = "example.test TXT v=spf1 -all\nexample.test TXT v=DMARC1; p=reject\n"
        testing = audit_dns_snapshot(f"{base}s._domainkey.example.test TXT v=DKIM1; t=y; p=c3ludGhldGlj")
        self.assertIn("DKIM record is in testing mode (t=y)", [f.title for f in testing])
        testing_flags = audit_dns_snapshot(f"{base}s._domainkey.example.test TXT v=DKIM1; t=y:s; p=c3ludGhldGlj")
        self.assertIn("DKIM record is in testing mode (t=y)", [f.title for f in testing_flags])
        revoked = audit_dns_snapshot(f"{base}s._domainkey.example.test TXT v=DKIM1; k=rsa; p=")
        self.assertIn("DKIM key is revoked (empty p tag)", [f.title for f in revoked])
        missing_key = audit_dns_snapshot(f"{base}s._domainkey.example.test TXT v=DKIM1; k=rsa")
        self.assertIn("DKIM key is revoked (empty p tag)", [f.title for f in missing_key])
        sound = audit_dns_snapshot(f"{base}s._domainkey.example.test TXT v=DKIM1; k=rsa; t=s; p=c3ludGhldGljIQ==")
        sound_titles = [f.title for f in sound]
        self.assertNotIn("DKIM record is in testing mode (t=y)", sound_titles)
        self.assertNotIn("DKIM key is revoked (empty p tag)", sound_titles)

    def test_spf_mechanism_without_domain_flagged(self):
        # include, exists and redirect name their target
        # with a required domain-spec, and a/mx/ptr
        # require one whenever the colon is written: a
        # missing domain is a permanent error, so even a
        # strict -all beside one enforces nothing.
        # Mechanisms carrying their domain, and a bare
        # a/mx/ptr with no colon, stay unflagged.
        base = "\nexample.test TXT v=DMARC1; p=reject\ns._domainkey.example.test TXT v=DKIM1; p=c3ludGhldGlj"
        for record in (
            "example.test TXT v=spf1 include -all",
            "example.test TXT v=spf1 include: -all",
            "example.test TXT v=spf1 exists -all",
            "example.test TXT v=spf1 a:/24 -all",
            "example.test TXT v=spf1 redirect=",
        ):
            titles = [f.title for f in audit_dns_snapshot(record + base)]
            self.assertIn("SPF record is missing a required domain", titles, record)
        for record in (
            "example.test TXT v=spf1 include:mail.example.test -all",
            "example.test TXT v=spf1 a -all",
            "example.test TXT v=spf1 a:mail.example.test/24 -all",
            "example.test TXT v=spf1 redirect=_spf.example.test",
        ):
            titles = [f.title for f in audit_dns_snapshot(record + base)]
            self.assertNotIn("SPF record is missing a required domain", titles, record)

    def test_dkim_invalid_record_forms_flagged(self):
        # Verifiers discard a DKIM record whose version
        # tag is not first or that repeats a tag, and a
        # p value that is not base64 names no usable
        # key: each record authenticates nothing despite
        # a key-looking tag being present. A well-formed
        # record stays unflagged.
        base = "example.test TXT v=spf1 -all\nexample.test TXT v=DMARC1; p=reject\n"
        late_version = audit_dns_snapshot(
            f"{base}s._domainkey.example.test TXT k=rsa; v=DKIM1; p=c3ludGhldGlj"
        )
        self.assertIn("DKIM version tag is not first", [f.title for f in late_version])
        repeated = audit_dns_snapshot(
            f"{base}s._domainkey.example.test TXT v=DKIM1; p=c3ludGhldGlj; p=c3ludGhldGlj"
        )
        self.assertIn("DKIM record repeats a tag", [f.title for f in repeated])
        for key in ("not*base64!", "A", "c3ludGhldGlj==="):
            titles = [f.title for f in audit_dns_snapshot(
                f"{base}s._domainkey.example.test TXT v=DKIM1; p={key}"
            )]
            self.assertIn("DKIM key is not valid base64", titles, key)
        sound_titles = [f.title for f in audit_dns_snapshot(
            f"{base}s._domainkey.example.test TXT v=DKIM1; k=rsa; p=c3ludGhldGlj"
        )]
        self.assertNotIn("DKIM version tag is not first", sound_titles)
        self.assertNotIn("DKIM record repeats a tag", sound_titles)
        self.assertNotIn("DKIM key is not valid base64", sound_titles)

    def test_dns_wrong_record_versions_flagged(self):
        # Receivers recognise exactly one version per
        # record type: a TXT record carrying v=spf2,
        # v=DMARC2 or v=DKIM2 is not an SPF, DMARC or
        # DKIM record at all, so its strict-looking
        # policy enforces nothing. The version text
        # alone must not read as a published record,
        # and near-miss spellings such as v=spf1x or
        # v=DMARC10 are not the recognised version
        # either. Correct versions stay unflagged.
        base = (
            "example.test TXT v=spf1 -all\n"
            "example.test TXT v=DMARC1; p=reject\n"
            "s._domainkey.example.test TXT v=DKIM1; k=rsa; p=c3ludGhldGlj"
        )
        cases = [
            ("v=spf1", "v=spf2", "SPF record version is not recognised"),
            ("v=spf1", "v=spf1x", "SPF record version is not recognised"),
            ("v=DMARC1", "v=DMARC2", "DMARC record version is not recognised"),
            ("v=DMARC1", "v=DMARC10", "DMARC record version is not recognised"),
            ("v=DKIM1", "v=DKIM2", "DKIM record version is not recognised"),
        ]
        for good, bad, title in cases:
            titles = [f.title for f in audit_dns_snapshot(base.replace(good, bad))]
            self.assertIn(title, titles, bad)
        sound_titles = [f.title for f in audit_dns_snapshot(base)]
        for title in (
            "SPF record version is not recognised",
            "DMARC record version is not recognised",
            "DKIM record version is not recognised",
        ):
            self.assertNotIn(title, sound_titles)
        # DMARC and DKIM tags allow spacing around the
        # "=", so a spaced version tag still names a
        # record whose policy must be judged; the SPF
        # version is one exact token, so a spaced form
        # names no SPF record at all.
        spaced_dmarc = [
            f.title for f in audit_dns_snapshot(base.replace("v=DMARC1; p=reject", "v = DMARC1; p=none"))
        ]
        self.assertIn("DMARC policy is none (monitoring only)", spaced_dmarc)
        spaced_dkim = [
            f.title for f in audit_dns_snapshot(base.replace("v=DKIM1; k=rsa; p=c3ludGhldGlj", "v = DKIM1; k=rsa; p="))
        ]
        self.assertIn("DKIM key is revoked (empty p tag)", spaced_dkim)
        spaced_spf = [f.title for f in audit_dns_snapshot(base.replace("v=spf1", "v = spf1"))]
        self.assertIn("SPF record version is not recognised", spaced_spf)

    def test_dns_duplicate_spf_and_dmarc_records_flagged(self):
        # A domain publishes exactly one SPF record and
        # one DMARC record: receivers treat several SPF
        # records as a permanent error and ignore a DMARC
        # policy published more than once, so duplicated
        # records protect nothing even when each copy is
        # strict. Single records and several DKIM
        # selectors stay unflagged.
        duplicated = audit_dns_snapshot(
            "example.test TXT v=spf1 -all\n"
            "example.test TXT v=spf1 -all\n"
            "example.test TXT v=DMARC1; p=reject\n"
            "example.test TXT v=DMARC1; p=reject\n"
            "s1._domainkey.example.test TXT v=DKIM1; p=c3ludGhldGlj\n"
            "s2._domainkey.example.test TXT v=DKIM1; p=c3ludGhldGlj"
        )
        titles = [f.title for f in duplicated]
        self.assertIn("Multiple SPF records in snapshot", titles)
        self.assertIn("Multiple DMARC records in snapshot", titles)
        single = audit_dns_snapshot(
            "example.test TXT v=spf1 -all\n"
            "example.test TXT v=DMARC1; p=reject\n"
            "s1._domainkey.example.test TXT v=DKIM1; p=c3ludGhldGlj\n"
            "s2._domainkey.example.test TXT v=DKIM1; p=c3ludGhldGlj"
        )
        single_titles = [f.title for f in single]
        self.assertNotIn("Multiple SPF records in snapshot", single_titles)
        self.assertNotIn("Multiple DMARC records in snapshot", single_titles)

    def test_scoring_bounds(self):
        self.assertLessEqual(cvss_style_score("critical", network_reachable=True, data_impact=True), 10.0)
        counts = severity_counts([Finding("m", "t", "low", "e", "r")])
        self.assertEqual(counts["low"], 1)


class JwtPaddedHeaderTests(unittest.TestCase):
    def test_padded_thumbprint_flagged(self):
        token = make_jwt(
            {"alg": "RS256", "x5t": " abc123 "},
            {"exp": 9999999999, "iss": "a", "aud": "b", "sub": "c"},
        )
        titles = [f.title for f in audit_jwt(token, now=1000)]
        self.assertIn("JWT x5t header is padded with whitespace", titles)

    def test_padded_crit_name_flagged(self):
        token = make_jwt(
            {"alg": "RS256", "crit": [" ext "], "ext": True},
            {"exp": 9999999999, "iss": "a", "aud": "b", "sub": "c"},
        )
        titles = [f.title for f in audit_jwt(token, now=1000)]
        self.assertIn("JWT crit header names are padded with whitespace", titles)


class CookieAttributeValueTests(unittest.TestCase):
    def test_unrecognized_samesite_value_flagged(self):
        titles = [
            f.title
            for f in audit_cookies(
                "Set-Cookie: session=abc; Secure; HttpOnly; SameSite=Banana"
            )
        ]
        self.assertIn("Cookie session has an unrecognized SameSite value", titles)
        self.assertNotIn("Cookie session missing SameSite", titles)

    def test_unrecognized_samesite_hidden_behind_duplicate_flagged(self):
        # A first-value-wins parser stops at an
        # unrecognized first SameSite value, so
        # "SameSite=Banana; SameSite=Lax" must flag as
        # unrecognized beside the duplicate finding
        # instead of reading as the later Lax, while
        # recognised values in either order stay clean.
        hidden = [
            f.title
            for f in audit_cookies(
                "Set-Cookie: session=abc; Secure; HttpOnly; "
                "SameSite=Banana; SameSite=Lax"
            )
        ]
        self.assertIn("Cookie session has an unrecognized SameSite value", hidden)
        self.assertIn("Cookie session repeats attributes", hidden)
        recognised = [
            f.title
            for f in audit_cookies(
                "Set-Cookie: session=abc; Secure; HttpOnly; "
                "SameSite=None; SameSite=Lax"
            )
        ]
        self.assertNotIn("Cookie session has an unrecognized SameSite value", recognised)

    def test_repeated_attributes_flagged(self):
        titles = [
            f.title
            for f in audit_cookies(
                "Set-Cookie: session=abc; Secure; HttpOnly; "
                "SameSite=Lax; SameSite=None"
            )
        ]
        self.assertIn("Cookie session repeats attributes", titles)
        # A leading SameSite=None must not hide behind a
        # later Lax: a first-value-wins parser enforces
        # None, so the None-without-Secure finding fires
        # beside the duplicate finding.
        none_first = [
            f.title
            for f in audit_cookies(
                "Set-Cookie: session=abc; HttpOnly; "
                "SameSite=None; SameSite=Lax"
            )
        ]
        self.assertIn("Cookie session repeats attributes", none_first)
        self.assertIn("Cookie session uses SameSite=None without Secure", none_first)

    def test_partitioned_cookie_rules_flagged(self):
        titles = [
            f.title
            for f in audit_cookies(
                "Set-Cookie: session=abc; HttpOnly; SameSite=Lax; Partitioned"
            )
        ]
        self.assertIn("Cookie session breaks the Partitioned rules", titles)
        titles = [
            f.title
            for f in audit_cookies(
                "Set-Cookie: session=abc; Secure; HttpOnly; "
                "SameSite=None; Partitioned"
            )
        ]
        self.assertNotIn("Cookie session breaks the Partitioned rules", titles)

    def test_invalid_max_age_flagged(self):
        titles = [
            f.title
            for f in audit_cookies(
                "Set-Cookie: session=abc; Secure; HttpOnly; "
                "SameSite=Lax; Max-Age=tomorrow"
            )
        ]
        self.assertIn("Cookie session has an invalid Max-Age", titles)
        titles = [
            f.title
            for f in audit_cookies(
                "Set-Cookie: session=abc; Secure; HttpOnly; "
                "SameSite=Lax; Max-Age=3600"
            )
        ]
        self.assertNotIn("Cookie session has an invalid Max-Age", titles)

    def test_invalid_expires_flagged(self):
        titles = [
            f.title
            for f in audit_cookies(
                "Set-Cookie: session=abc; Secure; HttpOnly; "
                "SameSite=Lax; Expires=next-week"
            )
        ]
        self.assertIn("Cookie session has an invalid Expires", titles)
        titles = [
            f.title
            for f in audit_cookies(
                "Set-Cookie: session=abc; Secure; HttpOnly; "
                "SameSite=Lax; Expires=Wed, 21 Oct 2015 07:28:00 GMT"
            )
        ]
        self.assertNotIn("Cookie session has an invalid Expires", titles)

    def test_invalid_path_flagged(self):
        titles = [
            f.title
            for f in audit_cookies(
                "Set-Cookie: session=abc; Secure; HttpOnly; "
                "SameSite=Lax; Path=account"
            )
        ]
        self.assertIn("Cookie session has an invalid Path", titles)
        titles = [
            f.title
            for f in audit_cookies(
                "Set-Cookie: session=abc; Secure; HttpOnly; "
                "SameSite=Lax; Path=/account"
            )
        ]
        self.assertNotIn("Cookie session has an invalid Path", titles)

    def test_invalid_cookie_name_flagged(self):
        titles = [
            f.title
            for f in audit_cookies(
                "Set-Cookie: sess ion=abc; Secure; HttpOnly; SameSite=Lax"
            )
        ]
        self.assertIn("Cookie sess ion has an invalid name", titles)
        titles = [
            f.title
            for f in audit_cookies(
                "Set-Cookie: session-id=abc; Secure; HttpOnly; SameSite=Lax"
            )
        ]
        self.assertNotIn("Cookie session-id has an invalid name", titles)

    def test_bare_cookie_pair_without_attributes_audited(self):
        titles = [f.title for f in audit_cookies("session=abc")]
        self.assertIn("Cookie session missing Secure", titles)
        self.assertIn("Cookie session missing HttpOnly", titles)
        # Prose carrying "=" is not a cookie pair.
        self.assertEqual(audit_cookies("note: total = 5 items"), [])

    def test_invalid_domain_flagged(self):
        for domain in ("example.com:8080", "example.com/path", "", "-bad.com"):
            titles = [
                f.title
                for f in audit_cookies(
                    "Set-Cookie: session=abc; Secure; HttpOnly; "
                    f"SameSite=Lax; Domain={domain}"
                )
            ]
            self.assertIn("Cookie session has an invalid Domain", titles)
        for domain in ("example.com", ".example.com", "sub.example.co.in"):
            titles = [
                f.title
                for f in audit_cookies(
                    "Set-Cookie: session=abc; Secure; HttpOnly; "
                    f"SameSite=Lax; Domain={domain}"
                )
            ]
            self.assertNotIn("Cookie session has an invalid Domain", titles)


if __name__ == "__main__":
    unittest.main()
