"""Authorized live testing engine.

Real HTTP checks, but only inside an explicit scope allowlist:
every request is checked against the scope before it is sent,
out-of-scope requests are hard-blocked and logged, only safe
methods (GET/HEAD/OPTIONS) exist, the rate is conservative by
default, and every check carries safe-confirmation and stop
criteria. No data extraction, no destructive payloads, no
brute force, no state-changing requests.
"""

from __future__ import annotations

import hashlib
import http.client
import re
import socket
import ssl
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, HTTPServer

from .cookies import audit_cookies
from .cors import audit_cors
from .findings import Finding
from .headers import audit_headers
from .jwt_audit import audit_jwt

SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
_SENSITIVE_HEADERS = {"cookie", "authorization", "set-cookie", "x-api-key"}
_SQL_ERROR = re.compile(
    r"(sql syntax|mysql_fetch|ora-\d{5}|postgresql.*error|sqlite3\.|unclosed quotation|syntax error.*sql)",
    re.IGNORECASE,
)


class ScopeBlocked(PermissionError):
    """A request fell outside the authorized scope allowlist."""


@dataclass(frozen=True)
class ScopeRule:
    """One allowlist entry: host (exact or *.domain), optional port/path."""

    host: str
    port: int | None = None
    path_prefix: str = "/"
    scheme: str | None = None

    @classmethod
    def parse(cls, target: str) -> ScopeRule:
        text = target.strip()
        if not text:
            raise ValueError("empty scope target")
        if "://" in text:
            parts = urllib.parse.urlsplit(text)
            if not parts.hostname:
                raise ValueError(f"scope target has no host: {target!r}")
            return cls(
                host=parts.hostname.lower(),
                port=parts.port,
                path_prefix=parts.path or "/",
                scheme=parts.scheme.lower(),
            )
        host, _, path = text.partition("/")
        hostname, _, port_text = host.partition(":")
        if not hostname:
            raise ValueError(f"scope target has no host: {target!r}")
        return cls(
            host=hostname.lower(),
            port=int(port_text) if port_text.isdigit() else None,
            path_prefix="/" + path if path else "/",
        )

    def allows(self, url: str) -> bool:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return False
        if self.scheme and parts.scheme != self.scheme:
            return False
        host = parts.hostname.lower()
        if self.host.startswith("*."):
            if not host.endswith(self.host[1:]) or host == self.host[2:]:
                return False
        elif host != self.host:
            return False
        if self.port is not None:
            effective = parts.port or (443 if parts.scheme == "https" else 80)
            if effective != self.port:
                return False
        path = parts.path or "/"
        prefix = self.path_prefix if self.path_prefix.endswith("/") else self.path_prefix + "/"
        return path == self.path_prefix or path.startswith(prefix)


@dataclass
class LiveResponse:
    status: int
    headers: list[tuple[str, str]]
    body: bytes
    url: str
    elapsed_ms: float

    def header(self, name: str) -> str:
        values = [v for k, v in self.headers if k.lower() == name.lower()]
        return ", ".join(values)

    def header_text(self) -> str:
        return "\n".join(f"{k}: {v}" for k, v in self.headers)

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


def _redact(headers: dict[str, str]) -> dict[str, str]:
    return {k: ("<redacted>" if k.lower() in _SENSITIVE_HEADERS else v) for k, v in headers.items()}


@dataclass
class LiveClient:
    """Scope-enforcing, rate-limited, evidence-logging HTTP client."""

    rules: list[ScopeRule]
    rate_per_second: float = 2.0
    max_requests: int = 200
    timeout: float = 10.0
    user_agent: str = "GravionHacker-AuthorizedTest/1.1 (authorized security testing)"
    evidence: list[dict] = field(default_factory=list)
    _last_request_at: float = 0.0
    _sent: int = 0

    def in_scope(self, url: str) -> bool:
        return any(rule.allows(url) for rule in self.rules)

    def _pace(self) -> None:
        if self.rate_per_second <= 0:
            return
        interval = 1.0 / self.rate_per_second
        wait = self._last_request_at + interval - time.monotonic()
        if wait > 0:
            time.sleep(wait)

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        follow_redirects: bool = True,
    ) -> LiveResponse:
        method = method.upper()
        if method not in SAFE_METHODS:
            self.evidence.append({"blocked": True, "method": method, "url": url, "reason": "unsafe method"})
            raise ScopeBlocked(f"method {method} is not allowed: only {', '.join(SAFE_METHODS)}")
        current = url
        for _ in range(6):
            if not self.in_scope(current):
                self.evidence.append({"blocked": True, "method": method, "url": current, "reason": "out of scope"})
                raise ScopeBlocked(f"out of scope, request not sent: {current}")
            if self._sent >= self.max_requests:
                raise ScopeBlocked(
                    f"request budget exhausted ({self.max_requests}); raise it only within programme rules"
                )
            response = self._send_once(method, current, headers or {})
            location = response.header("location")
            if follow_redirects and response.status in (301, 302, 303, 307, 308) and location:
                current = urllib.parse.urljoin(current, location)
                continue
            return response
        raise ScopeBlocked("too many redirects")

    def _send_once(self, method: str, url: str, headers: dict[str, str]) -> LiveResponse:
        self._pace()
        parts = urllib.parse.urlsplit(url)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        sent_headers = {"User-Agent": self.user_agent, "Accept": "*/*", **headers}
        started = time.monotonic()
        self._last_request_at = started
        self._sent += 1
        if parts.scheme == "https":
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                parts.hostname, parts.port or 443, timeout=self.timeout, context=ssl.create_default_context()
            )
        else:
            conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=self.timeout)
        try:
            conn.request(method, path, headers=sent_headers)
            raw = conn.getresponse()
            body = raw.read(262_144)
            response = LiveResponse(
                status=raw.status,
                headers=[(k, v) for k, v in raw.getheaders()],
                body=body,
                url=url,
                elapsed_ms=round((time.monotonic() - started) * 1000, 1),
            )
        finally:
            conn.close()
        self.evidence.append(
            {
                "blocked": False,
                "method": method,
                "url": url,
                "status": response.status,
                "elapsed_ms": response.elapsed_ms,
                "request_headers": _redact(sent_headers),
                "response_headers": _redact(dict(response.headers)),
                "body_sha256": hashlib.sha256(response.body).hexdigest(),
                "body_bytes": len(response.body),
            }
        )
        return response

    def get(self, url: str, **kwargs) -> LiveResponse:
        return self.request("GET", url, **kwargs)


@dataclass(frozen=True)
class CheckSpec:
    name: str
    phase: str
    title: str
    safe_confirmation: str
    stop_criteria: str


CHECKS: dict[str, CheckSpec] = {
    spec.name: spec
    for spec in (
        CheckSpec("headers", "recon", "Security headers on the landing response",
                  "One GET to the base URL; headers only.", "Stop after the first response."),
        CheckSpec("cookies", "recon", "Cookie flags on set cookies",
                  "One GET; inspect Set-Cookie attributes only, values redacted.", "Stop after the first response."),
        CheckSpec("cors", "recon", "CORS policy with a foreign Origin",
                  "One GET with a test Origin header; read ACAO/ACAC only.", "Stop after the first response."),
        CheckSpec("tls", "recon", "TLS version and certificate expiry",
                  "One TLS handshake; no data sent.", "Stop after the handshake."),
        CheckSpec("methods", "enumeration", "Advertised HTTP methods",
                  "One OPTIONS request; read the Allow header only, never invoke write methods.",
                  "Never send PUT/DELETE/TRACE."),
        CheckSpec("exposed-files", "enumeration", "Exposed sensitive files",
                  "Passive GET of a short fixed list; record status and a content marker only, never store content.",
                  "Stop at the first confirmed exposure per file; do not download or use any secret."),
        CheckSpec("directory-listing", "enumeration", "Directory listing",
                  "GET a small set of common directories; look for the listing marker only.",
                  "Do not enumerate or download listed files."),
        CheckSpec("jwt", "analysis", "JWT structure of a supplied test token",
                  "Offline decode of a token from your own test account.", "Never forge or replay tokens."),
        CheckSpec("auth-session", "analysis", "Protected page without a session",
                  "GET the protected URL with no cookie and with your test cookie; compare status only.",
                  "Use only your own test account; stop if real user data appears."),
        CheckSpec("idor", "validation", "Object access across two own test accounts",
                  "Account B requests account A's own test object URL; marker match is the proof.",
                  "Only objects created by your own test accounts; stop on first confirmation."),
        CheckSpec("reflected-xss", "validation", "Reflected marker encoding",
                  "Unique inert marker in one query parameter; check whether it reflects unencoded.",
                  "Marker carries no script; stop on first unencoded reflection."),
        CheckSpec("sqli-error", "validation", "SQL error surface",
                  "Baseline request, then one single-quote variant; compare for database error text only.",
                  "No extraction, no boolean/time payloads, stop on first error signal."),
        CheckSpec("ssrf-lab", "validation", "Server-side fetch to a local listener (lab only)",
                  "Lab mode only: parameter points at a listener this tool runs; a hit is the proof.",
                  "Never point it at internal/metadata addresses; lab targets only."),
    )
}


def _finding(module: str, title: str, severity: str, evidence: str, fix: str, confidence: float = 0.85) -> Finding:
    return Finding(module, title, severity, evidence, fix, confidence=confidence, sources=["live"])


def check_headers(client: LiveClient, base_url: str) -> list[Finding]:
    return audit_headers(client.get(base_url).header_text())


def check_cookies(client: LiveClient, base_url: str) -> list[Finding]:
    response = client.get(base_url)
    lines = [v for k, v in response.headers if k.lower() == "set-cookie"]
    if not lines:
        return []
    return audit_cookies("\n".join(f"Set-Cookie: {line}" for line in lines))


def check_cors(client: LiveClient, base_url: str) -> list[Finding]:
    response = client.get(base_url, headers={"Origin": "https://gravion-cors-test.invalid"})
    return audit_cors(response.header_text())


def check_tls(client: LiveClient, base_url: str) -> list[Finding]:
    parts = urllib.parse.urlsplit(base_url)
    if parts.scheme != "https":
        return [_finding("tls", "Target is served over plain HTTP", "medium",
                         f"{base_url} uses http", "Serve the application over HTTPS with HSTS.")]
    if not client.in_scope(base_url):
        raise ScopeBlocked(f"out of scope, request not sent: {base_url}")
    context = ssl.create_default_context()
    with socket.create_connection((parts.hostname, parts.port or 443), timeout=client.timeout) as sock:
        with context.wrap_socket(sock, server_hostname=parts.hostname) as tls:
            version = tls.version() or ""
            cert = tls.getpeercert()
    findings = []
    if version in ("TLSv1", "TLSv1.1", "SSLv3"):
        findings.append(_finding("tls", f"Outdated TLS version negotiated: {version}", "medium",
                                 f"handshake negotiated {version}", "Disable TLS below 1.2."))
    not_after = cert.get("notAfter", "")
    if not_after:
        expiry = ssl.cert_time_to_seconds(not_after)
        days = (expiry - time.time()) / 86400
        if days < 0:
            findings.append(_finding("tls", "TLS certificate has expired", "high",
                                     f"certificate expired {abs(int(days))} days ago", "Renew the certificate."))
        elif days < 30:
            findings.append(_finding("tls", "TLS certificate expires soon", "low",
                                     f"certificate expires in {int(days)} days", "Schedule renewal."))
    client.evidence.append({"blocked": False, "method": "TLS", "url": base_url, "version": version})
    return findings


def check_methods(client: LiveClient, base_url: str) -> list[Finding]:
    response = client.request("OPTIONS", base_url, follow_redirects=False)
    allow = response.header("allow").upper()
    findings = []
    for method, severity in (("TRACE", "medium"), ("PUT", "medium"), ("DELETE", "medium")):
        if method in allow:
            findings.append(_finding("methods", f"HTTP {method} advertised in Allow header", severity,
                                     f"OPTIONS {base_url} -> Allow: {allow}",
                                     f"Disable {method} unless the application requires it."))
    return findings


_EXPOSED = (
    ("/.env", re.compile(r"^[A-Z_]+=", re.MULTILINE), "critical"),
    ("/.git/HEAD", re.compile(r"^ref: refs/"), "high"),
    ("/wp-config.php.bak", re.compile(r"DB_PASSWORD|define\("), "critical"),
    ("/config.php.bak", re.compile(r"<\?php"), "high"),
    ("/backup.sql", re.compile(r"CREATE TABLE|INSERT INTO", re.IGNORECASE), "critical"),
    ("/.DS_Store", re.compile(r"Bud1"), "low"),
)


def check_exposed_files(client: LiveClient, base_url: str) -> list[Finding]:
    findings = []
    for path, marker, severity in _EXPOSED:
        url = urllib.parse.urljoin(base_url, path)
        try:
            response = client.get(url, follow_redirects=False)
        except ScopeBlocked:
            raise
        except OSError:
            continue
        if response.status == 200 and marker.search(response.text):
            findings.append(_finding(
                "exposed-files", f"Sensitive file publicly reachable: {path}", severity,
                f"GET {url} -> 200 with expected content marker (content not stored)",
                "Remove the file from the web root and rotate any exposed secrets.",
                confidence=0.95,
            ))
    return findings


def check_directory_listing(client: LiveClient, base_url: str) -> list[Finding]:
    findings = []
    for path in ("/uploads/", "/files/", "/backup/", "/static/"):
        url = urllib.parse.urljoin(base_url, path)
        try:
            response = client.get(url, follow_redirects=False)
        except OSError:
            continue
        if response.status == 200 and "Index of /" in response.text:
            findings.append(_finding(
                "directory-listing", f"Directory listing enabled: {path}", "medium",
                f"GET {url} -> 200 with 'Index of /' marker",
                "Disable autoindex and serve an index page or 403 instead.",
            ))
    return findings


def check_jwt(client: LiveClient, base_url: str, *, token: str = "") -> list[Finding]:
    if not token:
        raise ValueError("jwt check needs a token from your own test account")
    return audit_jwt(token)


def check_auth_session(
    client: LiveClient, base_url: str, *, protected_url: str = "", cookie: str = ""
) -> list[Finding]:
    if not protected_url:
        raise ValueError("auth-session check needs --protected-url")
    anon = client.get(protected_url, follow_redirects=False)
    findings = []
    if cookie:
        authed = client.get(protected_url, headers={"Cookie": cookie}, follow_redirects=False)
        if anon.status == 200 and authed.status == 200 and anon.body == authed.body:
            findings.append(_finding(
                "auth-session", "Protected page returns identical content without a session", "high",
                f"GET {protected_url} anonymous and authenticated both 200 with identical body hash",
                "Require authentication server-side for this route.",
            ))
    elif anon.status == 200:
        findings.append(_finding(
            "auth-session", "Protected page reachable without a session (verify content)", "medium",
            f"GET {protected_url} anonymous -> 200",
            "Confirm the page holds no account data, or require authentication.",
            confidence=0.6,
        ))
    return findings


def check_idor(
    client: LiveClient,
    base_url: str,
    *,
    object_url: str = "",
    cookie_a: str = "",
    cookie_b: str = "",
    marker: str = "",
) -> list[Finding]:
    if not (object_url and cookie_a and cookie_b):
        raise ValueError("idor check needs --object-url and both test-account cookies (env vars)")
    owner = client.get(object_url, headers={"Cookie": cookie_a}, follow_redirects=False)
    other = client.get(object_url, headers={"Cookie": cookie_b}, follow_redirects=False)
    if other.status != 200:
        return []
    proof = bool(marker and marker in other.text) or (
        owner.status == 200 and owner.body == other.body and bool(owner.body)
    )
    if not proof:
        return [_finding(
            "idor", "Second test account received 200 for the first account's object (verify ownership)", "medium",
            f"GET {object_url} as account B -> 200, body differs from account A",
            "Verify server-side ownership checks on this object route.",
            confidence=0.55,
        )]
    return [_finding(
        "idor", "Broken object-level authorization between own test accounts", "high",
        f"GET {object_url} as account B -> 200 with account A's object content"
        + (" (marker matched)" if marker else " (identical body)"),
        "Enforce per-object ownership/permission checks server-side on every request.",
        confidence=0.95,
    )]


def _with_param(url: str, param: str, value: str) -> str:
    parts = urllib.parse.urlsplit(url)
    query = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
    query[param] = value
    return urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(query)))


def check_reflected_xss(
    client: LiveClient, base_url: str, *, url: str = "", param: str = "q"
) -> list[Finding]:
    target = url or base_url
    marker = "gravionxss7f3a<\"'"
    response = client.get(_with_param(target, param, marker), follow_redirects=False)
    if marker in response.text:
        return [_finding(
            "reflected-xss", f"Query parameter '{param}' reflects unencoded", "high",
            f"GET {target} with inert marker in '{param}' reflected verbatim (no script sent)",
            "Context-encode reflected values and add a restrictive CSP.",
            confidence=0.9,
        )]
    return []


def check_sqli_error(
    client: LiveClient, base_url: str, *, url: str = "", param: str = "id"
) -> list[Finding]:
    target = url or base_url
    baseline = client.get(_with_param(target, param, "1"), follow_redirects=False)
    probe = client.get(_with_param(target, param, "1'"), follow_redirects=False)
    if _SQL_ERROR.search(probe.text) and not _SQL_ERROR.search(baseline.text):
        return [_finding(
            "sqli-error", f"Database error surface via parameter '{param}'", "high",
            f"single-quote variant of '{param}' produced a database error absent from baseline "
            "(no data extracted)",
            "Use parameterized queries everywhere; never concatenate input into SQL.",
            confidence=0.85,
        )]
    return []


def check_ssrf_lab(
    client: LiveClient, base_url: str, *, url: str = "", param: str = "url", lab: bool = False
) -> list[Finding]:
    if not lab:
        raise ValueError("ssrf-lab check runs only with lab mode confirmed (--lab)")
    hits: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 - stdlib name
            hits.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"gravion-ssrf-marker")

        def log_message(self, *args):  # silence
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        listener = f"http://127.0.0.1:{server.server_address[1]}/gravion-ssrf-probe"
        client.get(_with_param(url or base_url, param, listener), follow_redirects=False)
        deadline = time.monotonic() + 3
        while not hits and time.monotonic() < deadline:
            time.sleep(0.05)
    finally:
        server.shutdown()
        server.server_close()
    if hits:
        return [_finding(
            "ssrf-lab", f"Server fetched an attacker-supplied URL via parameter '{param}'", "high",
            "lab listener received a request triggered by the parameter (no internal address probed)",
            "Allow-list fetch destinations and block private/loopback ranges server-side.",
            confidence=0.95,
        )]
    return []


RUNNERS = {
    "headers": check_headers,
    "cookies": check_cookies,
    "cors": check_cors,
    "tls": check_tls,
    "methods": check_methods,
    "exposed-files": check_exposed_files,
    "directory-listing": check_directory_listing,
    "jwt": check_jwt,
    "auth-session": check_auth_session,
    "idor": check_idor,
    "reflected-xss": check_reflected_xss,
    "sqli-error": check_sqli_error,
    "ssrf-lab": check_ssrf_lab,
}
