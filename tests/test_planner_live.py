"""Planner + authorized live engine tests against a local fixture server."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gravion_hacker.cli import main
from gravion_hacker.live import ScopeBlocked, ScopeRule
from gravion_hacker.planner import PlannerSession


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, status, body=b"", headers=()):
        self.send_response(status)
        for key, value in headers:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):  # noqa: N802
        self._send(200, b"", [("Allow", "GET, OPTIONS, TRACE, DELETE")])

    def do_GET(self):  # noqa: N802
        parts = urlsplit(self.path)
        query = parse_qs(parts.query)
        cookie = self.headers.get("Cookie", "")
        if parts.path == "/":
            self._send(200, b"<html>lab</html>", [
                ("Set-Cookie", "session=abc123; Path=/"),
                ("Access-Control-Allow-Origin", self.headers.get("Origin", "*")),
                ("Access-Control-Allow-Credentials", "true"),
            ])
        elif parts.path == "/.env":
            self._send(200, b"APP_KEY=should-not-be-stored\n")
        elif parts.path == "/uploads/":
            self._send(200, b"<title>Index of /uploads</title>")
        elif parts.path == "/search":
            self._send(200, ("results for " + query.get("q", [""])[0]).encode())
        elif parts.path == "/item":
            value = query.get("id", [""])[0]
            if "'" in value:
                self._send(500, b"You have an error in your SQL syntax; check the manual")
            else:
                self._send(200, b"item 1")
        elif parts.path == "/fetch":
            target = query.get("url", [""])[0]
            if target:
                try:
                    urllib.request.urlopen(target, timeout=3).read()
                except Exception:
                    pass
            self._send(200, b"fetched")
        elif parts.path == "/account":
            self._send(200, b"account page")  # intentionally unprotected
        elif parts.path == "/api/orders/1":
            if "session=a" in cookie or "session=b" in cookie:
                self._send(200, b'{"order": 1, "owner_marker": "acct-a-order"}')
            else:
                self._send(401, b"login required")
        else:
            self._send(404, b"not found")


class PlannerLiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), Fixture)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.lab = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def make_session(self):
        return PlannerSession.start(
            scope_name="local-lab",
            owner="Priyanshu Kumar Thakur",
            targets=[urlsplit(self.lab).netloc],
            base_url=self.lab + "/",
            authorized=True,
        )

    def test_scope_rule_matching(self):
        rule = ScopeRule.parse("*.example.com/app")
        self.assertTrue(rule.allows("https://api.example.com/app/x"))
        self.assertFalse(rule.allows("https://example.com/app/x"))
        self.assertFalse(rule.allows("https://api.example.com/admin"))
        self.assertFalse(rule.allows("https://evil-example.com/app/x"))
        self.assertTrue(ScopeRule.parse("127.0.0.1:8080").allows("http://127.0.0.1:8080/"))
        self.assertFalse(ScopeRule.parse("127.0.0.1:8080").allows("http://127.0.0.1:9090/"))

    def test_session_requires_authorization_and_in_scope_base(self):
        with self.assertRaises(PermissionError):
            PlannerSession.start(scope_name="x", owner="y", targets=["example.com"],
                                 base_url="https://example.com/", authorized=False)
        with self.assertRaises(PermissionError):
            PlannerSession.start(scope_name="x", owner="y", targets=["example.com"],
                                 base_url="https://other.example.net/", authorized=True)

    def test_out_of_scope_and_unsafe_method_hard_blocked(self):
        client = self.make_session().client(rate_per_second=100)
        with self.assertRaises(ScopeBlocked):
            client.get("https://example.com/")
        with self.assertRaises(ScopeBlocked):
            client.request("POST", self.lab + "/")
        self.assertEqual([e["blocked"] for e in client.evidence], [True, True])

    def test_rate_limit_paces_requests(self):
        client = self.make_session().client(rate_per_second=20)
        started = time.monotonic()
        for _ in range(3):
            client.get(self.lab + "/")
        self.assertGreaterEqual(time.monotonic() - started, 0.09)

    def test_live_checks_against_lab(self):
        session = self.make_session()
        client = session.client(rate_per_second=100)
        headers = session.run_check("headers", client=client)
        self.assertTrue(any("content-security-policy" in f.title for f in headers))
        self.assertTrue(session.run_check("cookies", client=client))
        self.assertTrue(session.run_check("cors", client=client))
        methods = session.run_check("methods", client=client)
        self.assertIn("HTTP TRACE advertised in Allow header", {f.title for f in methods})
        exposed = session.run_check("exposed-files", client=client)
        self.assertTrue(any("/.env" in f.title for f in exposed))
        self.assertTrue(all("should-not-be-stored" not in f.evidence for f in exposed))
        listing = session.run_check("directory-listing", client=client)
        self.assertTrue(any("/uploads/" in f.title for f in listing))
        self.assertEqual(session.task("headers").status, "done")
        for entry in session.evidence:
            if not entry.get("blocked"):
                self.assertNotIn("abc123", json.dumps(entry))

    def test_validation_checks(self):
        session = self.make_session()
        client = session.client(rate_per_second=100)
        xss = session.run_check("reflected-xss", client=client, url=self.lab + "/search", param="q")
        self.assertEqual(xss[0].severity, "high")
        sqli = session.run_check("sqli-error", client=client, url=self.lab + "/item", param="id")
        self.assertIn("error surface", sqli[0].title)
        auth = session.run_check("auth-session", client=client,
                                 protected_url=self.lab + "/account", cookie="session=a")
        self.assertEqual(auth[0].severity, "high")
        idor = session.run_check("idor", client=client, object_url=self.lab + "/api/orders/1",
                                 cookie_a="session=a", cookie_b="session=b", marker="acct-a-order")
        self.assertEqual(idor[0].severity, "high")
        with self.assertRaises(ValueError):
            session.run_check("ssrf-lab", client=client, url=self.lab + "/fetch", param="url", lab=False)
        ssrf = session.run_check("ssrf-lab", client=client, url=self.lab + "/fetch", param="url", lab=True)
        self.assertEqual(ssrf[0].severity, "high")

    def test_next_steps_and_save_resume(self):
        session = self.make_session()
        self.assertEqual(session.next_steps()[0]["phase"], "recon")
        session.mark("headers", "done")
        session.mark("tls", "skipped", note="plain http lab")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "session.json"
            session.save(path)
            loaded = PlannerSession.load(path)
        self.assertEqual(loaded.task("headers").status, "done")
        self.assertEqual(loaded.phase, "recon")
        self.assertIn("local-lab", loaded.report("markdown"))

    def test_cli_plan_flow(self):
        host = urlsplit(self.lab).netloc
        with tempfile.TemporaryDirectory() as tmp:
            session_file = str(Path(tmp) / "s.json")
            base = ["plan", "start", "--session", session_file, "--scope-name", "lab",
                    "--owner", "Priyanshu Kumar Thakur", "--target", host,
                    "--base-url", self.lab + "/"]
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(base), 2)  # no authorization confirm
                self.assertEqual(main([*base, "--authorized-confirm"]), 0)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(main(["plan", "next", "--session", session_file]), 0)
            self.assertIn("headers", out.getvalue())
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(
                    main(["plan", "run", "--session", session_file, "--check", "headers", "--rate", "100"]), 2)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(
                    main(["plan", "run", "--session", session_file, "--check", "exposed-files",
                          "--rate", "100", "--authorized-confirm"]), 0)
            self.assertIn(".env", out.getvalue())
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(main(["plan", "status", "--session", session_file]), 0)
            self.assertGreaterEqual(json.loads(out.getvalue())["findings"], 1)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(main(["--format", "json", "plan", "report", "--session", session_file]), 0)
            self.assertEqual(json.loads(out.getvalue())["scope"], "lab")


if __name__ == "__main__":
    unittest.main()
