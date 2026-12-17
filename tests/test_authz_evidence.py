import hashlib
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gravion_hacker.authz import authz_test_plan, evaluate_authz_observations, outcome_from_status
from gravion_hacker.evidence import (
    build_evidence_manifest,
    disclosure_status,
    evidence_findings,
    verify_evidence_manifest,
)


class AuthzTests(unittest.TestCase):
    def test_cross_owner_read_allowed_is_high_idor(self):
        findings = evaluate_authz_observations(
            [{"actor": "acct-b", "resource": "invoice", "owner": "other", "action": "read",
              "expected": "deny", "status": 200}]
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "high")
        self.assertIn("object-level authorization", findings[0].title)

    def test_anonymous_delete_allowed_is_critical(self):
        findings = evaluate_authz_observations(
            [{"privilege": "anonymous", "resource": "post", "owner": "other", "action": "delete",
              "expected": "deny", "observed": "allow"}]
        )
        self.assertEqual(findings[0].severity, "critical")
        self.assertIn("Unauthenticated", findings[0].title)

    def test_low_privilege_admin_action_is_privilege_escalation(self):
        findings = evaluate_authz_observations(
            [{"privilege": "user", "resource": "user-admin", "owner": "none", "action": "admin",
              "expected": "deny", "observed": "allow"}]
        )
        self.assertIn("Privilege escalation", findings[0].title)

    def test_expected_deny_and_denied_is_clean(self):
        self.assertEqual(
            evaluate_authz_observations(
                [{"resource": "invoice", "owner": "other", "action": "read",
                  "expected": "deny", "status": 404}]
            ),
            [],
        )

    def test_redirect_and_server_error_are_inconclusive_not_bugs(self):
        for status in (302, 500, 429):
            findings = evaluate_authz_observations(
                [{"resource": "invoice", "owner": "other", "action": "read",
                  "expected": "deny", "status": status}]
            )
            self.assertEqual(findings[0].severity, "low")
            self.assertIn("Inconclusive", findings[0].title)
        self.assertEqual(outcome_from_status(True), "inconclusive")
        self.assertEqual(outcome_from_status("200"), "inconclusive")

    def test_duplicates_reported_once_with_count_and_labels_sanitised(self):
        case = {"actor": "b\n## injected", "resource": "invoice", "owner": "tenant",
                "action": "update", "expected": "deny", "observed": "allow"}
        findings = evaluate_authz_observations([case, dict(case), dict(case)])
        self.assertEqual(len(findings), 1)
        self.assertIn("Recorded 3 times", findings[0].evidence)
        self.assertNotIn("\n", findings[0].evidence)

    def test_invalid_observation_rejected(self):
        with self.assertRaises(ValueError):
            evaluate_authz_observations([{"resource": "x", "action": "execute", "expected": "deny", "status": 200}])
        with self.assertRaises(ValueError):
            evaluate_authz_observations([{"resource": "x", "action": "read", "expected": "maybe", "status": 200}])

    def test_plan_is_own_accounts_only_with_stop_condition(self):
        plan = authz_test_plan(["invoice", "invoice"])
        joined = " ".join(plan)
        self.assertIn("accounts", joined)
        self.assertIn("Stop at the first proof", joined)
        self.assertEqual(joined.count("signed out"), 1)
        with self.assertRaises(ValueError):
            authz_test_plan([])


class EvidenceTests(unittest.TestCase):
    def test_manifest_hashes_without_copying_content(self):
        manifest = build_evidence_manifest(
            [{"name": "headers.txt", "content": "HTTP/1.1 200 OK", "kind": "capture"}],
            scope_name="lab",
        )
        entry = manifest["items"][0]
        self.assertEqual(entry["sha256"], hashlib.sha256(b"HTTP/1.1 200 OK").hexdigest())
        self.assertNotIn("content", entry)
        self.assertTrue(manifest["share_ready"])

    def test_secret_shape_blocks_share_ready_and_becomes_finding(self):
        manifest = build_evidence_manifest(
            [{"name": "log.txt", "content": "api_key = 'sk-live-1234567890abcdef1234567890'"}]
        )
        self.assertFalse(manifest["share_ready"])
        findings = evidence_findings(manifest)
        self.assertEqual(findings[0].severity, "high")
        self.assertNotIn("sk-live", findings[0].evidence)

    def test_duplicate_name_different_content_flagged(self):
        manifest = build_evidence_manifest(
            [{"name": "a.txt", "content": "one"}, {"name": "a.txt", "content": "two"}]
        )
        self.assertFalse(manifest["share_ready"])
        self.assertTrue(manifest["problems"])

    def test_verify_detects_changed_and_missing_items(self):
        items = [{"name": "a.txt", "content": "one"}, {"name": "b.txt", "content": "two"}]
        manifest = build_evidence_manifest(items)
        self.assertEqual(verify_evidence_manifest(manifest, items), [])
        problems = verify_evidence_manifest(manifest, [{"name": "a.txt", "content": "changed"}])
        self.assertTrue(any("hash mismatch" in p for p in problems))
        self.assertTrue(any("missing" in p for p in problems))

    def test_disclosure_timeline_follow_up_and_next_action(self):
        status = disclosure_status(
            [{"stage": "discovered", "date": "2026-12-01"},
             {"stage": "reported", "date": "2026-12-02"}],
            today="2026-12-17",
        )
        self.assertEqual(status["current_stage"], "reported")
        self.assertEqual(status["days_since_last_event"], 15)
        self.assertTrue(status["follow_up_due"])

    def test_disclosure_rejects_backwards_stage_and_date(self):
        with self.assertRaises(ValueError):
            disclosure_status(
                [{"stage": "reported", "date": "2026-12-02"},
                 {"stage": "discovered", "date": "2026-12-03"}],
                today="2026-12-17",
            )
        with self.assertRaises(ValueError):
            disclosure_status(
                [{"stage": "discovered", "date": "2026-12-05"},
                 {"stage": "reported", "date": "2026-12-02"}],
                today="2026-12-17",
            )

    def test_closed_disclosure_never_follow_up_due(self):
        status = disclosure_status(
            [{"stage": "discovered", "date": "2026-11-01"},
             {"stage": "closed", "date": "2026-11-20"}],
            today="2026-12-17",
        )
        self.assertFalse(status["follow_up_due"])
        self.assertIn("No action owed", status["next_action"])


class CliTests(unittest.TestCase):
    def _run_cli(self, argv):
        from gravion_hacker.cli import main

        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def _temp_json(self, payload):
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump(payload, handle)
        handle.close()
        self.addCleanup(Path(handle.name).unlink)
        return handle.name

    def test_authz_cli_reports_idor_and_plan(self):
        path = self._temp_json(
            [{"resource": "invoice", "owner": "other", "action": "read", "expected": "deny", "status": 200}]
        )
        code, out, _ = self._run_cli(["authz", "--file", path])
        self.assertEqual(code, 0)
        self.assertIn("object-level authorization", out)
        code, out, _ = self._run_cli(["authz", "--plan", "invoice"])
        self.assertEqual(code, 0)
        self.assertIn("Stop at the first proof", out)
        code, _, err = self._run_cli(["authz"])
        self.assertEqual(code, 2)
        self.assertIn("--plan", err)

    def test_evidence_cli_gates_unredacted_items(self):
        clean = self._temp_json([{"name": "a.txt", "content": "HTTP/1.1 200 OK"}])
        code, out, _ = self._run_cli(["evidence", "--file", clean])
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["share_ready"])
        dirty = self._temp_json([{"name": "a.txt", "content": "password = 'correct-horse-battery'"}])
        code, out, err = self._run_cli(["evidence", "--file", dirty])
        self.assertEqual(code, 2)
        self.assertFalse(json.loads(out)["share_ready"])
        self.assertNotIn("correct-horse", out + err)

    def test_disclosure_cli(self):
        path = self._temp_json([{"stage": "reported", "date": "2026-12-01"}])
        code, out, _ = self._run_cli(["disclosure", "--file", path, "--today", "2026-12-17"])
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["follow_up_due"])

    def test_package_main_entrypoint_exists(self):
        # README documents `python -m gravion_hacker --help`.
        import gravion_hacker.__main__ as package_main

        self.assertTrue(callable(package_main.main))


if __name__ == "__main__":
    unittest.main()
