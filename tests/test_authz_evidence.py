import copy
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
        self.assertEqual(outcome_from_status("200 OK"), "inconclusive")
        self.assertEqual(outcome_from_status(200.0), "inconclusive")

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

    def test_string_status_reads_same_as_integer_status(self):
        # JSON exports routinely stringify the status; a recorded "200" on
        # another owner's resource is the same IDOR as integer 200, not an
        # inconclusive retest note.
        for status in ("200", " 200 "):
            findings = evaluate_authz_observations(
                [{"resource": "invoice", "owner": "other", "action": "read",
                  "expected": "deny", "status": status}]
            )
            self.assertEqual(findings[0].severity, "high")
            self.assertIn("object-level authorization", findings[0].title)
        self.assertEqual(
            evaluate_authz_observations(
                [{"resource": "invoice", "owner": "other", "action": "read",
                  "expected": "deny", "status": "403"}]
            ),
            [],
        )
        self.assertEqual(outcome_from_status("404"), "deny")

    def test_status_code_recorded_as_observed(self):
        findings = evaluate_authz_observations(
            [{"resource": "invoice", "owner": "other", "action": "read",
              "expected": "deny", "observed": 200}]
        )
        self.assertEqual(findings[0].severity, "high")
        findings = evaluate_authz_observations(
            [{"resource": "invoice", "owner": "other", "action": "read",
              "expected": "deny", "observed": "302"}]
        )
        self.assertIn("Inconclusive", findings[0].title)
        with self.assertRaises(ValueError):
            evaluate_authz_observations(
                [{"resource": "invoice", "action": "read", "expected": "deny", "observed": "allowed"}]
            )

    def test_contradictory_observed_and_status_rejected(self):
        # Both keys recorded must tell the same story: observed deny
        # beside status 200 used to score clean, burying a recorded
        # cross-owner allow, and allow beside 403 invented the bug.
        # A definitive status contradicting the outcome is a broken
        # record and is rejected; agreeing pairs and an inconclusive
        # status the researcher followed to the outcome still score.
        base = {"resource": "invoice", "owner": "other", "action": "read", "expected": "deny"}
        for extra in (
            {"observed": "deny", "status": 200},
            {"observed": "allow", "status": 403},
            {"observed": "inconclusive", "status": 200},
            {"observed": 200, "status": 403},
            {"observed": "allowed", "status": 200},
            {"observed": True, "status": 200},
        ):
            with self.assertRaises(ValueError, msg=str(extra)):
                evaluate_authz_observations([{**base, **extra}])
        findings = evaluate_authz_observations([{**base, "observed": "allow", "status": 200}])
        self.assertEqual(findings[0].severity, "high")
        self.assertEqual(
            evaluate_authz_observations([{**base, "observed": "deny", "status": 403}]), []
        )
        findings = evaluate_authz_observations([{**base, "observed": "allow", "status": 302}])
        self.assertEqual(findings[0].severity, "high")
        self.assertEqual(
            evaluate_authz_observations([{**base, "observed": "deny", "status": 302}]), []
        )

    def test_plan_accepts_single_resource_name(self):
        plan = authz_test_plan("invoice")
        joined = " ".join(plan)
        self.assertIn("account A's invoice", joined)
        self.assertEqual(joined.count("signed out"), 1)
        with self.assertRaises(ValueError):
            authz_test_plan(42)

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

    def test_duplicate_name_same_content_and_empty_item_flagged(self):
        manifest = build_evidence_manifest(
            [{"name": "a.txt", "content": "one"}, {"name": "a.txt", "content": "one"}]
        )
        self.assertFalse(manifest["share_ready"])
        self.assertTrue(any("duplicate evidence name" in p for p in manifest["problems"]))
        manifest = build_evidence_manifest([{"name": "a.txt", "content": ""}])
        self.assertFalse(manifest["share_ready"])
        self.assertTrue(any("empty evidence item" in p for p in manifest["problems"]))

    def test_verify_counts_copies_and_rejects_malformed_manifest(self):
        items = [{"name": "a.txt", "content": "one"}, {"name": "a.txt", "content": "one"}]
        manifest = build_evidence_manifest(items)
        problems = verify_evidence_manifest(manifest, [{"name": "a.txt", "content": "one"}])
        self.assertTrue(any("copy count mismatch" in p for p in problems))
        for malformed in ("nope", {"items": "nope"}, {"items": [{"name": "a.txt"}]}):
            with self.assertRaises(ValueError):
                verify_evidence_manifest(malformed, [{"name": "a.txt", "content": "one"}])
        with self.assertRaises(ValueError):
            evidence_findings("nope")

    def test_verify_checks_summary_fields_against_tampering(self):
        items = [{"name": "a.txt", "content": "one"}, {"name": "b.txt", "content": "two!"}]
        manifest = build_evidence_manifest(items)
        self.assertEqual(verify_evidence_manifest(manifest, items), [])
        tampers = [
            ("manifest_sha256", "0" * 64, "manifest_sha256 mismatch"),
            ("item_count", 99, "item_count mismatch"),
            ("item_count", "2", "item_count mismatch"),
            ("total_bytes", 9999, "total_bytes mismatch"),
        ]
        for field, value, note in tampers:
            tampered = copy.deepcopy(manifest)
            tampered[field] = value
            problems = verify_evidence_manifest(tampered, items)
            self.assertTrue(any(note in p for p in problems), (field, problems))
        missing = copy.deepcopy(manifest)
        del missing["manifest_sha256"]
        self.assertTrue(
            any("manifest_sha256 mismatch" in p for p in verify_evidence_manifest(missing, items))
        )
        # Entry size tampered with the total fixed up to match: the
        # supplied content length still exposes it.
        resized = copy.deepcopy(manifest)
        resized["items"][0]["bytes"] = 999
        resized["total_bytes"] = 999 + len("two!")
        problems = verify_evidence_manifest(resized, items)
        self.assertTrue(any("bytes mismatch" in p for p in problems), problems)
        self.assertFalse(any("total_bytes" in p for p in problems), problems)
        bad_size = copy.deepcopy(manifest)
        bad_size["items"][0]["bytes"] = "3"
        self.assertTrue(
            any("bytes must be a whole number" in p for p in verify_evidence_manifest(bad_size, items))
        )

    def test_verify_recomputes_redaction_and_share_ready(self):
        items = [
            {
                "name": "log.txt",
                "content": "api_key = 'sk-live-1234567890abcdef1234567890'",
                "kind": "capture",
                "source": "lab-proxy",
            }
        ]
        manifest = build_evidence_manifest(items, scope_name="local-lab")
        self.assertEqual(manifest["items"][0]["redaction"], "needs-review")
        self.assertFalse(manifest["share_ready"])
        self.assertEqual(verify_evidence_manifest(manifest, items), [])
        # Flipping the verdict to clean, clearing the shapes and claiming
        # share-ready must not vouch for the unredacted capture.
        flipped = copy.deepcopy(manifest)
        flipped["items"][0]["redaction"] = "clean"
        flipped["items"][0]["secret_shapes"] = []
        flipped["share_ready"] = True
        problems = verify_evidence_manifest(flipped, items)
        self.assertTrue(any("redaction mismatch" in p for p in problems), problems)
        self.assertTrue(any("share_ready mismatch" in p for p in problems), problems)
        for mutate, note in (
            (lambda m: m["items"][0].update(redaction="clean"), "redaction mismatch"),
            (lambda m: m["items"][0].update(secret_shapes=[]), "redaction mismatch"),
            (lambda m: m.update(share_ready=True), "share_ready mismatch"),
            (lambda m: m.update(share_ready=1), "share_ready mismatch"),
            (lambda m: m.pop("share_ready"), "share_ready mismatch"),
        ):
            tampered = copy.deepcopy(manifest)
            mutate(tampered)
            problems = verify_evidence_manifest(tampered, items)
            self.assertTrue(any(note in p for p in problems), problems)
        # The reverse forgery is named too: a clean capture dressed up
        # as needs-review does not verify either.
        clean_items = [{"name": "a.txt", "content": "one"}]
        clean_manifest = build_evidence_manifest(clean_items)
        self.assertEqual(verify_evidence_manifest(clean_manifest, clean_items), [])
        dressed = copy.deepcopy(clean_manifest)
        dressed["items"][0]["redaction"] = "needs-review"
        dressed["items"][0]["secret_shapes"] = ["api key"]
        dressed["share_ready"] = False
        problems = verify_evidence_manifest(dressed, clean_items)
        self.assertTrue(any("redaction mismatch" in p for p in problems), problems)
        self.assertTrue(any("share_ready mismatch" in p for p in problems), problems)

    def test_verify_names_scope_kind_source_and_problems_tamper(self):
        items = [
            {"name": "log.txt", "content": "hello", "kind": "capture", "source": "lab-proxy"}
        ]
        manifest = build_evidence_manifest(items, scope_name="local-lab")
        self.assertEqual(verify_evidence_manifest(manifest, items, scope_name="local-lab"), [])
        for mutate, note in (
            (lambda m: m["items"][0].update(kind="note"), "kind mismatch"),
            (lambda m: m["items"][0].update(source="local"), "source mismatch"),
            (lambda m: m["items"][0].pop("kind"), "kind mismatch"),
            (lambda m: m.update(problems=["fake problem"]), "problems mismatch"),
            (lambda m: m.update(problems="oops"), "problems mismatch"),
            (lambda m: m.pop("problems"), "problems mismatch"),
            # Scope is bound into the manifest digest, so re-labelling
            # the authorized scope breaks the summary digest.
            (lambda m: m.update(scope="customer-prod"), "manifest_sha256 mismatch"),
            (lambda m: m.pop("scope"), "scope mismatch"),
        ):
            tampered = copy.deepcopy(manifest)
            mutate(tampered)
            problems = verify_evidence_manifest(tampered, items)
            self.assertTrue(any(note in p for p in problems), problems)
        # A scope edit with the digest recomputed to match is caught
        # when the caller states the authorized scope.
        forged = copy.deepcopy(manifest)
        forged["scope"] = "customer-prod"
        forged["manifest_sha256"] = hashlib.sha256(
            f"scope:customer-prod\nlog.txt:{forged['items'][0]['sha256']}".encode()
        ).hexdigest()
        problems = verify_evidence_manifest(forged, items, scope_name="local-lab")
        self.assertTrue(any("scope mismatch" in p for p in problems), problems)
        # Clearing recorded problems is named, and the genuine problem
        # itself is still reported exactly once.
        dup_items = [{"name": "a.txt", "content": "one"}, {"name": "a.txt", "content": "one"}]
        dup_manifest = build_evidence_manifest(dup_items)
        self.assertEqual(
            verify_evidence_manifest(dup_manifest, dup_items), ["duplicate evidence name: a.txt"]
        )
        cleared = copy.deepcopy(dup_manifest)
        cleared["problems"] = []
        cleared["share_ready"] = True
        problems = verify_evidence_manifest(cleared, dup_items)
        self.assertEqual(problems.count("duplicate evidence name: a.txt"), 1, problems)
        self.assertTrue(any("problems mismatch" in p for p in problems), problems)
        self.assertTrue(any("share_ready mismatch" in p for p in problems), problems)
        # Reordered duplicate copies with different kinds pair up
        # correctly instead of inventing a kind mismatch.
        kind_items = [
            {"name": "a.txt", "content": "one", "kind": "capture"},
            {"name": "a.txt", "content": "one", "kind": "note"},
        ]
        kind_manifest = build_evidence_manifest(kind_items)
        problems = verify_evidence_manifest(kind_manifest, list(reversed(kind_items)))
        self.assertFalse(any("kind mismatch" in p for p in problems), problems)

    def test_evidence_findings_string_problem_is_one_finding(self):
        findings = evidence_findings({"problems": "oops bad", "items": []})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].evidence, "oops bad")
        self.assertEqual(evidence_findings({"problems": "", "items": []}), [])
        findings = evidence_findings({"problems": ["x", "y"], "items": []})
        self.assertEqual([f.evidence for f in findings], ["x", "y"])
        findings = evidence_findings(
            {"problems": [], "items": [{"name": "a.txt", "redaction": "needs-review",
                                        "secret_shapes": "api key"}]}
        )
        self.assertEqual(len(findings), 1)
        self.assertIn("contains api key;", findings[0].evidence)
        for malformed in (
            {"problems": {"a": 1}},
            {"problems": [42]},
            {"items": "abc"},
            {"items": [42]},
            {"items": [{"redaction": "needs-review", "secret_shapes": [1]}]},
        ):
            with self.assertRaises(ValueError):
                evidence_findings(malformed)

    def test_evidence_findings_forged_clean_verdict_still_flags_shapes(self):
        # A clean verdict cannot silence recorded secret shapes: the
        # shapes are the finding, whatever the verdict claims.
        for verdict in ("clean", "ok", None):
            entry = {"name": "cap.txt", "secret_shapes": ["AWS access key id"]}
            if verdict is not None:
                entry["redaction"] = verdict
            findings = evidence_findings({"problems": [], "items": [entry]})
            self.assertEqual(len(findings), 1, verdict)
            self.assertEqual(findings[0].severity, "high")
            self.assertIn("AWS access key id", findings[0].evidence)
            self.assertIn("contradicts", findings[0].evidence)
        # Bare-string shapes under a clean verdict flag the same way,
        # and malformed shapes are rejected even under a clean verdict.
        findings = evidence_findings(
            {"problems": [], "items": [{"name": "a.txt", "redaction": "clean",
                                        "secret_shapes": "api key"}]}
        )
        self.assertEqual(len(findings), 1)
        with self.assertRaises(ValueError):
            evidence_findings(
                {"problems": [], "items": [{"name": "a.txt", "redaction": "clean",
                                            "secret_shapes": 123}]}
            )
        # An unknown or missing verdict with no shapes is malformed,
        # never read as clean.
        for entry in ({"name": "a.txt", "redaction": "ok", "secret_shapes": []},
                      {"name": "a.txt", "secret_shapes": []}):
            with self.assertRaises(ValueError):
                evidence_findings({"problems": [], "items": [entry]})
        # Honest manifests are unchanged: clean stays silent and
        # needs-review flags exactly once, with no contradiction note.
        honest_clean = build_evidence_manifest([{"name": "a.txt", "content": "hello"}])
        self.assertEqual(evidence_findings(honest_clean), [])
        honest_flagged = build_evidence_manifest(
            [{"name": "a.txt", "content": "AKIAIOSFODNN7EXAMPLE"}]
        )
        findings = evidence_findings(honest_flagged)
        self.assertEqual(len(findings), 1)
        self.assertNotIn("contradicts", findings[0].evidence)

    def test_evidence_findings_blank_and_duplicate_shape_names(self):
        # [""] under a clean verdict flagged a contradiction
        # naming nothing (a bare "" meant no shapes), blank
        # problems became findings with empty evidence, and a
        # shape listed twice was named twice.
        clean = {"problems": ["", "  "], "items": [
            {"name": "a.txt", "redaction": "clean", "secret_shapes": ["", "  "]}]}
        self.assertEqual(evidence_findings(clean), [])
        findings = evidence_findings({"problems": ["", "real problem"], "items": [
            {"name": "a.txt", "redaction": "needs-review",
             "secret_shapes": ["api key", " api key ", "", "token"]}]})
        self.assertEqual([f.evidence for f in findings if f.severity == "medium"],
                         ["real problem"])
        flagged = [f for f in findings if f.severity == "high"]
        self.assertEqual(len(flagged), 1)
        self.assertIn("contains api key, token;", flagged[0].evidence)
        # needs-review with only blank names still flags, with
        # the generic shape wording, and a blank item name
        # falls back instead of leaving a dangling title.
        findings = evidence_findings({"items": [
            {"name": " ", "redaction": "needs-review", "secret_shapes": [""]}]})
        self.assertEqual(len(findings), 1)
        self.assertIn("secret-shaped value", findings[0].evidence)
        self.assertTrue(findings[0].title.endswith(": item"))

    def test_disclosure_rejects_garbage_date_and_bad_follow_up_window(self):
        with self.assertRaises(ValueError):
            disclosure_status(
                [{"stage": "reported", "date": "2026-12-01garbage"}], today="2026-12-17"
            )
        status = disclosure_status(
            [{"stage": "reported", "date": "2026-12-01T10:30:00"}], today="2026-12-17"
        )
        self.assertEqual(status["last_event_date"], "2026-12-01")
        for bad_window in (True, 1.5, "14"):
            with self.assertRaises(ValueError):
                disclosure_status(
                    [{"stage": "reported", "date": "2026-12-01"}],
                    today="2026-12-17",
                    follow_up_after_days=bad_window,
                )

    def test_disclosure_rejects_compact_and_week_date_forms(self):
        # fromisoformat accepts compact and week spellings, but the
        # contract is YYYY-MM-DD: "2026-W49" silently became its
        # Monday, a disclosure date the record never stated.
        for bad in ("20261201", "2026-W49-2", "2026-W49", "20261201T100000", 20261201):
            with self.assertRaises(ValueError, msg=repr(bad)):
                disclosure_status(
                    [{"stage": "reported", "date": bad}], today="2027-01-01"
                )
        for good in ("2026-12-01", "2026-12-01T10:30:00Z", "2026-12-01 10:30"):
            status = disclosure_status(
                [{"stage": "reported", "date": good}], today="2026-12-17"
            )
            self.assertEqual(status["last_event_date"], "2026-12-01")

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

    def test_disclosure_warns_on_skipped_stages(self):
        # A gap in the timeline (discovered straight to
        # closed, or a record starting at fixed) used to
        # pass silently, misstating the disclosure record
        # exactly as a backwards stage would; skipped
        # stages are now named in warnings while the
        # timeline itself still validates, since a vendor
        # may genuinely fix without acknowledging.
        status = disclosure_status(
            [{"stage": "discovered", "date": "2026-12-01"},
             {"stage": "closed", "date": "2026-12-10"}],
            today="2026-12-17",
        )
        self.assertEqual(status["current_stage"], "closed")
        self.assertEqual(len(status["warnings"]), 1)
        self.assertIn("reported, acknowledged, fixed, retested", status["warnings"][0])
        status = disclosure_status(
            [{"stage": "reported", "date": "2026-12-01"},
             {"stage": "fixed", "date": "2026-12-10"}],
            today="2026-12-17",
        )
        self.assertEqual(len(status["warnings"]), 2)
        self.assertIn("discovered", status["warnings"][0])
        self.assertIn("acknowledged", status["warnings"][1])
        status = disclosure_status(
            [{"stage": "discovered", "date": "2026-12-01"},
             {"stage": "reported", "date": "2026-12-02"},
             {"stage": "acknowledged", "date": "2026-12-03"}],
            today="2026-12-17",
        )
        self.assertEqual(status["warnings"], [])

    def test_disclosure_warns_on_duplicate_stage(self):
        # A stage recorded twice (a follow-up logged
        # as a fresh report, or the same event entered
        # twice) used to pass silently; it is now named
        # in warnings while the latest date still stands,
        # since re-reporting after silence is legitimate.
        status = disclosure_status(
            [{"stage": "discovered", "date": "2026-12-01"},
             {"stage": "reported", "date": "2026-12-02"},
             {"stage": "reported", "date": "2026-12-05"}],
            today="2026-12-06",
        )
        self.assertEqual(status["current_stage"], "reported")
        self.assertEqual(status["last_event_date"], "2026-12-05")
        self.assertEqual(len(status["warnings"]), 1)
        self.assertIn("'reported' recorded more than once", status["warnings"][0])
        self.assertIn("events 1 and 2", status["warnings"][0])
        # Triple recording warns per repeat; a clean
        # timeline still warns about nothing.
        status = disclosure_status(
            [{"stage": "reported", "date": "2026-12-01"},
             {"stage": "reported", "date": "2026-12-02"},
             {"stage": "reported", "date": "2026-12-03"}],
            today="2026-12-06",
        )
        dup = [w for w in status["warnings"] if "more than once" in w]
        self.assertEqual(len(dup), 2)
        status = disclosure_status(
            [{"stage": "discovered", "date": "2026-12-01"},
             {"stage": "reported", "date": "2026-12-02"},
             {"stage": "acknowledged", "date": "2026-12-03"}],
            today="2026-12-06",
        )
        self.assertEqual(status["warnings"], [])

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
