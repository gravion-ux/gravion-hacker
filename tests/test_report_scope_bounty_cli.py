import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gravion_hacker.bounty import SEVEN_QUESTION_GATE, report_draft
from gravion_hacker.cli import main
from gravion_hacker.findings import Finding
from gravion_hacker.report import ETHICAL_NOTE, report_json, report_markdown
from gravion_hacker.scope import AuthorizationRecord, require_authorization


class ReportTests(unittest.TestCase):
    def test_json_report_has_ethics_and_counts(self):
        data = json.loads(report_json([Finding("headers", "Demo", "low", "e", "r")], scope_name="lab"))
        self.assertEqual(data["scope"], "lab")
        self.assertEqual(data["summary"]["low"], 1)
        self.assertIn("authorized", data["ethical_use"])

    def test_markdown_report(self):
        text = report_markdown([], scope_name="lab")
        self.assertIn("Gravion Hacker", text)
        self.assertIn(ETHICAL_NOTE, text)


class ScopeBountyTests(unittest.TestCase):
    def test_authorization_gate_blocks_incomplete_record(self):
        with self.assertRaises(PermissionError):
            require_authorization(AuthorizationRecord(scope_name="", owner="", targets=[], authorized=False))

    def test_authorization_gate_passes_complete_record(self):
        require_authorization(
            AuthorizationRecord(
                scope_name="lab", owner="Priyanshu Kumar Thakur", targets=["localhost"], authorized=True
            )
        )

    def test_report_draft_is_manual_only(self):
        draft = report_draft(
            title="Demo finding",
            program="Lab program",
            asset="localhost",
            severity="low",
            summary="Synthetic summary.",
            steps=["Open the local lab page."],
            impact="No real-world impact.",
            remediation="Apply the fix.",
        )
        self.assertIn("manual review and submission", draft)
        self.assertEqual(len(SEVEN_QUESTION_GATE), 7)


class FindingIntegrityTests(unittest.TestCase):
    def test_non_finite_numbers_rejected_by_name(self):
        # NaN confidence used to clamp to 1.0, reading garbage
        # as full certainty; NaN score poisoned priority and
        # JSON output. Both are rejected by name now, while
        # finite out-of-range values still clamp.
        for kwargs in (
            {"confidence": float("nan")},
            {"confidence": float("inf")},
            {"confidence": True},
            {"confidence": "high"},
            {"score": float("nan")},
            {"score": float("-inf")},
            {"priority": float("nan")},
        ):
            with self.assertRaises(ValueError, msg=kwargs):
                Finding("m", "t", "high", "e", "r", **kwargs)
        clamped = Finding("m", "t", "high", "e", "r", score=99.0, confidence=2.0)
        self.assertEqual((clamped.score, clamped.confidence, clamped.priority), (10.0, 1.0, 10.0))
        zero = Finding("m", "t", "high", "e", "r", confidence=0.0)
        self.assertEqual((zero.confidence, zero.priority), (0.0, 0.0))

    def test_severity_case_folds_and_effort_is_validated(self):
        # "High" crashed the model (and any hand-written
        # findings file the CLI loaded) while an invented
        # remediation_effort exported verbatim and was priced
        # as medium by correlation. Case folds, garbage is
        # rejected by name, a missing effort is the default.
        from gravion_hacker.findings import cvss_style_score

        finding = Finding("m", "t", " High ", "e", "r", remediation_effort="LOW")
        self.assertEqual((finding.severity, finding.remediation_effort), ("high", "low"))
        self.assertEqual(finding.score, 7.5)
        self.assertEqual(cvss_style_score("CRITICAL"), 9.0)
        for effort in (None, "", "  "):
            self.assertEqual(
                Finding("m", "t", "low", "e", "r", remediation_effort=effort).remediation_effort,
                "medium",
            )
        for kwargs in (
            {"severity": "severe"},
            {"severity": None},
            {"remediation_effort": "banana"},
            {"remediation_effort": 123},
        ):
            severity = kwargs.pop("severity", "low")
            with self.assertRaises(ValueError, msg=kwargs):
                Finding("m", "t", severity, "e", "r", **kwargs)

    def test_bare_string_sources_and_references_are_one_entry(self):
        finding = Finding(
            "m", "t", "high", "e", "r", sources="cors", references="https://example.invalid/advisory"
        )
        self.assertEqual(finding.to_dict()["sources"], ["cors"])
        self.assertEqual(finding.to_dict()["references"], ["https://example.invalid/advisory"])
        mixed = Finding("m", "t", "high", "e", "r", sources=["cors", 7, None], references=())
        self.assertEqual(mixed.sources, ["cors"])
        self.assertEqual(mixed.references, [])

    def test_report_draft_bare_string_steps_is_one_step(self):
        draft = report_draft(
            title="Demo finding",
            program="Lab program",
            asset="localhost",
            severity="low",
            summary="Synthetic summary.",
            steps="Open the local lab page.",
            impact="No real-world impact.",
            remediation="Apply the fix.",
        )
        self.assertIn("1. Open the local lab page.", draft)
        self.assertNotIn("2. p", draft)
        with self.assertRaises(ValueError):
            report_draft(
                title="t",
                program="p",
                asset="a",
                severity="low",
                summary="s",
                steps=None,
                impact="i",
                remediation="r",
            )


class CliTests(unittest.TestCase):
    def test_cli_checklists(self):
        self.assertEqual(main(["checklists"]), 0)

    def test_cli_authorize_rejects_coerced_gate_values(self):
        # The authorization gate judges the JSON values
        # as written: a string "false" is not an
        # authorization, a bare string is not a target
        # list, and non-string fields stay malformed.
        # Coercing them on load would let each record
        # below pass a gate it never satisfied, and a
        # non-object or unparseable file must fail the
        # gate cleanly instead of crashing.
        valid = {
            "scope_name": "lab",
            "owner": "me",
            "targets": ["example.com"],
            "authorized": True,
            "notes": "lab only",
        }
        rejected = [
            {**valid, "authorized": "false"},
            {**valid, "targets": "example.com"},
            {**valid, "targets": None},
            {**valid, "notes": ["lab only"]},
            {**valid, "scope_name": 123},
            ["lab"],
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "record.json"
            for payload in rejected:
                path.write_text(json.dumps(payload), encoding="utf-8")
                self.assertEqual(main(["authorize", "--file", str(path)]), 2, payload)
            path.write_text("not json", encoding="utf-8")
            self.assertEqual(main(["authorize", "--file", str(path)]), 2)
            path.write_text(json.dumps(valid), encoding="utf-8")
            self.assertEqual(main(["authorize", "--file", str(path)]), 0)

    def test_cli_ai_explain_survives_non_finite_and_bare_string_rows(self):
        # The JSON parser accepts NaN/Infinity literals: a
        # hand-written report carrying them (or a bare-string
        # sources, or a recorded 0 confidence) must load with
        # defaults/zeros intact, not crash or inflate.
        payload = (
            '{"findings": [{"module": "cors", "title": "Demo", "severity": "high",'
            ' "evidence": "e", "remediation": "r", "score": NaN, "confidence": 0,'
            ' "sources": "cors"}]}'
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            path.write_text(payload, encoding="utf-8")
            self.assertEqual(main(["ai", "explain", "--file", str(path)]), 0)

    def test_cli_ai_loader_severity_null_blank_and_invented(self):
        # str() coercion turned a null severity into
        # "None" and 123/["high"] into their spellings,
        # crashing the loader with a bare traceback.
        # Null/blank/missing is the info default, a real
        # string folds case, and an invented or
        # non-string value is rejected by name (exit 2)
        # instead of silently downgrading to info.
        base = {"module": "cors", "title": "Demo", "evidence": "e", "remediation": "r"}
        cases = [
            ({}, 0, "[info] Demo"),
            ({"severity": None}, 0, "[info] Demo"),
            ({"severity": ""}, 0, "[info] Demo"),
            ({"severity": "  "}, 0, "[info] Demo"),
            ({"severity": " High "}, 0, "[high] Demo"),
            ({"severity": "severe"}, 2, "unknown severity: 'severe'"),
            ({"severity": 123}, 2, "unknown severity: 123"),
            ({"severity": True}, 2, "unknown severity: True"),
            ({"severity": ["high"]}, 2, "unknown severity: ['high']"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            for extra, expected_rc, expected_text in cases:
                path.write_text(json.dumps({"findings": [{**base, **extra}]}), encoding="utf-8")
                stdout, stderr = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    rc = main(["ai", "explain", "--file", str(path)])
                self.assertEqual(rc, expected_rc, extra)
                self.assertIn(expected_text, stdout.getvalue() + stderr.getvalue(), extra)

    def test_cli_ai_loader_text_null_defaults_and_non_string_named(self):
        # str() coercion rendered title null as "None",
        # module ["cors"] as "['cors']" and remediation
        # 123 as "123", bypassing the model's own
        # by-name text validation. Null is missing and
        # takes the field default; a non-string value
        # is rejected by name with exit 2.
        base = {"module": "cors", "title": "Demo", "severity": "high", "evidence": "e", "remediation": "r"}
        cases = [
            ({"title": None}, 0, "[high] Finding"),
            ({"module": None, "evidence": None, "remediation": None}, 0, "[high] Demo"),
            ({"title": 123}, 2, "title must be a string, got 123"),
            ({"module": ["cors"]}, 2, "module must be a string, got ['cors']"),
            ({"evidence": {"x": 1}}, 2, "evidence must be a string, got {'x': 1}"),
            ({"remediation": True}, 2, "remediation must be a string, got True"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            for extra, expected_rc, expected_text in cases:
                path.write_text(json.dumps({"findings": [{**base, **extra}]}), encoding="utf-8")
                stdout, stderr = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    rc = main(["ai", "explain", "--file", str(path)])
                self.assertEqual(rc, expected_rc, extra)
                combined = stdout.getvalue() + stderr.getvalue()
                self.assertIn(expected_text, combined, extra)
                self.assertNotIn("None", combined, extra)

    def test_cli_ai_loader_malformed_and_wrong_shape_clean_exit_2(self):
        # The JSON parse sat outside the loader's try:
        # malformed JSON, a list/scalar top level and
        # findings null crashed with bare tracebacks,
        # while findings as a string or object silently
        # loaded as zero findings. All are now named
        # errors with exit 2; findings null/missing is
        # the empty default.
        cases = [
            ("{not json", 2, "ai: report is not valid JSON"),
            ("[]", 2, "ai: report must be a JSON object"),
            ('[{"title": "t"}]', 2, "ai: report must be a JSON object"),
            ("42", 2, "ai: report must be a JSON object"),
            ('"text"', 2, "ai: report must be a JSON object"),
            ('{"findings": "abc"}', 2, "ai: findings must be a list, got 'abc'"),
            ('{"findings": {"title": "t"}}', 2, "ai: findings must be a list"),
            ('{"findings": 7}', 2, "ai: findings must be a list, got 7"),
            ('{"findings": null}', 0, ""),
            ("{}", 0, ""),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            for payload, expected_rc, expected_text in cases:
                path.write_text(payload, encoding="utf-8")
                stdout, stderr = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    rc = main(["ai", "explain", "--file", str(path)])
                self.assertEqual(rc, expected_rc, payload)
                self.assertIn(expected_text, stdout.getvalue() + stderr.getvalue(), payload)
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = main(["ai", "explain", "--file", str(Path(tmp) / "missing.json")])
            self.assertEqual(rc, 2)
            self.assertIn("ai: ", stderr.getvalue())

    def test_cli_missing_and_malformed_files_exit_clean(self):
        # Only the ai loader guarded its read:
        # password-policy and analyze's password
        # policy file parsed JSON unguarded, and
        # authorize/authz/evidence/disclosure
        # caught bad JSON but not a missing file,
        # so a typo'd path crashed every one of
        # them with a bare traceback (exit 1).
        # All are now named errors with exit 2.
        with tempfile.TemporaryDirectory() as tmp:
            missing = str(Path(tmp) / "missing.json")
            bad = Path(tmp) / "bad.json"
            bad.write_text("{not json", encoding="utf-8")
            cases = [
                (["password-policy", "--file", missing], "password-policy: "),
                (["password-policy", "--file", str(bad)], "password-policy: policy file is not valid JSON"),
                (["authorize", "--file", missing], "Authorization gate: "),
                (["authz", "--file", missing], "authz: "),
                (["evidence", "--file", missing], "evidence: "),
                (["disclosure", "--file", missing], "disclosure: "),
                (["headers", "--file", missing], "headers: "),
                (["manifest", "--file", missing], "manifest: "),
                (["import", "--authorized-confirm", "--file", missing], "import: "),
                (["analyze", "--headers-file", missing], "analyze: "),
                (["analyze", "--password-policy-file", missing], "analyze: "),
                (
                    ["analyze", "--password-policy-file", str(bad)],
                    "analyze: password policy file is not valid JSON",
                ),
            ]
            for argv, expected_text in cases:
                stdout, stderr = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    rc = main(argv)
                self.assertEqual(rc, 2, argv)
                self.assertIn(expected_text, stderr.getvalue(), argv)
                self.assertNotIn("Traceback", stderr.getvalue(), argv)

    def test_cli_ai_loader_non_object_rows_named(self):
        # A non-object findings row was silently
        # filtered out, so a two-finding report
        # loaded as one with exit 0. The first
        # unreadable row is now rejected by
        # position with exit 2.
        real = {"module": "cors", "title": "Demo", "severity": "high"}
        cases = [
            (["junk-row", real], "ai: findings[0] must be an object, got 'junk-row'"),
            ([real, 42], "ai: findings[1] must be an object, got 42"),
            ([None], "ai: findings[0] must be an object, got None"),
            ([["nested"]], "ai: findings[0] must be an object, got ['nested']"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            for rows, expected_text in cases:
                path.write_text(json.dumps({"findings": rows}), encoding="utf-8")
                stdout, stderr = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    rc = main(["ai", "explain", "--file", str(path)])
                self.assertEqual(rc, 2, rows)
                self.assertIn(expected_text, stderr.getvalue(), rows)
            path.write_text(json.dumps({"findings": [real]}), encoding="utf-8")
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = main(["ai", "explain", "--file", str(path)])
            self.assertEqual(rc, 0)
            self.assertIn("Findings: 1", stdout.getvalue())

    def test_cli_jwt(self):
        token = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJsYWIifQ.synthetic"
        self.assertEqual(main(["jwt", token]), 0)


if __name__ == "__main__":
    unittest.main()
