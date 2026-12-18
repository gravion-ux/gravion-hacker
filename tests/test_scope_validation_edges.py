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
