from gravion_hacker.scope import AuthorizationRecord


def test_blank_targets_do_not_satisfy_scope():
    rec = AuthorizationRecord(scope_name="lab", owner="me", targets=["  ", ""], authorized=True)
    assert "at least one in-scope target is required" in rec.validate()


def test_valid_record_passes():
    rec = AuthorizationRecord(scope_name="lab", owner="me", targets=["example.com"], authorized=True)
    assert rec.validate() == []


def test_non_string_fields_report_problems_instead_of_crashing():
    rec = AuthorizationRecord(scope_name=None, owner=None, targets=None, authorized=True)
    problems = rec.validate()
    assert "scope name is required" in problems
    assert "asset owner is required" in problems
    assert "at least one in-scope target is required" in problems


def test_truthy_non_true_authorization_is_rejected():
    rec = AuthorizationRecord(scope_name="lab", owner="me", targets=["example.com"], authorized="yes")
    assert "explicit authorization confirmation is required" in rec.validate()
    assert rec.to_dict()["authorized"] is False


def test_targets_are_normalized_and_deduplicated():
    rec = AuthorizationRecord(
        scope_name="lab",
        owner="me",
        targets=[" Example.com ", "example.com", "", "api.example.com"],
        authorized=True,
    )
    assert rec.normalized_targets() == ["Example.com", "api.example.com"]
    assert rec.to_dict()["targets"] == ["Example.com", "api.example.com"]
    assert rec.validate() == []


def test_tuple_targets_are_accepted():
    rec = AuthorizationRecord(
        scope_name="lab",
        owner="me",
        targets=("example.com", "api.example.com"),
        authorized=True,
    )
    assert rec.normalized_targets() == ["example.com", "api.example.com"]
    assert rec.validate() == []


def test_bare_string_targets_are_rejected():
    rec = AuthorizationRecord(
        scope_name="lab", owner="me", targets="example.com", authorized=True
    )
    assert rec.normalized_targets() == []
    assert "at least one in-scope target is required" in rec.validate()


def test_non_string_notes_are_flagged():
    rec = AuthorizationRecord(
        scope_name="lab",
        owner="me",
        targets=["example.com"],
        authorized=True,
        notes=["lab only"],
    )
    assert "notes must be a string" in rec.validate()
