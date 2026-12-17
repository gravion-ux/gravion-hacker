"""Authorized authorization-matrix evaluation (IDOR/BOLA, privilege escalation).

Offline by design: this module never sends a request. The researcher runs
the checks by hand, inside an authorized scope, using only accounts they
own, and records the observed outcome of each case. This module turns those
observations into findings, so a broken-access-control result is scored the
same way every time and an ambiguous response is never inflated into a bug.
"""

from __future__ import annotations

import re
from collections import Counter

from .findings import Finding

ACTIONS = ("read", "create", "update", "delete", "admin")
OWNERS = ("self", "other", "tenant", "none")
PRIVILEGES = ("anonymous", "user", "privileged", "admin")
OUTCOMES = ("allow", "deny", "inconclusive")

# Mutating or administrative actions reached without authorization are the
# highest-impact broken-access-control results; a cross-owner read is the
# classic IDOR/BOLA disclosure.
_SEVERITY_BY_ACTION = {
    "read": "high",
    "create": "high",
    "update": "critical",
    "delete": "critical",
    "admin": "critical",
}

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]+")


def _clean_label(value: object, fallback: str) -> str:
    """One-line, length-capped label safe to embed in a report."""
    text = _CONTROL_CHARS.sub(" ", str(value if value is not None else "")).strip()
    text = " ".join(text.split())
    return (text[:120] or fallback)


def outcome_from_status(status: object) -> str:
    """Map an HTTP status recorded by the researcher to an outcome.

    2xx means the action was allowed. 401/403/404 mean it was denied
    (404 is also how existence-hiding APIs answer, which is still a deny
    for the actor). Redirects, 5xx and anything else are inconclusive:
    a login redirect, a WAF block page or a server error proves neither
    access nor a working authorization check. A status recorded as a
    digit string (``"200"``) reads the same as the integer, since JSON
    exports from other tools routinely stringify it; downgrading a
    recorded 200 to inconclusive would bury a real cross-owner result.
    Anything that is not plainly a status code stays inconclusive.
    """
    if isinstance(status, str) and status.strip().isdigit():
        status = int(status.strip())
    if isinstance(status, bool) or not isinstance(status, int):
        return "inconclusive"
    if 200 <= status < 300:
        return "allow"
    if status in (401, 403, 404):
        return "deny"
    return "inconclusive"


def _validate_case(case: object, index: int) -> dict:
    if not isinstance(case, dict):
        raise ValueError(f"observation {index}: must be an object")
    action = str(case.get("action", "")).strip().lower()
    if action not in ACTIONS:
        raise ValueError(f"observation {index}: action must be one of {', '.join(ACTIONS)}")
    owner = str(case.get("owner", "none")).strip().lower()
    if owner not in OWNERS:
        raise ValueError(f"observation {index}: owner must be one of {', '.join(OWNERS)}")
    privilege = str(case.get("privilege", "user")).strip().lower()
    if privilege not in PRIVILEGES:
        raise ValueError(f"observation {index}: privilege must be one of {', '.join(PRIVILEGES)}")
    expected = str(case.get("expected", "")).strip().lower()
    if expected not in ("allow", "deny"):
        raise ValueError(f"observation {index}: expected must be 'allow' or 'deny'")
    observed_raw = case.get("observed", case.get("status"))
    if isinstance(observed_raw, str) and observed_raw.strip().lower() in OUTCOMES:
        observed = observed_raw.strip().lower()
    elif isinstance(observed_raw, (int, str)) and not isinstance(observed_raw, bool) and (
        isinstance(observed_raw, int) or observed_raw.strip().isdigit()
    ):
        # A status code recorded under either key, as an int or digit string.
        observed = outcome_from_status(observed_raw)
    else:
        # A garbage observed value is rejected even beside a usable
        # status: silently scoring the status alone would hide that
        # half the record was never understood.
        raise ValueError(f"observation {index}: observed must be one of {', '.join(OUTCOMES)} or a status code")
    if "observed" in case and "status" in case:
        # Both keys recorded must tell the same story. A definitive
        # status contradicting the recorded outcome — observed deny
        # beside status 200, or allow beside 403 — is a broken record,
        # not a clean result or a bug: scoring either half alone could
        # bury a real cross-owner allow or invent one. An inconclusive
        # status (a redirect the researcher followed to the outcome)
        # contradicts nothing and keeps the recorded outcome.
        status_outcome = outcome_from_status(case.get("status"))
        if status_outcome in ("allow", "deny") and observed != status_outcome:
            raise ValueError(
                f"observation {index}: observed {observed!r} contradicts "
                f"status {case.get('status')!r} ({status_outcome}); record one consistent outcome"
            )
    return {
        "actor": _clean_label(case.get("actor"), privilege),
        "privilege": privilege,
        "resource": _clean_label(case.get("resource"), "resource"),
        "owner": owner,
        "action": action,
        "expected": expected,
        "observed": observed,
    }


def evaluate_authz_observations(observations: list[dict]) -> list[Finding]:
    """Score recorded authorization observations into findings.

    Each observation names the actor, the resource, whose resource it is
    (``self`` / ``other`` / ``tenant`` / ``none``), the action, the
    expected outcome and what was actually observed. Expected-deny cases
    that were allowed become broken-access-control findings; inconclusive
    observations become low-severity retest notes, never bugs; expected
    access that was denied is a hardening/availability note. Identical
    observations are reported once with a repeat count.
    """
    if not isinstance(observations, list):
        raise ValueError("observations must be a list")
    cases = [_validate_case(case, index) for index, case in enumerate(observations)]
    counts = Counter(
        (c["actor"], c["privilege"], c["resource"], c["owner"], c["action"], c["expected"], c["observed"])
        for c in cases
    )
    findings: list[Finding] = []
    seen: set[tuple] = set()
    for case in cases:
        key = (
            case["actor"], case["privilege"], case["resource"], case["owner"],
            case["action"], case["expected"], case["observed"],
        )
        if key in seen:
            continue
        seen.add(key)
        repeats = counts[key]
        repeat_note = f" Recorded {repeats} times." if repeats > 1 else ""
        where = (
            f"actor {case['actor']} ({case['privilege']}) {case['action']} on "
            f"{case['resource']} (owner: {case['owner']})"
        )
        if case["expected"] == "deny" and case["observed"] == "allow":
            cross_owner = case["owner"] in ("other", "tenant")
            if case["privilege"] == "anonymous":
                title = f"Unauthenticated {case['action']} allowed on {case['resource']}"
            elif cross_owner:
                title = f"Broken object-level authorization: {case['action']} on another owner's {case['resource']}"
            elif case["action"] == "admin":
                title = f"Privilege escalation: {case['privilege']} reached admin action on {case['resource']}"
            else:
                title = f"Broken access control: unauthorized {case['action']} allowed on {case['resource']}"
            findings.append(
                Finding(
                    "authz",
                    title,
                    _SEVERITY_BY_ACTION[case["action"]],
                    f"Expected deny, observed allow — {where}.{repeat_note}",
                    "Enforce a server-side authorization check on every request for this resource: "
                    "verify the authenticated actor owns the object (or holds the required role) "
                    "before reading or mutating it, and add a regression test for this exact case.",
                    confidence=0.9,
                )
            )
        elif case["observed"] == "inconclusive":
            findings.append(
                Finding(
                    "authz",
                    f"Inconclusive authorization result: {case['action']} on {case['resource']}",
                    "low",
                    f"Expected {case['expected']}, observed inconclusive — {where}.{repeat_note} "
                    "A redirect, block page or server error proves neither access nor a working check.",
                    "Retest manually inside the authorized scope with your own accounts and record the "
                    "final status and whether the protected data/action actually completed.",
                    confidence=0.4,
                )
            )
        elif case["expected"] == "allow" and case["observed"] == "deny":
            findings.append(
                Finding(
                    "authz",
                    f"Expected access denied: {case['action']} on {case['resource']}",
                    "low",
                    f"Expected allow, observed deny — {where}.{repeat_note}",
                    "Confirm this is intentional hardening and not an availability or role-mapping "
                    "defect; if legitimate users are blocked, fix the role/ownership mapping.",
                    confidence=0.7,
                )
            )
    return findings


def authz_test_plan(resources: list[str]) -> list[str]:
    """Safe, manual authorization test plan for the named resources.

    Every step uses only accounts the researcher owns, records status and
    outcome only, and stops at proof of access — no other user's data is
    read, changed or kept.
    """
    if isinstance(resources, str):
        resources = [resources]
    if resources is not None and not isinstance(resources, (list, tuple)):
        raise ValueError("resources must be a list of resource names")
    cleaned = [_clean_label(resource, "") for resource in resources or []]
    cleaned = [resource for resource in dict.fromkeys(cleaned) if resource]
    if not cleaned:
        raise ValueError("at least one resource is required")
    steps = [
        "Confirm the scope record names these resources and your two test accounts before testing.",
        "Create one resource per test account so every object you touch is your own.",
    ]
    for resource in cleaned:
        steps.append(
            f"{resource}: as account B, attempt read/update/delete on account A's {resource} "
            "by its identifier; expect deny (401/403/404) and record only the status."
        )
        steps.append(
            f"{resource}: signed out, attempt read/create on {resource}; expect deny and record only the status."
        )
        steps.append(
            f"{resource}: as a low-privilege account, attempt any admin-only action on {resource}; "
            "expect deny and record only the status."
        )
    steps += [
        "Stop at the first proof of unauthorized access: do not read, change or keep any data that is not yours.",
        "Record each case as actor/resource/owner/action/expected/observed and evaluate it with this module.",
        "Re-run the same cases after a fix is deployed and confirm every expected-deny case now denies.",
    ]
    return steps
