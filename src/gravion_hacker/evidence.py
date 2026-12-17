"""Evidence manifest and responsible-disclosure timeline helpers.

A finding is only as good as its evidence trail: what was captured, when,
from which authorized scope, whether it was redacted before sharing, and
where the disclosure stands. These helpers build a hash-manifest of local
evidence (content itself is never copied into the manifest), verify that
no unredacted secret shapes ride along, and validate a disclosure
timeline so follow-ups and retests happen on schedule. Fully offline.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from datetime import date, datetime

from .findings import Finding
from .secrets import scan_secrets

DISCLOSURE_STAGES = ("discovered", "reported", "acknowledged", "fixed", "retested", "closed")
# Stages after which silence is normal: no follow-up is owed.
_TERMINAL_STAGES = ("closed",)
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]+")


def _clean_label(value: object, fallback: str) -> str:
    text = _CONTROL_CHARS.sub(" ", str(value if value is not None else "")).strip()
    return (" ".join(text.split())[:160] or fallback)


def _parse_date(value: object, field: str) -> date:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    text = str(value or "").strip()
    try:
        return date.fromisoformat(text)
    except ValueError:
        pass
    try:
        # A full ISO timestamp is fine; trailing garbage is not. Taking
        # the first ten characters would silently accept "2026-12-01junk"
        # and misstate the disclosure record.
        return datetime.fromisoformat(text.replace("Z", "+00:00")).date()
    except ValueError:
        raise ValueError(f"{field}: expected an ISO date (YYYY-MM-DD), got {text!r}") from None


def build_evidence_manifest(items: list[dict], *, scope_name: str = "local-lab") -> dict:
    """Hash local evidence items into a shareable manifest.

    Each item is ``{"name", "content", "kind"?, "source"?}`` where content
    is text or bytes captured inside the authorized scope. The manifest
    carries only the name, kind, source, byte size and SHA-256 — never the
    content — plus a redaction verdict from the local secret scanner, so a
    reviewer can verify integrity and see that nothing unredacted was
    packaged. Duplicate names with different content are flagged, since
    silently overwriting evidence breaks the chain of custody.
    """
    if not isinstance(items, list) or not items:
        raise ValueError("at least one evidence item is required")
    entries: list[dict] = []
    problems: list[str] = []
    by_name: dict[str, str] = {}
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            raise ValueError(f"evidence item {index}: must be an object")
        name = _clean_label(item.get("name"), f"item-{index}")
        content = item.get("content", "")
        if isinstance(content, str):
            raw = content.encode("utf-8")
            text = content
        elif isinstance(content, (bytes, bytearray)):
            raw = bytes(content)
            text = raw.decode("utf-8", errors="replace")
        else:
            raise ValueError(f"evidence item {index}: content must be text or bytes")
        digest = hashlib.sha256(raw).hexdigest()
        secret_hits = scan_secrets(text, source=name)
        if not raw:
            problems.append(f"empty evidence item: {name}")
        if name in by_name and by_name[name] != digest:
            problems.append(f"duplicate evidence name with different content: {name}")
        elif name in by_name:
            # Same name and content twice is still a custody problem: the
            # manifest would claim two items while verification by name
            # cannot tell whether both copies are actually present.
            problems.append(f"duplicate evidence name: {name}")
        by_name.setdefault(name, digest)
        entries.append(
            {
                "name": name,
                "kind": _clean_label(item.get("kind"), "note"),
                "source": _clean_label(item.get("source"), "local"),
                "bytes": len(raw),
                "sha256": digest,
                "redaction": "needs-review" if secret_hits else "clean",
                "secret_shapes": sorted({f.title.removeprefix("Possible secret: ") for f in secret_hits}),
            }
        )
    manifest_digest = hashlib.sha256(
        "\n".join(f"{e['name']}:{e['sha256']}" for e in entries).encode("utf-8")
    ).hexdigest()
    return {
        "scope": _clean_label(scope_name, "local-lab"),
        "items": entries,
        "item_count": len(entries),
        "total_bytes": sum(e["bytes"] for e in entries),
        "manifest_sha256": manifest_digest,
        "share_ready": not problems and all(e["redaction"] == "clean" for e in entries),
        "problems": problems,
    }


def verify_evidence_manifest(manifest: dict, items: list[dict]) -> list[str]:
    """Re-hash supplied items against a manifest; return mismatch notes.

    Copy counts matter, not just names: a manifest claiming two copies of
    an item is not verified by presenting one. A malformed manifest is
    rejected with ``ValueError`` rather than crashing or passing quietly.
    """
    if not isinstance(manifest, dict) or not isinstance(manifest.get("items"), list):
        raise ValueError("manifest must be an object with an items list")
    expected: dict[str, Counter] = {}
    for index, entry in enumerate(manifest["items"]):
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("name"), str)
            or not isinstance(entry.get("sha256"), str)
        ):
            raise ValueError(f"manifest item {index}: must carry a name and sha256")
        expected.setdefault(entry["name"], Counter())[entry["sha256"]] += 1
    rebuilt = build_evidence_manifest(items, scope_name=str(manifest.get("scope", "local-lab")))
    actual: dict[str, Counter] = {}
    for entry in rebuilt["items"]:
        actual.setdefault(entry["name"], Counter())[entry["sha256"]] += 1
    problems = list(rebuilt["problems"])
    for name in sorted(set(expected) | set(actual)):
        if name not in actual:
            problems.append(f"missing evidence item: {name}")
        elif name not in expected:
            problems.append(f"unexpected evidence item: {name}")
        elif expected[name] != actual[name]:
            if set(expected[name]) == set(actual[name]):
                problems.append(
                    f"evidence copy count mismatch: {name} "
                    f"(manifest {sum(expected[name].values())}, supplied {sum(actual[name].values())})"
                )
            else:
                problems.append(f"hash mismatch (content changed): {name}")
    return problems


def disclosure_status(
    events: list[dict],
    *,
    today: date | str | None = None,
    follow_up_after_days: int = 14,
) -> dict:
    """Validate a disclosure timeline and say what is owed next.

    Events are ``{"stage", "date", "note"?}`` in stage order
    (discovered → reported → acknowledged → fixed → retested → closed).
    Out-of-order stages or backwards dates are rejected rather than
    silently accepted, because a wrong timeline misstates the disclosure
    record. Skipped stages are not rejected — a vendor may fix without
    ever acknowledging — but they are named in ``warnings`` rather than
    passed over silently, since a gap like discovered → closed usually
    means an unrecorded report or retest, and the record should say so.
    A stage recorded more than once is warned about the same way — a
    second 'reported' usually means a follow-up was logged as a fresh
    report, or the same event was entered twice — while the latest
    date still stands, since re-reporting after silence is legitimate
    and rejecting it would lose the real last-contact date.
    The result names the current stage, days since the last
    event, whether a polite follow-up is due, and the next action.
    """
    if not isinstance(events, list) or not events:
        raise ValueError("at least one disclosure event is required")
    if isinstance(follow_up_after_days, bool) or not isinstance(follow_up_after_days, int):
        raise ValueError("follow_up_after_days must be a whole number of days")
    if follow_up_after_days < 1:
        raise ValueError("follow_up_after_days must be at least 1")
    parsed: list[tuple[str, date]] = []
    warnings: list[str] = []
    last_stage = -1
    last_index = -1
    last_date: date | None = None
    for index, event in enumerate(events):
        if not isinstance(event, dict):
            raise ValueError(f"event {index}: must be an object")
        stage = str(event.get("stage", "")).strip().lower()
        if stage not in DISCLOSURE_STAGES:
            raise ValueError(f"event {index}: stage must be one of {', '.join(DISCLOSURE_STAGES)}")
        stage_index = DISCLOSURE_STAGES.index(stage)
        if stage_index < last_stage:
            raise ValueError(f"event {index}: stage {stage!r} goes backwards in the disclosure timeline")
        if stage_index == last_stage:
            warnings.append(
                f"stage {stage!r} recorded more than once "
                f"(events {last_index} and {index}); "
                "keeping the latest date"
            )
        if stage_index > last_stage + 1:
            skipped = ", ".join(DISCLOSURE_STAGES[last_stage + 1:stage_index])
            if last_stage < 0:
                warnings.append(
                    f"timeline starts at {stage!r} with no earlier stage recorded: {skipped}"
                )
            else:
                warnings.append(
                    f"stage(s) skipped between {DISCLOSURE_STAGES[last_stage]!r} "
                    f"and {stage!r}: {skipped}"
                )
        when = _parse_date(event.get("date"), f"event {index} date")
        if last_date is not None and when < last_date:
            raise ValueError(f"event {index}: date {when} is before the previous event date {last_date}")
        last_stage = stage_index
        last_index = index
        last_date = when
        parsed.append((stage, when))
    current_stage, current_date = parsed[-1]
    today_date = _parse_date(today, "today") if today is not None else date.today()
    if today_date < current_date:
        raise ValueError("today is before the last disclosure event date")
    days_since = (today_date - current_date).days
    follow_up_due = current_stage not in _TERMINAL_STAGES and days_since >= follow_up_after_days
    next_actions = {
        "discovered": "Send the private report to the vendor/program with redacted evidence.",
        "reported": "Wait for acknowledgement; follow up politely if the window passes.",
        "acknowledged": "Track the fix; offer to retest the fixed build in your lab.",
        "fixed": "Retest the fixed build in your lab and confirm the issue is closed.",
        "retested": "Confirm the result with the vendor and close the record.",
        "closed": "No action owed; keep the evidence manifest with the report.",
    }
    return {
        "current_stage": current_stage,
        "last_event_date": current_date.isoformat(),
        "days_since_last_event": days_since,
        "follow_up_due": follow_up_due,
        "follow_up_after_days": follow_up_after_days,
        "next_action": next_actions[current_stage],
        "warnings": warnings,
        "events": [{"stage": stage, "date": when.isoformat()} for stage, when in parsed],
    }


def evidence_findings(manifest: dict) -> list[Finding]:
    """Turn manifest redaction/integrity problems into report findings."""
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be an object")
    findings: list[Finding] = []
    for problem in manifest.get("problems", []):
        findings.append(
            Finding(
                "evidence",
                "Evidence chain-of-custody problem",
                "medium",
                str(problem),
                "Rename or re-capture the item so every evidence name maps to exactly one hash, "
                "then rebuild the manifest before sharing.",
                confidence=0.95,
            )
        )
    for entry in manifest.get("items", []):
        if isinstance(entry, dict) and entry.get("redaction") == "needs-review":
            shapes = ", ".join(entry.get("secret_shapes", [])) or "secret-shaped value"
            findings.append(
                Finding(
                    "evidence",
                    f"Unredacted secret shape in evidence item: {entry.get('name', 'item')}",
                    "high",
                    f"{entry.get('name', 'item')} contains {shapes}; the manifest stores only its hash, "
                    "but the underlying capture must be redacted before it is shared.",
                    "Redact the secret from the capture, rotate it if it was ever shared, "
                    "and rebuild the evidence manifest.",
                    confidence=0.9,
                )
            )
    return findings
