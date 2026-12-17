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
        return date.fromisoformat(text[:10])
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
        if name in by_name and by_name[name] != digest:
            problems.append(f"duplicate evidence name with different content: {name}")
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
    """Re-hash supplied items against a manifest; return mismatch notes."""
    rebuilt = build_evidence_manifest(items, scope_name=str(manifest.get("scope", "local-lab")))
    expected = {e["name"]: e["sha256"] for e in manifest.get("items", []) if isinstance(e, dict)}
    actual = {e["name"]: e["sha256"] for e in rebuilt["items"]}
    problems = list(rebuilt["problems"])
    for name in sorted(set(expected) | set(actual)):
        if name not in actual:
            problems.append(f"missing evidence item: {name}")
        elif name not in expected:
            problems.append(f"unexpected evidence item: {name}")
        elif expected[name] != actual[name]:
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
    record. The result names the current stage, days since the last
    event, whether a polite follow-up is due, and the next action.
    """
    if not isinstance(events, list) or not events:
        raise ValueError("at least one disclosure event is required")
    if follow_up_after_days < 1:
        raise ValueError("follow_up_after_days must be at least 1")
    parsed: list[tuple[str, date]] = []
    last_stage = -1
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
        when = _parse_date(event.get("date"), f"event {index} date")
        if last_date is not None and when < last_date:
            raise ValueError(f"event {index}: date {when} is before the previous event date {last_date}")
        last_stage = stage_index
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
        "events": [{"stage": stage, "date": when.isoformat()} for stage, when in parsed],
    }


def evidence_findings(manifest: dict) -> list[Finding]:
    """Turn manifest redaction/integrity problems into report findings."""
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
