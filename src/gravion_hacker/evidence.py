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


# The contract is YYYY-MM-DD, optionally followed by a full time.
# date/datetime.fromisoformat also accept the compact ("20261201")
# and week ("2026-W49-2", even bare "2026-W49" for its Monday)
# spellings, so parsing alone silently rewrote those into a
# disclosure date the record never stated — and a week form can
# land days away from the day its author meant. Gate the shape
# first, then let the parser judge the calendar values.
_ISO_DATE_SHAPE = re.compile(
    r"\d{4}-\d{2}-\d{2}"
    r"(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?"
    r"(?:Z|[+-]\d{2}:?\d{2}(?::?\d{2})?)?)?"
)


def _parse_date(value: object, field: str) -> date:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    text = str(value or "").strip()
    if _ISO_DATE_SHAPE.fullmatch(text):
        try:
            if len(text) == 10:
                return date.fromisoformat(text)
            # A full ISO timestamp is fine; trailing garbage is not.
            # Taking the first ten characters would silently accept
            # "2026-12-01junk" and misstate the disclosure record.
            return datetime.fromisoformat(text.replace("Z", "+00:00")).date()
        except ValueError:
            pass
    raise ValueError(f"{field}: expected an ISO date (YYYY-MM-DD), got {text!r}")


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
    scope = _clean_label(scope_name, "local-lab")
    # The scope is part of the digest: it cannot be recomputed from the
    # supplied items at verify time, so binding it here is what makes a
    # later scope edit show up as a digest mismatch instead of quietly
    # re-labelling which authorized scope the evidence came from.
    manifest_digest = hashlib.sha256(
        "\n".join([f"scope:{scope}"] + [f"{e['name']}:{e['sha256']}" for e in entries]).encode("utf-8")
    ).hexdigest()
    return {
        "scope": scope,
        "items": entries,
        "item_count": len(entries),
        "total_bytes": sum(e["bytes"] for e in entries),
        "manifest_sha256": manifest_digest,
        "share_ready": not problems and all(e["redaction"] == "clean" for e in entries),
        "problems": problems,
    }


def _is_count(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def verify_evidence_manifest(
    manifest: dict, items: list[dict], *, scope_name: str | None = None
) -> list[str]:
    """Re-hash supplied items against a manifest; return mismatch notes.

    Copy counts matter, not just names: a manifest claiming two copies of
    an item is not verified by presenting one. The summary fields are
    checked too, not trusted: ``manifest_sha256`` must be the digest of
    the manifest's own scope and entries, ``item_count`` and
    ``total_bytes`` must agree with those entries, and each entry's
    ``bytes`` must match the supplied content it hashes — otherwise a
    tampered summary verifies as cleanly as an honest one and the
    custody record says whatever the last editor wanted. The verdicts
    are recomputed from the supplied items the same way: an entry's
    ``kind``, ``source``, ``redaction`` and ``secret_shapes``, plus the
    manifest ``problems`` and ``share_ready``, must match what building
    a fresh manifest from those items produces, so flipping a
    needs-review entry to clean (or clearing the recorded problems)
    is named instead of vouching for unredacted evidence. The scope
    cannot be recomputed from items, so it is bound into
    ``manifest_sha256``; pass ``scope_name`` when the authorized scope
    is known to also catch a scope edit whose digest was recomputed.
    A malformed manifest is rejected with ``ValueError`` rather than
    crashing or passing quietly.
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
    rebuilt = build_evidence_manifest(items)
    actual: dict[str, Counter] = {}
    actual_bytes: dict[tuple[str, str], Counter] = {}
    for entry in rebuilt["items"]:
        actual.setdefault(entry["name"], Counter())[entry["sha256"]] += 1
        actual_bytes.setdefault((entry["name"], entry["sha256"]), Counter())[entry["bytes"]] += 1
    problems = list(rebuilt["problems"])
    entries = manifest["items"]
    scope = manifest.get("scope")
    if not isinstance(scope, str) or scope != _clean_label(scope, "local-lab"):
        problems.append(f"scope mismatch: manifest scope {scope!r} is not a cleaned scope label")
    elif scope_name is not None and scope != _clean_label(scope_name, "local-lab"):
        problems.append(
            f"scope mismatch: manifest claims {scope!r}, "
            f"authorized scope is {_clean_label(scope_name, 'local-lab')!r}"
        )
    digest = hashlib.sha256(
        "\n".join([f"scope:{scope}"] + [f"{e['name']}:{e['sha256']}" for e in entries]).encode("utf-8")
    ).hexdigest()
    if manifest.get("manifest_sha256") != digest:
        problems.append("manifest_sha256 mismatch: summary digest does not match the manifest entries")
    if not _is_count(manifest.get("item_count")) or manifest["item_count"] != len(entries):
        problems.append(
            f"item_count mismatch: manifest claims {manifest.get('item_count')!r}, "
            f"entries number {len(entries)}"
        )
    declared_bytes: list[int] = []
    for index, entry in enumerate(entries):
        size = entry.get("bytes")
        if not _is_count(size):
            problems.append(f"manifest item {index} ({entry['name']}): bytes must be a whole number")
            continue
        declared_bytes.append(size)
        supplied = actual_bytes.get((entry["name"], entry["sha256"]))
        if supplied is not None and size not in supplied:
            problems.append(
                f"bytes mismatch: {entry['name']} manifest claims {size}, "
                f"supplied content is {sorted(supplied)}"
            )
    if len(declared_bytes) == len(entries) and (
        not _is_count(manifest.get("total_bytes"))
        or manifest["total_bytes"] != sum(declared_bytes)
    ):
        problems.append(
            f"total_bytes mismatch: manifest claims {manifest.get('total_bytes')!r}, "
            f"entries total {sum(declared_bytes)}"
        )
    # Verdicts and labels are recomputed from the supplied items, not
    # trusted from the manifest. Entries are matched to rebuilt entries
    # by name and hash (exact metadata match first, so reordered
    # duplicate copies pair correctly); an entry with no supplied match
    # is already named by the missing/hash notes below, so it is not
    # reported a second time here.
    pool = list(rebuilt["items"])
    for entry in entries:
        candidates = [
            rebuilt_entry
            for rebuilt_entry in pool
            if rebuilt_entry["name"] == entry["name"] and rebuilt_entry["sha256"] == entry["sha256"]
        ]
        if not candidates:
            continue
        match = next(
            (
                candidate
                for candidate in candidates
                if entry.get("kind") == candidate["kind"]
                and entry.get("source") == candidate["source"]
                and entry.get("redaction") == candidate["redaction"]
                and entry.get("secret_shapes") == candidate["secret_shapes"]
            ),
            candidates[0],
        )
        pool.remove(match)
        for field in ("kind", "source"):
            if entry.get(field) != match[field]:
                problems.append(
                    f"{field} mismatch: {entry['name']} manifest claims {entry.get(field)!r}, "
                    f"supplied item is {match[field]!r}"
                )
        if entry.get("redaction") != match["redaction"] or entry.get("secret_shapes") != match["secret_shapes"]:
            problems.append(
                f"redaction mismatch: {entry['name']} manifest claims "
                f"{entry.get('redaction')!r} shapes {entry.get('secret_shapes')!r}, "
                f"supplied content recomputes {match['redaction']!r} shapes {match['secret_shapes']!r}"
            )
    recorded_problems = manifest.get("problems")
    if (
        not isinstance(recorded_problems, (list, tuple))
        or not all(isinstance(problem, str) for problem in recorded_problems)
        or Counter(recorded_problems) != Counter(rebuilt["problems"])
    ):
        problems.append(
            f"problems mismatch: manifest records {recorded_problems!r}, "
            f"supplied items produce {rebuilt['problems']!r}"
        )
    if not isinstance(manifest.get("share_ready"), bool) or manifest["share_ready"] != rebuilt["share_ready"]:
        problems.append(
            f"share_ready mismatch: manifest claims {manifest.get('share_ready')!r}, "
            f"supplied items recompute {rebuilt['share_ready']!r}"
        )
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
    """Turn manifest redaction/integrity problems into report findings.

    A bare string ``problems`` is one problem, not one finding per
    character; the same applies to a bare string ``secret_shapes``.
    Other malformed shapes are rejected by name instead of being
    iterated into nonsense findings or skipped silently. The redaction
    verdict is not trusted on its own: an entry recording secret
    shapes is a finding whatever verdict it claims, so flipping
    needs-review to clean while leaving the shapes recorded cannot
    silence it, and a verdict that is neither clean nor needs-review
    is rejected rather than read as clean.
    """
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be an object")
    raw_problems = manifest.get("problems", [])
    if isinstance(raw_problems, str):
        raw_problems = [raw_problems] if raw_problems.strip() else []
    if not isinstance(raw_problems, (list, tuple)):
        raise ValueError("manifest problems must be a list of problem notes")
    findings: list[Finding] = []
    for index, problem in enumerate(raw_problems):
        if not isinstance(problem, str):
            raise ValueError(f"manifest problem {index}: must be text")
        if not problem.strip():
            # A blank entry records no problem; a bare blank
            # string already meant none, so a blank list entry
            # must not become a finding with empty evidence.
            continue
        findings.append(
            Finding(
                "evidence",
                "Evidence chain-of-custody problem",
                "medium",
                problem,
                "Rename or re-capture the item so every evidence name maps to exactly one hash, "
                "then rebuild the manifest before sharing.",
                confidence=0.95,
            )
        )
    raw_items = manifest.get("items", [])
    if not isinstance(raw_items, (list, tuple)):
        raise ValueError("manifest items must be a list of entries")
    for index, entry in enumerate(raw_items):
        if not isinstance(entry, dict):
            raise ValueError(f"manifest item {index}: must be an object")
        raw_shapes = entry.get("secret_shapes", [])
        if isinstance(raw_shapes, str):
            raw_shapes = [raw_shapes] if raw_shapes.strip() else []
        if not isinstance(raw_shapes, (list, tuple)) or not all(
            isinstance(shape, str) for shape in raw_shapes
        ):
            raise ValueError(f"manifest item {index}: secret_shapes must be a list of names")
        # Blank names record no shape (a bare "" already meant
        # none, yet [""] flagged a contradiction naming
        # nothing), and the same shape listed twice — padded
        # or not — is one shape, not two in the evidence text.
        raw_shapes = list(
            dict.fromkeys(shape.strip() for shape in raw_shapes if shape.strip())
        )
        verdict = entry.get("redaction")
        if raw_shapes or verdict == "needs-review":
            shapes = ", ".join(raw_shapes) or "secret-shaped value"
            contradiction = (
                ""
                if verdict == "needs-review"
                else f" Its recorded redaction verdict {verdict!r} contradicts the recorded "
                "secret shapes and cannot vouch for the capture."
            )
            name = _clean_label(entry.get("name"), "item")
            findings.append(
                Finding(
                    "evidence",
                    f"Unredacted secret shape in evidence item: {name}",
                    "high",
                    f"{name} contains {shapes}; the manifest stores only its hash, "
                    "but the underlying capture must be redacted before it is shared."
                    + contradiction,
                    "Redact the secret from the capture, rotate it if it was ever shared, "
                    "and rebuild the evidence manifest.",
                    confidence=0.9,
                )
            )
        elif verdict != "clean":
            raise ValueError(
                f"manifest item {index}: redaction must be 'clean' or 'needs-review', "
                f"got {verdict!r}"
            )
    return findings
