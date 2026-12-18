"""Incremental content-hash cache for repeat local analyses."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

from .findings import REMEDIATION_EFFORTS, SEVERITIES, Finding

CACHE_VERSION = "2"


def content_key(analyser: str, content: str) -> str:
    digest = hashlib.sha256(content.encode("utf-8", errors="replace")).hexdigest()
    return f"{CACHE_VERSION}:{analyser}:{digest}"


@dataclass
class AnalysisCache:
    """In-memory cache with optional JSON persistence.

    Cache keys are SHA-256 hashes of the exact supplied content plus the analyser
    name, so unchanged files/snapshots return instantly and changed content is
    always re-analysed.
    """

    path: Path | None = None
    _store: dict[str, list[dict]] = field(default_factory=dict)
    hits: int = 0
    misses: int = 0
    save_failures: int = 0

    def __post_init__(self) -> None:
        if self.path and self.path.exists():
            try:
                data = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    self._store = {str(k): list(v) for k, v in data.items() if isinstance(v, list)}
            # ValueError covers JSONDecodeError and
            # the plain ValueError a number too long
            # to convert raises: either way the file
            # is not a usable cache.
            except (OSError, ValueError):
                self._store = {}

    def get(self, analyser: str, content: str) -> list[Finding] | None:
        key = content_key(analyser, content)
        rows = self._store.get(key)
        if rows is None:
            self.misses += 1
            return None
        findings = [_finding_from_dict(row) for row in rows]
        if any(finding is None for finding in findings):
            # A row that is not an object, or carries no
            # usable module/title, used to load as an
            # invented "Cached finding" from module
            # "cache" — a finding no analyser ever made,
            # counted as a hit so the real analysis never
            # re-ran. The entry is corrupt: evict it and
            # report a miss so the caller re-analyses and
            # overwrites it with real findings.
            del self._store[key]
            self.misses += 1
            return None
        self.hits += 1
        return [finding for finding in findings if finding is not None]

    def put(self, analyser: str, content: str, findings: list[Finding]) -> None:
        self._store[content_key(analyser, content)] = [f.to_dict() for f in findings]
        self.save()

    def save(self) -> None:
        if not self.path:
            return
        # Persistence is an optimisation, never the
        # analysis itself: an unwritable cache path
        # (a file where a directory belongs, a
        # read-only directory, a full disk) used to
        # raise out of put() and crash the whole
        # analysis after its findings were computed.
        # The in-memory entry still serves this run;
        # the failure is counted so the degradation
        # is visible in stats instead of silent.
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(
                json.dumps(self._store, indent=2, sort_keys=True), encoding="utf-8"
            )
        except OSError:
            self.save_failures += 1

    def stats(self) -> dict[str, int]:
        return {
            "hits": self.hits,
            "misses": self.misses,
            "entries": len(self._store),
            "save_failures": self.save_failures,
        }


def _safe_float(value: object, default: float) -> float:
    # A hand-edited or older cache file can hold non-numeric
    # scores; one bad row must not crash the whole lookup.
    # A bool is not a score either: float(True) read as
    # score 1.0 at confidence 1.0, full certainty invented
    # from a flag, where the model and CLI loader both
    # reject bools by name.
    if isinstance(value, bool):
        return default
    try:
        number = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return default
    return number if number == number and number not in (float("inf"), float("-inf")) else default


def _safe_str_list(value: object) -> list[str]:
    # A bare string is one reference, not a list of its
    # characters, and non-string entries are dropped.
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]
    return []


def _safe_severity(value: object) -> str:
    # Finding rejects unknown severities, so a hand-edited
    # or older cache row must be folded to a known value
    # instead of crashing the whole lookup.
    severity = str(value).strip().lower()
    return severity if severity in SEVERITIES else "info"


def _safe_effort(value: object) -> str:
    # Same folding as severity: an invented or null effort in a
    # hand-edited row degrades to the default instead of
    # crashing the lookup or exporting verbatim.
    effort = str(value or "").strip().lower()
    return effort if effort in REMEDIATION_EFFORTS else "medium"


def _safe_text(value: object) -> str:
    # str() coercion turned null evidence into "None",
    # a list module into "['cors']" and remediation
    # True into "True" — spellings exported as if the
    # analyser wrote them. Only a real string is text;
    # anything else is missing, so it reads empty.
    return value if isinstance(value, str) else ""


def _finding_from_dict(row: object) -> Finding | None:
    if not isinstance(row, dict):
        return None
    module = row.get("module")
    title = row.get("title")
    if not (isinstance(module, str) and module.strip()):
        return None
    if not (isinstance(title, str) and title.strip()):
        return None
    return Finding(
        module=module,
        title=title,
        severity=_safe_severity(row.get("severity", "info")),
        evidence=_safe_text(row.get("evidence", "")),
        remediation=_safe_text(row.get("remediation", "")),
        score=_safe_float(row.get("score", 0.0), 0.0),
        references=_safe_str_list(row.get("references", [])),
        confidence=_safe_float(row.get("confidence", 0.6), 0.6),
        sources=_safe_str_list(row.get("sources", [])),
        priority=_safe_float(row.get("priority", 0.0), 0.0),
        remediation_effort=_safe_effort(row.get("remediation_effort", "medium")),
    )
