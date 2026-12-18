"""Finding model and severity scoring helpers."""

from __future__ import annotations

import math
from dataclasses import dataclass, field

SEVERITIES = ("info", "low", "medium", "high", "critical")
REMEDIATION_EFFORTS = ("low", "medium", "high")
_TEXT_FIELDS = ("module", "title", "evidence", "remediation")

_SEVERITY_BASE = {"info": 0.0, "low": 3.0, "medium": 5.5, "high": 7.5, "critical": 9.0}
_SEVERITY_RANK = {name: idx for idx, name in enumerate(SEVERITIES)}


def _finite_number(value: object, field_name: str) -> float:
    if isinstance(value, bool):
        raise ValueError(f"{field_name} must be a finite number, got {value!r}")
    try:
        number = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        raise ValueError(f"{field_name} must be a finite number, got {value!r}") from None
    if not math.isfinite(number):
        raise ValueError(f"{field_name} must be a finite number, got {value!r}")
    return number


def _canonical(value: object, allowed: tuple[str, ...], field_name: str) -> str:
    # Case and surrounding whitespace are presentation, not a
    # different severity/effort: every loader (cache, importers)
    # already folded them, but the model rejected "High" while
    # accepting any invented remediation_effort verbatim, so a
    # hand-written findings file crashed the CLI on severity yet
    # exported garbage effort that correlation silently priced
    # as medium.
    if isinstance(value, str):
        folded = value.strip().lower()
        if folded in allowed:
            return folded
    raise ValueError(f"unknown {field_name}: {value}")


def _str_list(value: object) -> list[str]:
    # A bare string is one source/reference, not a list of its
    # characters; non-string entries are dropped, matching the
    # cache loader's treatment of hand-edited rows.
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, (list, tuple)):
        return [item for item in value if isinstance(item, str)]
    return []


@dataclass
class Finding:
    module: str
    title: str
    severity: str
    evidence: str
    remediation: str
    score: float = 0.0
    references: list[str] = field(default_factory=list)
    confidence: float = 0.6
    sources: list[str] = field(default_factory=list)
    priority: float = 0.0
    remediation_effort: str = "medium"

    def __setattr__(self, name: str, value: object) -> None:
        # Validation cannot live only in __post_init__: a finding
        # mutated afterwards (severity "HIGH"/"bogus", NaN
        # confidence, score 999, bare-string sources) reached
        # correlation unchecked — crashing it with a bare KeyError
        # or exporting NaN certainty and an off-scale score as if
        # triaged. Every assignment to a validated field goes
        # through the same canonicalisation as construction, so
        # the invariant holds for the object's whole life, not
        # just its first moment. (Direct __dict__ writes remain
        # the caller's own doing.)
        if name in _TEXT_FIELDS:
            # The text fields were the one unvalidated
            # surface left: title=None or module=123
            # assigned cleanly, exported verbatim, then
            # crashed sorting/correlation on .lower()
            # far from the bad write. Reject by name at
            # assignment (construction included, since
            # the dataclass __init__ assigns through
            # here); any real string, blank included,
            # stays valid.
            if not isinstance(value, str):
                raise ValueError(f"{name} must be a string, got {value!r}")
        elif name == "severity":
            value = _canonical(value, SEVERITIES, "severity")
        elif name == "remediation_effort":
            if value is None or (isinstance(value, str) and not value.strip()):
                value = "medium"
            else:
                value = _canonical(value, REMEDIATION_EFFORTS, "remediation_effort")
        elif name == "score":
            # Falsy means "derive from severity" at construction;
            # keep that sentinel, clamp/reject everything else.
            value = (
                0.0
                if value is None or value is False or value == ""
                else max(0.0, min(10.0, _finite_number(value, "score")))
            )
        elif name == "confidence":
            value = max(0.0, min(1.0, _finite_number(value, "confidence")))
        elif name == "priority":
            value = (
                0.0
                if value is None or value is False or value == ""
                else max(0.0, _finite_number(value, "priority"))
            )
        elif name == "sources":
            value = _str_list(value)
            if not value and getattr(self, "module", None):
                value = [self.module]
        elif name == "references":
            value = _str_list(value)
        super().__setattr__(name, value)

    def __post_init__(self) -> None:
        self.severity = _canonical(self.severity, SEVERITIES, "severity")
        # A missing effort is the documented default, not an
        # invented value to export or price.
        if self.remediation_effort is None or (
            isinstance(self.remediation_effort, str) and not self.remediation_effort.strip()
        ):
            self.remediation_effort = "medium"
        else:
            self.remediation_effort = _canonical(
                self.remediation_effort, REMEDIATION_EFFORTS, "remediation_effort"
            )
        if not self.score:
            self.score = _SEVERITY_BASE[self.severity]
        else:
            # A non-finite score poisons priority, sorting and
            # JSON output (NaN is not valid JSON), and an
            # out-of-range score inflates priority past every
            # real finding: reject the former by name, clamp
            # the latter to the same 0-10 scale cvss_style_score
            # already uses.
            self.score = max(0.0, min(10.0, _finite_number(self.score, "score")))
        # NaN confidence used to clamp to 1.0 (min/max with NaN
        # keeps the bound), reading garbage as full certainty.
        self.confidence = max(0.0, min(1.0, _finite_number(self.confidence, "confidence")))
        self.sources = _str_list(self.sources)
        if not self.sources:
            self.sources = [self.module]
        self.references = _str_list(self.references)
        if not self.priority:
            self.priority = round(float(self.score) * self.confidence, 2)
        else:
            self.priority = max(0.0, _finite_number(self.priority, "priority"))

    @property
    def severity_rank(self) -> int:
        return _SEVERITY_RANK[self.severity]

    def to_dict(self) -> dict:
        return {
            "module": self.module,
            "title": self.title,
            "severity": self.severity,
            "score": round(float(self.score), 1),
            "confidence": round(float(self.confidence), 2),
            "priority": round(float(self.priority), 2),
            "remediation_effort": self.remediation_effort,
            "sources": list(dict.fromkeys(self.sources)),
            "evidence": self.evidence,
            "remediation": self.remediation,
            "references": list(self.references),
        }


def cvss_style_score(
    severity: str,
    *,
    network_reachable: bool = False,
    requires_auth: bool = False,
    user_interaction: bool = False,
    data_impact: bool = False,
) -> float:
    """Small CVSS-style helper for triage (not an official CVSS calculator)."""
    severity = _canonical(severity, SEVERITIES, "severity")
    score = _SEVERITY_BASE[severity]
    if network_reachable:
        score += 0.6
    if data_impact:
        score += 0.6
    if requires_auth:
        score -= 0.7
    if user_interaction:
        score -= 0.5
    return round(max(0.0, min(10.0, score)), 1)


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {name: 0 for name in SEVERITIES}
    for finding in findings:
        counts[finding.severity] += 1
    return counts


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """Deterministic priority ordering: priority, severity, score, module, title."""
    return sorted(
        findings,
        key=lambda f: (-f.priority, -f.severity_rank, -f.score, f.module.lower(), f.title.lower(), f.evidence.lower()),
    )
