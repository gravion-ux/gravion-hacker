"""Guided assessment planner: scope-gated session, task tree, next steps.

The planner thinks like a pentester working an authorized scope:
recon first, then enumeration, analysis, validation, reporting.
It suggests the next check with a reason, runs live checks only
through the scope-enforcing client, feeds imported tool output
into the same state, and keeps findings/evidence for the report.
Offline rule-based by default; no key needed.
"""

from __future__ import annotations

import json
import urllib.parse
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .correlate import correlate_findings
from .findings import Finding
from .importers import import_output
from .live import CHECKS, RUNNERS, LiveClient, ScopeRule
from .report import report_json, report_markdown
from .scope import AuthorizationRecord, require_authorization

PHASES = ("recon", "enumeration", "analysis", "validation", "reporting")
TASK_STATUSES = ("pending", "done", "skipped", "blocked")

# Default plan: (check, priority, reason). Lower priority number runs first.
_DEFAULT_PLAN = (
    ("headers", 10, "Baseline hardening tells you how mature the target is."),
    ("tls", 12, "Transport weaknesses are cheap to confirm and often rewarded."),
    ("cookies", 14, "Session cookie flags decide how stealable a session is."),
    ("cors", 16, "Credentialed CORS mistakes expose authenticated APIs cross-origin."),
    ("methods", 20, "Advertised write methods widen the attack surface."),
    ("exposed-files", 22, "Exposed config/backup files are high-impact, low-noise wins."),
    ("directory-listing", 24, "Listings leak file names and sometimes backups."),
    ("auth-session", 30, "Confirm protected routes really require a session."),
    ("jwt", 32, "Token structure mistakes break authentication quietly."),
    ("idor", 40, "Object-level authorization is the highest-value logic class."),
    ("reflected-xss", 42, "Reflected encoding gaps are common and provable with an inert marker."),
    ("sqli-error", 44, "A database error surface points at injection; proof stays minimal."),
    ("ssrf-lab", 46, "Server-side fetch behaviour matters in labs and internal-tool scopes."),
)


@dataclass
class PlanTask:
    id: str
    check: str
    title: str
    phase: str
    priority: int
    reason: str
    safe_confirmation: str
    stop_criteria: str
    status: str = "pending"
    note: str = ""
    finding_titles: list[str] = field(default_factory=list)


@dataclass
class PlannerSession:
    scope_name: str
    owner: str
    targets: list[str]
    base_url: str
    notes: str = ""
    tasks: list[PlanTask] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    evidence: list[dict] = field(default_factory=list)

    @classmethod
    def start(
        cls,
        *,
        scope_name: str,
        owner: str,
        targets: list[str],
        base_url: str,
        authorized: bool,
        notes: str = "",
    ) -> PlannerSession:
        record = AuthorizationRecord(
            scope_name=scope_name, owner=owner, targets=targets, authorized=authorized, notes=notes
        )
        require_authorization(record)
        rules = [ScopeRule.parse(t) for t in record.normalized_targets()]
        if not any(rule.allows(base_url) for rule in rules):
            raise PermissionError(f"base URL {base_url} is outside the declared scope targets")
        session = cls(
            scope_name=scope_name,
            owner=owner,
            targets=record.normalized_targets(),
            base_url=base_url,
            notes=notes,
        )
        for check, priority, reason in _DEFAULT_PLAN:
            spec = CHECKS[check]
            session.tasks.append(
                PlanTask(
                    id=check,
                    check=check,
                    title=spec.title,
                    phase=spec.phase,
                    priority=priority,
                    reason=reason,
                    safe_confirmation=spec.safe_confirmation,
                    stop_criteria=spec.stop_criteria,
                )
            )
        return session

    # -- state ---------------------------------------------------------
    @property
    def phase(self) -> str:
        for phase in PHASES:
            if any(t.phase == phase and t.status == "pending" for t in self.tasks):
                return phase
        return "reporting"

    def task(self, task_id: str) -> PlanTask:
        for task in self.tasks:
            if task.id == task_id:
                return task
        raise ValueError(f"unknown task: {task_id} (have: {', '.join(t.id for t in self.tasks)})")

    def mark(self, task_id: str, status: str, note: str = "") -> PlanTask:
        if status not in TASK_STATUSES:
            raise ValueError(f"status must be one of {TASK_STATUSES}")
        task = self.task(task_id)
        task.status = status
        if note:
            task.note = note
        return task

    def finding_objects(self) -> list[Finding]:
        return [
            Finding(
                module=row["module"],
                title=row["title"],
                severity=row["severity"],
                evidence=row["evidence"],
                remediation=row["remediation"],
                score=row.get("score", 0.0),
                confidence=row.get("confidence", 0.6),
                sources=row.get("sources", []),
                references=row.get("references", []),
            )
            for row in self.findings
        ]

    def add_findings(self, findings: list[Finding], *, task_id: str = "") -> int:
        known = {(row["module"], row["title"], row["evidence"]) for row in self.findings}
        added = 0
        for finding in findings:
            key = (finding.module, finding.title, finding.evidence)
            if key in known:
                continue
            known.add(key)
            self.findings.append(finding.to_dict())
            added += 1
            if task_id:
                self.task(task_id).finding_titles.append(finding.title)
        return added

    # -- next-step engine ----------------------------------------------
    def next_steps(self, limit: int = 3) -> list[dict]:
        """Suggest next checks: earliest open phase first, then priority,
        boosted when existing findings point at a class."""
        modules = {row["module"] for row in self.findings}
        boosts = {}
        if "cors" in modules:
            boosts["auth-session"] = -5
        if "cookies" in modules or "jwt" in modules:
            boosts["idor"] = -5
        if "exposed-files" in modules:
            boosts["directory-listing"] = -5
        pending = [t for t in self.tasks if t.status == "pending"]
        pending.sort(key=lambda t: (PHASES.index(t.phase), t.priority + boosts.get(t.id, 0)))
        return [
            {
                "id": t.id,
                "phase": t.phase,
                "title": t.title,
                "reason": t.reason,
                "safe_confirmation": t.safe_confirmation,
                "stop_criteria": t.stop_criteria,
                "run": f"gravion-hacker plan run --session <file> --check {t.id} --authorized-confirm",
            }
            for t in pending[:limit]
        ]

    # -- execution ------------------------------------------------------
    def client(self, *, rate_per_second: float = 2.0, max_requests: int = 200) -> LiveClient:
        return LiveClient(
            rules=[ScopeRule.parse(t) for t in self.targets],
            rate_per_second=rate_per_second,
            max_requests=max_requests,
        )

    def run_check(self, check: str, *, client: LiveClient | None = None, **params) -> list[Finding]:
        if check not in RUNNERS:
            raise ValueError(f"unknown check: {check} (have: {', '.join(sorted(RUNNERS))})")
        live = client or self.client()
        try:
            findings = RUNNERS[check](live, self.base_url, **params)
        finally:
            self.evidence.extend(live.evidence)
            live.evidence = []
        self.add_findings(findings, task_id=check if any(t.id == check for t in self.tasks) else "")
        if any(t.id == check for t in self.tasks):
            self.mark(check, "done", note=f"{len(findings)} finding(s)")
        return findings

    def import_tool_output(self, text: str, tool: str = "auto") -> int:
        return self.add_findings(import_output(text, tool))

    # -- persistence / report -------------------------------------------
    def to_dict(self) -> dict:
        return {
            "scope_name": self.scope_name,
            "owner": self.owner,
            "targets": self.targets,
            "base_url": self.base_url,
            "notes": self.notes,
            "phase": self.phase,
            "tasks": [asdict(t) for t in self.tasks],
            "findings": self.findings,
            "evidence": self.evidence,
        }

    @classmethod
    def from_dict(cls, data: dict) -> PlannerSession:
        session = cls(
            scope_name=data["scope_name"],
            owner=data["owner"],
            targets=list(data["targets"]),
            base_url=data["base_url"],
            notes=data.get("notes", ""),
            tasks=[PlanTask(**row) for row in data.get("tasks", [])],
            findings=list(data.get("findings", [])),
            evidence=list(data.get("evidence", [])),
        )
        return session

    def save(self, path: str | Path) -> None:
        Path(path).write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> PlannerSession:
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    def report(self, fmt: str = "markdown") -> str:
        findings = correlate_findings(self.finding_objects())
        authorization = {
            "scope_name": self.scope_name,
            "owner": self.owner,
            "targets": self.targets,
            "recorded": True,
        }
        if fmt == "json":
            return report_json(findings, scope_name=self.scope_name, authorization=authorization)
        return report_markdown(findings, scope_name=self.scope_name, authorization=authorization)

    def status_summary(self) -> dict:
        counts = {status: sum(1 for t in self.tasks if t.status == status) for status in TASK_STATUSES}
        host = urllib.parse.urlsplit(self.base_url).hostname or self.base_url
        return {
            "scope": self.scope_name,
            "target_host": host,
            "phase": self.phase,
            "tasks": counts,
            "findings": len(self.findings),
            "evidence_entries": len(self.evidence),
            "next": self.next_steps(limit=1),
        }
