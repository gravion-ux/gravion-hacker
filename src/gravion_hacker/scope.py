"""Scope inventory and authorization record helpers."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class AuthorizationRecord:
    scope_name: str
    owner: str
    targets: list[str] = field(default_factory=list)
    authorized: bool = False
    notes: str = ""

    def normalized_targets(self) -> list[str]:
        """Return in-scope targets stripped, blank-free and de-duplicated."""
        seen: set[str] = set()
        normalized: list[str] = []
        if not isinstance(self.targets, list):
            return normalized
        for target in self.targets:
            if not isinstance(target, str):
                continue
            cleaned = target.strip()
            if not cleaned:
                continue
            key = cleaned.casefold()
            if key in seen:
                continue
            seen.add(key)
            normalized.append(cleaned)
        return normalized

    def validate(self) -> list[str]:
        problems: list[str] = []
        if not isinstance(self.scope_name, str) or not self.scope_name.strip():
            problems.append("scope name is required")
        if not isinstance(self.owner, str) or not self.owner.strip():
            problems.append("asset owner is required")
        if not isinstance(self.targets, list) or not self.normalized_targets():
            problems.append("at least one in-scope target is required")
        if self.authorized is not True:
            problems.append("explicit authorization confirmation is required")
        return problems

    def to_dict(self) -> dict:
        return {
            "scope_name": self.scope_name,
            "owner": self.owner,
            "targets": self.normalized_targets(),
            "authorized": self.authorized is True,
            "notes": self.notes,
        }


def require_authorization(record: AuthorizationRecord) -> None:
    problems = record.validate()
    if problems:
        raise PermissionError("Authorization gate: " + "; ".join(problems))
