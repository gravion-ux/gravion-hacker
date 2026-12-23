"""Scope inventory and authorization record helpers."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

_SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*://")


def _is_overly_broad(target: str) -> bool:
    # A bare wildcard, an unspecified address or a
    # /0 network names every host there is, so it
    # scopes nothing: accepting it would let a
    # record that authorizes the whole internet
    # pass the gate meant to keep testing inside
    # an owned, named scope. A wildcard subdomain
    # of a named domain ("*.example.com") stays
    # scoped to that domain and is not broad.
    cleaned = _SCHEME.sub("", target.strip().casefold()).rstrip(".")
    host = cleaned.split("/", 1)[0]
    host = host.rsplit("@", 1)[-1]
    if host.startswith("[") and "]" in host:
        host = host[1 : host.index("]")]
    elif host.count(":") == 1:
        host = host.split(":", 1)[0]
    if host in {"*", "*.*"}:
        return True
    for candidate in (cleaned, host):
        try:
            network = ipaddress.ip_network(candidate, strict=False)
        except ValueError:
            continue
        if network.prefixlen == 0 or network.network_address.is_unspecified:
            return True
    return False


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
        # A tuple of targets is the same inventory as a
        # list: rejecting it would report a scoped
        # record as target-less. A bare string stays
        # rejected, since iterating it would scope its
        # characters one by one.
        if not isinstance(self.targets, (list, tuple)):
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
        if not isinstance(self.targets, (list, tuple)) or not self.normalized_targets():
            problems.append("at least one in-scope target is required")
        else:
            for target in self.normalized_targets():
                if _is_overly_broad(target):
                    problems.append(
                        f"overly broad target is not a scoped authorization: {target}"
                    )
        if not isinstance(self.notes, str):
            # Notes ride into the authorization record
            # verbatim: a non-string value would
            # serialize as a structure no reviewer wrote,
            # instead of failing as the caller error it
            # is, as non-string scope names already do.
            problems.append("notes must be a string")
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
