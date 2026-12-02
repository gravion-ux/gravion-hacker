"""Dependency manifest audit for supplied manifest text."""

from __future__ import annotations

import json
import re

from .findings import Finding


def audit_package_json(text: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return [Finding("manifests", "package.json could not be parsed", "info", "invalid JSON", "Provide valid JSON.")]
    # Valid JSON whose root is not an object (a list, a
    # string, a number) is not a manifest: report it
    # instead of crashing on the section lookups below.
    if not isinstance(data, dict):
        return [
            Finding(
                "manifests",
                "package.json is not an object",
                "info",
                "root is not a JSON object",
                "Provide a package.json object with dependency sections.",
            )
        ]
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = data.get(section, {})
        if not isinstance(deps, dict):
            continue
        for name, raw_version in deps.items():
            # A version that is not text (a number, a
            # boolean, null) or is empty names no release
            # at all, so it must not read as pinned.
            if not isinstance(raw_version, str) or not raw_version.strip():
                display = repr(raw_version) if not isinstance(raw_version, str) else "(empty)"
                findings.append(
                    Finding(
                        "manifests",
                        f"Unpinned dependency: {name}",
                        "medium",
                        f"{name}: {display}",
                        "Pin dependencies to exact versions and use a lockfile.",
                    )
                )
                continue
            version = raw_version.strip()
            lowered = version.lower()
            if lowered in ("*", "x", "latest"):
                findings.append(
                    Finding(
                        "manifests",
                        f"Unpinned dependency: {name}",
                        "medium",
                        f"{name}: {version}",
                        "Pin dependencies to exact versions and use a lockfile.",
                    )
                )
            elif (
                version.startswith(("^", "~", ">", "<"))
                or "||" in version
                or re.search(r"\s-\s", version)
                or re.search(r"(?:^|[.\s])[x*](?:$|[.\s])", lowered)
                or re.fullmatch(r"v?\d+(?:\.\d+)?", version)
            ):
                # Ranges hide in more shapes than a leading
                # operator: unions, hyphen ranges, x-ranges
                # ("1.2.x") and partial versions ("1.2",
                # which admits every 1.2.x release) all let
                # the resolved release drift between builds.
                findings.append(
                    Finding(
                        "manifests",
                        f"Loose version range: {name}",
                        "low",
                        f"{name}: {version}",
                        "Prefer exact pins with a committed lockfile for reproducible builds.",
                    )
                )
            if (
                "://" in version
                or "git@" in version
                or version.startswith(
                    (
                        "git+",
                        "git:",
                        "github:",
                        "gitlab:",
                        "bitbucket:",
                        "gist:",
                        "file:",
                        "link:",
                        "portal:",
                        "./",
                        "../",
                        "/",
                    )
                )
                or re.fullmatch(r"[\w.-]+/[\w.-]+(?:#.*)?", version)
            ):
                # Non-registry specifiers (hosted shortcuts,
                # local paths, bare user/repo shorthands)
                # bypass registry integrity hashes just as
                # surely as a full URL. A prerelease tag
                # that merely contains "http" stays a
                # registry version and must not flag.
                findings.append(
                    Finding(
                        "manifests",
                        f"Dependency from URL/VCS: {name}",
                        "medium",
                        f"{name}: {version}",
                        "Prefer registry releases with integrity hashes.",
                    )
                )
    return findings


def audit_requirements(text: str) -> list[Finding]:
    findings: list[Finding] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "==" not in stripped:
            findings.append(
                Finding(
                    "manifests",
                    "Unpinned Python requirement",
                    "medium",
                    stripped,
                    "Pin with == and record hashes where possible.",
                )
            )
        if stripped.startswith(("http://", "git+")):
            findings.append(
                Finding(
                    "manifests", "Requirement from URL/VCS", "medium", stripped, "Prefer PyPI releases with hashes."
                )
            )
    return findings


def audit_pyproject(text: str) -> list[Finding]:
    findings: list[Finding] = []
    for match in re.finditer(r'"([A-Za-z0-9_.\-]+)([^"]*)"', text):
        name, spec = match.group(1), match.group(2)
        if name.lower() in ("name", "version", "description"):
            continue
        if spec and "==" not in spec and any(op in spec for op in (">=", "<=", "~=", ">", "<")):
            findings.append(
                Finding(
                    "manifests",
                    f"Loose Python dependency range: {name}",
                    "low",
                    f"{name}{spec}",
                    "Consider exact pins or a lockfile for applications.",
                )
            )
    return findings


def audit_manifest(filename: str, text: str) -> list[Finding]:
    lower = filename.lower()
    if lower.endswith("package.json"):
        return audit_package_json(text)
    if lower.endswith("requirements.txt"):
        return audit_requirements(text)
    if lower.endswith("pyproject.toml"):
        return audit_pyproject(text)
    return [
        Finding(
            "manifests",
            "Unsupported manifest type",
            "info",
            filename,
            "Supported: package.json, requirements.txt, pyproject.toml.",
        )
    ]
