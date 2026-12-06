"""Dependency manifest audit for supplied manifest text."""

from __future__ import annotations

import json
import re

from .findings import Finding


def audit_package_json(text: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        data = json.loads(text)
    # A number too long to convert raises a plain
    # ValueError from the JSON parser rather than a
    # JSONDecodeError; it is still unparseable input
    # for this audit, not a crash.
    except ValueError:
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
            elif re.fullmatch(r"[A-Za-z][A-Za-z0-9._-]*", version) and not re.fullmatch(
                r"v\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?", version
            ):
                # A bare word that is not a version is a
                # dist-tag ("next", "beta"): npm resolves
                # it to whatever release the tag points at
                # today, so the installed release drifts
                # exactly like "latest" while looking like
                # a deliberate pin. A v-prefixed exact
                # version ("v1.2.3") names one release and
                # stays clean, as does a prerelease
                # version, which starts with a digit.
                findings.append(
                    Finding(
                        "manifests",
                        f"Unpinned dependency: {name}",
                        "medium",
                        f"{name}: {version}",
                        "Pin dependencies to exact versions and use a lockfile.",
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
        display = stripped
        # Option lines (-r/-c includes, --index-url,
        # --hash continuations) configure the install
        # instead of naming a requirement: a --hash line
        # belongs to the requirement above it, so judging
        # it as unpinned flags the most strictly pinned
        # files. An editable install (-e/--editable) does
        # name a source, so its target is judged like a
        # bare URL line below.
        if stripped.startswith("-"):
            # Two options weaken the download itself
            # rather than naming a requirement:
            # --trusted-host tells pip to accept the
            # host even when its TLS certificate is
            # invalid or the connection is plaintext,
            # and a plaintext http index serves package
            # files (and any index credentials) to
            # whoever sits on the path. An https index
            # keeps both protections and stays clean.
            if re.search(r"(?:^|\s)--trusted-host\b", stripped):
                findings.append(
                    Finding(
                        "manifests",
                        "Requirement trusts a host without TLS verification",
                        "high",
                        display,
                        "Remove --trusted-host; serve packages over HTTPS with a valid certificate.",
                    )
                )
            if re.search(
                r"(?i)(?:^|\s)(?:-i|--index-url|--extra-index-url)(?:\s+|=)http://",
                stripped,
            ):
                findings.append(
                    Finding(
                        "manifests",
                        "Requirement index uses plaintext HTTP",
                        "high",
                        display,
                        "Use an https:// package index so downloads are authenticated and encrypted.",
                    )
                )
            editable = re.match(r"^(?:-e|--editable)(?:\s+|=)?(\S.*)$", stripped)
            if editable is None:
                continue
            stripped = editable.group(1).strip()
        # Only the part before ";" names the requirement:
        # an environment marker after it carries its own
        # comparisons, so a marker such as
        # python_version == "3.11" must not read as the
        # requirement's pin. A wildcard equality
        # (==2.31.*) admits every release in the range,
        # so the == sign alone must not read as an exact
        # pin either. An inline comment (whitespace then
        # #) is not part of the requirement either, so a
        # "*" inside one must not read as a wildcard pin;
        # a URL fragment (#egg=...) carries no whitespace
        # before its # and stays part of the requirement.
        requirement = stripped.split(";", 1)[0].strip()
        requirement = re.split(r"\s+#", requirement, maxsplit=1)[0].strip()
        if "==" not in requirement:
            findings.append(
                Finding(
                    "manifests",
                    "Unpinned Python requirement",
                    "medium",
                    display,
                    "Pin with == and record hashes where possible.",
                )
            )
        elif "*" in requirement.split("==", 1)[1].split(",", 1)[0]:
            findings.append(
                Finding(
                    "manifests",
                    "Wildcard-pinned Python requirement",
                    "medium",
                    display,
                    "Pin the exact version (==X.Y.Z); a wildcard pin lets the resolved release drift.",
                )
            )
        # A direct reference (name @ https://...) or a
        # bare URL/VCS line installs from outside the
        # registry, bypassing registry hashes just as
        # surely as a git+ line; the name in front of
        # the @ must not hide the URL behind it.
        direct_ref = requirement.split("@", 1)[1].strip() if "@" in requirement else ""
        if requirement.startswith(
            ("http://", "https://", "git+", "hg+", "svn+", "bzr+")
        ) or (
            direct_ref
            and (
                "://" in direct_ref
                or direct_ref.startswith(("git+", "hg+", "svn+", "bzr+", "file:"))
            )
        ):
            findings.append(
                Finding(
                    "manifests", "Requirement from URL/VCS", "medium", display, "Prefer PyPI releases with hashes."
                )
            )
    return findings


def audit_pyproject(text: str) -> list[Finding]:
    findings: list[Finding] = []
    for match in re.finditer(r'"([A-Za-z0-9_.\-]+)([^"]*)"', text):
        name, spec = match.group(1), match.group(2)
        if name.lower() in ("name", "version", "description"):
            continue
        if not spec:
            continue
        # Only the part before ";" is the version spec:
        # a marker after it carries its own comparisons.
        # A wildcard equality (==2.31.*) admits every
        # release in the range, so the == sign alone
        # must not read as an exact pin, and a direct
        # URL reference (name @ https://...) installs
        # from outside the registry. Only the "@" form
        # counts: a bare URL string elsewhere in the
        # file (a homepage link) names no dependency.
        spec_head = spec.split(";", 1)[0]
        if spec_head.strip().startswith("@") and "://" in spec_head:
            findings.append(
                Finding(
                    "manifests",
                    f"Python dependency from URL/VCS: {name}",
                    "medium",
                    f"{name}{spec}",
                    "Prefer registry releases with hashes.",
                )
            )
        elif "==" in spec_head:
            if "*" in spec_head.split("==", 1)[1].split(",", 1)[0]:
                findings.append(
                    Finding(
                        "manifests",
                        f"Loose Python dependency range: {name}",
                        "low",
                        f"{name}{spec}",
                        "Consider exact pins or a lockfile for applications.",
                    )
                )
        elif any(op in spec_head for op in (">=", "<=", "~=", ">", "<")):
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
