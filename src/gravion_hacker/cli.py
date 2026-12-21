"""CLI: offline local checks plus the scope-gated planner/live engine."""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
from pathlib import Path

from . import __version__
from .ai_assistant import (
    ByoAiConfig,
    build_byo_prompt,
    draft_report_section,
    explain_findings,
    explain_findings_with_local_model,
    local_model_status,
    next_authorized_checks,
)
from .authz import authz_test_plan, evaluate_authz_observations
from .bounty import DEDUPE_CHECKLIST, SCOPE_CHECKLIST, SEVEN_QUESTION_GATE
from .cache import AnalysisCache
from .cookies import audit_cookies
from .correlate import correlate_findings
from .cors import audit_cors
from .engine import PRESETS, LocalAnalysisEngine, benchmark_json
from .evidence import build_evidence_manifest, disclosure_status, evidence_findings
from .findings import SEVERITIES, Finding
from .headers import audit_headers
from .importers import import_output
from .jwt_audit import audit_jwt
from .live import CHECKS, ScopeBlocked
from .manifests import audit_manifest
from .password_policy import audit_password_policy
from .planner import PlannerSession
from .report import ETHICAL_NOTE, report_json, report_markdown
from .scope import AuthorizationRecord, require_authorization
from .secrets import scan_secrets
from .source_audit import audit_source
from .tls_dns import audit_dns_snapshot, audit_tls_snapshot


def _row_number(row: dict, key: str, default: float) -> float:
    # A hand-written findings file can carry NaN/Infinity (the
    # JSON parser accepts both) or a non-numeric value: fall
    # back to the default instead of crashing or, worse,
    # reading NaN confidence as full certainty. A recorded 0
    # is a real value and stays 0.
    value = row.get(key, default)
    if isinstance(value, bool):
        return default
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    return number if math.isfinite(number) else default


def _row_severity(row: dict) -> str:
    # A missing severity already defaulted to info, but
    # str() coercion turned null into "None", a blank
    # into "" and 123/["high"] into their spellings, so
    # each crashed the loader with a bare traceback.
    # Null/blank is missing, so it takes the same info
    # default; a real string folds case in the model;
    # an invented or non-string value is rejected by
    # name instead of silently downgrading a severity
    # the report actually stated.
    value = row.get("severity", "info")
    if value is None or (isinstance(value, str) and not value.strip()):
        return "info"
    if isinstance(value, str) and value.strip().lower() in SEVERITIES:
        return value
    raise ValueError(f"unknown severity: {value!r}")


def _row_text(row: dict, key: str, default: str) -> str:
    # Same str() trap as severity, one field over: the
    # loader coerced text fields before the model saw
    # them, so title null rendered as "None", module
    # ["cors"] as "['cors']" and remediation 123 as
    # "123" — values the model itself rejects by name.
    # Null is missing, so it takes the field default;
    # a real string (blank included) passes through;
    # anything else is rejected by name.
    value = row.get(key, default)
    if value is None:
        return default
    if isinstance(value, str):
        return value
    raise ValueError(f"{key} must be a string, got {value!r}")


def _read(path: str | None) -> str:
    if path:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    return sys.stdin.read()


def _read_named(label: str, path: str | None) -> str | None:
    # Only the ai loader guarded its read: every other
    # command let a missing or unreadable --file escape
    # as a bare FileNotFoundError traceback (exit 1).
    # A bad input path is a named error with exit 2,
    # like every other rejected input shape.
    try:
        return _read(path)
    except OSError as exc:
        print(f"{label}: {exc}", file=sys.stderr)
        return None


def _load_json_named(label: str, path: str, what: str) -> tuple[object, bool]:
    text = _read_named(label, path)
    if text is None:
        return None, False
    try:
        return json.loads(text), True
    except ValueError:
        print(f"{label}: {what} is not valid JSON", file=sys.stderr)
        return None, False


def _emit(
    findings: list[Finding], fmt: str, scope: str, *, performance: dict | None = None, authorized: bool = False
) -> int:
    authorization = {"scope_name": scope, "recorded": authorized}
    correlated = correlate_findings(findings)
    if fmt == "json":
        print(report_json(correlated, scope_name=scope, authorization=authorization, performance=performance))
    elif fmt == "markdown":
        print(report_markdown(correlated, scope_name=scope, authorization=authorization, performance=performance))
    else:
        for finding in correlated:
            print(
                f"[{finding.severity}] {finding.module}: {finding.title} "
                f"(priority {finding.priority}, confidence {finding.confidence}) — {finding.evidence}"
            )
        if not correlated:
            print("No findings from the supplied local data.")
        if performance:
            print(
                f"Timing: {performance.get('elapsed_ms')} ms · preset {performance.get('preset')} · "
                f"cache {performance.get('cache')}",
                file=sys.stderr,
            )
    return 0


def _require_import_authorization(args: argparse.Namespace) -> int | None:
    if not getattr(args, "authorized_confirm", False):
        print(
            "Imported tool outputs can describe live targets. Re-run with --authorized-confirm only for outputs "
            "from systems you own or are explicitly authorized to test.",
            file=sys.stderr,
        )
        return 2
    return None


def _findings_from_report(data: dict) -> list[Finding]:
    """Read the findings of a Gravion Hacker JSON report."""
    return [
        Finding(
            module=str(row.get("module", "report")),
            title=str(row.get("title", "Finding")),
            severity=str(row.get("severity", "info")),
            evidence=str(row.get("evidence", "")),
            remediation=str(row.get("remediation", "")),
            score=float(row.get("score", 0.0) or 0.0),
            confidence=float(row.get("confidence", 0.6) or 0.6),
            sources=list(row.get("sources", [])),
        )
        for row in data.get("findings", [])
        if isinstance(row, dict)
    ]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gravion-hacker",
        description=f"Authorized, offline-first security assessment suite. {ETHICAL_NOTE}",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--scope", default="local-lab", help="Scope/authorization record name for the report")
    parser.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    sub = parser.add_subparsers(dest="command", required=True)

    for name in ("headers", "cookies", "cors", "tls", "dns", "secrets", "source"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--file", help="Local file to analyse (default: stdin)")

    jwt_cmd = sub.add_parser("jwt")
    jwt_cmd.add_argument("token", help="JWT to decode and audit offline")

    manifest_cmd = sub.add_parser("manifest")
    manifest_cmd.add_argument("--file", required=True, help="package.json / requirements.txt / pyproject.toml")

    policy_cmd = sub.add_parser("password-policy")
    policy_cmd.add_argument("--file", required=True, help="JSON policy file")

    import_cmd = sub.add_parser("import", help="Import an authorized tool output you already generated")
    import_cmd.add_argument("--tool", choices=("auto", "nuclei", "ffuf", "gobuster", "nikto", "sqlmap"), default="auto")
    import_cmd.add_argument("--file", required=True, help="Local output file to parse (never executed)")
    import_cmd.add_argument(
        "--authorized-confirm", action="store_true", help="Confirm the output is from an authorized scope"
    )

    analyze_cmd = sub.add_parser("analyze", help="Run a fast parallel local preset")
    analyze_cmd.add_argument("--preset", choices=tuple(PRESETS), default="quick")
    analyze_cmd.add_argument("--workers", type=int, default=4)
    analyze_cmd.add_argument("--cache-file", help="Optional JSON cache file for repeat scans")
    analyze_cmd.add_argument("--headers-file")
    analyze_cmd.add_argument("--cookies-file")
    analyze_cmd.add_argument("--cors-file")
    analyze_cmd.add_argument("--tls-file")
    analyze_cmd.add_argument("--dns-file")
    analyze_cmd.add_argument("--secrets-file")
    analyze_cmd.add_argument("--source-file")
    analyze_cmd.add_argument("--jwt-token")
    analyze_cmd.add_argument("--manifest-file")
    analyze_cmd.add_argument("--password-policy-file")
    analyze_cmd.add_argument(
        "--import", dest="imports", action="append", default=[], help="tool:path or path (repeatable)"
    )
    analyze_cmd.add_argument("--authorized-confirm", action="store_true", help="Required when importing tool outputs")

    ai_cmd = sub.add_parser("ai", help="Offline/BYO AI assistance for local findings only")
    ai_sub = ai_cmd.add_subparsers(dest="ai_command", required=True)
    ai_explain = ai_sub.add_parser("explain", help="Explain findings from a Gravion Hacker JSON report offline")
    ai_explain.add_argument("--file", required=True, help="JSON report file")
    ai_draft = ai_sub.add_parser("draft", help="Draft report sections from a JSON report offline")
    ai_draft.add_argument("--file", required=True, help="JSON report file")
    ai_prompt = ai_sub.add_parser("prompt", help="Build a BYO prompt from local findings (no key included)")
    ai_prompt.add_argument("--file", required=True, help="JSON report file")
    ai_prompt.add_argument("--question", default="Explain these findings and suggest next authorized checks.")
    ai_local = ai_sub.add_parser("local", help="Explain findings with a locally served model")
    ai_local.add_argument("--file", required=True, help="JSON report file")
    ai_local.add_argument("--slot", required=True, help="Slot name in the local model store")
    ai_local.add_argument("--store", help="Path to the local model store (default: GRAVION_MODEL_STORE)")
    ai_local.add_argument("--question", default="Explain these findings and suggest next authorized checks.")
    ai_models = ai_sub.add_parser("models", help="Show the local model store status")
    ai_models.add_argument("--action", choices=("list", "verify", "capacity"), default="list")
    ai_models.add_argument("--store", help="Path to the local model store (default: GRAVION_MODEL_STORE)")
    ai_models.add_argument("--slot", help="Report only this slot")
    ai_sub.add_parser(
        "config-check", help="Validate GRAVION_AI_ENDPOINT/GRAVION_AI_MODEL/GRAVION_AI_KEY without printing the key"
    )

    sub.add_parser("benchmark", help="Run the synthetic local benchmark")
    sub.add_parser("checklists", help="Print scope, dedupe and 7-question gate checklists")

    auth_cmd = sub.add_parser("authorize", help="Validate an authorization record JSON file")
    auth_cmd.add_argument("--file", required=True)

    authz_cmd = sub.add_parser(
        "authz", help="Evaluate recorded authorization-matrix observations (offline; sends no requests)"
    )
    authz_cmd.add_argument("--file", help="JSON list of observations, or {\"observations\": [...]}")
    authz_cmd.add_argument(
        "--plan", action="append", default=[], metavar="RESOURCE",
        help="Print the safe manual test plan for a resource instead (repeatable)",
    )

    evidence_cmd = sub.add_parser("evidence", help="Build a redaction-checked SHA-256 evidence manifest")
    evidence_cmd.add_argument("--file", required=True, help="JSON list of {name, content, kind?, source?} items")

    disclosure_cmd = sub.add_parser("disclosure", help="Validate a disclosure timeline and next action")
    disclosure_cmd.add_argument("--file", required=True, help="JSON list of {stage, date} events")
    disclosure_cmd.add_argument("--today", help="Override today (YYYY-MM-DD) for follow-up calculation")
    disclosure_cmd.add_argument("--follow-up-days", type=int, default=14)

    plan_cmd = sub.add_parser(
        "plan", help="Guided planner + authorized live checks inside a declared scope"
    )
    plan_sub = plan_cmd.add_subparsers(dest="plan_command", required=True)
    plan_start = plan_sub.add_parser("start", help="Start a scope-gated planner session")
    plan_start.add_argument("--session", required=True, help="Session JSON file to create")
    plan_start.add_argument("--scope-name", required=True)
    plan_start.add_argument("--owner", required=True, help="Asset owner / programme name")
    plan_start.add_argument("--target", action="append", required=True,
                            help="In-scope target: host, *.domain, host/path or URL (repeatable)")
    plan_start.add_argument("--base-url", required=True)
    plan_start.add_argument("--notes", default="")
    plan_start.add_argument("--authorized-confirm", action="store_true",
                            help="Confirm explicit authorization for every target")
    for name in ("status", "next", "report"):
        cmd = plan_sub.add_parser(name)
        cmd.add_argument("--session", required=True)
    plan_run = plan_sub.add_parser("run", help="Run one live check inside the session scope")
    plan_run.add_argument("--session", required=True)
    plan_run.add_argument("--check", choices=tuple(CHECKS), required=True)
    plan_run.add_argument("--authorized-confirm", action="store_true",
                          help="Re-confirm authorization before live requests")
    plan_run.add_argument("--rate", type=float, default=2.0, help="Max requests per second (default 2)")
    plan_run.add_argument("--max-requests", type=int, default=200)
    plan_run.add_argument("--url", default="", help="Endpoint URL for parameter checks")
    plan_run.add_argument("--param", default="", help="Query parameter for parameter checks")
    plan_run.add_argument("--protected-url", default="")
    plan_run.add_argument("--object-url", default="")
    plan_run.add_argument("--marker", default="", help="Own test-object marker for the idor check")
    plan_run.add_argument("--token-env", default="GRAVION_TEST_JWT", help="Env var holding your test JWT")
    plan_run.add_argument("--cookie-env", default="GRAVION_COOKIE_A", help="Env var holding test account A cookie")
    plan_run.add_argument("--cookie-b-env", default="GRAVION_COOKIE_B", help="Env var holding test account B cookie")
    plan_run.add_argument("--lab", action="store_true", help="Confirm a local lab target (ssrf-lab check)")
    for name in ("done", "skip", "block"):
        cmd = plan_sub.add_parser(name)
        cmd.add_argument("--session", required=True)
        cmd.add_argument("task")
        cmd.add_argument("--note", default="")
    plan_import = plan_sub.add_parser("import", help="Feed authorized tool output into the session")
    plan_import.add_argument("--session", required=True)
    plan_import.add_argument("--tool", choices=("auto", "nuclei", "ffuf", "gobuster", "nikto", "sqlmap"),
                             default="auto")
    plan_import.add_argument("--file", required=True)
    plan_import.add_argument("--authorized-confirm", action="store_true")
    return parser


def _parse_import_spec(spec: str) -> tuple[str, str]:
    if ":" in spec and not Path(spec).exists():
        tool, path = spec.split(":", 1)
        return tool, path
    return "auto", spec


def _plan(args: argparse.Namespace) -> int:
    if args.plan_command == "start":
        try:
            session = PlannerSession.start(
                scope_name=args.scope_name,
                owner=args.owner,
                targets=args.target,
                base_url=args.base_url,
                authorized=args.authorized_confirm,
                notes=args.notes,
            )
        except (PermissionError, ValueError) as exc:
            print(f"plan: {exc}", file=sys.stderr)
            return 2
        session.save(args.session)
        print(json.dumps(session.status_summary(), indent=2))
        return 0
    try:
        session = PlannerSession.load(args.session)
    except (OSError, ValueError, KeyError) as exc:
        print(f"plan: cannot load session: {exc}", file=sys.stderr)
        return 2
    if args.plan_command == "status":
        print(json.dumps(session.status_summary(), indent=2))
        return 0
    if args.plan_command == "next":
        for step in session.next_steps(limit=3):
            print(f"[{step['phase']}] {step['id']}: {step['title']}")
            print(f"  why: {step['reason']}")
            print(f"  safe confirmation: {step['safe_confirmation']}")
            print(f"  stop: {step['stop_criteria']}")
        if not session.next_steps(limit=1):
            print("Plan complete. Run: plan report")
        return 0
    if args.plan_command == "report":
        print(session.report("json" if args.format == "json" else "markdown"))
        return 0
    if args.plan_command in ("done", "skip", "block"):
        status = {"done": "done", "skip": "skipped", "block": "blocked"}[args.plan_command]
        try:
            session.mark(args.task, status, note=args.note)
        except ValueError as exc:
            print(f"plan: {exc}", file=sys.stderr)
            return 2
        session.save(args.session)
        print(json.dumps(session.status_summary(), indent=2))
        return 0
    if args.plan_command == "import":
        blocked = _require_import_authorization(args)
        if blocked is not None:
            return blocked
        text = _read_named("plan import", args.file)
        if text is None:
            return 2
        try:
            added = session.import_tool_output(text, args.tool)
        except ValueError as exc:
            print(f"plan: {exc}", file=sys.stderr)
            return 2
        session.save(args.session)
        print(f"Imported {added} new finding(s) into the session.")
        return 0
    if args.plan_command == "run":
        if not args.authorized_confirm:
            print(
                "Live checks send real requests. Re-run with --authorized-confirm only inside "
                "your declared scope (own system, lab, or in-scope programme).",
                file=sys.stderr,
            )
            return 2
        params: dict = {}
        if args.check == "jwt":
            params["token"] = os.environ.get(args.token_env, "")
        elif args.check == "auth-session":
            params = {"protected_url": args.protected_url, "cookie": os.environ.get(args.cookie_env, "")}
        elif args.check == "idor":
            params = {
                "object_url": args.object_url,
                "cookie_a": os.environ.get(args.cookie_env, ""),
                "cookie_b": os.environ.get(args.cookie_b_env, ""),
                "marker": args.marker,
            }
        elif args.check in ("reflected-xss", "sqli-error", "ssrf-lab"):
            params = {"url": args.url, "param": args.param or ("q" if args.check == "reflected-xss" else "id")}
            if args.check == "ssrf-lab":
                params["param"] = args.param or "url"
                params["lab"] = args.lab
        client = session.client(rate_per_second=args.rate, max_requests=args.max_requests)
        try:
            findings = session.run_check(args.check, client=client, **params)
        except (ScopeBlocked, ValueError, OSError) as exc:
            session.save(args.session)
            print(f"plan: {exc}", file=sys.stderr)
            return 2
        session.save(args.session)
        return _emit(findings, args.format, session.scope_name, authorized=True)
    return 2


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    command = args.command
    if command == "checklists":
        print("Scope checklist:")
        for item in SCOPE_CHECKLIST:
            print(f"- {item}")
        print("\nDedupe checklist:")
        for item in DEDUPE_CHECKLIST:
            print(f"- {item}")
        print("\n7-question gate:")
        for item in SEVEN_QUESTION_GATE:
            print(f"- {item}")
        return 0
    if command == "benchmark":
        print(benchmark_json())
        return 0
    if command == "ai":
        if args.ai_command == "config-check":
            config = ByoAiConfig.from_env()
            problems = config.validate()
            print(json.dumps({"config": config.redacted(), "problems": problems}, indent=2))
            return 2 if problems else 0
        if args.ai_command == "models":
            try:
                status = local_model_status(store=args.store, slot=args.slot)
            except (ValueError, RuntimeError) as exc:
                print(str(exc), file=sys.stderr)
                return 2
            if args.action != "list":
                keep = "files" if args.action == "verify" else "reasons"
                for entry in status["slots"]:
                    for key in ("files", "reasons"):
                        if key != keep:
                            entry.pop(key, None)
            print(json.dumps(status, indent=2))
            return 0
        try:
            data = json.loads(_read(args.file))
        except OSError as exc:
            print(f"ai: {exc}", file=sys.stderr)
            return 2
        except ValueError:
            print("ai: report is not valid JSON", file=sys.stderr)
            return 2
        if not isinstance(data, dict):
            print("ai: report must be a JSON object", file=sys.stderr)
            return 2
        rows = data.get("findings", [])
        if rows is None:
            rows = []
        if not isinstance(rows, list):
            print(f"ai: findings must be a list, got {rows!r}", file=sys.stderr)
            return 2
        # A non-object row was silently filtered out, so a
        # report of two findings loaded as one with exit 0
        # and nothing said. A row the loader cannot read
        # is rejected by position, like every other bad
        # shape above, never dropped quietly.
        for index, row in enumerate(rows):
            if not isinstance(row, dict):
                print(f"ai: findings[{index}] must be an object, got {row!r}", file=sys.stderr)
                return 2
        try:
            findings = [
                Finding(
                    module=_row_text(row, "module", "report"),
                    title=_row_text(row, "title", "Finding"),
                    severity=_row_severity(row),
                    evidence=_row_text(row, "evidence", ""),
                    remediation=_row_text(row, "remediation", ""),
                    score=_row_number(row, "score", 0.0),
                    confidence=_row_number(row, "confidence", 0.6),
                    # Finding normalizes a bare string to one source;
                    # list() here would explode it into characters.
                    sources=row.get("sources", []),
                )
                for row in rows
            ]
        except ValueError as exc:
            print(f"ai: {exc}", file=sys.stderr)
            return 2
        if args.ai_command == "explain":
            print(explain_findings(findings))
            print("\nNext authorized checks:")
            for item in next_authorized_checks(findings):
                print(f"- {item}")
            return 0
        if args.ai_command == "draft":
            for finding in findings[:10]:
                print(draft_report_section(finding, scope_name=args.scope))
                print("\n---\n")
            return 0
        if args.ai_command == "prompt":
            print(json.dumps(build_byo_prompt(findings, scope_name=args.scope, question=args.question), indent=2))
            return 0
        if args.ai_command == "local":
            try:
                answer = explain_findings_with_local_model(
                    findings,
                    slot=args.slot,
                    store=args.store,
                    scope_name=args.scope,
                    question=args.question,
                )
            except (ValueError, RuntimeError) as exc:
                print(str(exc), file=sys.stderr)
                return 2
            print(answer["content"])
            return 0
    if command == "authorize":
        data, ok = _load_json_named("Authorization gate", args.file, "record")
        if not ok:
            return 2
        if not isinstance(data, dict):
            print("Authorization gate: record must be a JSON object", file=sys.stderr)
            return 2
        # Field values reach the gate exactly as
        # written: coercing them here would turn a
        # string "false" into an authorization, a
        # bare target string into a list of its
        # characters, and structured notes into text,
        # passing records the gate itself rejects.
        record = AuthorizationRecord(
            scope_name=data.get("scope_name", ""),
            owner=data.get("owner", ""),
            targets=data.get("targets", []),
            authorized=data.get("authorized", False),
            notes=data.get("notes", ""),
        )
        try:
            require_authorization(record)
        except PermissionError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        print("Authorization record is complete for the declared scope.")
        return 0
    if command == "import":
        blocked = _require_import_authorization(args)
        if blocked is not None:
            return blocked
        text = _read_named("import", args.file)
        if text is None:
            return 2
        return _emit(import_output(text, args.tool), args.format, args.scope, authorized=True)
    if command == "analyze":
        imports: list[tuple[str, str]] = []
        if args.imports:
            blocked = _require_import_authorization(args)
            if blocked is not None:
                return blocked
            for spec in args.imports:
                tool, path = _parse_import_spec(spec)
                text = _read_named("analyze", path)
                if text is None:
                    return 2
                imports.append((tool, text))
        texts = {}
        for key, file_arg in (
            ("headers", args.headers_file),
            ("cookies", args.cookies_file),
            ("cors", args.cors_file),
            ("tls", args.tls_file),
            ("dns", args.dns_file),
            ("secrets", args.secrets_file),
            ("source", args.source_file),
        ):
            if not file_arg:
                texts[key] = ""
                continue
            text = _read_named("analyze", file_arg)
            if text is None:
                return 2
            texts[key] = text
        texts["jwt"] = args.jwt_token or ""
        manifest_text = ""
        if args.manifest_file:
            manifest_text = _read_named("analyze", args.manifest_file)
            if manifest_text is None:
                return 2
        # The password policy parse sat unguarded inside
        # the engine call: malformed JSON or a missing
        # file crashed analyze with a bare traceback.
        password_policy = None
        if args.password_policy_file:
            password_policy, ok = _load_json_named("analyze", args.password_policy_file, "password policy file")
            if not ok:
                return 2
        cache = AnalysisCache(Path(args.cache_file) if args.cache_file else None)
        engine = LocalAnalysisEngine(cache=cache, workers=args.workers)
        result = engine.analyse_bundle(
            texts=texts,
            manifest_name=Path(args.manifest_file).name if args.manifest_file else "",
            manifest_text=manifest_text,
            password_policy=password_policy,
            imports=imports,
            preset=args.preset,
        )
        return _emit(
            result.findings, args.format, args.scope, performance=result.performance(), authorized=bool(imports)
        )
    if command == "authz":
        if args.plan:
            try:
                steps = authz_test_plan(args.plan)
            except ValueError as exc:
                print(str(exc), file=sys.stderr)
                return 2
            for index, step in enumerate(steps, 1):
                print(f"{index}. {step}")
            return 0
        if not args.file:
            print("authz: pass --file observations.json or --plan RESOURCE", file=sys.stderr)
            return 2
        data, ok = _load_json_named("authz", args.file, "observations file")
        if not ok:
            return 2
        try:
            observations = data.get("observations") if isinstance(data, dict) else data
            findings = evaluate_authz_observations(observations)
        except (ValueError, TypeError) as exc:
            print(f"authz: {exc}", file=sys.stderr)
            return 2
        return _emit(findings, args.format, args.scope)
    if command == "evidence":
        data, ok = _load_json_named("evidence", args.file, "items file")
        if not ok:
            return 2
        try:
            items = data.get("items") if isinstance(data, dict) else data
            manifest = build_evidence_manifest(items, scope_name=args.scope)
        except (ValueError, TypeError) as exc:
            print(f"evidence: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(manifest, indent=2))
        for finding in evidence_findings(manifest):
            print(f"[{finding.severity}] {finding.title} — {finding.evidence}", file=sys.stderr)
        return 0 if manifest["share_ready"] else 2
    if command == "disclosure":
        data, ok = _load_json_named("disclosure", args.file, "events file")
        if not ok:
            return 2
        try:
            events = data.get("events") if isinstance(data, dict) else data
            status = disclosure_status(events, today=args.today, follow_up_after_days=args.follow_up_days)
        except (ValueError, TypeError) as exc:
            print(f"disclosure: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(status, indent=2))
        return 0
    if command == "plan":
        return _plan(args)
    if command == "jwt":
        return _emit(audit_jwt(args.token), args.format, args.scope)
    if command == "manifest":
        text = _read_named("manifest", args.file)
        if text is None:
            return 2
        return _emit(audit_manifest(args.file, text), args.format, args.scope)
    if command == "password-policy":
        # Unguarded parse: malformed JSON or a missing
        # file crashed with a bare traceback instead of
        # the named exit 2 every other loader gives.
        policy, ok = _load_json_named("password-policy", args.file, "policy file")
        if not ok:
            return 2
        return _emit(audit_password_policy(policy), args.format, args.scope)

    text = _read_named(command, args.file)
    if text is None:
        return 2
    analysers = {
        "headers": audit_headers,
        "cookies": audit_cookies,
        "cors": audit_cors,
        "tls": audit_tls_snapshot,
        "dns": audit_dns_snapshot,
        "secrets": scan_secrets,
        "source": audit_source,
    }
    return _emit(analysers[command](text), args.format, args.scope)


if __name__ == "__main__":
    raise SystemExit(main())
