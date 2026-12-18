# Changelog

## Unreleased

- Planner + authorized live engine (`plan start/next/run/done/skip/import/report`): scope-gated
  guided session with a phase task tree (recon → enumeration → analysis → validation → reporting),
  offline next-step suggestions with reasons and stop criteria, save/resume, and real HTTP checks
  that only run inside the declared allowlist (out-of-scope hard-blocked and logged, GET/HEAD/OPTIONS
  only, conservative rate, request budget, redacted evidence). Checks: headers, cookies, CORS, TLS,
  advertised methods, exposed sensitive files (marker only, content never stored), directory listing,
  JWT, auth-session, two-own-account IDOR, reflected-marker encoding, SQL error surface (no
  extraction) and a lab-only SSRF listener. Findings flow into the existing correlation and
  executive/technical reports; the web UI gained a planner panel that loads session files.

- Authorization matrix (`authz`): offline scoring of recorded IDOR/BOLA, unauthenticated-access and
  privilege-escalation observations, with inconclusive responses kept as retest notes (never inflated
  into bugs), duplicate collapsing, report-safe labels and a safe own-accounts manual test plan.
- Evidence + disclosure (`evidence`, `disclosure`): SHA-256 evidence manifest that never copies
  content, redaction gate before sharing, chain-of-custody duplicate/hash verification, and a
  validated disclosure timeline with follow-up-due and retest next actions.
- Hardened both: a status recorded as a digit string (or under `observed`) scores exactly as the
  integer, so a stringified 200 cannot bury a cross-owner result; duplicate or empty evidence items
  block sharing, manifest verification counts copies and rejects malformed manifests, and disclosure
  dates must be real ISO dates with a whole-day follow-up window.
- Fixed `python -m gravion_hacker` (documented in the README) by adding the package entrypoint.
- Disclosure timelines now warn on skipped stages instead of passing the gap silently, and
  deeper channel-received chains (a fifth field and its element siblings) flag straight at the
  sink exactly as the assigned spelling already did.
- Disclosure timelines also warn when a stage is recorded more than once (latest date stands),
  and channel-received chains of any depth flag assigned or straight at the sink under the same
  declared-carrier limits, replacing the enumerated chain-shape table.
- Helper-result assigned chains and held-base chains straight at the sink now flag at any
  depth under the same declared-carrier limits, replacing the last enumerated chain-shape
  table; a shadowed or reassigned held base stays clean.
- A shadowed or reassigned held base no longer flags through the assigned element chain, the
  ranged spelling or a scalar parameter of the same name, while the genuine holder still flags;
  authorization observations whose recorded outcome contradicts a definitive status are rejected
  instead of silently scoring one half of the record.
- Tests: 717 Python tests and 10 web tests.
- Added local model mode: `gravion-hacker ai local --file report.json --slot <slot>` explains local
  findings with a model that is already installed on the machine, and `gravion-hacker ai models`
  reports what is installed, whether the weight files are intact and whether this machine can host
  them. The weights, their manifests and the notice that credits them live outside the repository;
  the server subprocess owns the weights and Gravion Hacker only talks to the loopback interface.
  The capacity verdict is honest: a machine that cannot host a model is reported as such. The
  graphics-memory reading comes from the operating system's own inventory of display adapters, so no
  device tool is needed and no vendor is named.

## 1.1.0 — 2026-11-26

- Renamed the product to Gravion Hacker (folder, package, CLI, README and web branding).
- Smarter/faster local intelligence: parallel analysis engine with deterministic ordering and timing,
  content-hash incremental cache, Quick/Full A–Z/Report-only presets.
- Authorized-output importers for Nuclei JSONL, ffuf JSON, Gobuster text, Nikto text/JSON and sqlmap
  text summaries; importers parse supplied output only and never execute external tools.
- Smart correlation: duplicate merging, corroboration confidence, priority by severity/confidence/
  context/remediation effort; executive + technical Markdown/JSON reports with bounty draft sections.
- AI mode: built-in offline assistant plus generic BYO endpoint/model/key mode for local findings only,
  with key-safety warnings and no scope-gate bypass.
- Premium web UI: animated hero, glass/3D-tilt cards, live-feeling scan console, severity visuals,
  filters, report export and an animated hacker pet reacting to scan states.
- Tests: 35 Python tests and 10 web tests passing; ruff clean. Synthetic benchmark: first run
  5.674 ms, cached runs 3.401–4.680 ms on the local sample.

## 1.0.0 — 2026-11-26

- Initial release of Gravion Hacker by Priyanshu Kumar Thakur.
- Offline-first A–Z authorized assessment modules: scope/authorization gate, HTTP headers, cookies,
  CORS, TLS/DNS snapshots, JWT audit, redacted secret scan, dependency manifests, source review,
  password policy, CVSS-style scoring, JSON/Markdown reporting.
- Bug bounty workflow helpers: scope checklist, dedupe checklist, 7-question gate, manual report drafts.
- Static web UI with authorization gate, severity badges and report export.
- CLI (`gravion-hacker`) for local file/snapshot checks.
- Full Python and web test suites; SHA-pinned CI.
