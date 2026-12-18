<img src="assets/banner.svg" alt="Gravion Hacker" width="100%"/>

# ⚔️ Gravion Hacker

[![CI](https://github.com/gravion-ux/gravion-hacker/actions/workflows/ci.yml/badge.svg)](https://github.com/gravion-ux/gravion-hacker/actions/workflows/ci.yml) [![CodeQL](https://github.com/gravion-ux/gravion-hacker/actions/workflows/codeql.yml/badge.svg)](https://github.com/gravion-ux/gravion-hacker/actions/workflows/codeql.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE) [![Release](https://img.shields.io/github/v/release/gravion-ux/gravion-hacker)](https://github.com/gravion-ux/gravion-hacker/releases)

**A–Z authorized security assessment suite — offline-first, evidence-driven, report-ready.**

By **Priyanshu Kumar Thakur**.

> ## Ethical use — read this first
>
> Use this tool only ethically and lawfully, on systems you own or are explicitly authorized to test.
> Any misuse is solely the responsibility of the person using it.
>
> Gravion Hacker is built for authorized security testing: your own systems, your local lab, and
> in-scope bug bounty programs where you hold explicit permission. It deliberately contains **no exploit
> payloads, no authentication bypass, no brute force or credential attacks, no malware, no evasion
> features and no aggressive third-party scanning**. Its power comes from coverage, automation,
> evidence quality, scoring and reporting inside an authorized scope.

## Why it exists

Professional red-team and bug bounty work is mostly disciplined assessment: inventory the scope,
check the basics everywhere, collect clean evidence, score honestly, and write a report a triager can
act on. Gravion Hacker packages that workflow into one offline-first suite with a CLI and a web UI.

## Safety model (built in, not bolted on)

- **Offline/local by default.** Analysers work on data you supply: pasted headers, uploaded snapshots,
  local files, synthetic lab data.
- **Authorization gate.** Scope records must name the scope, owner and targets and carry an explicit
  authorization confirmation. The web UI keeps the URL field locked until that gate is satisfied.
  Importing tool outputs that describe live targets also requires an explicit authorization confirmation.
- **Planner live checks stay inside the declared scope.** The guided planner sends real HTTP requests
  only to allowlisted hosts/paths (out-of-scope requests are hard-blocked and logged), only with safe
  methods (GET/HEAD/OPTIONS), at a conservative default rate, with a request budget and redacted
  evidence log. Every check carries safe-confirmation and stop criteria: minimal proof, no data
  extraction, no destructive payloads, no brute force, no state-changing requests. Authenticated
  checks use only your own test accounts.
- **Read-only checks only.** Headers, cookie flags, CORS policy, TLS/DNS snapshots, JWT structure,
  dependency manifests, local source review, password policy.
- **Redacted evidence.** Secret findings never print the secret itself.
- **Manual submission.** Bug bounty helpers produce checklists and drafts only. Nothing auto-submits.

## Smarter and faster than single-purpose tools

Single-purpose tools stop at raw output. Gravion Hacker adds a local intelligence layer on top of
authorized data you already have:

- **Parallel local engine** with deterministic ordering and per-module timing.
- **Content-hash cache** so repeat scans of unchanged files/snapshots return near-instantly.
- **Authorized-output importers** for Nuclei JSONL, ffuf JSON, Gobuster text, Nikto text/JSON and
  sqlmap text summaries. Importers only parse supplied output; they never execute those tools.
- **Smart correlation** that merges duplicates, boosts confidence when sources corroborate, and
  prioritises by severity, confidence, exploitability context and remediation effort.
- **Presets**: Quick, Full A–Z and Report-only imports in the CLI and web UI.
- **One-click reports**: executive summary + technical findings + copy-ready bug bounty draft
  sections in Markdown/JSON, always carrying the ethical-use note and scope record.

Synthetic local benchmark (headers/source sample only, this machine): first run **5.674 ms**,
cached runs **3.401–4.680 ms**, 52 correlated findings, cache 15 hits / 5 misses. Re-run with
`gravion-hacker benchmark`; numbers vary by machine and input size.

## AI mode

- **Built-in offline assistant**: deterministic local helper that explains findings, suggests next
  authorized checks and drafts report sections from local findings. It never calls the network.
- **BYO API mode**: generic endpoint + model + key fields with no third-party brand names. Keys stay
  only in browser local storage, a local config outside git, or environment variables — **never
  commit keys**. AI mode only analyses local findings/text you provide; it must not run attacks or
  bypass scope gates.

## Local model mode

Gravion Hacker can explain your findings with a model that is already installed on your own machine.
Weights and manifests live outside the repository, a server subprocess owns the weights, and the
tool only talks to the loopback interface. See [docs/LOCAL-MODELS.md](docs/LOCAL-MODELS.md).

```bash
gravion-hacker ai local --file report.json --slot primary --store ~/.gravion/models
gravion-hacker ai models --store ~/.gravion/models
```

`ai models` reports what is installed, whether the files are intact and whether this machine can
host them — a machine that cannot host a model is reported honestly rather than forced.

## Hacker pet

The web UI includes an animated hacker pet (orb guardian, fox scout and bot buddy styles) with idle
float/blink, scan pulse, alert and celebrate states driven by finding severity. It is lightweight,
offline and family-friendly.

## Modules (A–Z coverage)

| Area | Module | What it checks |
| --- | --- | --- |
| Scope | Asset & authorization record | Scope name, owner, targets, explicit authorization gate |
| Web | HTTP headers audit | HSTS, CSP weaknesses, clickjacking, version disclosure |
| Web | Cookie audit | Secure, HttpOnly, SameSite, SameSite=None misuse |
| Web | CORS audit | Wildcard origin, wildcard + credentials, missing Vary |
| Crypto | TLS/certificate snapshot | Weak protocols, expiry, SAN coverage, self-signed, weak signatures, small keys |
| DNS | DNS snapshot audit | SPF, DMARC, DKIM presence, dangling CNAME hints |
| Auth | JWT offline audit | alg=none, expiry, missing claims, sensitive claims (decode only) |
| Secrets | Local secret scan | Keys/tokens/private keys — redacted findings only |
| Supply chain | Manifest audit | package.json, requirements.txt, pyproject.toml pinning risks |
| Code | Source risky-pattern review | eval/exec, unsafe deserialization, shell=True, SQL formatting, TLS-off |
| Auth | Password policy checker | Length, MFA, breached-password screening, rate limiting |
| Reporting | Report generator | Executive + technical JSON/Markdown export, priority/confidence, bounty drafts |
| Intelligence | Engine + cache + correlation | Parallel local analysis, hash cache, dedupe/corroboration, timing |
| Imports | Authorized-output importers | Nuclei, ffuf, Gobuster, Nikto, sqlmap output parsing (never executed) |
| AI | Offline assistant + BYO mode | Local explanations/next checks/drafts; generic endpoint/model/key config |
| Workflow | Bug bounty helpers | Scope checklist, dedupe checklist, 7-question gate, report draft template |
| Auth | Authorization matrix | Recorded IDOR/BOLA, unauthenticated and privilege-escalation observations scored offline; safe own-accounts test plan (sends no requests) |
| Evidence | Evidence + disclosure | SHA-256 evidence manifest with redaction gate and chain-of-custody checks; disclosure timeline validation, follow-up and retest next actions |
| Planner | Guided session + live engine | Scope-gated task tree (recon → reporting), next-step suggestions with reasons, authorized live checks: headers/cookies/CORS/TLS/methods, exposed files, directory listing, auth session, two-account IDOR, reflected-marker, SQL error surface, lab SSRF listener; save/resume, evidence log, report |

## Quick start

### Web UI (static, offline-friendly)

```bash
cd web
python3 -m http.server 8000
# open http://localhost:8000
```

Paste headers/JWT/local text into a module card and run the check locally in your browser.
Export findings as JSON or Markdown.

### CLI

```bash
pip install -e .
gravion-hacker --help
gravion-hacker headers --file examples/headers-sample.txt
gravion-hacker --format markdown headers --file examples/headers-sample.txt
gravion-hacker authorize --file examples/authorization-sample.json
gravion-hacker checklists
gravion-hacker analyze --preset quick --headers-file examples/headers-sample.txt --format markdown
gravion-hacker import --tool nuclei --file authorized-output.jsonl --authorized-confirm
gravion-hacker benchmark
gravion-hacker ai explain --file report.json
gravion-hacker ai config-check
gravion-hacker authz --plan invoice
gravion-hacker authz --file examples/authz-observations-sample.json
gravion-hacker evidence --file evidence-items.json   # exit 2 until every item is redaction-clean
gravion-hacker disclosure --file examples/disclosure-sample.json
# Guided planner against your own lab (authorized scope only):
gravion-hacker plan start --session lab.json --scope-name local-lab \
  --owner "Priyanshu Kumar Thakur" --target 127.0.0.1:8080 \
  --base-url http://127.0.0.1:8080/ --authorized-confirm
gravion-hacker plan next --session lab.json
gravion-hacker plan run --session lab.json --check headers --authorized-confirm
gravion-hacker plan run --session lab.json --check exposed-files --authorized-confirm
GRAVION_COOKIE_A='session=...' GRAVION_COOKIE_B='session=...' \
  gravion-hacker plan run --session lab.json --check idor \
  --object-url http://127.0.0.1:8080/api/orders/1 --marker my-test-order --authorized-confirm
gravion-hacker plan report --session lab.json
```

Without installing:

```bash
PYTHONPATH=src python3 -m gravion_hacker.cli headers --file examples/headers-sample.txt
```

## Examples (synthetic lab data only)

`examples/headers-sample.txt` contains synthetic headers that intentionally miss security controls,
so the header/cookie/CORS analysers produce findings. `examples/authorization-sample.json` shows a
complete local-lab authorization record. `examples/password-policy-sample.json` shows a strong policy.

## Tests

```bash
python3 -m unittest discover -s tests -v
node --test web/tests/web.test.mjs
```

## Project layout

```text
src/gravion_hacker/   Python analysers, scoring, reporting, CLI
web/                      Static web UI (no network calls)
tests/                    Python test suite
examples/                 Synthetic lab samples
```

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Priyanshu Kumar Thakur.

## Case study

**Problem.** Authorised assessments produce evidence in fragments:
header checks in one tool, JWT notes in another, scanner output in a
third. Reassembling that into a prioritised, reproducible report is
slow, and duplicate findings from overlapping tools inflate the count.

**Design decisions.**

- **Offline-first analysis.** Modules analyse local evidence (headers,
  cookies, CORS, TLS, DNS, JWTs, redacted secrets, manifests, source
  patterns, password policy) with no network dependency, so the suite
  works in labs and restricted environments.
- **Importers parse, never execute.** Nuclei, ffuf, Gobuster, Nikto,
  and sqlmap outputs are parsed into findings; the tools themselves
  are never run by this suite.
- **Smart correlation.** Duplicate findings merge, corroboration raises
  confidence, and priority combines severity, confidence,
  exploitability context, and remediation effort — reports stay short
  and honest.
- **Deterministic ordering and caching.** Parallel analysis with
  content-hash incremental caching keeps reruns fast and stable;
  reports carry the scope/authorisation record.

**Threat model and scope.** Built for systems you own, your local lab,
and in-scope programmes where you hold explicit permission. The suite
contains no payloads, bypasses, or brute force by design; importing
live-target outputs requires an explicit authorisation confirmation.

**Test strategy.** 717 Python tests plus 10 web tests cover modules,
importers, correlation, presets, and report rendering; CI also runs
Ruff and CodeQL on every push.

**Measured outcomes.** Synthetic local benchmark: 52 correlated
findings from the bundled examples, first run under 6 ms, cached runs
under 5 ms. Release v1.1.0 is published.

**One-command setup.**

```bash
python -m unittest discover -s tests && python -m gravion_hacker --help
```

## FAQ and troubleshooting

**How do I verify my install?** Run the test suite: `python -m unittest discover -s tests`.
Every push runs the same suite in CI plus CodeQL and a lint gate.

**A check fails locally but passes in CI (or the reverse).** Confirm
you are on a supported runtime version, reinstall dependencies from a
clean environment, and re-run. If it still differs, open a bug report
with the exact command and output.

**What scope is this tool for?** Authorised testing and research on
systems you own or have written permission to test. The case study
above states the exact scope boundary; nothing outside it is
supported.

**Where do I report a problem?** Use the issue templates in this
repository. Security issues follow `SECURITY.md`.
