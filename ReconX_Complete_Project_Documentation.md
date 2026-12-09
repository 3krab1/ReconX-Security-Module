# ReconX - Complete Project Documentation

**Project:** ReconX - Automated Cybersecurity Reconnaissance and Attack Surface Intelligence Platform
**Repository:** `security-module/` (Security Module)
**Version:** 1.0 - 09 December 2026
**Documentation status:** final, based on direct source inspection

---

## Document control and evidence policy

This document describes ReconX from the beginning of the project to the final intended product. It follows one rule everywhere: **the source code decides**.

| Label | Meaning in this document |
| --- | --- |
| **Implemented / Verified** | Present in `security-module/` and exercised by the test suite |
| **Implemented / Not fully verified** | Present in source but not proven end-to-end on this machine (e.g. a live tool run) |
| **Partial** | Present with a documented limitation |
| **Planned / Proposed** | Designed for the integrated product but not implemented in this workspace |
| **Absent** | Does not exist in the project |

Verified facts in this document come from reading the actual modules (`core/orchestrator.py`, every `core/*_scan.py`, `utils/*.py`, `adapters/*`, `api/main.py`, `cli.py`, `reporting/cli_report.py`, `schemas.py`, `config.py`) and from executing the test suite (`218 passed`).

The Web Platform, AI Module, PostgreSQL database, JWT authentication and user management **are not implemented in this repository**. They are described as the intended architecture and are always labeled as such.

---

## 0. Executive summary

ReconX is an authorized reconnaissance platform. Its implemented part, the Security Module, is a Python scanning engine with a CLI and a FastAPI service. It validates every target, enforces an authorization scope, orchestrates eleven standard security tools, normalizes their heterogeneous output into one schema, removes duplicates while preserving provenance, and produces a versioned JSON report plus a 15-section terminal report.

The project's larger vision is a three-module platform: a Web Platform for users and dashboards, the Security Module as the scanning engine, and an AI Analysis Module that explains findings and recommends remediation - backed by PostgreSQL. Only the Security Module exists in this workspace. The documentation models the rest as the defined final architecture without pretending it was inspected.

Key verified numbers:

- 11 external tools integrated.
- 6,860 lines of application code (plus 16 test files).
- 218 tests passing.
- 3 API endpoints.
- 23-field normalized finding schema; 15-section CLI report.
- 4 Git commits (17-18 October 2026) as the only exact historical dates.

---

# 1. Investigation method and workspace inventory

## 1.1 How the investigation was performed

1. Enumerated every file in the workspace, excluding virtual environments and caches.
2. Read the entry points (`cli.py`, `api/main.py`), the contracts (`schemas.py`, `config.py`) and the orchestrator in full.
3. Read every engine (`core/*_scan.py`), the utilities (`utils/*.py`), the adapter framework and the reporting layer.
4. Extracted the real import graph with Python's `ast` module (107 local dependency edges).
5. Measured module sizes and collected the test inventory.
6. Executed the test suite in the project's own virtual environment.
7. Compared the code against the existing documentation (`README.md`, `docs/*.md`) and kept the code as the authority.

## 1.2 Workspace inventory

| Category | Content |
| --- | --- |
| Languages | Python (application and tests), YAML (configuration), Mermaid (diagrams), Markdown (documentation), Dockerfile |
| Frameworks / libraries | FastAPI 0.143.3, Uvicorn 0.54.0, Pydantic 2.14.1, PyYAML 6.0.3; pytest + pytest-asyncio (dev) |
| Main entry points | `cli.py`, `api/main.py` (`app`), Dockerfile `CMD` |
| Application packages | `core/`, `utils/`, `adapters/`, `api/`, `reporting/`, plus `schemas.py`, `config.py` |
| Configuration | `config.py` (constants), `config.example.yaml` -> `config.yaml`, `.env.example` (`RECONX_<TOOL>_BIN`), `pytest.ini` |
| External dependencies | 11 security tool binaries; OS packages `nmap`, `dnsutils`, `whatweb`; Go tools built in the Dockerfile |
| API endpoints | `GET /health`, `POST /scan`, `GET /scan/{scan_id}` |
| Data models | `ScanReport`, `NormalizedFinding`, `Port`, `HostResult`, `Subdomain`, `EndpointResult`, `EndpointDiscoveryResult`, `DNSRecord`, `DNSResult`, `Finding`, `NetworkResult`, `WebResult`, `ToolExecutionStatus` |
| Report generation | `reporting/cli_report.py` (terminal), `cli.py:save_json_report` (JSON file), `GET /scan/{id}` (API JSON) |
| Logging | `utils/logging_setup.py`: console, rotating `logs/reconx.log`, dedicated `logs/audit.log` |
| Error handling | `ToolExecutionError` family, `_stage()` isolation, `InvalidTargetError`, scope refusal reports |
| Testing | `tests/` - 16 files, 218 tests, fixtures for Nmap XML, Nuclei JSONL, FFUF JSON |
| Deployment | Multi-stage `Dockerfile`, `.dockerignore`, uvicorn on port 8000, `/health` healthcheck |
| Existing integration points | `ScanReport` JSON contract; REST endpoints; `adapters/registry.py` |

## 1.3 What is not in the workspace

- No Web frontend or Web backend.
- No AI Module or LLM client.
- No database, ORM, migrations or SQL.
- No authentication, users, roles or sessions in the API.
- No scan queue or persistent scan store.

These absences are verified (no matching code or dependencies exist), not assumed.

---

# 2. Project identity and description

## 2.1 What is ReconX?

ReconX is a cybersecurity reconnaissance and attack-surface intelligence platform. It automates the collection of information about an organization's exposed systems - DNS records, subdomains, live web services, open ports, technologies, URLs and endpoints - and then flags potential vulnerability signals. It is built around an explicitly authorized scope and produces a structured, deduplicated report that downstream tools (an AI analysis service, a web dashboard, a database) can consume.

In its current state ReconX is the **Security Module**: a working scanning engine with a CLI and a REST API. In its intended final state it is a **three-module platform** with a Web Platform, the Security Module and an AI Analysis Module, backed by PostgreSQL.

## 2.2 What cybersecurity problem does it solve?

Real reconnaissance is fragmented. An analyst runs `dig`, `subfinder`, `amass`, `naabu`, `nmap`, `httpx`, `whatweb`, `katana`, `ffuf`, `gobuster` and `nuclei`, each with its own flags, its own output format, and its own failure modes. The analyst must:

- remember and safely construct dozens of commands;
- avoid accidentally scanning out-of-scope or hostile targets;
- merge 11 different output formats;
- remove duplicates that appear across tools;
- keep track of which tool found what;
- decide whether a finding is real or noise.

ReconX solves the orchestration, safety, normalization and provenance problem: one validated target goes in, one consistent report comes out, with per-tool status and a clear separation between discovered facts and potential vulnerability signals.

## 2.3 Why is this project needed?

- **Safety:** scanning without authorization is a legal and ethical hazard. ReconX puts target-shape validation and a scope guard in front of every tool.
- **Consistency:** the same target should produce the same structured report regardless of which tool discovered a fact.
- **Time:** a manual multi-tool run takes a long time and is error-prone; the orchestrator sequences it automatically.
- **Traceability:** every tool's status, duration and error is recorded, and every authorization decision is audited.
- **Integration:** the JSON contract lets a web platform and an AI module consume the results without knowing which CLI produced them.

## 2.4 Intended users

- Security analysts and penetration testers doing authorized assessments.
- Students and researchers learning reconnaissance in a lab.
- Small security teams without a commercial attack-surface management product.
- Developers who need a structured scan report to build on (the Web/AI modules).

## 2.5 Main objectives

1. Automate multi-tool reconnaissance.
2. Normalize heterogeneous output into one stable schema.
3. Deduplicate without losing evidence.
4. Enforce target validation and authorization scope.
5. Detect potential vulnerability signals without overstating them.
6. Expose results through a CLI, a JSON report and a REST API.
7. Serve as the engine of a larger web + AI platform.

## 2.6 Why not just run the tools manually?

| Manual approach | ReconX |
| --- | --- |
| 11 different command syntaxes | One validated target and one workflow |
| Easy to forget a tool or a flag | Deterministic pipeline with explicit stages |
| No authorization gate | Mandatory validation + scope guard + audit log |
| 11 output formats | One `ScanReport` schema |
| Duplicates everywhere | Deterministic dedup with provenance merge |
| No record of failures | Per-tool `ToolExecutionStatus` and `errors[]` |
| No timeout discipline | Finite timeouts, process-group kills, output caps |
| No API | CLI + FastAPI + versioned JSON contract |
| No separation of facts vs suspicions | `verification_status="potential"` on vulnerability signals |

## 2.7 Main value

ReconX turns a fragile collection of command-line tools into a **safe, observable, normalized reconnaissance service** whose output is a contract other modules can build on. Its differentiators are the authorization model, the unified schema, the honest partial-failure reporting, and the fact that it never presents a potential signal as a confirmed vulnerability.

## 2.8 Limitations (honest list)

- The Security Module is the only implemented module; there is no Web UI, AI analysis, database or user authentication in this repository.
- API scan results are in memory and disappear on restart.
- The API has no end-user authentication (rate limits only).
- No redirect scope enforcement and no DNS-resolution re-check for the private-IP policy.
- Findings from Nuclei are potential signals, not verified vulnerabilities.
- Tests are mock/fixture based; no live-target automated suite is included.
- A single scan runs stages sequentially; scale-out needs shared state and a durable queue.
- Docker image build was not verified in this environment.

## 2.9 What makes it different from a simple command-line scanner?

A simple scanner is a command wrapper. ReconX adds:

1. a **security gate** (validation + authorization + audit) before any tool;
2. a **shared execution substrate** (timeouts, process groups, output caps, classified errors);
3. a **normalization layer** with a versioned cross-team contract;
4. a **deduplication layer** with provenance merging;
5. **per-tool observability** and honest status semantics (`partial` is not `done`);
6. **two entry points** (CLI and REST) over the same engine;
7. an **adapter framework** with availability checks, dry runs and structured execution records.

## 2.10 Four descriptions

**Short description.** ReconX is an authorized reconnaissance platform that orchestrates eleven security tools behind one validated target and produces a normalized, deduplicated JSON report.

**Detailed academic description.** ReconX addresses the fragmentation of open-source reconnaissance tooling by introducing a layered security engine: mandatory target-shape validation, a policy-driven authorization guard with an immutable audit trail, a failure-isolated asynchronous orchestrator with deadline and cancellation semantics, per-tool engines with pure command builders and tolerant parsers, a tool-agnostic normalization schema, and deterministic deduplication with provenance merging. The engine is exposed through an interactive CLI and a FastAPI service and is designed as the scanning component of a three-module platform comprising a web application and an AI analysis service over a relational database. The implemented subset is empirically validated by 218 automated tests.

**Professional presentation description.** ReconX automates attack-surface discovery for authorized targets. One target goes in; a structured report comes out: DNS records, subdomains, live hosts, ports and services, technologies, crawled and brute-forced endpoints, and potential vulnerability signals - each with its source tool, status and confidence. The engine enforces scope, bounds every subprocess, and keeps working when individual tools fail.

**Simple non-technical explanation.** Imagine checking every door, window and path of a building you own - but doing it automatically with eleven specialists, each looking for something different, all writing their notes in the same notebook. ReconX is the coordinator: it checks that you are allowed to inspect the building, sends each specialist in a controlled way, merges their notes, removes repeated lines, and gives you one clear report that says what was found and what might be a problem.

---

# 3. Complete system architecture

## 3.1 Current implemented architecture (verified)

```
                      +---------------------+
   Terminal user ---> |  cli.py (CLI)       | ---+
                      +---------------------+    |
                                                 v
                      +---------------------+  target validation
   API client ------> | api/main.py (REST)  |  utils/target_validation.py
                      +---------------------+    |
                                                 v
                                     core/scope_guard.py
                                     (authorization + audit)
                                                 |
                                                 v
                                     core/orchestrator.py
                        +------------------------+-----------------------+
                        |                        |                       |
                        v                        v                       v
                 DNS/web engines         network engines        normalization -> dedup
                 (core/*_scan.py)        (core/*_scan.py)        (core/*.py)
                        |                        |                       |
                        +-----------+------------+                       v
                                    v                              ScanReport
                          utils/tool_runner.py                    (schemas.py)
                        (asyncio subprocesses)
                                    |
                                    v
                          external security tools
```

It is a **monolith with a layered internal architecture**, deployed as one Python process (CLI or Uvicorn). There are no separate services in the current implementation.

## 3.2 Module responsibilities

| Module | Purpose | Input | Output | Depends on |
| --- | --- | --- | --- | --- |
| `cli.py` | Interactive entry point | Keyboard input | Terminal report + JSON file | Orchestrator, target validation, logging, reporting |
| `api/main.py` | REST service | HTTP requests | JSON responses | Orchestrator, scope guard, rate limiter, schemas, validation |
| `core/orchestrator.py` | Workflow coordination | Validated target, scan type, mode | `ScanReport` | All engines, normalization, dedup, scope guard |
| `core/*_scan.py` | Tool engines | Validated target/URL | Typed tool results | Config, schemas, validation, tool runner |
| `utils/target_validation.py` | Shape validation | Raw user string | `TargetSpec` | Standard library only |
| `core/scope_guard.py` | Authorization policy | `TargetSpec` + policy | `ScopeDecision` + audit line | Config, logging |
| `utils/tool_runner.py` | Subprocess execution | argv, timeout, stdin | stdout / `ProcessOutcome` | OS, asyncio |
| `adapters/` | Uniform tool lifecycle | `ScanContext` | `ExecutionRecord` | Engines, base, tool runner |
| `core/normalization.py` | Tool-agnostic records | Tool outputs | `NormalizedFinding[]` | Schemas |
| `core/dedup.py` | Deterministic dedup | Findings | Unique findings | Schemas |
| `reporting/cli_report.py` | Human report | `ScanReport` | 15 terminal sections | Schemas |
| `schemas.py` | Contract | - | Pydantic models | Pydantic |
| `config.py` | Constants | Env overrides | Settings | OS |
| `utils/app_config.py` | `config.yaml` loader | YAML file | Validated dict | Config, PyYAML |
| `utils/logging_setup.py` | Logging | Log dir | Handlers | Logging |
| `core/rate_limiter.py` | API throttling | Key + limits | Allow/raise | Time |

## 3.3 Actual communication mechanisms

| Between | Mechanism | Evidence |
| --- | --- | --- |
| CLI and engine | Direct Python calls | `cli.py` imports `run_scan` |
| API and engine | Direct Python calls, background task | `api/main.py` imports `run_scan` |
| Engine and tools | OS subprocesses via `asyncio.create_subprocess_exec` (argv, pipes) | `utils/tool_runner.py` |
| Adapters and engines | Direct Python imports of builders/parsers | `adapters/nmap.py` imports `build_nmap_command` |
| Security Module and external consumers | REST/JSON (`ScanReport`) | `api/main.py` |
| Security Module and AI/Web modules | **Not implemented** | No client code exists |

Important: there is **no inter-module REST communication yet** between Security, Web and AI. The only REST API is the Security Module's own FastAPI service. The integration design in section 9.4 is proposed.

## 3.4 Proposed complete platform architecture (defined)

> **Proposed - does not exist in this repository.**

```
React/TypeScript Frontend  <--HTTPS/JWT-->  FastAPI Web Backend
                                                  |
                              +-------------------+-------------------+
                              v                   v                   v
                     Security Module        AI Analysis Module     PostgreSQL
                     (this repo, REST)      (REST + LLM adapter)   (+ object storage)
```

- **Web Frontend:** registration, login, dashboard, scan creation, progress, history, results, vulnerability details, AI recommendations, reports, profile/settings.
- **Web Backend:** REST API, auth/RBAC, user/target/scan/configuration management, Security and AI clients, database and report management, validation, errors.
- **Security Module:** this repository - unchanged REST/CLI engine.
- **AI Analysis Module:** separate service with a provider-independent LLM adapter.
- **PostgreSQL + object storage:** relational data and large artifacts.
- **Authentication:** JWT access/refresh, Argon2id, RBAC.

## 3.5 Logging and monitoring

- `logs/reconx.log`: rotating 5 MiB x 3, DEBUG, every tool command and warning.
- `logs/audit.log`: rotating 10 MiB x 5, one line per authorization decision.
- Console: configurable level (`log_level`).
- API: `/health` exposes liveness and registry size; Docker healthcheck uses it.
- No metrics/tracing stack is implemented (no Prometheus/OpenTelemetry).

## 3.6 Reporting system

- Terminal: 15-section human report.
- JSON: `ScanReport` saved by the CLI to `reports/`.
- API: `ScanReport` returned by `GET /scan/{scan_id}`.
- No PDF/HTML report generator exists in the Security Module.

---

# 4. Security Module - deep technical investigation

Each component below is described with its real file, functions, input, processing, output, callers, consumers and failure behavior.

## 4.1 CLI interface

- **File:** `cli.py` (`main`, `save_json_report`, `value_of`, `section`, `print_table`).
- **Receives:** keyboard input (target, type, mode, confirmation, depth).
- **Processing:** validates the target, collects options, calls `run_scan(authorize=False)`, prints and saves the report.
- **Returns:** exit code 0/1/2/130.
- **Called by:** the user (`python cli.py`).
- **Consumes:** `run_scan`, `print_report`.
- **Failure:** `InvalidTargetError`, `KeyboardInterrupt`, generic exceptions are caught and reported; no traceback is shown.

## 4.2 FastAPI application

- **File:** `api/main.py` (`app`, `health`, `ScanRequest`, `_remember_scan`, `start_scan`, `get_scan`, `_safe_app_config`).
- **Receives:** HTTP requests.
- **Processing:** validates, rate-limits, authorizes, stores a PENDING report, schedules the scan, returns an id.
- **Returns:** JSON (`/health`, `/scan`, `/scan/{id}`).
- **Called by:** API clients.
- **Consumes:** orchestrator, scope guard, rate limiter.
- **Failure:** 400/403/404/422/429 mapped to `HTTPException`; background exceptions mark the stored report FAILED.

## 4.3 Target parsing

- **File:** `utils/target_validation.py` (`clean_target_input`).
- **Receives:** raw string.
- **Processing:** trim, reject bad characters and leading `-`, strip scheme (only http/https/dns/network), reject userinfo, strip path/query/fragment (except CIDR), strip trailing dot.
- **Returns:** lower-case candidate string.
- **Called by:** `validate_target`.
- **Failure:** `InvalidTargetError` with a specific reason.

## 4.4 Target validation

- **File:** `utils/target_validation.py` (`validate_target`, `classify_host`, `validate_web_target`, `require_domain`, `TargetSpec`).
- **Receives:** candidate string.
- **Processing:** port extraction (IPv6 brackets, 1-65535), classification (CIDR/IP/domain), display construction.
- **Returns:** `TargetSpec(raw, host, kind, port, cidr, display)`.
- **Called by:** CLI, API, orchestrator, every engine (defense in depth).
- **Consumers:** argv construction (uses `raw`/`host`), reports/audit (uses `display`).
- **Failure:** `InvalidTargetError`; no tool runs.

## 4.5 Scope guard and authorization

- **File:** `core/scope_guard.py` (`authorize_target`, `authorize_target_and_log`, `load_scope_file`, `is_in_scope`, `ScopeEntry.matches`, `classify_ip_safety`, `log_scope_decision`).
- **Receives:** `TargetSpec` plus policy (scope file, flag, config, interactivity, private-IP policy).
- **Processing:** applies the policy matrix; parses scope files (domain/IP/CIDR/wildcard); enforces private-target policy; logs every decision.
- **Returns:** `ScopeDecision(allowed, source, reason)`.
- **Called by:** orchestrator, API.
- **Failure:** refusals are returned (not exceptions) and logged; the API maps them to 403.

## 4.6 Scan configuration

- **Files:** `config.py`, `utils/app_config.py`, `.env.example`, `config.example.yaml`.
- **Receives:** constants, `config.yaml`, environment variables.
- **Processing:** merges defaults + file, validates types, caches.
- **Returns:** dict of settings used by orchestrator, engines, API.
- **Failure:** invalid YAML/types raise `ValueError`; the API falls back to defaults and logs.

## 4.7 Scan orchestration

- **File:** `core/orchestrator.py` (`run_scan`, `_stage`, `check_cancel`, `_run_web_pipeline`, `_run_targeted_nmap`, `_skip_web`, `_scheme_for_port`, `_service_is_web`, `_explicit_block_reason`, `_record_http_probe`, `_port_result`, `_tool_error`).
- **Receives:** target, scan type, mode, deep-scan flag, deadline, cancel event, scope policy.
- **Processing:** validates, authorizes, runs staged workflow, records tool statuses, normalizes, deduplicates, finalizes status.
- **Returns:** `ScanReport`.
- **Called by:** CLI, API background task.
- **Failure:** stage errors are isolated; unexpected errors set FAILED; cancellation sets CANCELLED.

## 4.8 Tool registry

- **File:** `adapters/registry.py` (`ADAPTER_CLASSES`, `get_adapter`, `iter_adapter_classes`, `check_adapters`).
- **Receives:** adapter name.
- **Returns:** adapter instance / availability list.
- **Registered:** Nmap, Dig, FFUF, Naabu, WhatWeb, Katana, Gobuster (7). Subfinder, Amass, httpx and Nuclei are integrated through engines only.

## 4.9 Tool adapters

- **Files:** `adapters/base.py`, `adapters/<tool>.py`.
- **Receives:** `ScanContext` (target, spec, timeout, dry-run, extras).
- **Processing:** validate input, resolve binary, build command via the engine, optionally execute, parse.
- **Returns:** `ExecutionRecord` (never raises for tool-level failures).
- **Failure:** classified `error_kind` (`missing`, `invalid-input`, `timeout`, `execution`, `parse`).

## 4.10 Network scanning

- **File:** `core/network_scan.py` (`scan_network`, `build_nmap_command`, `_validate_ports`, `_parse_nmap_xml`, `_normalize_nmap_target`).
- **Receives:** validated target, deep flag, port list.
- **Processing:** re-validates, builds Nmap argv, runs, parses XML.
- **Returns:** `list[HostResult]`.
- **Called by:** orchestrator.
- **Failure:** invalid target raises; XML parse errors return an empty list; tool errors bubble as `ToolExecutionError`.

## 4.11 DNS scanning

- **File:** `core/dns_scan.py` (`enumerate_dns`, `build_dig_command`, `_parse_dig_output`, `_clean_domain`, `_clean_value`).
- **Receives:** domain.
- **Processing:** seven dig queries in parallel, parse answer lines, normalize values, dedup.
- **Returns:** `DNSResult`.
- **Failure:** per-type errors are logged and skipped; missing dig raises; invalid target raises.

## 4.12 Web reconnaissance

- **File:** `core/web_scan.py` (`enumerate_subdomains`, `probe_live_hosts`, `run_nuclei`, `_validate_targets`).
- **Receives:** domain or URL list.
- **Processing:** subfinder / batched httpx / nuclei with caps and validation.
- **Returns:** names, `Subdomain` list, `Finding` list.
- **Failure:** batch isolation; all-batches-failed raises; per-line parse errors are skipped.

## 4.13 Vulnerability detection

- **Tool:** Nuclei (`run_nuclei`).
- **Receives:** live URLs.
- **Processing:** template matching with intrusive templates excluded.
- **Returns:** `Finding[]` with `verification_status="potential"`.
- **Consumer:** normalization and the CLI vulnerability section.
- **Failure:** missing binary -> NOT INSTALLED; timeout -> failed stage; signals are not confirmed vulnerabilities.

## 4.14 Result parsing

- **Files:** all engine parsers (`_parse_nmap_xml`, `_parse_dig_output`, `_parse_naabu_output`, `_parse_whatweb_output`, `_parse_katana_output`, `_parse_gobuster_output`, `_parse_ffuf_output`, `_parse_domains`) and the JSONL parsers in `web_scan.py`.
- **Principle:** tolerant - malformed lines are skipped, never crash the scan.
- **Returns:** typed structures or dicts.

## 4.15 Finding normalization

- **File:** `core/normalization.py` (`_nf`, `normalize_dns_result`, `normalize_subdomains`, `normalize_network_hosts`, `normalize_nuclei_findings`, `normalize_naabu_output`, `normalize_whatweb_output`, `normalize_katana_output`, `normalize_gobuster_output`, `normalize_ffuf_endpoints`, `normalize_amass_names`).
- **Receives:** raw engine outputs.
- **Processing:** maps tool fields into `NormalizedFinding`, assigns id/timestamp/sources via `_nf`.
- **Returns:** `list[NormalizedFinding]`.
- **Failure:** depends on validated inputs; the orchestrator keeps going if one normalizer fails inside a stage.

## 4.16 Finding deduplication

- **File:** `core/dedup.py` (`canonical_key`, `dedupe`, `_canon_host`, `_canon_url`).
- **Receives:** all normalized findings.
- **Processing:** type-specific canonical key; merges duplicates (sources, metadata, missing scalars; open port state wins).
- **Returns:** ordered unique list.
- **Failure:** malformed URLs are handled without crashing (`_canon_url` catches `ValueError`).

## 4.17 Scan report generation

- **Files:** `schemas.py` (`ScanReport`), `reporting/cli_report.py` (`print_report`), `cli.py:save_json_report`, `api/main.py:get_scan`.
- **Receives:** final report object.
- **Processing:** renders 15 sections / serializes to JSON (`model_dump_json`).
- **Returns:** terminal text, JSON file, or API payload.
- **Failure:** file write errors are caught by the CLI (`OSError`, `ValueError`).

## 4.18 Logging

- **File:** `utils/logging_setup.py`.
- **Receives:** logs dir, level.
- **Processing:** root console handler + rotating file; audit logger with its own rotating file.
- **Failure:** a log-file OSError is warned about, not fatal.

## 4.19 Error handling

- **Files:** `utils/tool_runner.py`, `core/orchestrator.py`, `api/main.py`.
- **Model:** classified tool errors, stage isolation, status semantics (`DONE`, `PARTIAL`, `FAILED`, `CANCELLED`), HTTP error mapping.

---

# 5. Complete security tools explanation

ReconX integrates 11 tools. Full per-tool detail (exact commands, arguments, parsing, normalization, failure behavior, comparisons) is in `ReconX_Security_Tools_Reference.md`. Summary:

| Tool | Area | Command (validated argv) | Timeout |
| --- | --- | --- | --- |
| Nmap | Ports/services | `nmap -sV -T4 --top-ports=1000 -oX - -- <host>` (deep: `-sV -sC -O -T4 -p-`) | 600 s |
| Naabu | Port discovery | `naabu -host <host> -json -silent` (+ `-p`) | 300 s |
| Dig | DNS | `dig +noall +answer +time=5 +tries=1 <domain> <TYPE>` | 15 s |
| Subfinder | Subdomains | `subfinder -d <domain> -silent` | 120 s |
| Amass | Subdomains | `amass enum -passive -timeout 5 -d <domain>` | 330 s |
| httpx | HTTP probing | `httpx -silent -json -title -tech-detect -status-code -threads 50 -timeout 5 -retries 1` (stdin) | 120 s/batch |
| WhatWeb | Fingerprinting | `whatweb --log-json=/dev/stdout <url>` | 120 s |
| Katana | Crawling | `katana -u <url> -silent -j -d 2 -ob` | 300 s |
| Gobuster | Directory discovery | `gobuster dir -u <url> -w <wordlist> -q --no-progress --no-color` | 300 s |
| FFUF | Endpoint discovery | `ffuf -u <url>/FUZZ -w <wordlist> -mc 200,204,301,302,307,308,401,403 -ac -t 20 -rate 50 -maxtime 300 -of json -o <tmp> -s -noninteractive` | 300 s |
| Nuclei | Vulnerability signals | `nuclei -silent -jsonl -duc -etags intrusive` (stdin) | 900 s |

**Why multiple tools:**

- **Naabu vs Nmap:** Naabu discovers open ports quickly; Nmap then identifies services and versions. With an explicit port, Naabu is skipped.
- **httpx vs WhatWeb:** httpx establishes liveness/status/title; WhatWeb identifies technologies and versions in depth.
- **Katana vs Gobuster:** Katana follows existing links (crawl); Gobuster brute-forces wordlist paths (not necessarily linked).
- **Gobuster vs FFUF:** both brute force, but with different matchers, output formats and parsers; running both improves coverage and cross-checks results.
- **Subfinder vs Amass:** fast passive aggregation vs broader, slower passive sources; the union reduces missed names.
- **Vulnerability detection vs reconnaissance:** Nuclei proposes potential weaknesses; the other tools map what exists.

**Availability:** all 11 binaries were found on the development machine (`command -v`); `~/go/bin/httpx` is the Go build and is preferred over `/usr/bin/httpx` (the Python client). Tests use mocks/fixtures and never scan public targets.

---

# 6. Complete execution story

The full chronological narrative - user workflow, internal function calls, stage order, subprocess management, parsing, normalization, dedup and reporting - is in `ReconX_Complete_Workflow.md`. Summary:

## 6.1 Current Security Module (verified)

**User:** starts `python cli.py` -> enters target -> selects type/mode -> confirms authorization -> optional Nmap depth -> watches progress -> receives the 15-section report and a JSON file.

**Internal:** `validate_target` -> `authorize_target_and_log` -> `run_scan` -> per-stage `_stage()` -> engines -> `run_tool` (asyncio subprocess, bounded) -> parsers -> `normalize_*` -> `dedupe` -> `ScanReport` -> `print_report` + `save_json_report`.

**Exact stage order (active):**

- FULL, domain: `dig -> subfinder -> amass -> httpx -> WhatWeb -> Katana -> FFUF -> Gobuster -> Nuclei -> Naabu -> Nmap`
- WEB, domain: the same without Naabu/Nmap
- NETWORK: `Naabu -> Nmap`
- WEB, IP with explicit port: targeted `Nmap -p <port>` -> `httpx` -> the web pipeline

## 6.2 Intended integrated platform (defined)

User authenticates in the web app -> submits target/configuration -> Web Backend validates and stores the scan -> calls the Security Module REST API -> Security Module scans and returns `ScanReport` -> Backend persists and stores the raw artifact -> sends bounded findings to the AI Module -> AI returns analysis/recommendations -> Backend stores them -> dashboard and report download.

## 6.3 Differences

| Aspect | Current | Intended |
| --- | --- | --- |
| Identity | None | JWT + RBAC |
| Interface | CLI/REST | Web UI + REST |
| Storage | Memory + JSON files | PostgreSQL + object storage |
| AI | None | Separate AI service |
| Queue | Background task | Durable queue |
| Report | Text/JSON | JSON/PDF/HTML artifacts |

---

# 7. Passive, active, network, web and full scanning

## 7.1 Scan modes (`ScanMode`)

**Passive (`passive`)**

- Meaning: collect from passive sources (DNS resolvers, certificate transparency and other public subdomain sources).
- Tools: dig, subfinder, amass (domain web/full scans).
- Skipped: httpx, WhatWeb, Katana, FFUF, Gobuster, Nuclei, Naabu, Nmap.
- Authorization: still required - DNS queries and third-party sources are used.
- Output: DNS records and merged subdomain names.

**Active (`active`)**

- Meaning: send real traffic to the target.
- Tools (domain web/full): httpx, WhatWeb, Katana, FFUF, Gobuster, Nuclei; network: Naabu, Nmap.
- Authorization: scope guard must allow the target first.
- Output: live hosts, technologies, URLs, endpoints, port/service data, vulnerability signals.

## 7.2 Scan types (`ScanType`)

- **Web (`web`):** DNS/subdomain enumeration for domains, HTTP probing and web pipeline. For IP/URL targets, only the HTTP part applies (active).
- **Network (`network`):** Naabu + Nmap (active only).
- **Full (`full`):** both, web stages first, then network stages.

## 7.3 Observed combinations

| Type | Mode | Domain | IP / CIDR / URL |
| --- | --- | --- | --- |
| Web | Passive | dig, subfinder, amass | no tools run (web stages require a domain) |
| Web | Active | + httpx, WhatWeb, Katana, FFUF, Gobuster, Nuclei | Nmap (explicit port) or Naabu+httpx, then web pipeline |
| Network | Passive | no tools run (network stage is active-only) | no tools run |
| Network | Active | Naabu, Nmap | Naabu, Nmap |
| Full | Passive | dig, subfinder, amass | no tools run |
| Full | Active | web pipeline, then Naabu, Nmap | network pipeline, then web pipeline |

These are exact consequences of the branch conditions in `run_scan`; the "no tools run" rows are an observed behavior worth knowing when demoing.

## 7.4 Authorization requirements

Every scan, in every mode, passes shape validation and the scope guard. Active mode additionally benefits from the explicit-port service check and from rate limits in the API.

---

# 8. Result processing and finding normalization

## 8.1 Why tools differ

Each tool has its own output format: Nmap emits XML, Dig emits zone-style text, Naabu/httpx/Katana/Nuclei emit JSONL, WhatWeb emits a JSON array plus text, FFUF writes a JSON document, Gobuster prints human-readable lines, Amass prints plain names. Without normalization every consumer would need to know all 11 formats.

## 8.2 Collection and parsing

Raw stdout is captured by `run_tool` (bounded). Each engine's parser converts it into typed structures (`HostResult`, `DNSRecord`, `Subdomain`, `Finding`, dicts for Katana/Gobuster/Naabu/WhatWeb, `EndpointDiscoveryResult` for FFUF). Parsers skip malformed lines.

## 8.3 The normalized structure

`NormalizedFinding` (23 fields): `id`, `scan_id`, `target`, `asset`, `asset_type`, `finding_type`, `value`, `host`, `ip`, `port`, `protocol`, `url`, `path`, `status_code`, `service`, `technology`, `version`, `source_tool`, `severity`, `verification_status`, `metadata`, `discovered_at`, `sources`.

`finding_type` values currently produced: `dns_record`, `subdomain`, `host`, `port`, `technology`, `endpoint`, `vulnerability_signal`.

## 8.4 Real examples

**Example 1 - Nuclei JSONL -> `Finding` -> `NormalizedFinding`**

Raw (from `tests/fixtures/nuclei_sample.jsonl`):

```json
{"template-id":"cve-2021-1234","info":{"name":"Example CVE","severity":"high"},"matched-at":"http://127.0.0.1:8080/api","extracted-results":["vuln"]}
```

After `run_nuclei` (a `Finding`): `source_tool="nuclei"`, `template_id="cve-2021-1234"`, `severity="high"`, `matched_at="http://127.0.0.1:8080/api"`, `description="Example CVE"`, `verification_status="potential"`, `metadata={"template_name":"Example CVE","tags":[],"matcher_name":null,"extracted_results":["vuln"],"type":null,"curl_command":null}`.

After `normalize_nuclei_findings` (a `NormalizedFinding`):

```json
{
  "finding_type": "vulnerability_signal",
  "asset": "http://127.0.0.1:8080/api",
  "url": "http://127.0.0.1:8080/api",
  "source_tool": "nuclei",
  "severity": "high",
  "verification_status": "potential",
  "metadata": {"template_id": "cve-2021-1234", "template_name": "Example CVE",
               "tags": [], "matcher_name": null, "extracted_results": ["vuln"],
               "type": null, "curl_command": null, "description": "Example CVE"},
  "sources": ["nuclei"]
}
```

Its dedup key is `("finding", canonical_url, "cve-2021-1234", matcher, ("vuln",), type)` - so the same template on another URL, or a different matcher/extracted value, stays separate.

**Example 2 - Nmap XML port -> `NormalizedFinding`**

Raw (from `tests/fixtures/nmap_sample.xml`):

```xml
<port protocol="tcp" portid="22">
  <state state="open" reason="syn-ack"/>
  <service name="ssh" product="OpenSSH" version="9.0" extrainfo="protocol 2.0" tunnel="none">
    <cpe>cpe:/a:openbsd:openssh:9.0</cpe>
  </service>
  <script id="ssh-hostkey" output="key"/>
</port>
```

Parsed `Port`: `port=22`, `protocol="tcp"`, `state="open"`, `service="ssh"`, `product="OpenSSH"`, `version="9.0"`, `reason="syn-ack"`, `extra_info="protocol 2.0"`, `tunnel="none"`, `cpe=["cpe:/a:openbsd:openssh:9.0"]`, `scripts=[{"id":"ssh-hostkey","output":"key"}]`.

Normalized: `asset="127.0.0.1:22"`, `asset_type="port"`, `finding_type="port"`, `value="22/tcp"`, `host="localhost"`, `ip="127.0.0.1"`, `port=22`, `protocol="tcp"`, `service="ssh"`, `technology="OpenSSH"`, `version="9.0"`, `source_tool="nmap"`, `metadata={"state":"open","reason":"syn-ack","product":"OpenSSH","extra_info":"protocol 2.0","tunnel":"none","cpe":[...],"scripts":[...],"os_guess":"Linux 5.x"}`.

**Example 3 - Dig -> `DNSRecord` -> `NormalizedFinding`**

Raw: `example.com.  300  IN  MX  10 mail.example.com.`

`DNSRecord(name="example.com", record_type="MX", value="10 mail.example.com", ttl=300)`.

Normalized: `asset="example.com"`, `asset_type="dns_record"`, `finding_type="dns_record"`, `value="10 mail.example.com"`, `source_tool="dig"`, `metadata={"record_type":"MX","ttl":300}`.

**Example 4 - FFUF -> `EndpointResult` -> `NormalizedFinding`**

Raw (shape from `tests/fixtures/ffuf_output_sample.json`):

```json
{"status":301,"length":0,"redirectlocation":"/admin/","url":"http://127.0.0.1:8000/admin","host":"127.0.0.1:8000"}
```

`EndpointResult(url="http://127.0.0.1:8000/admin", status_code=301, content_length=0, redirect_location="/admin/")`.

Normalized: `asset_type="endpoint"`, `finding_type="endpoint"`, `url` set, `status_code=301`, `source_tool="ffuf"`, `metadata={"content_length":0,"redirect_location":"/admin/"}`.

## 8.5 Deduplication semantics

- Ports: `(ip|host, port, protocol)`.
- Hosts/subdomains: canonical host.
- Endpoints: canonical URL + status.
- Technologies: URL/host + technology + version.
- DNS: host + record type + value.
- Vulnerability signals: canonical matched URL + template identity + matcher + sorted extracted results + type.

Two findings are duplicates only when their canonical key is identical. Duplicates merge `sources` and list/dict metadata. An `open` port state beats `closed`/`filtered` from another tool. Default ports (`http:80`, `https:443`) are normalized away in URLs; IPv6 hosts are bracketed.

## 8.6 Raw vs normalized

| Raw finding | Normalized finding |
| --- | --- |
| Tool-specific object (`Port`, `DNSRecord`, `Finding`, FFUF dict) | Tool-agnostic `NormalizedFinding` |
| Lives in a typed section of `ScanReport` | Lives in `normalized_findings` |
| May repeat across tools | Deduplicated with merged provenance |
| Knows its producer | Records `source_tool` and `sources` |
| Not directly comparable | Comparable by `finding_type` and canonical key |

## 8.7 What is not provided

- No cross-scan asset correlation or historical diffing.
- No centralized risk-scoring engine (no CVSS/EPSS/KEV enrichment).
- No exploit verification: Nuclei signals remain `potential`.
- No asset graph: normalized findings are a flat list.
- No AI interpretation in this module.

---

# 9. API and module communication

Full request/response documentation: `ReconX_API_Documentation.md`.

## 9.1 Implemented endpoints

| Method | Path | Purpose | Success | Errors |
| --- | --- | --- | --- | --- |
| GET | `/health` | Liveness | 200 `{status, service, scans_in_memory}` | - |
| POST | `/scan` | Start a scan | 200 `{scan_id, status:"started", mode}` | 400, 403, 422, 429 |
| GET | `/scan/{scan_id}` | Read status/result | 200 `ScanReport` | 404 |

`POST /scan` request: `target`, `scan_type` (default `full`), `mode` (default `passive`), `network_deep_scan` (default false), `deadline_seconds` (10-7200 or null).

## 9.2 Internals

- `validate_target` -> `check_rate_limit` -> `authorize_target_and_log` -> `_remember_scan` -> background `_task` -> `run_scan`.
- Rate limits: 10 requests / 300 s per IP; 1 active scan / 3600 s per target.
- Registry: 100 reports, oldest evicted.

## 9.3 Storage behavior of the API

In-memory only. Restarting the API loses all scan results. Reports are not written to disk by the API.

## 9.4 Proposed Web Backend integration (defined)

```
Web Backend --(authenticated internal REST)--> POST /scan --> {scan_id}
Web Backend --(poll)--> GET /scan/{scan_id} --> ScanReport (pending/running/done/partial/failed/cancelled)
```

Recommended: mTLS or signed service JWT at a gateway; idempotency key on creation; bounded polling; treat `partial` as degraded; persist the report and index it in PostgreSQL; never forward end-user JWTs as service identity. The Web Backend does **not** exist in this workspace.

---

# 10. Database, storage and data flow

## 10.1 Current storage (verified)

| Question | Answer |
| --- | --- |
| Is there a database? | **No.** No SQL, no database driver, no ORM dependency. |
| Is there an ORM? | **No.** |
| Are there migrations? | **No.** |
| Are scan reports stored as JSON? | **Yes** - the CLI writes `reports/<target>_<timestamp>.json`. |
| Is scan state stored in memory? | **Yes** - `_SCANS` in `api/main.py` (max 100). |
| Where are logs stored? | `logs/reconx.log`, `logs/audit.log` (rotating). |
| How long do results remain available? | API: until eviction (100 scans) or restart. CLI JSON: until the user deletes the files. |
| Does data persist after restart? | Only CLI JSON reports and logs; API scans do not. |

## 10.2 Data flow

```
tool output -> parser -> typed result -> NormalizedFinding -> dedupe -> ScanReport
                                                                 |-> API memory (_SCANS)
                                                                 |-> CLI JSON file (reports/)
                                                                 |-> terminal report
logs: reconx.log (tool commands), audit.log (authorization decisions)
```

## 10.3 Proposed database architecture (defined - not implemented)

> **Proposed.** PostgreSQL 16 is recommended as the central store because ReconX data is highly relational (users own scans, scans own assets and findings, findings link to vulnerabilities and AI analyses) and benefits from transactions, foreign keys, JSONB for flexible evidence, and mature backup tooling. Large raw reports and PDF/HTML artifacts belong in S3-compatible object storage; PostgreSQL keeps their URI, checksum, size and owner.

Proposed entities:

| Table | Purpose | Key relationships |
| --- | --- | --- |
| `users` | Accounts | 1:N targets, scans, sessions, audit |
| `roles` / `permissions` | RBAC | N:M via junctions |
| `user_roles` / `role_permissions` | Junctions | - |
| `sessions` | Refresh-token sessions | N:1 users |
| `targets` | Owned targets | N:1 users; 1:N scans |
| `scan_configurations` | Reusable settings | 1:N scans |
| `scans` | Scan request/status/security id | N:1 users/targets/configs |
| `scan_events` | Progress history | N:1 scans |
| `scan_results` | Summary + raw artifact URI | 1:1 scans |
| `assets` + `hosts` / `open_ports` / `subdomains` / `endpoints` | Normalized attack surface | N:1 scans; subtypes |
| `findings` | Original tool signals | N:1 scans/assets |
| `vulnerabilities` | Correlated groups + priority | N:1 scans |
| `finding_vulnerabilities` | Evidence links | N:M |
| `ai_analyses` / `ai_recommendations` | AI output, separate from evidence | N:1 scans/vulnerabilities |
| `reports` | Artifact metadata | N:1 scans/users |
| `audit_logs` | Security events | N:1 users |

The complete logical model is the `logical_erd.mmd` diagram (`docs/diagrams/`). It is a proposed design; no migration or table exists in the repository.

---

# 11. AI Module - purpose and future integration

## 11.1 Current state (verified)

There is **no AI implementation** in this workspace: no model, no provider, no API client, no prompt, no AI output structure. `requirements.txt` contains no AI SDK. The `ScanReport` docstring names an "AI module (teammate)" as a consumer of the contract, but no code exists here.

## 11.2 Recommended AI Module (defined)

A separate FastAPI service with a provider-independent adapter interface:

```
LLMProvider.generate_structured(system_prompt, user_context, response_schema, timeout) -> validated JSON
```

Adapters could target an OpenAI-compatible API, Anthropic, or a local vLLM/Ollama endpoint. Provider and model are configuration; keys live in a secret manager.

**1. What data should AI receive?** A bounded structured payload: finding id, asset, severity, confidence, verification status, evidence summary, template/matcher metadata, and scan context. Never the whole unbounded tool output, never secrets, never other users' data.

**2. How should findings be passed?** As validated JSON over REST (`POST /v1/analyses`), grouped per vulnerability, with the original evidence preserved verbatim.

**3. External LLM API or local model?** External APIs give higher quality with no GPU requirement but raise data-residency, cost and latency concerns. Local models keep data in-house but need hardware and may be weaker. The architecture keeps both possible; the provider choice is an evaluation decision, not a code change.

**4. Advantages/disadvantages.** External: best reasoning, pay per token, data leaves the premises. Local: private, fixed cost, heavier operations. Either way the AI must be optional and non-blocking.

**5. Explaining vulnerabilities.** Plain-language description, why it matters, affected asset, severity context, and what evidence supports it - anchored to the finding, not invented.

**6. Suggesting remediation.** Concrete, prioritized steps (patch/upgrade, configuration change, compensating control) plus verification advice.

**7. Summarizing scans.** Executive summary (risk posture, counts, top items) and technical summary (per-severity, per-asset, recurring patterns).

**8. Risk scoring or only analysis?** Recommended: the platform computes the deterministic priority score from severity, confidence, exposure, corroboration and asset importance. The AI may *suggest* a priority with an explanation, but that suggestion is stored separately and never silently replaces the deterministic value. AI is not CVSS.

**9. Avoiding invented vulnerabilities.** Constrain the prompt to supplied evidence; require citations to finding ids; schema-validate the output; reject unknown fields; never let the model create assets or findings; human review before confirmation.

**10. Preserving evidence.** Store AI output in separate tables/fields (`ai_analyses`, `ai_recommendations`) with provider, model and prompt version; never overwrite scanner severity/evidence.

The distinctions to keep visible in the product: **scanner detection** (what a tool observed), **risk assessment** (deterministic prioritization), **AI interpretation** (explanation), **remediation** (recommendation). The AI never replaces the scanners.

---

# 12. Authentication and security design

## 12.1 Current state (verified)

- The API has **no user authentication**, no user model, no roles, no sessions and no ownership checks.
- It has rate limiting (per IP and per active target) and CORS configuration.
- The authorization that exists concerns **targets** (scope guard), not users.
- `docs/SECURITY.md` documents this honestly.

## 12.2 Recommended integrated design (defined)

| Area | Recommendation |
| --- | --- |
| Registration | Email/username uniqueness, password policy, email verification |
| Login | OAuth2 password flow over HTTPS |
| Password hashing | Argon2id with per-user salt |
| Tokens | Short-lived JWT access (~15 min) + opaque rotating refresh (~7 days), refresh stored hashed |
| Sessions | `sessions` table, revocation, reuse detection |
| Authorization | RBAC (`admin`, `analyst`, `viewer`) + resource ownership |
| User ownership | Scans/targets/reports belong to a user; admins may read all with a permission |
| API security | HTTPS, CORS allowlist, rate limits, request-size limits, Pydantic validation, parameterized SQL |
| Input validation | Reuse the Security Module target validation before submitting scans |
| Secrets | Secret manager / injected env; never in Git, logs, reports or API responses |
| Scope restrictions | Keep the Security Module scope guard; add platform egress policy and DNS/redirect rechecks |
| Unauthorized scanning protection | Authorization decisions audited; deny-by-default; no anonymous scan creation |

None of this exists in the repository; it is a design for the integrated platform.

---

# 13. Testing and quality assurance

## 13.1 Framework and structure

- **Framework:** pytest with pytest-asyncio (`asyncio_mode = auto` in `pytest.ini`, `testpaths = tests`).
- **Environment:** project virtual environment `.venv` (Python 3.14 locally; 3.11 in Docker).
- **Fixtures:** `tests/fixtures/nmap_sample.xml`, `nuclei_sample.jsonl`, `ffuf_output_sample.json`.
- **No network access:** tests spawn local Python helper processes or use mocks/fixtures.

## 13.2 Executed result

```
$ cd security-module && .venv/bin/python -m pytest -q
218 passed in 8.24s
```

- Collected: 218
- Passed: 218
- Failed: 0
- Skipped: 0 in this run (one tool-runner test can skip if `~/go/bin/httpx` is absent; it was present)

## 13.3 Test groups

| File | Tests | Verifies |
| --- | --- | --- |
| `test_target_validation.py` | 45 | Host/URL/port classification, rejection of injection-shaped input, IPv6, display forms |
| `test_scope_guard.py` | 33 | Policy matrix, scope files, private-IP policy, single-IP membership, audit decisions |
| `test_adapters.py` | 26 | Adapter lifecycle, command parity with engines, dry run, error classification |
| `test_port_handling.py` | 17 | Explicit port routing, scheme precedence, closed/filtered skip, URL preservation |
| `test_tool_runner.py` | 14 | Subprocess execution, timeout, process-group kill, cancellation, output caps, binary resolution |
| `test_nuclei.py` | 13 | Normalization, dedup identity, informational separation, CLI counts |
| `test_naabu.py` | 13 | Command construction, JSON parsing, dedup, port validation |
| `test_cli_report.py` | 13 | Report sections, counts, honesty of skipped/executed summaries |
| `test_orchestrator_phase2.py` | 10 | Deadline, cancellation, stage isolation, statuses |
| `test_endpoint_scan.py` | 10 | FFUF command, parsing, caps, wordlist handling |
| `test_dedup.py` | 7 | Canonical keys, provenance merge, URL canonicalization |
| `test_nmap_parsing.py` | 4 | XML parsing fields |
| `test_nmap_normalization.py` | 4 | Port normalization |
| `test_app_config.py` | 4 | Config type validation and defaults |
| `test_api.py` | 3 | Health contract, ScanRequest fields, deadline bounds |
| `test_normalization.py` | 2 | Generic normalization behavior |

## 13.4 What the tests do and do not prove

- They prove the parsers, validation, scope policy, dedup, process handling, adapters and reporting behave as specified on controlled inputs.
- They do **not** prove that a live scan against a real target succeeds with every tool; external tools are mocked or absent from most tests.
- They are not a penetration test of the scanner itself.
- The suite never touches public targets.

---

# 14. Development roadmap

Full detail: `ReconX_Development_Roadmap.md`. Summary:

| Phase | Window | Status |
| --- | --- | --- |
| Requirements | 06-10 Oct 2026 | Completed (reconstructed) |
| Feasibility | 08-13 Oct 2026 | Completed (reconstructed) |
| Architecture | 11-19 Oct 2026 | Completed (reconstructed) |
| Security core | 16 Oct-05 Nov 2026 | Completed (source present) |
| Tool integration | 25 Oct-22 Nov 2026 | Completed (source present) |
| Normalization | 12-25 Nov 2026 | Completed (source present) |
| Deduplication | 12-25 Nov 2026 | Completed (source present) |
| Security testing | 20-30 Nov 2026 | Completed (218 pass) |
| Web development | 24 Nov-06 Dec 2026 | Modeled milestone |
| AI development | 27 Nov-07 Dec 2026 | Modeled milestone |
| Database integration | 28 Nov-06 Dec 2026 | Modeled milestone |
| Authentication | 28 Nov-06 Dec 2026 | Modeled milestone |
| Full integration | 03-08 Dec 2026 | Modeled milestone |
| E2E testing | 05-09 Dec 2026 | Active |
| Documentation | 01-09 Dec 2026 | Active |
| Deployment | - | Partial (Dockerfile; build unverified) |
| Presentation | 07-09 Dec 2026 | Active |

Only the four Git commits (17-18 October 2026) are exact dates; the rest are reconstructed planning dates.

---

# 15. Final project diagrams

Eleven diagrams are maintained as editable Mermaid sources with SVG/PNG exports in `docs/diagrams/`:

| # | Diagram | File |
| --- | --- | --- |
| 1 | System Context | `context_diagram.mmd` |
| 2 | System Architecture | `system_architecture.mmd` |
| 3 | DFD Level 0 | `dfd_level_0.mmd` |
| 4 | DFD Level 1 | `dfd_level_1.mmd` (+ 6 detail views) |
| 5 | Conceptual ERD | `conceptual_erd.mmd` |
| 6 | Logical ERD | `logical_erd.mmd` (+ 4 detail views) |
| 7 | Use Case | `use_case_diagram.mmd` |
| 8 | Sequence - complete scan workflow | `sequence_scan_workflow.mmd` |
| 9 | Component | `component_diagram.mmd` |
| 10 | Deployment | `deployment_diagram.mmd` |
| 11 | Gantt | `gantt_chart.mmd` |

Each diagram uses a consistent navy/teal/gray palette, solid arrows for normal flows, and a legend where notation could be ambiguous. Implemented and proposed elements are distinguished in the diagrams that mix them.

---

# 16. Documentation deliverables

| File | Content |
| --- | --- |
| `ReconX_Complete_Project_Documentation.md` | This document - the full project explanation |
| `ReconX_Technical_Architecture.md` | Architecture reference: layers, dependency map, contracts, error model |
| `ReconX_Complete_Workflow.md` | Chronological user and internal workflows (current + intended) |
| `ReconX_Security_Tools_Reference.md` | Every tool: commands, parsing, normalization, failure behavior, comparisons |
| `ReconX_API_Documentation.md` | All endpoints with fields, errors, examples and integration contract |
| `ReconX_Development_Roadmap.md` | Phases, dates, dependencies, status, remaining work |
| `ReconX_System_Documentation.docx` | Professional Word edition of the documentation |
| `ReconX_System_Documentation.pdf` | PDF export |
| `ReconX_Explanation_Arabic.md` | Arabic explanation for understanding and discussion preparation |
| `ReconX_Defense_Questions_and_Answers.md` | Committee Q&A and presentation narrative |
| `diagrams/` | Editable Mermaid sources and SVG/PNG exports |

---

# 17. Documentation language

The technical documentation is in English (this file and the specialized references). `ReconX_Explanation_Arabic.md` provides the same system explained in clear Egyptian Arabic for study and defense preparation, keeping English technical terms with Arabic explanations and practical ReconX examples.

---

# 18. University presentation and defense preparation

Full Q&A: `ReconX_Defense_Questions_and_Answers.md`.

## 18.1 Five-minute presentation narrative

1. **The problem (30 s):** reconnaissance means running eleven tools by hand, each with its own syntax and output, with no safety gate and no unified record. It is slow, error-prone and easy to do unsafely.
2. **The project (45 s):** ReconX is a platform for authorized reconnaissance. The implemented part is the Security Module: target validation, a scope guard with an audit trail, an orchestrator, eleven tool integrations, normalization and deduplication.
3. **Architecture (45 s):** CLI and FastAPI over the same engine; engines share a safe subprocess runner; results normalize into one schema and dedupe into a versioned `ScanReport`.
4. **Safety (40 s):** mandatory shape validation, scope enforcement, argv-only execution, finite timeouts, process-group kills, output caps, and honest `partial` status.
5. **Results (40 s):** a 15-section report and a JSON contract consumed by the intended web and AI modules.
6. **The larger platform (40 s):** Web Platform, AI Analysis Module and PostgreSQL - the three-module vision, with the Security Module as its engine.
7. **Evidence and limits (30 s):** 218 passing tests; the platform modules are the defined architecture, not claimed as implemented here.
8. **Future work (20 s):** live-lab validation, shared queue/state, platform integration, AI evaluation.

## 18.2 Key messages for the committee

- The Security Module is real, tested and safe by design.
- The distinction between discovered assets, potential signals and verified vulnerabilities is explicit.
- The platform vision is coherent, but only the engine is implemented in this repository.
- The documentation distinguishes verified, defined and reconstructed facts.

---

# 19. Accuracy rules followed

1. Source code was investigated before writing.
2. Real execution paths were traced through the orchestrator.
3. Real filenames and function names are used.
4. No Web, AI, database or authentication implementation is claimed.
5. Planned architecture is always labeled.
6. No working code was modified for documentation.
7. No unauthorized scan was performed.
8. No secret is included.
9. Test results were executed, not assumed.
10. Diagrams are generated from the same facts and checked for geometry/text problems.

Where documentation and code disagreed, the code was treated as authoritative (for example, the README already states that Web/AI/database are separate modules not implemented here, which matches the source).

---

# 20. Final verification

| Check | Result |
| --- | --- |
| Referenced file paths exist | Verified against the workspace inventory |
| Referenced functions/classes exist | Verified by reading each module |
| API endpoint details | Verified in `api/main.py` and `test_api.py` |
| Tool execution order | Verified in `core/orchestrator.py` |
| Diagrams render and have text in every node | Verified programmatically |
| No overlapping nodes, no disconnected arrows | Verified programmatically |
| Test suite | `218 passed` |
| Security Module source modified | No |

---

# Appendix A - Implementation status matrix

| Capability | Status | Evidence |
| --- | --- | --- |
| CLI | Implemented / Verified | `cli.py` |
| FastAPI service (3 endpoints) | Implemented / Verified | `api/main.py`, `test_api.py` |
| Target validation | Implemented / Verified | `utils/target_validation.py`, 45 tests |
| Scope guard + audit | Implemented / Verified | `core/scope_guard.py`, 33 tests |
| Orchestrator (deadline/cancel/isolation) | Implemented / Verified | `core/orchestrator.py`, `test_orchestrator_phase2.py` |
| Nmap, Naabu, Dig, Subfinder, Amass, httpx, WhatWeb, Katana, Gobuster, FFUF, Nuclei | Implemented / Not fully verified live | Engines + adapters + fixtures; all binaries found |
| Normalization | Implemented / Verified | `core/normalization.py` |
| Deduplication | Implemented / Verified | `core/dedup.py`, 7 tests |
| JSON report + CLI report | Implemented / Verified | `schemas.py`, `reporting/cli_report.py` |
| Logging (tool + audit) | Implemented / Verified | `utils/logging_setup.py` |
| Docker image | Implemented / Not verified | Dockerfile exists; build blocked by socket permission |
| Web frontend/backend | Planned / Proposed | Not in workspace |
| AI Module | Planned / Proposed | Not in workspace |
| PostgreSQL persistence | Planned / Proposed | Not in workspace |
| Authentication/RBAC/users | Planned / Proposed | Not in workspace |
| Scan queue / multi-worker state | Absent | Background tasks + process-local dicts only |
| Cross-scan correlation / risk engine | Absent | Single-scan flat findings only |

# Appendix B - File responsibility map

| File | Responsibility |
| --- | --- |
| `schemas.py` | Cross-team `ScanReport` contract |
| `config.py` | Constants, binaries, timeouts, limits |
| `utils/target_validation.py` | Mandatory target-shape validation |
| `core/scope_guard.py` | Authorization policy and audit |
| `utils/tool_runner.py` | Safe async subprocess execution |
| `core/orchestrator.py` | Workflow coordination |
| `core/network_scan.py` | Nmap engine |
| `core/naabu_scan.py` | Naabu engine |
| `core/dns_scan.py` | Dig engine |
| `core/web_scan.py` | Subfinder, httpx, Nuclei engines |
| `core/amass_scan.py` | Amass engine |
| `core/whatweb_scan.py` | WhatWeb engine |
| `core/katana_scan.py` | Katana engine |
| `core/gobuster_scan.py` | Gobuster engine |
| `core/endpoint_scan.py` | FFUF engine |
| `core/normalization.py` | Tool-agnostic findings |
| `core/dedup.py` | Deterministic deduplication |
| `core/rate_limiter.py` | API throttling |
| `adapters/base.py` | Adapter contract and execution records |
| `adapters/registry.py` | Adapter registration |
| `adapters/<tool>.py` | Per-tool adapter |
| `reporting/cli_report.py` | 15-section CLI report |
| `api/main.py` | REST service |
| `cli.py` | Interactive CLI |
| `utils/app_config.py` | `config.yaml` loading/validation |
| `utils/logging_setup.py` | Logging and audit handlers |
| `tests/` | 218 automated tests |
