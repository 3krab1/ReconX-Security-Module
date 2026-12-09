# ReconX Technical Architecture

**Project:** ReconX - Automated Cybersecurity Reconnaissance and Attack Surface Intelligence Platform
**Repository inspected:** `security-module/` (Security Module)
**Date:** 09 December 2026
**Scope of this document:** architecture reference for the implemented Security Module and the defined architecture of the surrounding platform.

---

## 1. Architecture at a glance

ReconX is organized as a scanning engine with two entry points and a shared
pipeline:

```
CLI (cli.py)                     FastAPI service (api/main.py)
     \                              /
      \                            /
       v                          v
   utils/target_validation.py  (mandatory target-shape validation)
                |
                v
   core/scope_guard.py         (authorization + audit log)
                |
                v
   core/orchestrator.py        (workflow, deadline, cancellation)
       |        |          |
       v        v          v
   DNS/web    network     normalization -> dedupe -> ScanReport
   engines    engines
       \        /
        v      v
   utils/tool_runner.py  (safe async subprocess execution)
```

The Security Module is a Python application (3.11 in Docker, 3.14 locally)
using FastAPI, Pydantic v2 and `asyncio` subprocesses. It has no database and
no user accounts of its own: scan state lives in memory, reports are JSON files
on disk, and authorization is about *targets*, not users.

---

## 2. Repository inventory

### 2.1 Layout

| Path | Contents | Lines |
| --- | --- | --- |
| `cli.py` | Interactive command-line application | 240 |
| `api/main.py` | FastAPI application and endpoints | 218 |
| `config.py` | Binaries, timeouts, limits, paths | 82 |
| `schemas.py` | Versioned `ScanReport` contract | 223 |
| `core/` | Orchestrator, scan engines, normalization, dedup, scope guard, rate limiter | 3,678 |
| `utils/` | Target validation, subprocess runner, app config, logging | 966 |
| `adapters/` | Uniform tool-adapter framework and registry | 791 |
| `reporting/` | 15-section CLI report renderer | 662 |
| `tests/` | 16 test files, 218 tests, 3 fixtures | - |
| `docs/` | Architecture, schema, security, tool-integration and generated documentation | - |
| `Dockerfile`, `requirements.txt`, `requirements-dev.txt`, `pytest.ini`, `config.example.yaml`, `.env.example` | Build, dependencies and configuration | - |

Total application code (excluding tests and virtual environments): **6,860
lines** across the modules measured above.

### 2.2 Languages and technologies

| Layer | Technology | Evidence |
| --- | --- | --- |
| Language | Python | All application source |
| Web framework | FastAPI 0.143.3 | `requirements.txt`, `api/main.py` |
| Server | Uvicorn 0.54.0 | `requirements.txt`, Dockerfile `CMD` |
| Data validation | Pydantic 2.14.1 | `schemas.py`, `api/main.py` |
| Configuration | PyYAML 6.0.3 | `utils/app_config.py` |
| Testing | pytest + pytest-asyncio | `pytest.ini`, `tests/` |
| Container | Docker (multi-stage: Go tools + Python runtime) | `Dockerfile` |
| Diagrams | Mermaid | `docs/diagrams/` |

No ORM, database driver, migration tool, authentication library or AI client is
declared in `requirements.txt`. That is a factual absence, not an omission in
this document.

### 2.3 Entry points

| Entry point | File | Invocation |
| --- | --- | --- |
| CLI | `cli.py` | `python cli.py` |
| API | `api/main.py` (`app`) | `uvicorn api.main:app --reload` |
| Container | `Dockerfile` | `uvicorn api.main:app --host 0.0.0.0 --port 8000` |
| Adapter layer | `adapters/registry.py` | Imported by tooling/tests |

---

## 3. Module dependency map

The dependency graph below was extracted with Python's `ast` module from real
imports (107 local edges). Only the most important edges are shown.

```
api/main  -> core/orchestrator, core/scope_guard, core/rate_limiter, schemas, utils/target_validation
cli       -> core/orchestrator, reporting/cli_report, utils/target_validation, utils/logging_setup

core/orchestrator -> core/dns_scan, core/network_scan, core/naabu_scan, core/web_scan,
                     core/whatweb_scan, core/katana_scan, core/gobuster_scan,
                     core/endpoint_scan, core/amass_scan, core/normalization,
                     core/dedup, core/scope_guard, schemas, utils/target_validation

core/*_scan       -> config, schemas (where used), utils/target_validation, utils/tool_runner
adapters/*        -> adapters/base, the matching core engine, config, utils/tool_runner
adapters/base     -> utils/target_validation, utils/tool_runner
utils/app_config  -> config
core/scope_guard  -> config, utils/logging_setup
reporting/cli_report -> schemas
```

Key observations:

- `core/orchestrator.py` is the **hub**: it imports twelve local modules.
- `utils/tool_runner.py` and `utils/target_validation.py` are the **shared
  foundation**: nearly every engine depends on them.
- `schemas.py` and `config.py` are **leaf contracts** with no local dependencies
  of their own.
- Adapters never bypass engines: each adapter imports the engine's command
  builder and parser, so command construction cannot drift between the two
  layers.

---

## 4. Layer-by-layer responsibilities

### 4.1 Presentation / entry layer

**`cli.py`**

- Interactive prompts: target, scan type (`web` / `network` / `full`), mode
  (`passive` / `active`), authorization confirmation, optional Nmap depth.
- Validates the target immediately (`validate_target`) and preserves the
  display form.
- Calls `run_scan(..., authorize=False)` because it has already obtained the
  user's confirmation.
- Prints the report via `reporting.cli_report.print_report` and saves JSON to
  `reports/<safe_target>_<timestamp>.json` (`save_json_report`).
- Exit codes: `0` success, `1` input/scan error, `2` failed report, `130`
  interrupted.

**`api/main.py`**

- FastAPI application `app` with `GET /health`, `POST /scan`,
  `GET /scan/{scan_id}`.
- Loads app config once at import (`_safe_app_config`), configures CORS.
- Applies per-IP and per-active-target rate limits (`core/rate_limiter.py`).
- Runs the scope guard itself before scheduling the scan.
- Keeps a bounded in-memory registry `_SCANS` (100 entries, oldest evicted by
  `_remember_scan`).
- Executes the scan as a FastAPI `BackgroundTasks` job.

### 4.2 Security gate layer

**`utils/target_validation.py`** - mandatory shape validation.

- `TargetSpec(raw, host, kind, port, cidr, display)`: `raw`/`host` are
  host-only for argv; `display` keeps scheme/port for humans.
- `clean_target_input` rejects whitespace, control characters, shell
  metacharacters, leading `-`, unsupported schemes and userinfo.
- `classify_host` returns `domain`, `ip` or `cidr`.
- `validate_target` adds port parsing (1-65535, bracketed IPv6 supported) and
  builds `display`.
- `validate_web_target` validates URL scheme/host/port/userinfo while allowing
  normal path/query characters.
- `require_domain` restricts a stage to domain targets.

**`core/scope_guard.py`** - authorization policy.

- `authorize_target` implements the policy matrix: strict scope file, config
  override, explicit flag, interactive prompt, non-interactive refusal, and the
  `deny_private_targets` platform policy.
- `load_scope_file` parses domains, IPs, CIDRs and `*.domain` wildcards.
- `ScopeEntry.matches` implements target-to-scope membership (single IPs are
  `/32` or `/128` networks).
- `authorize_target_and_log` writes every decision to `logs/audit.log` through
  `log_scope_decision`.

### 4.3 Orchestration layer

**`core/orchestrator.py`** - `run_scan(...)`:

1. Lowercases and validates the target (again, defense in depth).
2. Builds a `ScanReport` with `status=RUNNING`.
3. Resolves config defaults (`allow_any_target`, `scope_file`,
   `deny_private_targets`).
4. Runs `authorize_target_and_log`; a refusal returns a `FAILED` report with
   the reason.
5. Executes the workflow stages through `_stage()`.
6. Normalizes and deduplicates all findings.
7. Sets `DONE`, `PARTIAL`, `CANCELLED` or `FAILED` and `finished_at`.

`_stage(make_coro, stage_name)` is the failure-isolation unit:

- lazy coroutine factory (no unawaited coroutines);
- `asyncio.wait_for` under the remaining global deadline;
- `asyncio.TimeoutError` and any exception are recorded in `report.errors` and
  `failed_stages`, then the pipeline continues;
- `check_cancel(stage_name)` raises `_ScanCancelled` between stages.

### 4.4 Engine layer (`core/*_scan.py`)

Each engine has the same shape: a pure command builder, an async runner using
`run_tool`, a tolerant parser, and a narrow public function.

| Engine | Public function | Command builder | Parser |
| --- | --- | --- | --- |
| `network_scan.py` | `scan_network` | `build_nmap_command` | `_parse_nmap_xml` |
| `naabu_scan.py` | `scan_ports` | `build_naabu_command` | `_parse_naabu_output` |
| `dns_scan.py` | `enumerate_dns` | `build_dig_command` | `_parse_dig_output` |
| `web_scan.py` | `enumerate_subdomains`, `probe_live_hosts`, `run_nuclei` | inline argv | inline JSON/JSONL parsers |
| `amass_scan.py` | `enumerate_subdomains_amass` | inline argv | `_parse_domains` |
| `whatweb_scan.py` | `fingerprint` | `build_whatweb_command` | `_parse_whatweb_output` |
| `katana_scan.py` | `crawl` | `build_katana_command` | `_parse_katana_output` |
| `gobuster_scan.py` | `discover` | `build_gobuster_command` | `_parse_gobuster_output` |
| `endpoint_scan.py` | `discover_endpoints` | `_build_ffuf_command` | `_parse_ffuf_output` |

### 4.5 Adapter layer (`adapters/`)

- `ToolAdapter` (ABC): `resolve_binary`, `is_available`, `validate_input`,
  `build_command`, `parse`, `run`.
- `ExecutionRecord`: structured, sanitized execution record (argv, timestamps,
  duration, return code, truncation, error kind/message, parsed result).
- `ScanContext`: target, validated `TargetSpec`, timeout, dry-run flag and
  adapter-specific extras.
- `registry.py` registers seven adapters: Nmap, Dig, FFUF, Naabu, WhatWeb,
  Katana, Gobuster.
- Adapters wrap existing engine builders/parsers, giving availability checks,
  dry-run previews and uniform records without duplicating command logic.

### 4.6 Utility layer (`utils/`)

**`tool_runner.py`**

- `run_tool_record`: async `create_subprocess_exec`, `shell=False`,
  `start_new_session=True`, finite timeout, incremental capped reads
  (8 MiB stdout, 64 KiB stderr), process-group SIGKILL on timeout/cancel.
- `run_tool`: returns stdout or raises the classified error.
- Error classes: `ToolExecutionError` with `kind` in
  `missing | timeout | execution | parse | invalid-input`, plus
  `ToolMissingError` and `ToolTimeoutError`.
- `resolve_binary`: PATH lookup or explicit path check, with install hints.

**`app_config.py`** - layered config (defaults + `config.yaml`), type
validation, caching (`get_cached_app_config`, `reset_app_config_cache`).

**`logging_setup.py`** - console + rotating `logs/reconx.log` (5 MiB x 3) and a
dedicated audit logger for `logs/audit.log` (10 MiB x 5).

### 4.7 Reporting layer

**`reporting/cli_report.py`** prints 15 sections: scan overview, target
information, tool execution summary, DNS, subdomains, Naabu, Nmap, WhatWeb,
Katana, Gobuster, FFUF, potential vulnerability signals, normalized findings,
errors/warnings, final summary.

---

## 5. Data contracts

### 5.1 `ScanReport` (`schemas.py`)

Versioned contract (`schema_version = "1.0"`) shared with the intended AI and
full-stack modules. Fields: identity (`scan_id`, `target`, `target_type`,
`authorization_source`), execution (`scan_type`, `mode`, `status`, timestamps,
`network_deep_scan`), results (`network`, `web`, `endpoint_discovery`, `dns`),
findings (`findings`, `normalized_findings`), execution records
(`tool_results`) and `errors`.

### 5.2 Supporting models

`Port`, `HostResult`, `Subdomain`, `EndpointResult`, `EndpointDiscoveryResult`,
`DNSRecord`, `DNSResult`, `Finding`, `NetworkResult`, `WebResult`,
`NormalizedFinding`, `ToolExecutionStatus`.

### 5.3 `NormalizedFinding`

Tool-agnostic record: identity (`id`, `scan_id`, `target`), asset
(`asset`, `asset_type`), classification (`finding_type`, `value`), network
(`host`, `ip`, `port`, `protocol`), web (`url`, `path`, `status_code`),
technology (`service`, `technology`, `version`), assessment (`source_tool`,
`severity`, `verification_status`), `metadata`, `discovered_at`, `sources`.

---

## 6. Execution and concurrency model

- One scan runs its stages **sequentially** in a single asyncio event loop.
- Individual tools may be internally concurrent (httpx threads, Nmap probes).
- Each subprocess runs in its own process group; timeouts/cancellation kill the
  group.
- The API runs scans in FastAPI background tasks - not a durable queue.
- The scan registry and rate limiter are process-local. Multiple Uvicorn
  workers would each have their own state.
- The global deadline is cooperative: checked before each stage and enforced
  with `asyncio.wait_for` around the running stage.

---

## 7. Error model

| Failure | Behavior |
| --- | --- |
| Invalid target shape | `InvalidTargetError` -> HTTP 400 / CLI error, no tool runs |
| Scope refused | `ScanReport.status=FAILED` + reason; audit log entry |
| Missing tool binary | Stage error "binary not found"; `ToolExecutionStatus=NOT INSTALLED` |
| Tool timeout | `ToolTimeoutError`; process group killed; `PARTIAL` |
| Tool non-zero exit with output | Output kept, warning logged |
| Tool non-zero exit without output | `ToolExecutionError`; stage recorded as failed |
| Parser malformed line | Line skipped; no crash |
| Stage exception | Recorded in `errors[]`; later stages continue |
| Global deadline | Stage stopped; `PARTIAL` |
| Cancellation | `CANCELLED`; running process group killed |
| Unexpected error | `FAILED` with the exception text |

`DONE` means no stage failed. It does not mean the target is secure.

---

## 8. Configuration

| Source | Keys |
| --- | --- |
| `config.py` constants | Timeouts, binary names, limits, wordlist default, DNS record types |
| `config.yaml` (`utils/app_config.py`) | `allow_any_target`, `scope_file`, `deny_private_targets`, `wordlists.web_content`, `cors_origins`, `log_level` |
| Environment | `RECONX_<TOOL>_BIN` binary overrides |
| CLI | Target, scan type, mode, confirmation, Nmap depth |
| API request | `target`, `scan_type`, `mode`, `network_deep_scan`, `deadline_seconds` |

Unknown `config.yaml` keys are warned about and ignored; wrong types raise
`ValueError`.

---

## 9. Security architecture (as implemented)

1. **Shape validation first, always** - injection prevention is not optional
   and is independent of authorization settings.
2. **Target authorization** - scope file / prompt / flag / config, with an
   immutable audit trail.
3. **Argv-only execution** - no shell; Nmap gets a literal `--` before the
   host.
4. **Bounded execution** - finite timeouts, process-group kills, output caps.
5. **Least output** - parsers keep structured fields, not unbounded raw blobs.
6. **Honest status** - failures and partial scans are never hidden.

Known gaps (documented in `docs/SECURITY.md`): no API user authentication, no
redirect scope enforcement, no DNS-resolution re-check for private-IP policy,
in-memory persistence, root container for raw-socket Nmap.

---

## 10. Current architecture vs intended platform architecture

| Capability | Current Security Module | Intended platform |
| --- | --- | --- |
| Web UI | None | React/TypeScript frontend |
| User accounts | None | JWT auth, RBAC, sessions |
| Database | None; in-memory + JSON files | PostgreSQL + object storage |
| AI analysis | None | Separate AI service with provider-independent LLM adapter |
| Report format | CLI text + JSON file | JSON/PDF/HTML artifacts with metadata |
| Scan queue | FastAPI background task | Durable queue / job table |
| Multi-worker state | Process-local | Shared store (Redis/PostgreSQL) |
| Service auth | None (rate limits only) | Authenticated internal gateway |

The Security Module is designed to be consumed by the platform through its
existing `ScanReport` contract and REST endpoints. Implementing the platform
does not require changing the scanning engine.

---

## 11. Extension points

1. **New tool:** add config constants, `core/<tool>_scan.py`, an adapter,
   normalization, a canonical dedup key, orchestration with `_stage()`, tests
   (see `docs/TOOL_INTEGRATION.md`).
2. **New API consumer:** use `POST /scan` + `GET /scan/{scan_id}`; poll until
   `status` is terminal (`done`, `partial`, `failed`, `cancelled`).
3. **Persistence:** store the returned `ScanReport` JSON in object storage and
   index its normalized entities in PostgreSQL.
4. **Authentication:** put the service behind a gateway; do not weaken the
   scope guard.
5. **Scaling:** replace the in-memory registry/rate limiter and background
   tasks with shared infrastructure.
