# Architecture

## Runtime flow

```
CLI / FastAPI
    |
    v
utils.target_validation.validate_target()
    |  TargetSpec(raw=host, host, kind, port, cidr, display)
    |  web stages additionally use validate_web_target()
    v
core.scope_guard.authorize_target_and_log()
    |  strict scope file / prompt / flag / config / private-IP policy
    v
core.orchestrator.run_scan()
    |
    +-- DNS + subdomains (web/full, domain targets)
    |     dig -> subfinder -> amass
    |
    +-- HTTP probing / web stages (active)
    |     httpx -> WhatWeb -> Katana -> FFUF -> Gobuster -> Nuclei
    |
    +-- Network stages (network/full, active)
    |     Naabu -> Nmap
    |
    +-- normalization -> dedupe -> ScanReport
```

The API stores `ScanReport` objects in a bounded in-memory registry
(newest 100). The CLI prints the same report and writes JSON to
`reports/`.

## Module responsibilities

| Path | Responsibility |
| --- | --- |
| `api/main.py` | FastAPI routes, rate limits, background tasks, deep-scan/deadline options, in-memory registry, `/health`. |
| `cli.py` | Interactive target/profile selection, confirmation, report output. |
| `core/orchestrator.py` | Workflow ordering, deadlines, cancellation, tool status, explicit-port routing. |
| `core/scope_guard.py` | Authorization matrix, scope file parsing, private-IP policy, audit log. |
| `utils/target_validation.py` | Mandatory target-shape validation and `TargetSpec`. |
| `utils/tool_runner.py` | Safe async subprocess execution, timeouts, process-group kill, output cap. |
| `core/*_scan.py` | Tool-specific command builders, execution, and parsers. |
| `adapters/*` | Uniform availability/dry-run/execution/parse records for seven tools. |
| `core/normalization.py` | Tool output -> `NormalizedFinding`. |
| `core/dedup.py` | Deterministic deduplication and provenance merge. |
| `reporting/cli_report.py` | 15-section CLI report. |
| `schemas.py` | Versioned `ScanReport` contract. |

## Explicit port path

`TargetSpec` deliberately separates:

- `raw` / `host`: host-only token used in tool argv;
- `port`: validated user port;
- `display`: normalized user-visible form including scheme/port.

For `127.0.0.1:5000`:

1. `run_scan` validates and builds a report with `target="127.0.0.1:5000"`.
2. For a WEB scan, a targeted Nmap service check runs first
   (`-p 5000`). For NETWORK/FULL, the network stage does the same and
   skips Naabu.
3. Nmap's `state`/`service`/`tunnel` decide whether web scanners run.
4. If web, `httpx` probes the exact URL; all web scanners receive that
   URL. If closed/filtered/non-HTTP, web scanners are recorded as
   `SKIPPED` with the reason, and no other port is substituted.
5. For domain targets, the same explicit port is applied to the apex
   and in-scope subdomain candidate URLs; the scheme comes from the
   supplied URL or Nmap service detection.

## Failure handling

- Every stage runs under a lazy `_stage()` wrapper with an optional
  global deadline.
- A stage exception is recorded in `errors[]`; later stages still run.
- Any failed/deadline stage marks the report `PARTIAL`.
- Cancellation (`cancel_event`) marks it `CANCELLED` and kills the
  running tool's process group.
- Missing tools become `NOT INSTALLED`; a tool that fails on every
  attempted target is `FAILED`, not a clean zero-finding success.
- `ScanStatus.DONE` means no stage failed, not that the target is safe.

## Concurrency and limits

- One scan runs its stages sequentially; individual tools may use their
  own internal concurrency (httpx threads, etc.).
- The API uses FastAPI background tasks, not a durable queue.
- The registry and rate limiter are process-local. A multi-worker
  deployment needs a shared store/queue.
