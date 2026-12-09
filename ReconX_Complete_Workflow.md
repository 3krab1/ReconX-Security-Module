# ReconX Complete Workflow

**Purpose:** a chronological, end-to-end explanation of what happens in ReconX,
from the user's first action to the final report - both from the user's point of
view and inside the code.

**Evidence rule:** every statement about the Security Module is derived from the
source in `security-module/`. The Web Platform and AI Module sections are the
**defined final-system architecture**, not code that exists in this workspace.

---

## 1. How to read this document

| Label | Meaning |
| --- | --- |
| **Verified** | Implemented in this repository and exercised by its test suite |
| **Defined** | Designed for the complete integrated product; not implemented here |
| **Observed** | Behavior visible in the source, even if it is a limitation |

Two complete workflows are described:

- **A. Current implemented Security Module workflow** (CLI and API).
- **B. Intended complete integrated ReconX platform workflow** (defined).

The differences are summarized in section 6.

---

# A. Current implemented Security Module workflow

## 2. User-side workflow (CLI)

### Step 1 - Open a terminal and start the application

```bash
cd security-module
source .venv/bin/activate
python cli.py
```

`cli.py` calls `setup_logging(config.LOGS_DIR)` first, so the console and the
rotating `logs/reconx.log` are configured before any prompt.

### Step 2 - Enter a target

The prompt is `Enter target domain/IP:` and accepts a domain, IP, CIDR, or a
URL/host with a port, e.g. `http://127.0.0.1:8080`, `10.0.0.0/24`,
`[::1]:8080` or `scanme.example.com`.

The input goes through `utils.target_validation.validate_target` immediately:

- `clean_target_input` rejects empty input, whitespace/control characters,
  shell metacharacters, a leading `-`, unsupported schemes and userinfo;
- port syntax is parsed and validated (1-65535);
- `classify_host` returns `domain`, `ip` or `cidr`.

The result is a `TargetSpec`. The CLI keeps `spec.display` (scheme/port
preserved) for the report.

### Step 3 - Select the scan type

```
1. Web reconnaissance
2. Network scan
3. Full scan
```

This maps to `ScanType.WEB`, `ScanType.NETWORK` or `ScanType.FULL`.

### Step 4 - Select the scan mode

```
1. Passive
2. Active
```

`ScanMode.PASSIVE` or `ScanMode.ACTIVE`.

### Step 5 - Confirm authorization

```
Confirm target is authorized and in scope (yes/no):
```

Only `yes` continues. The CLI then calls
`run_scan(..., authorize=False)`: the confirmation has already happened, so the
orchestrator does not prompt again - but the scope file and the private-IP
policy are still enforced and the decision is still audited.

### Step 6 - Optional Nmap depth (active network/full only)

```
1. Standard - Top ports
2. Deep - All TCP ports, default scripts and OS detection
```

Maps to `network_deep_scan=False/True`.

### Step 7 - Watch the scan

The CLI prints the target, type, mode and depth summary, then the orchestrator's
progress messages such as `[1/6] Collecting DNS records...`,
`[httpx] Batch 1/3: 100 hosts`, and per-tool results.

### Step 8 - Receive and view results

`print_report(report)` renders the 15-section CLI report (overview, target,
tool summary, DNS, subdomains, Naabu, Nmap, WhatWeb, Katana, Gobuster, FFUF,
potential vulnerability signals, normalized findings, errors, final summary).

### Step 9 - Receive the final report file

`save_json_report(report)` writes
`reports/<safe_target>_<YYYYmmdd_HHMMSS>.json` (the complete `ScanReport`).
Exit code is `0`, or `2` if the scan status is `failed`.

### User's view of the result

The user sees:

- the target and authorization source;
- per-tool status (SUCCESS / FAILED / NOT INSTALLED / SKIPPED);
- discovered DNS records, subdomains, ports, services, technologies, URLs and
  endpoints;
- potential vulnerability signals, each labeled `potential (not verified)`;
- a deduplicated normalized finding list;
- errors and skip reasons;
- a JSON file with the machine-readable report.

---

## 3. Internal technical workflow (CLI)

The following traces a **WEB, ACTIVE** scan of a **domain** target - the most
complete web path.

### 3.1 Startup

| Step | File | Function |
| --- | --- | --- |
| Logging | `utils/logging_setup.py` | `setup_logging(LOGS_DIR)` |
| Target validation | `utils/target_validation.py` | `validate_target(target)` |
| Orchestration | `core/orchestrator.py` | `run_scan(target, scan_type, mode_override, ...)` |

### 3.2 `run_scan` initialization

1. `target = target.strip().lower().rstrip(".")`
2. `spec = validate_target(target)` (again - defense in depth).
3. `scan_id = uuid4()`, `report = ScanReport(status=RUNNING, ...)`.
4. Resolve `allow_any_target`, `scope_file`, `deny_private_targets` from app
   config.
5. `authorize_target_and_log(spec, ...)` -> `ScopeDecision`.
6. If refused: `report.status = FAILED`, error appended, return.
7. Otherwise: set the deadline, define `_stage()` and `check_cancel()`.

### 3.3 Stage order for a domain, WEB, ACTIVE scan

| # | Stage | Engine | Command (validated argv) | Output |
| --- | --- | --- | --- | --- |
| 1 | DNS enumeration | `core/dns_scan.enumerate_dns` | `dig +noall +answer +time=5 +tries=1 <domain> <TYPE>` (7 types in parallel) | `DNSResult` |
| 2 | Subfinder | `core/web_scan.enumerate_subdomains` | `subfinder -d <domain> -silent` | list of names |
| 3 | Amass | `core/amass_scan.enumerate_subdomains_amass` | `amass enum -passive -timeout 5 -d <domain>` | list of names |
| 4 | httpx | `core/web_scan.probe_live_hosts` | `httpx -silent -json -title -tech-detect -status-code -threads 50 -timeout 5 -retries 1` (stdin) | list of `Subdomain` |
| 5 | WhatWeb | `core/whatweb_scan.fingerprint` | `whatweb --log-json=/dev/stdout <url>` per URL | technology records |
| 6 | Katana | `core/katana_scan.crawl` | `katana -u <url> -silent -j -d 2 -ob` | URL records |
| 7 | FFUF | `core/endpoint_scan.discover_endpoints` | `ffuf -u <url>/FUZZ -w <wordlist> -mc 200,204,301,302,307,308,401,403 -ac -t 20 -rate 50 -maxtime 300 -of json -o <tmp> -s -noninteractive` | `EndpointDiscoveryResult` |
| 8 | Gobuster | `core/gobuster_scan.discover` | `gobuster dir -u <url> -w <wordlist> -q --no-progress --no-color` | path records |
| 9 | Nuclei | `core/web_scan.run_nuclei` | `nuclei -silent -jsonl -duc -etags intrusive` (stdin) | list of `Finding` |

Between stages, `check_cancel()` is called. Each stage is wrapped in `_stage()`
with the remaining deadline.

After every tool, the orchestrator appends a `ToolExecutionStatus` (tool,
category, status, findings count, duration, error) and extends
`all_normalized` with the normalized records.

### 3.4 Inside a tool stage

Using Nmap as the example:

1. `scan_network(spec.raw, deep_scan, ports)` re-validates the target
   (`validate_target(_normalize_nmap_target(...))`).
2. `resolve_binary(NMAP_BIN, tool_name="nmap")` -> absolute path.
3. `build_nmap_command(...)` -> argv list.
4. `run_tool(cmd, timeout=600, tool_name="nmap")` ->
   `run_tool_record(...)`:
   - `asyncio.create_subprocess_exec(*cmd, shell=False,
     start_new_session=True)`;
   - stdout/stderr read incrementally with 8 MiB / 64 KiB caps;
   - `asyncio.wait_for(asyncio.gather(...), timeout)`;
   - on timeout/cancel: `_terminate_process_group` sends SIGKILL to the group;
   - errors classified as `missing`, `timeout`, `execution`, `parse`,
     `invalid-input`.
5. `_parse_nmap_xml(xml)` -> `HostResult` objects.
6. `normalize_network_hosts(...)` -> `NormalizedFinding` records.
7. `ToolExecutionStatus` recorded.

### 3.5 Finalization

1. `report.normalized_findings = dedupe(all_normalized)`:
   - `canonical_key(record)` builds a type-specific identity (port, host,
     endpoint, technology, DNS, vulnerability signal);
   - duplicates merge provenance (`sources`) and metadata;
   - an `open` port state beats `closed`/`filtered`.
2. `report.status = PARTIAL if failed_stages else DONE`.
3. `finished_at` is always set in `finally`.
4. The CLI prints the report and writes the JSON file.

### 3.6 API variant

For `POST /scan` the same `run_scan` is used, but:

- the API performs target validation and the scope guard before scheduling;
- `run_scan` runs in a FastAPI background task;
- the result replaces the `_SCANS[scan_id]` entry;
- the client polls `GET /scan/{scan_id}`;
- nothing is written to `reports/` by the API.

---

## 4. Worked example - authorized lab target `http://127.0.0.1:8080`

**Configuration:** `allow_any_target: true` in `config.yaml` (or a scope file
containing `127.0.0.1`), wordlist present.

**User input:** target `http://127.0.0.1:8080`, scan type `web`, mode `active`,
confirm `yes`.

**Trace:**

1. `validate_target` -> `TargetSpec(raw="127.0.0.1", host="127.0.0.1",
   kind="ip", port=8080, display="http://127.0.0.1:8080")`.
2. Scope guard: `allow_any_target` -> `source="config"` (or `flag` from the CLI
   confirmation path).
3. `is_domain_target = False`: the DNS/subdomain block prints a skip message.
4. Network stage is skipped for a WEB scan.
5. Non-domain active web block:
   - `_run_targeted_nmap()` -> `nmap -sV -T4 -p 8080 -oX - -- 127.0.0.1`;
   - `_port_result()` finds the 8080 record;
   - `_service_is_web(port)` checks state/service/tunnel/extra_info;
   - if open and HTTP: `_scheme_for_port` -> `http` (unless Nmap says ssl);
   - `target_url = "http://127.0.0.1:8080"`;
   - `probe_live_hosts(["http://127.0.0.1:8080"])`;
   - `_run_web_pipeline(live_urls)`: WhatWeb -> Katana -> FFUF -> Gobuster ->
     Nuclei.
6. If port 8080 were closed/filtered, `_skip_web(reason)` would record six
   SKIPPED tool statuses and no web scanner would run - no fallback port.
7. Normalization + dedupe, report printed, JSON saved.

---

# B. Intended complete integrated ReconX platform workflow

> **Defined architecture.** The Web Platform, AI Module, PostgreSQL, object
> storage and authentication do not exist in this repository.

## 5. End-to-end platform workflow

### User side

1. The user opens the ReconX web application.
2. The user registers or logs in.
3. The dashboard shows the user's targets, scan history and role-appropriate
   actions.
4. The user submits a target and scan configuration.
5. The user confirms authorization when required.
6. The user starts the scan and monitors progress.
7. The user receives results, findings and severity details.
8. The user requests AI analysis.
9. The user reads explanations and remediation recommendations.
10. The user views or downloads the final report.

### Internal sequence

| # | Component | Action | Data |
| --- | --- | --- | --- |
| 1 | Browser | HTTPS request to the frontend | UI |
| 2 | Web Backend | Validates JWT, loads principal and permissions | `users`, `sessions` |
| 3 | Web Backend | Validates the target and checks RBAC/ownership | `audit_logs` |
| 4 | Web Backend | Creates the scan record | `scans`, `scan_events` |
| 5 | Web Backend -> Security Module | `POST /scan` through the authenticated gateway | `ScanRequest` |
| 6 | Security Module | Target validation + scope guard + orchestration | `audit.log` |
| 7 | Security Module -> external tools | Validated argv, bounded execution | raw output |
| 8 | Security Module | Parses, normalizes, deduplicates | `ScanReport` |
| 9 | Security Module -> Web Backend | ScanReport JSON (poll `GET /scan/{id}`) | report |
| 10 | Web Backend | Persists summary, assets, findings; raw report to object storage | `scan_results`, `assets`, `findings`, artifact |
| 11 | Web Backend | Correlates findings into vulnerabilities, computes priority | `vulnerabilities`, `finding_vulnerabilities` |
| 12 | Web Backend -> AI Module | `POST /v1/analyses` with bounded structured context | findings + context |
| 13 | AI Module -> LLM provider | Provider-independent adapter call | prompt |
| 14 | LLM provider -> AI Module | Structured response | analysis |
| 15 | AI Module | Schema-validates, records provider/model/prompt version | `AnalysisResult` |
| 16 | AI Module -> Web Backend | Returns analysis and recommendations | JSON |
| 17 | Web Backend | Stores AI output separately | `ai_analyses`, `ai_recommendations` |
| 18 | Web Backend | Generates PDF/HTML report, writes object storage | `reports` |
| 19 | Frontend | Displays results, vulnerabilities, AI analysis, recommendations | UI |
| 20 | User | Views history, downloads an authorized report | artifact |

### Differences from the current implementation

| Aspect | Current Security Module | Intended platform |
| --- | --- | --- |
| User identity | None | JWT auth, RBAC, sessions |
| UI | Terminal / REST only | React/TypeScript dashboard |
| Persistence | In-memory + JSON files | PostgreSQL + object storage |
| Scan ownership | No concept of users | Per-user scans and reports |
| AI | None | Separate AI service |
| Queue | Background task | Durable job/queue |
| Service auth | None (rate limits) | Authenticated internal gateway |
| Report | CLI text + JSON | JSON/PDF/HTML artifacts |
| Multi-worker | Process-local state | Shared store |

The Security Module's `ScanReport` is the handoff contract between the scan
engine and the platform, which is why the platform can be added without
changing the engine.

---

## 6. Mode-by-mode workflow summary

| Mode / type | Domain target | IP / CIDR / URL target |
| --- | --- | --- |
| Passive + Web | dig, subfinder, amass (no active probes) | nothing active; web stages need a domain (**observed**: empty report) |
| Active + Web | dig, subfinder, amass, httpx, WhatWeb, Katana, FFUF, Gobuster, Nuclei | targeted Nmap (explicit port) or Naabu+httpx, then the web pipeline |
| Passive + Network | nothing (**observed**: network stage is active-only) | nothing |
| Active + Network | Naabu + Nmap | Naabu + Nmap |
| Active + Full | web stages, then network stages | network stages, then web stages |

Exact active FULL domain order: `dig -> subfinder -> amass -> httpx ->
WhatWeb -> Katana -> FFUF -> Gobuster -> Nuclei -> Naabu -> Nmap`.
Exact active NETWORK order: `Naabu -> Nmap` (Naabu skipped with an explicit
port).

---

## 7. Cancellation, deadlines and failure

- `deadline_seconds` (API) or a caller-supplied budget stops each stage at the
  deadline; the report becomes `PARTIAL`.
- `cancel_event` is checked between stages; the report becomes `CANCELLED` and
  the running tool's process group is killed.
- A failed tool never stops later stages; it is recorded in `errors[]` and the
  final status is `PARTIAL`.
- `DONE` means all stages ran without failure - not that the target is secure.
