# ReconX - Defense Questions and Answers

**Purpose:** preparation for the university committee discussion.
**Rule:** answers marked **[IMPLEMENTED]** are grounded in the source in this repository; answers marked **[PROPOSED]** describe the intended integrated platform, not existing code.

---

## Part 1 - Project basics

### Q1. What is ReconX?

**[IMPLEMENTED for the Security Module]**

ReconX is an authorized cybersecurity reconnaissance and attack-surface intelligence platform. The implemented part, the Security Module, orchestrates eleven standard security tools behind one validated target, normalizes their output into a single versioned `ScanReport`, deduplicates the findings, and exposes the result through a CLI and a FastAPI service. The complete product vision adds a Web Platform, an AI Analysis Module and PostgreSQL, which are documented as the intended architecture but are not implemented in this repository.

### Q2. What problem does it solve?

Manual reconnaissance is fragmented: eleven tools with different syntax and output formats, no safety gate, no unified record, and no provenance. ReconX provides one validated entry point, a scope guard with an audit trail, bounded execution, a normalized schema, deduplication, and a consistent report. It turns a fragile collection of commands into an observable, safe, structured reconnaissance service.

### Q3. Why did you build it?

Because the same information is needed every time an authorized assessment starts - DNS, subdomains, live hosts, ports, services, technologies, endpoints, potential signals - and doing it by hand is slow, inconsistent and easy to do unsafely. The project also produced a real engineering artifact: a testable scanning engine with a clean contract that a web application and an AI service can consume.

### Q4. What is the main value of the project?

Three things:

1. **Safety** - mandatory target validation and authorization before any tool runs.
2. **Consistency** - one tool-agnostic schema and deterministic deduplication.
3. **Integrability** - a versioned `ScanReport` contract, a REST API and a standalone CLI.

### Q5. What are the current limitations?

- Only the Security Module exists in this repository; Web, AI, PostgreSQL and authentication are not implemented.
- API scans are stored in memory (bounded at 100) and are lost on restart.
- The API has rate limiting but no user authentication.
- No redirect scope enforcement and no DNS-resolution re-check for the private-IP policy.
- Nuclei findings are potential signals, not verified vulnerabilities.
- Automated tests are mock/fixture based; there is no live-target suite.
- Docker image build was not verified in this environment.

All of these are documented in `docs/SECURITY.md` and the generated documentation.

### Q6. What is the difference between ReconX and running Nmap manually?

Nmap is one tool that answers "which ports and services are there?". ReconX coordinates eleven tools, validates and authorizes the target first, bounds every process, merges DNS/subdomain/web/network results, normalizes them into one schema, removes duplicates with provenance, records per-tool status, and produces a JSON contract for other modules. Nmap is a component; ReconX is the orchestration and safety layer around the whole reconnaissance workflow.

---

## Part 2 - Technology choices

### Q7. Why Python?

- The security tooling ecosystem is Python-friendly and most parsers are easy to write and test.
- `asyncio` gives efficient concurrent subprocess execution without threads.
- FastAPI + Pydantic provide a typed API and validation layer.
- The team's target modules (web backend, AI) can share the language and the schema.
- The performance-critical work happens inside the external tools, not in Python.

### Q8. Why FastAPI?

It is asynchronous, uses Pydantic v2 for request/response validation, generates OpenAPI documentation automatically, has first-class support for background tasks, and is easy to place behind an authenticated gateway. The Security Module's API is small (three endpoints), so the priority is correctness and a clear contract, not framework features.

### Q9. Why Pydantic?

`schemas.py` is the cross-team contract. Pydantic gives runtime validation, JSON serialization (`model_dump_json`), enum enforcement, and IDE/type support. A malformed tool record cannot silently produce a malformed report.

### Q10. Why asyncio subprocesses instead of `subprocess.run`?

`subprocess.run` blocks the event loop and makes deadlines/cancellation hard. `asyncio.create_subprocess_exec` lets ReconX:

- run tools without blocking the API,
- enforce `asyncio.wait_for` timeouts,
- cancel cleanly on scan cancellation,
- read stdout/stderr incrementally with caps.

### Q11. Why Mermaid for the diagrams?

It is text-based, editable, diffable in Git, and renders consistently to SVG/PNG. The diagrams are deliverables in source form, not screenshots.

---

## Part 3 - Security Module design

### Q12. How does target validation work?

`utils/target_validation.py` funnels every target through `validate_target`:

1. `clean_target_input` trims, rejects whitespace/control characters/shell metacharacters and leading `-`, strips unsupported schemes, rejects userinfo, removes path/query (except CIDR), and drops the trailing dot.
2. Port syntax is parsed (IPv6 brackets supported) and checked against 1-65535.
3. `classify_host` returns `domain`, `ip` or `cidr`.
4. A `TargetSpec` is returned with `raw`/`host` (safe argv) and `display` (human form).

The same validator is re-applied inside engines (`require_domain`, `validate_web_target`, `validate_target`) as defense in depth. If validation fails, no tool runs.

### Q13. How does scope enforcement work?

`core/scope_guard.py` implements a policy matrix: a strict scope file, a config override, an explicit authorization flag, an interactive prompt, or refusal. `deny_private_targets` overrides everything for private/loopback/link-local/reserved targets. Every decision is appended to `logs/audit.log` by `authorize_target_and_log`, including the target, source, scan id and reason. The API cannot prompt, so it requires a scope file or `allow_any_target: true`; otherwise it returns 403.

### Q14. How does passive scanning differ from active scanning?

Passive mode collects from public sources: `dig`, `subfinder`, `amass`. It sends no direct traffic to the target's servers, though DNS queries and third-party sources are used, so authorization is still required.

Active mode sends real traffic to the target: `httpx`, `WhatWeb`, `Katana`, `FFUF`, `Gobuster`, `Nuclei`, `Naabu`, `Nmap`. It runs only after the scope guard allows the target.

The distinction is enforced in `run_scan`: active blocks are inside `if mode == ScanMode.ACTIVE`.

### Q15. How does the system handle tool failures?

`_stage()` wraps each stage:

- a lazy coroutine factory, so no unawaited coroutines;
- `asyncio.wait_for` with the remaining deadline;
- exceptions are recorded in `report.errors` and `failed_stages` and the pipeline continues;
- the final status becomes `PARTIAL` if any stage failed.

Missing binaries become `NOT INSTALLED`; timeouts kill the process group; parsers skip malformed lines. One tool never crashes the whole scan.

### Q16. What happens on timeout or cancellation?

`utils/tool_runner.py` runs every tool in its own process group (`start_new_session=True`). On timeout or task cancellation it cancels the reader tasks, sends SIGKILL to the whole group (`os.killpg`), waits for the process, and returns/raises a classified error. Scan-level cancellation is cooperative: `check_cancel` raises `_ScanCancelled` between stages, and the report becomes `CANCELLED`.

### Q17. What does "PARTIAL" mean?

The scan ran to completion but at least one stage failed or hit the deadline. Partial results are kept. Consumers must not read it as a clean success. `DONE` only means no stage failed - it does not mean the target is secure.

### Q18. Why is there a `--` before the Nmap host?

So the host can never be parsed as an option, even if it somehow looked like one. Combined with mandatory validation, it is defense in depth. The same principle is why ReconX never builds shell strings.

### Q19. How are explicit ports handled?

`TargetSpec.port` is preserved. For an explicit port:

- Naabu is skipped (the user asked for one port, not discovery).
- A targeted Nmap service check runs (`-p <port>`) if the network stage has not already done it.
- The scheme comes from the explicit URL scheme, then Nmap service/tunnel/extra-info, then the 443/8443 heuristic.
- If the port is closed/filtered or non-HTTP, the web scanners are recorded as SKIPPED with the reason and no other port is substituted.
- All web tools receive the exact same URL.

### Q20. What happens with a URL target?

`validate_target` keeps the scheme/port in `display` while `raw`/`host` stay host-only for tools that need a host. Web scanners receive the URL form. Content-discovery tools strip query/fragment from the base URL before appending paths. A URL without an explicit port is scanned as supplied (httpx is recorded as SKIPPED because no separate probe is needed).

### Q21. How is the scan registry bounded?

`_remember_scan` in `api/main.py` keeps at most `MAX_SCANS_IN_MEMORY = 100`; when a new scan arrives, the oldest entry is evicted. This prevents unbounded memory growth.

### Q22. Why is there no authentication in the API?

Because the Security Module is a scanning service, not an identity system, and the platform's authentication belongs to the Web Backend. The API has rate limiting and target authorization only. The documentation states this explicitly as a known gap, and any exposure beyond a trusted network requires an authenticated gateway. **[PROPOSED]** JWT/RBAC is the platform-side design.

---

## Part 4 - Security tools

### Q23. Why use multiple security tools?

Each tool has a different specialization and different failure modes. `dig` knows DNS, `nmap` knows ports/services, `httpx` knows HTTP liveness, `whatweb` knows technologies, `katana` crawls, `gobuster`/`ffuf` brute force, `nuclei` matches vulnerability templates. Combining them covers the attack surface from different angles, and cross-tool agreement increases confidence.

### Q24. Why use both Naabu and Nmap?

Naabu is a fast port discovery tool; Nmap is a deep service/version/OS scanner. Scanning all ports with Nmap is slow, so Naabu narrows the candidate set and Nmap examines it. When the user specifies a port, Naabu is skipped.

### Q25. Why use both httpx and WhatWeb?

httpx answers "is this URL alive, what is its status/title/header-level tech?". WhatWeb answers "which technologies and versions power this page?" with plugin-level detail. httpx filters out dead hosts; WhatWeb enriches the live ones.

### Q26. Why use both Katana and Gobuster?

Katana follows links that actually exist (crawl). Gobuster tries wordlist paths that may not be linked anywhere (brute force). Their result sets differ.

### Q27. Why use both Gobuster and FFUF?

They are independent implementations of content discovery with different matchers, output formats and parsers. Running both improves coverage and lets the normalized layer reconcile their observations of the same path.

### Q28. Why use both Subfinder and Amass?

Subfinder is fast; Amass passive mode queries a broader source set but is slower. The union reduces missed subdomains. The orchestrator merges the results and filters to the in-scope domain.

### Q29. Can Nuclei findings be trusted as vulnerabilities?

No. They are **potential signals**. `verification_status="potential"` is attached to every Nuclei finding, and the report labels them "not verified". A template match can be a false positive, a version mismatch, or an informational observation. Manual verification is required.

### Q30. What happens if a tool is not installed?

`resolve_binary` raises `ToolMissingError` with an install hint; the stage records `NOT INSTALLED` and the scan continues. It is never treated as a successful empty result.

### Q31. How do you know the tools are available?

All eleven binaries were resolved on the development machine with `command -v`. The `httpx` resolution prefers `~/go/bin/httpx` because `/usr/bin/httpx` is often the Python HTTP client, not the ProjectDiscovery scanner. Availability is still checked at runtime, and missing tools are reported.

---

## Part 5 - Normalization and deduplication

### Q32. Why normalize findings?

Eleven tools produce eleven formats. Normalization maps them into one `NormalizedFinding` schema so the report, the dedup layer, the AI module and the web module never depend on which CLI produced a field. `normalize_*` functions in `core/normalization.py` do this.

### Q33. How does deduplication work?

`core/dedup.py` builds a canonical key per finding type:

- port: `(ip|host, port, protocol)`
- host/subdomain: canonical host
- endpoint: canonical URL + status
- technology: URL/host + tech + version
- DNS: host + record type + value
- vulnerability signal: canonical matched URL + template identity + matcher + sorted extracted results + type

Identical keys merge: `sources` accumulates, missing scalar fields are filled, list/dict metadata is merged, and an `open` port state wins over `closed`/`filtered`.

### Q34. What makes two findings duplicates?

Exactly the same canonical key. Different ports, URLs, status codes, templates, matchers or extracted observations produce different keys and stay separate. This avoids both over-merging (losing real observations) and under-merging (noisy duplicates).

### Q35. How are conflicting values handled?

Example: Naabu reports port 80 `open`, Nmap reports it `closed`. The dedup metadata merge prefers `open` because it is the actionable observation. Missing fields are filled from whichever record has them; existing non-null values are not overwritten.

### Q36. What does the current implementation NOT provide?

No cross-scan correlation, no historical diffing, no asset graph, no CVSS/EPSS/KEV enrichment, no centralized risk scoring, no exploit verification. It is a single-scan normalization + dedup pipeline.

---

## Part 6 - API and storage

### Q37. What endpoints exist?

- `GET /health` - liveness + registry size.
- `POST /scan` - validates, rate-limits, authorizes, starts a background scan, returns `{scan_id, status, mode}`.
- `GET /scan/{scan_id}` - returns the `ScanReport` or 404.

FastAPI also exposes `/docs` and `/openapi.json` by default.

### Q38. What are the rate limits?

10 requests per 300 seconds per client IP, and 1 active scan per 3600 seconds per target. They are in-process (single worker). The 429 response includes `Retry-After`.

### Q39. Is there a database?

No. No SQL, no ORM, no migrations. Storage is the in-memory `_SCANS` registry, JSON report files written by the CLI, and rotating log files. API state disappears on restart.

### Q40. How would you add a database?

**[PROPOSED]** PostgreSQL with a normalized schema: users, roles, permissions, sessions, targets, scan configurations, scans, scan events, scan results, assets (with host/port/subdomain/endpoint subtypes), findings, vulnerabilities, finding-vulnerability links, AI analyses, AI recommendations, reports and audit logs. Large raw reports and generated artifacts go to S3-compatible object storage, with URI/checksum/size in PostgreSQL. The Web Backend owns writes; the Security and AI modules return results to it.

### Q41. Why PostgreSQL rather than a document database?

The data is strongly relational (users -> scans -> assets -> findings -> AI analyses) with clear ownership and referential integrity needs. PostgreSQL offers transactions, foreign keys, constraints, JSONB for flexible evidence, mature backups, and it is well suited to the multi-table reporting queries of a dashboard. The raw JSON reports still exist as artifacts in object storage.

---

## Part 7 - AI and the integrated platform

### Q42. Does ReconX have AI now?

No. There is no AI code, model, provider or prompt in the repository. The `ScanReport` is designed to be consumed by an AI module, but that module is not implemented here.

### Q43. How should the AI Module work?

**[PROPOSED]** A separate FastAPI service with a provider-independent adapter:

- receives bounded, structured findings from the Web Backend;
- validates the payload;
- calls an LLM with evidence clearly delimited as untrusted data;
- returns schema-validated explanations, risk context, suggested priorities and remediation recommendations;
- records provider, model and prompt version.

It never executes tools, changes scope, alters severity/evidence, or replaces the scanners.

### Q44. Should AI do risk scoring?

Only as a clearly labeled suggestion. The deterministic priority score (severity, confidence, exposure, corroboration, asset importance) belongs to the platform and is reproducible. AI may explain and suggest, but its output is stored separately and never silently overwrites the deterministic value. AI is not CVSS.

### Q45. How do you prevent AI from inventing vulnerabilities?

- Feed only real, bounded evidence tied to finding ids.
- Instruct the model to cite the supplied evidence.
- Validate the output against a strict schema and reject unknown fields.
- Never let the model create assets/findings or modify scanner data.
- Require human review before any AI suggestion is treated as confirmed.

### Q46. How do the modules communicate in the final platform?

**[PROPOSED]** REST/JSON over HTTPS:

- Frontend -> Web Backend with JWT.
- Web Backend -> Security Module: `POST /scan`, `GET /scan/{id}` through an authenticated internal gateway.
- Web Backend -> AI Module: `POST /v1/analyses`, `GET /v1/analyses/{id}`.
- Web Backend -> PostgreSQL (SQL over TLS) and object storage.

Only the first Security Module API exists today.

### Q47. How does authentication work in the final platform?

**[PROPOSED]** Registration/login, Argon2id password hashing, short-lived JWT access tokens, rotating hashed refresh tokens in a `sessions` table, RBAC (admin/analyst/viewer), ownership checks, and audit logging. None of this exists in the current Security Module API.

### Q48. How can the system scale?

- Replace FastAPI background tasks with a durable queue and job table.
- Move the scan registry and rate limits to shared storage (Redis/PostgreSQL).
- Run multiple Security Module workers behind a gateway.
- Store artifacts in object storage.
- Keep per-scan resource limits and process-group kills.
- Add horizontal database replicas for reporting if needed.

### Q49. What are the security risks of the platform?

Scanner SSRF and redirect scope, API authentication/ownership, secret handling for LLM keys, prompt injection through target content, data retention of sensitive scan evidence, and container privileges for raw-socket Nmap. Each has a documented mitigation in the architecture: egress policy, gateway auth, secret manager, untrusted-data delimiters and output validation, retention policy, and a tested capability strategy.

---

## Part 8 - Testing and methodology

### Q50. How many tests are there and what do they prove?

218 tests in 16 files, all passing (`218 passed`). They prove the validation, scope policy, parsers, normalization, deduplication, subprocess handling, adapters, orchestrator semantics, API contract and report rendering behave as specified on controlled inputs. They do **not** prove that every external tool works live against a real target - those runs are mocked or fixture-based.

### Q51. Why not test against real targets?

Ethical and legal safety: tests must never scan public targets, and the suite must be deterministic and offline. Local lab verification is a separate manual activity.

### Q52. How was the documentation produced?

By reading the actual source (all core engines, utilities, API, CLI, reporting, adapters, tests), extracting the real import graph, running the test suite, and generating diagrams from the same facts. Where documentation and code disagreed, the code was treated as authoritative.

---

## Part 9 - Presentation narrative

A short story you can tell in 5-6 minutes:

> **Slide 1 - Problem.** "Anyone doing authorized reconnaissance today runs eleven tools by hand: dig, subfinder, amass, naabu, nmap, httpx, whatweb, katana, ffuf, gobuster, nuclei. Eleven syntaxes, eleven output formats, no safety gate, no unified record."
>
> **Slide 2 - Idea.** "ReconX turns that into one workflow: one validated target in, one structured report out. The Security Module is the scanning engine, and the full product adds a Web Platform, an AI analysis service and PostgreSQL."
>
> **Slide 3 - Architecture.** "Two entry points, one engine. The CLI for standalone use and FastAPI for integration. Every target passes validation and a scope guard with an audit log before any tool runs. The orchestrator sequences the stages with deadlines, cancellation and failure isolation, and a shared runner bounds every subprocess."
>
> **Slide 4 - Pipeline.** "Tools produce raw output, engines parse it, normalization turns it into one schema, deduplication merges duplicates while keeping provenance, and the result is a versioned ScanReport."
>
> **Slide 5 - Evidence.** "The Security Module is tested: 218 tests pass. The report distinguishes discovered assets, potential vulnerability signals and verified findings - Nuclei never claims a confirmed vulnerability."
>
> **Slide 6 - Platform.** "In the complete architecture the Web Backend owns users, scans and reports in PostgreSQL; it calls the Security Module to scan and the AI Module to explain and recommend. The AI never replaces the scanner and never changes evidence."
>
> **Slide 7 - Limits and future.** "The platform modules are the defined architecture, not implemented in this repository. Next steps: live-lab validation, shared queue and state, platform integration, and AI evaluation."

End with one sentence: **"ReconX is a safe, observable, normalized reconnaissance engine designed to be the security core of a complete analysis platform."**
