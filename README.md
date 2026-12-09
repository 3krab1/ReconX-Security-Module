# ReconX — Security Reconnaissance Module

ReconX is an authorized reconnaissance and security-assessment engine.
This repository contains the **security module**: the scanning pipeline,
the tool integrations, the unified result schema, the CLI report, and
the FastAPI service. The full-stack UI, AI analysis engine, and database
are separate modules that consume the `ScanReport` contract produced
here; they are **not** implemented in this repository.

The module is designed for lab, internal, and explicitly authorized
assessments. It does not replace manual verification: a tool signal is
not a confirmed vulnerability.

## What it does

```
target -> validation -> scope/authorization -> workflow
       -> tool execution -> parsing -> normalization -> deduplication
       -> ScanReport (JSON) -> CLI report / API consumer
```

Supported engines:

| Area | Tools |
| --- | --- |
| DNS / subdomains | `dig`, `subfinder`, `amass` |
| Ports / services | `naabu`, `nmap` |
| HTTP probing | `httpx` (ProjectDiscovery Go build) |
| Web fingerprinting | `whatweb` |
| Crawling / content | `katana`, `gobuster`, `ffuf` |
| Potential vulnerability signals | `nuclei` |

The adapter layer in `adapters/` provides availability checks, dry-run
command previews, classified execution records, and parsers for Nmap,
Dig, FFUF, Naabu, WhatWeb, Katana, and Gobuster. The orchestrator still
uses the shared engine builders directly, so adapter and engine command
construction cannot drift.

## Requirements

- Python 3.11 (Docker) or 3.14 (local).
- `nmap`, `dig`, `subfinder`, `httpx` (Go build), `nuclei`, `amass`,
  `ffuf`, `whatweb`, `katana`, `naabu`, and `gobuster`.
- Nmap needs raw-socket privileges for service/OS detection. The Docker
  image therefore runs as root; see the security notes below.

Install Python dependencies:

```bash
cd security-module
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Tool binaries can be overridden with `RECONX_<TOOL>_BIN`; see
`.env.example`. `httpx` resolution prefers `~/go/bin/httpx` because
`/usr/bin/httpx` is often the Python client, not the ProjectDiscovery
scanner.

## Configuration

```bash
cp config.example.yaml config.yaml
```

`config.yaml` is optional and git-ignored. Built-in defaults match the
example. Supported keys:

| Key | Purpose |
| --- | --- |
| `allow_any_target` | Skip the interactive prompt for lab/personal use. |
| `scope_file` | Default allowlist of domains/IPs/CIDRs. |
| `deny_private_targets` | Refuse private, loopback, link-local, reserved, and unspecified IP targets regardless of overrides. |
| `wordlists.web_content` | Wordlist used by FFUF/Gobuster. |
| `cors_origins` | Allowed CORS origins for the API. |
| `log_level` | Console log level (`DEBUG`/`INFO`/`WARNING`/`ERROR`). |

Never put secrets in `config.yaml`. Use `.env` for environment-only
values and never commit it.

## Authorization and scope

Every scan passes through two gates:

1. **Target-shape validation** (`utils/target_validation.py`), always
   enabled. It accepts domains, IPs, and CIDRs, rejects option-shaped
   and injection-shaped strings, and validates explicit ports
   (`1–65535`).
2. **Authorization** (`core/scope_guard.py`):
   - a scope file is strict: out-of-scope targets are refused even with
     `i_am_authorized=True` or `allow_any_target: true`;
   - without a scope file, the CLI asks for confirmation;
   - `i_am_authorized=True` (programmatic callers) or
     `allow_any_target: true` skips the prompt for lab use;
   - the API cannot prompt, so it needs a scope file or
     `allow_any_target: true`;
   - `deny_private_targets: true` refuses private/loopback targets even
     when another override would allow them.

Allowed and refused decisions are appended to `logs/audit.log` with
target, timestamp, source, and scan ID. Tool commands are logged to the
rotating `logs/reconx.log`.

The API is not an authentication boundary by itself. Put it behind
your own authenticated gateway if it is exposed beyond a trusted
network.

## Run

API:

```bash
uvicorn api.main:app --reload
```

Health check: `GET /health`.

Start a scan:

```bash
curl -X POST http://127.0.0.1:8000/scan \
  -H 'content-type: application/json' \
  -d '{
        "target": "127.0.0.1:8080",
        "scan_type": "web",
        "mode": "active",
        "network_deep_scan": false,
        "deadline_seconds": 600
      }'
```

`network_deep_scan` is optional and only changes Nmap when no explicit
port was supplied. `deadline_seconds` (10–7200) is an overall wall-clock
budget; individual tool timeouts still apply.

Read the result:

```bash
curl http://127.0.0.1:8000/scan/<scan_id>
```

The in-memory registry keeps the newest 100 scans. Long scans run in
FastAPI background tasks, so they do not block normal requests. Rate
limits are in-process; use Redis or an API gateway for multiple workers.

Interactive CLI:

```bash
python cli.py
```

The CLI prompts for target, scan type (`web`, `network`, `full`), mode
(`passive`, `active`), Nmap depth, and the authorization confirmation.
The confirmation is asked for every mode, including passive
enumeration. It prints the full report and writes a JSON copy to
`reports/`.

## Explicit user-specified ports

A target such as `127.0.0.1:5000` or `https://example.com:8443` is
handled as follows:

1. The port is parsed and validated by `validate_target`.
2. `TargetSpec.raw`/`host` stay host-only for safe tool argv;
   `TargetSpec.display` keeps the scheme/port for reports and audit.
3. Nmap runs against exactly that port with `-p 5000` (not `-p-`).
   Deep mode may add `-sC`/`-O`, but it does not replace the explicit
   port list.
4. Naabu port discovery is skipped: the user asked for one port, so the
   engine must not discover or substitute another one.
5. Nmap's `-sV` result determines whether the port is HTTP/HTTPS.
   An explicitly supplied `http://` or `https://` scheme wins.
6. If the port is open and web, `httpx`, WhatWeb, Katana, FFUF,
   Gobuster, and Nuclei all receive the exact URL, for example
   `http://127.0.0.1:5000`.
7. If the port is closed, filtered, or a non-HTTP service, web scanners
   are skipped with an explicit reason in the tool summary; no fallback
   port is used.
8. Without an explicit port, the existing Naabu -> Nmap -> httpx
   discovery behavior is preserved.

## Scan workflows

| Scan type | Passive mode | Active mode |
| --- | --- | --- |
| `web` | DNS + subdomain enumeration | DNS/subdomains + httpx + WhatWeb + Katana + FFUF + Gobuster + Nuclei |
| `network` | Skipped (active-only) | Naabu + Nmap |
| `full` | DNS + subdomain enumeration | All web stages + network stages |

`network_deep_scan` switches Nmap to all TCP ports with default scripts
and OS detection when no explicit port was supplied. With an explicit
port it keeps the exact `-p <port>` list.

Nuclei excludes templates tagged `intrusive` by default. Its output is
reported as **potential** signals, with `verification_status="potential"`;
it is never automatically treated as a confirmed vulnerability.

## Unified result schema

`schemas.py` is the contract shared with the AI and full-stack modules.
`ScanReport` contains:

- `schema_version`, `target_type`, and `authorization_source` for
  contract versioning and auditability;
- `network.hosts[]` — IP, hostname, OS guess, ports, service/version,
  state, reason, CPEs, and NSE scripts;
- `web.subdomains[]` — names, resolved IP, HTTP status, technologies,
  title, URL;
- `dns.records[]` — normalized DNS records;
- `endpoint_discovery.endpoints[]` — FFUF endpoints;
- `findings[]` — raw Nuclei signals (potential, not verified);
- `normalized_findings[]` — tool-agnostic assets, ports, endpoints,
  technologies, DNS records, and vulnerability signals;
- `tool_results[]` — per-tool status, finding count, duration, error;
- `errors[]`, `status`, timestamps, `scan_type`, `mode`,
  `network_deep_scan`.

`NormalizedFinding` includes host/IP/port/protocol/URL/path/status,
service/technology/version, severity, `verification_status`, metadata,
discovery time, and provenance `sources`. Tool-specific detail stays in
`metadata` so consumers never need to know which CLI produced a field.

Deduplication is deterministic (`core/dedup.py`). It merges identical
ports, hosts, endpoints, technologies, and DNS records, combines
provenance, and preserves list metadata. Nuclei identity includes the
template ID (or template name when the ID is missing), matcher name,
extracted results, and result type, so different templates or matcher
observations on the same URL are not collapsed.

## Docker

```bash
docker build -t reconx .
docker run --rm -p 8000:8000 reconx
```

The Dockerfile builds the Go tools in a separate stage and installs
Nmap, Dig, and WhatWeb in the runtime image. It exposes `/health` for
the container health check. Nmap service/OS detection needs raw-socket
privileges, so the container currently runs as root; if you change that,
grant the required capabilities and test deep scans explicitly.

## Tests

```bash
cd security-module
pip install -r requirements-dev.txt
.venv/bin/python -m pytest
```

Focused suites:

```bash
.venv/bin/python -m pytest tests/test_port_handling.py tests/test_nuclei.py -q
.venv/bin/python -m pytest tests/test_tool_runner.py tests/test_adapters.py -q
```

Tests use local fixtures and mocked engines; they never scan public
targets or touch the network.

## Known limitations

- The full-stack UI, AI engine, database, authentication, and persistent
  scan history are separate modules and are not in this repository.
- The scan registry and rate limiter are in-process; use a shared store
  for multi-worker deployments.
- Nuclei uses the templates installed on the host/image; template update
  management is not automated.
- Scope is enforced on the submitted target. Redirect chains and
  DNS-rebinding resolution checks are not a complete SSRF boundary; do
  not expose the scanner to untrusted users without network egress
  controls.
- Nmap deep scans require elevated network privileges.
- Real tool availability varies by machine; missing binaries are
  reported as `NOT INSTALLED`, not silently treated as success.
