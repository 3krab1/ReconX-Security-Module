# ReconX API Documentation

**Service:** Security Module FastAPI application
**Implemented in:** `api/main.py`
**Run:** `uvicorn api.main:app --reload` (Docker: `uvicorn api.main:app --host 0.0.0.0 --port 8000`)
**Base URL (local):** `http://127.0.0.1:8000`

The service exposes three endpoints. FastAPI also serves its generated
OpenAPI schema at `/openapi.json` and the interactive documentation at `/docs`
(default framework behavior).

---

## 1. Authentication and authorization model

The API has **no user authentication and no user accounts**. It is not an
identity boundary.

What it does enforce:

1. **Target-shape validation** for every submitted target.
2. **Target scope authorization** through `core/scope_guard.py`. Because the
   API cannot prompt interactively, a scan is allowed only when:
   - a scope file is configured (`scope_file` in `config.yaml`) and the target
     is inside it; or
   - `allow_any_target: true` is configured.
   Otherwise the API returns **403**.
3. **Rate limits** per client IP and per active target.
4. **Audit logging** of every scope decision to `logs/audit.log`.

Deploy the service behind an authenticated gateway before exposing it beyond a
trusted network.

---

## 2. `GET /health`

**Purpose:** liveness/readiness probe (Docker healthcheck, uptime checks).

**Implemented by:** `health()` in `api/main.py`.

**Request:** no parameters, no body.

**Response `200 OK`:**

```json
{
  "status": "ok",
  "service": "reconx-security-module",
  "scans_in_memory": 0
}
```

| Field | Type | Meaning |
| --- | --- | --- |
| `status` | string | Always `"ok"` when the process is serving |
| `service` | string | Fixed service identifier |
| `scans_in_memory` | integer | Number of scan reports currently in the in-memory registry |

**Errors:** none defined. It does not check external tools or the database
(there is no database).

---

## 3. `POST /scan`

**Purpose:** validate, authorize and start a scan in the background.

**Implemented by:** `start_scan(req, background_tasks, request)`.

### Request body - `ScanRequest`

| Field | Type | Required | Default | Constraints |
| --- | --- | --- | --- | --- |
| `target` | string | yes | - | Must pass `validate_target` (domain, IP, CIDR, optional scheme/port) |
| `scan_type` | enum | no | `full` | `web`, `network`, `full` |
| `mode` | enum | no | `passive` | `passive`, `active` |
| `network_deep_scan` | boolean | no | `false` | Deep Nmap mode |
| `deadline_seconds` | integer or null | no | `null` | 10-7200 when provided |

Example:

```json
{
  "target": "127.0.0.1:8080",
  "scan_type": "web",
  "mode": "active",
  "network_deep_scan": false,
  "deadline_seconds": 120
}
```

### Processing sequence

1. `validate_target(req.target)` - 400 on `InvalidTargetError`.
2. Determine `client_ip` from the request.
3. `check_rate_limit("ip:<client_ip>", 10, 300)` - 429 with `Retry-After`.
4. For active scans: `check_rate_limit("active-target:<target>", 1, 3600)` -
   429 with `Retry-After`.
5. Generate `scan_id = uuid4()`.
6. `authorize_target_and_log(...)` with `interactive=False` - 403 if refused.
7. Store an initial `ScanReport(status=PENDING)` in `_SCANS`.
8. Schedule `_task()` as a FastAPI background task. `_task` calls `run_scan(...)`
   and replaces the registry entry with the final report; an exception marks the
   stored report `FAILED` and appends the error.

### Response `200 OK`

```json
{
  "scan_id": "6f0c2c1e-8a0e-4f1e-9a8a-2b7d1e4c9f10",
  "status": "started",
  "mode": "active"
}
```

The response does **not** contain the scan results. Poll `GET /scan/{scan_id}`.

### Error responses

| Status | Cause | Body |
| --- | --- | --- |
| `400` | Invalid target shape | `{"detail": "<validation message>"}` |
| `403` | Scope guard refused (no scope file / not authorized) | `{"detail": "<refusal reason>"}` |
| `429` | IP or active-target rate limit exceeded | `{"detail": "rate limit exceeded ..."}`, `Retry-After` header |
| `422` | Pydantic validation (e.g. `deadline_seconds=1`, unknown enum) | FastAPI validation envelope |

### Limits

- 10 requests per 300 s per client IP.
- 1 active scan per 3600 s per target.
- Both limits are in-process (single worker).

---

## 4. `GET /scan/{scan_id}`

**Purpose:** read the current state or final result of a scan.

**Implemented by:** `get_scan(scan_id)`, `response_model=ScanReport`.

### Path parameter

| Name | Type | Meaning |
| --- | --- | --- |
| `scan_id` | string (UUID) | Identifier returned by `POST /scan` |

### Response `200 OK` - `ScanReport`

```json
{
  "schema_version": "1.0",
  "scan_id": "6f0c2c1e-8a0e-4f1e-9a8a-2b7d1e4c9f10",
  "target": "127.0.0.1:8080",
  "target_type": "ip",
  "authorization_source": "config",
  "scan_type": "web",
  "mode": "active",
  "status": "done",
  "started_at": "2026-12-09T09:15:00Z",
  "finished_at": "2026-12-09T09:17:42Z",
  "network_deep_scan": false,
  "network": null,
  "web": {"subdomains": []},
  "endpoint_discovery": {"endpoints": []},
  "dns": null,
  "findings": [],
  "normalized_findings": [],
  "tool_results": [],
  "errors": []
}
```

(Field values are illustrative; real lists contain the scan's data.)

### `ScanReport` fields

| Field | Type | Meaning |
| --- | --- | --- |
| `schema_version` | string | Contract version (`"1.0"`) |
| `scan_id` | string | UUID |
| `target` | string | Normalized user-visible target (scheme/port preserved) |
| `target_type` | string or null | `domain`, `ip`, `cidr` |
| `authorization_source` | string or null | `scope-file`, `config`, `flag`, `prompt`, or a refusal source |
| `scan_type` | enum | `web`, `network`, `full` |
| `mode` | enum | `passive`, `active` |
| `status` | enum | `pending`, `running`, `done`, `partial`, `failed`, `cancelled` |
| `started_at` / `finished_at` | datetime | UTC |
| `network_deep_scan` | boolean | Deep Nmap requested |
| `network` | `NetworkResult` or null | Hosts and ports |
| `web` | `WebResult` or null | Subdomains / HTTP results |
| `endpoint_discovery` | `EndpointDiscoveryResult` or null | FFUF endpoints |
| `dns` | `DNSResult` or null | DNS records |
| `findings` | `Finding[]` | Raw signals (Nuclei) - potential only |
| `normalized_findings` | `NormalizedFinding[]` | Deduplicated, tool-agnostic findings |
| `tool_results` | `ToolExecutionStatus[]` | Per-tool status, count, duration, error |
| `errors` | string[] | Stage failures, deadline notes, skip reasons |

Terminal statuses: `done`, `partial`, `failed`, `cancelled`. Consumers must
poll until one of these appears.

### Error responses

| Status | Cause |
| --- | --- |
| `404` | `{"detail": "scan not found"}` - unknown or evicted id |

---

## 5. State, persistence and retention

- Scan reports are stored in the module-level `_SCANS` dictionary.
- The registry is capped at `MAX_SCANS_IN_MEMORY = 100`; the oldest entry is
  evicted when a new scan is added.
- **All API scan state is lost when the process restarts.**
- The CLI additionally writes JSON reports to `reports/`, but the API does not.
- `POST /scan` is **not idempotent**: each accepted call creates a new scan.
  An integration layer that needs idempotency must implement it (e.g. an
  idempotency key in a gateway or the Web Backend).

---

## 6. Concurrency and deployment notes

- Scans run as FastAPI background tasks in the same process.
- Rate limits and the registry are per process; multiple Uvicorn workers do
  not share them.
- `deadline_seconds` bounds the scan wall-clock time; individual tool timeouts
  still apply.
- CORS origins come from `config.yaml` (`cors_origins`).
- Docker healthcheck: `GET /health` every 30 s.

---

## 7. Proposed Web Backend integration contract

The Web Backend is **not present** in this workspace. The following is a
recommended integration, clearly labeled as proposed.

```
Web Backend                          Security Module
    |  POST /scan  (service auth)          |
    |------------------------------------>|
    |  200 {scan_id, status:"started"}     |
    |<------------------------------------|
    |  GET /scan/{scan_id}  (poll)         |
    |------------------------------------>|
    |  200 ScanReport (pending/running)    |
    |<------------------------------------|
    |  GET /scan/{scan_id}  (poll)         |
    |------------------------------------>|
    |  200 ScanReport (done/partial/...)   |
    |<------------------------------------|
```

Recommended rules:

1. Authenticate the service call (mTLS or a signed service token) at a gateway.
2. Persist the returned `scan_id` and poll with bounded backoff until a
   terminal status.
3. Treat `partial` as degraded, never as a clean success.
4. Store the raw `ScanReport` JSON as an artifact and index normalized
   entities in PostgreSQL.
5. Do not forward end-user JWTs as service identity; use a dedicated service
   identity.
6. Apply an idempotency key on scan creation to avoid duplicates.
7. Do not blindly retry `POST /scan`; retry only safe status reads.

---

## 8. Example client calls

```bash
# health
curl -s http://127.0.0.1:8000/health

# start a scan (requires a scope file or allow_any_target: true)
curl -s -X POST http://127.0.0.1:8000/scan \
  -H 'Content-Type: application/json' \
  -d '{"target":"127.0.0.1:8080","scan_type":"web","mode":"active","deadline_seconds":120}'

# poll
curl -s http://127.0.0.1:8000/scan/<scan_id>
```
