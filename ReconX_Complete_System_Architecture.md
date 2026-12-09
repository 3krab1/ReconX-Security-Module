# ReconX — Complete Integrated System Architecture

**Project:** ReconX — Automated Cybersecurity Reconnaissance and Attack Surface Intelligence Platform
**Document date:** 2026-12-09
**Local workspace inspected:** `/home/ahmedmahmoued/Desktop/IT_Project_v2`
**Security Module source:** `security-module/` (verified locally)
**Integrated-system diagrams:** `security-module/docs/diagrams/`

---

## 1. Design basis and honesty statement

This document describes the **defined final integrated ReconX system**. It combines:

1. the actual Security Module implementation inspected in the local workspace;
2. the integration architecture requested for the complete graduation project;
3. clearly identified design choices for the Web Platform, AI Module, PostgreSQL database, authentication and object storage.

The Security Module behavior is grounded in local source code and tests. The Web Platform, AI Module, database schema and authentication design are the **defined architecture** for the complete integrated product. Their source was not available in this workspace, and no claim is made that it was inspected.

The GitHub repository URL supplied with the project
(`https://github.com/3krab1/ReconX-Security-Module`) was not cloned or re-audited for this document. The local workspace was the source of the verified Security Module evidence.

The final system is modeled as one coherent product:

```
Web Platform  <->  Security Module
      |                  |
      +-------> AI Analysis Module
      |
PostgreSQL + Object Storage
```

The AI Module and Web Platform are part of the final architecture. They are not omitted from the integrated diagrams.

---

## 2. Overall system architecture

### 2.1 Web Platform

The Web Platform is the product-facing application.

**Frontend responsibilities**

- User registration and login.
- Dashboard and scan creation.
- Target submission and scan configuration.
- Scan progress monitoring and scan history.
- Scan results, vulnerability details and AI recommendations.
- Report viewing and download.
- User profile and account settings.

**Backend responsibilities**

- REST API for the frontend.
- Authentication, authorization and user management.
- Target, scan and scan-configuration management.
- Orchestration of calls to the Security Module and AI Module.
- PostgreSQL persistence and object-storage metadata.
- Report generation and download authorization.
- Input validation, error handling and API response shaping.
- Audit logging.

The Web Backend is the **integration owner**. It is the only component that writes the central database. The Security Module and AI Module return structured results to it; they do not bypass it to write each other's data.

### 2.2 Security Module

The Security Module is the existing scanning engine in `security-module/`. It remains an independent service and a standalone CLI.

Verified capabilities include:

- CLI and FastAPI entry points.
- Mandatory target-shape validation.
- Scope and authorization guard with audit logging.
- Sequential scan orchestrator with deadline, cancellation and failure isolation.
- Nmap, Naabu, Dig, Subfinder, Amass, httpx, WhatWeb, Katana, FFUF, Gobuster and Nuclei integrations.
- Per-tool parsing and `NormalizedFinding` output.
- Deterministic deduplication with provenance merging.
- `ScanReport` JSON generation and persistence.
- Tool status, duration and error reporting.

The Security Module exposes the existing API shape:

- `POST /scan`
- `GET /scan/{scan_id}`
- `GET /health`

In the final platform it is invoked by the Web Backend through an authenticated internal integration layer. The CLI remains available for standalone security work.

### 2.3 AI Analysis Module

The AI Analysis Module is a separate service with a REST API. It receives structured findings and scan context from the Web Backend, performs security analysis, and returns structured results.

Its responsibilities are:

- analyze vulnerabilities and normalized findings;
- interpret severity, confidence and technical context;
- identify risk and exposure;
- explain findings in understandable language;
- suggest remediation;
- prioritize findings with a clearly separated AI suggestion;
- produce executive and technical summaries;
- return machine-validated structured output.

The AI Module does **not** replace the scanning engine. It never invents a scan result, modifies verified evidence, changes target scope or executes arbitrary tools.

### 2.4 Data layer

- **PostgreSQL** is the central relational database for users, roles, targets, scans, assets, findings, vulnerabilities, AI output, report metadata and audit records.
- **Object storage** (S3-compatible) stores large raw scan reports and generated report artifacts.
- The Security Module's own JSON report persistence and text logs remain operational artifacts of that module; they are not the integrated platform database.

### 2.5 Runtime topology

The defined deployment view is:

```
Browser
  |
  | HTTPS
  v
Web Frontend (static SPA delivery)
  |
  | HTTPS REST + JWT
  v
Web Backend (FastAPI)
  |            |                 |
  | REST       | REST            | SQL/TLS
  v            v                 v
Security      AI Analysis      PostgreSQL
Module        Module
  |            |
  | tools/DNS  | HTTPS
  v            v
Targets        LLM Provider

Web Backend <-> Object Storage (S3-compatible)
```

Internal service calls are authenticated and network-restricted. The Security Module and AI Module are not exposed directly to end users.

---

## 3. Module communication

### 3.1 Frontend to Web Backend

- Transport: HTTPS.
- Format: JSON over REST.
- Authentication: short-lived JWT access token in the `Authorization: Bearer` header; rotating refresh token for renewal.
- The frontend never receives database credentials or LLM API keys.
- Every request carries a correlation ID for audit and troubleshooting.

Defined API surface (final-system contract):

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/api/v1/auth/register` | Create account |
| `POST` | `/api/v1/auth/login` | Authenticate and issue tokens |
| `POST` | `/api/v1/auth/refresh` | Rotate refresh token |
| `POST` | `/api/v1/auth/logout` | Revoke session |
| `GET/PUT` | `/api/v1/users/me` | Profile and account settings |
| `GET/POST` | `/api/v1/targets` | List/create targets |
| `POST` | `/api/v1/scans` | Create scan |
| `GET` | `/api/v1/scans` | User scan history |
| `GET` | `/api/v1/scans/{scan_id}` | Scan status and summary |
| `GET` | `/api/v1/scans/{scan_id}/findings` | Findings and assets |
| `GET` | `/api/v1/scans/{scan_id}/analysis` | AI analysis and recommendations |
| `GET` | `/api/v1/reports/{report_id}` | Report metadata |
| `GET` | `/api/v1/reports/{report_id}/download` | Authorized artifact download |

### 3.2 Web Backend to Security Module

- Transport: authenticated internal HTTPS REST.
- Service authentication: signed service JWT or mTLS at the internal gateway/service mesh.
- Existing Security Module endpoints are used:
  - `POST /scan` with target, scan type, mode and scan options;
  - `GET /scan/{scan_id}` for status and the final `ScanReport`;
  - `GET /health` for readiness.
- The Web Backend stores the returned Security Module `scan_id` as `scans.security_scan_id`.
- Long scans are asynchronous: the backend polls the Security Module status endpoint (or a gateway adapter polls on its behalf), updates `scan_events`, and stores the final report.
- Idempotency: the backend sends an idempotency key; duplicate submissions must not create duplicate scans.
- Timeouts and retries apply only to safe status reads; a scan submission is not blindly retried.

The current Security Module API source has rate limiting but no end-user authentication. The final platform therefore places it behind an authenticated internal gateway and network policy. That integration requirement does not change the Security Module source.

### 3.3 Web Backend to AI Analysis Module

- Transport: authenticated internal HTTPS REST.
- Defined endpoints:
  - `POST /v1/analyses` — submit structured findings and context;
  - `GET /v1/analyses/{analysis_id}` — retrieve status/result for asynchronous work;
  - `GET /health` — readiness.
- Request contains normalized findings, vulnerability grouping, asset exposure, severity/confidence and report metadata. It does not contain passwords, JWTs, database credentials or unbounded raw tool output.
- Response contains structured analysis, risk context, suggested priorities and recommendations.
- The AI Module never calls the Security Module directly and never changes scope or scan state.

### 3.4 Security Module and AI Module boundary

| Concern | Security Module | AI Module |
| --- | --- | --- |
| Owns scan execution | Yes | No |
| Owns raw tool evidence | Yes (within scan report/logs) | No |
| Owns technical severity from tools | Yes | No |
| Explains risk in natural language | No | Yes |
| Generates remediation text | No | Yes |
| Changes target scope | Yes, through its guard | Never |
| Writes central database | No | No |

The Web Backend persists both original technical findings and AI-generated content in separate tables/fields so they cannot be confused.

---

## 4. Database design

### 4.1 PostgreSQL role

PostgreSQL is the system of record for relational platform data:

- identity, roles and sessions;
- targets, scan configurations, scans and progress events;
- normalized assets, findings and correlated vulnerabilities;
- AI analyses and recommendations;
- report metadata;
- audit records.

Large raw JSON reports and generated PDF/HTML artifacts live in object storage. PostgreSQL stores their URI, checksum, size and ownership metadata.

### 4.2 Main table groups

**Identity and access**

| Table | Purpose |
| --- | --- |
| `users` | Account identity, password hash, activation state |
| `roles` | RBAC roles (`admin`, `analyst`, `viewer`) |
| `permissions` | Fine-grained permission codes |
| `user_roles` | Many-to-many user/role assignment |
| `role_permissions` | Many-to-many role/permission grant |
| `sessions` | Refresh-token sessions, expiry and revocation |

**Scan lifecycle**

| Table | Purpose |
| --- | --- |
| `targets` | User-owned validated target values |
| `scan_configurations` | Reusable scan type/mode/options |
| `scans` | Scan request, status, Security Module id and timestamps |
| `scan_events` | Progress and status history |
| `scan_results` | One normalized result summary per scan and raw-report URI |

**Asset and finding model**

| Table | Purpose |
| --- | --- |
| `assets` | Tool-agnostic asset observation with canonical identity |
| `hosts` | Host subtype (IP, hostname, OS guess) |
| `open_ports` | Port subtype (port, protocol, state, service, version) |
| `subdomains` | Subdomain subtype (name, resolved IP, HTTP status) |
| `endpoints` | Endpoint subtype (URL, status, length, redirect) |
| `findings` | Original tool-level finding signal |
| `vulnerabilities` | Correlated vulnerability group with confidence and priority |
| `finding_vulnerabilities` | Many-to-many evidence-to-vulnerability link |

**AI and reporting**

| Table | Purpose |
| --- | --- |
| `ai_analyses` | Structured LLM analysis, model metadata and status |
| `ai_recommendations` | Remediation recommendations linked to analysis |
| `reports` | Report metadata and object-storage references |
| `audit_logs` | Security-relevant actor/action/resource events |

### 4.3 Relationship rules

- A user has many targets, scans and sessions.
- A target has many scans.
- A scan configuration has many scans.
- A scan has one result summary, many events, many assets and many findings.
- An asset has at most one host, subdomain or endpoint subtype; a host has many ports.
- A finding can contribute to many vulnerabilities, and a vulnerability can be supported by many findings.
- A vulnerability has many AI analyses; an AI analysis has many recommendations.
- A scan has many reports; a report may have a generating user.
- Audit records may reference a user and a generic resource id.

### 4.4 Constraints and indexing

- UUID primary keys for application entities; `bigserial` for high-volume event/audit rows.
- `timestamptz` for all timestamps.
- Unique constraints on `users.email`, `users.username`, `roles.name`,
  `permissions.code`, `targets(owner_id, normalized_value)`,
  `scan_results.scan_id`, `assets(scan_id, asset_type, canonical_value)`,
  `vulnerabilities(scan_id, canonical_key)`.
- Check constraints for port range `1..65535`, confidence `0..1`,
  priority `0..100`, and valid status/type values.
- Foreign keys are indexed; status, timestamp and ownership columns are indexed for dashboard queries.
- JSONB is reserved for flexible metadata, evidence payloads and progress payloads, not for core relationships.
- Alembic migrations own schema evolution.

### 4.5 Transactions

- Creating a scan and its initial `scan_events` row is one transaction.
- Storing a scan result, assets, findings and vulnerability links is one transaction per result batch.
- Storing an AI analysis and its recommendations is one transaction.
- Report metadata is committed only after the object-storage write succeeds (or after a compensating cleanup on failure).

---

## 5. Authentication and authorization

### 5.1 Authentication

- Registration validates email/username uniqueness and password policy.
- Passwords are hashed with Argon2id and a per-user salt.
- Login issues:
  - a short-lived JWT access token (approximately 15 minutes);
  - an opaque refresh token (approximately 7 days) stored **hashed** in `sessions`.
- Refresh-token rotation detects reuse; logout revokes the session.
- JWT contains subject (`user_id`), role/permission claims, issuer, audience,
  issued-at, expiry and a unique token id.
- Signing keys are loaded from a secret manager and support rotation.
- Account settings allow profile updates and password change with the current password.

### 5.2 Authorization

RBAC roles and permissions:

| Role | Typical permissions |
| --- | --- |
| `admin` | Manage users/roles, read all scans, manage platform settings, read audit logs |
| `analyst` | Create targets/scans, read own scans, request AI analysis, download own reports |
| `viewer` | Read authorized scans and reports; no scan creation |

Permission checks are enforced server-side on every protected endpoint. Ownership checks are applied in addition to role checks: an analyst cannot read another user's scan unless granted `scan:read:all`.

### 5.3 Audit

Authentication events, role changes, scan creation, report downloads and administrative actions are written to `audit_logs` with actor, action, resource, IP, user agent, correlation id and timestamp.

---

## 6. AI integration

### 6.1 Provider-independent LLM layer

The AI Module defines a provider adapter interface:

```
LLMProvider.generate_structured(
    system_prompt,
    user_context,
    response_schema,
    timeout,
) -> validated structured response
```

Adapters may target an OpenAI-compatible API, Anthropic, a local vLLM/Ollama endpoint, or another provider. Provider and model are configuration, not hard-coded business logic. API keys are secret-manager values and are never stored in the database or returned to the frontend.

### 6.2 Analysis workflow

1. Web Backend selects vulnerabilities/findings in scope for the requesting user.
2. It builds a bounded, structured payload: finding id, asset, severity, confidence, verification status, evidence summary, template/matcher metadata and scan context.
3. AI Module validates the payload against a Pydantic schema.
4. The provider adapter sends the prompt with target content clearly delimited as untrusted data.
5. The model returns JSON matching the analysis schema.
6. The AI Module validates the JSON, rejects unknown fields, and records model/provider/prompt version.
7. The Web Backend stores the analysis and recommendations with explicit `source = ai` semantics.

### 6.3 Separation of original and AI content

| Content | Stored as |
| --- | --- |
| Tool finding, evidence, severity | `findings` |
| Correlated vulnerability, deterministic confidence/priority | `vulnerabilities` |
| LLM explanation, risk context, suggested priority | `ai_analyses` |
| LLM remediation text | `ai_recommendations` |

AI output never overwrites `findings.severity`, `findings.evidence`, or the deterministic priority fields. It is displayed as an additional interpretation with its own provenance.

### 6.4 Risk prioritization

The platform uses a transparent project-defined heuristic, **not CVSS**:

```
priority = 100 * (
    0.40 * severity_factor +
    0.20 * confidence_factor +
    0.20 * exposure_factor +
    0.10 * corroboration_factor +
    0.10 * asset_importance_factor
)
```

- `severity_factor` comes from the normalized severity label.
- `confidence_factor` comes from verification status and evidence quality.
- `exposure_factor` reflects internet-facing endpoint/port versus internal asset.
- `corroboration_factor` increases when multiple tools observed the same asset.
- `asset_importance_factor` is used only when the asset owner explicitly configures importance.

The resulting `priority_score` and `priority_reason` are stored on `vulnerabilities`. The AI may provide a separate `suggested_priority`; it is labeled as AI-generated and cannot silently replace the deterministic value.

### 6.5 Prompt-injection and safety controls

- All target/tool content is untrusted data, not instructions.
- The prompt separates system policy from delimited evidence.
- The model has no tool execution, shell, database or scope-control ability.
- Output is schema-validated and length-bounded.
- The AI cannot create targets, change scan scope, alter severity/evidence or trigger scans.
- Secrets and unrelated users' data are removed before the request.
- Provider retention settings and data-processing terms must be reviewed before production use.

---

## 7. End-to-end execution story

1. The user opens the ReconX Web Application over HTTPS.
2. The user registers or logs in.
3. The Web Backend verifies credentials, creates a session and returns an access JWT plus a rotating refresh token.
4. The dashboard loads the user's targets, scan history and role-appropriate actions.
5. The user submits a target and scan configuration.
6. The frontend sends `POST /api/v1/scans` with the JWT and a correlation id.
7. The Web Backend validates input, checks RBAC and ownership, and creates a `scans` row with status `queued`.
8. The Web Backend calls the Security Module `POST /scan` through the authenticated internal integration layer.
9. The Security Module validates the target shape and runs the scope/authorization guard.
10. The Security Module orchestrator executes the selected DNS, network and web stages using its external tools.
11. Tool output is parsed, normalized and deduplicated into a `ScanReport`.
12. The Security Module returns the `ScanReport` (or the backend retrieves it with `GET /scan/{scan_id}`).
13. The Web Backend stores the result summary in `scan_results`, assets in the asset tables, findings in `findings`, and the raw report in object storage.
14. The Web Backend groups correlated findings into `vulnerabilities` and records deterministic confidence/priority.
15. The Web Backend sends the bounded vulnerability context to the AI Module.
16. The AI Module calls its configured LLM provider through the provider adapter.
17. The AI Module validates the structured response and returns analysis plus recommendations.
18. The Web Backend stores `ai_analyses` and `ai_recommendations`, keeping them separate from technical evidence.
19. The Web Backend generates a PDF/HTML report, writes it to object storage and records `reports` metadata.
20. The dashboard shows scan status, attack surface, findings, severity, confidence, priority, AI explanation and remediation.
21. The user can revisit scan history, filter findings and download an authorized report.
22. Every sensitive action is recorded in `audit_logs`.

---

## 8. Security considerations

### 8.1 API security

- HTTPS/TLS everywhere; secure headers and an explicit CORS allowlist.
- Request-size limits, pagination limits and rate limiting.
- Pydantic validation for every request and response.
- Parameterized SQL through SQLAlchemy; no string-built SQL.
- Consistent error envelopes that do not leak stack traces or secrets.
- Idempotency keys for scan creation and other non-idempotent operations.

### 8.2 Authentication

- Argon2id password hashing.
- Short-lived access JWTs and rotating, hashed refresh tokens.
- Token revocation and session listing.
- Brute-force throttling and audit of failed logins.
- No secrets in localStorage beyond the minimum token-handling design; prefer secure, HttpOnly refresh cookies where the deployment supports them.

### 8.3 Authorization

- Deny by default.
- RBAC permission checks plus resource ownership checks.
- Admin-only user/role/audit endpoints.
- Scan/report downloads checked against the requesting user.

### 8.4 Scope and SSRF safety

- The Security Module's target validation and scope guard remain mandatory.
- The Web Backend validates target shape before submitting a scan.
- Private-IP policy, scope files and explicit authorization are preserved.
- Egress policy restricts the scanner network.
- Redirect destinations and DNS resolution should be rechecked at the platform boundary; the current Security Module documents these as known gaps, so the integrated deployment must add network controls rather than assume the scanner is a complete SSRF boundary.

### 8.5 Service communication

- Internal REST calls require service authentication (mTLS or signed service JWT).
- Security and AI services are not publicly routable.
- Timeouts, bounded retries and circuit breakers prevent cascading failure.
- Correlation IDs propagate across services.

### 8.6 Secrets management

- Database passwords, JWT signing keys, LLM API keys and object-storage credentials come from a secret manager or injected environment secrets.
- Secrets are never committed, logged, stored in scan reports or returned by APIs.
- Keys support rotation and least-privilege scopes.

### 8.7 Audit logging

- Append-only audit records for authentication, authorization, scan lifecycle, report download and administrative actions.
- Log redaction for tokens, passwords and provider keys.
- Retention and access policy for audit data.

### 8.8 Data protection

- Encryption in transit (TLS) and at rest (PostgreSQL and object storage).
- PII minimization and retention rules.
- Database least-privilege accounts per service.
- Encrypted backups and tested restore procedure.
- Raw target evidence treated as sensitive customer data.

### 8.9 AI-specific security

- Treat all tool/target content as untrusted.
- No tool execution or scope mutation from model output.
- Structured output validation and allowlisting.
- Separate AI content from verified technical evidence.
- Human review before any AI suggestion is treated as a confirmed vulnerability.
- Provider data-retention and cross-border handling reviewed before production.

---

## 9. Technology stack

| Layer | Technology | Basis |
| --- | --- | --- |
| Security Module | Python 3.11/3.14, FastAPI, Pydantic v2, asyncio subprocess runner | Verified local source |
| Security tools | Nmap, Naabu, Dig, Subfinder, Amass, httpx, WhatWeb, Katana, FFUF, Gobuster, Nuclei | Tool availability checked; integrations tested with mocks/fixtures |
| Web Frontend | React + TypeScript + Vite | Defined final-system design |
| Web Backend | Python 3.11 + FastAPI + Pydantic v2 + SQLAlchemy 2.0 + Alembic | Defined final-system design |
| Database | PostgreSQL 16 | Defined final-system design |
| Authentication | OAuth2 password flow, JWT access/refresh, Argon2id, RBAC | Defined final-system design |
| AI Module | Python 3.11 + FastAPI + provider-independent LLM adapter | Defined final-system design |
| LLM providers | OpenAI-compatible, Anthropic, local vLLM/Ollama adapters | Provider-independent design; no provider is mandatory |
| Object storage | S3-compatible (MinIO for local, S3/equivalent for deployment) | Defined final-system design |
| API style | REST/JSON over HTTPS; internal authenticated REST | Defined integration architecture |
| Deployment | Docker Compose for local integration; reverse proxy with TLS | Defined final-system design |
| Security tests | pytest + pytest-asyncio | Verified local suite (218 passed) |
| Web tests | Vitest/Playwright (defined) | Defined final-system test stack |

---

## 10. Scope boundaries and assumptions

1. The Web Platform, AI Module, PostgreSQL schema, authentication and object storage are **final-system architecture definitions**. Their source code was not available in this workspace.
2. The Security Module is the only source-verified module.
3. The database design is normalized and realistic, but it is a design to be implemented with Alembic migrations, not a reverse-engineered existing database.
4. The AI provider is intentionally not fixed. Any provider adapter must satisfy the same structured-output and safety contract.
5. Reports are stored as artifacts; the database stores metadata and relationships.
6. No email/notification provider is included in the core baseline. It can be added later without changing the security or data model.
7. The final diagrams model the complete intended product. The distinctions between verified source, defined design and reconstructed timeline are documented in the accompanying timeline and diagram README.
