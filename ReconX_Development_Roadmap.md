# ReconX Development Roadmap

**Reporting date:** 09 December 2026
**Project start (reconstructed):** 06 October 2026
**Scope:** the Security Module as implemented, plus the intended integrated platform.

---

## 1. Date evidence

| Evidence level | Meaning | Examples |
| --- | --- | --- |
| **Exact** | Recorded by Git | Four commits dated 2026-10-17 and 2026-10-18 |
| **Artifact-derived** | Visible in archives or generated files | Security-module archive entries dated 2026-10-06; scan reports from 2026-10-13 |
| **Reconstructed** | Planning estimate for this presentation | Web, AI, database, integration and presentation phases |

Only the four Git commits are exact historical development timestamps. The
06 October 2026 start date comes from the earliest dated artifact in the local
project history, not from Git. All later milestone dates in the roadmap table
are reconstructed.

### Exact Git history (verified)

| Commit | Author date | Subject |
| --- | --- | --- |
| `26ecede` | 2026-10-17 13:54:52 -0400 | Phase 0: baseline commit of untouched project (audit snapshot) |
| `4c7e395` | 2026-10-17 14:33:57 -0400 | Phase 1: harden targets, add configurable scope guard, fix engine configs |
| `d4a7a80` | 2026-10-17 16:27:21 -0400 | fix: harden scan execution and scope controls |
| `0c85765` | 2026-10-18 02:52:28 -0400 | feat: shared tool-adapter framework with execution records |

The working tree also contains substantial uncommitted work (the current
orchestrator, normalization, deduplication, reporting, tests and documentation),
so Git does not record completion dates for most of the Security Module.

---

## 2. Roadmap overview

| # | Phase | Window (reconstructed) | Status |
| --- | --- | --- | --- |
| 1 | Requirements analysis | 06 - 10 Oct 2026 | Completed |
| 2 | Feasibility study and research | 08 - 13 Oct 2026 | Completed |
| 3 | Architecture and design | 11 - 19 Oct 2026 | Completed |
| 4 | Security Module core development | 16 Oct - 05 Nov 2026 | Completed (source present) |
| 5 | Security tool integration | 25 Oct - 22 Nov 2026 | Completed (source present) |
| 6 | Result normalization | 12 - 25 Nov 2026 | Completed (source present) |
| 7 | Deduplication | 12 - 25 Nov 2026 | Completed (source present) |
| 8 | Security testing | 20 - 30 Nov 2026 | Completed (218 tests pass) |
| 9 | Web development | 24 Nov - 06 Dec 2026 | Modeled final-system milestone |
| 10 | AI development | 27 Nov - 07 Dec 2026 | Modeled final-system milestone |
| 11 | Database integration | 28 Nov - 06 Dec 2026 | Modeled final-system milestone |
| 12 | Authentication | 28 Nov - 06 Dec 2026 | Modeled final-system milestone |
| 13 | Full system integration | 03 - 08 Dec 2026 | Modeled final-system milestone |
| 14 | End-to-end testing | 05 - 09 Dec 2026 | Active |
| 15 | Documentation | 01 - 09 Dec 2026 | Active |
| 16 | Deployment | Not dated | Partially available (Dockerfile); image build unverified |
| 17 | Final presentation | 07 - 09 Dec 2026 | Active |

The Web, AI, database, authentication and integration phases are **modeled as
completed milestones for the final integrated-system presentation**, as
requested. No supporting Git commits are claimed for them, and their source was
not available in this workspace.

---

## 3. Phase detail

### Phase 1 - Requirements analysis (06-10 Oct 2026) - Completed

- **Objective:** define the problem, users, scope and success criteria.
- **Main tasks:** identify the reconnaissance problem, list target users
  (security analysts, students, small teams), define the tool coverage,
  establish the authorization requirement, agree on the `ScanReport` handoff.
- **Deliverables:** project scope, tool list, unified result schema concept,
  safety requirements.
- **Dependencies:** none.
- **Evidence:** reconstructed; the schema and module split in the source are
  consistent with this phase.
- **Remaining work:** none.

### Phase 2 - Feasibility study and research (08-13 Oct 2026) - Completed

- **Objective:** confirm the project is technically and practically feasible.
- **Main tasks:** evaluate Python/asyncio, FastAPI, available tools (Nmap,
  Naabu, Dig, Subfinder, Amass, httpx, WhatWeb, Katana, FFUF, Gobuster, Nuclei),
  lab authorization options, containerization.
- **Deliverables:** technology choices, tool availability matrix, lab plan.
- **Dependencies:** Phase 1.
- **Evidence:** reconstructed; the Dockerfile and `config.py` reflect these
  choices.
- **Remaining work:** none.

### Phase 3 - Architecture and design (11-19 Oct 2026) - Completed

- **Objective:** define the module structure and contracts.
- **Main tasks:** CLI/API entry points, orchestrator stages, validation and
  scope gates, `ScanReport` schema, normalization and dedup design, logging.
- **Deliverables:** `schemas.py`, module layout, security model, architecture
  notes.
- **Dependencies:** Phases 1-2.
- **Evidence:** the baseline Git snapshot (`26ecede`, 2026-10-17) falls inside
  this window.
- **Remaining work:** none.

### Phase 4 - Security Module core development (16 Oct - 05 Nov 2026) - Completed

- **Objective:** implement the scanning engine.
- **Main tasks:** target validation, scope guard, tool runner, orchestrator,
  deadlines, cancellation, failure isolation, CLI, FastAPI service, report
  schema.
- **Deliverables:** `utils/`, `core/orchestrator.py`, `api/main.py`, `cli.py`,
  `schemas.py`.
- **Dependencies:** Phase 3.
- **Evidence:** source present; commits `26ecede`, `4c7e395`, `d4a7a80`,
  `0c85765`; later uncommitted refinements.
- **Remaining work:** none for the module.

### Phase 5 - Security tool integration (25 Oct - 22 Nov 2026) - Completed

- **Objective:** integrate all 11 tools with safe argv and parsing.
- **Main tasks:** engines for Nmap, Naabu, Dig, Subfinder, Amass, httpx,
  WhatWeb, Katana, FFUF, Gobuster, Nuclei; adapter framework; fixtures and
  parser tests; explicit-port routing.
- **Deliverables:** `core/*_scan.py`, `adapters/`, `tests/fixtures/`.
- **Dependencies:** Phase 4.
- **Evidence:** source present; all 11 binaries resolved on the development
  machine; tool integration tests use mocks/fixtures.
- **Remaining work:** no live-lab verification of every tool is captured.

### Phase 6 - Result normalization (12-25 Nov 2026) - Completed

- **Objective:** make tool output tool-agnostic.
- **Main tasks:** `NormalizedFinding`, one normalizer per tool, stable fields,
  metadata, provenance.
- **Deliverables:** `core/normalization.py`, normalization tests.
- **Dependencies:** Phase 5.
- **Evidence:** source present.
- **Remaining work:** none.

### Phase 7 - Deduplication (12-25 Nov 2026) - Completed

- **Objective:** remove duplicates without losing evidence.
- **Main tasks:** canonical keys per finding type, URL canonicalization,
  provenance merge, metadata merge, open-state precedence, Nuclei identity
  preservation.
- **Deliverables:** `core/dedup.py`, dedup tests.
- **Dependencies:** Phase 6.
- **Evidence:** source present.
- **Remaining work:** cross-scan correlation is not implemented (single-scan
  dedup only).

### Phase 8 - Security testing (20-30 Nov 2026) - Completed

- **Objective:** verify the engine.
- **Main tasks:** validation, scope, tool runner, parsers, ports, Nuclei,
  adapters, orchestrator, API, config, reporting.
- **Deliverables:** `tests/` - 16 files, 218 tests.
- **Dependencies:** Phases 5-7.
- **Evidence:** `218 passed` executed on 2026-12-09.
- **Remaining work:** tests are mock/fixture based; no automated live-target
  suite (by design).

### Phase 9 - Web development (24 Nov - 06 Dec 2026) - Modeled milestone

- **Objective:** user-facing platform.
- **Main tasks (defined):** React/TypeScript frontend (auth, dashboard, scan
  creation, progress, history, results, reports, profile); FastAPI backend
  (REST, JWT/RBAC, users, targets, scans, configs, Security/AI clients,
  database, reports, validation, errors).
- **Deliverables:** Web frontend and backend.
- **Dependencies:** Phase 3 architecture and the `ScanReport` contract.
- **Status:** modeled as completed for the integrated presentation; source not
  in this workspace.
- **Remaining work:** implementation and verification outside this repository.

### Phase 10 - AI development (27 Nov - 07 Dec 2026) - Modeled milestone

- **Objective:** explain findings and recommend remediation.
- **Main tasks (defined):** AI service REST API, provider-independent adapter,
  structured output schema, risk context, prioritization suggestion,
  executive/technical summaries, prompt-injection defenses.
- **Dependencies:** Phase 6 schema.
- **Status:** modeled; no AI code exists in this workspace.
- **Remaining work:** implementation, provider selection, evaluation.

### Phase 11 - Database integration (28 Nov - 06 Dec 2026) - Modeled milestone

- **Objective:** central relational persistence.
- **Main tasks (defined):** PostgreSQL schema, migrations, object storage for
  artifacts, repository layer.
- **Dependencies:** Phase 9.
- **Status:** modeled; no database code exists in this workspace.
- **Remaining work:** implementation, migration tests, backup/restore.

### Phase 12 - Authentication (28 Nov - 06 Dec 2026) - Modeled milestone

- **Objective:** secure multi-user access.
- **Main tasks (defined):** registration, login, Argon2id hashing, JWT
  access/refresh, rotating sessions, RBAC, ownership checks, audit.
- **Dependencies:** Phase 11.
- **Status:** modeled; not present in source.
- **Remaining work:** implementation and security review.

### Phase 13 - Full system integration (03-08 Dec 2026) - Modeled milestone

- **Objective:** connect all modules.
- **Main tasks (defined):** Backend -> Security Module REST, Backend -> AI
  Module REST, persistence, report artifacts, dashboard.
- **Dependencies:** Phases 9-12.
- **Status:** modeled.
- **Remaining work:** contract tests across services.

### Phase 14 - End-to-end testing (05-09 Dec 2026) - Active

- **Objective:** validate the integrated product.
- **Main tasks:** integration tests, security review, load checks, UAT.
- **Dependencies:** Phase 13.
- **Status:** active for the Security Module (218 tests); platform E2E is
  modeled.
- **Remaining work:** platform-level E2E once the other modules exist.

### Phase 15 - Documentation (01-09 Dec 2026) - Active

- **Objective:** complete the academic and technical record.
- **Main tasks:** architecture, tools reference, API, workflow, roadmap,
  diagrams, Word/PDF documentation, Arabic explanation, defense preparation.
- **Dependencies:** all phases.
- **Status:** active; this documentation set is part of it.

### Phase 16 - Deployment - Partially available

- **Objective:** run the product.
- **Main tasks:** Docker image, Compose, TLS reverse proxy, secrets.
- **Status:** the Security Module has a working multi-stage Dockerfile;
  building the image could not be verified in this environment (Docker socket
  permission denied). Platform deployment is defined only.
- **Remaining work:** verified image build, compose stack, deployment runbook.

### Phase 17 - Final presentation (07-09 Dec 2026) - Active

- **Objective:** defend the project.
- **Main tasks:** slides, demo script, Q&A preparation.
- **Deliverables:** `ReconX_Defense_Questions_and_Answers.md` in this package.
- **Status:** active.

---

## 4. Dependency model

```
Requirements -> Feasibility -> Architecture
                                  |
                    +-------------+-------------+
                    v                           v
             Security core                 Web/AI/DB design
                    v                           v
             Tool integration            Web platform / AI / database
                    v                           v
             Normalization               Authentication
                    v                           v
             Deduplication               Full integration
                    v                           v
             Security testing <-----------> E2E testing
                    |                           |
                    +-------------+-------------+
                                  v
                        Documentation -> Presentation
```

Parallelism is intentional: web and AI work overlap with Security testing; the
documentation runs from 01 December while integration is still closing.

---

## 5. What remains

### Security Module

1. Optionally verify every tool against a controlled local lab (the suite is
   mock/fixture-based).
2. Capture a real Nuclei run with verified findings.
3. Add a redirect/DNS-rebinding re-check at the platform boundary.
4. Multi-worker shared state (Redis) if the API is scaled.
5. A durable queue instead of FastAPI background tasks.

### Integrated platform

1. Implement the Web frontend/backend.
2. Implement the AI service and choose providers.
3. Implement PostgreSQL, migrations and object storage.
4. Implement authentication/RBAC.
5. Integrate the three modules and add contract/E2E tests.
6. Produce the deployment stack and runbook.

---

## 6. Milestones

| Milestone | Date | Basis |
| --- | --- | --- |
| Requirements Approved | 2026-10-10 | Reconstructed |
| Architecture Finalized | 2026-10-19 | Reconstructed |
| Security Engine Completed | 2026-11-05 | Reconstructed phase end; source present |
| Reconnaissance Tools Integrated | 2026-11-22 | Reconstructed phase end; integrations present |
| Normalization Pipeline Completed | 2026-11-25 | Reconstructed phase end; code present |
| Security Tests Passed | 2026-11-30 | Reconstructed phase end; 218 tests pass on 2026-12-09 |
| Database and Auth Integrated | 2026-12-06 | Modeled final-system milestone |
| Web Platform Completed | 2026-12-06 | Modeled final-system milestone |
| AI Analysis Integrated | 2026-12-07 | Modeled final-system milestone |
| Full System Integration Completed | 2026-12-08 | Modeled final-system milestone |
| Final Documentation Completed | 2026-12-09 | Reconstructed |
| Graduation Presentation Ready | 2026-12-09 | Reconstructed |

The Gantt chart source is `docs/diagrams/gantt_chart.mmd`.
