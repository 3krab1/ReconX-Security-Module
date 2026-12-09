"""
FastAPI app: POST /scan starts a background scan, GET /scan/{id} reads
the in-memory result.

Security-relevant behavior here:
  - targets are shape-validated (utils/target_validation.py) and then
    run through the scope guard; the API cannot prompt interactively,
    so authorization needs either a configured scope file or
    allow_any_target: true in config.yaml
  - every authorization decision is audited (logs/audit.log)
  - the in-memory scan registry is bounded (oldest entries evicted)
"""

import uuid
from datetime import datetime, timezone

from fastapi import FastAPI, BackgroundTasks, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from schemas import ScanReport, ScanType, ScanStatus, ScanMode
from core.orchestrator import run_scan, validate_target, InvalidTargetError
from core.rate_limiter import check_rate_limit, RateLimitExceededError
from core.scope_guard import authorize_target_and_log
import utils.app_config as app_config
from utils.target_validation import TargetSpec

# Request-rate limits (in-process; behind >1 worker swap for Redis).
IP_MAX_REQUESTS = 10
IP_WINDOW_SECONDS = 300
ACTIVE_SCAN_MAX_REQUESTS = 1
ACTIVE_SCAN_WINDOW_SECONDS = 3600

# Keep the in-memory scan registry bounded.
MAX_SCANS_IN_MEMORY = 100


def _safe_app_config() -> dict:
    """Load app config; on a broken config.yaml fall back to defaults
    but log loudly (the API must not crash into a 500 on startup)."""
    try:
        return app_config.load_app_config()
    except ValueError as exc:
        import logging
        logging.getLogger(__name__).error(
            "config.yaml invalid, using defaults: %s", exc
        )
        return {
            "allow_any_target": False,
            "deny_private_targets": False,
            "scope_file": "",
            "cors_origins": [],
            "log_level": "INFO",
        }


app = FastAPI(title="Security Recon Module")

_APP_CONFIG = _safe_app_config()

# Non-interactive paths (API) cannot prompt; without a scope file the
# config setting is the only way to authorize arbitrary targets.
ALLOW_ANY_TARGET = bool(_APP_CONFIG.get("allow_any_target", False))
DENY_PRIVATE_TARGETS = bool(
    _APP_CONFIG.get("deny_private_targets", False)
)
DEFAULT_SCOPE_FILE = str(_APP_CONFIG.get("scope_file") or "") or None
CORS_ORIGINS: list[str] = list(_APP_CONFIG.get("cors_origins", []))

if CORS_ORIGINS:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=CORS_ORIGINS,
        allow_methods=["*"],
        allow_headers=["*"],
    )

_SCANS: dict[str, ScanReport] = {}


@app.get("/health")
async def health():
    """Liveness probe used by Docker/compose and uptime checks."""
    return {
        "status": "ok",
        "service": "reconx-security-module",
        "scans_in_memory": len(_SCANS),
    }


class ScanRequest(BaseModel):
    target: str
    scan_type: ScanType = ScanType.FULL
    mode: ScanMode = ScanMode.PASSIVE
    network_deep_scan: bool = False
    deadline_seconds: int | None = Field(default=None, ge=10, le=7200)


def _remember_scan(scan_id: str, report: ScanReport) -> None:
    """Store a scan, evicting the oldest entry when bounded."""
    if len(_SCANS) >= MAX_SCANS_IN_MEMORY and scan_id not in _SCANS:
        oldest = next(iter(_SCANS))
        _SCANS.pop(oldest)
    _SCANS[scan_id] = report


@app.post("/scan")
async def start_scan(
    req: ScanRequest,
    background_tasks: BackgroundTasks,
    request: Request,
):
    try:
        spec: TargetSpec = validate_target(req.target)
    except InvalidTargetError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    client_ip = request.client.host if request.client else "unknown"
    mode = req.mode

    try:
        check_rate_limit(
            f"ip:{client_ip}",
            IP_MAX_REQUESTS,
            IP_WINDOW_SECONDS,
        )
    except RateLimitExceededError as exc:
        raise HTTPException(
            status_code=429,
            detail=str(exc),
            headers={"Retry-After": str(int(exc.retry_after))},
        )

    if mode == ScanMode.ACTIVE:
        try:
            check_rate_limit(
                f"active-target:{spec.display or spec.host}",
                ACTIVE_SCAN_MAX_REQUESTS,
                ACTIVE_SCAN_WINDOW_SECONDS,
            )
        except RateLimitExceededError as exc:
            raise HTTPException(
                status_code=429,
                detail=str(exc),
                headers={"Retry-After": str(int(exc.retry_after))},
            )

    # Scope guard: the API cannot prompt, so a refusal here is final.
    # Every decision (allowed or refused) is audited.
    scan_id = str(uuid.uuid4())

    decision = authorize_target_and_log(
        spec,
        scope_file=DEFAULT_SCOPE_FILE,
        i_am_authorized=False,
        allow_any_target=ALLOW_ANY_TARGET,
        deny_private_targets=DENY_PRIVATE_TARGETS,
        interactive=False,
        scan_id=scan_id,
    )
    if not decision.allowed:
        raise HTTPException(status_code=403, detail=decision.reason)

    _remember_scan(
        scan_id,
        ScanReport(
            scan_id=scan_id,
            target=spec.display or spec.raw,
            target_type=spec.kind,
            authorization_source=decision.source,
            scan_type=req.scan_type,
            mode=mode,
            status=ScanStatus.PENDING,
            started_at=datetime.now(timezone.utc),
            network_deep_scan=req.network_deep_scan,
        ),
    )

    async def _task():
        try:
            _remember_scan(
                scan_id,
                await run_scan(
                    spec.display or spec.raw,
                    req.scan_type,
                    scan_id=scan_id,
                    mode_override=mode,
                    network_deep_scan=req.network_deep_scan,
                    deadline_seconds=req.deadline_seconds,
                    scope_file=DEFAULT_SCOPE_FILE,
                    allow_any_target=ALLOW_ANY_TARGET,
                    interactive=False,
                ),
            )
        except Exception as exc:  # keep the record queryable on failure
            report = _SCANS.get(scan_id)
            if report is not None:
                report.status = ScanStatus.FAILED
                report.errors.append(f"Background task error: {exc}")
                report.finished_at = datetime.now(timezone.utc)

    background_tasks.add_task(_task)

    return {
        "scan_id": scan_id,
        "status": "started",
        "mode": mode,
    }


@app.get("/scan/{scan_id}", response_model=ScanReport)
async def get_scan(scan_id: str):
    report = _SCANS.get(scan_id)

    if report is None:
        raise HTTPException(status_code=404, detail="scan not found")

    return report
