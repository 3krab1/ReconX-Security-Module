"""
Logging setup for the security module.

- setup_logging(): root logging config — human-readable console output
  plus a rotating file `logs/reconx.log` with full timestamps/module
  names so every run leaves a trace.
- setup_audit_logger(): a dedicated logger that writes one plain line
  per authorization decision (allowed or refused) to `logs/audit.log`.
  Format:
    <iso-timestamp> decision=ALLOWED|REFUSED source=<...> target=<...> scan_id=<...> detail=<...>
"""

from __future__ import annotations

import logging
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path

__all__ = ["setup_logging", "setup_audit_logger", "get_audit_logger"]

_LOG_FORMAT = "%(asctime)s %(levelname)-7s %(name)s: %(message)s"
_DATE_FORMAT = "%Y-%m-%d %H:%M:%S"

_configured = False
_audit_configured = False
_audit_logs_dir: Path | None = None

AUDIT_LOGGER_NAME = "reconx.audit"


def setup_logging(
    logs_dir: Path,
    level: int = logging.INFO,
    quiet_console: bool = False,
) -> None:
    """
    Configure root logging once. Safe to call repeatedly.

    logs_dir: directory that receives reconx.log (created if needed).
    level: console verbosity for the root logger.
    quiet_console: suppress console output (only the log file).
    """
    global _configured
    if _configured:
        return

    logs_dir = Path(logs_dir)
    logs_dir.mkdir(parents=True, exist_ok=True)

    root = logging.getLogger()
    root.setLevel(logging.DEBUG)

    console = logging.StreamHandler(stream=sys.stderr)
    console.setLevel(level)
    console.setFormatter(logging.Formatter(_LOG_FORMAT, _DATE_FORMAT))
    if quiet_console:
        console.addFilter(lambda record: False)
    root.addHandler(console)

    try:
        file_handler = RotatingFileHandler(
            logs_dir / "reconx.log",
            maxBytes=5 * 1024 * 1024,
            backupCount=3,
            encoding="utf-8",
        )
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(
            logging.Formatter(_LOG_FORMAT, _DATE_FORMAT)
        )
        root.addHandler(file_handler)
    except OSError as exc:
        root.warning("Could not open log file: %s", exc)

    _configured = True


def setup_audit_logger(logs_dir: Path) -> logging.Logger:
    """
    Configure the audit logger and return it.

    Writes plain, grep-friendly lines to logs/audit.log. If the logger
    is already bound to a different directory (e.g. tests injecting a
    temp dir), the handler is re-pointed to the requested directory.
    """
    global _audit_configured, _audit_logs_dir

    logs_dir = Path(logs_dir)
    logs_dir.mkdir(parents=True, exist_ok=True)

    audit = logging.getLogger(AUDIT_LOGGER_NAME)
    audit.setLevel(logging.INFO)
    audit.propagate = False

    if not _audit_configured or _audit_logs_dir != logs_dir:
        # Remove previous file handlers, then bind to the target dir.
        for handler in list(audit.handlers):
            handler.close()
            audit.removeHandler(handler)

        handler = RotatingFileHandler(
            logs_dir / "audit.log",
            maxBytes=10 * 1024 * 1024,
            backupCount=5,
            encoding="utf-8",
        )
        handler.setFormatter(
            logging.Formatter("%(asctime)s %(message)s", _DATE_FORMAT)
        )
        audit.addHandler(handler)

        _audit_configured = True
        _audit_logs_dir = logs_dir

    return audit


def get_audit_logger(logs_dir: Path) -> logging.Logger:
    """Get the audit logger, configuring it on first use."""
    return setup_audit_logger(logs_dir)
