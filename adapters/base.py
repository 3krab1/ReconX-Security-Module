"""
ReconX tool adapter layer.

Adapters give ReconX a uniform way to check availability, preview
commands (dry run), execute CLI tools safely through the shared runner,
and parse outputs into engine-specific results.

Adapters wrap the existing engine builders and parsers so command
construction cannot drift. The registry currently covers nmap, dig,
ffuf, naabu, whatweb, katana, and gobuster; new tools add one module and
one registry entry.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, ClassVar

from utils.target_validation import TargetSpec
from utils.tool_runner import (
    ToolExecutionError,
    ToolMissingError,
    ToolTimeoutError,
    resolve_binary,
    run_tool_record,
)

__all__ = [
    "AdapterNotFoundError",
    "ExecutionRecord",
    "ScanContext",
    "ToolAdapter",
    "ToolAvailability",
]


class AdapterNotFoundError(KeyError):
    def __init__(self, name: str):
        super().__init__(name)
        self.name = name


@dataclass
class ScanContext:
    """
    Everything one adapter execution needs.

    target is the raw caller input; spec is its validated TargetSpec.
    `extra` carries adapter-specific knobs (e.g. deep_scan, top_ports,
    DNS record type) without multiplying subclasses.
    """

    target: str
    spec: TargetSpec
    timeout: int | None = None
    dry_run: bool = False
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class ToolAvailability:
    adapter: str
    available: bool
    path: str | None = None
    version: str | None = None
    install_hint: str | None = None

    @property
    def ok(self) -> bool:
        return self.available


@dataclass
class ExecutionRecord:
    """
    Structured, sanitized slice of one execution — no secrets, argv only.

    These records feed Phase 6 reporting and give consumers a uniform
    view of what actually ran, when, and with which outcome.
    """

    tool: str
    argv: list[str]
    target: str
    dry_run: bool = False
    started_at: datetime | None = None
    finished_at: datetime | None = None
    duration_seconds: float | None = None
    returncode: int | None = None
    timed_out: bool = False
    stdout: str = ""
    stdout_truncated: bool = False
    stderr_tail: str = ""
    error_kind: str | None = None
    error_message: str | None = None
    parsed: Any = None

    @property
    def ok(self) -> bool:
        return self.error_kind is None

    def as_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "argv": list(self.argv),
            "target": self.target,
            "dry_run": self.dry_run,
            "started_at": (
                self.started_at.isoformat() if self.started_at else None
            ),
            "finished_at": (
                self.finished_at.isoformat() if self.finished_at else None
            ),
            "duration_seconds": self.duration_seconds,
            "returncode": self.returncode,
            "timed_out": self.timed_out,
            "stdout_truncated": self.stdout_truncated,
            "stderr_tail": self.stderr_tail,
            "error_kind": self.error_kind,
            "error_message": self.error_message,
            "parsed": self.parsed,
        }


class ToolAdapter(ABC):
    """
    Minimal contract each tool adapter implements.

    ClassVars describe the tool; methods describe the lifecycle:
    resolve_binary -> is_available -> validate_input -> build_command
    -> run (which parses via `parse`).
    """

    name: ClassVar[str]
    category: ClassVar[str]  # dns | subdomain | ports | web | content | ...
    binary_candidates: ClassVar[tuple[str, ...]] = ()
    default_timeout: ClassVar[int] = 300
    version_args: ClassVar[tuple[str, ...]] = ("--version",)
    version_pattern: ClassVar[str] = r"\d+\.\d+(?:\.\d+)?(?:[-.][\w./]+)*"

    # -- resolution -----------------------------------------------------

    def resolve_binary(self) -> str:
        """Resolve the binary or raise ToolMissingError with a hint."""
        return resolve_binary(*self.binary_candidates, tool_name=self.name)

    async def is_available(self) -> ToolAvailability:
        """Resolve the binary and probe its version (best effort)."""
        try:
            path = self.resolve_binary()
        except ToolMissingError as exc:
            return ToolAvailability(
                adapter=self.name,
                available=False,
                install_hint=str(exc),
            )

        version: str | None = None
        try:
            outcome = await run_tool_record(
                [path, *self.version_args],
                timeout=15,
                tool_name=self.name,
            )
            if outcome.error is None:
                version = self._extract_version(
                    outcome.stdout + "\n" + outcome.stderr_tail
                )
        except ToolExecutionError:
            version = None  # availability stays true: binary resolves

        return ToolAvailability(
            adapter=self.name,
            available=True,
            path=path,
            version=version,
        )

    def _extract_version(self, text: str) -> str | None:
        match = re.search(self.version_pattern, text)
        return match.group(0) if match else None

    # -- lifecycle ------------------------------------------------------

    def validate_input(self, context: ScanContext) -> None:
        """Subclass hook: raise ToolExecutionError(kind='invalid-input')."""

    @abstractmethod
    def build_command(
        self, context: ScanContext, bin_path: str
    ) -> list[str]:
        """Pure command construction from an already-validated target."""

    def parse(self, stdout: str) -> Any:
        """Subclass hook: convert stdout into engine-specific results."""
        return None

    async def run(self, context: ScanContext) -> ExecutionRecord:
        """
        Execute (or preview) the adapter for one ScanContext.

        Never raises for tool-level failures: the ExecutionRecord
        carries a classified error (missing / invalid-input / timeout /
        execution / parse).
        """
        record = ExecutionRecord(
            tool=self.name,
            argv=[],
            target=context.target,
            dry_run=context.dry_run,
            started_at=datetime.now(timezone.utc),
        )

        try:
            self.validate_input(context)
        except ToolExecutionError as exc:
            record.error_kind = exc.kind
            record.error_message = exc.message
            record.finished_at = datetime.now(timezone.utc)
            return record

        try:
            bin_path = self.resolve_binary()
        except ToolMissingError as exc:
            record.error_kind = exc.kind
            record.error_message = exc.message
            record.finished_at = datetime.now(timezone.utc)
            return record

        try:
            record.argv = self.build_command(context, bin_path)
        except ToolExecutionError as exc:
            record.error_kind = exc.kind
            record.error_message = exc.message
            record.finished_at = datetime.now(timezone.utc)
            return record
        except Exception as exc:
            # A builder bug (missing wordlist, bad config value, etc.)
            # must become a classified record, not an unhandled raise.
            record.error_kind = "execution"
            record.error_message = str(exc)
            record.finished_at = datetime.now(timezone.utc)
            return record

        if context.dry_run:
            record.finished_at = datetime.now(timezone.utc)
            return record

        outcome = await run_tool_record(
            record.argv,
            timeout=context.timeout or self.default_timeout,
            tool_name=self.name,
        )

        record.duration_seconds = outcome.duration_seconds
        record.returncode = outcome.returncode
        record.timed_out = outcome.timed_out
        record.stdout = outcome.stdout
        record.stdout_truncated = outcome.truncated
        record.stderr_tail = outcome.stderr_tail

        if outcome.error is not None:
            record.error_kind = outcome.error.kind
            record.error_message = outcome.error.message
            record.finished_at = datetime.now(timezone.utc)
            return record

        try:
            record.parsed = self.parse(outcome.stdout)
        except Exception as exc:  # parser bugs must not crash the run
            record.error_kind = "parse"
            record.error_message = str(exc)

        record.finished_at = datetime.now(timezone.utc)
        return record
