"""
Generic async wrapper for running CLI security tools safely:
  - resolves binaries (PATH / explicit path / RECONX_*_BIN env override)
  - always enforces a timeout (timeouts must be finite)
  - kills the whole process group on timeout / cancellation
  - caps captured output so a chatty tool cannot exhaust memory
  - wraps subprocess errors in ToolExecutionError
"""

from __future__ import annotations

import asyncio
import logging
import os
import shutil
import signal
from dataclasses import dataclass
from time import monotonic

logger = logging.getLogger("security_module.tool_runner")

# Hard cap on captured stdout per process. Tools like httpx with tens of
# thousands of lines stay well under this; truncation is flagged to the
# caller instead of silently discarded.
MAX_OUTPUT_BYTES = 8 * 1024 * 1024


class ToolExecutionError(Exception):
    """Base class: a tool could not be run or failed."""

    def __init__(self, tool: str, message: str, *, kind: str = "execution"):
        self.tool = tool
        self.kind = kind  # missing | timeout | execution | parse | invalid-input
        self.message = message
        super().__init__(f"[{tool}] {message}")


class ToolMissingError(ToolExecutionError):
    def __init__(self, tool: str, message: str):
        super().__init__(tool, message, kind="missing")


class ToolTimeoutError(ToolExecutionError):
    def __init__(self, tool: str, message: str):
        super().__init__(tool, message, kind="timeout")


def resolve_binary(*candidates: str, tool_name: str) -> str:
    """
    Resolve the first usable binary from candidates.

    A candidate containing a path separator (or starting with ~) is
    checked directly on disk (and executability); a bare name is looked
    up on PATH. Returns an absolute path. Raises ToolMissingError (a
    ToolExecutionError subclass) when nothing resolves, with an install
    hint.
    """
    tried: list[str] = []

    home = os.path.expanduser("~")

    for candidate in candidates:
        if not candidate:
            continue

        expanded = candidate
        if expanded.startswith("~") and home:
            expanded = os.path.join(
                home, expanded[2:] if expanded.startswith("~/") else expanded.lstrip("~")
            ) or candidate

        is_path = os.sep in expanded or "/" in expanded

        if is_path:
            tried.append(expanded)
            if os.path.isfile(expanded) and os.access(expanded, os.X_OK):
                return os.path.abspath(expanded)
        else:
            tried.append(f"PATH:{expanded}")
            found = shutil.which(expanded)
            if found:
                return found

    raise ToolMissingError(
        tool_name,
        "binary not found (tried: "
        + ", ".join(tried)
        + ") — install it with apt/go, or set the RECONX_"
        + tool_name.upper()
        + "_BIN environment variable",
    )


async def _terminate_process_group(proc: asyncio.subprocess.Process) -> None:
    """Kill the process group so children cannot survive their parent."""
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        try:
            proc.kill()
        except ProcessLookupError:
            pass
    await proc.wait()


@dataclass
class ProcessOutcome:
    """
    Everything an adapter (or test) needs to know about one execution.

    error is set when the tool could not run or objectively failed
    (missing binary, invalid input, timeout, non-zero exit with no
    output). A non-zero exit WITH output is tolerated — many security
    tools exit non-zero even when they produced useful results.
    """

    stdout: str = ""
    stderr_tail: str = ""
    truncated: bool = False
    timed_out: bool = False
    returncode: int | None = None
    duration_seconds: float | None = None
    error: ToolExecutionError | None = None


async def run_tool_record(
    cmd: list[str],
    timeout: int,
    tool_name: str,
    stdin_data: str | None = None,
    *,
    max_output_bytes: int = MAX_OUTPUT_BYTES,
) -> ProcessOutcome:
    """
    Run a CLI tool asynchronously and return a full ProcessOutcome.

    Unlike run_tool, this never raises for missing binaries, timeouts,
    or non-zero exits — the outcome carries the classified error.
    Callers that want the old raise-on-failure contract use run_tool.
    """
    started = monotonic()

    def elapsed():
        return round(monotonic() - started, 3)

    if timeout <= 0:
        return ProcessOutcome(
            duration_seconds=0.0,
            error=ToolExecutionError(
                tool_name,
                f"invalid configuration: timeout must be positive, "
                f"got {timeout}",
                kind="invalid-input",
            ),
        )

    if not cmd:
        return ProcessOutcome(
            duration_seconds=0.0,
            error=ToolExecutionError(
                tool_name,
                "invalid configuration: empty command",
                kind="invalid-input",
            ),
        )

    logger.info("Running %s: %s", tool_name, " ".join(cmd))

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            # Never inherit the parent's stdin. Tools that read stdin
            # receive explicit input below; everything else gets EOF
            # instead of blocking on a terminal.
            stdin=(
                asyncio.subprocess.PIPE
                if stdin_data is not None
                else asyncio.subprocess.DEVNULL
            ),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,  # own process group for clean kills
        )
    except FileNotFoundError:
        return ProcessOutcome(
            duration_seconds=elapsed(),
            error=ToolMissingError(
                tool_name,
                "binary not found — check it's installed and on PATH "
                "(or set the RECONX_" + tool_name.upper() + "_BIN env var)",
            ),
        )
    except PermissionError:
        return ProcessOutcome(
            duration_seconds=elapsed(),
            error=ToolExecutionError(
                tool_name,
                f"binary exists but is not executable: {cmd[0]}",
            ),
        )

    input_bytes = (
        stdin_data.encode()
        if stdin_data is not None
        else None
    )

    async def _read_capped(stream, limit: int) -> tuple[bytes, bool]:
        """Read a pipe incrementally, keeping at most `limit` bytes.

        The rest is drained rather than left unread: a child that keeps
        writing must not block forever because its parent stopped
        reading.
        """
        chunks: list[bytes] = []
        total = 0
        truncated = False
        if stream is None:
            return b"", False
        while True:
            try:
                chunk = await stream.read(65536)
            except asyncio.CancelledError:
                raise
            except Exception:
                break
            if not chunk:
                break
            remaining = max(0, limit - total)
            if remaining:
                take = chunk[:remaining]
                chunks.append(take)
                total += len(take)
                if len(take) < len(chunk):
                    truncated = True
            else:
                truncated = True
        return b"".join(chunks), truncated

    async def _feed_stdin() -> None:
        try:
            if input_bytes and proc.stdin is not None:
                proc.stdin.write(input_bytes)
                await proc.stdin.drain()
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            if proc.stdin is not None:
                try:
                    proc.stdin.close()
                except Exception:
                    pass

    stdout_task = asyncio.create_task(
        _read_capped(proc.stdout, max_output_bytes)
    )
    stderr_task = asyncio.create_task(
        _read_capped(proc.stderr, 64 * 1024)
    )
    wait_task = asyncio.create_task(proc.wait())
    feed_task = (
        asyncio.create_task(_feed_stdin())
        if stdin_data is not None
        else None
    )
    tasks = [stdout_task, stderr_task, wait_task]
    if feed_task is not None:
        tasks.append(feed_task)

    try:
        await asyncio.wait_for(asyncio.gather(*tasks), timeout=timeout)
    except asyncio.TimeoutError:
        for task in tasks:
            task.cancel()
        await _terminate_process_group(proc)
        return ProcessOutcome(
            duration_seconds=elapsed(),
            timed_out=True,
            error=ToolTimeoutError(
                tool_name,
                f"timed out after {timeout}s (process group killed)",
            ),
        )
    except asyncio.CancelledError:
        for task in tasks:
            task.cancel()
        # The whole scan was cancelled: kill children before unwinding.
        await _terminate_process_group(proc)
        logger.info("%s cancelled; process group killed", tool_name)
        raise

    stdout, truncated = stdout_task.result()
    stderr, _stderr_truncated = stderr_task.result()
    returncode = wait_task.result()
    stderr_text = stderr.decode(errors="ignore") if stderr else ""
    text = stdout.decode(errors="ignore") if stdout else ""

    error: ToolExecutionError | None = None

    if returncode != 0:
        if not text:
            error = ToolExecutionError(
                tool_name,
                f"exited with code {returncode}: "
                f"{stderr_text[-400:].strip() or 'no stderr output'}",
            )
        else:
            logger.warning(
                "%s exited with %s but produced output; stderr: %s",
                tool_name,
                returncode,
                stderr_text[:500],
            )

    if truncated:
        logger.warning(
            "%s stdout capped at %d bytes (was larger)",
            tool_name,
            max_output_bytes,
        )

    return ProcessOutcome(
        stdout=text,
        stderr_tail=stderr_text[-400:],
        truncated=truncated,
        returncode=returncode,
        duration_seconds=elapsed(),
        error=error,
    )


async def run_tool(
    cmd: list[str],
    timeout: int,
    tool_name: str,
    stdin_data: str | None = None,
    *,
    max_output_bytes: int = MAX_OUTPUT_BYTES,
) -> str:
    """
    Run a CLI tool asynchronously and return stdout as text.

    - Raises ToolExecutionError unless timeout > 0 (a missing timeout
      must never lead to an unbounded process).
    - Kills the entire process group on timeout AND on task
      cancellation, then re-raises the cancellation.
    - Caps captured stdout at max_output_bytes; truncation keeps the
      first chunk and logs loudly.
    - If the tool exits non-zero with empty stdout, that is treated as
      a failure (protects against running the wrong binary).
    """
    outcome = await run_tool_record(
        cmd,
        timeout,
        tool_name,
        stdin_data=stdin_data,
        max_output_bytes=max_output_bytes,
    )

    if outcome.error is not None:
        raise outcome.error

    return outcome.stdout
