"""
ffuf adapter: single-target content discovery through the engine's
existing command builder and JSON parser.

ffuf writes its structured result to a file (via `-o`), so this adapter
overrides run() to manage a temporary output file. The validation and
gap-to-engine reuse (normalize/validate/build/parse) stays in the
endpoint_scan module so engine and adapter cannot drift.
"""

from __future__ import annotations

import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import ClassVar

import adapters.base as adapters_base  # the single execution seam
from adapters.base import ExecutionRecord, ScanContext, ToolAdapter
from config import FFUF_BIN, FFUF_TIMEOUT
from core.endpoint_scan import (
    FFUF_MAX_OUTPUT_BYTES,
    _build_ffuf_command,
    _is_valid_target,
    _normalize_target,
    _parse_ffuf_output,
)
from schemas import EndpointResult
from utils.tool_runner import ToolExecutionError, ToolMissingError


class FfufAdapter(ToolAdapter):
    name: ClassVar[str] = "ffuf"
    category: ClassVar[str] = "content"
    binary_candidates: ClassVar[tuple[str, ...]] = (FFUF_BIN,)
    default_timeout: ClassVar[int] = FFUF_TIMEOUT
    version_args: ClassVar[tuple[str, ...]] = ("-V",)

    def __init__(self, wordlist_path: str | None = None):
        # Resolved once (engine helper validates existence); adapters
        # stay pure otherwise. None defers resolution to the engine
        # helper at run time.
        self._wordlist_path = wordlist_path

    def validate_input(self, context: ScanContext) -> None:
        try:
            normalized = _normalize_target(context.target)
        except ValueError as exc:
            raise ToolExecutionError(
                self.name,
                f"invalid ffuf target {context.target!r}: {exc}",
                kind="invalid-input",
            ) from exc
        if not _is_valid_target(normalized):
            raise ToolExecutionError(
                self.name,
                f"ffuf needs an http(s) URL target without credentials, "
                f"got {context.target!r}",
                kind="invalid-input",
            )

    def build_command(
        self, context: ScanContext, bin_path: str, output_file: Path
    ) -> list[str]:
        """Pure build given an output file the caller owns."""
        return _build_ffuf_command(
            target=_normalize_target(context.target),
            wordlist=self._require_wordlist(),
            output_file=output_file,
            ffuf_bin=bin_path,
        )

    def _require_wordlist(self) -> str:
        from core.endpoint_scan import _resolve_wordlist

        wordlist = (
            Path(self._wordlist_path)
            if self._wordlist_path
            else _resolve_wordlist()
        )
        if wordlist is None:
            raise ToolExecutionError(
                self.name,
                "no web-content wordlist available — install SecLists or "
                "point wordlists.web_content in config.yaml at an "
                "existing file",
                kind="invalid-input",
            )
        return str(wordlist)

    async def run(self, context: ScanContext) -> ExecutionRecord:
        """
        File-based execution: build with a temp JSON sink, run once,
        parse the file, clean it up.
        """
        record = ExecutionRecord(
            tool=self.name,
            argv=[],
            target=context.target,
            dry_run=context.dry_run,
            started_at=datetime.now(timezone.utc),
        )

        def finish() -> ExecutionRecord:
            record.finished_at = datetime.now(timezone.utc)
            return record

        try:
            self.validate_input(context)
        except ToolExecutionError as exc:
            record.error_kind, record.error_message = exc.kind, exc.message
            return finish()

        try:
            bin_path = self.resolve_binary()
        except ToolMissingError as exc:
            record.error_kind, record.error_message = exc.kind, exc.message
            return finish()

        try:
            with tempfile.TemporaryDirectory(prefix="reconx-ffuf-") as tmp_dir:
                output_file = Path(tmp_dir) / "ffuf-results.json"
                record.argv = self.build_command(context, bin_path, output_file)

                if context.dry_run:
                    return finish()

                outcome = await adapters_base.run_tool_record(
                    record.argv,
                    timeout=context.timeout or self.default_timeout,
                    tool_name="ffuf",
                )
                self._absorb(record, outcome)

                if outcome.error is not None:
                    record.error_kind = outcome.error.kind
                    record.error_message = outcome.error.message
                    return finish()

                if not output_file.is_file():
                    record.error_kind = "parse"
                    record.error_message = (
                        f"ffuf produced no JSON file for {context.target}"
                    )
                    return finish()

                try:
                    size = output_file.stat().st_size
                except OSError as exc:
                    record.error_kind = "parse"
                    record.error_message = f"could not stat ffuf output: {exc}"
                    return finish()

                if size > FFUF_MAX_OUTPUT_BYTES:
                    record.error_kind = "parse"
                    record.error_message = (
                        f"ffuf output is {size} bytes, above the "
                        f"{FFUF_MAX_OUTPUT_BYTES}-byte safety cap"
                    )
                    return finish()

                try:
                    record.parsed = _parse_ffuf_output(
                        output_file.read_text(
                            encoding="utf-8", errors="ignore"
                        )
                    )
                except Exception as exc:
                    record.error_kind = "parse"
                    record.error_message = str(exc)
        except ToolExecutionError as exc:
            record.error_kind, record.error_message = exc.kind, exc.message

        return finish()

    @staticmethod
    def _absorb(record: ExecutionRecord, outcome) -> None:
        record.duration_seconds = outcome.duration_seconds
        record.returncode = outcome.returncode
        record.timed_out = outcome.timed_out
        record.stdout = outcome.stdout
        record.stdout_truncated = outcome.truncated
        record.stderr_tail = outcome.stderr_tail

    def parse(self, stdout: str) -> list[EndpointResult]:
        # stdout parsing is not the ffuf contract; file parse lives in run().
        return []
