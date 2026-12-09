"""Gobuster adapter."""

from __future__ import annotations

from pathlib import Path
from typing import ClassVar

from adapters.base import ScanContext, ToolAdapter
from config import GOBUSTER_BIN, GOBUSTER_TIMEOUT
from core.gobuster_scan import (
    _normalize_url,
    _parse_gobuster_output,
    _resolve_wordlist,
    build_gobuster_command,
)
from utils.target_validation import InvalidTargetError, validate_web_target
from utils.tool_runner import ToolExecutionError, resolve_binary


class GobusterAdapter(ToolAdapter):
    name: ClassVar[str] = "gobuster"
    category: ClassVar[str] = "content"
    binary_candidates: ClassVar[tuple[str, ...]] = (GOBUSTER_BIN,)
    default_timeout: ClassVar[int] = GOBUSTER_TIMEOUT
    version_args: ClassVar[tuple[str, ...]] = ("version",)

    def __init__(self, wordlist_path: str | None = None):
        self._wordlist_path = wordlist_path
        self._last_target = ""

    def _require_wordlist(self) -> str:
        from pathlib import Path as _P

        wordlist = (
            _P(self._wordlist_path)
            if self._wordlist_path
            else _resolve_wordlist()
        )
        if wordlist is None or not wordlist.is_file():
            raise ToolExecutionError(
                self.name,
                "no web-content wordlist available — install SecLists or "
                "point wordlists.web_content in config.yaml at an "
                "existing file",
                kind="invalid-input",
            )
        return str(wordlist)

    def validate_input(self, context: ScanContext) -> None:
        try:
            validate_web_target(context.target)
        except InvalidTargetError as exc:
            raise ToolExecutionError(
                self.name, str(exc), kind="invalid-input"
            ) from exc

    def build_command(self, context: ScanContext, bin_path: str) -> list[str]:
        self._last_target = context.target
        wordlist = self._require_wordlist()
        return build_gobuster_command(bin_path, context.target, wordlist)

    def parse(self, stdout: str):
        return _parse_gobuster_output(stdout, _normalize_url(self._last_target))

    async def run(self, context: ScanContext):
        self._last_target = context.target
        return await super().run(context)