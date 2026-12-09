"""WhatWeb adapter."""

from __future__ import annotations

from typing import ClassVar

from adapters.base import ScanContext, ToolAdapter
from config import WHATWEB_BIN, WHATWEB_TIMEOUT
from core.whatweb_scan import build_whatweb_command, _parse_whatweb_output
from utils.target_validation import InvalidTargetError, validate_web_target
from utils.tool_runner import ToolExecutionError, resolve_binary


class WhatWebAdapter(ToolAdapter):
    name: ClassVar[str] = "whatweb"
    category: ClassVar[str] = "web"
    binary_candidates: ClassVar[tuple[str, ...]] = (WHATWEB_BIN,)
    default_timeout: ClassVar[int] = WHATWEB_TIMEOUT
    version_args: ClassVar[tuple[str, ...]] = ("--version",)

    def validate_input(self, context: ScanContext) -> None:
        try:
            validate_web_target(context.target)
        except InvalidTargetError as exc:
            raise ToolExecutionError(
                self.name, str(exc), kind="invalid-input"
            ) from exc

    def build_command(self, context: ScanContext, bin_path: str) -> list[str]:
        return build_whatweb_command(bin_path, context.target)

    def parse(self, stdout: str):
        return _parse_whatweb_output(stdout)