"""Katana adapter."""

from __future__ import annotations

from typing import ClassVar

from adapters.base import ScanContext, ToolAdapter
from config import KATANA_BIN, KATANA_TIMEOUT
from core.katana_scan import build_katana_command, _parse_katana_output
from utils.target_validation import InvalidTargetError, validate_web_target
from utils.tool_runner import ToolExecutionError, resolve_binary


class KatanaAdapter(ToolAdapter):
    name: ClassVar[str] = "katana"
    category: ClassVar[str] = "content"
    binary_candidates: ClassVar[tuple[str, ...]] = (KATANA_BIN,)
    default_timeout: ClassVar[int] = KATANA_TIMEOUT
    version_args: ClassVar[tuple[str, ...]] = ("-version",)

    def validate_input(self, context: ScanContext) -> None:
        try:
            validate_web_target(context.target)
        except InvalidTargetError as exc:
            raise ToolExecutionError(
                self.name, str(exc), kind="invalid-input"
            ) from exc

    def build_command(self, context: ScanContext, bin_path: str) -> list[str]:
        depth = int(context.extra.get("depth", 2))
        return build_katana_command(bin_path, context.target, depth)

    def parse(self, stdout: str):
        return _parse_katana_output(stdout)