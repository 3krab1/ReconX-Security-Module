"""Naabu adapter."""

from __future__ import annotations

from typing import ClassVar

from adapters.base import ScanContext, ToolAdapter
from config import NAABU_BIN, NAABU_TIMEOUT
from core.naabu_scan import build_naabu_command, _parse_naabu_output
from utils.tool_runner import resolve_binary


class NaabuAdapter(ToolAdapter):
    name: ClassVar[str] = "naabu"
    category: ClassVar[str] = "ports"
    binary_candidates: ClassVar[tuple[str, ...]] = (NAABU_BIN,)
    default_timeout: ClassVar[int] = NAABU_TIMEOUT
    version_args: ClassVar[tuple[str, ...]] = ("--version",)

    def build_command(self, context: ScanContext, bin_path: str) -> list[str]:
        ports = context.extra.get("ports")
        return build_naabu_command(
            naabu_bin=bin_path,
            host=context.spec.host,
            ports=ports,
        )

    def parse(self, stdout: str):
        return _parse_naabu_output(stdout)