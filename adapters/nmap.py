"""Nmap adapter: delegates to the engine's command builder and parser."""

from __future__ import annotations

from typing import ClassVar

from adapters.base import ExecutionRecord, ScanContext, ToolAdapter
from config import NMAP_BIN, NMAP_TIMEOUT, MAX_PORTS_FULL_SCAN
from core.network_scan import build_nmap_command, _parse_nmap_xml
from utils.tool_runner import resolve_binary


class NmapAdapter(ToolAdapter):
    name: ClassVar[str] = "nmap"
    category: ClassVar[str] = "ports"
    binary_candidates: ClassVar[tuple[str, ...]] = (NMAP_BIN,)
    default_timeout: ClassVar[int] = NMAP_TIMEOUT
    version_args: ClassVar[tuple[str, ...]] = ("--version",)

    def build_command(
        self, context: ScanContext, bin_path: str
    ) -> list[str]:
        return build_nmap_command(
            nmap_bin=bin_path,
            host=context.spec.host,
            top_ports=int(context.extra.get("top_ports", 1000)),
            deep_scan=bool(context.extra.get("deep_scan", False)),
            ports=context.extra.get("ports"),
        )

    def parse(self, stdout: str) -> list:
        return _parse_nmap_xml(stdout)


async def resolve_nmap_binary() -> str:
    """Shared resolution entry (kept for engine/CLI parity)."""
    return resolve_binary(NMAP_BIN, tool_name="nmap")
