"""dig adapter: single record-type DNS queries via the engine's builder."""

from __future__ import annotations

from typing import ClassVar

from adapters.base import ExecutionRecord, ScanContext, ToolAdapter
from config import DIG_BIN, DNS_RECORD_TYPES, DNS_TIMEOUT
from core.dns_scan import _parse_dig_output, build_dig_command
from schemas import DNSRecord
from utils.target_validation import InvalidTargetError, require_domain
from utils.tool_runner import ToolExecutionError


class DigAdapter(ToolAdapter):
    name: ClassVar[str] = "dig"
    category: ClassVar[str] = "dns"
    binary_candidates: ClassVar[tuple[str, ...]] = (DIG_BIN,)
    default_timeout: ClassVar[int] = DNS_TIMEOUT
    version_args: ClassVar[tuple[str, ...]] = ("-v",)

    def validate_input(self, context: ScanContext) -> None:
        if context.spec.kind != "domain":
            raise ToolExecutionError(
                self.name,
                "dig requires a domain target "
                f"(got {context.spec.kind} {context.spec.host!r})",
                kind="invalid-input",
            )
        try:
            require_domain(context.spec.host)
        except InvalidTargetError as exc:
            raise ToolExecutionError(
                self.name, str(exc), kind="invalid-input"
            ) from exc
        record_type = str(context.extra.get("record_type", "A"))
        if record_type not in DNS_RECORD_TYPES:
            raise ToolExecutionError(
                self.name,
                f"unknown record type {record_type!r}; allowed: "
                + ", ".join(DNS_RECORD_TYPES),
                kind="invalid-input",
            )

    def build_command(
        self, context: ScanContext, bin_path: str
    ) -> list[str]:
        record_type = str(context.extra.get("record_type", "A"))
        return build_dig_command(bin_path, context.spec.host, record_type)

    def parse(self, stdout: str) -> list[DNSRecord]:
        return _parse_dig_output(stdout)
