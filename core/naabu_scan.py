"""Naabu fast TCP port discovery wrapper."""

from __future__ import annotations

import json
import logging

from config import NAABU_BIN, NAABU_TIMEOUT
from core.network_scan import _validate_ports
from utils.target_validation import InvalidTargetError, validate_target
from utils.tool_runner import resolve_binary, run_tool, ToolExecutionError

logger = logging.getLogger(__name__)


def _normalize_host(target: str) -> str:
    target = target.strip()
    if "://" in target:
        from urllib.parse import urlsplit

        return urlsplit(target).hostname or ""
    if target.count(":") == 1:
        host, _, port = target.rpartition(":")
        if port.isdigit() and host:
            return host
    return target


def build_naabu_command(naabu_bin: str, host: str, ports: str | None = None) -> list[str]:
    if not host:
        raise ValueError("build_naabu_command received an empty host")
    cmd = [naabu_bin, "-host", host, "-json", "-silent"]
    if ports:
        cmd += ["-p", _validate_ports(ports)]
    return cmd


def _parse_naabu_output(output: str) -> list[dict]:
    results: list[dict] = []
    seen: set[tuple] = set()
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(record, dict):
            continue
        host = record.get("host") or record.get("input") or record.get("ip")
        ip = record.get("ip")
        port = record.get("port")
        protocol = record.get("protocol") or "tcp"
        try:
            port_int = int(port)
        except (TypeError, ValueError):
            continue
        key = (host, ip, port_int, protocol)
        if key in seen:
            continue
        seen.add(key)
        results.append(
            {"host": host, "ip": ip, "port": port_int, "protocol": protocol}
        )
    return results


async def scan_ports(target: str, ports: str | None = None) -> list[dict]:
    host = _normalize_host(target)
    try:
        spec = validate_target(host)
    except InvalidTargetError as exc:
        raise InvalidTargetError(f"Invalid Naabu target {target!r}: {exc}") from exc

    naabu_bin = resolve_binary(NAABU_BIN, tool_name="naabu")
    cmd = build_naabu_command(naabu_bin, spec.host, ports)
    output = await run_tool(cmd, timeout=NAABU_TIMEOUT, tool_name="naabu")
    return _parse_naabu_output(output)