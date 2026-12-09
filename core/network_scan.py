"""
Network reconnaissance using Nmap XML output.

Standard mode scans the most common TCP ports.
Deep mode scans all TCP ports and enables default scripts
and OS detection.

Safety:
  - the target is re-validated here (defense in depth) so nothing
    option-like can reach Nmap's argv
  - a literal `--` separator guarantees the target is parsed as an
    argument, never as an option
"""

import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

from config import NMAP_BIN, NMAP_TIMEOUT, MAX_PORTS_FULL_SCAN
from schemas import HostResult, Port
from utils.target_validation import TargetSpec, validate_target, InvalidTargetError
from utils.tool_runner import resolve_binary, run_tool


def _normalize_nmap_target(target: str) -> str:
    """Convert a URL or host:port input into an Nmap target."""
    target = target.strip()

    if not target:
        return ""

    if "://" in target:
        parsed = urlsplit(target)
        return parsed.hostname or ""

    # Preserve IPv6 addresses and CIDR notation.
    # Strip a port only from unambiguous host:port inputs.
    if target.count(":") == 1:
        host, separator, port = target.rpartition(":")
        if separator and port.isdigit() and host:
            return host

    return target


async def scan_network(
    target: str,
    top_ports: int = 1000,
    deep_scan: bool = False,
    ports: str | None = None,
) -> list[HostResult]:
    """
    Scan an authorized IP address or hostname.

    Standard: top TCP ports and service/version detection.
    Deep: all TCP ports, service/version detection, default scripts,
    and OS detection.
    When `ports` is provided (e.g. discovered by Naabu), scan those
    ports instead of the top-ports set.
    """
    # Defense in depth: validate the shape again inside the engine.
    try:
        spec: TargetSpec = validate_target(_normalize_nmap_target(target))
    except InvalidTargetError as exc:
        raise InvalidTargetError(
            f"Invalid Nmap target {target!r}: {exc}"
        ) from exc

    nmap_bin = resolve_binary(NMAP_BIN, tool_name="nmap")

    cmd = build_nmap_command(
        nmap_bin=nmap_bin,
        host=spec.host,
        top_ports=top_ports,
        deep_scan=deep_scan,
        ports=ports,
    )

    xml_output = await run_tool(
        cmd,
        timeout=NMAP_TIMEOUT,
        tool_name="nmap",
    )

    return _parse_nmap_xml(xml_output)


def _validate_ports(ports: str) -> str:
    """Validate a comma-separated port list for Nmap's -p flag."""
    parts = [p.strip() for p in ports.split(",") if p.strip()]
    if not parts:
        raise ValueError("ports list is empty")
    validated: list[str] = []
    for part in parts:
        if "-" in part:
            a, _, b = part.partition("-")
            if not (a.isdigit() and b.isdigit()):
                raise ValueError(f"invalid port range: {part!r}")
            start, end = int(a), int(b)
            if not (1 <= start <= 65535 and 1 <= end <= 65535 and start <= end):
                raise ValueError(f"port out of range: {part!r}")
            validated.append(f"{start}-{end}")
        else:
            if not part.isdigit():
                raise ValueError(f"invalid port: {part!r}")
            value = int(part)
            if not (1 <= value <= 65535):
                raise ValueError(f"port out of range: {part!r}")
            validated.append(str(value))
    return ",".join(validated)


def build_nmap_command(
    nmap_bin: str,
    host: str,
    top_ports: int = 1000,
    deep_scan: bool = False,
    ports: str | None = None,
) -> list[str]:
    """
    Pure Nmap command construction (no I/O).

    `host` must be an already-validated, normalized target (TargetSpec.host) —
    this function intentionally does NOT validate and trusts its caller.
    A literal `--` separator guarantees the target is parsed as an
    argument, never as an option.
    """
    if not host:
        raise ValueError("build_nmap_command received an empty host")

    if ports:
        validated = _validate_ports(ports)
        cmd = [
            nmap_bin,
            "-sV",
            "-T4",
            "-p", validated,
            "-oX", "-",
            "--",               # target can never be parsed as an option
            host,
        ]
        if deep_scan:
            # Insert script/OS detection flags while keeping the
            # explicitly requested port list.
            cmd[1:1] = ["-sC", "-O"]
        return cmd

    if deep_scan:
        return [
            nmap_bin,
            "-sV",
            "-sC",
            "-O",
            "-T4",
            "-p-",
            "-oX", "-",
            "--",               # target can never be parsed as an option
            host,
        ]

    top = max(1, min(top_ports, MAX_PORTS_FULL_SCAN))

    return [
        nmap_bin,
        "-sV",
        "-T4",
        f"--top-ports={top}",
        "-oX", "-",
        "--",               # target can never be parsed as an option
        host,
    ]


def _parse_nmap_xml(xml_text: str) -> list[HostResult]:
    hosts: list[HostResult] = []

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return hosts

    for host_el in root.findall("host"):
        addr_el = host_el.find("address")
        if addr_el is None:
            continue

        ip = addr_el.get("addr", "")
        if not ip:
            continue

        hostname_el = host_el.find("hostnames/hostname")
        hostname = (
            hostname_el.get("name")
            if hostname_el is not None
            else None
        )

        osmatch_el = host_el.find("os/osmatch")
        os_guess = (
            osmatch_el.get("name")
            if osmatch_el is not None
            else None
        )

        ports: list[Port] = []

        for port_el in host_el.findall("ports/port"):
            port_id = port_el.get("portid")
            if port_id is None:
                continue

            try:
                port_number = int(port_id)
            except (TypeError, ValueError):
                continue

            if not (1 <= port_number <= 65535):
                continue

            state_el = port_el.find("state")
            service_el = port_el.find("service")

            # NSE script blocks: {"id": ..., "output": ...}
            scripts = [
                {
                    "id": script_el.get("id", "script"),
                    "output": script_el.get(
                        "output", script_el.text or ""
                    ).strip(),
                }
                for script_el in port_el.findall("script")
            ]

            # CPEs can live on the service element.
            cpe_values: list[str] = []
            if service_el is not None:
                cpe_values = [
                    cpe_el.text.strip()
                    for cpe_el in service_el.findall("cpe")
                    if cpe_el.text
                ]

            reason_value = (
                state_el.get("reason") if state_el is not None else None
            )

            ports.append(
                Port(
                    port=port_number,
                    protocol=port_el.get("protocol", "tcp"),
                    state=(
                        state_el.get("state")
                        if state_el is not None
                        else "unknown"
                    ),
                    service=(
                        service_el.get("name")
                        if service_el is not None
                        else None
                    ),
                    product=(
                        service_el.get("product")
                        if service_el is not None
                        else None
                    ),
                    version=(
                        service_el.get("version")
                        if service_el is not None
                        else None
                    ),
                    reason=reason_value,
                    extra_info=(
                        service_el.get("extrainfo")
                        if service_el is not None
                        else None
                    ),
                    tunnel=(
                        service_el.get("tunnel")
                        if service_el is not None
                        else None
                    ),
                    cpe=cpe_values,
                    scripts=scripts,
                )
            )

        hosts.append(
            HostResult(
                ip=ip,
                hostname=hostname,
                os_guess=os_guess,
                ports=ports,
            )
        )

    return hosts
