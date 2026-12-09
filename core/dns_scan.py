"""
DNS enumeration using dig.

This module:
- Is passive: it only asks DNS resolvers for public records.
- Uses the shared async tool runner.
- Converts dig output into the unified DNSRecord / DNSResult schema.
"""

from __future__ import annotations

import asyncio
import logging
import re

from config import DIG_BIN, DNS_RECORD_TYPES, DNS_TIMEOUT
from schemas import DNSRecord, DNSResult
from utils.target_validation import InvalidTargetError, require_domain
from utils.tool_runner import ToolExecutionError, ToolMissingError, run_tool

logger = logging.getLogger(__name__)

# Matches one quoted chunk of a TXT record, allowing escaped characters.
_TXT_CHUNK_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')

# Record types whose value is a single hostname (trailing dot removed).
_HOSTNAME_TYPES = {"CNAME", "NS", "PTR"}


def _clean_domain(domain: str) -> str:
    """Strip scheme, path, port and trailing dot from a target string."""
    value = domain.strip().lower()

    for prefix in ("http://", "https://"):
        if value.startswith(prefix):
            value = value[len(prefix):]

    value = value.split("/")[0].split(":")[0]
    return value.rstrip(".")


def _clean_value(record_type: str, value: str) -> str:
    """Normalize the value part of a record."""
    value = value.strip()

    if record_type == "MX":
        # Format: "<priority> <hostname>". A Null MX (RFC 7505) is
        # "0 ." and must keep its dot, it means "this domain accepts
        # no email".
        parts = value.split(None, 1)

        if len(parts) == 2:
            priority, host = parts
            host = host.strip().rstrip(".").lower()
            return f"{priority} {host or '.'}"

        return value

    if record_type in _HOSTNAME_TYPES:
        return value.rstrip(".").lower()

    if record_type == "TXT":
        # Long TXT records arrive as several quoted chunks. Join them
        # into one value and drop the surrounding quotes.
        chunks = _TXT_CHUNK_RE.findall(value)

        if chunks:
            return "".join(chunks)

        return value.strip('"')

    return value.rstrip(".")


def _parse_dig_output(output: str) -> list[DNSRecord]:
    """
    Parse `dig +noall +answer` lines such as:
        example.com.  300  IN  MX  10 mail.example.com.
    """
    records: list[DNSRecord] = []

    for line in output.splitlines():
        line = line.strip()

        if not line or line.startswith(";"):
            continue

        parts = line.split(None, 4)

        if len(parts) < 5 or parts[2].upper() != "IN":
            continue

        name, ttl, _cls, record_type, value = parts
        record_type = record_type.upper()

        try:
            ttl_value = int(ttl)
        except ValueError:
            ttl_value = None

        records.append(
            DNSRecord(
                name=name.rstrip(".").lower(),
                record_type=record_type,
                value=_clean_value(record_type, value),
                ttl=ttl_value,
            )
        )

    return records


async def _query(domain: str, record_type: str) -> list[DNSRecord]:
    """Ask dig for one record type. A failure returns an empty list."""
    command = build_dig_command(DIG_BIN, domain, record_type)

    try:
        output = await run_tool(
            cmd=command,
            timeout=DNS_TIMEOUT,
            tool_name="dig",
        )
    except ToolMissingError:
        # Missing dig is an execution failure, not an empty DNS answer.
        raise
    except ToolExecutionError as exc:
        logger.warning("dig %s failed for %s: %s", record_type, domain, exc)
        return []

    return _parse_dig_output(output)


def build_dig_command(dig_bin: str, domain: str, record_type: str) -> list[str]:
    """
    Pure dig command construction (no I/O).

    `domain` must already be validated (require_domain) by the caller.
    """
    return [
        dig_bin,
        "+noall",
        "+answer",
        "+time=5",
        "+tries=1",
        domain,
        record_type,
    ]


async def enumerate_dns(domain: str) -> DNSResult:
    """
    Collect DNS records for a domain.

    Passive: no authorization gate is needed here. The orchestrator
    decides when to call it.
    """
    clean = _clean_domain(domain)

    try:
        require_domain(clean)
    except InvalidTargetError as exc:
        # An invalid target is a caller bug, not an empty DNS answer.
        raise InvalidTargetError(
            f"Invalid DNS enumeration target {domain!r}: {exc}"
        ) from exc

    batches = await asyncio.gather(
        *(_query(clean, record_type) for record_type in DNS_RECORD_TYPES)
    )

    seen: set[tuple[str, str, str]] = set()
    records: list[DNSRecord] = []

    for batch in batches:
        for record in batch:
            key = (record.name, record.record_type, record.value)

            if key not in seen:
                seen.add(key)
                records.append(record)

    return DNSResult(domain=clean, records=records)
