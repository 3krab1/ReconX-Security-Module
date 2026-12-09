"""
Passive subdomain enumeration with Amass.

The wrapper is defensive:
  - domain shape is validated before anything reaches the command line
  - two timeout layers: amass's own -timeout flag and the runner's
    process timeout (finite — amass must never hang forever)
  - binaries resolve via config candidates (Kali packages amass under
    /usr/lib/amass, other distros put it on PATH)
"""

from __future__ import annotations

import re

from config import (
    AMASS_BIN,
    AMASS_BIN_CANDIDATES,
    AMASS_INTERNAL_TIMEOUT_MIN,
    AMASS_TIMEOUT,
)
from utils.target_validation import InvalidTargetError
from utils.tool_runner import resolve_binary, run_tool

_DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)"
    r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"[a-zA-Z]{2,63}$"
)


def _parse_domains(output: str, domain: str) -> list[str]:
    results = set()
    domain = domain.strip().rstrip(".").lower()

    for line in output.splitlines():
        name = line.strip().rstrip(".").lower()

        if (
            _DOMAIN_PATTERN.fullmatch(name)
            and (name == domain or name.endswith("." + domain))
        ):
            results.add(name)

    return sorted(results)


async def enumerate_subdomains_amass(domain: str) -> list[str]:
    """Run passive Amass enumeration and return discovered subdomains."""
    domain = domain.strip().rstrip(".").lower()

    if not _DOMAIN_PATTERN.fullmatch(domain):
        raise InvalidTargetError(
            f"Not a valid domain for amass: {domain!r}"
        )

    amass_bin = resolve_binary(
        AMASS_BIN, *AMASS_BIN_CANDIDATES, tool_name="amass"
    )

    command = [
        amass_bin,
        "enum",
        "-passive",
        "-timeout", str(AMASS_INTERNAL_TIMEOUT_MIN),
        "-d", domain,
    ]

    output = await run_tool(
        command,
        timeout=AMASS_TIMEOUT,
        tool_name="amass",
    )

    return _parse_domains(output, domain)
