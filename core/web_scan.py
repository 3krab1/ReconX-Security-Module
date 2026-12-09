"""
Web recon: subdomain enumeration -> live-host probing -> nuclei.

Pipeline:
    subfinder -> httpx -> nuclei

Safety notes:
  - inputs come from the orchestrator and have already passed
    target-shape validation
  - httpx probing is capped (config.HTTPX_HOSTS_CAP) so a noisy
    subdomain source cannot trigger hundreds of unbounded batches
  - nuclei excludes templates tagged "intrusive" by default
    (config.NUCLEI_DEFAULT_EXCLUDE_TAGS)
"""

from __future__ import annotations

import json
import logging

from config import (
    HTTPX_BIN,
    HTTPX_BIN_CANDIDATES,
    HTTPX_BATCH_SIZE,
    HTTPX_HOSTS_CAP,
    HTTPX_THREADS,
    HTTPX_TIMEOUT,
    NUCLEI_BIN,
    NUCLEI_DEFAULT_EXCLUDE_TAGS,
    NUCLEI_TIMEOUT,
    SUBFINDER_TIMEOUT,
    SUBFINDER_BIN,
)
from schemas import Subdomain, Finding
from utils.target_validation import (
    InvalidTargetError,
    require_domain,
    validate_web_target,
)
from utils.tool_runner import resolve_binary, run_tool

logger = logging.getLogger(__name__)


def _validate_targets(targets: list[str]) -> list[str]:
    """Filter tool output/input through the mandatory shape validator."""
    valid: list[str] = []
    for target in targets:
        try:
            validate_web_target(target)
        except InvalidTargetError as exc:
            logger.warning("Skipping invalid web target %r: %s", target, exc)
            continue
        valid.append(target)
    if targets and not valid:
        raise InvalidTargetError(
            "all web targets were rejected by target validation"
        )
    return valid


async def enumerate_subdomains(domain: str) -> list[str]:
    """Enumerate subdomains using Subfinder."""
    try:
        require_domain(domain)
    except InvalidTargetError as exc:
        raise InvalidTargetError(
            f"Invalid subdomain-enumeration target {domain!r}: {exc}"
        ) from exc

    subfinder_bin = resolve_binary(
        SUBFINDER_BIN, tool_name="subfinder"
    )

    cmd = [subfinder_bin, "-d", domain, "-silent"]

    output = await run_tool(
        cmd,
        timeout=SUBFINDER_TIMEOUT,
        tool_name="subfinder",
    )

    return list(
        dict.fromkeys(
            line.strip()
            for line in output.splitlines()
            if line.strip()
        )
    )


async def probe_live_hosts(subdomains: list[str]) -> list[Subdomain]:
    """
    Probe subdomains in batches using httpx.

    Each batch is processed separately so a failure in one batch does
    not prevent the remaining batches from running. A safety cap limits
    how many hosts are probed in one scan.
    """
    if not subdomains:
        return []

    # Remove duplicates while preserving order.
    subdomains = list(dict.fromkeys(
        name.strip()
        for name in subdomains
        if name and name.strip()
    ))

    if not subdomains:
        return []

    subdomains = _validate_targets(subdomains)
    if not subdomains:
        return []

    total_names = len(subdomains)
    if total_names > HTTPX_HOSTS_CAP:
        logger.warning(
            "httpx: %d names exceed the %d-host cap; probing the "
            "first %d only",
            total_names, HTTPX_HOSTS_CAP, HTTPX_HOSTS_CAP,
        )
        print(
            f"[httpx] {total_names} names cap at {HTTPX_HOSTS_CAP}; "
            "probing the first "
            f"{HTTPX_HOSTS_CAP} (see logs)"
        )
        subdomains = subdomains[:HTTPX_HOSTS_CAP]

    results: list[Subdomain] = []
    last_error: Exception | None = None
    successful_batches = 0

    total = len(subdomains)
    total_batches = (total + HTTPX_BATCH_SIZE - 1) // HTTPX_BATCH_SIZE

    import os

    httpx_bin = resolve_binary(
        os.environ.get("RECONX_HTTPX_BIN"),
        *HTTPX_BIN_CANDIDATES,
        tool_name="httpx",
    )

    for start in range(0, total, HTTPX_BATCH_SIZE):
        batch = subdomains[start:start + HTTPX_BATCH_SIZE]
        batch_number = start // HTTPX_BATCH_SIZE + 1

        print(
            f"[httpx] Batch {batch_number}/{total_batches}: "
            f"{len(batch)} hosts"
        )

        cmd = [
            httpx_bin,
            "-silent",
            "-json",
            "-title",
            "-tech-detect",
            "-status-code",
            "-threads", str(HTTPX_THREADS),
            "-timeout", "5",
            "-retries", "1",
        ]

        try:
            output = await run_tool(
                cmd,
                timeout=HTTPX_TIMEOUT,
                tool_name="httpx",
                stdin_data="\n".join(batch),
            )

        except Exception as exc:
            print(
                f"[httpx] Batch {batch_number}/{total_batches} "
                f"failed: {exc}"
            )
            last_error = exc
            continue

        successful_batches += 1
        batch_results = 0

        for line in output.splitlines():
            if not line.strip():
                continue

            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue

            # Ignore malformed records without a usable URL/name.
            name = record.get("input") or record.get("url")
            if not name:
                continue

            results.append(
                Subdomain(
                    name=name,
                    resolved_ip=record.get("host"),
                    http_status=record.get("status_code"),
                    technologies=record.get("tech") or [],
                    title=record.get("title"),
                    url=record.get("url"),
                )
            )

            batch_results += 1

        print(
            f"[httpx] Batch {batch_number}/{total_batches} "
            f"completed: {batch_results} responses"
        )

    print(
        f"[httpx] Finished: {len(results)} live-host results "
        f"from {total} input names"
    )

    if successful_batches == 0 and last_error is not None:
        # All batches failed; do not let the orchestrator record a
        # clean zero-result probe.
        raise last_error

    return results


async def run_nuclei(targets: list[str]) -> list[Finding]:
    """
    Run Nuclei against live targets.

    Findings are potential vulnerability signals and should be
    validated before being treated as confirmed vulnerabilities.

    Default policy: templates tagged "intrusive" are excluded
    (Phase 3 adds the --intrusive opt-in with confirmation).
    """
    if not targets:
        return []

    # Remove duplicates while preserving order.
    targets = list(dict.fromkeys(
        target.strip()
        for target in targets
        if target and target.strip()
    ))

    if not targets:
        return []

    targets = _validate_targets(targets)
    if not targets:
        return []

    nuclei_bin = resolve_binary(NUCLEI_BIN, tool_name="nuclei")

    cmd = [
        nuclei_bin,
        "-silent",
        "-jsonl",
        "-duc",
        "-etags", NUCLEI_DEFAULT_EXCLUDE_TAGS,
    ]

    output = await run_tool(
        cmd,
        timeout=NUCLEI_TIMEOUT,
        tool_name="nuclei",
        stdin_data="\n".join(targets),
    )

    findings: list[Finding] = []

    for line in output.splitlines():
        if not line.strip():
            continue

        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue

        info = record.get("info") or {}
        curl_command = record.get("curl-command")
        if isinstance(curl_command, str) and len(curl_command) > 2000:
            curl_command = curl_command[:2000] + "...[truncated]"

        findings.append(
            Finding(
                source_tool="nuclei",
                template_id=record.get("template-id"),
                severity=info.get("severity"),
                matched_at=record.get("matched-at", ""),
                description=info.get("name"),
                verification_status="potential",
                metadata={
                    "template_name": info.get("name"),
                    "tags": info.get("tags") or [],
                    "matcher_name": record.get("matcher-name"),
                    "extracted_results": record.get("extracted-results") or [],
                    "type": record.get("type"),
                    "curl_command": curl_command,
                },
            )
        )

    return findings
