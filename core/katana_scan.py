"""Katana web crawling wrapper."""

from __future__ import annotations

import json
import logging

from config import KATANA_BIN, KATANA_TIMEOUT
from utils.target_validation import InvalidTargetError, validate_web_target
from utils.tool_runner import resolve_binary, run_tool

logger = logging.getLogger(__name__)


def _normalize_url(target: str) -> str:
    target = target.strip()
    if "://" in target:
        return target
    return f"http://{target}"


def build_katana_command(katana_bin: str, target: str, depth: int = 2) -> list[str]:
    if not target:
        raise ValueError("build_katana_command received an empty target")
    url = _normalize_url(target)
    return [
        katana_bin,
        "-u",
        url,
        "-silent",
        "-j",
        "-d",
        str(depth),
        "-ob",
    ]


def _parse_katana_output(output: str) -> list[dict]:
    results: list[dict] = []
    seen: set[str] = set()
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
        request = record.get("request") or {}
        response = record.get("response") or {}
        url = request.get("endpoint") or request.get("url")
        if not url:
            continue
        if url in seen:
            continue
        seen.add(url)
        headers = response.get("headers") or {}
        content_type = headers.get("Content-Type") or headers.get("content-type")
        results.append(
            {
                "url": url,
                "status_code": response.get("status_code"),
                "content_type": content_type,
            }
        )
    return results


async def crawl(targets: list[str], depth: int = 2) -> list[dict]:
    if not targets:
        return []
    all_results: list[dict] = []
    last_error: Exception | None = None
    successful_targets = 0
    katana_bin = resolve_binary(KATANA_BIN, tool_name="katana")
    for target in targets:
        try:
            validate_web_target(target)
        except InvalidTargetError as exc:
            logger.warning("Skipping invalid Katana target %r: %s", target, exc)
            last_error = exc
            continue
        url = _normalize_url(target)
        cmd = build_katana_command(katana_bin, url, depth)
        try:
            output = await run_tool(cmd, timeout=KATANA_TIMEOUT, tool_name="katana")
        except Exception as exc:
            logger.warning("katana failed on %s: %s", target, exc)
            last_error = exc
            continue
        successful_targets += 1
        all_results.extend(_parse_katana_output(output))
    if successful_targets == 0 and last_error is not None:
        raise last_error
    return all_results