"""WhatWeb technology fingerprinting wrapper."""

from __future__ import annotations

import json
import logging

from config import WHATWEB_BIN, WHATWEB_TIMEOUT
from utils.target_validation import InvalidTargetError, validate_web_target
from utils.tool_runner import resolve_binary, run_tool

logger = logging.getLogger(__name__)


def _normalize_url(target: str) -> str:
    target = target.strip()
    if "://" in target:
        return target
    return f"http://{target}"


def build_whatweb_command(whatweb_bin: str, target: str) -> list[str]:
    if not target:
        raise ValueError("build_whatweb_command received an empty target")
    url = _normalize_url(target)
    return [whatweb_bin, "--log-json=/dev/stdout", url]


def _parse_whatweb_output(output: str) -> list[dict]:
    # WhatWeb prints a JSON array (possibly with trailing text). Extract
    # the first JSON array we can find.
    text = output.strip()
    start = text.find("[")
    if start == -1:
        return []
    # The JSON array is followed by human-readable output; stop at the
    # first line that closes the array.
    end = text.find("\n]", start)
    if end == -1:
        end = text.rfind("]")
    else:
        end += 1  # include the closing bracket
    if end < start:
        return []
    try:
        data = json.loads(text[start : end + 1])
    except json.JSONDecodeError:
        return []
    if not isinstance(data, list):
        return []

    results: list[dict] = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        target = entry.get("target")
        http_status = entry.get("http_status")
        plugins = entry.get("plugins") or {}
        technologies: list[dict] = []
        if isinstance(plugins, dict):
            for name, info in plugins.items():
                if not isinstance(info, dict):
                    info = {}
                versions = info.get("version") or []
                if not isinstance(versions, list):
                    versions = [versions]
                version = versions[0] if versions else None
                strings = info.get("string") or []
                if not isinstance(strings, list):
                    strings = [strings]
                technologies.append(
                    {
                        "name": name,
                        "version": str(version) if version is not None else None,
                        "strings": [str(s) for s in strings],
                    }
                )
        results.append(
            {
                "target": target,
                "http_status": http_status,
                "technologies": technologies,
            }
        )
    return results


async def fingerprint(targets: list[str]) -> list[dict]:
    if not targets:
        return []
    all_results: list[dict] = []
    last_error: Exception | None = None
    successful_targets = 0
    whatweb_bin = resolve_binary(WHATWEB_BIN, tool_name="whatweb")
    for target in targets:
        try:
            validate_web_target(target)
        except InvalidTargetError as exc:
            logger.warning("Skipping invalid WhatWeb target %r: %s", target, exc)
            last_error = exc
            continue
        url = _normalize_url(target)
        cmd = build_whatweb_command(whatweb_bin, url)
        try:
            output = await run_tool(cmd, timeout=WHATWEB_TIMEOUT, tool_name="whatweb")
        except Exception as exc:
            logger.warning("whatweb failed on %s: %s", target, exc)
            last_error = exc
            continue
        successful_targets += 1
        all_results.extend(_parse_whatweb_output(output))
    if successful_targets == 0 and last_error is not None:
        raise last_error
    return all_results