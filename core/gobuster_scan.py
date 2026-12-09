"""Gobuster directory/file discovery wrapper."""

from __future__ import annotations

import logging
import re
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from config import DEFAULT_WORDLIST, GOBUSTER_BIN, GOBUSTER_TIMEOUT, MAX_FUZZ_TARGETS
import utils.app_config as app_config
from utils.target_validation import InvalidTargetError, validate_web_target
from utils.tool_runner import resolve_binary, run_tool, ToolExecutionError

logger = logging.getLogger(__name__)

LINE_RE = re.compile(r"^(?P<path>\S+)\s+\(Status:\s*(?P<status>\d+)\)\s*\[Size:\s*(?P<size>\d+)\]")


def _resolve_wordlist() -> Path | None:
    try:
        loaded = app_config.load_app_config()
    except ValueError:
        loaded = {}
    configured = (loaded.get("wordlists") or {}).get("web_content") or DEFAULT_WORDLIST
    wordlist = Path(configured)
    if not wordlist.is_file():
        logger.error("gobuster wordlist not found: %s", configured)
        return None
    return wordlist


def _normalize_url(target: str) -> str:
    target = target.strip()
    if not target:
        return ""
    if "://" not in target:
        target = f"http://{target}"
    parsed = urlsplit(target)
    # Gobuster dir mode appends paths to the base URL; drop query and
    # fragment so the fuzzed path is not appended after a query string.
    return urlunsplit(
        (
            parsed.scheme,
            parsed.netloc,
            parsed.path.rstrip("/"),
            "",
            "",
        )
    )


def build_gobuster_command(gobuster_bin: str, target: str, wordlist: str) -> list[str]:
    if not target:
        raise ValueError("build_gobuster_command received an empty target")
    url = _normalize_url(target)
    return [
        gobuster_bin,
        "dir",
        "-u",
        url,
        "-w",
        wordlist,
        "-q",
        "--no-progress",
        "--no-color",
    ]


def _parse_gobuster_output(output: str, base_url: str) -> list[dict]:
    results: list[dict] = []
    seen: set[str] = set()
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        match = LINE_RE.match(line)
        if not match:
            continue
        path = match.group("path")
        status = int(match.group("status"))
        size = int(match.group("size"))
        url = base_url.rstrip("/") + "/" + path.lstrip("/")
        if url in seen:
            continue
        seen.add(url)
        results.append({"url": url, "path": path, "status_code": status, "size": size})
    return results


async def discover(targets: list[str], wordlist_path: str | None = None) -> list[dict]:
    if not targets:
        return []
    wordlist = Path(wordlist_path) if wordlist_path else _resolve_wordlist()
    if wordlist is None or not wordlist.is_file():
        raise ToolExecutionError("gobuster", "wordlist not found", kind="invalid-input")
    gobuster_bin = resolve_binary(GOBUSTER_BIN, tool_name="gobuster")
    all_results: list[dict] = []
    last_error: Exception | None = None
    successful_targets = 0
    for target in targets[:MAX_FUZZ_TARGETS]:
        try:
            validate_web_target(target)
        except InvalidTargetError as exc:
            logger.warning("Skipping invalid Gobuster target %r: %s", target, exc)
            last_error = exc
            continue
        url = _normalize_url(target)
        cmd = build_gobuster_command(gobuster_bin, url, str(wordlist))
        try:
            output = await run_tool(cmd, timeout=GOBUSTER_TIMEOUT, tool_name="gobuster")
        except Exception as exc:
            logger.warning("gobuster failed on %s: %s", target, exc)
            last_error = exc
            continue
        successful_targets += 1
        all_results.extend(_parse_gobuster_output(output, url))
    if successful_targets == 0 and last_error is not None:
        raise last_error
    return all_results