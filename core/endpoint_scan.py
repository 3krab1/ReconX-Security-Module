
"""
Controlled endpoint discovery using ffuf.

The caller is responsible for authorization before active scanning.
Uses bounded scanning, JSON output, and the existing EndpointResult schema.

The wordlist comes from app config (validating its path) so there is
never an implicit assumption that SecLists exists at a fixed location.
Failures produce clear, actionable messages, never empty-scan silence.
"""

from __future__ import annotations

import json
import logging
import tempfile
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from config import DEFAULT_WORDLIST, FFUF_BIN, FFUF_TIMEOUT, MAX_FUZZ_TARGETS
import utils.app_config as app_config
from schemas import EndpointDiscoveryResult, EndpointResult
from utils.target_validation import InvalidTargetError, validate_web_target
from utils.tool_runner import (
    ToolExecutionError,
    ToolMissingError,
    resolve_binary,
    run_tool,
)

logger = logging.getLogger(__name__)

# Conservative defaults for authorized targets.
FFUF_THREADS = 20
FFUF_RATE = 50
FFUF_MATCH_CODES = "200,204,301,302,307,308,401,403"
FFUF_MAX_TIME = 300

# FFUF writes its JSON report to a file, so the runner's stdout cap does
# not protect us here. Refuse absurdly large reports instead of loading
# them into memory.
FFUF_MAX_OUTPUT_BYTES = 16 * 1024 * 1024

# Only retain useful HTTP responses.
IMPORTANT_STATUS_CODES = {
    200, 204, 301, 302, 307, 308, 401, 403,
}


def _resolve_wordlist() -> Path | None:
    """
    Resolve the active web-content wordlist from app config.

    Returns None with a clear, actionable log message when the
    configured path does not exist.
    """
    try:
        loaded = app_config.load_app_config()
    except ValueError as exc:
        logger.warning(
            "app config unavailable (%s); using default wordlist", exc
        )
        loaded = {}

    configured = (
        (loaded.get("wordlists") or {}).get("web_content")
        or DEFAULT_WORDLIST
    )
    wordlist = Path(configured)

    if not wordlist.is_file():
        logger.error(
            "ffuf wordlist not found: %s — install SecLists or point "
            "wordlists.web_content in config.yaml at an existing file",
            configured,
        )
        return None

    return wordlist


def _normalize_target(target: str) -> str:
    target = target.strip()

    if not target:
        return ""

    if "://" not in target:
        target = f"https://{target}"

    parsed = urlsplit(target)
    # Content discovery fuzzes paths. A query/fragment on the base URL
    # would make FFUF append "/FUZZ" after the query, so strip both.
    return urlunsplit(
        (
            parsed.scheme,
            parsed.netloc,
            parsed.path.rstrip("/"),
            "",
            "",
        )
    )


def _is_valid_target(target: str) -> bool:
    try:
        validate_web_target(target)
        return True
    except InvalidTargetError:
        return False


def _build_ffuf_command(
    target: str,
    wordlist: str,
    output_file: Path,
    ffuf_bin: str,
) -> list[str]:
    """Build ffuf arguments without shell interpolation."""
    return [
        ffuf_bin,
        "-u", f"{target}/FUZZ",
        "-w", wordlist,
        "-mc", FFUF_MATCH_CODES,
        "-ac",
        "-t", str(FFUF_THREADS),
        "-rate", str(FFUF_RATE),
        "-maxtime", str(FFUF_MAX_TIME),
        "-of", "json",
        "-o", str(output_file),
        "-s",
        "-noninteractive",
    ]


def _parse_ffuf_output(output: str) -> list[EndpointResult]:
    if not output.strip():
        return []

    try:
        data = json.loads(output)
    except json.JSONDecodeError:
        logger.warning("ffuf output was not valid JSON")
        return []

    if not isinstance(data, dict):
        logger.warning("Unexpected ffuf JSON structure")
        return []

    results = data.get("results", [])
    if not isinstance(results, list):
        return []

    endpoints: list[EndpointResult] = []
    seen_urls: set[str] = set()

    for result in results:
        if not isinstance(result, dict):
            continue

        url = result.get("url")
        if not isinstance(url, str) or not url.strip():
            continue

        try:
            status = int(result["status"])
        except (KeyError, TypeError, ValueError):
            continue

        # Ignore response codes outside our useful set.
        if status not in IMPORTANT_STATUS_CODES:
            continue

        # Avoid duplicate entries for the same URL.
        if url in seen_urls:
            continue
        seen_urls.add(url)

        try:
            length = int(result["length"])
        except (KeyError, TypeError, ValueError):
            length = None

        redirect = result.get("redirectlocation")

        endpoints.append(
            EndpointResult(
                url=url,
                status_code=status,
                content_length=length,
                redirect_location=(
                    str(redirect) if redirect else None
                ),
            )
        )

    return endpoints


async def discover_endpoints(
    hosts: list[str],
) -> EndpointDiscoveryResult:
    """Discover useful endpoints on caller-authorized web targets."""

    try:
        ffuf_bin = resolve_binary(FFUF_BIN, tool_name="ffuf")
    except ToolMissingError:
        # A missing binary is an execution failure, not a successful
        # empty scan. Let the orchestrator record NOT INSTALLED.
        raise

    wordlist = _resolve_wordlist()
    if wordlist is None:
        raise ToolExecutionError(
            "ffuf",
            "no web-content wordlist available — install SecLists or "
            "point wordlists.web_content in config.yaml at an existing "
            "file",
            kind="invalid-input",
        )

    all_endpoints: list[EndpointResult] = []
    seen_urls: set[str] = set()
    selected_hosts = hosts[:MAX_FUZZ_TARGETS]
    last_error: ToolExecutionError | None = None
    successful_targets = 0

    for host in selected_hosts:
        try:
            target = _normalize_target(host)
        except ValueError as exc:
            last_error = ToolExecutionError(
                "ffuf",
                f"invalid target {host!r}: {exc}",
                kind="invalid-input",
            )
            logger.warning("%s", last_error.message)
            continue

        if not _is_valid_target(target):
            logger.warning("Skipping invalid ffuf target: %s", host)
            continue

        with tempfile.TemporaryDirectory(prefix="reconx-ffuf-") as tmp_dir:
            output_file = Path(tmp_dir) / "ffuf-results.json"

            command = _build_ffuf_command(
                target=target,
                wordlist=str(wordlist),
                output_file=output_file,
                ffuf_bin=ffuf_bin,
            )

            try:
                await run_tool(
                    cmd=command,
                    timeout=FFUF_TIMEOUT,
                    tool_name="ffuf",
                )
            except ToolExecutionError as exc:
                logger.warning("ffuf failed on %s: %s", target, exc)
                last_error = exc
                continue

            if not output_file.is_file():
                logger.warning("ffuf produced no JSON file for %s", target)
                last_error = ToolExecutionError(
                    "ffuf",
                    f"produced no JSON output for {target}",
                    kind="parse",
                )
                continue

            try:
                size = output_file.stat().st_size
            except OSError as exc:
                last_error = ToolExecutionError(
                    "ffuf",
                    f"could not stat output for {target}: {exc}",
                    kind="parse",
                )
                continue

            if size > FFUF_MAX_OUTPUT_BYTES:
                last_error = ToolExecutionError(
                    "ffuf",
                    f"output for {target} is {size} bytes, above the "
                    f"{FFUF_MAX_OUTPUT_BYTES}-byte safety cap",
                    kind="parse",
                )
                logger.warning("%s", last_error.message)
                continue

            try:
                output = output_file.read_text(
                    encoding="utf-8",
                    errors="replace",
                )
            except OSError as exc:
                logger.warning(
                    "Could not read ffuf output for %s: %s",
                    target,
                    exc,
                )
                last_error = ToolExecutionError(
                    "ffuf",
                    f"could not read output for {target}: {exc}",
                    kind="parse",
                )
                continue

            successful_targets += 1

        for endpoint in _parse_ffuf_output(output):
            if endpoint.url not in seen_urls:
                seen_urls.add(endpoint.url)
                all_endpoints.append(endpoint)

    if successful_targets == 0 and last_error is not None:
        # Every attempted target failed; do not report a clean
        # zero-finding scan.
        raise last_error

    return EndpointDiscoveryResult(endpoints=all_endpoints)
