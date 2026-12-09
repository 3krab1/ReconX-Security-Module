"""
Minimal application config loader (config.yaml).

Creates a layered config: built-in defaults -> config.yaml overrides.
config.yaml is optional and git-ignored (see config.example.yaml for a
documented template). This loader will grow in Phase 2; only the keys
needed by the scope guard and logging live here today.
"""

from __future__ import annotations

import copy
import logging
from pathlib import Path
from typing import Any

import yaml

from config import BASE_DIR

logger = logging.getLogger(__name__)

CONFIG_FILE_NAME = "config.yaml"

_DEFAULTS: dict[str, Any] = {
    # Scope-guard policy. When False (default) a scan without a scope
    # file needs an interactive confirmation (CLI) or an explicit
    # i_am_authorized flag. Personal/lab setups may set this True to
    # skip the prompt entirely.
    "allow_any_target": False,
    # Optional default scope file used when the CLI is not given one.
    "scope_file": "",
    # Platform-level IP policy: when True, targets that resolve to or
    # name private/loopback/link-local addresses are refused by the
    # scope guard regardless of scope files or overrides. Default False
    # keeps lab environments (127.0.0.1, 10.0.0.0/8) usable.
    "deny_private_targets": False,
    # Wordlists used by content-discovery tools. Paths are validated at
    # scan time; missing lists produce a clear, actionable error.
    "wordlists": {
        "web_content": "/usr/share/seclists/Discovery/Web-Content/common.txt",
    },
    # CORS origins allowed for the API (fullstack teammate in dev).
    "cors_origins": [
        "http://localhost:5173",
        "http://localhost:3000",
    ],
    # Console log level (DEBUG|INFO|WARNING|ERROR); file log is always DEBUG.
    "log_level": "INFO",
}

# Keys whose value type is enforced so a typo in config.yaml fails loudly.
_BOOLEAN_KEYS = {"allow_any_target", "deny_private_targets"}
_LIST_KEYS = {"cors_origins"}
_DICT_KEYS = {"wordlists"}


def _validate(config: dict[str, Any]) -> dict[str, Any]:
    """Type-check a handful of keys, then return the dict."""
    for key in _BOOLEAN_KEYS:
        if key in config and not isinstance(config[key], bool):
            raise ValueError(
                f"config.yaml: '{key}' must be true or false "
                f"(got {config[key]!r})"
            )

    for key in _LIST_KEYS:
        if key in config and not isinstance(config[key], list):
            raise ValueError(
                f"config.yaml: '{key}' must be a list (got {config[key]!r})"
            )

    for key in _DICT_KEYS:
        if key in config and not isinstance(config[key], dict):
            raise ValueError(
                f"config.yaml: '{key}' must be a mapping (got {config[key]!r})"
            )

    scope_file = config.get("scope_file", "")
    if not isinstance(scope_file, str):
        raise ValueError(
            f"config.yaml: 'scope_file' must be a string "
            f"(got {scope_file!r})"
        )

    wordlists = config.get("wordlists", {})
    if isinstance(wordlists, dict):
        web_content = wordlists.get("web_content")
        if web_content is not None and not isinstance(web_content, str):
            raise ValueError(
                "config.yaml: 'wordlists.web_content' must be a string "
                f"(got {web_content!r})"
            )

    origins = config.get("cors_origins", [])
    if isinstance(origins, list) and not all(
        isinstance(origin, str) for origin in origins
    ):
        raise ValueError(
            "config.yaml: 'cors_origins' must contain only strings"
        )

    level = str(config.get("log_level", "INFO")).upper()
    if level not in {"DEBUG", "INFO", "WARNING", "ERROR"}:
        raise ValueError(
            f"config.yaml: 'log_level' must be one of "
            f"DEBUG, INFO, WARNING, ERROR (got {config.get('log_level')!r})"
        )
    config["log_level"] = level
    return config


def load_app_config(config_dir: Path | None = None) -> dict[str, Any]:
    """
    Load built-in defaults overlaid with config.yaml (if present).

    Missing file -> defaults. Broken YAML or wrong types raise ValueError
    so misconfiguration is visible instead of silently ignored.
    """
    merged = copy.deepcopy(_DEFAULTS)
    config_path = Path(config_dir or BASE_DIR) / CONFIG_FILE_NAME

    if config_path.is_file():
        try:
            raw = yaml.safe_load(config_path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise ValueError(
                f"config.yaml is not valid YAML: {config_path} ({exc})"
            ) from None

        if raw is None:
            raw = {}

        if not isinstance(raw, dict):
            raise ValueError(
                f"config.yaml must contain a mapping of keys, got "
                f"{type(raw).__name__}"
            )

        unknown = set(raw) - set(_DEFAULTS)
        if unknown:
            logger.warning(
                "config.yaml: ignoring unknown key(s): %s",
                ", ".join(sorted(unknown)),
            )

        merged.update(
            {k: v for k, v in raw.items() if k in _DEFAULTS}
        )

    return _validate(merged)


def reset_app_config_cache() -> None:
    """Used by tests to force a reload after env/config changes."""
    global _CACHE  # noqa: F841
    _CACHE = None  # type: ignore[name-defined]


_CACHE = None  # simple module-level cache; tests use reset above


def get_cached_app_config() -> dict[str, Any]:
    """Cached variant used by long-running code paths (API)."""
    global _CACHE
    if _CACHE is None:
        _CACHE = load_app_config(BASE_DIR)
    return _CACHE
