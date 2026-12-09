"""Application config validation tests."""

from pathlib import Path

import pytest

from utils.app_config import load_app_config


def _write(tmp_path: Path, text: str) -> Path:
    (tmp_path / "config.yaml").write_text(text, encoding="utf-8")
    return tmp_path


def test_defaults_load_without_config(tmp_path):
    config = load_app_config(tmp_path)
    assert config["allow_any_target"] is False
    assert config["deny_private_targets"] is False


def test_bad_scope_file_type_is_rejected(tmp_path):
    _write(tmp_path, "scope_file: 123\n")
    with pytest.raises(ValueError, match="scope_file"):
        load_app_config(tmp_path)


def test_bad_wordlist_type_is_rejected(tmp_path):
    _write(tmp_path, "wordlists:\n  web_content: 123\n")
    with pytest.raises(ValueError, match="web_content"):
        load_app_config(tmp_path)


def test_bad_cors_origin_type_is_rejected(tmp_path):
    _write(tmp_path, "cors_origins:\n  - 123\n")
    with pytest.raises(ValueError, match="cors_origins"):
        load_app_config(tmp_path)
