"""
Phase 2 stabilization tests: endpoint_scan wordlist flow, command
construction, single-invocation behavior, and ffuf parsing.
"""

import json
from pathlib import Path
from unittest.mock import patch

import pytest

import core.endpoint_scan as endpoint_scan
import utils.app_config as app_config
from core.endpoint_scan import (
    FFUF_MAX_TIME,
    FFUF_MATCH_CODES,
    FFUF_RATE,
    FFUF_THREADS,
    _build_ffuf_command,
    _parse_ffuf_output,
    discover_endpoints,
)
from utils.tool_runner import ToolExecutionError

FIXTURE = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "ffuf_output_sample.json"


class TestConstantsPreserved:
    """The original conservative constants must survive the refactor."""

    def test_ffuf_constants(self):
        assert FFUF_THREADS == 20
        assert FFUF_RATE == 50
        assert FFUF_MATCH_CODES == "200,204,301,302,307,308,401,403"
        assert FFUF_MAX_TIME == 300


class TestBuildCommand:
    def test_command_includes_wordlist_and_constants(self, tmp_path):
        wordlist = tmp_path / "words.txt"
        wordlist.write_text("admin\n")

        cmd = _build_ffuf_command(
            target="http://127.0.0.1:8000",
            wordlist=str(wordlist),
            output_file=tmp_path / "out.json",
            ffuf_bin="/usr/bin/ffuf",
        )

        assert cmd[0] == "/usr/bin/ffuf"
        assert "-w" in cmd
        assert str(wordlist) in cmd
        assert "-t" in cmd and cmd[cmd.index("-t") + 1] == "20"
        assert "-rate" in cmd and cmd[cmd.index("-rate") + 1] == "50"
        assert "-mc" in cmd and cmd[cmd.index("-mc") + 1] == FFUF_MATCH_CODES
        assert "-maxtime" in cmd and cmd[cmd.index("-maxtime") + 1] == "300"
        # no shell metacharacters are introduced
        assert not any(";" in arg or "|" in arg for arg in cmd)


class TestWordlistFlow:
    def test_wordlist_from_app_config(self, monkeypatch, tmp_path):
        wordlist = tmp_path / "configured.txt"
        wordlist.write_text("a\n")

        monkeypatch.setattr(
            app_config, "load_app_config",
            lambda *a, **k: {"wordlists": {"web_content": str(wordlist)}},
        )

        resolved = endpoint_scan._resolve_wordlist()
        assert resolved == wordlist

    def test_missing_wordlist_returns_none(self, monkeypatch, tmp_path):
        monkeypatch.setattr(
            app_config, "load_app_config",
            lambda *a, **k: {"wordlists": {"web_content": str(tmp_path / "nope.txt")}},
        )
        assert endpoint_scan._resolve_wordlist() is None

    def test_broken_config_falls_back_to_default(self, monkeypatch):
        def broken(*a, **k):
            raise ValueError("bad yaml")

        monkeypatch.setattr(app_config, "load_app_config", broken)
        resolved = endpoint_scan._resolve_wordlist()
        # falls back to the config-module default (may or may not exist on
        # disk; the flow just must not crash)
        if resolved is not None:
            assert resolved.is_file()


class TestSingleInvocation:
    @pytest.mark.asyncio
    async def test_run_tool_called_exactly_once_per_host(self, monkeypatch, tmp_path):
        wordlist = tmp_path / "words.txt"
        wordlist.write_text("admin\n")
        output_file = tmp_path / "out.json"

        fixture = json.loads(FIXTURE.read_text())
        (tmp_path / "ffuf-results.json").write_text(json.dumps(fixture))

        monkeypatch.setattr(
            app_config, "load_app_config",
            lambda *a, **k: {"wordlists": {"web_content": str(wordlist)}},
        )
        from utils.tool_runner import ToolMissingError

        monkeypatch.setattr(
            endpoint_scan,
            "resolve_binary",
            lambda *a, **k: str(tmp_path / "fake-ffuf"),
        )

        calls: list[list] = []

        async def fake_run_tool(*args, **kwargs):
            calls.append(kwargs.get("cmd") or args[0])
            return ""

        monkeypatch.setattr(endpoint_scan, "run_tool", fake_run_tool)

        # discover_endpoints writes to its own tempdir; make run_tool's
        # caller find the fixture file by pre-creating output files.
        import tempfile

        class FakeTempDir:
            def __init__(self, *args, **kwargs):
                pass

            def __enter__(self):
                return tmp_path

            def __exit__(self, *args):
                return False

        monkeypatch.setattr(
            endpoint_scan.tempfile, "TemporaryDirectory", FakeTempDir
        )

        result = await discover_endpoints(["http://127.0.0.1:8000"])

        assert len(calls) == 1, f"run_tool must fire exactly once per host, got {len(calls)}"
        assert result.endpoints, "fixture endpoints parsed"

    @pytest.mark.asyncio
    async def test_no_wordlist_is_a_visible_failure(self, monkeypatch, tmp_path):
        monkeypatch.setattr(
            app_config, "load_app_config", lambda *a, **k: {"wordlists": {}}
        )

        import utils.app_config
        import config as config_module

        # point the default wordlist at a nonexistent path for this test
        monkeypatch.setattr(
            endpoint_scan, "DEFAULT_WORDLIST", str(tmp_path / "missing.txt")
        )

        calls: list = []

        async def fake_run_tool(*args, **kwargs):
            calls.append(kwargs)
            return ""

        monkeypatch.setattr(endpoint_scan, "run_tool", fake_run_tool)

        with pytest.raises(ToolExecutionError, match="wordlist"):
            await discover_endpoints(["http://127.0.0.1:8000"])

        assert calls == []

    @pytest.mark.asyncio
    async def test_missing_binary_is_a_visible_failure(self, monkeypatch):
        from utils.tool_runner import ToolMissingError

        def missing(*a, **k):
            raise ToolMissingError("ffuf", "binary not found (tried: x)")

        monkeypatch.setattr(endpoint_scan, "resolve_binary", missing)
        calls: list = []

        async def fake_run_tool(*args, **kwargs):
            calls.append(kwargs)
            return ""

        monkeypatch.setattr(endpoint_scan, "run_tool", fake_run_tool)

        with pytest.raises(ToolMissingError, match="binary not found"):
            await discover_endpoints(["http://127.0.0.1:8000"])

        assert calls == []


class TestParse:
    def test_fixture_parses(self):
        endpoints = _parse_ffuf_output(FIXTURE.read_text())
        assert len(endpoints) == 5
        assert endpoints[0].url == "http://127.0.0.1:8000/admin"
        assert endpoints[0].status_code == 301

    def test_malformed_output_returns_empty(self):
        assert _parse_ffuf_output("{not json") == []
        assert _parse_ffuf_output("") == []
        assert _parse_ffuf_output("[1,2,3]") == []
