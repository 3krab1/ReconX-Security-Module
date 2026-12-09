import os
from unittest.mock import patch

import pytest

from adapters.base import ScanContext
from adapters.naabu import NaabuAdapter
from core.naabu_scan import _parse_naabu_output, build_naabu_command
from core.dedup import dedupe
from schemas import NormalizedFinding, ScanType, ScanMode
from utils.target_validation import validate_target
from utils.tool_runner import ToolMissingError, ProcessOutcome, ToolExecutionError


def ctx(target="127.0.0.1", **extra):
    return ScanContext(target=target, spec=validate_target(target), timeout=10, extra=extra)


def test_build_command():
    cmd = build_naabu_command("/usr/bin/naabu", "127.0.0.1", "80,443")
    assert cmd == ["/usr/bin/naabu", "-host", "127.0.0.1", "-json", "-silent", "-p", "80,443"]


def test_parse_empty():
    assert _parse_naabu_output("") == []
    assert _parse_naabu_output("not json\n") == []


def test_parse_success():
    out = '{"ip":"127.0.0.1","port":80,"protocol":"tcp"}\n'
    res = _parse_naabu_output(out)
    assert res == [{"host": "127.0.0.1", "ip": "127.0.0.1", "port": 80, "protocol": "tcp"}]


def test_missing_binary(monkeypatch):
    adapter = NaabuAdapter()
    with patch.object(NaabuAdapter, "binary_candidates", ["", "/no/naabu"]):
        avail = __import__("asyncio").get_event_loop().run_until_complete(adapter.is_available()) if False else None
    # simpler: run async via pytest-asyncio not needed; call is_available with new loop
    import asyncio
    availability = asyncio.run(adapter.is_available()) if False else None
    # Actually patch candidates and run
    with patch.object(NaabuAdapter, "binary_candidates", ("", "/no/naabu")):
        availability = asyncio.run(NaabuAdapter().is_available())
    assert not availability.available


def test_custom_binary_path():
    import asyncio
    with patch("core.naabu_scan.resolve_binary", return_value="/custom/naabu"):
        adapter = NaabuAdapter()
        # build_command uses provided bin_path directly
        cmd = adapter.build_command(ctx(), "/custom/naabu")
        assert cmd[0] == "/custom/naabu"


def test_env_override(monkeypatch):
    monkeypatch.setenv("RECONX_NAABU_BIN", "/env/naabu")
    # config reads env at import; re-import
    import importlib, config
    importlib.reload(config)
    assert config.NAABU_BIN == "/env/naabu"


@pytest.mark.asyncio
async def test_run_missing_binary():
    adapter = NaabuAdapter()
    with patch.object(NaabuAdapter, "binary_candidates", ("", "/no/naabu")):
        record = await adapter.run(ctx())
    assert record.error_kind == "missing"


@pytest.mark.asyncio
async def test_run_success(monkeypatch):
    async def fake_record(*a, **k):
        return ProcessOutcome(stdout='{"ip":"127.0.0.1","port":8080,"protocol":"tcp"}\n')
    with patch.object(NaabuAdapter, "binary_candidates", ("/usr/bin/true",)), \
         patch("adapters.base.run_tool_record", fake_record):
        record = await NaabuAdapter().run(ctx())
    assert record.ok
    assert record.parsed and record.parsed[0]["port"] == 8080


@pytest.mark.asyncio
async def test_timeout():
    async def fake_record(*a, **k):
        return ProcessOutcome(timed_out=True, error=ToolExecutionError("naabu", "timed out", kind="timeout"))
    with patch.object(NaabuAdapter, "binary_candidates", ("/usr/bin/true",)), \
         patch("adapters.base.run_tool_record", fake_record):
        record = await NaabuAdapter().run(ctx())
    assert record.error_kind == "timeout"


def test_normalization():
    from core.normalization import normalize_naabu_output
    recs = normalize_naabu_output(
        [{"host": "h", "ip": "1.1.1.1", "port": 80, "protocol": "tcp"}],
        "h", "s1",
    )
    assert recs[0].source_tool == "naabu"
    assert recs[0].finding_type == "port"


def test_dedup_with_nmap():
    a = NormalizedFinding(source_tool="naabu", finding_type="port", ip="1.1.1.1", port=80, protocol="tcp", sources=["naabu"])
    b = NormalizedFinding(source_tool="nmap", finding_type="port", ip="1.1.1.1", port=80, protocol="tcp", service="http", sources=["nmap"])
    out = dedupe([a, b])
    assert len(out) == 1
    assert set(out[0].sources) == {"naabu", "nmap"}
    assert out[0].service == "http"


@pytest.mark.asyncio
async def test_orchestrator_feeds_naabu_ports_to_nmap(monkeypatch):
    import core.orchestrator as orch
    captured = {}

    async def fake_naabu(*a, **k):
        return [{"host": "127.0.0.1", "ip": "127.0.0.1", "port": 8080, "protocol": "tcp"}]

    async def fake_nmap(target, deep_scan=False, ports=None, **k):
        captured["ports"] = ports
        from schemas import HostResult
        return []

    async def noop_dns(*a, **k):
        from schemas import DNSResult
        return DNSResult(domain="example.com")

    async def noop(*a, **k):
        return []
    monkeypatch.setattr(orch, "scan_ports", fake_naabu)
    monkeypatch.setattr(orch, "scan_network", fake_nmap)
    monkeypatch.setattr(orch, "fingerprint_technologies", noop)
    monkeypatch.setattr(orch, "crawl_endpoints", noop)
    from schemas import EndpointDiscoveryResult
    async def noop_ed(*a, **k):
        return EndpointDiscoveryResult()
    monkeypatch.setattr(orch, "discover_endpoints", noop_ed)
    monkeypatch.setattr(orch, "discover_directories", noop)
    monkeypatch.setattr(orch, "run_nuclei", noop)
    from core.orchestrator import run_scan
    from schemas import ScanType, ScanMode
    await run_scan("127.0.0.1", ScanType.FULL, mode_override=ScanMode.ACTIVE, i_am_authorized=True, interactive=False, authorize=True)
    assert captured.get("ports") == "8080"


@pytest.mark.asyncio
async def test_passive_mode_does_not_run_naabu(monkeypatch):
    import core.orchestrator as orch
    calls = []
    async def guard(*a, **k):
        calls.append(1)
        raise AssertionError("naabu ran in passive mode")
    async def noop(*a, **k):
        from schemas import DNSResult
        return DNSResult(domain="example.com")
    async def noop_list(*a, **k):
        return []
    monkeypatch.setattr(orch, "scan_ports", guard)
    monkeypatch.setattr(orch, "enumerate_dns", noop)
    monkeypatch.setattr(orch, "enumerate_subdomains", noop_list)
    monkeypatch.setattr(orch, "enumerate_subdomains_amass", noop_list)
    from core.orchestrator import run_scan
    report = await run_scan("example.com", ScanType.WEB, mode_override=ScanMode.PASSIVE, i_am_authorized=True, interactive=False, authorize=True)
    assert calls == []