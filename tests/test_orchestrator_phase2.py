"""
Phase 2 stabilization tests: orchestrator behavior.

Passive-mode enforcement (no active probes), partial-failure tolerance,
deadline propagation, and cooperative cancellation. Engine functions are
mocked subprocesses are NOT executed here (covered in test_tool_runner).
"""

import asyncio
from unittest.mock import patch

import pytest

import core.orchestrator as orch
from core.orchestrator import run_scan
from schemas import DNSResult, ScanMode, ScanStatus, ScanType
from schemas import Subdomain
import utils.app_config as _app_config


async def make_dns(*args, **kwargs):
    return DNSResult(domain="example.com")


def make_web(names):
    return [Subdomain(name=n) for n in names]


@pytest.fixture(autouse=True)
def no_config_gate(monkeypatch):
    """Satisfy the allow_any_target lookup without touching disk config."""
    monkeypatch.setattr(
        _app_config, "get_cached_app_config",
        lambda: {"allow_any_target": False},
    )


@pytest.mark.asyncio
async def test_passive_never_runs_active_engines():
    """Passive mode must not trigger httpx/nuclei/ffuf/nmap even for FULL."""
    calls = []

    async def guard(*a, **k):
        calls.append(a[0] if a else k)
        raise AssertionError("active engine was invoked in passive mode")

    with patch.object(orch, "enumerate_dns", make_dns), \
         patch.object(orch, "enumerate_subdomains", _names("a.example.com")), \
         patch.object(orch, "enumerate_subdomains_amass", _names()), \
         patch.object(orch, "probe_live_hosts", guard), \
         patch.object(orch, "discover_endpoints", guard), \
         patch.object(orch, "run_nuclei", guard), \
         patch.object(orch, "scan_network", guard):
        report = await run_scan(
            "example.com", ScanType.FULL, scan_id="p-1",
            mode_override=ScanMode.PASSIVE,
            interactive=False, authorize=True, i_am_authorized=True,
        )

    assert calls == [], f"active engines ran: {calls}"
    assert report.status == ScanStatus.DONE
    assert report.web is not None and len(report.web.subdomains) == 1


@pytest.mark.asyncio
async def test_active_engines_called_in_order():
    order = []

    def recorder(name, return_value):
        async def _call(*args, **kwargs):
            order.append(name)
            return return_value
        return _call

    live = make_web(["a.example.com"]) 
    for sub in live:
        sub.http_status = 200
        sub.url = "http://a.example.com"

    from schemas import EndpointDiscoveryResult, Finding

    with patch.object(orch, "enumerate_dns", recorder("dns", DNSResult(domain="example.com"))), \
         patch.object(orch, "enumerate_subdomains", recorder("subfinder", ["a.example.com"])), \
         patch.object(orch, "enumerate_subdomains_amass", recorder("amass", [])), \
         patch.object(orch, "scan_ports", recorder("naabu", [])), \
         patch.object(orch, "probe_live_hosts", recorder("httpx", live)), \
         patch.object(orch, "fingerprint_technologies", recorder("whatweb", [])), \
         patch.object(orch, "crawl_endpoints", recorder("katana", [])), \
         patch.object(orch, "discover_endpoints", recorder("ffuf", EndpointDiscoveryResult())), \
         patch.object(orch, "discover_directories", recorder("gobuster", [])), \
         patch.object(orch, "run_nuclei", recorder("nuclei", [])), \
         patch.object(orch, "scan_network", recorder("nmap", [])):
        report = await run_scan(
            "example.com", ScanType.FULL, scan_id="a-1",
            mode_override=ScanMode.ACTIVE,
            interactive=False, authorize=True, i_am_authorized=True,
        )

    assert report.status == ScanStatus.DONE
    assert order == ["dns", "subfinder", "amass", "httpx", "whatweb", "katana", "ffuf", "gobuster", "nuclei", "naabu", "nmap"]
    # inputs handed to http probing are validated names
    assert report.web.subdomains[0].http_status == 200


@pytest.mark.asyncio
async def test_stage_failure_does_not_stop_pipeline():
    async def boom(*a, **k):
        raise RuntimeError("tool exploded")

    with patch.object(orch, "enumerate_dns", boom), \
         patch.object(orch, "enumerate_subdomains", _names("a.example.com")), \
         patch.object(orch, "enumerate_subdomains_amass", boom):
        report = await run_scan(
            "example.com", ScanType.WEB, scan_id="f-1",
            mode_override=ScanMode.PASSIVE,
            interactive=False, authorize=True, i_am_authorized=True,
        )

    # degraded scan must not read as a clean success
    assert report.status == ScanStatus.PARTIAL
    assert any("DNS enumeration failed" in e for e in report.errors)
    assert any("Amass failed" in e for e in report.errors)
    # subfinder result survived both failures
    assert report.web.subdomains[0].name == "a.example.com"


@pytest.mark.asyncio
async def test_deadline_stops_slow_stage_and_skip_followers():
    """Once the deadline expires, the slow stage is stopped, later
    stages are skipped instantly, and the report still completes."""
    async def slow(*a, **k):
        await asyncio.sleep(5)
        return await make_dns()

    with patch.object(orch, "enumerate_dns", slow), \
         patch.object(orch, "enumerate_subdomains", _names("a.example.com")), \
         patch.object(orch, "enumerate_subdomains_amass", _names()):
        import time

        t0 = time.monotonic()
        report = await run_scan(
            "example.com", ScanType.WEB, scan_id="d-1",
            mode_override=ScanMode.PASSIVE,
            deadline_seconds=0.6,
            interactive=False, authorize=True, i_am_authorized=True,
        )
        elapsed = time.monotonic() - t0

    assert elapsed < 3, f"deadline did not bound the scan ({elapsed:.1f}s)"
    assert any(
        "DNS enumeration" in e and "deadline" in e for e in report.errors
    ), report.errors
    # follower stages hit the same exhausted deadline instead of running
    assert any(
        "Subfinder" in e and "deadline" in e for e in report.errors
    ), report.errors
    assert report.status == ScanStatus.PARTIAL
    assert report.web is not None and report.web.subdomains == []


@pytest.mark.asyncio
async def test_cancellation_event_between_stages():
    event = asyncio.Event()
    enumerated: list = []

    async def dns_ok(*a, **k):
        return make_dns()

    async def count_amass(*a, **k):
        enumerated.append(1)
        return []

    with patch.object(orch, "enumerate_dns", dns_ok), \
         patch.object(orch, "enumerate_subdomains", _names("a.example.com")), \
         patch.object(orch, "enumerate_subdomains_amass", count_amass):
        event.set()
        report = await run_scan(
            "example.com", ScanType.WEB, scan_id="c-1",
            mode_override=ScanMode.PASSIVE,
            cancel_event=event,
            interactive=False, authorize=True, i_am_authorized=True,
        )

    assert report.status == ScanStatus.CANCELLED
    assert any("cancel" in e.lower() for e in report.errors)
    assert enumerated == [], "amass ran after cancellation"


@pytest.mark.asyncio
async def test_scope_refusal_blocks_all_engines(monkeypatch):
    """When the guard refuses, no engine may run at all."""
    calls = []

    async def guard(*a, **k):
        calls.append(1)
        raise AssertionError("engine ran after refusal")

    with patch.object(orch, "enumerate_dns", guard), \
         patch.object(orch, "scan_network", guard):
        report = await run_scan(
            "example.com", ScanType.FULL, scan_id="r-1", interactive=False,
        )

    assert report.status == ScanStatus.FAILED
    assert calls == []
    assert any("Scope guard refused" in e for e in report.errors)


@pytest.mark.asyncio
async def test_exhausted_deadline_creates_no_unawaited_coroutines():
    """
    Regression: with an exhausted deadline, later stages must be skipped
    WITHOUT creating their coroutine objects at all. Creating-then-never-
    awaiting them would emit 'coroutine was never awaited' warnings.
    """
    import gc
    import warnings

    async def slow(*a, **k):
        await asyncio.sleep(0.3)
        return make_dns()

    with patch.object(orch, "enumerate_dns", slow), \
         patch.object(orch, "enumerate_subdomains", _names("a.example.com")), \
         patch.object(orch, "enumerate_subdomains_amass", _names()):
        # The deadline (0.05s) expires while DNS still runs, so every
        # follower hits the exhausted-deadline skip path.
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            report = await run_scan(
                "example.com", ScanType.WEB, scan_id="gc-1",
                mode_override=ScanMode.PASSIVE,
                deadline_seconds=0.05,
                interactive=False, authorize=True, i_am_authorized=True,
            )
        gc.collect()

    never_awaited = [
        w for w in caught
        if issubclass(w.category, RuntimeWarning)
        and "never awaited" in str(w.message)
    ]
    assert not never_awaited, [
        str(w.message) for w in never_awaited
    ]
    assert report.status == ScanStatus.PARTIAL


@pytest.mark.asyncio
async def test_config_deny_private_targets_is_enforced(monkeypatch):
    """deny_private_targets from config.yaml must apply to direct
    run_scan() callers, not only the API."""
    monkeypatch.setattr(
        _app_config, "get_cached_app_config",
        lambda: {
            "allow_any_target": True,
            "deny_private_targets": True,
            "scope_file": "",
        },
    )
    calls = []

    async def guard(*a, **k):
        calls.append(1)
        raise AssertionError("engine ran for a denied private target")

    with patch.object(orch, "enumerate_dns", guard), \
         patch.object(orch, "scan_network", guard):
        report = await run_scan(
            "127.0.0.1", ScanType.FULL, scan_id="priv-1",
            mode_override=ScanMode.ACTIVE,
            interactive=False, authorize=True,
        )

    assert report.status == ScanStatus.FAILED
    assert calls == []
    assert any("denied by policy" in e for e in report.errors)


@pytest.mark.asyncio
async def test_cli_authorize_false_does_not_prompt_twice(monkeypatch):
    """The interactive CLI confirms once; run_scan(authorize=False)
    must not ask the scope-guard prompt again, but still logs/uses the
    confirmation as an explicit authorization flag."""
    prompted = []

    def fail_prompt(label):
        prompted.append(label)
        raise AssertionError("scope-guard prompt was shown twice")

    monkeypatch.setattr("core.scope_guard._default_prompt", fail_prompt)

    with patch.object(orch, "enumerate_dns", make_dns), \
         patch.object(orch, "enumerate_subdomains", _names()), \
         patch.object(orch, "enumerate_subdomains_amass", _names()):
        report = await run_scan(
            "example.com", ScanType.WEB, scan_id="cli-1",
            mode_override=ScanMode.PASSIVE,
            authorize=False,
        )

    assert report.status == ScanStatus.DONE
    assert prompted == []


# ------------------------------------------------------------------ helpers

def _names(*names):
    async def _run(*a, **k):
        return list(names)
    return _run


@pytest.mark.asyncio
async def test_out_of_scope_subdomains_do_not_reach_normalized_findings():
    async def names(*args, **kwargs):
        return ["a.example.com", "evil.example.net", "example.com.evil.test"]

    with patch.object(orch, "enumerate_dns", make_dns), \
         patch.object(orch, "enumerate_subdomains", names), \
         patch.object(orch, "enumerate_subdomains_amass", _names()):
        report = await run_scan(
            "example.com", ScanType.WEB, scan_id="scope-1",
            mode_override=ScanMode.PASSIVE,
            interactive=False, authorize=True, i_am_authorized=True,
        )

    sub_findings = [
        f for f in report.normalized_findings
        if f.finding_type == "subdomain"
    ]
    assert [f.host for f in sub_findings] == ["a.example.com"]
    assert report.web is not None
    assert [s.name for s in report.web.subdomains] == ["a.example.com"]
