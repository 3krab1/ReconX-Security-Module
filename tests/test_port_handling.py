"""Regression tests for user-specified port handling.

These tests assert the *actual arguments* handed to Nmap, Naabu, httpx,
and every web scanner. They do not touch the network.
"""

from __future__ import annotations

import asyncio
from contextlib import ExitStack
from unittest.mock import patch

import pytest

import core.orchestrator as orch
from core.orchestrator import run_scan
from schemas import (
    DNSResult,
    EndpointDiscoveryResult,
    HostResult,
    Port,
    ScanMode,
    ScanStatus,
    ScanType,
    Subdomain,
)
from utils.target_validation import InvalidTargetError, validate_target


def _host(port: int, state: str = "open", service: str = "http") -> list[HostResult]:
    return [
        HostResult(
            ip="127.0.0.1",
            hostname="127.0.0.1",
            ports=[
                Port(
                    port=port,
                    state=state,
                    service=service,
                    reason="syn-ack" if state == "open" else "no-response",
                )
            ],
        )
    ]


async def _run(
    target: str,
    *,
    scan_type: ScanType = ScanType.WEB,
    network_hosts=None,
    naabu_results=None,
    probe_status: int = 200,
    subdomain_names=None,
):
    """Run a scan with every engine mocked and capture argv/URLs."""
    captured = {
        "nmap": [],
        "naabu": [],
        "httpx": [],
        "whatweb": [],
        "katana": [],
        "ffuf": [],
        "gobuster": [],
        "nuclei": [],
    }

    if network_hosts is None:
        network_hosts = []

    if naabu_results is None:
        naabu_results = []

    if subdomain_names is None:
        subdomain_names = []

    async def nmap(*args, **kwargs):
        captured["nmap"].append({"args": args, "kwargs": kwargs})
        return network_hosts

    async def naabu(*args, **kwargs):
        captured["naabu"].append({"args": args, "kwargs": kwargs})
        return naabu_results

    async def httpx(urls):
        captured["httpx"].append(list(urls))
        return [
            Subdomain(
                name=url,
                url=url,
                http_status=probe_status,
            )
            for url in urls
        ]

    async def whatweb(urls):
        captured["whatweb"].append(list(urls))
        return []

    async def katana(urls):
        captured["katana"].append(list(urls))
        return []

    async def ffuf(urls):
        captured["ffuf"].append(list(urls))
        return EndpointDiscoveryResult()

    async def gobuster(urls):
        captured["gobuster"].append(list(urls))
        return []

    async def nuclei(urls):
        captured["nuclei"].append(list(urls))
        return []

    async def dns(*args, **kwargs):
        return DNSResult(domain="example.com")

    async def names(*args, **kwargs):
        return list(subdomain_names)

    with ExitStack() as stack:
        stack.enter_context(patch.object(orch, "scan_network", nmap))
        stack.enter_context(patch.object(orch, "scan_ports", naabu))
        stack.enter_context(patch.object(orch, "probe_live_hosts", httpx))
        stack.enter_context(patch.object(orch, "fingerprint_technologies", whatweb))
        stack.enter_context(patch.object(orch, "crawl_endpoints", katana))
        stack.enter_context(patch.object(orch, "discover_endpoints", ffuf))
        stack.enter_context(patch.object(orch, "discover_directories", gobuster))
        stack.enter_context(patch.object(orch, "run_nuclei", nuclei))
        stack.enter_context(patch.object(orch, "enumerate_dns", dns))
        stack.enter_context(patch.object(orch, "enumerate_subdomains", names))
        stack.enter_context(patch.object(orch, "enumerate_subdomains_amass", names))

        report = await run_scan(
            target,
            scan_type,
            mode_override=ScanMode.ACTIVE,
            i_am_authorized=True,
            interactive=False,
            authorize=True,
            deadline_seconds=30,
        )

    return report, captured


def _all_web_urls(captured):
    return (
        captured["httpx"]
        + captured["whatweb"]
        + captured["katana"]
        + captured["ffuf"]
        + captured["gobuster"]
        + captured["nuclei"]
    )


def _assert_every_web_scanner_saw(captured, expected_url):
    for tool in (
        "httpx",
        "whatweb",
        "katana",
        "ffuf",
        "gobuster",
        "nuclei",
    ):
        assert captured[tool], f"{tool} was not called"
        assert expected_url in captured[tool][-1], (
            f"{tool} received {captured[tool][-1]!r}, "
            f"expected {expected_url!r}"
        )


# ---------------------------------------------------------------- open ports


def test_bare_ip_port_5000_reaches_every_web_scanner():
    report, captured = asyncio.run(
        _run("127.0.0.1:5000", network_hosts=_host(5000))
    )

    assert report.status == ScanStatus.DONE, report.errors
    assert report.target == "127.0.0.1:5000"
    assert {
        finding.target for finding in report.normalized_findings
    } == {"127.0.0.1:5000"}
    assert any(
        item.tool == "httpx" and item.status == "SUCCESS"
        for item in report.tool_results
    )
    assert captured["naabu"] == [], "Naabu must not discover other ports"
    assert captured["nmap"], "Nmap must scan the requested port"
    assert captured["nmap"][0]["kwargs"].get("ports") == "5000"
    assert "--top-ports=1000" not in captured["nmap"][0]["args"]
    _assert_every_web_scanner_saw(captured, "http://127.0.0.1:5000")


def test_bare_ip_port_3000_reaches_every_web_scanner():
    report, captured = asyncio.run(
        _run("127.0.0.1:3000", network_hosts=_host(3000))
    )

    assert report.status == ScanStatus.DONE, report.errors
    assert captured["nmap"][0]["kwargs"].get("ports") == "3000"
    _assert_every_web_scanner_saw(captured, "http://127.0.0.1:3000")


def test_domain_https_port_8443_reaches_every_web_scanner():
    report, captured = asyncio.run(
        _run(
            "example.com:8443",
            network_hosts=_host(8443, service="https"),
        )
    )

    assert report.status == ScanStatus.DONE, report.errors
    assert report.target == "example.com:8443"
    assert captured["naabu"] == []
    assert captured["nmap"][0]["kwargs"].get("ports") == "8443"
    _assert_every_web_scanner_saw(captured, "https://example.com:8443")


def test_explicit_http_scheme_is_preserved():
    report, captured = asyncio.run(
        _run(
            "http://127.0.0.1:8080",
            network_hosts=_host(8080),
        )
    )

    assert report.target == "http://127.0.0.1:8080"
    assert captured["nmap"][0]["kwargs"].get("ports") == "8080"
    _assert_every_web_scanner_saw(captured, "http://127.0.0.1:8080")


def test_explicit_https_scheme_is_preserved():
    report, captured = asyncio.run(
        _run(
            "https://127.0.0.1:9443",
            network_hosts=_host(9443, service="https"),
        )
    )

    assert report.target == "https://127.0.0.1:9443"
    assert captured["nmap"][0]["kwargs"].get("ports") == "9443"
    _assert_every_web_scanner_saw(captured, "https://127.0.0.1:9443")


def test_full_scan_explicit_port_runs_nmap_once_and_skips_naabu():
    report, captured = asyncio.run(
        _run(
            "127.0.0.1:5000",
            scan_type=ScanType.FULL,
            network_hosts=_host(5000),
        )
    )

    assert report.status == ScanStatus.DONE, report.errors
    assert captured["naabu"] == []
    assert len(captured["nmap"]) == 1
    assert captured["nmap"][0]["kwargs"].get("ports") == "5000"
    _assert_every_web_scanner_saw(captured, "http://127.0.0.1:5000")


def test_domain_explicit_port_applies_to_in_scope_subdomains_only():
    report, captured = asyncio.run(
        _run(
            "example.com:8443",
            network_hosts=_host(8443, service="https"),
            subdomain_names=["www.example.com", "evil.com"],
        )
    )

    assert report.status == ScanStatus.DONE, report.errors
    seen = [url for batch in captured["httpx"] for url in batch]
    assert "https://example.com:8443" in seen
    assert "https://www.example.com:8443" in seen
    assert all("evil.com" not in url for url in seen)
    _assert_every_web_scanner_saw(captured, "https://example.com:8443")


# ------------------------------------------------------- closed / filtered


def test_closed_requested_port_is_reported_and_web_scanners_are_skipped():
    report, captured = asyncio.run(
        _run(
            "127.0.0.1:5000",
            network_hosts=_host(5000, state="closed", service=None),
        )
    )

    assert report.status == ScanStatus.DONE, report.errors
    assert captured["naabu"] == []
    assert _all_web_urls(captured) == []
    assert any(
        result.tool == "Nuclei"
        and result.status == "SKIPPED"
        and "5000" in (result.error or "")
        for result in report.tool_results
    ), report.tool_results
    assert "5000" in report.target


def test_filtered_requested_port_is_reported_and_web_scanners_are_skipped():
    report, captured = asyncio.run(
        _run(
            "127.0.0.1:5000",
            network_hosts=_host(5000, state="filtered", service=None),
        )
    )

    assert captured["naabu"] == []
    assert _all_web_urls(captured) == []
    assert any(
        result.status == "SKIPPED"
        and "filtered" in (result.error or "")
        for result in report.tool_results
    ), report.tool_results


def test_non_http_service_skips_web_scanners_with_reason():
    report, captured = asyncio.run(
        _run(
            "127.0.0.1:5000",
            network_hosts=_host(5000, service="ssh"),
        )
    )

    assert captured["naabu"] == []
    assert _all_web_urls(captured) == []
    assert any(
        result.tool == "WhatWeb"
        and result.status == "SKIPPED"
        and "not HTTP/HTTPS" in (result.error or "")
        for result in report.tool_results
    ), report.tool_results


# ------------------------------------------------------- no explicit port


def test_no_explicit_port_keeps_discovery_behavior():
    report, captured = asyncio.run(
        _run(
            "127.0.0.1",
            scan_type=ScanType.WEB,
            naabu_results=[{"host": "127.0.0.1", "port": 8080, "protocol": "tcp"}],
            network_hosts=[],
        )
    )

    assert report.status == ScanStatus.DONE, report.errors
    assert captured["naabu"], "Naabu should run when no port is supplied"
    assert captured["nmap"] == [], "WEB scan should not run Nmap"
    _assert_every_web_scanner_saw(captured, "http://127.0.0.1:8080")


def test_full_scan_no_explicit_port_uses_naabu_ports_for_nmap():
    report, captured = asyncio.run(
        _run(
            "127.0.0.1",
            scan_type=ScanType.FULL,
            naabu_results=[{"host": "127.0.0.1", "port": 8080, "protocol": "tcp"}],
            network_hosts=_host(8080),
        )
    )

    assert captured["naabu"], "Naabu should run when no port is supplied"
    assert captured["nmap"][0]["kwargs"].get("ports") == "8080"


# ----------------------------------------------------------- invalid ports


@pytest.mark.parametrize("target", ["127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:abc"])
def test_invalid_ports_are_rejected(target):
    with pytest.raises(InvalidTargetError):
        validate_target(target)


def test_display_preserves_port_and_scheme():
    assert validate_target("127.0.0.1:5000").display == "127.0.0.1:5000"
    assert validate_target("https://example.com:8443").display == (
        "https://example.com:8443"
    )
    assert validate_target("127.0.0.1:5000").raw == "127.0.0.1"


def test_nmap_plain_http_service_on_8443_keeps_http_scheme():
    report, captured = asyncio.run(
        _run(
            "example.com:8443",
            network_hosts=_host(8443, service="http"),
        )
    )

    assert report.status == ScanStatus.DONE, report.errors
    _assert_every_web_scanner_saw(captured, "http://example.com:8443")
