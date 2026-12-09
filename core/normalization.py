"""Tool-agnostic normalization helpers.

Convert engine/adapter outputs into ``NormalizedFinding`` records so the
rest of ReconX never depends on which CLI produced a field.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Iterable

from schemas import NormalizedFinding


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _nf(**kwargs: Any) -> NormalizedFinding:
    if "id" not in kwargs or kwargs.get("id") is None:
        kwargs["id"] = str(uuid.uuid4())
    if "discovered_at" not in kwargs or kwargs.get("discovered_at") is None:
        kwargs["discovered_at"] = _now()
    if "sources" not in kwargs or not kwargs.get("sources"):
        kwargs["sources"] = [kwargs.get("source_tool", "unknown")]
    return NormalizedFinding(**kwargs)


def normalize_dns_result(dns_result, target: str, scan_id: str) -> list[NormalizedFinding]:
    out: list[NormalizedFinding] = []
    if dns_result is None:
        return out
    for record in getattr(dns_result, "records", []) or []:
        out.append(
            _nf(
                scan_id=scan_id,
                target=target,
                asset=getattr(record, "name", None),
                asset_type="dns_record",
                finding_type="dns_record",
                value=getattr(record, "value", None),
                host=getattr(record, "name", None),
                source_tool="dig",
                metadata={
                    "record_type": getattr(record, "record_type", None),
                    "ttl": getattr(record, "ttl", None),
                },
            )
        )
    return out


def normalize_subdomains(subdomains, target: str, scan_id: str, source_tool: str) -> list[NormalizedFinding]:
    out: list[NormalizedFinding] = []
    for sub in subdomains or []:
        name = getattr(sub, "name", None) if not isinstance(sub, dict) else sub.get("name")
        ip = getattr(sub, "resolved_ip", None) if not isinstance(sub, dict) else sub.get("resolved_ip")
        status = getattr(sub, "http_status", None) if not isinstance(sub, dict) else sub.get("http_status")
        techs = getattr(sub, "technologies", []) if not isinstance(sub, dict) else sub.get("technologies", [])
        url = getattr(sub, "url", None) if not isinstance(sub, dict) else sub.get("url")
        out.append(
            _nf(
                scan_id=scan_id,
                target=target,
                asset=name,
                asset_type="subdomain",
                finding_type="subdomain",
                value=name,
                host=name,
                ip=ip,
                url=url,
                status_code=status,
                source_tool=source_tool,
                metadata={"technologies": techs or []},
            )
        )
    return out


def normalize_network_hosts(hosts, target: str, scan_id: str, source_tool: str) -> list[NormalizedFinding]:
    out: list[NormalizedFinding] = []
    for host in hosts or []:
        ip = getattr(host, "ip", None) if not isinstance(host, dict) else host.get("ip")
        hostname = getattr(host, "hostname", None) if not isinstance(host, dict) else host.get("hostname")
        os_guess = getattr(host, "os_guess", None) if not isinstance(host, dict) else host.get("os_guess")
        ports = getattr(host, "ports", []) if not isinstance(host, dict) else host.get("ports", [])
        if not ports:
            out.append(
                _nf(
                    scan_id=scan_id,
                    target=target,
                    asset=ip or hostname,
                    asset_type="host",
                    finding_type="host",
                    value=ip or hostname,
                    host=hostname,
                    ip=ip,
                    source_tool=source_tool,
                    metadata={"os_guess": os_guess},
                )
            )
        for port in ports or []:
            pnum = getattr(port, "port", None) if not isinstance(port, dict) else port.get("port")
            proto = getattr(port, "protocol", "tcp") if not isinstance(port, dict) else port.get("protocol", "tcp")
            service = getattr(port, "service", None) if not isinstance(port, dict) else port.get("service")
            product = getattr(port, "product", None) if not isinstance(port, dict) else port.get("product")
            version = getattr(port, "version", None) if not isinstance(port, dict) else port.get("version")
            state = getattr(port, "state", None) if not isinstance(port, dict) else port.get("state")
            reason = getattr(port, "reason", None) if not isinstance(port, dict) else port.get("reason")
            extra_info = getattr(port, "extra_info", None) if not isinstance(port, dict) else port.get("extra_info")
            tunnel = getattr(port, "tunnel", None) if not isinstance(port, dict) else port.get("tunnel")
            cpe = getattr(port, "cpe", None) if not isinstance(port, dict) else port.get("cpe")
            scripts = getattr(port, "scripts", None) if not isinstance(port, dict) else port.get("scripts")
            out.append(
                _nf(
                    scan_id=scan_id,
                    target=target,
                    asset=f"{ip or hostname}:{pnum}",
                    asset_type="port",
                    finding_type="port",
                    value=f"{pnum}/{proto}",
                    host=hostname,
                    ip=ip,
                    port=pnum,
                    protocol=proto,
                    service=service,
                    technology=product,
                    version=version,
                    source_tool=source_tool,
                    metadata={
                        "state": state,
                        "reason": reason,
                        "product": product,
                        "extra_info": extra_info,
                        "tunnel": tunnel,
                        "cpe": cpe or [],
                        "scripts": scripts or [],
                        "os_guess": os_guess,
                    },
                )
            )
    return out


def normalize_nuclei_findings(findings, target: str, scan_id: str) -> list[NormalizedFinding]:
    out: list[NormalizedFinding] = []
    for f in findings or []:
        matched = getattr(f, "matched_at", None) if not isinstance(f, dict) else f.get("matched_at")
        sev = getattr(f, "severity", None) if not isinstance(f, dict) else f.get("severity")
        tid = getattr(f, "template_id", None) if not isinstance(f, dict) else f.get("template_id")
        desc = getattr(f, "description", None) if not isinstance(f, dict) else f.get("description")
        src = getattr(f, "source_tool", "nuclei") if not isinstance(f, dict) else f.get("source_tool", "nuclei")
        meta = getattr(f, "metadata", None) if not isinstance(f, dict) else f.get("metadata")
        if not isinstance(meta, dict):
            meta = {}
        merged_meta = dict(meta)
        if merged_meta.get("template_id") is None:
            merged_meta["template_id"] = tid
        if merged_meta.get("description") is None:
            merged_meta["description"] = desc
        out.append(
            _nf(
                scan_id=scan_id,
                target=target,
                asset=matched,
                asset_type="finding",
                finding_type="vulnerability_signal",
                value=matched,
                url=matched,
                source_tool=src,
                severity=sev,
                verification_status="potential",
                metadata=merged_meta,
            )
        )
    return out


def normalize_naabu_output(results, target: str, scan_id: str) -> list[NormalizedFinding]:
    out: list[NormalizedFinding] = []
    for r in results or []:
        host = r.get("host") if isinstance(r, dict) else None
        ip = r.get("ip") if isinstance(r, dict) else None
        port = r.get("port") if isinstance(r, dict) else None
        proto = (r.get("protocol") if isinstance(r, dict) else None) or "tcp"
        out.append(
            _nf(
                scan_id=scan_id,
                target=target,
                asset=f"{host or ip}:{port}",
                asset_type="port",
                finding_type="port",
                value=f"{port}/{proto}",
                host=host,
                ip=ip,
                port=port,
                protocol=proto,
                source_tool="naabu",
                metadata={"state": "open"},
            )
        )
    return out


def normalize_whatweb_output(results, target: str, scan_id: str) -> list[NormalizedFinding]:
    out: list[NormalizedFinding] = []
    for r in results or []:
        t = r.get("target") if isinstance(r, dict) else None
        status = r.get("http_status") if isinstance(r, dict) else None
        for tech in (r.get("technologies") or []) if isinstance(r, dict) else []:
            out.append(
                _nf(
                    scan_id=scan_id,
                    target=target,
                    asset=t,
                    asset_type="technology",
                    finding_type="technology",
                    value=tech.get("name"),
                    technology=tech.get("name"),
                    version=tech.get("version"),
                    url=t,
                    status_code=status,
                    source_tool="whatweb",
                    metadata={"strings": tech.get("strings", [])},
                )
            )
    return out


def normalize_katana_output(results, target: str, scan_id: str) -> list[NormalizedFinding]:
    out: list[NormalizedFinding] = []
    for r in results or []:
        url = r.get("url") if isinstance(r, dict) else None
        status = r.get("status_code") if isinstance(r, dict) else None
        ctype = r.get("content_type") if isinstance(r, dict) else None
        out.append(
            _nf(
                scan_id=scan_id,
                target=target,
                asset=url,
                asset_type="endpoint",
                finding_type="endpoint",
                value=url,
                url=url,
                status_code=status,
                source_tool="katana",
                metadata={"content_type": ctype},
            )
        )
    return out


def normalize_gobuster_output(results, target: str, scan_id: str) -> list[NormalizedFinding]:
    out: list[NormalizedFinding] = []
    for r in results or []:
        url = r.get("url") if isinstance(r, dict) else None
        status = r.get("status_code") if isinstance(r, dict) else None
        size = r.get("size") if isinstance(r, dict) else None
        path = r.get("path") if isinstance(r, dict) else None
        out.append(
            _nf(
                scan_id=scan_id,
                target=target,
                asset=url,
                asset_type="endpoint",
                finding_type="endpoint",
                value=url,
                url=url,
                path=path,
                status_code=status,
                source_tool="gobuster",
                metadata={"size": size},
            )
        )
    return out


def normalize_ffuf_endpoints(result, target: str, scan_id: str) -> list[NormalizedFinding]:
    out: list[NormalizedFinding] = []
    endpoints = getattr(result, "endpoints", None)
    if endpoints is None and isinstance(result, dict):
        endpoints = result.get("endpoints", [])
    for ep in endpoints or []:
        url = getattr(ep, "url", None) if not isinstance(ep, dict) else ep.get("url")
        status = getattr(ep, "status_code", None) if not isinstance(ep, dict) else ep.get("status_code")
        length = getattr(ep, "content_length", None) if not isinstance(ep, dict) else ep.get("content_length")
        redirect = getattr(ep, "redirect_location", None) if not isinstance(ep, dict) else ep.get("redirect_location")
        out.append(
            _nf(
                scan_id=scan_id,
                target=target,
                asset=url,
                asset_type="endpoint",
                finding_type="endpoint",
                value=url,
                url=url,
                status_code=status,
                source_tool="ffuf",
                metadata={"content_length": length, "redirect_location": redirect},
            )
        )
    return out


def normalize_amass_names(names, target: str, scan_id: str) -> list[NormalizedFinding]:
    out: list[NormalizedFinding] = []
    for name in names or []:
        out.append(
            _nf(
                scan_id=scan_id,
                target=target,
                asset=name,
                asset_type="subdomain",
                finding_type="subdomain",
                value=name,
                host=name,
                source_tool="amass",
            )
        )
    return out