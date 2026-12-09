"""CLI reporting layer for ReconX."""

from __future__ import annotations

import io
import json
import sys
import textwrap
from collections import defaultdict
from datetime import datetime

from schemas import NormalizedFinding


def section(title: str) -> None:
    print("\n" + "=" * 90)
    print(f" {title}")
    print("=" * 90)


def print_table(headers, rows):
    if not rows:
        print("No results returned.")
        return

    rows = [[str(cell) for cell in row] for row in rows]
    widths = [
        max(len(str(h)), *(len(row[i]) for row in rows))
        for i, h in enumerate(headers)
    ]

    def print_row(row):
        print(" | ".join(str(v).ljust(widths[i]) for i, v in enumerate(row)))

    print_row(headers)
    print("-+-".join("-" * w for w in widths))
    for row in rows:
        print_row(row)


def _fmt_dt(value):
    if value is None:
        return "-"
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d %H:%M:%S")
    return str(value)


def _duration(start, finish):
    if start is None or finish is None:
        return "-"
    try:
        delta = (finish - start).total_seconds()
        return f"{delta:.2f}s"
    except Exception:
        return "-"


def _severity_label(value):
    v = (value or "informational").strip().lower()
    if v in ("info", "informational"):
        return "Informational"
    return v.capitalize()


def _normalized_identity(item):
    """Full identity used for display deduplication.

    The old key ignored metadata, so distinct Nuclei templates on the
    same URL collapsed to one line. Include the serialized metadata
    (which carries template/matcher/extracted values) while still
    merging byte-identical duplicates.
    """
    return (
        getattr(item, "source_tool", None),
        getattr(item, "finding_type", None),
        getattr(item, "asset", None),
        getattr(item, "host", None),
        getattr(item, "ip", None),
        getattr(item, "port", None),
        getattr(item, "url", None),
        getattr(item, "path", None),
        getattr(item, "status_code", None),
        getattr(item, "value", None),
        getattr(item, "severity", None),
        json.dumps(
            getattr(item, "metadata", {}) or {},
            sort_keys=True,
            default=str,
        ),
    )


def _target_info(report):
    target = report.target
    host = None
    ip = None
    port = None
    scheme = None

    try:
        if "://" in target:
            from urllib.parse import urlsplit

            parsed = urlsplit(target)
            scheme = parsed.scheme or None
            host = parsed.hostname
            port = parsed.port
        elif target.startswith("["):
            # Bracketed IPv6, optionally followed by :port.
            closing = target.find("]")
            if closing == -1:
                host = target
            else:
                host = target[1:closing]
                rest = target[closing + 1:]
                if rest.startswith(":") and rest[1:].isdigit():
                    port = int(rest[1:])
        elif target.count(":") == 1:
            h, _, p = target.partition(":")
            host = h
            if p.isdigit():
                port = int(p)
        else:
            host = target
    except (ValueError, TypeError):
        host = target

    # crude IP detection
    import ipaddress

    try:
        ipaddress.ip_address(host or "")
        ip = host
    except ValueError:
        ip = None

    return {
        "original": target,
        "normalized": target,
        "hostname": host if ip is None else None,
        "ip": ip,
        "url": target if scheme in {"http", "https"} else None,
        "protocol": scheme,
        "port": port,
    }

def print_report(report):
    section("ReconX - Security Assessment Report")

    # 1. Scan Overview
    section("[1] SCAN OVERVIEW")
    ti = _target_info(report)
    print(f"Project      : ReconX")
    print(f"Scan ID     : {report.scan_id}")
    print(f"Target      : {report.target}")
    print(f"Target type : {getattr(report, 'target_type', '-') or '-'}")
    print(f"Authorization: {getattr(report, 'authorization_source', '-') or '-'}")
    print(f"Scan type   : {report.scan_type}")
    print(f"Scan mode   : {report.mode}")
    print(f"Nmap depth  : {'Deep' if getattr(report, 'network_deep_scan', False) else 'Standard'}")
    print(f"Start time  : {_fmt_dt(report.started_at)}")
    print(f"Finish time : {_fmt_dt(report.finished_at)}")
    print(f"Duration    : {_duration(report.started_at, report.finished_at)}")
    print(f"Final status: {report.status}")

    # 2. Target Information
    section("[2] TARGET INFORMATION")
    for label, value in (
        ("Original target", ti["original"]),
        ("Normalized target", ti["normalized"]),
        ("Hostname", ti["hostname"]),
        ("IP address", ti["ip"]),
        ("URL", ti["url"]),
        ("Protocol", ti["protocol"]),
        ("Requested port", ti["port"]),
    ):
        if value is not None and value != "-":
            print(f"{label:<18}: {value}")

    # Show the actual state of the user-requested port, not just the
    # port number. This is what makes a closed/filtered result explicit.
    requested_port = ti.get("port")
    if requested_port is not None and report.network is not None:
        observed = None
        for host in report.network.hosts:
            for port in host.ports:
                if port.port == requested_port:
                    observed = port
                    break
            if observed is not None:
                break
        if observed is not None:
            print(
                f"{'Observed state':<18}: {observed.state or '-'}"
                + (f" (reason={observed.reason})" if observed.reason else "")
            )
            print(f"{'Observed service':<18}: {observed.service or '-'}")
        else:
            print(f"{'Observed state':<18}: not returned by Nmap")

    # 3. Tool Execution Summary
    section("[3] TOOL EXECUTION SUMMARY")
    tools = getattr(report, "tool_results", []) or []
    known = [
        "Dig", "Amass", "Naabu", "Nmap", "httpx", "WhatWeb",
        "Katana", "Gobuster", "FFUF", "Subfinder", "Nuclei",
    ]
    seen = {t.tool for t in tools}
    rows = []
    for t in tools:
        rows.append([
            t.tool,
            t.category or "-",
            t.status,
            t.findings,
            t.duration_seconds if t.duration_seconds is not None else "-",
            t.error or "-",
        ])
    for name in known:
        if name not in seen:
            rows.append([name, "-", "SKIPPED", 0, "-", "not run"])
    if rows:
        print_table(
            ["Tool", "Category", "Status", "Findings", "Duration", "Reason"],
            rows,
        )
    else:
        print("No tool execution data.")

    # 4. DNS
    section("[4] DNS ENUMERATION")
    if report.dns is not None:
        print(f"Domain: {report.dns.domain}")
        print(f"Records found: {len(report.dns.records)}\n")
        by_type = defaultdict(list)
        for r in report.dns.records:
            by_type[r.record_type.upper()].append(r)
        for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"):
            recs = by_type.get(rtype, [])
            if not recs:
                continue
            print(f"-- {rtype} ({len(recs)})")
            for r in recs:
                print(f"   {r.name} -> {r.value} (ttl={r.ttl if r.ttl is not None else '-'})")
        if not report.dns.records:
            print("No DNS records found.")
    else:
        print("DNS enumeration not run or no data.")

    # 5. Subdomains
    section("[5] SUBDOMAIN ENUMERATION")
    if report.web is not None:
        subs = report.web.subdomains
        print(f"Total discovered : {len(subs)}")
        resolved = sum(1 for s in subs if getattr(s, "resolved_ip", None))
        responding = sum(1 for s in subs if getattr(s, "http_status", None) is not None)
        print(f"Resolved to IP   : {resolved}")
        print(f"HTTP responses   : {responding}\n")
        rows = []
        for s in subs:
            rows.append([
                getattr(s, "name", "-"),
                getattr(s, "resolved_ip", None) or "-",
                getattr(s, "http_status", None) if getattr(s, "http_status", None) is not None else "-",
                getattr(s, "title", None) or "-",
                ", ".join(getattr(s, "technologies", []) or []) or "-",
                getattr(s, "url", None) or "-",
            ])
        if rows:
            print_table(["SUBDOMAIN", "IP", "HTTP", "TITLE", "TECHNOLOGIES", "URL"], rows)
    else:
        print("No subdomain data.")

    # 6. Naabu
    section("[6] NETWORK SCAN - NAABU")
    naabu_rows = []
    for nf in getattr(report, "normalized_findings", []) or []:
        if getattr(nf, "source_tool", "") == "naabu" or (isinstance(nf, NormalizedFinding) and nf.source_tool == "naabu"):
            naabu_rows.append(nf)
    # dedupe display
    seen_keys = set()
    uniq = []
    for nf in naabu_rows:
        key = (nf.host, nf.ip, nf.port, nf.protocol)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        uniq.append(nf)
    if uniq:
        print(f"Total discovered ports: {len(uniq)}")
        rows = [[nf.host or "-", nf.ip or "-", nf.port if nf.port is not None else "-", nf.protocol or "-", nf.source_tool] for nf in uniq]
        print_table(["HOST", "IP", "PORT", "PROTOCOL", "SOURCE"], rows)
    else:
        print("No Naabu findings.")

    # 7. Nmap
    section("[7] NETWORK SCAN - NMAP")
    if report.network is not None:
        for host in report.network.hosts:
            print(f"Host IP       : {host.ip}")
            print(f"Hostname      : {host.hostname or '-'}")
            print(f"OS guess      : {host.os_guess or '-'}")
            open_ports = [p for p in host.ports if (p.state or "").lower() == "open"]
            print(f"Open ports    : {len(open_ports)}")
            print(f"Ports returned: {len(host.ports)}\n")
            rows = []
            for port in sorted(host.ports, key=lambda x: (x.port, x.protocol)):
                rows.append([
                    port.port,
                    port.protocol,
                    port.state or "-",
                    getattr(port, "reason", None) or "-",
                    port.service or "-",
                    port.product or "-",
                    port.version or "-",
                    getattr(port, "extra_info", None) or "-",
                ])
            if rows:
                print_table(["PORT", "PROTO", "STATE", "REASON", "SERVICE", "PRODUCT", "VERSION", "EXTRA"], rows)
            # scripts subsection
            for port in host.ports:
                scripts = getattr(port, "scripts", []) or []
                if scripts:
                    print(f"\n  Scripts for port {port.port}:")
                    for sc in scripts:
                        out = sc.get("output", "")
                        for line in textwrap.wrap(out, width=80):
                            print(f"    {sc.get('id', 'script')}: {line}")
            print()
    else:
        print("No Nmap data.")

    # 8. WhatWeb
    section("[8] WEB TECHNOLOGY DETECTION - WHATWEB")
    whatweb_items = [nf for nf in (report.normalized_findings or []) if getattr(nf, "source_tool", "") == "whatweb"]
    # dedupe
    seen = set()
    uniq = []
    for nf in whatweb_items:
        key = (nf.url, nf.technology, nf.version)
        if key in seen:
            continue
        seen.add(key)
        uniq.append(nf)
    if uniq:
        by_url = defaultdict(list)
        for nf in uniq:
            by_url[nf.url or "-"].append(nf)
        for url, items in by_url.items():
            print(f"URL: {url}")
            statuses = {getattr(nf, "status_code", None) for nf in items}
            st = next(iter([s for s in statuses if s is not None]), None)
            if st is not None:
                print(f"HTTP status: {st}")
            print("Technologies:")
            for nf in items:
                tech = nf.technology or "-"
                ver = f" {nf.version}" if nf.version else ""
                print(f"  - {tech}{ver}")
            print()
    else:
        print("No WhatWeb findings.")

    # 9. Katana
    section("[9] URL DISCOVERY - KATANA")
    katana_items = [nf for nf in (report.normalized_findings or []) if getattr(nf, "source_tool", "") == "katana"]
    seen = set()
    uniq = []
    for nf in katana_items:
        key = (nf.url, nf.status_code)
        if key in seen:
            continue
        seen.add(key)
        uniq.append(nf)
    if uniq:
        print(f"Total URLs discovered: {len(uniq)}\n")
        rows = []
        for nf in uniq:
            rows.append([
                "GET",
                nf.url or "-",
                nf.status_code if nf.status_code is not None else "-",
                (nf.metadata or {}).get("content_type", "-"),
            ])
        print_table(["METHOD", "URL", "STATUS", "CONTENT TYPE"], rows)
    else:
        print("No Katana findings.")

    # 10. Gobuster
    section("[10] DIRECTORY DISCOVERY - GOBUSTER")
    gobuster_items = [nf for nf in (report.normalized_findings or []) if getattr(nf, "source_tool", "") == "gobuster"]
    seen = set()
    uniq = []
    for nf in gobuster_items:
        key = (nf.url, nf.status_code)
        if key in seen:
            continue
        seen.add(key)
        uniq.append(nf)
    if uniq:
        print(f"Total discovered paths: {len(uniq)}\n")
        rows = []
        for nf in uniq:
            meta = nf.metadata or {}
            rows.append([
                nf.url or "-",
                nf.status_code if nf.status_code is not None else "-",
                meta.get("size", "-"),
                meta.get("redirect_location", "-") or "-",
            ])
        print_table(["PATH/URL", "STATUS", "SIZE", "REDIRECT"], rows)
    else:
        print("No Gobuster findings.")

    # 11. FFUF
    section("[11] ENDPOINT DISCOVERY - FFUF")
    if report.endpoint_discovery is not None:
        eps = report.endpoint_discovery.endpoints
        print(f"Total findings: {len(eps)}\n")
        rows = []
        for ep in eps:
            rows.append([
                ep.url,
                ep.status_code if ep.status_code is not None else "-",
                ep.content_length if ep.content_length is not None else "-",
                ep.redirect_location or "-",
            ])
        if rows:
            print_table(["ENDPOINT", "STATUS", "LENGTH", "REDIRECT"], rows)
    else:
        # fallback to normalized ffuf
        ffuf_items = [nf for nf in (report.normalized_findings or []) if getattr(nf, "source_tool", "") == "ffuf"]
        if ffuf_items:
            print(f"Total findings: {len(ffuf_items)}\n")
            rows = [[nf.url or "-", nf.status_code if nf.status_code is not None else "-", (nf.metadata or {}).get("content_length", "-"), (nf.metadata or {}).get("redirect_location", "-") or "-"] for nf in ffuf_items]
            print_table(["ENDPOINT", "STATUS", "LENGTH", "REDIRECT"], rows)
        else:
            print("No FFUF findings.")

    # 12. Potential vulnerability signals
    # Prefer normalized records: they are the deduplicated view used by
    # the rest of the report. Fall back to raw tool findings for older
    # reports that do not have normalized data.
    section("[12] POTENTIAL VULNERABILITY FINDINGS / SIGNALS")

    def _vulnerability_items():
        items = []
        for item in (getattr(report, "normalized_findings", []) or []):
            if getattr(item, "finding_type", None) != "vulnerability_signal":
                continue
            meta = getattr(item, "metadata", {}) or {}
            items.append({
                "severity": getattr(item, "severity", None),
                "title": (
                    meta.get("template_name")
                    or meta.get("description")
                    or "-"
                ),
                "affected": getattr(item, "value", None) or getattr(item, "url", None) or "-",
                "source": getattr(item, "source_tool", "nuclei"),
                "template": meta.get("template_id") or "-",
                "matcher": meta.get("matcher_name") or "-",
                "extracted": meta.get("extracted_results") or [],
                "verification": getattr(item, "verification_status", None) or "potential",
            })
        if items:
            return items
        for finding in (report.findings or []):
            meta = getattr(finding, "metadata", {}) or {}
            items.append({
                "severity": getattr(finding, "severity", None),
                "title": getattr(finding, "description", None) or "-",
                "affected": getattr(finding, "matched_at", None) or "-",
                "source": getattr(finding, "source_tool", "nuclei"),
                "template": getattr(finding, "template_id", None) or "-",
                "matcher": meta.get("matcher_name") or "-",
                "extracted": meta.get("extracted_results") or [],
                "verification": getattr(finding, "verification_status", None) or "potential",
            })
        return items

    vuln_items = _vulnerability_items()
    if not vuln_items:
        print("No potential vulnerability signals were identified during this scan.")
    else:
        by_sev = defaultdict(list)
        for item in vuln_items:
            by_sev[_severity_label(item["severity"])].append(item)
        for sev in ("Critical", "High", "Medium", "Low", "Informational"):
            items = by_sev.get(sev, [])
            if not items:
                continue
            heading = (
                "Informational observations"
                if sev == "Informational"
                else sev
            )
            print(f"\n-- {heading} ({len(items)})")
            for item in items:
                print(f"   Title      : {item['title']}")
                print(f"   Severity   : {item['severity'] or '-'}")
                print(f"   Status     : {item['verification']} (not verified)")
                print(f"   Affected   : {item['affected']}")
                print(f"   Source     : {item['source']}")
                print(f"   Template   : {item['template']}")
                if item["matcher"] != "-":
                    print(f"   Matcher    : {item['matcher']}")
                if item["extracted"]:
                    print(
                        "   Extracted  : "
                        + ", ".join(str(x) for x in item["extracted"])
                    )
                print()

    # 13. Normalized findings
    section("[13] NORMALIZED FINDINGS")
    normalized = list(getattr(report, "normalized_findings", []) or [])
    if not normalized:
        print("No normalized findings.")
    else:
        grouped = defaultdict(list)
        seen = set()
        unique_items = []
        for item in normalized:
            key = _normalized_identity(item)
            if key in seen:
                continue
            seen.add(key)
            unique_items.append(item)
            grouped[getattr(item, "source_tool", "unknown")].append(item)
        for tool in sorted(grouped):
            print(f"{tool}: {len(grouped[tool])} finding(s)")
            for item in grouped[tool]:
                parts = []
                ft = getattr(item, "finding_type", None)
                if ft:
                    parts.append(f"type={ft}")
                host = getattr(item, "host", None)
                ip = getattr(item, "ip", None)
                if host or ip:
                    parts.append("host/ip=" + " / ".join(str(x) for x in (host, ip) if x))
                port = getattr(item, "port", None)
                protocol = getattr(item, "protocol", None)
                if port is not None:
                    pt = f"port={port}"
                    if protocol:
                        pt += f"/{protocol}"
                    parts.append(pt)
                url = getattr(item, "url", None)
                if url:
                    parts.append(f"url={url}")
                path = getattr(item, "path", None)
                if path and path != url:
                    parts.append(f"path={path}")
                sc = getattr(item, "status_code", None)
                if sc is not None:
                    parts.append(f"status={sc}")
                tech = getattr(item, "technology", None)
                ver = getattr(item, "version", None)
                if tech:
                    t = f"tech={tech}"
                    if ver:
                        t += f" {ver}"
                    parts.append(t)
                service = getattr(item, "service", None)
                if service:
                    parts.append(f"service={service}")
                if ft == "vulnerability_signal":
                    meta = getattr(item, "metadata", {}) or {}
                    template = (
                        meta.get("template_id")
                        or meta.get("template_name")
                    )
                    if template:
                        parts.append(f"template={template}")
                    matcher = meta.get("matcher_name")
                    if matcher:
                        parts.append(f"matcher={matcher}")
                    extracted = meta.get("extracted_results") or []
                    if extracted:
                        parts.append(
                            "extracted="
                            + ",".join(str(x) for x in extracted)
                        )
                    severity = getattr(item, "severity", None)
                    if severity:
                        parts.append(f"severity={severity}")
                    verification = getattr(
                        item, "verification_status", None
                    )
                    if verification:
                        parts.append(f"status={verification}")
                print("  - " + ", ".join(parts))
            print()

    # 14. Errors and warnings
    section("[14] ERRORS AND WARNINGS")
    errors = getattr(report, "errors", []) or []
    if errors:
        for i, e in enumerate(errors, 1):
            print(f"{i}. {e}")
    else:
        print("No errors were reported by the orchestrator.")
    # skipped tools with their explicit reason
    skipped = [
        (t.tool, t.error or "not run")
        for t in (report.tool_results or [])
        if t.status == "SKIPPED"
    ]
    if skipped:
        print("\nSkipped tools:")
        for tool, reason in skipped:
            print(f"  - {tool}: {reason}")

    # 15. Final summary
    section("[15] FINAL SUMMARY")
    tool_results = getattr(report, "tool_results", []) or []
    executed = [
        t for t in tool_results
        if t.status not in {"SKIPPED", "NOT INSTALLED"}
    ]
    successful = sum(1 for t in executed if t.status.startswith("SUCCESS"))
    failed = sum(1 for t in executed if t.status == "FAILED")
    skipped_count = sum(1 for t in tool_results if t.status == "SKIPPED")
    not_installed = sum(1 for t in tool_results if t.status == "NOT INSTALLED")
    print(f"Tool records         : {len(tool_results)}")
    print(f"Executed tools       : {len(executed)}")
    print(f"Successful tools     : {successful}")
    print(f"Failed tools         : {failed}")
    print(f"Skipped tools        : {skipped_count}")
    print(f"Not installed        : {not_installed}")
    unique_count = (
        len(unique_items) if "unique_items" in locals() else 0
    )
    print(f"Total findings      : {len(normalized)}")
    print(f"Unique findings     : {unique_count}")
    print(f"Potential signals   : {len(vuln_items)}")
    # Count exactly the deduplicated potential signals shown in [12],
    # so the report and the summary cannot disagree.
    sev_counts = defaultdict(int)
    for item in vuln_items:
        sev_counts[_severity_label(item["severity"])] += 1
    print("Potential vulnerability signal counts:")
    for sev in ("Critical", "High", "Medium", "Low"):
        print(f"  {sev}: {sev_counts.get(sev, 0)}")
    print(
        "  Informational observations: "
        f"{sev_counts.get('Informational', 0)}"
    )
    total_ports = 0
    if report.network is not None:
        for h in report.network.hosts:
            total_ports += len(h.ports)
    print(f"Total open/reported ports: {total_ports}")
    total_urls = len({nf.url for nf in normalized if getattr(nf, "url", None)})
    print(f"Total discovered URLs    : {total_urls}")
    total_subs = len(report.web.subdomains) if report.web is not None else 0
    print(f"Total discovered subdomains: {total_subs}")

    print("\nJSON Report:")
    print("reports/<report_name>.json")
    section("End of Report")