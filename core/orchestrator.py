
import asyncio
import uuid
from datetime import datetime, timezone
from time import monotonic

from schemas import (
    ScanReport,
    ScanType,
    ScanStatus,
    ScanMode,
    NetworkResult,
    WebResult,
    Subdomain,
    ToolExecutionStatus,
)
from core.dns_scan import enumerate_dns
from core.endpoint_scan import discover_endpoints
from core.network_scan import scan_network
from core.naabu_scan import scan_ports as scan_ports
from core.whatweb_scan import fingerprint as fingerprint_technologies
from core.katana_scan import crawl as crawl_endpoints
from core.gobuster_scan import discover as discover_directories
from core.web_scan import (
    enumerate_subdomains,
    probe_live_hosts,
    run_nuclei,
)
from core.amass_scan import enumerate_subdomains_amass
from core.normalization import (
    normalize_amass_names,
    normalize_dns_result,
    normalize_ffuf_endpoints,
    normalize_gobuster_output,
    normalize_katana_output,
    normalize_network_hosts,
    normalize_nuclei_findings,
    normalize_naabu_output,
    normalize_subdomains,
    normalize_whatweb_output,
)
from core.dedup import dedupe
from core.scope_guard import ScopeDecision, authorize_target_and_log
import utils.app_config as _app_config
from utils.target_validation import (
    InvalidTargetError,
    TargetSpec,
    validate_target,
)

__all__ = [
    "InvalidTargetError",
    "validate_target",
    "run_scan",
]


def _app_config_value(key: str, default):
    try:
        return _app_config.get_cached_app_config().get(key, default)
    except ValueError as exc:  # broken config.yaml must not abort a scan
        import logging
        logging.getLogger(__name__).warning("app config invalid: %s", exc)
        return default


async def run_scan(
    target: str,
    scan_type: ScanType,
    scan_id: str | None = None,
    mode_override: ScanMode | None = None,
    network_deep_scan: bool = False,
    *,
    scope_file: str | None = None,
    i_am_authorized: bool = False,
    allow_any_target: bool | None = None,
    interactive: bool | None = None,
    deadline_seconds: float | None = None,
    cancel_event: asyncio.Event | None = None,
    # authorize=False skips the interactive guard for callers that
    # already obtained user confirmation themselves (the legacy CLI).
    # The audit log still records the scan.
    authorize: bool = True,
) -> ScanReport:
    """
    Run the selected reconnaissance workflow.

    Passive mode collects information from passive sources.
    Active mode runs active checks selected by the workflow.

    network_deep_scan:
        False = Standard Nmap scan.
        True  = Deep Nmap scan.

    deadline_seconds: overall wall-clock budget for the whole scan.
    Each stage is stopped at the deadline and recorded as an error; the
    report still completes (partial results are kept). None disables
    the global deadline (individual tool timeouts still apply).

    cancel_event: cooperative cancellation checked between stages. When
    set, pending stages are skipped and the report is marked CANCELLED.

    Every run passes the scope guard first (see core/scope_guard.py):
    target shape validation is always enforced, and the authorization
    decision — allowed or refused — is written to logs/audit.log.
    """
    target = target.strip().lower().rstrip(".")

    spec: TargetSpec = validate_target(target)

    scan_id = scan_id or str(uuid.uuid4())
    mode = mode_override if mode_override is not None else ScanMode.PASSIVE

    report = ScanReport(
        scan_id=scan_id,
        target=spec.display or spec.raw,
        target_type=spec.kind,
        scan_type=scan_type,
        mode=mode,
        status=ScanStatus.RUNNING,
        started_at=datetime.now(timezone.utc),
        network_deep_scan=network_deep_scan,
    )

    if allow_any_target is None:
        allow_any_target = bool(_app_config_value("allow_any_target", False))

    # Config-level defaults must apply to every entry point, not only the
    # API. Without this, deny_private_targets / scope_file were silently
    # ignored by direct run_scan() callers such as the CLI.
    if scope_file is None:
        scope_file = _app_config_value("scope_file", "") or None
    deny_private_targets = bool(
        _app_config_value("deny_private_targets", False)
    )

    # authorize=False means the caller (the interactive CLI) already
    # obtained confirmation. Treat that as the explicit flag so the
    # platform-level private-IP policy and a configured scope file are
    # still enforced, but no second interactive prompt is shown.
    effective_flag = i_am_authorized or not authorize

    decision: ScopeDecision = authorize_target_and_log(
        spec,
        scope_file=scope_file,
        i_am_authorized=effective_flag,
        allow_any_target=allow_any_target,
        deny_private_targets=deny_private_targets,
        interactive=interactive,
        scan_id=scan_id,
    )

    report.authorization_source = decision.source

    if not decision.allowed:
        report.status = ScanStatus.FAILED
        report.errors.append(
            f"Scope guard refused the scan: {decision.reason}"
        )
        report.finished_at = datetime.now(timezone.utc)
        return report

    # ---- execution-time safeguards -----------------------------------
    deadline_monotonic = (
        monotonic() + deadline_seconds
        if deadline_seconds and deadline_seconds > 0
        else None
    )

    failed_stages: list[str] = []

    def remaining_budget() -> float | None:
        if deadline_monotonic is None:
            return None
        return deadline_monotonic - monotonic()

    async def _stage(make_coro, stage_name: str):
        """
        Run one pipeline stage under the global deadline.

        make_coro is a lazy factory: the coroutine is created only when
        the deadline still has budget, so exhausted deadlines never
        leave unawaited coroutines behind.

        asyncio.TimeoutError receives the cancellation from wait_for and
        aborts whatever subprocess run_tool started (its CancelledError
        handler kills the process group). Scan-level timeouts become a
        recorded error, not a process crash.
        Stage failure isolation: a failing tool records an error but
        never stops the later stages (pipeline resilience).
        """
        budget = remaining_budget()

        if budget is not None and budget <= 0:
            report.errors.append(
                f"{stage_name} exceeded the scan deadline and was stopped"
            )
            failed_stages.append(f"{stage_name} (deadline)")
            return None

        try:
            return await asyncio.wait_for(
                make_coro(), budget if budget is not None else None
            )
        except asyncio.TimeoutError:
            report.errors.append(
                f"{stage_name} exceeded the scan deadline and was stopped"
            )
            failed_stages.append(f"{stage_name} (deadline)")
            return None
        except Exception as exc:
            report.errors.append(f"{stage_name} failed: {exc}")
            failed_stages.append(stage_name)
            return None

    class _ScanCancelled(Exception):
        """Internal control flow: cooperative cancellation occurred."""

    def check_cancel(stage_name: str) -> None:
        if cancel_event is not None and cancel_event.is_set():
            raise _ScanCancelled(stage_name)

    all_normalized: list = []

    # ---- shared web/port helpers -------------------------------------
    # These keep the explicit-port rules in one place instead of
    # duplicating them in the domain and IP branches.

    def _tool_error(fragment: str) -> str | None:
        for message in reversed(report.errors):
            if fragment in message:
                return message
        return None

    def _record_http_probe(result, live, started_at) -> None:
        """Record httpx status consistently in every workflow branch."""
        error = _tool_error("HTTP probing")
        report.tool_results.append(ToolExecutionStatus(
            tool="httpx",
            category="web",
            status=(
                "SUCCESS"
                if result is not None
                else (
                    "NOT INSTALLED"
                    if error and "binary not found" in error
                    else "FAILED"
                )
            ),
            findings=len(live) if result is not None else 0,
            duration_seconds=round(monotonic() - started_at, 3),
            error=error,
        ))

    def _port_result():
        """The Nmap record for the user-requested port, if available."""
        if spec.port is None or report.network is None:
            return None
        for host in report.network.hosts:
            for port in host.ports:
                if port.port == spec.port:
                    return port
        return None

    def _service_is_web(port) -> bool:
        """Best-effort HTTP/HTTPS classification from Nmap -sV data.

        Unknown services are treated as potentially web (we would rather
        run an HTTP probe than silently miss a web service); an explicit
        non-web service name is a definitive skip signal.
        """
        if port is None:
            return True
        state = (port.state or "").lower()
        if state and state != "open":
            return False
        service = (port.service or "").lower()
        tunnel = (port.tunnel or "").lower()
        extra = (port.extra_info or "").lower()
        if tunnel in {"ssl", "tls"}:
            return True
        if any(token in service for token in ("http", "ssl", "tls")):
            return True
        if any(token in extra for token in ("http", "ssl", "tls")):
            return True
        if service in {"", "unknown", "tcpwrapped"}:
            return True
        return False

    def _scheme_for_port(port) -> str:
        if "://" in target:
            supplied = target.split("://", 1)[0].lower()
            # dns:// and network:// are valid target prefixes for
            # network tools, but they are not HTTP schemes. Only
            # http/https may be forwarded to web scanners.
            if supplied in {"http", "https"}:
                return supplied
        if port is not None:
            service = (port.service or "").lower()
            tunnel = (port.tunnel or "").lower()
            extra = (port.extra_info or "").lower()
            if tunnel in {"ssl", "tls"}:
                return "https"
            if any(token in service for token in ("https", "ssl", "tls")):
                return "https"
            if any(token in extra for token in ("https", "ssl", "tls")):
                return "https"
            # An explicit Nmap HTTP service wins over the 443/8443
            # convention: a plain-HTTP service on 8443 is still HTTP.
            if "http" in service or "http" in extra:
                return "http"
        if spec.port in (443, 8443):
            return "https"
        return "http"

    def _url_host(host: str) -> str:
        return f"[{host}]" if ":" in host else host

    def _live_url(sub, default_scheme: str = "http") -> str:
        """Prefer httpx's URL; otherwise build one with an explicit scheme."""
        url = getattr(sub, "url", None)
        if url:
            return url
        name = getattr(sub, "name", None) or ""
        if "://" in name:
            return name
        return f"{default_scheme}://{name}"

    def _explicit_url(port) -> str:
        if "://" in target:
            supplied = target.split("://", 1)[0].lower()
            if supplied in {"http", "https"}:
                # Preserve an explicitly supplied HTTP(S) scheme and
                # path verbatim.
                return target
        return (
            f"{_scheme_for_port(port)}://"
            f"{_url_host(spec.host)}:{spec.port}"
        )

    def _explicit_block_reason(port) -> str | None:
        """Why web scanners must not run for the requested port."""
        if spec.port is None or port is None:
            return None
        state = (port.state or "").lower()
        if state and state != "open":
            detail = f" ({port.reason})" if port.reason else ""
            return (
                f"requested port {spec.port} is {state}{detail}; "
                "no fallback port was used"
            )
        if not _service_is_web(port):
            return (
                f"requested port {spec.port} is open but service "
                f"{port.service or 'unknown'!r} is not HTTP/HTTPS"
            )
        return None

    def _skip_web(reason: str) -> None:
        print(f"\nWeb scanners skipped: {reason}")
        for tool, category in (
            ("httpx", "web"),
            ("WhatWeb", "web"),
            ("Katana", "content"),
            ("FFUF", "content"),
            ("Gobuster", "content"),
            ("Nuclei", "vuln"),
        ):
            report.tool_results.append(ToolExecutionStatus(
                tool=tool,
                category=category,
                status="SKIPPED",
                findings=0,
                error=reason,
            ))
        if report.web is None:
            report.web = WebResult(
                subdomains=[Subdomain(name=spec.display or spec.raw)]
            )

    async def _run_targeted_nmap() -> None:
        """Run Nmap against exactly the requested port for WEB scans.

        FULL/NETWORK scans run Nmap in the network stage; WEB scans do
        not, but the port workflow still requires a service/state check
        before deciding whether web scanners are applicable.
        """
        if spec.port is None or report.network is not None:
            return
        _start = monotonic()
        hosts = await _stage(
            lambda: scan_network(
                spec.raw,
                deep_scan=False,
                ports=str(spec.port),
            ),
            "Nmap service detection",
        )
        if hosts is not None:
            report.network = NetworkResult(hosts=hosts)
            all_normalized.extend(
                normalize_network_hosts(hosts, report.target, scan_id, "nmap")
            )
        error = _tool_error("Nmap service detection")
        report.tool_results.append(ToolExecutionStatus(
            tool="Nmap",
            category="ports",
            status=(
                "SUCCESS" if hosts is not None
                else ("NOT INSTALLED" if error and "binary not found" in error else "FAILED")
            ),
            findings=sum(len(h.ports) for h in hosts) if hosts is not None else 0,
            duration_seconds=round(monotonic() - _start, 3),
            error=error,
        ))

    async def _run_web_pipeline(live_urls: list[str]) -> None:
        """Run the ordered active web stages against exact URLs."""
        if not live_urls:
            reason = "no live URLs to scan"
            print(f"\nWeb scanners skipped: {reason}")
            for tool, category in (
                ("httpx", "web"),
                ("WhatWeb", "web"),
                ("Katana", "content"),
                ("FFUF", "content"),
                ("Gobuster", "content"),
                ("Nuclei", "vuln"),
            ):
                report.tool_results.append(ToolExecutionStatus(
                    tool=tool,
                    category=category,
                    status="SKIPPED",
                    findings=0,
                    error=reason,
                ))
            return

        check_cancel("WhatWeb fingerprinting")
        print("\n[WhatWeb] Fingerprinting web technologies...")
        _ww_start = monotonic()
        whatweb_results = await _stage(
            lambda: fingerprint_technologies(live_urls),
            "WhatWeb fingerprinting",
        )
        if whatweb_results is not None:
            all_normalized.extend(
                normalize_whatweb_output(whatweb_results, report.target, scan_id)
            )
            print(f"WhatWeb returned {len(whatweb_results)} targets.")
        _ww_err = _tool_error("WhatWeb")
        report.tool_results.append(ToolExecutionStatus(
            tool="WhatWeb",
            category="web",
            status="SUCCESS" if whatweb_results is not None else ("NOT INSTALLED" if _ww_err and "binary not found" in _ww_err else "FAILED"),
            findings=len(whatweb_results) if whatweb_results is not None else 0,
            duration_seconds=round(monotonic() - _ww_start, 3),
            error=_ww_err,
        ))

        check_cancel("Katana crawl")
        print("\n[Katana] Crawling web endpoints...")
        _ka_start = monotonic()
        katana_results = await _stage(
            lambda: crawl_endpoints(live_urls), "Katana crawl"
        )
        if katana_results is not None:
            all_normalized.extend(
                normalize_katana_output(katana_results, report.target, scan_id)
            )
            print(f"Katana returned {len(katana_results)} endpoints.")
        _ka_err = _tool_error("Katana")
        report.tool_results.append(ToolExecutionStatus(
            tool="Katana",
            category="content",
            status="SUCCESS" if katana_results is not None else ("NOT INSTALLED" if _ka_err and "binary not found" in _ka_err else "FAILED"),
            findings=len(katana_results) if katana_results is not None else 0,
            duration_seconds=round(monotonic() - _ka_start, 3),
            error=_ka_err,
        ))

        check_cancel("endpoint discovery")
        print("\n[5/6] Discovering web endpoints...")
        _ff_start = monotonic()
        endpoint_result = await _stage(
            lambda: discover_endpoints(live_urls), "Endpoint discovery"
        )
        if endpoint_result is not None:
            report.endpoint_discovery = endpoint_result
            all_normalized.extend(
                normalize_ffuf_endpoints(endpoint_result, report.target, scan_id)
            )
            print(
                "Endpoints discovered: "
                f"{len(report.endpoint_discovery.endpoints)}"
            )
        else:
            print("Endpoint discovery failed")
        _ff_err = _tool_error("Endpoint discovery")
        report.tool_results.append(ToolExecutionStatus(
            tool="FFUF",
            category="content",
            status="SUCCESS" if endpoint_result is not None else ("NOT INSTALLED" if _ff_err and "binary not found" in _ff_err else "FAILED"),
            findings=len(endpoint_result.endpoints) if endpoint_result is not None else 0,
            duration_seconds=round(monotonic() - _ff_start, 3),
            error=_ff_err,
        ))

        check_cancel("Gobuster discovery")
        print("\n[Gobuster] Directory discovery...")
        _gb_start = monotonic()
        gobuster_results = await _stage(
            lambda: discover_directories(live_urls), "Gobuster discovery"
        )
        if gobuster_results is not None:
            all_normalized.extend(
                normalize_gobuster_output(gobuster_results, report.target, scan_id)
            )
            print(f"Gobuster returned {len(gobuster_results)} paths.")
        _gb_err = _tool_error("Gobuster")
        report.tool_results.append(ToolExecutionStatus(
            tool="Gobuster",
            category="content",
            status="SUCCESS" if gobuster_results is not None else ("NOT INSTALLED" if _gb_err and "binary not found" in _gb_err else "FAILED"),
            findings=len(gobuster_results) if gobuster_results is not None else 0,
            duration_seconds=round(monotonic() - _gb_start, 3),
            error=_gb_err,
        ))

        check_cancel("vulnerability templates")
        print("\n[6/6] Checking vulnerability signatures...")
        _nu_start = monotonic()
        findings_result = await _stage(
            lambda: run_nuclei(live_urls), "vulnerability templates"
        )
        if findings_result is not None:
            report.findings = findings_result
            all_normalized.extend(
                normalize_nuclei_findings(findings_result, report.target, scan_id)
            )
            print(
                "Potential findings returned by Nuclei: "
                f"{len(report.findings)}"
            )
        else:
            print("Nuclei failed")
        _nu_err = _tool_error("vulnerability templates")
        report.tool_results.append(ToolExecutionStatus(
            tool="Nuclei",
            category="vuln",
            status="SUCCESS" if findings_result is not None else ("NOT INSTALLED" if _nu_err and "binary not found" in _nu_err else "FAILED"),
            findings=len(findings_result) if findings_result is not None else 0,
            duration_seconds=round(monotonic() - _nu_start, 3),
            error=_nu_err,
        ))

    try:
        is_domain_target = spec.kind == "domain"

        # 1. DNS and subdomain enumeration (domain targets only)
        if scan_type in (ScanType.WEB, ScanType.FULL):
            if not is_domain_target:
                print(
                    "Web stages need a domain target; skipping DNS / "
                    "subdomain enumeration for "
                    f"{spec.kind} {spec.host}."
                )
            else:
                check_cancel("DNS enumeration")
                print("\n[1/6] Collecting DNS records...")

                _dns_start = monotonic()
                dns_result = await _stage(
                    lambda: enumerate_dns(spec.host), "DNS enumeration"
                )
                if dns_result is not None:
                    report.dns = dns_result
                    all_normalized.extend(
                        normalize_dns_result(dns_result, report.target, scan_id)
                    )
                    print("DNS enumeration completed.")
                _dns_err = None
                for _e in reversed(report.errors):
                    if "DNS enumeration" in _e:
                        _dns_err = _e
                        break
                report.tool_results.append(ToolExecutionStatus(
                    tool="Dig",
                    category="dns",
                    status="SUCCESS" if dns_result is not None else ("NOT INSTALLED" if _dns_err and "binary not found" in _dns_err else "FAILED"),
                    findings=len(dns_result.records) if dns_result is not None else 0,
                    duration_seconds=round(monotonic() - _dns_start, 3),
                    error=_dns_err,
                ))

                check_cancel("Subfinder enumeration")
                print("\n[2/6] Enumerating subdomains with Subfinder...")
                subdomain_names = set()

                _sf_start = monotonic()
                names = await _stage(
                    lambda: enumerate_subdomains(spec.host), "Subfinder"
                )
                if names is not None:
                    # Filter before normalization: an out-of-scope name
                    # must never leak into normalized findings or the
                    # report just because Subfinder returned it.
                    filtered_names = [
                        name.strip().lower().rstrip(".")
                        for name in names
                        if name.strip()
                    ]
                    filtered_names = [
                        name for name in filtered_names
                        if name == spec.host
                        or name.endswith("." + spec.host)
                    ]
                    subdomain_names.update(filtered_names)
                    all_normalized.extend(
                        normalize_subdomains(
                            [Subdomain(name=n) for n in filtered_names],
                            report.target,
                            scan_id,
                            "subfinder",
                        )
                    )
                    print(
                        f"Subfinder returned {len(names)} results; "
                        f"{len(filtered_names)} in scope."
                    )
                else:
                    # _stage() already recorded the failure reason.
                    print("Subfinder failed")
                _sf_err = None
                for _e in reversed(report.errors):
                    if "Subfinder" in _e:
                        _sf_err = _e
                        break
                report.tool_results.append(ToolExecutionStatus(
                    tool="Subfinder",
                    category="subdomain",
                    status="SUCCESS" if names is not None else ("NOT INSTALLED" if _sf_err and "binary not found" in _sf_err else "FAILED"),
                    findings=len(names) if names is not None else 0,
                    duration_seconds=round(monotonic() - _sf_start, 3),
                    error=_sf_err,
                ))

                check_cancel("Amass enumeration")
                print("\n[3/6] Enumerating subdomains with Amass...")

                _am_start = monotonic()
                amass_names = await _stage(
                    lambda: enumerate_subdomains_amass(spec.host), "Amass"
                )
                if amass_names is not None:
                    before = len(subdomain_names)
                    filtered_amass = [
                        name.strip().lower().rstrip(".")
                        for name in amass_names
                        if name.strip()
                    ]
                    filtered_amass = [
                        name for name in filtered_amass
                        if name == spec.host
                        or name.endswith("." + spec.host)
                    ]

                    subdomain_names.update(filtered_amass)

                    all_normalized.extend(
                        normalize_amass_names(
                            filtered_amass, report.target, scan_id
                        )
                    )

                    print(
                        f"Amass returned {len(amass_names)} results; "
                        f"{len(subdomain_names) - before} new."
                    )
                else:
                    # _stage() already recorded the failure reason.
                    print("Amass failed")
                _am_err = None
                for _e in reversed(report.errors):
                    if "Amass" in _e:
                        _am_err = _e
                        break
                report.tool_results.append(ToolExecutionStatus(
                    tool="Amass",
                    category="subdomain",
                    status="SUCCESS" if amass_names is not None else ("NOT INSTALLED" if _am_err and "binary not found" in _am_err else "FAILED"),
                    findings=len(amass_names) if amass_names is not None else 0,
                    duration_seconds=round(monotonic() - _am_start, 3),
                    error=_am_err,
                ))

                # Keep only names under the requested domain.
                subdomain_names = {
                    name
                    for name in subdomain_names
                    if name == spec.host or name.endswith("." + spec.host)
                }
                sorted_names = sorted(subdomain_names)

                print(f"Unique in-scope names: {len(sorted_names)}")

                if mode == ScanMode.ACTIVE:
                    web_blocked_reason = None
                    if spec.port is not None:
                        await _run_targeted_nmap()
                        web_blocked_reason = _explicit_block_reason(
                            _port_result()
                        )

                    if web_blocked_reason:
                        _skip_web(web_blocked_reason)
                    else:
                        check_cancel("HTTP probing")
                        print("\n[4/6] Checking live HTTP/HTTPS hosts...")
                        live = []

                        if spec.port is not None:
                            # Explicit port: probe the exact port for the
                            # apex and every in-scope name. Never fall
                            # back to a discovered port.
                            requested_port = _port_result()
                            scheme = _scheme_for_port(requested_port)
                            names = [spec.host] + [
                                name for name in sorted_names
                                if name != spec.host
                            ]
                            candidates = []
                            for name in names:
                                if name == spec.host and "://" in target:
                                    candidates.append(target)
                                else:
                                    candidates.append(
                                        f"{scheme}://{_url_host(name)}:"
                                        f"{spec.port}"
                                    )
                            _hx_start = monotonic()
                            live_results = await _stage(
                                lambda: probe_live_hosts(candidates),
                                "HTTP probing",
                            )
                            if live_results is not None:
                                live = live_results
                            _record_http_probe(
                                live_results, live, _hx_start
                            )
                            print(
                                f"HTTP probing returned {len(live)} hosts."
                            )
                            if live:
                                report.web = WebResult(subdomains=live)
                                all_normalized.extend(
                                    normalize_subdomains(
                                        live, report.target, scan_id, "httpx"
                                    )
                                )
                            else:
                                report.web = WebResult(
                                    subdomains=[
                                        Subdomain(name=name, url=url)
                                        for name, url in zip(names, candidates)
                                    ]
                                )
                            live_urls = sorted({
                                _live_url(sub, scheme)
                                for sub in live
                                if sub.http_status is not None
                            })
                            if not live_urls:
                                live_urls = candidates
                        else:
                            _hx_start = monotonic()
                            live_results = await _stage(
                                lambda: probe_live_hosts(sorted_names),
                                "HTTP probing",
                            )
                            if live_results is not None:
                                live = live_results
                            _record_http_probe(
                                live_results, live, _hx_start
                            )

                            print(
                                f"HTTP probing returned {len(live)} hosts."
                            )

                            if live:
                                report.web = WebResult(subdomains=live)
                                all_normalized.extend(
                                    normalize_subdomains(
                                        live, report.target, scan_id, "httpx"
                                    )
                                )
                            else:
                                report.web = WebResult(
                                    subdomains=[
                                        Subdomain(name=name)
                                        for name in sorted_names
                                    ]
                                )

                            live_urls = sorted({
                                _live_url(sub)
                                for sub in live
                                if sub.http_status is not None
                            })
                            if not live_urls:
                                # All web tools must receive the same
                                # explicit scheme; do not let FFUF
                                # silently choose https while WhatWeb
                                # chooses http.
                                live_urls = [
                                    f"http://{name}" for name in sorted_names
                                ]

                        await _run_web_pipeline(live_urls)

                else:
                    report.web = WebResult(
                        subdomains=[
                            Subdomain(name=name)
                            for name in sorted_names
                        ]
                    )
                    all_normalized.extend(
                        normalize_subdomains(
                            [Subdomain(name=n) for n in sorted_names],
                            report.target,
                            scan_id,
                            "subdomain_enum",
                        )
                    )
                    print(
                        "\nActive web checks skipped: "
                        "passive mode was selected."
                    )

        discovered_ports = None

        # 2. Network scan (any target kind; nmap handles domains too)
        if scan_type in (ScanType.NETWORK, ScanType.FULL):
            if mode == ScanMode.ACTIVE:
                naabu_ports = None

                if spec.port is not None:
                    # The user asked for one exact port. Discovering and
                    # then scanning other ports would violate that
                    # request, so Naabu is intentionally skipped.
                    print(
                        "\n[Network] Naabu port discovery skipped: "
                        f"explicit port {spec.port} requested."
                    )
                    if not any(
                        result.tool == "Naabu"
                        for result in report.tool_results
                    ):
                        report.tool_results.append(ToolExecutionStatus(
                            tool="Naabu",
                            category="ports",
                            status="SKIPPED",
                            findings=0,
                            error=(
                                f"explicit port {spec.port} requested; "
                                "port discovery skipped"
                            ),
                        ))
                else:
                    check_cancel("Naabu port discovery")
                    print("\n[Network] Naabu port discovery...")
                    _na_start = monotonic()
                    naabu_results = await _stage(
                        lambda: scan_ports(spec.raw), "Naabu port discovery"
                    )
                    if naabu_results is not None:
                        all_normalized.extend(
                            normalize_naabu_output(
                                naabu_results, report.target, scan_id
                            )
                        )
                        port_values = sorted({
                            r.get("port") for r in naabu_results
                            if isinstance(r, dict)
                            and r.get("port") is not None
                        })
                        if port_values:
                            naabu_ports = ",".join(
                                str(part) for part in port_values
                            )
                        print(f"Naabu returned {len(naabu_results)} ports.")
                        discovered_ports = naabu_ports if naabu_ports else ""
                    else:
                        print("Naabu failed")
                        discovered_ports = ""
                    _na_err = _tool_error("Naabu")
                    report.tool_results.append(ToolExecutionStatus(
                        tool="Naabu",
                        category="ports",
                        status=(
                            "SUCCESS" if naabu_results is not None
                            else ("NOT INSTALLED" if _na_err and "binary not found" in _na_err else "FAILED")
                        ),
                        findings=len(naabu_results) if naabu_results is not None else 0,
                        duration_seconds=round(monotonic() - _na_start, 3),
                        error=_na_err,
                    ))

                if report.network is not None:
                    # A WEB stage already ran the exact-port Nmap check.
                    print(
                        "\n[Network] Nmap already completed for the "
                        "requested port."
                    )
                else:
                    check_cancel("Nmap scan")
                    scan_label = "DEEP" if network_deep_scan else "STANDARD"

                    print(f"\n[Network] Starting {scan_label} Nmap scan...")

                    _nm_start = monotonic()
                    network_hosts = await _stage(
                        lambda: scan_network(
                            spec.raw,
                            deep_scan=network_deep_scan,
                            ports=(
                                str(spec.port)
                                if spec.port is not None
                                else (
                                    None if network_deep_scan else naabu_ports
                                )
                            ),
                        ),
                        "Network scan",
                    )
                    if network_hosts is not None:
                        report.network = NetworkResult(hosts=network_hosts)
                        all_normalized.extend(
                            normalize_network_hosts(
                                network_hosts, report.target, scan_id, "nmap"
                            )
                        )

                        total_ports = sum(
                            len(host.ports) for host in network_hosts
                        )

                        if not discovered_ports:
                            nmap_open_ports = sorted({
                                port.port
                                for host in network_hosts
                                for port in host.ports
                                if (port.state or "").lower() == "open"
                            })
                            if nmap_open_ports:
                                discovered_ports = ",".join(
                                    str(port) for port in nmap_open_ports
                                )
                            elif discovered_ports is None:
                                discovered_ports = ""

                        print(
                            f"Network scan completed: {len(network_hosts)} hosts, "
                            f"{total_ports} reported ports."
                        )
                    else:
                        print("Network scan failed")
                    _nm_err = _tool_error("Network scan")
                    report.tool_results.append(ToolExecutionStatus(
                        tool="Nmap",
                        category="ports",
                        status=(
                            "SUCCESS" if network_hosts is not None
                            else ("NOT INSTALLED" if _nm_err and "binary not found" in _nm_err else "FAILED")
                        ),
                        findings=(
                            sum(len(host.ports) for host in network_hosts)
                            if network_hosts is not None else 0
                        ),
                        duration_seconds=round(monotonic() - _nm_start, 3),
                        error=_nm_err,
                    ))

            else:
                print("\nNetwork scan skipped: passive mode was selected.")

        # HTTP-based tools for non-domain (IP/URL) targets (run after port discovery).
        if (
            scan_type in (ScanType.WEB, ScanType.FULL)
            and not is_domain_target
            and mode == ScanMode.ACTIVE
        ):
            web_blocked_reason = None
            if spec.port is not None:
                await _run_targeted_nmap()
                web_blocked_reason = _explicit_block_reason(_port_result())

            if web_blocked_reason:
                _skip_web(web_blocked_reason)
            else:
                requested_port = _port_result()
                if "://" in target:
                    target_url = target
                elif spec.port is not None:
                    target_url = _explicit_url(requested_port)
                else:
                    target_url = f"http://{target}"

                if spec.port is not None:
                    # Explicit port: httpx receives the exact URL. We do
                    # not substitute a discovered port if it is closed.
                    _hx_start = monotonic()
                    probe_results = await _stage(
                        lambda: probe_live_hosts([target_url]),
                        "HTTP probing",
                    )
                    _record_http_probe(
                        probe_results, probe_results or [], _hx_start
                    )
                    if probe_results:
                        report.web = WebResult(subdomains=probe_results)
                        all_normalized.extend(
                            normalize_subdomains(
                                probe_results, report.target, scan_id, "httpx"
                            )
                        )
                    else:
                        report.web = WebResult(
                            subdomains=[
                                Subdomain(name=spec.raw, url=target_url)
                            ]
                        )
                    live_urls = [target_url]
                elif "://" in target:
                    # Existing behavior for a URL without an explicit
                    # port: scan the URL as supplied. No separate probe
                    # is needed, but record that explicitly.
                    report.tool_results.append(ToolExecutionStatus(
                        tool="httpx",
                        category="web",
                        status="SKIPPED",
                        findings=0,
                        error=(
                            "URL supplied directly; no separate HTTP "
                            "probe was needed"
                        ),
                    ))
                    live_urls = [target_url]
                    report.web = WebResult(
                        subdomains=[
                            Subdomain(name=spec.raw, url=target_url)
                        ]
                    )
                else:
                    if discovered_ports is None:
                        _na_start = monotonic()
                        naabu_results = await _stage(
                            lambda: scan_ports(spec.raw), "Naabu port discovery"
                        )
                        if naabu_results is not None:
                            all_normalized.extend(
                                normalize_naabu_output(
                                    naabu_results, report.target, scan_id
                                )
                            )
                            port_values = sorted({
                                r.get("port") for r in naabu_results
                                if isinstance(r, dict)
                                and r.get("port") is not None
                            })
                            if port_values:
                                discovered_ports = ",".join(
                                    str(part) for part in port_values
                                )
                        _na_err = _tool_error("Naabu")
                        report.tool_results.append(ToolExecutionStatus(
                            tool="Naabu",
                            category="ports",
                            status=(
                                "SUCCESS" if naabu_results is not None
                                else ("NOT INSTALLED" if _na_err and "binary not found" in _na_err else "FAILED")
                            ),
                            findings=len(naabu_results) if naabu_results is not None else 0,
                            duration_seconds=round(monotonic() - _na_start, 3),
                            error=_na_err,
                        ))
                        if discovered_ports is None:
                            discovered_ports = ""

                    candidate_urls = []
                    if discovered_ports:
                        for part in discovered_ports.split(","):
                            part = part.strip()
                            if part.isdigit():
                                candidate_urls.append(
                                    f"http://{spec.host}:{part}"
                                )
                    if not candidate_urls:
                        candidate_urls = [target_url]

                    _hx_start = monotonic()
                    probe_results = await _stage(
                        lambda: probe_live_hosts(candidate_urls),
                        "HTTP probing",
                    )
                    _record_http_probe(
                        probe_results, probe_results or [], _hx_start
                    )
                    if probe_results:
                        live_urls = sorted({
                            _live_url(sub, target_url.split("://", 1)[0])
                            for sub in probe_results
                            if getattr(sub, "http_status", None) is not None
                        })
                        if not live_urls:
                            live_urls = candidate_urls
                        report.web = WebResult(subdomains=probe_results)
                        all_normalized.extend(
                            normalize_subdomains(
                                probe_results, report.target, scan_id, "httpx"
                            )
                        )
                    else:
                        live_urls = candidate_urls
                        report.web = WebResult(
                            subdomains=[
                                Subdomain(name=spec.raw, url=target_url)
                            ]
                        )

                if not live_urls:
                    live_urls = [target_url]

                report.web = report.web or WebResult(
                    subdomains=[
                        Subdomain(name=spec.raw, url=live_urls[0])
                    ]
                )

                await _run_web_pipeline(live_urls)

        # 3. Finalize report. A scan whose stages all ran cleanly is
        # DONE; any failed or deadline-stopped stage makes it PARTIAL
        # so consumers never read a degraded scan as a clean success.
        report.normalized_findings = dedupe(all_normalized)
        report.status = (
            ScanStatus.PARTIAL if failed_stages else ScanStatus.DONE
        )

    except _ScanCancelled as stage_name:
        report.normalized_findings = dedupe(all_normalized)
        report.status = ScanStatus.CANCELLED
        report.errors.append(
            f"Scan cancelled before {stage_name}."
        )

    except Exception as exc:
        report.normalized_findings = dedupe(all_normalized)
        report.status = ScanStatus.FAILED
        report.errors.append(f"Unexpected scan error: {exc}")

    finally:
        report.finished_at = datetime.now(timezone.utc)

    return report
