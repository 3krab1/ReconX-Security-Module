import io
from contextlib import redirect_stdout

from schemas import NormalizedFinding, ScanReport, ScanStatus, ScanType, ScanMode
from datetime import datetime, timezone
from cli import print_report


def _report(normalized=None, errors=None):
    return ScanReport(
        scan_id="s1",
        target="example.com",
        scan_type=ScanType.WEB,
        mode=ScanMode.PASSIVE,
        status=ScanStatus.DONE,
        started_at=datetime.now(timezone.utc),
        normalized_findings=normalized or [],
        errors=errors or [],
    )


def _cap(report):
    buf = io.StringIO()
    with redirect_stdout(buf):
        print_report(report)
    return buf.getvalue()


def test_cli_displays_naabu_findings():
    nf = NormalizedFinding(
        source_tool="naabu", finding_type="port", host="example.com",
        ip="1.2.3.4", port=80, protocol="tcp",
    )
    out = _cap(_report([nf]))
    assert "naabu: 1 finding(s)" in out
    assert "port=80/tcp" in out
    assert "host/ip=example.com / 1.2.3.4" in out


def test_cli_displays_whatweb_findings():
    nf = NormalizedFinding(
        source_tool="whatweb", finding_type="technology",
        url="http://example.com", technology="Python", version="3.11",
    )
    out = _cap(_report([nf]))
    assert "whatweb: 1 finding(s)" in out
    assert "tech=Python 3.11" in out


def test_cli_displays_katana_findings():
    nf = NormalizedFinding(
        source_tool="katana", finding_type="endpoint",
        url="http://example.com/a", status_code=200,
    )
    out = _cap(_report([nf]))
    assert "katana: 1 finding(s)" in out
    assert "url=http://example.com/a" in out
    assert "status=200" in out


def test_cli_displays_gobuster_findings():
    nf = NormalizedFinding(
        source_tool="gobuster", finding_type="endpoint",
        url="http://example.com/admin", path="/admin", status_code=200,
    )
    out = _cap(_report([nf]))
    assert "gobuster: 1 finding(s)" in out
    assert "path=/admin" in out


def test_cli_displays_multiple_tools():
    items = [
        NormalizedFinding(source_tool="naabu", finding_type="port", port=80, protocol="tcp"),
        NormalizedFinding(source_tool="whatweb", finding_type="technology", technology="X"),
    ]
    out = _cap(_report(items))
    assert "naabu: 1 finding(s)" in out
    assert "whatweb: 1 finding(s)" in out


def test_cli_empty_normalized():
    out = _cap(_report([]))
    assert "No normalized findings." in out


def test_cli_missing_optional_fields():
    nf = NormalizedFinding(source_tool="naabu", finding_type="port")
    out = _cap(_report([nf]))
    assert "naabu: 1 finding(s)" in out
    # no crash; no empty field labels
    assert "host/ip=" not in out


def test_cli_no_duplicate_display():
    nf = NormalizedFinding(source_tool="naabu", finding_type="port", port=80, protocol="tcp")
    out = _cap(_report([nf, nf]))
    assert out.count("port=80/tcp") == 1


def test_cli_preserves_sections():
    out = _cap(_report([]))
    for title in ("VULNERABILITY FINDINGS", "ERRORS AND WARNINGS",
                  "NORMALIZED FINDINGS", "End of Report"):
        assert title in out


def test_json_includes_normalized():
    import json
    report = _report([NormalizedFinding(source_tool="naabu", finding_type="port", port=80)])
    data = json.loads(report.model_dump_json())
    assert "normalized_findings" in data
    assert len(data["normalized_findings"]) == 1
    assert data["normalized_findings"][0]["source_tool"] == "naabu"

def test_cli_shows_requested_port_and_observed_state():
    from schemas import HostResult, NetworkResult, Port

    report = _report([])
    report.target = "127.0.0.1:5000"
    report.network = NetworkResult(hosts=[
        HostResult(
            ip="127.0.0.1",
            ports=[Port(port=5000, state="closed", reason="no-response")],
        )
    ])
    out = _cap(report)
    assert "Requested port" in out
    assert "127.0.0.1:5000" in out
    assert "Observed state" in out
    assert "closed" in out


def test_cli_shows_skipped_tool_reason():
    from schemas import ToolExecutionStatus

    report = _report([])
    report.target = "127.0.0.1:5000"
    report.tool_results = [
        ToolExecutionStatus(
            tool="Nuclei",
            category="vuln",
            status="SKIPPED",
            error="requested port 5000 is closed; no fallback port was used",
        )
    ]
    out = _cap(report)
    assert "Skipped tools:" in out
    assert "requested port 5000 is closed" in out


def test_cli_parses_bracketed_ipv6_target_with_port():
    report = _report([])
    report.target = "[::1]:5000"
    out = _cap(report)
    assert "Requested port" in out
    assert "5000" in out
    assert "::1" in out
