from schemas import NormalizedFinding
from core.dedup import dedupe


def _nf(**kw):
    defaults = dict(source_tool="t", finding_type="endpoint", url="http://example.com/x")
    defaults.update(kw)
    return NormalizedFinding(**defaults)


def test_exact_duplicate_merges_sources():
    a = _nf(source_tool="ffuf", sources=["ffuf"])
    b = _nf(source_tool="katana", sources=["katana"])
    out = dedupe([a, b])
    assert len(out) == 1
    assert set(out[0].sources) == {"ffuf", "katana"}


def test_different_ports_not_merged():
    a = _nf(finding_type="port", url=None, host="h", port=80, sources=["naabu"])
    b = _nf(finding_type="port", url=None, host="h", port=443, sources=["nmap"])
    out = dedupe([a, b])
    assert len(out) == 2


def test_trailing_slash_normalized():
    a = _nf(url="http://example.com/x/")
    b = _nf(url="http://example.com/x")
    out = dedupe([a, b])
    assert len(out) == 1


def test_case_hostname_normalized():
    a = _nf(url="http://Example.com/x")
    b = _nf(url="http://example.com/x")
    out = dedupe([a, b])
    assert len(out) == 1


def test_different_status_not_merged():
    a = _nf(url="http://example.com/x", status_code=200)
    b = _nf(url="http://example.com/x", status_code=404)
    out = dedupe([a, b])
    assert len(out) == 2

def test_open_port_state_wins_over_closed_duplicate():
    closed = _nf(
        finding_type="port", url=None, host="h", ip="1.2.3.4",
        port=8080, protocol="tcp", source_tool="nmap",
        metadata={"state": "closed"},
    )
    opened = _nf(
        finding_type="port", url=None, host="h", ip="1.2.3.4",
        port=8080, protocol="tcp", source_tool="naabu",
        metadata={"state": "open"},
    )
    out = dedupe([closed, opened])
    assert len(out) == 1
    assert out[0].metadata["state"] == "open"
    assert set(out[0].sources) == {"nmap", "naabu"}


def test_canonical_url_keeps_ipv6_brackets():
    from core.dedup import _canon_url

    assert _canon_url("http://[::1]:8080/x") == "http://[::1]:8080/x"
    assert _canon_url("http://[::1]/") == "http://[::1]/"
