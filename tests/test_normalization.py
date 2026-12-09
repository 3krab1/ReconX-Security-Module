from core.normalization import normalize_naabu_output, normalize_katana_output
from core.dedup import dedupe, canonical_key
from schemas import NormalizedFinding


def test_naabu_normalization():
    records = normalize_naabu_output(
        [{"host": "example.com", "ip": "1.2.3.4", "port": 80, "protocol": "tcp"}],
        "example.com", "s1",
    )
    assert len(records) == 1
    r = records[0]
    assert r.source_tool == "naabu"
    assert r.port == 80
    assert r.ip == "1.2.3.4"


def test_katana_normalization():
    records = normalize_katana_output(
        [{"url": "http://example.com/a", "status_code": 200, "content_type": "text/html"}],
        "example.com", "s1",
    )
    assert records[0].url == "http://example.com/a"
    assert records[0].status_code == 200