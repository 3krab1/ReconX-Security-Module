from pathlib import Path

from core.network_scan import _parse_nmap_xml
from core.normalization import normalize_network_hosts, normalize_naabu_output
from core.dedup import dedupe

FIXTURE = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "nmap_sample.xml"


def test_normalization_port_count_matches_xml():
    hosts = _parse_nmap_xml(FIXTURE.read_text())
    norm = normalize_network_hosts(hosts, "127.0.0.1", "s1", "nmap")
    expected = sum(len(h.ports) for h in hosts) + sum(1 for h in hosts if not h.ports)
    assert len(norm) == expected


def test_merged_8080_preserves_nmap_metadata():
    # Build a small Nmap XML with one open port 8080 carrying rich metadata.
    xml = """<nmaprun><host><address addr="127.0.0.1" addrtype="ipv4"/>
      <hostnames><hostname name="localhost" type="PTR"/></hostnames>
      <ports><port protocol="tcp" portid="8080">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="nginx" version="1.25" extrainfo="foo" tunnel="none">
          <cpe>cpe:/a:nginx:nginx:1.25</cpe>
        </service>
        <script id="http-title" output="Hello"/>
      </port></ports>
      <os><osmatch name="Linux" accuracy="90"/></os>
    </host></nmaprun>"""
    hosts = _parse_nmap_xml(xml)
    nmap_norm = normalize_network_hosts(hosts, "127.0.0.1", "s1", "nmap")
    naabu_norm = normalize_naabu_output(
        [{"host": "127.0.0.1", "ip": "127.0.0.1", "port": 8080, "protocol": "tcp"}],
        "127.0.0.1", "s1",
    )
    merged = dedupe(naabu_norm + nmap_norm)
    assert len(merged) == 1
    m = merged[0]
    assert set(m.sources) == {"naabu", "nmap"}
    assert m.service == "http"
    assert m.technology == "nginx"
    assert m.version == "1.25"
    assert m.metadata.get("state") == "open"
    assert m.metadata.get("reason") == "syn-ack"
    assert m.metadata.get("extra_info") == "foo"
    assert m.metadata.get("tunnel") == "none"
    assert m.metadata.get("cpe") == ["cpe:/a:nginx:nginx:1.25"]
    assert m.metadata.get("scripts") and m.metadata["scripts"][0]["id"] == "http-title"


def test_malformed_xml_returns_empty():
    assert _parse_nmap_xml("<nmaprun><host>") == []


def test_missing_optional_fields_no_crash():
    xml = '<nmaprun><host><address addr="1.2.3.4" addrtype="ipv4"/></host></nmaprun>'
    hosts = _parse_nmap_xml(xml)
    norm = normalize_network_hosts(hosts, "1.2.3.4", "s1", "nmap")
    assert norm == [] or len(norm) == 1