import xml.etree.ElementTree as ET
from pathlib import Path

from core.network_scan import _parse_nmap_xml

FIXTURE = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "nmap_sample.xml"


def test_parses_multiple_hosts_and_ports():
    xml_text = FIXTURE.read_text()
    hosts = _parse_nmap_xml(xml_text)
    assert len(hosts) == 2
    assert hosts[0].ip == "127.0.0.1"
    assert hosts[0].hostname == "localhost"
    assert hosts[0].os_guess == "Linux 5.x"
    ports = {p.port: p for p in hosts[0].ports}
    assert ports[22].state == "open"
    assert ports[22].service == "ssh"
    assert ports[22].product == "OpenSSH"
    assert ports[22].version == "9.0"
    assert ports[22].protocol == "tcp"
    assert ports[80].state == "closed"
    assert ports[53].protocol == "udp"
    assert ports[53].state == "filtered"
    assert ports[22].cpe == ["cpe:/a:openbsd:openssh:9.0"]
    assert ports[22].scripts and ports[22].scripts[0]["id"] == "ssh-hostkey"
    assert hosts[1].ip == "10.0.0.2"
    assert hosts[1].ports == []


def test_empty_xml_returns_empty():
    assert _parse_nmap_xml("") == []
    assert _parse_nmap_xml("<nmaprun></nmaprun>") == []


def test_malformed_xml_returns_empty():
    assert _parse_nmap_xml("<nmaprun><host>") == []


def test_missing_optional_fields():
    xml = """<nmaprun><host><address addr="1.2.3.4" addrtype="ipv4"/></host></nmaprun>"""
    hosts = _parse_nmap_xml(xml)
    assert len(hosts) == 1
    assert hosts[0].ip == "1.2.3.4"
    assert hosts[0].hostname is None
    assert hosts[0].os_guess is None
    assert hosts[0].ports == []