"""
Phase 2 stabilization tests: target validation regression lock
(injection prevention stays mandatory for every stage).
"""

import pytest

import utils.target_validation as tv

ACCEPTED = [
    ("example.com", "domain"),
    ("sub.example.com", "domain"),
    ("LOCALHOST", "domain"),
    ("localhost", "domain"),
    ("http://Example.com/path", "domain"),
    ("http://example.com/path?x=1", "domain"),
    ("example.com.", "domain"),
    ("10.1.2.3", "ip"),
    ("127.0.0.1", "ip"),
    ("127.0.0.1:8000", "ip"),
    ("[::1]:9", "ip"),
    ("[fe80::1]", "ip"),
    ("fe80::1", "ip"),
    ("10.0.0.0/24", "cidr"),
    ("2001:db8::/32", "cidr"),
]

REJECTED = [
    "",
    "   ",
    None,
    "--dataroot=/tmp",          # option-shaped
    "-p-",
    "-",
    "a b.com",                  # whitespace
    "bad..com",                 # empty label
    "fe80::1%eth0",             # IPv6 zone
    "127.0.0.1:99999",          # port out of range
    "127.0.0.1:0",
    "invalid host:port",
    "$(id)",
    "a`b.com",
    "user@host.com",            # userinfo
    "x;ls",
    "https://eviluser@host.example",  # userinfo in URL form
    "[::1",                     # unclosed bracket
    "[::1]junk",                # trailing junk after brackets
    "not a domain",
    "a" * 300,                  # absurd length
]


class TestAccepted:
    @pytest.mark.parametrize("raw,kind", ACCEPTED)
    def test_accept(self, raw, kind):
        got = tv.validate_target(raw)
        assert got.kind == kind, f"{raw!r} classified {got.kind}"

class TestRejected:
    @pytest.mark.parametrize("raw", REJECTED)
    def test_reject(self, raw):
        with pytest.raises(tv.InvalidTargetError):
            tv.validate_target(raw)


class TestNormalization:
    def test_scheme_and_path_stripped(self):
        assert tv.validate_target("http://Example.com/path").host == "example.com"

    def test_port_peeled(self):
        got = tv.validate_target("127.0.0.1:8000")
        assert got.host == "127.0.0.1" and got.port == 8000

    def test_cidr_normalization(self):
        got = tv.validate_target("10.0.0.0/24")
        assert got.cidr == "10.0.0.0/24"
        got = tv.validate_target("1.2.3.4/8")  # host bits set -> normalized
        assert got.cidr == "1.0.0.0/8"


class TestWebTarget:
    def test_accepts_query_ampersands(self):
        value = "https://example.com/search?a=1&b=2"
        assert tv.validate_web_target(value) == value

    def test_accepts_bare_host_and_port(self):
        assert tv.validate_web_target("example.com:8080") == "example.com:8080"

    def test_accepts_ipv6_url(self):
        value = "http://[::1]:8080/path"
        assert tv.validate_web_target(value) == value

    def test_rejects_userinfo(self):
        with pytest.raises(tv.InvalidTargetError):
            tv.validate_web_target("http://user:pass@example.com/")

    def test_rejects_non_http_scheme(self):
        with pytest.raises(tv.InvalidTargetError):
            tv.validate_web_target("file:///etc/passwd")

    def test_rejects_bad_port(self):
        with pytest.raises(tv.InvalidTargetError):
            tv.validate_web_target("http://example.com:99999/")
