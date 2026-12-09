"""
Phase 2 stabilization tests: scope guard matrix including the private-IP
policy and its interaction with lab targets and authorization routes.
"""

import tempfile
import os

import pytest

import utils.target_validation as tv
from core.scope_guard import (
    authorize_target,
    authorize_target_and_log,
    classify_ip_safety,
    is_in_scope,
    load_scope_file,
)

PRIVATE_CASES = ["10.1.2.3", "192.168.0.5", "127.0.0.1", "169.254.1.2", "10.0.0.0/8"]


def spec(target: str):
    return tv.validate_target(target)


# ---------------------------------------------------------------- base matrix

class TestDecisionMatrix:
    def test_non_interactive_without_overrides_refused(self):
        d = authorize_target(spec("example.com"), interactive=False)
        assert not d.allowed and d.source == "refused:non-interactive"

    def test_flag_authorizes(self):
        d = authorize_target(spec("example.com"), interactive=False, i_am_authorized=True)
        assert d.allowed and d.source == "flag"

    def test_config_authorizes(self):
        d = authorize_target(spec("example.com"), interactive=False, allow_any_target=True)
        assert d.allowed and d.source == "config"

    def test_prompt_yes_and_no(self):
        d = authorize_target(spec("example.com"), interactive=True, prompt_func=lambda t: True)
        assert d.allowed and d.source == "prompt"
        d = authorize_target(spec("example.com"), interactive=True, prompt_func=lambda t: False)
        assert not d.allowed and d.source == "refused:prompt-denied"


class TestPrivateTargetPolicy:
    """deny_private_targets: True must block all private paths; the
    default (False) must keep lab targets usable."""

    @pytest.mark.parametrize("target", PRIVATE_CASES)
    def test_denied_regardless_of_overrides(self, target):
        for kwargs in (
            {"i_am_authorized": True},
            {"allow_any_target": True},
            {"prompt_func": lambda t: True},
        ):
            d = authorize_target(
                spec(target),
                deny_private_targets=True,
                interactive=False,
                **kwargs,
            )
            assert not d.allowed
            assert d.source == "refused:private-target-policy"

    @pytest.mark.parametrize("target", ["example.com", "sub.trusted.example"])
    def test_domain_targets_unaffected_by_policy(self, target):
        d = authorize_target(spec(target), deny_private_targets=True, interactive=False, i_am_authorized=True)
        assert d.allowed

    @pytest.mark.parametrize("target", PRIVATE_CASES)
    def test_policy_off_keeps_lab_targets_working(self, target):
        d = authorize_target(spec(target), interactive=False, i_am_authorized=True)
        assert d.allowed

    def test_policy_beats_scope_file_and_flag(self, tmp_path):
        scope = tmp_path / "scope.txt"
        scope.write_text("127.0.0.1\n")
        d = authorize_target(
            spec("127.0.0.1"),
            scope_file=str(scope),
            i_am_authorized=True,
            deny_private_targets=True,
            interactive=False,
        )
        assert not d.allowed and d.source == "refused:private-target-policy"

    def test_public_ip_not_blocked_by_policy(self):
        d = authorize_target(
            spec("8.8.8.8"), deny_private_targets=True,
            interactive=False, i_am_authorized=True,
        )
        assert d.allowed and d.source == "flag"


class TestClassifyIpSafety:
    @pytest.mark.parametrize("host,expected", [
        ("127.0.0.1", "loopback"),
        ("10.1.2.3", "private"),
        ("169.254.9.9", "link_local"),
        ("0.0.0.0", "unspecified"),
        ("8.8.8.8", "public"),
        ("example.com", "domain"),
        ("224.0.0.1", "reserved"),
    ])
    def test_classes(self, host, expected):
        assert classify_ip_safety(host) == expected


# ---------------------------------------------------------------- scope files

class TestScopeFile:
    def _make_scope(self, tmp_path):
        scope = tmp_path / "scope.txt"
        scope.write_text("# lab scope\nexample.com\n10.0.0.0/8\n*.trusted.example\n")
        return str(scope)

    def test_match_and_refuse(self, tmp_path):
        path = self._make_scope(tmp_path)
        entries = load_scope_file(path)
        for t in ("example.com", "mail.example.com", "a.trusted.example", "10.2.3.4", "10.0.0.0/24"):
            assert is_in_scope(tv.validate_target(t), entries), t
        for t in ("evil.com", "11.0.0.1"):
            assert not is_in_scope(tv.validate_target(t), entries), t

    def test_flag_cannot_override_scope_file(self, tmp_path):
        path = self._make_scope(tmp_path)
        d = authorize_target(spec("evil.com"), scope_file=path, i_am_authorized=True, interactive=False)
        assert not d.allowed and d.source == "refused:out-of-scope"

    def test_missing_file_refused(self):
        d = authorize_target(spec("example.com"), scope_file="/nonexistent/x.txt", interactive=False)
        assert not d.allowed and d.source == "refused:scope-file-missing"


class TestAuditLog:
    def test_allowed_and_refused_logged(self, tmp_path):
        logs = tmp_path / "logs"
        authorize_target_and_log(
            spec("example.com"), i_am_authorized=True,
            interactive=False, scan_id="a-1", logs_dir=logs,
        )
        authorize_target_and_log(
            spec("127.0.0.1"), interactive=False,
            scan_id="a-2", logs_dir=logs,
        )
        content = (logs / "audit.log").read_text()
        assert "decision=ALLOWED source=flag target=example.com" in content
        assert "decision=REFUSED source=refused:non-interactive target=127.0.0.1" in content
        assert "scan_id=a-1" in content and "scan_id=a-2" in content


def test_deny_private_targets_blocks_localhost_alias():
    d = authorize_target(
        spec("localhost"),
        deny_private_targets=True,
        i_am_authorized=True,
        interactive=False,
    )
    assert not d.allowed
    assert d.source == "refused:private-target-policy"


def test_deny_private_targets_blocks_dot_localhost_alias():
    d = authorize_target(
        spec("app.localhost"),
        deny_private_targets=True,
        i_am_authorized=True,
        interactive=False,
    )
    assert not d.allowed
    assert d.source == "refused:private-target-policy"


def test_single_ip_scope_entry_matches_ip_target(tmp_path):
    scope = tmp_path / "scope.txt"
    scope.write_text("10.1.2.3\n")
    d = authorize_target(
        spec("10.1.2.3"),
        scope_file=str(scope),
        interactive=False,
    )
    assert d.allowed
    assert d.source == "scope-file"


def test_single_ip_scope_entry_does_not_match_other_ip(tmp_path):
    scope = tmp_path / "scope.txt"
    scope.write_text("10.1.2.3\n")
    d = authorize_target(
        spec("10.1.2.4"),
        scope_file=str(scope),
        interactive=False,
    )
    assert not d.allowed
