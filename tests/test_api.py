"""Small API contract tests that do not require a live HTTP client."""

import asyncio

from api.main import health


def test_health_endpoint_contract():
    result = asyncio.run(health())
    assert result["status"] == "ok"
    assert result["service"] == "reconx-security-module"
    assert isinstance(result["scans_in_memory"], int)


def test_scan_request_supports_deep_scan_and_deadline():
    from api.main import ScanRequest
    from schemas import ScanMode, ScanType

    req = ScanRequest(
        target="127.0.0.1:8080",
        scan_type=ScanType.WEB,
        mode=ScanMode.ACTIVE,
        network_deep_scan=True,
        deadline_seconds=120,
    )
    assert req.network_deep_scan is True
    assert req.deadline_seconds == 120


def test_scan_request_rejects_absurd_deadline():
    import pytest
    from pydantic import ValidationError

    from api.main import ScanRequest

    with pytest.raises(ValidationError):
        ScanRequest(target="example.com", deadline_seconds=1)
