"""
Explicit adapter registry.

Phase 3 keeps registration explicit and importable (deterministic);
Phase 4 adds auto-discovery for the expanded tool set on top of this.
"""

from __future__ import annotations

from adapters.base import (
    AdapterNotFoundError,
    ExecutionRecord,
    ScanContext,
    ToolAdapter,
    ToolAvailability,
)
from adapters.dig import DigAdapter
from adapters.ffuf import FfufAdapter
from adapters.gobuster import GobusterAdapter
from adapters.katana import KatanaAdapter
from adapters.naabu import NaabuAdapter
from adapters.nmap import NmapAdapter
from adapters.whatweb import WhatWebAdapter

ADAPTER_CLASSES: dict[str, type[ToolAdapter]] = {
    cls.name: cls
    for cls in (
        NmapAdapter,
        DigAdapter,
        FfufAdapter,
        NaabuAdapter,
        WhatWebAdapter,
        KatanaAdapter,
        GobusterAdapter,
    )
}


def get_adapter(name: str) -> ToolAdapter:
    try:
        return ADAPTER_CLASSES[name]()
    except KeyError:
        raise AdapterNotFoundError(name) from None


def iter_adapter_classes() -> list[type[ToolAdapter]]:
    """All registered adapter classes, registry insertion order."""
    return list(ADAPTER_CLASSES.values())


async def check_adapters() -> list[ToolAvailability]:
    """Availability + version for every registered adapter."""
    results: list[ToolAvailability] = []

    for cls in iter_adapter_classes():
        results.append(await cls().is_available())

    return results


__all__ = [
    "ADAPTER_CLASSES",
    "AdapterNotFoundError",
    "ExecutionRecord",
    "ScanContext",
    "ToolAdapter",
    "ToolAvailability",
    "check_adapters",
    "get_adapter",
    "iter_adapter_classes",
]
