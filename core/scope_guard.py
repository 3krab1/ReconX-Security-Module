"""
Scope guard: authorization decisions before any tool runs.

Policy matrix (approved Phase 0 refinement):

| Situation                                              | Behavior            |
| ------------------------------------------------------ | ------------------- |
| scope file provided, target in scope                    | proceed             |
| scope file provided, target out of scope                | REFUSE (locked)     |
| no scope file -> interactive prompt (y/n)               | proceed only on yes |
| no scope file + i_am_authorized=True                    | skip prompt         |
| no scope file + allow_any_target: true (config.yaml)    | skip prompt         |
| no scope file, non-interactive (no TTY), no override    | REFUSE              |

Target-shape validation is NOT part of this module's flexibility —
that happens first, in utils/target_validation.py, and is mandatory no
matter what.

Every decision (allowed or refused) is written to logs/audit.log with
target + timestamp + source of authorization.
"""

from __future__ import annotations

import dataclasses
import ipaddress
import re
import sys
from pathlib import Path
from typing import Callable, Iterable

import utils.target_validation as tv
from config import LOGS_DIR
from utils.logging_setup import get_audit_logger

__all__ = [
    "ScopeDecision",
    "ScopeEntry",
    "load_scope_file",
    "is_in_scope",
    "classify_ip_safety",
    "authorize_target",
    "authorize_target_and_log",
]


def classify_ip_safety(host: str) -> str:
    """
    Classify an IP/host against network-address families.

    Returns one of: "domain", "public", "private", "loopback",
    "link_local", "reserved", "unspecified".
    """
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return "domain"

    if address.is_loopback:
        return "loopback"
    if address.is_link_local:
        return "link_local"
    if address.is_unspecified:
        return "unspecified"
    if address.is_private:
        return "private"
    if address.is_multicast or address.is_reserved:
        return "reserved"
    return "public"


@dataclasses.dataclass
class ScopeEntry:
    """One parsed line from a scope file."""

    kind: str                # "domain" | "ip" | "cidr"
    domain: str | None = None
    network: ipaddress._BaseNetwork | None = None  # for ip / cidr entries

    def matches(self, spec: tv.TargetSpec) -> bool:
        if self.kind == "domain" and spec.kind == "domain":
            entry = self.domain or ""
            if spec.host == entry or spec.host.endswith("." + entry):
                return True
        if self.kind == "ip" and spec.kind == "ip":
            # A single-IP scope entry is stored as a /32 (or /128)
            # network, so membership — not network equality — is the
            # correct check.
            return (
                self.network is not None
                and ipaddress.ip_address(spec.host) in self.network
            )
        if self.kind == "ip" and spec.kind == "cidr":
            # An IP entry contains the CIDR only if the entry network
            # covers the whole requested network.
            try:
                net = ipaddress.ip_network(spec.cidr, strict=False)  # type: ignore[arg-type]
            except ValueError:
                return False
            return self.network is not None and net.subnet_of(self.network)  # type: ignore[union-attr,operator]
        if self.kind == "cidr" and spec.kind == "cidr":
            try:
                requested = ipaddress.ip_network(spec.cidr, strict=False)
            except (ValueError, TypeError):
                return False
            try:
                return (
                    self.network is not None
                    and requested.subnet_of(self.network)
                )
            except TypeError:
                # Different IP versions can never contain each other.
                return False
        if self.kind == "cidr" and spec.kind == "ip":
            return ipaddress.ip_address(spec.host) in self.network  # type: ignore[operator]
        return False


@dataclasses.dataclass
class ScopeDecision:
    """Result of the authorization step."""

    allowed: bool
    source: str        # scope-file | prompt | flag | config | refused:<reason-key>
    reason: str


# ---------------------------------------------------------------- scope file

def _parse_line(line: str) -> ScopeEntry | None:
    value = line.strip().rstrip(".").lower()
    if not value or value.startswith("#"):
        return None

    # Wildcard form "*.example.com" is treated as the registered domain.
    value = value.removeprefix("*.")

    # ipaddress wins when the line is an IP or CIDR.
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        pass
    else:
        kind = "cidr" if "/" in value else "ip"
        return ScopeEntry(kind=kind, network=network)

    try:
        spec = tv.classify_host(value)
    except tv.InvalidTargetError:
        return None

    if spec.kind == "domain":
        return ScopeEntry(kind="domain", domain=spec.host)
    if spec.kind == "ip":
        return ScopeEntry(kind="ip", network=ipaddress.ip_address(spec.host))
    return ScopeEntry(kind="cidr", network=ipaddress.ip_network(spec.cidr, strict=False))  # type: ignore[arg-type]


def load_scope_file(path: str | Path) -> list[ScopeEntry]:
    """
    Parse a scope file into ScopeEntry items.

    Lines may be domains, IPs, CIDRs, or "*.domain" wildcards.
    '#' starts a comment. Invalid lines are skipped with a warning
    (so one typo does not brick a whole scope file).
    """
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"Scope file not found: {path}")

    entries: list[ScopeEntry] = []
    for number, line in enumerate(
        path.read_text(encoding="utf-8", errors="replace").splitlines(),
        start=1,
    ):
        entry = _parse_line(line)
        if entry is None:
            if line.strip() and not line.strip().startswith("#"):
                import logging
                logging.getLogger(__name__).warning(
                    "scope file %s line %d: unrecognized target %r",
                    path, number, line.strip(),
                )
            continue
        entries.append(entry)

    return entries


def is_in_scope(spec: tv.TargetSpec, entries: Iterable[ScopeEntry]) -> bool:
    """True when the validated target matches any entry."""
    return any(entry.matches(spec) for entry in entries)


# ------------------------------------------------------------------ decisions

def _default_prompt(target_label: str) -> bool:
    """Interactive y/n confirmation. Returns True only on explicit yes."""
    try:
        answer = input(
            f"Confirm you are authorized to scan {target_label} (y/n): "
        ).strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return answer in {"y", "yes"}


def authorize_target(
    spec: tv.TargetSpec,
    *,
    scope_file: str | Path | None = None,
    i_am_authorized: bool = False,
    allow_any_target: bool = False,
    deny_private_targets: bool = False,
    interactive: bool | None = None,
    prompt_func: Callable[[str], bool] | None = None,
) -> ScopeDecision:
    """
    Apply the policy matrix for one target.

    interactive: None auto-detects a TTY on stdin. Tests pass False with
    prompt_func injected, or True with a fake prompt_func.
    """
    if interactive is None:
        interactive = sys.stdin is not None and sys.stdin.isatty()

    target_label = spec.display or spec.raw or spec.host

    # 0. Platform-level IP policy: private/loopback/link-local targets
    # are refused regardless of scope files or overrides when enabled.
    # "localhost" is a domain-shaped loopback alias and must not bypass
    # the policy just because it is not an IP literal.
    if (
        deny_private_targets
        and spec.kind == "domain"
        and (
            spec.host == "localhost"
            or spec.host.endswith(".localhost")
        )
    ):
        return ScopeDecision(
            allowed=False,
            source="refused:private-target-policy",
            reason=(
                "loopback targets are denied by policy "
                "(deny_private_targets: true in config.yaml)"
            ),
        )

    if deny_private_targets and spec.kind in ("ip", "cidr"):
        if spec.kind == "ip":
            safety = classify_ip_safety(spec.host)
        else:
            try:
                network = ipaddress.ip_network(spec.cidr, strict=False)  # type: ignore[arg-type]
            except ValueError:
                network = None
            first = next(network.hosts(), None) if network else None  # type: ignore[union-attr]
            safety = (
                classify_ip_safety(str(first)) if first else "domain"
            )
        if safety in {"private", "loopback", "link_local", "reserved",
                      "unspecified"}:
            return ScopeDecision(
                allowed=False,
                source="refused:private-target-policy",
                reason=(
                    f"{safety} targets are denied by policy "
                    "(deny_private_targets: true in config.yaml)"
                ),
            )

    # 1. Explicit scope file is the strictest path.
    if scope_file:
        try:
            entries = load_scope_file(scope_file)
        except FileNotFoundError:
            return ScopeDecision(
                allowed=False,
                source="refused:scope-file-missing",
                reason=f"scope file not found: {scope_file}",
            )

        if is_in_scope(spec, entries):
            return ScopeDecision(
                allowed=True,
                source="scope-file",
                reason=f"target matched scope file {scope_file}",
            )

        return ScopeDecision(
            # Locked even when i_am_authorized / allow_any_target were
            # given: an explicitly provided scope file is a promise.
            allowed=False,
            source="refused:out-of-scope",
            reason=(
                f"target {target_label} is not covered by scope file "
                f"{scope_file}"
            ),
        )

    # 2. Silent override for lab / personal use (config.yaml).
    if allow_any_target:
        return ScopeDecision(
            allowed=True,
            source="config",
            reason="allow_any_target=true in config.yaml",
        )

    # 3. Explicit CLI flag.
    if i_am_authorized:
        return ScopeDecision(
            allowed=True,
            source="flag",
            reason="i_am_authorized=True was passed",
        )

    # 4. Interactive confirmation.
    if interactive:
        confirm = prompt_func or _default_prompt
        if confirm(target_label):
            return ScopeDecision(
                allowed=True,
                source="prompt",
                reason="user confirmed authorization interactively",
            )
        return ScopeDecision(
            allowed=False,
            source="refused:prompt-denied",
            reason="user declined authorization",
        )

    # 5. Non-interactive without overrides.
    return ScopeDecision(
        allowed=False,
        source="refused:non-interactive",
        reason=(
            "no scope file and not interactive — pass i_am_authorized=True "
            "or set allow_any_target: true in config.yaml"
        ),
    )


def _audit_field(value, limit: int = 500) -> str:
    """Keep one audit record on one line and bound its size."""
    text = str(value).replace("\r", " ").replace("\n", " ")
    return text[:limit]


def log_scope_decision(
    spec: tv.TargetSpec,
    decision: ScopeDecision,
    *,
    scan_id: str | None = None,
    logs_dir: Path | None = None,
) -> None:
    """Append one audit line for this decision (allowed or refused)."""
    audit = get_audit_logger(logs_dir or LOGS_DIR)
    detail = (
        f"detail={_audit_field(decision.reason)}"
        if decision.reason
        else "detail=-"
    )
    scan_token = f"scan_id={_audit_field(scan_id)}" if scan_id else "scan_id=-"
    audit.info(
        "decision=%s source=%s target=%s kind=%s %s %s",
        "ALLOWED" if decision.allowed else "REFUSED",
        _audit_field(decision.source),
        _audit_field(spec.display or spec.raw or spec.host),
        _audit_field(spec.kind),
        scan_token,
        detail,
    )


def authorize_target_and_log(
    spec: tv.TargetSpec,
    *,
    scope_file: str | Path | None = None,
    i_am_authorized: bool = False,
    allow_any_target: bool = False,
    deny_private_targets: bool = False,
    interactive: bool | None = None,
    prompt_func: Callable[[str], bool] | None = None,
    scan_id: str | None = None,
    logs_dir: Path | None = None,
) -> ScopeDecision:
    """authorize_target() + audit log write. The default entry point."""
    decision = authorize_target(
        spec,
        scope_file=scope_file,
        i_am_authorized=i_am_authorized,
        allow_any_target=allow_any_target,
        deny_private_targets=deny_private_targets,
        interactive=interactive,
        prompt_func=prompt_func,
    )
    log_scope_decision(
        spec, decision, scan_id=scan_id, logs_dir=logs_dir
    )
    return decision
