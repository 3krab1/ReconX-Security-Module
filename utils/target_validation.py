"""
Strict target-shape validation.

This module is the single funnel every scan target passes through before
any command line is built. Its job is two-fold:

1. Classify the target: domain name, IP address, or CIDR network.
2. Refuse anything that could be abused as a CLI argument (a value that
   starts with "-", embedded whitespace, control characters, absurd
   length, invalid hostname/IP syntax).

All engine wrappers (nmap, dig, subfinder, amass, ...) receive values
that already passed this validation. Injection-prevention here is
MANDATORY and is not affected by any scope/authorization setting.
"""

from __future__ import annotations

import dataclasses
import ipaddress
import re
from urllib.parse import urlsplit

__all__ = [
    "InvalidTargetError",
    "TargetSpec",
    "clean_target_input",
    "classify_target",
    "validate_target",
    "validate_web_target",
    "require_domain",
]


class InvalidTargetError(ValueError):
    """Raised when a target string is not a safe domain/IP/CIDR."""


# LABEL      : a single DNS label: alnum, may contain '-', no leading/trailing '-'.
# DOMAIN     : at least two labels (x.y). Lone "localhost" is special-cased.
# The whole name must be <= 253 characters (RFC 1035 wire limited to 255 octets).
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_DOMAIN_RE = re.compile(rf"^(?:{_LABEL}\.)+(?:[A-Za-z]|{_LABEL})$")

# Characters that must never appear in a target we hand to a CLI,
# even though we never use a shell. Cheap defense in depth.
# Square brackets are allowed (users write IPv6 as [::1]:port) and are
# handled by the IPv6 parser; '?' and '=' are inert in argv and later
# stripped together with the URL path.
_BAD_CHARS_RE = re.compile(r"[\s\x00-\x1f\x7f<>|;&$`\\'\"*~^(){}#]")

WORKAROUND_HOSTS = {"localhost"}

MAX_TARGET_LEN = 253


@dataclasses.dataclass(frozen=True)
class TargetSpec:
    """Normalized, classified scan target.

    ``raw`` and ``host`` are deliberately host-only so every tool
    receives a safe argv token. ``display`` keeps the user-visible
    scheme/port form for reports and audit logs; use it instead of
    ``raw`` whenever a human needs to see what was requested.
    """

    raw: str            # host-only form used for tool argv
    host: str           # bare host part: domain or IP, no scheme/port/path
    kind: str           # "domain" | "ip" | "cidr"
    port: int | None = None
    cidr: str | None = None  # canonical network string when kind == "cidr"
    display: str | None = None  # user-visible normalized target (scheme/port kept)


def clean_target_input(target: str) -> str:
    """
    Trim and normalize user input into a bare candidate string:
    strips whitespace, scheme prefix, path, and a trailing dot.

    A "<host>:<port>" suffix is preserved for classification; the
    port is peeled off later in validate_target().
    """
    if not isinstance(target, str):
        raise InvalidTargetError("Target must be a string")

    value = target.strip()
    if not value:
        raise InvalidTargetError("Target cannot be empty")

    if _BAD_CHARS_RE.search(value):
        raise InvalidTargetError(
            f"Target contains characters that are not allowed: {target!r}"
        )

    if value.startswith("-"):
        raise InvalidTargetError(
            "Target cannot start with '-' (looks like a command-line option)"
        )

    lowered = value.lower()

    # Strip a scheme prefix if present (http://a.example -> a.example).
    if "://" in lowered:
        scheme, _, rest = lowered.partition("://")
        if scheme not in ("http", "https", "dns", "network"):
            raise InvalidTargetError(
                f"Unsupported target scheme: {scheme!r}"
            )
        # A userinfo part (user@host) is never legitimate for us.
        if "@" in rest:
            raise InvalidTargetError("Target must not contain '@'")

        lowered = rest

    # Strip any path/query fragment — but never split a CIDR network.
    # A CIDR looks like "<ip>/<prefix>" where the prefix is all digits.
    if not (
        lowered.count("/") == 1
        and lowered.split("/", 1)[1].isdigit()
    ):
        for sep in ("/", "?", "#"):
            lowered = lowered.split(sep, 1)[0]

    # Trailing dot from FQDN notation.
    lowered = lowered.rstrip(".")

    if not lowered:
        raise InvalidTargetError(
            f"Target has no usable host part: {target!r}"
        )

    return lowered


def classify_host(host: str) -> TargetSpec:
    """Classify an already-cleaned host string (no scheme/port/path)."""
    # CIDR network, e.g. 10.0.0.0/24 or 2001:db8::/32.
    if "/" in host:
        try:
            network = ipaddress.ip_network(host, strict=False)
        except ValueError:
            raise InvalidTargetError(f"Invalid CIDR network: {host!r}") from None
        return TargetSpec(raw=host, host=str(network), kind="cidr", cidr=str(network))

    # Any explicit IPv6 zone identifier is rejected outright.
    if "%" in host:
        raise InvalidTargetError("IPv6 zone indices are not accepted")

    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return TargetSpec(raw=host, host=host, kind="ip")

    # Hostname (domain) — at least two labels, or the special "localhost".
    if _DOMAIN_RE.match(host) and len(host) <= MAX_TARGET_LEN:
        return TargetSpec(raw=host, host=host, kind="domain")

    if host in WORKAROUND_HOSTS:
        return TargetSpec(raw=host, host=host, kind="domain")

    raise InvalidTargetError(
        f"Target is not a valid domain, IP address, or CIDR: {host!r}"
    )


def validate_target(target: str) -> TargetSpec:
    """
    Full pipeline used by every entry point.

    1. clean_target_input(): trim, strip scheme/path, reject bad chars.
    2. If it ends with ":<port>", validate the port and remember it.
    3. classify_host(): domain / ip / cidr.

    Returns TargetSpec. Raises InvalidTargetError on any violation.
    """
    cleaned = clean_target_input(target)

    # Keep the scheme for reports / web scanner URLs. clean_target_input
    # has already rejected unsupported schemes, so this is safe to trust.
    scheme: str | None = None
    original = target.strip().lower()
    if "://" in original:
        scheme = original.split("://", 1)[0]

    port: int | None = None

    # Bracketed IPv6 (optionally followed by :port).
    if cleaned.startswith("["):
        closing = cleaned.find("]")
        if closing == -1:
            raise InvalidTargetError(
                f"Unclosed '[' in IPv6 target: {target!r}"
            )
        rest = cleaned[closing + 1:]
        host_part = cleaned[1:closing]

        if rest:
            if rest.startswith(":") and rest[1:].isdigit():
                # "::9" style would be ambiguous — require a real port.
                if not rest[1:]:
                    raise InvalidTargetError(
                        f"Invalid host:port combination: {target!r}"
                    )
                candidate_port = int(rest[1:])
                if not (1 <= candidate_port <= 65535):
                    raise InvalidTargetError(
                        f"Port out of range: {target!r}"
                    )
                port = candidate_port
            else:
                raise InvalidTargetError(
                    f"Unexpected text after IPv6 brackets: {target!r}"
                )
        cleaned = host_part

    # host:port only makes sense when there is exactly one ":"
    # (non-bracketed IPv6 has many colons and is left untouched).
    elif cleaned.count(":") == 1:
        host_part, _, port_part = cleaned.partition(":")
        if port_part.isdigit() and 1 <= int(port_part) <= 65535 and host_part:
            port = int(port_part)
            cleaned = host_part
        else:
            raise InvalidTargetError(
                f"Invalid host:port combination: {target!r}"
            )

    spec = classify_host(cleaned)

    # Build a user-visible normalized target. ``raw``/``host`` stay
    # host-only for tool argv; the port and scheme live in ``display``.
    if spec.kind == "cidr":
        display = spec.cidr or spec.host
    else:
        display_host = spec.host
        if spec.kind == "ip" and ":" in display_host:
            display_host = f"[{display_host}]"
        display = display_host
        if port is not None:
            display = f"{display}:{port}"
        if scheme:
            display = f"{scheme}://{display}"

    return dataclasses.replace(
        spec,
        port=port,
        display=display,
    )


def validate_web_target(target: str) -> str:
    """Validate a URL or bare host destined for an HTTP scanner.

    Unlike ``validate_target``, this accepts ordinary URL path/query
    characters (including ``&``) while still validating the scheme,
    host, port, and userinfo through the same host classifier. The
    original value is returned unchanged so callers can preserve the
    exact URL they were given.
    """
    if not isinstance(target, str):
        raise InvalidTargetError("Web target must be a string")

    value = target.strip()
    if not value:
        raise InvalidTargetError("Web target cannot be empty")

    candidate = value if "://" in value else f"http://{value}"
    try:
        parsed = urlsplit(candidate)
    except ValueError as exc:
        raise InvalidTargetError(
            f"Invalid web target {target!r}: {exc}"
        ) from exc

    if parsed.scheme not in {"http", "https"}:
        raise InvalidTargetError(
            f"Unsupported web scheme in {target!r}: {parsed.scheme!r}"
        )
    if parsed.username is not None or parsed.password is not None:
        raise InvalidTargetError(
            "Web target must not contain userinfo (user:pass@host)"
        )
    host = parsed.hostname
    if not host:
        raise InvalidTargetError(f"Web target has no host: {target!r}")
    try:
        port = parsed.port
    except ValueError as exc:
        raise InvalidTargetError(
            f"Invalid web target port in {target!r}: {exc}"
        ) from exc

    host_token = f"[{host}]" if ":" in host else host
    if port is not None:
        host_token = f"{host_token}:{port}"
    validate_target(host_token)
    return value


def require_domain(target: str) -> str:
    """
    Convenience for stages that only make sense for domains
    (subdomain enumeration, DNS records).

    Raises InvalidTargetError unless the target classifies as a domain.
    """
    spec = validate_target(target)
    if spec.kind != "domain":
        raise InvalidTargetError(
            f"Stage requires a domain target, got {spec.kind}: {target!r}"
        )
    return spec.host
