"""Deterministic deduplication of NormalizedFinding records."""

from __future__ import annotations

from typing import Iterable
from urllib.parse import urlsplit, urlunsplit

from schemas import NormalizedFinding


def _canon_host(value: str | None) -> str | None:
    if value is None:
        return None
    return value.strip().lower().rstrip(".")


def _canon_url(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    # Tool output is not guaranteed to be an absolute URL. Prefix a
    # scheme so host/port parsing works, rather than producing an
    # unusable "http:///host" canonical form.
    if "://" not in value:
        value = "http://" + value.lstrip("/")
    try:
        parsed = urlsplit(value)
    except ValueError:
        return value.lower()
    scheme = (parsed.scheme or "http").lower()
    host = (parsed.hostname or "").lower()
    try:
        port = parsed.port
    except ValueError:
        # Malformed tool output must not crash the whole scan.
        return value.lower()
    netloc = f"[{host}]" if ":" in host else host
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{netloc}:{port}"
    path = parsed.path or "/"
    # Normalize trailing slash: keep root "/", drop trailing slash otherwise.
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")
    query = parsed.query
    return urlunsplit((scheme, netloc, path, query, ""))


def canonical_key(record: NormalizedFinding) -> tuple:
    finding_type = (record.finding_type or "").lower()
    host = _canon_host(record.host or record.asset)
    ip = record.ip
    port = record.port
    protocol = (record.protocol or "").lower() if record.protocol else None
    url = _canon_url(record.url)
    path = record.path
    tech = (record.technology or "").lower() if record.technology else None
    version = record.version
    status = record.status_code
    service = (record.service or "").lower() if record.service else None

    if finding_type in {"port"}:
        return ("port", ip or host, port, protocol)
    if finding_type in {"subdomain", "host"}:
        return ("host", host or ip)
    if finding_type in {"endpoint"}:
        return ("endpoint", url, status)
    if finding_type in {"technology"}:
        return ("technology", url or host, tech, version)
    if finding_type in {"dns_record"}:
        return ("dns", host, record.metadata.get("record_type"), record.value)
    if finding_type in {"vulnerability_signal"}:
        metadata = record.metadata or {}
        # template_id is the primary identity, but Nuclei records can
        # legitimately omit it. Fall back to template_name/description
        # so two different templates on the same URL do not collapse
        # into one finding. Matcher/extracted values distinguish
        # multiple observations produced by the same template.
        template_identity = (
            metadata.get("template_id")
            or metadata.get("template_name")
            or metadata.get("description")
        )
        extracted = metadata.get("extracted_results") or []
        if isinstance(extracted, str):
            extracted = [extracted]
        extracted_key = tuple(
            sorted(str(item) for item in extracted)
        )
        return (
            "finding",
            _canon_url(record.value) or record.value,
            template_identity,
            metadata.get("matcher_name"),
            extracted_key,
            metadata.get("type"),
        )
    return (finding_type, host or ip or url, port, path, status, tech, version)


def dedupe(records: Iterable[NormalizedFinding]) -> list[NormalizedFinding]:
    merged: dict[tuple, NormalizedFinding] = {}
    order: list[tuple] = []
    for record in records:
        key = canonical_key(record)
        if key not in merged:
            merged[key] = record.model_copy(deep=True)
            # ensure sources list
            if not merged[key].sources:
                merged[key].sources = [merged[key].source_tool]
            order.append(key)
            continue

        existing = merged[key]
        # merge provenance
        for src in [record.source_tool] + list(record.sources or []):
            if src and src not in existing.sources:
                existing.sources.append(src)
        if record.source_tool and record.source_tool not in existing.sources:
            existing.sources.append(record.source_tool)
        # fill missing scalars
        for field in (
            "ip", "host", "port", "protocol", "url", "path", "status_code",
            "service", "technology", "version", "severity",
            "verification_status", "value", "asset", "asset_type",
        ):
            if getattr(existing, field) is None and getattr(record, field) is not None:
                setattr(existing, field, getattr(record, field))
        # merge metadata, preserving list values from both records
        for k, v in (record.metadata or {}).items():
            if k not in (existing.metadata or {}):
                existing.metadata[k] = v
            else:
                ev = existing.metadata.get(k)
                if k == "state":
                    # Naabu only reports open ports; if Nmap's record
                    # says closed/filtered for the same port, prefer the
                    # actionable open observation rather than losing it.
                    if (
                        str(ev).lower() != "open"
                        and str(v).lower() == "open"
                    ):
                        existing.metadata[k] = v
                elif isinstance(ev, list) and isinstance(v, list):
                    for item in v:
                        if item not in ev:
                            ev.append(item)
                elif isinstance(ev, dict) and isinstance(v, dict):
                    for dk, dv in v.items():
                        if dk not in ev:
                            ev[dk] = dv
                elif ev is None:
                    existing.metadata[k] = v
        # keep source_tool as first
        if not existing.source_tool:
            existing.source_tool = record.source_tool

    return [merged[k] for k in order]