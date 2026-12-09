"""
Unified data contract between:
  - Security module (this code)  -> produces this JSON
  - AI module (teammate)          -> consumes it to reason about vulns
  - Fullstack module (teammate)   -> stores / displays it

The schema is versioned (`ScanReport.schema_version`). Additive,
optional fields are backward compatible; removing or changing the
meaning of a field is a cross-team change. If you add a new tool later,
map its output into these models instead of inventing a new shape — the
whole point is that the other two modules never need to know which CLI
tool produced a given field.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    DONE = "done"
    # Ran to completion but at least one stage failed or was stopped by
    # the deadline; partial results are kept. Consumers must not treat
    # PARTIAL as a clean success.
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ScanType(str, Enum):
    NETWORK = "network"
    WEB = "web"
    FULL = "full"


class ScanMode(str, Enum):
    """
    PASSIVE: subfinder and DNS enumeration — pulls subdomains and DNS
    records from public sources (certificate-transparency logs, passive
    DNS, public resolvers). No packets are sent to the target's own
    servers, but the scan still requires authorization and respects the
    configured scope; third-party data sources may observe the queries.

    ACTIVE: adds nmap port scanning, httpx live-host probing, nuclei
    template matching, and content discovery — all of these send real
    traffic to the target. Only unlocked after the scope guard has
    authorized the target.
    """

    PASSIVE = "passive"
    ACTIVE = "active"


class Port(BaseModel):
    port: int
    protocol: str = "tcp"
    state: str
    service: Optional[str] = None
    product: Optional[str] = None
    version: Optional[str] = None
    # Parsed straight from the Nmap XML (None when the scan did not
    # collect them). Optional so older reports and lighter scans keep
    # validating.
    reason: Optional[str] = None
    extra_info: Optional[str] = None
    tunnel: Optional[str] = None
    cpe: list[str] = Field(default_factory=list)
    scripts: list[dict] = Field(default_factory=list)


class HostResult(BaseModel):
    ip: str
    hostname: Optional[str] = None
    os_guess: Optional[str] = None
    ports: list[Port] = Field(default_factory=list)


class Subdomain(BaseModel):
    name: str
    resolved_ip: Optional[str] = None
    http_status: Optional[int] = None
    technologies: list[str] = Field(default_factory=list)
    title: Optional[str] = None
    url: Optional[str] = None


class EndpointResult(BaseModel):
    """
    Normalized result for a single discovered web endpoint.
    The source tool (ffuf) is intentionally hidden from the schema.
    """

    url: str
    status_code: Optional[int] = None
    content_length: Optional[int] = None
    redirect_location: Optional[str] = None


class EndpointDiscoveryResult(BaseModel):
    """Collection of normalized endpoints discovered during a scan."""

    endpoints: list[EndpointResult] = Field(default_factory=list)


class DNSRecord(BaseModel):
    """
    A single normalized DNS record (A, AAAA, CNAME, MX, NS, TXT, ...).
    The tool used to fetch it is intentionally hidden from the schema.
    """

    name: str
    record_type: str
    value: str
    ttl: Optional[int] = None


class DNSResult(BaseModel):
    """All DNS records collected for one domain."""

    domain: str
    records: list[DNSRecord] = Field(default_factory=list)


class Finding(BaseModel):
    """A raw signal from a tool (e.g. a nuclei template hit).

    This is a *potential* signal, not a confirmed vulnerability. The
    ``verification_status`` field makes that distinction explicit for
    downstream consumers instead of relying on the section title.
    """

    source_tool: str
    template_id: Optional[str] = None
    severity: Optional[str] = None
    matched_at: str
    description: Optional[str] = None
    verification_status: Optional[str] = None
    metadata: dict = Field(default_factory=dict)


class NetworkResult(BaseModel):
    hosts: list[HostResult] = Field(default_factory=list)


class WebResult(BaseModel):
    subdomains: list[Subdomain] = Field(default_factory=list)


class NormalizedFinding(BaseModel):
    """Tool-agnostic record produced by the normalization layer.

    Fields are optional: only populate what a tool actually reported.
    Tool-specific detail belongs in `metadata`.
    """

    id: Optional[str] = None
    scan_id: Optional[str] = None
    target: Optional[str] = None
    asset: Optional[str] = None
    asset_type: Optional[str] = None
    finding_type: Optional[str] = None
    value: Optional[str] = None
    host: Optional[str] = None
    ip: Optional[str] = None
    port: Optional[int] = None
    protocol: Optional[str] = None
    url: Optional[str] = None
    path: Optional[str] = None
    status_code: Optional[int] = None
    service: Optional[str] = None
    technology: Optional[str] = None
    version: Optional[str] = None
    source_tool: str
    severity: Optional[str] = None
    verification_status: Optional[str] = None
    metadata: dict = Field(default_factory=dict)
    discovered_at: Optional[datetime] = None
    sources: list[str] = Field(default_factory=list)


class ToolExecutionStatus(BaseModel):
    """Per-tool execution status for reporting."""

    tool: str
    category: str = ""
    status: str = "SKIPPED"
    findings: int = 0
    duration_seconds: Optional[float] = None
    error: Optional[str] = None


class ScanReport(BaseModel):
    """The single object handed off to the AI and fullstack modules."""

    # Consumers can use this to reject incompatible payloads instead of
    # silently guessing at field semantics.
    schema_version: str = "1.0"
    scan_id: str
    target: str
    target_type: Optional[str] = None  # domain | ip | cidr
    authorization_source: Optional[str] = None
    scan_type: ScanType
    mode: ScanMode
    status: ScanStatus
    started_at: datetime
    finished_at: Optional[datetime] = None
    network_deep_scan: bool = False

    network: Optional[NetworkResult] = None
    web: Optional[WebResult] = None
    endpoint_discovery: Optional[EndpointDiscoveryResult] = None
    dns: Optional[DNSResult] = None

    findings: list[Finding] = Field(default_factory=list)
    normalized_findings: list[NormalizedFinding] = Field(default_factory=list)
    tool_results: list[ToolExecutionStatus] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
