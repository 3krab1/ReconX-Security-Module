# Unified result schema

`schemas.py` is the contract between the security module, the AI module,
and the full-stack module. Treat changes as cross-team changes.

## `ScanReport`

| Field | Meaning |
| --- | --- |
| `schema_version` | Contract version; additive optional fields keep `1.0` compatible. |
| `scan_id` | UUID for the scan. |
| `target` | Normalized user-visible target, including an explicit scheme/port. |
| `target_type` | `domain`, `ip`, or `cidr`. |
| `authorization_source` | Scope decision source (`scope-file`, `flag`, `config`, `prompt`, or a refusal source). |
| `scan_type` | `web`, `network`, or `full`. |
| `mode` | `passive` or `active`. |
| `status` | `pending`, `running`, `done`, `partial`, `failed`, `cancelled`. |
| `started_at`, `finished_at` | UTC timestamps. |
| `network_deep_scan` | Whether deep Nmap mode was requested. |
| `network` | `NetworkResult` with hosts and ports. |
| `web` | `WebResult` with subdomains/HTTP results. |
| `dns` | `DNSResult` with normalized records. |
| `endpoint_discovery` | FFUF endpoint results. |
| `findings` | Raw tool signals (currently Nuclei). Potential only. |
| `normalized_findings` | Deduplicated, tool-agnostic findings. |
| `tool_results` | Per-tool status, category, count, duration, error. |
| `errors` | Stage failures, deadline/cancellation notes, skip reasons. |

## `NormalizedFinding`

Fields are optional where a tool does not report them:

`id`, `scan_id`, `target`, `asset`, `asset_type`, `finding_type`,
`value`, `host`, `ip`, `port`, `protocol`, `url`, `path`,
`status_code`, `service`, `technology`, `version`, `source_tool`,
`severity`, `verification_status`, `metadata`, `discovered_at`,
`sources`.

`finding_type` values currently include:

- `dns_record`
- `subdomain`
- `host`
- `port`
- `technology`
- `endpoint`
- `vulnerability_signal`

`verification_status` is `potential` for Nuclei signals. Asset findings
leave it unset. A consumer must not treat a potential signal as a
confirmed vulnerability without independent evidence.

`target` on every normalized finding uses the same user-visible form as
`ScanReport.target`, so an explicit port is not lost between the report
header and its findings.

## Severity

The canonical labels are `Informational`, `Low`, `Medium`, `High`, and
`Critical`. Tool values such as `info` are normalized to
`Informational` for display and counting.

## Deduplication

`core/dedup.py` uses deterministic canonical keys:

- ports: `(ip|host, port, protocol)`;
- hosts/subdomains: canonical host;
- endpoints: canonical URL + status;
- technologies: URL/host + technology + version;
- DNS: host + record type + value;
- vulnerability signals: canonical matched URL + template identity
  (ID, else name/description) + matcher + sorted extracted results +
  type.

Genuine duplicates merge `sources` and list/dict metadata. Different
ports, status codes, templates, matchers, or extracted observations are
kept separate. For duplicate port records, an `open` state wins over a
`closed`/`filtered` observation from another tool, so a real open port
is not hidden.

## Raw output

The schema preserves structured evidence and metadata. The original
tool output is not embedded wholesale in `ScanReport`; tool commands and
failures are logged to `logs/reconx.log`. If a consumer needs the raw
blob, add a bounded `raw_output_ref`/artifact store rather than putting
unbounded tool output into the JSON contract.
