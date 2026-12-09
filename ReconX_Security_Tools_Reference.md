# ReconX Security Tools Reference

**Scope:** every external security tool integrated into the Security Module.
**Source of truth:** `core/*_scan.py`, `config.py`, `api/main.py`, `core/orchestrator.py`.

ReconX integrates **11 external tools**:

| Area | Tools |
| --- | --- |
| DNS and subdomains | `dig`, `subfinder`, `amass` |
| Ports and services | `naabu`, `nmap` |
| HTTP probing | `httpx` (ProjectDiscovery Go build) |
| Technology fingerprinting | `whatweb` |
| Crawling and content discovery | `katana`, `gobuster`, `ffuf` |
| Vulnerability signals | `nuclei` |

All tools are executed with an argument list (`shell=False`) through
`utils/tool_runner.py`. No command string is ever interpolated into a shell.

---

## 1. Nmap

| Item | Detail |
| --- | --- |
| **Implemented in** | `core/network_scan.py` (`scan_network`, `build_nmap_command`, `_parse_nmap_xml`); adapter `adapters/nmap.py` |
| **Purpose** | Port scanning, service/version detection, optional scripts and OS detection |
| **Discovers** | Host state, TCP ports and states, services, products, versions, CPEs, NSE script output, OS guess |
| **Why ReconX uses it** | It is the authoritative service/version source that decides whether a port is web, and the deep-scan option |
| **When it runs** | NETWORK/FULL in active mode; WEB active mode when an explicit port is given (targeted service check) |
| **Timeout** | `NMAP_TIMEOUT = 600` s |
| **Binary** | `NMAP_BIN` (`nmap`, override `RECONX_NMAP_BIN`) |

### Exact command construction

`build_nmap_command(nmap_bin, host, top_ports=1000, deep_scan=False, ports=None)`:

Standard scan:

```
nmap -sV -T4 --top-ports=1000 -oX - -- <host>
```

Deep scan:

```
nmap -sV -sC -O -T4 -p- -oX - -- <host>
```

Explicit port list (from Naabu or the user):

```
nmap -sV -T4 -p <ports> -oX - -- <host>
```

If `deep_scan` is also true with an explicit port list, `-sC -O` are inserted
after the binary name while the explicit `-p` list is kept.

Important arguments:

- `-sV` service/version detection;
- `-T4` timing template;
- `--top-ports=N` common TCP ports (capped at `MAX_PORTS_FULL_SCAN = 1000`);
- `-p-` all TCP ports (deep only);
- `-sC` default NSE scripts, `-O` OS detection (deep only);
- `-oX -` XML to stdout;
- `--` end-of-options so the host can never be parsed as an option.

### Execution and parsing

`run_tool` executes Nmap; `_parse_nmap_xml` uses `xml.etree.ElementTree` and
builds `HostResult`/`Port` objects. It skips hosts without an address, ports
outside 1-65535, and keeps state, service, product, version, reason,
extra-info, tunnel, CPEs and script blocks.

### Normalization and report

`normalize_network_hosts` produces one `NormalizedFinding` per port
(`asset_type="port"`, `value="<port>/<proto>"`) with service/version and
metadata (state, reason, CPE, scripts, OS guess), or one `host` finding when no
ports are returned. The CLI report prints section `[7] NETWORK SCAN - NMAP`.

### Failure behavior

- Missing binary: `ToolMissingError` -> `NOT INSTALLED`.
- Timeout: process group killed; `PARTIAL`.
- Invalid XML: empty host list (no crash).
- Non-zero exit with XML output: output still parsed.

---

## 2. Naabu

| Item | Detail |
| --- | --- |
| **Implemented in** | `core/naabu_scan.py` (`scan_ports`, `build_naabu_command`, `_parse_naabu_output`); adapter `adapters/naabu.py` |
| **Purpose** | Fast TCP port discovery |
| **Discovers** | Open TCP ports for a host |
| **Why ReconX uses it** | It is much faster than a full Nmap sweep and produces the port list Nmap then examines |
| **When it runs** | NETWORK/FULL active mode without an explicit port; also in web/IP branches when ports have not been discovered yet |
| **Timeout** | `NAABU_TIMEOUT = 300` s |
| **Binary** | `NAABU_BIN` (`naabu`, override `RECONX_NAABU_BIN`) |

### Exact command

```
naabu -host <host> -json -silent
naabu -host <host> -json -silent -p <validated-ports>
```

Ports are validated by `core.network_scan._validate_ports` (1-65535, ranges
allowed). Output is JSONL; `_parse_naabu_output` keeps `host`, `ip`, `port`,
`protocol` and deduplicates on `(host, ip, port, protocol)`.

### Orchestrator behavior

- If the user requested one explicit port, Naabu is **intentionally skipped**
  (a `ToolExecutionStatus` with `SKIPPED` and the reason is recorded) - the
  user asked for that port, not a discovery sweep.
- The discovered port list is passed to Nmap as `-p <list>`.

### Report

`normalize_naabu_output` emits `port` findings with `metadata={"state":
"open"}`; the CLI prints section `[6] NETWORK SCAN - NAABU`.

### Failure behavior

Missing binary -> `NOT INSTALLED`; parse failures skip malformed lines; a
failed Naabu leaves `discovered_ports=""` so Nmap falls back to top ports.

---

## 3. Dig

| Item | Detail |
| --- | --- |
| **Implemented in** | `core/dns_scan.py` (`enumerate_dns`, `build_dig_command`, `_parse_dig_output`); adapter `adapters/dig.py` |
| **Purpose** | DNS record enumeration |
| **Discovers** | A, AAAA, CNAME, MX, NS, TXT and SOA records |
| **Why ReconX uses it** | It maps the DNS footprint without touching the target's own servers |
| **When it runs** | WEB/FULL for domain targets, in **both** passive and active modes |
| **Timeout** | `DNS_TIMEOUT = 15` s per query |
| **Binary** | `DIG_BIN` (`dig`, override `RECONX_DIG_BIN`) |

### Exact command

One query per record type, executed concurrently with `asyncio.gather`:

```
dig +noall +answer +time=5 +tries=1 <domain> A
dig +noall +answer +time=5 +tries=1 <domain> AAAA
dig +noall +answer +time=5 +tries=1 <domain> CNAME
dig +noall +answer +time=5 +tries=1 <domain> MX
dig +noall +answer +time=5 +tries=1 <domain> NS
dig +noall +answer +time=5 +tries=1 <domain> TXT
dig +noall +answer +time=5 +tries=1 <domain> SOA
```

`DNS_RECORD_TYPES` in `config.py` defines the list.

### Parsing and normalization

`_parse_dig_output` reads only answer lines, requires class `IN`, normalizes
values: TXT chunks are joined, MX keeps `priority host`, CNAME/NS/PTR lose the
trailing dot, others keep their value without the final dot. Records are
deduplicated on `(name, type, value)`.

`normalize_dns_result` emits `dns_record` findings with
`metadata={"record_type", "ttl"}`.

### Failure behavior

A per-type `ToolExecutionError` is logged and returns an empty list for that
type. A missing `dig` raises `ToolMissingError` (the scan records
`NOT INSTALLED`). An invalid target raises `InvalidTargetError`, not an empty
answer.

---

## 4. Subfinder

| Item | Detail |
| --- | --- |
| **Implemented in** | `core/web_scan.py` (`enumerate_subdomains`); adapter: not registered in `adapters/registry.py` |
| **Purpose** | Passive subdomain enumeration |
| **Discovers** | Subdomain names from passive sources |
| **When it runs** | WEB/FULL domain targets, both modes (passive source) |
| **Timeout** | `SUBFINDER_TIMEOUT = 120` s |
| **Binary** | `SUBFINDER_BIN` (`subfinder`, override `RECONX_SUBFINDER_BIN`) |

### Exact command

```
subfinder -d <domain> -silent
```

`-silent` prints only the discovered names. `enumerate_subdomains` returns a
de-duplicated list preserving order, and rejects non-domain targets with
`require_domain`.

### Orchestrator handling

Results are filtered to the requested domain (`name == host` or
`name.endswith("." + host)`) **before** normalization, so an out-of-scope name
cannot leak into the report. They are merged with Amass names into one set.

### Report

`normalize_subdomains(..., source_tool="subfinder")` emits `subdomain`
findings. In passive mode the merged set is also the `web` result.

### Failure behavior

A stage failure is recorded; the workflow continues with Amass. A missing
binary is `NOT INSTALLED`.

---

## 5. Amass

| Item | Detail |
| --- | --- |
| **Implemented in** | `core/amass_scan.py` (`enumerate_subdomains_amass`, `_parse_domains`); adapter: not registered |
| **Purpose** | Deeper passive subdomain enumeration |
| **Discovers** | Subdomains from multiple passive sources |
| **When it runs** | WEB/FULL domain targets, both modes |
| **Timeout** | `AMASS_TIMEOUT = 330` s in the runner **and** `-timeout 5` minutes internally |
| **Binary** | `AMASS_BIN`, candidates `/usr/lib/amass/amass` then `amass`, override `RECONX_AMASS_BIN` |

### Exact command

```
amass enum -passive -timeout 5 -d <domain>
```

Two timeout layers exist so Amass can never hang the scan. Output lines are
filtered with a strict domain regex, restricted to the requested domain, and
returned sorted and unique.

### Failure behavior

A missing binary is `NOT INSTALLED`; a timeout is a failed stage; either way
Subfinder results are kept.

---

## 6. httpx (ProjectDiscovery)

| Item | Detail |
| --- | --- |
| **Implemented in** | `core/web_scan.py` (`probe_live_hosts`); adapter: not registered |
| **Purpose** | HTTP/HTTPS liveness probing |
| **Discovers** | Live URLs, status codes, titles, detected technologies, resolved IP |
| **Why ReconX uses it** | It decides which names actually serve HTTP and gives every later web tool a concrete URL |
| **When it runs** | Active mode only, after subdomain enumeration (domain targets) or port discovery (IP/URL targets) |
| **Timeout** | `HTTPX_TIMEOUT = 120` s per batch |
| **Binary** | `HTTPX_BIN` + candidates `~/go/bin/httpx`, `httpx` (the Go build is preferred because `/usr/bin/httpx` is often the Python client) |

### Exact command

```
httpx -silent -json -title -tech-detect -status-code -threads 50 -timeout 5 -retries 1
```

Input hosts are sent on **stdin**, one per line. Processing is batched
(`HTTPX_BATCH_SIZE = 100`) and capped at `HTTPX_HOSTS_CAP = 1000` names.

### Parsing

Each JSONL record becomes a `Subdomain` with `name` (`input` or `url`),
`resolved_ip` (`host`), `http_status`, `technologies` (`tech`), `title` and
`url`. Malformed records are skipped.

### Failure behavior

A failed batch is logged and the remaining batches still run. If **all**
batches fail, the last error is raised so the orchestrator records `FAILED`
instead of a clean zero-result probe. The orchestrator records an httpx
`ToolExecutionStatus` in every workflow branch.

---

## 7. WhatWeb

| Item | Detail |
| --- | --- |
| **Implemented in** | `core/whatweb_scan.py` (`fingerprint`, `build_whatweb_command`, `_parse_whatweb_output`); adapter `adapters/whatweb.py` |
| **Purpose** | Web technology fingerprinting |
| **Discovers** | Frameworks, CMS, servers, JavaScript libraries, versions, plugin strings |
| **When it runs** | Active mode, in the web pipeline after httpx |
| **Timeout** | `WHATWEB_TIMEOUT = 120` s per target |
| **Binary** | `WHATWEB_BIN` (`whatweb`, override `RECONX_WHATWEB_BIN`) |

### Exact command

```
whatweb --log-json=/dev/stdout <url>
```

### Parsing

The JSON array is extracted from possibly mixed output, `plugins` become a
list of `{name, version, strings}`. Each technology is normalized
(`normalize_whatweb_output`) with `asset_type="technology"`.

### Failure behavior

Per-target failures are logged and skipped; if every target fails, the last
error is raised.

---

## 8. Katana

| Item | Detail |
| --- | --- |
| **Implemented in** | `core/katana_scan.py` (`crawl`, `build_katana_command`, `_parse_katana_output`); adapter `adapters/katana.py` |
| **Purpose** | Web crawling / URL discovery |
| **Discovers** | URLs reached by following links, with status code and content type |
| **When it runs** | Active mode, after WhatWeb |
| **Timeout** | `KATANA_TIMEOUT = 300` s per target |
| **Binary** | `KATANA_BIN` (`katana`, override `RECONX_KATANA_BIN`) |

### Exact command

```
katana -u <url> -silent -j -d 2 -ob
```

`-j` JSONL output, `-d 2` crawl depth, `-ob` omit the request body.

### Parsing

`request.endpoint` (or `request.url`) is the URL; `response.status_code` and
`Content-Type` are kept; URLs are deduplicated.

### Failure behavior

Per-target failures are skipped; all-failed raises the last error.

---

## 9. Gobuster

| Item | Detail |
| --- | --- |
| **Implemented in** | `core/gobuster_scan.py` (`discover`, `build_gobuster_command`, `_parse_gobuster_output`); adapter `adapters/gobuster.py` |
| **Purpose** | Directory/file brute force |
| **Discovers** | Existing paths, status codes and response sizes |
| **When it runs** | Active mode, after FFUF |
| **Timeout** | `GOBUSTER_TIMEOUT = 300` s per target |
| **Binary** | `GOBUSTER_BIN` (`gobuster`, override `RECONX_GOBUSTER_BIN`) |
| **Wordlist** | `wordlists.web_content` from config, else `DEFAULT_WORDLIST` |

### Exact command

```
gobuster dir -u <url> -w <wordlist> -q --no-progress --no-color
```

The URL is normalized (scheme added, query/fragment stripped) so the fuzzed
path is not appended after a query string.

### Parsing

Regex `^(path) (Status: N) [Size: N]` -> `{url, path, status_code, size}`,
deduplicated by URL. At most `MAX_FUZZ_TARGETS = 5` targets.

### Failure behavior

Invalid targets are skipped; if every attempted target fails, the last error
is raised; a missing wordlist is an explicit `invalid-input` error.

---

## 10. FFUF

| Item | Detail |
| --- | --- |
| **Implemented in** | `core/endpoint_scan.py` (`discover_endpoints`, `_build_ffuf_command`, `_parse_ffuf_output`); adapter `adapters/ffuf.py` |
| **Purpose** | Configurable content/endpoint discovery |
| **Discovers** | Endpoints with status, length and redirect location |
| **When it runs** | Active mode, after Katana |
| **Timeout** | `FFUF_TIMEOUT = 300` s; internal `-maxtime 300` |
| **Binary** | `FFUF_BIN` (`ffuf`, override `RECONX_FFUF_BIN`) |

### Exact command

```
ffuf -u <target>/FUZZ -w <wordlist> -mc 200,204,301,302,307,308,401,403 \
     -ac -t 20 -rate 50 -maxtime 300 -of json -o <tempfile> -s -noninteractive
```

- `-mc` only useful HTTP status codes;
- `-ac` automatic calibration;
- `-t 20` threads, `-rate 50` requests/second;
- `-maxtime 300` internal hard stop;
- `-of json -o <file>` structured output (the runner's stdout cap does not
  protect this file, so ReconX caps it at `16 MiB` before reading);
- `-s -noninteractive` quiet and non-interactive.

### Parsing

The JSON file's `results[]` are converted to `EndpointResult(url, status_code,
content_length, redirect_location)`; only `IMPORTANT_STATUS_CODES` are kept;
duplicate URLs are removed.

### Failure behavior

Per-target failure continues; all targets failed -> last error raised; no JSON
file or oversized file -> classified error; no wordlist -> explicit error.

---

## 11. Nuclei

| Item | Detail |
| --- | --- |
| **Implemented in** | `core/web_scan.py` (`run_nuclei`); adapter: not registered in `adapters/registry.py` |
| **Purpose** | Template-based vulnerability signal detection |
| **Discovers** | Template matches (CVE checks, misconfigurations, exposed panels, default credentials, informational fingerprints) |
| **Why ReconX uses it** | It is the only tool that produces *potential vulnerability signals* rather than attack-surface facts |
| **When it runs** | Active mode, last stage of the web pipeline |
| **Timeout** | `NUCLEI_TIMEOUT = 900` s |
| **Binary** | `NUCLEI_BIN` (`nuclei`, override `RECONX_NUCLEI_BIN`) |

### Exact command

```
nuclei -silent -jsonl -duc -etags intrusive
```

Targets are sent on **stdin**, one URL per line. `-duc` disables automatic
template/version update checks; `-etags intrusive` excludes intrusive templates
(a safety default, `NUCLEI_DEFAULT_EXCLUDE_TAGS`).

### Parsing

Each JSONL record becomes a `Finding` with `source_tool="nuclei"`,
`template_id`, `severity` from `info.severity`, `matched_at`,
`description=info.name`, `verification_status="potential"` and metadata:
template name, tags, matcher name, extracted results, type and a curl command
truncated to 2,000 characters.

### Normalization

`normalize_nuclei_findings` creates `vulnerability_signal` records. The
deduplication key preserves template identity (ID, else name/description),
matcher, sorted extracted results and type, so distinct observations are not
collapsed.

### Report

The CLI prints section `[12] POTENTIAL VULNERABILITY FINDINGS / SIGNALS`,
grouped by severity, always labeled `potential (not verified)`. Informational
matches are counted separately.

### Failure behavior

Missing binary -> `NOT INSTALLED`; timeout -> failed stage; malformed JSONL
lines skipped. Findings are potential signals only and must be verified
manually.

---

## 12. Tool comparison - why several tools

### Naabu vs Nmap

Naabu performs fast port discovery; Nmap performs deep service/version/OS
analysis. Running Nmap across every port is slow, so ReconX lets Naabu find
open ports and then gives that list to Nmap. With an explicit user port, Naabu
is skipped because discovery is not wanted.

### httpx vs WhatWeb

httpx answers "is this URL alive, and what does it return?" (status, title,
headers-derived tech). WhatWeb answers "which technologies and versions power
this page?" with plugin-level detail. httpx narrows the target list; WhatWeb
enriches it.

### Katana vs Gobuster

Katana follows links that exist in pages (crawl). Gobuster tries wordlist paths
that may not be linked anywhere (brute force). They discover different sets.

### Gobuster vs FFUF

Both brute-force content from a wordlist. FFUF is used for configurable,
JSON-reported endpoint discovery with matchers and rate limits; Gobuster is a
second, independent implementation with a different parser and output shape.
Using both improves coverage and lets the normalized layer reconcile their
views of the same path.

### Subfinder vs Amass

Subfinder is fast and focused; Amass passive mode queries a broader source
set and is slower. Their union reduces missed subdomains; the orchestrator
merges them into one set and filters to the in-scope domain.

### Vulnerability detection vs general reconnaissance

Nmap, Naabu, Dig, Subfinder, Amass, httpx, WhatWeb, Katana, Gobuster and FFUF
describe **what exists** (attack surface). Nuclei proposes **what may be
wrong** (potential vulnerability signals). ReconX never presents a Nuclei
signal as a verified vulnerability; `verification_status="potential"` travels
with the record into the report.

---

## 13. Availability and failure summary

| Tool | Timeout (s) | Binary override | Missing-binary result |
| --- | --- | --- | --- |
| Nmap | 600 | `RECONX_NMAP_BIN` | `NOT INSTALLED` |
| Naabu | 300 | `RECONX_NAABU_BIN` | `NOT INSTALLED` |
| Dig | 15/query | `RECONX_DIG_BIN` | `NOT INSTALLED` |
| Subfinder | 120 | `RECONX_SUBFINDER_BIN` | `NOT INSTALLED` |
| Amass | 330 (+5 min internal) | `RECONX_AMASS_BIN` | `NOT INSTALLED` |
| httpx | 120/batch | `RECONX_HTTPX_BIN` | `NOT INSTALLED` |
| WhatWeb | 120/target | `RECONX_WHATWEB_BIN` | `NOT INSTALLED` |
| Katana | 300/target | `RECONX_KATANA_BIN` | `NOT INSTALLED` |
| Gobuster | 300/target | `RECONX_GOBUSTER_BIN` | `NOT INSTALLED` |
| FFUF | 300 | `RECONX_FFUF_BIN` | `NOT INSTALLED` |
| Nuclei | 900 | `RECONX_NUCLEI_BIN` | `NOT INSTALLED` |

The binaries are resolved by `utils/tool_runner.resolve_binary`; a missing tool
is always reported with an install hint, never treated as a successful empty
scan.
