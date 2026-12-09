"""
Central configuration for the Security Recon Module.

Tool binaries, timeouts and scan limits live here so they are easy to
tune without touching scanning logic. Binaries are resolved through
utils/tool_runner.resolve_binary(): a bare name is looked up on PATH;
"~"-prefixed or absolute paths are checked directly.

Note: /usr/bin/httpx on some systems is the *Python* httpx client, not
the ProjectDiscovery Go scanner. The candidates below therefore check
the common Go install location first, then fall back to PATH.

Every binary can be overridden with an environment variable of the form
RECONX_<TOOL>_BIN (e.g. RECONX_HTTPX_BIN=/usr/local/bin/httpx).
"""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
RESULTS_DIR = BASE_DIR / "results"
REPORTS_DIR = BASE_DIR / "reports"
LOGS_DIR = BASE_DIR / "logs"
RESULTS_DIR.mkdir(exist_ok=True)


def _env_bin(name: str) -> str | None:
    """Env override lookup for a binary, e.g. RECONX_NMAP_BIN."""
    return os.environ.get(name) or None


# ---- Timeouts (seconds) ----
NMAP_TIMEOUT = 600
SUBFINDER_TIMEOUT = 120
HTTPX_TIMEOUT = 120          # per batch
HTTPX_BATCH_SIZE = 100
HTTPX_THREADS = 50
HTTPX_HOSTS_CAP = 1000       # safety cap on how many names get probed
NUCLEI_TIMEOUT = 900
FFUF_TIMEOUT = 300
NAABU_TIMEOUT = 300
WHATWEB_TIMEOUT = 120
KATANA_TIMEOUT = 300
GOBUSTER_TIMEOUT = 300
AMASS_TIMEOUT = 330          # FINITE — amass must never hang forever
AMASS_INTERNAL_TIMEOUT_MIN = 5   # amass's own -timeout flag (minutes)
DNS_TIMEOUT = 15

# ---- Tool binaries (env override first, then default below) ----
NMAP_BIN = _env_bin("RECONX_NMAP_BIN") or "nmap"
SUBFINDER_BIN = _env_bin("RECONX_SUBFINDER_BIN") or "subfinder"
AMASS_BIN = _env_bin("RECONX_AMASS_BIN") or "amass"
NUCLEI_BIN = _env_bin("RECONX_NUCLEI_BIN") or "nuclei"
FFUF_BIN = _env_bin("RECONX_FFUF_BIN") or "ffuf"
DIG_BIN = _env_bin("RECONX_DIG_BIN") or "dig"
NAABU_BIN = _env_bin("RECONX_NAABU_BIN") or "naabu"
WHATWEB_BIN = _env_bin("RECONX_WHATWEB_BIN") or "whatweb"
KATANA_BIN = _env_bin("RECONX_KATANA_BIN") or "katana"
GOBUSTER_BIN = _env_bin("RECONX_GOBUSTER_BIN") or "gobuster"

# Extra candidates tried in order after the primary binary when the
# primary name/path cannot be resolved.
HTTPX_BIN = _env_bin("RECONX_HTTPX_BIN") or "httpx"
HTTPX_BIN_CANDIDATES = (str(Path.home() / "go" / "bin" / "httpx"), "httpx")
AMASS_BIN_CANDIDATES = (str(Path("/usr/lib/amass/amass")), "amass")

# ---- Nuclei defaults (Phase 1 safety fix) ----
# Default runs exclude templates tagged "intrusive". The Phase 3
# adapter system makes tag lists / severities fully configurable.
NUCLEI_DEFAULT_EXCLUDE_TAGS = "intrusive"

# ---- Scan limits (abuse / scope protection) ----
MAX_PORTS_FULL_SCAN = 1000
MAX_FUZZ_TARGETS = 5

# ---- Endpoint discovery ----
DEFAULT_WORDLIST = "/usr/share/seclists/Discovery/Web-Content/common.txt"

# ---- DNS enumeration ----
DNS_RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA"]
