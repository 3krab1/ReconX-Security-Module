# Security model and limitations

## Authorization

Active scanning is allowed only after target-shape validation and the
scope guard. The guard supports:

- a strict scope file (domains, IPs, CIDRs, `*.domain` wildcards);
- an interactive CLI confirmation;
- an explicit programmatic `i_am_authorized=True` / `allow_any_target: true` for
  lab use;
- a `deny_private_targets` policy that overrides all other routes.

The API cannot prompt. Without a scope file or `allow_any_target: true`,
API scans are refused with HTTP 403. Every decision is audited.

## Command execution

- All tools run through `utils/tool_runner.py` with argument lists and
  `shell=False`; no shell concatenation.
- Targets are re-validated in each engine. Web engines use
  `validate_web_target`, which checks the scheme/host/port and rejects
  userinfo without rejecting ordinary URL query characters.
- Nmap uses a literal `--` separator before the host.
- Every execution has a finite timeout; on timeout/cancellation the
  whole process group is killed.
- stdout is read incrementally and capped at 8 MiB (stderr at 64 KiB);
  excess output is drained, not buffered in memory.
- FFUF's file output is capped at 16 MiB before it is parsed.
- Missing binaries are reported, never silently skipped as success.

## Target and network boundaries

- Target-shape validation rejects option-shaped strings, whitespace,
  control characters, shell metacharacters, userinfo, invalid ports,
  and malformed CIDRs.
- Private/loopback/link-local/reserved policy is available through
  `deny_private_targets`.
- Scope is enforced on the submitted target at execution time.

## Known gaps

These are real limitations, not claims of protection:

1. **DNS rebinding / resolution checks.** The private-IP policy checks
   literal IP/CIDR targets. A domain that resolves to a private address
   is not resolved and re-checked before scanning. Deploy behind egress
   controls or add a resolver-based check before exposing the API.
2. **Redirect scope.** Web scanners may follow redirects to hosts
   outside the submitted scope. There is no per-redirect allowlist.
3. **SSRF.** The service is a scanner by design. Do not expose it to
   untrusted users; put it behind authentication and network egress
   policy.
4. **API authentication.** The FastAPI app has rate limits but no user
   authentication or ownership verification.
5. **Docker privileges.** Nmap OS/raw-socket scans need elevated
   privileges; the image currently runs as root. Change this only with
   a tested capability strategy.
6. **Persistence.** Scans are in memory and disappear on restart. There
   is no database, report retention policy, or multi-worker registry.
7. **AI/frontend.** Neither is implemented in this repository; the
   schema is the handoff contract.

## Reporting a vulnerability

Do not open a public issue with exploit details. Report privately to the
project owner with the affected version, a minimal reproduction, and
the impact.
