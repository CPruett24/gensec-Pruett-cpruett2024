# SentinelAI

SentinelAI is an Agentic Security Incident Investigation Assistant for the
Security Engineering with Generative AI final project. It will accept a
natural-language investigation request and coordinate deterministic local
evidence analysis with optional threat-intelligence enrichment.

## Approved architecture

- `app.py` will be the interactive CLI, custom MCP client, and manual Groq
  tool-calling orchestrator.
- Three focused FastMCP servers will run over local STDIO: log analysis,
  threat intelligence, and incident correlation.
- Markdown skills will guide investigation sequencing, triage, and reporting.
- Offline synthetic fixtures and mocked provider responses will support
  reproducible tests without credentials or network access.

## Implemented in the current milestone

`core/log_parser.py` provides deterministic, network-free parsing of a bounded
subset of ISO 8601 OpenSSH authentication messages. `core/models.py` defines
validated Pydantic models for events, diagnostics, and parsing results. The
parser validates and canonicalizes IPv4/IPv6 addresses, normalizes timestamps
to UTC, records source lines and ports, produces stable line-sensitive event
identifiers, and reports malformed or unsupported input without retaining raw
log content.

Synthetic fixtures in `fixtures/` and offline tests in `tests/test_parser.py`
cover successful and failed password/public-key authentication, invalid users,
IPv4/IPv6, malformed input, resource limits, duplicate-looking records, and
instruction-like text treated only as untrusted data.

Run the milestone checks from this directory:

```powershell
uv lock --check
uv run pytest -q
```

Resource limits are enforced at 2 MiB per input, 4,096 UTF-8 bytes per line,
10,000 input lines, 5,000 parsed events, and 100 returned diagnostics.

## Implemented detection

`core/detection.py` analyzes validated parser events independently by canonical
source IP. `DetectionConfig` defaults to three failures in a 15-minute
sliding window and accepts thresholds from 2 through 100 and windows from 1
through 120 minutes. It reports repeated failures, a success after a burst of
strictly preceding failures, and multiple usernames targeted by qualifying
failures. A successful username is compared with failed usernames, but a
different username is not treated as proof of account compromise.

Failure-window boundaries are inclusive: an event exactly at the configured
window duration is included. Success correlation uses an inclusive start and
a strict end, so equal-timestamp failures cannot establish temporal
precedence. Events are sorted by UTC timestamp, source line number, and event
ID for reproducibility. Source-line ordering for equal timestamps is not
presented as temporal precedence.

Duplicate event IDs are de-duplicated before counting. Overlapping qualifying
windows are represented by one bounded representative window per burst;
non-overlapping bursts remain separate. Findings are capped at 100,
supporting event IDs at 100 per finding, and usernames at 50 per finding.
Truncation and duplicate removal are reported as limitations. Incomplete
parser results propagate to detection results, and an incomplete no-finding
result is never presented as evidence of a secure system.

Identical duplicate events sharing an ID retain one normalized event. If events
sharing an ID differ in source line, timestamp, address, username, outcome,
method, or port, the entire identifier group is treated as ambiguous and every
member is excluded from detection. Detection results expose whether conflicts
were found, the number of conflicting identifiers, and the number of excluded
events; conflict exclusion makes the result incomplete. Ambiguous event IDs
cannot appear in finding evidence or influence incident conclusions.

The existing synthetic fixtures produce no findings for `clean.log`,
`below_threshold.log`, `malformed.log`, and `prompt_injection.log`; two
findings for `brute_force.log` (repeated failures and multiple targeted
accounts); and two findings for `success_after_failures.log` (repeated
failures and success after a failure burst).

## Implemented Log Analysis MCP Server

`servers/log_server.py` is the first custom MCP server. It uses the official
MCP SDK's FastMCP implementation over local STDIO and reuses the validated
parser and detection engine. It does not yet provide agentic orchestration,
external intelligence, or severity scoring.

The server registers exactly these tools:

- `list_fixture_logs()` returns the six approved logical fixture names and
  descriptions.
- `analyze_auth_log(log_name, threshold=3, window_minutes=15)` returns compact
  parser accounting, validated detection configuration, findings, provenance,
  completeness, and limitations.
- `get_log_evidence(log_name, event_ids)` accepts one to ten event IDs and
  returns only matching validated events, plus not-found or ambiguous IDs.

Launch it from `final` with `uv run python -m servers.log_server`. STDOUT is
reserved for MCP protocol messages; no network listener, API key, shell tool,
or write capability is used. Run the complete offline suite with `uv run
pytest -q`.

The fixture name is checked against an explicit allowlist before a path-aware
containment check. Absolute paths, traversal, encoded traversal, Windows and
POSIX separators, drive-qualified names, UNC names, alternate data streams,
unapproved extensions, missing files, directories, symlinks, and junctions
are rejected.
The file boundary reads no more than one byte beyond the parser's 2 MiB input
limit. Concurrent changes to a local educational fixture between validation
and reading are outside this process's race-protection guarantees.

Tool responses are structured JSON and are capped at 4,096 UTF-8 bytes. The
server reduces detail deterministically when necessary and reports omitted
finding, evidence, and username counts while preserving aggregate counts and
incomplete indicators. This byte cap is an application payload limit; it does
not guarantee a particular token count or define the MCP SDK's protocol or
future model-context limits. Evidence IDs are provenance references to the
unchanged analyzed fixture, not raw log lines. Identical IDs are de-duplicated
by the core engine, and conflicting IDs are excluded and reported as
incomplete.

Expected examples include six names from `list_fixture_logs`, two findings
for `brute_force.log`, and an explicit error payload for an unapproved name.
Instruction-like fixture text remains untrusted data: the server makes no LLM
calls, evaluates no log content, executes no commands, and performs no network
requests. Expected input errors return short sanitized error objects without
paths, environment values, credentials, stack traces, or raw log content.

## Planned capabilities

Remaining planned functionality includes validated public-IP enrichment
through AbuseIPDB and AlienVault OTX, per-IP severity scoring, additional MCP
servers, custom skills, and evidence-based reports with confidence and
limitations. External intelligence will be optional and will never be treated
as proof of malicious activity or account compromise.

## Security boundaries

Logs, MCP results, and external responses are untrusted data. The application
will not expose shell tools, arbitrary filesystem access, automated remediation,
RAG, a database, or a web UI. Outbound lookups will use fixed HTTPS providers
and validated globally routable IP addresses only. Credentials will come from
environment variables, remain outside model context and application output,
and never be committed.

The orchestrator will enforce model-turn, cumulative-token, and MCP tool-call
budgets. Validated evidence will pass between tools through application-owned
state rather than relying on the model to reconstruct it.

## Known parser limitations

The parser requires ISO 8601 timestamps with an explicit `Z` or numeric UTC
offset. Traditional yearless syslog timestamps are classified as unsupported.
Only OpenSSH `Failed password`, `Accepted password`, and `Accepted publickey`
messages are supported. The parser accepts private and documentation IPs as
valid local evidence; later enrichment boundaries must independently decide
whether an address is eligible for external lookup.

## Development status

Current milestone: the deterministic Log Analysis MCP server. The project
foundation, parser, detection engine, and this offline server are implemented
and tested. Threat-intelligence providers, severity scoring, the remaining MCP
servers, skills, and LLM orchestration remain planned and are not implemented.
