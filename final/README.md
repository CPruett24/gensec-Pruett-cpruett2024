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

## Planned capabilities

Planned functionality includes authentication-log analysis, repeated-failure
detection, success-after-failure correlation, validated public-IP enrichment
through AbuseIPDB and AlienVault OTX, per-IP severity scoring, and evidence-
based reports with confidence and limitations. External intelligence will be
optional and will never be treated as proof of malicious activity or account
compromise.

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

Current milestone: deterministic authentication-log parsing and temporal
detection. The project foundation, parser, and detection engine are
implemented and tested. Severity scoring, MCP servers, skills,
threat-intelligence providers, and LLM orchestration remain planned and are
not implemented yet.
