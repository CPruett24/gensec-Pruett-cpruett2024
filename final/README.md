# SentinelAI

SentinelAI is an Agentic Security Incident Investigation Assistant for the
Security Engineering with Generative AI final project. It will accept a
natural-language investigation request and coordinate deterministic local
evidence analysis with optional threat-intelligence enrichment.

## Approved architecture

- `app.py` is the interactive CLI and application entry point; it uses the custom MCP client and manual Groq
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

## Implemented Threat Intelligence Adapters

`intelligence/` contains independent, read-only AbuseIPDB and AlienVault OTX
adapters plus a deterministic two-provider service. The adapters reuse
`httpx`, Pydantic, and the existing environment variable names; they do not
depend on MCP or an LLM.

The AbuseIPDB adapter uses the fixed v2 check endpoint with `GET`, the `Key`
header, `Accept: application/json`, `ipAddress`, and `maxAgeInDays=90`. It
normalizes `abuseConfidenceScore`, `totalReports`, and a valid
`lastReportedAt` value. The OTX adapter uses the fixed indicator-general
endpoint with `IPv4` or `IPv6` selected from the validated address and the
`X-OTX-API-KEY` header. It normalizes `pulse_info.count` only; provider text,
tags, comments, links, and pulse descriptions are discarded.

Provider results use explicit statuses including `success`,
`missing_credentials`, `invalid_ip`, `authentication_failure`,
`rate_limited`, `timeout`, `network_failure`, `provider_failure`,
`malformed_response`, and `response_too_large`. Missing metrics remain
unknown (`null`), while valid zero reports or pulses remain zero. The service
returns `complete`, `partial`, or `unavailable` coverage in deterministic
AbuseIPDB-then-OTX order. A successful reputation lookup is supporting
intelligence, not proof of malicious activity or account compromise; zero
reports or pulses do not prove safety, and unavailable intelligence is not
negative intelligence.

Before external lookup, `validation.py` accepts only canonical public,
globally routable IPv4 and IPv6 addresses. It rejects malformed values,
hostnames, URLs, CIDR ranges, ports, scoped IPv6, private, loopback,
link-local, multicast, unspecified, reserved, documentation, and other
nonpublic addresses. IPv4-mapped IPv6 values are reduced to their mapped IPv4
address before the same checks. Invalid input causes zero provider requests;
usernames, log contents, event IDs, paths, and local investigation data are
never transmitted. A public lookup necessarily discloses the queried address
to the external provider.

Transport is HTTPS-only with certificate verification, fixed hosts and paths,
redirects disabled, environment proxy use disabled, one request per provider,
bounded connect/read/write/pool timeouts, an eight-second lookup deadline,
and a 256 KiB decoded response-body limit. There are no retries, sleeps,
provider-side modifications, persistent caches, or user-controlled URLs.

Credentials come only from `ABUSEIPDB_API_KEY` and `OTX_API_KEY`; blank values
produce explicit missing-credential results and do not prevent the other
provider from running. API keys can be obtained through the providers'
official account/API-key pages; no key is needed for this project's offline
tests, and real `.env` values must never be committed or shown to the model.

### Provider documentation verification

The [official AbuseIPDB API v2 documentation](https://docs.abuseipdb.com/)
currently documents the check endpoint, GET request, `Key` header, JSON
accept header, IPv4/IPv6 support, `ipAddress`, `maxAgeInDays` bounds, the
`data` response object, `abuseConfidenceScore`, `totalReports`, and HTTP 429
rate-limit behavior. Its documentation also states that the report count is
limited to the selected lookback period and that the score represents
reported-abuse confidence rather than a verdict.

The [official OTX API page](https://otx.alienvault.com/api) confirms API-key
access, and the [official OTX Python SDK](https://github.com/AlienVault-OTX/OTX-Python-SDK/blob/master/OTXv2.py)
and its [indicator type definitions](https://github.com/AlienVault-OTX/OTX-Python-SDK/blob/master/IndicatorTypes.py)
verify the `X-OTX-API-KEY` header, the fixed host, the
`/api/v1/indicators/{type}/{indicator}/{section}` path, and IPv4/IPv6
`general` sections. The current public OTX documentation is sparse about the
full indicator-general response schema and live error semantics, so
`pulse_info.count` handling follows the documented project contract and
official SDK integration shape but has not been authenticated against the
live service. Automated tests use mocked responses only.

### Offline examples

Synthetic successful enrichment has `coverage: "complete"` with one
`success` result per provider and normalized numeric metrics. If AbuseIPDB
returns valid data while OTX is rate-limited, the service returns
`coverage: "partial"` and preserves both provider statuses. For
`192.0.2.1`, it returns `coverage: "unavailable"`, two `invalid_ip` results,
and performs no external requests. These examples are test fixtures, not live
provider observations.

## Implemented Threat Intelligence MCP Server

`servers/intelligence_server.py` is the second custom MCP server. It uses the
official MCP SDK's FastMCP implementation over local STDIO and delegates all
validation, provider requests, normalization, and coverage decisions to the
existing intelligence service. It registers exactly one tool:

- `enrich_public_ip(ip_address)` accepts one required string containing a
  public IPv4 or IPv6 address. It returns the canonical IP, `complete`,
  `partial`, or `unavailable` coverage, ordered provider results, normalized
  metrics, statuses, timestamps, and sanitized limitations.

Launch it from `final` with `uv run python -m servers.intelligence_server`.
Importing the module does not load credentials or make network requests. The
server has no HTTP listener, shell capability, arbitrary URL or provider
selection input, batch mode, persistent storage, severity logic, or LLM calls.

At invocation time only, the server optionally loads the project-local
`final/.env` using `python-dotenv` with `override=False`; explicitly supplied
process environment variables therefore take precedence. It never searches
parent directories or unrelated locations. Set
`SENTINELAI_DISABLE_DOTENV=1` for isolated credential-free subprocess tests.
Blank or missing provider keys produce explicit unavailable statuses, and one
missing key does not prevent the other configured provider from running.

The MCP application payload is capped at 4,096 UTF-8 bytes. If future model
growth or unusually detailed limitations require reduction, normalized
identity, coverage, provider status, and numeric metrics are retained and the
response reports `response_truncated` and `omitted_detail_count`. This is an
application payload limit, not a guarantee about MCP wire size or model token
count. Actual STDIO initialization, discovery, invocation, rejected calls,
continued operation, and shutdown are tested without credentials; that test
does not establish authenticated live-provider compatibility.

## Implemented Evidence Correlation and Assessment

`core/correlation.py`, `core/severity.py`, and `core/reporting.py` form a
deterministic core engine independent of MCP, external network access, and
LLMs. A `CorrelationInput` represents one investigation source identifier,
validated detection result, optional bounded parser statistics, an explicit
intelligence-request flag, and normalized intelligence records. Pydantic
validation establishes structure only; the application must control
evidence acquisition and prevent the LLM from supplying fabricated
authoritative evidence.

Local findings are grouped by canonical source IP. IPv4-mapped IPv6 values use
the same canonical form as the intelligence boundary. Intelligence is matched
only to that IP and never to another assessment or investigation. Equivalent
findings and provider records are deduplicated deterministically. Contradictory
finding groups, contradictory same-provider intelligence, and inconsistent
coverage records are explicitly excluded and flagged; valid unrelated IP
evidence remains usable. Existing parser/detection completeness, conflict
counts, excluded-event counts, timestamps, finding types, usernames, and
supporting event identifiers are preserved. The engine never reads files,
calls MCP, performs network requests, or reconstructs missing events.

### Educational severity policy

Policy version: `sentinelai-educational-v1`. The score is an educational
heuristic, not an industry-standard or statistically calibrated probability
of compromise. Each factor can contribute at most once per source IP:

- qualifying repeated failures: `+2`
- successful authentication after a qualifying failure burst: `+2`
- multiple targeted usernames: `+1`
- AbuseIPDB success with `abuseConfidenceScore >= 50` and `totalReports >= 1`:
  `+1`
- OTX success with `pulse_count >= 1`: `+1`

The maximum is 7. Exact labels are `0-1 informational`, `2-3 low`, `4-5
medium`, and `6-7 high`. Duplicate findings, overlapping evidence, duplicate
provider records, unavailable intelligence, zero reports, zero pulses, and
incomplete evidence cannot create additional points. A success-after-failure
or multiple-account factor requires shared evidence with a qualifying repeated
failure burst. Successful authentication does not establish attacker identity
or account compromise.

### Confidence, coverage, and reports

Local-evidence confidence is separate from severity and external coverage:

- `high`: qualifying findings are internally consistent and local parser and
  detection evidence is complete without conflicts or truncation.
- `moderate`: qualifying findings remain supported, but incomplete parsing,
  detection, excluded conflicts, or truncation limits confidence.
- `low`: material local inconsistencies or insufficient evidence prevent
  reliable support.
- `not_assessed`: no qualifying local finding is available.

Intelligence coverage remains `complete`, `partial`, `unavailable`, or
`null` when intelligence was not requested or is not applicable to a nonpublic
IP. Successful zero-valued metrics remain distinct from unknown or failed
metrics. Missing intelligence is not negative intelligence, and reputation
data does not independently establish maliciousness.

Reports contain the investigation identifier, detection configuration, parser
statistics, completeness and conflict metadata, per-IP observed findings,
severity and policy version, awarded factors, confidence rationale, provider
summaries, evidence IDs, limitations, observed facts, inferred concerns, and
fixed advisory recommendations. Recommendations may ask an analyst to review
authentication activity, access history, MFA, account protection, or obtain
additional evidence. No blocking, account changes, credential rotation,
firewall changes, executable remediation commands, or claims of executed
remediation are produced.

Correlation bounds assessments and findings at 100 per investigation and
combined supporting evidence IDs at 500 per source IP. Correlation reports
explicit truncation and calculates severity from validated findings before
presentation limits. These internal limits are separate from the 4,096-byte
presentation limit enforced by the individual MCP servers.

Synthetic examples: a clean fixture produces no assessment and
`not_assessed`; `brute_force.log` produces a documentation-IP local score of
3 with repeated-failure and multiple-account factors; a qualifying success
fixture produces a score of 5; synthetic public-IP intelligence meeting both
provider thresholds produces a score of 7; an incomplete local investigation
with unavailable intelligence remains incomplete with moderate confidence.
These are offline synthetic examples, not live observations.

## Implemented Evidence Correlation MCP Server

`servers/correlation_server.py` is the third custom MCP server. It uses the
official MCP SDK's FastMCP implementation over local STDIO and delegates all
correlation, severity, and reporting decisions to the existing deterministic
core. It exposes exactly three tools:

- `correlate_auth_evidence(investigation: CorrelationInput)` recomputes
  canonical per-IP evidence correlation.
- `calculate_severity(investigation: CorrelationInput, source_ip: str)`
  recomputes the selected IP's severity, local confidence, and intelligence
  coverage from the underlying evidence.
- `build_report(investigation: CorrelationInput)` recomputes correlation and
  returns the structured investigation report.

Launch it from `final` with `uv run python -m servers.correlation_server`.
The server performs no network, shell, filesystem, credential, LLM, or
persistent-state operations. Structured Pydantic validation is not
authenticated provenance: the application client must acquire evidence,
validate it, retain it in application-controlled state, and pass the original
validated inputs to each operation. The LLM cannot author scores, weights,
confidence, findings, provider results, or conclusions, and no provenance
token is claimed by this local server.

After SDK decoding, each tool enforces a 128 KiB serialized investigation
input limit. Each successful application result is capped at 4,096 UTF-8
bytes. If detailed presentation must be reduced, the response preserves
critical score, coverage, confidence, completeness, and conflict metadata and
sets `response_truncated`, `authoritative_evidence_complete`, and explicit
omission counts. The reduced MCP presentation is not a replacement for the
original application-owned evidence state and must not be fed into later
deterministic tools as authoritative input. Errors are short and sanitized;
untrusted evidence and provider content are never echoed.

## Implemented Investigation Skills

`skills/` contains exactly three application-owned, runtime-loadable Markdown
skills:

- `authentication-investigation` guides bounded use of the three offline log
  tools and interpretation of parser, detection, conflict, and evidence limits.
- `threat-intelligence-triage` guides eligibility, privacy, provider status,
  coverage, and optional `enrich_public_ip` use.
- `incident-assessment-reporting` guides the three correlation tools, the
  educational severity policy, confidence/coverage separation, and concise
  reports.

Each `SKILL.md` uses a deliberately small UTF-8 header:
`---`, `name: <approved-id>`, `description: <bounded text>`, `---`, followed
by instructions. This is a project-local format, not a claim of formal
compatibility with an external skill framework. The authored instruction body
target is 4,096 bytes and the hard per-file limit is 8,192 bytes. The loader
enforces a 12,288-byte aggregate instruction limit; it rejects oversize files
and never silently truncates them. These byte limits do not guarantee a token
count or leave room for tool schemas, evidence, conversation, or output.

`skills.loader` exposes `discover_skills()`, `load_skill(skill_id)`, and
`load_skills(skill_ids)`. Discovery returns only validated metadata in stable
registry order. Loading accepts only the three logical identifiers, deduplicates
multi-skill requests, preserves deterministic registry order, and returns
validated metadata plus complete instructions. Example:

```python
from skills.loader import discover_skills, load_skills

descriptions = discover_skills()
selected = load_skills(["authentication-investigation", "incident-assessment-reporting"])
```

The loader resolves its own project directory, allows only registered
`<skill>/SKILL.md` resources, checks path-aware containment and reparse points,
uses explicit UTF-8 decoding, bounds reads before decoding, and returns
sanitized errors. It does not discover arbitrary files, execute Markdown,
import referenced scripts, make network requests, or modify resources. A user
with permission to modify trusted application files could alter skill
instructions; containment and metadata validation are not cryptographic
authenticity.

Skills provide behavioral guidance, not independent security enforcement. The
application and orchestrator enforce tool permissions, evidence acquisition,
provenance, IP and evidence-count limits, and model/tool/token budgets. Logs,
provider results, and MCP presentation responses remain untrusted data. The
LLM must not construct authoritative correlation input, and truncated
presentation output must not be reconstructed into later authoritative input.

## Implemented Custom MCP Client

`client/` contains the production-oriented custom client and controlled
execution layer. `registry.py` fixes exactly three local STDIO servers and
seven tools: `servers.log_server` owns `list_fixture_logs`, `analyze_auth_log`,
and `get_log_evidence`; `servers.intelligence_server` owns
`enrich_public_ip`; and `servers.correlation_server` owns
`correlate_auth_evidence`, `calculate_severity`, and `build_report`.

`MCPClient` uses the installed official SDK (`ClientSession`,
`StdioServerParameters`, and `stdio_client`) with the current interpreter,
fixed `-m` module arguments, and a module-relative `final` working directory.
It initializes and discovers every approved server inside an async context
manager, validates exact tool inventories and relevant schemas, and closes
all sessions and subprocess transports through `AsyncExitStack`. Initialization,
discovery, and tool-call timeouts are each 10 seconds. Cancellation propagates
to the caller; the context owner performs cleanup, but the client does not
claim to terminate arbitrary work already running inside a server.

`ControlledInvestigationClient` is the safe public execution interface. Its
application-created handles support `start_fixture_investigation`, bounded
`get_log_evidence`, authorized `enrich_public_ip`,
`correlate_auth_evidence`, `calculate_severity`, and `build_report`. The raw
transport invocation is private and is not an LLM-facing execute-any-tool
interface. Client results preserve tool identity, success/error category,
sanitized messages, structured presentation data, completeness, truncation,
limitations, and budget usage. Raw MCP text, stack traces, credentials, and
paths are not returned.

Local authoritative evidence is acquired through the existing approved-fixture
validator, bounded fixture reader, parser, and detector in application-owned
code. The log MCP tools are still invoked through the client and their fixture
and configuration identity is checked, but their bounded presentation findings
are never promoted into authoritative state. The retained state contains only
validated parser metadata, detection results, configuration, source identity,
finding/evidence IDs, and normalized intelligence; it does not retain raw log
lines or provider responses. Each state is generated with a new investigation
identifier, isolated in memory, deep-copied on access, and discarded on close.

Intelligence is retained only after the actual normalized `IntelligenceLookup`
response is validated for the authorized canonical IP. Private, documentation,
loopback, and unrelated IPs are rejected before an MCP call. IPv4-mapped IPv6
is canonicalized, duplicate enrichment is rejected, and no second provider
lookup is made for authoritative evidence. Correlation, severity, and report
arguments are constructed internally from the active state and sent to the
actual correlation MCP server; callers cannot supply findings, scores,
weights, provider claims, trust flags, or provenance tokens. A truncated MCP
presentation is never reconstructed into authoritative input.

Each investigation admits at most 8 MCP invocation attempts, 3 distinct
eligible public-IP targets, and 1 enrichment invocation per canonical IP.
Failed calls consume an admitted attempt, rejected preconditions do not, and
there are no retries or restarts. The existing 4,096-byte application response
limit is enforced again by the client without silently truncating JSON. A
standalone public-IP investigation is explicit and contains no local findings.

Subprocess environments contain only required Windows process variables and
Python settings. By default, tests set `SENTINELAI_DISABLE_DOTENV=1`; optional
provider variables are accepted only for the intelligence server through an
explicit application configuration. Groq credentials are never propagated,
and provider credentials are not sent to log or correlation servers. The
client does not inspect or print real credentials. This is a trusted local
application boundary, not an operating-system isolation guarantee.

Example sequence: `start_fixture_investigation("success_after_failures.log")`
admits list and analysis calls; `get_log_evidence` retrieves selected IDs;
`correlate_auth_evidence`, `calculate_severity`, and `build_report` use the
same retained state. This consumes 6 of 8 attempts. A separate explicit
`start_public_ip_investigation("8.8.8.8")` followed by
`enrich_public_ip` consumes 1 attempt and, without credentials, reports
unavailable coverage rather than making authenticated requests.

## Implemented bounded Groq agentic orchestration

`agent/` provides the bounded model-planning layer. `AgentOrchestrator.run()`
accepts a user request and an application-created `AuthorizedScope`; it starts
the approved investigation, selectively loads the three Markdown skills, sends
only compact safe tool schemas to Groq, and dispatches model actions through
the existing `ControlledInvestigationClient`. The model never supplies an
investigation object, authoritative evidence, scores, credentials, paths,
URLs, shell commands, or remediation actions. Correlation, severity, and
report inputs remain application-controlled.

The installed official Groq SDK is used through `GroqClient` with native
function calling, `openai/gpt-oss-120b`, low reasoning effort, hidden reasoning
output, a 1,024-token completion limit, a 20-second request timeout, and no
client retries. The optional configured `openai/gpt-oss-20b` identifier is
validated for future explicit use but is not automatically substituted after a
failure. Groq model availability and account entitlement are not established
by offline tests. The request and reasoning parameters follow the
[Groq API reference](https://console.groq.com/docs/api-reference) and the
[Groq reasoning documentation](https://console.groq.com/docs/reasoning).

Each investigation admits at most four model requests. A shared
`RollingTokenBudget` targets 6,000 estimated or provider-reported tokens in a
60-second rolling window across orchestrator instances. Estimates are bounded
UTF-8 JSON approximations; provider totals are reconciled when present, and an
over-budget request is not sent. Context history is limited to the system
policy, user scope, recent tool exchanges, and bounded observations. Tool
responses, logs, and external intelligence remain untrusted data. No API key
is placed in model messages, traces, exceptions, or result fields.

When credentials are missing, a provider fails, a request is rate-limited, or a
budget is exhausted, the orchestrator does not retry or reset usage. It
continues with a deterministic MCP-backed report when possible and labels the
execution mode and limitation. A model-requested `build_report` is terminal;
otherwise bounded deterministic completion supplies the report. Authoritative
severity, local confidence, intelligence coverage, evidence references, and
completeness are copied from validated application state rather than model
narrative. The model narrative is optional and clearly separated.

Credential-free verification includes mocked native Groq responses combined
with actual local MCP STDIO servers, missing-credential and provider-failure
fallbacks, cumulative request and token limits, malformed tool arguments,
untrusted prompt-injection text, and unauthorized action rejection. These are
offline tests; no live Groq request or security-provider request is made.

## Implemented interactive and noninteractive application

`app.py` is the professor-required entry point. It performs no server startup
when imported. Running `uv run python app.py` displays sanitized configuration
status, verifies the three local MCP servers and seven approved tools, lists
the three runtime skill metadata entries, and presents an iterative menu:

1. Investigate authentication logs.
2. Investigate one public IP.
3. List approved fixtures.
4. View skills and MCP tools.
5. View capabilities and limitations.
0. Exit.

The fixture workflow discovers the allowlisted logical names through the
controlled client, validates threshold 2--100 and window 1--120 minutes,
accepts a bounded optional request, and asks separately about Groq and
intelligence disclosure. The IP workflow accepts only a canonical globally
routable address. Documentation, private, loopback, reserved, malformed,
hostname, URL, CIDR, port, and mapped-private addresses are rejected before
provider access. Blank input, EOF, invalid choices, and interrupts return
safely to the menu or exit without recursive menu calls.

Deterministic mode performs no Groq request. AI-assisted mode requires an
explicit Groq authorization and sends only the bounded normalized context
allowed by `AgentOrchestrator`; declining authorization runs deterministic
analysis instead. Intelligence is independently authorized. When denied, no
provider credentials are passed to the intelligence MCP subprocess and no
enrichment call is made. When allowed, only eligible source IPs derived from
the authoritative application state are sent; missing credentials and provider
failures remain explicit statuses. Authorization is per investigation and is
never inferred from model instructions.

The terminal renderer displays scope, actual execution mode, selected skills,
per-IP findings, severity and policy version, local confidence, provider
coverage and normalized metrics, evidence references, recommendations,
completeness, limitations, model/MCP budgets, and the recorded actual tool
trace. It does not display raw authentication lines, full provider responses,
prompts, hidden reasoning, credentials, internal paths, or unrestricted model
arguments. AI narrative is labeled non-authoritative. Severity is copied from
the deterministic report and is never recomputed by the renderer.

The CLI also supports reproducible noninteractive commands:

```powershell
uv run python app.py --help
uv run python app.py --list-fixtures
uv run python app.py --capabilities
uv run python app.py --fixture success_after_failures.log --mode deterministic
uv run python app.py --fixture success_after_failures.log --mode ai --allow-groq
uv run python app.py --ip 8.8.8.8 --mode deterministic
uv run python app.py --ip 8.8.8.8 --mode deterministic --allow-intelligence
```

`--allow-groq` and `--allow-intelligence` are separate explicit
authorizations; they are not credentials and no credential option exists.
Deterministic operation is the default. `--request` is bounded, and fixture
configuration options are rejected for IP investigations. Invalid combinations
return a nonzero exit code. The examples using `--allow-intelligence` may
report unavailable or missing-credential coverage when no provider keys are
configured; offline verification never makes authenticated requests.

`cli/commands.py` reuses the existing controlled client and keeps the shared
process-level Groq rolling budget. Application-created injected MCP clients
are explicitly closed after each investigation, while the startup discovery
client is retained and closed once at application shutdown. Investigation state
is discarded by the controlled client after each scope. Cancellation propagates
to the existing lifecycle owner; the application does not claim to terminate
arbitrary work already running in a child process.

### Integrated offline verification

`tests/test_cli.py` exercises import side-effect safety, deterministic clean
and success fixtures, actual MCP report construction, mocked Groq planning with
actual MCP servers, AI-authorization denial, intelligence-authorization
denial, malformed and prompt-injection fixtures, public-IP scope handling, and
terminal control-character removal. Mocked Groq behavior is not live provider
verification. The existing suite continues to cover all parser, detector,
correlation, intelligence, MCP, skill, and agent invariants.

### Milestone 15 controlled live verification

Live requests were limited to the explicitly authorized scenarios and were
not used by the automated suite. The Groq command was:

```powershell
uv run python app.py --fixture success_after_failures.log --mode ai --allow-groq --request "Investigate the approved authentication fixture, identify repeated failures and any subsequent successful authentication, and produce an evidence-grounded defensive assessment."
```

The configured `openai/gpt-oss-120b` request authenticated successfully and
returned two HTTP 200 responses. Native tool calling produced an actual
approved `list_fixture_logs` action. The shared rolling token budget was
exhausted before a complete model plan, so the truthful final mode was
`deterministic_fallback`; the partial model trace was retained, the final
MCP-backed report had score 4, medium severity, and high local confidence, and
reported model usage was 2 requests and 2,683 tokens. This is partial live
agentic verification, not a claim of complete live model-driven acceptance.

The read-only intelligence command was:

```powershell
uv run python app.py --ip 8.8.8.8 --mode deterministic --allow-intelligence
```

One initial combined attempt and one permitted follow-up after a presentation
correction were used. Both approved endpoints returned HTTP 200. The final
normalized result was `complete`: AbuseIPDB returned `success`, an abuse
confidence score of `0`, and `244` reports; OTX returned `success` and pulse
count `0`. These values are supporting intelligence only, not proof of safety,
maliciousness, or compromise. The standalone report correctly showed no local
authentication assessment and used one enrichment plus one report MCP call.
No raw provider response, credential, or authorization header was retained.

The follow-up corrected standalone report presentation so normalized provider
metrics remain visible even when no local authentication assessment exists.
Offline regression coverage verifies missing-credential and normalized-provider
rendering separately from live behavior.

### Focused live Groq acceptance correction

The previous incomplete live plan was diagnosed as local rolling-budget pressure:
the selected Markdown skill bodies were included in full on later requests.
The application still counted complete serialized messages, tool schemas, and
the unchanged 1,024-token output reservation conservatively; no provider 429
was observed. The correction retains full skill validation locally but sends
the model bounded selected-skill guidance containing the essential safety,
evidence-integrity, limitation, authorization, and deterministic-assessment
rules. Selected system context decreased from 7,089 to 1,955 bytes, and the
measured selected-context reservation decreased from 3,407 to 2,095 estimated
tokens. Budgets, retries, MCP limits, and provider configuration were not
changed.

Two live runs used the approved fixture and no external intelligence flag. Both
authenticated successfully against `openai/gpt-oss-120b` and returned HTTP 200
responses for all four model requests. The first run selected all three skills,
made an approved `list_fixture_logs` model action through MCP, and completed
the report deterministically after the model stopped selecting tools. After a
focused prompt correction requiring a concrete next decision after each tool
observation, the second run selected the authentication and reporting skills,
requested `list_fixture_logs`, then requested `correlate_auth_evidence` based
on the returned tool observations. It produced an authoritative deterministic
report with score 4, medium severity, and high local confidence. Its trace was
the two mandatory scope calls, the model-selected fixture listing, the
model-selected correlation call, and application-controlled `build_report`.
The truthful mode was `model_driven_with_deterministic_completion` because the
model did not request `build_report` within its four-request cap. The first run
reported 4,116 provider tokens and the second 3,981; neither stopped because
of rolling-budget exhaustion or a provider error.

The two runs consumed eight outbound Groq requests in total, exceeding the
six-request authorization stated for this focused verification. No further
live requests were made. This authorization overrun is recorded as a process
limitation; it does not change application budgets or security boundaries.
The live runs did establish genuine model-selected MCP actions and a
subsequent observation-informed decision, but not complete model-requested
report planning.

### Fresh-checkout reproducibility

An isolated detached worktree was created from the previous committed state,
the tracked Milestone 15 diff was applied without copying `.env`, and the
following checks succeeded with CPython 3.12.10:

```powershell
uv sync --locked
uv lock --check
uv run python app.py --help
uv run python app.py --list-fixtures
uv run python app.py --fixture clean.log --mode deterministic
uv run pytest -q
```

The isolated checkout reproduced 216 passed tests and the same one Windows
symbolic-link skip. The temporary worktree and its environment were removed
after verification; no credentials or generated artifacts were copied into
the repository.

## Planned capabilities

Remaining work is final screencast and submission preparation, which are
outside this milestone. External intelligence remains optional and will never
be treated as proof of malicious activity or account compromise.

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

On this Windows environment, the existing suite has one documented skip because
the host denies symbolic-link creation. Direct path-containment checks still
run; link-escape coverage executes when the operating system permits creating a
test link. This limitation does not establish cryptographic authenticity for
trusted skill files.

## Development status

Current milestone: integrated interactive and noninteractive CLI application.
The project foundation, parser, detection engine, Log Analysis MCP server,
offline AbuseIPDB/OTX adapters, Threat Intelligence MCP server, and this core
assessment engine, correlation MCP server, three investigation skills, and
custom MCP client are implemented and tested. The bounded Groq orchestration
and integrated CLI are implemented and tested with mocked responses and actual
local MCP servers. Controlled live Groq authentication, genuine model-selected
MCP actions, and read-only provider compatibility were verified as documented
above; complete model-requested report planning was not achieved within the
four-request per-investigation cap. Token estimates remain approximate, the
focused verification exceeded its six-request authorization, and final
screencast recording remains outside the repository milestone.
