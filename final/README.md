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

## Development status

Current milestone: project foundation only. The project metadata, dependency
configuration, ignore rules, environment template, and this README are in
place. Application logic, authentication parsing, detection rules, MCP
servers, skills, and LLM orchestration are not implemented yet.
