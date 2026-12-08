---
name: incident-assessment-reporting
description: Combine validated authentication findings and optional intelligence into an explainable report.
---
# Incident assessment and reporting

## Use and tool contracts

Activate after local analysis and optional enrichment are complete. The
correlation MCP server exposes only these exact operations:

- `correlate_auth_evidence(investigation)` where `investigation` is the
  validated `CorrelationInput` containing `investigation_id`, `detection`,
  optional parser metadata, `intelligence_requested`, and normalized
  `intelligence_results`.
- `calculate_severity(investigation, source_ip)` with the same nested
  investigation object and one source-IP string.
- `build_report(investigation)` with the nested investigation object.

The application must construct privileged correlation arguments from its
authoritative evidence state. Pydantic structure is not authenticated
provenance. Do not pass LLM-authored findings, scores, factors, confidence,
provider metrics, event IDs, or conclusions as authoritative evidence.

## Deterministic assessment

Use the three tools rather than independently calculating or overriding
results. Correlation isolates one investigation and groups by canonical IP,
including IPv4-mapped IPv6 normalization. Equivalent findings and provider
records are deduplicated; conflicting identifiers or contradictory findings
and provider records are excluded or flagged. Preserve parser completeness,
excluded conflicts, limitations, evidence IDs, and source isolation.

Policy `sentinelai-educational-v1` is an educational heuristic, not a
probability of compromise. For each source IP, award at most once:

- qualifying repeated failures: +2;
- success after a qualifying failure burst: +2;
- multiple targeted usernames: +1;
- successful AbuseIPDB with confidence score >=50 and at least one report: +1;
- successful OTX with at least one pulse: +1.

The maximum is 7. Scores 0-1 are `informational`, 2-3 `low`, 4-5 `medium`,
and 6-7 `high`. Keep severity, local-evidence confidence, and external
intelligence coverage separate. Confidence is `high`, `moderate`, `low`, or
`not_assessed`; coverage is `complete`, `partial`, `unavailable`, or null when
not requested/not applicable. Do not infer certainty from a reputation score.

## Reporting

Use `build_report` for the structured report. A concise response should contain:

1. investigation scope;
2. observed authentication findings;
3. external intelligence and coverage;
4. deterministic severity, policy version, and factors;
5. local-evidence confidence;
6. supporting evidence references;
7. limitations and integrity status;
8. proportional defensive next steps.

Explain observed facts separately from inferred concerns. Successful login does
not prove compromise, and IP correlation does not identify an attacker. Never
invent missing evidence or claim maliciousness, remediation, or executed
actions. Preserve incomplete parsing, detection, conflicts, unavailable
intelligence, and evidence truncation. A 4,096-byte presentation response
with omission metadata is not complete authoritative evidence; never rebuild
correlation input from it. Retain or reacquire the original application-owned
state for later tools.

Skills do not enforce permissions, budgets, provenance, or policy. The future
MCP client must validate discovered schemas, control evidence acquisition and
tool calls, enforce model/tool/token budgets, and load only selected skills.
