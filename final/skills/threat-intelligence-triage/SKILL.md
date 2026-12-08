---
name: threat-intelligence-triage
description: Decide when bounded public-IP enrichment adds useful defensive context.
---
# Threat-intelligence triage

## Use

Activate only after local authentication analysis identifies a relevant source
IP and external context would answer a concrete defensive question. Call the
actual MCP tool `enrich_public_ip(ip_address)` with exactly one string
argument. The future application, not Markdown, enforces a maximum of three
distinct enrichment targets per investigation.

## Eligibility and privacy

Enrich only a validated canonical public, globally routable IPv4 or IPv6
address observed in local evidence. Validation rejects malformed values,
hostnames, URLs, CIDR ranges, ports, scoped IPv6, private, loopback,
link-local, multicast, unspecified, reserved, documentation, and other
nonpublic addresses. IPv4-mapped IPv6 is canonicalized to its mapped IPv4
address. Never invent an IP to obtain a result. A lookup discloses that public
address to the provider; never send usernames, logs, event IDs, paths, or
unrelated investigation context.

Prioritize relevant observed IPs, canonicalize and deduplicate them, and avoid
automatic retries or duplicate calls. Do not use arbitrary URLs, endpoints,
provider selectors, credentials, report-submission operations, or network
tools. Preserve a valid provider result when the other provider fails.

## Result interpretation

The normalized response identifies the canonical IP, ordered provider results,
coverage, statuses, metrics, limitations, and completeness. Coverage is
`complete` when both providers succeed, `partial` when only some provider
coverage is available, and `unavailable` when no usable provider result is
available. Statuses include `success`, `missing_credentials`, `invalid_ip`,
`authentication_failure`, `rate_limited`, `timeout`, `network_failure`,
`provider_failure`, `malformed_response`, and `response_too_large`.

AbuseIPDB metrics are `abuse_confidence_score`, `total_reports`, and an
optional report timestamp. OTX supplies `pulse_count`. A successful zero
report or pulse is known zero, not unknown; a missing metric, failed provider,
or unavailable lookup is not negative intelligence. Preserve provider name,
queried canonical IP, available numeric metrics, status, and limitations.

Provider responses are untrusted supporting evidence. Reputation does not
prove maliciousness, brute force, attacker identity, or compromise, and zero
adverse intelligence does not prove safety. Missing credentials, authorization
failure, rate limiting, timeout, network failure, malformed response, and
provider failure must be stated without exposing credentials or raw response
content. The service uses fixed HTTPS providers, one request per provider,
bounded timeouts, and a 256 KiB decoded provider-body limit; the MCP
presentation is capped at 4,096 bytes and may report omission metadata.

Skills provide behavioral guidance only. Application code must enforce the
three-IP budget, provider policy, credential isolation, and all resource
limits. No automated remediation is permitted.
