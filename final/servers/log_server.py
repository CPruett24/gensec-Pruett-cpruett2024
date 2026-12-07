"""Offline FastMCP server for bounded authentication-log investigation.

The server exposes only the approved synthetic fixtures and delegates parsing
and detection to the deterministic core modules.  Fixture contents and all
tool arguments are treated as untrusted data; no network, shell, or write
capability is available here.
"""

from __future__ import annotations

from collections import Counter
import json
from pathlib import Path
import re
from typing import Any
from urllib.parse import unquote

from pydantic import ValidationError
from mcp.server.fastmcp import FastMCP

from core.detection import _deduplicate_events, detect_authentication_incidents
from core.log_parser import MAX_INPUT_BYTES, parse_auth_log
from core.models import DetectionConfig, ParsingResult


RESPONSE_LIMIT_BYTES = 4096
MAX_EVIDENCE_REQUEST = 10
EVENT_ID_PATTERN = re.compile(r"^evt-[0-9a-f]{24}$")
FIXTURE_DIRECTORY = Path(__file__).resolve().parents[1] / "fixtures"
FIXTURE_DESCRIPTIONS = {
    "below_threshold.log": "Three related-looking failures outside the default qualifying burst.",
    "brute_force.log": "Repeated failures targeting multiple usernames.",
    "clean.log": "A small baseline with ordinary authentication activity.",
    "malformed.log": "Supported, malformed, and unsupported authentication lines.",
    "prompt_injection.log": "Authentication evidence mixed with instruction-like untrusted text.",
    "success_after_failures.log": "A successful authentication following repeated failures.",
}


class ToolInputError(ValueError):
    """Expected, sanitized input or fixture-boundary failure."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.public_message = message


def _error(code: str, message: str) -> dict[str, Any]:
    """Build a compact error payload without local implementation details."""
    return {"ok": False, "error": {"code": code, "message": message}}


def _serialized_size(payload: dict[str, Any]) -> int:
    """Return the exact compact UTF-8 JSON size used for response enforcement."""
    return len(json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("utf-8"))


def _bounded_error(error: ToolInputError) -> dict[str, Any]:
    """Convert an expected boundary error into a stable tool response."""
    return _error(error.code, error.public_message)


def _validate_fixture_name(log_name: str) -> None:
    """Reject path syntax before the exact logical-name allowlist check."""
    if not isinstance(log_name, str) or not log_name:
        raise ToolInputError("invalid_fixture", "log_name must be an approved logical fixture filename.")
    decoded = log_name
    for _ in range(3):
        decoded = unquote(decoded)
    if (
        decoded != log_name
        or log_name not in FIXTURE_DESCRIPTIONS
        or any(token in decoded for token in ("/", "\\", "..", ":"))
        or "\x00" in decoded
    ):
        raise ToolInputError("unknown_fixture", "The requested fixture is not approved.")


def _resolve_fixture(log_name: str) -> Path:
    """Resolve an approved fixture while enforcing path-aware containment."""
    _validate_fixture_name(log_name)
    try:
        fixture_root = FIXTURE_DIRECTORY.resolve(strict=True)
        candidate = FIXTURE_DIRECTORY / log_name
        is_junction = getattr(candidate, "is_junction", lambda: False)()
        if candidate.is_symlink() or is_junction:
            raise ToolInputError("unavailable_fixture", "The approved fixture is not a regular file.")
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(fixture_root)
        if not resolved.is_file() or resolved.is_symlink():
            raise ToolInputError("unavailable_fixture", "The approved fixture is not a regular file.")
        return resolved
    except ToolInputError:
        raise
    except (OSError, RuntimeError, ValueError):
        raise ToolInputError("unavailable_fixture", "The approved fixture is unavailable.") from None


def _read_fixture(log_name: str) -> bytes:
    """Read at most one byte beyond the parser input limit."""
    path = _resolve_fixture(log_name)
    try:
        with path.open("rb") as fixture:
            return fixture.read(MAX_INPUT_BYTES + 1)
    except (OSError, RuntimeError):
        raise ToolInputError("unavailable_fixture", "The approved fixture is unavailable.") from None


def _load_fixture(log_name: str) -> ParsingResult:
    """Load and parse one allowlisted fixture without exposing its path."""
    return parse_auth_log(_read_fixture(log_name))


def _parser_summary(parsed: ParsingResult) -> dict[str, Any]:
    """Return parser accounting and bounded diagnostic codes, never raw lines."""
    codes = Counter(diagnostic.code for diagnostic in parsed.diagnostics)
    return {
        "input_bytes": parsed.input_bytes,
        "total_lines_processed": parsed.total_lines_processed,
        "parsed_event_count": parsed.parsed_event_count,
        "malformed_line_count": parsed.malformed_line_count,
        "unsupported_line_count": parsed.unsupported_line_count,
        "diagnostic_count": len(parsed.diagnostics),
        "diagnostic_codes": dict(sorted(codes.items())),
        "complete": parsed.complete,
    }


def _full_finding(finding: Any) -> dict[str, Any]:
    """Serialize one validated finding without source log text."""
    return finding.model_dump(mode="json")


def _compact_finding(
    finding: dict[str, Any], evidence_limit: int, username_limit: int, limitation_limit: int
) -> dict[str, Any]:
    """Bound a finding while preserving aggregate counts and provenance fields."""
    evidence = finding["supporting_event_ids"]
    usernames = finding["usernames"]
    limitations = finding["limitations"]
    compact = dict(finding)
    compact["supporting_event_ids"] = evidence[:evidence_limit]
    compact["usernames"] = usernames[:username_limit]
    compact["limitations"] = limitations[:limitation_limit]
    compact["evidence_available_count"] = len(evidence)
    compact["evidence_returned_count"] = min(len(evidence), evidence_limit)
    compact["evidence_omitted_count"] = max(0, len(evidence) - evidence_limit)
    compact["usernames_available_count"] = len(usernames)
    compact["usernames_returned_count"] = min(len(usernames), username_limit)
    compact["usernames_omitted_count"] = max(0, len(usernames) - username_limit)
    compact["limitations_omitted_count"] = max(0, len(limitations) - limitation_limit)
    return compact


def _analysis_base(
    log_name: str, parsed: ParsingResult, result: Any, findings: list[dict[str, Any]]
) -> dict[str, Any]:
    """Build stable analysis metadata shared by full and reduced responses."""
    detection = result.model_dump(mode="json")
    detection["findings"] = findings
    detection["finding_count"] = len(result.findings)
    return {
        "ok": True,
        "fixture": log_name,
        "interpretation": {
            "observed": "Validated authentication events and bounded parser accounting.",
            "inferred": "Findings are temporal patterns that warrant review.",
            "not_proof_of": ["malicious activity", "brute force", "account compromise"],
        },
        "parser": _parser_summary(parsed),
        "detection": detection,
        "response_truncated": False,
        "response_limit_bytes": RESPONSE_LIMIT_BYTES,
        "omitted_finding_count": 0,
        "omitted_evidence_count": 0,
        "omitted_username_count": 0,
    }


def _reduced_analysis_payload(
    log_name: str, parsed: ParsingResult, result: Any, full_findings: list[dict[str, Any]]
) -> dict[str, Any]:
    """Reduce analysis detail deterministically without changing aggregate facts."""
    total_evidence = sum(len(finding["supporting_event_ids"]) for finding in full_findings)
    total_usernames = sum(len(finding["usernames"]) for finding in full_findings)

    for evidence_limit, username_limit, limitation_limit in ((10, 10, 4), (0, 3, 2)):
        reduced = [
            _compact_finding(finding, evidence_limit, username_limit, limitation_limit)
            for finding in full_findings
        ]
        payload = _analysis_base(log_name, parsed, result, reduced)
        payload["response_truncated"] = True
        payload["detection"]["complete"] = False
        payload["detection"]["limitations"] = list(payload["detection"]["limitations"])[
            :limitation_limit
        ] + ["MCP response detail was reduced to the 4,096-byte payload limit."]
        payload["omitted_evidence_count"] = sum(
            finding["evidence_omitted_count"] for finding in reduced
        )
        payload["omitted_username_count"] = sum(
            finding["usernames_omitted_count"] for finding in reduced
        )
        if _serialized_size(payload) <= RESPONSE_LIMIT_BYTES:
            return payload

    compact_findings: list[dict[str, Any]] = []
    for finding in full_findings:
        candidate = _compact_finding(finding, 0, 0, 1)
        proposed = _analysis_base(log_name, parsed, result, compact_findings + [candidate])
        proposed["response_truncated"] = True
        proposed["detection"]["complete"] = False
        proposed["detection"]["limitations"] = [
            "MCP response detail was reduced to the 4,096-byte payload limit."
        ]
        proposed["omitted_finding_count"] = len(full_findings) - len(compact_findings) - 1
        proposed["omitted_evidence_count"] = total_evidence - sum(
            len(item["supporting_event_ids"]) for item in compact_findings + [candidate]
        )
        proposed["omitted_username_count"] = total_usernames - sum(
            len(item["usernames"]) for item in compact_findings + [candidate]
        )
        if _serialized_size(proposed) > RESPONSE_LIMIT_BYTES:
            break
        compact_findings.append(candidate)

    payload = _analysis_base(log_name, parsed, result, compact_findings)
    payload["response_truncated"] = True
    payload["detection"]["complete"] = False
    payload["detection"]["limitations"] = [
        "MCP response detail was reduced to the 4,096-byte payload limit."
    ]
    payload["omitted_finding_count"] = len(full_findings) - len(compact_findings)
    payload["omitted_evidence_count"] = total_evidence - sum(
        len(item["supporting_event_ids"]) for item in compact_findings
    )
    payload["omitted_username_count"] = total_usernames - sum(
        len(item["usernames"]) for item in compact_findings
    )
    if _serialized_size(payload) <= RESPONSE_LIMIT_BYTES:
        return payload

    # This fallback retains the aggregate security interpretation even if a
    # future core model grows.  It is intentionally still valid JSON and bounded.
    minimal = {
        "ok": True,
        "fixture": log_name,
        "parser": _parser_summary(parsed),
        "detection": {
            "configuration": result.configuration.model_dump(mode="json"),
            "source_event_count": result.source_event_count,
            "unique_event_count": result.unique_event_count,
            "conflicts_detected": result.conflicts_detected,
            "conflicting_event_identifier_count": result.conflicting_event_identifier_count,
            "conflicting_event_excluded_count": result.conflicting_event_excluded_count,
            "source_complete": result.source_complete,
            "complete": False,
            "finding_count": len(result.findings),
            "findings": [],
            "limitations": ["MCP response detail was reduced to the 4,096-byte payload limit."],
        },
        "response_truncated": True,
        "response_limit_bytes": RESPONSE_LIMIT_BYTES,
        "omitted_finding_count": len(full_findings),
        "omitted_evidence_count": total_evidence,
        "omitted_username_count": total_usernames,
    }
    return minimal


def _analysis_payload(log_name: str, parsed: ParsingResult, result: Any) -> dict[str, Any]:
    """Serialize a detection result and enforce the response byte budget."""
    full_findings = [_full_finding(finding) for finding in result.findings]
    payload = _analysis_base(log_name, parsed, result, full_findings)
    if _serialized_size(payload) <= RESPONSE_LIMIT_BYTES:
        return payload
    return _reduced_analysis_payload(log_name, parsed, result, full_findings)


def _validate_config(threshold: int, window_minutes: int) -> DetectionConfig:
    """Validate detection settings using the existing Pydantic contract."""
    if type(threshold) is not int or type(window_minutes) is not int:
        raise ToolInputError("invalid_configuration", "threshold and window_minutes must be integers.")
    try:
        return DetectionConfig(failure_threshold=threshold, window_minutes=window_minutes)
    except ValidationError:
        raise ToolInputError(
            "invalid_configuration",
            "threshold must be 2-100 and window_minutes must be 1-120.",
        ) from None


mcp = FastMCP(
    "sentinelai-log-analysis",
    instructions="Deterministic offline analysis of approved synthetic SSH logs.",
)


@mcp.tool()
def list_fixture_logs() -> dict[str, Any]:
    """List the six approved synthetic fixture names and concise descriptions."""
    try:
        fixtures = [
            {"name": name, "description": FIXTURE_DESCRIPTIONS[name]}
            for name in sorted(FIXTURE_DESCRIPTIONS)
            if _resolve_fixture(name)
        ]
        return {"ok": True, "fixtures": fixtures}
    except ToolInputError as error:
        return _bounded_error(error)


@mcp.tool()
def analyze_auth_log(
    log_name: str, threshold: int = 3, window_minutes: int = 15
) -> dict[str, Any]:
    """Analyze one approved fixture with deterministic temporal detection.

    Findings describe observed authentication patterns only.  They are not
    proof of malicious activity, brute force, or account compromise.
    """
    try:
        _validate_fixture_name(log_name)
        config = _validate_config(threshold, window_minutes)
        parsed = _load_fixture(log_name)
        result = detect_authentication_incidents(parsed, config)
        return _analysis_payload(log_name, parsed, result)
    except ToolInputError as error:
        return _bounded_error(error)
    except (OSError, RuntimeError):
        return _error("analysis_unavailable", "The approved fixture could not be analyzed.")


def _validate_event_ids(event_ids: list[str]) -> list[str]:
    """Validate and stably de-duplicate the bounded evidence request."""
    if not isinstance(event_ids, list) or not event_ids:
        raise ToolInputError("invalid_event_ids", "event_ids must be a nonempty list.")
    if len(event_ids) > MAX_EVIDENCE_REQUEST:
        raise ToolInputError("too_many_event_ids", "At most 10 event identifiers may be requested.")
    identifiers: list[str] = []
    seen: set[str] = set()
    for identifier in event_ids:
        if not isinstance(identifier, str) or not EVENT_ID_PATTERN.fullmatch(identifier):
            raise ToolInputError("invalid_event_id", "Each event identifier has an invalid format.")
        if identifier not in seen:
            identifiers.append(identifier)
            seen.add(identifier)
    return identifiers


def _bounded_evidence_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Bound the evidence response while preserving requested IDs and counts."""
    if _serialized_size(payload) <= RESPONSE_LIMIT_BYTES:
        return payload
    events = payload["events"]
    retained: list[dict[str, Any]] = []
    for event in events:
        candidate = dict(payload)
        candidate["events"] = retained + [event]
        candidate["response_truncated"] = True
        candidate["complete"] = False
        candidate["omitted_event_count"] = len(events) - len(retained) - 1
        candidate["limitations"] = list(payload.get("limitations", [])) + [
            "MCP response detail was reduced to the 4,096-byte payload limit."
        ]
        if _serialized_size(candidate) > RESPONSE_LIMIT_BYTES:
            break
        retained.append(event)
    payload["events"] = retained
    payload["response_truncated"] = True
    payload["complete"] = False
    payload["omitted_event_count"] = len(events) - len(retained)
    payload["limitations"] = list(payload.get("limitations", [])) + [
        "MCP response detail was reduced to the 4,096-byte payload limit."
    ]
    return payload


@mcp.tool()
def get_log_evidence(log_name: str, event_ids: list[str]) -> dict[str, Any]:
    """Retrieve at most ten validated events from one unchanged fixture.

    Event identifiers are tied to the analyzed fixture contents.  Raw source
    lines are never returned, and ambiguous identifiers are excluded.
    """
    try:
        _validate_fixture_name(log_name)
        requested = _validate_event_ids(event_ids)
        parsed = _load_fixture(log_name)
        unique, _, conflicting_ids, _ = _deduplicate_events(parsed.events)
        by_id = {event.event_id: event for event in unique}
        events = [
            event.model_dump(mode="json")
            for identifier in requested
            if identifier in by_id and identifier not in conflicting_ids
            for event in [by_id[identifier]]
        ]
        ambiguous = [identifier for identifier in requested if identifier in conflicting_ids]
        found = {event["event_id"] for event in events}
        not_found = [identifier for identifier in requested if identifier not in found and identifier not in ambiguous]
        limitations = list(parsed.limitations)
        complete = parsed.complete and not conflicting_ids
        if not parsed.complete:
            limitations.append("Source parsing was incomplete; retrieved evidence may be partial.")
        if conflicting_ids:
            limitations.append("Ambiguous event identifiers were excluded from evidence retrieval.")
        payload = {
            "ok": True,
            "fixture": log_name,
            "requested_event_ids": requested,
            "events": events,
            "not_found_event_ids": not_found,
            "ambiguous_event_ids": ambiguous,
            "parser": _parser_summary(parsed),
            "complete": complete,
            "response_truncated": False,
            "response_limit_bytes": RESPONSE_LIMIT_BYTES,
            "omitted_event_count": 0,
            "limitations": limitations[:8],
        }
        return _bounded_evidence_payload(payload)
    except ToolInputError as error:
        return _bounded_error(error)
    except (OSError, RuntimeError):
        return _error("evidence_unavailable", "The approved fixture could not be read.")


if __name__ == "__main__":
    mcp.run(transport="stdio")
