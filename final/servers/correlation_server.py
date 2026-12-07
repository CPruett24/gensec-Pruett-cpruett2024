"""FastMCP STDIO boundary for SentinelAI's deterministic core assessment engine.

The server validates bounded structured inputs and recomputes correlation,
severity, and reports. Structural validation is not provenance authentication;
the future application must construct these arguments from its controlled
evidence-acquisition path.
"""

from __future__ import annotations

import json
from typing import Any

from mcp.server.fastmcp import FastMCP
from pydantic import BaseModel, Field, ValidationError

from core.correlation import CorrelationInput, CorrelationResult, _canonical_ip, correlate_evidence
from core.reporting import InvestigationReport, build_investigation_report
from core.severity import (
    ConfidenceAssessment,
    SeverityAssessment,
    assess_local_confidence,
    calculate_severity as calculate_severity_core,
)
from intelligence.models import CoverageStatus


RESPONSE_LIMIT_BYTES = 4096
INPUT_LIMIT_BYTES = 128 * 1024
TRUST_NOTICE = (
    "Structurally validated caller input is not authenticated evidence; the "
    "application must control evidence acquisition and provenance."
)

mcp = FastMCP(
    "sentinelai-correlation",
    instructions="Deterministic correlation, severity, and reporting over bounded structured evidence.",
)


class SeverityRequest(BaseModel):
    """Recompute one source-IP assessment from underlying investigation evidence."""

    investigation: CorrelationInput
    source_ip: str = Field(min_length=1, max_length=128)


class SeverityMCPResult(BaseModel):
    """Structured severity-tool result with no caller-authored derived fields."""

    source_ip: str
    severity: SeverityAssessment
    confidence: ConfidenceAssessment
    intelligence_coverage: CoverageStatus | None = None
    complete: bool
    limitations: list[str] = Field(default_factory=list, max_length=30)


def _serialized_size(payload: dict[str, Any]) -> int:
    """Measure the compact UTF-8 application payload."""
    return len(json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("utf-8"))


def _error(code: str, message: str) -> dict[str, Any]:
    """Return a bounded sanitized error without echoing untrusted input."""
    return {
        "ok": False,
        "error": {"code": code, "message": message},
        "response_truncated": False,
        "response_limit_bytes": RESPONSE_LIMIT_BYTES,
    }


def _check_input_size(model: BaseModel) -> None:
    """Enforce the application boundary after SDK decoding and model validation."""
    encoded = json.dumps(model.model_dump(mode="json"), ensure_ascii=True, separators=(",", ":")).encode(
        "utf-8"
    )
    if len(encoded) > INPUT_LIMIT_BYTES:
        raise ValueError("structured investigation input exceeds the application limit")


def _finding_summary(finding: dict[str, Any], evidence_limit: int = 10) -> dict[str, Any]:
    """Present finding metadata without raw evidence or unrestricted collections."""
    identifiers = finding.get("supporting_event_ids", [])
    return {
        "finding_type": finding.get("finding_type"),
        "window_start": finding.get("window_start"),
        "window_end": finding.get("window_end"),
        "failure_count": finding.get("failure_count"),
        "usernames": finding.get("usernames", [])[:10],
        "successful_event_id": finding.get("successful_event_id"),
        "successful_username_matches_target": finding.get("successful_username_matches_target"),
        "supporting_event_ids": identifiers[:evidence_limit],
        "omitted_evidence_count": max(0, len(identifiers) - evidence_limit),
    }


def _provider_summary(provider: dict[str, Any]) -> dict[str, Any]:
    """Retain provider status and numeric corroboration without verbose metadata."""
    return {
        key: provider.get(key)
        for key in (
            "provider",
            "status",
            "abuse_confidence_score",
            "total_reports",
            "pulse_count",
            "limitation",
        )
        if provider.get(key) is not None
    }


def _correlation_reduction(data: dict[str, Any]) -> tuple[dict[str, Any], int]:
    """Reduce correlation presentation deterministically while preserving counts."""
    assessments = data.get("assessments", [])
    compact: list[dict[str, Any]] = []
    for assessment in assessments:
        findings = assessment.get("findings", [])
        identifiers = assessment.get("supporting_event_ids", [])
        compact.append(
            {
                "source_ip": assessment.get("source_ip"),
                "finding_count": len(findings),
                "findings": [_finding_summary(finding) for finding in findings[:5]],
                "supporting_event_ids": identifiers[:20],
                "omitted_evidence_count": max(0, len(identifiers) - 20),
                "evidence_truncated": assessment.get("evidence_truncated", False),
                "conflicting_finding_count": assessment.get("conflicting_finding_count", 0),
                "intelligence_requested": assessment.get("intelligence_requested", False),
                "intelligence_applicable": assessment.get("intelligence_applicable", False),
                "intelligence_coverage": assessment.get("intelligence_coverage"),
                "provider_results": assessment.get("provider_results", []),
                "complete": assessment.get("complete", False),
                "limitations": assessment.get("limitations", [])[:3],
            }
        )
    base = {key: value for key, value in data.items() if key != "assessments"}
    base["assessments"] = compact
    omitted = sum(max(0, len(item.get("findings", [])) - 5) for item in assessments)
    omitted += sum(max(0, len(item.get("supporting_event_ids", [])) - 20) for item in assessments)
    base["omitted_assessment_count"] = 0
    base["omitted_finding_count"] = omitted
    base["omitted_evidence_count"] = sum(
        max(0, len(item.get("supporting_event_ids", [])) - 20) for item in assessments
    )
    return base, omitted


def _report_reduction(data: dict[str, Any]) -> tuple[dict[str, Any], int]:
    """Reduce report presentation without recalculating or changing severity."""
    assessments = data.get("assessments", [])
    compact: list[dict[str, Any]] = []
    for assessment in assessments:
        identifiers = assessment.get("supporting_event_ids", [])
        compact.append(
            {
                "source_ip": assessment.get("source_ip"),
                "severity": assessment.get("severity"),
                "confidence": assessment.get("confidence"),
                "intelligence_requested": assessment.get("intelligence_requested", False),
                "intelligence_applicable": assessment.get("intelligence_applicable", False),
                "intelligence_coverage": assessment.get("intelligence_coverage"),
                "provider_summaries": [
                    _provider_summary(provider)
                    for provider in assessment.get("provider_summaries", [])
                ],
                "supporting_event_ids": identifiers[:20],
                "omitted_evidence_count": max(0, len(identifiers) - 20),
                "evidence_truncated": assessment.get("evidence_truncated", False),
                "limitations": assessment.get("limitations", [])[:3],
                "recommendations": assessment.get("recommendations", [])[:2],
            }
        )
    base = {key: value for key, value in data.items() if key != "assessments"}
    base.pop("observed_scope", None)
    base.pop("inferred_scope", None)
    base["assessments"] = compact
    omitted = sum(len(item.get("observed_findings", [])) for item in assessments)
    omitted += sum(max(0, len(item.get("supporting_event_ids", [])) - 20) for item in assessments)
    base["omitted_assessment_count"] = 0
    base["omitted_finding_count"] = omitted
    base["omitted_evidence_count"] = sum(
        max(0, len(item.get("supporting_event_ids", [])) - 20) for item in assessments
    )
    return base, omitted


def _minimal_assessment_summary(assessment: dict[str, Any]) -> dict[str, Any]:
    """Keep compact per-IP risk and integrity fields for the final fallback."""
    summary = {"source_ip": assessment.get("source_ip")}
    if "severity" in assessment:
        severity = assessment.get("severity", {})
        confidence = assessment.get("confidence", {})
        summary.update(
            {
                "severity": {
                    "score": severity.get("score"),
                    "label": severity.get("label"),
                },
                "confidence": {"level": confidence.get("level")},
                "intelligence_coverage": assessment.get("intelligence_coverage"),
                "complete": assessment.get("complete"),
                "evidence_truncated": assessment.get("evidence_truncated", False),
            }
        )
    else:
        summary.update(
            {
                "finding_count": len(assessment.get("findings", [])),
                "intelligence_coverage": assessment.get("intelligence_coverage"),
                "complete": assessment.get("complete", False),
                "evidence_truncated": assessment.get("evidence_truncated", False),
                "conflicting_finding_count": assessment.get("conflicting_finding_count", 0),
            }
        )
    return summary


def _presentation_payload(kind: str, result: BaseModel) -> dict[str, Any]:
    """Return a bounded structured result and explicit presentation metadata."""
    data = result.model_dump(mode="json")
    payload = {
        "ok": True,
        "tool": kind,
        "result": data,
        "trust_notice": TRUST_NOTICE,
        "response_truncated": False,
        "authoritative_evidence_complete": True,
        "response_limit_bytes": RESPONSE_LIMIT_BYTES,
        "omitted_detail_count": 0,
    }
    if _serialized_size(payload) <= RESPONSE_LIMIT_BYTES:
        return payload

    if isinstance(result, CorrelationResult):
        reduced, omitted = _correlation_reduction(data)
    elif isinstance(result, InvestigationReport):
        reduced, omitted = _report_reduction(data)
    else:
        reduced = {
            key: value
            for key, value in data.items()
            if key in {"score", "label", "policy_version", "factors", "limitations", "level", "rationale"}
        }
        omitted = max(0, len(data) - len(reduced))
    reduced["presentation_truncated"] = True
    reduced["authoritative_evidence_complete"] = False
    limitations = reduced.get("limitations")
    if not isinstance(limitations, list):
        limitations = []
        reduced["limitations"] = limitations
    limitations.append(
        "Presentation detail was reduced to the 4,096-byte application payload limit."
    )
    reduced_payload = {
        "ok": True,
        "tool": kind,
        "result": reduced,
        "trust_notice": TRUST_NOTICE,
        "response_truncated": True,
        "authoritative_evidence_complete": False,
        "response_limit_bytes": RESPONSE_LIMIT_BYTES,
        "omitted_detail_count": omitted,
    }
    if _serialized_size(reduced_payload) <= RESPONSE_LIMIT_BYTES:
        return reduced_payload

    minimal = {
        key: value
        for key, value in data.items()
        if key in {
            "investigation_id",
            "source_ip",
            "configuration",
            "score",
            "label",
            "policy_version",
            "complete",
            "source_complete",
            "detection_complete",
            "conflicts_detected",
            "coverage",
        }
    }
    assessments = data.get("assessments", [])
    minimal["assessment_count"] = len(assessments)
    minimal["omitted_finding_count"] = sum(
        len(item.get("findings", item.get("observed_findings", []))) for item in assessments
    )
    minimal["omitted_evidence_count"] = sum(
        len(item.get("supporting_event_ids", [])) for item in assessments
    )
    for limit in (10, 3, 1, 0):
        summaries = [_minimal_assessment_summary(item) for item in assessments[:limit]]
        candidate = dict(minimal)
        candidate["assessments"] = summaries
        candidate["omitted_assessment_count"] = max(0, len(assessments) - limit)
        candidate["presentation_truncated"] = True
        candidate["authoritative_evidence_complete"] = False
        candidate["limitations"] = [
            "Presentation detail was reduced to the 4,096-byte application payload limit."
        ]
        candidate_payload = {
            "ok": True,
            "tool": kind,
            "result": candidate,
            "trust_notice": TRUST_NOTICE,
            "response_truncated": True,
            "authoritative_evidence_complete": False,
            "response_limit_bytes": RESPONSE_LIMIT_BYTES,
            "omitted_detail_count": omitted + candidate["omitted_assessment_count"],
        }
        if _serialized_size(candidate_payload) <= RESPONSE_LIMIT_BYTES:
            return candidate_payload
    return _error("response_unavailable", "The deterministic response could not fit the application limit.")


@mcp.tool()
def correlate_auth_evidence(investigation: CorrelationInput) -> dict[str, Any]:
    """Correlate one bounded structured investigation by canonical source IP."""
    try:
        _check_input_size(investigation)
        return _presentation_payload("correlate_auth_evidence", correlate_evidence(investigation))
    except ValidationError:
        return _error("invalid_investigation", "Investigation evidence failed structured validation.")
    except ValueError:
        return _error("invalid_investigation", "Investigation evidence failed deterministic consistency checks.")
    except Exception:
        return _error("correlation_unavailable", "Correlation could not be safely completed.")


@mcp.tool()
def calculate_severity(investigation: CorrelationInput, source_ip: str) -> dict[str, Any]:
    """Recompute severity and confidence from underlying evidence for one source IP."""
    try:
        request = SeverityRequest(investigation=investigation, source_ip=source_ip)
        _check_input_size(request)
        correlation = correlate_evidence(request.investigation)
        canonical = _canonical_ip(request.source_ip)
        assessment = next(
            (item for item in correlation.assessments if item.source_ip == canonical), None
        )
        if assessment is None:
            return _error("source_ip_not_found", "No correlated assessment exists for the requested source IP.")
        result = SeverityMCPResult(
            source_ip=assessment.source_ip,
            severity=calculate_severity_core(assessment),
            confidence=assess_local_confidence(assessment),
            intelligence_coverage=assessment.intelligence_coverage,
            complete=assessment.complete,
            limitations=assessment.limitations,
        )
        return _presentation_payload("calculate_severity", result)
    except ValidationError:
        return _error("invalid_investigation", "Investigation evidence failed structured validation.")
    except ValueError:
        return _error("invalid_investigation", "Investigation evidence failed deterministic consistency checks.")
    except Exception:
        return _error("severity_unavailable", "Severity could not be safely calculated.")


@mcp.tool()
def build_report(investigation: CorrelationInput) -> dict[str, Any]:
    """Build a deterministic report from one bounded underlying investigation."""
    try:
        _check_input_size(investigation)
        return _presentation_payload(
            "build_report", build_investigation_report(correlate_evidence(investigation))
        )
    except ValidationError:
        return _error("invalid_investigation", "Investigation evidence failed structured validation.")
    except ValueError:
        return _error("invalid_investigation", "Investigation evidence failed deterministic consistency checks.")
    except Exception:
        return _error("report_unavailable", "Investigation report could not be safely built.")


if __name__ == "__main__":
    mcp.run(transport="stdio")
