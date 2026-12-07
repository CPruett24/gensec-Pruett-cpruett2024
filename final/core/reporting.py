"""Deterministic structured investigation reports and advisory guidance."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from core.correlation import CorrelationResult, CorrelatedIPAssessment, ParserMetadata
from core.models import DetectionConfig, DetectionFinding, FindingType
from core.severity import ConfidenceAssessment, SeverityAssessment, assess_local_confidence, calculate_severity
from intelligence.models import CoverageStatus, ProviderResult


MAX_REPORT_LIMITATIONS = 40
MAX_RECOMMENDATIONS = 20


class IPInvestigationAssessment(BaseModel):
    """Report view of one source-IP assessment with observed and inferred data separated."""

    source_ip: str
    observed_findings: list[DetectionFinding] = Field(default_factory=list, max_length=100)
    supporting_event_ids: list[str] = Field(default_factory=list, max_length=500)
    evidence_truncated: bool = False
    severity: SeverityAssessment
    confidence: ConfidenceAssessment
    intelligence_requested: bool
    intelligence_applicable: bool
    intelligence_coverage: CoverageStatus | None
    provider_summaries: list[ProviderResult] = Field(default_factory=list, max_length=2)
    observed_facts: list[str] = Field(default_factory=list, max_length=10)
    inferred_security_concerns: list[str] = Field(default_factory=list, max_length=10)
    limitations: list[str] = Field(default_factory=list, max_length=40)
    recommendations: list[str] = Field(default_factory=list, max_length=10)


class InvestigationReport(BaseModel):
    """Bounded machine-readable report suitable for future MCP presentation."""

    investigation_id: str
    configuration: DetectionConfig
    parser: ParserMetadata | None
    source_complete: bool
    detection_complete: bool
    complete: bool
    conflicts_detected: bool
    conflicting_event_identifier_count: int = Field(ge=0)
    conflicting_event_excluded_count: int = Field(ge=0)
    assessments: list[IPInvestigationAssessment] = Field(default_factory=list, max_length=100)
    observed_scope: list[str] = Field(default_factory=list, max_length=10)
    inferred_scope: list[str] = Field(default_factory=list, max_length=10)
    limitations: list[str] = Field(default_factory=list, max_length=MAX_REPORT_LIMITATIONS)
    recommendations: list[str] = Field(default_factory=list, max_length=MAX_RECOMMENDATIONS)


def _unique(values: list[str], limit: int) -> list[str]:
    """Deduplicate deterministic report text without changing its meaning."""
    return list(dict.fromkeys(value for value in values if value))[:limit]


def _recommendations(assessment: CorrelatedIPAssessment) -> list[str]:
    """Return fixed advisory guidance proportional to observed evidence."""
    types = {finding.finding_type for finding in assessment.findings}
    recommendations: list[str] = []
    if types:
        recommendations.append("Review authentication activity associated with the observed source IP.")
    if FindingType.SUCCESS_AFTER_FAILURE_BURST in types:
        recommendations.extend(
            [
                "Verify whether the successful authentication was expected.",
                "Review account access history and relevant MFA activity.",
            ]
        )
    if FindingType.MULTIPLE_TARGETED_ACCOUNTS in types:
        recommendations.append("Investigate repeated failures across multiple usernames.")
    if FindingType.REPEATED_FAILURES in types:
        recommendations.append("Review applicable authentication rate-limiting and account protection policies.")
    if not assessment.local_complete or assessment.evidence_truncated or assessment.conflicting_finding_count:
        recommendations.append("Obtain additional local evidence because the supplied analysis is incomplete.")
    if assessment.intelligence_requested and assessment.intelligence_coverage is not CoverageStatus.COMPLETE:
        recommendations.append("Obtain additional intelligence coverage before drawing broader conclusions.")
    if not recommendations:
        recommendations.append("Retain the supplied parser scope and limitations when interpreting this result.")
    return _unique(recommendations, 10)


def _assessment_report(assessment: CorrelatedIPAssessment) -> IPInvestigationAssessment:
    """Build one report assessment without adding evidence or provider data."""
    finding_types = {finding.finding_type for finding in assessment.findings}
    severity = calculate_severity(assessment)
    observed: list[str] = []
    if assessment.findings:
        observed.append(f"{len(assessment.findings)} validated local authentication finding(s) were retained.")
    for finding_type in sorted(finding_types, key=lambda item: item.value):
        observed.append(f"Observed finding type: {finding_type.value}.")
    if assessment.provider_results:
        observed.append("Normalized provider results were supplied for this source IP.")
    inferred: list[str] = []
    if assessment.findings:
        inferred.append("The observed patterns are triage signals, not proof of malicious activity or compromise.")
    if FindingType.SUCCESS_AFTER_FAILURE_BURST in finding_types:
        inferred.append("A successful authentication after failures does not establish attacker identity or account compromise.")
    limitations = list(assessment.limitations) + list(severity.limitations)
    if assessment.conflicting_provider_count:
        limitations.append("Conflicting provider records were not used as corroboration.")
    return IPInvestigationAssessment(
        source_ip=assessment.source_ip,
        observed_findings=assessment.findings,
        supporting_event_ids=assessment.supporting_event_ids,
        evidence_truncated=assessment.evidence_truncated,
        severity=severity,
        confidence=assess_local_confidence(assessment),
        intelligence_requested=assessment.intelligence_requested,
        intelligence_applicable=assessment.intelligence_applicable,
        intelligence_coverage=assessment.intelligence_coverage,
        provider_summaries=assessment.provider_results,
        observed_facts=_unique(observed, 10),
        inferred_security_concerns=_unique(inferred, 10),
        limitations=_unique(limitations, 40),
        recommendations=_recommendations(assessment),
    )


def build_investigation_report(source: CorrelationResult | dict[str, Any]) -> InvestigationReport:
    """Construct a deterministic report from one validated correlation result."""
    correlation = CorrelationResult.model_validate(source)
    assessments = [_assessment_report(assessment) for assessment in correlation.assessments]
    assessments.sort(key=lambda assessment: assessment.source_ip)
    recommendations = _unique(
        [recommendation for assessment in assessments for recommendation in assessment.recommendations],
        MAX_RECOMMENDATIONS,
    )
    limitations = list(correlation.limitations)
    if not correlation.complete:
        limitations.append("This report does not represent complete local evidence coverage.")
    if not assessments:
        limitations.append("No per-IP assessment was produced from the supplied validated findings.")
    return InvestigationReport(
        investigation_id=correlation.investigation_id,
        configuration=correlation.configuration,
        parser=correlation.parser,
        source_complete=correlation.source_complete,
        detection_complete=correlation.detection_complete,
        complete=correlation.complete,
        conflicts_detected=correlation.conflicts_detected,
        conflicting_event_identifier_count=correlation.conflicting_event_identifier_count,
        conflicting_event_excluded_count=correlation.conflicting_event_excluded_count,
        assessments=assessments,
        observed_scope=["Validated parser and detection models supplied by the trusted execution path."],
        inferred_scope=["Severity is an educational heuristic and not a probability of compromise."],
        limitations=_unique(limitations, MAX_REPORT_LIMITATIONS),
        recommendations=recommendations,
    )
