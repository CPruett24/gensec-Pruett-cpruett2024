"""Correlation, provenance, canonical-IP, and integrity tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from core.correlation import CorrelationInput, ParserMetadata, correlate_evidence
from core.detection import detect_authentication_incidents
from core.models import (
    AuthenticationEvent,
    AuthenticationMethod,
    AuthenticationOutcome,
    DetectionResult,
    FindingType,
)
from intelligence.models import CoverageStatus, IntelligenceLookup, LookupStatus, Provider, ProviderResult


UTC = timezone.utc


def event(index: int, *, ip: str = "8.8.8.8", outcome=AuthenticationOutcome.FAILURE, username: str = "alice") -> AuthenticationEvent:
    """Create valid synthetic authentication evidence for deterministic tests."""
    return AuthenticationEvent(
        event_id=f"evt-{index:024x}",
        source_line_number=index + 1,
        timestamp=datetime(2026, 11, 2, 10, 0, tzinfo=UTC) + timedelta(minutes=index),
        source_ip=ip,
        username=username,
        outcome=outcome,
        authentication_method=AuthenticationMethod.PASSWORD,
        source_port=22,
    )


def detection_for(ip: str = "8.8.8.8", *, success: bool = True):
    """Generate valid repeated, multiple-account, and optional success findings."""
    events = [
        event(0, ip=ip, username="alice"),
        event(1, ip=ip, username="bob"),
        event(2, ip=ip, username="alice"),
    ]
    if success:
        events.append(event(3, ip=ip, outcome=AuthenticationOutcome.SUCCESS, username="alice"))
    return detect_authentication_incidents(events)


def combined_detection(*results) -> DetectionResult:
    """Combine independent validated findings for one supplied investigation."""
    return DetectionResult(
        findings=[finding for result in results for finding in result.findings],
        configuration=results[0].configuration,
        source_event_count=sum(result.source_event_count for result in results),
        unique_event_count=sum(result.unique_event_count for result in results),
        source_complete=all(result.source_complete for result in results),
        complete=all(result.complete for result in results),
        limitations=[limitation for result in results for limitation in result.limitations],
    )


def intelligence_for(
    ip: str,
    *,
    abuse_score: int | None = 50,
    reports: int | None = 1,
    pulses: int | None = 1,
    abuse_status=LookupStatus.SUCCESS,
    otx_status=LookupStatus.SUCCESS,
) -> IntelligenceLookup:
    """Create normalized provider results without live requests."""
    return IntelligenceLookup(
        requested_ip=ip,
        canonical_ip=ip,
        coverage=(
            CoverageStatus.COMPLETE
            if abuse_status is LookupStatus.SUCCESS and otx_status is LookupStatus.SUCCESS
            else CoverageStatus.PARTIAL
            if abuse_status is LookupStatus.SUCCESS or otx_status is LookupStatus.SUCCESS
            else CoverageStatus.UNAVAILABLE
        ),
        providers=[
            ProviderResult(
                provider=Provider.ABUSEIPDB,
                ip_address=ip,
                status=abuse_status,
                abuse_confidence_score=abuse_score,
                total_reports=reports,
            ),
            ProviderResult(
                provider=Provider.OTX,
                ip_address=ip,
                status=otx_status,
                pulse_count=pulses,
            ),
        ],
    )


def correlation_input(detection: DetectionResult, *, intel=None, requested: bool = True, source="synthetic-investigation") -> CorrelationInput:
    """Build one source-isolated trusted-path wrapper."""
    return CorrelationInput(
        investigation_id=source,
        detection=detection,
        parser=ParserMetadata(
            total_lines_processed=detection.source_event_count,
            parsed_event_count=detection.source_event_count,
            malformed_line_count=0,
            unsupported_line_count=0,
            input_bytes=100,
            complete=detection.source_complete,
        ),
        intelligence_requested=requested,
        intelligence_results=intel or [],
    )


def test_multiple_ips_and_unrelated_intelligence_do_not_cross_contaminate() -> None:
    """Each canonical IP receives only its matching provider result."""
    first = detection_for("8.8.8.8", success=False)
    second = detection_for("2001:4860:4860::8888", success=False)
    result = correlate_evidence(
        correlation_input(
            combined_detection(first, second),
            intel=[intelligence_for("8.8.8.8"), intelligence_for("1.1.1.1")],
        )
    )
    assert [assessment.source_ip for assessment in result.assessments] == [
        "2001:4860:4860::8888",
        "8.8.8.8",
    ]
    unrelated = next(item for item in result.assessments if item.source_ip == "2001:4860:4860::8888")
    matching = next(item for item in result.assessments if item.source_ip == "8.8.8.8")
    assert unrelated.findings
    assert unrelated.provider_results == []
    assert matching.provider_results[0].provider is Provider.ABUSEIPDB


def test_mapped_ipv6_and_ipv4_intelligence_are_correlated_consistently() -> None:
    """Mapped local representation matches the service's canonical IPv4 result."""
    detection = detection_for("::ffff:8.8.8.8", success=False)
    result = correlate_evidence(
        correlation_input(detection, intel=[intelligence_for("8.8.8.8")])
    )
    assert result.assessments[0].source_ip == "8.8.8.8"
    assert result.assessments[0].intelligence_coverage is CoverageStatus.COMPLETE


def test_nonpublic_ip_is_explicitly_not_applicable_to_external_intelligence() -> None:
    """Local documentation-IP evidence remains valid without external lookup."""
    result = correlate_evidence(
        correlation_input(
            detection_for("192.0.2.1", success=False),
            intel=[intelligence_for("192.0.2.1")],
            requested=True,
        )
    )
    assessment = result.assessments[0]
    assert assessment.intelligence_applicable is False
    assert assessment.intelligence_coverage is None
    assert assessment.provider_results == []
    assert any("nonpublic" in limitation for limitation in assessment.limitations)


def test_contradictory_provider_records_are_flagged_without_cross_ip_loss() -> None:
    """Conflicting same-provider records contribute no unsupported corroboration."""
    detection = combined_detection(detection_for("8.8.8.8"), detection_for("1.1.1.1", success=False))
    result = correlate_evidence(
        correlation_input(
            detection,
            intel=[
                intelligence_for("8.8.8.8", abuse_score=50),
                intelligence_for("8.8.8.8", abuse_score=80),
                intelligence_for("1.1.1.1", abuse_score=50),
            ],
        )
    )
    first = next(item for item in result.assessments if item.source_ip == "8.8.8.8")
    second = next(item for item in result.assessments if item.source_ip == "1.1.1.1")
    assert first.conflicting_provider_count == 1
    assert all(item.provider is not Provider.ABUSEIPDB for item in first.provider_results)
    assert second.provider_results


def test_duplicate_findings_deduplicate_and_input_order_is_deterministic() -> None:
    """Equivalent findings cannot inflate output and reordering changes nothing."""
    detection = detection_for(success=False)
    duplicate = combined_detection(detection, detection)
    first = correlate_evidence(correlation_input(duplicate, requested=False)).model_dump(mode="json")
    second = correlate_evidence(
        correlation_input(
            DetectionResult(
                findings=list(reversed(duplicate.findings)),
                configuration=duplicate.configuration,
                source_event_count=duplicate.source_event_count,
                unique_event_count=duplicate.unique_event_count,
                complete=duplicate.complete,
                source_complete=duplicate.source_complete,
                limitations=duplicate.limitations,
            ),
            requested=False,
        )
    ).model_dump(mode="json")
    assert first == second
    assert len(first["assessments"][0]["findings"]) == 2


def test_conflicting_duplicate_findings_are_excluded_but_other_ip_remains() -> None:
    """Contradictory duplicate groups do not erase valid unrelated evidence."""
    valid = detection_for("1.1.1.1", success=False)
    conflicting_base = detection_for("8.8.8.8", success=False)
    conflicting = conflicting_base.findings[0].model_copy(update={"failure_count": 4})
    detection = DetectionResult(
        findings=[*valid.findings, conflicting_base.findings[0], conflicting],
        configuration=valid.configuration,
        source_event_count=valid.source_event_count + conflicting_base.source_event_count,
        unique_event_count=valid.unique_event_count + conflicting_base.unique_event_count,
        complete=True,
        source_complete=True,
    )
    result = correlate_evidence(correlation_input(detection, requested=False))
    valid_assessment = next(item for item in result.assessments if item.source_ip == "1.1.1.1")
    rejected = next(item for item in result.assessments if item.source_ip == "8.8.8.8")
    assert len(valid_assessment.findings) == 2
    assert rejected.findings == []
    assert rejected.conflicting_finding_count == 2
    assert result.complete is False


def test_one_invalid_finding_does_not_discard_valid_same_ip_evidence() -> None:
    """A specific inconsistent finding is excluded while valid findings remain usable."""
    detection = detection_for(success=False)
    valid = detection.findings[0]
    invalid = valid.model_copy(update={"configuration": valid.configuration.model_copy(update={"window_minutes": 30})})
    combined = DetectionResult(
        findings=[valid, invalid],
        configuration=detection.configuration,
        source_event_count=detection.source_event_count,
        unique_event_count=detection.unique_event_count,
        complete=True,
        source_complete=True,
    )
    assessment = correlate_evidence(correlation_input(combined, requested=False)).assessments[0]
    assert len(assessment.findings) == 1
    assert assessment.conflicting_finding_count == 1
    assert assessment.complete is False


def test_standalone_success_finding_cannot_receive_success_factor_support() -> None:
    """A success claim without a shared qualifying burst receives no local factor."""
    detection = detection_for(success=True)
    standalone = next(item for item in detection.findings if item.finding_type is FindingType.SUCCESS_AFTER_FAILURE_BURST)
    detection = DetectionResult(
        findings=[standalone],
        configuration=detection.configuration,
        source_event_count=detection.source_event_count,
        unique_event_count=detection.unique_event_count,
        complete=True,
        source_complete=True,
    )
    assessment = correlate_evidence(correlation_input(detection, requested=False)).assessments[0]
    assert assessment.findings
    from core.severity import calculate_severity

    severity = calculate_severity(assessment)
    assert severity.score == 0
    assert not any(factor.factor_id == "success_after_failure_burst" for factor in severity.factors)


def test_correlation_evidence_limit_is_explicit_without_changing_findings() -> None:
    """Combined evidence IDs are bounded and marked truncated for later reporting."""
    detection = detection_for(success=False)
    base = detection.findings[0]
    findings = [
        base.model_copy(
            update={
                "window_start": base.window_start + timedelta(minutes=index * 20),
                "window_end": base.window_end + timedelta(minutes=index * 20),
                "supporting_event_ids": [f"evt-{index * 100 + item:024x}" for item in range(100)],
            }
        )
        for index in range(6)
    ]
    limited_detection = DetectionResult(
        findings=findings,
        configuration=detection.configuration,
        source_event_count=600,
        unique_event_count=600,
        complete=True,
        source_complete=True,
    )
    assessment = correlate_evidence(correlation_input(limited_detection, requested=False)).assessments[0]
    assert len(assessment.findings) == 6
    assert len(assessment.supporting_event_ids) == 500
    assert assessment.evidence_truncated is True


def test_separate_investigation_ids_are_not_merged() -> None:
    """The source wrapper keeps identical IP evidence in separate investigations."""
    detection = detection_for(success=False)
    first = correlate_evidence(correlation_input(detection, requested=False, source="one"))
    second = correlate_evidence(correlation_input(detection, requested=False, source="two"))
    assert first.investigation_id == "one"
    assert second.investigation_id == "two"
    assert first.model_dump(mode="json")["investigation_id"] != second.model_dump(mode="json")["investigation_id"]
