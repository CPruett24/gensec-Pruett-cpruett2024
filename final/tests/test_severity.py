"""Severity policy, confidence, and coverage tests."""

from __future__ import annotations

from core.correlation import CorrelatedIPAssessment
from core.severity import (
    POLICY_VERSION,
    ConfidenceLevel,
    SeverityLabel,
    assess_local_confidence,
    calculate_severity,
    severity_label_for_score,
)
from intelligence.models import CoverageStatus, LookupStatus, Provider

from test_correlation import correlation_input, detection_for, intelligence_for
from core.correlation import correlate_evidence


def assessment(*, intel=None, requested=True, complete=True, detection=None):
    """Build a correlated assessment through the production correlation boundary."""
    detection = detection or detection_for(success=True)
    result = correlate_evidence(correlation_input(detection, intel=intel, requested=requested))
    item = result.assessments[0]
    if complete is False:
        item = item.model_copy(update={"local_complete": False, "complete": False})
    return item


def test_full_valid_policy_scores_seven_once_per_factor() -> None:
    """Three local factors plus both qualifying providers reach the maximum 7."""
    result = calculate_severity(assessment(intel=[intelligence_for("8.8.8.8")]))
    assert result.policy_version == POLICY_VERSION
    assert result.score == 7
    assert result.label is SeverityLabel.HIGH
    assert sum(factor.points for factor in result.factors) == result.score
    assert {factor.factor_id for factor in result.factors} == {
        "repeated_failures",
        "success_after_failure_burst",
        "multiple_targeted_accounts",
        "abuseipdb_corroboration",
        "otx_corroboration",
    }


def test_intelligence_thresholds_and_zero_values_are_distinct() -> None:
    """Score 49, zero reports, and zero pulses do not receive corroboration points."""
    low_abuse = calculate_severity(
        assessment(intel=[intelligence_for("8.8.8.8", abuse_score=49, reports=10, pulses=0)])
    )
    zero_reports = calculate_severity(
        assessment(intel=[intelligence_for("8.8.8.8", abuse_score=80, reports=0, pulses=0)])
    )
    qualifying = calculate_severity(
        assessment(intel=[intelligence_for("8.8.8.8", abuse_score=50, reports=1, pulses=1)])
    )
    assert low_abuse.score == 5
    assert zero_reports.score == 5
    assert qualifying.score == 7
    assert all(factor.provider is not Provider.ABUSEIPDB for factor in low_abuse.factors)


def test_missing_failed_and_unrequested_intelligence_add_no_points() -> None:
    """Unavailable coverage is not negative intelligence and does not lower local confidence."""
    missing = calculate_severity(assessment(intel=[intelligence_for("8.8.8.8", abuse_status=LookupStatus.MISSING_CREDENTIALS, otx_status=LookupStatus.NETWORK_FAILURE)]))
    unrequested = assessment(requested=False)
    unrequested_severity = calculate_severity(unrequested)
    assert missing.score == 5
    assert unrequested_severity.score == 5
    assert assess_local_confidence(unrequested).level is ConfidenceLevel.HIGH
    assert unrequested.intelligence_coverage is None


def test_confidence_is_separate_from_intelligence_and_completeness() -> None:
    """Incomplete local evidence lowers confidence; provider availability alone does not."""
    complete = assessment(intel=[intelligence_for("8.8.8.8", abuse_score=0, reports=0, pulses=0)])
    incomplete = assessment(
        intel=[intelligence_for("8.8.8.8")], complete=False
    )
    assert assess_local_confidence(complete).level is ConfidenceLevel.HIGH
    assert assess_local_confidence(incomplete).level is ConfidenceLevel.MODERATE
    assert calculate_severity(incomplete).score == 7


def test_score_boundaries_are_exact_and_policy_rejects_invalid_scores() -> None:
    """All documented labels are tested directly, including policy arithmetic."""
    assert [severity_label_for_score(score) for score in range(8)] == [
        SeverityLabel.INFORMATIONAL,
        SeverityLabel.INFORMATIONAL,
        SeverityLabel.LOW,
        SeverityLabel.LOW,
        SeverityLabel.MEDIUM,
        SeverityLabel.MEDIUM,
        SeverityLabel.HIGH,
        SeverityLabel.HIGH,
    ]
    import pytest

    with pytest.raises(ValueError):
        severity_label_for_score(8)


def test_duplicate_provider_records_cannot_multiply_points() -> None:
    """Correlation deduplicates equivalent provider records before scoring."""
    result = correlate_evidence(
        correlation_input(
            detection_for(success=True),
            intel=[intelligence_for("8.8.8.8"), intelligence_for("8.8.8.8")],
        )
    )
    assessment_result = result.assessments[0]
    assert len(assessment_result.provider_results) == 2
    assert calculate_severity(assessment_result).score == 7
