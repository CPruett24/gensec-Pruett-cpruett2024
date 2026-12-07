"""Structured report and deterministic end-to-end tests."""

from __future__ import annotations

import json
from pathlib import Path

from core.correlation import CorrelationInput, ParserMetadata, correlate_evidence
from core.detection import detect_authentication_incidents
from core.reporting import build_investigation_report
from core.severity import ConfidenceLevel, SeverityLabel
from intelligence.models import CoverageStatus

from test_correlation import correlation_input, detection_for, intelligence_for


FIXTURES = Path(__file__).parents[1] / "fixtures"


def report_for(detection, *, intel=None, requested=False, source="synthetic-report"):
    """Build a report using the production correlation and reporting path."""
    return build_investigation_report(
        correlate_evidence(correlation_input(detection, intel=intel, requested=requested, source=source))
    )


def test_clean_investigation_is_meaningful_without_fabricated_incidents() -> None:
    """No findings produce a not-assessed report rather than a safety claim."""
    parsed = __import__("core.log_parser", fromlist=["parse_auth_log"]).parse_auth_log(
        (FIXTURES / "clean.log").read_text(encoding="utf-8")
    )
    detection = detect_authentication_incidents(parsed)
    report = build_investigation_report(
        correlate_evidence(
            CorrelationInput(
                investigation_id="clean-fixture",
                detection=detection,
                parser=ParserMetadata.from_parsing_result(parsed),
                intelligence_requested=False,
            )
        )
    )
    assert report.assessments == []
    assert "safe" not in report.model_dump_json().lower()
    assert "No per-IP assessment" in " ".join(report.limitations)


def test_brute_force_fixture_report_preserves_local_provenance() -> None:
    """Repeated and multiple-account findings become score factors and advice."""
    from core.log_parser import parse_auth_log

    parsed = parse_auth_log((FIXTURES / "brute_force.log").read_text(encoding="utf-8"))
    report = build_investigation_report(
        correlate_evidence(
            CorrelationInput(
                investigation_id="brute-fixture",
                detection=detect_authentication_incidents(parsed),
                parser=ParserMetadata.from_parsing_result(parsed),
                intelligence_requested=False,
            )
        )
    )
    assessment = report.assessments[0]
    assert assessment.severity.score == 3
    assert assessment.severity.label is SeverityLabel.LOW
    assert assessment.confidence.level is ConfidenceLevel.HIGH
    assert assessment.supporting_event_ids
    assert any("multiple usernames" in recommendation for recommendation in assessment.recommendations)


def test_success_after_failures_does_not_claim_compromise() -> None:
    """The success factor is reported with the required limitation."""
    report = report_for(detection_for(success=True), requested=False)
    assessment = report.assessments[0]
    assert assessment.severity.score == 5
    assert any(
        finding.finding_type.value == "success_after_failure_burst"
        for finding in assessment.observed_findings
    )


def test_public_ip_report_preserves_synthetic_external_corroboration() -> None:
    """Public-IP synthetic intelligence contributes only its matching metrics."""
    report = report_for(
        detection_for("8.8.8.8", success=True),
        intel=[intelligence_for("8.8.8.8")],
        requested=True,
    )
    assessment = report.assessments[0]
    assert assessment.intelligence_coverage is CoverageStatus.COMPLETE
    assert assessment.severity.score == 7
    assert [item.provider.value for item in assessment.provider_summaries] == ["abuseipdb", "otx"]
    assert "raw" not in report.model_dump_json().lower()


def test_incomplete_investigation_retains_limitations_and_recommendation() -> None:
    """Incomplete local evidence is explicit and does not become proof of safety."""
    detection = detection_for(success=False).model_copy(update={"complete": False, "source_complete": False})
    report = report_for(detection, requested=True)
    assessment = report.assessments[0]
    assert report.complete is False
    assert assessment.confidence.level is ConfidenceLevel.MODERATE
    assert any("additional local evidence" in item for item in assessment.recommendations)
    assert any("incomplete" in item.lower() for item in report.limitations)


def test_report_order_and_serialization_are_deterministic() -> None:
    """Equivalent input order produces equivalent validated report structures."""
    first = report_for(detection_for("8.8.8.8", success=False), requested=False)
    second = report_for(
        detection_for("8.8.8.8", success=False).model_copy(
            update={"findings": list(reversed(detection_for("8.8.8.8", success=False).findings))}
        ),
        requested=False,
    )
    assert first.model_dump(mode="json") == second.model_dump(mode="json")
    assert json.loads(first.model_dump_json()) == first.model_dump(mode="json")
