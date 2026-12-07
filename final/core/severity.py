"""Versioned educational severity and local-evidence confidence policy."""

from __future__ import annotations

from enum import StrEnum
from types import MappingProxyType
from typing import Mapping

from pydantic import BaseModel, Field, model_validator

from core.correlation import CorrelatedIPAssessment
from core.models import FindingType
from intelligence.models import LookupStatus, Provider


POLICY_VERSION = "sentinelai-educational-v1"
MAX_SCORE = 7
SCORING_POLICY: Mapping[str, int] = MappingProxyType(
    {
        "repeated_failures": 2,
        "success_after_failure_burst": 2,
        "multiple_targeted_accounts": 1,
        "abuseipdb_corroboration": 1,
        "otx_corroboration": 1,
    }
)


class SeverityLabel(StrEnum):
    """Educational severity bands, not a calibrated risk probability."""

    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class ConfidenceLevel(StrEnum):
    """Quality and completeness of local evidence, not compromise probability."""

    HIGH = "high"
    MODERATE = "moderate"
    LOW = "low"
    NOT_ASSESSED = "not_assessed"


class SeverityFactor(BaseModel):
    """One immutable-looking, explainable contribution to an assessment."""

    factor_id: str = Field(min_length=1, max_length=64)
    points: int = Field(ge=1, le=2)
    rationale: str = Field(min_length=1, max_length=240)
    finding_types: list[FindingType] = Field(default_factory=list, max_length=3)
    supporting_event_ids: list[str] = Field(default_factory=list, max_length=100)
    provider: Provider | None = None
    metric_name: str | None = Field(default=None, max_length=64)
    metric_value: int | None = Field(default=None, ge=0)


class SeverityAssessment(BaseModel):
    """Validated score, label, factors, and limitations for one source IP."""

    policy_version: str = POLICY_VERSION
    score: int = Field(ge=0, le=MAX_SCORE)
    label: SeverityLabel
    factors: list[SeverityFactor] = Field(default_factory=list, max_length=5)
    limitations: list[str] = Field(default_factory=list, max_length=20)

    @model_validator(mode="after")
    def validate_score(self) -> "SeverityAssessment":
        """Prevent arithmetic or policy-label contradictions in output."""
        if sum(factor.points for factor in self.factors) != self.score:
            raise ValueError("severity factor points must equal score")
        if self.label is not severity_label_for_score(self.score):
            raise ValueError("severity label does not match score")
        if self.policy_version != POLICY_VERSION:
            raise ValueError("unsupported severity policy version")
        return self


class ConfidenceAssessment(BaseModel):
    """Local evidence confidence with concise deterministic rationale."""

    level: ConfidenceLevel
    rationale: list[str] = Field(min_length=1, max_length=10)


def severity_label_for_score(score: int) -> SeverityLabel:
    """Apply the exact educational score boundaries."""
    if not isinstance(score, int) or isinstance(score, bool) or not 0 <= score <= MAX_SCORE:
        raise ValueError("score must be between 0 and 7")
    if score <= 1:
        return SeverityLabel.INFORMATIONAL
    if score <= 3:
        return SeverityLabel.LOW
    if score <= 5:
        return SeverityLabel.MEDIUM
    return SeverityLabel.HIGH


def _finding_support(finding) -> list[str]:
    """Return bounded deterministic finding references."""
    values = list(finding.supporting_event_ids)
    if finding.successful_event_id:
        values.append(finding.successful_event_id)
    return list(dict.fromkeys(values))[:100]


def _has_qualifying_burst(finding, repeated_findings) -> bool:
    """Require success/multiple findings to share evidence with a burst."""
    if finding.failure_count < finding.configuration.failure_threshold:
        return False
    finding_ids = set(finding.supporting_event_ids)
    return any(finding_ids.intersection(other.supporting_event_ids) for other in repeated_findings)


def calculate_severity(assessment: CorrelatedIPAssessment) -> SeverityAssessment:
    """Calculate one score per source IP from validated retained evidence."""
    repeated = [
        finding
        for finding in assessment.findings
        if finding.finding_type is FindingType.REPEATED_FAILURES
    ]
    success = [
        finding
        for finding in assessment.findings
        if finding.finding_type is FindingType.SUCCESS_AFTER_FAILURE_BURST
        and _has_qualifying_burst(finding, repeated)
    ]
    multiple = [
        finding
        for finding in assessment.findings
        if finding.finding_type is FindingType.MULTIPLE_TARGETED_ACCOUNTS
        and _has_qualifying_burst(finding, repeated)
    ]
    factors: list[SeverityFactor] = []
    limitations: list[str] = []
    if repeated:
        factors.append(
            SeverityFactor(
                factor_id="repeated_failures",
                points=SCORING_POLICY["repeated_failures"],
                rationale="A qualifying repeated-failure finding met the configured threshold.",
                finding_types=[FindingType.REPEATED_FAILURES],
                supporting_event_ids=_finding_support(repeated[0]),
            )
        )
    if success:
        factors.append(
            SeverityFactor(
                factor_id="success_after_failure_burst",
                points=SCORING_POLICY["success_after_failure_burst"],
                rationale="A success-after-failure finding shares evidence with a qualifying burst.",
                finding_types=[FindingType.SUCCESS_AFTER_FAILURE_BURST],
                supporting_event_ids=_finding_support(success[0]),
            )
        )
    if multiple:
        factors.append(
            SeverityFactor(
                factor_id="multiple_targeted_accounts",
                points=SCORING_POLICY["multiple_targeted_accounts"],
                rationale="A qualifying burst targeted multiple usernames.",
                finding_types=[FindingType.MULTIPLE_TARGETED_ACCOUNTS],
                supporting_event_ids=_finding_support(multiple[0]),
            )
        )

    providers = {result.provider: result for result in assessment.provider_results}
    abuse = providers.get(Provider.ABUSEIPDB)
    if abuse is None:
        if assessment.intelligence_requested:
            limitations.append("AbuseIPDB corroboration was unavailable.")
    elif abuse.status is LookupStatus.SUCCESS:
        if (
            abuse.abuse_confidence_score is not None
            and abuse.abuse_confidence_score >= 50
            and abuse.total_reports is not None
            and abuse.total_reports >= 1
        ):
            factors.append(
                SeverityFactor(
                    factor_id="abuseipdb_corroboration",
                    points=SCORING_POLICY["abuseipdb_corroboration"],
                    rationale="AbuseIPDB score and report count met the corroboration thresholds.",
                    provider=Provider.ABUSEIPDB,
                    metric_name="abuse_confidence_score",
                    metric_value=abuse.abuse_confidence_score,
                )
            )
        else:
            limitations.append("AbuseIPDB succeeded but did not meet corroboration thresholds.")
    else:
        limitations.append(f"AbuseIPDB corroboration unavailable with status {abuse.status.value}.")

    otx = providers.get(Provider.OTX)
    if otx is None:
        if assessment.intelligence_requested:
            limitations.append("OTX corroboration was unavailable.")
    elif otx.status is LookupStatus.SUCCESS:
        if otx.pulse_count is not None and otx.pulse_count >= 1:
            factors.append(
                SeverityFactor(
                    factor_id="otx_corroboration",
                    points=SCORING_POLICY["otx_corroboration"],
                    rationale="OTX reported at least one associated threat pulse.",
                    provider=Provider.OTX,
                    metric_name="pulse_count",
                    metric_value=otx.pulse_count,
                )
            )
        else:
            limitations.append("OTX succeeded but did not meet the pulse corroboration threshold.")
    else:
        limitations.append(f"OTX corroboration unavailable with status {otx.status.value}.")

    if assessment.conflicting_provider_count:
        limitations.append("Conflicting provider results contributed no severity points.")
    if assessment.evidence_truncated or not assessment.local_complete:
        limitations.append("Local evidence was incomplete or truncated; no points were added for missing evidence.")
    score = sum(factor.points for factor in factors)
    return SeverityAssessment(
        score=score,
        label=severity_label_for_score(score),
        factors=factors,
        limitations=list(dict.fromkeys(limitations)),
    )


def assess_local_confidence(assessment: CorrelatedIPAssessment) -> ConfidenceAssessment:
    """Classify local evidence independently of external intelligence coverage."""
    if not assessment.findings:
        if assessment.conflicting_finding_count:
            return ConfidenceAssessment(
                level=ConfidenceLevel.LOW,
                rationale=["Materially inconsistent local findings prevented reliable support."],
            )
        return ConfidenceAssessment(
            level=ConfidenceLevel.NOT_ASSESSED,
            rationale=["No qualifying local authentication finding was available."],
        )
    if assessment.conflicting_finding_count:
        return ConfidenceAssessment(
            level=ConfidenceLevel.LOW,
            rationale=["Conflicting local findings were excluded from the assessment."],
        )
    if assessment.local_complete and not assessment.evidence_truncated:
        return ConfidenceAssessment(
            level=ConfidenceLevel.HIGH,
            rationale=["Qualifying local findings were internally consistent and complete."],
        )
    return ConfidenceAssessment(
        level=ConfidenceLevel.MODERATE,
        rationale=["Qualifying local findings remain supported, but completeness or evidence limits apply."],
    )
