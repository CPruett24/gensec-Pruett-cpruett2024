"""Validated, deterministic correlation of local findings and intelligence."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
import ipaddress
import json
from typing import Any

from pydantic import BaseModel, Field, IPvAnyAddress, field_validator

from core.models import DetectionConfig, DetectionFinding, DetectionResult, FindingType, ParsingResult
from intelligence.models import CoverageStatus, IntelligenceLookup, Provider, ProviderResult
from intelligence.validation import InvalidPublicIP, validate_public_ip


MAX_ASSESSMENTS = 100
MAX_FINDINGS_PER_ASSESSMENT = 100
MAX_EVIDENCE_IDS_PER_ASSESSMENT = 500
MAX_CORRELATION_LIMITATIONS = 30


def _canonical_ip(value: Any) -> str:
    """Canonicalize an IP without DNS, network, or public-IP assumptions."""
    try:
        address = ipaddress.ip_address(str(value))
    except ValueError:
        raise ValueError("source IP is invalid") from None
    mapped = getattr(address, "ipv4_mapped", None)
    return str(mapped if mapped is not None else address)


def _is_public_ip(value: str) -> bool:
    """Use the established external-disclosure boundary for applicability."""
    try:
        return validate_public_ip(value) == value
    except InvalidPublicIP:
        return False


class ParserMetadata(BaseModel):
    """Bounded parser accounting supplied by the trusted acquisition path."""

    total_lines_processed: int = Field(ge=0)
    parsed_event_count: int = Field(ge=0)
    malformed_line_count: int = Field(ge=0)
    unsupported_line_count: int = Field(ge=0)
    input_bytes: int = Field(ge=0)
    complete: bool
    limitations: list[str] = Field(default_factory=list, max_length=20)

    @classmethod
    def from_parsing_result(cls, result: ParsingResult) -> "ParserMetadata":
        """Project parser output into report-safe statistics without events."""
        return cls(
            total_lines_processed=result.total_lines_processed,
            parsed_event_count=result.parsed_event_count,
            malformed_line_count=result.malformed_line_count,
            unsupported_line_count=result.unsupported_line_count,
            input_bytes=result.input_bytes,
            complete=result.complete,
            limitations=list(result.limitations),
        )


class CorrelationInput(BaseModel):
    """Trusted-path wrapper for one isolated investigation's validated inputs."""

    investigation_id: str = Field(min_length=1, max_length=128)
    detection: DetectionResult
    parser: ParserMetadata | None = None
    intelligence_requested: bool = False
    intelligence_results: list[IntelligenceLookup] = Field(default_factory=list, max_length=100)


class CorrelatedIPAssessment(BaseModel):
    """Local evidence and matching intelligence for one canonical source IP."""

    source_ip: str = Field(min_length=1, max_length=128)
    findings: list[DetectionFinding] = Field(default_factory=list, max_length=MAX_FINDINGS_PER_ASSESSMENT)
    supporting_event_ids: list[str] = Field(
        default_factory=list, max_length=MAX_EVIDENCE_IDS_PER_ASSESSMENT
    )
    evidence_truncated: bool = False
    conflicting_finding_count: int = Field(default=0, ge=0)
    intelligence_requested: bool = False
    intelligence_applicable: bool = False
    intelligence_coverage: CoverageStatus | None = None
    provider_results: list[ProviderResult] = Field(default_factory=list, max_length=2)
    conflicting_provider_count: int = Field(default=0, ge=0)
    local_complete: bool = True
    complete: bool = True
    limitations: list[str] = Field(default_factory=list, max_length=30)

    @field_validator("source_ip")
    @classmethod
    def normalize_source_ip(cls, value: str) -> str:
        """Store mapped addresses consistently with local and external matching."""
        return _canonical_ip(value)


class CorrelationResult(BaseModel):
    """Deterministic per-IP correlation output with preserved source metadata."""

    investigation_id: str = Field(min_length=1, max_length=128)
    configuration: DetectionConfig
    parser: ParserMetadata | None = None
    assessments: list[CorrelatedIPAssessment] = Field(default_factory=list, max_length=MAX_ASSESSMENTS)
    source_complete: bool = True
    detection_complete: bool = True
    conflicts_detected: bool = False
    conflicting_event_identifier_count: int = Field(default=0, ge=0)
    conflicting_event_excluded_count: int = Field(default=0, ge=0)
    complete: bool = True
    limitations: list[str] = Field(default_factory=list, max_length=MAX_CORRELATION_LIMITATIONS)


def _unique_limitations(values: list[str]) -> list[str]:
    """Keep limitation order stable while removing exact duplicates."""
    return list(dict.fromkeys(value for value in values if value))[:MAX_CORRELATION_LIMITATIONS]


def _finding_key(finding: DetectionFinding) -> tuple:
    """Return a deterministic key for equivalent finding deduplication."""
    return (
        finding.finding_type.value,
        _canonical_ip(finding.source_ip),
        finding.window_start,
        finding.window_end,
        finding.successful_event_id or "",
    )


def _finding_signature(finding: DetectionFinding) -> str:
    """Serialize validated fields for deterministic duplicate comparison."""
    return json.dumps(finding.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))


def _validate_finding(finding: DetectionFinding, configuration: DetectionConfig, source_ip: str) -> None:
    """Validate relationships that the individual Pydantic model cannot express."""
    if _canonical_ip(finding.source_ip) != source_ip:
        raise ValueError("finding source IP does not match its correlation group")
    if finding.window_start > finding.window_end:
        raise ValueError("finding window is reversed")
    if finding.configuration != configuration:
        raise ValueError("finding configuration differs from investigation configuration")
    if len(set(finding.supporting_event_ids)) != len(finding.supporting_event_ids):
        raise ValueError("finding contains duplicate supporting evidence identifiers")
    if len(set(finding.usernames)) != len(finding.usernames):
        raise ValueError("finding contains duplicate usernames")
    if finding.failure_count < configuration.failure_threshold:
        raise ValueError("finding does not establish the configured failure threshold")
    if finding.finding_type is FindingType.REPEATED_FAILURES:
        if finding.successful_event_id is not None:
            raise ValueError("repeated-failure finding cannot contain a successful event")
    elif finding.finding_type is FindingType.SUCCESS_AFTER_FAILURE_BURST:
        if finding.successful_event_id is None or finding.successful_username_matches_target is None:
            raise ValueError("success finding lacks required correlation fields")
    elif finding.finding_type is FindingType.MULTIPLE_TARGETED_ACCOUNTS:
        if len(finding.usernames) < 2 or finding.successful_event_id is not None:
            raise ValueError("multiple-account finding lacks qualifying usernames")


def _deduplicate_findings(
    findings: list[DetectionFinding], configuration: DetectionConfig, source_ip: str
) -> tuple[list[DetectionFinding], int, list[str]]:
    """Retain equivalent findings and exclude contradictory duplicate groups."""
    groups: dict[tuple, list[DetectionFinding]] = defaultdict(list)
    limitations: list[str] = []
    invalid_count = 0
    for finding in findings:
        try:
            _validate_finding(finding, configuration, source_ip)
        except ValueError:
            invalid_count += 1
            limitations.append("An inconsistent local finding was excluded from this assessment.")
            continue
        groups[_finding_key(finding)].append(finding)

    retained: list[DetectionFinding] = []
    conflicting_count = invalid_count
    for key in sorted(groups, key=str):
        group = sorted(groups[key], key=_finding_signature)
        signatures = {_finding_signature(item) for item in group}
        if len(signatures) > 1:
            conflicting_count += len(group)
            limitations.append(
                "Conflicting duplicate findings were excluded from this source-IP assessment."
            )
            continue
        retained.append(group[0])
    retained.sort(key=lambda item: (_finding_key(item), _finding_signature(item)))
    return retained, conflicting_count, limitations


def _record_provider_results(
    records: list[IntelligenceLookup], source_ip: str
) -> tuple[list[ProviderResult], int, list[str]]:
    """Validate matching intelligence and reject contradictory provider records."""
    candidates: dict[Provider, list[tuple[str, ProviderResult]]] = defaultdict(list)
    limitations: list[str] = []
    invalid_record_count = 0
    for record in records:
        try:
            if record.canonical_ip is None or _canonical_ip(record.canonical_ip) != source_ip:
                raise ValueError("intelligence IP does not match source IP")
            seen: set[Provider] = set()
            for provider_result in record.providers:
                if provider_result.provider in seen:
                    raise ValueError("intelligence record contains duplicate provider")
                seen.add(provider_result.provider)
                if provider_result.ip_address is not None and _canonical_ip(provider_result.ip_address) != source_ip:
                    raise ValueError("provider result IP does not match source IP")
            successes = sum(item.status.value == "success" for item in record.providers)
            expected = CoverageStatus.COMPLETE if successes == 2 else CoverageStatus.PARTIAL if successes else CoverageStatus.UNAVAILABLE
            if record.coverage is not expected:
                raise ValueError("intelligence coverage contradicts provider statuses")
            for provider_result in record.providers:
                signature = json.dumps(
                    provider_result.model_dump(mode="json"), sort_keys=True, separators=(",", ":")
                )
                candidates[provider_result.provider].append((signature, provider_result))
        except (TypeError, ValueError):
            invalid_record_count += 1
            limitations.append("An inconsistent intelligence record was excluded.")

    retained: list[ProviderResult] = []
    conflicting_count = invalid_record_count
    for provider in sorted(candidates, key=lambda item: item.value):
        options = sorted(candidates[provider], key=lambda item: item[0])
        unique = {signature: result for signature, result in options}
        if len(unique) > 1:
            conflicting_count += 1
            limitations.append(f"Conflicting {provider.value} results were excluded.")
            continue
        retained.append(next(iter(unique.values())))
    retained.sort(key=lambda item: item.provider.value)
    return retained, conflicting_count, limitations


def _coverage_for_results(results: list[ProviderResult]) -> CoverageStatus:
    """Calculate coverage from retained statuses without treating zero as failure."""
    successes = sum(result.status.value == "success" for result in results)
    if successes == 2:
        return CoverageStatus.COMPLETE
    if successes:
        return CoverageStatus.PARTIAL
    return CoverageStatus.UNAVAILABLE


def correlate_evidence(source: CorrelationInput | dict[str, Any]) -> CorrelationResult:
    """Correlate one trusted investigation without network, file, or MCP access.

    Pydantic validation establishes structure only; the future application must
    control evidence acquisition and prevent an LLM from authoring authority.
    """
    validated = CorrelationInput.model_validate(source)
    detection = validated.detection
    global_limitations = list(detection.limitations)
    if validated.parser is not None:
        global_limitations.extend(validated.parser.limitations)
        if not validated.parser.complete:
            global_limitations.append("Parser input was incomplete.")
    if not detection.complete:
        global_limitations.append("Detection input was incomplete; omitted evidence is not nonexistent.")
    global_complete = detection.complete and (validated.parser.complete if validated.parser else True)

    by_ip: dict[str, list[DetectionFinding]] = defaultdict(list)
    invalid_finding_limitations: dict[str, list[str]] = defaultdict(list)
    for finding in detection.findings:
        try:
            by_ip[_canonical_ip(finding.source_ip)].append(finding)
        except ValueError:
            invalid_finding_limitations["unknown"].append("An invalid finding source IP was excluded.")
            global_complete = False

    assessments: list[CorrelatedIPAssessment] = []
    for source_ip in sorted(by_ip):
        limitations = list(invalid_finding_limitations.get(source_ip, []))
        try:
            findings, conflicting_count, duplicate_limitations = _deduplicate_findings(
                by_ip[source_ip], detection.configuration, source_ip
            )
        except ValueError as error:
            findings = []
            conflicting_count = len(by_ip[source_ip])
            duplicate_limitations = ["Inconsistent local findings were excluded from this assessment."]
            limitations.append(str(error))
        limitations.extend(duplicate_limitations)
        if conflicting_count:
            global_complete = False
        all_event_ids = sorted({identifier for finding in findings for identifier in finding.supporting_event_ids})
        evidence_truncated = len(all_event_ids) > MAX_EVIDENCE_IDS_PER_ASSESSMENT
        if evidence_truncated:
            limitations.append("Supporting event identifiers were truncated at the correlation limit.")
        matched_records = []
        for record in validated.intelligence_results:
            try:
                if record.canonical_ip is not None and _canonical_ip(record.canonical_ip) == source_ip:
                    matched_records.append(record)
            except ValueError:
                continue
        provider_results: list[ProviderResult] = []
        conflicting_provider_count = 0
        intelligence_limitations: list[str] = []
        applicable = _is_public_ip(source_ip)
        coverage: CoverageStatus | None = None
        if not applicable:
            if validated.intelligence_requested:
                intelligence_limitations.append("External intelligence is not applicable to this nonpublic IP.")
        elif not validated.intelligence_requested:
            intelligence_limitations.append("External intelligence was not requested for this IP.")
        elif matched_records:
            provider_results, conflicting_provider_count, intelligence_limitations = _record_provider_results(
                matched_records, source_ip
            )
            coverage = _coverage_for_results(provider_results)
        else:
            coverage = CoverageStatus.UNAVAILABLE
            intelligence_limitations.append("Requested intelligence was unavailable for this IP.")
        limitations.extend(intelligence_limitations)
        local_complete = detection.complete and not detection.conflicts_detected and conflicting_count == 0
        if validated.parser is not None:
            local_complete = local_complete and validated.parser.complete
        assessment_complete = local_complete and conflicting_provider_count == 0
        assessments.append(
            CorrelatedIPAssessment(
                source_ip=source_ip,
                findings=findings,
                supporting_event_ids=all_event_ids[:MAX_EVIDENCE_IDS_PER_ASSESSMENT],
                evidence_truncated=evidence_truncated,
                conflicting_finding_count=conflicting_count,
                intelligence_requested=validated.intelligence_requested,
                intelligence_applicable=applicable,
                intelligence_coverage=coverage,
                provider_results=provider_results,
                conflicting_provider_count=conflicting_provider_count,
                local_complete=local_complete,
                complete=assessment_complete,
                limitations=_unique_limitations(limitations),
            )
        )

    if detection.conflicts_detected:
        global_limitations.append(
            f"Detection excluded {detection.conflicting_event_excluded_count} event(s) from "
            "conflicting identifiers."
        )
    if any(assessment.conflicting_provider_count for assessment in assessments):
        global_complete = False
    assessments.sort(key=lambda item: item.source_ip)
    return CorrelationResult(
        investigation_id=validated.investigation_id,
        configuration=detection.configuration,
        parser=validated.parser,
        assessments=assessments,
        source_complete=validated.parser.complete if validated.parser else detection.source_complete,
        detection_complete=detection.complete,
        conflicts_detected=detection.conflicts_detected,
        conflicting_event_identifier_count=detection.conflicting_event_identifier_count,
        conflicting_event_excluded_count=detection.conflicting_event_excluded_count,
        complete=global_complete,
        limitations=_unique_limitations(global_limitations),
    )
