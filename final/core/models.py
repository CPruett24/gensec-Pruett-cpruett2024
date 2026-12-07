"""Validated data models shared by the deterministic log parser."""

from datetime import datetime, timezone
from enum import StrEnum
from typing import Annotated

from pydantic import BaseModel, Field, IPvAnyAddress, field_validator


MAX_DIAGNOSTIC_LENGTH = 200
MAX_LIMITATION_LENGTH = 200


class AuthenticationOutcome(StrEnum):
    """Authentication result represented in a supported SSH message."""

    SUCCESS = "success"
    FAILURE = "failure"


class AuthenticationMethod(StrEnum):
    """Authentication methods supported by this milestone."""

    PASSWORD = "password"
    PUBLICKEY = "publickey"


class AuthenticationEvent(BaseModel):
    """One validated SSH authentication event without unrestricted log text."""

    event_id: Annotated[str, Field(min_length=1, max_length=80)]
    source_line_number: Annotated[int, Field(ge=1)]
    timestamp: datetime
    source_ip: IPvAnyAddress
    username: Annotated[str, Field(min_length=1, max_length=64)]
    outcome: AuthenticationOutcome
    authentication_method: AuthenticationMethod
    source_port: Annotated[int | None, Field(default=None, ge=1, le=65535)]

    @field_validator("timestamp")
    @classmethod
    def normalize_timestamp(cls, value: datetime) -> datetime:
        """Require a timezone and normalize model-created values to UTC."""
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Authentication timestamps must include a timezone.")
        return value.astimezone(timezone.utc)


class ParsingDiagnostic(BaseModel):
    """Bounded metadata about one rejected input line."""

    line_number: Annotated[int | None, Field(default=None, ge=1)]
    code: Annotated[str, Field(min_length=1, max_length=64)]
    message: Annotated[str, Field(min_length=1, max_length=MAX_DIAGNOSTIC_LENGTH)]


class ParsingResult(BaseModel):
    """Bounded parser output and accounting for accepted and rejected input."""

    events: list[AuthenticationEvent] = Field(default_factory=list)
    total_lines_processed: Annotated[int, Field(ge=0)] = 0
    parsed_event_count: Annotated[int, Field(ge=0)] = 0
    malformed_line_count: Annotated[int, Field(ge=0)] = 0
    unsupported_line_count: Annotated[int, Field(ge=0)] = 0
    diagnostics: list[ParsingDiagnostic] = Field(default_factory=list)
    limitations: list[Annotated[str, Field(max_length=MAX_LIMITATION_LENGTH)]] = Field(
        default_factory=list
    )
    input_bytes: Annotated[int, Field(ge=0)] = 0
    complete: bool = True

    @field_validator("parsed_event_count")
    @classmethod
    def count_matches_events(cls, value: int, info):
        """Ensure the summary count cannot contradict the structured events."""
        events = info.data.get("events", [])
        if value != len(events):
            raise ValueError("parsed_event_count must equal the number of events.")
        return value

    @field_validator("diagnostics")
    @classmethod
    def diagnostics_are_bounded(cls, value: list[ParsingDiagnostic]) -> list[ParsingDiagnostic]:
        """Prevent unbounded diagnostic output even for hostile input."""
        if len(value) > 100:
            raise ValueError("At most 100 diagnostics may be returned.")
        return value


class FindingType(StrEnum):
    """Deterministic temporal finding categories."""

    REPEATED_FAILURES = "repeated_failures"
    SUCCESS_AFTER_FAILURE_BURST = "success_after_failure_burst"
    MULTIPLE_TARGETED_ACCOUNTS = "multiple_targeted_accounts"


class DetectionConfig(BaseModel):
    """Validated configuration for temporal authentication detection."""

    failure_threshold: Annotated[int, Field(ge=2, le=100)] = 3
    window_minutes: Annotated[int, Field(ge=1, le=120)] = 15


class DetectionFinding(BaseModel):
    """One bounded, provenance-preserving temporal detection finding."""

    finding_type: FindingType
    source_ip: IPvAnyAddress
    window_start: datetime
    window_end: datetime
    failure_count: Annotated[int, Field(ge=0)]
    usernames: list[Annotated[str, Field(min_length=1, max_length=64)]] = Field(
        default_factory=list, max_length=50
    )
    successful_event_id: Annotated[str | None, Field(default=None, max_length=80)]
    successful_username_matches_target: bool | None = None
    supporting_event_ids: list[Annotated[str, Field(min_length=1, max_length=80)]] = Field(
        default_factory=list, max_length=100
    )
    configuration: DetectionConfig
    limitations: list[Annotated[str, Field(min_length=1, max_length=200)]] = Field(
        default_factory=list, max_length=10
    )

    @field_validator("window_start", "window_end")
    @classmethod
    def normalize_window_timestamp(cls, value: datetime) -> datetime:
        """Require timezone-aware finding windows and store them in UTC."""
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Finding windows must include a timezone.")
        return value.astimezone(timezone.utc)


class DetectionResult(BaseModel):
    """Bounded findings plus source-completeness and interpretation limits."""

    findings: list[DetectionFinding] = Field(default_factory=list, max_length=100)
    configuration: DetectionConfig
    source_event_count: Annotated[int, Field(ge=0)]
    unique_event_count: Annotated[int, Field(ge=0)]
    conflicts_detected: bool = False
    conflicting_event_identifier_count: Annotated[int, Field(ge=0)] = 0
    conflicting_event_excluded_count: Annotated[int, Field(ge=0)] = 0
    source_complete: bool = True
    complete: bool = True
    limitations: list[Annotated[str, Field(min_length=1, max_length=240)]] = Field(
        default_factory=list, max_length=20
    )
