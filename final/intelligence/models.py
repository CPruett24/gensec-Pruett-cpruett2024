"""Bounded Pydantic models for normalized threat intelligence."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum
from typing import Annotated

from pydantic import BaseModel, Field, field_validator


MAX_LIMITATION_LENGTH = 240


class Provider(StrEnum):
    """Supported external intelligence providers."""

    ABUSEIPDB = "abuseipdb"
    OTX = "otx"


class LookupStatus(StrEnum):
    """Small, provider-neutral status vocabulary."""

    SUCCESS = "success"
    MISSING_CREDENTIALS = "missing_credentials"
    INVALID_IP = "invalid_ip"
    AUTHENTICATION_FAILURE = "authentication_failure"
    RATE_LIMITED = "rate_limited"
    TIMEOUT = "timeout"
    NETWORK_FAILURE = "network_failure"
    PROVIDER_FAILURE = "provider_failure"
    MALFORMED_RESPONSE = "malformed_response"
    RESPONSE_TOO_LARGE = "response_too_large"
    UNAVAILABLE = "unavailable"


class CoverageStatus(StrEnum):
    """Aggregate status for the two-provider lookup."""

    COMPLETE = "complete"
    PARTIAL = "partial"
    UNAVAILABLE = "unavailable"


class ProviderResult(BaseModel):
    """Normalized result from one provider without raw response content."""

    provider: Provider
    ip_address: Annotated[str | None, Field(default=None, max_length=128)]
    status: LookupStatus
    abuse_confidence_score: Annotated[int | None, Field(default=None, ge=0, le=100)] = None
    total_reports: Annotated[int | None, Field(default=None, ge=0)] = None
    pulse_count: Annotated[int | None, Field(default=None, ge=0)] = None
    last_reported_at: datetime | None = None
    lookup_timestamp: datetime | None = None
    limitation: Annotated[str | None, Field(default=None, max_length=MAX_LIMITATION_LENGTH)] = None

    @field_validator("lookup_timestamp", "last_reported_at")
    @classmethod
    def normalize_timestamp(cls, value: datetime | None) -> datetime | None:
        """Normalize valid provider timestamps to UTC."""
        if value is None:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("provider timestamps must include a timezone")
        return value.astimezone(timezone.utc)


class IntelligenceLookup(BaseModel):
    """Compact two-provider result with explicit coverage semantics."""

    requested_ip: Annotated[str, Field(min_length=1, max_length=128)]
    canonical_ip: Annotated[str | None, Field(default=None, max_length=128)]
    coverage: CoverageStatus
    providers: list[ProviderResult] = Field(min_length=2, max_length=2)
    limitations: list[Annotated[str, Field(min_length=1, max_length=MAX_LIMITATION_LENGTH)]] = Field(
        default_factory=list, max_length=10
    )
