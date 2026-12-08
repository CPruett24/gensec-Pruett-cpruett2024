"""Bounded models for client results and application-owned evidence state."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from core.correlation import ParserMetadata
from core.models import DetectionConfig, DetectionResult
from intelligence.models import IntelligenceLookup


class ClientToolResult(BaseModel):
    """Sanitized structured result from one approved MCP invocation."""

    model_config = ConfigDict(extra="forbid")

    server_id: str = Field(min_length=1, max_length=64)
    tool_name: str = Field(min_length=1, max_length=64)
    ok: bool
    structured_content: dict[str, Any] | None = None
    error_category: str | None = Field(default=None, max_length=64)
    error_message: str | None = Field(default=None, max_length=200)
    response_truncated: bool = False
    complete: bool | None = None
    limitations: list[str] = Field(default_factory=list, max_length=10)
    budget_used: int | None = Field(default=None, ge=0)


class BudgetSnapshot(BaseModel):
    """Current bounded invocation and enrichment usage for one investigation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    invocation_attempts: int = Field(ge=0)
    max_invocation_attempts: int = Field(ge=1)
    enrichment_targets: int = Field(ge=0)
    max_enrichment_targets: int = Field(ge=1)
    enrichment_invocations: int = Field(ge=0)
    max_enrichment_invocations_per_ip: int = Field(ge=1)


class InvestigationHandle(BaseModel):
    """Opaque application-created identifier for one in-memory investigation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    investigation_id: str = Field(min_length=1, max_length=64)
    fixture_name: str | None = Field(default=None, max_length=64)
    source_ip: str | None = Field(default=None, max_length=128)
    detection_configuration: DetectionConfig


class AuthoritativeEvidence(BaseModel):
    """Validated underlying evidence retained inside one application scope.

    This model contains normalized parser/detection/provider structures, not
    raw authentication lines or raw provider responses. Callers receive deep
    copies through the evidence store; the object is never accepted from an
    LLM-facing interface.
    """

    model_config = ConfigDict(extra="forbid")

    investigation_id: str = Field(min_length=1, max_length=64)
    fixture_name: str | None = Field(default=None, max_length=64)
    source_ip: str | None = Field(default=None, max_length=128)
    detection: DetectionResult
    parser: ParserMetadata | None = None
    intelligence_requested: bool = False
    intelligence_results: list[IntelligenceLookup] = Field(default_factory=list, max_length=100)
