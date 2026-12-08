"""Validated bounded models for agent actions, usage, and final results."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from client.models import BudgetSnapshot


class AuthorizedScope(BaseModel):
    """Application-controlled investigation scope supplied outside the model."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    fixture_name: str | None = Field(default=None, min_length=1, max_length=64)
    standalone_public_ip: str | None = Field(default=None, min_length=1, max_length=128)
    threshold: int = Field(default=3, ge=2, le=100)
    window_minutes: int = Field(default=15, ge=1, le=120)

    @field_validator("fixture_name")
    @classmethod
    def reject_fixture_path(cls, value: str | None) -> str | None:
        """Keep fixture scope logical rather than filesystem-based."""
        if value is not None and any(token in value for token in ("/", "\\", ":", "..")):
            raise ValueError("fixture scope must be a logical name")
        return value


class ModelToolCall(BaseModel):
    """Parsed native function call with invalid JSON represented safely."""

    model_config = ConfigDict(extra="forbid")

    call_id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=64)
    arguments: dict[str, Any] | None = None
    invalid_arguments: bool = False


class ModelResponse(BaseModel):
    """Bounded provider response stripped of raw SDK objects and reasoning."""

    model_config = ConfigDict(extra="forbid")

    content: str | None = Field(default=None, max_length=12000)
    tool_calls: list[ModelToolCall] = Field(default_factory=list, max_length=8)
    model: str = Field(min_length=1, max_length=64)
    prompt_tokens: int | None = Field(default=None, ge=0)
    completion_tokens: int | None = Field(default=None, ge=0)
    total_tokens: int | None = Field(default=None, ge=0)


class ToolTrace(BaseModel):
    """Compact execution trace without raw arguments or evidence content."""

    model_config = ConfigDict(extra="forbid")

    action: str = Field(min_length=1, max_length=64)
    status: Literal["executed", "rejected", "failed"]
    error_category: str | None = Field(default=None, max_length=64)
    budget_used: int | None = Field(default=None, ge=0)
    response_truncated: bool = False


class UsageSummary(BaseModel):
    """Estimated and provider-reported model usage."""

    model_config = ConfigDict(extra="forbid")

    request_count: int = Field(ge=0)
    estimated_input_tokens: int = Field(ge=0)
    estimated_reserved_tokens: int = Field(ge=0)
    reported_prompt_tokens: int = Field(ge=0)
    reported_completion_tokens: int = Field(ge=0)
    reported_total_tokens: int = Field(ge=0)
    rolling_budget_target: int = Field(ge=1)


class AgentResult(BaseModel):
    """Final result separating authoritative deterministic facts from narrative."""

    model_config = ConfigDict(extra="forbid")

    investigation_id: str | None = None
    execution_mode: Literal[
        "deterministic",
        "model_driven",
        "model_driven_with_deterministic_completion",
        "deterministic_fallback",
        "clarification_needed",
        "unsupported_request",
    ]
    selected_skills: list[str] = Field(default_factory=list, max_length=3)
    model: str | None = Field(default=None, max_length=64)
    scope: dict[str, Any] = Field(default_factory=dict)
    tool_trace: list[ToolTrace] = Field(default_factory=list, max_length=8)
    mcp_budget: BudgetSnapshot | None = None
    usage: UsageSummary
    authoritative_report: dict[str, Any] | None = None
    authoritative_severity: dict[str, Any] | None = None
    local_confidence: dict[str, Any] | None = None
    intelligence_coverage: str | None = None
    intelligence_providers: list[dict[str, Any]] = Field(default_factory=list, max_length=2)
    evidence_references: list[str] = Field(default_factory=list, max_length=100)
    complete: bool = False
    limitations: list[str] = Field(default_factory=list, max_length=20)
    ai_assisted_explanation: str | None = Field(default=None, max_length=2000)
    fallback_reason: str | None = Field(default=None, max_length=200)
    errors: list[str] = Field(default_factory=list, max_length=10)
