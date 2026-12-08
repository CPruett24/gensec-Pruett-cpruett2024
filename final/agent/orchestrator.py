"""Bounded model-driven SentinelAI investigation orchestration."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import json
from typing import Any, Callable

from client.execution import ControlledInvestigationClient, ExecutionError
from client.mcp_client import MCPClient
from client.models import ClientToolResult, InvestigationHandle
from agent.budget import RollingTokenBudget, TokenBudgetError, estimate_request_tokens
from agent.config import AgentConfig
from agent.groq_client import GroqClient, GroqProviderError
from agent.models import (
    AgentResult,
    AuthorizedScope,
    ModelResponse,
    ModelToolCall,
    ToolTrace,
    UsageSummary,
)
from agent.prompts import (
    SAFE_MODEL_TOOLS,
    compact_skill_instructions,
    metadata_prompt,
    system_prompt,
    user_message,
)
from skills.loader import SkillLoadError, discover_skills, load_skills


MODEL_ACTIONS = {
    "select_investigation_skills",
    "list_fixture_logs",
    "get_log_evidence",
    "enrich_public_ip",
    "correlate_auth_evidence",
    "calculate_severity",
    "build_report",
}
_MCP_ACTIONS = MODEL_ACTIONS - {"select_investigation_skills"}


class OrchestrationError(ValueError):
    """Sanitized orchestration validation failure."""


@dataclass
class _RunStats:
    """Bounded per-run usage and result state."""

    request_count: int = 0
    estimated_input_tokens: int = 0
    estimated_reserved_tokens: int = 0
    reported_prompt_tokens: int = 0
    reported_completion_tokens: int = 0
    reported_total_tokens: int = 0
    traces: list[ToolTrace] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    narrative: str | None = None
    model_name: str | None = None
    had_model_response: bool = False
    model_requested_report: bool = False

    def usage(self, rolling_target: int) -> UsageSummary:
        """Build bounded usage output."""
        return UsageSummary(
            request_count=self.request_count,
            estimated_input_tokens=self.estimated_input_tokens,
            estimated_reserved_tokens=self.estimated_reserved_tokens,
            reported_prompt_tokens=self.reported_prompt_tokens,
            reported_completion_tokens=self.reported_completion_tokens,
            reported_total_tokens=self.reported_total_tokens,
            rolling_budget_target=rolling_target,
        )


class AgentOrchestrator:
    """Model planner constrained by approved skills, client handles, and budgets."""

    def __init__(
        self,
        *,
        config: AgentConfig | None = None,
        groq_client: GroqClient | None = None,
        token_budget: RollingTokenBudget | None = None,
        mcp_client_factory: Callable[[], MCPClient] | None = None,
    ) -> None:
        self.config = config or AgentConfig.from_environment()
        self.groq = groq_client or GroqClient(self.config)
        self._owns_groq = groq_client is None
        self.token_budget = token_budget or RollingTokenBudget(
            max_tokens=self.config.rolling_token_target,
            window_seconds=self.config.rolling_window_seconds,
        )
        self._mcp_client_factory = mcp_client_factory

    async def close(self) -> None:
        """Close an internally owned Groq transport."""
        if self._owns_groq:
            await self.groq.aclose()

    async def run(
        self,
        request: str,
        scope: AuthorizedScope | dict[str, Any],
        *,
        allow_intelligence: bool = False,
    ) -> AgentResult:
        """Run one bounded investigation or a truthful clarification/fallback."""
        try:
            bounded_request = self._validate_request(request)
            authorized_scope = scope if isinstance(scope, AuthorizedScope) else AuthorizedScope.model_validate(scope)
            self._validate_scope(authorized_scope)
        except (ValueError, TypeError):
            return self._clarification_result("An authorized fixture or standalone public IP is required.")

        stats = _RunStats()
        selected_skills: list[str] = []
        report_result: ClientToolResult | None = None
        severity_result: ClientToolResult | None = None
        handle: InvestigationHandle | None = None
        fallback_reason: str | None = None
        try:
            controlled_client = ControlledInvestigationClient(
                mcp_client=self._mcp_client_factory() if self._mcp_client_factory else None,
                close_mcp_client=True,
            )
            async with controlled_client as client:
                try:
                    if authorized_scope.fixture_name:
                        handle = await client.start_fixture_investigation(
                            authorized_scope.fixture_name,
                            threshold=authorized_scope.threshold,
                            window_minutes=authorized_scope.window_minutes,
                        )
                    else:
                        handle = client.start_public_ip_investigation(authorized_scope.standalone_public_ip or "")
                except (ExecutionError, ValueError):
                    return self._fallback_result(
                        scope=authorized_scope,
                        stats=stats,
                        reason="authorized scope could not be acquired",
                    )

                try:
                    selected_skills, report_result, severity_result = await self._model_loop(
                        client,
                        handle,
                        bounded_request,
                        authorized_scope,
                        stats,
                        allow_intelligence,
                    )
                except (GroqProviderError, TokenBudgetError) as error:
                        fallback_reason = error.category if isinstance(error, GroqProviderError) else str(error)
                except (ExecutionError, SkillLoadError, OrchestrationError) as error:
                    fallback_reason = str(error)

                if report_result is None or not report_result.ok:
                    deterministic = await self._complete_report(client, handle, stats)
                    if deterministic is not None:
                        report_result = deterministic
                return self._build_result(
                    client=client,
                    handle=handle,
                    scope=authorized_scope,
                    selected_skills=selected_skills,
                    report_result=report_result,
                    severity_result=severity_result,
                    stats=stats,
                    fallback_reason=fallback_reason,
                )
        except asyncio.CancelledError:
            raise
        finally:
            await self.close()

    async def _model_loop(
        self,
        client: ControlledInvestigationClient,
        handle: InvestigationHandle,
        request: str,
        scope: AuthorizedScope,
        stats: _RunStats,
        allow_intelligence: bool,
    ) -> tuple[list[str], ClientToolResult | None, ClientToolResult | None]:
        """Make at most four native function-calling decisions."""
        metadata = discover_skills()
        selected: list[str] = []
        instructions: tuple[str, ...] = ()
        messages: list[dict[str, Any]] = [
            {
                "role": "system",
                "content": system_prompt(
                    metadata_text=metadata_prompt(metadata),
                    skill_instructions=instructions,
                    fixture_name=scope.fixture_name,
                    standalone_public_ip=scope.standalone_public_ip,
                ),
            },
            {"role": "user", "content": user_message(request)},
        ]
        report_result: ClientToolResult | None = None
        severity_result: ClientToolResult | None = None
        if not self.groq.available:
            raise GroqProviderError("missing_credentials")

        for _ in range(self.config.max_request_attempts):
            messages = _bounded_messages(messages)
            input_tokens, reserved_tokens = estimate_request_tokens(
                messages, list(SAFE_MODEL_TOOLS), self.config.max_completion_tokens
            )
            try:
                reservation = self.token_budget.reserve(reserved_tokens)
            except TokenBudgetError:
                raise
            stats.request_count += 1
            stats.estimated_input_tokens += input_tokens
            stats.estimated_reserved_tokens += reserved_tokens
            try:
                response = await self.groq.complete(
                    messages=messages,
                    tools=list(SAFE_MODEL_TOOLS),
                )
            except GroqProviderError:
                self.token_budget.reconcile(reservation, None)
                raise
            self.token_budget.reconcile(reservation, response.total_tokens)
            stats.had_model_response = True
            stats.model_name = response.model
            stats.reported_prompt_tokens += response.prompt_tokens or 0
            stats.reported_completion_tokens += response.completion_tokens or 0
            stats.reported_total_tokens += response.total_tokens or 0
            if response.content:
                stats.narrative = response.content[:2000]
            if not response.tool_calls:
                break
            messages.append(_assistant_message(response))
            for call in response.tool_calls:
                previous_instructions = instructions
                observation, selected, instructions, report_result, severity_result = await self._dispatch(
                    client,
                    handle,
                    call,
                    selected,
                    instructions,
                    report_result,
                    severity_result,
                    stats,
                    allow_intelligence,
                )
                if instructions != previous_instructions:
                    messages[0] = {
                        "role": "system",
                        "content": system_prompt(
                            metadata_text=metadata_prompt(metadata),
                            skill_instructions=instructions,
                            fixture_name=scope.fixture_name,
                            standalone_public_ip=scope.standalone_public_ip,
                        ),
                    }
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": call.call_id,
                        "content": json.dumps(observation, ensure_ascii=True, separators=(",", ":")),
                    }
                )
                if report_result is not None:
                    return selected, report_result, severity_result
        return selected, report_result, severity_result

    async def _dispatch(
        self,
        client: ControlledInvestigationClient,
        handle: InvestigationHandle,
        call: ModelToolCall,
        selected: list[str],
        instructions: tuple[str, ...],
        report_result: ClientToolResult | None,
        severity_result: ClientToolResult | None,
        stats: _RunStats,
        allow_intelligence: bool,
    ) -> tuple[dict[str, Any], list[str], tuple[str, ...], ClientToolResult | None, ClientToolResult | None]:
        """Validate one model action before any controlled execution."""
        if call.invalid_arguments or call.arguments is None or call.name not in MODEL_ACTIONS:
            return self._reject_action(call, "invalid_or_unknown_action", stats), selected, instructions, report_result, severity_result
        arguments = call.arguments
        if call.name == "select_investigation_skills":
            if set(arguments) != {"skill_ids"} or not isinstance(arguments["skill_ids"], list):
                return self._reject_action(call, "invalid_skill_selection", stats), selected, instructions, report_result, severity_result
            try:
                loaded = load_skills(arguments["skill_ids"])
            except (SkillLoadError, TypeError):
                return self._reject_action(call, "invalid_skill_selection", stats), selected, instructions, report_result, severity_result
            selected = [skill.metadata.name for skill in loaded]
            instructions = compact_skill_instructions(loaded)
            return {
                "ok": True,
                "selected_skills": selected,
                "instruction_bytes": sum(len(item.encode("utf-8")) for item in instructions),
            }, selected, instructions, report_result, severity_result

        if call.name not in _MCP_ACTIONS:
            return self._reject_action(call, "unsupported_action", stats), selected, instructions, report_result, severity_result
        if call.name == "enrich_public_ip" and not allow_intelligence:
            return self._reject_action(
                call, "external_intelligence_not_authorized", stats
            ), selected, instructions, report_result, severity_result
        if client.budget(handle).invocation_attempts >= 7 and call.name != "build_report":
            return self._reject_action(call, "reserved_report_budget", stats), selected, instructions, report_result, severity_result
        result: ClientToolResult
        if call.name == "list_fixture_logs":
            if arguments:
                return self._reject_action(call, "unexpected_arguments", stats), selected, instructions, report_result, severity_result
            result = await client.list_fixture_logs(handle)
        elif call.name == "get_log_evidence":
            if set(arguments) != {"event_ids"}:
                return self._reject_action(call, "unexpected_arguments", stats), selected, instructions, report_result, severity_result
            result = await client.get_log_evidence(handle, arguments["event_ids"])
        elif call.name == "enrich_public_ip":
            if set(arguments) != {"ip_address"} or not isinstance(arguments["ip_address"], str):
                return self._reject_action(call, "invalid_ip_request", stats), selected, instructions, report_result, severity_result
            result = await client.enrich_public_ip(handle, arguments["ip_address"])
        elif call.name == "correlate_auth_evidence":
            if arguments:
                return self._reject_action(call, "unexpected_arguments", stats), selected, instructions, report_result, severity_result
            result = await client.correlate_auth_evidence(handle)
        elif call.name == "calculate_severity":
            if set(arguments) != {"source_ip"} or not isinstance(arguments["source_ip"], str):
                return self._reject_action(call, "invalid_severity_request", stats), selected, instructions, report_result, severity_result
            result = await client.calculate_severity(handle, arguments["source_ip"])
            severity_result = result
        else:
            if arguments:
                return self._reject_action(call, "unexpected_arguments", stats), selected, instructions, report_result, severity_result
            result = await client.build_report(handle)
            report_result = result
            stats.model_requested_report = True
        status = "executed" if result.ok else "failed"
        stats.traces.append(
            ToolTrace(
                action=call.name,
                status=status,
                error_category=result.error_category,
                budget_used=result.budget_used,
                response_truncated=result.response_truncated,
            )
        )
        return _compact_observation(call.name, result), selected, instructions, report_result, severity_result

    async def _complete_report(
        self, client: ControlledInvestigationClient, handle: InvestigationHandle, stats: _RunStats
    ) -> ClientToolResult | None:
        """Obtain one deterministic report without resetting MCP budgets."""
        if client.budget(handle).invocation_attempts >= 8:
            stats.errors.append("mcp_budget_exhausted_before_deterministic_report")
            return None
        result = await client.build_report(handle)
        stats.traces.append(
            ToolTrace(
                action="build_report",
                status="executed" if result.ok else "failed",
                error_category=result.error_category,
                budget_used=result.budget_used,
                response_truncated=result.response_truncated,
            )
        )
        return result

    def _build_result(
        self,
        *,
        client: ControlledInvestigationClient,
        handle: InvestigationHandle,
        scope: AuthorizedScope,
        selected_skills: list[str],
        report_result: ClientToolResult | None,
        severity_result: ClientToolResult | None,
        stats: _RunStats,
        fallback_reason: str | None,
    ) -> AgentResult:
        """Render deterministic critical fields and label model narrative."""
        report_data = report_result.structured_content if report_result and report_result.ok else None
        result_data = report_data.get("result") if isinstance(report_data, dict) else None
        assessment = result_data.get("assessments", [])[0] if isinstance(result_data, dict) and result_data.get("assessments") else {}
        severity_data = assessment.get("severity") if isinstance(assessment, dict) else None
        confidence_data = assessment.get("confidence") if isinstance(assessment, dict) else None
        coverage = assessment.get("intelligence_coverage") if isinstance(assessment, dict) else None
        evidence = assessment.get("supporting_event_ids", []) if isinstance(assessment, dict) else []
        complete = bool(result_data.get("complete")) if isinstance(result_data, dict) else False
        if report_result and report_result.response_truncated:
            complete = False
        if fallback_reason:
            mode = "deterministic_fallback"
        elif stats.had_model_response and stats.model_requested_report:
            mode = "model_driven"
        elif stats.had_model_response:
            mode = "model_driven_with_deterministic_completion"
        else:
            mode = "deterministic_fallback"
        limitations = []
        if isinstance(result_data, dict) and isinstance(result_data.get("limitations"), list):
            limitations.extend(item for item in result_data["limitations"][:20] if isinstance(item, str))
        if report_result and report_result.response_truncated:
            limitations.append("Deterministic report presentation was truncated; underlying state was not replaced.")
        if fallback_reason:
            limitations.append("Groq planning was unavailable or exhausted; deterministic completion was used.")
        actual_trace = [_trace_from_client_result(item) for item in client.execution_trace(handle)]
        rejected_trace = [item for item in stats.traces if item.status == "rejected"]
        return AgentResult(
            investigation_id=handle.investigation_id,
            execution_mode=mode,
            selected_skills=selected_skills,
            model=stats.model_name,
            scope=scope.model_dump(mode="json"),
            tool_trace=(actual_trace + rejected_trace)[:8],
            mcp_budget=client.budget(handle),
            usage=stats.usage(self.config.rolling_token_target),
            authoritative_report=report_data,
            authoritative_severity=severity_data,
            local_confidence=confidence_data,
            intelligence_coverage=coverage if isinstance(coverage, str) else None,
            evidence_references=[item for item in evidence if isinstance(item, str)][:100],
            complete=complete,
            limitations=list(dict.fromkeys(limitations))[:20],
            ai_assisted_explanation=stats.narrative if stats.had_model_response else None,
            fallback_reason=fallback_reason,
            errors=stats.errors[:10],
        )

    def _fallback_result(self, *, scope: AuthorizedScope, stats: _RunStats, reason: str) -> AgentResult:
        """Return truthful fallback status when scope acquisition itself fails."""
        stats.errors.append(reason)
        return AgentResult(
            execution_mode="deterministic_fallback",
            selected_skills=[],
            scope=scope.model_dump(mode="json"),
            usage=stats.usage(self.config.rolling_token_target),
            complete=False,
            fallback_reason=reason,
            limitations=["No authoritative investigation scope was acquired."],
            errors=stats.errors[:10],
        )

    @staticmethod
    def _clarification_result(reason: str) -> AgentResult:
        """Return a bounded no-call clarification result."""
        return AgentResult(
            execution_mode="clarification_needed",
            usage=UsageSummary(
                request_count=0,
                estimated_input_tokens=0,
                estimated_reserved_tokens=0,
                reported_prompt_tokens=0,
                reported_completion_tokens=0,
                reported_total_tokens=0,
                rolling_budget_target=6000,
            ),
            complete=False,
            limitations=[reason],
        )

    @staticmethod
    def _validate_request(request: str) -> str:
        """Bound user request text without interpreting it as policy."""
        if not isinstance(request, str) or not request.strip() or len(request) > 2000:
            raise OrchestrationError("invalid investigation request")
        return request

    @staticmethod
    def _validate_scope(scope: AuthorizedScope) -> None:
        """Require exactly one application-authorized investigation scope."""
        if bool(scope.fixture_name) == bool(scope.standalone_public_ip):
            raise OrchestrationError("exactly one investigation scope is required")

    @staticmethod
    def _reject_action(call: ModelToolCall, category: str, stats: _RunStats) -> dict[str, Any]:
        """Return a compact rejection observation without echoing arguments."""
        stats.traces.append(ToolTrace(action=call.name, status="rejected", error_category=category))
        return {"ok": False, "action": call.name, "error_category": category}


def _trace_from_client_result(result: ClientToolResult) -> ToolTrace:
    """Convert an actual controlled-client result into a bounded trace item."""
    return ToolTrace(
        action=result.tool_name,
        status="executed" if result.ok else "failed",
        error_category=result.error_category,
        budget_used=result.budget_used,
        response_truncated=result.response_truncated,
    )


def _assistant_message(response: ModelResponse) -> dict[str, Any]:
    """Convert a bounded parsed response into the next provider message."""
    return {
        "role": "assistant",
        "content": response.content or "",
        "tool_calls": [
            {
                "id": call.call_id,
                "type": "function",
                "function": {
                    "name": call.name,
                    "arguments": json.dumps(call.arguments or {}, ensure_ascii=True, separators=(",", ":")),
                },
            }
            for call in response.tool_calls
        ],
    }


def _compact_observation(tool_name: str, result: ClientToolResult) -> dict[str, Any]:
    """Keep model context bounded while preserving critical status and limitations."""
    if not result.ok:
        return {
            "ok": False,
            "tool": tool_name,
            "error_category": result.error_category or "tool_failure",
            "budget_used": result.budget_used,
        }
    data = result.structured_content or {}
    compact = {"ok": True, "tool": tool_name, "response_truncated": result.response_truncated}
    if tool_name == "get_log_evidence":
        compact["fixture"] = data.get("fixture")
        compact["events"] = [
            {
                key: event.get(key)
                for key in ("event_id", "timestamp", "source_ip", "username", "outcome")
                if key in event
            }
            for event in data.get("events", [])[:10]
            if isinstance(event, dict)
        ]
        compact["ambiguous_event_ids"] = data.get("ambiguous_event_ids", [])[:10]
    elif "result" in data and isinstance(data["result"], dict):
        result_data = data["result"]
        compact["result"] = {
            key: result_data[key]
            for key in (
                "investigation_id",
                "source_ip",
                "complete",
                "source_complete",
                "detection_complete",
                "conflicts_detected",
                "assessments",
                "severity",
                "confidence",
                "intelligence_coverage",
                "limitations",
            )
            if key in result_data
        }
    else:
        for key in ("fixtures", "coverage", "canonical_ip", "providers", "complete", "limitations"):
            if key in data:
                compact[key] = data[key]
    if result.limitations:
        compact["limitations"] = result.limitations[:5]
    encoded = json.dumps(compact, ensure_ascii=True, separators=(",", ":"))
    if len(encoded.encode("utf-8")) > 6000:
        return {
            "ok": True,
            "tool": tool_name,
            "response_truncated": result.response_truncated,
            "complete": result.complete,
            "limitations": result.limitations[:5],
            "observation_detail_omitted": True,
        }
    return compact


def _bounded_messages(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Bound history while preserving system policy, user scope, and recent actions."""
    if len(messages) <= 10:
        return messages
    return [messages[0], messages[1], *messages[-8:]]
