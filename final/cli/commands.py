"""Application workflows built on SentinelAI's existing controlled interfaces."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
import os
from typing import Any

from agent.budget import RollingTokenBudget
from agent.config import AgentConfig
from agent.groq_client import GroqClient, Requester
from agent.models import AgentResult, AuthorizedScope, ToolTrace, UsageSummary
from agent.orchestrator import AgentOrchestrator
from client.execution import ControlledInvestigationClient, ExecutionError
from client.mcp_client import MCPClient, MCPClientError
from client.models import ClientToolResult, InvestigationHandle
from intelligence.validation import InvalidPublicIP, validate_public_ip
from skills.loader import SkillMetadata, discover_skills


class CLIError(RuntimeError):
    """Sanitized, user-facing application workflow error."""


@dataclass
class SentinelRuntime:
    """Process-scoped configuration and rolling model budget."""

    config: AgentConfig
    provider_environment: Mapping[str, str] = field(default_factory=dict, repr=False)
    groq_requester: Requester | None = field(default=None, repr=False)
    token_budget: RollingTokenBudget = field(default_factory=RollingTokenBudget, repr=False)
    _verified_client: MCPClient | None = field(default=None, init=False, repr=False)

    @classmethod
    def from_environment(cls) -> "SentinelRuntime":
        """Load project configuration without displaying secret values."""
        load_project_dotenv = os.environ.get("SENTINELAI_DISABLE_DOTENV") != "1"
        config = AgentConfig.from_environment(load_project_dotenv=load_project_dotenv)
        provider_environment = {
            key: value
            for key in ("ABUSEIPDB_API_KEY", "OTX_API_KEY")
            if (value := os.environ.get(key))
        }
        return cls(config=config, provider_environment=provider_environment)

    @property
    def groq_status(self) -> str:
        """Describe configuration, not live provider health."""
        if self.config.api_key:
            return f"configured ({self.config.model}; live availability not verified)"
        return "unconfigured; deterministic operation is available"

    @property
    def intelligence_status(self) -> str:
        """Describe provider credential presence without naming values."""
        count = len(self.provider_environment)
        if count == 0:
            return "unconfigured; enrichment remains optional"
        return f"{count} provider credential(s) configured (live availability not verified)"

    def make_mcp_client(self, allow_intelligence: bool) -> MCPClient:
        """Create a fixed local MCP client with credentials only when authorized."""
        return MCPClient(
            provider_environment=self.provider_environment if allow_intelligence else {},
            use_project_dotenv=False,
        )

    async def verify_mcp(self):
        """Initialize and discover all approved local MCP servers once for status."""
        client = MCPClient(use_project_dotenv=False)
        try:
            descriptions = await client.connect()
            self._verified_client = client
            return descriptions, None
        except MCPClientError as error:
            await client.close()
            return None, str(error)

    async def close(self) -> None:
        """Close the retained startup verification client exactly once."""
        if self._verified_client is not None:
            client, self._verified_client = self._verified_client, None
            await client.close()

    async def investigate(
        self,
        *,
        request: str,
        scope: AuthorizedScope,
        mode: str,
        allow_groq: bool,
        allow_intelligence: bool,
        extra_limitations: list[str] | None = None,
    ) -> AgentResult:
        """Run one explicitly authorized AI or deterministic investigation."""
        limitations = list(extra_limitations or [])
        if mode == "ai" and allow_groq:
            groq_client = (
                GroqClient(self.config, requester=self.groq_requester)
                if self.groq_requester is not None
                else None
            )
            orchestrator = AgentOrchestrator(
                config=self.config,
                groq_client=groq_client,
                token_budget=self.token_budget,
                mcp_client_factory=lambda: self.make_mcp_client(allow_intelligence),
            )
            return await orchestrator.run(
                request,
                scope,
                allow_intelligence=allow_intelligence,
            )
        if mode == "ai" and not allow_groq:
            limitations.append("AI-assisted processing was not authorized; deterministic mode was used.")
        return await self._deterministic_investigation(
            request=request,
            scope=scope,
            allow_intelligence=allow_intelligence,
            extra_limitations=limitations,
        )

    async def list_fixtures(self) -> list[dict[str, Any]]:
        """Discover fixtures through the controlled client without an active scope."""
        using_verified = self._verified_client is not None
        mcp_client = self._verified_client or self.make_mcp_client(False)
        async with ControlledInvestigationClient(
            mcp_client,
            close_mcp_client=not using_verified,
        ) as client:
            result = await client.list_approved_fixtures()
            return _fixtures_from_result(result)

    async def _deterministic_investigation(
        self,
        *,
        request: str,
        scope: AuthorizedScope,
        allow_intelligence: bool,
        extra_limitations: list[str],
    ) -> AgentResult:
        """Acquire evidence and build a report without invoking Groq."""
        limitations = list(extra_limitations)
        if request.strip():
            limitations.append("The natural-language request was not sent to Groq in deterministic mode.")
        if not allow_intelligence:
            limitations.append("External intelligence was not authorized; no provider lookup was performed.")
        async with ControlledInvestigationClient(
            self.make_mcp_client(allow_intelligence),
            close_mcp_client=True,
        ) as client:
            try:
                if scope.fixture_name:
                    handle = await client.start_fixture_investigation(
                        scope.fixture_name,
                        threshold=scope.threshold,
                        window_minutes=scope.window_minutes,
                    )
                else:
                    handle = client.start_public_ip_investigation(scope.standalone_public_ip or "")
            except (ExecutionError, ValueError):
                raise CLIError("The authorized investigation scope could not be acquired.") from None

            if allow_intelligence:
                if scope.standalone_public_ip:
                    eligible = [scope.standalone_public_ip]
                else:
                    preview = await client.build_report(handle)
                    eligible = _eligible_public_ips(preview)
                if not eligible:
                    limitations.append("No eligible public IP was present for external enrichment.")
                for source_ip in eligible:
                    await client.enrich_public_ip(handle, source_ip)
            report = await client.build_report(handle)
            if not report.ok:
                raise CLIError(report.error_message or "The deterministic report could not be built.")
            return _agent_result_from_report(
                handle=handle,
                client=client,
                report=report,
                limitations=limitations,
            )


async def run_fixture(
    runtime: SentinelRuntime,
    *,
    fixture_name: str,
    request: str,
    threshold: int,
    window_minutes: int,
    mode: str,
    allow_groq: bool,
    allow_intelligence: bool,
    extra_limitations: list[str] | None = None,
) -> AgentResult:
    """Run a fixture investigation after application-owned scope validation."""
    scope = AuthorizedScope(
        fixture_name=fixture_name,
        threshold=threshold,
        window_minutes=window_minutes,
    )
    return await runtime.investigate(
        request=request or "Review the selected authentication fixture.",
        scope=scope,
        mode=mode,
        allow_groq=allow_groq,
        allow_intelligence=allow_intelligence,
        extra_limitations=extra_limitations,
    )


async def run_public_ip(
    runtime: SentinelRuntime,
    *,
    ip_address: str,
    request: str,
    mode: str,
    allow_groq: bool,
    allow_intelligence: bool,
    extra_limitations: list[str] | None = None,
) -> AgentResult:
    """Validate one explicit public IP before any investigation starts."""
    try:
        canonical = validate_public_ip(ip_address)
    except (InvalidPublicIP, TypeError):
        raise CLIError("The supplied IP is not an eligible public address.") from None
    scope = AuthorizedScope(standalone_public_ip=canonical)
    return await runtime.investigate(
        request=request or "Review the authorized public IP intelligence.",
        scope=scope,
        mode=mode,
        allow_groq=allow_groq,
        allow_intelligence=allow_intelligence,
        extra_limitations=extra_limitations,
    )


def _fixtures_from_result(result: ClientToolResult) -> list[dict[str, Any]]:
    """Extract only bounded fixture metadata from a validated MCP result."""
    if not result.ok or not result.structured_content:
        raise CLIError(result.error_message or "Approved fixture discovery failed.")
    fixtures = result.structured_content.get("fixtures")
    if not isinstance(fixtures, list):
        raise CLIError("Approved fixture discovery returned an unexpected result.")
    return [
        {"name": item.get("name"), "description": item.get("description", "")}
        for item in fixtures
        if isinstance(item, dict) and isinstance(item.get("name"), str)
    ]


def _eligible_public_ips(result: ClientToolResult) -> list[str]:
    """Derive enrichment targets only from validated report source identifiers."""
    if not result.ok or not result.structured_content:
        return []
    report = result.structured_content.get("result")
    assessments = report.get("assessments") if isinstance(report, dict) else None
    if not isinstance(assessments, list):
        return []
    targets: list[str] = []
    for assessment in assessments:
        if not isinstance(assessment, dict):
            continue
        source_ip = assessment.get("source_ip")
        try:
            canonical = validate_public_ip(source_ip)
        except (InvalidPublicIP, TypeError):
            continue
        if canonical not in targets:
            targets.append(canonical)
    return targets[:3]


def _agent_result_from_report(
    *,
    handle: InvestigationHandle,
    client: ControlledInvestigationClient,
    report: ClientToolResult,
    limitations: list[str],
) -> AgentResult:
    """Adapt deterministic MCP output to the shared bounded application result."""
    report_data = report.structured_content or {}
    result_data = report_data.get("result") if isinstance(report_data, dict) else None
    assessment = (
        result_data.get("assessments", [])[0]
        if isinstance(result_data, dict) and result_data.get("assessments")
        else {}
    )
    if not isinstance(assessment, dict):
        assessment = {}
    retained_intelligence = client.evidence.get(handle.investigation_id).intelligence_results
    trace = [_trace_item(item) for item in client.execution_trace(handle)]
    complete = bool(result_data.get("complete")) if isinstance(result_data, dict) else False
    if report.response_truncated:
        complete = False
        limitations.append("Deterministic report presentation was truncated.")
    report_limitations = result_data.get("limitations", []) if isinstance(result_data, dict) else []
    if isinstance(report_limitations, list):
        limitations.extend(item for item in report_limitations[:20] if isinstance(item, str))
    severity = assessment.get("severity") if isinstance(assessment.get("severity"), dict) else None
    confidence = assessment.get("confidence") if isinstance(assessment.get("confidence"), dict) else None
    coverage = assessment.get("intelligence_coverage")
    if coverage is None and retained_intelligence:
        coverage = retained_intelligence[0].coverage.value
    evidence = assessment.get("supporting_event_ids", [])
    return AgentResult(
        investigation_id=handle.investigation_id,
        execution_mode="deterministic",
        selected_skills=[],
        scope={
            "fixture_name": handle.fixture_name,
            "standalone_public_ip": handle.source_ip,
            "threshold": handle.detection_configuration.failure_threshold,
            "window_minutes": handle.detection_configuration.window_minutes,
        },
        tool_trace=trace[:8],
        mcp_budget=client.budget(handle),
        usage=UsageSummary(
            request_count=0,
            estimated_input_tokens=0,
            estimated_reserved_tokens=0,
            reported_prompt_tokens=0,
            reported_completion_tokens=0,
            reported_total_tokens=0,
            rolling_budget_target=6000,
        ),
        authoritative_report=report_data,
        authoritative_severity=severity,
        local_confidence=confidence,
        intelligence_coverage=str(coverage) if coverage is not None else None,
        intelligence_providers=[
            provider.model_dump(mode="json")
            for lookup in retained_intelligence[:1]
            for provider in lookup.providers[:2]
        ],
        evidence_references=[item for item in evidence if isinstance(item, str)][:100]
        if isinstance(evidence, list)
        else [],
        complete=complete,
        limitations=list(dict.fromkeys(limitations))[:20],
    )


def _trace_item(result: ClientToolResult) -> ToolTrace:
    """Convert one actual client call result to the bounded public trace."""
    return ToolTrace(
        action=result.tool_name,
        status="executed" if result.ok else "failed",
        error_category=result.error_category,
        budget_used=result.budget_used,
        response_truncated=result.response_truncated,
    )
