"""Budgeted application execution over authoritative in-memory evidence."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError

from client.evidence import EvidenceError, EvidenceStore, canonical_ip
from client.mcp_client import MCPClient, MCPClientError
from client.models import BudgetSnapshot, ClientToolResult, InvestigationHandle
from intelligence.models import IntelligenceLookup
from intelligence.validation import InvalidPublicIP, validate_public_ip
from servers import log_server


MAX_INVOCATION_ATTEMPTS = 8
MAX_ENRICHMENT_TARGETS = 3
MAX_ENRICHMENT_INVOCATIONS_PER_IP = 1


class ExecutionError(ValueError):
    """Sanitized controlled execution failure."""


@dataclass
class _Budget:
    """Mutable per-investigation budget that admits calls before execution."""

    invocation_attempts: int = 0
    enrichment_targets: set[str] = field(default_factory=set)
    enrichment_invocations: set[str] = field(default_factory=set)

    def admit(self, tool_name: str, canonical_target: str | None = None) -> None:
        """Admit one call or reject it before the transport is touched."""
        if self.invocation_attempts >= MAX_INVOCATION_ATTEMPTS:
            raise ExecutionError("investigation invocation budget exhausted")
        if canonical_target is not None:
            if canonical_target in self.enrichment_invocations:
                raise ExecutionError("canonical IP was already enriched")
            if (
                canonical_target not in self.enrichment_targets
                and len(self.enrichment_targets) >= MAX_ENRICHMENT_TARGETS
            ):
                raise ExecutionError("investigation enrichment-target budget exhausted")
            self.enrichment_targets.add(canonical_target)
            self.enrichment_invocations.add(canonical_target)
        self.invocation_attempts += 1

    def snapshot(self) -> BudgetSnapshot:
        """Return immutable usage metadata."""
        return BudgetSnapshot(
            invocation_attempts=self.invocation_attempts,
            max_invocation_attempts=MAX_INVOCATION_ATTEMPTS,
            enrichment_targets=len(self.enrichment_targets),
            max_enrichment_targets=MAX_ENRICHMENT_TARGETS,
            enrichment_invocations=len(self.enrichment_invocations),
            max_enrichment_invocations_per_ip=MAX_ENRICHMENT_INVOCATIONS_PER_IP,
        )


@dataclass
class _ExecutionState:
    """Private association of a handle, evidence store key, and budget."""

    handle: InvestigationHandle
    budget: _Budget
    trace: list[ClientToolResult] = field(default_factory=list)


class ControlledInvestigationClient:
    """Safe high-level client for application and LLM orchestration.

    Public methods accept an application-created handle and small requests.
    They never accept caller-authored ``CorrelationInput`` or derived security
    values. Correlation, severity, and reporting always invoke the actual MCP
    server using a fresh model built from ``EvidenceStore``.
    """

    def __init__(
        self,
        mcp_client: MCPClient | None = None,
        *,
        close_mcp_client: bool | None = None,
    ) -> None:
        self.mcp_client = mcp_client or MCPClient()
        self.evidence = EvidenceStore()
        self._states: dict[str, _ExecutionState] = {}
        self._owns_client = mcp_client is None if close_mcp_client is None else close_mcp_client

    async def __aenter__(self) -> "ControlledInvestigationClient":
        await self.mcp_client.connect()
        return self

    async def __aexit__(self, exc_type, exc_value, traceback) -> None:
        await self.close()

    async def close(self) -> None:
        """Discard investigation state and close the owned transport."""
        self._states.clear()
        for investigation_id in list(self.evidence._states):
            self.evidence.discard(investigation_id)
        if self._owns_client:
            await self.mcp_client.close()

    def tool_descriptions(self):
        """Return concise discovered descriptions after MCP startup."""
        return self.mcp_client.tool_descriptions()

    async def list_approved_fixtures(self) -> ClientToolResult:
        """List allowlisted fixtures without creating an investigation budget."""
        return await self.mcp_client._invoke_approved_tool("list_fixture_logs", {})

    async def start_fixture_investigation(
        self, log_name: str, *, threshold: int = 3, window_minutes: int = 15
    ) -> InvestigationHandle:
        """Create a scope and verify it through the real log MCP server."""
        handle = self.evidence.create_fixture(log_name, threshold, window_minutes)
        state = _ExecutionState(handle=handle, budget=_Budget())
        self._states[handle.investigation_id] = state
        try:
            listed = await self._invoke(handle, "list_fixture_logs", {})
            self._require_ok(listed, "fixture listing failed")
            fixtures = listed.structured_content.get("fixtures", []) if listed.structured_content else []
            if not isinstance(fixtures, list) or log_name not in {
                item.get("name") for item in fixtures if isinstance(item, dict)
            }:
                raise ExecutionError("fixture is not in the approved MCP listing")
            analyzed = await self._invoke(
                handle,
                "analyze_auth_log",
                {"log_name": log_name, "threshold": threshold, "window_minutes": window_minutes},
            )
            self._validate_analysis_presentation(analyzed, handle)
            return handle
        except asyncio.CancelledError:
            self.close_investigation(handle)
            raise
        except (ExecutionError, MCPClientError):
            self.close_investigation(handle)
            raise
        except Exception:
            self.close_investigation(handle)
            raise ExecutionError("fixture investigation could not be started") from None

    def start_public_ip_investigation(self, ip_address: str) -> InvestigationHandle:
        """Create an explicit standalone scope for one eligible public IP."""
        handle = self.evidence.create_public_ip(ip_address)
        self._states[handle.investigation_id] = _ExecutionState(handle, _Budget())
        return handle

    def close_investigation(self, handle: InvestigationHandle) -> None:
        """Discard one scope and prevent stale evidence reuse."""
        self._states.pop(handle.investigation_id, None)
        self.evidence.discard(handle.investigation_id)

    def budget(self, handle: InvestigationHandle) -> BudgetSnapshot:
        """Return current bounded usage for an active scope."""
        return self._state(handle).budget.snapshot()

    async def list_fixture_logs(self, handle: InvestigationHandle) -> ClientToolResult:
        """List approved fixtures through the active application scope."""
        return await self._invoke(handle, "list_fixture_logs", {})

    def execution_trace(self, handle: InvestigationHandle) -> tuple[ClientToolResult, ...]:
        """Return deep-copied results for actual MCP calls in this scope."""
        state = self._state(handle)
        return tuple(item.model_copy(deep=True) for item in state.trace)

    async def get_log_evidence(
        self, handle: InvestigationHandle, event_ids: list[str]
    ) -> ClientToolResult:
        """Retrieve bounded presentation evidence for known supporting IDs."""
        if not isinstance(event_ids, list) or not event_ids or len(event_ids) > 10:
            return self._local_failure(handle, "invalid_event_ids", "Evidence request is invalid.")
        if any(
            not isinstance(identifier, str)
            or log_server.EVENT_ID_PATTERN.fullmatch(identifier) is None
            for identifier in event_ids
        ):
            return self._local_failure(handle, "invalid_event_ids", "Evidence request is invalid.")
        if not set(event_ids).issubset(self.evidence.known_event_ids(handle.investigation_id)):
            return self._local_failure(
                handle, "unauthorized_evidence", "Evidence identifiers are not in the active investigation."
            )
        result = await self._invoke(
            handle, "get_log_evidence", {"log_name": handle.fixture_name, "event_ids": event_ids}
        )
        if result.ok and result.structured_content:
            if result.structured_content.get("fixture") != handle.fixture_name:
                return self._malformed_result(result, "Evidence response did not match the active fixture.")
        return result

    async def enrich_public_ip(
        self, handle: InvestigationHandle, ip_address: str
    ) -> ClientToolResult:
        """Enrich one authorized canonical public IP at most once."""
        try:
            canonical = validate_public_ip(ip_address)
        except (InvalidPublicIP, TypeError):
            return self._local_failure(handle, "invalid_ip", "IP is not eligible for external enrichment.")
        state = self._state(handle)
        if canonical not in self.evidence.allowed_ips(handle.investigation_id):
            return self._local_failure(
                handle, "unauthorized_ip", "IP is not authorized for the active investigation."
            )
        if any(
            item.canonical_ip == canonical for item in self.evidence.get(handle.investigation_id).intelligence_results
        ):
            return self._local_failure(handle, "duplicate_ip", "Canonical IP was already enriched.")
        try:
            state.budget.admit("enrich_public_ip", canonical)
        except ExecutionError as error:
            return self._budget_failure(handle, str(error))
        self.evidence.mark_intelligence_requested(handle.investigation_id)
        result = await self.mcp_client._invoke_approved_tool(
            "enrich_public_ip", {"ip_address": canonical}
        )
        result = result.model_copy(update={"budget_used": state.budget.invocation_attempts})
        state.trace.append(result)
        if not result.ok:
            return result
        try:
            lookup = self._lookup_from_result(result, canonical)
            self.evidence.add_intelligence(handle.investigation_id, lookup)
        except (EvidenceError, ValidationError):
            return self._malformed_result(result, "Intelligence response failed normalized validation.")
        return result

    async def correlate_auth_evidence(self, handle: InvestigationHandle) -> ClientToolResult:
        """Invoke the actual correlation MCP tool with retained evidence only."""
        correlation_input = self.evidence.correlation_input(handle.investigation_id)
        result = await self._invoke(
            handle,
            "correlate_auth_evidence",
            {"investigation": correlation_input.model_dump(mode="json")},
        )
        return self._validate_correlation_result(result, handle, None)

    async def calculate_severity(
        self, handle: InvestigationHandle, source_ip: str
    ) -> ClientToolResult:
        """Invoke deterministic severity for an active authorized source IP."""
        try:
            canonical = self.evidence.validate_source_ip(handle.investigation_id, source_ip)
        except EvidenceError:
            return self._local_failure(handle, "unauthorized_ip", "Source IP is not active in this investigation.")
        correlation_input = self.evidence.correlation_input(handle.investigation_id)
        result = await self._invoke(
            handle,
            "calculate_severity",
            {"investigation": correlation_input.model_dump(mode="json"), "source_ip": canonical},
        )
        return self._validate_correlation_result(result, handle, canonical)

    async def build_report(self, handle: InvestigationHandle) -> ClientToolResult:
        """Invoke deterministic reporting for retained application evidence."""
        correlation_input = self.evidence.correlation_input(handle.investigation_id)
        result = await self._invoke(
            handle,
            "build_report",
            {"investigation": correlation_input.model_dump(mode="json")},
        )
        return self._validate_correlation_result(result, handle, None)

    async def _invoke(
        self, handle: InvestigationHandle, tool_name: str, arguments: dict[str, Any]
    ) -> ClientToolResult:
        """Admit and invoke one internal approved tool call."""
        state = self._state(handle)
        try:
            state.budget.admit(tool_name)
        except ExecutionError as error:
            return self._budget_failure(handle, str(error))
        result = await self.mcp_client._invoke_approved_tool(tool_name, arguments)
        result = result.model_copy(update={"budget_used": state.budget.invocation_attempts})
        state.trace.append(result)
        return result

    def _state(self, handle: InvestigationHandle) -> _ExecutionState:
        """Resolve only an active application-created investigation ID."""
        state = self._states.get(handle.investigation_id)
        if state is None:
            raise ExecutionError("unknown investigation")
        return state

    def _require_ok(self, result: ClientToolResult, message: str) -> None:
        """Turn a tool failure into a sanitized execution failure."""
        if not result.ok:
            raise ExecutionError(message)

    def _validate_analysis_presentation(
        self, result: ClientToolResult, handle: InvestigationHandle
    ) -> None:
        """Check identity/configuration without promoting presentation findings."""
        self._require_ok(result, "authentication analysis failed")
        data = result.structured_content or {}
        if data.get("fixture") != handle.fixture_name:
            raise ExecutionError("authentication analysis fixture mismatch")
        detection = data.get("detection")
        configuration = detection.get("configuration") if isinstance(detection, dict) else None
        if configuration != handle.detection_configuration.model_dump(mode="json"):
            raise ExecutionError("authentication analysis configuration mismatch")

    def _validate_correlation_result(
        self, result: ClientToolResult, handle: InvestigationHandle, source_ip: str | None
    ) -> ClientToolResult:
        """Validate identity and truncation semantics without trusting derived text."""
        if not result.ok:
            return result
        data = result.structured_content or {}
        result_data = data.get("result")
        if not isinstance(result_data, dict):
            return self._malformed_result(result, "Correlation response was not structured.")
        if result_data.get("investigation_id") not in (None, handle.investigation_id):
            return self._malformed_result(result, "Correlation response scope mismatch.")
        if source_ip is not None and result_data.get("source_ip") not in (None, source_ip):
            return self._malformed_result(result, "Severity response source mismatch.")
        if bool(data.get("response_truncated")) and data.get("authoritative_evidence_complete") is not False:
            return self._malformed_result(result, "Truncated response lacked integrity metadata.")
        return result

    def _lookup_from_result(self, result: ClientToolResult, canonical: str) -> IntelligenceLookup:
        """Validate normalized intelligence fields before retaining them."""
        data = result.structured_content or {}
        fields = {
            key: data[key]
            for key in ("requested_ip", "canonical_ip", "coverage", "providers", "limitations")
            if key in data
        }
        lookup = IntelligenceLookup.model_validate(fields)
        if lookup.canonical_ip is None or canonical_ip(lookup.canonical_ip) != canonical:
            raise EvidenceError("intelligence response IP mismatch")
        return lookup

    def _local_failure(
        self, handle: InvestigationHandle, category: str, message: str
    ) -> ClientToolResult:
        """Return a bounded failure without admitting an MCP invocation."""
        state = self._state(handle)
        return ClientToolResult(
            server_id="application",
            tool_name=category,
            ok=False,
            error_category=category,
            error_message=message,
            budget_used=state.budget.invocation_attempts,
        )

    def _budget_failure(self, handle: InvestigationHandle, message: str) -> ClientToolResult:
        """Return a bounded budget rejection before transport execution."""
        return self._local_failure(handle, "budget_exhausted", message)

    @staticmethod
    def _malformed_result(result: ClientToolResult, message: str) -> ClientToolResult:
        """Replace untrusted malformed content with a sanitized failure."""
        return result.model_copy(
            update={
                "ok": False,
                "structured_content": None,
                "error_category": "malformed_response",
                "error_message": message,
            }
        )
