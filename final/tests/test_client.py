"""Security and integration tests for the controlled MCP client."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from client.evidence import EvidenceError, EvidenceStore
from client.execution import ControlledInvestigationClient, ExecutionError, _Budget
from client.mcp_client import MCPClient, MCPClientError, _safe_environment
from client.registry import (
    APPROVED_SERVERS,
    APPROVED_TOOLS,
    RegistryError,
    model_tool_descriptions,
    validate_discovered_tools,
)


class _FakeSession:
    """Small response-controlled session for transport error tests."""

    def __init__(self, response=None, delay: float = 0) -> None:
        self.response = response
        self.delay = delay
        self.calls = 0

    async def call_tool(self, tool_name, arguments):
        self.calls += 1
        if self.delay:
            await asyncio.sleep(self.delay)
        return self.response


def _connected_fake_client(fake: _FakeSession, *, timeout: float = 0.05) -> MCPClient:
    """Build a transport-only client without starting subprocesses."""
    client = MCPClient(tool_timeout=timeout)
    client._exit_stack = object()  # type: ignore[assignment]
    client._closed = False
    client._sessions = {
        "log-analysis": fake,
        "threat-intelligence": fake,
        "evidence-correlation": fake,
    }
    return client


def test_fixed_registry_contains_exactly_three_servers_and_seven_tools() -> None:
    """The client cannot dynamically register servers or tools."""
    assert [(item.server_id, item.module) for item in APPROVED_SERVERS] == [
        ("log-analysis", "servers.log_server"),
        ("threat-intelligence", "servers.intelligence_server"),
        ("evidence-correlation", "servers.correlation_server"),
    ]
    assert APPROVED_TOOLS == (
        "list_fixture_logs",
        "analyze_auth_log",
        "get_log_evidence",
        "enrich_public_ip",
        "correlate_auth_evidence",
        "calculate_severity",
        "build_report",
    )
    descriptions = model_tool_descriptions()
    assert len(descriptions) == 7
    assert all(description.description for description in descriptions)


def test_registry_rejects_unknown_and_unexpected_tools() -> None:
    """Unexpected discovery cannot become an executable capability."""
    class Tool:
        def __init__(self, name, schema):
            self.name = name
            self.inputSchema = schema

    valid = [
        Tool("list_fixture_logs", {"type": "object", "properties": {}}),
        Tool("analyze_auth_log", {"type": "object", "properties": {"log_name": {"type": "string"}, "threshold": {"type": "integer"}, "window_minutes": {"type": "integer"}}, "required": ["log_name"]}),
        Tool("get_log_evidence", {"type": "object", "properties": {"log_name": {"type": "string"}, "event_ids": {"type": "array"}}, "required": ["log_name", "event_ids"]}),
    ]
    validate_discovered_tools("log-analysis", valid)
    with pytest.raises(RegistryError):
        validate_discovered_tools("log-analysis", valid + [Tool("shell", {"type": "object", "properties": {}})])
    with pytest.raises(RegistryError, match="unknown approved"):
        from client.registry import server_for_tool

        server_for_tool("shell")


def test_environment_is_minimal_and_provider_credentials_are_scoped() -> None:
    """Only intended provider variables are allowed into the intelligence process."""
    intelligence = APPROVED_SERVERS[1]
    log = APPROVED_SERVERS[0]
    environment = _safe_environment(
        intelligence,
        {"ABUSEIPDB_API_KEY": "synthetic", "OTX_API_KEY": "synthetic"},
        False,
    )
    assert environment["SENTINELAI_DISABLE_DOTENV"] == "1"
    assert environment["ABUSEIPDB_API_KEY"] == "synthetic"
    assert environment["OTX_API_KEY"] == "synthetic"
    log_environment = _safe_environment(log, {"ABUSEIPDB_API_KEY": "synthetic"}, False)
    assert "ABUSEIPDB_API_KEY" not in log_environment
    assert "OTX_API_KEY" not in log_environment
    assert "GROQ_API_KEY" not in environment
    with pytest.raises(MCPClientError):
        _safe_environment(intelligence, {"GROQ_API_KEY": "synthetic"}, False)


def test_fake_transport_errors_are_bounded_and_not_retried() -> None:
    """Malformed, oversized, MCP-error, and timeout results stay sanitized."""
    secret = "provider-secret-not-returned"
    error_response = SimpleNamespace(
        isError=True,
        structuredContent={"ok": False, "error": {"code": "provider_failure", "message": secret}},
    )
    fake = _FakeSession(error_response)
    client = _connected_fake_client(fake)
    result = asyncio.run(client._invoke_approved_tool("list_fixture_logs", {}))
    assert result.ok is False
    assert result.error_category == "provider_failure"
    assert secret not in str(result)
    assert fake.calls == 1

    huge = _FakeSession(SimpleNamespace(isError=False, structuredContent={"x": "x" * 5000}))
    huge_result = asyncio.run(_connected_fake_client(huge)._invoke_approved_tool("list_fixture_logs", {}))
    assert huge_result.error_category == "response_too_large"

    malformed = _FakeSession(SimpleNamespace(isError=False, structuredContent={"x": object()}))
    malformed_result = asyncio.run(
        _connected_fake_client(malformed)._invoke_approved_tool("list_fixture_logs", {})
    )
    assert malformed_result.error_category == "malformed_response"

    timeout_fake = _FakeSession(delay=0.2)
    timeout_result = asyncio.run(
        _connected_fake_client(timeout_fake, timeout=0.001)._invoke_approved_tool("list_fixture_logs", {})
    )
    assert timeout_result.error_category == "timeout"
    assert timeout_fake.calls == 1


def test_cancellation_is_not_retried() -> None:
    """Cancellation propagates to the context owner without a retry loop."""
    fake = _FakeSession(delay=1)
    client = _connected_fake_client(fake, timeout=5)

    async def run():
        task = asyncio.create_task(client._invoke_approved_tool("list_fixture_logs", {}))
        await asyncio.sleep(0.01)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(run())
    assert fake.calls == 1


def test_evidence_store_is_scoped_and_returns_deep_copies() -> None:
    """Caller mutation cannot alter retained detection or cross investigation state."""
    store = EvidenceStore()
    first = store.create_fixture("success_after_failures.log", 3, 15)
    second = store.create_fixture("brute_force.log", 3, 15)
    snapshot = store.get(first.investigation_id)
    original_count = len(snapshot.detection.findings)
    snapshot.detection.findings.clear()
    assert len(store.get(first.investigation_id).detection.findings) == original_count
    assert store.get(second.investigation_id).fixture_name == "brute_force.log"
    store.discard(first.investigation_id)
    with pytest.raises(EvidenceError, match="unknown"):
        store.get(first.investigation_id)


def test_evidence_scope_rejects_invalid_or_unrelated_enrichment() -> None:
    """Private, documentation, and unrelated public IPs never reach MCP."""
    store = EvidenceStore()
    local = store.create_fixture("success_after_failures.log", 3, 15)
    with pytest.raises(EvidenceError):
        store.create_public_ip("192.0.2.1")
    assert store.allowed_ips(local.investigation_id) == {"192.0.2.44"}
    with pytest.raises(EvidenceError, match="not authorized"):
        store.validate_source_ip(local.investigation_id, "8.8.8.8")


def test_actual_three_server_investigation_uses_mcp_and_budget() -> None:
    """All servers communicate over STDIO while authoritative evidence stays local."""
    async def run():
        async with ControlledInvestigationClient() as client:
            handle = await client.start_fixture_investigation("success_after_failures.log")
            ids = sorted(client.evidence.known_event_ids(handle.investigation_id))[:3]
            evidence = await client.get_log_evidence(handle, ids)
            source_ip = next(iter(client.evidence.allowed_ips(handle.investigation_id)))
            correlated = await client.correlate_auth_evidence(handle)
            severity = await client.calculate_severity(handle, source_ip)
            report = await client.build_report(handle)
            documentation_ip = await client.enrich_public_ip(handle, "192.0.2.44")
            standalone = client.start_public_ip_investigation("8.8.8.8")
            intelligence = await client.enrich_public_ip(standalone, "8.8.8.8")
            return (
                handle,
                evidence,
                correlated,
                severity,
                report,
                documentation_ip,
                intelligence,
                client.budget(handle),
            )

    handle, evidence, correlated, severity, report, documentation_ip, intelligence, budget = asyncio.run(run())
    assert evidence.ok is True
    assert correlated.ok is True
    assert severity.ok is True
    assert report.ok is True
    assert severity.structured_content["result"]["source_ip"] == "192.0.2.44"
    assert severity.structured_content["result"]["severity"]["policy_version"] == "sentinelai-educational-v1"
    assert report.structured_content["result"]["investigation_id"] == handle.investigation_id
    assert documentation_ip.error_category == "invalid_ip"
    assert intelligence.ok is True
    assert intelligence.structured_content["coverage"] == "unavailable"
    assert budget.invocation_attempts == 6
    assert budget.enrichment_targets == 0
    assert intelligence.budget_used == 1


def test_budget_rejects_ninth_call_and_preserves_success() -> None:
    """Failed admitted calls consume budget and a ninth call never reaches transport."""
    async def run():
        async with ControlledInvestigationClient() as client:
            handle = await client.start_fixture_investigation("clean.log")
            for _ in range(6):
                await client.correlate_auth_evidence(handle)
            before = client.budget(handle).invocation_attempts
            rejected = await client.build_report(handle)
            return client.budget(handle), before, rejected

    budget, before, rejected = asyncio.run(run())
    assert before == 8
    assert rejected.error_category == "budget_exhausted"
    assert budget.invocation_attempts == 8


def test_enrichment_budget_counts_failed_admitted_calls_and_canonicalizes() -> None:
    """Failed admitted calls consume budget; mapped IPv6 cannot create a duplicate target."""
    budget = _Budget()
    from client.evidence import canonical_ip

    budget.admit("enrich_public_ip", canonical_ip("::ffff:8.8.8.8"))
    assert budget.snapshot().invocation_attempts == 1
    with pytest.raises(ExecutionError, match="already enriched"):
        budget.admit("enrich_public_ip", "8.8.8.8")
    budget.admit("enrich_public_ip", "1.1.1.1")
    budget.admit("enrich_public_ip", "9.9.9.9")
    with pytest.raises(ExecutionError, match="target budget"):
        budget.admit("enrich_public_ip", "4.4.4.4")


def test_safe_interface_does_not_accept_authoritative_correlation_input() -> None:
    """Privileged methods accept only an application-created handle and safe requests."""
    import inspect

    signature = inspect.signature(ControlledInvestigationClient.correlate_auth_evidence)
    assert "investigation" not in signature.parameters
    assert "CorrelationInput" not in str(signature)
