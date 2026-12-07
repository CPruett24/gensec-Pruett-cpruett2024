"""Offline and real-STDIO tests for the Threat Intelligence MCP server."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import sys

import httpx
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from intelligence.abuseipdb import AbuseIPDBAdapter
from intelligence.models import CoverageStatus, IntelligenceLookup, LookupStatus, Provider, ProviderResult
from intelligence.otx import OTXAdapter
from intelligence.service import ThreatIntelligenceService
from servers import intelligence_server


FINAL = Path(__file__).parents[1]


def response_size(payload: dict) -> int:
    """Measure the compact UTF-8 application payload."""
    return len(json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("utf-8"))


def transport_for(payload, requests, status_code=200):
    """Capture requests for deterministic service injection."""
    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(status_code, json=payload)

    return httpx.MockTransport(handler)


def configured_service(abuse_requests, otx_requests) -> ThreatIntelligenceService:
    """Create a synthetic service without enabling a production mock mode."""
    return ThreatIntelligenceService(
        AbuseIPDBAdapter(
            "synthetic-abuse-key",
            transport_for(
                {"data": {"ipAddress": "8.8.8.8", "abuseConfidenceScore": 10, "totalReports": 2}},
                abuse_requests,
            ),
        ),
        OTXAdapter(
            "synthetic-otx-key",
            transport_for(
                {"indicator": "8.8.8.8", "pulse_info": {"count": 1}}, otx_requests
            ),
        ),
    )


def test_server_registers_exactly_one_tool_with_narrow_schema() -> None:
    """Only one public-IP argument is exposed; credentials and transport are absent."""
    tools = asyncio.run(intelligence_server.mcp.list_tools())
    assert [tool.name for tool in tools] == ["enrich_public_ip"]
    tool = tools[0]
    assert tool.description
    assert set(tool.inputSchema["properties"]) == {"ip_address"}
    assert tool.inputSchema["required"] == ["ip_address"]


def test_successful_enrichment_preserves_normalized_results(monkeypatch) -> None:
    """The MCP boundary delegates provider ordering and zero/unknown semantics."""
    abuse_requests = []
    otx_requests = []
    monkeypatch.setattr(
        intelligence_server, "service_from_environment", lambda: configured_service(abuse_requests, otx_requests)
    )
    monkeypatch.setenv(intelligence_server.DISABLE_DOTENV_VARIABLE, "1")
    result = intelligence_server.enrich_public_ip("8.8.8.8")
    assert result["ok"] is True
    assert result["canonical_ip"] == "8.8.8.8"
    assert result["coverage"] == CoverageStatus.COMPLETE
    assert [provider["provider"] for provider in result["providers"]] == [
        Provider.ABUSEIPDB,
        Provider.OTX,
    ]
    assert result["providers"][0]["total_reports"] == 2
    assert result["providers"][1]["pulse_count"] == 1
    assert "synthetic-abuse-key" not in json.dumps(result)
    assert "synthetic-otx-key" not in json.dumps(result)
    assert response_size(result) <= intelligence_server.RESPONSE_LIMIT_BYTES
    assert len(abuse_requests) == len(otx_requests) == 1


def test_partial_provider_failure_and_zero_metrics_are_preserved(monkeypatch) -> None:
    """One provider failure remains visible without suppressing valid zero data."""
    abuse_requests = []
    otx_requests = []
    service = ThreatIntelligenceService(
        AbuseIPDBAdapter(
            "synthetic-abuse-key",
            transport_for(
                {"data": {"ipAddress": "8.8.8.8", "abuseConfidenceScore": 0, "totalReports": 0}},
                abuse_requests,
            ),
        ),
        OTXAdapter("synthetic-otx-key", transport_for({"error": "provider secret"}, otx_requests, 503)),
    )
    monkeypatch.setattr(intelligence_server, "service_from_environment", lambda: service)
    monkeypatch.setenv(intelligence_server.DISABLE_DOTENV_VARIABLE, "1")
    result = intelligence_server.enrich_public_ip("8.8.8.8")
    assert result["coverage"] == CoverageStatus.PARTIAL
    assert result["providers"][0]["status"] == LookupStatus.SUCCESS
    assert result["providers"][0]["total_reports"] == 0
    assert result["providers"][1]["status"] == LookupStatus.PROVIDER_FAILURE
    assert "provider secret" not in json.dumps(result)


@pytest.mark.parametrize(
    "value",
    [
        "192.0.2.1",
        "10.0.0.1",
        "::ffff:10.0.0.1",
        "localhost",
        "8.8.8.8/32",
        "8.8.8.8:443",
        "fe80::1%12",
        "x" * 129,
    ],
)
def test_rejected_ip_produces_no_provider_requests(value: str, monkeypatch) -> None:
    """The MCP boundary cannot bypass service validation or trigger HTTP."""
    abuse_requests = []
    otx_requests = []
    monkeypatch.setattr(
        intelligence_server, "service_from_environment", lambda: configured_service(abuse_requests, otx_requests)
    )
    monkeypatch.setenv(intelligence_server.DISABLE_DOTENV_VARIABLE, "1")
    result = intelligence_server.enrich_public_ip(value)
    assert result["ok"] is True
    assert result["coverage"] == CoverageStatus.UNAVAILABLE
    assert all(provider["status"] == LookupStatus.INVALID_IP for provider in result["providers"])
    assert abuse_requests == []
    assert otx_requests == []


def test_missing_credentials_are_explicit_and_isolated(monkeypatch) -> None:
    """Credential-free invocation makes no requests and does not expose values."""
    monkeypatch.setenv(intelligence_server.DISABLE_DOTENV_VARIABLE, "1")
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    monkeypatch.delenv("OTX_API_KEY", raising=False)
    result = intelligence_server.enrich_public_ip("8.8.8.8")
    assert result["coverage"] == CoverageStatus.UNAVAILABLE
    assert [provider["status"] for provider in result["providers"]] == [
        LookupStatus.MISSING_CREDENTIALS,
        LookupStatus.MISSING_CREDENTIALS,
    ]


def test_one_missing_credential_does_not_suppress_configured_provider(monkeypatch) -> None:
    """A configured OTX result remains available when AbuseIPDB is unconfigured."""
    abuse_requests = []
    otx_requests = []
    service = ThreatIntelligenceService(
        AbuseIPDBAdapter("", transport_for({}, abuse_requests)),
        OTXAdapter(
            "synthetic-otx-key",
            transport_for(
                {"indicator": "8.8.8.8", "pulse_info": {"count": 0}}, otx_requests
            ),
        ),
    )
    monkeypatch.setattr(intelligence_server, "service_from_environment", lambda: service)
    monkeypatch.setenv(intelligence_server.DISABLE_DOTENV_VARIABLE, "1")
    result = intelligence_server.enrich_public_ip("8.8.8.8")
    assert result["coverage"] == CoverageStatus.PARTIAL
    assert result["providers"][0]["status"] == LookupStatus.MISSING_CREDENTIALS
    assert result["providers"][1]["status"] == LookupStatus.SUCCESS
    assert result["providers"][1]["pulse_count"] == 0
    assert abuse_requests == []
    assert len(otx_requests) == 1


def test_both_provider_failures_are_unavailable_and_sanitized(monkeypatch) -> None:
    """Provider failures do not terminate the server or become false success."""
    service = ThreatIntelligenceService(
        AbuseIPDBAdapter("synthetic-abuse-key", transport_for({"secret": "a"}, [], 503)),
        OTXAdapter("synthetic-otx-key", transport_for({"secret": "b"}, [], 500)),
    )
    monkeypatch.setattr(intelligence_server, "service_from_environment", lambda: service)
    monkeypatch.setenv(intelligence_server.DISABLE_DOTENV_VARIABLE, "1")
    result = intelligence_server.enrich_public_ip("8.8.8.8")
    assert result["coverage"] == CoverageStatus.UNAVAILABLE
    assert [provider["status"] for provider in result["providers"]] == [
        LookupStatus.PROVIDER_FAILURE,
        LookupStatus.PROVIDER_FAILURE,
    ]
    assert "secret" not in json.dumps(result)


def test_project_local_dotenv_precedence_is_explicit_and_bounded(monkeypatch) -> None:
    """Only the resolved project-local path is offered, without overriding env vars."""
    calls = []
    sentinel = object()
    monkeypatch.delenv(intelligence_server.DISABLE_DOTENV_VARIABLE, raising=False)
    monkeypatch.setattr(intelligence_server, "load_dotenv", lambda **kwargs: calls.append(kwargs) or True)
    monkeypatch.setattr(intelligence_server, "service_from_environment", lambda: sentinel)
    assert intelligence_server._service_for_invocation() is sentinel
    assert calls == [{"dotenv_path": intelligence_server.PROJECT_ENVIRONMENT_PATH, "override": False}]

    calls.clear()
    monkeypatch.setenv(intelligence_server.DISABLE_DOTENV_VARIABLE, "1")
    assert intelligence_server._service_for_invocation() is sentinel
    assert calls == []


def test_large_normalized_result_is_reduced_without_losing_statuses(monkeypatch) -> None:
    """Oversized limitations are reduced deterministically and remain valid JSON."""
    lookup = IntelligenceLookup(
        requested_ip="8.8.8.8",
        canonical_ip="8.8.8.8",
        coverage=CoverageStatus.PARTIAL,
        providers=[
            ProviderResult(
                provider=Provider.ABUSEIPDB,
                ip_address="8.8.8.8",
                status=LookupStatus.SUCCESS,
                abuse_confidence_score=0,
                total_reports=0,
                limitation="a" * 240,
            ),
            ProviderResult(
                provider=Provider.OTX,
                ip_address="8.8.8.8",
                status=LookupStatus.RATE_LIMITED,
                limitation="b" * 240,
            ),
        ],
        limitations=["detail-" + ("x" * 230) for _ in range(10)],
    )
    def force_reduction(payload: dict) -> int:
        """Force the bounded reducer path while retaining real serialization below."""
        return 5000 if not payload.get("response_truncated") else 100

    monkeypatch.setattr(intelligence_server, "_serialized_size", force_reduction)
    result = intelligence_server._lookup_payload(lookup)
    assert response_size(result) <= intelligence_server.RESPONSE_LIMIT_BYTES
    assert result["response_truncated"] is True
    assert result["coverage"] == CoverageStatus.PARTIAL
    assert result["providers"][0]["total_reports"] == 0
    assert result["providers"][1]["status"] == LookupStatus.RATE_LIMITED
    assert json.loads(json.dumps(result)) == result


async def _protocol_round_trip() -> tuple[list[str], dict, dict, dict, dict, dict]:
    """Launch the actual server with credentials and dotenv loading explicitly absent."""
    safe_environment = {
        "PATH": os.environ.get("PATH", ""),
        "SystemRoot": os.environ.get("SystemRoot", ""),
        "PYTHONIOENCODING": "utf-8",
        intelligence_server.DISABLE_DOTENV_VARIABLE: "1",
    }
    server = StdioServerParameters(
        command=sys.executable,
        args=["-m", "servers.intelligence_server"],
        cwd=FINAL,
        env=safe_environment,
    )
    async with stdio_client(server) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await asyncio.wait_for(session.initialize(), timeout=10)
            tools = await asyncio.wait_for(session.list_tools(), timeout=10)
            valid = await asyncio.wait_for(
                session.call_tool("enrich_public_ip", {"ip_address": "8.8.8.8"}), timeout=10
            )
            invalid = await asyncio.wait_for(
                session.call_tool("enrich_public_ip", {"ip_address": "192.0.2.1"}), timeout=10
            )
            invalid_type = await asyncio.wait_for(
                session.call_tool("enrich_public_ip", {"ip_address": 8}), timeout=10
            )
            continued = await asyncio.wait_for(
                session.call_tool("enrich_public_ip", {"ip_address": "8.8.8.8"}), timeout=10
            )
            return (
                [tool.name for tool in tools.tools],
                valid.model_dump(mode="json"),
                invalid.model_dump(mode="json"),
                invalid_type.model_dump(mode="json"),
                continued.model_dump(mode="json"),
                {"description": tools.tools[0].description, "schema": tools.tools[0].inputSchema},
            )


def test_real_mcp_stdio_integration_is_credential_free() -> None:
    """Initialization, calls, rejection, continued operation, and shutdown succeed."""
    names, valid, invalid, invalid_type, continued, metadata = asyncio.run(_protocol_round_trip())
    assert names == ["enrich_public_ip"]
    assert metadata["description"]
    assert set(metadata["schema"]["properties"]) == {"ip_address"}
    assert valid["structuredContent"]["coverage"] == CoverageStatus.UNAVAILABLE
    assert all(
        provider["status"] == LookupStatus.MISSING_CREDENTIALS
        for provider in valid["structuredContent"]["providers"]
    )
    assert invalid["structuredContent"]["coverage"] == CoverageStatus.UNAVAILABLE
    assert all(
        provider["status"] == LookupStatus.INVALID_IP
        for provider in invalid["structuredContent"]["providers"]
    )
    assert invalid_type["isError"] is True
    assert continued["structuredContent"]["coverage"] == CoverageStatus.UNAVAILABLE
    assert "Traceback" not in json.dumps(invalid_type)
    assert response_size(valid["structuredContent"]) <= intelligence_server.RESPONSE_LIMIT_BYTES
