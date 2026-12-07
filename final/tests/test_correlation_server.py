"""Offline and real-STDIO tests for the evidence correlation MCP server."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import sys

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from pydantic import BaseModel

from core.correlation import CorrelationInput
from core.reporting import InvestigationReport, build_investigation_report
from servers import correlation_server
from tests.test_correlation import correlation_input, detection_for, intelligence_for


FINAL = Path(__file__).parents[1]


def response_size(payload: dict) -> int:
    """Measure the compact UTF-8 application payload."""
    return len(json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("utf-8"))


def valid_input() -> CorrelationInput:
    """Build a deterministic public-IP investigation without live providers."""
    return correlation_input(
        detection_for("8.8.8.8"),
        intel=[intelligence_for("8.8.8.8")],
        source="stdio-synthetic-investigation",
    )


def test_server_registers_exactly_three_tools_with_narrow_schemas() -> None:
    """Only the three deterministic assessment operations are exposed."""
    tools = asyncio.run(correlation_server.mcp.list_tools())
    assert [tool.name for tool in tools] == [
        "correlate_auth_evidence",
        "calculate_severity",
        "build_report",
    ]
    for tool in tools:
        assert tool.description
        assert not {"api_key", "score", "weights", "path", "url"}.intersection(
            tool.inputSchema.get("properties", {})
        )
    assert set(tools[0].inputSchema["properties"]) == {"investigation"}
    assert set(tools[2].inputSchema["properties"]) == {"investigation"}
    assert set(tools[1].inputSchema["properties"]) == {"investigation", "source_ip"}


def test_direct_tools_recompute_and_preserve_critical_assessment_data() -> None:
    """Each operation delegates to the existing deterministic core functions."""
    investigation = valid_input()
    correlated = correlation_server.correlate_auth_evidence(investigation)
    severity = correlation_server.calculate_severity(
        investigation=investigation, source_ip="8.8.8.8"
    )
    report = correlation_server.build_report(investigation)

    assert correlated["ok"] is True
    assert correlated["result"]["investigation_id"] == investigation.investigation_id
    assert correlated["result"]["assessments"][0]["source_ip"] == "8.8.8.8"
    assert severity["result"]["severity"]["score"] == 7
    assert severity["result"]["severity"]["policy_version"] == "sentinelai-educational-v1"
    assert severity["result"]["confidence"]["level"]
    assert severity["result"]["intelligence_coverage"] == "complete"
    assert report["result"]["assessments"][0]["severity"]["score"] == 7
    assert report["result"]["assessments"][0]["confidence"]["level"]
    assert all(response_size(value) <= correlation_server.RESPONSE_LIMIT_BYTES for value in (correlated, severity, report))


def test_severity_uses_canonical_ip_and_ignores_caller_derived_values() -> None:
    """Mapped addresses work and caller-supplied score fields cannot override recomputation."""
    investigation = correlation_input(
        detection_for("::ffff:8.8.8.8"),
        intel=[intelligence_for("8.8.8.8")],
    )
    request = correlation_server.SeverityRequest.model_validate(
        {
            "investigation": investigation.model_dump(mode="json"),
            "source_ip": "::ffff:8.8.8.8",
            "score": 0,
        }
    )
    result = correlation_server.calculate_severity(
        investigation=request.investigation, source_ip=request.source_ip
    )
    assert result["result"]["source_ip"] == "8.8.8.8"
    assert result["result"]["severity"]["score"] == 7


def test_invalid_source_and_oversized_input_are_sanitized() -> None:
    """Boundary failures do not echo input or expose implementation details."""
    result = correlation_server.calculate_severity(
        investigation=valid_input(), source_ip="203.0.113.99"
    )
    assert result["ok"] is False
    assert result["error"]["code"] == "source_ip_not_found"
    assert "203.0.113.99" not in json.dumps(result)

    class Huge(BaseModel):
        value: str

    with pytest.raises(ValueError, match="exceeds the application limit"):
        correlation_server._check_input_size(Huge(value="x" * (correlation_server.INPUT_LIMIT_BYTES + 1)))


def test_presentation_reduction_is_explicit_and_bounded(monkeypatch) -> None:
    """Forced reduction reports omission and does not discard severity metadata."""
    investigation = valid_input()
    original = correlation_server._serialized_size

    def force_reduction(payload: dict) -> int:
        """Force the reducer while retaining real serialization for its final result."""
        return 5000 if not payload.get("response_truncated") else original(payload)

    monkeypatch.setattr(correlation_server, "_serialized_size", force_reduction)
    result = correlation_server.build_report(investigation)
    assert result["response_truncated"] is True
    assert result["authoritative_evidence_complete"] is False
    assert "omitted_detail_count" in result
    assert result["result"]["assessments"][0]["severity"]["score"] == 7
    assert response_size(result) <= correlation_server.RESPONSE_LIMIT_BYTES


def test_minimal_fallback_reports_omitted_assessments(monkeypatch) -> None:
    """Very large investigations retain explicit assessment omission metadata."""
    report = build_investigation_report(correlation_server.correlate_evidence(valid_input()))
    report_data = report.model_dump(mode="json")
    report_data["assessments"] = report_data["assessments"] * 100
    large_report = InvestigationReport.model_validate(report_data)
    original = correlation_server._serialized_size

    def force_fallback(payload: dict) -> int:
        """Force the minimal path while allowing its final size check."""
        assessments = payload.get("result", {}).get("assessments", [])
        return 5000 if assessments else original(payload)

    monkeypatch.setattr(correlation_server, "_serialized_size", force_fallback)
    result = correlation_server._presentation_payload("build_report", large_report)
    assert result["response_truncated"] is True
    assert result["result"]["assessment_count"] == 100
    assert result["result"]["omitted_assessment_count"] == 100
    assert result["result"]["assessments"] == []
    assert response_size(result) <= correlation_server.RESPONSE_LIMIT_BYTES


async def _protocol_round_trip() -> tuple[list[str], dict, dict, dict, dict, dict]:
    """Launch the actual server with a credential-free, network-free environment."""
    safe_environment = {
        "PATH": os.environ.get("PATH", ""),
        "SystemRoot": os.environ.get("SystemRoot", ""),
        "PYTHONIOENCODING": "utf-8",
    }
    server = StdioServerParameters(
        command=sys.executable,
        args=["-m", "servers.correlation_server"],
        cwd=FINAL,
        env=safe_environment,
    )
    payload = valid_input().model_dump(mode="json")
    async with stdio_client(server) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await asyncio.wait_for(session.initialize(), timeout=10)
            tools = await asyncio.wait_for(session.list_tools(), timeout=10)
            correlated = await asyncio.wait_for(
                session.call_tool("correlate_auth_evidence", {"investigation": payload}), timeout=10
            )
            severity = await asyncio.wait_for(
                session.call_tool(
                    "calculate_severity",
                    {"investigation": payload, "source_ip": "8.8.8.8"},
                ),
                timeout=10,
            )
            report = await asyncio.wait_for(
                session.call_tool("build_report", {"investigation": payload}), timeout=10
            )
            invalid = await asyncio.wait_for(
                session.call_tool("calculate_severity", {"investigation": payload, "source_ip": 8}),
                timeout=10,
            )
            continued = await asyncio.wait_for(
                session.call_tool("build_report", {"investigation": payload}), timeout=10
            )
            return (
                [tool.name for tool in tools.tools],
                correlated.model_dump(mode="json"),
                severity.model_dump(mode="json"),
                report.model_dump(mode="json"),
                invalid.model_dump(mode="json"),
                continued.model_dump(mode="json"),
            )


def test_real_mcp_stdio_integration_covers_all_tools_and_continued_operation() -> None:
    """STDIO discovery, all tools, rejection, continued operation, and shutdown succeed."""
    names, correlated, severity, report, invalid, continued = asyncio.run(_protocol_round_trip())
    assert names == ["correlate_auth_evidence", "calculate_severity", "build_report"]
    assert correlated["structuredContent"]["result"]["assessments"]
    assert severity["structuredContent"]["result"]["severity"]["score"] == 7
    assert report["structuredContent"]["result"]["assessments"]
    assert invalid["isError"] is True
    assert "Traceback" not in json.dumps(invalid)
    assert continued["structuredContent"]["ok"] is True
    for response in (correlated, severity, report, continued):
        assert response_size(response["structuredContent"]) <= correlation_server.RESPONSE_LIMIT_BYTES
