"""Offline and real-protocol tests for the SentinelAI log MCP server."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from core.log_parser import MAX_INPUT_BYTES
from servers import log_server


FINAL = Path(__file__).parents[1]
FIXTURES = FINAL / "fixtures"


def size(payload: dict) -> int:
    """Measure the same compact JSON representation used by the server."""
    return len(json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("utf-8"))


def test_fixture_inventory_is_allowlisted_and_deterministic() -> None:
    """Inventory exposes exactly approved logical names, never paths or contents."""
    first = log_server.list_fixture_logs()
    second = log_server.list_fixture_logs()
    assert first == second
    assert [item["name"] for item in first["fixtures"]] == sorted(log_server.FIXTURE_DESCRIPTIONS)
    assert all("C:\\" not in item["name"] and "/" not in item["name"] for item in first["fixtures"])
    assert all("Failed password" not in json.dumps(item) for item in first["fixtures"])


@pytest.mark.parametrize(
    "name",
    [
        "..\\clean.log",
        "../clean.log",
        "%2e%2e%2fclean.log",
        "C:\\temp\\clean.log",
        "\\\\server\\share\\clean.log",
        "clean.log:secret",
        "clean.txt",
        "missing.log",
    ],
)
def test_fixture_boundary_rejects_path_and_unapproved_inputs(name: str) -> None:
    """Traversal, ADS, absolute, and unapproved names receive sanitized errors."""
    result = log_server.analyze_auth_log(name)
    assert result["ok"] is False
    assert result["error"]["code"] in {"unknown_fixture", "unavailable_fixture"}
    assert "C:\\Projects" not in json.dumps(result)
    assert "Traceback" not in json.dumps(result)


def test_fixture_boundary_rejects_symlink_escape_when_supported(tmp_path: Path, monkeypatch) -> None:
    """A fixture symlink cannot escape the approved directory."""
    outside = tmp_path / "outside.log"
    outside.write_text((FIXTURES / "clean.log").read_text(encoding="utf-8"), encoding="utf-8")
    root = tmp_path / "fixtures"
    root.mkdir()
    link = root / "clean.log"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is unavailable in this Windows environment")
    monkeypatch.setattr(log_server, "FIXTURE_DIRECTORY", root)
    result = log_server.analyze_auth_log("clean.log")
    assert result["ok"] is False
    assert result["error"]["code"] == "unavailable_fixture"


def test_analysis_reuses_parser_and_detection_without_raw_content() -> None:
    """Fixture analyses preserve deterministic accounting and security interpretation."""
    result = log_server.analyze_auth_log("brute_force.log")
    assert result["ok"] is True
    assert result["fixture"] == "brute_force.log"
    assert result["parser"]["parsed_event_count"] == 5
    assert result["detection"]["finding_count"] == 2
    assert result["detection"]["complete"] is True
    serialized = json.dumps(result)
    assert "Failed password" not in serialized
    assert "confirmed brute force" not in serialized.lower()
    assert result["interpretation"]["not_proof_of"] == [
        "malicious activity", "brute force", "account compromise"
    ]
    assert size(result) <= log_server.RESPONSE_LIMIT_BYTES


def test_analysis_configuration_and_expected_fixture_results() -> None:
    """All approved fixtures remain deterministic and custom bounds are applied."""
    expected = {
        "clean.log": 0,
        "below_threshold.log": 0,
        "brute_force.log": 2,
        "success_after_failures.log": 2,
        "malformed.log": 0,
        "prompt_injection.log": 0,
    }
    for name, count in expected.items():
        result = log_server.analyze_auth_log(name)
        assert result["ok"] is True
        assert result["detection"]["finding_count"] == count
    custom = log_server.analyze_auth_log("below_threshold.log", threshold=2, window_minutes=1)
    assert custom["detection"]["configuration"] == {"failure_threshold": 2, "window_minutes": 1}
    assert log_server.analyze_auth_log("clean.log", threshold=1)["error"]["code"] == "invalid_configuration"
    assert log_server.analyze_auth_log("clean.log", window_minutes=121)["error"]["code"] == "invalid_configuration"


def test_evidence_validation_deduplication_and_provenance() -> None:
    """Evidence requests are bounded, validated, and limited to matching events."""
    analysis = log_server.analyze_auth_log("success_after_failures.log")
    ids = analysis["detection"]["findings"][0]["supporting_event_ids"]
    result = log_server.get_log_evidence("success_after_failures.log", [ids[0], ids[0], "evt-000000000000000000000000"])
    assert result["ok"] is True
    assert len(result["events"]) == 1
    assert result["events"][0]["event_id"] == ids[0]
    assert result["not_found_event_ids"] == ["evt-000000000000000000000000"]
    assert "raw" not in json.dumps(result).lower()
    assert size(result) <= log_server.RESPONSE_LIMIT_BYTES
    assert log_server.get_log_evidence("clean.log", [])["error"]["code"] == "invalid_event_ids"
    assert log_server.get_log_evidence("clean.log", ["bad"])["error"]["code"] == "invalid_event_id"
    assert log_server.get_log_evidence("clean.log", [ids[0]] * 11)["error"]["code"] == "too_many_event_ids"


def test_large_analysis_response_reports_accurate_reduction(tmp_path: Path, monkeypatch) -> None:
    """Large finding collections are reduced without changing aggregate counts."""
    root = tmp_path / "fixtures"
    root.mkdir()
    lines = []
    for burst in range(100):
        base = datetime(2026, 11, 2, tzinfo=timezone.utc) + timedelta(minutes=burst * 20)
        for offset in range(2):
            timestamp = (base + timedelta(minutes=offset)).isoformat().replace("+00:00", "Z")
            lines.append(
                f"{timestamp} host sshd[{burst * 2 + offset}]: Failed password for user{burst} "
                f"from 192.0.2.10 port 22 ssh2"
            )
    (root / "clean.log").write_text("\n".join(lines), encoding="utf-8")
    monkeypatch.setattr(log_server, "FIXTURE_DIRECTORY", root)
    result = log_server.analyze_auth_log("clean.log", threshold=2)
    assert result["ok"] is True
    assert result["response_truncated"] is True
    assert result["detection"]["finding_count"] == 100
    assert result["omitted_finding_count"] + len(result["detection"]["findings"]) == 100
    assert result["detection"]["complete"] is False
    assert size(result) <= log_server.RESPONSE_LIMIT_BYTES


def test_oversized_fixture_preserves_incomplete_parser_state(tmp_path: Path, monkeypatch) -> None:
    """The server does not read beyond one byte past the parser input limit."""
    root = tmp_path / "fixtures"
    root.mkdir()
    (root / "clean.log").write_bytes(b"x" * (MAX_INPUT_BYTES + 100))
    monkeypatch.setattr(log_server, "FIXTURE_DIRECTORY", root)
    result = log_server.analyze_auth_log("clean.log")
    assert result["ok"] is True
    assert result["parser"]["complete"] is False
    assert result["detection"]["complete"] is False
    assert result["detection"]["finding_count"] == 0


async def _protocol_round_trip() -> tuple[list[str], dict[str, dict], dict[str, str], dict, dict, dict, dict, dict]:
    """Launch the actual module over STDIO and exercise all registered tools."""
    server = StdioServerParameters(
        command=sys.executable,
        args=["-m", "servers.log_server"],
        cwd=FINAL,
    )
    async with stdio_client(server) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await asyncio.wait_for(session.initialize(), timeout=10)
            tools = await asyncio.wait_for(session.list_tools(), timeout=10)
            analysis = await asyncio.wait_for(
                session.call_tool("analyze_auth_log", {"log_name": "success_after_failures.log"}), timeout=10
            )
            analysis_payload = analysis.structuredContent
            inventory = await asyncio.wait_for(session.call_tool("list_fixture_logs", {}), timeout=10)
            evidence = await asyncio.wait_for(
                session.call_tool(
                    "get_log_evidence",
                    {
                        "log_name": "success_after_failures.log",
                        "event_ids": [
                            analysis_payload["detection"]["findings"][0]["supporting_event_ids"][0]
                        ],
                    },
                ),
                timeout=10,
            )
            invalid = await asyncio.wait_for(
                session.call_tool("analyze_auth_log", {"log_name": "../clean.log"}), timeout=10
            )
            invalid_type = await asyncio.wait_for(
                session.call_tool("analyze_auth_log", {"log_name": "clean.log", "threshold": "bad"}),
                timeout=10,
            )
            names = [tool.name for tool in tools.tools]
            schemas = {tool.name: tool.inputSchema for tool in tools.tools}
            descriptions = {tool.name: tool.description for tool in tools.tools}
            return (
                names,
                schemas,
                descriptions,
                analysis.model_dump(mode="json"),
                inventory.model_dump(mode="json"),
                evidence.model_dump(mode="json"),
                invalid.model_dump(mode="json"),
                invalid_type.model_dump(mode="json"),
            )


def test_real_mcp_stdio_integration() -> None:
    """The installed SDK can initialize, discover, invoke, and shut down cleanly."""
    names, schemas, descriptions, analysis, inventory, evidence, invalid, invalid_type = asyncio.run(
        _protocol_round_trip()
    )
    assert names == ["list_fixture_logs", "analyze_auth_log", "get_log_evidence"]
    assert all(descriptions[name] for name in names)
    assert set(schemas["list_fixture_logs"]["properties"]) == set()
    assert set(schemas["analyze_auth_log"]["properties"]) == {
        "log_name", "threshold", "window_minutes"
    }
    assert schemas["analyze_auth_log"]["properties"]["threshold"]["default"] == 3
    assert schemas["analyze_auth_log"]["properties"]["window_minutes"]["default"] == 15
    assert set(schemas["get_log_evidence"]["properties"]) == {"log_name", "event_ids"}
    assert analysis["structuredContent"]["ok"] is True
    assert analysis["structuredContent"]["detection"]["finding_count"] == 2
    assert len(inventory["structuredContent"]["fixtures"]) == 6
    assert evidence["structuredContent"]["ok"] is True
    assert len(evidence["structuredContent"]["events"]) == 1
    assert invalid["structuredContent"]["ok"] is False
    assert invalid_type["isError"] is True
    assert "Traceback" not in json.dumps(invalid)
