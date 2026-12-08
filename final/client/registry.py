"""Fixed application-owned registry and contract checks for approved MCP tools."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


class RegistryError(ValueError):
    """Sanitized registry or discovered-tool contract failure."""


@dataclass(frozen=True, slots=True)
class ServerSpec:
    """Approved local module and exact tool set for one server."""

    server_id: str
    module: str
    tools: tuple[str, ...]


APPROVED_SERVERS = (
    ServerSpec(
        "log-analysis",
        "servers.log_server",
        ("list_fixture_logs", "analyze_auth_log", "get_log_evidence"),
    ),
    ServerSpec("threat-intelligence", "servers.intelligence_server", ("enrich_public_ip",)),
    ServerSpec(
        "evidence-correlation",
        "servers.correlation_server",
        ("correlate_auth_evidence", "calculate_severity", "build_report"),
    ),
)
APPROVED_TOOLS = tuple(tool for server in APPROVED_SERVERS for tool in server.tools)
_SERVER_BY_ID = {server.server_id: server for server in APPROVED_SERVERS}
_TOOL_TO_SERVER = {
    tool: server.server_id for server in APPROVED_SERVERS for tool in server.tools
}
_MODEL_DESCRIPTIONS = {
    "list_fixture_logs": "List approved synthetic authentication fixtures.",
    "analyze_auth_log": "Analyze one approved fixture with bounded deterministic detection.",
    "get_log_evidence": "Retrieve up to ten validated supporting authentication events.",
    "enrich_public_ip": "Enrich one locally authorized public IP with normalized read-only intelligence.",
    "correlate_auth_evidence": "Correlate application-retained evidence by canonical source IP.",
    "calculate_severity": "Recompute deterministic severity for an active investigation source IP.",
    "build_report": "Build a deterministic structured report for an active investigation.",
}


@dataclass(frozen=True, slots=True)
class LoadedToolDescription:
    """Small application-owned description safe for future model selection."""

    server_id: str
    tool_name: str
    description: str


def server_spec(server_id: str) -> ServerSpec:
    """Return an approved server or a sanitized error."""
    if not isinstance(server_id, str) or server_id not in _SERVER_BY_ID:
        raise RegistryError("unknown approved server")
    return _SERVER_BY_ID[server_id]


def server_for_tool(tool_name: str) -> ServerSpec:
    """Return the fixed server mapping for one approved tool."""
    if not isinstance(tool_name, str) or tool_name not in _TOOL_TO_SERVER:
        raise RegistryError("unknown approved tool")
    return _SERVER_BY_ID[_TOOL_TO_SERVER[tool_name]]


def model_tool_descriptions() -> tuple[LoadedToolDescription, ...]:
    """Return concise descriptions without server-supplied unrestricted text."""
    return tuple(
        LoadedToolDescription(
            server_id=_TOOL_TO_SERVER[tool],
            tool_name=tool,
            description=_MODEL_DESCRIPTIONS[tool],
        )
        for tool in APPROVED_TOOLS
    )


def _properties(schema: dict[str, Any]) -> dict[str, Any]:
    """Extract a JSON-schema properties mapping or reject the schema."""
    if not isinstance(schema, dict) or schema.get("type") != "object":
        raise RegistryError("incompatible MCP input schema")
    properties = schema.get("properties")
    if not isinstance(properties, dict):
        raise RegistryError("incompatible MCP input schema")
    required = schema.get("required", [])
    if not isinstance(required, list) or any(not isinstance(item, str) for item in required):
        raise RegistryError("incompatible MCP required arguments")
    return properties


def _require_property(schema: dict[str, Any], name: str, expected_type: str) -> None:
    """Check one required primitive property without trusting descriptions."""
    properties = _properties(schema)
    value = properties.get(name)
    if not isinstance(value, dict) or value.get("type") != expected_type:
        raise RegistryError("incompatible MCP argument type")
    if name not in schema.get("required", []):
        raise RegistryError("incompatible MCP required argument")


def _validate_tool_schema(tool_name: str, schema: dict[str, Any]) -> None:
    """Validate the relevant exact top-level contract for an approved tool."""
    properties = _properties(schema)
    required = set(schema.get("required", []))
    if tool_name == "list_fixture_logs":
        if properties or required:
            raise RegistryError("incompatible list-fixture schema")
        return
    if tool_name == "analyze_auth_log":
        if set(properties) != {"log_name", "threshold", "window_minutes"} or required != {"log_name"}:
            raise RegistryError("incompatible log-analysis schema")
        _require_property(schema, "log_name", "string")
        _require_property(schema, "threshold", "integer") if "threshold" in required else None
        _require_property(schema, "window_minutes", "integer") if "window_minutes" in required else None
        if properties["threshold"].get("type") != "integer" or properties["window_minutes"].get("type") != "integer":
            raise RegistryError("incompatible log-analysis argument type")
        return
    if tool_name == "get_log_evidence":
        if set(properties) != {"log_name", "event_ids"} or required != {"log_name", "event_ids"}:
            raise RegistryError("incompatible evidence schema")
        _require_property(schema, "log_name", "string")
        event_ids = properties["event_ids"]
        if not isinstance(event_ids, dict) or event_ids.get("type") != "array":
            raise RegistryError("incompatible evidence argument type")
        return
    if tool_name == "enrich_public_ip":
        if set(properties) != {"ip_address"} or required != {"ip_address"}:
            raise RegistryError("incompatible intelligence schema")
        _require_property(schema, "ip_address", "string")
        return
    if tool_name in {"correlate_auth_evidence", "build_report"}:
        if set(properties) != {"investigation"} or required != {"investigation"}:
            raise RegistryError("incompatible correlation schema")
        investigation = properties["investigation"]
        if not isinstance(investigation, dict) or not (
            investigation.get("$ref") or investigation.get("type") == "object"
        ):
            raise RegistryError("incompatible correlation investigation argument")
        return
    if tool_name == "calculate_severity":
        if set(properties) != {"investigation", "source_ip"} or required != {
            "investigation",
            "source_ip",
        }:
            raise RegistryError("incompatible severity schema")
        investigation = properties["investigation"]
        if not isinstance(investigation, dict) or not investigation.get("$ref"):
            raise RegistryError("incompatible severity investigation argument")
        _require_property(schema, "source_ip", "string")
        return
    raise RegistryError("unknown approved tool")


def validate_discovered_tools(server_id: str, tools: list[Any]) -> tuple[LoadedToolDescription, ...]:
    """Require the exact approved tool inventory and relevant schemas."""
    spec = server_spec(server_id)
    names = [getattr(tool, "name", None) for tool in tools]
    if any(not isinstance(name, str) for name in names) or len(names) != len(set(names)):
        raise RegistryError("duplicate or malformed MCP tool registration")
    if set(names) != set(spec.tools):
        raise RegistryError("MCP tool inventory does not match the approved registry")
    for tool in tools:
        _validate_tool_schema(tool.name, getattr(tool, "inputSchema", None))
    return tuple(
        LoadedToolDescription(server_id=server_id, tool_name=name, description=_MODEL_DESCRIPTIONS[name])
        for name in spec.tools
    )


def validate_tool_arguments(tool_name: str, arguments: dict[str, Any]) -> None:
    """Reject generic, malformed, or oversized arguments before an MCP call."""
    if tool_name not in APPROVED_TOOLS or not isinstance(arguments, dict):
        raise RegistryError("invalid approved tool arguments")
    expected = {
        "list_fixture_logs": set(),
        "analyze_auth_log": {"log_name", "threshold", "window_minutes"},
        "get_log_evidence": {"log_name", "event_ids"},
        "enrich_public_ip": {"ip_address"},
        "correlate_auth_evidence": {"investigation"},
        "calculate_severity": {"investigation", "source_ip"},
        "build_report": {"investigation"},
    }[tool_name]
    if set(arguments) != expected:
        raise RegistryError("invalid approved tool arguments")
    if len(str(arguments).encode("utf-8")) > 128 * 1024:
        raise RegistryError("tool arguments exceed the client limit")
