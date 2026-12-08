"""Async official-SDK MCP transport for the fixed local SentinelAI servers."""

from __future__ import annotations

import asyncio
from contextlib import AsyncExitStack
import json
import os
from pathlib import Path
import re
import sys
from typing import Any, Mapping

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from client.models import ClientToolResult
from client.registry import (
    LoadedToolDescription,
    RegistryError,
    ServerSpec,
    server_for_tool,
    validate_discovered_tools,
    validate_tool_arguments,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]
INITIALIZE_TIMEOUT_SECONDS = 10.0
DISCOVERY_TIMEOUT_SECONDS = 10.0
TOOL_CALL_TIMEOUT_SECONDS = 10.0
RESPONSE_LIMIT_BYTES = 4096
_ALLOWED_PROVIDER_ENVIRONMENT = frozenset({"ABUSEIPDB_API_KEY", "OTX_API_KEY"})


class MCPClientError(RuntimeError):
    """Sanitized client lifecycle or transport failure."""


def _safe_environment(
    server: ServerSpec,
    provider_environment: Mapping[str, str] | None,
    use_project_dotenv: bool,
) -> dict[str, str]:
    """Build a minimal subprocess environment without reading credentials."""
    environment = {
        "PATH": os.environ.get("PATH", ""),
        "SystemRoot": os.environ.get("SystemRoot", ""),
        "PYTHONIOENCODING": "utf-8",
        "PYTHONUNBUFFERED": "1",
    }
    if server.server_id == "threat-intelligence":
        if not use_project_dotenv:
            environment["SENTINELAI_DISABLE_DOTENV"] = "1"
        if provider_environment is not None:
            for key in provider_environment:
                if key not in _ALLOWED_PROVIDER_ENVIRONMENT:
                    raise MCPClientError("unsupported provider environment variable")
                value = provider_environment[key]
                if not isinstance(value, str) or len(value) > 512:
                    raise MCPClientError("invalid provider environment variable")
                environment[key] = value
    return environment


def _serialized_size(payload: dict[str, Any]) -> int:
    """Measure compact structured JSON without exposing its content."""
    return len(json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("utf-8"))


class MCPClient:
    """Lifecycle-managed client for exactly the three approved STDIO servers."""

    def __init__(
        self,
        *,
        provider_environment: Mapping[str, str] | None = None,
        use_project_dotenv: bool = False,
        initialize_timeout: float = INITIALIZE_TIMEOUT_SECONDS,
        discovery_timeout: float = DISCOVERY_TIMEOUT_SECONDS,
        tool_timeout: float = TOOL_CALL_TIMEOUT_SECONDS,
    ) -> None:
        if provider_environment is not None and not isinstance(provider_environment, Mapping):
            raise MCPClientError("provider environment must be a mapping")
        self._provider_environment = dict(provider_environment or {})
        self._use_project_dotenv = use_project_dotenv
        self._initialize_timeout = initialize_timeout
        self._discovery_timeout = discovery_timeout
        self._tool_timeout = tool_timeout
        self._exit_stack: AsyncExitStack | None = None
        self._sessions: dict[str, ClientSession] = {}
        self._tools: dict[str, LoadedToolDescription] = {}
        self._closed = False

    async def __aenter__(self) -> "MCPClient":
        await self.connect()
        return self

    async def __aexit__(self, exc_type, exc_value, traceback) -> None:
        await self.close()

    @property
    def connected(self) -> bool:
        """Whether all approved sessions completed initialization and discovery."""
        return self._exit_stack is not None and not self._closed and len(self._sessions) == 3

    async def connect(self) -> tuple[LoadedToolDescription, ...]:
        """Start, initialize, and validate all approved local servers."""
        if self.connected:
            return tuple(self._tools.values())
        if self._exit_stack is not None:
            await self.close()
        self._exit_stack = AsyncExitStack()
        self._closed = False
        try:
            for server in self._approved_server_specs():
                await self._connect_server(server)
        except asyncio.CancelledError:
            await self.close()
            raise
        except Exception as error:
            await self.close()
            if isinstance(error, MCPClientError):
                raise
            if isinstance(error, RegistryError):
                raise MCPClientError(str(error)) from None
            raise MCPClientError("approved MCP server startup failed") from None
        return tuple(self._tools.values())

    @staticmethod
    def _approved_server_specs() -> tuple[ServerSpec, ...]:
        """Import the fixed registry without allowing runtime registration."""
        from client.registry import APPROVED_SERVERS

        return APPROVED_SERVERS

    async def _connect_server(self, server: ServerSpec) -> None:
        """Own one server's transport and session through the shared exit stack."""
        if self._exit_stack is None:
            raise MCPClientError("MCP client is not ready")
        environment = _safe_environment(
            server, self._provider_environment, self._use_project_dotenv
        )
        parameters = StdioServerParameters(
            command=sys.executable,
            args=["-m", server.module],
            cwd=str(PROJECT_ROOT),
            env=environment,
        )
        try:
            read_stream, write_stream = await self._exit_stack.enter_async_context(
                stdio_client(parameters)
            )
            session = await self._exit_stack.enter_async_context(
                ClientSession(read_stream, write_stream)
            )
            await asyncio.wait_for(session.initialize(), timeout=self._initialize_timeout)
            discovered = await asyncio.wait_for(
                session.list_tools(), timeout=self._discovery_timeout
            )
            descriptions = validate_discovered_tools(server.server_id, list(discovered.tools))
        except asyncio.CancelledError:
            raise
        except (asyncio.TimeoutError, OSError):
            raise MCPClientError("approved MCP server initialization failed or timed out") from None
        except RegistryError:
            raise
        except Exception:
            raise MCPClientError("approved MCP server initialization failed") from None
        self._sessions[server.server_id] = session
        self._tools.update({item.tool_name: item for item in descriptions})

    async def close(self) -> None:
        """Close all sessions and subprocess transports exactly once."""
        if self._closed and self._exit_stack is None:
            return
        self._closed = True
        self._sessions.clear()
        self._tools.clear()
        stack, self._exit_stack = self._exit_stack, None
        if stack is not None:
            try:
                await stack.aclose()
            except asyncio.CancelledError:
                raise
            except Exception:
                # Transport-specific cleanup errors are not safe to expose.
                pass

    def tool_descriptions(self) -> tuple[LoadedToolDescription, ...]:
        """Return discovered application-owned descriptions after connection."""
        if not self.connected:
            raise MCPClientError("MCP client is not connected")
        return tuple(self._tools[name] for name in self._tools)

    async def _invoke_approved_tool(
        self, tool_name: str, arguments: dict[str, Any]
    ) -> ClientToolResult:
        """Invoke one registry-approved tool with bounded, sanitized handling.

        This low-level method is intentionally not an LLM tool interface.
        Higher-level execution methods construct its arguments from validated
        in-memory evidence and enforce investigation budgets.
        """
        if not self.connected:
            raise MCPClientError("MCP client is not connected")
        try:
            validate_tool_arguments(tool_name, arguments)
            server = server_for_tool(tool_name)
        except RegistryError as error:
            raise MCPClientError(str(error)) from None
        session = self._sessions.get(server.server_id)
        if session is None:
            raise MCPClientError("approved MCP server session is unavailable")
        try:
            response = await asyncio.wait_for(
                session.call_tool(tool_name, arguments), timeout=self._tool_timeout
            )
        except asyncio.CancelledError:
            raise
        except asyncio.TimeoutError:
            return ClientToolResult(
                server_id=server.server_id,
                tool_name=tool_name,
                ok=False,
                error_category="timeout",
                error_message="Approved MCP tool call timed out.",
            )
        except Exception:
            return ClientToolResult(
                server_id=server.server_id,
                tool_name=tool_name,
                ok=False,
                error_category="transport_failure",
                error_message="Approved MCP tool call failed.",
            )
        structured = getattr(response, "structuredContent", None)
        if structured is None:
            structured = getattr(response, "structured_content", None)
        if not isinstance(structured, dict):
            return ClientToolResult(
                server_id=server.server_id,
                tool_name=tool_name,
                ok=False,
                error_category="malformed_response",
                error_message="Approved MCP tool returned no structured result.",
            )
        try:
            oversized = _serialized_size(structured) > RESPONSE_LIMIT_BYTES
        except (TypeError, ValueError):
            oversized = False
            malformed = True
        else:
            malformed = False
        if malformed:
            return ClientToolResult(
                server_id=server.server_id,
                tool_name=tool_name,
                ok=False,
                error_category="malformed_response",
                error_message="Approved MCP tool returned malformed structured data.",
            )
        if oversized:
            return ClientToolResult(
                server_id=server.server_id,
                tool_name=tool_name,
                ok=False,
                error_category="response_too_large",
                error_message="Approved MCP response exceeded the client limit.",
            )
        is_error = bool(getattr(response, "isError", False))
        if is_error or structured.get("ok") is False:
            error = structured.get("error")
            category = error.get("code") if isinstance(error, dict) else "mcp_error"
            if not isinstance(category, str) or re.fullmatch(r"[a-z0-9_]{1,64}", category) is None:
                category = "mcp_error"
            return ClientToolResult(
                server_id=server.server_id,
                tool_name=tool_name,
                ok=False,
                structured_content=None,
                error_category=category,
                error_message="Approved MCP tool returned a controlled error.",
                response_truncated=bool(structured.get("response_truncated", False)),
                complete=structured.get("complete") if isinstance(structured.get("complete"), bool) else None,
                limitations=_bounded_limitations(structured.get("limitations")),
            )
        return ClientToolResult(
            server_id=server.server_id,
            tool_name=tool_name,
            ok=True,
            structured_content=structured,
            response_truncated=bool(structured.get("response_truncated", False)),
            complete=structured.get("complete") if isinstance(structured.get("complete"), bool) else None,
            limitations=_bounded_limitations(structured.get("limitations")),
        )


def _bounded_limitations(value: Any) -> list[str]:
    """Keep only bounded server limitation strings and never expose raw content."""
    if not isinstance(value, list):
        return []
    return [item for item in value[:10] if isinstance(item, str) and len(item) <= 240]
