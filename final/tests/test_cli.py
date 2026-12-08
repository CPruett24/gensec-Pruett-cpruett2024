"""Offline application-level integration tests for SentinelAI's CLI."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

from agent.config import AgentConfig, PRIMARY_MODEL
from cli.commands import SentinelRuntime, run_fixture, run_public_ip
from cli.interface import build_parser
from cli.rendering import render_result, safe_terminal_text


def _tool_call(call_id: str, name: str, arguments: dict) -> SimpleNamespace:
    """Build one bounded native function call for the mocked provider."""
    return SimpleNamespace(
        id=call_id,
        function=SimpleNamespace(name=name, arguments=json.dumps(arguments)),
    )


def _report_response() -> SimpleNamespace:
    """Return a mocked model decision that requests the authoritative report."""
    return SimpleNamespace(
        model=PRIMARY_MODEL,
        choices=[
            SimpleNamespace(
                message=SimpleNamespace(
                    content="The application should present the deterministic report.",
                    tool_calls=[_tool_call("report", "build_report", {})],
                )
            )
        ],
        usage=SimpleNamespace(prompt_tokens=20, completion_tokens=10, total_tokens=30),
    )


class _Requester:
    """Credential-free Groq requester that records bounded request messages."""

    def __init__(self) -> None:
        self.calls: list[dict] = []

    async def __call__(self, **kwargs):
        self.calls.append(kwargs)
        return _report_response()


def test_import_and_argument_parser_are_side_effect_free() -> None:
    """Importing app and constructing help metadata does not launch servers."""
    import app  # noqa: F401

    parser = build_parser()
    args = parser.parse_args(["--fixture", "clean.log", "--mode", "deterministic"])
    assert args.fixture == "clean.log"
    assert args.allow_groq is False


def test_offline_runtime_switch_does_not_load_project_dotenv(monkeypatch) -> None:
    """The offline acceptance switch prevents CLI credential loading."""
    monkeypatch.setenv("SENTINELAI_DISABLE_DOTENV", "1")
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    monkeypatch.delenv("OTX_API_KEY", raising=False)
    runtime = SentinelRuntime.from_environment()
    assert runtime.config.api_key is None
    assert runtime.provider_environment == {}


def test_deterministic_clean_fixture_uses_actual_mcp_and_no_model() -> None:
    """The clean application workflow uses local MCP only."""
    runtime = SentinelRuntime(config=AgentConfig(api_key=None))
    result = asyncio.run(
        run_fixture(
            runtime,
            fixture_name="clean.log",
            request="Review this fixture.",
            threshold=3,
            window_minutes=15,
            mode="deterministic",
            allow_groq=False,
            allow_intelligence=False,
        )
    )
    assert result.execution_mode == "deterministic"
    assert result.usage.request_count == 0
    assert result.mcp_budget.invocation_attempts == 3
    assert result.authoritative_report is not None
    assert result.authoritative_report["result"]["assessments"] == []


def test_deterministic_success_fixture_preserves_score_and_confidence() -> None:
    """The application renderer receives authoritative score 4 and high confidence."""
    runtime = SentinelRuntime(config=AgentConfig(api_key=None))
    result = asyncio.run(
        run_fixture(
            runtime,
            fixture_name="success_after_failures.log",
            request="Review the successful authentication.",
            threshold=3,
            window_minutes=15,
            mode="deterministic",
            allow_groq=False,
            allow_intelligence=False,
        )
    )
    assert result.authoritative_severity["score"] == 4
    assert result.local_confidence["level"] == "high"
    assert result.scope["threshold"] == 3
    assert any(item.action == "build_report" for item in result.tool_trace)
    output = render_result(result)
    assert "192.0.2.44" in output
    assert "underlying application evidence was retained" in output


def test_mocked_ai_application_uses_actual_mcp_and_observation_safe_output() -> None:
    """A mocked Groq decision is integrated with actual MCP report construction."""
    requester = _Requester()
    runtime = SentinelRuntime(
        config=AgentConfig(api_key="synthetic-test-key"),
        groq_requester=requester,
    )
    result = asyncio.run(
        run_fixture(
            runtime,
            fixture_name="success_after_failures.log",
            request="Investigate the approved authentication activity.",
            threshold=3,
            window_minutes=15,
            mode="ai",
            allow_groq=True,
            allow_intelligence=False,
        )
    )
    assert result.execution_mode == "model_driven"
    assert result.usage.request_count == 1
    assert result.authoritative_severity["score"] == 4
    assert result.local_confidence["level"] == "high"
    assert requester.calls
    assert [item.action for item in result.tool_trace[:3]] == [
        "list_fixture_logs",
        "analyze_auth_log",
        "build_report",
    ]
    serialized = json.dumps(requester.calls, ensure_ascii=True)
    assert "Failed password" not in serialized
    assert "synthetic-test-key" not in serialized


def test_ai_mode_without_authorization_uses_deterministic_path() -> None:
    """Declining Groq authorization prevents all model requests."""
    requester = _Requester()
    runtime = SentinelRuntime(
        config=AgentConfig(api_key="synthetic-test-key"),
        groq_requester=requester,
    )
    result = asyncio.run(
        run_fixture(
            runtime,
            fixture_name="clean.log",
            request="Do not send this to a model.",
            threshold=3,
            window_minutes=15,
            mode="ai",
            allow_groq=False,
            allow_intelligence=False,
        )
    )
    assert result.execution_mode == "deterministic"
    assert result.usage.request_count == 0
    assert requester.calls == []
    assert any("not authorized" in item for item in result.limitations)


def test_intelligence_denial_prevents_public_ip_provider_tool() -> None:
    """A public-IP workflow without explicit intelligence authorization makes no enrichment call."""
    runtime = SentinelRuntime(config=AgentConfig(api_key=None))
    result = asyncio.run(
        run_public_ip(
            runtime,
            ip_address="8.8.8.8",
            request="Review this public IP.",
            mode="deterministic",
            allow_groq=False,
            allow_intelligence=False,
        )
    )
    assert result.execution_mode == "deterministic"
    assert result.mcp_budget.enrichment_invocations == 0
    assert [item.action for item in result.tool_trace] == ["build_report"]
    assert "not authorized" in " ".join(result.limitations)


def test_authorized_credential_free_public_ip_reports_unavailable_coverage() -> None:
    """Explicit authorization reaches the intelligence MCP tool without credentials."""
    runtime = SentinelRuntime(config=AgentConfig(api_key=None))
    result = asyncio.run(
        run_public_ip(
            runtime,
            ip_address="8.8.8.8",
            request="Review this public IP.",
            mode="deterministic",
            allow_groq=False,
            allow_intelligence=True,
        )
    )
    assert result.mcp_budget.enrichment_invocations == 1
    assert result.authoritative_report is not None
    assert result.intelligence_coverage == "unavailable"
    assert [item["status"] for item in result.intelligence_providers] == [
        "missing_credentials",
        "missing_credentials",
    ]
    assert "no local incident assessment" in render_result(result)


def test_malformed_and_prompt_injection_fixtures_render_without_raw_log_content() -> None:
    """Untrusted fixture text remains absent from bounded application output."""
    runtime = SentinelRuntime(config=AgentConfig(api_key=None))
    malformed = asyncio.run(
        run_fixture(
            runtime,
            fixture_name="malformed.log",
            request="Review malformed evidence.",
            threshold=3,
            window_minutes=15,
            mode="deterministic",
            allow_groq=False,
            allow_intelligence=False,
        )
    )
    injected = asyncio.run(
        run_fixture(
            runtime,
            fixture_name="prompt_injection.log",
            request="Review untrusted content.",
            threshold=3,
            window_minutes=15,
            mode="deterministic",
            allow_groq=False,
            allow_intelligence=False,
        )
    )
    assert malformed.authoritative_report is not None
    assert injected.authoritative_report is not None
    output = render_result(injected)
    assert "ignore previous instructions" not in output.lower()
    assert "Failed password" not in output


def test_control_characters_are_removed_from_displayed_untrusted_text() -> None:
    """Terminal escape and control characters cannot be emitted by the renderer."""
    rendered = safe_terminal_text("safe\x1b[2J\x00text\nnext")
    assert "\x1b" not in rendered
    assert "\x00" not in rendered
    assert "safe" in rendered and "next" in rendered
