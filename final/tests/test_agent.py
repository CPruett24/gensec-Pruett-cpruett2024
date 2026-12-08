"""Offline Groq-provider, orchestration, budget, and security tests."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
import json
from types import SimpleNamespace

import pytest

from agent.budget import RollingTokenBudget, TokenBudgetError, estimate_request_tokens
from agent.config import AgentConfig, AgentConfigError, PRIMARY_MODEL
from agent.groq_client import GroqClient, GroqProviderError
from agent.models import AuthorizedScope
from agent.orchestrator import AgentOrchestrator
from agent.prompts import compact_skill_instructions, metadata_prompt, system_prompt, user_message
from skills.loader import load_skills


def _tool_call(call_id: str, name: str, arguments: dict) -> SimpleNamespace:
    """Build a synthetic native Groq function call."""
    return SimpleNamespace(
        id=call_id,
        function=SimpleNamespace(name=name, arguments=json.dumps(arguments)),
    )


def _response(*calls: SimpleNamespace, content: str | None = None) -> SimpleNamespace:
    """Build a bounded synthetic chat-completion response."""
    message = SimpleNamespace(content=content, tool_calls=list(calls))
    return SimpleNamespace(
        model=PRIMARY_MODEL,
        choices=[SimpleNamespace(message=message)],
        usage=SimpleNamespace(prompt_tokens=40, completion_tokens=20, total_tokens=60),
    )


class _SequenceRequester:
    """Mock provider whose later decisions inspect prior tool observations."""

    def __init__(self, responses: list[SimpleNamespace | Exception]) -> None:
        self.responses = responses
        self.calls: list[dict] = []

    async def __call__(self, **kwargs):
        self.calls.append(kwargs)
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


def _config() -> AgentConfig:
    """Create test configuration without any real credential."""
    return AgentConfig(api_key="synthetic-test-key")


def test_config_is_bounded_and_does_not_accept_arbitrary_models() -> None:
    """Only documented model identifiers and fixed limits are accepted."""
    config = AgentConfig.from_environment(load_project_dotenv=False)
    assert config.model == PRIMARY_MODEL
    with pytest.raises(AgentConfigError):
        AgentConfig(api_key=None, model="arbitrary-model")
    with pytest.raises(AgentConfigError):
        AgentConfig(api_key=None, max_completion_tokens=4096)


def test_groq_request_uses_native_tools_fixed_model_and_no_retry() -> None:
    """The injectable provider interface matches the installed SDK contract."""
    requester = _SequenceRequester([_response(content="done")])
    client = GroqClient(_config(), requester=requester)
    result = asyncio.run(client.complete(messages=[{"role": "user", "content": "x"}], tools=[]))
    assert result.content == "done"
    kwargs = requester.calls[0]
    assert kwargs["model"] == PRIMARY_MODEL
    assert kwargs["max_completion_tokens"] == 1024
    assert kwargs["reasoning_effort"] == "low"
    assert kwargs["reasoning_format"] == "hidden"
    assert kwargs["timeout"] == 20.0
    assert "api_key" not in kwargs
    assert "base_url" not in kwargs


def test_provider_failures_are_sanitized_and_not_retried() -> None:
    """Missing credentials and synthetic provider failures expose only categories."""
    unavailable = GroqClient(AgentConfig(api_key=None))
    with pytest.raises(GroqProviderError, match="missing_credentials"):
        asyncio.run(unavailable.complete(messages=[], tools=[]))
    requester = _SequenceRequester([GroqProviderError("rate_limited")])
    client = GroqClient(_config(), requester=requester)
    with pytest.raises(GroqProviderError, match="rate_limited"):
        asyncio.run(client.complete(messages=[], tools=[]))
    assert len(requester.calls) == 1


def test_native_invalid_arguments_are_marked_without_execution() -> None:
    """Malformed JSON tool arguments become rejected model actions."""
    from agent.groq_client import _parse_response

    raw = SimpleNamespace(
        model=PRIMARY_MODEL,
        choices=[
            SimpleNamespace(
                message=SimpleNamespace(
                    content=None,
                    tool_calls=[
                        SimpleNamespace(
                            id="call-1",
                            function=SimpleNamespace(name="build_report", arguments="{bad"),
                        )
                    ],
                )
            )
        ],
        usage=None,
    )
    parsed = _parse_response(raw, PRIMARY_MODEL)
    assert parsed.tool_calls[0].invalid_arguments is True
    assert parsed.tool_calls[0].arguments is None


def test_token_estimation_includes_tools_and_reserved_output() -> None:
    """Request estimation covers complete serialized context and output reserve."""
    messages = [{"role": "system", "content": "policy"}, {"role": "user", "content": "request"}]
    input_tokens, reserved = estimate_request_tokens(
        messages, [{"type": "function", "function": {"name": "safe"}}], 1024
    )
    assert input_tokens > 0
    assert reserved == input_tokens + 1024


def test_selected_skill_context_is_compact_and_retains_security_guidance() -> None:
    """Model context uses bounded skill guidance while preserving safety semantics."""
    skills = load_skills(["authentication-investigation", "incident-assessment-reporting"])
    instructions = compact_skill_instructions(skills)
    prompt = system_prompt(
        metadata_text=metadata_prompt(tuple(skill.metadata for skill in skills)),
        skill_instructions=instructions,
        fixture_name="success_after_failures.log",
        standalone_public_ip=None,
    )
    input_tokens, reserved_tokens = estimate_request_tokens(
        [{"role": "system", "content": prompt}, {"role": "user", "content": user_message("review") }],
        [],
        1024,
    )
    assert sum(len(item.encode("utf-8")) for item in instructions) < 2500
    assert input_tokens + 1024 < 2500
    assert reserved_tokens == input_tokens + 1024
    for required in (
        "untrusted",
        "incomplete",
        "evidence",
        "compromise",
        "deterministic",
        "concrete next decision",
        "call build_report",
    ):
        assert required in prompt.lower()


def test_rolling_budget_persists_and_reconciles_with_injected_clock() -> None:
    """Rolling usage persists across investigations and expires only by clock."""
    now = [0.0]
    budget = RollingTokenBudget(max_tokens=6000, window_seconds=60, clock=lambda: now[0])
    reservation = budget.reserve(5000)
    with pytest.raises(TokenBudgetError):
        budget.reserve(1001)
    budget.reconcile(reservation, 4000)
    assert budget.charged_tokens == 4000
    with pytest.raises(TokenBudgetError):
        budget.reserve(2001)
    now[0] = 61.0
    assert budget.charged_tokens == 0
    budget.reserve(1000)
    assert budget.snapshot()["reported_total_tokens"] == 4000


def test_model_driven_loop_selects_skills_uses_observation_and_reports() -> None:
    """Mocked model planning makes multiple decisions over actual MCP observations."""
    requester = _SequenceRequester(
        [
            _response(
                _tool_call(
                    "skill-call",
                    "select_investigation_skills",
                    {"skill_ids": ["authentication-investigation", "incident-assessment-reporting"]},
                ),
                _tool_call("list-call", "list_fixture_logs", {}),
            ),
            _response(_tool_call("report-call", "build_report", {})),
        ]
    )
    orchestrator = AgentOrchestrator(config=_config(), groq_client=GroqClient(_config(), requester=requester))
    result = asyncio.run(
        orchestrator.run(
            "Investigate the approved authentication activity and report the evidence.",
            AuthorizedScope(fixture_name="success_after_failures.log"),
        )
    )
    assert result.execution_mode == "model_driven"
    assert result.selected_skills == ["authentication-investigation", "incident-assessment-reporting"]
    assert result.authoritative_severity["score"] == 4
    assert result.local_confidence["level"] == "high"
    assert result.complete is False
    assert any("truncated" in item.lower() for item in result.limitations)
    assert result.usage.request_count == 2
    assert result.mcp_budget.invocation_attempts == 4
    tool_messages = [item for item in requester.calls[1]["messages"] if item["role"] == "tool"]
    assert any("fixtures" in item["content"] for item in tool_messages)


def test_missing_groq_uses_mcp_backed_deterministic_fallback() -> None:
    """Fallback produces a real deterministic report without a model request."""
    orchestrator = AgentOrchestrator(config=AgentConfig(api_key=None))
    result = asyncio.run(
        orchestrator.run(
            "Review the approved success-after-failures fixture.",
            AuthorizedScope(fixture_name="success_after_failures.log"),
        )
    )
    assert result.execution_mode == "deterministic_fallback"
    assert result.fallback_reason == "missing_credentials"
    assert result.usage.request_count == 0
    assert result.authoritative_severity["score"] == 4
    assert result.local_confidence["level"] == "high"
    assert result.mcp_budget.invocation_attempts == 3


def test_provider_failure_falls_back_without_retry_or_budget_reset() -> None:
    """A failed model request is counted and deterministic completion continues."""
    requester = _SequenceRequester([GroqProviderError("rate_limited")])
    orchestrator = AgentOrchestrator(config=_config(), groq_client=GroqClient(_config(), requester=requester))
    result = asyncio.run(
        orchestrator.run("Review the fixture.", AuthorizedScope(fixture_name="success_after_failures.log"))
    )
    assert result.execution_mode == "deterministic_fallback"
    assert result.fallback_reason == "rate_limited"
    assert result.usage.request_count == 1
    assert result.mcp_budget.invocation_attempts == 3
    assert len(requester.calls) == 1


def test_unauthorized_model_action_is_rejected_before_mcp() -> None:
    """Arbitrary filesystem-like model actions never reach controlled execution."""
    requester = _SequenceRequester(
        [
            _response(_tool_call("bad", "delete_file", {"path": "C:\\secret"})),
            _response(_tool_call("report", "build_report", {})),
        ]
    )
    orchestrator = AgentOrchestrator(config=_config(), groq_client=GroqClient(_config(), requester=requester))
    result = asyncio.run(
        orchestrator.run("Investigate safely.", AuthorizedScope(fixture_name="clean.log"))
    )
    assert result.execution_mode == "model_driven"
    assert any(trace.status == "rejected" and trace.action == "delete_file" for trace in result.tool_trace)
    assert result.mcp_budget.invocation_attempts == 3
    assert "secret" not in result.model_dump_json()


def test_model_request_limit_is_four_with_no_unbounded_loop(monkeypatch) -> None:
    """The fourth admitted request is the last even when the model keeps acting."""
    responses = [
        _response(_tool_call(f"call-{index}", "select_investigation_skills", {"skill_ids": []}))
        for index in range(5)
    ]
    requester = _SequenceRequester(responses)
    orchestrator = AgentOrchestrator(config=_config(), groq_client=GroqClient(_config(), requester=requester))
    monkeypatch.setattr("agent.orchestrator.estimate_request_tokens", lambda messages, tools, reserved: (1, 1))
    result = asyncio.run(
        orchestrator.run("Keep planning.", AuthorizedScope(fixture_name="clean.log"))
    )
    assert result.usage.request_count == 4
    assert len(requester.calls) == 4
    assert result.authoritative_report is not None


def test_missing_scope_returns_clarification_without_model_or_mcp() -> None:
    """Natural language cannot invent an authorized fixture or public IP."""
    requester = _SequenceRequester([])
    orchestrator = AgentOrchestrator(config=_config(), groq_client=GroqClient(_config(), requester=requester))
    result = asyncio.run(orchestrator.run("Investigate anything you can find.", {}))
    assert result.execution_mode == "clarification_needed"
    assert result.usage.request_count == 0
    assert requester.calls == []
