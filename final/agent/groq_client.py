"""Small bounded wrapper around the installed official Groq SDK."""

from __future__ import annotations

import json
from typing import Any, Awaitable, Callable

import groq
from groq import AsyncGroq

from agent.config import AgentConfig
from agent.models import ModelResponse, ModelToolCall


class GroqProviderError(RuntimeError):
    """Sanitized provider failure category with no raw exception content."""

    def __init__(self, category: str) -> None:
        super().__init__(category)
        self.category = category


Requester = Callable[..., Awaitable[Any]]


class GroqClient:
    """Credential-isolated native function-calling client with no retry loop."""

    def __init__(
        self,
        config: AgentConfig,
        *,
        requester: Requester | None = None,
    ) -> None:
        self.config = config
        self._sdk: AsyncGroq | None = None
        self._requester = requester
        if requester is None and config.api_key:
            self._sdk = AsyncGroq(
                api_key=config.api_key,
                timeout=config.request_timeout_seconds,
                max_retries=0,
            )
            self._requester = self._sdk.chat.completions.create

    @property
    def available(self) -> bool:
        """Whether a configured requester exists without revealing credentials."""
        return self._requester is not None

    async def aclose(self) -> None:
        """Close the SDK HTTP client when one was created."""
        if self._sdk is not None:
            await self._sdk.close()

    async def complete(
        self,
        *,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> ModelResponse:
        """Request one native function-calling completion with fixed parameters."""
        if self._requester is None:
            raise GroqProviderError("missing_credentials")
        try:
            response = await self._requester(
                model=self.config.model,
                messages=messages,
                tools=tools,
                tool_choice="auto",
                parallel_tool_calls=False,
                max_completion_tokens=self.config.max_completion_tokens,
                reasoning_effort=self.config.reasoning_effort,
                reasoning_format="hidden",
                timeout=self.config.request_timeout_seconds,
            )
        except GroqProviderError:
            raise
        except Exception as error:
            raise GroqProviderError(_provider_category(error)) from None
        return _parse_response(response, self.config.model)


def _provider_category(error: Exception) -> str:
    """Map SDK/network errors to a bounded category without echoing details."""
    status = getattr(error, "status_code", None)
    if status in (401, 403):
        return "authentication_failure" if status == 401 else "authorization_failure"
    if status == 429:
        return "rate_limited"
    if isinstance(error, getattr(groq, "APITimeoutError", ())):
        return "timeout"
    if isinstance(error, getattr(groq, "APIConnectionError", ())):
        return "network_failure"
    if isinstance(error, getattr(groq, "APIStatusError", ())):
        if status is not None and status >= 500:
            return "provider_failure"
        if status == 400:
            return "unsupported_request"
        return "provider_failure"
    return "provider_failure"


def _parse_response(response: Any, configured_model: str) -> ModelResponse:
    """Extract only bounded content, native calls, model, and usage."""
    choices = getattr(response, "choices", None)
    if not isinstance(choices, list) or not choices:
        raise GroqProviderError("malformed_response")
    message = getattr(choices[0], "message", None)
    if message is None:
        raise GroqProviderError("malformed_response")
    content = getattr(message, "content", None)
    if content is not None and not isinstance(content, str):
        raise GroqProviderError("malformed_response")
    if content is not None and len(content) > 12000:
        raise GroqProviderError("truncated_output")
    calls: list[ModelToolCall] = []
    raw_calls = getattr(message, "tool_calls", None) or []
    if not isinstance(raw_calls, list) or len(raw_calls) > 8:
        raise GroqProviderError("malformed_response")
    for raw_call in raw_calls:
        function = getattr(raw_call, "function", None)
        call_id = getattr(raw_call, "id", None)
        name = getattr(function, "name", None)
        raw_arguments = getattr(function, "arguments", None)
        if not all(isinstance(value, str) and value for value in (call_id, name, raw_arguments)):
            raise GroqProviderError("malformed_response")
        try:
            arguments = json.loads(raw_arguments)
        except (TypeError, ValueError, json.JSONDecodeError):
            arguments = None
        calls.append(
            ModelToolCall(
                call_id=call_id,
                name=name,
                arguments=arguments if isinstance(arguments, dict) else None,
                invalid_arguments=not isinstance(arguments, dict),
            )
        )
    usage = getattr(response, "usage", None)
    prompt_tokens = _nonnegative_int(getattr(usage, "prompt_tokens", None))
    completion_tokens = _nonnegative_int(getattr(usage, "completion_tokens", None))
    total_tokens = _nonnegative_int(getattr(usage, "total_tokens", None))
    return ModelResponse(
        content=content,
        tool_calls=calls,
        model=str(getattr(response, "model", configured_model) or configured_model),
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        total_tokens=total_tokens,
    )


def _nonnegative_int(value: Any) -> int | None:
    """Normalize optional provider usage values without trusting their type."""
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None
