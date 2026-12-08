"""Application-owned, bounded Groq configuration."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
from typing import Final

from dotenv import load_dotenv


PRIMARY_MODEL: Final = "openai/gpt-oss-120b"
OPTIONAL_FALLBACK_MODEL: Final = "openai/gpt-oss-20b"
SUPPORTED_MODELS: Final = frozenset({PRIMARY_MODEL, OPTIONAL_FALLBACK_MODEL})
DEFAULT_REASONING_EFFORT: Final = "low"
MAX_REQUEST_ATTEMPTS: Final = 4
MAX_COMPLETION_TOKENS: Final = 1024
ROLLING_TOKEN_TARGET: Final = 6000
ROLLING_WINDOW_SECONDS: Final = 60.0
REQUEST_TIMEOUT_SECONDS: Final = 20.0


class AgentConfigError(ValueError):
    """Sanitized invalid application configuration error."""


@dataclass(frozen=True, slots=True)
class AgentConfig:
    """Fixed-provider configuration with no arbitrary endpoint controls."""

    api_key: str | None
    model: str = PRIMARY_MODEL
    fallback_model: str | None = None
    reasoning_effort: str = DEFAULT_REASONING_EFFORT
    max_request_attempts: int = MAX_REQUEST_ATTEMPTS
    max_completion_tokens: int = MAX_COMPLETION_TOKENS
    rolling_token_target: int = ROLLING_TOKEN_TARGET
    rolling_window_seconds: float = ROLLING_WINDOW_SECONDS
    request_timeout_seconds: float = REQUEST_TIMEOUT_SECONDS

    def __post_init__(self) -> None:
        """Validate only application-owned bounded configuration values."""
        if self.model not in SUPPORTED_MODELS:
            raise AgentConfigError("unsupported configured Groq model")
        if self.fallback_model is not None and self.fallback_model not in SUPPORTED_MODELS:
            raise AgentConfigError("unsupported configured Groq fallback model")
        if self.fallback_model == self.model:
            raise AgentConfigError("fallback model must differ from primary model")
        if self.reasoning_effort not in {"low", "medium", "high"}:
            raise AgentConfigError("unsupported reasoning-effort setting")
        if self.max_request_attempts != MAX_REQUEST_ATTEMPTS:
            raise AgentConfigError("unsupported model request limit")
        if self.max_completion_tokens != MAX_COMPLETION_TOKENS:
            raise AgentConfigError("unsupported model completion limit")
        if self.rolling_token_target != ROLLING_TOKEN_TARGET:
            raise AgentConfigError("unsupported rolling token limit")
        if self.rolling_window_seconds != ROLLING_WINDOW_SECONDS:
            raise AgentConfigError("unsupported rolling token window")
        if self.request_timeout_seconds <= 0 or self.request_timeout_seconds > 60:
            raise AgentConfigError("invalid Groq request timeout")

    @classmethod
    def from_environment(cls, *, load_project_dotenv: bool = False) -> "AgentConfig":
        """Read nonsecret model settings and an optional key without printing it."""
        if load_project_dotenv:
            project_env = Path(__file__).resolve().parents[1] / ".env"
            load_dotenv(dotenv_path=project_env, override=False)
        model = os.environ.get("GROQ_MODEL", PRIMARY_MODEL)
        fallback = os.environ.get("GROQ_FALLBACK_MODEL") or None
        return cls(
            api_key=os.environ.get("GROQ_API_KEY") or None,
            model=model,
            fallback_model=fallback,
        )
