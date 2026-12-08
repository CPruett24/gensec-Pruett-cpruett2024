"""Injectable rolling model-token budget with conservative estimation."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import json
import math
import time
from typing import Any, Callable


class TokenBudgetError(ValueError):
    """Sanitized request or rolling token budget rejection."""


def estimate_tokens(value: Any) -> int:
    """Estimate tokens from complete UTF-8 JSON using a conservative 4-byte ratio.

    This is an application estimate, not a tokenizer result and not a provider
    guarantee. It intentionally rounds upward and includes JSON structure.
    """
    encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str).encode(
        "utf-8"
    )
    return max(1, math.ceil(len(encoded) / 4))


def estimate_request_tokens(
    messages: list[dict[str, Any]], tools: list[dict[str, Any]], reserved_output_tokens: int
) -> tuple[int, int]:
    """Estimate complete input context and input-plus-reserved-output usage."""
    input_tokens = estimate_tokens({"messages": messages, "tools": tools})
    return input_tokens, input_tokens + reserved_output_tokens


@dataclass(frozen=True, slots=True)
class TokenReservation:
    """One admitted rolling-budget charge."""

    reservation_id: int
    timestamp: float
    estimated_tokens: int


class RollingTokenBudget:
    """Shared rolling budget that persists across sequential investigations."""

    def __init__(
        self,
        *,
        max_tokens: int = 6000,
        window_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_tokens <= 0 or window_seconds <= 0:
            raise TokenBudgetError("invalid rolling token budget")
        self.max_tokens = max_tokens
        self.window_seconds = window_seconds
        self._clock = clock
        self._entries: deque[tuple[float, int, int]] = deque()
        self._next_id = 1
        self._reported_total = 0

    def _prune(self, now: float) -> None:
        """Remove charges outside the rolling window."""
        while self._entries and now - self._entries[0][0] >= self.window_seconds:
            self._entries.popleft()

    @property
    def charged_tokens(self) -> int:
        """Current rolling charged estimate or reconciled usage."""
        now = self._clock()
        self._prune(now)
        return sum(entry[1] for entry in self._entries)

    @property
    def reported_total_tokens(self) -> int:
        """Cumulative provider-reported total retained for diagnostics."""
        return self._reported_total

    def reserve(self, estimated_tokens: int) -> TokenReservation:
        """Admit a complete estimated request before network transmission."""
        if estimated_tokens <= 0 or estimated_tokens > self.max_tokens:
            raise TokenBudgetError("model request exceeds the rolling token budget")
        now = self._clock()
        self._prune(now)
        if sum(entry[1] for entry in self._entries) + estimated_tokens > self.max_tokens:
            raise TokenBudgetError("rolling model token budget exhausted")
        reservation = TokenReservation(self._next_id, now, estimated_tokens)
        self._next_id += 1
        self._entries.append((now, estimated_tokens, reservation.reservation_id))
        return reservation

    def reconcile(self, reservation: TokenReservation, reported_total: int | None) -> None:
        """Replace an estimate with provider usage when usage is available.

        If provider usage is higher than the remaining local target, the charge
        is retained and the budget remains over target; no request is retried or
        hidden to make the local accounting appear compliant.
        """
        if reported_total is None or reported_total < 0:
            return
        self._reported_total += reported_total
        now = self._clock()
        self._prune(now)
        for index, (timestamp, charged, identifier) in enumerate(self._entries):
            if identifier == reservation.reservation_id:
                self._entries[index] = (timestamp, reported_total, identifier)
                return

    def snapshot(self) -> dict[str, int | float]:
        """Return bounded diagnostics without request content."""
        return {
            "charged_tokens": self.charged_tokens,
            "max_tokens": self.max_tokens,
            "window_seconds": self.window_seconds,
            "reported_total_tokens": self.reported_total_tokens,
        }
