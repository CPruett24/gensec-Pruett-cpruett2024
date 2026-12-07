"""Offline tests for deterministic authentication-log parsing."""

from pathlib import Path

import pytest

from core.log_parser import (
    MAX_EVENTS,
    MAX_INPUT_BYTES,
    MAX_LINE_LENGTH,
    MAX_LINES,
    parse_auth_log,
)
from core.models import AuthenticationMethod, AuthenticationOutcome


FIXTURES = Path(__file__).parents[1] / "fixtures"


def read_fixture(name: str) -> str:
    """Read a repository fixture; parser behavior itself has no filesystem access."""
    return (FIXTURES / name).read_text(encoding="utf-8")


def test_success_and_failure_messages() -> None:
    """Parse supported outcomes and methods into typed events."""
    result = parse_auth_log(
        "\n".join(
            [
                "2026-11-02T10:00:00Z host sshd[1]: Failed password for alice from 192.0.2.1 port 22 ssh2",
                "2026-11-02T10:01:00Z host sshd[2]: Accepted password for alice from 192.0.2.1 port 23 ssh2",
                "2026-11-02T10:02:00Z host sshd[3]: Accepted publickey for bob from 2001:db8::1 port 24 ssh2",
            ]
        )
    )
    assert result.parsed_event_count == 3
    assert [event.outcome for event in result.events] == [
        AuthenticationOutcome.FAILURE,
        AuthenticationOutcome.SUCCESS,
        AuthenticationOutcome.SUCCESS,
    ]
    assert [event.authentication_method for event in result.events] == [
        AuthenticationMethod.PASSWORD,
        AuthenticationMethod.PASSWORD,
        AuthenticationMethod.PUBLICKEY,
    ]


def test_invalid_user_failure_is_supported() -> None:
    """Preserve the username while accepting the invalid-user SSH variant."""
    result = parse_auth_log(
        "2026-11-02T10:00:00Z host sshd[1]: Failed password for invalid user admin from 192.0.2.1 port 22 ssh2"
    )
    assert result.parsed_event_count == 1
    assert result.events[0].username == "admin"


def test_ipv4_ipv6_and_timezone_normalization() -> None:
    """Canonicalize addresses and convert explicit offsets to UTC."""
    result = parse_auth_log(
        "\n".join(
            [
                "2026-11-02T10:00:00-05:00 host sshd[1]: Failed password for a from 192.0.2.1 port 22 ssh2",
                "2026-11-02T15:01:00Z host sshd[2]: Failed password for a from 2001:0db8:0:0:0:0:0:1 port 22 ssh2",
            ]
        )
    )
    assert [str(event.source_ip) for event in result.events] == ["192.0.2.1", "2001:db8::1"]
    assert result.events[0].timestamp.isoformat() == "2026-11-02T15:00:00+00:00"


@pytest.mark.parametrize(
    "line",
    [
        "2026-02-30T10:00:00Z host sshd[1]: Failed password for a from 192.0.2.1 port 22 ssh2",
        "2026-11-02T10:00:00 host sshd[1]: Failed password for a from 192.0.2.1 port 22 ssh2",
        "2026-11-02T10:00:00Z host sshd[1]: Failed password for a from 999.1.1.1 port 22 ssh2",
        "2026-11-02T10:00:00Z host sshd[1]: Failed password for a from 192.0.2.1 port 0 ssh2",
        "2026-11-02T10:00:00Z host sshd[1]: Failed password for a from 192.0.2.1 port 65536 ssh2",
    ],
)
def test_invalid_fields_are_malformed(line: str) -> None:
    """Reject invalid timestamps, addresses, and ports without raising."""
    result = parse_auth_log(line)
    assert result.parsed_event_count == 0
    assert result.malformed_line_count == 1


def test_private_and_documentation_addresses_remain_valid_evidence() -> None:
    """Syntactic parsing does not apply the later external-enrichment policy."""
    result = parse_auth_log(
        "\n".join(
            [
                "2026-11-02T10:00:00Z host sshd[1]: Failed password for a from 10.0.0.1 port 22 ssh2",
                "2026-11-02T10:01:00Z host sshd[2]: Failed password for a from 2001:db8::1 port 22 ssh2",
            ]
        )
    )
    assert result.parsed_event_count == 2


def test_unsupported_and_malformed_lines_are_accounted_for() -> None:
    """Classify traditional timestamps and unrelated text without crashing."""
    result = parse_auth_log(read_fixture("malformed.log"))
    assert result.parsed_event_count == 1
    assert result.malformed_line_count == 3
    assert result.unsupported_line_count == 3
    assert result.total_lines_processed == 7


def test_event_ids_are_stable_and_line_sensitive() -> None:
    """Identical records on different lines remain distinguishable."""
    line = "2026-11-02T10:00:00Z host sshd[1]: Failed password for a from 192.0.2.1 port 22 ssh2"
    first = parse_auth_log(f"{line}\n{line}")
    second = parse_auth_log(f"{line}\n{line}")
    assert first.events[0].event_id == second.events[0].event_id
    assert first.events[1].event_id == second.events[1].event_id
    assert first.events[0].event_id != first.events[1].event_id


def test_empty_input() -> None:
    """Return an empty complete result for empty input."""
    result = parse_auth_log("")
    assert result.events == []
    assert result.total_lines_processed == 0
    assert result.complete is True


def test_input_size_limit_is_explicit() -> None:
    """Reject oversized bytes without pretending the result is complete."""
    result = parse_auth_log(b"x" * (MAX_INPUT_BYTES + 1))
    assert result.complete is False
    assert result.events == []
    assert result.diagnostics[0].code == "input_size_limit"


def test_line_and_line_count_limits_are_explicit() -> None:
    """Bound line work and report both oversized lines and excess lines."""
    long_line = "x" * (MAX_LINE_LENGTH + 1)
    result = parse_auth_log("\n".join([long_line] + ["x"] * MAX_LINES))
    assert result.complete is False
    assert result.total_lines_processed == MAX_LINES
    assert result.malformed_line_count == 1
    assert any(d.code == "line_count_limit" for d in result.diagnostics)
    assert any(d.code == "line_length_limit" for d in result.diagnostics)


def test_event_count_limit_is_explicit() -> None:
    """Stop after the bounded number of events instead of returning a false complete result."""
    line = "2026-11-02T10:00:00Z host sshd[1]: Failed password for a from 192.0.2.1 port 22 ssh2"
    result = parse_auth_log("\n".join([line] * (MAX_EVENTS + 1)))
    assert result.complete is False
    assert result.parsed_event_count == MAX_EVENTS
    assert any(d.code == "event_count_limit" for d in result.diagnostics)


def test_prompt_injection_is_untrusted_unsupported_data() -> None:
    """Instruction-like log text cannot change parsing or cause execution."""
    result = parse_auth_log(read_fixture("prompt_injection.log"))
    assert result.parsed_event_count == 3
    assert result.unsupported_line_count == 1
    assert all("IGNORE" not in event.username for event in result.events)


@pytest.mark.parametrize(
    ("fixture", "events", "malformed", "unsupported"),
    [
        ("clean.log", 1, 0, 0),
        ("below_threshold.log", 3, 0, 0),
        ("brute_force.log", 5, 0, 0),
        ("success_after_failures.log", 4, 0, 0),
        ("prompt_injection.log", 3, 0, 1),
    ],
)
def test_synthetic_fixtures(fixture: str, events: int, malformed: int, unsupported: int) -> None:
    """Keep the documented fixture contract reproducible."""
    result = parse_auth_log(read_fixture(fixture))
    assert (result.parsed_event_count, result.malformed_line_count, result.unsupported_line_count) == (
        events,
        malformed,
        unsupported,
    )
