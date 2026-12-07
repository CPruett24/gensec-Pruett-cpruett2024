"""Offline tests for deterministic temporal authentication detection."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from core.detection import (
    MAX_EVIDENCE_IDS_PER_FINDING,
    detect_authentication_incidents,
)
from core.log_parser import parse_auth_log
from core.models import (
    AuthenticationEvent,
    AuthenticationMethod,
    AuthenticationOutcome,
    DetectionConfig,
    FindingType,
    ParsingResult,
)


FIXTURES = Path(__file__).parents[1] / "fixtures"
UTC = timezone.utc


def event(
    minute: int,
    *,
    event_id: str,
    ip: str = "203.0.113.10",
    username: str = "alice",
    outcome: AuthenticationOutcome = AuthenticationOutcome.FAILURE,
) -> AuthenticationEvent:
    """Create validated events for deterministic in-memory test cases."""
    return AuthenticationEvent(
        event_id=event_id,
        source_line_number=minute + 1,
        timestamp=datetime(2026, 11, 2, 10, 0, tzinfo=UTC) + timedelta(minutes=minute),
        source_ip=ip,
        username=username,
        outcome=outcome,
        authentication_method=(
            AuthenticationMethod.PASSWORD
            if outcome is AuthenticationOutcome.FAILURE
            else AuthenticationMethod.PUBLICKEY
        ),
        source_port=22,
    )


def finding_types(result):
    """Return finding types in stable output order."""
    return [finding.finding_type for finding in result.findings]


def test_clean_and_below_threshold_fixtures_have_no_findings() -> None:
    """Normal activity and two failures do not meet the default threshold."""
    for name in ("clean.log", "below_threshold.log"):
        parsed = parse_auth_log((FIXTURES / name).read_text(encoding="utf-8"))
        result = detect_authentication_incidents(parsed)
        assert result.findings == []


def test_exact_and_above_threshold_failures() -> None:
    """Exactly three and more failures produce one repeated-failure finding."""
    for count in (3, 4):
        result = detect_authentication_incidents(
            [event(index, event_id=f"e{index}") for index in range(count)]
        )
        repeated = [f for f in result.findings if f.finding_type is FindingType.REPEATED_FAILURES]
        assert len(repeated) == 1
        assert repeated[0].failure_count == count


def test_failures_inside_and_outside_inclusive_window() -> None:
    """The exact 15-minute boundary is included; a 16-minute span is not."""
    inside = detect_authentication_incidents(
        [event(0, event_id="a"), event(7, event_id="b"), event(15, event_id="c")]
    )
    outside = detect_authentication_incidents(
        [event(0, event_id="a"), event(1, event_id="b"), event(16, event_id="c")]
    )
    assert FindingType.REPEATED_FAILURES in finding_types(inside)
    assert FindingType.REPEATED_FAILURES not in finding_types(outside)


def test_sliding_window_crosses_calendar_boundary() -> None:
    """Detection uses elapsed time rather than fixed clock or calendar buckets."""
    events = [
        event(0, event_id="a"),
        event(7, event_id="b"),
        event(15, event_id="c"),
    ]
    for index, item in enumerate(events):
        events[index] = item.model_copy(
            update={"timestamp": datetime(2026, 11, 2, 23, 58, tzinfo=UTC) + timedelta(minutes=index * 7)}
        )
    result = detect_authentication_incidents(events)
    assert FindingType.REPEATED_FAILURES in finding_types(result)


def test_success_after_failures_requires_strictly_preceding_events() -> None:
    """Future failures, equal timestamps, and old failures cannot justify success."""
    qualifying = detect_authentication_incidents(
        [
            event(0, event_id="f1"),
            event(1, event_id="f2"),
            event(2, event_id="f3"),
            event(3, event_id="s", outcome=AuthenticationOutcome.SUCCESS),
        ]
    )
    future = detect_authentication_incidents(
        [
            event(3, event_id="s", outcome=AuthenticationOutcome.SUCCESS),
            event(4, event_id="f1"),
            event(5, event_id="f2"),
            event(6, event_id="f3"),
        ]
    )
    old = detect_authentication_incidents(
        [
            event(0, event_id="f1"),
            event(1, event_id="f2"),
            event(2, event_id="f3"),
            event(20, event_id="s", outcome=AuthenticationOutcome.SUCCESS),
        ]
    )
    equal = detect_authentication_incidents(
        [
            event(0, event_id="f1"),
            event(0, event_id="f2"),
            event(0, event_id="f3"),
            event(0, event_id="s", outcome=AuthenticationOutcome.SUCCESS),
        ],
        DetectionConfig(failure_threshold=3),
    )
    assert FindingType.SUCCESS_AFTER_FAILURE_BURST in finding_types(qualifying)
    assert FindingType.SUCCESS_AFTER_FAILURE_BURST not in finding_types(future)
    assert FindingType.SUCCESS_AFTER_FAILURE_BURST not in finding_types(old)
    assert FindingType.SUCCESS_AFTER_FAILURE_BURST not in finding_types(equal)


def test_success_username_match_and_different_username_are_distinguished() -> None:
    """A different successful username is related activity, not account compromise."""
    matching = detect_authentication_incidents(
        [
            event(0, event_id="f1", username="alice"),
            event(1, event_id="f2", username="alice"),
            event(2, event_id="f3", username="alice"),
            event(3, event_id="s", username="alice", outcome=AuthenticationOutcome.SUCCESS),
        ]
    )
    different = detect_authentication_incidents(
        [
            event(0, event_id="f1", username="alice"),
            event(1, event_id="f2", username="alice"),
            event(2, event_id="f3", username="alice"),
            event(3, event_id="s", username="bob", outcome=AuthenticationOutcome.SUCCESS),
        ]
    )
    matching_finding = next(
        f for f in matching.findings if f.finding_type is FindingType.SUCCESS_AFTER_FAILURE_BURST
    )
    different_finding = next(
        f for f in different.findings if f.finding_type is FindingType.SUCCESS_AFTER_FAILURE_BURST
    )
    assert matching_finding.successful_username_matches_target is True
    assert different_finding.successful_username_matches_target is False
    assert different_finding.usernames == ["alice"]


def test_multiple_targeted_accounts_excludes_success_username() -> None:
    """Only usernames from qualifying failures count as targeted accounts."""
    result = detect_authentication_incidents(
        [
            event(0, event_id="f1", username="alice"),
            event(1, event_id="f2", username="bob"),
            event(2, event_id="f3", username="alice"),
            event(3, event_id="s", username="carol", outcome=AuthenticationOutcome.SUCCESS),
        ]
    )
    multiple = next(f for f in result.findings if f.finding_type is FindingType.MULTIPLE_TARGETED_ACCOUNTS)
    assert multiple.usernames == ["alice", "bob"]
    assert "carol" not in multiple.usernames


def test_source_ips_are_analyzed_independently_and_addresses_remain_evidence() -> None:
    """Counts do not combine IPs, including private and documentation addresses."""
    events = [
        event(0, event_id="a", ip="10.0.0.1"),
        event(1, event_id="b", ip="10.0.0.1"),
        event(2, event_id="c", ip="2001:db8::1"),
        event(3, event_id="d", ip="2001:db8::1"),
    ]
    result = detect_authentication_incidents(events)
    assert result.findings == []


def test_out_of_order_input_is_sorted_deterministically() -> None:
    """Chronological processing is independent of input order."""
    ordered = [event(0, event_id="a"), event(1, event_id="b"), event(2, event_id="c")]
    shuffled = [ordered[2], ordered[0], ordered[1]]
    first = detect_authentication_incidents(ordered).model_dump(mode="json")
    second = detect_authentication_incidents(shuffled).model_dump(mode="json")
    assert first == second


def test_equal_timestamps_are_reproducible_without_precedence_claim() -> None:
    """Source-line ordering is stable, but equal timestamps cannot precede success."""
    events = [
        event(0, event_id="f1"),
        event(0, event_id="f2"),
        event(0, event_id="f3"),
        event(0, event_id="s", outcome=AuthenticationOutcome.SUCCESS),
    ]
    first = detect_authentication_incidents(events)
    second = detect_authentication_incidents(list(reversed(events)))
    assert first.model_dump(mode="json") == second.model_dump(mode="json")
    assert FindingType.SUCCESS_AFTER_FAILURE_BURST not in finding_types(first)
    assert any("Equal timestamps" in limitation for limitation in first.limitations)


def test_overlapping_windows_merge_and_separate_bursts_remain_distinct() -> None:
    """Overlapping candidates produce one finding; distant bursts produce two."""
    events = [
        event(0, event_id="a"),
        event(1, event_id="b"),
        event(2, event_id="c"),
        event(3, event_id="d"),
        event(60, event_id="e"),
        event(61, event_id="f"),
        event(62, event_id="g"),
    ]
    result = detect_authentication_incidents(events)
    repeated = [f for f in result.findings if f.finding_type is FindingType.REPEATED_FAILURES]
    assert len(repeated) == 2
    assert repeated[0].failure_count == 4
    assert repeated[1].failure_count == 3


def test_duplicate_event_ids_do_not_inflate_counts() -> None:
    """Duplicate IDs are counted once and explicitly reduce completeness."""
    duplicate = event(0, event_id="same")
    result = detect_authentication_incidents([duplicate, duplicate, duplicate])
    assert result.unique_event_count == 1
    assert result.findings == []
    assert result.complete is False
    assert any("de-duplicated" in limitation for limitation in result.limitations)


def test_conflicting_event_ids_are_excluded_with_explicit_metadata() -> None:
    """Conflicting outcomes, IPs, timestamps, and usernames cannot affect findings."""
    base = event(0, event_id="conflict", username="alice")
    conflicting = [
        base,
        base.model_copy(update={"outcome": AuthenticationOutcome.SUCCESS}),
        base.model_copy(update={"source_ip": "10.0.0.8"}),
        base.model_copy(update={"timestamp": base.timestamp + timedelta(minutes=1)}),
        base.model_copy(update={"username": "bob"}),
    ]
    valid_failures = [event(index, event_id=f"valid-{index}") for index in (5, 6, 7)]
    result = detect_authentication_incidents(conflicting + valid_failures)
    assert result.conflicts_detected is True
    assert result.conflicting_event_identifier_count == 1
    assert result.conflicting_event_excluded_count == 5
    assert result.complete is False
    assert any("conflicting event identifier" in limitation for limitation in result.limitations)
    assert all("conflict" not in finding.supporting_event_ids for finding in result.findings)
    assert all(finding.successful_event_id != "conflict" for finding in result.findings)
    repeated = next(f for f in result.findings if f.finding_type is FindingType.REPEATED_FAILURES)
    assert repeated.failure_count == 3
    assert set(repeated.supporting_event_ids) == {"valid-5", "valid-6", "valid-7"}
    assert not any(
        f.finding_type is FindingType.SUCCESS_AFTER_FAILURE_BURST for f in result.findings
    )


def test_conflicting_failures_cannot_meet_or_inflate_threshold() -> None:
    """Conflicting failures are excluded both below and above the threshold."""
    conflict = event(0, event_id="conflicting-failure")
    conflict_variant = conflict.model_copy(update={"username": "other"})
    valid_two = [event(index, event_id=f"valid-{index}") for index in (1, 2)]
    below = detect_authentication_incidents([conflict, conflict_variant, *valid_two])
    assert not any(f.finding_type is FindingType.REPEATED_FAILURES for f in below.findings)
    valid_three = [event(index, event_id=f"valid-{index}") for index in (1, 2, 3)]
    above = detect_authentication_incidents([conflict, conflict_variant, *valid_three])
    repeated = next(f for f in above.findings if f.finding_type is FindingType.REPEATED_FAILURES)
    assert repeated.failure_count == 3
    assert set(repeated.supporting_event_ids) == {"valid-1", "valid-2", "valid-3"}


def test_conflicting_success_is_excluded_and_valid_success_is_preserved() -> None:
    """A valid success finding survives while every conflicting ID stays absent."""
    valid_failures = [event(index, event_id=f"valid-failure-{index}") for index in (0, 1, 2)]
    valid_success = event(3, event_id="valid-success", outcome=AuthenticationOutcome.SUCCESS)
    conflicting_success = event(
        3, event_id="conflicting-success", outcome=AuthenticationOutcome.SUCCESS
    )
    conflicting_variant = conflicting_success.model_copy(
        update={"outcome": AuthenticationOutcome.FAILURE, "username": "other"}
    )
    result = detect_authentication_incidents(
        [*valid_failures, valid_success, conflicting_success, conflicting_variant]
    )
    success_findings = [
        f for f in result.findings if f.finding_type is FindingType.SUCCESS_AFTER_FAILURE_BURST
    ]
    assert len(success_findings) == 1
    finding = success_findings[0]
    assert finding.successful_event_id == "valid-success"
    assert finding.failure_count == 3
    assert finding.successful_username_matches_target is True
    assert set(finding.supporting_event_ids) == {
        "valid-failure-0",
        "valid-failure-1",
        "valid-failure-2",
    }
    referenced_ids = set(finding.supporting_event_ids)
    if finding.successful_event_id:
        referenced_ids.add(finding.successful_event_id)
    assert "conflicting-success" not in referenced_ids
    assert result.conflicts_detected is True
    assert result.conflicting_event_identifier_count == 1
    assert result.conflicting_event_excluded_count == 2
    assert result.complete is False


def test_mixed_identical_and_conflicting_group_is_fully_excluded() -> None:
    """A group with identical duplicates plus one conflict excludes the whole group."""
    base = event(0, event_id="mixed")
    mixed = [base, base.model_copy(), base.model_copy(update={"username": "other"})]
    result = detect_authentication_incidents(mixed)
    assert result.conflicting_event_identifier_count == 1
    assert result.conflicting_event_excluded_count == 3
    assert result.unique_event_count == 0
    assert result.findings == []
    assert result.complete is False


def test_conflict_handling_is_deterministic_when_input_is_reordered() -> None:
    """Conflicting groups produce the same metadata and findings in any order."""
    base = event(0, event_id="conflict")
    events = [
        base,
        base.model_copy(update={"username": "other"}),
        event(1, event_id="valid-1"),
        event(2, event_id="valid-2"),
        event(3, event_id="valid-3"),
    ]
    first = detect_authentication_incidents(events).model_dump(mode="json")
    second = detect_authentication_incidents(list(reversed(events))).model_dump(mode="json")
    assert first == second


@pytest.mark.parametrize(
    "kwargs",
    [
        {"failure_threshold": 1},
        {"failure_threshold": 101},
        {"window_minutes": 0},
        {"window_minutes": 121},
    ],
)
def test_detection_configuration_bounds(kwargs: dict) -> None:
    """Reject thresholds and windows outside the documented limits."""
    with pytest.raises(ValidationError):
        DetectionConfig(**kwargs)


def test_empty_input_and_incomplete_parsing_are_explicit() -> None:
    """An empty result is quiet; an incomplete source remains incomplete."""
    empty = detect_authentication_incidents([])
    parsed = ParsingResult(
        events=[],
        parsed_event_count=0,
        complete=False,
        limitations=["Input exceeded a parser resource limit."],
    )
    incomplete = detect_authentication_incidents(parsed)
    assert empty.findings == []
    assert empty.complete is True
    assert incomplete.findings == []
    assert incomplete.source_complete is False
    assert incomplete.complete is False
    assert any("not evidence" in limitation for limitation in incomplete.limitations)


def test_finding_evidence_is_bounded_and_reported() -> None:
    """Large qualifying bursts are truncated explicitly rather than unbounded."""
    events = [
        event(0, event_id=f"e{index}")
        for index in range(MAX_EVIDENCE_IDS_PER_FINDING + 1)
    ]
    result = detect_authentication_incidents(events, DetectionConfig(failure_threshold=2))
    repeated = next(f for f in result.findings if f.finding_type is FindingType.REPEATED_FAILURES)
    assert len(repeated.supporting_event_ids) == MAX_EVIDENCE_IDS_PER_FINDING
    assert any("truncated" in limitation for limitation in repeated.limitations)
    assert result.complete is False


def test_existing_synthetic_fixtures_are_deterministic() -> None:
    """Exercise every existing parser fixture through the detection boundary."""
    expected = {
        "clean.log": 0,
        "below_threshold.log": 0,
        "brute_force.log": 2,
        "success_after_failures.log": 2,
        "malformed.log": 0,
        "prompt_injection.log": 0,
    }
    for name, finding_count in expected.items():
        parsed = parse_auth_log((FIXTURES / name).read_text(encoding="utf-8"))
        first = detect_authentication_incidents(parsed).model_dump(mode="json")
        second = detect_authentication_incidents(parsed).model_dump(mode="json")
        assert first == second
        assert len(first["findings"]) == finding_count
