"""Deterministic sliding-window detection over validated authentication events."""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import Iterable, Sequence

from core.models import (
    AuthenticationEvent,
    AuthenticationOutcome,
    DetectionConfig,
    DetectionFinding,
    DetectionResult,
    FindingType,
    ParsingResult,
)


MAX_FINDINGS = 100
MAX_EVIDENCE_IDS_PER_FINDING = 100
MAX_USERNAMES_PER_FINDING = 50
BASE_LIMITATIONS = [
    "Window boundaries are inclusive for failures at the start and end of a window.",
    "A success requires strictly earlier failures; equal timestamps never establish precedence.",
    "Equal timestamps are ordered by source line and event ID only for reproducibility.",
]
INCOMPLETE_SOURCE_LIMITATION = (
    "Source parsing was incomplete; absence of findings is not evidence that the system is secure."
)


def _event_sort_key(event: AuthenticationEvent) -> tuple:
    """Return the stable chronological ordering used for all detection work."""
    return (
        event.timestamp,
        event.source_line_number,
        event.event_id,
        str(event.source_ip),
        event.username,
        event.outcome.value,
    )


def _deduplicate_events(
    events: Iterable[AuthenticationEvent],
) -> tuple[list[AuthenticationEvent], bool, set[str], int]:
    """Retain identical duplicates and exclude every conflicting event group."""
    groups: dict[str, list[AuthenticationEvent]] = defaultdict(list)
    for event in events:
        groups[event.event_id].append(event)

    unique: list[AuthenticationEvent] = []
    identical_duplicate_seen = False
    conflicting_ids: set[str] = set()
    conflicting_event_count = 0
    for event_id in sorted(groups):
        group = sorted(groups[event_id], key=_event_sort_key)
        signatures = {
            (
                event.source_line_number,
                event.timestamp,
                str(event.source_ip),
                event.username,
                event.outcome.value,
                event.authentication_method.value,
                event.source_port,
            )
            for event in group
        }
        if len(signatures) > 1:
            conflicting_ids.add(event_id)
            conflicting_event_count += len(group)
            continue
        unique.append(group[0])
        if len(group) > 1:
            identical_duplicate_seen = True
    return sorted(unique, key=_event_sort_key), identical_duplicate_seen, conflicting_ids, conflicting_event_count


def _bounded_ids(events: Sequence[AuthenticationEvent]) -> tuple[list[str], bool]:
    """Return stable evidence IDs and whether the evidence had to be truncated."""
    identifiers = [event.event_id for event in events]
    return identifiers[:MAX_EVIDENCE_IDS_PER_FINDING], len(identifiers) > MAX_EVIDENCE_IDS_PER_FINDING


def _bounded_usernames(events: Sequence[AuthenticationEvent]) -> tuple[list[str], bool]:
    """Return sorted distinct usernames with an explicit bound."""
    usernames = sorted({event.username for event in events})
    return usernames[:MAX_USERNAMES_PER_FINDING], len(usernames) > MAX_USERNAMES_PER_FINDING


def _failure_clusters(
    failures: Sequence[AuthenticationEvent], config: DetectionConfig
) -> list[list[AuthenticationEvent]]:
    """Deduplicate overlapping windows while retaining one bounded window per burst."""
    window = timedelta(minutes=config.window_minutes)
    candidates: list[tuple[int, int]] = []
    left = 0
    for right, event in enumerate(failures):
        while left <= right and event.timestamp - failures[left].timestamp > window:
            left += 1
        if right - left + 1 >= config.failure_threshold:
            candidates.append((left, right))

    clusters: list[tuple[int, int]] = []
    for candidate_start, candidate_end in candidates:
        if not clusters or failures[candidate_start].timestamp > failures[clusters[-1][1]].timestamp:
            clusters.append((candidate_start, candidate_end))
            continue
        if candidate_end - candidate_start > clusters[-1][1] - clusters[-1][0]:
            clusters[-1] = (candidate_start, candidate_end)
    return [list(failures[start : end + 1]) for start, end in clusters]


def _preceding_failures(
    failures: Sequence[AuthenticationEvent],
    successes: Sequence[AuthenticationEvent],
    config: DetectionConfig,
) -> Iterable[tuple[AuthenticationEvent, Sequence[AuthenticationEvent]]]:
    """Yield each success with its strictly preceding failures using two pointers."""
    window = timedelta(minutes=config.window_minutes)
    left = 0
    right = 0
    for success in successes:
        window_start = success.timestamp - window
        while left < len(failures) and failures[left].timestamp < window_start:
            left += 1
        while right < len(failures) and failures[right].timestamp < success.timestamp:
            right += 1
        yield success, failures[left:right]


def _finding_limitations(
    evidence_truncated: bool, usernames_truncated: bool
) -> list[str]:
    """Describe output truncation without exposing raw source content."""
    limitations = BASE_LIMITATIONS.copy()
    if evidence_truncated:
        limitations.append("Supporting event identifiers were truncated at 100.")
    if usernames_truncated:
        limitations.append("Usernames were truncated at 50.")
    return limitations


def _make_finding(
    *,
    finding_type: FindingType,
    source_ip: str,
    evidence: Sequence[AuthenticationEvent],
    config: DetectionConfig,
    successful_event: AuthenticationEvent | None = None,
    source_limitations: Sequence[str] = (),
) -> DetectionFinding:
    """Construct one finding from already validated, source-owned evidence."""
    evidence_ids, evidence_truncated = _bounded_ids(evidence)
    failure_events = [event for event in evidence if event.outcome is AuthenticationOutcome.FAILURE]
    target_usernames = {event.username for event in failure_events}
    usernames, usernames_truncated = _bounded_usernames(failure_events)
    limitations = _finding_limitations(evidence_truncated, usernames_truncated)
    limitations.extend(source_limitations)
    return DetectionFinding(
        finding_type=finding_type,
        source_ip=source_ip,
        window_start=min(event.timestamp for event in evidence),
        window_end=(successful_event.timestamp if successful_event else max(event.timestamp for event in evidence)),
        failure_count=len(failure_events),
        usernames=usernames,
        successful_event_id=successful_event.event_id if successful_event else None,
        successful_username_matches_target=(
            successful_event.username in target_usernames if successful_event else None
        ),
        supporting_event_ids=evidence_ids,
        configuration=config,
        limitations=limitations,
    )


def _source_metadata(
    source: ParsingResult | Sequence[AuthenticationEvent],
) -> tuple[list[AuthenticationEvent], bool, list[str]]:
    """Extract source events and completeness metadata without reading raw logs."""
    if isinstance(source, ParsingResult):
        limitations = list(source.limitations)
        if not source.complete:
            limitations.append(INCOMPLETE_SOURCE_LIMITATION)
        return source.events, source.complete, limitations
    return list(source), True, []


def detect_authentication_incidents(
    source: ParsingResult | Sequence[AuthenticationEvent],
    config: DetectionConfig | None = None,
) -> DetectionResult:
    """Detect temporal findings independently for each canonical source IP.

    Failure windows use inclusive boundaries: a failure exactly ``window``
    minutes before the anchor is included. Success correlation uses the same
    inclusive start but a strict end, so only failures with timestamps earlier
    than the success can justify a ``success_after_failure_burst`` finding.
    Overlapping qualifying failure windows are merged; non-overlapping bursts
    remain separate. No finding claims compromise or malicious intent.
    """
    selected_config = config or DetectionConfig()
    source_events, source_complete, source_limitations = _source_metadata(source)
    unique_events, duplicate_seen, conflicting_ids, conflicting_event_count = _deduplicate_events(
        source_events
    )
    limitations = BASE_LIMITATIONS.copy()
    limitations.extend(source_limitations)
    complete = source_complete
    if duplicate_seen:
        limitations.append("Duplicate event identifiers were de-duplicated before detection.")
        complete = False
    if conflicting_ids:
        limitations.append(
            f"{len(conflicting_ids)} conflicting event identifier(s) excluded "
            f"{conflicting_event_count} ambiguous event(s) from detection."
        )
        complete = False
    detection_limitations = list(source_limitations)
    if conflicting_ids:
        detection_limitations.append(
            "Conflicting event evidence was excluded; detection coverage is incomplete."
        )

    by_ip: dict[str, list[AuthenticationEvent]] = defaultdict(list)
    for event in unique_events:
        by_ip[str(event.source_ip)].append(event)

    findings: list[DetectionFinding] = []
    for source_ip in sorted(by_ip):
        ip_events = sorted(by_ip[source_ip], key=_event_sort_key)
        failures = [event for event in ip_events if event.outcome is AuthenticationOutcome.FAILURE]
        successes = [event for event in ip_events if event.outcome is AuthenticationOutcome.SUCCESS]
        clusters = _failure_clusters(failures, selected_config)

        for cluster in clusters:
            findings.append(
                _make_finding(
                    finding_type=FindingType.REPEATED_FAILURES,
                    source_ip=source_ip,
                    evidence=cluster,
                    config=selected_config,
                    source_limitations=detection_limitations,
                )
            )
            targeted_usernames = {event.username for event in cluster}
            if len(targeted_usernames) > 1:
                findings.append(
                    _make_finding(
                        finding_type=FindingType.MULTIPLE_TARGETED_ACCOUNTS,
                        source_ip=source_ip,
                        evidence=cluster,
                        config=selected_config,
                        source_limitations=detection_limitations,
                    )
                )

        for success, preceding_failures in _preceding_failures(
            failures, successes, selected_config
        ):
            if len(preceding_failures) < selected_config.failure_threshold:
                continue
            findings.append(
                _make_finding(
                    finding_type=FindingType.SUCCESS_AFTER_FAILURE_BURST,
                    source_ip=source_ip,
                    evidence=preceding_failures,
                    config=selected_config,
                    successful_event=success,
                    source_limitations=detection_limitations,
                )
            )

    findings.sort(
        key=lambda finding: (
            finding.window_start,
            str(finding.source_ip),
            finding.finding_type.value,
            finding.successful_event_id or "",
            tuple(finding.supporting_event_ids),
        )
    )
    if len(findings) > MAX_FINDINGS:
        findings = findings[:MAX_FINDINGS]
        limitations.append("Finding output was truncated at 100 findings.")
        complete = False
    if any("truncated" in limitation for finding in findings for limitation in finding.limitations):
        limitations.append("Finding evidence or usernames were truncated; review finding limitations.")
        complete = False

    return DetectionResult(
        findings=findings,
        configuration=selected_config,
        source_event_count=len(source_events),
        unique_event_count=len(unique_events),
        conflicts_detected=bool(conflicting_ids),
        conflicting_event_identifier_count=len(conflicting_ids),
        conflicting_event_excluded_count=conflicting_event_count,
        source_complete=source_complete,
        complete=complete,
        limitations=limitations,
    )
