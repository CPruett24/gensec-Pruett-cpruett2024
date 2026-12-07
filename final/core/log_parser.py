"""Deterministic parser for a deliberately limited OpenSSH log subset."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import ipaddress
import re

from pydantic import ValidationError

from core.models import (
    AuthenticationEvent,
    AuthenticationMethod,
    AuthenticationOutcome,
    ParsingDiagnostic,
    ParsingResult,
)


MAX_INPUT_BYTES = 2 * 1024 * 1024
MAX_LINE_LENGTH = 4096
MAX_LINES = 10_000
MAX_EVENTS = 5_000
MAX_DIAGNOSTICS = 100

SUPPORTED_LIMITATIONS = [
    "Only ISO 8601 timestamps with an explicit UTC offset are supported.",
    "Only OpenSSH password and publickey authentication messages are supported.",
    "Traditional yearless syslog timestamps require reference information and are unsupported.",
]

_TIMESTAMP = r"(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2}))"
_AUTH_LINE = re.compile(
    rf"^{_TIMESTAMP}\s+"
    r"(?P<host>[A-Za-z0-9_.-]+)\s+sshd\[(?P<pid>\d+)\]:\s+"
    r"(?P<outcome>Failed|Accepted)\s+"
    r"(?P<method>password|publickey)\s+for\s+"
    r"(?:(?P<invalid_user>invalid user)\s+)?"
    r"(?P<username>[A-Za-z0-9_.-]+)\s+from\s+(?P<ip>\S+)\s+"
    r"port\s+(?P<port>\d+)\s+ssh2\s*$"
)
_TRADITIONAL_SYSLOG = re.compile(
    r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+"
)
_METHOD_WORD = re.compile(r"\b(?:Failed|Accepted)\s+(?P<method>[A-Za-z0-9_-]+)\b")


def _empty_result(input_bytes: int, code: str, message: str) -> ParsingResult:
    """Return an explicit incomplete result when input cannot be processed."""
    return ParsingResult(
        input_bytes=input_bytes,
        diagnostics=[ParsingDiagnostic(line_number=None, code=code, message=message)],
        limitations=SUPPORTED_LIMITATIONS.copy(),
        complete=False,
    )


def _diagnostic(
    diagnostics: list[ParsingDiagnostic], line_number: int, code: str, message: str
) -> None:
    """Append a bounded diagnostic without retaining rejected log content."""
    if len(diagnostics) < MAX_DIAGNOSTICS:
        diagnostics.append(ParsingDiagnostic(line_number=line_number, code=code, message=message))


def _looks_like_unsupported_method(line: str) -> bool:
    """Identify a recognizable but unsupported SSH authentication method."""
    match = _METHOD_WORD.search(line)
    return bool(match and match["method"].lower() not in {"password", "publickey"})


def _looks_like_authentication_line(line: str) -> bool:
    """Identify SSH authentication syntax without interpreting log text as instructions."""
    return "sshd[" in line and bool(re.search(r"\b(?:Failed|Accepted)\b", line))


def _parse_event(line: str, line_number: int) -> AuthenticationEvent:
    """Parse and validate one exact supported line."""
    match = _AUTH_LINE.fullmatch(line)
    if not match:
        raise ValueError("line does not match a supported OpenSSH authentication format")

    timestamp_text = match["timestamp"].replace("Z", "+00:00")
    try:
        timestamp = datetime.fromisoformat(timestamp_text)
    except ValueError as exc:
        raise ValueError("timestamp is invalid") from exc
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise ValueError("timestamp must include an explicit timezone")

    try:
        source_ip = ipaddress.ip_address(match["ip"])
    except ValueError as exc:
        raise ValueError("source IP address is invalid") from exc

    try:
        source_port = int(match["port"])
    except ValueError as exc:
        raise ValueError("source port is invalid") from exc
    if not 1 <= source_port <= 65535:
        raise ValueError("source port must be between 1 and 65535")

    outcome = (
        AuthenticationOutcome.FAILURE
        if match["outcome"] == "Failed"
        else AuthenticationOutcome.SUCCESS
    )
    method = AuthenticationMethod(match["method"])
    if outcome is AuthenticationOutcome.SUCCESS and match["invalid_user"]:
        raise ValueError("successful authentication cannot contain invalid-user syntax")

    normalized_timestamp = timestamp.astimezone(timezone.utc)
    timestamp_key = normalized_timestamp.isoformat().replace("+00:00", "Z")
    identity = "|".join(
        [
            str(line_number),
            timestamp_key,
            str(source_ip),
            match["username"],
            outcome.value,
            method.value,
            str(source_port),
        ]
    )
    event_id = "evt-" + hashlib.sha256(identity.encode("utf-8")).hexdigest()[:24]
    try:
        return AuthenticationEvent(
            event_id=event_id,
            source_line_number=line_number,
            timestamp=normalized_timestamp,
            source_ip=str(source_ip),
            username=match["username"],
            outcome=outcome,
            authentication_method=method,
            source_port=source_port,
        )
    except ValidationError as exc:
        raise ValueError("validated event fields are inconsistent") from exc


def parse_auth_log(data: str | bytes) -> ParsingResult:
    """Parse bounded supplied text into validated SSH authentication events.

    The parser accepts ISO 8601 timestamps with explicit ``Z`` or numeric
    offsets and the OpenSSH messages documented in ``README.md``. It accepts
    private and documentation IP addresses as valid local evidence; deciding
    whether an address may be enriched externally belongs to a later boundary.
    No filesystem, process, or network access occurs here.
    """
    if isinstance(data, bytes):
        input_bytes = len(data)
        if input_bytes > MAX_INPUT_BYTES:
            return _empty_result(input_bytes, "input_size_limit", "Input exceeds the 2 MiB limit.")
        try:
            text = data.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return _empty_result(input_bytes, "invalid_utf8", "Input must be valid UTF-8 text.")
    elif isinstance(data, str):
        input_bytes = len(data.encode("utf-8"))
        if input_bytes > MAX_INPUT_BYTES:
            return _empty_result(input_bytes, "input_size_limit", "Input exceeds the 2 MiB limit.")
        text = data
    else:
        raise TypeError("Authentication logs must be supplied as str or bytes.")

    lines = text.splitlines()
    diagnostics: list[ParsingDiagnostic] = []
    events: list[AuthenticationEvent] = []
    malformed = 0
    unsupported = 0
    complete = True
    if len(lines) > MAX_LINES:
        complete = False
        _diagnostic(diagnostics, MAX_LINES + 1, "line_count_limit", "Input exceeds the 10,000-line limit.")
    lines_to_process = lines[:MAX_LINES]

    for line_number, line in enumerate(lines_to_process, start=1):
        if not line.strip():
            continue
        if len(line.encode("utf-8")) > MAX_LINE_LENGTH:
            malformed += 1
            _diagnostic(diagnostics, line_number, "line_length_limit", "Line exceeds the 4,096-byte limit.")
            continue
        if len(events) >= MAX_EVENTS:
            complete = False
            _diagnostic(diagnostics, line_number, "event_count_limit", "Input exceeds the 5,000-event limit.")
            break

        if _TRADITIONAL_SYSLOG.match(line):
            unsupported += 1
            _diagnostic(
                diagnostics,
                line_number,
                "unsupported_timestamp",
                "Yearless syslog timestamps without an explicit timezone are unsupported.",
            )
            continue
        if _looks_like_unsupported_method(line):
            unsupported += 1
            _diagnostic(
                diagnostics,
                line_number,
                "unsupported_method",
                "The SSH authentication method is outside the supported subset.",
            )
            continue
        if not _AUTH_LINE.fullmatch(line):
            if _looks_like_authentication_line(line):
                malformed += 1
                _diagnostic(diagnostics, line_number, "malformed_authentication", "SSH authentication line is malformed.")
            else:
                unsupported += 1
                _diagnostic(diagnostics, line_number, "unsupported_line", "Line is outside the supported SSH subset.")
            continue

        try:
            events.append(_parse_event(line, line_number))
        except ValueError as exc:
            malformed += 1
            _diagnostic(diagnostics, line_number, "invalid_event", str(exc))

    if len(lines) > MAX_LINES or len(events) >= MAX_EVENTS and len(lines_to_process) > len(events):
        complete = False

    return ParsingResult(
        events=events,
        total_lines_processed=len(lines_to_process),
        parsed_event_count=len(events),
        malformed_line_count=malformed,
        unsupported_line_count=unsupported,
        diagnostics=diagnostics,
        limitations=SUPPORTED_LIMITATIONS.copy(),
        input_bytes=input_bytes,
        complete=complete,
    )
