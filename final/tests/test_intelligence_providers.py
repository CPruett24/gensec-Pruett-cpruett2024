"""Offline provider adapter tests using httpx.MockTransport."""

from __future__ import annotations

import gzip
import json
from types import SimpleNamespace

import httpx
import pytest

from intelligence.abuseipdb import ABUSEIPDB_CHECK_URL, AbuseIPDBAdapter
from intelligence.models import LookupStatus
from intelligence.otx import OTXAdapter
from intelligence.transport import MAX_RESPONSE_BYTES
import intelligence.transport as transport_module


def handler_for(payload, status_code=200, requests=None):
    """Return a deterministic MockTransport handler and capture requests."""
    def handler(request: httpx.Request) -> httpx.Response:
        if requests is not None:
            requests.append(request)
        return httpx.Response(status_code, json=payload)

    return httpx.MockTransport(handler)


def test_abuseipdb_request_and_normalization() -> None:
    """The fixed endpoint, header, query, and bounded metrics are normalized."""
    requests = []
    transport = handler_for(
        {
            "data": {
                "ipAddress": "8.8.8.8",
                "abuseConfidenceScore": 42,
                "totalReports": 7,
                "lastReportedAt": "2026-01-02T03:04:05+00:00",
                "comment": "untrusted provider content must not escape",
            }
        },
        requests=requests,
    )
    result = AbuseIPDBAdapter("synthetic-abuse-key", transport).lookup("8.8.8.8")
    assert result.status is LookupStatus.SUCCESS
    assert result.ip_address == "8.8.8.8"
    assert result.abuse_confidence_score == 42
    assert result.total_reports == 7
    assert result.last_reported_at is not None
    assert result.lookup_timestamp is not None
    assert "untrusted provider" not in result.model_dump_json()
    assert "synthetic-abuse-key" not in result.model_dump_json()
    request = requests[0]
    assert request.method == "GET"
    assert str(request.url) == f"{ABUSEIPDB_CHECK_URL}?ipAddress=8.8.8.8&maxAgeInDays=90"
    assert request.headers["Key"] == "synthetic-abuse-key"
    assert request.headers["Accept"] == "application/json"


@pytest.mark.parametrize("address", ["8.8.8.8", "2001:4860:4860::8888"])
def test_otx_request_uses_fixed_indicator_type(address: str) -> None:
    """OTX selects only the validated IPv4 or IPv6 general endpoint."""
    requests = []
    transport = handler_for(
        {"indicator": address, "pulse_info": {"count": 3, "pulses": [{"name": "untrusted"}]}},
        requests=requests,
    )
    result = OTXAdapter("synthetic-otx-key", transport).lookup(address)
    assert result.status is LookupStatus.SUCCESS
    assert result.pulse_count == 3
    request = requests[0]
    indicator_type = "IPv6" if ":" in address else "IPv4"
    assert request.method == "GET"
    assert str(request.url) == f"https://otx.alienvault.com/api/v1/indicators/{indicator_type}/{address}/general"
    assert request.headers["X-OTX-API-KEY"] == "synthetic-otx-key"
    assert "untrusted" not in result.model_dump_json()
    assert "synthetic-otx-key" not in result.model_dump_json()


def test_missing_credentials_make_no_request() -> None:
    """Blank credentials produce explicit unavailable results before transport use."""
    requests = []
    transport = handler_for({}, requests=requests)
    abuse = AbuseIPDBAdapter("", transport).lookup("8.8.8.8")
    otx = OTXAdapter(None, transport).lookup("8.8.8.8")
    assert abuse.status is LookupStatus.MISSING_CREDENTIALS
    assert otx.status is LookupStatus.MISSING_CREDENTIALS
    assert requests == []


@pytest.mark.parametrize(
    ("status_code", "expected"),
    [
        (401, LookupStatus.AUTHENTICATION_FAILURE),
        (403, LookupStatus.AUTHENTICATION_FAILURE),
        (429, LookupStatus.RATE_LIMITED),
        (500, LookupStatus.PROVIDER_FAILURE),
        (302, LookupStatus.PROVIDER_FAILURE),
    ],
)
def test_abuse_http_failures_are_sanitized(status_code: int, expected: LookupStatus) -> None:
    """Authentication, rate, server, and redirect responses do not expose bodies."""
    transport = handler_for({"detail": "secret provider response"}, status_code)
    result = AbuseIPDBAdapter("synthetic-key", transport).lookup("8.8.8.8")
    assert result.status is expected
    assert "secret" not in result.model_dump_json()


def test_network_timeout_is_normalized() -> None:
    """Transport exceptions become bounded statuses without exception text."""
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("secret timeout detail", request=request)

    result = OTXAdapter("synthetic-key", httpx.MockTransport(handler)).lookup("8.8.8.8")
    assert result.status is LookupStatus.TIMEOUT
    assert "secret" not in result.model_dump_json()


@pytest.mark.parametrize(
    "payload",
    [
        {"data": {"ipAddress": "8.8.8.8", "abuseConfidenceScore": 101, "totalReports": 1}},
        {"data": {"ipAddress": "8.8.8.8", "abuseConfidenceScore": 1, "totalReports": -1}},
        {"data": {"ipAddress": "1.1.1.1", "abuseConfidenceScore": 1, "totalReports": 1}},
        {"data": {"ipAddress": "8.8.8.8", "abuseConfidenceScore": "42", "totalReports": 1}},
        {"unexpected": []},
    ],
)
def test_abuse_malformed_metrics_are_not_silently_accepted(payload: dict) -> None:
    """Invalid ranges, types, identity, and structure become malformed status."""
    result = AbuseIPDBAdapter("synthetic-key", handler_for(payload)).lookup("8.8.8.8")
    assert result.status is LookupStatus.MALFORMED_RESPONSE
    assert result.abuse_confidence_score is None
    assert result.total_reports is None


def test_missing_and_zero_abuse_metrics_are_distinct() -> None:
    """Missing metrics remain unknown while valid zero is preserved."""
    missing = AbuseIPDBAdapter(
        "synthetic-key", handler_for({"data": {"ipAddress": "8.8.8.8"}})
    ).lookup("8.8.8.8")
    zero = AbuseIPDBAdapter(
        "synthetic-key",
        handler_for({"data": {"ipAddress": "8.8.8.8", "abuseConfidenceScore": 0, "totalReports": 0}}),
    ).lookup("8.8.8.8")
    assert missing.status is LookupStatus.SUCCESS
    assert missing.abuse_confidence_score is None
    assert missing.total_reports is None
    assert zero.status is LookupStatus.SUCCESS
    assert zero.abuse_confidence_score == 0
    assert zero.total_reports == 0


def test_otx_response_validation_distinguishes_missing_from_zero() -> None:
    """OTX pulse structure and nonnegative count are validated without raw text."""
    missing = OTXAdapter("synthetic-key", handler_for({"indicator": "8.8.8.8"})).lookup("8.8.8.8")
    unknown_count = OTXAdapter(
        "synthetic-key", handler_for({"indicator": "8.8.8.8", "pulse_info": {}})
    ).lookup("8.8.8.8")
    zero = OTXAdapter(
        "synthetic-key", handler_for({"indicator": "8.8.8.8", "pulse_info": {"count": 0}})
    ).lookup("8.8.8.8")
    negative = OTXAdapter(
        "synthetic-key", handler_for({"indicator": "8.8.8.8", "pulse_info": {"count": -1}})
    ).lookup("8.8.8.8")
    assert missing.status is LookupStatus.MALFORMED_RESPONSE
    assert unknown_count.status is LookupStatus.SUCCESS
    assert unknown_count.pulse_count is None
    assert zero.pulse_count == 0
    assert negative.status is LookupStatus.MALFORMED_RESPONSE


def test_invalid_json_and_oversized_decoded_response_are_bounded() -> None:
    """Invalid JSON and decoded bodies above the cap never reach normalization."""
    invalid_json = httpx.MockTransport(
        lambda request: httpx.Response(200, content=b"not-json")
    )
    too_large = httpx.MockTransport(
        lambda request: httpx.Response(200, content=b"{" + (b"x" * MAX_RESPONSE_BYTES))
    )
    first = OTXAdapter("synthetic-key", invalid_json).lookup("8.8.8.8")
    second = OTXAdapter("synthetic-key", too_large).lookup("8.8.8.8")
    assert first.status is LookupStatus.MALFORMED_RESPONSE
    assert second.status is LookupStatus.RESPONSE_TOO_LARGE


def test_compressed_response_is_counted_after_decoding() -> None:
    """The response cap applies to decoded bytes rather than compressed wire size."""
    body = json.dumps({"indicator": "8.8.8.8", "pulse_info": {"count": 0}}).encode()
    compressed = gzip.compress(body)
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200, headers={"Content-Encoding": "gzip"}, content=compressed
        )
    )
    result = OTXAdapter("synthetic-key", transport).lookup("8.8.8.8")
    assert result.status is LookupStatus.SUCCESS


def test_compressed_oversized_response_is_rejected_after_decoding() -> None:
    """Compressed wire data cannot bypass the decoded response-body cap."""
    body = b"{" + (b"x" * MAX_RESPONSE_BYTES)
    compressed = gzip.compress(body)
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200, headers={"Content-Encoding": "gzip"}, content=compressed
        )
    )
    result = OTXAdapter("synthetic-key", transport).lookup("8.8.8.8")
    assert result.status is LookupStatus.RESPONSE_TOO_LARGE


def test_total_lookup_deadline_is_enforced(monkeypatch) -> None:
    """A response that crosses the deadline is marked timeout before parsing."""
    clock_values = iter((0.0, 9.0))
    monkeypatch.setattr(
        transport_module,
        "time",
        SimpleNamespace(monotonic=lambda: next(clock_values)),
    )
    transport = handler_for({"indicator": "8.8.8.8", "pulse_info": {"count": 0}})
    result = OTXAdapter("synthetic-key", transport).lookup("8.8.8.8")
    assert result.status is LookupStatus.TIMEOUT
