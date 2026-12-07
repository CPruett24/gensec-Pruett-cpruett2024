"""Offline multi-provider orchestration and coverage tests."""

from __future__ import annotations

import httpx

from intelligence.abuseipdb import AbuseIPDBAdapter
from intelligence.models import CoverageStatus, LookupStatus, Provider
from intelligence.otx import OTXAdapter
from intelligence.service import ThreatIntelligenceService, service_from_environment


def transport_for(payload, requests, status_code=200):
    """Capture fixed requests for service-level assertions."""
    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(status_code, json=payload)

    return httpx.MockTransport(handler)


def configured_service(abuse_transport, otx_transport) -> ThreatIntelligenceService:
    """Create a service with synthetic credentials and injected transports."""
    return ThreatIntelligenceService(
        AbuseIPDBAdapter("synthetic-abuse-key", abuse_transport),
        OTXAdapter("synthetic-otx-key", otx_transport),
    )


def test_both_providers_succeed_in_deterministic_order() -> None:
    """Complete coverage preserves provider order and zero-valued metrics."""
    abuse_requests = []
    otx_requests = []
    service = configured_service(
        transport_for(
            {"data": {"ipAddress": "8.8.8.8", "abuseConfidenceScore": 0, "totalReports": 0}},
            abuse_requests,
        ),
        transport_for(
            {"indicator": "8.8.8.8", "pulse_info": {"count": 0}}, otx_requests
        ),
    )
    result = service.lookup("8.8.8.8")
    assert result.coverage is CoverageStatus.COMPLETE
    assert [item.provider for item in result.providers] == [Provider.ABUSEIPDB, Provider.OTX]
    assert result.providers[0].total_reports == 0
    assert result.providers[1].pulse_count == 0
    assert len(abuse_requests) == 1
    assert len(otx_requests) == 1


def test_one_provider_failure_preserves_partial_result() -> None:
    """A successful provider is retained when the other provider is unavailable."""
    abuse_requests = []
    otx_requests = []
    service = configured_service(
        transport_for(
            {"data": {"ipAddress": "8.8.8.8", "abuseConfidenceScore": 10, "totalReports": 1}},
            abuse_requests,
        ),
        transport_for({"error": "untrusted"}, otx_requests, status_code=429),
    )
    result = service.lookup("8.8.8.8")
    assert result.coverage is CoverageStatus.PARTIAL
    assert result.providers[0].status is LookupStatus.SUCCESS
    assert result.providers[1].status is LookupStatus.RATE_LIMITED
    assert len(abuse_requests) == len(otx_requests) == 1
    assert "untrusted" not in result.model_dump_json()


def test_unconfigured_providers_are_unavailable_without_requests() -> None:
    """Missing keys are not interpreted as empty successful intelligence."""
    service = service_from_environment({"ABUSEIPDB_API_KEY": "", "OTX_API_KEY": ""})
    result = service.lookup("8.8.8.8")
    assert result.coverage is CoverageStatus.UNAVAILABLE
    assert all(item.status is LookupStatus.MISSING_CREDENTIALS for item in result.providers)


def test_invalid_ip_prevents_both_provider_requests() -> None:
    """Service validation precedes both adapters and produces explicit statuses."""
    abuse_requests = []
    otx_requests = []
    service = configured_service(
        transport_for({}, abuse_requests), transport_for({}, otx_requests)
    )
    result = service.lookup("192.0.2.1")
    assert result.coverage is CoverageStatus.UNAVAILABLE
    assert result.canonical_ip is None
    assert [item.status for item in result.providers] == [
        LookupStatus.INVALID_IP,
        LookupStatus.INVALID_IP,
    ]
    assert abuse_requests == []
    assert otx_requests == []


class FailingAdapter:
    """Synthetic adapter used to verify service failure isolation."""

    def __init__(self, provider: Provider) -> None:
        self.provider = provider
        self.calls = 0

    def lookup(self, ip_address: str):
        self.calls += 1
        raise RuntimeError("synthetic internal detail")


class SuccessfulAdapter:
    """Synthetic provider that returns bounded success without network access."""

    def __init__(self, provider: Provider) -> None:
        self.provider = provider
        self.calls = 0

    def lookup(self, ip_address: str):
        self.calls += 1
        from intelligence.models import ProviderResult

        return ProviderResult(
            provider=self.provider,
            ip_address=ip_address,
            status=LookupStatus.SUCCESS,
            limitation="synthetic success",
        )


def test_service_isolates_adapter_exceptions_and_calls_each_once() -> None:
    """Unexpected adapter errors are sanitized and do not suppress a peer result."""
    failed = FailingAdapter(Provider.ABUSEIPDB)
    successful = SuccessfulAdapter(Provider.OTX)
    result = ThreatIntelligenceService(failed, successful).lookup("8.8.8.8")
    assert result.coverage is CoverageStatus.PARTIAL
    assert result.providers[0].status is LookupStatus.PROVIDER_FAILURE
    assert result.providers[1].status is LookupStatus.SUCCESS
    assert failed.calls == successful.calls == 1
    serialized = result.model_dump_json()
    assert "synthetic internal detail" not in serialized
