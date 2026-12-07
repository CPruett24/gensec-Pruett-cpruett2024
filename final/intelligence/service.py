"""Deterministic multi-provider threat-intelligence orchestration."""

from __future__ import annotations

import os
from typing import Mapping

from intelligence.abuseipdb import AbuseIPDBAdapter
from intelligence.models import CoverageStatus, IntelligenceLookup, LookupStatus, Provider, ProviderResult
from intelligence.otx import OTXAdapter
from intelligence.validation import InvalidPublicIP, validate_public_ip


class ThreatIntelligenceService:
    """Query AbuseIPDB then OTX once each, preserving partial results."""

    def __init__(self, abuseipdb: AbuseIPDBAdapter, otx: OTXAdapter) -> None:
        self._providers = ((Provider.ABUSEIPDB, abuseipdb), (Provider.OTX, otx))

    def lookup(self, ip_address: str) -> IntelligenceLookup:
        """Validate before either adapter can issue an external request."""
        try:
            canonical = validate_public_ip(ip_address)
        except InvalidPublicIP:
            invalid_results = [
                ProviderResult(
                    provider=provider,
                    ip_address=None,
                    status=LookupStatus.INVALID_IP,
                    limitation="Only public globally routable IP addresses may be queried.",
                )
                for provider, _ in self._providers
            ]
            return IntelligenceLookup(
                requested_ip=str(ip_address)[:128] if isinstance(ip_address, str) else "<invalid>",
                canonical_ip=None,
                coverage=CoverageStatus.UNAVAILABLE,
                providers=invalid_results,
                limitations=["No external request was made for an invalid or nonpublic IP address."],
            )

        results: list[ProviderResult] = []
        for provider, adapter in self._providers:
            try:
                result = adapter.lookup(canonical)
            except Exception:
                result = ProviderResult(
                    provider=provider,
                    ip_address=canonical,
                    status=LookupStatus.PROVIDER_FAILURE,
                    limitation="Provider adapter failed without exposing internal details.",
                )
            results.append(result)
        successes = sum(result.status is LookupStatus.SUCCESS for result in results)
        if successes == len(results):
            coverage = CoverageStatus.COMPLETE
        elif successes:
            coverage = CoverageStatus.PARTIAL
        else:
            coverage = CoverageStatus.UNAVAILABLE
        limitations = [
            "Public IP lookup discloses the queried address to external providers.",
        ]
        if coverage is not CoverageStatus.COMPLETE:
            limitations.append("Unavailable provider intelligence is not negative intelligence.")
        return IntelligenceLookup(
            requested_ip=ip_address,
            canonical_ip=canonical,
            coverage=coverage,
            providers=results,
            limitations=limitations,
        )


def service_from_environment(environ: Mapping[str, str] | None = None) -> ThreatIntelligenceService:
    """Build the service from only the established provider environment names."""
    values = os.environ if environ is None else environ
    return ThreatIntelligenceService(
        AbuseIPDBAdapter(values.get("ABUSEIPDB_API_KEY")),
        OTXAdapter(values.get("OTX_API_KEY")),
    )
