"""Read-only AbuseIPDB v2 check adapter."""

from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
from typing import Any

import httpx

from intelligence.models import LookupStatus, Provider, ProviderResult
from intelligence.transport import request_json
from intelligence.validation import InvalidPublicIP, validate_public_ip


ABUSEIPDB_CHECK_URL = "https://api.abuseipdb.com/api/v2/check"
ABUSEIPDB_MAX_AGE_DAYS = 90


def _status_for_http(status_code: int) -> LookupStatus:
    """Map provider HTTP classes without exposing provider response text."""
    if status_code in {401, 403}:
        return LookupStatus.AUTHENTICATION_FAILURE
    if status_code == 429:
        return LookupStatus.RATE_LIMITED
    return LookupStatus.PROVIDER_FAILURE


def _parse_timestamp(value: Any) -> datetime | None:
    """Parse a provider timestamp only when it is a valid timezone-aware string."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError
    return parsed.astimezone(timezone.utc)


class AbuseIPDBAdapter:
    """Single-request AbuseIPDB adapter with injectable transport for tests."""

    def __init__(self, api_key: str | None, transport: httpx.BaseTransport | None = None) -> None:
        self._api_key = api_key.strip() if isinstance(api_key, str) and api_key.strip() else None
        self._transport = transport

    def lookup(self, ip_address: str) -> ProviderResult:
        """Check one validated public IP without returning raw provider data."""
        timestamp = datetime.now(timezone.utc)
        try:
            canonical = validate_public_ip(ip_address)
        except InvalidPublicIP:
            return ProviderResult(
                provider=Provider.ABUSEIPDB,
                ip_address=None,
                status=LookupStatus.INVALID_IP,
                lookup_timestamp=timestamp,
                limitation="Only public globally routable IP addresses may be queried.",
            )
        if self._api_key is None:
            return ProviderResult(
                provider=Provider.ABUSEIPDB,
                ip_address=canonical,
                status=LookupStatus.MISSING_CREDENTIALS,
                lookup_timestamp=timestamp,
                limitation="AbuseIPDB credentials are not configured.",
            )

        result = request_json(
            url=ABUSEIPDB_CHECK_URL,
            headers={"Key": self._api_key, "Accept": "application/json"},
            params={"ipAddress": canonical, "maxAgeInDays": ABUSEIPDB_MAX_AGE_DAYS},
            transport=self._transport,
        )
        if result.failure is not None:
            return ProviderResult(
                provider=Provider.ABUSEIPDB,
                ip_address=canonical,
                status=result.failure,
                lookup_timestamp=timestamp,
                limitation="AbuseIPDB response could not be safely consumed.",
            )
        if result.status_code != 200:
            status = _status_for_http(result.status_code or 0)
            return ProviderResult(
                provider=Provider.ABUSEIPDB,
                ip_address=canonical,
                status=status,
                lookup_timestamp=timestamp,
                limitation="AbuseIPDB returned an unavailable response.",
            )

        try:
            data = result.payload["data"]
            if not isinstance(data, dict):
                raise ValueError
            returned_ip = data.get("ipAddress")
            if returned_ip is not None and validate_public_ip(returned_ip) != canonical:
                raise ValueError
            score = data.get("abuseConfidenceScore")
            reports = data.get("totalReports")
            if score is not None and (isinstance(score, bool) or not isinstance(score, int) or not 0 <= score <= 100):
                raise ValueError
            if reports is not None and (isinstance(reports, bool) or not isinstance(reports, int) or reports < 0):
                raise ValueError
            last_reported = _parse_timestamp(data.get("lastReportedAt"))
            missing = []
            if score is None:
                missing.append("abuse confidence score")
            if reports is None:
                missing.append("report count")
            limitation = (
                "Missing metrics remain unknown. " + ", ".join(missing) + "."
                if missing
                else "The score reflects AbuseIPDB reports and is not proof of malicious activity."
            )
            return ProviderResult(
                provider=Provider.ABUSEIPDB,
                ip_address=canonical,
                status=LookupStatus.SUCCESS,
                abuse_confidence_score=score,
                total_reports=reports,
                last_reported_at=last_reported,
                lookup_timestamp=timestamp,
                limitation=limitation,
            )
        except (KeyError, TypeError, ValueError):
            return ProviderResult(
                provider=Provider.ABUSEIPDB,
                ip_address=canonical,
                status=LookupStatus.MALFORMED_RESPONSE,
                lookup_timestamp=timestamp,
                limitation="AbuseIPDB returned an unexpected response structure.",
            )
