"""Read-only AlienVault OTX indicator-general adapter."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from intelligence.models import LookupStatus, Provider, ProviderResult
from intelligence.transport import request_json
from intelligence.validation import InvalidPublicIP, validate_public_ip


OTX_BASE_URL = "https://otx.alienvault.com"


def _status_for_http(status_code: int) -> LookupStatus:
    """Map OTX HTTP classes to sanitized application statuses."""
    if status_code in {401, 403}:
        return LookupStatus.AUTHENTICATION_FAILURE
    if status_code == 429:
        return LookupStatus.RATE_LIMITED
    return LookupStatus.PROVIDER_FAILURE


class OTXAdapter:
    """Single-request OTX IPv4/IPv6 general-information adapter."""

    def __init__(self, api_key: str | None, transport: httpx.BaseTransport | None = None) -> None:
        self._api_key = api_key.strip() if isinstance(api_key, str) and api_key.strip() else None
        self._transport = transport

    def lookup(self, ip_address: str) -> ProviderResult:
        """Fetch only normalized pulse association count for one public IP."""
        timestamp = datetime.now(timezone.utc)
        try:
            canonical = validate_public_ip(ip_address)
        except InvalidPublicIP:
            return ProviderResult(
                provider=Provider.OTX,
                ip_address=None,
                status=LookupStatus.INVALID_IP,
                lookup_timestamp=timestamp,
                limitation="Only public globally routable IP addresses may be queried.",
            )
        if self._api_key is None:
            return ProviderResult(
                provider=Provider.OTX,
                ip_address=canonical,
                status=LookupStatus.MISSING_CREDENTIALS,
                lookup_timestamp=timestamp,
                limitation="OTX credentials are not configured.",
            )

        indicator_type = "IPv6" if ":" in canonical else "IPv4"
        url = f"{OTX_BASE_URL}/api/v1/indicators/{indicator_type}/{canonical}/general"
        result = request_json(
            url=url,
            headers={"X-OTX-API-KEY": self._api_key},
            params={},
            transport=self._transport,
        )
        if result.failure is not None:
            return ProviderResult(
                provider=Provider.OTX,
                ip_address=canonical,
                status=result.failure,
                lookup_timestamp=timestamp,
                limitation="OTX response could not be safely consumed.",
            )
        if result.status_code != 200:
            return ProviderResult(
                provider=Provider.OTX,
                ip_address=canonical,
                status=_status_for_http(result.status_code or 0),
                lookup_timestamp=timestamp,
                limitation="OTX returned an unavailable response.",
            )

        try:
            payload = result.payload
            if not isinstance(payload, dict):
                raise ValueError
            returned_indicator = payload.get("indicator")
            if returned_indicator is not None and validate_public_ip(returned_indicator) != canonical:
                raise ValueError
            pulse_info = payload.get("pulse_info")
            if pulse_info is None:
                return ProviderResult(
                    provider=Provider.OTX,
                    ip_address=canonical,
                    status=LookupStatus.MALFORMED_RESPONSE,
                    lookup_timestamp=timestamp,
                    limitation="OTX omitted the expected pulse information object.",
                )
            if not isinstance(pulse_info, dict):
                raise ValueError
            count = pulse_info.get("count")
            if count is not None and (isinstance(count, bool) or not isinstance(count, int) or count < 0):
                raise ValueError
            limitation = (
                "Pulse count is unavailable; unknown is not equivalent to zero."
                if count is None
                else "Pulse association is supporting intelligence, not proof of malicious behavior."
            )
            return ProviderResult(
                provider=Provider.OTX,
                ip_address=canonical,
                status=LookupStatus.SUCCESS,
                pulse_count=count,
                lookup_timestamp=timestamp,
                limitation=limitation,
            )
        except (KeyError, TypeError, ValueError):
            return ProviderResult(
                provider=Provider.OTX,
                ip_address=canonical,
                status=LookupStatus.MALFORMED_RESPONSE,
                lookup_timestamp=timestamp,
                limitation="OTX returned an unexpected response structure.",
            )
