"""Bounded HTTPS transport shared by the provider adapters."""

from __future__ import annotations

from dataclasses import dataclass
import json
import time
from typing import Any, Mapping

import httpx

from intelligence.models import LookupStatus


MAX_RESPONSE_BYTES = 256 * 1024
LOOKUP_DEADLINE_SECONDS = 8.0
HTTP_TIMEOUT = httpx.Timeout(5.0, connect=3.0, read=5.0, write=3.0, pool=2.0)


@dataclass(frozen=True)
class HTTPResult:
    """Sanitized HTTP outcome with no response body retained on errors."""

    status_code: int | None
    payload: Any = None
    failure: LookupStatus | None = None


def request_json(
    *,
    url: str,
    headers: Mapping[str, str],
    params: Mapping[str, str | int],
    transport: httpx.BaseTransport | None,
) -> HTTPResult:
    """Perform one fixed HTTPS request with bounded decoded-body consumption."""
    started = time.monotonic()
    try:
        with httpx.Client(
            transport=transport,
            verify=True,
            follow_redirects=False,
            trust_env=False,
            timeout=HTTP_TIMEOUT,
        ) as client:
            with client.stream("GET", url, headers=dict(headers), params=dict(params)) as response:
                status_code = response.status_code
                if status_code != 200:
                    return HTTPResult(status_code=status_code)
                body = bytearray()
                for chunk in response.iter_bytes():
                    if time.monotonic() - started > LOOKUP_DEADLINE_SECONDS:
                        return HTTPResult(status_code=status_code, failure=LookupStatus.TIMEOUT)
                    body.extend(chunk)
                    if len(body) > MAX_RESPONSE_BYTES:
                        return HTTPResult(status_code=status_code, failure=LookupStatus.RESPONSE_TOO_LARGE)
                if time.monotonic() - started > LOOKUP_DEADLINE_SECONDS:
                    return HTTPResult(status_code=status_code, failure=LookupStatus.TIMEOUT)
                try:
                    return HTTPResult(status_code=status_code, payload=json.loads(bytes(body)))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    return HTTPResult(status_code=status_code, failure=LookupStatus.MALFORMED_RESPONSE)
    except httpx.TimeoutException:
        return HTTPResult(status_code=None, failure=LookupStatus.TIMEOUT)
    except httpx.NetworkError:
        return HTTPResult(status_code=None, failure=LookupStatus.NETWORK_FAILURE)
    except httpx.HTTPError:
        return HTTPResult(status_code=None, failure=LookupStatus.NETWORK_FAILURE)
