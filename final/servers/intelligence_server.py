"""FastMCP STDIO boundary for public-IP threat-intelligence enrichment.

This module exposes one tool and delegates validation, provider requests, and
coverage semantics to ``intelligence.service``. Importing it does not load
credentials or perform network activity.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from mcp.server.fastmcp import FastMCP

from intelligence.models import IntelligenceLookup
from intelligence.service import service_from_environment


RESPONSE_LIMIT_BYTES = 4096
PROJECT_ENVIRONMENT_PATH = Path(__file__).resolve().parents[1] / ".env"
DISABLE_DOTENV_VARIABLE = "SENTINELAI_DISABLE_DOTENV"

mcp = FastMCP(
    "sentinelai-threat-intelligence",
    instructions="Read-only public-IP intelligence using configured providers.",
)


def _serialized_size(payload: dict[str, Any]) -> int:
    """Measure the compact UTF-8 application payload."""
    return len(json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("utf-8"))


def _error(code: str, message: str) -> dict[str, Any]:
    """Return a bounded error without exception or credential content."""
    return {
        "ok": False,
        "error": {"code": code, "message": message},
        "response_truncated": False,
        "response_limit_bytes": RESPONSE_LIMIT_BYTES,
    }


def _service_for_invocation():
    """Load only the project-local .env unless test isolation disables it."""
    if os.environ.get(DISABLE_DOTENV_VARIABLE) != "1":
        load_dotenv(dotenv_path=PROJECT_ENVIRONMENT_PATH, override=False)
    return service_from_environment()


def _provider_view(provider: dict[str, Any], limitation_limit: int | None = None) -> dict[str, Any]:
    """Keep only normalized provider fields and optionally bound limitations."""
    allowed = {
        "provider",
        "ip_address",
        "status",
        "abuse_confidence_score",
        "total_reports",
        "pulse_count",
        "last_reported_at",
        "lookup_timestamp",
        "limitation",
    }
    view = {key: value for key, value in provider.items() if key in allowed}
    if limitation_limit is not None and isinstance(view.get("limitation"), str):
        view["limitation"] = view["limitation"][:limitation_limit]
    return view


def _lookup_payload(lookup: IntelligenceLookup) -> dict[str, Any]:
    """Serialize normalized intelligence and enforce the 4 KiB response cap."""
    serialized = lookup.model_dump(mode="json")
    full = {
        "ok": True,
        **serialized,
        "response_truncated": False,
        "response_limit_bytes": RESPONSE_LIMIT_BYTES,
        "omitted_detail_count": 0,
    }
    if _serialized_size(full) <= RESPONSE_LIMIT_BYTES:
        return full

    provider_views = [
        _provider_view(provider, limitation_limit=120) for provider in serialized["providers"]
    ]
    top_limitations = serialized["limitations"][:2]
    omitted_detail_count = len(serialized["limitations"]) - len(top_limitations)
    omitted_detail_count += sum(
        1
        for provider in serialized["providers"]
        if isinstance(provider.get("limitation"), str) and len(provider["limitation"]) > 120
    )
    reduced = {
        "ok": True,
        "requested_ip": serialized["requested_ip"],
        "canonical_ip": serialized["canonical_ip"],
        "coverage": serialized["coverage"],
        "providers": provider_views,
        "limitations": top_limitations
        + ["MCP response detail was reduced to the 4,096-byte payload limit."],
        "response_truncated": True,
        "response_limit_bytes": RESPONSE_LIMIT_BYTES,
        "omitted_detail_count": omitted_detail_count,
    }
    if _serialized_size(reduced) <= RESPONSE_LIMIT_BYTES:
        return reduced

    # Preserve identity, status, metrics, and coverage even if future model
    # fields make the first deterministic reduction insufficient.
    minimal_providers = []
    for provider in serialized["providers"]:
        minimal_providers.append(
            {
                "provider": provider["provider"],
                "ip_address": provider["ip_address"],
                "status": provider["status"],
                "abuse_confidence_score": provider.get("abuse_confidence_score"),
                "total_reports": provider.get("total_reports"),
                "pulse_count": provider.get("pulse_count"),
            }
        )
    return {
        "ok": True,
        "requested_ip": serialized["requested_ip"],
        "canonical_ip": serialized["canonical_ip"],
        "coverage": serialized["coverage"],
        "providers": minimal_providers,
        "limitations": ["MCP response detail was reduced to the 4,096-byte payload limit."],
        "response_truncated": True,
        "response_limit_bytes": RESPONSE_LIMIT_BYTES,
        "omitted_detail_count": omitted_detail_count + len(serialized["limitations"]),
    }


@mcp.tool()
def enrich_public_ip(ip_address: str) -> dict[str, Any]:
    """Enrich one public IP with normalized, read-only provider intelligence.

    Results describe supporting reputation evidence only. They do not establish
    maliciousness, brute force, or account compromise.
    """
    try:
        return _lookup_payload(_service_for_invocation().lookup(ip_address))
    except Exception:
        return _error("intelligence_unavailable", "Threat intelligence could not be safely returned.")


if __name__ == "__main__":
    mcp.run(transport="stdio")
