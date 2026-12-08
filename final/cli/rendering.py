"""Bounded, terminal-safe rendering for SentinelAI application output."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Any

from agent.models import AgentResult, ToolTrace
from client.registry import LoadedToolDescription
from skills.loader import SkillMetadata


def safe_terminal_text(value: object, limit: int = 240) -> str:
    """Remove terminal control characters and bound untrusted displayed text."""
    text = str(value)
    cleaned = "".join(
        character
        if character in "\n\t" or ord(character) >= 0x20
        else " "
        for character in text
    )
    return cleaned[:limit]


def render_startup(
    *,
    groq_status: str,
    intelligence_status: str,
    skills: Sequence[SkillMetadata],
    tools: Sequence[LoadedToolDescription] | None,
    mcp_error: str | None = None,
) -> str:
    """Render status without displaying credential values or raw errors."""
    lines = [
        "SentinelAI",
        "Agentic defensive investigation of approved authentication evidence.",
        "",
        "Investigation modes: deterministic local analysis; optional AI-assisted planning.",
        f"Groq: {safe_terminal_text(groq_status)}",
        f"Threat intelligence: {safe_terminal_text(intelligence_status)}",
        f"Skills available: {len(skills)} approved metadata entries.",
    ]
    if tools is not None:
        lines.append(f"MCP availability: verified {len(tools)} approved tools across 3 servers.")
    else:
        lines.append("MCP availability: unavailable; investigations will report a sanitized startup error.")
    if mcp_error:
        lines.append(f"MCP status detail: {safe_terminal_text(mcp_error)}")
    return "\n".join(lines)


def render_menu() -> str:
    """Render the numbered interactive menu."""
    return "\n".join(
        [
            "",
            "Main menu",
            "  1. Investigate authentication logs",
            "  2. Investigate a public IP address",
            "  3. List approved investigation fixtures",
            "  4. View investigation skills and MCP tools",
            "  5. View capabilities and limitations",
            "  0. Exit SentinelAI",
        ]
    )


def render_fixtures(fixtures: Iterable[dict[str, Any]]) -> str:
    """Render only logical fixture names and bounded descriptions."""
    lines = ["Approved synthetic fixtures:"]
    for item in fixtures:
        if isinstance(item, dict):
            name = safe_terminal_text(item.get("name", "unknown"), 80)
            description = safe_terminal_text(item.get("description", ""), 180)
            lines.append(f"  {name}: {description}")
    return "\n".join(lines)


def render_skills_and_tools(
    skills: Sequence[SkillMetadata], tools: Sequence[LoadedToolDescription] | None
) -> str:
    """Render runtime-loadable skill metadata and discovered tool descriptions."""
    lines = ["Investigation skills:"]
    for skill in skills:
        lines.append(f"  {safe_terminal_text(skill.name, 80)}: {safe_terminal_text(skill.description, 180)}")
    lines.append("\nApproved MCP tools:")
    if tools is None:
        lines.append("  Discovery unavailable; the fixed registry contains 7 approved tools.")
    else:
        for tool in tools:
            lines.append(
                f"  {safe_terminal_text(tool.server_id, 60)}/"
                f"{safe_terminal_text(tool.tool_name, 80)}: "
                f"{safe_terminal_text(tool.description, 180)}"
            )
    return "\n".join(lines)


def render_capabilities() -> str:
    """Render the concise academic demonstration capabilities screen."""
    return "\n".join(
        [
            "Capabilities",
            "  - Analyze approved synthetic OpenSSH authentication fixtures.",
            "  - Detect repeated failures, success-after-failure bursts, and multiple targets.",
            "  - Retrieve bounded supporting evidence identifiers.",
            "  - Optionally enrich eligible public IPs through AbuseIPDB and AlienVault OTX.",
            "  - Correlate evidence and calculate the educational deterministic severity policy.",
            "  - Use three custom MCP servers, a controlled client, and three runtime skills.",
            "  - Use bounded Groq planning with deterministic fallback.",
            "",
            "Limitations",
            "  - Only approved synthetic fixtures and supported authentication formats are analyzed.",
            "  - Malformed, unsupported, incomplete, conflicting, and truncated evidence is labeled.",
            "  - External enrichment requires explicit authorization, eligible public IPs, and provider availability.",
            "  - Reputation metrics are corroboration, not proof of maliciousness or compromise.",
            "  - Severity is an educational heuristic; IPs do not establish attacker identity.",
            "  - Token accounting is approximate, model interpretation is untrusted, and no remediation is automatic.",
            "  - Live Groq/provider compatibility is not verified offline; Windows has one symlink-test skip.",
        ]
    )


def render_result(result: AgentResult) -> str:
    """Render authoritative fields and bounded execution metadata."""
    report = result.authoritative_report or {}
    report_data = report.get("result") if isinstance(report, dict) else None
    presentation_truncated = bool(report.get("response_truncated")) if isinstance(report, dict) else False
    completeness = (
        "presentation truncated; underlying application evidence was retained"
        if presentation_truncated
        else "yes" if result.complete else "no"
    )
    lines = [
        "Investigation report",
        f"  Scope: {safe_terminal_text(_scope_label(result.scope), 180)}",
        f"  Execution mode: {safe_terminal_text(result.execution_mode, 80)}",
        f"  Selected skills: {safe_terminal_text(', '.join(result.selected_skills) or 'none', 180)}",
        f"  Complete: {completeness}",
    ]
    if isinstance(report_data, dict):
        assessments = report_data.get("assessments", [])
        if isinstance(assessments, list) and assessments:
            lines.append("  Assessments:")
            for assessment in assessments[:10]:
                lines.extend(_render_assessment(assessment))
        else:
            lines.append("  Observed authentication findings: none retained.")
            if result.intelligence_coverage:
                lines.append(
                    "  External intelligence coverage: "
                    f"{safe_terminal_text(result.intelligence_coverage, 40)} "
                    "(no local incident assessment was produced)."
                )
            if result.intelligence_providers:
                lines.append("  External intelligence results:")
                lines.extend(_render_providers(result.intelligence_providers))
        lines.extend(_render_recommendations(report_data.get("recommendations")))
    if result.fallback_reason:
        lines.append(f"  Fallback/status: {safe_terminal_text(result.fallback_reason, 180)}")
    if result.ai_assisted_explanation:
        lines.append("  AI-assisted interpretation (non-authoritative):")
        lines.append(f"    {safe_terminal_text(result.ai_assisted_explanation, 1000)}")
    lines.append("  Execution trace:")
    if result.tool_trace:
        lines.extend(_render_trace(result.tool_trace))
    else:
        lines.append("    none")
    if result.mcp_budget:
        lines.append(
            "  MCP budget: "
            f"{result.mcp_budget.invocation_attempts}/{result.mcp_budget.max_invocation_attempts} calls; "
            f"{result.mcp_budget.enrichment_targets}/{result.mcp_budget.max_enrichment_targets} enrichment targets."
        )
    lines.append(
        "  Model budget: "
        f"{result.usage.request_count} requests, "
        f"{result.usage.reported_total_tokens} reported tokens, "
        f"{result.usage.rolling_budget_target}-token rolling target."
    )
    if result.limitations:
        lines.append("  Limitations and integrity notes:")
        lines.extend(f"    - {safe_terminal_text(item, 260)}" for item in result.limitations[:12])
    if result.errors:
        lines.append("  Sanitized execution errors:")
        lines.extend(f"    - {safe_terminal_text(item, 180)}" for item in result.errors[:8])
    return "\n".join(lines)


def _scope_label(scope: dict[str, Any]) -> str:
    """Format only application-controlled scope fields."""
    if scope.get("fixture_name"):
        return f"fixture {scope['fixture_name']} (threshold {scope.get('threshold')}, window {scope.get('window_minutes')} minutes)"
    if scope.get("standalone_public_ip"):
        return f"standalone public IP {scope['standalone_public_ip']}"
    return "not acquired"


def _render_assessment(assessment: object) -> list[str]:
    """Render one bounded source-IP assessment without raw evidence."""
    if not isinstance(assessment, dict):
        return []
    source_ip = safe_terminal_text(assessment.get("source_ip", "unknown"), 128)
    severity = assessment.get("severity") if isinstance(assessment.get("severity"), dict) else {}
    confidence = assessment.get("confidence") if isinstance(assessment.get("confidence"), dict) else {}
    coverage = assessment.get("intelligence_coverage") or "not requested"
    lines = [
        f"    - Source IP: {source_ip}",
        f"      Severity: {safe_terminal_text(severity.get('label', 'not assessed'), 40)} "
        f"(score {safe_terminal_text(severity.get('score', 'n/a'), 20)}, "
        f"policy {safe_terminal_text(severity.get('policy_version', 'unknown'), 80)})",
        f"      Local confidence: {safe_terminal_text(confidence.get('level', 'not assessed'), 40)}",
        f"      Intelligence coverage: {safe_terminal_text(coverage, 40)}",
        f"      Supporting evidence references: {len(assessment.get('supporting_event_ids', [])) if isinstance(assessment.get('supporting_event_ids'), list) else 0}",
    ]
    findings = assessment.get("observed_findings")
    if isinstance(findings, list) and findings:
        lines.append("      Findings:")
        for finding in findings[:8]:
            if isinstance(finding, dict):
                lines.append(
                    f"        - {safe_terminal_text(finding.get('finding_type', 'finding'), 80)}"
                    f" ({safe_terminal_text(finding.get('failure_count', 'n/a'), 20)} failures)"
                )
    providers = assessment.get("provider_summaries")
    if isinstance(providers, list) and providers:
        lines.append("      External intelligence:")
        lines.extend(_render_providers(providers))
    return lines


def _render_providers(providers: object) -> list[str]:
    """Render normalized provider identity, status, and numeric metrics only."""
    if not isinstance(providers, list):
        return []
    lines = []
    for provider in providers[:2]:
        if not isinstance(provider, dict):
            continue
        metrics = []
        for key in ("abuse_confidence_score", "total_reports", "pulse_count"):
            if provider.get(key) is not None:
                metrics.append(f"{key}={provider[key]}")
        suffix = f" ({', '.join(metrics)})" if metrics else ""
        lines.append(
            f"    - {safe_terminal_text(provider.get('provider', 'provider'), 40)}: "
            f"{safe_terminal_text(provider.get('status', 'unknown'), 50)}{suffix}"
        )
    return lines


def _render_recommendations(value: object) -> list[str]:
    """Render fixed defensive recommendations only."""
    if not isinstance(value, list) or not value:
        return []
    return [
        "  Defensive recommendations:",
        *[f"    - {safe_terminal_text(item, 240)}" for item in value[:8] if isinstance(item, str)],
    ]


def _render_trace(trace: Sequence[ToolTrace]) -> list[str]:
    """Render recorded actions without model arguments or raw tool content."""
    lines = []
    for item in trace[:8]:
        detail = safe_terminal_text(item.error_category, 80) if item.error_category else "ok"
        budget = f", budget {item.budget_used}" if item.budget_used is not None else ""
        truncated = ", presentation truncated" if item.response_truncated else ""
        lines.append(
            f"    - {safe_terminal_text(item.action, 80)}: {safe_terminal_text(item.status, 40)} "
            f"({detail}{budget}{truncated})"
        )
    return lines
