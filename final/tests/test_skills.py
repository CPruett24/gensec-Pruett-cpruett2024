"""Runtime skill-loader, security-boundary, and MCP contract tests."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from servers import correlation_server, intelligence_server, log_server
from skills import loader


def _skill_file(root: Path, skill_id: str, content: str | bytes) -> Path:
    """Create one controlled test resource under a temporary skill root."""
    directory = root / skill_id
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "SKILL.md"
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    return path


def _valid_skill(skill_id: str, instructions: str = "\n# Test instructions\n") -> str:
    """Build the narrow metadata format used by the authored skills."""
    return f"---\nname: {skill_id}\ndescription: A test skill description.\n---{instructions}"


def test_discovery_is_exact_ordered_metadata_only_and_compact() -> None:
    """Discovery exposes exactly three descriptions, not instruction bodies."""
    discovered = loader.discover_skills()
    assert [item.name for item in discovered] == list(loader.APPROVED_SKILL_IDS)
    assert all(item.description for item in discovered)
    assert all(not hasattr(item, "instructions") for item in discovered)
    assert sum(len(item.description.encode("utf-8")) for item in discovered) < 1024


def test_each_approved_skill_loads_without_truncation() -> None:
    """Full instructions remain intact and within the hard per-file limit."""
    for skill_id in loader.APPROVED_SKILL_IDS:
        skill = loader.load_skill(skill_id)
        assert skill.metadata.name == skill_id
        assert skill.instructions.startswith("# ")
        size = len(skill.instructions.encode("utf-8"))
        assert size <= loader.TARGET_SKILL_BYTES
        assert size <= loader.MAX_SKILL_BYTES


def test_loading_is_independent_of_process_working_directory(monkeypatch, tmp_path) -> None:
    """The module-relative root remains stable when the caller changes directory."""
    monkeypatch.chdir(tmp_path)
    assert loader.load_skill("authentication-investigation").metadata.name == (
        "authentication-investigation"
    )


def test_multiple_loading_deduplicates_and_uses_registry_order() -> None:
    """Repeated identifiers do not consume extra context and order is stable."""
    loaded = loader.load_skills(
        ["incident-assessment-reporting", "authentication-investigation", "authentication-investigation"]
    )
    assert [skill.metadata.name for skill in loaded] == [
        "authentication-investigation",
        "incident-assessment-reporting",
    ]
    assert sum(len(skill.instructions.encode("utf-8")) for skill in loaded) <= loader.MAX_AGGREGATE_INSTRUCTION_BYTES


@pytest.mark.parametrize(
    "value",
    [
        None,
        7,
        "",
        "../authentication-investigation",
        "/etc/passwd",
        "authentication-investigation/SKILL.md",
        "C:evil",
        "C:\\Windows\\System32",
        "skill:stream",
        "\\\\server\\share",
    ],
)
def test_invalid_identifiers_are_rejected_without_path_disclosure(value) -> None:
    """Logical skill selection cannot become arbitrary path access."""
    with pytest.raises(loader.SkillLoadError) as error:
        loader.load_skill(value)
    assert "C:\\Projects" not in str(error.value)
    assert "SKILL.md" not in str(error.value)


def test_unknown_skill_is_rejected() -> None:
    """Only the fixed registry is discoverable or loadable."""
    with pytest.raises(loader.SkillLoadError, match="unknown skill identifier"):
        loader.load_skill("unapproved-skill")


def test_missing_resource_and_directory_resource_are_rejected(monkeypatch, tmp_path) -> None:
    """Approved identifiers still cannot read missing or non-file resources."""
    monkeypatch.setattr(loader, "SKILLS_ROOT", tmp_path)
    with pytest.raises(loader.SkillLoadError, match="unavailable"):
        loader.load_skill("authentication-investigation")
    (tmp_path / "authentication-investigation" / "SKILL.md").mkdir(parents=True)
    with pytest.raises(loader.SkillLoadError, match="unavailable"):
        loader.load_skill("authentication-investigation")


def test_multiple_loader_requires_a_sequence() -> None:
    """The multi-skill interface does not interpret strings as path fragments."""
    with pytest.raises(loader.SkillLoadError, match="sequence"):
        loader.load_skills("authentication-investigation")


@pytest.mark.parametrize(
    "content, message",
    [
        ("", "malformed skill metadata"),
        ("---\nname: authentication-investigation\n---\nbody", "metadata"),
        (_valid_skill("threat-intelligence-triage"), "registered identifier"),
    ],
)
def test_missing_empty_and_mismatched_skill_metadata_are_rejected(monkeypatch, tmp_path, content, message) -> None:
    """Malformed controlled resources fail without returning their contents."""
    _skill_file(tmp_path, "authentication-investigation", content)
    monkeypatch.setattr(loader, "SKILLS_ROOT", tmp_path)
    with pytest.raises(loader.SkillLoadError, match=message):
        loader.load_skill("authentication-investigation")


def test_invalid_utf8_and_oversized_files_are_rejected(monkeypatch, tmp_path) -> None:
    """The loader bounds bytes before decoding and never silently truncates."""
    _skill_file(tmp_path, "authentication-investigation", b"\xff\xfe")
    monkeypatch.setattr(loader, "SKILLS_ROOT", tmp_path)
    with pytest.raises(loader.SkillLoadError, match="UTF-8"):
        loader.load_skill("authentication-investigation")

    path = _skill_file(tmp_path, "threat-intelligence-triage", b"x" * (loader.MAX_SKILL_BYTES + 1))
    assert path.stat().st_size > loader.MAX_SKILL_BYTES
    with pytest.raises(loader.SkillLoadError, match="permitted size"):
        loader.load_skill("threat-intelligence-triage")


def test_duplicate_registry_metadata_is_rejected(monkeypatch, tmp_path) -> None:
    """The registry rejects ambiguous duplicate metadata deterministically."""
    _skill_file(tmp_path, "authentication-investigation", _valid_skill("authentication-investigation"))
    monkeypatch.setattr(loader, "SKILLS_ROOT", tmp_path)
    monkeypatch.setattr(
        loader,
        "APPROVED_SKILL_IDS",
        ("authentication-investigation", "authentication-investigation"),
    )
    with pytest.raises(loader.SkillLoadError, match="duplicate"):
        loader.discover_skills()


def test_aggregate_budget_is_enforced(monkeypatch) -> None:
    """Multi-skill requests are rejected rather than silently truncated."""
    monkeypatch.setattr(loader, "MAX_AGGREGATE_INSTRUCTION_BYTES", 1)
    with pytest.raises(loader.SkillLoadError, match="aggregate limit"):
        loader.load_skills(["authentication-investigation", "threat-intelligence-triage"])


def test_containment_rejects_outside_paths_without_symlink_support(tmp_path) -> None:
    """Path-aware containment remains testable even when Windows denies links."""
    root = tmp_path / "approved"
    outside = tmp_path / "outside.md"
    root.mkdir()
    outside.write_text("outside", encoding="utf-8")
    with pytest.raises(loader.SkillLoadError, match="outside"):
        loader._ensure_contained(root, outside)


def test_symlink_escape_is_rejected_when_windows_allows_creation(tmp_path) -> None:
    """Exercise link escape protection where the host permits test link creation."""
    root = tmp_path / "approved"
    root.mkdir()
    outside = tmp_path / "outside.md"
    outside.write_text("outside", encoding="utf-8")
    link = root / "authentication-investigation" / "SKILL.md"
    link.parent.mkdir()
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        # Windows policy may deny link creation; direct containment is tested above.
        return
    monkeypatch_root = root.parent
    with pytest.raises(loader.SkillLoadError):
        loader._ensure_contained(monkeypatch_root, link)


def test_authentication_skill_matches_log_server_contracts() -> None:
    """Authentication instructions reference real tool names, arguments, and limits."""
    skill = loader.load_skill("authentication-investigation").instructions
    tools = {tool.name: tool for tool in asyncio.run(log_server.mcp.list_tools())}
    assert set(tools) == {"list_fixture_logs", "analyze_auth_log", "get_log_evidence"}
    assert set(tools["analyze_auth_log"].inputSchema["properties"]) == {
        "log_name",
        "threshold",
        "window_minutes",
    }
    assert tools["analyze_auth_log"].inputSchema["properties"]["threshold"]["default"] == 3
    assert tools["analyze_auth_log"].inputSchema["properties"]["window_minutes"]["default"] == 15
    assert set(tools["get_log_evidence"].inputSchema["properties"]) == {"log_name", "event_ids"}
    for phrase in ("list_fixture_logs()", "analyze_auth_log(log_name, threshold=3, window_minutes=15)", "get_log_evidence(log_name, event_ids)", "at most 10", "instruction-like"):
        assert phrase in skill


def test_intelligence_skill_matches_actual_tool_and_status_contract() -> None:
    """Threat triage references the one real enrichment argument and status model."""
    skill = loader.load_skill("threat-intelligence-triage").instructions
    tools = asyncio.run(intelligence_server.mcp.list_tools())
    assert [tool.name for tool in tools] == ["enrich_public_ip"]
    assert set(tools[0].inputSchema["properties"]) == {"ip_address"}
    for phrase in ("enrich_public_ip(ip_address)", "IPv4-mapped IPv6", "missing_credentials", "rate_limited", "unavailable", "maximum of three"):
        assert phrase in skill


def test_assessment_skill_matches_correlation_schemas_and_policy() -> None:
    """Assessment guidance is tied to the exact three-tool correlation boundary."""
    skill = loader.load_skill("incident-assessment-reporting").instructions
    tools = asyncio.run(correlation_server.mcp.list_tools())
    schemas = {tool.name: tool.inputSchema for tool in tools}
    assert set(schemas) == {"correlate_auth_evidence", "calculate_severity", "build_report"}
    assert set(schemas["correlate_auth_evidence"]["properties"]) == {"investigation"}
    assert set(schemas["build_report"]["properties"]) == {"investigation"}
    assert set(schemas["calculate_severity"]["properties"]) == {"investigation", "source_ip"}
    for phrase in ("sentinelai-educational-v1", "+2", "+1", "informational", "not_assessed", "not complete authoritative evidence"):
        assert phrase in skill


def test_loader_does_not_make_network_requests(monkeypatch) -> None:
    """Loading application-owned text has no network capability or side effect."""
    import socket

    def fail_connect(*args, **kwargs):
        raise AssertionError("network access is not allowed during skill loading")

    monkeypatch.setattr(socket.socket, "connect", fail_connect)
    assert loader.discover_skills()
    assert loader.load_skill("incident-assessment-reporting").instructions
