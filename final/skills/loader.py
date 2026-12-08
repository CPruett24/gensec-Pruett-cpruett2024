"""Bounded runtime loader for SentinelAI's application-owned skill files.

Discovery exposes only validated metadata. Loading is limited to the fixed
registry below and returns instructional text without executing it.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
import re


APPROVED_SKILL_IDS = (
    "authentication-investigation",
    "threat-intelligence-triage",
    "incident-assessment-reporting",
)
MAX_SKILL_BYTES = 8192
TARGET_SKILL_BYTES = 4096
MAX_AGGREGATE_INSTRUCTION_BYTES = 12 * 1024
METADATA_READ_BYTES = 2048
_REPARSE_POINT = 0x400
_METADATA = re.compile(
    r"\A---\r?\nname: (?P<name>[^\r\n]+)\r?\n"
    r"description: (?P<description>[^\r\n]+)\r?\n---(?:\r?\n|\Z)",
    re.ASCII,
)

# Resolve from this module, never from the caller's process working directory.
SKILLS_ROOT = Path(__file__).resolve().parent


@dataclass(frozen=True, slots=True)
class SkillMetadata:
    """Validated metadata suitable for a bounded skill-selection prompt."""

    name: str
    description: str


@dataclass(frozen=True, slots=True)
class LoadedSkill:
    """One validated skill with metadata and its complete instruction body."""

    metadata: SkillMetadata
    instructions: str


class SkillLoadError(ValueError):
    """Sanitized, user-actionable skill loading failure."""


def _fail(message: str) -> None:
    """Raise a bounded error that contains no path or file content."""
    raise SkillLoadError(message)


def _validate_identifier(skill_id: object) -> str:
    """Validate a logical identifier before constructing any filesystem path."""
    if not isinstance(skill_id, str) or not skill_id or len(skill_id) > 64:
        _fail("invalid skill identifier")
    if any(token in skill_id for token in ("/", "\\", ":", "..")):
        _fail("invalid skill identifier")
    if skill_id not in APPROVED_SKILL_IDS:
        _fail("unknown skill identifier")
    return skill_id


def _has_reparse_point(path: Path) -> bool:
    """Detect symbolic links and Windows reparse points without following them."""
    try:
        stat_result = path.lstat()
    except OSError:
        _fail("skill resource is unavailable")
    if path.is_symlink():
        return True
    return bool(getattr(stat_result, "st_file_attributes", 0) & _REPARSE_POINT)


def _ensure_contained(root: Path, candidate: Path) -> Path:
    """Resolve a candidate and reject missing, linked, or escaping resources."""
    try:
        root_resolved = root.resolve(strict=True)
    except (OSError, RuntimeError):
        _fail("skill resource is unavailable")
    try:
        resolved = candidate.resolve(strict=True)
    except FileNotFoundError:
        _fail("skill resource is unavailable")
    except (OSError, RuntimeError):
        _fail("skill resource is outside the approved directory")
    try:
        resolved.relative_to(root_resolved)
    except ValueError:
        _fail("skill resource is outside the approved directory")
    for component in (candidate.parent, candidate):
        if _has_reparse_point(component):
            _fail("skill resource is outside the approved directory")
    if not resolved.is_file():
        _fail("skill resource is unavailable")
    return resolved


def _skill_path(skill_id: str) -> Path:
    """Resolve only the registered ``<skill>/SKILL.md`` location."""
    _validate_identifier(skill_id)
    root = Path(SKILLS_ROOT)
    return _ensure_contained(root, root / skill_id / "SKILL.md")


def _check_size(path: Path) -> int:
    """Read file size metadata before opening a bounded file handle."""
    try:
        size = path.stat().st_size
    except OSError:
        _fail("skill resource is unavailable")
    if size > MAX_SKILL_BYTES:
        _fail("skill file exceeds the permitted size")
    return size


def _read_bytes(path: Path, limit: int) -> bytes:
    """Read at most ``limit + 1`` bytes and reject an oversized read."""
    _check_size(path)
    try:
        with path.open("rb") as handle:
            data = handle.read(limit + 1)
    except OSError:
        _fail("skill resource is unavailable")
    if len(data) > limit:
        _fail("skill metadata exceeds the permitted read size")
    return data


def _read_prefix(path: Path, limit: int) -> bytes:
    """Read only a bounded prefix while allowing a valid larger skill file."""
    _check_size(path)
    try:
        with path.open("rb") as handle:
            return handle.read(limit)
    except OSError:
        _fail("skill resource is unavailable")


def _parse_metadata(text: str) -> tuple[SkillMetadata, str]:
    """Parse the deliberately small, controlled four-line metadata header."""
    match = _METADATA.match(text)
    if match is None:
        _fail("malformed skill metadata")
    name = match.group("name").strip()
    description = match.group("description").strip()
    if not name or not description or len(description) > 240:
        _fail("missing required skill metadata")
    if name not in APPROVED_SKILL_IDS:
        _fail("skill name is not approved")
    return SkillMetadata(name=name, description=description), text[match.end() :]


def _metadata_for(skill_id: str) -> SkillMetadata:
    """Read only enough bytes to validate metadata during discovery."""
    path = _skill_path(skill_id)
    try:
        text = _read_prefix(path, METADATA_READ_BYTES).decode("utf-8")
    except UnicodeDecodeError:
        _fail("skill file is not valid UTF-8")
    metadata, _ = _parse_metadata(text)
    if metadata.name != skill_id:
        _fail("skill name does not match its registered identifier")
    return metadata


def discover_skills() -> tuple[SkillMetadata, ...]:
    """Return the three registered skills in deterministic registry order."""
    discovered: list[SkillMetadata] = []
    seen: set[str] = set()
    for skill_id in APPROVED_SKILL_IDS:
        metadata = _metadata_for(skill_id)
        if metadata.name in seen:
            _fail("duplicate skill metadata")
        seen.add(metadata.name)
        discovered.append(metadata)
    return tuple(discovered)


def load_skill(skill_id: str) -> LoadedSkill:
    """Load one approved skill's complete UTF-8 instruction body."""
    path = _skill_path(_validate_identifier(skill_id))
    data = _read_bytes(path, MAX_SKILL_BYTES)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        _fail("skill file is not valid UTF-8")
    metadata, instructions = _parse_metadata(text)
    if metadata.name != skill_id:
        _fail("skill name does not match its registered identifier")
    if not instructions.strip():
        _fail("skill instructions are empty")
    return LoadedSkill(metadata=metadata, instructions=instructions)


def load_skills(skill_ids: Sequence[str]) -> tuple[LoadedSkill, ...]:
    """Load a deduplicated approved combination within the aggregate byte limit."""
    if isinstance(skill_ids, (str, bytes)) or not isinstance(skill_ids, Sequence):
        _fail("skill identifiers must be a sequence")
    requested = {_validate_identifier(skill_id) for skill_id in skill_ids}
    ordered_ids = [skill_id for skill_id in APPROVED_SKILL_IDS if skill_id in requested]
    loaded = tuple(load_skill(skill_id) for skill_id in ordered_ids)
    total_bytes = sum(len(skill.instructions.encode("utf-8")) for skill in loaded)
    if total_bytes > MAX_AGGREGATE_INSTRUCTION_BYTES:
        _fail("combined skill instructions exceed the aggregate limit")
    return loaded
