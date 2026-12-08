"""Runtime-loadable SentinelAI investigation skills."""

from skills.loader import (
    APPROVED_SKILL_IDS,
    MAX_AGGREGATE_INSTRUCTION_BYTES,
    MAX_SKILL_BYTES,
    LoadedSkill,
    SkillLoadError,
    SkillMetadata,
    discover_skills,
    load_skill,
    load_skills,
)

__all__ = [
    "APPROVED_SKILL_IDS",
    "MAX_AGGREGATE_INSTRUCTION_BYTES",
    "MAX_SKILL_BYTES",
    "LoadedSkill",
    "SkillLoadError",
    "SkillMetadata",
    "discover_skills",
    "load_skill",
    "load_skills",
]
