"""Shared data model. Every other module talks through these types."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional

SEVERITIES = ("info", "low", "medium", "high", "critical")

# What a skill can do to the machine or the conversation it runs in.
CAPABILITIES = (
    "network",         # talks to a remote host
    "exec",            # starts processes or evaluates code
    "write",           # writes or deletes files outside its own folder
    "secrets",         # reads credentials, keys, tokens, browser or wallet data
    "persistence",     # survives the session: cron, shell rc files, agent config, hooks
    "remote-content",  # pulls instructions or code at run time
    "install",         # installs packages or binaries
)

# Verdicts are deliberately never called "safe".
BLOCK = "BLOCK"
REVIEW = "REVIEW"
NO_KNOWN_ISSUES = "NO KNOWN ISSUES"


@dataclass
class SkillFile:
    path: str                    # posix path relative to the skill root
    size: int
    sha256: str
    kind: str                    # "skill-md" | "markdown" | "python" | "shell" | "javascript" | "config" | "text" | "binary" | "archive" | "symlink"
    text: Optional[str] = None   # decoded content, None when it was not read
    unread_reason: Optional[str] = None


@dataclass
class Skill:
    root: str
    name: str
    description: str
    frontmatter: Dict[str, object] = field(default_factory=dict)
    files: List[SkillFile] = field(default_factory=list)


@dataclass
class Finding:
    rule: str                    # stable id, e.g. "SS-INJ-001"
    title: str
    severity: str                # one of SEVERITIES
    file: str
    line: int                    # 1-based, 0 when it concerns the whole file
    evidence: str                # RAW matched text; report.py neutralises it before printing
    why: str                     # one sentence, plain language
    fix: str = ""
    confidence: str = "medium"   # "low" | "medium" | "high"


@dataclass
class CapabilityUse:
    capability: str              # one of CAPABILITIES
    file: str
    line: int
    evidence: str
    target: str = ""             # host, path or package when known
    declared: bool = False       # does the skill's own description or docs disclose it?


@dataclass
class BlindSpot:
    file: str
    reason: str                  # what could not be inspected, and why it matters
    severity: str = "medium"


@dataclass
class Report:
    skill: Skill
    verdict: str
    findings: List[Finding] = field(default_factory=list)
    capabilities: List[CapabilityUse] = field(default_factory=list)
    blind_spots: List[BlindSpot] = field(default_factory=list)
    coverage: float = 1.0        # inspected bytes / total bytes
    drift: List[str] = field(default_factory=list)
    digest: str = ""             # content hash of the whole skill folder

    def to_dict(self) -> dict:
        data = asdict(self)
        for item in data["skill"]["files"]:
            item.pop("text", None)
        return data
