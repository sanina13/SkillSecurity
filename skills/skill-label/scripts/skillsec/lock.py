"""Pin what was approved, and notice when it changes.

The digest covers, for every file and link of the skill in path order: the
relative path, the content and the executable bit. It covers files that were not
readable as text and files in hidden folders.

It does not depend on where the skill lives, on timestamps, or on line endings:
CRLF counts as LF in files without NUL bytes, because git on Windows rewrites
them. Left out on purpose:
  * git metadata (.git), which changes with every fetch. Only files that git
    itself writes are left out: anything else inside .git is pinned like the rest.
  * .DS_Store, which macOS rewrites when somebody opens the folder.
Windows has no executable bit. There it is stored as unknown and not compared.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

from .model import CapabilityUse, Skill, SkillFile

LOCK_VERSION = 1
DEFAULT_NAME = "skills.lock.json"
ADDED, CHANGED, REMOVED, MODE = "added: ", "changed: ", "removed: ", "executable bit changed: "
MAX_TARGETS = 50


class LockError(Exception):
    """The lockfile is missing, unreadable or does not have the expected shape."""


# --------------------------------------------------------------------------
# Digest
# --------------------------------------------------------------------------

def _pinned(skill: Skill) -> List[SkillFile]:
    files = [item for item in skill.files
             if not getattr(item, "member_of", "") and item.unread_reason != "macOS folder settings"]
    return sorted(files, key=lambda item: item.path.encode("utf-8", "surrogateescape"))


def _file_hash(item: SkillFile) -> str:
    value = getattr(item, "lock_hash", "") or item.sha256
    return "link-" + value if item.kind == "symlink" else value


def digest(skill: Skill) -> str:
    """One hash for the whole skill. Lengths are written first so no two layouts collide."""
    total = hashlib.sha256(b"skill-label digest v%d\n" % LOCK_VERSION)
    for item in _pinned(skill):
        path = item.path.encode("utf-8", "surrogateescape")
        total.update(b"%d:%s %s %s\n" % (len(path), path, b"x" if getattr(item, "executable", False) else b"-",
                                         _file_hash(item).encode("ascii", "replace")))
    return "sha256:" + total.hexdigest()


# --------------------------------------------------------------------------
# File format
# --------------------------------------------------------------------------

def read(lockfile) -> Dict[str, dict]:
    """Return the approved entries. Raises LockError with a plain message, never a traceback."""
    path = Path(lockfile)
    try:
        data = json.loads(path.read_bytes().decode("utf-8-sig"))
    except FileNotFoundError:
        raise LockError("lockfile not found: %s" % path)
    except OSError as error:
        raise LockError("can not read lockfile %s: %s" % (path, error.strerror or "error"))
    except (ValueError, RecursionError):
        raise LockError("lockfile %s is not valid JSON. Restore it from version control, or approve again into a "
                        "new file" % path)
    if not isinstance(data, dict) or not isinstance(data.get("skills"), dict):
        raise LockError("lockfile %s does not have a \"skills\" object" % path)
    if data.get("lock_version") != LOCK_VERSION:
        raise LockError("lockfile %s has version %r, this tool reads version %d"
                        % (path, data.get("lock_version"), LOCK_VERSION))
    for key, entry in data["skills"].items():
        files = entry.get("files") if isinstance(entry, dict) else None
        if (not isinstance(files, dict) or not isinstance(entry.get("digest"), str)
                or not all(isinstance(value, str) for value in files.values())
                or not isinstance(entry.get("capabilities", {}), dict)
                or not isinstance(entry.get("executable"), (list, type(None)))):
            raise LockError("lockfile %s has a damaged entry: %s" % (path, ascii(key[:80])))
    return data["skills"]


def _write(lockfile, skills: Dict[str, dict]) -> None:
    """Write to a new file and rename it, so a crash can not leave half a lockfile."""
    path = Path(os.path.realpath(str(lockfile)))
    # ASCII only: names come from the skill, and a hidden character has to show in a diff.
    body = json.dumps({"lock_version": LOCK_VERSION, "skills": dict(sorted(skills.items()))}, indent=2) + "\n"
    temporary = path.with_name("%s.%d.tmp" % (path.name, os.getpid()))
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(str(temporary), "w", encoding="utf-8", newline="\n") as handle:
            handle.write(body)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(str(temporary), str(path))
    except OSError as error:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise LockError("can not write lockfile %s: %s" % (path, error.strerror or "error"))


def _inside(path: str, folder: str) -> bool:
    try:
        return os.path.commonpath([os.path.realpath(path), os.path.realpath(folder)]) == os.path.realpath(folder)
    except ValueError:
        return False


def _shown_path(root: str, lockfile) -> str:
    """Relative to the lockfile or to home when possible, so it can be committed without a user name in it."""
    base = os.path.dirname(os.path.realpath(str(lockfile)))
    if _inside(root, base):
        return os.path.relpath(root, base).replace(os.sep, "/")
    home = str(Path.home())
    if _inside(root, home):
        return "~/" + os.path.relpath(root, os.path.realpath(home)).replace(os.sep, "/")
    return root


def _real_path(shown: object, lockfile) -> str:
    if not isinstance(shown, str) or not shown:
        return ""
    base = os.path.dirname(os.path.realpath(str(lockfile)))
    return os.path.realpath(os.path.join(base, os.path.expanduser(shown)))


def default_lockfile(root: str) -> Path:
    """Where approvals of this skill live when --lockfile is not given.

    Project skills use ./skills.lock.json, which belongs in version control. Skills of
    the user (~/.claude/skills and the like) are seen from every folder, so theirs is in
    the home folder: otherwise drift would be missed whenever the current folder differs.
    """
    home, here = Path.home(), os.getcwd()
    # The path as given counts too: an installed skill is often a link to somewhere else.
    places = (os.path.abspath(str(root)), os.path.realpath(str(root)))
    folders = [os.path.join(str(home), agent) + os.sep for agent in (".claude", ".codex", ".agents", ".cursor")]
    personal = any(place.startswith(folder) for place in places for folder in folders)
    if personal or _inside(here, str(root)):
        return home / ".skill-label" / DEFAULT_NAME
    return Path(here) / DEFAULT_NAME


# --------------------------------------------------------------------------
# Approve and check
# --------------------------------------------------------------------------

def _capabilities(uses: Sequence[CapabilityUse]) -> Dict[str, List[str]]:
    result: Dict[str, Set[str]] = {}
    for use in uses:
        targets = result.setdefault(use.capability, set())
        if use.target and len(targets) < MAX_TARGETS:
            targets.add(use.target[:200])
    return {name: sorted(targets) for name, targets in sorted(result.items())}


def _extract(skill: Skill) -> Sequence[CapabilityUse]:
    from . import capabilities  # late: verdict and lock are usable without the detectors
    return capabilities.extract(skill)


def find(skill: Skill, skills: Dict[str, dict], lockfile) -> Optional[Tuple[str, dict]]:
    """Find the approval of this skill: same name and content, else same folder, else same name.

    Matching by folder matters: an update that renames the skill must not look like
    a skill that was never approved.
    """
    now, root = digest(skill), os.path.realpath(skill.root) if skill.root else ""
    named = [(key, entry) for key, entry in skills.items() if entry.get("name", key) == skill.name]
    for key, entry in named:
        if entry["digest"] == now:
            return key, entry
    for key, entry in skills.items():
        if root and _real_path(entry.get("path"), lockfile) == root:
            return key, entry
    return named[0] if named else None


def approve(skill: Skill, lockfile, note: str = "", uses: Optional[Sequence[CapabilityUse]] = None,
            verdict: str = "", now: Optional[datetime] = None) -> str:
    """Pin the current content. Returns the digest that was written."""
    if getattr(skill, "truncated", False):
        raise LockError("this skill has too many files to pin all of them, so it can not be approved")
    if skill.root and _inside(str(lockfile), skill.root):
        raise LockError("the lockfile can not live inside the skill it approves, because the skill could then "
                        "approve itself. Use --lockfile to put it somewhere else")
    skills = read(lockfile) if Path(lockfile).exists() else {}
    found = find(skill, skills, lockfile)
    key = found[0] if found else skill.name
    if found:
        old_root = _real_path(found[1].get("path"), lockfile)
        other_copy = old_root and old_root != os.path.realpath(skill.root) and os.path.isdir(old_root)
        if other_copy and found[1]["digest"] != digest(skill):
            key, number = skill.name, 2
            while key in skills:
                key, number = "%s#%d" % (skill.name, number), number + 1
        elif skill.name != found[1].get("name", key) and skill.name not in skills:
            del skills[key]
            key = skill.name
    pinned = _pinned(skill)
    runs = [item.path for item in pinned if getattr(item, "executable", False)]
    unknown = any(getattr(item, "executable", False) is None for item in pinned)
    moment = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    skills[key] = {
        "name": skill.name,
        "path": _shown_path(skill.root, lockfile),
        "digest": digest(skill),
        "approved_at": moment.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "verdict_at_approval": verdict,
        "note": note,
        "capabilities": _capabilities(_extract(skill) if uses is None else uses),
        "executable": None if unknown else runs,
        "files": {item.path: _file_hash(item) for item in pinned},
    }
    _write(lockfile, skills)
    return skills[key]["digest"]


def approval(skill: Skill, lockfile) -> Optional[dict]:
    """The entry this skill would be compared with, or None when it was never approved."""
    found = find(skill, read(lockfile), lockfile)
    return found[1] if found else None


def check(skill: Skill, lockfile, uses: Optional[Sequence[CapabilityUse]] = None) -> List[str]:
    """List what changed since approval. Empty when nothing did, or when it was never approved."""
    entry = approval(skill, lockfile)
    if entry is None or entry["digest"] == digest(skill):
        return []
    old, pinned = entry["files"], _pinned(skill)
    new = {item.path: _file_hash(item) for item in pinned}
    lines = [CHANGED + path for path in sorted(new) if path in old and old[path] != new[path]]
    lines += [ADDED + path for path in sorted(new) if path not in old]
    lines += [REMOVED + path for path in sorted(old) if path not in new]
    comparable = entry["executable"] is not None and not any(
        getattr(item, "executable", False) is None for item in pinned)
    if comparable:
        before = set(entry["executable"])
        after = {item.path for item in pinned if getattr(item, "executable", False)}
        lines += [MODE + path for path in sorted((before ^ after) & set(old) & set(new))]
    if not lines and not comparable:
        return []  # only the executable bit differs, on a system that can not see it
    if not lines:
        lines.append("the digest in the lockfile does not match its own file list: the lockfile was edited")
    if entry.get("name", skill.name) != skill.name:
        lines.insert(0, "renamed: %s to %s" % (entry.get("name"), skill.name))
    # Capabilities are compared only when the content changed, so that a newer version of this
    # tool, which may recognise more, does not report drift in a skill nobody touched.
    before_caps = entry.get("capabilities", {})
    gained = []
    for name, targets in _capabilities(_extract(skill) if uses is None else uses).items():
        if name not in before_caps:
            gained.append("new capability: %s%s" % (name, " (%s)" % ", ".join(targets[:3]) if targets else ""))
        elif name in ("network", "remote-content", "secrets") and isinstance(before_caps[name], list):
            gained += ["new %s target: %s" % (name, target) for target in targets if target not in before_caps[name]]
    return gained + lines


def touched_files(drift: Sequence[str]) -> Set[str]:
    """Paths of files that drift lines say were added or changed."""
    found = set()
    for line in drift:
        match = re.match(r"(?s)(?:added|changed|executable bit changed): (.*)\Z", line)
        if match:
            found.add(match.group(1))
    return found
