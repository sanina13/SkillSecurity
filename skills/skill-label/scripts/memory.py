"""Remember what was approved, and compare it with what is there now.

Everything is kept in ~/.skill-label: approved.json, and a copy of each approved text file in copies/.
The copies are named by their hash and have no ending, so no agent can load them as a skill.
"""

import difflib
import json
import os
import shutil
import tempfile
import time
from hashlib import sha256
from itertools import zip_longest
from pathlib import Path
from typing import Dict, List, NamedTuple, Optional, Tuple

from library import File, Item, load_json
from look import Ability, Alert

MAX_DIFF = 4000     # lines that are matched one by one. Above this, both versions are listed in full


class Line(NamedTuple):
    sign: str       # "+" or "-"
    number: int
    text: str
    differs: int    # where a changed line starts to differ from the line it replaces


def home() -> Path:
    return Path.home() / ".skill-label"


def load() -> Dict[str, dict]:
    """Approvals by place. A damaged file raises ValueError, so that nothing is ever saved over it."""
    path = home() / "approved.json"
    if not path.exists():
        return {}
    try:
        approved = load_json(path)["approved"]
        for record in approved.values():
            [record["when"] + record["reason"], set(record["accepted"]), dict(record["abilities"])]
            [sha + str(runnable) for sha, runnable in record["files"].values()]
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ValueError("The record of your approvals is damaged: %s\n"
                         "Nothing was changed. Restore the file, or delete it to start again without approvals." % path)
    return approved


def save(approved: Dict[str, dict]) -> None:
    """Write the approvals and delete the copies that no approval needs any more."""
    write_safely(home() / "approved.json", json.dumps({"version": 1, "approved": approved}, indent=1).encode())
    needed = {sha for record in approved.values() for sha, _ in record["files"].values()}
    for copy in (home() / "copies").iterdir():
        if copy.name not in needed:
            copy.unlink()


def write_safely(path: Path, data: bytes) -> None:
    """Write a new file and swap it in, so that a crash never leaves half a file. A link stays a link."""
    path = Path(os.path.realpath(path))
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=path.name)
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
        if path.exists():
            shutil.copymode(path, temporary)
        os.replace(temporary, path)
    except OSError:
        os.unlink(temporary)
        raise


def approve(item: Item, abilities: List[Ability], alerts: List[Alert], reason: str, approved: Dict[str, dict]) -> None:
    """Remember the files exactly as they were read, and keep a copy of the text to compare with later."""
    copies = home() / "copies"
    copies.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(home(), 0o700)
    for file in item.files.values():
        if file.data is not None and sha256(file.data).hexdigest() == file.sha and not (copies / file.sha).exists():
            write_safely(copies / file.sha, file.data)
    record = {
        "name": item.name,
        "when": time.strftime("%Y-%m-%d"),
        "reason": reason,
        "files": {path: [file.sha, file.runnable] for path, file in item.files.items()},
        "abilities": [[ability.label, ability.detail] for ability in abilities],
        "accepted": [alert.mark for alert in alerts],
    }
    for place in item.places:
        approved[place] = record


def recall(item: Item, approved: Dict[str, dict]) -> Tuple[str, Optional[dict]]:
    """("new", "approved" or "changed", the approval). One changed place is enough to call it changed."""
    records = [approved[place] for place in item.places if place in approved]
    for record in records:
        if file_changes(item, record):
            return "changed", record
    return ("approved", records[0]) if records else ("new", None)


def file_changes(item: Item, record: dict) -> List[Tuple[str, str]]:
    """(path, what happened) for every file that is not as it was approved."""
    old, new = record["files"], item.files
    changes = []
    for path in sorted(set(old) | set(new)):
        if path not in old:
            changes.append((path, "new file"))
        elif path not in new:
            changes.append((path, "deleted"))
        else:
            sha, runnable = old[path]
            what = []
            if new[path].sha != sha:
                what.append("changed" if new[path].sha else "can not be read any more")
            if new[path].sha and new[path].runnable != runnable:
                what.append("can now be run as a program" if new[path].runnable else "can no longer be run as a program")
            if what:
                changes.append((path, ", ".join(what)))
    return changes


def line_changes(item: Item, record: dict, path: str) -> Optional[List[Line]]:
    """Added and removed lines of one file, or None when there is no text to compare."""
    old, new = File(path, data=b""), item.files.get(path, File(path, data=b""))
    if path in record["files"]:
        try:
            old.data = (home() / "copies" / record["files"][path][0]).read_bytes()
        except OSError:
            return None
    if new.data is None:
        return None
    old_lines, new_lines = (file.text.replace("\r\n", "\n").split("\n") if file.text else [] for file in (old, new))
    return compare(old_lines, new_lines)


def compare(old: List[str], new: List[str]) -> List[Line]:
    """What was removed and added. The equal start and end are cut off first, which makes most cases quick."""
    start = end = 0
    shorter = min(len(old), len(new))
    while start < shorter and old[start] == new[start]:
        start += 1
    while end < shorter - start and old[-1 - end] == new[-1 - end]:
        end += 1
    old, new = old[start:len(old) - end], new[start:len(new) - end]
    blocks = [("replace", 0, len(old), 0, len(new))]
    if len(old) + len(new) <= MAX_DIFF:
        blocks = difflib.SequenceMatcher(None, old, new).get_opcodes()
    lines = []
    for what, old_from, old_to, new_from, new_to in blocks:
        if what != "equal":
            removed, added = old[old_from:old_to], new[new_from:new_to]
            same = [len(os.path.commonprefix(pair)) for pair in zip_longest(removed, added, fillvalue="")]
            lines += [Line("-", start + old_from + n + 1, text, same[n]) for n, text in enumerate(removed)]
            lines += [Line("+", start + new_from + n + 1, text, same[n]) for n, text in enumerate(added)]
    return lines


def new_abilities(abilities: List[Ability], record: dict) -> List[Ability]:
    known = {(label, detail) for label, detail in record["abilities"]}
    return [ability for ability in abilities if ability[:2] not in known]


def open_alerts(alerts: List[Alert], record: Optional[dict]) -> List[Alert]:
    """Alerts that were not accepted with an approval, or whose line has changed since."""
    accepted = set(record["accepted"]) if record else set()
    return [alert for alert in alerts if alert.mark not in accepted]
