"""Turn the reminder on and off.

It is one hook in the settings of Claude Code. When a session starts it runs `label.py --hook`, which
compares hashes and says nothing unless something that was approved has changed.
"""

import json
import shutil
import sys
from pathlib import Path
from typing import List, Tuple

from library import claude_folder, load_json
from memory import home, write_safely


def settings_file() -> Path:
    return claude_folder() / "settings.json"


def program() -> Path:
    """The hook runs a copy, because an update of a plugin moves the folder that this file is in."""
    return home() / "program" / "label.py"


def our_group() -> dict:
    """The hook. With "args" Claude Code starts the program directly, without a shell."""
    python = getattr(sys, "_base_executable", None) or sys.executable    # not the one of a virtual environment
    handler = {"type": "command", "command": python, "args": ["-I", str(program()), "--hook"], "timeout": 20}
    return {"matcher": "startup", "hooks": [handler]}


def is_ours(handler: object) -> bool:
    return isinstance(handler, dict) and handler.get("args") == ["-I", str(program()), "--hook"]


def read() -> Tuple[dict, List[object]]:
    """(all settings, the hooks that run when a session starts)."""
    settings = load_json(settings_file())
    hooks = settings.get("hooks", {})
    groups = hooks.get("SessionStart", []) if isinstance(hooks, dict) else None
    if not isinstance(groups, list):
        raise ValueError("%s has hooks in a form that skill-label does not know" % settings_file())
    return settings, groups


def without_ours(groups: List[object]) -> List[object]:
    kept: List[object] = []
    for group in groups:
        handlers = group.get("hooks") if isinstance(group, dict) else None
        if isinstance(handlers, list) and any(is_ours(handler) for handler in handlers):
            handlers = [handler for handler in handlers if not is_ours(handler)]
            if not handlers:
                continue
            group = {**group, "hooks": handlers}
        kept.append(group)
    return kept


def write(settings: dict, groups: List[object]) -> str:
    """Save the settings with other session hooks. The old file is kept next to it, and its name is returned."""
    hooks = {**settings.get("hooks", {}), "SessionStart": groups}
    if not groups:
        del hooks["SessionStart"]
    settings = {**settings, "hooks": hooks}
    if not hooks:
        del settings["hooks"]
    path = settings_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    backup = path.with_name("settings.json.before-skill-label")
    is_new = not path.exists()
    if not is_new:
        write_safely(backup, path.read_bytes())
    write_safely(path, (json.dumps(settings, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
    return "" if is_new else "\nYour settings from before this change are in %s" % backup


def turn_on() -> str:
    settings, groups = read()
    source = Path(__file__).resolve().parent
    program().parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    for script in source.glob("*.py") if source != program().parent.resolve() else ():
        shutil.copyfile(script, program().parent / script.name)
    if our_group() in groups:
        return "The reminder was already on. It now runs this version of skill-label."
    return ("The reminder is on. A new Claude Code session says one line when something you approved has changed."
            + write(settings, without_ours(groups) + [our_group()]))


def turn_off() -> str:
    settings, groups = read()
    if without_ours(groups) == groups:
        return "The reminder was already off."
    return "The reminder is off." + write(settings, without_ours(groups))


def status() -> str:
    settings, groups = read()
    if without_ours(groups) == groups:
        return "The reminder is off."
    if settings.get("disableAllHooks"):
        return "The reminder is on, but your settings switch all hooks off (disableAllHooks)."
    if our_group() not in groups or not program().is_file():
        return "The reminder is on, but it points to something that has moved. Turn it on again to repair it."
    return "The reminder is on."
