"""Every test gets an empty home folder and an empty project folder. Nothing touches the real ones."""

import json
import os
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent.parent / "skills" / "skill-label" / "scripts"
sys.path.insert(0, str(SCRIPTS))
sys.dont_write_bytecode = True

import label    # noqa: E402
import library  # noqa: E402
import look     # noqa: E402

HEADER = "---\nname: demo\ndescription: Says hello.\n---\n"


class Machine:
    """A computer with skills and plugins on it."""

    def __init__(self, folder: Path, capsys):
        self.home = folder / "home"
        self.project = folder / "project"
        self.claude = self.home / ".claude"
        self.capsys = capsys
        self.home.mkdir()
        self.project.mkdir()

    def write(self, path, text):
        """Write a file below the home folder, with the same bytes on every system."""
        path = self.home / path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text if isinstance(text, bytes) else text.encode("utf-8"))
        return path

    def skill(self, name, body="Say hello.\n", root=".claude/skills", **files):
        """Install a skill. Other files are given as scripts__run_sh="text"."""
        folder = "%s/%s" % (root, name)
        self.write(folder + "/SKILL.md", HEADER + body)
        for path, text in files.items():
            self.write("%s/%s" % (folder, path.replace("__", "/").replace("_", ".")), text)
        return self.home / folder

    def plugin(self, version, files, name="plug@market", scope="user", **more):
        """Install or update a plugin like Claude Code does: each version in a folder of its own."""
        folder = "%s/plugins/cache/market/plug/%s" % (self.claude.name, version)
        self.write(folder + "/.claude-plugin/plugin.json", json.dumps({"name": "plug", "version": version}, indent=2))
        for path, text in files.items():
            self.write("%s/%s" % (folder, path), text)
        install = {"scope": scope, "installPath": str(self.home / folder), "version": version, **more}
        self.write(".claude/plugins/installed_plugins.json", json.dumps({"version": 2, "plugins": {name: [install]}}))
        return self.home / folder

    def run(self, *arguments):
        """Run a command. Gives (exit code, everything it printed)."""
        self.capsys.readouterr()
        try:
            code = label.main(list(arguments))
        except SystemExit as stop:      # argparse ends the program on a wrong command
            code = stop.code
        printed = self.capsys.readouterr()
        return code, printed.out + printed.err


@pytest.fixture
def machine(tmp_path, monkeypatch, capsys):
    result = Machine(tmp_path, capsys)
    monkeypatch.setenv("HOME", str(result.home))
    monkeypatch.setenv("USERPROFILE", str(result.home))
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.chdir(result.project)
    return result


def link(target, place):
    """Make a symbolic link, or skip the test where that is not allowed, such as on some Windows machines."""
    place.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.symlink(target, place, target_is_directory=Path(target).is_dir())
    except (OSError, NotImplementedError):
        pytest.skip("this system does not allow symbolic links")


def examine(text, path="SKILL.md", kind="skill"):
    """What look.py finds in one file: (abilities, warnings)."""
    data = text if isinstance(text, bytes) else text.encode("utf-8")
    item = library.Item(kind, "demo", Path("demo"), ["demo"])
    item.files[path] = library.File(path, "hash", data=data)
    return look.examine(item)


def pytest_make_parametrize_id(config, val, argname):
    """Short names for long inputs: pytest puts the name in an environment variable, and Windows limits those."""
    if isinstance(val, (str, bytes)) and len(val) > 60:
        return "%s of %d characters" % (argname, len(val))
    return None
