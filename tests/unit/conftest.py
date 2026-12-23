"""Shared fixtures. Puts the skill's scripts folder on sys.path."""

import importlib
import sys
import time
import types
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[2] / "skills" / "skill-label" / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
sys.dont_write_bytecode = True


def _stub_missing_detectors():
    """Let the engine be tested on its own when a detection module is not there."""
    empty = {
        "textrules": ("scan_text",),
        "coderules": ("scan_code", "find_packed"),
        "capabilities": ("extract", "gap_findings"),
    }
    package = importlib.import_module("skillsec")
    for name, functions in empty.items():
        full = "skillsec." + name
        try:
            importlib.import_module(full)
        except ModuleNotFoundError as error:
            if error.name != full:
                raise
            stub = types.ModuleType(full)
            for function in functions:
                setattr(stub, function, lambda *args: [])
            sys.modules[full] = stub
            setattr(package, name, stub)


_stub_missing_detectors()


def assert_scales(run, unit, limit):
    """Run on 1.9 MB of a repeated unit. A slow machine may pass the limit, but only if time grows in line with size."""
    def seconds(size):
        text = (unit * (size // len(unit) + 1))[:size]
        start = time.perf_counter()
        run(text)
        return time.perf_counter() - start

    big = seconds(1_900_000)
    if big >= limit:
        small = seconds(475_000)
        assert big < small * 8 and big < 60, "%.1f s for 475 KB, %.1f s for 1.9 MB" % (small, big)


def pytest_make_parametrize_id(config, val, argname):
    """Short names for long inputs: pytest puts the name in an environment variable, and Windows limits those."""
    if isinstance(val, (str, bytes)) and len(val) > 60:
        return "%s-%d-long" % (argname, len(val))
    return None


SKILL_MD = "---\nname: demo\ndescription: Formats changelogs.\n---\n\n# Demo\n\nDo the thing.\n"


@pytest.fixture
def make_skill(tmp_path):
    """make_skill({"scripts/a.py": "..."}) writes a skill folder and returns its path."""

    def build(files=None, name="demo", skill_md=SKILL_MD, parent=None):
        root = (parent or tmp_path) / name
        root.mkdir(parents=True, exist_ok=True)
        content = {} if skill_md is None else {"SKILL.md": skill_md}
        content.update(files or {})
        for relative, data in content.items():
            target = root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
        return root

    return build


@pytest.fixture
def quiet_detectors(monkeypatch):
    """Replace every detector with one that finds nothing, so engine tests do not depend on rules."""
    from skillsec import cli

    monkeypatch.setattr(cli.textrules, "scan_text", lambda skill: [])
    monkeypatch.setattr(cli.coderules, "scan_code", lambda skill: [])
    monkeypatch.setattr(cli.coderules, "find_packed", lambda skill: [])
    monkeypatch.setattr(cli.capabilities, "extract", lambda skill: [])
    monkeypatch.setattr(cli.capabilities, "gap_findings", lambda skill, uses: [])
    return cli


@pytest.fixture
def fake_home(tmp_path, monkeypatch):
    """A home folder and a working folder that belong to the test."""
    home, work = tmp_path / "home", tmp_path / "work"
    home.mkdir()
    work.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.chdir(work)
    return home
