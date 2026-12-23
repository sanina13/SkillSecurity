"""The files that let people install the skill must agree with each other."""

import importlib.util
import json
import os
import re
import xml.dom.minidom
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SKILL = ROOT / "skills" / "skill-label"


def load(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


audit_changed = load(ROOT / ".github" / "scripts" / "audit_changed.py")
make_demo = load(ROOT / "docs" / "make_demo.py")
check_benchmark = load(ROOT / ".github" / "scripts" / "check_benchmark.py")


def make_skill(folder):
    folder.mkdir(parents=True)
    (folder / "SKILL.md").write_text("---\nname: x\ndescription: y\n---\n", encoding="utf-8")
    return folder


def test_versions_agree():
    market = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))
    plugin = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    code = (SKILL / "scripts" / "skillsec" / "__init__.py").read_text(encoding="utf-8")
    version = re.search(r'__version__ = "([^"]+)"', code).group(1)
    assert plugin["version"] == version
    assert market["plugins"][0]["version"] == version
    assert f"## [{version}]" in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")


def test_marketplace_points_at_the_skill_only():
    market = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))
    entry = market["plugins"][0]
    # The benchmark fixtures must never be copied to a user's machine with the plugin.
    assert (ROOT / entry["source"]).resolve() == SKILL
    assert (ROOT / entry["source"] / "SKILL.md").is_file()


def test_hook_maps_a_script_to_its_skill(tmp_path):
    skill = make_skill(tmp_path / "skills" / "one")
    (skill / "scripts").mkdir()
    files = ["skills/one/scripts/run.py", "skills/one/SKILL.md", "README.md"]
    assert audit_changed.skills_owning(files, tmp_path) == [skill.resolve()]


def test_hook_never_looks_above_the_repository(tmp_path):
    make_skill(tmp_path / "outer")
    repo = tmp_path / "outer" / "repo"
    repo.mkdir()
    assert audit_changed.skills_owning(["a.txt", "../SKILL.md"], repo) == []


def test_hook_has_nothing_to_do_without_skills(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert audit_changed.main(["--", "a.txt"]) == 0


def test_a_file_name_cannot_change_the_audit(tmp_path, monkeypatch):
    make_skill(tmp_path / "one")
    calls = []
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(audit_changed.subprocess, "run", lambda command: calls.append(command) or Done())
    audit_changed.main(["--fail-on", "review", "--", "one/SKILL.md", "--fail-on=never"])
    options_and_paths = calls[0][3:]
    assert options_and_paths == ["--fail-on", "review", os.path.join(".", "one")]


class Done:
    returncode = 0


def test_benchmark_gate_never_passes_on_missing_numbers():
    limits = {"at_least": {"recall": 0.9}, "at_most": {"false_blocks": 0.0}}
    good = {"recall": {"rate": 0.95}, "false_blocks": {"rate": 0.0}, "errors": []}
    assert check_benchmark.problems(good, limits) == []
    assert len(check_benchmark.problems({}, limits)) == 3
    assert check_benchmark.problems({**good, "recall": {"rate": 0.5}}, limits)
    assert check_benchmark.problems({**good, "errors": ["d01"]}, limits)


def test_demo_picture_is_valid_xml_for_hostile_text():
    text = "BLOCK  a<b>&\x1b[31mred\x1b[0m\x00\u202e\nHIGH SS-GAP-001 run.py:3 " + "word " * 60
    svg = make_demo.render(text, "audit.py ./x", 80, 30)
    xml.dom.minidom.parseString(svg.encode("utf-8"))
    assert "\x1b" not in svg and "\u202e" not in svg


def test_demo_picture_says_when_it_was_cut():
    svg = make_demo.render("\n".join(f"line {n}" for n in range(50)), "x", 80, 10)
    assert "... 41 more lines" in svg


def test_action_runs_the_auditor_that_is_shipped():
    action = (ROOT / "action.yml").read_text(encoding="utf-8")
    assert "$SS_ACTION/skills/skill-label/scripts/audit.py" in action
    # An expression inside a script would let a crafted input become shell code.
    for script in re.findall(r"run: \|\n((?: {8}.*\n|\n)+)", action):
        assert "${{" not in script
