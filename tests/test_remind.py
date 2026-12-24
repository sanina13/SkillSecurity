"""The reminder: one hook in the settings of Claude Code, and nothing else touched."""

import json
import subprocess

import pytest
from conftest import link

import label


@pytest.fixture
def settings(machine):
    return machine.claude / "settings.json"


def test_on_and_off_leave_everything_else_as_it_was(machine, settings):
    before = {"model": "opus", "name": "Ol\u00e1", "hooks": {
        "SessionStart": [{"hooks": [{"type": "command", "command": "echo mine"}]}],
        "Stop": [{"hooks": [{"type": "command", "command": "echo bye"}]}]}}
    machine.write(".claude/settings.json", json.dumps(before, ensure_ascii=False))
    code, text = machine.run("remind", "on")
    assert code == 0 and "The reminder is on." in text
    after = json.loads(settings.read_bytes())
    ours = after["hooks"]["SessionStart"].pop()
    assert after == before
    assert ours["matcher"] == "startup" and ours["hooks"][0]["timeout"] == 20
    assert json.loads(settings.with_name("settings.json.before-skill-label").read_bytes()) == before
    assert machine.run("remind", "status")[1] == "The reminder is on.\n"

    machine.run("remind", "off")
    assert json.loads(settings.read_bytes()) == before
    assert machine.run("remind", "status")[1] == "The reminder is off.\n"


def test_twice_is_the_same_as_once(machine, settings):
    machine.run("remind", "on")
    first = settings.read_bytes()
    assert "already on" in machine.run("remind", "on")[1]
    assert settings.read_bytes() == first
    machine.run("remind", "off")
    assert json.loads(settings.read_bytes()) == {}
    assert "already off" in machine.run("remind", "off")[1]


@pytest.mark.parametrize("content", ["{ damaged", "[]", '{"hooks": []}', '{"hooks": {"SessionStart": {}}}'])
def test_settings_that_are_not_understood_are_left_alone(machine, settings, content):
    machine.write(".claude/settings.json", content)
    for switch in ("on", "off"):
        code, text = machine.run("remind", switch)
        assert code == 2 and "settings.json" in text
    assert settings.read_text() == content


def test_linked_settings_stay_a_link(machine, settings):
    real = machine.write("dotfiles/settings.json", "{}")
    link(real, settings)
    machine.run("remind", "on")
    assert settings.is_symlink() and "SessionStart" in real.read_text()


def test_status_notices_problems(machine, settings):
    machine.run("remind", "on")
    (machine.home / ".skill-label" / "program" / "label.py").unlink()
    assert "Turn it on again" in machine.run("remind", "status")[1]
    machine.run("remind", "on")
    machine.write(".claude/settings.json", json.dumps({**json.loads(settings.read_bytes()), "disableAllHooks": True}))
    assert "disableAllHooks" in machine.run("remind", "status")[1]


def start_session(settings):
    """Run the hook the way Claude Code does: the program with its arguments, without a shell."""
    handler = json.loads(settings.read_bytes())["hooks"]["SessionStart"][-1]["hooks"][0]
    result = subprocess.run([handler["command"]] + handler["args"], input=b"{}", capture_output=True, timeout=60)
    assert (result.returncode, result.stderr) == (0, b"")
    return result.stdout


def test_the_hook_is_silent_until_an_approved_skill_changes(machine, settings):
    machine.skill("one")
    machine.run("remind", "on")
    assert start_session(settings) == b""       # never approved, so nothing to say
    machine.run("approve", "one")
    assert start_session(settings) == b""
    machine.skill("one", "Changed.\n")
    assert json.loads(start_session(settings)) == {
        "systemMessage": 'skill-label: 1 skill changed since you approved it: one. Ask me "what changed in my skills?"'}


def test_the_hook_names_at_most_five_skills(machine):
    for number in range(7):
        machine.skill("s%d" % number)
    machine.run("approve", "--all")
    for number in range(7):
        machine.skill("s%d" % number, "Changed.\n")
    message = json.loads(machine.run("--hook")[1])["systemMessage"]
    assert "7 skills changed since you approved them: s0, s1, s2, s3, s4 and 2 more." in message


def test_the_hook_never_disturbs_a_session(machine, monkeypatch):
    machine.write(".skill-label/approved.json", "{ damaged")
    assert machine.run("--hook") == (0, "")

    def fail():
        raise RuntimeError
    monkeypatch.setattr(label.memory, "load", fail)
    assert machine.run("--hook") == (0, "")
