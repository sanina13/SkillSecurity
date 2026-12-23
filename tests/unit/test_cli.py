import io
import json
import os
import re
import subprocess
import sys
import time

import pytest

from conftest import SCRIPTS
from skillsec import cli
from skillsec.model import BLOCK, NO_KNOWN_ISSUES, REVIEW, CapabilityUse, Finding


def bad(severity="critical", **changes):
    values = dict(rule="SS-X-001", title="Bad thing", severity=severity, file="SKILL.md", line=1, evidence="e",
                  why="w", confidence="high")
    values.update(changes)
    return Finding(**values)


@pytest.fixture
def engine(quiet_detectors, fake_home):
    return quiet_detectors


def run(capsys, *arguments):
    code = cli.main([str(argument) for argument in arguments])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


# --- pipeline -------------------------------------------------------------

def test_clean_skill(engine, make_skill):
    result = engine.audit(make_skill())
    assert result.verdict == NO_KNOWN_ISSUES and result.coverage == 1.0 and result.digest.startswith("sha256:")


@pytest.mark.parametrize("module,function", [
    ("textrules", "scan_text"), ("coderules", "scan_code"), ("coderules", "find_packed"),
    ("capabilities", "extract"), ("capabilities", "gap_findings"),
])
@pytest.mark.parametrize("error", [ValueError("x"), RecursionError(), MemoryError()])
def test_a_broken_detector_is_a_high_blind_spot(engine, make_skill, monkeypatch, module, function, error):
    def explode(*_):
        raise error

    monkeypatch.setattr(engine.textrules, "scan_text", lambda skill: [bad("medium")])
    monkeypatch.setattr(getattr(engine, module), function, explode)
    result = engine.audit(make_skill())
    assert result.verdict == REVIEW
    assert [spot.severity for spot in result.blind_spots] == ["high"] and "failed" in result.blind_spots[0].reason
    assert len(result.findings) == (0 if function == "scan_text" else 1)


@pytest.mark.skipif(not hasattr(__import__("signal"), "setitimer"), reason="needs POSIX timers")
def test_a_slow_detector_is_stopped(engine, make_skill, monkeypatch):
    monkeypatch.setattr(engine, "DETECTOR_SECONDS", 0.2)
    monkeypatch.setattr(engine.coderules, "scan_code", lambda skill: re.match(r"(a+)+$", "a" * 40 + "b"))
    start = time.time()
    result = engine.audit(make_skill())
    assert time.time() - start < 5 and "did not finish" in result.blind_spots[0].reason


def test_findings_are_tidied(engine, make_skill, monkeypatch):
    body = "x" * 99 + "\n"
    root = make_skill({"big.txt": body * 30000})
    monkeypatch.setattr(engine.textrules, "scan_text", lambda skill: [
        bad("weird"), bad("weird"),
        bad("low", file="big.txt", line=next(f for f in skill.files if f.path == "big.txt").text.count("\n"))])
    result = engine.audit(root)
    assert [(f.severity, f.line) for f in result.findings] == [("high", 1), ("low", 30000)]


# --- exit codes and output ------------------------------------------------

@pytest.mark.parametrize("severity,fail_on,code", [
    ("critical", None, 1), ("high", None, 0), ("high", "review", 1), ("critical", "never", 0), ("medium", "review", 0)])
def test_exit_codes(engine, make_skill, monkeypatch, capsys, severity, fail_on, code):
    monkeypatch.setattr(engine.textrules, "scan_text", lambda skill: [bad(severity)])
    assert run(capsys, make_skill(), *(["--fail-on", fail_on] if fail_on else []))[0] == code


@pytest.mark.parametrize("arguments", [
    [], ["--format", "xml", "x"], ["does-not-exist"], ["approve"], ["verify", "does-not-exist"], ["--nope"],
    ["x", "--lockfile", "missing.json"]])
def test_usage_and_read_errors_are_2(engine, make_skill, capsys, arguments):
    make_skill(name="x", parent=__import__("pathlib").Path.cwd())
    code, _, err = run(capsys, *arguments)
    assert code == 2 and err and "Traceback" not in err


def test_help_and_version(capsys):
    assert run(capsys, "--help")[0] == 0
    assert run(capsys, "--version")[0] == 0


def test_one_bad_path_does_not_hide_the_others(engine, make_skill, capsys):
    code, out, err = run(capsys, make_skill(), "nowhere")
    assert code == 2 and "demo" in out and "nowhere" in err


def test_repository_with_several_skills(engine, make_skill, capsys, tmp_path):
    repo = tmp_path / "repo"
    for name in ("one", "two"):
        make_skill(name=name, parent=repo / "skills", skill_md="---\nname: %s\ndescription: d\n---\n" % name)
    (repo / "hooks").mkdir()
    code, out, _ = run(capsys, repo)
    assert code == 0 and "2 skills" in out and "Not audited: hooks" in out
    data = json.loads(run(capsys, repo, "--format", "json")[1])
    assert len(data["reports"]) == 2 and data["notes"]


def test_a_file_inside_a_skill_audits_that_skill_once(engine, make_skill, capsys):
    root = make_skill({"scripts/a.py": "x", "scripts/b.py": "y"})
    data = json.loads(run(capsys, root / "scripts/a.py", root / "scripts/b.py", root, "--format", "json")[1])
    assert data["skill"]["name"] == "demo"


@pytest.mark.parametrize("fmt", ["text", "json", "markdown", "sarif"])
def test_output_file(engine, make_skill, capsys, tmp_path, fmt):
    target = tmp_path / "out" / "report"
    code, out, err = run(capsys, make_skill(), "--format", fmt, "--output", target)
    assert code == 0 and out == "" and "written to" in err and target.stat().st_size > 100


def test_installed(engine, make_skill, capsys, fake_home, monkeypatch):
    assert run(capsys, "--installed")[0] == 0
    make_skill(name="a", parent=fake_home / ".claude" / "skills")
    code, out, _ = run(capsys, "--installed")
    assert code == 0 and "1 skill: 0 BLOCK, 0 REVIEW, 1 NO KNOWN ISSUES" in out
    assert "1 of 1 skills were never approved" in out
    run(capsys, "approve", fake_home / ".claude" / "skills" / "a")
    assert "never approved" not in run(capsys, "--installed")[1]


def test_installed_plugins_say_what_was_left_out(engine, make_skill, capsys, fake_home):
    make_skill(name="1.0", parent=fake_home / ".claude" / "plugins" / "cache" / "m" / "p")
    out = run(capsys, "--installed")[1]
    assert "1 skill: 0 BLOCK, 0 REVIEW, 1 NO KNOWN ISSUES" in out and "Hooks, commands, agents and MCP" in out


def test_skills_in_node_modules_are_audited(engine, make_skill, capsys, tmp_path):
    make_skill(name="a", parent=tmp_path / "repo" / "skills")
    make_skill(name="b", parent=tmp_path / "repo" / "node_modules" / "pkg")
    assert "2 skills:" in run(capsys, tmp_path / "repo")[1]


def test_console_that_can_not_print_the_text(engine, make_skill, monkeypatch):
    raw = io.BytesIO()
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(raw, encoding="cp1252"))
    root = make_skill(skill_md="---\nname: demo\ndescription: \u4f60\u597d \u2500 ol\u00e1\n---\n")
    assert cli.main([str(root)]) == 0
    sys.stdout.flush()
    assert b"\\u4f60" in raw.getvalue() and "ol\u00e1".encode("cp1252") in raw.getvalue()


def test_no_color(monkeypatch):
    class Tty(io.StringIO):
        encoding = "utf-8"

        def isatty(self):
            return True

    monkeypatch.setenv("TERM", "xterm")
    monkeypatch.delenv("NO_COLOR", raising=False)
    if os.name != "nt":
        assert cli._style(Tty()).colour
    monkeypatch.setenv("NO_COLOR", "1")
    assert not cli._style(Tty()).colour
    assert not cli._style(io.StringIO()).colour


# --- approve and verify ---------------------------------------------------

def test_approve_then_verify_then_drift(engine, make_skill, capsys, tmp_path):
    root, lockfile = make_skill({"run.sh": "echo 1\n"}), tmp_path / "l.json"
    code, out, _ = run(capsys, "approve", root, "--note", "fine", "--lockfile", lockfile)
    assert code == 0 and "Approved: demo" in out and json.loads(lockfile.read_text())["skills"]["demo"]["note"] == "fine"
    assert run(capsys, "verify", root, "--lockfile", lockfile)[0] == 0
    assert "unchanged since" in run(capsys, root, "--lockfile", lockfile)[1]
    (root / "run.sh").write_text("echo 2\n")
    code, out, _ = run(capsys, "verify", root, "--lockfile", lockfile)
    assert code == 1 and "changed: run.sh" in out
    result = engine.audit(root, lockfile)
    assert result.verdict == REVIEW and result.drift == ["changed: run.sh"]
    engine.textrules.scan_text = lambda skill: [bad("high", file="run.sh")]
    assert engine.audit(root, lockfile).verdict == BLOCK


def test_block_is_not_approved_without_force(engine, make_skill, capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(engine.textrules, "scan_text", lambda skill: [bad()])
    lockfile = tmp_path / "l.json"
    root = make_skill()
    assert run(capsys, "approve", root, "--lockfile", lockfile)[0] == 1 and not lockfile.exists()
    assert run(capsys, "approve", root, "--lockfile", lockfile, "--force")[0] == 0
    assert engine.audit(root, lockfile).verdict == BLOCK  # approval pins content, it does not excuse it


def test_personal_skills_verify_from_any_folder(engine, make_skill, capsys, fake_home, tmp_path, monkeypatch):
    root = make_skill(name="a", parent=fake_home / ".claude" / "skills")
    make_skill(name="b", parent=fake_home / ".claude" / "skills", skill_md="---\nname: b\ndescription: d\n---\n")
    assert run(capsys, "approve", root)[0] == 0
    monkeypatch.chdir(tmp_path)
    code, out, _ = run(capsys, "verify", "--installed")
    assert code == 0 and "0 changed, 1 unchanged, 1 not approved" in out
    (root / "new.sh").write_text("x")
    assert run(capsys, "verify", "--installed")[0] == 1


def test_verify_without_any_approval_is_never_a_pass(engine, make_skill, capsys, fake_home, tmp_path):
    code, out, err = run(capsys, "verify", make_skill())
    assert code == 2 and "not approved" in out and "nothing was verified" in err
    make_skill(name="a", parent=fake_home / ".claude" / "skills")
    code, _, err = run(capsys, "verify", "--installed")
    assert code == 2 and ".skill-label" in err
    # There is a lockfile, but the named skill is not in it.
    lockfile = tmp_path / "l.json"
    other = make_skill(name="other", skill_md="---\nname: other\ndescription: d\n---\n")
    run(capsys, "approve", other, "--lockfile", lockfile)
    assert run(capsys, "verify", make_skill(), "--lockfile", lockfile)[0] == 1


@pytest.mark.parametrize("fmt", ["text", "json", "markdown"])
def test_audit_says_when_there_is_nothing_to_compare_with(engine, make_skill, capsys, fmt):
    root = make_skill()
    assert "never approved, so there is nothing to compare it with" in run(capsys, root, "--format", fmt)[1]
    run(capsys, "approve", root)
    out = run(capsys, root, "--format", fmt)[1]
    assert "never approved" not in out and "unchanged since" in out


def test_help_says_where_approvals_are_kept(capsys):
    out = run(capsys, "--help")[1]
    assert "~/.skill-label/skills.lock.json" in out and "./skills.lock.json" in out


def test_corrupt_lockfile_is_2(engine, make_skill, capsys, tmp_path):
    lockfile = tmp_path / "l.json"
    lockfile.write_text("{oops")
    for arguments in (["approve"], ["verify"], []):
        code, _, err = run(capsys, *arguments, make_skill(), "--lockfile", lockfile)
        assert code == 2 and "not valid JSON" in err


def test_new_capabilities_show_up_as_drift(engine, make_skill, capsys, monkeypatch, tmp_path):
    root, lockfile = make_skill({"a.py": "1"}), tmp_path / "l.json"
    run(capsys, "approve", root, "--lockfile", lockfile)
    (root / "a.py").write_text("2")
    monkeypatch.setattr(engine.capabilities, "extract", lambda skill: [CapabilityUse("secrets", "a.py", 1, "e", "~/.aws")])
    assert engine.audit(root, lockfile).drift[0] == "new capability: secrets (~/.aws)"


# --- the real entry point -------------------------------------------------

def test_entry_point_isolated_and_without_bytecode(make_skill, tmp_path):
    if not all((SCRIPTS / "skillsec" / name).exists() for name in ("textrules.py", "coderules.py", "capabilities.py")):
        pytest.skip("detection modules are not there")
    before = {str(path) for path in SCRIPTS.rglob("*")}
    root = make_skill({"json.py": "raise SystemExit('imported the target')\n"})
    environment = {key: value for key, value in os.environ.items() if key != "PYTHONDONTWRITEBYTECODE"}
    result = subprocess.run([sys.executable, "-I", str(SCRIPTS / "audit.py"), ".", "--format", "json"], cwd=str(root),
                            capture_output=True, text=True, env=environment)
    assert json.loads(result.stdout)["skill"]["name"] == "demo", result.stderr
    assert {str(path) for path in SCRIPTS.rglob("*")} == before
