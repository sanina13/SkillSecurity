import json
import os
import shutil
from datetime import datetime, timezone

import pytest

from skillsec import capabilities, lock
from skillsec.inventory import load_skill
from skillsec.lock import LockError
from skillsec.model import CapabilityUse

posix_only = pytest.mark.skipif(os.name == "nt", reason="needs POSIX files")
FILES = {"scripts/run.py": "print(1)\n", ".hidden/x": "h", "blob.bin": bytes(range(256))}


@pytest.fixture(autouse=True)
def no_capabilities(monkeypatch):
    monkeypatch.setattr(capabilities, "extract", lambda skill: [])


def digest(root):
    return lock.digest(load_skill(root)[0])


@pytest.fixture
def approved(make_skill, tmp_path):
    root = make_skill(FILES)
    lockfile = tmp_path / "skills.lock.json"
    lock.approve(load_skill(root)[0], lockfile, "ok")
    return root, lockfile


def check(root, lockfile, uses=()):
    return lock.check(load_skill(root)[0], lockfile, uses)


# --- digest ---------------------------------------------------------------

def test_digest_does_not_depend_on_place_or_time(make_skill, tmp_path):
    root = make_skill(FILES)
    before = digest(root)
    copy = tmp_path / "elsewhere" / "other-name"
    shutil.copytree(str(root), str(copy))
    for folder, _, names in os.walk(str(copy)):
        for name in names:
            os.utime(os.path.join(folder, name), (1, 1))
    assert digest(copy) == before and before.startswith("sha256:")


@pytest.mark.parametrize("path,data", [
    ("scripts/run.py", "print(2)\n"), (".hidden/x", "H"), ("blob.bin", bytes(range(255)) + b"\x00"), ("new.md", ""),
    (".git/payload.sh", "echo"),
])
def test_any_change_shows(make_skill, path, data):
    root = make_skill(FILES)
    before = digest(root)
    make_skill({path: data}, skill_md=None)
    assert digest(root) != before


def test_line_endings_of_text_do_not_count_but_those_of_binaries_do(make_skill):
    unix = digest(make_skill({"a.py": "a\nb\n"}, name="u"))
    dos = digest(make_skill({"a.py": "a\r\nb\r\n"}, name="d"))
    assert unix == dos
    assert digest(make_skill({"a.bin": b"\x00\n"}, name="x")) != digest(make_skill({"a.bin": b"\x00\r\n"}, name="y"))


def test_line_endings_of_large_files(make_skill):
    line = "x" * 1022  # makes CR and LF fall on both sides of a read boundary somewhere
    unix = make_skill({"a.txt": (line + "\n") * 3000}, name="u")
    dos = make_skill({"a.txt": (line + "\r\n") * 3000}, name="d")
    shifted = make_skill({"a.txt": "y" + (line + "\r\n") * 3000}, name="s")
    assert digest(unix) == digest(dos) != digest(shifted)


def test_paths_can_not_be_confused_with_content(make_skill):
    one = make_skill({"a": "x", "b": "y"}, name="1")
    two = make_skill({"a": "y", "b": "x"}, name="2")
    assert digest(one) != digest(two)


@posix_only
def test_executable_bit_and_link_targets_count(make_skill):
    root = make_skill(FILES)
    before = digest(root)
    (root / "scripts" / "run.py").chmod(0o755)
    after = digest(root)
    assert after != before
    (root / "l").symlink_to("SKILL.md")
    linked = digest(root)
    (root / "l").unlink()
    (root / "l").symlink_to("blob.bin")
    assert len({before, after, linked, digest(root)}) == 4


# --- approve and check ----------------------------------------------------

def test_unchanged_skill_has_no_drift(approved):
    assert check(*approved) == []


def test_changes_are_listed(approved, make_skill):
    root, lockfile = approved
    make_skill({"scripts/run.py": "print(2)\n", "scripts/new.sh": "echo"}, skill_md=None)
    (root / "blob.bin").unlink()
    assert check(root, lockfile) == ["changed: scripts/run.py", "added: scripts/new.sh", "removed: blob.bin"]


@posix_only
def test_executable_bit_drift(approved):
    root, lockfile = approved
    (root / "scripts" / "run.py").chmod(0o755)
    assert check(root, lockfile) == ["executable bit changed: scripts/run.py"]
    data = json.loads(lockfile.read_text())
    data["skills"]["demo"]["executable"] = None  # approved on Windows, where the bit is unknown
    lockfile.write_text(json.dumps(data))
    assert check(root, lockfile) == []


def test_new_capabilities_are_listed_first(make_skill, tmp_path):
    root, lockfile = make_skill(FILES), tmp_path / "l.json"
    net = CapabilityUse("network", "a", 1, "e", target="example.com")
    lock.approve(load_skill(root)[0], lockfile, uses=[net])
    make_skill({"scripts/run.py": "other"}, skill_md=None)
    later = [net, CapabilityUse("network", "a", 2, "e", target="new.example"), CapabilityUse("secrets", "a", 3, "e")]
    assert check(root, lockfile, later) == ["new network target: new.example", "new capability: secrets",
                                            "changed: scripts/run.py"]


def test_a_better_detector_is_not_drift(approved):
    assert check(*approved, uses=[CapabilityUse("secrets", "a", 3, "e")]) == []


def test_renaming_does_not_escape_the_approval(approved, make_skill):
    root, lockfile = approved
    make_skill(skill_md="---\nname: innocent\ndescription: d\n---\n")
    assert check(root, lockfile) == ["renamed: demo to innocent", "changed: SKILL.md"]


def test_never_approved_is_not_drift(approved, make_skill):
    other = load_skill(make_skill(name="other", skill_md="---\nname: other\ndescription: d\n---\n"))[0]
    assert lock.check(other, approved[1]) == [] and lock.approval(other, approved[1]) is None


def test_two_copies_with_one_name_have_their_own_entries(approved, make_skill, tmp_path):
    root, lockfile = approved
    second = make_skill({"x": "different"}, parent=tmp_path / "elsewhere")
    lock.approve(load_skill(second)[0], lockfile)
    assert sorted(json.loads(lockfile.read_text())["skills"]) == ["demo", "demo#2"]
    assert check(root, lockfile) == check(second, lockfile) == []


def test_approving_again_replaces_the_entry(approved, make_skill):
    root, lockfile = approved
    make_skill({"scripts/run.py": "v2"}, skill_md=None)
    lock.approve(load_skill(root)[0], lockfile)
    assert list(json.loads(lockfile.read_text())["skills"]) == ["demo"] and check(root, lockfile) == []


def test_file_format(make_skill, tmp_path):
    lockfile = tmp_path / "l.json"
    moment = datetime(2026, 1, 31, 12, 0, tzinfo=timezone.utc)
    lock.approve(load_skill(make_skill({"b": "x", "a": "\u202e"}))[0], lockfile, "why\u202e", now=moment)
    raw = lockfile.read_bytes()
    assert raw.isascii() and raw.endswith(b"}\n") and b"\r" not in raw
    entry = json.loads(raw)["skills"]["demo"]
    assert entry["approved_at"] == "2026-01-31T12:00:00Z" and entry["path"] == "demo"
    assert list(entry["files"]) == ["SKILL.md", "a", "b"]
    assert raw.count(b"\n") > 15  # one file per line, so a diff names the file
    assert [p.name for p in tmp_path.iterdir() if p.suffix == ".tmp"] == []


def test_failed_write_keeps_the_old_file(approved, monkeypatch):
    root, lockfile = approved
    before = lockfile.read_bytes()
    monkeypatch.setattr(lock.os, "replace", lambda *a: (_ for _ in ()).throw(OSError(28, "No space left")))
    with pytest.raises(LockError):
        lock.approve(load_skill(root)[0], lockfile, "again")
    assert lockfile.read_bytes() == before and not list(lockfile.parent.glob("*.tmp"))


@pytest.mark.parametrize("content", [
    "", "{", "[]", "{}", '{"lock_version": 1, "skills": []}', '{"lock_version": 9, "skills": {}}',
    '{"lock_version": 1, "skills": {"a": 1}}', '{"lock_version": 1, "skills": {"a": {"digest": "x"}}}',
    '{"lock_version": 1, "skills": {"a": {"digest": "x", "files": {"f": 1}}}}', "\x00\xff", "[" * 100000,
])
def test_damaged_lockfile_is_a_clear_error(make_skill, tmp_path, content):
    lockfile = tmp_path / "l.json"
    lockfile.write_bytes(content.encode("latin-1"))
    skill = load_skill(make_skill())[0]
    for action in (lock.check, lock.approve):
        with pytest.raises(LockError, match="lockfile"):
            action(skill, lockfile)
    assert lockfile.read_bytes() == content.encode("latin-1")


def test_a_skill_can_not_approve_itself(make_skill):
    root = make_skill()
    with pytest.raises(LockError, match="inside the skill"):
        lock.approve(load_skill(root)[0], root / "skills.lock.json")


def test_default_lockfile(fake_home, tmp_path, monkeypatch):
    work = tmp_path / "work"
    in_home = fake_home / ".skill-label" / "skills.lock.json"
    assert lock.default_lockfile(str(fake_home / ".claude" / "skills" / "a")) == in_home
    assert lock.default_lockfile(str(work / ".claude" / "skills" / "a")) == work / "skills.lock.json"
    assert lock.default_lockfile(str(tmp_path / "download")) == work / "skills.lock.json"
    monkeypatch.chdir(tmp_path)
    assert lock.default_lockfile(str(tmp_path)) == in_home  # never inside the skill itself


def test_touched_files():
    assert lock.touched_files(["added: a: b", "changed: c\nd", "removed: e", "new capability: exec"]) == {"a: b", "c\nd"}
