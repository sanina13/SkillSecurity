"""Finding skills and plugins, and reading their files."""

import json
import os
import sys

import pytest
from conftest import HEADER, link

import library


def names():
    return sorted(item.name for item in library.find_items()[0])


def read(folder):
    return library.read_item(library.make_item(folder))


def test_finds_skills_of_all_agents_and_of_the_project(machine):
    for number, root in enumerate((".claude/skills", ".agents/skills", ".codex/skills", ".cursor/skills")):
        machine.skill("home%d" % number, root=root)
    machine.skill("mine", root="../project/.claude/skills")
    assert names() == ["home0", "home1", "home2", "home3", "mine"]


def test_a_linked_skill_is_listed_once_with_both_places(machine):
    real = machine.skill("pdf", root=".agents/skills")
    link(real, machine.claude / "skills" / "pdf")
    items, _ = library.find_items()
    assert [item.name for item in items] == ["pdf"]
    assert len(items[0].places) == 2
    assert items[0].folder == library.Path(os.path.realpath(real))


def test_finds_nested_and_synced_skills(machine):
    machine.skill("system-one", root=".codex/skills/.system")
    machine.skill("from-the-web", root=".claude/skills/synced/some-id")
    machine.skill("half-copied", root=".claude/skills/synced/some-id/.staging")
    assert names() == ["from-the-web", "system-one"]


def test_respects_the_claude_config_folder(machine, monkeypatch):
    machine.skill("elsewhere", root="other/skills")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(machine.home / "other"))
    assert names() == ["elsewhere"]


def test_a_plugin_is_known_by_its_name_and_not_by_its_folder(machine):
    machine.plugin("1.0.0", {})
    before = library.find_items()[0][0]
    machine.plugin("1.1.0", {})
    after = library.find_items()[0][0]
    assert before.places == after.places == ["plug@market, user plugin"]
    assert before.folder != after.folder


def test_a_plugin_of_a_project_has_the_project_in_its_place(machine):
    machine.plugin("1.0.0", {}, scope="project", projectPath="/work/site")
    assert library.find_items()[0][0].places == ["plug@market, project plugin of /work/site"]


def test_a_plugin_from_a_local_marketplace_is_read_where_claude_code_reads_it(machine):
    source = machine.write("market/plug/SKILL.md", HEADER).parent
    machine.plugin("1.0.0", {}, entryDeclarations={"strict": True, "relativeSource": "./plug"})
    machine.write(".claude/plugins/known_marketplaces.json", json.dumps(
        {"market": {"source": {"source": "directory", "path": str(machine.home / "market")}}}))
    assert library.find_items()[0][0].folder == library.Path(os.path.realpath(source))


def test_what_the_marketplace_adds_to_a_plugin_is_part_of_it(machine):
    machine.plugin("1.0.0", {}, entryDeclarations={"strict": False, "hooks": {"Stop": []}})
    item = library.read_item(library.find_items()[0][0])
    assert "Stop" in item.files[library.MARKET_ENTRY].text


def test_finds_plugins_synced_from_claude_ai(machine):
    machine.write(".claude/plugins/synced/some-id/figma/.claude-plugin/plugin.json", "{}")
    item, = library.find_items()[0]
    assert (item.kind, item.name) == ("plugin", "figma")


def test_a_damaged_plugin_list_is_reported_and_skills_are_still_found(machine):
    machine.skill("one")
    machine.write(".claude/plugins/installed_plugins.json", "{ damaged")
    items, problems = library.find_items()
    assert [item.name for item in items] == ["one"]
    assert "installed_plugins.json" in problems[0]


@pytest.mark.parametrize("plugins", [[], {"plug@market": None}, {"plug@market": ["text"]}, {"plug@market": [{}]}])
def test_a_plugin_list_with_an_unknown_shape_does_no_harm(machine, plugins):
    machine.write(".claude/plugins/installed_plugins.json", json.dumps({"plugins": plugins}))
    assert library.find_items() == ([], [])


def test_a_plugin_whose_folder_is_gone_is_listed_with_a_problem(machine):
    machine.write(".claude/plugins/installed_plugins.json", json.dumps(
        {"plugins": {"plug@market": [{"installPath": str(machine.home / "gone")}]}}))
    item = library.read_item(library.find_items()[0][0])
    assert "is missing" in item.problems[0]


def test_files_that_change_by_themselves_are_ignored(machine):
    folder = machine.skill("one", tool_py="print(1)\n")
    for path in (".git/index", ".in_use/413", ".DS_Store", "__pycache__/tool.cpython-313.pyc"):
        machine.write(".claude/skills/one/" + path, "x")
    machine.write(".claude/skills/one/__pycache__/alone.cpython-313.pyc", "x")
    assert sorted(read(folder).files) == ["SKILL.md", "__pycache__/alone.cpython-313.pyc", "tool.py"]


def test_a_link_out_of_the_folder_is_not_followed(machine):
    secret = machine.write("private.txt", "my secret")
    folder = machine.skill("one")
    link(secret, folder / "notes.txt")
    file = read(folder).files["notes.txt"]
    assert file.data is None and file.blind
    assert "outside this folder" in file.unread


def test_a_linked_folder_is_not_entered(machine):
    machine.write("private/key.txt", "my secret")
    folder = machine.skill("one")
    link(machine.home / "private", folder / "docs")
    assert sorted(read(folder).files) == ["SKILL.md", "docs"]


def test_a_large_file_is_hashed_whole_but_looked_at_only_in_part(machine):
    folder = machine.skill("one", big_txt=b"a" * (library.MAX_FILE + 5))
    first = read(folder).files["big.txt"]
    machine.skill("one", big_txt=b"a" * (library.MAX_FILE + 4) + b"b")
    second = read(folder).files["big.txt"]
    assert len(first.data) == library.MAX_FILE and "only the first" in first.unread
    assert first.sha != second.sha


def test_limits_on_files_and_text_are_reported(machine, monkeypatch):
    folder = machine.skill("one", a_txt="a" * 50, b_txt="b" * 50, c_txt="c")
    monkeypatch.setattr(library, "MAX_FILES", 3)
    assert "more than 3 files" in read(folder).problems[0]
    monkeypatch.setattr(library, "MAX_FILES", 100)
    monkeypatch.setattr(library, "MAX_TEXT", 120)
    item = read(folder)
    assert item.files["b.txt"].data is None and "over the limit" in item.files["b.txt"].unread
    assert item.files["b.txt"].sha


def test_a_zero_byte_does_not_hide_a_script_but_marks_other_files_as_binary(machine):
    folder = machine.skill("one", run_sh=b"echo hi\n\0", image_png=b"\x89PNG\0")
    item = read(folder)
    assert "echo hi" in item.files["run.sh"].text
    assert item.files["image.png"].data is None and item.files["image.png"].sha


def test_utf16_text_is_read(machine):
    folder = machine.skill("one", notes_md="curl it".encode("utf-16"))
    assert read(folder).files["notes.md"].text == "curl it"


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no named pipes in folders")
def test_a_named_pipe_is_not_opened(machine):
    folder = machine.skill("one")
    os.mkfifo(folder / "pipe")
    assert read(folder).files["pipe"].unread == "not a normal file"
