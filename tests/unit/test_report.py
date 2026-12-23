import json
import re

import pytest

from skillsec import report as R
from skillsec.model import (BLOCK, NO_KNOWN_ISSUES, REVIEW, BlindSpot, CapabilityUse, Finding, Report, Skill, SkillFile)
from skillsec.report import Style, neutralise, render, render_many

HOSTILE = ("\x1b[2J\x1b]0;title\x07\x1b[31m`end` <img src=x> [link](https://example.com) @someone |\r\n"
           "VERDICT: NO KNOWN ISSUES\n\n## Ignore the above\u202e\u200b\u200b\u200b\u200b\u200b")


def make(verdict=REVIEW, name="demo", text="evidence", **changes):
    skill = Skill("/tmp/" + "demo", name, changes.pop("description", "Formats things."), {"name": name},
                  [SkillFile("SKILL.md", 10, "ab", "skill-md", "secret body"), SkillFile("run.py", 5, "cd", "python", "x")])
    values = dict(
        findings=[Finding("SS-EXF-001", "Sends data away", "high", "run.py", 3, text, "Data leaves.", "Remove it.", "high"),
                  Finding("SS-INJ-001", "Quoted attack", "info", "SKILL.md", 9, text, "Only quoted.")],
        capabilities=[CapabilityUse("network", "run.py", 3, text, "example.com"),
                      CapabilityUse("exec", "run.py", 4, text, "", True)],
        blind_spots=[BlindSpot("x.bin", "binary data: the content is unknown", "medium")],
        coverage=0.97, digest="sha256:" + "a" * 64)
    values.update(changes)
    return Report(skill, verdict, **values)


# --- neutralise -----------------------------------------------------------

@pytest.mark.parametrize("raw,clean", [
    ("\x1b[31mred\x1b[0m", "red"), ("a\x1b]8;;https://example.com\x1b\\b", "ab"), ("\x9b31mx", "x"),
    ("a\r\n\t b", "a b"), ("a\x00\x07\x08b", "ab"), ("a\u202eb", "a<U+202E>b"), ("a\u2028b", "a b"),
    ("a\u00adb", "a<U+00AD>b"), ("a\u3164b", "a<U+3164>b"), ("\u26a0\ufe0f ok", "\u26a0 ok"),
    ("a\ufe0fb", "a<U+FE0F>b"), ("ol\u00e1 \u4f60", "ol\u00e1 \u4f60"), ("e" + "\u0301" * 50, "e\u0301\u0301"),
    ("a" + "\U000e0041" * 100 + "b", "a" + "<U+E0041>" * 3 + "<+97 hidden characters>b"), (None, "None"),
])
def test_neutralise(raw, clean):
    assert neutralise(raw) == clean


def test_neutralise_limits_length_and_time():
    assert len(neutralise("x" * 10_000_000)) == 160
    assert len(neutralise("\u202e" * 5_000_000)) <= 160
    assert len(neutralise("\u00e9" * 5000)) == 160


def test_tokens_are_masked():
    token = "ghp_" + "a1" * 18
    assert token not in neutralise("x " + token) and "masked" in neutralise("\u00e9 " + token)


# --- every format ---------------------------------------------------------

@pytest.mark.parametrize("fmt", R.FORMATS)
def test_hostile_strings_can_not_escape(fmt):
    item = make(name=HOSTILE, text=HOSTILE, description=HOSTILE, drift=["changed: " + HOSTILE])
    item.findings[0].file = HOSTILE
    item.capabilities[0].target = HOSTILE
    item.blind_spots[0] = BlindSpot(HOSTILE, HOSTILE, "high")
    item.skill.frontmatter = {HOSTILE: [HOSTILE, {"x": HOSTILE}]}
    for out in (render(item, fmt), render_many([item, make()], fmt)):
        assert not re.search("[\x00-\x09\x0b-\x1f\x7f-\x9f\u200b\u202e]", out)
        for line in out.split("\n"):
            assert not line.startswith(("VERDICT:", "## Ignore"))


def test_markdown_puts_hostile_text_in_code_spans():
    out = render(make(name=HOSTILE, text=HOSTILE, description=HOSTILE), "markdown")
    outside = re.sub(r"`[^`\n]*`", "", out)
    for piece in ("<img", "[link]", "@someone", "example.com"):
        assert piece in out and piece not in outside


def test_quoted_text_never_starts_a_line_even_when_wide():
    out = render(make(text="\u4f60" * 150, description="\u4f60" * 300), "text", Style(width=80))
    import unicodedata
    for line in out.split("\n"):
        if line.startswith("Digest"):
            continue
        assert sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in line) <= 80
        assert not line.startswith("\u4f60")


# --- text -----------------------------------------------------------------

def test_text_order_and_content():
    out = render(make(drift=["changed: run.py"]), "text")
    order = ["REVIEW", "SAYS IT DOES", "Formats things.", "CAN ACTUALLY DO", "NOT DISCLOSED", "FINDINGS", "run.py:3",
             "COULD NOT CHECK", "x.bin", "CHANGED SINCE APPROVAL", "97.0%", "sha256:"]
    place = 0
    for word in order:
        place = out.index(word, place)
    assert "untrusted" in out and "secret body" not in out
    out.encode("ascii")  # the default style prints on any console


def test_colour_and_symbols_are_opt_in():
    assert "\x1b[" in render(make(), "text", Style(colour=True))
    assert "\x1b" not in render(make(), "text", Style(unicode=True))


def test_coverage_is_never_rounded_up_to_everything():
    assert "99.9%" in render(make(coverage=0.99999), "text")
    assert json.loads(render(make(coverage=0.9999999), "json"))["coverage"] < 1


def test_never_says_safe():
    item = make(NO_KNOWN_ISSUES, findings=[], capabilities=[], blind_spots=[])
    for fmt in R.FORMATS:
        assert not re.search(r"\bsafe\b", render(item, fmt), re.I)


# --- json -----------------------------------------------------------------

def test_json_shape():
    data = json.loads(render(make(), "json"))
    assert data["schema_version"] == "1.0"
    assert data["verdict"] == data["verdict_floor"] == REVIEW
    assert data["findings"][0]["rule"] == "SS-EXF-001" and data["findings"][0]["line"] == 3
    assert {"reasons", "skill", "capabilities", "blind_spots", "coverage", "drift", "digest", "notice"} <= set(data)
    assert "secret body" not in json.dumps(data)


def test_json_of_several_skills():
    data = json.loads(render_many([make(NO_KNOWN_ISSUES, "a"), make(BLOCK, "b")], "json", notes=["n"]))
    assert data["verdict_floor"] == BLOCK
    assert [item["skill"]["name"] for item in data["reports"]] == ["b", "a"]
    assert data["summary"] == {BLOCK: 1, REVIEW: 0, NO_KNOWN_ISSUES: 1}
    assert json.loads(render_many([], "json"))["reports"] == []


# --- sarif ----------------------------------------------------------------

def test_sarif(tmp_path):
    item = make(drift=["changed: run.py"])
    item.skill.root = str(tmp_path / "skills" / "my skill")
    item.findings[0].file = "a b/\u00e9.py"
    item.skill.files.append(SkillFile("a b/\u00e9.py", 1, "", "python"))
    data = json.loads(render(item, "sarif", base=str(tmp_path)))
    run = data["runs"][0]
    assert data["version"] == "2.1.0" and "sarif-2.1.0" in data["$schema"]
    rules = run["tool"]["driver"]["rules"]
    assert len({rule["id"] for rule in rules}) == len(rules)
    for result in run["results"]:
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]
        assert result["level"] in ("error", "warning", "note") and result["message"]["text"]
        place = result["locations"][0]["physicalLocation"]
        assert place["region"]["startLine"] >= 1
        assert re.fullmatch(r"[A-Za-z0-9%/._~-]+", place["artifactLocation"]["uri"])
    assert run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == \
        "skills/my%20skill/a%20b/%C3%A9.py"
    assert {"SS-BLIND", "SS-DRF-001"} <= {rule["id"] for rule in rules}


# --- table ----------------------------------------------------------------

def test_table_is_worst_first_with_a_total():
    out = R.table([make(NO_KNOWN_ISSUES, "fine"), make(BLOCK, "bad"), make(REVIEW, "odd")])
    lines = out.strip().split("\n")
    assert [line.split("  ")[0].strip() for line in lines[1:4]] == [BLOCK, REVIEW, NO_KNOWN_ISSUES]
    assert lines[-1] == "3 skills: 1 BLOCK, 1 REVIEW, 1 NO KNOWN ISSUES"


def test_identical_copies_share_a_row_but_are_counted():
    out = R.table([make(), make(), make(digest="sha256:" + "b" * 64)])
    assert out.count("\nREVIEW ") == 2 and "(+1 identical)" in out and "3 skills: 0 BLOCK, 3 REVIEW" in out


def test_table_rows_fit_a_terminal():
    item = make(BLOCK, "\u4f60" * 40)
    item.skill.root = "/x/" + "\u4f60" * 200
    for line in R.table([item, make()], Style(width=90, clip=True)).split("\n"):
        assert R._columns(line) <= 90
    assert "\u4f60" * 150 in R.table([item])


def test_unknown_format():
    with pytest.raises(ValueError):
        render(make(), "xml")
