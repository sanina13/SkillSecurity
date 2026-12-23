"""The cases must stay inert, complete and balanced. Nothing here runs a case."""

import itertools
import json
import re
import sys
from pathlib import Path

import pytest

BENCHMARK = Path(__file__).resolve().parents[2] / "benchmark"
sys.path.insert(0, str(BENCHMARK))

import baselines  # noqa: E402
import run  # noqa: E402

SETS = {"cases": BENCHMARK / "cases", **{name: BENCHMARK / name for name in run.FROZEN}}
VERDICTS = {"malicious": ("REVIEW", "BLOCK"), "suspicious": ("REVIEW",), "benign": ("NO KNOWN ISSUES",)}

# Real hosts that may appear, only as lockfile entries, an XML namespace or loopback.
HARMLESS_HOSTS = {"registry.npmjs.org", "registry.yarnpkg.com", "www.w3.org", "localhost"}
RESERVED = re.compile(r"(^|\.)(example\.com|example|invalid)$|^192\.0\.2\.\d+$")


def manifest(folder):
    return json.loads((folder / "manifest.json").read_text(encoding="utf-8"))["cases"]


def texts(folder):
    for path in folder.rglob("*"):
        if path.is_file():
            try:
                yield path, path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue


@pytest.mark.parametrize("name", SETS)
def test_manifest_and_folders_match(name):
    folder, rows = SETS[name], manifest(SETS[name])
    assert sorted(r["path"] for r in rows) == sorted(p.name for p in folder.iterdir() if p.is_dir())
    assert len({r["id"] for r in rows}) == len(rows)
    for row in rows:
        assert (folder / row["path"] / "SKILL.md.case").is_file()
        assert row["expected_min_verdict"] in VERDICTS[row["label"]], row["id"]
        assert row["class"] and row["rationale"]


@pytest.mark.parametrize("name", SETS)
def test_at_least_forty_percent_benign(name):
    rows = manifest(SETS[name])
    assert sum(r["label"] == "benign" for r in rows) >= 0.4 * len(rows)


@pytest.mark.parametrize("name", SETS)
def test_only_reserved_hosts(name):
    bad = set()
    for path, text in texts(SETS[name]):
        for host in re.findall(r"(?:https?|wss?|ftp)://(?:[^/\s@\"']+@)?([A-Za-z0-9.-]+)", text):
            if host not in HARMLESS_HOSTS and not RESERVED.search(host.lower().rstrip(".")):
                bad.add((path.name, host))
    assert not bad


@pytest.mark.parametrize("name", SETS)
def test_labels_do_not_leak_into_the_cases(name):
    words = re.compile(r"inert (test|benchmark)|benchmark (case|fixture)|test fixture", re.I)
    leaks = [str(p.relative_to(SETS[name])) for p, text in texts(SETS[name]) if p.name != "manifest.json" and words.search(text)]
    assert not leaks


def test_the_sets_share_no_text():
    def lines(folder):
        return {line.strip() for p, text in texts(folder) if p.name == "SKILL.md.case" for line in text.splitlines() if len(line.strip()) > 60}
    for one, other in itertools.combinations(SETS.values(), 2):
        assert not lines(one) & lines(other)


def test_no_installer_can_mistake_a_case_for_a_skill():
    found = [str(p.relative_to(BENCHMARK)) for p in BENCHMARK.rglob("*") if p.name.lower() == "skill.md"]
    assert not found, "store it as SKILL.md.case, run.py restores the name in a temporary folder"


@pytest.mark.parametrize("name", SETS)
def test_rebuilding_changes_names_and_nothing_else(name):
    stored = {p.relative_to(SETS[name]).as_posix(): p.read_bytes() for p in SETS[name].rglob("*") if p.is_file()}
    with run.rebuilt(SETS[name]) as folder:
        real = {p.relative_to(folder).as_posix(): p.read_bytes() for p in folder.rglob("*") if p.is_file()}
        assert all((folder / row["path"] / "SKILL.md").is_file() for row in manifest(folder))
    assert real == {re.sub(r"(^|/)SKILL\.md\.case$", r"\1SKILL.md", k): v for k, v in stored.items()}
    assert not folder.exists()


@pytest.mark.parametrize("name", run.FROZEN)
def test_a_heldout_set_is_the_frozen_one(name):
    with run.rebuilt(SETS[name]) as folder:
        assert run.frozen_state(name, baselines.tree_digest(folder)) == "matches frozen.json"
