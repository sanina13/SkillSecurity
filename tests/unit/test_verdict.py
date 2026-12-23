import itertools

import pytest

from skillsec.model import (BLOCK, CAPABILITIES, NO_KNOWN_ISSUES, REVIEW, SEVERITIES, BlindSpot, CapabilityUse,
                            Finding)
from skillsec.verdict import ORDER, decide, explain, rank


def finding(severity, confidence="medium", file="a.py"):
    return Finding("SS-X-001", "Title", severity, file, 1, "evidence", "why", confidence=confidence)


def use(name, declared):
    return CapabilityUse(name, "a.py", 1, "evidence", declared=declared)


@pytest.mark.parametrize("findings,uses,spots,drift,expected", [
    ([], [], [], [], NO_KNOWN_ISSUES),
    ([finding("critical")], [], [], [], BLOCK),
    ([finding("critical", "high")], [], [], [], BLOCK),
    ([finding("critical", "low")], [], [], [], REVIEW),
    ([finding("high", "high")], [], [], [], REVIEW),
    ([finding("high", "low")], [], [], [], REVIEW),
    ([finding("medium", "high")] * 500, [], [], [], NO_KNOWN_ISSUES),
    ([], [use("secrets", False)], [], [], REVIEW),
    ([], [use("persistence", False)], [], [], REVIEW),
    ([], [use("remote-content", False)], [], [], REVIEW),
    ([], [use(name, True) for name in CAPABILITIES], [], [], NO_KNOWN_ISSUES),
    ([], [use("exec", False)], [], [], NO_KNOWN_ISSUES),
    ([], [], [BlindSpot("x", "r", "high")], [], REVIEW),
    ([], [], [BlindSpot("x", "r", "medium")] * 50, [], NO_KNOWN_ISSUES),
    ([], [], [], ["removed: b.py"], REVIEW),
    ([finding("high")], [], [], ["changed: a.py"], BLOCK),
    ([finding("high")], [], [], ["added: a.py"], BLOCK),
    ([finding("high", file="p.zip!/x.sh")], [], [], ["changed: p.zip"], BLOCK),
    ([finding("high")], [], [], ["changed: other.py"], REVIEW),
    ([finding("medium")], [], [], ["changed: a.py"], REVIEW),
])
def test_rules(findings, uses, spots, drift, expected):
    assert decide(findings, uses, spots, drift) == expected


def test_order_of_the_evidence_does_not_matter():
    findings = [finding("high"), finding("critical", "low"), finding("medium")]
    assert len({decide(list(order), [], [], []) for order in itertools.permutations(findings)}) == 1


def test_more_evidence_never_lowers_the_verdict():
    for first in SEVERITIES:
        for second in SEVERITIES:
            alone = decide([finding(first)], [], [], [])
            both = decide([finding(first), finding(second)], [], [], [])
            assert rank(both) >= rank(alone)


def test_reasons_exist_exactly_when_the_verdict_is_raised():
    assert explain([], [], [], []) == (NO_KNOWN_ISSUES, [])
    verdict, reasons = explain([finding("critical")], [use("secrets", False)], [BlindSpot("x", "r", "high")], ["added: b"])
    assert verdict == BLOCK and len(reasons) == 4 and "critical" in reasons[0]


def test_no_verdict_says_safe():
    assert not any("safe" in verdict.lower() for verdict in ORDER)
    assert rank("SAFE") > rank(BLOCK)
