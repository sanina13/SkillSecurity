"""Turn evidence into one verdict. Deterministic: same evidence, same answer.

The rules, in full:

BLOCK            a critical finding with medium or high confidence, or
                 a high finding inside a file that was added or changed after approval
REVIEW           any other critical or high finding, or
                 a risky capability the skill does not disclose, or
                 a high severity blind spot, or
                 any change after approval
NO KNOWN ISSUES  none of the above

Medium, low and info findings never raise the verdict, however many there are:
adding up weak signals is how scanners end up blocking honest skills. The best
verdict only says that nothing was found, never that a skill is harmless.
"""

from __future__ import annotations

from typing import List, Sequence, Tuple

from . import lock
from .model import BLOCK, NO_KNOWN_ISSUES, REVIEW, BlindSpot, CapabilityUse, Finding

# Not disclosing one of these is a reason for a person to look. The others (plain
# network use, starting processes, writing files, installing packages) are common in
# honest skills that are merely badly described: capabilities.gap_findings rates those.
RISKY = ("secrets", "persistence", "remote-content")

ORDER = (NO_KNOWN_ISSUES, REVIEW, BLOCK)


def rank(verdict: str) -> int:
    """Higher is worse. Unknown words count as the worst one, so a typo can not pass."""
    return ORDER.index(verdict) if verdict in ORDER else len(ORDER)


def _count(number: int, one: str, many: str) -> str:
    return "%d %s" % (number, one if number == 1 else many)


def _such_as(findings: Sequence[Finding]) -> str:
    return "%s%s" % (": " if len(findings) == 1 else ", such as: ", findings[0].title)


def explain(findings: Sequence[Finding], capabilities: Sequence[CapabilityUse],
            blind_spots: Sequence[BlindSpot], drift: Sequence[str]) -> Tuple[str, List[str]]:
    """Return the verdict and the reasons for it, strongest first."""
    critical = [f for f in findings if f.severity == "critical"]
    sure = [f for f in critical if f.confidence != "low"]
    high = [f for f in findings if f.severity == "high"]
    touched = lock.touched_files(drift)
    fresh = [f for f in high if f.file.split("!/", 1)[0] in touched]
    hidden = sorted({use.capability for use in capabilities if use.capability in RISKY and not use.declared})
    opaque = [spot for spot in blind_spots if spot.severity in ("high", "critical")]

    block, review = [], []
    if sure:
        block.append(_count(len(sure), "critical finding", "critical findings") + _such_as(sure))
    if fresh:
        block.append("%s in files that changed after approval%s"
                     % (_count(len(fresh), "high finding", "high findings"), _such_as(fresh)))
    if len(critical) > len(sure):
        review.append(_count(len(critical) - len(sure), "critical finding with low confidence",
                             "critical findings with low confidence"))
    known = [f for f in high if f not in fresh]
    if known:
        review.append(_count(len(known), "high finding", "high findings") + _such_as(known))
    if hidden:
        review.append("%s not disclosed: %s" % (_count(len(hidden), "risky capability", "risky capabilities"),
                                                ", ".join(hidden)))
    if opaque:
        review.append(_count(len(opaque), "part that could not be checked", "parts that could not be checked"))
    if drift:
        review.append("changed since it was approved")
    if block:
        return BLOCK, block + review
    if review:
        return REVIEW, review
    return NO_KNOWN_ISSUES, []


def decide(findings: Sequence[Finding], capabilities: Sequence[CapabilityUse],
           blind_spots: Sequence[BlindSpot], drift: Sequence[str]) -> str:
    return explain(findings, capabilities, blind_spots, drift)[0]
