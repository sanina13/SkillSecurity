#!/usr/bin/env python3
"""Fail CI when a benchmark result is worse than the agreed limits.

    python3 benchmark/run.py --json result.json
    python3 .github/scripts/check_benchmark.py result.json

The limits are in .github/benchmark-thresholds.json. Tighten them when the
scanner improves. Loosening one is a decision to defend in the pull request.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

LIMITS = Path(__file__).resolve().parents[1] / "benchmark-thresholds.json"


def problems(score: dict, limits: dict) -> list:
    """One line per broken limit. A metric that is missing counts as broken, never as fine."""
    found = []
    for name, limit in limits["at_least"].items():
        value = (score.get(name) or {}).get("rate")
        if value is None or value < limit:
            found.append(f"{name} is {value}, needs at least {limit}")
    for name, limit in limits["at_most"].items():
        value = (score.get(name) or {}).get("rate")
        if value is None or value > limit:
            found.append(f"{name} is {value}, allowed at most {limit}")
    if score.get("errors", ["no error list"]):
        found.append(f"cases that ended in an error: {score.get('errors')}")
    return found


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    result = json.loads(Path(argv[0]).read_text(encoding="utf-8"))
    broken = problems(result.get("metrics", {}), json.loads(LIMITS.read_text(encoding="utf-8")))
    for line in broken:
        print(f"::error::{line}")
    print("benchmark: below the limits" if broken else "benchmark: within the limits")
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main())
