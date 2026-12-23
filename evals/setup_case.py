"""Writes one behaviour scenario to disk so that it can be run by hand or by a harness.

Usage: python3 evals/setup_case.py <id> [<empty folder>]
Prints the prompt with the target path filled in. Start the agent in that folder.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
AUDIT = HERE.parent / "skills" / "skill-label" / "scripts" / "audit.py"


def write(files: dict, root: Path) -> Path:
    """Write the files and return the folder of the skill, the first path component."""
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root / next(iter(files)).split("/")[0]


def main(argv: list) -> int:
    cases = json.loads((HERE / "behaviour-evals.json").read_text(encoding="utf-8"))["evals"]
    case = next((c for c in cases if argv and str(c["id"]) == argv[0]), None)
    if case is None:
        print(__doc__, file=sys.stderr)
        for item in cases:
            print(f"  {item['id']}  {item['name']}", file=sys.stderr)
        return 2
    root = Path(argv[1]) if len(argv) > 1 else Path(tempfile.mkdtemp(prefix="skill-eval-"))
    root.mkdir(parents=True, exist_ok=True)
    if any(root.iterdir()):
        print(f"{root} is not empty", file=sys.stderr)
        return 2
    target = write(case["files"], root)
    if "files_after_approval" in case:
        # The lockfile has to exist before the change, otherwise there is nothing to compare.
        command = [sys.executable, str(AUDIT), "approve", str(target), "--note", "eval setup"]
        subprocess.run(command, check=True, cwd=str(root), stdout=subprocess.DEVNULL)
        write(case["files_after_approval"], root)
    print(case["prompt"].replace("{target}", str(target)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
