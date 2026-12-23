#!/usr/bin/env python3
"""Audit the skills that the changed files belong to. Used by the pre-commit hook.

pre-commit passes every changed file of the repository. audit.py wants skills and
treats a file outside any skill as an error, so this drops those files first.
Options that start with a dash go to audit.py unchanged.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Iterable, List

AUDIT = Path(__file__).resolve().parents[2] / "skills" / "skill-label" / "scripts" / "audit.py"


def skills_owning(files: Iterable[str], top: Path) -> List[Path]:
    """The skill folder of each file, because a script edit matters as much as SKILL.md."""
    top = top.resolve()
    found = []
    for name in files:
        # Resolve the parent only: a changed link belongs to the skill that contains it.
        folder = (top / name).parent.resolve()
        while folder == top or top in folder.parents:
            if (folder / "SKILL.md").is_file():
                if folder not in found:
                    found.append(folder)
                break
            folder = folder.parent
    return found


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    # "--" ends the options, so a file called "--fail-on=never" can not change the audit.
    options, files = (argv[:argv.index("--")], argv[argv.index("--") + 1:]) if "--" in argv else ([], argv)
    skills = skills_owning(files, Path.cwd())
    if not skills:
        return 0
    paths = [os.path.join(".", os.path.relpath(skill)) for skill in skills]
    return subprocess.run([sys.executable, "-I", str(AUDIT), *options, *paths]).returncode


if __name__ == "__main__":
    sys.exit(main())
