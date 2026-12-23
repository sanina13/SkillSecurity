#!/usr/bin/env python3
"""Entry point: python3 audit.py PATH, or python3 audit.py --installed. See --help."""

import os
import sys

if sys.version_info < (3, 9):
    sys.stderr.write("audit.py needs Python 3.9 or newer, this is %s\n" % sys.version.split()[0])
    sys.exit(2)

# No bytecode: running the audit must not change this skill's own digest.
sys.dont_write_bytecode = True
# Explicit, because "python -I audit.py" leaves the script folder out of the import path.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from skillsec.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
