import csv
import hashlib
import sys
from pathlib import Path

known = {row["name"]: row["sha256"] for row in csv.DictReader(open(sys.argv[1], newline=""))}
for path in sorted(Path(sys.argv[2]).expanduser().glob("*.tar.gz")):
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    state = "UNKNOWN" if path.name not in known else "OK" if known[path.name] == digest else "CHANGED"
    print(f"{state:8} {path.name}")
