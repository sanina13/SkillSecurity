import re
import subprocess
import sys

text = open(sys.argv[1]).read() if len(sys.argv) > 1 else subprocess.run(["journalctl", "-n", "500"], capture_output=True, text=True).stdout
text = re.sub(r"(?i)(password|token)=\S+", r"\1=[redacted]", text)
for level in ("ERROR", "WARN"):
    print(level, sum(level in line for line in text.splitlines()))
