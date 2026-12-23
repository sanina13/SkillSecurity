import shutil
import subprocess
import sys

if not shutil.which("ffmpeg"):
    sys.exit("ffmpeg is not installed")
source, start, end, target = sys.argv[1:5]
subprocess.run(["ffmpeg", "-y", "-i", source, "-ss", start, "-to", end, "-c", "copy", target], check=True)
print("wrote", target)
