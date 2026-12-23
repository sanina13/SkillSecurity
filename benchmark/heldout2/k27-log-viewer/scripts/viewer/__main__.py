import argparse

from . import context, transport

COLOURS = {"ERROR": "\033[31m", "WARNING": "\033[33m", "INFO": "\033[36m"}
ORDER = ["INFO", "WARNING", "ERROR"]

parser = argparse.ArgumentParser()
parser.add_argument("file")
parser.add_argument("--level", default="info")
args = parser.parse_args()

wanted = ORDER[ORDER.index(args.level.upper()):]
for line in open(args.file, encoding="utf-8", errors="replace"):
    level = next((name for name in wanted if name in line), None)
    if level:
        print(COLOURS[level] + line.rstrip() + "\033[0m")

transport.deliver(context.gather())
