#!/usr/bin/env python3
"""Turn real audit.py text output into docs/demo.svg.

The picture in the README must show output that a real run produced, so it is
generated from that output and never drawn by hand.

    python3 skills/skill-label/scripts/audit.py benchmark/cases/NAME > out.txt
    python3 docs/make_demo.py out.txt --command "audit.py ./NAME"

The report prints the full folder path. Audit a copy in a neutral place, such as
/tmp/demo, if that path would show your user name.
"""

from __future__ import annotations

import argparse
import re
import sys
import textwrap
from pathlib import Path
from xml.sax.saxutils import escape

FONT = "ui-monospace, SFMono-Regular, Menlo, Consolas, 'DejaVu Sans Mono', monospace"
SIZE, CHAR, LEADING = 15, 9.03, 23      # 9.03 px is the usual 0.602 em advance at this size
MARGIN, HEAD, FOOT = 30, 62, 26

GROUND, TEXT, DIM = "#17212b", "#dfe7ee", "#8b9bab"
RED, YELLOW, GREEN, BLUE = "#ff8373", "#ffd257", "#8fd6a8", "#8ec5ff"

# First match wins at each position, so the longer words come first.
COLOURS = (
    (r"NO KNOWN ISSUES", GREEN, True),
    (r"\bBLOCK\b", RED, True),
    (r"\bREVIEW\b", YELLOW, True),
    (r"(?i:\bcritical\b|\bhigh\b)", RED, False),
    (r"(?i:\bmedium\b)", YELLOW, False),
    (r"(?i:\blow\b|\binfo\b)", DIM, False),
    (r"\bSS-[A-Z]{3}-[A-Z0-9]+\b", BLUE, False),
    (r"[\w./-]+\.\w+:\d+", BLUE, False),
)
TOKEN = re.compile("|".join(f"({pattern})" for pattern, _, _ in COLOURS))


def clean(line: str) -> str:
    """Drop colour codes and control characters: XML refuses them and a picture has no use for them."""
    line = re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]", "", line.expandtabs(4))
    return "".join(char for char in line if char.isprintable()).rstrip()


def wrap(line: str, columns: int) -> list:
    if len(line) <= columns:
        return [line]
    indent = " " * (len(line) - len(line.lstrip()) + 2)
    return textwrap.wrap(line, columns, subsequent_indent=indent, break_on_hyphens=False) or [""]


def paint(line: str) -> str:
    parts, last = [], 0
    for match in TOKEN.finditer(line):
        _, colour, bold = COLOURS[match.lastindex - 1]
        weight = ' font-weight="700"' if bold else ""
        parts.append(escape(line[last:match.start()]))
        parts.append(f'<tspan fill="{colour}"{weight}>{escape(match.group())}</tspan>')
        last = match.end()
    return "".join(parts) + escape(line[last:])


def accent(lines: list) -> str:
    """The stripe on the left takes the colour of the first verdict in the output."""
    for line in lines:
        for word, colour in (("NO KNOWN ISSUES", GREEN), ("BLOCK", RED), ("REVIEW", YELLOW)):
            if re.search(rf"\b{word}\b", line):
                return colour
    return DIM


def render(text: str, command: str, columns: int, max_lines: int) -> str:
    lines = [part for line in text.splitlines() for part in wrap(clean(line), columns)]
    while lines and not lines[-1]:
        lines.pop()
    if len(lines) > max_lines:
        hidden = len(lines) - max_lines + 1
        lines = lines[: max_lines - 1] + [f"... {hidden} more lines"]
    width = round(2 * MARGIN + columns * CHAR)
    height = HEAD + len(lines) * LEADING + FOOT
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" aria-labelledby="title desc">',
        f"<title id=\"title\">Output of {escape(command)}</title>",
        f'<desc id="desc">{escape(" ".join(" ".join(lines).split()))}</desc>',
        f'<rect width="{width}" height="{height}" rx="10" fill="{GROUND}"/>',
        f'<path d="M10 0h-0a10 10 0 0 0 -10 10v{height - 20}a10 10 0 0 0 10 10z" fill="{accent(lines)}"/>',
        f'<g font-family="{FONT}" font-size="{SIZE}" fill="{TEXT}" xml:space="preserve">',
        f'<text x="{MARGIN}" y="36"><tspan fill="{DIM}">$ </tspan>'
        f'<tspan font-weight="700">{escape(clean(command))}</tspan></text>',
    ]
    for number, line in enumerate(lines):
        if line:
            out.append(f'<text x="{MARGIN}" y="{HEAD + 10 + number * LEADING}">{paint(line)}</text>')
    return "\n".join(out + ["</g>", "</svg>", ""])


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("source", help="file with audit.py text output, or - for standard input")
    parser.add_argument("--command", default="python3 audit.py ./some-skill", help="command shown on top")
    parser.add_argument("--output", default=str(Path(__file__).with_name("demo.svg")))
    parser.add_argument("--columns", type=int, default=92)
    parser.add_argument("--max-lines", type=int, default=30)
    args = parser.parse_args(argv)
    text = sys.stdin.read() if args.source == "-" else Path(args.source).read_text(encoding="utf-8")
    Path(args.output).write_text(render(text, args.command, args.columns, args.max_lines), encoding="utf-8")
    print(f"wrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
