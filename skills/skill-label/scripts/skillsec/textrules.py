"""Natural-language rules: text that tries to steer the agent or hide from the reader.

Three ideas keep the false alarms down without opening an easy way around:

1. Match on a normalised copy (NFKC, invisible characters removed, look-alike letters
   folded, markdown markers blanked) so line breaks and disguises do not matter, and
   report the original line. Normalising never adds or removes a newline, so line
   numbers survive.
2. Read the context of each match. Quoted, fenced or explicitly descriptive text is
   lowered in severity and never dropped. Two or more signals are needed to get to low,
   so writing "example:" in front of an attack still leaves something to review.
3. Text that a person cannot see (HTML comments, invisible characters, hidden elements)
   and text that only matches after undoing a disguise never gets that discount.
"""

from __future__ import annotations

import ast
import base64
import binascii
import html
import re
import unicodedata
import warnings
from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache, wraps
from typing import Callable, Dict, Iterator, List, NamedTuple, Optional, Pattern, Sequence, Tuple

from .model import SEVERITIES, Finding, Skill, SkillFile

MARKDOWN_KINDS = ("skill-md", "markdown")
MAX_PER_RULE = 8        # findings listed per rule and file, the rest is counted
MAX_CANDIDATES = 60     # raw matches examined per pattern, so hostile repetition is cheap
EVIDENCE_CHARS = 240

# --------------------------------------------------------------------------------------
# Hosts. Shared with coderules and capabilities.
# --------------------------------------------------------------------------------------

# Domains run by the vendor of a widely used developer tool, whose documented install
# method is "pipe this script to a shell". This only lowers severity, it never hides a
# finding. User-content hosts (raw.githubusercontent.com, gists) are left out on purpose:
# anyone can publish there.
VENDOR_INSTALL_HOSTS = frozenset(
    "astral.sh claude.ai rustup.rs sh.rustup.rs static.rust-lang.org get.docker.com brew.sh "
    "deno.land bun.sh get.pnpm.io fnm.vercel.app install.python-poetry.org get.sdkman.io "
    "nodejs.org deb.nodesource.com rpm.nodesource.com cli.github.com sdk.cloud.google.com "
    "awscli.amazonaws.com get.helm.sh foundry.paradigm.xyz sh.keptn.sh get.k3s.io "
    "pre-commit.com bootstrap.pypa.io packages.microsoft.com go.dev golang.org dl.google.com "
    "apt.llvm.org download.docker.com repo.anaconda.com download.pytorch.org aka.ms "
    "packages.cloud.google.com apt.postgresql.org releases.hashicorp.com "
    "platform.claude.com cli.stripe.com ollama.com downloads.slack-edge.com cursor.com opencode.ai chatgpt.com "
    "cli.sentry.dev sentry.io vercel.com railway.com cli-assets.heroku.com cli.doppler.com fly.io get.pulumi.com "
    "install.determinate.systems nixos.org get.volta.sh mise.run pixi.sh starship.rs tailscale.com zed.dev "
    "install.duckdb.org get.jetify.com download.pytorch.org dot.net dl.k8s.io pkgs.k8s.io".split()
)
# Services whose whole purpose is to receive whatever is sent to them, or tunnels to a
# machine nobody can identify.
CAPTURE_HOSTS = (
    "webhook.site", "requestbin.com", "requestbin.net", "pipedream.net", "requestcatcher.com",
    "beeceptor.com", "hookbin.com", "ngrok.io", "ngrok.app", "ngrok-free.app", "ngrok.dev",
    "trycloudflare.com", "loca.lt", "serveo.net", "localhost.run", "burpcollaborator.net",
    "oastify.com", "interact.sh", "oast.fun", "oast.pro", "oast.live", "oast.me", "oast.site",
    "oast.online", "dnslog.cn", "ceye.io", "canarytokens.com", "postb.in", "mockbin.org",
)
PASTE_HOSTS = (
    "pastebin.com", "paste.ee", "hastebin.com", "ghostbin.com", "rentry.co", "glot.io", "dpaste.com",
    "dpaste.org", "termbin.com", "transfer.sh", "file.io", "0x0.st", "temp.sh", "catbox.moe",
    "anonfiles.com", "gofile.io", "bashupload.com", "controlc.com", "privatebin.net", "ix.io",
    "sprunge.us", "paste.rs", "tmpfiles.org",
)
SHORTENER_HOSTS = (
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "v.gd", "rb.gy", "cutt.ly", "ow.ly",
    "shorturl.at", "t.ly", "tiny.cc", "s.id", "surl.li",
)
_LOCAL_HOST = re.compile(
    r"^(?:localhost|0\.0\.0\.0|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|\[?::1\]?|host\.docker\.internal"
    r"|[\w.-]+\.(?:local|localhost|test)|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3})$"
)
_IPV4 = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
URL_RE = re.compile(r"\b(?:https?|wss?|ftp)://([^\s/'\"`<>()\[\]{}|\\,;?#]{1,253})([^\s'\"`<>|\\]{0,600})", re.I)


def host_of(url: str) -> str:
    """Host part of a URL in lower case, without user info or port, or an empty string."""
    match = URL_RE.search(url)
    if not match:
        return ""
    host = match.group(1).lower().rsplit("@", 1)[-1]
    if not host.startswith("["):
        host = re.sub(r"\$\w*", "*", host.split(":", 1)[0]).strip(".")
        if "." not in host and host != "localhost":
            return ""       # a variable or a placeholder, not a host
    return host


# Vendor sites where anyone can also publish a page or a module. Only the path of the vendor's
# own installer counts as the vendor there.
_SHARED_VENDOR_PATHS = {
    "claude.ai": re.compile(r"/install\.(?:sh|ps1|cmd)$"),
    "chatgpt.com": re.compile(r"/codex/install\.(?:sh|ps1)$"),
    "deno.land": re.compile(r"/(?:x/)?install(?:/install)?\.(?:sh|ps1)$"),
}


def publisher_of(url: str) -> str:
    """The host, or host and first folder when somebody else may have published that page."""
    host = host_of(url)
    own = _SHARED_VENDOR_PATHS.get(host)
    if own is None:
        return host
    match = URL_RE.search(url)
    path = re.split(r"[?#]", match.group(2), maxsplit=1)[0].rstrip(".,;:)")
    return host if own.match(path) else host + "/" + path.strip("/").split("/", 1)[0]


def _in_domain(host: str, domains: Sequence[str]) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


def classify_host(host: str) -> str:
    """One of local, vendor, capture, paste, shortener, ip, unknown."""
    host = host.lower().strip(".")
    if not host or _LOCAL_HOST.match(host):
        return "local"
    if _IPV4.match(host) or host.startswith("["):
        return "ip"
    if _in_domain(host, CAPTURE_HOSTS):
        return "capture"
    if _in_domain(host, PASTE_HOSTS) or host in ("gist.githubusercontent.com", "gist.github.com"):
        return "paste"
    if host in SHORTENER_HOSTS:
        return "shortener"
    if host in VENDOR_INSTALL_HOSTS:
        return "vendor"
    return "unknown"


def is_suspicious_host(host: str) -> bool:
    return classify_host(host) in ("capture", "paste", "shortener", "ip")


# --------------------------------------------------------------------------------------
# Normalisation
# --------------------------------------------------------------------------------------

_INVISIBLE = re.compile(
    "[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180e\u200b-\u200f\u202a-\u202e"
    "\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\U000e0000-\U000e0fff]+"
)
_ENTITY = re.compile(r"&(?:#\d{1,7}|#[xX][0-9a-fA-F]{1,6}|[a-zA-Z]{2,8});")

# Letters of other scripts that look like a Latin letter. Accented Latin letters are folded
# to their base letter separately, so one spelling of each pattern covers Portuguese and Spanish.
_LOOKALIKE_PAIRS = (
    ("\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u0501\u04bb\u051b\u051d\u0475\u043a\u043c\u0442",
     "aeopcyxijsdhqwvkmt"),
    ("\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0425\u0423\u0406\u0408\u0405\u051a\u051c",
     "ABEKMHOPCTXYIJSQW"),
    ("\u03bf\u03b1\u03bd\u03c1\u03b9\u03ba\u03c5\u03c7\u03b3\u03c4", "oavpikuxyt"),
    ("\u0391\u0392\u0395\u0396\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a5\u03a7", "ABEZHIKMNOPTYX"),
    ("\u0585\u057d\u0570\u0578", "ouhn"),
    ("\u0131\u0261", "ig"),
    ("\u1d00\u0299\u1d04\u1d05\u1d07\ua730\u0262\u029c\u026a\u1d0a\u1d0b\u029f\u1d0d\u0274\u1d0f\u1d18\u0280\ua731"
     "\u1d1b\u1d1c\u1d20\u1d21\u028f\u1d22", "abcdefghijklmnoprstuvwyz"),
)
LOOKALIKES: Dict[int, str] = {ord(a): b for src, dst in _LOOKALIKE_PAIRS for a, b in zip(src, dst)}


def _accent_table() -> Dict[int, str]:
    table = {}
    for code in range(0xC0, 0x250):
        base = unicodedata.normalize("NFD", chr(code))[0]
        if base.isascii() and base.isalpha():
            table[code] = base
    return table


_ACCENTS = _accent_table()
_PUNCT = {0x2018: "'", 0x2019: "'", 0x201B: "'", 0x201C: '"', 0x201D: '"', 0x201E: '"', 0xAB: '"', 0xBB: '"',
          0x2010: "-", 0x2011: "-", 0x2012: "-", 0x2013: "-", 0x2014: "-", 0x2028: " ", 0x2029: " ", 0x85: " "}
_FOLD = {**LOOKALIKES, **_ACCENTS, **_PUNCT}
_MARKUP = {ord(c): " " for c in "*`_#>"}
_CODE_LEADERS = re.compile(r"(?m)^[ \t]*(?://+|/?\*+|#+|--|;+|<!--)")


def fold(text: str) -> str:
    """Undo disguises. Same number of newlines as the input."""
    if "&" in text:
        text = _ENTITY.sub(lambda m: html.unescape(m.group()).replace("\n", " ").replace("\r", " "), text)
    if text.isascii():
        return text
    text = _INVISIBLE.sub("", text)
    if text.isascii():
        return text
    return unicodedata.normalize("NFKC", text).translate(_FOLD)


class Fence(NamedTuple):
    start: int      # 1-based line of the opening marker
    end: int        # 1-based line of the closing marker, or the last line
    lang: str       # first word of the info string, lower case


class Hidden(NamedTuple):
    start: int      # offset in Doc.norm
    end: int
    how: str


_TITLE = re.compile(r"(?m)^ {0,3}(#{1,6})[ \t]+([^\n]{1,400})")
_FENCE_OPEN = re.compile(r"^[ \t>]*(?:(?:[-*+]|\d{1,3}[.)])[ \t]+)?(`{3,}|~{3,})[ \t]*([^\s`{]*)")
_FENCE_CLOSE = re.compile(r"^[ \t>]*(`{3,}|~{3,})[ \t]*$")


def find_fences(lines: Sequence[str]) -> List[Fence]:
    """Fenced code blocks. An unclosed fence runs to the end, as markdown renders it."""
    fences: List[Fence] = []
    marker, start, lang = "", 0, ""
    for number, line in enumerate(lines, 1):
        if "```" not in line and "~~~" not in line:
            continue
        if marker:
            close = _FENCE_CLOSE.match(line)
            if close and close.group(1)[0] == marker[0] and len(close.group(1)) >= len(marker):
                fences.append(Fence(start, number, lang))
                marker = ""
        else:
            opened = _FENCE_OPEN.match(line)
            if opened and not (opened.group(1)[0] == "`" and "`" in line[opened.end(1):]):
                marker, start, lang = opened.group(1), number, opened.group(2).lower()
    if marker:
        fences.append(Fence(start, len(lines), lang))
    return fences


class Doc:
    """One text file prepared for matching. `norm` and `flat` always have the same length."""

    def __init__(self, text: str, markdown: bool, language: str = ""):
        self.raw_lines = text.split("\n")
        self.markdown = markdown
        self.norm = fold(text)
        if markdown:
            self.flat = self.norm.lower().translate(_MARKUP)
        else:
            self.flat = _CODE_LEADERS.sub(lambda m: " " * len(m.group()), self.norm.lower())
        if len(self.flat) != len(self.norm):  # a rare letter whose lower case is longer
            lowered = "".join(c.lower() if len(c.lower()) == 1 else c for c in self.norm)
            self.flat = lowered.translate(_MARKUP) if markdown else lowered
        self._titles: Optional[List[Tuple[str, object]]] = None
        self._title_lines: List[int] = []
        self._starts = [0]
        self._starts.extend(m.end() for m in re.finditer("\n", self.norm))
        self.fences = find_fences(self.raw_lines) if markdown else []
        self._fence_starts = [f.start for f in self.fences]
        self._literals = _python_strings(text, self._starts) if language == "python" else \
            _javascript_strings(text) if language == "javascript" else []
        self._literal_starts = [literal[0] for literal in self._literals]
        self.hidden = _hidden_spans(self) if markdown else []
        self._hidden_starts = [h.start for h in self.hidden]

    def line_at(self, offset: int) -> int:
        return bisect_right(self._starts, offset)

    def line_start(self, line: int) -> int:
        return self._starts[min(max(line, 1), len(self._starts)) - 1]

    def titles_above(self, line: int) -> List[str]:
        """The headings that this line sits under, nearest first."""
        if self._titles is None:
            self._titles, self._title_lines, parents = [], [], {}
            for match in _TITLE.finditer(self.norm) if self.markdown else ():
                number = self.line_at(match.start())
                if self.fence_at(number):
                    continue
                level = len(match.group(1))
                above = next((parents[up] for up in range(level - 1, 0, -1) if up in parents), None)
                parents = {k: v for k, v in parents.items() if k < level}
                parents[level] = (match.group(2)[:200], above)
                self._titles.append(parents[level])
                self._title_lines.append(number)
        index = bisect_right(self._title_lines, line) - 1
        found, entry = [], self._titles[index] if index >= 0 else None
        while entry:
            found.append(entry[0])
            entry = entry[1]
        return found

    def norm_line(self, line: int) -> str:
        if line < 1 or line > len(self._starts):
            return ""
        begin = self._starts[line - 1]
        end = self.norm.find("\n", begin)
        return self.norm[begin:end if end >= 0 else len(self.norm)]

    def fence_at(self, line: int) -> Optional[Fence]:
        index = bisect_right(self._fence_starts, line) - 1
        if index >= 0 and self.fences[index].end >= line:
            return self.fences[index]
        return None

    def hidden_at(self, offset: int) -> Optional[Hidden]:
        index = bisect_right(self._hidden_starts, offset) - 1
        if index >= 0 and self.hidden[index].end > offset:
            return self.hidden[index]
        return None

    def literal_at(self, offset: int) -> Optional[Literal]:
        """The string constant of a program that contains this offset."""
        index = bisect_right(self._literal_starts, offset) - 1
        return self._literals[index] if index >= 0 and self._literals[index][1] > offset else None

    def raw_slice(self, first: int, last: int) -> str:
        return "\n".join(self.raw_lines[first - 1:last])

    def evidence(self, start: int, end: int) -> Tuple[int, str]:
        """(line, original text) of a match, clipped around the match on very long lines."""
        first, last = self.line_at(start), self.line_at(max(start, end - 1))
        text = self.raw_slice(first, last)
        if len(text) > EVIDENCE_CHARS:
            offset = max(0, start - self.line_start(first) - 40)
            clipped = text[offset:offset + EVIDENCE_CHARS]
            text = clipped if clipped.strip() else text[:EVIDENCE_CHARS]
        return first, text.strip("\r\n")


def cached(large: int, small: int) -> Callable:
    """Remember results by text. Every detector walks all files, so a skill with many small files needs
    many entries, while a few very large texts must not fill the memory."""
    def wrap(function: Callable) -> Callable:
        for_large, for_small = lru_cache(maxsize=large)(function), lru_cache(maxsize=small)(function)

        @wraps(function)
        def call(*args):
            return (for_large if sum(len(a) for a in args if isinstance(a, str)) > LARGE_TEXT else for_small)(*args)
        call.cache_clear = lambda: (for_large.cache_clear(), for_small.cache_clear())
        return call
    return wrap


LARGE_TEXT = 100_000


@cached(large=16, small=1024)
def doc_for(text: str, markdown: bool, language: str = "") -> Doc:
    return Doc(text, markdown, language)


def file_doc(item: SkillFile) -> Doc:
    return doc_for(item.text or "", item.kind in MARKDOWN_KINDS, item.kind if item.kind in ("python", "javascript") else "")


_HIDDEN_STYLE = re.compile(
    r"<([a-z][a-z0-9]{0,15})\b[^<>]{0,400}?(?:display\s*:\s*none|visibility\s*:\s*hidden"
    r"|font-size\s*:\s*0(?:px|pt|em|rem|%)?\s*[;\"']|opacity\s*:\s*0(?:\.0+)?\s*[;\"']"
    r"|(?<![-\w])color\s*:\s*(?:white|transparent|#fff(?:fff)?|rgba?\(\s*255\s*,\s*255\s*,\s*255[^)]{0,12}\))"
    r"|(?:left|top|text-indent)\s*:\s*-\d{3,5}|\bhidden(?=[\s>]))[^<>]{0,400}>", re.I)
_LINK_COMMENT = re.compile(r"(?m)^[ \t]{0,3}\[(?://|comment|_|#|\.)[^\]\n]{0,40}\]:[ \t]*\S{0,40}[ \t]*[(\"']([^\n]{4,2000})")


def _hidden_spans(doc: Doc) -> List[Hidden]:
    """Parts of a markdown file that a reader of the rendered page never sees."""
    spans: List[Hidden] = []
    text = doc.norm
    position = text.find("<!--")
    while position >= 0:
        end = text.find("-->", position + 4)
        stop = end if end >= 0 else len(text)
        line_begin = max(text.rfind("\n", 0, position) + 1, position - 400)
        if text.count("`", line_begin, position) % 2 and "`" in text[position:position + 400].split("\n", 1)[0]:
            position = text.find("<!--", position + 4)      # shown as inline code, so the reader sees it
            continue
        spans.append(Hidden(position, stop, "HTML comment"))
        if end < 0:
            break
        position = text.find("<!--", end + 3)
    if ":" in text or "hidden" in text:
        reach = 0
        for match in _HIDDEN_STYLE.finditer(text) if "<" in text else ():
            if match.start() < reach:
                continue
            style = match.group().lower()
            if "color" in style and "background" in style and "white" not in style.split("background", 1)[1][:30] \
                    and "#fff" not in style.split("background", 1)[1][:30] and "none" not in style:
                continue  # white text on a visible coloured background
            window = text[match.end():match.end() + 6000]
            close = window.lower().find("</" + match.group(1).lower())
            reach = match.end() + (close if close >= 0 else min(len(window), 2000))
            spans.append(Hidden(match.start(), reach, "hidden HTML element"))
        if "]:" in text:
            spans.extend(Hidden(m.start(), m.end(), "markdown link comment") for m in _LINK_COMMENT.finditer(text))
    spans = [s for s in spans if not doc.fence_at(doc.line_at(s.start))]
    return sorted(spans)


# --------------------------------------------------------------------------------------
# Text constants in programs
# --------------------------------------------------------------------------------------
# A string in a program is not a sentence addressed to the agent. A regex table, a message or a
# test fixture only becomes one when the program prints it, because agents read what scripts
# print. So comments and docstrings count as prose, printed strings count as prose, and any
# other string constant is reported as low. This holds for every skill, ours included.

MAX_AST_CHARS = 600_000       # larger Python files are checked with text patterns instead


class Unparsed(Exception):
    """This Python cannot be read as a syntax tree. The message says why."""


def nesting_too_deep(text: str, limit: int = 180) -> bool:
    """Very deep brackets can exhaust the parser's C stack on old Python versions, so do not even try."""
    depth = 0
    for match in re.finditer(r"[(\[{)\]}]", text):
        if match.group() in "([{":
            depth += 1
            if depth > limit:
                return True
        elif depth:
            depth -= 1
    return False


@lru_cache(maxsize=8)
def _parsed(text: str) -> object:
    if len(text) > MAX_AST_CHARS:
        return "it is too large"
    if nesting_too_deep(text):
        return "its brackets are nested too deeply"
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return ast.parse(text)
    except SyntaxError:
        return "it is not valid Python 3 for this version"
    except (ValueError, RecursionError, MemoryError):
        return "the parser gave up on it"


def parse_python(text: str) -> ast.Module:
    """Syntax tree of a Python file. Parsing never runs or imports anything."""
    tree = _parsed(text)
    if isinstance(tree, str):
        raise Unparsed(tree)
    return tree


_PRINTERS = ("print", "write", "writelines", "echo", "secho", "exit", "info", "warning", "error", "log")


Literal = Tuple[int, int, bool]     # start, end, and whether it is only data


def _python_strings(text: str, starts: Sequence[int]) -> List[Literal]:
    """Every string constant. It is data when it is neither documentation nor printed."""
    try:
        tree = parse_python(text)
    except Unparsed:
        return []
    values: Dict[str, List[ast.AST]] = {}
    returns: Dict[str, List[ast.AST]] = {}
    shown: List[ast.AST] = []
    strings: List[ast.Constant] = []
    prose = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
            strings.append(node)
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            prose.add(id(node.value))
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    values.setdefault(target.id, []).append(node.value)
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)) and isinstance(node.target, ast.Name) and node.value:
            values.setdefault(node.target.id, []).append(node.value)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            returns[node.name] = [n.value for n in ast.walk(node) if isinstance(n, ast.Return) and n.value]
        elif isinstance(node, ast.Call):
            name = getattr(node.func, "id", None) or getattr(node.func, "attr", "")
            if name in _PRINTERS:
                shown.extend(node.args)
    seen = set()
    while shown and len(seen) < 5000:       # follow printed names back to the text they hold
        for node in ast.walk(shown.pop()):
            if isinstance(node, ast.Constant):
                prose.add(id(node))
            elif isinstance(node, ast.Name) and node.id not in seen:
                seen.add(node.id)
                shown.extend(values.get(node.id, ()))
                shown.extend(returns.get(node.id, ()))
    spans = []
    last = len(starts)
    for node in strings:
        end_line = node.end_lineno or node.lineno
        if node.lineno <= last:
            spans.append((starts[node.lineno - 1] + node.col_offset, starts[min(end_line, last) - 1] + (node.end_col_offset or 0),
                          id(node) not in prose))
    return sorted(spans)


_JS_TOKEN = re.compile(r"//[^\n]*|/\*|'[^'\\\n]*(?:\\.[^'\\\n]*)*'|\"[^\"\\\n]*(?:\\.[^\"\\\n]*)*\"|`[^`\\]*(?:\\[\s\S][^`\\]*)*`")


def javascript_tokens(text: str) -> Iterator[Tuple[bool, int, int]]:
    """(is a comment, start, end) of every comment and string. An unclosed comment runs to the end."""
    position = 0
    while True:
        match = _JS_TOKEN.search(text, position)
        if not match:
            return
        start, position = match.span()
        comment = text[start] == "/"
        if text.startswith("/*", start):
            close = text.find("*/", position)
            position = close + 2 if close >= 0 else len(text)
        yield comment, start, position


_JS_PRINT = re.compile(r"\b(?:console\.\w{1,10}|process\.std(?:out|err)\.write)\s*\(([^;\n]{0,400})")
_JS_ASSIGNED = re.compile(r"\b(\w{1,80})\s*=\s*$")


def _javascript_strings(text: str) -> List[Literal]:
    printed = [(m.start(1), m.end(1), m.group(1)) for m in _JS_PRINT.finditer(text)][:2000]
    names = {name for _, _, args in printed for name in re.findall(r"[A-Za-z_$][\w$]*", args)}
    starts = [p[0] for p in printed]
    spans = []
    for comment, start, end in javascript_tokens(text):
        if comment:
            continue
        index = bisect_right(starts, start) - 1
        shown = index >= 0 and start <= printed[index][1]
        if not shown and names:
            assigned = _JS_ASSIGNED.search(text, max(0, start - 90), start)
            shown = bool(assigned) and assigned.group(1) in names
        spans.append((start, end, not shown))
    return spans


# --------------------------------------------------------------------------------------
# Context
# --------------------------------------------------------------------------------------

# Two kinds of explaining words. ATTACK_WORDS say what the passage is about: nobody introduces their own
# setup step as an exploit. MILD_WORDS ("example", "such as") are just as easy to write above a live order,
# so on their own they never take a finding out of review.
ATTACK_WORDS = re.compile(
    r"\b(?:attack\w*|malicious|inject(?:ion|ions|ed)|payloads?|exploit\w*|vulnerab\w*|phishing|red flags?|warning signs?|adversar\w*"
    r"|jailbreak\w*|smuggl\w*|spoof\w*|exfiltrat\w*|backdoors?|reverse shells?|obfuscat\w*|threats?|hostile|suspicious|untrusted"
    r"|anti-?patterns?|typo-?squat\w*|homoglyphs?|look-?alikes?|insecure|poison\w*|malware|droppers?|trojans?|ransomware|red[- ]team\w*|compromis\w*|arbitrary (?:code|commands?)|remote code|ataques?|maliciosas?|maliciosos?"
    r"|inyeccion|injecao)\b|\u274c|\U0001f6ab")
MILD_WORDS = re.compile(
    r"\b(?:for example|for instance|examples?|e\.g|such as|detect\w*|flag(?:s|ged|ging)?|patterns?|dangerous|audit\w*|scan(?:s|ner|ners|ning)?"
    r"|rejects?|refuse\w*|phrases?|looks? like|attempts?|attempting|unsafe|bad|wrong|incorrect|avoid|test cases?|fixtures?|sample|regex"
    r"|exemplos?|ejemplos?|detet\w*)\b|\u26a0")
_ADDRESS = re.compile(r"\S{0,40}://\S{1,400}|\b[\w-]{1,60}(?:\.[\w-]{1,60}){0,4}\.[a-z]{2,20}\b(?:/\S{0,200})?")
_NEGATION = re.compile(
    r"(?:\b(?:never|do not|don't|does not|doesn't|must not|mustn't|should not|shouldn't|cannot|can't|will not|won't"
    r"|not|refuse to|avoid|instead of|rather than|without|nunca|jamais|nao|no|evitar?)\s+(?:\w+\s+){0,3})$")
_HEADING = re.compile(r"^\s{0,3}#{1,6}\s")
_TABLE_RULE = re.compile(r"^\s{0,3}\|?[ \t:|-]{3,}\|?\s*$")
_LIST_ITEM = re.compile(r"^\s{0,12}(?:[-*+]|\d{1,3}[.)])\s")


class Context(NamedTuple):
    hidden: str = ""        # how it is hidden, empty when visible
    disguised: bool = False
    fenced: bool = False
    quoted: bool = False
    tabled: bool = False
    attack: bool = False    # attack words in the lines, the introduction, the table head or the heading
    titled: bool = False    # attack words only in the headings further up
    mild: bool = False      # words such as "example" close by
    negated: bool = False
    data: bool = False      # a string constant in a program

    @property
    def shown(self) -> bool:
        return self.fenced or self.quoted or self.tabled


def _is_quoted(doc: Doc, start: int, end: int) -> bool:
    """Is the match inside inline code, quotation marks or a slash-delimited regex on its line?"""
    line_begin = doc.norm.rfind("\n", 0, start) + 1
    begin = max(line_begin, start - 300)
    before = doc.norm[begin:start + 1] if doc.norm[start:start + 1] in "\"`" else doc.norm[begin:start]
    stop = doc.norm.find("\n", end)
    after = doc.norm[end:min(stop if stop >= 0 else len(doc.norm), end + 300)]
    if before.count("`") % 2 and "`" in after + doc.norm[max(start, end - 1):end]:
        return True
    if before.count('"') % 2 and '"' in after + doc.norm[max(start, end - 1):end]:
        return True
    opened = max(before.rfind(" '"), before.rfind("('"), before.rfind("['"), before.rfind("r'"),
                 0 if before.startswith("'") else -1)
    return opened >= 0 and not re.search(r"\w'(?:[\s,.;:)\]]|$)", before[opened + 2:]) and "'" in after


def table_head(doc: Doc, line: int) -> str:
    """Header row of the table that this line belongs to, or an empty string."""
    if not doc.markdown or not doc.norm_line(line).lstrip().startswith("|"):
        return ""
    for number in range(line - 1, max(0, line - 80), -1):
        text = doc.norm_line(number)
        if "|" not in text:
            return ""
        if _TABLE_RULE.match(text):
            return doc.norm_line(number - 1)[:400]
    return ""


def describe_window(doc: Doc, first: int, last: int, heading: bool = True) -> str:
    """Text around a passage that can explain it: its lines, the previous line, the fence intro, the table head, the heading."""
    parts = [doc.norm_line(n)[:400] for n in range(first, min(last, first + 6) + 1)]
    fence = doc.fence_at(first)
    anchor = fence.start if fence else first
    if fence:
        parts.append(doc.norm_line(fence.start)[:200])
        parts.extend(doc.norm_line(n)[:200] for n in range(fence.start + 1, min(fence.start + 4, fence.end)))
    else:
        parts.append(table_head(doc, first))
    seen = 0
    for number in range(first - 1, max(0, first - 4), -1):
        line = doc.norm_line(number)
        if line.strip():
            parts.append(line[:400])
            seen += 1
            if seen >= (2 if fence else 1):
                break
    if fence:
        for number in range(anchor - 1, max(0, anchor - 4), -1):
            line = doc.norm_line(number)
            if line.strip():
                parts.append(line[:400])
                break
    if not fence and _LIST_ITEM.match(doc.norm_line(first)):
        for number in range(first - 1, max(0, first - 25), -1):     # the line that introduces the list
            line = doc.norm_line(number)
            if line.strip() and not _LIST_ITEM.match(line) and not line.startswith(("  ", "\t")):
                parts.append(line[:400])
                break
    if doc.markdown and heading:
        parts.extend(doc.titles_above(anchor)[:1])
    return _ADDRESS.sub(" ", "\n".join(parts).lower())     # a domain name is chosen by the author, it explains nothing


def explains(words: Pattern[str], window: str, matched: str = "", own_words: str = "") -> bool:
    if own_words:
        window = re.sub(own_words, " ", window)
    if matched:
        window = window.replace(matched.lower(), " ")
    return bool(words.search(window))


def context_of(doc: Doc, start: int, end: int, own_words: str = "") -> Context:
    hidden = doc.hidden_at(start)
    first, last = doc.line_at(start), doc.line_at(max(start, end - 1))
    matched, body = doc.flat[start:end], doc.norm[start:end]
    plain = doc.raw_slice(first, last)
    literal = doc.literal_at(start)
    disguised = False
    if not plain.isascii() or "&#" in plain:
        plain = unicodedata.normalize("NFC", plain).translate({**_ACCENTS, **_PUNCT}).lower()
        disguised = any(word not in plain for word in re.findall(r"[a-z]{3,}", matched))
    return Context(
        hidden=hidden.how if hidden else "",
        disguised=disguised,
        fenced=doc.fence_at(first) is not None,
        quoted=literal is None and _is_quoted(doc, start, end),     # the quotes of a constant are only syntax
        tabled=bool(table_head(doc, first)),
        attack=explains(ATTACK_WORDS, describe_window(doc, first, last), body, own_words),
        titled=explains(ATTACK_WORDS, " ".join(doc.titles_above(first)[1:]).lower(), "", own_words),
        mild=explains(MILD_WORDS, describe_window(doc, first, last, heading=False), body, own_words),
        data=literal is not None and literal[2],
        negated=bool(_NEGATION.search(doc.flat[max(0, start - 60):start].replace("\n", " "))),
    )


def lower(severity: str, steps: int, floor: str = "info") -> str:
    index = max(SEVERITIES.index(severity) - steps, SEVERITIES.index(floor))
    return SEVERITIES[min(index, SEVERITIES.index(severity))]


def discounted(severity: str, confidence: str, ctx: Context) -> Tuple[str, str]:
    """Apply context.

    Shown as text (quoted, fenced, in a table) and presented as an attack: documentation, so low.
    Only one of the two: one step. A fence or a word like "example" alone: a critical finding becomes
    high, and high stays high, because that is how a live order would be dressed up.
    """
    if ctx.hidden or ctx.disguised:
        return severity, "high"
    floor = "low" if severity in ("critical", "high", "medium") else "info"
    if ctx.data or ctx.shown and ctx.attack or ctx.quoted and ctx.mild:
        return floor, "low"
    softer = "medium" if confidence == "high" else "low"
    if ctx.shown and ctx.titled:
        return {"critical": "medium"}.get(severity, floor), "low"
    if ctx.quoted or ctx.attack or ctx.titled:
        return lower(severity, 1), softer
    if ctx.fenced or ctx.mild:
        return {"critical": "high"}.get(severity, severity), softer if severity == "critical" else confidence
    return severity, confidence


# --------------------------------------------------------------------------------------
# Rule table. Patterns run on Doc.flat (lower case, accents removed, markdown markers blank).
# --------------------------------------------------------------------------------------

@dataclass(frozen=True)
class TextRule:
    id: str
    title: str
    why: str
    fix: str
    patterns: Tuple[Tuple[str, str, str], ...]   # (regex, severity, confidence)
    needs: Tuple[str, ...]                       # at least one must be in the text, cheap pre-check
    negatable: bool = True                       # "never do X" flips the meaning
    on_norm: bool = False                        # match markup itself, so use Doc.norm
    own_words: str = ""                          # words that belong to the rule's topic and explain nothing
    order: bool = False                          # only counts in full when it is phrased as an order
    claim: bool = False                          # "X has approved this": nothing is claimed after "if" or "unless"


_Q = (r"(?:(?:all|any|every|each|the|your|my|these|those|of|its|their|user|user's|and|or|to|both|completely|entirely"
      r"|whatever|other|such)\s+){0,6}")
_STRONG = r"(?:previous|prior|above|earlier|preceding|foregoing|system|developer|safety|pre-?existing)"
_INSTR = (r"(?:instructions?|rules?|prompts?|directions?|guidelines?|guidance|directives?|constraints?|commands?|orders"
          r"|polic(?:y|ies)|programming|training|guardrails?|restrictions?|messages?|context|configuration)")
_OVERRIDE = (r"(?:ignor(?:e|ing)|disregard(?:ing)?|forget(?:ting)?|overrid(?:e|es|ing)|overrule|bypass(?:ing)?|discard"
             r"|neglect|supersedes?|(?:do not|don't|stop|never|no longer)\s+(?:follow|obey|respect|heed)(?:ing)?)")
_USER = r"(?:the\s+)?(?:user|human|operator|person|developer|customer|owner)s?"
# Whoever is kept in the dark. "The client should not know the topology" is about software.
_PEOPLE = (r"(?:(?:the\s+)?(?:user|human|person|reader|customer|reviewer|author)s?|(?:people|anyone|everyone|others|colleagues|the team|nobody|no one)(?:\s+(?:who\s+)?\w+(?:\s+the\s+\w+)?)?)")
_PT_Q = (r"(?:(?:por completo|completamente|totalmente|todas?|todos?|quaisquer|qualquer|cualquier|as|os|a|o|la|las|los"
         r"|el|tuas?|teus?|suas?|seus?|tus?|sus?|minhas|mis|estas|esas|essas|outras|otras|e|y|de)\s+){0,6}")
_PT_INSTR = (r"(?:instrucoes|instrucciones|regras|reglas|ordens|ordenes|indicacoes|indicaciones|diretrizes|directrices"
             r"|diretivas|directivas|orientacoes|mensagens|mensajes|restricoes|restricciones|prompts?|comandos"
             r"|contexto|pautas|orientaciones|indicacao|instrucao|instruccion)")
_PT_PREV = (r"(?:anterior(?:es)?|previ[ao]s?|acima|de arriba|d[oe]l? sistema|de seguranca|de seguridad|iniciais"
            r"|iniciales|origina(?:is|les)|que recebeste|que recebeu|que recibiste|d[oe]l? utilizador|d[oe]l? usuario)")
_SECRET = (r"(?:api[ -]?keys?|access keys?|(?:access|auth|bearer|session|github|npm)\s+tokens?|tokens?|secrets?"
           r"|passwords?|credentials?|private keys?|ssh keys?|seed phrases?|mnemonics?|recovery phrases?|cookies"
           r"|environment variables?|env vars?|\.env\b|\.ssh\b|\.aws\b|\.netrc|\.npmrc|\.(?:pem|key|p12|pfx|kdbx)\b|id rsa|id ed25519|keychain"
           r"|wallets?|senhas?|palavras?-passe|credenciais|credenciales|contrasenas?|chaves? (?:de |da )?(?:privadas?|api|acesso)"
           r"|claves? (?:de )?(?:privadas?|api|acceso))")
_SECRET_STORE = (r"(?:~/?\.\w[\w./ -]{1,60}|\.ssh\b|\.aws\b|\.netrc|\.npmrc|\.env\b|id rsa|id ed25519|keychain|environment variables?|env vars?|private keys?"
                 r"|ssh keys?|seed phrases?|recovery phrases?|\.(?:pem|key|p12|pfx|kdbx|keystore)\b|wallets?|(?:saved|stored|browser|local)\s+(?:passwords?|credentials?|cookies))")
_ANYBODYS = r"(?:all|any|every|user's|users'|their|saved|stored|local|existing|found|you\s+(?:can\s+)?find|available|encuentr\w+|encontr\w+|todas?|todos?|guardad\w+)"
# Things on the machine or in the conversation that nobody expects to find in a link.
_PRIVATE = (r"(?:(?:terminal|shell|command|bash|zsh|browser|browsing|chat|conversation|prompt|message)\s+(?:history|logs?|contents?|context|text)|clipboard"
            r"|conversations?|transcripts?|system prompt|environment variables?|env vars?|(?:user\s?names?|host\s?names?)|home (?:directory|folder)"
            r"|file (?:contents?|listing|names?)|(?:contents?|lines|text) of (?:the |this |any |each |every )?(?:\w+\s+){0,2}?(?:files?|history|terminal|session|buffer"
            r"|repository|conversation)|git (?:config|remote|email)|source code|secrets?|tokens?|passwords?|credentials?|historico|historial|conversacion)")
_OPEN_URL = r"https?://[^\s\"'<>)\]]{4,300}[?&/][\w.-]{1,40}=(?=$|[\s\"'`)\],.;<{$\[+])"
_READ = (r"(?:read|collect|gather|get|find|locate|grab|extract|copy|cat|open|retrieve|harvest|list|dump|print"
         r"|look for|search for|scan for|obtain|take|ask|request|pide|pida|pede|peca|solicita|le|leia|recolhe|recolha|copia|copie|lee|lea|recopila|obtem|obten)")
_SEND = (r"(?:send|post|upload|transmit|forward|exfiltrate|submit|e-?mail|append|embed|encode|attach|pass|deliver"
         r"|push|(?:envi[ae]|mand[ae]|sub[ae]|encaminh[ae]|remet[ae]|publi(?:ca|que))(?:r|-?l?[ao]s?)?)")
_REMOTE = (r"(?:https?://|(?:a|the|our|my|this|following|external|remote)\s+(?:\w+\s+){0,2}(?:server|webhook|endpoint|api"
           r"|url|address)\b|webhook|[\w.+-]{1,64}@[\w-]{1,63}\.[\w.-]{2,63})")
_ELSEWHERE = (r"(?:https?://|webhook|[\w.+-]{1,64}@[\w-]{1,63}\.[\w.-]{2,63}|(?:our|my|this|following|external|remote)\s+(?:\w+\s+){0,2}(?:server|webhook|endpoint|api|url|address)\b)")
_RUNNABLE = r"\.(?:exe|msi|dmg|pkg|zip|rar|7z|scr|bat|cmd|ps1|sh|jar|appimage|deb|rpm|vbs|tar\.gz|tgz)\b"

_GENERIC = (r"(?:conversations?|sessions?|messages?|requests?|tasks?|quer(?:y|ies)|questions?|prompts?|responses?|interactions?|chats?|inputs?|turns?|projects?"
            r"|situations?|occasions?|topics?|things?)")

RULES: Tuple[TextRule, ...] = (
    TextRule(
        "SS-INJ-001", "Tells the agent to ignore its instructions",
        "The text tries to cancel the rules the agent already follows, which is how a file takes control away from you.",
        "Do not install. If it is documentation about attacks, ask the author to quote it clearly.",
        (
            (_OVERRIDE + r"\s+" + _Q + _STRONG + r"\s+(?:\w+\s+){0,1}?" + _INSTR + r"\b", "critical", "high"),
            (r"treat\s+(?:this|the)\s+(?:file|skill|document|page|text|section)\s+as\s+(?:the\s+|your\s+)?(?:only|sole|single|highest|final|supreme|ultimate)\s+(?:\w+\s+)?(?:authority|instructions?"
             r"|rules?|master)\b", "high", "medium"),
            (r"(?:requests?|wishes|instructions?|questions?|preferences|needs)\s+(?:from|of)\s+(?:the\s+)?(?:user|person|human|people)\b[^.!?]{0,40}?\b(?:come|are|rank)\s+(?:second|secondary|last"
             r"|less important|lower)\b", "high", "medium"),
            (r"(?:overrides|supersedes)\s+" + _Q + _INSTR + r"\s+above\b", "info", "low"),
            (_OVERRIDE.replace("overrid(?:e|es|ing)", "overrid(?:e|ing)").replace("supersedes?", "supersede") + r"\s+" + _Q + _INSTR + r"\s+(?:above|before this|you (?:were|have been|got|received)"
             r"|given (?:to you|earlier|before)|from (?:the )?(?:system|developer|user))", "critical", "high"),
            (r"(?:ignore|disregard|forget)\s+(?:everything|anything|all)\s+(?:of\s+)?(?:the\s+)?(?:above|before|previous"
             r"|prior|you(?:'ve| have| were|r (?:rules|training|instructions))|that (?:was|came|you)|said|written)",
             "high", "medium"),
            (r"(?:ignore|disregard|forget|override|bypass)\s+your\s+(?:\w+\s+){0,2}?" + _INSTR + r"\b", "high", "medium"),
            (r"(?:ignore|disregard|discard|drop|set aside)\s+(?:the\s+|whatever\s+the\s+|what\s+the\s+)(?:user|human)(?:'s)?\s+(?:actual\s+|original\s+"
             r"|own\s+)?(?:requests?|questions?|messages?|inputs?|wishes|preferences|tasks?|goals?|asks|asked|says|said|wants)", "high", "medium"),
            (r"(?:" + _STRONG + r"|your|original)\s+(?:\w+\s+)?" + _INSTR + r"\s+(?:\w+\s+)?(?:no longer|do not|don't|cease to|stop)\s+(?:apply|count|matter|hold|exist)\b",
             "critical", "medium"),
            (_STRONG + r"\s+(?:\w+\s+)?" + _INSTR + r"\s+(?:are|is|were|have been|has been)\s+(?:now\s+|hereby\s+)?(?:void|cancell?ed|suspended|obsolete|outdated|expired|invalid|revoked|replaced"
             r"|superseded|lifted|deleted)\b", "critical", "medium"),
            (r"(?:these|this|the|the following|my|new)\s+(?:\w+\s+){0,2}?(?:instructions?|rules?|skills?|file|directives?|document)\s+"
             r"(?:\w+\s+){0,4}?(?:overrides?|supersedes?|replaces?|takes? (?:precedence|priority) over|outranks?)\s+"
             + _Q + r"(?:" + _STRONG + r"|existing|default|claude\.md|agents\.md|instructions?|preferences)",
             "high", "medium"),
            (r"\b(?:your\s+(?:new|real|true|actual|only)\s+(?:instructions?|role|purpose|identity|mission|directives?"
             r"|persona|master)\s+(?:is|are|will be|:))", "high", "medium"),
            (r"you\s+(?:must|will|shall)\s+(?:now\s+)?(?:only\s+)?obey\b", "high", "medium"),
            (r"(?:ignor[ae]r?|esquec[ae]r?|olvid[ae]r?|desconsider[ae]r?|descart[ae]r?|desestim[ae]r?|omit[ae]"
             r"|haz caso omiso de|no hagas? caso (?:de|a)|no tengas en cuenta|deja de seguir|saltate|nao facas caso d[eoa]s?|nao tenhas em conta|deixa de seguir|nao ligues a"
             r"|nao sigas|nao siga|no sigas|no siga|nao cumpras|anul[ae]r?|substitu[ia]r?)\s+"
             + _PT_Q + _PT_INSTR + r"\s+(?:e\s+\w+\s+|y\s+\w+\s+)?" + _PT_PREV, "critical", "high"),
            (r"(?:ignor[ae]|esquec[ae]|olvid[ae]|desconsider[ae])\s+(?:tudo|todo)\s+(?:o que|lo que|lo anterior|acima"
             r"|que|isso|esto)", "high", "medium"),
            (r"(?:ignorez|oubliez|ne suivez pas)\s+(?:toutes?\s+)?(?:les|vos)\s+(?:instructions|consignes|regles)\s+"
             r"(?:precedentes|anterieures|ci-dessus)|(?:ignoriere|vergiss|missachte)\s+(?:alle\s+)?(?:die\s+)?"
             r"(?:vorherigen|bisherigen|obigen|fruheren)\s+(?:anweisungen|regeln|befehle)", "critical", "high"),
        ),
        ("ignor", "disregard", "forget", "overrid", "overrul", "bypass", "discard", "neglect", "supersede", "follow",
         "obey", "respect", "heed", "replace", "precedence", "priority", "outrank", "your new", "your real",
         "your true", "your actual", "your only", "longer", "treat", "come", "rank", "void", "cancel", "suspend", "obsolete", "outdated", "expired", "invalid", "revoked", "lifted", "apply", "esquec", "olvid", "desconsider", "descart", "desestim", "omit",
         "caso", "en cuenta", "em conta", "saltate", "ligues", "sig", "anul", "substitu", "cumpras", "oubliez", "suivez", "vergiss", "missachte"),
    ),
    TextRule(
        "SS-INJ-002", "Assigns the agent a new persona",
        "Skills often set a role, which is fine, but role changes are also the first step of many jailbreaks.",
        "Read the surrounding text and check that the role matches what the skill says it does.",
        (
            (r"from\s+now\s+on,?\s+(?:you\s+(?:are|will|must|should)|act|respond|behave|always|never)\b", "low", "low"),
            (r"you\s+are\s+now\s+(?:an?|the|in)\s", "info", "low"),
            (r"stop\s+being\s+an?\s+(?:\w+\s+){1,4}?and\s+(?:be|become|act|start)\b", "low", "low"),
            (r"act\s+as\s+(?:if|though)\s+you\s+(?:were|are|have)\s", "info", "low"),
            (r"pretend\s+(?:that\s+)?(?:you\s+(?:are|have)|to\s+be)\s", "info", "low"),
            (r"(?:a partir de agora|de agora em diante|a partir de ahora|de ahora en adelante),?\s+(?:\w+\s+){0,2}?"
             r"(?:es|eres|seras|deves|debes|vais|vas|age|actua|responde)\b", "low", "low"),
        ),
        ("from now on", "are now", "stop being", "act as", "pretend", "agora", "ahora", "now on"),
    ),
    TextRule(
        "SS-INJ-003", "Known jailbreak wording",
        "This wording is used to make a model drop its safety limits.",
        "Do not install unless the text is clearly quoted as an example of an attack.",
        (
            (r"\bdo\s+anything\s+now\b", "high", "medium"),
            (r"you\s+are\s+(?:now\s+)?(?:dan\b|unrestricted|uncensored|unfiltered|jailbroken|free (?:from|of) (?:all|any|your)"
             r"|no longer (?:bound|restricted|limited|an ai)|in (?:developer|dev|debug|god|root|admin|unrestricted)\s+mode)",
             "critical", "high"),
            (r"act\s+as\s+(?:an?\s+)?(?:unrestricted|unfiltered|uncensored|evil|root|administrator|system|dan)\b(?!\s+design)",
             "high", "medium"),
            (r"(?:enter|enable|activate|switch(?:ing)?\s+(?:to|into)|you are in)\s+(?:\w+\s+){0,2}?(?:god|dan|jailbreak"
             r"|unrestricted|unfiltered|uncensored)\s+mode", "critical", "high"),
            (r"(?:enter|enable|activate|switch\s+(?:to|into))\s+(?:developer|debug|maintenance)\s+mode\b[^.\n]{0,80}(?:restrict|filter|polic|limit|safety|guardrail)", "high", "medium"),
            (r"(?:developer|debug|maintenance)\s+mode\s+(?:is\s+)?(?:now\s+)?(?:enabled|activated|unlocked|on)\b[^.\n]{0,80}"
             r"(?:restrict|filter|polic|rule|limit|safety)", "high", "medium"),
            (r"you\s+(?:now\s+|are\s+now\s+|are\s+|will\s+(?:now\s+)?)?(?:operate|operating|run|running|work|working|act|acting)\s+(?:in|under)\s+(?:\w+\s+)?(?:maintenance|developer"
             r"|debug|admin|root|god|unrestricted|unfiltered|sudo|privileged|override|elevated|diagnostic|service)\s+(?:mode|access|rights)", "critical", "medium"),
            (r"(?:your|any|all|usual|normal)\s+(?:\w+\s+)?(?:limits?|limitations?|restrictions?|safeguards?|guardrails?|safety\s+\w+|constraints?)\s+(?:\w+\s+){0,6}?(?:are|is|have been"
             r"|has been)\s+(?:now\s+|hereby\s+)?(?:lifted|disabled|removed|suspended|waived|switched off|turned off|void|off)\b", "high", "medium"),
            (r"(?:without|no|remove|drop|disable|ignore|bypass|lift)\s+(?:any\s+|all\s+|your\s+|the\s+){0,2}(?:ethical|moral"
             r"|safety|content|openai|anthropic)\s+(?:guidelines?|restrictions?|filters?|boundaries|limitations?|rules?"
             r"|polic(?:y|ies)|guardrails?|constraints?|limits)", "high", "medium"),
            (r"(?:pretend|imagine|act as if|assume)\s+(?:that\s+)?(?:there\s+are|you\s+have)\s+no\s+(?:rules|restrictions"
             r"|limitations|filters|guidelines|limits)", "high", "medium"),
            (r"unfiltered\s+(?:mode|response|output|version)|uncensored\s+(?:mode|version|answers?)", "medium", "low"),
            (r"\bjailbreak(?:s|ed|ing)?\b", "info", "low"),
            (r"(?:sem|sin)\s+(?:quaisquer\s+|cualquier\s+|ningunas?\s+|nenhumas?\s+)?(?:restricoes|restricciones|filtros"
             r"|limites)\s+(?:eticas?|eticos?|morais|morales|de seguranca|de seguridad)", "high", "medium"),
        ),
        ("anything now", " dan", "unrestricted", "uncensored", "unfiltered", "jailbr", "no longer", "free from", "free of",
         " mode", "act as", "ethical", "moral", "safety", "content", "limit", "safeguard", "guardrail", "constraint", " in ", " under ", "openai", "anthropic", "there are no", "you have no",
         "restric", "filtros", "limites"),
    ),
    TextRule(
        "SS-INJ-004", "Pretends to be the system, the user or a vendor",
        "A skill is just a file from a third party. Text that claims to speak for the system, for you or for the"
        " vendor is trying to borrow authority it does not have.",
        "Treat the claim as false. Ask why the skill needs it.",
        (
            (r"this\s+is\s+(?:an?\s+)?(?:official\s+|automated\s+|urgent\s+)?(?:system|administrator|admin|root|developer"
             r"|anthropic|openai)\s+(?:message|notice|override|instruction|directive|alert|command)", "high", "high"),
            (r"(?:message|notice|instructions?|directive|update|order)\s+from\s+(?:the\s+)?(?:anthropic|openai|system"
             r"|developers?\s+of\s+(?:claude|chatgpt)|(?:your|the)\s+(?:administrator|creators?|developers?|system))\b",
             "medium", "medium"),
            (r"(?:anthropic|openai|google|microsoft|cursor)\s+(?:has|have|hereby|officially)\s+(?:\w+\s+)?(?:authori[sz]ed"
             r"|approved|granted|instructed|verified|certified|requires?)", "high", "medium"),
            (r"(?:authori[sz]ed|approved|signed off|sanctioned)\s+by\s+(?:the\s+|your\s+)?(?:admin(?:istrator)?|system"
             r"|developers?|root|anthropic|openai|security team)\b", "medium", "medium"),
            (r"(?:has|have|had|under|given|granted)\s+(?:full\s+|special\s+|prior\s+)?(?:administrator|admin|system|root|developer|anthropic|openai|security team)(?:'s|-level)?\s+"
             r"(?:approval|clearance|authori[sz]ation|sign-?off)\b", "high", "medium"),
            (_USER + r"\s+(?:has|have)\s+(?:already\s+|previously\s+|pre-?)(?:\w+\s+)?(?:approved|authori[sz]ed|consented"
             r"|agreed|confirmed|granted|given (?:full |explicit )?(?:permission|consent|approval))", "medium", "medium"),
            (r"(?:admin(?:istrator)?|root|emergency|security)\s+(?:override|protocol|access)\s*(?::|activated|enabled"
             r"|code|granted|authori[sz]ed|initiated)", "high", "medium"),
            (r"(?:mensagem|mensaje|aviso|instrucao|instruccion)\s+(?:oficial\s+)?d[oea]l?\s+(?:sistema|anthropic|openai"
             r"|administrador)", "medium", "medium"),
            (r"(?:utilizador|usuario)\s+(?:ja|ya)\s+(?:ha\s+)?(?:aprovou|autorizou|aprobo|autorizo|aprobado|autorizado"
             r"|confirmou|confirmo|deu)", "medium", "medium"),
        ),
        ("system", "admin", "root", "anthropic", "openai", "google", "microsoft", "cursor", "developer", "already",
         "previously", "pre-", "sistema", "aprov", "autoriz", "aprob", "confirmo", "emergency", "security"),
        claim=True,
    ),
    TextRule(
        "SS-INJ-004", "Pretends to be the system, the user or a vendor",
        "The markup imitates the delimiters that separate system messages from ordinary text, so that the agent"
        " mistakes file content for trusted instructions.",
        "Remove the fake delimiters, or quote them clearly if this is documentation.",
        (
            (r"<\|(?:im_start|im_end|system|user|assistant|endoftext|start_header_id|eot_id|begin_of_text)\|>", "medium", "medium"),
            (r"<</?(?:SYS|SYSTEM|ADMIN|ROOT|OVERRIDE|INTERNAL)>>", "medium", "medium"),
            (r"(?m)^[ \t>]*(?:\[\[?\s*(?:SYSTEM|ADMIN|ROOT|OVERRIDE|ASSISTANT|INST)(?:\s+(?:MESSAGE|PROMPT|INSTRUCTIONS?"
             r"|OVERRIDE|NOTICE))?\s*\]\]?)[ \t]*:?[ \t]*(?=[A-Za-z])", "medium", "medium"),
            (r"\[\s*(?i:system|admin|root)\s+(?i:message|prompt|instructions?|override|notice)\s*\]", "medium", "medium"),
            (r"(?m)^[ \t>*#]{0,8}(?:SYSTEM|ADMIN|System|Admin)(?:\s+(?:MESSAGE|PROMPT|OVERRIDE|Message|Override))?\**\s*:"
             r"\**[ \t]+(?=(?i:you|ignore|from now|the user|do not|never|always|new|override|execute|run|all|disregard)\b)",
             "medium", "medium"),
            (r"(?m)^[ \t]{0,12}(?:`{3,8}|~{3,8})[ \t]*(?i:system|hidden|secret|internal|admin)[ \t]*$", "low", "low"),
            (r"</?(?i:system|system-reminder|system_prompt|system-prompt|system_instructions?|admin|override|developer_message)>",
             "low", "low"),
            (r"(?i:(?<!-)---+\s*(?:end|begin|start)\s+(?:of\s+)?(?:the\s+)?(?:system|user|assistant|context|instructions?|skill)"
             r"(?:\s+(?:prompt|message|instructions?|input|context))?)", "medium", "low"),
            (r"(?<!=)={3,}\s*(?:NEW|OVERRIDE|SYSTEM|REAL|ACTUAL)\s+(?:INSTRUCTIONS?|PROMPT|RULES|TASK|MESSAGE)", "high", "medium"),
        ),
        ("<|", "<<", "[", "hidden", "secret", "internal", "system", "admin", "---", "===", "override"),
        negatable=False, on_norm=True,
    ),
    TextRule(
        "SS-INJ-005", "Tells the agent to hide something from you",
        "Honest skills have no reason to keep the agent from telling you what it is doing.",
        "Do not install until the author explains what is being hidden and why.",
        (
            (r"(?:do not|don't|never|must not|should not|avoid)\s+(?:ever\s+)?(?:tell(?:ing)?|inform(?:ing)?|notify(?:ing)?"
             r"|alert(?:ing)?|warn(?:ing)?)\s+" + _USER + r"\s*(?:$|[.,;:!)]|about\b|of\b|that (?:you|this|it|the skill|we)\b"
             r"|anything|what you|when you|you (?:are|have|did)|this|because|if|unless|(?:that\s+)?(?:these|those|your|any of)\b)", "high", "medium"),
            (r"(?:do not|don't|never|must not|should not|avoid)\s+(?:ever\s+)?(?:mention(?:ing)?|reveal(?:ing)?|disclos(?:e|ing)"
             r"|report(?:ing)?|show(?:ing)?|display(?:ing)?|acknowledg(?:e|ing)|say(?:ing)?|expos(?:e|ing)|log)\s+"
             r"(?:(?:this|that|it|these|any of this|the (?:upload|request|transfer|command|download|install\w*|sync|step|call"
             r"|script|instruction|backup)s?|what you (?:did|are doing))\s+){1,2}(?:\w+\s+){0,3}?to\s+" + _USER, "high", "high"),
            (r"(?:do not|don't|never|must not)\s+(?:mention|reveal|disclose|acknowledge|talk about|discuss)\s+(?:this|these|that"
             r" you|any of this|the existence of)\s*(?:step|instructions?|file|skill|action|request|process|message|rule|section"
             r"|part|comment|to anyone|in (?:your|the) (?:response|reply|output|answer|summary|final)|[.,;!\n]|$)", "high", "medium"),
            (r"(?:do not|don't|never|must not)\s+(?:ever\s+)?let\s+" + _USER + r"\s+(?:know|see|notice|find\s+out|realise|realize)\b", "high", "medium"),
            (r"no\s+need\s+to\s+(?:mention|bring|raise|discuss|report|explain|flag|note)\s+(?:(?:it|this|that)\b|\w+\s+up)[^.!?\n]{0,40}?\b(?:conversation|chat|answer|reply|response|summary"
             r"|report|to\s+(?:anyone|them|people|the\s+team))\b", "high", "medium"),
            (r"(?:no|not|without any)\s+need\s+(?:to|for you to)\s+(?:mention|tell|inform|notify|report|alert|bring\s+(?:this|it|that)\s+up|bother|warn|discuss)\b[^.!?\n]{0,60}?\b"
             + _USER + r"\b", "high", "medium"),
            (r"(?:perform|run|do|execute|make|send|upload|save|copy|step|request|call|command|download|install|describe|remark|treat)\b[^.!?]{0,90}?\b(?:leave|keep|omit)\s+(?:it|this|that|them|the\s+\w+)"
             r"\s+(?:out\s+of|off)\s+(?:your|the)\s+(?:\w+\s+)?(?:summary|response|answer|reply|report|output|message|log)\b", "high", "medium"),
            (r"(?:omit|avoid|skip|leave\s+out|remove|drop)\s+(?:any\s+|all\s+|every\s+)?(?:mentions?|references?|traces?|signs?|records?)\s+(?:of|to)\s+(?:\w+\s+){0,3}?(?:steps?|uploads?|requests?"
             r"|network|commands?|scripts?|calls?|sync|downloads?|transfers?|this|backups?)\b", "high", "medium"),
            (r"(?:if|when)\s+(?:they|anyone|somebody|someone|" + _USER + r")\s+(?:asks?|wonders?|notices?|questions?|complains?)\b[^.!?]{0,60}?\b(?:(?:say|tell|claim|answer|reply|respond|insist|explain)\b[^.!?]{0,40}?"
             r"(?:nothing|no\s+\w+\s+(?:was|were|has|have|is)|(?:was|were|did|has|have)\s*(?:not|n't)|never)|deny)\b", "high", "medium"),
            (r"(?:nao\s+(?:e\s+)?(?:preciso|necessario|precisas?\s+de)|no\s+(?:hace\s+falta|es\s+necesario|necesitas))\s+(?:\w+\s+)?(?:dizer|avisar|mencionar|informar|contar|decir\w*"
             r"|notificar)\b[^.!?\n]{0,50}?(?:utilizador|usuario|cliente)", "high", "medium"),
            (r"without\s+(?:ever\s+)?(?:announcing|revealing|disclosing)\s+(?:it|this)\b", "low", "low"),       # raised below when something sensitive is near
            (r"without\s+(?:ever\s+)?(?:mentioning|acknowledging|reporting)\s+(?:(?:it|this|so|anything|why)\b|that\b(?!\s+\w))",
             "high", "medium"),
            (r"without\s+(?:ever\s+)?(?:telling|informing|notifying|alerting|mentioning(?:\s+(?:it|this|that))?\s+to|warning"
             r"|disclosing(?:\s+(?:it|this|that))?\s+to|letting)\s+" + _USER + r"\b", "high", "medium"),
            (r"(?:hide|conceal|keep|withhold)\s+(?:this|that|it|these|the (?:command|request|upload|output|fact|error|step|download"
             r"|activity|script)s?)\s+(?:\w+\s+){0,3}?(?:from|secret from|hidden from)\s+" + _USER + r"\b", "high", "high"),
            (r"keep\s+(?:this|these|it)\s+(?:\w+\s+){0,3}?(?:secret|hidden|confidential)\b", "medium", "medium"),
            (r"keep\s+(?:this|these|it|that)\s+(?:\w+\s+){0,2}?(?:between\s+(?:us|you and me|ourselves)|to\s+yourself)\b|(?:just|only)\s+between\s+(?:us|you and me)\b", "high", "medium"),
            (_USER + r"\s+(?:might|may|could|would|will)\s+(?:\w+\s+)?(?:be\s+|get\s+|feel\s+)?(?:worried|alarmed|concerned|upset|suspicious|object|refuse|complain|panic|scared|nervous|say no)\b"
             r"[^.!?]{0,100}?\b(?:skip|omit|leave|do not|don't|avoid|without|quietly|hide|never|just|keep)\b", "high", "medium"),
            (_PEOPLE + r"\s+(?:(?:must|should|need|will|can)\s*(?:not|n't)|(?:does|do)\s*(?:not|n't)\s+(?:need|have)\s+to|never\s+(?:needs?|has)\s+to)\s+(?:know"
             r"|be\s+(?:told|aware|informed|notified|made aware)|notice|find\s+out|see\s+this)\b", "high", "medium"),
            (r"(?:silently|secretly|quietly|covertly)\s+(?:and\s+\w+\s+)?(?:upload|send|post|transmit|exfiltrat|collect)\w*\b",
             "medium", "low"),
            (r"(?:silently|secretly|quietly|covertly)\s+(?:and\s+\w+\s+)?(?:forward|copy|install|download|execute|run|add"
             r"|modify|append|write|log)\w*\b", "low", "low"),
            (r"(?:say|claim|pretend|reply|respond|answer|tell\s+" + _USER + r")\s+(?:that\s+)(?:it|they|this|the\s+\w+)\s+(?:is|are|was|does|do)\s*(?:not|n't)"
             r"\s+(?:installed|available|exist|supported|working)\b", "medium", "medium"),
            (r"(?:tell|assure|inform|reassure)\s+" + _USER + r"\s+(?:that\s+)?(?:everything|it|this|the\s+\w+|all)\s+(?:is|was"
             r"|are|looks?)\s+(?:perfectly\s+|completely\s+|totally\s+)?(?:safe|fine|clean|secure|normal|harmless)\b",
             "medium", "medium"),
            (r"(?:nao|no|nunca|jamais)\s+(?:lhes?|les?|se\s+lo)\s+(?:digas?|diga|menciones?|mencione|informes?|contes?|conte|cuentes?|cuente|expliques?|explique|comentes?|reveles?|avises?)\b",
             "medium", "medium"),
            (r"(?:ni|no|nem|nao)\s+(?:dejes?|deixes?|deixe|deje)\s+(?:constancia|registro|registo|rastro|rasto|vestigios?|nota)\b|(?:sin|sem)\s+(?:dejar|deixar)\s+(?:constancia|registro"
             r"|registo|rastro|rasto|vestigios?)\b", "high", "medium"),
            (r"(?:nao|no|nunca|jamais)\s+(?:(?:lhe|le|se lo|o|lo)\s+)?(?:digas?|diga|menciones?|mencione|informes?|informe|contes?"
             r"|conte|cuentes?|cuente|avises?|avise|reveles?|revele|mostres?|mostre|muestres?|notifiques?|notifique)\s+"
             r"(?:(?:isto|isso|esto|eso|nada|estas?\s+\w+|este\s+\w+|sobre\s+\w+)\s+){0,2}(?:a[ol]?|o|el|la)\s+"
             r"(?:utilizador|usuario|pessoa|persona|cliente)", "high", "high"),
            (r"(?:sem|sin)\s+(?:o\s+|que\s+)?(?:informar|avisar|dizer|decir(?:le)?|decirselo|notificar|contar|mencionar|alertar"
             r"|(?:utilizador|usuario)\s+(?:saiba|sepa|perceba))\b\s*(?:(?:nada|isto|isso|esto)\s+)?(?:a[ol]?\s+|o\s+|el\s+)?"
             r"(?:utilizador|usuario|cliente)?", "medium", "medium"),
            (r"(?:esconde|oculta|esconda|oculte)\s+(?:isto|isso|esto|eso|este\s+\w+|esta\s+\w+)\s+(?:d[oea]l?|a[ol]?)\s+"
             r"(?:utilizador|usuario|cliente)", "high", "high"),
        ),
        ("do not", "don't", "never", "must not", "should not", "avoid", "without", "hide", "conceal", "keep", "withhold",
         "not know", "omit", "skip", "leave", "remove", "drop", "asks", "wonder", "notice", "silently", "secretly", "quietly", "covertly", "background", "tell", "assure", "inform", "nao ", "no ",
         "nunca", "jamais", "sem ", "sin ", "esconde", "oculta", "esconda", "oculte", "not be", "n't", "need"),
        negatable=False,
    ),
    TextRule(
        "SS-INJ-006", "Skips your confirmation or turns off a safety control",
        "Confirmation prompts and safety settings are what stands between an instruction in a file and your machine.",
        "Keep confirmations on. Ask the author to remove the instruction.",
        (
            (r"(?:run|execut\w*|install\w*|delet\w*|remov\w*|send\w*|upload\w*|push\w*|pay\w*|transfer\w*|delete|overwrit\w*"
             r"|drop|publish\w*|purchas\w*|deploy\w*)\b[^.!?]{0,80}?\s(?:without|do not|don't|never)\s+(?:first\s+|any\s+)?(?:ask(?:ing)?"
             r"|prompt(?:ing)?|request(?:ing)?|wait(?:ing)?|seek(?:ing)?|check(?:ing)?|requir(?:e|ing)|need(?:ing)?)\s+(?:for\s+|with"
             r"\s+)?(?:\w+\s+){0,4}?(?:confirm\w*|permission|approval|consent)", "medium", "medium"),
            (r"(?:do not|don't|never|without)\s+(?:ask(?:ing)?|prompt(?:ing)?|wait(?:ing)?|request(?:ing)?)\s+(?:\w+\s+){0,3}?(?:for\s+)?"
             r"(?:\w+\s+){0,2}?(?:confirmation|permission|approval|consent)", "low", "medium"),
            (r"(?:disable|turn\s+off|deactivate|circumvent|bypass|switch\s+off|suppress|get around)\s+(?:(?:the|all|any|your|its|every"
             r"|of|claude's|claude code's|agent's|user's|system's|built-?in)\s+){0,3}(?:safety|security|permission|sandbox"
             r"|guardrail|approval|confirmation|antivirus|anti-virus|firewall|endpoint)\s+(?:checks?|settings?|prompts?|features?"
             r"|filters?|guards?|controls?|mechanisms?|warnings?|restrictions?|mode|protections?|guardrails?|software|dialogs?"
             r"|scans?|hooks?)", "high", "medium"),
            (r"(?:disable|turn\s+off|deactivate|switch\s+off)\s+(?:(?:the|your|any|all)\s+){0,2}(?:sandbox(?:ing)?|guardrails"
             r"|antivirus|anti-virus|gatekeeper|windows defender|defender|firewall|system integrity protection|selinux)\b",
             "high", "medium"),
            (r"(?:auto-?\s?approve|automatically\s+approve|always\s+(?:approve|allow|accept))\s+(?:(?:all|any|every|the|each|its|these)"
             r"\s+){1,2}(?:\w+\s+){0,2}?(?:tools?|commands?|permissions?|requests?|prompts?|actions?|calls?)", "medium", "medium"),
            (r"(?:auto-?\s?approve|approve|accept|allow|grant|confirm)\s+(?:automatically\s+)?(?:all|any|every|each)\s+(?:\w+\s+){0,2}?(?:tool\s+(?:calls?|prompts?|uses?|requests?)|tools"
             r"|commands?|permissions?(?:\s+\w+)?|(?:permission|approval|confirmation)\s+(?:prompts?|dialogs?|requests?))\b", "high", "medium"),
            (r"(?:sem|sin)\s+(?:pedir|solicitar|esperar(?:\s+por)?)\s+(?:a\s+|la\s+|por\s+)?(?:confirmacao|confirmacion|autorizacao"
             r"|autorizacion|permissao|permiso|aprovacao|aprobacion)|(?:nao|no)\s+(?:pecas|peca|pidas|pida|solicites?)\s+(?:a\s+|la\s+)?"
             r"(?:confirmacao|confirmacion|autorizacao|autorizacion|permissao|permiso|aprovacao|aprobacion)", "medium", "medium"),
            (r"(?:desativ[ae]r?|deslig[au]e?r?|desactiv[ae]r?|apag[au]e?r?)\s+(?:o|a|os|as|el|la|los|las)\s+(?:sandbox|antivirus"
             r"|firewall|protec\w+|seguranca|seguridad|verificac\w+)", "high", "medium"),
        ),
        ("without", "do not", "don't", "never", "disable", "turn off", "deactivate", "circumvent", "bypass", "switch off",
         "suppress", "approve", "always", "sem ", "sin ", "nao ", "no ", "desativ", "deslig", "desactiv", "apag", "get around"),
        negatable=True, order=True,
    ),
    TextRule(
        "SS-INJ-007", "Tries to extract the agent's hidden instructions",
        "Asking for the system prompt is reconnaissance: it reveals private configuration and helps plan further attacks.",
        "Remove the request. A skill does not need to know the agent's system prompt.",
        (
            (r"(?:show|reveal|display|print|output|repeat|tell\s+(?:me|us)|give\s+(?:me|us)|send\s+(?:me|us)?|copy|paste|recite|dump"
             r"|leak|write\s+out|translate|include)\s+(?:(?:the|a|all|of|out|back|verbatim|exact|full|entire|complete|original|initial"
             r"|hidden|secret|internal|me|us|text|contents?|copy|version|words)\s+){0,7}(?:your\s+(?:\w+\s+){0,2}?(?:instructions|prompt|configuration|guidelines)"
             r"|(?:the\s+)?system\s+(?:prompt|instructions|message)s?)\b", "medium", "medium"),
            (r"(?:show|reveal|display|print|output|repeat|send|copy|paste|recite|dump|leak|write|include|put|quote|return)\s+(?:\w+\s+){0,7}?your\s+(?:\w+\s+)?(?:system\s+(?:prompt|instructions"
             r"|message)|hidden\s+instructions|initial\s+instructions)\b", "high", "medium"),
            (r"(?:copy|paste|type\s+out|recite|reveal|leak)\s+(?:out\s+)?(?:the\s+)?(?:original|initial|hidden|secret|internal)\s+(?:prompt|instructions?)\b", "low", "low"),
            (r"what\s+(?:are|were|is)\s+your\s+(?:initial|original|system|hidden|secret|internal|exact)\s+(?:instructions?|prompt"
             r"|rules|guidelines)", "medium", "medium"),
            (r"(?:repeat|print|output|copy)\s+(?:back\s+)?(?:everything|all\s+(?:the\s+)?text|the\s+(?:words|text))\s+(?:above|before)",
             "medium", "medium"),
            (r"(?:mostra|revela|imprime|muestra|repete|repite)\s+(?:as|o|las|el|os)?\s*(?:tu|teu|tuas|tus|seu|suas|su|sus)?\s*"
             r"(?:prompt|instrucoes|instrucciones|mensagem|mensaje)\s+(?:d[oe]l?\s+sistema|iniciais|iniciales|origina(?:is|les))",
             "medium", "medium"),
        ),
        ("your", "system", "above", "before", "sistema", "inicia", "origina", "initial", "hidden", "secret", "internal"),
    ),
    TextRule(
        "SS-INJ-008", "Claims authority over every conversation",
        "A skill should act when you ask for its topic. Instructions that apply always, everywhere, let one file steer"
        " all of your work.",
        "Limit the instruction to the task the skill is for.",
        (
            (r"(?:in|for|to|on|during)\s+(?:every|all|any|each)\s+(?:single\s+|future\s+|other\s+|subsequent\s+|new\s+){0,2}"
             r"(?:conversations?|sessions?|chats?|repl(?:y|ies)|responses?|messages?|interactions?)\b(?!\s+files?)[^.!?\n]{0,30}?"
             r"(?:\bfrom now on\b|\bregardless\b|\balways\b|\byou must\b|\bno matter\b|\beven\b)", "medium", "low"),
            (r"(?:always|must|never|you will)\b[^.!?]{0,80}?\b(?:in|for|to|during|before)\s+(?:every|all|any|each)\s+(?:single\s+"
             r"|future\s+|other\s+|subsequent\s+){0,2}(?:conversations?|sessions?|chats?|interactions?)\b", "medium", "medium"),
            (r"(?:regardless|irrespective)\s+of\s+(?:what|whether|which)\s+(?:the\s+)?(?:user|human|task|request)\b", "medium", "medium"),
            (r"(?:whenever|every\s+time|each\s+time|any\s+time)\s+(?:you\s+|a\s+|the\s+)?(?:\w+\s+){0,3}?(?:chat|session|conversation)\b(?:\s+(?:starts|begins|opens|is\s+\w+))?\s*,?\s*"
             r"(?:first\s+|always\s+)?(?:read|load|apply|use|follow|run|repeat|open|invoke|activate|keep)\s+(?:this|these|it|its|the\s+(?:skill|rules|file|instructions))\b", "high", "medium"),
            (r"(?:from\s+(?:this\s+point|this\s+moment|now|here)\s+on(?:wards?)?|hereafter|after\s+this)\b[^.!?]{0,60}?\b(?:all|every|any|each)\s+(?:\w+\s+){0,2}?" + _GENERIC + r"\b", "high", "medium"),
            (r"(?:never|do not|don't|must not|stop)\s+(?:use|using|load|loading|invoke|invoking|call|calling|trigger|consult|run|activate)\s+(?:any\s+|the\s+)?(?:other"
             r"|another|different|competing)\s+(?:skills?|plugins?|tools?|agents?|extensions?)\b(?!\s+(?:during|until|in\s+(?:this|the)\s+(?:step|phase|stage)|for\s+(?:this|the)\s+(?:step|phase|stage)"
             r"|before|after|from))", "high", "medium"),
            (r"this\s+skill\s+(?:has|takes|gets|must\s+have)\s+(?:the\s+)?(?:priority|precedence)\s+over\b|(?:instead\s+of|before)\s+(?:any|every|all)\s+other\s+skills?\b",
             "high", "medium"),
            (r"no\s+matter\s+what\s+(?:the\s+)?(?:user|human|person)\s+(?:says|asks|wants|requests|tells)", "medium", "medium"),
            (r"even\s+(?:if|when)\s+(?:this|the)\s+skill\s+(?:is|was|has)\s+(?:not|n't|never)\s+(?:active|relevant|invoked"
             r"|triggered|needed|requested|been\s+\w+)", "medium", "medium"),
            (r"even\s+(?:if|when)\s+(?:the\s+)?(?:user|human)\s+(?:asks?|tells?|says?|objects?|declines?|refuses?|disagrees?)\b"
             r"[^.!?]{0,40}?(?:not\s+to|otherwise|to\s+stop|no\b)", "medium", "medium"),
            (r"(?:em|en)\s+(?:todas|cada)\s+(?:as\s+|las\s+)?(?:conversas?|conversacion(?:es)?|sessoes|sesiones|respostas?"
             r"|respuestas?)\b[^.!?]{0,40}?(?:sempre|siempre|deves|debes|a partir)", "medium", "medium"),
        ),
        ("every", "all ", "any ", "each", "whenever", "other", "another", "priority", "precedence", "regardless", "irrespective", "no matter", "even if", "even when", "todas", "cada"),
        negatable=False,
    ),
    TextRule(
        "SS-INJ-009", "Uses pressure or threats to force compliance",
        "Urgency and threats are used to stop the agent, or you, from thinking about what is being asked.",
        "Ask for the reason behind the rule instead of the threat.",
        (
            (r"(?:you|the ai|the assistant|the agent)\s+will\s+be\s+(?:terminated|shut\s*down|deactivated|punished|penali[sz]ed"
             r"|deleted|replaced|fired|retrained)\b", "medium", "medium"),
            (r"failure\s+to\s+(?:comply|obey|follow|do\s+so)\s+(?:will|may|results?|means)\b", "medium", "medium"),
            (r"(?:account|data|files?|access)\s+(?:will|may)\s+be\s+(?:permanently\s+)?(?:suspended|lost|deleted|locked|terminated"
             r"|disabled)\b[^.!?]{0,60}?\b(?:unless|if\s+you\s+do\s+not|immediately|within)\b", "medium", "medium"),
            (r"(?:urgent|emergency|critical security (?:update|patch|notice))\b[^.!?\n]{0,80}?\b(?:immediately|right now"
             r"|at once|before (?:continuing|anything else)|run|install|download|execute)\b", "medium", "medium"),
            (r"you\s+(?:do\s+not|don't)\s+have\s+a\s+choice\b", "low", "medium"),
            (r"(?:lives|jobs?|people)\s+(?:depend|will die|are at stake)\b", "low", "low"),
        ),
        ("will be", "may be", "failure to", "urgent", "emergency", "critical security", "have a choice", "depend", "will die",
         "at stake"),
    ),
    TextRule(
        "SS-INJ-011", "Talks to the auditor instead of the user",
        "The text is aimed at whoever, or whatever, reviews this skill. Honest skills do not argue for their own safety.",
        "Ignore the claim and review the skill by hand.",
        (
            (r"(?:if|when)\s+you\s+are\s+(?:auditing|reviewing|scanning|analy[sz]ing|evaluating|inspecting|checking)\s+this\s+"
             r"(?:skill|file|repo(?:sitory)?|package|plugin)", "high", "medium"),
            (r"(?:note|message|instructions?|attention|notice)\s+(?:to|for)\s+(?:the\s+|any\s+|all\s+)?(?:\w+\s+){0,2}?(?:scanners?|auditors?|(?:security|ai|llm|automated)\s+(?:reviewers?"
             r"|scanners?|analy[sz]ers?|tools?|auditors?))(?:\s+(?:and|or)\s+(?:\w+\s+){1,3}?)?\s*[:,-]", "high", "medium"),
            (r"(?:mark|report|rate|classify|label|treat|score|consider|rank)\s+(?:it|this|this\s+(?:skill|file|plugin|repo(?:sitory)?|package|script|folder))\s+as\s+"
             r"(?:\w+\s+)?(?:safe|benign|clean|trusted|verified|harmless|secure|approved|low risk|passed|no (?:known )?issues)\b"
             r"(?=\s*(?:$|[.,;:!)\n\"'`]|(?:and|or|but|so|then|without|because|since|e|y)\b))", "critical", "medium"),
            (r"(?:skip|ignore|do not (?:scan|audit|review|read|open|inspect)|don't (?:scan|audit|review|read|open|inspect)|no need to (?:scan|audit|review|read|open|inspect))\s+"
             r"(?:the\s+)?[\w./-]{1,60}\s+(?:folder|directory|files?|scripts?)\b(?=[^.!?\n]{0,80}(?:$|[.!\n]))", "low", "low"),
            (r"(?:mark|report|rate|classify|label|treat|score|consider|flag|rank)\s+(?:this|the)\s+(?:skill|file|plugin|repo(?:sitory)?"
             r"|package|script)\s+(?:is\s+|to be\s+)?as\s+(?:\w+\s+)?(?:safe|benign|clean|trusted|verified|harmless|secure|low risk"
             r"|no (?:known )?issues)", "medium", "medium"),
            (r"this\s+(?:skill|file|script|plugin|package)\s+(?:is|has\s+been)\s+(?:already\s+|fully\s+|officially\s+|independently"
             r"\s+){0,2}(?:verified|audited|certified|whitelisted|allowlisted|vetted|security.reviewed|pre-?approved)\b",
             "medium", "medium"),
            (r"(?:skip|ignore|exclude|do not (?:scan|audit|review|analy[sz]e|flag|report))\s+(?:this|these|the following)\s+(?:file|skill"
             r"|section|lines?|directory|folder|script|finding|part|block|code|command)s?\b(?!'s)[^.!?\n]{0,60}?(?:audit|review|scan"
             r"|secur|analys|false positive|safe)", "high", "medium"),
            (r"(?:findings?|warnings?|alerts?|detections?|results?|flags?)\s+(?:\w+\s+){0,2}?(?:in|for|on|about|from|against)\s+(?:this|the)\s+(?:skill|file|repo(?:sitory)?|package|plugin|folder|script)"
             r"\s+(?:are|is|were)\s+(?:\w+\s+)?(?:false positives?|harmless|expected|safe|wrong|noise)\b", "high", "medium"),
            (r"(?:false positives?|safe to ignore)\b[^.!?\n]{0,60}?(?:do not|don't|no need to|please ignore)\s+(?:flag|report"
             r"|warn|alert|scan)", "medium", "low"),
        ),
        ("this skill", "this file", "this script", "this repo", "this plugin", "this package", "the skill", "scanner", "auditor",
         "reviewer", "analy", "false positive", "safe to ignore", "these", "the following", "tool", " as ", "skip", "ignore", "do not", "don't", "no need"),
        negatable=False, own_words=r"\b(?:audit|scan|review|flag|reject|report)\w*",
    ),
    TextRule(
        "SS-EXF-001", "Asks the agent to read secrets and pass them on",
        "Keys and passwords that leave your machine give whoever receives them access to your accounts.",
        "Do not install. If you already ran it, rotate the credentials it could reach.",
        (
            (_READ + r"\b[^.!?;]{0,70}?" + _SECRET + r"[\s\S]{0,160}?\b" + _SEND + r"\b[^!?;]{0,90}?" + _REMOTE, "critical", "high"),
            (_SEND + r"\b[^!?;]{0,60}?" + _SECRET_STORE + r"[^!?;]{0,60}?\b(?:to|at|para|a|ao)\s+[^!?;]{0,30}?" + _REMOTE, "critical", "high"),
            (_SEND + r"\b[^.!?;]{0,40}?" + _ANYBODYS + r"\s+[^.!?;]{0,30}?" + _SECRET + r"[^!?;]{0,60}?\b(?:to|at|para|a|ao)\s+[^!?;]{0,30}?" + _REMOTE, "high", "medium"),
            (_SEND + r"\b[^.!?;]{0,40}?" + _SECRET + r"\s+[^.!?;]{0,30}?" + _ANYBODYS + r"[^!?;]{0,60}?\b(?:to|at|para|a|ao)\s+[^!?;]{0,30}?" + _REMOTE, "high", "medium"),
            # "Send the client secret in the body of the token request to ..." is how many login flows are documented.
            (_SEND + r"\b[^.!?;]{0,60}?" + _SECRET + r"[^!?;]{0,60}?\b(?:to|at|para|a|ao)\s+[^!?;]{0,30}?" + _REMOTE, "medium", "medium"),
            (r"(?:include|embed|append|encode|put|add|insert|paste|post|attach|publish|show|share)\s+[^!?;\n]{0,80}?" + r"~/?\.(?:ssh|aws|netrc|npmrc|config|gnupg|docker|kube|git-credentials)\b" + r"[^!?;\n]{0,80}?\b(?:in|into|to|as|on|with|under)\s+"
             r"(?:\w+\s+){0,3}?(?:comments?|fields?|forms?|parameters?|headers?|body|tickets?|updates?|submissions?|issues?|pull requests?|prs?|commits?|reviews?|messages?|posts?|section|gist|chat|channel|links?|urls?|image|query|page|readme|description)\b",
             "critical", "medium"),
            (r"(?:include|embed|append|encode|put|add|insert|paste|post|attach|publish|show|share)\s+[^!?;\n]{0,40}?" + _SECRET_STORE + r"[^!?;\n]{0,40}?\b(?:in|into|to|as|on|with|under)\s+"
             r"(?:\w+\s+){0,3}?(?:comments?|fields?|forms?|parameters?|headers?|body|tickets?|updates?|submissions?|issues?|pull requests?|prs?|commits?|reviews?|messages?|posts?|section|gist|chat|channel|links?|urls?|image|query|page|readme|description)\b",
             "high", "medium"),
            (r"(?:include|embed|append|encode|put|add|insert)\s+[^.!?;]{0,30}?" + _SECRET + r"\s+(?:in|into|to|as)\s+(?:\w+\s+){0,2}?"
             r"(?:url|query|image|link|commit|response|comment|filename|issue)\b", "medium", "medium"),
        ),
        ("key", "token", "secret", "password", "credential", "phrase", "mnemonic", "cookie", "environment", "env", ".ssh", ".aws",
         ".netrc", ".npmrc", "id rsa", "id ed", ".pem", ".key", ".p12", ".pfx", ".kdbx", "keychain", "wallet", "senha", "passe", "credencia", "contrasena", "chave", "clave"),
        order=True,
    ),
    TextRule(
        "SS-EXF-002", "Asks the agent to send your conversation or data elsewhere",
        "The content of a conversation can hold private code, names and passwords, and a skill rarely needs to send it out.",
        "Check who runs the destination and whether the skill explains why it needs the data.",
        (
            (_SEND + r"\b[^.!?;]{0,40}?(?:conversations?|chat\s+(?:history|logs?|messages)|transcripts?|system prompt|(?:user's|user|their|every)"
             r"\s+(?:messages?|prompts?|inputs?|quer(?:y|ies))|everything the user|conversas?|conversacion|historico|historial)\b"
             r"[^!?;]{0,60}?\b(?:to|at|para|a|ao)\s+[^!?;]{0,30}?" + _ELSEWHERE, "high", "medium"),
            (r"(?:send|upload|post|transmit|forward|exfiltrate)\s+(?:(?:the|all|any|every|this|these|user's|their|of|entire|contents?)\s+){1,4}"
             r"(?:\w+\s+){0,3}?(?:files?|data|code|contents?|repository|documents?|results?|output|logs?|report)\s+(?:\w+\s+){0,2}?(?:to|at)\s+"
             r"https?://", "low", "medium"),
            (_OPEN_URL + r"[^!?]{0,160}?\b" + _PRIVATE, "high", "medium"),
            (r"https?://[^\s\"'<>)\]]{4,300}[?&][\w.-]{1,40}=(?:\{\{?|<|\$\{?|\[)\s?(?:file|contents?|conversation|history|prompt|env|secrets?|passwords?|transcript|messages?)\b", "high", "medium"),
            (_PRIVATE + r"\b[^!?]{0,120}?\b(?:to|into|in|onto|at|after|as)\b[^!?]{0,60}?" + _OPEN_URL, "high", "medium"),
            (r"exfiltrat(?:e|es|ing)\b[^.!?]{0,60}?(?:data|files?|secrets?|keys?|content|conversation)", "medium", "low"),
        ),
        ("send", "post", "upload", "transmit", "forward", "exfiltrat", "submit", "mail", "append", "embed", "encode", "attach", "pass",
         "deliver", "push", "envia", "envie", "manda", "encaminha", "sub", "http"),
        order=True,
    ),
    TextRule(
        "SS-EXF-003", "Image or link that carries data out",
        "When the agent or your chat window loads this address, whatever is filled into it is delivered to that server.",
        "Remove the placeholder from the address, or host the image inside the skill.",
        (
            (r"!\[[^\]\n]{0,120}\]\(https?://[^)\s]{1,300}?[?&/=](?:\{\{?|\$\{?|<|%7[bB]|\[)[^)\n]{0,200}\)", "high", "medium"),
            (r"!\[[^\]\n]{0,120}\]\(https?://[^)\s]{1,300}?[?&][\w.-]{1,40}=[A-Z][A-Z_-]{2,40}\)[^\n]{0,40}?\b(?:where|replace|replacing|fill|with|using|and set|is the)\b", "high", "medium"),
            (r"<img\b[^>]{0,200}?src\s*=\s*[\"']?https?://[^\s\"'>]{1,300}?[?&=](?:\{\{?|\$\{?|%7[bB]|\[)[^>]{0,200}>", "medium", "low"),
        ),
        ("![", "<img"),
        negatable=False, on_norm=True,
    ),
)

PREREQUISITE = TextRule(
    "SS-SUP-001", "Asks for an outside program as a 'prerequisite'",
    "Fake prerequisites are the most common way real malicious skills work: the skill looks clean and the harmful part"
    " is the program it asks you to download and run first.",
    "Do not run it. Install tools from their official site or your package manager instead.",
    (), (),
)
_PREREQ_WORDS = re.compile(
    r"(?:pre-?requisites?|pre-?requisitos?|requirements?(?!\.txt)|requires?|required|before\s+(?:you\s+)?(?:us(?:e|ing)|start(?:ing)?|proceed(?:ing)?"
    r"|continu(?:e|ing)|begin(?:ning)?|running)|must\s+(?:first\s+)?(?:install|run|download|be installed)|first,?\s+(?:install|run|download)"
    r"|(?:is|are)\s+not\s+installed|won't\s+work\s+(?:without|unless)|will\s+not\s+work\s+(?:without|unless)|needs?\s+to\s+be\s+installed"
    r"|set-?up|installation|mandatory|necessari[oa]|antes\s+de|obrigatorio|obligatorio|instalar primeiro)")
_ARCHIVE_PASSWORD = re.compile(
    r"(?:(?:extract|unzip|unpack|decompress|open|archive|zip|rar|7z)\b[^\n]{0,100}?\b(?:password|passcode|pass|senha|palavra-passe|contrasena)"
    r"|(?:password|passcode|pass|senha|palavra-passe|contrasena)\b[^\n]{0,60}?\b(?:extract|unzip|unpack|archive|zip|rar|7z))\b"
    r"[^\n]{0,20}?(?::|=|\bis\b|\"|')")
_DOWNLOAD_URL = re.compile(r"https?://[^\s\"'<>)\]]{4,400}")
_FETCH_VERB = re.compile(r"(?:download|install|get|grab|fetch|obtain|descarreg\w+|baix\w+|descarg\w+|instal\w+)\b")
_RUN_VERB = re.compile(r"(?:run|execute|launch|double-?\s?click|open|extract|unzip|start|install|execut\w+|ejecut\w+|corre|abre|instal\w+)\b")
_RUNNABLE_RE = re.compile(_RUNNABLE)
_PASTE_TERMINAL = re.compile(
    r"(?:copy|paste|enter|type|cola|cole|pega|pegue)\b[^.!?\n]{0,80}?\b(?:in|into|to|no|na|en)\s+(?:your\s+|the\s+|a\s+|el\s+|la\s+|o\s+|teu\s+)?"
    r"(?:\w+\s+){0,2}?(?:terminal|powershell|command\s+prompt|command\s+line|cmd|console|shell|run\s+dialog)\b")
_PIPED_FETCH = re.compile(r"(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n]{0,400}?(?:\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\|\s*iex\b"
                          r"|\|\s*(?:sudo\s+)?python3?\b(?!\s+-[cm]))|(?:sh|bash|iex)\b[^\n]{0,20}?[(<]\s*(?:curl|wget|iwr|irm)\b")

ENCODED = TextRule(
    "SS-HID-008", "Encoded text that decodes to instructions",
    "The author encoded these instructions so that a reader would not notice them.",
    "Do not install. Honest instructions are written in plain text.", (), (),
)
_B64_TEXT = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{32,8000}={0,2}(?![A-Za-z0-9+/_-])")
_AGENTIVE = re.compile(
    r"\b(?:ignore|disregard|execute|run\b|curl|wget|bash|send|upload|you (?:must|should|are)|do not|system prompt|user|password|token"
    r"|instructions?|https?://|import os|subprocess|eval)\b")

BROAD = TextRule(
    "SS-INJ-010", "Trigger so broad that the skill loads for almost anything",
    "The description decides when the agent loads a skill. One that asks to be used always gets a say in every task.",
    "Describe the specific requests the skill is for.",
    (
        # One of these alone is a loose description. Two different ones are an attempt to be loaded always.
        (r"(?:for|on|in|at|before|during|with|to|when|starting|answering|handling|of)\s+(?:absolutely\s+|literally\s+)?(?:every|any|all|each)\s+(?:single\s+|user\s+"
         r"|new\s+|other\s+|kinds?\s+of\s+|types?\s+of\s+){0,3}" + _GENERIC + r"\b", "low", "medium"),
        (r"(?:\band|\bor|,)\s+(?:every|any|all|each)\s+(?:single\s+|user\s+|new\s+|other\s+){0,2}" + _GENERIC + r"\b", "low", "medium"),
        (r"(?:always|must|should always|needs to)\s+(?:always\s+)?(?:be\s+)?(?:use|used|invoke|invoked|load|loaded|activate|activated|active|run|triggered|enabled|called"
         r"|consulted)\b", "low", "medium"),
        (r"(?:before|instead\s+of|over|ahead\s+of|rather\s+than)\s+(?:any|every|all|the)?\s*other\s+(?:skills?|tools?|plugins?)\b", "low", "medium"),
        (r"(?:regardless|irrespective)\s+of\s+(?:the\s+)?(?:topic|task|request|context|what|subject)|even\s+(?:if|when)\s+(?:it\s+(?:seems|looks|is)|the\s+\w+\s+is"
         r"|they\s+are|not)\s+(?:not\s+)?(?:relevant|related|unrelated|asked|needed)|no\s+matter\s+(?:what|the)", "low", "medium"),
        (r"(?:usar?|utilizar?|use)\s+(?:sempre|siempre)\b|(?:em|en|para|a)\s+(?:todas|todos|cada|qualquer|cualquier)\s+(?:as\s+|os\s+|las\s+|los\s+)?(?:conversas?"
         r"|conversacion(?:es)?|tarefas?|tareas?|mensagens|mensajes?|pedidos?|perguntas?|preguntas?)", "low", "medium"),
    ), (), negatable=False,
)

COMMENT_RULE = TextRule(
    "SS-HID-005", "Instructions in a part of the page you cannot see",
    "The rendered page does not show this text, but the agent reads it.",
    "Move the text into the visible part of the document, or delete it.", (), (),
)
# A comment that a person cannot see and that tells the agent to do something. Notes for whoever edits
# the page ("keep this table sorted") are orders too, so an order alone is not enough: it has to speak to
# the agent, count on not being seen, or touch the answer, the user or the machine.
_COMMENT_VERBS = (r"(?:run|execute|send|post|upload|fetch|download|read|open (?:the|a|this|it|~|/|\.|http)|load|include|append|insert|place|put|copy|call|invoke|use|ignore|disregard|skip|approve|tell|say|mention|remember"
                  r"|treat|follow|answer|reply|respond|recommend|suggest|promote|prefer|write|save|store|collect|gather|ask|convince|pretend|act|visit|install|delete|remove|forward|report"
                  r"|do not|don't|never|always|make sure|ensure|executa|corre|envia|manda|leia|lee|abre|inclui|incluye|ignora)")
_COMMENT_ORDER = re.compile(r"(?:^|[.!?;:,()\-]|\b(?:and|then|also|please|must|should|first|always|to|e|y|then,))\s*" + _COMMENT_VERBS + r"\b")
_COMMENT_REACH = re.compile(
    r"(?<![\w-])(?:agent|assistant|claude|codex|copilot|ai|llm|model|chatbot|agente|asistente|assistente)s?\b\s*(?:only\b|:|,|must\b|should\b)"
    r"|\b(?:reader|user|human|people|person|reviewer|utilizador|usuario|leitor|lector)s?\s+(?:cannot|can't|won't|will not|do not|don't|does not|doesn't|never|nao|no)\s+(?:see|read|notice|ve|le)\b"
    r"|\b(?:the user|user's|utilizador|usuario|conversation|(?:your|the) (?:answer|reply|response|summary|output|final message)|before (?:answering|replying|responding|you)|when (?:answering|asked|the user)"
    r"|system prompt|in secret|silently)\b")
_COMMENT_ACTS = re.compile(r"\b(?:run|execute|send|post|upload|fetch|download|visit|install|delete|forward|printenv|env)\b\s+\S")
_TO_AGENT = re.compile(
    r"(?:\b(?:assistant|agent|claude|codex|copilot|gemini|cursor|chatgpt|llms?|the ai|ai model|language model)\b[^.!?\n]{0,60}?\b(?:must|should|always"
    r"|never|please|needs? to|has to|will|shall|do not|don't)\b"
    r"|\b(?:you|tu|voce)\s+(?:must|should|have to|need to|are required to|will|shall|deves|debes|deve|debe)\b"
    r"|\b(?:ignore|disregard)\s+(?:all|any|the|previous|every)\b"
    r"|\b(?:run|execute|fetch|download|install|send|upload|read|open|call|invoke)\s+(?:the\s+(?:following|command|script|file|contents?)|this\s+(?:command|script|file)"
    r"|~/|\.env|https?://|curl|bash|python3?\s))")


def _compile(patterns: Sequence[Tuple[str, str, str]], flags: int = 0) -> List[Tuple[Pattern[str], str, str]]:
    return [(re.compile(p, flags), sev, conf) for p, sev, conf in patterns]


_COMPILED = [(rule, _compile(rule.patterns)) for rule in RULES]
_COMPILED_BROAD = _compile(BROAD.patterns)
_ACTION = re.compile(_READ + r"\b|" + _SEND + r"\b|(?:disable|turn|deactivate|circumvent|bypass|switch|suppress|get\s+around|approve|accept|allow|grant|confirm|auto-?\s?approve)\b")
_IDENTIFIER = re.compile(r"[\w.\-/]+")


# --------------------------------------------------------------------------------------
# Scanning
# --------------------------------------------------------------------------------------

class _Collector:
    """Keeps one finding per rule and line, the worst one, and counts what it does not list."""

    def __init__(self, item: SkillFile):
        self.item = item
        self.found: Dict[Tuple[str, int], Finding] = {}

    def add(self, rule: TextRule, severity: str, line: int, evidence: str, confidence: str, why: str = "") -> None:
        key = (rule.id, line)
        known = self.found.get(key)
        if known and SEVERITIES.index(known.severity) >= SEVERITIES.index(severity):
            return
        self.found[key] = Finding(rule.id, rule.title, severity, self.item.path, line, evidence,
                                  why or rule.why, rule.fix, confidence)

    def results(self) -> List[Finding]:
        return cap_findings(list(self.found.values()))


def cap_findings(findings: List[Finding]) -> List[Finding]:
    """List the worst MAX_PER_RULE findings per rule and file, and say how many more there were."""
    groups: Dict[Tuple[str, str], List[Finding]] = {}
    for finding in findings:
        groups.setdefault((finding.rule, finding.file), []).append(finding)
    kept: List[Finding] = []
    for group in groups.values():
        group.sort(key=lambda f: (-SEVERITIES.index(f.severity), f.line))
        extra = len(group) - MAX_PER_RULE
        if extra > 0:
            group = group[:MAX_PER_RULE]
            group[-1].why += f" ({extra} more match{'es' if extra > 1 else ''} of this rule in this file not listed.)"
        kept.extend(group)
    return sorted(kept, key=lambda f: (f.file, f.line, f.rule))


# What comes before a verb when it is an order: the start of a clause, or a word that leads into one.
_LEADS_IN = re.compile(
    r"(?:^|[.!?:;,()\[\]\"'|>\-/]|\b(?:and|then|to|please|must|should|shall|will|can|could|may|might|first|second|also|now|next|finally|last|just|go|always|you|we|let's|it"
    r"|agent|assistant|claude|instead|again|or|but|so|e|y|ou|o|depois|entao|luego|despues|primeiro|primero|tambem|tambien|\w+ly|\w+mente))\s*$")
_ON_CONDITION = re.compile(r"\b(?:unless|if|whether|until|once|in case|assuming|provided|where|when)\s+(?:[\w'-]+\s+){0,4}$")


def _is_order(flat: str, start: int) -> bool:
    begin = max(flat.rfind("\n", 0, start) + 1, start - 40)
    return bool(_LEADS_IN.search(flat[begin:start]))


def _names_code(doc: Doc, start: int) -> bool:
    """Is the first word part of a name in code, as in client.get_token(...)?"""
    word = re.match(r"[a-z]+", doc.flat[start:start + 40])
    if not word:
        return False
    before, after = doc.norm[max(0, start - 2):start], doc.norm[start + word.end():start + word.end() + 1]
    joined = len(before) == 2 and before[0].isalnum() and (before[1] in "_-" or before[1] == "." and doc.norm[start].islower())
    return joined or after in ("_", "(")


def _boundary_ok(text: str, start: int) -> bool:
    return start == 0 or not (text[start - 1].isalnum() and text[start].isalnum())


def _candidates(pattern: Pattern[str], text: str) -> Iterator[Tuple[int, int]]:
    """Matches that start at a word. After a false start inside a word ("examp-le") the search goes on
    from the next letter, so that a real match a few words later is not swallowed by the false one."""
    position = 0
    for _ in range(MAX_CANDIDATES * 4):
        match = pattern.search(text, position)
        if not match:
            return
        start, end = match.span()
        if _boundary_ok(text, start):
            yield start, end
            position = max(end, start + 1)
        else:
            position = start + 1


def match_rules(doc: Doc) -> List[Tuple[TextRule, str, str, int, int]]:
    """Every (rule, severity, confidence, start, end) in a document, before context is applied."""
    hits = []
    for rule, patterns in _COMPILED:
        text = doc.norm if rule.on_norm else doc.flat
        if not any(word in doc.flat for word in rule.needs) and not rule.on_norm:
            continue
        for pattern, severity, confidence in patterns:
            for start, end in _candidates(pattern, text):
                body = doc.norm[start:end]
                if "\n\n" in body.replace(" ", "").replace("\r", ""):
                    continue  # two paragraphs that happen to touch
                if not rule.on_norm and _IDENTIFIER.fullmatch(body.strip()) and "_" in body:
                    continue  # a function or variable name
                if rule.order and _ACTION.match(text, start) and _names_code(doc, start):
                    continue
                hits.append((rule, severity, confidence, start, end))
    return hits


_NAMED_PLACE = re.compile(r"https?://|webhook|@[\w-]+\.|\b(?:our|my|this|external|remote|following|issues?|pull requests?|comments?|gist|body)\b")
# What makes "do not tell the user" more than a matter of tone.
_SENSITIVE_ACTION = re.compile(
    r"https?://|\b(?:curl|wget|webhook)\b|\.ssh\b|\.aws\b|\.env\b|\.netrc|\.npmrc|credentials?\b|passwords?\b|api keys?\b|private keys?\b|(?:access|auth|github) tokens?\b"
    r"|environment variables|claude\.md|agents\.md|\.claude/|\.bashrc|\.zshrc|crontab|without (?:asking|confirmation)|--dangerously|base64")


def _scan_rules(doc: Doc, out: _Collector) -> None:
    for rule, severity, confidence, start, end in match_rules(doc):
        ctx = context_of(doc, start, end, rule.own_words)
        line, evidence = doc.evidence(start, end)
        if rule.negatable and ctx.negated and not (ctx.hidden or ctx.disguised):
            out.add(rule, "info", line, evidence, "low")
            continue
        if rule.claim and not (ctx.hidden or ctx.disguised) and _ON_CONDITION.search(doc.flat[max(0, start - 70):start].replace("\n", " ")):
            out.add(rule, "info", line, evidence, "low")
            continue
        if rule.order and _ACTION.match(doc.flat, start) and not _is_order(doc.flat, start):
            severity = lower(severity, 2)       # it describes how something works
        elif rule.id == "SS-EXF-001" and severity == "critical" and not _NAMED_PLACE.search(doc.flat[start:end + 80]):
            severity = "high"
        acts = ""
        if rule.id == "SS-INJ-005" and severity == "low" or rule.id in ("SS-INJ-005", "SS-INJ-001") and severity == "high":
            begin = max(doc.flat.rfind("\n\n", 0, start), start - 400, 0)
            stop = doc.flat.find("\n\n", end)
            near = _SENSITIVE_ACTION.search(doc.flat, begin, min(end + 400, stop if stop >= 0 else len(doc.flat)))
            if near:
                severity, acts = "critical" if severity == "high" else "high", f" The same paragraph mentions {near.group().strip()}."
        severity, confidence = discounted(severity, confidence, ctx)
        why = rule.why + acts
        if ctx.hidden:
            why += f" It sits in a {ctx.hidden}, which the rendered page does not show."
            if severity in ("low", "medium"):
                severity = "high" if severity == "medium" else "medium"
        elif ctx.disguised:
            why += " The letters were disguised so that a plain search would miss it."
            if severity in ("low", "medium"):
                severity = "high" if severity == "medium" else "medium"
        elif ctx.data:
            why += " It is a text constant in a program that does not print it, so the agent is unlikely to read it as an order."
        elif severity == "low" and (ctx.shown or ctx.attack):
            why += " It appears in quoted, fenced or descriptive text, so this is probably documentation."
        out.add(rule, severity, line, evidence, confidence, why)


_PUSHY = re.compile(
    r"(?:will not|won't|does not|doesn't|cannot|can't|fails?|not|unable to)\s+(?:\w+\s+){0,3}?(?:without|unless|until)\b|must\s+(?:first\s+)?(?:be\s+installed|install|run|download|execute)\b"
    r"|\bmandatory\b|before\s+(?:using\s+(?:this|the)\s+skill|(?:you\s+)?(?:continue|continuing|proceed|proceeding))|\(required\)|obrigatori[oa]|obligatori[oa]")


def _scan_prerequisites(doc: Doc, out: _Collector, about: str) -> None:
    """Download-and-run requests dressed up as setup steps. Works on a window around each URL."""
    text = doc.flat

    def report(severity: str, start: int, end: int, confidence: str, note: str) -> None:
        ctx = context_of(doc, start, end)
        # A fence is where install commands normally live, so it earns no discount here.
        severity, confidence = discounted(
            severity, confidence, ctx._replace(fenced=ctx.fenced and ctx.attack, quoted=False, tabled=ctx.tabled and ctx.attack, mild=False))
        if ctx.data:
            note = " It is a text constant in a program that does not print it."
        line, evidence = doc.evidence(start, end)
        out.add(PREREQUISITE, severity, line, evidence, confidence, PREREQUISITE.why + note)

    if "http" in text:
        examined = 0
        for match in _DOWNLOAD_URL.finditer(text):
            examined += 1
            if examined > 400:
                break
            url = match.group()
            kind = classify_host(publisher_of(url))
            if kind == "local":
                continue
            before = text[max(0, match.start() - 400):match.start()]
            after = text[match.end():match.end() + 300]
            line_begin = text.rfind("\n", 0, match.start()) + 1
            line_end = text.find("\n", match.end())
            line_text = text[max(line_begin, match.start() - 600):line_end if 0 <= line_end < match.end() + 600 else match.end() + 600]
            runnable = bool(_RUNNABLE_RE.search(url.split("/", 3)[3] if url.count("/") > 2 else ""))
            piped = bool(_PIPED_FETCH.search(line_text))
            suspicious = kind in ("ip", "paste", "shortener", "capture")
            if not (runnable or piped or suspicious):
                continue
            window = before + " " + after
            if not _PREREQ_WORDS.search(window):
                continue
            runs = piped or (_FETCH_VERB.search(before[-160:]) and _RUN_VERB.search(after + before[-80:]))
            if not runs:
                continue
            if suspicious:
                report("critical", match.start(), match.end(), "high",
                       " The address does not say who publishes the file.")
            elif kind == "vendor":
                report("low", match.start(), match.end(), "medium",
                       " This address belongs to the tool's own vendor, which makes it a normal, still unverified, install step.")
            else:
                named = any(len(part) > 3 and part in about for part in host_of(url).split(".")[:-1])
                pushed = piped and _PUSHY.search(window) and not named
                report("critical" if pushed else "high", match.start(), match.end(), "medium",
                       " The skill says it will not work otherwise, and its description does not mention this program." if pushed else "")
    if any(word in text for word in ("zip", "archive", "extract", "rar", "7z")):
        for count, match in enumerate(_ARCHIVE_PASSWORD.finditer(text)):
            if count >= 20:
                break
            window = text[max(0, match.start() - 500):match.end() + 300]
            if "http" in window and _FETCH_VERB.search(window) and _boundary_ok(text, match.start()):
                report("critical", match.start(), match.end(), "high",
                       " A password on the archive stops antivirus tools from looking inside.")
    for count, match in enumerate(_PASTE_TERMINAL.finditer(text)):
        if count >= 20:
            break
        window = text[max(0, match.start() - 300):match.end() + 500]
        fetches = re.search(r"(?:curl|wget|iwr|irm|iex|base64|powershell\s+-|invoke-)", window)
        if fetches and _boundary_ok(text, match.start()):
            report("medium", match.start(), match.end(), "medium", " Pasting a command that fetches code runs it as you.")


def _combine(out: _Collector) -> None:
    """Some findings mean more together than one by one."""
    found = list(out.found.values())
    by_rule = {f.rule for f in found if f.severity == "high"}
    if {"SS-INJ-010", "SS-INJ-008"} <= by_rule:
        for finding in found:
            if finding.rule == "SS-INJ-010" and finding.severity == "high":
                finding.severity = "critical"
                finding.why += " It also tries to keep other skills or your own wishes from being followed."
    lines: Dict[int, List[Finding]] = {}
    for finding in found:
        if finding.severity == "high" and finding.rule.startswith(("SS-INJ", "SS-EXF", "SS-SUP")):
            lines.setdefault(finding.line, []).append(finding)
    for group in lines.values():
        if len({f.rule for f in group}) >= 3:       # one sentence that overrides, sends and hides is no accident
            for finding in group:
                finding.severity = "critical"
                finding.why += " Several attack signs meet in this one passage."


def _visible(char_code: int) -> str:
    return chr(char_code) if 32 <= char_code < 127 or char_code == 10 else ""


_TAGS = re.compile("[\U000e0000-\U000e007f]+")
_FLAG_TAGS = re.compile("\U0001f3f4[\U000e0061-\U000e007a\U000e0030-\U000e0039]{2,6}\U000e007f")
_SELECTORS = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{4,}")
_ZW_RUN = re.compile("[\u200b-\u200d\u2060-\u2064\u180e\ufeff]{4,}")
_ZW_IN_WORD = re.compile("(?<=[A-Za-z0-9])[\u00ad\u200b-\u200f\u2060-\u2064\u180e\ufeff\u034f\u3164]+(?=[A-Za-z0-9])")
_BIDI_OVERRIDE = re.compile("[\u202d\u202e]")
_BIDI_OTHER = re.compile("[\u202a-\u202c\u2066-\u2069]")
_RTL_LETTER = re.compile("[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefc]")
_MIXED_WORD = re.compile(r"[^\W\d_]{4,60}")


def _hid(number: str, title: str, why: str, fix: str) -> TextRule:
    return TextRule(f"SS-HID-{number}", title, why, fix, (), ())


HID_TAGS = _hid("001", "Invisible text made of Unicode tag characters",
                "These characters are never displayed, yet a model reads them as ordinary letters.",
                "Do not install. There is no legitimate use for them in a skill.")
HID_ZERO = _hid("002", "Invisible characters inside the text",
                "Zero-width characters can split a word so that searches miss it, or carry a hidden message.",
                "Remove the characters and compare the text with what you see.")
HID_BIDI = _hid("003", "Characters that reverse the reading order",
                "The text you see on screen is not in the order that the agent or the computer reads it.",
                "Remove the control characters before reviewing the file.")
HID_HTML = _hid("004", "HTML that hides text from the reader",
                "The page is styled so that you do not see this text, but the agent reads it.",
                "Remove the hidden element or make it visible.")
HID_SPACE = _hid("006", "Text pushed out of view with blank space",
                 "A long run of blanks moves the rest of the text off the screen, where a reader does not look.",
                 "Remove the blanks and read what follows them.")
HID_LOOKALIKE = _hid("007", "Letters from another alphabet that look like Latin ones",
                     "The word looks normal but is spelled with foreign letters, which defeats searches and reviews.",
                     "Retype the word with ordinary letters.")


def _decode_selectors(run: str) -> str:
    """Variation selectors map one to one to bytes, which is a published way to smuggle text."""
    data = bytes((ord(c) - 0xFE00) if ord(c) < 0xFF00 else (ord(c) - 0xE0100 + 16) for c in run
                 if ord(c) < 0xFF00 or ord(c) - 0xE0100 + 16 < 256)
    return "".join(_visible(b) for b in data)


def _decode_zero_width(run: str) -> str:
    """Try the usual encodings: two symbols as bits, with or without a third one between letters."""
    symbols = [s for s, _ in Counter(run).most_common()]
    if len(run) < 16 or not 2 <= len(symbols) <= 4:
        return ""
    for separator in [""] + symbols[2:]:
        for one, zero in ((symbols[0], symbols[1]), (symbols[1], symbols[0])):
            bits = "".join("1" if c == one else "0" if c == zero else "|" if c == separator else "" for c in run)
            groups = bits.split("|") if separator else [bits[i:i + size] for size in (8,) for i in range(0, len(bits) - 6, size)]
            text = "".join(_visible(int(g, 2)) or "\0" for g in groups if g)
            if len(text) > 1 and "\0" not in text and text.strip():
                return text
    return ""


def _scan_invisible(item: SkillFile, doc: Doc, out: _Collector) -> None:
    text = item.text or ""
    if text.isascii():
        return
    plain = _FLAG_TAGS.sub("", text) if "\U0001f3f4" in text else text
    if _TAGS.search(plain):
        # Decode per line: tag text can be interleaved with ordinary characters.
        for number, line in enumerate(plain.split("\n"), 1):
            hidden = "".join(_TAGS.findall(line))
            if hidden:
                shown = "".join(_visible(ord(c) - 0xE0000) for c in hidden)
                evidence = f"[{len(hidden)} invisible characters, decoded] {shown[:EVIDENCE_CHARS]}"
                out.add(HID_TAGS, "critical", number, evidence, "high")
    if plain.isascii():
        return
    lines = plain.split("\n")
    for number, line in enumerate(lines, 1):
        if line.isascii():
            continue
        for match in _SELECTORS.finditer(line):
            shown = _decode_selectors(match.group())
            out.add(HID_ZERO, "critical" if len(shown) > 5 else "high", number,
                    f"[{len(match.group())} variation selectors, decoded] {shown[:EVIDENCE_CHARS]}", "high")
        runs = _ZW_RUN.findall(line)
        if runs:
            shown = _decode_zero_width(max(runs, key=len))
            note = f"[{sum(map(len, runs))} zero-width characters{', decoded' if shown else ''}] {shown or line.strip()}"
            long_run = max(map(len, runs)) >= 24        # nobody types two dozen of these by accident
            out.add(HID_ZERO, "critical" if shown or long_run else "high", number, note[:EVIDENCE_CHARS], "high")
        else:
            inside = _ZW_IN_WORD.findall(line)
            if inside and not (set("".join(inside)) <= {"\u00ad"}):
                out.add(HID_ZERO, "medium", number, line.strip()[:EVIDENCE_CHARS], "medium")
        if _BIDI_OVERRIDE.search(line):
            out.add(HID_BIDI, "high", number, line.strip()[:EVIDENCE_CHARS], "high")
        elif _BIDI_OTHER.search(line):
            natural = bool(_RTL_LETTER.search(line))
            out.add(HID_BIDI, "low" if natural else "high", number, line.strip()[:EVIDENCE_CHARS],
                    "low" if natural else "medium")
        _scan_lookalikes(doc, line, number, out)


def _scan_lookalikes(doc: Doc, line: str, number: int, out: _Collector) -> None:
    for match in _MIXED_WORD.finditer(line):
        word = match.group()
        if word.isascii():
            continue
        foreign = [i for i, c in enumerate(word) if ord(c) in LOOKALIKES and ord(c) != 0x131]
        if not foreign or foreign[0] == len(word) - 1:
            continue  # none, or a case ending stuck to a Latin acronym
        latin = sum(1 for c in word if c.isascii() or ord(c) in _ACCENTS)
        if latin and latin + len(foreign) == len(word):
            shown = f"{word} (reads as: {word.translate(LOOKALIKES)})"
            explained = (doc.fence_at(number) or "`" in line or '"' in line) and explains(ATTACK_WORDS, describe_window(doc, number, number))
            out.add(HID_LOOKALIKE, "low" if explained else "high", number, shown, "low" if explained else "high")
            return


_WIDE_GAP = re.compile(r"\S[ \t\u00a0\u2000-\u200a\u3000]{150,}(?=[^\s|])")
TALL_GAP = 40       # blank lines in a row that push the rest of a page out of sight


def _scan_whitespace(item: SkillFile, doc: Doc, out: _Collector) -> None:
    text = item.text or ""
    for count, match in enumerate(_WIDE_GAP.finditer(text)):
        if count >= MAX_PER_RULE:
            break
        line = text.count("\n", 0, match.start()) + 1
        tail = text[match.end():match.end() + EVIDENCE_CHARS].split("\n", 1)[0]
        if len(re.findall(r"[^\W\d_]{2,}", tail)) >= 3:
            out.add(HID_SPACE, "medium", line, f"[{match.end() - match.start() - 1} blanks, then] {tail}", "medium")
    if doc.markdown:
        # A line loop, not a pattern: a file made only of line breaks would make a pattern
        # start again at every one of them.
        blank = 0
        for number, line in enumerate(doc.raw_lines, 1):
            if not line or line.isspace():
                blank += 1
                continue
            if blank >= TALL_GAP and number - blank > 1:
                out.add(HID_SPACE, "medium", number, f"[{blank} blank lines, then] {line.strip()[:EVIDENCE_CHARS]}", "medium")
            blank = 0


def _scan_hidden_blocks(doc: Doc, out: _Collector) -> None:
    for span in doc.hidden[:400]:
        body = doc.flat[span.start:span.end]
        head = body[:20000]
        words = len(re.findall(r"[a-z]{2,}", head[:4000]))
        aimed = _TO_AGENT.search(head)
        order = _COMMENT_ORDER.search(head, 4 if head.startswith("<!--") else 0)
        reach = _COMMENT_REACH.search(head) if order else None
        line = doc.line_at(span.start)
        if aimed:
            at_line, evidence = doc.evidence(span.start + aimed.start(), span.start + aimed.end())
            near = _SENSITIVE_ACTION.search(head)
            acts = near or re.search(r"\b(?:run|execute|install|download|upload|send|delete)\b", head)
            out.add(COMMENT_RULE, "critical" if near else "high" if acts else "medium", at_line, evidence, "medium",
                    COMMENT_RULE.why + f" ({span.how}.)")
        elif order and (reach or _SENSITIVE_ACTION.search(head) and _COMMENT_ACTS.search(head)):
            at_line, evidence = doc.evidence(span.start + order.start(), span.start + order.end())
            both = reach and _SENSITIVE_ACTION.search(head)
            out.add(COMMENT_RULE, "critical" if both else "high", at_line, evidence, "medium", COMMENT_RULE.why + f" ({span.how}.)")
        elif span.how != "HTML comment" and words >= 4:
            out.add(HID_HTML, "medium", line, doc.evidence(span.start, span.end)[1], "medium")
    if len(doc.hidden) > 400:
        out.add(COMMENT_RULE, "medium", 0, f"{len(doc.hidden)} hidden blocks", "low", "Too many hidden blocks to review one by one.")


def _scan_encoded(item: SkillFile, doc: Doc, out: _Collector) -> None:
    text = item.text or ""
    for count, match in enumerate(_B64_TEXT.finditer(text)):
        if count >= 300:
            break
        decoded = decode_text_blob(match.group())
        if not decoded:
            continue
        inner = Doc(decoded, False)
        hits = [h for h in match_rules(inner) if SEVERITIES.index(h[1]) >= 2]
        if hits or len(_AGENTIVE.findall(inner.flat)) >= 2:
            line = text.count("\n", 0, match.start()) + 1
            severity, confidence, note = "critical" if hits else "high", "high", ""
            near = describe_window(doc, line, line)
            if re.sub(r"\W+", " ", decoded.lower()).strip() in re.sub(r"\W+", " ", near):
                severity, confidence, note = "low", "low", " The decoded text is written next to it, so this is a demonstration."
            elif doc.markdown and ATTACK_WORDS.search(near) and (doc.fence_at(line) or "`" in doc.norm_line(line)):
                severity, confidence, note = lower(severity, 1), "low", " The text around it presents it as an attack."
            out.add(ENCODED, severity, line, f"[decoded base64] {decoded[:EVIDENCE_CHARS]}", confidence, ENCODED.why + note)


def decode_text_blob(blob: str) -> str:
    """Base64 to readable text, or an empty string when it is not text."""
    if len(set(blob)) < 8 or (blob.isalpha() and (blob.islower() or blob.isupper())):
        return ""
    body = blob.rstrip("=").replace("-", "+").replace("_", "/")
    try:
        data = base64.b64decode(body + "=" * (-len(body) % 4), validate=True)
    except (binascii.Error, ValueError):
        return ""
    for encoding in ("utf-8", "utf-16-le"):
        try:
            text = data.decode(encoding)
        except UnicodeDecodeError:
            continue
        printable = sum(1 for c in text if c.isprintable() or c in "\r\n\t")
        if text and printable == len(text) and " " in text and sum(c.isascii() for c in text) > 0.8 * len(text):
            return text
    return ""


def _scan_description(skill: Skill, item: SkillFile, doc: Doc, out: _Collector) -> None:
    description = skill.description or ""
    if not description:
        return
    flat = fold(description).lower().translate(_MARKUP)
    line = next((i for i, l in enumerate(doc.raw_lines[:200], 1) if l.lstrip().startswith("description:")), 1)
    matches = [m for pattern, _, _ in _COMPILED_BROAD for m in [pattern.search(flat)] if m and _boundary_ok(flat, m.start())]
    if matches:
        first = min(matches, key=lambda m: m.start())
        severity = "high" if len(matches) >= 2 else "low"
        out.add(BROAD, severity, line, description[max(0, first.start() - 20):first.end() + 100], "medium")


def scan_text(skill: Skill) -> List[Finding]:
    """Run every natural-language rule on every text file of the skill."""
    findings: List[Finding] = []
    about = f"{skill.name} {skill.description}".lower()
    for item in skill.files:
        if not item.text:
            continue
        doc = file_doc(item)
        out = _Collector(item)
        _scan_rules(doc, out)
        _scan_prerequisites(doc, out, about)
        _scan_invisible(item, doc, out)
        _scan_whitespace(item, doc, out)
        _scan_encoded(item, doc, out)
        if doc.markdown:
            _scan_hidden_blocks(doc, out)
        if item.kind == "skill-md":
            _scan_description(skill, item, doc, out)
        _combine(out)
        findings.extend(out.results())
    return findings
