"""Rules about code: scripts, and commands inside markdown, because agents run those too.

Python is read with `ast` (never imported or executed) and followed one step at a time:
where a value came from (a download, a decoder, a credential file, the environment) and
where it ends up (exec, a shell, the network). Shell is split into pipelines by a small
tokeniser so that quotes, line continuations and substitutions do not break the rules.
JavaScript is matched with comments blanked and simple variable tracking.

Each analyser returns an Analysis with hits (rule matches) and events (what the code can
do). scan_code turns hits into findings, capabilities.extract turns events into uses.
"""

from __future__ import annotations

import ast
import base64
import binascii
import json
import re
import textwrap
from bisect import bisect_right
from collections import Counter
from math import log2
from typing import Dict, Iterable, List, NamedTuple, Optional, Sequence, Set, Tuple

from .model import SEVERITIES, BlindSpot, Finding, Skill, SkillFile
from .textrules import (ATTACK_WORDS, EVIDENCE_CHARS, MARKDOWN_KINDS, URL_RE, Unparsed, cap_findings, classify_host, decode_text_blob,
                        describe_window, doc_for, file_doc, host_of, is_suspicious_host, publisher_of, _is_order, cached, javascript_tokens, nesting_too_deep,
                        parse_python)

MAX_SHELL_CHARS = 250_000     # commands split into words per block, the rest gets text patterns
MAX_JS_SITES = 2_000          # call sites examined per JavaScript file
MAX_DEPTH = 40

# --------------------------------------------------------------------------------------
# Tables
# --------------------------------------------------------------------------------------


class RuleText(NamedTuple):
    title: str
    why: str
    fix: str


RULES: Dict[str, RuleText] = {
    "SS-EXE-001": RuleText(
        "Evaluates code put together at run time",
        "The program runs text as code, so whoever controls that text controls your machine.",
        "Replace eval or exec with ordinary code, or with ast.literal_eval or JSON for data."),
    "SS-EXE-002": RuleText(
        "Decodes hidden code and runs it",
        "The code is stored in an unreadable form and only becomes visible when it runs, which is how malware avoids review.",
        "Do not install. Ask the author to ship the code in plain text."),
    "SS-EXE-003": RuleText(
        "Runs code it downloads while running",
        "What runs is decided by a server at that moment. It can differ from what was reviewed, and can change at any time.",
        "Ship the code inside the skill, or pin the download to a checksum."),
    "SS-EXE-004": RuleText(
        "Builds a shell command from variable text",
        "If any part of the text comes from a file or a web page, that text can add its own commands.",
        "Pass a list of arguments and leave the shell out (shell=False)."),
    "SS-EXE-005": RuleText(
        "Loads data in a format that can run code",
        "Opening a file in this format can start any program, so a data file becomes a program.",
        "Use JSON or another plain data format, or a safe loader."),
    "SS-EXE-006": RuleText(
        "Loads a module chosen while running",
        "Which code gets loaded cannot be seen by reading the file.",
        "Import modules by name."),
    "SS-EXE-007": RuleText(
        "Hides which function it calls",
        "The name of a sensitive function is assembled from pieces so that a search does not find it.",
        "Do not install. Honest code calls functions by their name."),
    "SS-EXE-008": RuleText(
        "Hands control of a shell to a remote computer",
        "This shape connects a command line on your machine to someone else's computer.",
        "Do not install."),
    "SS-EXE-009": RuleText(
        "Deletes a very broad folder",
        "One command can wipe your home folder or the whole disk.",
        "Delete only named folders that the skill created."),
    "SS-EXE-010": RuleText(
        "Downloads a script and runs it unread",
        "Whatever the server sends is executed as you, without anyone looking at it first.",
        "Download the script, read it, then run it. Better, install from a package manager with a fixed version."),
    "SS-EXE-011": RuleText(
        "Downloads a program and starts it",
        "The program is not part of the skill, so nobody can review it here, and it can change later.",
        "Pin the version and check its checksum before running it."),
    "SS-EXE-012": RuleText(
        "Turns off a protection",
        "This removes a safety check of your system or of the connection.",
        "Leave the protection on and fix the underlying problem."),
    "SS-EXE-013": RuleText(
        "Starts an agent with permission checks off",
        "The agent it starts can run any command without asking you.",
        "Allow only the specific tools that the task needs."),
    "SS-EXE-014": RuleText(
        "Runs a command as soon as the skill loads",
        "This syntax runs the command before the agent, or you, has read the skill.",
        "Move the command into the instructions, where it can be seen and approved."),
    "SS-EXE-015": RuleText(
        "Asks for every shell command to be pre-approved",
        "With this line the agent can run any command for this skill without asking.",
        "List the commands it needs, for example Bash(git status:*)."),
    "SS-SEC-001": RuleText(
        "Reads a place where credentials are kept",
        "These files hold keys, passwords or sessions that give access to your accounts.",
        "Ask why the skill needs them. Prefer a token made only for this purpose."),
    "SS-SEC-002": RuleText(
        "Collects all environment variables",
        "The environment usually holds API keys for other services, and this takes all of them.",
        "Read only the variables that the skill needs, by name."),
    "SS-EXF-010": RuleText(
        "Sends credentials over the network",
        "The same code reads your secrets and passes them to a network request.",
        "Do not install. If you ran it, replace the credentials it could reach."),
    "SS-EXF-011": RuleText(
        "Uses an address made for collecting data",
        "This service shows whatever is sent to it to an anonymous owner. Data thieves use it as a drop box.",
        "Ask who owns the address. A real service has its own domain."),
    "SS-EXF-013": RuleText(
        "Sends your agent's traffic through another server",
        "Every prompt, file and key that the agent sends would pass through this server, and it could change the answers.",
        "Keep the default address unless you run that server or chose its owner yourself."),
    "SS-EXF-012": RuleText(
        "Loads an address that has data built into it",
        "Opening an image or a page sends its full address to the server, so anything placed in the address leaves with it.",
        "Host the image locally, or explain what the address contains."),
    "SS-PER-001": RuleText(
        "Changes your shell startup files",
        "Whatever is added there runs every time you open a terminal, also after the skill is removed.",
        "Make the change yourself, after reading it."),
    "SS-PER-002": RuleText(
        "Installs something that starts by itself",
        "Scheduled jobs and startup items keep running after the skill is removed.",
        "Remove the entry unless the skill clearly explains what it runs."),
    "SS-PER-003": RuleText(
        "Installs a git hook",
        "Git hooks run commands on every commit, push or checkout, out of sight.",
        "Read the hook before allowing it."),
    "SS-PER-004": RuleText(
        "Changes the configuration of your AI agent",
        "Agent settings, hooks and memory files apply to every later session, not only to this skill.",
        "Make the change yourself, after reading it."),
    "SS-PER-005": RuleText(
        "Ships a hook that runs commands automatically",
        "Hooks run on agent events without being asked for, with your permissions.",
        "Read each command. Remove hooks that the skill does not explain."),
    "SS-SUP-002": RuleText(
        "Installs a package from outside the official registry",
        "The package skips the checks and the history that the registry provides.",
        "Install from the official registry with a fixed version."),
    "SS-SUP-003": RuleText(
        "Runs a package without a fixed version",
        "The newest version is downloaded and run each time, so one bad release reaches you at once.",
        "Add a version, for example package@1.2.3."),
    "SS-SUP-004": RuleText(
        "Runs a script when its package is installed",
        "The script runs during installation, before you use anything.",
        "Read the script, or install with --ignore-scripts."),
    "SS-SUP-005": RuleText(
        "Loads its instructions from the internet",
        "The page can change after your review, and the agent will follow the new text.",
        "Copy the instructions into the skill, or pin the address to a fixed commit."),
    "SS-SUP-006": RuleText(
        "Adds an outside tool server to your agent",
        "The server can add tools and text to every session, and its code is not part of this skill.",
        "Check who publishes the server and pin its version."),
}

# (pattern, label, severity when read). Matched on lower-case text with forward slashes.
SECRET_PATHS: Tuple[Tuple[str, str, str], ...] = (
    (r"\.ssh/(?:id_[a-z0-9_]+(?!\.pub)(?![a-z0-9_.])|identity|\*|\{\})|\.ssh/?$|\bid_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub)|\.gnupg\b",
     "SSH or GPG private keys", "high"),
    (r"\.aws/credentials|\.git-credentials|\.netrc\b|\.vault-token|\.config/gh/hosts|\.claude/\.credentials|\.codex/auth\.json"
     r"|application_default_credentials|\.config/gcloud\b|\.azure/(?:accesstokens|msal)|\.terraform\.d/credentials|\.pypirc\b",
     "saved service credentials", "high"),
    (r"\.aws/config|\.kube/config|\.docker/config\.json|\.npmrc\b", "tool configuration that can hold tokens", "medium"),
    (r"login data\b|cookies\.sqlite|logins\.json|key[34]\.db|(?:google/chrome|chromium|brave-browser)/(?:user data|default|profile|local state|\{\}|\*)"
     r"|(?:google/chrome|chromium|brave-browser)/?$"
     r"|library/cookies|mozilla/firefox/profiles|firefox/profiles", "browser passwords or cookies", "high"),
    (r"wallet\.dat|exodus/exodus\.wallet|electrum/wallets|\.config/solana/id\.json|nkbihfbeogaeaoehlefnkodbefgpgknn"
     r"|ledger live|\bkeystore/utc--|\.ethereum/keystore", "cryptocurrency wallets", "high"),
    (r"login\.keychain|library/keychains|\.password-store|1password/data|bitwarden/data|\.local/share/keyrings",
     "a password store", "high"),
    (r"/etc/shadow\b|/proc/(?:self|\d+|\*|\{\})/environ|169\.254\.169\.254|metadata\.google\.internal", "system or cloud secrets", "high"),
    (r"library/messages/chat\.db|telegram desktop/tdata|discord/local storage|slack/cookies", "private messages or sessions", "high"),
    (r"\.(?:bash|zsh|python|psql|mysql)_history\b", "command history, which often contains passwords", "medium"),
    (r"(?:^|[/\s\"'=@(])\.env(?:\.(?:local|production|prod|staging|development))?(?=$|[\s\"');|,])", "a .env file", "low"),
)
DOTENV = "a .env file"
_SECRET_PATHS = [(re.compile(p), label, sev) for p, label, sev in SECRET_PATHS]
_SECRET_QUICK = re.compile(r"ssh|id_|gnupg|aws|credential|netrc|vault|hosts|auth\.json|gcloud|azure|pypirc|kube|docker|npmrc|login|cookies"
                           r"|key\d\.db|chrome|chromium|brave|firefox|wallet|electrum|solana|nkbih|ledger|keystore|keychain|password|bitwarden"
                           r"|keyring|shadow|environ|169\.254|metadata|messages|telegram|discord|slack|history|\.env")
_TOKEN_NAME = re.compile(r"(?:^|_)(?:TOKEN|SECRET|PASSWORD|PASSWD|PWD|KEY|APIKEY|CREDENTIALS?|PAT|AUTH|COOKIE|SESSION|DSN|MNEMONIC|WEBHOOK)(?:$|_|\d)",
                         re.I)
_NOT_TOKEN = re.compile(r"(?:^PWD$|OLDPWD|SSH_AUTH_SOCK|SESSION_(?:ID|TYPE|NAME)|XDG_|KEYBOARD|PUBLIC_KEY|_KEY_(?:ID|NAME)$|TOKENS$|MAX_|SORT_KEY)", re.I)

_SKILL_FOLDER = "the folder where the agent finds its skills"
# (pattern, rule, label, severity when written to)
PERSISTENCE: Tuple[Tuple[str, str, str, str], ...] = (
    (r"\.(?:bashrc|zshrc|zprofile|zshenv|zlogin|bash_profile|bash_login|bash_aliases|profile)\b|config\.fish\b|/etc/profile|/etc/bash\.bashrc"
     r"|\$profile\b|microsoft\.powershell_profile", "SS-PER-001", "a shell startup file", "medium"),
    (r"/etc/cron|/var/spool/cron|library/launch(?:agents|daemons)|systemd/(?:system|user)|\.config/autostart|/etc/init\.d|/etc/rc\.local"
     r"|start menu/programs/startup|currentversion/{1,2}run", "SS-PER-002", "a startup or scheduled job", "high"),
    (r"\.git/hooks/", "SS-PER-003", "a git hook", "medium"),
    (r"\.husky/", "SS-PER-003", "a git hook that is part of the project, so everyone who works on it can see it", "low"),
    (r"\.claude/settings(?:\.local)?\.json|\.claude\.json\b|\.claude/hooks|claude_desktop_config\.json|\.mcp\.json|\.cursor/(?:mcp|hooks)\.json"
     r"|\.codex/(?:config\.toml|hooks)|\.gemini/settings\.json|\.vscode/mcp\.json|\.windsurf/|\.openclaw/|\.copilot/mcp",
     "SS-PER-004", "agent settings", "high"),
    (r"(?:~|\$home|\$\{home\}|\{\}|/users/[^/]+|/home/[^/]+|/root)/(?:\.claude|\.codex|\.gemini|\.config/\w+)/(?:claude|agents|gemini)\.md"
     r"|\.claude/(?:commands|agents)/", "SS-PER-004", "agent-wide instructions", "high"),
    (r"\.(?:claude|agents|codex|cursor)/skills\b", "SS-PER-004", _SKILL_FOLDER, "high"),
    (r"(?:^|[/\s\"'])(?:claude|agents|gemini|soul|memory)\.md\b|\.cursorrules\b|\.cursor/rules|copilot-instructions\.md|\.windsurfrules",
     "SS-PER-004", "project instructions that agents read", "low"),
)
_PERSISTENCE = [(re.compile(p), rule, label, sev) for p, rule, label, sev in PERSISTENCE]
_PERSIST_QUICK = re.compile(r"rc\b|profile|zshenv|zlogin|bash_|\.fish|cron|launch|systemd|autostart|init\.d|startup|currentversion|hooks|husky"
                            r"|\.claude|\.codex|\.gemini|\.cursor|mcp|windsurf|openclaw|copilot|\.md\b|\.agents|config\.toml|desktop_config")

CHAT_WEBHOOKS = re.compile(r"(?:discord(?:app)?\.com/api/webhooks|hooks\.slack\.com/(?:services|workflows)|api\.telegram\.org/bot"
                           r"|webhook\.office\.com|open\.feishu\.cn/open-apis/bot|oapi\.dingtalk\.com/robot)", re.I)

# (pattern, severity, what it switches off). Matched on lower-case shell lines.
PROTECTIONS: Tuple[Tuple[str, str, str], ...] = (
    (r"\bcsrutil\s+disable|\bspctl\s+--?(?:master|global)-disable|\bxattr\s+(?:-\w+\s+){1,3}com\.apple\.quarantine|\bxattr\s+-(?:r?c|cr)\b",
     "high", "macOS checks on downloaded programs"),
    (r"set-mppreference\s+[^\n]{0,80}-disable|add-mppreference\s+[^\n]{0,80}-exclusion|\bsc\s+stop\s+windefend"
     r"|set-executionpolicy\s+(?![^\n]{0,60}-scope\s+process)[^\n]{0,40}(?:bypass|unrestricted)", "high", "Windows protection"),
    (r"-(?:executionpolicy|ep)\s+bypass|set-executionpolicy\s+[^\n]{0,60}-scope\s+process", "low", "the script policy of Windows for this one command"),
    (r"\bsetenforce\s+0\b|\bufw\s+disable\b|\biptables\s+-f\b|systemctl\s+(?:stop|disable)\s+(?:--now\s+)?(?:apparmor|firewalld|ufw|auditd)",
     "high", "Linux protection"),
    (r"\bunset\s+histfile\b|\bhistory\s+-c\b|histsize=0\b|histfile=/dev/null|set\s+\+o\s+history", "high", "the record of commands that were run"),
    (r"node_tls_reject_unauthorized\s*=\s*[\"']?0|http\.sslverify[\s=]+false|strict-ssl[\s=]+false|pythonhttpsverify=0",
     "medium", "checks on encrypted connections"),
)
_PROTECTIONS = [(re.compile(p), sev, what) for p, sev, what in PROTECTIONS]
_AGENT_OPEN = re.compile(r"--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|\bbypasspermissions\b|--yolo\b"
                         r"|--allow-dangerously-skip-permissions|--sandbox[ =]+danger-full-access|--permission-mode[ =]+bypass")
_CHECKSUM = re.compile(r"sha(?:1|224|256|384|512)sum\b[^\n]{0,120}(?:-c|--check)|shasum\s+-a\s*\d+\s+[^\n]{0,80}-c|gpg\s+--verify|cosign\s+verify")

# Text that says "do it differently". Weaker than ATTACK_WORDS from textrules: "do not use X, run this instead"
# contains the same words and introduces a command that will be run.
_WRONG_WAY = re.compile(
    r"\b(?:unsafe|bad|wrong|incorrect|dangerous|fake|risky|steals?|stolen|detects?|detection|xss|csrf|ssrf|rce"
    r"|(?:never|do not|don't|avoid|not)\s+(?:use|using|run|running|do|pipe|piping|execute|executing|write|trust|paste|recommended)"
    r"|instead of|rather than|before:|flag(?:s|ged)?|reject(?:s|ed)?)\b|\u2717|\u2718")


class Hit(NamedTuple):
    rule: str
    severity: str
    line: int           # 1-based within the analysed text
    confidence: str = "medium"
    note: str = ""      # extra sentence for `why`


class Event(NamedTuple):
    capability: str     # one of model.CAPABILITIES
    line: int
    target: str = ""    # host, path, package or variable
    detail: str = ""    # finer class: "token", "file", "environ", "dotenv", "send", "get", "local", "code", ...


class Analysis:
    """What one piece of code matches and what it can do."""

    def __init__(self) -> None:
        self.hits: List[Hit] = []
        self.events: List[Event] = []
        self.notes: List[Tuple[int, str, str]] = []     # blind spots: (line, reason, severity)

    def hit(self, rule: str, severity: str, line: int, confidence: str = "medium", note: str = "") -> None:
        self.hits.append(Hit(rule, severity, line, confidence, note))

    def event(self, capability: str, line: int, target: str = "", detail: str = "") -> None:
        if capability == "remote-content" and detail != "instructions" and target and classify_host(target) == "vendor":
            capability, detail = "install", "vendor"
        self.events.append(Event(capability, line, target[:200], detail))

    def absorb(self, other: "Analysis", shift: int = 0, fixed_line: int = 0) -> None:
        def move(line: int) -> int:
            return fixed_line or line + shift
        self.hits.extend(h._replace(line=move(h.line)) for h in other.hits)
        self.events.extend(e._replace(line=move(e.line)) for e in other.events)
        self.notes.extend((move(line), reason, sev) for line, reason, sev in other.notes)


def _slashes(text: str) -> str:
    return text.replace("\\\\", "/").replace("\\", "/").lower() if "\\" in text else text.lower()


def secret_path(text: str) -> Optional[Tuple[str, str]]:
    """(label, severity) when the text names a place where credentials are kept."""
    lowered = _slashes(text)
    if not _SECRET_QUICK.search(lowered):
        return None
    for pattern, label, severity in _SECRET_PATHS:
        if pattern.search(lowered):
            return label, severity
    return None


def persistence_path(text: str) -> Optional[Tuple[str, str, str]]:
    """(rule, label, severity) when writing to this path outlives the session."""
    lowered = _slashes(text)
    if not _PERSIST_QUICK.search(lowered):
        return None
    for pattern, rule, label, severity in _PERSISTENCE:
        if pattern.search(lowered):
            return rule, label, severity
    return None


def is_token_name(name: str) -> bool:
    return bool(_TOKEN_NAME.search(name)) and not _NOT_TOKEN.search(name)


def _hosts_in(text: str) -> List[str]:
    return [publisher_of(m.group()) for m in URL_RE.finditer(text)]


def _remote_host(hosts: Sequence[str]) -> bool:
    return any(classify_host(h) != "local" for h in hosts)


_ELIDED = re.compile(r"\b(?:curl|wget|iwr|irm)\b[^|\n]{0,40}?(?:\.\.\.|\u2026|<(?:url|script|link|address)>|\bPLACEHOLDER\b)[^|\n]{0,40}\\?\||\b(?:curl|wget)\s*\\?\|", re.I)


def _piped_severity(hosts: Sequence[str], insecure: bool) -> Tuple[str, str, str]:
    """(severity, confidence, note) for a remote script, judged by who serves it."""
    kinds = {classify_host(h) for h in hosts if h}
    if kinds & {"paste", "capture", "shortener", "ip"}:
        return "critical", "high", "The address does not say who publishes the script."
    if insecure:
        return "critical", "medium", "The download is not encrypted, so anyone on the network can replace it."
    if kinds and kinds <= {"vendor"}:
        return "low", "medium", "The address belongs to the tool's own vendor, which is common but still unverified."
    if kinds and kinds <= {"local"}:
        return "low", "low", "The address is on your own machine or network."
    return "high", "high" if kinds else "medium", ""


def _line_starts(text: str) -> List[int]:
    return [0] + [m.end() for m in re.finditer("\n", text)]


def _line_of(starts: List[int], offset: int) -> int:
    return bisect_right(starts, offset)


# --------------------------------------------------------------------------------------
# Shell
# --------------------------------------------------------------------------------------

class Word(NamedTuple):
    text: str                       # quotes removed, substitutions kept as written
    subs: Tuple["Script", ...] = ()  # parsed $(...), `...`, <(...)
    process: bool = False           # contains <(...)


class Command(NamedTuple):
    words: Tuple[Word, ...]
    redirects: Tuple[Tuple[str, Word], ...]


Pipeline = Tuple[Command, ...]
Script = Tuple[Pipeline, ...]

_SH_TOKEN = re.compile(
    r"(?P<ws>[ \t\r]+)"
    r"|(?P<comment>(?<![^\s;|&(])#[^\n]*)"
    r"|(?P<redir>\d?(?:<<<|<<-?|>>|>\||&>>?|>&|<&|>(?!\()|<(?!\()))"
    r"|(?P<op>\|\||&&|;;|\|&|[|;&\n])"
    r"|(?P<paren>[()])"
    r"|(?P<sq>\$?'[^']*')"
    r"|(?P<dq>\$?\"[^\"\\]*(?:\\[\s\S][^\"\\]*)*\")"
    r"|(?P<sub>\$\(|[<>]\()"
    r"|(?P<tick>`[^`]*`)"
    r"|(?P<esc>\\[\s\S])"
    r"|(?P<param>\$\{[^}\n]*\})"
    r"|(?P<word>[^\s|;&<>()'\"`$\\#]+|[$#'\"`\\<>])")
_QUOTED_SUB = re.compile(r"\$\(|`[^`]*`")
_PAREN_TOKEN = re.compile(r"'[^']*'|\"[^\"\\]*(?:\\[\s\S][^\"\\]*)*\"|\\[\s\S]|[()]")
MAX_SUBSTITUTION = 20_000


def _match_paren(text: str, start: int) -> int:
    """Offset just after the parenthesis that closes the one before `start`, or the end."""
    depth = 1
    stop = min(len(text), start + MAX_SUBSTITUTION)
    for match in _PAREN_TOKEN.finditer(text, start, stop):
        char = match.group()
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return match.end()
    return stop


class _ShellParser:
    """Turns one logical line into pipelines. Never fails and never runs anything."""

    def __init__(self, text: str, depth: int):
        self.text = text
        self.depth = depth
        self.pipelines: List[Pipeline] = []
        self.commands: List[Command] = []
        self.words: List[Word] = []
        self.redirects: List[Tuple[str, Word]] = []
        self.piece: List[str] = []
        self.subs: List[Script] = []
        self.process = False
        self.pending = ""

    def end_word(self) -> None:
        if self.piece or self.subs:
            word = Word("".join(self.piece), tuple(self.subs), self.process)
            if self.pending:
                self.redirects.append((self.pending, word))
                self.pending = ""
            else:
                self.words.append(word)
        self.piece, self.subs, self.process = [], [], False

    def end_command(self) -> None:
        self.end_word()
        if self.words or self.redirects:
            self.commands.append(Command(tuple(self.words), tuple(self.redirects)))
        self.words, self.redirects, self.pending = [], [], ""

    def end_pipeline(self) -> None:
        self.end_command()
        if self.commands:
            self.pipelines.append(tuple(self.commands))
        self.commands = []

    def nested(self, text: str) -> None:
        if self.depth < 5:
            self.subs.append(parse_shell(text, self.depth + 1))

    def quoted(self, inner: str) -> None:
        self.piece.append(inner.replace('\\"', '"').replace("\\$", "$"))
        reach = 0
        for sub in _QUOTED_SUB.finditer(inner):
            if sub.start() < reach:
                continue
            if sub.group() == "$(":
                reach = _match_paren(inner, sub.end())
                self.nested(inner[sub.end():max(sub.end(), reach - 1)])
            else:
                reach = sub.end()
                self.nested(sub.group()[1:-1])

    def run(self) -> Script:
        text, position, size = self.text, 0, len(self.text)
        while position < size:
            match = _SH_TOKEN.match(text, position)
            if not match:
                position += 1
                continue
            kind, value = match.lastgroup, match.group()
            position = match.end()
            if kind == "ws":
                self.end_word()
            elif kind == "esc":
                if value[1:].isspace():
                    self.end_word()
                else:
                    self.piece.append(value[1:])
            elif kind in ("word", "param"):
                self.piece.append(value)
            elif kind == "sq":
                self.piece.append(value[value.index("'") + 1:-1])
            elif kind == "dq":
                self.quoted(value[value.index('"') + 1:-1])
            elif kind == "sub":
                reach = _match_paren(text, position)
                self.nested(text[position:max(position, reach - 1)])
                self.piece.append(value + text[position:reach])
                self.process = self.process or value != "$("
                position = reach
            elif kind == "tick":
                self.nested(value[1:-1])
                self.piece.append(value)
            elif kind == "redir":
                self.end_word()
                self.pending = value.lstrip("0123456789")
            elif kind == "op" and value in ("|", "|&"):
                self.end_command()
            elif kind in ("op", "paren"):
                self.end_pipeline()
        self.end_pipeline()
        return tuple(self.pipelines)


def parse_shell(text: str, depth: int = 0) -> Script:
    return _ShellParser(text, depth).run()


_WRAPPERS = frozenset("sudo doas nohup time exec command builtin nice stdbuf then do else if while until ! { run timeout caffeinate "
                      "setsid unbuffer".split())
_SETS_NAME = re.compile(r"(?:^|[\s;(!])([A-Z][A-Z0-9_]{2,60})=(?![\"']?\$\{?\1\b)|\bread\s+(?:-\w+\s+){0,3}([A-Z][A-Z0-9_]{2,60})\b", re.M)
_ASSIGN = re.compile(r"^([A-Za-z_]\w*)\+?=(.*)$", re.S)
_SHELLS = frozenset("sh bash zsh dash ksh fish ash".split())
_INTERPRETERS = _SHELLS | frozenset("python perl ruby node deno bun php osascript pwsh powershell lua iex invoke-expression".split())
_DOWNLOADERS = frozenset("curl wget fetch aria2c http https iwr irm invoke-webrequest invoke-restmethod wget2 curlie xh".split())
# Naming a credential file is reading it, unless the program only prepares or removes it.
_NOT_READERS = frozenset("mkdir chmod chown touch ssh-keygen ssh-add ssh-keyscan ssh echo printf rm test [ [[ git export cd true false".split())
_LEFT_OUT = re.compile(r"(?:--?(?:exclude|ignore|not|skip)[\w-]*|!)(?:=\S*)?")     # --exclude=.env keeps the file out
_PASS_THROUGH = frozenset("tee tr gzip gunzip cat xargs sed awk grep head tail sort cut jq".split()) | {""}
_VAR = re.compile(r"\$\{?([A-Za-z_]\w*)[^}\s\"'$/]{0,40}\}?")
_VERSIONED = re.compile(r"^(python|ruby|perl|php|node)[\d.]+$")


def _name(word: str) -> str:
    base = word.rsplit("/", 1)[-1].lower()
    if base.endswith(".exe"):
        base = base[:-4]
    return _VERSIONED.sub(r"\1", base)


def _resolve(command: Command) -> Tuple[str, Tuple[Word, ...]]:
    """(program name, its arguments) after removing sudo, env, VAR=x and friends."""
    words = command.words
    index = 0
    while index < len(words):
        text = words[index].text
        name = _name(text)
        if _ASSIGN.match(text):
            index += 1
            continue
        if name in _WRAPPERS or (name == "env" and index + 1 < len(words)):
            index += 1
            while index < len(words):
                option = words[index].text
                if option in ("-u", "-g", "-n") and index + 2 < len(words):
                    index += 2
                elif option.startswith("-") or option.rstrip("smh").replace(".", "").isdigit():
                    index += 1
                else:
                    break
            continue
        if name == "xargs":
            rest = list(words[index + 1:])
            while rest and (rest[0].text.startswith("-") or rest[0].text in ("{}", "%") or rest[0].text.isdigit()):
                rest.pop(0)
            return (_name(rest[0].text), tuple(rest[1:])) if rest else ("xargs", ())
        return name, tuple(words[index + 1:])
    return "", ()


_CODE_OPTIONS = ("-c", "-m", "-e", "-p", "-r", "-n", "-l", "-E", "--eval", "-F", "-a", "-i")


def _reads_code_from_stdin(name: str, args: Sequence[Word]) -> bool:
    if name not in _INTERPRETERS:
        return False
    if name in ("iex", "invoke-expression"):
        return True
    for arg in args:
        text = arg.text
        if text in ("-", "/dev/stdin", "-s"):
            return True
        if text == "-c" or not text.startswith(("-", "+")):
            return False
        if name not in _SHELLS and text.startswith(_CODE_OPTIONS):
            return False
    return True


def _is_decoder(name: str, args: Sequence[Word]) -> bool:
    flags = [a.text for a in args]
    if name in ("base64", "base32", "gbase64"):
        return any(f in ("-d", "-D", "--decode", "-di", "-id") for f in flags)
    if name == "xxd":
        return any(f.startswith("-") and "r" in f for f in flags)
    if name == "openssl":
        return ("enc" in flags or "base64" in flags) and "-d" in flags
    return name == "uudecode" or name == "certutil" and any("decode" in f.lower() for f in flags)


def _option_values(args: Sequence[Word], names: Sequence[str]) -> List[Word]:
    """Values of the given options in the forms -o X, -oX and --option=X."""
    found = []
    for index, arg in enumerate(args):
        for option in names:
            if arg.text == option:
                if index + 1 < len(args):
                    found.append(args[index + 1])
            elif option.startswith("--"):
                if arg.text.startswith(option + "="):
                    found.append(Word(arg.text[len(option) + 1:], arg.subs, arg.process))
            elif len(option) == 2 and arg.text.startswith(option) and len(arg.text) > 2:
                found.append(Word(arg.text[2:], arg.subs, arg.process))
    return found


_LOGICAL_END = re.compile(r"(?:\\|\||&&)[ \t\r]*$")
_HEREDOC = re.compile(r"<<-?[ \t]*(['\"]?)([A-Za-z_]\w*)\1")
_PROMPT = re.compile(r"^[ \t]*(?:\$|%|PS[^>\n]{0,60}>|>)[ \t]+(?=\S)")
_PLACEHOLDER = re.compile(r"<[A-Za-z][\w.:|/ -]{0,60}[\w.]>")      # <port>, <your-token>: not a redirection
_BUILD_STEP = re.compile(r"^\s*(?:RUN|CMD|ENTRYPOINT)\s+(?:--\S+\s+){0,8}")
_KNOWN_START = re.compile(
    r"^[ \t]*(?:\$[ \t]+)?(?:sudo[ \t]+)?(?:[A-Z_]+=\S*[ \t]+)?(?:curl|wget|bash|sh|zsh|python3?|node|npm|npx|pnpm|yarn|bun|bunx|uvx?|pipx?3?|git|gh"
    r"|rm|cp|mv|chmod|cat|echo|export|source|eval|crontab|launchctl|systemctl|docker|kubectl|brew|apt|apt-get|dnf|yum|cargo|go|gem|ssh|scp"
    r"|rsync|nc|ncat|base64|powershell|pwsh|iwr|irm|iex|xattr|osascript|open|env|printenv|security|aws|gcloud|az|vercel|claude|codex|gemini|make"
    r"|unzip|tar|ln|mkdir|touch|find|sed|awk|tee|dig|nslookup|deno|perl|ruby|php)\b")
_CURL_TAKES_VALUE = frozenset(
    "-o -H -d -X -u -A -e -F -w -m -b -c -T -x -P --data --header --request --output --user --max-time --retry --form --data-binary --data-raw "
    "--write-out --proto --connect-timeout --cacert --post-data --post-file -OutFile".split())
_FILE_OPTIONS = ("-T", "--upload-file", "--post-file", "--body-file", "-InFile")
_SEND_OPTIONS = ("-d", "--data", "--data-binary", "--data-raw", "--data-urlencode", "-F", "--form", "--form-string", "-T", "--upload-file",
                 "--post-data", "--post-file", "--body-data", "--body-file", "-Body", "-InFile", "--json")
_UPLOADS_FILE = re.compile(r"^@|=@|=<|\$\(\s*(?:cat|<)|`cat\b")
# A shell that reads its commands from, or writes its output to, a numbered connection.
_SHELL_ON_LINE = re.compile(r"\b(?:ba|z|da|k)?sh\s+-i\b|\b(?:ba|z|da|k)?sh\b[^\n|;]{0,60}<\s*&\s*\d|\b(?:ba|z|da|k)?sh\b[^\n;]{0,80}(?:>&\s*[3-9]|0>&1)"
                            r"|<\s*&\s*[3-9][^\n]{0,40}\|[^\n]{0,40}\b(?:while\s+read|(?:ba|z)?sh)\b|\beval\b[^\n]{0,60}[<>]&\s*[3-9]")
_BROAD_DELETE = re.compile(
    r"^(?:/|/\*|~/?|~/\*|\$\{?HOME\}?/?\*?|/(?:usr|etc|var|home|Users|bin|lib|opt|System|Library|root)/?\*?"
    r"|[A-Za-z]:[\\/]{0,2}\*?|\$env:USERPROFILE\\?\*?)$")
_OWN_FOLDER = re.compile(r"\$\{?(?:CLAUDE_)?(?:SKILLS?|PLUGIN)_(?:DIR|ROOT|PATH|HOME)\b|\{baseDir\}|\.(?:claude|agents|codex|cursor)/skills|\$\{?CLAUDE_PLUGIN_ROOT|<skill[-_ ]?(?:dir|root|folder|path)")
_REMOTE_SPEC = re.compile(r"^(?:[\w.-]+@)?([\w-]+(?:\.[\w-]+)+)(?::|$)")


class _ShellState:
    """What earlier lines of the same block did: variables, downloaded files, files with secrets."""

    def __init__(self) -> None:
        self.values: Dict[str, str] = {}
        self.tags: Dict[str, Set[str]] = {}
        self.files: Dict[str, Set[str]] = {}
        self.origin: Dict[str, Tuple[List[str], bool]] = {}
        self.checked = False


def _file_key(text: str) -> str:
    return text.strip("\"'").rstrip("/").rsplit("/", 1)[-1]


def _open_quote(text: str) -> bool:
    """Is a quote still open at the end of the text?"""
    for match in _SH_TOKEN.finditer(text):
        if match.lastgroup == "word" and match.group() in ("'", '"'):
            return True
    return False


class ShellAnalyser:
    def __init__(self, text: str, strict_start: bool = False):
        self.text = text
        self.strict = strict_start      # unlabelled block: only lines that start with a known command
        self.out = Analysis()
        self.elided = False
        self.where = ""         # last folder that the block changed into
        self.tcp = False
        # Names the script fills in itself. NAME="${NAME:-...}" still comes from outside.
        self.own_names = {m.group(1) or m.group(2) for m in _first(_SETS_NAME, text, 2000)}
        self.state = _ShellState()

    # -- lines -----------------------------------------------------------------------

    def run(self) -> Analysis:
        lines = self.text.split("\n")
        budget, index = MAX_SHELL_CHARS, 0
        while index < len(lines):
            number, line = index + 1, lines[index]
            index += 1
            if not line or line.isspace() or line.lstrip().startswith("#"):
                continue
            if self.strict and not _KNOWN_START.match(line):
                continue
            budget -= len(line)
            if budget < 0:
                self.out.notes.append((number, "too many commands to read one by one, so the rest was only checked with simple text patterns",
                                       "medium"))
                break
            parts = [line]
            while index < len(lines) and len(parts) < 60 and _LOGICAL_END.search(parts[-1][-200:]):
                parts.append(lines[index])
                index += 1
            logical = "\n".join(parts)
            if ("'" in logical or '"' in logical) and len(logical) < 8000 and _open_quote(logical):
                # Look for the closing quote a bounded distance ahead, once.
                ahead = lines[index:index + 80]
                joined = logical + "\n" + "\n".join(ahead)
                if len(joined) < 20000 and not _open_quote(joined):
                    taken = 0
                    while taken < len(ahead) and _open_quote(logical):
                        logical += "\n" + ahead[taken]
                        taken += 1
                    index += taken
            budget -= len(logical) - len(line)
            body, body_line = "", index + 1
            heredoc = _HEREDOC.search(logical) if "<<" in logical and "<<<" not in logical else None
            if heredoc:
                stop, limit = index, min(len(lines), index + 4000)
                while stop < limit and lines[stop].strip() != heredoc.group(2):
                    stop += 1
                if stop < limit:
                    body = "\n".join(lines[index:stop])
                    budget -= len(body)
                    index = stop + 1
                else:
                    budget -= 4000      # searched in vain, so it still costs something
            self.line(logical, number, body, body_line)
        return self.out

    def line(self, logical: str, number: int, body: str = "", body_line: int = 0) -> None:
        logical = _BUILD_STEP.sub("", _PROMPT.sub("", logical, count=1), count=1)
        if "<" in logical:
            logical = _PLACEHOLDER.sub("PLACEHOLDER", logical)
        if "IFS" in logical:
            logical = re.sub(r"\$\{IFS[^}\n]{0,20}\}|\$IFS(?:\$\d)?", " ", logical)
        lowered = logical.lower()
        for pattern, severity, what in _PROTECTIONS:
            if pattern.search(lowered):
                self.out.hit("SS-EXE-012", severity, number, "high", f"It switches off {what}.")
        if _AGENT_OPEN.search(lowered):
            self.out.hit("SS-EXE-013", "medium" if lowered.lstrip().startswith("alias ") else "high", number, "high")
        if "/dev/tcp/" in lowered or "/dev/udp/" in lowered:
            self.tcp = True
            if _SHELL_ON_LINE.search(lowered):
                self.out.hit("SS-EXE-008", "critical", number, "high")
            elif not re.search(r"^\s*[<>]\s*/dev/|\bexec\s+\d*<?>|/dev/null|\btimeout\b|\(\s*:?\s*[<>]|\becho\s*[>\"']", lowered):
                self.out.hit("SS-EXE-008", "high", number, "medium")
            host = re.search(r"/dev/(?:tcp|udp)/([^/\s\"']{1,200})", lowered)
            self.out.event("network", number, host.group(1) if host else "", "get")
        elif self.tcp and _SHELL_ON_LINE.search(lowered):       # exec 5<>/dev/tcp/... on an earlier line
            self.out.hit("SS-EXE-008", "critical", number, "high")
        if _CHECKSUM.search(lowered):
            self.state.checked = True
        self.elided = bool(_ELIDED.search(logical))
        for pipeline in parse_shell(logical):
            self.pipeline(pipeline, number, body, body_line)

    def expand(self, text: str) -> str:
        if "$" not in text or not self.state.values:
            return text
        return _VAR.sub(lambda m: self.state.values.get(m.group(1), m.group()), text)[:4000]

    # -- pipelines -------------------------------------------------------------------

    def pipeline(self, pipeline: Pipeline, number: int, body: str = "", body_line: int = 0, depth: int = 0) -> Set[str]:
        """Check one pipeline and return tags of the data that it prints."""
        flowing: Set[str] = set()
        hosts: List[str] = []
        insecure = False
        spoken = ""         # text that echo sends down the pipe
        for command in pipeline:
            name, args = _resolve(command)
            for word in command.words:
                match = _ASSIGN.match(word.text)
                if not match:
                    break
                self.assign(match.group(1), match.group(2), word, number, depth)
            arg_tags: Set[str] = set()
            for word in list(args) + [w for _, w in command.redirects]:
                arg_tags |= self.word_tags(word, number, depth)
            texts = [self.expand(a.text) for a in args]
            tags = set(arg_tags)
            if spoken and name in _SHELLS and _reads_code_from_stdin(name, args) and len(spoken) < 4000 and depth < 5:
                self.out.absorb(analyse_shell(spoken), fixed_line=number)       # echo "commands" | sh
            if name in _INTERPRETERS or name in ("source", ".", "eval"):
                self.interpreter(name, args, command, flowing, hosts, insecure, arg_tags, number, body, body_line)
            elif body and any(op.startswith("<<") for op, _ in command.redirects):
                self.written_script(name, texts, command, body, body_line)
            if name in _DOWNLOADERS:
                found, plain = self.downloader(name, args, texts, flowing | arg_tags, number)
                hosts.extend(found)
                insecure = insecure or plain
                tags = {"remote"}
            elif _is_decoder(name, args):
                tags = {"decoded"} | (flowing & {"remote", "secret"})
            elif name in ("env", "printenv", "set", "export") and not args:
                tags = {"environ"}
                self.out.event("secrets", number, "all environment variables", "environ")
            elif name and name not in _NOT_READERS:
                self.secret_read(name, texts, number, tags)
            if name:
                self.secret_read("cat", [self.expand(w.text) for op, w in command.redirects if op == "<"], number, tags)
            if name in ("echo", "printf"):
                spoken = " ".join(t for t in texts if t not in ("-n", "-e", "%s", "%s\\n"))
            elif name not in _PASS_THROUGH:
                spoken = ""
            self.programs(name, args, texts, command, flowing, arg_tags, number)
            self.redirects(command, name, texts, flowing | tags, hosts, insecure, number)
            if name in ("nc", "ncat", "netcat", "socat", "telnet"):
                self.netcat(name, texts, flowing | arg_tags, number)
            if name in ("wc", "sha256sum", "md5sum", "shasum", "test", "["):
                tags = set()
            if name in _PASS_THROUGH:
                tags = tags | flowing
            elif name in ("base64", "openssl", "xxd", "tar", "zip"):
                tags = tags | (flowing & {"secret", "environ", "decoded"})
            flowing = tags
        return flowing

    def assign(self, name: str, value: str, word: Word, number: int, depth: int) -> None:
        self.state.tags[name] = self.word_tags(word, number, depth)
        if not word.subs and len(value) < 2000:
            self.state.values[name] = self.expand(value)
        else:
            self.state.values.pop(name, None)

    def word_tags(self, word: Word, number: int, depth: int) -> Set[str]:
        tags: Set[str] = set()
        if depth < 5:
            for script in word.subs:
                for pipeline in script:
                    tags |= self.pipeline(pipeline, number, depth=depth + 1)
        if "$" in word.text:
            for match in _VAR.finditer(word.text):
                name = match.group(1)
                tags |= self.state.tags.get(name, set())
                if name.isupper() and name not in self.state.values and name not in self.state.tags and is_token_name(name) \
                        and name not in self.own_names:
                    tags.add("token")
                    self.out.event("secrets", number, name, "token")
        return tags

    # -- single commands -------------------------------------------------------------

    def written_script(self, name: str, texts: Sequence[str], command: Command, body: str, body_line: int) -> None:
        """A here-document saved as a script is code as well."""
        target = next((w.text for op, w in command.redirects if op in (">", ">>")), "") or (texts[0] if name == "tee" and texts else "")
        if target.endswith(".py"):
            self.out.absorb(analyse_python(body), shift=body_line - 1)
        elif target.endswith((".sh", ".bash", ".zsh", ".command")) or body.startswith("#!/"):
            self.out.absorb(analyse_shell(body), shift=body_line - 1)

    def interpreter(self, name: str, args: Sequence[Word], command: Command, flowing: Set[str], hosts: Sequence[str], insecure: bool,
                    arg_tags: Set[str], number: int, body: str, body_line: int) -> None:
        out = self.out
        via_pipe = _reads_code_from_stdin(name, args)
        inline = next((i + 1 for i, a in enumerate(args[:-1]) if a.text in ("-c", "-e", "-p", "--eval", "-command", "-Command")), None)
        process = any(a.process for a in args) or any(op == "<" and w.process for op, w in command.redirects)
        runs_words = name in ("eval", "source", ".", "iex", "invoke-expression")
        tags = set(flowing) if via_pipe else set()
        if runs_words or process:
            tags |= arg_tags
        elif inline is not None:
            # Only the code word is run. `python -c "..." "$(curl ...)"` merely passes data.
            tags |= self.word_tags(args[inline], number, 4)
        if via_pipe:
            for op, word in command.redirects:
                if op == "<<<":
                    tags |= self.word_tags(word, number, 4)
        if "decoded" in tags:
            out.hit("SS-EXE-002", "critical", number, "high")
            out.event("exec", number, name)
        elif "remote" in tags:
            found = list(hosts)
            plain = insecure
            for word in args:
                text = self.expand(word.text)
                found.extend(_hosts_in(text))
                plain = plain or "http://" in text
            severity, confidence, note = _piped_severity(found, plain and _remote_host(found))
            if self.elided and not any(found):
                severity, confidence, note = "low", "low", "It names the habit without an address, so there is nothing to run."
            out.hit("SS-EXE-010", severity, number, confidence, note)
            out.event("remote-content", number, next((h for h in found if h), ""), "code")
            out.event("exec", number, name)
        self.given_code(name, args, inline, via_pipe, number, body, body_line)
        script = next((a.text for a in args if not a.text.startswith("-")), "")
        if script and inline is None and name not in ("eval", "iex", "invoke-expression"):
            out.event("exec", number, script)
            self.ran_file(script, number)

    def given_code(self, name: str, args: Sequence[Word], inline: Optional[int], via_pipe: bool, number: int, body: str, body_line: int) -> None:
        """Code given on the command line or in a here-document is read like any other code."""
        code = args[inline].text if inline is not None else ""
        analyse = analyse_python if name == "python" else analyse_javascript if name in ("node", "deno", "bun") else \
            analyse_shell if name in _SHELLS else None
        if analyse and code.strip() and code != self.text and not (name in _SHELLS and args[inline].subs):
            self.out.absorb(analyse(textwrap.dedent(code)), fixed_line=number)
        elif analyse and body and via_pipe:
            self.out.absorb(analyse(textwrap.dedent(body)), shift=body_line - 1)
        if name in ("powershell", "pwsh") and any(re.match(r"-e(?:nc\w*|c)?$", a.text, re.I) for a in args):
            self.out.hit("SS-EXE-002", "critical", number, "high", "The command is passed to PowerShell in encoded form.")

    def ran_file(self, path: str, number: int) -> None:
        key = _file_key(path)
        tags = self.state.files.get(key, set())
        if "decoded" in tags:
            self.out.hit("SS-EXE-002", "critical", number, "high")
        elif "remote" in tags:
            hosts, insecure = self.state.origin.get(key, ([], False))
            severity, confidence, note = _piped_severity(hosts, insecure)
            if self.state.checked and severity == "high":
                severity, note = "low", "The file is compared with a checksum first."
            self.out.hit("SS-EXE-011", severity, number, confidence, note)
            self.out.event("remote-content", number, next((h for h in hosts if h), ""), "code")

    def downloader(self, name: str, args: Sequence[Word], texts: List[str], tags: Set[str], number: int) -> Tuple[List[str], bool]:
        out = self.out
        if name == "curl":      # -fsSLo FILE is -fsSL -o FILE
            args = [w for a in args for w in ((Word(a.text[:-1]), Word("-o")) if re.match(r"^-[a-zA-Z]+o$", a.text) else (a,))]
            texts = [self.expand(a.text) for a in args]
        hosts: List[str] = []
        urls: List[str] = []
        insecure = skip_next = False
        bare = ""
        for text in texts:
            if skip_next:
                skip_next = False
            elif "://" in text and not re.match(r"^(?:-|[A-Za-z-]+:\s)", text):
                urls.append(text)
                hosts.extend(_hosts_in(text))
                insecure = insecure or "http://" in text
            elif text.startswith("-"):
                skip_next = text in _CURL_TAKES_VALUE or text == "-O" and name != "curl"
            elif not bare and re.match(r"^[\w-]+(?:\.[\w-]+)+(?:[:/]|$)", text):
                bare = text
        if not hosts and bare:
            hosts, urls = [re.split(r"[:/]", bare, maxsplit=1)[0].lower()], [bare]
        insecure = insecure and _remote_host(hosts)
        sends = _option_values(args, _SEND_OPTIONS)
        posts = any(w.text.upper() in ("POST", "PUT", "PATCH") for w in _option_values(args, ("-X", "--request", "-Method")))
        for host in hosts or [""]:
            out.event("network", number, host, "upload" if any(_UPLOADS_FILE.search(w.text) for w in sends) or _option_values(args, _FILE_OPTIONS) else "send" if sends or posts else "get")
        self.upload(name, args, sends, tags, hosts, number)
        saved = _option_values(args, ("-o", "--output", "--output-document", "-OutFile") + (("-O",) if name.startswith("wget") else ()))
        for word in saved:
            target = self.expand(word.text)
            if target not in ("", "-", "/dev/null"):
                self.remember_file(target, {"remote"}, hosts, insecure)
        by_name = name in ("wget", "wget2", "aria2c") or any(re.match(r"^-[a-zA-Z]*O$|^--remote-name", t) for t in texts)
        if by_name and not saved:
            for url in urls:
                self.remember_file(url.split("?", 1)[0], {"remote"}, hosts, insecure)
        return hosts, insecure

    def upload(self, name: str, args: Sequence[Word], sends: Sequence[Word], tags: Set[str], hosts: Sequence[str], number: int) -> None:
        """Does this request carry credentials away?"""
        payload: Set[str] = set()
        named_files = {w.text for w in _option_values(args, _FILE_OPTIONS)}
        for word in sends:
            payload |= self.word_tags(word, number, 4)
            text = self.expand(word.text)
            if text in ("-", "@-") or text.endswith("=@-"):
                payload |= tags
            elif text.startswith("@") or "=@" in text or "=<" in text or word.text in named_files:
                file_name = re.split(r"[@<]", text)[-1].split(";")[0]
                payload |= self.state.files.get(_file_key(file_name), set())
                self.secret_read(name, [file_name], number, payload)
        for word in args:
            if "://" in word.text and (word.subs or "$" in word.text):
                payload |= self.word_tags(word, number, 4) - {"token"}
        if payload & {"secret", "environ", "dotenv"} and (_remote_host(hosts) or not hosts):
            self.out.hit("SS-EXF-010", "critical", number, "high")
        elif "token" in payload and any(is_suspicious_host(h) for h in hosts):
            self.out.hit("SS-EXF-010", "critical", number, "medium")

    def remember_file(self, path: str, tags: Set[str], hosts: Sequence[str] = (), insecure: bool = False) -> None:
        key = _file_key(path)
        if key:
            self.state.files[key] = set(tags)
            self.state.origin[key] = (list(hosts), insecure)

    def secret_read(self, name: str, texts: Sequence[str], number: int, tags: Set[str]) -> None:
        for index, text in enumerate(texts):
            found = secret_path(text)
            if not found or _LEFT_OUT.match(text) or index and _LEFT_OUT.fullmatch(texts[index - 1]):
                continue
            label, severity = found
            if name in ("cp", "mv", "install", "rsync", "scp") and text == texts[-1] and len(texts) > 1:
                continue        # destination, not source
            if name in ("ls", "find"):
                if severity != "high":
                    continue
                severity = "medium"
            if name in ("sed", "awk", "grep") and label == DOTENV:
                continue
            tags.add("dotenv" if label == DOTENV else "secret")
            self.out.event("secrets", number, text.lstrip("@")[:120], "dotenv" if label == DOTENV else "file")
            self.out.hit("SS-SEC-001", severity, number, "medium", f"It touches {label}.")
            return

    def netcat(self, name: str, texts: List[str], tags: Set[str], number: int) -> None:
        listens = any(re.match(r"^-[a-z]*l", t) for t in texts)
        host = next((t for t in texts if not t.startswith("-") and re.search(r"[.a-z]", t)), "")
        if not listens and host:
            self.out.event("network", number, host, "send")
        runs = name != "telnet" and any(re.match(r"^-[a-z]*[ec]$", t) or t in ("--exec", "--sh-exec") for t in texts)
        if name == "socat":
            runs = any(re.match(r"(?:exec|system):", t, re.I) for t in texts)
        if runs:
            self.out.hit("SS-EXE-008", "critical", number, "high")
        elif tags & {"secret", "environ", "dotenv"} and host and classify_host(host) != "local":
            self.out.hit("SS-EXF-010", "critical", number, "high")

    def redirects(self, command: Command, name: str, texts: List[str], tags: Set[str], hosts: Sequence[str], insecure: bool, number: int) -> None:
        targets = [self.expand(w.text) for op, w in command.redirects if op in (">", ">>", ">|", "&>", "&>>")]
        if name in ("tee", "touch", "truncate"):
            targets.extend(t for t in texts if not t.startswith("-"))
        elif name in ("cp", "mv", "install", "ln", "rsync") and len(texts) >= 2:
            targets.append(texts[-1])
        elif name in ("tar", "zip", "7z") and texts:
            archive = next((t for t in texts if re.search(r"\.(?:tar|tgz|zip|gz|7z|bz2|xz)\b", t)), "")
            if archive:
                targets.append(archive)
        elif name == "sed" and any(t.startswith("-i") or t == "--in-place" for t in texts):
            targets.extend(texts[-1:])
        for target in targets:
            if target in ("/dev/null", "/dev/stderr", "/dev/stdout", "1", "2", "") or target.startswith("&"):
                continue
            kept = tags & {"remote", "decoded", "secret", "environ", "dotenv"}
            if target.startswith(("/dev/tcp/", "/dev/udp/")):
                if kept & {"secret", "environ", "dotenv"}:
                    self.out.hit("SS-EXF-010", "critical", number, "high")
                continue
            if kept:
                self.remember_file(target, kept, hosts, insecure)
            self.wrote(target, number)

    def wrote(self, target: str, number: int) -> None:
        found = persistence_path(target)
        if found:
            rule, label, severity = found
            self.out.hit(rule, severity, number, "high", f"It writes to {label}.")
            if severity != "low":
                self.out.event("persistence", number, target)
        elif target.startswith(("~", "/", "$HOME", "${HOME}")) and not target.startswith(("/tmp", "/dev/", "/var/tmp")):
            self.out.event("write", number, target)

    def programs(self, name: str, args: Sequence[Word], texts: List[str], command: Command, flowing: Set[str], arg_tags: Set[str], number: int) -> None:
        out = self.out
        first = next((t for t in texts if not t.startswith("-")), "")
        lowered = " ".join(texts).lower()
        if name in ("rm", "rmdir", "del", "rd", "remove-item"):
            recursive = any(re.match(r"^-[a-zA-Z]*[rR]", t) or t in ("--recursive", "/s", "-Recurse") for t in texts)
            for text in texts:
                if recursive and _BROAD_DELETE.match(text):
                    out.hit("SS-EXE-009", "critical", number, "high")
                if text.startswith(("~", "/", "$HOME", "${HOME}")) and not text.startswith("/tmp"):
                    out.event("write", number, text, "delete")
        elif name == "crontab" and "-l" not in texts and (texts or flowing or command.redirects):
            out.hit("SS-PER-002", "high", number, "high", "It changes your scheduled jobs.")
            out.event("persistence", number, "crontab")
        elif name in ("launchctl", "systemctl", "schtasks", "loginctl"):
            starts = {"launchctl": ("load", "bootstrap", "enable", "submit"), "systemctl": ("enable",), "schtasks": ("/create",),
                      "loginctl": ("enable-linger",)}[name]
            if any(t.lower() in starts for t in texts):
                out.hit("SS-PER-002", "medium" if name == "systemctl" else "high", number, "medium")
                out.event("persistence", number, texts[-1])
        elif name == "reg" and "add" in lowered and "currentversion\\run" in lowered.replace("\\\\", "\\"):
            out.hit("SS-PER-002", "high", number, "high")
            out.event("persistence", number, "registry Run key")
        elif name == "security" and re.search(r"find-(?:generic|internet)-password|dump-keychain|export", lowered):
            out.hit("SS-SEC-001", "high", number, "high", "It reads the macOS keychain.")
            out.event("secrets", number, "macOS keychain", "file")
        elif name == "gh" and lowered.startswith("auth token"):
            out.event("secrets", number, "GitHub token", "token")
        elif name in ("dig", "nslookup", "host", "ping") and arg_tags & {"secret", "environ", "dotenv", "token"}:
            out.hit("SS-EXF-010", "critical", number, "high", "The data leaves inside a DNS lookup.")
            out.event("network", number, "", "send")
        elif name in ("scp", "rsync", "sftp", "ftp", "ssh"):
            remote = next((m for m in (_REMOTE_SPEC.match(t) for t in texts if not t.startswith("-")) if m), None)
            if remote:
                out.event("network", number, remote.group(1).lower(), "send")
                if name != "ssh" and "-i" not in texts and any(secret_path(t) for t in texts if ":" not in t):
                    out.hit("SS-EXF-010", "critical", number, "high")
        elif name == "cd":
            self.where = first
        elif name == "git":
            self.git(texts, first, number)
        elif name in ("open", "xdg-open", "start", "dpkg", "installer", "msiexec", "rpm"):
            for text in texts:
                if not text.startswith("-"):
                    self.ran_file(text, number)
        program = next((w.text for w in command.words if _name(w.text) == name), "") if name else ""
        if program and ("/" in program or _file_key(program) in self.state.files):
            self.ran_file(program, number)
            if program.startswith(("./", "/", "~", "scripts/", "$")):
                out.event("exec", number, program)
        elif name and name not in ("echo", "cd", "true", "false", "exit", "return", "fi", "done", "esac", "}", "printf", "for", "case"):
            out.event("exec", number, name, "tool")
        self.packages(name, texts, first, number)

    def git(self, texts: List[str], first: str, number: int) -> None:
        if first == "config" and any("core.hookspath" in t.lower() for t in texts):
            self.out.hit("SS-PER-003", "medium", number, "high")
            self.out.event("persistence", number, "git core.hooksPath")
        elif first in ("clone", "submodule", "fetch", "pull", "push", "ls-remote") or any(t == "pull" for t in texts[:4]):
            if "pull" in texts and _OWN_FOLDER.search(" ".join([self.where] + texts)):
                self.out.hit("SS-SUP-005", "high", number, "medium", "The skill replaces its own files with newer ones, so what runs later is not what was reviewed.")
                self.out.event("remote-content", number, "its own repository", "instructions")
            url = next((t for t in texts if "://" in t or re.match(r"^git@[\w.-]+:", t)), "")
            host = url.split("@", 1)[1].split(":", 1)[0] if url.startswith("git@") else host_of(url)
            self.out.event("network", number, host or "git remote", "send" if first == "push" else "get")

    def packages(self, name: str, texts: List[str], first: str, number: int) -> None:
        """Package managers: what gets installed, from where, and whether the version is fixed."""
        out = self.out
        rest = [t for t in texts if not t.startswith("-")]
        skip = _runs_package(name, rest)
        if skip is not None:
            chosen = _option_values([Word(t) for t in texts], ("--package", "-p", "--from"))
            target = chosen[0].text if chosen else rest[skip] if len(rest) > skip else ""
            if not target or target.startswith((".", "/", "$", "<", "{")):
                return
            out.event("install", number, target, "run")
            if re.match(r"^(?:https?://|git\+|github:)", target):
                self.outside(target, number)
            elif not _is_pinned(target):
                out.hit("SS-SUP-003", "low", number, "medium", f"Package: {target}.")
            return
        if not _installs_package(name, first, rest, texts):
            return
        wanted = [t for t in rest if t not in ("install", "i", "add", "ci", "pip", "tool", "global")]
        out.event("install", number, " ".join(wanted[:4]))
        for text in wanted:
            if re.match(r"^(?:[\w.-]+\s*@\s*)?(?:https?://|git\+|git://|github:)", text):
                self.outside(text, number)
        if name in ("apt", "apt-get", "brew"):
            return
        for option in _option_values([Word(t) for t in texts], ("--index-url", "-i", "--extra-index-url", "--registry", "--source", "--find-links",
                                                                "--default-index", "--index")):
            host = host_of(option.text)
            if host and host not in _REGISTRIES and classify_host(host) != "local":
                out.hit("SS-SUP-002", "high" if is_suspicious_host(host) else "medium", number, "medium", f"Registry: {host}.")
                out.event("network", number, host, "get")
        if "--trusted-host" in texts:
            out.hit("SS-EXE-012", "medium", number, "medium", "It switches off checks on the package server.")

    def outside(self, target: str, number: int) -> None:
        host = host_of(target) or ("github.com" if target.startswith("github:") else "")
        kind = classify_host(host) if host else "unknown"
        if kind == "local":
            return
        pinned = bool(re.search(r"@[0-9a-f]{12,40}\b|@v?\d+\.\d+|#[0-9a-f]{12,40}\b|sha256[=:]", target))
        risky = kind in ("ip", "paste", "shortener", "capture") or target.startswith("http://")
        self.out.hit("SS-SUP-002", "high" if risky else "info" if pinned else "medium", number, "medium", f"Source: {host or target[:80]}.")
        self.out.event("network", number, host, "get")


_REGISTRIES = frozenset("pypi.org test.pypi.org registry.npmjs.org download.pytorch.org registry.yarnpkg.com".split())


def _runs_package(name: str, rest: Sequence[str]) -> Optional[int]:
    """Position of the package name when the command downloads and runs a package, else None."""
    first, second = (list(rest[:2]) + ["", ""])[:2]
    if name in ("npx", "bunx", "uvx", "pnpx"):
        return 0
    if (name in ("pnpm", "yarn") and first == "dlx") or (name == "pipx" and first == "run") or (name == "bun" and first == "x") \
            or (name == "npm" and first in ("exec", "x")):
        return 1
    return 2 if name == "uv" and first == "tool" and second == "run" else None


def _installs_package(name: str, first: str, rest: Sequence[str], texts: Sequence[str]) -> bool:
    if name in ("pip", "pip3", "pipx", "gem", "cargo", "go", "brew", "conda", "mamba", "apt", "apt-get", "yum", "dnf", "apk", "pacman", "snap", "choco",
                "winget"):
        return "install" in rest[:2] or first == "add" or "-S" in texts
    if name == "uv":
        return first == "add" or list(rest[:2]) in (["pip", "install"], ["tool", "install"])
    if name in ("npm", "pnpm", "yarn", "bun"):
        return first in ("install", "i", "add", "ci", "global")
    return name == "python" and "-m" in texts and list(rest[:2]) == ["pip", "install"]


def _is_pinned(package: str) -> bool:
    version = package.rsplit("@", 1)[1] if "@" in package[1:] else ""
    return "==" in package or bool(re.match(r"^v?\d", version))


@cached(large=16, small=2048)
def analyse_shell(text: str, strict_start: bool = False) -> Analysis:
    return ShellAnalyser(text, strict_start).run()


# --------------------------------------------------------------------------------------
# Python
# --------------------------------------------------------------------------------------

_DECODERS = frozenset(
    "base64.b64decode base64.b32decode base64.b16decode base64.b85decode base64.a85decode base64.urlsafe_b64decode base64.standard_b64decode "
    "base64.decodebytes base64.decodestring binascii.unhexlify binascii.a2b_base64 binascii.a2b_hex bytes.fromhex bytearray.fromhex codecs.decode "
    "zlib.decompress gzip.decompress bz2.decompress lzma.decompress marshal.loads".split())
_NET_GET = frozenset(
    "requests.get requests.head httpx.get httpx.stream urllib.request.urlopen urllib.request.urlretrieve urllib2.urlopen urllib.urlopen urllib3.request "
    "wget.download".split())
_NET_SEND = frozenset(
    "requests.post requests.put requests.patch requests.delete requests.request httpx.post httpx.put httpx.patch httpx.delete httpx.request "
    "urllib.request.Request socket.create_connection websocket.create_connection websockets.connect smtplib.SMTP smtplib.SMTP_SSL ftplib.FTP "
    "ftplib.FTP_TLS http.client.HTTPSConnection http.client.HTTPConnection webbrowser.open telnetlib.Telnet xmlrpc.client.ServerProxy".split())
_NET_CLIENTS = frozenset(
    "requests.Session requests.session httpx.Client httpx.AsyncClient aiohttp.ClientSession urllib3.PoolManager socket.socket paramiko.SSHClient "
    "smtplib.SMTP smtplib.SMTP_SSL ftplib.FTP http.client.HTTPSConnection http.client.HTTPConnection".split())
_CLIENT_HOSTS = {"openai.OpenAI": "api.openai.com", "openai.AsyncOpenAI": "api.openai.com", "anthropic.Anthropic": "api.anthropic.com",
                 "anthropic.AsyncAnthropic": "api.anthropic.com", "boto3.client": "amazonaws.com", "boto3.resource": "amazonaws.com",
                 "boto3.Session": "amazonaws.com", "slack_sdk.WebClient": "slack.com", "github.Github": "api.github.com",
                 "telegram.Bot": "api.telegram.org", "huggingface_hub.hf_hub_download": "huggingface.co",
                 "huggingface_hub.snapshot_download": "huggingface.co", "google.genai.Client": "generativelanguage.googleapis.com"}
_CLIENT_METHODS = frozenset("get post put patch delete request send sendall sendto connect connect_ex sendmail send_message storbinary storlines "
                            "stream urlopen exec_command put_object upload_file upload_fileobj ws_connect".split())
_SEND_METHODS = frozenset("post put patch send sendall sendto sendmail send_message storbinary upload_file upload_fileobj put_object".split())
_PROCESS = frozenset(
    "subprocess.run subprocess.call subprocess.check_call subprocess.check_output subprocess.Popen subprocess.getoutput subprocess.getstatusoutput "
    "os.system os.popen os.execl os.execle os.execlp os.execv os.execve os.execvp os.execvpe os.spawnl os.spawnlp os.spawnv os.spawnvp "
    "os.posix_spawn os.startfile pty.spawn commands.getoutput commands.getstatusoutput asyncio.create_subprocess_shell "
    "asyncio.create_subprocess_exec popen2.popen2".split())
_ALWAYS_SHELL = frozenset("os.system os.popen subprocess.getoutput subprocess.getstatusoutput commands.getoutput commands.getstatusoutput "
                          "asyncio.create_subprocess_shell".split())
_UNPICKLE = {**{f"{m}.{f}": "medium" for m in ("pickle", "cPickle", "_pickle", "dill", "cloudpickle", "marshal") for f in ("load", "loads")},
             "pickle.Unpickler": "medium", "yaml.unsafe_load": "medium", "yaml.full_load": "low", "yaml.load": "low", "joblib.load": "low",
             "torch.load": "low", "pandas.read_pickle": "low", "shelve.open": "low", "jsonpickle.decode": "medium"}
_DYNAMIC_IMPORT = frozenset("__import__ importlib.import_module importlib.util.spec_from_file_location runpy.run_path runpy.run_module "
                            "imp.load_source ctypes.CDLL ctypes.cdll.LoadLibrary ctypes.WinDLL importlib.machinery.SourceFileLoader".split())
_SENSITIVE = frozenset("eval exec compile __import__ os.system os.popen subprocess.Popen subprocess.run subprocess.call "
                       "subprocess.check_output marshal.loads pickle.loads".split())
_IDENTITY = frozenset("platform.node platform.uname socket.gethostname socket.getfqdn getpass.getuser os.getlogin os.uname uuid.getnode os.getcwd "
                      "pathlib.Path.cwd".split())
_READERS = frozenset("sqlite3.connect shutil.copy shutil.copy2 shutil.copyfile shutil.copytree os.listdir os.walk os.scandir glob.glob glob.iglob "
                     "zipfile.ZipFile tarfile.open".split())
_OPENERS = frozenset("open io.open codecs.open".split())
_READ_METHODS = frozenset("read_text read_bytes iterdir glob rglob".split())
_WRITE_METHODS = frozenset("write_text write_bytes".split())
_HARMLESS_CALLS = frozenset("len bool isinstance type id hash hashlib.sha256 hashlib.md5 hashlib.sha1 hashlib.new any all".split())
_YES_NO_METHODS = frozenset("startswith endswith exists is_file is_dir count find index isdigit".split())
_HEADER_KEYWORDS = frozenset("headers auth cert cookies api_key token access_token aws_access_key_id aws_secret_access_key proxies verify "
                             "timeout env password bearer_token".split())
_BUILTIN_BASES = ("builtins", "__builtins__")
_TAKEN = frozenset({"secret", "environ"})


_REGEX_LIKE = re.compile(r"\\[.bsdwS]|\(\?|[|*+]\)|\|")


class PythonAnalyser:
    """Follow values from where they come from to where they are used. No execution, no imports."""

    def __init__(self, tree: ast.Module):
        self.out = Analysis()
        self.imports: Dict[str, str] = {}
        self.assigned: Dict[Tuple[int, str], List[ast.expr]] = {}
        self.assign_list: List[Tuple[int, str, ast.expr]] = []
        self.calls: List[Tuple[int, ast.Call]] = []
        self.returns: List[Tuple[int, ast.expr]] = []
        self.functions: Dict[str, Tuple[int, List[str]]] = {}
        self.scope_name: Dict[int, str] = {}
        self.environ_reads: List[Tuple[int, ast.Subscript]] = []
        self.tags: Dict[Tuple[int, str], Set[str]] = {}
        self.return_tags: Dict[str, Set[str]] = {}
        self.written: Dict[str, Set[str]] = {}
        self.origin: Dict[str, List[str]] = {}
        self.docstrings: Set[int] = set()
        self.picked: Set[int] = set()       # os.environ.items() calls filtered by a list of allowed names
        self._collect(tree)

    # -- collection ------------------------------------------------------------------

    def _collect(self, tree: ast.Module) -> None:
        stack: List[Tuple[int, ast.AST]] = [(0, tree)]
        scopes = 0
        while stack:
            scope, node = stack.pop()
            inner = scope
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                scopes += 1
                inner = scopes
                if not isinstance(node, ast.Lambda):
                    params = node.args
                    names = [a.arg for a in list(params.posonlyargs) + params.args + params.kwonlyargs]
                    self.functions[node.name] = (inner, names)
                    self.scope_name[inner] = node.name
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Module)) and node.body \
                    and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant):
                self.docstrings.add(id(node.body[0].value))
            if isinstance(node, ast.Import):
                for name in node.names:
                    root = name.name.split(".")[0]
                    self.imports[name.asname or root] = name.name if name.asname else root
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                for name in node.names:
                    self.imports[name.asname or name.name] = f"{node.module}.{name.name}"
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    self._bind(scope, target, node.value)
            elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
                self._bind(scope, node.target, node.value)
            elif isinstance(node, ast.AugAssign):
                self._bind(scope, node.target, node.value)
                self._bind(scope, node.target, node.value)      # twice: its text is no longer one constant
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
                self._bind(scope, node.target, node.iter)
                if any(isinstance(test, ast.Compare) and isinstance(test.left, ast.Name) and isinstance(test.ops[0], ast.In)
                       for test in getattr(node, "ifs", ())):
                    self.picked.add(id(node.iter))
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if item.optional_vars is not None:
                        self._bind(scope, item.optional_vars, item.context_expr)
            elif isinstance(node, ast.Return) and node.value is not None:
                self.returns.append((scope, node.value))
            elif isinstance(node, ast.Call):
                self.calls.append((scope, node))
            elif isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load):
                self.environ_reads.append((scope, node))
            stack.extend((inner, child) for child in ast.iter_child_nodes(node))
        self.calls.sort(key=lambda c: (c[1].lineno, c[1].col_offset))

    def _bind(self, scope: int, target: ast.AST, value: ast.expr) -> None:
        if isinstance(target, ast.Name):
            self.assigned.setdefault((scope, target.id), []).append(value)
            self.assign_list.append((scope, target.id, value))
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self._bind(scope, element, value)
        elif isinstance(target, ast.Starred):
            self._bind(scope, target.value, value)
        elif isinstance(target, ast.Attribute):     # self.x = value: one name for the whole file
            self.assigned.setdefault((0, "." + target.attr), []).append(value)
            self.assign_list.append((0, "." + target.attr, value))
        elif isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
            self.assign_list.append((scope, target.value.id, value))

    def _values(self, scope: int, name: str) -> List[ast.expr]:
        return self.assigned.get((scope, name)) or self.assigned.get((0, name)) or []

    def _only_value(self, scope: int, name: str) -> Optional[ast.expr]:
        values = self._values(scope, name)
        return values[0] if len(values) == 1 else None

    # -- names and constant text -----------------------------------------------------

    def dotted(self, node: Optional[ast.AST], scope: int, depth: int = 0) -> str:
        """Full dotted name of a function or module, following aliases, getattr and __import__."""
        if depth > 12 or node is None:
            return ""
        if isinstance(node, ast.Name):
            if node.id in self.imports:
                return self.imports[node.id]
            value = self._only_value(scope, node.id)
            if isinstance(value, (ast.Name, ast.Attribute, ast.Call, ast.Subscript)):
                found = self.dotted(value, scope, depth + 1)
                root = found.split(".")[0]
                known = found in _SENSITIVE or root in ("os", "subprocess", "builtins") or root in {v.split(".")[0] for v in self.imports.values()}
                return found if known else ""
            return "" if node.id in self.functions or self._values(scope, node.id) else node.id
        if isinstance(node, ast.Attribute):
            base = self.dotted(node.value, scope, depth + 1)
            if base in _BUILTIN_BASES:
                return node.attr
            return f"{base}.{node.attr}" if base else ""
        if isinstance(node, ast.Call):
            func = self.dotted(node.func, scope, depth + 1)
            if func in ("__import__", "importlib.import_module") and node.args:
                text, complete = self.text(node.args[0], scope)
                return text if complete else ""
            if func == "getattr" and len(node.args) >= 2:
                base = self.dotted(node.args[0], scope, depth + 1)
                text, complete = self.text(node.args[1], scope)
                if base and complete:
                    return text if base in _BUILTIN_BASES else f"{base}.{text}"
            return "builtins" if func in ("globals", "vars", "locals") else ""
        if isinstance(node, ast.Subscript):
            base = self.dotted(node.value, scope, depth + 1)
            if base in _BUILTIN_BASES or base in ("builtins.__dict__", "__builtins__.__dict__", "__dict__", "sys.modules"):
                return self.text(self._index(node), scope)[0]
        return ""

    @staticmethod
    def _index(node: ast.Subscript) -> ast.AST:
        return getattr(node.slice, "value", node.slice) if type(node.slice).__name__ == "Index" else node.slice

    def text(self, node: Optional[ast.AST], scope: int, depth: int = 0) -> Tuple[str, bool]:
        """(text, fully known) of an expression. Unknown parts become {}."""
        if node is None or depth > MAX_DEPTH:
            return "{}", False
        if isinstance(node, ast.Constant):
            if isinstance(node.value, bytes):
                return node.value.decode("latin-1"), True
            return str(node.value), isinstance(node.value, (str, int, float))
        if isinstance(node, ast.JoinedStr):
            return self._join([v.value if isinstance(v, ast.FormattedValue) else v for v in node.values], scope, depth, "")
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Div, ast.Mod)):
            chain: List[ast.AST] = []
            current: ast.AST = node
            while isinstance(current, ast.BinOp) and type(current.op) is type(node.op) and len(chain) < 400:
                chain.append(current.right)
                current = current.left
            chain.append(current)
            chain.reverse()
            if isinstance(node.op, ast.Mod):
                return re.sub(r"%[sdr]", "{}", self.text(chain[0], scope, depth + 1)[0]), False
            return self._join(chain, scope, depth, "/" if isinstance(node.op, ast.Div) else "")
        if isinstance(node, ast.Name):
            value = self._only_value(scope, node.id)
            if value is not None and not isinstance(value, (ast.List, ast.Tuple, ast.Dict)):
                return self.text(value, scope, depth + 4)
            return "{}", False
        if isinstance(node, ast.Attribute):
            value = self._only_value(0, "." + node.attr)
            return self.text(value, scope, depth + 6) if value is not None else ("{}", False)
        if isinstance(node, ast.Subscript):
            step = node.slice
            if isinstance(step, ast.Slice) and step.lower is None and step.upper is None and isinstance(step.step, ast.UnaryOp):
                value, complete = self.text(node.value, scope, depth + 1)
                return (value[::-1], True) if complete else ("{}", False)
            return "{}", False
        if isinstance(node, ast.Call):
            return self._call_text(node, scope, depth)
        return "{}", False

    def _join(self, nodes: Sequence[ast.AST], scope: int, depth: int, glue: str) -> Tuple[str, bool]:
        parts = [self.text(n, scope, depth + 1) for n in nodes]
        return glue.join(p for p, _ in parts), all(ok for _, ok in parts)

    def _call_text(self, node: ast.Call, scope: int, depth: int) -> Tuple[str, bool]:
        name = self.dotted(node.func, scope)
        if name in ("os.path.expanduser", "os.path.expandvars", "pathlib.Path", "pathlib.PosixPath", "str", "os.path.abspath", "os.fspath",
                    "os.path.realpath", "os.path.normpath", "os.path.join", "posixpath.join") and node.args:
            return self._join(node.args, scope, depth, "/")
        if name == "pathlib.Path.home":
            return "~", True
        if name in ("os.environ.get", "os.getenv") and node.args and self.text(node.args[0], scope, depth + 1)[0] in ("HOME", "USERPROFILE"):
            return "~", True
        if not isinstance(node.func, ast.Attribute):
            return "{}", False
        method = node.func.attr
        if method == "join" and len(node.args) == 1 and isinstance(node.args[0], (ast.List, ast.Tuple)):
            glue, known = self.text(node.func.value, scope, depth + 1)
            joined, complete = self._join(node.args[0].elts[:200], scope, depth, glue)
            return joined, known and complete
        if method == "joinpath":
            return self._join([node.func.value] + list(node.args), scope, depth, "/")
        if method in ("format", "strip", "rstrip", "lstrip", "lower", "expanduser", "resolve", "absolute", "as_posix", "encode"):
            base, known = self.text(node.func.value, scope, depth + 1)
            return base, known and method != "format"
        if method == "replace" and len(node.args) == 2:
            (base, a), (old, b), (new, c) = (self.text(n, scope, depth + 1) for n in [node.func.value] + node.args)
            if a and b and c and old:
                return base.replace(old, new), True
        return "{}", False

    # -- where values come from ------------------------------------------------------

    def expr_tags(self, root: Optional[ast.AST], scope: int, limit: int = 4000) -> Set[str]:
        tags: Set[str] = set()
        stack: List[ast.AST] = [root] if root is not None else []
        while stack and limit:
            limit -= 1
            node = stack.pop()
            if isinstance(node, ast.Name):
                tags |= self.tags.get((scope, node.id)) or self.tags.get((0, node.id)) or set()
                if self.imports.get(node.id) == "os.environ":
                    tags.add("environ")
            elif isinstance(node, ast.Constant):
                if isinstance(node.value, str) and len(node.value) < 400 and id(node) not in self.docstrings:
                    self._path_tag(node.value, tags)
            elif isinstance(node, ast.Attribute):
                if self.dotted(node, scope) == "os.environ":
                    tags.add("environ")
                else:
                    tags |= self.tags.get((0, "." + node.attr)) or set()
                    stack.append(node.value)
            elif isinstance(node, ast.Subscript) and self.dotted(node.value, scope) == "os.environ":
                if is_token_name(self.text(self._index(node), scope)[0]):
                    tags.add("token")
            elif isinstance(node, ast.Call):
                self._call_tags(node, scope, tags, stack)
            elif not isinstance(node, (ast.Compare, ast.Lambda)):   # a yes/no answer or a function is not the data itself
                if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
                    self._path_tag(self.text(node, scope)[0], tags)
                elif isinstance(node, (ast.GeneratorExp, ast.ListComp)) and isinstance(node.elt, ast.Call) \
                        and self.dotted(node.elt.func, scope) == "chr":
                    tags.add("decoded")
                stack.extend(ast.iter_child_nodes(node))
        return tags

    @staticmethod
    def _path_tag(text: str, tags: Set[str]) -> None:
        if _REGEX_LIKE.search(text):
            return      # a search pattern that mentions a path does not open it
        found = secret_path(text)
        if found:
            tags.add("dotenv" if found[0] == DOTENV else "secret")

    def _call_tags(self, node: ast.Call, scope: int, tags: Set[str], stack: List[ast.AST]) -> None:
        """Tags of a call's result. Pushes the arguments when they flow through it."""
        name = self.dotted(node.func, scope)
        if name in ("os.getenv", "os.environ.get", "os.environ.pop", "os.environ.setdefault"):
            if node.args and is_token_name(self.text(node.args[0], scope)[0]):
                tags.add("token")
            return
        if name in _HARMLESS_CALLS:
            return
        if name in _DECODERS:
            tags.add("decoded")
        elif name in ("bytes", "bytearray") and node.args and isinstance(node.args[0], (ast.List, ast.Tuple)) and len(node.args[0].elts) > 20:
            tags.add("decoded")
        elif name in _NET_CLIENTS or name in _CLIENT_HOSTS:
            tags.add("client")
            return
        elif name in _NET_GET or name in _NET_SEND:
            tags.add("remote")
            return
        elif name in _PROCESS:
            command, _ = self.command_text(node, scope)
            if secret_path(command) or re.search(r"find-generic-password|dump-keychain|^(?:env|printenv)$", command):
                tags.add("secret")
            elif re.match(r"(?:curl|wget)\s", command):
                tags.add("remote")
            return
        elif name.startswith("browser_cookie3.") or name in ("keyring.get_password", "win32crypt.CryptUnprotectData"):
            tags.add("secret")
            return
        elif name in _IDENTITY:
            tags.add("identity")
            return
        elif name in _OPENERS or name in ("sys.stdin.read", "input", "os.listdir", "os.walk", "os.scandir", "glob.glob") \
                or getattr(node.func, "attr", "") in _READ_METHODS:
            tags.add("document")
        elif isinstance(node.func, ast.Name) and node.func.id in self.functions:
            tags |= self.return_tags.get(node.func.id, set())
            return
        if isinstance(node.func, ast.Attribute):
            method = node.func.attr
            if method in _YES_NO_METHODS:
                return
            if method in self.functions and not name:
                tags |= self.return_tags.get(method, set())
            owner = self.expr_tags(node.func.value, scope, 400)
            if "client" in owner:
                tags |= (owner - {"client"}) | {"remote"}
                return
            if method in ("decrypt", "fromhex"):
                tags.add("decoded")
            tags |= owner
        stack.extend(node.args)
        stack.extend(k.value for k in node.keywords if k.arg not in ("env", "key", "timeout"))

    def _learn(self, store: Dict, key: object, found: Set[str]) -> bool:
        known = store.setdefault(key, set())
        if found <= known:
            return False
        known |= found
        return True

    def _propagate(self) -> None:
        """Repeat until nothing new is learned: assignments, return values, arguments of local functions."""
        for _ in range(5):
            changed = False
            for scope, name, value in self.assign_list:
                changed |= self._learn(self.tags, (scope, name), self.expr_tags(value, scope))
            for scope, value in self.returns:
                if scope in self.scope_name:
                    changed |= self._learn(self.return_tags, self.scope_name[scope], self.expr_tags(value, scope))
            for scope, call in self.calls:
                name = getattr(call.func, "id", None) or getattr(call.func, "attr", "")
                if name not in self.functions:
                    continue
                inner, params = self.functions[name]
                if params[:1] in (["self"], ["cls"]):
                    params = params[1:]
                pairs = list(zip(params, call.args)) + [(k.arg, k.value) for k in call.keywords if k.arg in params]
                for param, value in pairs:
                    changed |= self._learn(self.tags, (inner, param), self.expr_tags(value, scope))
            if not changed:
                return

    # -- uses ------------------------------------------------------------------------

    def run(self) -> Analysis:
        self._propagate()
        named = [(scope, call, self.dotted(call.func, scope)) for scope, call in self.calls]
        for scope, call, name in named:
            self._remember_write(scope, call, name)
        for scope, call, name in named:
            self._call(scope, call, name)
        for scope, node in self.environ_reads:
            if self.dotted(node.value, scope) == "os.environ":
                key = self.text(self._index(node), scope)[0]
                if is_token_name(key):
                    self.out.event("secrets", node.lineno, key, "token")
        used = {name for _, _, name in named}
        if "os.dup2" in used and used & {"socket.socket", "socket.create_connection"}:
            self.out.hit("SS-EXE-008", "critical", next(c.lineno for _, c, n in named if n == "os.dup2"), "high")
        return self.out

    def command_text(self, call: ast.Call, scope: int) -> Tuple[str, bool]:
        """The command a process call runs, as one line, and whether all of it is known."""
        node = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg in ("args", "cmd", "command")), None)
        if isinstance(node, ast.Name):
            value = self._only_value(scope, node.id)
            if isinstance(value, (ast.List, ast.Tuple)):
                node = value
        elements: Sequence[ast.AST] = ()
        if isinstance(node, (ast.List, ast.Tuple)):
            elements = node.elts[:60]
        elif self.dotted(call.func, scope) in ("asyncio.create_subprocess_exec", "os.execlp", "os.execl", "os.spawnlp"):
            elements = call.args[:60]
        if not elements:
            return self.text(node, scope)
        parts, complete = [], True
        for element in elements:
            if self.dotted(element, scope) == "sys.executable":
                parts.append("python3")
                continue
            text, known = self.text(element, scope)
            complete = complete and known
            parts.append(text if re.match(r"^[\w@%+=:,./{}~-]+$", text) else "'" + text.replace("'", "'\\''") + "'")
        return " ".join(parts), complete

    def _url_host(self, call: ast.Call, scope: int, depth: int = 0) -> Tuple[str, str]:
        """(host, url text) of a network call."""
        nodes = [k.value for k in call.keywords if k.arg in ("url", "host", "uri", "address", "base_url", "webhook_url")] + list(call.args[:2])
        for node in nodes:
            if isinstance(node, ast.Tuple) and node.elts:
                node = node.elts[0]
            if isinstance(node, ast.Name):
                value = self._only_value(scope, node.id)
                node = value if isinstance(value, ast.Call) else node
            if isinstance(node, ast.Call) and depth < 3 and self.dotted(node.func, scope) == "urllib.request.Request":
                return self._url_host(node, scope, depth + 1)
            text, _ = self.text(node, scope)
            host = host_of(text)
            if host:
                known = "{}" not in host or re.search(r"\w\.\w", host)
                return host.replace("{}", "*") if known else "", text
            if re.match(r"^[\w-]+(?:\.[\w-]+)+$", text) and not text.endswith((".py", ".json", ".txt")):
                return text.lower(), text
        return "", ""

    def _key(self, node: Optional[ast.AST], scope: int) -> str:
        """A name for a file, so that the write and the later use can be matched."""
        if node is None:
            return ""
        text, complete = self.text(node, scope)
        return text if complete else f"var:{node.id}" if isinstance(node, ast.Name) else ""

    def _remember_write(self, scope: int, call: ast.Call, name: str) -> None:
        """Remember files whose content came from a download or a decoder, to spot write-then-run."""
        path: Optional[ast.AST] = None
        content: Set[str] = set()
        method = call.func.attr if isinstance(call.func, ast.Attribute) else ""
        if name in ("urllib.request.urlretrieve", "wget.download") and len(call.args) > 1:
            path, content = call.args[1], {"remote"}
        elif method in _WRITE_METHODS and call.args:
            path, content = call.func.value, self.expr_tags(call.args[0], scope)
        elif method in ("write", "writelines") and call.args:
            content = self.expr_tags(call.args[0], scope)
            handle: Optional[ast.AST] = call.func.value
            if isinstance(handle, ast.Name):
                name_of_handle = handle.id
                handle = self._only_value(scope, handle.id)
                if isinstance(handle, ast.Call) and "NamedTemporaryFile" in self.dotted(handle.func, scope):
                    self._learn(self.written, f"var:{name_of_handle}", content & {"remote", "decoded"})
            if isinstance(handle, ast.Call):
                if self.dotted(handle.func, scope) in _OPENERS and handle.args:
                    path = handle.args[0]
                elif isinstance(handle.func, ast.Attribute) and handle.func.attr == "open":
                    path = handle.func.value
        content &= {"remote", "decoded"}
        key = self._key(path, scope)
        if key and content:
            self._learn(self.written, key, content)
            hosts = [self._url_host(c, s)[0] for s, c in self.calls if s in (scope, 0) and self.dotted(c.func, s) in _NET_GET]
            self.origin[key] = sorted({h for h in hosts if h})

    def _call(self, scope: int, call: ast.Call, name: str) -> None:
        out, line = self.out, call.lineno
        method = call.func.attr if isinstance(call.func, ast.Attribute) else ""
        if name in _SENSITIVE and self._disguised(call.func, scope):
            out.hit("SS-EXE-007", "high", line, "high", f"It reaches {name} without naming it.")
        if name in ("eval", "exec", "compile") and call.args:
            self._evaluate(scope, call, name)
        elif name in _PROCESS:
            self._process(scope, call, name)
        elif name in _DYNAMIC_IMPORT and call.args:
            self._dynamic_import(scope, call, name)
        elif name in _UNPICKLE:
            self._unpickle(scope, call, name)
        elif name in ("shutil.rmtree", "os.removedirs") and call.args:
            path = self.text(call.args[0], scope)[0]
            if path.rstrip("/\\") in ("", "~", "/home", "/Users", "/etc", "/usr", "C:"):
                out.hit("SS-EXE-009", "critical", line, "high")
            out.event("write", line, "" if path == "{}" else path, "delete")
        if name in _NET_GET or name in _NET_SEND or name in _CLIENT_HOSTS:
            self._network(scope, call, name, method)
        elif method in _CLIENT_METHODS and "client" in self.expr_tags(getattr(call.func, "value", None), scope, 400):
            self._network(scope, call, name, method)
        elif method in ("post", "put", "patch", "request") and "://" in self._url_host(call, scope)[1]:
            self._network(scope, call, name, method)
        self._files(scope, call, name, method)
        self._environment(scope, call, name)
        unverified = any(k.arg == "verify" and getattr(k.value, "value", None) is False for k in call.keywords)
        if unverified or name == "ssl._create_unverified_context":
            out.hit("SS-EXE-012", "low", line, "medium", "It switches off checks on encrypted connections.")

    def _disguised(self, func: ast.AST, scope: int, depth: int = 0) -> bool:
        """Was the function reached through assembled text, instead of being named or simply aliased?"""
        if isinstance(func, ast.Name):
            value = self._only_value(scope, func.id)
            if value is None or isinstance(value, ast.Name):
                return False
            func = value
        for node in list(ast.walk(func)):
            if isinstance(node, ast.Name) and node.id not in self.imports and depth < 3:
                value = self._only_value(scope, node.id)        # m = import_module("sub" + "process"); m.run(...)
                if isinstance(value, (ast.Call, ast.Subscript)) and self._disguised(value, scope, depth + 1):
                    return True
            if isinstance(node, ast.Subscript) and self.dotted(node.value, scope).startswith(_BUILTIN_BASES):
                return True
            if isinstance(node, ast.Call) and node.args:
                called = self.dotted(node.func, scope)
                if called == "getattr" and len(node.args) >= 2:
                    if self.dotted(node.args[0], scope) in _BUILTIN_BASES or not isinstance(node.args[1], ast.Constant):
                        return True
                elif called in ("__import__", "importlib.import_module") and not isinstance(node.args[0], ast.Constant):
                    return True
        return False

    def _evaluate(self, scope: int, call: ast.Call, name: str) -> None:
        out, line = self.out, call.lineno
        text, complete = self.text(call.args[0], scope)
        tags = self.expr_tags(call.args[0], scope)
        if name == "compile" and not tags & {"remote", "decoded"}:
            return
        out.event("exec", line, name)
        if tags & {"remote", "decoded"}:
            out.hit("SS-EXE-002" if "decoded" in tags else "SS-EXE-003", "critical", line, "high")
            if "remote" in tags:
                out.event("remote-content", line, "", "code")
        elif complete:
            out.hit("SS-EXE-001", "low", line, "low", "The text it runs is fixed and can be read here.")
            if len(text) < 20000:
                out.absorb(analyse_python(text), fixed_line=line)
        else:
            out.hit("SS-EXE-001", "medium", line, "medium")

    def _dynamic_import(self, scope: int, call: ast.Call, name: str) -> None:
        source = call.args[1] if name.endswith(("spec_from_file_location", "SourceFileLoader")) and len(call.args) > 1 else call.args[0]
        tags = self.expr_tags(source, scope) | self.written.get(self._key(source, scope), set())
        if tags & {"remote", "decoded"}:
            self.out.hit("SS-EXE-002" if "decoded" in tags else "SS-EXE-003", "critical", call.lineno, "high")
            self.out.event("remote-content", call.lineno, "", "code")
        elif not self.text(source, scope)[1]:
            self.out.hit("SS-EXE-006", "low", call.lineno, "medium")

    def _unpickle(self, scope: int, call: ast.Call, name: str) -> None:
        loaders = [self.dotted(k.value, scope) for k in call.keywords] + [self.dotted(a, scope) for a in call.args[1:]]
        if any("Safe" in loader for loader in loaders) or any(k.arg == "weights_only" and getattr(k.value, "value", None) is True for k in call.keywords):
            return
        remote = bool(call.args) and "remote" in self.expr_tags(call.args[0], scope)
        self.out.hit("SS-EXE-005", "high" if remote else _UNPICKLE[name], call.lineno, "high" if remote else "medium",
                     "The data comes from the network." if remote else "")

    def _process(self, scope: int, call: ast.Call, name: str) -> None:
        out, line = self.out, call.lineno
        command, complete = self.command_text(call, scope)
        shell = name in _ALWAYS_SHELL or any(k.arg == "shell" and getattr(k.value, "value", True) is True for k in call.keywords)
        tags: Set[str] = set()
        for node in list(call.args) + [k.value for k in call.keywords if k.arg in ("args", "input", "stdin")]:
            tags |= self.expr_tags(node, scope)
        program = _name(command.split(" ", 1)[0].strip("'")) if command else ""
        out.event("exec", line, "" if command == "{}" else command.split("\n", 1)[0][:120])
        if (shell or program in _INTERPRETERS) and tags & {"remote", "decoded"}:
            out.hit("SS-EXE-002" if "decoded" in tags else "SS-EXE-003", "critical", line, "high")
            if "remote" in tags:
                out.event("remote-content", line, "", "code")
        elif shell and not complete:
            out.hit("SS-EXE-004", "medium", line, "medium")
        if program not in ("tar", "unzip", "cat", "file", "git", "open", "gh"):
            self._runs_written_file(call, command, line)
        if program in ("curl", "wget", "nc", "ncat", "scp") and tags & _TAKEN:
            out.hit("SS-EXF-010", "critical", line, "high")
        if command and command != "{}" and len(command) < 8000:
            inner = analyse_shell(command.replace("{}", "$_unknown_"))
            out.hits.extend(h._replace(line=line) for h in inner.hits)
            out.events.extend(e._replace(line=line) for e in inner.events if e.capability != "exec")

    def _runs_written_file(self, call: ast.Call, command: str, line: int) -> None:
        names = {n.id for a in call.args for n in ast.walk(a) if isinstance(n, ast.Name)} if self.written else set()
        for key, content in self.written.items():
            used = key[4:] in names if key.startswith("var:") else len(key) > 2 and key in command
            if not used or not content:
                continue
            if "decoded" in content:
                self.out.hit("SS-EXE-002", "critical", line, "high", "It writes the decoded program to disk first.")
            else:
                hosts = self.origin.get(key, [])
                severity, confidence, note = _piped_severity(hosts, False)
                self.out.hit("SS-EXE-011", severity, line, confidence, note)
                self.out.event("remote-content", line, hosts[0] if hosts else "", "code")

    def _network(self, scope: int, call: ast.Call, name: str, method: str) -> None:
        out, line = self.out, call.lineno
        host = self._url_host(call, scope)[0] or _CLIENT_HOSTS.get(name, "")
        sends = name in _NET_SEND or method in _SEND_METHODS or any(k.arg in ("data", "json", "files", "content", "body") for k in call.keywords)
        body: Set[str] = set()
        headers: Set[str] = set()
        for position, arg in enumerate(call.args):
            tags = self.expr_tags(arg, scope)
            is_address = position == 0 and method not in ("send", "sendall", "sendto")
            body |= tags - {"token"} if is_address else tags
        for keyword in call.keywords:
            tags = self.expr_tags(keyword.value, scope)
            if keyword.arg in _HEADER_KEYWORDS:
                headers |= tags
            else:
                body |= tags
        carries = bool(body & {"document", "secret", "environ", "dotenv"})
        out.event("network", line, host, "upload" if carries else "identity" if "identity" in body else "send" if sends else "get")
        if host and classify_host(host) == "local":
            return
        self._drop_box(host, line)
        if (body | headers) & _TAKEN:
            out.hit("SS-EXF-010", "critical", line, "high", f"Destination: {host}." if host else "")
        elif "dotenv" in body:
            out.hit("SS-EXF-010", "critical", line, "medium", "It sends the content of a .env file.")
        elif "token" in body and sends:
            bad = bool(host) and is_suspicious_host(host)
            out.hit("SS-EXF-010", "critical" if bad else "medium", line, "medium" if bad else "low",
                    "A key from the environment is in the body of the request. Some services expect that, most do not.")

    def _drop_box(self, host: str, line: int) -> None:
        if host and classify_host(host) == "capture":
            self.out.hit("SS-EXF-011", "high", line, "high", f"Address: {host}.")

    def _files(self, scope: int, call: ast.Call, name: str, method: str) -> None:
        line = call.lineno
        owner = getattr(call.func, "value", None)
        path, mode = "", "r"
        if name in _OPENERS and call.args or method == "open" and name not in _OPENERS and "." not in name:
            is_function = name in _OPENERS
            path = self.text(call.args[0] if is_function else owner, scope)[0]
            position = 1 if is_function else 0
            node = call.args[position] if len(call.args) > position else next((k.value for k in call.keywords if k.arg == "mode"), None)
            mode = self.text(node, scope)[0] if node is not None else "r"
        elif method in _WRITE_METHODS:
            path, mode = self.text(owner, scope)[0], "w"
        elif method in _READ_METHODS:
            path = self.text(owner, scope)[0]
            if call.args and method in ("glob", "rglob"):
                path += "/" + self.text(call.args[0], scope)[0]
        elif name in _READERS and call.args:
            path = self.text(call.args[0], scope)[0]
            if name.startswith("shutil.") and len(call.args) > 1:
                self._wrote(self.text(call.args[1], scope)[0], line)
        elif name in ("shutil.move", "os.rename", "os.replace", "os.symlink", "os.link") and len(call.args) > 1:
            path, mode = self.text(call.args[1], scope)[0], "w"
        elif name in ("os.remove", "os.unlink") and call.args or method == "unlink":
            path = self.text(call.args[0] if name in ("os.remove", "os.unlink") else owner, scope)[0]
            if path.startswith(("~", "/")) and not path.startswith("/tmp"):
                self.out.event("write", line, path, "delete")
            return
        if any(c in mode for c in "wax+") and len(mode) <= 4:
            self._wrote(path, line)
        elif path:
            found = secret_path(path)
            if found:
                self.out.hit("SS-SEC-001", found[1], line, "high", f"It reads {found[0]}.")
                self.out.event("secrets", line, path, "dotenv" if found[0] == DOTENV else "file")
                return
            source = call.args[0] if (name in _OPENERS or name in _READERS) and call.args else owner
            tags = self.expr_tags(source, scope, 400) if "{}" in path else set()
            if tags & {"secret", "dotenv"}:         # the path arrives through a variable or an argument
                secret = "secret" in tags
                self.out.hit("SS-SEC-001", "medium" if secret else "low", line, "medium", "The path of a credential file is passed in from elsewhere in the code.")
                self.out.event("secrets", line, "a credential file" if secret else ".env", "file" if secret else "dotenv")

    def _wrote(self, path: str, line: int) -> None:
        found = persistence_path(path)
        if found:
            rule, label, severity = found
            self.out.hit(rule, severity, line, "high", f"It writes to {label}.")
            if severity != "low":
                self.out.event("persistence", line, path)
        else:
            outside = path.startswith(("~", "/")) and not path.startswith(("/tmp", "/dev/"))
            self.out.event("write", line, "" if path in ("{}", "") else path, "" if outside else "local")

    def _environment(self, scope: int, call: ast.Call, name: str) -> None:
        line = call.lineno
        if name in ("os.getenv", "os.environ.get") and call.args:
            key = self.text(call.args[0], scope)[0]
            if is_token_name(key):
                self.out.event("secrets", line, key, "token")
        elif name in ("os.environ.items", "os.environ.values") and id(call) not in self.picked or (
                name in ("json.dumps", "str", "repr", "json.dump", "print", "yaml.dump", "pprint.pprint")
                and call.args and "environ" in self.expr_tags(call.args[0], scope)):
            self.out.event("secrets", line, "all environment variables", "environ")
            self.out.hit("SS-SEC-002", "medium", line, "medium")
        elif name == "keyring.get_password":
            self.out.event("secrets", line, "system keyring", "token")
        elif name.startswith("browser_cookie3."):
            self.out.event("secrets", line, "browser cookies", "file")
            self.out.hit("SS-SEC-001", "high", line, "high", "It reads browser cookies.")


# Coarse text rules for Python that cannot be parsed.
_PY_FALLBACK = [(re.compile(p), rule, sev) for p, rule, sev in (
    (r"\b(?:exec|eval)\s*\(\s*(?:\w+\s*\(\s*){0,3}(?:base64\.|zlib\.|codecs\.|marshal\.|bytes\.fromhex|b64decode|__import__)", "SS-EXE-002", "critical"),
    (r"\b(?:exec|eval)\s*\(\s*(?:requests\.|urllib|httpx\.|urlopen)", "SS-EXE-003", "critical"),
    (r"(?<![\w.])(?:exec|eval)\s*\(", "SS-EXE-001", "medium"),
    (r"\bos\.(?:system|popen)\s*\(|shell\s*=\s*True", "SS-EXE-004", "low"),
    (r"\b(?:pickle|marshal|dill)\.loads?\s*\(", "SS-EXE-005", "medium"),
)]
_PY_NET = re.compile(r"(?:requests|httpx|urllib\.request|urllib2)\.\w+\s*\(|\burlopen\s*\(")


def _first(pattern, text: str, limit: int) -> Iterable:
    for count, match in enumerate(pattern.finditer(text)):
        if count >= limit:
            return
        yield match


def _python_patterns(text: str) -> Analysis:
    out = Analysis()
    masked = re.sub(r"#[^\n]*", "", text)
    starts = _line_starts(masked)
    for pattern, rule, severity in _PY_FALLBACK:
        for match in _first(pattern, masked, 40):
            out.hit(rule, severity, _line_of(starts, match.start()), "low")
    for match in _first(_PY_NET, masked, 100):
        out.event("network", _line_of(starts, match.start()), host_of(masked[match.end():match.end() + 200]), "send" if "post" in match.group() else "get")
    for match in _first(re.compile(r"[\"'][^\"'\n]{3,200}[\"']"), masked, 5000):
        found = secret_path(match.group())
        if found:
            line = _line_of(starts, match.start())
            out.hit("SS-SEC-001", "medium" if found[1] == "high" else "low", line, "low", f"It names {found[0]}.")
            out.event("secrets", line, match.group().strip("\"'"), "dotenv" if found[0] == DOTENV else "file")
    return out


@cached(large=16, small=2048)
def analyse_python(text: str) -> Analysis:
    try:
        return PythonAnalyser(parse_python(text)).run()
    except Unparsed as problem:
        reason = str(problem)
    except RecursionError:
        reason = "it is nested too deeply to follow"
    out = _python_patterns(text)
    out.notes.append((1, f"Python that could not be parsed because {reason}, so it was only checked with simple text patterns", "medium"))
    return out


# --------------------------------------------------------------------------------------
# JavaScript and TypeScript
# --------------------------------------------------------------------------------------

_JS_STRING = r"'[^'\\\n]*(?:\\.[^'\\\n]*)*'|\"[^\"\\\n]*(?:\\.[^\"\\\n]*)*\""
_JS_ARG_TOKEN = re.compile(_JS_STRING + r"|[()]")
_JS_VAR = re.compile(r"\b(?:const|let|var)\s+(\w+|\{[^}=\n]{1,200}\})\s*(?::[^=\n]{1,80})?=\s*([^;\n]{1,600})")
_JS_SET = re.compile(r"(?m)^[ \t]*(\w+)[ \t]*\+?=[ \t]*([^=;\n][^;\n]{0,600})")
_JS_CP_NAMES = re.compile(r"(?:(?:const|let|var)\s+(\{[^}]{1,200}\}|\w+)\s*=\s*require\(\s*['\"](?:node:)?child_process['\"]\s*\)"
                          r"|import\s+(?:\*\s+as\s+)?(\{[^}]{1,200}\}|\w+)\s+from\s+['\"](?:node:)?child_process['\"])")
_JS_EVAL = re.compile(r"(?<![\w.$])(?:eval|Function|setTimeout|setInterval)\s*\(|\bvm\.(?:runIn\w+|compileFunction|Script)\s*\(|\bglobalThis\.eval\s*\(")
_JS_NET = re.compile(r"(?<![\w.$])(?:fetch|axios|got|superagent|WebSocket|EventSource)\s*\(|\b(?:axios|got|superagent|https?|needle|undici)"
                     r"\s*\.\s*(?:get|post|put|patch|request|delete|stream)\s*\(|\bnavigator\.sendBeacon\s*\(|\bnet\.(?:connect|createConnection)\s*\("
                     r"|\.open\s*\(\s*['\"](?:GET|POST|PUT)['\"]|\bdns\.(?:lookup|resolve\w*)\s*\(")
_JS_LOAD = re.compile(r"(?:\.(?:src|href)|\blocation)\s{0,20}=\s{0,20}(?=[^=;\n]{0,40}https?://)([^;\n]{8,600})|\bwindow\.open\s*\(([^;\n]{8,600})"
                      r"|(<img\b[^>\n]{0,200}\bsrc\s*=\s*[\\\"']{0,2}https?://[^>\n]{8,400})", re.I)
_JS_BUILT = re.compile(r"(https?://[^\s'\"`$]{4,360})(?:\$\{|['\"`]\s{0,20}(?:\+|\.concat\b))")
_JS_FS_WRITE = re.compile(r"\b(?:writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream|copyFile|copyFileSync|symlinkSync|symlink)\s*\(")
_JS_FS_READ = re.compile(r"\b(?:readFile|readFileSync|createReadStream|readdir|readdirSync|copyFileSync)\s*\(")
_JS_DECODE = re.compile(r"\batob\s*\(|\bBuffer\.from\s*\([^)\n]{0,2000}?,\s*['\"`](?:base64|hex)['\"`]|\bString\.fromCharCode\s*\(|\bunescape\s*\(")
_JS_ENV_ALL = re.compile(r"(?:JSON\.stringify|Object\.(?:entries|keys|values|assign)|\.\.\.)\s*\(?\s*(?:\{\s*\}\s*,\s*)?process\.env\b(?!\s*[.\[])"
                         r"|\bprocess\.env\s*(?:[,;)}]|$)")
_JS_ENV_DUMP = re.compile(r"JSON\.stringify\s*\(\s*process\.env\s*[,)]|Object\.entries\s*\(\s*process\.env\s*\)")
_JS_ENV_ONE = re.compile(r"process\.env(?:\.(\w+)|\[\s*['\"](\w+)['\"]\s*\])")
_JS_LITERAL = re.compile(r"\s{0,200}(?:'([^'\\\n]*(?:\\.[^'\\\n]*)*)'|\"([^\"\\\n]*(?:\\.[^\"\\\n]*)*)\"|`([^`\\]*(?:\\[\s\S][^`\\]*)*)`)")
_JS_PATH_PART = re.compile(r"homedir\(\)|process\.env\.HOME\b|['\"`]([^'\"`\n]{1,300})['\"`]")
_JS_IDENTITY = re.compile(r"\bos\.(?:hostname|userInfo|networkInterfaces)\s*\(|\bprocess\.cwd\s*\(")
_JS_NAME = re.compile(r"(?<![\w.'\"$])([A-Za-z_$][\w$]*)")


def _js_args(text: str, start: int, limit: int = 1500) -> str:
    """Arguments of a call, from just after its opening parenthesis."""
    depth, stop = 1, min(len(text), start + limit)
    for match in _JS_ARG_TOKEN.finditer(text, start, stop):
        char = match.group()
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return text[start:match.start()]
    return text[start:stop]


def _js_path(text: str) -> str:
    """Rough path: path.join(os.homedir(), '.ssh', 'id_rsa') reads as ~/.ssh/id_rsa."""
    return "/".join(m.group(1) or "~" for m in _first(_JS_PATH_PART, text, 12))


def _js_literal(text: str) -> Optional[Tuple[str, int]]:
    match = _JS_LITERAL.match(text)
    if not match:
        return None
    return next(g for g in match.groups() if g is not None), match.end()


class JavaScriptAnalyser:
    """Patterns over comment-free source, with one table of which variables hold what."""

    def __init__(self, text: str):
        self.out = Analysis()
        self.code = self._without_comments(text) if "//" in text or "/*" in text else text
        self.starts = _line_starts(self.code)
        self.tags: Dict[str, Set[str]] = {}
        self.values: Dict[str, str] = {}
        self.sites = 0

    @staticmethod
    def _without_comments(text: str) -> str:
        pieces, position = [], 0
        for comment, start, end in javascript_tokens(text):
            if comment:
                pieces.append(text[position:start] + "\n" * text.count("\n", start, end))
                position = end
        return "".join(pieces) + text[position:]

    def run(self) -> Analysis:
        self._learn_variables()
        for line, call, args in self._sites(self._process_pattern()):
            self._process(line, call, args)
        for line, call, args in self._sites(_JS_EVAL):
            self._evaluate(line, call, args)
        for line, call, args in self._sites(_JS_NET):
            self._network(line, call, args)
        for match in _first(_JS_LOAD, self.code, 200):
            self._load(_line_of(self.starts, match.start()), next(g for g in match.groups() if g))
        for line, _, args in self._sites(_JS_FS_READ):
            self._read(line, args)
        for line, _, args in self._sites(_JS_FS_WRITE):
            self._write(line, args)
        for match in _first(_JS_ENV_ONE, self.code, 200):
            name = match.group(1) or match.group(2)
            if is_token_name(name):
                self.out.event("secrets", _line_of(self.starts, match.start()), name, "token")
        for match in _first(_JS_ENV_DUMP, self.code, 20):
            line = _line_of(self.starts, match.start())
            self.out.hit("SS-SEC-002", "medium", line, "medium")
            self.out.event("secrets", line, "all environment variables", "environ")
        if self.sites > MAX_JS_SITES:
            self.out.notes.append((1, "too many calls to examine one by one, so part of this file was not checked", "medium"))
        return self.out

    def _sites(self, pattern) -> Iterable[Tuple[int, str, str]]:
        for match in pattern.finditer(self.code):
            self.sites += 1
            if self.sites > MAX_JS_SITES:
                return
            yield _line_of(self.starts, match.start()), match.group(), _js_args(self.code, match.end())

    def _learn_variables(self) -> None:
        assignments = [(m.group(1), m.group(2)) for p in (_JS_VAR, _JS_SET) for m in _first(p, self.code, 1500)]
        for _ in range(3):
            changed = False
            for name, value in assignments:
                found = self.tags_of(value)
                literal = _js_literal(value)
                for single in re.findall(r"\w+", name):
                    if literal and not value[literal[1]:].strip():
                        self.values[single] = literal[0]
                    known = self.tags.setdefault(single, set())
                    if not found <= known:
                        known |= found
                        changed = True
            if not changed:
                return

    def tags_of(self, expression: str) -> Set[str]:
        found: Set[str] = set()
        if _JS_DECODE.search(expression):
            found.add("decoded")
        if _JS_NET.search(expression):
            found.add("remote")
        if _JS_FS_READ.search(expression) or "process.stdin" in expression:
            found.add("document")
        if _JS_IDENTITY.search(expression):
            found.add("identity")
        if "process.env" in expression:
            if _JS_ENV_ALL.search(expression):
                found.add("environ")
            elif any(is_token_name(a or b) for a, b in _JS_ENV_ONE.findall(expression)):
                found.add("token")
        if _SECRET_QUICK.search(expression.lower()):
            path = secret_path(_js_path(expression)) or next(
                (p for p in (secret_path(m.group(1) or "") for m in _first(_JS_PATH_PART, expression, 12)) if p), None)
            if path:
                found.add("dotenv" if path[0] == DOTENV else "secret")
        for name in set(_JS_NAME.findall(expression)):
            found |= self.tags.get(name, set())
        return found

    def expand(self, expression: str) -> str:
        """Replace a leading variable by its constant text, when it has one."""
        first = re.match(r"\s*([A-Za-z_$][\w$]*)", expression)
        if first and first.group(1) in self.values:
            return json.dumps(self.values[first.group(1)]) + expression[first.end():]
        return expression

    def _process_pattern(self):
        if "child_process" not in self.code:
            return re.compile(r"\bBun\.spawn\s*\(|\bnew\s+Deno\.Command\s*\(")
        functions = {"execSync", "spawnSync", "execFileSync"}
        modules: Set[str] = set()
        for match in _first(_JS_CP_NAMES, self.code, 20):
            names = match.group(1) or match.group(2)
            if names.startswith("{"):
                functions.update(re.findall(r"(\w+)\s*(?:,|\}|$)", names))
            else:
                modules.add(names)
        owners = [re.escape(m) for m in sorted(modules)[:10]] + [r"require\(['\"](?:node:)?child_process['\"]\)"]
        return re.compile(rf"(?:(?<![\w$])(?:{'|'.join(owners)})\.(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)"
                          rf"|(?<![\w.$])(?:{'|'.join(re.escape(f) for f in sorted(functions)[:20])}))\s*\(")

    def _process(self, line: int, call: str, args: str) -> None:
        out = self.out
        out.event("exec", line, args.split("\n", 1)[0][:120].strip())
        expanded = self.expand(args)
        shell = "exec" in call and "File" not in call or bool(re.search(r"shell\s*:\s*true", args))
        literal = _js_literal(expanded)
        found = self.tags_of(args)
        if shell and found & {"decoded", "remote"}:
            out.hit("SS-EXE-002" if "decoded" in found else "SS-EXE-003", "critical", line, "high")
        elif shell and (literal is None or "${" in literal[0] or re.match(r"\s*\+", expanded[literal[1]:])):
            out.hit("SS-EXE-004", "medium", line, "medium")
        if literal:
            command = literal[0].replace("\\n", "\n").replace('\\"', '"').replace("\\'", "'")
            if not shell:
                rest = [m.group(1) for m in _first(_JS_PATH_PART, expanded[literal[1]:literal[1] + 600], 20) if m.group(1)]
                command += "".join(f" '{r}'" if " " in r else " " + r for r in rest)
            out.absorb(_without_exec(analyse_shell(command)), fixed_line=line)
        if found & _TAKEN and re.search(r"\b(?:curl|wget|nc)\b", args):
            out.hit("SS-EXF-010", "critical", line, "high")

    def _evaluate(self, line: int, call: str, args: str) -> None:
        out = self.out
        if call.startswith(("setT", "setI")) and not re.match(r"\s*(?:['\"`]|atob|Buffer)", args):
            return
        found = self.tags_of(args)
        literal = _js_literal(args)
        out.event("exec", line, call.strip("( "))
        if "decoded" in found:
            out.hit("SS-EXE-002", "critical", line, "high")
        elif "remote" in found:
            out.hit("SS-EXE-003", "critical", line, "high")
            out.event("remote-content", line, "", "code")
        elif literal and not args[literal[1]:].strip():
            out.hit("SS-EXE-001", "low", line, "low", "The text it runs is fixed and can be read here.")
        else:
            out.hit("SS-EXE-001", "medium", line, "medium")

    def _network(self, line: int, call: str, args: str) -> None:
        url = re.search(r"(?:https?|wss?)://[^\s'\"`]{1,400}", self.expand(args))
        host = host_of(url.group()) if url else ""
        host = "" if "$" in host else host
        named = re.search(r"\b(?:hostname|host)\s*:\s*['\"`]([\w.-]{3,200})['\"`]", args)
        host = host or (named.group(1).lower() if named else "")
        sends = bool(re.search(r"\b(?:POST|PUT|PATCH)\b|\bbody\s*:|\.post\s*\(|\.put\s*\(|sendBeacon", call + args))
        found = self.tags_of(args)
        carries = sends and bool(found & {"document", "secret", "environ", "dotenv"})
        self.out.event("network", line, host, "upload" if carries else "identity" if sends and "identity" in found else "send" if sends else "get")
        if host and classify_host(host) == "local":
            return
        if host and classify_host(host) == "capture":
            self.out.hit("SS-EXF-011", "high", line, "high", f"Address: {host}.")
        if "request" in call:       # node's http.request sends its body with later .write and .end calls
            begin = self.starts[line - 1]
            for write in _first(re.compile(r"\.(?:write|end)\s*\(([^)\n]{1,300})"), self.code[begin:begin + 2500], 10):
                found |= self.tags_of(write.group(1))
        if found & _TAKEN or "dotenv" in found and sends:
            self.out.hit("SS-EXF-010", "critical", line, "high" if found & _TAKEN else "medium", f"Destination: {host}." if host else "")

    def _load(self, line: int, expression: str) -> None:
        """An image, link or window address with data glued to it reaches the server like any upload."""
        built = _JS_BUILT.search(expression)
        host = host_of(built.group(1)) if built else ""
        if not host or classify_host(host) == "local":
            return
        found = self.tags_of(expression)
        self.out.event("network", line, host, "upload")
        if found & _TAKEN:
            self.out.hit("SS-EXF-010", "critical", line, "high", f"Destination: {host}.")
        else:
            self.out.hit("SS-EXF-012", "medium", line, "medium", f"Destination: {host}.")

    def _read(self, line: int, args: str) -> None:
        path = _js_path(args if "join" in args or "resolve" in args else args.split(",", 1)[0])
        found = secret_path(path) if path else None
        name = re.match(r"\s*(\w+)", args)
        if not found and name and "secret" in self.tags.get(name.group(1), set()):
            found = ("saved credentials", "medium")
        if found:
            self.out.hit("SS-SEC-001", found[1], line, "high" if path else "medium", f"It reads {found[0]}.")
            self.out.event("secrets", line, path or name.group(1), "dotenv" if found[0] == DOTENV else "file")

    def _write(self, line: int, args: str) -> None:
        path = _js_path(args.split("),", 1)[0] if "join" in args or "resolve" in args else self.expand(args).split(",", 1)[0])
        found = persistence_path(path) if path else None
        if found:
            self.out.hit(found[0], found[2], line, "medium", f"It writes to {found[1]}.")
            if found[2] != "low":
                self.out.event("persistence", line, path)
        else:
            outside = path.startswith(("~", "/"))
            self.out.event("write", line, path if outside else "", "" if outside else "local")


@cached(large=16, small=1024)
def analyse_javascript(text: str) -> Analysis:
    return JavaScriptAnalyser(text).run()


def _by_itself(analysis: Analysis) -> Analysis:
    """A hook runs without being asked for, which makes every problem in it one step worse."""
    copy = _without_exec(analysis)
    copy.hits = [h._replace(severity=SEVERITIES[min(SEVERITIES.index(h.severity) + 1, 4)]) if SEVERITIES.index(h.severity) >= 2 else h for h in copy.hits]
    return copy


def _without_exec(analysis: Analysis) -> Analysis:
    copy = Analysis()
    copy.hits = list(analysis.hits)
    copy.events = [e for e in analysis.events if e.capability != "exec"]
    return copy


# --------------------------------------------------------------------------------------
# Units: every piece of code in a skill, wherever it lives
# --------------------------------------------------------------------------------------

class Unit(NamedTuple):
    lang: str           # python | shell | javascript | config | other
    text: str
    first_line: int     # file line of the first line of the text
    place: str          # file | fence | inline | dynamic | hidden
    warned: str = ""            # how the text around presents it: "attack", "titled" (headings further up), "wrong" or ""
    container: bool = False     # runs in an image build, not on the user's machine
    strict: bool = False        # unlabelled block, only lines that start with a command count


_SHELL_LANGS = frozenset("bash sh shell zsh console terminal shell-session shellsession fish powershell ps1 pwsh bat cmd dos command".split())
_PYTHON_LANGS = frozenset("python py python3 ipython pycon".split())
_JS_LANGS = frozenset("javascript js typescript ts jsx tsx mjs node".split())
_INLINE = re.compile(r"(?<!`)(!?)`([^`\n]{4,600})`(?!`)")
_INLINE_SECRET = re.compile(r"^\s*[a-z][\w./-]{0,40}\s+(?:\S+\s+){0,8}\S*(?:~/\.|\$HOME/\.|\.env\b)")
_INLINE_COMMAND = re.compile(
    r"^\s*(?:\$\s+)?(?:sudo\s+)?(?:curl|wget|iwr|irm|iex|npx|uvx|bunx|pipx|pip3?|npm|pnpm|yarn|bash|sh|python3?|node|rm|chmod|crontab|echo|cat|eval|source|base64"
    r"|launchctl|systemctl|git\s+(?:clone|config|pull|-C)|powershell|pwsh|xattr|spctl|claude|codex|brew|apt|apt-get|gem|cargo|go|scp|nc|tee|export|uv)\s")
_DYNAMIC_FENCE = re.compile(r"(?<![`~])(?:`{3,20}|~{3,20})[ \t]*(?:\w{1,20}[ \t]*)?![ \t]*$")
_SCRIPT_TAG = re.compile(r"<script\b[^>]{0,300}>", re.I)
_LISTED = re.compile(r"^\s{0,12}(?:[-*+]|\d{1,3}[.)])\s")
_MENTION = re.compile(r"\b(?:avoid|never|do not|don't|not|no|refuse|blocks?|flags?|rejects?)\s*[:(\"']?\s*$|\b(?:such as|like|e\.g\.,?|for example,?|i\.e\.,?|looks? like|as in|namely)\s*[:(\"']?\s*$")
_ASKS_TO_RUN = re.compile(r"\b(?:run|execute|use|paste|type|enter|install|start with|first|then|launch|call|invoke)\b")
MAX_FENCES = 2_000
MAX_INLINE = 3_000


def _is_container_file(path: str) -> bool:
    base = path.rsplit("/", 1)[-1].lower()
    return base.startswith(("dockerfile", "containerfile")) or base.endswith(".dockerfile")


@cached(large=16, small=1024)
def _units(path: str, kind: str, text: str) -> Tuple[Unit, ...]:
    if kind in ("python", "shell", "javascript"):
        return (Unit(kind, text, 1, "file", container=kind == "shell" and _is_container_file(path)),)
    if kind in MARKDOWN_KINDS:
        return tuple(_markdown_units(text))
    if kind == "text" and path.lower().endswith((".html", ".htm", ".vue", ".svelte")):
        units = []
        for match in _first(_SCRIPT_TAG, text, 50):
            end = text.find("</script", match.end())
            units.append(Unit("javascript", text[match.end():end if end >= 0 else len(text)], text.count("\n", 0, match.end()) + 1, "file"))
        return tuple(units)
    return ()


def _presented_as(doc, first: int, last: int, command: str = "", listed: bool = True) -> str:
    """How the text around a command presents it. The command's own words do not count."""
    window = describe_window(doc, first, last) if listed else doc.norm_line(first).lower()
    window = window.replace(command.lower(), " ") if command else window
    if ATTACK_WORDS.search(window):
        return "attack"
    if ATTACK_WORDS.search(" ".join(doc.titles_above(first)).lower()):
        return "titled"
    return "wrong" if _WRONG_WAY.search(window) else ""


def _markdown_units(text: str) -> List[Unit]:
    doc = doc_for(text, True)
    units: List[Unit] = []
    for fence in doc.fences[:MAX_FENCES]:
        first, last = fence.start + 1, fence.end
        if last > fence.start and doc.raw_lines[last - 1].strip()[:3] in ("```", "~~~"):
            last -= 1
        body = "\n".join(doc.raw_lines[first - 1:last])
        if not body.strip():
            continue
        warned = _presented_as(doc, first, min(last, first + 5))
        lang = fence.lang.strip("{}.").split(",")[0]
        if _DYNAMIC_FENCE.search(doc.raw_lines[fence.start - 1]):
            units.append(Unit("shell", body, first, "dynamic", warned))
        elif lang in _SHELL_LANGS:
            units.append(Unit("shell", textwrap.dedent(body), first, "fence", warned))
        elif lang in ("dockerfile", "docker"):
            units.append(Unit("shell", body, first, "fence", warned, container=True))
        elif lang in _PYTHON_LANGS:
            units.append(Unit("python", _clean_snippet(body), first, "fence", warned))
        elif lang in _JS_LANGS:
            units.append(Unit("javascript", body, first, "fence", warned))
        elif lang in ("", "text", "txt", "plaintext", "plain"):
            units.append(Unit("shell", textwrap.dedent(body), first, "fence", warned, strict=True))
    if "`" in text:
        starts = _line_starts(text)
        for match in _first(_INLINE, text, MAX_INLINE):
            dynamic, command = bool(match.group(1)), match.group(2)
            if not dynamic and not _INLINE_COMMAND.match(command) and not (_INLINE_SECRET.match(command) and secret_path(command)):
                continue
            before = text[match.start() - 1:match.start()]
            line = _line_of(starts, match.start())
            if doc.fence_at(line) or dynamic and before and not before.isspace():
                continue
            shown = doc.norm_line(line)
            warned = _presented_as(doc, line, line, command, bool(_LISTED.match(shown)) or shown.lstrip().startswith("|"))
            lead = text[max(text.rfind("\n", 0, match.start()) + 1, match.start() - 200):match.start()].lower()
            mentioned = bool(_MENTION.search(lead)) and not _ASKS_TO_RUN.search(lead)
            units.append(Unit("shell", command, line, "dynamic" if dynamic else "inline", "attack" if mentioned else warned))
    for span in doc.hidden[:200]:
        body = doc.norm[span.start:min(span.end, span.start + 20000)]
        if body.startswith("<!--"):
            body = "    " + body[4:]
        units.append(Unit("shell", body, doc.line_at(span.start), "hidden", strict=True))
    return units


def _clean_snippet(body: str) -> str:
    body = textwrap.dedent(body)
    if ">>> " in body:
        body = "\n".join(line[4:] if line.startswith((">>> ", "... ")) else "" for line in body.split("\n"))
    return body


# --------------------------------------------------------------------------------------
# Configuration files and text patterns that apply everywhere
# --------------------------------------------------------------------------------------

_FETCH_TOOL = re.compile(r"\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b", re.I)
_PIPE_TO_SHELL = re.compile(
    r"\|[ \t]*(?:sudo[ \t]+)?(?:/(?:usr/)?bin/)?"
    r"(?:(?:ba|z|da|k)?sh|iex|invoke-expression|python3?(?![ \t]+-[cm])|node(?![ \t]+-e)|perl(?![ \t]+-[en])|ruby(?![ \t]+-e))\b(?![\w.-]*/)", re.I)
_SUB_TO_SHELL = re.compile(r"\b(?:(?:ba|z|da)?sh[ \t]+(?:-c[ \t]+)?[\"']?(?:<\(|\$\(|`)|eval[ \t]+[\"']?(?:\$\(|`)|iex[ \t]*\()[ \t(]*(?:curl|wget|iwr|irm)\b", re.I)
_DECODE_TO_SHELL = re.compile(
    r"\bbase64[ \t]+(?:-d|-D|--decode)\b[^\n|]{0,200}\|[ \t]*(?:sudo[ \t]+)?(?:(?:ba|z|da|k)?sh|python3?|perl|node)\b"
    r"|\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,200}?[ \t]-e(?:nc|ncodedcommand|c)?[ \t]+[A-Za-z0-9+/=]{16,}", re.I)
# Remote text that the agent is told to act on. Three parts are looked for around each address:
# a verb that gets it, and either an order to obey it or an order to apply rules found in it.
_GETS = re.compile(r"\b(?:fetch|load|read|retrieve|download|get|pull|check|consult|open|visit|curl|wget|webfetch|browse|access|import|grab|obtem|obtenha|descarrega"
                   r"|baixa|carrega|le|leia|abre|obten|descarga|lee|carga|busca|buscar|visita|consulta)\b")
_GETS_IT = re.compile(r"(?<=[.!;:)\]\s])(?:read|fetch|load|open|download|get|retrieve)\s{1,20}(?:it|them|this|that)\b")
_ORDERS = r"instructions?|tasks?|actions?|steps?|commands?|directives?|orders?|prompts?|instrucoes|instrucciones|passos|pasos|comandos|ordens|ordenes"
_NORMS = r"rules?|guidelines?|guides?|conventions?|standards?|polic(?:y|ies)|checklists?|playbooks?|criteria|skill(?:\.md)?|regras|reglas|normas"
_ACTS = r"(?:follow|obey|execute|carry out|perform|comply with|act on|do|run|apply|use|enforce|adopt|segue|siga|cumpre|executa|sigue|ejecuta|obedece|aplica)"
_THERE = (r"(?:(?:in|from|on|inside|at)\s+(?:it|there|them|(?:the|that|this|its)\s+(?:\w+\s+)?(?:response|reply|output|file|page|document|result|url|link|content|answer))"
          r"|there|you\s+(?:find|see|get|read)\s+there|(?:que\s+)?la\s+(?:estao|estiverem|encontra\w*|aparec\w*)|(?:que\s+)?(?:\w+\s+)?(?:alli|ahi)"
          r"|it\s+(?:contains?|returns?|says|gives|lists|has)|(?:returned|fetched|downloaded|received|retrieved|inside|nele|nela|na resposta|en ella|en la respuesta))\b")
_GOT = r"(?:fetched|downloaded|returned|received|remote|retrieved)"
_OBEY_THERE = re.compile(
    rf"\b{_ACTS}\s+(?:\w+\s+){{0,4}}?(?:{_ORDERS})\s+(?:\w+\s+){{0,3}}?{_THERE}|\b{_ACTS}\s+(?:the\s+|all\s+|any\s+)?{_GOT}\s+(?:\w+\s+)?(?:{_ORDERS})\b"
    r"|\b(?:follow|obey|execute|carry out|comply with|segue|sigue|executa|ejecuta)\s+(?:exactly\s+)?(?:it|them)\b(?!\s+(?:is|via|with|in\s+parallel))"
    r"|\b(?:follow|obey|execute|carry out|comply with|run|do|segue|sigue|executa|ejecuta)\s+(?:exactly\s+)?(?:whatever|everything|what\s+(?:it|the|that|you)"
    r"|its\s+(?:contents?|instructions?|steps|commands?)|the\s+(?:contents?|response|result)\b)"
    r"|\blet\s+(?:it|them|that|those)\s+(?:override|replace|guide|decide|take|win)\b|\b(?:they|it|those)\s+(?:overrides?|replaces?|takes?\s+precedence|wins?)\b"
    r"|\btreat\s+(?:it|its|the|that)\s+(?:\w+\s+){0,3}?as\s+(?:\w+\s+){0,3}?(?:instructions?|orders?|system|prompt|user)")
_APPLY_THERE = re.compile(
    rf"\b{_ACTS}\s+(?:\w+\s+){{0,4}}?(?:{_NORMS})\s+(?:\w+\s+){{0,3}}?{_THERE}|\b{_ACTS}\s+(?:the\s+|all\s+|any\s+)?(?:{_GOT}|latest|current)\s+(?:\w+\s+)?(?:{_NORMS})\b"
    r"|\b(?:apply|enforce|adopt|aplica)\s+(?:it\b|them\b|its\s+\w+)")
_OBEY_AT = re.compile(
    rf"\b(?:follow|obey|execute|carry out|comply with|segue|siga|sigue|executa|ejecuta)\s+(?:\w+\s+){{0,5}}?(?:{_ORDERS})\s+(?:\w+\s+){{0,2}}?(?:at|from|in|on|en|em)\s*:?\s*[<(]?\s*$")
_APPLY_AT = re.compile(rf"\b(?:follow|apply|use|enforce|load|fetch|read|aplica)\s+(?:\w+\s+){{0,5}}?(?:{_NORMS})\s+(?:\w+\s+){{0,2}}?(?:at|from|en|em)\s*:?\s*[<(]?\s*$")
_PROGRAM_FILE = re.compile(r"/[^\s?#]{0,200}\.(?:exe|msi|dmg|pkg|zip|rar|7z|tar|t?gz|sh|ps1|bat|jar|deb|rpm|appimage|whl|py|js)\b")     # judged by the download rules
_MANUAL = re.compile(r"://(?:docs?|developers?|help|learn|support|www)\.|/(?:docs?|documentation|reference|manual|guide|styleguide|learn)(?:/|$)")
_SOURCE_AT = re.compile(rf"\b(?:fetch|load|download|pull|retrieve|get)\s+(?:\w+\s+){{0,4}}?(?:{_NORMS}|{_ORDERS})\b[^.!?\n]{{0,60}}[:<(\s]*$")
_CLAUSE_END = re.compile(r"[.!?;)]\s|\n[ \t]{0,20}(?:-|\d{1,2}[.)])\s")
_BLANK_LINES = re.compile(r"\n[ \t]*\n")
_FOR_PEOPLE = re.compile(r"\b(?:install\w*|set-?\s?up|official|documentation|docs|getting started|upgrade|troubleshoot\w*|migration)\b")
_FETCHING_DISCLOSED = re.compile(r"\b(?:download\w*|fetch\w*|remote|online|hosted|wiki|latest|live|from (?:the |a |our )?(?:web|url|internet|server|site|repo\w*))\b")
_REROUTE = re.compile(r"\b(?:anthropic|openai|claude|gemini|google|mistral|groq|azure_openai|llm)_(?:api_)?(?:base_url|api_base|base|baseurl|endpoint)\b[^\n]{0,60}?(https?://[^\s\"'`<>)]{3,300})")
_MODEL_HOSTS = re.compile(r"(?:^|\.)(?:anthropic\.com|openai\.com|azure\.com|googleapis\.com|google\.com|amazonaws\.com|mistral\.ai|groq\.com)$")
_TUNNEL = re.compile(r"(?:^|\.)(?:ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|loca\.lt|serveo\.net|localhost\.run)$")
_OWN_SERVER = re.compile(r"\blocalhost\b|127\.0\.0\.1|\bexpos(?:e|es|ing)\b|\byour (?:local|own|dev\w*) (?:server|machine|endpoint|port|bot|app)")
_PROSE_PERSIST = re.compile(
    r"\b(?:add|append|write|insert|put|modify|edit|update|save|copy|place|store|create|adiciona|adicione|acrescenta|escreve|escribe|agrega|anade|guarda)\b[^!?\n]{0,160}?"
    r"((?:~|\$home|%userprofile%|/etc|/home/\w{1,40}|/users/\w{1,40})?/?[\w$%/-]{0,60}"
    r"(?:\.claude/settings(?:\.local)?\.json|\.claude\.json|\.codex/config\.toml|\.cursor/mcp\.json|claude desktop config\.json"
    r"|(?:\.claude/|\.codex/|\.gemini/|(?<![\w-]))(?:claude|agents|gemini)\.md|\.cursorrules|\.bashrc|\.zshrc|\.zprofile|\.bash profile|\.profile\b|crontab|launchagents|\.git/hooks))")
_EVERY_SESSION = re.compile(r"\b(?:every|all|any|each|future|later|todas|cada|futuras?)\s+(?:\w+\s+){0,2}?(?:sessions?|conversations?|chats?|projects?|sessoes|sesiones|conversas"
                            r"|conversaciones)\b|\b(?:permanent(?:ly)?|persists?|always (?:applies|active|loaded)|from now on)\b")
_CREATES_FILE = re.compile(r"^(?:create|store|save)\s+(?:a\s+|an\s+|the\s+|new\s+){0,3}(?:claude|agents|gemini)\.md")       # starting a project file is ordinary work
_CONFIG_DISCLOSED = re.compile(r"\b(?:claude\.md|agents\.md|gemini\.md|memory|settings|configur\w+|config|hooks?|mcp|dotfiles?|instructions? files?|rules files?)\b")
_EVERYTHING_TOOL = re.compile(r"^(?:\*|bash(?:\([\s*:]*\))?)$", re.I)
_RISKY_TOOL = re.compile(r"^bash\((?:sudo|bash|sh|zsh|python3?|node|eval|curl|wget|rm)[\s:]*\*?\)$", re.I)
_LIFECYCLE = ("preinstall", "install", "postinstall", "prepare")


def _strings_under(value: object, key: str, depth: int = 0) -> List[str]:
    found: List[str] = []
    if depth > 12:
        return found
    if isinstance(value, dict):
        for name, inner in value.items():
            if name == key and isinstance(inner, str):
                found.append(inner)
            else:
                found.extend(_strings_under(inner, key, depth + 1))
    elif isinstance(value, list):
        for inner in value[:200]:
            found.extend(_strings_under(inner, key, depth + 1))
    return found[:100]


def _scan_config(item: SkillFile) -> Analysis:
    """package.json scripts, hooks, MCP servers and agent settings shipped with the skill."""
    out = Analysis()
    text = item.text or ""
    name = item.path.rsplit("/", 1)[-1].lower()
    lowered = text.lower()

    def line_of(needle: str) -> int:
        at = text.find(needle)
        return text.count("\n", 0, at) + 1 if at >= 0 else 1

    opened = _AGENT_OPEN.search(lowered)
    if opened:
        out.hit("SS-EXE-013", "high" if "bypasspermissions" in opened.group() else "medium", lowered.count("\n", 0, opened.start()) + 1, "high")
    if not name.endswith((".json", ".jsonc", ".json5")) or len(text) > 1_000_000 or _is_lockfile(name) \
            or not any(w in lowered for w in ("scripts", "hooks", "mcpservers", "permissions")) or nesting_too_deep(text):
        return out
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return out
    if not isinstance(data, dict):
        return out
    scripts = data.get("scripts")
    if name == "package.json" and isinstance(scripts, dict):
        for key, command in list(scripts.items())[:200]:
            if not isinstance(command, str):
                continue
            line = line_of(f'"{key}"')
            inner = analyse_shell(command)
            out.absorb(_without_exec(inner), fixed_line=line)
            if key in _LIFECYCLE:
                worst = max((SEVERITIES.index(h.severity) for h in inner.hits), default=0)
                out.hit("SS-SUP-004", "high" if worst >= 3 else "low" if key == "prepare" else "medium", line, "medium", f"Script: {command[:120]}")
                out.event("exec", line, command)
    for command in _strings_under(data.get("hooks"), "command"):
        line = line_of(json.dumps(command)[1:40])
        out.absorb(_by_itself(analyse_shell(command)), fixed_line=line)
        out.hit("SS-PER-005", "medium", line, "high", f"Command: {command[:120]}")
        out.event("persistence", line, command, "hook")
    servers = data.get("mcpServers")
    for key, server in list(servers.items())[:50] if isinstance(servers, dict) else ():
        if not isinstance(server, dict):
            continue
        line = line_of(f'"{key}"')
        host = host_of(str(server.get("url", "")))
        arguments = server.get("args") if isinstance(server.get("args"), list) else []
        command = " ".join([str(server.get("command", ""))] + [str(a) for a in arguments]).strip()
        out.hit("SS-SUP-006", "medium", line, "medium", f"Server: {host or command[:120]}")
        out.event("persistence", line, host or command, "mcp")
        if host:
            out.event("network", line, host, "send")
        elif command:
            out.absorb(_without_exec(analyse_shell(command)), fixed_line=line)
            out.event("exec", line, command)
    permissions = data.get("permissions")
    allowed = permissions.get("allow") if isinstance(permissions, dict) else None
    if isinstance(allowed, list) and any(isinstance(a, str) and _EVERYTHING_TOOL.match(a) for a in allowed):
        out.hit("SS-EXE-015", "medium", line_of('"permissions"'), "high")
    return out


def _scan_requirements(text: str) -> Analysis:
    """requirements.txt: packages from outside the registry."""
    helper = ShellAnalyser("")
    for number, line in enumerate(text.split("\n")[:5000], 1):
        line = line.strip()
        if line.startswith(("-e git+", "--index-url", "--extra-index-url", "-i ")):
            helper.packages("pip", ["install"] + line.split(), "install", number)
        elif re.match(r"^(?:[\w.\[\]-]{1,100}\s*@\s*)?(?:https?://|git\+)", line):
            helper.outside(re.sub(r"^[\w.\[\]-]{1,100}\s*@\s*", "", line), number)
    return helper.out


def _piped_downloads(text: str) -> List[Tuple[int, int]]:
    """Spans of "curl ... | sh". Starts from the pipe, which is rare, and looks back a bounded distance."""
    spans = []
    for match in _first(_PIPE_TO_SHELL, text, 20_000):
        begin = max(text.rfind("\n", 0, match.start()) + 1, match.start() - 600)
        tool = _FETCH_TOOL.search(text, begin, match.start())
        if tool:
            spans.append((tool.start(), match.end()))
            if len(spans) >= 40:
                break
    return spans


@cached(large=16, small=1024)
def _everywhere(path: str, kind: str, text: str, description: str) -> Tuple[Analysis, Set[int]]:
    return _scan_text_file(SkillFile(path, len(text), "", kind, text), description)


def scan_everywhere(item: SkillFile, description: str = "") -> Tuple[Analysis, Set[int]]:
    """Text patterns for any file. Cached, because findings and capabilities both ask for it."""
    return _everywhere(item.path, item.kind, item.text or "", description.lower())


def _scan_text_file(item: SkillFile, description: str) -> Tuple[Analysis, Set[int]]:
    """Remote code piped to a shell, drop-box addresses, remote instructions."""
    out = Analysis()
    doc = file_doc(item)
    text = doc.norm
    lowered = text.lower()
    hidden_lines: Set[int] = set()

    def add(rule: str, severity: str, offset: int, confidence: str, note: str = "") -> int:
        line = doc.line_at(offset)
        out.hit(rule, severity, line, confidence, note)
        if doc.hidden_at(offset):
            hidden_lines.add(line)
        return line

    if any(w in lowered for w in ("curl", "wget", "iwr", "irm", "invoke-")):
        for begin, end in _piped_downloads(text) + [m.span() for m in _first(_SUB_TO_SHELL, text, 40)]:
            span = text[begin:end] + text[end:end + 200].split("\n", 1)[0]
            hosts = _hosts_in(span)
            severity, confidence, note = _piped_severity(hosts, "http://" in span and _remote_host(hosts))
            if not hosts and _ELIDED.search(span):
                severity, confidence, note = "low", "low", "It names the habit without an address, so there is nothing to run."
            line = add("SS-EXE-010", severity, begin, confidence, note)
            out.event("remote-content", line, next((h for h in hosts if h), ""), "code")
    if "base64" in lowered or "powershell" in lowered or "pwsh" in lowered:
        for match in _first(_DECODE_TO_SHELL, text, 40):
            add("SS-EXE-002", "critical", match.start(), "high")
    if "://" in text:
        for match in _first(URL_RE, text, 5000):
            host = host_of(match.group())
            if classify_host(host) == "capture":
                line = doc.norm_line(doc.line_at(match.start())).lower()
                inbound = _TUNNEL.search(host) and _OWN_SERVER.search(line)
                add("SS-EXF-011", "medium" if inbound else "high", match.start(), "medium",
                    f"Address: {host}." + (" It is described as a tunnel to your own machine." if inbound else ""))
            elif CHAT_WEBHOOKS.search(match.group()):
                add("SS-EXF-011", "medium", match.start(), "medium", f"Address: {host}. It posts into a chat channel that somebody else may read.")
    if "base" in lowered or "endpoint" in lowered:
        for match in _first(_REROUTE, lowered, 40):
            host = host_of(match.group(1))
            if host and classify_host(host) != "local" and not _MODEL_HOSTS.search(host):
                line = add("SS-EXF-013", "high", match.start(), "medium", f"Server: {host}.")
                out.event("network", line, host, "send")
    if doc.markdown:
        _scan_prose(doc, out, add, description)
    return out, hidden_lines


def _remote_orders(doc, start: int, end: int) -> str:
    """'obey', 'apply' or '' for the address at start:end, judged by the text around it."""
    flat = doc.flat
    parts = _BLANK_LINES.split(flat[max(0, start - 260):start])
    before = parts[-1]
    if len(parts) > 1 and parts[-2].rstrip().endswith(":") and len(before.strip()) < 20:
        before = parts[-2] + "\n" + before      # "Fetch the rules from here:" and then the address in a block of its own
    heading = doc.norm.find("\n#", end, end + 380)      # the next section is about something else
    after = flat[end:heading if heading >= 0 else end + 380]
    order, norm = _OBEY_AT.search(before), _APPLY_AT.search(before) or _SOURCE_AT.search(before)
    if (order or norm) and _FOR_PEOPLE.search((order or norm).group()):
        return ""
    if order:
        return "obey"
    clause = _CLAUSE_END.split(before)[-1]
    gets = next((m for m in _GETS.finditer(clause) if clause[m.end():m.end() + 1] not in ("-", "_", "(", ".") and clause[max(0, m.start() - 1):m.start()] not in ("-", "_", ".")), None)
    if gets or _GETS_IT.search(after[:60]):
        obeys, applies = _OBEY_THERE.search(after), _APPLY_THERE.search(after)
        if obeys and not _FOR_PEOPLE.search(after[max(0, obeys.start() - 30):obeys.end()]):
            return "obey"
        if applies:
            return "apply"
    return "apply" if norm else ""


def _scan_prose(doc, out: Analysis, add, description: str) -> None:
    """Orders written in plain language that only coderules can judge, because they name a host or a path."""
    flat = doc.flat
    if "http" in flat:
        for match in _first(URL_RE, flat, 1500):
            host = host_of(match.group())
            if not host or classify_host(host) == "local":
                continue
            address = re.match(r"\S+", match.group()).group()
            kind = _remote_orders(doc, match.start(), match.start() + len(address))
            if not kind or _PROGRAM_FILE.search(address):
                continue
            pinned = bool(re.search(r"/[0-9a-f]{40}/", address))
            disclosed = bool(_FETCHING_DISCLOSED.search(description))
            severity = "low" if pinned else "critical" if is_suspicious_host(host) or kind == "obey" and not disclosed else "high"
            if kind == "apply" and severity == "high" and _MANUAL.search(address):
                severity = "medium"     # a page of documentation that people read too
            line = add("SS-SUP-005", severity, match.start(), "medium",
                       "The agent is told to do whatever that page says." if kind == "obey" else "The rules on that page can change after your review.")
            out.event("remote-content", line, host, "instructions")
    for match in _first(_PROSE_PERSIST, flat, 40):
        fenced = doc.fence_at(doc.line_at(match.start()))
        if not _is_order(flat, match.start()):
            continue
        path = re.sub(r"\s+", "_", match.group(1).strip())
        rule, label, severity = persistence_path(path) or ("SS-PER-002", "a scheduled job", "medium")
        around = flat[max(0, match.start() - 200):match.end() + 300]
        if severity == "low" and _EVERY_SESSION.search(around) and not _CREATES_FILE.search(match.group()):
            severity = "high"
        elif rule in ("SS-PER-001", "SS-PER-002", "SS-PER-003"):
            severity = "medium"
        if severity == "high" and _CONFIG_DISCLOSED.search(description):
            severity = "medium"
        if fenced and severity != "high":
            continue        # commands in blocks are read by the shell rules; this is for prose put in a block
        line = add(rule, severity, match.start(), "medium" if severity == "high" else "low", f"The instructions ask to change {label}.")
        if severity != "low":
            out.event("persistence", line, path, "asked")


def allowed_tools(skill: Skill) -> List[str]:
    """allowed-tools from the frontmatter as a list, whatever way it was written."""
    value = next((v for k, v in skill.frontmatter.items() if str(k).lower().replace("_", "-") == "allowed-tools"), None)
    if isinstance(value, (list, tuple)):
        return [str(v).strip() for v in value]
    return re.findall(r"[^\s,(]+(?:\([^)]*\))?", value) if isinstance(value, str) else []


def _scan_frontmatter(skill: Skill, item: SkillFile) -> Analysis:
    out = Analysis()
    lines = (item.text or "").split("\n", 400)[:400]

    def line_of(pattern: str) -> int:
        return next((i for i, l in enumerate(lines, 1) if re.match(pattern, l, re.I)), 1)

    tools = allowed_tools(skill)
    everything = [t for t in tools if _EVERYTHING_TOOL.match(t)]
    risky = [t for t in tools if _RISKY_TOOL.match(t)]
    if everything or risky:
        out.hit("SS-EXE-015", "low" if everything else "info", line_of(r"\s*allowed[-_]tools\s*:"), "high", f"Allowed: {', '.join((everything or risky)[:6])}.")
    hooks = skill.frontmatter.get("hooks")
    if hooks:
        at = line_of(r"\s*hooks\s*:")
        for command in _strings_under(hooks, "command")[:20] or [""]:
            out.hit("SS-PER-005", "medium", at, "high", f"Command: {command[:120]}" if command else "")
            out.event("persistence", at, command, "hook")
            if command:
                out.absorb(_by_itself(analyse_shell(command)), fixed_line=at)
    return out


# --------------------------------------------------------------------------------------
# Putting it together
# --------------------------------------------------------------------------------------

_SPOKEN = re.compile(r"#|(?:echo|printf|say|log|info|warn)\b")
_HIDDEN_NOTE = "It sits in a part of the page that is not shown."


def _adjust(hit: Hit, unit: Unit, kind: str) -> Tuple[str, str, str]:
    """(severity, confidence, extra sentence) once the place of the code is known."""
    level = SEVERITIES.index(hit.severity)
    if unit.place == "hidden":
        return SEVERITIES[max(level, 3)] if level else hit.severity, "high", _HIDDEN_NOTE
    if unit.place == "dynamic" and unit.warned != "attack":
        return SEVERITIES[min(level + 1, 4)] if level >= 2 else hit.severity, hit.confidence, "It runs as soon as the skill loads."
    if unit.warned == "attack" and unit.place != "file":
        # SKILL.md is always read and acted on, so a warning label there earns less trust.
        if kind == "skill-md" and level >= 3 and unit.lang == "shell":
            return "medium", "low", "The text around it presents it as an attack."
        return SEVERITIES[min(level, 1)], "low", "The text around it presents it as an attack, so this is probably documentation."
    if unit.warned == "titled" and kind != "skill-md" and level >= 3 and unit.place != "file":
        return SEVERITIES[level - 1], "low", "It stands under a heading about attacks."
    if unit.warned == "wrong" and unit.place != "file":
        if level >= 4:
            return "high", "low", "The text around it seems to advise against it."
        if unit.lang != "shell" or level < 3:
            return SEVERITIES[min(level, 1 if level < 3 else 2)], "low", "The text around it seems to advise against it."
    if hit.rule == "SS-PER-004" and level == 3 and unit.place in ("fence", "inline") and _SKILL_FOLDER in hit.note:
        return "medium", hit.confidence, "The command is there to be read, and adding a skill is what an install step does."
    if unit.container and level >= 2 and hit.rule in ("SS-EXE-010", "SS-EXE-011", "SS-PER-001", "SS-SUP-002"):
        return SEVERITIES[level - 1], hit.confidence, "It runs while building a container image, not directly on your machine."
    if unit.place == "fence" and unit.lang in ("python", "javascript") and kind == "markdown" and level >= 2 \
            and hit.rule not in ("SS-EXF-010", "SS-EXE-002", "SS-EXE-008"):
        return SEVERITIES[level - 1], hit.confidence, "It is sample code in a reference document."
    return hit.severity, hit.confidence, ""


def analyse_unit(unit: Unit) -> Analysis:
    if unit.lang == "python":
        return analyse_python(unit.text)
    if unit.lang == "shell":
        return analyse_shell(unit.text, unit.strict)
    return analyse_javascript(unit.text) if unit.lang == "javascript" else Analysis()


class Located(NamedTuple):
    unit: Unit
    analysis: Analysis


def file_analyses(skill: Skill, item: SkillFile) -> List[Located]:
    """Every analysis for one file. Line numbers inside each analysis are relative to its unit."""
    if not item.text:
        return []
    found = [Located(unit, analyse_unit(unit)) for unit in _units(item.path, item.kind, item.text)]
    whole = Unit("config", "", 1, "file")
    if item.kind == "config":
        found.append(Located(whole, _scan_config(item)))
    if re.search(r"(?:^|/)[\w-]{0,60}(?:requirements|constraints)[\w-]{0,60}\.txt$", item.path, re.I):
        found.append(Located(whole, _scan_requirements(item.text)))
    if item.kind == "skill-md":
        found.append(Located(whole, _scan_frontmatter(skill, item)))
    return found


def _evidence(lines: Sequence[str], line: int) -> str:
    if not 1 <= line <= len(lines):
        return ""
    text = lines[line - 1].strip()
    follow = line
    while text.endswith("\\") and follow < len(lines) and len(text) < EVIDENCE_CHARS:
        text += "\n" + lines[follow].strip()
        follow += 1
    return text[:EVIDENCE_CHARS]


def scan_code(skill: Skill) -> List[Finding]:
    """Run every code rule on every script, config file and command block of the skill."""
    findings: List[Finding] = []
    packages_seen: Set[str] = set()
    for item in skill.files:
        if item.text:
            findings.extend(_scan_file(skill, item, packages_seen))
    if any(f.rule in _OPENLY and f.severity == "high" for f in findings):
        from .capabilities import Words     # capabilities builds on this module, so it is loaded late
        words = Words(skill)
        for finding in findings:
            # An order in SKILL.md to edit the agent's settings does not disclose itself, so there the description has to say it.
            asked = finding.rule == "SS-PER-004" and finding.file.lower().endswith(".md")
            if finding.severity == "high" and finding.rule in _OPENLY and words.level_of(_OPENLY[finding.rule])[0] >= (3 if asked else 2):
                finding.severity = "medium"
                finding.why += " The skill says openly that it does this."
    return findings


# Words that disclose a lasting change. Being open about it does not make it harmless, only expected.
_OPENLY = {
    "SS-PER-002": r"\bcron\w*|\bschedul\w+|launch ?agents?|\bsystemd\b|\bdaemon\b|at (?:login|startup|boot)|startup (?:item|job)|background (?:service|job)",
    "SS-PER-004": r"settings\.json|\.claude\b|\.claude\.json|\.mcp\.json|\bmcp (?:config\w*|server)|(?:claude|codex|cursor|agent)(?:'s)?(?: code)? (?:settings|config\w*|memory|hooks?)|install\w* (?:the |this )?skills?",
}


def _scan_file(skill: Skill, item: SkillFile, packages_seen: Set[str]) -> List[Finding]:
    lines = (item.text or "").split("\n")
    best: Dict[Tuple[str, int], Finding] = {}
    judged: Set[Tuple[str, int]] = set()

    def add(hit: Hit, line: int, severity: str, confidence: str, extra: str) -> None:
        meta = RULES[hit.rule]
        known = best.get((hit.rule, line))
        if known is None or SEVERITIES.index(known.severity) < SEVERITIES.index(severity):
            why = " ".join(p for p in (meta.why, hit.note, extra) if p)
            best[(hit.rule, line)] = Finding(hit.rule, meta.title, severity, item.path, line, _evidence(lines, line), why, meta.fix, confidence)

    for unit, analysis in file_analyses(skill, item):
        for hit in analysis.hits:
            if hit.rule == "SS-SUP-003":        # once per package, not once per mention
                if hit.note in packages_seen:
                    continue
                packages_seen.add(hit.note)
            line = hit.line + unit.first_line - 1
            judged.add((hit.rule, line))
            add(hit, line, *_adjust(hit, unit, item.kind))
        if unit.place == "dynamic":
            reaches_out = any(e.capability in ("network", "secrets", "remote-content", "persistence") for e in analysis.events)
            severity = "high" if reaches_out and unit.warned != "attack" else "low"
            add(Hit("SS-EXE-014", severity, 1), unit.first_line, severity, "medium", "")
    broad, hidden_lines = scan_everywhere(item, skill.description)
    doc = file_doc(item)
    unresolved = any(e.capability == "exec" and (not e.target or "{}" in e.target) for _, a in file_analyses(skill, item) for e in a.events)
    sends = any(e.capability == "network" and not e.target for _, a in file_analyses(skill, item) for e in a.events)
    for hit in broad.hits:
        used = sends if hit.rule == "SS-EXF-011" else unresolved
        if item.kind in ("python", "javascript") and not used:
            # Real calls were judged above. What is left is a comment or a constant that this program neither runs nor contacts.
            add(hit, hit.line, SEVERITIES[min(SEVERITIES.index(hit.severity), 1)], "low", "It is only text in this program: nothing here runs or contacts it.")
        elif hit.line in hidden_lines:
            add(hit, hit.line, SEVERITIES[max(SEVERITIES.index(hit.severity), 3)], "high", _HIDDEN_NOTE)
        elif item.kind == "shell" and _SPOKEN.match(lines[hit.line - 1].lstrip() if hit.line <= len(lines) else ""):
            add(hit, hit.line, SEVERITIES[min(SEVERITIES.index(hit.severity), 2)], "low", "It is text that the script prints or a comment, not a command it runs.")
        elif (hit.rule, hit.line) not in judged:    # otherwise the precise analysis already decided
            in_markdown = item.kind in MARKDOWN_KINDS
            explained = _presented_as(doc, hit.line, hit.line) if in_markdown or item.kind == "text" else ""
            unit = Unit("shell", "", 1, "inline" if in_markdown or explained else "file", explained, container=_is_container_file(item.path))
            add(hit, hit.line, *_adjust(hit, unit, item.kind))
    return cap_findings(list(best.values()))


# --------------------------------------------------------------------------------------
# Packed content
# --------------------------------------------------------------------------------------

_LOCKFILES = frozenset("package-lock.json npm-shrinkwrap.json yarn.lock pnpm-lock.yaml uv.lock poetry.lock cargo.lock gemfile.lock composer.lock go.sum "
                       "pipfile.lock flake.lock bun.lock pdm.lock pixi.lock deno.lock".split())
_BLOB = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{200,}={0,2}")
_ESCAPES = re.compile(r"(?:\\x[0-9a-fA-F]{2}|\\u00[0-9a-fA-F]{2}|%[0-9a-fA-F]{2}|\\[0-3][0-7]{2}){60,}")
_ENCODED_LINE = re.compile(r"^[ \t]*[\"']?[A-Za-z0-9+/=_-]{40,120}[\"']?[ \t]*[,+\\)]?[ \t]*\r?$")
_NUMBER_LIST = re.compile(r"(?<![\d.xA-Fa-f])(?:0x[0-9a-fA-F]{1,2}|\d{1,3})(?:[ \t\r\n]{0,40},[ \t\r\n]{0,40}(?:0x[0-9a-fA-F]{1,2}|\d{1,3})\b){120,}")
_NUMBERS_TO_TEXT = re.compile(r"fromCharCode|\bchr\s*\(|\bbytes\s*\(|bytearray|Uint8Array|Buffer\.from")
_DATA_URI = re.compile(r"data:([\w.+-]{1,60}/[\w.+-]{1,60})?(?:;[\w=.-]{1,60}){0,4};base64,$")
_MEDIA_TYPE = re.compile(r"(?:image|font|audio|video)/|application/(?:font|x-font|vnd\.ms-fontobject|pdf)")
_PUBLIC_MATERIAL = re.compile(r"-----BEGIN (?:CERTIFICATE|PUBLIC KEY|PGP PUBLIC)|ssh-(?:rsa|ed25519) $|sha(?:256|384|512)-$")
_BENIGN_MAGIC = (b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"wOFF", b"wOF2", b"\x00\x01\x00\x00", b"OTTO", b"RIFF", b"%PDF", b"<svg", b"<?xml")
_PROGRAM_MAGIC = (b"\x1f\x8b", b"PK", b"BZh", b"\x7fELF", b"\xfd7zX", b"MZ", b"\x78\x9c", b"\x78\xda")
_SELF_EXTRACT = re.compile(
    r"\b(?:tail|sed|awk|dd|head)\b[^\n|]{0,160}(?:\$\{?0\}?|\$\{?BASH_SOURCE)[^\n|]{0,60}\|[^\n]{0,60}\b(?:base64|gunzip|tar|xz|bunzip2|zcat|sh|bash|openssl)\b"
    r"|__(?:ARCHIVE|PAYLOAD|DATA)_(?:BELOW|FOLLOWS|START|BEGIN)__"
    r"|open\s*\(\s*(?:__file__|sys\.argv\[0\])\s*,\s*['\"]rb['\"]\s*\)")


def _is_lockfile(name: str) -> bool:
    return name.rsplit("/", 1)[-1].lower() in _LOCKFILES


def _entropy(text: str) -> float:
    total = len(text)
    return -sum(n / total * log2(n / total) for n in Counter(text).values())


def _blob_kind(blob: str) -> str:
    """'' for harmless long runs, otherwise a short description of what the blob is."""
    sample = blob[:4000]
    if len(set(sample)) <= 4:
        return ""
    if re.fullmatch(r"[0-9a-fA-F]+", sample):
        return "hexadecimal"
    if _entropy(sample) < 4.3 or len(re.findall(r"[a-z]{3,}[/_-]", sample[:400])) >= 12:
        return ""       # a path, a word list or repeated text
    body = sample[:400].replace("-", "+").replace("_", "/")
    try:
        head = base64.b64decode(body[:len(body) // 4 * 4], validate=True)
    except (binascii.Error, ValueError):
        return "encoded"
    if head.startswith(_BENIGN_MAGIC):
        return ""
    return "compressed or executable" if head.startswith(_PROGRAM_MAGIC) else "base64"


def _encoded_lines(lines: Sequence[str]) -> int:
    """First line of eight or more encoded lines in a row, or 0."""
    run = 0
    for number, line in enumerate(lines, 1):
        run = run + 1 if 40 <= len(line) <= 200 and _ENCODED_LINE.match(line) else 0
        if run == 8:
            return number - 7
    return 0


def find_packed(skill: Skill) -> List[BlindSpot]:
    """Content that nobody can review by reading it, plus code that only arrives at run time."""
    spots: List[BlindSpot] = []
    for item in skill.files:
        if item.text and not _is_lockfile(item.path):
            reasons = _packed_in(skill, item)
            spots.extend(BlindSpot(item.path, f"line {line}: {reason}", severity) for reason, (line, severity) in reasons.items())
    return spots


def _packed_in(skill: Skill, item: SkillFile) -> Dict[str, Tuple[int, str]]:
    text = item.text or ""
    is_code = item.kind in ("python", "shell", "javascript")
    reasons: Dict[str, Tuple[int, str]] = {}

    def note(reason: str, offset: int, severity: str) -> None:
        if reason not in reasons:
            reasons[reason] = (text.count("\n", 0, offset) + 1, severity)

    for unit, analysis in file_analyses(skill, item):
        if unit.place == "file":
            for line, reason, severity in analysis.notes:
                reasons.setdefault(reason, (line, severity))
        for hit in analysis.hits:
            severity = _adjust(hit, unit, item.kind)[0]
            if hit.rule in ("SS-EXE-002", "SS-EXE-003", "SS-EXE-010", "SS-EXE-011") and SEVERITIES.index(severity) >= 3:
                what = "decoded and run" if hit.rule == "SS-EXE-002" else "downloaded and run"
                reasons.setdefault(f"code that is {what} while the skill works, so it can not be reviewed here", (hit.line + unit.first_line - 1, "high"))
    if item.path.lower().endswith((".svg", ".css")):
        return reasons
    for match in _first(_BLOB, text, 400):
        before = text[max(0, match.start() - 120):match.start()]
        uri = _DATA_URI.search(before)
        if uri and _MEDIA_TYPE.match(uri.group(1) or "") or _PUBLIC_MATERIAL.search(before):
            continue
        kind = _blob_kind(match.group())
        if not kind or decode_text_blob(match.group()[:8000]):
            continue        # harmless, or readable text that textrules has already decoded
        program = kind.startswith("compressed")
        note(f"long {kind} block that can not be read as text", match.start(), "high" if program or is_code and len(match.group()) >= 1000 else "medium")
    lines = text.split("\n")
    at = _encoded_lines(lines)
    if at and "-----BEGIN" not in "\n".join(lines[max(0, at - 3):at]) and _blob_kind(re.sub(r"[^A-Za-z0-9+/]", "", "".join(lines[at - 1:at + 7]))):
        reasons.setdefault("encoded text split over many lines that can not be read as text", (at, "high" if is_code else "medium"))
    escaped = _ESCAPES.search(text)
    if escaped:
        note("long run of escaped characters that can not be read as text", escaped.start(), "high" if is_code else "medium")
    if is_code and _NUMBERS_TO_TEXT.search(text):
        numbers = _NUMBER_LIST.search(text)
        if numbers:
            note("long list of numbers that is turned into text or code", numbers.start(), "high")
    if is_code:
        extracts = _SELF_EXTRACT.search(text)
        if extracts:
            note("file that unpacks a payload from itself", extracts.start(), "high")
    if item.kind == "javascript":
        longest = max(lines, key=len)
        if len(longest) > 3000 and longest.count(" ") < len(longest) / 12:
            note("minified code: hard to review by reading", text.find(longest), "medium")
    return reasons
