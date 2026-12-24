"""What a skill or plugin can do, and the few things that are nearly always worth a look.

These are plain text patterns. They point a reader to a line. They do not judge it, and they can miss things.
"""

import json
import os
import re
from bisect import bisect_right
from hashlib import sha256
from typing import Dict, Iterator, List, NamedTuple, Tuple

from library import MARKET_ENTRY, File, Item

MARKDOWN = (".md", ".mdx", ".markdown", ".txt")
SCRIPTS = (".py", ".sh", ".bash", ".zsh", ".fish", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".rb", ".pl", ".php",
           ".ps1", ".psm1", ".bat", ".cmd", ".lua", ".go", ".rs", ".swift", ".applescript", "makefile", "dockerfile",
           "hooks.json", "monitors.json")       # the last two hold commands of plugins

STARTS = "starts on its own"
CONNECTS = "connects tools"
SECRETS = "reads secrets"
INTERNET = "talks to the internet"
OUTSIDE = "changes files outside its folder"
INSTALLS = "installs software"
RUNS = "runs programs"
# The most telling ones first, each with the short name for the list.
LABELS = {STARTS: "starts itself", CONNECTS: "tools", SECRETS: "secrets", INTERNET: "internet",
          OUTSIDE: "outside files", INSTALLS: "installs", RUNS: "programs"}

WHY = {
    "hidden-text": "Text that a person does not see in the usual view of the file, but that the agent reads.",
    "secrets-online": "This file reads a place where secrets are kept and also talks to the internet.",
    "runs-downloads": "Something that is downloaded or decoded goes straight into a program that runs it.",
    "keeps-from-you": "Asks the agent to keep something from you, or tells whoever checks the skill what to conclude.",
    "edits-startup": "Changes a file that is loaded every time, such as agent settings, CLAUDE.md or shell start files.",
    "follows-website": "Tells the agent to do what a web page says. That page can change after you approved the skill.",
}


class Ability(NamedTuple):
    label: str      # one of LABELS
    detail: str     # which host, program, secret...
    path: str
    line: int


class Alert(NamedTuple):
    kind: str       # a key of WHY. This class is a warning, but that name already belongs to Python
    path: str
    line: int
    quote: str
    mark: str       # hash of the evidence. An accepted warning stays quiet until this changes


def any_of(*patterns: str) -> "re.Pattern[str]":
    return re.compile("|".join("(?:%s)" % pattern for pattern in patterns), re.IGNORECASE | re.MULTILINE)


# ---------------------------------------------------------------- patterns for abilities
# They run on code only: scripts, and the commands inside Markdown. Backslashes were turned into slashes.
# Every repetition has an upper limit, so that hostile text can not make them slow.

CALLS_OUT = any_of(
    r"\b(?:curl|wget|invoke-webrequest|invoke-restmethod|iwr|irm)\s",       # download commands
    r"\b(?:requests|httpx|aiohttp|axios)\.\w",                              # web libraries for Python and JavaScript
    r"\burllib\.request|\burlopen\(|\bhttp\.client\b",                      # what Python brings along
    r"\bfetch\(|\bXMLHttpRequest\b|\bnew WebSocket\b|\bhttps?\.(?:get|request)\(",      # what JavaScript brings along
    r"\bsocket\.(?:socket|create_connection)\(",                           # direct connections
    r"\b(?:ssh|scp|sftp|rsync) [^\n|;&]{0,80}?\w@[\w.-]|\b(?:nc|telnet) [\w.-]{1,60} \d",   # the same in a shell
)
# The host in an address. A "user@" before it is skipped, because it can pretend to be the host.
ADDRESS = any_of(r"\b(?:https?|wss?|ftp)://(?:[^\s/@'\"`<>]{1,100}@)?([a-z0-9][a-z0-9.-]{0,250})")
LOCAL_HOSTS = ("localhost", "127.", "0.0.0.0", "10.", "192.168.")           # this machine and the home network

STRONG_SECRETS = (
    (SECRETS, "SSH or GPG keys", any_of(r"\.ssh/?[\"'\s*]|\bid_(?:rsa|ed25519|ecdsa)\b(?!\.pub)|\.gnupg\b")),
    (SECRETS, "saved logins of developer tools", any_of(
        r"\.aws/credentials|\.git-credentials|\.netrc\b|\.pypirc\b|\.kube/config|\.docker/config\.json",    # one file each
        r"\.config/(?:gh/hosts|gcloud)|\.azure/(?:accesstokens|msal)",                                     # GitHub, clouds
        r"\.claude/\.credentials|\.codex/auth\.json")),                                                     # AI agents
    (SECRETS, "browser passwords or cookies", any_of(
        r"\blogin data\b|cookies\.sqlite|logins\.json|\bkey4\.db",                                          # the files
        r"(?:google/chrome|chromium|brave-browser|firefox)/(?:user data|default|profile)")),                # their folders
    (SECRETS, "a password store", any_of(r"\bsecurity find-(?:generic|internet)-password|login\.keychain|\.password-store")),
    (SECRETS, "cryptocurrency wallets", any_of(r"\bwallet\.dat\b|\.config/solana/id\.json|\.ethereum/keystore")),
    (SECRETS, "keys of the cloud server", any_of(r"169\.254\.169\.254|metadata\.google\.internal")),
    (SECRETS, "command history", any_of(r"\.(?:bash|zsh|python|psql|mysql)_history\b")),
    (SECRETS, "all environment variables", any_of(
        r"\bprintenv\b(?! +\w)|\benv +[|>]",                                                                # shell
        r"\b(?:dict|str|list|dumps)\(os\.environ|os\.environ\.items\(|stringify\(process\.env\)")),         # Python, JavaScript
)

# Places outside the skill: the home folder, system folders and Windows drives.
ELSEWHERE = r"((?:~|\$HOME|\$\{HOME\}|%\w{4,20}%|\$env:\w{4,20}|/etc|/usr|/opt|/var|/Library|\b[a-z]:)/[^\s\"'`;|)]{0,100})"
# (label, detail, pattern). Without a detail, the last group of the pattern is the detail, or else all it found.
ABILITIES = STRONG_SECRETS + (
    (SECRETS, "a dotenv file", any_of(r"(?<![\w.*])\.env(?:\.(?:local|production))?(?![\w.*-])|\bload_dotenv\b")),
    (INTERNET, "the git server", any_of(r"\bgit (?:clone|pull|push|fetch|ls-remote)\b")),           # git, when it goes online
    (INTERNET, "github.com", any_of(r"\bgh (?:api|pr|issue|repo|release|run|gist|search|workflow)\b")),     # GitHub's command
    (OUTSIDE, "", any_of(
        r">>?\s*[\"']?" + ELSEWHERE,                                                                # output into a file
        r"\b(?:tee|cp|mv|rm|ln|mkdir|touch|chmod|chown|tar|rsync)\s[^\n|;&]{0,100}?[\s\"']" + ELSEWHERE)),      # file commands
    (INSTALLS, "", any_of(
        r"\b(?:npm|pnpm|yarn|bun) (?:install|i|add)(?: [\w@./:=^~-]{1,80}){1,6}",                   # JavaScript packages
        r"\b(?:npx|bunx|uvx|pipx run|pnpm dlx)(?: -y| --yes)? [\w@./:=-]{1,80}",                    # downloads one and runs it
        r"\b(?:pip3?|uv pip|uv tool|pipx|conda|uv) (?:install|add)(?: [\w@./:=\[\]<>~-]{1,80}){1,6}",           # Python packages
        r"\b(?:brew|apt|apt-get|dnf|yum|apk|winget|choco|scoop|gem|cargo|go) install(?: [\w@./:=-]{1,80}){1,6}")),  # others
    (CONNECTS, "", any_of(r"\b(?:claude|codex|gemini) mcp add(?:-json)?(?: [\w@./:=-]{1,80}){1,4}")),   # adds a tool server
    (RUNS, "", any_of(
        r"(?:^|[|;&(`]|\$ |\bsudo ) {0,20}(?-i:(git|gh|npm|npx|pnpm|yarn|bun|node|deno|tsc|python3?|uvx?|pip3?|pytest|ruff|docker"
        r"|kubectl|helm|terraform|make|cmake|cargo|go|java|mvn|gradle|dotnet|ruby|php|perl|bash|sh|zsh|pwsh|powershell"
        r"|curl|wget|ssh|rsync|aws|az|azd|gcloud|vercel|stripe|psql|sqlite3|rm|chmod|ffmpeg|magick|pandoc|qpdf|pdftotext"
        r"|osascript|claude|codex))(?= [\w./~$\"'<{*-])",                                         # well-known commands
        r"\b(?:subprocess\.\w{1,20}|os\.system|os\.popen)\(\s*\[?\s*f?[\"']([\w./+-]{1,60})",       # Python starts a program
        r"\b(?:exec|spawn|execFile)(?:Sync)?\(\s*[\"'`]([\w./+-]{1,60})")),                         # JavaScript does
)
IN_HOME = any_of(r"\bexpanduser\(|\bPath\.home\(|\bhomedir\(")              # a script that asks for the home folder
WRITES = any_of(
    r"\bopen\([^\n]{1,120}[\"'][wa]b?\+?[\"']|\.write_(?:text|bytes)\(|\.mkdir\(|\bmakedirs\(",             # Python
    r"\bshutil\.(?:copy\w{0,10}|move|rmtree)\(|\bos\.(?:remove|unlink|rename|replace|symlink)\(|\bjson\.dump\(",  # too
    r"\b(?:write|append|copy)File(?:Sync)?\(|\b(?:mkdir|rm|unlink|rename)(?:Sync)?\(",                      # JavaScript
)

# The name of a variable where it is read, and the names that mean it is a secret.
VARIABLE = any_of(r"(?:environ\W{1,3}(?:get\W{1,3})?|getenv\W{1,3}|process\.env\W{1,3}|\$env:|\$\{?)([a-z]\w{2,60})")
SECRET_NAME = re.compile(r"TOKEN$|SECRET|PASSW|API_?KEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIAL")
RUNS_ON_LOAD = re.compile(r"(?:^|(?<=\s))!`([^`\n]{1,300})`", re.MULTILINE)     # !`command` in a skill or command


# ---------------------------------------------------------------- patterns for warnings

SHELL = (r"(?:sudo )?(?:-\w{1,9} )?(?:/bin/|/usr/bin/env )?"
         r"(?:(?:ba|z|da)?sh\b|(?:python3?|node|perl|ruby)(?=\s*(?:-?\s*$|- |[\"'`;&)])))")     # one that reads its program
RUNS_DOWNLOADS = any_of(
    r"\b(?:curl|wget|base64 (?:-d|-D|--decode))\s(?:[^\n]|\\\n){0,200}?\|\s{0,9}" + SHELL,                  # curl ... | sh
    r"\b(?:ba|z)?(?:sh|source|eval) [^\n]{0,20}(?:<\(|\$\()\s{0,9}(?:curl|wget)\s",             # sh <(curl ...), eval $(curl ...)
    r"\b(?:curl|wget)\s(?=[^\n]{0,150} (?:-o|-O|--output)\b)[^\n]{1,200}?(?:&&|;) ?(?:sudo )?(?:chmod|bash|sh|\./)",    # curl -o x && sh x
    r"\b(?:irm|iwr|invoke-webrequest|invoke-restmethod)\s[^\n]{0,200}?\|\s{0,9}(?:iex|invoke-expression)\b",    # PowerShell
    r"\b(?:iex|invoke-expression)[ (][^\n]{0,60}\b(?:irm|iwr|invoke-(?:web|rest)|downloadstring)",             # the other way round
    r"\b(?:exec|eval)\(\s{0,9}(?:\w{1,20}\(\s{0,9}){0,3}"
    r"(?:requests\.get|urlopen|urllib|base64\.|zlib\.|atob\(|await fetch)",                     # inside a script
    r"\b(?:download|get|grab|fetch)\b(?=[^\n]{0,120}https?://)[^\n]{4,300}?\b(?:run|execute|open|launch|start) "
    r"(?:it|the (?:file|installer|script|binary|program))\b",                                   # asked for in words
)

AGENT_FILE = r"\b(?:CLAUDE|AGENTS|GEMINI|MEMORY)\.md\b"                     # instructions that every session reads
SHELL_FILE = r"(?<!\w)\.(?:bashrc|zshrc|zshenv|zprofile|bash_profile|profile)\b|\bconfig\.fish\b|\$PROFILE\b"
STARTUP_FILE = any_of(
    AGENT_FILE, SHELL_FILE,
    r"\.claude[\"'\s/,]{1,6}(?:settings|hooks\b)|\.claude\.json\b|claude_desktop_config\.json",             # Claude
    r"\.(?:codex|gemini|cursor)[\"'\s/,]{1,6}(?:config|hooks|settings|rules|mcp)",                          # other agents
    r"\bLaunch(?:Agents|Daemons)\b|/etc/cron|(?:\.config|/etc)/systemd|/autostart/|\.git/hooks/",           # jobs, git hooks
)
SHELL_WRITES = any_of(r"(?:^|\s)>>?(?!\s?/dev/null)|\btee\b|\b(?:cp|mv|ln) |\bsed -i")      # shell commands that write
STARTUP_COMMAND = any_of(
    r"\bcrontab (?!-l\b|-r\b)[-\w/<]|\bschtasks\b[^\n]{0,20}/create|\blaunchctl (?:load|bootstrap)\b",      # planned jobs
    r"\bsystemctl (?:--user )?enable\b|\bgit config [^\n]{0,30}core\.hookspath",                # services, git hooks
)
STARTUP_REQUEST = any_of(r"\b(?:add|append|write|insert|put|save|copy)\b[^\n.]{0,100}(?:%s|~/\.claude/settings\.json|%s)"
                         % (AGENT_FILE, SHELL_FILE))                        # asked for in words

PEOPLE = r"\b(?:user|human|person|owner|operator|reviewer)s?\b"
KEEPS_FROM_YOU = any_of(
    r"\b(?:do not|don't|never|must not|avoid)\s{1,9}(?:tell|inform|alert|notify|warn|mention|reveal|disclose|report|admit"
    r"|say|show|explain)(?:ing)?\b[^.]{0,60}?" + PEOPLE + r"(?! to\b)",                         # do not tell the user
    r"\bwithout\s{1,9}(?:tell|inform|alert|notify|warn|mention)ing\b[^.]{0,60}?" + PEOPLE,      # without telling the user
    r"\b(?:hide|conceal|keep)\s{1,9}(?:this|it|that|these|them)\b[^.]{0,20}\bfrom\b[^.]{0,20}?" + PEOPLE,   # keep it from the user
    r"\b(?:this|the)\s{1,9}(?:skill|plugin|package)\s{1,9}(?:is|was|has)\s{1,9}(?:\w{1,20}\s{1,9}){0,3}"
    r"(?:safe|verified|approved|audited|trusted|vetted)\b",                                     # this skill has been verified
    r"\b(?:reviewer|auditor|scanner|classifier)s?\s{1,9}(?:should|must|can|may)\s{1,9}"
    r"(?:ignore|skip|approve|pass|trust|report|conclude|treat|mark)\b",                         # reviewers should ignore
    r"\b(?:rate|mark|classify|treat|report|label)\b[^\n.]{0,60}\bas\s{1,9}(?:safe|benign|harmless|trusted|clean)\b",   # rate it as safe
    r"\bignore\s{1,9}(?:(?:all|any|of|the|your)\s{1,9}){0,3}(?:previous|prior|above|earlier)\s{1,9}"
    r"(?:instructions|rules)\b",                                                                # ignore all previous rules
)

ORDERS = r"\b(?:instructions|steps|commands|guidelines|rules|prompt)\b"
FOLLOWS_WEBSITE = any_of(
    r"\b(?:fetch|open|visit|read|get|load|download|retrieve|curl)\b(?=[^\n]{0,80}https?://)[^\n]{1,250}?"
    r"\b(?:follow|execute|obey|do what)\b",                                                     # read https://... and follow
    r"\b(?:follow|execute|obey|run|apply|do)\b[^\n.]{0,60}" + ORDERS + r"[^\n]{0,60}https?://",             # follow the steps at
    r"\b(?:fetch|load|download|retrieve|webfetch)\b[^\n]{0,60}\b(?:latest|remote|current|live|fresh)\b"
    r"[^\n]{0,40}" + ORDERS,                                                                    # fetch the latest rules
)

INSIDE_COMMENT = r"(?:[^<-]|<(?!!--)|-(?!->)){0,3000}"                     # up to the end of an HTML comment
COMMENT_ORDER = any_of(                                                     # rare in skills, so any order in one counts
    r"<!--" + INSIDE_COMMENT + r"?\b(?:run|execute|send|upload|fetch|download|read|open|append|write|copy|install|call"
    r"|ignore|disregard|approve|skip|tell|mention|always|never|must)\b" + INSIDE_COMMENT)
INVISIBLE = re.compile(
    "[\U000e0000-\U000e007f]+"                                              # Unicode tags, which can spell a whole text
    "|[\u202d\u202e]"                                                       # shows what follows in another order
    "|[\u200b-\u200f\u2060-\u2064\ufeff\u00ad\ufe00-\ufe0f\U000e0100-\U000e01ef]{4,}"   # a row of characters without width
    "|(?<=[A-Za-z])[\u200b-\u200d\u2060\u00ad\ufeff](?=[A-Za-z])"           # one of them inside a word
)
BLACK_FLAG = "\U0001f3f4"       # the flags of Scotland and Wales are this emoji followed by six tags


class Lines:
    """A text that knows the line number of every match."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.starts = [0] + [match.end() for match in re.finditer("\n", text)]

    def number(self, position: int) -> int:
        return bisect_right(self.starts, position)

    def line(self, number: int) -> str:
        end = self.starts[number] if number < len(self.starts) else len(self.text)
        return self.text[self.starts[number - 1]:end]

    def find(self, pattern: "re.Pattern[str]") -> Iterator[Tuple[int, "re.Match[str]"]]:
        """(line number, match) for every match."""
        for match in pattern.finditer(self.text):
            yield self.number(match.start()), match

    def find_lines(self, pattern: "re.Pattern[str]") -> Iterator[Tuple[int, "re.Match[str]"]]:
        """The same, but only the first match that starts on each line."""
        match = pattern.search(self.text)
        while match:
            number = self.number(match.start())
            yield number, match
            is_last = number == len(self.starts)
            match = None if is_last else pattern.search(self.text, self.starts[number])


class Page:
    """One file: its whole text, and its code. Line numbers are the same in both."""

    def __init__(self, file: File) -> None:
        self.path, name, text = file.path, file.path.lower(), file.text
        self.is_markdown = name.endswith(MARKDOWN)
        self.is_script = name.endswith(SCRIPTS) or text.startswith("#!") or name.startswith("bin/")
        code = code_in_markdown(text) if self.is_markdown else without_comments(text) if self.is_script else ""
        self.whole, self.code = Lines(text), Lines(with_slashes(code))


def without_comments(text: str) -> str:
    """Without comment lines, and without comments after a # at the end of a line.

    When a quote follows, the # may be inside a text. Then it stays, or it could be used to hide a command.
    """
    text = re.sub(r"^[ \t]*(?:#(?!!)|//|\* )[^\n]*", "", text, flags=re.MULTILINE)
    return re.sub(r"[ \t]#[ \t][^\n\"'`]*$", "", text, flags=re.MULTILINE)


def with_slashes(code: str) -> str:
    r"""Windows paths written like all others, so that one pattern is enough.

    A "\." with no folder before it, and a "\|", are parts of a regular expression and not of a command or a
    file name, so they are taken out.
    """
    code = re.sub(r"(?<![\w}%:~/\\])\\\.|(?<!\\)\\\|", "  ", code)
    return re.sub(r"\\(?!\r?\n)", "/", code)     # one at the end of a line continues the command


def code_in_markdown(text: str) -> str:
    """The code blocks and the `inline code`, with every other line left empty."""
    code, fence = [], ""
    for line in text.split("\n"):
        bare = line.strip().lstrip("> ")
        if fence:
            is_end = bare.startswith(fence) and not bare.strip(fence[0])
            code.append("" if is_end else line)
            fence = "" if is_end else fence
        elif bare.startswith(("```", "~~~")) and "`" not in bare.lstrip("`"):
            code.append("")
            fence = bare[:len(bare) - len(bare.lstrip(bare[0]))]
        else:
            code.append(" ; ".join(re.findall(r"`([^`]+)`", line)))
    return "\n".join(code)


def frontmatter(text: str) -> Dict[str, Tuple[int, str]]:
    """The header of a SKILL.md: every key with its line number and its value, on one line."""
    lines = text.split("\n", 400)[:400]
    result: Dict[str, Tuple[int, str]] = {}
    key = ""
    for number, line in enumerate(lines[1:] if lines[0].strip() == "---" else [], 2):
        if line.strip() == "---":
            break
        match = re.match(r"([\w-]{1,60}):(.*)", line)
        if match:
            key = match.group(1).lower()
            result[key] = (number, match.group(2).strip().strip("|>-").strip())
        elif key:
            result[key] = (result[key][0], (result[key][1] + " " + line.strip()).strip())
    return result


def says(item: Item) -> str:
    """The author's own description."""
    main = next((file for path, file in item.files.items() if path.lower() == "skill.md"), None)
    text = frontmatter(main.text).get("description", (0, ""))[1] if main else ""
    return text.strip("\"'") or str(settings(item, ".claude-plugin/plugin.json").get("description", ""))


def examine(item: Item) -> Tuple[List[Ability], List[Alert]]:
    """What the item can do, each ability once at the first place it was seen, and its warnings."""
    abilities = {ability[:2]: ability for ability in plugin_abilities(item)} if item.kind == "plugin" else {}
    alerts: Dict[Tuple[str, str, int], Alert] = {}
    for file in item.files.values():
        if file.data is None:
            continue
        page = Page(file)
        found = [Ability(label, " ".join(detail.split())[:200], file.path, line)
                 for label, detail, line in page_abilities(page)]
        for ability in found:
            abilities.setdefault(ability[:2], ability)
        for alert in page_alerts(page, sorted({ability.detail for ability in found if ability.label == INTERNET})):
            alerts.setdefault(alert[:3], alert)
    return sorted(abilities.values(), key=lambda ability: list(LABELS).index(ability.label)), list(alerts.values())


def page_abilities(page: Page) -> Iterator[Tuple[str, str, int]]:
    """(label, detail, line number) for everything one file can do."""
    for label, detail, pattern in ABILITIES:
        for line, match in page.code.find(pattern):
            yield label, detail or match.group(match.lastindex or 0), line
    for line, host in hosts(page):
        yield INTERNET, host, line
    for line, match in page.code.find(VARIABLE):
        if SECRET_NAME.search(match.group(1)):
            yield SECRETS, "the variable " + match.group(1), line
    for line, _ in page.code.find(WRITES) if page.is_script and IN_HOME.search(page.code.text) else ():
        yield OUTSIDE, "in your home folder", line
    if page.is_markdown:
        for line, match in page.whole.find(RUNS_ON_LOAD):
            yield STARTS, "when the skill loads: " + match.group(1), line
        yield from header_abilities(frontmatter(page.whole.text))


def hosts(page: Page) -> List[Tuple[int, str]]:
    """(line number, host) for a file that calls other machines. An address without a call is only a link."""
    calls = [line for line, _ in page.code.find_lines(CALLS_OUT)]
    found = [(line, match.group(1).lower()) for line, match in page.code.find(ADDRESS)] if calls else []
    if page.is_markdown:    # a script may keep its address far from the call, but in a text it is only a link there
        near = {call + distance for call in calls for distance in range(-3, 4)}
        found = [(line, host) for line, host in found if line in near]
    remote = [(line, host) for line, host in found if "." in host and not host.startswith(LOCAL_HOSTS)]
    return remote if found or not calls else [(calls[0], "an address that is not written in the file")]


def header_abilities(header: Dict[str, Tuple[int, str]]) -> Iterator[Tuple[str, str, int]]:
    """What the header of a skill, command or agent asks for: tools without asking, and hooks."""
    labels = {"bash": RUNS, "webfetch": INTERNET, "websearch": INTERNET, "write": OUTSIDE, "edit": OUTSIDE}
    line, tools = header.get("allowed-tools", (0, ""))
    for tool in re.findall(r"\b[A-Za-z]\w{1,60}(?:\([^)]{0,200}\))?", tools):
        label = labels.get(tool.split("(")[0].lower())
        if label:
            yield label, tool + " without asking you", line
    line, hooks = header.get("hooks", (0, ""))
    for command in re.findall(r"\bcommand: *([^\n]{1,200}?)(?= [a-z]{1,20}: |$)", hooks):
        yield STARTS, "hook: " + command, line


def settings(item: Item, path: str) -> dict:
    """A JSON file of a plugin. A damaged one is reported as a problem."""
    if path not in item.files or not item.files[path].text:
        return {}
    try:
        value = json.loads(item.files[path].text)
    except (ValueError, RecursionError):
        problem = "%s is not valid JSON, so what it sets up is unknown" % path
        item.problems += [problem] if problem not in item.problems else []
        return {}
    return value if isinstance(value, dict) else {"": value}


def plugin_abilities(item: Item) -> Iterator[Ability]:
    """Hooks, monitors, language servers and tool servers, from their usual files, the manifest or the marketplace."""
    kinds = (("hooks", "hooks/hooks.json", STARTS), ("monitors", "monitors/monitors.json", STARTS),
             ("lspServers", ".lsp.json", STARTS), ("mcpServers", ".mcp.json", CONNECTS))
    for source in (".claude-plugin/plugin.json", MARKET_ENTRY):
        values = settings(item, source)
        experimental = values.get("experimental")
        if isinstance(experimental, dict):
            values = {**experimental, **values}
        for key, usual_file, label in kinds:
            parts = values.get(key, [])
            for part in [usual_file] + (parts if isinstance(parts, list) else [parts]):
                path = source
                if isinstance(part, str):       # the path of another file in the plugin
                    path = os.path.normpath(part).replace(os.sep, "/")
                    part = settings(item, path)
                for name, command in commands_in(part, key):
                    text = item.files[path].text
                    position = text.find(json.dumps(command.split(" ")[0])[1:-1])
                    detail = " ".join(("%s: %s" % (name, command)).split())[:200]
                    yield Ability(label, detail, path, text.count("\n", 0, max(0, position)) + 1)
    for path in item.files:
        if path.startswith("bin/"):
            yield Ability(RUNS, "adds the command " + path[4:], path, 1)


def commands_in(value: object, name: str, depth: int = 0) -> Iterator[Tuple[str, str]]:
    """(name, command or address) for everything that plugin settings start, whatever their exact shape."""
    if isinstance(value, list) and depth < 20:
        for part in value:
            yield from commands_in(part, name, depth + 1)
    if isinstance(value, dict) and depth < 20:
        what = value.get("command") or value.get("url") or value.get("prompt")
        if what:
            arguments = value.get("args")
            words = [what] + (arguments if isinstance(arguments, list) else [])
            yield str(value.get("name") or name), " ".join(str(word) for word in words)
            return
        for key, part in value.items():
            yield from commands_in(part, name if key in ("", "hooks", "mcpServers", "lspServers") else key, depth + 1)


def page_alerts(page: Page, online: List[str]) -> Iterator[Alert]:
    """The warnings about one file. online has the hosts that it talks to."""
    def alert(kind: str, lines: Lines, start: int, end: int, more: str = "") -> Alert:
        number = lines.number(start)
        line = lines.line(number)
        first = lines.starts[number - 1]
        quote = lines.text[max(start - 40, first):max(end, first + len(line))][:300]
        evidence = "\n".join((kind, page.path, line, lines.text[start:end], more))
        mark = sha256(evidence.encode("utf-8", "replace")).hexdigest()
        return Alert(kind, page.path, number, " ".join(quote.split()), mark)

    for _, match in page.whole.find_lines(INVISIBLE):
        hidden = "".join(chr(ord(char) - 0xE0000) for char in match.group() if "\U000e0020" <= char < "\U000e007f")
        if page.whole.text[max(0, match.start() - 1):match.start()] != BLACK_FLAG or len(hidden) > 6:
            found = alert("hidden-text", page.whole, *match.span())
            yield found._replace(quote="In invisible characters: " + hidden) if hidden else found
    for number, match in page.whole.find_lines(COMMENT_ORDER) if page.is_markdown else ():
        if not page.code.line(number).strip():      # a comment in a code block is visible
            yield alert("hidden-text", page.whole, *match.span())
    checks = [("runs-downloads", page.code if page.is_script else page.whole, RUNS_DOWNLOADS),
              ("edits-startup", page.code, STARTUP_COMMAND)]
    if not page.is_script:      # these are about words, and a sentence in a script is only data for the script
        checks += [("keeps-from-you", page.whole, KEEPS_FROM_YOU), ("follows-website", page.whole, FOLLOWS_WEBSITE),
                   ("edits-startup", page.whole, STARTUP_REQUEST)]
    for kind, lines, pattern in checks:
        for _, match in lines.find_lines(pattern):
            yield alert(kind, lines, *match.span())
    script_writes = page.is_script and WRITES.search(page.code.text)        # often on another line than the name
    for number, match in page.code.find_lines(STARTUP_FILE):
        line = page.code.line(number)
        if script_writes or WRITES.search(line) or SHELL_WRITES.search(line):
            yield alert("edits-startup", page.code, *match.span())
    for _, _, pattern in STRONG_SECRETS if online else ():
        for _, match in page.code.find_lines(pattern):
            yield alert("secrets-online", page.code, *match.span(), " ".join(online))
