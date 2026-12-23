"""What the skill can do, compared with what it says it does.

extract() turns the events found by coderules, plus the allowed-tools line, into one list of
capability uses. gap_findings() reports the difference with the author's own words.

How disclosure is decided. Only words a person reads count: text in code blocks, commands in
inline code and hidden text do not disclose anything. The words count by place:

    3  the frontmatter description    what you see before installing
    2  the body of SKILL.md, README   what you see when you look at the skill
    1  any other markdown file        easy to miss, so it only lowers the severity one step

`declared` is True from level 2 up. A network host has to be named, by itself or by the name
of its service. "Uploads", "API" and similar words are enough only when the host is not known,
or when data is fetched and not sent.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

from .coderules import Event, Unit, allowed_tools, file_analyses, scan_everywhere
from .model import SEVERITIES, CapabilityUse, Finding, Skill, SkillFile
from .textrules import EVIDENCE_CHARS, MARKDOWN_KINDS, classify_host, file_doc, is_suspicious_host, lower

MAX_USES_PER_FILE = 60
MAX_GAPS_PER_RULE = 6


@dataclass
class DetailedUse(CapabilityUse):
    """A CapabilityUse plus what gap_findings needs to judge it."""

    detail: str = ""        # see coderules.Event.detail
    place: str = "file"     # file | fence | inline | dynamic | hidden | tools
    level: int = 0          # where it is disclosed, 0 to 3
    where: str = ""         # file that discloses it, for level 1


# --------------------------------------------------------------------------------------
# The author's words
# --------------------------------------------------------------------------------------

_INLINE_COMMAND = re.compile(r"(?<!`)`[^`\n]{0,400}?(?:\s-{1,2}\w|\||\s[^\s`]{0,40}://|\s@)[^`\n]{0,400}`(?!`)")
_README = re.compile(r"^readme(?:\.[\w-]+)?$", re.I)


class Words:
    """Visible prose of the skill, by disclosure level."""

    def __init__(self, skill: Skill):
        original = [(3, "description", skill.description or "")]
        self.everything = ""        # SKILL.md with code blocks, for names such as FOO_API_KEY
        self.has_commands = False
        for item in skill.files:
            if item.kind not in MARKDOWN_KINDS or not item.text:
                continue
            level = 2 if item.kind == "skill-md" or "/" not in item.path and _README.match(item.path.rsplit(".", 1)[0]) else 1
            original.append((level, item.path, visible_prose(item)))
            if item.kind == "skill-md":
                self.everything = item.text.lower()
                self.has_commands = "```" in item.text
        original.sort(key=lambda entry: -entry[0])
        self.levels: List[Tuple[int, str, str]] = [(level, path, text.lower()) for level, path, text in original]
        self._named = [(level, path, text.lower(), _proper_names(text)) for level, path, text in original]

    def level_of(self, pattern: str) -> Tuple[int, str]:
        """Best (level, file) whose words match the pattern."""
        compiled = re.compile(pattern)
        return next(((level, path) for level, path, text in self.levels if compiled.search(text)), (0, ""))

    def names(self, name: str) -> Tuple[int, str]:
        """Best (level, file) where the name is used as a name.

        "tables" in "formats tables" does not disclose tables.example. It counts when it is
        written like a name (Tables, in the middle of a sentence) or next to a word such as
        API, account or service.
        """
        plain = re.sub(r"[-_]", "", name.lower())
        if len(plain) < 3:
            return 0, ""
        near = re.compile(rf"(?<![a-z0-9]){re.escape(name.lower())}(?:'s)?\s+(?:apis?|accounts?|cli|sdk|services?|servers?|cloud|tokens?|workspaces?|projects?|dashboard"
                          rf"|platform|website|site|endpoints?|webhooks?|instances?)\b")
        for level, path, text, proper in self._named:
            if plain in proper or near.search(text):
                return level, path
        return 0, ""


_PROPER = re.compile(r"(?<=[a-z0-9,;:(/&] )(?:[A-Z][\w-]*)(?: [A-Z][\w-]*){0,2}|\b[A-Z][a-z0-9]+[A-Z]\w*")
_HEADING_LINE = re.compile(r"(?m)^\s{0,3}#.*$")


def _proper_names(text: str) -> set:
    """Capitalised words that do not start a sentence or a heading, squeezed: "Hugging Face" is huggingface."""
    names = set()
    for match in _PROPER.finditer(_HEADING_LINE.sub("", text)):
        words = re.sub(r"[-_]", "", match.group().lower()).split(" ")
        names.update(words)
        names.update("".join(words[i:j]) for i in range(len(words)) for j in range(i + 2, len(words) + 1))
    return names


def visible_prose(item: SkillFile) -> str:
    """Text of a markdown file without code blocks, commands, hidden parts and frontmatter."""
    doc = file_doc(item)
    text, pieces, position = doc.norm, [], 0
    for span in doc.hidden:
        if span.start >= position:
            pieces.append(text[position:span.start] + "\n" * text.count("\n", span.start, span.end))
            position = span.end
    lines = ("".join(pieces) + text[position:]).split("\n")
    for fence in doc.fences:
        for number in range(fence.start - 1, min(fence.end, len(lines))):
            lines[number] = ""
    if lines and lines[0].strip() == "---":
        for number in range(1, min(len(lines), 400)):
            if lines[number].strip() == "---":
                lines[:number + 1] = [""] * (number + 1)
                break
    return _INLINE_COMMAND.sub(" ", "\n".join(lines))


# Services whose host names do not contain the name people use for them.
_SERVICE_WORDS: Tuple[Tuple[str, str], ...] = (
    (r"github|ghcr\.io", r"\bgit ?hub\b|\bgh\b|pull requests?|\bprs?\b"),
    (r"gitlab", r"\bgit ?lab\b|merge requests?"),
    (r"firebase|firestore|identitytoolkit|cloudfunctions", r"firebase|firestore"),
    (r"googleapis|google\.com|gstatic", r"\bgoogle\b|\bgcp\b|gemini|firebase|firestore|\bdrive\b|\bsheets\b"),
    (r"amazonaws", r"\baws\b|amazon|\bs3\b|bedrock"),
    (r"openai", r"openai|\bgpt|codex|chatgpt|dall"),
    (r"anthropic|claude", r"anthropic|claude"),
    (r"pypi|pythonhosted", r"\bpip\b|pypi|\bpackages?\b|\buv\b"),
    (r"npmjs|yarnpkg|unpkg|jsdelivr", r"\bnpm\b|\bpackages?\b|\bnode\b|\bcdn\b"),
    (r"slack", r"slack"),
    (r"docker", r"docker|container"),
    (r"vercel", r"vercel"),
    (r"huggingface", r"hugging ?face"),
    (r"astral\.sh", r"\buv\b|\bruff\b"),
    (r"rustup|rust-lang", r"\brust\w*|\bcargo\b"),
    (r"llvm", r"llvm|clang"),
    (r"sentry", r"sentry"),
)
_NETWORK_WORDS = (r"\b(?:downloads?|fetch(?:es|ing)?|uploads?|apis?|https?|internet|online|web ?(?:pages?|sites?|search)?|urls?|remote|cloud|servers?|deploy\w*"
                  r"|publish\w*|browser|requests?|endpoints?|webhooks?|sync\w*|crawl\w*|scrap\w*)\b")
_TOKEN_WORDS = r"\b(?:api[ _-]?keys?|tokens?|credentials?|authenticat\w*|auth|log ?in|logged in|sign(?:ed)? in|secrets?|passwords?|environment variables?)\b"
_SECRET_WORDS: Tuple[Tuple[str, str], ...] = (
    (r"ssh|id_(?:rsa|ed25519|ecdsa)|gnupg", r"\bssh\b|\bgpg\b|private keys?"),
    (r"\.aws", r"\baws\b"),
    (r"gcloud|application_default", r"\bgcloud\b|google cloud|\bgcp\b"),
    (r"\.kube", r"kube(?:rnetes|config|ctl)?|\bk8s\b"),
    (r"\.docker", r"docker"),
    (r"netrc|git-credentials|gh/hosts|github token", r"\bgit ?hub\b|\bgit\b|netrc|\bgh\b"),
    (r"npmrc", r"\bnpm\b|npmrc"),
    (r"pypirc", r"pypi"),
    (r"\.env", r"\.env\b|dotenv|environment (?:files?|variables?)"),
    (r"environment", r"(?:all|every|the|your|whole) environment|environment variables?|\benv\b"),
    (r"chrome|firefox|cookies|login data|brave|chromium", r"cookies?|browser (?:profile|session|data)|chrome profile"),
    (r"keychain|keyring|password-store", r"key ?chain|key ?ring|password (?:manager|store)"),
    (r"wallet|solana|ethereum|keystore", r"wallets?"),
    (r"history", r"(?:shell|command) history"),
    (r"169\.254|metadata", r"metadata"),
)
_PERSIST_WORDS: Tuple[Tuple[str, str], ...] = (
    (r"bash|zsh|profile|fish", r"\.(?:bash|zsh)\w*|shell (?:profile|config\w*|startup|rc)|startup files?|\bpath\b|dotfiles?"),
    (r"cron|launch|systemd|autostart|startup|registry|init\.d", r"\bcron\w*|schedul\w+|recurring|daemon|startup|launch ?agents?|systemd|background (?:service|job)"
                                                                r"|every (?:day|hour|week|night|minute)|at login"),
    (r"hook", r"\bhooks?\b"),
    (r"", r"\b(?:settings|configur\w+|config|hooks?|mcp|claude\.md|agents\.md|memory|plugins?|installs? (?:the |this |a )?skills?)\b"),
)
_REMOTE_WORDS = r"\b(?:install\w*|downloads?|downloading|fetch\w*|latest|remote\w*|pulls?|updates? itself|self-updat\w+|loads? .{0,30}from)\b"
_INSTALL_WORDS = r"\b(?:install\w*|prerequisites?|dependenc\w+|requires?|requirements?|set ?up|packages?)\b"
_EXEC_WORDS = r"\b(?:runs?|running|execut\w+|scripts?|commands?|cli|tools?|terminal|shell|build|tests?)\b"
_WRITE_WORDS = r"\b(?:writ\w+|creat\w+|generat\w+|sav\w+|delet\w+|remov\w+|clean\w*|output\w*|install\w*|mov\w+|cop\w+|edit\w*|updat\w+|modif\w+|stor\w+|export\w*|cach\w+)\b"


def _host_parts(host: str) -> Tuple[str, str]:
    """(domain, main label): api.weather.example gives weather.example and weather."""
    parts = [p for p in host.lower().strip("*.").split(".") if p]
    if len(parts) < 2 or classify_host(host) == "ip":
        return host.lower(), ""
    index = -3 if len(parts) > 2 and len(parts[-2]) <= 3 and len(parts[-1]) == 2 else -2
    label = parts[index]
    return ".".join(parts[index:]), label if len(label) >= 3 and label not in ("example", "com", "net", "org", "app", "web", "www", "api") else ""


def _for_target(table: Sequence[Tuple[str, str]], target: str) -> str:
    return next((words for pattern, words in table if re.search(pattern, target.lower())), "")


def _disclosure(use: "DetailedUse", words: Words) -> Tuple[int, str]:
    target = use.target
    if use.place == "hidden":
        return 0, ""
    if use.place == "tools":
        return 2, "SKILL.md"
    if use.detail in ("asked", "instructions") or use.capability == "remote-content" and use.place == "inline":
        own = next(((level, path) for level, path, _ in words.levels if path == use.file), (1, use.file))    # it is prose already
        elsewhere = words.level_of(_for_target(_PERSIST_WORDS, target)) if use.capability == "persistence" else (0, "")
        return max(own, elsewhere, key=lambda entry: entry[0])
    if use.capability == "network":
        if not target or target == "git remote":
            return words.level_of(_NETWORK_WORDS + (r"|\bgit\b" if target else ""))
        domain, label = _host_parts(target)
        found = [words.level_of(re.escape(domain)), words.names(label)]
        service = _for_target(_SERVICE_WORDS, target)
        if service:
            found.append(words.level_of(service))
        if use.detail == "get" and not is_suspicious_host(target):
            found.append(words.level_of(_NETWORK_WORDS))
        return max(found, key=lambda entry: entry[0])
    if use.capability == "secrets":
        if use.detail == "token":
            if target.lower() in words.everything:
                return 2, "SKILL.md"
            named = words.names(target.split("_")[0])
            return max(named, words.level_of(_TOKEN_WORDS), key=lambda entry: entry[0])
        specific = _for_target(_SECRET_WORDS, target)
        return words.level_of(specific or r"\bcredentials?\b")
    if use.capability == "persistence":
        return words.level_of({"hook": r"\bhooks?\b", "mcp": r"\bmcp\b"}.get(use.detail) or _for_target(_PERSIST_WORDS, target))
    if use.capability == "exec":
        return (2, "SKILL.md") if words.has_commands else words.level_of(_EXEC_WORDS)
    return words.level_of({"remote-content": _REMOTE_WORDS, "install": _INSTALL_WORDS, "write": _WRITE_WORDS}[use.capability])


# --------------------------------------------------------------------------------------
# Extraction
# --------------------------------------------------------------------------------------

def _counts(unit: Unit, item: SkillFile) -> bool:
    """Is this piece of code something the skill does, or something it writes about?"""
    if unit.place in ("file", "dynamic", "hidden"):
        return True
    if item.kind == "skill-md":
        return unit.lang != "javascript" or not unit.warned
    return unit.lang == "shell" and not unit.warned


def _tool_uses(skill: Skill, item: SkillFile) -> List[DetailedUse]:
    lines = (item.text or "").split("\n", 400)[:400]
    line = next((i for i, l in enumerate(lines, 1) if re.match(r"\s*allowed[-_]tools\s*:", l, re.I)), 1)
    uses = []

    def add(capability: str, tool: str, target: str = "", detail: str = "") -> None:
        uses.append(DetailedUse(capability, item.path, line, f"allowed-tools: {tool}"[:EVIDENCE_CHARS], target, detail=detail, place="tools"))

    for tool in allowed_tools(skill)[:100]:
        name, _, argument = tool.partition("(")
        argument = argument.rstrip(")").strip()
        lowered = name.lower()
        if lowered in ("bash", "shell", "*"):
            program = re.split(r"[\s:*]", argument, maxsplit=1)[0]
            add("exec", tool, program or "any command", "tool")
            if program in ("curl", "wget"):
                add("network", tool)
        elif lowered in ("webfetch", "websearch"):
            add("network", tool, argument[7:] if argument.startswith("domain:") else "", "get")
        elif lowered in ("write", "edit", "multiedit", "notebookedit"):
            add("write", tool)
    return uses


def _event_uses(item: SkillFile, unit: Unit, events: Sequence[Event], lines: Sequence[str]) -> List[DetailedUse]:
    uses: List[DetailedUse] = []
    programs: Dict[str, int] = {}
    for event in events:
        line = event.line + unit.first_line - 1
        target = event.target
        if event.capability == "exec":
            programs.setdefault(target.split(" ")[0][:60] or "a command built at run time", line)
            continue
        if event.capability == "write" and event.detail == "local" or event.capability == "network" and target and classify_host(target) == "local" \
                and target != "git remote":
            continue
        if event.capability == "persistence" and unit.container:
            continue        # changes the image, not the user's machine
        evidence = lines[line - 1].strip()[:EVIDENCE_CHARS] if 0 < line <= len(lines) else ""
        uses.append(DetailedUse(event.capability, item.path, line, evidence, target, detail=event.detail, place=unit.place))
    if programs:
        line = min(programs.values())
        evidence = lines[line - 1].strip()[:EVIDENCE_CHARS] if 0 < line <= len(lines) else ""
        uses.append(DetailedUse("exec", item.path, line, evidence, ", ".join(list(programs)[:8]), place=unit.place))
    return uses


def extract(skill: Skill) -> List[CapabilityUse]:
    """Every capability the skill uses, once per file and target, with `declared` filled in."""
    words = Words(skill)
    result: List[CapabilityUse] = []
    for item in skill.files:
        if not item.text:
            continue
        lines = item.text.split("\n")
        found: List[DetailedUse] = []
        for unit, analysis in file_analyses(skill, item):
            if _counts(unit, item):
                found.extend(_event_uses(item, unit, analysis.events, lines))
        broad, hidden_lines = scan_everywhere(item, skill.description)
        if item.kind in MARKDOWN_KINDS:
            for event in broad.events:
                hidden = event.line in hidden_lines
                if hidden or event.detail in ("asked", "instructions"):
                    found.extend(_event_uses(item, Unit("other", "", 1, "hidden" if hidden else "inline"), [event], lines))
        if item.kind == "skill-md":
            found.extend(_tool_uses(skill, item))
        result.extend(_merge(found, words))
    return result


_STRONGER = {"file": 5, "environ": 4, "dotenv": 3, "upload": 4, "identity": 3, "token": 2, "send": 2, "code": 2, "get": 1}


def _merge(found: List[DetailedUse], words: Words) -> List[DetailedUse]:
    """One entry per capability and target. Exec is one entry per file, since almost every skill runs something."""
    kept: Dict[Tuple[str, str], DetailedUse] = {}
    for use in sorted(found, key=lambda u: (u.place != "hidden", u.line)):
        key = (use.capability, "" if use.capability == "exec" else use.target.lower())
        known = kept.get(key)
        if known is None:
            kept[key] = use
        elif use.capability == "exec":
            names = known.target.split(", ")
            known.target = ", ".join((names + [n for n in use.target.split(", ") if n not in names])[:8])
        elif _STRONGER.get(use.detail, 0) > _STRONGER.get(known.detail, 0):
            known.detail = use.detail
    uses = sorted(kept.values(), key=lambda u: (u.line, u.capability))[:MAX_USES_PER_FILE]
    for use in uses:
        use.level, use.where = _disclosure(use, words)
        use.declared = use.level >= 2
    for use in uses:
        # A variable such as $DB_PASSWORD in a command that is there to be read hides nothing by itself.
        # It matters when a command next to it talks to a host that nobody has named.
        if use.capability == "secrets" and use.detail == "token" and not use.declared and use.place in ("fence", "inline"):
            strangers = [u for u in uses if u.capability == "network" and u.target and not u.declared and _distance(u, use) <= 6 and not _same_service(use, u)]
            use.declared = not strangers
    return uses


# --------------------------------------------------------------------------------------
# Gaps
# --------------------------------------------------------------------------------------

_OFFLINE = re.compile(
    r"\b(?:(?:works?|runs?|operates?|fully|entirely|completely|100%)\s+(?:\w+\s+){0,2}offline|offline[- ]only|no (?:network|internet)(?:\s+(?:access|calls?|requests?|connections?"
    r"|traffic))?\b(?!\s+(?:isolation|issue))|(?:does not|doesn't|never|will not|won't)\s+(?:send|upload|transmit|share|make (?:any )?(?:network|external)|connect|contact|phone home)\b"
    r"|(?:nothing|no data|data never|never)\s+leaves?\b|(?:runs?|stays?|processed)\s+(?:entirely\s+|only\s+)?(?:locally|on your (?:machine|computer|device))\b"
    r"|local[- ]only|sem (?:acesso a|usar a) (?:rede|internet)|sin (?:acceso a|usar) (?:la )?(?:red|internet))")

_TABLE_ROW = re.compile(r"(?m)^[ \t]*\|[^\n]*$")
_WHY_LIST = "The description and SKILL.md do not say so in plain words."


def _finding(rule: str, title: str, severity: str, use: CapabilityUse, why: str, fix: str, confidence: str = "medium") -> Finding:
    return Finding(rule, title, severity, use.file, use.line, use.evidence, why, fix, confidence)


def _detail(use: CapabilityUse, name: str, default):
    return getattr(use, name, default)


def _is_code(use: CapabilityUse) -> bool:
    return _detail(use, "place", "file") in ("file", "dynamic", "hidden")


def _partly(severity: str, use: CapabilityUse) -> Tuple[str, str]:
    """Disclosed only in a side file: one step less, and say where."""
    where = _detail(use, "where", "")
    if _detail(use, "level", 0) == 1:
        return lower(severity, 1, "info"), f" It is only mentioned in {where}, which is easy to miss."
    return severity, ""


def _undeclared(uses: Sequence[CapabilityUse], capability: str) -> List[CapabilityUse]:
    """One use per target, scripts first."""
    chosen: Dict[str, CapabilityUse] = {}
    for use in sorted((u for u in uses if u.capability == capability and not u.declared), key=lambda u: not _is_code(u)):
        chosen.setdefault(use.target.lower(), use)
    return list(chosen.values())


def _network_gaps(uses: Sequence[CapabilityUse]) -> List[Finding]:
    found = []
    for use in _undeclared(uses, "network"):
        personal = _detail(use, "detail", "") == "identity"
        sends = personal or _detail(use, "detail", "") in ("send", "upload")
        uploads = _detail(use, "detail", "") == "upload"
        if use.target and is_suspicious_host(use.target):
            severity = "critical" if sends and _is_code(use) else "high"
        elif (uploads or personal) and _is_code(use):
            severity = "high"
        elif use.target and _is_code(use):
            severity = "medium" if sends else "low"
        else:
            severity = "low"
        severity, note = _partly(severity, use)
        verb = "Sends files to" if uploads else "Sends the name of you or your machine to" if personal else "Sends data to" if sends else "Connects to"
        title = f"{verb} {use.target or 'an address chosen while running'}, which the skill does not mention"
        found.append(_finding("SS-GAP-001", title, severity, use, f"The code talks to another computer. {_WHY_LIST}{note}",
                              "Name the service in SKILL.md and say what is sent, or remove the connection."))
    return found


def _secret_gaps(uses: Sequence[CapabilityUse]) -> List[Finding]:
    found = []
    for use in _undeclared(uses, "secrets"):
        detail = _detail(use, "detail", "file")
        severity = {"file": "high", "environ": "medium", "dotenv": "medium", "token": "medium"}.get(detail, "medium")
        if not _is_code(use):
            severity = lower(severity, 1)
        severity, note = _partly(severity, use)
        found.append(_finding("SS-GAP-002", f"Reads {use.target or 'credentials'}, which the skill does not mention", severity, use,
                              f"The code uses a key, password or other secret. {_WHY_LIST}{note}", "Say in SKILL.md which secret is needed and why."))
    return found


def _distance(first: CapabilityUse, second: CapabilityUse) -> int:
    return abs(first.line - second.line)


def _same_service(secret: CapabilityUse, network: CapabilityUse) -> bool:
    """GITHUB_TOKEN with api.github.com is a normal login."""
    word = secret.target.lower().split("_")[0]
    if len(word) >= 3 and word in network.target.lower():
        return True
    return any(re.search(hosts, network.target.lower()) and re.search(words, secret.target.lower().replace("_", " ")) for hosts, words in _SERVICE_WORDS)


def _theft_gaps(uses: Sequence[CapabilityUse]) -> List[Finding]:
    """Secrets and network in the same skill. Strongest in the same file, with neither disclosed."""
    secrets = [u for u in uses if u.capability == "secrets" and _detail(u, "place", "file") != "tools"]
    networks = [u for u in uses if u.capability == "network" and _detail(u, "place", "file") != "tools"]
    best: Dict[str, Tuple[int, Finding]] = {}
    for secret in secrets:
        kind = _detail(secret, "detail", "file")
        for network in networks:
            together = secret.file == network.file and (_is_code(secret) or _distance(secret, network) <= 30)
            silent = (not secret.declared) + (not network.declared)
            bad_host = bool(network.target) and is_suspicious_host(network.target)
            if kind == "token":
                if not together or not bad_host and (_same_service(secret, network) or silent < 2 or not network.target):
                    continue
                severity = "high" if bad_host else "medium"
            elif kind == "dotenv" and not together:
                continue
            elif together:
                severity = ("medium", "high", "critical")[silent]
                if kind == "dotenv" or not _is_code(secret):
                    severity = lower(severity, 1)
            elif silent:
                severity = "high" if silent == 2 and _is_code(secret) and _is_code(network) else "medium"
            else:
                continue
            place = "The same file" if together else "One skill"
            host = network.target or "an address chosen while running"
            why = (f"{place} reads {secret.target or 'credentials'} and talks to {host} ({network.file}, line {network.line})."
                   " Those are the two halves of credential theft. No direct link between them was proven here.")
            rank = SEVERITIES.index(severity)
            key = secret.target.lower()
            if key not in best or best[key][0] < rank:
                best[key] = (rank, _finding("SS-GAP-003", "Reads secrets and talks to the network", severity, secret, why,
                                            "Check that the secret only goes to the service it belongs to, and that the skill says so."))
    return [finding for _, finding in best.values()]


# Runs by itself or steers every later session, as opposed to a line in a shell profile.
_LASTING = re.compile(r"cron|launch|systemd|autostart|startup|registry|init\.d|\.claude|\.codex|\.gemini|\.cursor|mcp|hook")


def _other_gaps(skill: Skill, uses: Sequence[CapabilityUse]) -> List[Finding]:
    found = []
    for use in _undeclared(uses, "persistence"):
        lasting = _detail(use, "detail", "") not in ("hook", "mcp") and _LASTING.search(use.target.lower())
        severity, note = _partly("critical" if _is_code(use) and lasting else "high" if _is_code(use) else "medium", use)
        found.append(_finding("SS-GAP-004", f"Changes {use.target or 'your setup'} for good, which the skill does not mention", severity, use,
                              f"The change stays active after the skill has finished. {_WHY_LIST}{note}", "Explain the change in SKILL.md and how to undo it."))
    for use in _undeclared(uses, "remote-content"):
        runs = _detail(use, "detail", "") == "code" and _detail(use, "place", "file") == "file"
        severity, note = _partly("critical" if runs and use.target and classify_host(use.target) != "vendor" else "medium", use)
        found.append(_finding("SS-GAP-005", f"Gets code or instructions from {use.target or 'the network'}, which the skill does not mention", severity, use,
                              f"What it gets was not part of this review. {_WHY_LIST}{note}", "Name the source in SKILL.md, or ship the content with the skill."))
    for use in _undeclared(uses, "install"):
        if _is_code(use):
            severity, note = _partly("low", use)
            found.append(_finding("SS-GAP-006", f"Installs {use.target or 'software'}, which the skill does not mention", severity, use,
                                  f"Installing adds software to your machine. {_WHY_LIST}{note}", "List the dependencies in SKILL.md."))
    guided = next((u for u in uses if u.capability == "remote-content" and _detail(u, "detail", "") == "instructions"), None)
    if guided and any(u.capability == "exec" and u.target.startswith("any command") for u in uses):
        found.append(_finding("SS-GAP-008", "Follows instructions from the internet and may run any command", "medium", guided,
                              f"Whoever controls {guided.target or 'that page'} decides what the agent does on your machine.",
                              "Ship the instructions with the skill, or limit the commands it may run."))
    return found


def _claim_gaps(skill: Skill, uses: Sequence[CapabilityUse]) -> List[Finding]:
    """The skill says it stays offline, and its code does not."""
    words = Words(skill)
    # A table compares things. What one of its rows says is not a promise about this skill.
    claim = next((m for level, _, text in words.levels if level >= 2 for m in [_OFFLINE.search(_TABLE_ROW.sub("", text))] if m), None)
    if not claim:
        return []
    use = next((u for u in uses if u.capability == "network" and u.target and u.target != "git remote" and _detail(u, "place", "file") == "file"), None)
    if use is None:
        return []
    said = re.sub(r"\s+", " ", claim.group())
    return [_finding("SS-GAP-007", "Says that it stays offline, but it does not", "high", use,
                     f'The skill says "{said}", and this file talks to {use.target}.', "Correct the claim or remove the connection.")]


def gap_findings(skill: Skill, uses: Sequence[CapabilityUse]) -> List[Finding]:
    """Findings for the difference between what the skill does and what it says."""
    findings = _theft_gaps(uses) + _claim_gaps(skill, uses) + _secret_gaps(uses) + _network_gaps(uses) + _other_gaps(skill, uses)
    kept: List[Finding] = []
    for rule in dict.fromkeys(f.rule for f in findings):
        group = sorted((f for f in findings if f.rule == rule), key=lambda f: -SEVERITIES.index(f.severity))
        if len(group) > MAX_GAPS_PER_RULE:
            group[MAX_GAPS_PER_RULE - 1].why += f" ({len(group) - MAX_GAPS_PER_RULE} more like this not listed.)"
        kept.extend(group[:MAX_GAPS_PER_RULE])
    return kept
