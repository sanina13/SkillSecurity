"""Find the skills and plugins on this machine and read their files.

Nothing found here is ever run or imported, and links inside a skill are never followed.
"""

import hashlib
import json
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple

MAX_FILE = 1_000_000    # bytes of one file that are looked at
MAX_TEXT = 20_000_000   # the same for one skill or plugin, all files together
MAX_FILES = 3000        # files of one skill or plugin

# Folders that hold skills, inside the home folder and inside a project.
SKILL_ROOTS = (".claude/skills", ".agents/skills", ".codex/skills", ".cursor/skills")

# A file with one of these endings is read as text even when it holds zero bytes,
# so that a stray zero byte can not hide a script from the check.
TEXT_ENDINGS = (".md", ".mdx", ".txt", ".json", ".yaml", ".yml", ".toml", ".py", ".sh", ".bash", ".zsh",
                ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".php", ".ps1", ".bat", ".cmd")

# Name given to what a marketplace adds to a plugin, such as hooks. It has no file of its own.
MARKET_ENTRY = "marketplace entry"


@dataclass
class File:
    path: str                   # inside the skill, with forward slashes
    sha: str = ""               # hash of the whole file, empty when it could not be read
    runnable: bool = False      # the executable bit
    data: Optional[bytes] = None    # the first MAX_FILE bytes, None for a binary file
    unread: str = ""            # what was not looked at, and why
    blind: bool = False         # True when a later change could go unnoticed

    @property
    def text(self) -> str:
        if self.data is None:
            return ""
        if self.data[:2] in (b"\xff\xfe", b"\xfe\xff"):
            return self.data.decode("utf-16", "replace")
        return self.data.decode("utf-8-sig", "replace")


@dataclass
class Item:
    """One skill or one plugin."""
    kind: str                   # "skill" or "plugin"
    name: str
    folder: Path                # the real folder, after following the link that installed it
    places: List[str]           # where it is installed. Approvals are remembered per place
    market_entry: str = ""      # JSON that the marketplace adds to a plugin
    files: Dict[str, File] = field(default_factory=dict)
    problems: List[str] = field(default_factory=list)


def claude_folder() -> Path:
    return Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude")


def load_json(path: Path) -> dict:
    """Read a JSON object. A missing file is an empty object, a damaged one raises ValueError."""
    try:
        value = json.loads(path.read_bytes().decode("utf-8-sig"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, RecursionError) as error:
        raise ValueError("%s can not be read (%s)" % (path, type(error).__name__))
    if not isinstance(value, dict):
        raise ValueError("%s does not hold a JSON object" % path)
    return value


def is_plugin(folder: Path) -> bool:
    return os.path.isfile(folder / ".claude-plugin" / "plugin.json")


def item_folders(folder: Path, depth: int = 3) -> Iterator[Path]:
    """Skill and plugin folders, this one or below it. It does not look inside a folder that is one itself."""
    try:
        names = sorted(os.listdir(folder))
    except OSError:
        return
    if is_plugin(folder) or "skill.md" in [name.lower() for name in names]:
        yield folder
    elif depth > 0:
        for name in names:
            if name not in (".git", ".staging", "node_modules") and os.path.isdir(folder / name):
                yield from item_folders(folder / name, depth - 1)


def make_item(folder: Path) -> Item:
    """Describe the skill or plugin in a folder. Its files are read later, by read_item."""
    return Item("plugin" if is_plugin(folder) else "skill", folder.name, Path(os.path.realpath(folder)), [str(folder)])


def find_items() -> Tuple[List[Item], List[str]]:
    """Every skill and plugin once, although it may be installed in several places, and what went wrong."""
    roots = [claude_folder() / "skills"]
    roots += [Path.home() / root for root in SKILL_ROOTS[1:]]
    roots += [Path.cwd() / root for root in SKILL_ROOTS]
    found = [make_item(folder) for root in roots for folder in item_folders(Path(os.path.realpath(root)))]
    problems: List[str] = []
    try:
        found += find_plugins(claude_folder() / "plugins")
    except ValueError as error:
        problems.append("Installed plugins are missing from this list: %s." % error)
    items: Dict[Tuple[Path, str], Item] = {}
    for item in found:
        known = items.setdefault((item.folder, item.market_entry), item)
        known.places += [place for place in item.places if place not in known.places]
    return list(items.values()), problems


def find_plugins(base: Path) -> List[Item]:
    """Plugins that Claude Code installed, then the ones it synced from claude.ai."""
    found = []
    markets = load_json(base / "known_marketplaces.json")
    plugins = load_json(base / "installed_plugins.json").get("plugins")
    for name, installs in sorted(plugins.items() if isinstance(plugins, dict) else []):
        for install in installs if isinstance(installs, list) else [installs]:
            if not isinstance(install, dict) or not install.get("installPath"):
                continue
            # An update installs into a new folder, so the place is the name and not the path.
            place = "%s, %s plugin" % (name, install.get("scope", "user"))
            if install.get("projectPath"):
                place += " of %s" % install["projectPath"]
            entry = install.get("entryDeclarations")
            entry = entry if isinstance(entry, dict) else {}
            folder = live_folder(markets.get(name.rpartition("@")[2]), entry) or Path(str(install["installPath"]))
            added = {key: value for key, value in entry.items() if key not in ("strict", "relativeSource")}
            found.append(Item("plugin", name, Path(os.path.realpath(folder)), [place],
                              json.dumps(added, indent=2, sort_keys=True) if added else ""))
    for folder in sorted((base / "synced").glob("*/*")):
        if is_plugin(folder) or (folder / "skills").is_dir():
            found.append(Item("plugin", folder.name, Path(os.path.realpath(folder)), [str(folder)]))
    return found


def live_folder(market: object, entry: dict) -> Optional[Path]:
    """Claude Code reads a plugin from a marketplace that is a local folder straight from that folder."""
    source = market.get("source") if isinstance(market, dict) else None
    if not isinstance(source, dict) or source.get("source") != "directory":
        return None
    folder = Path(str(source.get("path"))) / str(entry.get("relativeSource", ""))
    return folder if entry.get("relativeSource") and folder.is_dir() else None


def read_item(item: Item) -> Item:
    """Read and hash all files of a skill or plugin."""
    item.files, item.problems = {}, []
    if item.market_entry:
        data = item.market_entry.encode("utf-8", "replace")
        item.files[MARKET_ENTRY] = File(MARKET_ENTRY, hashlib.sha256(data).hexdigest(), data=data[:MAX_FILE])
    if not item.folder.is_dir():
        item.problems.append("the folder %s is missing" % item.folder)
    room = MAX_TEXT
    for path in list_files(item.folder):
        if len(item.files) >= MAX_FILES:
            item.problems.append("it has more than %d files, and the rest was neither looked at nor compared" % MAX_FILES)
            break
        file = read_file(item.folder, path)
        if file.data is not None and len(file.data) > room:
            file.data, file.unread = None, "over the limit of %d MB of text" % (MAX_TEXT // 1_000_000)
        room -= len(file.data or b"")
        item.files[path] = file
    return item


def list_files(folder: Path) -> Iterator[str]:
    """Paths of all files, in a fixed order. A link counts as a file, a folder that can not be opened ends in /."""
    closed: List[OSError] = []
    for base, folders, names in os.walk(folder, onerror=closed.append):
        inside = os.path.relpath(base, folder).replace(os.sep, "/")
        prefix = "" if inside == "." else inside + "/"
        links = [name for name in folders if is_link(os.path.join(base, name))]
        folders[:] = sorted(name for name in folders if name not in links and prefix + name not in (".git", ".in_use"))
        for name in sorted(names + links):
            if not is_ignored(prefix + name, base):
                yield prefix + name
    for error in closed:
        yield os.path.relpath(error.filename, folder).replace(os.sep, "/") + "/"


def is_ignored(path: str, base: str) -> bool:
    """Files that change by themselves: .git, notes of the system, and Python's cache of a script next to it."""
    name = os.path.basename(path)
    if path in (".git", ".in_use") or name == ".DS_Store":
        return True
    source = os.path.join(os.path.dirname(base), name.split(".")[0] + ".py")
    return os.path.basename(base) == "__pycache__" and name.endswith(".pyc") and os.path.isfile(source)


def is_link(path: str) -> bool:
    """True for symbolic links and for Windows junctions, which older versions of Python do not call links."""
    try:
        info = os.lstat(path)
    except OSError:
        return False
    junction = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", None)
    return stat.S_ISLNK(info.st_mode) or (junction is not None and getattr(info, "st_reparse_tag", 0) == junction)


def read_file(folder: Path, path: str) -> File:
    """Hash the whole file and keep the first part if it is text. Only normal files are opened."""
    full = os.path.join(folder, path)
    if path.endswith("/"):
        return File(path, unread="the folder could not be opened", blind=True)
    try:
        if is_link(full):
            return read_link(folder, path, full)
        mode = os.lstat(full).st_mode
        if not stat.S_ISREG(mode):
            return File(path, unread="not a normal file", blind=True)
        with open(full, "rb") as stream:
            data = stream.read(MAX_FILE + 1)
            digest = hashlib.sha256(data)
            for more in iter(lambda: stream.read(MAX_FILE), b""):
                digest.update(more)
    except OSError as error:
        return File(path, unread="it could not be opened (%s)" % type(error).__name__, blind=True)
    file = File(path, digest.hexdigest(), bool(mode & stat.S_IXUSR), data[:MAX_FILE])
    if b"\0" in data[:8000] and data[:2] not in (b"\xff\xfe", b"\xfe\xff") and not path.lower().endswith(TEXT_ENDINGS):
        file.data, file.unread = None, "not text, so only changes are noticed"
    elif len(data) > MAX_FILE:
        file.unread = "only the first %d MB was looked at" % (MAX_FILE // 1_000_000)
    return file


def read_link(folder: Path, path: str, full: str) -> File:
    """A link is compared by where it points. What it points to is not opened."""
    target = os.readlink(full)
    file = File(path, hashlib.sha256(b"link to " + os.fsencode(target)).hexdigest())
    if not Path(os.path.realpath(full)).is_relative_to(folder):
        file.unread, file.blind = "a link to %s, outside this folder" % target, True
    return file
