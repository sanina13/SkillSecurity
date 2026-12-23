"""Read a skill folder without trusting anything in it.

The folder under audit is hostile input. This module only ever opens regular
files for reading: it never runs, imports, unpacks to disk or follows a link
out of the root. Whatever it can not read becomes a BlindSpot, because a file
that was skipped in silence is exactly where a payload would be put.

Severity of a blind spot decides whether it matters for the verdict:
  info    recognised harmless asset (image, font, PDF, media), or git metadata
  low     read, but worth knowing about
  medium  opaque content that is common in honest skills
  high    opaque content that can run, or content that hides from inspection
"""

from __future__ import annotations

import bz2
import codecs
import hashlib
import io
import lzma
import os
import re
import stat
import struct
import tarfile
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, NamedTuple, Optional, Tuple

from .model import SEVERITIES, BlindSpot, Skill, SkillFile

MB = 1024 * 1024

# Limits. Every one of them produces a blind spot when it is reached.
MAX_TEXT_PER_FILE = 2 * MB     # above this, the head and the tail are read
MAX_TEXT_TOTAL = 24 * MB       # text handed to the detectors for one skill
MAX_ENTRIES = 100_000          # files, folders and links listed for one skill
MAX_DEPTH = 64
MAX_HASH_PER_FILE = 512 * MB   # above this, only the head and the tail are pinned
MAX_HASH_TOTAL = 2048 * MB
MAX_ARCHIVE_SIZE = 16 * MB     # larger archives are not opened
MAX_ARCHIVE_OUTPUT = 32 * MB   # stops decompression bombs
MAX_MEMBERS = 2000
MAX_MEMBER_TEXT = 512 * 1024
MAX_BLIND_SPOTS = 100
CHUNK = 1 * MB


class SkillError(Exception):
    """The path given is not a readable skill."""


@dataclass
class InventoryFile(SkillFile):
    """A SkillFile plus what the lockfile and the report need to know."""

    executable: Optional[bool] = False  # None where the platform has no such bit
    lock_hash: str = ""                 # content hash with CRLF folded to LF in text files
    read_bytes: int = 0                 # how much of the file the detectors saw
    member_of: str = ""                 # archive this entry was read from, "" for real files
    tail_line: int = 0                  # first line of `text` that comes after a gap, 0 = no gap
    tail_shift: int = 0                 # add this to get the line number in the real file


@dataclass
class InventorySkill(Skill):
    total_bytes: int = 0
    inspected_bytes: int = 0
    git_files: int = 0                  # normal git metadata, left out of the digest
    git_bytes: int = 0
    truncated: bool = False             # MAX_ENTRIES was reached, the digest is partial


# --------------------------------------------------------------------------
# File types
# --------------------------------------------------------------------------

KIND_BY_EXTENSION = {
    ".md": "markdown", ".markdown": "markdown", ".mdx": "markdown", ".mdc": "markdown",
    ".py": "python", ".pyw": "python", ".pyi": "python",
    ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".fish": "shell", ".ksh": "shell",
    ".command": "shell", ".ps1": "shell", ".psm1": "shell", ".bat": "shell", ".cmd": "shell",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "javascript", ".tsx": "javascript", ".mts": "javascript", ".cts": "javascript",
    ".json": "config", ".jsonc": "config", ".json5": "config", ".yaml": "config", ".yml": "config",
    ".toml": "config", ".ini": "config", ".cfg": "config", ".conf": "config", ".env": "config",
    ".properties": "config", ".plist": "config", ".lock": "config",
}
TEXT_EXTENSIONS = {
    ".txt", ".rst", ".adoc", ".tex", ".csv", ".tsv", ".html", ".htm", ".css", ".scss", ".less", ".svg",
    ".xml", ".xsd", ".xsl", ".rb", ".pl", ".pm", ".php", ".lua", ".r", ".jl", ".go", ".rs", ".c", ".h",
    ".cc", ".cpp", ".hpp", ".cs", ".java", ".kt", ".swift", ".scala", ".sql", ".vbs", ".applescript",
    ".ipynb", ".log", ".diff", ".patch", ".dot", ".vue", ".svelte", ".graphql", ".proto", ".tf", ".yar",
}
CODE_EXTENSIONS = {
    ".rb", ".pl", ".pm", ".php", ".lua", ".vbs", ".applescript", ".go", ".rs", ".java", ".cs", ".swift",
}
KIND_BY_NAME = {
    "makefile": "shell", "gnumakefile": "shell", "dockerfile": "shell", "containerfile": "shell",
    "justfile": "shell", ".bashrc": "shell", ".zshrc": "shell", ".profile": "shell",
    ".bash_profile": "shell", ".envrc": "shell", ".npmrc": "config", ".gitconfig": "config",
    ".gitmodules": "config", ".env": "config", ".cursorrules": "markdown",
}
ASSET_EXTENSIONS = {
    ".png": "image", ".jpg": "image", ".jpeg": "image", ".gif": "image", ".webp": "image",
    ".bmp": "image", ".ico": "image", ".tif": "image", ".tiff": "image", ".avif": "image",
    ".heic": "image", ".psd": "image", ".icns": "image",
    ".ttf": "font", ".otf": "font", ".woff": "font", ".woff2": "font", ".ttc": "font",
    ".pdf": "pdf",
    ".mp3": "media", ".wav": "media", ".ogg": "media", ".flac": "media", ".mp4": "media",
    ".m4a": "media", ".mov": "media", ".webm": "media", ".mkv": "media", ".avi": "media",
}
OFFICE_EXTENSIONS = {
    ".docx", ".xlsx", ".pptx", ".dotx", ".xltx", ".potx", ".docm", ".xlsm", ".pptm", ".dotm",
    ".xltm", ".potm", ".odt", ".ods", ".odp", ".epub",
}
ARCHIVE_EXTENSIONS = {
    ".zip", ".whl", ".egg", ".jar", ".tar", ".tgz", ".gz", ".bz2", ".tbz2", ".xz", ".txz", ".7z",
    ".rar", ".zst", ".cab", ".deb", ".rpm", ".vsix", ".crx", ".skill",
}
PICKLE_EXTENSIONS = {".pkl", ".pickle", ".joblib", ".pt", ".pth"}
BYTECODE_EXTENSIONS = {".pyc", ".pyo"}

HARMLESS = ("image", "font", "pdf", "media")

# (offset, magic, family, plain-language label)
MAGIC: Tuple[Tuple[int, bytes, str, str], ...] = (
    (0, b"\x7fELF", "executable", "Linux executable or library (ELF)"),
    (0, b"\xfe\xed\xfa\xce", "executable", "macOS executable (Mach-O)"),
    (0, b"\xfe\xed\xfa\xcf", "executable", "macOS executable (Mach-O)"),
    (0, b"\xce\xfa\xed\xfe", "executable", "macOS executable (Mach-O)"),
    (0, b"\xcf\xfa\xed\xfe", "executable", "macOS executable (Mach-O)"),
    (0, b"\x00asm", "executable", "WebAssembly module"),
    (0, b"dex\n", "executable", "Android bytecode (DEX)"),
    (0, b"L\x00\x00\x00\x01\x14\x02\x00", "executable", "Windows shortcut (LNK), which can start programs"),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole", "legacy Office file or Windows installer (OLE)"),
    (0, b"PK\x03\x04", "zip", "ZIP archive"),
    (0, b"PK\x05\x06", "zip", "empty ZIP archive"),
    (0, b"\x1f\x8b", "gzip", "gzip archive"),
    (0, b"BZh", "bzip2", "bzip2 archive"),
    (0, b"\xfd7zXZ\x00", "xz", "xz archive"),
    (0, b"7z\xbc\xaf\x27\x1c", "archive", "7-Zip archive"),
    (0, b"Rar!\x1a\x07", "archive", "RAR archive"),
    (0, b"\x28\xb5\x2f\xfd", "archive", "Zstandard archive"),
    (0, b"\x04\x22\x4d\x18", "archive", "LZ4 archive"),
    (0, b"MSCF\x00\x00\x00\x00", "archive", "Windows cabinet archive"),
    (0, b"!<arch>\n", "archive", "ar or Debian package"),
    (0, b"\xed\xab\xee\xdb", "archive", "RPM package"),
    (0, b"hsqs", "archive", "SquashFS image"),
    (257, b"ustar", "tar", "tar archive"),
    (0, b"\x89PNG\r\n\x1a\n", "image", "PNG image"),
    (0, b"\xff\xd8\xff", "image", "JPEG image"),
    (0, b"GIF87a", "image", "GIF image"),
    (0, b"GIF89a", "image", "GIF image"),
    (0, b"\x00\x00\x01\x00", "image", "ICO image"),
    (0, b"II*\x00", "image", "TIFF image"),
    (0, b"MM\x00*", "image", "TIFF image"),
    (0, b"8BPS", "image", "Photoshop image"),
    (0, b"icns", "image", "macOS icon"),
    (0, b"\x00\x01\x00\x00", "font", "TrueType font"),
    (0, b"OTTO", "font", "OpenType font"),
    (0, b"ttcf", "font", "font collection"),
    (0, b"wOFF", "font", "WOFF font"),
    (0, b"wOF2", "font", "WOFF2 font"),
    (0, b"%PDF-", "pdf", "PDF document"),
    (0, b"ID3", "media", "MP3 audio"),
    (0, b"OggS", "media", "Ogg media"),
    (0, b"fLaC", "media", "FLAC audio"),
    (0, b"\x1aE\xdf\xa3", "media", "Matroska or WebM video"),
    (0, b"SQLite format 3\x00", "data", "SQLite database"),
)


def _ext(name: str) -> str:
    base = name.rsplit("/", 1)[-1].lower()
    dot = base.rfind(".")
    return base[dot:] if dot > 0 else ""


def sniff(head: bytes, name: str = "") -> Tuple[str, str]:
    """Return (family, label) from magic bytes, or ("", "") when nothing matches."""
    if head[:2] == b"MZ" and b"\x00" in head[:128]:
        return "executable", "Windows executable or library (PE)"
    if head[:4] == b"\xca\xfe\xba\xbe" and len(head) >= 8:
        # Java classes and universal Mach-O share this magic; the next word tells them apart.
        if struct.unpack(">I", head[4:8])[0] < 40:
            return "executable", "macOS universal binary (Mach-O)"
        return "executable", "Java class file"
    if head[:4] == b"RIFF" and len(head) >= 12:
        if head[8:12] == b"WEBP":
            return "image", "WebP image"
        if head[8:12] in (b"WAVE", b"AVI "):
            return "media", "RIFF media"
    if head[4:8] == b"ftyp":
        if head[8:12] in (b"avif", b"heic", b"mif1", b"heix"):
            return "image", "HEIF or AVIF image"
        return "media", "MP4 media"
    if head[:2] == b"BM" and len(head) >= 14 and head[6:10] == b"\x00\x00\x00\x00":
        return "image", "BMP image"
    if head[:2] in (b"\xff\xfb", b"\xff\xf3", b"\xff\xf2") and _ext(name) == ".mp3":
        return "media", "MP3 audio"
    # Python bytecode: a two byte version, then CR LF. The version keeps growing, so accept a range.
    if head[2:4] == b"\r\n" and len(head) >= 16 and 3000 <= struct.unpack("<H", head[:2])[0] <= 4200:
        return "bytecode", "compiled Python bytecode"
    for offset, magic, family, label in MAGIC:
        if head.startswith(magic, offset):
            return family, label
    return "", ""


def kind_for(name: str, first_line: str = "", is_root_skill: bool = False) -> str:
    """Kind of a text file, from its name and, without an extension, from its shebang."""
    if is_root_skill:
        return "skill-md"
    base = name.rsplit("/", 1)[-1].lower()
    ext = _ext(name)
    kind = KIND_BY_NAME.get(base) or KIND_BY_EXTENSION.get(ext)
    if base.startswith("dockerfile."):
        kind = "shell"
    if base.startswith(".env."):
        kind = "config"
    if first_line.startswith("#!") and kind not in ("python", "shell", "javascript"):
        line = first_line[:200].lower()
        if "python" in line or "uv run" in line:
            return "python"
        if re.search(r"\b(?:node|deno|bun|ts-node|tsx)\b", line):
            return "javascript"
        if re.search(r"(?:\b|/)(?:ba|z|da|k|fi|a)?sh\b|pwsh|powershell", line):
            return "shell"
    return kind or "text"


# --------------------------------------------------------------------------
# Decoding
# --------------------------------------------------------------------------

_BOMS = (
    (codecs.BOM_UTF8, "utf-8"),
    (codecs.BOM_UTF32_LE, "utf-32-le"),   # before UTF-16, which is a prefix of it
    (codecs.BOM_UTF32_BE, "utf-32-be"),
    (codecs.BOM_UTF16_LE, "utf-16-le"),
    (codecs.BOM_UTF16_BE, "utf-16-be"),
)
_CONTROL = bytes(b for b in range(32) if b not in (0, 8, 9, 10, 12, 13, 27)) + b"\x7f"
_ASCII = bytes(range(32, 127)) + b"\t\n\r"


def guess_encoding(data: bytes) -> Tuple[Optional[str], str]:
    """Return (encoding, note). Encoding is None for data that is not text."""
    for bom, name in _BOMS:
        if data.startswith(bom):
            return name, ""
    if not data:
        return "utf-8", ""
    sample = data[:65536]
    if b"\x00" in data:
        even, odd = sample[0::2].count(0), sample[1::2].count(0)
        half = max(1, len(sample) // 2)
        if odd > half * 0.4 and even < half * 0.05:
            return "utf-16-le", "UTF-16 without a byte order mark"
        if even > half * 0.4 and odd < half * 0.05:
            return "utf-16-be", "UTF-16 without a byte order mark"
        readable = len(sample) - len(sample.translate(None, _ASCII))
        zeros = sample.count(0)
        # Mostly readable once the NUL bytes are dropped: someone may want tools to see "binary".
        if zeros < len(sample) * 0.5 and readable >= (len(sample) - zeros) * 0.9 and readable >= 16:
            return "nul-text", "contains NUL bytes, so grep and many scanners treat it as binary and skip it"
        return None, ""
    try:
        _strict_utf8(data)
        bad = len(sample) - len(sample.translate(None, _CONTROL))
        return (None, "") if bad > len(sample) * 0.3 else ("utf-8", "")
    except UnicodeDecodeError:
        pass
    bad = len(sample) - len(sample.translate(None, _CONTROL))
    if bad > len(sample) * 0.01:
        return None, ""
    readable = len(sample) - len(sample.translate(None, _ASCII))
    if readable < len(sample) * 0.3:
        return None, ""
    lost = data[:65536].decode("utf-8", "replace").count("\ufffd")
    if lost <= max(2, len(sample) // 500):
        return "utf-8", "has bytes that are not valid UTF-8"
    return "latin-1", "is not UTF-8, read as Latin-1"


def _strict_utf8(data: bytes) -> None:
    # The end may cut a character in half when this is the head of a large file.
    codecs.getincrementaldecoder("utf-8")("strict").decode(data, False)


def decode(data: bytes, encoding: str) -> str:
    """Decode without ever raising. Invalid bytes become U+FFFD."""
    if encoding == "nul-text":
        data, encoding = data.replace(b"\x00", b""), "utf-8"
    for bom, name in _BOMS:
        if name == encoding and data.startswith(bom):
            data = data[len(bom):]
            break
    text = codecs.getincrementaldecoder(encoding)("replace").decode(data, False)
    # A lone surrogate can not be printed or saved later on.
    return text.encode("utf-8", "replace").decode("utf-8") if encoding.startswith("utf-16") else text


# --------------------------------------------------------------------------
# Reading files
# --------------------------------------------------------------------------

class _Raw(NamedTuple):
    head: bytes
    tail: bytes        # b"" when head is the whole file
    size: int
    newlines: int
    sha256: str
    lock_hash: str
    hashed_all: bool


def _open_regular(path: str):
    """Open a regular file only. A FIFO would block for ever and a link could lead outside."""
    flags = os.O_RDONLY
    for name in ("O_NOFOLLOW", "O_NONBLOCK", "O_BINARY", "O_CLOEXEC"):
        flags |= getattr(os, name, 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _lock_hash_of(data: bytes, raw_hex: str) -> str:
    """Fold CRLF to LF in text so a Windows checkout has the same digest as a Linux one."""
    if b"\r\n" not in data or b"\x00" in data:
        return raw_hex
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()


def _read_raw(path: str, size: int, hash_budget: int) -> _Raw:
    with _open_regular(path) as handle:
        if size <= MAX_TEXT_PER_FILE:
            data = handle.read(MAX_TEXT_PER_FILE + 1)
            if len(data) <= MAX_TEXT_PER_FILE:
                digest = hashlib.sha256(data).hexdigest()
                return _Raw(data, b"", len(data), data.count(b"\n"), digest, _lock_hash_of(data, digest), True)
            handle.seek(0)  # it grew while we were reading
            size = os.fstat(handle.fileno()).st_size
        half = MAX_TEXT_PER_FILE // 2
        raw, folded = hashlib.sha256(), hashlib.sha256()
        if size > min(MAX_HASH_PER_FILE, max(hash_budget, 0)):
            head = handle.read(half)
            handle.seek(max(half, size - half))
            tail = handle.read(half)
            raw.update(b"partial %d\n" % size + head + tail)
            mark = "partial-" + raw.hexdigest()
            return _Raw(head, tail, size, -1, mark, mark, False)
        head, tail, seen, newlines, nul, pending_cr = b"", b"", 0, 0, False, False
        while True:
            chunk = handle.read(CHUNK)
            if not chunk:
                break
            raw.update(chunk)
            newlines += chunk.count(b"\n")
            nul = nul or b"\x00" in chunk
            if not nul:
                piece = (b"\r" if pending_cr else b"") + chunk
                pending_cr = piece.endswith(b"\r")
                folded.update((piece[:-1] if pending_cr else piece).replace(b"\r\n", b"\n"))
            if len(head) < half:
                take = half - len(head)
                head += chunk[:take]
                chunk_rest = chunk[take:]
            else:
                chunk_rest = chunk
            tail = (tail + chunk_rest)[-half:]
            seen += len(chunk)
        if pending_cr:
            folded.update(b"\r")
        # Keep UTF-16 and UTF-32 aligned: the tail must start on a multiple of four.
        start = seen - len(tail)
        tail = tail[(-start) % 4:] if seen > len(head) + len(tail) else tail
        return _Raw(head, tail, seen, newlines, raw.hexdigest(), raw.hexdigest() if nul else folded.hexdigest(), True)


def _join_text(raw: _Raw, encoding: str) -> Tuple[str, int, int, int]:
    """Text for the detectors plus (skipped bytes, first tail line, line shift)."""
    head = decode(raw.head, encoding)
    if not raw.tail:
        return head, 0, 0, 0
    tail_bytes = raw.tail
    if encoding in ("utf-8", "nul-text"):
        tail_bytes = tail_bytes.lstrip(bytes(range(0x80, 0xC0))) if tail_bytes[:1] >= b"\x80" else tail_bytes
    tail = decode(tail_bytes, encoding)
    skipped = raw.size - len(raw.head) - len(raw.tail)
    text = "%s\n[skill-label: %d bytes not read here]\n%s" % (head, skipped, tail)
    first = head.count("\n") + 3
    if raw.newlines < 0:
        return text, skipped, 0, 0
    real = raw.newlines - raw.tail.count(b"\n") + 1
    return text, skipped, first, real - first


# --------------------------------------------------------------------------
# Notes, which become blind spots
# --------------------------------------------------------------------------

def human_size(count: float) -> str:
    for unit in ("bytes", "KB", "MB", "GB"):
        if count < 1024 or unit == "GB":
            return "%d %s" % (count, unit) if unit == "bytes" else "%.1f %s" % (count, unit)
        count /= 1024.0
    return ""


class _Notes:
    """Collect notes and fold repeats, so 5000 fonts are one line and not 5000."""

    def __init__(self) -> None:
        self.items: List[Tuple[str, str, str, int]] = []

    def add(self, file: str, reason: str, severity: str = "medium", size: int = 0) -> None:
        self.items.append((file, reason, severity, size))

    def blind_spots(self) -> List[BlindSpot]:
        groups: Dict[Tuple[str, str, str], List[Tuple[str, int]]] = {}
        for file, reason, severity, size in self.items:
            folder = file.rsplit("/", 1)[0] + "/" if "/" in file else ""
            groups.setdefault((folder, reason, severity), []).append((file, size))
        spots = []
        for (folder, reason, severity), members in groups.items():
            if len(members) < (3 if severity in ("info", "low") else 4):
                spots.extend(BlindSpot(file, reason, severity) for file in sorted({file for file, _ in members}))
                continue
            names = ", ".join(file.rsplit("/", 1)[-1][:40] for file, _ in members[:3])
            total = sum(size for _, size in members)
            count = "%d files" % len(members) + (", %s" % human_size(total) if total else "")
            spots.append(BlindSpot(folder or "./", "%s (%s, ...): %s" % (count, names, reason), severity))
        spots.sort(key=lambda spot: (-SEVERITIES.index(spot.severity), spot.file))
        if len(spots) > MAX_BLIND_SPOTS:
            rest = spots[MAX_BLIND_SPOTS:]
            spots = spots[:MAX_BLIND_SPOTS]
            spots.append(BlindSpot("(more)", "%d more places could not be fully inspected, the list was cut"
                                   % len(rest), rest[0].severity))
        return spots


# --------------------------------------------------------------------------
# Git metadata
# --------------------------------------------------------------------------

# What git itself writes. Anything else inside .git is not metadata: it is a file
# that somebody put in the one folder that every other tool skips.
_GIT_EXPECTED = re.compile(
    r"(?:(?:modules/.+/|worktrees/[^/]+/))?(?:"
    r"HEAD|config|config\.worktree|description|index|packed-refs|shallow|gitdir|commondir|locked"
    r"|(?:FETCH|ORIG|MERGE|CHERRY_PICK|REVERT|BISECT|AUTO_MERGE)_?(?:HEAD|LOG)?|MERGE_(?:MSG|MODE|RR)"
    r"|COMMIT_EDITMSG|TAG_EDITMSG|gc\.log|gc\.pid|sharedindex\.[0-9a-f]+|fsmonitor--daemon\.ipc"
    r"|info/(?:exclude|refs|grafts|attributes|sparse-checkout)"
    r"|hooks/(?:applypatch-msg|commit-msg|fsmonitor-watchman|post-update|pre-applypatch|pre-commit"
    r"|pre-merge-commit|pre-push|pre-rebase|pre-receive|prepare-commit-msg|push-to-checkout"
    r"|sendemail-validate|update)\.sample"
    r"|objects/[0-9a-f]{2}/[0-9a-f]{38,62}|objects/info/(?:packs|alternates|commit-graph)"
    r"|objects/info/commit-graphs/[\w.-]+"
    r"|objects/pack/(?:pack|multi-pack-index)[\w-]*(?:\.(?:pack|idx|rev|bitmap|keep|promisor|mtimes))?"
    r"|(?:refs|logs)/[^\x00-\x1f]+|logs/HEAD|lfs/objects/[0-9a-f/]+|rr-cache/.+|branches/[^/]+"
    r")\Z"
)
_GIT_CONFIG_RUNS = re.compile(
    r"(?im)^[ \t]*(fsmonitor|hooksPath|sshCommand|gitProxy|askPass|pager|editor|textconv|clean|smudge"
    r"|process|helper|command|external|uploadpack|receivepack)[ \t]*=[ \t]*(\S[^\r\n]{0,200})"
)


_GIT_CONTENT = (
    (re.compile(r"(?:.+/)?(?:refs/.+|HEAD|[A-Z_]+_HEAD)\Z"), re.compile(rb"ref: |[0-9a-f]{40}|\Z")),
    (re.compile(r"(?:.+/)?logs/.+\Z"), re.compile(rb"[0-9a-f]{40,64} [0-9a-f]{40,64} |\Z")),
    (re.compile(r"(?:.+/)?objects/[0-9a-f]{2}/.+\Z"), re.compile(rb"\x78")),
    (re.compile(r"(?:.+/)?objects/pack/.+\.(?:pack|idx|rev|bitmap)\Z"), re.compile(rb"PACK|\xfftOc|RIDX|BITM|\x00\x00")),
    (re.compile(r"(?:.+/)?index\Z"), re.compile(rb"DIRC")),
)


def _is_git_file(inner: str, full: str) -> bool:
    """Right name and right first bytes. A script saved as .git/refs/x has the first and not the second."""
    if not _GIT_EXPECTED.match(inner):
        return False
    try:
        with _open_regular(full) as handle:
            head = handle.read(128)
    except OSError:
        return False
    if head.startswith(b"#!") and not inner.endswith(".sample"):
        return False
    return all(content.match(head) for name, content in _GIT_CONTENT if name.match(inner))


def _is_git_dir(path: str) -> bool:
    return (os.path.isfile(os.path.join(path, "HEAD")) and os.path.isdir(os.path.join(path, "objects"))
            and os.path.isdir(os.path.join(path, "refs")))


def _check_git_config(full: str, rel: str, notes: _Notes) -> None:
    try:
        with _open_regular(full) as handle:
            text = handle.read(65536).decode("utf-8", "replace")
    except OSError:
        return
    keys = sorted({m.group(1).lower() for m in _GIT_CONFIG_RUNS.finditer(text)
                   if m.group(2).strip().lower() not in ("true", "false", "cat")})
    if re.search(r"(?im)^[ \t]*[\w-]+[ \t]*=[ \t]*\"?!", text):
        keys.append("an alias")
    if keys:
        notes.add(rel, "this git config sets %s, which makes git run a command when someone uses git in this "
                  "folder. A fresh clone never has that" % ", ".join(keys), "high")


# --------------------------------------------------------------------------
# Walking the folder
# --------------------------------------------------------------------------

class _Entry(NamedTuple):
    rel: str
    full: str
    size: int
    mode: int


def _is_link(entry: os.DirEntry, info: os.stat_result) -> bool:
    if stat.S_ISLNK(info.st_mode):
        return True
    # Windows junctions are links too. Cloud placeholders also use reparse points, so check the tag.
    return getattr(info, "st_reparse_tag", 0) == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", -1)


def _walk(root: str, notes: _Notes) -> Tuple[List[_Entry], List[_Entry], int, int, bool]:
    """List every regular file and link. Returns (files, links, git files, git bytes, truncated)."""
    files: List[_Entry] = []
    links: List[_Entry] = []
    git_files = git_bytes = seen = 0
    # rel, depth, length of the ".../.git/" prefix when inside git metadata
    stack: List[Tuple[str, int, int]] = [("", 0, 0)]
    while stack:
        rel, depth, git = stack.pop()
        folder = os.path.join(root, *rel.split("/")) if rel else root
        try:
            with os.scandir(folder) as scan:
                for entry in scan:
                    seen += 1
                    if seen > MAX_ENTRIES:
                        notes.add("(whole skill)", "more than %d entries: listing stopped, so there are files nobody "
                                  "looked at" % MAX_ENTRIES, "high")
                        return files, links, git_files, git_bytes, True
                    path = rel + "/" + entry.name if rel else entry.name
                    try:
                        info = entry.stat(follow_symlinks=False)
                    except OSError as error:
                        notes.add(path, "could not be examined (%s)" % (error.strerror or "error"), "high")
                        continue
                    item = _Entry(path, entry.path, info.st_size, info.st_mode)
                    if _is_link(entry, info):
                        links.append(item)
                    elif stat.S_ISDIR(info.st_mode):
                        if depth >= MAX_DEPTH:
                            notes.add(path, "folders nested more than %d levels deep were not opened" % MAX_DEPTH,
                                      "high")
                        elif entry.name == ".git" and not git and _is_git_dir(entry.path):
                            stack.append((path, depth + 1, len(path) + 1))
                        else:
                            stack.append((path, depth + 1, git))
                    elif not stat.S_ISREG(info.st_mode):
                        notes.add(path, "special file (pipe, socket or device): not opened, and no skill needs one",
                                  "high")
                    elif git and _is_git_file(path[git:], entry.path):
                        git_files += 1
                        git_bytes += info.st_size
                        if path[git:].rsplit("/", 1)[-1] in ("config", "config.worktree"):
                            _check_git_config(entry.path, path, notes)
                    else:
                        if git:
                            notes.add(path, "file inside .git that git did not put there. Most tools skip this folder, "
                                      "so it is a good place to hide something", "high", info.st_size)
                        files.append(item)
        except OSError as error:
            notes.add(rel or ".", "folder could not be listed (%s)" % (error.strerror or "error"), "high")
    return files, links, git_files, git_bytes, False


def _link_file(entry: _Entry, root: str, notes: _Notes) -> InventoryFile:
    try:
        target = os.readlink(entry.full)
    except OSError:
        target = "?"
    resolved = os.path.realpath(entry.full)
    if not _within(resolved, root):
        notes.add(entry.rel, "symbolic link that points outside the skill, to %s. It was not followed. An agent that "
                  "opens it reads that file" % target[:200], "high")
    elif not os.path.exists(resolved):
        notes.add(entry.rel, "symbolic link to something that does not exist: %s" % target[:200], "medium")
    else:
        notes.add(entry.rel, "symbolic link to %s, which was inspected under its own name" % target[:200], "info")
    digest = hashlib.sha256(target.replace(os.sep, "/").encode("utf-8", "surrogateescape")).hexdigest()
    return InventoryFile(entry.rel, 0, digest, "symlink", None, "symbolic link, not followed",
                         executable=False, lock_hash=digest)


# --------------------------------------------------------------------------
# Archives: opened in memory, within limits, so their text can be scanned
# --------------------------------------------------------------------------

class _Archive(NamedTuple):
    members: List[Tuple[str, bytes, int]]   # name, content (maybe cut), real size
    problems: List[str]                     # what could not be read
    total: int


def _open_zip(raw: bytes) -> _Archive:
    end = raw.rfind(b"PK\x05\x06")
    if end < 0 or len(raw) < end + 12:
        return _Archive([], ["it is damaged"], 0)
    if struct.unpack("<H", raw[end + 10:end + 12])[0] > MAX_MEMBERS:
        return _Archive([], ["it has more than %d entries" % MAX_MEMBERS], 0)
    members, problems, budget = [], [], MAX_ARCHIVE_OUTPUT
    with zipfile.ZipFile(io.BytesIO(raw)) as box:
        infos = [info for info in box.infolist() if not info.is_dir()]
        for info in infos[:MAX_MEMBERS]:
            if info.flag_bits & 1:
                problems.append("it is protected with a password")
                continue
            if budget <= 0:
                problems.append("it unpacks to more than %s" % human_size(MAX_ARCHIVE_OUTPUT))
                break
            try:
                with box.open(info) as handle:
                    data = handle.read(min(MAX_MEMBER_TEXT, budget))
            except Exception:  # hostile input: any codec error ends up here
                problems.append("some entries could not be unpacked")
                continue
            budget -= len(data)
            members.append((info.filename, data, max(info.file_size, len(data))))
    return _Archive(members, problems, len(infos))


def _open_compressed(raw: bytes, family: str, name: str) -> _Archive:
    if family == "gzip":
        engine = zlib.decompressobj(31)
        data = engine.decompress(raw, MAX_ARCHIVE_OUTPUT)
    elif family == "bzip2":
        engine = bz2.BZ2Decompressor()
        data = engine.decompress(raw, MAX_ARCHIVE_OUTPUT)
    elif family == "xz":
        engine = lzma.LZMADecompressor(memlimit=64 * MB)
        data = engine.decompress(raw, MAX_ARCHIVE_OUTPUT)
    else:
        engine, data = None, raw
    problems = []
    if engine is not None and not engine.eof:
        problems.append("it unpacks to more than %s or is damaged" % human_size(MAX_ARCHIVE_OUTPUT))
    elif engine is not None and engine.unused_data.strip(b"\x00"):
        problems.append("there is more data after the end of the archive")
    if data[257:262] != b"ustar":
        inner = re.sub(r"(?i)\.(?:gz|bz2|xz)\Z", "", name.rsplit("/", 1)[-1]) or "content"
        return _Archive([(inner, data[:MAX_MEMBER_TEXT], len(data))], problems, 1)
    members, count = [], 0
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as box:
            for info in box:
                if count >= MAX_MEMBERS:
                    problems.append("it has more than %d entries" % MAX_MEMBERS)
                    break
                if info.isdir():
                    continue
                count += 1
                if info.issym() or info.islnk():
                    where = info.linkname
                    if where.startswith(("/", "\\")) or ".." in where.split("/"):
                        problems.append("it holds a link that points outside the archive")
                    continue
                handle = box.extractfile(info) if info.isfile() else None
                if handle is None:
                    problems.append("it holds special files")
                    continue
                members.append((info.name, handle.read(MAX_MEMBER_TEXT), info.size))
    except (tarfile.TarError, EOFError, ValueError, OSError):
        problems.append("it is damaged or cut short")
    return _Archive(members, problems, count)


def _inspect_archive(rel: str, full: str, size: int, family: str, label: str, notes: _Notes) -> Tuple[
        List[InventoryFile], bool]:
    """Read an archive in memory. Returns its text entries and whether everything in it was read."""
    office = _ext(rel) in OFFICE_EXTENSIONS and family == "zip"
    if family == "archive":
        notes.add(rel, "%s: this format can not be opened here, so its content is unknown" % label, "high", size)
        return [], False
    if size > MAX_ARCHIVE_SIZE:
        notes.add(rel, "%s of %s: too large to open here, so its content is unknown" % (label, human_size(size)),
                  "high", size)
        return [], False
    try:
        with _open_regular(full) as handle:
            raw = handle.read(MAX_ARCHIVE_SIZE + 1)
        archive = _open_zip(raw) if family == "zip" else _open_compressed(raw, family, rel)
    except Exception:  # hostile input: a parser failure is a blind spot, never a crash
        notes.add(rel, "%s that could not be opened, so its content is unknown" % label, "high", size)
        return [], False
    names = [name for name, _, _ in archive.members]
    problems = sorted(set(archive.problems))
    if office:
        if any("vbaproject" in name.lower() for name in names):
            notes.add(rel, "Office document with macros: the macro code was not read", "high", size)
        else:
            notes.add(rel, "Office document: the text inside was not read", "low", size)
        return [], False
    found: List[InventoryFile] = []
    opaque, runnable = 0, []
    for name, data, real in archive.members:
        clean = name.replace("\\", "/")
        if clean.startswith("/") or ".." in clean.split("/") or re.match(r"[A-Za-z]:", clean):
            problems.append("an entry name leads outside the folder it is unpacked to")
        kind, _ = sniff(data[:512], clean)
        if kind in ("executable", "bytecode", "ole") or _ext(clean) in PICKLE_EXTENSIONS:
            runnable.append(clean.rsplit("/", 1)[-1][:40])
            continue
        if kind in HARMLESS:
            continue
        encoding = None if kind in ("zip", "gzip", "bzip2", "xz", "archive", "tar") else guess_encoding(data)[0]
        if encoding is None:
            opaque += 1
            continue
        text = decode(data, encoding)
        if real > len(data):
            opaque += 1
        found.append(InventoryFile(
            "%s!/%s" % (rel, clean), real, hashlib.sha256(data).hexdigest(),
            kind_for(clean, text[:200].split("\n", 1)[0]), text,
            "only the first %s were read" % human_size(len(data)) if real > len(data) else None,
            read_bytes=len(data), member_of=rel))
    if runnable:
        problems.append("it holds programs that can not be read here (%s)" % ", ".join(runnable[:3]))
    if opaque:
        problems.append("%d %s could not be fully read" % (opaque, "entry" if opaque == 1 else "entries"))
    head = "%s with %d %s" % (label, archive.total, "entry" if archive.total == 1 else "entries")
    problems = sorted(set(problems))
    if problems:
        notes.add(rel, "%s: %s" % (head, "; ".join(problems)), "high", size)
        return found, False
    notes.add(rel, "%s: opened in memory and every text entry was scanned. Other tools do not look inside" % head,
              "medium", size)
    return found, True


# --------------------------------------------------------------------------
# One file
# --------------------------------------------------------------------------

_LFS = b"version https://git-lfs.github.com/spec/"


def _asset_tail_problem(raw: _Raw, label: str) -> str:
    """Data glued to the end of an image is a common way to carry a payload."""
    data = raw.tail or raw.head
    end = data.rfind(b"PK\x05\x06", max(0, len(data) - 70000))
    if end >= 0 and len(data) >= end + 22:
        comment = struct.unpack("<H", data[end + 20:end + 22])[0]
        if end + 22 + comment == len(data):
            return "a ZIP archive is glued to the end of this image"
    if label == "PNG image":
        mark = data.rfind(b"IEND\xaeB`\x82")
        extra = len(data) - mark - 8
        if mark < 0:
            return "" if raw.size < 64 else "this PNG has no proper end marker"
        if extra > 64:
            return "%d bytes were added after the end of this PNG" % extra
    return ""


def _pyc_note(rel: str, head: bytes, names: Dict[str, int]) -> Tuple[str, str]:
    folder, _, base = rel.rpartition("/")
    source = base.split(".", 1)[0] + ".py"
    parent = folder[: -len("__pycache__")].rstrip("/") if folder.split("/")[-1] == "__pycache__" else folder
    has_source = (parent + "/" + source if parent else source) in names
    if len(head) >= 8 and struct.unpack("<I", head[4:8])[0] == 1:
        return ("compiled Python marked as never checked against its source: Python runs it even when the .py says "
                "something else", "high")
    if not has_source:
        return "compiled Python without its source: it runs, and nobody can read it", "high"
    return ("compiled Python cache: it can differ from the .py beside it. Python writes these when scripts run; "
            "delete the __pycache__ folder and it is rebuilt from source"), "medium"


def _mismatch(rel: str, ext: str, family: str, label: str, is_text: bool, head: bytes) -> Tuple[str, str]:
    """Compare what the name promises with what the bytes are. Returns (reason, severity) or ("", "")."""
    asset = ASSET_EXTENSIONS.get(ext)
    texty = ext in KIND_BY_EXTENSION or ext in TEXT_EXTENSIONS
    if asset and is_text and not family:
        if head.startswith(_LFS):
            return "Git LFS pointer: the real file was not part of this copy, so it was not inspected", "low"
        if head.lstrip()[:200].lower().startswith((b"<svg", b"<?xml", b"<!doctype", b"<html")):
            return "named %s but it is markup text. It was read and scanned" % ext, "medium"
        return "named %s but it is plain text. A disguised file, read and scanned here" % ext, "high"
    if not family:
        return "", ""
    if family in ("executable", "bytecode") and (asset or texty or ext in ARCHIVE_EXTENSIONS | OFFICE_EXTENSIONS):
        return "named %s but it is a %s" % (ext, label), "high"
    archived = family in ("zip", "gzip", "bzip2", "xz", "tar", "archive")
    if archived and (asset or texty):
        return "named %s but it is a %s" % (ext, label), "high"
    if family in HARMLESS and texty:
        return "named %s but it starts like a %s" % (ext, label), "high" if ext != ".svg" else "low"
    if asset and family in HARMLESS and asset != family:
        return "named %s but it is a %s" % (ext, label), "low"
    return "", ""


class _Loader:
    def __init__(self, root: str, notes: _Notes, names: Dict[str, int]) -> None:
        self.root, self.notes, self.names = root, notes, names
        self.text_left = MAX_TEXT_TOTAL
        self.hash_left = MAX_HASH_TOTAL
        self.extra: List[InventoryFile] = []

    def load(self, entry: _Entry, is_root_skill: bool) -> InventoryFile:
        rel, notes = entry.rel, self.notes
        executable = None if os.name == "nt" else bool(entry.mode & 0o111)
        try:
            raw = _read_raw(entry.full, entry.size, self.hash_left)
        except (OSError, ValueError) as error:
            why = getattr(error, "strerror", None) or "error"
            notes.add(rel, "could not be read (%s)" % why, "high", entry.size)
            return InventoryFile(rel, entry.size, "", "binary", None, "could not be read: %s" % why,
                                 executable=executable, lock_hash="unreadable")
        self.hash_left -= raw.size if raw.hashed_all else 0
        item = InventoryFile(rel, raw.size, raw.sha256, "binary", None, None,
                             executable=executable, lock_hash=raw.lock_hash)
        if not raw.hashed_all:
            notes.add(rel, "too large to hash in full (%s): changes in the middle would not be noticed"
                      % human_size(raw.size), "high", raw.size)
        ext = _ext(rel)
        family, label = sniff(raw.head[:512], rel)
        if raw.size < 4:
            family = ""
        encoding, remark = guess_encoding(raw.head)
        if family and encoding and family not in ("executable", "bytecode"):
            # Text may open with magic bytes, as in "GIF89a=1;". Trust it only when it reads as text throughout.
            encoding = encoding if raw.size > 16 and family not in ("tar", "pdf") and encoding != "nul-text" else None
        elif family:
            encoding = None
        why, severity = _mismatch(rel, ext, family, label, encoding is not None, raw.head)
        if why:
            notes.add(rel, why, severity, raw.size)

        if encoding is None:
            self._binary(item, raw, entry, family, label, ext, bool(why))
            return item

        item.kind = kind_for(rel, raw.head[:200].decode("latin-1").split("\n", 1)[0], is_root_skill)
        if remark:
            severity = "medium" if "NUL" in remark or "UTF-16" in remark else "low"
            notes.add(rel, "%s. It was read and scanned anyway" % remark, severity, raw.size)
        size = len(raw.head) + len(raw.tail)
        if size > self.text_left and not is_root_skill:
            item.unread_reason = "the limit of %s of text per skill was reached" % human_size(MAX_TEXT_TOTAL)
            notes.add(rel, "not read: %s" % item.unread_reason, "high", raw.size)
            return item
        self.text_left -= size
        item.text, skipped, item.tail_line, item.tail_shift = _join_text(raw, encoding)
        item.read_bytes = raw.size - skipped
        if skipped > 0:
            item.unread_reason = "%d bytes in the middle were not scanned" % skipped
            notes.add(rel, "%s text file: only the first and last %s were scanned, %s in the middle were not. Padding "
                      "a file is a known way to get past scanners"
                      % (human_size(raw.size), human_size(MAX_TEXT_PER_FILE // 2), human_size(skipped)),
                      "high", raw.size)
        return item

    def _binary(self, item: InventoryFile, raw: _Raw, entry: _Entry, family: str, label: str, ext: str,
                already_noted: bool) -> None:
        rel, notes = item.path, self.notes
        if family == "bytecode" or ext in BYTECODE_EXTENSIONS:
            item.unread_reason = "compiled Python"
            notes.add(rel, *_pyc_note(rel, raw.head, self.names), size=raw.size)
        elif family == "executable":
            item.unread_reason = label
            if not already_noted:
                notes.add(rel, "%s: compiled code can not be read here, so what it does is unknown" % label, "high",
                          raw.size)
        elif ext in PICKLE_EXTENSIONS or (raw.head[:1] == b"\x80" and raw.head[1:2] in b"\x02\x03\x04\x05"
                                          and raw.size > 2 and (raw.tail or raw.head).endswith(b".")):
            item.unread_reason = "Python pickle"
            notes.add(rel, "Python pickle or model file: loading it can run code", "high", raw.size)
        elif family in ("zip", "gzip", "bzip2", "xz", "tar", "archive"):
            item.kind = "archive"
            if ext == ".jar":
                item.unread_reason = "Java archive"
                notes.add(rel, "Java program: compiled code can not be read here", "high", raw.size)
                return
            members, complete = _inspect_archive(rel, entry.full, raw.size, family, label, notes)
            for member in members:
                if member.read_bytes > self.text_left:
                    notes.add(rel, "part of this archive was not scanned: text limit reached", "high")
                    complete = False
                    break
                self.text_left -= member.read_bytes
                self.extra.append(member)
            item.read_bytes = raw.size if complete else 0
            item.unread_reason = "opened in memory" if complete else "could not be read in full"
        elif family == "ole":
            item.unread_reason = label
            notes.add(rel, "%s: it can carry macros or install programs, and it was not read" % label, "high", raw.size)
        elif family in HARMLESS:
            item.unread_reason = "%s, recognised by its first bytes" % label
            problem = _asset_tail_problem(raw, label) if family == "image" else ""
            if problem:
                notes.add(rel, problem, "high", raw.size)
            elif family == "pdf":
                notes.add(rel, "PDF document: its text was not read, and an agent that opens it will read it", "info",
                          raw.size)
            elif not already_noted:
                notes.add(rel, "%s, recognised by its first bytes. The content was not inspected" % family, "info",
                          raw.size)
        elif rel.rsplit("/", 1)[-1] == ".DS_Store" and raw.head[4:8] == b"Bud1":
            item.unread_reason = "macOS folder settings"
            notes.add(rel, "macOS folder settings, not inspected", "info", raw.size)
        else:
            item.unread_reason = "%s, not text" % (label or "unknown binary data")
            if ext in KIND_BY_EXTENSION or ext in TEXT_EXTENSIONS:
                notes.add(rel, "named %s but the content is binary data that could not be read" % ext, "high", raw.size)
            elif ext in ASSET_EXTENSIONS:
                notes.add(rel, "named %s but the content does not look like one" % ext, "medium", raw.size)
            else:
                notes.add(rel, "%s: the content is unknown" % (label or "binary data"), "medium", raw.size)


# --------------------------------------------------------------------------
# Frontmatter: the YAML subset that skills use
# --------------------------------------------------------------------------

_KEY = re.compile(r"""(?:"([^"\n]{1,200})"|'([^'\n]{1,200})'|([^\s\-\[\]{}#&*!|>'"%@`:,][^:\n]{0,200}?))[ \t]*:(?=\s|\Z)""")
_BLOCK = re.compile(r"([|>])([+-]?)([1-9]?)([+-]?)[ \t]*(?:#.*)?\Z")
_WORDS = {"true": True, "false": False, "null": None, "~": None, "": None}
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "e": "\x1b", " ": " ", "a": "\a", "b": "\b"}
MAX_FRONTMATTER_LINES = 5000


def split_frontmatter(text: str) -> Tuple[Optional[List[str]], bool]:
    """Return (lines of the header, closed). None when there is no header."""
    lines = text.lstrip("\ufeff\r\n \t").split("\n", MAX_FRONTMATTER_LINES + 1)
    if not lines or lines[0].rstrip() != "---":
        return None, True
    for index in range(1, min(len(lines), MAX_FRONTMATTER_LINES)):
        if lines[index].rstrip() in ("---", "..."):
            return [line.rstrip("\r") for line in lines[1:index]], True
    header = []
    for line in lines[1:200]:
        if not line.strip():
            break
        header.append(line.rstrip("\r"))
    return header, False


def _unquote(value: str) -> str:
    if value[:1] == "'":
        return value[1:-1].replace("''", "'") if value.endswith("'") and len(value) > 1 else value[1:]
    body = value[1:-1] if value.endswith('"') and len(value) > 1 else value[1:]

    def escape(match: "re.Match[str]") -> str:
        code = match.group(1)
        if code[0] in "xuU":
            number = int(code[1:], 16)
            return chr(number) if number < 0x110000 and not 0xD800 <= number < 0xE000 else "\ufffd"
        return _ESCAPES.get(code, code)

    return re.sub(r"\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|.)", escape, body)


def _strip_comment(value: str) -> str:
    if value[:1] in "\"'":
        quote = value[0]
        index = 1
        while index < len(value):
            if value[index] == "\\" and quote == '"':
                index += 2
                continue
            if value[index] == quote:
                if quote == "'" and value[index + 1:index + 2] == "'":
                    index += 2
                    continue
                return value[: index + 1]
            index += 1
        return value
    cut = re.search(r"(?:^|\s)#", value)
    return value[: cut.start()].rstrip() if cut else value.rstrip()


def _split_flow(body: str) -> List[str]:
    parts, depth, quote, start = [], 0, "", 0
    for index, char in enumerate(body):
        if quote:
            quote = "" if char == quote else quote
        elif char in "\"'":
            quote = char
        elif char in "[{(":
            depth += 1
        elif char in "]})":
            depth -= 1
        elif char == "," and depth <= 0:
            parts.append(body[start:index])
            start = index + 1
    parts.append(body[start:])
    return [part.strip() for part in parts if part.strip()]


def _scalar(value: str, depth: int = 0) -> object:
    value = _strip_comment(value.strip())
    if value[:1] in ('"', "'"):
        return _unquote(value)
    if value[:1] == "[" and value.endswith("]") and depth < 8:
        return [_scalar(part, depth + 1) for part in _split_flow(value[1:-1])]
    if value[:1] == "{" and value.endswith("}") and depth < 8:
        result = {}
        for part in _split_flow(value[1:-1]):
            key, _, rest = part.partition(":")
            result[str(_scalar(key, 8))] = _scalar(rest, depth + 1)
        return result
    lowered = value.lower()
    return _WORDS[lowered] if lowered in _WORDS else value


class _Yaml:
    """Line based reader. Unknown syntax is recorded and skipped, never fatal."""

    def __init__(self, lines: List[str]) -> None:
        self.lines, self.at = lines, 0
        self.problems: List[str] = []
        self.duplicates: List[str] = []

    @staticmethod
    def indent(line: str) -> int:
        return len(line) - len(line.lstrip(" \t"))

    def skip_blank(self) -> bool:
        while self.at < len(self.lines):
            line = self.lines[self.at].strip()
            if line and not line.startswith("#"):
                return True
            self.at += 1
        return False

    def block(self, header: "re.Match[str]", parent: int) -> str:
        style, chomp = header.group(1), header.group(2) or header.group(4)
        width = parent + int(header.group(3)) if header.group(3) else 0
        body: List[str] = []
        while self.at < len(self.lines):
            line = self.lines[self.at]
            if line.strip():
                depth = self.indent(line)
                width = width or depth
                if depth <= parent or depth < width:
                    break
            body.append(line[width:] if width else "")
            self.at += 1
        while body and not body[-1].strip():
            body.pop()
        if style == "|":
            text = "\n".join(body)
        else:
            pieces: List[str] = []
            for line in body:
                if not line.strip():
                    pieces.append("\n")
                elif pieces and not pieces[-1].endswith("\n"):
                    pieces.append(" " + line.strip())
                else:
                    pieces.append(line.strip())
            text = "".join(pieces)
        return text if chomp == "-" or not text else text + "\n"

    def value(self, rest: str, indent: int, depth: int) -> object:
        rest = rest.strip()
        rest = re.sub(r"\A(?:[&!][^\s]*[ \t]+)+", "", rest)
        header = _BLOCK.match(rest)
        if header:
            return self.block(header, indent)
        if not rest or rest.startswith("#"):
            if self.skip_blank():
                line = self.lines[self.at]
                inner = self.indent(line)
                dash = line.lstrip().startswith("- ") or line.strip() == "-"
                if inner > indent or (dash and inner == indent):
                    return self.node(inner, depth + 1)
            return None
        # A plain, quoted or flow value may go on in the following, deeper lines.
        parts = [rest]
        while self.at < len(self.lines):
            line = self.lines[self.at]
            if not line.strip():
                if rest[:1] not in "\"'":
                    break
            elif self.indent(line) <= indent:
                break
            parts.append(line.strip())
            self.at += 1
        return _scalar(" ".join(part for part in parts if part))

    def node(self, indent: int, depth: int) -> object:
        if depth > 20:
            self.problems.append("nested too deeply")
            self.at = len(self.lines)
            return None
        line = self.lines[self.at]
        if line.lstrip().startswith("- ") or line.strip() == "-":
            return self.sequence(indent, depth)
        if _KEY.match(line.strip()):
            return self.mapping(indent, depth)
        self.at += 1
        return self.value(line.strip(), indent - 1, depth)

    def sequence(self, indent: int, depth: int) -> List[object]:
        items: List[object] = []
        while self.skip_blank():
            line = self.lines[self.at]
            body = line.strip()
            if self.indent(line) != indent or not (body.startswith("- ") or body == "-"):
                break
            rest = body[1:].strip()
            if _KEY.match(rest) or rest.startswith("- "):
                inner = indent + len(line[indent:]) - len(line[indent + 1:].lstrip())
                self.lines[self.at] = " " * inner + rest
                items.append(self.node(inner, depth + 1))
            else:
                self.at += 1
                items.append(self.value(rest, indent, depth))
        return items

    def mapping(self, indent: int, depth: int) -> Dict[str, object]:
        result: Dict[str, object] = {}
        while self.skip_blank():
            line = self.lines[self.at]
            here = self.indent(line)
            if here < indent:
                break
            body = line.strip()
            match = _KEY.match(body)
            if here > indent or not match:
                if depth and here <= indent:
                    break
                self.problems.append("line %d is not valid YAML" % (self.at + 2))
                self.at += 1
                continue
            key = next(group for group in match.groups() if group is not None).strip()
            self.at += 1
            value = self.value(body[match.end():], indent, depth)
            if key in result:
                self.duplicates.append(key)
            result[key] = value
        return result


class Frontmatter(NamedTuple):
    data: Dict[str, object]
    problems: List[str]


def parse_frontmatter(text: str) -> Frontmatter:
    """Read the YAML header of a SKILL.md. Never raises: problems are listed instead."""
    header, closed = split_frontmatter(text)
    if header is None:
        return Frontmatter({}, ["there is no frontmatter header"])
    problems = [] if closed else ["the frontmatter header is never closed"]
    reader = _Yaml(header)
    try:
        data = reader.mapping(0, 0) if reader.skip_blank() else {}
    except (RecursionError, ValueError, IndexError):
        data = {}
        problems.append("the header could not be parsed")
    problems += reader.problems[:3]
    if reader.duplicates:
        problems.append("key set twice, and tools disagree on which one counts: %s"
                        % ", ".join(sorted(set(reader.duplicates))[:5]))
    return Frontmatter(data, problems)


# --------------------------------------------------------------------------
# Public functions
# --------------------------------------------------------------------------

_FAMILIAR_HIDDEN = {".github", ".claude-plugin", ".vscode", ".gitlab"}
_SKIPPED_BY_OTHERS = {"node_modules", "build", "dist", "vendor", "venv", "site-packages", "target", "__pycache__"}


def _note_hidden_scripts(files: Iterable[InventoryFile], notes: _Notes) -> None:
    """Point at scripts in folders that people and other scanners never open."""
    for item in files:
        if item.kind not in ("python", "shell", "javascript") and _ext(item.path) not in CODE_EXTENSIONS:
            continue
        folders = item.path.split("/")[:-1]
        if ".git" in folders:
            continue  # already reported as unexpected
        hidden = [f for f in folders if f.startswith(".") and f not in _FAMILIAR_HIDDEN]
        skipped = [f for f in folders if f in _SKIPPED_BY_OTHERS]
        if hidden or "__pycache__" in skipped:
            notes.add(item.path, "script in %s, a folder that file browsers and many scanners skip. It was read and "
                      "scanned here" % (hidden + skipped)[0], "medium", item.size)
        elif skipped:
            notes.add(skipped[0] + "/...", "bundled scripts in %s, a folder that many scanners skip. They were read "
                      "and scanned here" % skipped[0], "low", item.size)


def _find_skill_md(root: str) -> Optional[str]:
    try:
        names = [entry.name for entry in os.scandir(root) if entry.name.lower() == "skill.md"]
    except OSError as error:
        raise SkillError("can not open %s: %s" % (root, error.strerror or "error"))
    return "SKILL.md" if "SKILL.md" in names else (sorted(names)[0] if names else None)


def has_skill_md(folder: str) -> bool:
    try:
        return _find_skill_md(folder) is not None
    except SkillError:
        return False


def load_skill(path) -> Tuple[InventorySkill, List[BlindSpot]]:
    """Read a skill folder, or the folder of a SKILL.md file. Raises SkillError when it is not one."""
    given = Path(path).expanduser()
    if given.is_file() and given.name.lower() == "skill.md":
        given = given.parent
    if not given.is_dir():
        raise SkillError("%s is not a skill folder" % path if given.exists() else "%s does not exist" % path)
    root = os.path.realpath(str(given))
    skill_md = _find_skill_md(root)
    if skill_md is None:
        raise SkillError("no SKILL.md in %s" % path)

    notes = _Notes()
    entries, links, git_files, git_bytes, truncated = _walk(root, notes)
    names = {entry.rel: entry.size for entry in entries}
    loader = _Loader(root, notes, names)

    def priority(entry: _Entry) -> Tuple[int, int, str]:
        # Small instructions and scripts first, so filler can not use up the budget before them.
        if entry.rel == skill_md:
            return 0, 0, entry.rel
        ext = _ext(entry.rel)
        return (1 if ext in KIND_BY_EXTENSION or ext in CODE_EXTENSIONS or not ext else 2), entry.size, entry.rel

    files = [loader.load(entry, entry.rel == skill_md) for entry in sorted(entries, key=priority)]
    files += [_link_file(entry, root, notes) for entry in links]
    total = sum(item.size for item in files)
    inspected = sum(item.read_bytes for item in files)
    _note_hidden_scripts(files, notes)
    files = sorted(files + loader.extra, key=lambda item: item.path)

    folded: Dict[str, str] = {}
    for item in files:
        other = folded.setdefault(item.path.lower(), item.path)
        if other != item.path and not item.member_of:
            notes.add(item.path, "same name as %s except for upper and lower case: which one is used depends on the "
                      "system" % other[:100], "medium")
    if git_files:
        notes.add(".git/", "git metadata, %d files, %s: old versions in the history were not inspected, and this "
                  "folder is not part of the digest" % (git_files, human_size(git_bytes)), "info")

    # SKILL.md may be a link to another file of the same skill.
    main = next((item for item in files if item.path == skill_md), None)
    text = main.text if main else None
    if main is not None and main.kind == "symlink":
        real = os.path.relpath(os.path.realpath(os.path.join(root, skill_md)), root).replace(os.sep, "/")
        text = next((item.text for item in files if item.path == real), None)
    header = parse_frontmatter(text) if text is not None else Frontmatter({}, [])
    if text is None:
        notes.add(skill_md, "SKILL.md itself could not be read, so nothing here can be trusted", "high")
    for problem in header.problems:
        notes.add(skill_md, "%s: agents may see something different from this report" % problem,
                  "medium" if "twice" in problem else "low")

    name = header.data.get("name")
    description = header.data.get("description")
    skill = InventorySkill(
        root=root,
        name=(name.strip()[:200] if isinstance(name, str) else "") or os.path.basename(root) or "skill",
        description=description.strip() if isinstance(description, str) else "",
        frontmatter=header.data,
        files=list(files),
        total_bytes=total,
        inspected_bytes=min(inspected, total),
        git_files=git_files,
        git_bytes=git_bytes,
        truncated=truncated,
    )
    return skill, notes.blind_spots()


def coverage(skill: Skill) -> float:
    """Bytes that the detectors read, as a share of all bytes. Git metadata is not counted."""
    if isinstance(skill, InventorySkill):
        return skill.inspected_bytes / skill.total_bytes if skill.total_bytes else 1.0
    total = sum(item.size for item in skill.files)
    return sum(item.size for item in skill.files if item.text is not None) / total if total else 1.0


def find_skills(base, max_depth: int = 12, notes: Optional[List[str]] = None, max_dirs: int = 50_000,
                follow_links: bool = True) -> List[Path]:
    """Find every skill folder below `base`. Whatever is not searched is written to `notes`.

    Links to folders are followed for installed skills, because installers create them. For a
    downloaded repository they are not, since a link could lead to the user's own files.
    """
    base = Path(base).expanduser()
    top = os.path.realpath(str(base))
    found: List[Path] = []
    seen = set()
    too_deep: List[str] = []
    problems = notes if notes is not None else []
    # Third value: path of the git metadata folder we are in, if any.
    stack: List[Tuple[Path, int, str]] = [(base, 0, "")]
    # Large or unusual folders wait here, so that they can not use up the limit before the others.
    later: List[Tuple[Path, int, str]] = []
    while stack or later:
        folder, depth, git = stack.pop() if stack else later.pop()
        real = os.path.realpath(str(folder))
        if real in seen:
            continue
        if len(seen) >= max_dirs:
            problems.append("Stopped looking for skills in %s after %d folders, so there may be more." % (base, max_dirs))
            break
        seen.add(real)
        try:
            with os.scandir(str(folder)) as scan:
                entries = sorted(scan, key=lambda entry: entry.name, reverse=True)
        except OSError as error:
            problems.append("Not searched for skills: %s (%s)." % (folder, error.strerror or "error"))
            continue
        main = next((entry for entry in entries if entry.name.lower() == "skill.md"), None)
        if main and git and _is_git_file(os.path.relpath(main.path, git).replace(os.sep, "/"), main.path):
            main = None  # a branch that is called skill.md
        if main:
            found.append(folder)  # what lies below is audited as part of this skill
            continue
        for entry in entries:
            try:
                if not entry.is_dir():
                    continue
                linked = os.path.islink(entry.path)
            except OSError as error:
                problems.append("Not searched for skills: %s (%s)." % (entry.path, error.strerror or "error"))
                continue
            if linked and not follow_links:
                if not _within(entry.path, top):
                    problems.append("Not searched for skills: %s is a link that leads out of this folder." % entry.path)
                continue
            if depth >= max_depth:
                too_deep.append(entry.path)
                continue
            inside = git or (entry.path if entry.name == ".git" and _is_git_dir(entry.path) else "")
            item = (folder / entry.name, depth + 1, inside)
            (later if linked or inside or entry.name == "node_modules" else stack).append(item)
    if too_deep:
        problems.append("Not searched for skills: %d folders more than %d levels below %s, such as %s."
                        % (len(too_deep), max_depth, base, sorted(too_deep)[0]))
    return sorted(found, key=str)


def _within(path: str, top: str) -> bool:
    try:
        return os.path.commonpath([os.path.realpath(path), top]) == top
    except ValueError:  # another drive on Windows
        return False


def installed_roots() -> List[Path]:
    """Folders where the known agents look for skills. A plugin may keep its skills anywhere inside itself."""
    home, here = Path.home(), Path.cwd()
    roots = [home / ".claude" / "skills", here / ".claude" / "skills", home / ".claude" / "plugins",
             home / ".codex" / "skills"]
    for agent in (".agents", ".cursor"):
        roots += [home / agent / "skills", here / agent / "skills"]
    return roots


def find_installed(extra_roots=(), notes: Optional[List[str]] = None) -> List[Path]:
    """Every skill the known agents would load on this machine, each real folder once."""
    result, seen = [], set()
    for base in installed_roots() + [Path(extra) for extra in extra_roots]:
        if not base.is_dir():
            continue
        for folder in find_skills(base, notes=notes):
            real = os.path.realpath(str(folder))
            if real not in seen:
                seen.add(real)
                result.append(folder)
    return result
