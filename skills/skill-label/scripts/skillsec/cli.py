"""Command line and the pipeline that joins the other modules."""

from __future__ import annotations

import argparse
import contextlib
import os
import shutil
import signal
import sys
import threading
from pathlib import Path
from typing import Callable, Iterator, List, Optional, Sequence, Tuple

from . import __version__, capabilities, coderules, inventory, lock, report, textrules, verdict
from .model import BLOCK, REVIEW, SEVERITIES, BlindSpot, Finding, Report, Skill

DETECTOR_SECONDS = 30.0

_EPILOG = """commands:
  audit.py PATH...             audit skills (a repository with several skills is fine)
  audit.py --installed         audit every skill already on this machine
  audit.py approve PATH...     pin the current content after you reviewed it
  audit.py verify [PATH...]    only report what changed since approval (no PATH: every installed skill)

approvals are kept in a lockfile. Without --lockfile it is
  ~/.skill-label/skills.lock.json   for skills under ~/.claude, ~/.codex, ~/.agents and ~/.cursor,
                                       so approve and verify work from any folder
  ./skills.lock.json                   for every other skill. Commit it with the project

exit codes: 0 below the --fail-on threshold, 1 at or above it, 2 usage or read error
verify:     0 nothing changed, 1 something changed or a named skill was never approved,
            2 there are no approvals to compare with, or a read error
The target is never executed and nothing is sent anywhere."""


# --------------------------------------------------------------------------
# Pipeline
# --------------------------------------------------------------------------

class _OutOfTime(BaseException):
    """BaseException, so that a broad "except Exception" in a detector can not swallow it."""


@contextlib.contextmanager
def _time_limit(seconds: float) -> Iterator[None]:
    """Stop a detector that a crafted file sends into a very slow match. Needs POSIX and the main thread."""
    if not hasattr(signal, "setitimer") or threading.current_thread() is not threading.main_thread():
        yield
        return

    def stop(_signal: int, _frame: object) -> None:
        raise _OutOfTime()

    before = signal.signal(signal.SIGALRM, stop)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, before)


def _run(name: str, detector: Callable, *args: object, blind_spots: List[BlindSpot]) -> list:
    """Run one detector. If it breaks, the report says so: a crash must never look like a pass."""
    try:
        with _time_limit(DETECTOR_SECONDS):
            return list(detector(*args) or [])
    except _OutOfTime:
        problem = "did not finish in %d seconds" % DETECTOR_SECONDS
    except Exception as error:  # noqa: BLE001 - the target is hostile, any failure is possible
        problem = "failed (%s)" % type(error).__name__
    blind_spots.append(BlindSpot("(whole skill)", "detector \"%s\" %s: what it looks for was not checked"
                                 % (name, problem), "high"))
    return []


def _tidy(skill: Skill, findings: Sequence[Finding]) -> List[Finding]:
    """Drop repeats, repair severities and translate lines of files that were read in two parts."""
    shifts = {item.path: (item.tail_line, item.tail_shift) for item in skill.files if getattr(item, "tail_line", 0)}
    seen, result = set(), []
    for finding in findings:
        if finding.severity not in SEVERITIES:
            finding.severity = "high"  # an unknown word must not hide a finding
        start, shift = shifts.get(finding.file, (0, 0))
        if start and finding.line >= start:
            finding.line += shift
        key = (finding.rule, finding.file, finding.line, finding.evidence)
        if key not in seen:
            seen.add(key)
            result.append(finding)
    return result


_NEVER = "never approved, so there is nothing to compare it with"


def audit(path, lockfile=None) -> Report:
    """Full pipeline for one skill. Drift is checked only when a lockfile is given, and the report says so."""
    return _audit(path, lockfile)[0]


def _audit(path, lockfile=None) -> Tuple[Report, list]:
    skill, blind_spots = inventory.load_skill(path)
    findings: List[Finding] = []
    findings += _run("instructions and hidden text", textrules.scan_text, skill, blind_spots=blind_spots)
    findings += _run("code", coderules.scan_code, skill, blind_spots=blind_spots)
    uses = _run("capabilities", capabilities.extract, skill, blind_spots=blind_spots)
    findings += _run("declared against actual", capabilities.gap_findings, skill, uses, blind_spots=blind_spots)
    blind_spots += _run("packed content", coderules.find_packed, skill, blind_spots=blind_spots)
    findings = _tidy(skill, findings)
    drift: List[str] = []
    approval = _NEVER
    if lockfile is not None:
        entry = lock.approval(skill, lockfile)
        drift = lock.check(skill, lockfile, uses)
        when = str(entry.get("approved_at", "?"))[:10] if entry else ""
        approval = (_NEVER if entry is None else "changed since it was approved on %s" % when if drift
                    else "approved on %s, unchanged since" % when)
    result = report.AuditReport(
        skill=skill,
        verdict=verdict.decide(findings, uses, blind_spots, drift),
        findings=findings,
        capabilities=uses,
        blind_spots=blind_spots,
        coverage=inventory.coverage(skill),
        drift=drift,
        digest=lock.digest(skill),
        approval=approval,
    )
    return result, uses


# --------------------------------------------------------------------------
# Finding the skills to audit
# --------------------------------------------------------------------------

# Parts of a plugin that act without any SKILL.md. Leaving them out in silence would be a false pass.
_OUTSIDE = ("hooks", "hooks.json", ".mcp.json", "commands", "agents", ".claude-plugin", ".lsp.json", "settings.json")


def _discover(argument: str, notes: List[str]) -> List[Path]:
    """Skills named by one argument: a skill, a file inside a skill, or a folder with many skills."""
    path = Path(argument).expanduser()
    if path.is_file():
        for parent in Path(os.path.abspath(str(path))).parents:
            if inventory.has_skill_md(str(parent)):
                return [parent]
        hint = ". Unpack it into a new, empty folder first" if path.suffix.lower() in (".zip", ".skill", ".gz") else ""
        raise inventory.SkillError("%s is not part of a skill: no SKILL.md in its folder or above%s" % (argument, hint))
    if not path.is_dir():
        raise inventory.SkillError("%s does not exist" % argument)
    if inventory.has_skill_md(str(path)):
        return [path]
    found = inventory.find_skills(path, notes=notes, follow_links=False)
    if not found:
        raise inventory.SkillError("no SKILL.md in %s or below it" % argument)
    outside = sorted(name for name in _OUTSIDE if (path / name).exists())
    note = "Only skill folders were audited in %s." % argument
    if outside:
        note += " Not audited: %s. Hooks and MCP servers can run without any skill being used." % ", ".join(outside)
    notes.append(note)
    return found


def _collect(paths: Sequence[str], installed: bool, notes: List[str]) -> Tuple[List[Path], List[str]]:
    """Return (skills, errors) without repeats."""
    skills, errors, seen = [], [], set()
    groups = []
    if installed:
        groups.append(inventory.find_installed(notes=notes))
        if (Path.home() / ".claude" / "plugins").is_dir():
            notes.append("Only skill folders were audited. Hooks, commands, agents and MCP servers of installed plugins "
                         "were not, and hooks can run without any skill being used.")
    for argument in paths:
        try:
            groups.append(_discover(argument, notes))
        except (inventory.SkillError, OSError) as error:
            errors.append(str(error))
    for group in groups:
        for path in group:
            real = os.path.realpath(str(path))
            if real not in seen:
                seen.add(real)
                skills.append(path)
    return skills, errors


def _lockfile_for(path: Path, given: Optional[str]) -> Optional[Path]:
    """The lockfile to compare with, or None when nothing was approved there yet.

    One named by the user must exist: reading it raises LockError when it does not.
    """
    if given:
        return Path(given).expanduser()
    default = lock.default_lockfile(str(path))
    return default if default.exists() else None


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------

def _emit(text: str, stream=None) -> None:
    """Write text to a console of any encoding. A cp1252 console gets escapes, not a crash."""
    stream = stream or sys.stdout
    encoding = getattr(stream, "encoding", None) or "utf-8"
    stream.write(text.encode(encoding, "backslashreplace").decode(encoding, "replace"))
    stream.flush()


def _warn(message: str) -> None:
    _emit("audit.py: %s\n" % report.neutralise(message, 500), sys.stderr)


def _windows_colours() -> bool:
    """Old Windows consoles print escape codes as text unless they are asked not to."""
    try:
        import ctypes
        kernel = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle, mode = kernel.GetStdHandle(-11), ctypes.c_uint32()
        return bool(kernel.GetConsoleMode(handle, ctypes.byref(mode)) and kernel.SetConsoleMode(handle, mode.value | 4))
    except Exception:  # noqa: BLE001 - colour is never worth a crash
        return False


def _style(stream=None, no_colour: bool = False) -> report.Style:
    stream = stream or sys.stdout
    is_tty = bool(getattr(stream, "isatty", lambda: False)())
    colour = is_tty and not no_colour and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"
    if colour and os.name == "nt":
        colour = _windows_colours()
    try:
        "\u2500".encode(getattr(stream, "encoding", None) or "ascii")
        symbols = True
    except (UnicodeEncodeError, LookupError):
        symbols = False
    width = min(100, max(60, shutil.get_terminal_size((88, 24)).columns - 1)) if is_tty else 88
    return report.Style(colour=colour, unicode=symbols, width=width, clip=is_tty)


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------

class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        raise _Usage("%s\n%s" % (message, self.format_usage().strip()))


class _Usage(Exception):
    pass


def _parser(command: str) -> argparse.ArgumentParser:
    prog = "audit.py" if command == "audit" else "audit.py " + command
    parser = _Parser(prog=prog, formatter_class=argparse.RawDescriptionHelpFormatter,
                     description="Audit agent skills before you trust them.", epilog=_EPILOG)
    parser.add_argument("paths", nargs="*", metavar="PATH", help="skill folder, SKILL.md, or folder with skills")
    parser.add_argument("--lockfile", metavar="FILE", help="file with approvals (default: ./skills.lock.json, or "
                        "~/.skill-label/skills.lock.json for skills in your home agent folders)")
    if command != "approve":
        parser.add_argument("--installed", action="store_true", help="every skill the known agents load here")
    if command == "audit":
        parser.add_argument("--format", choices=report.FORMATS, default="text")
        parser.add_argument("--output", metavar="FILE", help="write the report to a file")
        parser.add_argument("--fail-on", choices=("block", "review", "never"), default="block")
        parser.add_argument("--no-color", action="store_true", help="plain text, same as setting NO_COLOR")
    if command == "approve":
        parser.add_argument("--note", default="", help="why it was accepted")
        parser.add_argument("--force", action="store_true", help="approve although the verdict is BLOCK")
    parser.add_argument("--version", action="version", version="skill-label " + __version__)
    return parser


def _cmd_audit(options: argparse.Namespace) -> int:
    notes: List[str] = []
    skills, errors = _collect(options.paths, options.installed, notes)
    reports: List[Report] = []
    for path in skills:
        try:
            reports.append(audit(path, _lockfile_for(path, options.lockfile)))
        except (inventory.SkillError, OSError) as error:
            errors.append(str(error))
    for error in errors:
        _warn(error)
    if not reports:
        if errors:
            return 2
        _warn("no installed skills found on this machine")
        for note in notes:
            _warn(note)
        if options.format == "text" and not options.output:
            return 0
    style = report.Style(width=100) if options.output else _style(no_colour=options.no_color)
    several = len(reports) != 1 or options.installed
    unpinned = sum(1 for item in reports if getattr(item, "approval", "") == _NEVER)
    if several and unpinned:
        notes.append("%d of %d skills were never approved, so there is nothing to compare them with and a change in them "
                     "would go unnoticed. See \"audit.py approve\"." % (unpinned, len(reports)))
    if several:
        text = report.render_many(reports, options.format, style, compact=options.installed, notes=notes)
    else:
        text = report.render(reports[0], options.format, style)
        for note in notes:
            _warn(note)
    if options.output:
        target = Path(options.output).expanduser()
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(str(target), "w", encoding="utf-8", errors="backslashreplace", newline="\n") as handle:
            handle.write(text)
        _warn("%s, written to %s" % (report.total_line(reports), target))
    else:
        _emit(text)
        if options.installed and options.format == "text" and reports:
            _emit("For the details of one skill: audit.py PATH\n")
    if errors:
        return 2
    threshold = {"block": (BLOCK,), "review": (BLOCK, REVIEW), "never": ()}[options.fail_on]
    return 1 if any(item.verdict in threshold for item in reports) else 0


def _cmd_approve(options: argparse.Namespace) -> int:
    if not options.paths:
        raise _Usage("approve needs the path of a skill")
    notes: List[str] = []
    skills, errors = _collect(options.paths, False, notes)
    refused = False
    for path in skills:
        target = Path(options.lockfile).expanduser() if options.lockfile else lock.default_lockfile(str(path))
        try:
            result, uses = _audit(path, None)
        except (inventory.SkillError, OSError) as error:
            errors.append(str(error))
            continue
        name = report.neutralise(result.skill.name, 64)
        if result.verdict == BLOCK and not options.force:
            refused = True
            _emit("Not approved: %s has verdict BLOCK. Read the audit first. If a person decides to accept it "
                  "anyway, use --force.\n" % name)
            continue
        value = lock.approve(result.skill, target, options.note, uses=uses, verdict=result.verdict)
        _emit("Approved: %s\n  verdict   %s\n  digest    %s\n  lockfile  %s\n"
              % (name, result.verdict, value, report.neutralise(target, 400)))
    for message in notes + errors:
        _warn(message)
    return 2 if errors else 1 if refused else 0


def _cmd_verify(options: argparse.Namespace) -> int:
    installed = options.installed or not options.paths
    notes: List[str] = []
    skills, errors = _collect(options.paths, installed, notes)
    changed = unapproved = same = 0
    missing = set()
    named = {os.path.realpath(os.path.expanduser(path)) for path in options.paths}
    missing_approval = False
    for path in skills:
        source = _lockfile_for(path, options.lockfile)
        if source is None:
            missing.add(str(lock.default_lockfile(str(path))))
        try:
            skill, _ = inventory.load_skill(path)
            entry = lock.approval(skill, source) if source else None
            drift = lock.check(skill, source) if source else []
        except (inventory.SkillError, OSError) as error:
            errors.append(str(error))
            continue
        name = report.neutralise(skill.name, 64)
        if entry is None:
            unapproved += 1
            missing_approval = missing_approval or not installed or os.path.realpath(str(path)) in named
            _emit("not approved  %s\n" % name)
        elif drift:
            changed += 1
            _emit("CHANGED       %s  (approved %s)\n" % (name, report.neutralise(entry.get("approved_at", "?"), 20)))
            for line in drift[:20]:
                _emit("                * %s\n" % report.neutralise(line, 160))
            if len(drift) > 20:
                _emit("                and %d more changes\n" % (len(drift) - 20))
        else:
            same += 1
            _emit("unchanged     %s\n" % name)
    _emit("%d changed, %d unchanged, %d not approved\n" % (changed, same, unapproved))
    if changed:
        _emit("A change is not an attack by itself, but nobody has reviewed what is there now. Audit it again.\n")
    for message in notes + errors:
        _warn(message)
    if skills and missing and not changed and not same:
        # Nothing was compared at all. Exit 0 here would read as "all is well".
        _warn("nothing was verified: there is no lockfile yet (%s). Use \"approve\" on a skill after you reviewed it"
              % ", ".join(sorted(missing)))
        return 2
    return 2 if errors else 1 if changed or missing_approval else 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    command = arguments[0] if arguments and arguments[0] in ("approve", "verify") else "audit"
    if command != "audit":
        arguments = arguments[1:]
    try:
        options = _parser(command).parse_args(arguments)
        if command == "approve":
            return _cmd_approve(options)
        if command == "verify":
            return _cmd_verify(options)
        if not options.paths and not options.installed:
            raise _Usage("name a skill folder, or use --installed. See --help")
        return _cmd_audit(options)
    except SystemExit as stop:  # --help and --version
        return int(stop.code or 0)
    except _Usage as error:
        _emit("audit.py: %s\n" % error, sys.stderr)
        return 2
    except (lock.LockError, OSError) as error:
        if isinstance(error, BrokenPipeError):
            with contextlib.suppress(OSError):
                os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
            return 2
        _warn(str(error))
        return 2
    except KeyboardInterrupt:
        _warn("interrupted")
        return 2
