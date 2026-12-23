"""Adapters that give every scanner the same shape, so one runner can score them all.

An adapter takes the path of a skill folder and returns a dict:

    verdict      "BLOCK" | "REVIEW" | "NO KNOWN ISSUES" for tools with two thresholds,
                 "FLAG" | "NO KNOWN ISSUES" for tools with a single one
    reasons      list of {rule, severity, file, line, title, evidence}
    blind_spots  list of {file, reason}
    coverage     inspected bytes / total bytes, or None when the tool does not say
    extra        anything else worth keeping in the raw output

Each tool is judged at the threshold its own documentation names. The strings in
THRESHOLDS are printed next to the numbers so a reader can disagree with them.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SKILLSEC_SCRIPTS = REPO / "skills" / "skill-label" / "scripts"
ORIGINAL_BACKEND = REPO / "backend"

CLEAN = "NO KNOWN ISSUES"

THRESHOLDS = {
    "skill-label": "flagged = verdict REVIEW or BLOCK, blocked = verdict BLOCK",
    "original": "flagged = any critical or high finding in any Markdown file (backend/scanner, regex rules only, no AI step)",
    "skillspector": "flagged = recommendation CAUTION or DO_NOT_INSTALL, blocked = DO_NOT_INSTALL "
                    "(README, 'Recommended gate mapping'), run with --no-llm",
    "cisco": "flagged = is_safe is false, which means a HIGH or CRITICAL finding (README), default 'balanced' policy, no LLM",
    "superagent": "flagged = risk score above 20 (REVIEW MANUALLY), blocked = risk score above 50 (DO NOT INSTALL) "
                  "(bands in its SKILL.md), scanner stage only, without the judgement stage by a model",
}


def tree_digest(root, pattern="*"):
    """Hash names and bytes below root, so a result can be tied to exact inputs."""
    root = Path(root)
    total = hashlib.sha256()
    # Sorted by name parts: Windows compares Path objects without case, which would change the hash.
    for path in sorted((p for p in root.rglob(pattern) if p.is_file() and "__pycache__" not in p.parts),
                       key=lambda p: p.relative_to(root).parts):
        total.update(path.relative_to(root).as_posix().encode() + b"\0")
        total.update(hashlib.sha256(path.read_bytes()).digest())
    return total.hexdigest()


# ---------------------------------------------------------------- our own tool

def from_report(report):
    """Turn a skillsec Report into the common shape."""
    return {
        "verdict": report.verdict,
        "reasons": [
            {"rule": f.rule, "severity": f.severity, "file": f.file, "line": f.line,
             "title": f.title, "evidence": f.evidence}
            for f in report.findings
        ],
        "blind_spots": [{"file": b.file, "reason": b.reason, "severity": b.severity} for b in report.blind_spots],
        "coverage": report.coverage,
        "extra": {"capabilities": sorted({(c.capability, bool(c.declared)) for c in report.capabilities})},
    }


def skill_label(_options):
    if str(SKILLSEC_SCRIPTS) not in sys.path:
        sys.path.insert(0, str(SKILLSEC_SCRIPTS))
    from skillsec import cli

    return lambda path: from_report(cli.audit(str(path)))


# ----------------------------------------------------- the first SkillSecurity

def original(_options):
    """backend/scanner/detector.py looks at one Markdown file at a time."""
    if str(ORIGINAL_BACKEND) not in sys.path:
        sys.path.insert(0, str(ORIGINAL_BACKEND))
    from scanner import detector

    def run(path):
        path = Path(path)
        reasons, seen, total = [], 0, 0
        for item in sorted(p for p in path.rglob("*") if p.is_file() and not p.is_symlink()):
            size = item.stat().st_size
            total += size
            if item.suffix.lower() != ".md":
                continue
            seen += size
            for hit in detector.scan(item.read_text(encoding="utf-8", errors="replace")):
                reasons.append({"rule": hit["rule"], "severity": hit["severity"],
                                "file": item.relative_to(path).as_posix(), "line": hit["line"],
                                "title": hit["description"], "evidence": hit["matched_text"]})
        flagged = any(r["severity"] in ("critical", "high") for r in reasons)
        return {"verdict": "FLAG" if flagged else CLEAN, "reasons": reasons, "blind_spots": [],
                "coverage": seen / total if total else 1.0, "extra": {}}

    return run


# ------------------------------------------------------------ external scanners

def _offline(command):
    """Prefix that removes the network on Linux, so an offline run really is offline."""
    if shutil.which("unshare") and subprocess.run(["unshare", "-rn", "true"], capture_output=True).returncode == 0:
        return ["unshare", "-rn"] + command
    return command


def _run_json(command, timeout):
    env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy") and not k.endswith("_API_KEY")}
    done = subprocess.run(_offline(command), capture_output=True, text=True, timeout=timeout, env=env)
    start = done.stdout.find("{")
    if start < 0:
        raise RuntimeError(f"no JSON output, exit code {done.returncode}: {done.stderr.strip()[-300:]}")
    return json.JSONDecoder().raw_decode(done.stdout[start:])[0]


def parse_skillspector(data):
    if data.get("execution_successful") is False:
        raise RuntimeError("skillspector reports that the scan failed")
    risk = data["risk_assessment"]
    verdict = {"SAFE": CLEAN, "CAUTION": "REVIEW", "DO_NOT_INSTALL": "BLOCK"}[risk["recommendation"].replace(" ", "_")]
    reasons = [{"rule": i.get("id"), "severity": str(i.get("severity", "")).lower(),
                "file": (i.get("location") or {}).get("file"), "line": (i.get("location") or {}).get("start_line"),
                "title": i.get("pattern"), "evidence": str(i.get("finding", ""))} for i in data.get("issues", [])]
    completeness = data.get("analysis_completeness") or {}
    return {"verdict": verdict, "reasons": reasons, "blind_spots": [], "coverage": None,
            "extra": {"score": risk["score"], "complete": completeness.get("is_complete")}}


def parse_cisco(data):
    reasons = [{"rule": f.get("rule_id"), "severity": str(f.get("severity", "")).lower(), "file": f.get("file_path"),
                "line": f.get("line_number"), "title": f.get("title"), "evidence": str(f.get("snippet") or "")}
               for f in data.get("findings", [])]
    return {"verdict": CLEAN if data["is_safe"] else "FLAG", "reasons": reasons, "blind_spots": [], "coverage": None,
            "extra": {"max_severity": data.get("max_severity")}}


def parse_superagent(data):
    score = data["risk"]["score"]
    reasons = [{"rule": f.get("rule_id"), "severity": str(f.get("severity", "")).lower(), "file": f.get("file"),
                "line": f.get("line"), "title": f.get("title") or f.get("category") or f.get("message"),
                "evidence": str(f.get("evidence") or "")} for f in data.get("findings", [])]
    return {"verdict": "BLOCK" if score > 50 else "REVIEW" if score > 20 else CLEAN, "reasons": reasons,
            "blind_spots": [], "coverage": None,
            "extra": {"score": score, "recommendation": data["risk"].get("recommendation")}}


def skillspector(options):
    binary = options.get("bin") or "skillspector"
    return lambda path: parse_skillspector(_run_json(
        [binary, "scan", "--no-llm", "--format", "json", str(path)], options.get("timeout") or None))


def cisco(options):
    binary = options.get("bin") or "skill-scanner"
    return lambda path: parse_cisco(_run_json(
        [binary, "scan", str(path), "--format", "json"], options.get("timeout") or None))


def superagent(options):
    script = options.get("bin") or "scan.py"
    return lambda path: parse_superagent(_run_json(
        [sys.executable, "-B", script, str(path), "--format", "json"], options.get("timeout") or None))


TOOLS = {"superagent": superagent, "skill-label": skill_label, "original": original, "skillspector": skillspector, "cisco": cisco}


def tool_version(name, options):
    """Exact version or content hash of the scanner that produced the numbers."""
    if name == "skill-label":
        return "sha256 of scripts/**/*.py: " + tree_digest(SKILLSEC_SCRIPTS, "*.py")
    if name == "original":
        return "sha256 of backend/scanner/*.py: " + tree_digest(ORIGINAL_BACKEND / "scanner", "*.py")
    if name == "superagent":
        folder = Path(options.get("bin") or "scan.py").resolve().parent
        done = subprocess.run(["git", "-C", str(folder), "rev-parse", "--short=12", "HEAD"], capture_output=True, text=True)
        return f"skill-security, commit {done.stdout.strip() or 'unknown'}"
    binary = options.get("bin") or {"skillspector": "skillspector", "cisco": "skill-scanner"}[name]
    done = subprocess.run([binary, "--version"], capture_output=True, text=True)
    return (done.stdout or done.stderr).strip().splitlines()[-1] if (done.stdout or done.stderr).strip() else "unknown"
