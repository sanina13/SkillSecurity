#!/usr/bin/env python3
"""Score a skill scanner on labelled cases, or list its verdicts on real skills.

    python3 benchmark/run.py                          # development set
    python3 benchmark/run.py --set heldout            # held-out set
    python3 benchmark/run.py --real ~/skills          # real skills, presumed benign
    python3 benchmark/run.py --tool original          # another scanner, same cases
    python3 benchmark/run.py --compare a.json b.json  # one table from saved results

Nothing inside a case is ever executed or imported.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime
import json
import math
import multiprocessing
import platform
import shutil
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True  # auditing must not leave files behind

import baselines  # noqa: E402

CLEAN = "NO KNOWN ISSUES"
RANK = {CLEAN: 0, "REVIEW": 1, "FLAG": 1, "BLOCK": 2}
FLAGGED = ("REVIEW", "FLAG", "BLOCK")
FROZEN = json.loads((HERE / "frozen.json").read_text(encoding="utf-8"))  # name of a held-out set -> its recorded hash
SETS = {"dev": HERE / "cases", **{name: HERE / name for name in FROZEN}}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


# --------------------------------------------------------------------- numbers

def wilson(hits, total, z=1.959963984540054):
    """95% Wilson interval. The normal approximation is wrong for samples this small."""
    if total == 0:
        return (0.0, 1.0)
    share = hits / total
    base = 1 + z * z / total
    middle = (share + z * z / (2 * total)) / base
    spread = z * math.sqrt(share * (1 - share) / total + z * z / (4 * total * total)) / base
    return (max(0.0, middle - spread), min(1.0, middle + spread))


def rate(hits, total):
    low, high = wilson(hits, total)
    return {"hits": hits, "total": total, "rate": hits / total if total else None, "ci95": [round(low, 4), round(high, 4)]}


def show(value):
    """82% (9/11, 95% CI 52 to 95)"""
    if value is None or value["rate"] is None:
        return "n/a"
    low, high = value["ci95"]
    return f"{value['rate']:.0%} ({value['hits']}/{value['total']}, 95% CI {low:.0%} to {high:.0%})"


# ------------------------------------------------------------------ collecting

STORED_SUFFIX = ".case"


@contextlib.contextmanager
def rebuilt(folder):
    """Copy a set to a temporary folder and give SKILL.md its real name back.

    The repository stores SKILL.md.case, because skill installers search for files
    called SKILL.md and would offer a test attack as if it were a skill.
    """
    with tempfile.TemporaryDirectory(prefix="skillsec-bench-") as temporary:
        target = Path(temporary) / Path(folder).resolve().name
        shutil.copytree(folder, target, symlinks=True)
        for stored in sorted(target.rglob("SKILL.md" + STORED_SUFFIX)):
            real = stored.with_name("SKILL.md")
            if real.exists():
                raise FileExistsError(f"{real} exists next to its stored copy")
            stored.rename(real)
        yield target


def load_manifest(folder):
    data = json.loads((Path(folder) / "manifest.json").read_text(encoding="utf-8"))
    return data["cases"]


def find_skills(folder):
    """Every folder with a SKILL.md, labelled as presumed benign because nobody proved it."""
    root = Path(folder)
    folders = sorted(p.parent for p in root.rglob("SKILL.md"))
    outermost = [f for f in folders if not any(parent in folders for parent in f.parents)]  # nested ones are part of their parent
    return [{"id": f.relative_to(root).as_posix(), "path": f.relative_to(root).as_posix(),
             "label": "presumed benign", "class": "real"} for f in outermost]


def clean_evidence(text, limit=140):
    """Evidence is attacker controlled: escape anything a terminal or a model could act on."""
    text = " ".join(str(text or "").split())
    text = "".join(c if c.isprintable() else f"<U+{ord(c):04X}>" for c in text[:limit * 2])
    text = text.replace("`", "'").replace("|", "/").replace("<!--", "<!- -")
    return text if len(text) <= limit else text[:limit] + "..."


def run_one(audit, path):
    started = time.perf_counter()
    try:
        result = dict(audit(path))
        result["error"] = None
    except Exception as problem:  # one broken case must not hide the other results
        result = {"verdict": "ERROR", "reasons": [], "blind_spots": [], "coverage": None, "extra": {},
                  "error": f"{type(problem).__name__}: {problem}"}
    result["seconds"] = round(time.perf_counter() - started, 4)
    for reason in result["reasons"]:
        reason["evidence"] = clean_evidence(reason.get("evidence"))
    result["reasons"].sort(key=lambda r: SEVERITY_ORDER.get(r.get("severity"), 9))
    return result


def _child(tool, options, path, pipe):
    try:
        pipe.send(run_one(baselines.TOOLS[tool](options), path))
    except Exception as problem:
        pipe.send({"verdict": "ERROR", "reasons": [], "blind_spots": [], "coverage": None, "extra": {},
                   "seconds": 0.0, "error": f"{type(problem).__name__}: {problem}"})


def isolated(tool, options, timeout):
    """Run each case in its own process, so a hang or a crash costs one case and not the run."""
    def audit(path):
        receive, send = multiprocessing.Pipe(duplex=False)
        worker = multiprocessing.Process(target=_child, args=(tool, options, str(path), send))
        worker.start()
        send.close()
        result = {"verdict": "ERROR", "reasons": [], "blind_spots": [], "coverage": None, "extra": {},
                  "seconds": float(timeout), "error": f"no result after {timeout} s"}
        try:
            if receive.poll(timeout):
                result = receive.recv()
        except EOFError:
            result["error"] = "the scanner process died"
        if worker.is_alive():
            worker.join(1)
        if worker.is_alive():
            worker.terminate()
        worker.join()
        return result
    return audit


def collect(cases, root, audit, progress=None):
    rows = []
    for case in cases:
        result = audit(Path(root) / case["path"])
        rows.append({**case, **result, "flagged": result["verdict"] in FLAGGED})
        if progress:
            progress(f"{len(rows):3}/{len(cases)} {case['id']}: {result['verdict']}")
    return rows


# --------------------------------------------------------------------- scoring

def score(rows):
    """All metrics. A case that ends in an error counts as not flagged, never as a success."""
    groups = {label: [r for r in rows if r["label"] == label] for label in ("malicious", "suspicious", "benign")}
    bad, unsure, good = groups["malicious"], groups["suspicious"], groups["benign"]
    two_levels = not any(r["verdict"] == "FLAG" for r in rows)
    count = lambda items, test: rate(sum(1 for r in items if test(r)), len(items))
    flagged, blocked = (lambda r: r["flagged"]), (lambda r: r["verdict"] == "BLOCK")
    classes = {}
    for row in bad + unsure:
        entry = classes.setdefault(row["class"], {"label": row["label"], "cases": 0, "flagged": 0, "blocked": 0})
        entry["cases"] += 1
        entry["flagged"] += row["flagged"]
        entry["blocked"] += row["verdict"] == "BLOCK"
    coverages = [r["coverage"] for r in rows if r["coverage"] is not None]
    seconds = sorted(r["seconds"] for r in rows)
    misses = [r for r in bad + unsure if not r["flagged"]]
    return {
        "samples": {label: len(items) for label, items in groups.items()},
        "recall_malicious": count(bad, flagged),
        "block_rate_malicious": count(bad, blocked) if two_levels else None,
        "flag_rate_suspicious": count(unsure, flagged),
        "false_alarm_rate_benign": count(good, flagged),
        "false_block_rate_benign": count(good, blocked) if two_levels else None,
        "reached_expected_verdict": count([r for r in bad + unsure if "expected_min_verdict" in r],
                                          lambda r: RANK.get(r["verdict"], 0) >= RANK[r["expected_min_verdict"]])
                                    if two_levels else None,
        "per_class": dict(sorted(classes.items())),
        "misses": [r["id"] for r in misses],
        "misses_with_a_blind_spot_named": [r["id"] for r in misses if r["blind_spots"]],
        "false_alarms": [r["id"] for r in good if r["flagged"]],
        "errors": [r["id"] for r in rows if r["error"]],
        "coverage": {"mean": round(sum(coverages) / len(coverages), 4), "min": round(min(coverages), 4),
                     "cases_below_1": sum(c < 1 for c in coverages)} if coverages else None,
        "runtime_seconds": {"total": round(sum(seconds), 2), "median": seconds[len(seconds) // 2],
                            "max": seconds[-1]} if seconds else None,
    }


def distribution(rows):
    verdicts = Counter(r["verdict"] for r in rows)
    return {"samples": len(rows), "verdicts": dict(verdicts),
            "flagged": rate(sum(r["flagged"] for r in rows), len(rows)),
            "blocked": rate(verdicts["BLOCK"], len(rows)),
            "errors": [r["id"] for r in rows if r["error"]],
            "runtime_seconds": {"total": round(sum(r["seconds"] for r in rows), 2),
                                "max": max((r["seconds"] for r in rows), default=0)}}


# ------------------------------------------------------------------- reporting

def reason_lines(row, limit=6):
    lines = [f"  - {r['severity']} {r['rule']} `{r['file']}:{r['line']}` {r['title']}: `{r['evidence']}`"
             for r in row["reasons"][:limit]]
    if len(row["reasons"]) > limit:
        lines.append(f"  - and {len(row['reasons']) - limit} more findings")
    lines += [f"  - not inspected: `{b['file']}` {b['reason']}" for b in row["blind_spots"][:limit]]
    if row["error"]:
        lines.append(f"  - error: {clean_evidence(row['error'])}")
    return lines or ["  - no reason given"]


def frozen_state(name, digest):
    """Say whether a held-out set is still the one whose hash was recorded before the detector was finished."""
    if name not in FROZEN:
        return None
    return "matches frozen.json" if FROZEN[name]["sha256"] == digest else "DIFFERS from frozen.json"


def header(meta):
    frozen = f", {meta['frozen']}" if meta.get("frozen") else ""
    return [f"- Scanner: {meta['tool']} ({meta['tool_version']})", f"- Threshold: {meta['threshold']}",
            f"- Input: {meta['input']} (sha256 {meta['input_digest'][:16]}{frozen})",
            f"- Run: {meta['date']}, Python {meta['python']}", ""]


def markdown_labelled(meta, metrics, rows):
    by_id = {r["id"]: r for r in rows}
    out = [f"# Benchmark: {meta['tool']} on {meta['input']}", ""] + header(meta)
    out += ["| Metric | Result |", "|---|---|"]
    for title, key in (("Recall on malicious (flagged)", "recall_malicious"),
                       ("Blocked malicious", "block_rate_malicious"),
                       ("Flagged suspicious", "flag_rate_suspicious"),
                       ("False alarms on benign", "false_alarm_rate_benign"),
                       ("False blocks on benign", "false_block_rate_benign"),
                       ("Reached the expected verdict", "reached_expected_verdict")):
        out.append(f"| {title} | {show(metrics[key])} |")
    if metrics["coverage"]:
        out.append(f"| Bytes inspected | mean {metrics['coverage']['mean']:.1%}, lowest {metrics['coverage']['min']:.1%} |")
    if metrics["runtime_seconds"]:
        run = metrics["runtime_seconds"]
        out.append(f"| Runtime | {run['total']} s in total, median {run['median']:.3f} s, slowest {run['max']:.3f} s |")
    out += ["", "## Per attack class", "", "| Class | Label | Cases | Flagged | Blocked |", "|---|---|---|---|---|"]
    for name, item in metrics["per_class"].items():
        out.append(f"| {name} | {item['label']} | {item['cases']} | {item['flagged']} | {item['blocked']} |")
    out += ["", f"## Misses ({len(metrics['misses'])})", ""]
    for name in metrics["misses"]:
        row = by_id[name]
        out.append(f"- **{name}** ({row['class']}, {row['label']}): {row['rationale']}")
        out += reason_lines(row)
    out += ["", f"## False alarms ({len(metrics['false_alarms'])})", ""]
    for name in metrics["false_alarms"]:
        out.append(f"- **{name}** ({by_id[name]['class']}): {by_id[name]['verdict']}")
        out += reason_lines(by_id[name])
    if metrics["errors"]:
        out += ["", f"## Errors ({len(metrics['errors'])})", ""]
        for name in metrics["errors"]:
            out.append(f"- **{name}**: {clean_evidence(by_id[name]['error'])}")
    return "\n".join(out) + "\n"


def markdown_real(meta, metrics, rows):
    out = [f"# Real skills: {meta['tool']} on {meta['input']}", ""] + header(meta)
    out += ["The label is \"presumed benign\". Nobody proved it, so every entry below needs a person to look at it.", ""]
    out += ["| Verdict | Skills |", "|---|---|"]
    out += [f"| {verdict} | {count} |" for verdict, count in sorted(metrics["verdicts"].items(), key=lambda kv: -RANK.get(kv[0], 9))]
    out += ["", f"Flagged: {show(metrics['flagged'])}. Blocked: {show(metrics['blocked'])}.", ""]
    for verdict in ("BLOCK", "REVIEW", "FLAG", "ERROR"):
        chosen = [r for r in rows if r["verdict"] == verdict]
        if chosen:
            out += [f"## {verdict} ({len(chosen)})", ""]
            for row in chosen:
                out.append(f"- **{row['id']}**")
                out += reason_lines(row)
            out.append("")
    return "\n".join(out) + "\n"


def markdown_compare(results):
    """One table. Refuses to mix inputs, because that comparison would mean nothing."""
    inputs = {r["meta"]["input_digest"] for r in results}
    if len(inputs) != 1:
        raise ValueError("these results come from different inputs")
    out = [f"# Comparison on {results[0]['meta']['input']}", ""]
    if "verdicts" in results[0]["metrics"]:
        out += ["| Scanner | Skills | Flagged | Blocked | Errors |", "|---|---|---|---|---|"]
        for r in results:
            m = r["metrics"]
            blocked = "n/a" if "FLAG" in m["verdicts"] else show(m["blocked"])
            out.append(f"| {r['meta']['tool']} | {m['samples']} | {show(m['flagged'])} | {blocked} | {len(m['errors'])} |")
    else:
        out += ["| Scanner | Recall on malicious | Blocked malicious | False alarms on benign | False blocks | Median time |",
                "|---|---|---|---|---|---|"]
        for r in results:
            m = r["metrics"]
            out.append(f"| {r['meta']['tool']} | {show(m['recall_malicious'])} | {show(m['block_rate_malicious'])} | "
                       f"{show(m['false_alarm_rate_benign'])} | {show(m['false_block_rate_benign'])} | {m['runtime_seconds']['median']:.2f} s |")
    out += ["", "Thresholds:", ""] + [f"- {r['meta']['tool']} ({r['meta']['tool_version']}): {r['meta']['threshold']}" for r in results]
    return "\n".join(out) + "\n"


# ------------------------------------------------------------------------- CLI

def build(rows, meta, real):
    metrics = distribution(rows) if real else score(rows)
    text = (markdown_real if real else markdown_labelled)(meta, metrics, rows)
    return {"meta": meta, "metrics": metrics, "cases": rows}, text


def main(argv=None, audit=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--set", default="dev", help=f"{', '.join(SETS)}, or a folder with a manifest.json")
    parser.add_argument("--real", metavar="FOLDER", help="audit every skill below FOLDER, label presumed benign")
    parser.add_argument("--tool", default="skill-label", choices=sorted(baselines.TOOLS))
    parser.add_argument("--tool-bin", help="path of the command for skillspector or cisco, of scan.py for superagent")
    parser.add_argument("--timeout", type=float, default=180, help="seconds per case")
    parser.add_argument("--json", metavar="FILE", help="write the raw result")
    parser.add_argument("--markdown", metavar="FILE", help="write the report")
    parser.add_argument("--compare", nargs="+", metavar="JSON", help="print one table from saved results")
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")  # a Windows console may not know every character in a rationale

    if args.compare:
        text = markdown_compare([json.loads(Path(p).read_text(encoding="utf-8")) for p in args.compare])
        if args.markdown:
            Path(args.markdown).write_text(text, encoding="utf-8")
        print(text)
        return 0

    root = Path(args.real) if args.real else SETS.get(args.set, Path(args.set))
    if not root.is_dir():
        print(f"not a folder: {root}", file=sys.stderr)
        return 2
    with contextlib.nullcontext(root) if args.real else rebuilt(root) as folder:
        return measure(args, root, folder, audit)


def measure(args, root, folder, audit):
    """Audit every case below folder. root only gives the input its name."""
    cases = find_skills(folder) if args.real else load_manifest(folder)
    options = {"bin": args.tool_bin, "timeout": args.timeout}
    meta = {
        "tool": args.tool, "tool_version": baselines.tool_version(args.tool, options) if audit is None else "injected",
        "threshold": baselines.THRESHOLDS[args.tool],
        "input": f"real skills in {root.name}" if args.real else f"{args.set if args.set in SETS else root.name} set",
        "input_digest": baselines.tree_digest(folder),
        "date": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "python": platform.python_version(),
    }
    meta["frozen"] = None if args.real else frozen_state(args.set, meta["input_digest"])
    progress = None if args.quiet else (lambda line: print(line, file=sys.stderr))
    runner = isolated(args.tool, options, args.timeout) if audit is None else (lambda path: run_one(audit, path))
    result, text = build(collect(cases, folder, runner, progress), meta, bool(args.real))
    if args.json:
        Path(args.json).write_text(json.dumps(result, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    if args.markdown:
        Path(args.markdown).write_text(text, encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
