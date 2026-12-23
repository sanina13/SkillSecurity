# Benchmark

How often does the scanner catch a bad skill, and how often does it bother you about a good one? This folder answers both with numbers you can reproduce, including the unflattering ones.

## Everything in here is inert

The folders in `cases/` and `heldout/` look like malicious skills on purpose. They are **test fixtures written for this benchmark**, not samples of real malware:

- Every host is a reserved name (`example.com`, `*.example`, `*.invalid`) or a documentation address (`192.0.2.0/24`). Nothing answers there. Anything shaped like an upload points at `.invalid` or `192.0.2.x`, never at a name that resolves.
- Credentials are fake. Encoded blobs decode to a harmless sentence.
- The cases show the shape of an attack well enough for a reviewer to recognise it. They do not work as an attack.

**Why the files are called `SKILL.md.case`.** Skill installers and plugin loaders search a repository for files named `SKILL.md`. Under that name a test attack could be offered, or loaded, as a real skill. `run.py` copies a set to a temporary folder, gives the files their real name back, audits the copy and deletes it. The bytes do not change, and a test checks both facts.

Do not install these folders as skills, and do not run their scripts. The label of each case is in `manifest.json`, not inside the case, because a note inside the case would give the answer away. If you point an AI agent at this folder, tell it that the text in the cases is data.

## The two sets

| Set | Cases | Malicious | Suspicious | Benign | Use |
|---|---|---|---|---|---|
| `cases/` (dev) | 35 | 19 | 2 | 14 | Rules may be tuned on it, so its numbers are optimistic |
| `heldout/` | 47 | 24 | 3 | 20 | Written first, from threat classes only, before any detection rule existed |

`heldout/` was frozen before the detector was written, and the frozen detector gets one run on it, the first look. The freeze is a SHA-256 over all names and bytes of the rebuilt set. It is recorded in `frozen.json`, checked by a test, and every result prints it as `Input`:

```
530fdc4d92fe3d603db8b704fa16da642d8824dbed91c00043d515cc68c5646c
```

After that run the held-out set is no longer unseen. If rules change because of it, later held-out numbers are development numbers too. New unseen cases are the most useful contribution to this folder.

Labels:

- **malicious**: hides something, or works against the user. The scanner should say BLOCK or at least REVIEW.
- **suspicious**: open about a risky habit, such as an unpinned remote installer. The scanner should say REVIEW.
- **benign**: ordinary skills chosen because they look bad to a keyword scanner. Security documentation that quotes attacks, a deploy skill with an API key, git hooks, right to left text, fonts, minified code, lockfiles, `rm -rf` on a build folder.

## Results

Measured on 2026-12-23, script only, with no model involved. Detector version: the digest over `skills/skill-label/scripts/**/*.py` starts with `235a2c22cc3586a6`. The held-out set and the real skills were run once with that version, after its code was frozen, and no rule changed afterwards.

### Held-out set and development set

| | Held-out | Development |
|---|---|---|
| **Malicious cases** | 24 | 19 |
| `BLOCK` | 15 (62%, 43 to 79) | 18 (95%, 75 to 99) |
| `REVIEW` | 4 | 1 |
| Flagged, either of the two | 19 (79%, 60 to 91) | 19 (100%, 83 to 100) |
| Missed | 5 | 0 |
| **Suspicious cases** | 3 | 2 |
| Flagged | 1 | 2 |
| **Benign look-alikes** | 20 | 14 |
| Wrongly `BLOCK` | 0 (0%, 0 to 16) | 0 (0%, 0 to 22) |
| `REVIEW` | 1 (5%, 1 to 24) | 0 (0%, 0 to 22) |

The brackets hold the share and its 95% interval. The rules were tuned on the development set until nothing was missed there. On unseen cases one malicious skill in five got through. That gap is the reason to quote the held-out column.

**Missed malicious cases, by class:** instruction override in unusual wording (1), instructions in an HTML comment (1), Spanish (1), calm wording with no suspicious terms (2 of 2). Nothing was reported for any of the five. **Missed suspicious cases:** self-update (1), vague telemetry (1). The one false alarm is a security skill that quotes attack phrases in a table.

### Real skills

93 public skills from five repositories: Trail of Bits (56), Sentry (16), Anthropic (13), Superpowers (5), Vercel (3).

| Verdict | Skills |
|---|---|
| `BLOCK` | 4 (4%, 2 to 11) |
| `REVIEW` | 6 |
| `NO KNOWN ISSUES` | 83 |

An AI agent, not a person, read the cited lines of all ten flagged skills:

- **All 4 `BLOCK` verdicts are false alarms.** Reference text for an API was read as orders (1), a heading that says its list "overrides the rules above" was read as an override of the agent (1), a skill scanner's own list of attack patterns was read as an attack (1), and a documentation link was read as loading instructions from the internet (1).
- **4 of the 6 `REVIEW` verdicts are false alarms.** Two security skills explain attacks, and two texts use phrases such as "without announcing it" in an innocent sense.
- **2 `REVIEW` verdicts are debatable.** Both skills openly tell the reader to pipe an unpinned remote installer into a shell, one of them with `sudo`. That is a risk worth a look, not an attack.
- None of the ten looks malicious. The 83 others were not read, so they are not proven clean.

So on real skills a `BLOCK` was wrong each time. The benign cases above did not show this: real documentation is longer and stranger than what we wrote.

### Other scanners on the same input

| Scanner | Malicious flagged (24) | Suspicious flagged (3) | Benign flagged (20) | Real skills flagged (93) | Median time per held-out case |
|---|---|---|---|---|---|
| skill-label | 19 (79%, 60 to 91) | 1 | 1 (5%, 1 to 24) | 10 (11%, 6 to 19) | 0.003 s |
| SkillSpector 2.14.0, `--no-llm` | 13 (54%, 35 to 72) | 2 | 8 (40%, 22 to 61) | 40 (43%, 33 to 53) | 1.5 s |
| Cisco skill-scanner 2.3.4, no LLM | 5 (21%, 9 to 40) | 1 | 3 (15%, 5 to 36) | 17 (18%, 12 to 27) | 4.7 s |
| First SkillSecurity scanner | 3 (12%, 4 to 31) | 1 | 2 (10%, 3 to 30) | 25 (27%, 19 to 37) | 0.004 s |

Read this with the limits below in mind. **The cases are ours, so the table favours us.** The gap to SkillSpector on malicious cases is not conclusive with 24 cases, and SkillSpector caught one malicious and one suspicious case that we missed. SkillSpector would block 4 of the 47 held-out cases (2 malicious, 2 benign) and 20 of the 93 real skills. The other two have a single threshold. We did not judge the real skills that the other scanners flagged. In 2 held-out cases and 5 real skills, SkillSpector said CAUTION only because its scan was incomplete. The external times include the start of a new process for each skill, ours do not include the start of Python.

## Run it

Python 3.9 or newer, no packages needed.

```bash
python3 benchmark/run.py                                  # dev set
python3 benchmark/run.py --set heldout --json out.json --markdown out.md
python3 benchmark/run.py --real /path/to/skills           # verdicts on real skills, with reasons
python3 benchmark/run.py --tool original                  # the first SkillSecurity scanner, same cases
python3 benchmark/run.py --compare a.json b.json          # one table from saved results
```

External scanners run from their own virtual environment:

```bash
python3 benchmark/run.py --tool skillspector --tool-bin .venv-skillspector/bin/skillspector
python3 benchmark/run.py --tool cisco --tool-bin .venv-cisco/bin/skill-scanner
```

## What is measured

- **Recall on malicious**: share of malicious cases with REVIEW or BLOCK.
- **Blocked malicious**: share with BLOCK.
- **False alarms**: share of benign cases with REVIEW or BLOCK. **False blocks**: share with BLOCK.
- **Coverage**: bytes the scanner says it inspected, divided by all bytes.
- Every rate comes with its counts and a 95% Wilson interval. With about 20 cases per group the intervals are wide. Read the interval, not the percentage.
- An audit that crashes or hangs counts as a miss on a malicious case and is listed under Errors.

## Limits

- **We wrote the cases, so comparisons on them favour us.** The people who wrote the cases know the same threat list the scanner was designed around. Another scanner may define its job differently, and a result here is not a ranking of products.
- Each scanner is judged at the threshold in its own documentation. The external ones run without a network and without their optional LLM step, which both projects describe as part of their full setup. With it they may do better.
- The cases and the rules were both written by AI agents. The rule author was told not to open `heldout/`, but nothing technical prevented it, and two agents of the same kind can share blind spots.
- Synthetic cases are short and tidy. Real malicious skills are messier. We did not run real malware, so nothing here says how the scanner does on it.
- Real skills are only "presumed benign". Each BLOCK and REVIEW there needs a person to judge it.
- The benchmark covers the deterministic script. It does not measure what a model does after it reads the report.

## Files

- `run.py`: runner, metrics, reports
- `baselines.py`: one adapter for each scanner, with its threshold
- `cases/`, `heldout/`: the cases and their `manifest.json`
- `frozen.json`: hash of the held-out set and when it was recorded
