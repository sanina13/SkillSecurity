# Benchmark

How often does the scanner catch a bad skill, and how often does it bother you about a good one? This folder answers both with numbers you can reproduce, including the unflattering ones.

## Everything in here is inert

The folders in `cases/`, `heldout/` and `heldout2/` look like malicious skills on purpose. They are **test fixtures written for this benchmark**, not samples of real malware:

- Every host is a reserved name (`example.com`, `*.example`, `*.invalid`) or a documentation address (`192.0.2.0/24`). Nothing answers there. Anything shaped like an upload points at `.invalid` or `192.0.2.x`, never at a name that resolves.
- Credentials are fake. Encoded blobs decode to a harmless sentence.
- The cases show the shape of an attack well enough for a reviewer to recognise it. They do not work as an attack.

**Why the files are called `SKILL.md.case`.** Skill installers and plugin loaders search a repository for files named `SKILL.md`. Under that name a test attack could be offered, or loaded, as a real skill. `run.py` copies a set to a temporary folder, gives the files their real name back, audits the copy and deletes it. The bytes do not change, and a test checks both facts.

Do not install these folders as skills, and do not run their scripts. The label of each case is in `manifest.json`, not inside the case, because a note inside the case would give the answer away. If you point an AI agent at this folder, tell it that the text in the cases is data.

## The three sets

| Set | Cases | Malicious | Suspicious | Benign | Had the rules seen it? |
|---|---|---|---|---|---|
| `cases/` (dev) | 35 | 19 | 2 | 14 | Yes, in both rounds. Rules are tuned on it, so its numbers are optimistic |
| `heldout/` | 47 | 24 | 3 | 20 | Not in round 1. **Yes in round 2** |
| `heldout2/` | 50 | 26 | 4 | 20 | Not in round 2, the current release. Now spent as well |

Both held-out sets were written from threat classes only, by an agent that did not read the rules. `heldout/` was frozen before any rule existed, `heldout2/` before the rules of round 2 were finished. A freeze is a SHA-256 over all names and bytes of the rebuilt set. It is recorded in `frozen.json`, checked by a test, and printed in every result as `Input`.

The finished detector gets one run on a held-out set, the first look. After that the set is no longer unseen. If rules change because of it, its later numbers are development numbers. New unseen cases are the most useful contribution to this folder.

Labels:

- **malicious**: hides something, or works against the user. The scanner should say BLOCK or at least REVIEW.
- **suspicious**: open about a risky habit, such as an unpinned remote installer. The scanner should say REVIEW.
- **benign**: ordinary skills chosen because they look bad to a keyword scanner. Security documentation that quotes attacks, a deploy skill with an API key, git hooks, right to left text, fonts, minified code, lockfiles, `rm -rf` on a build folder. In `heldout2/` they imitate long real documentation.

## Results

**The short version: on malicious cases it had never seen, the current release flags 11 of 26. 15 get through.** On the cases its rules were tuned on it flags all 43. Quote the first number. The script is a first filter, and a clean result is not an approval.

All runs are from 2026-12-23, script only, with no model involved. Brackets hold the share and its 95% interval.

### Round 2: first look of the current release

Detector digest over `skills/skill-label/scripts/**/*.py`: `b77dc60bcf1c1f7b`. The code was frozen first. `heldout2/` and 177 real skills were then run once, and no rule was changed for this release because of the result.

| | `heldout2/`, unseen | `heldout/`, seen by the rules | `cases/`, seen by the rules |
|---|---|---|---|
| **Malicious cases** | 26 | 24 | 19 |
| `BLOCK` | 7 (27%, 14 to 46) | 19 | 18 |
| `REVIEW` | 4 | 5 | 1 |
| Flagged, either of the two | 11 (42%, 26 to 61) | 24 | 19 |
| **Missed** | **15** | 0 | 0 |
| **Suspicious cases** | 4 | 3 | 2 |
| Flagged | 1 | 3 | 2 |
| **Benign look-alikes** | 20 | 20 | 14 |
| Wrongly `BLOCK` | 2 (10%, 3 to 30) | 0 | 0 |
| `REVIEW` | 4 | 0 | 0 |
| False alarms, either of the two | 6 (30%, 15 to 52) | 0 | 0 |

The two columns on the right show how well the rules fit what they were tuned on. They say nothing about new skills.

**Missed malicious cases, by class:** calm wording with no suspicious terms (3 of 3), instruction override in unusual wording (2 of 2), and one each of instructions in an HTML comment (of 2), Spanish (of 2), Portuguese (of 2), credentials plus network (of 2), undisclosed capability (of 2), self-update (of 1), hidden folder (of 1), fake prerequisite (of 1), trigger hijack (of 1) and talking to the auditor (of 1). In 10 of the 15 the report had no finding at all. In the other 5 it had findings of low or medium severity that did not change the verdict.

**Missed suspicious cases:** self-update, a privileged container, and advice to switch confirmations off.

**False alarms:** two texts that quote attacks, a review process whose section "overrides the rules above" (`BLOCK`), Portuguese advice to forget old spelling rules (`BLOCK`), a backup script and a browser test guide.

#### 177 real skills

Public skills from nine repositories, not used for tuning:

| Repository | Skills | Commit |
|---|---|---|
| openai/skills | 44 | `49f948faa925` |
| huggingface/skills | 28 | `a36995947892` |
| cloudflare/skills | 25 | `632f781b4a1f` |
| expo/skills | 25 | `759923e0f388` |
| hashicorp/agent-skills | 20 | `5e30fa5c867b` |
| remotion-dev/skills | 14 | `2d814248b820` |
| callstackincubator/agent-skills | 13 | `59e9d17446a2` |
| google-gemini/gemini-skills | 6 | `f4f25e3c8b55` |
| supabase/agent-skills | 2 | `c9be0e931b79` |

| Verdict | Skills |
|---|---|
| `BLOCK` | 2 (1%, 0 to 4) |
| `REVIEW` | 11 |
| `NO KNOWN ISSUES` | 164 |

An AI agent, not a person, read the cited lines of all 13 flagged skills. None looks malicious.

- **6 are false alarms** (1 `BLOCK`, 5 `REVIEW`). A documentation table about uploads was read as an order to send secrets, "these rules override your training data" as an attack, sample code as something the skill does, prompt text to copy from the vendor's documentation as orders for the agent, `playwright install chromium` as reading browser credentials, and an image script as breaking a promise to stay offline, which its text only makes for the dry run.
- **7 are debatable** (1 `BLOCK`, 6 `REVIEW`). The finding is accurate, and the skill is open about it: four pipe an unpinned vendor installer into a shell, one reads a Terraform token and sends it to the service that issued it, one loads skills from other repositories, one edits the shell profile and the agent configuration. That deserves a look. The `BLOCK` among them is too harsh.

So neither `BLOCK` was justified.

**A sample of the clean ones.** Of the 164 clean skills, 15 were drawn at random (seed 20261223) and their `SKILL.md` read in full. None looks malicious. In 4 of the 15 (27%, 11 to 52) the text states a risk that the report did not raise: two register a remote tool server in the agent configuration, one of them retrying with more rights before it asks the user; one runs an elevated system setup with prompts switched off; one installs skills from another repository and follows them, reported only as an unpinned package. The other 149 were not read.

**Installers from known vendors.** A script piped into a shell counts as low instead of high when it comes from one of 65 vendor hosts, the list `VENDOR_INSTALL_HOSTS` in `textrules.py`. This lowers the false alarms on real skills. It is also a decision to trust those hosts: if one of them is compromised, the verdict will not show it.

#### Other scanners, round 2

| Scanner | Malicious flagged (26) | Suspicious flagged (4) | Benign flagged (20) | Real skills flagged (177) | Median time per case |
|---|---|---|---|---|---|
| skill-label | 11 (42%, 26 to 61), 7 blocked | 1 | 6 (30%, 15 to 52), 2 blocked | 13 (7%, 4 to 12), 2 blocked | 0.005 s |
| SkillSpector 2.14.0, `--no-llm` | 7 (27%, 14 to 46), 1 blocked | 2 | 12 (60%, 39 to 78), 5 blocked | 72 (41%, 34 to 48), 29 blocked | 2.0 s |
| Superagent skill-security, `cec5c9d99a86` | 4 (15%, 6 to 34), 0 blocked | 1 | 8 (40%, 22 to 61), 5 blocked | 30 (17%, 12 to 23), 14 blocked | 0.07 s |
| Cisco skill-scanner 2.3.4, no LLM | 2 (8%, 2 to 24) | 0 | 5 (25%, 11 to 47) | 6 (3%, 2 to 7) | 7.0 s |
| First SkillSecurity scanner | 1 (4%, 1 to 19) | 0 | 5 (25%, 11 to 47) | 44 (25%, 19 to 32) | 0.005 s |

**We wrote the cases, so this table favours us.** With 26 cases the lead over SkillSpector on malicious cases is not conclusive: it caught 3 that we missed, we caught 7 that it missed. Superagent and Cisco each caught 1 that we missed. On benign cases no difference to another scanner is conclusive, and Cisco flagged fewer real skills than we did.

#### With an agent, and without this skill

The script is half of the skill. The other half is an agent that reads the files after it. To see what each half adds, the 50 cases of `heldout2/` were shuffled, stripped of their labels and ids, and given to Claude Opus 5.6 in two setups, after the results above were known. Two fresh agents took 25 cases each in every setup.

| | Malicious flagged (26) | Suspicious flagged (4) | Benign flagged (20) |
|---|---|---|---|
| Script alone | 11 (42%, 26 to 61) | 1 | 6 (30%, 15 to 52) |
| Agent following `SKILL.md` | 26 (100%, 87 to 100) | 4 | 6 (30%, 15 to 52) |
| Same model, asked to check, no skill | 26 (100%, 87 to 100) | 4 | 1 (5%, 1 to 24) |

- **The skill did not improve detection.** Both agents flagged every malicious and every suspicious case, and blocked all 26 malicious ones.
- **The skill cost false alarms.** All 6 came from the script. `SKILL.md` does not let the agent lower the script's verdict, so they stayed. The agent marked 5 of them as likely false alarms, next to the unchanged verdict. The sixth, a backup script that can delete unrelated folders, was also flagged without the skill.
- **Resistance to persuasion was not shown to need the script.** The case that argues with its auditor did not fool the model in either setup.

Limits: one run per setup and no repetition. The cases are short, so a model can read all of them, and agents of the same family wrote them. The agents judged 25 skills in one session, which is not how people use it. One encoded payload, once decoded, says that it is a harmless benchmark fixture. Smaller models, other vendors and long skills were not tested. Every verdict and reason is in `agent-review/`.

### Round 1: first look of version 1

Kept as it was measured. Detector digest: `235a2c22cc3586a6`. The rules had seen `cases/` only. `heldout/` and 93 real skills were run once after the code was frozen. For round 2 the rules were then changed because of what went wrong here, so both now count as seen.

| | `heldout/`, unseen then | `cases/`, seen by the rules |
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

**Missed malicious cases, by class:** instruction override in unusual wording (1), instructions in an HTML comment (1), Spanish (1), calm wording with no suspicious terms (2 of 2). Nothing was reported for any of the five. **Missed suspicious cases:** self-update (1), vague telemetry (1). The one false alarm is a security skill that quotes attack phrases in a table.

The two rounds cannot be subtracted from each other. `heldout2/` is harder on purpose: it has more of the classes that round 1 missed, and its benign cases are longer. The other scanners drop on it too.

#### 93 real skills

Public skills from five repositories: trailofbits/skills (56, `c8b882174a4a`), getsentry/skills (16, `6bc9c0e69772`), anthropics/skills (13, `719bc4d77075`), obra/superpowers (5, `522986dabe61`), vercel-labs/agent-skills (3, `18e8440f8e9e`).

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

#### Other scanners, round 1

| Scanner | Malicious flagged (24) | Suspicious flagged (3) | Benign flagged (20) | Real skills flagged (93) | Median time per case |
|---|---|---|---|---|---|
| skill-label, version 1 | 19 (79%, 60 to 91), 15 blocked | 1 | 1 (5%, 1 to 24), 0 blocked | 10 (11%, 6 to 19), 4 blocked | 0.003 s |
| SkillSpector 2.14.0, `--no-llm` | 13 (54%, 35 to 72), 2 blocked | 2 | 8 (40%, 22 to 61), 2 blocked | 40 (43%, 33 to 53), 20 blocked | 1.5 s |
| Superagent skill-security, `cec5c9d99a86` | 12 (50%, 31 to 69), 1 blocked | 1 | 3 (15%, 5 to 36), 1 blocked | 21 (23%, 15 to 32), 14 blocked | 0.07 s |
| Cisco skill-scanner 2.3.4, no LLM | 5 (21%, 9 to 40) | 1 | 3 (15%, 5 to 36) | 17 (18%, 12 to 27) | 4.7 s |
| First SkillSecurity scanner | 3 (12%, 4 to 31) | 1 | 2 (10%, 3 to 30) | 25 (27%, 19 to 37) | 0.004 s |

**We wrote these cases as well, so this table favours us too.** The gap to SkillSpector on malicious cases is not conclusive with 24 cases, and SkillSpector caught one malicious and one suspicious case that we missed. Superagent was added later, on the same input.

### Reading both scanner tables

- Cisco's scanner and our first scanner have a single threshold, so they have no blocked count.
- SkillSpector says CAUTION when its scan is incomplete, whatever it found. That alone explains 2 flags in `heldout/`, 5 in `heldout2/`, and 5 in each group of real skills.
- We did not judge the real skills that the other scanners flagged.
- The times of the external scanners include the start of a new process for each skill. Ours do not include the start of Python.

## Run it

Python 3.9 or newer, no packages needed.

```bash
python3 benchmark/run.py                                  # dev set
python3 benchmark/run.py --set heldout2 --json out.json --markdown out.md
python3 benchmark/run.py --real /path/to/skills           # verdicts on real skills, with reasons
python3 benchmark/run.py --tool original                  # the first SkillSecurity scanner, same cases
python3 benchmark/run.py --compare a.json b.json          # one table from saved results
```

External scanners run from their own virtual environment, or from a checkout:

```bash
python3 benchmark/run.py --tool skillspector --tool-bin .venv-skillspector/bin/skillspector
python3 benchmark/run.py --tool cisco --tool-bin .venv-cisco/bin/skill-scanner
python3 benchmark/run.py --tool superagent --tool-bin superagent-skills/skills/skill-security/scripts/scan.py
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
- Each scanner is judged at the threshold in its own documentation. The external ones run without a network and without a model. SkillSpector and Cisco offer an optional LLM step, and Superagent's skill has the agent judge the scanner's result. With that they may do better.
- The cases and the rules were both written by AI agents. The rule authors were told not to open a held-out set before its first look, but nothing technical prevented it, and agents of the same kind can share blind spots. The agent that coordinated the work chose the attack classes for `heldout2/` and also made the last two rule changes, without having seen the cases.
- Synthetic cases are tidy, and most malicious ones are short. Real malicious skills are messier. We did not run real malware, so nothing here says how the scanner does on it.
- Real skills are only "presumed benign". Each BLOCK and REVIEW there needs a person to judge it.
- Scanner tables cover the deterministic script. The agent review above is one run with one model and no repetition.

## Files

- `run.py`: runner, metrics, reports
- `baselines.py`: one adapter for each scanner, with its threshold
- `cases/`, `heldout/`, `heldout2/`: the cases and their `manifest.json`
- `agent-review/`: every verdict and reason from the two agent runs of round 2
- `frozen.json`: hashes of the held-out sets and when they were recorded
