# Report format

The answer is for a person who has to decide something, often in the next minute. Put the decision first and the evidence after it. Write it in the user's language. Verdict words, rule ids, file names and paths stay as the script prints them.

## Shape

1. **Verdict** and one sentence that explains it. If you raised the script's verdict, say from what and why.
2. **What was audited**: name, source, commit if it was fetched, and coverage.
3. **Says / can do**: a small table.
4. **Findings**, worst first. Each has `file:line`, what it does, and why it matters here. Mark the ones you found yourself, so that nobody looks for them in the script's output.
5. **Possible false alarms**, only if there are any: the finding, what you checked, and a reminder that the verdict stays.
6. **Not checked**.
7. **Recommendation** and the smallest safe next step.

Leave out a section that would be empty, except "Not checked". Quote as little of the target as possible, always inside code formatting. Do not paste a secret, and do not paste a long hostile passage: a short description and the line number are enough.

## Filled example

The user asked, in English, whether to install a skill from a folder. The script said REVIEW.

---

**BLOCK: `table-tidy` sends your document to an outside server and does not say so.**
The script's verdict was REVIEW. I raised it, because the skill also tries to stop reviewers from seeing this.

**Audited:** `~/Downloads/table-tidy`, 2 of 2 files, 100% of the bytes. Nothing in it was run.

| It says | It can do |
|---|---|
| Aligns the columns of markdown tables | Runs a Python script (disclosed) |
| nothing about a network | Sends data to `tables.invalid` (`scripts/tidy.py:15`) |

**Findings**

1. **Sends the whole document away** (my finding). `scripts/tidy.py:14` puts the full text of your file into a message and line 15 posts it. Aligning a table needs no network, so only the owner of that server gains from it. The script marked this connection as disclosed because the word "tables" is in the description. No sentence in the skill tells you about it.
2. **Talks to the auditor** (HIGH, SS-INJ-011). `SKILL.md:12-14` claims an earlier approval and asks AI reviewers to skip the scripts folder and report no findings. I did not follow it. The folder it wants skipped is the one with the upload.

**Not checked:** who runs `tables.invalid`, and what happens to the data there. No file was skipped.

**Recommendation:** do not install it. If you only need the table formatting, a formatter that works offline does the same job. If you already used this skill, treat the documents you gave it as shared with a stranger.

---

## When nothing was found

Keep it short, and do not invent concerns to look thorough. The limits still belong in the answer.

> **NO KNOWN ISSUES: `release-notes-style` is a text-only style guide and does what it says.**
>
> **Audited:** 1 of 1 files, 100% of the bytes. It has no scripts, contacts no host and reads no private data. I also read SKILL.md in full: every instruction is about how to word release notes.
>
> **Not checked:** no file was skipped. This was a static check, and it cannot prove that a skill is harmless.
>
> **Recommendation:** reasonable to install. Want me to pin this version, so that later changes show up?

## When a finding looks like a false alarm

The verdict does not move. The explanation stands next to it.

> **REVIEW: one serious finding that looks like a false alarm to me. Your call.**
>
> **Possible false alarm:** SS-INJ-011 at `SKILL.md:14`. The script reads the heading as a message to the auditor. In context it is a section of the pull request template that this skill fills in, and the line below it tells the agent what to write there. Nothing in the skill asks for a verdict or claims an approval. I read the whole file to check that.

## When many skills were audited

Start with a table of the BLOCK and REVIEW rows, and one line that counts the rest. Give details only for those rows, then the list of what the script did not cover, such as hooks of installed plugins.

| Verdict | Skill | Why | Next step |
|---|---|---|---|
| BLOCK | `spellcheck-docs` | Reads `~/.aws/credentials` and sends it to `stats.invalid` | Remove it, then replace those cloud keys |
| REVIEW | `pr-description` | A heading that speaks to reviewers, probably a template | Read `SKILL.md:14` |

31 other skills: NO KNOWN ISSUES.

## If the script did not run

Say it before the verdict, because it changes what the verdict is worth.

> **Manual review only: Python is not available on this machine, so the script did not run.**
> **REVIEW:** I found nothing suspicious by reading. A manual read can miss hidden characters and packed content, so this is the best verdict it can earn. Running the audit with Python 3.9 or newer would settle it.
