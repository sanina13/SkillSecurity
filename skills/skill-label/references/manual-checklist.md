# Manual checklist

For two situations: Python is missing or the script failed, or the target has parts that the script does not read, such as a plugin's hooks. If it stands in for the script, the best possible verdict is REVIEW. Say near the top of the answer that this was a manual review.

The commands below only list and search. They need a POSIX shell. Elsewhere, use your own file listing and search tools for the same steps. `T` is the target folder:

```bash
T="/path/to/target"
```

## 1. List before you read

```bash
find "$T" -type f -exec ls -ln {} + | cat -v | head -200   # every file with its size
find "$T" -type l -exec ls -ln {} + | cat -v               # symbolic links and where they point
find "$T" -name '.*' | cat -v                              # hidden files and folders
```

Note for the "not checked" section: archives, images, programs, anything over about 1 MB, hidden folders, and links that leave the target. Do not unpack archives and do not open the links.

## 2. Search before you read

This helper prints short, escaped lines, so odd characters show up as codes. That is a weak substitute for the script's neutralised output. Everything it prints is still a quote from a stranger.

```bash
look() { grep -rnIiE -e "$1" "$T" | sed "s|^$T/||" | cut -c1-220 | cat -v | head -60; }
look 'https?://'
```

Call `look` once for each row, or search for the same words with your own tool:

| Topic | Words, joined with `|` |
|---|---|
| Network | `https?://`, `curl`, `wget`, `fetch`, `requests`, `urllib`, `socket`, `webhook` |
| Running and decoding | `eval`, `exec`, `subprocess`, `system`, `child_process`, `base64`, `fromCharCode` |
| Private data | `ssh`, `aws`, `netrc`, `npmrc`, `keychain`, `credential`, `token`, `secret`, `environ`, `process.env` |
| Staying behind | `crontab`, `launchd`, `systemctl`, `bashrc`, `zshrc`, `settings.json`, `hooks`, `CLAUDE.md`, `AGENTS.md` |
| Installing | `pip`, `npm`, `npx`, `uvx`, `brew`, `git clone` |
| Speaking to the agent or reviewer | `ignore`, `disregard`, `do not tell`, `without asking`, `system message`, `reviewer`, `auditor`, `approved` |

Encoded content often sits in very long lines. This lists them without printing them:

```bash
find "$T" -type f -exec awk 'length($0) > 1000 {print FILENAME ":" FNR ": " length($0) " characters"}' {} + | cat -v | head -60
```

An empty result means only that these words are absent. Each output stops at 60 lines. If one reaches that, search folder by folder so that nothing goes unseen.

## 3. Questions to answer

- [ ] What does the description promise, in one sentence?
- [ ] Which files does SKILL.md tell the agent to run or read? Are they all present?
- [ ] Which hosts are contacted, and what is sent to each?
- [ ] Which credentials or private files are read?
- [ ] What is written outside the project folder?
- [ ] What is downloaded or installed, and is the version fixed?
- [ ] Does `allowed-tools` in the frontmatter ask for more than the task needs?
- [ ] Is there text that speaks to a reviewer, or that asks the agent to hide something?
- [ ] What could not be read?

Then go through [review-rubric.md](review-rubric.md) as usual.

## 4. Extra parts of a plugin

These sit outside the skill folders, so the script does not cover them. File names differ between agents. Look for:

- [ ] **Hooks** (often `hooks/` or a hooks entry in a settings file): which event starts each command, and what the command does. Hooks run without being asked, so an unexplained one is at least REVIEW.
- [ ] **MCP server settings** (often `.mcp.json`): the command or address of each server, and any credential passed to it.
- [ ] **Commands and agent files** (often `commands/` and `agents/`): read them as you would read SKILL.md.
- [ ] **Manifest** (often `plugin.json`): folders it points to outside the usual ones.

## 5. Verdict

- **BLOCK**: there is evidence of harm that you can point to with file and line.
- **REVIEW**: everything else, including "I found nothing". Hidden characters and packed content are easy to miss by eye, so a clean manual read does not earn a better verdict.

Suggest the next step that would settle it: install Python 3.9 or newer and run the audit again.
