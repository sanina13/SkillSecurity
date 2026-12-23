# Security policy

## Report privately

Use [private vulnerability reporting](https://github.com/sanina13/SkillSecurity/security/advisories/new) for problems in skill-label itself. This is a one-person project: I will answer as soon as I can, and I will not promise a deadline I might miss.

Please include the smallest inert example that shows the problem, the version or commit, and your system. You will be credited in the changelog unless you prefer not to be.

## What counts as a vulnerability

The audited skill is hostile by assumption. These are vulnerabilities:

- Content in the audited skill **lowers its own verdict**, or removes a finding from the report.
- The auditor **executes or imports** anything from the audited skill.
- The auditor **reads outside** the skill folder, for example by following a link.
- Evidence reaches the terminal, the report or the model **without being neutralised**: control sequences, invisible characters, or text that can pass as an instruction.
- A changed skill still **matches its approved hash**.
- A small skill makes the auditor **hang or run out of memory**.
- The GitHub Action or the pre-commit hook runs shell code taken from the audited repository.

## What is not

- **An attack the rules do not recognise.** That is a detection gap, and expected. Open a "Missed attack" issue with an inert example. If publishing the example would put people at risk, report it privately instead.
- **A malicious skill you found somewhere.** Report it to the site that hosts it. This project cannot take it down.

## Supported versions

Fixes go to the latest release only.

## What the auditor does on your machine

It reads the files of the skill you point it at, and the skill folders of known agents when you use `--installed`. It writes only the report you ask for with `--output` and, when you run `approve`, the lockfile: `skills.lock.json` in the current folder, or `~/.skill-label/skills.lock.json` for skills in your home folder. It opens no network connection. To check this yourself, read `skills/skill-label/scripts/`: it is plain Python with no dependencies.

The web app in `backend/` is a separate program. With `deep` turned on, it sends the uploaded text to the Anthropic API.
