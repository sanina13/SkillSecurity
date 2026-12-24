# Changelog

Versions follow [Semantic Versioning](https://semver.org/).

## [0.1.0] - Unreleased

First release.

- `list`: every skill and plugin on the machine, with what each one can do.
- `show`: the same for one skill, also for a folder that is not installed yet.
- `approve`: remembers exactly what you approved. A skill with warnings needs a reason.
- `changes`: the lines that were added and removed since then, and what the skill can do now that it could not before.
- `remind`: optional and off by default. One line at the start of a Claude Code session when an approved skill changed.
- `SKILL.md`, so that your agent uses all this, reads the files and answers in plain words.
