# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow [Semantic Versioning](https://semver.org/). While the version is below 1.0, rules and report fields can change between minor versions. Rule ids are never reused.

## [0.1.0] - Unreleased

First release of the agent skill. The web app that was here before is unchanged.

### Added

- `skills/skill-label`: an agent skill with an offline auditor in standard library Python 3.9+.
- Declared against actual capabilities, in every report.
- Blind spots: what could not be inspected is always listed.
- `approve` and `verify`: pin a skill by content hash and find out when it changes.
- `--installed`: audit every skill already on the machine.
- Reports as text, JSON, Markdown and SARIF.
- A verdict floor set by the script, which the model can raise and not lower.
- A benchmark with attack cases, harmless look-alikes and real skills, two rounds of blind results, and a comparison with an agent that does not use the skill.
- A GitHub Action, a pre-commit hook and a Claude Code plugin marketplace entry.

### Changed

- The README is now in English. The Portuguese version is in `README.pt.md`.
