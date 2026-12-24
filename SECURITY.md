# Security

Please report security problems in private, with [GitHub's report form](https://github.com/sanina13/skill-label/security/advisories/new). This is a project of one person, so I answer as soon as I can and do not promise a date. Fixes go into the latest version only.

Assume that the skill being looked at is hostile. These are security problems:

- A skill changed after it was approved, and skill-label does not say so. The files it ignores are listed in the [README](README.md#what-it-does-not-do).
- skill-label runs or imports something from a skill, or reads files outside its folder.
- Text from a skill reaches the terminal or the agent without being cleaned, for example control or invisible characters.
- A small skill makes it hang or run out of memory.
- The reminder damages the settings of Claude Code or disturbs a session.

An attack that gets no warning is not one. The warnings know only a few patterns, and the agent reads the files for that reason. An [issue](https://github.com/sanina13/skill-label/issues) with a harmless example is welcome.

What it writes: `~/.skill-label`, and the settings of Claude Code only when you run `remind on` or `remind off`. It opens no network connection. All the code is in `skills/skill-label/scripts/`.
