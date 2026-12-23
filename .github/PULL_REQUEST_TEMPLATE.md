## What changes, and why

## Checks

- [ ] `python -m pytest tests/unit` passes.
- [ ] A new or changed rule comes with one attack case and one harmless look-alike in `benchmark/cases`.
- [ ] Fixtures are inert: reserved hosts, fake tokens, nothing harmful if run.
- [ ] No new dependency, and nothing executes or imports the audited skill.
- [ ] Any number in the text comes from a benchmark run. Command used:
