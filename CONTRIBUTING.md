# Contributing

The two most useful things you can send are a **false alarm** and a **missed attack**. There is an issue form for each. You do not need to write code.

## Set up

Python 3.9 or newer. The skill has no dependencies. The tests need pytest.

```bash
git clone https://github.com/sanina13/SkillSecurity
cd SkillSecurity
python -m pip install pytest
python -m pytest tests/unit
```

## Where things live

| Path | What it is |
|---|---|
| `skills/skill-label/SKILL.md` and `references/` | What the agent reads |
| `skills/skill-label/scripts/` | The auditor: `audit.py` and the `skillsec` package |
| `benchmark/` | Attack cases, harmless look-alikes and the runner |
| `tests/unit/` | Unit tests |
| `evals/` | Checks of how an agent behaves with the skill |
| `.github/scripts/` | The pre-commit hook and the check of the benchmark limits |
| `backend/`, `frontend/` | The original web app, a separate program |

## Add or change a rule

1. Write an inert attack case in `benchmark/cases` that is missed today.
2. Write a harmless look-alike next to it: a skill that uses the same words or calls for a good reason.
3. Change the rule until the first is caught and the second is not.
4. Run the unit tests and the benchmark, and put both results in the pull request:

   ```bash
   python -m pytest tests/unit
   python benchmark/run.py --json result.json
   python .github/scripts/check_benchmark.py result.json
   ```

Rule ids are stable. Do not reuse or renumber them, because people put them in issues and filters.

| Family | Meaning |
|---|---|
| `SS-INJ` | Instruction override, hidden instructions, impersonation |
| `SS-HID` | Invisible or disguised text |
| `SS-EXF` | Data leaving the machine |
| `SS-EXE` | Dangerous execution |
| `SS-SEC` | Credential access |
| `SS-PER` | Persistence |
| `SS-SUP` | Supply chain |
| `SS-GAP` | Declared against actual capabilities |
| `SS-DRF` | Change after approval |

## Rules that do not bend

- **Never execute or import the audited skill.** Not in the auditor, not in a test.
- **Standard library only, offline.** A tool that checks supply chains should not bring one.
- **Never print "safe".** The best verdict is `NO KNOWN ISSUES`.
- **Lower a finding, do not hide it.** Documentation that quotes an attack gets a low severity, not silence.
- **Neutralise evidence before printing it.** It may be written to manipulate whoever reads it.
- **Fixtures are inert.** Hosts: `example.com`, `*.example`, `*.invalid`, `192.0.2.0/24`. Tokens: clearly fake. Nothing that would do harm if someone ran it. No instructions on how to evade scanners.
- **Do not claim what was not measured.** Numbers come from the benchmark, with the command that produced them.

## Code written with AI

Welcome, on the same terms as any other code: you understand it, you can explain it in review, and tests cover it.

## Security problems in this project

Please do not open a public issue. See [SECURITY.md](SECURITY.md).
