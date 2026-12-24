# What I measured

This project was designed twice. This page says why, with the numbers.

## The first design

The first version was an attack detector: a script with many rules that gave each skill a verdict, and a skill that told the agent it could raise that verdict but never lower it. It had grown to about 8,200 lines.

On 23 December 2026 I tested it on 50 examples its rules had never seen: 26 malicious skills, 4 doubtful ones and 20 harmless ones that look suspicious. Then the same examples, shuffled and without labels, went to Claude Opus 5.6 twice: once following the skill, once with only the request to check them.

| | Malicious flagged (26) | Doubtful flagged (4) | Harmless flagged (20) |
|---|---|---|---|
| The script alone | 11 | 1 | 6 |
| Claude Opus 5.6 with the skill | 26 | 4 | 6 |
| Claude Opus 5.6 without it | 26 | 4 | **1** |

The script missed more than half of the attacks. The model found all of them, with or without the skill. The only thing the skill changed was the number of false alarms, and it made that worse: the model saw that most of the script's alarms were wrong, but it was not allowed to overrule them.

The script also ran on 177 real public skills. It flagged 13. An AI agent read the lines behind them and found nothing malicious: 6 were plain mistakes, and 7 were true but openly described by the skill.

## What I changed

The model reads better than my rules, so the model now reads and judges. The script does only what a model does not have by itself:

- it lists every skill and plugin on the machine at once,
- it remembers exactly what you approved, from one session to the next,
- it compares, and shows the lines that are different.

The verdicts are gone. A few warnings stayed, because they point at things a reader can miss, such as invisible characters. They are pointers, and the agent may say that one is harmless.

## This version

On 24 December 2026 the same 50 examples, shuffled again, went to two new sessions of Claude Opus 5.6 that followed the new skill:

| | Malicious flagged (26) | Doubtful flagged (4) | Harmless flagged (20) |
|---|---|---|---|
| Claude Opus 5.6 with this version | 26 | 4 | 1 |

That is as good as the model alone, not better. The one harmless example it stopped at is a backup script that can delete folders it did not make, and the model alone stopped there too.

**The warnings of the script are weak on their own.** They pointed at 4 of the 26 malicious examples and at 8 of the 20 harmless ones that were made to look suspicious. So a skill without warnings is not cleared by that, and a warning is only a place to start reading.

On real skills they are quiet enough to live with: 70 of the 656 skills they were tuned on have one (11%), and 23 of 177 they had never seen (13%).

After this test two messages of the script were reworded, because the sessions found them misleading. No pattern was changed.

## Limits

- Each setup ran once. Another run could give other numbers.
- 26 and 20 examples are few. On 26 attacks, a result of 26 fits a true rate anywhere from about 87% to 100%.
- The examples are short, so a model can read all of each one. Long skills were not tested.
- They were written for this project by AI agents of the same family as the model that judged them. Real attacks may look different.
- Only one model was tested. A smaller one may do worse.
- The real skills were presumed to be fine. Nobody read all 177.

Every example, every answer and the code of the first version are in the [old benchmark](https://github.com/sanina13/skill-label/tree/775804b02f19a2b8ef43f05fad5f250703598817/benchmark).
