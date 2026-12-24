# Contributing

The most useful thing you can send is a skill that skill-label got wrong: a change it did not show, or a warning that makes no sense. [Open an issue](https://github.com/sanina13/skill-label/issues) with the smallest example you can make. You do not need to write code. English and Portuguese are both fine.

To change the code:

```bash
git clone https://github.com/sanina13/skill-label
cd skill-label
python3 -m pip install pytest
python3 -m pytest
```

A few rules keep this project small:

- Python 3.9 and the standard library only. No network.
- Never run or import a skill that is being looked at, also not in a test.
- Everything that comes from a skill is cleaned before it is printed.
- A warning points at a line. It is not a verdict, and the word "safe" is never printed.
- Test examples do no harm if someone runs them, and use only reserved hosts such as `example.com` and `something.invalid`.
- If a feature needs clever code, it is probably not for this project.

Code written with AI is welcome if you understand it and can explain it.
