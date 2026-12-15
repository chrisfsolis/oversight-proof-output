# Contributing

Thank you for helping. This page says how to report a problem, how to propose a change, and what a
change needs.

## Report a bug or ask for a change

Open an issue on this repository's Issues tab. Say what you ran (the command, or the browser and
the page), what you expected, and what you got. A small kit that shows the problem helps most.

## Report a vulnerability

Do not open an issue for a vulnerability. Report it privately, as [SECURITY.md](SECURITY.md)
describes.

## Propose a change

Open a pull request. This repository is published from a separate source, so a pull request is how
a change is proposed here: an accepted change is applied at that source and arrives in this
repository with the next export, and the pull request is closed with a note saying so.

## What a change needs

- Tests with every behaviour change, in `tests/`, written with Python's own `unittest`.
- The README's test commands pass:
  `python -m unittest discover -s tests -v` and
  `python -m unittest discover -s conformance/tests -v`.
- The CI's lint passes. Install ruff from the hash-pinned file and run it as the CI does:

  ```
  python -m pip install --require-hashes --only-binary :all: -r lint/requirements.txt
  ruff check verify.py tests conformance
  ruff format --check verify.py tests conformance
  ```

- `verify.py` stays standard-library only: it imports nothing outside Python's standard library,
  so a recipient needs nothing but the interpreter.
