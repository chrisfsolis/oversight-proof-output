# Changelog

What changed for someone using the verifier, newest first. Each entry is one export into this
repository, or a change made here directly.

## How releases are tagged

The maintainer tags releases. A release is identified by its tag and the commit the tag points
to; the entry below with the same date is its release notes. Until a tag exists, use a commit.

## Unreleased

- `CONTRIBUTING.md`: how to report a problem, how to propose a change, and what a change needs.
- `CHANGELOG.md`: this file.
- `SECURITY.md` is now part of every export rather than kept only here; its text is unchanged.
- The browser verifier explains the browser's folder prompt: allowing it uploads nothing, and the
  page reads the files only in that tab.
- The browser verifier's field for a root received separately is now labelled "Verification code
  (root hash)". `verify.py`'s output, its `--expect-root` option and the formats keep "root".
- The CI lints `verify.py`, `tests/` and `conformance/` with ruff, installed from
  `lint/requirements.txt` by hash, and CodeQL now analyses the JavaScript as well as the Python.
- `.nojekyll`, so that GitHub Pages can serve `verify.html` and the other files as they are.
- `docs/v1/snapshot_contract.md`: a paragraph saying that a packet's reading of a database
  gateway's evidence bundle adds no envelope key and is re-derived from the bundle's exact text.
  No field of the contract changed.

## 2026-12-13

- CodeQL's actions updated to v4.39.6 (Dependabot pull request #9).
- The tests that read `verify.html`'s scripts now recognise a closing script tag written in any
  case or with spaces before `>`. Tests only; the page is unchanged.

## 2026-12-13: the browser verifier, the GitHub Action and the conformance kit

- `verify.html`: the same checks and the same output as `verify.py`, in one page that sends
  nothing. Choose or drop a kit folder; it cannot detect links and does not read timestamp files.
- `action.yml`: a GitHub Action that runs `verify.py` over a kit and fails the job when it does
  not verify.
- `conformance/`: a kit that runs a producer of evidence packets and reports which of the format's
  promises its packets keep, with vectors that give any verifier the verdict it should reach.
- `verify.py` checks the manifest's header (format version, date and root) against its
  `header_sha256` under integrity spec 2, and prints whether the header is covered. A spec 1 kit
  still verifies, with a line saying its header is not covered.
- `verify.py` fails a kit in which no file's bytes were compared.
- The CI runs the tests on Python 3.11, 3.12 and 3.13 on Linux, Windows and macOS, with Node.js
  for the page's tests; CodeQL, OpenSSF Scorecard and Dependabot watch the workflows.

## 2026-11-16

- The reference kit regenerated, and the README's example output and root updated to match it.

## 2026-11-14

- `verify.py` fails closed, with a one-line reason, on a kit built to fool or harm it: links,
  over-deep or oversized JSON, duplicate keys, non-numbers such as `NaN`, and paths that would
  leave the kit folder. Nothing outside the kit folder is opened.
- `tests/`: the test suite, standard library only, including the hostile kits.
- `fuzz/`: a coverage-guided fuzzer for `verify.py`, with its one dependency pinned by hash.
- The reference kit regenerated.

## 2026-11-11

- `SECURITY.md`: how to report a vulnerability privately.

## 2026-11-10: first publication

- `verify.py`, the standard-library-only verifier.
- The v1 format documents and JSON Schemas.
- The reference kit and the receipt and exchange examples.
