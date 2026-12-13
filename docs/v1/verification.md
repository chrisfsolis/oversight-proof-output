# Independent verification (`oversight verify` and the kit)

A delivered evidence packet is meant to be checked by someone who did not produce it. There are two
checks, and two tools that run them, offline:

1. **Integrity:** every file matches the packet's integrity manifest. The packet carries a SHA-256
   hash chain over every file; verification recomputes that chain and compares the root. Both
   `oversight verify` and the kit's standalone `verify.py` check this.
2. **Reproducibility:** re-running the tool on the packet's own input envelope reproduces the reports
   byte for byte. Only `oversight verify` checks this, because it needs the tool.

A root compared only with the one recorded inside the packet shows the packet is **internally
consistent**: whoever changed a file could change the manifest too. A root the recipient received
separately — by email, on a ticket, in a contract — is what shows the packet is the one that was
sent. The kit's `verify.py` takes that root with `--expect-root`.

It reuses the existing machinery (`core/integrity.py`, `report/runner.py`) and adds no new hashing
logic. The exact hash-chain construction, canonical serialization, and manifest layout — everything
needed to build an independent verifier from documentation alone — are specified in
[integrity_manifest_spec.md](integrity_manifest_spec.md).

## Verify a packet

```sh
oversight verify out/report
```

It prints one of three headlines:

- `VERIFY PASS: <path>` — integrity passed and the reports were re-derived byte for byte. Exit 0.
- `VERIFY PASS (integrity only): <path> — reproducibility not checked: <reason>` — the hash chain
  passed, but the reports were not re-derived, and the reason says why (no input envelope in the
  packet, another format version, or `--no-rederive`). Exit 3, or exit 0 when you asked for
  integrity only with `--no-rederive`.
- `VERIFY FAIL: <path>` — a check failed. It names the exact first divergence (the file path and
  which field differs). A single changed byte is a `content` divergence on that file; a deleted or
  added file is a `count` divergence. Exit 1.

Exit 2 means the command could not run the check at all (a missing or unreadable packet, or a
usage error).

A timestamp beside the packet adds a `timestamp:` line, and a renewed timestamp adds one line per
link after it, as OversightProof's timestamp documentation describes. A timestamp that fails makes
the headline `VERIFY FAIL` (exit 1). A timestamp that is present but not checked leaves the headline
and the exit code as they are, so read its `timestamp:` line.

```sh
oversight verify out/report --json          # machine-readable
oversight verify out/report --no-rederive   # integrity only (skip re-derivation), exit 0 on a pass
```

`--json` prints the full result: `ok` (integrity passed, and reproducibility passed or was not
checked), `integrity`, `reproducibility`, and two summary keys, `reproducibility_checked` (true or
false) and `reproducibility_reason` (why it was not checked, or null). The exit code is the same
with or without `--json`.

### Which packets are re-derived

Reproducibility is promised **for the same packet format version**. Every packet records the
format version that wrote it in `integrity_manifest.json`. When it is this build's, the reports are
re-derived and any differing byte is a FAIL. When it is another version, or none is recorded,
re-derivation is not checked and the reason names both versions: it is never a PASS on bytes this
build did not reproduce, and never a FAIL for bytes another format wrote. From version 1.0.0 the
packet also records the product version, and the promise extends to it.

## Try the committed Trust Gallery

For a buyer-safe packet with no customer data, use the committed synthetic Trust Gallery:

```sh
python scripts/verify_sample_gallery.py
python -m oversight_proof.cli.main verify examples/gallery/reference_packet/packet
```

The gallery metadata names the synthetic source, generated packet, expected manifest, regeneration
command, verification command, data classification, and advisory interpretation summary. To check
that committed outputs still match deterministic regeneration, run:

```sh
python scripts/build_sample_gallery.py --check
```

The gallery docs include the sample report and a plain-language interpretation guide:

- The sample report itself is published, inside the committed verification kit:
  [`examples/kit/reference_packet/packet/oversight_report.md`](../../examples/kit/reference_packet/packet/oversight_report.md).
- `examples/gallery/README.md`, `examples/gallery/reference_packet/metadata.json` and
  `examples/gallery/report_interpretation.md` are part of the licensed engine documentation,
  not published here.

## Export a portable kit

```sh
oversight verify out/report --emit-kit --out out/kit
```

This writes a self-contained folder you can hand to an auditor:

- `packet/` : the delivered reports and the integrity manifest.
- `provenance.json` : the tool version recorded in the packet, the command, the input canonical
  hash, the expected root hash, the `as_of` anchor, and an explicit offline (no network) statement.
- `VERIFY.md` : plain-language re-run instructions.
- `verify.py` : a **standalone, standard-library-only** script. It imports nothing from this project,
  makes no network calls, and runs on a clean Python 3.11 to 3.14 with zero install. This is the
  trust anchor.
- `LICENSE` : the Apache License, Version 2.0, the grant for `verify.py`.

The export refuses, naming the folder and removing nothing, when `--out` would put the kit's
`packet/` folder over, around or inside the packet being exported, or when `--out` already holds a
`packet/` folder that no earlier export wrote. A folder an earlier export wrote is replaced. It
exits 0 when the kit is written and 2 when it refuses.

From the kit folder, the auditor runs:

```sh
python verify.py                              # PASS (internally consistent) / FAIL
python verify.py --expect-root <root>         # PASS only if the packet matches the root you received
python verify.py . --json                     # machine-readable
```

`verify.py` exits 0 on PASS, 1 on FAIL, and 2 when its command line cannot be read (nothing is
checked). Without `--expect-root` its PASS reads "PASS (internally consistent)" and names the root
recorded in the kit; with a matching `--expect-root` it reads "PASS: every file matches the
manifest, and the root matches the one you supplied". A packet with no files to check is a FAIL, and
only the manifest at the packet root is left out of the chain. Every path it prints is relative to
the kit folder.

### What `verify.py` refuses, and the limits it keeps

A kit is untrusted input: whoever hands it over chose every byte, name and link in it. `verify.py`
treats anything it cannot read as a kit as a FAIL with a one-line reason, never a crash and never a
PASS. That covers a `provenance.json` or manifest that is not valid UTF-8 JSON (including a
byte-order mark), holds NaN or Infinity, repeats a key, or is not a JSON object; a manifest that
lists one file twice, or two names for one file (differing only by letter case or Unicode form); a
link (a symlink, or a Windows junction) anywhere it would read through, including `provenance.json`
itself; and anything under `packet/` that is not a folder or a regular file. It opens nothing
outside the kit folder, lists no folder outside it, writes nothing and uses no network. A name it
prints has every control, bidi, zero-width and no-break character escaped as `\uXXXX`, so a name
cannot add a line to the report or disguise itself.

It also keeps fixed limits, far above what the tool writes (the largest manifest the tool has
emitted is 35 KB, listing 75 files), and a kit over any of them FAILS, naming the limit:

| Limit | Value |
| --- | --- |
| `provenance.json` size | 1 MiB |
| Integrity manifest size (checked before any of it is read) | 16 MiB |
| JSON nesting depth in either file | 32 levels |
| Files listed in the manifest | 10,000 |
| Files and folders under `packet/` | 20,000 |
| Folder depth under `packet/` | 32 levels |

File contents are not limited: each file is hashed in 1 MiB blocks, so a large file costs time in
proportion to its size and a fixed amount of memory.

Two things it does not detect, and the recipient should know them:

- **A kit changed while `verify.py` runs.** It checks the folder as it finds it, file by file; a
  file replaced, or swapped for a link, between the moment the folder is listed and the moment the
  file is read is not caught. Verify a copy you control, not a folder someone else can write to
  during the run.
- **Hard links.** A hard link is the same file under a second name, and a file system gives no way
  to tell it from an ordinary file. A file hard-linked into the kit from elsewhere is read as part
  of the kit; its bytes are still checked against the manifest like any other file's.

Emission is deterministic: the same packet yields the same `provenance.json` and the same `verify.py`
(no wall-clock, no randomness; the only time value is the packet's `as_of`).

### Redacting the input

```sh
oversight verify out/report --emit-kit --out out/kit --redact-inputs
```

With `--redact-inputs` the input envelope is withheld from the kit; only its canonical hash is
recorded in `provenance.json`. Integrity stays checkable (the manifest still binds the envelope by
its recorded hash, and `verify.py` says so in its PASS line), but reproducibility cannot be
re-derived without the input. Use this when the source data must not leave the building.

## Check a kit without Python

Two more ways to run the kit's checks are staged for the public verifier repository, beside
`verify.py`. Both give `verify.py`'s result, and neither adds a check of its own.

**The browser page, `verify.html`.** One self-contained page. The reader opens it (from disk, or
from any static host), chooses the kit folder or drops it on the page, and may paste a root they
received separately; the page prints what `verify.py` would print, PASS or FAIL with the same
reasons in the same words. Nothing is uploaded: the files are read in that browser and are not
sent, stored or kept anywhere, and the page's Content-Security-Policy allows no connection
(`connect-src 'none'`). Its checks are a port of `verify.py`'s, and a test runs both over the same
kits (the reference kit, every named hostile case, 1,000 seeded changes of it, a kit from every
committed gallery packet, and one kit for each place a browser's JSON reader and Python's differ)
and requires the same exit code, report and `--json` report, byte for byte.

**The GitHub Action, `action.yml`.** A composite action that runs the `verify.py` beside it over a
kit folder (`kit-path`, and optionally `expect-root`), sets the outputs `result` and `root`, and
fails the job when the kit does not verify. Its only other action is `actions/setup-python`, pinned
by commit SHA; it installs no package and sends nothing.

### Checked by verify.py, not by the page

A browser hands a page file names and bytes, and nothing else about the file system. These checks
are made by `verify.py` and not by the page; when one matters, run `verify.py`:

- **Links.** A symbolic link or a Windows junction anywhere `verify.py` would read through is a
  FAIL from `verify.py`. A browser does not say whether a file is a link, so the page cannot detect
  links; it reads what the link points to as if it were the file.
- **Anything that is not a folder or a regular file.** `verify.py` refuses a device, a pipe or a
  socket under `packet/`. The page is never shown one.
- **A packet folder named with a drive, on Windows.** Whether `C:packet` is inside the kit depends
  on which drive the kit is on, which a page cannot see. The page refuses such a kit and says why.
- **Letter case, by the file system rather than the platform.** `verify.py` asks the file system
  whether `PACKET` and `packet` are one name. The page cannot ask, and uses the usual rule for the
  platform the browser reports: one name on Windows and macOS, two on Linux.
- **The wording of a read error.** A file the browser cannot read is a FAIL on both; the page's
  one-line reason is the browser's, not the operating system's.

Neither reads timestamp files: `verify.py` checks integrity only (see "What it attests, and what it
does not" below), and so does the page. Where `verify.py`'s output depends on the Python running
it, the page prints what Python 3.13 prints.

## Why `verify.py` lives outside the package

The standalone `verify.py` is kept in the repo's top-level `kit/` folder, not inside
`src/oversight_proof`, mirroring how the local web app is kept outside the package. The trust anchor
must depend on nothing but the standard library, and the package itself must stay import-clean under
the no-network test. Keeping the standalone code out of the package preserves both.

So that a kit can be exported from an installed copy and from the desktop app, not only from a
source checkout, the package carries a byte-identical copy of `verify.py` and of the Apache-2.0 text
as data (`oversight_proof/verify/kit_assets/`). They are read as bytes and written into the kit; the
copy of `verify.py` is never imported, and a guard holds both copies identical to the originals.

## What it attests, and what it does not

`oversight verify` checks the **integrity** of a packet and, where its format version is this
build's and its input is present, its **reproducibility**: that the reports follow from the recorded
input. The kit's `verify.py` checks integrity only, against the root recorded in the kit or one you
supply. Neither is a legal or regulatory compliance determination, neither judges whether the
underlying human review was adequate, and neither makes a claim about the customer. Those remain
the responsibility of the accountable owner. It is advisory evidence for an accountable human
owner, not legal advice and not a compliance determination. Release files are signed separately
from any packet, and checking a release file is a different procedure from checking a packet.

## License
SPDX-License-Identifier: Apache-2.0
Copyright (c) 2026 Oversight Proof LLC. This specification is licensed under the
Apache License, Version 2.0 (see LICENSE-APACHE.txt). You may implement this format
freely, including in commercial and competing products.
