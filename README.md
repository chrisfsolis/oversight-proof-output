# OversightProof — the verifier and the v1 formats

SPDX-License-Identifier: Apache-2.0

This is the open half of OversightProof: the v1 evidence-packet formats, and a
standard-library-only verifier that re-checks a delivered packet offline. A writer SDK for the
agent action log format is planned; today this repository is the verifier and the formats. The
verifier reports whether a packet's files match its manifest and a root hash — the one recorded in
the kit, or one you received separately; it has no opinion about what the packet says.

To report a problem or propose a change, see [CONTRIBUTING.md](CONTRIBUTING.md).

OversightProof is **advisory**. It does not make legal, regulatory, or compliance determinations,
and its framework mappings (including EU AI Act Article 14) are orientation only, not legal advice.

## Verify a packet in one minute

A committed sample kit is in this repository, so there is something to run before you have a packet
of your own.

```
git clone https://github.com/chrisfsolis/oversight-proof-output
cd oversight-proof-output
python3 verify.py examples/kit/reference_packet
```

```
PASS (internally consistent): every file matches the manifest and the root recorded in this kit (dd28547379b2e1a608e5de0a22eedbe431fecd21d47bc4a367143e58ccb42c13). To confirm the packet is the one that was sent, compare this root with one you received separately, or run again with --expect-root.
  files checked: 75
  root: dd28547379b2e1a608e5de0a22eedbe431fecd21d47bc4a367143e58ccb42c13
  header: covered (format version, date and root match header_sha256)
This checks the packet's files against that root. It is not a compliance finding.
```

That PASS says the kit agrees with itself. The manifest and `provenance.json` travel in the same
folder as the files they describe, so someone who changed a file could change them too and still
get this result. What closes that gap is a root you received **separately** from the kit — by
email, on a ticket, in a contract — passed with `--expect-root`:

```
python3 verify.py examples/kit/reference_packet --expect-root dd28547379b2e1a608e5de0a22eedbe431fecd21d47bc4a367143e58ccb42c13
```

```
PASS: every file matches the manifest, and the root matches the one you supplied (dd28547379b2e1a608e5de0a22eedbe431fecd21d47bc4a367143e58ccb42c13).
  files checked: 75
  root: dd28547379b2e1a608e5de0a22eedbe431fecd21d47bc4a367143e58ccb42c13
  header: covered (format version, date and root match header_sha256)
This checks the packet's files against that root. It is not a compliance finding.
```

A supplied root that differs is a FAIL that names both roots in full.

Now change a single byte and run it again:

```
cp -r examples/kit/reference_packet /tmp/tampered
python3 - <<'EOF'
import pathlib
p = pathlib.Path("/tmp/tampered/packet/oversight_report.md")
b = bytearray(p.read_bytes())
b[200] = ord("X")
p.write_bytes(bytes(b))
EOF
python3 verify.py /tmp/tampered
```

```
FAIL: the evidence packet did not verify.
  - content changed: oversight_report.md
  - root does not match the manifest (recomputed 1cda07d042298b998b0c8ae4e1e715d153f168752f9725284844a4bbb01d437b, manifest dd28547379b2e1a608e5de0a22eedbe431fecd21d47bc4a367143e58ccb42c13)
  - root does not match provenance.json (recomputed 1cda07d042298b998b0c8ae4e1e715d153f168752f9725284844a4bbb01d437b, expected dd28547379b2e1a608e5de0a22eedbe431fecd21d47bc4a367143e58ccb42c13)
```

One byte, in a 22 KB report, inside a 76-file packet. The recomputed root you see will differ from
the one above if you change a different byte; what does not differ is that it stops matching.

### Exit codes

- `0` — PASS.
- `1` — FAIL: the problems are listed, each naming the file or the root concerned.
- `2` — the command line could not be read (an unknown option, or an `--expect-root` that is not a
  64-character hexadecimal root). Nothing was checked.

Add `--json` for a machine-readable result. It carries `ok`, the roots, the `problems`, and
`root_source`: `"kit"` when the root came from the kit, `"supplied"` when it came from
`--expect-root`, which is then repeated as `supplied_root`. Every path printed, in either form, is
relative to the kit folder.

## Check a kit in a browser

`verify.html` is one self-contained page that makes the checks `verify.py` makes and prints what
`verify.py` would print, with nothing installed. Open it from disk (it works from `file://`) or
from any static host, choose the kit folder or drop it on the page, and optionally paste the
verification code (root hash) you received separately.

Your browser will ask whether this page may view the folder you choose; some browsers word this as an upload. Allow it: nothing is uploaded. The page reads the files only in this browser tab and sends nothing anywhere. You can check with your browser's network view, or by opening the saved page with your network off.

Nothing is uploaded: the files are read in your browser and are not sent, stored or kept anywhere.
The page's Content-Security-Policy allows no connection at all (`connect-src 'none'`), and it
loads nothing but its own inline code.

Two checks are `verify.py`'s alone. A browser does not tell a page whether a file is a symbolic
link or a junction, so the page cannot detect links, and it does not read timestamp files (nor
does `verify.py`). Run `verify.py` when either matters. In Firefox and Safari the folder is chosen
with the file picker, which does not report empty folders; drop the folder on the page to include
them.

## Check a kit in GitHub Actions

`action.yml` is a composite action that runs the `verify.py` beside it over a kit folder. A kit
that does not verify fails the job. Pin it by full commit SHA, as you would any action:

```yaml
- id: kit
  uses: chrisfsolis/oversight-proof-output@<full 40-character commit SHA>  # the release you checked
  with:
    kit-path: evidence/q3-kit
    expect-root: dd28547379b2e1a608e5de0a22eedbe431fecd21d47bc4a367143e58ccb42c13  # optional
```

Inputs: `kit-path` (required), the kit folder; `expect-root` (optional), a root received
separately. Outputs: `result`, `PASS` or `FAIL`; `root`, the root `verify.py` recomputed from the
kit's files.

Every kit in a folder, one job each:

```yaml
name: check evidence kits
on: [push, pull_request]
permissions:
  contents: read
jobs:
  list:
    runs-on: ubuntu-latest
    outputs:
      kits: ${{ steps.find.outputs.kits }}
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1
        with:
          persist-credentials: false
      - id: find
        # Every folder directly under kits/ that holds a provenance.json is a kit.
        run: |
          kits=$(find kits -mindepth 2 -maxdepth 2 -name provenance.json -printf '%h\n' \
            | sort | jq -R . | jq -cs .)
          echo "kits=$kits" >> "$GITHUB_OUTPUT"
  check:
    needs: list
    runs-on: ubuntu-latest
    strategy:
      fail-fast: false
      matrix:
        kit: ${{ fromJSON(needs.list.outputs.kits) }}
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1
        with:
          persist-credentials: false
      - id: kit
        uses: chrisfsolis/oversight-proof-output@<full 40-character commit SHA>  # the release you checked
        with:
          kit-path: ${{ matrix.kit }}
      - env:
          KIT: ${{ matrix.kit }}
          RESULT: ${{ steps.kit.outputs.result }}
          ROOT: ${{ steps.kit.outputs.root }}
        run: echo "$KIT: $RESULT ($ROOT)"
```

A `kits/` folder with no kit in it gives an empty matrix, which GitHub refuses; that job then fails
rather than passing over nothing.

The action uses one other action, `actions/setup-python`, pinned by commit SHA, to get Python 3.13,
and nothing else: no package is installed and `verify.py` sends nothing. On a self-hosted runner
with no internet access, the runner still fetches the two actions from the GitHub instance it is
registered with, and Python 3.13 must already be in the runner's tool cache, where
`actions/setup-python` finds it without downloading. `verify.py` itself runs on Python 3.11 to
3.13; on a runner with only 3.11 or 3.12, run it directly instead of the action:
`python verify.py <kit folder>`, whose exit code fails the step the same way.

## What is in this repository

- `verify.py` — the standalone verifier. Standard library only, no installation, no network use.
- `LICENSE` — the Apache License, Version 2.0, the grant for everything here.
- `verify.html` — the browser verifier: the same checks and the same output as `verify.py`,
  in one page that sends nothing. It cannot detect links and does not read timestamp files.
- `web/verify-core.js` — the page's checks, the readable source of its first script.
- `web/verify-page.js` — the page's folder reading and display, the source of its second
  script.
- `web/verify.template.html` — the page's markup and style; the page is this file with the
  two scripts inline.
- `action.yml` — the GitHub Action that runs `verify.py` over a kit and fails the job when
  it does not verify.
- `docs/v1/integrity_manifest_spec.md` — how a packet's hash chain and integrity manifest are
  built. This is the document `verify.py` implements; read it to write your own verifier.
- `docs/v1/receipt_spec.md` — the oversight-receipt format: a portable, signed summary of one
  assessment.
- `docs/v1/receipt.schema.json` — the JSON Schema for that format.
- `docs/v1/counterparty_exchange.md` — the envelope format for handing an assessment to another
  organization.
- `docs/v1/counterparty_exchange.schema.json` — the JSON Schema for that envelope.
- `docs/v1/timestamp_anchoring.md` — the anchor formats, for checking a receipt that was
  timestamped.
- `docs/v1/verification.md` — what running the verifier establishes, and what it leaves open.
- `docs/v1/snapshot_contract.md` — the input contract, for writing an independent producer.
- `examples/receipt/` — a committed receipt artifact, as a test vector.
- `examples/counterparty/` — committed exchange envelopes, as test vectors.
- `examples/kit/reference_packet/` — the sample kit used above. It carries its own copy of
  `verify.py` at its root, so either copy may be used; both are the same file.
- `tests/` — the test suite, standard library only: `python -m unittest discover -s tests -v`.
  It checks the sample kit, a one-byte change, and kits built to fool or harm the verifier,
  and that the page and `verify.py` give the same result on all of them and on 1,000 seeded
  changes; those tests also need Node.js, and one opens the page in Chrome, Edge or Chromium.
- `conformance/` — the conformance kit, for writing your own producer or verifier: it runs a
  producer and reports which of the format's promises its packets keep, and its vectors give
  any verifier the verdict it should reach. See `conformance/README.md`.
- `fuzz/` — a coverage-guided fuzzer for `verify.py` (Atheris, pinned by hash), run weekly.
- `.github/` — the workflows that run the tests, the lint, CodeQL, OpenSSF Scorecard and the
  fuzzer, and the Dependabot configuration.
- `.gitattributes` — keeps every file's bytes as committed on every platform, so the sample kit
  verifies on a Windows checkout too.
- `.nojekyll` — an empty file that tells GitHub Pages to serve every file as it is.
- `CONTRIBUTING.md` — how to report a problem, how to propose a change, and what a change needs.
- `CHANGELOG.md` — what changed for someone using the verifier, newest first.
- `SECURITY.md` — how to report a vulnerability privately.
- `ruff.toml` — the lint rules for `verify.py`, `tests/` and `conformance/`.
- `lint/` — the hash-pinned requirements file for ruff, the lint step's one tool.

Every artifact in this repository is synthetic. None of it is customer data.

## What a packet is

An evidence packet is a directory of JSON and Markdown reports produced by one run of the tool.
Beside the reports is an integrity manifest: a SHA-256 hash of every file in the packet, chained in
sorted path order, with the manifest at the packet root excluded from its own chain — only that one
file; a file of the same name anywhere else is chained like any other. Chaining those hashes yields
one root hash, which the manifest records. `verify.py` recomputes the whole chain from the files on
disk and compares the root it gets against the one the manifest recorded, the one in
`provenance.json`, and, with `--expect-root`, the one you supply. A packet with no files to check
is a FAIL, not a PASS over nothing, and so is a kit in which every listed file was redacted, so no
file's bytes were compared.

The manifest's other fields -- the format version, the date and the root itself -- are its header.
A manifest written at integrity spec 2 records `header_sha256`, a hash over that header, and
`verify.py` recomputes it: an edited header is a FAIL, and a PASS prints `header: covered`. A
manifest written before spec 2 has no header hash, and the PASS says its header is not covered.

The construction is specified in
[docs/v1/integrity_manifest_spec.md](docs/v1/integrity_manifest_spec.md).

## What verification means, and what it does not

The verifier says so itself, on the last line of a PASS:

> This checks the packet's files against that root. It is not a compliance finding.

PASS means every file in the packet matches its manifest and the root the headline names. Without
`--expect-root`, that root came from the kit itself, so PASS means the kit is internally
consistent; with a root you received separately, PASS means the packet is the one that root
describes. `verify.py` does not re-run the tool, so it does not show that the reports follow from
their input. It does not say the human oversight the packet describes was adequate, and it does not
say any legal or regulatory obligation has been met.

## Requirements

Python 3.11 or later; tested on 3.11, 3.12 and 3.13 on Linux, Windows and macOS. Nothing else is
needed: `verify.py` imports only the standard library — `hashlib`, `json`, `re`, `sys`,
`unicodedata`, `datetime`, `pathlib`, `typing`, and `annotations` from `__future__` — and a guard
in the private repository fails the build if an import of the engine is ever added to it.

## License

Apache License, Version 2.0, for everything in this repository — the verifier, the format
documents, the schemas and the vectors. The engine that produces evidence packets is a separate
product, source-available under the Business Source License 1.1 to licensed users, and it is not
part of this repository.

## Where this comes from

These files are maintained in a private repository and published here from a manifest that names
each one. The copy here is refreshed when the verifier or one of the formats changes.
