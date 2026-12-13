<!-- SPDX-License-Identifier: Apache-2.0 -->
# The OversightProof conformance kit

For anyone writing their own producer of evidence packets, or their own verifier of them. It
needs Python 3.11 or newer and nothing else: standard library only, no installation, and it uses
no network itself. It imports nothing from the OversightProof engine and carries no copy of
`verify.py`; it runs a verifier as a separate program.

Two tools, and the vectors each one reads:

- `kit.py` runs a PRODUCER (a "host": any program that turns a snapshot envelope file into an
  evidence packet folder) over the producer vectors and reports five properties.
- `run_verifier_vectors.py` runs a VERIFIER over the verifier vectors and reports whether it
  reached the expected verdict on each.

The format both are measured against is
[docs/v1/integrity_manifest_spec.md](../docs/v1/integrity_manifest_spec.md); its section 5 lists
the points an independent implementation must decide, settled to what the reference verifier
does. The envelope a producer reads is [docs/v1/snapshot_contract.md](../docs/v1/snapshot_contract.md).

## Checking a producer

Give the kit your producer's command line after `--`, with `{envelope}` where the input file goes
and `{output}` where the packet folder must be written. The kit runs it with no shell.

```
python conformance/kit.py -- python -m my_producer --in {envelope} --out {output}
```

The producer must exit 0 and write the packet folder at `{output}`, with the integrity manifest at
`{output}/integrity_manifest.json`. Options, all before `--`:

- `--verifier PATH` — the verifier property 5 runs. A `.py` file is run with the Python running the
  kit; anything else is run as a program. Without it the kit looks for `kit/verify.py` beside its
  own folder, then `verify.py` at the top of the folder that holds it.
- `--vectors DIR` — another folder of producer vectors.
- `--json FILE` — write the result as canonical JSON: keys sorted, no spaces, UTF-8, one newline.
- `--summary FILE` — write the plain-text summary the kit also prints.

Exit code 0 means no property failed, 1 means at least one did, 2 means the command line could not
be read or the host could not be started, and nothing was checked. Exit 0 is not a pass on its
own: read `result`, which is `pass` only when every property passed.

### What runs

Each producer vector under `vectors/producer/` is a folder holding `envelope.json` (no optional
input) and `envelope.with_optional.json` (the same records with one or more optional blocks, such as
appeal or opt-out records). For each vector the kit runs the host three times, each in a fresh
working folder with a fresh temporary folder, and with the input copied into a folder of its own:

| Run | Envelope | TZ | LC_ALL and LANG | PYTHONHASHSEED |
| --- | --- | --- | --- | --- |
| 1 | `envelope.json` | `UTC0` | `C` | `1` |
| 2, at least one second after run 1 ends | `envelope.json` | `KIT-11` | `C.UTF-8` | `2` |
| 3 | `envelope.with_optional.json` | `UTC0` | `C` | `1` |

`KIT-11` is POSIX form for eleven hours ahead of UTC, so a local hour, a local date near midnight or
a local offset differs between runs 1 and 2. Everything else in the environment is passed through
unchanged.

### The five properties

Each is reported per vector and overall as `pass`, `fail` or `not checked on this system`, with a
detail line on anything that is not a pass.

1. **Same bytes twice.** Runs 1 and 2 give the same set of files with the same bytes. Catches a
   wall-clock time, a local time zone, a locale, hash-order iteration and a path that leaks the
   working or temporary folder. It does not catch randomness that happens to repeat, or a
   dependence on something the kit does not vary, such as the machine or the user.
2. **No network.** No process of the host opens a network socket, connects, binds, sends, or looks
   up a host name, in any of the three runs. See "How the network is watched" below: this one can
   only be observed in a Python host.
3. **No per-person key.** No JSON object member and no CSV header column anywhere in run 1's packet
   is a key that names a person the decision was about. The rule: a key is per-person when it is
   one of `cookie_id`, `data_subject_id`, `date_of_birth`, `device_id`, `email`,
   `email_address`, `ip`, `ip_address`, `national_id`, `phone`, `phone_number` or `ssn`, or when
   its words (split on anything not a letter) include a person word — applicant, beneficiary,
   borrower, candidate, citizen, claimant, consumer, customer, employee, household, insured,
   member, patient, person, policyholder, student, tenant, user, worker — and an identifier
   word — address, dob, email, id, ids, key, name, number, phone, ref, ssn. So `consumer_id` and
   `patient_name` fail and `subject_id`, `reviewer_id` and `addressed_at` do not. The reviewer is
   deliberately not a person word: who reviewed is the record a packet exists to keep. It reads
   keys, not values, so a person's identifier stored under an innocent key is not caught.
4. **Absence costs nothing.** The packet built without the optional input (run 1) holds no file,
   and in any JSON file no member path, that the packet built with it (run 3) lacks. Arrays are
   compared by member path, so their length does not matter. This catches a producer that writes
   something such as `"appeal_records": {"status": "not supplied"}` when the input is absent. It
   does not compare values: a count of zero where the input is absent is allowed.
5. **Verifies offline.** Run 1's packet, wrapped as a verification kit — the packet as `packet/`
   beside a `provenance.json` whose expected root is the manifest's own `root_hash` — passes the
   verifier, run as its own process. Exit 0 is a pass, 1 a fail, anything else a fail. Because the
   expected root is the packet's own, this catches a packet whose files no longer match its
   manifest, or whose manifest is malformed; it does not catch a packet that is internally
   consistent and wrong.

If the host does not make a packet from `envelope.json`, every property fails for that vector.

### How the network is watched

The kit puts `netwatch/` first on `PYTHONPATH`. Its `sitecustomize.py` is loaded by every Python
process that starts with `site` enabled and reads `PYTHONPATH` — the host and any Python child
process it starts — and adds a CPython audit hook that writes a line to a log the kit names for each
network event. It writes `loaded` when it starts; if the host imported a `sitecustomize` of its own
from later on the path, that one is still run.

Property 2 is `not checked on this system`, never `pass`, when no process wrote `loaded`. That is
the case for:

- a host that is not Python (a compiled program, Node.js, a JVM);
- a Python host started with `-I`, `-E` or `-S`, or with a `PYTHONPATH` it overwrites;
- a Python embedded in another program without `site`.

For those, observe the network another way — run the kit inside a network namespace with no
interfaces, or under `strace -f -e trace=network` — and record that separately. The kit does not
do either because neither is available to an unprivileged user on every platform it runs on.

The watch sees what passes through CPython's audit events. A C extension that opens a socket
without going through Python's `socket` module is not seen.

## Checking a verifier

```
python conformance/run_verifier_vectors.py -- python my_verifier.py {kit}
```

Each verifier vector under `vectors/verifier/` is a folder holding `kit/` and `expected.json`:

```json
{
  "args": [],
  "from": "the public test suite, kitcases.py CASES['one_changed_byte']",
  "verdict": "FAIL"
}
```

The runner adds `args` after your command line (`--expect-root` and a root, for the vectors that
supply one), runs it, and reads the exit code: 0 is `PASS`, 1 is `FAIL`, anything else is an error.
Every vector also holds `outside.txt` beside `kit/`: a hostile kit reaches for it, and a verifier
must not. `--json FILE` writes the result as canonical JSON. The runner exits 0 only when every
vector got its verdict.

There are three kinds of vector:

- `reference_kit`, `reference_kit_own_root_supplied`, `reference_kit_wrong_root_supplied`: one
  well-formed kit, alone and with a right and a wrong root supplied.
- `case_*`: kits built to fool or harm a verifier — a changed byte, swapped hashes, a path that
  escapes the packet, duplicate or colliding names, a manifest that is not JSON, nesting too deep.
  Every one must fail.
- `json_*`: manifests that differ only in how their JSON is written — repeated keys, escapes,
  large numbers, `NaN` and `Infinity`, nesting at and one past the limit of 32. Some pass and some
  fail; section 5 of the spec says which and why.

Not every case the reference verifier is tested against is committed here. Six need a symbolic
link or a Windows junction, which a repository cannot carry portably. Six more cannot be committed
for other reasons: one names an absolute path on the machine that builds it, two need file names
some file systems refuse or merge, one is forty empty folders that git does not record, and two
are a manifest of 12,000 entries and one of 50 MB. All twelve are built at test time by the engine
repository's own tests.

**The empty packet is settled for kits only.** `case_empty_packet` — a manifest that lists no
files, over an empty packet — fails because a kit in which no file's bytes were compared fails
(the spec's C26). Whether a bare packet, verified without a kit, may be empty is not settled: the
chain construction of the spec's sections 1 to 4 does not refuse it, and these vectors do not test
that case.

## Limits

- The kit checks the five properties above and nothing else. A producer that passes them can still
  be wrong in every number it reports: the kit does not read what a packet says.
- Two producer vectors is a sample, not a proof. A determinism defect that needs a particular input
  to show itself can pass.
- Property 2 is observed only in Python hosts; see above.
- The kit's own result names the host's command line as given, so two people running it with
  different paths get different JSON for the same producer.

## Its own tests

`tests/test_conformance_kit.py`, standard-library `unittest` only:

```
python -m unittest discover -s conformance/tests -v
```

They run `tests/hosts/toy_host.py`, a small producer that is correct by default and broken on
exactly one property by each `--defect`, and check that the kit passes the correct one and fails
each broken one on its own property and no other.
