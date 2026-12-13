# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Oversight Proof LLC
# Licensed under the Apache License, Version 2.0. See the LICENSE file in this repository, or
# http://www.apache.org/licenses/LICENSE-2.0
"""The browser page's verifier and ``verify.py``, run over the same inputs and compared.

Standard library only, like ``kitcases``. The page's checks live in ``verify-core.js``, inline in
the built page ``verify.html``; ``run_core.js`` lifts that script out of the page and runs it
under node in a context holding nothing but JavaScript's built-ins. ``verify.py`` runs in this
process through ``kitcases.run_in_process``, exactly as the fuzz harness runs it.

For each kit the two must agree on all three things a reader sees: the exit code, the report
``verify.py`` prints, and the report it prints with ``--json`` -- byte for byte. A kit holding a
symbolic link or a junction is not compared: a browser does not report links, so the page cannot
make that check, and such a kit is counted and named separately instead.

Where things are: ``verify_html()`` is ``$VERIFY_HTML``, else ``verify.html`` at the top of the
repository holding this folder, else ``kit/web/verify.html`` there. ``node()`` is ``$NODE``, else
``node`` on the PATH; the parity tests fail, naming the variable, when neither exists.

What the page is told about the machine: the platform (``posix``, ``darwin`` or ``win32``), the
Python version running ``verify.py``, and on Windows the drive the kit is on. ``verify.py``'s own
behaviour depends on all three (see ``verify-core.js``), so parity is asserted against the
``verify.py`` running here, on this machine.
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import kitcases  # noqa: E402

HERE = Path(__file__).resolve().parent
RUN_CORE = HERE / "run_core.js"

#: The fuzz harness's seed (tests/kit/test_kit_fuzz.py there, the same generator here), and the
#: number of seeded mutations every parity run compares.
SEED = 20261114
MUTATIONS = 1000


def verify_html() -> Path:
    named = os.environ.get("VERIFY_HTML")
    if named:
        return Path(named).resolve()
    root = kitcases.repository_root()
    for candidate in (root / "verify.html", root / "kit" / "web" / "verify.html"):
        if candidate.is_file():
            return candidate
    raise FileNotFoundError("no verify.html found; set VERIFY_HTML to the page to test")


def node() -> str:
    found = os.environ.get("NODE") or shutil.which("node")
    if not found:
        raise FileNotFoundError(
            "node is needed to run the page's verifier and was not found; install Node.js 20 or "
            "newer, or set NODE to its path"
        )
    return found


def platform() -> str:
    if sys.platform == "win32":
        return "win32"
    if sys.platform == "darwin":
        return "darwin"
    return "posix"


def kit_drive(kit: Path) -> str | None:
    return Path(os.path.realpath(kit)).drive or None if platform() == "win32" else None


def run_js(requests: list[dict[str, Any]], page: Path | None = None) -> list[dict[str, Any]]:
    """Each request's result from ``run_core.js``, in order."""
    work = Path(tempfile.mkdtemp(prefix="webparity-"))
    try:
        (work / "requests.json").write_text(json.dumps(requests), encoding="utf-8")
        proc = subprocess.run(
            [
                node(),
                str(RUN_CORE),
                str(page or verify_html()),
                str(work / "requests.json"),
                str(work / "results.json"),
            ],
            capture_output=True,
            text=True,
            timeout=1800,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"run_core.js exited {proc.returncode}: {proc.stderr[-3000:]}")
        results: list[dict[str, Any]] = json.loads((work / "results.json").read_text("utf-8"))
        return results
    finally:
        shutil.rmtree(work, ignore_errors=True)


def kit_request(kit: Path, args: tuple[str, ...]) -> dict[str, Any]:
    expect = None
    if "--expect-root" in args:
        expect = args[args.index("--expect-root") + 1]
    return {
        "kind": "kit",
        "kit": str(kit),
        "expectRoot": expect,
        "platform": platform(),
        "python": list(sys.version_info[:2]),
        "kitDrive": kit_drive(kit),
    }


@dataclass(frozen=True)
class PyRun:
    code: int | None
    text: str
    json: str


def run_py(verifier: ModuleType, kit: Path, args: tuple[str, ...]) -> PyRun:
    """``verify.py <kit> <args>`` and ``... --json``, in this process."""
    plain = kitcases.run_in_process(verifier, kit, *args)
    as_json = kitcases.run_in_process(verifier, kit, *args, "--json")
    code = plain.code if not plain.escaped else None
    return PyRun(code, plain.stdout, as_json.stdout)


@dataclass
class Tally:
    """What a parity run found: every input is agreed, disagreed or excluded (a link)."""

    agreed: list[str] = field(default_factory=list)
    disagreed: list[str] = field(default_factory=list)
    excluded: list[str] = field(default_factory=list)

    def add(self, other: Tally) -> None:
        self.agreed += other.agreed
        self.disagreed += other.disagreed
        self.excluded += other.excluded

    @property
    def run(self) -> int:
        return len(self.agreed) + len(self.disagreed) + len(self.excluded)


def compare(
    verifier: ModuleType,
    kits: Sequence[tuple[str, Path, tuple[str, ...]]],
    page: Path | None = None,
) -> Tally:
    """Run both verifiers over ``(name, kit, args)``; every kit must already exist on disk."""
    python = [run_py(verifier, kit, args) for _name, kit, args in kits]
    return compare_runs(kits, python, page)


def compare_runs(
    kits: Sequence[tuple[str, Path, tuple[str, ...]]], python: list[PyRun], page: Path | None = None
) -> Tally:
    """The page over ``(name, kit, args)``, against verify.py's runs of the same, given in order."""
    results = run_js([kit_request(kit, args) for _name, kit, args in kits], page)
    tally = Tally()
    for (name, _kit, _args), py, js in zip(kits, python, results, strict=True):
        if js.get("excluded"):
            tally.excluded.append(f"{name} (links: {', '.join(js['links'])})")
            continue
        differences = []
        if py.code != js["exitCode"]:
            differences.append(f"exit code: verify.py {py.code}, page {js['exitCode']}")
        if py.text != js["text"]:
            differences.append(f"report:\n  verify.py: {py.text!r}\n  page:      {js['text']!r}")
        if py.json != js["json"]:
            differences.append(f"--json:\n  verify.py: {py.json!r}\n  page:      {js['json']!r}")
        if differences:
            tally.disagreed.append(f"{name}: " + "; ".join(differences))
        else:
            tally.agreed.append(name)
    return tally


# --- the inputs ---------------------------------------------------------------------------------


def named_cases(verifier: ModuleType, base: Path) -> Tally:
    """Every case in ``kitcases.CASES``, built as the public suite builds it."""
    kits = []
    unbuilt = Tally()
    for number, name in enumerate(kitcases.CASES):
        folder = base / f"case-{number}"
        folder.mkdir()
        try:
            kit = kitcases.build(name, folder)
        except (OSError, NotImplementedError) as exc:
            # Only the link cases can fail to build (no symlink right, or no junctions on this
            # system); they are excluded from parity wherever they are built.
            if kitcases.CASES[name].needs not in ("symlink", "junction"):
                raise
            unbuilt.excluded.append(f"case {name} (a link case not buildable here: {exc})")
            continue
        kits.append((f"case {name}", kit, ()))
    unbuilt.add(compare(verifier, kits))
    return unbuilt


def reference_runs(verifier: ModuleType, base: Path) -> Tally:
    """The published kit as published: alone, with its own root supplied, with a wrong one."""
    kit = kitcases.fresh_kit(base / "reference")
    root = json.loads((kit / "provenance.json").read_bytes())["expected_manifest_root_hash"]
    return compare(
        verifier,
        [
            ("reference kit", kit, ()),
            ("reference kit, its root supplied", kit, ("--expect-root", root)),
            ("reference kit, a wrong root supplied", kit, ("--expect-root", "0" * 64)),
        ],
    )


_WORKER_VERIFIER: ModuleType | None = None


def _mutated(job: tuple[str, int]) -> tuple[str, str, PyRun]:
    """Build mutation ``number`` under ``base`` and run verify.py on it: one worker's share.

    Run in a worker process, so the verifier is loaded there, once, from ``$VERIFY_PY`` as the
    parent loaded it. Each mutation draws only from its own seeded generator, so what is built
    does not depend on which worker builds it or when."""
    global _WORKER_VERIFIER
    if _WORKER_VERIFIER is None:
        _WORKER_VERIFIER = kitcases.load_verifier()
    base, number = job
    folder = Path(base) / f"mutation-{number}"
    folder.mkdir(parents=True)
    kit = kitcases.fresh_kit(folder)
    applied = kitcases.mutate(random.Random(f"{SEED}:{number}"), kit)
    return f"mutation {number} {applied}", str(kit), run_py(_WORKER_VERIFIER, kit, ())


def mutation_runs(base: Path, count: int = MUTATIONS, batch: int = 100) -> Tally:
    """``count`` seeded mutations of the reference kit, from the fuzz harness's generator: case
    ``i`` draws from ``random.Random(f"{SEED}:{i}")``, as tests/kit/test_kit_fuzz.py does.

    verify.py's runs are spread over worker processes (each kit is built and checked by one
    worker), because on Windows its file-system calls make a run cost a sizeable fraction of a
    second; the page's runs go to node in batches. Results are collected in mutation order, so the
    tally is the same whatever the number of workers. ``$PARITY_WORKERS`` sets that number."""
    workers = int(os.environ.get("PARITY_WORKERS") or min(8, os.cpu_count() or 1))
    tally = Tally()
    with concurrent.futures.ProcessPoolExecutor(max_workers=workers) as pool:
        for start in range(0, count, batch):
            numbers = range(start, min(start + batch, count))
            done = list(pool.map(_mutated, [(str(base), n) for n in numbers]))
            kits = [(name, Path(kit), ()) for name, kit, _py in done]
            tally.add(compare_runs(kits, [py for _name, _kit, py in done]))
            for number in numbers:
                shutil.rmtree(base / f"mutation-{number}", ignore_errors=True)
    return tally


# --- one case per place json.loads (as verify.py calls it) and JSON.parse differ -----------------


def _manifest_with(verifier: ModuleType, kit: Path, additions: list[tuple[str, str]]) -> None:
    """Add header fields, each written as the raw JSON text given, and re-fingerprint the header
    with verify.py's own _content_hash, so the additions are the only thing to read."""
    path = kit / kitcases.MANIFEST
    manifest = json.loads(path.read_bytes())
    markers = {}
    for number, (key, _raw) in enumerate(additions):
        markers[key] = f"@@RAW{number}@@"
        manifest[key] = markers[key]
    text = json.dumps(manifest, indent=2)
    for key, raw in additions:
        text = text.replace(json.dumps(markers[key]), raw, 1)
    parsed = json.loads(text)
    if "header_sha256" in parsed:
        header = {k: v for k, v in parsed.items() if k not in ("files", "records", "header_sha256")}
        try:
            fresh = verifier._content_hash(header)
        except (TypeError, ValueError, OverflowError):
            fresh = None
        if fresh is not None:
            text = text.replace(parsed["header_sha256"], fresh, 1)
    path.write_bytes(text.encode("utf-8"))


def _manifest_text(kit: Path, old: str, new: str) -> None:
    path = kit / kitcases.MANIFEST
    text = path.read_bytes().decode("utf-8")
    assert old in text, (old, path)
    path.write_bytes(text.replace(old, new, 1).encode("utf-8"))


def _provenance_text(kit: Path, text: str) -> None:
    (kit / kitcases.PROVENANCE).write_bytes(text.encode("utf-8"))


def _provenance_fields(kit: Path) -> dict[str, Any]:
    value: dict[str, Any] = json.loads((kit / kitcases.PROVENANCE).read_bytes())
    return value


def _spec_one(kit: Path, format_version: str) -> None:
    """A spec-1 manifest (no fingerprint) recording ``format_version``, written raw."""
    path = kit / kitcases.MANIFEST
    manifest = json.loads(path.read_bytes())
    manifest.pop("integrity_spec", None)
    manifest.pop("header_sha256", None)
    manifest["format_version"] = "@@FV@@"
    path.write_bytes(
        json.dumps(manifest, indent=2).replace('"@@FV@@"', format_version).encode("utf-8")
    )


#: name -> (what JSON.parse would do differently, how the kit is built). Every case is a fresh copy
#: of the reference kit with one change.
JSON_CASES: dict[str, tuple[str, Any]] = {
    "repeated key, nested in a files entry": (
        "JSON.parse keeps the last of two keys; verify.py refuses the object as it closes",
        lambda v, k: _manifest_text(k, '"path": ', '"path": "x", "path": '),
    ),
    "repeated key, spelled with an escape": (
        'JSON.parse keeps the last; verify.py compares keys after escapes, so "\\u0061" '
        'repeats "a"',
        lambda v, k: _provenance_text(
            k, json.dumps(_provenance_fields(k))[:-1] + ', "a": 1, "\\u0061": 2}'
        ),
    ),
    "repeated key in provenance.json": (
        "JSON.parse keeps the last; verify.py refuses",
        lambda v, k: _provenance_text(
            k, '{"packet_dir": "packet", ' + json.dumps(_provenance_fields(k))[1:]
        ),
    ),
    "-Infinity": (
        "JSON.parse rejects it with its own wording; verify.py refuses it by name",
        lambda v, k: _manifest_text(k, '"record_count": 75', '"record_count": -Infinity'),
    ),
    "nesting at the limit (32)": (
        "JSON.parse has no depth limit; verify.py reads 32 levels and no more",
        lambda v, k: _provenance_text(
            k, json.dumps(_provenance_fields(k))[:-1] + ', "deep": ' + "[" * 31 + "]" * 31 + "}"
        ),
    ),
    "nesting one past the limit (33)": (
        "JSON.parse reads it; verify.py refuses it before parsing",
        lambda v, k: _provenance_text(
            k, json.dumps(_provenance_fields(k))[:-1] + ', "deep": ' + "[" * 32 + "]" * 32 + "}"
        ),
    ),
    "brackets inside strings do not count toward depth": (
        "a depth count that read strings would refuse this; verify.py counts outside strings",
        lambda v, k: _provenance_text(
            k, json.dumps(_provenance_fields(k))[:-1] + ', "s": "' + "[" * 40 + '"}'
        ),
    ),
    "a large integer in the header": (
        "JSON.parse rounds it to a float, which changes the header fingerprint; verify.py keeps it",
        lambda v, k: _manifest_with(v, k, [("big", "123456789012345678901234567890")]),
    ),
    "floats in the header": (
        "JSON.stringify writes 1.0 as 1 and 1e16 as 10000000000000000; verify.py writes repr()",
        lambda v, k: _manifest_with(
            v,
            k,
            [("f", "[1.0, 1e16, 1e-05, -0.0, 1E5, 0.1, 5e-324, 1.7976931348623157e308, 123.456]")],
        ),
    ),
    "a float too large for a double, in the header": (
        "JSON.parse gives Infinity and JSON.stringify writes null; verify.py cannot fingerprint it",
        lambda v, k: _manifest_with(v, k, [("f", "1e400")]),
    ),
    "-0 as an integer, in the header": (
        "JSON.parse gives the float -0; verify.py reads the integer 0",
        lambda v, k: _manifest_with(v, k, [("z", "-0")]),
    ),
    "a large integer as the manifest root": (
        "JSON.parse rounds it; verify.py prints it exactly in the reason",
        lambda v, k: _manifest_text(
            k,
            '"root_hash": "' + json.loads((k / kitcases.MANIFEST).read_bytes())["root_hash"] + '"',
            '"root_hash": 123456789012345678901234567890',
        ),
    ),
    "an object as the manifest root, keys in source order": (
        'JSON.parse moves integer-like keys first; verify.py prints {"b", "a", "10", "9"} in order',
        lambda v, k: _manifest_text(
            k,
            '"root_hash": "' + json.loads((k / kitcases.MANIFEST).read_bytes())["root_hash"] + '"',
            '"root_hash": {"b": 1, "a": [1.5, true, null], "10": "x", "9": {}}',
        ),
    ),
    "a __proto__ key": (
        "an object built from JSON.parse output can be steered by __proto__; verify.py reads a key",
        lambda v, k: _provenance_text(
            k, '{"__proto__": {"packet_dir": "elsewhere"}, ' + json.dumps(_provenance_fields(k))[1:]
        ),
    ),
    "a lone surrogate escape in a path": (
        "both read it; it must be printed as verify.py prints it, escaped, not replaced",
        lambda v, k: _manifest_text(k, '"path": "', '"path": "\\ud800'),
    ),
    "a trailing comma": (
        "JSON.parse words it its own way; verify.py words it by Python version (3.13 changed it)",
        lambda v, k: _manifest_text(k, '"files": [', '"files": [1,],"x": ['),
    ),
    "format_version in other decimal digits": (
        "str.isdigit() and int() read Arabic-Indic digits as 11; JavaScript does not",
        lambda v, k: _spec_one(k, '"\\u0661\\u0661"'),
    ),
    "format_version as a superscript digit": (
        "str.isdigit() accepts it and int() then raises; verify.py reports that as unexpected",
        lambda v, k: _spec_one(k, '"\\u00b2"'),
    ),
    "a timestamp with an offset, in the header": (
        "verify.py fingerprints it shifted to UTC; a plain JSON serializer would not",
        lambda v, k: _manifest_with(v, k, [("t", '"2026-05-20T01:30:00+01:30"')]),
    ),
    "a timestamp shifted past year 1": (
        "verify.py's shift raises OverflowError, reported as unexpected; nothing in JSON does that",
        lambda v, k: _manifest_with(v, k, [("t", '"0001-01-01T00:00:00+01:00"')]),
    ),
}


def json_difference_runs(verifier: ModuleType, base: Path) -> Tally:
    kits = []
    for number, (name, (_why, build)) in enumerate(JSON_CASES.items()):
        kit = kitcases.fresh_kit(base / f"json-{number}")
        build(verifier, kit)
        kits.append((f"json: {name}", kit, ()))
    return compare(verifier, kits)


# --- the integrity spec's vectors -----------------------------------------------------------------


def spec_vectors() -> dict[str, Any]:
    """The test vectors in docs/v1/integrity_manifest_spec.md, parsed from the document."""
    import re

    text = (kitcases.repository_root() / "docs" / "v1" / "integrity_manifest_spec.md").read_text(
        encoding="utf-8"
    )

    def grab(pattern: str) -> str:
        found = re.search(pattern, text)
        assert found is not None, f"spec pattern not found: {pattern}"
        return found.group(1)

    return {
        "genesis": grab(r"- `GENESIS` = `([0-9a-f]{64})`"),
        "zeros_content_hash": grab(
            r'`content_hash\(\{"sha256":"<64 zeros>"\}\)` = `([0-9a-f]{64})`'
        ),
        "records": [
            {
                "record_id": grab(rf"record {i}: `record_id` = `([^`]+)`"),
                "payload": json.loads(grab(rf"record {i}: .*`payload` = `(\{{[^`]*\}})`")),
                "content_hash": grab(rf"record {i} `content_hash` = `([0-9a-f]{{64}})`"),
                "link_hash": grab(rf"record {i} `link_hash` = `([0-9a-f]{{64}})`"),
            }
            for i in (0, 1)
        ],
        "root": grab(r"dossier `root_hash` = `([0-9a-f]{64})`"),
        "empty_root": grab(r"root of an empty chain = `GENESIS` = `([0-9a-f]{64})`"),
        "header": json.loads(grab(r"- header = `(\{[^`]*\})`")),
        "header_sha256": grab(r"- `header_sha256` = `([0-9a-f]{64})`"),
    }


def shaped(value: Any) -> Any:
    """A JSON value tagged for ``run_core.js``: dicts keep their order, numbers their kind."""
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return value
    if isinstance(value, int):
        return {"int": str(value)}
    if isinstance(value, float):
        return {"float": repr(value)}
    if isinstance(value, list):
        return [shaped(v) for v in value]
    if isinstance(value, dict):
        return {"dict": [[k, shaped(v)] for k, v in value.items()]}
    raise TypeError(type(value).__name__)
