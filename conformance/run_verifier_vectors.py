#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Oversight Proof LLC
# Licensed under the Apache License, Version 2.0. See the LICENSE file included with this kit, or
# http://www.apache.org/licenses/LICENSE-2.0
"""Run a verifier over the verifier vectors and report, per vector, whether it gave the verdict.

A VERIFIER VECTOR is a folder under ``vectors/verifier/`` holding a kit (``kit/``: a
``provenance.json`` beside the packet folder) and ``expected.json``: the ``verdict`` a conforming
verifier gives (``PASS`` or ``FAIL``), the ``args`` to add to its command line (``--expect-root``
and a root, for the vectors that supply one) and where the case came from. Every vector also holds
``outside.txt`` beside ``kit/``: a hostile kit reaches for it, and a verifier must not.

You give the verifier's command line with ``{kit}`` where the kit folder goes. The verifier must
exit 0 for PASS and 1 for FAIL, as ``verify.py`` does; any other exit is reported as an error.

Standard library only; it imports no verifier and uses no network. Its result is canonical JSON
plus a plain-text summary, and it exits 0 only when every vector got its verdict.

Usage:
    python run_verifier_vectors.py [--vectors DIR] [--json FILE] -- VERIFIER ARGV (with {kit})
Example:
    python run_verifier_vectors.py -- python verify.py {kit}
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
DEFAULT_VECTORS = HERE / "vectors" / "verifier"
VERDICT_BY_EXIT = {0: "PASS", 1: "FAIL"}


def canonical(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    )


def find_vectors(folder: Path) -> list[Path]:
    return sorted(p.parent for p in folder.glob("*/expected.json") if (p.parent / "kit").is_dir())


def run_one(template: list[str], vector: Path) -> dict[str, Any]:
    expected = json.loads((vector / "expected.json").read_bytes().decode("utf-8"))
    kit = vector / "kit"
    argv = [part.replace("{kit}", str(kit)) for part in template] + list(expected["args"])
    done = subprocess.run(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    got = VERDICT_BY_EXIT.get(done.returncode, f"error (exit {done.returncode})")
    return {"expected": expected["verdict"], "got": got, "agrees": got == expected["verdict"]}


def summary(result: dict[str, Any]) -> str:
    lines = [f"verifier: {' '.join(result['verifier'])}", ""]
    for name, row in result["vectors"].items():
        mark = "ok  " if row["agrees"] else "DIFF"
        lines.append(f"{mark} {name}: expected {row['expected']}, got {row['got']}")
    lines += [
        "",
        f"{result['agreed']} of {result['agreed'] + result['disagreed']} vectors got their verdict",
        f"result: {result['result'].upper()}",
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    args = argv[1:]
    if "--" not in args:
        print(
            "usage: python run_verifier_vectors.py [--vectors DIR] [--json FILE] -- VERIFIER "
            "ARGV (with {kit})",
            file=sys.stderr,
        )
        return 2
    split = args.index("--")
    options, template = args[:split], args[split + 1 :]
    vectors_dir, json_out = DEFAULT_VECTORS, None
    while options:
        option = options.pop(0)
        if option not in ("--vectors", "--json") or not options:
            print(f"run_verifier_vectors.py: cannot read option {option!r}", file=sys.stderr)
            return 2
        value = Path(options.pop(0))
        if option == "--vectors":
            vectors_dir = value
        else:
            json_out = value
    if not any("{kit}" in part for part in template):
        print("run_verifier_vectors.py: the verifier's command must name {kit}", file=sys.stderr)
        return 2
    vectors = find_vectors(vectors_dir)
    if not vectors:
        print(f"run_verifier_vectors.py: no vectors under {vectors_dir}", file=sys.stderr)
        return 2
    try:
        rows = {vector.name: run_one(template, vector) for vector in vectors}
    except OSError as exc:
        print(f"run_verifier_vectors.py: cannot run the verifier: {exc}", file=sys.stderr)
        return 2
    agreed = sum(1 for row in rows.values() if row["agrees"])
    result = {
        "agreed": agreed,
        "disagreed": len(rows) - agreed,
        "result": "pass" if agreed == len(rows) else "fail",
        "vectors": rows,
        "verifier": template,
    }
    if json_out is not None:
        json_out.write_bytes((canonical(result) + "\n").encode("utf-8"))
    sys.stdout.write(summary(result))
    return 0 if result["result"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
