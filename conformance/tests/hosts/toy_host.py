#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Oversight Proof LLC
# Licensed under the Apache License, Version 2.0. See the LICENSE file included with this kit, or
# http://www.apache.org/licenses/LICENSE-2.0
"""A small host the kit's own tests run: correct by default, and broken on purpose on request.

It turns an envelope into a three-file packet -- the envelope, a report and a summary -- and writes
an integrity manifest over them by docs/v1/integrity_manifest_spec.md (version 1: the chain and the
root, no header fingerprint). It imports nothing from the engine. With no ``--defect`` it holds all
five properties; each defect breaks exactly one:

  wall_clock           stamps the time it ran into the report           (property 1)
  time_zone            writes the local hour of a fixed instant         (property 1)
  socket               opens a network socket and closes it unused      (property 2)
  per_person_key       writes a consumer_id beside each decision        (property 3)
  absent_optional      writes "not supplied" when an optional input is  (property 4)
                       absent
  edit_after_manifest  changes the summary after the manifest is written (property 5)

Usage: python toy_host.py [--defect NAME] ENVELOPE OUTPUT
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

DEFECTS = (
    "wall_clock",
    "time_zone",
    "socket",
    "per_person_key",
    "absent_optional",
    "edit_after_manifest",
)
#: The optional inputs, as the envelope carries them.
OPTIONAL_KEYS = ("assessment_claims", "appeal_records", "optout_records", "corroboration_records")
GENESIS = hashlib.sha256(b"OEA-GENESIS-v1").hexdigest()
MANIFEST = "integrity_manifest.json"


def content_hash(value: Any) -> str:
    # The spec's canonical form. The toy host hashes only paths and hex digests, none of them
    # shaped like a timestamp, so it needs no timestamp normalization.
    text = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def manifest(packet: Path, as_of: str) -> dict[str, Any]:
    paths = sorted(
        p.relative_to(packet).as_posix()
        for p in packet.rglob("*")
        if p.is_file() and p.relative_to(packet).as_posix() != MANIFEST
    )
    files, records, prev = [], [], GENESIS
    for index, path in enumerate(paths):
        digest = hashlib.sha256((packet / path).read_bytes()).hexdigest()
        content = content_hash({"sha256": digest})
        link = content_hash(
            {"content_hash": content, "index": index, "prev_hash": prev, "record_id": path}
        )
        files.append({"path": path, "sha256": digest})
        records.append(
            {
                "content_hash": content,
                "index": index,
                "link_hash": link,
                "prev_hash": prev,
                "record_id": path,
            }
        )
        prev = link
    return {
        "as_of": as_of,
        "genesis": GENESIS,
        "root_hash": prev,
        "record_count": len(files),
        "files": files,
        "records": records,
        "note": "toy host: a SHA-256 chain over every other file in the packet",
    }


def write_json(path: Path, value: Any) -> None:
    path.write_bytes((json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))


def build(envelope_path: Path, out: Path, defect: str | None) -> None:
    envelope = json.loads(envelope_path.read_bytes().decode("utf-8"))
    out.mkdir(parents=True)
    (out / "snapshot_envelope.json").write_bytes(envelope_path.read_bytes())

    decisions = envelope.get("decision_log", [])
    report: dict[str, Any] = {
        "as_of": envelope.get("as_of"),
        "decisions": [
            {"decision_id": d.get("decision_id"), "reviewer_id": d.get("reviewer_id")}
            for d in decisions
        ],
    }
    for key in OPTIONAL_KEYS:
        if key in envelope:
            block = envelope[key]
            records = (
                next((v for v in block.values() if isinstance(v, list)), [])
                if isinstance(block, dict)
                else block
            )
            report[key] = {"count": len(records)}
        elif defect == "absent_optional":
            report[key] = {"status": "not supplied"}
    if defect == "wall_clock":
        report["generated_at"] = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    if defect == "time_zone":
        report["local_hour_of_the_epoch"] = time.localtime(0).tm_hour
    if defect == "per_person_key":
        for number, row in enumerate(report["decisions"], start=1):
            row["consumer_id"] = f"C-{number:04d}"
    if defect == "socket":
        import socket

        socket.socket(socket.AF_INET, socket.SOCK_STREAM).close()
    write_json(out / "report.json", report)
    (out / "summary.txt").write_bytes(f"{len(decisions)} decisions.\n".encode())

    write_json(out / MANIFEST, manifest(out, str(envelope.get("as_of", ""))))
    if defect == "edit_after_manifest":
        with open(out / "summary.txt", "ab") as handle:
            handle.write(b"Edited after the manifest was written.\n")


def main(argv: list[str]) -> int:
    args = argv[1:]
    defect = None
    if args[:1] == ["--defect"]:
        defect = args[1]
        if defect not in DEFECTS:
            print(f"toy_host.py: unknown defect {defect!r}", file=sys.stderr)
            return 2
        args = args[2:]
    if len(args) != 2:
        print("usage: python toy_host.py [--defect NAME] ENVELOPE OUTPUT", file=sys.stderr)
        return 2
    build(Path(args[0]), Path(args[1]), defect)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
