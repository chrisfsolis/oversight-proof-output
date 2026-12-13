#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Oversight Proof LLC
# Licensed under the Apache License, Version 2.0. See the LICENSE file included with this kit, or
# http://www.apache.org/licenses/LICENSE-2.0
"""The OversightProof conformance kit: five properties a host embedding the engine must hold.

A HOST is any program that turns a snapshot envelope file into an evidence packet directory. You
give the kit the host's command line, with ``{envelope}`` and ``{output}`` where the two paths go,
and the kit runs it over every producer vector and reports, per property and per vector, ``pass``,
``fail`` or ``not checked on this system``:

  1. same bytes twice    -- two runs over the same envelope give byte-identical packets, though the
                            second runs at least one second later, from another working folder,
                            with another temporary folder, time zone, locale and PYTHONHASHSEED;
  2. no network          -- no run opens a network socket or looks up a host name;
  3. no per-person key   -- no JSON member and no CSV column in the packet is a key that names a
                            person the decision was about (a consumer, an applicant, a patient...);
  4. absence costs nothing -- the packet built without an optional input holds no file and no JSON
                            member that the packet built with it lacks;
  5. verifies offline    -- a reference verifier, run as its own process, passes the packet.

The kit uses nothing but the Python standard library (3.11 or newer), imports nothing from the
engine or from any verifier, runs the host with no shell, and uses no network itself. Its result is
canonical JSON (keys sorted, no spaces, UTF-8) plus a plain-text summary; two runs over the same
host give the same bytes. See README.md beside this file for what each property does and does not
catch.

Usage:
    python kit.py [--verifier PATH] [--vectors DIR] [--json FILE] [--summary FILE] -- HOST ARGV...
Exit code: 0 when no property failed, 1 when one did, 2 when the command line is wrong.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

KIT_VERSION = "1"
HERE = Path(__file__).resolve().parent
DEFAULT_VECTORS = HERE / "vectors" / "producer"
NET_WATCH_DIR = HERE / "netwatch"
NET_LOG_VARIABLE = "OVERSIGHT_CONFORMANCE_NET_LOG"
MANIFEST_NAME = "integrity_manifest.json"

PASS = "pass"
FAIL = "fail"
NOT_CHECKED = "not checked on this system"

#: The five properties, in order, by the key the JSON result uses for each.
PROPERTIES: tuple[tuple[str, str], ...] = (
    ("1_same_bytes_twice", "same input, byte-identical packet twice"),
    ("2_no_network", "no network in the paths the host runs"),
    ("3_no_per_person_key", "no per-person key in anything emitted"),
    ("4_absence_costs_nothing", "an absent optional input costs nothing"),
    ("5_verifies_offline", "the packet verifies offline"),
)

# --- property 1: what changes between the two runs ---------------------------------------------
# The working folder and the temporary folder are a fresh pair of folders for each run. The rest
# is set here. TZ is POSIX form, which Windows' C runtime reads too: "KIT-11" is eleven hours ahead
# of UTC, so a local hour, a local date near midnight and a local offset all differ. The two
# locales are the two every glibc system has; on Windows they change nothing.
VARIATIONS: tuple[dict[str, str], ...] = (
    {"TZ": "UTC0", "LC_ALL": "C", "LANG": "C", "PYTHONHASHSEED": "1"},
    {"TZ": "KIT-11", "LC_ALL": "C.UTF-8", "LANG": "C.UTF-8", "PYTHONHASHSEED": "2"},
)
#: The two runs start at least this far apart, so a time stamped to the second differs.
SECONDS_APART = 1.0
_TEMP_VARIABLES = ("TMPDIR", "TEMP", "TMP")

# --- property 3: what a per-person key is ------------------------------------------------------
# A key names a person the decision was ABOUT when its words name such a person and an identifier,
# or when it is one of the identifiers that is a person on its own. Words are split on anything
# that is not a letter, so `consumer_id` is {consumer, id} and `addressed_at` is not `address`.
# The reviewer is not on the list: who reviewed is the record the product exists to keep.
PERSON_WORDS = frozenset(
    "applicant beneficiary borrower candidate citizen claimant consumer customer employee household"
    " insured member patient person policyholder student tenant user worker".split()
)
IDENTIFIER_WORDS = frozenset("address dob email id ids key name number phone ref ssn".split())
PERSON_KEYS = frozenset(
    {
        "cookie_id",
        "data_subject_id",
        "date_of_birth",
        "device_id",
        "email",
        "email_address",
        "ip",
        "ip_address",
        "national_id",
        "phone",
        "phone_number",
        "ssn",
    }
)

# --- property 4: the optional inputs ------------------------------------------------------------
#: Each producer vector holds the envelope twice: without any optional input, and with one or more.
ENVELOPE_WITHOUT = "envelope.json"
ENVELOPE_WITH = "envelope.with_optional.json"


class UsageError(ValueError):
    """The command line cannot be read; nothing was checked."""


@dataclass
class Run:
    """One run of the host: its packet folder (None if it made none) and what the watch saw."""

    exit_code: int
    packet: Path | None
    watched: bool
    network: list[str] = field(default_factory=list)


@dataclass
class Outcome:
    status: str
    detail: str = ""

    def as_json(self) -> dict[str, str]:
        out = {"status": self.status}
        if self.detail:
            out["detail"] = self.detail
        return out


# --- canonical output ----------------------------------------------------------------------------


def canonical(value: Any) -> str:
    """Keys sorted, no spaces, UTF-8 kept, no NaN: the same text for the same value, always."""
    return json.dumps(
        value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    )


# --- running the host ---------------------------------------------------------------------------


def host_argv(template: list[str], envelope: Path, output: Path) -> list[str]:
    return [
        part.replace("{envelope}", str(envelope)).replace("{output}", str(output))
        for part in template
    ]


def run_environment(variation: dict[str, str], temp: Path, net_log: Path) -> dict[str, str]:
    """The host's environment: this process's, with the variation, the temporary folder and the
    network watch set. The watch is a ``sitecustomize`` module put first on ``PYTHONPATH``."""
    env = dict(os.environ)
    env.update(variation)
    for name in _TEMP_VARIABLES:
        env[name] = str(temp)
    path = [str(NET_WATCH_DIR)]
    if env.get("PYTHONPATH"):
        path.append(env["PYTHONPATH"])
    env["PYTHONPATH"] = os.pathsep.join(path)
    env[NET_LOG_VARIABLE] = str(net_log)
    return env


def run_host(template: list[str], envelope: Path, work: Path, variation: dict[str, str]) -> Run:
    """Run the host once, in a fresh working folder under ``work``, and read what it did."""
    cwd, temp, inputs = work / "cwd", work / "tmp", work / "in"
    for folder in (cwd, temp, inputs):
        folder.mkdir(parents=True)
    source = inputs / "envelope.json"
    shutil.copyfile(envelope, source)
    output = work / "out" / "packet"
    net_log = work / "net.log"
    net_log.write_bytes(b"")
    done = subprocess.run(
        host_argv(template, source, output),
        cwd=cwd,
        env=run_environment(variation, temp, net_log),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    watched, network = read_net_log(net_log)
    packet = output if done.returncode == 0 and output.is_dir() else None
    return Run(done.returncode, packet, watched, network)


def read_net_log(path: Path) -> tuple[bool, list[str]]:
    """Whether any process of the host loaded the watch, and the network events it recorded."""
    watched = False
    events: set[str] = set()
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line == "loaded":
            watched = True
        elif line.startswith("network "):
            events.add(line.removeprefix("network "))
    return watched, sorted(events)


# --- reading a packet ---------------------------------------------------------------------------


def packet_files(packet: Path) -> dict[str, Path]:
    """Every regular file under ``packet``, by its "/"-separated path. Links are not followed."""
    found: dict[str, Path] = {}
    for dirpath, dirnames, filenames in os.walk(packet):
        dirnames.sort()
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if path.is_file() and not path.is_symlink():
                found[path.relative_to(packet).as_posix()] = path
    return found


def json_members(value: Any, prefix: tuple[str, ...] = ()) -> Iterator[tuple[str, ...]]:
    """The path of every object member in ``value``; an array's elements share the path "[]"."""
    if isinstance(value, dict):
        for key, child in value.items():
            yield (*prefix, str(key))
            yield from json_members(child, (*prefix, str(key)))
    elif isinstance(value, list):
        for child in value:
            yield from json_members(child, (*prefix, "[]"))


def read_json(path: Path) -> Any:
    return json.loads(path.read_bytes().decode("utf-8"))


def is_per_person_key(key: str) -> bool:
    words = set(re.split(r"[^a-z]+", key.lower())) - {""}
    return key.lower() in PERSON_KEYS or bool(words & PERSON_WORDS and words & IDENTIFIER_WORDS)


def csv_header(path: Path) -> list[str]:
    import csv
    import io

    text = path.read_bytes().decode("utf-8-sig")
    return next(csv.reader(io.StringIO(text)), [])


# --- the five checks ----------------------------------------------------------------------------


def check_same_bytes(first: Run, second: Run) -> Outcome:
    assert first.packet is not None and second.packet is not None
    a, b = packet_files(first.packet), packet_files(second.packet)
    differ = sorted(
        [f"only in the first run: {p}" for p in set(a) - set(b)]
        + [f"only in the second run: {p}" for p in set(b) - set(a)]
        + [f"bytes differ: {p}" for p in set(a) & set(b) if a[p].read_bytes() != b[p].read_bytes()]
    )
    if differ:
        return Outcome(FAIL, "; ".join(differ))
    return Outcome(PASS)


def check_no_network(runs: list[Run]) -> Outcome:
    events = sorted({event for run in runs for event in run.network})
    if events:
        return Outcome(FAIL, "the host used the network: " + "; ".join(events))
    if not all(run.watched for run in runs):
        return Outcome(
            NOT_CHECKED,
            "no process of the host loaded the network watch, which loads only into a Python "
            "process that reads PYTHONPATH and runs site; see README.md",
        )
    return Outcome(PASS)


def check_no_person_key(run: Run) -> Outcome:
    assert run.packet is not None
    found: list[str] = []
    for rel, path in packet_files(run.packet).items():
        if rel.lower().endswith(".json"):
            try:
                value = read_json(path)
            except (UnicodeDecodeError, ValueError):
                found.append(f"{rel}: not readable as JSON, so not checked")
                continue
            keys = {member[-1] for member in json_members(value)}
        elif rel.lower().endswith(".csv"):
            try:
                keys = set(csv_header(path))
            except (UnicodeDecodeError, ValueError):
                found.append(f"{rel}: not readable as CSV, so not checked")
                continue
        else:
            continue
        found += [f"{rel}: {key}" for key in sorted(keys) if is_per_person_key(key)]
    if found:
        return Outcome(FAIL, "; ".join(sorted(found)))
    return Outcome(PASS)


def check_absence(without: Run, with_optional: Run) -> Outcome:
    if with_optional.packet is None:
        return Outcome(
            FAIL, f"the host made no packet from {ENVELOPE_WITH} (exit {with_optional.exit_code})"
        )
    assert without.packet is not None
    a, b = packet_files(without.packet), packet_files(with_optional.packet)
    found = [f"a file only when the input is absent: {p}" for p in sorted(set(a) - set(b))]
    for rel in sorted(set(a) & set(b)):
        if not rel.lower().endswith(".json"):
            continue
        try:
            members_a = set(json_members(read_json(a[rel])))
            members_b = set(json_members(read_json(b[rel])))
        except (UnicodeDecodeError, ValueError):
            found.append(f"{rel}: not readable as JSON in both packets, so not compared")
            continue
        found += [
            f"a member only when the input is absent: {rel} " + "/".join(member)
            for member in sorted(members_a - members_b)
        ]
    if found:
        return Outcome(FAIL, "; ".join(found))
    return Outcome(PASS)


def check_verifies(run: Run, verifier: Path | None, work: Path) -> Outcome:
    """Wrap the packet as a kit -- ``packet/`` beside a ``provenance.json`` naming the manifest's
    own root -- and run the verifier over it as a separate process."""
    assert run.packet is not None
    if verifier is None:
        return Outcome(NOT_CHECKED, "no reference verifier was found; pass --verifier")
    manifest = run.packet / MANIFEST_NAME
    try:
        root = read_json(manifest).get("root_hash")
    except (OSError, UnicodeDecodeError, ValueError, AttributeError):
        return Outcome(FAIL, f"the packet has no readable {MANIFEST_NAME}")
    if not isinstance(root, str):
        return Outcome(FAIL, f"{MANIFEST_NAME} records no root_hash")
    kit = work / "kit"
    shutil.copytree(run.packet, kit / "packet")
    provenance = {"expected_manifest_root_hash": root, "packet_dir": "packet", "redacted_files": []}
    (kit / "provenance.json").write_text(canonical(provenance) + "\n", encoding="utf-8")
    argv = [sys.executable, str(verifier)] if verifier.suffix == ".py" else [str(verifier)]
    done = subprocess.run(
        [*argv, str(kit)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    if done.returncode == 0:
        return Outcome(PASS)
    if done.returncode == 1:
        return Outcome(FAIL, "the verifier failed the packet")
    return Outcome(FAIL, f"the verifier exited {done.returncode}, neither pass (0) nor fail (1)")


# --- one vector, all five -----------------------------------------------------------------------


def wait_until(deadline: float) -> None:
    while (left := deadline - time.monotonic()) > 0:
        time.sleep(left)


def check_vector(
    template: list[str], vector: Path, verifier: Path | None, scratch: Path
) -> dict[str, Outcome]:
    without = vector / ENVELOPE_WITHOUT
    with_optional = vector / ENVELOPE_WITH
    first = run_host(template, without, scratch / "run1", VARIATIONS[0])
    wait_until(time.monotonic() + SECONDS_APART)
    second = run_host(template, without, scratch / "run2", VARIATIONS[1])
    third = run_host(template, with_optional, scratch / "run3", VARIATIONS[0])
    if first.packet is None or second.packet is None:
        failed = first if first.packet is None else second
        detail = f"the host made no packet from {ENVELOPE_WITHOUT} (exit {failed.exit_code})"
        return {key: Outcome(FAIL, detail) for key, _ in PROPERTIES}
    return {
        "1_same_bytes_twice": check_same_bytes(first, second),
        "2_no_network": check_no_network([first, second, third]),
        "3_no_per_person_key": check_no_person_key(first),
        "4_absence_costs_nothing": check_absence(first, third),
        "5_verifies_offline": check_verifies(first, verifier, scratch / "verify"),
    }


def overall(statuses: list[str]) -> str:
    if FAIL in statuses:
        return FAIL
    if NOT_CHECKED in statuses:
        return NOT_CHECKED
    return PASS


def find_vectors(folder: Path) -> list[Path]:
    vectors = sorted(p.parent for p in folder.glob(f"*/{ENVELOPE_WITHOUT}"))
    if not vectors:
        raise UsageError(
            f"no producer vectors under {folder}: each is a folder holding "
            f"{ENVELOPE_WITHOUT} and {ENVELOPE_WITH}"
        )
    for vector in vectors:
        if not (vector / ENVELOPE_WITH).is_file():
            raise UsageError(f"producer vector {vector.name} has no {ENVELOPE_WITH}")
    return vectors


def default_verifier() -> Path | None:
    """``kit/verify.py`` beside this folder in the engine's repository, ``verify.py`` at the top of
    the public one."""
    for candidate in (HERE.parent / "kit" / "verify.py", HERE.parent / "verify.py"):
        if candidate.is_file():
            return candidate
    return None


def run_kit(
    template: list[str], vectors: list[Path], verifier: Path | None, verifier_label: str
) -> dict[str, Any]:
    results: dict[str, dict[str, Outcome]] = {}
    with tempfile.TemporaryDirectory(prefix="conformance-") as scratch:
        for number, vector in enumerate(vectors):
            results[vector.name] = check_vector(
                template, vector, verifier, Path(scratch) / f"v{number}"
            )
    properties = {
        key: {"name": name, "status": overall([results[v][key].status for v in results])}
        for key, name in PROPERTIES
    }
    return {
        "conformance_kit": KIT_VERSION,
        "host": template,
        "properties": properties,
        "result": overall([p["status"] for p in properties.values()]),
        "vectors": {
            name: {key: outcome.as_json() for key, outcome in outcomes.items()}
            for name, outcomes in results.items()
        },
        "verifier": verifier_label,
    }


def summary(result: dict[str, Any]) -> str:
    lines = [
        f"OversightProof conformance kit {result['conformance_kit']}",
        "host: " + " ".join(result["host"]),
        f"verifier: {result['verifier']}",
        "",
    ]
    for key, name in PROPERTIES:
        lines.append(f"{key[0]}. {name}: {result['properties'][key]['status']}")
        for vector, outcomes in result["vectors"].items():
            outcome = outcomes[key]
            line = f"     {vector}: {outcome['status']}"
            if "detail" in outcome:
                line += f" -- {outcome['detail']}"
            lines.append(line)
    lines += ["", f"result: {result['result'].upper()}"]
    if any(p["status"] == NOT_CHECKED for p in result["properties"].values()):
        lines.append("A property not checked on this system is not a pass. README.md says why.")
    return "\n".join(lines) + "\n"


# --- command line --------------------------------------------------------------------------------

_USAGE = (
    "usage: python kit.py [--verifier PATH] [--vectors DIR] [--json FILE] [--summary FILE] "
    "-- HOST ARGV (with {envelope} and {output})"
)


def parse_args(argv: list[str]) -> dict[str, Any]:
    if "--" not in argv:
        raise UsageError("give the host's command after --")
    split = argv.index("--")
    options, template = argv[:split], argv[split + 1 :]
    if not template:
        raise UsageError("the host's command after -- is empty")
    for placeholder in ("{envelope}", "{output}"):
        if not any(placeholder in part for part in template):
            raise UsageError(f"the host's command must name {placeholder}")
    parsed: dict[str, Any] = {
        "template": template,
        "verifier": None,
        "vectors": DEFAULT_VECTORS,
        "json": None,
        "summary": None,
    }
    while options:
        option = options.pop(0)
        if option not in ("--verifier", "--vectors", "--json", "--summary"):
            raise UsageError(f"unknown option {option!r}")
        if not options:
            raise UsageError(f"{option} needs a value")
        parsed[option.removeprefix("--")] = Path(options.pop(0))
    return parsed


def main(argv: list[str]) -> int:
    try:
        args = parse_args(argv[1:])
        vectors = find_vectors(args["vectors"])
        verifier: Path | None = args["verifier"]
        if verifier is not None and not verifier.is_file():
            raise UsageError(f"--verifier names no file: {verifier}")
    except UsageError as exc:
        print(f"kit.py: {exc}", file=sys.stderr)
        print(_USAGE, file=sys.stderr)
        return 2
    label = str(verifier) if verifier is not None else "default"
    if verifier is None:
        verifier = default_verifier()
        if verifier is not None:
            label = f"default ({verifier.relative_to(HERE.parent).as_posix()})"
    try:
        result = run_kit(args["template"], vectors, verifier, label)
    except OSError as exc:
        print(f"kit.py: cannot run the host or the verifier: {exc}", file=sys.stderr)
        return 2
    text = summary(result)
    if args["json"] is not None:
        args["json"].write_bytes((canonical(result) + "\n").encode("utf-8"))
    if args["summary"] is not None:
        args["summary"].write_bytes(text.encode("utf-8"))
    sys.stdout.write(text)
    return 1 if result["result"] == FAIL else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
