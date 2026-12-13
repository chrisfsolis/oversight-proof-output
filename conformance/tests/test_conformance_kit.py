# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Oversight Proof LLC
# Licensed under the Apache License, Version 2.0. See the LICENSE file included with this kit, or
# http://www.apache.org/licenses/LICENSE-2.0
"""The kit's own tests: it can fail, it fails on the right property, and its output is stable.

Standard library ``unittest`` only, so they run wherever the kit does. Every host here is
``hosts/toy_host.py``: correct by default, and broken on exactly one property by each ``--defect``.

DETERMINISM. No test passes by timing. The kit starts its second run at least one second after
the first ends, so a time stamped to the second always differs between the two; the time-zone
host's value depends only on TZ, which the kit sets; the socket host opens its socket on every run.
"""

from __future__ import annotations

import ast
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
KIT_DIR = HERE.parent
KIT = KIT_DIR / "kit.py"
TOY_HOST = HERE / "hosts" / "toy_host.py"
VECTORS = KIT_DIR / "vectors" / "producer"

#: Each defect, and the one property it must fail. No other property may fail.
OWN_PROPERTY = {
    "wall_clock": "1_same_bytes_twice",
    "time_zone": "1_same_bytes_twice",
    "socket": "2_no_network",
    "per_person_key": "3_no_per_person_key",
    "absent_optional": "4_absence_costs_nothing",
    "edit_after_manifest": "5_verifies_offline",
}
PROPERTIES = (
    "1_same_bytes_twice",
    "2_no_network",
    "3_no_per_person_key",
    "4_absence_costs_nothing",
    "5_verifies_offline",
)


def run_kit(host: list[str], *options: str) -> tuple[int, dict[str, Any], bytes, bytes]:
    """The kit's exit code, its parsed JSON, the JSON's bytes and the summary's bytes."""
    with tempfile.TemporaryDirectory() as work:
        out_json, out_text = Path(work) / "result.json", Path(work) / "summary.txt"
        done = subprocess.run(
            [
                sys.executable,
                str(KIT),
                "--json",
                str(out_json),
                "--summary",
                str(out_text),
                *options,
                "--",
                *host,
            ],
            capture_output=True,
            check=False,
        )
        raw = out_json.read_bytes() if out_json.is_file() else b""
        text = out_text.read_bytes() if out_text.is_file() else b""
    return done.returncode, (json.loads(raw) if raw else {}), raw, text


def toy(*defect: str, python_flags: tuple[str, ...] = ()) -> list[str]:
    return [sys.executable, *python_flags, str(TOY_HOST), *defect, "{envelope}", "{output}"]


class TheVectors(unittest.TestCase):
    def test_the_glob_finds_real_producer_vectors(self) -> None:
        """READS SOURCE. The vectors the kit runs exist, so no run can check nothing."""
        found = sorted(p.parent.name for p in VECTORS.glob("*/envelope.json"))
        self.assertGreaterEqual(len(found), 2, found)
        for name in found:
            self.assertTrue((VECTORS / name / "envelope.with_optional.json").is_file(), name)


class GuardB_EachBrokenHostFailsOnItsOwnProperty(unittest.TestCase):
    """CALLS CODE. Guard B: the correct host passes all five; each broken one fails exactly one."""

    def test_counter_case_the_correct_host_passes_every_property(self) -> None:
        """CALLS CODE."""
        code, result, _, _ = run_kit(toy())
        self.assertEqual(code, 0, result)
        self.assertEqual(result["result"], "pass")
        for key in PROPERTIES:
            self.assertEqual(result["properties"][key]["status"], "pass", key)
        self.assertGreaterEqual(len(result["vectors"]), 2)

    def test_each_defect_fails_its_own_property_and_no_other(self) -> None:
        """CALLS CODE."""
        for defect, own in OWN_PROPERTY.items():
            with self.subTest(defect=defect):
                code, result, _, _ = run_kit(toy("--defect", defect))
                self.assertEqual(code, 1, result)
                statuses = {k: v["status"] for k, v in result["properties"].items()}
                self.assertEqual(statuses[own], "fail", statuses)
                others = {k: s for k, s in statuses.items() if k != own}
                self.assertEqual(set(others.values()), {"pass"}, statuses)
                for vector, outcomes in result["vectors"].items():
                    self.assertEqual(outcomes[own]["status"], "fail", vector)
                    self.assertTrue(outcomes[own].get("detail"), vector)


class NetworkNotCheckedIsNeverAPass(unittest.TestCase):
    """CALLS CODE. Where the watch cannot see the host, property 2 is "not checked", never pass."""

    def test_a_host_the_watch_cannot_load_into_is_not_checked(self) -> None:
        # Python's -I ignores PYTHONPATH, so the watch never loads; the socket host still opens
        # its socket, unseen. The kit must not call that a pass.
        """CALLS CODE."""
        code, result, _, text = run_kit(toy("--defect", "socket", python_flags=("-I",)))
        status = result["properties"]["2_no_network"]["status"]
        self.assertEqual(status, "not checked on this system")
        for outcomes in result["vectors"].values():
            self.assertEqual(outcomes["2_no_network"]["status"], "not checked on this system")
        self.assertEqual(code, 0, "nothing failed, so the kit exits 0, but it did not pass 2")
        self.assertEqual(result["result"], "not checked on this system")
        self.assertIn(b"not a pass", text)

    def test_counter_case_the_same_host_with_the_watch_fails(self) -> None:
        """CALLS CODE."""
        _, result, _, _ = run_kit(toy("--defect", "socket"))
        self.assertEqual(result["properties"]["2_no_network"]["status"], "fail")


class GuardE_TheOutputIsCanonicalAndStable(unittest.TestCase):
    """CALLS CODE. Guard E: canonical JSON, and two runs give the same bytes."""

    def test_two_runs_give_byte_identical_json_and_summary(self) -> None:
        """CALLS CODE."""
        _, _, first_json, first_text = run_kit(toy("--defect", "per_person_key"))
        _, _, second_json, second_text = run_kit(toy("--defect", "per_person_key"))
        self.assertTrue(first_json)
        self.assertEqual(first_json, second_json)
        self.assertEqual(first_text, second_text)

    def test_the_json_is_in_canonical_form(self) -> None:
        """CALLS CODE. Over a result that carries details, because an outcome is the one object
        the kit builds out of sorted order ("status" before "detail"): a correct host's result has
        no detail, so a kit that stopped sorting still wrote it in sorted order (break 8 of the
        pull request that added this kit)."""
        _, result, raw, _ = run_kit(toy("--defect", "per_person_key"))
        self.assertIn(b'"detail"', raw, "no outcome carries a detail; the check would be blind")
        canonical = json.dumps(
            result, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False
        )
        self.assertEqual(raw, (canonical + "\n").encode("utf-8"))
        unsorted: list[list[str]] = []

        def keys_in_file_order(pairs: list[tuple[str, object]]) -> dict[str, object]:
            keys = [key for key, _ in pairs]
            if keys != sorted(keys):
                unsorted.append(keys)
            return dict(pairs)

        json.loads(raw, object_pairs_hook=keys_in_file_order)
        self.assertEqual(unsorted, [])

    def test_counter_case_a_reordered_rendering_is_not_canonical(self) -> None:
        """CALLS CODE."""
        _, result, raw, _ = run_kit(toy())
        reordered = json.dumps(dict(reversed(list(result.items()))), separators=(",", ":"))
        self.assertNotEqual((reordered + "\n").encode("utf-8"), raw)


class TheCommandLine(unittest.TestCase):
    """CALLS CODE. A command line the kit cannot read checks nothing and exits 2."""

    def test_a_host_without_both_placeholders_is_refused(self) -> None:
        """CALLS CODE."""
        for host in ([sys.executable, str(TOY_HOST), "{envelope}"], []):
            with self.subTest(host=host):
                code, result, _, _ = run_kit(host)
                self.assertEqual(code, 2)
                self.assertEqual(result, {})

    def test_a_host_that_cannot_be_started_is_refused(self) -> None:
        """CALLS CODE. Exit 2 and no result, not a crash and not a host that failed every
        property."""
        code, result, _, _ = run_kit([str(HERE / "no-such-host"), "{envelope}", "{output}"])
        self.assertEqual(code, 2)
        self.assertEqual(result, {})


# --- guard D, the half that runs wherever the kit does ------------------------------------------

#: Modules that reach a network. The kit and its watch import none; a broken host may.
NETWORK_MODULES = frozenset(
    {
        "socket",
        "ssl",
        "http",
        "urllib",
        "ftplib",
        "smtplib",
        "imaplib",
        "poplib",
        "xmlrpc",
        "asyncio",
        "socketserver",
        "selectors",
        "telnetlib",
        "nntplib",
        "webbrowser",
    }
)
#: The kit proper: what a host runs. Everything under conformance/ is held to the standard
#: library; these are also held to no network module and no environment read.
KIT_SOURCES = (KIT, KIT_DIR / "netwatch" / "sitecustomize.py")


def imported_modules(source: str) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module.split(".")[0])
    return names


def environment_reads(source: str) -> list[str]:
    """Every read of the environment other than copying it whole with ``dict(os.environ)`` and
    the one variable the watch is given, by line."""
    reads = []
    tree = ast.parse(source)
    copies = {
        id(node.args[0])
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "dict"
        and len(node.args) == 1
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in ("environ", "getenv", "environb"):
            if id(node) in copies:
                continue
            reads.append(f"line {node.lineno}: os.{node.attr}")
    return reads


class GuardD_TheKitIsStandalone(unittest.TestCase):
    """READS SOURCE. Guard D: standard library only, no engine, no verifier, no network module,
    no environment read beyond what the kit sets."""

    def python_files(self) -> list[Path]:
        files = sorted(p for p in KIT_DIR.rglob("*.py") if "__pycache__" not in p.parts)
        self.assertGreaterEqual(len(files), 4, files)
        return files

    def test_every_file_imports_only_the_standard_library(self) -> None:
        """READS SOURCE."""
        local = {"toy_host"}
        for path in self.python_files():
            with self.subTest(path=path.name):
                outside = imported_modules(path.read_text("utf-8")) - set(sys.stdlib_module_names)
                self.assertEqual(outside - local, set())

    def test_nothing_imports_the_engine_or_a_verifier(self) -> None:
        """READS SOURCE."""
        for path in self.python_files():
            with self.subTest(path=path.name):
                names = imported_modules(path.read_text("utf-8"))
                self.assertFalse(names & {"oversight_proof", "verify", "kit_verify"}, names)

    def test_the_kit_imports_no_network_module(self) -> None:
        """READS SOURCE."""
        for path in KIT_SOURCES:
            with self.subTest(path=path.name):
                self.assertFalse(imported_modules(path.read_text("utf-8")) & NETWORK_MODULES)

    def test_the_kit_reads_no_environment_beyond_what_it_sets(self) -> None:
        """READS SOURCE."""
        self.assertEqual(environment_reads(KIT.read_text("utf-8")), [])
        watch = (KIT_DIR / "netwatch" / "sitecustomize.py").read_text("utf-8")
        reads = environment_reads(watch)
        self.assertEqual(len(reads), 1, reads)
        self.assertIn("os.environ.get(_LOG_VARIABLE)", watch)

    def test_counter_case_each_check_sees_what_it_looks_for(self) -> None:
        """READS SOURCE."""
        self.assertIn("socket", imported_modules("import socket\nfrom urllib import request\n"))
        self.assertIn("oversight_proof", imported_modules("from oversight_proof.core import x\n"))
        self.assertEqual(environment_reads("import os\nx = dict(os.environ)\n"), [])
        self.assertEqual(len(environment_reads("import os\nx = os.environ.get('HOME')\n")), 1)
        self.assertEqual(len(environment_reads("import os\nx = os.getenv('HOME')\n")), 1)


if __name__ == "__main__":
    unittest.main()
