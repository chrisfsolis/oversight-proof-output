# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Oversight Proof LLC
# Licensed under the Apache License, Version 2.0. See the LICENSE file in this repository, or
# http://www.apache.org/licenses/LICENSE-2.0
"""CALLS CODE and READS SOURCE. The GitHub Action (``action.yml``) passes a kit that verifies and
fails the job on one that does not.

Run from the top of the repository, with nothing installed:

    python -m unittest discover -s tests -v

``ActionRuns`` (CALLS CODE) lifts the action's one ``run:`` script out of ``action.yml`` and runs
it with bash, as the runner does, with the inputs in the environment the action gives it and
``verify.py`` beside it: on the reference kit, on it with the right and a wrong root received
separately, on a copy with one byte changed, and on a folder that does not exist. The exit code,
the ``result`` and ``root`` outputs and the report printed are all held to ``verify.py``'s own.
The ``actions/setup-python`` step is the runner's to make; here the Python running this test
stands in for it.

``ActionSource`` (READS SOURCE) holds what a run cannot show: the only action used is
``actions/setup-python`` pinned by full commit SHA; the Python it asks for is one the public CI
tests ``verify.py`` on; nothing in the script fetches or installs anything; and the inputs reach
the script only through its environment, never pasted into its text.

Deterministic: the committed reference kit, one fixed byte change, literals; nothing is timed.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import kitcases  # noqa: E402

VERIFIER = kitcases.load_verifier()
#: The reference kit's root, as its own provenance.json records it (read, not pinned, so the
#: sample's root is bound in one place).
REFERENCE_ROOT: str = json.loads((kitcases.reference_kit() / kitcases.PROVENANCE).read_bytes())[
    "expected_manifest_root_hash"
]
_SHA_PIN = re.compile(r"^\s*(?:-\s+)?uses:\s+([\w.-]+/[\w.-]+)@([0-9a-f]{40})\s+#\s+v\d")


def action_yml() -> Path:
    """The action under test: ``$ACTION_YML``, else ``action.yml`` at the top of the public
    repository, else ``kit/action/action.yml`` in the repository it is staged from."""
    named = os.environ.get("ACTION_YML")
    if named:
        return Path(named).resolve()
    for candidate in (
        Path(__file__).resolve().parent.parent / "action.yml",
        kitcases.repository_root() / "kit" / "action" / "action.yml",
    ):
        if candidate.is_file():
            return candidate
    raise FileNotFoundError("no action.yml found; set ACTION_YML to the action to test")


def public_ci() -> Path:
    """The public CI workflow, at ``.github/workflows/ci.yml`` beside this tests folder."""
    path = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "ci.yml"
    if not path.is_file():
        raise FileNotFoundError(f"no public CI workflow at {path}")
    return path


def bash() -> str:
    """bash, as GitHub's runners give it: Git's own bash on Windows."""
    if sys.platform == "win32":
        for candidate in (
            Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Git" / "bin" / "bash.exe",
            Path(r"C:\Program Files\Git\bin\bash.exe"),
        ):
            if candidate.is_file():
                return str(candidate)
        raise FileNotFoundError("Git's bash.exe was not found; the action's script needs bash")
    found = shutil.which("bash")
    if not found:
        raise FileNotFoundError("bash was not found; the action's script needs bash")
    return found


def run_script(text: str) -> str:
    """The ``run:`` block of the step whose id is ``verify``, with its indentation removed."""
    lines = text.splitlines()
    start = lines.index("    - id: verify")
    for number in range(start + 1, len(lines)):
        if lines[number] == "      run: |":
            break
    else:
        raise AssertionError("the verify step has no 'run: |' block")
    body = []
    for line in lines[number + 1 :]:
        if line.strip() and not line.startswith(" " * 8):
            break
        body.append(line[8:])
    while body and not body[-1].strip():
        body.pop()
    assert body, "the verify step's run block is empty"
    return "\n".join(body) + "\n"


class Run:
    def __init__(self, code: int, stdout: str, outputs: dict[str, str]) -> None:
        self.code = code
        self.stdout = stdout
        self.outputs = outputs


def run_action(kit: Path, expect_root: str = "") -> Run:
    """The action's script, run as the runner runs it."""
    script = run_script(action_yml().read_text(encoding="utf-8"))
    work = Path(tempfile.mkdtemp(prefix="action-"))
    try:
        (work / "step.sh").write_bytes(script.encode("utf-8"))
        output = work / "github_output"
        output.write_bytes(b"")
        env = dict(os.environ)
        env.update(
            KIT_PATH=str(kit),
            EXPECT_ROOT=expect_root,
            PYTHON=sys.executable,
            VERIFY_PY=str(kitcases.verify_py()),
            GITHUB_OUTPUT=output.as_posix(),
        )
        proc = subprocess.run(
            [
                bash(),
                "--noprofile",
                "--norc",
                "-e",
                "-o",
                "pipefail",
                (work / "step.sh").as_posix(),
            ],
            capture_output=True,
            env=env,
            timeout=600,
            check=False,
        )
        outputs = {}
        for line in output.read_bytes().decode("utf-8").splitlines():
            key, _, value = line.partition("=")
            outputs[key] = value
        return Run(proc.returncode, proc.stdout.decode("utf-8", "replace"), outputs)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def verify_py_says(kit: Path, *args: str) -> tuple[int | None, str, str]:
    """verify.py's exit code, report and --json recomputed root for the same arguments."""
    plain = kitcases.run_in_process(VERIFIER, kit, *args)
    as_json = kitcases.run_in_process(VERIFIER, kit, *args, "--json")
    root: str = json.loads(as_json.stdout).get("recomputed_root") or ""
    return plain.code, plain.stdout, root


class ActionRuns(unittest.TestCase):
    """CALLS CODE: the action's script on kits that verify and kits that do not."""

    def setUp(self) -> None:
        self.base = Path(tempfile.mkdtemp(prefix="action-kits-"))

    def tearDown(self) -> None:
        shutil.rmtree(self.base, ignore_errors=True)

    def assert_same_as_verify_py(self, run: Run, kit: Path, *args: str) -> None:
        code, report, root = verify_py_says(kit, *args)
        self.assertEqual(run.outputs.get("root"), root)
        self.assertIn(report.replace("\r\n", "\n"), run.stdout.replace("\r\n", "\n"))
        self.assertEqual(run.outputs.get("result"), "PASS" if code == 0 else "FAIL")

    def test_the_reference_kit_passes(self) -> None:
        """CALLS CODE. PASS, exit 0, and the kit's own root."""
        kit = kitcases.reference_kit()
        run = run_action(kit)
        self.assertEqual(run.code, 0, run.stdout)
        self.assertEqual(run.outputs, {"result": "PASS", "root": REFERENCE_ROOT})
        self.assert_same_as_verify_py(run, kit)

    def test_the_right_root_received_separately_passes(self) -> None:
        """CALLS CODE. PASS with --expect-root."""
        kit = kitcases.reference_kit()
        run = run_action(kit, REFERENCE_ROOT)
        self.assertEqual(run.code, 0, run.stdout)
        self.assertEqual(run.outputs, {"result": "PASS", "root": REFERENCE_ROOT})
        self.assert_same_as_verify_py(run, kit, "--expect-root", REFERENCE_ROOT)

    def test_a_wrong_root_received_separately_fails_the_job(self) -> None:
        """CALLS CODE. FAIL, and the job fails."""
        kit = kitcases.reference_kit()
        wrong = "0" * 64
        run = run_action(kit, wrong)
        self.assertNotEqual(run.code, 0, run.stdout)
        self.assertEqual(run.outputs.get("result"), "FAIL")
        self.assert_same_as_verify_py(run, kit, "--expect-root", wrong)

    def test_a_tampered_copy_fails_the_job(self) -> None:
        """CALLS CODE. One changed byte: FAIL, and the job fails."""
        kit = kitcases.fresh_kit(self.base)
        manifest = kitcases.load_manifest(kit)
        target = kit / "packet" / manifest["files"][0]["path"]
        data = bytearray(target.read_bytes())
        data[0] ^= 0x01
        target.write_bytes(bytes(data))
        run = run_action(kit)
        self.assertNotEqual(run.code, 0, run.stdout)
        self.assertEqual(run.outputs.get("result"), "FAIL")
        self.assertIn(kitcases.FAIL_HEADLINE, run.stdout)
        self.assert_same_as_verify_py(run, kit)
        self.assertNotEqual(run.outputs.get("root"), REFERENCE_ROOT)

    def test_a_missing_folder_fails_the_job(self) -> None:
        """CALLS CODE. No kit: FAIL, an empty root, the job fails."""
        kit = self.base / "no-such-kit"
        run = run_action(kit)
        self.assertNotEqual(run.code, 0, run.stdout)
        self.assertEqual(run.outputs, {"result": "FAIL", "root": ""})


class ActionSource(unittest.TestCase):
    """READS SOURCE: what the action uses, asks for and does, read from action.yml."""

    def setUp(self) -> None:
        self.text = action_yml().read_text(encoding="utf-8")

    def test_the_only_action_used_is_setup_python_pinned_by_sha(self) -> None:
        """READS SOURCE. One `uses:`, by SHA."""
        uses = [line for line in self.text.splitlines() if re.match(r"^\s*(-\s+)?uses:", line)]
        self.assertEqual(len(uses), 1, uses)
        match = _SHA_PIN.match(uses[0])
        self.assertIsNotNone(match, f"not pinned by full commit SHA with its version: {uses[0]}")
        assert match is not None
        self.assertEqual(match.group(1), "actions/setup-python")

    def test_the_python_asked_for_is_one_the_public_ci_tests(self) -> None:
        """READS SOURCE. In ci.yml's matrix."""
        asked = re.findall(r'^\s+python-version:\s+"(3\.\d+)"\s*$', self.text, re.MULTILINE)
        self.assertEqual(len(asked), 1, asked)
        ci = public_ci().read_text(encoding="utf-8")
        tested = re.search(r"python-version:\s*\[([^\]]*)\]", ci)
        self.assertIsNotNone(tested, "no python-version matrix in the public CI")
        assert tested is not None
        versions = re.findall(r'"(3\.\d+)"', tested.group(1))
        self.assertTrue(versions, "the public CI's python-version matrix is empty")
        self.assertIn(asked[0], versions)

    def test_the_script_fetches_and_installs_nothing(self) -> None:
        """READS SOURCE. No download or install word."""
        script = run_script(self.text)
        for word in (
            r"curl",
            r"wget",
            r"pip",
            r"https?:",
            r"git",
            r"npm",
            r"npx",
            r"Invoke-WebRequest",
            r"urllib",
            r"http\.client",
            r"socket",
            r"nc",
            r"ssh",
            r"scp",
            r"apt",
            r"brew",
        ):
            found = re.search(rf"(?<![\w-]){word}(?![\w-])", script)
            self.assertIsNone(found, f"the action's script mentions {word!r}")

    def test_inputs_reach_the_script_only_through_its_environment(self) -> None:
        """READS SOURCE. No ${{ }} in run."""
        script = run_script(self.text)
        self.assertNotIn("${{", script)
        for line in (
            "KIT_PATH: ${{ inputs.kit-path }}",
            "EXPECT_ROOT: ${{ inputs.expect-root }}",
            "VERIFY_PY: ${{ github.action_path }}/verify.py",
        ):
            self.assertIn(line, self.text)

    def test_the_contract(self) -> None:
        """READS SOURCE. Composite; kit-path required, expect-root optional."""
        self.assertIn("  using: composite\n", self.text)
        for block in ("  kit-path:\n", "  expect-root:\n", "  result:\n", "  root:\n"):
            self.assertIn(block, self.text)
        kit_path = self.text.split("  kit-path:\n", 1)[1].split("\n  expect-root:", 1)[0]
        expect = self.text.split("  expect-root:\n", 1)[1].split("\noutputs:", 1)[0]
        self.assertIn("required: true", kit_path)
        self.assertIn("required: false", expect)


if __name__ == "__main__":
    unittest.main()
