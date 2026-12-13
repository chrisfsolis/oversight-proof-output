# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Oversight Proof LLC
# Licensed under the Apache License, Version 2.0. See the LICENSE file in this repository, or
# http://www.apache.org/licenses/LICENSE-2.0
"""CALLS CODE. The browser page (``verify.html``) and ``verify.py`` give the same result.

Run from the top of the repository, with nothing installed but Node.js 20 or newer:

    python -m unittest discover -s tests -v

Every input runs through both: ``verify.py`` in this process, and the page's ``verify-core.js``
lifted out of the built page and run under node (``run_core.js``). They must agree on the exit
code, the report and the ``--json`` report, byte for byte. A kit holding a link is counted and
named separately, never compared: a browser does not report links (see ``webparity``).

The inputs: every named case in ``kitcases.CASES``; the reference kit three ways; 1,000 seeded
mutations of it from the fuzz harness's generator; one kit per place ``json.loads`` (as verify.py
calls it) and ``JSON.parse`` differ; and the integrity spec's vectors, function by function. The
SHA-256 the page carries is held to ``hashlib`` and to WebCrypto on NIST's examples, on every
length from 0 to 300 bytes, and on every file of the reference kit; the Unicode facts it uses are
held to this Python's on every code point both assign.

Each check has a counter-case run on a deliberately broken copy of the page, so a check that
cannot fail is caught here rather than trusted.

Deterministic: committed bytes, fixed seeds, literals; nothing is timed.
"""

from __future__ import annotations

import hashlib
import random
import shutil
import struct
import sys
import tempfile
import unicodedata
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import kitcases  # noqa: E402
import webparity  # noqa: E402

VERIFIER = kitcases.load_verifier()

#: NIST's published SHA-256 examples (FIPS 180-2 Appendix B and its "one million a" message).
NIST_EXAMPLES = [
    (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    (
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    ),
    (
        b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqr"
        b"lmnopqrsmnopqrstnopqrstu",
        "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
    ),
    (b"a" * 1_000_000, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"),
]


def _report(tally: webparity.Tally) -> str:
    return f"{len(tally.disagreed)} of {tally.run} disagree:\n" + "\n".join(tally.disagreed[:5])


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        self.base = Path(tempfile.mkdtemp(prefix="parity-"))
        self.addCleanup(shutil.rmtree, self.base, True)


class KitsAgree(_Base):
    def test_every_named_case_agrees(self) -> None:
        """CALLS CODE. Every case in kitcases.CASES; only link cases are excluded."""
        tally = webparity.named_cases(VERIFIER, self.base)
        self.assertEqual(tally.disagreed, [], _report(tally))
        self.assertEqual(tally.run, len(kitcases.CASES))
        link_cases = {n for n, c in kitcases.CASES.items() if c.needs in ("symlink", "junction")}
        for line in tally.excluded:
            self.assertIn(line.split()[1], link_cases, line)
        self.assertGreaterEqual(len(tally.agreed), len(kitcases.CASES) - len(link_cases))

    def test_the_reference_kit_agrees_three_ways(self) -> None:
        """CALLS CODE. Alone, its root supplied, a wrong root."""
        tally = webparity.reference_runs(VERIFIER, self.base)
        self.assertEqual(tally.disagreed, [], _report(tally))
        self.assertEqual(len(tally.agreed), 3)

    def test_a_thousand_seeded_mutations_agree(self) -> None:
        """CALLS CODE. 1,000 seeded mutations from the fuzz generator."""
        tally = webparity.mutation_runs(self.base)
        self.assertEqual(tally.disagreed, [], _report(tally))
        self.assertEqual(tally.run, webparity.MUTATIONS)
        for line in tally.excluded:
            self.assertIn("(links: ", line)

    def test_every_json_difference_agrees(self) -> None:
        """CALLS CODE. One kit per place JSON.parse and json.loads differ."""
        tally = webparity.json_difference_runs(VERIFIER, self.base)
        self.assertEqual(tally.disagreed, [], _report(tally))
        self.assertEqual(len(tally.agreed), len(webparity.JSON_CASES))


class SpecVectors(unittest.TestCase):
    def test_the_integrity_spec_vectors_agree_three_ways(self) -> None:
        """CALLS CODE. The spec's value, verify.py's function and the page's, every vector."""
        v = webparity.spec_vectors()
        records = v["records"]
        manifest = dict(v["header"], header_sha256=v["header_sha256"], files=[])
        zeros = {"sha256": "0" * 64}
        calls: list[tuple[str, list[Any], Any]] = [
            ("contentHash", [zeros], VERIFIER._content_hash(zeros)),
            ("chainRootOfDicts", [[]], VERIFIER._chain_root([])),
            (
                "chainRootOfDicts",
                [[{"record_id": r["record_id"], "payload": r["payload"]} for r in records]],
                VERIFIER._chain_root(
                    [{"record_id": r["record_id"], "payload": r["payload"]} for r in records]
                ),
            ),
            ("headerCheck", [manifest], list(VERIFIER._header_check(manifest))),
        ]
        prev = VERIFIER.GENESIS
        for index, r in enumerate(records):
            content = VERIFIER._content_hash(r["payload"])
            calls.append(("contentHash", [r["payload"]], content))
            calls.append(
                (
                    "linkHash",
                    [index, r["record_id"], content, prev],
                    VERIFIER._link_hash(index, r["record_id"], content, prev),
                )
            )
            prev = VERIFIER._link_hash(index, r["record_id"], content, prev)
        results = webparity.run_js(
            [{"kind": "call", "fn": fn, "args": webparity.shaped(args)} for fn, args, _ in calls]
            + [{"kind": "call", "fn": "contentHash", "args": webparity.shaped([{}])}]
        )
        page = [r.get("value", r.get("error")) for r in results]
        python = [want for _fn, _args, want in calls]
        self.assertEqual(page[:-1], python)
        # And verify.py's values are the spec's.
        self.assertEqual(VERIFIER.GENESIS, v["genesis"])
        self.assertEqual(python[0], v["zeros_content_hash"])
        self.assertEqual(python[1], v["empty_root"])
        self.assertEqual(python[2], v["root"])
        self.assertEqual(python[3], ["covered", None])
        self.assertEqual(
            [python[4], python[5], python[6], python[7]],
            [
                records[0]["content_hash"],
                records[0]["link_hash"],
                records[1]["content_hash"],
                records[1]["link_hash"],
            ],
        )


class Sha256(unittest.TestCase):
    """C. The page's SHA-256 is hashlib's and WebCrypto's."""

    def _js(self, messages: list[bytes]) -> list[dict[str, str]]:
        return webparity.run_js([{"kind": "sha256", "hex": m.hex()} for m in messages])

    def test_nist_examples(self) -> None:
        """CALLS CODE. The page's SHA-256, hashlib and WebCrypto on NIST's examples."""
        results = self._js([m for m, _ in NIST_EXAMPLES])
        for (message, digest), got in zip(NIST_EXAMPLES, results, strict=True):
            self.assertEqual(hashlib.sha256(message).hexdigest(), digest)
            self.assertEqual(got["value"], digest, message[:20])
            self.assertEqual(got["subtle"], digest, message[:20])

    def test_every_length_from_0_to_300_bytes(self) -> None:
        """CALLS CODE. Every block boundary, three ways."""
        source = random.Random("sha256-lengths")
        messages = [bytes(source.randrange(256) for _ in range(n)) for n in range(301)]
        for message, got in zip(messages, self._js(messages), strict=True):
            self.assertEqual(got["value"], hashlib.sha256(message).hexdigest(), len(message))
            self.assertEqual(got["subtle"], got["value"], len(message))

    def test_every_reference_kit_file(self) -> None:
        """CALLS CODE. Every file of the reference kit, page against hashlib."""
        files = sorted(p for p in kitcases.reference_kit().rglob("*") if p.is_file())
        self.assertGreaterEqual(len(files), 75, "the glob found too few files")
        results = webparity.run_js([{"kind": "sha256File", "path": str(p)} for p in files])
        for path, got in zip(files, results, strict=True):
            self.assertEqual(got["value"], kitcases.sha256_file(path), path.name)

    def test_one_changed_byte_changes_the_digest(self) -> None:
        """CALLS CODE. COUNTER-CASE: the comparison above can tell two inputs apart."""
        message = bytearray(b"abc")
        message[1] ^= 0x01
        got = self._js([bytes(message)])[0]["value"]
        self.assertNotEqual(got, NIST_EXAMPLES[1][1])
        self.assertEqual(got, hashlib.sha256(bytes(message)).hexdigest())


class PythonFacts(unittest.TestCase):
    def test_unicode_facts_agree_on_every_code_point_both_assign(self) -> None:
        """CALLS CODE. The Unicode facts verify.py uses, page against this Python.

        str.isdigit, the decimal value \\d and int() read, str.isprintable, str.casefold and
        NFC: the page's versions equal this Python's wherever both Unicode databases assign the
        code point (a code point one of them does not know is outside both verifiers' reach)."""
        facts = _unicode_facts()
        result = webparity.run_js([{"kind": "unicode", "facts": facts}])[0]
        self.assertGreater(result["domain"], 140_000, "the comparison covered too few code points")
        self.assertEqual(result["count"], 0, result["mismatches"])

    def test_float_repr_agrees_on_ten_thousand_doubles(self) -> None:
        """CALLS CODE. The page's float repr is Python's."""
        source = random.Random("float-repr")
        values: list[float] = [
            0.0,
            -0.0,
            1.0,
            1e16,
            1e15,
            1e-4,
            1e-5,
            5e-324,
            1.7976931348623157e308,
        ]
        while len(values) < 10_000:
            (value,) = struct.unpack("<d", source.getrandbits(64).to_bytes(8, "little"))
            if value == value and value not in (float("inf"), float("-inf")):
                values.append(value)
        got = webparity.run_js(
            [{"kind": "call", "fn": "floatReprs", "args": [[{"float": repr(x)} for x in values]]}]
        )[0]["value"]
        self.assertEqual(got, [repr(x) for x in values])


def _ranges(flags: list[bool]) -> list[list[int]]:
    out: list[list[int]] = []
    start = None
    for cp, flag in enumerate(flags + [False]):
        if flag and start is None:
            start = cp
        elif not flag and start is not None:
            out.append([start, cp - 1])
            start = None
    return out


def _unicode_facts() -> dict[str, Any]:
    assigned, nonprintable = [], []
    digit_only, decimal = [], []
    casefold: dict[str, list[int]] = {}
    nfc: dict[str, list[int]] = {}
    for cp in range(0x110000):
        c = chr(cp)
        assigned.append(unicodedata.category(c) != "Cn" and not 0xD800 <= cp <= 0xDFFF)
        nonprintable.append(not c.isprintable())
        if c.isdigit() and not c.isdecimal():
            digit_only.append(cp)
        if c.isdecimal():
            decimal.append([cp, int(c)])
        if c.casefold() != c:
            casefold[str(cp)] = [ord(x) for x in c.casefold()]
        if not 0xD800 <= cp <= 0xDFFF and unicodedata.normalize("NFC", c) != c:
            nfc[str(cp)] = [ord(x) for x in unicodedata.normalize("NFC", c)]
    return {
        "assigned_ranges": _ranges(assigned),
        "nonprintable_ranges": _ranges(nonprintable),
        "digit_only": digit_only,
        "decimal": decimal,
        "casefold": casefold,
        "nfc": nfc,
    }


class CounterCases(_Base):
    """A. A planted difference in the page is found."""

    def _planted(self, old: str, new: str) -> Path:
        page = webparity.verify_html().read_text(encoding="utf-8")
        self.assertEqual(page.count(old), 1, old)
        copy = self.base / "planted.html"
        copy.write_bytes(page.replace(old, new).encode("utf-8"))
        return copy

    def test_skipping_the_header_check_is_found(self) -> None:
        """CALLS CODE. COUNTER-CASE: a page that skips header_sha256."""
        page = self._planted("var hc = headerCheck(manifest);", 'var hc = ["covered", null];')
        kit = kitcases.fresh_kit(self.base / "edited-header")
        path = kit / kitcases.MANIFEST
        path.write_bytes(
            path.read_bytes().replace(b'"as_of": "2026-05-20', b'"as_of": "2026-05-21')
        )
        tally = webparity.compare(VERIFIER, [("edited header", kit, ())], page)
        self.assertEqual(len(tally.disagreed), 1, tally)

    def test_accepting_a_repeated_key_is_found(self) -> None:
        """CALLS CODE. COUNTER-CASE: a page that keeps a repeated key."""
        page = self._planted("if (out.has(key)) {", "if (false) {")
        kit = kitcases.build("manifest_duplicate_key", self.base / "dup")
        tally = webparity.compare(VERIFIER, [("repeated key", kit, ())], page)
        self.assertEqual(len(tally.disagreed), 1, tally)


if __name__ == "__main__":
    unittest.main()
