# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Oversight Proof LLC
# Licensed under the Apache License, Version 2.0. See the LICENSE file in this repository, or
# http://www.apache.org/licenses/LICENSE-2.0
"""CALLS CODE. The built page, opened from ``file://`` in a real headless browser, checks a kit
picked as a reader picks it and shows what ``verify.py`` prints; it loads and sends nothing.

Run from the top of the repository, with Chrome, Edge or Chromium installed (``$CHROME`` names
one; see ``cdp.py``):

    python -m unittest discover -s tests -v

One smoke test, one browser session: the page is opened from ``file://`` under its own
Content-Security-Policy; the kit folder is handed to its folder input (the DevTools protocol's
``DOM.setFileInputFiles``, the same input a reader's file picker fills); the status line and the
report shown are compared with ``verify.py``'s for the reference kit, a copy with one byte
changed, and the reference kit with a wrong root typed in. Every request the page made is
recorded: the only one allowed is the page itself. Any console error (a blocked script, a CSP
report) fails the test.

Deterministic: committed bytes and one fixed byte change. The test waits on the page's own status
line, never on a fixed delay; the deadline in ``cdp.py`` only stops a browser that never answers.
"""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import cdp  # noqa: E402
import kitcases  # noqa: E402
import webparity  # noqa: E402

VERIFIER = kitcases.load_verifier()
_DONE = "['pass','fail','usage'].some(c => document.getElementById('status').classList.contains(c))"


def _verify_py_report(kit: Path, *args: str) -> str:
    return kitcases.run_in_process(VERIFIER, kit, *args).stdout


class PageInABrowser(unittest.TestCase):
    def test_the_page_checks_kits_in_a_headless_browser_and_sends_nothing(self) -> None:
        """CALLS CODE. Three kits through the folder input; only the page is requested."""
        page = webparity.verify_html()
        url = page.as_uri()
        base = Path(tempfile.mkdtemp(prefix="page-smoke-"))
        try:
            tampered = kitcases.fresh_kit(base)
            target = tampered / "packet" / kitcases.load_manifest(tampered)["files"][0]["path"]
            data = bytearray(target.read_bytes())
            data[0] ^= 0x01
            target.write_bytes(bytes(data))
            reference = kitcases.reference_kit()
            cases = [
                ("the reference kit", reference, "", "PASS", _verify_py_report(reference)),
                ("a copy with one byte changed", tampered, "", "FAIL", _verify_py_report(tampered)),
                (
                    "a wrong root typed in",
                    reference,
                    "0" * 64,
                    "FAIL",
                    _verify_py_report(reference, "--expect-root", "0" * 64),
                ),
            ]
            with cdp.Browser() as browser:
                for domain in ("Page", "Runtime", "Log", "Network"):
                    browser.call(f"{domain}.enable")
                browser.call("Page.navigate", url=url)
                browser.wait_for("document.readyState === 'complete'")
                facts = browser.evaluate(
                    "JSON.stringify({secure: isSecureContext, subtle: typeof crypto.subtle, "
                    "core: typeof OversightVerifyCore, picker: typeof showDirectoryPicker})"
                )
                self.assertEqual(
                    json.loads(facts),
                    {"secure": True, "subtle": "object", "core": "object", "picker": "function"},
                    "the page's scripts did not run under its policy, or the browser lacks them",
                )
                document = browser.call("DOM.getDocument")["root"]["nodeId"]
                folder = browser.call("DOM.querySelector", nodeId=document, selector="#folder")
                for name, kit, root, headline, report in cases:
                    with self.subTest(name):
                        browser.evaluate(
                            "document.getElementById('status').className = 'status';"
                            f"document.getElementById('root').value = {json.dumps(root)}; true"
                        )
                        browser.call(
                            "DOM.setFileInputFiles", files=[str(kit)], nodeId=folder["nodeId"]
                        )
                        browser.wait_for(_DONE)
                        shown = json.loads(
                            browser.evaluate(
                                "JSON.stringify([document.getElementById('status').textContent,"
                                " document.getElementById('report').textContent])"
                            )
                        )
                        self.assertEqual(shown, [headline, report])
                requests = [
                    e["params"]["request"]["url"]
                    for e in browser.events
                    if e.get("method") == "Network.requestWillBeSent"
                ]
                errors = [
                    e["params"]
                    for e in browser.events
                    if (
                        e.get("method") == "Log.entryAdded"
                        and e["params"]["entry"]["level"] == "error"
                    )
                    or e.get("method") == "Runtime.exceptionThrown"
                ]
            self.assertEqual(requests, [url], "the page requested something besides itself")
            self.assertEqual(errors, [], "the browser reported an error on the page")
        finally:
            shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
