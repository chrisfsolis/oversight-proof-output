# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Oversight Proof LLC
# Licensed under the Apache License, Version 2.0. See the LICENSE file in this repository, or
# http://www.apache.org/licenses/LICENSE-2.0
"""READS SOURCE. The browser page can reach nothing, and says only what verify.py says.

Run from the top of the repository, with nothing installed:

    python -m unittest discover -s tests -v

``Offline``: the built page (``verify.html``) carries a Content-Security-Policy of
``default-src 'none'`` and ``connect-src 'none'``, allowing its two inline scripts and one style
block by hash and nothing else; it names no external address in a ``src``, ``href``, ``action`` or
similar attribute and loads no script by ``src``; and its code holds none of the ways a page sends
or loads anything (``fetch``, ``XMLHttpRequest``, ``WebSocket``, ``sendBeacon``, ``EventSource``,
``import()``, workers, ``window.open``, a script element made at run time). Counter-cases: a
planted ``fetch(``, a planted external script and a widened policy are each found.

``Words``: the page tells the reader, in one line each, that nothing is uploaded, that it cannot
detect links and that it does not read timestamp files; its own prose (everything but the checks
and messages ported from ``verify.py``) never says "verified", and no file here claims compliance
or certification. Counter-case: a planted claim is found.

``Licence``: every file of the page and the action carries ``SPDX-License-Identifier: Apache-2.0``.

The browser smoke test (``test_page_in_browser.py``) is the CALLS CODE half of the first class:
it opens the page and records every request it makes.

Deterministic: committed files and literals.
"""

from __future__ import annotations

import base64
import hashlib
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import webparity  # noqa: E402

#: The ways a page reaches the network or loads code, as they appear in source.
_SENDS = [
    r"\bfetch\s*\(",
    r"\bXMLHttpRequest\b",
    r"\bWebSocket\b",
    r"\bsendBeacon\b",
    r"\bEventSource\b",
    r"\bimport\s*\(",
    r"\bimport\s+[\w{*]",
    r"\b(?:Shared)?Worker\s*\(",
    r"\bserviceWorker\b",
    r"\bRTCPeerConnection\b",
    r"\bwindow\.open\s*\(",
    r"\blocation\s*(?:\.\s*(?:href|assign|replace)\b|=)",
    r"createElement\s*\(\s*['\"](?:script|iframe|img|link|object|embed|form)['\"]",
    r"\.(?:src|href|action)\s*=",
    r"\bdocument\.write\s*\(",
    r"\beval\s*\(",
    r"\bnew\s+Function\s*\(",
]
_ADDRESS_ATTRIBUTE = re.compile(
    r"\b(?:src|href|action|formaction|srcset|poster|data|background|ping)\s*=\s*['\"]?\s*"
    r"(?:[a-z][a-z0-9+.-]*:|//)",
    re.IGNORECASE,
)
_CLAIMS = re.compile(
    r"\b(?:compliant|complies|certif(?:y|ies|ied|ication)|guarantee[sd]?|tamper-?proof|"
    r"legally\s+valid|approved\s+by)\b",
    re.IGNORECASE,
)


def page() -> Path:
    return webparity.verify_html()


def sources() -> Path:
    """The page's three sources: ``web/`` beside the page in the public repository, the page's
    own folder (``kit/web``) where it is built."""
    beside = page().parent / "web"
    return beside if (beside / "verify-core.js").is_file() else page().parent


#: A script element's end tag as a browser ends it: any case, and anything up to ">" after the
#: name ("</script >", "</SCRIPT\t>"). Matching only the literal "</script>" let either form slip
#: past both helpers below.
_SCRIPT_END = r"</script\b[^>]*>"


def scripts(html: str) -> list[str]:
    return re.findall(r"<script\b[^>]*>(.*?)" + _SCRIPT_END, html, re.DOTALL | re.IGNORECASE)


def page_text(html: str) -> str:
    """The page's words: every script element removed, then every tag, whitespace collapsed."""
    body = re.sub(r"<script\b.*?" + _SCRIPT_END, "", html, flags=re.DOTALL | re.IGNORECASE)
    return " ".join(re.sub(r"<[^>]+>", "", body).split())


def policy(html: str) -> dict[str, list[str]]:
    found = re.findall(
        r"<meta\s+http-equiv=\"Content-Security-Policy\"\s+content=\"([^\"]*)\"", html, re.I
    )
    if len(found) != 1:
        return {}
    directives: dict[str, list[str]] = {}
    for part in found[0].split(";"):
        words = part.split()
        if words:
            directives[words[0]] = words[1:]
    return directives


def offline_problems(html: str) -> list[str]:
    """Every way ``html`` could load or send something; empty when it can do neither."""
    problems: list[str] = []
    csp = policy(html)
    if not csp:
        problems.append("no single Content-Security-Policy meta element")
    if csp.get("default-src") != ["'none'"]:
        problems.append(f"default-src is {csp.get('default-src')}, not 'none'")
    if csp.get("connect-src") != ["'none'"]:
        problems.append(f"connect-src is {csp.get('connect-src')}, not 'none'")
    inline = scripts(html)
    wanted = sorted(
        f"'sha256-{base64.b64encode(hashlib.sha256(s.encode('utf-8')).digest()).decode()}'"
        for s in inline
    )
    if sorted(csp.get("script-src", [])) != wanted:
        problems.append("script-src allows something other than the page's own inline scripts")
    styles = re.findall(r"<style>(.*?)</style>", html, re.DOTALL)
    wanted_styles = sorted(
        f"'sha256-{base64.b64encode(hashlib.sha256(s.encode('utf-8')).digest()).decode()}'"
        for s in styles
    )
    if sorted(csp.get("style-src", [])) != wanted_styles:
        problems.append("style-src allows something other than the page's own style block")
    for name, values in csp.items():
        if name not in ("default-src", "connect-src", "script-src", "style-src") and values != [
            "'none'"
        ]:
            problems.append(f"{name} is {values}, not 'none'")
    if re.search(r"<script\b[^>]*\bsrc\s*=", html, re.IGNORECASE):
        problems.append("a script is loaded by src")
    if re.search(r"<(?:link|iframe|object|embed|img|base|form)\b", html, re.IGNORECASE):
        problems.append("an element that loads or submits something")
    for match in _ADDRESS_ATTRIBUTE.finditer(html):
        problems.append(f"an address in an attribute: {match.group(0)!r}")
    code = "\n".join(inline)
    for pattern in _SENDS:
        for match in re.finditer(pattern, code):
            problems.append(f"the code holds {match.group(0)!r}")
    return problems


class Offline(unittest.TestCase):
    def setUp(self) -> None:
        self.html = page().read_text(encoding="utf-8")

    def test_the_page_has_two_inline_scripts_and_one_style(self) -> None:
        """READS SOURCE. What the policy allows."""
        self.assertEqual(len(scripts(self.html)), 2)
        self.assertEqual(len(re.findall(r"<style>", self.html)), 1)

    def test_the_page_can_load_and_send_nothing(self) -> None:
        """READS SOURCE. No finding in the built page."""
        self.assertEqual(offline_problems(self.html), [])

    def test_a_planted_fetch_is_found(self) -> None:
        """READS SOURCE. COUNTER-CASE: fetch( in the page's code."""
        planted = self.html.replace(
            '<script id="verify-page">', '<script id="verify-page">fetch("x");', 1
        )
        self.assertNotEqual(planted, self.html)
        found = offline_problems(planted)
        self.assertIn("the code holds 'fetch('", found)

    def test_a_planted_external_script_is_found(self) -> None:
        """READS SOURCE. COUNTER-CASE: a script loaded by src."""
        planted = self.html.replace(
            "</body>", '<script src="https://cdn.example.com/x.js"></script>\n</body>', 1
        )
        self.assertNotEqual(planted, self.html)
        found = offline_problems(planted)
        self.assertIn("a script is loaded by src", found)
        self.assertTrue(any(p.startswith("an address in an attribute") for p in found), found)

    def test_a_widened_policy_is_found(self) -> None:
        """READS SOURCE. COUNTER-CASE: connect-src *."""
        planted = self.html.replace("connect-src 'none'", "connect-src *", 1)
        self.assertNotEqual(planted, self.html)
        self.assertIn("connect-src is ['*'], not 'none'", offline_problems(planted))


class Words(unittest.TestCase):
    def setUp(self) -> None:
        self.html = page().read_text(encoding="utf-8")
        self.prose = (sources() / "verify.template.html").read_text(encoding="utf-8") + (
            sources() / "verify-page.js"
        ).read_text(encoding="utf-8")

    def _text(self) -> str:
        return page_text(self.html)

    def test_the_page_says_what_it_does_not_do(self) -> None:
        """READS SOURCE. Nothing uploaded; links and timestamps; the folder prompt explained."""
        text = self._text()
        for sentence in (
            "Nothing is uploaded: the files are read in this browser and are not sent, stored or "
            "kept anywhere.",
            "This page cannot detect links (symbolic links or junctions) and does not read "
            "timestamp files; run verify.py to check for links.",
            "Your browser will ask whether this page may view the folder you choose; some "
            "browsers word this as an upload. Allow it: nothing is uploaded. The page reads the "
            "files only in this browser tab and sends nothing anywhere. You can check with your "
            "browser's network view, or by opening the saved page with your network off.",
        ):
            self.assertIn(sentence, text)

    def test_the_pages_own_prose_never_says_verified(self) -> None:
        """READS SOURCE. Template and page script."""
        self.assertIsNone(re.search(r"\bverified\b", self.prose, re.IGNORECASE))

    def test_no_file_of_the_page_claims_compliance_or_certification(self) -> None:
        """READS SOURCE. All four files."""
        for path in (
            page(),
            sources() / "verify-core.js",
            sources() / "verify-page.js",
            sources() / "verify.template.html",
        ):
            text = path.read_text(encoding="utf-8")
            self.assertEqual(_CLAIMS.findall(text), [], path.name)

    def test_a_planted_claim_is_found(self) -> None:
        """READS SOURCE. COUNTER-CASE: two planted claim words."""
        planted = self._text() + " This kit is compliant and certified."
        self.assertEqual(_CLAIMS.findall(planted), ["compliant", "certified"])


class ScriptTags(unittest.TestCase):
    """CALLS CODE. The two helpers that find and remove script elements match an end tag with
    whitespace before ">" and match the tag in any case. Each test fails on the earlier regexes:
    ``</script>`` alone missed the first form, and the removal had no ``re.IGNORECASE``."""

    def test_an_end_tag_with_whitespace_before_the_bracket_is_matched(self) -> None:
        html = '<p>before</p><script id="a">code()</script ><p>after</p>'
        self.assertEqual(scripts(html), ["code()"])
        self.assertEqual(page_text(html), "beforeafter")

    def test_an_upper_case_script_element_is_matched(self) -> None:
        html = "<p>before</p><SCRIPT>code()</SCRIPT><p>after</p>"
        self.assertEqual(scripts(html), ["code()"])
        self.assertEqual(page_text(html), "beforeafter")


class Licence(unittest.TestCase):
    def test_every_file_of_the_page_and_the_action_is_apache_2(self) -> None:
        """READS SOURCE. By SPDX line."""
        files = [
            page(),
            sources() / "verify-core.js",
            sources() / "verify-page.js",
            sources() / "verify.template.html",
        ]
        action = page().parent / "action.yml"
        if not action.is_file():
            action = page().parent.parent / "action" / "action.yml"
        files.append(action)
        for path in files:
            self.assertTrue(path.is_file(), path)
            head = path.read_text(encoding="utf-8").splitlines()[:4]
            self.assertTrue(
                any("SPDX-License-Identifier: Apache-2.0" in line for line in head), path.name
            )


if __name__ == "__main__":
    unittest.main()
