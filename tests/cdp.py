# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Oversight Proof LLC
# Licensed under the Apache License, Version 2.0. See the LICENSE file in this repository, or
# http://www.apache.org/licenses/LICENSE-2.0
"""A headless Chromium browser (Chrome or Edge) driven over the DevTools protocol, for the page's
smoke test. Standard library only: a minimal WebSocket client (RFC 6455, client side, text
frames) over a loopback socket to the browser this module starts.

The browser is started with its own throwaway profile and ``--remote-debugging-port=0``; the port
it chose is read from the ``DevToolsActivePort`` file it writes. The only connection made is to
127.0.0.1, to that browser. The page it is pointed at is a ``file://`` URL.
"""

from __future__ import annotations

import base64
import http.client
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

_CANDIDATES = {
    "win32": [
        r"%ProgramFiles%\Google\Chrome\Application\chrome.exe",
        r"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe",
        r"%LocalAppData%\Google\Chrome\Application\chrome.exe",
        r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe",
        r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe",
    ],
    "darwin": [
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
    ],
}
_NAMES = [
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
    "chrome",
    "microsoft-edge",
    "microsoft-edge-stable",
]


def browser() -> str:
    """A Chromium browser: ``$CHROME``, else the usual install locations, else the PATH."""
    named = os.environ.get("CHROME")
    if named:
        return named
    for pattern in _CANDIDATES.get(sys.platform, []):
        path = Path(os.path.expandvars(pattern))
        if path.is_file():
            return str(path)
    for name in _NAMES:
        found = shutil.which(name)
        if found:
            return found
    raise FileNotFoundError(
        "no Chrome, Edge or Chromium was found for the page's smoke test; install one or set "
        "CHROME to its executable"
    )


def devtools_port(port_file: Path, end: float, exited: Callable[[], bool]) -> int:
    """The port the browser wrote to ``port_file``, polled until ``end`` (a ``time.monotonic()``).

    The browser writes the file while this reads it, so a read can find it absent, locked or half
    written. On Windows the browser holds it open while writing, and reading it then raises
    ``PermissionError``. Each of those is "not yet": the loop keeps polling until the deadline. The
    file is complete once its first line is a port number followed by a line feed (the browser
    writes the port, a line feed, then the browser's endpoint path). At the deadline it fails
    naming the file and what it last found there.
    """
    found = "absent"
    while True:
        try:
            text = port_file.read_text()
        except FileNotFoundError:
            found = "absent"
        except PermissionError:
            found = "locked by another process"
        else:
            first, newline, _ = text.partition("\n")
            if newline and first.strip().isdigit():
                return int(first)
            found = f"incomplete ({text!r})"
        if exited():
            raise RuntimeError(
                f"the browser exited before it started its DevTools endpoint; {port_file} was "
                f"{found}"
            )
        if time.monotonic() > end:
            raise RuntimeError(
                f"the browser did not start its DevTools endpoint: {port_file} was still {found} "
                "at the deadline"
            )
        time.sleep(0.05)


class Browser:
    """One headless browser, one page, one DevTools connection. Use as a context manager."""

    def __init__(self, deadline: float = 120.0) -> None:
        self.deadline = deadline
        self.profile = Path(tempfile.mkdtemp(prefix="cdp-profile-"))
        self.proc: subprocess.Popen[bytes] | None = None
        self.sock: socket.socket | None = None
        self.next_id = 0
        self.events: list[dict[str, Any]] = []

    def __enter__(self) -> Browser:
        self.proc = subprocess.Popen(
            [
                browser(),
                "--headless=new",
                "--remote-debugging-port=0",
                f"--user-data-dir={self.profile}",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-extensions",
                "--disable-background-networking",
                "--disable-sync",
                "--disable-component-update",
                "--disable-default-apps",
                "--no-sandbox",
                "about:blank",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        end = time.monotonic() + self.deadline
        proc = self.proc
        assert proc is not None
        port_file = self.profile / "DevToolsActivePort"
        port = devtools_port(port_file, end, lambda: proc.poll() is not None)
        target = self._page_target(port, end)
        self._connect(port, target)
        return self

    def __exit__(self, *exc: object) -> None:
        if self.sock is not None:
            self.sock.close()
        if self.proc is not None:
            self.proc.kill()
            self.proc.wait(timeout=60)
        shutil.rmtree(self.profile, ignore_errors=True)

    # --- the loopback connection ---------------------------------------------------------------

    def _page_target(self, port: int, end: float) -> str:
        while True:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
            try:
                conn.request("GET", "/json/list")
                body = conn.getresponse().read()
            finally:
                conn.close()
            pages = [t for t in json.loads(body) if t.get("type") == "page"]
            if pages:
                url: str = pages[0]["webSocketDebuggerUrl"]
                return url.split(f"127.0.0.1:{port}", 1)[1]
            if time.monotonic() > end:
                raise RuntimeError("the browser opened no page")
            time.sleep(0.05)

    def _connect(self, port: int, path: str) -> None:
        sock = socket.create_connection(("127.0.0.1", port), timeout=self.deadline)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        sock.sendall(
            (
                f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\n"
                f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
                "Sec-WebSocket-Version: 13\r\n\r\n"
            ).encode("ascii")
        )
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = sock.recv(1)
            if not chunk:
                raise RuntimeError("the DevTools endpoint closed during the handshake")
            head += chunk
        if b" 101 " not in head.split(b"\r\n", 1)[0]:
            raise RuntimeError(f"the DevTools handshake failed: {head!r}")
        self.sock = sock

    def _send(self, text: str) -> None:
        assert self.sock is not None
        payload = text.encode("utf-8")
        mask = os.urandom(4)
        header = bytearray([0x81])
        if len(payload) < 126:
            header.append(0x80 | len(payload))
        elif len(payload) < 65536:
            header.append(0x80 | 126)
            header += struct.pack(">H", len(payload))
        else:
            header.append(0x80 | 127)
            header += struct.pack(">Q", len(payload))
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + mask + masked)

    def _exact(self, n: int) -> bytes:
        assert self.sock is not None
        data = b""
        while len(data) < n:
            chunk = self.sock.recv(n - len(data))
            if not chunk:
                raise RuntimeError("the DevTools connection closed")
            data += chunk
        return data

    def _receive(self) -> dict[str, Any]:
        message = b""
        while True:
            first, second = self._exact(2)
            length = second & 0x7F
            if length == 126:
                (length,) = struct.unpack(">H", self._exact(2))
            elif length == 127:
                (length,) = struct.unpack(">Q", self._exact(8))
            payload = self._exact(length)
            opcode = first & 0x0F
            if opcode == 0x8:
                raise RuntimeError("the browser closed the DevTools connection")
            if opcode in (0x9, 0xA):
                continue
            message += payload
            if first & 0x80:
                value: dict[str, Any] = json.loads(message)
                return value

    # --- the protocol --------------------------------------------------------------------------

    def call(self, method: str, **params: Any) -> dict[str, Any]:
        self.next_id += 1
        ident = self.next_id
        self._send(json.dumps({"id": ident, "method": method, "params": params}))
        while True:
            message = self._receive()
            if message.get("id") == ident:
                if "error" in message:
                    raise RuntimeError(f"{method}: {message['error']}")
                result: dict[str, Any] = message.get("result", {})
                return result
            self.events.append(message)

    def evaluate(self, expression: str) -> Any:
        result = self.call(
            "Runtime.evaluate", expression=expression, returnByValue=True, awaitPromise=True
        )
        if "exceptionDetails" in result:
            raise RuntimeError(f"page exception: {result['exceptionDetails']}")
        return result["result"].get("value")

    def wait_for(self, expression: str) -> Any:
        """Poll ``expression`` until it is truthy; the page's own work decides when, not a clock
        (the deadline only stops a browser that never finishes)."""
        end = time.monotonic() + self.deadline
        while True:
            value = self.evaluate(expression)
            if value:
                return value
            if time.monotonic() > end:
                raise RuntimeError(f"the page never satisfied {expression}")
            time.sleep(0.05)
