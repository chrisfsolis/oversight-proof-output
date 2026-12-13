# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Oversight Proof LLC
# Licensed under the Apache License, Version 2.0. See the LICENSE file included with this kit, or
# http://www.apache.org/licenses/LICENSE-2.0
"""The conformance kit's network watch, loaded into every Python process of a host under test.

The kit puts this folder first on ``PYTHONPATH`` and names a log file in
``OVERSIGHT_CONFORMANCE_NET_LOG``. Python's ``site`` imports ``sitecustomize`` at start-up, so this
runs before the host's own code, in the host and in every Python process it starts. It writes
``loaded`` to the log, then adds a CPython audit hook that writes one ``network`` line for each
event below. Audit hooks cannot be removed once added.

It changes nothing the host does: it only writes to the log, which is outside the packet. Any
``sitecustomize`` this module shadows is then found further along the path and run, so a host that
has its own still gets it.

What it cannot see is said in README.md: a process that is not Python, a Python started with
``-I``, ``-E`` or ``-S``, and a socket opened through a C extension or ``ctypes`` that raises no
audit event. A host none of whose processes loads this is reported "not checked", never "pass".
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import sys
from typing import Any

_LOG_VARIABLE = "OVERSIGHT_CONFORMANCE_NET_LOG"
_HERE = os.path.dirname(os.path.abspath(__file__))

#: Address families that reach a network. AF_UNIX and AF_NETLINK stay on this machine.
_NETWORK_FAMILY_NAMES = ("AF_INET", "AF_INET6", "AF_PACKET")
#: Events that name a network action whatever their arguments.
_ALWAYS = frozenset(
    {
        "socket.getaddrinfo",
        "socket.gethostbyname",
        "socket.gethostbyname_ex",
        "socket.gethostbyaddr",
        "socket.getnameinfo",
        "urllib.Request",
        "http.client.connect",
        "ftplib.connect",
        "smtplib.connect",
        "imaplib.open",
        "poplib.connect",
        "nntplib.connect",
        "telnetlib.Telnet.open",
    }
)
#: Events whose first argument is a socket: network only on a network family.
_ON_A_SOCKET = frozenset({"socket.connect", "socket.bind", "socket.sendto", "socket.sendmsg"})


def _family(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _network_families() -> set[int]:
    # Read from the socket module the host loaded -- a socket event means it is loaded -- so this
    # file imports no network module itself. The numbers differ between Linux, Windows and macOS.
    # A host that uses the C module `_socket` directly has loaded that one instead.
    module = sys.modules.get("socket") or sys.modules.get("_socket")
    return {int(getattr(module, name)) for name in _NETWORK_FAMILY_NAMES if hasattr(module, name)}


def _install(log_path: str) -> None:
    handle = open(log_path, "a", encoding="utf-8")  # noqa: SIM115 -- open for the process's life
    handle.write("loaded\n")
    handle.flush()

    def hook(event: str, args: tuple[Any, ...]) -> None:
        if event == "socket.__new__":
            family = _family(args[1]) if len(args) > 1 else None
            if family not in _network_families():
                return
            line = f"network {event} family {family}"
        elif event in _ON_A_SOCKET:
            family = _family(getattr(args[0], "family", None)) if args else None
            if family not in _network_families():
                return
            line = f"network {event} family {family}"
        elif event in _ALWAYS:
            line = f"network {event}"
        else:
            return
        handle.write(line + "\n")
        handle.flush()

    sys.addaudithook(hook)


def _run_the_shadowed_sitecustomize() -> None:
    path = [entry for entry in sys.path if os.path.abspath(entry or os.curdir) != _HERE]
    spec = importlib.machinery.PathFinder.find_spec("sitecustomize", path)
    if spec is None or spec.loader is None:
        return
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)


_log = os.environ.get(_LOG_VARIABLE)
if _log:
    _install(_log)
_run_the_shadowed_sitecustomize()
