// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Oversight Proof LLC
// Licensed under the Apache License, Version 2.0. See the LICENSE file in this repository.
//
// Runs the browser page's verifier (verify-core.js) under node, for the parity tests.
//
//   node run_core.js <verify.html | verify-core.js> <requests.json> <results.json>
//
// The core is taken from the BUILT PAGE when a .html file is named -- the <script
// id="verify-core"> element, byte for byte -- so what is tested is what a reader opens. It runs
// in a fresh JavaScript context holding nothing but the language's own built-ins: no require, no
// file system, no network, no timers. This script reads each kit folder from disk and hands the
// core a tree of names and byte streams, as the page hands it the folder a reader picked.
//
// A request is one of:
//   {"kind": "kit", "kit": <folder>, "expectRoot": <hex or null>, "platform": "posix"|"darwin"|
//    "win32", "python": [3, 13], "kitDrive": "C:" or null}
//     -> {"excluded": "link", "links": [...]} when the folder holds a symbolic link or a junction
//        (the page cannot see one, so parity does not judge it), else
//        {"exitCode", "text", "json"}: what verify.py prints and returns.
//   {"kind": "call", "fn": <name of an internals function>, "args": [...]}
//     -> {"value": ...} or {"error": [type, message]}, the value made JSON-safe.
//   {"kind": "sha256", "hex": <bytes as hex>} -> {"value": <hex digest>, "subtle": <hex digest>}
//   {"kind": "sha256File", "path": <file>}   -> {"value": <hex digest>}
//   {"kind": "unicode", "facts": {...}}       -> {"mismatches": [...], "domain": <count>}

"use strict";

const fs = require("fs");
const path = require("path");
const vm = require("vm");

function loadCore(file) {
  let code = fs.readFileSync(file, "utf8");
  if (file.endsWith(".html")) {
    const open = '<script id="verify-core">';
    const start = code.indexOf(open);
    const end = code.indexOf("</script>", start);
    if (start < 0 || end < 0) throw new Error("no <script id=\"verify-core\"> in " + file);
    code = code.slice(start + open.length, end);
  }
  const context = vm.createContext(Object.create(null));
  return vm.runInContext(code + "\n;OversightVerifyCore;", context, { filename: file });
}

const BLOCK = 1024 * 1024;

function fileNode(full, size) {
  return {
    kind: "file",
    size: size,
    chunks: async function* () {
      const fd = fs.openSync(full, "r");
      try {
        const buffer = Buffer.alloc(BLOCK);
        for (;;) {
          const n = fs.readSync(fd, buffer, 0, BLOCK, null);
          if (n <= 0) break;
          yield new Uint8Array(buffer.subarray(0, n));
        }
      } finally {
        fs.closeSync(fd);
      }
    },
  };
}

// The folder as a tree, and every link found in it (never followed).
function readTree(root) {
  const links = [];
  function walk(dir, rel) {
    const children = new Map();
    for (const name of fs.readdirSync(dir)) {
      const full = path.join(dir, name);
      const childRel = rel ? rel + "/" + name : name;
      const st = fs.lstatSync(full);
      if (st.isSymbolicLink()) {
        links.push(childRel);
        continue;
      }
      if (st.isDirectory()) children.set(name, walk(full, childRel));
      else if (st.isFile()) children.set(name, fileNode(full, st.size));
      else children.set(name, { kind: "other" });
    }
    return { kind: "dir", children: children };
  }
  return { tree: walk(root, ""), links: links };
}

// A Python-shaped value made JSON-safe for the test: tagged so nothing is lost on the way.
function plain(core, v) {
  const I = core.internals;
  if (v === null || typeof v === "boolean" || typeof v === "string") return v;
  if (typeof v === "number") return v;
  if (v instanceof I.PyInt) return { int: v.v.toString() };
  if (v instanceof I.PyFloat) return { float: I.floatRepr(v.v) };
  if (Array.isArray(v)) return v.map((x) => plain(core, x));
  if (v instanceof I.PyDict) {
    const out = [];
    v.map.forEach((value, key) => out.push([key, plain(core, value)]));
    return { dict: out };
  }
  if (Object.prototype.toString.call(v) === "[object Uint8Array]") {
    return { bytes: Buffer.from(v).toString("hex") };
  }
  return { other: String(v) };
}

// The reverse, for arguments: {"dict": [[k, v], ...]}, {"int": "..."}, {"float": "..."}.
function shaped(core, v) {
  const I = core.internals;
  if (v === null || typeof v !== "object") return v;
  if (Array.isArray(v)) return v.map((x) => shaped(core, x));
  if ("int" in v) return new I.PyInt(BigInt(v.int));
  if ("float" in v) return new I.PyFloat(Number(v.float));
  if ("bytes" in v) return new Uint8Array(Buffer.from(v.bytes, "hex"));
  if ("dict" in v) {
    const d = new I.PyDict();
    for (const [k, x] of v.dict) d.set(k, shaped(core, x));
    return d;
  }
  throw new Error("cannot shape " + JSON.stringify(v));
}

async function subtleHex(bytes) {
  const subtle = require("crypto").webcrypto.subtle;
  return Buffer.from(await subtle.digest("SHA-256", bytes)).toString("hex");
}

function unicodeMismatches(core, facts) {
  const I = core.internals;
  const assigned = new Set();
  for (const [lo, hi] of facts.assigned_ranges) for (let cp = lo; cp <= hi; cp++) assigned.add(cp);
  const digitOnly = new Set(facts.digit_only);
  const decimal = new Map(facts.decimal);
  const nonprintable = new Set();
  for (const [lo, hi] of facts.nonprintable_ranges) for (let cp = lo; cp <= hi; cp++) nonprintable.add(cp);
  const casefold = new Map(Object.entries(facts.casefold).map(([k, v]) => [Number(k), v]));
  const cn = /^\p{Cn}$/u;
  const out = [];
  let domain = 0;
  for (let cp = 0; cp < 0x110000; cp++) {
    if (cp >= 0xd800 && cp <= 0xdfff) continue;
    const c = String.fromCodePoint(cp);
    if (!assigned.has(cp) || cn.test(c)) continue;
    domain++;
    const want = {
      digit: decimal.has(cp) || digitOnly.has(cp),
      decimal: decimal.has(cp) ? decimal.get(cp) : -1,
      printable: !nonprintable.has(cp),
      fold: casefold.has(cp) ? String.fromCodePoint(...casefold.get(cp)) : c,
      nfc: facts.nfc[cp] !== undefined ? String.fromCodePoint(...facts.nfc[cp]) : c,
    };
    const got = {
      digit: I.pyIsDigit(c),
      decimal: I.decimalValue(cp),
      printable: I.pyIsPrintable(cp),
      fold: I.pyCasefold(c),
      nfc: c.normalize("NFC"),
    };
    for (const key of Object.keys(want)) {
      if (want[key] !== got[key]) out.push([cp, key, String(want[key]), String(got[key])]);
    }
  }
  return { mismatches: out.slice(0, 50), count: out.length, domain: domain };
}

async function main() {
  const [corePath, requestsPath, resultsPath] = process.argv.slice(2);
  const core = loadCore(corePath);
  const requests = JSON.parse(fs.readFileSync(requestsPath, "utf8"));
  const results = [];
  for (const req of requests) {
    if (req.kind === "kit") {
      const { tree, links } = readTree(req.kit);
      if (links.length) {
        results.push({ excluded: "link", links: links });
        continue;
      }
      const r = await core.check(tree, {
        expectRoot: req.expectRoot,
        platform: req.platform,
        python: req.python,
        kitDrive: req.kitDrive,
      });
      results.push({ exitCode: r.exitCode, text: r.text, json: r.json });
    } else if (req.kind === "call") {
      try {
        const value = core.internals[req.fn](...shaped(core, req.args));
        results.push({ value: plain(core, value) });
      } catch (e) {
        results.push({ error: [e.type || e.name, e.message] });
      }
    } else if (req.kind === "sha256") {
      const bytes = new Uint8Array(Buffer.from(req.hex, "hex"));
      results.push({ value: core.sha256Hex(bytes), subtle: await subtleHex(bytes) });
    } else if (req.kind === "sha256File") {
      results.push({ value: core.sha256Hex(new Uint8Array(fs.readFileSync(req.path))) });
    } else if (req.kind === "unicode") {
      results.push(unicodeMismatches(core, req.facts));
    } else {
      throw new Error("unknown request kind " + req.kind);
    }
  }
  fs.writeFileSync(resultsPath, JSON.stringify(results));
}

main().catch((e) => {
  process.stderr.write(String((e && e.stack) || e) + "\n");
  process.exit(3);
});
