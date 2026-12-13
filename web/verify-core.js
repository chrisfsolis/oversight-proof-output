// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Oversight Proof LLC
// Licensed under the Apache License, Version 2.0. See the LICENSE file in this repository.
//
// verify-core.js -- the checks kit/verify.py makes, in JavaScript, for the browser page and for
// the parity test that holds the two together. kit/verify.py is the reference; this file is a
// port of it, function by function, and every refusal reads as verify.py words it.
//
// NO DOM, NO I/O. This file reads nothing and sends nothing: the caller hands it a folder tree
// (names, and for each file a way to read its bytes) and gets a result back. The page builds that
// tree from the folder the user picked; the parity test builds it from a folder on disk.
//
// WHAT IT MODELS, AND WHY. verify.py runs on Python, and three things it does depend on where it
// runs, so this port takes them as options rather than guessing:
//   * platform -- "posix" (Linux), "darwin" (macOS) or "win32". Python's pathlib reads "C:x",
//     "a\\b" and "/x" differently on Windows, and Windows and macOS find "PACKET" when asked for
//     "packet". The page passes the platform the browser reports.
//   * python   -- [major, minor]. Python 3.13 added the "Illegal trailing comma" JSON message and
//     changed which Windows paths count as absolute. The page uses 3.13.
//   * kitDrive -- on Windows, the drive the kit is on ("C:"), which decides whether a packet_dir of
//     "C:x" lands inside the kit. A browser cannot see it; the page passes null, and a kit whose
//     packet_dir names a drive is refused with a reason that says so.
// Links (symbolic links, junctions) are not modelled at all: a browser does not report them.
//
// Unicode facts verify.py uses (str.casefold, str.isdigit, the decimal digits regex \d matches,
// str.isprintable) are reproduced with the JavaScript engine's Unicode tables plus two small
// tables of the places they differ. The parity test holds them equal to the running Python on
// every code point both Unicode versions assign.

"use strict";

var OversightVerifyCore = (function () {
  // --- SHA-256, incremental (FIPS 180-4) ------------------------------------------------------

  var K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];
  var H0 = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ];

  function Sha256() {
    this.h = H0.slice();
    this.block = new Uint8Array(64);
    this.fill = 0;
    this.length = 0; // bytes so far
    this.w = new Int32Array(64);
  }

  Sha256.prototype._compress = function (b, off) {
    var w = this.w;
    var i, t1, t2;
    for (i = 0; i < 16; i++) {
      w[i] = (b[off + 4 * i] << 24) | (b[off + 4 * i + 1] << 16) | (b[off + 4 * i + 2] << 8) |
        b[off + 4 * i + 3];
    }
    for (i = 16; i < 64; i++) {
      var x = w[i - 15];
      var y = w[i - 2];
      var s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      var s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    var h = this.h;
    var a = h[0], bb = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (i = 0; i < 64; i++) {
      var S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      var ch = (e & f) ^ (~e & g);
      t1 = (hh + S1 + ch + K[i] + w[i]) | 0;
      var S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      var maj = (a & bb) ^ (a & c) ^ (bb & c);
      t2 = (S0 + maj) | 0;
      hh = g; g = f; f = e; e = (d + t1) | 0;
      d = c; c = bb; bb = a; a = (t1 + t2) | 0;
    }
    h[0] = (h[0] + a) | 0; h[1] = (h[1] + bb) | 0; h[2] = (h[2] + c) | 0; h[3] = (h[3] + d) | 0;
    h[4] = (h[4] + e) | 0; h[5] = (h[5] + f) | 0; h[6] = (h[6] + g) | 0; h[7] = (h[7] + hh) | 0;
  };

  Sha256.prototype.update = function (bytes) {
    var i = 0;
    var n = bytes.length;
    this.length += n;
    if (this.fill > 0) {
      while (i < n && this.fill < 64) this.block[this.fill++] = bytes[i++];
      if (this.fill < 64) return this;
      this._compress(this.block, 0);
      this.fill = 0;
    }
    while (n - i >= 64) {
      this._compress(bytes, i);
      i += 64;
    }
    while (i < n) this.block[this.fill++] = bytes[i++];
    return this;
  };

  Sha256.prototype.hexdigest = function () {
    var bitsHi = Math.floor(this.length / 0x20000000);
    var bitsLo = (this.length * 8) >>> 0;
    var pad = new Uint8Array(((this.fill < 56) ? 56 : 120) - this.fill + 8);
    pad[0] = 0x80;
    var p = pad.length - 8;
    pad[p] = bitsHi >>> 24; pad[p + 1] = bitsHi >>> 16; pad[p + 2] = bitsHi >>> 8; pad[p + 3] = bitsHi;
    pad[p + 4] = bitsLo >>> 24; pad[p + 5] = bitsLo >>> 16; pad[p + 6] = bitsLo >>> 8;
    pad[p + 7] = bitsLo;
    var saved = this.length;
    this.update(pad);
    this.length = saved;
    var out = "";
    for (var i = 0; i < 8; i++) out += ("00000000" + (this.h[i] >>> 0).toString(16)).slice(-8);
    return out;
  };

  function sha256Hex(bytes) {
    return new Sha256().update(bytes).hexdigest();
  }

  // --- Python's exceptions, as values ---------------------------------------------------------

  // A Python exception verify.py can raise. ``type`` is its class name, ``message`` its str().
  // ``valueError`` is whether ``except ValueError`` catches it.
  function PyErr(type, message, valueError) {
    this.type = type;
    this.message = message;
    this.valueError = !!valueError;
  }

  function kitRefused(message) {
    return new PyErr("KitRefused", message, true);
  }
  function valueError(message) {
    return new PyErr("ValueError", message, true);
  }

  // --- Python's values ------------------------------------------------------------------------
  // JSON parses into: null, true/false, JS strings (str), PyInt (exact), PyFloat, arrays (list)
  // and PyDict (insertion-ordered, as Python's dict is).

  function PyInt(big) {
    this.v = big;
  }
  function PyFloat(num) {
    this.v = num;
  }
  function PyDict() {
    this.map = new Map();
  }
  PyDict.prototype.get = function (key, dflt) {
    return this.map.has(key) ? this.map.get(key) : (arguments.length > 1 ? dflt : null);
  };
  PyDict.prototype.has = function (key) {
    return this.map.has(key);
  };
  PyDict.prototype.set = function (key, value) {
    this.map.set(key, value);
    return this;
  };

  function isStr(v) {
    return typeof v === "string";
  }

  function pyTypeName(v) {
    if (v === null) return "NoneType";
    if (typeof v === "boolean") return "bool";
    if (typeof v === "string") return "str";
    if (v instanceof PyInt) return "int";
    if (v instanceof PyFloat) return "float";
    if (Array.isArray(v)) return "list";
    if (v instanceof PyDict) return "dict";
    return "object";
  }

  // Python's ``value == other`` for the JSON values above, as verify.py compares roots and specs.
  function pyEquals(a, b) {
    if (a === b) return true;
    if (isStr(a) || isStr(b) || a === null || b === null) return false;
    var na = pyNumber(a);
    var nb = pyNumber(b);
    if (na !== undefined && nb !== undefined) return numbersEqual(na, nb);
    if (Array.isArray(a) && Array.isArray(b)) {
      if (a.length !== b.length) return false;
      for (var i = 0; i < a.length; i++) if (!pyEquals(a[i], b[i])) return false;
      return true;
    }
    if (a instanceof PyDict && b instanceof PyDict) {
      if (a.map.size !== b.map.size) return false;
      var ok = true;
      a.map.forEach(function (v, k) {
        if (!b.map.has(k) || !pyEquals(v, b.map.get(k))) ok = false;
      });
      return ok;
    }
    return false;
  }
  function pyNumber(v) {
    if (typeof v === "boolean") return { big: v ? 1n : 0n };
    if (v instanceof PyInt) return { big: v.v };
    if (v instanceof PyFloat) return { num: v.v };
    return undefined;
  }
  function numbersEqual(x, y) {
    if (x.big !== undefined && y.big !== undefined) return x.big === y.big;
    if (x.num !== undefined && y.num !== undefined) return x.num === y.num;
    var f = x.num !== undefined ? x.num : y.num;
    var i = x.big !== undefined ? x.big : y.big;
    if (!isFinite(f) || Math.floor(f) !== f) return false;
    return BigInt(f) === i;
  }

  // --- Unicode, as Python reads it ------------------------------------------------------------

  var ND = /^\p{Nd}$/u;
  var NONPRINTABLE = /^[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\p{Zl}\p{Zp}\p{Zs}]$/u;

  // Code points with Numeric_Type=Digit: str.isdigit() is True, str.isdecimal() is False, and
  // int() refuses them. JavaScript has no property for this, so they are listed.
  var DIGIT_ONLY = parseRanges(
    "b2-b3,b9,1369-1371,19da,2070,2074-2079,2080-2089,2460-2468,2474-247c,2488-2490,24ea," +
      "24f5-24fd,24ff,2776-277e,2780-2788,278a-2792,10a40-10a43,10e60-10e68,11052-1105a," +
      "1f100-1f10a"
  );

  function parseRanges(text) {
    return text.split(",").map(function (part) {
      var ends = part.split("-");
      var lo = parseInt(ends[0], 16);
      return [lo, ends.length > 1 ? parseInt(ends[1], 16) : lo];
    });
  }
  function inRanges(cp, ranges) {
    for (var i = 0; i < ranges.length; i++) if (cp >= ranges[i][0] && cp <= ranges[i][1]) return true;
    return false;
  }

  // The value of a decimal digit (General_Category Nd), or -1. Unicode encodes every run of
  // decimal digits as 0..9 in order, so a digit's value is its distance from its run's start.
  function decimalValue(cp) {
    if (cp >= 0x30 && cp <= 0x39) return cp - 0x30;
    if (cp < 0x80 || !ND.test(String.fromCodePoint(cp))) return -1;
    var start = cp;
    while (start > 0 && ND.test(String.fromCodePoint(start - 1))) start--;
    return (cp - start) % 10;
  }

  function codePoints(s) {
    var out = [];
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
        var d = s.charCodeAt(i + 1);
        if (d >= 0xdc00 && d <= 0xdfff) {
          out.push((c - 0xd800) * 0x400 + (d - 0xdc00) + 0x10000);
          i++;
          continue;
        }
      }
      out.push(c);
    }
    return out;
  }
  function fromCodePoints(cps) {
    var s = "";
    for (var i = 0; i < cps.length; i++) {
      var cp = cps[i];
      if (cp >= 0xd800 && cp <= 0xdfff) s += String.fromCharCode(cp);
      else s += String.fromCodePoint(cp);
    }
    return s;
  }

  function pyIsDigit(s) {
    var cps = codePoints(s);
    if (!cps.length) return false;
    for (var i = 0; i < cps.length; i++) {
      if (decimalValue(cps[i]) < 0 && !inRanges(cps[i], DIGIT_ONLY)) return false;
    }
    return true;
  }

  // Python's int() of a string str.isdigit() accepted: a decimal number, or the ValueError.
  var MAX_STR_DIGITS = 4300;
  function pyIntOfDigits(s) {
    var cps = codePoints(s);
    var text = "";
    for (var i = 0; i < cps.length; i++) {
      var v = decimalValue(cps[i]);
      if (v < 0) throw valueError("invalid literal for int() with base 10: " + pyReprStr(s));
      text += String(v);
    }
    if (cps.length > MAX_STR_DIGITS) throw intLimit(cps.length);
    return BigInt(text);
  }
  function intLimit(digits) {
    return valueError(
      "Exceeds the limit (" + MAX_STR_DIGITS + " digits) for integer string conversion: value " +
        "has " + digits + " digits; use sys.set_int_max_str_digits() to increase the limit"
    );
  }

  // str.casefold(): the JavaScript lower-case mapping, except where Unicode's full case folding
  // differs from it (listed: "cp:folded.folded,...", hexadecimal).
  var CASEFOLD_EXCEPTIONS = (function () {
    var table = new Map();
    var text =
    "b5:3bc,df:73.73,149:2bc.6e,17f:73,1f0:6a.30c,345:3b9,390:3b9.308.301,3b0:3c5.308.301,3c2:3c3,3d0" +
    ":3b2,3d1:3b8,3d5:3c6,3d6:3c0,3f0:3ba,3f1:3c1,3f5:3b5,587:565.582,13a0:13a0,13a1:13a1,13a2:13a2,1" +
    "3a3:13a3,13a4:13a4,13a5:13a5,13a6:13a6,13a7:13a7,13a8:13a8,13a9:13a9,13aa:13aa,13ab:13ab,13ac:13" +
    "ac,13ad:13ad,13ae:13ae,13af:13af,13b0:13b0,13b1:13b1,13b2:13b2,13b3:13b3,13b4:13b4,13b5:13b5,13b" +
    "6:13b6,13b7:13b7,13b8:13b8,13b9:13b9,13ba:13ba,13bb:13bb,13bc:13bc,13bd:13bd,13be:13be,13bf:13bf" +
    ",13c0:13c0,13c1:13c1,13c2:13c2,13c3:13c3,13c4:13c4,13c5:13c5,13c6:13c6,13c7:13c7,13c8:13c8,13c9:" +
    "13c9,13ca:13ca,13cb:13cb,13cc:13cc,13cd:13cd,13ce:13ce,13cf:13cf,13d0:13d0,13d1:13d1,13d2:13d2,1" +
    "3d3:13d3,13d4:13d4,13d5:13d5,13d6:13d6,13d7:13d7,13d8:13d8,13d9:13d9,13da:13da,13db:13db,13dc:13" +
    "dc,13dd:13dd,13de:13de,13df:13df,13e0:13e0,13e1:13e1,13e2:13e2,13e3:13e3,13e4:13e4,13e5:13e5,13e" +
    "6:13e6,13e7:13e7,13e8:13e8,13e9:13e9,13ea:13ea,13eb:13eb,13ec:13ec,13ed:13ed,13ee:13ee,13ef:13ef" +
    ",13f0:13f0,13f1:13f1,13f2:13f2,13f3:13f3,13f4:13f4,13f5:13f5,13f8:13f0,13f9:13f1,13fa:13f2,13fb:" +
    "13f3,13fc:13f4,13fd:13f5,1c80:432,1c81:434,1c82:43e,1c83:441,1c84:442,1c85:442,1c86:44a,1c87:463" +
    ",1c88:a64b,1e96:68.331,1e97:74.308,1e98:77.30a,1e99:79.30a,1e9a:61.2be,1e9b:1e61,1e9e:73.73,1f50" +
    ":3c5.313,1f52:3c5.313.300,1f54:3c5.313.301,1f56:3c5.313.342,1f80:1f00.3b9,1f81:1f01.3b9,1f82:1f0" +
    "2.3b9,1f83:1f03.3b9,1f84:1f04.3b9,1f85:1f05.3b9,1f86:1f06.3b9,1f87:1f07.3b9,1f88:1f00.3b9,1f89:1" +
    "f01.3b9,1f8a:1f02.3b9,1f8b:1f03.3b9,1f8c:1f04.3b9,1f8d:1f05.3b9,1f8e:1f06.3b9,1f8f:1f07.3b9,1f90" +
    ":1f20.3b9,1f91:1f21.3b9,1f92:1f22.3b9,1f93:1f23.3b9,1f94:1f24.3b9,1f95:1f25.3b9,1f96:1f26.3b9,1f" +
    "97:1f27.3b9,1f98:1f20.3b9,1f99:1f21.3b9,1f9a:1f22.3b9,1f9b:1f23.3b9,1f9c:1f24.3b9,1f9d:1f25.3b9," +
    "1f9e:1f26.3b9,1f9f:1f27.3b9,1fa0:1f60.3b9,1fa1:1f61.3b9,1fa2:1f62.3b9,1fa3:1f63.3b9,1fa4:1f64.3b" +
    "9,1fa5:1f65.3b9,1fa6:1f66.3b9,1fa7:1f67.3b9,1fa8:1f60.3b9,1fa9:1f61.3b9,1faa:1f62.3b9,1fab:1f63." +
    "3b9,1fac:1f64.3b9,1fad:1f65.3b9,1fae:1f66.3b9,1faf:1f67.3b9,1fb2:1f70.3b9,1fb3:3b1.3b9,1fb4:3ac." +
    "3b9,1fb6:3b1.342,1fb7:3b1.342.3b9,1fbc:3b1.3b9,1fbe:3b9,1fc2:1f74.3b9,1fc3:3b7.3b9,1fc4:3ae.3b9," +
    "1fc6:3b7.342,1fc7:3b7.342.3b9,1fcc:3b7.3b9,1fd2:3b9.308.300,1fd3:3b9.308.301,1fd6:3b9.342,1fd7:3" +
    "b9.308.342,1fe2:3c5.308.300,1fe3:3c5.308.301,1fe4:3c1.313,1fe6:3c5.342,1fe7:3c5.308.342,1ff2:1f7" +
    "c.3b9,1ff3:3c9.3b9,1ff4:3ce.3b9,1ff6:3c9.342,1ff7:3c9.342.3b9,1ffc:3c9.3b9,ab70:13a0,ab71:13a1,a" +
    "b72:13a2,ab73:13a3,ab74:13a4,ab75:13a5,ab76:13a6,ab77:13a7,ab78:13a8,ab79:13a9,ab7a:13aa,ab7b:13" +
    "ab,ab7c:13ac,ab7d:13ad,ab7e:13ae,ab7f:13af,ab80:13b0,ab81:13b1,ab82:13b2,ab83:13b3,ab84:13b4,ab8" +
    "5:13b5,ab86:13b6,ab87:13b7,ab88:13b8,ab89:13b9,ab8a:13ba,ab8b:13bb,ab8c:13bc,ab8d:13bd,ab8e:13be" +
    ",ab8f:13bf,ab90:13c0,ab91:13c1,ab92:13c2,ab93:13c3,ab94:13c4,ab95:13c5,ab96:13c6,ab97:13c7,ab98:" +
    "13c8,ab99:13c9,ab9a:13ca,ab9b:13cb,ab9c:13cc,ab9d:13cd,ab9e:13ce,ab9f:13cf,aba0:13d0,aba1:13d1,a" +
    "ba2:13d2,aba3:13d3,aba4:13d4,aba5:13d5,aba6:13d6,aba7:13d7,aba8:13d8,aba9:13d9,abaa:13da,abab:13" +
    "db,abac:13dc,abad:13dd,abae:13de,abaf:13df,abb0:13e0,abb1:13e1,abb2:13e2,abb3:13e3,abb4:13e4,abb" +
    "5:13e5,abb6:13e6,abb7:13e7,abb8:13e8,abb9:13e9,abba:13ea,abbb:13eb,abbc:13ec,abbd:13ed,abbe:13ee" +
    ",abbf:13ef,fb00:66.66,fb01:66.69,fb02:66.6c,fb03:66.66.69,fb04:66.66.6c,fb05:73.74,fb06:73.74,fb" +
    "13:574.576,fb14:574.565,fb15:574.56b,fb16:57e.576,fb17:574.56d";
    text.split(",").forEach(function (entry) {
      var parts = entry.split(":");
      table.set(
        parseInt(parts[0], 16),
        String.fromCodePoint.apply(null, parts[1].split(".").map(function (h) {
          return parseInt(h, 16);
        }))
      );
    });
    return table;
  })();

  function pyCasefold(s) {
    var cps = codePoints(s);
    var out = "";
    for (var i = 0; i < cps.length; i++) {
      var cp = cps[i];
      if (cp >= 0xd800 && cp <= 0xdfff) {
        out += String.fromCharCode(cp);
      } else if (CASEFOLD_EXCEPTIONS.has(cp)) {
        out += CASEFOLD_EXCEPTIONS.get(cp);
      } else {
        out += String.fromCodePoint(cp).toLowerCase();
      }
    }
    return out;
  }

  function pyIsPrintable(cp) {
    if (cp === 0x20) return true;
    if (cp >= 0xd800 && cp <= 0xdfff) return false;
    return !NONPRINTABLE.test(String.fromCodePoint(cp));
  }

  // Python's str ordering: by code point, not by UTF-16 unit.
  function cmpStr(a, b) {
    if (a === b) return 0;
    var n = Math.min(a.length, b.length);
    for (var i = 0; i < n; i++) {
      var x = a.charCodeAt(i);
      var y = b.charCodeAt(i);
      if (x !== y) {
        var xs = x >= 0xd800 && x <= 0xdfff;
        var ys = y >= 0xd800 && y <= 0xdfff;
        if (xs && !ys && y >= 0xe000) return 1;
        if (ys && !xs && x >= 0xe000) return -1;
        return x < y ? -1 : 1;
      }
    }
    return a.length < b.length ? -1 : a.length > b.length ? 1 : 0;
  }
  function sortedStrs(list) {
    return list.slice().sort(cmpStr);
  }

  // --- repr() and str(), as f-strings and messages show values --------------------------------

  function hex(n, width) {
    var s = n.toString(16);
    while (s.length < width) s = "0" + s;
    return s;
  }

  function pyReprStr(s) {
    var quote = "'";
    if (s.indexOf("'") >= 0 && s.indexOf('"') < 0) quote = '"';
    var out = quote;
    var cps = codePoints(s);
    for (var i = 0; i < cps.length; i++) {
      var cp = cps[i];
      var ch = cp >= 0xd800 && cp <= 0xdfff ? String.fromCharCode(cp) : String.fromCodePoint(cp);
      if (ch === quote || ch === "\\") out += "\\" + ch;
      else if (ch === "\t") out += "\\t";
      else if (ch === "\n") out += "\\n";
      else if (ch === "\r") out += "\\r";
      else if (cp < 0x20 || cp === 0x7f) out += "\\x" + hex(cp, 2);
      else if (cp < 0x7f) out += ch;
      else if (pyIsPrintable(cp)) out += ch;
      else if (cp <= 0xff) out += "\\x" + hex(cp, 2);
      else if (cp <= 0xffff) out += "\\u" + hex(cp, 4);
      else out += "\\U" + hex(cp, 8);
    }
    return out + quote;
  }

  function pyRepr(v) {
    if (v === null) return "None";
    if (v === true) return "True";
    if (v === false) return "False";
    if (isStr(v)) return pyReprStr(v);
    if (v instanceof PyInt) return v.v.toString();
    if (v instanceof PyFloat) return floatRepr(v.v);
    if (Array.isArray(v)) return "[" + v.map(pyRepr).join(", ") + "]";
    if (v instanceof PyDict) {
      var parts = [];
      v.map.forEach(function (value, key) {
        parts.push(pyReprStr(key) + ": " + pyRepr(value));
      });
      return "{" + parts.join(", ") + "}";
    }
    return String(v);
  }

  function pyStr(v) {
    return isStr(v) ? v : pyRepr(v);
  }

  // repr(float): the shortest digits that read back as the same float, in Python's layout.
  function floatRepr(x) {
    if (x !== x) return "nan";
    if (x === Infinity) return "inf";
    if (x === -Infinity) return "-inf";
    if (x === 0) return 1 / x < 0 ? "-0.0" : "0.0";
    var sign = x < 0 ? "-" : "";
    var e = Math.abs(x).toExponential();
    var at = e.indexOf("e");
    var digits = e.slice(0, at).replace(".", "");
    var exp = parseInt(e.slice(at + 1), 10);
    var decpt = exp + 1;
    var body;
    if (decpt > -4 && decpt <= 16) {
      if (decpt <= 0) body = "0." + "0".repeat(-decpt) + digits;
      else if (decpt >= digits.length) body = digits + "0".repeat(decpt - digits.length) + ".0";
      else body = digits.slice(0, decpt) + "." + digits.slice(decpt);
    } else {
      var mag = Math.abs(exp);
      body = digits[0] + (digits.length > 1 ? "." + digits.slice(1) : "") + "e" +
        (exp < 0 ? "-" : "+") + (mag < 10 ? "0" + mag : String(mag));
    }
    return sign + body;
  }

  // --- UTF-8 ----------------------------------------------------------------------------------

  // bytes.decode("utf-8"), strict: null where Python raises UnicodeDecodeError. A byte-order mark
  // is kept as U+FEFF, as Python keeps it.
  function decodeUtf8(bytes) {
    var out = [];
    var chunk = "";
    var i = 0;
    var n = bytes.length;
    while (i < n) {
      var b = bytes[i];
      var cp;
      if (b < 0x80) {
        cp = b;
        i += 1;
      } else {
        var need, min;
        if (b >= 0xc2 && b <= 0xdf) { need = 1; cp = b & 0x1f; min = 0x80; }
        else if (b >= 0xe0 && b <= 0xef) { need = 2; cp = b & 0x0f; min = 0x800; }
        else if (b >= 0xf0 && b <= 0xf4) { need = 3; cp = b & 0x07; min = 0x10000; }
        else return null;
        for (var k = 1; k <= need; k++) {
          if (i + k >= n) return null;
          var c = bytes[i + k];
          if ((c & 0xc0) !== 0x80) return null;
          cp = (cp << 6) | (c & 0x3f);
        }
        if (cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return null;
        i += need + 1;
      }
      chunk += cp < 0x10000 ? String.fromCharCode(cp) : String.fromCodePoint(cp);
      if (chunk.length >= 8192) {
        out.push(chunk);
        chunk = "";
      }
    }
    out.push(chunk);
    return out.join("");
  }

  // str.encode("utf-8"): the bytes, or the UnicodeEncodeError Python raises on a lone surrogate.
  function encodeUtf8(s) {
    var cps = codePoints(s);
    var bad = -1;
    for (var i = 0; i < cps.length; i++) {
      if (cps[i] >= 0xd800 && cps[i] <= 0xdfff) {
        bad = i;
        break;
      }
    }
    if (bad >= 0) {
      var end = bad;
      while (end + 1 < cps.length && cps[end + 1] >= 0xd800 && cps[end + 1] <= 0xdfff) end++;
      var message = end === bad
        ? "'utf-8' codec can't encode character '\\u" + hex(cps[bad], 4) + "' in position " + bad +
          ": surrogates not allowed"
        : "'utf-8' codec can't encode characters in position " + bad + "-" + end +
          ": surrogates not allowed";
      throw new PyErr("UnicodeEncodeError", message, true);
    }
    var out = [];
    for (var j = 0; j < cps.length; j++) {
      var cp = cps[j];
      if (cp < 0x80) out.push(cp);
      else if (cp < 0x800) out.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
      else if (cp < 0x10000) out.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
      else {
        out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f),
          0x80 | (cp & 0x3f));
      }
    }
    return new Uint8Array(out);
  }

  // --- json.loads, as verify.py calls it --------------------------------------------------------
  // A port of CPython's C scanner (Modules/_json.c): the same acceptance, the same error messages
  // at the same positions, with verify.py's object_pairs_hook (_refuse_duplicate_keys) and
  // parse_constant (_refuse_constant). Positions are counted in code points, as Python counts.

  function JsonError(message) {
    this.message = message;
  }

  function jsonErrorAt(text, msg, pos16) {
    var pos = 0;
    var lastNl = -1;
    var i = 0;
    var cp = 0;
    while (i < pos16) {
      var c = text.charCodeAt(i);
      if (c === 10) lastNl = cp;
      if (c >= 0xd800 && c <= 0xdbff && i + 1 < text.length) {
        var d = text.charCodeAt(i + 1);
        if (d >= 0xdc00 && d <= 0xdfff) i++;
      }
      i++;
      cp++;
    }
    pos = cp;
    var lineno = 1;
    for (var k = 0; k < pos16; k++) if (text.charCodeAt(k) === 10) lineno++;
    var colno = pos - lastNl;
    return new PyErr(
      "JSONDecodeError",
      msg + ": line " + lineno + " column " + colno + " (char " + pos + ")",
      true
    );
  }

  function isWs(c) {
    return c === 32 || c === 9 || c === 10 || c === 13;
  }
  function isDigitCode(c) {
    return c >= 48 && c <= 57;
  }

  function StopIteration(idx) {
    this.idx = idx;
  }

  function Scanner(text, options) {
    this.s = text;
    this.len = text.length;
    this.trailingComma = !!options.trailingCommaMessages;
  }

  Scanner.prototype.err = function (msg, pos) {
    throw jsonErrorAt(this.s, msg, pos);
  };

  Scanner.prototype.scanOnce = function (idx) {
    var s = this.s;
    var length = this.len;
    if (idx >= length) throw new StopIteration(idx);
    var c = s.charCodeAt(idx);
    switch (c) {
      case 34: // "
        return this.scanString(idx + 1);
      case 123: // {
        return this.parseObject(idx + 1);
      case 91: // [
        return this.parseArray(idx + 1);
      case 110: // n
        if (idx + 3 < length && s.substr(idx + 1, 3) === "ull") return [null, idx + 4];
        break;
      case 116: // t
        if (idx + 3 < length && s.substr(idx + 1, 3) === "rue") return [true, idx + 4];
        break;
      case 102: // f
        if (idx + 4 < length && s.substr(idx + 1, 4) === "alse") return [false, idx + 5];
        break;
      case 78: // N
        if (idx + 2 < length && s.substr(idx + 1, 2) === "aN") refuseConstant("NaN");
        break;
      case 73: // I
        if (idx + 7 < length && s.substr(idx + 1, 7) === "nfinity") refuseConstant("Infinity");
        break;
      case 45: // -
        if (idx + 8 < length && s.substr(idx + 1, 8) === "Infinity") refuseConstant("-Infinity");
        break;
    }
    return this.matchNumber(idx);
  };

  Scanner.prototype.matchNumber = function (start) {
    var s = this.s;
    var endIdx = this.len - 1;
    var idx = start;
    var isFloat = false;
    if (s.charCodeAt(idx) === 45) {
      idx++;
      if (idx > endIdx) throw new StopIteration(start);
    }
    var c = s.charCodeAt(idx);
    if (c >= 49 && c <= 57) {
      idx++;
      while (idx <= endIdx && isDigitCode(s.charCodeAt(idx))) idx++;
    } else if (c === 48) {
      idx++;
    } else {
      throw new StopIteration(start);
    }
    if (idx < endIdx && s.charCodeAt(idx) === 46 && isDigitCode(s.charCodeAt(idx + 1))) {
      isFloat = true;
      idx += 2;
      while (idx <= endIdx && isDigitCode(s.charCodeAt(idx))) idx++;
    }
    if (idx < endIdx && (s.charCodeAt(idx) === 101 || s.charCodeAt(idx) === 69)) {
      var eStart = idx;
      idx++;
      if (idx < endIdx && (s.charCodeAt(idx) === 45 || s.charCodeAt(idx) === 43)) idx++;
      while (idx <= endIdx && isDigitCode(s.charCodeAt(idx))) idx++;
      if (isDigitCode(s.charCodeAt(idx - 1))) isFloat = true;
      else idx = eStart;
    }
    var numstr = s.slice(start, idx);
    if (isFloat) return [new PyFloat(Number(numstr)), idx];
    var digits = numstr.charCodeAt(0) === 45 ? numstr.length - 1 : numstr.length;
    if (digits > MAX_STR_DIGITS) throw intLimit(digits);
    return [new PyInt(BigInt(numstr)), idx];
  };

  function hexDigit(c) {
    if (c >= 48 && c <= 57) return c - 48;
    if (c >= 97 && c <= 102) return c - 87;
    if (c >= 65 && c <= 70) return c - 55;
    return -1;
  }

  Scanner.prototype.scanString = function (end) {
    var s = this.s;
    var len = this.len;
    var begin = end - 1;
    var chunks = [];
    var next;
    for (;;) {
      var c = 0;
      for (next = end; next < len; next++) {
        c = s.charCodeAt(next);
        if (c === 34 || c === 92) break;
        if (c <= 0x1f) this.err("Invalid control character at", next);
      }
      if (!(c === 34 || c === 92) || next >= len) this.err("Unterminated string starting at", begin);
      if (next !== end) chunks.push(s.slice(end, next));
      next++;
      if (c === 34) {
        end = next;
        break;
      }
      if (next === len) this.err("Unterminated string starting at", begin);
      c = s.charCodeAt(next);
      var out;
      if (c !== 117) {
        end = next + 1;
        switch (c) {
          case 34: out = '"'; break;
          case 92: out = "\\"; break;
          case 47: out = "/"; break;
          case 98: out = "\b"; break;
          case 102: out = "\f"; break;
          case 110: out = "\n"; break;
          case 114: out = "\r"; break;
          case 116: out = "\t"; break;
          default: this.err("Invalid \\escape", end - 2);
        }
      } else {
        var u = 0;
        next++;
        end = next + 4;
        if (end >= len) this.err("Invalid \\uXXXX escape", next - 1);
        for (; next < end; next++) {
          var h = hexDigit(s.charCodeAt(next));
          if (h < 0) this.err("Invalid \\uXXXX escape", end - 5);
          u = (u << 4) | h;
        }
        if (u >= 0xd800 && u <= 0xdbff && end + 6 < len &&
          s.charCodeAt(next++) === 92 && s.charCodeAt(next++) === 117) {
          var u2 = 0;
          end += 6;
          for (; next < end; next++) {
            var h2 = hexDigit(s.charCodeAt(next));
            if (h2 < 0) this.err("Invalid \\uXXXX escape", end - 5);
            u2 = (u2 << 4) | h2;
          }
          if (u2 >= 0xdc00 && u2 <= 0xdfff) {
            out = String.fromCharCode(u, u2);
          } else {
            end -= 6;
            out = String.fromCharCode(u);
          }
        } else {
          out = String.fromCharCode(u);
        }
      }
      chunks.push(out);
    }
    return [chunks.join(""), end];
  };

  Scanner.prototype.parseObject = function (idx) {
    var s = this.s;
    var endIdx = this.len - 1;
    var pairs = [];
    while (idx <= endIdx && isWs(s.charCodeAt(idx))) idx++;
    if (idx > endIdx || s.charCodeAt(idx) !== 125) {
      for (;;) {
        if (idx > endIdx || s.charCodeAt(idx) !== 34) {
          this.err("Expecting property name enclosed in double quotes", idx);
        }
        var key = this.scanString(idx + 1);
        idx = key[1];
        while (idx <= endIdx && isWs(s.charCodeAt(idx))) idx++;
        if (idx > endIdx || s.charCodeAt(idx) !== 58) this.err("Expecting ':' delimiter", idx);
        idx++;
        while (idx <= endIdx && isWs(s.charCodeAt(idx))) idx++;
        var val = this.scanOnce(idx);
        pairs.push([key[0], val[0]]);
        idx = val[1];
        while (idx <= endIdx && isWs(s.charCodeAt(idx))) idx++;
        if (idx <= endIdx && s.charCodeAt(idx) === 125) break;
        if (idx > endIdx || s.charCodeAt(idx) !== 44) this.err("Expecting ',' delimiter", idx);
        var commaIdx = idx;
        idx++;
        while (idx <= endIdx && isWs(s.charCodeAt(idx))) idx++;
        if (this.trailingComma && idx <= endIdx && s.charCodeAt(idx) === 125) {
          this.err("Illegal trailing comma before end of object", commaIdx);
        }
      }
    }
    return [refuseDuplicateKeys(pairs), idx + 1];
  };

  Scanner.prototype.parseArray = function (idx) {
    var s = this.s;
    var endIdx = this.len - 1;
    var items = [];
    while (idx <= endIdx && isWs(s.charCodeAt(idx))) idx++;
    if (idx > endIdx || s.charCodeAt(idx) !== 93) {
      for (;;) {
        var val = this.scanOnce(idx);
        items.push(val[0]);
        idx = val[1];
        while (idx <= endIdx && isWs(s.charCodeAt(idx))) idx++;
        if (idx <= endIdx && s.charCodeAt(idx) === 93) break;
        if (idx > endIdx || s.charCodeAt(idx) !== 44) this.err("Expecting ',' delimiter", idx);
        var commaIdx = idx;
        idx++;
        while (idx <= endIdx && isWs(s.charCodeAt(idx))) idx++;
        if (this.trailingComma && idx <= endIdx && s.charCodeAt(idx) === 93) {
          this.err("Illegal trailing comma before end of array", commaIdx);
        }
      }
    }
    return [items, idx + 1];
  };

  // verify.py's _refuse_duplicate_keys, run as the object closes, as object_pairs_hook is.
  function refuseDuplicateKeys(pairs) {
    var out = new PyDict();
    for (var i = 0; i < pairs.length; i++) {
      var key = pairs[i][0];
      if (out.has(key)) {
        throw kitRefused("repeats the key " + pyReprStr(key) + ", so which value counts is ambiguous");
      }
      out.set(key, pairs[i][1]);
    }
    return out;
  }

  // verify.py's _refuse_constant.
  function refuseConstant(name) {
    throw kitRefused("holds " + name + ", which is not a JSON number");
  }

  // json.loads(text, object_pairs_hook=..., parse_constant=...): the value, or a PyErr.
  function jsonLoads(text, options) {
    if (text.charCodeAt(0) === 0xfeff) {
      throw jsonErrorAt(text, "Unexpected UTF-8 BOM (decode using utf-8-sig)", 0);
    }
    var scanner = new Scanner(text, options || {});
    var idx = 0;
    while (idx < text.length && isWs(text.charCodeAt(idx))) idx++;
    var result;
    try {
      result = scanner.scanOnce(idx);
    } catch (e) {
      if (e instanceof StopIteration) throw jsonErrorAt(text, "Expecting value", e.idx);
      throw e;
    }
    var end = result[1];
    while (end < text.length && isWs(text.charCodeAt(end))) end++;
    if (end !== text.length) throw jsonErrorAt(text, "Extra data", end);
    return result[0];
  }

  // verify.py's _json_depth: brackets outside strings, counted before anything is parsed.
  var JSON_STRING = /"[^"\\]*(?:\\[\s\S][^"\\]*)*"/g;
  function jsonDepth(text) {
    var stripped = text.replace(JSON_STRING, '""');
    var depth = 0;
    var deepest = 0;
    for (var i = 0; i < stripped.length; i++) {
      var c = stripped.charCodeAt(i);
      if (c === 91 || c === 123) {
        depth++;
        if (depth > deepest) deepest = depth;
      } else if (c === 93 || c === 125) {
        depth--;
      }
    }
    return deepest;
  }

  // --- canonical JSON and hashing (verify.py: _normalize_timestamp .. _chain_root) --------------

  var GENESIS = sha256Hex(encodeUtf8("OEA-GENESIS-v1"));

  var ISO_Z = new RegExp(
    "^(\\p{Nd}{4})-(\\p{Nd}{2})-(\\p{Nd}{2})[T ](\\p{Nd}{2}):(\\p{Nd}{2})(?::(\\p{Nd}{2}))?" +
      "(?:\\.(\\p{Nd}+))?(Z|[+-]\\p{Nd}{2}:?\\p{Nd}{2})?\\n?$",
    "u"
  );

  function digitsValue(s) {
    var cps = codePoints(s);
    var v = 0;
    for (var i = 0; i < cps.length; i++) v = v * 10 + decimalValue(cps[i]);
    return v;
  }

  var DAYS_IN_MONTH = [0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  var DAYS_BEFORE_MONTH = [0, 0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
  function isLeap(y) {
    return y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0);
  }
  function daysIn(y, m) {
    return m === 2 && isLeap(y) ? 29 : DAYS_IN_MONTH[m];
  }
  function ymdToOrdinal(y, m, d) {
    var y1 = y - 1;
    return y1 * 365 + Math.floor(y1 / 4) - Math.floor(y1 / 100) + Math.floor(y1 / 400) +
      DAYS_BEFORE_MONTH[m] + (m > 2 && isLeap(y) ? 1 : 0) + d;
  }
  function ordinalToYmd(n) {
    n -= 1;
    var n400 = Math.floor(n / 146097);
    n -= n400 * 146097;
    var year = n400 * 400 + 1;
    var n100 = Math.floor(n / 36524);
    n -= n100 * 36524;
    var n4 = Math.floor(n / 1461);
    n -= n4 * 1461;
    var n1 = Math.floor(n / 365);
    n -= n1 * 365;
    year += n100 * 100 + n4 * 4 + n1;
    if (n1 === 4 || n100 === 4) return [year - 1, 12, 31];
    var leap = n1 === 3 && (n4 !== 24 || n100 === 3);
    var month = (n + 50) >> 5;
    var preceding = DAYS_BEFORE_MONTH[month] + (month > 2 && leap ? 1 : 0);
    if (preceding > n) {
      month -= 1;
      preceding -= DAYS_IN_MONTH[month] + (month === 2 && leap ? 1 : 0);
    }
    return [year, month, n - preceding + 1];
  }
  function pad(n, width) {
    var s = String(n);
    while (s.length < width) s = "0" + s;
    return s;
  }

  // verify.py's _normalize_timestamp, including what it does not catch: shifting a valid instant
  // past year 1 or 9999 raises OverflowError, which reaches main() as "could not be checked".
  function normalizeTimestamp(value) {
    var m = ISO_Z.exec(value);
    if (!m) return value;
    var ss = m[6] === undefined ? "00" : m[6];
    var frac = m[7];
    if (frac !== undefined) frac = frac.replace(/0+$/, "");
    var off = m[8];
    var year = digitsValue(m[1]);
    var mon = digitsValue(m[2]);
    var day = digitsValue(m[3]);
    var hh = digitsValue(m[4]);
    var mm = digitsValue(m[5]);
    var sec = digitsValue(ss);
    if (year < 1 || year > 9999 || mon < 1 || mon > 12 || day < 1 || day > daysIn(year, mon) ||
      hh > 23 || mm > 59 || sec > 59) {
      return value;
    }
    if (off !== undefined && off !== "Z" && off !== "+0000" && off !== "+00:00") {
      var digits = off.slice(1).replace(/:/g, "");
      var dcp = codePoints(digits);
      var minutes = digitsValue(fromCodePoints(dcp.slice(0, 2))) * 60 +
        digitsValue(fromCodePoints(dcp.slice(2, 4)));
      var total = (ymdToOrdinal(year, mon, day) * 86400) + hh * 3600 + mm * 60 + sec;
      total += (off.charAt(0) === "+" ? -1 : 1) * minutes * 60;
      var ord = Math.floor(total / 86400);
      if (ord < 1 || ord > ymdToOrdinal(9999, 12, 31)) {
        throw new PyErr("OverflowError", "date value out of range", false);
      }
      var rest = total - ord * 86400;
      var ymd = ordinalToYmd(ord);
      year = ymd[0]; mon = ymd[1]; day = ymd[2];
      hh = Math.floor(rest / 3600); mm = Math.floor((rest % 3600) / 60); sec = rest % 60;
    }
    var base = pad(year, 4) + "-" + pad(mon, 2) + "-" + pad(day, 2) + "T" + pad(hh, 2) + ":" +
      pad(mm, 2) + ":" + pad(sec, 2);
    if (frac) base += "." + frac;
    return base + "Z";
  }

  function canonicalize(v) {
    if (isStr(v)) return normalizeTimestamp(v);
    if (Array.isArray(v)) return v.map(canonicalize);
    if (v instanceof PyDict) {
      var out = new PyDict();
      v.map.forEach(function (value, key) {
        out.set(key, canonicalize(value));
      });
      return out;
    }
    return v;
  }

  function jsonStrNonAscii(s) {
    var out = '"';
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c === 34) out += '\\"';
      else if (c === 92) out += "\\\\";
      else if (c === 10) out += "\\n";
      else if (c === 13) out += "\\r";
      else if (c === 9) out += "\\t";
      else if (c === 8) out += "\\b";
      else if (c === 12) out += "\\f";
      else if (c < 0x20) out += "\\u" + hex(c, 4);
      else out += s.charAt(i);
    }
    return out + '"';
  }

  function jsonStrAscii(s) {
    var out = '"';
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c === 34) out += '\\"';
      else if (c === 92) out += "\\\\";
      else if (c === 10) out += "\\n";
      else if (c === 13) out += "\\r";
      else if (c === 9) out += "\\t";
      else if (c === 8) out += "\\b";
      else if (c === 12) out += "\\f";
      else if (c < 0x20 || c > 0x7e) out += "\\u" + hex(c, 4);
      else out += s.charAt(i);
    }
    return out + '"';
  }

  function jsonFloat(x, allowNan) {
    if (x !== x || x === Infinity || x === -Infinity) {
      // Python's own message differs; it is never printed: verify.py discards it in the header
      // check, and every other caller rejects a float before hashing.
      if (!allowNan) throw valueError("Out of range float values are not allowed in canonical JSON");
      return x !== x ? "NaN" : x > 0 ? "Infinity" : "-Infinity";
    }
    return floatRepr(x);
  }

  function sortedKeys(d) {
    return sortedStrs(Array.from(d.map.keys()));
  }

  // json.dumps(v, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
  function canonicalDumps(v) {
    if (v === null) return "null";
    if (v === true) return "true";
    if (v === false) return "false";
    if (isStr(v)) return jsonStrNonAscii(v);
    if (v instanceof PyInt) return v.v.toString();
    if (v instanceof PyFloat) return jsonFloat(v.v, false);
    if (Array.isArray(v)) return "[" + v.map(canonicalDumps).join(",") + "]";
    if (v instanceof PyDict) {
      return "{" + sortedKeys(v).map(function (k) {
        return jsonStrNonAscii(k) + ":" + canonicalDumps(v.map.get(k));
      }).join(",") + "}";
    }
    throw new PyErr("TypeError", "not JSON serializable", false);
  }

  // json.dumps(v, indent=2, sort_keys=True): what verify.py --json prints.
  function indentDumps(v, level) {
    level = level || 0;
    if (v === null) return "null";
    if (v === true) return "true";
    if (v === false) return "false";
    if (isStr(v)) return jsonStrAscii(v);
    if (v instanceof PyInt) return v.v.toString();
    if (v instanceof PyFloat) return jsonFloat(v.v, true);
    var inner = "\n" + "  ".repeat(level + 1);
    var close = "\n" + "  ".repeat(level);
    if (Array.isArray(v)) {
      if (!v.length) return "[]";
      return "[" + inner + v.map(function (x) {
        return indentDumps(x, level + 1);
      }).join("," + inner) + close + "]";
    }
    if (v instanceof PyDict) {
      if (!v.map.size) return "{}";
      return "{" + inner + sortedKeys(v).map(function (k) {
        return jsonStrAscii(k) + ": " + indentDumps(v.map.get(k), level + 1);
      }).join("," + inner) + close + "}";
    }
    throw new PyErr("TypeError", "not JSON serializable", false);
  }

  function contentHash(v) {
    return sha256Hex(encodeUtf8(canonicalDumps(canonicalize(v))));
  }

  function linkHash(index, recordId, content, prevHash) {
    return contentHash(
      new PyDict()
        .set("content_hash", content)
        .set("index", new PyInt(BigInt(index)))
        .set("prev_hash", prevHash)
        .set("record_id", recordId)
    );
  }

  function chainRoot(records) {
    var prev = GENESIS;
    for (var i = 0; i < records.length; i++) {
      var c = contentHash(records[i].payload);
      prev = linkHash(i, pyStr(records[i].record_id), c, prev);
    }
    return prev;
  }

  var INTEGRITY_SPEC = "2";
  var FIRST_FORMAT_WITH_HEADER = 11n;
  var NOT_HEADER = ["files", "records", "header_sha256"];

  // verify.py's _header_check: [state, problem or null].
  function headerCheck(manifest) {
    var spec = manifest.get("integrity_spec");
    var stated = manifest.get("header_sha256");
    if (spec === null && stated === null) {
      var recorded = manifest.get("format_version");
      if (isStr(recorded) && pyIsDigit(recorded)) {
        if (pyIntOfDigits(recorded) >= FIRST_FORMAT_WITH_HEADER) {
          return ["removed",
            "the manifest records format version " + recorded + ", which is written with a " +
            "header fingerprint, and carries none: header_sha256 was removed"];
        }
      }
      return ["not covered", null];
    }
    if (!pyEquals(spec, INTEGRITY_SPEC)) {
      return ["unknown",
        "the manifest names integrity spec " + pyRepr(spec) + "; this verifier reads spec 1 and " +
        "spec " + INTEGRITY_SPEC];
    }
    var header = new PyDict();
    manifest.map.forEach(function (value, key) {
      if (NOT_HEADER.indexOf(key) < 0) header.set(key, value);
    });
    var recomputed = null;
    try {
      recomputed = contentHash(header);
    } catch (e) {
      if (!(e instanceof PyErr) || !(e.valueError || e.type === "TypeError")) throw e;
      recomputed = null;
    }
    if (!isStr(stated) || recomputed !== stated) {
      return ["edited",
        "the manifest's header does not match its header_sha256: a header field (the format " +
        "version, the date, the root or another) was changed after the packet was written"];
    }
    return ["covered", null];
  }

  // --- paths, as pathlib reads them on each platform -------------------------------------------

  // PurePosixPath / PureWindowsPath: {drive, root, parts (without the anchor)}.
  function parsePath(value, platform, python) {
    if (platform !== "win32") {
      var root = "";
      if (value.charAt(0) === "/") {
        root = value.charAt(1) === "/" && value.charAt(2) !== "/" ? "//" : "/";
      }
      var rest = value.split("/").filter(function (p) {
        return p !== "" && p !== ".";
      });
      return { drive: "", root: root, parts: rest, absolute: root !== "" };
    }
    var p = value.replace(/\//g, "\\");
    var drive = "";
    var wroot = "";
    var tail = p;
    if (p.charAt(0) === "\\") {
      if (p.charAt(1) === "\\") {
        var start = p.slice(0, 8).toUpperCase() === "\\\\?\\UNC\\" ? 8 : 2;
        var index = p.indexOf("\\", start);
        var index2 = index < 0 ? -1 : p.indexOf("\\", index + 1);
        if (index < 0 || index2 < 0) {
          drive = p;
          tail = "";
        } else {
          drive = p.slice(0, index2);
          wroot = "\\";
          tail = p.slice(index2 + 1);
        }
      } else {
        wroot = "\\";
        tail = p.slice(1);
      }
    } else if (p.charAt(1) === ":") {
      drive = p.slice(0, 2);
      if (p.charAt(2) === "\\") {
        wroot = "\\";
        tail = p.slice(3);
      } else {
        tail = p.slice(2);
      }
    }
    if (!wroot && drive.charAt(0) === "\\" && drive.charAt(drive.length - 1) !== "\\") {
      var dparts = drive.split("\\");
      if ((dparts.length === 4 && "?.".indexOf(dparts[2]) < 0) || dparts.length === 6) wroot = "\\";
    }
    var parts = tail.split("\\").filter(function (x) {
      return x !== "" && x !== ".";
    });
    var absolute;
    if (python[0] > 3 || (python[0] === 3 && python[1] >= 13)) {
      var head = value.slice(0, 3).replace(/\//g, "\\");
      absolute = head.slice(1, 3) === ":\\" || head.slice(0, 2) === "\\\\";
    } else {
      absolute = !!(drive && wroot);
    }
    return { drive: drive, root: wroot, parts: parts, absolute: absolute };
  }

  // verify.py's _safe_relative.
  function safeRelative(value, label, opts) {
    if (!isStr(value) || !value) throw valueError(label + " must be a non-empty relative path");
    var path = parsePath(value, opts.platform, opts.python);
    var anchor = path.drive + path.root;
    var all = (anchor ? [anchor] : []).concat(path.parts);
    if (path.absolute || all.some(function (part) {
      return part === "" || part === "." || part === "..";
    })) {
      throw valueError(label + " must stay inside the kit");
    }
    return value;
  }

  // verify.py's _safe_manifest_name.
  function safeManifestName(value, opts) {
    var name = isStr(value) && value ? value : MANIFEST_NAME;
    var path = parsePath(name, opts.platform, opts.python);
    var last = path.parts.length ? path.parts[path.parts.length - 1] : "";
    if (last !== name || name === "." || name === "..") {
      throw valueError("manifest_file must be a file name, not a path");
    }
    return name;
  }

  function safeRedacted(values, opts) {
    var out = [];
    if (!Array.isArray(values)) return out;
    for (var i = 0; i < values.length; i++) {
      var v = safeRelative(values[i], "redacted file path", opts);
      if (out.indexOf(v) < 0) out.push(v);
    }
    return out;
  }

  // One folder's child by name, as the file system finds it: exactly on Linux; ignoring letter
  // case (and, on macOS, Unicode form) elsewhere; and on Windows ignoring trailing dots and
  // spaces, which Windows strips from a name before it looks.
  function lookup(dir, name, platform) {
    if (!dir || dir.kind !== "dir") return null;
    if (dir.children.has(name)) return { name: name, node: dir.children.get(name) };
    if (platform === "posix") return null;
    var want = name;
    if (platform === "win32") want = want.replace(/[. ]+$/, "");
    if (!want) return null;
    var key = foldName(want, platform);
    var found = null;
    dir.children.forEach(function (node, child) {
      if (!found && foldName(child, platform) === key) found = { name: child, node: node };
    });
    return found;
  }
  function foldName(name, platform) {
    return platform === "darwin" ? name.normalize("NFD").toLowerCase() : name.toUpperCase();
  }

  // --- the kit ---------------------------------------------------------------------------------

  var MANIFEST_NAME = "integrity_manifest.json";
  var MAX_PROVENANCE_BYTES = 1024 * 1024;
  var MAX_MANIFEST_BYTES = 16 * 1024 * 1024;
  var MAX_JSON_DEPTH = 32;
  var MAX_FILES = 10000;
  var MAX_PACKET_ENTRIES = 20000;
  var MAX_FOLDER_DEPTH = 32;
  var ENVELOPE_NAME = "snapshot_envelope.json";
  var ALLOWED_REDACTED = [ENVELOPE_NAME];
  var HEX_ROOT = /^[0-9a-f]{64}$/;

  // A file's bytes, read whole (for the two JSON files) or streamed into a hash.
  async function readAll(node) {
    var parts = [];
    var total = 0;
    for await (var chunk of node.chunks()) {
      parts.push(chunk);
      total += chunk.length;
    }
    var out = new Uint8Array(total);
    var at = 0;
    for (var i = 0; i < parts.length; i++) {
      out.set(parts[i], at);
      at += parts[i].length;
    }
    return out;
  }

  async function hashFile(node) {
    var h = new Sha256();
    for await (var chunk of node.chunks()) h.update(chunk);
    return h.hexdigest();
  }

  function readError(e) {
    return (e && (e.message || e.name)) || String(e);
  }

  // verify.py's _read_json_object.
  async function readJsonObject(node, label, limit, opts) {
    var data;
    if (node.size > limit) {
      throw kitRefused(label + " is larger than " + limit + " bytes, the most this verifier reads");
    }
    try {
      data = await readAll(node);
    } catch (e) {
      throw kitRefused(label + " could not be read: " + readError(e));
    }
    if (data.length > limit) {
      throw kitRefused(label + " is larger than " + limit + " bytes, the most this verifier reads");
    }
    var text = decodeUtf8(data);
    if (text === null) throw kitRefused(label + " is not valid UTF-8");
    if (jsonDepth(text) > MAX_JSON_DEPTH) {
      throw kitRefused(label + " nests deeper than " + MAX_JSON_DEPTH + " levels");
    }
    var value;
    try {
      value = jsonLoads(text, { trailingCommaMessages: atLeast(opts.python, 3, 13) });
    } catch (e) {
      if (e instanceof PyErr && e.type === "KitRefused") throw kitRefused(label + " " + e.message);
      if (e instanceof PyErr && e.valueError) {
        throw kitRefused(label + " is not valid JSON: " + e.message);
      }
      throw e;
    }
    if (!(value instanceof PyDict)) {
      throw kitRefused(label + " must hold a JSON object, not " + pyTypeName(value));
    }
    return value;
  }

  function atLeast(python, major, minor) {
    return python[0] > major || (python[0] === major && python[1] >= minor);
  }

  // Python's ``obj["key"]`` on a JSON value: the value, or the KeyError / TypeError it raises.
  function subscript(obj, key) {
    if (obj instanceof PyDict) {
      if (obj.has(key)) return obj.get(key);
      throw new PyErr("KeyError", pyReprStr(key), false);
    }
    if (Array.isArray(obj)) {
      throw new PyErr("TypeError", "list indices must be integers or slices, not str", false);
    }
    if (isStr(obj)) throw new PyErr("TypeError", "string indices must be integers, not 'str'", false);
    throw new PyErr("TypeError", "'" + pyTypeName(obj) + "' object is not subscriptable", false);
  }

  function sameNameKey(path) {
    return pyCasefold(path.normalize("NFC"));
  }

  // verify.py's _walk_packet, over the folder tree the caller handed in.
  function walkPacket(packetNode, problems, platform) {
    var found = new Map();
    var entries = 0;
    var stack = [[packetNode, 0, []]];
    while (stack.length) {
      var top = stack.pop();
      var folder = top[0];
      var depth = top[1];
      var prefix = top[2];
      var names = Array.from(folder.children.keys());
      names.sort(platform === "win32"
        ? function (a, b) {
          return cmpStr(a.toLowerCase(), b.toLowerCase()) || cmpStr(a, b);
        }
        : cmpStr);
      for (var i = 0; i < names.length; i++) {
        entries++;
        if (entries > MAX_PACKET_ENTRIES) {
          throw kitRefused(
            "packet/ holds more than " + MAX_PACKET_ENTRIES + " files and folders, the most " +
              "this verifier walks"
          );
        }
        var child = folder.children.get(names[i]);
        var relParts = prefix.concat([names[i]]);
        var rel = relParts.join("/");
        if (child.kind === "dir") {
          if (depth + 1 > MAX_FOLDER_DEPTH) {
            throw kitRefused("packet/ nests folders deeper than " + MAX_FOLDER_DEPTH + " levels: " + rel);
          }
          stack.push([child, depth + 1, relParts]);
        } else if (child.kind === "file") {
          found.set(rel, child);
        } else {
          problems.push("not a regular file: " + rel);
        }
      }
    }
    return found;
  }

  // Every character verify.py's _UNPRINTABLE names, escaped as _one_line escapes it.
  var UNPRINTABLE = /[\x00-\x1f\x7f-\x9f\u00a0\u061c\u2007\u200b-\u200f\u2028-\u202f\u2060-\u2069\ufeff]/g;
  function oneLine(text) {
    return text.replace(UNPRINTABLE, function (c) {
      return "\\u" + hex(c.charCodeAt(0), 4);
    });
  }

  // Where packet_dir lands: the folder node, how verify.py shows a path under it, and whether it
  // escaped the kit. ``given`` is pathlib's reading of packet_dir.
  function resolvePacketDir(kit, given, opts) {
    var parts = given.parts;
    if (opts.platform === "win32") {
      if (given.root) return { escapes: true };
      if (given.drive) {
        if (opts.kitDrive === null || opts.kitDrive === undefined) return { unknownDrive: given.drive };
        if (given.drive.toLowerCase() !== String(opts.kitDrive).toLowerCase()) return { escapes: true };
      }
    }
    var node = kit;
    var shown = [];
    var resolved = true;
    for (var i = 0; i < parts.length; i++) {
      var hit = resolved ? lookup(node, parts[i], opts.platform) : null;
      if (hit) {
        shown.push(opts.platform === "win32" ? hit.name : parts[i]);
        node = hit.node;
      } else {
        resolved = false;
        node = null;
        shown.push(parts[i]);
      }
    }
    return { escapes: false, node: node, shown: shown };
  }

  function hasNul(s) {
    return s.indexOf("\u0000") >= 0;
  }

  // verify.py's verify_kit and _verify_kit. ``kit`` is the folder tree: {kind: "dir", children:
  // Map(name -> node)}, a file being {kind: "file", size, chunks()}, where chunks() yields the
  // file's bytes as Uint8Arrays. Resolves to verify.py's result dictionary, as a PyDict.
  async function verifyKit(kit, options) {
    var opts = normalizeOptions(options);
    var rootSource = opts.expectRoot !== null ? "supplied" : "kit";
    try {
      return await verifyKitInner(kit, opts, rootSource);
    } catch (e) {
      if (e instanceof PyErr && e.type === "KitRefused") {
        return new PyDict().set("ok", false).set("root_source", rootSource).set("problems", [e.message]);
      }
      throw e;
    }
  }

  function normalizeOptions(options) {
    options = options || {};
    return {
      expectRoot: options.expectRoot === undefined ? null : options.expectRoot,
      platform: options.platform || "posix",
      python: options.python || [3, 13],
      kitDrive: options.kitDrive === undefined ? null : options.kitDrive,
    };
  }

  async function verifyKitInner(kit, opts, rootSource) {
    var problems = [];
    var plat = opts.platform;

    var provHit = lookup(kit, "provenance.json", plat);
    if (!provHit || provHit.node.kind !== "file") {
      throw kitRefused("provenance.json not found in the kit folder");
    }
    var prov = await readJsonObject(provHit.node, "provenance.json", MAX_PROVENANCE_BYTES, opts);

    var packetRel, given, where, manifestName, redacted;
    try {
      packetRel = safeRelative(prov.get("packet_dir", "packet"), "packet_dir", opts);
      given = parsePath(packetRel, plat, opts.python);
      if (plat !== "win32" && hasNul(packetRel)) throw nulInPath(plat);
      where = resolvePacketDir(kit, given, opts);
      if (where.unknownDrive) {
        throw kitRefused(
          "packet_dir names the drive " + where.unknownDrive + ", and whether that is inside the " +
            "kit depends on which drive the kit is on, which this page cannot see; run verify.py"
        );
      }
      if (where.escapes) throw valueError("packet_dir escapes the kit");
      manifestName = safeManifestName(prov.get("manifest_file", MANIFEST_NAME), opts);
      redacted = safeRedacted(prov.get("redacted_files", []), opts);
    } catch (e) {
      if (e instanceof PyErr && e.valueError) throw kitRefused(e.message);
      throw e;
    }

    // verify.py walks packet_dir's parts looking for a link; on Windows that lstat() is where a
    // NUL is refused, outside the try above, so it reaches main() as an unexpected error.
    if (plat === "win32" && hasNul(packetRel)) throw nulInPath(plat);

    var unexpectedRedactions = sortedStrs(redacted.filter(function (r) {
      return ALLOWED_REDACTED.indexOf(r) < 0;
    }));
    redacted = redacted.filter(function (r) {
      return ALLOWED_REDACTED.indexOf(r) >= 0;
    });

    var expectedRoot = prov.get("expected_manifest_root_hash");

    if (hasNul(manifestName)) throw nulInManifestName(plat);
    var manifestHit = where.node ? lookup(where.node, manifestName, plat) : null;
    var shownManifest = where.shown.concat([
      plat === "win32" && manifestHit ? manifestHit.name : manifestName,
    ]).join("/");
    if (!manifestHit || manifestHit.node.kind !== "file") {
      throw kitRefused("integrity manifest not found: " + shownManifest);
    }
    var manifest = await readJsonObject(
      manifestHit.node, "integrity manifest " + shownManifest, MAX_MANIFEST_BYTES, opts
    );
    var stored = manifest.get("files", []);
    var storedRoot = manifest.get("root_hash");
    var hc = headerCheck(manifest);
    var header = hc[0];
    if (hc[1] !== null) problems.push(hc[1]);
    if (!Array.isArray(stored)) throw kitRefused("invalid manifest: its files entry must be a list");
    if (stored.length > MAX_FILES) {
      throw kitRefused(
        "the manifest lists " + stored.length + " files; this verifier checks at most " + MAX_FILES
      );
    }
    var storedHash = new Map();
    var sameName = new Map();
    try {
      for (var i = 0; i < stored.length; i++) {
        var f = stored[i];
        var path = safeRelative(subscript(f, "path"), "manifest file path", opts);
        var want = subscript(f, "sha256");
        if (!isStr(want)) throw valueError("sha256 of " + path + " must be a string");
        var key = sameNameKey(path);
        if (sameName.has(key)) {
          var first = sameName.get(key);
          if (first === path) throw valueError("the manifest lists " + path + " twice");
          throw valueError(
            "the manifest lists " + first + " and " + path + ", which name the same file where " +
              "letter case or Unicode form is ignored"
          );
        }
        sameName.set(key, path);
        storedHash.set(path, want);
      }
    } catch (e) {
      if (e instanceof PyErr && (e.valueError || e.type === "KeyError" || e.type === "TypeError")) {
        throw kitRefused("invalid manifest file entry: " + e.message);
      }
      throw e;
    }

    unexpectedRedactions.forEach(function (name) {
      problems.push(
        "provenance.json lists a file as redacted that the kit writer never redacts: " + name
      );
    });

    var found = walkPacket(where.node, problems, plat);
    var present = sortedStrs(Array.from(found.keys()).filter(function (rel) {
      return rel !== manifestName;
    }));
    present.forEach(function (p) {
      if (!storedHash.has(p)) problems.push("added file not present in the manifest: " + p);
    });

    var records = [];
    var rederived = 0;
    var paths = sortedStrs(Array.from(storedHash.keys()));
    for (var j = 0; j < paths.length; j++) {
      var p = paths[j];
      var wanted = storedHash.get(p);
      if (found.has(p)) {
        var got;
        try {
          got = await hashFile(found.get(p));
        } catch (e) {
          problems.push("file could not be read: " + p + " (" + readError(e) + ")");
          continue;
        }
        if (got !== wanted) problems.push("content changed: " + p);
        rederived++;
        records.push({ record_id: p, payload: new PyDict().set("sha256", got) });
      } else if (redacted.indexOf(p) >= 0) {
        records.push({ record_id: p, payload: new PyDict().set("sha256", wanted) });
      } else {
        problems.push("deleted file (in the manifest, missing from the packet): " + p);
      }
    }

    if (!records.length) {
      problems.push(
        "the packet holds no files to check: an empty packet carries no evidence, so it cannot " +
          "pass"
      );
    } else if (!rederived) {
      problems.push(
        "nothing was checked: every file the manifest lists was redacted and is bound only by " +
          "its recorded hash, so no file's bytes were compared"
      );
    }

    var recomputedRoot = chainRoot(records);
    if (!pyEquals(recomputedRoot, storedRoot)) {
      problems.push(
        "root does not match the manifest (recomputed " + recomputedRoot + ", manifest " +
          pyStr(storedRoot) + ")"
      );
    }
    if (expectedRoot === null) {
      problems.push(
        "provenance.json has no expected_manifest_root_hash: the recomputed root cannot be " +
          "checked against the value recorded when the kit was emitted"
      );
    } else if (!pyEquals(recomputedRoot, expectedRoot)) {
      problems.push(
        "root does not match provenance.json (recomputed " + recomputedRoot + ", expected " +
          pyStr(expectedRoot) + ")"
      );
    }
    if (opts.expectRoot !== null && recomputedRoot !== opts.expectRoot) {
      problems.push(
        "root does not match the one you supplied (recomputed " + recomputedRoot + ", supplied " +
          opts.expectRoot + ")"
      );
    }

    var result = new PyDict()
      .set("ok", !problems.length)
      .set("packet_dir", packetRel)
      .set("record_count", new PyInt(BigInt(records.length)))
      .set("recomputed_root", recomputedRoot)
      .set("manifest_root", storedRoot)
      .set("expected_root", expectedRoot)
      .set("root_source", rootSource)
      .set("redacted_files", sortedStrs(redacted))
      .set("header", header)
      .set("problems", problems);
    if (opts.expectRoot !== null) result.set("supplied_root", opts.expectRoot);
    return result;
  }

  // A NUL in a path is refused by the operating system call verify.py reaches first; the wording
  // is the one Python 3.13 and later give.
  function nulInPath(platform) {
    if (platform === "win32") {
      return new PyErr("ValueError", "stat: embedded null character in path", false);
    }
    return valueError("lstat: embedded null character in path");
  }
  function nulInManifestName(platform) {
    return new PyErr(
      "ValueError",
      (platform === "win32" ? "stat" : "lstat") + ": embedded null character in path",
      false
    );
  }

  // --- what main() prints ----------------------------------------------------------------------

  var CONFIRM_HINT =
    "To confirm the packet is the one that was sent, compare this root with one you received " +
    "separately, or run again with --expect-root.";

  // verify.py's main(), after its command line: the result with every problem made one line, the
  // exit code, the text report and the --json report. Never rejects: a failure in this file is
  // reported as verify.py reports an unexpected exception.
  async function check(kit, options) {
    var opts = normalizeOptions(options);
    var result;
    try {
      result = await verifyKit(kit, opts);
    } catch (e) {
      var type = e instanceof PyErr ? e.type : (e && e.name) || "Error";
      var message = e instanceof PyErr ? e.message : (e && e.message) || String(e);
      result = new PyDict()
        .set("ok", false)
        .set("root_source", opts.expectRoot !== null ? "supplied" : "kit")
        .set("problems", ["this kit could not be checked: " + type + ": " + message]);
    }
    result.set("problems", result.get("problems").map(oneLine));
    return {
      result: result,
      ok: result.get("ok") === true,
      exitCode: result.get("ok") === true ? 0 : 1,
      text: backslashReplace(textReport(result)),
      json: indentDumps(result) + "\n",
    };
  }

  function passHeadline(result) {
    var root = result.get("recomputed_root");
    var supplied = result.get("root_source") === "supplied";
    var redactedFiles = result.get("redacted_files") || [];
    if (redactedFiles.length) {
      var verified = Number(result.get("record_count").v) - redactedFiles.length;
      var counts = verified + " files verified, " + redactedFiles.length +
        " bound by recorded hash (not re-derived)";
      if (supplied) {
        return ["PASS with redaction: " + counts + ", and the root matches the one you supplied (" +
          root + ")."];
      }
      return ["PASS with redaction (internally consistent): " + counts + ", and the root matches " +
        "the one recorded in this kit (" + root + "). " + CONFIRM_HINT];
    }
    if (supplied) {
      return ["PASS: every file matches the manifest, and the root matches the one you supplied (" +
        root + ")."];
    }
    return ["PASS (internally consistent): every file matches the manifest and the root recorded " +
      "in this kit (" + root + "). " + CONFIRM_HINT];
  }

  function textReport(result) {
    var lines = [];
    if (result.get("ok") === true) {
      var redactedFiles = result.get("redacted_files") || [];
      lines = lines.concat(passHeadline(result));
      lines.push("  files checked: " + result.get("record_count").v.toString());
      lines.push("  root: " + result.get("recomputed_root"));
      if (result.get("header") === "covered") {
        lines.push("  header: covered (format version, date and root match header_sha256)");
      } else {
        lines.push(
          "  header: not covered (an integrity spec 1 manifest: its format version and date " +
            "carry no fingerprint)"
        );
      }
      if (redactedFiles.length) {
        lines.push("  redacted (bound by recorded hash, not re-derived): " + pyRepr(redactedFiles));
      }
      lines.push("This checks the packet's files against that root. It is not a compliance finding.");
    } else {
      lines.push("FAIL: the evidence packet did not verify.");
      result.get("problems").forEach(function (problem) {
        lines.push("  - " + problem);
      });
    }
    return lines.join("\n") + "\n";
  }

  // print() to a UTF-8 console reconfigured with errors="backslashreplace", as main() does: the
  // one thing UTF-8 cannot carry is a lone surrogate.
  function backslashReplace(text) {
    var out = "";
    for (var i = 0; i < text.length; i++) {
      var c = text.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff && i + 1 < text.length) {
        var d = text.charCodeAt(i + 1);
        if (d >= 0xdc00 && d <= 0xdfff) {
          out += text.charAt(i) + text.charAt(i + 1);
          i++;
          continue;
        }
      }
      out += c >= 0xd800 && c <= 0xdfff ? "\\u" + hex(c, 4) : text.charAt(i);
    }
    return out;
  }

  // verify.py's --expect-root reading: the lowercase 64-hex root, or null if it is not one.
  function readExpectRoot(value) {
    var v = String(value).trim().toLowerCase();
    return HEX_ROOT.test(v) ? v : null;
  }

  return {
    GENESIS: GENESIS,
    Sha256: Sha256,
    sha256Hex: sha256Hex,
    check: check,
    verifyKit: verifyKit,
    readExpectRoot: readExpectRoot,
    // The pieces, for the parity test.
    internals: {
      PyErr: PyErr,
      PyInt: PyInt,
      PyFloat: PyFloat,
      PyDict: PyDict,
      jsonLoads: jsonLoads,
      jsonDepth: jsonDepth,
      contentHash: contentHash,
      // linkHash with the index as the parity test sends it: a Python int.
      linkHash: function (index, recordId, content, prevHash) {
        return linkHash(Number(index.v), recordId, content, prevHash);
      },
      chainRoot: chainRoot,
      // chainRoot over [{"record_id": ..., "payload": ...}] dictionaries, as the vectors give them.
      chainRootOfDicts: function (dicts) {
        return chainRoot(dicts.map(function (d) {
          return { record_id: d.get("record_id"), payload: d.get("payload") };
        }));
      },
      floatReprs: function (numbers) {
        return numbers.map(function (f) {
          return floatRepr(f.v);
        });
      },
      headerCheck: headerCheck,
      normalizeTimestamp: normalizeTimestamp,
      floatRepr: floatRepr,
      pyRepr: pyRepr,
      pyCasefold: pyCasefold,
      pyIsDigit: pyIsDigit,
      pyIsPrintable: pyIsPrintable,
      decimalValue: decimalValue,
      decodeUtf8: decodeUtf8,
      encodeUtf8: encodeUtf8,
      indentDumps: indentDumps,
      canonicalDumps: canonicalDumps,
      oneLine: oneLine,
    },
  };
})();

if (typeof module !== "undefined" && module.exports) {
  module.exports = OversightVerifyCore;
}
