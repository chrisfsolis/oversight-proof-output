// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Oversight Proof LLC
// Licensed under the Apache License, Version 2.0. See the LICENSE file in this repository.
//
// verify-page.js -- the page around verify-core.js: it turns the folder a reader picks or drops
// into a tree of names and byte streams, hands it to the core, and shows what verify.py would
// print. Every file is read in this browser with the File API; nothing leaves the page, and the
// page's Content-Security-Policy (connect-src 'none') would stop it if anything tried.

(function () {
  "use strict";

  var core = OversightVerifyCore;
  var BLOCK = 1024 * 1024;
  // A limit of the PAGE, not of verify.py: reading a folder means listing all of it first, so a
  // folder far larger than any kit is refused rather than listed without end.
  var MAX_LISTED = 200000;

  var el = {
    pick: document.getElementById("pick"),
    folder: document.getElementById("folder"),
    drop: document.getElementById("drop"),
    root: document.getElementById("root"),
    status: document.getElementById("status"),
    report: document.getElementById("report"),
    source: document.getElementById("source"),
  };

  function platform() {
    var nav = window.navigator;
    var name = (nav.userAgentData && nav.userAgentData.platform) || nav.platform || "";
    if (/^win/i.test(name)) return "win32";
    if (/^mac/i.test(name)) return "darwin";
    return "posix";
  }

  function tooMany() {
    return new Error("the folder holds more than " + MAX_LISTED + " files and folders; this page " +
      "lists at most " + MAX_LISTED);
  }

  function fileNode(file) {
    return {
      kind: "file",
      size: file.size,
      chunks: async function* () {
        for (var at = 0; at < file.size; at += BLOCK) {
          var part = await file.slice(at, Math.min(at + BLOCK, file.size)).arrayBuffer();
          yield new Uint8Array(part);
        }
      },
    };
  }

  function emptyDir() {
    return { kind: "dir", children: new Map() };
  }

  // <input webkitdirectory>: every file, by its path under the chosen folder. Folders holding no
  // file are not reported by this picker at all.
  function treeFromFileList(files) {
    if (files.length > MAX_LISTED) throw tooMany();
    var root = emptyDir();
    var name = "";
    for (var i = 0; i < files.length; i++) {
      var parts = (files[i].webkitRelativePath || files[i].name).split("/");
      name = parts[0];
      var dir = root;
      for (var j = 1; j < parts.length - 1; j++) {
        if (!dir.children.has(parts[j])) dir.children.set(parts[j], emptyDir());
        dir = dir.children.get(parts[j]);
      }
      dir.children.set(parts[parts.length - 1], fileNode(files[i]));
    }
    return { tree: root, name: name };
  }

  // A dropped folder (FileSystemDirectoryEntry), empty folders included.
  async function treeFromEntry(entry) {
    var counted = 0;
    async function list(dirEntry) {
      var reader = dirEntry.createReader();
      var all = [];
      for (;;) {
        var batch = await new Promise(function (resolve, reject) {
          reader.readEntries(resolve, reject);
        });
        if (!batch.length) break;
        all = all.concat(batch);
      }
      return all;
    }
    async function walk(dirEntry) {
      var node = emptyDir();
      var entries = await list(dirEntry);
      for (var i = 0; i < entries.length; i++) {
        if (++counted > MAX_LISTED) throw tooMany();
        var child = entries[i];
        if (child.isDirectory) {
          node.children.set(child.name, await walk(child));
        } else {
          var file = await new Promise(function (resolve, reject) {
            child.file(resolve, reject);
          });
          node.children.set(child.name, fileNode(file));
        }
      }
      return node;
    }
    return { tree: await walk(entry), name: entry.name };
  }

  // showDirectoryPicker (Chromium browsers), empty folders included.
  async function treeFromHandle(handle) {
    var counted = 0;
    async function walk(dirHandle) {
      var node = emptyDir();
      for await (var pair of dirHandle.entries()) {
        if (++counted > MAX_LISTED) throw tooMany();
        if (pair[1].kind === "directory") node.children.set(pair[0], await walk(pair[1]));
        else node.children.set(pair[0], fileNode(await pair[1].getFile()));
      }
      return node;
    }
    return { tree: await walk(handle), name: handle.name };
  }

  function show(state, headline, lines) {
    el.status.className = "status " + state;
    el.status.textContent = headline;
    el.report.textContent = lines;
  }

  async function run(read, source) {
    var expect = null;
    var typed = el.root.value.trim();
    if (typed) {
      expect = core.readExpectRoot(typed);
      if (expect === null) {
        show("usage", "Nothing was checked: the root must be the 64-character hexadecimal root " +
          "hash you received.", "");
        return;
      }
    }
    show("working", "Reading the folder in this browser...", "");
    var picked;
    try {
      picked = await read();
    } catch (e) {
      show("fail", "FAIL: the folder could not be read in this browser.",
        "  - " + ((e && e.message) || String(e)) + "\n");
      return;
    }
    el.source.textContent = source(picked.name);
    show("working", "Checking " + picked.name + "...", "");
    var outcome = await core.check(picked.tree, {
      expectRoot: expect,
      platform: platform(),
      python: [3, 13],
      kitDrive: null,
    });
    show(outcome.ok ? "pass" : "fail", outcome.ok ? "PASS" : "FAIL", outcome.text);
  }

  el.pick.addEventListener("click", function () {
    if (typeof window.showDirectoryPicker === "function") {
      window.showDirectoryPicker({ mode: "read" }).then(function (handle) {
        run(function () {
          return treeFromHandle(handle);
        }, function (name) {
          return "Folder: " + name + " (chosen with the directory picker; empty folders included)";
        });
      }, function () {});
    } else {
      el.folder.click();
    }
  });

  el.folder.addEventListener("change", function () {
    var files = el.folder.files;
    if (!files || !files.length) return;
    run(function () {
      return Promise.resolve(treeFromFileList(files));
    }, function (name) {
      return "Folder: " + name + " (chosen with the file picker, which does not report empty " +
        "folders; drop the folder on this page to include them)";
    });
    el.folder.value = "";
  });

  el.drop.addEventListener("dragover", function (event) {
    event.preventDefault();
    el.drop.classList.add("over");
  });
  el.drop.addEventListener("dragleave", function () {
    el.drop.classList.remove("over");
  });
  el.drop.addEventListener("drop", function (event) {
    event.preventDefault();
    el.drop.classList.remove("over");
    var items = event.dataTransfer && event.dataTransfer.items;
    var entry = items && items.length && items[0].webkitGetAsEntry ? items[0].webkitGetAsEntry() : null;
    if (!entry || !entry.isDirectory) {
      show("usage", "Nothing was checked: drop the kit folder itself, not a file.", "");
      return;
    }
    run(function () {
      return treeFromEntry(entry);
    }, function (name) {
      return "Folder: " + name + " (dropped; empty folders included)";
    });
  });
})();
