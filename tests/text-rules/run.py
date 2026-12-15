#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""The repository's text rules over every tracked text file (git ls-files).

Refused: the name of the analysis tool used on the stock binaries and of its databases, function names that a
disassembler generates (sub_XXXX, loc_XXXX, dword_XXXX, ...), and home or Windows user paths. Addresses and layout
facts of stock binaries are not checked here. This file holds the patterns and the planted hits, so it is not checked.
Without arguments it checks the repository; with --self-test it also checks planted hits in a temporary directory.

Usage: run.py [--self-test]
"""
import os, re, subprocess, sys, tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SELF = "tests/text-rules/run.py"
T = "I" + "DA"
RULES = (
    ("tool name", re.compile(r"\b%s\b|\b%sB\b|\b%slib\b|\bHex-?Rays\b|\.i64\b|\b%s_[a-z]+\b"
                             % (T, T, T.lower(), T.lower()))),
    ("generated name", re.compile(r"\b(?:sub|loc|dword|qword|word|byte|unk|off|stru|nullsub|j_sub)_[0-9A-Fa-f]{4,}\b")),
    ("local path", re.compile(r"/home/[a-z]|/mnt/[a-z]/|\\Users\\")),
)


def hits(paths, root):
    out = []
    for rel in paths:
        p = root / rel
        if rel == SELF or not p.is_file():
            continue
        b = p.read_bytes()
        if b"\0" in b:
            continue
        for n, line in enumerate(b.decode("utf-8", "replace").splitlines(), 1):
            for name, r in RULES:
                if r.search(line):
                    out.append("%s:%d: %s" % (rel, n, name))
    return out


def main():
    fails = 0
    files = subprocess.run(["git", "-C", str(REPO), "ls-files"], capture_output=True, text=True,
                           check=True).stdout.splitlines()
    h = hits(files, REPO)
    print(("ok" if not h else "FAIL") + " tracked files (%d) follow the text rules" % len(files))
    for x in h[:50]:
        print("  " + x)
    fails += bool(h)
    if "--self-test" in sys.argv:
        with tempfile.TemporaryDirectory() as d:
            planted = {"a": "checked in " + T, "b": "sub_1F69AC", "c": "loc_21A7A4", "d": "/home/someone/x",
                       "e": "an " + T + "B copy", "f": "clean: " + T + "HO, subtle_ABCDE, 0x1f69ac, a dword value"}
            for k, v in planted.items():
                (Path(d) / k).write_text(v + "\n")
            got = sorted({x.split(":")[0] for x in hits(list(planted), Path(d))})
            ok = got == ["a", "b", "c", "d", "e"]
            print(("ok" if ok else "FAIL") + " self-test: planted hits found, look-alikes passed " + str(got))
            fails += not ok
    print("text-rules: %s" % ("passed" if not fails else "%d failed" % fails))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
