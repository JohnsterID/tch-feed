#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Index a directory of .ipk files as an opkg feed and sign it.

Usage: make-feed.py FEEDDIR [--key SECRET_KEY --usign USIGN]
Writes FEEDDIR/Packages, Packages.gz and (with --key) Packages.sig. Each stanza is the package's control
file plus Filename, Size and SHA256sum, which opkg checks before installing.
"""
import argparse, gzip, hashlib, io, os, subprocess, sys, tarfile

EPOCH = int(os.environ.get("SOURCE_DATE_EPOCH", "0"))


def control_of(path):
    with tarfile.open(path, "r:gz") as outer:
        ctl = outer.extractfile("./control.tar.gz").read()
    with tarfile.open(fileobj=io.BytesIO(ctl), mode="r:gz") as inner:
        return inner.extractfile("./control").read().decode().rstrip("\n")


def main():
    a = argparse.ArgumentParser()
    a.add_argument("feed")
    a.add_argument("--key")
    a.add_argument("--usign", default="usign")
    o = a.parse_args()
    stanzas = []
    for n in sorted(f for f in os.listdir(o.feed) if f.endswith(".ipk")):
        p = os.path.join(o.feed, n)
        data = open(p, "rb").read()
        stanzas.append(f"{control_of(p)}\nFilename: {n}\nSize: {len(data)}\nSHA256sum: {hashlib.sha256(data).hexdigest()}\n")
    idx = "\n".join(stanzas).encode()
    open(os.path.join(o.feed, "Packages"), "wb").write(idx)
    with gzip.GzipFile(os.path.join(o.feed, "Packages.gz"), "wb", mtime=EPOCH, compresslevel=9) as g:
        g.write(idx)
    if o.key:
        sig = os.path.join(o.feed, "Packages.sig")
        subprocess.run([o.usign, "-S", "-m", os.path.join(o.feed, "Packages"), "-s", o.key, "-x", sig], check=True)
    print(f"{len(stanzas)} packages indexed in {o.feed}")


if __name__ == "__main__":
    sys.exit(main())
