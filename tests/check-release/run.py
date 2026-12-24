#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Offline test of scripts/check-release.py on a small git repository in a temporary directory: a good feed passes;
a stale build output (also one that only a BUILD.md names), a changed script, a changed or missing file, a wrong mode,
a second key in the keyring and an index that doesn't match are each reported. It also checks that the real
keyring directory holds the release key only and that the file name is the key's own fingerprint."""
import base64, hashlib, importlib.util, os, subprocess, sys, tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
fails = 0


def check(name, ok, detail=""):
    global fails
    print(f"{'PASS' if ok else 'FAIL'} {name}{': ' + str(detail) if detail and not ok else ''}")
    fails += not ok


def main():
    spec = importlib.util.spec_from_file_location("cr", REPO / "scripts/check-release.py")
    cr = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cr)
    with tempfile.TemporaryDirectory() as tmp:
        repo, n = Path(tmp) / "repo", [0]
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t",
                   GIT_COMMITTER_EMAIL="t@example.invalid", GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null")

        def put(rel, data, mode=0o644):
            p = repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
            p.chmod(mode)

        good, old = b"build output 2\n", b"build output 1\n"
        ctl = "Package: {}\nVersion: 1\nArchitecture: all\nDescription: t\n"
        put("scripts/build.py", b"PIN = '" + hashlib.sha256(good).hexdigest().encode() + b"'\n")
        put("packages/a/BUILD.md", b"was " + hashlib.sha256(old).hexdigest().encode() + b"\n")
        put("packages/a/control", ctl.format("a").encode())
        put("packages/a/postinst", b"#!/bin/sh\nexit 0\n")
        put("packages/a/root/usr/sbin/a", b"#!/bin/sh\n", 0o755)
        put("packages/tch-feed-keyring/control", ctl.format("tch-feed-keyring").encode())
        put("packages/tch-feed-keyring/root/" + cr.KEY_PATH, b"key\n")
        put("README.md", b"t\n")
        put(".gitignore", b"*.bin\n")
        for c in (["init", "-q"], ["add", "."], ["commit", "-q", "-m", "t"]):
            subprocess.run(["git", "-C", str(repo)] + c, check=True, env=env)
        put("packages/a/root/usr/lib/a.bin", good)

        def feed(index=True):
            n[0] += 1
            out = Path(tmp) / f"feed{n[0]}"
            for p in ("a", "tch-feed-keyring"):
                subprocess.run([sys.executable, str(REPO / "scripts/ipkg-build.py"), str(repo / "packages" / p), str(out)],
                               check=True, capture_output=True)
            if index:
                subprocess.run([sys.executable, str(REPO / "scripts/make-feed.py"), str(out)], check=True, capture_output=True)
            return out

        def bad(out):
            return " | ".join(cr.check_feed(out, None, repo, {}))

        first = feed()
        check("a feed of committed files and pinned build outputs passes", bad(first) == "", bad(first))
        check("a complete feed leaves nothing out", cr.left_out(first, repo) == [], cr.left_out(first, repo))
        check("a README that doesn't name the keyring is refused", not cr.readme_names_keyring(first, repo))
        ring = next(first.glob("tch-feed-keyring_*.ipk"))
        put("README.md", f"{ring.name}\n{hashlib.sha256(ring.read_bytes()).hexdigest()}\n".encode())
        for c in (["add", "README.md"], ["commit", "-q", "-m", "t"]):
            subprocess.run(["git", "-C", str(repo)] + c, check=True, env=env)
        check("a README with its name and sha256 passes", cr.readme_names_keyring(first, repo))
        site = Path(tmp) / "site"
        (first / "Packages.sig").write_bytes(b"sig\n")
        (first / "stray").write_bytes(b"x\n")
        r = subprocess.run([sys.executable, str(REPO / "scripts/pages-site.py"), str(first), str(site)],
                           capture_output=True, text=True)
        want = sorted([p.name for p in first.iterdir() if p.name != "stray"] + ["index.html"])
        got = sorted(p.name for p in site.iterdir()) if site.is_dir() else r.stderr
        check("pages-site.py publishes the feed's files and index.html only", got == want, got)
        page = (site / "index.html").read_text() if site.is_dir() else ""
        check("its page names the key and the keyring's sha256",
              cr.KEY in page and hashlib.sha256(ring.read_bytes()).hexdigest() in page)
        check("its links are relative and quoted", f'href="./{ring.name}"' in page and 'href="tch' not in page)
        put("packages/x/control", b"Package: ../x\nVersion: 1\nArchitecture: all\n")
        r = subprocess.run([sys.executable, str(REPO / "scripts/ipkg-build.py"), str(repo / "packages/x"),
                            str(Path(tmp) / "x-out")], capture_output=True, text=True)
        check("ipkg-build.py refuses a Package that is not a plain name", r.returncode and "not a plain name" in r.stderr
              and not list(Path(tmp).glob("*.ipk")), r.stderr)
        (repo / "packages/x/control").unlink()
        (repo / "packages/x").rmdir()
        (first / "stray").unlink()
        part = feed()
        next(part.glob("a_*.ipk")).unlink()
        check("a package missing from the feed is named", cr.left_out(part, repo) == ["a"], cr.left_out(part, repo))
        put("packages/a/root/usr/lib/a.bin", old)
        b = bad(feed())
        check("a stale build output is refused though BUILD.md names it", "/usr/lib/a.bin has no pin" in b, b)
        put("packages/a/root/usr/lib/a.bin", good)
        put("packages/a/postinst", b"#!/bin/sh\nexit 1\n")
        b = bad(feed())
        check("an uncommitted package script is refused", "postinst differs from HEAD" in b, b)
        put("packages/a/postinst", b"#!/bin/sh\nexit 0\n")
        (repo / "packages/a/root/usr/sbin/a").chmod(0o644)
        b = bad(feed())
        check("a lost executable bit is refused", "/usr/sbin/a differs from HEAD (mode)" in b, b)
        (repo / "packages/a/root/usr/sbin/a").unlink()
        b = bad(feed())
        check("a missing file is refused", "/usr/sbin/a is missing" in b, b)
        put("packages/a/root/usr/sbin/a", b"#!/bin/sh\n", 0o755)
        put("packages/tch-feed-keyring/root/etc/opkg/keys/0123456789abcdef", b"another key\n")
        b = bad(feed())
        check("a second key in the keyring is refused", "expected only " + cr.KEY_PATH in b, b)
        (repo / "packages/tch-feed-keyring/root/etc/opkg/keys/0123456789abcdef").unlink()
        out = feed()
        (out / "Packages").write_bytes((out / "Packages").read_bytes().replace(b"SHA256sum: ", b"SHA256sum: 0", 1))
        b = bad(out)
        check("an index that doesn't match its files is refused", "Packages does not list" in b and "Packages.gz" in b, b)

    keys = REPO / "packages/tch-feed-keyring/root/etc/opkg/keys"
    names = sorted(p.name for p in keys.iterdir())
    check("the keyring directory holds the release key only", names == [cr.KEY], names)
    raw = base64.b64decode((keys / cr.KEY).read_text().splitlines()[1])
    check("its file name is the key's fingerprint", raw[:2] == b"Ed" and raw[2:10].hex() == cr.KEY, raw[:10].hex())
    print(f"{'OK' if not fails else 'FAILED'}: {fails} failure(s)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
