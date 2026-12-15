#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Check a built feed directory against this repository before it is published.

For every .ipk in FEED:
- its package scripts, conffiles and control file (but the computed Installed-Size) and every installed file that git
  tracks are the committed ones (HEAD), with the same executable bit;
- every installed file that git does not track (a build output) has a pin: its sha256 stands in a committed file of
  scripts/ or of the package itself, *.md aside (those also name old builds). strongSwan's generated default configuration is pinned here as one digest.
  Licence notices are left to `licence-notices.py check-ipk`;
- no tracked or pinned file of the package is missing.
A package of this repository that FEED lacks is a problem, unless --partial says that the feed leaves some out.
The keyring must hold the release key and no other, README.md must name its file and sha256, and Packages must list exactly the .ipk files of FEED with their
sha256. With --usign, Packages.sig is verified with that key.

Usage: check-release.py FEED [--partial] [--usign USIGN]      exit 0 when everything matches
"""
import argparse, gzip, hashlib, io, re, subprocess, sys, tarfile, tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
KEY = "efafe891a5e99fe9"
KEY_PATH = f"etc/opkg/keys/{KEY}"
# sha256 over "path sha256\n" of the package's unpinned files, sorted by path
GENERATED = {"strongswan-static": "7db4b1e80d17de90fc4bdf856caf561887465a418f4931d33e5ebe5b7b53ca06"}
SCRIPTS = ("preinst", "postinst", "prerm", "postrm", "conffiles")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def git(*args, repo=None):
    return subprocess.run(["git", "-C", str(repo or REPO)] + list(args), capture_output=True, check=True).stdout


def tar_files(blob):
    """{path: (data, executable)} of the regular files and symlinks of a .tar.gz."""
    out = {}
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as t:
        for m in t.getmembers():
            name = m.name[2:] if m.name.startswith("./") else m.name
            if m.isfile():
                out[name] = (t.extractfile(m).read(), bool(m.mode & 0o100))
            elif m.issym():
                out[name] = (m.linkname.encode(), False)
    return out


def tracked(pkg, repo):
    """{path below packages/PKG: (data, executable)} at HEAD."""
    out = {}
    for line in git("ls-tree", "-r", "-z", "HEAD", f"packages/{pkg}/", repo=repo).decode().split("\0"):
        if line:
            meta, path = line.split("\t", 1)
            mode, _, blob = meta.split()
            out[path.split("/", 2)[2]] = (git("cat-file", "blob", blob, repo=repo), mode == "100755")
    return out


def pins(pkg, repo):
    r = subprocess.run(["git", "-C", str(repo), "grep", "-hoE", r"\b[0-9a-f]{64}\b", "HEAD", "--", "scripts",
                        f"packages/{pkg}", ":!*.md"], capture_output=True, text=True)
    return set(r.stdout.split())


def check_ipk(path, repo=REPO, generated=GENERATED):
    """(control fields, [problems]) of one .ipk."""
    outer = tar_files(path.read_bytes())
    ctl, data = tar_files(outer["control.tar.gz"][0]), tar_files(outer["data.tar.gz"][0])
    control = ctl["control"][0].decode()
    fields = dict(l.split(": ", 1) for l in control.splitlines() if ": " in l and not l.startswith(" "))
    pkg, bad = fields["Package"], []
    head, have = tracked(pkg, repo), pins(pkg, repo)
    if not head:
        return fields, [f"packages/{pkg} is not committed"]
    if re.sub(r"(?m)^Installed-Size: \d+\n", "", control) != head["control"][0].decode().rstrip("\n") + "\n":
        bad.append("control differs from HEAD")
    for s in SCRIPTS:
        if (ctl[s][0] if s in ctl else None) != (head[s][0] if s in head else None):
            bad.append(f"{s} differs from HEAD")
    loose = []
    for name, (blob, x) in sorted(data.items()):
        h = head.get("root/" + name)
        if h:
            if h != (blob, x):
                bad.append(f"/{name} differs from HEAD" + (" (mode)" if h[0] == blob else ""))
        elif name.startswith("usr/share/licenses/"):
            continue
        elif sha(blob) not in have:
            loose.append((name, sha(blob)))
    for name in head:
        if name.startswith("root/") and name[5:] not in data and not name.endswith("/.gitkeep"):
            bad.append(f"/{name[5:]} is missing")
    digest = sha("".join(f"{n} {s}\n" for n, s in loose).encode()) if loose else None
    if pkg in generated:
        if digest != generated[pkg]:
            bad.append(f"generated files: digest {digest} is not the pinned one")
    else:
        bad += [f"/{n} has no pin in this repository (sha256 {s})" for n, s in loose]
    if pkg == "tch-feed-keyring":
        keys = sorted(n for n in data if n.startswith("etc/opkg/keys/"))
        if keys != [KEY_PATH]:
            bad.append(f"keys {keys}, expected only {KEY_PATH}")
    return fields, bad


def check_feed(feed, usign=None, repo=REPO, generated=GENERATED):
    """[problems] of a feed directory; prints one line per package."""
    bad, files = [], {}
    for p in sorted(feed.glob("*.ipk")):
        fields, b = check_ipk(p, repo, generated)
        files[p.name] = sha(p.read_bytes())
        print(f"{'ok ' if not b else 'BAD'} {fields['Package']} {fields['Version']}")
        bad += [f"{p.name}: {x}" for x in b]
    if not files:
        return ["no .ipk in the feed"]
    index = (feed / "Packages").read_bytes()
    listed = {}
    for block in index.decode().split("\n\n"):
        f = dict(l.split(": ", 1) for l in block.splitlines() if ": " in l and not l.startswith(" "))
        if f:
            listed[f["Filename"]] = f.get("SHA256sum")
    if listed != files:
        bad.append("Packages does not list exactly the .ipk files with their sha256")
    if gzip.decompress((feed / "Packages.gz").read_bytes()) != index:
        bad.append("Packages.gz is not Packages")
    if usign:
        with tempfile.TemporaryDirectory() as t:
            key = Path(t) / "key"
            key.write_bytes(git("show", f"HEAD:packages/tch-feed-keyring/root/{KEY_PATH}", repo=repo))
            r = subprocess.run([usign, "-V", "-q", "-m", str(feed / "Packages"), "-p", str(key), "-x",
                                str(feed / "Packages.sig")], capture_output=True)
            if r.returncode:
                bad.append("Packages.sig is not a signature by the release key")
    return bad


def left_out(feed, repo=REPO):
    """The packages of HEAD that have no .ipk in FEED."""
    names = {p.split("/")[1] for p in git("ls-files", "packages/*/control", repo=repo).decode().split()}
    return sorted(names - {p.name.split("_")[0] for p in feed.glob("*.ipk")})


def readme_names_keyring(feed, repo=REPO):
    """Whether README.md at HEAD tells users the file name and the sha256 of FEED's keyring."""
    text = git("show", "HEAD:README.md", repo=repo).decode()
    rings = list(feed.glob("tch-feed-keyring_*.ipk"))
    return len(rings) == 1 and rings[0].name in text and sha(rings[0].read_bytes()) in text


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("feed", type=Path)
    ap.add_argument("--usign")
    ap.add_argument("--partial", action="store_true", help="the feed leaves packages out on purpose")
    a = ap.parse_args()
    bad = check_feed(a.feed, a.usign)
    if not readme_names_keyring(a.feed):
        bad.append("README.md doesn't name the feed's keyring file with its sha256")
    missing = left_out(a.feed)
    if missing and a.partial:
        print("left out: " + " ".join(missing))
    elif missing:
        bad.append("not in the feed: " + " ".join(missing))
    for b in bad:
        print("  " + b)
    print("signature: " + ("verified" if a.usign and not any("Packages.sig" in b for b in bad) else "not checked"
                           if not a.usign else "BAD"))
    print("release check: " + ("ok" if not bad else f"{len(bad)} problem(s)"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
