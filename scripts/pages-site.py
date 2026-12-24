#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Lay out the GitHub Pages site of a signed feed: the feed's own files plus an index.html for people.

Usage: pages-site.py FEED SITE      (SITE must be empty or missing)

Copies Packages, Packages.gz, Packages.sig and the .ipk files that Packages lists, nothing else. index.html names the
key, the keyring with its sha256 and every package. Run check-release.py on FEED first; this script doesn't check it.
"""
import argparse, hashlib, html, shutil, urllib.parse
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SOURCE = "https://github.com/JohnsterID/tch-feed"
PAGE = """<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>tch-feed</title>
<style>
:root {{ color-scheme: light dark }}
body {{ font: 16px/1.5 system-ui, sans-serif; max-width: 60rem; margin: 2rem auto; padding: 0 1rem }}
code {{ overflow-wrap: anywhere }}
td, th {{ text-align: left; vertical-align: top; padding: .3rem .8rem .3rem 0 }}
</style>
<h1>tch-feed</h1>
<p>A signed opkg feed for Technicolor DJA0230 and DJA0231 routers on 20.3.c. Read the
<a href="{source}#readme">README</a> before you install anything: it has the supported firmware, the steps and how to
go back.</p>
<p>Signing key: <code>{key}</code><br>
Keyring: <a href="{keyring_href}">{keyring}</a><br>
sha256 <code>{keyring_sha}</code></p>
<table>
<tr><th>Package<th>Version<th>What it is
{rows}
</table>
</html>
"""


def stanzas(text):
    out = []
    for block in text.split("\n\n"):
        f = dict(l.split(": ", 1) for l in block.splitlines() if ": " in l and not l.startswith(" "))
        if f:
            out.append(f)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("feed", type=Path)
    ap.add_argument("site", type=Path)
    a = ap.parse_args()
    if a.site.exists() and any(a.site.iterdir()):
        raise SystemExit(f"{a.site} is not empty")
    packages = stanzas((a.feed / "Packages").read_text())
    keyring = [p for p in packages if p["Package"] == "tch-feed-keyring"]
    if len(keyring) != 1:
        raise SystemExit("the feed has no tch-feed-keyring")
    a.site.mkdir(parents=True, exist_ok=True)
    names = [p["Filename"] for p in packages]
    for n in ["Packages", "Packages.gz", "Packages.sig"] + names:
        if "/" in n or n in ("", ".", ".."):
            raise SystemExit(f"{n}: not a plain file name")
        shutil.copyfile(a.feed / n, a.site / n)
    e = html.escape

    def href(n):  # a file name is a relative link, never a URL with a scheme
        return e("./" + urllib.parse.quote(n, safe=""))
    rows = "\n".join(f'<tr><td><a href="{href(p["Filename"])}">{e(p["Package"])}</a><td>{e(p["Version"])}'
                     f'<td>{e(p.get("Description", ""))}' for p in packages)
    keys = [p.name for p in (REPO / "packages/tch-feed-keyring/root/etc/opkg/keys").iterdir()]
    if len(keys) != 1:
        raise SystemExit(f"expected one key in the keyring, found {keys}")
    name = keyring[0]["Filename"]
    (a.site / "index.html").write_text(PAGE.format(
        source=SOURCE, key=e(keys[0]), keyring=e(name), keyring_href=href(name), rows=rows,
        keyring_sha=hashlib.sha256((a.site / name).read_bytes()).hexdigest()))
    print(f"{len(names)} packages and index.html in {a.site}")


if __name__ == "__main__":
    main()
