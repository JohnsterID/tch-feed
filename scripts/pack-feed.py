#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Pack packages/* into .ipk files in OUTDIR, each with its control file's SourceDateEpoch, and index them.

Usage: pack-feed.py OUTDIR [--only PACKAGE]... [--key SECRET_KEY --usign USIGN]

OUTDIR must be empty or missing. The build outputs must be staged already (the scripts/build-*.py --install steps and
`licence-notices.py write`). Without --key the feed is unsigned. Afterwards run `licence-notices.py check-ipk` and
`check-release.py` on it.
"""
import argparse, os, re, subprocess, sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def epoch(pkgdir):
    m = re.search(r"^SourceDateEpoch: (\d+)$", (pkgdir / "control").read_text(), re.M)
    if not m:
        raise SystemExit(f"{pkgdir.name}: control has no SourceDateEpoch")
    return m[1]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("out", type=Path)
    ap.add_argument("--only", action="append")
    ap.add_argument("--key")
    ap.add_argument("--usign", default="usign")
    a = ap.parse_args()
    packages = {p.parent.name: p.parent for p in sorted((REPO / "packages").glob("*/control"))}
    unknown = set(a.only or ()) - set(packages)
    if unknown:
        raise SystemExit(f"no such package: {', '.join(sorted(unknown))}")
    if a.out.exists() and any(a.out.iterdir()):
        raise SystemExit(f"{a.out} is not empty")
    chosen = {n: epoch(p) for n, p in packages.items() if not a.only or n in a.only}
    a.out.mkdir(parents=True, exist_ok=True)
    tool = [sys.executable, str(REPO / "scripts/ipkg-build.py")]
    for n, e in chosen.items():
        subprocess.run(tool + [str(packages[n]), str(a.out)], check=True, env=dict(os.environ, SOURCE_DATE_EPOCH=e))
    env = dict(os.environ, SOURCE_DATE_EPOCH=max(chosen.values(), key=int))
    sign = ["--key", a.key, "--usign", a.usign] if a.key else []
    subprocess.run([sys.executable, str(REPO / "scripts/make-feed.py"), str(a.out)] + sign, check=True, env=env)


if __name__ == "__main__":
    main()
