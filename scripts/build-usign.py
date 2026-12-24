#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Reproducible build of usign for tch-feed-keyring (tch-opkg's signature check): static musl, ARMv7 Cortex-A9,
soft-float EABI.

The stock 20.3.c firmware has no usign, so tch-feed-keyring ships one. No vendor binary is used. Inputs, all public
and pinned:
  1. OpenWrt's usign at commit c4c72b1b0794 (2025-10-03, upstream master on 22 Nov 2026), GitHub's archive of that
     commit (the openwrt/usign mirror of git.openwrt.org/project/usign.git). GitHub generates the archive bytes, so
     the tree is pinned (tree_digest, equal to `git archive c4c72b1`), not the tarball. git.openwrt.org serves no
     snapshots; `git archive --prefix=usign-COMMIT/` of a clone gives the same tree (USIGN["origin_git"]).
  2. the cross toolchain of build-wireguard-tools.py (musl-cross-make 227df8b, gcc 11.2.0, musl 1.2.3 with the CVE
     patches, Cortex-A9, soft-float, default PIE); build it with `build-wireguard-tools.py toolchain`.

Build: upstream's CMakeLists.txt without libubox (base64.c built in, as in OpenWrt's host build), compiled with its
own flags (-O2 -Wall -Werror --std=gnu99 -g3 -Wmissing-declarations) plus -static (a static PIE with this
toolchain), in one compiler call, then stripped. The source order is main.c first, then the others alphabetically:
the order of the 10 October 2026 build that shipped in every tch-feed-keyring so far, so this recipe reproduces those
bytes (06c881af…, 54,992 bytes). CMake's own order links the same objects in another order (a different layout,
80eabbc1…); -g3 changes only the debug sections, which strip removes.

Host requirements: python3; nothing is run on a router.

Usage:
  build-usign.py --work WORK --toolchain TOOLCHAIN --source usign-c4c72b1b….tar.gz [--install]
"""
import argparse, importlib.util, json, shutil, subprocess, sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def _load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), REPO / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


BWT = _load("build-wireguard-tools")
TARGET = BWT.TARGET
BuildError = BWT.BuildError

USIGN = {
    "commit": "c4c72b1b07945ee192361dc751291a7c98d6adcd",
    "url": "https://github.com/openwrt/usign/archive/c4c72b1b07945ee192361dc751291a7c98d6adcd.tar.gz",
    # git.openwrt.org serves no snapshots; from the origin: git clone ORIGIN_GIT && git -C usign archive
    # --prefix=usign-c4c72b1b07945ee192361dc751291a7c98d6adcd/ -o usign-c4c72b1b07945ee192361dc751291a7c98d6adcd.tar.gz
    # c4c72b1b07945ee192361dc751291a7c98d6adcd gives the same tree
    "origin_git": "https://git.openwrt.org/project/usign.git",
    "top": "usign-c4c72b1b07945ee192361dc751291a7c98d6adcd",
    # tree digest (build-wireguard-tools.tree_digest); equal to `git archive c4c72b1` of git.openwrt.org's repository
    "tree": "0f0176d2d7e92abc5d39e099840eed3e0b34574d111b1eaf11959794c7555080",
    "cflags": ["-O2", "-Wall", "-Werror", "--std=gnu99", "-g3", "-Wmissing-declarations"],
    "sources": ["main.c", "base64.c", "ed25519.c", "edsign.c", "f25519.c", "fprime.c", "sha512.c"],
    "package": REPO / "packages/tch-feed-keyring",
    # stripped usign: the binary in tch-feed-keyring since 2026.10.10 (the 10 Oct build, f4d65918… unstripped)
    "usign_sha256": "06c881af5a90b54d09e56dd0092213878adc768cc161da81f4b129e80d1e638e",
    "size": 54992,
}


def build(work, source, toolchain_dir, install=False):
    work, toolchain_dir = Path(work).resolve(), Path(toolchain_dir).resolve()
    work.mkdir(parents=True, exist_ok=True)
    compiler, differ = BWT.toolchain_check(toolchain_dir)
    top = work / "usign"
    if top.exists():
        shutil.rmtree(top)
    top.mkdir()
    log = top / "build.log"
    log.write_text("")
    tree = top / USIGN["top"]
    BWT.extract_tree(source, tree, USIGN["top"])   # only its tree, not beside build.log
    if not tree.is_dir():
        raise BuildError(f"{source}: no {USIGN['top']}/ (expected GitHub's archive of {USIGN['commit']})")
    digest = BWT.tree_digest(tree)
    if digest != USIGN["tree"]:
        raise BuildError(f"usign tree digest {digest} != pinned {USIGN['tree']}")
    # the pinned source order and upstream's CMake definitions must still describe this tree
    cmake = (tree / "CMakeLists.txt").read_text()
    if "ADD_DEFINITIONS(" + " ".join(USIGN["cflags"]) + ")" not in cmake:
        raise BuildError("CMakeLists.txt flags differ from the pinned ones")
    bindir = toolchain_dir / "bin"
    env = BWT.clean_env(PATH=f"{bindir}:/usr/bin:/bin")
    built = tree / "usign"
    BWT.run([bindir / f"{TARGET}-gcc", *USIGN["cflags"], "-static", *USIGN["sources"], "-o", built], log, cwd=tree, env=env)
    stripped = top / "usign.stripped"
    BWT.run([bindir / f"{TARGET}-strip", "-o", stripped, built], log, env=env)
    data = stripped.read_bytes()
    result = {"usign": str(stripped), "sha256": BWT.sha256(stripped), "size": len(data),
              "unstripped_sha256": BWT.sha256(built), "pinned_sha256": USIGN["usign_sha256"], "compiler": compiler,
              "toolchain_differs_from_reference": differ, "commit": USIGN["commit"]}
    result["matches_pin"] = result["sha256"] == USIGN["usign_sha256"]
    if install:
        if not result["matches_pin"]:
            raise BuildError(f"usign sha256 {result['sha256']} != pinned {USIGN['usign_sha256']}; not installed")
        dest = USIGN["package"] / "root/usr/bin/usign"
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(stripped, dest)
        dest.chmod(0o755)
        result["installed"] = str(dest)
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--work", required=True, type=Path)
    ap.add_argument("--toolchain", required=True, type=Path, help="install prefix of build-wireguard-tools.py toolchain")
    ap.add_argument("--source", required=True, type=Path, help=USIGN["url"])
    ap.add_argument("--install", action="store_true", help="copy usign into tch-feed-keyring (pinned hash only)")
    a = ap.parse_args()
    try:
        r = build(a.work, a.source, a.toolchain, a.install)
    except BuildError as e:
        print(f"build-usign: {e}", file=sys.stderr)
        return 1
    print(json.dumps(r, indent=1))
    return 0 if r["matches_pin"] else 2


if __name__ == "__main__":
    sys.exit(main())
