#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Reproducible build of lag-linkwatch (packages/lag-linkwatch/src/linkwatch.c) for 20.3.c: static musl, ARMv7
Cortex-A9, soft-float EABI.

The only input is this repository's linkwatch.c (its sha256 is pinned, so an edit forces a new pin) and the
arm-linux-musleabi toolchain of scripts/build-wireguard-tools.py (`toolchain`; the same musl-cross-make 227df8b
configuration; its check is reused here). The source is copied into WORK/src and compiled there with fixed flags
(-std=gnu11 -Os -Wall -Wextra -Werror -mcpu=cortex-a9 -mfloat-abi=soft -static, the build directory mapped to '.',
no build id), stripped, and the sha256 compared with the pin; --install copies it into
packages/lag-linkwatch/root/usr/sbin/lag-linkwatch. The caller's CFLAGS/LDFLAGS/CC/MAKEFLAGS are dropped.

Usage:
  build-linkwatch.py --work WORK --toolchain TOOLCHAIN [--install]
"""
import argparse, hashlib, importlib.util, json, os, shutil, sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PKG = REPO / "packages" / "lag-linkwatch"
_spec = importlib.util.spec_from_file_location("build_wg", REPO / "scripts" / "build-wireguard-tools.py")
build_wg = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(build_wg)

LINKWATCH = {
    "source": PKG / "src" / "linkwatch.c",
    "source_sha256": "8fb6901ef2acc20aefca83fdcf1c7dacef37d3f825ed666f8967eb28e4e695bc",
    "binary_sha256": "cb63869d4be059e2d435fd74716b37dd5ce620620e91076ee535a3ab490f14a7",
}
CFLAGS = ["-std=gnu11", "-Os", "-Wall", "-Wextra", "-Werror", "-mcpu=cortex-a9", "-mfloat-abi=soft", "-static",
          "-Wl,--build-id=none"]


class BuildError(Exception):
    pass


def build(work, toolchain_dir, install=False):
    work, toolchain_dir = Path(work).resolve(), Path(toolchain_dir).resolve()
    try:
        compiler, differ = build_wg.toolchain_check(toolchain_dir)
    except build_wg.BuildError as e:
        raise BuildError(str(e))
    src = LINKWATCH["source"]
    got = build_wg.sha256(src)
    if got != LINKWATCH["source_sha256"]:
        raise BuildError(f"{src.relative_to(REPO)} sha256 {got} != pinned {LINKWATCH['source_sha256']} (re-pin after a reviewed edit)")
    top = work / "src"
    if top.exists():
        shutil.rmtree(top)
    top.mkdir(parents=True)
    shutil.copyfile(src, top / "linkwatch.c")
    log = top / "build.log"
    log.write_text("")
    bindir = toolchain_dir / "bin"
    env = build_wg.clean_env(PATH=f"{bindir}:{os.environ.get('PATH', '/usr/bin:/bin')}")
    cc = bindir / f"{build_wg.TARGET}-gcc"
    try:
        build_wg.run([cc, *CFLAGS, f"-ffile-prefix-map={top}=.", "-o", "lag-linkwatch.unstripped", "linkwatch.c"], log,
                     cwd=top, env=env)
        build_wg.run([bindir / f"{build_wg.TARGET}-strip", "-o", "lag-linkwatch", "lag-linkwatch.unstripped"], log,
                     cwd=top, env=env)
    except build_wg.BuildError as e:
        raise BuildError(str(e))
    out = top / "lag-linkwatch"
    data = out.read_bytes()
    if str(top).encode() in data or str(REPO).encode() in data:
        raise BuildError("the binary carries a build path")
    result = {"binary": str(out), "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
              "unstripped_sha256": build_wg.sha256(top / "lag-linkwatch.unstripped"),
              "pinned_sha256": LINKWATCH["binary_sha256"], "source_sha256": got, "compiler": compiler,
              "toolchain_differs_from_reference": differ}
    result["matches_pin"] = result["sha256"] == LINKWATCH["binary_sha256"]
    if install:
        if not result["matches_pin"]:
            raise BuildError(f"lag-linkwatch sha256 {result['sha256']} != pinned {LINKWATCH['binary_sha256']}; not installed")
        dest = PKG / "root" / "usr" / "sbin" / "lag-linkwatch"
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(out, dest)
        os.chmod(dest, 0o755)
        result["installed"] = str(dest)
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--work", required=True, type=Path)
    ap.add_argument("--toolchain", required=True, type=Path, help="install prefix of build-wireguard-tools.py toolchain")
    ap.add_argument("--install", action="store_true", help="copy the binary into the package (pinned hash only)")
    a = ap.parse_args()
    try:
        result = build(a.work, a.toolchain, a.install)
    except BuildError as e:
        print(f"build-linkwatch: {e}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0 if result["matches_pin"] else 1


if __name__ == "__main__":
    sys.exit(main())
