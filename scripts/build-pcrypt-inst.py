#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Reproducible build of pcrypt-inst (packages/kmod-crypto-pcrypt/src/pcrypt-inst.c) for 20.3.c: static musl, ARMv7
Cortex-A9, soft-float EABI. Same method as build-linkwatch.py.

The only input is this repository's pcrypt-inst.c (its sha256 is pinned, so an edit forces a new pin) and the
arm-linux-musleabi toolchain of scripts/build-wireguard-tools.py (`toolchain`; the same musl-cross-make 227df8b
configuration; its check is reused here). The source is copied into WORK/src and compiled there with fixed flags
(-std=gnu11 -Os -Wall -Wextra -Werror -mcpu=cortex-a9 -mfloat-abi=soft -static, the build directory mapped to '.',
no build id), stripped, and the sha256 compared with the pin; --install copies it into
packages/kmod-crypto-pcrypt/root/usr/sbin/pcrypt-inst. The caller's CFLAGS/LDFLAGS/CC/MAKEFLAGS are dropped.

Usage:
  build-pcrypt-inst.py --work WORK --toolchain TOOLCHAIN [--install]
"""
import argparse, hashlib, importlib.util, json, os, shutil, sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PKG = REPO / "packages" / "kmod-crypto-pcrypt"
_spec = importlib.util.spec_from_file_location("build_wg", REPO / "scripts" / "build-wireguard-tools.py")
build_wg = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(build_wg)

TOOL = {
    "source": PKG / "src" / "pcrypt-inst.c",
    "source_sha256": "08018695590e2da92d34a7e1f7ce273f3368e5cf1e51ef329957999fd5f2db71",
    "binary_sha256": "030b4d1e5692d3a0eb61217b0ec924a5d0263d273c622b6725c65ef94feb4417",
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
    src = TOOL["source"]
    got = build_wg.sha256(src)
    if got != TOOL["source_sha256"]:
        raise BuildError(f"{src.relative_to(REPO)} sha256 {got} != pinned {TOOL['source_sha256']} (re-pin after a reviewed edit)")
    top = work / "src"
    if top.exists():
        shutil.rmtree(top)
    top.mkdir(parents=True)
    shutil.copyfile(src, top / "pcrypt-inst.c")
    log = top / "build.log"
    log.write_text("")
    bindir = toolchain_dir / "bin"
    env = build_wg.clean_env(PATH=f"{bindir}:{os.environ.get('PATH', '/usr/bin:/bin')}")
    cc = bindir / f"{build_wg.TARGET}-gcc"
    try:
        build_wg.run([cc, *CFLAGS, f"-ffile-prefix-map={top}=.", "-o", "pcrypt-inst.unstripped", "pcrypt-inst.c"], log,
                     cwd=top, env=env)
        build_wg.run([bindir / f"{build_wg.TARGET}-strip", "-o", "pcrypt-inst", "pcrypt-inst.unstripped"], log,
                     cwd=top, env=env)
    except build_wg.BuildError as e:
        raise BuildError(str(e))
    out = top / "pcrypt-inst"
    data = out.read_bytes()
    if str(top).encode() in data or str(REPO).encode() in data:
        raise BuildError("the binary carries a build path")
    result = {"binary": str(out), "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
              "unstripped_sha256": build_wg.sha256(top / "pcrypt-inst.unstripped"),
              "pinned_sha256": TOOL["binary_sha256"], "source_sha256": got, "compiler": compiler,
              "toolchain_differs_from_reference": differ}
    result["matches_pin"] = result["sha256"] == TOOL["binary_sha256"]
    if install:
        if not result["matches_pin"]:
            raise BuildError(f"pcrypt-inst sha256 {result['sha256']} != pinned {TOOL['binary_sha256']}; not installed")
        dest = PKG / "root" / "usr" / "sbin" / "pcrypt-inst"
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
        print(f"build-pcrypt-inst: {e}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0 if result["matches_pin"] else 1


if __name__ == "__main__":
    sys.exit(main())
