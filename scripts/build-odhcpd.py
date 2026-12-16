#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Reproducible build of the static odhcpd in odhcpd-upgrade: static PIE, musl, ARMv7 Cortex-A9, soft-float.

No vendor binary is used. Inputs, all public and pinned:
  1. OpenWrt's odhcpd at 6594c6b1 (2020-03-14), the commit of the stock 20.3.c package, as GitHub's archive of that
     commit. GitHub generates the archive bytes, so the tree is pinned (tree_digest), not the tarball.
  2. packages/odhcpd-upgrade/patches/*.patch, applied in name order: upstream fixes of 2025 and 2026 and what musl
     with its 64-bit time_t needs (packages/odhcpd-upgrade/BUILD.md).
  3. libubox 7da66430, ubus d35df8ad, uci e8d83732 and libnl-tiny 0219008c, the stock firmware's commits, as the
     archives on sources.openwrt.org (sha256). Each is compiled in; nothing of the firmware's libraries is used.
  4. the arm-linux-musleabi toolchain from `build-wireguard-tools.py toolchain`.

The compile options are the stock ones where they show (DHCPv4 support and ubus on, no CER-ID), plus the stack
protector. The result's sha256 is compared with the pin; --install copies it into the package.

Usage:
  build-odhcpd.py --work WORK --toolchain TOOLCHAIN --dl DIR [--install]
"""
import argparse, importlib.util, json, shutil, sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("bwt", REPO / "scripts/build-wireguard-tools.py")
bwt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bwt)
TARGET, BuildError = bwt.TARGET, bwt.BuildError

_COMMIT = "6594c6b182a9065570316cf3a7a6a72a7afda150"
ODHCPD = {
    "commit": _COMMIT,
    "url": f"https://github.com/openwrt/odhcpd/archive/{_COMMIT}.tar.gz",
    "top": f"odhcpd-{_COMMIT}",
    "tree": "da8dac478f4c86480ecfa4a83e9487e10bd8c47793f5927ebbcfee1ca7ab5f2a",
    "package": REPO / "packages/odhcpd-upgrade",
    # stripped binary (odhcpd-upgrade 2026.12.13-1)
    "sha256": "16eefc54d34c947cebe407c9dc0bad7429a8f491a653e544cedf1ffdb57e26b2",
}
LIBS = {
    "libubox-2020-02-27-7da66430.tar.xz": "f3b5c23280016bbe4b825de81cd455507ca817f599c5cd9f888370d9a33f6c9e",
    "ubus-2020-01-05-d35df8ad.tar.xz": "bbe69a7b7df98310f6a6dba344b6190f4ba3ebcc6333b9c4b884feda0a7470e6",
    "uci-2020-01-27-e8d83732.tar.xz": "f39f82b71bc1072e4bcadaeb392d51055b2be72c41744bb97897a3ac63ce0805",
    "libnl-tiny-2019-10-29-0219008c.tar.xz": "b84fab21374c6ddbf992acc4ec1c9c6896b32af97603027ca5c866d69d95780f",
}
ORIGIN = "https://sources.openwrt.org/"
SOURCES = ["odhcpd", "config", "router", "dhcpv6", "ndp", "dhcpv6-ia", "netlink", "dhcpv4", "ubus"]
LIBUBOX = ["avl", "avl-cmp", "blob", "blobmsg", "uloop", "usock", "ustream", "ustream-fd", "vlist", "utils",
           "safe_list", "runqueue", "md5", "kvlist", "ulog", "base64"]
LIBUBUS = ["libubus", "libubus-io", "libubus-obj", "libubus-sub", "libubus-req", "libubus-acl"]
LIBUCI = ["libuci", "file", "util", "delta", "parse", "blob"]
CFLAGS = ["-Os", "-std=gnu99", "-fPIE", "-fcommon", "-ffunction-sections", "-fdata-sections",
          "-fstack-protector-strong", "-D_GNU_SOURCE"]


def build(work, toolchain_dir, dl, install=False):
    work, toolchain_dir, dl = Path(work).resolve(), Path(toolchain_dir).resolve(), Path(dl).resolve()
    if work.exists() and any(work.iterdir()):
        raise BuildError(f"{work} is not empty; use a new WORK")
    work.mkdir(parents=True, exist_ok=True)
    log = work / "build.log"
    compiler, differ = bwt.toolchain_check(toolchain_dir)
    for name, want in LIBS.items():
        if bwt.sha256(dl / name) != want:
            raise BuildError(f"{name}: sha256 differs from the pin")
        bwt.run(["tar", "-xJf", dl / name, "-C", work], log)
    src = work / ODHCPD["top"]
    bwt.extract_tree(dl / (ODHCPD["top"] + ".tar.gz"), src, ODHCPD["top"])  # only its tree, beside the libraries
    digest = bwt.tree_digest(src)
    if digest != ODHCPD["tree"]:
        raise BuildError(f"odhcpd tree digest {digest} != pinned {ODHCPD['tree']}")
    patches = sorted((ODHCPD["package"] / "patches").glob("*.patch"))
    for p in patches:
        bwt.run(["patch", "-d", src, "-p1", "--no-backup-if-mismatch", "-s", "-F0", "-i", p], log)
    top = {n.split("-")[0]: work / n[:-7] for n in LIBS}
    inc = work / "include"
    inc.mkdir()
    (inc / "libubox").symlink_to(top["libubox"])
    (top["uci"] / "uci_config.h").write_text("")     # no debug code, no plugins
    nl = top["libnl"]
    bindir = toolchain_dir / "bin"
    env = bwt.clean_env(PATH=f"{bindir}:/usr/bin:/bin")
    gcc = bindir / f"{TARGET}-gcc"
    base = [gcc, *CFLAGS, f"-ffile-prefix-map={work}=.", "-I", inc, "-I", top["ubus"], "-I", top["uci"]]
    objs = []

    def cc(name, files, *extra):
        for f in files:
            o = work / f"{name}-{Path(f).stem}.o"
            bwt.run([*base, *extra, "-c", f, "-o", o], log, env=env)
            objs.append(o)

    nlinc = ["-I", nl / "include"]
    warn = ["-Wall", "-Wextra", "-Werror=implicit-function-declaration", "-Wno-unused-parameter"]
    cc("odhcpd", [src / "src" / f"{n}.c" for n in SOURCES], *warn, "-include", "sys/types.h", "-DDHCPV4_SUPPORT",
       "-DWITH_UBUS", *nlinc)
    cc("ubus", [top["ubus"] / f"{n}.c" for n in LIBUBUS], "-w", "-DUBUS_MAX_MSGLEN=1048576",
       '-DUBUS_UNIX_SOCKET="/var/run/ubus.sock"')
    cc("uci", [top["uci"] / f"{n}.c" for n in LIBUCI], "-w")
    cc("ubox", [top["libubox"] / f"{n}.c" for n in LIBUBOX], "-w")
    cc("nl", sorted(nl.glob("*.c")), "-w", *nlinc)
    built, out = work / "odhcpd.unstripped", work / "odhcpd"
    bwt.run([gcc, "-static-pie", "-Wl,--gc-sections", "-Wl,-z,relro,-z,now", *objs, "-o", built], log, env=env)
    bwt.run([bindir / f"{TARGET}-strip", "-s", "-R", ".comment", "-o", out, built], log, env=env)
    res = {"odhcpd": str(out), "sha256": bwt.sha256(out), "size": out.stat().st_size, "pinned_sha256": ODHCPD["sha256"],
           "compiler": compiler, "toolchain_differs_from_reference": differ, "patches": len(patches)}
    res["matches_pin"] = res["sha256"] == ODHCPD["sha256"]
    if install:
        if not res["matches_pin"]:
            raise BuildError(f"odhcpd sha256 {res['sha256']} != pinned {ODHCPD['sha256']}; not installed")
        dest = ODHCPD["package"] / "root/usr/lib/odhcpd-upgrade/odhcpd"
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(out, dest)
        dest.chmod(0o755)
        res["installed"] = str(dest)
    return res


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--work", required=True, type=Path)
    ap.add_argument("--toolchain", required=True, type=Path, help="install prefix of build-wireguard-tools.py toolchain")
    ap.add_argument("--dl", required=True, type=Path, help="source cache (scripts/fetch-sources.py)")
    ap.add_argument("--install", action="store_true", help="copy the binary into the package (pinned hash only)")
    a = ap.parse_args()
    try:
        r = build(a.work, a.toolchain, a.dl, a.install)
    except (OSError, BuildError) as e:
        ap.exit(1, f"build-odhcpd: {e}\n")
    print(json.dumps(r, indent=1))
    return 0 if r["matches_pin"] else 1


if __name__ == "__main__":
    sys.exit(main())
