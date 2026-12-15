#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Reproducible build of the static dropbear in dropbear-upgrade: static PIE, musl, ARMv7 Cortex-A9, soft-float.

No vendor binary is used. Inputs, all public and pinned:
  1. dropbear's release archive (sha256, the one in upstream's signed SHA256SUM.asc; its own .asc verifies with the
     release key F7347EF2EE2E07A267628CA944931494F29C6773).
  2. packages/dropbear-upgrade/patches/*.patch, applied in name order: OpenWrt's own patches that the stock dropbear
     has too (packages/dropbear-upgrade/BUILD.md).
  3. the arm-linux-musleabi toolchain from `build-wireguard-tools.py toolchain`.

One program for the server, the client (ssh, dbclient), dropbearkey and scp, as in the stock firmware. Upstream's
default options, except OPTIONS below. The result's sha256 is compared with the pin; --install copies it into the
package.

Usage:
  build-dropbear.py --work WORK --toolchain TOOLCHAIN --dl DIR [--install]
"""
import argparse, importlib.util, json, os, shutil, sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("bwt", REPO / "scripts/build-wireguard-tools.py")
bwt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bwt)
TARGET, BuildError = bwt.TARGET, bwt.BuildError

DROPBEAR = {
    "version": "2026.95",
    "tarball": "dropbear-2026.95.tar.bz2",
    "url": "https://matt.ucc.asn.au/dropbear/releases/dropbear-2026.95.tar.bz2",
    "tarball_sha256": "931b8ed5e8f5493951af656bf0e52164e7cc49a073f8942fabb580472680ad36",
    "package": REPO / "packages/dropbear-upgrade",
    # stripped binary (dropbear-upgrade 2026.12.13-1)
    "sha256": "a2cd26d3c470270eb342112812ea537279b81fdf4c27dd327fe54ef8287aecc9",
}
PROGRAMS = "dropbear dbclient dropbearkey scp"
PATH_DEFAULT = '"/usr/sbin:/usr/bin:/sbin:/bin"'
# localoptions.h: the stock build's choices that show (no version in the greeting, the firmware's PATH for every
# account, no /etc/motd), no forwarding to or from Unix sockets on the router (2019.78 has none, and a login whose shell
# is restricted could replace files with it), and the faster code of the cipher library.
OPTIONS = {"IDENT_VERSION_PART": '""', "DEFAULT_PATH": PATH_DEFAULT, "DEFAULT_ROOT_PATH": PATH_DEFAULT, "DO_MOTD": "0",
           "DROPBEAR_SVR_LOCALSTREAMFWD": "0", "DROPBEAR_SVR_REMOTESTREAMFWD": "0", "DROPBEAR_SMALL_CODE": "0"}
CFLAGS = ["-O2", "-fPIE", "-fstack-protector-strong", "-ffunction-sections", "-fdata-sections"]
LDFLAGS = ["-static-pie", "-Wl,--gc-sections", "-Wl,-z,relro,-z,now"]
CONFIGURE = ["--disable-pam", "--disable-zlib", "--disable-lastlog", "--disable-utmp", "--disable-utmpx",
             "--disable-wtmp", "--disable-wtmpx", "--disable-loginfunc", "--disable-pututline", "--disable-pututxline",
             "--enable-openpty", "--enable-syslog", "--enable-bundled-libtom", "--disable-harden"]


def build(work, toolchain_dir, dl, install=False):
    work, toolchain_dir, dl = Path(work).resolve(), Path(toolchain_dir).resolve(), Path(dl).resolve()
    if work.exists() and any(work.iterdir()):
        raise BuildError(f"{work} is not empty; use a new WORK")
    work.mkdir(parents=True, exist_ok=True)
    log = work / "build.log"
    compiler, differ = bwt.toolchain_check(toolchain_dir)
    tar = dl / DROPBEAR["tarball"]
    if bwt.sha256(tar) != DROPBEAR["tarball_sha256"]:
        raise BuildError(f"{tar.name}: sha256 differs from the pin")
    bwt.run(["tar", "-xjf", tar, "-C", work], log)
    src = work / f"dropbear-{DROPBEAR['version']}"
    patches = sorted((DROPBEAR["package"] / "patches").glob("*.patch"))
    for p in patches:
        bwt.run(["patch", "-d", src, "-p1", "--no-backup-if-mismatch", "-s", "-F0", "-i", p], log)
    (src / "localoptions.h").write_text("".join(f"#define {k} {v}\n" for k, v in OPTIONS.items()))
    bindir = toolchain_dir / "bin"
    env = bwt.clean_env(PATH=f"{bindir}:/usr/bin:/bin")
    bwt.run(["./configure", f"--host={TARGET}", "--prefix=/usr", "--sysconfdir=/etc", *CONFIGURE, f"CC={TARGET}-gcc",
             f"AR={TARGET}-ar", f"RANLIB={TARGET}-ranlib", f"STRIP={TARGET}-strip",
             "CFLAGS=" + " ".join([*CFLAGS, f"-ffile-prefix-map={work}=."]), "LDFLAGS=" + " ".join(LDFLAGS)],
            log, cwd=src, env=env)
    bwt.run(["make", f"-j{os.cpu_count()}", f"PROGRAMS={PROGRAMS}", "MULTI=1", "SCPPROGRESS=1"], log, cwd=src, env=env)
    out = work / "dropbear"
    bwt.run([bindir / f"{TARGET}-strip", "-s", "-R", ".comment", "-o", out, src / "dropbearmulti"], log, env=env)
    res = {"dropbear": str(out), "sha256": bwt.sha256(out), "size": out.stat().st_size,
           "pinned_sha256": DROPBEAR["sha256"], "compiler": compiler, "toolchain_differs_from_reference": differ,
           "patches": len(patches)}
    res["matches_pin"] = res["sha256"] == DROPBEAR["sha256"]
    if install:
        if not res["matches_pin"]:
            raise BuildError(f"dropbear sha256 {res['sha256']} != pinned {DROPBEAR['sha256']}; not installed")
        dest = DROPBEAR["package"] / "root/usr/lib/dropbear-upgrade/dropbear"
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
        ap.exit(1, f"build-dropbear: {e}\n")
    print(json.dumps(r, indent=1))
    return 0 if r["matches_pin"] else 1


if __name__ == "__main__":
    sys.exit(main())
