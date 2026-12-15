#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Reproducible build of wpa-supplicant-wl: wpa_supplicant 2.11 (wpa_supplicant, wpa_cli, wpa_passphrase) with the
Broadcom wl private-ioctl backend (-Dwl), static PIE, musl, ARMv7 Cortex-A9, soft-float, with a static OpenSSL
1.1.1zj-jz2 libcrypto.

No vendor binary is used. Inputs, all public and pinned (scripts/fetch-sources.py fetches them):
  1. wpa_supplicant-2.11.tar.gz from w1.fi, signed by Jouni Malinen's release key
     EC4AA0A991A5F2464582D52D2B6EF432EFC895FA. The tarball is checked by sha256; w1.fi's signature
     (wpa_supplicant-2.11.tar.gz.asc) can be checked by hand, the build does not read it.
     On top, packages/wpa-supplicant-wl/patches in order: 0001 registers the backend, 0002 lets wpa_passphrase read a
     pipe, 0003 keeps a join that no access point answered out of the temporary disable, 0004-0006 are unchanged
     upstream fixes made after 2.11. src/driver_wl.c is the backend, src/wpa_supplicant.config the build configuration.
  2. openssl-1.1.1zj-jz2.tar.gz, the release asset of JohnsterID/openssl-1.1.1-continued (tag carry/1.1.1zj-jz2).
     libcrypto keeps its ARM assembler: this release asks the kernel (AT_HWCAP) whether NEON may be used, on musl too,
     and the routers' kernel says no. The build checks that the source has that test: without it OpenSSL probes with a
     NEON instruction, which these kernels do not support, and a crash there reboots the router.
  3. the arm-linux-musleabi toolchain from `build-wireguard-tools.py toolchain` (musl-cross-make 227df8b).

`wpa-supplicant` builds, strips, checks the result (no interpreter, no NEEDED; with qemu-arm on the host the version
texts and a wpa_passphrase test vector with VFP and NEON off), checks that the compiled files are the ones whose
notices licence-notices.py ships, and compares each output with its pin. --install copies the three programs into
packages/wpa-supplicant-wl/root/usr/sbin when every output matches.

Host requirements: bash, GNU make, tar, gzip, patch, perl, python3.

Usage:
  build-wpa-supplicant.py wpa-supplicant --work WORK --toolchain TOOLCHAIN --dl DIR [--jobs N] [--install]
"""
import argparse, importlib.util, json, os, re, shutil, subprocess, sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("bwt", REPO / "scripts/build-wireguard-tools.py")
bwt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bwt)
TARGET = bwt.TARGET

WPA = {
    "version": "2.11",
    "tarball": "wpa_supplicant-2.11.tar.gz",
    "sha256": "912ea06f74e30a8e36fbb68064d6cdff218d8d591db0fc5d75dee6c81ac7fc0a",
    "url": "https://w1.fi/releases/wpa_supplicant-2.11.tar.gz",
    "top": "wpa_supplicant-2.11",
    "package": REPO / "packages/wpa-supplicant-wl",
}
OPENSSL = {
    "tarball": "openssl-1.1.1zj-jz2.tar.gz",
    "sha256": "0b1b55d6e5da7427995b7314a9d96021ca57f34df18a53ef0e9b0f06594f3bfb",
    "url": "https://github.com/JohnsterID/openssl-1.1.1-continued/releases/download/carry/1.1.1zj-jz2/"
           "openssl-1.1.1zj-jz2.tar.gz",
    "top": "openssl-1.1.1zj-jz2",
}
PATCHES = [
    "0001-drivers-add-Broadcom-wl-private-ioctl-backend.patch",
    "0002-wpa_passphrase-read-stdin-without-a-tty.patch",
    "0003-no-AP-answered-joins-are-not-counted.patch",
    "0004-SAE-Fix-crash-due-to-NULL-pointer-dereference-in-H2E.patch",
    "0005-Require-network_ctx-and-AKMP-match-for-accepting-PMK.patch",
    "0006-SAE-Fix-anti-clogging-token-freeing-in-error-cases.patch",
]
OUTPUTS = {
    "wpa_supplicant": "1841a0704f66286a09c3d7c43a49704b84be329bfea25709930bf98ea7cd562e",
    "wpa_cli": "c7247097333b3cc993c81492b845a19e00e92bdb32310f6391dae18f6337ecc8",
    "wpa_passphrase": "702d8fcae27dc237d543732d1f3ab065606c449a02366632c86c8dcaee480507",
}
OSSL_OPTS = ("linux-armv4 no-shared no-tests no-engine no-dso no-async no-comp no-dtls no-ssl3 no-srp no-gost "
             "no-afalgeng")

BUILD = r"""
set -eo pipefail
umask 022
cd "$WORK"
ARCHFLAGS="-Os -mcpu=cortex-a9 -mfloat-abi=soft -ffunction-sections -fdata-sections"

tar -xzf "$DL/$WPA_TARBALL" -C "$WORK"
SRC=$WORK/$WPA_TOP
for p in $WPA_PATCHES; do
  patch -d "$SRC" -p1 --no-backup-if-mismatch < "$PKG/patches/$p" || { echo "$p does not apply"; exit 2; }
done
cp "$PKG/src/driver_wl.c" "$SRC/src/drivers/driver_wl.c"
cp "$PKG/src/wpa_supplicant.config" "$SRC/wpa_supplicant/.config"

# OpenSSL: static libcrypto (libssl is built and unused)
tar -xzf "$DL/$OSSL_TARBALL" -C "$WORK"
OSSL=$WORK/$OSSL_TOP PREFIX=$WORK/ossl-prefix
grep -Eq '^# ?(el)?if defined\(__linux__\) && !defined\(__(GLIBC|ANDROID)__\)' "$OSSL/crypto/armcap.c" \
  || { echo "this OpenSSL would probe for NEON by running a NEON instruction on musl"; exit 2; }
(cd "$OSSL" && CC="$TARGET-gcc" AR="$TARGET-ar" RANLIB="$TARGET-ranlib" ./Configure $OSSL_OPTS $ARCHFLAGS \
   --prefix="$PREFIX" --openssldir=/etc/ssl > "$WORK/openssl-configure.log" 2>&1 \
 && make -j"$JOBS" build_libs > "$WORK/openssl-build.log" 2>&1 \
 && make install_dev > "$WORK/openssl-install.log" 2>&1) || { tail -30 "$WORK"/openssl-*.log; exit 2; }
grep -q 'OPENSSL_VERSION_TEXT *"OpenSSL 1.1.1zj-jz2 ' "$PREFIX/include/openssl/opensslv.h" \
  || { echo "unexpected OpenSSL version text"; exit 2; }

# wpa_supplicant: CFLAGS and LDFLAGS from the environment, as its Makefile appends to them
CC="$TARGET-gcc" CFLAGS="$ARCHFLAGS -Wall -Werror=implicit-function-declaration -I$PREFIX/include" \
LDFLAGS="-static -Wl,--gc-sections -L$PREFIX/lib" \
  make -C "$SRC/wpa_supplicant" -j"$JOBS" V=1 wpa_supplicant wpa_cli wpa_passphrase > "$WORK/wpa-build.log" 2>&1 \
  || { tail -40 "$WORK/wpa-build.log"; exit 2; }
mkdir -p "$WORK/out"
for b in wpa_supplicant wpa_cli wpa_passphrase; do
  "$TARGET-strip" -o "$WORK/out/$b" "$SRC/wpa_supplicant/$b"
done
"""


class BuildError(RuntimeError):
    pass


def check_inputs(dl):
    for spec in (WPA, OPENSSL):
        got = bwt.sha256(dl / spec["tarball"])
        if got != spec["sha256"]:
            raise BuildError(f"{spec['tarball']}: sha256 {got} != pinned {spec['sha256']}")
    have = sorted(p.name for p in (WPA["package"] / "patches").glob("*.patch"))
    if have != PATCHES:
        raise BuildError(f"{WPA['package'] / 'patches'} does not hold exactly the listed patches: {have}")


def source_date_epoch():
    m = re.search(r"^SourceDateEpoch: (\d+)$", (WPA["package"] / "control").read_text(), re.M)
    if not m:
        raise BuildError("packages/wpa-supplicant-wl/control has no SourceDateEpoch")
    return m.group(1)


def compiled_sources(log_text):
    """The .c files of a V=1 wpa_supplicant build (or of `make -n V=1`), relative to the source tree's top."""
    out = set()
    for line in log_text.splitlines():
        tokens = line.split()
        if "-c" in tokens:
            for t in tokens:
                if t.endswith(".c"):
                    out.add(t[3:] if t.startswith("../") else "wpa_supplicant/" + t)
    return out


def notice_check(compiled):
    """The compiled files are exactly licence-notices.py's HOSTAP_2_11 list plus our own driver_wl.c, so the shipped
    wpa_supplicant-NOTICE can't drift from the build."""
    spec = importlib.util.spec_from_file_location("ln", REPO / "scripts/licence-notices.py")
    ln = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ln)
    want = set(ln.HEADER_SOURCES["HOSTAP_2_11"]) | {"src/drivers/driver_wl.c"}
    if compiled != want:
        raise BuildError(f"compiled files: not listed {sorted(compiled - want)}, listed but not compiled "
                         f"{sorted(want - compiled)} (scripts/licence-notices.py HOSTAP_2_11)")
    return len(compiled)


def static_checks(out, bindir):
    res = {}
    for b in OUTPUTS:
        hdr = subprocess.run([f"{bindir}/{TARGET}-readelf", "-hld", str(out / b)], capture_output=True, text=True).stdout
        r = {"interp": "INTERP" in hdr, "needed": hdr.count("(NEEDED)"), "dyn": "DYN (" in hdr}
        if r["interp"] or r["needed"] or not r["dyn"]:
            raise BuildError(f"{b}: static checks failed: {r}")
        res[b] = r
    return res


def qemu_checks(out):
    """Version texts and a WPA2 passphrase vector (IEEE 802.11 Annex J) with VFP and NEON off, as on the routers."""
    qemu = shutil.which("qemu-arm-static") or shutil.which("qemu-arm")
    if not qemu:
        return None
    cmd = [qemu, "-cpu", "cortex-a9,neon=off,vfp=off,vfp-d32=off"]
    res = {}
    for b in ("wpa_supplicant", "wpa_cli"):
        p = subprocess.run(cmd + [str(out / b), "-v"], capture_output=True, text=True, timeout=60)
        res[b] = (p.stdout.splitlines() or [""])[0]
        if p.returncode or res[b] != f"{b} v{WPA['version']}":
            raise BuildError(f"{b} -v under qemu: exit {p.returncode}, {p.stdout[:200]!r} {p.stderr[:200]!r}")
    p = subprocess.run(cmd + [str(out / "wpa_passphrase"), "IEEE"], input="password\n", capture_output=True, text=True,
                       timeout=60)
    if p.returncode or "psk=f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e\n" not in p.stdout:
        raise BuildError(f"wpa_passphrase under qemu: exit {p.returncode}, wrong key for the test vector")
    res["wpa_passphrase"] = "test vector ok"
    return res


def build(work, toolchain_dir, dl, jobs, install=False):
    work, toolchain_dir, dl = Path(work).resolve(), Path(toolchain_dir).resolve(), Path(dl).resolve()
    if work.exists() and any(work.iterdir()):
        raise BuildError(f"{work} is not empty; use a new WORK")
    work.mkdir(parents=True, exist_ok=True)
    try:
        compiler, differ = bwt.toolchain_check(toolchain_dir)
    except bwt.BuildError as error:
        raise BuildError(str(error))
    check_inputs(dl)
    epoch = source_date_epoch()
    env = bwt.clean_env(PATH=f"{toolchain_dir}/bin:/usr/local/bin:/usr/bin:/bin", TARGET=TARGET, WORK=str(work),
                        DL=str(dl), JOBS=str(jobs), PKG=str(WPA["package"]), WPA_TARBALL=WPA["tarball"],
                        WPA_TOP=WPA["top"], WPA_PATCHES=" ".join(PATCHES), OSSL_TARBALL=OPENSSL["tarball"],
                        OSSL_TOP=OPENSSL["top"], OSSL_OPTS=OSSL_OPTS, SOURCE_DATE_EPOCH=epoch)
    log = work / "build.log"
    with open(log, "w") as handle:
        r = subprocess.run(["bash", "-c", BUILD], cwd=work, env=env, stdout=handle, stderr=subprocess.STDOUT)
    if r.returncode:
        raise BuildError(f"build failed ({r.returncode}); see {log}")
    out = work / "out"
    res = {"compiler": compiler, "toolchain_differs_from_reference": differ, "source_date_epoch": int(epoch),
           "compiled_files": notice_check(compiled_sources((work / "wpa-build.log").read_text(errors="replace"))),
           "static_checks": static_checks(out, toolchain_dir / "bin"), "qemu": qemu_checks(out), "outputs": {}}
    for name, want in OUTPUTS.items():
        got = bwt.sha256(out / name)
        res["outputs"][name] = {"sha256": got, "size": (out / name).stat().st_size, "matches_pin": got == want}
    res["matches_pin"] = all(o["matches_pin"] for o in res["outputs"].values())
    if install:
        if not res["matches_pin"]:
            raise BuildError("an output differs from its pin; nothing installed")
        dest = WPA["package"] / "root/usr/sbin"
        dest.mkdir(parents=True, exist_ok=True)
        for name in OUTPUTS:
            shutil.copyfile(out / name, dest / name)
            os.chmod(dest / name, 0o755)
        res["installed"] = str(dest)
    return res


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("wpa-supplicant", help="build wpa_supplicant 2.11 with the wl backend for wpa-supplicant-wl")
    s.add_argument("--work", required=True, type=Path)
    s.add_argument("--toolchain", required=True, type=Path, help="install prefix of build-wireguard-tools.py toolchain")
    s.add_argument("--dl", required=True, type=Path, help=f"holds {WPA['tarball']} and {OPENSSL['tarball']}")
    s.add_argument("--jobs", type=int, default=os.cpu_count() or 4)
    s.add_argument("--install", action="store_true", help="copy the outputs into the package (pinned hashes only)")
    args = ap.parse_args()
    try:
        result = build(args.work, args.toolchain, args.dl, args.jobs, args.install)
    except (OSError, BuildError, subprocess.SubprocessError) as error:
        ap.exit(1, f"build-wpa-supplicant: {error}\n")
    json.dump(result, sys.stdout, indent=2, sort_keys=True, default=str)
    print()
    sys.exit(0 if result["matches_pin"] else 1)


if __name__ == "__main__":
    main()
