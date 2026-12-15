#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Reproducible build of the static dnsmasq 2.93 in dnsmasq-upgrade: static PIE, musl, ARMv7 Cortex-A9, soft-float.

No vendor binary is used. Inputs, all public and pinned:
  1. the tch-static recipe scripts/dnsmasq at JohnsterID/tch-static 011ce74 ("dnsmasq: carry the prpl fix for losing
     ubusd"; https://raw.githubusercontent.com/JohnsterID/tch-static/<commit>/scripts/dnsmasq). It pins dnsmasq 2.93,
     libmnl 1.0.5, libnfnetlink 1.0.2, libnetfilter_conntrack 1.1.1 and the stock libubox/ubus commits by sha256,
     carries the prpl Foundation ubus-loss fix (b2749951, backported) and sets the compile options that match the
     stock dnsmasq-full 2.83-1 feature string. Its sha256 is pinned here.
  2. the six source tarballs the recipe lists (it checks each sha256 itself, and downloads a missing one with curl).
  3. the arm-linux-musleabi toolchain from `build-wireguard-tools.py toolchain` (musl-cross-make 227df8b, the
     configuration of tch-static's config/musl-cross-make-arm-cortex-a9.mak).
  4. packages/dnsmasq-upgrade/patches/*.patch: dnsmasq master fixes cherry-picked onto 2.93 (2.93-2), applied in
     name order after the recipe's own patch.

`dnsmasq` sources the recipe in bash, runs its dnsmasq_pushd (static dependencies, the patch), applies the package
patches, the recipe's make
options and the strip of tch-static's build.sh without UPX, then compares the sha256 with the pin. --install copies
the binary into packages/dnsmasq-upgrade/root/usr/lib/dnsmasq-upgrade/dnsmasq. With qemu-arm on the host, the
binary's --version banner is checked too.

Host requirements: bash, GNU make, tar, xz, bzip2, patch, pkg-config, python3; curl for missing sources.

Usage:
  build-dnsmasq.py dnsmasq --work WORK --toolchain TOOLCHAIN --recipe scripts-dnsmasq-011ce74 --dl DIR [--install]
"""
import argparse, hashlib, importlib.util, json, os, shutil, subprocess, sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("bwt", REPO / "scripts/build-wireguard-tools.py")
bwt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bwt)
TARGET = bwt.TARGET

DNSMASQ = {
    "version": "2.93",
    "recipe_commit": "011ce74113a70be1f6c85e22c5b472b7ddc3a929",
    "recipe_url": "https://raw.githubusercontent.com/JohnsterID/tch-static/"
                  "011ce74113a70be1f6c85e22c5b472b7ddc3a929/scripts/dnsmasq",
    "recipe_sha256": "19ae93251d03e8893cb19cccf76c0e3afefcac447c5dfe528952a74ff8c054a3",
    "sources": ["dnsmasq-2.93.tar.xz", "libmnl-1.0.5.tar.bz2", "libnfnetlink-1.0.2.tar.bz2",
                "libnetfilter_conntrack-1.1.1.tar.xz", "libubox-2020-02-27-7da66430.tar.xz",
                "ubus-2020-01-05-d35df8ad.tar.xz"],
    # stripped binary (dnsmasq-upgrade 2.93-9: the recipe's ubus-loss fix plus patches/0001-0011)
    "sha256": "bc4bfb2f33404684cb46b02e3b45276d6a2a6f9718f4058004ff3acc6ef058d2",
    "size": 411632,
    "options": "IPv6 GNU-getopt no-RTC no-DBus UBus no-i18n no-IDN DHCP no-DHCPv6 no-Lua TFTP conntrack no-ipset "
               "no-nftset no-auth no-DNSSEC loop-detect inotify dumpfile",
    "package": REPO / "packages/dnsmasq-upgrade",
}

BUILD = r"""
set -eo pipefail
umask 022
cd "$WORK"
source "$WORK/recipe"
dnsmasq_pushd > /dev/null
  for p in "$WORK"/patches/*.patch; do
    [ -e "$p" ] || continue
    patch -p1 --no-backup-if-mismatch -s < "$p" || { echo "failed to apply ${p##*/}"; exit 2; }
  done
  make clean > /dev/null
  eval make \$dnsmasq_make_options -j "$__JOBS" > "$WORK/dnsmasq-make.log" 2>&1 || { tail -n 40 "$WORK/dnsmasq-make.log"; exit 2; }
  cp -p src/dnsmasq "$WORK/dnsmasq.unstripped"
  "$TARGET-strip" -s -R .comment -R .gnu.version --strip-unneeded -o "$WORK/dnsmasq" src/dnsmasq
dnsmasq_popd > /dev/null
"""


class BuildError(RuntimeError):
    pass


def version_banner(binary):
    qemu = shutil.which("qemu-arm") or shutil.which("qemu-arm-static")
    if not qemu:
        return None
    out = subprocess.run([qemu, "-cpu", "cortex-a9", str(binary), "--version"], capture_output=True, text=True,
                         timeout=60).stdout.splitlines()
    first = out[0] if out else ""
    opts = next((l.split(":", 1)[1].strip() for l in out if l.startswith("Compile time options:")), "")
    return {"first_line": first, "options": opts}


def build(work, toolchain_dir, recipe, dl, jobs, install=False):
    work, toolchain_dir, dl = Path(work).resolve(), Path(toolchain_dir).resolve(), Path(dl).resolve()
    if work.exists() and any(work.iterdir()):
        raise BuildError(f"{work} is not empty; use a new WORK")
    work.mkdir(parents=True, exist_ok=True)
    try:
        compiler, differ = bwt.toolchain_check(toolchain_dir)
    except bwt.BuildError as error:
        raise BuildError(str(error))
    got = bwt.sha256(recipe)
    if got != DNSMASQ["recipe_sha256"]:
        raise BuildError(f"recipe sha256 {got} != pinned {DNSMASQ['recipe_sha256']} (tch-static {DNSMASQ['recipe_commit']})")
    if not shutil.which("pkg-config"):
        raise BuildError("pkg-config is required on the build host")
    shutil.copyfile(recipe, work / "recipe")
    patches = sorted((DNSMASQ["package"] / "patches").glob("*.patch"))
    (work / "patches").mkdir()
    for p in patches:
        shutil.copyfile(p, work / "patches" / p.name)
    dl.mkdir(parents=True, exist_ok=True)
    bindir = toolchain_dir / "bin"
    env = bwt.clean_env(PATH=f"{bindir}:/usr/local/bin:/usr/bin:/bin", CC=f"{TARGET}-gcc", TARGET=TARGET,
                        WORK=str(work), DNSMASQ_DL_DIR=str(dl), __JOBS=str(jobs))
    log = work / "build.log"
    with open(log, "w") as handle:
        result = subprocess.run(["bash", "-c", BUILD], cwd=work, env=env, stdout=handle, stderr=subprocess.STDOUT)
    if result.returncode:
        raise BuildError(f"build failed ({result.returncode}); see {log}")
    out = work / "dnsmasq"
    data = out.read_bytes()
    res = {"dnsmasq": str(out), "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
           "unstripped_sha256": bwt.sha256(work / "dnsmasq.unstripped"), "pinned_sha256": DNSMASQ["sha256"],
           "recipe_commit": DNSMASQ["recipe_commit"], "compiler": compiler,
           "patches": {p.name: bwt.sha256(p) for p in patches},
           "toolchain_differs_from_reference": differ,
           "sources": {n: bwt.sha256(dl / n) for n in DNSMASQ["sources"]}}
    res["matches_pin"] = res["sha256"] == DNSMASQ["sha256"]
    banner = version_banner(out)
    if banner is not None:
        res["version"] = banner
        if not banner["first_line"].startswith("Dnsmasq version 2.93 ") or banner["options"] != DNSMASQ["options"]:
            raise BuildError(f"unexpected --version output: {banner}")
    if install:
        if not res["matches_pin"]:
            raise BuildError(f"dnsmasq sha256 {res['sha256']} != pinned {DNSMASQ['sha256']}; not installed")
        dest = DNSMASQ["package"] / "root/usr/lib/dnsmasq-upgrade/dnsmasq"
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(out, dest)
        os.chmod(dest, 0o755)
        res["installed"] = str(dest)
    return res


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("dnsmasq", help="build the static dnsmasq 2.93")
    d.add_argument("--work", required=True, type=Path)
    d.add_argument("--toolchain", required=True, type=Path, help="install prefix of build-wireguard-tools.py toolchain")
    d.add_argument("--recipe", required=True, type=Path, help=DNSMASQ["recipe_url"])
    d.add_argument("--dl", required=True, type=Path, help="source cache: " + ", ".join(DNSMASQ["sources"]))
    d.add_argument("--jobs", type=int, default=os.cpu_count() or 4)
    d.add_argument("--install", action="store_true", help="copy the binary into the package (pinned hash only)")
    args = ap.parse_args()
    try:
        result = build(args.work, args.toolchain, args.recipe, args.dl, args.jobs, args.install)
    except (OSError, BuildError) as error:
        ap.exit(1, f"build-dnsmasq: {error}\n")
    json.dump(result, sys.stdout, indent=2, sort_keys=True, default=str)
    print()
    sys.exit(0 if result["matches_pin"] else 1)


if __name__ == "__main__":
    main()
