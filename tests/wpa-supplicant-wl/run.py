#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Offline test of wpa-supplicant-wl with the stock opkg and BusyBox ash (see ../pkgroot.py). No radio is used.

- control: licences, both sources, nothing in Depends or Conflicts; the patch directory holds exactly the patches that
  build-wpa-supplicant.py applies; the configuration has SAE and the wl backend and no test options;
- build-wpa-supplicant.py: the list of compiled files is read from a build log, and a file without a listed notice is
  refused;
- the staged programs: the pins in build-wpa-supplicant.py and BUILD.md, SAE and evsrc=dev built in, no test commands,
  no build path inside; the ipk builds reproducibly with exactly the expected files and modes;
- per --rootfs: install adds only the package's files and starts nothing; the programs run there (qemu-arm):
  version 2.11, the wl backend listed, wpa_passphrase gives the PBKDF2 key; an upgrade with a wpa_supplicant running
  prints the restart notice, one without prints none; after the removal the root is the stock root again; an offline
  root (IPKG_INSTROOT) gets the same files.
Usage: run.py --rootfs ROOTFS [--rootfs ROOTFS ...] [--structure-only]
"""
import argparse, hashlib, importlib.util, os, re, shutil, stat, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import pkgroot

REPO = pkgroot.REPO
NAME = "wpa-supplicant-wl"
PKG = os.path.join(REPO, "packages", NAME)
VERSION = "2.11-7"

_spec = importlib.util.spec_from_file_location("bw", os.path.join(REPO, "scripts/build-wpa-supplicant.py"))
bw = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bw)
BINS = ["usr/sbin/" + b for b in bw.OUTPUTS]


def text(rel):
    return open(os.path.join(PKG, rel)).read()


def structure(rep):
    c = text("control")
    rep.check(f"control: Version {VERSION}, no Depends or Conflicts, Maintainer with address, SourceDateEpoch",
              f"\nVersion: {VERSION}\n" in c and "\nDepends:" not in c and "\nConflicts:" not in c
              and "\nMaintainer: JohnsterID <" in c and bw.source_date_epoch().isdigit(), c)
    rep.check("control: License, and Source names both pinned archives, the patches and src",
              "\nLicense: BSD-3-Clause AND OpenSSL AND SSLeay AND MIT AND GPL-3.0-or-later\n" in c
              and all(s in c for s in (bw.WPA["url"], bw.OPENSSL["url"], "packages/wpa-supplicant-wl/patches",
                                       "packages/wpa-supplicant-wl/src")), c)
    rep.check("patches: exactly the ones the build applies", sorted(os.listdir(os.path.join(PKG, "patches"))) == bw.PATCHES)
    conf = [l for l in text("src/wpa_supplicant.config").splitlines() if l and not l.startswith("#")]
    rep.check("configuration: the wl backend and SAE, no EAPOL, no test options",
              {"CONFIG_DRIVER_WL=y", "CONFIG_SAE=y", "CONFIG_TLS=openssl"} <= set(conf)
              and not [l for l in conf if "TESTING" in l or "IEEE8021X" in l], str(conf))
    md = text("BUILD.md")
    rep.check("BUILD.md records the output pins", all(f"{h}  {n}\n" in md for n, h in bw.OUTPUTS.items()))
    for s in ("postinst", "postrm"):
        rep.check(f"{s}: SPDX GPL-3.0-or-later, mode 0755", "SPDX-License-Identifier: GPL-3.0-or-later\n" in text(s)
                  and stat.S_IMODE(os.stat(os.path.join(PKG, s)).st_mode) == 0o755)
    log = ("make: Entering directory\nx-gcc -c -o ../build/a.o -Os -I../src ../src/utils/common.c\n"
           "x-gcc -c -o ../build/b.o -Os main.c\nx-gcc -o wpa_cli a.o b.o\n")
    got = bw.compiled_sources(log)
    rep.check("build log: the compiled files, relative to the source tree",
              got == {"src/utils/common.c", "wpa_supplicant/main.c"}, str(got))
    try:
        bw.notice_check(got)
        msg = ""
    except bw.BuildError as e:
        msg = str(e)
    rep.check("notices: a build that compiles another set of files is refused", "listed but not compiled" in msg, msg)


def staged(rep, out):
    if not rep.check("staged programs: build-wpa-supplicant.py's pins", all(
            os.path.isfile(os.path.join(PKG, "root", b))
            and pkgroot.sha(os.path.join(PKG, "root", b)) == bw.OUTPUTS[os.path.basename(b)] for b in BINS)):
        return None
    data = {b: open(os.path.join(PKG, "root", b), "rb").read() for b in BINS}
    sup = data["usr/sbin/wpa_supplicant"]
    rep.check("wpa_supplicant: SAE and evsrc=dev built in, no test commands", b"RSN: using KEY_MGMT SAE" in sup
              and b"evsrc=dev" in sup and b"KEY_REQUEST" not in sup)
    rep.check("no build path inside", not [b for b, d in data.items() if b"/home/" in d or b"ossl-prefix" in d])
    ipk = pkgroot.build_ipk(PKG, out)
    members, _, cmembers = pkgroot.ipk_members(ipk)
    files = {n: stat.S_IMODE(m.mode) for n, m in members.items() if m.isfile()}
    want = dict({"./" + b: 0o755 for b in BINS}, **pkgroot.licence_members(NAME))
    rep.check("ipk: reproducible, exactly the expected files and modes", files == want,
              str(sorted(set(files.items()) ^ set(want.items()))))
    rep.check("ipk: control members control, postinst, postrm", [m for m in cmembers if m not in (".", "./")]
              == ["./control", "./postinst", "./postrm"], str(cmembers))
    return ipk


def live(rep, rootfs, ipk, out):
    added = set(BINS) | pkgroot.licence_paths(NAME)
    r = pkgroot.Root(rootfs)
    try:
        base = r.snapshot()
        me = r.put(ipk)
        rc, o = r.opkg("install " + me)
        d = pkgroot.diff(base, r.snapshot())
        rep.check("install: the package's files only", rc == 0 and set(d) == added, o + str(sorted(set(d) ^ added)))
        rc, o = r.sh("wpa_supplicant -v; wpa_supplicant -h | grep -c ' wl = '; wpa_cli -v")
        rep.check("the programs run: version 2.11, the wl backend listed",
                  "wpa_supplicant v2.11\n" in o and "\n1\n" in o and "wpa_cli v2.11\n" in o, o)
        rc, o = r.sh("printf 'correct horse\\n' | wpa_passphrase 'Test uplink'")
        psk = hashlib.pbkdf2_hmac("sha1", b"correct horse", b"Test uplink", 4096, 32).hex()
        rep.check("wpa_passphrase reads a pipe and gives the PBKDF2 key", "\tpsk=" + psk in o, o)
        # a supplicant with the global control interface only, no radio
        up = r.put(pkgroot.build_ipk(PKG, out, VERSION + ".1"))
        rc, o = r.sh("(wpa_supplicant -g /tmp/wpa-global >/dev/null 2>&1 &) && sleep 2 && pidof wpa_supplicant && "
                     f"opkg install {up}; echo rc=$?; wpa_cli -g /tmp/wpa-global terminate >/dev/null")
        rep.check("upgrade with a supplicant running: accepted, with the restart notice",
                  "rc=0" in o and "Upgrading wpa-supplicant-wl" in o and "keeps the previous binary" in o, o)
        rc, o = r.opkg(f"install {me} --force-downgrade")
        rep.check("no supplicant running: no notice", rc == 0 and "keeps the previous binary" not in o, o)
        rc, o = r.opkg("remove wpa-supplicant-wl")
        d = pkgroot.diff(base, r.snapshot())
        rep.check("remove: the root is the stock root again", rc == 0 and d == {}, o + str(d))
    finally:
        r.close()
    r = pkgroot.Root(rootfs)
    try:
        me = r.put(ipk)
        base = r.snapshot()
        rc, o = r.offline_opkg(rootfs, "--force-postinstall install " + me)
        d = pkgroot.diff(base, r.snapshot(os.path.join(r.work, "off")))
        rep.check("offline root: the same files", rc == 0 and set(d) == added, o + str(sorted(set(d) ^ added)))
    finally:
        r.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rootfs", action="append", default=[])
    ap.add_argument("--structure-only", action="store_true")
    a = ap.parse_args()
    if not a.rootfs and not a.structure_only:
        ap.error("--rootfs is required (or --structure-only)")
    rep = pkgroot.Report(NAME)
    structure(rep)
    if a.structure_only:
        return rep.done()
    out = tempfile.mkdtemp(prefix="wpa-supplicant-wl-ipk-")
    try:
        ipk = staged(rep, out)
        for i, rootfs in enumerate(a.rootfs if ipk else []):
            print(f"-- {rootfs}")
            sub = os.path.join(out, str(i))
            os.makedirs(sub)
            live(rep, rootfs, ipk, sub)
    finally:
        shutil.rmtree(out, ignore_errors=True)
    return rep.done()


if __name__ == "__main__":
    sys.exit(main())
