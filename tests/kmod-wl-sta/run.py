#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Offline test of kmod-wl-sta with the stock opkg and BusyBox ash (see ../pkgroot.py). Nothing is loaded: the sandbox
can't load modules, and the package never loads one.

- control: the exact MR21.1 kernel pin, License GPL-2.0-only, Source names src/; the gate's wl.ko hash is the same in
  preinst and in the shipped file; no /etc/modules.d entry; build-kmod.py's pins are in BUILD.md;
- the source: every file that Kbuild lists, and no other .c file; "//" comments are SPDX lines only (modpost's
  srcversion covers those);
- the staged module: build-kmod.py's pin and srcversion, the version of the control file, the stock vermagic, no module
  dependencies, no build path inside; build-kmod.py refuses command lines that modpost would cut;
- the ipk builds reproducibly with exactly the expected files and modes;
- on a root with the pinned kernel and wl.ko: install accepted, only the package's files added, the messages name the
  service that loads the module; prerm refuses a removal while wl_sta is loaded; postinst with wl_sta loaded says the
  previous build stays; an upgrade is accepted; after the removal the root is the stock root again;
  refused before unpacking: another wl.ko; another kernel (opkg's Depends, and preinst when opkg does not look);
  an offline root (IPKG_INSTROOT): the same files, and the gates read that root, not the running system;
- on a root with another kernel (DJA0231 MR22.1): refused, and the root unchanged.
--structure-only: without a staged module, only the control, script and source checks.
Usage: run.py --rootfs ROOTFS [--rootfs ROOTFS ...] [--structure-only]
"""
import argparse, importlib.util, os, re, shutil, stat, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import pkgroot

REPO = pkgroot.REPO
NAME = "kmod-wl-sta"
PKG = os.path.join(REPO, "packages", NAME)
VERSION = "2026.12.14-1"
MODVERSION = "2026.12.12-1"   # package revision 2 ships the same module
KO = "lib/modules/4.1.52/wl_sta.ko"
HASH = "usr/share/wl-sta/wl-sta.expected-sha256"
PIN = "git_gitolite_openwrt__openwrt_broadcom_bcm963xx_5_02L_07_git-tch_bcm5_02L_07patch1-1-dd8ba54e40bfed7fbfc03841eba8fcc5"
WL_KO = "lib/modules/4.1.52/wl.ko"
SCRIPTS = ("preinst", "postinst", "prerm", "postrm")

_spec = importlib.util.spec_from_file_location("bk", os.path.join(REPO, "scripts/build-kmod.py"))
bk = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bk)


def text(rel):
    return open(os.path.join(PKG, rel)).read()


def structure(rep):
    c = text("control")
    rep.check(f"control: Version {VERSION}, the exact MR21.1 kernel pin and nothing else in Depends",
              f"\nVersion: {VERSION}\n" in c and f"\nDepends: kernel (= {PIN})\n" in c, c)
    rep.check("control: License GPL-2.0-only, Maintainer with address, Source, SourceDateEpoch, Section kernel",
              all(s in c for s in ("\nLicense: GPL-2.0-only\n", "\nMaintainer: JohnsterID <", "\nSource: packages/kmod-wl-sta/src\n",
                                   "\nSection: kernel\n")) and re.search(r"^SourceDateEpoch: \d+$", c, re.M), c)
    rep.check("control: the description states the limits (one wl.ko, group frames, static addressing)",
              all(s in " ".join(c.split()) for s in ("refuses any wl.ko but the one", "are not received while the radio also",
                                                     "static addressing")), c)
    want = text("root/" + HASH).split()[0]
    pre = text("preinst")
    rep.check("preinst: the shipped wl.ko hash and exactly the pinned kernel", f"WANT={want}\n" in pre and PIN in pre
              and len(re.findall(r"patch1-1-[0-9a-f]{32}", pre)) == 1, pre)
    for s in SCRIPTS:
        rep.check(f"{s}: SPDX GPL-2.0-only, mode 0755", "SPDX-License-Identifier: GPL-2.0-only\n" in text(s)
                  and stat.S_IMODE(os.stat(os.path.join(PKG, s)).st_mode) == 0o755)
    rep.check("no modules.d entry: never loaded at boot", not os.path.exists(os.path.join(PKG, "root/etc")))
    md = text("BUILD.md")
    rep.check("BUILD.md records build-kmod.py's module hash and srcversion", bk.WL_STA["module_sha256"] in md
              and bk.WL_STA["srcversion"] in md)
    src = os.path.join(PKG, "src")
    kb = text("src/Kbuild").replace("\\\n", " ")
    objs = re.search(r"^wl_sta-y := (.*)$", kb, re.M).group(1).split()
    cs = sorted(f for f in os.listdir(src) if f.endswith(".c"))
    rep.check("src: exactly the files Kbuild lists", cs == sorted(o[:-2] + ".c" for o in objs)
              and "obj-m := wl_sta.o" in kb, f"{cs} {objs}")
    rep.check("src: MODULE_VERSION is the pinned module's", f'MODULE_VERSION("{MODVERSION}");' in text("src/wl_glue.c"))
    bad = []
    for f in sorted(os.listdir(src)):
        lines = text("src/" + f).split("\n")
        if f != "Kbuild" and not re.match(r"(//|/\*) SPDX-License-Identifier: GPL-2\.0( \*/)?$", lines[0]):
            bad.append(f + ": no SPDX line")
        bad += [f"{f}:{n}" for n, l in enumerate(lines[1:], 2) if re.match(r"\s*//", l)]
    rep.check("src: an SPDX line first, and no other // comment (the srcversion covers them)", not bad, str(bad))
    with tempfile.TemporaryDirectory() as d:
        open(os.path.join(d, ".a.o.cmd"), "w").write("x" * bk.MODPOST_LINE + "\ny\n")
        ok = True
        try:
            bk.check_cmd_lines(d)
        except bk.BuildError:
            ok = False
        open(os.path.join(d, ".b.o.cmd"), "w").write("x" * (bk.MODPOST_LINE + 1) + "\n")
        try:
            bk.check_cmd_lines(d)
            ok = False
        except bk.BuildError as e:
            ok = ok and ".b.o.cmd" in str(e)
        rep.check("build-kmod.py: a compiler command line that modpost would cut is refused", ok)


def staged(rep, out):
    p = os.path.join(PKG, "root", KO)
    if not rep.check("staged module: build-kmod.py's pin", os.path.isfile(p) and pkgroot.sha(p) == bk.WL_STA["module_sha256"]):
        return None
    ko = open(p, "rb").read()
    rep.check("staged module: srcversion, version, stock vermagic, no depends",
              bk.modinfo(ko, "srcversion") == bk.WL_STA["srcversion"] and bk.modinfo(ko, "version") == MODVERSION
              and (bk.modinfo(ko, "vermagic") or "").startswith(bk.VERMAGIC) and bk.modinfo(ko, "depends") == "")
    rep.check("staged module: no build path inside", b"/home/" not in ko and b"/tmp/" not in ko and b"/.local/" not in ko)
    ipk = pkgroot.build_ipk(PKG, out)
    members, _, cmembers = pkgroot.ipk_members(ipk)
    files = {n: stat.S_IMODE(m.mode) for n, m in members.items() if m.isfile()}
    want = dict({"./" + KO: 0o644, "./" + HASH: 0o644}, **pkgroot.licence_members(NAME))
    rep.check("ipk: reproducible, exactly the expected files and modes", files == want,
              str(sorted(set(files.items()) ^ set(want.items()))))
    rep.check("ipk: control members control and the four scripts, no conffiles",
              [m for m in cmembers if m not in (".", "./")] == ["./control", "./postinst", "./postrm", "./preinst", "./prerm"],
              str(cmembers))
    return ipk


def refused(rep, rootfs, ipk, case, prep, expect, opts=""):
    r = pkgroot.Root(rootfs)
    try:
        f = r.put(ipk)
        if prep:
            r.sh(prep)
        before = r.snapshot()
        rc, o = r.opkg(f"{opts} install {f}")
        rep.check(f"refused before unpacking: {case}", rc != 0 and expect in o
                  and pkgroot.diff(before, r.snapshot()) == {} and not os.path.exists(r.path(KO)), o)
    finally:
        r.close()


def live(rep, rootfs, ipk, out):
    added = {KO, "usr/share/wl-sta", HASH} | pkgroot.licence_paths(NAME)
    r = pkgroot.Root(rootfs)
    try:
        base = r.snapshot()
        rc, o = r.opkg("install " + r.put(ipk))
        rep.check("install on the matching kernel and wl.ko: accepted, not loaded, the loading service named",
                  rc == 0 and "wl.ko matched" in o and "NOT loaded" in o and "wl-sta-uplink service loads it" in o, o)
        d = pkgroot.diff(base, r.snapshot())
        rep.check("install: the package's files only", set(d) == added, str(sorted(set(d) ^ added)))
        # the sandbox's /proc/modules is the host's, so the scripts read a stand-in file
        loaded = "echo 'wl_sta 300000 0 - Live 0xbf000000' > /tmp/modules && "
        rc, o = r.sh(loaded + "sed 's#/proc/modules#/tmp/modules#' /usr/lib/opkg/info/kmod-wl-sta.prerm > /tmp/p && "
                     "sh /tmp/p remove; echo rc=$?; sh /tmp/p upgrade 1; echo up=$?")
        rep.check("prerm with wl_sta loaded: a removal is refused, an upgrade is not",
                  "rc=1" in o and "wl-sta-uplink stop" in o and "up=0" in o, o)
        rc, o = r.sh(loaded + "sed 's#/proc/modules#/tmp/modules#' /usr/lib/opkg/info/kmod-wl-sta.postinst > /tmp/p && "
                     "sh /tmp/p; echo rc=$?")
        rep.check("postinst with wl_sta loaded: says that the previous build stays until a reload",
                  "rc=0" in o and "stays the previous build until it is reloaded" in o and "NOT loaded" not in o
                  and "/etc/init.d/wl-sta-uplink restart" in o, o)
        rc, o = r.opkg("install " + r.put(pkgroot.build_ipk(PKG, out, VERSION + ".1")))
        rep.check("upgrade: accepted", rc == 0 and "Upgrading kmod-wl-sta" in o and "stays the previous build" not in o, o)
        rc, o = r.opkg("remove kmod-wl-sta")
        d = pkgroot.diff(base, r.snapshot())
        rep.check("remove: the root is the stock root again", rc == 0 and d == {}, o + str(d))
    finally:
        r.close()
    other = "sed -i 's/dd8ba54e40bfed7fbfc03841eba8fcc5/00000000000000000000000000000000/' /usr/lib/opkg/status"
    refused(rep, rootfs, ipk, "another wl.ko (preinst)", "echo x >> /" + WL_KO, "wl.ko sha256")
    refused(rep, rootfs, ipk, "another kernel package (opkg, Depends)", other, "Cannot satisfy")
    refused(rep, rootfs, ipk, "another kernel package with --force-depends (preinst)", other,
            "is not the 20.3.c MR21.1 kernel", "--force-depends")
    r = pkgroot.Root(rootfs)
    try:
        f = r.put(ipk)
        base = r.snapshot()
        off = os.path.join(r.work, "off")
        rc, o = r.offline_opkg(rootfs, "--force-postinstall install " + f)
        d = pkgroot.diff(base, r.snapshot(off))
        rep.check("offline root: the same files", rc == 0 and set(d) == added, o + str(sorted(set(d) ^ added)))
        rc, o = r.offline_opkg(rootfs, "--force-postinstall remove kmod-wl-sta")
        rep.check("offline root: removal leaves it as it was", rc == 0 and pkgroot.diff(base, r.snapshot(off)) == {}, o)
        with open(os.path.join(off, WL_KO), "ab") as h:
            h.write(b"x")
        rc, o = r.offline_opkg(rootfs, "--force-postinstall install " + f)
        rep.check("offline root: the gate reads that root's wl.ko", rc != 0 and "wl.ko sha256" in o
                  and not os.path.exists(os.path.join(off, KO)), o)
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
    out = tempfile.mkdtemp(prefix="kmod-wl-sta-ipk-")
    try:
        ipk = staged(rep, out)
        for i, rootfs in enumerate(a.rootfs if ipk else []):
            print(f"-- {rootfs}")
            sub = os.path.join(out, str(i))
            os.makedirs(sub)
            kernel = pkgroot.kernel_version(open(os.path.join(rootfs, "usr/lib/opkg/status")).read())
            if kernel == PIN:
                live(rep, rootfs, ipk, sub)
            else:
                refused(rep, rootfs, ipk, "this root's kernel (opkg, Depends)", None, "Cannot satisfy")
                refused(rep, rootfs, ipk, "this root's kernel with --force-depends (preinst)", None,
                        "is not the 20.3.c MR21.1 kernel", "--force-depends")
    finally:
        shutil.rmtree(out, ignore_errors=True)
    return rep.done()


if __name__ == "__main__":
    sys.exit(main())
