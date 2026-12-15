#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Offline test of wifimngr-tch's install gate (its preinst) with the stock opkg and BusyBox ash of each stock 20.3.c
root under qemu-arm (tests/pkgroot.py).

Accepted: the DJA0231 (VCNT-A) MR21.1 and MR22.1 roots and the DJA0230 (VBNT-V) MR21.1 root (with its wl.ko notice), an
image build (IPKG_INSTROOT) of an MR21.1 and an MR22.1 root, each dongle-sae-fw .116 image given on the 4366c0 path, and
WIFIMNGR_TCH_GATE=off. Refused, with nothing changed: a missing or foreign board mnemonic, a changed hostapd, an
unknown 4366c0 or 4363c0 image, and easymesh-agent with wifimngr-tch in the same opkg call when the gate refuses. The board comes from
env.rip, which the test seeds as a first boot does (an image root has none).
Inputs (read-only; the harness copies them): --rootfs, a stock MR21.1 root of either board (it also gets the refusal
cases and the image build); --vbntv, the DJA0230 (VBNT-V) MR21.1 root; --mr22, the DJA0231 (VCNT-A) MR22.1 root; --sae116 (repeatable), a
dongle-sae-fw .116 4366c0 image: be482454... or 7be39000..., or their ppr160 copies f60d5104... or 33ff4812...
A root not given is skipped. The
wifimngr-tch binary must be in the package root (scripts/build-easymesh.py); without it the test is skipped.
Usage: gate.py --rootfs ROOT [--vbntv ROOT] [--mr22 ROOT] [--sae116 FILE]...
"""
import argparse, os, re, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import pkgroot

REPO = pkgroot.REPO
PKGS = os.path.join(REPO, "packages")
NOTICE = "DJA0230 (VBNT-V)"
# the RIP board mnemonic of each product number in the stock images (DJA0230TLS: VBNT-V, DJA0231: VCNT-A)
BOARDS = (("DJA0230", "VBNT-V"), ("DJA0231", "VCNT-A"))
# dongle-sae-fw's 4366c0 .116 images, plain and as the ppr160 copy its ppr160 option binds (sha256 prefixes)
SAE116 = {"be482454": "ABXA.4", "7be39000": "ABYO.6", "f60d5104": "ABXA.4 ppr160", "33ff4812": "ABYO.6 ppr160"}


class Root(pkgroot.Root):
    """A pkgroot.Root with the RIP board seeded (self.board), as a router's first boot leaves it."""

    def __init__(self, rootfs):
        super().__init__(rootfs)
        self.board = self.seed_rip()

    def seed_rip(self, board=None):
        """Write env.rip.board_mnemonic as the stock uci-defaults tch_0000-ripcontent does (RIP 0040 into the
        'ripcontent' section). The board follows env.var.prod_number unless BOARD is given ('' removes the section).
        Returns the board written, or None."""
        path = self.path("etc/config/env")
        if not os.path.isfile(path):
            return None
        txt = open(path).read().split("\nconfig ripcontent 'rip'")[0].rstrip("\n") + "\n"
        if board is None:
            m = re.search(r"option prod_number '([^']*)'", txt)
            board = next((b for pre, b in BOARDS if m and m.group(1).startswith(pre)), "")
        if board:
            txt += "\nconfig ripcontent 'rip'\n\toption board_mnemonic '%s'\n" % board
        open(path, "w").write(txt)
        return board or None


def install(p, ipks, env=""):
    before = p.snapshot()
    rc, o = p.sh("%s /bin/opkg install %s" % (env, " ".join("/tmp/w/" + os.path.basename(i) for i in ipks)))
    return rc, o, pkgroot.diff(before, p.snapshot())


def refused(rc, o, d, why):
    return rc != 0 and why in o and "not installing" in o and d == {}


def lists(p):
    """{package: (file-list line count, installed version)} of wifimngr-tch and easymesh-agent, from opkg's database."""
    rc, o = p.sh("for n in wifimngr-tch easymesh-agent; do echo \"$n $(cat /usr/lib/opkg/info/$n.list 2>/dev/null | "
                 "wc -l) $(awk -v n=$n '/^Package:/{q=$2} /^Version:/{v=$2} /^Status:/{if (q==n && $NF==\"installed\") "
                 "print v}' /usr/lib/opkg/status)\"; done")
    return {l.split()[0]: tuple(l.split()[1:]) for l in o.splitlines() if l.strip()}


def upgrades(p, rep, out):
    """Upgrades over firmware the gate refuses. A preinst that fails an upgrade makes the stock opkg empty the
    installed package's file list (and easymesh-agent's, in the same call) and keep the files (2026.11.24-1 did
    that on a DJA0231): the gate warns and exits 0 on an upgrade, and the start-time check refuses instead."""
    newer = {n: re.search(r"(?m)^Version: (.*)$", open(os.path.join(PKGS, n, "control")).read()).group(1) + s
             for n, s in (("wifimngr-tch", ".1"), ("easymesh-agent", ".2"))}
    w1 = pkgroot.build_ipk(os.path.join(PKGS, "wifimngr-tch"), out)
    w2 = pkgroot.build_ipk(os.path.join(PKGS, "wifimngr-tch"), out, newer["wifimngr-tch"])
    e1 = pkgroot.build_ipk(os.path.join(PKGS, "easymesh-agent"), out)
    e2 = pkgroot.build_ipk(os.path.join(PKGS, "easymesh-agent"), out, newer["easymesh-agent"])
    for f in (w1, w2, e1, e2):
        p.put(f)
    b = lambda f: "/tmp/w/" + os.path.basename(f)
    bad = "cp -p /etc/wlan_dhd/4366c0/rtecdc.bin /tmp/w/f66; echo x >> /etc/wlan_dhd/4366c0/rtecdc.bin"
    good = "cp -p /tmp/w/f66 /etc/wlan_dhd/4366c0/rtecdc.bin"
    for label, old, new in (("wifimngr-tch alone", [w1], [w2]), ("wifimngr-tch + easymesh-agent", [w1, e1], [w2, e2])):
        rc, o = p.sh("/bin/opkg install %s" % " ".join(b(f) for f in old))
        before = lists(p)
        rep.check("upgrade (%s): the old version installed" % label, rc == 0 and int(before["wifimngr-tch"][0]) > 0, o)
        p.sh(bad)
        rc, o = p.sh("/bin/opkg install %s; echo rc=$?" % " ".join(b(f) for f in new))
        after = lists(p)
        ok = "rc=0" in o and "Upgrading anyway" in o and "4366c0/rtecdc.bin is" in o
        for n in list(newer.items())[:len(new)]:
            ok = ok and n[0] in after and int(after[n[0]][0]) >= int(before[n[0]][0]) > 0 and after[n[0]][1:] == (n[1],)
        rep.check("upgrade (%s) over unknown 4366c0 firmware: installed with a warning, file lists intact" % label,
                  ok, o + str(before) + str(after))
        rc, o = p.sh("sh /usr/lib/wifimngr-tch/gate.sh check; echo rc=$?")
        rep.check("upgrade (%s): gate.sh check then refuses" % label,
                  "rc=1" in o and "wifimngr-tch gate: /etc/wlan_dhd/4366c0/rtecdc.bin is" in o, o)
        p.sh(good)
        rc, o = p.sh("/bin/opkg remove easymesh-agent wifimngr-tch; ls -d /usr/sbin/wifimngr-tch /lib/wifi/multiap "
                     "/usr/lib/wifimngr-tch 2>&1")
        rep.check("upgrade (%s): removal leaves no package file or the gate's directory behind" % label,
                  o.count("No such file") == 3, o)


# the stock rc.common functions with procd stubbed, as tests/easymesh-agent/run.py runs easymesh-agent's init
INIT_HARNESS = r"""
. /lib/functions.sh
procd_open_instance() { echo "INST"; }
procd_set_param() { echo "PARAM $*"; }
procd_close_instance() { :; }
logger() { shift 2; echo "LOG $*"; }
. /etc/init.d/wifimngr-tch
start_service; echo "RC $?"
"""


def init_start(p, rep):
    """wifimngr-tch's own init: started on this root; refused with the gate's reason on unknown 4366c0 firmware."""
    open(os.path.join(p.work, "ih.sh"), "w").write(INIT_HARNESS)
    rc, o = p.sh("sh /tmp/w/ih.sh")
    rep.check("wifimngr-tch init: starts on this root, nothing logged",
              "INST" in o and "RC 0" in o and "LOG" not in o, o)
    rc, o = p.sh("cp -p /etc/wlan_dhd/4366c0/rtecdc.bin /tmp/w/f66; echo x >> /etc/wlan_dhd/4366c0/rtecdc.bin; "
                 "sh /tmp/w/ih.sh; cp -p /tmp/w/f66 /etc/wlan_dhd/4366c0/rtecdc.bin")
    rep.check("wifimngr-tch init: unknown 4366c0 firmware -> not started, the gate's reason logged",
              "INST" not in o and "RC 1" in o and "4366c0/rtecdc.bin is" in o and "not starting" in o, o)


def run(roots, rep, out):
    wipk = pkgroot.build_ipk(os.path.join(PKGS, "wifimngr-tch"), out)
    eipk = pkgroot.build_ipk(os.path.join(PKGS, "easymesh-agent"), out)
    members, _, cm = pkgroot.ipk_members(wipk)
    rep.check("ipk carries the preinst", "./preinst" in cm, str(cm))

    for name in ("vcnta", "vbntv"):
        if not roots.get(name):
            print("note: %s root not available; skipped" % name)
            continue
        p = Root(roots[name])
        try:
            p.put(wipk)
            # --rootfs may be either MR21.1 root: expect what the root's board is
            rep.check("%s: seeded board (%s)" % (name, p.board), p.board in ("VCNT-A", "VBNT-V"), str(p.board))
            v = p.board == "VBNT-V"
            rc, o, d = install(p, [wipk])
            ok = rc == 0 and "usr/sbin/wifimngr-tch" in d and (NOTICE in o) == v
            rep.check("%s MR21.1 (%s): installed%s" % (name, p.board, " with the wl.ko notice" if v else ", no notice"), ok, o)
            # the start-time copy of the gate: the preinst's bytes, 0755; "check" passes on this root, quietly
            p.put(os.path.join(PKGS, "wifimngr-tch/preinst"), "pre0")
            rc, o = p.sh("cmp /usr/lib/wifimngr-tch/gate.sh /tmp/w/pre0 && ls -l /usr/lib/wifimngr-tch/gate.sh; "
                         "sh /usr/lib/wifimngr-tch/gate.sh check; echo rc=$?")
            rep.check("%s: gate.sh = the preinst, 0755; check passes with no output" % name,
                      "-rwxr-xr-x" in o and o.strip().endswith("rc=0") and len(o.strip().splitlines()) == 2, o)
            name == "vcnta" and init_start(p, rep)
            rc, o = p.sh("/bin/opkg remove wifimngr-tch")
            rep.check("%s: removed" % name, rc == 0, o)
            if name != "vcnta":
                continue
            # the preinst's other refusals on this root, each from a clean state
            p.put(os.path.join(PKGS, "wifimngr-tch/preinst"), "preinst")
            cases = (
                ("no board mnemonic (no env.rip, no /proc/rip)", lambda: p.seed_rip(""), "", "board unknown"),
                ("a foreign board (VANT-F)", lambda: p.seed_rip("VANT-F"), "", "board VANT-F"),
                ("a changed hostapd", None, "cp /usr/sbin/hostapd /tmp/w/h; echo x >> /usr/sbin/hostapd",
                 "/usr/sbin/hostapd is "),
                ("an unknown 4366c0 image", None,
                 "cp /etc/wlan_dhd/4366c0/rtecdc.bin /tmp/w/f66; echo x >> /etc/wlan_dhd/4366c0/rtecdc.bin",
                 "4366c0/rtecdc.bin is "),
                ("a missing 4363c0 image", None,
                 "mv /etc/wlan_dhd/4363c0/rtecdc.bin /tmp/w/f63", "4363c0/rtecdc.bin is missing"),
            )
            undo = {"a changed hostapd": "cp /tmp/w/h /usr/sbin/hostapd",
                    "an unknown 4366c0 image": "cp /tmp/w/f66 /etc/wlan_dhd/4366c0/rtecdc.bin",
                    "a missing 4363c0 image": "mv /tmp/w/f63 /etc/wlan_dhd/4363c0/rtecdc.bin"}
            for label, prep_py, prep_sh, why in cases:
                prep_py and prep_py()
                prep_sh and p.sh(prep_sh)
                rc, o = p.sh("sh /tmp/w/preinst install; echo rc=$?")
                rep.check("preinst refuses %s" % label, "rc=1" in o and why in o and "not installing" in o, o)
                if label == "no board mnemonic (no env.rip, no /proc/rip)":
                    rc, o, d = install(p, [wipk])
                    rep.check("opkg: no board -> refused, nothing changed", refused(rc, o, d, "board unknown"), o)
                    rc, o, d = install(p, [wipk], "WIFIMNGR_TCH_GATE=off")
                    rep.check("opkg: WIFIMNGR_TCH_GATE=off -> installed, says so",
                              rc == 0 and "install gate skipped" in o and "usr/sbin/wifimngr-tch" in d, o)
                    p.sh("/bin/opkg remove wifimngr-tch")
                if label == "a changed hostapd":
                    p.put(eipk)
                    rc, o, d = install(p, [wipk, eipk])
                    rep.check("opkg: wifimngr-tch refused -> easymesh-agent in the same call not installed either",
                              rc != 0 and "/usr/sbin/hostapd is " in o and not [k for k in d if "easymesh" in k
                                                                                 or "wifimngr" in k], o + str(sorted(d)))
                p.seed_rip()
                label in undo and p.sh(undo[label])
            rc, o = p.sh("sh /tmp/w/preinst install; echo rc=$?")
            rep.check("preinst passes again after every undo", "rc=0" in o and "not installing" not in o, o)
            # dongle-sae-fw's .116 image over the live 4366c0 path (given by --sae116; vendor bytes, never committed)
            for img in roots.get("sae116", []):
                p.put(img, "s116.bin")
                rc, o = p.sh("cp /etc/wlan_dhd/4366c0/rtecdc.bin /tmp/w/f66; cp /tmp/w/s116.bin "
                             "/etc/wlan_dhd/4366c0/rtecdc.bin; sh /tmp/w/preinst install; echo rc=$?; "
                             "cp /tmp/w/f66 /etc/wlan_dhd/4366c0/rtecdc.bin")
                rep.check("preinst accepts the dongle-sae-fw .116 image %s (%s) on the 4366c0 path"
                          % (pkgroot.sha(img)[:8], SAE116[pkgroot.sha(img)[:8]]), "rc=0" in o
                          and "not installing" not in o, o)
            if not roots.get("sae116"):
                print("note: no .116 image (--sae116); the dongle-sae-fw case skipped")
            upgrades(p, rep, out)
        finally:
            p.close()

    # image builds: board skipped, files checked under IPKG_INSTROOT
    for name in ("vcnta", "mr22"):
        if not roots.get(name):
            continue
        p = Root(roots[name])
        try:
            p.put(wipk)
            # --force-postinstall: opkg -o runs no maintainer script (the preinst included) without it
            rc, o = p.offline_opkg(roots[name], "--force-postinstall install /tmp/w/" + os.path.basename(wipk))
            off = os.path.join(p.work, "off")
            has = os.path.isfile(os.path.join(off, "usr/sbin/wifimngr-tch"))
            rep.check(f"image build (IPKG_INSTROOT) of the {'MR21.1' if name == 'vcnta' else 'MR22.1'} root: installed",
                      rc == 0 and has, o)
        finally:
            p.close()

    if roots.get("mr22"):
        p = Root(roots["mr22"])
        try:
            p.put(wipk)
            rep.check("mr22: seeded board", p.board == "VCNT-A", str(p.board))
            rc, o, d = install(p, [wipk])
            rep.check("MR22.1 root: accepted (hostapd cafe082a), and by the start-time check",
                      rc == 0 and d and p.sh("/usr/lib/wifimngr-tch/gate.sh check; echo rc=$?")[1].strip() == "rc=0", o)
        finally:
            p.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rootfs", required=True, help="a stock MR21.1 root (DJA0231 VCNT-A or DJA0230 VBNT-V)")
    ap.add_argument("--vbntv", help="the DJA0230 (VBNT-V) MR21.1 root")
    ap.add_argument("--mr22", help="the DJA0231 (VCNT-A) MR22.1 root")
    ap.add_argument("--sae116", action="append", default=[],
                    help="a dongle-sae-fw .116 4366c0 image (%s); repeatable" % "/".join(SAE116))
    a = ap.parse_args()
    # needs no root or binary: the start-time copy of the gate is the preinst, byte for byte
    same = open(os.path.join(PKGS, "wifimngr-tch/preinst"), "rb").read() == \
        open(os.path.join(PKGS, "wifimngr-tch/root/usr/lib/wifimngr-tch/gate.sh"), "rb").read()
    if not same:
        print("FAIL root/usr/lib/wifimngr-tch/gate.sh differs from preinst (they must be the same bytes)")
        return 1
    if not os.path.isfile(os.path.join(PKGS, "wifimngr-tch/root/usr/sbin/wifimngr-tch")):
        print("note: wifimngr-tch not in the package root (scripts/build-easymesh.py); gate test skipped")
        return 0
    roots = {k: v for k, v in (("vcnta", a.rootfs), ("vbntv", a.vbntv), ("mr22", a.mr22))
             if v and os.path.isfile(os.path.join(v, "bin/opkg"))}
    imgs = [f for f in a.sae116 if os.path.isfile(f) and pkgroot.sha(f)[:8] in SAE116]
    for f in a.sae116:
        f in imgs or print("note: %s is not a dongle-sae-fw .116 image; skipped" % f)
    if imgs:
        roots["sae116"] = imgs
    rep = pkgroot.Report("wifimngr-tch gate")
    import tempfile
    with tempfile.TemporaryDirectory(prefix="wtgate-") as out:
        run(roots, rep, out)
    return rep.done()


if __name__ == "__main__":
    sys.exit(main())
