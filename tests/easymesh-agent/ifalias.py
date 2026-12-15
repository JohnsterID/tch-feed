#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Offline test of map-agent's BSS names on Homeware (easymesh-agent multiap-tch-apply.lua writes $RUN/ifalias,
the init passes it to wifimngr-tch -A) in a stock 20.3.c MR21.1
root: the stock BusyBox ash, uci and Lua under qemu-arm (tests/pkgroot.py).

map-agent names a BSS it adds for a new backhaul credential "wl1.1" (seen on a DJA0231). The apply maps it
by role to the radio's one switched-on Homeware backhaul BSS; wifimngr-tch then serves that BSS as wifi.ap.wl1.1 as
well. Checked here: the alias line names the BSS the apply picked, in the stock layout too (wl1_1 the guest, wl1_2 the
backhaul: wl1.1 -> wl1_2, never wl1_1 by index); none or two backhaul BSSes, a fronthaul "wl1.1", Homeware names, the
wpa3-sidecar's BSS and dry runs write no line; a torn-down "wl1.1" keeps its alias; a repeat rewrites nothing; the line
gone removes the file; mode 0644. Negative control: the apply with the alias never collected (a mutant; no file at
all).
Usage: ifalias.py --rootfs ROOTFS [--pkg packages/easymesh-agent]   (run.py calls run())
"""
import argparse, os, re, subprocess, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import pkgroot
import bsta_disallow as bd

REPO = pkgroot.REPO
# the negative control: the apply with the line that collects an alias replaced
MUTANT = ('if viewname then alias[#alias + 1] = viewname .. " " .. ifname end', "")


def run(rootfs, pkg, rep):
    p = pkgroot.Root(rootfs)
    try:
        _run(p, pkg, rep)
    finally:
        if os.environ.get("IFALIAS_KEEP"):
            print("kept root: " + p.base)
        else:
            p.close()


def _run(p, pkg, rep):
    subprocess.run(["cp", "-a", os.path.join(pkg, "root") + "/.", p.root], check=True)
    os.makedirs(os.path.join(p.work, "fake"))
    open(os.path.join(p.work, "fake/datamodel.lua"), "w").write(bd.FAKE_DM)
    os.makedirs(os.path.join(p.work, "cfg"))
    w = lambda n, t: open(os.path.join(p.work, n), "w").write(t)
    rdw = lambda n: open(os.path.join(p.work, n)).read() if os.path.exists(os.path.join(p.work, n)) else None
    cur_apply = open(os.path.join(pkg, "root/lib/wifi/multiap-tch-apply.lua")).read()
    rep.check("ifalias: the negative control's mutation applies", cur_apply.count(MUTANT[0]) == 1)
    w("old-apply.lua", cur_apply.replace(MUTANT[0], MUTANT[1]))
    # the stock layout's backhaul BSS (multiap backhaul_list 'wl1_2'): wifi-iface wl1_2 and its wifi-ap ap4
    wpath = os.path.join(p.root, "etc/config/wireless")
    open(wpath, "a").write("\nconfig wifi-iface 'wl1_2'\n\toption device 'radio_5G'\n\toption network 'lan'\n"
                           "\nconfig wifi-ap 'ap4'\n\toption iface 'wl1_2'\n\toption pmf 'enabled'\n")
    sup4 = "rpc.wireless.ap.@ap4.security.supported_modes=none wpa2-psk wpa-wpa2-psk\n"

    def apply(dm_in, v, script="/lib/wifi/multiap-tch-apply.lua", extra="", env=""):
        w("dm.in", dm_in)
        w("cfg/mapagent", v)
        w("uptime", "100.42 7.00\n")
        p.sh("rm -f /tmp/w/dm.out")
        rc, o = p.sh("%s MULTIAP_UPTIME=/tmp/w/uptime LUA_PATH='/tmp/w/fake/?.lua;;' lua %s /tmp/w/cfg %s; echo RC=$?"
                     % (env, script, extra))
        return o, rdw("dm.out") or "", rdw("ifalias")

    cases = []
    def both(name, dm_in, v, check, **kw):
        p.sh("rm -f /tmp/w/ifalias")
        o_old, dm_old, f_old = apply(dm_in, v, script="/tmp/w/old-apply.lua", **kw)
        p.sh("rm -f /tmp/w/ifalias")
        o, dm, f = apply(dm_in, v, **kw)
        cases.append((name, check(o_old, dm_old, f_old), check(o, dm, f)))
        rep.check("ifalias: " + name, check(o, dm, f), "%s\n%s\nfile=%r" % (o, dm, f))
        return o, dm, f

    iop = lambda **kw: bd.view(**kw).replace("option ifname 'wl1_1'", "option ifname 'wl1.1'")
    cur = bd.CUR
    # the stock layout: wl1_1 is the guest BSS (no backhaul), wl1_2 the switched-on backhaul BSS
    stock = (cur.replace("@wl1_1.backhaul=1", "@wl1_1.backhaul=0") + sup4 +
             "uci.wireless.wifi-iface.@wl1_2.backhaul=1\nuci.wireless.wifi-iface.@wl1_2.state=1\n")
    both("the agent's 'wl1.1' backhaul -> 'wl1.1 wl1_1' (the radio's one Homeware backhaul BSS), logged",
         cur, iop(),
         lambda o, dm, f: f == "wl1.1 wl1_1\n" and "ifalias: wl1.1 wl1_1 (wifimngr-tch serves" in o and "RC=0" in o)
    both("stock layout (wl1_1 the guest, wl1_2 the backhaul) -> 'wl1.1 wl1_2', applied to wl1_2, wl1_1 untouched",
         stock, iop(),
         lambda o, dm, f: f == "wl1.1 wl1_2\n" and "@wl1_2.ssid=bh" in dm and "@wl1_1" not in dm and "@ap3" not in dm)
    both("no Homeware backhaul BSS on wl1 -> no file (skipped as before)",
         cur.replace("@wl1_1.backhaul=1", "@wl1_1.backhaul=0"), iop(),
         lambda o, dm, f: f is None and "wl1.1: skip (no Homeware wifi-ap)" in o)
    both("two switched-on Homeware backhaul BSSes -> no file",
         stock.replace("@wl1_1.backhaul=0", "@wl1_1.backhaul=1"), iop(),
         lambda o, dm, f: f is None and "skip (2 Homeware backhaul BSSes" in o)
    both("a fronthaul 'wl1.1' -> no file (never translated)", cur, iop(type1="fronthaul"),
         lambda o, dm, f: f is None and "wl1.1: skip (no Homeware wifi-ap)" in o)
    both("a torn-down 'wl1.1' (enabled 0) -> the alias stays (the agent still calls its BSS)", cur, iop(en1="0"),
         lambda o, dm, f: f == "wl1.1 wl1_1\n" and "torn down by the agent" in o)
    both("Homeware names only (the view's wl1_1) -> no file", cur, bd.view(),
         lambda o, dm, f: f is None and "ifalias" not in o)
    both("dry run -> no file (the line is printed)", cur, iop(),
         lambda o, dm, f: f is None and "ifalias: wl1.1 wl1_1" in o, extra="dry")
    # the wpa3-sidecar's own BSS is refused before any alias
    scdir = os.path.join(p.work, "sc")
    os.makedirs(scdir, exist_ok=True)
    open(os.path.join(scdir, "wpa3-sidecar"), "w").write(
        "config wpa3-sidecar 'main'\n\toption enabled '1'\n\toption iface 'wl1_2'\n")
    both("the agent's 'wl1.1' on the enabled wpa3-sidecar's BSS wl1_2 -> refused, no file", stock, iop(),
         lambda o, dm, f: f is None and "REFUSED: wl1_2 is the wpa3-sidecar's BSS" in o,
         env="MULTIAP_SIDECAR_CONFDIR=/tmp/w/sc")
    both("a refused encryption on the agent's 'wl1.1' (TKIP-only) -> no file (the BSS keeps the user's config)", cur,
         iop().replace("option encryption 'psk2'\n\toption enabled '1'\n", "option encryption 'psk+tkip'\n\toption enabled '1'\n"),
         lambda o, dm, f: f is None and "REFUSED: encryption" in o)
    both("a refused key (7 characters) on the agent's 'wl1.1' -> no file", cur,
         iop().replace("option key 'backhaulkey1'\n\toption encryption 'psk2'\n\toption enabled '1'\n",
                       "option key 'short12'\n\toption encryption 'psk2'\n\toption enabled '1'\n"),
         lambda o, dm, f: f is None and "REFUSED: empty or long SSID" in o)
    n_old = sum(1 for c in cases if c[1])
    n_new = sum(1 for c in cases if c[2])
    rep.check("ifalias: before/after (the mutant apply as the negative control): %d/%d -> %d/%d"
              % (n_old, len(cases), n_new, len(cases)), n_new == len(cases) and n_old < len(cases),
              str([(c[0][:40], c[1], c[2]) for c in cases]))
    # a repeat rewrites nothing (same inode, no line); the alias gone -> file removed, logged once
    p.sh("rm -f /tmp/w/ifalias")
    apply(cur, iop())
    rc, ino1 = p.sh("ls -li /tmp/w/ifalias")
    o, dm, f = apply(cur, iop())
    rc, ino2 = p.sh("ls -li /tmp/w/ifalias")
    rep.check("ifalias: a repeat keeps the file (same inode) and logs nothing", f == "wl1.1 wl1_1\n" and ino1 == ino2
              and "ifalias" not in o, o + ino1 + ino2)
    rep.check("ifalias: the file is mode 0644", ino2.split()[1].startswith("-rw-r--r--"), ino2)
    o, dm, f = apply(cur, bd.view())
    rep.check("ifalias: the agent's 'wl1.1' gone -> file removed, 'ifalias: none' logged", f is None and "ifalias: none" in o, o)
    # evidence for the option not taken: map-agent naming its new backhaul BSS by index in Homeware's
    # style (netdev 'wl%_' gives "wl1_1", the first name its own view leaves free) would make the apply write the
    # backhaul credential to the stock layout's guest BSS wl1_1 (ap3), not to the backhaul wl1_2
    o, dm, f = apply(stock, bd.view())
    rep.check("ifalias: evidence: a Homeware-style name by index ('wl1_1' backhaul) in the stock layout -> the apply "
              "turns the guest BSS wl1_1 into the backhaul, wl1_2 untouched (why the alias goes by role)",
              "SET uci.wireless.wifi-iface.@wl1_1.backhaul=1" in dm and "@wl1_2" not in dm and f is None, o + dm)
    init = open(os.path.join(pkg, "root/etc/init.d/easymesh-agent")).read()
    rep.check("ifalias: the init starts wifimngr-tch with -A $RUN/ifalias (RUN is removed at every start and stop)",
              "wifimngr-tch -S $SOCK -K $RUN/radio-caps -A $RUN/ifalias" in init)
    ctl = open(os.path.join(pkg, "control")).read()
    dep = re.search(r"^Depends: wifimngr-tch \(>= (\S+)\)$", ctl, re.M)
    rep.check("ifalias: easymesh-agent depends on a wifimngr-tch that takes -A (>= 2026.11.20-1)",
              dep is not None and dep.group(1) >= "2026.11.20-1", dep.group(0) if dep else ctl)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rootfs", required=True)
    ap.add_argument("--pkg", default=os.path.join(REPO, "packages/easymesh-agent"))
    a = ap.parse_args()
    rep = pkgroot.Report("easymesh-agent ifalias")
    run(a.rootfs, a.pkg, rep)
    return rep.done()


if __name__ == "__main__":
    sys.exit(main())
