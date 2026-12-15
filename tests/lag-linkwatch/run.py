#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Offline test of lag-linkwatch, the optional early link-loss reporter for lag's bond members.

- source and build: linkwatch.c is scripts/build-linkwatch.py's pinned source; its two host harnesses pass
  (src/test/harness.c: the decision logic and lw_main on a simulated router with the PHY's latched link bit, the
  driver, and swmdk as a once-a-second scanner with its own cache; src/test/harness_io.c: the real ioctl layer
  against a mock that checks every request byte, sysfs and kmsg files, real SIGHUP/SIGPIPE, and the non-dumpable
  process), and every mutant in MUTANTS makes one of them fail;
- the staged binary (when staged) is the build pin, a static ARM executable, and runs under the stock root's
  qemu-arm with the usage exit;
- package: control (arm_cortex-a9, Depends lag, licences), ipk reproducible with exactly its files and modes, no boot
  link of its own; refused next to a lag without the hooks (Depends lag >= 2026.11.20-3); install with lag into a
  stock root: accepted, nothing started without bond0; postinst asks for a start only with bond0 up and does nothing
  in an offline root, prerm likewise; lag cannot be removed while the add-on is installed; removal of the add-on
  leaves lag alone, removal of all four: the root is stock again;
- init script (sourced under the stock BusyBox ash with procd stubbed): one instance for bond0's SF2 slaves as
  ethN:1:N with respawn, a 6 s term timeout and stderr to the log, nothing without bond0 or without SF2 slaves;
  'alive' (through the stock rc.common) finds the helper by its executable only; stop_wait waits for the process and
  gives up after 8 s; restart waits for the stop;
- wording: none of the feed's banned tool names (WORD) in the package, the build script or this test.
With --structure-only, the binary and licence notices are not required.
Usage: run.py --rootfs ROOTFS [--structure-only]
"""
import argparse, importlib.util, os, re, shutil, subprocess, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import pkgroot

REPO = pkgroot.REPO
PKG = os.path.join(REPO, "packages", "lag-linkwatch")
DEPS = ("kmod-bonding-bcm", "kmod-enet-bond-glue", "lag")
VERSION = "2026.11.20-1"
BIN = "usr/sbin/lag-linkwatch"
_spec = importlib.util.spec_from_file_location("build_linkwatch", os.path.join(REPO, "scripts", "build-linkwatch.py"))
build_linkwatch = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(build_linkwatch)
CC = shutil.which("gcc") or shutil.which("cc")
WORD = re.compile(r"\b" + "i" + "da" + r"\b", re.I)   # assembled, so this file does not carry it

MUTANTS = {
    # decision logic (harness.c)
    "single read": ("\t\tb = lw_bmsr(m);\n\t\tif (b < 0 || (b & BMSR_LINK))\n\t\t\treturn;\t/* one clear read",
                    "\t\tb = a;\n\t\tif (b < 0 || (b & BMSR_LINK))\n\t\t\treturn;\t/* one clear read", "harness.c"),
    "no carrier gate": ("if (!m->reported && c == 1) {", "if (!m->reported) {", "harness.c"),
    "undo reports down": ("rc = lw_report(m->unit, m->port, 1, sp, du);", "rc = lw_report(m->unit, m->port, 0, sp, du);", "harness.c"),
    "undo timer not reset by a new loss": ("\t\t\tm->up_since = 0;\t/* down again", "\t\t\t;\t/* down again", "harness.c"),
    "dry sends": ("rc = dry ? 0 : lw_report(", "rc = 0 ? 0 : lw_report(", "harness.c"),
    "carrier back keeps the member pending": ("\t\tm->reported = 0;\n\t\tm->up_since = 0;\n\t\tlw_log(dry ?",
                                              "\t\t;\n\t\tm->up_since = 0;\n\t\tlw_log(dry ?", "harness.c"),
    "undo in dry mode": ("} else if (!dry && lw_now_ms() - m->up_since >= undo_ms) {",
                         "} else if (lw_now_ms() - m->up_since >= undo_ms) {", "harness.c"),
    "no read-error guard": ("\ta = lw_bmsr(m);\n\tif (a < 0)\n\t\treturn;\n", "\ta = lw_bmsr(m);\n", "harness.c"),
    "port 24 accepted": ("strlen(c2 + 1), 23, &m->port)", "strlen(c2 + 1), 99, &m->port)", "harness.c"),
    "no undo at exit": ("\tif (dry || !m->reported)\n\t\treturn 0;", "\tif (1 || dry || !m->reported)\n\t\treturn 0;", "harness.c"),
    "no adoption at start": ("\tif (a < 0 || !(a & BMSR_LINK) || lw_carrier(m->ifname) != 0)\n\t\treturn;",
                             "\tif (1 || a < 0 || !(a & BMSR_LINK) || lw_carrier(m->ifname) != 0)\n\t\treturn;", "harness.c"),
    "undo with a fixed speed": ("\tif (lw_phy_speed(m, &sp, &du)) {", "\tsp = 1000; du = 1;\n\tif (0) {", "harness.c"),
    "no ifname check": ("strncmp(name, m->ifname, sizeof(name))", "0", "harness.c"),
    "no log rate limit": ("\tif (lw_tokens < 1) {", "\tif (0) {", "harness.c"),
    "a refused member stops all": ("\t\t\tcontinue;\t/* refused and logged", "\t\t\treturn 2;\t/* refused and logged", "harness.c"),
    "BMSR 0x0000 accepted": ("return (v <= 0 || v == 0xffff) ? -1 : v;", "return (v < 0) ? -1 : v;", "harness.c"),
    "adoption with one read": ("\tb = lw_bmsr(m);\n\tif (b < 0 || !(b & BMSR_LINK))\n\t\treturn;\n\tm->reported = 1;",
                               "\tb = lw_bmsr(m);\n\t(void)b;\n\tm->reported = 1;", "harness.c"),
    "forced 100 read as 10": ("(bmcr & 0x2000) ? 100 : 10", "(bmcr & 0x2000) ? 10 : 10", "harness.c"),
    "1000 half read as full": ("{ *speed = 1000; *duplex = 0; return 0; }", "{ *speed = 1000; *duplex = 1; return 0; }", "harness.c"),
    "10 full read as half": ("if (c & 0x0040) { *speed = 10; *duplex = 1;", "if (c & 0x0040) { *speed = 10; *duplex = 0;", "harness.c"),
    "gone keeps the undo timer": ("\t\tm->gone = 1;\n\t\tm->up_since = 0;", "\t\tm->gone = 1;", "harness.c"),
    "no fallback speed": ("\t\tsp = m->speed;\n\t\tdu = m->duplex;", "\t\tsp = 1000;\n\t\tdu = 1;", "harness.c"),
    "a failed up report clears pending": ("\tif (rc)\n\t\treturn -1;\t/* still pending", "\tif (0)\n\t\treturn -1;\t/* still pending", "harness.c"),
    "no grace at stop": ("if (!left || lw_now_ms() >= end)", "if (1 || !left || lw_now_ms() >= end)", "harness.c"),
    "admin-down not undone at stop": ("\tc = lw_carrier(m->ifname);\n\tif (c == 1) {\n\t\tm->reported = 0;\n\t\treturn 0;",
                                      "\tc = lw_carrier(m->ifname);\n\tif (c < 0)\n\t\treturn 0;\n\tif (c == 1) {\n\t\tm->reported = 0;\n\t\treturn 0;", "harness.c"),
    "admin-down member refused at start": ("\tif (lw_phy_id(m)) {\t/* an admin-down member",
                                           "\tif (lw_carrier(m->ifname) < 0 || lw_phy_id(m)) {\t/* an admin-down member", "harness.c"),
    # real I/O layer (harness_io.c)
    "link at the wrong offset": ("\tput32(r, 36, link);", "\tput32(r, 40, link);", "harness_io.c"),
    "register not masked": ("return get32(r, 12) & 0xffff;", "return get32(r, 12);", "harness_io.c"),
    "junk carrier read as 0": ("return b[0] == '1' ? 1 : b[0] == '0' ? 0 : -1;", "return b[0] == '1' ? 1 : 0;", "harness_io.c"),
    "no SIGHUP handler": ("\tsigaction(SIGHUP, &sa, NULL);\n", "", "harness_io.c"),
    "SIGPIPE not ignored": ("\tsignal(SIGPIPE, SIG_IGN);\n", "", "harness_io.c"),
    "dumpable": ("return prctl(PR_SET_DUMPABLE, 0, 0, 0, 0); }", "return 0; }", "harness_io.c"),
}


def harness(src_text, name):
    """Build test/NAME against linkwatch.c (or a mutant) with the host compiler and run it: (rc, output)."""
    with tempfile.TemporaryDirectory() as td:
        os.makedirs(os.path.join(td, "test"))
        open(os.path.join(td, "linkwatch.c"), "w").write(src_text)
        shutil.copy(os.path.join(PKG, "src", "test", name), os.path.join(td, "test", name))
        if name == "harness.c":
            flags = ["-DLW_TEST"]
        else:
            os.makedirs(os.path.join(td, "sys", "eth2"))
            open(os.path.join(td, "sys", "eth2", "carrier"), "w").write("1\n")
            flags = ["-DLW_IOTEST", '-DLW_SYSFS="%s/sys"' % td, '-DLW_KMSG="%s/kmsg"' % td]
        cp = subprocess.run([CC, "-std=gnu11", "-Wall", "-Wextra", "-Werror", *flags, "-o", os.path.join(td, "h"), name],
                            cwd=os.path.join(td, "test"), capture_output=True, text=True)
        if cp.returncode:
            return None, cp.stderr
        rp = subprocess.run([os.path.join(td, "h"), td], capture_output=True, text=True, timeout=120)
        return rp.returncode, rp.stdout


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rootfs", required=True)
    ap.add_argument("--structure-only", action="store_true")
    a = ap.parse_args()
    rep = pkgroot.Report("lag-linkwatch")
    src_path = os.path.join(PKG, "src", "linkwatch.c")
    src = open(src_path).read()
    rep.check("linkwatch.c is the build script's pinned source",
              pkgroot.sha(src_path) == build_linkwatch.LINKWATCH["source_sha256"])
    rep.check("sources GPL-3.0-or-later",
              all("SPDX-License-Identifier: GPL-3.0-or-later" in open(os.path.join(PKG, p)).read()
                  for p in ("src/linkwatch.c", "src/test/harness.c", "src/test/harness_io.c", "root/etc/init.d/lag-linkwatch")))
    ctl = open(os.path.join(PKG, "control")).read()
    rep.check("control: version, arm_cortex-a9, Depends lag (>= 2026.11.20-3), GPL-3.0-or-later AND MIT",
              "Version: %s\n" % VERSION in ctl and "Architecture: arm_cortex-a9\n" in ctl and "Depends: lag (>= 2026.11.20-3)\n" in ctl
              and "License: GPL-3.0-or-later AND MIT\n" in ctl)
    for f in ("postinst", "prerm", "postrm"):
        p = os.path.join(PKG, f)
        rep.check("%s: executable, SPDX GPL-3.0-or-later" % f,
                  os.access(p, os.X_OK) and "# SPDX-License-Identifier: GPL-3.0-or-later\n" in open(p).read())
    prerm = open(os.path.join(PKG, "prerm")).read()
    rep.check("prerm stops the helper and waits, on an upgrade too", "/etc/init.d/lag-linkwatch stop_wait\n" in prerm
              and '[ "$1" = upgrade ]' not in prerm)
    rep.check("postinst starts it only when bond0 is up", "[ -d /sys/class/net/bond0/bonding ]" in open(os.path.join(PKG, "postinst")).read())
    words = []
    for base in (PKG, os.path.join(REPO, "tests", "lag-linkwatch")):
        for d, _, fs in os.walk(base):
            for f in fs:
                p = os.path.join(d, f)
                if "/root/usr/" in p or p.endswith(".pyc"):
                    continue
                if WORD.search(open(p, errors="replace").read()):
                    words.append(os.path.relpath(p, REPO))
    if WORD.search(open(os.path.join(REPO, "scripts", "build-linkwatch.py")).read()):
        words.append("scripts/build-linkwatch.py")
    rep.check("no banned tool name in the package, its build script or its test", not words, str(words))

    if CC:
        for name, count in (("harness.c", "82 checks, 0 failed"), ("harness_io.c", None)):
            rc, out = harness(src, name)
            ok = rc == 0 and (count in out if count else bool(re.search(r"\b\d{3} checks, 0 failed", out)))
            rep.check("host harness %s passes" % name, ok, out[-800:])
        survived = []
        for label, (old, new, name) in MUTANTS.items():
            if src.count(old) != 1:
                survived.append(label + " (pattern)")
                continue
            rc, out = harness(src.replace(old, new), name)
            if rc == 0 or rc is None:
                survived.append(label + (" (no build)" if rc is None else ""))
        rep.check("all %d mutants fail a harness" % len(MUTANTS), not survived, str(survived))
    else:
        rep.check("host C compiler present for the harnesses", False)

    init = open(os.path.join(PKG, "root", "etc", "init.d", "lag-linkwatch")).read()
    rep.check("init: procd, no boot link of its own (no START), stop_wait", "USE_PROCD=1\n" in init and "\nSTART=" not in init
              and 'EXTRA_COMMANDS="stop_wait alive"' in init)
    staged = os.path.isfile(os.path.join(PKG, "root", BIN)) and all(
        os.path.isfile(os.path.join(PKG, "root/usr/share/licenses/lag-linkwatch", f)) for f in pkgroot.licence_names("lag-linkwatch"))
    if a.structure_only or not staged:
        rep.check("binary or licence notices not staged: structure checks only (scripts/build-linkwatch.py --install "
                  "and scripts/licence-notices.py write stage them)", a.structure_only)
        return rep.done()
    binp = os.path.join(PKG, "root", BIN)
    data = open(binp, "rb").read()
    rep.check("staged binary is the build pin", pkgroot.sha(binp) == build_linkwatch.LINKWATCH["binary_sha256"])
    rep.check("static ARM executable", data[:4] == b"\x7fELF" and data[18] == 40 and b"/lib/ld-" not in data)

    out = tempfile.mkdtemp(prefix="lw-ipk-")
    ipk = pkgroot.build_ipk(PKG, out)
    ipk2 = pkgroot.build_ipk(PKG, tempfile.mkdtemp(prefix="lw-ipk2-"))
    rep.check("ipk reproducible and named", os.path.basename(ipk) == "lag-linkwatch_%s_arm_cortex-a9.ipk" % VERSION
              and pkgroot.sha(ipk) == pkgroot.sha(ipk2))
    members, _, cmembers = pkgroot.ipk_members(ipk)
    files = {k: m.mode for k, m in members.items() if m.isfile()}
    want = {"./" + BIN: 0o755, "./etc/init.d/lag-linkwatch": 0o755}
    want.update(pkgroot.licence_members("lag-linkwatch"))
    rep.check("ipk files and modes", files == want, str(files))
    rep.check("control members", cmembers == [".", "./control", "./postinst", "./postrm", "./prerm"], str(cmembers))
    deps = {n: pkgroot.build_ipk(os.path.join(REPO, "packages", n), out) for n in DEPS}
    old_lag = pkgroot.build_ipk(os.path.join(REPO, "packages", "lag"), tempfile.mkdtemp(prefix="lw-oldlag-"),
                                version="2026.11.20-2")

    r = pkgroot.Root(a.rootfs)
    r.sh("chmod 755 /lib")
    try:
        for p in list(deps.values()) + [ipk]:
            r.put(p)
        stock = r.snapshot()
        r.put(old_lag)
        rc, o = r.opkg("install /tmp/w/" + os.path.basename(deps["kmod-bonding-bcm"]) + " /tmp/w/"
                       + os.path.basename(deps["kmod-enet-bond-glue"]) + " /tmp/w/" + os.path.basename(old_lag))
        rc, o = r.opkg("install /tmp/w/" + os.path.basename(ipk))
        rep.check("refused next to lag 2026.11.20-2 (no hooks)", rc != 0 and not os.path.exists(r.path(BIN)), o)
        r.opkg("remove lag kmod-enet-bond-glue kmod-bonding-bcm")
        rc, o = r.opkg("install " + " ".join("/tmp/w/" + os.path.basename(deps[n]) for n in DEPS))
        base = r.snapshot()
        rc, o = r.opkg("install /tmp/w/" + os.path.basename(ipk))
        rep.check("install with lag: accepted, not started without bond0",
                  rc == 0 and "lag-linkwatch: installed; it runs whenever lag has bond0 up" in o, o)
        d = pkgroot.diff(base, r.snapshot())
        want = ({BIN, "etc/init.d/lag-linkwatch"} | pkgroot.licence_paths("lag-linkwatch")) - {"usr/share/licenses"}   # lag made it
        rep.check("installed files only, no boot link", set(d) == want, str(set(d) ^ want))
        rc, o = r.sh("/usr/sbin/lag-linkwatch; echo rc=$?")
        rep.check("binary runs on the stock root (qemu-arm): usage exit 2", "usage: linkwatch" in o and "rc=2" in o, o)
        rc, o = r.sh("/usr/sbin/lag-linkwatch -t 1 eth1:1:1; echo rc=$?")
        rep.check("without the Ethernet driver it refuses the member (no PHY), sends nothing", "rc=2" in o and "no netdev or no PHY" in o, o)
        stub = ("procd_open_instance() { echo open; }; procd_set_param() { echo \"param $*\"; }; "
                "procd_close_instance() { echo close; }; . /etc/init.d/lag-linkwatch; ")
        fsys = ["--tmpfs", "/sys", "--dir", "/sys/class/net/bond0/bonding"]
        rc, o = r.sh(stub + "start_service; echo rc=$?", extra=fsys)
        rep.check("init without bond0's slaves: no instance", "open" not in o and "rc=0" in o, o)
        rc, o = r.sh("echo 'eth2 eth1' > /sys/class/net/bond0/bonding/slaves; " + stub + "start_service; echo rc=$?", extra=fsys)
        rep.check("init with bond0 over eth2 eth1: one instance, members ethN:1:N, respawn, term_timeout 6, stderr",
                  o.split() == ["open", "param", "command", "/usr/sbin/lag-linkwatch", "eth2:1:2", "eth1:1:1",
                                "param", "respawn", "3600", "5", "5", "param", "term_timeout", "6", "param", "stderr", "1",
                                "close", "rc=0"], o)
        rc, o = r.sh("echo 'usb0' > /sys/class/net/bond0/bonding/slaves; " + stub + "start_service; echo rc=$?", extra=fsys)
        rep.check("init with no SF2 slave: no instance", "open" not in o and "rc=0" in o, o)
        # a fake /proc: 7 is a shell (busybox), 9 the helper
        fp = ("rm -rf /tmp/w/fp; mkdir -p /tmp/w/fp/7 /tmp/w/fp/9; ln -s /bin/busybox /tmp/w/fp/7/exe; "
              "ln -s /usr/sbin/lag-linkwatch /tmp/w/fp/9/exe; export LW_PROC=/tmp/w/fp; ")
        rc, o = r.sh(fp + "/etc/init.d/lag-linkwatch alive; echo rc=$?; rm -rf /tmp/w/fp/9; "
                     "/etc/init.d/lag-linkwatch alive; echo rc=$?")
        rep.check("alive (through the stock rc.common): the helper's executable counts, a shell does not",
                  o.split()[-2:] == ["rc=0", "rc=1"], o)
        rc, o = r.sh(fp + stub + "s=0; stop() { echo stopped; }; sleep() { s=$((s + 1)); [ $s -ge 2 ] && rm -rf /tmp/w/fp/9; }; "
                     "stop_wait; echo rc=$? sleeps=$s")
        rep.check("stop_wait: stops, waits while the process exists", "stopped" in o and "rc=0 sleeps=2" in o, o)
        rc, o = r.sh(fp + stub + "s=0; stop() { :; }; sleep() { s=$((s + 1)); }; logger() { echo \"logger $*\"; }; "
                     "stop_wait; echo rc=$? sleeps=$s")
        rep.check("stop_wait gives up after 8 s and says so", "rc=1 sleeps=8" in o and "still running 8 s after stop" in o, o)
        rc, o = r.sh(fp + stub + "stop_wait() { echo waited; }; start() { echo started; }; restart")
        rep.check("restart waits for the stop before starting", o.split() == ["waited", "started"], o)
        # maintainer scripts: postinst asks for a start only with bond0 up; neither script acts in an offline root
        r.sh("cp /etc/init.d/lag-linkwatch /tmp/w/lw.keep; printf '#!/bin/sh\\necho \"lw $1\" >> /tmp/w/rec.lw\\n' "
             "> /etc/init.d/lag-linkwatch")
        rc, o = r.sh(": > /tmp/w/rec.lw; sh /usr/lib/opkg/info/lag-linkwatch.postinst; cat /tmp/w/rec.lw")
        rep.check("postinst without bond0: no start", "lw start" not in o and "it runs whenever lag has bond0 up" in o, o)
        rc, o = r.sh(": > /tmp/w/rec.lw; sh /usr/lib/opkg/info/lag-linkwatch.postinst; cat /tmp/w/rec.lw",
                     extra=["--tmpfs", "/sys", "--dir", "/sys/class/net/bond0/bonding"])
        rep.check("postinst with bond0 up: asks for a start", "lw start" in o and "start requested" in o, o)
        rc, o = r.sh(": > /tmp/w/rec.lw; IPKG_INSTROOT=/tmp/w/x sh /usr/lib/opkg/info/lag-linkwatch.postinst; "
                     "IPKG_INSTROOT=/tmp/w/x sh /usr/lib/opkg/info/lag-linkwatch.prerm; cat /tmp/w/rec.lw",
                     extra=["--tmpfs", "/sys", "--dir", "/sys/class/net/bond0/bonding"])
        rep.check("offline root (IPKG_INSTROOT): postinst and prerm do nothing", "lw " not in o, o)
        rc, o = r.sh(": > /tmp/w/rec.lw; sh /usr/lib/opkg/info/lag-linkwatch.prerm; cat /tmp/w/rec.lw")
        rep.check("prerm: stop_wait", o.split() == ["lw", "stop_wait"], o)
        r.sh("cp /tmp/w/lw.keep /etc/init.d/lag-linkwatch")
        rc, o = r.opkg("remove lag-linkwatch")
        rep.check("removing the add-on leaves lag installed and the root as before it",
                  rc == 0 and pkgroot.diff(base, r.snapshot()) == {} and os.path.exists(r.path("etc/init.d/lag")),
                  o + str(pkgroot.diff(base, r.snapshot())))
        rc, o = r.opkg("install /tmp/w/" + os.path.basename(ipk))
        rc, o = r.opkg("remove lag")
        rep.check("lag cannot be removed while the add-on depends on it",
                  rc != 0 and os.path.exists(r.path("etc/init.d/lag")) and os.path.exists(r.path(BIN)), o)
        rc, o = r.opkg("remove lag-linkwatch lag kmod-enet-bond-glue kmod-bonding-bcm")
        rep.check("removal of all four: the root is stock again", rc == 0 and pkgroot.diff(stock, r.snapshot()) == {},
                  o + str(pkgroot.diff(stock, r.snapshot())))
    finally:
        r.close()
    return rep.done()


if __name__ == "__main__":
    sys.exit(main())
