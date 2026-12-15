#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Offline test of libopenssl1.1-upgrade with each firmware's own opkg, BusyBox ash and /etc/rc.common
(../pkgroot.py).

- package: control (pins), conffile, the staged libraries' pins, a reproducible ipk with the expected members;
- opkg: the kernel pin (MR21.1 and MR22.1 accepted, any other kernel refused), libopenssl1.1 1.1.1g-2 required, the
  preinst refusing a non-stock pair, install (nothing bound until a boot), upgrade, remove back to the byte-identical
  stock root, and an offline-root (image) install;
- the S00 hook with stub mount/umount (copies over the stock files) and the stock openssl CLI run under qemu-arm on
  the bound pair ("Library: OpenSSL 1.1.1zj-jz3"), then the health check with stubs for pidof, the nginx init script
  and s_client, and a fixture /proc: confirm, an unconfirmed boot counted and held, a crash or watchdog reboot of a
  bound boot counted (/proc/prozone/reboot at S00, also after the confirmation), reset, an unhealthy boot reverted,
  nginx's own maps checked, a restart by hand during the window changing nothing, fail-safe marks that can't be
  written, a revert that lasts across boots and upgrades until apply, every gate, and removal after a bound boot
  (unbind, nginx restart, stock files).
Usage: run.py --rootfs MR21.1-ROOTFS [--rootfs22 MR22.1-ROOTFS] [--pkg packages/libopenssl1.1-upgrade]
"""
import argparse, os, re, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import pkgroot

REPO = pkgroot.REPO
NAME = "libopenssl1.1-upgrade"
LIB = "usr/lib/libopenssl1.1-upgrade"
INIT, CONF = "etc/init.d/" + NAME, "etc/config/libopenssl-upgrade"
CRYPTO, SSL = "usr/lib/libcrypto.so.1.1", "usr/lib/libssl.so.1.1"
NEW = {"libcrypto.so.1.1": "077a3ff630dcfec518c1f1a636c21139db4d539147bd00f08c88547ca88f9fd8",
       "libssl.so.1.1": "d52c8032b26d44463ac84dc61bdefd0c9822bcc8b028dc318be9932d2de2ccca"}
STOCK_SSL = "739f13b2cfff7d4b43cd33d16d2d99eec35fb5ef2d165903203de934ca85576b"
STOCK_CRYPTO = ("811844e58805a391363e178998c42fc63e3208a2a2856d0c6cf7134a5c0879aa",
                "88c3bf1360b7584c1c4452269fd311cfed25094fd993b8e381164e78158b76cf")
PINS = ("dd8ba54e40bfed7fbfc03841eba8fcc5", "7ccab18b461e7dbcd98a4827bd1f494a")

STUBS = {
    "mount": """#!/bin/sh
[ "$1" = -o ] && [ "$2" = bind ] || { echo "stub mount: unexpected $*" >&2; exit 2; }
[ -n "${TEST_MOUNT_FAIL:-}" ] && [ "$4" = "$TEST_MOUNT_FAIL" ] && exit 32
cp -p "$4" "$4.test-orig" && cp "$3" "$4" && echo "test $4 none rw,bind 0 0" >>"$OSSLU_PROC/mounts"
echo "mount $3 $4" >>/tmp/w/calls.log
""",
    "umount": """#!/bin/sh
[ "$1" = -l ] && shift
[ -f "$1.test-orig" ] && mv "$1.test-orig" "$1"
grep -v " $1 " "$OSSLU_PROC/mounts" >"$OSSLU_PROC/mounts.n"; mv "$OSSLU_PROC/mounts.n" "$OSSLU_PROC/mounts"
echo "umount $1" >>/tmp/w/calls.log
""",
    "start-stop-daemon": "#!/bin/sh\necho \"ssd $*\" >>/tmp/w/calls.log\n",
    "nginx-init": "#!/bin/sh\necho \"nginx $*\" >>/tmp/w/calls.log\nexit 0\n",
    "pidof": "#!/bin/sh\n[ -s /tmp/w/pidof.$1 ] && cat /tmp/w/pidof.$1\n",
    "openssl": "#!/bin/sh\ncat >/dev/null\n[ -e /tmp/w/tls_ok ] && echo '    Cipher    : ECDHE-RSA-CHACHA20-POLY1305' ||"
               " echo '    Cipher    : 0000'\n",
}
ENV = {"PATH": "/tmp/w/stub:/usr/sbin:/usr/bin:/sbin:/bin", "OSSLU_PROC": "/tmp/w/proc", "OSSLU_RUN": "/tmp/w/run",
       "OSSLU_NGINX": "/tmp/w/stub/nginx-init", "OSSLU_WATCH_SLEEP": "0", "OSSLU_WATCH_ROUNDS": "1"}


def proc_fixture(r, release="4.1.52\n"):
    d = os.path.join(r.work, "proc")
    for x in os.listdir(d) if os.path.isdir(d) else []:
        if x.isdigit():
            import shutil
            shutil.rmtree(os.path.join(d, x))
    os.makedirs(os.path.join(d, "sys/kernel"), exist_ok=True)
    open(os.path.join(d, "sys/kernel/osrelease"), "w").write(release)
    open(os.path.join(d, "uptime"), "w").write("30.00 40.00\n")
    open(os.path.join(d, "mounts"), "w").write("/dev/root /rom squashfs ro 0 0\n")


def new_root(rootfs, status_edit=None):
    r = pkgroot.Root(rootfs, status_edit)
    os.makedirs(r.path("rom/usr/lib"), exist_ok=True)
    for t in (CRYPTO, SSL):
        open(r.path("rom/" + t), "wb").write(open(r.path(t), "rb").read())
    for n, body in STUBS.items():
        r.write("stub/" + n, body, 0o755)
    proc_fixture(r)
    r.env = dict(ENV)
    return r


def calls(r):
    p = os.path.join(r.work, "calls.log")
    return open(p).read() if os.path.exists(p) else ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rootfs", required=True)
    ap.add_argument("--rootfs22")
    ap.add_argument("--pkg", default=os.path.join(REPO, "packages", NAME))
    a = ap.parse_args()
    rep = pkgroot.Report(NAME)
    pf = lambda rel: os.path.join(a.pkg, rel)
    control = open(pf("control")).read()
    rep.check("control: both kernel pins and libopenssl1.1 1.1.1g-2",
              all(p in control for p in PINS) and "Depends: libopenssl1.1 (= 1.1.1g-2), kernel (= " in control)
    rep.check("conffile", open(pf("conffiles")).read() == "/" + CONF + "\n")
    if not all(os.path.isfile(pf(f"root/{LIB}/{n}")) for n in NEW):
        rep.check("libraries not staged (scripts/build-openssl-shared.sh build ... --install)", False)
        return rep.done()
    rep.check("staged libraries are the pinned jz3 pair", all(pkgroot.sha(pf(f"root/{LIB}/{n}")) == h
                                                              for n, h in NEW.items()))
    init_text = open(pf("root/" + INIT)).read()
    rep.check("init and preinst pin the same hashes", all(h in init_text for h in list(NEW.values()) + [STOCK_SSL])
              and all(h in init_text and h in open(pf("preinst")).read() for h in STOCK_CRYPTO))

    out = tempfile.mkdtemp(prefix="osslu-ipk-")
    ipk = pkgroot.build_ipk(a.pkg, out)
    version = re.search(r"^Version: (\S+)", control, re.M).group(1)
    members, ctl, cmembers = pkgroot.ipk_members(ipk)
    rep.check("ipk reproducible and named", os.path.basename(ipk) == f"{NAME}_{version}_arm_cortex-a9.ipk", ipk)
    files = {n: m.mode for n, m in members.items() if m.isfile()}
    rep.check("ipk files and modes", files == {"./" + INIT: 0o755, "./" + CONF: 0o644,
                                               f"./{LIB}/libcrypto.so.1.1": 0o644, f"./{LIB}/libssl.so.1.1": 0o644,
                                               **pkgroot.licence_members(NAME)},
              str(files))
    rep.check("control members", cmembers == [".", "./conffiles", "./control", "./postinst", "./postrm", "./preinst",
                                              "./prerm"], str(cmembers))
    ipk2 = pkgroot.build_ipk(a.pkg, out, version=version[:-1] + str(int(version[-1]) + 1))
    installed = lambda o: "Configuring " + NAME in o

    status = open(os.path.join(a.rootfs, "usr/lib/opkg/status")).read()
    kver = pkgroot.kernel_version(status)
    for label, edit in (("fake kernel", lambda s: s.replace(kver, kver[:-32] + "0" * 32)),
                        ("libopenssl1.1 1.1.1g-3", lambda s: s.replace("Package: libopenssl1.1\nVersion: 1.1.1g-2",
                                                                       "Package: libopenssl1.1\nVersion: 1.1.1g-3"))):
        r = new_root(a.rootfs, edit)
        try:
            rc, o = r.opkg("install " + r.put(ipk))
            rep.check("refused: " + label, rc != 0 and not installed(o) and "Cannot satisfy" in o
                      and not os.path.exists(r.path(LIB)), o)
        finally:
            r.close()
    r = new_root(a.rootfs)
    try:
        open(r.path(SSL), "ab").write(b"\0")
        rc, o = r.opkg("install " + r.put(ipk))
        rep.check("refused (preinst): a non-stock libssl.so.1.1", rc != 0 and "not the stock" in o
                  and not os.path.exists(r.path(LIB)), o)
    finally:
        r.close()

    def full_cycle(rootfs, label):
        r = new_root(rootfs)
        try:
            base = r.snapshot()
            rc, o = r.opkg("install " + r.put(ipk))
            rep.check(label + "install: accepted, binds at the next reboot", rc == 0 and installed(o)
                      and "binds at the next reboot" in o and "mount" not in calls(r), o)
            d = pkgroot.diff(base, r.snapshot())
            rep.check(label + "install: package files and the S00 hook only, stock files untouched",
                      set(d) == {INIT, CONF, LIB, f"{LIB}/libcrypto.so.1.1", f"{LIB}/libssl.so.1.1",
                                 "etc/rc.d/S00libopenssl1.1-upgrade", "etc/libopenssl1.1-upgrade",
                                 "etc/libopenssl1.1-upgrade/failed"} | pkgroot.licence_paths(NAME), str(sorted(d)))
            rc, o = r.sh("rm -rf /tmp/w/run; /etc/init.d/libopenssl1.1-upgrade boot; cat /tmp/w/run/status; "
                         "/usr/bin/openssl version")
            rep.check(label + "boot: both bound (libcrypto first), the stock CLI runs on 1.1.1zj-jz3",
                      "result=bound" in o and "(Library: OpenSSL 1.1.1zj-jz3 " in o
                      and pkgroot.sha(r.path(CRYPTO)) == NEW["libcrypto.so.1.1"]
                      and pkgroot.sha(r.path(SSL)) == NEW["libssl.so.1.1"]
                      and re.search(r"mount \S+/libcrypto.so.1.1 /usr/lib/libcrypto.so.1.1\nmount \S+/libssl.so.1.1 "
                                    r"/usr/lib/libssl.so.1.1\nssd .*check_boot", calls(r)), o + calls(r))
            open(os.path.join(r.work, "calls.log"), "w").close()
            rc, o = r.opkg("remove " + NAME)
            c = calls(r)
            rep.check(label + "remove after a bound boot: libssl then libcrypto unbound, nginx restarted",
                      rc == 0 and "umount /usr/lib/libssl.so.1.1\numount /usr/lib/libcrypto.so.1.1\nnginx enabled\n"
                      "nginx restart" in c and "stock libraries are in place" in o, o + c)
            rc, o = r.sh("/usr/bin/openssl version")
            d = pkgroot.diff(base, r.snapshot())
            rep.check(label + "remove: root byte-identical to stock, the CLI on 1.1.1g again", d == {}
                      and "Library" not in o and o.startswith("OpenSSL 1.1.1g"), str(d) + o)
        finally:
            r.close()

    full_cycle(a.rootfs, "")
    if a.rootfs22:
        full_cycle(a.rootfs22, "MR22.1: ")

    # upgrade while bound; who maps the pair bound at boot (the consumers keep its inodes, opkg puts new ones)
    def maps(r, entries):
        for pid, lines in entries.items():
            d = os.path.join(r.work, "proc", str(pid))
            os.makedirs(d, exist_ok=True)
            open(d + "/maps", "w").write("".join(f"b6e00000-b6e5e000 r-xp 00000000 1f:05 {i} {n}\n" for i, n in lines))

    ino = lambda r, rel: os.stat(r.path(rel)).st_ino
    r = new_root(a.rootfs)
    try:
        base = r.snapshot()
        r.opkg("install " + r.put(ipk))
        r.sh("/etc/init.d/libopenssl1.1-upgrade boot")
        rec = dict(l.split() for l in open(os.path.join(r.work, "run/inodes")))
        old = {n: ino(r, f"{LIB}/{n}") for n in NEW}
        rep.check("boot: the bound inodes recorded", rec == {n: str(i) for n, i in old.items()}, str(rec))
        ssl_t, crypto_t = "/" + SSL, "/" + CRYPTO
        maps(r, {401: [(old["libcrypto.so.1.1"], crypto_t), (old["libssl.so.1.1"], ssl_t)],
                 402: [(old["libssl.so.1.1"], ssl_t + " (deleted)")],
                 404: [(1, ssl_t), (old["libssl.so.1.1"], "/usr/lib/other.so")]})
        rc, o = r.sh("/etc/init.d/libopenssl1.1-upgrade state")
        rep.check("state: each process once, by the bound inode and name", "bound at boot: 2\n" in o
                  and "differs" not in o, o)
        os.rename(os.path.join(r.work, "run/inodes"), os.path.join(r.work, "inodes.keep"))
        maps(r, {405: [(ino(r, SSL), ssl_t)]})
        rc, o = r.sh("/etc/init.d/libopenssl1.1-upgrade state")
        os.rename(os.path.join(r.work, "inodes.keep"), os.path.join(r.work, "run/inodes"))
        os.unlink(os.path.join(r.work, "proc/405/maps"))
        rep.check("state: a bind not recorded (older version) is counted by the bound target's inode",
                  "bound at boot: 1\n" in o, o)
        open(os.path.join(r.work, "calls.log"), "w").close()
        held = {n: open(r.path(f"{LIB}/{n}"), "rb") for n in NEW}   # the bind holds the old inodes on the router
        rc, o = r.opkg("install " + r.put(ipk2))
        rep.check("upgrade: accepted while bound, nothing unbound or restarted, enabled",
                  rc == 0 and installed(o) and calls(r) == "" and os.path.islink(r.path("etc/rc.d/S00" + NAME))
                  and pkgroot.sha(r.path(SSL)) == NEW["libssl.so.1.1"], o + calls(r))
        rep.check("upgrade: new files on new inodes, the held (bound) ones unchanged, as on the router",
                  all(ino(r, f"{LIB}/{n}") != i and os.fstat(held[n].fileno()).st_ino == i
                      and pkgroot.sha("/proc/self/fd/%d" % held[n].fileno()) == NEW[n] for n, i in old.items()),
                  str(old))
        rc, o = r.sh("/etc/init.d/libopenssl1.1-upgrade state")
        rep.check("state after the upgrade: the consumers of the boot's pair still counted, next-reboot note",
                  "bound at boot: 2\n" in o and "binds at the next reboot" in o, o)
        maps(r, {402: [(old["libssl.so.1.1"], "/")]})
        rc, o = r.sh("/etc/init.d/libopenssl1.1-upgrade revert")
        rep.check("revert after the upgrade: counts the processes left on the pair (a lazily unmounted bind is '/')",
                  "in place (also after a reboot, until apply); 2 running process(es)" in o, o)
        for pid in (401, 402, 404):
            os.unlink(os.path.join(r.work, f"proc/{pid}/maps"))
        for f in held.values():
            f.close()
        rc, o = r.opkg("remove " + NAME)
        rep.check("upgrade then remove: stock", rc == 0 and pkgroot.diff(base, r.snapshot()) == {},
                  str(pkgroot.diff(base, r.snapshot())))
    finally:
        r.close()

    # an upgrade keeps a revert by hand
    r = new_root(a.rootfs)
    try:
        r.opkg("install " + r.put(ipk))
        r.sh("/etc/init.d/libopenssl1.1-upgrade revert")
        rc, o = r.opkg("install " + r.put(ipk2))
        rep.check("upgrade after a revert: kept (reverted by hand), the mark stays", rc == 0 and installed(o)
                  and "reverted by hand" in o and os.path.exists(r.path("etc/libopenssl1.1-upgrade/reverted")), o)
    finally:
        r.close()

    # offline root
    r = new_root(a.rootfs)
    try:
        r.put(ipk)
        rc, o = r.offline_opkg(a.rootfs, "install /tmp/w/" + os.path.basename(ipk))
        off = os.path.join(r.work, "off")
        rep.check("offline root: files installed, nothing run", rc == 0
                  and os.path.isfile(os.path.join(off, LIB, "libssl.so.1.1"))
                  and pkgroot.sha(os.path.join(off, SSL)) == STOCK_SSL, o)
    finally:
        r.close()

    # boot hook and health check
    r = new_root(a.rootfs)
    try:
        r.opkg("install " + r.put(ipk))
        ev = lambda: r.sh("cat /tmp/w/run/status /tmp/w/run/log 2>/dev/null; echo failed=$(cat /etc/libopenssl1.1-upgrade/failed);"
                          " [ -e /etc/libopenssl1.1-upgrade/pending ] && echo pending=yes || echo pending=no")[1]
        bound = lambda: pkgroot.sha(r.path(SSL)) == NEW["libssl.so.1.1"] and \
            pkgroot.sha(r.path(CRYPTO)) == NEW["libcrypto.so.1.1"]
        stock = lambda: pkgroot.sha(r.path(SSL)) == STOCK_SSL and pkgroot.sha(r.path(CRYPTO)) in STOCK_CRYPTO

        def boot(uci="", running=(), **fx):
            for t in (CRYPTO, SSL):
                if os.path.exists(r.path(t + ".test-orig")):
                    os.replace(r.path(t + ".test-orig"), r.path(t))
            proc_fixture(r, **fx)
            for f in os.listdir(r.work):
                if f.startswith("pidof."):
                    os.unlink(os.path.join(r.work, f))
            for c in running:
                open(os.path.join(r.work, "pidof." + c), "w").write("77\n")
            open(os.path.join(r.work, "calls.log"), "w").close()
            rc, o = r.sh("rm -rf /tmp/w/run; " + uci + "/etc/init.d/libopenssl1.1-upgrade boot")
            return o + ev()

        def check(nginx=True, maps=True, tls=True):
            if nginx:
                open(os.path.join(r.work, "pidof.nginx"), "w").write("300\n")
            d = os.path.join(r.work, "proc/300")
            os.makedirs(d, exist_ok=True)
            ino = os.stat(r.path(f"{LIB}/libssl.so.1.1")).st_ino
            open(d + "/maps", "w").write(f"b6e00000-b6e5e000 r-xp 00000000 1f:05 {ino if maps else 1} "
                                         "/usr/lib/libssl.so.1.1\n")
            p = os.path.join(r.work, "tls_ok")
            open(p, "w").close() if tls else (os.path.exists(p) and os.unlink(p))
            open(os.path.join(r.work, "calls.log"), "w").close()
            rc, o = r.sh("echo 0 > /tmp/w/run/deadline; uci set libopenssl-upgrade.main.confirm_window=0; "
                         "/etc/init.d/libopenssl1.1-upgrade check_boot")
            return o + ev()

        o = boot()
        rep.check("boot: bound, pending, check started", "result=bound" in o and "pending=yes" in o and bound(), o)
        o = check()
        rep.check("check: nginx maps the new libssl and handshakes -> confirmed", "result=confirmed" in o
                  and "pending=no" in o and "failed=0" in o and bound(), o)
        o = boot()
        o = boot()
        rep.check("an unconfirmed boot is counted; max_failed 1 -> hold, stock", "result=stock" in o
                  and "failed boot" in o and "failed=1" in o and stock(), o)
        r.sh("/etc/init.d/libopenssl1.1-upgrade reset")

        # the previous boot's reboot reason (at S00 still in /proc/prozone/reboot)
        pz = os.path.join(r.work, "proc/prozone")

        def reason(val, panic=False):
            """the previous boot's reason; PANIC: a panic record, as platform.ko serves it (size 0, with content)"""
            os.makedirs(pz, exist_ok=True)
            open(pz + "/reboot", "w").write(f"{val}\n")
            if os.path.lexists(pz + "/panic"):
                os.unlink(pz + "/panic")
            os.symlink("/proc/version", pz + "/panic") if panic else open(pz + "/panic", "w").close()
        o = boot()
        o = check()
        reason(3)
        o = boot()
        rep.check("a confirmed boot ended by an ordinary reboot (CLI) is not counted: binds again",
                  "result=bound" in o and "failed=0" in o and bound(), o)
        o = check()
        reason(1)
        o = boot()
        rep.check("a confirmed boot ended by a crash reboot (CRASH) is counted; max_failed 1 -> hold, stock",
                  "result=stock" in o and "crash or watchdog" in o and "failed=1" in o and stock(), o)
        r.sh("/etc/init.d/libopenssl1.1-upgrade reset")
        o = boot()
        rep.check("a crash reboot of a boot on the stock pair is not counted", "result=bound" in o and "failed=0" in o, o)
        o = check()
        reason(0, panic=True)
        o = boot()
        rep.check("PWR with a kernel panic record (warmboot will call it CRASH) is counted",
                  "result=stock" in o and "crash or watchdog" in o and "failed=1" in o, o)
        r.sh("/etc/init.d/libopenssl1.1-upgrade reset")
        o = boot()
        o = check()
        reason(13)
        o = boot()
        rep.check("a watchdog reboot (WATCHDOG) of a bound boot is counted", "result=stock" in o and "failed=1" in o, o)
        r.sh("/etc/init.d/libopenssl1.1-upgrade reset")
        # M4: in the soak a confirmation doesn't clear the count (max_failed 2)
        r.sh("uci set libopenssl-upgrade.main.max_failed=2; uci commit libopenssl-upgrade")
        o = boot()
        o = check()
        reason(1)
        o = boot()
        rep.check("max_failed 2: a crash reboot in the soak counted once, binds again", "result=bound" in o and "failed=1" in o, o)
        o = check()
        rep.check("max_failed 2: the confirmation in the soak keeps the count", "result=confirmed" in o and "failed=1" in o, o)
        o = boot()
        rep.check("max_failed 2: the second crash reboot after a confirmation holds", "result=stock" in o and "failed=2" in o
                  and stock(), o)
        r.sh("uci set libopenssl-upgrade.main.max_failed=1; uci commit libopenssl-upgrade; /etc/init.d/libopenssl1.1-upgrade reset")
        # the soak (fixture uptime fixed: soak 0 ends it at the confirmation) clears the count; a later crash doesn't count
        r.sh("uci set libopenssl-upgrade.main.max_failed=2; uci commit libopenssl-upgrade; echo 1 >/etc/libopenssl1.1-upgrade/failed")
        reason(3)
        o = boot()
        o = check()
        rep.check("before the soak (soak 3600): the count stays", "failed=1" in o, o)
        r.sh("uci set libopenssl-upgrade.main.soak=0; uci commit libopenssl-upgrade")
        reason(3)
        o = boot()
        o = check()
        rc, st = r.sh("/etc/init.d/libopenssl1.1-upgrade state")
        rep.check("soaked: count cleared, bound-boot gone", "soak=no" in st and "failed=0" in st and "soaked" in o, o + st)
        reason(1)
        o = boot()
        rep.check("after the soak: a crash reboot of that boot is not counted", "result=bound" in o and "failed=0" in o, o)
        # reset while bound keeps this boot's marks
        rc, st = r.sh("/etc/init.d/libopenssl1.1-upgrade reset; /etc/init.d/libopenssl1.1-upgrade state")
        rep.check("reset while bound: count cleared, this boot's pending and soak marks kept", "failed=0 pending=yes" in st
                  and "soak=running" in st, st)
        # an unhealthy bind at the soak's end: the window closes, the count stays
        r.sh("uci set libopenssl-upgrade.main.soak=3600; uci commit libopenssl-upgrade")
        o = check()
        r.sh("uci set libopenssl-upgrade.main.soak=0; uci commit libopenssl-upgrade; echo 1 >/etc/libopenssl1.1-upgrade/failed")
        o = check(tls=False)
        rc, st = r.sh("/etc/init.d/libopenssl1.1-upgrade state")
        rep.check("soak ended unhealthy: window closed, the count stays", "soak ended unhealthy" in o and "soak=no" in st
                  and "failed=1" in st, o + st)
        r.sh("echo 0 >/etc/libopenssl1.1-upgrade/failed")
        r.sh("uci set libopenssl-upgrade.main.soak=3600; uci set libopenssl-upgrade.main.max_failed=1; "
             "uci commit libopenssl-upgrade; /etc/init.d/libopenssl1.1-upgrade reset")
        o = check()
        # a held boot drops the bound-boot mark: its crash reboot is not ours
        reason(3)
        o = boot()
        o = check()
        o = boot(uci="uci set libopenssl-upgrade.main.enabled=0; ")
        reason(1)
        o = boot()
        rep.check("a crash reboot after a boot held by enabled 0 is not counted", "result=bound" in o and "failed=0" in o, o)
        o = check()
        # L2: a crash-type failure whose count can't be written keeps its evidence
        r.sh("rm -f /etc/libopenssl1.1-upgrade/failed; mkdir /etc/libopenssl1.1-upgrade/failed")
        o = boot()
        r.sh("rm -rf /etc/libopenssl1.1-upgrade/failed; echo 0 >/etc/libopenssl1.1-upgrade/failed")
        rep.check("a crash-type failure with the count unwritable: no bind, counted at the next boot",
                  "result=stock" in o and "cannot record" in o and stock(), o)
        o = boot()
        rep.check("... and the next boot counts it", "result=stock" in o and "failed=1" in o, o)
        import shutil
        shutil.rmtree(pz)
        r.sh("/etc/init.d/libopenssl1.1-upgrade reset")

        # a start by hand while bound (restart) changes nothing, and above all doesn't count this boot
        o = boot()
        rc, o = r.sh("/etc/init.d/libopenssl1.1-upgrade restart; /etc/init.d/libopenssl1.1-upgrade state")
        rep.check("restart by hand during the window: nothing counted, still bound and pending",
                  "already bound" in o and "failed=0" in o and "pending=yes" in o and bound(), o)
        # nginx's own maps decide (another process mapping the new libssl doesn't confirm)
        maps_other = os.path.join(r.work, "proc/301")
        os.makedirs(maps_other, exist_ok=True)
        open(maps_other + "/maps", "w").write(f"b6e00000-b6e5e000 r-xp 00000000 1f:05 "
                                              f"{os.stat(r.path(LIB + '/libssl.so.1.1')).st_ino} /usr/lib/libssl.so.1.1\n")
        o = check(maps=False)
        rep.check("check: only another process maps the new libssl -> not confirmed, reverted",
                  "result=reverted" in o and "doesn't map the new libssl" in o, o)
        r.sh("/etc/init.d/libopenssl1.1-upgrade reset")

        # a revert lasts until apply
        o = boot()
        rc, o = r.sh("/etc/init.d/libopenssl1.1-upgrade revert")
        rep.check("revert: unbound, nginx restarted, kept until apply", "until apply" in o and stock()
                  and "nginx restart" in calls(r), o + calls(r))
        o = boot()
        rep.check("a revert lasts across a boot", "result=stock" in o and "reverted by hand" in o and stock()
                  and "pending=no" in o, o)
        rc, o = r.sh("/etc/init.d/libopenssl1.1-upgrade apply")
        o = boot()
        rep.check("apply after a revert: binds again at the next boot", "result=bound" in o and bound(), o)
        o = check()

        # fail-safe writes that fail
        r.sh("mv /etc/libopenssl1.1-upgrade /etc/libopenssl1.1-upgrade.t && : >/etc/libopenssl1.1-upgrade")
        o = boot()
        r.sh("rm -f /etc/libopenssl1.1-upgrade; mv /etc/libopenssl1.1-upgrade.t /etc/libopenssl1.1-upgrade")
        rep.check("fail-safe marks that can't be written (no $VAR): no bind", "result=stock" in o
                  and "cannot write the fail-safe marks" in o and stock(), o)
        r.sh("rm -f /etc/libopenssl1.1-upgrade/failed; mkdir /etc/libopenssl1.1-upgrade/failed; "
             ": >/etc/libopenssl1.1-upgrade/pending")
        o = boot()
        r.sh("rm -rf /etc/libopenssl1.1-upgrade/failed; echo 0 >/etc/libopenssl1.1-upgrade/failed")
        rep.check("a failed count that can't be written: no bind, the pending mark stays",
                  "result=stock" in o and "cannot record a failed boot" in o and "pending=yes" in o and stock(), o)
        r.sh("/etc/init.d/libopenssl1.1-upgrade reset")
        for label, kw, why in (("nginx not running", {"nginx": False}, "nginx is not running"),
                               ("nginx maps the stock libssl", {"maps": False}, "doesn't map the new libssl"),
                               ("no TLS handshake", {"tls": False}, "no TLS handshake")):
            os.path.exists(os.path.join(r.work, "pidof.nginx")) and os.unlink(os.path.join(r.work, "pidof.nginx"))
            o = boot()
            o = check(**kw)
            rep.check("check: " + label + " -> unbound, nginx restarted on stock, counted",
                      "result=reverted" in o and why in o and "failed=1" in o and stock()
                      and "nginx restart" in calls(r), o + calls(r))
            r.sh("/etc/init.d/libopenssl1.1-upgrade reset")
        gates = [("disabled", {"uci": "uci set libopenssl-upgrade.main.enabled=0; "}, "disabled"),
                 ("kernel release", {"release": "4.19.151\n"}, "kernel release"),
                 ("a consumer already running", {"running": ("hostapd",)}, "hostapd is already running")]
        for label, kw, why in gates:
            o = boot(**kw)
            rep.check("gate: " + label, "result=stock" in o and why in o and stock() and "pending=no" in o, o)
        for label, rel, why in (("stock libssl changed", SSL, "is not the stock"),
                                ("stock libcrypto changed", CRYPTO, "is not the stock"),
                                ("payload changed", f"{LIB}/libssl.so.1.1", "does not hold the packaged")):
            p = r.path(rel)
            orig = open(p, "rb").read()
            open(p, "ab").write(b"\0")
            o = boot()
            rep.check("gate: " + label, "result=stock" in o and why in o and "pending=no" in o, o)
            open(p, "wb").write(orig)
        r.env["TEST_MOUNT_FAIL"] = "/usr/lib/libssl.so.1.1"
        o = boot()
        del r.env["TEST_MOUNT_FAIL"]
        rep.check("a failed second bind undoes the first, no pending", "result=stock" in o and "bind of" in o
                  and stock() and "pending=no" in o and "umount /usr/lib/libcrypto.so.1.1" in calls(r), o + calls(r))
        o = boot()
        rc, o = r.sh("/etc/init.d/libopenssl1.1-upgrade state")
        rep.check("state: read-only report", "/usr/lib/libssl.so.1.1: OpenSSL 1.1.1zj-jz3, bound" in o
                  and "processes mapping the pair bound at boot: 0" in o and "differs" not in o, o)
    finally:
        r.close()
    return rep.done()


if __name__ == "__main__":
    sys.exit(main())
