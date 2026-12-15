#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Offline test of dropbear-upgrade with each firmware's own opkg, BusyBox ash and /etc/rc.common (../pkgroot.py).

- package: control (pins), conffile, the built binary's pin, a reproducible ipk with the expected members; the
  packaged program runs under qemu-arm;
- opkg: the kernel and dropbear pins, preinst refusals, install with the live switch, upgrade (also after a revert and
  when the apply is held), remove back to the byte-identical stock root, an offline-root (image) install, MR22.1;
- the boot hook and the health check with stubs for mount/umount/start-stop-daemon/ubus/dbclient, the dropbear init
  script and a fixture /proc: bind at boot, confirm, an unconfirmed boot and a crash or watchdog reboot counted, the soak, every
  gate, fail-safe marks that can't be written, an unhealthy start or a service procd gave up on reverted to stock, a
  disabled service left alone.
Usage: run.py --rootfs MR21.1-ROOTFS [--rootfs22 MR22.1-ROOTFS] [--pkg packages/dropbear-upgrade]
"""
import argparse, os, re, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import pkgroot

NAME, SVC = "dropbear-upgrade", "dropbear"
TARGET, LIB = "usr/sbin/" + SVC, "usr/lib/" + NAME
INIT, CONF, VAR = "etc/init.d/" + NAME, "etc/config/" + NAME, "etc/" + NAME
HOOK = "etc/rc.d/S18" + NAME
ENVP = "DROPBEAR_UPGRADE"
STOCK_BIN = "acda60071d52926b099cf016f1a844ac0a45a436ba59a86a7ce5efb0d820256b"
STOCK_PKG = "2019.78-4"
PINS = ("dd8ba54e40bfed7fbfc03841eba8fcc5", "7ccab18b461e7dbcd98a4827bd1f494a")
CTL = "/etc/init.d/" + NAME

STUBS = {
    # mount -o bind SRC TGT: copy SRC over TGT (the original kept as TGT.test-orig) and record it in the fixture mounts
    "mount": """#!/bin/sh
[ "$1" = -o ] && [ "$2" = bind ] || { echo "stub mount: unexpected $*" >&2; exit 2; }
[ -n "${TEST_MOUNT_FAIL:-}" ] && exit 32
cp -p "$4" "$4.test-orig" && cp "$3" "$4" && echo "test $4 none rw,bind 0 0" >>"$@P@_PROC/mounts"
echo "mount $3 $4" >>/tmp/w/calls.log
""",
    # a running program keeps its mount busy: only umount -l works, as on the router
    "umount": """#!/bin/sh
[ "$1" = -l ] || { echo "umount: can't unmount $1: Device or resource busy" >&2; exit 1; }
shift
[ -f "$1.test-orig" ] && mv "$1.test-orig" "$1"
grep -v " $1 " "$@P@_PROC/mounts" >"$@P@_PROC/mounts.n"; mv "$@P@_PROC/mounts.n" "$@P@_PROC/mounts"
echo "umount $1" >>/tmp/w/calls.log
""",
    "start-stop-daemon": "#!/bin/sh\necho \"ssd $*\" >>/tmp/w/calls.log\n",
    "svc-init": "#!/bin/sh\n[ \"$1\" = enabled ] && { [ ! -e /tmp/w/svc_disabled ]; exit $?; }\n"
                "echo \"svc $*\" >>/tmp/w/calls.log\nexit 0\n",
    "ubus": "#!/bin/sh\n[ \"$3 $4 $5\" = 'call service list' ] && { cat /tmp/w/service.json 2>/dev/null; exit 0; }\n",
    # stands in for /usr/bin/dbclient (timeout 20 /usr/bin/dbclient ... -p PORT NAME@HOST true)
    "timeout": "#!/bin/sh\nshift\n[ \"$1\" = /usr/bin/dbclient ] || exec \"$@\"\necho \"dbclient $7 $8\" >>/tmp/w/calls.log\n"
               "cat /tmp/w/answer >&2\nexit 1\n",
}
ENV = {"PATH": "/tmp/w/stub:/usr/sbin:/usr/bin:/sbin:/bin", ENVP + "_PROC": "/tmp/w/proc", ENVP + "_RUN": "/tmp/w/run",
       ENVP + "_INIT": "/tmp/w/stub/svc-init", ENVP + "_WATCH_SLEEP": "0", ENVP + "_WATCH_ROUNDS": "2"}
INSTANCES = '{ "dropbear": { "instances": { %s } } }'
UP = '"instance%d": { "running": true, "pid": %d, "command": [ "/usr/sbin/dropbear" ] }'
DOWN = '"instance2": { "command": [ "/usr/sbin/dropbear" ], "running": false }'
RUNNING = INSTANCES % (UP % (1, 101) + ", " + UP % (2, 102))
STOPPED = INSTANCES % (UP % (1, 101) + ", " + DOWN)
ANSWER = "dbclient: Connection to x exited: No auth methods could be used.\n"


def proc_fixture(r, uptime="200.00 300.00", release="4.1.52\n"):
    d = os.path.join(r.work, "proc")
    os.makedirs(os.path.join(d, "sys/kernel"), exist_ok=True)
    open(os.path.join(d, "sys/kernel/osrelease"), "w").write(release)
    open(os.path.join(d, "uptime"), "w").write(uptime + "\n")
    open(os.path.join(d, "mounts"), "w").write("/dev/root /rom squashfs ro 0 0\n")


def new_root(rootfs, status_edit=None):
    r = pkgroot.Root(rootfs, status_edit)
    os.makedirs(r.path("rom/usr/sbin"), exist_ok=True)
    with open(r.path(TARGET), "rb") as src, open(r.path("rom/" + TARGET), "wb") as dst:
        dst.write(src.read())
    os.chmod(r.path("rom/" + TARGET), 0o755)
    for n, body in STUBS.items():
        r.write("stub/" + n, body.replace("@P@", ENVP), 0o755)
    proc_fixture(r)
    r.env = dict(ENV)
    return r


def calls(r, clear=False):
    p = os.path.join(r.work, "calls.log")
    if clear:
        open(p, "w").close()
    return open(p).read() if os.path.exists(p) else ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rootfs", required=True)
    ap.add_argument("--rootfs22")
    ap.add_argument("--pkg", default=os.path.join(pkgroot.REPO, "packages", NAME))
    a = ap.parse_args()
    rep = pkgroot.Report(NAME)
    pf = lambda rel: os.path.join(a.pkg, rel)
    control = open(pf("control")).read()
    rep.check("control: both kernel pins and the stock version", all(p in control for p in PINS)
              and f"Depends: {SVC} (= {STOCK_PKG}), kernel (= " in control)
    rep.check("conffile", open(pf("conffiles")).read() == "/" + CONF + "\n")
    init_text = open(pf("root/" + INIT)).read()
    new_bin = re.search(r"^NEW_BIN=([0-9a-f]{64})$", init_text, re.M).group(1)
    build = open(os.path.join(pkgroot.REPO, "scripts/build-dropbear.py")).read()
    if not os.path.isfile(pf(f"root/{LIB}/{SVC}")):
        rep.check("binary not staged (scripts/build-dropbear.py ... --install)", False)
        return rep.done()
    rep.check("staged binary, init script and build script name the same build",
              pkgroot.sha(pf(f"root/{LIB}/{SVC}")) == new_bin and f'"sha256": "{new_bin}"' in build)
    rep.check("init and preinst pin the stock hashes", all(h in init_text and h in open(pf("preinst")).read()
              for h in (STOCK_BIN, pkgroot.sha(os.path.join(a.rootfs, "etc/init.d", SVC)))))

    out = tempfile.mkdtemp(prefix=NAME + "-ipk-")
    ipk = pkgroot.build_ipk(a.pkg, out)
    version = re.search(r"^Version: (\S+)", control, re.M).group(1)
    members, _, cmembers = pkgroot.ipk_members(ipk)
    files = {n: m.mode for n, m in members.items() if m.isfile()}
    rep.check("ipk reproducible, its files and modes", os.path.basename(ipk) == f"{NAME}_{version}_arm_cortex-a9.ipk"
              and files == {"./" + INIT: 0o755, "./" + CONF: 0o644, f"./{LIB}/{SVC}": 0o755,
                            **pkgroot.licence_members(NAME)}, str(files))
    rep.check("control members", cmembers == [".", "./conffiles", "./control", "./postinst", "./postrm", "./preinst",
                                              "./prerm"], str(cmembers))
    ipk2 = pkgroot.build_ipk(a.pkg, out, version=version[:-1] + str(int(version[-1]) + 1))
    installed = lambda o: "Configuring " + NAME in o

    status = open(os.path.join(a.rootfs, "usr/lib/opkg/status")).read()
    kver = pkgroot.kernel_version(status)
    for label, edit in (("another kernel", lambda s: s.replace(kver, kver[:-32] + "0" * 32)),
                        ("another dropbear package", lambda s: s.replace(
                            f"Package: {SVC}\nVersion: {STOCK_PKG}", f"Package: {SVC}\nVersion: {STOCK_PKG}x"))):
        r = new_root(a.rootfs, edit)
        rc, o = r.opkg("install " + r.put(ipk))
        rep.check("refused: " + label, rc != 0 and not installed(o) and "Cannot satisfy" in o
                  and not os.path.exists(r.path(LIB)), o)
        r.close()
    for label, rel, why in (("a changed dropbear", TARGET, "is not the stock 20.3.c dropbear"),
                            ("a changed init script", "etc/init.d/" + SVC, "init script"),
                            ("a changed copy under /rom", "rom/" + TARGET, "/rom/usr/sbin/dropbear")):
        r = new_root(a.rootfs)
        open(r.path(rel), "ab").write(b"\0")
        rc, o = r.opkg("install " + r.put(ipk))
        rep.check("refused (preinst): " + label, rc != 0 and why in o and not os.path.exists(r.path(LIB))
                  and "mount" not in calls(r), o)
        r.close()

    # --- install, remove; then the upgrade cases
    for label, rootfs in (("MR21.1", a.rootfs), ("MR22.1", a.rootfs22)):
        if not rootfs:
            continue
        r = new_root(rootfs)
        base = r.snapshot()
        rc, o = r.opkg("install " + r.put(ipk))
        d = pkgroot.diff(base, r.snapshot())
        rep.check(label + " install: switched live; only the package's files, the hook, the marks and the bind",
                  rc == 0 and installed(o) and "dropbear 2026.95 runs" in o
                  and set(d) == {INIT, CONF, LIB, f"{LIB}/{SVC}", HOOK, VAR, VAR + "/pending", VAR + "/bound-boot",
                                 VAR + "/failed", TARGET, TARGET + ".test-orig"} | pkgroot.licence_paths(NAME)
                  and pkgroot.sha(r.path(TARGET)) == new_bin, o + str(sorted(d)))
        rep.check(label + " install: bind, then one restart, then the check", re.search(
            rf"mount /{LIB}/{SVC} /{TARGET}\nsvc restart\nssd .*check_boot", calls(r)), calls(r))
        rc, o = r.sh(f"/{TARGET} -V")
        rep.check(label + ": the packaged program runs", "Dropbear v2026.95" in o, o)
        rc, o = r.opkg("remove " + NAME)
        d = pkgroot.diff(base, r.snapshot())
        rep.check(label + " remove: unbound (busy mount), stock restarted, the root byte-identical", rc == 0 and d == {}
                  and calls(r).endswith(f"umount /{TARGET}\nsvc restart\n"), o + calls(r) + str(d))
        r.close()

    def upgraded(prep):
        r = new_root(a.rootfs)
        r.opkg("install " + r.put(ipk))
        r.sh(prep)
        calls(r, clear=True)
        rc, o = r.opkg("install " + r.put(ipk2))
        return r, rc == 0 and installed(o), o + calls(r), pkgroot.sha(r.path(TARGET))

    r, ok, o, h = upgraded("true")
    rep.check("upgrade: the old one unbound without a restart, the new one bound, one restart", ok and h == new_bin
              and o.count("svc restart") == 1 and re.search(rf"umount /{TARGET}\nmount /{LIB}/{SVC} /{TARGET}\nsvc restart", o), o)
    r.close()
    r, ok, o, h = upgraded(CTL + " revert")
    rep.check("upgrade after a revert: kept on stock", ok and h == STOCK_BIN and "reverted by hand" in o
              and "mount /" + LIB not in o, o)
    r.close()
    r, ok, o, h = upgraded(f"uci set {NAME}.main.enabled=0; uci commit {NAME}")
    rep.check("upgrade held (enabled 0): stock restarted, so the old program doesn't stay", ok and h == STOCK_BIN
              and "not applied" in o and re.search(rf"umount /{TARGET}\nsvc restart", o), o)
    r.close()

    r = new_root(a.rootfs)
    r.put(ipk)
    rc, o = r.offline_opkg(a.rootfs, "install /tmp/w/" + os.path.basename(ipk))
    off = os.path.join(r.work, "off")
    rep.check("offline root: files installed, nothing run", rc == 0 and os.path.isfile(os.path.join(off, LIB, SVC))
              and pkgroot.sha(os.path.join(off, TARGET)) == STOCK_BIN and "mount" not in calls(r), o)
    r.close()

    # --- boot hook and health check
    r = new_root(a.rootfs)
    r.opkg("install " + r.put(ipk))
    bound = lambda: pkgroot.sha(r.path(TARGET)) == new_bin
    has = lambda n: os.path.exists(r.path(f"{VAR}/{n}"))

    def ev():
        st = r.sh("cat /tmp/w/run/status /tmp/w/run/log 2>/dev/null")[1]
        p = r.path(VAR + "/failed")
        return st + "failed=%s pending=%s bound-boot=%s\n" % (open(p).read().strip() if os.path.isfile(p) else "",
                                                             has("pending"), has("bound-boot"))

    def unbound():
        if os.path.exists(r.path(TARGET + ".test-orig")):
            os.replace(r.path(TARGET + ".test-orig"), r.path(TARGET))

    def boot(cmd="boot", uci="", reason=None, **fx):
        """A boot: fresh /proc, /var/state and run dir, the bind gone, then the S18 hook (or CMD). REASON: the previous
        boot's reboot reason as S11warmboot leaves it."""
        unbound()
        proc_fixture(r, **fx)
        calls(r, clear=True)
        st = "rm -rf /var/state; mkdir -p /var/state; "
        if reason is not None:
            st += (f"uci -P /var/state set system.warmboot=warmboot; "
                   f"uci -P /var/state set system.warmboot.reboot={reason}; ")
        return r.sh("rm -rf /tmp/w/run; " + st + uci + CTL + " " + cmd)[1] + ev()

    def check(service=RUNNING, answer=ANSWER, exe2=None, up="200.00 300.00"):
        """One run of the detached check with its deadline passed: two dropbear instances, pids 101 and 102."""
        open(os.path.join(r.work, "proc/uptime"), "w").write(up + "\n")
        open(os.path.join(r.work, "service.json"), "w").write(service)
        open(os.path.join(r.work, "answer"), "w").write(answer)
        for pid, exe, listen in ((101, None, ("192.168.0.1:22", "fd00::1:22")), (102, exe2, ("2222",))):
            os.makedirs(os.path.join(r.work, f"proc/{pid}"), exist_ok=True)
            e = os.path.join(r.work, f"proc/{pid}/exe")
            if os.path.lexists(e):
                os.unlink(e)
            os.symlink(exe or f"/{LIB}/{SVC}", e)
            argv = ["/usr/sbin/dropbear", "-F", "-P", "/var/run/dropbear.1.pid", *[x for p in listen for x in ("-p", p)]]
            open(os.path.join(r.work, f"proc/{pid}/cmdline"), "w").write("\0".join(argv) + "\0")
        calls(r, clear=True)
        return r.sh(f"echo 0 >/tmp/w/run/deadline; uci set {NAME}.main.confirm_window=0; {CTL} check_boot")[1] + ev()

    reset = lambda: r.sh(CTL + " reset")
    setopt = lambda **kw: r.sh("".join(f"uci set {NAME}.main.{k}={v}; " for k, v in kw.items()) + f"uci commit {NAME}")

    rc, o = r.sh(CTL + " revert")
    rep.check("revert: unbound, stock restarted", "until '" + CTL + " apply'" in o and not bound() and has("reverted")
              and calls(r).endswith("svc restart\n"), o)
    reset()
    o = boot()
    rep.check("a revert lasts across a boot", "reverted by hand" in o and not bound() and "pending=False" in o, o)
    rc, o = r.sh(f"{CTL} apply; {CTL} state")
    rep.check("apply after a revert: bound, the revert cleared", bound() and "reverted=no" in o
              and "the packaged dropbear, bound" in o, o)
    rc, o = r.sh(CTL + " apply")
    rep.check("apply refuses while bound", rc != 0 and "already a mount point" in o, o)
    r.sh(CTL + " confirm")
    o = boot()
    rep.check("boot: bound before the service starts (no restart), pending, check started", "result=bound" in o and bound()
              and "pending=True bound-boot=True" in o and "check_boot" in calls(r) and "svc" not in calls(r), o + calls(r))
    o = check()
    rep.check("healthy: confirmed, in the soak; a key exchange with both instances", "result=confirmed" in o
              and "pending=False bound-boot=True" in o and bound() and "dbclient 22 dropbear-upgrade-check@192.168.0.1\n"
              "dbclient 2222 dropbear-upgrade-check@127.0.0.1\n" in calls(r), o + calls(r))
    o = boot(cmd="start")
    rep.check("start by hand changes nothing", "binds at boot" in o and not bound(), o)
    o = boot(reason=3)
    rep.check("an ordinary reboot of a confirmed boot is not counted", "result=bound" in o and "failed=0" in o, o)
    for reason, label in ((1, "crash"), (13, "watchdog")):
        check()
        o = boot(reason=reason)
        rep.check(f"a {label} reboot within the soak is counted: held on stock", "result=stock" in o and "failed=1" in o
                  and not bound(), o)
        o = boot()
        rep.check(f"... and on later boots ({label})", "failed attempt" in o and not bound(), o)
        reset()
        o = boot(reason=reason)
        rep.check(f"a {label} reboot of a boot on stock is not counted", "result=bound" in o and "failed=0" in o, o)
    o = boot()
    rep.check("an unconfirmed boot is counted: held on stock", "was not confirmed" in o and "failed=1" in o and not bound(), o)
    reset()

    for label, kw, why in (("procd stopped one instance", {"service": STOPPED}, "not running (stopped)"),
                           ("no answer from procd", {"service": ""}, "procd doesn't answer"),
                           ("one runs another program", {"exe2": "/rom/" + TARGET}, "pid 102) runs another program"),
                           ("no key exchange", {"answer": "dbclient: Connection refused\n"}, "on 192.168.0.1 22")):
        boot()
        o = check(**kw)
        rep.check(f"unhealthy ({label}): unbound, stock restarted, counted", "result=reverted" in o and why in o
                  and "failed=1" in o and not bound() and calls(r).endswith(f"umount /{TARGET}\nsvc restart\n"), o + calls(r))
        reset()
    boot()
    check()
    r.env[ENVP + "_WATCH_ROUNDS"] = "1"
    o = check(service=STOPPED)
    rep.check("after the confirmation, one sample of a stopped service doesn't revert", bound(), o)
    r.env[ENVP + "_WATCH_ROUNDS"] = "2"
    o = check(service=STOPPED)
    rep.check("... two do", "stopped respawning" in o and "failed=1" in o and not bound(), o)
    reset()

    open(os.path.join(r.work, "svc_disabled"), "w").close()
    r.sh(CTL + " revert")
    calls(r, clear=True)
    r.sh(CTL + " apply")
    o = check(service="{}")
    rep.check("a disabled dropbear service: bound, not started, not judged", bound() and "result=confirmed" in o
              and "svc restart" not in calls(r), o + calls(r))
    os.unlink(os.path.join(r.work, "svc_disabled"))

    boot()
    o = check(service="{}", answer="")
    rep.check("SSH turned off in /etc/config/dropbear (no instance): confirmed, nothing judged", "result=confirmed" in o
              and "dbclient" not in calls(r), o)

    boot()
    check(service="{}")  # (writes the service's answer and the deadline)
    r.sh(f"touch /{VAR}/pending; uci set {NAME}.main.confirm_window=300; {CTL} check_boot & sleep 3")
    o = ev()
    rep.check("... but only at the end of the window: until then it waits for an instance", "pending=True" in o and bound(), o)
    r.sh(CTL + " confirm")

    setopt(soak=100, max_failed=2)
    r.sh(f"echo 1 >/{VAR}/failed")
    boot()
    check()
    o = boot(reason=3)
    rep.check("the confirmation keeps the failed count", "failed=1" in o, o)
    o = check(up="400.00 500.00")
    o2 = check(up="400.00 500.00")
    rep.check("soaked: the count cleared, the window closed", "soaked" in o + o2 and "failed=0" in o2
              and "bound-boot=False" in o2, o + o2)
    o = boot(reason=1)
    rep.check("a crash reboot after the soak is not counted", "result=bound" in o and "failed=0" in o, o)
    setopt(soak=3600, max_failed=1)
    check()

    r.sh(f"rm -f /{VAR}/failed; mkdir /{VAR}/failed")
    o = boot(reason=1)
    rep.check("a count that can't be written: no bind, kept as a pending mark", "cannot record" in o and "pending=True" in o
              and not bound(), o)
    r.sh(f"rm -rf /{VAR}; : >/{VAR}")
    o = boot()
    rep.check("marks that can't be written: no bind", "cannot write the fail-safe marks" in o and not bound(), o)
    r.sh(f"rm -f /{VAR}")

    for label, fx, uci, why in (("disabled", {}, f"uci set {NAME}.main.enabled=0; ", "disabled"),
                                ("kernel release", {"release": "4.19.151\n"}, "", "kernel release")):
        o = boot(uci=uci, **fx)
        rep.check("gate: " + label, "result=stock" in o and why in o and not bound() and "pending=False" in o, o)
    for label, rel, why in (("stock binary changed", TARGET, "is not the stock"),
                            ("copy under /rom changed", "rom/" + TARGET, "/rom/" + TARGET),
                            ("init script changed", "etc/init.d/" + SVC, "init script"),
                            ("payload changed", f"{LIB}/{SVC}", "is not the packaged")):
        unbound()
        p = r.path(rel)
        orig = open(p, "rb").read()
        open(p, "ab").write(b"\0")
        o = boot()
        rep.check("gate: " + label, "result=stock" in o and why in o and "pending=False" in o, o)
        open(p, "wb").write(orig)
    r.env["TEST_MOUNT_FAIL"] = "1"
    o = boot()
    del r.env["TEST_MOUNT_FAIL"]
    rep.check("a failed bind is undone, no marks left", "bind over" in o and "pending=False bound-boot=False" in o
              and not bound(), o)
    r.close()
    return rep.done()


if __name__ == "__main__":
    sys.exit(main())
