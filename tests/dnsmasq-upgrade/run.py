#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Offline test of dnsmasq-upgrade with each firmware's own opkg, BusyBox ash and /etc/rc.common (../pkgroot.py).

- package: control (pins), conffile, the built binary's pin, a reproducible ipk with the expected members;
- opkg: the kernel pin (as-is accepted on MR21.1 and MR22.1, any other kernel refused), dnsmasq-full 2.83-1 required,
  preinst refusals (non-stock dnsmasq, dnsrule, sticky_servers, dnsset), install with the live switch, upgrade to a
  higher version, remove back to the byte-identical stock root, and an offline-root (image) install;
- the wrapper with the real binaries under qemu-arm (2.93 = the package's, 2.83 = the stock one under /rom): which
  binary each instance gets and why, the ubus owner, the configuration copy without enable-ubus;
- the boot hook and the health check with stubs for mount/umount/start-stop-daemon/nslookup/ubus, the dnsmasq init
  script and a fixture /proc: bind at boot, confirm, an unconfirmed boot counted and held, a crash or watchdog reboot
  of a bound boot counted (the firmware's reboot reason, also after the confirmation), reset, every gate, fail-safe
  marks that can't be written, a revert that lasts across boots and upgrades until apply, start by hand changing
  nothing, and an unhealthy start reverted to stock.
Usage: run.py --rootfs MR21.1-ROOTFS [--rootfs22 MR22.1-ROOTFS] [--pkg packages/dnsmasq-upgrade]
"""
import argparse, os, re, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import pkgroot

REPO = pkgroot.REPO
NAME = "dnsmasq-upgrade"
TARGET = "usr/sbin/dnsmasq"
LIB = "usr/lib/dnsmasq-upgrade"
INIT, CONF = "etc/init.d/dnsmasq-upgrade", "etc/config/dnsmasq-upgrade"
STOCK_BIN = "83d1451c783793e420d077f847360119325e8284c2f671c45f69afb4dda3bf01"
NEW_BIN = "bc4bfb2f33404684cb46b02e3b45276d6a2a6f9718f4058004ff3acc6ef058d2"
PINS = ("dd8ba54e40bfed7fbfc03841eba8fcc5", "7ccab18b461e7dbcd98a4827bd1f494a")

STUBS = {
    # mount -o bind SRC TGT: copy SRC over TGT (the original kept as TGT.test-orig) and record it in the fixture mounts
    "mount": """#!/bin/sh
[ "$1" = -o ] && [ "$2" = bind ] || { echo "stub mount: unexpected $*" >&2; exit 2; }
[ -n "${TEST_MOUNT_FAIL:-}" ] && exit 32
cp -p "$4" "$4.test-orig" && cp "$3" "$4" && echo "test $4 none rw,bind 0 0" >>"$DNSMASQ_UPGRADE_PROC/mounts"
echo "mount $3 $4" >>/tmp/w/calls.log
""",
    "umount": """#!/bin/sh
[ "$1" = -l ] && shift
[ -f "$1.test-orig" ] && mv "$1.test-orig" "$1"
grep -v " $1 " "$DNSMASQ_UPGRADE_PROC/mounts" >"$DNSMASQ_UPGRADE_PROC/mounts.n"; mv "$DNSMASQ_UPGRADE_PROC/mounts.n" "$DNSMASQ_UPGRADE_PROC/mounts"
echo "umount $1" >>/tmp/w/calls.log
""",
    "start-stop-daemon": "#!/bin/sh\necho \"ssd $*\" >>/tmp/w/calls.log\n",
    "dnsmasq-init": "#!/bin/sh\necho \"dnsmasq $*\" >>/tmp/w/calls.log\nexit 0\n",
    "nslookup": "#!/bin/sh\n[ -e /tmp/w/dns_ok ]\n",
    "ubus": "#!/bin/sh\n[ \"$3 $4 $5\" = 'call service list' ] && { cat /tmp/w/service.json 2>/dev/null; exit 0; }\n"
            "[ -e /tmp/w/ubus_ok ]\n",
}
ENV = {"PATH": "/tmp/w/stub:/usr/sbin:/usr/bin:/sbin:/bin", "DNSMASQ_UPGRADE_PROC": "/tmp/w/proc",
       "DNSMASQ_UPGRADE_RUN": "/tmp/w/run", "DNSMASQ_UPGRADE_INIT": "/tmp/w/stub/dnsmasq-init",
       "DNSMASQ_UPGRADE_WATCH_SLEEP": "0", "DNSMASQ_UPGRADE_WATCH_ROUNDS": "2"}

# The stock init script's output for the stock UCI (main, guest), as generated under qemu.
CONF_COMMON = """conf-file=/etc/dnsmasq.conf
dhcp-authoritative
domain-needed
strict-order
localise-queries
read-ethers
enable-ubus
expand-hosts
bind-dynamic
domain=modem
server=/lan/
{ifaces}dhcp-leasefile=/tmp/dhcp.leases
dhcp-script=/usr/lib/dnsmasq/dhcp-script.sh
script-arp
resolv-file={resolv}
dhcp-broadcast=tag:needs-broadcast
addn-hosts=/tmp/hosts
conf-dir=/tmp/dnsmasq.d
user=dnsmasq
group=dnsmasq


dhcp-ignore-names=tag:dhcp_bogus_hostname
conf-file=/usr/share/dnsmasq/dhcpbogushostname.conf


bogus-priv
conf-file=/usr/share/dnsmasq/rfc6761.conf
{ranges}no-dhcp-interface=eth4
"""
CONFS = {
    "main": CONF_COMMON.format(ifaces="interface=br-lan\n", resolv="/tmp/resolv.conf.auto",
                               ranges="dhcp-range=set:lan,192.168.0.2,192.168.0.254,255.255.255.0,1d\n"),
    "guest": CONF_COMMON.format(ifaces="interface=wl0_1\ninterface=wl1_1\nexcept-interface=loopback\n",
                                resolv="/tmp/resolv.conf.d/resolv.conf.auto",
                                ranges="dhcp-range=set:Guest1,192.168.2.1,192.168.2.125,255.255.255.128,1d\n"
                                       "dhcp-range=set:Guest1_5GHz,192.168.2.129,192.168.2.253,255.255.255.128,1d\n"),
}
CONFS["lan2"] = CONFS["main"].replace("interface=br-lan", "interface=br-lan2").replace(
    "set:lan,192.168.0.2,192.168.0.254", "set:lan2,192.168.5.2,192.168.5.254")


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
        r.write("stub/" + n, body, 0o755)
    for n, text in CONFS.items():
        r.write("conf." + n, text)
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
    rep.check("control: both kernel pins and dnsmasq-full 2.83-1",
              all(p in control for p in PINS) and "Depends: dnsmasq-full (= 2.83-1), kernel (= " in control)
    rep.check("conffile", open(pf("conffiles")).read() == "/" + CONF + "\n")
    if not os.path.isfile(pf("root/" + LIB + "/dnsmasq")):
        rep.check("binary not staged (scripts/build-dnsmasq.py ... --install)", False)
        return rep.done()
    rep.check("staged binary is the pinned dnsmasq 2.93", pkgroot.sha(pf("root/" + LIB + "/dnsmasq")) == NEW_BIN)
    init_text = open(pf("root/" + INIT)).read()
    rep.check("init pins the same hashes", STOCK_BIN in init_text and NEW_BIN in init_text
              and STOCK_BIN in open(pf("preinst")).read())

    out = tempfile.mkdtemp(prefix="dnsmasq-upgrade-ipk-")
    ipk = pkgroot.build_ipk(a.pkg, out)
    version = re.search(r"^Version: (\S+)", control, re.M).group(1)
    members, ctl, cmembers = pkgroot.ipk_members(ipk)
    rep.check("ipk reproducible and named", os.path.basename(ipk) == f"{NAME}_{version}_arm_cortex-a9.ipk", ipk)
    files = {n: m.mode for n, m in members.items() if m.isfile()}
    rep.check("ipk files and modes", files == {"./" + INIT: 0o755, "./" + CONF: 0o644, "./" + LIB + "/dnsmasq": 0o755,
                                               "./" + LIB + "/dnsmasq.sh": 0o755, **pkgroot.licence_members(NAME)},
              str(files))
    rep.check("control members", cmembers == [".", "./conffiles", "./control", "./postinst", "./postrm", "./preinst",
                                              "./prerm"], str(cmembers))
    ipk2 = pkgroot.build_ipk(a.pkg, out, version=version[:-1] + str(int(version[-1]) + 1))

    def installed(o):
        return "Configuring " + NAME in o

    # --- kernel pin, dnsmasq-full version, MR22.1
    status = open(os.path.join(a.rootfs, "usr/lib/opkg/status")).read()
    kver = pkgroot.kernel_version(status)
    rep.check("MR21.1 rootfs kernel is a pin", any(kver.endswith(p) for p in PINS), kver)
    for label, edit in (("fake kernel", lambda s: s.replace(kver, kver[:-32] + "0" * 32)),
                        ("dnsmasq-full 2.83-2", lambda s: s.replace("Package: dnsmasq-full\nVersion: 2.83-1",
                                                                    "Package: dnsmasq-full\nVersion: 2.83-2"))):
        r = new_root(a.rootfs, edit)
        try:
            rc, o = r.opkg("install " + r.put(ipk))
            rep.check("refused: " + label, rc != 0 and not installed(o) and "Cannot satisfy" in o
                      and not os.path.exists(r.path(LIB)), o)
        finally:
            r.close()

    # --- install (live switch), wrapper decisions, remove back to stock
    r = new_root(a.rootfs)
    try:
        base = r.snapshot()
        rc, o = r.opkg("install " + r.put(ipk))
        rep.check("install: accepted, switched live", rc == 0 and installed(o) and "dnsmasq 2.93 runs" in o, o)
        d = pkgroot.diff(base, r.snapshot())
        rep.check("install: package files, S18 hook, pending mark, the wrapper bound",
                  set(d) == {INIT, CONF, LIB, LIB + "/dnsmasq", LIB + "/dnsmasq.sh", "etc/rc.d/S18dnsmasq-upgrade",
                             "etc/dnsmasq-upgrade", "etc/dnsmasq-upgrade/pending", "etc/dnsmasq-upgrade/bound-boot", "etc/dnsmasq-upgrade/failed", TARGET, TARGET + ".test-orig"} | pkgroot.licence_paths(NAME)
                  and pkgroot.sha(r.path(TARGET)) == pkgroot.sha(r.path(LIB + "/dnsmasq.sh")), str(sorted(d)))
        c = calls(r)
        rep.check("install: bind, then one dnsmasq restart, then the check", re.search(
            r"mount /usr/lib/dnsmasq-upgrade/dnsmasq.sh /usr/sbin/dnsmasq\ndnsmasq restart\nssd .*check_boot", c), c)

        def run(conf, uci="", extra="", args=None):
            """Start one instance through the bound wrapper (stock-style arguments + --test, so the exec'd binary
            only checks the configuration); returns (rc, output, instance record)."""
            r.sh("rm -f /tmp/w/run/instance.*")
            name = conf.split(":")[0]
            src = conf.split(":")[-1]
            argv = args or f"-C /var/etc/dnsmasq.conf.{name} -k -x /var/run/dnsmasq/dnsmasq.{name}.pid --test"
            rc, o = r.sh(f"mkdir -p /tmp/dnsmasq.d /var/etc /tmp/resolv.conf.d; cp /tmp/w/conf.{src} "
                         f"/var/etc/dnsmasq.conf.{name}; {extra} {uci} /usr/sbin/dnsmasq {argv}; echo rc=$?")
            rec = os.path.join(r.work, f"run/instance.{name}")
            return rc, o, (open(rec).read() if os.path.exists(rec) else "")

        rc, o, rec = run("main")
        rep.check("wrapper: main (ubus owner) -> 2.93, configuration unchanged",
                  "binary=2.93\nconf=/var/etc/dnsmasq.conf.main\nnote=\n" == rec and "syntax check OK" in o
                  and "rc=0" in o, o + rec)
        rc, o, rec = run("guest")
        copy = os.path.join(r.work, "run/dnsmasq.conf.guest")
        rep.check("wrapper: guest -> 2.93 from a copy without enable-ubus (owner main)",
                  "binary=2.93\nconf=/tmp/w/run/dnsmasq.conf.guest\nnote=ubus object left to main\n" == rec
                  and "rc=0" in o and os.path.exists(copy)
                  and open(copy).read() == CONFS["guest"].replace("enable-ubus\n", ""), o + rec)
        rc, o, rec = run("guest", args="--conf-file=/var/etc/dnsmasq.conf.guest -k --test")
        rep.check("wrapper: --conf-file= form handled the same", "conf=/tmp/w/run/dnsmasq.conf.guest" in rec
                  and "rc=0" in o, o + rec)
        rc, o, rec = run("guest", uci="uci set dhcp.main.ubus=0;")
        rep.check("wrapper: dhcp.main.ubus=0 -> guest owns the object (configuration unchanged)",
                  "binary=2.93\nconf=/var/etc/dnsmasq.conf.guest\nnote=\n" == rec, o + rec)
        rc, o, rec = run("guest", uci="uci set dhcp.main.disabled=1;")
        rep.check("wrapper: main disabled -> guest owns the object", "conf=/var/etc/dnsmasq.conf.guest\n" in rec, o + rec)
        rc, o, rec = run("lan2", uci="uci set dhcp.lan2=dnsmasq;")
        rep.check("wrapper: a third instance (tch-gui-unhide's added LAN) runs without enable-ubus",
                  "binary=2.93\nconf=/tmp/w/run/dnsmasq.conf.lan2\nnote=ubus object left to main\n" == rec
                  and "rc=0" in o, o + rec)
        for label, line in (("dns-filter (dhcp.dnsrule)", "dns-filter=voip,example.com,any/0xff,copy"),
                            ("sticky-servers", "sticky-servers")):
            r.write("conf.mainx", CONFS["main"] + line + "\n")
            rc, o, rec = run("main:mainx")
            rep.check("wrapper: " + label + " -> stock 2.83", rec.startswith("binary=stock\n")
                      and "dns-filter or sticky-servers" in rec and "syntax check OK" in o and "rc=0" in o, o + rec)
        rc, o, rec = run("main", uci="touch /etc/config/network; uci set network.lan=interface; "
                         "uci set network.lan.dnsset=voip;")
        r.sh("rm -f /etc/config/network")
        rep.check("wrapper: an interface with dnsset -> stock 2.83", rec.startswith("binary=stock\n")
                  and "dnsset" in rec, o + rec)
        rc, o, rec = run("main", extra="printf 'nameserver 192.0.2.1\\t# dnsset:voip\\n' > /tmp/resolv.conf.auto;")
        rep.check("wrapper: dnsset-tagged resolv.conf servers -> stock 2.83", rec.startswith("binary=stock\n")
                  and "dnsset-tagged" in rec, o + rec)
        r.write("conf.guestx", CONFS["guest"] + "sticky-servers\n")
        rc, o, rec = run("guest:guestx")
        rep.check("wrapper: a non-owner kept on stock 2.83 runs without enable-ubus too (it can't take main's object)",
                  "binary=stock\nconf=/tmp/w/run/dnsmasq.conf.guest\nnote=dns-filter or sticky-servers in the configuration;"
                  " ubus object left to main\n" == rec and "rc=0" in o and "syntax check OK" in o
                  and open(copy).read() == (CONFS["guest"] + "sticky-servers\n").replace("enable-ubus\n", ""), o + rec)
        r.write("conf.guestbad", CONFS["guest"] + "no-such-option-in-any-dnsmasq\n")
        rc, o, rec = run("guest:guestbad")
        rep.check("wrapper: a non-owner that 2.93 refuses -> stock 2.83 from the copy without enable-ubus",
                  rec.startswith("binary=stock\nconf=/tmp/w/run/dnsmasq.conf.guest\nnote=dnsmasq 2.93 refuses")
                  and "ubus object left to main" in rec, o + rec)
        rc, o, rec = run("guest", extra="mkdir -p /tmp/w/run/dnsmasq.conf.guest.tmp;")
        r.sh("rm -rf /tmp/w/run/dnsmasq.conf.guest.tmp")
        rep.check("wrapper: a non-owner whose copy can't be written runs stock, recorded as stock-ubus (the check reverts)",
                  rec.startswith("binary=stock-ubus\n") and "rc=0" in o, o + rec)
        # uncommitted uci changes live in the fixture's /tmp, fresh for each shell: name and start in one
        anon_uci = "uci set dhcp.main.disabled=1; uci set dhcp.guest.disabled=1; uci add dhcp dnsmasq >/dev/null;"
        rc, o = r.sh(anon_uci + " uci -X show dhcp | sed -n 's/^dhcp\\.\\(cfg[0-9a-f]*\\)=dnsmasq$/\\1/p'")
        anon = o.strip().splitlines()[-1] if o.strip() else "none"
        r.write("conf." + anon, CONFS["lan2"])
        rc, o, rec = run(anon, uci=anon_uci)
        rep.check("wrapper: an anonymous dnsmasq section is the owner by its real name (" + anon + ")",
                  anon.startswith("cfg") and f"binary=2.93\nconf=/var/etc/dnsmasq.conf.{anon}\nnote=\n" == rec, o + rec)
        r.write("conf.mainbad", CONFS["main"] + "no-such-option-in-any-dnsmasq\n")
        rc, o, rec = run("main:mainbad")
        rep.check("wrapper: a configuration 2.93 refuses -> stock 2.83",
                  "binary=stock\nconf=/var/etc/dnsmasq.conf.main\nnote=dnsmasq 2.93 refuses the configuration (--test)\n"
                  == rec, o + rec)
        rc, o = r.sh("/usr/sbin/dnsmasq --version | head -n 2")
        rep.check("wrapper: the init's --version probe gets 2.93 (same feature words as stock)",
                  "Dnsmasq version 2.93" in o and "no-DHCPv6" in o, o)

        rc, o = r.opkg("remove " + NAME)
        rep.check("remove: unbound, dnsmasq restarted on stock, hook gone", rc == 0 and
                  calls(r).rstrip().endswith("umount /usr/sbin/dnsmasq\ndnsmasq enabled\ndnsmasq restart"), o + calls(r))
        d = pkgroot.diff(base, r.snapshot())
        rep.check("remove: root byte-identical to stock", d == {} and pkgroot.sha(r.path(TARGET)) == STOCK_BIN, str(d))
    finally:
        r.close()

    # --- upgrade
    r = new_root(a.rootfs)
    try:
        base = r.snapshot()
        r.opkg("install " + r.put(ipk))
        open(os.path.join(r.work, "calls.log"), "w").close()
        rc, o = r.opkg("install " + r.put(ipk2))
        c = calls(r)
        rep.check("upgrade: old prerm unbinds without a restart, new postinst binds and restarts once",
                  rc == 0 and installed(o) and c.count("dnsmasq restart") == 1 and re.search(
                      r"umount /usr/sbin/dnsmasq\n(.*\n)*mount /usr/lib/dnsmasq-upgrade/dnsmasq.sh /usr/sbin/dnsmasq\n"
                      r"dnsmasq restart", c) and pkgroot.sha(r.path(TARGET)) == pkgroot.sha(r.path(LIB + "/dnsmasq.sh")),
                  o + c)
        rc, o = r.opkg("remove " + NAME)
        rep.check("upgrade then remove: stock", rc == 0 and pkgroot.diff(base, r.snapshot()) == {},
                  str(pkgroot.diff(base, r.snapshot())))
    finally:
        r.close()

    # an upgrade keeps a revert by hand; an upgrade whose apply is held restarts dnsmasq on stock
    r = new_root(a.rootfs)
    try:
        r.opkg("install " + r.put(ipk))
        r.sh("/etc/init.d/dnsmasq-upgrade revert")
        open(os.path.join(r.work, "calls.log"), "w").close()
        rc, o = r.opkg("install " + r.put(ipk2))
        rep.check("upgrade after a revert: kept on stock, nothing bound", rc == 0 and installed(o)
                  and "reverted by hand" in o and "mount " not in calls(r)
                  and pkgroot.sha(r.path(TARGET)) == STOCK_BIN, o + calls(r))
    finally:
        r.close()
    r = new_root(a.rootfs)
    try:
        r.opkg("install " + r.put(ipk))
        r.sh("uci set dnsmasq-upgrade.main.enabled=0; uci commit dnsmasq-upgrade")
        open(os.path.join(r.work, "calls.log"), "w").close()
        rc, o = r.opkg("install " + r.put(ipk2))
        c = calls(r)
        rep.check("upgrade held (enabled 0): the old 2.93 doesn't stay running, dnsmasq restarted on stock",
                  rc == 0 and installed(o) and "not applied" in o and re.search(
                      r"umount /usr/sbin/dnsmasq\n(.*\n)*dnsmasq restart", c) and "mount /usr/lib" not in c
                  and pkgroot.sha(r.path(TARGET)) == STOCK_BIN, o + c)
    finally:
        r.close()

    # --- preinst refusals
    cases = [
        ("non-stock /usr/sbin/dnsmasq", lambda r: open(r.path(TARGET), "ab").write(b"\0"), "not the stock 20.3.c dnsmasq"),
        ("a dhcp.dnsrule section", "uci set dhcp.voip=dnsrule; uci commit dhcp", "dnsrule"),
        ("sticky_servers", "uci set dhcp.main.sticky_servers=1; uci commit dhcp", "sticky_servers"),
        ("an interface with dnsset", "touch /etc/config/network; uci set network.lan=interface; "
         "uci set network.lan.dnsset=voip; uci commit network", "dnsset"),
    ]
    for label, prep, why in cases:
        r = new_root(a.rootfs)
        try:
            prep(r) if callable(prep) else r.sh(prep)
            rc, o = r.opkg("install " + r.put(ipk))
            rep.check("refused (preinst): " + label, rc != 0 and why in o and not os.path.exists(r.path(LIB))
                      and "mount" not in calls(r), o)
        finally:
            r.close()

    # --- MR22.1 rootfs
    if a.rootfs22:
        r = new_root(a.rootfs22)
        try:
            base = r.snapshot()
            rc, o = r.opkg("install " + r.put(ipk))
            ok = rc == 0 and installed(o) and "dnsmasq 2.93 runs" in o
            rc, o2 = r.opkg("remove " + NAME)
            rep.check("MR22.1: install (switched) and remove back to stock", ok and rc == 0
                      and pkgroot.diff(base, r.snapshot()) == {}, o + o2)
        finally:
            r.close()

    # --- offline root (image build)
    r = new_root(a.rootfs)
    try:
        r.put(ipk)
        rc, o = r.offline_opkg(a.rootfs, "install /tmp/w/" + os.path.basename(ipk))
        off = os.path.join(r.work, "off")
        rep.check("offline root: files installed, nothing run", rc == 0 and os.path.isfile(os.path.join(off, LIB, "dnsmasq"))
                  and pkgroot.sha(os.path.join(off, TARGET)) == STOCK_BIN and "mount" not in calls(r), o)
    finally:
        r.close()

    # --- boot hook and health check
    r = new_root(a.rootfs)
    try:
        r.opkg("install " + r.put(ipk))
        ev = lambda: r.sh("cat /tmp/w/run/status /tmp/w/run/log 2>/dev/null; echo failed=$(cat /etc/dnsmasq-upgrade/failed 2>/dev/null);"
                          " [ -e /etc/dnsmasq-upgrade/pending ] && echo pending=yes || echo pending=no;"
                          " [ -e /etc/dnsmasq-upgrade/bound-boot ] && echo bound-boot=yes || echo bound-boot=no")[1]
        bound = lambda: pkgroot.sha(r.path(TARGET)) == pkgroot.sha(r.path(LIB + "/dnsmasq.sh"))
        rc, o = r.sh("/etc/init.d/dnsmasq-upgrade revert; /etc/init.d/dnsmasq-upgrade reset")
        rep.check("revert: unbound, stock restarted, kept until apply", "until '/etc/init.d/dnsmasq-upgrade apply'" in o
                  and not bound() and "dnsmasq restart" in calls(r)
                  and os.path.exists(r.path("etc/dnsmasq-upgrade/reverted")), o + calls(r))

        def boot(cmd="boot", uci="", reason=None, **fx):
            """A boot: a fresh fixture /proc, /var/state and run dir, binds undone, then the S18 hook (or CMD).
            REASON: the previous boot's reboot reason as S11warmboot leaves it in /var/state."""
            if os.path.exists(r.path(TARGET + ".test-orig")):
                os.replace(r.path(TARGET + ".test-orig"), r.path(TARGET))
            proc_fixture(r, **fx)
            open(os.path.join(r.work, "calls.log"), "w").close()
            st = "rm -rf /var/state; mkdir -p /var/state; "
            if reason is not None:
                st += f"uci -P /var/state set system.warmboot=warmboot; uci -P /var/state set system.warmboot.reboot={reason}; "
            rc, o = r.sh("rm -rf /tmp/w/run; " + st + uci + "/etc/init.d/dnsmasq-upgrade " + cmd)
            return o + ev()

        o = boot()
        rep.check("a revert lasts across a boot", "result=stock" in o and "reverted by hand" in o and not bound()
                  and "pending=no" in o, o)
        rc, o = r.sh("/etc/init.d/dnsmasq-upgrade apply; /etc/init.d/dnsmasq-upgrade state")
        rep.check("apply after a revert: bound live, dnsmasq restarted, the revert cleared", bound()
                  and "reverted=no" in o and "dnsmasq restart" in calls(r), o)
        r.sh("/etc/init.d/dnsmasq-upgrade confirm")
        o = boot()
        rep.check("boot: bound at S18 (no dnsmasq restart), pending, check started", "result=bound" in o and bound()
                  and "pending=yes" in o and "bound-boot=yes" in o and "check_boot" in calls(r)
                  and "dnsmasq restart" not in calls(r), o)
        rc, o = r.sh("sleep 60 & p=$!; echo $p >/tmp/w/run/check.pid; mkdir -p /tmp/w/proc/$p; "
                     "echo '/bin/sh /etc/rc.common /etc/init.d/dnsmasq-upgrade check_boot' >/tmp/w/proc/$p/cmdline; "
                     "sleep 60 & q=$!; echo $q >/tmp/w/run/check.pid.other; "
                     "/etc/init.d/dnsmasq-upgrade unbind; kill -0 $p 2>/dev/null && echo check-alive || echo check-gone; "
                     "echo $q >/tmp/w/run/check.pid; /etc/init.d/dnsmasq-upgrade apply >/dev/null 2>&1; "
                     "/etc/init.d/dnsmasq-upgrade unbind; kill -0 $q 2>/dev/null && echo other-alive || echo other-gone; "
                     "kill $q; rm -rf /tmp/w/proc/$p")
        rep.check("unbind (prerm upgrade) stops a running check, and only a check (a stale check.pid)",
                  "check-gone" in o and "other-alive" in o and not bound(), o)
        o = boot(cmd="start")
        rep.check("start by hand changes nothing (binds at boot; apply switches)", "binds at boot" in o and "apply" in o
                  and not bound() and "mount " not in calls(r), o)
        r.sh("/etc/init.d/dnsmasq-upgrade reset")
        o = boot()

        def check(healthy, pid_exe="/usr/lib/dnsmasq-upgrade/dnsmasq", up="200.00 300.00", stock=(), stock_ubus=()):
            open(os.path.join(r.work, "proc/uptime"), "w").write(up + "\n")
            for n, ok in (("dns_ok", healthy), ("ubus_ok", healthy)):
                p = os.path.join(r.work, n)
                open(p, "w").close() if ok else (os.path.exists(p) and os.unlink(p))
            for pid, inst in ((101, "main"), (102, "guest")):
                d = os.path.join(r.work, f"proc/{pid}")
                os.makedirs(d, exist_ok=True)
                if os.path.lexists(d + "/exe"):
                    os.unlink(d + "/exe")
                os.symlink(pid_exe, d + "/exe")
                open(os.path.join(r.work, f"run/instance.{inst}"), "w").write(
                    "binary=stock-ubus\n" if inst in stock_ubus else "binary=stock\n" if inst in stock else "binary=2.93\n")
            open(os.path.join(r.work, "calls.log"), "w").close()
            rc, o = r.sh("mkdir -p /var/run/dnsmasq; echo 101 > /var/run/dnsmasq/dnsmasq.main.pid; "
                         "echo 102 > /var/run/dnsmasq/dnsmasq.guest.pid; echo 0 > /tmp/w/run/deadline; "
                         "uci set dnsmasq-upgrade.main.confirm_window=0; /etc/init.d/dnsmasq-upgrade check_boot")
            return o + ev()

        o = check(True)
        rep.check("check: healthy -> confirmed, still bound", "result=confirmed" in o and "pending=no" in o
                  and "failed=0" in o and bound() and "bound-boot=yes" in o, o)
        o = boot(reason=3)
        rep.check("a confirmed boot ended by an ordinary reboot (CLI) is not counted: binds again",
                  "result=bound" in o and "failed=0" in o and bound(), o)
        o = check(True)
        o = boot(reason=1)
        rep.check("a confirmed boot ended by a crash reboot (CRASH) is counted; max_failed 1 -> hold, stock",
                  "result=stock" in o and "crash or watchdog" in o and "failed=1" in o and "bound-boot=no" in o
                  and not bound(), o)
        r.sh("/etc/init.d/dnsmasq-upgrade reset")
        o = boot(reason=1)
        rep.check("a crash reboot of a boot that ran the stock dnsmasq is not counted",
                  "result=bound" in o and "failed=0" in o and bound(), o)
        o = check(True)
        o = boot(reason=13)
        rep.check("a watchdog reboot (WATCHDOG) of a bound boot is counted", "result=stock" in o and "failed=1" in o, o)
        r.sh("/etc/init.d/dnsmasq-upgrade reset")
        o = boot()
        o = check(True)
        os.makedirs(os.path.join(r.work, "proc/prozone"), exist_ok=True)
        # a proc file that reports size 0 but has content, as platform.ko's panic record
        r.sh("echo 0 >/tmp/w/proc/prozone/reboot; ln -s /proc/version /tmp/w/proc/prozone/panic")
        o = boot()
        r.sh("rm -rf /tmp/w/proc/prozone")
        rep.check("without warmboot's record: PWR with a kernel panic record (a size-0 proc file) counts as a crash",
                  "result=stock" in o and "crash or watchdog" in o and "failed=1" in o, o)
        r.sh("/etc/init.d/dnsmasq-upgrade reset")

        # M1: after the confirmation the check keeps watching procd's instances
        svc = os.path.join(r.work, "service.json")
        open(svc, "w").write('{ "dnsmasq": { "instances": { "main": { "running": false, "command": [ "/usr/sbin/dnsmasq" ] },'
                             ' "guest": { "running": true, "pid": 102 } } } }\n')
        o = boot()
        o = check(True)
        os.unlink(svc)
        rep.check("after the confirmation: procd stopped respawning an instance -> unbound, stock restarted, counted",
                  "result=reverted" in o and "procd stopped respawning dnsmasq instance(s) main" in o and "failed=1" in o
                  and not bound() and "dnsmasq restart" in calls(r), o + calls(r))
        r.sh("/etc/init.d/dnsmasq-upgrade reset")
        o = boot()
        o = check(True)
        rep.check("after the confirmation: all instances running -> still bound, in the soak", "result=confirmed" in o
                  and bound() and "bound-boot=yes" in o, o)
        open(svc, "w").write('{ "dnsmasq": { "instances": { "main": { "command": [ "x" ], "running": false } } } }\n')
        r.env["DNSMASQ_UPGRADE_WATCH_ROUNDS"] = "1"
        o = check(True)
        r.env["DNSMASQ_UPGRADE_WATCH_ROUNDS"] = "2"
        rep.check("one sample of a stopped instance (\"running\" not the first key) doesn't revert yet", bound()
                  and "result=confirmed" in o, o)
        o = check(True, stock=("main",))
        os.unlink(svc)
        rep.check("an instance procd gave up on that runs the stock 2.83 is not ours: still bound", bound()
                  and "result=confirmed" in o and "failed=0" in o, o)
        r.sh("echo 1 >/etc/dnsmasq-upgrade/failed; : >/etc/dnsmasq-upgrade/pending; /etc/init.d/dnsmasq-upgrade confirm")
        rc, st = r.sh("/etc/init.d/dnsmasq-upgrade state")
        rep.check("confirm by hand clears the pending mark only (the count clears after the soak)",
                  "failed=1 pending=no" in st, st)
        r.sh("echo 0 >/etc/dnsmasq-upgrade/failed")
        # M4: in the soak a confirmation doesn't clear the count (max_failed 2: two crash loops add up)
        r.sh("uci set dnsmasq-upgrade.main.max_failed=2; uci commit dnsmasq-upgrade")
        o = boot(reason=1)
        rep.check("max_failed 2: a crash reboot in the soak counted once, binds again", "result=bound" in o
                  and "failed=1" in o and bound(), o)
        o = check(True)
        rep.check("max_failed 2: the confirmation in the soak keeps the count", "result=confirmed" in o and "failed=1" in o, o)
        o = boot(reason=1)
        rep.check("max_failed 2: the second crash reboot after a confirmation holds", "result=stock" in o and "failed=2" in o
                  and not bound(), o)
        r.sh("uci set dnsmasq-upgrade.main.max_failed=1; uci commit dnsmasq-upgrade; /etc/init.d/dnsmasq-upgrade reset")
        # the soak: a bind that stays healthy `soak` seconds clears the count; a later crash reboot doesn't count
        r.sh("uci set dnsmasq-upgrade.main.soak=100; uci set dnsmasq-upgrade.main.max_failed=2; uci commit dnsmasq-upgrade; "
             "echo 1 >/etc/dnsmasq-upgrade/failed")
        o = boot()
        o = check(True)
        rep.check("before the soak (bound 0 s ago): the count stays", "failed=1" in o and "bound-boot=yes" in o, o)
        o = check(True, up="400.00 500.00")
        rc, st = r.sh("/etc/init.d/dnsmasq-upgrade state")
        rep.check("soaked (healthy 200 s after the bind, soak 100): count cleared, bound-boot gone", "soak=no" in st
                  and "failed=0" in st and "soaked" in o, o + st)
        o = boot(reason=1)
        rep.check("after the soak: a crash reboot of that boot is not counted", "result=bound" in o and "failed=0" in o
                  and bound(), o)
        # an unhealthy bind at the soak's end: the window closes, the count stays
        o = check(True)
        r.sh("echo 1 >/etc/dnsmasq-upgrade/failed")
        o = boot()
        o = check(True)
        o = check(False, up="400.00 500.00")
        rep.check("soak ended unhealthy: window closed (bound-boot gone), the count stays", "soak ended unhealthy" in o
                  and "bound-boot=no" in o and "failed=1" in o, o)
        # reset while bound keeps this boot's marks
        o = boot()
        rc, st = r.sh("/etc/init.d/dnsmasq-upgrade reset; /etc/init.d/dnsmasq-upgrade state")
        rep.check("reset while bound: count cleared, this boot's pending and soak marks kept", "failed=0 pending=yes" in st
                  and "soak=running" in st, st)
        r.sh("uci set dnsmasq-upgrade.main.soak=3600; uci set dnsmasq-upgrade.main.max_failed=1; uci commit dnsmasq-upgrade; "
             "/etc/init.d/dnsmasq-upgrade revert >/dev/null; /etc/init.d/dnsmasq-upgrade apply >/dev/null 2>&1; "
             "/etc/init.d/dnsmasq-upgrade revert >/dev/null; rm -f /etc/dnsmasq-upgrade/reverted; /etc/init.d/dnsmasq-upgrade reset")
        # a held boot drops the bound-boot mark (the missed mutant): its crash reboot is not ours
        o = boot()
        o = check(True)
        o = boot(uci="uci set dnsmasq-upgrade.main.enabled=0; ")
        o = boot(reason=1)
        rep.check("a crash reboot after a boot held by enabled 0 is not counted", "result=bound" in o and "failed=0" in o, o)
        o = check(True)
        # L2: a crash-type failure whose count can't be written keeps its evidence
        r.sh("rm -f /etc/dnsmasq-upgrade/failed; mkdir /etc/dnsmasq-upgrade/failed")
        o = boot(reason=1)
        r.sh("rm -rf /etc/dnsmasq-upgrade/failed; echo 0 >/etc/dnsmasq-upgrade/failed")
        rep.check("a crash-type failure with the count unwritable: no bind, kept as a pending mark",
                  "result=stock" in o and "cannot record" in o and "pending=yes" in o and not bound(), o)
        o = boot(reason=3)
        rep.check("... and the next boot counts it", "result=stock" in o and "failed=1" in o, o)
        r.sh("/etc/init.d/dnsmasq-upgrade reset")
        # L1: at the deadline, a count that can't be written keeps the pending mark
        o = boot()
        r.sh("rm -f /etc/dnsmasq-upgrade/failed; mkdir /etc/dnsmasq-upgrade/failed")
        o = check(False)
        r.sh("rm -rf /etc/dnsmasq-upgrade/failed; echo 0 >/etc/dnsmasq-upgrade/failed")
        rep.check("unhealthy at the deadline, count unwritable: reverted, the pending mark stays",
                  "result=reverted" in o and "pending=yes" in o and not bound(), o)
        r.sh("/etc/init.d/dnsmasq-upgrade reset")
        rc, o = r.sh("mv /etc/dnsmasq-upgrade /etc/dnsmasq-upgrade.t && : >/etc/dnsmasq-upgrade")
        o = boot()
        r.sh("rm -f /etc/dnsmasq-upgrade; mv /etc/dnsmasq-upgrade.t /etc/dnsmasq-upgrade")
        rep.check("fail-safe marks that can't be written (no $VAR): no bind", "result=stock" in o
                  and "cannot write the fail-safe marks" in o and not bound(), o)
        r.sh("rm -f /etc/dnsmasq-upgrade/failed; mkdir /etc/dnsmasq-upgrade/failed; : >/etc/dnsmasq-upgrade/pending")
        o = boot()
        r.sh("rm -rf /etc/dnsmasq-upgrade/failed")
        rep.check("a failed count that can't be written: no bind, the pending mark stays",
                  "result=stock" in o and "cannot record a failed attempt" in o and "pending=yes" in o and not bound(), o)
        r.sh("/etc/init.d/dnsmasq-upgrade reset")
        o = boot()
        o = boot()
        rep.check("an unconfirmed boot (reboot before the check) is counted; max_failed 1 -> hold, stock",
                  "result=stock" in o and "failed attempt" in o and "failed=1" in o and not bound(), o)
        o = boot()
        rep.check("held on later boots", "result=stock" in o and not bound(), o)
        r.sh("/etc/init.d/dnsmasq-upgrade reset")
        o = boot()
        rep.check("after reset: binds again", "result=bound" in o and bound(), o)
        o = check(False)
        rep.check("check: unhealthy at the window's end -> unbound and dnsmasq restarted on stock, counted",
                  "result=reverted" in o and "failed=1" in o and not bound()
                  and "umount /usr/sbin/dnsmasq\ndnsmasq enabled\ndnsmasq restart" in calls(r), o + calls(r))
        r.sh("/etc/init.d/dnsmasq-upgrade reset")
        o = boot()
        o = check(True, stock_ubus=("guest",))
        rep.check("check: an instance on stock with enable-ubus (its copy couldn't be written) -> reverted",
                  "result=reverted" in o and "stock dnsmasq with enable-ubus" in o and not bound(), o)
        r.sh("/etc/init.d/dnsmasq-upgrade reset")
        o = boot()
        o = check(False, pid_exe="/usr/sbin/other")
        rep.check("check: an instance not running dnsmasq -> reverted", "result=reverted" in o
                  and "instance main is not running" in o and not bound(), o)
        r.sh("/etc/init.d/dnsmasq-upgrade reset")

        gates = [
            ("disabled", {}, "uci set dnsmasq-upgrade.main.enabled=0; ", "disabled"),
            ("kernel release", {"release": "4.19.151\n"}, "", "kernel release"),
        ]
        for label, fx, uci, why in gates:
            o = boot(uci=uci, **fx)
            rep.check("gate: " + label, "result=stock" in o and why in o and not bound() and "pending=no" in o, o)
        for label, rel, why in (("stock binary changed", TARGET, "is not the stock"),
                                ("stock copy under /rom changed", "rom/" + TARGET, "/rom/usr/sbin/dnsmasq"),
                                ("init script changed", "etc/init.d/dnsmasq", "init script"),
                                ("payload changed", LIB + "/dnsmasq", "is not the packaged")):
            p = r.path(rel)
            orig = open(p, "rb").read()
            open(p, "ab").write(b"\0")
            o = boot()
            rep.check("gate: " + label, "result=stock" in o and why in o and "pending=no" in o, o)
            open(p, "wb").write(orig)
        r.env["TEST_MOUNT_FAIL"] = "1"
        o = boot()
        del r.env["TEST_MOUNT_FAIL"]
        rep.check("a failed bind is undone, no pending", "result=stock" in o and "bind over" in o
                  and "pending=no" in o and not bound(), o)
        rc, o = r.sh("/etc/init.d/dnsmasq-upgrade state")
        rep.check("state: read-only report", "enabled=1" in o and "/usr/sbin/dnsmasq: stock dnsmasq 2.83" in o
                  and "coredump:" in o, o)
        o = boot()
        rc, o = r.sh("/etc/init.d/dnsmasq-upgrade apply")
        rep.check("apply refuses while already bound", rc != 0 and "already a mount point" in o, o)
        rc, o = r.sh("/etc/init.d/dnsmasq-upgrade revert")
        rep.check("revert while bound: unbound, stock restarted", "stock dnsmasq runs" in o and not bound()
                  and "dnsmasq restart" in calls(r), o)
    finally:
        r.close()
    return rep.done()


if __name__ == "__main__":
    sys.exit(main())
