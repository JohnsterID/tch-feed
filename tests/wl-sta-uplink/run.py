#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Offline test of wl-sta-uplink with the stock opkg and BusyBox ash (see ../pkgroot.py). Nothing is loaded and no
service runs: the sandbox has no procd, ubus or radio.

- control: Depends on kmod-wl-sta and wpa-supplicant-wl, versions that the feed's packages meet; an SPDX line in every
  script; the ipk builds reproducibly with exactly the expected files and modes;
- per --rootfs: refused without its dependencies, nothing unpacked;
- on a root with kmod-wl-sta's kernel and wl.ko: accepted, nothing enabled, the configuration 0600 and the secret
  directory 0700, the scripts parse, `wl-sta-uplink status` runs; run.sh's configuration check accepts a valid
  configuration and refuses bad ones with the reason;
  `wl-sta-uplink apply`: network.wlsta, the wan zone entry and the enabled service; refusals leave network and firewall alone; an upgrade clears the old backoff
  and keeps the rest; `wl-sta-uplink remove` and the package's removal both put network and firewall back as they were;
  an upgrade from a pre-release version (this package repacked as 2026.12.07-4 with that version's explicit
  `tx_rate '0'`) changes exactly that value to 24, once; an offline root (IPKG_INSTROOT): installed, nothing enabled;
- on a root with another kernel (DJA0231 MR22.1): refused with its dependencies, and the root unchanged.
Usage: run.py --rootfs ROOTFS [--rootfs ROOTFS ...]
"""
import argparse, os, re, shutil, stat, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import pkgroot

PKGS = os.path.join(pkgroot.REPO, "packages")
NAME = "wl-sta-uplink"
PKG = os.path.join(PKGS, NAME)
VERSION = "2026.12.15-1"
CONF = "etc/config/wl-sta-uplink"
FILES = {"etc/init.d/wl-sta-uplink": 0o755, CONF: 0o644,
         "usr/lib/wl-sta-uplink/run.sh": 0o755, "usr/lib/wl-sta-uplink/uplink.sh": 0o755,
         "usr/lib/wl-sta-uplink/flows.sh": 0o755, "etc/hotplug.d/iface/25-wl-sta-uplink": 0o644,
         "usr/sbin/wl-sta-uplink": 0o755, "usr/share/doc/wl-sta-uplink/README": 0o644}
PIN = "git_gitolite_openwrt__openwrt_broadcom_bcm963xx_5_02L_07_git-tch_bcm5_02L_07patch1-1-dd8ba54e40bfed7fbfc03841eba8fcc5"
# the image has no /etc/config/network (the first boot writes it): the stock interfaces as the routers have them
NETWORK = ("config interface 'loopback'\n\toption ifname 'lo'\n\toption proto 'static'\n\toption ipaddr '127.0.0.1'\n"
           "\toption netmask '255.0.0.0'\n\nconfig interface 'lan'\n\toption proto 'static'\n"
           "\toption ipaddr '192.168.0.1'\n\toption netmask '255.255.255.0'\n\nconfig interface 'wan'\n"
           "\toption ifname 'eth4'\n\toption proto 'dhcp'\n\toption metric '1'\n")
# the first boot also turns hostapd's station monitor on
MONITOR = "uci set wireless.radio_2G.monitor_unassoc_station_state=1 && uci commit wireless && "
SETUP = (MONITOR +
         "uci set wl-sta-uplink.main.enabled=1 && uci set wl-sta-uplink.main.ssid='Test uplink' && "
         "uci set wl-sta-uplink.main.bssid=00:11:22:33:44:55 && uci set wl-sta-uplink.main.ipaddr=198.51.100.10 && "
         "uci set wl-sta-uplink.main.gateway=198.51.100.1 && uci set wl-sta-uplink.main.dns=198.51.100.1 && "
         "uci commit wl-sta-uplink && (umask 077; printf 'correct horse\\n' > /etc/wl-sta-uplink/psk)")
SHOW = "uci show network; uci show firewall"


def old_version(out):
    """This package as 2026.12.07-4, whose shipped configuration set tx_rate '0'."""
    d = os.path.join(out, "old")
    shutil.copytree(PKG, d)
    p = os.path.join(d, "root", CONF)
    s = open(p).read()
    if s.count("\t# option tx_rate '24'\n") != 1:
        raise SystemExit("the configuration has no commented tx_rate '24' line")
    open(p, "w").write(s.replace("\t# option tx_rate '24'\n", "\toption tx_rate '0'\n"))
    return pkgroot.build_ipk(d, out, "2026.12.07-4")


def structure(rep, out):
    c = open(os.path.join(PKG, "control")).read()
    rep.check(f"control: Version {VERSION}, License, Maintainer with address, SourceDateEpoch",
              all(s in c for s in (f"\nVersion: {VERSION}\n", "\nLicense: GPL-3.0-or-later\n", "\nMaintainer: JohnsterID <"))
              and re.search(r"^SourceDateEpoch: \d+$", c, re.M), c)
    deps = dict(re.findall(r"([a-z-]+) \(>= ([^)]+)\)", re.search(r"^Depends: (.*)$", c, re.M).group(1)))
    key = lambda v: [int(x) for x in re.findall(r"\d+", v)]
    have = {n: re.search(r"^Version: (.*)$", open(os.path.join(PKGS, n, "control")).read(), re.M).group(1)
            for n in ("kmod-wl-sta", "wpa-supplicant-wl")}
    rep.check("control: Depends on the module and the supplicant, met by the feed's versions",
              set(deps) == set(have) and all(key(have[n]) >= key(v) for n, v in deps.items()), f"{deps} {have}")
    nospdx = []
    for d, _, fs in os.walk(PKG):
        for f in fs:
            rel = os.path.relpath(os.path.join(d, f), PKG)
            if rel in ("control", "conffiles", "BUILD.md", "root/" + CONF, "root/usr/share/doc/wl-sta-uplink/README") \
                    or rel.startswith("root/usr/share/licenses/"):
                continue
            if "SPDX-License-Identifier: GPL-3.0-or-later" not in open(os.path.join(d, f)).read():
                nospdx.append(rel)
    rep.check("SPDX line in every script", not nospdx, str(nospdx))
    ipk = pkgroot.build_ipk(PKG, out)
    members, _, cmembers = pkgroot.ipk_members(ipk)
    files = {n: stat.S_IMODE(m.mode) for n, m in members.items() if m.isfile()}
    want = dict({"./" + f: m for f, m in FILES.items()}, **pkgroot.licence_members(NAME))
    rep.check("ipk: reproducible, exactly the expected files and modes", files == want,
              str(sorted(set(files.items()) ^ set(want.items()))))
    rep.check("ipk: control members control, conffiles and the four scripts", [m for m in cmembers if m not in (".", "./")]
              == ["./conffiles", "./control", "./postinst", "./postrm", "./preinst", "./prerm"], str(cmembers))
    return ipk


def live(rep, rootfs, ipk, deps, out):
    r = pkgroot.Root(rootfs)
    try:
        names = " ".join(r.put(x) for x in deps)
        me = r.put(ipk)
        open(r.path("etc/config/network"), "w").write(NETWORK)
        rc, o = r.opkg("install " + names)
        rep.check("the dependencies install", rc == 0, o)
        base = r.snapshot()
        rc, o = r.opkg("install " + me)
        snap = r.snapshot()
        d = set(pkgroot.diff(base, snap))
        want = set(FILES) | {"usr/lib/wl-sta-uplink", "usr/share/doc/wl-sta-uplink", "etc/wl-sta-uplink"} \
            | pkgroot.licence_paths(NAME) - {"usr/share/licenses"}
        rep.check("install: the package's files and the secret directory only", rc == 0 and d == want,
                  o + str(sorted(d ^ want)))
        rep.check("install: nothing enabled, the configuration 0600, the secret directory 0700",
                  not [n for n in snap if n.startswith("etc/rc.d/") and NAME in n]
                  and stat.S_IMODE(snap[CONF][1]) == 0o600 and stat.S_IMODE(snap["etc/wl-sta-uplink"][1]) == 0o700)
        rc, o = r.sh("for f in /etc/init.d/wl-sta-uplink /usr/lib/wl-sta-uplink/*.sh /usr/sbin/wl-sta-uplink "
                     "/etc/hotplug.d/iface/25-wl-sta-uplink; do sh -n $f || echo BAD $f; done; echo PARSE-DONE")
        rep.check("the scripts parse in the stock ash", "PARSE-DONE" in o and "BAD" not in o, o)
        rc, o = r.sh("uci -q get wl-sta-uplink.main.tx_rate; echo rc=$?")
        rep.check("fresh install: tx_rate is not set, the service's default applies", o.startswith("rc=1"), o)
        rc, o = r.sh("wl-sta-uplink status")
        rep.check("status runs", rc == 0 and "service:    not running" in o and "wl_sta not loaded" in o, o)
        # uci commit rewrites the files in its own form, so the parsed configurations are compared
        _, cfg0 = r.sh(SHOW)
        rc, o = r.sh(SETUP + " && wl-sta-uplink apply; echo rc=$?")
        _, o2 = r.sh("uci get network.wlsta.ipaddr; uci get network.wlsta.ifname; uci show firewall | "
                     "grep -c \"network=.*wlsta\"")
        rep.check("apply: network.wlsta and the wan zone entry, the service enabled",
                  "198.51.100.10\nwlsta0\n1" in o2 and "etc/rc.d/S99wl-sta-uplink" in r.snapshot(), o + o2)
        up = r.put(pkgroot.build_ipk(PKG, out, VERSION + ".1"))
        rc, o = r.sh("mkdir -p /var/run/wl-sta-uplink && echo 5 > /var/run/wl-sta-uplink/fails && "
                     f"opkg install {up}; echo rc=$?; [ -e /var/run/wl-sta-uplink/fails ] && echo FAILS-KEPT; "
                     "uci get network.wlsta.ipaddr; ls /etc/rc.d/S99wl-sta-uplink; cat /etc/wl-sta-uplink/psk")
        rep.check("upgrade while enabled: the old backoff cleared, still enabled and configured, the secret kept",
                  "Upgrading wl-sta-uplink" in o and "rc=0" in o and "FAILS-KEPT" not in o
                  and "198.51.100.10\n/etc/rc.d/S99wl-sta-uplink\ncorrect horse" in o, o)
        rc, o = r.sh("wl-sta-uplink remove; echo rc=$?")
        _, cfg1 = r.sh(SHOW)
        rep.check("wl-sta-uplink remove: network and firewall as before the apply, the service disabled",
                  "rc=0" in o and cfg1 == cfg0 and "etc/rc.d/S99wl-sta-uplink" not in r.snapshot(),
                  o + "\n".join(sorted(set(cfg0.splitlines()) ^ set(cfg1.splitlines()))))
        rc, o = r.sh("cp /etc/config/firewall /tmp/w/fw0; z=$(uci show firewall | sed -n \"s/^firewall\\.\\(.*\\)\\.name='wan'$/\\1/p\"); "
                     "uci -q delete firewall.$z.network; uci set firewall.$z.network='wan wan6'; uci commit firewall; "
                     "wl-sta-uplink apply; echo rc=$?; uci -q get network.wlsta; uci -q get wl-sta-uplink.main.ipaddr; "
                     "cp /tmp/w/fw0 /etc/config/firewall")
        _, cfg1 = r.sh(SHOW)
        rep.check("apply with the wan zone's network as one string: refused with the reason, nothing changed",
                  "is one string" in o and "rc=1\n198.51.100.10" in o and cfg1 == cfg0
                  and "etc/rc.d/S99wl-sta-uplink" not in r.snapshot(), o)
        rc, o = r.sh("a=$(uci -q get network.lan.ipaddr); uci set wl-sta-uplink.main.ipaddr=${a%.*}.77; "
                     "g=$(uci get wl-sta-uplink.main.gateway); uci set wl-sta-uplink.main.gateway=${a%.*}.78; "
                     "uci commit wl-sta-uplink; wl-sta-uplink apply; echo rc=$?; echo \"lan=$a\"; "
                     "uci set wl-sta-uplink.main.ipaddr=198.51.100.10; uci set wl-sta-uplink.main.gateway=$g; "
                     "uci commit wl-sta-uplink")
        lan = re.search(r"lan=(\S+)", o)
        rep.check("apply with an address in the LAN: refused, and the reason names the LAN's address", "rc=1" in o and lan
                  and f"overlaps network.lan ({lan.group(1)}/" in o, o)
        rc, o = r.sh("wl-sta-uplink apply; echo rc=$?; uci get network.wlsta.ipaddr")
        rep.check("apply again after it", "198.51.100.10" in o, o)
        mods = os.path.join(out, "modules")
        open(mods, "w").write("wl_sta 61440 0 - Live 0x00000000\n")
        rc, o = r.sh("opkg remove wl-sta-uplink; echo rc=$?", extra=("--ro-bind", mods, "/proc/modules"))
        rep.check("removal while wl_sta stays loaded: refused with the reason, the files kept",
                  "still loaded" in o and "usr/lib/wl-sta-uplink/run.sh" in r.snapshot(), o)
        rc, o = r.opkg("remove wl-sta-uplink")
        snap = r.snapshot()
        _, cfg1 = r.sh(SHOW)
        rep.check("removing the package: the service disabled, network and firewall as before the apply",
                  rc == 0 and not [n for n in snap if NAME in n and n.startswith("etc/rc.d/")] and cfg1 == cfg0,
                  o + "\n".join(sorted(set(cfg0.splitlines()) ^ set(cfg1.splitlines()))))
        left = [n for n in snap if NAME in n and not n.startswith("usr/lib/opkg/")]
        rep.check("removing the package: the secret and every file gone, the edited configuration kept", left == [CONF],
                  str(left))
    finally:
        r.close()


def checks(rep, rootfs, ipk, deps):
    r = pkgroot.Root(rootfs)
    try:
        files = " ".join(r.put(x) for x in deps + [ipk])
        open(r.path("etc/config/network"), "w").write(NETWORK)
        r.opkg("install " + files)
        # /sys/class/net/wl0, ubus and the routes don't exist in the sandbox, so only refusals made before run.sh looks
        # at the radio are checked here
        rc, o = r.sh(SETUP + "; for c in \"radio=wl1\" \"bssid=01:11:22:33:44:55\" \"key_mgmt=WPA-EAP\"; do "
                     "k=${c%%=*}; old=$(uci -q get wl-sta-uplink.main.$k); uci set wl-sta-uplink.main.$c; "
                     "echo \"== $c\"; /usr/lib/wl-sta-uplink/run.sh check; echo rc=$?; "
                     "if [ -n \"$old\" ]; then uci set wl-sta-uplink.main.$k=$old; else uci -q delete wl-sta-uplink.main.$k; fi; "
                     "done; echo short > /etc/wl-sta-uplink/psk; echo '== psk'; /usr/lib/wl-sta-uplink/run.sh check; echo rc=$?")
        parts = re.split(r"(?m)^== ", o)[1:]
        rep.check("run.sh check refuses another radio, a multicast BSSID, WPA-EAP and a short passphrase, each with a reason",
                  len(parts) == 4 and all("rc=0" not in p and len(p.splitlines()) >= 3 for p in parts), o)
        print("     " + " | ".join(" ".join(p.split())[:110] for p in parts))
    finally:
        r.close()


def upgrade_tx_rate(rep, rootfs, ipk, deps, out):
    r = pkgroot.Root(rootfs)
    try:
        names = " ".join(r.put(x) for x in deps)
        me, old = r.put(ipk), r.put(old_version(out))
        open(r.path("etc/config/network"), "w").write(NETWORK)
        rc, o = r.opkg(f"install {names} {old}")
        _, o2 = r.sh(SETUP + " && uci get wl-sta-uplink.main.tx_rate")
        rep.check("the stand-in for 2026.12.07-4 installs with tx_rate 0", rc == 0 and o2.strip().endswith("0"), o + o2)
        rc, o = r.sh(f"opkg install {me}; echo rc=$?; uci get wl-sta-uplink.main.tx_rate; ls -l /{CONF}; "
                     "ls /var/run/wl-sta-uplink/upgrade-from 2>&1; uci get wl-sta-uplink.main.bssid")
        rep.check("upgrade from it: tx_rate 0 changed to 24 and reported, the rest kept",
                  "Upgrading wl-sta-uplink" in o and "rc=0\n24\n-rw-------" in o and "changed to '24'" in o
                  and "00:11:22:33:44:55" in o and "No such file" in o, o)
        up = r.put(pkgroot.build_ipk(PKG, out, VERSION + ".2"))
        rc, o = r.sh(f"uci set wl-sta-uplink.main.tx_rate=0 && uci commit wl-sta-uplink && opkg install {up}; "
                     "echo rc=$?; uci get wl-sta-uplink.main.tx_rate")
        rep.check("a tx_rate 0 set later survives the next upgrade", "rc=0\n0" in o and "changed to" not in o, o)
        rc, o = r.sh("ls /etc/config | grep -c wl-sta-uplink-opkg; opkg remove wl-sta-uplink; echo rc=$?; "
                     "ls /etc/config | grep -c wl-sta-uplink-opkg")
        rep.check("removal after a configured upgrade: opkg's copy of the new default configuration is gone too",
                  o.startswith("1\n") and "rc=0\n0" in o, o)
    finally:
        r.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rootfs", action="append", required=True)
    a = ap.parse_args()
    rep = pkgroot.Report(NAME)
    out = tempfile.mkdtemp(prefix="wl-sta-uplink-ipk-")
    try:
        ipk = structure(rep, out)
        deps = [pkgroot.build_ipk(os.path.join(PKGS, n), out) for n in ("kmod-wl-sta", "wpa-supplicant-wl")]
        for i, rootfs in enumerate(a.rootfs):
            print(f"-- {rootfs}")
            sub = os.path.join(out, str(i))
            os.makedirs(sub)
            r = pkgroot.Root(rootfs)
            try:
                me = r.put(ipk)
                before = r.snapshot()
                rc, o = r.opkg("install " + me)
                rep.check("refused without its dependencies", rc != 0 and pkgroot.diff(before, r.snapshot()) == {}, o)
                kernel = pkgroot.kernel_version(open(os.path.join(rootfs, "usr/lib/opkg/status")).read())
                if kernel != PIN:
                    rc, o = r.opkg("install %s %s" % (r.put(deps[0]), me))
                    rep.check("this root's kernel: refused with its module package, nothing unpacked", rc != 0
                              and "Cannot satisfy" in o and pkgroot.diff(before, r.snapshot()) == {}, o)
                    continue
            finally:
                r.close()
            live(rep, rootfs, ipk, deps, sub)
            checks(rep, rootfs, ipk, deps)
            upgrade_tx_rate(rep, rootfs, ipk, deps, sub)
            r = pkgroot.Root(rootfs)
            try:
                files = " ".join(r.put(x) for x in deps + [ipk])
                rc, o = r.offline_opkg(rootfs, "--force-postinstall install " + files)
                off = os.path.join(r.work, "off")
                rep.check("offline root: installed, nothing enabled", rc == 0
                          and os.path.isfile(os.path.join(off, "etc/init.d/wl-sta-uplink"))
                          and not [n for n in os.listdir(os.path.join(off, "etc/rc.d")) if NAME in n], o)
            finally:
                r.close()
    finally:
        shutil.rmtree(out, ignore_errors=True)
    return rep.done()


if __name__ == "__main__":
    sys.exit(main())
