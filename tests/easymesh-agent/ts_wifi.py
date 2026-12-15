#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Offline test of traffic separation over a Wi-Fi (4-address) backhaul (r2-ts-wifi-bh; easymesh-agent ts.sh with
ts_wifi 1, ts-plan.lua, /etc/hotplug.d/net/75-easymesh-ts) in a stock
20.3.c MR21.1 root: the stock BusyBox ash, uci and Lua under qemu-arm (tests/pkgroot.py), with the recorders of
ts_wired.py plus a fake /sys/class/net (EASYMESH_TS_SYSNET, a directory per netdev, `master` symlinks), `ip` (VLAN
add/del as the kernel names them), `ubus` (netifd add_device, which bridges only while /tmp/w/ubus-bridges exists)
and `brctl`; the network init stand-in also creates and deletes br-ts_<VID> as netifd would.

Checks: the gate (ts_wifi 0 = the old log line, the hook does nothing); bad input; a Wi-Fi-only gateway (no switch
VLANs, ts_<VID> with bridge_empty 1); one sub-interface per (link, secondary VID), named without '.', 'wds' or
'sta'; the EM_TS rules for map-agent's isolate_wds_* calls on the td+ wildcard; the hotplug hook for a new link, a
dotted rename-window name, a removed link and a re-created bridge; the brctl fallback; a satellite with a bSTA
uplink and a wired downstream port; refused names; GUI VLANs left alone; keep / teardown deleting the
sub-interfaces and giving the pre-TS files back byte for byte.
Usage: ts_wifi.py --rootfs ROOTFS [--pkg packages/easymesh-agent]   (run.py calls run())
"""
import argparse, os, subprocess, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pkgroot
import ts_wired as W

REPO = pkgroot.REPO
PKGS4 = W.PKGS4

FAKE_IP = r"""#!/bin/sh
# ip-full stand-in on the fake sysfs: link add link L name N type vlan id V / link set / link del
N=/tmp/w/sysnet; echo "ip $*" >> /tmp/w/ip.log
[ "$1" = link ] || exit 1
case "$2" in
add)
	shift 2; l=""; n=""; v=""
	while [ $# -gt 0 ]; do case "$1" in link) l=$2; shift 2 ;; name) n=$2; shift 2 ;; type) shift 2 ;; id) v=$2; shift 2 ;; *) shift ;; esac; done
	[ -e "$N/$l" ] || { echo "Cannot find device \"$l\"" >&2; exit 1; }
	[ -e "$N/$n" ] && { echo "RTNETLINK answers: File exists" >&2; exit 2; }
	[ ${#n} -le 15 ] || { echo "name too long" >&2; exit 2; }
	mkdir "$N/$n"; echo "$l $v" > "$N/$n/vlan" ;;
set) [ -e "$N/$3" ] || exit 1 ;;
del) [ -e "$N/$3" ] || exit 1; rm -rf "$N/$3" ;;
esac
exit 0
"""
FAKE_UBUS = r"""#!/bin/sh
echo "ubus $*" >> /tmp/w/ubus.log
if [ "$1" = call ] && [ "$3" = add_device ] && [ -f /tmp/w/ubus-bridges ]; then
	i=${2#network.interface.}; n=$(echo "$4" | sed 's/.*"name": "\([^"]*\)".*/\1/')
	[ -d /tmp/w/sysnet/br-$i ] && [ -d /tmp/w/sysnet/$n ] && ln -sfn ../br-$i /tmp/w/sysnet/$n/master
fi
exit 0
"""
FAKE_BRCTL = r"""#!/bin/sh
echo "brctl $*" >> /tmp/w/brctl.log
[ "$1" = addif ] && [ -d /tmp/w/sysnet/$2 ] && [ -d /tmp/w/sysnet/$3 ] && ln -sfn ../$2 /tmp/w/sysnet/$3/master && exit 0
exit 1
"""
# Flow Cache control: every call in /tmp/w/fc.log; a netdev missing from the fake sysfs fails as on the router
# ("fcctl: flush --if X failed" for an absent ts_wifi_uplink, seen on a DJA0231)
FAKE_FCCTL = r"""#!/bin/sh
echo "$*" >> /tmp/w/fc.log
[ "$1 $2" = "flush --if" ] && [ ! -e "/tmp/w/sysnet/$3" ] && exit 1
exit 0
"""
# the network init stand-in: bcmswconfig as in ts_wired, and netifd's bridges for the ts_<VID> interfaces
FAKE_NETWORK = r"""#!/bin/sh
echo "network $1" >> /tmp/w/init.log
if [ "$1" = reload ]; then
	/usr/bin/bcmswconfig reset; /usr/bin/bcmswconfig load network
	for i in $(uci -q show network | sed -n 's/^network\.\(ts_[0-9]*\)=interface$/\1/p'); do mkdir -p /tmp/w/sysnet/br-$i; done
	for d in /tmp/w/sysnet/br-ts_*; do
		[ -d "$d" ] || continue
		i=${d##*/br-}
		uci -q get network.$i >/dev/null && continue
		rm -rf "$d"
		for m in /tmp/w/sysnet/*/master; do [ "$(readlink "$m" 2>/dev/null)" = "../br-$i" ] && rm -f "$m"; done
	done
fi
exit 0
"""


def run(rootfs, pkg, rep):
    p = pkgroot.Root(rootfs)
    try:
        _run(p, pkg, rep)
    finally:
        if os.environ.get("TS_WIFI_KEEP"):
            print("kept root: " + p.base)
        else:
            p.close()


def _run(p, pkg, rep):
    subprocess.run(["cp", "-a", os.path.join(pkg, "root") + "/.", p.root], check=True)
    bindir = os.path.join(p.work, "bin")
    os.makedirs(bindir)
    for name, text in (("logger", W.FAKE_LOGGER), ("ebtables", W.FAKE_EBTABLES), ("fake-ar", W.FAKE_AR),
                       ("fcctl", FAKE_FCCTL), ("ip", FAKE_IP), ("ubus", FAKE_UBUS), ("brctl", FAKE_BRCTL)):
        open(os.path.join(bindir, name), "w").write(text)
        os.chmod(os.path.join(bindir, name), 0o755)
    for rel, text in (("usr/bin/bcmswconfig", W.FAKE_BCMSWCONFIG), ("usr/bin/mdkshell", W.FAKE_MDKSHELL)):
        os.remove(p.path(rel))
        open(p.path(rel), "w").write(text)
        os.chmod(p.path(rel), 0o755)
    for svc in ("network", "firewall", "dnsmasq", "hostapd"):
        os.remove(p.path("etc/init.d/" + svc))
        open(p.path("etc/init.d/" + svc), "w").write(FAKE_NETWORK if svc == "network" else W.FAKE_INIT % (svc, svc))
        os.chmod(p.path("etc/init.d/" + svc), 0o755)
    open(p.path("etc/config/network"), "w").write(W.NETWORK)
    pre = {c: open(p.path("etc/config/" + c), "rb").read() for c in PKGS4}
    w = lambda n: os.path.join(p.work, n)
    sysnet = w("sysnet")
    os.makedirs(os.path.join(sysnet, "br-lan"))
    for n in ("wl0", "wl1_1"):     # the stock BSSes the bursts name
        os.makedirs(os.path.join(sysnet, n))
    os.makedirs(w("eb"))
    open(w("eb/FORWARD"), "w").write("-p 0x888e -j DROP\n")

    def rd(n):
        return open(w(n)).read() if os.path.exists(w(n)) else ""

    def files_equal_pre():
        return [c for c in PKGS4 if open(p.path("etc/config/" + c), "rb").read() != pre[c]]

    def mklink(name):
        os.makedirs(os.path.join(sysnet, name), exist_ok=True)

    def rmlink(name):   # the kernel deletes a netdev's VLANs with it
        subprocess.run(["rm", "-rf", os.path.join(sysnet, name)], check=True)
        for d in os.listdir(sysnet):
            v = os.path.join(sysnet, d, "vlan")
            if os.path.exists(v) and open(v).read().split()[0] == name:
                subprocess.run(["rm", "-rf", os.path.join(sysnet, d)], check=True)

    def sub(name):      # (parent, vid, master) of a fake VLAN netdev, or None
        d = os.path.join(sysnet, name)
        if not os.path.isdir(d):
            return None
        par, vid = open(os.path.join(d, "vlan")).read().split() if os.path.exists(os.path.join(d, "vlan")) else ("", "")
        m = os.readlink(os.path.join(d, "master")).split("/")[-1] if os.path.islink(os.path.join(d, "master")) else ""
        return (par, vid, m)

    def ours():
        return sorted(d for d in os.listdir(sysnet) if os.path.exists(os.path.join(sysnet, d, "vlan")))

    SYS = ["--tmpfs", "/sys", "--dir", "/sys/class/net/br-lan"]
    ENV = ("export PATH=/tmp/w/bin:$PATH EASYMESH_TS_SYNC=1 EASYMESH_TS_AR=/tmp/w/bin/fake-ar "
           "EASYMESH_TS_EBTABLES=/tmp/w/bin/ebtables EASYMESH_TS_FCCTL=/tmp/w/bin/fcctl EASYMESH_TS_IP=/tmp/w/bin/ip "
           "EASYMESH_TS_UBUS=/tmp/w/bin/ubus EASYMESH_TS_BRCTL=/tmp/w/bin/brctl EASYMESH_TS_SYSNET=/tmp/w/sysnet PRIMARY_VID=1; ")
    M = "/lib/wifi/multiap ts "
    TS = "/usr/lib/easymesh-agent/ts.sh "
    HOOK = "/etc/hotplug.d/net/75-easymesh-ts"

    def sh(script, timeout=300):
        return p.sh(ENV + script, extra=SYS, timeout=timeout)

    def reset_logs():
        for n in ("log", "sw.log", "init.log", "eb.log", "fc.log", "ip.log", "ubus.log", "brctl.log"):
            if os.path.exists(w(n)):
                os.remove(w(n))

    def cfg(settings):
        sh("; ".join("uci set easymesh_agent.main.%s" % s for s in settings) + "; uci commit easymesh_agent")

    def show():
        rc, o = sh("for c in network firewall dhcp wireless; do uci -q show $c; done | "
                   "grep -E '^(network|firewall|dhcp)\\.(ts_|bcmsw_ext)|^network\\.lan\\.ifname|^wireless\\.wl1_1\\.network'")
        return o

    def hook(action, iface):
        return sh("ACTION=%s INTERFACE=%s sh %s; echo rc=$?" % (action, iface, HOOK))

    BURST = (M + "create 1; " + M + "create 20; " + M + "keep 1 20; " + M + "reload; "
             + M + "isolate_wds_to_ap del wl0 wds+; " + M + "isolate_ap del 1 1 2 wl0; "
             + M + "isolate_wds_to_ap add wl1_1 wds+; " + M + "isolate_ap add 1 20 5 wl1_1; "
             + M + "isolate_wds_to_mapports add wds+; " + M + "isolate_cross_wds add wds+ wds+")

    # --- syntax with the stock BusyBox; the hook and ts.sh
    rc, o = p.sh("sh -n %s && sh -n /usr/lib/easymesh-agent/ts.sh && echo PARSE-OK" % HOOK)
    rep.check("ts wifi: stock sh -n 75-easymesh-ts and ts.sh", "PARSE-OK" in o, o)
    rep.check("ts wifi: the hook is executable", os.access(p.path(HOOK.lstrip("/")), os.X_OK))

    # --- the gate: ts_wired 1, ts_wifi 0 (default): the isolate_wds_* calls only logged; the hook does nothing
    cfg(["ts_wired=1"])
    mklink("wds1_2_1")
    reset_logs()
    rc, o = sh(M + "create 1; " + M + "create 20; " + M + "isolate_wds_to_ap add wl1_1 wds+; echo rc=$?; "
               "ACTION=add INTERFACE=wds1_2_1 sh " + HOOK + "; " + TS + "links; " + TS + "teardown")
    rep.check("ts wifi gate: ts_wifi 0: isolate_wds_to_ap logged as before (rc 0), no wap wish, the hook and 'links' "
              "make no sub-interface", "rc=0" in o and "isolate_wds_to_ap add wl1_1 wds+ (Wi-Fi backhaul isolation: not "
              "implemented" in rd("log") and not rd("ip.log") and ours() == [], o + rd("log"))

    # --- bad input (ts_wifi 1): rc 2, nothing recorded
    cfg(["ts_wifi=1"])
    rc, o = sh(TS + "create 1; " + TS + "create 20")
    bad = ["isolate_wds_to_ap mod wl1_1 wds+", "isolate_wds_to_ap add wl9 wds+", "isolate_wds_to_ap add wl1_1 eth0",
           "isolate_wds_to_ap add wl1_1 'wds+;x'", "isolate_wds_to_ap add wl1_1", "isolate_wds_to_mapports add wds1.2.1",
           "isolate_wds_to_mapports add", "isolate_cross_wds add wds+", "isolate_cross_wds add wds+ wl0",
           "link bogus wds1_2_1", "link add 'a b'", "link add"]
    outs = []
    for c in bad:
        rc, o = sh(TS + c + "; echo rc=$?")
        outs.append((c, o.strip().splitlines()[-1] if o.strip() else ""))
    rc, o = sh("cat /etc/easymesh-agent/ts/want")
    rep.check("ts wifi refusals: bad action, BSS, wds name (eth0, injection, dotted, missing), cross pair, link "
              "action/name: rc 2 each, no wish recorded", all(x == "rc=2" for _, x in outs)
              and not any(l.startswith(("wap", "wmp", "wx")) for l in o.splitlines()), str(outs) + o)
    sh(TS + "teardown")
    rep.check("ts wifi refusals left the configs untouched", not files_equal_pre(), str(files_equal_pre()))

    # --- a Wi-Fi-only gateway: no ts_backhaul_ports, two downstream links (one per radio)
    mklink("wds0_2_1")
    open(w("ubus-bridges"), "w").write("")
    reset_logs()
    rc, o = sh(BURST + "; " + TS + "status")
    s = show()
    open(w("wifi-gw-show.txt"), "w").write(s)
    rep.check("ts wifi gateway (no wired backhaul): no switch VLANs (no bcmsw_ext, no ts_sw_*), lan.ifname untouched, "
              "the switch never put in VLAN mode",
              "bcmsw_ext" not in s and "ts_sw_" not in s and "network.lan.ifname='eth0 eth1 eth2 eth3'" in s
              and "vlan enable" not in rd("sw.log"), s + rd("sw.log"))
    rep.check("ts wifi gateway: ts_20 an empty bridge (bridge_empty 1, no ifname) at 10.0.20.1/24; wl1_1 in ts_20",
              "network.ts_20.type='bridge'" in s and "network.ts_20.bridge_empty='1'" in s and "network.ts_20.ifname" not in s
              and "network.ts_20.ipaddr='10.0.20.1'" in s and "wireless.wl1_1.network='ts_20'" in s, s)
    rep.check("ts wifi gateway: firewall zone and DHCP pool as on a wired gateway",
              "firewall.ts_20=zone" in s and "firewall.ts_20_fwd.dest='wan'" in s and "dhcp.ts_20.interface='ts_20'" in s, s)
    rep.check("ts wifi gateway: applied through apply-rollback (static check passed), two transactions (SYNC mode), both "
              "confirmed",
              "check-failed" not in rd("ar/calls") and rd("ar/calls").count("cancel") == 2
              and rd("ar/calls").count("start ") == 2, o + rd("ar/calls"))
    rep.check("ts wifi links: one sub-interface per link for VID 20, named tdR_B_NvV (no '.', 'wds', 'sta'), in br-ts_20 "
              "through netifd's add_device (no brctl)",
              ours() == ["td0_2_1v20", "td1_2_1v20"] and sub("td1_2_1v20") == ("wds1_2_1", "20", "br-ts_20")
              and sub("td0_2_1v20") == ("wds0_2_1", "20", "br-ts_20") and rd("ubus.log").count("add_device") == 2
              and not rd("brctl.log"), str([sub(x) for x in ours()]) + rd("ubus.log") + rd("log"))
    rep.check("ts wifi links: ip link add with the parent link and VID (ip-full syntax)",
              "ip link add link wds1_2_1 name td1_2_1v20 type vlan id 20" in rd("ip.log"), rd("ip.log"))
    eb = rd("eb/EM_TS")
    want_eb = ["-i wds+ -p 802_1Q -j DROP", "-o wds+ -p 802_1Q -j DROP", "-i wl1_1 -o td+ -j DROP",
               "-i td+ -o wl1_1 -j DROP", "-i td+ -o td+ -j DROP"]
    rep.check("ts wifi isolation: EM_TS = tagged frames off the raw links, wl1_1 <-> td+ (isolate_wds_to_ap add), td+ <-> "
              "td+ (isolate_cross_wds); no wired rules (no wired ports); one jump, the stock rule kept",
              eb.splitlines() == want_eb and rd("eb/FORWARD") == "-j EM_TS\n-p 0x888e -j DROP\n", eb + rd("eb/FORWARD"))
    fc = rd("fc.log")
    rep.check("ts wifi isolation: Flow Cache flushed for wl1_1, each present td+ sub-interface and each raw link",
              all("flush --if " + x in fc for x in ("wl1_1", "td0_2_1v20", "td1_2_1v20", "wds0_2_1", "wds1_2_1"))
              and "flush --if td+" not in fc, fc)
    rep.check("ts wifi status lists the links with their bridge", "td1_2_1v20 master=br-ts_20" in o, o)
    gw = {c: open(p.path("etc/config/" + c), "rb").read() for c in PKGS4}

    # --- idempotent
    reset_logs()
    rc, o = sh(BURST + "; " + TS + "status")
    rep.check("ts wifi idempotent: the same burst again: no transaction, no ip/ubus call that changes a link, same rules",
              "--- last\nunchanged" in o and "link add" not in rd("ip.log") and "link del" not in rd("ip.log")
              and "add_device" not in rd("ubus.log") and rd("eb/EM_TS") == eb
              and all(open(p.path("etc/config/" + c), "rb").read() == gw[c] for c in PKGS4), o + rd("ip.log"))

    # --- del: isolate_wds_to_ap del wl1_1 drops only its two rules
    rc, o = sh(M + "isolate_wds_to_ap del wl1_1 wds+")
    rep.check("ts wifi: isolate_wds_to_ap del wl1_1: its rules go, the others stay",
              rd("eb/EM_TS").splitlines() == [x for x in want_eb if "wl1_1" not in x], rd("eb/EM_TS"))
    sh(M + "isolate_wds_to_ap add wl1_1 wds+")

    # --- the hotplug hook: a new link, the dotted rename-window name, a non-link netdev, a removed link
    mklink("wds1_2_2")
    mklink("wds1.2.3")
    mklink("eth1")
    reset_logs()
    o = hook("add", "wds1_2_2")[1] + hook("add", "wds1.2.3")[1] + hook("add", "eth1")[1]
    rep.check("ts wifi hook: add wds1_2_2 -> td1_2_2v20 in br-ts_20; the dotted wds1.2.3 and eth1 ignored (no ts.sh call)",
              sub("td1_2_2v20") == ("wds1_2_2", "20", "br-ts_20") and ours() == ["td0_2_1v20", "td1_2_1v20", "td1_2_2v20"]
              and rd("ip.log").count("link add") == 1 and o.count("rc=0") == 3, o + rd("ip.log") + rd("log"))
    rmlink("wds1_2_2")
    rmlink("wds1.2.3")
    reset_logs()
    rc, o = hook("remove", "wds1_2_2")
    rep.check("ts wifi hook: remove wds1_2_2 (its VLAN went with it): nothing to delete, no error, others kept",
              "rc=0" in o and "link del" not in rd("ip.log") and ours() == ["td0_2_1v20", "td1_2_1v20"]
              and "could not" not in rd("log"), o + rd("ip.log") + rd("log"))
    # netifd re-created br-ts_20 (members gone): its add event re-bridges the links
    for x in ours():
        os.remove(os.path.join(sysnet, x, "master"))
    reset_logs()
    rc, o = hook("add", "br-ts_20")
    rep.check("ts wifi hook: add br-ts_20 (a re-created bridge) puts both sub-interfaces back, no new VLAN",
              all(sub(x)[2] == "br-ts_20" for x in ours()) and "link add" not in rd("ip.log")
              and rd("ubus.log").count("add_device") == 2, rd("ubus.log") + rd("log"))
    # netifd's add_device doesn't bridge: brctl fallback
    os.remove(w("ubus-bridges"))
    mklink("wds0_2_2")
    reset_logs()
    rc, o = hook("add", "wds0_2_2")
    rep.check("ts wifi links: netifd's add_device didn't bridge -> brctl addif, logged",
              sub("td0_2_2v20") == ("wds0_2_2", "20", "br-ts_20") and "brctl addif br-ts_20 td0_2_2v20" in rd("brctl.log")
              and "(brctl; netifd's add_device didn't bridge it)" in rd("log"), rd("brctl.log") + rd("log"))
    rmlink("wds0_2_2")
    open(w("ubus-bridges"), "w").write("")
    rc, o = sh("uci set easymesh_agent.main.ts_wifi=0; uci commit easymesh_agent; ACTION=add INTERFACE=wds0_2_9 sh " + HOOK
               + "; echo rc=$?; uci set easymesh_agent.main.ts_wifi=1; uci commit easymesh_agent")
    rep.check("ts wifi hook: with ts_wifi 0 a new link gets nothing", "rc=0" in o and "td0_2_9v20" not in ours(), o)

    # --- keep 1: VID 20 dropped -> the sub-interfaces go, no Wi-Fi rules left
    reset_logs()
    rc, o = sh(M + "keep 1; " + TS + "status")
    rep.check("ts wifi keep 1: every td..v20 deleted (ip link del), ts_20 gone, no EM_TS",
              ours() == [] and rd("ip.log").count("link del") == 2 and "network.ts_20" not in show()
              and not os.path.exists(w("eb/EM_TS")) and rd("eb/FORWARD") == "-p 0x888e -j DROP\n", o + rd("ip.log") + rd("log"))
    rc, o = sh(TS + "teardown")
    rep.check("ts wifi teardown: the four configs are the pre-TS files byte for byte, state gone",
              not files_equal_pre() and not os.path.exists(p.path("etc/easymesh-agent/ts")), str(files_equal_pre()) + o)

    # --- the GUI's own VLANs on: a Wi-Fi-only TS isn't refused and leaves the switch alone
    gui = ("set network.bcmsw_ext=switch\nset network.bcmsw_ext.type=bcmsw\nset network.bcmsw_ext.unit=1\n"
           "set network.bcmsw_ext.enable_vlan=1\nadd network switch_vlan\nset network.@switch_vlan[-1].device=bcmsw_ext\n"
           "set network.@switch_vlan[-1].vlan=10\nset network.@switch_vlan[-1].ports='1t 8t'\n"
           # the GUI's fix_ifnames: with VLAN mode on, lan.ifname holds ethN.1, no raw ethN (2 Nov: HEAD refused here)
           "set network.lan.ifname='eth0.1 eth1.1 eth2.1 eth3.1'\n")
    open(w("gui.uci"), "w").write(gui)
    nb, nc = len(rd("ar/batches")), rd("ar/calls").count("cancel")
    reset_logs()
    rc, o = sh("uci batch < /tmp/w/gui.uci; uci commit network; cp /etc/config/network /tmp/w/net.gui; " + BURST + "; "
               + TS + "status; uci -q show network.bcmsw_ext; uci -q show network | grep -c switch_vlan; " + TS + "teardown; "
               "cmp /etc/config/network /tmp/w/net.gui && echo net-same")
    rep.check("ts wifi with the GUI's VLANs on: applied (not refused), bcmsw_ext and the GUI's switch_vlan untouched, "
              "network back to the GUI's file after teardown",
              rd("ar/calls").count("cancel") > nc and "refused" not in o and "network.bcmsw_ext.enable_vlan='1'" in o and "bcmsw_ext" not in rd("ar/batches")[nb:] and "switch_vlan" not in rd("ar/batches")[nb:]
              and "net-same" in o, o)
    open(p.path("etc/config/network"), "w").write(W.NETWORK)

    # --- a segments section: a Wi-Fi-only TS is refused too (the guard isn't only for switch VLANs); lag enabled is
    # not a reason to refuse a Wi-Fi-only TS (it never touches lan.ifname)
    rc, o = sh("uci set network.seg_iot=interface; uci set network.seg_iot.proto=static; uci commit network; "
               "cp /etc/config/network /tmp/w/net.seg; " + BURST + "; " + TS + "status; " + TS + "teardown; "
               "cmp /etc/config/network /tmp/w/net.seg && echo net-same")
    rep.check("ts wifi refused: segments sections exist; network left as it was",
              "segments sections (network.seg_iot) exist" in o and "net-same" in o, o)
    open(p.path("etc/config/network"), "w").write(W.NETWORK)
    nc = rd("ar/calls").count("cancel")
    rc, o = sh("touch /etc/config/lag; uci set lag.global=lag; uci set lag.global.enabled=1; uci commit lag; " + BURST + "; "
               + TS + "status; " + TS + "teardown; rm -f /etc/config/lag")
    rep.check("ts wifi with lag enabled: applied (not refused)", "refused" not in o and rd("ar/calls").count("cancel") > nc, o)
    open(p.path("etc/config/network"), "w").write(W.NETWORK)

    # --- a satellite: bSTA uplink wlc1 (main.bsta), a wired downstream port eth3, a downstream link
    mklink("wlc1")
    cfg(["controller=0", "bsta=wlc1", "ts_backhaul_ports=eth3"])
    reset_logs()
    rc, o = sh(BURST + "; " + TS + "status")
    s = show()
    eb = rd("eb/EM_TS").splitlines()
    rep.check("ts wifi satellite: ts_20 proto none with eth3.20 and bridge_empty 1; switch VLANs for the wired port",
              "network.ts_20.proto='none'" in s and "network.ts_20.ifname='eth3.20'" in s and "network.ts_20.bridge_empty='1'" in s
              and "network.ts_sw_20.ports='3t 8t'" in s, s)
    rep.check("ts wifi satellite: the uplink bSTA gets tuwlc1v20, the downstream link td0_2_1v20, both in br-ts_20",
              sub("tuwlc1v20") == ("wlc1", "20", "br-ts_20") and sub("td0_2_1v20") == ("wds0_2_1", "20", "br-ts_20"), str(ours()))
    rep.check("ts wifi satellite: with a Wi-Fi uplink eth3 is a downstream port: wl1_1 <-> eth3.20 isolated, td+ <-> "
              "eth3.20 (isolate_wds_to_mapports); the uplink only loses raw tagged frames, never isolated",
              all(x in eb for x in ("-i wl1_1 -o eth3.20 -j DROP", "-i eth3.20 -o wl1_1 -j DROP", "-i td+ -o eth3.20 -j DROP",
                                     "-i eth3.20 -o td+ -j DROP", "-i wlc1 -p 802_1Q -j DROP", "-o wlc1 -p 802_1Q -j DROP"))
              and not any("tu" in x for x in eb), "\n".join(eb))
    rc, o = sh(TS + "teardown")
    rep.check("ts wifi satellite teardown: no sub-interface left, pre-TS files", ours() == [] and not files_equal_pre(),
              str(ours()) + str(files_equal_pre()))

    # --- (seen on a DJA0231) ts_wifi_uplink set after the apply; 'links' adds tuwlc1v20 and the uplink's 802.1Q drops at
    # once (they used to wait for the next apply), but leaves EM_TS alone while an apply is pending
    cfg(["controller=1", "bsta=''", "ts_backhaul_ports=''"])
    sh(BURST)
    before = rd("eb/EM_TS")
    cfg(["ts_wifi_uplink=wlc1"])
    rc, o = sh(TS + "links; echo rc=$?")
    eb = rd("eb/EM_TS").splitlines()
    rep.check("ts wifi links after a new ts_wifi_uplink: tuwlc1v20 in br-ts_20 and the wlc1 802.1Q drops in EM_TS",
              "wlc1" not in before and sub("tuwlc1v20") == ("wlc1", "20", "br-ts_20") and "rc=0" in o
              and "-i wlc1 -p 802_1Q -j DROP" in eb and "-o wlc1 -p 802_1Q -j DROP" in eb, o + "\n".join(eb))
    # ts_wifi_uplink cleared, and the tmpfs record gone (this harness keeps no /var/run between calls, as after a package
    # upgrade): the stale tuwlc1v20 is still recognised as ours and removed
    cfg(["ts_wifi_uplink=''"])
    rc, o = sh(M + "create 30; " + TS + "links; echo rc=$?")
    rep.check("ts wifi links with an apply pending (want != applied): EM_TS not rewritten; the stale tuwlc1v20 removed "
              "without the record or the uplink setting",
              "-i wlc1 -p 802_1Q -j DROP" in rd("eb/EM_TS") and "rc=0" in o and sub("tuwlc1v20") is None
              and sub("td0_2_1v20") == ("wds0_2_1", "20", "br-ts_20"), o + rd("eb/EM_TS") + str(ours()))
    rc, o = sh(TS + "teardown")
    rep.check("ts wifi uplink-after-apply teardown: no sub-interface left, pre-TS files",
              ours() == [] and not files_equal_pre(), str(ours()) + str(files_equal_pre()))

    # --- names that can't be used: 'sta' inside, too long
    for up, why in (("wlsta0", "holds 'sta'"), ("abcdefghijklm", "over 15 characters")):
        mklink(up)
        cfg(["ts_wifi_uplink=" + up])
        reset_logs()
        rc, o = sh(BURST + "; " + TS + "status; " + TS + "teardown")
        rep.check("ts wifi: uplink %s (%s): no sub-interface, logged, the downstream link still served" % (up, why),
                  "no usable sub-interface name for %s VID 20" % up in rd("log") and not [x for x in rd("ip.log").splitlines()
                                                                                   if "name tu" in x]
                  and "name td0_2_1v20" in rd("ip.log"), rd("log") + rd("ip.log"))
    # --- ts_wifi_uplink names a netdev that isn't there (yet): its 802.1Q drops are in EM_TS, but no Flow Cache flush
    # is tried for it (it has no flows; fcctl failed and was logged every sync on a DJA0231)
    cfg(["ts_wifi_uplink=wlc9"])
    reset_logs()
    rc, o = sh(BURST + "; " + TS + "links; echo rc=$?")
    rep.check("ts wifi: absent uplink wlc9: 802.1Q drops in EM_TS, no 'flush --if wlc9', no fcctl failure logged, the "
              "present netdevs still flushed",
              "-i wlc9 -p 802_1Q -j DROP" in rd("eb/EM_TS") and "rc=0" in o and "flush --if wlc9" not in rd("fc.log")
              and "fcctl: flush --if" not in rd("log") and "flush --if wl1_1" in rd("fc.log")
              and "flush --if td0_2_1v20" in rd("fc.log"), o + rd("fc.log") + rd("log"))
    sh(TS + "teardown")
    cfg(["ts_wifi_uplink=''", "bsta=''", "controller=1", "ts_backhaul_ports=''"])
    rep.check("ts wifi: after the satellite and name runs: pre-TS files, no sub-interface", not files_equal_pre() and ours() == [],
              str(files_equal_pre()) + str(ours()))

    # --- ts_wifi turned off while links exist: the next sync removes them
    rc, o = sh(BURST + "; uci set easymesh_agent.main.ts_wifi=0; uci commit easymesh_agent; " + TS + "links; echo rc=$?")
    rep.check("ts wifi off with links present: 'links' deletes them", ours() == [] and "rc=0" in o, o + str(ours()))
    sh(TS + "teardown; uci set easymesh_agent.main.ts_wired=0; uci commit easymesh_agent")
    rep.check("ts wifi: the end: pre-TS files, no state", not files_equal_pre() and not os.path.exists(p.path("etc/easymesh-agent/ts")),
              str(files_equal_pre()))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rootfs", required=True)
    ap.add_argument("--pkg", default=os.path.join(REPO, "packages/easymesh-agent"))
    a = ap.parse_args()
    rep = pkgroot.Report("easymesh-agent ts wifi")
    run(a.rootfs, a.pkg, rep)
    return rep.done()


if __name__ == "__main__":
    sys.exit(main())
