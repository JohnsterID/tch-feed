#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Offline test of Profile-1/2 bSTA disallowed on Homeware (easymesh-agent multiap-tch-apply.lua,
/usr/lib/easymesh-agent/bsta-disallow, radio-caps, the init's radio sections and instance) in a stock 20.3.c MR21.1 root: the stock BusyBox ash, uci and
Lua under qemu-arm (tests/pkgroot.py).

- the apply (wireless_reload): map-agent's disallow_bsta_profile list on a backhaul BSS becomes a line of
  $RUN/bsta-disallow only on a radio with "RADIO bsta_disallow 1" in radio-caps, with a hold after a Transformer
  apply; a radio without it gets a log line and nothing else; fronthaul, disabled and refused BSSes, odd list
  values and dry runs write nothing; the apply with the wanted list cut out (a mutant: the negative control) writes
  nothing at all;
- bsta-disallow against a fake wlctl that keeps per-BSS map/map_profile, refuses both sets with "Not down" while the
  radio is up, refuses bits 5/6 without bit 1 and drops them below map_profile 2 (the rules of the .116 firmware), and
  records every call: the down/set/up order; settle passes, the hold, hostapd mid-start, the per-radio gap, one
  bounce for two BSSes, a hostapd wipe put back, a change of profile, undo when no longer wanted and on clear, a
  firmware that drops the bits (bounded: gives up), a fronthaul BSS, an unreadable radio, the dfs160-guard lock;
- radio-caps "bsta_disallow 1" only for a radio whose wlctl answers map_profile; the init's radio section option
  and the bsta-disallow instance only then; service_stopped runs clear when bsta-disallow set something.
Usage: bsta_disallow.py --rootfs ROOTFS [--pkg packages/easymesh-agent]   (run.py calls run())
"""
import argparse, os, subprocess, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import pkgroot

REPO = pkgroot.REPO
# the negative control: the apply with the line that collects the wanted list replaced
MUTANT = ("bd[#bd + 1] = { ifname = ifname, radio = radio, mask = disallow_mask(s.disallow_bsta_profile) }",
          "local _ = disallow_mask(s.disallow_bsta_profile)")

FAKE_DM = r"""
local M, db = {}, {}
local f = io.open("/tmp/w/dm.in")
if f then for l in f:lines() do local k, v = l:match("^([^=]+)=(.*)$"); if k then db[k] = v end end f:close() end
local out = io.open("/tmp/w/dm.out", "a")
function M.get(p) if db[p] == nil then return nil end return { { value = db[p] } } end
function M.set(p, v) out:write("SET ", p, "=", (p:match("passphrase$") and "<key>" or v), "\n"); out:flush(); db[p] = v; return true end
function M.apply() out:write("APPLY\n"); out:flush() end
return M
"""

# the .116 firmware's rules: map and map_profile sets need the radio down
# ("Not down"); map bits 5/6 need bit 1 (else an error) and are dropped unless map_profile > 1. A radio listed in
# /tmp/w/fw/noprof has no map_profile ("Unsupported", the .4201 and wl.ko). IFNAME.drop: a firmware that drops 5/6.
FAKE_WLCTL = r"""#!/bin/sh
D=/tmp/w/fw
IF=wl0
[ "$1" = -i ] && { IF=$2; shift 2; }
R=${IF%%_*}
echo "$IF $*" >> /tmp/w/wl.log
up=$(cat $D/$R.up 2>/dev/null || echo 1)
case "$1" in
isup) echo "$up" ;;
down) echo 0 > $D/$R.up ;;
up) echo 1 > $D/$R.up ;;
map_profile)
	grep -qx "$R" $D/noprof 2>/dev/null && { echo "wl: Unsupported" >&2; exit 1; }
	[ $# -eq 1 ] && { cat $D/$IF.prof 2>/dev/null || echo 0; exit 0; }
	[ "$up" = 1 ] && { echo "wl: Not down" >&2; exit 1; }
	echo "$2" > $D/$IF.prof ;;
map)
	if [ $# -eq 1 ]; then v=$(cat $D/$IF.map 2>/dev/null || echo 0); printf '0x%x:  \n' "$v"; exit 0; fi
	[ "$up" = 1 ] && { echo "wl: Not down" >&2; exit 1; }
	v=$(($2)); p=$(cat $D/$IF.prof 2>/dev/null || echo 0)
	[ $((v & 0x60)) != 0 ] && [ $((v & 2)) = 0 ] && { echo "wl: Bad Argument" >&2; exit 1; }
	[ "$p" -gt 1 ] || v=$((v & ~0x60))
	[ -f $D/$IF.drop ] && v=$((v & ~0x60))
	echo "$v" > $D/$IF.map ;;
*) echo "wl: Unsupported" >&2; exit 1 ;;
esac
"""

FAKE_LOGGER = "#!/bin/sh\nshift 2; echo \"$*\" >> /tmp/w/blog\n"

HARNESS = r"""
. /lib/functions.sh
procd_open_instance() { echo "INST $1"; }
procd_set_param() { echo "PARAM $*"; }
procd_close_instance() { :; }
procd_add_reload_trigger() { :; }
logger() { shift 2; echo "LOG $*" >> /tmp/w/log; }
ubus() { :; }
pidof() { return 1; }
. /etc/init.d/easymesh-agent
start_service; echo "RC $?"
"""

VIEW = """config agent 'agent'
	option enabled '1'

config ap 'ap0'
	option ifname 'wl0'
	option device 'wl0'
	option band '2'
	option type 'fronthaul'
	option ssid 'mesh'
	option key 'abcdefgh123'
	option encryption 'psk2'
	option enabled '1'

config ap 'bh0'
	option ifname 'wl0_1'
	option device 'wl0'
	option band '2'
	option type 'backhaul'
	option ssid 'bh'
	option key 'backhaulkey1'
	option encryption 'psk2'
	option enabled '1'
@BH0@
config ap 'bh1'
	option ifname 'wl1_1'
	option device 'wl1'
	option band '5'
	option type '@TYPE1@'
	option ssid 'bh'
	option key 'backhaulkey1'
	option encryption 'psk2'
	option enabled '@EN1@'
@BH1@"""

SUPPORTED = "".join("rpc.wireless.ap.@%s.security.supported_modes=none wpa2-psk wpa-wpa2-psk\n" % a
                    for a in ("ap0", "ap1", "ap3"))
# the current state of the three BSSes, as the apply would leave it (so a second apply changes nothing)
CUR = SUPPORTED + "".join(
    "rpc.wireless.ssid.@%s.ssid=%s\nrpc.wireless.ap.@%s.security.mode=wpa2-psk\n"
    "rpc.wireless.ap.@%s.security.wpa_psk_passphrase=%s\nuci.wireless.wifi-iface.@%s.fronthaul=%s\n"
    "uci.wireless.wifi-iface.@%s.backhaul=%s\nuci.wireless.wifi-iface.@%s.state=1\n"
    % (i, s, a, a, k, i, f, i, b, i) for i, a, s, k, f, b in (
        ("wl0", "ap0", "mesh", "abcdefgh123", "1", "0"), ("wl0_1", "ap1", "bh", "backhaulkey1", "0", "1"),
        ("wl1_1", "ap3", "bh", "backhaulkey1", "0", "1")))


def view(bh0="", bh1="", type1="backhaul", en1="1"):
    return VIEW.replace("@BH0@", bh0).replace("@BH1@", bh1).replace("@TYPE1@", type1).replace("@EN1@", en1)


def lst(*vals):
    return "".join("\tlist disallow_bsta_profile '%s'\n" % v for v in vals)


def run(rootfs, pkg, rep):
    p = pkgroot.Root(rootfs)
    try:
        _run(p, pkg, rep)
    finally:
        if os.environ.get("BSTA_DISALLOW_KEEP"):
            print("kept root: " + p.base)
        else:
            p.close()


def _run(p, pkg, rep):
    subprocess.run(["cp", "-a", os.path.join(pkg, "root") + "/.", p.root], check=True)
    # the init's start-time gate: wifimngr-tch's gate.sh, and the RIP board a first boot seeds (run.py's seed_rip)
    os.makedirs(p.path("usr/lib/wifimngr-tch"), exist_ok=True)
    subprocess.run(["cp", "-p", os.path.join(os.path.dirname(pkg), "wifimngr-tch/root/usr/lib/wifimngr-tch/gate.sh"),
                    p.path("usr/lib/wifimngr-tch/gate.sh")], check=True)
    import run as _r
    _r.seed_rip(p)
    bindir = os.path.join(p.work, "bin")
    os.makedirs(bindir)
    for name, text in (("wlctl", FAKE_WLCTL), ("logger", FAKE_LOGGER)):
        open(os.path.join(bindir, name), "w").write(text)
        os.chmod(os.path.join(bindir, name), 0o755)
    os.makedirs(os.path.join(p.work, "fake"))
    open(os.path.join(p.work, "fake/datamodel.lua"), "w").write(FAKE_DM)
    os.makedirs(os.path.join(p.work, "cfg"))
    rdw = lambda n: open(os.path.join(p.work, n)).read() if os.path.exists(os.path.join(p.work, n)) else None
    w = lambda n, t: open(os.path.join(p.work, n), "w").write(t)
    # The negative control: the same apply with the wanted list never filled (MUTANT), so nothing reaches
    # bsta-disallow; the cases that expect a line must fail with it.
    cur_apply = open(os.path.join(pkg, "root/lib/wifi/multiap-tch-apply.lua")).read()
    rep.check("apply: the negative control's mutation applies", cur_apply.count(MUTANT[0]) == 1)
    w("old-apply.lua", cur_apply.replace(MUTANT[0], MUTANT[1]))

    # ------------------------------------------------------------------ the apply
    def apply(dm_in, v, caps="wl1 bsta_disallow 1\n", script="/lib/wifi/multiap-tch-apply.lua", extra="", up="100.42 7.00\n"):
        w("dm.in", dm_in)
        w("cfg/mapagent", v)
        w("uptime", up)
        if caps is None:
            p.sh("rm -f /tmp/w/radio-caps")
        else:
            w("radio-caps", caps)
        p.sh("rm -f /tmp/w/dm.out")
        rc, o = p.sh("MULTIAP_UPTIME=/tmp/w/uptime LUA_PATH='/tmp/w/fake/?.lua;;' lua %s /tmp/w/cfg %s; echo RC=$?"
                     % (script, extra))
        return o, rdw("dm.out") or "", rdw("bsta-disallow")

    cases = []    # (name, passes with the old apply, passes with the new one): the before/after count
    def both(name, dm_in, v, check, **kw):
        p.sh("rm -f /tmp/w/bsta-disallow")
        o_old, dm_old, f_old = apply(dm_in, v, script="/tmp/w/old-apply.lua", **kw)
        p.sh("rm -f /tmp/w/bsta-disallow")
        o, dm, f = apply(dm_in, v, **kw)
        cases.append((name, check(o_old, dm_old, f_old), check(o, dm, f)))
        rep.check("apply: " + name, check(o, dm, f), "%s\n%s\nfile=%r" % (o, dm, f))
        return o, dm, f

    both("Profile-1 on a backhaul BSS of a capable radio -> 'wl1_1 wl1 1', hold = uptime + 15 (an apply ran)",
         SUPPORTED, view(bh1=lst("1")),
         lambda o, dm, f: f == "hold 115\nwl1_1 wl1 1\n" and "wl1_1: Profile-1 bSTA disallowed (set by bsta-disallow" in o
         and "APPLY" in dm and "RC=0" in o)
    both("Profile-1 and -2 -> mask 3; nothing changed in Transformer -> hold = uptime",
         CUR, view(bh1=lst("1", "2")),
         lambda o, dm, f: f == "hold 100\nwl1_1 wl1 3\n" and dm == "" and "Profile-1 and Profile-2 bSTA disallowed" in o)
    both("Profile-2 on wl0 (no bsta_disallow in radio-caps: .4201) -> no line, logged as not run and not reported",
         CUR, view(bh0=lst("2")),
         lambda o, dm, f: f is None and "wl0_1: Profile-2 bSTA disallowed not run: wl0's firmware has no map_profile "
         "(not reported)" in o)
    both("no radio-caps file -> nothing wanted, logged", CUR, view(bh1=lst("1")),
         lambda o, dm, f: f is None and "wl1_1: Profile-1 bSTA disallowed not run" in o, caps=None)
    both("a fronthaul BSS with the list -> nothing", CUR, view(bh1=lst("1"), type1="fronthaul"),
         lambda o, dm, f: f is None and "bSTA disallowed" not in o)
    both("a torn-down BSS (enabled 0) -> nothing", CUR, view(bh1=lst("1"), en1="0"),
         lambda o, dm, f: f is None and "bSTA disallowed" not in o)
    both("odd list values ('3', '1; reboot', '') -> ignored", CUR, view(bh1=lst("3", "1; reboot", "")),
         lambda o, dm, f: f is None and "bSTA disallowed" not in o)
    both("combined BSS -> listed", CUR.replace("@wl1_1.fronthaul=0", "@wl1_1.fronthaul=1"), view(bh1=lst("2"), type1="combined"),
         lambda o, dm, f: f == "hold 100\nwl1_1 wl1 2\n")
    # map-agent's own name for a BSS it adds for a new backhaul credential is "wl1.1" (seen on a DJA0231), not the
    # Homeware "wl1_1": an apply without the translation skipped it ("no Homeware wifi-ap"), so nothing reached bsta-disallow.
    iop = lambda **kw: view(**kw).replace("option ifname 'wl1_1'", "option ifname 'wl1.1'")
    both("map-agent's 'wl1.1' backhaul -> the radio's one Homeware backhaul BSS wl1_1 (listed, logged)",
         CUR, iop(bh1=lst("1")),
         lambda o, dm, f: f == "hold 100\nwl1_1 wl1 1\n" and "the agent's wl1.1" in o and "skip" not in o)
    both("'wl1.1' backhaul, no Homeware BSS of wl1 set as backhaul -> skipped as before, nothing listed",
         CUR.replace("@wl1_1.backhaul=1", "@wl1_1.backhaul=0"), iop(bh1=lst("1")),
         lambda o, dm, f: f is None and "wl1.1: skip (no Homeware wifi-ap)" in o and "SET uci.wireless.wifi-iface.@wl1_1" not in dm)
    # a DJA0231 layout: the wpa3-sidecar's BSS wl1_2 also has backhaul '1' but is off (state 0)
    wl12 = lambda st: CUR + ("uci.wireless.wifi-iface.@wl1_2.backhaul=1\nuci.wireless.wifi-iface.@wl1_2.state=%s\n" % st)
    wpath = os.path.join(p.root, "etc/config/wireless")
    wstock = open(wpath).read()
    open(wpath, "w").write(wstock + "\nconfig wifi-iface 'wl1_2'\n\toption device 'radio_5G'\n")
    both("'wl1.1' backhaul, a second backhaul BSS wl1_2 that is off -> still wl1_1",
         wl12("0"), iop(bh1=lst("1")),
         lambda o, dm, f: f == "hold 100\nwl1_1 wl1 1\n" and "the agent's wl1.1" in o)
    both("'wl1.1' backhaul, two switched-on backhaul BSSes (wl1_1, wl1_2) -> none picked, skipped",
         wl12("1"), iop(bh1=lst("1")),
         lambda o, dm, f: f is None and "skip (2 Homeware backhaul BSSes on this radio; none picked)" in o)
    open(wpath, "w").write(wstock)
    both("'wl1.1' fronthaul -> not translated (the guest BSS is never picked), skipped",
         CUR, iop(bh1=lst("1"), type1="fronthaul"),
         lambda o, dm, f: f is None and "wl1.1: skip (no Homeware wifi-ap)" in o and "@wl1_1" not in dm)
    both("dry run -> no file", SUPPORTED, view(bh1=lst("1")),
         lambda o, dm, f: f is None and "would change" in o, extra="dry")
    n_old = sum(1 for c in cases if c[1])
    n_new = sum(1 for c in cases if c[2])
    rep.check("apply: before/after (the mutant apply as the negative control): %d/%d -> %d/%d"
              % (n_old, len(cases), n_new, len(cases)), n_new == len(cases) and n_old < len(cases),
              str([(c[0][:40], c[1], c[2]) for c in cases]))
    # a repeat keeps the file (and its hold); the list removed -> file removed, logged once
    p.sh("rm -f /tmp/w/bsta-disallow")
    apply(SUPPORTED, view(bh1=lst("1")))
    o, dm, f = apply(CUR, view(bh1=lst("1")), up="300.00 1.00\n")
    rep.check("apply: a repeat with nothing changed keeps the file as it is (hold 115) and logs nothing new",
              f == "hold 115\nwl1_1 wl1 1\n" and "bSTA disallowed" not in o, o + repr(f))
    rc, o2 = p.sh("ls -l /tmp/w/bsta-disallow")
    rep.check("apply: the file is mode 0600", o2.startswith("-rw-------"), o2)
    o, dm, f = apply(CUR, view(bh1=lst("2")), up="300.00 1.00\n")
    rep.check("apply: a new profile -> rewritten with hold = uptime (no Transformer change)", f == "hold 300\nwl1_1 wl1 2\n", o + repr(f))
    o, dm, f = apply(CUR, view(), up="310.00 1.00\n")
    rep.check("apply: the list gone -> file removed, 'none wanted' logged", f is None and "bsta-disallow: none wanted" in o, o)

    # ------------------------------------------------------------------ bsta-disallow with the fake wlctl
    env = ("export PATH=/tmp/w/bin:$PATH EASYMESH_RUN=/tmp/w/run EASYMESH_WLCTL=/tmp/w/bin/wlctl "
           "BSTA_DISALLOW_VRUN=/tmp/w/vrun BSTA_DISALLOW_UPTIME=/tmp/w/up BSTA_DISALLOW_LOCK_WAIT=1; ")

    def fw_reset(maps=(("wl1_1", 2), ("wl1_2", 2), ("wl1", 1), ("wl0_1", 2)), profs=(), noprof="wl0\n", ready=True):
        p.sh("rm -rf /tmp/w/fw /tmp/w/run /tmp/w/vrun /tmp/w/wl.log /tmp/w/blog; mkdir -p /tmp/w/fw /tmp/w/run /tmp/w/vrun")
        for i, m in maps:
            w("fw/%s.map" % i, "%d\n" % m)
        for i, pr in profs:
            w("fw/%s.prof" % i, "%d\n" % pr)
        w("fw/noprof", noprof)
        if ready:
            w("vrun/hostapd.pid", "1\n")
            w("vrun/hostapd_running", "")

    def want(text):
        w("run/bsta-disallow", text)

    def bd(cmd="sync", t=1000):
        w("up", "%d.50 1.00\n" % t)
        p.sh("rm -f /tmp/w/wl.log")
        rc, o = p.sh(env + "/usr/lib/easymesh-agent/bsta-disallow %s; echo RC=$?" % cmd)
        log = rdw("wl.log") or ""
        # the calls that change something: down, up, and map / map_profile with a value (reads have none)
        sets = [l for l in log.splitlines() if l.split()[1] in ("down", "up")
                or (l.split()[1] in ("map", "map_profile") and len(l.split()) > 2)]
        return o, sets

    def fw(i):
        return (int(rdw("fw/%s.map" % i) or "0"), int(rdw("fw/%s.prof" % i) or "0"))

    fw_reset()
    want("hold 0\nwl1_1 wl1 1\n")
    o, s1 = bd(t=1000)
    rep.check("bsta-disallow: first pass with a mismatch -> reads only (settle)", s1 == [] and "RC=0" in o, str(s1) + o)
    o, s2 = bd(t=1005)
    rep.check("bsta-disallow: second pass -> radio down, map_profile 2, map 0x22, radio up, in that order",
              s2 == ["wl1 down", "wl1_1 map_profile 2", "wl1_1 map 0x22", "wl1 up"], str(s2))
    rep.check("bsta-disallow: the firmware holds map 0x22 / map_profile 2 and the radio is up", fw("wl1_1") == (0x22, 2)
              and rdw("fw/wl1.up").strip() == "1", str(fw("wl1_1")))
    rep.check("bsta-disallow: logged with the profile", "wl1_1: map 0x22 map_profile 2 (Profile-1 bSTA disallowed) after a wl1 "
              "down/up" in (rdw("blog") or ""), rdw("blog") or "")
    o, s3 = bd(t=1010)
    rep.check("bsta-disallow: in sync -> no set, no bounce", s3 == [], str(s3))
    # hostapd's bring-up rewrites map (bits 0-1 only); map_profile stays
    w("fw/wl1_1.map", "2\n")
    o, s4 = bd(t=1030)
    o, s5 = bd(t=1035)
    rep.check("bsta-disallow: after a hostapd wipe -> one bounce, map only (map_profile already 2)",
              s4 == [] and s5 == ["wl1 down", "wl1_1 map 0x22", "wl1 up"] and fw("wl1_1") == (0x22, 2), str(s4 + s5))
    # a second wipe within GAP (20 s) of that bounce waits
    w("fw/wl1_1.map", "2\n")
    o, a = bd(t=1040)
    o, b = bd(t=1045)
    o, c = bd(t=1056)
    rep.check("bsta-disallow: a second wipe 5 s after the bounce -> no bounce before the 20 s gap, then one",
              a == [] and b == [] and c == ["wl1 down", "wl1_1 map 0x22", "wl1 up"], str((a, b, c)))
    # a new profile
    want("hold 0\nwl1_1 wl1 2\n")
    o, a = bd(t=1100)
    o, b = bd(t=1105)
    rep.check("bsta-disallow: Profile-2 instead -> map 0x42 after the settle", a == [] and b == ["wl1 down", "wl1_1 map 0x42", "wl1 up"]
              and fw("wl1_1") == (0x42, 2), str((a, b)))
    # no longer wanted -> bits removed and map_profile back to what it was (0)
    p.sh("rm -f /tmp/w/run/bsta-disallow")
    o, a = bd(t=1200)
    o, b = bd(t=1205)
    rep.check("bsta-disallow: no longer wanted -> map 0x2, map_profile 0 again (only what it set), state gone",
              a == [] and b == ["wl1 down", "wl1_1 map_profile 0", "wl1_1 map 0x2", "wl1 up"] and fw("wl1_1") == (2, 0)
              and rdw("run/bsta-disallow.state") is None, str((a, b)))
    o, a = bd(t=1210)
    rep.check("bsta-disallow: nothing wanted, nothing set -> no calls but reads", a == [], str(a))

    # an earlier map_profile is kept and given back
    fw_reset(profs=(("wl1_1", 3),))
    want("hold 0\nwl1_1 wl1 1\n")
    bd(t=2000)
    o, a = bd(t=2005)
    p.sh("rm -f /tmp/w/run/bsta-disallow")
    bd(t=2100)
    o, b = bd(t=2105)
    rep.check("bsta-disallow: map_profile 3 before -> left at 3 (>= 2), map 0x22, then 0x2 with 3 kept",
              a == ["wl1 down", "wl1_1 map 0x22", "wl1 up"] and b == ["wl1 down", "wl1_1 map 0x2", "wl1 up"]
              and fw("wl1_1") == (2, 3), str((a, b)))

    # two BSSes on one radio -> one bounce
    fw_reset()
    want("hold 0\nwl1_1 wl1 1\nwl1_2 wl1 2\n")
    bd(t=3000)
    o, a = bd(t=3005)
    rep.check("bsta-disallow: two BSSes of wl1 -> one down/up for both",
              a == ["wl1 down", "wl1_1 map_profile 2", "wl1_1 map 0x22", "wl1_2 map_profile 2", "wl1_2 map 0x42", "wl1 up"]
              and fw("wl1_1") == (0x22, 2) and fw("wl1_2") == (0x42, 2), str(a))
    o, a = bd("clear", t=3006)
    rep.check("bsta-disallow clear: at once (no settle, no gap) both back, state gone",
              a == ["wl1 down", "wl1_1 map_profile 0", "wl1_1 map 0x2", "wl1_2 map_profile 0", "wl1_2 map 0x2", "wl1 up"]
              and fw("wl1_1") == (2, 0) and fw("wl1_2") == (2, 0) and rdw("run/bsta-disallow.state") is None, str(a))
    o, a = bd("clear", t=3007)
    rep.check("bsta-disallow clear: nothing set -> nothing done", a == [], str(a))

    # the hold, hostapd mid-start, radio down
    fw_reset()
    want("hold 4020\nwl1_1 wl1 1\n")
    seq = [bd(t=t)[1] for t in (4000, 4005, 4010, 4015)]
    o, last = bd(t=4020)
    rep.check("bsta-disallow: no bounce before the apply's hold (4020), then at once",
              seq == [[], [], [], []] and last == ["wl1 down", "wl1_1 map_profile 2", "wl1_1 map 0x22", "wl1 up"], str(seq + [last]))
    fw_reset(ready=False)
    w("vrun/hostapd.pid", "1\n")
    want("hold 0\nwl1_1 wl1 1\n")
    seq = [bd(t=t)[1] for t in (5000, 5005, 5010)]
    w("vrun/hostapd_running", "")
    o, last = bd(t=5015)
    rep.check("bsta-disallow: hostapd mid-start (pid file, no hostapd_running) -> waits; then one bounce",
              seq == [[], [], []] and last == ["wl1 down", "wl1_1 map_profile 2", "wl1_1 map 0x22", "wl1 up"], str(seq + [last]))
    fw_reset()
    w("fw/wl1.up", "0\n")
    want("hold 0\nwl1_1 wl1 1\n")
    seq = [bd(t=t)[1] for t in (5100, 5105, 5110)]
    rep.check("bsta-disallow: radio down -> no set, no up (hostapd brings it up and writes map itself)",
              seq == [[], [], []] and "wl1: radio down; not bounced" in (rdw("blog") or ""), str(seq))

    # a firmware that drops the bits: bounded
    fw_reset()
    w("fw/wl1_1.drop", "")
    want("hold 0\nwl1_1 wl1 1\n")
    seq = [bd(t=t)[1] for t in range(6000, 6200, 5)]
    downs = sum(s.count("wl1 down") for s in seq)
    blog = rdw("blog") or ""
    rep.check("bsta-disallow: bits dropped by the firmware -> 2 bounces over 200 s, then given up (logged once)",
              downs == 2 and blog.count("gave up after 2 tries") == 1 and blog.count("read back map 0x2") == 2, "%d\n%s" % (downs, blog))
    want("hold 0\nwl1_1 wl1 2\n")
    seq = [bd(t=t)[1] for t in range(6200, 6260, 5)]
    rep.check("bsta-disallow: a new wanted setting after giving up -> tried again",
              sum(s.count("wl1 down") for s in seq) >= 1, str(seq))

    # not a backhaul BSS, an unreadable radio
    fw_reset(maps=(("wl1_1", 1),))
    want("hold 0\nwl1_1 wl1 1\n")
    seq = [bd(t=t)[1] for t in (7000, 7005, 7010)]
    rep.check("bsta-disallow: a fronthaul-only BSS (map 0x1) -> nothing set, logged once",
              seq == [[], [], []] and (rdw("blog") or "").count("wl1_1: not a backhaul BSS (map 0x1)") == 1, str(seq) + (rdw("blog") or ""))
    fw_reset()
    want("hold 0\nwl0_1 wl0 1\n")
    seq = [bd(t=t)[1] for t in (7100, 7105, 7110)]
    rep.check("bsta-disallow: a radio without map_profile -> nothing set, logged",
              seq == [[], [], []] and "wl0_1: map/map_profile unreadable" in (rdw("blog") or ""), str(seq))
    fw_reset()
    want("hold 0\nwl1_1 wl1 1\nfoo bar 1\nwl1_1;x wl1 1\n")
    seq = [bd(t=t)[1] for t in (7200, 7205)]
    rep.check("bsta-disallow: malformed lines ignored", seq[1] == ["wl1 down", "wl1_1 map_profile 2", "wl1_1 map 0x22", "wl1 up"],
              str(seq))

    # the dfs160-guard lock: held by a live process -> no bounce; stale -> taken over and dropped again
    fw_reset()
    want("hold 0\nwl1_1 wl1 1\n")
    p.sh("mkdir -p /tmp/w/vrun/dfs160-guard/lock")
    w("vrun/dfs160-guard/lock/pid", "1\n")
    seq = [bd(t=t)[1] for t in (8000, 8005, 8010)]
    rep.check("bsta-disallow: dfs160-guard lock held (live pid) -> no down/up", seq == [[], [], []]
              and "the dfs160-guard lock is held" in (rdw("blog") or ""), str(seq))
    w("vrun/dfs160-guard/lock/pid", "999999\n")
    o, a = bd(t=8040)
    rep.check("bsta-disallow: a stale dfs160-guard lock -> taken, bounced, lock dropped",
              a == ["wl1 down", "wl1_1 map_profile 2", "wl1_1 map 0x22", "wl1 up"]
              and not os.path.exists(os.path.join(p.work, "vrun/dfs160-guard/lock")), str(a))

    # watch: passes every POLL s; SIGTERM ends it between passes (exit 0)
    fw_reset()
    want("hold 0\nwl1_1 wl1 1\n")
    rc, o = p.sh(env.replace("BSTA_DISALLOW_UPTIME=/tmp/w/up ", "") + "BSTA_DISALLOW_POLL=1 /usr/lib/easymesh-agent/bsta-disallow watch & "
                 "pid=$!; sleep 4; kill -TERM $pid; n=0; while kill -0 $pid 2>/dev/null && [ $n -lt 5 ]; do sleep 1; n=$((n+1)); done; "
                 "kill -0 $pid 2>/dev/null && echo STILL; wait $pid; echo RC=$?; cat /tmp/w/fw/wl1.up")
    rep.check("bsta-disallow watch: passes every POLL s (the bounce done within 4 s), SIGTERM -> exit 0, radio up",
              "STILL" not in o and "RC=0" in o and o.strip().endswith("1") and fw("wl1_1") == (0x22, 2), o + str(fw("wl1_1")))

    # ------------------------------------------------------------------ radio-caps, the init
    p.sh("rm -rf /tmp/w/fw; mkdir -p /tmp/w/fw; echo wl0 > /tmp/w/fw/noprof")
    rc, o = p.sh("EASYMESH_WLCTL=/tmp/w/bin/wlctl /usr/lib/easymesh-agent/radio-caps")
    rep.check("radio-caps: 'wl1 bsta_disallow 1' for the radio that answers map_profile, none for wl0",
              "wl1 bsta_disallow 1\n" in o and "wl0 bsta_disallow" not in o, o)
    p.sh("echo wl1 >> /tmp/w/fw/noprof")
    rc, o = p.sh("EASYMESH_WLCTL=/tmp/w/bin/wlctl /usr/lib/easymesh-agent/radio-caps")
    rep.check("radio-caps: neither radio answers -> no bsta_disallow line", "bsta_disallow" not in o, o)
    w("h.sh", HARNESS)
    for rel in ("usr/lib/easymesh-agent/ieee1905d", "usr/lib/easymesh-agent/mapagent", "usr/lib/easymesh-agent/mapcontroller",
                "usr/sbin/wifimngr-tch"):
        if not os.path.exists(p.path(rel)):	# start_service only tests that they are executable
            open(p.path(rel), "w").write("#!/bin/sh\n")
            os.chmod(p.path(rel), 0o755)
    br = ["--tmpfs", "/sys", "--dir", "/sys/class/net/br-lan/bridge", "--tmpfs", "/var/run"]
    setup = ("uci set multiap.agent.enabled=0; uci set multiap.controller.enabled=0; "
             "uci set multiap.controller.macaddress=02:00:5E:00:53:24; uci set easymesh_agent.main.enabled=1; "
             "uci set wireless.bs0.state=0; uci commit; export EASYMESH_WLCTL=/tmp/w/bin/wlctl; ")
    def start(noprof):
        p.sh("rm -f /tmp/w/log; echo '%s' > /tmp/w/fw/noprof" % noprof)
        rc, o = p.sh(setup + "sh /tmp/w/h.sh; uci -q -c /var/run/easymesh-agent/config show mapagent | grep '@radio'",
                     extra=br)
        return o
    o = start("wl0")
    inst = [l.split()[1] for l in o.splitlines() if l.startswith("INST ")]
    rep.check("init: wl1 can -> its radio section has bsta_disallow '1', wl0's none",
              "mapagent.@radio[1].bsta_disallow='1'" in o and "@radio[0].bsta_disallow" not in o, o)
    rep.check("init: wl1 can -> the bsta-disallow instance (watch), before mapagent",
              "bsta-disallow" in inst and inst.index("bsta-disallow") < inst.index("mapagent")
              and "PARAM command /usr/lib/easymesh-agent/bsta-disallow watch" in o, o)
    o = start("wl0\nwl1")
    inst = [l.split()[1] for l in o.splitlines() if l.startswith("INST ")]
    rep.check("init: no radio can -> no instance, no radio option", "bsta-disallow" not in inst and "bsta_disallow" not in o
              and "mapagent" in inst, o)
    stop = (". /lib/functions.sh; logger() { :; }; . /etc/init.d/easymesh-agent; service_stopped; echo STOPPED; "
            "ls /var/run/easymesh-agent 2>&1 | head -1")
    p.sh("rm -rf /var/run/easymesh-agent")
    fw_reset()
    w("fw/wl1_1.map", "34\n")
    w("fw/wl1_1.prof", "2\n")
    rc, o = p.sh("mkdir -p /var/run/easymesh-agent; printf 'wl1_1 wl1 0 1 0 0\\n' > /var/run/easymesh-agent/bsta-disallow.state; "
                 "export PATH=/tmp/w/bin:$PATH EASYMESH_WLCTL=/tmp/w/bin/wlctl BSTA_DISALLOW_VRUN=/tmp/w/vrun; " + stop)
    rep.check("init: service_stopped runs bsta-disallow clear (map 0x2, map_profile 0) before removing $RUN",
              "STOPPED" in o and fw("wl1_1") == (2, 0) and "No such file" in o, o + str(fw("wl1_1")))
    rc, o = p.sh("sh -n /usr/lib/easymesh-agent/bsta-disallow && sh -n /usr/lib/easymesh-agent/radio-caps && "
                 "sh -n /etc/init.d/easymesh-agent && echo parsed")
    rep.check("stock sh -n: bsta-disallow, radio-caps, the init", "parsed" in o, o)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rootfs", required=True)
    ap.add_argument("--pkg", default=os.path.join(REPO, "packages/easymesh-agent"))
    a = ap.parse_args()
    rep = pkgroot.Report("easymesh-agent bsta-disallow")
    run(a.rootfs, a.pkg, rep)
    return rep.done()


if __name__ == "__main__":
    sys.exit(main())
