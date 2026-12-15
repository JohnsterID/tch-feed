#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Offline test of the easymesh-agent package (and its wifimngr-tch dependency) with the stock opkg, BusyBox ash,
uci and Lua of 20.3.c (see tests/pkgroot.py).

- both ipks build reproducibly and follow the control conventions; the built daemons carry the package's paths;
- install into a stock root (wifimngr-tch, then easymesh-agent; the RIP board seeded as a first boot does, for
  wifimngr-tch's install gate): files, modes, the licence notices, the S99 link, /lib/wifi created; remove: the root
  is the stock root again, licence directories included; preinst refuses a foreign /lib/wifi/multiap and nothing
  else (a reinstall over its own one passes; no Conflicts);
- start_service under the stock rc.common functions with procd stubbed: disabled (nothing), the stock EasyMesh on
  (refused), controller on/off, debug levels, bad key/SSID/profile (refused, $RUN gone); the rendered UCI files
  read back through the stock uci exactly, quotes and all, mode 0600 in a 0700 $RUN;
- /lib/wifi/multiap with the stock uci and Lua: teardown_iface and write_credentials edit the agent's view and
  leave nothing in the system's /tmp/.uci; the old `uci -c` version is shown to leave a delta there;
- the apply step against a recording stand-in for Transformer's `datamodel`: the stock-agent paths and one apply,
  refusals (sae on a WPA2-only AP, short key), no change, teardown with and without MULTIAP_HW_DISABLE;
- the bSTA hooks (multiap-bsta) with map-agent's argument shapes against a wlclient backhaul STA and a recording
  wpa_cli: steering (resend window, rollback, failure -> 1), BSSID pinning, ignore list, credentials into wlclient
  UCI and the secret file (restart only on a change), enable/disable/scan, the uplink file; refusals; no key in any
  output, log or /tmp/.uci; the init's bsta section for a provisioned wlclient bSTA and its dpp_chirp section;
- the DPP CCE hook (cce) against a recording ubus on the private bus;
- the DPP GAS flag for dhd_event_tee.so: created at start (with a log line when the running hostapd lacks the
  filtering tee: none, a replaced copy, or a library before the filter), removed on stop and on a disabled start;
- every shell file parses with the stock `sh -n`.
- traffic separation: wired (ts_wired.py) and over a Wi-Fi 4-address backhaul (ts_wifi.py), each in its own root;
- Profile-1/2 bSTA disallowed (bsta_disallow.py, its own root): the apply's wanted file, bsta-disallow against a fake
  wlctl (the down/set/up order, settle, hold, gap, undo, bounded failures), radio-caps and the init;
- map-agent's own BSS names (ifalias.py, its own root): the apply's $RUN/ifalias for wifimngr-tch -A, the init's -A.
Inputs: ROOTFS, a stock 20.3.c MR21.1 root filesystem (read-only; the harness copies it); the daemons and
wifimngr-tch as scripts/build-easymesh.py installs them into the package roots (without them the install checks are
skipped and the scripts run from a copy of root/); optionally tch-gui-unhide's
src/common/lan/www/lua/ethernet-vlan_helper.lua for ts_wired.py's GUI comparison (--gui-helper or TGU_VLAN_HELPER).
Usage: run.py --rootfs ROOTFS [--pkg packages/easymesh-agent] [--gui-helper FILE]
"""
import argparse, json, os, re, stat, subprocess, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import pkgroot
import ts_wired
import ts_wifi
import bsta_disallow
import ifalias

REPO = pkgroot.REPO
NAME = "easymesh-agent"
BINS = ("ieee1905d", "mapagent", "mapcontroller")
ALMAC = "02:00:5E:00:53:24"
SSID = "Mesh 'q' & /x\\y"           # quote, ampersand, slash, backslash
KEY = "k3y'with&odd/\\chars"

# procd and logger stubs; rc.common's own helpers come from the stock /lib/functions.sh
HARNESS = r"""
. /lib/functions.sh
procd_open_instance() { echo "INST $1"; }
procd_set_param() { echo "PARAM $*"; }
procd_close_instance() { :; }
procd_add_reload_trigger() { :; }
logger() { shift 2; echo "LOG $*" >> /tmp/w/log; }
ubus() { :; }
pidof() { [ "$1" = wifi-conductor ] && [ -f /tmp/w/conductor-running ]; }
. /etc/init.d/easymesh-agent
start_service; echo "RC $?"
"""

FAKE_DM = r"""
-- recording stand-in for Transformer's datamodel (offline test only)
local M, db = {}, {}
local f = io.open("/tmp/w/dm.in")
if f then for l in f:lines() do local k, v = l:match("^([^=]+)=(.*)$"); if k then db[k] = v end end f:close() end
local out = io.open("/tmp/w/dm.out", "a")
function M.get(p) if db[p] == nil then return nil end return { { value = db[p] } } end
function M.set(p, v) out:write("SET ", p, "=", (p:match("passphrase$") and "<key>" or v), "\n"); out:flush(); db[p] = v; return true end
function M.apply() out:write("APPLY\n"); out:flush() end
return M
"""

AGENT_VIEW = """config agent 'agent'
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

config ap 'ap1'
	option ifname 'wl1'
	option device 'wl1'
	option band '5'
	option type 'fronthaul'
	option ssid 'mesh'
	option key 'abcdefgh123'
	option encryption 'psk2'
	option enabled '1'

config ap 'bh1'
	option ifname 'wl1_2'
	option device 'wl1'
	option band '5'
	option type 'backhaul'
	option ssid 'bh'
	option key 'backhaulkey1'
	option encryption 'psk2'
	option enabled '1'
"""

OLD_TEARDOWN = r"""U="uci -q -c $1"
s=$($U show mapagent | sed -n "s/^mapagent\.\([^.]*\)\.ifname='$2'$/\1/p" | head -1)
$U set mapagent.$s.enabled=0
$U commit mapagent
"""


# --- bSTA hooks (multiap-bsta): a recording wpa_cli stand-in, the wlclient backhaul STA and the agent's view
FAKE_WPA_CLI = r"""#!/bin/sh
# fake wpa_cli (offline test): records "IFNAME CMD ARGS"; status from /tmp/w/wstate; FAIL for the command named
# in /tmp/w/wfail; a missing control socket when /tmp/w/wdown exists
while [ $# -gt 0 ]; do case "$1" in -p) shift 2 ;; -i) IF=$2; shift 2 ;; *) break ;; esac; done
echo "$IF $*" >> /tmp/w/wcli.log
if [ -e /tmp/w/wdown ]; then echo "Failed to connect to non-global ctrl_ifname: $IF  error: No such file or directory"; exit 255; fi
case "$1" in
status) cat /tmp/w/wstate 2>/dev/null ;;
*) if [ "$1" = "$(cat /tmp/w/wfail 2>/dev/null)" ]; then echo FAIL; else echo OK; fi ;;
esac
"""
# a new attempt that also clears the temporary disable after failed joins (hostap 2.11: only disable + enable does)
REJOIN = ["wlc1 disconnect", "wlc1 disable_network 0", "wlc1 enable_network 0", "wlc1 reconnect"]
BSSID1, BSSID2, BSSID3 = "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02", "aa:bb:cc:dd:ee:03"
BH_SSID = "Mesh 'bh' & /x\\y"
BH_KEY = "bhK3y'&/\\z-secret"
WLCLIENT = """config wlclient 'main'
	option enabled '1'
	option radio 'wl1'
	option ifname 'wlc1'
	option ssid 'old-bh'
	option key_mgmt 'WPA-PSK'
	option ieee80211w '1'
	option secret_file '/etc/wlclient/psk'
	option events '0'
	option uplink 'backup'
	option backhaul '1'
"""


def bsta_view(enabled="1", onboarded="1", bssid="", encryption="psk2", ssid=None, key=None, extra=""):
    """The agent's mapagent view with one bsta section for wlc1 (what map-agent writes after an M2/WPS/DPP)."""
    q = lambda v: v.replace("'", "'\\''")
    s = "config agent 'agent'\n\toption enabled '1'\n\nconfig bsta 'bk1'\n\toption ifname 'wlc1'\n\toption band '5'\n" \
        "\toption device 'wl1'\n\toption enabled '%s'\n\toption onboarded '%s'\n\toption priority '0'\n" % (enabled, onboarded)
    if onboarded == "1":
        s += "\toption ssid '%s'\n\toption encryption '%s'\n" % (q(BH_SSID if ssid is None else ssid), encryption)
        if key != "":
            s += "\toption key '%s'\n" % q(BH_KEY if key is None else key)
    if bssid:
        s += "\toption bssid '%s'\n" % bssid
    return s + extra


# the RIP board mnemonic of each product number in the stock images (DJA0230TLS: VBNT-V, DJA0231: VCNT-A)
BOARDS = (("DJA0230", "VBNT-V"), ("DJA0231", "VCNT-A"))


def seed_rip(p, board=None):
    """Write env.rip.board_mnemonic into P's root as a router's first boot does (the stock uci-defaults
    tch_0000-ripcontent copies RIP 0040 into the 'ripcontent' section; an image root has none), for wifimngr-tch's
    install gate. The board follows env.var.prod_number unless BOARD is given. Returns the board written, or None."""
    path = p.path("etc/config/env")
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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rootfs", required=True)
    ap.add_argument("--pkg", default=os.path.join(REPO, "packages", NAME))
    ap.add_argument("--gui-helper", help="tch-gui-unhide's ethernet-vlan_helper.lua (ts_wired.py's GUI comparison)")
    a = ap.parse_args()
    wpkg = os.path.join(os.path.dirname(a.pkg), "wifimngr-tch")
    rep = pkgroot.Report(NAME)
    libdir = os.path.join(a.pkg, "root/usr/lib/easymesh-agent")
    staged = all(os.path.isfile(os.path.join(libdir, b)) for b in BINS) and \
        os.path.isfile(os.path.join(wpkg, "root/usr/sbin/wifimngr-tch"))

    # static checks (always)
    init = open(os.path.join(a.pkg, "root/etc/init.d/easymesh-agent")).read()
    rep.check("init RUN is the build's H1B_DIR", "RUN=/var/run/easymesh-agent " in init
              and '"H1B_DIR": "/var/run/easymesh-agent"' in open(os.path.join(REPO, "scripts/build-easymesh.py")).read())
    rep.check("init sets core limit 1 on every daemon", init.count('procd_set_param limits core="1"') == 4)
    if staged:
        for b in BINS:
            data = open(os.path.join(libdir, b), "rb").read()
            rep.check("%s has /var/run/easymesh-agent/config" % b, b"/var/run/easymesh-agent/config" in data)
            rep.check("%s is a static ARM ELF" % b, data[:4] == b"\x7fELF" and data[18] == 40 and b"/lib/ld-musl" not in data)
        rep.check("mapagent calls /lib/wifi/multiap", b"/lib/wifi/multiap" in open(os.path.join(libdir, "mapagent"), "rb").read())

    out = tempfile.mkdtemp(prefix="easymesh-agent-ipk-")
    ipk = wipk = None
    if staged:
        ipk = pkgroot.build_ipk(a.pkg, out)
        wipk = pkgroot.build_ipk(wpkg, out)
        members, control, cmembers = pkgroot.ipk_members(ipk)
        rep.check("ipk named", os.path.basename(ipk) == "easymesh-agent_%s_arm_cortex-a9.ipk" % [l for l in open(os.path.join(a.pkg, "control")).read().splitlines() if l.startswith("Version: ")][0][9:], os.path.basename(ipk))
        rep.check("control members", cmembers == [".", "./conffiles", "./control", "./postinst", "./postrm", "./preinst", "./prerm"],
                  str(cmembers))
        wver = [l for l in open(os.path.join(wpkg, "control")).read().splitlines() if l.startswith("Version: ")][0][9:]
        # the agent names the oldest wifimngr-tch it works with, which can be older than the one in the feed
        need = re.search(r"^Depends: wifimngr-tch \(>= ([0-9.]+-[0-9]+)\)", control, re.M)
        num = lambda v: [int(x) for x in re.split(r"[.-]", v)]
        rep.check("control needs a wifimngr-tch that the feed has (%s)" % wver, bool(need) and num(need.group(1)) <= num(wver), control)
        for f in ("SourceDateEpoch: ", "Installed-Size: "):
            rep.check("control has " + f.strip(), f in control)
        rep.check("control has no Conflicts", not re.search(r"^Conflicts:", control, re.M), control)
        for path, mode in (("./lib/wifi/multiap", 0o755), ("./lib/wifi/multiap-tch-apply.lua", 0o644),
                           ("./lib/wifi/multiap-bsta", 0o755), ("./lib/wifi/multiap-tch-bsta.lua", 0o644),
                           ("./etc/init.d/easymesh-agent", 0o755), ("./usr/lib/easymesh-agent/bin/uuidgen", 0o755),
                           ("./usr/lib/easymesh-agent/bin/uci", 0o755), ("./usr/lib/easymesh-agent/radio-caps", 0o755),
                           ("./usr/lib/easymesh-agent/mapagent", 0o755), ("./etc/config/easymesh_agent", 0o644),
                           ("./usr/lib/easymesh-agent/ts.sh", 0o755), ("./usr/lib/easymesh-agent/ts-plan.lua", 0o644),
                           ("./usr/lib/easymesh-agent/apply-rollback.sh", 0o755),
                           ("./usr/lib/easymesh-agent/bsta-disallow", 0o755),
                           ("./etc/hotplug.d/net/75-easymesh-ts", 0o755)):
            m = members.get(path)
            rep.check("ipk: %s mode %o" % (path, mode), m is not None and stat.S_IMODE(m.mode) == mode,
                      "%o" % m.mode if m else "missing")
        for n, mem in ((NAME, members), ("wifimngr-tch", pkgroot.ipk_members(wipk)[0])):
            want = pkgroot.licence_members(n)
            rep.check("ipk %s: the licence notices, mode 0644" % n,
                      all(k in mem and stat.S_IMODE(mem[k].mode) == m for k, m in want.items()),
                      str(sorted(set(want) - set(mem))))
    else:
        print("note: daemons or wifimngr-tch not in the package roots (scripts/build-easymesh.py); install checks skipped")

    p = pkgroot.Root(a.rootfs)
    try:
        seed_rip(p)
        p.sh("chmod 755 /lib")   # the MR22.1 import has /lib 0775 (MR21.1: 0755); opkg sets 0755 on install
        base = p.snapshot()
        if staged:
            p.put(ipk)
            p.put(wipk)
            rc, o = p.opkg("install /tmp/w/" + os.path.basename(ipk))
            rep.check("install without wifimngr-tch is refused", rc != 0 and "wifimngr-tch" in o, o)
            rc, o = p.opkg("install /tmp/w/%s /tmp/w/%s" % (os.path.basename(wipk), os.path.basename(ipk)))
            rep.check("opkg install wifimngr-tch + easymesh-agent", rc == 0 and "Configuring easymesh-agent" in o, o)
            d = pkgroot.diff(base, p.snapshot())
            rep.check("S99 link, no wifimngr-tch link", "etc/rc.d/S99easymesh-agent" in d
                      and not [k for k in d if "rc.d" in k and "wifimngr" in k], str([k for k in d if "rc.d" in k]))
            rep.check("/lib/wifi created by the package", d.get("lib/wifi", (None, None))[1] is not None)
            rep.check("nothing outside the package paths",
                      all(k.startswith(("etc/easymesh-agent", "etc/config/easymesh_agent", "etc/init.d/easymesh-agent",
                                        "etc/rc.d/S99easymesh-agent", "lib/wifi", "usr/lib/easymesh-agent",
                                        "etc/hotplug.d/net/75-easymesh-ts", "usr/share/licenses",
                                        "usr/sbin/wifimngr-tch", "etc/init.d/wifimngr-tch", "usr/lib/wifimngr-tch"))
                          for k in d), str(sorted(d)))
            want = pkgroot.licence_paths(NAME) | pkgroot.licence_paths("wifimngr-tch")
            rep.check("licence notices installed for both packages", want <= set(d), str(sorted(want - set(d))))
        else:
            # files only: copy root/ in, as opkg would
            subprocess.run(["cp", "-a", os.path.join(a.pkg, "root") + "/.", p.root], check=True)
            os.makedirs(p.path("usr/sbin"), exist_ok=True)
            for b in BINS:
                open(os.path.join(p.path("usr/lib/easymesh-agent"), b), "w").write("#!/bin/sh\n")
                os.chmod(os.path.join(p.path("usr/lib/easymesh-agent"), b), 0o755)
            open(p.path("usr/sbin/wifimngr-tch"), "w").write("#!/bin/sh\n")
            os.chmod(p.path("usr/sbin/wifimngr-tch"), 0o755)
            # the start-time gate (wifimngr-tch's gate.sh, the same bytes as its preinst), as its ipk installs it
            os.makedirs(p.path("usr/lib/wifimngr-tch"), exist_ok=True)
            subprocess.run(["cp", "-p", os.path.join(REPO, "packages/wifimngr-tch/root/usr/lib/wifimngr-tch/gate.sh"),
                            p.path("usr/lib/wifimngr-tch/gate.sh")], check=True)

        # --- shell syntax
        for f in ("etc/init.d/easymesh-agent", "lib/wifi/multiap", "usr/lib/easymesh-agent/bin/uuidgen",
                  "usr/lib/easymesh-agent/bin/uci", "usr/lib/easymesh-agent/radio-caps", "usr/lib/easymesh-agent/ts.sh",
                  "usr/lib/easymesh-agent/apply-rollback.sh", "etc/hotplug.d/net/75-easymesh-ts",
                  "usr/lib/easymesh-agent/bsta-disallow"):
            rc, o = p.sh("sh -n /" + f)
            rep.check("stock sh -n " + f, rc == 0, o)
        for f in ("preinst", "postinst", "prerm", "postrm"):
            p.put(os.path.join(a.pkg, f), "m-" + f)
            rc, o = p.sh("sh -n /tmp/w/m-" + f)
            rep.check("stock sh -n " + f, rc == 0, o)
        # --- the maintainer scripts as opkg runs them, with an init script that records its arguments
        p.sh("cp -p /etc/init.d/easymesh-agent /tmp/w/init.real")
        rec = ("printf '#!/bin/sh\\necho init $1\\n[ \"$1\" != stop ] || rm -rf /var/run/easymesh-agent\\n' > "
               "/etc/init.d/easymesh-agent; chmod 755 /etc/init.d/easymesh-agent; ")
        tmprun = ["--tmpfs", "/var/run"]
        up = "sh /tmp/w/m-prerm upgrade 9; sh /tmp/w/m-postrm upgrade 9; PKG_UPGRADE=1 sh /tmp/w/m-postinst configure; ls /var/run"
        for what, cmd, want in (
                ("upgrade of a running stack: stopped, then started, boot link untouched",
                 "mkdir /var/run/easymesh-agent; " + up, ["init stop", "init start"]),
                ("upgrade of a stopped stack: not started, boot link untouched", up, ["init stop"]),
                ("new install: boot link, not started", "sh /tmp/w/m-postinst configure | grep '^init'; ls /var/run", ["init enable"]),
                ("removal: stopped, boot link removed", "mkdir /var/run/easymesh-agent; sh /tmp/w/m-prerm remove; ls /var/run",
                 ["init stop", "init disable"])):
            rc, o = p.sh(rec + cmd, extra=tmprun)
            rep.check(what, o.split("\n")[:-1] == want or o.splitlines() == want, o)
        p.sh("cp -p /tmp/w/init.real /etc/init.d/easymesh-agent")
        rc, o = p.sh("lua -e 'assert(loadfile(\"/lib/wifi/multiap-tch-apply.lua\"))' && echo parses")
        rep.check("stock Lua parses multiap-tch-apply.lua", rc == 0 and "parses" in o, o)

        # --- start_service
        open(os.path.join(p.work, "h.sh"), "w").write(HARNESS)
        br = ["--tmpfs", "/sys", "--dir", "/sys/class/net/br-lan/bridge", "--tmpfs", "/var/run"]

        for c in ("easymesh_agent", "multiap", "wireless", "wifi_conductor"):
            subprocess.run(["cp", p.path("etc/config/" + c), os.path.join(p.work, c + ".orig")], check=True)
        reset = ("for c in easymesh_agent multiap wireless wifi_conductor; do cp /tmp/w/$c.orig /etc/config/$c; done\n"
                 "rm -f /tmp/w/conductor-running\n")

        def start(setup):
            if os.path.exists(os.path.join(p.work, "log")):
                os.remove(os.path.join(p.work, "log"))
            rc, o = p.sh(reset + setup + "\nsh /tmp/w/h.sh; ls -ld /var/run/easymesh-agent 2>&1; "
                         "ls -l /var/run/easymesh-agent/config/ 2>&1", extra=br)
            log = open(os.path.join(p.work, "log")).read() if os.path.exists(os.path.join(p.work, "log")) else ""
            return o, log

        base_uci = ("uci set multiap.agent.enabled=0; uci set multiap.controller.enabled=0; "
                    "uci set multiap.controller.macaddress=%s; uci set easymesh_agent.main.enabled=1; " % ALMAC)
        o, log = start("uci commit")
        rep.check("disabled: no instances, RUN absent", "INST" not in o and "RC 0" in o and "No such file" in o, o)
        o, log = start(base_uci.replace("multiap.agent.enabled=0", "multiap.agent.enabled=1"))
        rep.check("stock EasyMesh on: refused", "INST" not in o and "RC 1" in o and "stock EasyMesh" in log, o + log)
        # the stock wifi-conductor: enabled or running ->
        # refused; the package never writes wifi_conductor (multiap_enabled stays as the image has it)
        o, log = start(base_uci + "uci set wifi_conductor.global.enabled=1; uci commit")
        rep.check("stock wifi-conductor enabled: refused", "INST" not in o and "RC 1" in o and "wifi-conductor" in log, o + log)
        o, log = start(base_uci + "uci commit; touch /tmp/w/conductor-running")
        rep.check("stock wifi-conductor running: refused", "INST" not in o and "RC 1" in o and "wifi-conductor" in log, o + log)
        setup = base_uci + ("uci set wireless.wl0.ssid=\"$(cat /tmp/w/ssid)\"; "
                            "uci set wireless.ap0.wpa_psk_key=\"$(cat /tmp/w/key)\"; uci commit")
        open(os.path.join(p.work, "ssid"), "w").write(SSID)
        open(os.path.join(p.work, "key"), "w").write(KEY)
        # wifimngr-tch's gate at start: unknown 4366c0 firmware -> refused with the gate's reason; WIFIMNGR_TCH_GATE=off
        # in the start's environment -> started, the skip logged, and the gate's text on no daemon command line
        bad = ("cp -p /etc/wlan_dhd/4366c0/rtecdc.bin /tmp/w/f66; echo x >> /etc/wlan_dhd/4366c0/rtecdc.bin; ")
        o, log = start(setup + "; " + bad)
        p.sh("cp -p /tmp/w/f66 /etc/wlan_dhd/4366c0/rtecdc.bin")
        rep.check("wifimngr-tch gate fails (unknown 4366c0 image): refused",
                  "INST" not in o and "RC 1" in o and "4366c0/rtecdc.bin is" in log and "not starting" in log, o + log)
        o, log = start(setup + "; " + bad + "export WIFIMNGR_TCH_GATE=off")
        p.sh("cp -p /tmp/w/f66 /etc/wlan_dhd/4366c0/rtecdc.bin")
        rep.check("WIFIMNGR_TCH_GATE=off at start: started, the skip logged, not on a command line",
                  "INST mapagent" in o and "RC 0" in o and "install gate skipped" in log
                  and not [l for l in o.splitlines() if l.startswith("PARAM") and "skipped" in l], o + log)
        o, log = start(setup)
        rep.check("gate passes on the stock root: nothing from it in the log", "RC 0" in o and "wifimngr-tch gate" not in log and "install gate" not in log, log)
        o, log = start(setup)
        rc_c, o_c = p.sh("cmp /etc/config/wifi_conductor /tmp/w/wifi_conductor.orig && echo same")
        inst = [l.split()[1] for l in o.splitlines() if l.startswith("INST ")]
        rep.check("controller on: five instances in order", inst == ["ubusd", "ieee1905d", "wifimngr", "mapcontroller", "mapagent"],
                  o)
        rep.check("stock band steering on (image default bs0 on ap0/ap2): started, with a warning naming the APs",
                  "stock band steering is on for ap0 ap2;" in log and "RC 0" in o, log)
        rep.check("wifi_conductor untouched by start_service (multiap_enabled as shipped)",
                  rc_c == 0 and "same" in o_c, o_c)
        o2, log2 = start(setup.replace("uci commit", "uci set wireless.bs0.state=0; uci commit") +
                       "\nsh /tmp/w/h.sh > /dev/null; uci -q -c /var/run/easymesh-agent/config get "
                       "mapagent.agent.assoc_ctrl_file > /tmp/w/r-acf")
        rep.check("agent view: association control state on tmpfs under $RUN, not the build's /etc/multiap",
                  open(os.path.join(p.work, "r-acf")).read().strip() == "/var/run/easymesh-agent/assoc_ctrl.json")
        rep.check("band steering group state 0: no warning", "band steering" not in log2 and "RC 0" in o2, log2)
        rep.check("RUN is 0700, rendered files 0600", "drwx------" in o and o.count("-rw-------") == 5, o)
        rep.check("mapagent env: CONFDIR, SAVEDIR, uuidgen on PATH",
                  "PARAM env PATH=/usr/lib/easymesh-agent/bin:" in o and "MULTIAP_CONFDIR=/var/run/easymesh-agent/config" in o
                  and "MULTIAP_SAVEDIR=/var/run/easymesh-agent/uci" in o, o)
        rep.check("no key on any command line or log", KEY not in o and KEY not in log)
        rc, o2 = p.sh(reset + setup + "\nsh /tmp/w/h.sh > /dev/null; C='uci -q -c /var/run/easymesh-agent/config'; "
                      "$C get mapcontroller.@ap[0].ssid > /tmp/w/r-ssid; $C get mapcontroller.@ap[0].key > /tmp/w/r-key; "
                      "$C get mapcontroller.@ap[1].ssid; [ \"$($C get mapcontroller.@ap[1].key)\" = \"$(uci get wireless.ap2.wpa_psk_key)\" ] && echo k5ok; "
                      "$C get ieee1905.ieee1905.macaddress; $C get ieee1905.@al-iface[0].ifname; "
                      "$C get mapagent.agent.profile; $C get mapagent.@controller_select[0]." + "local; "
                      "$C get mapcontroller.controller.profile; $C get network.lan.device; "
                      "grep -c @ /var/run/easymesh-agent/config/* | grep -v ':0'", extra=br)
        rep.check("SSID with quote/&/slash/backslash reads back exactly",
                  open(os.path.join(p.work, "r-ssid")).read().rstrip("\n") == SSID)
        rep.check("key reads back exactly", open(os.path.join(p.work, "r-key")).read().rstrip("\n") == KEY)
        rep.check("AL MAC lower case, AL iface br-lan, profile 2, local 1, network device",
                  o2.split()[2:] == [ALMAC.lower(), "br-lan", "2", "1", "2", "br-lan"], o2)
        rep.check("5 GHz defaults to wl1's own SSID and key", o2.split()[:2] == ["SET_BY_SCRIPT", "k5ok"], o2)
        o, log = start(setup.replace("uci commit", "uci set easymesh_agent.main.controller=0; "
                                     "uci set easymesh_agent.main.debug=3; uci set easymesh_agent.main.profile=3; uci commit"))
        inst = [l.split()[1] for l in o.splitlines() if l.startswith("INST ")]
        rep.check("controller off: no mapcontroller, no mapcontroller file", inst == ["ubusd", "ieee1905d", "wifimngr", "mapagent"]
                  and "mapcontroller" not in o.split("drwx------")[-1], o)
        rep.check("debug 3: ieee1905d -dd, mapagent -vvvv", "ieee1905d.pid -dd" in o and "mapagent -s /var/run/easymesh-agent/ubus.sock -d -vvvv" in o, o)
        for label, extra_uci, want in (
                ("short key file", "echo short > /tmp/w/kf; uci set easymesh_agent.main.key_file=/tmp/w/kf", "8-63"),
                ("SSID over 32", "uci set easymesh_agent.main.ssid=%s" % ("x" * 33), "1-32"),
                ("bad profile", "uci set easymesh_agent.main.profile=4", "profile"),
                ("no AL MAC", "uci set multiap.controller.macaddress=''", "no AL MAC"),
                ("missing bridge", "uci set easymesh_agent.main.al_bridge=br-x", "not a bridge"),
                ("logdir on flash", "uci set easymesh_agent.main.logdir=/root/x", "tmpfs")):
            o, log = start(setup.replace("uci commit", extra_uci + "; uci commit"))
            rep.check("refused: " + label, "INST" not in o and "RC 1" in o and want in log
                      and "No such file" in o, o + log)
        o, log = start(setup.replace("uci commit", "echo 'goodkey12' > /tmp/w/kf; uci set easymesh_agent.main.key_file=/tmp/w/kf; "
                                     "uci set easymesh_agent.main.ssid=tchmesh; uci commit"))
        rep.check("key_file and ssid options", "RC 0" in o, o + log)
        o, log = start(setup.replace("uci commit", "uci set easymesh_agent.main.bsta=wlc1; uci commit") +
                       "\nsh /tmp/w/h.sh > /dev/null; uci -q -c /var/run/easymesh-agent/config show mapagent | grep bsta")
        rep.check("bsta: wifimngr-tch -b wlc1, a bsta section for the agent",
                  "wifimngr-tch -S /var/run/easymesh-agent/ubus.sock -K /var/run/easymesh-agent/radio-caps -A /var/run/easymesh-agent/ifalias -b wlc1" in o and "mapagent.@bsta[0].ifname='wlc1'" in o
                  and "mapagent.@bsta[0].device='wl1'" in o and "mapagent.@bsta[0].band='5'" in o, o + log)
        o, log = start(setup.replace("uci commit", "uci set easymesh_agent.main.bsta='wl c1'; uci commit"))
        rep.check("refused: bad bsta name", "INST" not in o and "RC 1" in o and "main.bsta" in log, o + log)
        # dpp_chirp: only with bsta and channels; a list or space separated; strict numbers
        show = "\nsh /tmp/w/h.sh > /dev/null; uci -q -c /var/run/easymesh-agent/config show mapagent | grep -i chirp"
        o, log = start(setup.replace("uci commit", "uci set easymesh_agent.main.bsta=wlc1; "
                                     "uci set easymesh_agent.main.dpp_chirp_channel='149 36'; uci commit") + show)
        rep.check("dpp_chirp: bsta + channels -> a section with ifname, device, band, type, channel list",
                  "mapagent.@dpp_chirp[0]=dpp_chirp" in o and "mapagent.@dpp_chirp[0].ifname='wlc1'" in o
                  and "mapagent.@dpp_chirp[0].device='wl1'" in o and "mapagent.@dpp_chirp[0].band='5'" in o
                  and "mapagent.@dpp_chirp[0].type='qrcode'" in o and "mapagent.@dpp_chirp[0].channel='149' '36'" in o
                  and "RC 0" in o, o + log)
        o, log = start(setup.replace("uci commit", "uci set easymesh_agent.main.bsta=wlc0; uci set easymesh_agent.main.bsta_band=2; "
                                     "uci set easymesh_agent.main.bsta_device=wl0; uci delete easymesh_agent.main.dpp_chirp_channel; "
                                     "uci add_list easymesh_agent.main.dpp_chirp_channel=6; uci commit") + show)
        rep.check("dpp_chirp: a UCI list works; band 2 / wl0 follow bsta_band / bsta_device",
                  "mapagent.@dpp_chirp[0].channel='6'" in o and "mapagent.@dpp_chirp[0].band='2'" in o
                  and "mapagent.@dpp_chirp[0].device='wl0'" in o and "RC 0" in o, o + log)
        o, log = start(setup.replace("uci commit", "uci set easymesh_agent.main.bsta=wlc1; uci commit") + show)
        rep.check("dpp_chirp: no channels -> no section", "dpp_chirp" not in o and "RC 0" in o, o + log)
        o, log = start(setup.replace("uci commit", "uci set easymesh_agent.main.dpp_chirp_channel=36; uci commit") + show)
        rep.check("dpp_chirp: channels without bsta -> no section, logged, started",
                  "dpp_chirp" not in o and "RC 0" in o and "needs main.bsta" in log, o + log)
        for label, val in (("glob", "*"), ("zero", "0"), ("over 196", "200"), ("not a number", "36,40"),
                           ("17 channels", " ".join(["36"] * 17))):
            o, log = start(setup.replace("uci commit", "uci set easymesh_agent.main.bsta=wlc1; "
                                         "uci set easymesh_agent.main.dpp_chirp_channel='%s'; uci commit" % val))
            rep.check("refused: dpp_chirp_channel " + label, "INST" not in o and "RC 1" in o and "dpp_chirp_channel" in log
                      and "No such file" in o, o + log)
        o, log = start(setup.replace("uci commit", "uci set easymesh_agent.main.bsta=wlc1; uci set easymesh_agent.main.bsta_band=2; uci commit"))
        rep.check("refused: bsta band/device mismatch", "INST" not in o and "RC 1" in o and "bsta_band" in log, o + log)
        o, log = start(setup.replace("uci commit", "uci set easymesh_agent.main.logdir=/tmp/eal; uci commit"))
        rep.check("logdir: -o for mapagent and mapcontroller", "-o /tmp/eal/mapagent.log" in o
                  and "-o /tmp/eal/mapcontroller.log" in o and "RC 0" in o, o + log)
        rc, o = p.sh(reset + setup.replace("uci commit", "echo 'goodkey12' > /tmp/w/kf; uci set easymesh_agent.main.key_file=/tmp/w/kf; "
                                           "uci set easymesh_agent.main.ssid=tchmesh; uci commit")
                     + "\nsh /tmp/w/h.sh > /dev/null; C='uci -q -c /var/run/easymesh-agent/config'; "
                     "for i in 0 1; do $C get mapcontroller.@ap[$i].ssid; $C get mapcontroller.@ap[$i].key; done", extra=br)
        rep.check("ssid/key_file options apply to both bands", o.split() == ["tchmesh", "goodkey12", "tchmesh", "goodkey12"], o)

        # --- DPP GAS flag: start creates /var/run/dhd_event_tee.dpp_gas for dhd_event_tee.so in the stock
        # hostapd and says when the running hostapd can't hide DPP GAS requests; disabled start and stop remove it
        open(os.path.join(p.work, "h-stop.sh"), "w").write(HARNESS.replace(
            "start_service; echo \"RC $?\"", "start_service; echo \"RC $?\"; service_stopped; echo STOPPED"))
        flag = "; [ -e /var/run/dhd_event_tee.dpp_gas ] && echo FLAG=1 || echo FLAG=0"
        fake_hp = ("echo 4242 > /var/run/hostapd.pid; mkdir -p /tmp/w/proc/4242; "
                   "echo 'b6f00000-b6f01000 r-xp 00000000 00:0e 77 /usr/lib/dhd_event_tee.so%s' > /tmp/w/proc/4242/maps; "
                   "printf 'x\\000%s\\000' > /usr/lib/dhd_event_tee.so; ")

        def dstart(prep, harness="h.sh"):
            if os.path.exists(os.path.join(p.work, "log")):
                os.remove(os.path.join(p.work, "log"))
            rc, o = p.sh(reset + setup + "\n" + prep + "EASYMESH_PROC=/tmp/w/proc sh /tmp/w/" + harness + flag +
                         "; rm -rf /tmp/w/proc /usr/lib/dhd_event_tee.so", extra=br)
            log = open(os.path.join(p.work, "log")).read() if os.path.exists(os.path.join(p.work, "log")) else ""
            return o, log

        o, log = dstart("")
        rep.check("DPP GAS flag: created at start; no hostapd -> logged that hostapd answers DPP GAS (status 59)",
                  "RC 0" in o and "FLAG=1" in o and "not loaded in hostapd" in log and "status 59" in log, o + log)
        o, log = dstart(fake_hp % ("", "/var/run/dhd_event_tee.dpp_gas"))
        rep.check("DPP GAS flag: hostapd with the filtering tee -> flag, nothing logged about the tee",
                  "RC 0" in o and "FLAG=1" in o and "dhd_event_tee" not in log, o + log)
        o, log = dstart(fake_hp % (" (deleted)", "/var/run/dhd_event_tee.dpp_gas"))
        rep.check("DPP GAS flag: hostapd holds a replaced library -> restart hostapd logged",
                  "FLAG=1" in o and "restart hostapd" in log and "replaced" in log, o + log)
        o, log = dstart(fake_hp % ("", "/var/run/dhd_event.tee"))
        rep.check("DPP GAS flag: the pre-filter library (no flag path) -> logged, hostapd-tee 2026.10.27-1 named",
                  "FLAG=1" in o and "predates the DPP GAS filter" in log and "2026.10.27-1" in log, o + log)
        o, log = dstart("echo 4242 > /var/run/hostapd.pid; mkdir -p /tmp/w/proc/4242; echo > /tmp/w/proc/4242/maps; ")
        rep.check("DPP GAS flag: hostapd without the tee -> logged", "FLAG=1" in o and "not loaded in hostapd" in log, o + log)
        o, log = dstart("touch /var/run/dhd_event_tee.dpp_gas; ", harness="h-stop.sh")
        rep.check("DPP GAS flag: service_stopped removes it", "RC 0" in o and "STOPPED" in o and "FLAG=0" in o, o + log)
        o, log = dstart("touch /var/run/dhd_event_tee.dpp_gas; uci set easymesh_agent.main.enabled=0; uci commit; ")
        rep.check("DPP GAS flag: a disabled start removes it", "INST" not in o and "RC 0" in o and "FLAG=0" in o, o + log)
        o, log = dstart("uci set easymesh_agent.main.profile=4; uci commit; ")
        rep.check("DPP GAS flag: a refused start doesn't create it", "RC 1" in o and "FLAG=0" in o, o + log)

        # --- radio capabilities (radio-caps): stock, PMF required, wpa3-sidecar with and without the .116 firmware
        fake_sc = ("mkdir -p /tmp/w/bin; printf '#!/bin/sh\\necho \"wl version 10.10.131.%s (r811008)\"\\n' \"$(cat /tmp/w/fwver)\" "
                   "> /tmp/w/bin/wlctl; chmod 755 /tmp/w/bin/wlctl; printf '#!/bin/sh\\n' > /usr/sbin/sc-hostapd; "
                   "cp /usr/sbin/sc-hostapd /etc/init.d/wpa3-sidecar; chmod 755 /usr/sbin/sc-hostapd /etc/init.d/wpa3-sidecar; "
                   "printf \"config wpa3-sidecar 'main'\\n\\toption enabled '0'\\n\\toption iface 'wl1_2'\\n\" > /etc/config/wpa3-sidecar; ")
        no_sc = "rm -f /usr/sbin/sc-hostapd /etc/init.d/wpa3-sidecar /etc/config/wpa3-sidecar /tmp/w/bin/wlctl; "

        def caps(prep):
            rc, o = p.sh(reset + prep + "EASYMESH_WLCTL=/tmp/w/bin/wlctl /usr/lib/easymesh-agent/radio-caps; echo RC=$?")
            return o
        o = caps(no_sc)
        stock_caps = ("wl0 bbss_akms 000fac02\nwl0 fbss_akms 000fac02\nwl0 ciphers 000fac04 000fac02\n"
                      "wl0 encryption none psk2 psk-mixed\nwl1 bbss_akms 000fac02\nwl1 fbss_akms 000fac02\n"
                      "wl1 ciphers 000fac04 000fac02\nwl1 encryption none psk2 psk-mixed\nRC=0\n")
        rep.check("radio-caps, stock: PSK on both radios (backhaul and fronthaul), CCMP + TKIP (WPA+WPA2 mixed), "
                  "none/psk2/psk-mixed; no SAE anywhere", o == stock_caps, o)
        o = caps(no_sc + "uci set wireless.ap2.pmf=required; uci commit wireless; ")
        rep.check("radio-caps: pmf required on ap2 adds PSK-SHA256 (00-0F-AC:6) on wl1 only",
                  "wl1 fbss_akms 000fac02 000fac06\n" in o and "wl1 bbss_akms 000fac02 000fac06\n" in o
                  and "wl0 fbss_akms 000fac02\n" in o, o)
        open(os.path.join(p.work, "fwver"), "w").write("116")
        o = caps(fake_sc)
        rep.check("radio-caps: wpa3-sidecar + the .116 firmware: SAE on the wl1 fronthaul list only (not backhaul, not "
                  "wl0), sae-mixed in wl1's encryption, the sidecar iface named",
                  "wl1 fbss_akms 000fac02 000fac08\n" in o and "wl1 bbss_akms 000fac02\n" in o
                  and "wl1 sae_sidecar wl1_2\n" in o and "wl1 encryption none psk2 psk-mixed sae-mixed\n" in o
                  and "wl0 fbss_akms 000fac02\n" in o and "wl0 encryption none psk2 psk-mixed\n" in o, o)
        open(os.path.join(p.work, "fwver"), "w").write("4201")
        o = caps(fake_sc)
        rep.check("radio-caps: wpa3-sidecar installed but wl1 on the stock .4201: no SAE", o == stock_caps, o)
        open(os.path.join(p.work, "fwver"), "w").write("116")
        o = caps(fake_sc + "uci set wpa3-sidecar.main.iface=wl0_1; uci commit wpa3-sidecar; ")
        rep.check("radio-caps: a sidecar iface outside wl1_N gives no SAE", o == stock_caps, o)
        p.sh(no_sc)

        # init: caps file, the agent's radio sections (M1 authentication flags), wifimngr-tch -K, controller hidden
        open(os.path.join(p.work, "caps-ref"), "w").write(stock_caps.replace("RC=0\n", ""))
        o, log = start(setup.replace("uci commit", "uci set wireless.ap2.public=0; uci commit") +
                       "\nsh /tmp/w/h.sh > /dev/null; C='uci -q -c /var/run/easymesh-agent/config'; "
                       "{ $C show mapagent | grep '@radio'; $C get mapcontroller.@ap[0].hidden; $C get mapcontroller.@ap[1].hidden; "
                       "cmp /var/run/easymesh-agent/radio-caps /tmp/w/caps-ref && echo caps-same; } > /tmp/w/r-radio")
        rr = open(os.path.join(p.work, "r-radio")).read() if os.path.exists(os.path.join(p.work, "r-radio")) else ""
        rep.check("init: radio sections from the caps file (device, band, encryption list) for map-agent's M1",
                  "mapagent.@radio[0].device='wl0'" in rr and "mapagent.@radio[0].band='2'" in rr
                  and "mapagent.@radio[0].encryption='none' 'psk2' 'psk-mixed'" in rr
                  and "mapagent.@radio[1].device='wl1'" in rr and "mapagent.@radio[1].band='5'" in rr, rr + o + log)
        rep.check("init: controller hidden per band from the stock public (ap0 public 1 -> 0, ap2 public 0 -> 1)",
                  rr.split("\n")[-4:-1] == ["0", "1", "caps-same"], rr)
        rep.check("init: wifimngr-tch gets -K $RUN/radio-caps; capabilities logged without keys",
                  "wifimngr-tch -S /var/run/easymesh-agent/ubus.sock -K /var/run/easymesh-agent/radio-caps" in o
                  and "radio capabilities: wl0 none psk2 psk-mixed;wl1 none psk2 psk-mixed;" in log and KEY not in log, o + log)

        # the uci shim on map-agent's PATH: map-agent's bare `uci commit wireless` would commit the system's pending
        # wireless deltas (/tmp/.uci); dropped, everything else is the stock uci
        rc, o = p.sh("cp /etc/config/wireless /tmp/w/wl.before; uci set wireless.wl0.ssid=pending-gui-edit; "
                     "mkdir -p /tmp/w/bin; printf '#!/bin/sh\\nshift 2; echo \"$*\" >> /tmp/w/ulog\\n' > /tmp/w/bin/logger; "
                     "chmod 755 /tmp/w/bin/logger; export PATH=/usr/lib/easymesh-agent/bin:/tmp/w/bin:$PATH; "
                     "uci commit wireless; echo rc=$?; cmp /etc/config/wireless /tmp/w/wl.before && echo file-same; "
                     "uci changes wireless; uci -q get wireless.wl0.ssid; cat /tmp/w/ulog; "
                     "uci -c /tmp/w/cfg-x commit wireless 2>&1; echo rc2=$?")
        rep.check("uci shim: map-agent's bare 'uci commit wireless' dropped (rc 0, /etc/config/wireless unchanged, the "
                  "pending GUI delta still pending, logged); other commands reach the stock uci",
                  "rc=0" in o and "file-same" in o and "wireless.wl0.ssid='pending-gui-edit'" in o
                  and "dropped map-agent's bare 'uci commit wireless'" in o and "pending-gui-edit\n" in o, o)
        p.sh("uci revert wireless; cmp /etc/config/wireless /tmp/w/wl.before")

        # db_get: Device Inventory identity (stock env, as tch_0010-generate-env writes it); send_serial 0 withholds it
        rc, o = p.sh(reset + "uci set env.var.serial=CP2140TEST1; uci set env.var.friendly_sw_version_activebank=20.3.c.0432-MR21.1; "
                     "uci set env.rip=envvars; uci set env.rip.eth_mac=02:00:5E:00:53:20; uci commit env; M=/lib/wifi/multiap; "
                     "echo \"[$($M db_get device.deviceinfo.SerialNumber)]\"; echo \"[$($M db_get device.deviceinfo.SoftwareVersion)]\"; "
                     "echo \"[$($M db_get device.deviceinfo.BaseMACAddress)]\"; echo \"[$($M db_get device.deviceinfo.Other)]\"; "
                     "uci set easymesh_agent.main.send_serial=0; uci commit easymesh_agent; "
                     "echo \"[$($M db_get device.deviceinfo.SerialNumber)]\"; echo \"[$($M db_get device.deviceinfo.SoftwareVersion)]\"")
        rep.check("db_get: serial, software version, base MAC (lower case) from env; unknown key empty; send_serial 0 -> "
                  "empty serial, version still sent",
                  o.split() == ["[CP2140TEST1]", "[20.3.c.0432-MR21.1]", "[02:00:5e:00:53:20]", "[]", "[]", "[20.3.c.0432-MR21.1]"], o)
        p.sh(reset)

        # cce: map-agent's "cce <ifname> <0|1>" -> wifi.ap.<ifname> add_vendor_ie / del_vendor_ie (the WFA CCE) on the
        # private bus through a recording ubus; strict ifname, 0/1 only; exit 0 and a log line otherwise
        rc, o = p.sh("mkdir -p /tmp/w/bin; printf '#!/bin/sh\\nshift 2; echo \"$*\" >> /tmp/w/clog\\n' > /tmp/w/bin/logger; "
                     "printf '#!/bin/sh\\necho \"$*\" >> /tmp/w/ulog; [ ! -f /tmp/w/ufail ]\\n' > /tmp/w/bin/ubus; "
                     "chmod 755 /tmp/w/bin/logger /tmp/w/bin/ubus; rm -f /tmp/w/ulog /tmp/w/clog /tmp/w/ufail; "
                     "export PATH=/tmp/w/bin:$PATH; M=/lib/wifi/multiap; "
                     "$M cce wl1 1; echo rc=$?; $M cce wl0 0; echo rc=$?; "
                     "$M cce wl9 1; echo rc=$?; $M cce 'wl1;reboot' 1; echo rc=$?; $M cce wds0_1_1 1; echo rc=$?; "
                     "$M cce wl1 2; echo rc=$?; $M cce; echo rc=$?; touch /tmp/w/ufail; $M cce wl1 1; echo rc=$?; "
                     "echo ULOG; cat /tmp/w/ulog; echo CLOG; cat /tmp/w/clog")
        ul = o.split("ULOG\n", 1)[-1].split("CLOG\n", 1)[0].splitlines()
        cl = o.split("CLOG\n", 1)[-1]
        ie = "{\"mgmt\":3,\"oui\":\"506f9a\",\"data\":\"1e\"}"
        rep.check("cce wl1 1 / wl0 0: add_vendor_ie / del_vendor_ie with the CCE on the private bus",
                  ul[:2] == ["-s /var/run/easymesh-agent/ubus.sock -t 5 call wifi.ap.wl1 add_vendor_ie " + ie,
                             "-s /var/run/easymesh-agent/ubus.sock -t 5 call wifi.ap.wl0 del_vendor_ie " + ie], o)
        rep.check("cce: every call exits 0 (as the other actions)", o.count("rc=0") == 8, o)
        rep.check("cce: no ubus call for a non-wifi-iface, a shell-meta name, a WDS netdev, a bad flag or no args",
                  len(ul) == 3, o)
        rep.check("cce: refusals and a failed ubus call logged",
                  "cce: 'wl9' is not a stock wifi-iface" in cl and "cce: 'wl1;reboot' is not a stock wifi-iface" in cl
                  and "cce: 'wds0_1_1' is not" in cl and "cce wl1: '2' is not 0 or 1" in cl and "cce: '' is not" in cl
                  and "cce wl1 1: wifi.ap.wl1 add_vendor_ie rc=1" in cl, cl)
        p.sh("rm -f /tmp/w/bin/ubus /tmp/w/bin/logger")

        # --- /lib/wifi/multiap: agent-view edits without /tmp/.uci
        os.makedirs(os.path.join(p.work, "cfg"), exist_ok=True)
        open(os.path.join(p.work, "cfg/mapagent"), "w").write(AGENT_VIEW)
        open(os.path.join(p.work, "cfg/wireless"), "w").write(open(os.path.join(a.pkg, "root/etc/easymesh-agent/wireless")).read()
                                                               + "\nconfig wifi-iface 'bh'\n\toption ifname 'wl1_2'\n")
        open(os.path.join(p.work, "old.sh"), "w").write(OLD_TEARDOWN)
        rc, o = p.sh("mkdir -p /tmp/w/bin; printf '#!/bin/sh\\nshift 2; echo \"$*\" >> /tmp/w/mlog\\n' > /tmp/w/bin/logger; "
                     "chmod 755 /tmp/w/bin/logger; export PATH=/tmp/w/bin:$PATH MULTIAP_CONFDIR=/tmp/w/cfg MULTIAP_SAVEDIR=/tmp/w/save; "
                     "/lib/wifi/multiap teardown_iface wl1; /lib/wifi/multiap write_credentials; "
                     "ls -A /tmp/.uci 2>/dev/null | wc -l; C='uci -q -c /tmp/w/cfg'; $C get mapagent.ap1.enabled; "
                     "$C get mapagent.ap0.enabled; $C get wireless.default_wl1.disabled; "
                     "$C get wireless.default_wl1.multi_ap_backhaul_ssid; $C get wireless.default_wl1.multi_ap_backhaul_key; "
                     "$C get wireless.default_wl0.multi_ap_backhaul_ssid || echo none; cat /tmp/w/mlog; "
                     "sh /tmp/w/old.sh /tmp/w/cfg wl0; ls /tmp/.uci")
        lines = o.split()
        rep.check("teardown/credentials: nothing in /tmp/.uci", lines[:1] == ["0"], o)
        rep.check("teardown: ap1 disabled, ap0 kept, wl1 stub disabled", lines[1:4] == ["0", "1", "1"], o)
        rep.check("credentials: bh SSID/key onto wl1's fronthaul only", lines[4:7] == ["bh", "backhaulkey1", "none"], o)
        rep.check("logged", "teardown_iface wl1 (agent view: ap ap1, iface default_wl1)" in o and "write_credentials (1 fronthaul(s))" in o, o)
        rep.check("the old uci -c version leaves a delta in /tmp/.uci", o.rstrip().endswith("mapagent"), o)

        # write_credentials (inside map-agent's M2 handler, before its BSS Configuration Extended Report) also puts
        # the PMF each stock BSS will run into the view's ieee80211w, which the report's RSN IE MFPC/MFPR is built
        # from: stock pmf enabled/required/disabled ->
        # 1/2/0, psk-mixed -> 0 (stock hostapd forces mfp 0 off AES-only), refused modes and torn-down APs untouched
        def pmf_view(prep, view=AGENT_VIEW):
            open(os.path.join(p.work, "cfg/mapagent"), "w").write(view)
            open(os.path.join(p.work, "cfg/wireless"), "w").write(
                open(os.path.join(a.pkg, "root/etc/easymesh-agent/wireless")).read()
                + "\nconfig wifi-iface 'bh'\n\toption ifname 'wl1_2'\n")
            rc, o = p.sh(reset + prep + "export MULTIAP_CONFDIR=/tmp/w/cfg MULTIAP_SAVEDIR=/tmp/w/save; "
                         "lua /lib/wifi/multiap-tch-apply.lua --credentials /tmp/w/cfg; C='uci -q -c /tmp/w/cfg'; "
                         "for i in default_wl0 default_wl1 bh; do echo \"$i=$($C get wireless.$i.ieee80211w || echo -)\"; "
                         "done; echo uci=$(ls -A /tmp/.uci 2>/dev/null | wc -l)")
            return o
        o = pmf_view("")
        rep.check("credentials: stock pmf 'enabled' -> ieee80211w 1 on wl0 and wl1 in the agent's view; the backhaul "
                  "wl1_2 (no stock wifi-ap) untouched; nothing in /tmp/.uci",
                  "default_wl0=1\ndefault_wl1=1\nbh=-\nuci=0\n" in o
                  and "ieee80211w from the stock pmf: wl0 1, wl1 1" in o, o)
        o = pmf_view("uci set wireless.ap2.pmf=required; uci set wireless.ap0.pmf=disabled; uci commit wireless; ")
        rep.check("credentials: pmf required on ap2 -> wl1 2, disabled on ap0 -> wl0 0",
                  "default_wl0=0\ndefault_wl1=2\n" in o, o)
        o = pmf_view("uci delete wireless.ap0.pmf; uci commit wireless; ")
        rep.check("credentials: no stock pmf option -> 0", "default_wl0=0\ndefault_wl1=1\n" in o, o)
        v = AGENT_VIEW.replace("option encryption 'psk2'", "option encryption 'psk-mixed'", 1)
        v = v.replace("option ifname 'wl1'\n\toption device 'wl1'\n\toption band '5'\n\toption type 'fronthaul'\n"
                      "\toption ssid 'mesh'\n\toption key 'abcdefgh123'\n\toption encryption 'psk2'",
                      "option ifname 'wl1'\n\toption device 'wl1'\n\toption band '5'\n\toption type 'fronthaul'\n"
                      "\toption ssid 'mesh'\n\toption key 'abcdefgh123'\n\toption encryption 'sae'")
        o = pmf_view("", v)
        rep.check("credentials: psk-mixed on wl0 -> 0 (stock pmf enabled ignored off AES-only); a refused sae on wl1 "
                  "-> untouched", "default_wl0=0\ndefault_wl1=-\n" in o, o)
        o = pmf_view("", AGENT_VIEW.replace("option encryption 'psk2'\n\toption enabled '1'\n\nconfig ap 'bh1'",
                                            "option encryption 'sae-mixed'\n\toption enabled '0'\n\nconfig ap 'bh1'"))
        rep.check("credentials: a torn-down wl1 (enabled 0) -> untouched", "default_wl0=1\ndefault_wl1=-\n" in o, o)
        p.sh(reset)

        # --- apply against a recording datamodel stand-in
        os.makedirs(os.path.join(p.work, "fake"), exist_ok=True)
        open(os.path.join(p.work, "fake/datamodel.lua"), "w").write(FAKE_DM)

        def apply(dm_in, view, env=""):
            open(os.path.join(p.work, "dm.in"), "w").write(dm_in)
            if os.path.exists(os.path.join(p.work, "dm.out")):
                os.remove(os.path.join(p.work, "dm.out"))
            open(os.path.join(p.work, "cfg/mapagent"), "w").write(view)
            rc, o = p.sh(env + " LUA_PATH='/tmp/w/fake/?.lua;;' lua /lib/wifi/multiap-tch-apply.lua /tmp/w/cfg; echo RC=$?")
            dm = open(os.path.join(p.work, "dm.out")).read() if os.path.exists(os.path.join(p.work, "dm.out")) else ""
            return o, dm

        supported = ("rpc.wireless.ap.@ap0.security.supported_modes=none wpa2-psk wpa-wpa2-psk\n"
                     "rpc.wireless.ap.@ap2.security.supported_modes=none wpa2-psk wpa-wpa2-psk\n")
        # stock wireless: ap0 iface wl0, ap2 iface wl1 (the stock rootfs layout)
        two = AGENT_VIEW.split("config ap 'bh1'")[0]
        o, dm = apply(supported, two)
        rep.check("apply: ssid, mode, key, haul flags, state for both, then one APPLY",
                  dm.count("SET rpc.wireless.ssid.@") == 2 and dm.count("security.mode=wpa2-psk") == 2
                  and dm.count("passphrase=<key>") == 2 and dm.count(".fronthaul=1") == 2 and dm.count(".state=1") == 2
                  and dm.count("APPLY") == 1 and dm.strip().endswith("APPLY") and "RC=0" in o, o + dm)
        rep.check("apply: key never printed", "abcdefgh123" not in o, o)
        cur = supported + "".join("rpc.wireless.ssid.@%s.ssid=mesh\nrpc.wireless.ap.@%s.security.mode=wpa2-psk\n"
                                  "rpc.wireless.ap.@%s.security.wpa_psk_passphrase=abcdefgh123\n"
                                  "uci.wireless.wifi-iface.@%s.fronthaul=1\nuci.wireless.wifi-iface.@%s.state=1\n"
                                  % (i, a_, a_, i, i) for i, a_ in (("wl0", "ap0"), ("wl1", "ap2")))
        o, dm = apply(cur, two)
        rep.check("apply: no change -> no set, no APPLY", dm == "" and "apply: no change" in o and "RC=0" in o, o + dm)
        o, dm = apply(supported, two.replace("'psk2'", "'sae'", 1))
        rep.check("apply: sae on a WPA2-only AP refused, the other applied", "REFUSED: encryption 'sae'" in o
                  and "RC=1" in o and dm.count("SET rpc.wireless.ssid.@wl1") == 1 and "@wl0" not in dm, o + dm)
        o, dm = apply(supported, two.replace("abcdefgh123", "short", 1))
        rep.check("apply: short key refused", "REFUSED: empty or long SSID, or a key outside 8-63 characters" in o and "RC=1" in o, o + dm)
        down = two.replace("option encryption 'psk2'\n\toption enabled '1'", "option encryption 'psk2'\n\toption enabled '0'", 1)
        o, dm = apply(cur, down)
        rep.check("apply: torn-down BSS left up by default", "real BSS left up" in o and dm == "", o + dm)
        o, dm = apply(cur, down, "MULTIAP_HW_DISABLE=1")
        rep.check("apply: MULTIAP_HW_DISABLE=1 sets state 0", "SET uci.wireless.wifi-iface.@wl0.state=0" in dm and "APPLY" in dm, o + dm)

        # --- security mapping, the wpa3-sidecar route, hidden
        def view2(enc0="psk2", enc1="psk2", hid1=None, ssid1="mesh", extra=""):
            v = two.replace("option encryption 'psk2'", "option encryption '%s'" % enc0, 1)
            i = v.index("config ap 'ap1'")
            v = v[:i] + v[i:].replace("option encryption 'psk2'", "option encryption '%s'" % enc1, 1) \
                .replace("option ssid 'mesh'", "option ssid '%s'" % ssid1, 1)
            if hid1 is not None:
                v = v.rstrip("\n") + "\n\toption hidden '%s'\n" % hid1
            return v + extra
        SC_ORIG = ("config wpa3-sidecar 'main'\n\toption enabled '0'\n\toption iface 'wl1_2'\n\toption ssid 'mine'\n"
                   "\toption hidden '1'\n\toption mode 'wpa2-wpa3'\n\toption sae_pwe '2'\n\toption transition_disable '0'\n"
                   "\toption secret_file '/tmp/w/scs/psk'\n")
        def sc_reset(conf=SC_ORIG, caps_line=True):
            rc, _ = p.sh("rm -rf /tmp/w/sccfg /tmp/w/scs /tmp/w/scinit.log /tmp/w/hidden.* /tmp/w/save/sys; mkdir -p /tmp/w/sccfg; "
                         "mkdir -m 700 /tmp/w/scs; printf 'usersecret1' > /tmp/w/scs/psk; chmod 600 /tmp/w/scs/psk; "
                         "printf '#!/bin/sh\\necho \"$*\" >> /tmp/w/scinit.log\\n' > /tmp/w/scinit; chmod 755 /tmp/w/scinit")
            open(os.path.join(p.work, "sccfg/wpa3-sidecar"), "w").write(conf)
            open(os.path.join(p.work, "radio-caps"), "w").write("wl1 fbss_akms 000fac02 000fac08\nwl1 sae_sidecar wl1_2\n"
                                                                if caps_line else "wl1 fbss_akms 000fac02\n")
        scenv = "MULTIAP_SIDECAR_CONFDIR=/tmp/w/sccfg MULTIAP_SIDECAR_INIT=/tmp/w/scinit"
        rdw = lambda n: open(os.path.join(p.work, n)).read() if os.path.exists(os.path.join(p.work, n)) else None
        def scget(k):
            rc, o = p.sh("uci -q -c /tmp/w/sccfg get wpa3-sidecar.main.%s" % k)
            return o.strip()

        sc_reset(caps_line=False)
        o, dm = apply(supported, view2(enc0="psk-mixed+tkip+aes"), scenv)
        rep.check("apply: psk-mixed+tkip+aes (WSC TKIP|AES) -> wpa-wpa2-psk", "SET rpc.wireless.ap.@ap0.security.mode=wpa-wpa2-psk" in dm
                  and "RC=0" in o, o + dm)
        for enc in ("psk2+tkip", "psk", "wpa2", "owe", "invalid"):
            o, dm = apply(supported, view2(enc0=enc), scenv)
            rep.check("apply: '%s' refused, wl0 untouched, wl1 applied" % enc, ("REFUSED: encryption '%s'" % enc) in o
                      and "RC=1" in o and "@wl0" not in dm and "@ap0" not in dm and "SET rpc.wireless.ssid.@wl1" in dm, o + dm)
        o, dm = apply(supported, view2(enc0="sae"), scenv)
        rep.check("apply: sae on 2.4 GHz refused (no SAE on this radio)", "wl0: REFUSED: encryption 'sae': no SAE on this radio" in o
                  and "RC=1" in o and "@ap0" not in dm, o + dm)
        o, dm = apply(supported, view2(enc0="sae-mixed"), scenv)
        rep.check("apply: sae-mixed on 2.4 GHz refused", "wl0: REFUSED: encryption 'sae-mixed': no SAE on this radio" in o
                  and "@ap0" not in dm, o + dm)
        o, dm = apply(supported, view2(enc1="sae-mixed"), scenv)
        rep.check("apply: sae-mixed on 5 GHz without the sidecar route (no .116/wpa3-sidecar) refused, sidecar untouched",
                  "wl1: REFUSED: encryption 'sae-mixed': no SAE on this radio (stock hostapd" in o and "@ap2" not in dm
                  and rdw("scinit.log") is None and rdw("sccfg/wpa3-sidecar") == SC_ORIG, o + dm)

        sc_reset()
        o, dm = apply(supported, view2(enc1="sae-mixed"), scenv)
        rc, perm = p.sh("ls -l /tmp/w/scs/psk | cut -c1-10; ls /tmp/.uci 2>/dev/null | wc -l; ls /tmp/w/scs")
        rep.check("apply: sae-mixed on 5 GHz with the sidecar route: the stock BSS gets the PSK half (wpa2-psk, SSID, key)",
                  "SET rpc.wireless.ap.@ap2.security.mode=wpa2-psk" in dm and "SET rpc.wireless.ssid.@wl1.ssid=mesh" in dm
                  and "SET rpc.wireless.ap.@ap2.security.wpa_psk_passphrase=<key>" in dm and dm.count("APPLY") == 1
                  and "RC=0" in o, o + dm)
        rep.check("apply: ... and the sidecar SAE (enabled, easymesh 1, same SSID, mode wpa3, transition_disable 0, "
                  "hidden from the stock BSS), the key in its secret file (0600), restarted once",
                  [scget(k) for k in ("enabled", "easymesh", "ssid", "mode", "transition_disable", "hidden", "iface", "sae_pwe")]
                  == ["1", "1", "mesh", "wpa3", "0", "0", "wl1_2", "2"] and rdw("scs/psk") == "abcdefgh123"
                  and perm.split()[0] == "-rw-------" and rdw("scinit.log") == "restart\n"
                  and "wpa3-sidecar wl1_2:" in o and "(taken; the previous config kept as pre-easymesh.*)" in o, o + perm)
        rep.check("apply: the user's sidecar config and secret kept byte for byte (pre-easymesh.*, 0600); nothing in /tmp/.uci; "
                  "key not printed", rdw("scs/pre-easymesh.config") == SC_ORIG and rdw("scs/pre-easymesh.psk") == "usersecret1"
                  and perm.split()[1] == "0" and "abcdefgh123" not in o, o + perm)
        cur5 = cur.replace("security.mode=wpa2-psk\nrpc.wireless.ap.@ap2", "security.mode=wpa2-psk\nrpc.wireless.ap.@ap2", 1)
        o, dm = apply(cur5, view2(enc1="sae-mixed"), scenv)
        rep.check("apply: sae-mixed again: no Transformer set, no APPLY, sidecar unchanged and not restarted (idempotent)",
                  dm == "" and "wpa3-sidecar wl1_2: unchanged" in o and rdw("scinit.log") == "restart\n" and "RC=0" in o, o + dm)
        o, dm = apply(cur5, view2(enc1="sae-mixed", ssid1="mesh2"), scenv)
        rep.check("apply: a new SSID with sae-mixed updates both halves (stock SSID, sidecar ssid; restart)",
                  "SET rpc.wireless.ssid.@wl1.ssid=mesh2" in dm and scget("ssid") == "mesh2"
                  and rdw("scinit.log") == "restart\nrestart\n" and rdw("scs/pre-easymesh.config") == SC_ORIG, o + dm)
        o, dm = apply(cur5, view2(enc1="psk2"), scenv)
        rep.check("apply: psk2 on 5 GHz gives the sidecar back: config and secret restored byte for byte, backups gone, restarted",
                  "wpa3-sidecar: given back" in o and rdw("sccfg/wpa3-sidecar") == SC_ORIG and rdw("scs/psk") == "usersecret1"
                  and rdw("scs/pre-easymesh.config") is None and rdw("scs/pre-easymesh.psk") is None
                  and rdw("scinit.log") == "restart\nrestart\nrestart\n", o + dm)
        o, dm = apply(cur5, view2(enc1="psk2"), scenv)
        rep.check("apply: psk2 again: the sidecar (not ours) is left alone", "wpa3-sidecar" not in o
                  and rdw("scinit.log") == "restart\nrestart\nrestart\n", o)
        sc_reset(SC_ORIG.replace("option enabled '0'", "option enabled '1'"))
        o, dm = apply(supported, view2(enc1="sae-mixed"), scenv)
        rep.check("apply: sae-mixed while the user runs the sidecar for their own BSS: refused, sidecar and wl1 untouched",
                  "REFUSED: encryption 'sae-mixed': the wpa3-sidecar (wl1_2) serves the user's own BSS" in o and "@ap2" not in dm
                  and rdw("scinit.log") is None and rdw("scs/psk") == "usersecret1" and "RC=1" in o, o + dm)
        o, dm = apply(supported, view2(extra="\nconfig ap 'bh2'\n\toption ifname 'wl1_2'\n\toption device 'wl1'\n\toption type 'backhaul'\n"
                                             "\toption ssid 'bh'\n\toption key 'backhaulkey1'\n\toption encryption 'psk2'\n\toption enabled '1'\n"), scenv)
        rep.check("apply: an agent BSS on the sidecar's enabled iface is refused (the stock hostapd must not raise it)",
                  "wl1_2: REFUSED: wl1_2 is the wpa3-sidecar's BSS" in o and "@ap4" not in dm and "@wl1_2" not in dm, o + dm)
        sc_reset()
        o, dm = apply(supported, view2(enc1="sae"), scenv)
        rep.check("apply: sae (WPA3-only) on 5 GHz refused even with the sidecar (it can only add SAE beside the stock BSS)",
                  "wl1: REFUSED: encryption 'sae': WPA3-only" in o and "@ap2" not in dm and rdw("scinit.log") is None, o + dm)

        # hidden (BSS Advanced Configuration -> mapagent ap 'hidden'): public 0 with the original kept; put back after
        sc_reset(caps_line=False)
        o, dm = apply(supported + "rpc.wireless.ap.@ap2.public=1\n", view2(hid1="1"), scenv)
        rep.check("apply: hidden 1 -> rpc.wireless.ap.@ap2.public=0, original kept in $RUN/hidden.ap2",
                  "SET rpc.wireless.ap.@ap2.public=0" in dm and rdw("hidden.ap2") == "1" and "hidden" in o and "@ap0.public" not in dm, o + dm)
        o, dm = apply(supported + "rpc.wireless.ap.@ap2.public=0\n", view2(hid1="1"), scenv)
        rep.check("apply: hidden 1 again: no set", "public" not in dm and rdw("hidden.ap2") == "1", o + dm)
        o, dm = apply(supported + "rpc.wireless.ap.@ap2.public=0\n", view2(), scenv)
        rep.check("apply: hidden gone -> public put back to 1, state removed", "SET rpc.wireless.ap.@ap2.public=1" in dm
                  and rdw("hidden.ap2") is None, o + dm)
        o, dm = apply(supported + "rpc.wireless.ap.@ap2.public=0\n", view2(), scenv)
        rep.check("apply: a BSS the user hid is never made public (no hidden option, no state)", "public" not in dm, o + dm)
        p.sh("rm -rf /tmp/w/sccfg /tmp/w/scs /tmp/w/radio-caps /tmp/w/hidden.* /tmp/w/scinit*")


        # --- bSTA hooks: /lib/wifi/multiap -> multiap-bsta with map-agent's argument shapes
        bw = os.path.join(p.work, "bin")
        os.makedirs(bw, exist_ok=True)
        open(os.path.join(bw, "wpa_cli"), "w").write(FAKE_WPA_CLI)
        os.chmod(os.path.join(bw, "wpa_cli"), 0o755)
        os.makedirs(os.path.join(p.work, "initd"), exist_ok=True)
        open(os.path.join(p.work, "initd/wlclient"), "w").write('#!/bin/sh\necho "wlclient $*" >> /tmp/w/initd.log\n')
        os.chmod(os.path.join(p.work, "initd/wlclient"), 0o755)
        wlc_path = p.path("etc/config/wlclient")
        benv = ("export PATH=/tmp/w/bin:$PATH MULTIAP_CONFDIR=/tmp/w/cfg MULTIAP_SAVEDIR=/tmp/w/save "
                "MULTIAP_BSTA_STATE=/tmp/w/bsta MULTIAP_MAPFILE=/tmp/w/run-multiap/multiap.backhaul "
                "MULTIAP_INITD=/tmp/w/initd; ")
        wf = lambda n: os.path.join(p.work, n)

        def rd(n):
            return open(wf(n)).read() if os.path.exists(wf(n)) else ""

        uci_left = []

        def hook(args, view=None, wstate=None, fail=None, down=False, clear=True, settle=False):
            """run /lib/wifi/multiap ARGS (SETTLE: give a background restart time); returns (stdout, wpa_cli
            lines, log, init calls). Each run's /tmp/.uci entry count goes to uci_left."""
            if view is not None:
                open(os.path.join(p.work, "cfg/mapagent"), "w").write(view)
            for n, v in (("wstate", wstate), ("wfail", fail)):
                if os.path.exists(wf(n)):
                    os.remove(wf(n))
                if v is not None:
                    open(wf(n), "w").write(v)
            if os.path.exists(wf("wdown")):
                os.remove(wf("wdown"))
            if down:
                open(wf("wdown"), "w").write("")
            if clear:
                for n in ("wcli.log", "mlog", "initd.log"):
                    if os.path.exists(wf(n)):
                        os.remove(wf(n))
            rc, o = p.sh(benv + "/lib/wifi/multiap " + args + "; echo RC=$?;" + (" sleep 2;" if settle else "")
                         + " echo UCI=$(ls -A /tmp/.uci 2>/dev/null | wc -l)")
            uci_left.append(o.rsplit("UCI=", 1)[-1].strip())
            return o, [l for l in rd("wcli.log").splitlines()], rd("mlog"), rd("initd.log")

        def wget(opt):
            rc, o = p.sh("uci -q get wlclient.main.%s || echo '<unset>'" % opt)
            return o.rstrip("\n")

        def aget(opt):
            rc, o = p.sh("uci -q -c /tmp/w/cfg get mapagent.bk1.%s || echo '<unset>'" % opt)
            return o.rstrip("\n")

        rc, o = p.sh("sh -n /lib/wifi/multiap-bsta && lua -e 'assert(loadfile(\"/lib/wifi/multiap-tch-bsta.lua\"))' && echo PARSE-OK")
        rep.check("stock sh -n multiap-bsta, stock Lua parses multiap-tch-bsta.lua", "PARSE-OK" in o, o)
        secrets_seen = []
        open(wlc_path, "w").write(WLCLIENT.replace("option backhaul '1'", "option backhaul '0'"))
        o, w, log, _ = hook("bsta_steer wlc1 " + BSSID1, view=bsta_view())
        rep.check("gate: a WAN wlclient (backhaul 0) is never steered", o.startswith("1\n") and w == []
                  and "not a wlclient backhaul STA" in log, o + log)
        open(wlc_path, "w").write(WLCLIENT)
        for bad in ("wlc2 " + BSSID1, "'wl c1' " + BSSID1, "'../x' " + BSSID1, "wlc1 zz:bb:cc:dd:ee:01", "wlc1 aa:bb",
                    "wlc1 'aa:bb:cc:dd:ee:01;reboot'"):
            o, w, log, _ = hook("bsta_steer " + bad)
            rep.check("bsta_steer refuses %s (prints 1, no supplicant command)" % bad, o.startswith("1\n") and w == [], o + str(w))
        o, w, log, _ = hook("bsta_steer wlc1 " + BSSID1.upper(), wstate="wpa_state=COMPLETED\nbssid=%s\n" % BSSID3)
        rep.check("bsta_steer: bssid, disconnect, disable, enable, reconnect; prints 0",
                  o.startswith("0\n") and w == ["wlc1 set_network 0 bssid " + BSSID1] + REJOIN, o + str(w))
        o, w, log, _ = hook("bsta_steer wlc1 " + BSSID1)
        rep.check("bsta_steer: the controller's resend (same target, same window) keeps the attempt",
                  o.startswith("0\n") and w == [] and "controller resend" in log, o + str(w) + log)
        o, w, log, _ = hook("bsta_steer wlc1 " + BSSID2)
        rep.check("bsta_steer: a new target in the window is steered", o.startswith("0\n") and len(w) == 5
                  and w[0].endswith(BSSID2), str(w))
        o, w, log, _ = hook("bsta_steer_with_disassoc wlc1 00:00:00:00:00:00")
        rep.check("bsta_steer_with_disassoc any: bssid any", o.startswith("0\n") and w[:1] == ["wlc1 set_network 0 bssid any"], o + str(w))
        p.sh("rm -f /tmp/w/bsta/wlc1.steer")
        o, w, log, _ = hook("bsta_steer wlc1 " + BSSID1, fail="disconnect")
        rep.check("bsta_steer: supplicant FAIL -> 1", o.startswith("1\n") and "refused or not running" in log, o + log)
        o, w, log, _ = hook("bsta_steer wlc1 " + BSSID1, down=True)
        rep.check("bsta_steer: no supplicant -> 1", o.startswith("1\n"), o)
        hook("bsta_steer wlc1 " + BSSID1)
        o, w, log, _ = hook("set_network_bssid wlc1 " + BSSID3, wstate="wpa_state=COMPLETED\nbssid=%s\n" % BSSID3)
        rep.check("set_network_bssid (steer timeout) back on the previous BSS: no rejoin, marker cleared",
                  w == ["wlc1 set_network 0 bssid " + BSSID3, "wlc1 enable_network 0", "wlc1 status"]
                  and not os.path.exists(wf("bsta/wlc1.steer")), str(w))
        o, w, log, _ = hook("set_network_bssid wlc1 " + BSSID3, wstate="wpa_state=ASSOCIATING\nbssid=%s\n" % BSSID1)
        rep.check("set_network_bssid while still on the failed target: rejoin", w[-4:] == REJOIN, str(w))
        o, w, log, _ = hook("set_network_bssid wlc1 00:00:00:00:00:00", wstate="wpa_state=DISCONNECTED\n")
        rep.check("set_network_bssid with no previous BSSID: any + rejoin",
                  w[0] == "wlc1 set_network 0 bssid any" and w[-4:] == REJOIN, str(w))
        o, w, log, _ = hook("write_bsta_config wlc1", view=bsta_view(bssid=BSSID1))
        rep.check("write_bsta_config pins the agent's BSSID in wlclient UCI and the supplicant",
                  wget("bssid") == BSSID1 and w == ["wlc1 set_network 0 bssid " + BSSID1] and "(changed)" in log, wget("bssid") + str(w) + log)
        o, w, log, _ = hook("write_bsta_config wlc1")
        rep.check("write_bsta_config again: unchanged", "(unchanged)" in log and wget("bssid") == BSSID1, log)
        o, w, log, _ = hook("bsta_clear_bssid wlc1", view=bsta_view(bssid=BSSID1, enabled="0"))
        rep.check("bsta_clear_bssid: agent view enabled 1 and no bssid; wlclient unpinned; supplicant any",
                  aget("bssid") == "<unset>" and aget("enabled") == "1" and wget("bssid") == "<unset>"
                  and w == ["wlc1 set_network 0 bssid any"], aget("bssid") + aget("enabled") + wget("bssid") + str(w))
        o, w, log, _ = hook("bsta_blacklist_bssid_set wlc1 %s %s" % (BSSID2, BSSID3.upper()))
        rep.check("blacklist set: both recorded, bssid_ignore set",
                  w == ["wlc1 set_network 0 bssid_ignore %s %s" % (BSSID2, BSSID3)] and rd("bsta/wlc1.ignore").split() == [BSSID2, BSSID3]
                  and "not enforced" in log, str(w) + log)
        o, w, log, _ = hook("bsta_steer wlc1 " + BSSID2)
        rep.check("steer to an ignored (downstream) BSSID is refused", o.startswith("1\n") and w == [] and "ignore list" in log, o + log)
        o, w, log, _ = hook("bsta_blacklist_bssid_set wlc1 %s bogus" % BSSID1)
        rep.check("blacklist set with a bad BSSID: nothing changed", w == [] and rd("bsta/wlc1.ignore").split() == [BSSID2, BSSID3], str(w))
        o, w, log, _ = hook("bsta_blacklist_bssid_clear")
        rep.check("blacklist clear: bssid_ignore emptied, record gone",
                  w == ["wlc1 set_network 0 bssid_ignore "] and not os.path.exists(wf("bsta/wlc1.ignore")), str(w))

        # credentials (bsta_to_wireless): agent view -> wlclient UCI + secret file, restart only on a change
        p.sh("rm -rf /etc/wlclient")
        o, w, log, init = hook("bsta_to_wireless", view=bsta_view(bssid=BSSID1), settle=True)
        rc, sec = p.sh("ls -ld /etc/wlclient /etc/wlclient/psk; cat /etc/wlclient/psk")
        rep.check("bsta_to_wireless: SSID (quote/&/slash/backslash) exact, WPA-PSK, BSSID; restart",
                  wget("ssid") == BH_SSID and wget("key_mgmt") == "WPA-PSK" and wget("bssid") == BSSID1
                  and init == "wlclient restart\n" and "credentials changed; wlclient restarting" in log, wget("ssid") + log + init)
        rep.check("bsta_to_wireless: secret file exact, 0600 in a 0700 dir",
                  BH_KEY + "\n" in sec and "-rw-------" in sec and "drwx------" in sec, sec)
        secrets_seen.append(o + log + "\n".join(w) + open(wlc_path).read())
        o, w, log, init = hook("bsta_to_wireless", settle=True)
        rep.check("bsta_to_wireless again: unchanged, no restart", init == "" and "unchanged" in log, log + init)
        for enc, km in (("sae", "SAE"), ("sae-mixed", "WPA-PSK SAE"), ("psk-mixed", "WPA-PSK"), ("psk+sae", "WPA-PSK SAE")):
            o, w, log, init = hook("bsta_to_wireless", view=bsta_view(bssid=BSSID1, encryption=enc), settle=True)
            rep.check("bsta_to_wireless %s -> key_mgmt %s, restart" % (enc, km), wget("key_mgmt") == km and init == "wlclient restart\n",
                      wget("key_mgmt") + init + log)
        before = pkgroot.sha(wlc_path)
        for label, view in (("psk2+tkip", bsta_view(encryption="psk2+tkip")), ("none", bsta_view(encryption="none")),
                            ("wpa2 (enterprise)", bsta_view(encryption="wpa2")), ("short key", bsta_view(key="short")),
                            ("key over 63", bsta_view(key="k" * 64)), ("SSID over 32", bsta_view(ssid="x" * 33)),
                            ("empty SSID", bsta_view(ssid=""))):
            o, w, log, init = hook("bsta_to_wireless", view=view, settle=True)
            rep.check("bsta_to_wireless refuses %s: wlclient unchanged, no restart" % label,
                      "REFUSED" in log and init == "" and pkgroot.sha(wlc_path) == before, log + init)
            secrets_seen.append(o + log)
        o, w, log, init = hook("bsta_to_wireless", view=bsta_view(key="", encryption="psk+sae", bssid=BSSID1), settle=True)
        rep.check("bsta_to_wireless without a key keeps the stored secret", "unchanged" in log and init == ""
                  and BH_KEY + "\n" in p.sh("cat /etc/wlclient/psk")[1], log + init)
        o, w, log, init = hook("bsta_to_wireless", view=bsta_view(bssid=BSSID2, encryption="psk+sae"), settle=True)
        rep.check("bsta_to_wireless with only a new BSSID: no restart, supplicant re-pinned",
                  init == "" and w == ["wlc1 set_network 0 bssid " + BSSID2] and wget("bssid") == BSSID2, str(w) + init + log)
        o, w, log, init = hook("bsta_to_wireless", view=bsta_view(bssid=BSSID2, encryption="psk+sae", enabled="0"))
        rep.check("bsta_to_wireless with the bSTA disabled by the agent: disconnect + disable_network",
                  w == ["wlc1 disconnect", "wlc1 disable_network 0"], str(w))
        o, w, log, init = hook("bsta_to_wireless", view=bsta_view(onboarded="0"))
        rep.check("bsta_to_wireless before onboarding: nothing", init == "" and w == [] and "not onboarded" in log, log)
        p.sh("uci set wlclient.main.enabled=0; uci commit wlclient")
        o, w, log, init = hook("bsta_to_wireless", view=bsta_view(bssid=BSSID1, encryption="sae"), settle=True)
        rep.check("bsta_to_wireless with wlclient disabled: stored, not started", init == "" and "wlclient is disabled" in log, log + init)
        p.sh("uci set wlclient.main.enabled=1; uci commit wlclient")

        # enable / disable / scan / link selection (runtime only)
        o, w, log, _ = hook("bsta_enable_all", view=bsta_view(enabled="0"))
        rep.check("bsta_enable_all: agent view enabled 1, enable_network + reconnect",
                  aget("enabled") == "1" and w == ["wlc1 enable_network 0", "wlc1 reconnect"], aget("enabled") + str(w))
        o, w, log, _ = hook("bsta_scan_on_enabled", view=bsta_view(onboarded="0"))
        rep.check("bsta_scan_on_enabled skips a bSTA without credentials", w == [], str(w))
        o, w, log, _ = hook("bsta_scan wlc1", view=bsta_view())
        rep.check("bsta_scan: enable_network + reconnect", w == ["wlc1 enable_network 0", "wlc1 reconnect"], str(w))
        two = bsta_view(extra="\nconfig bsta 'bk2'\n\toption ifname 'wlc2'\n\toption band '2'\n\toption enabled '1'\n\toption priority '1'\n")
        o, w, log, _ = hook("bsta_disable_lower_priority wlc1", view=two)
        rc, o2 = p.sh("uci -q -c /tmp/w/cfg get mapagent.bk2.enabled")
        rep.check("bsta_disable_lower_priority: lower-priority wlc2 disabled in the view; no command for a non-wlclient bSTA",
                  o2.strip() == "0" and aget("enabled") == "1" and w == [], o2 + str(w))
        o, w, log, _ = hook("bsta_use_link wlc1", view=bsta_view())
        rep.check("bsta_use_link wlc1: own link kept", w == [], str(w))
        o, w, log, _ = hook("bsta_use_link none")
        rep.check("bsta_use_link none: disconnect + disable_network", w == ["wlc1 disconnect", "wlc1 disable_network 0"], str(w))
        o, w, log, _ = hook("bsta_updown wlc1 up 0")
        o2, w2, _, _ = hook("bsta_updown wlc1 up 1")
        o3, w3, _, _ = hook("bsta_updown wlc1 down")
        o4, w4, log4, _ = hook("bsta_updown wlc1 sideways")
        rep.check("bsta_updown: up 0 nothing, up 1 enable+reconnect, down disconnect+disable, bad action refused",
                  w == [] and w2 == ["wlc1 enable_network 0", "wlc1 reconnect"] and w3 == ["wlc1 disconnect", "wlc1 disable_network 0"]
                  and w4 == [] and "refused" in log4, str((w, w2, w3, w4)))
        o, w, log, _ = hook("bsta_set_channel wlc1 36 80")
        rep.check("bsta_set_channel: no action", w == [] and "no Homeware action" in log, log)

        # the uplink file map-agent reads back
        mf = wf("run-multiap/multiap.backhaul")
        o, w, log, _ = hook("set_uplink wifi wlc1 AA:BB:CC:DD:EE:10")
        j1 = json.loads(rd("run-multiap/multiap.backhaul") or "{}")
        hook("set_uplink_backhaul_info 02:00:00:00:00:aa %s" % BSSID1)
        j2 = json.loads(rd("run-multiap/multiap.backhaul") or "{}")
        rep.check("set_uplink / set_uplink_backhaul_info: the JSON map-agent parses",
                  j1 == {"type": "wifi", "ifname": "wlc1", "macaddr": "aa:bb:cc:dd:ee:10"}
                  and j2 == dict(j1, backhaul_device_id="02:00:00:00:00:aa", backhaul_macaddr=BSSID1), str((j1, j2)))
        o, w, log, _ = hook("bsta_steer_with_disassoc wlc1 " + BSSID3)
        rep.check("bsta_steer_with_disassoc with the uplink on the same bSTA: one steer", o.startswith("0\n") and len(w) == 5, str(w))
        hook("unset_uplink eth")
        kept = os.path.exists(mf)
        hook("unset_uplink wifi")
        rep.check("unset_uplink: only the matching type removes the file", kept and not os.path.exists(mf))
        hook("set_uplink eth eth1 02:00:00:00:00:01")
        o, w, log, _ = hook("bstas_down")
        rep.check("bstas_down: uplink file gone, bSTA disconnected and disabled",
                  not os.path.exists(mf) and w == ["wlc1 disconnect", "wlc1 disable_network 0"], str(w))
        for bad in ("vlan eth1 02:00:00:00:00:01", "eth 'eth1;x' 02:00:00:00:00:01", "wifi wlc1 nope"):
            o, w, log, _ = hook("set_uplink " + bad)
            rep.check("set_uplink refuses %s" % bad, not os.path.exists(mf) and "refused" in log, log)
        open(wf("k"), "w").write(BH_KEY)
        o, w, log, _ = hook('set_ap_psk wl0 "$(cat /tmp/w/k)"')
        os.remove(wf("k"))
        rep.check("unsupported hook logged by name only (set_ap_psk carries a key)",
                  "unsupported: set_ap_psk (2 argument(s) not logged)" in log, log)
        secrets_seen.append(o + log)
        rep.check("bSTA hooks: nothing in /tmp/.uci after any hook", uci_left and set(uci_left) == {"0"}, str(uci_left))
        rep.check("bSTA hooks: the key never reached stdout, a log, a supplicant command or the wlclient config",
                  not any(BH_KEY in x for x in secrets_seen) and BH_KEY not in open(wlc_path).read())

        # init: the bsta section for a pre-provisioned wlclient backhaul STA, and the M2 onboarding flag
        o, log = start(setup.replace("uci commit", "uci set easymesh_agent.main.bsta=wlc1; uci commit") +
                       "\nsh /tmp/w/h.sh > /dev/null; C='uci -q -c /var/run/easymesh-agent/config'; "
                       "{ $C get mapagent.@bsta[0].onboarded; $C get mapagent.@bsta[0].encryption; $C get mapagent.@bsta[0].bssid; "
                       "$C get mapagent.@bsta[0].key || echo nokey; $C get mapagent.agent.eth_onboards_wifi_bhs; } > /tmp/w/r-init; "
                       "$C get mapagent.@bsta[0].ssid > /tmp/w/r-bssid")
        rep.check("init: a provisioned wlclient bSTA is onboarded in the agent view (SSID exact, AKM, BSSID, no key); M2 flag 1",
                  rd("r-init").split() == ["1", "sae", BSSID1, "nokey", "1"] and rd("r-bssid").rstrip("\n") == BH_SSID,
                  rd("r-init") + o + log)
        o, log = start(setup + "\nsh /tmp/w/h.sh > /dev/null; uci -q -c /var/run/easymesh-agent/config "
                       "get mapagent.agent.eth_onboards_wifi_bhs > /tmp/w/r-init")
        rep.check("init: no bsta -> M2 flag 0", rd("r-init").split() == ["0"], rd("r-init") + o)
        os.remove(wlc_path)
        p.sh("rm -rf /etc/wlclient")

        if staged:
            rc, o = p.opkg("remove easymesh-agent")
            rep.check("opkg remove", rc == 0 and "Removing package easymesh-agent" in o, o)
            rc, o = p.opkg("remove wifimngr-tch")
            left = {k: v for k, v in pkgroot.diff(base, p.snapshot()).items()
                    if not k.startswith(("etc/config/", "tmp", "var"))}
            rep.check("removed: root is stock again (apart from the test's uci edits)", rc == 0 and left == {}, str(left))
    finally:
        p.close()

    if staged:
        # preinst refuses a /lib/wifi/multiap that is not the package's own, and nothing else: a reinstall over its
        # own copy passes
        r = pkgroot.Root(a.rootfs)
        try:
            seed_rip(r)
            r.put(ipk)
            r.put(wipk)
            r.opkg("install /tmp/w/" + os.path.basename(wipk))
            r.sh("mkdir -p /lib/wifi; echo x > /lib/wifi/multiap")
            before = r.snapshot()
            rc, o = r.opkg("install /tmp/w/" + os.path.basename(ipk))
            rep.check("preinst refuses: foreign /lib/wifi/multiap, nothing changed",
                      rc != 0 and "not from this package" in o and pkgroot.diff(before, r.snapshot()) == {}, o)
            r.sh("rm -f /lib/wifi/multiap; rmdir /lib/wifi")
            rc, o = r.opkg("install /tmp/w/" + os.path.basename(ipk))
            rc2, o2 = r.opkg("install --force-reinstall /tmp/w/" + os.path.basename(ipk))
            rep.check("preinst passes a reinstall over the package's own /lib/wifi/multiap",
                      rc == 0 and rc2 == 0 and "not from this package" not in o2, o + o2)
        finally:
            r.close()

    # traffic separation on a wired backhaul (ts.sh, ts-plan.lua): own stock root
    ts_wired.run(a.rootfs, a.pkg, rep, a.gui_helper)
    # ... and over a Wi-Fi (4-address) backhaul (ts_wifi): own stock root
    ts_wifi.run(a.rootfs, a.pkg, rep)
    # Profile-1/2 bSTA disallowed: own stock root
    bsta_disallow.run(a.rootfs, a.pkg, rep)
    ifalias.run(a.rootfs, a.pkg, rep)
    subprocess.run(["rm", "-rf", out])
    return rep.done()


if __name__ == "__main__":
    sys.exit(main())
