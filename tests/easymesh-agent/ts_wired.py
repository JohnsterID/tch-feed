#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Offline test of the easymesh-agent traffic-separation apply (r2-ts-wired: /usr/lib/easymesh-agent/ts.sh +
ts-plan.lua, wired in by /lib/wifi/multiap's `ts` dispatch) in a stock 20.3.c MR21.1 root: the stock BusyBox ash, uci
and Lua under qemu-arm (tests/pkgroot.py), with recorders for bcmswconfig/mdkshell (switch state per unit, as the stock
bcmswconfig acts), ebtables (stateful, one stock FORWARD rule seeded),
the init scripts and apply-rollback (the real helper's static `check` of every batch, then uci batch + commit +
the reload lines). One scenario runs the real apply-rollback.sh end to end (start, status, cancel).

Checks: the gate (ts_wired 0 = the old log line); map-agent's call shapes; the UCI each action produces on a
gateway and a satellite, against what the tch-gui-unhide VLAN helper writes for the same VLAN (its Lua run against a
uci-backed stand-in for Transformer); idempotence (a repeated burst applies nothing); keep none / cleanup giving the
pre-TS files byte for byte, with the SF2 unit 1 out of VLAN mode (the bcmsw_ext trap); refusals (bad input, no
backhaul port, GUI VLANs on, overlapping subnet, pending changes, a failed reload check); ebtables in our own chain
only; the debounced detached applier (one transaction for a burst); stock sh -n and Lua parsing.
The GUI comparison needs tch-gui-unhide's src/common/lan/www/lua/ethernet-vlan_helper.lua (--gui-helper, or
TGU_VLAN_HELPER in the environment); without it that one check is skipped with a note.
Usage: ts_wired.py --rootfs ROOTFS [--pkg packages/easymesh-agent] [--gui-helper FILE]   (run.py calls run())
"""
import argparse, os, re, subprocess, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import pkgroot

REPO = pkgroot.REPO
PKGS4 = ("network", "firewall", "dhcp", "wireless")
# tch-gui-unhide's VLAN helper (src/common/lan/www/lua/ethernet-vlan_helper.lua), for the GUI comparison
GUI_HELPER = os.environ.get("TGU_VLAN_HELPER", "")

# a stock-shaped DJA0231 MR21.1 network config (board.d/02_network + uci-defaults tch_0020/0030; a DJA0231's
# 9dbe9487 file without its PPP defaults)
NETWORK = """config interface 'loopback'
	option ifname 'lo'
	option proto 'static'
	option ipaddr '127.0.0.1'
	option netmask '255.0.0.0'

config globals 'globals'
	option default_ps '0'

config interface 'lan'
	option type 'bridge'
	option ifname 'eth0 eth1 eth2 eth3'
	option proto 'static'
	option netmask '255.255.255.0'
	option ip6assign '64'
	option ip6hint '0'
	option force_link '1'
	option rpfilter '1'
	list pppoerelay ''
	option ipaddr '192.168.0.1'

config switch
	option name 'bcmsw'
	option reset '1'
	option enable_vlan '0'

config interface 'Guest1'
	option proto 'static'
	option ip6assign '64'
	option ip6hint '1'
	option netmask '255.255.255.128'
	option ipaddr '192.168.2.126'
	option ifname 'wl0_1'
	option force_link '1'
	option rpfilter '1'

config interface 'Guest1_5GHz'
	option proto 'static'
	option ip6assign '64'
	option ip6hint '2'
	option netmask '255.255.255.128'
	option ipaddr '192.168.2.254'
	option ifname 'wl1_1'
	option force_link '1'
	option rpfilter '1'

config interface 'wan6'
	option proto 'dhcpv6'
	option ifname 'eth4'

config interface 'wan'
	option proto 'dhcp'
	option metric '1'
	option ifname 'eth4'
"""

FAKE_LOGGER = '#!/bin/sh\nshift 2 2>/dev/null\necho "$*" >> /tmp/w/log\n'

# switch state per unit in /tmp/w/sw.state ("UNIT enable|disable"), commands in /tmp/w/sw.log
SWSTATE = r"""setst() { grep -v "^$1 " /tmp/w/sw.state 2>/dev/null > /tmp/w/sw.state.n; echo "$1 $2" >> /tmp/w/sw.state.n; mv /tmp/w/sw.state.n /tmp/w/sw.state; }
"""
FAKE_BCMSWCONFIG = "#!/bin/sh\n# recorder for the stock bcmswconfig (disassembly: reset reaches unit 0 only; load skips anonymous switch sections)\n" + SWSTATE + r"""
case "$1" in
reset) echo "reset" >> /tmp/w/sw.log; setst 0 disable ;;
load)
	for s in $(uci -q show network | sed -n 's/^network\.\([A-Za-z0-9_]*\)=switch$/\1/p'); do
		t=$(uci -q get network.$s.type) || t=$s
		[ "$t" = bcmsw ] || continue
		u=$(uci -q get network.$s.unit) || u=0
		if [ "$(uci -q get network.$s.enable_vlan)" = 1 ]; then m=enable; else m=disable; fi
		echo "$u:switch vlan $m" >> /tmp/w/sw.log; setst $u $m
		for v in $(uci -q show network | sed -n 's/^network\.\([^=]*\)=switch_vlan$/\1/p'); do
			[ "$(uci -q get network.$v.device)" = "$s" ] || continue
			echo "$u:vlan $(uci -q get network.$v.vlan) $(uci -q get network.$v.ports)" >> /tmp/w/sw.log
		done
	done ;;
esac
exit 0
"""
FAKE_MDKSHELL = "#!/bin/sh\n" + SWSTATE + r"""echo "mdkshell $*" >> /tmp/w/sw.log
case "$*" in *:switch\ vlan\ disable) setst "${1%%:*}" disable ;; esac
exit 0
"""
FAKE_INIT = r"""#!/bin/sh
echo "%s $1" >> /tmp/w/init.log
[ "%s" = network ] && [ "$1" = reload ] && { /usr/bin/bcmswconfig reset; /usr/bin/bcmswconfig load network; }
exit 0
"""
# stateful filter-table chains in /tmp/w/eb/<chain>; every call in /tmp/w/eb.log. Listings carry the stock
# ebtables(-legacy) chain header ("Bridge chain: %s, entries: %d, policy: %s"); a listing of the whole table has one
# per chain. With /tmp/w/eb-list-fail, a listing of EM_TS (or of the table) fails once a deletion was refused
# (/tmp/w/eb-del-seen), as one can after a refused deletion (the table's lock held by another ebtables, ENOMEM)
FAKE_EBTABLES = r"""#!/bin/sh
d=/tmp/w/eb; mkdir -p $d; echo "$*" >> /tmp/w/eb.log
[ "$1" = -t ] && shift 2
hdr() { echo "Bridge chain: $1, entries: $(grep -c . $d/$1), policy: $(cat $d/$1.policy 2>/dev/null || echo ACCEPT)"; }
if [ "$1" = -L ] && [ $# -eq 1 ]; then
	[ -f /tmp/w/eb-list-fail ] && [ -f /tmp/w/eb-del-seen ] && exit 255
	echo "Bridge table: filter"; for c in $d/*; do case $c in *.policy|*.n) continue ;; esac; echo; hdr ${c##*/}; cat $c; done
	exit 0
fi
op=$1; ch=$2; shift 2; f=$d/$ch
case $op in
-N) [ -f $f ] && { echo "Chain $ch already exists." >&2; exit 255; }; : > $f; echo ACCEPT > $f.policy ;;
-P) [ -f $f ] || exit 255; case "$1" in ACCEPT|DROP|RETURN) echo "$1" > $f.policy ;; *) exit 255 ;; esac ;;
-X) [ -f $f ] || exit 255; grep -q -- "-j $ch\$" $d/* && { echo "chain $ch is referenced" >&2; exit 255; }; rm -f "/tmp/w/eb/$ch" "/tmp/w/eb/$ch.policy" ;;
-F) [ -f $f ] || exit 255; : > $f ;;
-L) [ -f $f ] || { echo "Chain '$ch' doesn't exist." >&2; exit 255; }
    [ -f /tmp/w/eb-list-fail ] && [ -f /tmp/w/eb-del-seen ] && [ "$ch" = EM_TS ] && exit 255; hdr $ch; cat $f ;;
-A) [ -f $f ] || exit 255; [ -f /tmp/w/eb-fail ] && exit 255; echo "$*" >> $f ;;
-I) [ -f $f ] || exit 255; case "$1" in [0-9]*) shift ;; esac; { echo "$*"; cat $f; } > $f.n; mv $f.n $f ;;
-D) [ -f $f ] || exit 255; [ -f /tmp/w/eb-del-fail ] && { : > /tmp/w/eb-del-seen; exit 255; }; n=$(grep -n -x -F -- "$*" $f | head -1 | cut -d: -f1); [ -n "$n" ] || exit 255; sed -i "${n}d" $f ;;
esac
exit 0
"""
# The boot hook apply-rollback wrote before 2026.12.15-1 (the feed's base, e131ae37; GUARD_DIR expanded): it restores,
# removes the guard without checking, and returns 0 (so the stock uci_apply_defaults deletes it)
LEGACY_HOOK = r"""# apply-rollback boot guard (one-shot, written by apply-rollback.sh).
# Restores the pre-change UCI files of a transaction that was never confirmed.
_g='/etc/apply-rollback'
for _d in "$_g"/*; do
	[ -f "$_d/pkgs" ] || continue
	_id=${_d##*/}
	for _p in $(cat "$_d/pkgs"); do
		[ -f "$_d/$_p.raw" ] || continue
		cp "$_d/$_p.raw" "/etc/config/.$_p.ar-boot" && mv "/etc/config/.$_p.ar-boot" "/etc/config/$_p"
	done
	mkdir -p "/tmp/apply-rollback/$_id"
	echo rolled_back_at_boot >"/tmp/apply-rollback/$_id/state"
	echo "$(date) boot guard restored [$(tr '\n' ' ' <"$_d/pkgs")] for $_id" >>"$_g/boot-guard.log"
	logger -t apply-rollback "boot guard restored $_id" 2>/dev/null
	rm -rf "${_d:?}"
done
true
"""
# Flow Cache control: every call in /tmp/w/fc.log; with /tmp/w/fc-fail every flush fails
FAKE_FCCTL = r"""#!/bin/sh
echo "$*" >> /tmp/w/fc.log
[ -f /tmp/w/fc-fail ] && exit 1
exit 0
"""
# iptables/ip6tables recorder: user chains of the filter table in /tmp/w/ipt.<name> as `-N <chain>` lines (seeded
# by the test); -S lists them, -X deletes one (fails when it is absent), everything else is only logged
FAKE_IPT = r"""#!/bin/sh
n=${0##*/}; f=/tmp/w/ipt.$n
echo "$n $*" >> /tmp/w/ipt.log
[ "$1" = -t ] && { tab=$2; shift 2; } || tab=filter
[ "$tab" = filter ] || exit 0
case "$1" in
-S) [ -f "$f" ] && cat "$f"; exit 0 ;;
-X) grep -qx -- "-N $2" "$f" 2>/dev/null || exit 1
    grep -vx -- "-N $2" "$f" > "$f.n"; mv "$f.n" "$f" ;;
esac
exit 0
"""
# apply-rollback stand-in: the real helper's static checks, then the batch, commits and reload lines at once
FAKE_AR = r"""#!/bin/sh
A=/tmp/w/ar; mkdir -p $A
REAL=/usr/lib/easymesh-agent/apply-rollback.sh
case "$1" in
start)
	shift; c=""; I=""
	while getopts i:p:b:r:t:c:I: o; do case $o in i) id=$OPTARG ;; p) pk=$OPTARG ;; b) b=$OPTARG ;; r) r=$OPTARG ;;
		t) t=$OPTARG ;; c) c=$OPTARG ;; I) I=$OPTARG ;; esac; done
	echo "start pkgs=[$pk] t=$t c=$c I=$I" >> $A/calls
	# /tmp/w/ar-busy: refused while another transaction holds apply-rollback, as the real one does
	# /tmp/w/ar-failbackup: the worker's backup failed (nothing committed), start exits 5
	if [ -f /tmp/w/ar-failbackup ]; then mkdir -p $A/$id; echo failed_backup > $A/$id/state; echo "id=$id"; echo "state=failed_backup"; exit 5; fi
	if [ -f /tmp/w/ar-busy ]; then for st in $A/*/state; do case "$(cat $st)" in
		staged|committing|armed|reloading|reloaded|rolling_back) echo "state=refused_busy"; echo busy >> $A/calls; exit 3 ;;
	esac; done; fi
	out=$($REAL check "$b" "$r" $pk 2>&1) || { echo "$out"; echo "state=invalid"; echo "check-failed $out" >> $A/calls; exit 2; }
	mkdir -p $A/$id; cp $b $A/$id/batch; cp $r $A/$id/reload; echo "$pk" > $A/$id/pkgs; cat $b >> $A/batches
	for p in $pk; do cp /etc/config/$p $A/$id/$p.bak; done
	uci batch < $b 2> $A/$id/uci.err
	if [ -s $A/$id/uci.err ]; then for p in $pk; do uci revert $p; done; echo failed_batch > $A/$id/state
		echo "state=failed_batch"; echo "uci-error $(cat $A/$id/uci.err)" >> $A/calls; exit 4; fi
	for p in $pk; do uci commit $p; done
	cp /tmp/w/eb/EM_TS $A/$id/eb.at-reload 2>/dev/null   # the isolation rules when the new bridges come up
	while read -r l; do case "$l" in sleep*) ;; *) sh -c "$l" ;; esac; done < $r
	if [ -f /tmp/w/ar-fail ]; then
		echo failed_route_check > $A/$id/state; echo _restore > $A/$id/then   # the timer rolls back next
	else echo reloaded > $A/$id/state; fi
	# /tmp/w/ar-start-hook: run once while start is still going (a service restart before ts.sh records the start)
	if [ -f /tmp/w/ar-start-hook ]; then sh /tmp/w/ar-start-hook; rm -f /tmp/w/ar-start-hook; fi
	if [ -f /tmp/w/ar-start-late ]; then echo "id=$id"; echo "state=created"; exit 5; fi
	echo "id=$id"; echo "state=armed"; echo "token=tok-$id"; exit 0 ;;
status) [ -f /tmp/w/ar-slow ] && sleep 6
	[ -d "/tmp/w/ar/$2" ] || { echo "unknown id $2" >&2; exit 2; }
	[ -f /tmp/w/ar-status-err ] && { echo "not a directory of our own" >&2; exit 5; }
	echo "id=$2"; echo "state=$(cat $A/$2/state 2>/dev/null)"
	if [ -f $A/$2/then ] && [ "$(cat $A/$2/then)" = _restore ]; then	# the timer's rollback after failed_route_check
		cp /tmp/w/eb/EM_TS $A/$2/eb.at-fail 2>/dev/null
		for p in $(cat $A/$2/pkgs); do cp $A/$2/$p.bak /etc/config/$p; done
		while read -r l; do case "$l" in sleep*) ;; *) sh -c "$l" ;; esac; done < $A/$2/reload
		# /tmp/w/ar-rbfail: a reload line of the timer's rollback failed
		if [ -f /tmp/w/ar-rbfail ]; then echo rollback_failed > $A/$2/state; else echo rolled_back > $A/$2/state; fi
		rm -f "/tmp/w/ar/$2/then"
	elif [ -f $A/$2/then ]; then mv $A/$2/then $A/$2/state; fi ;;
cancel) [ "$3" = "tok-$2" ] || exit 2; [ -f /tmp/w/ar-cancel-fail ] && { echo "state=$(cat $A/$2/state)"; exit 4; }
	echo confirmed > $A/$2/state; echo "cancel" >> $A/calls; echo "state=confirmed"
	# /tmp/w/ar-cancel-hook: run once after the confirm, before the caller goes on (a restart and another transaction)
	if [ -f /tmp/w/ar-cancel-hook ]; then mv /tmp/w/ar-cancel-hook /tmp/w/ar-cancel-hook.run; sh /tmp/w/ar-cancel-hook.run >/dev/null 2>&1 8>&- 9>&-; fi ;;
_finish)	# completes a rollback-now made while /tmp/w/ar-async existed
	for p in $(cat $A/$2/pkgs); do cp $A/$2/$p.bak /etc/config/$p; done
	echo rolled_back > $A/$2/state ;;
rollback-now)
	# the real one only flags its timer; with /tmp/w/ar-async the rollback stays 'rolling_back' until _finish
	if [ -f /tmp/w/ar-async ]; then echo rolling_back > $A/$2/state; echo "rollback-now" >> $A/calls; echo "state=rolling_back"; exit 0; fi
	for p in $(cat $A/$2/pkgs); do cp $A/$2/$p.bak /etc/config/$p; done
	while read -r l; do case "$l" in sleep*) ;; *) sh -c "$l" ;; esac; done < $A/$2/reload
	# /tmp/w/ar-rbfail: a reload line of the rollback failed (files restored, running state unknown)
	if [ -f /tmp/w/ar-rbfail ]; then echo rollback_failed > $A/$2/state; echo "rollback-now" >> $A/calls; echo "state=rollback_failed"; exit 0; fi
	echo rolled_back > $A/$2/state; echo "rollback-now" >> $A/calls; echo "state=rolled_back" ;;
esac
"""

# a uci-backed stand-in for Transformer's uci.* mapping (datamodel) and the GUI's helper modules, to run the
# tch-gui-unhide VLAN helper's add_switch / add_vlan / fix_ifnames as its pages do
GUI_FAKES = {
    "datamodel.lua": r"""
local uci = require("uci")
local c = uci.cursor()
local M = {}
local function split(p)
  local cfg, typ, sec, opt = p:match("^uci%.([^%.]+)%.([^%.]+)%.@([^%.]+)%.?(.*)$")
  return cfg, typ, sec, opt
end
function M.get(...)
  local r = {}
  for i, p in ipairs({ ... }) do
    local v
    local rcfg, rsec = p:match("^rpc%.network%.interface%.@([^%.]+)%.type$"), nil
    if rcfg then
      local s = c:get_all("network", rcfg)
      v = s and ((rcfg:match("^wan") or rcfg == "wwan") and "wan" or (rcfg == "loopback" and "local" or "lan"))
    else
      local cfg, typ, sec, opt = split(p)
      if cfg and opt ~= "" then
        local x = c:get(cfg, sec, opt)
        if type(x) == "table" then x = table.concat(x, " ") end
        -- Transformer gives "" for an unset option of an existing section
        if x == nil and c:get(cfg, sec) then x = "" end
        v = x
      elseif cfg then v = c:get(cfg, sec) and "" or nil end
    end
    if v == nil then return nil end
    r[i] = { value = v }
  end
  return r
end
function M.getPN(p, _)
  local cfg, typ, sec = p:match("^uci%.([^%.]+)%.([^%.]+)%.@([^%.]+)%.$")
  if cfg then return c:get(cfg, sec) and { { path = p } } or nil end
  cfg, typ = p:match("^uci%.([^%.]+)%.([^%.]+)%.$")
  local r = {}
  c:foreach(cfg, typ, function(s) r[#r + 1] = { path = ("uci.%s.%s.@%s."):format(cfg, typ, s[".name"]) } end)
  return r
end
function M.set(p, v)
  if type(p) == "table" then for k, x in pairs(p) do M.set(k, x) end return true end
  local cfg, typ, sec, opt = split(p)
  if opt == "_key" then return true end
  if v == "" then c:delete(cfg, sec, opt) else c:set(cfg, sec, opt, v) end
  return true
end
function M.add(p, name)
  local cfg, typ = p:match("^uci%.([^%.]+)%.([^%.]+)%.$")
  if name then c:set(cfg, name, typ); return name end
  return c:add(cfg, typ)
end
function M.apply() c:commit("network"); c = uci.cursor() end
return M
""",
    "proxy_helper.lua": 'local p = require("datamodel")\nreturn { set = function(a, b) return p.set(a, b) end, '
                        'add = function(a) return p.add(a) end }\n',
    "split.lua": 'return { split = function(s, sep) local t = {} for w in (s .. sep):gmatch("(.-)" .. sep) do '
                 'if w ~= "" then t[#t + 1] = w end end return t end }\n',
    "web/content_helper.lua": "return { getMatchedContent = function() return {} end, getExactContent = function() end }\n",
    "web/uimessage_helper.lua": "return { pushMessage = function() end }\n",
    "tch/logger.lua": "return { new = function() return { notice = function() end, error = function() end } end }\n",
}
GUI_RUN = r"""
string.untaint = string.untaint or function(s) return s end
T = function(s) return s end
local h = dofile("/tmp/w/gui/ethernet-vlan_helper.lua")
local proxy = require("datamodel")
-- the VLAN page: "Enable VLANs" (add_switch, then fix_ifnames), then a new VLAN 20 with port 3 tagged (onAdd)
h.add_switch("0")
h.fix_ifnames({ { value = "0" } }, "1")
local key = proxy.add("uci.network.switch_vlan.")
h.onAdd()(nil, { vlan = "20", p3 = "t" })
"""


def run(rootfs, pkg, rep, gui_helper=None):
    p = pkgroot.Root(rootfs)
    try:
        _run(p, pkg, rep, gui_helper or GUI_HELPER)
    finally:
        if os.environ.get("TS_WIRED_KEEP"):   # debugging: keep the root and print where it is
            print("kept root: " + p.base)
        else:
            p.close()


def _run(p, pkg, rep, gui_helper):
    subprocess.run(["cp", "-a", os.path.join(pkg, "root") + "/.", p.root], check=True)
    bindir = os.path.join(p.work, "bin")
    os.makedirs(bindir)
    LUA_SHIM = ("#!/bin/sh\n# with /tmp/w/race, the wanted layout changes between ts.sh's copy and the planner\n"
                "if [ -f /tmp/w/race ] && [ \"$2\" = plan ]; then rm -f /tmp/w/race; "
                "printf 'ap wl0_1 20 2\\niso wl0_1\\n' >> /etc/easymesh-agent/ts/want; fi\nexec /usr/bin/lua \"$@\"\n")
    for name, text, mode in (("lua", LUA_SHIM, 0o755), ("logger", FAKE_LOGGER, 0o755), ("ebtables", FAKE_EBTABLES, 0o755), ("fake-ar", FAKE_AR, 0o755),
                             ("fcctl", FAKE_FCCTL, 0o755),
                             ("iptables", FAKE_IPT, 0o755), ("ip6tables", FAKE_IPT, 0o755)):
        open(os.path.join(bindir, name), "w").write(text)
        os.chmod(os.path.join(bindir, name), mode)
    for rel, text in (("usr/bin/bcmswconfig", FAKE_BCMSWCONFIG), ("usr/bin/mdkshell", FAKE_MDKSHELL)):
        os.remove(p.path(rel))
        open(p.path(rel), "w").write(text)
        os.chmod(p.path(rel), 0o755)
    for svc in ("network", "firewall", "dnsmasq", "hostapd"):
        os.remove(p.path("etc/init.d/" + svc))
        open(p.path("etc/init.d/" + svc), "w").write(FAKE_INIT % (svc, svc))
        os.chmod(p.path("etc/init.d/" + svc), 0o755)
    open(p.path("etc/config/network"), "w").write(NETWORK)
    pre = {c: open(p.path("etc/config/" + c), "rb").read() for c in PKGS4}
    w = lambda n: os.path.join(p.work, n)

    def rd(n):
        return open(w(n)).read() if os.path.exists(w(n)) else ""

    def files_equal_pre():
        return [c for c in PKGS4 if open(p.path("etc/config/" + c), "rb").read() != pre[c]]

    # the AL bridge, and the netdevs whose Flow Cache flows ts.sh flushes (it skips names absent from sysfs)
    SYS = ["--tmpfs", "/sys", "--dir", "/sys/class/net/br-lan", "--dir", "/sys/class/net/wl1_1",
           "--dir", "/sys/class/net/eth3.20"]
    ENV = ("export PATH=/tmp/w/bin:$PATH EASYMESH_TS_SYNC=1 EASYMESH_TS_AR=/tmp/w/bin/fake-ar "
           "EASYMESH_TS_EBTABLES=/tmp/w/bin/ebtables EASYMESH_TS_FCCTL=/tmp/w/bin/fcctl "
           "EASYMESH_TS_IPTABLES=/tmp/w/bin/iptables EASYMESH_TS_IP6TABLES=/tmp/w/bin/ip6tables PRIMARY_VID=1; ")
    M = "/lib/wifi/multiap ts "
    TS = "/usr/lib/easymesh-agent/ts.sh "
    REAL_AR = "/usr/lib/easymesh-agent/apply-rollback.sh"

    def sh(script, extra=SYS, env=ENV, timeout=300):
        return p.sh(env + script, extra=extra, timeout=timeout)

    def reset_logs():
        for n in ("log", "sw.log", "init.log", "eb.log", "fc.log"):
            if os.path.exists(w(n)):
                os.remove(w(n))

    def cfg(settings):
        rc, o = sh("for c in easymesh_agent; do :; done; " + "; ".join("uci set easymesh_agent.main.%s" % s for s in settings)
                   + "; uci commit easymesh_agent")
        return o

    def ts_show():
        rc, o = sh("for c in network firewall dhcp wireless; do uci -q show $c; done | "
                   "grep -E '^(network|firewall|dhcp)\\.(ts_|bcmsw_ext)|^network\\.lan\\.ifname|^network\\.Guest1(_5GHz)?\\.ifname"
                   "|^wireless\\.wl1_1\\.network|^wireless\\.wl0\\.network|^dhcp\\.(guest|main)\\.interface'")
        return o

    BURST = (M + "create 1; " + M + "create 20; " + M + "keep 1 20; " + M + "reload; "
             + M + "isolate_ap del 1 1 2 wl0; " + M + "isolate_wds_to_ap del wl0 wds+; " + M + "isolate_ap add 1 20 5 wl1_1; "
             + M + "isolate_wds_to_mapports add wds+; " + M + "isolate_cross_wds add wds+ wds+")
    # the ebtables seed: a rule another package owns in the stock FORWARD chain
    os.makedirs(w("eb"))
    open(w("eb/FORWARD"), "w").write("-p 0x888e -j DROP\n")
    if os.environ.get("TS_WIRED_SETUP_ONLY"):
        return

    # --- syntax with the stock BusyBox and Lua; no applets the 20.3.c BusyBox lacks
    rc, o = p.sh("sh -n /usr/lib/easymesh-agent/ts.sh && sh -n /lib/wifi/multiap && "
                 "lua -e 'assert(loadfile(\"/usr/lib/easymesh-agent/ts-plan.lua\"))' && echo PARSE-OK")
    rep.check("ts: stock sh -n ts.sh and multiap, stock Lua parses ts-plan.lua", "PARSE-OK" in o, o)
    code = [l.split("#")[0] for l in open(os.path.join(pkg, "root/usr/lib/easymesh-agent/ts.sh")).read().splitlines()]
    bad = [a for a in ("diff", "paste", "pkill", "setsid", "stat", "usleep", "uci -t") for l in code
           if (" %s " % a) in (" " + l.replace("(", " ").replace("|", " ") + " ")]
    rep.check("ts: ts.sh uses none of diff/paste/pkill/setsid/stat/usleep (absent on 20.3.c)", not bad, str(bad))
    rep.check("ts: ts.sh never flushes a chain other than its own",
              all("-F" not in l or '"$CHAIN"' in l for l in code if "$EB" in l))

    # --- the gate: off by default -> the old log line, no state
    reset_logs()
    rc, o = sh(M + "create 1; echo rc=$?; ls /etc/easymesh-agent/ts 2>&1")
    rep.check("ts gate: ts_wired 0 (default): logged as before, rc 0, no state",
              "rc=0" in o and "No such file" in o and "ts create 1 (traffic separation not supported on Homeware yet)" in rd("log"),
              o + rd("log"))
    cfg(["ts_wired=1"])
    reset_logs()
    rc, o = sh("MULTIAP_TS=/nonexistent " + M + "create 1; echo rc=$?")
    rep.check("ts gate: helper missing: the old log line", "rc=0" in o and "not supported" in rd("log"), o + rd("log"))

    # --- refusals of bad input (no state is made)
    reset_logs()
    bad_calls = ["create 0", "create 4095", "create abc", "create 01", "create", "keep", "keep 1 x", "keep none 1",
                 "isolate_ap add 1 20 6 wl1_1", "isolate_ap add 1 20 5 wl9", "isolate_ap add 1 20 5 'wl1_1;x'",
                 "isolate_ap add 1 20 2 wl1_1", "isolate_ap mod 1 20 5 wl1_1", "isolate_ap add 1 0 5 wl1_1", "bogus"]
    outs = []
    for c in bad_calls:
        rc, o = sh(TS + c + "; echo rc=$?")
        outs.append((c, o.strip().splitlines()[-1] if o.strip() else ""))
    rep.check("ts refusals: bad VIDs (0, 4095, abc, 01, none), bad keep, band 6, unknown/odd BSS names, band mismatch, "
              "bad action, unknown command: rc 2 each", all(x == "rc=2" for _, x in outs), str(outs))
    rc, o = sh("unset PRIMARY_VID; " + TS + "create 20; echo rc=$?; ls /etc/easymesh-agent/ts 2>&1")
    rep.check("ts refusals: create without map-agent's PRIMARY_VID: rc 2, no state", "rc=2" in o and "No such file" in o, o)
    rc, o = sh(TS + "keep none; echo rc=$?; " + TS + "isolate_ap add 1 20 5 wl1_1; echo rc=$?; ls /etc/easymesh-agent/ts 2>&1")
    rep.check("ts: keep none / isolate_ap with no TS state: rc 0, nothing made", o.count("rc=0") == 2 and "No such file" in o, o)
    rep.check("ts refusals left the four configs untouched", not files_equal_pre(), str(files_equal_pre()))
    rc, o = sh(TS + "create 1; " + TS + "create 20; " + TS + "keep 1 20; echo rc=$?; " + TS + "teardown")
    rep.check("ts: keep that removes nothing returns 0 to map-agent (was 1, seen on a DJA0231)", "rc=0" in o and not files_equal_pre(), o)

    # --- no backhaul port configured: refused at apply time, nothing changed, state kept for a retry
    reset_logs()
    rc, o = sh(BURST + "; " + TS + "status")
    rep.check("ts refused: no ts_backhaul_ports -> 'refused', configs unchanged",
              "refused ts_backhaul_ports is empty" in o and not files_equal_pre() and not rd("ar/calls"), o + rd("log"))
    sh(TS + "teardown")
    rep.check("ts teardown after a refusal: state gone, configs unchanged",
              not os.path.exists(p.path("etc/easymesh-agent/ts")) and not files_equal_pre())
    for bad, why in (("eth4", "is not eth0..eth3"), ("eth9", "is not eth0..eth3"), ("lan1", "is not eth0..eth3")):
        cfg(["ts_backhaul_ports=" + bad])
        rc, o = sh(BURST + "; " + TS + "status; " + TS + "teardown")
        rep.check("ts refused: ts_backhaul_ports %s" % bad, why in o and not files_equal_pre(), o)
    rc, o = sh("uci set network.lan.ifname='eth0 eth1 eth2'; uci commit network; uci set easymesh_agent.main.ts_backhaul_ports=eth3; "
               "uci commit easymesh_agent; " + BURST + "; " + TS + "status; " + TS + "teardown")
    rep.check("ts refused: backhaul port not in the LAN bridge", "is not in network.lan.ifname" in o, o)
    open(p.path("etc/config/network"), "w").write(NETWORK)

    # --- GUI VLANs already on / leftover GUI switch_vlan sections: refused (TS doesn't merge with them)
    for label, batch, want in (
            ("VLAN mode on", "set network.bcmsw_ext=switch\nset network.bcmsw_ext.type=bcmsw\nset network.bcmsw_ext.unit=1\n"
             "set network.bcmsw_ext.enable_vlan=1\n", "VLAN mode is already on"),
            ("GUI switch_vlan left over", "set network.bcmsw_ext=switch\nset network.bcmsw_ext.type=bcmsw\n"
             "set network.bcmsw_ext.enable_vlan=0\nadd network switch_vlan\nset network.@switch_vlan[-1].device=bcmsw_ext\n"
             "set network.@switch_vlan[-1].vlan=10\nset network.@switch_vlan[-1].ports='1t 8t'\n", "GUI switch_vlan")):
        open(w("b.uci"), "w").write(batch)
        rc, o = sh("uci batch < /tmp/w/b.uci; uci commit network; cp /etc/config/network /tmp/w/net.gui; " + BURST + "; "
                   + TS + "status; " + TS + "teardown; cmp /etc/config/network /tmp/w/net.gui && echo net-same")
        rep.check("ts refused: %s; network left as the GUI had it" % label, want in o and "net-same" in o, o)
        open(p.path("etc/config/network"), "w").write(NETWORK)

    # --- the other writer of the switch model: a segments section (here a bond0-only segment, no switch_vlan for the
    # GUI check to see) and lag enabled (its bond members leave br-lan): both refused, network/lag left as they were
    for label, batch, want in (
            ("a segments interface", "set network.seg_iot=interface\nset network.seg_iot.proto=static\n"
             "set network.seg_iot.ipaddr=192.168.20.1\nset network.seg_iot.netmask=255.255.255.0\n",
             "segments sections (network.seg_iot) exist"),
            ("lag enabled", "set lag.global=lag\nset lag.global.enabled=1\n", "lag is enabled")):
        open(w("b.uci"), "w").write(batch)
        rc, o = sh("touch /etc/config/lag; uci batch < /tmp/w/b.uci; uci commit; cp /etc/config/network /tmp/w/net.gui; "
                   + BURST + "; " + TS + "status; " + TS + "teardown; cmp /etc/config/network /tmp/w/net.gui && echo net-same; "
                   "rm -f /etc/config/lag")
        rep.check("ts refused: %s; network left as it was" % label, want in o and "net-same" in o, o)
        open(p.path("etc/config/network"), "w").write(NETWORK)

    # --- an overlapping gateway subnet (192.168.2.1/24 over the stock guest /25s)
    rc, o = sh("uci set easymesh_agent.main.ts_gw_net=192.168; uci commit easymesh_agent; " + BURST.replace("20", "2") + "; "
               + TS + "status; " + TS + "teardown; uci set easymesh_agent.main.ts_gw_net=10.0; uci commit easymesh_agent")
    rep.check("ts refused: gateway subnet 192.168.2.1/24 overlaps Guest1 192.168.2.126/25",
              "overlaps network.Guest1 192.168.2.126/25" in o and not files_equal_pre(), o)
    # pending (uncommitted) changes in a package the batch touches
    rc, o = sh("uci set firewall.@defaults[0].syn_flood=0; " + BURST + "; " + TS + "status; uci revert firewall; " + TS + "teardown")
    rep.check("ts refused: uncommitted firewall changes pending", "uncommitted changes are pending for firewall" in o
              and not files_equal_pre(), o)

    # --- gateway: the burst map-agent sends
    reset_logs()
    rc, o = sh(BURST + "; " + TS + "status")
    show = ts_show()
    want_net = """network.lan.ifname='eth0.1 eth1.1 eth2.1 eth3.1'
network.Guest1.ifname='wl0_1'
network.bcmsw_ext=switch
network.bcmsw_ext.name='bcmsw_ext'
network.bcmsw_ext.reset='1'
network.bcmsw_ext.enable_vlan='1'
network.bcmsw_ext.jumbo='0'
network.bcmsw_ext.qosimppauseenable='0'
network.bcmsw_ext.type='bcmsw'
network.bcmsw_ext.unit='1'
network.ts_sw_1=switch_vlan
network.ts_sw_1.device='bcmsw_ext'
network.ts_sw_1.vlan='1'
network.ts_sw_1.ports='0* 1* 2* 3* 8t'
network.ts_sw_20=switch_vlan
network.ts_sw_20.device='bcmsw_ext'
network.ts_sw_20.vlan='20'
network.ts_sw_20.ports='3t 8t'
network.ts_20=interface
network.ts_20.type='bridge'
network.ts_20.ifname='eth3.20'
network.ts_20.proto='static'
network.ts_20.ipaddr='10.0.20.1'
network.ts_20.netmask='255.255.255.0'
network.ts_20.force_link='1'"""
    open(w("gw-show.txt"), "w").write(show)
    rep.check("ts gateway: network: bcmsw_ext as the GUI's add_switch, VLAN 1 untagged on every LAN port, VLAN 20 "
              "tagged on eth3, lan on ethN.1, bridge ts_20 = eth3.20 at 10.0.20.1/24; wl1_1 left Guest1_5GHz's ifname",
              "\n".join(l for l in show.splitlines() if l.startswith("network.")) == want_net, show)
    rep.check("ts gateway: wireless.wl1_1.network ts_20 (the stock GUI's uci.wireless.wifi-iface.@<if>.network), wl0 "
              "stays lan", "wireless.wl1_1.network='ts_20'" in show and "wireless.wl0.network='lan'" in show, show)
    rep.check("ts gateway: firewall zone ts_20 (input DROP, forward REJECT) -> wan, DHCP/DNS/ICMP rules, the lan -> "
              "gateway-address drop, no lan <-> ts_20 forward drops (they shadowed Firewall Rules exceptions)",
              all(x in show for x in ("firewall.ts_20=zone", "firewall.ts_20.network='ts_20'", "firewall.ts_20.input='DROP'",
                                      "firewall.ts_20.forward='REJECT'", "firewall.ts_20_fwd.dest='wan'",
                                      "firewall.ts_20_dhcp.dest_port='67'", "firewall.ts_20_dns.proto='tcp udp'",
                                      "firewall.ts_20_icmp.dest_ip='10.0.20.1'", "firewall.ts_lan_drop_20_gw.dest_ip='10.0.20.1'"))
              and "firewall.ts_20_drop_lan" not in show and "firewall.ts_lan_drop_20=" not in show
              and "firewall.ts_lan_drop_20." not in show, show)
    rep.check("ts gateway: dhcp pool ts_20 on the guest dnsmasq instance, ts_20 on its interface list",
              "dhcp.ts_20.instance='guest'" in show and "dhcp.ts_20.interface='ts_20'" in show
              and "dhcp.guest.interface='Guest1' 'Guest1_5GHz' 'ts_20'" in show and "dhcp.main.interface='lan'" in show, show)
    calls = rd("ar/calls")
    rep.check("ts gateway: applied through apply-rollback (its static check passed): network firewall dhcp at the reload, "
              "then network wireless for the isolate_ap that followed (SYNC mode: two transactions), both confirmed",
              calls.count("start pkgs=[network firewall dhcp] ") == 1 and calls.count("start pkgs=[network wireless] ") == 1
              and calls.count("cancel") == 2
              and "check-failed" not in calls and "uci-error" not in calls, calls)
    rep.check("ts gateway: reload lines as Transformer's commitapply (network, hostapd, firewall, dnsmasq)",
              "network reload\nhostapd reload\nfirewall reload\ndnsmasq reload" in rd("init.log"), rd("init.log"))
    rep.check("ts gateway: bcmswconfig load put unit 1 in VLAN mode with VLANs 1 and 20",
              "1:switch vlan enable" in rd("sw.log") and "1:vlan 1 0* 1* 2* 3* 8t" in rd("sw.log")
              and "1:vlan 20 3t 8t" in rd("sw.log") and "1 enable" in rd("sw.state"), rd("sw.log"))
    eb = rd("eb/EM_TS")
    rep.check("ts gateway: guest isolation in our own EM_TS chain (wl1_1 <-> eth3.20), one jump at the top of FORWARD, the "
              "stock rule kept", eb == "-i wl1_1 -o eth3.20 -j DROP\n-i eth3.20 -o wl1_1 -j DROP\n"
              and rd("eb/FORWARD") == "-j EM_TS\n-p 0x888e -j DROP\n", eb + rd("eb/FORWARD"))
    rep.check("ts gateway: Flow Cache flows of the isolated BSS and its backhaul port flushed after the rules (on a DJA0231 "
              "a busy flow learned before them bypassed EM_TS)",
              "flush --if wl1_1" in rd("fc.log") and "flush --if eth3.20" in rd("fc.log"), rd("fc.log"))
    rep.check("ts: Wi-Fi backhaul calls logged as no-ops", "isolate_wds_to_ap del wl0 wds+ (Wi-Fi backhaul isolation: not implemented"
              in rd("log") and "isolate_cross_wds add wds+ wds+ (Wi-Fi" in rd("log"), rd("log"))
    rep.check("ts: state on flash with the pre-TS snapshot (SHA256SUMS), last apply confirmed",
              "confirmed" in o and os.path.isfile(p.path("etc/easymesh-agent/ts/pre/SHA256SUMS")), o)
    gw_files = {c: open(p.path("etc/config/" + c), "rb").read() for c in PKGS4}

    # --- idempotent: the same burst again applies nothing
    rc, o = sh(BURST + "; " + TS + "status")
    rep.check("ts idempotent: a repeated burst: no new transaction, 'unchanged', files byte-identical",
              rd("ar/calls") == calls and "--- last\nunchanged" in o
              and all(open(p.path("etc/config/" + c), "rb").read() == gw_files[c] for c in PKGS4), o + rd("ar/calls"))
    rep.check("ts idempotent: EM_TS rebuilt, still one jump", rd("eb/EM_TS") == eb
              and rd("eb/FORWARD") == "-j EM_TS\n-p 0x888e -j DROP\n", rd("eb/FORWARD"))
    rc, o = sh(TS + "plan")
    rep.check("ts plan: empty batch once applied", "changes 0" in o and "--- batch\n--- reload" in o, o)
    # an older plan's lan <-> ts_20 forward drops (before 10 Nov 2026) are owned sections: the next plan deletes them
    rc, o = sh("uci set firewall.ts_20_drop_lan=rule; uci set firewall.ts_20_drop_lan.src=ts_20; "
               "uci set firewall.ts_20_drop_lan.dest=lan; uci set firewall.ts_20_drop_lan.target=DROP; "
               "uci set firewall.ts_lan_drop_20=rule; uci set firewall.ts_lan_drop_20.src=lan; "
               "uci set firewall.ts_lan_drop_20.dest=ts_20; uci set firewall.ts_lan_drop_20.target=DROP; "
               "uci commit firewall; " + TS + "plan")
    batch = o.split("--- batch", 1)[-1].split("--- reload", 1)[0]
    rep.check("ts plan: an older plan's lan <-> ts_20 forward drops are deleted, nothing else changes",
              sorted(l.strip() for l in batch.splitlines() if l.strip())
              == ["delete firewall.ts_20_drop_lan", "delete firewall.ts_lan_drop_20"], o)
    open(p.path("etc/config/firewall"), "wb").write(gw_files["firewall"])

    # --- the GUI's own VLAN helper for the same VLAN (VLANs on, VLAN 20 tagged on port 3)
    if gui_helper and os.path.isfile(gui_helper):
        os.makedirs(w("gui/web"))
        os.makedirs(w("gui/tch"))
        for n, t in GUI_FAKES.items():
            open(w("gui/" + n), "w").write(t)
        subprocess.run(["cp", gui_helper, w("gui/ethernet-vlan_helper.lua")], check=True)
        open(w("gui/run.lua"), "w").write(GUI_RUN)
        open(w("net.pre"), "wb").write(pre["network"])
        rc, o = sh("cp /etc/config/network /tmp/w/net.ts; cp /tmp/w/net.pre /etc/config/network; "
                   "LUA_PATH='/tmp/w/gui/?.lua;;' lua /tmp/w/gui/run.lua && echo GUI-OK; uci -q show network > /tmp/w/net.gui.show; "
                   "cp /tmp/w/net.ts /etc/config/network")
        gui = rd("net.gui.show")

        def proj(text, ts):
            lines = text.splitlines()
            sw = sorted(l.split("=", 1)[1] for l in lines if l.startswith("network.bcmsw_ext."))
            vl = {}
            for l in lines:
                k, _, v = l.partition("=")
                parts = k.split(".")
                if len(parts) == 3 and parts[2] in ("vlan", "ports", "device"):
                    vl.setdefault(parts[1], {})[parts[2]] = v
            vlans = sorted((d.get("vlan"), d.get("ports")) for d in vl.values() if d.get("device") == "'bcmsw_ext'")
            lan = [l for l in lines if l.startswith("network.lan.ifname=")]
            return sw, vlans, lan
        g, t = proj(gui, False), proj(rd("gw-show.txt"), True)
        open(w("gui-vs-ts.txt"), "w").write("GUI\n%s\nTS\n%s\n" % (g, t))
        rep.check("ts vs the GUI's VLAN helper (tch-gui-unhide add_switch/onAdd/fix_ifnames, same VLAN): same bcmsw_ext "
                  "options, same (vlan, ports) on bcmsw_ext, same lan.ifname (only the section names differ)",
                  "GUI-OK" in o and g == t and len(g[1]) == 2, "%s\n%s\n%s" % (o, g, t))
    else:
        print("note: no tch-gui-unhide VLAN helper (--gui-helper); GUI comparison skipped")

    # --- the empty chains fw3 leaves after a zone goes (seen on a DJA0231): seeded as leftovers next to stock chains
    seed = ("-N zone_lan_forward\n-N zone_ts_20_forward\n-N zone_ts_20_input\n-N zone_ts_20_output\n"
            "-N zone_ts_7_input\n-N forwarding_ts_7_rule\n-N input_lan_rule\n-N zone_tsx_1_input\n")
    for n in ("iptables", "ip6tables"):
        open(w("ipt." + n), "w").write(seed)
    if os.path.exists(w("ipt.log")):
        os.remove(w("ipt.log"))
    rc, o = sh(TS + "reload; " + TS + "status | sed -n '/^--- last/,+1p'")
    ipt = rd("ipt.iptables") + rd("ipt.ip6tables")
    rep.check("ts fw_gc while TS 20 runs: a removed zone's empty chains (ts_7) go, the live ts_20 zone's chains and "
              "the stock ones stay, nothing flushed",
              all(("-N %s\n" % c) not in ipt for c in ("zone_ts_7_input", "forwarding_ts_7_rule"))
              and ipt.count("-N zone_ts_20_") == 6 and ipt.count("-N zone_lan_forward") == 2
              and ipt.count("-N zone_tsx_1_input") == 2 and " -F" not in rd("ipt.log"), ipt + rd("ipt.log") + o)

    # --- teardown the way map-agent does it (policy with TS off): cleanup, keep none
    reset_logs()
    rc, o = sh(M + "cleanup; " + M + "keep none; ls /etc/easymesh-agent/ts 2>&1")
    ipt = rd("ipt.iptables") + rd("ipt.ip6tables")
    rep.check("ts teardown: fw3's empty zone_ts_20_* chains are deleted with -X (iptables and ip6tables), the stock "
              "chains and a non-TS name stay, nothing flushed",
              "zone_ts_20_" not in ipt and ipt.count("-N zone_lan_forward") == 2 and ipt.count("-N input_lan_rule") == 2
              and ipt.count("-N zone_tsx_1_input") == 2
              and all("%s -t filter -X zone_ts_20_%s" % (t, c) in rd("ipt.log")
                      for t in ("iptables", "ip6tables") for c in ("forward", "input", "output"))
              and " -F" not in rd("ipt.log"), ipt + rd("ipt.log"))
    rep.check("ts teardown (cleanup + keep none): the four configs are the pre-TS files byte for byte, state removed",
              not files_equal_pre() and "No such file" in o, str(files_equal_pre()) + o)
    rep.check("ts teardown: the reload ran with bcmsw_ext kept at enable_vlan 0, so bcmswconfig took unit 1 out of VLAN "
              "mode (no stranded LAN); the section went with the byte restore afterwards",
              "1:switch vlan disable" in rd("sw.log") and "1 disable" in rd("sw.state"), rd("sw.log") + rd("sw.state"))
    rep.check("ts teardown: EM_TS chain and its jump gone, the stock FORWARD rule untouched",
              not os.path.exists(w("eb/EM_TS")) and rd("eb/FORWARD") == "-p 0x888e -j DROP\n", rd("eb/FORWARD") + rd("eb.log"))
    rep.check("ts teardown: one more transaction (confirmed)", rd("ar/calls").count("cancel") == 3, rd("ar/calls"))

    # --- satellite: bridges only
    cfg(["controller=0"])
    reset_logs()
    rc, o = sh(BURST + "; " + TS + "status")
    show = ts_show()
    rep.check("ts satellite: ts_20 proto none, no address; firewall and dhcp untouched; wl1_1 in ts_20",
              "network.ts_20.proto='none'" in show and "ipaddr" not in show.split("network.ts_20=")[1].split("network.ts_sw")[0]
              and open(p.path("etc/config/firewall"), "rb").read() == pre["firewall"]
              and open(p.path("etc/config/dhcp"), "rb").read() == pre["dhcp"] and "wireless.wl1_1.network='ts_20'" in show, show + o)
    rep.check("ts satellite: the backhaul port is the uplink, so no isolation rules and no EM_TS chain",
              not os.path.exists(w("eb/EM_TS")) and rd("eb/FORWARD") == "-p 0x888e -j DROP\n", rd("eb/FORWARD"))
    rep.check("ts satellite: apply-rollback with network and wireless only",
              "start pkgs=[network wireless]" in rd("ar/calls"), rd("ar/calls"))
    rc, o = sh(TS + "keep 1; ls /etc/easymesh-agent/ts/want && " + TS + "plan")
    rep.check("ts keep 1 (VID 20 dropped): ts_20 and ts_sw_20 gone, wl1_1 back to Guest1_5GHz, VLAN 1 stays",
              "network.ts_20" not in ts_show() and "wireless.wl1_1.network='Guest1_5GHz'" in ts_show()
              and "network.ts_sw_1.ports" in ts_show() and "network.Guest1_5GHz.ifname='wl1_1'" in ts_show(), ts_show() + o)
    rc, o = sh(TS + "keep none")
    rep.check("ts satellite keep none: pre-TS files byte for byte", not files_equal_pre(), str(files_equal_pre()))

    # --- primary tagged on the backhaul, two backhaul ports, primary VID 10
    cfg(["controller=1", "ts_primary_tagged=1", "ts_backhaul_ports='eth2 eth3'"])
    rc, o = sh("export PRIMARY_VID=10; " + M + "create 10; " + M + "create 30; " + M + "keep 10 30; " + M + "reload; "
               + M + "isolate_ap add 10 30 2 wl0_1; " + TS + "status")
    show = ts_show()
    rep.check("ts primary 10 tagged on eth2+eth3: VLAN 10 '0* 1* 2t 3t 8t', VLAN 30 '2t 3t 8t', lan on ethN.10, "
              "ts_30 = eth2.30 eth3.30; wl0_1 left Guest1",
              "network.ts_sw_10.ports='0* 1* 2t 3t 8t'" in show and "network.ts_sw_30.ports='2t 3t 8t'" in show
              and "network.lan.ifname='eth0.10 eth1.10 eth2.10 eth3.10'" in show and "network.ts_30.ifname='eth2.30 eth3.30'" in show
              and "network.Guest1.ifname" not in show and "network.ts_30.ipaddr='10.0.30.1'" in show, show + o)
    rep.check("ts gateway, two backhaul ports: isolation rules for both", rd("eb/EM_TS").count("-j DROP") == 4, rd("eb/EM_TS"))
    rc, o = sh(TS + "teardown")
    rep.check("ts teardown (operator): pre-TS files byte for byte", not files_equal_pre(), str(files_equal_pre()) + o)
    cfg(["ts_primary_tagged=0", "ts_backhaul_ports=eth3"])

    # --- a failed reload check: rolled back, state kept, nothing half-applied
    open(w("ar-fail"), "w").write("")
    rc, o = sh(BURST + "; " + TS + "status")
    rep.check("ts: apply-rollback reports failed_route_check: 'failed', the four configs restored by the rollback",
              "failed ts-" in o and "state=failed_route_check" in o and not files_equal_pre(), o)
    rep.check("ts: after the failed transaction the rules from before it (none) are back: no EM_TS chain",
              not os.path.exists(w("eb/EM_TS")), rd("eb/EM_TS") if os.path.exists(w("eb/EM_TS")) else "")
    os.remove(w("ar-fail"))
    rc, o = sh(TS + "teardown")
    rc, o = sh(BURST + "; " + TS + "status", extra=["--tmpfs", "/sys"])
    rep.check("ts: AL bridge missing after the reload: rollback-now, 'failed'", "check after reload; rolled back" in o
              and rd("ar/calls").rstrip().endswith("rollback-now"), o + rd("ar/calls"))
    sh("cp /tmp/w/net.pre /etc/config/network; " + TS + "teardown")
    rep.check("ts: after the failures and a teardown the configs are the pre-TS files", not files_equal_pre(), str(files_equal_pre()))

    # --- ts_confirm manual and the deadline passes: apply-rollback's timer restores; status reconciles (seen on a DJA0231)
    cfg(["ts_confirm=manual"])
    # one sandbox call: /var/run (the token) doesn't outlive it
    rc, o = sh(M + "create 1; " + M + "create 20; " + M + "keep 1 20; " + M + "reload; " + TS + "status; echo ===; "
               "read -r i t < /var/run/easymesh-agent/ts/pending; /tmp/w/bin/fake-ar rollback-now $i >/dev/null; " + TS + "status")
    o1, _, o2 = o.partition("===")
    rep.check("ts manual confirm: the transaction is left armed with its token", "armed ts-" in o1 and "pending=ts-" in o1, o1)
    rep.check("ts manual confirm, deadline passed: status records rolled_back and drops the token",
              "rolled_back ts-" in o2 and "(not confirmed in time)" in o2 and "pending=" not in o2 and not files_equal_pre(), o2)
    rc, o = sh(TS + "teardown")
    rep.check("ts manual confirm: teardown after the rollback leaves the pre-TS files and no state",
              not files_equal_pre() and not os.path.exists(p.path("etc/easymesh-agent/ts")), str(files_equal_pre()) + o)
    # the token lost (a reboot or the package upgrade's postrm clears /var/run): status asks apply-rollback by id
    rc, o = sh(M + "create 1; " + M + "create 20; " + M + "keep 1 20; " + M + "reload; read -r i t < /var/run/easymesh-agent/ts/pending; "
               "rm -f /var/run/easymesh-agent/ts/pending; " + TS + "status; echo ===; /tmp/w/bin/fake-ar rollback-now $i >/dev/null; "
               "echo \"armed $i (manual)\" > /etc/easymesh-agent/ts/last; " + TS + "status; " + TS + "teardown")
    o1, _, o2 = o.partition("===")
    rep.check("ts manual confirm, token lost: 'unconfirmable' while armed, the rollback state once the timer restored it",
              "unconfirmable ts-" in o1 and "rolled_back ts-" in o2 and "token lost before a confirm" in o2
              and not files_equal_pre(), o)
    cfg(["ts_confirm=auto"])

    # --- ts_confirm manual, a change that isolates another BSS: while the confirm is pending the chain already holds
    # the new BSS's isolation rules (the reloaded bridges are live) and keeps every rule it had; one sandbox call,
    # since /var/run (the installed rule list) doesn't outlive it
    rc, o = sh(M + "create 1; " + M + "create 20; " + M + "keep 1 20; " + M + "reload; " + M + "isolate_ap add 1 20 5 wl1_1; "
               "cp /tmp/w/eb/EM_TS /tmp/w/eb.before; uci set easymesh_agent.main.ts_confirm=manual; uci commit easymesh_agent; "
               + M + "isolate_ap add 1 20 2 wl0_1; " + TS + "status; cp /tmp/w/eb/EM_TS /tmp/w/eb.pending; echo ===; "
               + TS + "confirm; " + TS + "status; cp /tmp/w/eb/EM_TS /tmp/w/eb.confirmed; "
               "uci set easymesh_agent.main.ts_confirm=auto; uci commit easymesh_agent; " + TS + "teardown")
    o1, _, o2 = o.partition("===")
    before, pending, confirmed = (rd("eb." + n).splitlines() for n in ("before", "pending", "confirmed"))
    rep.check("ts manual confirm, wl0_1 isolated too: armed; while pending EM_TS has wl0_1's rules and all it had before",
              "armed ts-" in o1 and any(l.startswith("-i wl0_1 ") for l in pending) and before
              and all(l in pending for l in before), o1 + "\nbefore:\n" + "\n".join(before) + "\npending:\n" + "\n".join(pending))
    rep.check("ts manual confirm, wl0_1: after the confirm the new layout's rules (wl0_1's and wl1_1's)",
              "confirmed ts-" in o2 and any(l.startswith("-i wl0_1 ") for l in confirmed)
              and any(l.startswith("-i wl1_1 ") for l in confirmed), o2 + "\n".join(confirmed))
    rep.check("ts manual confirm, wl0_1: teardown leaves the pre-TS files", not files_equal_pre(), str(files_equal_pre()))
    # --- the same change, but the deadline passes: apply-rollback's timer restores the files, and the check after the
    # deadline (ts.sh _settle) puts back the rules of the restored layout alone; the new rules were in before the reload.
    # Meanwhile a further change waits for the transaction (no second start, the pending layout's rules stay), an
    # unchanged apply doesn't drop them, and a teardown is refused.
    PRE = (M + "create 1; " + M + "create 20; " + M + "keep 1 20; " + M + "reload; " + M + "isolate_ap add 1 20 5 wl1_1; "
           "cp /tmp/w/eb/EM_TS /tmp/w/eb.before; uci set easymesh_agent.main.ts_confirm=manual; uci commit easymesh_agent; "
           + M + "isolate_ap add 1 20 2 wl0_1; read -r i t < /var/run/easymesh-agent/ts/pending; cp /tmp/w/eb/EM_TS /tmp/w/eb.pending; ")
    POST = TS + "confirm >/dev/null 2>&1; uci set easymesh_agent.main.ts_confirm=auto; uci commit easymesh_agent; " + TS + "teardown"
    rc, o = sh("rm -f /tmp/w/ar/calls; " + PRE + "n0=$(grep -c ^start /tmp/w/ar/calls); "
               + M + "reload; cp /tmp/w/eb/EM_TS /tmp/w/eb.unchanged; "
               + M + "isolate_ap del 1 20 5 wl1_1; cp /tmp/w/eb/EM_TS /tmp/w/eb.deferred; echo starts=$n0/$(grep -c ^start /tmp/w/ar/calls); "
               + TS + "teardown; echo teardown=$?; ls /etc/easymesh-agent/ts/deferred; "
               "cp /tmp/w/ar/$i/eb.at-reload /tmp/w/eb.atreload; /tmp/w/bin/fake-ar rollback-now $i >/dev/null; "
               + TS + "_settle; " + TS + "status; cp /tmp/w/eb/EM_TS /tmp/w/eb.after; "
               "echo starts=$(grep -c ^start /tmp/w/ar/calls); ls /var/run/easymesh-agent/ts/ /etc/easymesh-agent/ts/; cat /tmp/w/ar/ts-*/batch | tail -n 20; " + POST)
    before, pending, atreload, unchanged, deferred, after = (rd("eb." + n).splitlines() for n in
                                                            ("before", "pending", "atreload", "unchanged", "deferred", "after"))
    rep.check("ts: the new layout's isolation rules are in EM_TS (with the old ones) before its bridges come up",
              any(l.startswith("-i wl0_1 ") for l in atreload) and before and all(l in atreload for l in before),
              "\n".join(atreload))
    rep.check("ts manual confirm pending: an unchanged apply and a further change keep both layouts' rules; the change "
              "waits (no second start), a teardown is refused",
              sorted(unchanged) == sorted(pending) == sorted(deferred) and re.search(r"starts=(\d+)/\1\b", o)
              and "teardown=1" in o
              and "is pending: " in rd("log"), o + "\npending:\n" + "\n".join(pending) + "\ndeferred:\n" + "\n".join(deferred))
    rep.check("ts manual confirm, wl0_1, deadline passed: rolled back and recorded; the change that waited (wl1_1 no "
              "longer isolated) then starts a new transaction, armed with the applied layout's rules and wl0_1's",
              "rolled_back ts-" in rd("log") and re.search(r"starts=(\d+)/\1\b", o)
              and "starts=%d\n" % (int(re.search(r"starts=(\d+)/", o).group(1)) + 1) in o and all(l in after for l in before)
              and any(l.startswith("-i wl0_1 ") for l in after) and "armed ts-" in o and "deferred" not in o.split("starts=")[-1],
              o + "\nbefore:\n" + "\n".join(before) + "\nafter:\n" + "\n".join(after))
    # the deadline rollback alone, nothing waiting: exactly the rules from before
    rc, o = sh(PRE + "/tmp/w/bin/fake-ar rollback-now $i >/dev/null; " + TS + "_settle; cp /tmp/w/eb/EM_TS /tmp/w/eb.after; "
               + TS + "status; ls /var/run/easymesh-agent/ts/; " + POST)
    before, after = rd("eb.before").splitlines(), rd("eb.after").splitlines()
    rep.check("ts manual confirm, deadline passed, nothing waiting: EM_TS holds exactly the rules from before it",
              sorted(after) == sorted(before) and "rolled_back ts-" in o and "pending.want" not in o, o + "\n".join(after))
    # the token lost while armed (a service restart clears /var/run): the rollback puts the applied layout's rules back
    rc, o = sh(PRE + "rm -rf /var/run/easymesh-agent/ts; /tmp/w/bin/fake-ar rollback-now $i >/dev/null; " + TS + "status; "
               "cp /tmp/w/eb/EM_TS /tmp/w/eb.after; " + POST)
    before, after = rd("eb.before").splitlines(), rd("eb.after").splitlines()
    rep.check("ts manual confirm, token and rule record lost, then rolled back: EM_TS holds exactly the rules from before",
              sorted(after) == sorted(before) and "token lost before a confirm" in o, o + "\n".join(after))

    # --- a failed check after the reload: rollback-now only flags apply-rollback's timer; until the rollback is done
    # the new layout is live, so its rules stay in (here wl0_1's; the bridge is removed to fail the check)
    rc, o = sh(M + "create 1; " + M + "create 20; " + M + "keep 1 20; " + M + "reload; " + M + "isolate_ap add 1 20 5 wl1_1; "
               "cp /tmp/w/eb/EM_TS /tmp/w/eb.before; rmdir /sys/class/net/br-lan; touch /tmp/w/ar-async; "
               "(n=0; while [ $n -lt 120 ]; do for d in /tmp/w/ar/ts-*; do [ \"$(cat $d/state)\" = rolling_back ] && "
               "cp /tmp/w/eb/EM_TS /tmp/w/eb.during && /tmp/w/bin/fake-ar _finish ${d##*/} && exit 0; done; sleep 1; "
               "n=$((n + 1)); done; echo NO-ROLLING-BACK) & "
               + M + "isolate_ap add 1 20 2 wl0_1; wait; " + TS + "status; cp /tmp/w/eb/EM_TS /tmp/w/eb.after; "
               "rm -f /tmp/w/ar-async; mkdir /sys/class/net/br-lan; " + TS + "teardown")
    before, during, after = (rd("eb." + n).splitlines() for n in ("before", "during", "after"))
    rep.check("ts: failed check, rollback still running: the new layout's rules stay in; once rolled back, the old alone",
              "NO-ROLLING-BACK" not in o and any(l.startswith("-i wl0_1 ") for l in during) and before and sorted(after) == sorted(before)
              and "check after reload; rolled back" in o, o + "\nduring:\n" + "\n".join(during) + "\nafter:\n" + "\n".join(after))
    # --- the deadline check finds the apply lock taken: it tries again
    rc, o = sh(M + "create 1; " + M + "create 20; " + M + "keep 1 20; " + M + "reload; " + M + "isolate_ap add 1 20 5 wl1_1; "
               "cp /tmp/w/eb/EM_TS /tmp/w/eb.before; uci set easymesh_agent.main.ts_confirm=manual; uci commit easymesh_agent; "
               + M + "isolate_ap add 1 20 2 wl0_1; read -r i t < /var/run/easymesh-agent/ts/pending; "
               "/tmp/w/bin/fake-ar rollback-now $i >/dev/null; mkdir -p /var/lock; "
               "flock /var/lock/easymesh-agent-ts.lock sleep 4 & sleep 1; timeout 40 " + TS + "_settle; wait; "
               "cp /tmp/w/eb/EM_TS /tmp/w/eb.after; " + TS + "status; "
               "uci set easymesh_agent.main.ts_confirm=auto; uci commit easymesh_agent; " + TS + "teardown", timeout=120)
    before, after = rd("eb.before").splitlines(), rd("eb.after").splitlines()
    rep.check("ts manual confirm, deadline check finds the lock taken: retried, the rules from before alone",
              sorted(after) == sorted(before) and "rolled_back ts-" in o and "pending=" not in o, o + "\n".join(after))
    # --- moving wl1_1 back to the primary VID (its rules go) under manual confirm, a reload while it is pending, then
    # the deadline: wl1_1 is in VID 20 again and its rules are back
    rc, o = sh(M + "create 1; " + M + "create 20; " + M + "keep 1 20; " + M + "reload; " + M + "isolate_ap add 1 20 5 wl1_1; "
               "cp /tmp/w/eb/EM_TS /tmp/w/eb.before; uci set easymesh_agent.main.ts_confirm=manual; uci commit easymesh_agent; "
               + M + "isolate_ap del 1 1 5 wl1_1; read -r i t < /var/run/easymesh-agent/ts/pending; " + M + "reload; "
               "/tmp/w/bin/fake-ar rollback-now $i >/dev/null; " + TS + "_settle; cp /tmp/w/eb/EM_TS /tmp/w/eb.after; "
               + TS + "status; " + TS + "confirm >/dev/null 2>&1; "
               "uci set easymesh_agent.main.ts_confirm=auto; uci commit easymesh_agent; " + TS + "teardown")
    before, after = rd("eb.before").splitlines(), rd("eb.after").splitlines()
    rep.check("ts manual confirm, wl1_1 back to the primary VID, a reload while pending, the deadline: wl1_1's rules back",
              before and sorted(after) == sorted(before), o + "\n".join(after))

    # --- the automatic confirm fails: the token stays until apply-rollback has rolled back, and both rule sets with it
    rc, o = sh(M + "create 1; " + M + "create 20; " + M + "keep 1 20; " + M + "reload; " + M + "isolate_ap add 1 20 5 wl1_1; "
               "cp /tmp/w/eb/EM_TS /tmp/w/eb.before; touch /tmp/w/ar-cancel-fail; " + M + "isolate_ap add 1 20 2 wl0_1; "
               + TS + "status; cp /tmp/w/eb/EM_TS /tmp/w/eb.pending; echo ===; rm /tmp/w/ar-cancel-fail; "
               "read -r i t < /var/run/easymesh-agent/ts/pending; /tmp/w/bin/fake-ar rollback-now $i >/dev/null; "
               + TS + "_settle; " + TS + "status; cp /tmp/w/eb/EM_TS /tmp/w/eb.after; " + TS + "teardown")
    o1, _, o2 = o.partition("===")
    before, pending, after = (rd("eb." + n).splitlines() for n in ("before", "pending", "after"))
    rep.check("ts auto confirm fails: 'failed', the token stays and EM_TS keeps both layouts' rules",
              "confirm rc=4" in o1 and "pending=ts-" in o1 and any(l.startswith("-i wl0_1 ") for l in pending)
              and all(l in pending for l in before), o1 + "\n".join(pending))
    rep.check("ts auto confirm fails, then rolled back: the rules from before alone, the token dropped",
              "rolled_back ts-" in o2 and "pending=" not in o2 and sorted(after) == sorted(before), o2 + "\n".join(after))

    # --- a rule that can't be installed: nothing is applied, and the chain is rebuilt with the rules it had
    rc, o = sh(M + "create 1; " + M + "create 20; " + M + "keep 1 20; " + M + "reload; " + M + "isolate_ap add 1 20 5 wl1_1; "
               "cp /tmp/w/eb/EM_TS /tmp/w/eb.before; rm -f /tmp/w/ar/calls; touch /tmp/w/eb-fail; "
               + M + "isolate_ap add 1 20 2 wl0_1; rm /tmp/w/eb-fail; " + TS + "status; cp /tmp/w/eb/EM_TS /tmp/w/eb.after; "
               "echo starts=$(cat /tmp/w/ar/calls 2>/dev/null | grep -c ^start); " + M + "reload; cp /tmp/w/eb/EM_TS /tmp/w/eb.retry; "
               + TS + "teardown")
    before, after, retry = (rd("eb." + n).splitlines() for n in ("before", "after", "retry"))
    rep.check("ts: an isolation rule refused: no apply-rollback start, 'failed ... nothing applied'",
              "isolation rules could not be installed; nothing applied" in o and "starts=0" in o
              and "rule refused" in rd("log") and sorted(after) == sorted(before), o + rd("log")[-800:])
    rep.check("ts: after a refused rule, the next apply adds the missing rules (EM_TS kept the ones it had throughout)",
              any(l.startswith("-i wl0_1 ") for l in retry) and all(l in retry for l in before), "\n".join(retry))
    # without a rule record (a service restart) the chain is rebuilt once; with one, a change only adds and removes
    rc, o = sh(M + "create 1; " + M + "create 20; " + M + "keep 1 20; " + M + "reload; " + M + "isolate_ap add 1 20 5 wl1_1; "
               ": > /tmp/w/eb.log; " + M + "isolate_ap add 1 20 2 wl0_1; cat /tmp/w/eb.log; " + TS + "teardown")
    rep.check("ts: an apply with the chain as recorded changes only the difference (no flush of EM_TS)",
              "-F EM_TS" not in o and "-A EM_TS -i wl0_1" in o, o)
    # the jump from FORWARD lost (another tool flushed it): the next sync puts it back without a flush
    rc, o = sh(M + "create 1; " + M + "create 20; " + M + "keep 1 20; " + M + "reload; " + M + "isolate_ap add 1 20 5 wl1_1; "
               "/tmp/w/bin/ebtables -t filter -D FORWARD -j EM_TS; : > /tmp/w/eb.log; " + TS + "links >/dev/null; "
               "cat /tmp/w/eb.log; echo ===; cat /tmp/w/eb/FORWARD; " + TS + "teardown")
    rep.check("ts: a lost FORWARD jump is put back by the next sync, the chain kept", "-I FORWARD 1 -j EM_TS" in o
              and "-F EM_TS" not in o and "-j EM_TS" in o.partition("===")[2], o)

    # --- review round 2 (each case reproduced on the code before the fix)
    import shutil

    def fresh():
        for c in PKGS4:
            open(p.path("etc/config/" + c), "wb").write(pre[c])
        shutil.rmtree(p.path("etc/easymesh-agent/ts"), ignore_errors=True)
        shutil.rmtree(w("eb"), ignore_errors=True)
        shutil.rmtree(w("ar"), ignore_errors=True)   # earlier transactions (one left mid-rollback would match a glob)
        os.makedirs(w("eb"))
        open(w("eb/FORWARD"), "w").write("-p 0x888e -j DROP\n")
        for n in ("ar/calls", "ar-start-late", "race", "ar-fail", "ar-async", "eb-fail", "ar-cancel-fail", "ar-status-err",
                  "ar-slow", "ar-busy"):
            if os.path.exists(w(n)):
                os.remove(w(n))
        cfg(["ts_confirm=auto"])
        reset_logs()
    SETUP = (M + "create 1; " + M + "create 20; " + M + "keep 1 20; " + M + "reload; " + M + "isolate_ap add 1 20 5 wl1_1; "
             "cp /tmp/w/eb/EM_TS /tmp/w/eb.before; ")
    MAN = "uci set easymesh_agent.main.ts_confirm=manual; uci commit easymesh_agent; "
    STARTS = "echo starts=$(cat /tmp/w/ar/calls 2>/dev/null | grep -c ^start); "

    def eb(n):
        return sorted(rd("eb." + n).splitlines())
    # failed route check: the new layout stays live until the timer's rollback, and so do its rules
    fresh()
    rc, o = sh(SETUP + "touch /tmp/w/ar-fail; " + M + "isolate_ap add 1 20 2 wl0_1; rm /tmp/w/ar-fail; "
               "cp /tmp/w/ar/ts-*/eb.at-fail /tmp/w/eb.atfail 2>/dev/null; cp /tmp/w/eb/EM_TS /tmp/w/eb.after; "
               + TS + "status; " + TS + "teardown")
    rep.check("ts: failed route check: until the timer's rollback both layouts' rules (wl0_1's too), then the old alone",
              any(l.startswith("-i wl0_1 ") for l in eb("atfail")) and all(l in eb("atfail") for l in eb("before"))
              and eb("after") == eb("before") and eb("before"), o + "\natfail %s\nafter %s" % (eb("atfail"), eb("after")))
    # A: keep none while a manual change is pending, then the confirm: TS state stays until the keep none is applied
    fresh()
    rc, o = sh(SETUP + MAN + M + "isolate_ap add 1 20 2 wl0_1; " + STARTS + M + "keep none; " + TS + "confirm; "
               "ls -d /etc/easymesh-agent/ts/pre; cat /etc/easymesh-agent/ts/last; " + STARTS + TS + "confirm; "
               "uci set easymesh_agent.main.ts_confirm=auto; uci commit easymesh_agent; ls /etc/easymesh-agent/ts 2>&1; "
               + TS + "teardown")
    st = re.findall(r"starts=(\d+)", o)
    rep.check("ts manual confirm, keep none while pending: the confirm keeps the TS state; the keep none is then applied "
              "as its own transaction and removes TS",
              "/etc/easymesh-agent/ts/pre" in o and len(st) == 2 and int(st[1]) == int(st[0]) + 1
              and "No such file" in o and "finish: TS removed" in rd("log"), o + rd("log")[-1500:])
    # B: a request while 'status' holds the apply lock is applied when status lets go
    fresh()
    rc, o = sh(SETUP + "rm -f /tmp/w/ar/calls; echo 'armed ts-x-1 (manual)' > /etc/easymesh-agent/ts/last; "
               "touch /tmp/w/ar-slow; (" + TS + "status >/dev/null) & sleep 2; ! flock -n /var/lock/easymesh-agent-ts.lock true && "
               "echo LOCK-HELD; rm -f /tmp/w/ar-slow; " + M + "isolate_ap add 1 20 2 wl0_1; wait; " + STARTS
               + "grep -c 'iso wl0_1' /etc/easymesh-agent/ts/applied; " + TS + "teardown")
    rep.check("ts: a request that came while status held the apply lock is applied afterwards",
              "LOCK-HELD" in o and "starts=1" in o, o + rd("log")[-1200:])
    # C: a status that fails without an answer (not 'unknown id') is not taken as the end of the transaction
    fresh()
    rc, o = sh(SETUP + MAN + M + "isolate_ap add 1 20 2 wl0_1; touch /tmp/w/ar-status-err; " + TS + "status; "
               "cp /tmp/w/eb/EM_TS /tmp/w/eb.err; rm /tmp/w/ar-status-err; " + TS + "confirm; "
               "uci set easymesh_agent.main.ts_confirm=auto; uci commit easymesh_agent; " + TS + "teardown")
    rep.check("ts: apply-rollback's status failing (not an unknown id): the transaction stays pending with both rule sets",
              "pending=ts-" in o and any(l.startswith("-i wl0_1 ") for l in eb("err")) and "state=confirmed" in o,
              o + "\nerr %s" % eb("err"))
    # E: the wanted layout changes between ts.sh's copy and the planner: the batch comes from the copy too (a reload
    # starts the apply: a request that changes nothing in the wanted layout schedules none)
    fresh()
    rc, o = sh(SETUP + "touch /tmp/w/race; " + M + "reload; ls /tmp/w/race 2>&1; "
               "echo net=$(uci -q get wireless.wl0_1.network); cp /tmp/w/eb/EM_TS /tmp/w/eb.after; " + TS + "teardown")
    rep.check("ts: the planner reads the layout ts.sh copied: no BSS moved into a VID without its rules",
              "No such file" in o and ("net=ts_20" not in o or any(l.startswith("-i wl0_1 ") for l in eb("after"))),
              o + "\n%s" % eb("after"))
    # F: start gives up while its worker reloads anyway: pending (no token), both rule sets until it rolls back
    fresh()
    rc, o = sh(SETUP + "touch /tmp/w/ar-start-late; " + M + "isolate_ap add 1 20 2 wl0_1; rm /tmp/w/ar-start-late; "
               "cp /tmp/w/eb/EM_TS /tmp/w/eb.late; " + TS + "status; for d in /tmp/w/ar/ts-*; do i=${d##*/}; done; "
               "/tmp/w/bin/fake-ar rollback-now $i >/dev/null; " + TS + "status; cp /tmp/w/eb/EM_TS /tmp/w/eb.after; "
               + TS + "teardown")
    rep.check("ts: start failed but its worker reloaded: pending with both layouts' rules, then rolled back to the old",
              "still on it" in o and "pending=ts-" in o and any(l.startswith("-i wl0_1 ") for l in eb("late"))
              and eb("after") == eb("before") and eb("before"), o + "\nlate %s\nafter %s" % (eb("late"), eb("after")))
    # the chain's policy: RETURN, so frames it doesn't drop go on through FORWARD (the stock EAPOL drops after the jump);
    # a chain left with ACCEPT by an older version is mended at the next sync
    fresh()
    rc, o = sh(SETUP + "echo policy=$(cat /tmp/w/eb/EM_TS.policy); echo ACCEPT > /tmp/w/eb/EM_TS.policy; " + TS + "links >/dev/null; "
               "echo mended=$(cat /tmp/w/eb/EM_TS.policy); " + TS + "teardown")
    rep.check("ts: EM_TS's policy is RETURN (a new ebtables chain's is ACCEPT, which skips the FORWARD rules after the jump)",
              "policy=RETURN" in o and "mended=RETURN" in o, o)
    # M: no rule record (a service restart lost it) and a stale rule in the chain: no flush, every wanted rule in once,
    # the stale one gone
    fresh()
    rc, o = sh(SETUP + "rm -f /var/run/easymesh-agent/ts/eb.rules; /tmp/w/bin/ebtables -t filter -A EM_TS -i wl9 -o wl8 -j DROP; "
               ": > /tmp/w/eb.log; " + M + "isolate_ap add 1 20 2 wl0_1; cat /tmp/w/eb.log; cp /tmp/w/eb/EM_TS /tmp/w/eb.after; "
               + TS + "teardown")
    aft = eb("after")
    rep.check("ts: without a rule record the chain is mended by adding and deleting (no flush, no duplicate, stale rule gone)",
              "-F EM_TS" not in o and "-i wl9 -o wl8 -j DROP" not in aft and len(aft) == len(set(aft))
              and any(l.startswith("-i wl0_1 ") for l in aft) and all(l in aft for l in eb("before")), o + "\n%s" % aft)
    # N: a service restart while a manual change is armed (the init script empties /var/run/easymesh-agent): its rules
    # stay, a later bridge change (apply-rollback, still holding the armed one, would refuse it as busy) waits, and after
    # the rollback the applied layout's rules, then that change
    fresh()
    rc, o = sh(SETUP + MAN + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "rm -rf /var/run/easymesh-agent; touch /tmp/w/ar-busy; " + M + "create 30; " + M + "keep 1 20 30; " + M + "reload; "
               "rm /tmp/w/ar-busy; cp /tmp/w/eb/EM_TS /tmp/w/eb.r2; "
               + TS + "status; uci set easymesh_agent.main.ts_confirm=auto; uci commit easymesh_agent; "
               "/tmp/w/bin/fake-ar rollback-now $i >/dev/null; " + TS + "status >/dev/null; cmp -s /etc/easymesh-agent/ts/want /etc/easymesh-agent/ts/applied && "
               "echo APPLIED-WAITING; ls /etc/easymesh-agent/ts/armed.id 2>&1; "
               "uci set easymesh_agent.main.ts_confirm=auto; uci commit easymesh_agent; " + TS + "teardown")
    rep.check("ts: a restart while a manual change is armed: its rules stay, a later change waits; after the rollback "
              "the applied layout's rules, then the waiting change",
              any(l.startswith("-i wl0_1 ") for l in eb("r2")) and "token lost" in o and "is not settled yet" in rd("log")
              and re.search(r"EM_TS holds 2 isolation rule\(s\)\napply: rolled_back ts-", rd("log"))
              and "APPLIED-WAITING" in o and "No such file" in o, o + "\nr2 %s\n" % eb("r2") + rd("log")[-1500:])
    # G: FORWARD's jump put back: every rule's netdev is flushed from Flow Cache
    fresh()
    rc, o = sh(SETUP + "/tmp/w/bin/ebtables -t filter -D FORWARD -j EM_TS; : > /tmp/w/fc.log; " + TS + "links >/dev/null; "
               "cat /tmp/w/fc.log; " + TS + "teardown")
    rep.check("ts: putting back a lost FORWARD jump flushes the rules' netdevs from Flow Cache", "flush --if wl1_1" in o, o)
    # D: the real apply-rollback: a rollback whose reload fails is rollback_failed, not rolled_back
    fresh()
    open(p.path("etc/init.d/tsfake"), "w").write("#!/bin/sh\n[ -f /tmp/w/rb-fail ] && exit 3\nexit 0\n")
    os.chmod(p.path("etc/init.d/tsfake"), 0o755)
    open(w("d.batch"), "w").write("set network.lan.tsx='1'\n")
    open(w("d.reload"), "w").write("/etc/init.d/tsfake reload\n")
    D_RUN = ("export AR_USB_GLOB=/nonexistent/*; " + REAL_AR + " start -i {i} -p network -b /tmp/w/d.batch -r /tmp/w/d.reload "
             "-t 60 >/dev/null; n=0; while [ $n -lt 60 ]; do " + REAL_AR + " status {i} | grep -q '^state=reloaded' && break; "
             "sleep 1; n=$((n+1)); done; {pre}" + REAL_AR + " rollback-now {i} >/dev/null; n=0; while [ $n -lt 90 ]; do "
             "s=$(" + REAL_AR + " status {i} | sed -n 's/^state=//p'); case $s in rolled_back|rollback_failed) break ;; esac; "
             "sleep 1; n=$((n+1)); done; echo {i}=$s; rm -f /tmp/w/rb-fail; ")
    rc, o = sh(D_RUN.format(i="ts-dok", pre="") + D_RUN.format(i="ts-dfail", pre="touch /tmp/w/rb-fail; ")
               + "uci -q get network.lan.tsx || echo tsx-gone", timeout=280)
    rep.check("apply-rollback: a rollback whose reload line fails ends rollback_failed (files restored), else rolled_back",
              "ts-dok=rolled_back" in o and "ts-dfail=rollback_failed" in o and "tsx-gone" in o, o)
    os.remove(p.path("etc/init.d/tsfake"))
    fresh()

    # --- review round 3 (each case reproduced on the code before the fix)
    # shims for three of the stock BusyBox applets ash finds through PATH: each passes through unless its flag file is
    # there, so a race or a failed write lands exactly where the claim puts it
    SHIMS = {
        # status holding the apply lock (its first read of the request generation, or of 'last'): run a request first
        # (/tmp/w/gen-race.sh), once
        "cat": '#!/bin/sh\nif [ -f /tmp/w/gen-race ] && { [ "$1" = /var/run/easymesh-agent/ts/gen ] || '
               '[ "$1" = /etc/easymesh-agent/ts/last ]; } && ! /usr/bin/flock -n /var/lock/easymesh-agent-ts.lock true; then rm -f /tmp/w/gen-race; '
               'sh /tmp/w/gen-race.sh >/dev/null 2>&1; fi\nexec /bin/cat "$@"\n',
        # teardown's first write to the state directory (its edit of the wanted layout): run an apply first
        # (/tmp/w/td-race.sh), once
        "mkdir": '#!/bin/sh\nif [ -f /tmp/w/td-race ] && [ "$1" = -p ] && [ "$2" = /etc/easymesh-agent/ts ]; then '
                 'rm -f /tmp/w/td-race; sh /tmp/w/td-race.sh >/dev/null 2>&1; fi\nexec /bin/mkdir "$@"\n',
        # a writer's mv of the wanted layout: start another writer (/tmp/w/mv-race.sh) and give it 3 s first, once (an
        # independent process, as map-agent's call is: not holding the first writer's lock descriptor, fd 9)
        # or (/tmp/w/mv-stall) stall it for 15 s, past a waiting writer's patience, once
        "mv": '#!/bin/sh\nif [ -f /tmp/w/mv-race ] && [ "$2" = /etc/easymesh-agent/ts/want ]; then rm -f /tmp/w/mv-race; '
              '( sh /tmp/w/mv-race.sh >/dev/null 2>&1 9>&- & ); sleep 3; fi\n'
              'if [ -f /tmp/w/mv-stall ] && [ "$2" = /etc/easymesh-agent/ts/want ]; then rm -f /tmp/w/mv-stall; sleep 15; fi\n'
              # the boot guard's restore of network fails (/tmp/w/mv-fail-boot)
              'if [ -f /tmp/w/mv-fail-boot ] && [ "$2" = /etc/config/network ]; then case "$1" in */.network.ar-boot) exit 1 ;; esac; fi\n'
              # every restore of the boot guard fails (/tmp/w/mv-fail-boot-all: a full or read-only overlay)
              'if [ -f /tmp/w/mv-fail-boot-all ]; then case "$1" in /etc/config/.*.ar-boot) exit 1 ;; esac; fi\n'
              # round 28: only the boot guard's restore of wireless fails (network is restored first)
              'if [ -f /tmp/w/mv-fail-boot-wl ] && [ "$2" = /etc/config/wireless ]; then case "$1" in */.wireless.ar-boot) exit 1 ;; esac; fi\n'
              # a power cut just after a confirm saved the layout (/tmp/w/mv-cut): ts.sh is killed there
              'if [ -f /tmp/w/mv-cut ] && [ "$2" = /etc/easymesh-agent/ts/applied ]; then rm -f /tmp/w/mv-cut; /bin/mv "$@"; '
              'kill -9 $PPID; exit 1; fi\n'
              'exec /bin/mv "$@"\n',
        # a failed copy of the wanted layout or of the confirmed layout's record
        # (/tmp/w/cp-hook: run once (an independent process) just before the copy of a pending record to applied.tmp)
        "cp": '#!/bin/sh\nfor a; do l=$a; done\n'
              'if [ -f /tmp/w/cp-hook ] && [ "$l" = /etc/easymesh-agent/ts/applied.tmp ]; then mv /tmp/w/cp-hook /tmp/w/cp-hook.run; '
              'sh /tmp/w/cp-hook.run >/dev/null 2>&1 8>&- 9>&-; fi\n'
              # (/tmp/w/cp-cut: the power goes at that copy: the caller is killed, nothing after it runs)
              'if [ -f /tmp/w/cp-cut ] && [ "$l" = /etc/easymesh-agent/ts/applied.tmp ]; then rm -f /tmp/w/cp-cut; kill -9 $PPID; exit 1; fi\n'
              # (/tmp/w/cp-admit-hook: run once (an independent process) as a transaction is admitted)
              'if [ -f /tmp/w/cp-admit-hook ] && [ "$l" = /etc/easymesh-agent/ts/armed.want.tmp ]; then mv /tmp/w/cp-admit-hook /tmp/w/cp-admit-hook.run; '
              'sh /tmp/w/cp-admit-hook.run >/dev/null 2>&1 8>&- 9>&-; fi\n'
              'case "$l" in\n*/ts/next.want) [ -f /tmp/w/cp-fail-next ] && exit 1 ;;\n'
              '*/ts/applied | */ts/applied.tmp) [ -f /tmp/w/cp-fail-applied ] && exit 1 ;;\n'
              '*/ts/foreign | */ts/foreign.tmp) [ -f /tmp/w/cp-fail-foreign ] && exit 1 ;;\nesac\nexec /bin/cp "$@"\n',
        # the detached applier's launch fails (fork, memory)
        "start-stop-daemon": '#!/bin/sh\n[ -f /tmp/w/ssd-fail ] && exit 1\nexec /sbin/start-stop-daemon "$@"\n',
        # the wanted layout's lock (flock -w): the Nth call (/tmp/w/flock-fail-at) fails as a 30 s wait would
        "flock": '#!/bin/sh\nif [ -f /tmp/w/flock-fail-at ] && [ "$1" = -w ]; then n=$(( $(cat /tmp/w/flock-n 2>/dev/null || echo 0) + 1 )); '
                 'echo $n > /tmp/w/flock-n; [ "$n" = "$(cat /tmp/w/flock-fail-at)" ] && exit 1; fi\nexec /usr/bin/flock "$@"\n',
        # a rule sync has collected its rules and is about to install them (its first command, the dedupe): run
        # /tmp/w/awk-hook (an independent process) first, once
        "awk": '#!/bin/sh\nif [ -f /tmp/w/awk-hook ] && [ "$1" = \'NF && !s[$0]++\' ]; then mv /tmp/w/awk-hook /tmp/w/awk-hook.run; '
               'sh /tmp/w/awk-hook.run >/dev/null 2>&1 8>&- 9>&-; fi\nexec /usr/bin/awk "$@"\n',
        # the removal of a rollback_failed record fails (/tmp/w/rm-fail-rbfail: a read-only or full state filesystem)
        "rm": '#!/bin/sh\nif [ -f /tmp/w/rm-fail-rbfail ]; then for a; do case "$a" in */ts/rbfail) exit 1 ;; esac; done; fi\n'
              'exec /bin/rm "$@"\n',
    }

    def fresh3():
        fresh()
        shutil.rmtree(p.path("var/run/easymesh-agent"), ignore_errors=True)
        for n in ("ar-start-hook", "ar-rbfail", "gen-race", "gen-race.sh", "td-race", "td-race.sh", "cp-fail-next",
                  "cp-fail-applied", "mv-race", "mv-race.sh", "ar-failbackup", "mv-stall", "cp-fail-foreign", "ssd-fail",
                  "ar-cancel-hook", "ar-cancel-hook.run", "eb-del-fail", "fc-fail", "ar-fail", "flock-fail-at", "flock-n",
                  "cp-hook", "cp-hook.run", "eb-list-fail", "eb-del-seen", "rm-fail-rbfail", "mv-fail-boot", "b-running",
                  "awk-hook", "awk-hook.run", "hrc", "cp-cut", "cp-admit-hook", "cp-admit-hook.run", "uci-hold", "uci-held", "mv-cut", "killed", "h1",
                  "mv-fail-boot-all", "mv-fail-state", "cut-timer-stall", "timer-stalled", "timer-go", "uci-batch-block",
                  "uci-batch-ready", "uci-revert-fail", "claim-stall", "claim-stalled", "claim-go", "uci-revert-stall",
                  "revert-stalled", "revert-go", "rm-fail-pkgs", "rm-fail-forget", "a1.out", "a2.out", "b.out",
                  "uci-import-fail", "cut-timer-stall-keep", "lock-id-dir", "mv-fail-restore", "rm-stall-lock", "rm-lock-stalled",
                  "rm-lock-go", "rm-stall-hook", "hook-stalled", "hook-go", "rm-fail-guard", "mv-fail-guard", "aa1x.out",
                  "aa1y.out", "aa3.out", "rm-partial-guard", "mv-fail-guard-id", "rm-busy-guard", "mkdir-fail-boot", "mv-fail-boot-wl"):
            if os.path.exists(w(n)):
                os.remove(w(n))
        for n, t in SHIMS.items():
            open(w("bin/" + n), "w").write(t)
            os.chmod(w("bin/" + n), 0o755)
    WL0 = lambda n: any(l.startswith("-i wl0_1 ") for l in eb(n))
    AUTO = "uci set easymesh_agent.main.ts_confirm=auto; uci commit easymesh_agent; "
    # R1 (architecture): a service restart while apply-rollback's start runs, before ts.sh has recorded it; a later
    # bridge change (apply-rollback, still holding the first, refuses it as busy) must not cut the first one's rules
    fresh3()
    rc, o = sh(SETUP + MAN + "echo 'rm -rf /var/run/easymesh-agent' > /tmp/w/ar-start-hook; " + M + "isolate_ap add 1 20 2 wl0_1; "
               "echo net=$(uci -q get wireless.wl0_1.network); touch /tmp/w/ar-busy; " + M + "create 30; " + M + "keep 1 20 30; "
               + M + "reload; rm /tmp/w/ar-busy; cp /tmp/w/eb/EM_TS /tmp/w/eb.r1; " + STARTS + TS + "status | tail -n 3")
    rep.check("ts: a restart while apply-rollback's start runs: the change is recorded before the start, so a later "
              "change waits and the armed layout keeps its rules",
              "net=ts_20" in o and WL0("r1") and "is not settled yet" in rd("log"), o + "\nr1 %s\n" % eb("r1") + rd("log")[-1500:])
    # R1, automatic confirm: the confirmed layout becomes the applied one, with its rules
    fresh3()
    rc, o = sh(SETUP + "echo 'rm -rf /var/run/easymesh-agent' > /tmp/w/ar-start-hook; " + M + "isolate_ap add 1 20 2 wl0_1; "
               "echo net=$(uci -q get wireless.wl0_1.network); grep -c '^iso wl0_1' /etc/easymesh-agent/ts/applied; "
               "cp /tmp/w/eb/EM_TS /tmp/w/eb.r1a")
    rep.check("ts: a restart while apply-rollback's start runs, automatic confirm: the confirmed layout is recorded as "
              "applied and its rules are in",
              "net=ts_20" in o and "\n1\n" in o and WL0("r1a"), o + "\nr1a %s\n" % eb("r1a") + rd("log")[-1500:])
    # R2 (ts.sh:208): the token can't be written: the change still counts as pending (token lost), later changes wait
    fresh3()
    rc, o = sh(SETUP + MAN + "echo 'rm -rf /var/run/easymesh-agent; mkdir -p /var/run/easymesh-agent/ts/pending' > /tmp/w/ar-start-hook; "
               + M + "isolate_ap add 1 20 2 wl0_1; touch /tmp/w/ar-busy; " + M + "create 30; " + M + "keep 1 20 30; " + M + "reload; "
               "rm /tmp/w/ar-busy; cp /tmp/w/eb/EM_TS /tmp/w/eb.r2; rm -rf /var/run/easymesh-agent/ts/pending; " + TS + "status | tail -n 3")
    rep.check("ts: the pending record can't be written after the start: the change stays pending (token lost), a later "
              "change waits, both layouts' rules stay",
              WL0("r2") and "is not settled yet" in rd("log") and "token lost" in o, o + "\nr2 %s\n" % eb("r2") + rd("log")[-1500:])
    # R3 (ts.sh:192): a request between status taking the apply lock and reading the request generation
    fresh3()
    open(w("gen-race.sh"), "w").write(TS + "isolate_ap add 1 20 2 wl0_1\n")
    rc, o = sh(SETUP + "rm -f /tmp/w/ar/calls; touch /tmp/w/gen-race; " + TS + "status >/dev/null; ls /tmp/w/gen-race 2>&1; "
               + STARTS + "grep -c '^iso wl0_1' /etc/easymesh-agent/ts/applied")
    rep.check("ts: a request that lands while status takes the apply lock is applied (not left for the next request)",
              "No such file" in o and "starts=1" in o and o.rstrip().endswith("1"), o + rd("log")[-1500:])
    # R4 (ts.sh:235): keep none waits behind a manual change, the service restarts, the change rolls back: the keep none
    # still runs
    fresh3()
    rc, o = sh(SETUP + MAN + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); " + M + "keep none; "
               "rm -rf /var/run/easymesh-agent; /tmp/w/bin/fake-ar rollback-now $i >/dev/null; " + AUTO + TS + "status >/dev/null; "
               "ls /etc/easymesh-agent/ts 2>&1")
    rep.check("ts: a keep none that waited behind a manual change survives a service restart and runs after the rollback",
              "No such file" in o and "finish: TS removed" in rd("log"), o + rd("log")[-1500:])
    # R5 (ts.sh:265): rollback_failed, then a request back to the old layout plans no change: the failed change's rules
    # stay until a clean reload or a teardown
    fresh3()
    rc, o = sh(SETUP + MAN + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); touch /tmp/w/ar-rbfail; "
               "/tmp/w/bin/fake-ar rollback-now $i >/dev/null; rm /tmp/w/ar-rbfail; " + TS + "status >/dev/null; " + AUTO
               + M + "isolate_ap add 1 1 2 wl0_1; cat /etc/easymesh-agent/ts/last; cp /tmp/w/eb/EM_TS /tmp/w/eb.r5; " + TS + "status")
    rep.check("ts: after rollback_failed the failed change's rules stay through an unchanged apply",
              "unchanged" in o and WL0("r5") and all(l in eb("r5") for l in eb("before")) and "rollback_failed=ts-" in o,
              o + "\nr5 %s\n" % eb("r5"))
    rc, o = sh(M + "isolate_ap add 1 20 2 wl0_1; " + M + "isolate_ap add 1 1 2 wl0_1; cp /tmp/w/eb/EM_TS /tmp/w/eb.r5b; "
               + TS + "recovered; echo rrc=$?; cp /tmp/w/eb/EM_TS /tmp/w/eb.r5c; " + TS + "status")
    rep.check("ts: later transactions (confirmed) keep a rollback_failed layout's rules; 'recovered' drops them",
              WL0("r5b") and not WL0("r5c") and eb("r5c") == eb("before") and "rrc=0" in o and "rollback_failed=" not in o,
              o + "\nr5b %s\nr5c %s\n" % (eb("r5b"), eb("r5c")))
    fresh3()
    rc, o = sh(SETUP + MAN + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); touch /tmp/w/ar-rbfail; "
               "/tmp/w/bin/fake-ar rollback-now $i >/dev/null; rm /tmp/w/ar-rbfail; " + TS + "status >/dev/null; " + AUTO
               + TS + "teardown; echo trc=$?; [ -e /etc/easymesh-agent/ts ] && echo STATE-LEFT; "
               "[ -e /tmp/w/eb/EM_TS ] && echo CHAIN-LEFT; grep -q -- '-j EM_TS' /tmp/w/eb/FORWARD && echo JUMP-LEFT")
    rep.check("ts: a teardown clears a rollback_failed layout's rules with the rest (teardown rc 0, no state, no chain, "
              "no jump)", "trc=0" in o and "LEFT" not in o, o + rd("log")[-1200:])
    # R6 (ts.sh:403): apply-rollback confirmed, but the layout record can't be saved: not reported as a success
    fresh3()
    rc, o = sh(SETUP + "touch /tmp/w/cp-fail-applied; " + TS + "isolate_ap add 1 20 2 wl0_1; echo rc=$?; rm /tmp/w/cp-fail-applied; "
               "cat /etc/easymesh-agent/ts/last; " + TS + "status | sed -n '/^--- last/,+1p'; grep -c '^iso wl0_1' /etc/easymesh-agent/ts/applied")
    rep.check("ts: automatic confirm whose record can't be saved: rc 1 and 'last' says so; the next check finishes it",
              "rc=1" in o and o.rstrip().endswith("1"), o + rd("log")[-1200:])
    fresh3()
    rc, o = sh(SETUP + MAN + M + "isolate_ap add 1 20 2 wl0_1; touch /tmp/w/cp-fail-applied; " + TS + "confirm; echo crc=$?; "
               "rm /tmp/w/cp-fail-applied; " + TS + "confirm; echo crc2=$?; grep -c '^iso wl0_1' /etc/easymesh-agent/ts/applied")
    rep.check("ts: a confirm by hand whose record can't be saved exits 1; a second confirm finishes it",
              "crc=1" in o and o.rstrip().endswith("1"), o + rd("log")[-1200:])
    # R7 (ts-plan.lua:86): the copy of the wanted layout fails: refused, not planned as a removal of TS
    fresh3()
    rc, o = sh(SETUP + "rm -f /tmp/w/ar/calls; touch /tmp/w/cp-fail-next; " + TS + "reload; echo rc=$?; rm /tmp/w/cp-fail-next; "
               + STARTS + "echo ts20=$(uci -q get network.ts_20); cat /etc/easymesh-agent/ts/last")
    rep.check("ts: a failed copy of the wanted layout refuses the apply (no transaction, TS kept)",
              "starts=0" in o and "ts20=interface" in o and "rc=1" in o, o + rd("log")[-1200:])
    rc, o = sh("mkdir -p /tmp/w/tp; TS_PLAN_WANT=/nonexistent lua /usr/lib/easymesh-agent/ts-plan.lua plan /etc/easymesh-agent/ts "
               "/tmp/w/tp/batch /tmp/w/tp/reload; echo prc=$?")
    rep.check("ts-plan: a TS_PLAN_WANT that can't be opened is an error (not an empty layout)", "prc=0" not in o
              and "prc=" in o, o)
    # R8 (ts.sh:560): without a rule record, a wanted rule whose re-add ebtables refuses keeps its listed copy
    fresh3()
    rc, o = sh(SETUP + "rm -f /var/run/easymesh-agent/ts/eb.rules; touch /tmp/w/eb-fail; " + TS + "links >/dev/null; rm /tmp/w/eb-fail; "
               "cp /tmp/w/eb/EM_TS /tmp/w/eb.r8; echo rec=$(grep -c . /var/run/easymesh-agent/ts/eb.rules); " + TS + "links >/dev/null; "
               "cp /tmp/w/eb/EM_TS /tmp/w/eb.r8b")
    rep.check("ts: without a record, rules ebtables refuses to add again keep their old copies (recorded); the next sync "
              "leaves them as they are",
              eb("r8") == eb("before") and eb("before") and "rec=%d" % len(eb("before")) in o and eb("r8b") == eb("before"),
              o + "\nr8 %s\nr8b %s\n" % (eb("r8"), eb("r8b")) + rd("log")[-1200:])
    # found on a DJA0231 (17 Dec 2026): the stock BusyBox grep takes an empty -f file as matching every line, so after a
    # sync in which ebtables refused every rule (an empty record), a difference against the record added nothing back
    fresh3()
    rc, o = sh(SETUP + "rm -f /var/run/easymesh-agent/ts/eb.rules; /tmp/w/bin/ebtables -t filter -F EM_TS; touch /tmp/w/eb-fail; "
               + TS + "links >/dev/null; rm /tmp/w/eb-fail; echo rec=$(grep -c . /var/run/easymesh-agent/ts/eb.rules); "
               + TS + "links >/dev/null; cp /tmp/w/eb/EM_TS /tmp/w/eb.r11")
    rep.check("ts: after a sync in which ebtables refused every rule (empty record), the next sync adds them",
              "rec=0" in o and eb("r11") == eb("before") and eb("before"), o + "\nr11 %s\n" % eb("r11") + rd("log")[-1200:])
    # R9 (ts.sh:945): an apply that takes the lock between teardown's check and its rule removal
    fresh3()
    open(w("td-race.sh"), "w").write("export EASYMESH_TS_SYNC=1; " + TS + "isolate_ap add 1 20 2 wl0_1\n")
    rc, o = sh(SETUP + MAN + "rm -f /tmp/w/ar/calls; touch /tmp/w/td-race; " + TS + "teardown; ls /tmp/w/td-race 2>&1; " + STARTS
               + "for f in /tmp/w/ar/*/state; do echo st=$(cat $f); done; cp /tmp/w/eb/EM_TS /tmp/w/eb.r9 2>/dev/null || : > /tmp/w/eb.r9; "
               "echo net=$(uci -q get wireless.wl0_1.network); echo wantvid=$(grep -c '^vid 20' /etc/easymesh-agent/ts/want)")
    live = re.search(r"st=(reloaded|armed)", o) and "net=ts_20" in o
    rep.check("ts: teardown keeps the apply lock through its rule removal: no change goes live without its rules, and "
              "teardown's edit of the wanted layout isn't lost to the other writer",
              "No such file" in o and not (live and not WL0("r9")) and "wantvid=0" in o and "can't rename" not in o,
              o + "\nr9 %s\n" % eb("r9") + rd("log")[-1500:])
    # review of the fix (F4): two writers of the wanted layout at once (an operator's teardown, map-agent's create):
    # both edits land, one after the other
    fresh3()
    open(w("mv-race.sh"), "w").write(TS + "create 30\n")
    rc, o = sh(SETUP + "touch /tmp/w/mv-race; " + TS + "cleanup; sleep 6; ls /tmp/w/mv-race 2>&1; cat /etc/easymesh-agent/ts/want")
    rep.check("ts: two writers of the wanted layout at once (cleanup, create): neither edit is lost",
              "No such file" in o and "vid 30" in o and "iso wl1_1" not in o, o + rd("log")[-1200:])
    # review of the fix (P1): a start whose worker failed its backup (failed_backup, nothing committed) doesn't stay
    # pending for good
    fresh3()
    rc, o = sh(SETUP + "touch /tmp/w/ar-failbackup; " + M + "isolate_ap add 1 20 2 wl0_1; rm /tmp/w/ar-failbackup; "
               + TS + "status; cp /tmp/w/eb/EM_TS /tmp/w/eb.p1; " + M + "reload; cat /etc/easymesh-agent/ts/last")
    rep.check("ts: a start that ended failed_backup is not pending; the applied layout's rules alone, the next apply runs",
              "pending=" not in o and "state=failed_backup" in o and eb("p1") == eb("before")
              and o.rstrip().splitlines()[-1].startswith("confirmed"), o + "\np1 %s\n" % eb("p1") + rd("log")[-1200:])
    # --- review round 4 (each case reproduced on the code before the fix)
    # Q1 (ts.sh:107): a writer of the wanted layout stalls (15 s) holding its lock; another writer meanwhile must not
    # take the lock over and then lose its edit to the stalled writer's older copy
    fresh3()
    rc, o = sh(SETUP + "touch /tmp/w/mv-stall; " + TS + "isolate_ap add 1 20 2 wl0_1 >/dev/null 2>&1 & a=$!; sleep 3; "
               + TS + "create 30; echo crc=$?; wait $a; ls /tmp/w/mv-stall 2>&1; cat /etc/easymesh-agent/ts/want", timeout=200)
    rep.check("ts: a writer of the wanted layout that stalls holding its lock: the other writer's edit is not lost "
              "(it waits, or it fails and says so)",
              "No such file" in o and "iso wl0_1" in o and ("vid 30" in o or "crc=0" not in o),
              o + rd("log")[-1200:])
    # Q2 (ts.sh:266): a confirm by hand is cut short by a service restart after apply-rollback confirmed; status
    # finishes the transaction and a newer one is admitted before the confirm goes on: the newer one keeps its record
    fresh3()
    open(w("cancel-hook.sh"), "w").write("rm -rf /var/run/easymesh-agent; " + TS + "status >/dev/null; " + M + "create 30; "
                                         + M + "keep 1 20 30; " + M + "reload\n")
    rc, o = sh(SETUP + MAN + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); echo i1=$i; "
               "cp /tmp/w/cancel-hook.sh /tmp/w/ar-cancel-hook; " + TS + "confirm; ls /tmp/w/ar-cancel-hook.run; "
               "echo i2=$(cat /etc/easymesh-agent/ts/armed.id 2>&1); echo applied30=$(grep -c '^vid 30' /etc/easymesh-agent/ts/applied); "
               "cat /etc/easymesh-agent/ts/last")
    i1 = re.search(r"^i1=(\S+)", o, re.M)
    i2 = re.search(r"^i2=(ts-\S+)", o, re.M)
    rep.check("ts: a confirm resumed after a restart and a newer admission finalizes only its own transaction (the "
              "newer one stays pending, its layout not taken as applied)",
              "ar-cancel-hook.run" in o and bool(i1 and i2) and i1.group(1) != i2.group(1) and "applied30=0" in o,
              o + rd("log")[-1500:])
    # Q3 (ts.sh:274): the confirmed transaction's held options can't be saved: not counted as finished; the next
    # check saves them, and the next plan isn't refused over the old record
    fresh3()
    rc, o = sh(SETUP + "touch /tmp/w/cp-fail-foreign; " + TS + "isolate_ap add 1 1 5 wl1_1; echo irc=$?; rm /tmp/w/cp-fail-foreign; "
               "echo net=$(uci -q get wireless.wl1_1.network); cat /etc/easymesh-agent/ts/last; "
               "echo armed=$(cat /etc/easymesh-agent/ts/armed.id 2>/dev/null); " + TS + "status >/dev/null; "
               "echo armed2=$(cat /etc/easymesh-agent/ts/armed.id 2>/dev/null); " + TS + "plan; echo prc=$?")
    # (round 5: the first command's failure and the pending record before the next check are asserted too; ts.sh is
    # called directly, as /lib/wifi/multiap always exits 0 to map-agent and only logs 'ts <cmd> rc=N')
    rep.check("ts: a confirm whose held options can't be saved fails (rc 1) and stays pending; the next check saves "
              "them (no refusal over a stale record)",
              "irc=1" in o and re.search(r"^armed=ts-", o, re.M) and "armed2=\n" in o
              and "net=Guest1_5GHz" in o and "prc=0" in o and "changed outside TS" not in o, o + rd("log")[-1500:])
    # Q4 (ts.sh:289): the applier for a deferred change can't be launched, then the service restarts: the deferred
    # change is still applied at the next check
    fresh3()
    rc, o = sh(SETUP + MAN + M + "isolate_ap add 1 20 2 wl0_1; " + M + "create 30; " + M + "keep 1 20 30; " + M + "reload; "
               "ls /etc/easymesh-agent/ts/deferred; touch /tmp/w/ssd-fail; EASYMESH_TS_SYNC=0 " + TS + "confirm; rm /tmp/w/ssd-fail; "
               "rm -rf /var/run/easymesh-agent; " + AUTO + TS + "status >/dev/null; "
               "echo applied30=$(grep -c '^vid 30' /etc/easymesh-agent/ts/applied)")
    rep.check("ts: a deferred change whose applier couldn't be launched survives a restart and is applied at the next check",
              "/etc/easymesh-agent/ts/deferred" in o and "applied30=1" in o, o + rd("log")[-1500:])
    # Q5 (ts.sh:443, 455): the check after reload fails, or the route check, and the rollback's reload fails: 'last'
    # keeps rollback_failed
    fresh3()
    rc, o = sh(SETUP + "uci set easymesh_agent.main.al_bridge=br-x; uci commit easymesh_agent; touch /tmp/w/ar-rbfail; "
               + M + "isolate_ap add 1 20 2 wl0_1; rm /tmp/w/ar-rbfail; uci delete easymesh_agent.main.al_bridge; "
               "uci commit easymesh_agent; echo \"last=$(cat /etc/easymesh-agent/ts/last)\"; " + TS + "status | grep '^rollback_failed='")
    rep.check("ts: the check after reload fails and the rollback's reload fails: 'last' says rollback_failed",
              re.search(r"^last=rollback_failed ts-", o, re.M) and "rollback_failed=ts-" in o, o + rd("log")[-1500:])
    fresh3()
    rc, o = sh(SETUP + "touch /tmp/w/ar-fail /tmp/w/ar-rbfail; " + M + "isolate_ap add 1 20 2 wl0_1; rm /tmp/w/ar-fail /tmp/w/ar-rbfail; "
               "echo \"last=$(cat /etc/easymesh-agent/ts/last)\"; " + TS + "status | grep '^rollback_failed='")
    rep.check("ts: a failed route check whose rollback reload fails: 'last' says rollback_failed",
              re.search(r"^last=rollback_failed ts-", o, re.M) and "rollback_failed=ts-" in o, o + rd("log")[-1500:])
    # Q6 (ts.sh:1069): 'recovered' whose rule removal ebtables refuses keeps the record, and a second one finishes it
    fresh3()
    rc, o = sh(SETUP + MAN + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); touch /tmp/w/ar-rbfail; "
               "/tmp/w/bin/fake-ar rollback-now $i >/dev/null; rm /tmp/w/ar-rbfail; " + TS + "status >/dev/null; " + AUTO
               + "touch /tmp/w/eb-del-fail; " + TS + "recovered; echo rc1=$?; rm /tmp/w/eb-del-fail; "
               "ls -d /etc/easymesh-agent/ts/rbfail; " + TS + "recovered; echo rc2=$?; cp /tmp/w/eb/EM_TS /tmp/w/eb.q6")
    rep.check("ts: 'recovered' whose rule removal fails exits 1 and keeps the rollback_failed record; a second "
              "'recovered' removes the rules",
              "rc1=1" in o and "/etc/easymesh-agent/ts/rbfail" in o and "rc2=0" in o and not WL0("q6")
              and eb("q6") == eb("before") and eb("before"), o + "\nq6 %s\n" % eb("q6") + rd("log")[-1500:])
    # Q7 (architecture): a Flow Cache flush that fails is tried again at the next sync (the rules alone don't stop a
    # flow learned before them). Round 12: the apply it failed in applies nothing (AC2), so the next sync is the next
    # apply's; once it succeeded, a later sync flushes nothing
    fresh3()
    rc, o = sh(SETUP + "touch /tmp/w/fc-fail; " + M + "isolate_ap add 1 20 2 wl0_1; rm /tmp/w/fc-fail; : > /tmp/w/fc.log; "
               + M + "reload; cat /tmp/w/fc.log; : > /tmp/w/fc.log; " + TS + "links >/dev/null; echo ---; cat /tmp/w/fc.log")
    first, _, second = o.partition("---")
    rep.check("ts: a Flow Cache flush that failed is tried again at the next sync (and only until it succeeds)",
              "fcctl: flush --if eth3.20 failed" in rd("log") and "flush --if eth3.20" in first and "flush" not in second,
              o + rd("log")[-1500:])
    # review of the fix: 'recovered' isn't held up by another rule's failure (an applied rule ebtables refuses to add
    # again after the chain lost it): the failed layout's own rules are gone, so it is done
    fresh3()
    rc, o = sh(SETUP + MAN + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); touch /tmp/w/ar-rbfail; "
               "/tmp/w/bin/fake-ar rollback-now $i >/dev/null; rm /tmp/w/ar-rbfail; " + TS + "status >/dev/null; " + AUTO
               + "/tmp/w/bin/ebtables -t filter -D EM_TS -i wl1_1 -o eth3.20 -j DROP; touch /tmp/w/eb-fail; " + TS + "recovered; "
               "echo rc=$?; rm /tmp/w/eb-fail; ls -d /etc/easymesh-agent/ts/rbfail 2>&1; cp /tmp/w/eb/EM_TS /tmp/w/eb.q6b")
    rep.check("ts: 'recovered' is done once the failed layout's own rules are out, whatever else ebtables refused",
              "rc=0" in o and "rbfail: No such file" in o and not WL0("q6b") and "rule refused" in rd("log"),
              o + "\nq6b %s\n" % eb("q6b") + rd("log")[-1500:])
    # review of the fix: keep removes a VID, then its edit of the isolation entries fails: the removal is still
    # applied (a retry of the same keep finds nothing to remove)
    fresh3()
    rc, o = sh(SETUP + M + "create 30; " + M + "keep 1 20 30; " + M + "isolate_ap add 1 30 2 wl0_1; echo b30=$(grep -c '^vid 30' "
               "/etc/easymesh-agent/ts/applied); rm -f /tmp/w/flock-n; echo 2 > /tmp/w/flock-fail-at; " + TS + "keep 1 20; echo krc=$?; "
               "rm -f /tmp/w/flock-fail-at; echo n=$(cat /tmp/w/flock-n); echo a30=$(grep -c '^vid 30' /etc/easymesh-agent/ts/applied)")
    rep.check("ts: a keep whose second edit fails still applies the VID it removed (and returns 1)",
              "b30=1" in o and "n=2" in o and "a30=0" in o and "krc=1" in o and "removed [30] in part" in rd("log"),
              o + rd("log")[-1500:])
    # --- review round 5 (each case reproduced on the code before the fix)
    # the apply lock, whatever its form: held when ts.sh's lock directory is there (before round 5) or its lock file
    # can't be locked
    HELD = ("held() { [ -d /var/run/easymesh-agent/ts/lock ] && return 0; mkdir -p /var/lock; "
            "! flock -n /var/lock/easymesh-agent-ts.lock true; }; ")
    # V1 (ts.sh:276): a confirm by hand passed its id check; a service restart, then status finishes the transaction and
    # a newer one is admitted before the confirm saves the layout: the newer one keeps its record, its layout is not
    # taken as applied
    fresh3()
    open(w("cp-hook.sh"), "w").write("rm -rf /var/run/easymesh-agent; " + TS + "status >/dev/null; " + M + "create 30; "
                                     + M + "keep 1 20 30; " + M + "reload\n")
    rc, o = sh(SETUP + MAN + M + "isolate_ap add 1 20 2 wl0_1; echo i1=$(cat /etc/easymesh-agent/ts/armed.id); "
               "cp /tmp/w/cp-hook.sh /tmp/w/cp-hook; " + TS + "confirm; echo crc=$?; ls /tmp/w/cp-hook.run; "
               "echo i2=$(cat /etc/easymesh-agent/ts/armed.id 2>&1); echo w30=$(grep -c '^vid 30' /etc/easymesh-agent/ts/armed.want); "
               "echo applied30=$(grep -c '^vid 30' /etc/easymesh-agent/ts/applied)")
    i1 = re.search(r"^i1=(\S+)", o, re.M)
    i2 = re.search(r"^i2=(ts-\S+)", o, re.M)
    rep.check("ts: a service restart while a confirm by hand saves its layout: a newer transaction admitted then keeps "
              "its record, and its layout is not taken as applied",
              "cp-hook.run" in o and bool(i1 and i2) and i1.group(1) != i2.group(1) and "w30=1" in o
              and "applied30=0" in o, o + rd("log")[-1500:])
    # V1b: the confirm resumes after the restart and a newer apply took the lock: the confirm must not let go of the
    # newer apply's lock while that apply's start still runs
    fresh3()
    open(w("cancel-hook.sh"), "w").write(
        "rm -rf /var/run/easymesh-agent; " + TS + "status >/dev/null; "
        "echo 'touch /tmp/w/b-running; sleep 20; rm -f /tmp/w/b-running' > /tmp/w/ar-start-hook; "
        "( " + M + "create 30; " + M + "keep 1 20 30; " + M + "reload ) >/dev/null 2>&1 & sleep 4\n")
    rc, o = sh(SETUP + MAN + HELD + M + "isolate_ap add 1 20 2 wl0_1; cp /tmp/w/cancel-hook.sh /tmp/w/ar-cancel-hook; "
               + TS + "confirm; echo crc=$?; ls /tmp/w/ar-cancel-hook.run; "
               "if [ -f /tmp/w/b-running ]; then held && echo B-LOCK-HELD || echo B-LOCK-LOST; else echo B-DONE; fi; "
               "while [ -f /tmp/w/b-running ]; do sleep 1; done; echo i2=$(cat /etc/easymesh-agent/ts/armed.id 2>&1)",
               timeout=200)
    # (before the fix the confirm's own apply then took the lock and reconciled the newer change mid-start: 'token lost')
    rep.check("ts: a confirm resumed after a restart doesn't let go of the lock of an apply started meanwhile",
              "ar-cancel-hook.run" in o and "B-LOCK-LOST" not in o and ("B-LOCK-HELD" in o or "B-DONE" in o)
              and re.search(r"^i2=ts-", o, re.M) and "unconfirmable" not in rd("log"), o + rd("log")[-1500:])
    # V2 (ts.sh:939): keep removes a VID but the applier can't be launched: rc 1, and the same keep again starts it
    fresh3()
    rc, o = sh(SETUP + M + "create 30; " + M + "keep 1 20 30; " + M + "isolate_ap add 1 30 2 wl0_1; "
               "echo b30=$(grep -c '^vid 30' /etc/easymesh-agent/ts/applied); touch /tmp/w/ssd-fail; EASYMESH_TS_SYNC=0 " + TS + "keep 1 20; echo krc=$?; rm /tmp/w/ssd-fail; "
               + TS + "keep 1 20; echo krc2=$?; echo a30=$(grep -c '^vid 30' /etc/easymesh-agent/ts/applied)")
    rep.check("ts: a keep whose applier can't be launched returns 1, and repeating it applies the removal",
              "b30=1" in o and "krc=1" in o and "krc2=0" in o and "a30=0" in o, o + rd("log")[-1500:])
    # V3 (ts.sh:1114): 'recovered' whose rule removal ebtables refuses, and whose listing of the chain then fails: the
    # record stays (not proof of removal), and a later 'recovered' removes the rules
    RBF = (SETUP + MAN + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); touch /tmp/w/ar-rbfail; "
           "/tmp/w/bin/fake-ar rollback-now $i >/dev/null; rm /tmp/w/ar-rbfail; " + TS + "status >/dev/null; " + AUTO)
    fresh3()
    rc, o = sh(RBF + "touch /tmp/w/eb-del-fail /tmp/w/eb-list-fail; " + TS + "recovered; echo rc1=$?; "
               "rm -f /tmp/w/eb-del-fail /tmp/w/eb-list-fail /tmp/w/eb-del-seen; ls -d /etc/easymesh-agent/ts/rbfail; "
               + TS + "recovered; echo rc2=$?; cp /tmp/w/eb/EM_TS /tmp/w/eb.v3")
    rep.check("ts: 'recovered' whose chain listing fails after a refused removal keeps the record (rc 1); a later one "
              "removes the rules",
              "rc1=1" in o and "/etc/easymesh-agent/ts/rbfail" in o and "rc2=0" in o and not WL0("v3")
              and eb("v3") == eb("before") and eb("before"), o + "\nv3 %s\n" % eb("v3") + rd("log")[-1500:])
    # V3b: no layout but the failed one wants a rule (a keep none since): its rules go with the chain, which ebtables then
    # doesn't list: no rule of it is left, so 'recovered' is done and TS goes
    fresh3()
    rc, o = sh(RBF + M + "keep none; echo chain=$(grep -c . /tmp/w/eb/EM_TS); " + TS + "recovered; echo rc=$?; "
               "ls -d /etc/easymesh-agent/ts/rbfail 2>&1; [ -e /tmp/w/eb/EM_TS ] && echo CHAIN-LEFT")
    rep.check("ts: 'recovered' when no remaining layout wants a rule: the chain goes and the record with it (rc 0)",
              re.search(r"^chain=[1-9]", o, re.M) and "rc=0" in o and "rbfail: No such file" in o and "CHAIN-LEFT" not in o,
              o + rd("log")[-1500:])
    # V4 (ts.sh:1121): the record of the rollback_failed layout can't be removed: rc 1 (its rules would come back at
    # the next sync), and a later 'recovered' finishes
    fresh3()
    rc, o = sh(RBF + "touch /tmp/w/rm-fail-rbfail; " + TS + "recovered; echo rc1=$?; /bin/rm -f /tmp/w/rm-fail-rbfail; "
               "ls -d /etc/easymesh-agent/ts/rbfail; " + TS + "recovered; echo rc2=$?; ls -d /etc/easymesh-agent/ts/rbfail 2>&1")
    rep.check("ts: 'recovered' whose record can't be removed exits 1; a later one removes it",
              "rc1=1" in o and "rc2=0" in o and "rbfail: No such file" in o, o + rd("log")[-1500:])
    # V5 (ts.sh:1124): the first TS change ends rollback_failed (nothing applied), a second is armed, and a keep none
    # waits behind it; 'recovered' then must not finish TS under the armed change: after its confirm, the keep none
    # still runs and gives the pre-TS files back
    fresh3()
    rc, o = sh(MAN + M + "create 1; " + M + "create 20; " + M + "keep 1 20; " + M + "reload; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "touch /tmp/w/ar-rbfail; /tmp/w/bin/fake-ar rollback-now $i >/dev/null; rm /tmp/w/ar-rbfail; " + TS + "status >/dev/null; "
               "echo applied=$(grep -c '^vid' /etc/easymesh-agent/ts/applied 2>/dev/null); " + TS + "reload; "
               "echo i2=$(cat /etc/easymesh-agent/ts/armed.id); " + M + "keep none; ls /etc/easymesh-agent/ts/deferred; "
               + TS + "recovered; echo rrc=$?; ls -d /etc/easymesh-agent/ts/pre /etc/easymesh-agent/ts/deferred; "
               + AUTO + TS + "confirm; echo crc=$?; ls /etc/easymesh-agent/ts 2>&1")
    rep.check("ts: 'recovered' while a newer change is armed keeps the snapshot and the waiting keep none; after the "
              "confirm the keep none removes TS",
              re.search(r"^i2=ts-", o, re.M) and "/etc/easymesh-agent/ts/pre\n" in o and "/etc/easymesh-agent/ts/deferred\n" in o
              and "ts: No such file" in o and not files_equal_pre(), o + str(files_equal_pre()) + rd("log")[-1500:])
    # V6 (architecture, apply-rollback.sh boot guard): a power cut inside the window, and the boot guard's restore of a
    # file fails: not reported as rolled back (the state is rollback_failed). The guard's backups go all the same: kept,
    # they would put the old bytes back at a later boot over everything confirmed since (review of the fix); its
    # directory stays as a lasting record of the failure (review round 7), which 'status' reads after a further
    # reboot and 'forget' drops
    fresh3()
    open(p.path("etc/init.d/tsfake"), "w").write("#!/bin/sh\nexit 0\n")
    os.chmod(p.path("etc/init.d/tsfake"), 0o755)
    open(w("v6.batch"), "w").write("set network.lan.tsv6='1'\n")
    open(w("v6.reload"), "w").write("/etc/init.d/tsfake reload\n")
    BOOT = ("( cd /etc/uci-defaults && ( . ./99-apply-rollback ) && rm -f 99-apply-rollback ); "
            "echo st{n}=$(cat /tmp/apply-rollback/ts-dboot/state 2>/dev/null); ls /etc/uci-defaults/99-apply-rollback 2>&1; "
            "ls -d /etc/apply-rollback/ts-dboot 2>&1; echo tsv6{n}=$(uci -q get network.lan.tsv6); "
            "grep -c 'could not restore \\[network\\] for ts-dboot' /etc/apply-rollback/boot-guard.log; ")
    rc, o = sh("export AR_USB_GLOB=/nonexistent/*; " + REAL_AR + " start -i ts-dboot -p network -b /tmp/w/v6.batch "
               "-r /tmp/w/v6.reload -t 120 >/dev/null; n=0; while [ $n -lt 60 ]; do " + REAL_AR + " status ts-dboot | "
               "grep -q '^state=reloaded' && break; sleep 1; n=$((n+1)); done; echo tsv6=$(uci -q get network.lan.tsv6); "
               "for f in /tmp/apply-rollback/ts-dboot/timer.pid /tmp/apply-rollback/ts-dboot/worker.pid; do "
               "kill -9 $(cat $f) 2>/dev/null; done; sleep 1; rm -rf /tmp/apply-rollback; touch /tmp/w/mv-fail-boot; "
               + BOOT.format(n=1) + "/bin/rm -f /tmp/w/mv-fail-boot; d=/etc/apply-rollback/ts-dboot; "
               "[ -d $d ] && [ ! -e $d/pkgs ] && ! ls $d/*.raw >/dev/null 2>&1 && echo record=kept; rm -rf /tmp/apply-rollback; "
               "echo st2=$(" + REAL_AR + " status ts-dboot | sed -n 's/^state=//p'); " + REAL_AR + " forget ts-dboot >/dev/null; "
               "echo left=$(ls -d $d 2>/dev/null | wc -l)", timeout=200)
    os.remove(p.path("etc/init.d/tsfake"))
    rep.check("apply-rollback boot guard: a restore that fails at boot is rollback_failed (logged); neither its backups "
              "nor the hook stay for a later boot, its record does until 'forget'",
              "tsv6=1" in o and "st1=rollback_failed" in o and "tsv61=1" in o and "99-apply-rollback: No such file" in o
              and re.search(r"^1$", o, re.M) and "record=kept" in o and "st2=rollback_failed" in o and "left=0" in o, o)
    # --- review round 6 (each case reproduced on the code before the fix)
    RA = "export EASYMESH_TS_AR=" + REAL_AR + " AR_USB_GLOB=/nonexistent/*; "
    T60 = "uci set easymesh_agent.main.ts_timeout=60; uci commit easymesh_agent; "
    ARS = ("ars() { " + REAL_AR + " status $1 2>/dev/null | sed -n 's/^state=//p'; }; "
           "arw() { n=0; while [ $n -lt 120 ]; do s=$(ars $1); case \" $2 \" in *\" $s \"*) break ;; esac; sleep 1; "
           "n=$((n+1)); done; echo $1=$s; }; "
           # round 11: a rollback's end state is written before its lock goes: a command that needs the lock free (a
           # later start, retire) waits for it, bounded, and says so when it stays
           "arl() { n=0; while [ -d /tmp/apply-rollback/lock ] && [ $n -lt 15 ]; do sleep 1; n=$((n+1)); done; "
           "[ -d /tmp/apply-rollback/lock ] && echo lockstuck=$1; }; ")
    # the admission is 400 s old (the start gave up at 60 s; the cutoff is 300 s)
    OLD = "a=/etc/easymesh-agent/ts/armed.at; echo $(( $(cat $a) - 400 )) > $a; "
    # a power cut: tmpfs is gone, the stock S10boot sources the boot hook (if any), uptime starts again, and the bridge
    # filter table is the boot's (the stock FORWARD rule alone, no EM_TS), so a check after it sees only the rules a
    # TS command installed since
    CUT = ("rm -rf /tmp/apply-rollback /var/run/easymesh-agent; [ -f /etc/uci-defaults/99-apply-rollback ] && "
           "( cd /etc/uci-defaults && ( . ./99-apply-rollback ) && rm -f 99-apply-rollback ); "
           "a=/etc/easymesh-agent/ts/armed.at; [ -f $a ] && echo $(( $(cat $a) + 100000 )) > $a; "
           "rm -f /tmp/w/eb/EM_TS /tmp/w/eb/EM_TS.policy; echo '-p 0x888e -j DROP' > /tmp/w/eb/FORWARD; ")
    NET = "uci -q get wireless.wl0_1.network"
    net0 = sh(NET)[1].strip()
    # another process holds wireless's uci lock as the transaction is admitted (the stock uci waits for it: an
    # export and a 'changes' each waited the 6 s a held flock had left), so apply-rollback's worker stalls before it
    # has staged anything
    open(w("admit-hold.sh"), "w").write(
        "touch /tmp/w/uci-hold\n( exec 7>>/etc/config/wireless; flock -x 7; touch /tmp/w/uci-held; "
        "while [ -f /tmp/w/uci-hold ]; do sleep 1; done ) >/dev/null 2>&1 &\n"
        "n=0; while [ ! -f /tmp/w/uci-held ] && [ $n -lt 20 ]; do sleep 1; n=$((n+1)); done\n")
    # shims in the root itself for rounds 6 and 7 only (apply-rollback sets its own PATH): uci (a staging that stops at a
    # known point; a revert that fails), cut (the timer's first cut, its deadline: stalled there with its worker
    # killed, until /tmp/w/timer-go) and mv (apply-rollback can't write a transaction's state: /tmp/w/mv-fail-state)
    RSHIMS = {
        "sbin/uci": ("#!/bin/sh\nif [ \"$1\" = revert ] && [ -f /tmp/w/uci-revert-fail ]; then echo 'uci: I/O error' >&2; exit 1; fi\n"
                     "if [ \"$1\" = import ] && [ -f /tmp/w/uci-import-fail ]; then echo 'uci: I/O error' >&2; exit 1; fi\n"
                     "if [ \"$1\" = revert ] && [ -f /tmp/w/uci-revert-stall ]; then rm -f /tmp/w/uci-revert-stall; touch /tmp/w/revert-stalled; "
                     "n=0; while [ ! -f /tmp/w/revert-go ] && [ $n -lt 120 ]; do sleep 1; n=$((n+1)); done; fi\n"
                     "if [ \"$1\" = batch ] && [ -f /tmp/w/uci-batch-block ]; then rm -f /tmp/w/uci-batch-block; /sbin/uci.real \"$@\"; "
                     "touch /tmp/w/uci-batch-ready; while [ -f /tmp/w/uci-batch-ready ]; do sleep 1; done; exit 0; fi\n"
                     "exec /sbin/uci.real \"$@\"\n"),
        "usr/bin/cut": ("#!/bin/sh\nif [ -f /tmp/w/cut-timer-stall-keep ]; then case \"$(tr '\\0' ' ' </proc/$PPID/cmdline 2>/dev/null)\" in *' _timer '*)\n"
                        "rm -f /tmp/w/cut-timer-stall-keep; touch /tmp/w/timer-stalled; n=0; while [ ! -f /tmp/w/timer-go ] && [ $n -lt 400 ]; do "
                        "sleep 1; n=$((n+1)); done ;; esac; fi\n"
                        "if [ -f /tmp/w/cut-timer-stall ]; then case \"$(tr '\\0' ' ' </proc/$PPID/cmdline 2>/dev/null)\" in *' _timer '*)\n"
                        "rm -f /tmp/w/cut-timer-stall; d=$(tr '\\0' '\\n' </proc/$PPID/cmdline | tail -n 1); kill -9 $(cat $d/worker.pid) 2>/dev/null; "
                        "touch /tmp/w/timer-stalled; n=0; while [ ! -f /tmp/w/timer-go ] && [ $n -lt 400 ]; do sleep 1; n=$((n+1)); done ;; esac; fi\n"
                        "exec /bin/busybox cut \"$@\"\n"),
        # (round 12: mv-fail-guard-id / rm-busy-guard hold the one guard's id they act on)
        "bin/mv": ("#!/bin/sh\nif [ -f /tmp/w/mv-fail-guard-id ] && [ \"$1\" = \"/etc/apply-rollback/$(cat /tmp/w/mv-fail-guard-id)\" ]; then exit 1; fi\n"
                   "if [ -f /tmp/w/mv-fail-guard ]; then case \"$1\" in /etc/apply-rollback/ts-*) case \"${1#/etc/apply-rollback/}\" in */*) ;; *) exit 1 ;; esac ;; esac; fi\n"
                   "if [ -f /tmp/w/mv-fail-state ]; then case \"$1\" in /tmp/apply-rollback/*/state.tmp) exit 1 ;; esac; fi\n"
                   "if [ -f /tmp/w/mv-fail-restore ]; then case \"$1\" in /etc/config/.*.ar-restore) exit 1 ;; esac; fi\n"
                   "exec /bin/busybox mv \"$@\"\n"),
        # round 8: the timer stalls just before it takes its claim (its worker killed), until /tmp/w/claim-go
        "bin/mkdir": ("#!/bin/sh\n"
                      # round 28: the boot hook can't make a transaction's directory in tmpfs (mkdir-fail-boot)
                      "if [ -f /tmp/w/mkdir-fail-boot ] && [ \"$1\" = -p ]; then case \"$2\" in /tmp/apply-rollback/ts-*) exit 1 ;; esac; fi\n"
                      "if [ -f /tmp/w/lock-id-dir ] && [ \"$1\" = /tmp/apply-rollback/lock ]; then /bin/busybox mkdir \"$1\" || exit 1; "
                      "/bin/busybox mkdir \"$1/id\"; exit 0; fi\n"
                      "if [ -f /tmp/w/claim-stall ]; then case \"$1 $(tr '\\0' ' ' </proc/$PPID/cmdline 2>/dev/null)\" in */timer.claim*' _timer '*)\n"
                      "rm -f /tmp/w/claim-stall; d=${1%/timer.claim}; kill -9 $(cat $d/worker.pid) 2>/dev/null; touch /tmp/w/claim-stalled; "
                      "n=0; while [ ! -f /tmp/w/claim-go ] && [ $n -lt 400 ]; do sleep 1; n=$((n+1)); done ;; esac; fi\n"
                      "exec /bin/busybox mkdir \"$@\"\n"),
        # round 8: the boot guard's pkgs (rm-fail-pkgs) or a whole guard directory (rm-fail-forget) can't be removed
        "bin/rm": ("#!/bin/sh\nif [ -f /tmp/w/rm-fail-pkgs ]; then k=''; f=0; for a; do case \"$a\" in /etc/apply-rollback/*/pkgs) f=1 ;; *) k=\"$k $a\" ;; esac; done\n"
                   "  if [ $f = 1 ]; then /bin/busybox rm $k; echo 'rm: cannot remove pkgs: I/O error' >&2; exit 1; fi; fi\n"
                   "if [ -f /tmp/w/rm-fail-forget ] && [ \"$1\" = -rf ]; then case \"$2\" in /etc/apply-rollback/ts-*) case \"${2#/etc/apply-rollback/}\" in */*) ;; *)\n"
                   "  echo \"rm: cannot remove '$2': I/O error\" >&2; exit 1 ;; esac ;; esac; fi\n"
                   # round 10: start's removal of a stale lock (rm-stall-lock) and retire's of the hook (rm-stall-hook) stall
                   # until told to go; a boot guard's directory can't be removed (rm-fail-guard)
                   "if [ -f /tmp/w/rm-stall-lock ] && [ \"$1\" = -rf ] && [ \"$2\" = /tmp/apply-rollback/lock ]; then "
                   "case \"$(tr '\\0' ' ' </proc/$PPID/cmdline 2>/dev/null)\" in *' start '*)\n"
                   "  /bin/busybox rm -f /tmp/w/rm-stall-lock; touch /tmp/w/rm-lock-stalled; n=0; while [ ! -f /tmp/w/rm-lock-go ] && [ $n -lt 120 ]; do "
                   "sleep 1; n=$((n+1)); done ;; esac; fi\n"
                   "if [ -f /tmp/w/rm-stall-hook ] && [ \"$2\" = /etc/uci-defaults/99-apply-rollback ]; then "
                   "case \"$(tr '\\0' ' ' </proc/$PPID/cmdline 2>/dev/null)\" in *' retire '*)\n"
                   "  /bin/busybox rm -f /tmp/w/rm-stall-hook; touch /tmp/w/hook-stalled; n=0; while [ ! -f /tmp/w/hook-go ] && [ $n -lt 120 ]; do "
                   "sleep 1; n=$((n+1)); done ;; esac; fi\n"
                   "if [ -f /tmp/w/rm-fail-guard ]; then for a; do case \"$a\" in /etc/apply-rollback/ts-*|/etc/apply-rollback/.del-ts-*) "
                   "case \"${a#/etc/apply-rollback/}\" in */*) ;; *) echo \"rm: cannot remove '$a': I/O error\" >&2; exit 1 ;; esac ;; esac; done; fi\n"
                   # round 11: rm -rf of a guard directory removes its backups, then fails (rm-partial-guard)
                   "if [ -f /tmp/w/rm-partial-guard ] && [ \"$1\" = -rf ]; then case \"$2\" in /etc/apply-rollback/ts-*) "
                   "/bin/busybox rm -f \"$2\"/*.raw; echo \"rm: cannot remove '$2': I/O error\" >&2; exit 1 ;; esac; fi\n"
                   # round 12: as a guard directory that is a mount point on a DJA0231: rm -rf empties it, then fails
                   "if [ -f /tmp/w/rm-busy-guard ] && [ \"$1\" = -rf ] && [ \"$2\" = \"/etc/apply-rollback/$(cat /tmp/w/rm-busy-guard)\" ]; then "
                   "/bin/busybox rm -rf \"$2\"/*; echo \"rm: can't remove '$2': Device or resource busy\" >&2; exit 1; fi\n"
                   "exec /bin/busybox rm \"$@\"\n"),
        # round 11: apply-rollback resolves flock on its own PATH: with /tmp/w/flock-busybox it gets BusyBox's applet;
        # otherwise the rootfs's own (round 12: whatever it is, see below)
        "usr/bin/flock": ("#!/bin/sh\n[ -f /tmp/w/flock-busybox ] && exec /bin/busybox flock \"$@\"\n"
                          "exec @FLOCK@ \"$@\"\n"),
    }
    rsaved = {}
    for rel, text in RSHIMS.items():
        f = p.path(rel)
        if os.path.islink(f):
            rsaved[rel] = os.readlink(f)
            os.remove(f)
        else:
            os.rename(f, f + ".real")
        # the flock shim hands on to the rootfs's own: the link's target (the stock /usr/bin/util-linux-flock), or the
        # regular file kept as flock.real
        flock = rsaved.get(rel, "")
        if flock and not flock.startswith("/"):
            flock = os.path.join("/" + os.path.dirname(rel), flock)
        if os.path.basename(flock) == "busybox":
            flock += " flock"   # (an applet link: busybox runs the applet its first argument names)
        text = text.replace("@FLOCK@", flock or "/" + rel + ".real")
        open(f, "w").write(text)
        os.chmod(f, 0o755)
    # W1 (architecture, major): the worker stalls past the 300 s cutoff and then goes on: the layout it brings up has
    # its isolation rules
    fresh3()
    rc, o = sh(SETUP + T60 + RA + ARS + "cp /tmp/w/admit-hold.sh /tmp/w/cp-admit-hook; " + M + "isolate_ap add 1 20 2 wl0_1; "
               "i=$(cat /etc/easymesh-agent/ts/armed.id); echo st0=$(ars $i); " + OLD + TS + "status >/dev/null; "
               "echo st1=$(ars $i) armed=$(ls /etc/easymesh-agent/ts/armed.id 2>/dev/null | wc -l); rm -f /tmp/w/uci-hold; "
               "arw $i 'reloaded rolled_back rollback_failed refused_aborted'; echo net=$(" + NET + "); "
               "cp /tmp/w/eb/EM_TS /tmp/w/eb.w1; arw $i 'rolled_back rollback_failed refused_aborted'; " + TS + "status >/dev/null; "
               "echo net2=$(" + NET + "); cp /tmp/w/eb/EM_TS /tmp/w/eb.w1b; " + TS + "status | sed -n '/^--- last/,+1p'",
               timeout=500)
    live = re.search(r"^net=(\S+)$", o, re.M)
    rep.check("ts: an apply-rollback worker that stalls past the 300 s cutoff and then goes on: while its layout runs "
              "its isolation rules are in (the transaction stays pending until the worker is done)",
              "st0=created" in o and "armed=1" in o and live and live.group(1) != net0 and WL0("w1")
              and ("net2=%s\n" % net0) in o and not WL0("w1b"), o + "\nw1 %s\n" % eb("w1") + rd("log")[-2500:])
    # W1b: a worker that was never started (its launch failed) is fenced off at the cutoff: nothing applied, the
    # applied layout's rules alone
    fresh3()
    rc, o = sh(SETUP + T60 + RA + ARS + "export AR_DETACH=none; " + M + "isolate_ap add 1 20 2 wl0_1; "
               "i=$(cat /etc/easymesh-agent/ts/armed.id); echo st0=$(ars $i); " + OLD + TS + "status >/dev/null; "
               "echo st1=$(ars $i) armed=$(ls /etc/easymesh-agent/ts/armed.id 2>/dev/null | wc -l); echo net=$(" + NET + "); "
               "cp /tmp/w/eb/EM_TS /tmp/w/eb.w1c", timeout=300)
    rep.check("ts: a worker that never started is given up at the cutoff: the record goes, the applied layout's rules "
              "alone, nothing applied",
              "st0=created" in o and "armed=0" in o and ("net=%s\n" % net0) in o and not WL0("w1c")
              and eb("w1c") == eb("before") and eb("before"), o + rd("log")[-1500:])
    # W1c: the worker died after it had taken apply-rollback's lock, before it staged anything: given up at the
    # cutoff, its lock let go, so the next change can start
    fresh3()
    rc, o = sh(SETUP + T60 + RA + ARS + "cp /tmp/w/admit-hold.sh /tmp/w/cp-admit-hook; " + M + "isolate_ap add 1 20 2 wl0_1; "
               "i=$(cat /etc/easymesh-agent/ts/armed.id); kill -9 $(cat /tmp/apply-rollback/$i/worker.pid); sleep 1; "
               "rm -f /tmp/w/uci-hold; " + OLD + TS + "status >/dev/null; echo st1=$(ars $i) armed=$(ls /etc/easymesh-agent/ts/armed.id 2>/dev/null | wc -l); "
               "ls -d /tmp/apply-rollback/lock 2>&1; echo changes=$(uci changes | wc -l); " + M + "reload; "
               "j=$(cat /etc/easymesh-agent/ts/armed.id 2>/dev/null); echo net=$(" + NET + "); " + TS + "status | sed -n '/^--- last/,+1p'",
               timeout=400)
    rep.check("ts: a worker that died before staging is given up at the cutoff, apply-rollback's lock is let go and "
              "the next change goes through",
              "armed=0" in o and "lock: No such file" in o and "changes=0" in o and re.search(r"^confirmed ts-", o, re.M)
              and ("net=%s\n" % net0) not in o, o + rd("log")[-2500:])
    # W1d: as W1, with the worker of a helper from before the claim (it never claims; here its claim is taken away):
    # abort leaves the running worker alone, and the layout it brings up has its isolation rules
    fresh3()
    rc, o = sh(SETUP + T60 + RA + ARS + "cp /tmp/w/admit-hold.sh /tmp/w/cp-admit-hook; " + M + "isolate_ap add 1 20 2 wl0_1; "
               "i=$(cat /etc/easymesh-agent/ts/armed.id); rmdir /tmp/apply-rollback/$i/claim; echo st0=$(ars $i); "
               + OLD + TS + "status >/dev/null; echo st1=$(ars $i) armed=$(ls /etc/easymesh-agent/ts/armed.id 2>/dev/null | wc -l); "
               "rm -f /tmp/w/uci-hold; arw $i 'reloaded rolled_back rollback_failed refused_aborted'; echo net=$(" + NET + "); "
               "cp /tmp/w/eb/EM_TS /tmp/w/eb.w1d; " + REAL_AR + " rollback-now $i >/dev/null; arw $i 'rolled_back rollback_failed'; "
               + TS + "status >/dev/null", timeout=400)
    live = re.search(r"^net=(\S+)$", o, re.M)
    rep.check("ts: a running worker of a helper from before the claim isn't given up at the cutoff: the layout it "
              "brings up has its isolation rules",
              "st0=created" in o and "st1=created armed=1" in o and "=reloaded\n" in o and live and live.group(1) != net0
              and WL0("w1d"), o + "\nw1d %s\n" % eb("w1d") + rd("log")[-2500:])
    # W1e: as W1c, the dead worker being one of a helper from before the claim: its apply-rollback lock is let go too
    fresh3()
    rc, o = sh(SETUP + T60 + RA + ARS + "cp /tmp/w/admit-hold.sh /tmp/w/cp-admit-hook; " + M + "isolate_ap add 1 20 2 wl0_1; "
               "i=$(cat /etc/easymesh-agent/ts/armed.id); kill -9 $(cat /tmp/apply-rollback/$i/worker.pid); sleep 1; "
               "rmdir /tmp/apply-rollback/$i/claim; rm -f /tmp/w/uci-hold; " + OLD + TS + "status >/dev/null; "
               "echo st1=$(ars $i) armed=$(ls /etc/easymesh-agent/ts/armed.id 2>/dev/null | wc -l); ls -d /tmp/apply-rollback/lock 2>&1; "
               + M + "reload; echo net=$(" + NET + "); " + TS + "status | sed -n '/^--- last/,+1p'", timeout=400)
    rep.check("ts: a dead worker of a helper from before the claim is given up at the cutoff with its lock let go, and "
              "the next change goes through",
              "st1=refused_aborted armed=0" in o and "lock: No such file" in o and re.search(r"^confirmed ts-", o, re.M)
              and ("net=%s\n" % net0) not in o, o + rd("log")[-2500:])
    # W1g: the dead worker's PID now belongs to another process: it doesn't count as the worker
    fresh3()
    rc, o = sh(SETUP + T60 + RA + ARS + "cp /tmp/w/admit-hold.sh /tmp/w/cp-admit-hook; " + M + "isolate_ap add 1 20 2 wl0_1; "
               "i=$(cat /etc/easymesh-agent/ts/armed.id); kill -9 $(cat /tmp/apply-rollback/$i/worker.pid); sleep 1; "
               "rm -f /tmp/w/uci-hold; sleep 300 & sp=$!; echo $sp > /tmp/apply-rollback/$i/worker.pid; " + OLD + TS + "status >/dev/null; "
               "echo st1=$(ars $i) armed=$(ls /etc/easymesh-agent/ts/armed.id 2>/dev/null | wc -l); kill $sp; "
               + M + "reload; echo net=$(" + NET + "); " + TS + "status | sed -n '/^--- last/,+1p'", timeout=400)
    rep.check("ts: a dead worker whose PID was reused is given up at the cutoff, and the next change goes through",
              "st1=refused_aborted armed=0" in o and re.search(r"^confirmed ts-", o, re.M) and ("net=%s\n" % net0) not in o,
              o + rd("log")[-2500:])
    # W2 (architecture, major): apply-rollback's timer confirmed (its boot guard gone), and the power goes before ts.sh
    # has saved the layout: after the boot the change runs, and so do its isolation rules
    fresh3()
    rc, o = sh(SETUP + T60 + RA + ARS + "touch /tmp/w/cp-cut; " + TS + "isolate_ap add 1 20 2 wl0_1; "
               "i=$(cat /etc/easymesh-agent/ts/armed.id); echo st0=$(ars $i) guards=$(ls /etc/apply-rollback 2>/dev/null | grep -c ts-); "
               + CUT + "echo net=$(" + NET + "); " + TS + "status; cp /tmp/w/eb/EM_TS /tmp/w/eb.w2; " + TS + "status >/dev/null; "
               "cp /tmp/w/eb/EM_TS /tmp/w/eb.w2b", timeout=300)
    live = re.search(r"^net=(\S+)$", o, re.M)
    rep.check("ts: power lost after apply-rollback confirmed and before the layout was saved: after the boot the "
              "files are its layout, so it is confirmed and runs with its isolation rules (nothing for the operator)",
              "st0=confirmed" in o and "guards=0" in o and live and live.group(1) != net0 and WL0("w2") and WL0("w2b")
              and re.search(r"^confirmed ts-\S+ \(apply-rollback's record of it is gone", o, re.M)
              and "rollback_failed=" not in o and "pending=" not in o, o + "\nw2 %s\n" % eb("w2") + rd("log")[-2500:])
    # W2a: the same, then the files are changed before ts.sh looks (here the Wi-Fi option put back by hand): they are
    # neither the admission's nor its layout, so both layouts' rules stay; the 'reload' and 'recovered' the record
    # advises then leave the wanted layout running with its rules alone
    fresh3()
    rc, o = sh(SETUP + T60 + RA + ARS + "touch /tmp/w/cp-cut; " + TS + "isolate_ap add 1 20 2 wl0_1; "
               "i=$(cat /etc/easymesh-agent/ts/armed.id); echo st0=$(ars $i); " + CUT
               + "uci set wireless.wl0_1.network='" + net0 + "'; uci commit wireless; " + TS + "status; "
               "cp /tmp/w/eb/EM_TS /tmp/w/eb.w2a; " + TS + "reload; " + TS + "recovered; echo rrc=$?; echo net=$(" + NET + "); "
               + TS + "status | sed -n '/^--- last/,+1p;/^rollback_failed=/p;/^pending=/p'; cp /tmp/w/eb/EM_TS /tmp/w/eb.w2e",
               timeout=400)
    live = re.search(r"^net=(\S+)$", o, re.M)
    rep.check("ts: power lost after a confirm, then the files changed by hand: both layouts' rules stay, and the "
              "advised 'reload' and 'recovered' leave the wanted layout with its rules alone",
              "st0=confirmed" in o and "are neither the files it was admitted on nor its layout" in o and WL0("w2a")
              and all(l in eb("w2a") for l in eb("before")) and eb("before") and "rrc=0" in o and live and live.group(1) != net0
              and WL0("w2e") and "rollback_failed=" not in o.split("rrc=0")[1] and "pending=" not in o.split("rrc=0")[1],
              o + "\nw2a %s\nw2e %s\n" % (eb("w2a"), eb("w2e")) + rd("log")[-2500:])
    # W2d: the power goes after the confirm saved the layout and before it dropped the record: confirmed, nothing for
    # the operator
    fresh3()
    rc, o = sh(SETUP + T60 + RA + ARS + "touch /tmp/w/mv-cut; " + TS + "isolate_ap add 1 20 2 wl0_1; "
               "i=$(cat /etc/easymesh-agent/ts/armed.id); echo st0=$(ars $i); cmp -s /etc/easymesh-agent/ts/armed.want "
               "/etc/easymesh-agent/ts/applied && echo SAVED; " + CUT + TS + "status; cp /tmp/w/eb/EM_TS /tmp/w/eb.w2f",
               timeout=300)
    rep.check("ts: power lost after a confirm saved the layout, before the record went: confirmed, its rules, nothing "
              "for the operator",
              "st0=confirmed" in o and "SAVED" in o and re.search(r"^confirmed ts-", o, re.M) and "rollback_failed=" not in o
              and "pending=" not in o and WL0("w2f"), o + rd("log")[-2500:])
    # W2b: power lost while a change was pending: the boot guard restores it, and the applied layout's rules alone
    # follow (no operator step)
    fresh3()
    rc, o = sh(SETUP + MAN + T60 + RA + ARS + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "echo st0=$(ars $i); for f in /tmp/apply-rollback/$i/timer.pid /tmp/apply-rollback/$i/worker.pid; do "
               "kill -9 $(cat $f) 2>/dev/null; done; sleep 1; " + CUT + "echo net=$(" + NET + "); " + TS + "status; "
               "cp /tmp/w/eb/EM_TS /tmp/w/eb.w2c", timeout=300)
    rep.check("ts: power lost while a change was pending: the boot guard restored it, the applied layout's rules alone, "
              "nothing for the operator",
              "st0=reloaded" in o and ("net=%s\n" % net0) in o and "rolled_back_at_boot" in o and "rollback_failed=" not in o
              and "pending=" not in o and eb("w2c") == eb("before") and eb("before"), o + rd("log")[-2500:])
    # W2c: apply-rollback's timer rolled the change back (its guard gone), and the power went before ts.sh had
    # reconciled: the files are the admission's, so the applied layout's rules alone (no operator step)
    fresh3()
    rc, o = sh(SETUP + MAN + T60 + RA + ARS + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               + REAL_AR + " rollback-now $i >/dev/null; arw $i 'rolled_back rollback_failed'; "
               "echo guards=$(ls /etc/apply-rollback 2>/dev/null | grep -c ts-); " + CUT + "echo net=$(" + NET + "); "
               + TS + "status; cp /tmp/w/eb/EM_TS /tmp/w/eb.w2d", timeout=300)
    rep.check("ts: power lost after the timer's rollback and before ts.sh reconciled it: the files are the admission's, "
              "so the applied layout's rules alone, nothing for the operator",
              "=rolled_back\n" in o and "guards=0" in o and ("net=%s\n" % net0) in o and "rollback_failed=" not in o
              and "pending=" not in o and eb("w2d") == eb("before") and eb("before"), o + rd("log")[-2500:])
    # W3 (postrm:8): the package is removed while a confirm by hand holds the apply lock and a writer holds the wanted
    # layout's lock; after a reinstall no other process gets either lock
    wl = re.search(r'^WLK=\$\{EASYMESH_TS_WANT_LOCK:-([^}]*)\}', open(os.path.join(pkg, "root/usr/lib/easymesh-agent/ts.sh")).read(), re.M)
    wl = wl.group(1) if wl else "/etc/easymesh-agent/ts.want.flock"
    shutil.copy(os.path.join(pkg, "postrm"), w("postrm"))
    fresh3()
    rc, o = sh("mkdir -p /var/lock /etc/easymesh-agent; ( exec 8>>/var/lock/easymesh-agent-ts.lock; flock -x 8; touch /tmp/w/h1; sleep 15 ) & "
               "( exec 9>>" + wl + "; flock -x 9; touch /tmp/w/h2; sleep 15 ) & n=0; "
               "while { [ ! -f /tmp/w/h1 ] || [ ! -f /tmp/w/h2 ]; } && [ $n -lt 20 ]; do sleep 1; n=$((n+1)); done; "
               "sh /tmp/w/postrm remove; echo postrm=$?; mkdir -p /etc/easymesh-agent; "
               "flock -n /var/lock/easymesh-agent-ts.lock true && echo APPLY-LOCK-TWICE; mkdir -p " + os.path.dirname(wl) + "; "
               "flock -n " + wl + " true && echo WANT-LOCK-TWICE; wait; rm -f /tmp/w/h1 /tmp/w/h2", timeout=120)
    rep.check("easymesh-agent postrm: removing the package while a lock is held leaves no second holder after a "
              "reinstall (the lock files stay)",
              "postrm=0" in o and "APPLY-LOCK-TWICE" not in o and "WANT-LOCK-TWICE" not in o, o)
    # W4 (ts.sh:1166): 'recovered' runs after 'links' has collected the rules to sync and before it installs them:
    # once 'recovered' reported success, no rule of
    # the dropped rollback_failed layout comes back
    fresh3()
    open(w("eb-hook.sh"), "w").write(TS + "recovered; echo $? > /tmp/w/hrc\n")
    rc, o = sh(RBF + M + "isolate_ap add 1 1 2 wl0_1; cmp -s /etc/easymesh-agent/ts/want /etc/easymesh-agent/ts/applied && echo SAME; "
               "ls -d /etc/easymesh-agent/ts/rbfail; cp /tmp/w/eb-hook.sh /tmp/w/awk-hook; " + TS + "links >/dev/null; echo lrc=$?; "
               "echo hrc=$(cat /tmp/w/hrc); ls /tmp/w/awk-hook.run; cp /tmp/w/eb/EM_TS /tmp/w/eb.w4; " + TS + "recovered; echo rrc=$?; "
               "cp /tmp/w/eb/EM_TS /tmp/w/eb.w4b", timeout=200)
    rep.check("ts: 'links' during 'recovered': no rule of the dropped layout comes back after 'recovered' reports "
              "success; a 'recovered' after both leaves none",
              "SAME" in o and "/etc/easymesh-agent/ts/rbfail\n" in o and "awk-hook.run" in o
              and not ("hrc=0" in o and WL0("w4")) and "rrc=0" in o and not WL0("w4b"),
              o + "\nw4 %s\n" % eb("w4") + rd("log")[-2000:])
    # W5: 'links' while an apply holds the apply lock with a change on its way (want isn't applied): nothing to
    # re-sync, so no wait and no failure
    fresh3()
    rc, o = sh(SETUP + "mkdir -p /var/lock; ( exec 8>>/var/lock/easymesh-agent-ts.lock; flock -x 8; touch /tmp/w/h1; exec sleep 60 ) & hp=$!; "
               "n=0; while [ ! -f /tmp/w/h1 ] && [ $n -lt 20 ]; do sleep 1; n=$((n+1)); done; " + M + "isolate_ap add 1 20 2 wl0_1; "
               "cmp -s /etc/easymesh-agent/ts/want /etc/easymesh-agent/ts/applied || echo WANT-DIFFERS; s=$(cut -d. -f1 /proc/uptime); "
               + TS + "links >/dev/null; echo lrc=$? took=$(( $(cut -d. -f1 /proc/uptime) - s )); kill $hp; "
               "n=0; while ! cmp -s /etc/easymesh-agent/ts/want /etc/easymesh-agent/ts/applied && [ $n -lt 120 ]; do sleep 1; "
               "n=$((n+1)); done; " + TS + "status | sed -n '/^--- last/,+1p'", timeout=300)
    took = re.search(r"took=(\d+)", o)
    rep.check("ts: 'links' during an apply with a change on its way doesn't wait for the apply lock and succeeds",
              "WANT-DIFFERS" in o and "lrc=0" in o and took and int(took.group(1)) <= 10, o)
    # --- review round 7 (each case reproduced on the code before the fix)
    BOOT = CUT
    LASTL = TS + "status | sed -n '/^--- last/,+1p;/^rollback_failed=/p;/^pending=/p'"
    # X1 (architecture, major): a manual change pending, the boot guard's restore fails at the boot (the change's
    # files stay), and the power goes again before ts.sh has looked: not taken as confirmed; both layouts' rules
    fresh3()
    rc, o = sh(SETUP + MAN + T60 + RA + ARS + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "echo st0=$(ars $i); for f in /tmp/apply-rollback/$i/timer.pid /tmp/apply-rollback/$i/worker.pid; do "
               "kill -9 $(cat $f) 2>/dev/null; done; sleep 1; touch /tmp/w/mv-fail-boot-all; " + BOOT + "echo st1=$(ars $i); "
               "rm -f /tmp/w/mv-fail-boot-all; " + BOOT + "echo net=$(" + NET + "); "
               # the boot guard's record (its directory, left without pkgs or backups), then dropped by ts.sh (forget)
               "[ -d /etc/apply-rollback/$i ] && [ ! -e /etc/apply-rollback/$i/pkgs ] && ! ls /etc/apply-rollback/$i/*.raw "
               ">/dev/null 2>&1 && echo rec=kept; " + LASTL + "; echo rec2=$(ls -d /etc/apply-rollback/$i 2>/dev/null | wc -l); "
               "cp /tmp/w/eb/EM_TS /tmp/w/eb.x1", timeout=300)
    live = re.search(r"^net=(\S+)$", o, re.M)
    rep.check("ts: the boot guard's restore failed, then a second power cut before ts.sh looked: the change is not "
              "taken as confirmed; both layouts' rules; the boot guard's record is dropped once ts.sh has read it",
              "st0=reloaded" in o and "st1=rollback_failed" in o and live and live.group(1) != net0
              and "rec=kept" in o and "rec2=0" in o and not re.search(r"^confirmed ", o, re.M) and "rollback_failed=" in o and WL0("x1")
              and all(l in eb("x1") for l in eb("before")) and eb("before"), o + "\nx1 %s\n" % eb("x1") + rd("log")[-2500:])
    # X1b: the same with a single boot (apply-rollback's record says rollback_failed): both layouts' rules are in at
    # once, not only at the next sync
    fresh3()
    rc, o = sh(SETUP + MAN + T60 + RA + ARS + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "for f in /tmp/apply-rollback/$i/timer.pid /tmp/apply-rollback/$i/worker.pid; do kill -9 $(cat $f) 2>/dev/null; "
               "done; sleep 1; touch /tmp/w/mv-fail-boot-all; " + BOOT + "rm -f /tmp/w/mv-fail-boot-all; echo st1=$(ars $i); "
               + LASTL + "; cp /tmp/w/eb/EM_TS /tmp/w/eb.x1b", timeout=300)
    rep.check("ts: the boot guard's restore failed: after the boot the first status puts both layouts' rules in",
              "st1=rollback_failed" in o and "rollback_failed=" in o and WL0("x1b")
              and all(l in eb("x1b") for l in eb("before")), o + "\nx1b %s\n" % eb("x1b") + rd("log")[-2000:])
    # X2 (apply-rollback.sh:1015): the worker dies after it launched the timer and before the timer wrote its PID;
    # abort (at the cutoff) must not report success while that timer can still restore the files: a change made
    # after the abort stays
    fresh3()
    rc, o = sh(SETUP + T60 + RA + ARS + "touch /tmp/w/cut-timer-stall; " + M + "isolate_ap add 1 20 2 wl0_1; "
               "i=$(cat /etc/easymesh-agent/ts/armed.id); ls /tmp/w/timer-stalled; echo st0=$(ars $i) tpid=$(ls /tmp/apply-rollback/$i/timer.pid 2>/dev/null | wc -l); "
               + OLD + TS + "status >/dev/null; echo st1=$(ars $i) armed=$(ls /etc/easymesh-agent/ts/armed.id 2>/dev/null | wc -l); "
               "uci set wireless.wl0_1.ssid=after-abort; uci commit wireless; touch /tmp/w/timer-go; sleep 5; "
               "arw $i 'rolled_back rollback_failed confirmed'; echo ssid=$(uci -q get wireless.wl0_1.ssid)", timeout=500)
    rep.check("apply-rollback abort: a timer that hadn't written its PID yet restores nothing after abort succeeded",
              "timer-stalled" in o and "st0=staged tpid=0" in o
              and ("armed=1" in o or "ssid=after-abort\n" in o), o + rd("log")[-2500:])
    # X3 (apply-rollback.sh:1026; it replaces W1f, whose watcher of /tmp/.uci raced the worker, ts_wired.py:1469):
    # the worker dies with its staging done (the uci shim stops it right after its 'uci batch', the state still
    # created), and abort's revert fails: abort fails and keeps the transaction; once the revert works, it is given up
    # with nothing staged and apply-rollback's lock let go, and the next change goes through
    fresh3()
    rc, o = sh(SETUP + T60 + RA + ARS + "touch /tmp/w/uci-batch-block; ( " + M + "isolate_ap add 1 20 2 wl0_1 ) & ap=$!; "
               "n=0; while [ ! -f /tmp/w/uci-batch-ready ] && [ $n -lt 60 ]; do sleep 1; n=$((n+1)); done; "
               "i=$(cat /etc/easymesh-agent/ts/armed.id); kill -9 $(cat /tmp/apply-rollback/$i/worker.pid); rm -f /tmp/w/uci-batch-ready; "
               "wait $ap; echo st0=$(ars $i) changes0=$(uci changes | wc -l); touch /tmp/w/uci-revert-fail; " + OLD + TS + "status >/dev/null; "
               "echo st1=$(ars $i) armed=$(ls /etc/easymesh-agent/ts/armed.id 2>/dev/null | wc -l) changes1=$(uci changes | wc -l); "
               "rm -f /tmp/w/uci-revert-fail; " + TS + "status >/dev/null; "
               "echo st2=$(ars $i) armed=$(ls /etc/easymesh-agent/ts/armed.id 2>/dev/null | wc -l) changes2=$(uci changes | wc -l); "
               "ls -d /tmp/apply-rollback/lock 2>&1; " + M + "reload; echo net=$(" + NET + "); " + LASTL, timeout=400)
    rep.check("apply-rollback abort: a revert that fails keeps the transaction (abort fails); once it works, nothing is "
              "left staged and the next change goes through",
              re.search(r"^st0=created changes0=[1-9]", o, re.M) and re.search(r"^st1=created armed=1 changes1=[1-9]", o, re.M)
              and "st2=refused_aborted armed=0 changes2=0" in o and "lock: No such file" in o and re.search(r"^confirmed ts-", o, re.M)
              and ("net=%s\n" % net0) not in o, o + rd("log")[-2500:])
    # X4 (apply-rollback.sh:1029): abort can't write refused_aborted: it fails and keeps its lock; the next try works
    fresh3()
    rc, o = sh(SETUP + T60 + RA + ARS + "cp /tmp/w/admit-hold.sh /tmp/w/cp-admit-hook; " + M + "isolate_ap add 1 20 2 wl0_1; "
               "i=$(cat /etc/easymesh-agent/ts/armed.id); kill -9 $(cat /tmp/apply-rollback/$i/worker.pid); sleep 1; "
               "rm -f /tmp/w/uci-hold; touch /tmp/w/mv-fail-state; " + OLD + TS + "status >/dev/null; rm -f /tmp/w/mv-fail-state; "
               "echo st1=$(ars $i) armed=$(ls /etc/easymesh-agent/ts/armed.id 2>/dev/null | wc -l); "
               "[ \"$(cat /tmp/apply-rollback/lock/id 2>/dev/null)\" = \"$i\" ] && echo lock1=held; " + TS + "status >/dev/null; "
               "echo st2=$(ars $i) armed=$(ls /etc/easymesh-agent/ts/armed.id 2>/dev/null | wc -l); ls -d /tmp/apply-rollback/lock 2>&1",
               timeout=400)
    rep.check("apply-rollback abort: when refused_aborted can't be written, abort fails (ts.sh keeps its record) and keeps "
              "apply-rollback's lock; the next abort gives it up",
              "st1=created armed=1" in o and "lock1=held" in o and "st2=refused_aborted armed=0" in o and "lock: No such file" in o,
              o + rd("log")[-2000:])
    # X5 (ts.sh:393): a BSS moves from VID 20 to 30, the power goes after the confirm and before ts.sh saved the
    # layout and its held options: after the boot the move is confirmed (the plan checks the admitted held options)
    fresh3()
    rc, o = sh(SETUP + M + "create 30; " + M + "keep 1 20 30; " + M + "reload; echo net1=$(uci -q get wireless.wl1_1.network); "
               + T60 + RA + ARS + "touch /tmp/w/cp-cut; " + TS + "isolate_ap add 1 30 5 wl1_1; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "echo st0=$(ars $i); " + BOOT + "echo net=$(uci -q get wireless.wl1_1.network); " + LASTL + "; "
               "cp /tmp/w/eb/EM_TS /tmp/w/eb.x5; " + TS + "reload; " + LASTL, timeout=400)
    rep.check("ts: a confirmed move of a BSS between VIDs, power lost before the layout was saved: confirmed after the "
              "boot, and a reload refuses nothing",
              "net1=ts_20" in o and "st0=confirmed" in o and "net=ts_30" in o and re.search(r"^confirmed ts-", o, re.M)
              and "rollback_failed=" not in o and "changed outside TS" not in o, o + rd("log")[-2500:])
    # --- review round 8 (each case reproduced on the code before the fix)
    STATE = "ars $i"
    # Y1 (apply-rollback.sh:1055, major): X2 without start-stop-daemon (setsid or nohup detach: no timer.ssd.pid): the
    # timer claimed, stalls before its PID; abort must not give the transaction up while it runs
    fresh3()
    rc, o = sh(SETUP + T60 + RA + ARS + "export AR_DETACH=nohup; touch /tmp/w/cut-timer-stall; " + M + "isolate_ap add 1 20 2 wl0_1; "
               "i=$(cat /etc/easymesh-agent/ts/armed.id); ls /tmp/w/timer-stalled; echo st0=$(ars $i) tpid=$(ls /tmp/apply-rollback/$i/timer.pid 2>/dev/null | wc -l); "
               + OLD + TS + "status >/dev/null; echo st1=$(ars $i) armed=$(ls /etc/easymesh-agent/ts/armed.id 2>/dev/null | wc -l); "
               "grep -o 'detach mode=nohup: [^ ]* _timer' /tmp/apply-rollback/$i/log; "
               "uci set wireless.wl0_1.ssid=after-abort; uci commit wireless; touch /tmp/w/timer-go; sleep 5; "
               # past the timer's deadline (60 s from when it got going)
               "arw $i 'rolled_back rollback_failed confirmed'; echo ssid=$(uci -q get wireless.wl0_1.ssid)", timeout=500)
    rep.check("apply-rollback abort (no start-stop-daemon): a timer that claimed and hasn't written its PID keeps the "
              "transaction (abort refuses), or restores nothing after abort",
              "timer-stalled" in o and "st0=staged tpid=0" in o and "detach mode=nohup:" in o
              and ("armed=1" in o or "ssid=after-abort\n" in o) and not ("st1=refused_aborted" in o and "ssid=after-abort\n" not in o),
              o + rd("log")[-2500:])
    # Y2 (apply-rollback.sh:941, minor): a TERM reaches the timer before it has taken its claim, after abort took it:
    # the timer must not restore over the given-up transaction
    fresh3()
    rc, o = sh(SETUP + T60 + RA + ARS + "touch /tmp/w/claim-stall; " + M + "isolate_ap add 1 20 2 wl0_1; "
               "i=$(cat /etc/easymesh-agent/ts/armed.id); n=0; while [ ! -f /tmp/w/claim-stalled ] && [ $n -lt 30 ]; do sleep 1; n=$((n+1)); done; "
               "ls /tmp/w/claim-stalled; echo st0=$(ars $i); " + OLD + TS + "status >/dev/null; echo st1=$(ars $i); "
               "uci set wireless.wl0_1.ssid=after-abort; uci commit wireless; tp=$(cat /tmp/apply-rollback/$i/timer.ssd.pid 2>/dev/null); "
               # (round 9) the PID is the stalled timer's, and the signal is delivered: else the timer, released, loses the claim to
               # abort and ends by itself, and the checks below would pass without a signal
               "tr '\\0' ' ' </proc/$tp/cmdline 2>/dev/null | grep -q \" _timer /tmp/apply-rollback/$i \\?$\" && echo tpid=timer; "
               "kill -TERM $tp && echo krc=0; touch /tmp/w/claim-go; sleep 6; echo st2=$(ars $i) ssid=$(uci -q get wireless.wl0_1.ssid); "
               "echo tlog=$(grep -c 'given up before this timer started' /tmp/apply-rollback/$i/log)", timeout=400)
    rep.check("apply-rollback timer: a TERM before its claim, the transaction given up by abort: the stalled timer got "
              "the signal and ended on it",
              "claim-stalled" in o and "tpid=timer" in o and "krc=0" in o and "tlog=0" in o, o + rd("log")[-2500:])
    rep.check("apply-rollback timer: a TERM before its claim, the transaction given up by abort: nothing restored",
              "claim-stalled" in o and "st1=refused_aborted" in o and "st2=refused_aborted ssid=after-abort" in o,
              o + rd("log")[-2500:])
    # Y3 (apply-rollback.sh:112, minor): abort can't write refused_aborted locally: the USB copy of the state doesn't
    # say refused_aborted either
    fresh3()
    rc, o = sh(SETUP + T60 + RA + ARS + "mkdir -p /tmp/w/usb/stick; export AR_USB_GLOB='/tmp/w/usb/*'; "
               "cp /tmp/w/admit-hold.sh /tmp/w/cp-admit-hook; " + M + "isolate_ap add 1 20 2 wl0_1; "
               "i=$(cat /etc/easymesh-agent/ts/armed.id); kill -9 $(cat /tmp/apply-rollback/$i/worker.pid); sleep 1; "
               "rm -f /tmp/w/uci-hold; touch /tmp/w/mv-fail-state; " + OLD + TS + "status >/dev/null; rm -f /tmp/w/mv-fail-state; "
               "echo st1=$(ars $i) usb1=$(cat /tmp/w/usb/stick/apply-rollback/$i/state); " + TS + "status >/dev/null; "
               "echo st2=$(ars $i) usb2=$(cat /tmp/w/usb/stick/apply-rollback/$i/state); rm -rf /tmp/w/usb", timeout=400)
    rep.check("apply-rollback: a state that can't be written locally isn't published on the USB copy",
              "st1=created usb1=created" in o and "st2=refused_aborted usb2=refused_aborted" in o, o + rd("log")[-2000:])
    # Y4 (apply-rollback.sh:1084, minor): two aborts of one transaction: the second reads 'created' with the staging
    # marker and stalls before its revert; the first gives it up and lets the lock go; the next transaction stages
    # wireless: the second abort's revert must not undo that transaction's staging
    fresh3()
    open(w("b.batch"), "w").write("set wireless.wl0_1.ssid=B8\n")
    open(w("b.reload"), "w").write("sleep 1\n")
    rc, o = sh(SETUP + T60 + RA + ARS + "touch /tmp/w/uci-batch-block; ( " + M + "isolate_ap add 1 20 2 wl0_1 ) & ap=$!; "
               "n=0; while [ ! -f /tmp/w/uci-batch-ready ] && [ $n -lt 60 ]; do sleep 1; n=$((n+1)); done; "
               "i=$(cat /etc/easymesh-agent/ts/armed.id); kill -9 $(cat /tmp/apply-rollback/$i/worker.pid); rm -f /tmp/w/uci-batch-ready; "
               "wait $ap; echo st0=$(ars $i); touch /tmp/w/uci-revert-stall; "
               "( " + REAL_AR + " abort $i >/tmp/w/a2.out 2>&1; echo a2rc=$? >>/tmp/w/a2.out ) & "
               "n=0; while [ ! -f /tmp/w/revert-stalled ] && [ $n -lt 30 ]; do sleep 1; n=$((n+1)); done; ls /tmp/w/revert-stalled; "
               "( t0=$(cut -d. -f1 /proc/uptime); " + REAL_AR + " abort $i >/tmp/w/a1.out 2>&1; echo a1rc=$? >>/tmp/w/a1.out; "
               "echo a1t=$(( $(cut -d. -f1 /proc/uptime) - t0 )) >>/tmp/w/a1.out ) & "
               "n=0; while ! grep -q a1rc /tmp/w/a1.out 2>/dev/null && [ $n -lt 12 ]; do sleep 1; n=$((n+1)); done; "
               "touch /tmp/w/uci-batch-block; ( AR_USB_GLOB=/nonexistent/* " + REAL_AR + " start -i ts-b8 -p wireless -b /tmp/w/b.batch "
               "-r /tmp/w/b.reload -t 60 -u none -g 0 >/tmp/w/b.out 2>&1 ) & "
               "n=0; while [ ! -f /tmp/w/uci-batch-ready ] && ! grep -q state= /tmp/w/b.out 2>/dev/null && [ $n -lt 40 ]; do sleep 1; n=$((n+1)); done; "
               "touch /tmp/w/revert-go; n=0; while ! { grep -q a2rc /tmp/w/a2.out && grep -q a1rc /tmp/w/a1.out; } 2>/dev/null && [ $n -lt 40 ]; do "
               "sleep 1; n=$((n+1)); done; rm -f /tmp/w/uci-batch-ready /tmp/w/uci-batch-block; "
               "arw ts-b8 'reloaded confirmed failed_batch rolled_back rollback_failed refused_busy'; "
               "echo a=$(ars $i); cat /tmp/w/a1.out /tmp/w/a2.out /tmp/w/b.out; " + REAL_AR + " rollback-now ts-b8 >/dev/null 2>&1; "
               "arw ts-b8 'rolled_back rollback_failed refused_busy failed_batch'", timeout=500)
    rep.check("apply-rollback abort: a second abort of a given-up transaction doesn't revert the next transaction's staging",
              "revert-stalled" in o and "a=refused_aborted" in o and "ts-b8=failed_batch" not in o
              # (round 9) the first abort waits for the second (stalled in its revert, holding the transaction's abort
              # lock): it succeeds once that is done, or is refused only when its 30 s wait has run out; it doesn't fail
              # at once (a lock that doesn't wait). The second succeeds
              and "a2rc=0" in o and int((re.search(r"^a1t=(\d+)$", o, re.M) or [0, "0"])[1]) >= 5
              and ("a1rc=0" in o or (re.search(r"^a1rc=3$", o, re.M) and "another abort of" in o
                                     and int((re.search(r"^a1t=(\d+)$", o, re.M) or [0, "0"])[1]) >= 25))
              and re.search(r"^ts-b8=(reloaded|refused_busy)$", o, re.M), o + rd("log")[-2500:])
    # Y5 (apply-rollback.sh:492, minor): the boot guard's restore fails and its pkgs can't be removed (the record isn't
    # made); at the next boot the change must not read as confirmed (the guard restores it then)
    fresh3()
    n5 = sh(NET)[1].strip()
    rc, o = sh(SETUP + MAN + T60 + RA + ARS + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "echo st0=$(ars $i); for f in /tmp/apply-rollback/$i/timer.pid /tmp/apply-rollback/$i/worker.pid; do "
               "kill -9 $(cat $f) 2>/dev/null; done; sleep 1; touch /tmp/w/mv-fail-boot-all /tmp/w/rm-fail-pkgs; " + BOOT + "echo st1=$(ars $i); "
               "rm -f /tmp/w/mv-fail-boot-all /tmp/w/rm-fail-pkgs; " + BOOT + "echo st2=$(ars $i) net=$(" + NET + "); " + LASTL + "; "
               # no guard of it left for a later check's boot
               "rm -rf /etc/apply-rollback/$i /etc/uci-defaults/99-apply-rollback", timeout=300)
    rep.check("apply-rollback boot guard: a failed restore whose record can't be made isn't read as confirmed after the "
              "next boot (the guard and its hook stay; that boot restores the files)",
              # (round 9: a guard that stays is rollback_retrying, not settled, until a boot restores it)
              "st0=reloaded" in o and "st1=rollback_retrying" in o and not re.search(r"^confirmed ", o, re.M)
              and n5 and ("net=%s\n" % n5) in o and "st2=rolled_back_at_boot" in o, o + rd("log")[-2500:])
    # Y6 (ts.sh:418, minor): the boot guard's record can't be removed when ts.sh first reads rollback_failed: a later
    # status removes it
    fresh3()
    rc, o = sh(SETUP + MAN + T60 + RA + ARS + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "for f in /tmp/apply-rollback/$i/timer.pid /tmp/apply-rollback/$i/worker.pid; do kill -9 $(cat $f) 2>/dev/null; "
               "done; sleep 1; touch /tmp/w/mv-fail-boot-all; " + BOOT + "rm -f /tmp/w/mv-fail-boot-all; " + BOOT +
               "touch /tmp/w/rm-fail-forget; " + LASTL + "; echo rec1=$(ls -d /etc/apply-rollback/$i 2>/dev/null | wc -l); "
               "rm -f /tmp/w/rm-fail-forget; " + TS + "status >/dev/null; echo rec2=$(ls -d /etc/apply-rollback/$i 2>/dev/null | wc -l); "
               + LASTL, timeout=300)
    rep.check("ts: a boot guard record that can't be removed at the first read is removed by a later status",
              "rec1=1" in o and "rec2=0" in o and "rollback_failed=" in o, o + rd("log")[-2000:])
    # Y7 (independent review): a guard missing one of its backups (a removal cut short) restores nothing at the boot,
    # not the packages whose backups are left; the transaction is rollback_failed with its record
    fresh3()
    rc, o = sh(SETUP + MAN + T60 + RA + ARS + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "for f in /tmp/apply-rollback/$i/timer.pid /tmp/apply-rollback/$i/worker.pid; do kill -9 $(cat $f) 2>/dev/null; "
               "done; sleep 1; w0=$(sha256sum < /etc/config/wireless); rm -f /etc/apply-rollback/$i/network.raw; " + BOOT +
               "echo st1=$(ars $i) wsame=$([ \"$(sha256sum < /etc/config/wireless)\" = \"$w0\" ] && echo y) "
               "rec=$([ -d /etc/apply-rollback/$i ] && [ ! -e /etc/apply-rollback/$i/pkgs ] && echo y); "
               "tail -n 1 /etc/apply-rollback/boot-guard.log; rm -rf /etc/apply-rollback/$i", timeout=300)
    rep.check("apply-rollback boot guard: a guard missing a backup restores no package at all (rollback_failed, recorded)",
              "st1=rollback_failed wsame=y rec=y" in o and "backup missing" in o, o + rd("log")[-2000:])
    # Y8 (independent review): abort reverts staging only under apply-rollback's lock: held by another transaction it
    # refuses and reverts nothing; once the lock is free it takes it for the revert and lets it go
    fresh3()
    rc, o = sh(SETUP + T60 + RA + ARS + "touch /tmp/w/uci-batch-block; ( " + M + "isolate_ap add 1 20 2 wl0_1 ) & ap=$!; "
               "n=0; while [ ! -f /tmp/w/uci-batch-ready ] && [ $n -lt 60 ]; do sleep 1; n=$((n+1)); done; "
               "i=$(cat /etc/easymesh-agent/ts/armed.id); kill -9 $(cat /tmp/apply-rollback/$i/worker.pid); rm -f /tmp/w/uci-batch-ready; "
               "wait $ap; echo other > /tmp/apply-rollback/lock/id; " + REAL_AR + " abort $i >/dev/null 2>&1; echo rc1=$? st1=$(ars $i) "
               "changes1=$(uci changes | wc -l); rm -rf /tmp/apply-rollback/lock; " + REAL_AR + " abort $i >/dev/null 2>&1; "
               "echo rc2=$? st2=$(ars $i) changes2=$(uci changes | wc -l); ls -d /tmp/apply-rollback/lock 2>&1", timeout=400)
    rep.check("apply-rollback abort: another transaction's lock: refused, nothing reverted; a free lock is taken for the "
              "revert and let go",
              re.search(r"^rc1=3 st1=created changes1=[1-9]", o, re.M) and "rc2=0 st2=refused_aborted changes2=0" in o
              and "lock: No such file" in o, o + rd("log")[-2000:])
    # --- review round 9 (each case reproduced on the code before the fix)
    open(w("b.batch"), "w").write("set wireless.wl0_1.ssid=B9\n")
    open(w("b.reload"), "w").write("sleep 1\n")
    BSTART = ("( AR_USB_GLOB=/nonexistent/* " + REAL_AR + " start -i {id} -p wireless -b /tmp/w/b.batch -r /tmp/w/b.reload -t 60 "
              "-u none -g {g} >/tmp/w/b.out 2>&1 ); echo {id}rc=$?; ")
    # a transaction whose worker dies with its staging done (state created), holding apply-rollback's lock
    DEAD = ("touch /tmp/w/uci-batch-block; ( " + M + "isolate_ap add 1 20 2 wl0_1 ) & ap=$!; "
            "n=0; while [ ! -f /tmp/w/uci-batch-ready ] && [ $n -lt 60 ]; do sleep 1; n=$((n+1)); done; "
            "i=$(cat /etc/easymesh-agent/ts/armed.id); kill -9 $(cat /tmp/apply-rollback/$i/worker.pid); rm -f /tmp/w/uci-batch-ready; "
            "wait $ap; ")
    # Z1 (apply-rollback.sh:1110, minor): an abort that died after it recorded refused_aborted and before it let the lock
    # go: the next abort (which finds the transaction given up) lets it go
    fresh3()
    rc, o = sh(SETUP + T60 + RA + ARS + DEAD + "for q in $(cat /tmp/apply-rollback/$i/pkgs); do uci revert $q; done; "
               "echo refused_aborted > /tmp/apply-rollback/$i/state; echo lock0=$(cat /tmp/apply-rollback/lock/id); "
               + REAL_AR + " abort $i >/dev/null 2>&1; echo rc1=$? lock1=$(cat /tmp/apply-rollback/lock/id 2>/dev/null); "
               + BSTART.format(id="ts-z1", g=0) + "arw ts-z1 'reloaded refused_busy failed_batch'; "
               + REAL_AR + " rollback-now ts-z1 >/dev/null 2>&1; arw ts-z1 'rolled_back rollback_failed refused_busy'", timeout=400)
    rep.check("apply-rollback abort: a retry of an abort cut short after refused_aborted lets the transaction's lock go",
              re.search(r"^lock0=ts-", o, re.M) and "rc1=0 lock1=\n" in o and "ts-z1=reloaded" in o, rd("log")[-600:] + "\n" + o)
    # Z2 (apply-rollback.sh:1149, minor): abort makes apply-rollback's lock and can't write its owner: nothing reverted,
    # no ownerless lock left; the next abort gives the transaction up
    fresh3()
    rc, o = sh(SETUP + T60 + RA + ARS + DEAD + "rm -rf /tmp/apply-rollback/lock; touch /tmp/w/lock-id-dir; "
               + REAL_AR + " abort $i >/dev/null 2>&1; echo rc1=$? st1=$(ars $i) changes1=$(uci changes | wc -l) "
               "lock1=$(ls -d /tmp/apply-rollback/lock 2>/dev/null | wc -l); rm -f /tmp/w/lock-id-dir; "
               + REAL_AR + " abort $i >/dev/null 2>&1; echo rc2=$? st2=$(ars $i) changes2=$(uci changes | wc -l) "
               "lock2=$(ls -d /tmp/apply-rollback/lock 2>/dev/null | wc -l); " + BSTART.format(id="ts-z2", g=0)
               + "arw ts-z2 'reloaded refused_busy failed_batch'; " + REAL_AR + " rollback-now ts-z2 >/dev/null 2>&1; "
               "arw ts-z2 'rolled_back rollback_failed refused_busy'", timeout=400)
    rep.check("apply-rollback abort: a lock whose owner can't be written: abort fails, reverts nothing and leaves no "
              "lock; the next abort gives it up and the next transaction runs",
              re.search(r"^rc1=[1-9][0-9]* st1=created changes1=[1-9][0-9]* lock1=0$", o, re.M)
              and "rc2=0 st2=refused_aborted changes2=0 lock2=0" in o and "ts-z2=reloaded" in o, rd("log")[-600:] + "\n" + o)
    # Z2b: the same for the worker: it can't write its lock's owner: refused, no ownerless lock left behind
    fresh3()
    rc, o = sh(SETUP + ARS + "touch /tmp/w/lock-id-dir; " + BSTART.format(id="ts-z2b", g=0) + "rm -f /tmp/w/lock-id-dir; "
               "arw ts-z2b 'reloaded refused_lock refused_busy failed_batch'; " + REAL_AR + " rollback-now ts-z2b >/dev/null 2>&1; "
               "arw ts-z2b 'rolled_back rollback_failed refused_lock'; echo lock=$(ls -d /tmp/apply-rollback/lock 2>/dev/null | wc -l); "
               + BSTART.format(id="ts-z2c", g=0) + "arw ts-z2c 'reloaded refused_busy failed_batch'; "
               + REAL_AR + " rollback-now ts-z2c >/dev/null 2>&1; arw ts-z2c 'rolled_back rollback_failed refused_busy'", timeout=400)
    rep.check("apply-rollback worker: a lock whose owner can't be written is refused and not left behind; the next "
              "transaction runs",
              "ts-z2b=refused_lock" in o and "lock=0" in o and "ts-z2c=reloaded" in o, rd("log")[-600:] + "\n" + o)
    # Z3 (architecture, major; apply-rollback.sh:530): the boot guard can't restore a change nor record that (its pkgs
    # stays, so it tries again at the next boot); a later change of the same package must not be confirmed meanwhile,
    # else that boot puts the old files over it
    fresh3()
    n9 = sh(NET)[1].strip()
    rc, o = sh(SETUP + MAN + T60 + RA + ARS + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "echo st0=$(ars $i); for f in /tmp/apply-rollback/$i/timer.pid /tmp/apply-rollback/$i/worker.pid; do "
               "kill -9 $(cat $f) 2>/dev/null; done; sleep 1; touch /tmp/w/mv-fail-boot-all /tmp/w/rm-fail-pkgs; " + BOOT +
               "rm -f /tmp/w/mv-fail-boot-all /tmp/w/rm-fail-pkgs; echo st1=$(ars $i); " + LASTL + "; "
               "echo armed1=$(ls /etc/easymesh-agent/ts/armed.id 2>/dev/null | wc -l); "
               "ssid0=$(uci -q get wireless.wl0_1.ssid); out=$(AR_USB_GLOB=/nonexistent/* " + REAL_AR + " start -i ts-z3 -p wireless "
               "-b /tmp/w/b.batch -r /tmp/w/b.reload -t 60 -u none -g 1 2>&1); echo \"$out\" | grep '^state='; "
               "tok=$(echo \"$out\" | sed -n 's/^token=//p'); [ -n \"$tok\" ] && " + REAL_AR + " cancel ts-z3 $tok | grep '^state='; "
               "echo z3=$(ars ts-z3) ssid1=$(uci -q get wireless.wl0_1.ssid); " + BOOT + "echo st2=$(ars $i) "
               "ssid2=$(uci -q get wireless.wl0_1.ssid) net=$(" + NET + "); " + LASTL + "; "
               "rm -rf /etc/apply-rollback/$i /etc/apply-rollback/ts-z3 /etc/uci-defaults/99-apply-rollback", timeout=400)
    rep.check("apply-rollback boot guard: a guard that can still restore (its record couldn't be made) isn't reported as "
              "settled, keeps ts.sh's transaction pending, and refuses a later change of its packages until it has restored",
              "st0=reloaded" in o and "st1=rollback_retrying" in o and "armed1=1" in o and "z3=refused_guarded" in o
              and "ssid1=B9" not in o and "st2=rolled_back_at_boot" in o and n9 and ("net=%s\n" % n9) in o, rd("log")[-600:] + "\n" + o)
    # Z3b: the same from apply-rollback's own rollback: a restore that doesn't verify keeps the guard for the next boot
    fresh3()
    rc, o = sh(SETUP + MAN + T60 + RA + ARS + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "echo st0=$(ars $i); touch /tmp/w/uci-import-fail /tmp/w/mv-fail-restore; " + REAL_AR + " rollback-now $i >/dev/null; "
               "arw $i 'rolled_back rollback_failed rollback_retrying'; rm -f /tmp/w/uci-import-fail /tmp/w/mv-fail-restore; " + LASTL + "; "
               "echo armed1=$(ls /etc/easymesh-agent/ts/armed.id 2>/dev/null | wc -l) guard1=$(ls /etc/apply-rollback/$i/pkgs 2>/dev/null | wc -l); "
               "out=$(AR_USB_GLOB=/nonexistent/* " + REAL_AR + " start -i ts-z3b -p wireless "
               "-b /tmp/w/b.batch -r /tmp/w/b.reload -t 60 -u none -g 1 2>&1); "
               "tok=$(echo \"$out\" | sed -n 's/^token=//p'); [ -n \"$tok\" ] && " + REAL_AR + " cancel ts-z3b $tok | grep '^state='; "
               "echo z3b=$(ars ts-z3b) ssid1=$(uci -q get wireless.wl0_1.ssid); " + BOOT + "echo st2=$(ars $i) "
               "ssid2=$(uci -q get wireless.wl0_1.ssid); " + LASTL + "; "
               "rm -rf /etc/apply-rollback/$i /etc/apply-rollback/ts-z3b /etc/uci-defaults/99-apply-rollback", timeout=400)
    rep.check("apply-rollback rollback: a restore that didn't verify keeps its boot guard, is not reported as settled "
              "and refuses a later change of its packages until the boot has restored",
              "st0=reloaded" in o and "=rollback_retrying\n" in o and "armed1=1 guard1=1" in o and "z3b=refused_guarded" in o
              and "ssid1=B9" not in o and "st2=rolled_back_at_boot" in o, rd("log")[-600:] + "\n" + o)
    # Z4 (apply-rollback.sh:981, minor): the timer claimed and stalls before its PID; its worker gives up (failed_arm)
    # and lets the lock go; a change is committed since; a TERM then must not restore the given-up transaction's files
    fresh3()
    rc, o = sh(SETUP + T60 + RA + ARS + "touch /tmp/w/cut-timer-stall-keep; " + M + "isolate_ap add 1 20 2 wl0_1; "
               "i=$(ls -t /tmp/apply-rollback | grep '^ts-' | head -n 1); ls /tmp/w/timer-stalled; "
               "arw $i 'failed_arm reloaded'; ls -d /tmp/apply-rollback/lock 2>&1; "
               "uci set wireless.wl0_1.ssid=after-arm; uci commit wireless; tp=$(cat /tmp/apply-rollback/$i/timer.ssd.pid); "
               "kill -TERM $tp && echo krc=0; touch /tmp/w/timer-go; sleep 6; echo st2=$(ars $i) ssid=$(uci -q get wireless.wl0_1.ssid); "
               "kill -0 $tp 2>/dev/null && echo timer=alive; echo tsig=$(grep -c 'TERM/INT signal; the transaction was given up' "
               "/tmp/apply-rollback/$i/log)", timeout=400)
    rep.check("apply-rollback timer: a TERM to a timer whose worker gave up (failed_arm) restores nothing",
              "timer-stalled" in o and "=failed_arm\n" in o and "lock: No such file" in o and "krc=0" in o
              and "st2=failed_arm ssid=after-arm" in o and "timer=alive" not in o and "tsig=1" in o, rd("log")[-600:] + "\n" + o)
    # Z5 (ts.sh:439, minor): neither the boot guard's record nor the list for its retry can be written when ts.sh reads
    # rollback_failed: the transaction stays pending, and a later check drops the record
    fresh3()
    rc, o = sh(SETUP + MAN + T60 + RA + ARS + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "for f in /tmp/apply-rollback/$i/timer.pid /tmp/apply-rollback/$i/worker.pid; do kill -9 $(cat $f) 2>/dev/null; "
               "done; sleep 1; touch /tmp/w/mv-fail-boot-all; " + BOOT + "rm -f /tmp/w/mv-fail-boot-all; "
               "mkdir -p /etc/easymesh-agent/ts/forget /etc/easymesh-agent/ts.forget; touch /tmp/w/rm-fail-forget; "
               + TS + "status >/dev/null; echo rec1=$(ls -d /etc/apply-rollback/$i 2>/dev/null | wc -l) "
               "armed1=$(ls /etc/easymesh-agent/ts/armed.id 2>/dev/null | wc -l); rm -f /tmp/w/rm-fail-forget; "
               "rmdir /etc/easymesh-agent/ts/forget /etc/easymesh-agent/ts.forget; " + TS + "status >/dev/null; "
               "echo rec2=$(ls -d /etc/apply-rollback/$i 2>/dev/null | wc -l) armed2=$(ls /etc/easymesh-agent/ts/armed.id 2>/dev/null | wc -l); "
               + LASTL, timeout=300)
    rep.check("ts: a boot guard record that can't be removed, nor listed for a retry, keeps the transaction pending; a "
              "later check removes it",
              "rec1=1 armed1=1" in o and "rec2=0 armed2=0" in o and "rollback_failed=" in o, rd("log")[-600:] + "\n" + o)
    # Z5b (ts.sh:669, minor): a record whose removal still fails when TS is torn down: a status after it removes it
    fresh3()
    rc, o = sh(SETUP + MAN + T60 + RA + ARS + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "for f in /tmp/apply-rollback/$i/timer.pid /tmp/apply-rollback/$i/worker.pid; do kill -9 $(cat $f) 2>/dev/null; "
               "done; sleep 1; touch /tmp/w/mv-fail-boot-all; " + BOOT + "rm -f /tmp/w/mv-fail-boot-all; touch /tmp/w/rm-fail-forget; "
               + TS + "status >/dev/null; uci set easymesh_agent.main.ts_confirm=auto; uci commit easymesh_agent; "
               + TS + "teardown >/dev/null 2>&1; "
               "n=0; while [ -d /etc/easymesh-agent/ts ] && [ $n -lt 120 ]; do sleep 1; n=$((n+1)); done; "
               "echo ts=$(ls -d /etc/easymesh-agent/ts 2>/dev/null | wc -l) rec1=$(ls -d /etc/apply-rollback/$i 2>/dev/null | wc -l); "
               "rm -f /tmp/w/rm-fail-forget; " + TS + "status >/dev/null; echo rec2=$(ls -d /etc/apply-rollback/$i 2>/dev/null | wc -l)",
               timeout=400)
    rep.check("ts: a boot guard record still not removable when TS is torn down is removed by a later status",
              "ts=0 rec1=1" in o and "rec2=0" in o, rd("log")[-600:] + "\n" + o)
    # Z5c (independent review): the list an earlier version kept in the state directory ($S/forget) is taken over
    fresh3()
    rc, o = sh(SETUP + RA + "mkdir -p /etc/apply-rollback/ts-legacy; echo rolled_back_failed > /etc/apply-rollback/ts-legacy/note; "
               "echo ts-legacy > /etc/easymesh-agent/ts/forget; " + TS + "status >/dev/null; "
               "echo rec=$(ls -d /etc/apply-rollback/ts-legacy 2>/dev/null | wc -l) old=$(ls /etc/easymesh-agent/ts/forget 2>/dev/null | wc -l) "
               "new=$(cat /etc/easymesh-agent/ts.forget 2>/dev/null | wc -l)", timeout=300)
    rep.check("ts: the boot-guard record list of an earlier version (in the state directory) is taken over and its records "
              "dropped", "rec=0 old=0 new=0" in o, rd("log")[-600:] + "\n" + o)
    # Z6 (ts.sh:1138, minor): 'cleanup' while a transaction is pending: its layout's isolation rules stay until it is
    # settled; the apply after it takes them out
    fresh3()
    rc, o = sh(SETUP + MAN + T60 + RA + ARS + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "echo st0=$(ars $i); cp /tmp/w/eb/EM_TS /tmp/w/eb.z6a; " + M + "cleanup; cp /tmp/w/eb/EM_TS /tmp/w/eb.z6; "
               + TS + "confirm >/dev/null 2>&1; echo st1=$(ars $i); n=0; while ! cmp -s /etc/easymesh-agent/ts/want "
               "/etc/easymesh-agent/ts/applied && [ $n -lt 30 ]; do sleep 1; " + TS + "status >/dev/null; n=$((n+1)); done; "
               "cp /tmp/w/eb/EM_TS /tmp/w/eb.z6b; " + LASTL, timeout=600)
    rep.check("ts: 'cleanup' while a change is pending keeps its isolation rules until it is settled; the apply after it "
              "takes them out",
              "st0=reloaded" in o and WL0("z6a") and WL0("z6") and "st1=confirmed" in o and not WL0("z6b")
              and not any(l.startswith("-i wl") for l in eb("z6b")), rd("log")[-600:] + "\nz6 %s\nz6b %s\n" % (eb("z6"), eb("z6b")) + o)
    # Z6c (independent review): 'cleanup' while an apply holds the apply lock returns at once (map-agent waits for it):
    # the wanted layout loses its isolation at once, and the rules go with the apply after the holder lets go
    fresh3()
    rc, o = sh(SETUP + "( flock 9; touch /tmp/w/held; sleep 20 ) 9>>/var/lock/easymesh-agent-ts.lock & hp=$!; n=0; "
               "while [ ! -f /tmp/w/held ] && [ $n -lt 20 ]; do sleep 1; n=$((n+1)); done; t0=$(cut -d. -f1 /proc/uptime); "
               + M + "cleanup; echo ct=$(( $(cut -d. -f1 /proc/uptime) - t0 )) iso=$(grep -c '^iso ' /etc/easymesh-agent/ts/want); "
               "cp /tmp/w/eb/EM_TS /tmp/w/eb.z6c; wait $hp; rm -f /tmp/w/held; " + M + "keep none; n=0; "
               "while ! cmp -s /etc/easymesh-agent/ts/want /etc/easymesh-agent/ts/applied && [ $n -lt 60 ]; do sleep 1; n=$((n+1)); "
               "done; cp /tmp/w/eb/EM_TS /tmp/w/eb.z6d 2>/dev/null || : >/tmp/w/eb.z6d", timeout=400)
    _ct = re.search(r"^ct=(\d+) iso=(\d+)$", o, re.M)
    rep.check("ts: 'cleanup' while an apply holds the lock returns at once, takes the isolation out of the wanted layout, "
              "and the rules go with the next apply",
              _ct and int(_ct.group(1)) < 8 and _ct.group(2) == "0" and any(l.startswith("-i wl1_1") for l in eb("z6c"))
              and not any(l.startswith("-i wl") for l in eb("z6d")),
              rd("log")[-600:] + "\nz6c %s\nz6d %s\n" % (eb("z6c"), eb("z6d")) + o)
    # Z3c (independent review): a restore whose 'uci import' failed but whose files verified (the raw restore) keeps no
    # guard: rollback_failed as before, and a later change of its packages runs
    fresh3()
    rc, o = sh(SETUP + MAN + T60 + RA + ARS + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "echo st0=$(ars $i); touch /tmp/w/uci-import-fail; " + REAL_AR + " rollback-now $i >/dev/null; "
               "arw $i 'rolled_back rollback_failed rollback_retrying'; rm -f /tmp/w/uci-import-fail; " + TS + "status >/dev/null; "
               "echo guard1=$(ls /etc/apply-rollback/$i/pkgs 2>/dev/null | wc -l); " + BSTART.format(id="ts-z3c", g=0)
               + "arw ts-z3c 'reloaded refused_guarded refused_busy failed_batch'; " + REAL_AR + " rollback-now ts-z3c >/dev/null 2>&1; "
               "arw ts-z3c 'rolled_back rollback_failed refused_guarded refused_busy failed_batch'; "
               "rm -rf /etc/apply-rollback/$i /etc/uci-defaults/99-apply-rollback /tmp/apply-rollback/lock", timeout=400)
    rep.check("apply-rollback rollback: a failed import put right by the raw restore keeps no boot guard and blocks no "
              "later change",
              "st0=reloaded" in o and "=rollback_failed\n" in o and "guard1=0" in o and "ts-z3c=reloaded" in o,
              rd("log")[-600:] + "\n" + o)
    # Z1b (independent review): ts.sh never runs abort again for a transaction it read as refused_aborted: a lock that
    # abort left (cut short after it recorded that) is taken as stale by the next start
    fresh3()
    rc, o = sh(SETUP + T60 + RA + ARS + DEAD + "for q in $(cat /tmp/apply-rollback/$i/pkgs); do uci revert $q; done; "
               "echo refused_aborted > /tmp/apply-rollback/$i/state; echo lock0=$(cat /tmp/apply-rollback/lock/id); "
               + BSTART.format(id="ts-z1b", g=0) + "arw ts-z1b 'reloaded refused_busy failed_batch'; "
               + REAL_AR + " rollback-now ts-z1b >/dev/null 2>&1; arw ts-z1b 'rolled_back rollback_failed refused_busy failed_batch'; rm -rf /tmp/apply-rollback/lock", timeout=400)
    rep.check("apply-rollback start: a lock left by a transaction abort gave up is stale: the next transaction runs",
              re.search(r"^lock0=ts-", o, re.M) and "ts-z1b=reloaded" in o, rd("log")[-600:] + "\n" + o)
    # Z7 (independent review): a boot guard nothing will restore or remove (a power cut inside its installation left it
    # without a hook) blocks changes of its packages until 'retire', which refuses while its transaction holds the lock;
    # the refusal names what the guard restores (its packages, here more than the transaction's)
    fresh3()
    rc, o = sh(SETUP + ARS + "d=/etc/apply-rollback/ts-orphan; mkdir -p $d; cp /etc/config/wireless $d/wireless.raw; "
               "cp /etc/config/network $d/network.raw; echo 'network wireless' > $d/pkgs; " + BSTART.format(id="ts-z7a", g=0)
               + "arw ts-z7a 'reloaded refused_guarded failed_batch'; "
               "echo z7msg=$(grep -o 'can still restore \\[[^]]*\\]' /tmp/apply-rollback/ts-z7a/log | head -n 1); "
               "mkdir /tmp/apply-rollback/lock && echo ts-orphan > /tmp/apply-rollback/lock/id; " + REAL_AR + " retire ts-orphan "
               ">/dev/null 2>&1; echo rr1=$? g1=$(ls $d/pkgs 2>/dev/null | wc -l); rm -rf /tmp/apply-rollback/lock; "
               + REAL_AR + " retire ts-orphan; echo rr2=$? g2=$(ls -d $d 2>/dev/null | wc -l) p2=$(ls $d/pkgs 2>/dev/null | wc -l) "
               "f2=$(cat $d/failed 2>/dev/null); " + REAL_AR + " status ts-orphan | sed -n 's/^state=/st2=/p'; "
               + BSTART.format(id="ts-z7b", g=0)
               + "arw ts-z7b 'reloaded refused_guarded failed_batch'; " + REAL_AR + " rollback-now ts-z7b >/dev/null 2>&1; "
               "arw ts-z7b 'rolled_back rollback_failed refused_guarded failed_batch'; "
               + REAL_AR + " forget ts-orphan >/dev/null; echo g3=$(ls -d $d 2>/dev/null | wc -l); rm -rf $d /tmp/apply-rollback/lock",
               timeout=400)
    # (round 28: with no record in tmpfs, retire leaves the guard's directory without pkgs as the record that it was
    # given up, rollback_failed, as for a transaction whose record is there, until 'forget')
    rep.check("apply-rollback: a boot guard left without its transaction refuses changes of its packages until 'retire' "
              "(refused while that transaction holds the lock); retire leaves its record (rollback_failed) until 'forget'",
              "ts-z7a=refused_guarded" in o and "z7msg=can still restore [network wireless]" in o and "rr1=3 g1=1" in o
              and "retired=ts-orphan" in o and "rr2=0 g2=1 p2=0 f2=retired" in o and "st2=rollback_failed" in o
              and "g3=0" in o
              and "ts-z7b=reloaded" in o, rd("log")[-600:] + "\n" + o)
    # Z8 (independent review): a TERM while the timer restores doesn't cut the restore short (the state would stay
    # rolling_back with the lock held)
    fresh3()
    rc, o = sh(SETUP + ARS + BSTART.format(id="ts-z8", g=0) + "arw ts-z8 'reloaded failed_batch'; touch /tmp/w/uci-revert-stall; "
               + REAL_AR + " rollback-now ts-z8 >/dev/null; n=0; while [ ! -f /tmp/w/revert-stalled ] && [ $n -lt 30 ]; do sleep 1; "
               "n=$((n+1)); done; ls /tmp/w/revert-stalled; kill -TERM $(cat /tmp/apply-rollback/ts-z8/timer.pid) && echo krc=0; "
               "touch /tmp/w/revert-go; arw ts-z8 'rolled_back rollback_failed'; n=0; while [ -d /tmp/apply-rollback/lock ] && "
               "[ $n -lt 10 ]; do sleep 1; n=$((n+1)); done; echo lock=$(ls -d /tmp/apply-rollback/lock 2>/dev/null | wc -l) "
               "ssid=$(uci -q get wireless.wl0_1.ssid)", timeout=400)
    rep.check("apply-rollback timer: a TERM while it restores lets the restore finish (rolled_back, lock let go)",
              "revert-stalled" in o and "krc=0" in o and "ts-z8=rolled_back" in o and "lock=0" in o and "ssid=B9" not in o,
              rd("log")[-600:] + "\n" + o)
    # --- review round 10 (each case reproduced on the code before the fix)
    open(w("b2.batch"), "w").write("set wireless.wl0_1.ssid=B10\n")
    # AA1 (apply-rollback.sh:747, major): two starts both read a lock that abort gave up (refused_aborted) as stale; the
    # first removes it and its worker takes a new one; the second, on its earlier reading, must not remove that one
    fresh3()
    rc, o = sh(SETUP + T60 + RA + ARS + DEAD + "for q in $(cat /tmp/apply-rollback/$i/pkgs); do uci revert $q; done; "
               "echo refused_aborted > /tmp/apply-rollback/$i/state; echo lock0=$(cat /tmp/apply-rollback/lock/id); "
               "touch /tmp/w/rm-stall-lock; ( AR_USB_GLOB=/nonexistent/* " + REAL_AR + " start -i ts-aa1x -p wireless "
               "-b /tmp/w/b2.batch -r /tmp/w/b.reload -t 60 -u none -g 0 >/tmp/w/aa1x.out 2>&1 ) & xp=$!; n=0; "
               "while [ ! -f /tmp/w/rm-lock-stalled ] && [ $n -lt 30 ]; do sleep 1; n=$((n+1)); done; ls /tmp/w/rm-lock-stalled; "
               "( AR_USB_GLOB=/nonexistent/* " + REAL_AR + " start -i ts-aa1y -p wireless -b /tmp/w/b.batch -r /tmp/w/b.reload "
               "-t 60 -u none -g 0 >/tmp/w/aa1y.out 2>&1 ) & yp=$!; n=0; while [ \"$(ars ts-aa1y)\" != reloaded ] && [ $n -lt 5 ]; do "
               "sleep 1; n=$((n+1)); done; touch /tmp/w/rm-lock-go; wait $xp; wait $yp; "
               "arw ts-aa1x 'reloaded refused_busy failed_batch'; arw ts-aa1y 'reloaded refused_busy failed_batch'; "
               "echo lock1=$(cat /tmp/apply-rollback/lock/id 2>/dev/null); "
               "for t in ts-aa1x ts-aa1y; do [ \"$(ars $t)\" = reloaded ] && " + REAL_AR + " rollback-now $t >/dev/null; done; "
               "arw ts-aa1x 'rolled_back rollback_failed refused_busy failed_batch'; "
               "arw ts-aa1y 'rolled_back rollback_failed refused_busy failed_batch'; rm -rf /tmp/apply-rollback/lock", timeout=500)
    _aa1 = dict(re.findall(r"^ts-aa1([xy])=(\S+)$", o, re.M)[:2])
    _run = [k for k, v in _aa1.items() if v == "reloaded"]
    rep.check("apply-rollback start: two starts that read the same stale lock: one transaction runs, the other is refused "
              "busy (the second doesn't remove the first's new lock)",
              re.search(r"^lock0=ts-", o, re.M) and "rm-lock-stalled" in o and sorted(_aa1.values()) == ["refused_busy", "reloaded"]
              and ("lock1=ts-aa1%s\n" % _run[0]) in o,
              rd("log")[-600:] + "\n" + o)
    # AA2 (apply-rollback.sh:1028, minor): a rollback whose files verified, but whose boot guard couldn't be removed (its
    # rename and its removal fail): not rolled_back while the guard can still restore at the next boot; a later change
    # of its packages is refused until then
    fresh3()
    rc, o = sh(SETUP + ARS + BSTART.format(id="ts-aa2", g=1) + "arw ts-aa2 'reloaded failed_batch'; "
               "echo g0=$(ls /etc/apply-rollback/ts-aa2/pkgs 2>/dev/null | wc -l); touch /tmp/w/mv-fail-guard /tmp/w/rm-fail-guard; "
               + REAL_AR + " rollback-now ts-aa2 >/dev/null; arw ts-aa2 'rolled_back rollback_failed rollback_retrying'; arl ts-aa2; "
               "rm -f /tmp/w/mv-fail-guard /tmp/w/rm-fail-guard; echo g1=$(ls /etc/apply-rollback/ts-aa2/pkgs 2>/dev/null | wc -l) "
               "hook1=$(ls /etc/uci-defaults/99-apply-rollback 2>/dev/null | wc -l) ssid1=$(uci -q get wireless.wl0_1.ssid); "
               + BSTART.format(id="ts-aa2b", g=0) + "arw ts-aa2b 'reloaded refused_guarded failed_batch'; "
               "[ \"$(ars ts-aa2b)\" = reloaded ] && { " + REAL_AR + " rollback-now ts-aa2b >/dev/null; arw ts-aa2b 'rolled_back rollback_failed'; }; "
               "rm -rf /etc/apply-rollback/ts-aa2 /etc/uci-defaults/99-apply-rollback /tmp/apply-rollback/lock", timeout=400)
    rep.check("apply-rollback rollback: files restored but the boot guard not removable: rollback_retrying (the guard "
              "stays), and a later change of its packages is refused until it has restored or been retired",
              "ts-aa2=reloaded" in o and "g0=1" in o and "ts-aa2=rollback_retrying" in o and "g1=1 hook1=1" in o
              and "ts-aa2b=refused_guarded" in o and "lockstuck=" not in o, rd("log")[-600:] + "\n" + o)
    # AA3 (apply-rollback.sh:1316, major): retire finds no guard left and removes the hook while another transaction
    # installs its guard: that transaction's guard must keep its hook
    fresh3()
    rc, o = sh(SETUP + ARS + "d=/etc/apply-rollback/ts-orphan; mkdir -p $d; cp /etc/config/network $d/network.raw; "
               "echo network > $d/pkgs; touch /tmp/w/rm-stall-hook; ( " + REAL_AR + " retire ts-orphan >/tmp/w/aa3.out 2>&1; "
               "echo rrc=$? >>/tmp/w/aa3.out ) & rp=$!; n=0; while [ ! -f /tmp/w/hook-stalled ] && [ $n -lt 10 ]; do sleep 1; "
               "n=$((n+1)); done; echo stalled=$(ls /tmp/w/hook-stalled 2>/dev/null | wc -l); " + BSTART.format(id="ts-aa3", g=1)
               + "arw ts-aa3 'reloaded refused_guarded failed_batch'; touch /tmp/w/hook-go; wait $rp; rm -f /tmp/w/rm-stall-hook; "
               "cat /tmp/w/aa3.out; echo guard=$(ls /etc/apply-rollback/ts-aa3/pkgs 2>/dev/null | wc -l) "
               "hook=$(ls /etc/uci-defaults/99-apply-rollback 2>/dev/null | wc -l) orphan=$(ls -d $d 2>/dev/null | wc -l); "
               "[ \"$(ars ts-aa3)\" = reloaded ] && { " + REAL_AR + " rollback-now ts-aa3 >/dev/null; arw ts-aa3 'rolled_back rollback_failed'; }; "
               "rm -rf $d /etc/apply-rollback/ts-aa3 /etc/uci-defaults/99-apply-rollback /tmp/apply-rollback/lock", timeout=400)
    # (round 28: the orphan's directory stays without pkgs, as the record that it was given up: see Z7)
    rep.check("apply-rollback retire: a guard installed while retire runs keeps the boot hook",
              "ts-aa3=reloaded" in o and "rrc=0" in o and "guard=1 hook=1 orphan=1" in o, rd("log")[-600:] + "\n" + o)
    # AA3b (independent review): retire alone leaves the hook (it takes no lock); preflight doesn't count a hook without a
    # guard (a gate that checks preflight refuses a present one), and the boot runs it to no effect and removes it
    fresh3()
    rc, o = sh(SETUP + ARS + "d=/etc/apply-rollback/ts-orphan; mkdir -p $d; cp /etc/config/network $d/network.raw; "
               "echo network > $d/pkgs; " + BSTART.format(id="ts-aa3b", g=1)
               + "arw ts-aa3b 'reloaded refused_guarded failed_batch'; " + REAL_AR + " preflight wireless | grep '^boot_'; "
               + REAL_AR + " rollback-now ts-aa3b >/dev/null; arw ts-aa3b 'rolled_back rollback_failed'; "
               + REAL_AR + " retire ts-orphan; echo rrc=$?; " + REAL_AR + " preflight wireless | grep '^boot_'; n0=$(sha256sum /etc/config/network); "
               + CUT + "echo hook=$(ls /etc/uci-defaults/99-apply-rollback 2>/dev/null | wc -l) "
               "same=$([ \"$(sha256sum /etc/config/network)\" = \"$n0\" ] && echo 1)", timeout=400)
    rep.check("apply-rollback retire: the hook it leaves isn't counted by preflight, and the boot removes it doing nothing",
              "ts-aa3b=reloaded" in o and "boot_guard=present" in o and "rrc=0" in o and "boot_guard=none\nboot_hook=idle" in o
              and "hook=0 same=1" in o, rd("log")[-600:] + "\n" + o)
    # AA4 (apply-rollback.sh:1318, major, and the architecture finding): retire of a rollback_retrying transaction's
    # guard settles it as a failed restore (rollback_failed: not restored, its layout may run), which ts.sh reconciles as
    # such (both layouts' rules stay until 'recovered'); a further reboot still reports it from a lasting record
    fresh3()
    rc, o = sh(SETUP + MAN + T60 + RA + ARS + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "echo st0=$(ars $i); touch /tmp/w/uci-import-fail /tmp/w/mv-fail-restore; " + REAL_AR + " rollback-now $i >/dev/null; "
               "arw $i 'rolled_back rollback_failed rollback_retrying'; arl $i; rm -f /tmp/w/uci-import-fail /tmp/w/mv-fail-restore; "
               + TS + "status >/dev/null; " + REAL_AR + " retire $i; echo rr1=$? st1=$(ars $i); " + REAL_AR + " retire $i >/dev/null; "
               "echo rr2=$? st2=$(ars $i); " + TS + "status >/dev/null; " + LASTL + "; "
               "echo armed1=$(ls /etc/easymesh-agent/ts/armed.id 2>/dev/null | wc -l) rbf1=$(ls /etc/easymesh-agent/ts/rbfail 2>/dev/null | wc -l); "
               "cp /tmp/w/eb/EM_TS /tmp/w/eb.aa4", timeout=400)
    rep.check("apply-rollback retire: a rollback_retrying transaction whose guard is retired is settled as rollback_failed, "
              "and ts.sh reconciles it as one (both layouts' rules stay)",
              "st0=reloaded" in o and "=rollback_retrying\n" in o and "rr1=0 st1=rollback_failed" in o
              and "rr2=0 st2=rollback_failed" in o and "armed1=0 rbf1=1" in o and WL0("aa4")
              and re.search(r"^--- last\nrollback_failed ts-\S+ \(", o, re.M) and "lockstuck=" not in o,
              rd("log")[-600:] + "\n" + o)
    # AA4b: the same, with a power cut after the retire and before ts.sh looked: apply-rollback still says
    # rollback_failed (a lasting record), and ts.sh doesn't take the change as confirmed
    fresh3()
    rc, o = sh(SETUP + MAN + T60 + RA + ARS + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "echo st0=$(ars $i); touch /tmp/w/uci-import-fail /tmp/w/mv-fail-restore; " + REAL_AR + " rollback-now $i >/dev/null; "
               "arw $i 'rolled_back rollback_failed rollback_retrying'; arl $i; rm -f /tmp/w/uci-import-fail /tmp/w/mv-fail-restore; "
               + REAL_AR + " retire $i >/dev/null; echo rr1=$?; " + CUT + "echo st2=$(ars $i) "
               "hook=$(ls /etc/uci-defaults/99-apply-rollback 2>/dev/null | wc -l); " + TS + "status >/dev/null; " + LASTL + "; "
               "echo armed1=$(ls /etc/easymesh-agent/ts/armed.id 2>/dev/null | wc -l) rbf1=$(ls /etc/easymesh-agent/ts/rbfail 2>/dev/null | wc -l) "
               "rec=$(ls -d /etc/apply-rollback/$i 2>/dev/null | wc -l)", timeout=400)
    rep.check("apply-rollback retire, then a power cut: the retired transaction is still rollback_failed after the boot, "
              "ts.sh reconciles it as one and drops the record",
              "st0=reloaded" in o and "rr1=0" in o and "st2=rollback_failed" in o and "armed1=0 rbf1=1 rec=0" in o
              and "\nrollback_failed ts-" in o and "lockstuck=" not in o, rd("log")[-600:] + "\n" + o)
    # AA5 (ts.sh:443, major): a boot restore failed, a further reboot, then ts.sh listed the record for removal and
    # stopped before it dropped the transaction: the next check must not drop the record first (the change would then
    # read as confirmed: its files are its layout)
    fresh3()
    rc, o = sh(SETUP + MAN + T60 + RA + ARS + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "for f in /tmp/apply-rollback/$i/timer.pid /tmp/apply-rollback/$i/worker.pid; do kill -9 $(cat $f) 2>/dev/null; "
               "done; sleep 1; touch /tmp/w/mv-fail-boot-all; " + CUT + "rm -f /tmp/w/mv-fail-boot-all; " + CUT
               + "echo st1=$(ars $i); echo $i >> /etc/easymesh-agent/ts.forget; " + TS + "status >/dev/null; " + LASTL + "; "
               "echo armed1=$(ls /etc/easymesh-agent/ts/armed.id 2>/dev/null | wc -l) rbf1=$(ls /etc/easymesh-agent/ts/rbfail 2>/dev/null | wc -l) "
               "rec=$(ls -d /etc/apply-rollback/$i 2>/dev/null | wc -l) fl=$(cat /etc/easymesh-agent/ts.forget 2>/dev/null | wc -l)", timeout=400)
    rep.check("ts: a boot-guard record already listed for removal while its transaction is still admitted is read before "
              "it goes: rollback_failed, not confirmed",
              "st1=rollback_failed" in o and "\nrollback_failed ts-" in o and "armed1=0 rbf1=1 rec=0 fl=0" in o,
              rd("log")[-600:] + "\n" + o)
    # AA6 (ts.sh:1170, minor): 'cleanup' while a change is pending can't record its deferred request: it fails (rc 1,
    # the apply lock let go), and the same cleanup again records it. (Before the fix the BusyBox ash ended the script at
    # the failed redirection of ':', rc 1 too, without a word: the check asserts the message)
    fresh3()
    rc, o = sh(SETUP + MAN + T60 + RA + ARS + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "echo st0=$(ars $i); mkdir /etc/easymesh-agent/ts/deferred; " + TS + "cleanup >/dev/null 2>&1; echo crc1=$?; "
               "rmdir /etc/easymesh-agent/ts/deferred; " + TS + "cleanup >/dev/null 2>&1; echo crc2=$? "
               "def=$(ls /etc/easymesh-agent/ts/deferred 2>/dev/null | wc -l); " + TS + "confirm >/dev/null 2>&1; "
               "n=0; while ! cmp -s /etc/easymesh-agent/ts/want /etc/easymesh-agent/ts/applied && [ $n -lt 30 ]; do sleep 1; "
               + TS + "status >/dev/null; n=$((n+1)); done; cp /tmp/w/eb/EM_TS /tmp/w/eb.aa6 2>/dev/null || : >/tmp/w/eb.aa6", timeout=500)
    rep.check("ts: 'cleanup' that can't record its deferred request fails (rc 1); run again it records it and the rules go "
              "after the confirm",
              "st0=reloaded" in o and "crc1=1" in o and "could not be recorded in /etc/easymesh-agent/ts/deferred" in rd("log")
              and "crc2=0 def=1" in o and not any(l.startswith("-i wl") for l in eb("aa6")),
              rd("log")[-600:] + "\naa6 %s\n" % eb("aa6") + o)
    # AA7 (independent review): abort whose boot guard can't be removed fails (run it again), and lets the lock it
    # holds go (else every later transaction is refused busy); run again once the guard can go, it gives the transaction up
    fresh3()
    rc, o = sh(SETUP + ARS + "touch /tmp/w/claim-stall; ( " + BSTART.format(id="ts-aa7", g=1) + ") >/dev/null 2>&1 & bp=$!; n=0; "
               "while [ ! -f /tmp/w/claim-stalled ] && [ $n -lt 60 ]; do sleep 1; n=$((n+1)); done; ls /tmp/w/claim-stalled; "
               "echo st0=$(ars ts-aa7) g0=$(ls /etc/apply-rollback/ts-aa7/pkgs 2>/dev/null | wc -l) lock0=$(cat /tmp/apply-rollback/lock/id); "
               "touch /tmp/w/mv-fail-guard /tmp/w/rm-fail-guard; " + REAL_AR + " abort ts-aa7 >/dev/null 2>&1; echo arc1=$? "
               "lock1=$(cat /tmp/apply-rollback/lock/id 2>/dev/null) st1=$(ars ts-aa7); rm -f /tmp/w/mv-fail-guard /tmp/w/rm-fail-guard; "
               + BSTART.format(id="ts-aa7b", g=0) + "arw ts-aa7b 'reloaded refused_busy refused_guarded failed_batch'; "
               "[ \"$(ars ts-aa7b)\" = reloaded ] && { " + REAL_AR + " rollback-now ts-aa7b >/dev/null; arw ts-aa7b 'rolled_back rollback_failed'; }; "
               # the timer held before its claim exits once let go (the claim is the abort's); until then abort says it runs
               "touch /tmp/w/claim-go; wait $bp; n=0; while :; do " + REAL_AR + " abort ts-aa7 >/tmp/w/aa7.out 2>&1; a=$?; "
               "[ $a = 3 ] && [ $n -lt 20 ] || break; sleep 1; n=$((n+1)); done; "
               "echo arc2=$a st2=$(ars ts-aa7) g2=$(ls -d /etc/apply-rollback/ts-aa7 2>/dev/null | wc -l); cat /tmp/w/aa7.out; "
               "rm -rf /etc/uci-defaults/99-apply-rollback /tmp/apply-rollback/lock", timeout=500)
    rep.check("apply-rollback abort: a boot guard that can't be removed fails the abort (rc 5) and lets the lock go; run "
              "again it gives the transaction up",
              "claim-stalled" in o and "st0=staged g0=1 lock0=ts-aa7" in o and "arc1=5 lock1= st1=staged" in o
              and "ts-aa7b=refused_guarded" in o and "arc2=0 st2=refused_aborted g2=0" in o, rd("log")[-600:] + "\n" + o)
    # AA8 (independent review): retire of a rollback_retrying transaction cut short (its state couldn't be written) is
    # finished by retire run again
    fresh3()
    rc, o = sh(SETUP + ARS + BSTART.format(id="ts-aa8", g=1) + "arw ts-aa8 'reloaded failed_batch'; "
               "touch /tmp/w/uci-import-fail /tmp/w/mv-fail-restore; " + REAL_AR + " rollback-now ts-aa8 >/dev/null; "
               "arw ts-aa8 'rolled_back rollback_failed rollback_retrying'; arl ts-aa8; rm -f /tmp/w/uci-import-fail /tmp/w/mv-fail-restore; "
               "touch /tmp/w/mv-fail-state; " + REAL_AR + " retire ts-aa8 >/dev/null 2>&1; echo rr1=$?; rm -f /tmp/w/mv-fail-state; "
               "echo st1=$(ars ts-aa8); " + REAL_AR + " retire ts-aa8 >/dev/null 2>&1; echo rr2=$? st2=$(ars ts-aa8) "
               "rec=$(ls -A /etc/apply-rollback/ts-aa8 2>/dev/null | tr '\\n' ' ')/", timeout=400)
    rep.check("apply-rollback retire: cut short after the guard was given up, run again it settles the transaction "
              "(rollback_failed, with its record)",
              "ts-aa8=rollback_retrying" in o and "rr1=5" in o and "st1=rollback_retrying" in o
              and "rr2=0 st2=rollback_failed rec=failed /" in o and "lockstuck=" not in o,
              rd("log")[-600:] + "\n" + o)
    # AA9 (independent review): retire of a rollback whose files verified (only its guard stayed) settles it as rolled_back,
    # without a failure record
    fresh3()
    rc, o = sh(SETUP + ARS + BSTART.format(id="ts-aa9", g=1) + "arw ts-aa9 'reloaded failed_batch'; "
               "touch /tmp/w/mv-fail-guard /tmp/w/rm-fail-guard; " + REAL_AR + " rollback-now ts-aa9 >/dev/null; "
               "arw ts-aa9 'rolled_back rollback_failed rollback_retrying'; arl ts-aa9; rm -f /tmp/w/mv-fail-guard /tmp/w/rm-fail-guard; "
               + REAL_AR + " retire ts-aa9 >/dev/null 2>&1; echo rr=$? st=$(ars ts-aa9) rec=$(ls -d /etc/apply-rollback/ts-aa9 2>/dev/null | wc -l); "
               + REAL_AR + " preflight wireless | grep '^boot_'; rm -f /etc/uci-defaults/99-apply-rollback", timeout=400)
    rep.check("apply-rollback retire: a rollback whose files verified and whose guard stayed is settled as rolled_back, "
              "with no record; preflight then sees no guard",
              "ts-aa9=rollback_retrying" in o and "rr=0 st=rolled_back rec=0" in o and "boot_guard=none" in o
              and "boot_hook=idle" in o and "lockstuck=" not in o, rd("log")[-600:] + "\n" + o)
    # AA10 (independent review): a confirm whose boot guard can't be removed: apply-rollback's cancel and ts.sh's 'last'
    # say so (the next boot would restore the files from before the change); retire gives the guard up
    fresh3()
    rc, o = sh(SETUP + MAN + T60 + RA + ARS + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "echo st0=$(ars $i); touch /tmp/w/mv-fail-guard /tmp/w/rm-fail-guard; " + TS + "confirm; echo crc=$?; "
               "rm -f /tmp/w/mv-fail-guard /tmp/w/rm-fail-guard; echo st1=$(ars $i) g1=$(ls /etc/apply-rollback/$i/pkgs 2>/dev/null | wc -l); "
               + LASTL + "; " + REAL_AR + " retire $i >/dev/null; echo rr=$? g2=$(ls -d /etc/apply-rollback/$i 2>/dev/null | wc -l) st2=$(ars $i); "
               "rm -f /etc/uci-defaults/99-apply-rollback", timeout=400)
    rep.check("apply-rollback/ts confirm: a boot guard that can't be removed is said by cancel and in ts.sh's last; "
              "retire gives it up",
              "st0=reloaded" in o and "boot_guard=armed" in o and "crc=0" in o and "st1=confirmed g1=1" in o
              and "its boot guard could not be removed" in o and "rr=0 g2=0 st2=confirmed" in o, rd("log")[-600:] + "\n" + o)
    # AA11 (independent review): an apply request while a change is pending whose deferral can't be recorded is not
    # counted as done: it runs once the change is confirmed
    fresh3()
    rc, o = sh(SETUP + MAN + T60 + RA + ARS + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "echo st0=$(ars $i); mkdir /etc/easymesh-agent/ts/deferred; " + M + "isolate_ap del 1 20 2 wl0_1 >/dev/null 2>&1; "
               "echo gen=$(cat /var/run/easymesh-agent/ts/gen) done=$(cat /var/run/easymesh-agent/ts/done); "
               "rmdir /etc/easymesh-agent/ts/deferred; " + TS + "confirm >/dev/null 2>&1; echo st1=$(ars $i); n=0; "
               "while ! cmp -s /etc/easymesh-agent/ts/want /etc/easymesh-agent/ts/applied && [ $n -lt 30 ]; do sleep 1; "
               + TS + "status >/dev/null; n=$((n+1)); done; cmp -s /etc/easymesh-agent/ts/want /etc/easymesh-agent/ts/applied "
               "&& echo settled=1; grep -c '^iso wl0_1' /etc/easymesh-agent/ts/applied; " + LASTL, timeout=500)
    _g = re.search(r"^gen=(\d+) done=(\d*)$", o, re.M)
    rep.check("ts: a request deferred behind a pending change but not recorded stays undone, and runs after the confirm",
              "st0=reloaded" in o and _g and _g.group(1) != _g.group(2) and "st1=confirmed" in o and "settled=1" in o,
              rd("log")[-600:] + "\n" + o)
    # AA12 (independent review): without util-linux's flock (BusyBox's applet has no -w) there is no gate, as before:
    # a transaction runs. (Round 11: the shim sits in the root, where apply-rollback's own PATH finds it, and no gate
    # file is made)
    fresh3()
    rc, o = sh(ARS + "touch /tmp/w/flock-busybox; /usr/bin/flock --version 2>&1 | head -n 1; "
               + BSTART.format(id="ts-aa12", g=0) + "arw ts-aa12 'reloaded refused_busy failed_batch'; "
               "[ \"$(ars ts-aa12)\" = reloaded ] && { " + REAL_AR + " rollback-now ts-aa12 >/dev/null; arw ts-aa12 'rolled_back rollback_failed'; }; "
               "arl ts-aa12; echo gate=$(ls /tmp/apply-rollback/.lock.gate 2>/dev/null | wc -l); rm -f /tmp/w/flock-busybox", timeout=400)
    rep.check("apply-rollback: without util-linux's flock a transaction runs (no gate)",
              "unrecognized option '--version'" in o and "ts-aa12=reloaded" in o and "ts-aa12=rolled_back" in o
              and "gate=0" in o and "lockstuck=" not in o, rd("log")[-600:] + "\n" + o)
    # AA13 (second independent review): a retire that read the state before a rollback ended (its guard kept), then passed
    # the lock check: it reads the state again, so the transaction is settled (rollback_failed, with its record), not left
    # rollback_retrying with its guard gone (after a reboot ts.sh could take it as confirmed). retire's read of the lock's
    # owner blocks on a FIFO (linked twice). Round 11: a writer's open of the FIFO returns only once retire has opened it
    # for its read (the handshake), then the owner file is put back for the rollback, and the writer's line lets retire go
    # on; either wait is bounded and fails the check when it runs out
    fresh3()
    rc, o = sh(SETUP + ARS + BSTART.format(id="ts-aa13", g=1) + "arw ts-aa13 'reloaded failed_batch'; L=/tmp/apply-rollback/lock; "
               "F=/tmp/apply-rollback/aa13.fifo; mv $L/id /tmp/w/aa13.id; rm -f $F; mkfifo $F; ln $F $L/id; "
               "( exec 3>$F; touch /tmp/w/aa13.reader; n=0; while [ ! -f /tmp/w/aa13.go ] && [ $n -lt 120 ]; do sleep 1; n=$((n+1)); "
               "done; echo nobody >&3 ) & wp=$!; "
               "( " + REAL_AR + " retire ts-aa13 >/tmp/w/aa13.out 2>&1; echo $? >/tmp/w/aa13.rc ) & rp=$!; "
               "n=0; while [ ! -f /tmp/w/aa13.reader ] && [ $n -lt 30 ]; do sleep 1; n=$((n+1)); done; "
               "if [ -f /tmp/w/aa13.reader ]; then echo hs1=ok; else echo hs1=timeout; kill $wp 2>/dev/null; fi; "
               "rm -f $L/id; mv /tmp/w/aa13.id $L/id; echo blocked=$([ -f /tmp/w/aa13.rc ] || echo 1); "
               "touch /tmp/w/uci-import-fail /tmp/w/mv-fail-restore; " + REAL_AR + " rollback-now ts-aa13 >/dev/null; "
               "arw ts-aa13 'rolled_back rollback_failed rollback_retrying'; rm -f /tmp/w/uci-import-fail /tmp/w/mv-fail-restore; "
               "arl ts-aa13; touch /tmp/w/aa13.go; n=0; while [ ! -f /tmp/w/aa13.rc ] && [ $n -lt 30 ]; do sleep 1; n=$((n+1)); done; "
               "if [ -f /tmp/w/aa13.rc ]; then echo hs2=ok; else echo hs2=timeout; kill $rp 2>/dev/null; fi; wait $rp $wp; "
               "echo rr=$(cat /tmp/w/aa13.rc 2>/dev/null) st=$(ars ts-aa13) "
               "rec=$(ls -A /etc/apply-rollback/ts-aa13 2>/dev/null | tr '\\n' ' ')/; cat /tmp/w/aa13.out; "
               "rm -f /etc/uci-defaults/99-apply-rollback $F", timeout=400)
    rep.check("apply-rollback retire: a rollback that ends while retire passes the lock check is settled (rollback_failed, "
              "with its record)",
              "hs1=ok" in o and "blocked=1" in o and "ts-aa13=rollback_retrying" in o and "hs2=ok" in o and "lockstuck=" not in o
              and "rr=0 st=rollback_failed rec=failed /" in o,
              rd("log")[-600:] + "\n" + o)
    # --- review round 11 (each case reproduced on the code before the fix)
    # AB1 (architecture): a boot restore whose files verified, but whose guard can't be renamed nor its pkgs removed: not settled
    # (rolled_back_at_boot with the hook gone would leave a guard no boot ever clears, refusing its packages for good):
    # rollback_retrying, guard and hook kept, so the next boot restores again and clears it
    fresh3()
    rc, o = sh(SETUP + ARS + BSTART.format(id="ts-ab1", g=1) + "arw ts-ab1 'reloaded failed_batch'; "
               "for f in /tmp/apply-rollback/ts-ab1/timer.pid /tmp/apply-rollback/ts-ab1/worker.pid; do kill -9 $(cat $f) 2>/dev/null; "
               "done; sleep 1; touch /tmp/w/mv-fail-guard /tmp/w/rm-fail-guard /tmp/w/rm-fail-pkgs; " + CUT
               + "rm -f /tmp/w/mv-fail-guard /tmp/w/rm-fail-guard /tmp/w/rm-fail-pkgs; "
               "echo st1=$(ars ts-ab1) g1=$(ls /etc/apply-rollback/ts-ab1/pkgs 2>/dev/null | wc -l) "
               "hook1=$(ls /etc/uci-defaults/99-apply-rollback 2>/dev/null | wc -l) ssid1=$(uci -q get wireless.wl0_1.ssid) "
               "res1=$(ls /tmp/apply-rollback/ts-ab1/restored 2>/dev/null | wc -l); "
               + BSTART.format(id="ts-ab1b", g=0) + "arw ts-ab1b 'reloaded refused_guarded refused_busy failed_batch'; "
               "[ \"$(ars ts-ab1b)\" = reloaded ] && { " + REAL_AR + " rollback-now ts-ab1b >/dev/null; arw ts-ab1b 'rolled_back rollback_failed'; }; "
               + CUT + "echo st2=$(ars ts-ab1) g2=$(ls -d /etc/apply-rollback/ts-ab1 2>/dev/null | wc -l) "
               "hook2=$(ls /etc/uci-defaults/99-apply-rollback 2>/dev/null | wc -l); "
               + BSTART.format(id="ts-ab1c", g=0) + "arw ts-ab1c 'reloaded refused_guarded refused_busy failed_batch'; "
               "[ \"$(ars ts-ab1c)\" = reloaded ] && { " + REAL_AR + " rollback-now ts-ab1c >/dev/null; arw ts-ab1c 'rolled_back rollback_failed'; }; "
               "rm -rf /etc/apply-rollback/ts-ab1 /etc/uci-defaults/99-apply-rollback /tmp/apply-rollback/lock", timeout=500)
    rep.check("apply-rollback boot hook: files restored but the guard not removable: rollback_retrying (restored), guard and "
              "hook kept; the next boot restores again and clears it, and a change of its packages runs again",
              "ts-ab1=reloaded" in o and "st1=rollback_retrying g1=1 hook1=1 ssid1=" in o and "ssid1=B9" not in o and "res1=1" in o
              and "ts-ab1b=refused_guarded" in o and "st2=rolled_back_at_boot g2=0 hook2=0" in o and "ts-ab1c=rolled_back" in o,
              rd("log")[-600:] + "\n" + o)
    # AB2 (apply-rollback.sh abort, minor): abort reverted the staging, then couldn't remove the boot guard (rc 5, the lock
    # let go). An abort run again must not revert again: an edit staged since (by someone else, under no lock of
    # ours) stays
    fresh3()
    rc, o = sh(SETUP + ARS + "touch /tmp/w/claim-stall; ( " + BSTART.format(id="ts-ab2", g=1) + ") >/dev/null 2>&1 & bp=$!; n=0; "
               "while [ ! -f /tmp/w/claim-stalled ] && [ $n -lt 60 ]; do sleep 1; n=$((n+1)); done; ls /tmp/w/claim-stalled; "
               "echo st0=$(ars ts-ab2) g0=$(ls /etc/apply-rollback/ts-ab2/pkgs 2>/dev/null | wc -l); "
               "touch /tmp/w/mv-fail-guard /tmp/w/rm-fail-guard; " + REAL_AR + " abort ts-ab2 >/dev/null 2>&1; echo arc1=$? "
               "lock1=$(cat /tmp/apply-rollback/lock/id 2>/dev/null) st1=$(ars ts-ab2); rm -f /tmp/w/mv-fail-guard /tmp/w/rm-fail-guard; "
               "uci set wireless.wl0_1.ssid=OPER; echo ch1=$(uci changes wireless | grep -c OPER); "
               "touch /tmp/w/claim-go; wait $bp; n=0; while :; do " + REAL_AR + " abort ts-ab2 >/tmp/w/ab2.out 2>&1; a=$?; "
               "[ $a = 3 ] && [ $n -lt 20 ] || break; sleep 1; n=$((n+1)); done; "
               "echo arc2=$a st2=$(ars ts-ab2) ch2=$(uci changes wireless | grep -c OPER) g2=$(ls -d /etc/apply-rollback/ts-ab2 2>/dev/null | wc -l); "
               "cat /tmp/w/ab2.out; uci revert wireless; rm -rf /etc/uci-defaults/99-apply-rollback /tmp/apply-rollback/lock", timeout=500)
    rep.check("apply-rollback abort: run again after its guard removal failed, it doesn't revert a second time (an edit "
              "staged since stays)",
              "claim-stalled" in o and "st0=staged g0=1" in o and "arc1=5 lock1= st1=staged" in o and "ch1=1" in o
              and "arc2=0 st2=refused_aborted ch2=1 g2=0" in o, rd("log")[-600:] + "\n" + o)
    # AB3 (apply-rollback.sh:1427, minor): retire of a rollback_retrying transaction whose record ('failed' = retired)
    # can't be written: not rollback_failed with a record that, after a reboot, reads as a failed boot restore; it fails
    # (rc 5, still rollback_retrying), and run again once it can write, it settles it
    fresh3()
    rc, o = sh(SETUP + ARS + BSTART.format(id="ts-ab3", g=1) + "arw ts-ab3 'reloaded failed_batch'; "
               "touch /tmp/w/uci-import-fail /tmp/w/mv-fail-restore; " + REAL_AR + " rollback-now ts-ab3 >/dev/null; "
               "arw ts-ab3 'rolled_back rollback_failed rollback_retrying'; arl ts-ab3; rm -f /tmp/w/uci-import-fail /tmp/w/mv-fail-restore; "
               "mkdir /etc/apply-rollback/ts-ab3/failed; " + REAL_AR + " retire ts-ab3 >/dev/null 2>&1; echo rr1=$? st1=$(ars ts-ab3); "
               "rmdir /etc/apply-rollback/ts-ab3/failed; " + REAL_AR + " retire ts-ab3 >/dev/null 2>&1; echo rr2=$? st2=$(ars ts-ab3) "
               "rec=$(cat /etc/apply-rollback/ts-ab3/failed 2>/dev/null); " + CUT + REAL_AR + " status ts-ab3 | grep '^boot_guard='; "
               "rm -rf /etc/apply-rollback/ts-ab3 /etc/uci-defaults/99-apply-rollback", timeout=400)
    rep.check("apply-rollback retire: a record it can't write fails the retire (still rollback_retrying); run again it "
              "settles it, and after a reboot the record says retired",
              "ts-ab3=rollback_retrying" in o and "rr1=5 st1=rollback_retrying" in o and "rr2=0 st2=rollback_failed rec=retired" in o
              and "boot_guard=record (retired)" in o and "lockstuck=" not in o, rd("log")[-600:] + "\n" + o)
    # AB4 (ts.sh:1214, major): 'cleanup' with a rollback_failed layout kept (rbfail) and nothing pending: that layout's
    # isolation rules stay (it may run) until 'recovered' or a teardown, and the others go: the failed change took wl1_1's
    # isolation out (the applied layout keeps it) and put wl0_1's in. 'recovered' then takes wl0_1's out
    fresh3()
    rc, o = sh(SETUP + MAN + T60 + RA + ARS + "W=/etc/easymesh-agent/ts/want; sed -i '/^iso wl1_1$/d' $W; "
               "printf 'ap wl0_1 20 2\\niso wl0_1\\n' >> $W; " + M + "reload; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "echo st0=$(ars $i); grep -c '^iso wl1_1' /etc/easymesh-agent/ts/applied; "
               "touch /tmp/w/uci-import-fail /tmp/w/mv-fail-restore; " + REAL_AR + " rollback-now $i >/dev/null; "
               "arw $i 'rolled_back rollback_failed rollback_retrying'; arl $i; rm -f /tmp/w/uci-import-fail /tmp/w/mv-fail-restore; "
               + REAL_AR + " retire $i >/dev/null; " + TS + "status >/dev/null; "
               "echo armed1=$(ls /etc/easymesh-agent/ts/armed.id 2>/dev/null | wc -l) rbf1=$(ls /etc/easymesh-agent/ts/rbfail 2>/dev/null | wc -l); "
               "cp /tmp/w/eb/EM_TS /tmp/w/eb.ab4p; "
               + TS + "cleanup >/dev/null 2>&1; echo crc=$?; cp /tmp/w/eb/EM_TS /tmp/w/eb.ab4a 2>/dev/null || true >/tmp/w/eb.ab4a; "
               + TS + "status | grep '^rollback_failed='; " + TS + "recovered >/dev/null 2>&1; echo rrc=$?; "
               "cp /tmp/w/eb/EM_TS /tmp/w/eb.ab4b 2>/dev/null || true >/tmp/w/eb.ab4b; rm -f /etc/uci-defaults/99-apply-rollback", timeout=500)
    WL1 = lambda n: any(l.startswith("-i wl1_1 ") for l in eb(n))
    rep.check("ts: 'cleanup' keeps a rollback_failed layout's isolation rules and takes the others out (until 'recovered', "
              "which takes those out too)",
              "st0=reloaded" in o and "armed1=0 rbf1=1" in o and WL0("ab4p") and WL1("ab4p") and "crc=0" in o
              and WL0("ab4a") and not WL1("ab4a") and "rollback_failed=ts-" in o and "rrc=0" in o and not WL0("ab4b")
              and "lockstuck=" not in o,
              rd("log")[-800:] + "\nab4p %s\nab4a %s\nab4b %s\n" % (eb("ab4p"), eb("ab4a"), eb("ab4b")) + o)
    # AB5 (independent review): a boot restore that verified, its guard not renamed, and the removal cut short after its
    # backups went: its pkgs went first, so nothing is left to restore without them: rolled_back_at_boot, the leftover
    # directory marked restored (not a failed restore's record, also after a further boot), changes of its packages run,
    # and a later run of the hook removes the leftover
    fresh3()
    rc, o = sh(SETUP + ARS + BSTART.format(id="ts-ab5", g=1) + "arw ts-ab5 'reloaded failed_batch'; "
               "for f in /tmp/apply-rollback/ts-ab5/timer.pid /tmp/apply-rollback/ts-ab5/worker.pid; do kill -9 $(cat $f) 2>/dev/null; "
               "done; sleep 1; touch /tmp/w/mv-fail-guard /tmp/w/rm-partial-guard; " + CUT + "rm -f /tmp/w/mv-fail-guard /tmp/w/rm-partial-guard; "
               "echo st1=$(ars ts-ab5) g1=$(ls -A /etc/apply-rollback/ts-ab5 2>/dev/null | tr '\\n' ' ')/ "
               "f1=$(cat /etc/apply-rollback/ts-ab5/failed 2>/dev/null) hook1=$(ls /etc/uci-defaults/99-apply-rollback 2>/dev/null | wc -l) "
               "ssid1=$(uci -q get wireless.wl0_1.ssid); "
               + BSTART.format(id="ts-ab5b", g=0) + "arw ts-ab5b 'reloaded refused_guarded refused_busy failed_batch'; "
               "[ \"$(ars ts-ab5b)\" = reloaded ] && { " + REAL_AR + " rollback-now ts-ab5b >/dev/null; arw ts-ab5b 'rolled_back rollback_failed'; }; "
               + CUT + REAL_AR + " status ts-ab5 | grep '^state=\\|^boot_guard='; "
               + BSTART.format(id="ts-ab5c", g=1) + "arw ts-ab5c 'reloaded failed_batch'; "
               "for f in /tmp/apply-rollback/ts-ab5c/timer.pid /tmp/apply-rollback/ts-ab5c/worker.pid; do kill -9 $(cat $f) 2>/dev/null; "
               "done; sleep 1; " + CUT + "echo st3=$(ars ts-ab5c) left=$(ls -d /etc/apply-rollback/ts-ab5 /etc/apply-rollback/ts-ab5c 2>/dev/null | wc -l) "
               "hook3=$(ls /etc/uci-defaults/99-apply-rollback 2>/dev/null | wc -l)", timeout=500)
    rep.check("apply-rollback boot hook: a removal cut short after a verified restore leaves nothing that restores: "
              "rolled_back_at_boot, the leftover marked restored (also after a further boot), removed by a later hook run",
              "ts-ab5=reloaded" in o and "st1=rolled_back_at_boot g1=failed / f1=restored hook1=0" in o and "ssid1=B9" not in o
              and "ts-ab5b=rolled_back" in o and "state=rolled_back_at_boot\nboot_guard=record (restored)" in o
              and "st3=rolled_back_at_boot left=0 hook3=0" in o, rd("log")[-800:] + "\n" + o)
    # --- review round 12 (each case reproduced on the code before the fix)
    # AC1 (apply-rollback.sh:630, minor): a boot restore that verified, its guard not renamed, its pkgs removed, the
    # rest of its removal cut short (the backups gone) and its 'restored' record unwritable: the leftover must not read
    # as a failed restore after a further boot. The record comes first: one that can't be written leaves the guard whole
    # (rollback_retrying, restored; the hook kept), and the next boot restores again and clears it
    fresh3()
    rc, o = sh(SETUP + ARS + BSTART.format(id="ts-ac1", g=1) + "arw ts-ac1 'reloaded failed_batch'; "
               "for f in /tmp/apply-rollback/ts-ac1/timer.pid /tmp/apply-rollback/ts-ac1/worker.pid; do kill -9 $(cat $f) 2>/dev/null; "
               "done; sleep 1; mkdir /etc/apply-rollback/ts-ac1/failed; touch /tmp/w/mv-fail-guard /tmp/w/rm-partial-guard; " + CUT
               + "rm -f /tmp/w/mv-fail-guard /tmp/w/rm-partial-guard; "
               "echo st1=$(ars ts-ac1) g1=$(ls -A /etc/apply-rollback/ts-ac1 2>/dev/null | tr '\\n' ' ')/ "
               "hook1=$(ls /etc/uci-defaults/99-apply-rollback 2>/dev/null | wc -l) ssid1=$(uci -q get wireless.wl0_1.ssid) "
               "res1=$(ls /tmp/apply-rollback/ts-ac1/restored 2>/dev/null | wc -l); rmdir /etc/apply-rollback/ts-ac1/failed; "
               + CUT + "echo st2=$(ars ts-ac1) left=$(ls -d /etc/apply-rollback/ts-ac1 2>/dev/null | wc -l) "
               "hook2=$(ls /etc/uci-defaults/99-apply-rollback 2>/dev/null | wc -l); " + REAL_AR + " status ts-ac1 | grep '^boot_guard='; "
               "rm -rf /etc/apply-rollback/ts-ac1 /etc/uci-defaults/99-apply-rollback", timeout=500)
    rep.check("apply-rollback boot hook: a verified restore whose 'restored' record can't be written keeps its guard whole "
              "(rollback_retrying, hook kept); the next boot restores again and clears it",
              "ts-ac1=reloaded" in o and "st1=rollback_retrying g1=failed pkgs wireless.raw / hook1=1" in o and "ssid1=B9" not in o
              and "res1=1" in o and "st2=rolled_back_at_boot left=0 hook2=0" in o, rd("log")[-800:] + "\n" + o)
    # AC5 (round 12, found on a DJA0231): a guard directory that can't be renamed and whose recursive removal empties
    # it before it fails (a mount point): the first fix wrote 'restored' and then removed it with the rest, and the
    # empty directory read as a failed restore after a further boot. The record stays (pkgs and backups go one by one),
    # a later hook run that can't rename it away keeps it, and one that can removes it
    fresh3()
    rc, o = sh(SETUP + ARS + BSTART.format(id="ts-ac5", g=1) + "arw ts-ac5 'reloaded failed_batch'; "
               "for f in /tmp/apply-rollback/ts-ac5/timer.pid /tmp/apply-rollback/ts-ac5/worker.pid; do kill -9 $(cat $f) 2>/dev/null; "
               "done; sleep 1; echo ts-ac5 > /tmp/w/mv-fail-guard-id; echo ts-ac5 > /tmp/w/rm-busy-guard; " + CUT
               + "echo st1=$(ars ts-ac5) g1=$(ls -A /etc/apply-rollback/ts-ac5 2>/dev/null | tr '\\n' ' ')/ "
               "f1=$(cat /etc/apply-rollback/ts-ac5/failed 2>/dev/null) hook1=$(ls /etc/uci-defaults/99-apply-rollback 2>/dev/null | wc -l) "
               "ssid1=$(uci -q get wireless.wl0_1.ssid); " + CUT + REAL_AR + " status ts-ac5 | grep '^state=\\|^boot_guard='; "
               + BSTART.format(id="ts-ac5c", g=1) + "arw ts-ac5c 'reloaded failed_batch'; "
               "for f in /tmp/apply-rollback/ts-ac5c/timer.pid /tmp/apply-rollback/ts-ac5c/worker.pid; do kill -9 $(cat $f) 2>/dev/null; "
               "done; sleep 1; " + CUT + "echo g2=$(ls -A /etc/apply-rollback/ts-ac5 2>/dev/null | tr '\\n' ' ')/ "
               "f2=$(cat /etc/apply-rollback/ts-ac5/failed 2>/dev/null) st2c=$(ars ts-ac5c) c2=$(ls -d /etc/apply-rollback/ts-ac5c 2>/dev/null | wc -l); "
               "rm -f /tmp/w/mv-fail-guard-id /tmp/w/rm-busy-guard; "
               + BSTART.format(id="ts-ac5d", g=1) + "arw ts-ac5d 'reloaded failed_batch'; "
               "for f in /tmp/apply-rollback/ts-ac5d/timer.pid /tmp/apply-rollback/ts-ac5d/worker.pid; do kill -9 $(cat $f) 2>/dev/null; "
               "done; sleep 1; " + CUT + "echo st3=$(ars ts-ac5d) left=$(ls -A /etc/apply-rollback 2>/dev/null | grep -c 'ts-ac5') "
               "hook3=$(ls /etc/uci-defaults/99-apply-rollback 2>/dev/null | wc -l); echo ls3=$(ls -A /etc/apply-rollback 2>/dev/null | tr '\\n' ' '); "
               "rm -f /tmp/w/mv-fail-guard-id /tmp/w/rm-busy-guard", timeout=600)
    rep.check("apply-rollback boot hook: a guard that can't be renamed nor removed whole (a mount point) keeps its "
              "'restored' record: rolled_back_at_boot after a further boot too; removed once a hook run can rename it",
              "ts-ac5=reloaded" in o and "st1=rolled_back_at_boot g1=failed / f1=restored hook1=0" in o and "ssid1=B9" not in o
              and "state=rolled_back_at_boot\nboot_guard=record (restored)" in o and "g2=failed / f2=restored st2c=rolled_back_at_boot c2=0" in o
              and "st3=rolled_back_at_boot left=0 hook3=0" in o, rd("log")[-800:] + "\n" + o)
    # AC2 (ts.sh, major): a Flow Cache flush that fails after the new layout's rules went in: nothing is applied (a flow
    # learned before the rules bypasses them, and a manual confirm may wait up to ts_timeout without a sync); the
    # applied layout's rules alone stay, the flush is kept for the next sync, and the apply after it goes through
    fresh3()
    rc, o = sh(SETUP + MAN + "touch /tmp/w/fc-fail; " + M + "isolate_ap add 1 20 2 wl0_1; rm -f /tmp/w/fc-fail; "
               "echo armed1=$(ls /etc/easymesh-agent/ts/armed.id 2>/dev/null | wc -l) "
               "retry1=$(cat /var/run/easymesh-agent/ts/fc.retry 2>/dev/null | tr '\\n' ' ')/; echo last1=$(cat /etc/easymesh-agent/ts/last); "
               "cp /tmp/w/eb/EM_TS /tmp/w/eb.ac2a; : > /tmp/w/fc.log; " + M + "reload; "
               "echo armed2=$(ls /etc/easymesh-agent/ts/armed.id 2>/dev/null | wc -l) "
               "retry2=$(cat /var/run/easymesh-agent/ts/fc.retry 2>/dev/null | tr '\\n' ' ')/; cp /tmp/w/eb/EM_TS /tmp/w/eb.ac2b; "
               "echo fl2=$(grep -c 'flush --if eth3.20' /tmp/w/fc.log)")
    rep.check("ts: a Flow Cache flush that fails as the new layout's rules go in: nothing applied (the applied layout's "
              "rules alone), the flush kept for the next sync; the next apply flushes and goes through",
              "armed1=0 retry1=eth3.20 wl1_1 /" in o and "last1=failed ts-" in o and "Flow Cache" in o and eb("ac2a") == eb("before")
              and eb("before") and "armed2=1 retry2=/" in o and WL0("ac2b") and re.search(r"fl2=[1-9]", o),
              rd("log")[-1500:] + "\nac2a %s\nac2b %s\n" % (eb("ac2a"), eb("ac2b")) + o)
    # AC6–AC8 (independent review of the first fix, which refused on any failed flush): a flush the new rules don't owe
    # holds nothing up. AC6: a teardown with every flush failing goes through
    fresh3()
    rc, o = sh(SETUP + "touch /tmp/w/fc-fail; " + TS + "teardown; echo tdrc=$?; rm -f /tmp/w/fc-fail; "
               "echo sdir=$(ls -d /etc/easymesh-agent/ts 2>/dev/null | wc -l) vids=$(uci show network | grep -c ts_20); "
               "cp /tmp/w/eb/EM_TS /tmp/w/eb.ac6 2>/dev/null || true > /tmp/w/eb.ac6")
    rep.check("ts: a teardown goes through with every Flow Cache flush failing (it adds no rule)",
              "tdrc=0" in o and "sdir=0 vids=0" in o and not eb("ac6"), rd("log")[-1500:] + "\nac6 %s\n" % eb("ac6") + o)
    # AC7: a change refused on a failed flush is tried again by itself once fcctl works (30 s later), and applied (waited
    # for by both 'applied' and 'last', as in AD2)
    fresh3()
    rc, o = sh(SETUP + "touch /tmp/w/fc-fail; " + M + "isolate_ap add 1 20 2 wl0_1; rm -f /tmp/w/fc-fail; "
               "echo last1=$(cat /etc/easymesh-agent/ts/last); n=0; while { ! cmp -s /etc/easymesh-agent/ts/want /etc/easymesh-agent/ts/applied "
               "|| [ \"$(cut -d' ' -f1 /etc/easymesh-agent/ts/last)\" != confirmed ]; } && [ $n -lt 90 ]; do sleep 1; n=$((n+1)); done; echo n=$n last2=$(cat /etc/easymesh-agent/ts/last); "
               "echo tries=$(cat /var/run/easymesh-agent/ts/fc.tries 2>/dev/null)/; cp /tmp/w/eb/EM_TS /tmp/w/eb.ac7", timeout=300)
    rep.check("ts: a change refused on a failed flush is tried again by itself (30 s later) and applied once fcctl works",
              "(tried again in 30 s)" in o and re.search(r"n=(2[5-9]|[3-8][0-9]) last2=confirmed ", o) and "tries=/" in o
              and WL0("ac7"), rd("log")[-1500:] + "\nac7 %s\n" % eb("ac7") + o)
    # AC8: a change that only takes isolation out (wl1_1 back to the primary) goes through while an earlier flush
    # still fails
    fresh3()
    rc, o = sh(SETUP + "echo eth3.20 > /var/run/easymesh-agent/ts/fc.retry; touch /tmp/w/fc-fail; " + M + "isolate_ap add 1 1 5 wl1_1; "
               "rm -f /tmp/w/fc-fail; echo last=$(cat /etc/easymesh-agent/ts/last); cp /tmp/w/eb/EM_TS /tmp/w/eb.ac8 2>/dev/null || true > /tmp/w/eb.ac8")
    rep.check("ts: a change that only takes isolation out goes through while an earlier Flow Cache flush still fails",
              "last=confirmed " in o and not WL1("ac8"), rd("log")[-1500:] + "\nac8 %s\n" % eb("ac8") + o)
    # AC3 (ts.sh:1221, minor): 'cleanup' with a rollback_failed layout kept, whose removal of another layout's rule
    # ebtables refuses: exit 1 (the rules it kept: the failed layout's, and the refused one), the lock let go; the same
    # cleanup again finishes it
    fresh3()
    rc, o = sh(SETUP + MAN + T60 + RA + ARS + "W=/etc/easymesh-agent/ts/want; sed -i '/^iso wl1_1$/d' $W; "
               "printf 'ap wl0_1 20 2\\niso wl0_1\\n' >> $W; " + M + "reload; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "echo st0=$(ars $i); touch /tmp/w/uci-import-fail /tmp/w/mv-fail-restore; " + REAL_AR + " rollback-now $i >/dev/null; "
               "arw $i 'rolled_back rollback_failed rollback_retrying'; arl $i; rm -f /tmp/w/uci-import-fail /tmp/w/mv-fail-restore; "
               + REAL_AR + " retire $i >/dev/null; " + TS + "status >/dev/null; "
               "echo rbf1=$(ls /etc/easymesh-agent/ts/rbfail 2>/dev/null | wc -l); touch /tmp/w/eb-del-fail; "
               + TS + "cleanup >/dev/null 2>&1; echo crc1=$?; rm -f /tmp/w/eb-del-fail /tmp/w/eb-del-seen; "
               "echo lock1=$(ls -d /var/run/easymesh-agent/ts/lock 2>/dev/null | wc -l); cp /tmp/w/eb/EM_TS /tmp/w/eb.ac3a; "
               + TS + "cleanup >/dev/null 2>&1; echo crc2=$?; cp /tmp/w/eb/EM_TS /tmp/w/eb.ac3b 2>/dev/null || true >/tmp/w/eb.ac3b; "
               + TS + "recovered >/dev/null 2>&1; rm -f /etc/uci-defaults/99-apply-rollback", timeout=500)
    rep.check("ts: 'cleanup' whose removal of a rule ebtables refuses (a rollback_failed layout kept) exits 1 and keeps "
              "that layout's rules; run again it takes the others out",
              "st0=reloaded" in o and "rbf1=1" in o and "crc1=1" in o and "lock1=0" in o and WL0("ac3a") and WL1("ac3a")
              and "crc2=0" in o and WL0("ac3b") and not WL1("ac3b") and "lockstuck=" not in o,
              rd("log")[-800:] + "\nac3a %s\nac3b %s\n" % (eb("ac3a"), eb("ac3b")) + o)
    # AC4 (architecture, minor): a boot hook an older version wrote (2026.12.15's base: it restores, removes the guard
    # unchecked and returns 0) over a guard left by a transaction cut short, then an upgrade (the package's postinst),
    # then a boot whose removal of the guard directory fails: the hook the upgrade left must not leave a guard that no
    # boot clears (changes of its packages refused for good). The postinst puts this version's hook in its place
    open(w("legacy-hook"), "w").write(LEGACY_HOOK)
    open(w("postinst"), "w").write(open(os.path.join(pkg, "postinst")).read())
    fresh3()
    rc, o = sh(SETUP + ARS + BSTART.format(id="ts-ac4", g=1) + "arw ts-ac4 'reloaded failed_batch'; "
               "for f in /tmp/apply-rollback/ts-ac4/timer.pid /tmp/apply-rollback/ts-ac4/worker.pid; do kill -9 $(cat $f) 2>/dev/null; "
               "done; sleep 1; cp /tmp/w/legacy-hook /etc/uci-defaults/99-apply-rollback; "
               "PKG_UPGRADE=1 sh /tmp/w/postinst >/tmp/w/ac4.pi 2>&1; echo pirc=$?; "
               "echo new=$(grep -c '_keep=0' /etc/uci-defaults/99-apply-rollback); touch /tmp/w/rm-fail-guard; " + CUT
               + "rm -f /tmp/w/rm-fail-guard; echo st1=$(ars ts-ac4) g1=$(ls /etc/apply-rollback/ts-ac4/pkgs 2>/dev/null | wc -l) "
               "hook1=$(ls /etc/uci-defaults/99-apply-rollback 2>/dev/null | wc -l) ssid1=$(uci -q get wireless.wl0_1.ssid); "
               + CUT + BSTART.format(id="ts-ac4b", g=0) + "arw ts-ac4b 'reloaded refused_guarded refused_busy failed_batch'; "
               "[ \"$(ars ts-ac4b)\" = reloaded ] && { " + REAL_AR + " rollback-now ts-ac4b >/dev/null; arw ts-ac4b 'rolled_back rollback_failed'; }; "
               "cat /tmp/w/ac4.pi; rm -rf /etc/apply-rollback/ts-ac4 /etc/apply-rollback/.del-* /etc/uci-defaults/99-apply-rollback "
               "/tmp/apply-rollback/lock", timeout=500)
    rep.check("easymesh-agent upgrade: a boot hook an older version wrote is replaced by this version's, so a boot whose "
              "guard removal fails doesn't leave a guard that refuses its packages for good",
              "ts-ac4=reloaded" in o and "pirc=0" in o and "new=1" in o and "st1=rolled_back_at_boot g1=0 hook1=0" in o
              and "ssid1=B9" not in o and "ts-ac4b=rolled_back" in o, rd("log")[-800:] + "\n" + o)
    # --- review round 13 (each case reproduced on the code before the fix)
    # AD1 (apply-rollback.sh:1350, major): a transaction of a helper from before the claim (its worker never checks it),
    # whose worker started and stalls before it writes worker.pid, is aborted by this helper: the abort must not report
    # the transaction given up (exit 0, refused_aborted), since that worker goes on to apply it afterwards. The helper
    # from before the claim is this one with its worker's and its timer's claims renamed (2026.12.15's has neither: its
    # worker and timer never check one, and these are never taken by an abort of this helper) and a stall put before
    # its worker's PID
    leg = open(os.path.join(pkg, "root/usr/lib/easymesh-agent/apply-rollback.sh")).read()
    wstart = 'cmd_worker() {\n\tload_dir "$1"\n'
    assert leg.count('"$DIR/claim"') >= 2 and leg.count('timer.claim"') >= 2 and leg.count(wstart) == 1
    leg = leg.replace('"$DIR/claim"', '"$DIR/nclaim"').replace('timer.claim"', 'timer.nclaim"').replace(
        wstart, wstart + "\ttouch /tmp/w/legacy-stalled; _n=0; while [ ! -f /tmp/w/legacy-go ] && [ $_n -lt 200 ]; do sleep 1; "
        "_n=$((_n + 1)); done\n")
    open(w("legacy-ar.sh"), "w").write(leg)
    fresh3()
    rc, o = sh(SETUP + ARS + "rm -f /tmp/w/legacy-go /tmp/w/legacy-stalled; ( AR_USB_GLOB=/nonexistent/* sh /tmp/w/legacy-ar.sh start "
               "-i ts-ad1 -p wireless -b /tmp/w/b.batch -r /tmp/w/b.reload -t 60 -u none -g 0 >/tmp/w/ad1.out 2>&1 ) & sp=$!; "
               "n=0; while [ ! -f /tmp/w/legacy-stalled ] && [ $n -lt 60 ]; do sleep 1; n=$((n+1)); done; "
               "echo stalled=$(ls /tmp/w/legacy-stalled 2>/dev/null | wc -l) pid=$(ls /tmp/apply-rollback/ts-ad1/worker.pid 2>/dev/null | wc -l); "
               + REAL_AR + " abort ts-ad1 >/tmp/w/ad1.abort 2>&1; echo abrc=$?; echo st1=$(ars ts-ad1); cat /tmp/w/ad1.abort; "
               "touch /tmp/w/legacy-go; arw ts-ad1 'reloaded failed_batch refused_busy failed_arm'; echo v=$(uci -q get wireless.wl0_1.ssid); "
               "[ \"$(ars ts-ad1)\" = reloaded ] && { " + REAL_AR + " rollback-now ts-ad1 >/dev/null; arw ts-ad1 'rolled_back rollback_failed'; }; "
               "arl ts-ad1; wait $sp; rm -f /tmp/w/legacy-go /tmp/w/legacy-stalled", timeout=500)
    rep.check("apply-rollback abort: the worker of a helper from before the claim that started and hasn't written its PID "
              "yet is running (exit 3), not given up: it goes on to apply the transaction",
              "stalled=1 pid=0" in o and "abrc=3" in o and "st1=created" in o and "ts-ad1=reloaded" in o
              and "ts-ad1=rolled_back" in o and "lockstuck=" not in o, rd("log")[-800:] + "\n" + o)
    # AD2 (ts.sh:590, minor): a retry after a failed flush from an earlier episode (refused, then ended by an unchanged
    # apply: wl0_1 asked back into the primary VID) must not reload in a later episode (refused again), nor count
    # against its budget: that one has its own retry, which then applies the change. The order is the test's own, not
    # the clock's (on a loaded host the earlier retry could come due before the later refusal was recorded, and the
    # check passed on the code before the retry token): a 'sleep' in front of the real one holds each retry's 30 s until
    # it is released by number; its process ($PPID there) is gone once it has reloaded or not. AC7 covers the real 30 s
    fresh3()
    open(w("bin/sleep"), "w").write(
        "#!/bin/sh\n[ \"$1\" = 30 ] || exec /bin/sleep \"$@\"\n"
        "echo $PPID >> /tmp/w/held; k=$(grep -n \"^$PPID\\$\" /tmp/w/held | cut -d: -f1); n=0\n"
        "while [ ! -e /tmp/w/release.$k ] && [ $n -lt 380 ]; do /bin/sleep 1; n=$((n+1)); done\n")
    os.chmod(w("bin/sleep"), 0o755)
    rc, o = sh(SETUP + "T=/var/run/easymesh-agent/ts/fc.tries; L=/etc/easymesh-agent/ts/last; rm -f /tmp/w/held /tmp/w/release.*; "
               "held() { n=0; while [ \"$(cat /tmp/w/held 2>/dev/null | wc -l)\" -lt $1 ] && [ $n -lt 60 ]; do sleep 1; n=$((n+1)); done; "
               "echo held$1=$(cat /tmp/w/held 2>/dev/null | wc -l); }; "
               "touch /tmp/w/fc-fail; " + M + "isolate_ap add 1 20 2 wl0_1; echo last1=$(cat $L); held 1; "
               + M + "isolate_ap add 1 1 2 wl0_1; echo last2=$(cut -d' ' -f1 $L) tries2=$(cat $T 2>/dev/null)/; "
               + M + "isolate_ap add 1 20 2 wl0_1; echo last3=$(cat $L); held 2; "
               "n1=$(wc -l < /tmp/w/log); P=$(sed -n 1p /tmp/w/held); touch /tmp/w/release.1; n=0; "
               "while kill -0 $P 2>/dev/null && [ $n -lt 120 ]; do sleep 1; n=$((n+1)); done; kill -0 $P 2>/dev/null || echo gone1=1; "
               "echo early=$(tail -n +$((n1 + 1)) /tmp/w/log | grep -c 'reload: scheduled') tries4=$(cut -d' ' -f1 $T 2>/dev/null)/; "
               "rm -f /tmp/w/fc-fail; touch /tmp/w/release.2; n=0; "
               "while { ! cmp -s /etc/easymesh-agent/ts/want /etc/easymesh-agent/ts/applied || [ \"$(cut -d' ' -f1 $L)\" != confirmed ]; } && [ $n -lt 120 ]; "
               "do sleep 1; n=$((n+1)); done; echo last5=$(cut -d' ' -f1 $L); cp /tmp/w/eb/EM_TS /tmp/w/eb.ad2", timeout=500)
    os.remove(w("bin/sleep"))
    rep.check("ts: an earlier episode's retry after a failed flush doesn't reload in a later one (nor count against its "
              "budget); the later episode's own retry applies the change",
              re.search(r"^last1=failed .*\(tried again in 30 s\)$", o, re.M) and "last2=unchanged tries2=/" in o
              and re.search(r"^last3=failed .*\(tried again in 30 s\)$", o, re.M) and "held1=1" in o and "held2=2" in o
              and "gone1=1" in o and "early=0 tries4=1/" in o and "last5=confirmed" in o and WL0("ad2"),
              rd("log")[-1500:] + "\nad2 %s\n" % eb("ad2") + o)
    # --- review round 28 (reproduced on the code before the fix)
    # AE1 (architecture, major): at a boot the guard's restore fails, its pkgs can't be removed, and the hook can't make
    # the transaction's directory in tmpfs, so its rollback_retrying isn't written anywhere. apply-rollback must still say
    # that the guard owns a restore: ts.sh must not take the files (the change's layout) as confirmed and drop the
    # applied layout's rules. The next boot restores the files, and ts.sh then settles it as rolled back, with the
    # applied layout's rules
    fresh3()
    ne = sh(NET)[1].strip()
    rc, o = sh(SETUP + MAN + T60 + RA + ARS + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "echo st0=$(ars $i); for f in /tmp/apply-rollback/$i/timer.pid /tmp/apply-rollback/$i/worker.pid; do "
               "kill -9 $(cat $f) 2>/dev/null; done; sleep 1; touch /tmp/w/mv-fail-boot-all /tmp/w/rm-fail-pkgs /tmp/w/mkdir-fail-boot; "
               + BOOT + "rm -f /tmp/w/mv-fail-boot-all /tmp/w/rm-fail-pkgs /tmp/w/mkdir-fail-boot; "
               "echo dir1=$(ls -d /tmp/apply-rollback/$i 2>/dev/null | wc -l) g1=$(ls /etc/apply-rollback/$i/pkgs 2>/dev/null | wc -l) "
               "hook1=$(ls /etc/uci-defaults/99-apply-rollback 2>/dev/null | wc -l) net1=$(" + NET + "); "
               + REAL_AR + " status $i 2>&1 | sed -n 's/^/ar1 /p'; " + LASTL + "; cp /tmp/w/eb/EM_TS /tmp/w/eb.ae1; "
               + BOOT + "echo st2=$(ars $i) net2=$(" + NET + "); " + LASTL + "; cp /tmp/w/eb/EM_TS /tmp/w/eb.ae1b; "
               "rm -rf /etc/apply-rollback/$i /etc/uci-defaults/99-apply-rollback", timeout=400)
    rep.check("apply-rollback boot guard: a failed restore whose record can't be made, nor its state in tmpfs: status says "
              "the guard still owns a restore (rollback_retrying), ts.sh keeps both layouts' rules and doesn't take it as "
              "confirmed; the next boot restores it, and ts.sh settles it with the applied layout's rules",
              "st0=reloaded" in o and "dir1=0 g1=1 hook1=1" in o and ne and ("net1=%s\n" % ne) not in o
              and "ar1 state=rollback_retrying" in o and "ar1 boot_guard=armed" in o
              and not re.search(r"^confirmed ", o, re.M) and re.search(r"^rollback_retrying ts-", o, re.M)
              and WL0("ae1") and all(l in eb("ae1") for l in eb("before")) and eb("before")
              and "st2=rolled_back_at_boot" in o and ("net2=%s\n" % ne) in o
              and re.search(r"^rolled_back_at_boot ts-", o, re.M) and all(l in eb("ae1b") for l in eb("before")) and not WL0("ae1b"),
              rd("log")[-400:] + "\nae1 %s\nae1b %s\n" % (eb("ae1"), eb("ae1b")) + o)
    # AE2: the same guard given up by 'retire' before the next boot: rollback_failed (its restore never verified), with
    # the record a failed boot restore leaves; ts.sh reads it as such (both layouts' rules, then the record dropped), and
    # the next boot restores nothing
    fresh3()
    ne = sh(NET)[1].strip()
    rc, o = sh(SETUP + MAN + T60 + RA + ARS + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "for f in /tmp/apply-rollback/$i/timer.pid /tmp/apply-rollback/$i/worker.pid; do kill -9 $(cat $f) 2>/dev/null; "
               "done; sleep 1; touch /tmp/w/mv-fail-boot-all /tmp/w/rm-fail-pkgs /tmp/w/mkdir-fail-boot; "
               + BOOT + "rm -f /tmp/w/mv-fail-boot-all /tmp/w/rm-fail-pkgs /tmp/w/mkdir-fail-boot; "
               "echo dir1=$(ls -d /tmp/apply-rollback/$i 2>/dev/null | wc -l) g1=$(ls /etc/apply-rollback/$i/pkgs 2>/dev/null | wc -l); "
               + REAL_AR + " retire $i 2>&1 | sed -n 's/^/rt /p'; " + REAL_AR + " status $i 2>&1 | sed -n 's/^/ar2 /p'; "
               + LASTL + "; cp /tmp/w/eb/EM_TS /tmp/w/eb.ae2; echo rec=$(ls -d /etc/apply-rollback/$i 2>/dev/null | wc -l); "
               + BOOT + "echo net2=$(" + NET + "); rm -rf /etc/apply-rollback/$i /etc/uci-defaults/99-apply-rollback", timeout=400)
    rep.check("apply-rollback retire: that guard (no record in tmpfs) given up is rollback_failed, with its record; ts.sh "
              "keeps both layouts' rules and drops the record; the next boot restores nothing",
              "dir1=0 g1=1" in o and "rt retired=ts-" in o and "rt state=rollback_failed" in o
              and "ar2 state=rollback_failed" in o and "ar2 boot_guard=record (retired)" in o
              and not re.search(r"^confirmed ", o, re.M) and re.search(r"^rollback_failed ts-", o, re.M)
              and WL0("ae2") and all(l in eb("ae2") for l in eb("before")) and eb("before") and "rec=0" in o
              and ne and re.search(r"^net2=\S", o, re.M) and ("net2=%s\n" % ne) not in o,
              rd("log")[-400:] + "\nae2 %s\n" % eb("ae2") + o)
    # AE3: the boot restore verifies, but the guard can't be renamed nor its pkgs removed (its record says restored), and
    # tmpfs gets nothing: rollback_retrying (restored) until 'retire', which settles it as rolled back
    fresh3()
    ne = sh(NET)[1].strip()
    rc, o = sh(SETUP + MAN + T60 + RA + ARS + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "for f in /tmp/apply-rollback/$i/timer.pid /tmp/apply-rollback/$i/worker.pid; do kill -9 $(cat $f) 2>/dev/null; "
               "done; sleep 1; touch /tmp/w/mv-fail-guard /tmp/w/rm-fail-pkgs /tmp/w/mkdir-fail-boot; "
               + BOOT + "rm -f /tmp/w/mv-fail-guard /tmp/w/rm-fail-pkgs /tmp/w/mkdir-fail-boot; "
               "echo dir1=$(ls -d /tmp/apply-rollback/$i 2>/dev/null | wc -l) g1=$(ls /etc/apply-rollback/$i/pkgs 2>/dev/null | wc -l) "
               "f1=$(cat /etc/apply-rollback/$i/failed 2>/dev/null) net1=$(" + NET + "); "
               + REAL_AR + " status $i 2>&1 | sed -n 's/^/ar1 /p'; " + LASTL + "; "
               + REAL_AR + " retire $i 2>&1 | sed -n 's/^/rt /p'; " + REAL_AR + " status $i 2>&1 | sed -n 's/^/ar2 /p'; "
               "echo g2=$(ls -A /etc/apply-rollback/$i 2>/dev/null | tr '\\n' ' ')/; " + LASTL + "; cp /tmp/w/eb/EM_TS /tmp/w/eb.ae3; "
               + BOOT + "echo g3=$(ls -d /etc/apply-rollback/$i 2>/dev/null | wc -l); "
               "rm -rf /etc/apply-rollback/$i /etc/uci-defaults/99-apply-rollback", timeout=400)
    # (review of the fix: retire keeps the hook's record that the files were restored, so status still says so and ts.sh
    # doesn't have to go by the files, which an edit since may have changed; the next boot's hook removes the record)
    rep.check("apply-rollback retire: a verified boot restore whose guard stays (no record in tmpfs) is rollback_retrying "
              "until 'retire', which keeps the hook's record (rolled_back_at_boot); ts.sh then keeps the applied layout's "
              "rules alone, and the next boot removes the record",
              "dir1=0 g1=1 f1=restored" in o and ne and ("net1=%s\n" % ne) in o and "ar1 state=rollback_retrying" in o
              and re.search(r"^rollback_retrying ts-", o, re.M) and "rt retired=ts-" in o and "rt state=rolled_back_at_boot" in o
              and "ar2 state=rolled_back_at_boot" in o and "g2=failed /" in o and re.search(r"^rolled_back_at_boot ts-", o, re.M)
              and "g3=0" in o and not re.search(r"^confirmed ", o, re.M)
              and all(l in eb("ae3") for l in eb("before")) and eb("before") and not WL0("ae3"),
              rd("log")[-400:] + "\nae3 %s\n" % eb("ae3") + o)
    # AE4 (found on the router in round 28): the boot guard's restore fails (rollback_failed: the files stay as the change
    # made them, wl0_1 out of Guest1), then a teardown: the stock options the failed change moved are put back as well
    # (Guest1's ifname gets wl0_1 again), as after a teardown of a confirmed change
    fresh3()
    rc, o = sh("cp /etc/config/network /tmp/w/ae4.net; cp /etc/config/wireless /tmp/w/ae4.wl; " + SETUP + MAN + T60 + RA
               + ARS + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); echo st0=$(ars $i); "
               "for f in /tmp/apply-rollback/$i/timer.pid /tmp/apply-rollback/$i/worker.pid; do kill -9 $(cat $f) 2>/dev/null; "
               "done; sleep 1; touch /tmp/w/mv-fail-boot-all; " + BOOT + "rm -f /tmp/w/mv-fail-boot-all; "
               "echo st1=$(ars $i) g1=$(uci -q get network.Guest1.ifname)/; " + LASTL + "; " + AUTO + TS + "teardown; echo trc=$?; "
               "n=0; while [ -d /etc/easymesh-agent/ts ] && [ $n -lt 120 ]; do sleep 1; n=$((n+1)); done; "
               "echo g2=$(uci -q get network.Guest1.ifname)/ wn=$(uci -q get wireless.wl0_1.network) ts=$(ls -d /etc/easymesh-agent/ts 2>/dev/null); "
               "cmp -s /etc/config/network /tmp/w/ae4.net && echo net-same; cmp -s /etc/config/wireless /tmp/w/ae4.wl && echo wl-same; "
               "rm -rf /etc/apply-rollback/$i /etc/uci-defaults/99-apply-rollback", timeout=500)
    rep.check("ts: a teardown after a failed boot restore (the change's files stay) puts back the stock options that "
              "change moved (network and wireless as before TS)",
              "st0=reloaded" in o and "st1=rollback_failed g1=/" in o and re.search(r"^rollback_failed ts-", o, re.M)
              and "trc=0" in o and "g2=wl0_1/" in o and "wn=Guest1" in o and "net-same" in o and "wl-same" in o,
              rd("log")[-800:] + "\n" + o)
    # AE4b: the same with 'recovered' first (the order of the run on the router): the record of those options outlives it, and the
    # teardown still puts them back
    fresh3()
    rc, o = sh("cp /etc/config/network /tmp/w/ae4.net; cp /etc/config/wireless /tmp/w/ae4.wl; " + SETUP + MAN + T60 + RA
               + ARS + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "for f in /tmp/apply-rollback/$i/timer.pid /tmp/apply-rollback/$i/worker.pid; do kill -9 $(cat $f) 2>/dev/null; "
               "done; sleep 1; touch /tmp/w/mv-fail-boot-all; " + BOOT + "rm -f /tmp/w/mv-fail-boot-all; " + LASTL + "; "
               + TS + "recovered; echo rrc=$?; " + AUTO + TS + "teardown; echo trc=$?; "
               "n=0; while [ -d /etc/easymesh-agent/ts ] && [ $n -lt 120 ]; do sleep 1; n=$((n+1)); done; "
               "echo g2=$(uci -q get network.Guest1.ifname)/ ts=$(ls -d /etc/easymesh-agent/ts 2>/dev/null); "
               "cmp -s /etc/config/network /tmp/w/ae4.net && echo net-same; cmp -s /etc/config/wireless /tmp/w/ae4.wl && echo wl-same; "
               "rm -rf /etc/apply-rollback/$i /etc/uci-defaults/99-apply-rollback", timeout=500)
    rep.check("ts: 'recovered', then a teardown after a failed boot restore: the stock options the failed change moved are "
              "put back (network and wireless as before TS)",
              re.search(r"^rollback_failed ts-", o, re.M) and "rrc=0" in o and "trc=0" in o and "g2=wl0_1/" in o
              and "net-same" in o and "wl-same" in o, rd("log")[-800:] + "\n" + o)
    # AE5: after that failed boot restore, 'reload' brings the wanted layout up: the stock options where the failed change
    # left them are TS's (not 'changed outside TS'), and the plan confirms that layout. It passed before the fix too: it
    # guards the plan's reading of more than one held value
    fresh3()
    rc, o = sh(SETUP + MAN + T60 + RA + ARS + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "for f in /tmp/apply-rollback/$i/timer.pid /tmp/apply-rollback/$i/worker.pid; do kill -9 $(cat $f) 2>/dev/null; "
               "done; sleep 1; touch /tmp/w/mv-fail-boot-all; " + BOOT + "rm -f /tmp/w/mv-fail-boot-all; " + LASTL + "; "
               + AUTO + M + "reload; n=0; while [ $n -lt 120 ]; do case \"$(cat /etc/easymesh-agent/ts/last)\" in confirmed\\ *|unchanged*|refused*|failed*) break ;; esac; "
               "sleep 1; n=$((n+1)); done; echo last2=$(cat /etc/easymesh-agent/ts/last); "
               "cmp -s /etc/easymesh-agent/ts/want /etc/easymesh-agent/ts/applied && echo applied-is-want; echo wn=$(" + NET + "); "
               + TS + "teardown >/dev/null 2>&1; n=0; while [ -d /etc/easymesh-agent/ts ] && [ $n -lt 120 ]; do sleep 1; n=$((n+1)); done; "
               "rm -rf /etc/apply-rollback/$i /etc/uci-defaults/99-apply-rollback", timeout=500)
    rep.check("ts: 'reload' after a failed boot restore brings the wanted layout up (not refused as changed outside TS)",
              re.search(r"^rollback_failed ts-", o, re.M) and re.search(r"^last2=(confirmed|unchanged)", o, re.M)
              and "applied-is-want" in o and "refused" not in o, rd("log")[-800:] + "\n" + o)
    # AE6 (review of the fix, F1a): the boot restore puts network back but not wireless (rollback_failed): Guest1's ifname
    # is at its pre-TS value, which only the failed change's record held. 'reload' must not refuse it as changed outside
    # TS (that record's value alone was TS's), and brings the wanted layout up
    WAITL = "n=0; while [ $n -lt 120 ]; do case \"$(cat /etc/easymesh-agent/ts/last)\" in confirmed\\ *|unchanged*|refused*|failed*) break ;; esac; sleep 1; n=$((n+1)); done; "
    fresh3()
    rc, o = sh(SETUP + MAN + T60 + RA + ARS + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "for f in /tmp/apply-rollback/$i/timer.pid /tmp/apply-rollback/$i/worker.pid; do kill -9 $(cat $f) 2>/dev/null; "
               "done; sleep 1; touch /tmp/w/mv-fail-boot-wl; " + BOOT + "rm -f /tmp/w/mv-fail-boot-wl; "
               "echo st1=$(ars $i) g1=$(uci -q get network.Guest1.ifname)/ wn1=$(" + NET + "); " + LASTL + "; "
               + AUTO + M + "reload; " + WAITL + "echo last2=$(cat /etc/easymesh-agent/ts/last); "
               "cmp -s /etc/easymesh-agent/ts/want /etc/easymesh-agent/ts/applied && echo applied-is-want; "
               "echo g2=$(uci -q get network.Guest1.ifname)/ wn2=$(" + NET + "); "
               + TS + "teardown >/dev/null 2>&1; n=0; while [ -d /etc/easymesh-agent/ts ] && [ $n -lt 120 ]; do sleep 1; n=$((n+1)); done; "
               "rm -rf /etc/apply-rollback/$i /etc/uci-defaults/99-apply-rollback", timeout=500)
    rep.check("ts: after a boot restore of network alone (rollback_failed), 'reload' isn't refused for an option at its "
              "pre-TS value that only the failed change held, and brings the wanted layout up",
              "st1=rollback_failed g1=wl0_1/ wn1=ts_20" in o and re.search(r"^last2=confirmed", o, re.M) and "applied-is-want" in o
              and "g2=/ wn2=ts_20" in o and "refused" not in o, rd("log")[-800:] + "\n" + o)
    # AE7 (review of the fix, F1b): the failed change's files stay (rollback_failed); a later change takes wl0_1 back to the
    # primary VID (confirmed), so its options are at their pre-TS values again and no confirmed record holds them: a
    # further 'reload' plans nothing and isn't refused
    fresh3()
    rc, o = sh(SETUP + MAN + T60 + RA + ARS + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "for f in /tmp/apply-rollback/$i/timer.pid /tmp/apply-rollback/$i/worker.pid; do kill -9 $(cat $f) 2>/dev/null; "
               "done; sleep 1; touch /tmp/w/mv-fail-boot-all; " + BOOT + "rm -f /tmp/w/mv-fail-boot-all; " + LASTL + "; "
               + AUTO + M + "isolate_ap add 1 1 2 wl0_1; " + WAITL + "echo last2=$(cat /etc/easymesh-agent/ts/last); "
               "echo g2=$(uci -q get network.Guest1.ifname)/ wn2=$(" + NET + "); "
               "rm -f /etc/easymesh-agent/ts/last; " + M + "reload; " + WAITL + "echo last3=$(cat /etc/easymesh-agent/ts/last); "
               + TS + "teardown >/dev/null 2>&1; n=0; while [ -d /etc/easymesh-agent/ts ] && [ $n -lt 120 ]; do sleep 1; n=$((n+1)); done; "
               "rm -rf /etc/apply-rollback/$i /etc/uci-defaults/99-apply-rollback", timeout=500)
    rep.check("ts: after rollback_failed, a later confirmed change that puts the failed change's options back to their "
              "pre-TS values leaves later plans free (not refused as changed outside TS)",
              re.search(r"^rollback_failed ts-", o, re.M) and re.search(r"^last2=confirmed", o, re.M)
              and "g2=wl0_1/ wn2=Guest1" in o and re.search(r"^last3=(unchanged|confirmed)", o, re.M) and "refused" not in o,
              rd("log")[-800:] + "\n" + o)
    # AE8 (review of the fix, F2): a line of the failed change's record cut short by a write (it isn't PKG.SEC.OPT) is
    # skipped: the teardown still runs and puts the options back
    fresh3()
    rc, o = sh("cp /etc/config/network /tmp/w/ae8.net; " + SETUP + MAN + T60 + RA + ARS + M + "isolate_ap add 1 20 2 wl0_1; "
               "i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "for f in /tmp/apply-rollback/$i/timer.pid /tmp/apply-rollback/$i/worker.pid; do kill -9 $(cat $f) 2>/dev/null; "
               "done; sleep 1; touch /tmp/w/mv-fail-boot-all; " + BOOT + "rm -f /tmp/w/mv-fail-boot-all; " + LASTL + "; "
               "F=/etc/easymesh-agent/ts/foreign.rbfail; [ -s $F ] && echo rec=1; { printf 'wireless.wl0'; cat $F; } > $F.x && mv $F.x $F; "
               "head -n 1 $F | tr '\\t' '|'; " + AUTO + TS + "teardown; echo trc=$?; "
               "n=0; while [ -d /etc/easymesh-agent/ts ] && [ $n -lt 120 ]; do sleep 1; n=$((n+1)); done; "
               "echo g2=$(uci -q get network.Guest1.ifname)/ ts=$(ls -d /etc/easymesh-agent/ts 2>/dev/null); "
               "cmp -s /etc/config/network /tmp/w/ae8.net && echo net-same; "
               "rm -rf /etc/apply-rollback/$i /etc/uci-defaults/99-apply-rollback", timeout=500)
    rep.check("ts: a cut line in the failed change's record of held options is skipped; the teardown runs and puts them back",
              "rec=1" in o and re.search(r"^wireless\.wl0[a-z]", o, re.M) and "trc=0" in o and "g2=wl0_1/" in o
              and "net-same" in o, rd("log")[-800:] + "\n" + o)
    # AE9 (round 2 of the review of the fix, R2-1): after rollback_failed, a later change is confirmed (no boot guard
    # left) and puts the failed change's options back to their pre-TS values: they are the operator's again. A GUI edit
    # of one to a third value isn't refused by the next plan, and one to the failed change's value isn't undone
    fresh3()
    rc, o = sh(SETUP + MAN + T60 + RA + ARS + M + "isolate_ap add 1 20 2 wl0_1; i=$(cat /etc/easymesh-agent/ts/armed.id); "
               "for f in /tmp/apply-rollback/$i/timer.pid /tmp/apply-rollback/$i/worker.pid; do kill -9 $(cat $f) 2>/dev/null; "
               "done; sleep 1; touch /tmp/w/mv-fail-boot-all; " + BOOT + "rm -f /tmp/w/mv-fail-boot-all; " + LASTL + "; "
               "F=/etc/easymesh-agent/ts/foreign.rbfail; [ -s $F ] && echo rec1=1; "
               + AUTO + M + "isolate_ap add 1 1 2 wl0_1; " + WAITL + "echo last2=$(cat /etc/easymesh-agent/ts/last); "
               "echo rec2=$(ls $F 2>/dev/null | wc -l); "
               "uci set network.Guest1.ifname='wl0_1 wl0_3'; uci commit network; "
               "rm -f /etc/easymesh-agent/ts/last; " + M + "reload; " + WAITL + "echo last3=$(cat /etc/easymesh-agent/ts/last); "
               "echo g3=$(uci -q get network.Guest1.ifname)/; "
               "uci delete network.Guest1.ifname; uci commit network; "
               "rm -f /etc/easymesh-agent/ts/last; " + M + "reload; " + WAITL + "echo last4=$(cat /etc/easymesh-agent/ts/last); "
               "echo g4=$(uci -q get network.Guest1.ifname)/; "
               + TS + "teardown >/dev/null 2>&1; n=0; while [ -d /etc/easymesh-agent/ts ] && [ $n -lt 120 ]; do sleep 1; n=$((n+1)); done; "
               "rm -rf /etc/apply-rollback/$i /etc/uci-defaults/99-apply-rollback", timeout=600)
    rep.check("ts: once a later change is confirmed over a failed one's files, the failed change's held options are the "
              "operator's again: a GUI edit of one isn't refused or undone by the next plan",
              re.search(r"^rollback_failed ts-", o, re.M) and "rec1=1" in o and re.search(r"^last2=confirmed", o, re.M)
              and "rec2=0" in o and re.search(r"^last3=(unchanged|confirmed)", o, re.M) and "g3=wl0_1 wl0_3/" in o
              and re.search(r"^last4=(unchanged|confirmed)", o, re.M) and "g4=/" in o and "refused" not in o,
              rd("log")[-800:] + "\n" + o)
    for rel in RSHIMS:
        f = p.path(rel)
        os.remove(f)
        if rel in rsaved:
            os.symlink(rsaved[rel], f)
        else:
            os.rename(f + ".real", f)
    for n in SHIMS:
        os.remove(w("bin/" + n))
    fresh3()
    # R10 (apply-rollback.sh:419): the real apply-rollback: a rollback whose reload list can't be read is rollback_failed
    open(p.path("etc/init.d/tsfake"), "w").write("#!/bin/sh\nexit 0\n")
    os.chmod(p.path("etc/init.d/tsfake"), 0o755)
    rc, o = sh(D_RUN.format(i="ts-dnolist", pre="rm -f /tmp/apply-rollback/ts-dnolist/reload; "), timeout=280)
    rep.check("apply-rollback: a rollback whose reload list can't be read ends rollback_failed", "ts-dnolist=rollback_failed" in o, o)
    os.remove(p.path("etc/init.d/tsfake"))
    fresh3()

    # --- GUI edits of the stock options TS holds (11 Nov 2026): tch-gui-unhide's
    # Wi-Fi Networks tab writes wireless.<ssid>.network (and the old/new interfaces' ifname)
    reset_logs()
    rc, o = sh(BURST + "; " + TS + "status")
    g0 = {c: open(p.path("etc/config/" + c), "rb").read() for c in PKGS4}
    rc, o = sh("uci set wireless.wl1_1.network=lan; uci commit wireless; " + TS + "plan; echo rc=$?; " + TS + "reload; "
               + TS + "status | sed -n '/^--- last/,+1p'; echo net=$(uci -q get wireless.wl1_1.network)")
    rep.check("ts plan after a GUI move of the mapped wl1_1 to lan: refused (rc 1), the move is not set back; "
              "reload refused too, network/firewall/dhcp untouched",
              "rc=1" in o and "wireless.wl1_1.network was changed outside TS" in o
              and "set wireless.wl1_1.network" not in o and o.rstrip().endswith("net=lan")
              and all(open(p.path("etc/config/" + c), "rb").read() == g0[c] for c in ("network", "firewall", "dhcp")),
              o + rd("log")[-1500:])
    open(p.path("etc/config/wireless"), "wb").write(g0["wireless"])
    rc, o = sh(TS + "plan")
    rep.check("ts plan: the move put back by hand, the plan is empty again", "changes 0" in o, o)
    rc, o = sh("g=$(uci -q get wireless.wl0_1.network); uci set network.iotw=interface; uci set network.iotw.proto=static; "
               "uci set network.iotw.ipaddr=192.168.77.1; uci set network.iotw.netmask=255.255.255.0; "
               "uci -q delete network.$g.ifname; uci set wireless.wl0_1.network=iotw; uci commit; echo was=$g; " + TS + "plan")
    rep.check("ts plan: a GUI move of an SSID TS never touched (wl0_1 to a new interface) changes nothing "
              "(the plan used to put wl0_1 back into its pre-TS interface's ifname)",
              "changes 0" in o and "was=" in o and "ifname" not in o.split("--- batch", 1)[-1], o)
    open(p.path("etc/config/network"), "wb").write(g0["network"])
    open(p.path("etc/config/wireless"), "wb").write(g0["wireless"])
    reset_logs()
    rc, o = sh("uci set wireless.wl1_1.network=lan; uci commit wireless; " + M + "cleanup; " + M + "keep none; "
               "echo net=$(uci -q get wireless.wl1_1.network); echo lists=$(uci -q show network | grep -c \"ifname='[^']*wl1_1\"); "
               "ls /etc/easymesh-agent/ts 2>&1")
    rep.check("ts teardown after a GUI move of the mapped wl1_1: not refused, the user's network kept, wl1_1 put back "
              "into no interface list, the TS state removed",
              "net=lan" in o and "lists=0" in o and "No such file" in o and "refused" not in rd("log")
              and not os.path.exists(p.path("etc/easymesh-agent/ts")), o + rd("log")[-1500:])
    for c in PKGS4:
        open(p.path("etc/config/" + c), "wb").write(pre[c])
    # the GUI moves the mapped wl1_1 back where it was before TS (its network and that interface's ifname, as the
    # Wi-Fi Networks tab writes them), then TS is torn down: the user's ifname write stays (15 Nov 2026;
    # the teardown used to strip wl1_1 from Guest1_5GHz.ifname, leaving it in no list)
    reset_logs()
    rc, o = sh(BURST + "; g=$(uci -q get network.Guest1_5GHz.ifname); echo during=$g; "
               "uci set wireless.wl1_1.network=Guest1_5GHz; uci set network.Guest1_5GHz.ifname=wl1_1; uci commit; "
               + TS + "plan; echo rc=$?; " + M + "cleanup; " + M + "keep none; "
               "echo net=$(uci -q get wireless.wl1_1.network); echo ifn=$(uci -q get network.Guest1_5GHz.ifname); "
               "ls /etc/easymesh-agent/ts 2>&1")
    rep.check("ts teardown after a GUI move of the mapped wl1_1 back to its pre-TS Guest1_5GHz: refused while TS runs, "
              "then the teardown keeps the user's network and the user's Guest1_5GHz.ifname 'wl1_1'",
              "during=\n" in o and "rc=1" in o and "net=Guest1_5GHz" in o and "ifn=wl1_1\n" in o
              and "No such file" in o and not os.path.exists(p.path("etc/easymesh-agent/ts")), o + rd("log")[-1500:])
    for c in PKGS4:
        open(p.path("etc/config/" + c), "wb").write(pre[c])

    # --- the debounced, detached applier: one transaction for the whole burst
    # Settle 5 s (the default): with 2 s the four-command burst under qemu-arm on a loaded host could outlast the
    # window, so the applier started before the burst returned (15 Nov 2026 suite run, burst-done-at=2694).
    cfg(["ts_settle=5"])
    n0 = rd("ar/calls").count("start ")
    rc, o = sh("export EASYMESH_TS_SYNC=0; " + BURST + "; echo burst-done-at=$(cut -d. -f1 /proc/uptime); "
               "ls /etc/easymesh-agent/ts/last 2>&1; i=0; while [ $i -lt 40 ]; do "
               "grep -qE '^(confirmed|failed|refused)' /etc/easymesh-agent/ts/last 2>/dev/null && break; sleep 1; i=$((i+1)); done; "
               "while [ \"$(cat /var/run/easymesh-agent/ts/gen 2>/dev/null)\" != \"$(cat /var/run/easymesh-agent/ts/done 2>/dev/null)\" ] && [ $i -lt 60 ]; do sleep 1; i=$((i+1)); done; "
               + TS + "status", timeout=120)
    rep.check("ts debounce: the burst (create, keep, reload, isolate_ap) returned before any apply (no 'last' yet) and "
              "became one detached transaction with all four packages",
              "No such file" in o.split("burst-done-at")[1].split("\n")[1] and rd("ar/calls").count("start ") == n0 + 1
              and rd("ar/calls").rstrip().splitlines()[-2].startswith("start pkgs=[network firewall dhcp wireless]")
              and "confirmed" in o, o + rd("ar/calls") + rd("log"))
    sh(TS + "teardown")
    cfg(["ts_settle=5"])

    # --- the real apply-rollback.sh end to end (detached worker and timer, boot guard, the switch VLAN guard)
    reset_logs()
    rc, o = sh("export EASYMESH_TS_AR=/usr/lib/easymesh-agent/apply-rollback.sh AR_USB_GLOB=/nonexistent/*; "
               "uci set easymesh_agent.main.ts_timeout=60; uci commit easymesh_agent; " + BURST + "; " + TS + "status; "
               "for d in /tmp/apply-rollback /tmp/apply-rollback/ts-*; do echo \"mode: $(ls -ldn $d | cut -c1-10)\"; done; "
               "ls /etc/uci-defaults/99-apply-rollback 2>&1; uci changes | wc -l", timeout=280)
    modes = re.findall(r"^mode: (\S+)$", o, re.M)
    rep.check("apply-rollback: /tmp/apply-rollback and each transaction in it are drwx------ (backups hold Wi-Fi keys)",
              len(modes) >= 3 and set(modes) == {"drwx------"}, o)
    rep.check("ts with the real apply-rollback.sh: two transactions confirmed, no boot guard left, no pending changes",
              "confirmed ts-" in o and "No such file" in o and o.strip().endswith("0")
              and open(p.path("etc/config/network"), "rb").read() == gw_files["network"]
              and open(p.path("etc/config/wireless"), "rb").read() == gw_files["wireless"], o + rd("log")[-3000:])
    rc, o = sh("export EASYMESH_TS_AR=/usr/lib/easymesh-agent/apply-rollback.sh AR_USB_GLOB=/nonexistent/*; "
               + M + "cleanup; " + M + "keep none; ls /etc/easymesh-agent/ts 2>&1", timeout=200)
    rep.check("ts with the real apply-rollback.sh: keep none gives the pre-TS files byte for byte, unit 1 out of VLAN mode",
              not files_equal_pre() and "No such file" in o and "1 disable" in rd("sw.state"),
              str(files_equal_pre()) + o + rd("sw.log"))
    # a link (or another user's directory) in the root's place in /tmp (the worker runs the helper copy from there) is
    # moved aside and the root made again
    rc, o = sh("mkdir -p /tmp/evil; ln -s /tmp/evil /tmp/arl; AR_ROOT=/tmp/arl " + REAL_AR + " status ts-x; echo rc=$?; "
               "echo \"root=$([ -L /tmp/arl ] && echo link || echo dir) $(ls -ldn /tmp/arl | cut -c1-10)\"; "
               "echo \"moved=$(ls -d /tmp/arl.unsafe.* | wc -l) evil=$(ls -A /tmp/evil | wc -l)\"; "
               "for d in /tmp/arl.unsafe.*; do [ -L $d/arl ] && echo \"aside=$(ls -ldn $d | cut -c1-10) ${d#/tmp/arl.unsafe.}\"; done")
    rep.check("apply-rollback: a link planted as the root is moved aside (into a new 0700 directory of a random name, "
              "not a name another user can take first), a 0700 directory made, nothing put in the target",
              "rc=2" in o and "root=dir drwx------" in o and "moved=1 evil=0" in o
              and re.search(r"aside=drwx------ [A-Za-z0-9]{6}$", o, re.M), o)
    open(w("rn.batch"), "w").write("rename wireless.wl1_1.ssid=wpa_psk_key\n")
    open(w("ok.batch"), "w").write("rename network.lan.foo=bar\n")
    open(w("q.batch"), "w").write("rename wireless.wl1_1.ssid='wpa_''psk'\n")
    open(w("e.batch"), "w").write("rename wireless.wl1_1.ssid=wpa_k\\ey\n")
    open(w("rn.reload"), "w").write("ubus call network reload\n")
    rc, o = sh(REAL_AR + " check /tmp/w/rn.batch /tmp/w/rn.reload wireless; echo rc=$?; "
               + REAL_AR + " check /tmp/w/q.batch /tmp/w/rn.reload wireless; echo rc=$?; "
               + REAL_AR + " check /tmp/w/e.batch /tmp/w/rn.reload wireless; echo rc=$?; "
               + REAL_AR + " check /tmp/w/ok.batch /tmp/w/rn.reload network; echo rc=$?")
    rep.check("apply-rollback check: rename to a key-like option name refused (rc 2), also through uci quoting or an "
              "escape; an ordinary rename accepted",
              "rename to 'wpa_psk_key' looks like a password or key; refused" in o
              and o.count("rename needs a plain name") == 2 and o.count("rc=2") == 3
              and "check=ok" in o and o.strip().endswith("rc=0"), o)
    rc, o = sh("uci set easymesh_agent.main.ts_timeout=300; uci set easymesh_agent.main.ts_wired=0; uci commit easymesh_agent")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rootfs", required=True)
    ap.add_argument("--pkg", default=os.path.join(REPO, "packages/easymesh-agent"))
    ap.add_argument("--gui-helper", help="tch-gui-unhide's ethernet-vlan_helper.lua (the GUI comparison)")
    a = ap.parse_args()
    rep = pkgroot.Report("easymesh-agent ts")
    run(a.rootfs, a.pkg, rep, a.gui_helper)
    return rep.done()


if __name__ == "__main__":
    sys.exit(main())
