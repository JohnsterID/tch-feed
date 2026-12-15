#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Offline test of packet-steering (receive packet steering for the Ethernet ports and xDSL netdevs).

The package is installed with the stock root's opkg, and its scripts run under the root's BusyBox ash (qemu-arm),
with the stock uci, flock and logger, against a fixture /proc (stat; the bcmsw_rx, bcmxtm_rx and procd threads with
their Cpus_allowed) and a fixture /sys/class/net (the five enet ports, eth1 with two rx queues, ptm0, and netdevs
the package must leave alone: bcmsw, br-lan, wl0, wl1_1, the VLAN eth4.10, wwan0, usb0 and eth5 with a bus device),
through the scripts' PS_* overrides.
- static: control (Architecture all, no Depends, GPL-3.0-or-later), conffiles, scripts executable with SPDX lines,
  no banned tool name, ipk reproducible with exactly its files, modes and control members;
- install: postinst makes the boot link S20 (after the stock S19brcm_kthrd_prios) and starts: the enet ports and
  ptm0 get mask 2 (online 3 minus bcmsw_rx's 1), every other netdev stays 0; status lists them;
- start/stop: values found are written back, also a non-stock one; a queue changed by someone else after start is
  left alone; a second start keeps the first record; masks for an unpinned RX thread (left alone, xDSL still
  steered), no RX thread, one CPU, Cpus_allowed with leading zeros and commas, an explicit mask (and a bad one and
  one naming no online CPU), the LAN-only selection, enabled 0;
- hotplug: nothing before start or after stop; ptm1 added after start gets the mask, its removal drops its records;
  a VLAN, a USB NIC and an unselected port are left alone; an add for a recorded queue keeps the first record;
- upgrade (-1 to a rebuilt -2) keeps the ports steered with the stock values recorded; removal restores them and
  leaves the root as it was; an offline root (image build, --force-postinstall) gets only the boot link;
- MUTANTS: each breaks a rule above and must fail a check.
Usage: run.py --rootfs ROOTFS [--rootfs ROOTFS ...]
"""
import argparse, os, re, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import pkgroot

REPO = pkgroot.REPO
NAME = "packet-steering"
PKG = os.path.join(REPO, "packages", NAME)
VERSION = "2026.11.22-2"
LIB = "lib/functions/packet-steering.sh"
INIT = "etc/init.d/packet-steering"
HOTPLUG = "etc/hotplug.d/net/25-packet-steering"
CONF = "etc/config/packet_steering"
WORD = re.compile(r"\b" + "i" + "da" + r"\b", re.I)   # assembled, so this file does not carry it

FX = "/tmp/w/fx"
ENV = {"PS_PROC": FX + "/proc", "PS_SYSNET": FX + "/net", "PS_STATE": FX + "/state/ps", "PS_LOCKFILE": FX + "/lock"}
NETDEVS = ("eth0 eth1 eth2 eth3 eth4 bcmsw br-lan wl0 wl1_1 eth4.10 ptm0.1 wwan0 usb0 eth5 ptm0 atm_8_35 atm_8_35.2").split()
STEERED = {"eth0/rx-0", "eth1/rx-0", "eth1/rx-1", "eth2/rx-0", "eth3/rx-0", "eth4/rx-0", "ptm0/rx-0", "atm_8_35/rx-0"}
MKFX = r"""
FX=/tmp/w/fx; rm -rf $FX; mkdir -p $FX/proc $FX/net $FX/state
printf 'cpu  1 2 3\ncpu0 1 2 3\ncpu1 1 2 3\nintr 0\n' > $FX/proc/stat
th() { mkdir -p $FX/proc/$1; echo $2 > $FX/proc/$1/comm; printf 'Name:\t%s\nState:\tS\nCpus_allowed:\t%s\nCpus_allowed_list:\t0\n' $2 $3 > $FX/proc/$1/status; }
th 1 procd 3; th 485 bcmxtm_rx 1; th 496 bcmsw_rx 1
nd() { mkdir -p $FX/net/$1/queues/rx-0 $FX/net/$1/queues/tx-0; echo 0 > $FX/net/$1/queues/rx-0/rps_cpus; echo 0 > $FX/net/$1/queues/tx-0/xps_cpus; }
for d in @NETDEVS@; do nd $d; done
mkdir -p $FX/net/eth1/queues/rx-1; echo 0 > $FX/net/eth1/queues/rx-1/rps_cpus
mkdir $FX/net/wwan0/device $FX/net/usb0/device $FX/net/eth5/device
""".replace("@NETDEVS@", " ".join(NETDEVS))
VALS = r"""
echo; for f in $FX/net/*/queues/*/*_cpus; do d=${f#$FX/net/}; echo "VAL ${d%%/*}/${d#*/queues/} $(cat $f)"; done"""
ORIG_CONF = None

# each mutant: (file, old, new); it must make at least one scenario check fail
MUTANTS = {
    "mask = every online CPU": (INIT, "m=$((online & ~rx))", "m=$online"),
    "bus devices not excluded": (LIB, '[ -e "$PS_SYSNET/$1/device" ] && return 1\n', ""),
    "VLANs not excluded": (LIB, "\t*.*) return 1 ;;\n", ""),
    "every apply re-records": (LIB, '[ -e "$s" ] || echo "$cur $mask" >"$s"', 'echo "$cur $mask" >"$s"'),
    "restore ignores a later change": (LIB, '[ $((0x$cur)) -eq $((0x${ours:-0})) ]', 'true'),
    "Cpus_allowed truncated": (LIB, '[ "${#c}" -gt 7 ] && c=${c#"${c%???????}"}', 'c=${c#"${c%?}"}'),
    "commas kept": (LIB, "| tr -d ',')\n\t\tcase", ")\n\t\tcase"),
    "hotplug ignores the selection": (HOTPLUG, '\t\tps_selected "$PS_DEV" || return 0\n', ""),
    "remove keeps records": (HOTPLUG, 'rm -f "$PS_STATE/$PS_DEV".rx-*', ":"),
    "stop leaves the state": (LIB, '\trm -f "$PS_STATE/mask.enet" "$PS_STATE/mask.xtm" "$PS_STATE/devices"\n', ""),
    "enabled ignored": (INIT, 'if [ "${enabled:-1}" != 1 ]; then', "if false; then"),
    "explicit mask not limited to online CPUs": (INIT, "m=$((0x$opt & online))", "m=$((0x$opt))"),
    "unvalidated mask": (INIT, '\t\t*[!0-9a-fA-F]*)\n\t\t\tps_log "mask', '\t\t*[!0-9a-zA-Z]*)\n\t\t\tps_log "mask'),
    "second start without restore": (INIT, '[ -d "$PS_STATE" ] && ps_restore_all\n', ""),
    "xtm uses bcmsw_rx": (INIT, "mx=$(ps_compute xtm bcmxtm_rx", "mx=$(ps_compute xtm bcmsw_rx"),
    "selection ignored at start": (INIT, '\t\tps_selected "$dev" || continue\n', ""),
    "ATM netdev rejected": (LIB, "\tatm_[0-9]*_[0-9]*) set -- \"$1\" xtm ;;\n", ""),
    "enabled 0 checked before the restore": (INIT, '\t[ -d "$PS_STATE" ] && ps_restore_all\n\tenabled=', '\tenabled='),
    "no wait for the rx queues": (HOTPLUG, '\t\t[ -d "$PS_SYSNET/$PS_DEV/queues" ] || sleep 1\n\t\tif [ ! -d "$PS_SYSNET/$PS_DEV/queues" ]; then\n\t\t\tps_log',
                                  '\t\tif false; then\n\t\t\tps_log'),
}


def vals(out):
    return {m.group(1).rsplit("/", 1)[0]: m.group(2) for m in re.finditer(r"^VAL (\S+) (\S*)$", out, re.M)}


def steered(v):
    return {k for k, x in v.items() if k.split("/")[1].startswith("rx-") and x not in ("0", "")}


def scenarios(r, add):
    """The functional checks against an installed package; ADD(label, ok, detail)."""
    def run(script, setup=""):
        rc, o = r.sh(MKFX + setup + "\n" + script + VALS, env=ENV)
        return rc, o, vals(o)

    def conf(lines):
        return "cp /tmp/w/conf.orig /etc/config/packet_steering; " + "".join("uci %s; " % l for l in lines) + \
            "uci commit packet_steering; "

    reset = conf([])
    hp = "(ACTION=%s INTERFACE=%s; . /etc/hotplug.d/net/25-packet-steering); "
    rc, o, v = run(reset + "/etc/init.d/packet-steering start")
    add("start: the enet ports (all rx queues) and ptm0 get 2, nothing else", steered(v) == STEERED and
        all(v[k] == "2" for k in STEERED) and all(v[k] == "0" for k in v if "/tx-" in k), o)
    rc, o, v = run(reset + "/etc/init.d/packet-steering start; /etc/init.d/packet-steering status")
    o = o.split("\nVAL ")[0]
    add("status: masks and the candidate queues", "mask.enet: 2" in o and "mask.xtm: 2" in o and "eth4 rx-0: 2" in o
        and "ptm0 rx-0: 2" in o and "wwan0" not in o and "eth4.10" not in o and "usb0" not in o, o)
    rc, o, v = run(reset + "echo 1 > $FX/net/eth3/queues/rx-0/rps_cpus; /etc/init.d/packet-steering start; "
                   "cat $FX/state/ps/eth3.rx-0; /etc/init.d/packet-steering stop; ls $FX/state")
    add("stop: every queue back to what start found (eth3's 1 included), state removed",
        steered(v) == {"eth3/rx-0"} and v.get("eth3/rx-0") == "1" and "1 2" in o and "ps" not in o.split("VAL")[0].split(), o)
    rc, o, v = run(reset + "/etc/init.d/packet-steering start; echo 3 > $FX/net/eth2/queues/rx-0/rps_cpus; "
                   "/etc/init.d/packet-steering stop")
    add("stop leaves a queue someone else changed after start", steered(v) == {"eth2/rx-0"} and v.get("eth2/rx-0") == "3"
        and "eth2 rx-0: rps_cpus is 3, not ours (2)" in o, o)
    rc, o, v = run(reset + "/etc/init.d/packet-steering start; /etc/init.d/packet-steering start; "
                   "cat $FX/state/ps/eth0.rx-0; /etc/init.d/packet-steering stop")
    add("a second start keeps the stock value recorded", "0 2" in o and not steered(v), o)
    rc, o, v = run(reset + "/etc/init.d/packet-steering start",
                   "th 496 bcmsw_rx 3")
    add("bcmsw_rx unpinned (3): enet ports left alone with a reason, ptm0 and atm_8_35 still 2",
        steered(v) == {"ptm0/rx-0", "atm_8_35/rx-0"} and "bcmsw_rx may run on every online CPU (3)" in o, o)
    rc, o, v = run(reset + "/etc/init.d/packet-steering start", "rm -rf $FX/proc/496")
    add("no bcmsw_rx thread: enet ports left alone", steered(v) == {"ptm0/rx-0", "atm_8_35/rx-0"} and "no bcmsw_rx thread" in o, o)
    rc, o, v = run(reset + "/etc/init.d/packet-steering start", "printf 'cpu  1\\ncpu0 1\\n' > $FX/proc/stat")
    add("one online CPU: nothing steered", not steered(v), o)
    rc, o, v = run(reset + "/etc/init.d/packet-steering start", "th 496 bcmsw_rx 00000000,00000001; th 485 bcmxtm_rx 00000002")
    add("Cpus_allowed with commas and leading zeros: enet 2, xtm (on CPU1) 1",
        all(v.get(k) == "2" for k in STEERED - {"ptm0/rx-0", "atm_8_35/rx-0"}) and v.get("ptm0/rx-0") == "1", o)
    rc, o, v = run(reset + "/etc/init.d/packet-steering start",
                   "printf 'cpu  1\\ncpu0 1\\ncpu1 1\\ncpu2 1\\ncpu3 1\\ncpu4 1\\n' > $FX/proc/stat; th 496 bcmsw_rx 11")
    add("five CPUs, bcmsw_rx on CPUs 0 and 4 (11): enet e", v.get("eth0/rx-0") == "e" and v.get("ptm0/rx-0") == "1e", o)
    rc, o, v = run(reset + "/etc/init.d/packet-steering start; uci add_list packet_steering.global.device='eth[0-3]'; "
                   "uci commit packet_steering; /etc/init.d/packet-steering start; cat $FX/state/ps/eth0.rx-0")
    add("a start after a narrower selection: eth4 and ptm0 back to 0, the LAN ports' stock record kept",
        steered(v) == STEERED - {"eth4/rx-0", "ptm0/rx-0", "atm_8_35/rx-0"} and "\n0 2\n" in "\n" + o, o)
    rc, o, v = run(conf(["set packet_steering.global.mask=2"]) + "/etc/init.d/packet-steering start", "th 496 bcmsw_rx 3")
    add("explicit mask 2 applies even with the thread unpinned", steered(v) == STEERED and v.get("eth0/rx-0") == "2", o)
    rc, o, v = run(conf(["set packet_steering.global.mask=x2"]) + "/etc/init.d/packet-steering start")
    add("mask 'x2' refused", not steered(v) and "mask 'x2' is not a hex CPU mask" in o, o)
    rc, o, v = run(conf(["set packet_steering.global.mask=4"]) + "/etc/init.d/packet-steering start")
    add("mask 4 (no such CPU) refused", not steered(v) and "mask '4' names no online CPU" in o, o)
    rc, o, v = run(conf(["add_list packet_steering.global.device=eth[0-3]"]) + "/etc/init.d/packet-steering start")
    add("selection eth[0-3]: the LAN ports only", steered(v) == {"eth0/rx-0", "eth1/rx-0", "eth1/rx-1", "eth2/rx-0",
                                                                   "eth3/rx-0"}, o)
    rc, o, v = run(conf(["set packet_steering.global.enabled=0"]) + "/etc/init.d/packet-steering start")
    add("enabled 0: nothing", not steered(v) and "disabled" in o, o)
    rc, o, v = run(reset + "/etc/init.d/packet-steering start; uci set packet_steering.global.enabled=0; "
                   "uci commit packet_steering; /etc/init.d/packet-steering start; ls $FX/state")
    add("enabled 0 after a start: the next start writes the stock values back", not steered(v) and "disabled" in o
        and "ps" not in o.split("VAL")[0].split(), o)
    rc, o, v = run(reset + "/etc/init.d/packet-steering start; mkdir -p $FX/net/ptm2; " + hp % ("add", "ptm2"))
    add("hotplug for a netdev still without rx queues: waits, then says so", "ptm2: no rx queues yet" in o, o)
    rc, o, v = run(reset + hp % ("add", "ptm1") + "/etc/init.d/packet-steering start; /etc/init.d/packet-steering stop; "
                   + hp % ("add", "ptm1"), "nd ptm1")
    add("hotplug before start and after stop: nothing", not steered(v), o)
    rc, o, v = run(reset + "/etc/init.d/packet-steering start; nd ptm1; " + hp % ("add", "ptm1") +
                   "ls $FX/state/ps; " + hp % ("remove", "ptm1") + "ls $FX/state/ps; " +
                   "nd eth9.5; nd usb1; mkdir $FX/net/usb1/device; " + hp % ("add", "eth9.5") + hp % ("add", "usb1"))
    lists = o.split("VAL")[0]
    add("hotplug after start: ptm1 gets 2, its removal drops its record; VLAN and USB NIC left alone",
        v.get("ptm1/rx-0") == "2" and lists.count("ptm1.rx-0") == 1 and v.get("eth9.5/rx-0") == "0"
        and v.get("usb1/rx-0") == "0", o)
    rc, o, v = run(conf(["add_list packet_steering.global.device=eth[0-3]"]) + "/etc/init.d/packet-steering start; "
                   + hp % ("add", "eth4") + hp % ("add", "ptm0"))
    add("hotplug honours the selection (eth4, ptm0 not selected)", v.get("eth4/rx-0") == "0" and v.get("ptm0/rx-0") == "0", o)
    rc, o, v = run(reset + "/etc/init.d/packet-steering start; echo 3 > $FX/net/eth0/queues/rx-0/rps_cpus; "
                   + hp % ("add", "eth0") + "cat $FX/state/ps/eth0.rx-0")
    add("hotplug for a recorded queue keeps the first record", v.get("eth0/rx-0") == "2" and "\n0 2\n" in "\n" + o, o)
    r.sh(reset)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rootfs", action="append", required=True)
    a = ap.parse_args()
    rep = pkgroot.Report(NAME)
    ctl = open(os.path.join(PKG, "control")).read()
    rep.check("control: version, Architecture all, no Depends, GPL-3.0-or-later",
              "Version: %s\n" % VERSION in ctl and "Architecture: all\n" in ctl and "Depends:" not in ctl
              and "License: GPL-3.0-or-later\n" in ctl)
    rep.check("conffiles: /etc/config/packet_steering", open(os.path.join(PKG, "conffiles")).read() == "/" + CONF + "\n")
    for f in ("postinst", "prerm", "postrm", "root/" + INIT, "root/" + HOTPLUG, "root/" + LIB, "root/" + CONF):
        p = os.path.join(PKG, f)
        ex = f in ("postinst", "prerm", "postrm", "root/" + INIT)
        rep.check("%s: %s%s" % (f, "executable, " if ex else "", "SPDX GPL-3.0-or-later" if f != "root/" + CONF else "a config"),
                  (os.access(p, os.X_OK) == ex) and (f == "root/" + CONF or
                                                     "# SPDX-License-Identifier: GPL-3.0-or-later\n" in open(p).read()))
    words = []
    for base in (PKG, os.path.dirname(os.path.abspath(__file__))):
        for d, _, fs in os.walk(base):
            for f in fs:
                p = os.path.join(d, f)
                if "/usr/share/licenses/" not in p and not p.endswith(".pyc") and WORD.search(open(p, errors="replace").read()):
                    words.append(os.path.relpath(p, REPO))
    rep.check("no banned tool name in the package or its test", not words, str(words))
    if not all(os.path.isfile(os.path.join(PKG, "root/usr/share/licenses", NAME, n)) for n in pkgroot.licence_names(NAME)):
        rep.check("licence notices staged (scripts/licence-notices.py write)", False)
        return rep.done()

    out = tempfile.mkdtemp(prefix="ps-ipk-")
    ipk = pkgroot.build_ipk(PKG, out)
    ipk2 = pkgroot.build_ipk(PKG, tempfile.mkdtemp(prefix="ps-ipk2-"))
    ipk_up = pkgroot.build_ipk(PKG, tempfile.mkdtemp(prefix="ps-up-"), version="2026.11.22-3")
    rep.check("ipk reproducible and named", os.path.basename(ipk) == "%s_%s_all.ipk" % (NAME, VERSION)
              and pkgroot.sha(ipk) == pkgroot.sha(ipk2))
    members, _, cmembers = pkgroot.ipk_members(ipk)
    files = {k: m.mode for k, m in members.items() if m.isfile()}
    want = {"./" + INIT: 0o755, "./" + HOTPLUG: 0o644, "./" + LIB: 0o644, "./" + CONF: 0o644}
    want.update(pkgroot.licence_members(NAME))
    rep.check("ipk files and modes", files == want, str(files))
    rep.check("control members", cmembers == [".", "./conffiles", "./control", "./postinst", "./postrm", "./prerm"],
              str(cmembers))

    for rootfs in a.rootfs:
        tag = os.path.basename(rootfs.rstrip("/"))
        r = pkgroot.Root(rootfs)
        r.sh("chmod 755 /lib")   # the MR22.1 import has /lib 0775 (MR21.1: 0755); opkg sets 0755 on install
        try:
            r.put(ipk)
            r.put(ipk_up)
            rc, o = r.sh("ls /etc/rc.d/S19brcm_kthrd_prios && command -v flock && command -v uci")
            rep.check("%s: stock S19brcm_kthrd_prios, flock and uci present" % tag, rc == 0, o)
            stock = r.snapshot()
            rc, o = r.sh(MKFX + "/bin/opkg install /tmp/w/" + os.path.basename(ipk) + VALS, env=ENV)
            v = vals(o)
            rep.check("%s: install: accepted, started (enet + ptm0 at 2), status printed" % tag,
                      rc == 0 and steered(v) == STEERED and "mask.enet: 2" in o, o)
            d = pkgroot.diff(stock, r.snapshot())
            wantp = {INIT, HOTPLUG, LIB, CONF, "etc/rc.d/S20packet-steering", "lib/functions", "etc/hotplug.d/net",
                     "etc/init.d", "etc/config", "etc/rc.d"} | pkgroot.licence_paths(NAME)
            added = {k for k, (b, _) in d.items() if b is None}
            changed = {k for k, (b, x) in d.items() if b is not None}
            rep.check("%s: installed files and the S20 boot link only" % tag,
                      added == {INIT, HOTPLUG, LIB, CONF, "etc/rc.d/S20packet-steering"} | (pkgroot.licence_paths(NAME) - set(stock))
                      and changed <= {"etc/rc.d", "etc/init.d", "etc/config", "lib/functions", "etc/hotplug.d/net",
                                      "usr/share/licenses", "usr/share"},
                      str(added) + " " + str(changed))
            r.sh("cp /etc/config/packet_steering /tmp/w/conf.orig")
            res = []
            scenarios(r, lambda l, ok, det: res.append((l, ok, det)))
            for l, ok, det in res:
                rep.check("%s: %s" % (tag, l), ok, det)
            if tag == os.path.basename(a.rootfs[0].rstrip("/")):
                survived = []
                for label, (rel, old, new) in MUTANTS.items():
                    p = r.path(rel)
                    text = open(p).read()
                    if text.count(old) != 1:
                        survived.append(label + " (pattern)")
                        continue
                    open(p, "w").write(text.replace(old, new))
                    mres = []
                    scenarios(r, lambda l, ok, det: mres.append(ok))
                    open(p, "w").write(text)
                    if all(mres):
                        survived.append(label)
                rep.check("%s: all %d mutants fail a check" % (tag, len(MUTANTS)), not survived, str(survived))
            rc, o = r.sh(MKFX + "/etc/init.d/packet-steering start; /etc/init.d/packet-steering disable; /bin/opkg install /tmp/w/" +
                         os.path.basename(ipk_up) + "; /bin/opkg list-installed packet-steering; cat $FX/state/ps/eth4.rx-0; "
                         "ls /etc/rc.d | grep -c packet-steering" + VALS, env=ENV)
            v = vals(o)
            rep.check("%s: upgrade to -3: ports stay steered, stock value recorded, a disabled boot link stays off" % tag,
                      rc == 0 and "packet-steering - 2026.11.22-3" in o and steered(v) == STEERED and "\n0 2\n0\n" in o, o)
            r.sh("/etc/init.d/packet-steering enable")
            rc, o = r.sh("FX=/tmp/w/fx; /bin/opkg remove packet-steering" + VALS, env=ENV)
            v = vals(o)
            rep.check("%s: removal: every queue back to 0, state gone" % tag, rc == 0 and not steered(v)
                      and not os.path.exists(os.path.join(r.work, "fx/state/ps")), o)
            d = pkgroot.diff(stock, r.snapshot())
            rep.check("%s: after removal the root is as before" % tag, not d, str(d))
            rc, o = r.offline_opkg(rootfs, "--force-postinstall install /tmp/w/" + os.path.basename(ipk))
            off = os.path.join(r.work, "off")
            link = os.path.join(off, "etc/rc.d/S20packet-steering")
            rep.check("%s: offline root: installed with the boot link only" % tag,
                      rc == 0 and os.path.islink(link) and os.readlink(link) == "../init.d/packet-steering"
                      and "rps_cpus" not in o, o)
            rc, o = r.offline_opkg(rootfs, "remove packet-steering")
            # opkg 2020 runs no prerm in an offline root, so the boot link stays there, dangling (procd's rcS fails
            # to run it and goes on); an image build never removes a package
            rep.check("%s: offline root: removal takes the files (the boot link stays: no prerm offline)" % tag,
                      rc == 0 and not os.path.exists(os.path.join(off, INIT)) and not os.path.exists(os.path.join(off, LIB)), o)
        finally:
            r.close()
    return rep.done()


if __name__ == "__main__":
    sys.exit(main())
