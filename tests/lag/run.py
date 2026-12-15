#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Offline test of the LAN link aggregation packages (lag, kmod-bonding-bcm, kmod-enet-bond-glue) with the stock
opkg and BusyBox ash (see ../pkgroot.py). Nothing is loaded: the sandbox can't insmod.

- control files: exact kernel pins for the two kmods, licences, Depends chain lag -> glue -> bonding;
- the staged modules are the scripts/build-kmod.py pins with the stock vermagic, and the staged bonding.ko has a
  srcversion the glue accepts; the ipks build reproducibly with the expected files (licence notices included) and
  modes; /etc/config/lag is a conffile;
- install of all three into a stock root: accepted, nothing loaded, lag installed disabled with its S99/K10 links;
  'lag start' with enabled 0 is a no-op; remove of all three: the root is the stock root again;
- kmod-enet-bond-glue refused on a root whose bcm_enet.ko isn't a32522fc or 25956f1f (preinst), nothing installed;
- another kernel: refused by name (opkg's pin) and as three local files in one command (the kmods' preinst), and
  each kmod's own preinst refuses it;
- init script, enabled 1: refuses a missing bridge, a non-LAN member and one member without loading anything; with a
  modelled bridge and members (bwrap /sys tmpfs) it gets to insmod, which the sandbox refuses, and then leaves no
  boot guard; a member that is not a port of the bridge is refused; the boot guard latches: 'boot' with the guard
  present refuses and leaves /etc/lag.failed, which a clean stop (reboot), a later boot, start and restart honour
  until clear_guard; the 120 s timer clears only its own start's guard (token); with insmod modelled to succeed, a
  failed enslave undoes the start (members undeferred, no guard, no member list left); postinst never starts;
- offline root (IPKG_INSTROOT): same files as the live install.
With --structure-only (modules and licence notices not staged), only the package-structure checks run.
Usage: run.py --rootfs ROOTFS [--structure-only]
"""
import argparse, importlib.util, os, re, shutil, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import pkgroot

REPO = pkgroot.REPO
PKGS = os.path.join(REPO, "packages")
NAMES = ("kmod-bonding-bcm", "kmod-enet-bond-glue", "lag")
VERSION = {"kmod-bonding-bcm": "2026.12.14-1", "kmod-enet-bond-glue": "2026.12.14-1", "lag": "2026.11.20-3"}
KO = {"kmod-bonding-bcm": "lib/modules/4.1.52/bonding.ko", "kmod-enet-bond-glue": "lib/modules/4.1.52/enet_bond_glue.ko"}
_spec = importlib.util.spec_from_file_location("build_kmod", os.path.join(REPO, "scripts", "build-kmod.py"))
build_kmod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(build_kmod)
MODULE_PIN = {"kmod-bonding-bcm": build_kmod.BONDING["module_sha256"],
              "kmod-enet-bond-glue": build_kmod.ENET_BOND_GLUE["module_sha256"]}
PIN = "git_gitolite_openwrt__openwrt_broadcom_bcm963xx_5_02L_07_git-tch_bcm5_02L_07patch1-1-dd8ba54e40bfed7fbfc03841eba8fcc5"
PIN_MR22 = "git_gitolite_openwrt__openwrt_broadcom_bcm963xx_5_02L_07_git-tch_bcm5_02L_07patch1-1-7ccab18b461e7dbcd98a4827bd1f494a"
BCM_ENET = "a32522fc7b45763cbc6c9a83b81c6467dbadcfa2f1709f858d572e50206dff7d"
BCM_ENET_MR22 = "25956f1f6c0ed6198689ab03c27acd2e9ef0f795d27bce78ff71a9c00cbb44c1"   # MR22.1: the same code, six build-path strings differ
LAG_FILES = {"etc/init.d/lag": 0o755, "etc/config/lag": 0o644, "etc/hotplug.d/iface/05-lag": 0o644}
FAKE_SYS = ["--tmpfs", "/sys", "--dir", "/sys/class/net/br-lan/bridge", "--dir", "/sys/class/net/eth1",
            "--dir", "/sys/class/net/eth2", "--dir", "/sys/class/net/br-lan/brif/eth1",
            "--dir", "/sys/class/net/br-lan/brif/eth2"]
FAKE_SYS_ETH2_OUT = FAKE_SYS[:-2]   # eth2 is not a port of br-lan


def pkgfile(name, rel):
    return os.path.join(PKGS, name, rel)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rootfs", required=True)
    ap.add_argument("--structure-only", action="store_true")
    a = ap.parse_args()
    rep = pkgroot.Report("lag")
    ctl = {n: open(pkgfile(n, "control")).read() for n in NAMES}
    for n in KO:
        rep.check(n + ": exact kernel pins (MR21.1 or MR22.1)", "Depends: kernel (= %s) | kernel (= %s)" % (PIN, PIN_MR22) in ctl[n])
        rep.check(n + ": License GPL-2.0-only AND GPL-3.0-or-later (the maintainer scripts)", "License: GPL-2.0-only AND GPL-3.0-or-later\n" in ctl[n])
        rep.check(n + ": BUILD.md records the module hash", MODULE_PIN[n] in open(pkgfile(n, "BUILD.md")).read())
    rep.check("glue depends on kmod-bonding-bcm", ", kmod-bonding-bcm\n" in ctl["kmod-enet-bond-glue"])
    rep.check("lag depends on both kmods", "Depends: kmod-bonding-bcm, kmod-enet-bond-glue\n" in ctl["lag"])
    rep.check("lag: License GPL-3.0-or-later, Architecture all",
              "License: GPL-3.0-or-later\n" in ctl["lag"] and "Architecture: all\n" in ctl["lag"])
    rep.check("glue preinst pins bcm_enet a32522fc and 25956f1f",
              'want="%s %s"\n' % (BCM_ENET, BCM_ENET_MR22) in open(pkgfile("kmod-enet-bond-glue", "preinst")).read())
    rep.check("init script pins bcm_enet a32522fc and 25956f1f",
              'BCM_ENET_SHA256="%s %s"\n' % (BCM_ENET, BCM_ENET_MR22) in open(pkgfile("lag", "root/etc/init.d/lag")).read())
    rep.check("/etc/config/lag is a conffile, installed disabled",
              open(pkgfile("lag", "conffiles")).read() == "/etc/config/lag\n"
              and "\toption enabled '0'\n" in open(pkgfile("lag", "root/etc/config/lag")).read())
    post = open(pkgfile("lag", "postinst")).read()
    rep.check("lag postinst never starts the bond (upgrades keep a running one; the guard latch is honoured)",
              not re.search(r"^\s*/etc/init\.d/lag (start|restart|boot)\b", post, re.M), post)
    # netifd member hand-over: defer before enslaving, undefer after releasing,
    # and the hook defers again after a netifd restart
    init = open(pkgfile("lag", "root/etc/init.d/lag")).read()
    hook = open(pkgfile("lag", "root/etc/hotplug.d/iface/05-lag")).read()
    i_def, i_ens = init.find('nd_defer "$m" true'), init.find('echo "+$m" >$SYSNET/bond0/bonding/slaves')
    i_rel, i_und = init.find('echo "-$m" >$SYSNET/bond0/bonding/slaves'), init.find('nd_defer "$m" false')
    rep.check("start defers each member in netifd before enslaving it", 0 < i_def < i_ens, str((i_def, i_ens)))
    rep.check("stop undefers each member after releasing it", 0 < i_rel < i_und, str((i_rel, i_und)))
    # the optional lag-linkwatch add-on: started once bond0 is in the bridge, stopped (and waited for) before any
    # member is released, so its exit-time up report reaches ports that are still bond0's
    i_lws, i_add = init.find('"$LINKWATCH" start'), init.find('brctl addif "$br" bond0 ||')
    i_lwk = init.find('"$LINKWATCH" stop_wait')
    rep.check("start starts lag-linkwatch (when installed) after bond0 is in the bridge", 0 < i_add < i_lws, str((i_add, i_lws)))
    rep.check("stop runs lag-linkwatch stop_wait before releasing any member", 0 < i_lwk < init.find('brctl delif "$br" bond0') < i_rel,
              str((i_lwk, i_rel)))
    rep.check("both calls are guarded by the add-on's presence",
              init.count('[ -x "$LINKWATCH" ] &&') == 3 and 'LINKWATCH=/etc/init.d/lag-linkwatch\n' in init)
    rep.check("stop adds a member to the bridge only when netifd did not",
              '[ -e "$SYSNET/$br/brif/$m" ] || brctl addif "$br" "$m"' in init)
    rep.check("05-lag defers the slaves again before raising them",
              0 < hook.find('set_state "{\\"name\\":\\"$m\\",\\"defer\\":true}"') < hook.find('ifconfig "$m" up'))
    for n in NAMES:
        for f in sorted(os.listdir(os.path.join(PKGS, n))):
            p = pkgfile(n, f)
            if f in ("preinst", "postinst", "prerm", "postrm"):
                rep.check("%s/%s: executable, SPDX GPL-3.0-or-later" % (n, f),
                          os.access(p, os.X_OK) and "# SPDX-License-Identifier: GPL-3.0-or-later\n" in open(p).read())
    staged = all(os.path.isfile(pkgfile(n, "root/" + KO[n])) for n in KO) and all(
        os.path.isfile(pkgfile(n, "root/usr/share/licenses/%s/%s" % (n, f))) for n in NAMES for f in pkgroot.licence_names(n))
    if a.structure_only or not staged:
        rep.check("modules or licence notices not staged: structure checks only (scripts/build-kmod.py --install "
                  "and scripts/licence-notices.py write stage them)", a.structure_only)
        return rep.done()
    for n in KO:
        rep.check(n + ": staged module is the build-kmod.py pin", pkgroot.sha(pkgfile(n, "root/" + KO[n])) == MODULE_PIN[n])
        rep.check(n + ": stock vermagic", b"vermagic=4.1.52 SMP preempt mod_unload ARMv7" in open(pkgfile(n, "root/" + KO[n]), "rb").read())
    # the glue follows 802.3ad state only on a bonding.ko whose srcversion it knows (otherwise carrier only)
    srcv = re.search(rb"srcversion=([0-9A-F]+)\0", open(pkgfile("kmod-bonding-bcm", "root/" + KO["kmod-bonding-bcm"]), "rb").read())
    glue_c = open(pkgfile("kmod-enet-bond-glue", "src/enet_bond_glue.c")).read()
    known = re.search(r"bonding_srcversions\[\] = \{(.*?)\};", glue_c, re.S).group(1)
    rep.check("the staged bonding.ko's srcversion is one the glue accepts",
              bool(srcv) and '"%s"' % srcv.group(1).decode() in known, str(srcv and srcv.group(1)))
    # v2.6: the glue flushes the bond's flows after each map change, by default, through pktflow's exported
    # per-device flush under blog_lock (looked up at run time, so the module has no pktflow import)
    rep.check("glue flushes the flow cache after map changes by default (flush=1)",
              "static int flush = 1;" in glue_c and "flow_flush(flush_due());" in glue_c)
    rep.check("glue flushes once bonding's slave_arr agrees and, after an 802.3ad join, the partner collects (3 s at most)",
              "ready = grp_arr_settled(g);" in glue_c and "ready = grp_partners_collecting(g);" in glue_c
              and "GLUE_AD_STATE_COLLECTING   0x10" in glue_c and "msecs_to_jiffies(3000)" in glue_c)
    # 802.3ad independent control: kmod-bonding-bcm's patch 0002 adds the coupled_control parameter (1 = the old
    # behaviour), the glue accepts that build (above), and lag selects independent control unless configured otherwise
    p2 = open(pkgfile("kmod-bonding-bcm", "patches/0002-bond_3ad-independent-control.patch")).read()
    rep.check("bonding patch 0002: coupled_control parameter, coupled by default, no header change",
              "+static bool coupled_control = true;" in p2 and "+module_param(coupled_control, bool, 0444);" in p2
              and p2.count("\n+++ ") == 1 and "+++ b/drivers/net/bonding/bond_3ad.c" in p2
              and b"parm=coupled_control:" in open(pkgfile("kmod-bonding-bcm", "root/" + KO["kmod-bonding-bcm"]), "rb").read())
    p3 = open(pkgfile("kmod-bonding-bcm", "patches/0003-bond_3ad-slave-array-update-on-reenable.patch")).read()
    rep.check("bonding patch 0003: bond_3ad.c only", p3.count("\n+++ ") == 1 and "+++ b/drivers/net/bonding/bond_3ad.c" in p3
              and "+\t\t\t\t\t*update_slave_arr = true;" in p3)
    rep.check("lag: coupled_control 0 in the default config, validated and given to bonding.ko at load",
              "\toption coupled_control '0'\n" in open(pkgfile("lag", "root/etc/config/lag")).read()
              and 'config_get cc bond0 coupled_control 0' in init and 'log "coupled_control must be 0 or 1"' in init
              and 'insmod $MODS/bonding.ko max_bonds=0 coupled_control="$cc"' in init)
    rep.check("glue takes pktflow's flush by name under blog_lock",
              '__symbol_get(FC_FLUSH_DEV_SYM)' in glue_c and "blog_lock();\n\t\tfn(bd);\n\t\tblog_unlock();" in glue_c)

    out = tempfile.mkdtemp(prefix="lag-ipk-")
    ipks = {}
    for n in NAMES:
        ipks[n] = pkgroot.build_ipk(os.path.join(PKGS, n), out)
        arch = "all" if n == "lag" else "arm_cortex-a9"
        rep.check(n + ": ipk reproducible and named", os.path.basename(ipks[n]) == "%s_%s_%s.ipk" % (n, VERSION[n], arch))
        members, _, cmembers = pkgroot.ipk_members(ipks[n])
        files = {k: m.mode for k, m in members.items() if m.isfile()}
        want = {"./" + KO[n]: 0o644} if n in KO else {"./" + k: v for k, v in LAG_FILES.items()}
        want.update(pkgroot.licence_members(n))
        rep.check(n + ": ipk files and modes", files == want, str(files))
        wantc = {"kmod-bonding-bcm": [".", "./control", "./postinst", "./postrm", "./preinst", "./prerm"],
                 "kmod-enet-bond-glue": [".", "./control", "./postinst", "./postrm", "./preinst", "./prerm"],
                 "lag": [".", "./conffiles", "./control", "./postinst", "./postrm", "./prerm"]}[n]
        rep.check(n + ": control members", cmembers == wantc, str(cmembers))
    names = " ".join("/tmp/w/" + os.path.basename(ipks[n]) for n in NAMES)

    r = pkgroot.Root(a.rootfs)
    r.sh("chmod 755 /lib")   # the MR22.1 import has /lib 0775 (MR21.1: 0755); opkg sets 0755 on install
    try:
        for n in NAMES:
            r.put(ipks[n])
        base = r.snapshot()
        rc, o = r.opkg("install " + names)
        rep.check("install of all three: accepted, nothing loaded, lag disabled",
                  rc == 0 and "kmod-bonding-bcm: installed, NOT loaded" in o and "kmod-enet-bond-glue: installed, NOT loaded" in o
                  and "lag: installed, disabled" in o, o)
        d = pkgroot.diff(base, r.snapshot())
        want = set(KO.values()) | set(LAG_FILES) | {"etc/rc.d/S99lag", "etc/rc.d/K10lag"}
        for n in NAMES:
            want |= pkgroot.licence_paths(n)
        rep.check("installed files and boot links only", set(d) == want, str(set(d) ^ want))
        live_diff = d
        rc, o = r.sh("/etc/init.d/lag start; echo rc=$?; ls /etc/lag.attempt 2>&1")
        rep.check("lag start with enabled 0: no-op", "rc=0" in o and "No such file" in o, o)
        rc, o = r.sh("/etc/init.d/lag status")
        rep.check("lag status without a bond", rc == 0 and "no bond0" in o, o)
        rc, o = r.opkg("remove lag kmod-enet-bond-glue kmod-bonding-bcm")
        rep.check("remove of all three: root is stock again", rc == 0 and pkgroot.diff(base, r.snapshot()) == {},
                  o + str(pkgroot.diff(base, r.snapshot())))
    finally:
        r.close()

    r = pkgroot.Root(a.rootfs)
    r.sh("chmod 755 /lib")   # the MR22.1 import has /lib 0775 (MR21.1: 0755); opkg sets 0755 on install
    try:
        for n in NAMES:
            r.put(ipks[n])
        r.sh("echo x >> /lib/modules/4.1.52/bcm_enet.ko")
        before = r.snapshot()
        rc, o = r.opkg("install /tmp/w/" + os.path.basename(ipks["kmod-bonding-bcm"]) + " /tmp/w/" + os.path.basename(ipks["kmod-enet-bond-glue"]))
        rep.check("glue refused on another bcm_enet.ko (preinst), nothing of it installed",
                  "is not a supported build (a32522fc MR21.1, 25956f1f MR22.1); not installed" in o and not os.path.exists(r.path(KO["kmod-enet-bond-glue"])), o)
        r.opkg("remove kmod-enet-bond-glue kmod-bonding-bcm")
        rc, o = r.opkg("install " + names)
        rep.check("lag refused without its glue", rc != 0 and not os.path.exists(r.path("etc/init.d/lag")), o)
        r.opkg("remove lag kmod-enet-bond-glue kmod-bonding-bcm")
        rep.check("after the refusals the root is as before", pkgroot.diff(before, r.snapshot()) == {},
                  str(pkgroot.diff(before, r.snapshot())))
        r.sh("sed -i -e 's/dd8ba54e40bfed7fbfc03841eba8fcc5/00000000000000000000000000000000/' "
             "-e 's/7ccab18b461e7dbcd98a4827bd1f494a/00000000000000000000000000000000/' /usr/lib/opkg/status")
        rc, o = r.opkg("install /tmp/w/" + os.path.basename(ipks["kmod-bonding-bcm"]))
        rep.check("refused: another kernel build (Depends pin)", rc != 0 and "Cannot satisfy" in o, o)
        before = r.snapshot()
        rc, o = r.opkg("install " + names)
        # opkg prints "Cannot satisfy" and exits non-zero even when it then installs the kmods (the gap), so only
        # the preinst's refusal and the absent files count
        rep.check("another kernel, the three as local files in one command: refused by kmod-bonding-bcm's preinst, "
                  "no module and no lag installed",
                  "kmod-bonding-bcm: refused: the installed kernel package" in o
                  and not any(os.path.exists(r.path(k)) for k in KO.values()) and not os.path.exists(r.path("etc/init.d/lag")), o)
        r.opkg("remove lag kmod-enet-bond-glue kmod-bonding-bcm")
        r.put(pkgfile("kmod-bonding-bcm", "preinst"), "bonding.preinst")
        rc, o = r.sh("sh /tmp/w/bonding.preinst install; echo rc=$?")
        rep.check("kmod-bonding-bcm: its own preinst on another kernel: refused",
                  "rc=1" in o and "kmod-bonding-bcm: refused: the installed kernel package" in o, o)
        # the glue's preinst: bcm_enet.ko is still the edited one (above), so the kernel message shows that the kernel
        # is checked first; with the stock status the bcm_enet.ko check refuses
        r.put(pkgfile("kmod-enet-bond-glue", "preinst"), "glue.preinst")
        rc, o = r.sh("sh /tmp/w/glue.preinst install; echo rc=$?")
        rep.check("kmod-enet-bond-glue: its own preinst, another kernel and another bcm_enet.ko: the kernel refusal first",
                  "rc=1" in o and "kmod-enet-bond-glue: refused: the installed kernel package" in o
                  and "not a supported build" not in o, o)
        shutil.copyfile(os.path.join(a.rootfs, "usr/lib/opkg/status"), r.path("usr/lib/opkg/status"))
        rc, o = r.sh("sh /tmp/w/glue.preinst install; echo rc=$?")
        rep.check("kmod-enet-bond-glue: its own preinst, stock kernel and another bcm_enet.ko: the bcm_enet refusal",
                  "rc=1" in o and "is not a supported build" in o and "installed kernel package" not in o, o)
        rc, o = r.sh("IPKG_INSTROOT=/tmp/w/none sh /tmp/w/glue.preinst install; echo rc=$?")
        rep.check("kmod-enet-bond-glue: its own preinst in an offline root without a status file: refused",
                  "rc=1" in o and "refused: the installed kernel package (none)" in o, o)
        r.sh("sed -i -e 's/dd8ba54e40bfed7fbfc03841eba8fcc5/00000000000000000000000000000000/' "
             "-e 's/7ccab18b461e7dbcd98a4827bd1f494a/00000000000000000000000000000000/' /usr/lib/opkg/status")
        rep.check("after the kernel refusals the root is as before", pkgroot.diff(before, r.snapshot()) == {},
                  str(pkgroot.diff(before, r.snapshot())))
    finally:
        r.close()

    r = pkgroot.Root(a.rootfs)
    r.sh("chmod 755 /lib")   # the MR22.1 import has /lib 0775 (MR21.1: 0755); opkg sets 0755 on install
    try:
        for n in NAMES:
            r.put(ipks[n])
        rc, o = r.opkg("install " + names)
        r.sh("uci set lag.global.enabled=1; uci commit lag")
        rc, o = r.opkg("install --force-reinstall /tmp/w/" + os.path.basename(ipks["lag"]))
        rep.check("enabled, reinstall: postinst starts nothing and says so",
                  rc == 0 and "bond0 not running" in o and "bridge br-lan missing" not in o, o)
        rc, o = r.sh("/etc/init.d/lag start; echo rc=$?; ls /etc/lag.attempt 2>&1")
        rep.check("enabled, no bridge: refused before loading anything", "bridge br-lan missing" in o and "rc=1" in o
                  and "No such file" in o, o)
        rc, o = r.sh("uci del_list lag.bond0.member=eth2; uci add_list lag.bond0.member=wl0; uci commit lag; "
                     "/etc/init.d/lag start; echo rc=$?", extra=FAKE_SYS + ["--dir", "/sys/class/net/wl0"])
        rep.check("enabled, a Wi-Fi member: refused", "member wl0 is not an SF2 LAN port" in o and "rc=1" in o, o)
        rc, o = r.sh("uci del_list lag.bond0.member=wl0; uci commit lag; /etc/init.d/lag start; echo rc=$?", extra=FAKE_SYS)
        rep.check("enabled, one member: refused", "needs at least two members" in o and "rc=1" in o, o)
        rc, o = r.sh("uci add_list lag.bond0.member=eth2; uci set lag.bond0.coupled_control=2; uci commit lag; "
                     "/etc/init.d/lag start; echo rc=$?; ls /etc/lag.attempt 2>&1; "
                     "uci delete lag.bond0.coupled_control; uci commit lag", extra=FAKE_SYS)
        rep.check("enabled, coupled_control 2: refused before loading anything",
                  "coupled_control must be 0 or 1" in o and "rc=1" in o and "No such file" in o and "insmod" not in o, o)
        rc, o = r.sh("/etc/init.d/lag start; echo rc=$?; "
                     "ls /etc/lag.attempt 2>&1", extra=FAKE_SYS)
        rep.check("enabled, modelled bridge: gets to insmod (refused in the sandbox) and leaves no boot guard",
                  "insmod bonding failed" in o and "rc=1" in o and "No such file" in o, o)
        open(r.path("/bin/ubus"), "w").write('#!/bin/sh\necho "ubus $*" >> /tmp/w/rec.ubus\n')
        os.chmod(r.path("/bin/ubus"), 0o755)
        rc, o = r.sh("eval \"$(grep '^nd_defer()' /etc/init.d/lag)\"; nd_defer eth1 true; nd_defer eth2 false; cat /tmp/w/rec.ubus")
        rep.check("nd_defer sends netifd's set_state with a JSON boolean",
                  'ubus call network.device set_state {"name":"eth1","defer":true}' in o
                  and 'ubus call network.device set_state {"name":"eth2","defer":false}' in o, o)
        rc, o = r.sh("/etc/init.d/lag start; echo rc=$?; ls /etc/lag.attempt 2>&1", extra=FAKE_SYS_ETH2_OUT)
        rep.check("enabled, a member outside the bridge: refused before loading anything",
                  "member eth2 is not a port of br-lan" in o and "rc=1" in o and "No such file" in o, o)
        rc, o = r.sh("date +%s > /etc/lag.attempt; /etc/init.d/lag boot; echo rc=$?; ls /etc/lag.attempt /etc/lag.failed 2>&1",
                     extra=FAKE_SYS)
        rep.check("boot with the guard present: refuses to start and latches (/etc/lag.failed)",
                  "previous start did not complete" in o and "LAG stays off" in o and "rc=1" in o
                  and "/etc/lag.attempt: No such file" in o and re.search(r"^/etc/lag\.failed$", o, re.M), o)
        rc, o = r.sh("/etc/init.d/lag stop; /etc/init.d/lag boot; echo rc=$?", extra=FAKE_SYS)
        rep.check("latched: a clean stop (reboot) and the next boot still refuse", "LAG stays off" in o and "rc=1" in o, o)
        rc, o = r.sh("/etc/init.d/lag start; echo rc=$?; /etc/init.d/lag restart; echo rc=$?; /etc/init.d/lag status",
                     extra=FAKE_SYS)
        rep.check("latched: start and restart refuse; status says so", o.count("LAG stays off") == 2
                  and o.count("rc=1") == 2 and "LAG off: /etc/lag.failed present" in o, o)
        rc, o = r.sh("/etc/init.d/lag clear_guard; ls /etc/lag.attempt /etc/lag.failed 2>&1; "
                     "/etc/init.d/lag start; echo rc=$?", extra=FAKE_SYS)
        rep.check("clear_guard removes both files; start gets to insmod again", o.count("No such file") == 2
                  and "insmod bonding failed" in o and "LAG stays off" not in o, o)
        rc, o = r.sh("echo 100.7 > /etc/lag.attempt; /etc/init.d/lag boot_ok 200.9; cat /etc/lag.attempt; "
                     "/etc/init.d/lag boot_ok 100.7; ls /etc/lag.attempt 2>&1; "
                     "echo 300.1 > /etc/lag.attempt; /etc/init.d/lag boot_ok; ls /etc/lag.attempt 2>&1")
        rep.check("boot_ok: an earlier start's timer leaves the guard alone; its own token or no token clears it",
                  o.splitlines()[0] == "100.7" and o.count("No such file") == 2, o)
        os.remove(r.path("/sbin/insmod")) if os.path.lexists(r.path("/sbin/insmod")) else None
        open(r.path("/sbin/insmod"), "w").write('#!/bin/sh\necho "insmod $*" >> /tmp/w/rec.insmod\n')
        os.chmod(r.path("/sbin/insmod"), 0o755)
        r.sh(": > /tmp/w/rec.ubus")
        # bonding's load-time parameter: an option left out means independent control (0); 1 is passed as set; a
        # bonding.ko already loaded with the other value (modelled parameter file) is reported
        rc, o = r.sh("/etc/init.d/lag start >/dev/null 2>&1; uci set lag.bond0.coupled_control=1; "
                     "/etc/init.d/lag start >/dev/null 2>&1; uci revert lag; grep bonding.ko /tmp/w/rec.insmod; "
                     ": > /tmp/w/rec.ubus; : > /tmp/w/rec.insmod", extra=FAKE_SYS)
        rep.check("insmod modelled: coupled_control given to bonding.ko at load (0 by default, 1 when set)",
                  o.split("\n")[:2] == ["insmod /lib/modules/4.1.52/bonding.ko max_bonds=0 coupled_control=0",
                                        "insmod /lib/modules/4.1.52/bonding.ko max_bonds=0 coupled_control=1"], o)
        open(os.path.join(r.work, "cc"), "w").write("Y\n")
        ccsys = FAKE_SYS + ["--dir", "/sys/module/bonding/parameters",
                            "--bind", os.path.join(r.work, "cc"), "/sys/module/bonding/parameters/coupled_control"]
        rc, o = r.sh("/etc/init.d/lag start 2>&1; : > /tmp/w/rec.ubus; : > /tmp/w/rec.insmod", extra=ccsys)
        rep.check("a bonding.ko loaded with the other coupled_control value is reported",
                  "bonding.ko is loaded with coupled_control=1; bond0 uses coupled control" in o, o)
        # with a stub add-on installed, the failed start's undo stops it (stop_wait) and never starts it
        open(r.path("/etc/init.d/lag-linkwatch"), "w").write('#!/bin/sh\necho "linkwatch $1" >> /tmp/w/rec.lw\n')
        os.chmod(r.path("/etc/init.d/lag-linkwatch"), 0o755)
        rc, o = r.sh("/etc/init.d/lag start; echo rc=$?; ls /etc/lag.attempt /var/run/lag.members 2>&1; "
                     "cat /tmp/w/rec.insmod /tmp/w/rec.ubus", extra=FAKE_SYS)
        rc2, lw = r.sh("cat /tmp/w/rec.lw; rm -f /tmp/w/rec.lw /etc/init.d/lag-linkwatch")
        rep.check("add-on installed, failed start: its undo runs lag-linkwatch stop_wait and never starts it",
                  lw.split() == ["linkwatch", "stop_wait"], lw)
        und = [ln for ln in o.splitlines() if ln.startswith("ubus call network.device set_state")]
        rep.check("insmod modelled, enslave fails: the start undoes itself (members undeferred, no guard, no list)",
                  "enslave eth1 failed" in o and "start failed; undoing it" in o and "rc=1" in o
                  and o.count("No such file") == 2 and "insmod /lib/modules/4.1.52/enet_bond_glue.ko" in o
                  and und == ['ubus call network.device set_state {"name":"eth1","defer":true}',
                              'ubus call network.device set_state {"name":"eth1","defer":false}',
                              'ubus call network.device set_state {"name":"eth2","defer":false}'], o)
        if n == "lag":
            # a start that completes (bonding's sysfs modelled as plain files; brctl, ifconfig and fcctl stubbed) with a
            # stub add-on whose stop_wait takes 1 s: the start calls it after bond0 is in the bridge, the stop waits
            # for it before taking bond0 out of the bridge and releasing the members
            for tool in ("brctl", "ifconfig", "fcctl"):
                r.write("stub-" + tool, '#!/bin/sh\necho "%s $*" >> /tmp/w/rec.order\n' % tool, 0o755)
                if os.path.lexists(r.path("/usr/sbin/" + tool)):
                    os.remove(r.path("/usr/sbin/" + tool))
                shutil.copy(os.path.join(r.work, "stub-" + tool), r.path("/usr/sbin/" + tool))
            open(r.path("/etc/init.d/lag-linkwatch"), "w").write(
                '#!/bin/sh\ncase "$1" in start) echo "lw start" >> /tmp/w/rec.order ;; '
                'stop_wait) sleep 1; echo "lw stopped" >> /tmp/w/rec.order ;; esac\n')
            os.chmod(r.path("/etc/init.d/lag-linkwatch"), 0o755)
            # insmod of the glue makes bond0's sysfs appear (after start's "bond0 already exists" check), as the
            # real modules would once 'echo +bond0' runs
            open(r.path("/sbin/insmod"), "w").write('#!/bin/sh\necho "insmod $*" >> /tmp/w/rec.insmod\n'
                                                    'case "$*" in *enet_bond_glue*) mkdir -p /sys/class/net/bond0/bonding ;; esac\n')
            bondsys = FAKE_SYS
            rc, o = r.sh(": > /tmp/w/rec.order; /etc/init.d/lag start; echo rc=$?; /etc/init.d/lag stop; echo rc=$?; "
                         "cat /tmp/w/rec.order", extra=bondsys)
            order = [ln for ln in o.splitlines() if ln.startswith(("lw ", "brctl "))]
            def at(x):
                return order.index(x) if x in order else -1
            rep.check("modelled start completes and calls the add-on after bond0 is in the bridge",
                      "bond0 up:" in o and o.count("rc=0") == 2 and 0 <= at("brctl addif br-lan bond0") < at("lw start"), o)
            rep.check("modelled stop waits for the add-on's stop_wait before taking bond0 out and releasing members",
                      0 <= at("lw stopped") < at("brctl delif br-lan bond0"), str(order))
            os.remove(r.path("/etc/init.d/lag-linkwatch"))
            rc, o = r.sh(": > /tmp/w/rec.order; /etc/init.d/lag start; echo rc=$?; /etc/init.d/lag status; "
                         "/etc/init.d/lag stop; echo rc=$?", extra=bondsys)
            open(r.path("/sbin/insmod"), "w").write('#!/bin/sh\necho "insmod $*" >> /tmp/w/rec.insmod\n')
            rep.check("without the add-on: the same start and stop, no lag-linkwatch line",
                      o.count("rc=0") == 2 and "lag-linkwatch" not in o, o)
        rc, o = r.sh("cp /lib/modules/4.1.52/bcm_enet.ko /tmp/w/enet.keep; echo x >> /lib/modules/4.1.52/bcm_enet.ko; "
                     "/etc/init.d/lag start; echo rc=$?; ls /etc/lag.attempt 2>&1; "
                     "cp /tmp/w/enet.keep /lib/modules/4.1.52/bcm_enet.ko", extra=FAKE_SYS)
        rep.check("enabled, another bcm_enet.ko: refused before loading anything, no boot guard",
                  "is not a supported build (a32522fc, 25956f1f); not starting" in o and "rc=1" in o
                  and "No such file" in o, o)
    finally:
        r.close()

    r = pkgroot.Root(a.rootfs)
    r.sh("chmod 755 /lib")   # the MR22.1 import has /lib 0775 (MR21.1: 0755); opkg sets 0755 on install
    try:
        for n in NAMES:
            r.put(ipks[n])
        base = r.snapshot()
        rc, o = r.offline_opkg(a.rootfs, "install " + names)
        off = os.path.join(r.work, "off")
        got = pkgroot.diff(base, r.snapshot(off))
        # opkg -o runs no rc.d enable for an offline root (postinst exits on IPKG_INSTROOT)
        want = {k: v for k, v in live_diff.items() if not k.startswith("etc/rc.d/")}
        rep.check("offline root: installed, same files (no boot links)", rc == 0 and got == want, o + str(set(got) ^ set(want)))
        rc, o = r.offline_opkg(a.rootfs, "remove lag kmod-enet-bond-glue kmod-bonding-bcm")
        rep.check("offline root: removed", rc == 0 and not os.path.exists(os.path.join(off, KO["kmod-bonding-bcm"])), o)
    finally:
        r.close()
    return rep.done()


if __name__ == "__main__":
    sys.exit(main())
