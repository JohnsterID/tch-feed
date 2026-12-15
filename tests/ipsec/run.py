#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Offline test of the IPsec packages (kmod-ipsec-modes, kmod-crypto-gcm, strongswan-static) with the stock opkg and
BusyBox ash (see ../pkgroot.py). Nothing is loaded and nothing runs: /bin/ubus, /sbin/insmod and /sbin/rmmod are
recorders, and /proc/modules is empty, so the scripts' calls are checked, not their effect.

- control files: exact kernel pins for the two kmods, Depends, Conflicts: strongswan, licences; the staged modules
  and strongSwan outputs are the build scripts' pins (vermagic too); every staged /etc file but the init script is
  a conffile; modes (ipsec.secrets 0600, programs 0755); the ipks build reproducibly with the expected files;
- per --rootfs: install of all three: accepted, the ten modules insmod'ed in dependency order, the service enabled
  (S90/K10) and started through procd with run-starter (which execs `starter --daemon charon --nofork`), respawn and
  term_timeout 15, /etc/ipsec.d created
  (private 0700), ipsec.secrets 0600; remove of all three: the service stopped and disabled, the modules rmmod'ed
  in reverse order, and the root is the stock root again;
- kernel pin: the kmods refused on any other kernel build (and so strongswan-static);
- conflicts, with labelled stand-ins that have the dependency structure and file list of OpenWrt 18.06's strongswan
  5.6.3-3 packages (strongswan, strongswan-default, strongswan-mod-dhcp; the files are dummies): strongswan-static
  refused while any of them is installed, and each refused while strongswan-static is installed, nothing changed;
- upgrade (6.1.0-1 -> this version) after the user's edits and tch-gui-unhide's IPsec extra's own changes (ipsec.conf
  conns, dhcp.conf, /etc/ipsec.d/cacerts replaced by a symlink to /etc/ssl/certs, an unowned
  /etc/strongswan.d/libstrongswan.conf, a certificate in /etc/ipsec.d/certs): the edited conffiles are kept, the
  symlink, certificate and unowned file stay, no service call (state kept), a disabled service stays disabled;
- removal after those changes: the service stopped and disabled; what stays is exactly the user's and the extra's
  files (opkg's handling of edited conffiles is recorded as observed);
- the extra's own check (`opkg list-installed | grep strongswan-default ... = 5.6`) does not accept
  strongswan-static (documents that the extra needs a change);
- offline root (IPKG_INSTROOT, scripts run as an image build runs them): same files, modes and contents as the live
  install, the rc.d links;
- run-starter (procd's command) under the stock ash with modelled processes (pidof stubbed, kill/sleep/logger as shell
  functions): nothing running -> exec starter; an orphan charon -> SIGTERM, then exec; a foreign starter that stays
  -> SIGTERM to it, then its charon, then exec; a charon that ignores SIGTERM -> SIGKILL; reap -> no exec.
- the firewall include (/usr/sbin/iptables is a model that keeps each chain's rules in a file; the real fw3 and
  iptables behaviour it stands for was observed on a DJA0231): install adds firewall.strongswan_static disabled,
  removal runs `firewall.include stop` and deletes the section, and the firewall's uci content is the stock one
  again; with uncommitted firewall changes neither install nor removal commits them (the commands are printed);
  the upgrade from 6.1.0-1 (its published scripts) adds the section, and a later upgrade keeps the user's enabled=1;
  the script itself: its six chains and rules, one jump each at the top of its parent, tagged with fw3's "!fw3"
  comment, idempotent across runs and across a modelled fw3 reload, `stop` back to the parents' own rules, a
  missing zone chain reported (rc 1) with the other jumps in place;
With --structure-only (outputs and licence notices not staged), only the control-file checks run.
Usage: run.py --rootfs ROOTFS [--rootfs ROOTFS ...] [--structure-only]
"""
import argparse, importlib.util, os, re, shutil, stat, sys, tempfile, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import pkgroot

REPO = pkgroot.REPO
PKGS = os.path.join(REPO, "packages")
NAMES = ("kmod-crypto-gcm", "kmod-ipsec-modes", "strongswan-static")
VERSION = {"kmod-ipsec-modes": "2026.12.14-1", "kmod-crypto-gcm": "2026.12.14-1", "strongswan-static": "6.2.0-1"}
PIN = "git_gitolite_openwrt__openwrt_broadcom_bcm963xx_5_02L_07_git-tch_bcm5_02L_07patch1-1-dd8ba54e40bfed7fbfc03841eba8fcc5"
PIN_MR22 = "git_gitolite_openwrt__openwrt_broadcom_bcm963xx_5_02L_07_git-tch_bcm5_02L_07patch1-1-7ccab18b461e7dbcd98a4827bd1f494a"
KPIN = f"kernel (= {PIN}) | kernel (= {PIN_MR22})"


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), os.path.join(REPO, "scripts", name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


bk, bs = load("build-kmod"), load("build-strongswan")
MODS = {"kmod-ipsec-modes": list(bk.IPSEC_MODES["modules"]), "kmod-crypto-gcm": list(bk.CRYPTO_GCM["modules"])}
MOD_PINS = {n: v[1] for spec in (bk.IPSEC_MODES, bk.CRYPTO_GCM) for n, v in spec["modules"].items()}
INSMOD = {n: [f"insmod /lib/modules/4.1.52/{m}.ko" for m in mods] for n, mods in MODS.items()}
RMMOD = {n: [f"rmmod {m.replace('-', '_')}" for m in reversed(mods)] for n, mods in MODS.items()}


def in_order(lines, prefix, want):
    """Each package's calls in its own order (the two module sets don't depend on each other), and nothing else."""
    got = [l for l in lines if l.startswith(prefix)]
    return sorted(got) == sorted(sum(want.values(), [])) and all(
        [l for l in got if l in seq] == seq for seq in want.values())
RECORDER = '#!/bin/sh\necho "%s $*" >> /tmp/w/rec\n'
OLD = os.path.join(os.path.dirname(os.path.abspath(__file__)), "old-6.1.0-1")   # its control file and scripts
INCLUDE = "/usr/lib/strongswan-static/firewall.include"
FW_SECTION = ("firewall.strongswan_static=include\nfirewall.strongswan_static.type='script'\n"
              f"firewall.strongswan_static.path='{INCLUDE}'\nfirewall.strongswan_static.reload='1'\n"
              "firewall.strongswan_static.enabled='0'")
IPT_MODEL = r"""#!/bin/sh
# iptables model for the offline tests: each chain is a file /tmp/w/ipt/TABLE/CHAIN of rule specs, one per line
# (installed as ip6tables too: then /tmp/w/ip6t/TABLE/CHAIN)
n=${0##*/}
[ "$n" = ip6tables ] && b=/tmp/w/ip6t || b=/tmp/w/ipt
t=filter
[ "$1" = -t ] && { t=$2; shift 2; }
d=$b/$t
mkdir -p $d
echo "$n -t $t $*" >> /tmp/w/rec
op=$1 c=$2
shift 2
case $op in
-N) [ -e "$d/$c" ] && { echo "iptables: Chain already exists." >&2; exit 1; }; : > "$d/$c" ;;
-F) [ -e "$d/$c" ] || exit 1; : > "$d/$c" ;;
-X) [ -e "$d/$c" ] || exit 1; [ -s "$d/$c" ] && exit 1
    grep -q -e "-j $c\$" $d/* && exit 1; rm "$d/$c" ;;
-A) [ -e "$d/$c" ] || exit 1; echo "$*" >> "$d/$c" ;;
-I) [ -e "$d/$c" ] || exit 1; [ "$1" = 1 ] || exit 2; shift; { echo "$*"; cat "$d/$c"; } > "$d/.n"; mv "$d/.n" "$d/$c" ;;
-E) [ -e "$d/$c" ] || exit 1; [ -e "$d/$1" ] && exit 1; mv "$d/$c" "$d/$1"; sed -i "s/-j $c\$/-j $1/" $d/* ;;
-D) [ -e "$d/$c" ] || exit 1; l=$(grep -n -x -F -e "$*" "$d/$c" | head -n 1 | cut -d: -f1)
    [ -n "$l" ] || exit 1; sed -i "${l}d" "$d/$c" ;;
*) exit 2 ;;
esac
"""
# the parents, each with one rule of its own; zone_* are fw3's zone chains, rebuilt on every reload
IPT_SEED = ("mkdir -p /tmp/w/ipt/filter /tmp/w/ipt/nat; for c in INPUT FORWARD OUTPUT zone_wan_input; do "
            "echo \"own-$c\" > /tmp/w/ipt/filter/$c; done; for c in POSTROUTING zone_wan_prerouting; do "
            "echo \"own-$c\" > /tmp/w/ipt/nat/$c; done; mkdir -p /tmp/w/ip6t/filter; for c in INPUT FORWARD OUTPUT; do "
            "echo \"own-$c\" > /tmp/w/ip6t/filter/$c; done")
# stand-ins for OpenWrt 18.06.9's strongswan 5.6.3-3 arm_cortex-a9 packages: names, Depends and the files that
# strongswan-static also has (from the published ipks' data lists), dummy contents
STANDINS = {
    "strongswan": ("libc", ["etc/init.d/ipsec", "etc/ipsec.conf", "etc/ipsec.secrets", "etc/ipsec.user",
                            "etc/strongswan.conf", "lib/upgrade/keep.d/strongswan", "usr/lib/ipsec/libstrongswan.so.0"]),
    "strongswan-default": ("libc, strongswan", []),
    "strongswan-mod-dhcp": ("libc, strongswan", ["etc/strongswan.d/charon/dhcp.conf",
                                                 "usr/lib/ipsec/plugins/libstrongswan-dhcp.so"]),
}
EXTRA_CHECK = ('[ "$(opkg list-installed | grep strongswan-default | cut -d\' \' -f3 | cut -d. -f1-2)" = "5.6" ] '
               '&& echo ACCEPTED || echo SKIPPED')


def control(name):
    return open(os.path.join(PKGS, name, "control")).read()


def field(text, key):
    m = re.search(rf"^{key}: (.*)$", text, re.M)
    return m.group(1) if m else None


def structure(rep):
    for name in NAMES:
        c = control(name)
        rep.check(f"{name}: Version {VERSION[name]}", field(c, "Version") == VERSION[name], c)
        rep.check(f"{name}: Architecture arm_cortex-a9, Maintainer with address, SourceDateEpoch",
                  field(c, "Architecture") == "arm_cortex-a9" and "<" in (field(c, "Maintainer") or "")
                  and (field(c, "SourceDateEpoch") or "").isdigit(), c)
    for name in MODS:
        dep = field(control(name), "Depends") or ""
        rep.check(f"{name}: Depends starts with the exact MR21.1 and MR22.1 kernel pins", dep.startswith(KPIN), dep)
    rep.check("kmod-ipsec-modes depends on the stock kmod-ipsec4 and kmod-ipsec6",
              field(control("kmod-ipsec-modes"), "Depends") == KPIN + ", kmod-ipsec4, kmod-ipsec6")
    rep.check("kmod-crypto-gcm depends on the stock kmod-crypto-seqiv (rfc4106's IV generator in 4.1)",
              field(control("kmod-crypto-gcm"), "Depends") == KPIN + ", kmod-crypto-seqiv")
    c = control("strongswan-static")
    rep.check("strongswan-static: Depends kmod-ipsec-modes, kmod-crypto-gcm; Conflicts strongswan",
              field(c, "Depends") == "kmod-ipsec-modes, kmod-crypto-gcm" and field(c, "Conflicts") == "strongswan", c)
    for name in MODS:
        rep.check(f"{name}: /etc/modules.d lists its modules in dependency order",
                  open(os.path.join(PKGS, name, "root/etc/modules.d",
                                    {"kmod-ipsec-modes": "32-ipsec-modes", "kmod-crypto-gcm": "09-crypto-gcm"}[name])
                       ).read().split() == MODS[name])


def staged(rep, out):
    ok = True
    for name, mods in MODS.items():
        for m in mods:
            p = os.path.join(PKGS, name, "root/lib/modules/4.1.52", m + ".ko")
            good = os.path.isfile(p) and pkgroot.sha(p) == MOD_PINS[m]
            if good:
                vm = bk.modinfo(open(p, "rb").read(), "vermagic") or ""
                good = vm.startswith(bk.VERMAGIC)
            ok &= rep.check(f"{name}: staged {m}.ko is the pinned build with the stock vermagic", good)
    root = os.path.join(PKGS, "strongswan-static/root")
    for n, rel in (("charon", "usr/lib/ipsec/charon"), ("starter", "usr/lib/ipsec/starter"),
                   ("stroke", "usr/lib/ipsec/stroke"), ("_updown", "usr/lib/ipsec/_updown"), ("ipsec", "usr/sbin/ipsec")):
        p = os.path.join(root, rel)
        ok &= rep.check(f"strongswan-static: staged {rel} is the pinned build, mode 0755",
                        os.path.isfile(p) and pkgroot.sha(p) == bs.OUTPUTS[n] and stat.S_IMODE(os.stat(p).st_mode) == 0o755)
    etc = sorted("/" + os.path.relpath(os.path.join(d, f), root) for d, _, fs in os.walk(os.path.join(root, "etc"))
                 for f in fs)
    conff = open(os.path.join(PKGS, "strongswan-static/conffiles")).read().split()
    rep.check("strongswan-static: every staged /etc file except the init script is a conffile, and each conffile is staged",
              sorted(conff) == [e for e in etc if e != "/etc/init.d/ipsec"], f"{etc}\n{conff}")
    rep.check("strongswan-static: dhcp.conf binds the dhcp plugin to br-lan",
              re.search(r"^    interface = br-lan$", open(os.path.join(root, "etc/strongswan.d/charon/dhcp.conf")).read(), re.M))
    init = open(os.path.join(root, "etc/init.d/ipsec")).read()
    rep.check("strongswan-static: reload re-reads ipsec.secrets too (ipsec reload alone doesn't)",
              re.search(r"reload_service\(\) \{\n\t/usr/sbin/ipsec reload\n\t/usr/sbin/ipsec rereadsecrets\n\}", init), init)
    rep.check("strongswan-static: iptfs.conf (IP-TFS, Linux 6.14+) not shipped",
              not os.path.exists(os.path.join(root, "etc/strongswan.d/iptfs.conf")))
    ipks = {}
    for name in NAMES:
        ipks[name] = pkgroot.build_ipk(os.path.join(PKGS, name), out)
        members, ctl, cmembers = pkgroot.ipk_members(ipks[name])
        lic = pkgroot.licence_members(name)
        rep.check(f"{name}: ipk reproducible, licence notices shipped", all(m in members for m in lic), str(sorted(members)))
        if name == "strongswan-static":
            modes = {n: stat.S_IMODE(m.mode) for n, m in members.items() if m.isfile()}
            rep.check("strongswan-static ipk: ipsec.secrets 0600, init and programs 0755, conffiles member",
                      modes.get("./etc/ipsec.secrets") == 0o600 and modes.get("./etc/init.d/ipsec") == 0o755
                      and modes.get("./usr/lib/ipsec/charon") == 0o755 and "./conffiles" in cmembers, str(modes))
            rep.check("strongswan-static ipk: firewall.include 0755, not a conffile",
                      modes.get("." + INCLUDE) == 0o755
                      and INCLUDE not in open(os.path.join(PKGS, "strongswan-static/conffiles")).read().split(), str(modes))
            rep.check("strongswan-static ipk: no /etc/ipsec.d entry (the extra makes cacerts a symlink)",
                      not any(n.startswith("./etc/ipsec.d") for n in members))
    return ipks if ok else None


def standin(out, name, version="5.6.3-3"):
    deps, files = STANDINS[name]
    d = tempfile.mkdtemp(dir=out)
    os.makedirs(os.path.join(d, "root"))
    open(os.path.join(d, "control"), "w").write(
        f"Package: {name}\nVersion: {version}\nArchitecture: arm_cortex-a9\nDepends: {deps}\nMaintainer: stand-in\n"
        f"Description: TEST STAND-IN for OpenWrt 18.06 {name} {version} (dependency structure and file list only)\n"
        "SourceDateEpoch: 0\n")
    for f in files:
        p = os.path.join(d, "root", f)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "w").write("stand-in\n")
        os.chmod(p, 0o755 if "init.d" in f else 0o644)
    return pkgroot.build_ipk(d, out)


FEED_OPKG = "/bin/opkg -f /tmp/w/feed.conf "


def feed(r, ipks):
    """An unsigned file:// feed of the three packages in the root's /tmp/w/feed, indexed by scripts/make-feed.py."""
    d = os.path.join(r.work, "feed")
    os.makedirs(d, exist_ok=True)
    for p in ipks.values():
        shutil.copy(p, d)
    import subprocess
    subprocess.run([sys.executable, os.path.join(REPO, "scripts/make-feed.py"), d], check=True, capture_output=True)
    open(os.path.join(r.work, "feed.conf"), "w").write(pkgroot.OPKG_CONF + "src tch file:///tmp/w/feed\n")
    # the stock /etc/opkg/*.conf feeds are read too and fail offline; only ours must update
    rc, o = run(r, FEED_OPKG + "update")
    if "Updated list of available packages in /tmp/w/lists/tch" not in o:
        raise RuntimeError(o)


def prepare(r):
    for path, tag in (("/bin/ubus", "ubus"), ("/sbin/insmod", "insmod"), ("/sbin/rmmod", "rmmod")):
        if os.path.lexists(r.path(path)):
            os.remove(r.path(path))
        open(r.path(path), "w").write(RECORDER % tag)
        os.chmod(r.path(path), 0o755)
    for ipt in ("usr/sbin/iptables", "usr/sbin/ip6tables"):
        if os.path.lexists(r.path(ipt)):
            os.remove(r.path(ipt))
        open(r.path(ipt), "w").write(IPT_MODEL)
        os.chmod(r.path(ipt), 0o755)
    open(os.path.join(r.work, "modules"), "w").write("")


def out_of(o):
    """A command's output from run(), without the rc= line and the record."""
    return ("\n" + o).split("\n==rec\n", 1)[0].rsplit("\nrc=", 1)[0][1:]


def fw_show(r):
    """The firewall's uci content (uci commit rewrites the whole file in its own format, so bytes differ)."""
    return out_of(run(r, "uci -q show firewall")[1])


def fw_section(r):
    return out_of(run(r, "uci -q show firewall.strongswan_static")[1])


def old_ipk(out):
    """strongswan-static 6.1.0-1: control and scripts from OLD, this tree's payload without the firewall
    include (the payload is a build output and not in git; 6.1.0-1's is the same)."""
    d = os.path.join(out, "old-variant")
    if not os.path.exists(d):
        shutil.copytree(os.path.join(PKGS, "strongswan-static"), d, symlinks=True)
        os.remove(os.path.join(d, "root", INCLUDE.lstrip("/")))
        for name in ("control", "postinst", "prerm", "postrm"):
            shutil.copyfile(os.path.join(OLD, name), os.path.join(d, name))
    return pkgroot.build_ipk(d, os.path.join(out, "old"), version="6.1.0-1")


SANDBOX = ["--ro-bind", None, "/proc/modules"]


def loaded(r, on=True):
    """Model /proc/modules with the ten modules loaded (on) or none."""
    open(os.path.join(r.work, "modules"), "w").write(
        "".join(f"{m.replace('-', '_')} 16384 0 - Live 0x00000000\n" for m in MOD_PINS) if on else "")


def run(r, script):
    extra = list(SANDBOX)
    extra[1] = os.path.join(r.work, "modules")
    return r.sh(": > /tmp/w/rec; " + script + "; echo rc=$?; echo ==rec; cat /tmp/w/rec", extra=extra)


def recorded(out):
    return out.split("==rec\n", 1)[1].splitlines() if "==rec\n" in out else []


def ubus_calls(lines):
    return [l for l in lines if l.startswith("ubus ")]


def per_root(rep, rootfs, ipks, out):
    tag = os.path.basename(rootfs.rstrip("/"))
    local = " ".join("/tmp/w/" + os.path.basename(ipks[n]) for n in NAMES)
    r = pkgroot.Root(rootfs)
    try:
        prepare(r)
        for n in NAMES:
            r.put(ipks[n])
        before = r.snapshot()
        fw_before = fw_show(r)
        rc, o = run(r, "/bin/opkg install " + local)
        rec = recorded(o)
        rep.check(f"{tag}: install of the three packages accepted", "rc=0" in o and "rror" not in o.split("==rec")[0], o)
        rep.check(f"{tag}: the ten modules insmod'ed, each set in dependency order",
                  in_order(rec, "insmod", INSMOD), o)
        ub = " ".join(ubus_calls(rec))
        rep.check(f"{tag}: service started through procd: run-starter (exec starter --nofork), respawn, term_timeout 15",
                  '"command": [ "\\/usr\\/lib\\/strongswan-static\\/run-starter" ]' in ub
                  and '"respawn"' in ub and '"term_timeout": 15' in ub, ub)
        after = r.snapshot()
        rep.check(f"{tag}: enabled (S90ipsec, K10ipsec)", after.get("etc/rc.d/S90ipsec") == ("l", 0o777, "../init.d/ipsec")
                  and after.get("etc/rc.d/K10ipsec") == ("l", 0o777, "../init.d/ipsec"))
        rep.check(f"{tag}: /etc/ipsec.d with the eight directories, private 0700; ipsec.secrets 0600",
                  all(after.get(f"etc/ipsec.d/{d}", ("",))[0] == "d" for d in
                      "aacerts acerts cacerts certs crls ocspcerts private reqs".split())
                  and after["etc/ipsec.d/private"][1] == 0o700 and after["etc/ipsec.secrets"][1] == 0o600)
        rep.check(f"{tag}: install adds the firewall include firewall.strongswan_static, disabled, committed; no "
                  "iptables call", fw_section(r) == FW_SECTION and not out_of(run(r, "uci -q changes firewall")[1])
                  and not [l for l in rec if l.startswith("iptables")], fw_section(r) + o)
        rc, o = run(r, EXTRA_CHECK)
        rep.check(f"{tag}: the extra's strongswan-default 5.6 check does not accept strongswan-static (needs a change)",
                  "SKIPPED" in o, o)
        loaded(r)
        rc, o = run(r, "/bin/opkg remove strongswan-static kmod-ipsec-modes kmod-crypto-gcm")
        loaded(r, False)
        rec = recorded(o)
        rep.check(f"{tag}: remove of the three accepted", "rc=0" in o, o)
        rep.check(f"{tag}: removal stops the service through procd", any("service delete" in l for l in rec), o)
        rep.check(f"{tag}: the modules rmmod'ed, each set in reverse dependency order",
                  in_order(rec, "rmmod", RMMOD), o)
        rep.check(f"{tag}: removal runs firewall.include stop and deletes the section; the firewall's uci content is "
                  "the stock one", any(l.startswith("iptables -t nat -X strongswan_nat") for l in rec)
                  and fw_show(r) == fw_before and not fw_section(r), o)
        d = pkgroot.diff(before, r.snapshot())
        d.pop("etc/config/firewall", None)   # rewritten by uci commit; its content is compared above
        # known for every kmod package (kmod-wireguard BUILD.md): the ipk's ./lib/ entry sets /lib to 0755, which
        # changes the MR22.1 image's 0775 (MR21.1 has 0755); removal leaves it 0755
        lib = d.pop("lib", None)
        rep.check(f"{tag}: after removal the root is the stock root again"
                  + (" (except /lib 0775 -> 0755, the known kmod quirk)" if lib else ""),
                  not d and lib in (None, (("d", 0o775, None), ("d", 0o755, None))), str(d) + str(lib))

        # the kernel pin: from a feed by name (opkg checks every Depends), and as local files in one command (opkg
        # 2020 installs a dependency named on the same command line without checking its own Depends: the kmods'
        # preinst refuses them)
        stock = r.snapshot()
        feed(r, ipks)
        run(r, "sed -i 's/^Version: %s$/Version: %s/' /usr/lib/opkg/status"
            % (re.escape(pkgroot.kernel_version(open(r.path('usr/lib/opkg/status')).read())), "git_other-1-" + "0" * 32))
        changed = r.snapshot()
        rc, o = run(r, FEED_OPKG + "install strongswan-static")
        rep.check(f"{tag}: other kernel, from the feed by name: strongswan-static and the kmods refused, nothing changed",
                  "rc=0" not in o and "Cannot satisfy the following dependencies" in o and not pkgroot.diff(changed, r.snapshot()), o)
        rc, o = run(r, "/bin/opkg install " + local)
        installed = run(r, "/bin/opkg list-installed")[1]
        rep.check(f"{tag}: other kernel, local files: a kmod's preinst refuses it and opkg stops; nothing installed or loaded",
                  "rc=0" not in o and re.search(r"kmod-(ipsec-modes|crypto-gcm): refused", o)
                  and "insmod" not in o.split("==rec")[1] and not re.search(
                      r"^(kmod-ipsec-modes|kmod-crypto-gcm|strongswan-static) ", installed, re.M)
                  and not pkgroot.diff(changed, r.snapshot()), o)
    finally:
        r.close()


def conflicts(rep, rootfs, ipks, out):
    local = " ".join("/tmp/w/" + os.path.basename(ipks[n]) for n in NAMES)
    st = {n: standin(out, n) for n in STANDINS}
    for first in ("strongswan", "strongswan-default", "strongswan-mod-dhcp"):
        r = pkgroot.Root(rootfs)
        try:
            prepare(r)
            for p in list(ipks.values()) + list(st.values()):
                r.put(p)
            deps = [first] if first == "strongswan" else ["strongswan", first]
            rc, o = run(r, "/bin/opkg install " + " ".join("/tmp/w/" + os.path.basename(st[n]) for n in deps))
            if not rep.check(f"conflicts: stand-in {first} installs on the stock root", "rc=0" in o, o):
                continue
            feed(r, ipks)
            before = r.snapshot()
            rc, o = run(r, FEED_OPKG + "install strongswan-static")
            d = pkgroot.diff(before, r.snapshot())
            rep.check(f"conflicts: strongswan-static refused while {first} is installed (from the feed), the stand-in's "
                      "files unchanged", "rc=0" not in o and "conflict with strongswan-static" in o
                      and not os.path.exists(r.path("usr/lib/ipsec/charon"))
                      and not [k for k in d if not k.startswith(("lib/modules/", "etc/modules.d/", "usr/share/licenses"))], o)
            rep.conflict_kmods = sorted(k for k in d if k.startswith("lib/modules/"))
        finally:
            r.close()
    r = pkgroot.Root(rootfs)
    try:
        prepare(r)
        for p in list(ipks.values()) + list(st.values()):
            r.put(p)
        rc, o = run(r, "/bin/opkg install " + local)
        before = r.snapshot()
        for n in STANDINS:
            deps = [n] if n == "strongswan" else ["strongswan", n]
            rc, o = run(r, "/bin/opkg install " + " ".join("/tmp/w/" + os.path.basename(st[x]) for x in deps))
            rep.check(f"conflicts: stand-in {n} refused while strongswan-static is installed, nothing changed",
                      "rc=0" not in o and not pkgroot.diff(before, r.snapshot()), o)
    finally:
        r.close()


EXTRA_CHANGES = r"""
cat >> /etc/ipsec.conf <<'EOF'

conn tgu-responder-base
  keyexchange = ikev2
EOF
echo ': PSK "test"' >> /etc/ipsec.secrets
sed -i 's/^    interface = br-lan$/    interface = br-lan2/' /etc/strongswan.d/charon/dhcp.conf
printf 'libstrongswan {\n        crypto_test {\n                on_add = yes\n        }\n}\n' > /etc/strongswan.d/libstrongswan.conf
rm -rf /etc/ipsec.d/cacerts; ln -s /etc/ssl/certs /etc/ipsec.d/cacerts
echo cert > /etc/ipsec.d/certs/vpn.example.invalid.cer
"""


def upgrade_and_extra(rep, rootfs, ipks, out):
    tag = os.path.basename(rootfs.rstrip("/"))
    old = old_ipk(out)
    newer = pkgroot.build_ipk(os.path.join(PKGS, "strongswan-static"), out, version="6.2.0-2")
    local = " ".join("/tmp/w/" + os.path.basename(ipks[n]) for n in NAMES if n != "strongswan-static")
    r = pkgroot.Root(rootfs)
    try:
        prepare(r)
        for p in list(ipks.values()):
            r.put(p)
        r.put(old, "strongswan-static_6.1.0-1_arm_cortex-a9.ipk")
        r.put(newer, "strongswan-static_6.2.0-2_arm_cortex-a9.ipk")
        stock = r.snapshot()
        fw_stock = fw_show(r)
        rc, o = run(r, "/bin/opkg install " + local + " /tmp/w/strongswan-static_6.1.0-1_arm_cortex-a9.ipk")
        rep.check(f"{tag}: 6.1.0-1 installs, without a firewall section", "rc=0" in o and not fw_section(r), o)
        run(r, EXTRA_CHANGES)
        edited = r.snapshot()
        rc, o = run(r, "/bin/opkg install /tmp/w/" + os.path.basename(ipks["strongswan-static"]))
        rec = recorded(o)
        now = r.snapshot()
        rep.check(f"{tag}: upgrade from 6.1.0-1 adds the firewall section, disabled", fw_section(r) == FW_SECTION,
                  fw_section(r) + o)
        rep.check(f"{tag}: upgrade to {VERSION['strongswan-static']} accepted", "rc=0" in o and VERSION["strongswan-static"] in run(r, "/bin/opkg list-installed strongswan-static")[1], o)
        keep = ["etc/ipsec.conf", "etc/ipsec.secrets", "etc/strongswan.d/charon/dhcp.conf",
                "etc/strongswan.d/libstrongswan.conf", "etc/ipsec.d/cacerts", "etc/ipsec.d/certs/vpn.example.invalid.cer"]
        rep.check(f"{tag}: upgrade keeps the edited conffiles, the extra's cacerts symlink, its unowned file and the certificate",
                  all(now.get(k) == edited.get(k) for k in keep), str({k: (edited.get(k), now.get(k)) for k in keep}))
        rep.check(f"{tag}: upgrade makes no service, module or iptables call (state kept)",
                  not [l for l in rec if l.startswith(("ubus", "insmod", "rmmod", "iptables"))], o)
        rep.check(f"{tag}: upgrade postinst takes opkg's PKG_UPGRADE (no enable, no start, the restart hint path)",
                  "enable" not in " ".join(rec) and not os.path.lexists(r.path("etc/rc.d/S90ipsec.new")), o)
        opkgnew = sorted(k for k in now if k.endswith("-opkg"))
        rep.check(f"{tag}: upgrade puts the new default of each edited conffile next to it as NAME-opkg",
                  opkgnew == ["etc/ipsec.conf-opkg", "etc/ipsec.secrets-opkg", "etc/strongswan.d/charon/dhcp.conf-opkg"],
                  str(opkgnew))
        # a disabled service stays disabled across an upgrade, an enabled include stays enabled
        run(r, "/etc/init.d/ipsec disable; uci set firewall.strongswan_static.enabled=1; uci commit firewall")
        rc, o = run(r, "/bin/opkg install /tmp/w/strongswan-static_6.2.0-2_arm_cortex-a9.ipk")
        rep.check(f"{tag}: a disabled service stays disabled across an upgrade (6.2.0-2)",
                  "rc=0" in o and not os.path.lexists(r.path("etc/rc.d/S90ipsec"))
                  and not [l for l in recorded(o) if l.startswith("ubus")], o)
        rep.check(f"{tag}: the user's firewall.strongswan_static.enabled=1 stays across an upgrade",
                  fw_section(r) == FW_SECTION.replace("enabled='0'", "enabled='1'"), fw_section(r))
        run(r, "/etc/init.d/ipsec enable")
        rc, o = run(r, "/bin/opkg remove strongswan-static kmod-ipsec-modes kmod-crypto-gcm")
        rec = recorded(o)
        rep.check(f"{tag}: removal after the extra's changes stops the service", "rc=0" in o
                  and any("service delete" in l for l in rec), o)
        rep.check(f"{tag}: removal after the upgrades deletes the enabled firewall section (uci content = stock)",
                  fw_show(r) == fw_stock, fw_show(r))
        d = pkgroot.diff(stock, r.snapshot())
        d.pop("etc/config/firewall", None)
        # the known kmod quirk (above): opkg sets the MR22.1 image's /lib 0775 to the ipk's 0755; only that exact change
        if d.get("lib") == (("d", 0o775, None), ("d", 0o755, None)):
            d.pop("lib")
        left = sorted(d)
        user = {"etc/ipsec.d", "etc/ipsec.d/cacerts", "etc/ipsec.d/certs", "etc/ipsec.d/certs/vpn.example.invalid.cer",
                "etc/strongswan.d", "etc/strongswan.d/libstrongswan.conf"}
        conff = {"etc/ipsec.conf", "etc/ipsec.secrets", "etc/strongswan.d/charon", "etc/strongswan.d/charon/dhcp.conf",
                 "etc/ipsec.conf-opkg", "etc/ipsec.secrets-opkg", "etc/strongswan.d/charon/dhcp.conf-opkg"}
        rep.check(f"{tag}: after removal only the user's and the extra's files remain (edited conffiles: "
                  f"{'kept' if conff & set(left) else 'removed'} by opkg)",
                  user <= set(left) and set(left) <= user | conff and not os.path.lexists(r.path("etc/rc.d/S90ipsec")),
                  str(left))
        rep.observed = sorted(conff & set(left))
    finally:
        r.close()


def offline(rep, rootfs, ipks):
    tag = os.path.basename(rootfs.rstrip("/"))
    names = [os.path.basename(ipks[n]) for n in NAMES]
    live = pkgroot.Root(rootfs)
    off = pkgroot.Root(rootfs)
    try:
        prepare(live)
        for p in ipks.values():
            live.put(p)
            off.put(p)
        s0 = live.snapshot()
        run(live, "/bin/opkg install " + " ".join("/tmp/w/" + n for n in names))
        live_d = pkgroot.diff(s0, live.snapshot())
        s1 = off.snapshot()
        # opkg 2020 runs no maintainer script in offline-root mode; an image build runs them with IPKG_INSTROOT set,
        # which --force-postinstall does too
        rc, o = off.offline_opkg(rootfs, "--force-postinstall install " + " ".join("/tmp/w/" + n for n in names))
        off_d = pkgroot.diff(s1, off.snapshot(os.path.join(off.work, "off")))
        same = {k: (live_d[k][1], off_d.get(k, (None, None))[1]) for k in live_d
                if live_d[k][1] != off_d.get(k, (None, None))[1] and k != "etc/config/firewall"}
        # the firewall: uci rewrote the live file, the image build appended the section; same uci content
        os.makedirs(os.path.join(live.work, "offcfg"))
        shutil.copy(os.path.join(off.work, "off/etc/config/firewall"), os.path.join(live.work, "offcfg/firewall"))
        off_fw = out_of(run(live, "uci -q -c /tmp/w/offcfg show firewall")[1])
        rep.check(f"{tag}: offline root (IPKG_INSTROOT): accepted, the same files, modes and contents as a live install, "
                  "rc.d links, the same firewall uci content (the disabled section)",
                  rc == 0 and set(off_d) == set(live_d) and not same and "etc/rc.d/S90ipsec" in off_d
                  and off_fw == fw_show(live) and FW_SECTION in off_fw,
                  f"{o}\n{set(off_d) ^ set(live_d)}\n{same}\n{off_fw}")
        rc, o = off.offline_opkg(rootfs, "--force-postinstall --force-reinstall install /tmp/w/" + names[-1])
        rep.check(f"{tag}: offline root: a second postinst run does not add the section twice",
                  open(os.path.join(off.work, "off/etc/config/firewall")).read().count("config include 'strongswan_static'") == 1, o)
    finally:
        live.close()
        off.close()


def firewall_guard(rep, rootfs, ipks):
    """Uncommitted firewall changes: neither install nor removal commits them."""
    local = " ".join("/tmp/w/" + os.path.basename(ipks[n]) for n in NAMES)
    r = pkgroot.Root(rootfs)
    try:
        prepare(r)
        for p in ipks.values():
            r.put(p)
        pending = "uci set firewall.userrule=rule; uci set firewall.userrule.name=pending"
        file0 = open(r.path("etc/config/firewall"), "rb").read()
        rc, o = run(r, pending + "; /bin/opkg install " + local + "; uci -q changes firewall")
        rep.check("firewall guard: install with uncommitted firewall changes: no section, the file unchanged, the "
                  "change still pending, the commands printed", "rc=0" in o and not fw_section(r).strip("\n").startswith(
                      "firewall.strongswan_static") and open(r.path("etc/config/firewall"), "rb").read() == file0
                  and "firewall.userrule.name='pending'" in o and "uci set firewall.strongswan_static.enabled=0" in o, o)
        run(r, "uci revert firewall; uci set firewall.strongswan_static=include; uci set firewall.strongswan_static.type=script; "
               "uci commit firewall")
        file1 = open(r.path("etc/config/firewall"), "rb").read()
        loaded(r)
        rc, o = run(r, pending + "; /bin/opkg remove strongswan-static; uci -q changes firewall")
        loaded(r, False)
        rep.check("firewall guard: removal with uncommitted firewall changes: rules removed, the section and the file "
                  "kept, the change still pending, the commands printed", "rc=0" in o
                  and open(r.path("etc/config/firewall"), "rb").read() == file1
                  and "firewall.userrule.name='pending'" in o and "uci delete firewall.strongswan_static" in o
                  and "iptables -t nat -X strongswan_nat" in o, o)
    finally:
        r.close()


IPT_DUMP = "; echo rc=$?; for f in /tmp/w/ipt/*/*; do echo \"== ${f#/tmp/w/ipt/}\"; cat \"$f\"; done"
# the IPv6 side on its own (the IPv4 expectations stay as they were)
IP6T_DUMP = "echo rc=0; for f in /tmp/w/ip6t/*/*; do echo \"== ${f#/tmp/w/ip6t/}\"; cat \"$f\"; done"
TAGGED = "-m comment --comment !fw3: strongswan-static -j "
WANT_CHAINS = {
    "filter/strongswan_wan": ["-p udp -m udp --dport 500 -m comment --comment IPsec IKE -j ACCEPT",
                              "-p udp -m udp --dport 4500 -m comment --comment IPsec NAT-T -j ACCEPT",
                              "-p esp -m comment --comment IPsec ESP -j ACCEPT"],
    "filter/strongswan_in": ["-m policy --dir in --pol ipsec --proto esp -j ACCEPT"],
    "filter/strongswan_fwd": ["-m policy --dir in --pol ipsec --proto esp -j ACCEPT",
                              "-m policy --dir out --pol ipsec --proto esp -j ACCEPT"],
    "filter/strongswan_out": ["-m policy --dir out --pol ipsec --proto esp -j ACCEPT"],
    "nat/strongswan_nat": ["-m policy --dir out --pol ipsec -j ACCEPT"],
}
WANT_CHAINS["nat/strongswan_dmz"] = (["-m policy --dir in --pol ipsec -m comment --comment IPsec decrypted -j ACCEPT"]
                                     + WANT_CHAINS["filter/strongswan_wan"])
PARENTS = {"filter/zone_wan_input": "strongswan_wan", "nat/zone_wan_prerouting": "strongswan_dmz",
           "filter/INPUT": "strongswan_in", "filter/FORWARD": "strongswan_fwd", "filter/OUTPUT": "strongswan_out",
           "nat/POSTROUTING": "strongswan_nat"}
# IPv6 (6.1.0-5): the three accept chains, no WAN/DMZ/NAT chains (IKE comes in on IPv4, IPv6 has no NAT here)
# strongswan_fwd has no "leaves through an SA" rule in IPv6: it would let any WAN host reach routable IPv6 clients
WANT6 = {"filter/strongswan_in": WANT_CHAINS["filter/strongswan_in"],
         "filter/strongswan_fwd": ["-m policy --dir in --pol ipsec --proto esp -j ACCEPT"],
         "filter/strongswan_out": WANT_CHAINS["filter/strongswan_out"]}
PARENTS6 = {"filter/INPUT": "strongswan_in", "filter/FORWARD": "strongswan_fwd", "filter/OUTPUT": "strongswan_out"}
OWN6 = {p: ["own-" + p.split("/")[1]] for p in PARENTS6}
# fw3 reload as observed on a DJA0231 (22-23 Nov): rules tagged !fw3 leave the built-in chains, the rest stays;
# fw3's own chains (the zones) are built again
FW3_RELOAD = ("for f in /tmp/w/ipt/filter/INPUT /tmp/w/ipt/filter/FORWARD /tmp/w/ipt/filter/OUTPUT "
              "/tmp/w/ipt/nat/POSTROUTING /tmp/w/ip6t/filter/INPUT /tmp/w/ip6t/filter/FORWARD /tmp/w/ip6t/filter/OUTPUT; "
              "do grep -v -e '--comment !fw3' $f > $f.n; mv $f.n $f; done; "
              "echo own-zone_wan_input > /tmp/w/ipt/filter/zone_wan_input; "
              "echo own-zone_wan_prerouting > /tmp/w/ipt/nat/zone_wan_prerouting")


def chains(o):
    got, cur = {}, None
    for l in o.split("rc=", 1)[1].splitlines()[1:]:
        if l.startswith("strongswan-static: "):   # the include's messages (stderr, after the dump)
            continue
        if l.startswith("== "):
            cur = l[3:]
            got[cur] = []
        elif cur:
            got[cur].append(l)
    return got


def include_logic(rep, rootfs):
    r = pkgroot.Root(rootfs)
    try:
        prepare(r)
        os.makedirs(r.path(os.path.dirname(INCLUDE)), exist_ok=True)
        shutil.copy(os.path.join(PKGS, "strongswan-static/root", INCLUDE.lstrip("/")), r.path(INCLUDE))
        want = dict(WANT_CHAINS, **{p: [TAGGED + c, "own-" + p.split("/")[1]] for p, c in PARENTS.items()})
        want6 = dict(WANT6, **{p: [TAGGED + c, "own-" + p.split("/")[1]] for p, c in PARENTS6.items()})
        o = r.sh(IPT_SEED + "; " + INCLUDE + IPT_DUMP)[1]
        rep.check("include: rc 0; six chains with their rules; one tagged jump at the top of each parent, its own rule kept",
                  "rc=0" in o and chains(o) == want, o)
        o6 = r.sh(IP6T_DUMP)[1]
        rep.check("include: IPv6: strongswan_in/_fwd/_out in ip6tables with the same rules, one tagged jump at the top "
                  "of INPUT, FORWARD and OUTPUT; no WAN, DMZ or NAT chain", chains(o6) == want6, o6)
        o = r.sh(INCLUDE + "; " + INCLUDE + IPT_DUMP)[1]
        o6 = r.sh(IP6T_DUMP)[1]
        rep.check("include: two more runs without a reload: the same (no second copy), IPv6 too",
                  "rc=0" in o and chains(o) == want and chains(o6) == want6, o + o6)
        o = r.sh(FW3_RELOAD + "; " + INCLUDE + IPT_DUMP)[1]
        o6 = r.sh(IP6T_DUMP)[1]
        rep.check("include: after a modelled fw3 reload: the same, IPv6 too",
                  "rc=0" in o and chains(o) == want and chains(o6) == want6, o + o6)
        o = r.sh(FW3_RELOAD + IPT_DUMP)[1]
        rep.check("include: a reload that does not run it (enabled=0) leaves no jump; the chains are unreferenced",
                  not any(TAGGED in l for p in PARENTS for l in chains(o)[p]), o)
        o = r.sh(INCLUDE + " stop" + IPT_DUMP)[1]
        o6 = r.sh(IP6T_DUMP)[1]
        rep.check("include: stop: no chain of its own, the parents' own rules only, in iptables and ip6tables",
                  "rc=0" in o and chains(o) == {p: ["own-" + p.split("/")[1]] for p in PARENTS} and chains(o6) == OWN6,
                  o + o6)
        o = r.sh(INCLUDE + " stop" + IPT_DUMP)[1]
        rep.check("include: stop with nothing there: rc 0, nothing changed",
                  "rc=0" in o and chains(o) == {p: ["own-" + p.split("/")[1]] for p in PARENTS}, o)
        o = r.sh("rm /tmp/w/ipt/filter/zone_wan_input; " + INCLUDE + IPT_DUMP)[1]
        got = chains(o)
        rep.check("include: no zone_wan_input (no zone named wan): reported, rc 1, the other five jumps in place",
                  "rc=1" in o and "no filter chain zone_wan_input" in o and "filter/zone_wan_input" not in got
                  and all(got.get(p, [""])[0] == TAGGED + c for p, c in PARENTS.items() if p != "filter/zone_wan_input"), o)
    finally:
        r.close()


POOLS_CONF = """config setup

# starter loads only conns with auto add, route or start
conn %default
  auto = add
conn a
  rightsourceip = 10.99.3.0/24 # the pool
conn b
	rightsourceip=10.99.4.1-10.99.4.20,%config
conn c
  rightsourceip = 10.99.5.7
  # rightsourceip = 10.1.1.0/24
conn d
  rightsourceip = %dhcp
conn e
  rightsourceip = 10.99.5.7
conn f
  rightsourceip = "10.99.7.0/24"\r
conn s2s
  leftsubnet = 192.168.1.0/24
  rightsubnet = 10.77.0.0/24,10.78.0.0/16
conn client
  rightsubnet = 0.0.0.0/0
conn sel
  rightsubnet = 10.79.0.0/24[tcp/80]
conn v6
  rightsubnet = fd00::/64
conn s2s
  leftsubnet = 192.168.1.0/24
  right = %any
  rightsubnet = 10.77.0.0/24,10.78.0.0/16
conn shared-net2net
  left = 198.51.100.7
  right = %any
  rightsubnet = 192.168.1.0/24
conn shunt
  type = passthrough
  rightsubnet = 10.81.0.0/24
conn split
  rightsubnet = 0.0.0.0/1,128.0.0.0/1
conn range-all
  rightsubnet = 0.0.0.0-255.255.255.255
conn wan-overlap
  rightsubnet = 10.0.0.0/16
conn peer-inside
  right = 203.0.113.9
  rightsubnet = 203.0.113.0/24
conn host2host
  type = transport
  rightsubnet = 10.83.0.5/32
conn client
  rightsubnet = 0.0.0.0/0
conn ok
  rightsubnet = "10.82.0.0/24"
conn sel
  rightsubnet = 10.79.0.0/24[tcp/80],10.84.0.0/24
conn s2s6
  leftsubnet = fd00:1::/64
  rightsubnet = 2001:db8:77::/64,2001:DB8:78::/48
conn rw6
  rightsourceip = 10.99.3.0/24,fd99:3::/112
conn range6
  rightsourceip = 2001:db8:79::10-2001:db8:79::20
conn all6
  rightsubnet = ::/0
conn split6
  rightsubnet = ::/1,8000::/1
conn gua
  rightsubnet = 2000::/3
conn wan6
  rightsubnet = 2001:db8:1::/56
conn lan6
  rightsubnet = fd00:1::/64
conn peer6
  right = 2001:DB8:80::9
  rightsubnet = 2001:db8:80::/64
conn sel6
  rightsubnet = 2001:db8:81::/64[tcp/443]
conn bad6
  rightsubnet = 2001:db8::1::2/64,2001:db8:82::/129,1:2:3:4:5:6:7:8:9/64,2001:db8:83::/64,::ffff:10.1.2.3/128
conn shunt6
  type = passthrough
  rightsubnet = 2001:db8:84::/64
conn host6
  rightsubnet = 2001:db8:85::5
conn special6
  rightsubnet = ff02::1:2/128,fe80:0:0:1::/64,::1/128
conn octal6
  rightsubnet = 2001:db8:90::/064
conn width6
  rightsubnet = 2001:db9::/32,2001:dbc::/31
conn relayed6
  rightsubnet = 2001:db8:2::5/128
"""
GUARD = (" -m policy --dir out --pol none -m comment --comment IPsec network without an SA -j REJECT"
         " --reject-with icmp-host-unreachable")
RET = ["-p esp -j RETURN", "-p udp -m multiport --ports 500,4500 -j RETURN"]
# the router's addresses for pools(): a LAN, a WAN and loopback (ip -4 -o addr show)
FAKE_IP = ('#!/bin/sh\nif [ "$*" = "-6 route show" ]; then\n'
           'echo "default from 2001:db8:1::/64 via fe80::9 dev eth4 proto static metric 512"\n'
           'echo "2001:db8:2::5 dev br-lan proto static metric 1024"\n'
           'echo "unreachable fd00:dead::/48 dev lo metric 2147483647"\nexit 0\nfi\n'
           '[ "$2" = route ] && exit 0\n'
           'if [ "$1" = -6 ]; then\necho "1: lo    inet6 ::1/128 scope host"\n'
           'echo "5: br-lan    inet6 fd00:1::1/64 scope global"\n'
           'echo "7: eth4    inet6 2001:db8:1::2/64 scope global dynamic"\n'
           'echo "7: eth4    inet6 fe80::1/64 scope link"\nexit 0\nfi\n'
           'echo "1: lo    inet 127.0.0.1/8 scope host lo"\n'
           'echo "5: br-lan    inet 192.168.1.1/24 brd 192.168.1.255 scope global br-lan"\n'
           'echo "7: eth4    inet 10.0.0.2/24 brd 10.0.0.255 scope global eth4"\n')
GJ = "-m comment --comment strongswan-static pool guard -j strongswan_pool"
GUARDS = RET + ["-d 10.77.0.0/24" + GUARD, "-d 10.78.0.0/16" + GUARD, "-d 10.82.0.0/24" + GUARD,
                "-d 10.84.0.0/24" + GUARD, "-d 10.99.3.0/24" + GUARD,
                "-m iprange --dst-range 10.99.4.1-10.99.4.20" + GUARD, "-d 10.99.5.7" + GUARD, "-d 10.99.7.0/24" + GUARD]
GUARD6 = (" -m policy --dir out --pol none -m comment --comment IPsec network without an SA -j REJECT"
          " --reject-with icmp6-addr-unreachable")
# sorted as the include sorts them (BusyBox sort, byte order: upper case first)
GUARDS6 = RET + ["-d 2001:DB8:78::/48" + GUARD6, "-d 2001:db8:77::/64" + GUARD6,
                 "-m iprange --dst-range 2001:db8:79::10-2001:db8:79::20" + GUARD6, "-d 2001:db8:83::/64" + GUARD6,
                 "-d 2001:db8:85::5" + GUARD6, "-d 2001:db9::/32" + GUARD6, "-d fd00::/64" + GUARD6,
                 "-d fd99:3::/112" + GUARD6]
SKIPPED6 = {"::/0": "wider than /32", "::/1": "wider than /32", "8000::/1": "wider than /32",
            "2000::/3": "wider than /32", "2001:dbc::/31": "wider than /32",
            "ff02::1:2/128": "multicast, link-local, loopback or unspecified",
            "fe80:0:0:1::/64": "multicast, link-local, loopback or unspecified",
            "::1/128": "multicast, link-local, loopback or unspecified",
            "2001:db8:2::5/128": "overlaps an address of the router",
            "2001:db8:1::/56": "overlaps an address of the router",
            "fd00:1::/64": "overlaps an address of the router", "2001:db8:80::/64": "contains an IPsec peer"}
SKIPPED = {"0.0.0.0/0": "wider than /8", "0.0.0.0/1": "wider than /8", "128.0.0.0/1": "wider than /8",
           "0.0.0.0-255.255.255.255": "wider than /8", "192.168.1.0/24": "overlaps an address of the router",
           "10.0.0.0/16": "overlaps an address of the router", "203.0.113.0/24": "contains an IPsec peer"}


def include_pools(rep, rootfs):
    """The pool guard: forwarded and local traffic to a client pool with no IPsec policy (the client offline) is
    rejected, so it neither leaves on the WAN in plaintext nor becomes a flow-cache path (DJA0231, 25 Nov). It sits in
    strongswan_pool behind untagged jumps at the top of FORWARD and OUTPUT, which an fw3 reload keeps."""
    r = pkgroot.Root(rootfs)
    try:
        prepare(r)
        os.makedirs(r.path(os.path.dirname(INCLUDE)), exist_ok=True)
        shutil.copy(os.path.join(PKGS, "strongswan-static/root", INCLUDE.lstrip("/")), r.path(INCLUDE))
        rep.check("pools: the stock root has no /etc/ipsec.conf (so include_logic's chains have no guard)",
                  not os.path.lexists(r.path("etc/ipsec.conf")))
        for ipp in ("sbin/ip", "usr/sbin/ip", "bin/ip"):
            if os.path.lexists(r.path(ipp)):
                os.remove(r.path(ipp))
                open(r.path(ipp), "w").write(FAKE_IP)
                os.chmod(r.path(ipp), 0o755)
        open(r.path("etc/ipsec.conf"), "w").write(POOLS_CONF)
        base = dict(WANT_CHAINS, **{p: [TAGGED + c, "own-" + p.split("/")[1]] for p, c in PARENTS.items()})

        def guarded(pools):
            w = dict(base)
            w["filter/strongswan_pool"] = pools
            for p in ("filter/FORWARD", "filter/OUTPUT"):
                w[p] = [GJ] + base[p]
            return w
        base6 = dict(WANT6, **{p: [TAGGED + c, "own-" + p.split("/")[1]] for p, c in PARENTS6.items()})

        def guarded6(pools):
            w = dict(base6)
            if pools:
                w["filter/strongswan_pool"] = pools
                for p in ("filter/FORWARD", "filter/OUTPUT"):
                    w[p] = [GJ] + base6[p]
            return w
        o = r.sh(IPT_SEED + "; " + INCLUDE + IPT_DUMP)[1]
        rep.check("pools: rightsourceip (a CIDR, a range, an address, a quoted value with a CR) and rightsubnet (a list) "
                  "taken, a duplicate once; %config, %dhcp, a comment, /0, a [proto/port] selector, IPv6 and leftsubnet skipped; "
                  "in strongswan_pool, its untagged jump on top of FORWARD and OUTPUT, rc 0",
                  "rc=0" in o and chains(o) == guarded(GUARDS), o)
        o6 = r.sh(IP6T_DUMP)[1]
        rep.check("pools: IPv6 networks (a CIDR in upper case, one from a list mixed with IPv4, a range, an address, a ULA) "
                  "in ip6tables' strongswan_pool (icmp6-addr-unreachable), its untagged jumps on top of FORWARD and OUTPUT; "
                  "leftsubnet, a selector, malformed entries, ::ffff: notation and a passthrough conn skipped",
                  chains(o6) == guarded6(GUARDS6), o6)
        rep.check("pools: IPv6 skipped with a message: ::/0, its splits, 2000::/3, a /31 (a /32 is kept), multicast, "
                  "link-local and loopback, the router's WAN and LAN prefixes, a relayed LAN host (a connected host route), "
                  "a network holding an IPv6 peer (written in upper case); silently: the selector, the malformed entries "
                  "(a /064 too: ip6tables would read it as octal), the passthrough conn",
                  all(f"not guarding {n} ({why})" in o for n, why in SKIPPED6.items())
                  and "2001:db8:81::" not in o and "2001:db8:84::" not in o and "2001:db8:82::" not in o
                  and "2001:db8:90::" not in o, o)
        rep.check("pools: skipped with a message: /0 and its splits, a full range, the router's LAN and WAN, a network "
                  "holding a peer; silently: passthrough and transport conns, a selector",
                  all(f"not guarding {n} ({why})" in o for n, why in SKIPPED.items())
                  and "10.81.0.0" not in o and "10.83.0.5" not in o and "10.79.0.0" not in o, o)
        o = r.sh(FW3_RELOAD + "; " + INCLUDE + IPT_DUMP)[1]
        o6 = r.sh(IP6T_DUMP)[1]
        rep.check("pools: a modelled reload and a second run: the same, no second copy, no strongswan_pool_n left "
                  "(both families)", "rc=0" in o and chains(o) == guarded(GUARDS) and chains(o6) == guarded6(GUARDS6), o + o6)
        o = r.sh(FW3_RELOAD + IPT_DUMP)[1]
        got = chains(o)
        rep.check("pools: a reload that does not run the include keeps the guard (untagged) and drops the tagged jumps",
                  got.get("filter/FORWARD") == [GJ, "own-FORWARD"] and got.get("filter/OUTPUT") == [GJ, "own-OUTPUT"]
                  and got.get("filter/strongswan_pool") == GUARDS, o)
        got6 = chains(r.sh(IP6T_DUMP)[1])
        rep.check("pools: ... and the IPv6 guard and its untagged jumps too",
                  got6.get("filter/FORWARD") == [GJ, "own-FORWARD"] and got6.get("filter/OUTPUT") == [GJ, "own-OUTPUT"]
                  and got6.get("filter/strongswan_pool") == GUARDS6, str(got6))
        open(r.path("etc/ipsec.conf"), "w").write("conn a\n  rightsourceip = 10.99.6.0/24\n  auto = add\n")
        o = r.sh(INCLUDE + IPT_DUMP)[1]
        o6 = r.sh(IP6T_DUMP)[1]
        rep.check("pools: a changed rightsourceip is picked up at the next run, the old pools go (the IPv6 guard and its "
                  "jumps too: no IPv6 network left)",
                  "rc=0" in o and chains(o) == guarded(RET + ["-d 10.99.6.0/24" + GUARD]) and chains(o6) == guarded6([]),
                  o + o6)
        o = r.sh(INCLUDE + " stop" + IPT_DUMP)[1]
        open(r.path("etc/ipsec.conf"), "w").write(POOLS_CONF)
        r.sh(INCLUDE)
        o = r.sh(INCLUDE + " stop" + IPT_DUMP)[1]
        o6 = r.sh(IP6T_DUMP)[1]
        rep.check("pools: stop removes the guards and their jumps too (both families)",
                  "rc=0" in o and chains(o) == {p: ["own-" + p.split("/")[1]] for p in PARENTS} and chains(o6) == OWN6,
                  o + o6)
        o = r.sh(INCLUDE + "; rm /etc/ipsec.conf; " + FW3_RELOAD + "; " + INCLUDE + IPT_DUMP)[1]
        rep.check("pools: no /etc/ipsec.conf any more: the guard and its jumps go, rc 0", "rc=0" in o and chains(o) == base, o)
    finally:
        r.close()



FOLLOW_CONF = """config setup

conn %default
  rightsubnet = 10.91.0.0/24
  auto = add
# include /etc/ipsec.never/*.conf
conn base
  rightsourceip = 10.92.0.0/24
conn site
  also = base
  also = tmpl
  auto = add
# a template starter never loads: its network only through site (which sets its own auto)
conn tmpl
  rightsubnet = 10.93.0.0/24
  auto = ignore
conn unused
  rightsubnet = 10.89.0.0/24
  auto = ignore
# auto = (empty) clears the inherited add: not loaded
conn noauto
  rightsubnet = 10.88.0.0/24
  auto =
conn roadwarrior
  also = base
  rightsourceip =
# transport with an inherited source IP is tunnel mode for starter; without one it is skipped
conn l2tp
  also = base
  type = transport
  rightsubnet = 10.87.0.0/24
conn xport
  type = transport
  rightsubnet = 10.86.0.0/24
conn within
  rightsubnetwithin = 10.85.0.0/24
conn multiline
  rightsubnet = "10.84.1.0/24,\\
10.84.2.0/24"
conn merged
  rightsubnet = 10.94.0.0/24
# conf_parser.c's own example: dD's parents are dB dC dA (not dB dA dC), so dD's network is dC's; dA and dC are transport
conn dA
  rightsubnet = 10.98.1.0/24
  type = transport
conn dB
  also = dA
conn dC
  also = dA
  rightsubnet = 10.98.3.0/24
  type = transport
conn dD
  also = dC
  also = dB
  type = tunnel
# a loop (starter rejects the whole file): the run ends, lp2's own network is taken
conn lp1
  also = lp2
conn lp2
  also = lp1
  rightsubnet = 10.98.9.0/24
include ipsec.d/*.conf
include ipsec.m/x1.conf
"""
FOLLOW_FILES = {
    "etc/ipsec.d/a.conf": "conn merged\n  rightsubnet = 10.95.0.0/24\nconn inc\n  also = deep\n  include sub/b.conf\n",
    # nested, relative to its own directory, and including itself (stops after 8 levels)
    "etc/ipsec.d/sub/b.conf": "conn deep\n  rightsourceip = 10.96.0.0/24\ninclude \"b.conf\"\n",
    "etc/ipsec.never/never.conf": "conn never\n  rightsubnet = 10.97.0.0/24\n",
    # four files that each include all four: about 4^8 reads without the 64-file budget
    "etc/ipsec.m/x1.conf": "conn x\n  rightsubnet = 10.83.0.0/24\ninclude x*.conf\n",
    "etc/ipsec.m/x2.conf": "include x*.conf\n",
    "etc/ipsec.m/x3.conf": "include x*.conf\n",
    "etc/ipsec.m/x4.conf": "include x*.conf\n",
}
FOLLOWED = ["10.83.0.0/24", "10.84.1.0/24", "10.84.2.0/24", "10.85.0.0/24", "10.87.0.0/24", "10.91.0.0/24",
            "10.92.0.0/24", "10.93.0.0/24", "10.95.0.0/24", "10.96.0.0/24", "10.98.3.0/24", "10.98.9.0/24"]
NOT_FOLLOWED = ["10.94.0.0", "10.97.0.0", "10.98.1.0", "10.89.0.0", "10.88.0.0", "10.86.0.0"]


def include_follow(rep, rootfs):
    """The pool guard reads what starter reads: include files (a pattern relative to the including file, nested, at
    most 64 files), also= in conf_parser.c's linearization (the last also= first, each section's last occurrence
    kept) and conn %default (last); same-named conns merged, the later value winning; an empty value clears an
    inherited one; only conns starter loads (auto add, route or start); a source IP means tunnel mode."""
    r = pkgroot.Root(rootfs)
    try:
        prepare(r)
        os.makedirs(r.path(os.path.dirname(INCLUDE)), exist_ok=True)
        shutil.copy(os.path.join(PKGS, "strongswan-static/root", INCLUDE.lstrip("/")), r.path(INCLUDE))
        for ipp in ("sbin/ip", "usr/sbin/ip", "bin/ip"):
            if os.path.lexists(r.path(ipp)):
                os.remove(r.path(ipp))
                open(r.path(ipp), "w").write(FAKE_IP)
                os.chmod(r.path(ipp), 0o755)
        open(r.path("etc/ipsec.conf"), "w").write(FOLLOW_CONF)
        for f, body in FOLLOW_FILES.items():
            os.makedirs(r.path(os.path.dirname(f)), exist_ok=True)
            open(r.path(f), "w").write(body)
        base = dict(WANT_CHAINS, **{p: [TAGGED + c, "own-" + p.split("/")[1]] for p, c in PARENTS.items()})
        want = dict(base)
        want["filter/strongswan_pool"] = RET + ["-d " + n + GUARD for n in FOLLOWED]
        for p in ("filter/FORWARD", "filter/OUTPUT"):
            want[p] = [GJ] + base[p]
        t0 = time.time()
        rc, o = r.sh(IPT_SEED + "; " + INCLUDE + IPT_DUMP)
        took = time.time() - t0
        rep.check("pools follow starter: %default's rightsubnet and auto for every conn that sets none, an also= chain "
                  "(the last also= winning), a cleared rightsourceip, a merged conn (the included, later value only), conns "
                  "from an included pattern and from a nested include that includes itself, rightsubnetwithin, a quoted "
                  "value over two lines, a transport conn with an inherited source IP (tunnel mode); not a conn starter "
                  "doesn't load (auto ignore, inherited or cleared), not a plain transport conn, not a commented include; "
                  "starter's order for a diamond (conf_parser.c's example); an also= loop ends; rc 0",
                  "rc=0" in o and chains(o) == want and not any(n in o for n in NOT_FOLLOWED), o)
        rep.check(f"pools: four files that include each other stop at the 64-file budget ({took:.1f} s for the run)",
                  "rc=0" in o and took < 60, f"{took:.1f} s")
    finally:
        r.close()

RS_PRELUDE = r"""
kill() { sig=$1; shift; for p in "$@"; do echo "kill $sig $p" >> /tmp/w/rec
  n=$(cat /tmp/w/procs/name.$p 2>/dev/null)
  case "$sig:$(cat /tmp/w/procs/stubborn.$p 2>/dev/null)" in -TERM:1) ;; *) [ -n "$n" ] && sed -i "s/ $p / /" /tmp/w/procs/$n ;; esac
done; }
sleep() { :; }
logger() { echo "logger $*" >> /tmp/w/rec; }
"""
PIDOF = '#!/bin/sh\nr=""; for n in "$@"; do r="$r$(cat /tmp/w/procs/$n 2>/dev/null)"; done\nr=$(echo $r)\n[ -n "$r" ] && echo "$r"\n'
FAKE_STARTER = '#!/bin/sh\necho "exec starter $*" >> /tmp/w/rec\n'


def run_starter(rep, rootfs):
    """run-starter's logic with modelled processes: /tmp/w/procs/NAME holds ' pid pid ', kill removes a pid unless
    the process is stubborn to SIGTERM."""
    cases = [
        ("nothing running", {}, set(), "", ["exec starter --daemon charon --nofork"]),
        ("an orphan charon", {"charon": [11]}, set(), "", ["logger", "kill -TERM 11", "exec starter --daemon charon --nofork"]),
        ("a foreign starter that stays, with its charon", {"starter": [21], "charon": [22]}, set(), "",
         ["logger", "kill -TERM 21", "logger", "kill -TERM 22", "exec starter --daemon charon --nofork"]),
        ("a charon that ignores SIGTERM", {"charon": [31]}, {31}, "",
         ["logger", "kill -TERM 31", "kill -KILL 31", "exec starter --daemon charon --nofork"]),
        ("reap with nothing running", {}, set(), "reap", []),
        ("reap with an orphan charon", {"charon": [41]}, set(), "reap", ["logger", "kill -TERM 41"]),
    ]
    for label, procs, stubborn, arg, want in cases:
        r = pkgroot.Root(rootfs)
        try:
            os.makedirs(r.path("usr/lib/strongswan-static"), exist_ok=True)
            shutil.copy(os.path.join(PKGS, "strongswan-static/root/usr/lib/strongswan-static/run-starter"),
                        r.path("usr/lib/strongswan-static/run-starter"))
            os.makedirs(r.path("usr/lib/ipsec"), exist_ok=True)
            open(r.path("usr/lib/ipsec/starter"), "w").write(FAKE_STARTER)
            os.chmod(r.path("usr/lib/ipsec/starter"), 0o755)
            if os.path.lexists(r.path("bin/pidof")):
                os.remove(r.path("bin/pidof"))
            open(r.path("bin/pidof"), "w").write(PIDOF)
            os.chmod(r.path("bin/pidof"), 0o755)
            os.makedirs(os.path.join(r.work, "procs"))
            for name in ("starter", "charon"):
                open(os.path.join(r.work, "procs", name), "w").write(" " + " ".join(map(str, procs.get(name, []))) + " ")
                for pid in procs.get(name, []):
                    open(os.path.join(r.work, "procs", f"name.{pid}"), "w").write(name)
            for pid in stubborn:
                open(os.path.join(r.work, "procs", f"stubborn.{pid}"), "w").write("1")
            open(os.path.join(r.work, "prelude.sh"), "w").write(RS_PRELUDE)
            # a subshell, so that run-starter's exec and exit end only it
            rc, o = r.sh(": > /tmp/w/rec; (set -- %s; . /tmp/w/prelude.sh; . /usr/lib/strongswan-static/run-starter); "
                         "echo rc=$?" % arg + "; echo ==rec; cat /tmp/w/rec")
            rec = recorded(o)
            got = [("logger" if l.startswith("logger") else l) for l in rec]
            rep.check(f"run-starter: {label}", got == want, f"{got}\n{o}")
        finally:
            r.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rootfs", action="append", default=[])
    ap.add_argument("--structure-only", action="store_true")
    a = ap.parse_args()
    rep = pkgroot.Report("ipsec")
    structure(rep)
    if not a.structure_only:
        if not a.rootfs:
            ap.error("--rootfs is required (or --structure-only)")
        out = tempfile.mkdtemp(prefix="ipsec-test-")
        try:
            ipks = staged(rep, out)
            if ipks:
                for rootfs in a.rootfs:
                    per_root(rep, rootfs, ipks, out)
                conflicts(rep, a.rootfs[0], ipks, out)
                upgrade_and_extra(rep, a.rootfs[0], ipks, out)
                offline(rep, a.rootfs[0], ipks)
                firewall_guard(rep, a.rootfs[0], ipks)
                include_logic(rep, a.rootfs[0])
                include_pools(rep, a.rootfs[0])
                include_follow(rep, a.rootfs[0])
                run_starter(rep, a.rootfs[0])
                if getattr(rep, "observed", None) is not None:
                    print("observed: edited conffiles left after removal:", rep.observed or "none")
                if getattr(rep, "conflict_kmods", None) is not None:
                    print("observed: kmod files opkg installed before refusing strongswan-static on a conflict:",
                          rep.conflict_kmods or "none")
        finally:
            shutil.rmtree(out, ignore_errors=True)
    return rep.done()


if __name__ == "__main__":
    sys.exit(main())
