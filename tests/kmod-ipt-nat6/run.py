#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Offline test of kmod-ipt-nat6 (IPv6 NAT modules, the fw3 include) with the stock opkg and BusyBox ash (see
../pkgroot.py). Nothing is loaded: /sbin/insmod, /sbin/rmmod and /usr/sbin/conntrack are recorders, /proc/modules
is a file the test writes, so the scripts' calls are checked, not their effect.

- control file: the exact MR21.1 and MR22.1 kernel pins, the stock kmod-nf-nat, kmod-nf-conntrack6, kmod-nf-ipt6
  and conntrack, licences, Source; /etc/modules.d/ipt-nat6 lists the five modules in dependency order and has no
  digit prefix (see the kmodloader model); the scripts parse with the stock BusyBox `sh -n`; postinst and prerm
  write and match the same include text; the include deletes with `conntrack -D -s ::/0` and never with -f alone;
- staged modules: build-kmod.py's pins, the stock vermagic, depends= as built; the ipk builds reproducibly with
  exactly the expected files and modes;
- the stock kmodloader (ubox 2019-12-31-0e34af14, the version every 20.3.c root has), modelled from its source
  (main_loader, load_modprobe, deps_available, the module tree's name order) over the root's own /etc/modules.d,
  modules-boot.d and module symbol tables: with /etc/modules.d/ipt-nat6 all five load at boot with no failed
  insert; a digit-prefixed name would still load them, after failed inserts (why the name has none);
- per --rootfs (live install, the firmware's opkg): install accepted, the five insmod'ed in order, the include
  appended to /etc/config/firewall as text (the file is the stock file plus exactly that block, uci sees the
  section, nothing uncommitted); the include script calls conntrack -D -s ::/0 only when ip6table_nat is loaded;
  removal rmmods in reverse order and leaves the root, /etc/config/firewall byte for byte included, as it was;
- on the first --rootfs: removal with modules in use (a message, removal goes ahead); the include after a later uci
  commit (uci's own form: cut off, the file is uci's output without the section); an edited section (uci delete);
  uncommitted firewall changes at install (appended, the changes still pending) and at removal (cut off when the
  block is the tail; kept with the commands printed when it isn't); an upgrade (no second block, nothing unloaded,
  the "previous version" note); another kernel (local file: preinst refuses; feed: opkg refuses); an offline root
  (IPKG_INSTROOT): the same files and the block once, also after a second run.
Usage: run.py --rootfs ROOTFS [--rootfs ROOTFS ...] [--structure-only]
"""
import argparse, functools, glob, importlib.util, os, re, shutil, stat, subprocess, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import pkgroot

REPO = pkgroot.REPO
PKG = os.path.join(REPO, "packages", "kmod-ipt-nat6")
NAME = "kmod-ipt-nat6"
VERSION = "2026.12.14-1"
PIN = "git_gitolite_openwrt__openwrt_broadcom_bcm963xx_5_02L_07_git-tch_bcm5_02L_07patch1-1-dd8ba54e40bfed7fbfc03841eba8fcc5"
PIN_MR22 = "git_gitolite_openwrt__openwrt_broadcom_bcm963xx_5_02L_07_git-tch_bcm5_02L_07patch1-1-7ccab18b461e7dbcd98a4827bd1f494a"
KPIN = f"kernel (= {PIN}) | kernel (= {PIN_MR22})"
DEPENDS = KPIN + ", kmod-nf-nat, kmod-ipt-nat, kmod-nf-conntrack6, kmod-nf-conntrack-netlink, kmod-nf-ipt6, conntrack"
UBOX = "2019-12-31-0e34af14-3"   # the ubox (kmodloader) of every 20.3.c root the model applies to


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), os.path.join(REPO, "scripts", name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


bk = load("build-kmod")
MODS = list(bk.IPT_NAT6["modules"])
DEPENDS_FIELD = {"nf_nat_ipv6": "", "nf_nat_masquerade_ipv6": "", "ip6table_nat": "nf_nat_ipv6",
                 "ip6t_MASQUERADE": "nf_nat_masquerade_ipv6", "ip6t_NPT": ""}
MODULES_D = "etc/modules.d/ipt-nat6"
INCLUDE = "/usr/lib/kmod-ipt-nat6/firewall.include"
SEC = "kmod_ipt_nat6"
BLOCK = (f"\nconfig include '{SEC}'\n\toption type 'script'\n\toption path '{INCLUDE}'\n\toption reload '0'\n")
CANON = BLOCK[1:] + "\n"   # the same section as uci commit writes it
FW_SECTION = (f"firewall.{SEC}=include\nfirewall.{SEC}.type='script'\nfirewall.{SEC}.path='{INCLUDE}'\n"
              f"firewall.{SEC}.reload='0'")
SCRIPTS = ("preinst", "postinst", "prerm", "postrm")
EXPECTED_FILES = {f"./lib/modules/4.1.52/{m}.ko": 0o644 for m in MODS}
EXPECTED_FILES.update({"./" + MODULES_D: 0o644, "." + INCLUDE: 0o755})
RECORDER = '#!/bin/sh\necho "%s $*" >> /tmp/w/rec\n'
# rmmod fails for a module named in /tmp/w/busy, as the kernel refuses a module in use
RMMOD = ('#!/bin/sh\necho "rmmod $*" >> /tmp/w/rec\ngrep -qx "$1" /tmp/w/busy 2>/dev/null && '
         '{ echo "rmmod: $1 is in use" >&2; exit 1; }\nexit 0\n')


def control():
    return open(os.path.join(PKG, "control")).read()


def field(text, key):
    m = re.search(rf"^{key}: (.*)$", text, re.M)
    return m.group(1) if m else None


def structure(rep):
    c = control()
    rep.check(f"control: Version {VERSION}, arm_cortex-a9, Maintainer with address, SourceDateEpoch, Section kernel",
              field(c, "Version") == VERSION and field(c, "Architecture") == "arm_cortex-a9"
              and "<" in (field(c, "Maintainer") or "") and (field(c, "SourceDateEpoch") or "").isdigit()
              and field(c, "Section") == "kernel", c)
    rep.check("control: Depends = the MR21.1 and MR22.1 kernel pins, kmod-nf-nat, kmod-ipt-nat (xt_nat for SNAT/DNAT), "
              "kmod-nf-conntrack6, kmod-nf-conntrack-netlink (for conntrack), kmod-nf-ipt6, conntrack",
              field(c, "Depends") == DEPENDS, field(c, "Depends") or "")
    rep.check("control: License GPL-2.0-only AND GPL-3.0-or-later; Source names the pinned BSP and the patches",
              field(c, "License") == "GPL-2.0-only AND GPL-3.0-or-later"
              and bk.BSP["url"] in (field(c, "Source") or "") and "patches" in field(c, "Source"), c)
    rep.check("control: the description states the limits (ULA on a WAN device, flow cache, no SNPT/DNPT userspace, "
              "relay mode for a router behind a router)",
              all(s in c for s in ("IFF_WANDEV", "flow cache", "SNPT/DNPT", "odhcpd")), c)
    pre = open(os.path.join(PKG, "preinst")).read()
    rep.check("preinst: accepts exactly the two pinned kernels", PIN in pre and PIN_MR22 in pre
              and len(re.findall(r"patch1-1-[0-9a-f]{32}", pre)) == 2, pre)
    md = open(os.path.join(PKG, "root", MODULES_D)).read()
    rep.check("modules.d: ipt-nat6 lists the five modules in dependency order, one per line, no options",
              md == "".join(m + "\n" for m in MODS) and MODS == ["nf_nat_ipv6", "nf_nat_masquerade_ipv6", "ip6table_nat",
                                                                 "ip6t_MASQUERADE", "ip6t_NPT"], md)
    rep.check("modules.d: the file name has no digit prefix (kmodloader loads such files in its final pass with "
              "every stock netfilter module)", not os.path.basename(MODULES_D)[0].isdigit())
    others = [p for p in glob.glob(os.path.join(REPO, "packages/*/root/etc/modules.d/*")) if not p.startswith(PKG)]
    rep.check("modules.d: no other package of the feed uses the name", all(os.path.basename(p) != "ipt-nat6" for p in others))
    blocks = []
    for s in ("postinst", "prerm"):
        t = open(os.path.join(PKG, s)).read()
        m = re.search(r"^block\(\) \{\n(.*?)\n\}$", t, re.M | re.S)
        blocks.append(m.group(1) if m else None)
    rep.check("postinst and prerm define the same include text", blocks[0] and blocks[0] == blocks[1], str(blocks))
    inc = open(os.path.join(PKG, "root", INCLUDE.lstrip("/"))).read()
    code = [l for l in inc.splitlines() if l.strip() and not l.lstrip().startswith("#")]
    rep.check("include: deletes with conntrack -D -s ::/0, only when ip6table_nat is loaded; never -F or -f alone",
              "conntrack -D -s ::/0 > /dev/null 2>&1" in code and any("ip6table_nat" in l and "/proc/modules" in l
                                                                      for l in code)
              and not any(re.search(r"conntrack\s.*(-F|-f)", l) for l in code), "\n".join(code))
    for s in SCRIPTS:
        rep.check(f"{s}: SPDX GPL-3.0-or-later, mode 0755",
                  "SPDX-License-Identifier: GPL-3.0-or-later" in open(os.path.join(PKG, s)).read()
                  and stat.S_IMODE(os.stat(os.path.join(PKG, s)).st_mode) == 0o755)


def staged(rep, out):
    ok = True
    for m in MODS:
        p = os.path.join(PKG, "root/lib/modules/4.1.52", m + ".ko")
        good = os.path.isfile(p) and pkgroot.sha(p) == bk.IPT_NAT6["modules"][m]
        data = open(p, "rb").read() if good else b""
        ok &= rep.check(f"staged {m}.ko: the pinned build, stock vermagic, depends={DEPENDS_FIELD[m]!r}",
                        good and (bk.modinfo(data, "vermagic") or "").startswith(bk.VERMAGIC)
                        and bk.modinfo(data, "depends") == DEPENDS_FIELD[m])
    if not ok:
        return None
    ipk = pkgroot.build_ipk(PKG, out)
    members, ctl, cmembers = pkgroot.ipk_members(ipk)
    files = {n: stat.S_IMODE(m.mode) for n, m in members.items() if m.isfile()}
    want = dict(EXPECTED_FILES, **pkgroot.licence_members(NAME))
    rep.check("ipk: reproducible, exactly the expected files and modes (modules 0644, include 0755, licences)",
              files == want, f"{sorted(set(files.items()) ^ set(want.items()))}")
    rep.check("ipk: control members control, preinst, postinst, prerm, postrm; no conffiles",
              [m for m in cmembers if m not in (".", "./")] == ["./control", "./postinst", "./postrm", "./preinst",
                                                                "./prerm"], str(cmembers))
    return ipk


# ---- the stock kmodloader, modelled (ubox kmodloader.c at 0e34af14) ----

def _weight(c):
    return "-" if c == "_" else c


def modcmp(a, b):
    """avl_modcmp(): byte order with '_' weighed as '-'."""
    i = 0
    while i < len(a) and i < len(b) and _weight(a[i]) == _weight(b[i]):
        i += 1
    ca = _weight(a[i]) if i < len(a) else "\0"
    cb = _weight(b[i]) if i < len(b) else "\0"
    return ord(ca) - ord(cb)


@functools.lru_cache(maxsize=None)
def ko_info(path):
    data = open(path, "rb").read()
    deps = [d for d in (bk.modinfo(data, "depends") or "").split(",") if d]
    nm = subprocess.run([f"{bk.CROSS}nm", path], capture_output=True, text=True, check=True).stdout.splitlines()
    exports = frozenset(l.split()[-1][len("__ksymtab_"):] for l in nm if " __ksymtab_" in l)
    undefined = frozenset(l.split()[-1] for l in nm if l.split()[0] == "U")
    return deps, exports, undefined


class KmodLoader:
    """main_loader() and load_modprobe() of ubox's kmodloader. An insert succeeds when every undefined symbol that a
    module of the tree exports is exported by a loaded module (anything else is taken as the kernel's own)."""

    def __init__(self, moddirs, loaded=()):
        self.mods, self.provider = {}, {}
        for d in moddirs:
            for p in sorted(glob.glob(os.path.join(d, "*.ko"))):
                name = os.path.basename(p)[:-3].replace("-", "_")
                deps, exp, und = ko_info(p)
                self.mods[name] = {"deps": deps, "und": und, "state": "SCANNED", "error": 0}
                for s in exp:
                    self.provider.setdefault(s, name)
        self.order = sorted(self.mods, key=functools.cmp_to_key(modcmp))
        self.first_iteration = True
        self.attempts = []
        for n in loaded:
            self.mods[n]["state"] = "LOADED"

    def find(self, name):
        return next((n for n in self.mods if modcmp(n, name) == 0), None)

    def deps_missing(self, n):
        return sum(1 for d in self.mods[n]["deps"] if not self.find(d) or self.mods[self.find(d)]["state"] != "LOADED")

    def insert(self, n):
        ok = all(self.mods[self.provider[s]]["state"] == "LOADED" for s in self.mods[n]["und"] if s in self.provider)
        self.attempts.append((n, ok))
        return ok

    def load_moddeps(self, n):
        for d in self.mods[n]["deps"]:
            f = self.find(d)
            if f and self.mods[f]["state"] != "LOADED":
                self.mods[f]["state"] = "PROBE"
                self.load_moddeps(f)

    def load_modprobe(self, allow_load_retry):
        for n in self.order:
            if self.mods[n]["state"] == "PROBE":
                self.load_moddeps(n)
        load_retry = False
        while True:
            loaded = skipped = failed = 0
            for n in self.order:
                m = self.mods[n]
                if m["state"] == "PROBE" and not self.deps_missing(n) and (not m["error"] or load_retry):
                    if self.insert(n):
                        m["state"], m["error"] = "LOADED", 0
                        loaded += 1
                        continue
                    m["error"] = 1
                if m["error"]:
                    failed += 1
                elif m["state"] == "PROBE":
                    skipped += 1
            if allow_load_retry:
                load_retry = bool(failed and not skipped) if loaded else bool(failed and not load_retry
                                                                              and not self.first_iteration)
            self.first_iteration = False
            if not (loaded or load_retry):
                return skipped + failed

    def main_loader(self, files):
        """FILES: [(basename, [lines])]; glob order is sorted by name."""
        for base, lines in sorted(files):
            for line in lines:
                f = self.find(line.split(" ", 1)[0]) if line else None
                if not f or self.mods[f]["state"] == "LOADED":
                    continue
                self.mods[f]["state"] = "PROBE"
                if ord(base[0]) - ord("0") <= 9:
                    self.load_modprobe(False)
        return self.load_modprobe(True)


def modules_dir(path):
    return [(os.path.basename(p), [l.rstrip("\n") for l in open(p)]) for p in sorted(glob.glob(os.path.join(path, "*")))]


def boot_model(rootfs, name):
    """A boot as procd runs it: modules-boot.d, then /etc/init.d/boot's kmodloader over /etc/modules.d with our file
    as NAME. Returns (final fail count, loader)."""
    moddirs = [os.path.join(rootfs, "lib/modules/4.1.52"), os.path.join(PKG, "root/lib/modules/4.1.52")]
    early = KmodLoader(moddirs)
    early.main_loader(modules_dir(os.path.join(rootfs, "etc/modules-boot.d")))
    k = KmodLoader(moddirs, loaded=[n for n, m in early.mods.items() if m["state"] == "LOADED"])
    ours = open(os.path.join(PKG, "root", MODULES_D)).read().split("\n")
    return k.main_loader(modules_dir(os.path.join(rootfs, "etc/modules.d")) + [(name, [l for l in ours if l])]), k


def kmodloader(rep, rootfs):
    tag = os.path.basename(rootfs.rstrip("/"))
    status = open(os.path.join(rootfs, "usr/lib/opkg/status")).read()
    ver = re.search(r"^Package: ubox\nVersion: (\S+)", status, re.M)
    if not rep.check(f"{tag}: kmodloader is ubox {UBOX}, the source the model follows",
                     ver and ver.group(1) == UBOX, ver.group(1) if ver else "no ubox"):
        return
    if not shutil.which(f"{bk.CROSS}nm"):
        rep.check(f"{tag}: kmodloader model needs {bk.CROSS}nm", False)
        return
    fail, k = boot_model(rootfs, os.path.basename(MODULES_D))
    ours_failed = [n for n, ok in k.attempts if not ok and n in MODS]
    rep.check(f"{tag}: boot (kmodloader model): /etc/modules.d/ipt-nat6 loads all five, no failed insert, nothing left "
              "to probe", fail == 0 and all(k.mods[m]["state"] == "LOADED" for m in MODS) and not ours_failed
              and not [n for n, ok in k.attempts if not ok],
              f"fail={fail} failed={[n for n, ok in k.attempts if not ok]}")
    order = [n for n, ok in k.attempts if ok]
    rep.check(f"{tag}: boot model: nf_conntrack, nf_nat and ip6_tables are in before the modules that import them",
              all(order.index(dep) < order.index(m) for m, deps in (
                  ("nf_nat_ipv6", ("nf_conntrack", "nf_nat")), ("nf_nat_masquerade_ipv6", ("nf_conntrack", "nf_nat")),
                  ("ip6table_nat", ("ip6_tables", "nf_nat_ipv6")), ("ip6t_MASQUERADE", ("nf_nat_masquerade_ipv6",)))
                  for dep in deps if dep in order), str(order))
    fail, k = boot_model(rootfs, "43-ipt-nat6")
    failed = [n for n, ok in k.attempts if not ok and n in MODS]
    rep.check(f"{tag}: control: a digit-prefixed name loads them too, but only after failed inserts (nf_nat not in yet)",
              fail == 0 and all(k.mods[m]["state"] == "LOADED" for m in MODS) and failed, str(failed))


# ---- live install, removal and the firewall include ----

def prepare(r):
    for path, body in (("/sbin/insmod", RECORDER % "insmod"), ("/sbin/rmmod", RMMOD),
                       ("/usr/sbin/conntrack", RECORDER % "conntrack")):
        if os.path.lexists(r.path(path)):
            os.remove(r.path(path))
        open(r.path(path), "w").write(body)
        os.chmod(r.path(path), 0o755)
    open(os.path.join(r.work, "modules"), "w").write("")


def loaded(r, mods=MODS, busy=()):
    open(os.path.join(r.work, "modules"), "w").write("".join(f"{m} 16384 0 - Live 0x00000000\n" for m in mods))
    open(os.path.join(r.work, "busy"), "w").write("".join(m + "\n" for m in busy))


def run(r, script):
    """SCRIPT's output (stderr included) and rc, then ==rec and the recorded calls. Each call is a new sandbox with
    an empty /tmp, so uncommitted uci changes (/tmp/.uci) must be made in the same call."""
    return r.sh(": > /tmp/w/rec; { " + script + "; } 2>&1; echo rc=$?; echo ==rec; cat /tmp/w/rec",
                extra=["--ro-bind", os.path.join(r.work, "modules"), "/proc/modules"])


def recorded(out):
    return out.split("==rec\n", 1)[1].splitlines() if "==rec\n" in out else []


def out_of(o):
    return ("\n" + o).split("\n==rec\n", 1)[0].rsplit("\nrc=", 1)[0][1:]


def fw(r):
    return open(r.path("etc/config/firewall"), "rb").read()


def fw_section(r):
    return out_of(run(r, f"uci -q show firewall.{SEC}")[1])


def syntax(rep, rootfs):
    r = pkgroot.Root(rootfs)
    try:
        for s in SCRIPTS:
            r.put(os.path.join(PKG, s))
        r.put(os.path.join(PKG, "root", INCLUDE.lstrip("/")))
        rc, o = r.sh("for f in " + " ".join(SCRIPTS) + " firewall.include; do sh -n /tmp/w/$f || echo BAD $f; done")
        rep.check("scripts and the include parse with the stock BusyBox sh -n", rc == 0 and "BAD" not in o, o)
    finally:
        r.close()


def per_root(rep, rootfs, ipk):
    tag = os.path.basename(rootfs.rstrip("/"))
    local = "/tmp/w/" + os.path.basename(ipk)
    r = pkgroot.Root(rootfs)
    try:
        prepare(r)
        r.put(ipk)
        before, fw0 = r.snapshot(), fw(r)
        rc, o = run(r, "/bin/opkg install " + local)
        rec = recorded(o)
        rep.check(f"{tag}: install accepted", "rc=0" in o and "rror" not in out_of(o), o)
        rep.check(f"{tag}: the five modules insmod'ed in dependency order, nothing else recorded",
                  rec == [f"insmod /lib/modules/4.1.52/{m}.ko" for m in MODS], o)
        rep.check(f"{tag}: postinst says where the NAT rules go", "family 'ipv6'" in o and "firewall reload" in o, o)
        rep.check(f"{tag}: /etc/config/firewall is the stock file plus exactly the include block",
                  fw(r) == fw0 + BLOCK.encode(), fw(r)[-300:].decode())
        rep.check(f"{tag}: uci sees firewall.{SEC} (type script, path, reload 0); nothing uncommitted",
                  fw_section(r) == FW_SECTION and not out_of(run(r, "uci -q changes firewall")[1]), fw_section(r))
        after = r.snapshot()
        rep.check(f"{tag}: the include script is installed 0755", after.get(INCLUDE.lstrip("/"), ("",))[:2] == ("f", 0o755))
        loaded(r)
        rc, o = run(r, INCLUDE)
        rep.check(f"{tag}: the include with ip6table_nat loaded: conntrack -D -s ::/0, rc 0",
                  "rc=0" in o and recorded(o) == ["conntrack -D -s ::/0"], o)
        loaded(r, [m for m in MODS if m != "ip6table_nat"])
        rc, o = run(r, INCLUDE)
        rep.check(f"{tag}: the include without ip6table_nat: no conntrack call, rc 0", "rc=0" in o and not recorded(o), o)
        loaded(r)
        rc, o = run(r, "/bin/opkg remove " + NAME)
        loaded(r, [])
        rep.check(f"{tag}: removal accepted; the five rmmod'ed in reverse order",
                  "rc=0" in o and recorded(o) == [f"rmmod {m}" for m in reversed(MODS)], o)
        rep.check(f"{tag}: after removal /etc/config/firewall is byte for byte the stock file", fw(r) == fw0,
                  fw(r)[-300:].decode())
        d = pkgroot.diff(before, r.snapshot())
        lib = d.pop("lib", None)   # the known kmod quirk: the ipk's ./lib/ sets the MR22.1 image's 0775 /lib to 0755
        rep.check(f"{tag}: after removal the root is the stock root again"
                  + (" (except /lib 0775 -> 0755, the known kmod quirk)" if lib else ""),
                  not d and lib in (None, (("d", 0o775, None), ("d", 0o755, None))), str(d) + str(lib))
    finally:
        r.close()


def standin(out):
    """A labelled test stand-in that depends on kmod-ipt-nat6 (an empty package)."""
    d = tempfile.mkdtemp(dir=out)
    os.makedirs(os.path.join(d, "root"))
    open(os.path.join(d, "control"), "w").write(
        f"Package: nat6-user-standin\nVersion: 1\nArchitecture: arm_cortex-a9\nDepends: {NAME}\n"
        "Maintainer: stand-in\nDescription: TEST STAND-IN: a package that depends on kmod-ipt-nat6\nSourceDateEpoch: 0\n")
    return pkgroot.build_ipk(d, out)


def sequences(rep, rootfs, ipk, out):
    tag = os.path.basename(rootfs.rstrip("/"))
    local = "/tmp/w/" + os.path.basename(ipk)
    up = pkgroot.build_ipk(PKG, os.path.join(out, "up"), version=VERSION[:-1] + "2")

    def fresh():
        r = pkgroot.Root(rootfs)
        prepare(r)
        r.put(ipk)
        return r

    r = fresh()
    try:
        fw0 = fw(r)
        run(r, "/bin/opkg install " + local)
        loaded(r, MODS, busy=("ip6table_nat", "ip6t_MASQUERADE", "nf_nat_masquerade_ipv6", "nf_nat_ipv6"))
        rc, o = run(r, "/bin/opkg remove " + NAME)
        rep.check(f"{tag}: removal with the nat table and MASQUERADE in use: rmmod tried in order, a 'stays loaded "
                  "until the next boot' line for each module in use, removal goes ahead, the firewall file restored",
                  "rc=0" in o and recorded(o) == [f"rmmod {m}" for m in reversed(MODS)]
                  and all(f"kmod-ipt-nat6: {m} is in use; it stays loaded until the next boot" in o
                          for m in ("ip6table_nat", "ip6t_MASQUERADE", "nf_nat_masquerade_ipv6", "nf_nat_ipv6"))
                  and "ip6t_NPT is in use" not in o and fw(r) == fw0
                  and not os.path.exists(r.path("lib/modules/4.1.52/ip6table_nat.ko")), o)
    finally:
        r.close()

    r = fresh()
    try:
        show0 = out_of(run(r, "uci -q show firewall")[1])
        run(r, "/bin/opkg install " + local)
        # a later uci commit rewrites the file in uci's form (the include last)
        run(r, "uci set firewall.later=rule; uci commit firewall; uci delete firewall.later; uci commit firewall")
        canon = fw(r)
        rc, o = run(r, "/bin/opkg remove " + NAME)
        rep.check(f"{tag}: after a later uci commit (uci's form): the section is cut off, the file is uci's output "
                  "without it, the uci content is the stock one",
                  "rc=0" in o and canon.endswith(CANON.encode()) and fw(r) == canon[:-len(CANON)]
                  and out_of(run(r, "uci -q show firewall")[1]) == show0, fw(r)[-200:].decode())
    finally:
        r.close()

    r = fresh()
    try:
        show0 = out_of(run(r, "uci -q show firewall")[1])
        run(r, "/bin/opkg install " + local)
        run(r, f"uci set firewall.{SEC}.reload=1; uci commit firewall")
        rc, o = run(r, "/bin/opkg remove " + NAME)
        rep.check(f"{tag}: an edited section: removal deletes it with uci (uci content = stock, nothing uncommitted)",
                  "rc=0" in o and out_of(run(r, "uci -q show firewall")[1]) == show0
                  and not out_of(run(r, "uci -q changes firewall")[1]), o)
    finally:
        r.close()

    r = fresh()
    try:
        fw0 = fw(r)
        pending = "uci set firewall.userrule=rule; uci set firewall.userrule.name=pending"
        rc, o = run(r, pending + "; /bin/opkg install " + local + "; uci -q changes firewall")
        rep.check(f"{tag}: install with uncommitted firewall changes: the block appended, the changes still pending, "
                  "not committed", "rc=0" in o and fw(r) == fw0 + BLOCK.encode()
                  and "firewall.userrule.name='pending'" in o and fw_section(r) == FW_SECTION, o)
        rc, o = run(r, pending + "; /bin/opkg remove " + NAME + "; uci -q changes firewall")
        rep.check(f"{tag}: removal with uncommitted changes, the block the tail: cut off (the file = stock), the changes "
                  "still pending", "rc=0" in o and fw(r) == fw0 and "firewall.userrule.name='pending'" in o, o)
        run(r, "/bin/opkg install " + local)
        r.sh("printf \"\\nconfig rule 'later'\\n\\toption name 'later'\\n\" >> /etc/config/firewall")
        fw1 = fw(r)
        rc, o = run(r, pending + "; /bin/opkg remove " + NAME + "; uci -q changes firewall")
        rep.check(f"{tag}: removal with uncommitted changes, another section after the block: the section stays, the file "
                  "unchanged, the commands printed", "rc=0" in o and fw(r) == fw1
                  and f"uci delete firewall.{SEC}; uci commit firewall" in o and "firewall.userrule.name='pending'" in o, o)
    finally:
        r.close()

    r = fresh()
    try:
        r.put(up)
        run(r, "/bin/opkg install " + local)
        fw1 = fw(r)
        loaded(r)
        rc, o = run(r, "/bin/opkg install /tmp/w/" + os.path.basename(up))
        rep.check(f"{tag}: upgrade: accepted, no second block, nothing unloaded or loaded, the 'previous version' note",
                  "rc=0" in o and fw(r) == fw1 and not recorded(o)
                  and "stay the previous version until the next boot" in o
                  and re.search(rf"^{NAME} - {re.escape(VERSION[:-1])}2$", run(r, "/bin/opkg list-installed")[1], re.M), o)
    finally:
        r.close()

    r = fresh()
    try:
        # removal left the nat table and nf_nat_ipv6 in use; a fresh install then loads only the missing three
        run(r, "/bin/opkg install " + local)
        loaded(r, MODS, busy=("ip6table_nat", "nf_nat_ipv6"))
        run(r, "/bin/opkg remove " + NAME)
        loaded(r, ["nf_nat_ipv6", "ip6table_nat"])
        rc, o = run(r, "/bin/opkg install " + local)
        rep.check(f"{tag}: reinstall while two modules stayed loaded: only the other three insmod'ed, the 'previous "
                  "version' note instead of the 'loaded' note",
                  "rc=0" in o and recorded(o) == [f"insmod /lib/modules/4.1.52/{m}.ko" for m in MODS
                                                  if m not in ("nf_nat_ipv6", "ip6table_nat")]
                  and "stay the previous version until the next boot" in o and "IPv6 NAT is loaded" not in o, o)
    finally:
        r.close()

    r = fresh()
    try:
        # an insmod that fails: said so, no "loaded" claim
        open(r.path("sbin/insmod"), "w").write('#!/bin/sh\necho "insmod $*" >> /tmp/w/rec\ncase "$1" in *nf_nat_ipv6.ko) exit 1 ;; esac\n')
        rc, o = run(r, "/bin/opkg install " + local)
        rep.check(f"{tag}: a failed insmod: named, and the 'NOT fully loaded' line instead of 'IPv6 NAT is loaded'",
                  "insmod nf_nat_ipv6 failed" in o and "NOT fully loaded" in o and "IPv6 NAT is loaded" not in o, o)
    finally:
        r.close()

    r = fresh()
    try:
        # a user's own section of the same name (another path): install leaves it, removal leaves it
        run(r, f"uci set firewall.{SEC}=include; uci set firewall.{SEC}.path=/root/mine.sh; uci commit firewall")
        fw1 = fw(r)
        run(r, "/bin/opkg install " + local)
        same = fw(r) == fw1
        rc, o = run(r, "/bin/opkg remove " + NAME)
        rep.check(f"{tag}: a user's section named {SEC} with another path: neither install nor removal touches it",
                  "rc=0" in o and same and fw(r) == fw1, o)
    finally:
        r.close()

    r = fresh()
    try:
        # removal with an IPv6 NAT rule still configured: warned, rule kept
        run(r, "/bin/opkg install " + local)
        run(r, "uci set firewall.nat6_vpnz=nat; uci set firewall.nat6_vpnz.family=ipv6; uci set firewall.nat6_vpnz.src=vpnz; "
               "uci add firewall nat >/dev/null; uci set firewall.@nat[-1].family=ipv4; uci commit firewall")
        rc, o = run(r, "/bin/opkg remove " + NAME)
        rep.check(f"{tag}: removal with an IPv6 'config nat' left: a warning naming it, none for the IPv4 one, the rule kept",
                  "rc=0" in o and "firewall.nat6_vpnz is an IPv6 NAT rule" in o and o.count("is an IPv6 NAT rule") == 1
                  and "family='ipv6'" in out_of(run(r, "uci -q show firewall.nat6_vpnz")[1]), o)
    finally:
        r.close()

    r = fresh()
    try:
        fw0 = fw(r)
        status = open(r.path("usr/lib/opkg/status")).read()
        kver = pkgroot.kernel_version(status)
        run(r, "sed -i 's/^Version: %s$/Version: %s/' /usr/lib/opkg/status" % (re.escape(kver), "git_other-1-" + "0" * 32))
        dependent = standin(out)
        r.put(dependent)
        changed = r.snapshot()
        rc, o = run(r, "/bin/opkg install " + local)
        rep.check(f"{tag}: another kernel, the local file alone: opkg refuses (Depends), nothing changed",
                  "rc=0" not in o and "Cannot satisfy the following dependencies" in o and not recorded(o)
                  and not pkgroot.diff(changed, r.snapshot()), o)
        rc, o = run(r, "/bin/opkg install " + local + " /tmp/w/" + os.path.basename(dependent))
        installed = run(r, "/bin/opkg list-installed")[1]
        rep.check(f"{tag}: another kernel, with a package that depends on it on the same command line (opkg then skips "
                  "the kmod's Depends): preinst refuses, nothing installed, loaded or changed",
                  "kmod-ipt-nat6: refused: the installed kernel package" in o and not recorded(o)
                  and not re.search(rf"^{NAME} ", installed, re.M)
                  and not os.path.exists(r.path("lib/modules/4.1.52/nf_nat_ipv6.ko"))
                  and not os.path.exists(r.path(MODULES_D)) and fw(r) == fw0, o)
        d = os.path.join(r.work, "feed")
        os.makedirs(d)
        shutil.copy(ipk, d)
        subprocess.run([sys.executable, os.path.join(REPO, "scripts/make-feed.py"), d], check=True, capture_output=True)
        open(os.path.join(r.work, "feed.conf"), "w").write(pkgroot.OPKG_CONF + "src tch file:///tmp/w/feed\n")
        run(r, "/bin/opkg -f /tmp/w/feed.conf update")
        rc, o = run(r, "/bin/opkg -f /tmp/w/feed.conf install " + NAME)
        rep.check(f"{tag}: another kernel, from a feed by name: opkg refuses (Depends), nothing changed",
                  "rc=0" not in o and "Cannot satisfy the following dependencies" in o
                  and not pkgroot.diff(changed, r.snapshot()), o)
    finally:
        r.close()

    live, off = fresh(), pkgroot.Root(rootfs)
    try:
        off.put(ipk)
        s0 = live.snapshot()
        run(live, "/bin/opkg install " + local)
        live_d = pkgroot.diff(s0, live.snapshot())
        s1 = off.snapshot()
        fw0 = fw(off)
        rc, o = off.offline_opkg(rootfs, "--force-postinstall install " + local)
        offroot = os.path.join(off.work, "off")
        off_d = pkgroot.diff(s1, off.snapshot(offroot))
        rep.check(f"{tag}: offline root (IPKG_INSTROOT): accepted, the same files and modes as a live install, the block "
                  "appended once", rc == 0 and set(off_d) == set(live_d)
                  and all(off_d[k][1] == live_d[k][1] for k in live_d)
                  and open(os.path.join(offroot, "etc/config/firewall"), "rb").read() == fw0 + BLOCK.encode(),
                  f"{o}\n{set(off_d) ^ set(live_d)}")
        rc, o = off.offline_opkg(rootfs, "--force-postinstall --force-reinstall install " + local)
        rep.check(f"{tag}: offline root: a second postinst run does not add the block twice",
                  open(os.path.join(offroot, "etc/config/firewall")).read().count(f"config include '{SEC}'") == 1, o)
    finally:
        live.close()
        off.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rootfs", action="append", default=[])
    ap.add_argument("--structure-only", action="store_true")
    a = ap.parse_args()
    rep = pkgroot.Report("kmod-ipt-nat6")
    structure(rep)
    if not a.structure_only:
        if not a.rootfs:
            ap.error("--rootfs is required (or --structure-only)")
        out = tempfile.mkdtemp(prefix="ipt-nat6-test-")
        try:
            syntax(rep, a.rootfs[0])
            ipk = staged(rep, out)
            if ipk:
                for rootfs in a.rootfs:
                    kmodloader(rep, rootfs)
                    per_root(rep, rootfs, ipk)
                sequences(rep, a.rootfs[0], ipk, out)
        finally:
            shutil.rmtree(out, ignore_errors=True)
    return rep.done()


if __name__ == "__main__":
    sys.exit(main())
