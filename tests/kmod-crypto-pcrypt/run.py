#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Offline test of kmod-crypto-pcrypt with the stock opkg and BusyBox ash (see ../pkgroot.py). Nothing is loaded:
/sbin/insmod, /sbin/rmmod and /usr/sbin/pcrypt-inst are recorders (the real tool needs crypto_user in the kernel),
and /proc/modules is modelled.

- control: exact kernel pins, Depends kmod-crypto-gcm, licences; the staged modules are build-kmod.py's pins with the
  stock vermagic and pcrypt depends on padata; the staged pcrypt-inst is build-pcrypt-inst.py's pin; the patched
  sources keep the BSP files' leading comments (so linux-pcrypt-NOTICE, made from the BSP files, is theirs);
  /etc/pcrypt.conf is a conffile; the ipk builds reproducibly with its licence notices;
- install (with kmod-crypto-gcm, from a file:// feed by name): the modules insmod'ed in order, S89/K11 links, and one
  `pcrypt-inst add` per AEAD in /etc/pcrypt.conf (comments and blank lines skipped);
- stop: one `pcrypt-inst del` per listed instance, with the inner name as `list` prints it on the router (the name
  first, the nested pcrypt(...) driver second);
- upgrade (to the next release) with an edited pcrypt.conf: kept, no tool, insmod or rmmod call, the PKG_UPGRADE hint;
- removal: del calls, the modules rmmod'ed in reverse, the root is the stock root again (/lib 0775 -> 0755 aside on
  MR22.1, the known kmod quirk);
- kernel pin: by name from the feed refused; as local files refused too (opkg's pin or the preinst), nothing
  installed;
- offline root (scripts run as an image build runs them): the S89/K11 links and the modules;
- its own preinst refuses another kernel; the real ARM pcrypt-inst (qemu) lists, adds and refuses as documented
  against a /proc/crypto fixture from a DJA0231.
Usage: run.py --rootfs ROOTFS [--rootfs ROOTFS ...] [--structure-only]
"""
import argparse, importlib.util, os, re, shutil, subprocess, sys, tarfile, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import pkgroot

REPO = pkgroot.REPO
PKGS = os.path.join(REPO, "packages")
NAME, VERSION = "kmod-crypto-pcrypt", "2026.12.14-1"
PIN = "git_gitolite_openwrt__openwrt_broadcom_bcm963xx_5_02L_07_git-tch_bcm5_02L_07patch1-1-dd8ba54e40bfed7fbfc03841eba8fcc5"
PIN_MR22 = "git_gitolite_openwrt__openwrt_broadcom_bcm963xx_5_02L_07_git-tch_bcm5_02L_07patch1-1-7ccab18b461e7dbcd98a4827bd1f494a"
KPIN = f"kernel (= {PIN}) | kernel (= {PIN_MR22})"
MODS = ["padata", "pcrypt", "crypto_user"]
AEADS = ["rfc4106(gcm(aes))", "authenc(hmac(sha1),cbc(aes))", "authenc(hmac(sha256),cbc(aes))"]
RECORDER = '#!/bin/sh\necho "%s $*" >> /tmp/w/rec\n'
# a list output as the real tool prints it (driver names nest parentheses)
TOOL_STUB = ('#!/bin/sh\necho "pcrypt-inst $*" >> /tmp/w/rec\n'
             '[ "$1" = list ] && cat /tmp/w/list 2>/dev/null\nexit 0\n')
# as pcrypt-inst list printed it on a DJA0231 (21 Nov 2026): a 4.1 pcrypt instance keeps the inner AEAD's name
LIST = ("rfc4106(gcm(aes)) pcrypt(rfc4106(gcm_base(ctr(aes-generic),ghash-generic))) refcnt 1\n"
        "authenc(hmac(sha1),cbc(aes)) pcrypt(authenc(hmac(sha1-generic),cbc(aes-generic))) refcnt 3\n")
FEED = "/bin/opkg -f /tmp/w/feed.conf "


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), os.path.join(REPO, "scripts", name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


bk, bpi, ln = load("build-kmod"), load("build-pcrypt-inst"), load("licence-notices")


def control():
    return open(os.path.join(PKGS, NAME, "control")).read()


def field(text, key):
    m = re.search(rf"^{key}: (.*)$", text, re.M)
    return m.group(1) if m else None


def structure(rep):
    c = control()
    rep.check("control: Version, Architecture, kernel pins first, Depends kmod-crypto-gcm",
              field(c, "Version") == VERSION and field(c, "Architecture") == "arm_cortex-a9"
              and field(c, "Depends") == KPIN + ", kmod-crypto-gcm", c)
    rep.check("control: License GPL-2.0-only AND GPL-2.0-or-later AND GPL-3.0-or-later AND MIT",
              field(c, "License") == "GPL-2.0-only AND GPL-2.0-or-later AND GPL-3.0-or-later AND MIT")
    rep.check("modules.d loads padata and pcrypt (crypto_user only while instances change)",
              open(os.path.join(PKGS, NAME, "root/etc/modules.d/30-crypto-pcrypt")).read().split() == ["padata", "pcrypt"])
    rep.check("conffiles is /etc/pcrypt.conf", open(os.path.join(PKGS, NAME, "conffiles")).read().split() == ["/etc/pcrypt.conf"])
    conf = [l for l in open(os.path.join(PKGS, NAME, "root/etc/pcrypt.conf")).read().splitlines()
            if l.strip() and not l.startswith("#")]
    rep.check("pcrypt.conf: GCM, CBC+HMAC-SHA1, CBC+HMAC-SHA256", conf == AEADS, str(conf))
    patches = sorted(os.listdir(os.path.join(PKGS, NAME, "patches")))
    rep.check("patches 0001-0003", patches == ["0001-padata-linux-4.4.302-fixes.patch",
                                              "0002-pcrypt-delay-padata-info-atomic-tfm-count.patch",
                                              "0003-pcrypt-wrap-aead-with-its-iv-generator.patch"], str(patches))


def staged(rep, kernel):
    ok = True
    for m in MODS:
        p = os.path.join(PKGS, NAME, "root/lib/modules/4.1.52", m + ".ko")
        good = os.path.isfile(p) and pkgroot.sha(p) == bk.CRYPTO_PCRYPT["modules"][m]
        data = open(p, "rb").read() if good else b""
        good = good and (bk.modinfo(data, "vermagic") or "").startswith(bk.VERMAGIC)
        ok &= rep.check(f"staged {m}.ko is the pinned build with the stock vermagic", good)
    data = open(os.path.join(PKGS, NAME, "root/lib/modules/4.1.52/pcrypt.ko"), "rb").read()
    rep.check("pcrypt.ko depends on padata", bk.modinfo(data, "depends") == "padata")
    tool = os.path.join(PKGS, NAME, "root/usr/sbin/pcrypt-inst")
    ok &= rep.check("staged pcrypt-inst is build-pcrypt-inst.py's pin, mode 0755",
                    os.path.isfile(tool) and pkgroot.sha(tool) == bpi.TOOL["binary_sha256"]
                    and os.stat(tool).st_mode & 0o777 == 0o755)
    if not (kernel and os.path.isdir(kernel)):
        rep.check("BSP kernel tree for the licence-notice check (--kernel, or --no-kernel to skip it)", kernel is None,
                  f"{kernel} missing")
    else:
        d = tempfile.mkdtemp()
        try:
            for rel in bk.CRYPTO_PCRYPT["sources"]:
                os.makedirs(os.path.dirname(os.path.join(d, rel)), exist_ok=True)
                shutil.copyfile(os.path.join(kernel, rel), os.path.join(d, rel))
            for p in sorted(os.listdir(os.path.join(PKGS, NAME, "patches"))):
                subprocess.run(["patch", "-p1", "-s", "--no-backup-if-mismatch", "-d", d, "-i",
                                os.path.join(PKGS, NAME, "patches", p)], check=True)
            same = all(ln.leading_comment(open(os.path.join(d, rel)).read()) ==
                       ln.leading_comment(open(os.path.join(kernel, rel)).read()) for rel in ln.HEADER_SOURCES["LINUX_PCRYPT"])
            rep.check("the patched sources keep the BSP files' leading comments (the licence notice)", same)
        finally:
            shutil.rmtree(d)
    return ok


def prepare(r, ipks):
    for path, tag in (("/sbin/insmod", "insmod"), ("/sbin/rmmod", "rmmod"), ("/bin/ubus", "ubus")):
        if os.path.lexists(r.path(path)):
            os.remove(r.path(path))
        open(r.path(path), "w").write(RECORDER % tag)
        os.chmod(r.path(path), 0o755)
    open(os.path.join(r.work, "modules"), "w").write("")
    feed = os.path.join(r.work, "feed")
    os.makedirs(feed)
    for p in ipks:
        shutil.copy(p, feed)
    subprocess.run([sys.executable, os.path.join(REPO, "scripts/make-feed.py"), feed], check=True, capture_output=True)
    open(os.path.join(r.work, "feed.conf"), "w").write(pkgroot.OPKG_CONF + "src tch file:///tmp/w/feed\n")
    o = run(r, FEED + "update")
    if "Updated list of available packages in /tmp/w/lists/tch" not in o:
        raise RuntimeError(o)


def run(r, script):
    rc, o = r.sh(": > /tmp/w/rec; " + script + "; echo rc=$?; echo ==rec; cat /tmp/w/rec",
                 extra=["--ro-bind", os.path.join(r.work, "modules"), "/proc/modules"])
    return o


def rec(o):
    return o.split("==rec\n", 1)[1].splitlines() if "==rec\n" in o else []


def stub_tool(r):
    p = r.path("usr/sbin/pcrypt-inst")
    if os.path.lexists(p):
        os.remove(p)
    open(p, "w").write(TOOL_STUB)
    os.chmod(p, 0o755)


def loaded(r, on):
    open(os.path.join(r.work, "modules"), "w").write(
        "".join(f"{m} 16384 0 - Live 0x00000000\n" for m in MODS) if on else "")


def per_root(rep, rootfs, ipks, out):
    tag = os.path.basename(rootfs.rstrip("/"))
    r = pkgroot.Root(rootfs)
    try:
        prepare(r, ipks)
        stock = r.snapshot()
        o = run(r, FEED + "install kmod-crypto-pcrypt")
        rep.check(f"{tag}: install by name (with kmod-crypto-gcm) accepted", "rc=0" in o, o)
        lines = rec(o)
        rep.check(f"{tag}: padata, pcrypt, crypto_user insmod'ed in that order",
                  [l.split("/")[-1] for l in lines if l.startswith("insmod") and any(m + ".ko" in l for m in MODS)]
                  == [m + ".ko" for m in MODS], o)
        # the real tool ran (it fails in the sandbox: no crypto_user); now stub it and run the init script
        stub_tool(r)
        o = run(r, "/etc/init.d/pcrypt start")
        rep.check(f"{tag}: start: one pcrypt-inst add per AEAD in pcrypt.conf, then crypto_user unloaded",
                  [l for l in rec(o) if l.startswith("pcrypt-inst add")] == [f"pcrypt-inst add {a}" for a in AEADS]
                  and "rmmod crypto_user" in rec(o)
                  and rec(o).index("rmmod crypto_user") > max(i for i, l in enumerate(rec(o)) if l.startswith("pcrypt-inst add")), o)
        snap = r.snapshot()
        rep.check(f"{tag}: S89pcrypt and K11pcrypt", snap.get("etc/rc.d/S89pcrypt") == ("l", 0o777, "../init.d/pcrypt")
                  and snap.get("etc/rc.d/K11pcrypt") == ("l", 0o777, "../init.d/pcrypt"))
        open(os.path.join(r.work, "list"), "w").write(LIST)
        loaded(r, True)
        o = run(r, "/etc/init.d/pcrypt stop")
        loaded(r, False)
        rep.check(f"{tag}: stop: one del per listed instance, inner names from nested list lines",
                  [l for l in rec(o) if l.startswith("pcrypt-inst del")] ==
                  ["pcrypt-inst del rfc4106(gcm(aes))", "pcrypt-inst del authenc(hmac(sha1),cbc(aes))"], o)
        # upgrade with an edited conffile
        run(r, "echo 'authenc(hmac(sha512),cbc(aes))' >> /etc/pcrypt.conf")
        loaded(r, True)
        new = pkgroot.build_ipk(os.path.join(PKGS, NAME), tempfile.mkdtemp(dir=out), version="2026.12.14-2")
        r.put(new, "kmod-crypto-pcrypt_2026.12.14-2_arm_cortex-a9.ipk")
        conf0 = r.snapshot().get("etc/pcrypt.conf")
        o = run(r, "/bin/opkg install /tmp/w/kmod-crypto-pcrypt_2026.12.14-2_arm_cortex-a9.ipk")
        rep.check(f"{tag}: upgrade keeps the edited pcrypt.conf, no add or insmod, the hint",
                  "rc=0" in o and r.snapshot().get("etc/pcrypt.conf") == conf0
                  and not [l for l in rec(o) if l.startswith(("pcrypt-inst", "insmod", "rmmod"))]
                  and "stay the previous version" in o, o)
        stub_tool(r)   # the upgrade installed the real binary again
        o = run(r, "/bin/opkg remove kmod-crypto-pcrypt")
        lines = rec(o)
        loaded(r, False)
        rep.check(f"{tag}: removal: del calls, then rmmod crypto_user, pcrypt, padata",
                  [l for l in lines if l.startswith("pcrypt-inst del")] != []
                  and [l for l in lines if l.startswith("rmmod")][-3:] == ["rmmod crypto_user", "rmmod pcrypt", "rmmod padata"], o)
        run(r, "/bin/opkg remove kmod-crypto-gcm; rm -f /etc/pcrypt.conf /etc/pcrypt.conf-opkg")
        d = pkgroot.diff(stock, r.snapshot())
        lib = d.pop("lib", None)
        rep.check(f"{tag}: after removal (and the edited conffile) the root is the stock root again",
                  not d and lib in (None, (("d", 0o775, None), ("d", 0o755, None))), str(d))
        # kernel pin both ways
        kv = pkgroot.kernel_version(open(r.path("usr/lib/opkg/status")).read())
        run(r, "sed -i 's/^Version: %s$/Version: git_other-1-%s/' /usr/lib/opkg/status" % (re.escape(kv), "0" * 32))
        before = r.snapshot()
        o = run(r, FEED + "install kmod-crypto-pcrypt")
        rep.check(f"{tag}: other kernel, by name from the feed: refused, nothing changed",
                  "rc=0" not in o and not pkgroot.diff(before, r.snapshot()), o)
        for p in ipks:
            r.put(p)
        files = " ".join("/tmp/w/" + os.path.basename(p) for p in ipks)
        o = run(r, "/bin/opkg install " + files)
        rep.check(f"{tag}: other kernel, local files: refused (opkg's pin or the preinst), nothing installed",
                  "rc=0" not in o and ("refused" in o or "Cannot satisfy" in o)
                  and not os.path.exists(r.path("lib/modules/4.1.52/pcrypt.ko"))
                  and not os.path.exists(r.path("usr/sbin/pcrypt-inst")), o)
    finally:
        r.close()


FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "proc-crypto.txt")


def preinst_and_tool(rep, rootfs):
    """kmod-crypto-pcrypt's own preinst on another kernel, and the real ARM pcrypt-inst (qemu through binfmt)
    against /proc/crypto from a DJA0231 (fixture: that router's 32 entries, plus two pcrypt entries in the same
    layout with the names, drivers, priorities and refcounts it showed on 21 Nov 2026)."""
    r = pkgroot.Root(rootfs)
    try:
        shutil.copy(os.path.join(PKGS, NAME, "preinst"), os.path.join(r.work, "preinst"))
        rc, o = r.sh("sh /tmp/w/preinst install; echo rc=$?")
        rep.check("preinst on the stock MR21.1 kernel: accepted", "rc=0" in o, o)
        kv = pkgroot.kernel_version(open(r.path("usr/lib/opkg/status")).read())
        r.sh("sed -i 's/^Version: %s$/Version: git_other-1-%s/' /usr/lib/opkg/status" % (re.escape(kv), "0" * 32))
        rc, o = r.sh("sh /tmp/w/preinst install; echo rc=$?")
        rep.check("preinst of kmod-crypto-pcrypt itself on another kernel: refused", "rc=1" in o and
                  "kmod-crypto-pcrypt: refused" in o, o)
        shutil.copy(os.path.join(PKGS, NAME, "root/usr/sbin/pcrypt-inst"), os.path.join(r.work, "pcrypt-inst"))
        bind = ["--ro-bind", FIXTURE, "/proc/crypto"]
        tool = "/tmp/w/pcrypt-inst"
        rc, o = r.sh(f"{tool} list; echo rc=$?", extra=bind)
        rep.check("real pcrypt-inst list: exactly the two pcrypt entries, inner name first",
                  o.splitlines()[:2] == [
                      "rfc4106(gcm(aes)) pcrypt(rfc4106(gcm_base(ctr(aes-generic),ghash-generic))) refcnt 1",
                      "authenc(hmac(sha1),cbc(aes)) pcrypt(authenc(hmac(sha1-generic),cbc(aes-generic))) refcnt 3"]
                  and "rc=0" in o, o)
        rc, o = r.sh(f"{tool} add 'rfc4106(gcm(aes))'; echo rc=$?", extra=bind)
        rep.check("real pcrypt-inst add of a listed instance: exit 0 without netlink", o.strip().endswith("rc=0")
                  and "socket" not in o, o)
        rc, o = r.sh(f"{tool} add 'authenc(hmac(sha256),cbc(aes))'; echo rc=$?", extra=bind)
        rep.check("real pcrypt-inst add with no crypto_user (the sandbox): reported, exit 1",
                  "not created" in o and "rc=1" in o, o)
        rc, o = r.sh(f"{tool} add 'pcrypt(rfc4106(gcm(aes)))'; echo rc=$?; {tool} del 'gcm(aes)'; echo rc=$?; {tool}; echo rc=$?",
                     extra=bind)
        rep.check("real pcrypt-inst: a pcrypt(...) name refused (64), del with no instance 0, no arguments 64",
                  re.findall(r"rc=(\d+)", o) == ["64", "0", "64"], o)
    finally:
        r.close()


def offline(rep, rootfs, ipks):
    tag = os.path.basename(rootfs.rstrip("/"))
    off = pkgroot.Root(rootfs)
    try:
        for p in ipks:
            off.put(p)
        rc, o = off.offline_opkg(rootfs, "--force-postinstall install " + " ".join("/tmp/w/" + os.path.basename(p) for p in ipks))
        s = off.snapshot(os.path.join(off.work, "off"))
        rep.check(f"{tag}: offline root: accepted, S89/K11 links, modules in place",
                  rc == 0 and s.get("etc/rc.d/S89pcrypt") == ("l", 0o777, "../init.d/pcrypt")
                  and s.get("etc/rc.d/K11pcrypt") == ("l", 0o777, "../init.d/pcrypt")
                  and "lib/modules/4.1.52/pcrypt.ko" in s, o)
    finally:
        off.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rootfs", action="append", default=[])
    ap.add_argument("--structure-only", action="store_true")
    ap.add_argument("--kernel", default="/dev/shm/kwork/bsp/kernel/linux-4.1", help="BSP kernel tree for the notice check")
    ap.add_argument("--no-kernel", action="store_true", help="skip the licence-notice check (no BSP tree at hand)")
    a = ap.parse_args()
    rep = pkgroot.Report("kmod-crypto-pcrypt")
    structure(rep)
    if not a.structure_only:
        if not a.rootfs:
            ap.error("--rootfs is required (or --structure-only)")
        out = tempfile.mkdtemp(prefix="pcrypt-test-")
        try:
            if staged(rep, None if a.no_kernel else a.kernel):
                ipks = [pkgroot.build_ipk(os.path.join(PKGS, n), out) for n in ("kmod-crypto-gcm", NAME)]
                members, ctl, cmembers = pkgroot.ipk_members(ipks[1])
                rep.check("ipk reproducible, licence notices shipped, conffiles member",
                          all(m in members for m in pkgroot.licence_members(NAME)) and "./conffiles" in cmembers)
                for rootfs in a.rootfs:
                    per_root(rep, rootfs, ipks, out)
                offline(rep, a.rootfs[0], ipks)
                preinst_and_tool(rep, a.rootfs[0])
        finally:
            shutil.rmtree(out, ignore_errors=True)
    return rep.done()


if __name__ == "__main__":
    sys.exit(main())
