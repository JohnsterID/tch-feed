#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Offline test of kmod-crypto-arm-asm with the stock opkg and BusyBox ash (see ../pkgroot.py). Nothing is loaded.
/sbin/insmod, /sbin/rmmod and pcrypt-inst are stateful stand-ins that model the kernel: pcrypt's instances live in
/tmp/w/list (pcrypt-inst add/del/list), loading an asm module or unloading one (rmmod succeeds unless /tmp/w/busy.NAME
exists) empties the list, as the kernel unregisters the instances built on the algorithm it replaces; /proc/modules is
modelled. kmod-crypto-pcrypt is packed with the stand-in in place of its pcrypt-inst binary.

- control: exact kernel pins and nothing else in Depends, licences; the staged modules are build-kmod.py's pins with
  the stock vermagic and no depends; modules.d lists the four; the ipk builds reproducibly with its licence notices
  (the CRYPTOGAMS licence, ghash-armv4's notice and OpenSSL's LICENSE among them);
- alone, by name from a file:// feed: aes-arm, sha1-arm, sha256-arm, ghash-arm insmod'ed in that order, no pcrypt
  call; removal unloads them in reverse;
- after kmod-crypto-pcrypt (instances): the install's insmods drop the instances and pcrypt start creates all three
  again; pcrypt stopped (enabled, no instances): left without instances; pcrypt disabled but running: recreated;
- upgrade from 2026.11.21-1 (aes/sha only, loaded, pcrypt instances): only ghash-arm insmod'ed, the instances created
  again, the hint for the loaded three; an upgrade with every module loaded (-2 -> -3): no insmod or rmmod, the hint,
  no pcrypt call; a fresh install with the modules already loaded (left by an in-use removal): no insmod, no hint,
  no pcrypt call;
- removal: unused with instances: rmmods in reverse, instances recreated; partly in use (aes_arm and sha1_arm): two
  in-use messages, ghash_arm and sha256_arm unloaded, instances recreated; all in use: four messages, no pcrypt call;
- pcrypt start failing (add fails): the logread hint, rc 0;
- both packages in one command, in both command-line orders: three instances at the end; both removed in one command,
  in both orders: rc 0, no error, the root is the stock root again (/lib 0775 -> 0755 aside on MR22.1, the known kmod
  quirk);
- kernel pin: by name from the feed refused; as a local file refused too (opkg's pin or the preinst);
- offline root (opkg -o, as an image build), install and removal: the files, no insmod, rmmod or pcrypt-inst call
  (opkg 2020 runs no prerm for an offline removal, so prerm's IPKG_INSTROOT guard is defence only);
- its own preinst refuses another kernel.
Usage: run.py --rootfs ROOTFS [--rootfs ROOTFS ...] [--structure-only]
"""
import argparse, importlib.util, os, re, shutil, subprocess, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import pkgroot

REPO = pkgroot.REPO
PKGS = os.path.join(REPO, "packages")
NAME, VERSION = "kmod-crypto-arm-asm", "2026.12.14-1"
PIN = "git_gitolite_openwrt__openwrt_broadcom_bcm963xx_5_02L_07_git-tch_bcm5_02L_07patch1-1-dd8ba54e40bfed7fbfc03841eba8fcc5"
PIN_MR22 = "git_gitolite_openwrt__openwrt_broadcom_bcm963xx_5_02L_07_git-tch_bcm5_02L_07patch1-1-7ccab18b461e7dbcd98a4827bd1f494a"
KPIN = f"kernel (= {PIN}) | kernel (= {PIN_MR22})"
FILES = ["aes-arm", "sha1-arm", "sha256-arm", "ghash-arm"]
OLD_FILES = FILES[:3]   # 2026.11.21-1
OLD = os.path.join(os.path.dirname(os.path.abspath(__file__)), "old-2026.11.21-1")   # its control file and scripts
MODS = [f.replace("-", "_") for f in FILES]
# Loading or unloading a module drops the instances built on what it replaces, as the kernel does: aes feeds all three
# AEADs, sha1 and sha256 one authenc each, ghash only rfc4106(gcm(aes)).
DROP = ('drop() { touch /tmp/w/list; grep -v -e "$1" /tmp/w/list > /tmp/w/list.n; mv /tmp/w/list.n /tmp/w/list; }\n'
        'case "$1" in\n'
        '*aes-arm.ko|aes_arm) : > /tmp/w/list ;;\n'
        '*sha1-arm.ko|sha1_arm) drop "^authenc(hmac(sha1)," ;;\n'
        '*sha256-arm.ko|sha256_arm) drop "^authenc(hmac(sha256)," ;;\n'
        '*ghash-arm.ko|ghash_arm) drop "^rfc4106(" ;;\n'
        'esac\n')
INSMOD = '#!/bin/sh\necho "insmod $*" >> /tmp/w/rec\n' + DROP + 'exit 0\n'
RMMOD = '#!/bin/sh\necho "rmmod $*" >> /tmp/w/rec\n[ -e /tmp/w/busy.$1 ] && exit 1\n' + DROP + 'exit 0\n'
RECORDER = '#!/bin/sh\necho "%s $*" >> /tmp/w/rec\n'
# pcrypt-inst with the list format the real tool prints (inner name first)
TOOL = r"""#!/bin/sh
echo "pcrypt-inst $*" >> /tmp/w/rec
touch /tmp/w/list
case "$1" in
list) cat /tmp/w/list ;;
add) [ -e /tmp/w/addfail ] && exit 1
     awk -v n="$2" '$1 == n {f = 1} END {exit !f}' /tmp/w/list ||
       { echo "$2 pcrypt($2) refcnt 1" >> /tmp/w/list; echo "created $2" >> /tmp/w/rec; } ;;
del) awk -v n="$2" '$1 != n' /tmp/w/list > /tmp/w/list.n; mv /tmp/w/list.n /tmp/w/list ;;
esac
exit 0
"""
FEED = "/bin/opkg -f /tmp/w/feed.conf "


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), os.path.join(REPO, "scripts", name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


bk = load("build-kmod")


def field(text, key):
    m = re.search(rf"^{key}: (.*)$", text, re.M)
    return m.group(1) if m else None


def structure(rep):
    c = open(os.path.join(PKGS, NAME, "control")).read()
    rep.check("control: Version, Architecture, Depends = the two kernel pins only",
              field(c, "Version") == VERSION and field(c, "Architecture") == "arm_cortex-a9"
              and field(c, "Depends") == KPIN, c)
    rep.check("control: License GPL-2.0-only AND GPL-2.0-or-later AND GPL-3.0-or-later",
              field(c, "License") == "GPL-2.0-only AND GPL-2.0-or-later AND GPL-3.0-or-later")
    rep.check("modules.d/09-crypto-arm-asm lists aes-arm, sha1-arm, sha256-arm, ghash-arm",
              open(os.path.join(PKGS, NAME, "root/etc/modules.d/09-crypto-arm-asm")).read().split() == FILES)
    rep.check("no conffiles", not os.path.exists(os.path.join(PKGS, NAME, "conffiles")))
    rep.check("licence notices include the CRYPTOGAMS licence, ghash-armv4's notice and OpenSSL's LICENSE",
              {"CRYPTOGAMS-LICENSE", "openssl-ghash-armv4-NOTICE", "openssl-LICENSE"} <= set(pkgroot.licence_names(NAME)))
    ossl = bk.CRYPTO_ARM_ASM["openssl"]
    rep.check("build-kmod.py's OpenSSL input is a fetch-sources entry with the same pin",
              any(i["name"] == ossl["tarball"] and i["pin"] == ossl["sha256"]
                  for i in load("fetch-sources").entries()))


def staged(rep):
    ok = True
    for f in FILES:
        p = os.path.join(PKGS, NAME, "root/lib/modules/4.1.52", f + ".ko")
        good = os.path.isfile(p) and pkgroot.sha(p) == bk.CRYPTO_ARM_ASM["modules"][f]
        data = open(p, "rb").read() if good else b""
        good = good and (bk.modinfo(data, "vermagic") or "").startswith(bk.VERMAGIC) and bk.modinfo(data, "depends") == ""
        ok &= rep.check(f"staged {f}.ko is the pinned build, stock vermagic, no depends", good)
    return ok


def prepare(r, ipks):
    for path, text in (("/sbin/insmod", INSMOD), ("/sbin/rmmod", RMMOD), ("/bin/ubus", RECORDER % "ubus")):
        if os.path.lexists(r.path(path)):
            os.remove(r.path(path))
        open(r.path(path), "w").write(text)
        os.chmod(r.path(path), 0o755)
    loaded(r, [])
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


def loaded(r, mods):
    open(os.path.join(r.work, "modules"), "w").write("".join(f"{m} 16384 0 - Live 0x00000000\n" for m in mods))


def instances(r):
    """pcrypt's instances (sorted: a partial drop re-creates some at the end of the list)."""
    p = os.path.join(r.work, "list")
    return sorted(l.split()[0] for l in open(p).read().splitlines()) if os.path.exists(p) else []


def created(lines):
    return [l.split(" ", 1)[1] for l in lines if l.startswith("created ")]


def flag(r, name, on=True):
    p = os.path.join(r.work, name)
    if on:
        open(p, "w").close()
    elif os.path.exists(p):
        os.remove(p)


def asm_insmods(lines):
    return [l.split("/")[-1] for l in lines if l.startswith("insmod") and any(f"/{f}.ko" in l for f in FILES)]


def adds(lines):
    return [l for l in lines if l.startswith("pcrypt-inst add")]


def touched(lines):
    return [l for l in lines if l.startswith(("insmod", "rmmod", "pcrypt-inst add", "pcrypt-inst del"))]


def pcrypt_variant(out):
    """kmod-crypto-pcrypt packed with the stateful pcrypt-inst stand-in in place of the ARM binary."""
    d = os.path.join(out, "pcrypt-variant")
    shutil.copytree(os.path.join(PKGS, "kmod-crypto-pcrypt"), d, symlinks=True)
    tool = os.path.join(d, "root/usr/sbin/pcrypt-inst")
    open(tool, "w").write(TOOL)
    os.chmod(tool, 0o755)
    return pkgroot.build_ipk(d, os.path.join(out, "pv"))


_OLD = {}


def old_ipk(out):
    """2026.11.21-1: its control and scripts from OLD, this tree's payload without ghash-arm (the three
    modules are byte-identical; the payload itself is a build output and not in git)."""
    if "ipk" not in _OLD:
        d = os.path.join(out, "old-variant")
        shutil.copytree(os.path.join(PKGS, NAME), d, symlinks=True)
        os.remove(os.path.join(d, "root/lib/modules/4.1.52/ghash-arm.ko"))
        open(os.path.join(d, "root/etc/modules.d/09-crypto-arm-asm"), "w").write("".join(f + "\n" for f in OLD_FILES))
        for name in ("control", "preinst", "postinst", "prerm", "postrm"):   # as published in 2026.11.21-1
            shutil.copyfile(os.path.join(OLD, name), os.path.join(d, name))
        _OLD["ipk"] = pkgroot.build_ipk(d, os.path.join(out, "old"), version="2026.11.21-1")
    return _OLD["ipk"]


AEADS = sorted(["rfc4106(gcm(aes))", "authenc(hmac(sha1),cbc(aes))", "authenc(hmac(sha256),cbc(aes))"])
CLEAN = (f"/bin/opkg remove {NAME}; /bin/opkg remove kmod-crypto-pcrypt; /bin/opkg remove kmod-crypto-gcm;"
         " rm -f /etc/pcrypt.conf /tmp/w/list")


def per_root(rep, rootfs, ipks, out):
    tag = os.path.basename(os.path.dirname(rootfs.rstrip("/"))) or os.path.basename(rootfs.rstrip("/"))
    r = pkgroot.Root(rootfs)
    c = lambda label, ok, o="": rep.check(f"{tag}: {label}", ok, o)
    try:
        prepare(r, ipks)
        stock = r.snapshot()
        o = run(r, FEED + "install " + NAME)
        c("alone by name: aes-arm, sha1-arm, sha256-arm, ghash-arm insmod'ed in that order, no pcrypt call, the message",
          "rc=0" in o and asm_insmods(rec(o)) == [f + ".ko" for f in FILES] and not adds(rec(o))
          and "use the ARM assembler" in o, o)
        loaded(r, MODS)
        o = run(r, "/bin/opkg remove " + NAME)
        loaded(r, [])
        c("alone, removal: rmmod ghash_arm, sha256_arm, sha1_arm, aes_arm, no pcrypt call",
          "rc=0" in o and [l for l in rec(o) if l.startswith("rmmod")] == ["rmmod " + m for m in reversed(MODS)]
          and not adds(rec(o)), o)
        # kmod-crypto-pcrypt with instances
        o = run(r, FEED + "install kmod-crypto-pcrypt")
        c("pcrypt installed: three instances (model)", "rc=0" in o and instances(r) == AEADS, o)
        o = run(r, FEED + "install " + NAME)
        c("install with pcrypt instances: insmods drop them, pcrypt start creates all three again after the insmods",
          "rc=0" in o and len(asm_insmods(rec(o))) == 4 and len(adds(rec(o))) == 3
          and rec(o).index(adds(rec(o))[0]) > max(i for i, l in enumerate(rec(o)) if "-arm.ko" in l)
          and instances(r) == AEADS, o)
        # upgrade from 2026.11.21-1 (three modules) with them loaded and pcrypt instances: ghash-arm is new
        loaded(r, MODS)
        o = run(r, "/bin/opkg remove " + NAME)
        loaded(r, [])
        r.put(old_ipk(out))
        o = run(r, "/bin/opkg install /tmp/w/" + os.path.basename(old_ipk(out)))
        c("2026.11.21-1 installed with pcrypt instances: three insmods, instances recreated",
          "rc=0" in o and asm_insmods(rec(o)) == [f + ".ko" for f in OLD_FILES] and instances(r) == AEADS, o)
        loaded(r, MODS[:3])
        r.put([p for p in ipks if os.path.basename(p).startswith(NAME)][0])
        o = run(r, f"/bin/opkg install /tmp/w/{NAME}_{VERSION}_arm_cortex-a9.ipk")
        c("upgrade from 2026.11.21-1: only ghash-arm insmod'ed, no asm rmmod, only the GCM instance created again after it, the hint",
          "rc=0" in o and asm_insmods(rec(o)) == ["ghash-arm.ko"]
          and not any(l.startswith("rmmod") and l.split()[-1] in MODS for l in rec(o))
          and len(adds(rec(o))) == 3 and rec(o).index(adds(rec(o))[0]) > rec(o).index(
              [l for l in rec(o) if "ghash-arm.ko" in l][0])
          and "stay the previous version" in o and instances(r) == AEADS and created(rec(o)) == ["rfc4106(gcm(aes))"]
          and "see logread" not in o and os.path.exists(r.path("lib/modules/4.1.52/ghash-arm.ko"))
          and open(r.path("etc/modules.d/09-crypto-arm-asm")).read().split() == FILES, o)
        # upgrade with every module loaded
        loaded(r, MODS)
        new = pkgroot.build_ipk(os.path.join(PKGS, NAME), tempfile.mkdtemp(dir=out), version="2026.12.14-2")
        r.put(new, f"{NAME}_2026.12.14-2_arm_cortex-a9.ipk")
        o = run(r, f"/bin/opkg install /tmp/w/{NAME}_2026.12.14-2_arm_cortex-a9.ipk")
        c("upgrade with the modules loaded: no insmod, rmmod or pcrypt call, the hint, instances kept",
          "rc=0" in o and not touched(rec(o)) and "stay the previous version" in o and instances(r) == AEADS, o)
        # removal partly in use
        flag(r, "busy.aes_arm"); flag(r, "busy.sha1_arm")
        o = run(r, "/bin/opkg remove " + NAME)
        c("removal, aes_arm and sha1_arm in use: two in-use messages, ghash_arm and sha256_arm unloaded, instances recreated",
          "rc=0" in o and o.count("stays loaded until the next boot") == 2 and "aes-arm is in use" in o
          and "sha1-arm is in use" in o and len(adds(rec(o))) == 3 and instances(r) == AEADS
          and [l for l in rec(o) if l.startswith("rmmod") and l.split()[-1] in MODS]
          == ["rmmod ghash_arm", "rmmod sha256_arm", "rmmod sha1_arm", "rmmod aes_arm"]
          and sorted(created(rec(o))) == sorted(["rfc4106(gcm(aes))", "authenc(hmac(sha256),cbc(aes))"])
          and not os.path.exists(r.path("lib/modules/4.1.52/aes-arm.ko")), o)
        # fresh install with every module still loaded
        o = run(r, FEED + "install " + NAME)
        c("fresh install with the modules already loaded: no insmod, no hint, no pcrypt call",
          "rc=0" in o and not touched(rec(o)) and "stay the previous version" not in o, o)
        # removal, all in use
        flag(r, "busy.sha256_arm"); flag(r, "busy.ghash_arm")
        o = run(r, "/bin/opkg remove " + NAME)
        c("removal, every module in use: four in-use messages, no pcrypt call, instances kept",
          "rc=0" in o and o.count("stays loaded until the next boot") == 4 and not adds(rec(o))
          and instances(r) == AEADS, o)
        for m in MODS:
            flag(r, "busy." + m, False)
        loaded(r, [])
        o = run(r, FEED + "install " + NAME)
        loaded(r, MODS)
        o = run(r, "/bin/opkg remove " + NAME)
        c("removal, unused, with instances: rmmods in reverse, then all three recreated",
          "rc=0" in o and [l for l in rec(o) if l.startswith("rmmod") and l.split()[-1] in MODS]
          == ["rmmod " + m for m in reversed(MODS)]
          and len(adds(rec(o))) == 3 and rec(o).index(adds(rec(o))[0]) > rec(o).index("rmmod aes_arm")
          and instances(r) == AEADS, o)
        # pcrypt stopped but enabled: no instances, none created
        loaded(r, ["pcrypt", "padata"])
        run(r, "/etc/init.d/pcrypt stop")
        loaded(r, [])
        o = run(r, FEED + "install " + NAME)
        c("pcrypt stopped (enabled, no instances): modules loaded, no instance created",
          "rc=0" in o and len(asm_insmods(rec(o))) == 4 and not adds(rec(o)) and instances(r) == [], o)
        loaded(r, MODS)
        o = run(r, "/bin/opkg remove " + NAME)
        loaded(r, [])
        c("pcrypt stopped, removal: no instance created", "rc=0" in o and not adds(rec(o)) and instances(r) == [], o)
        # pcrypt disabled but running
        run(r, "/etc/init.d/pcrypt start; /etc/init.d/pcrypt disable")
        o = run(r, FEED + "install " + NAME)
        c("pcrypt disabled but with instances: recreated after the insmods",
          "rc=0" in o and len(adds(rec(o))) == 3 and instances(r) == AEADS, o)
        loaded(r, MODS)
        o = run(r, "/bin/opkg remove " + NAME)
        loaded(r, [])
        c("pcrypt disabled but with instances, removal: recreated", "rc=0" in o and instances(r) == AEADS, o)
        # pcrypt start failing
        flag(r, "addfail")
        o = run(r, FEED + "install " + NAME)
        flag(r, "addfail", False)
        c("pcrypt start failing: the logread hint, install rc 0",
          "rc=0" in o and "see logread -e pcrypt" in o and os.path.exists(r.path("lib/modules/4.1.52/aes-arm.ko")), o)
        loaded(r, MODS)
        run(r, CLEAN)
        loaded(r, [])
        # both packages in one command, both orders; both removed in one command, both orders
        for order in (f"kmod-crypto-pcrypt {NAME}", f"{NAME} kmod-crypto-pcrypt"):
            o = run(r, FEED + "install " + order)
            c(f"install {order} in one command: rc 0, four asm insmods, three instances at the end",
              "rc=0" in o and len(asm_insmods(rec(o))) == 4 and instances(r) == AEADS, o)
            loaded(r, MODS + ["pcrypt", "padata"])
            rm = " ".join(reversed(order.split()))
            o = run(r, "/bin/opkg remove " + rm)
            loaded(r, [])
            c(f"remove {rm} in one command: rc 0, no error, both gone",
              "rc=0" in o and not re.search(r"not found|rror", o)
              and not os.path.exists(r.path("lib/modules/4.1.52/aes-arm.ko"))
              and not os.path.exists(r.path("usr/sbin/pcrypt-inst")), o)
            run(r, "/bin/opkg remove kmod-crypto-gcm; rm -f /etc/pcrypt.conf /tmp/w/list")
        d = pkgroot.diff(stock, r.snapshot())
        lib = d.pop("lib", None)
        c("after removal the root is the stock root again",
          not d and lib in (None, (("d", 0o775, None), ("d", 0o755, None))), str(d))
        # kernel pin both ways
        kv = pkgroot.kernel_version(open(r.path("usr/lib/opkg/status")).read())
        run(r, "sed -i 's/^Version: %s$/Version: git_other-1-%s/' /usr/lib/opkg/status" % (re.escape(kv), "0" * 32))
        before = r.snapshot()
        o = run(r, FEED + "install " + NAME)
        c("other kernel, by name from the feed: refused, nothing changed",
          "rc=0" not in o and not pkgroot.diff(before, r.snapshot()), o)
        asm = [p for p in ipks if os.path.basename(p).startswith(NAME)][0]
        r.put(asm)
        o = run(r, "/bin/opkg install /tmp/w/" + os.path.basename(asm))
        c("other kernel, local file: refused, nothing installed",
          "rc=0" not in o and ("refused" in o or "Cannot satisfy" in o)
          and not os.path.exists(r.path("lib/modules/4.1.52/aes-arm.ko")), o)
    finally:
        r.close()


def offline(rep, rootfs, ipks):
    """opkg -o install and removal over a copy, with recorders bound over insmod, rmmod and pcrypt-inst in the
    read-only stock root that the sandbox runs."""
    off = pkgroot.Root(rootfs)
    try:
        asm = [p for p in ipks if os.path.basename(p).startswith(NAME)][0]
        off.put(asm)
        offd = os.path.join(off.work, "off")
        os.rename(off.root, offd)
        os.makedirs(off.root)
        open(os.path.join(off.work, "o.conf"), "w").write(pkgroot.OPKG_CONF)
        os.makedirs(os.path.join(offd, "tmp/lock"), exist_ok=True)
        # /proc/modules with the asm modules loaded, so an unguarded prerm would rmmod them
        open(os.path.join(off.work, "modules"), "w").write("".join(f"{m} 16384 0 - Live 0x00000000\n" for m in MODS))
        binds = ["--ro-bind", os.path.join(off.work, "modules"), "/proc/modules"]
        for name, path in (("insmod", "/sbin/insmod"), ("rmmod", "/sbin/rmmod"), ("pcrypt-inst", "/usr/sbin/pcrypt-inst")):
            stub = off.write("stub-" + name, RECORDER % name, 0o755)
            binds += ["--ro-bind", os.path.join(off.work, "stub-" + name), path]
        def opkg(args):
            cmd = ["bwrap", "--unshare-all", "--uid", "0", "--gid", "0", "--die-with-parent", "--new-session",
                   "--ro-bind", rootfs, "/", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
                   "--bind", off.work, "/tmp/w", *binds, "--clearenv", "--setenv", "PATH", "/usr/sbin:/usr/bin:/sbin:/bin",
                   "--setenv", "IPKG_INSTROOT", "/tmp/w/off", "--", "/bin/sh", "-c",
                   f": > /tmp/w/rec; /bin/opkg -f /tmp/w/o.conf -o /tmp/w/off {args}; echo rc=$?; echo ==rec; cat /tmp/w/rec"]
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            return p.stdout + p.stderr
        if not os.path.exists(os.path.join(rootfs, "usr/sbin/pcrypt-inst")):
            binds = binds[:-3]   # no file to bind over in the stock root; the scripts test -x it first
        o = opkg("--force-postinstall install /tmp/w/" + os.path.basename(asm))
        s = off.snapshot(offd)
        rep.check("offline root, install: accepted, the modules and modules.d in place, no insmod, rmmod or pcrypt call",
                  "rc=0" in o and all(f"lib/modules/4.1.52/{f}.ko" in s for f in FILES)
                  and "etc/modules.d/09-crypto-arm-asm" in s and rec(o) == [], o)
        o = opkg("remove " + NAME)
        s = off.snapshot(offd)
        rep.check("offline root, removal: accepted, the modules gone, no insmod, rmmod or pcrypt call",
                  "rc=0" in o and not any(f"lib/modules/4.1.52/{f}.ko" in s for f in FILES) and rec(o) == [], o)
    finally:
        off.close()


def preinst(rep, rootfs):
    r = pkgroot.Root(rootfs)
    try:
        shutil.copy(os.path.join(PKGS, NAME, "preinst"), os.path.join(r.work, "preinst"))
        rc, o = r.sh("sh /tmp/w/preinst install; echo rc=$?")
        rep.check("preinst on the stock kernel: accepted", "rc=0" in o, o)
        kv = pkgroot.kernel_version(open(r.path("usr/lib/opkg/status")).read())
        r.sh("sed -i 's/^Version: %s$/Version: git_other-1-%s/' /usr/lib/opkg/status" % (re.escape(kv), "0" * 32))
        rc, o = r.sh("sh /tmp/w/preinst install; echo rc=$?")
        rep.check("preinst on another kernel: refused", "rc=1" in o and f"{NAME}: refused" in o, o)
    finally:
        r.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rootfs", action="append", default=[])
    ap.add_argument("--structure-only", action="store_true")
    a = ap.parse_args()
    rep = pkgroot.Report(NAME)
    structure(rep)
    if not a.structure_only:
        if not a.rootfs:
            ap.error("--rootfs is required (or --structure-only)")
        out = tempfile.mkdtemp(prefix="arm-asm-test-")
        try:
            if staged(rep):
                ipks = [pkgroot.build_ipk(os.path.join(PKGS, n), out) for n in ("kmod-crypto-gcm", NAME)]
                ipks.append(pcrypt_variant(out))
                members, ctl, cmembers = pkgroot.ipk_members(ipks[1])
                rep.check("ipk reproducible, licence notices shipped, modules mode 0644",
                          all(m in members for m in pkgroot.licence_members(NAME))
                          and all(members[f"./lib/modules/4.1.52/{f}.ko"].mode & 0o777 == 0o644 for f in FILES))
                for rootfs in a.rootfs:
                    per_root(rep, rootfs, ipks, out)
                offline(rep, a.rootfs[0], ipks)
                preinst(rep, a.rootfs[0])
        finally:
            shutil.rmtree(out, ignore_errors=True)
    return rep.done()


if __name__ == "__main__":
    sys.exit(main())
