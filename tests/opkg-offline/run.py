#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Offline opkg checks with each firmware's own opkg: the kernel pin and the wireguard-go conflict.

Runs the firmware's /bin/opkg (ARM, qemu-arm via the host binfmt handler with the F flag) inside bubblewrap with
the stock root filesystem read-only, against a copy of that firmware's installed-package database
(/usr/lib/opkg/status and info/) in an offline root (-o). Package scripts see IPKG_INSTROOT and do nothing.
Nothing touches the host or a router.

Kernel pin (every --rootfs):
  as-is     `--noaction install` of the kmod with the firmware's own `kernel` version: accepted only if it is one of the pins (MR21.1 or MR22.1);
  fake-pin  the same with the `kernel` version changed (any other kernel build): always refused.
Kernel pin, the bundle as local files (with --feed FEED, every --rootfs), as a live install on the router (a
writable copy of the root as the sandbox's /, ../pkgroot.py; offline, opkg 2020 runs preinst only with
--force-postinstall):
kmod-wireguard, wireguard-tools and netifd-proto-wireguard from FEED as three local .ipk files in one install (opkg
2020 installs a dependency named on the same command line without checking its own Depends, so kmod-wireguard's
preinst has to refuse):
  local     the firmware's own kernel: accepted only with a pinned kernel;
  local-fake  another kernel build: refused, no wireguard.ko in the root.
wireguard-go (with --feed FEED and --foreign wireguard-go_*.ipk, on the first --rootfs):
  go-first  wireguard-go marked installed, then `install netifd-proto-wireguard`: refused (Conflicts);
  go-after  the bundle installed from FEED, then `install wireguard-go`: refused (file clash on /usr/bin/wg and
            /lib/netifd/proto/wireguard.sh), our files unchanged.

Usage: run.py --ipk kmod-wireguard_...ipk --rootfs NAME=ROOTFS [...] [--feed DIR --foreign IPK] [--out DIR]
"""
import argparse, hashlib, json, os, re, shutil, subprocess, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import pkgroot

CONF = ("dest root /\nlists_dir ext /tmp/w/lists\noption overlay_root /overlay\n"
        "arch all 1\narch noarch 1\narch arm_cortex-a9 10\n")
FAKE = "0" * 32


def kernel_version(status):
    m = re.search(r"^Package: kernel\nVersion: (\S+)", status, re.M)
    return m.group(1) if m else None


class Root:
    """An offline opkg root over a stock rootfs, in a temporary directory."""

    def __init__(self, rootfs, status_text, feed=None):
        self.rootfs, self.work = rootfs, tempfile.mkdtemp(prefix="opkg-offline-")
        self.root = os.path.join(self.work, "root")
        os.makedirs(os.path.join(self.root, "var/lock"))
        shutil.copytree(os.path.join(rootfs, "usr/lib/opkg/info"), os.path.join(self.root, "usr/lib/opkg/info"))
        open(os.path.join(self.root, "usr/lib/opkg/status"), "w").write(status_text)
        conf = CONF
        if feed:
            shutil.copytree(feed, os.path.join(self.work, "feed"))
            conf = "src tch_feed file:///tmp/w/feed\n" + conf
        open(os.path.join(self.work, "opkg.conf"), "w").write(conf)

    def add(self, path):
        shutil.copyfile(path, os.path.join(self.work, os.path.basename(path)))
        return "/tmp/w/" + os.path.basename(path)

    def opkg(self, *args):
        cmd = ["bwrap", "--unshare-all", "--uid", "0", "--gid", "0", "--die-with-parent", "--new-session",
               "--ro-bind", self.rootfs, "/", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
               "--bind", self.work, "/tmp/w", "/bin/opkg", "-f", "/tmp/w/opkg.conf", "-o", "/tmp/w/root", *args]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        return [l for l in (p.stdout + p.stderr).splitlines() if "pkg_get_installed_files" not in l]

    def file_hash(self, rel):
        path = os.path.join(self.root, rel)
        return hashlib.sha256(open(path, "rb").read()).hexdigest() if os.path.isfile(path) else None

    def close(self):
        shutil.rmtree(self.work, ignore_errors=True)


def refused(out):
    return any("Cannot install package" in l or "Cannot satisfy" in l for l in out)


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--ipk", required=True)
    a.add_argument("--rootfs", action="append", required=True, metavar="NAME=ROOTFS")
    a.add_argument("--feed")
    a.add_argument("--foreign", help="wireguard-go ipk (openwrt-wireguard-go)")
    a.add_argument("--out")
    o = a.parse_args()
    ctl = subprocess.run(["sh", "-c", f"tar -xzOf '{o.ipk}' ./control.tar.gz | tar -xzO ./control"],
                         capture_output=True, text=True).stdout
    pins = re.findall(r"kernel \(= (\S+)\)", ctl)  # one or more alternatives (MR21.1 | MR22.1)
    cmembers = subprocess.run(["sh", "-c", f"tar -xzOf '{o.ipk}' ./control.tar.gz | tar -tzf -"],
                              capture_output=True, text=True).stdout.split()
    pin = pins[0] if pins else None
    results = []

    def record(name, case, ok, detail, out):
        results.append({"rootfs": name, "case": case, "ok": ok, "detail": detail, "output": out[-6:]})
        print(f"{'PASS' if ok else 'FAIL'} {name:16s} {case:9s} {detail}")
        for line in out[-4:]:
            print("     " + line)

    record(os.path.basename(o.ipk)[:16], "preinst", "./preinst" in cmembers,
           "the kmod carries the kernel-pin preinst", cmembers)
    for spec in o.rootfs:
        name, rootfs = spec.split("=", 1)
        status = open(os.path.join(rootfs, "usr/lib/opkg/status")).read()
        kver = kernel_version(status)
        if kver is None:
            sys.exit(f"{name}: no kernel package in the status file")
        fake = kver[:-32] + FAKE if len(kver) > 32 else FAKE
        for case, text in (("as-is", status), ("fake-pin", status.replace(kver, fake))):
            r = Root(rootfs, text)
            out = r.opkg("--noaction", "install", r.add(o.ipk))
            r.close()
            accepted = any(l.startswith("Installing ") for l in out) and not refused(out)
            expected = case == "as-is" and kver in pins
            record(name, case, accepted == expected,
                   f"accepted={accepted} (kernel {'matches' if expected else 'differs from'} the pin)", out)

    if o.feed:
        bundle = sorted(os.path.join(o.feed, f) for f in os.listdir(o.feed)
                        if f.startswith(("kmod-wireguard_", "wireguard-tools_", "netifd-proto-wireguard_")) and f.endswith(".ipk"))
        if len(bundle) != 3:
            sys.exit(f"--feed {o.feed}: expected the three WireGuard bundle .ipk files, found {bundle}")
        for spec in o.rootfs:
            name, rootfs = spec.split("=", 1)
            status = open(os.path.join(rootfs, "usr/lib/opkg/status")).read()
            kver = kernel_version(status)
            fake = kver[:-32] + FAKE if len(kver) > 32 else FAKE
            for case in ("local", "local-fake"):
                edit = None if case == "local" else (lambda t, k=kver, f=fake: t.replace(k, f))
                r = pkgroot.Root(rootfs, status_edit=edit)
                try:
                    names = " ".join(r.put(b) for b in bundle)
                    rc, out = r.opkg("install " + names)
                    out = [l for l in out.splitlines() if "pkg_get_installed_files" not in l]
                    ko = os.path.isfile(r.path("lib/modules/4.1.52/wireguard.ko"))
                finally:
                    r.close()
                expected = case == "local" and kver in pins
                # opkg prints "Cannot satisfy" even when it installs the kmod anyway (the gap): only the
                # preinst's refusal and the absent module count
                ok = (ko and rc == 0) if expected else \
                     (not ko and any("kmod-wireguard: refused: the installed kernel package" in l for l in out))
                record(name, case, ok, f"three local files, live: wireguard.ko {'installed' if ko else 'absent'}", out)

    if o.feed and o.foreign:
        name, rootfs = o.rootfs[0].split("=", 1)
        status = open(os.path.join(rootfs, "usr/lib/opkg/status")).read()
        go = ("\nPackage: wireguard-go\nVersion: 2023.09.29\nDepends: libc\nStatus: install user installed\n"
              "Architecture: arm_cortex-a9\nInstalled-Time: 1700000000\n")
        r = Root(rootfs, status + go, o.feed)
        r.opkg("update")
        out = r.opkg("--noaction", "install", "netifd-proto-wireguard")
        r.close()
        record(name, "go-first", refused(out) and any("conflict with netifd-proto-wireguard" in l for l in out),
               "install netifd-proto-wireguard with wireguard-go installed", out)
        r = Root(rootfs, status, o.feed)
        r.opkg("update")
        inst = r.opkg("install", "netifd-proto-wireguard")
        before = (r.file_hash("usr/bin/wg"), r.file_hash("lib/netifd/proto/wireguard.sh"))
        out = r.opkg("install", r.add(o.foreign))
        after = (r.file_hash("usr/bin/wg"), r.file_hash("lib/netifd/proto/wireguard.sh"))
        installed = any(l.startswith("Configuring netifd-proto-wireguard") for l in inst)
        r.close()
        record(name, "go-after", installed and refused(out) and before == after and None not in before
               and sum("check_data_file_clashes" in l for l in out) == 2,
               "install wireguard-go over the bundle (file clash; our files unchanged)", out)

    if o.out:
        os.makedirs(o.out, exist_ok=True)
        json.dump({"pin": pin, "pins": pins, "results": results}, open(os.path.join(o.out, "opkg-offline.json"), "w"), indent=2)
    sys.exit(0 if all(r["ok"] for r in results) else 1)


if __name__ == "__main__":
    main()
