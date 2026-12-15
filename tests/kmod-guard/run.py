#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Offline test: no package unpacks a kernel module while the kernel may run modprobe (docs/building.md).

Needs the packages' build outputs. With --rootfs (a stock 20.3.c root, ARM programs through the qemu-arm binfmt handler):
  - the stock modprobe crashes on a partly written .ko and not on a complete one (the reason for all this);
  - the guard under the stock BusyBox, on a stand-in for /proc/sys/kernel/modprobe: off after preinst, on after postinst,
    on again by the timer (shortened) if there is no postinst, also after a hangup, left alone by the timer of an earlier package, untouched
    in an offline root.

Usage: run.py [--rootfs ROOTFS]
"""
import argparse, os, re, subprocess, sys, tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
results = []


def check(name, good, detail=""):
    results.append(bool(good))
    print(f"{'ok  ' if good else 'FAIL'} {name}{'' if good else f': {detail}'}")


def guard(text):
    m = re.search(r"^guard\(\) \{\n.*?^\}\n", text, re.M | re.S)
    return m[0] if m else None


def release(text):
    m = re.search(r"^.*&& \{ echo /sbin/modprobe > .*\n", text, re.M)
    return m[0] if m else None


def sandbox(rootfs, *cmd, binds=()):
    args = ["bwrap", "--unshare-all", "--uid", "0", "--gid", "0", "--die-with-parent", "--ro-bind", str(rootfs), "/", "--proc", "/proc",
            "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/lib/modules"]
    for a, b in binds:
        args += ["--bind", str(a), b]
    return subprocess.run([*args, "--", *cmd], capture_output=True, text=True, timeout=60)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rootfs", type=Path)
    a = ap.parse_args()
    kos = {p.parts[len(REPO.parts) + 1]: p for p in REPO.glob("packages/*/root/lib/modules/*/*.ko")}
    check("packages with kernel modules found", len(kos) >= 9, sorted(kos))
    guards, releases = set(), set()
    for name in sorted(kos):
        files = [REPO / "packages" / name / s for s in ("preinst", "postinst")]
        pre, post = (f.read_text() if f.is_file() else "" for f in files)
        guards.add(guard(pre)), releases.add(release(post))
        body = pre.replace(guard(pre) or "", "")
        # every way to accept the install passes the guard (an offline root is accepted without it)
        ends = [l for l in body.splitlines() if re.search(r"\bexit 0\b", l) and "IPKG_INSTROOT" not in l and not l.startswith("#")]
        last = body.rstrip().splitlines()[-2:]
        check(f"{name}: preinst guards every accepted install", ends and all("guard; exit 0" in l for l in ends) or last == ["guard", "exit 0"], ends)
        first = next((l for l in post.splitlines() if l and not l.startswith("#")), "")
        check(f"{name}: postinst ends it first of all", first + "\n" == release(post), first)
    check("the same guard everywhere", len(guards) == 1 and None not in guards, len(guards))
    check("the same end everywhere", len(releases) == 1 and None not in releases, len(releases))
    if a.rootfs and all(results):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            mods = t / "mods"
            mods.mkdir()
            ko = kos["kmod-wireguard"].read_bytes()
            for size, crash in ((len(ko) // 5, True), (len(ko), False)):
                (mods / "wireguard.ko").write_bytes(ko[:size])
                r = sandbox(a.rootfs, "/bin/sh", "-c", "/sbin/modprobe -q nosuchmodule; echo rc=$?", binds=[(mods, f"/lib/modules/{os.uname().release}")])
                check(f"stock modprobe {'crashes' if crash else 'is fine'} with {size} of {len(ko)} bytes", ("rc=139" in r.stdout) == crash, r.stdout + r.stderr)
            w = t / "w"
            w.mkdir()
            def local(s, secs=60):
                return s.replace("/proc/sys/kernel/modprobe", "/mnt/modprobe").replace("/var/run/", "/mnt/").replace("sleep 60", f"sleep {secs}")
            (w / "pre").write_text("IPKG_INSTROOT=$1\n" + local(guards.pop(), 3) + "guard\n")
            (w / "post").write_text("IPKG_INSTROOT=$1\n" + local(releases.pop()) + "exit 0\n")
            show = "echo $(cat /mnt/modprobe) $(ls /mnt/kmod-unpack 2>/dev/null)"
            for what, script, want in (
                    ("off after preinst, on after postinst", f"sh /mnt/pre; {show}; sh /mnt/post; {show}", ["/bin/true /mnt/kmod-unpack", "/sbin/modprobe"]),
                    ("no postinst: the timer ends it", f"sh /mnt/pre; sleep 5; {show}", ["/sbin/modprobe"]),
                    ("no postinst and the session closed (HUP to all): the timer ends it", f"sh /mnt/pre; kill -HUP -1; sleep 5; {show}", ["/sbin/modprobe"]),
                    ("an earlier package's timer leaves it", f"sh /mnt/pre; sleep 2; sh /mnt/pre; sleep 2; {show}; sleep 2; {show}", ["/bin/true /mnt/kmod-unpack", "/sbin/modprobe"]),
                    ("offline root: untouched", f"sh /mnt/pre /x; {show}; sh /mnt/post /x; {show}", ["/sbin/modprobe"] * 2)):
                (w / "modprobe").write_text("/sbin/modprobe\n")
                (w / "kmod-unpack").unlink(missing_ok=True)
                r = sandbox(a.rootfs, "/bin/sh", "-c", script, binds=[(w, "/mnt")])
                check(what, r.stdout.split("\n")[:-1] == want, (r.stdout, r.stderr))
    print(f"{sum(results)}/{len(results)} checks passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
