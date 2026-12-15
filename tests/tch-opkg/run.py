#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Offline checks of `tch-opkg update`'s exit status with each firmware's own opkg.

The stock opkg deletes a feed list whose signature check fails (or cannot run because usign is missing) but still
exits 0. tch-opkg turns that into exit 1. Per --rootfs: a writable copy, the firmware's /bin/opkg (ARM, qemu-arm via
the host binfmt handler with the F flag) inside bubblewrap with no network. The stock opkg installs the keyring
from FEED, and its /etc/tch-feed/opkg.conf is pointed at file:///tmp/w/feed. Each case starts after a good update,
so a verified list from before exists:

  good       FEED as it is                         -> exit 0, list and .sig present
  altered    Packages.gz changed, original .sig     -> exit 1, list removed
  no-sig     Packages.sig missing                   -> exit 1, list removed
  no-index   Packages.gz missing                    -> exit 1, the earlier verified list kept
  no-usign   /usr/bin/usign missing                 -> exit 1, list removed
  options    `tch-opkg -V1 update`, FEED as it is   -> exit 0
  ca-hint    no-index again: the hint about missing CA certificates is printed without a *.crt file, and not with
             one or with `option no_check_certificate 1` uncommented in the shipped configuration
  other-arch an installed package of an architecture that the shipped configuration lacks is still in opkg's status
             file after `tch-opkg install` and `tch-opkg remove` (opkg on its own drops it)
  reinstall  `tch-opkg install tch-feed-keyring` with --force-reinstall (first, last, shortened) refuses and leaves the
             keyring installed; with the downloaded file it works
After each case `tch-opkg --noaction install netifd-proto-wireguard` must resolve the bundle exactly when a
verified list is present.

Each image keeps its stock /etc/opkg/distfeeds.conf, and an unsigned local feed is added to customfeeds.conf;
tch-opkg must read neither (every case's list directory holds only tch_feed and its .sig).

Usage: run.py --feed FEED --rootfs NAME=ROOTFS [...] [--work DIR]
FEED: a signed feed directory (Packages, Packages.gz, Packages.sig) holding tch-feed-keyring and the WireGuard
bundle, signed with the key the keyring ships.
"""
import argparse, gzip, os, shutil, subprocess, sys, tempfile

EXPECT = {"good": (0, True), "altered": (1, False), "no-sig": (1, False), "no-index": (1, True),
          "no-usign": (1, False), "options": (0, True)}


def bwrap(root, work, *cmd):
    c = ["bwrap", "--unshare-all", "--uid", "0", "--gid", "0", "--die-with-parent", "--new-session",
         "--bind", root, "/", "--proc", "/proc", "--dev", "/dev", "--bind", work, "/tmp/w",
         "--setenv", "PATH", "/usr/sbin:/usr/bin:/sbin:/bin", "--unsetenv", "TMPDIR", *cmd]
    p = subprocess.run(c, capture_output=True, text=True, timeout=300)
    return p.returncode, p.stdout.splitlines() + p.stderr.splitlines()


def feed_variant(src, dst, case):
    shutil.rmtree(dst, ignore_errors=True)
    shutil.copytree(src, dst)
    if case == "altered":
        idx = open(os.path.join(dst, "Packages"), "rb").read()
        idx = idx.replace(b"\nVersion: ", b"\nVersion: 9", 1)
        with gzip.GzipFile(os.path.join(dst, "Packages.gz"), "wb", mtime=0, compresslevel=9) as g:
            g.write(idx)
    elif case == "no-sig":
        os.remove(os.path.join(dst, "Packages.sig"))
    elif case == "no-index":
        os.remove(os.path.join(dst, "Packages.gz"))


def run_rootfs(name, rootfs, feed_src, work):
    root, w = os.path.join(work, "root"), os.path.join(work, "w")
    os.makedirs(w)
    subprocess.run(["cp", "-a", rootfs + "/.", root], check=True)
    for d in ("tmp/lock", "tmp/w"):
        os.makedirs(os.path.join(root, d), exist_ok=True)
    feed = os.path.join(w, "feed")
    feed_variant(feed_src, feed, "good")
    keyring = [f for f in os.listdir(feed) if f.startswith("tch-feed-keyring_")][0]
    rc, out = bwrap(root, w, "/bin/opkg", "install", "/tmp/w/feed/" + keyring)
    if rc != 0:
        print(f"FAIL {name}: keyring install rc={rc}")
        print("\n".join("     " + l for l in out[-6:]))
        return [False]
    conf = os.path.join(root, "etc/tch-feed/opkg.conf")
    text = "".join("src/gz tch_feed file:///tmp/w/feed\n" if l.startswith("src/gz") else l for l in open(conf))
    open(conf, "w").write(text)
    # The stock /etc/opkg/distfeeds.conf stays (its feeds can't be fetched here: no network). An unsigned feed that
    # can be fetched is added beside it, as a router with another feed configured has. tch-opkg must read neither.
    other = os.path.join(w, "other")
    os.makedirs(other)
    with gzip.GzipFile(os.path.join(other, "Packages.gz"), "wb", mtime=0) as g:
        g.write(b"Package: other-feed-only\nVersion: 1\nArchitecture: all\nFilename: x.ipk\n\n")
    with open(os.path.join(root, "etc/opkg/customfeeds.conf"), "a") as f:
        f.write("src/gz other_feed file:///tmp/w/other\n")
    lists = os.path.join(root, "tmp/opkg-lists-tch-feed")
    usign = os.path.join(root, "usr/bin/usign")
    oks = []
    for case, (want_rc, want_usable) in EXPECT.items():
        feed_variant(feed_src, feed, "good")
        bwrap(root, w, "/usr/sbin/tch-opkg", "update")
        if case == "no-usign":
            os.rename(usign, usign + ".off")
        elif case != "options":
            feed_variant(feed_src, feed, case)
        args = ["-V1", "update"] if case == "options" else ["update"]
        rc, out = bwrap(root, w, "/usr/sbin/tch-opkg", *args)
        if case == "no-usign":
            os.rename(usign + ".off", usign)
        state = sorted(os.listdir(lists)) if os.path.isdir(lists) else []
        verified = state == ["tch_feed", "tch_feed.sig"]
        _, out2 = bwrap(root, w, "/usr/sbin/tch-opkg", "--noaction", "install", "netifd-proto-wireguard")
        usable = sum(l.startswith("Installing ") for l in out2) == 3
        ok = rc == want_rc and verified == want_usable and usable == want_usable
        oks.append(ok)
        print(f"{'PASS' if ok else 'FAIL'} {name:14s} {case:9s} rc={rc} lists={state} install_resolves={usable}")
        if not ok:
            print("\n".join("     " + l for l in (out + out2)[-8:]))
    feed_variant(feed_src, feed, "no-index")
    certs, shipped = os.path.join(root, "etc/ssl/certs"), open(conf).read()
    off = shipped.replace("\n#option no_check_certificate 1\n", "\noption no_check_certificate 1\n")
    hints = []
    for crt, text in ((False, shipped), (True, shipped), (False, off)):
        os.makedirs(certs, exist_ok=True)
        for f in os.listdir(certs):
            if f.endswith(".crt"):
                os.remove(os.path.join(certs, f))
        if crt:
            open(os.path.join(certs, "x.crt"), "w").close()
        open(conf, "w").write(text)
        rc, out = bwrap(root, w, "/usr/sbin/tch-opkg", "update")
        hints.append((rc, any("no CA certificates" in l for l in out)))
    ok = hints == [(1, True), (1, False), (1, False)] and off != shipped
    oks.append(ok)
    print(f"{'PASS' if ok else 'FAIL'} {name:14s} ca-hint   {hints}")
    open(conf, "w").write(shipped)
    feed_variant(feed_src, feed, "good")
    bwrap(root, w, "/usr/sbin/tch-opkg", "update")
    status = os.path.join(root, "usr/lib/opkg/status")
    with open(status, "a") as f:
        f.write("Package: other-arch\nVersion: 1\nStatus: install user installed\n"
                "Architecture: arm_cortex-a9_neon\nInstalled-Time: 1\n\n")
    seen = []
    for cmd in (["install", "wireguard-tools"], ["remove", "wireguard-tools"]):
        rc, out = bwrap(root, w, "/usr/sbin/tch-opkg", *cmd)
        names = [l.split()[1] for l in open(status) if l.startswith("Package: ")]
        seen.append((rc, "wireguard-tools" in names, "other-arch" in names))
    ok = seen == [(0, True, True), (0, False, True)]
    oks.append(ok)
    print(f"{'PASS' if ok else 'FAIL'} {name:14s} other-arch {seen}")
    seen = []
    for args in (["--force-reinstall", "install", "tch-feed-keyring"], ["install", "tch-feed-keyring", "--force-reinstall"],
                 ["--force-reinst", "install", "tch-feed-keyring"],
                 ["--force-reinstall", "install", "/tmp/w/feed/" + keyring]):
        rc, out = bwrap(root, w, "/usr/sbin/tch-opkg", *args)
        seen.append((rc, os.path.exists(usign) and os.path.exists(conf)))
    ok = seen == [(1, True)] * 3 + [(0, True)]
    oks.append(ok)
    print(f"{'PASS' if ok else 'FAIL'} {name:14s} reinstall {seen}")
    return oks


def main():
    a = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    a.add_argument("--feed", required=True)
    a.add_argument("--rootfs", action="append", required=True, metavar="NAME=ROOTFS")
    a.add_argument("--work")
    o = a.parse_args()
    base = o.work or tempfile.mkdtemp(prefix="tch-opkg-test-")
    oks = []
    for spec in o.rootfs:
        name, rootfs = spec.split("=", 1)
        work = os.path.join(base, name)
        shutil.rmtree(work, ignore_errors=True)
        try:
            oks += run_rootfs(name, rootfs, os.path.abspath(o.feed), work)
        finally:
            shutil.rmtree(work, ignore_errors=True)
    print(f"{sum(oks)}/{len(oks)} passed")
    sys.exit(0 if oks and all(oks) else 1)


if __name__ == "__main__":
    main()
