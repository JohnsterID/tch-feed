#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Test of scripts/licence-notices.py.

Without arguments: the comment-preamble rule, the headers notice on a synthetic archive, the pins (a changed
member or source file is refused), check-ipk on packages built with and without their notices, and the SPDX rule
(check-tree on the repository, and License: fields or notices without the GPL-3 text are refused). Nothing outside
a temporary directory is written.
With --dl DIR (the directories holding the pinned source archives): also writes every package's notices into a
copy of the repository, builds each package's .ipk from it and runs check-ipk on all of them.
With --ipk-dir DIR --rootfs ROOTFS (built packages and a stock root filesystem): installs the WireGuard bundle and
the keyring with the firmware's own opkg (tests/pkgroot.py; insmod and ubus are stubs), removes them one by one
and checks that /usr/share/licenses is shared until the last one goes and that the root is stock again.

Usage: run.py [--dl DIR ...] [--ipk-dir DIR --rootfs ROOTFS]
"""
import argparse, importlib.util, io, os, shutil, subprocess, sys, tarfile, tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts/licence-notices.py"
_spec = importlib.util.spec_from_file_location("ln", SCRIPT)
ln = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ln)

fails = 0


def check(name, ok, detail=""):
    global fails
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f": {detail}"))
    fails += 0 if ok else 1


def raises(fn, *args):
    try:
        fn(*args)
    except ln.NoticeError as e:
        return str(e)
    return None


def make_tar(path, members):
    with tarfile.open(path, "w:xz") as t:
        for name, data in members.items():
            i = tarfile.TarInfo(name)
            i.size = len(data)
            t.addfile(i, io.BytesIO(data))


def pack(pkgdir, out):
    env = dict(os.environ, SOURCE_DATE_EPOCH="0")
    r = subprocess.run([sys.executable, "-I", str(REPO / "scripts/ipkg-build.py"), str(pkgdir), str(out)],
                       capture_output=True, text=True, env=env, check=True)
    return r.stdout.strip()


def offline(tmp):
    # the preamble rule
    two = "/*\n * Copyright (C) 2015 A\n * ISC\n */\n\n/* $Id$ */\n\n/*\n * Copyright (c) 1996 B\n */\n\n#include <x.h>\n"
    c = ln.leading_comment(two)
    check("preamble keeps every leading block", c is not None and "1996 B" in c and "2015 A" in c and "#include" not in c,
          repr(c))
    check("preamble of // lines", ln.leading_comment("// Copyright 2020 C\n// MIT\nint x;\n") == "// Copyright 2020 C\n// MIT")
    check("no preamble", ln.leading_comment("int x; /* not a notice */\n") is None)
    late = "/* Copyright 2011 D */\nint x;\n/* Portions Copyright 1995 E */\n"
    check("a copyright after the first code line is refused", raises(ln.leading_comment, late) is not None)
    # perl(asm) scripts (ghash-armv4.pl): the #! line is skipped, blank lines inside the comment are kept (the
    # dual-licence paragraph follows one), a late copyright line is refused
    pl = "#! /usr/bin/env perl\n# Copyright 2010 H\n#\n# Licensed X\n\n# ====\n# dual licensed Y\n\n$flavour = shift;\n"
    check("perl: #! skipped, the paragraph after a blank line kept",
          ln.perl_leading_comment(pl) == "# Copyright 2010 H\n#\n# Licensed X\n\n# ====\n# dual licensed Y")
    check("perl: a copyright after the first code line is refused",
          raises(ln.perl_leading_comment, pl + "# Copyright 2020 I\n") is not None)
    check("perl: no comment", ln.perl_leading_comment("#!/usr/bin/perl\nprint 1;\n") is None)
    check("perl: a comment-only file", ln.perl_leading_comment("# only\n# text\n") == "# only\n# text")

    # headers notice from a synthetic archive
    a, b = b"/*\n * Copyright 2011 F\n * ISC text\n */\nint a;\n", b"/*\n * Copyright 2011 F\n * ISC text\n */\nint b;\n"
    other = b"/*-\n * Copyright 2010 G\n * BSD text\n */\n#define X\n"
    arch = tmp / "lib-1.tar.xz"
    make_tar(arch, {"lib-1/a.c": a, "lib-1/b.c": b, "lib-1/o.h": other, "lib-1/n.h": b"#define Y\n"})
    pins = {n: ln.sha256(d) for n, d in (("a.c", a), ("b.c", b), ("o.h", other), ("n.h", b"#define Y\n"))}
    text = ln.headers_notice(arch, "lib-1", "lib 1", pins).decode()
    check("identical notices are grouped", "== a.c, b.c\n" in text and text.count("ISC text") == 1, text)
    check("each distinct notice once", "== o.h\n" in text and "BSD text" in text)
    check("a file without a notice is named", "== n.h\n(this file has no leading comment)" in text)
    with_lic = ln.headers_notice(arch, "lib-1", "lib 1", pins, licence_file="lib-LICENSE").decode()
    check("a component with a licence file says so instead", "no licence file" not in with_lic
          and "lib-LICENSE" in with_lic and "== a.c, b.c\n" in with_lic, with_lic)
    check("the ghash-armv4 notice names openssl-LICENSE, which the package ships",
          any(e[0] == "headers" and e[5] == "openssl-ghash-armv4-NOTICE" and e[6:] == ("openssl-LICENSE",)
              for e in ln.PACKAGES["kmod-crypto-arm-asm"])
          and "openssl-LICENSE" in ln.expected_names("kmod-crypto-arm-asm"))
    bad = dict(pins, **{"a.c": "0" * 64})
    check("a changed source file is refused", raises(ln.headers_notice, arch, "lib-1", "lib 1", bad) is not None)

    # member pins: a changed licence file is refused
    dl = tmp / "dl"
    dl.mkdir()
    make_tar(dl / ln.MUSL, {"musl-1.2.3/COPYRIGHT": b"not the pinned text\n"})
    saved = ln.PACKAGES
    try:
        ln.PACKAGES = {"wireguard-tools": [s for s in saved["wireguard-tools"] if s[1] == ln.MUSL]}
        err = raises(ln.build_files, "wireguard-tools", [dl])
        check("a changed licence member is refused", err is not None and "COPYRIGHT" in err, err)
        ln.PACKAGES = {"wireguard-tools": [("member", "absent-1.tar.xz", "x/COPYING", "0" * 64, "x")]}
        check("a missing archive is reported", "not found" in (raises(ln.build_files, "wireguard-tools", [dl]) or ""))
    finally:
        ln.PACKAGES = saved

    # git sources (build-easymesh.py's DL/git/NAME clones): a licence file and a headers notice at a pinned commit
    g = dl / "git" / "lib2"
    g.mkdir(parents=True)
    genv = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t",
                GIT_COMMITTER_EMAIL="t@example.invalid", GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null")
    (g / "LICENSE").write_bytes(b"LGPL text\n")
    (g / "a.c").write_bytes(a)
    (g / "o.h").write_bytes(other)
    for cmd in (["init", "-q"], ["add", "."], ["commit", "-q", "-m", "one"]):
        subprocess.run(["git", "-C", str(g)] + cmd, check=True, env=genv)
    c1 = subprocess.run(["git", "-C", str(g), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    (g / "LICENSE").write_bytes(b"changed later\n")
    subprocess.run(["git", "-C", str(g), "commit", "-q", "-am", "two"], check=True, env=genv)
    saved = ln.PACKAGES
    try:
        ln.PACKAGES = {"x": [("git", "lib2", c1, "LICENSE", ln.sha256(b"LGPL text\n"), "lib2-LICENSE")]}
        f = ln.build_files("x", [dl])
        check("git: the licence file at the pinned commit, not at HEAD", f == {"lib2-LICENSE": b"LGPL text\n"}, f)
        ln.PACKAGES = {"x": [("git", "lib2", c1, "LICENSE", "0" * 64, "lib2-LICENSE")]}
        check("git: a changed licence file is refused", "sha256" in (raises(ln.build_files, "x", [dl]) or ""))
        ln.PACKAGES = {"x": [("git", "absent", c1, "LICENSE", "0" * 64, "y")]}
        check("git: a missing clone is reported", "not found" in (raises(ln.build_files, "x", [dl]) or ""))
        ln.HEADER_SOURCES["T_GIT"] = {"a.c": ln.sha256(a), "o.h": ln.sha256(other)}
        ln.PACKAGES = {"x": [("githeaders", "lib2", c1, "lib2 one", "T_GIT", "lib2-NOTICE")]}
        t = ln.build_files("x", [dl])["lib2-NOTICE"].decode()
        check("githeaders: grouped notices from the pinned commit", t.startswith("lib2 one\n(git lib2 " + c1[:8] + ")")
              and "== a.c\n" in t and "== o.h\n" in t and "no licence file" in t, t)
        check("githeaders: names its notice file", ln.expected_names("x") == ["lib2-NOTICE"])
        ln.HEADER_SOURCES["T_GIT"] = {"a.c": "0" * 64}
        check("githeaders: a changed source file is refused", raises(ln.build_files, "x", [dl]) is not None)
    finally:
        ln.PACKAGES = saved
        ln.HEADER_SOURCES.pop("T_GIT", None)
    check("easymesh-agent ships uci-NOTICE and the LGPL-2.1 text for uci and ubus",
          {"uci-NOTICE", "LGPL-2.1.txt", "libubus-NOTICE"} <= set(ln.expected_names("easymesh-agent")))
    check("wifimngr-tch ships the libubox and libubus notices and the LGPL-2.1 text",
          {"libubox-NOTICE", "libubus-NOTICE", "LGPL-2.1.txt"} <= set(ln.expected_names("wifimngr-tch")))

    # check-ipk on a package built with and without its notices (repo-only package: no archives needed)
    pkg = tmp / "r/packages/netifd-proto-wireguard"
    shutil.copytree(REPO / "packages/netifd-proto-wireguard", pkg)
    shutil.rmtree(pkg / "root/usr/share/licenses", ignore_errors=True)
    without = pack(pkg, tmp / "out-without")
    problems = ln.check_ipk([without])
    check("check-ipk refuses a package without notices", len(problems) == 2 and "no licence files" in problems[0]
          and "the notices lack tch-feed-COPYING" in problems[1], problems)
    ln.write(["netifd-proto-wireguard"], [dl], repo=tmp / "r")
    names = sorted(p.name for p in (pkg / "root/usr/share/licenses/netifd-proto-wireguard").iterdir())
    check("write puts the expected files in place", names == ln.expected_names("netifd-proto-wireguard"), names)
    (pkg / "root/usr/share/licenses/netifd-proto-wireguard/stale").write_text("x")
    ln.write(["netifd-proto-wireguard"], [dl], repo=tmp / "r")
    check("write removes a file no longer listed",
          not (pkg / "root/usr/share/licenses/netifd-proto-wireguard/stale").exists())
    check("repo files are copied verbatim",
          (pkg / "root/usr/share/licenses/netifd-proto-wireguard/Apache-2.0.txt").read_bytes()
          == (REPO / "LICENSES/Apache-2.0.txt").read_bytes())
    withn = pack(pkg, tmp / "out-with")
    check("check-ipk accepts the package with its notices", ln.check_ipk([withn]) == [], ln.check_ipk([withn]))
    (pkg / "root/usr/share/licenses/netifd-proto-wireguard/extra").write_text("x")
    extra = pack(pkg, tmp / "out-extra")
    check("check-ipk refuses an unexpected file", len(ln.check_ipk([extra])) == 1)

    # License: and the GPL-3 text against what the files declare (SPDX)
    check("an OR expression is one term with two alternatives",
          ln.spdx_terms("GPL-2.0-only OR GPL-3.0-only") == [frozenset({"GPL-2.0-only", "GPL-3.0-only"})])
    check("AND terms", ln.spdx_terms("Apache-2.0 AND GPL-3.0-or-later") == [{"Apache-2.0"}, {"GPL-3.0-or-later"}])
    check("parentheses and WITH are refused", raises(ln.spdx_terms, "(MIT OR ISC)") is not None
          and raises(ln.spdx_terms, "GPL-2.0-only WITH Linux-syscall-note") is not None)
    check("the kernel's GPL-2.0 is GPL-2.0-only under its present name",
          ln.spdx_terms("GPL-2.0") == [{"GPL-2.0-only"}] and ln.spdx_terms("GPL-2.0-or-later") == [{"GPL-2.0-or-later"}])
    check("binary files are not read", ln.spdx_ids({"a.ko": b"\0SPDX-License-Identifier: MIT\n"}) == {})
    check("check-tree: the repository's packages", ln.check_tree() == [], ln.check_tree())
    tree = tmp / "t"
    shutil.copytree(REPO / "packages", tree / "packages", symlinks=True,
                    ignore=shutil.ignore_patterns("*.ko", "wg", "dnsmasq", "odhcpd", "dropbear", "*.so.1.1", "usign", "wpa_*"))
    ctl = tree / "packages/kmod-wireguard/control"
    good = ctl.read_text()
    ctl.write_text(good.replace("License: GPL-2.0-only AND GPL-3.0-or-later", "License: GPL-2.0-only"))
    got = ln.check_tree(tree)
    check("check-tree refuses a License: without the scripts' GPL-3.0-or-later (kmod-wireguard tch4)",
          len(got) == 1 and "kmod-wireguard" in got[0] and "postinst, postrm, preinst, prerm" in got[0], got)
    ctl.write_text(good)
    saved = ln.PACKAGES
    try:
        ln.PACKAGES = dict(saved, **{"wireguard-tools": [x for x in saved["wireguard-tools"] if x != ln.GPL3_OURS]})
        got = ln.check_tree(tree)
        check("check-tree refuses GPL-3.0-or-later scripts without tch-feed-COPYING (wireguard-tools tch3)",
              len(got) == 1 and "wireguard-tools: postrm, prerm are GPL-3.0-or-later" in got[0], got)
    finally:
        ln.PACKAGES = saved
    (tree / "packages/unlisted").mkdir()
    got = ln.check_tree(tree)
    check("check-tree refuses a package without a licence list", got == ["packages/unlisted: no licence list"], got)
    nctl = pkg / "control"
    nctl.write_text(nctl.read_text().replace("License: Apache-2.0 AND GPL-3.0-or-later", "License: Apache-2.0"))
    bad = pack(pkg, tmp / "out-licence")
    got = [x for x in ln.check_ipk([bad]) if "extra" not in x]
    check("check-ipk refuses a License: that misses an id a shipped file declares",
          any("CONTROL/postinst" in x and "GPL-3.0-or-later" in x for x in got), got)


def full(tmp, dl_dirs):
    """Every package from a copy of the repository with the real notices (payloads that aren't built are absent,
    so this checks the notices, not the payload)."""
    copy = tmp / "repo"
    shutil.copytree(REPO, copy, ignore=shutil.ignore_patterns(".git", "out", "build", "__pycache__"), symlinks=True)
    written = ln.write(sorted(ln.PACKAGES), dl_dirs, repo=copy)
    check("write: every expected file of every package", len(written) == sum(len(v) for v in ln.PACKAGES.values()),
          len(written))
    ipks = [pack(copy / "packages" / p, tmp / "full-out") for p in sorted(ln.PACKAGES)]
    problems = ln.check_ipk(ipks)
    check(f"check-ipk on all {len(ipks)} packages", problems == [], problems)
    lic = copy / "packages/dnsmasq-upgrade/root/usr/share/licenses/dnsmasq-upgrade"
    ubox = (lic / "libubox-NOTICE").read_text()
    check("libubox notice carries base64.c's ISC and IBM notices",
          "Internet Software Consortium" in ubox and "hereinafter called IBM" in ubox)
    check("libubox notice carries avl.c's BSD notice", "olsr.org" in ubox)
    check("libubus notice: LGPL 2.1", "Lesser General Public License version 2.1" in (lic / "libubus-NOTICE").read_text())


def round_trip(ipk_dir, rootfs):
    sys.path.insert(0, str(REPO / "tests"))
    import pkgroot
    names = ["kmod-wireguard", "wireguard-tools", "netifd-proto-wireguard", "tch-feed-keyring"]
    ipks = {n: sorted(p for p in os.listdir(ipk_dir) if p.startswith(n + "_") and p.endswith(".ipk"))[-1]
            for n in names}
    r = pkgroot.Root(rootfs)
    try:
        for n in ("insmod", "ubus"):
            r.write("stub/" + n, "#!/bin/sh\nexit 0\n", 0o755)
        r.env = {"PATH": "/tmp/w/stub:/usr/sbin:/usr/bin:/sbin:/bin"}
        base = r.snapshot()
        rc, o = r.opkg("install " + " ".join(r.put(os.path.join(ipk_dir, ipks[n])) for n in names))
        lic = {p for p in pkgroot.diff(base, r.snapshot()) if p.startswith("usr/share/licenses/")}
        want = set().union(*(pkgroot.licence_paths(n) for n in names)) - {"usr/share/licenses"}
        check("bundle and keyring install with their notices", rc == 0 and o.count("Configuring") == 4 and lic == want,
              o[-300:])
        for i, n in enumerate(reversed(names)):
            rc, o = r.opkg("remove " + n)
            left = {p for p in pkgroot.diff(base, r.snapshot()) if p.startswith("usr/share/licenses")}
            rest = names[:len(names) - 1 - i]
            want = (set().union(*(pkgroot.licence_paths(m) for m in rest)) if rest else set())
            check(f"remove {n}: its notices and directory go, the others stay", rc == 0 and left == want,
                  sorted(left ^ want))
        d = pkgroot.diff(base, r.snapshot())
        modes = {k: v for k, v in d.items() if v[0] and v[1] and v[0][0] == v[1][0] == "d"}
        check("root is stock again (directory modes aside)", set(d) == set(modes), sorted(set(d) - set(modes)))
        for k, (a, b) in modes.items():  # opkg applies a package's directory modes and doesn't restore them
            print(f"NOTE /{k}: mode {a[1]:o} before, {b[1]:o} after (set by a package's ./{k}/ entry)")
    finally:
        r.close()


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--dl", action="append")
    a.add_argument("--ipk-dir")
    a.add_argument("--rootfs")
    o = a.parse_args()
    if bool(o.ipk_dir) != bool(o.rootfs):
        a.error("--ipk-dir and --rootfs go together")
    with tempfile.TemporaryDirectory(prefix="licence-notices-") as t:
        offline(Path(t))
        if o.dl:
            full(Path(t), o.dl)
        if o.ipk_dir:
            round_trip(o.ipk_dir, o.rootfs)
    print(f"{'all checks passed' if not fails else str(fails) + ' failed'}")
    return min(fails, 100)


if __name__ == "__main__":
    sys.exit(main())
