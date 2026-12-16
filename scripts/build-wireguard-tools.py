#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Reproducible build of wg(8) (wireguard-tools) for 20.3.c: static musl, ARMv7 Cortex-A9, soft-float EABI.

No vendor binary is used. Inputs, all public and pinned:
  1. the wireguard-tools release tarball (cgit snapshot). Upstream signs the uncompressed tar
     (wireguard-tools-VERSION.tar.asc, key AB9942E6D4A4CFC3412620A749FC7012A5DE03AE, Jason A. Donenfeld), so the
     sha256 of the uncompressed tar is pinned; .tar.xz is accepted and decompressed first. With --signature the
     detached signature is also checked with gpg (in a throwaway GNUPGHOME) against --signer-key.
  2. the cross toolchain arm-linux-musleabi: musl-cross-make 227df8b (2026-06-16; musl 1.2.3 with the CVE-2025-26519,
     CVE-2026-40200 and CVE-2026-6042 patches), gcc 11.2.0, binutils 2.33.1, configured by MCM_CONFIG below
     (Cortex-A9, soft-float, default PIE). `toolchain` builds it from the musl-cross-make archive and the seven
     pinned source tarballs (plus config.sub); about 2.4 GB of build tree, 230 MB installed, 15-30 min.

Steps:
  toolchain  verify the musl-cross-make tree and the sources, build and install the toolchain, and compare the
             files that end up in wg (assembler, linker, strip, libc.a, crt objects, headers) with the reference
             toolchain. A mismatch is reported, not fatal: the wg hash is the real check.
  wg         verify and extract wireguard-tools, `make -C src wg` with the upstream flags (CFLAGS ?= -O3, plus the
             Makefile's own) and LDFLAGS=-static (a static PIE with this toolchain), strip, compare the sha256 with
             the pin; --install copies it into packages/wireguard-tools/root/usr/bin/wg.
The version string comes from src/version.h: the Makefile's `git describe` (GIT_DIR=$(PWD)/../.git) is disabled,
because it would otherwise describe whatever repository the caller's $PWD sits in.

Host requirements: GNU make, tar, xz, gzip, bzip2, patch, a native gcc/g++ (for the toolchain), python3; gpg only
for --signature. Nothing is run on a router; the output is only built on the host.

Usage:
  build-wireguard-tools.py toolchain --work WORK --out TOOLCHAIN --mcm musl-cross-make-227df8b...tar.gz --sources DIR
  build-wireguard-tools.py wg --work WORK --toolchain TOOLCHAIN --source wireguard-tools-1.0.20260223.tar.xz
                              [--signature wireguard-tools-1.0.20260223.tar.asc --signer-key zx2c4.asc] [--install]
"""
import argparse, gzip, hashlib, importlib.util, json, lzma, os, re, shutil, subprocess, sys, tarfile, tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
TARGET = "arm-linux-musleabi"

WG_TOOLS = {
    "version": "1.0.20260223",
    "url": "https://git.zx2c4.com/wireguard-tools/snapshot/wireguard-tools-1.0.20260223.tar.xz",
    "signature_url": "https://git.zx2c4.com/wireguard-tools/snapshot/wireguard-tools-1.0.20260223.tar.asc",
    "signer": "AB9942E6D4A4CFC3412620A749FC7012A5DE03AE",
    "signer_key_url": "https://www.zx2c4.com/keys/AB9942E6D4A4CFC3412620A749FC7012A5DE03AE.asc",
    "top": "wireguard-tools-1.0.20260223",
    # sha256 of the uncompressed tar (what the upstream signature covers); tag v1.0.20260223 = 49ce333
    "tar_sha256": "bed3f1a003bd59a226e7002f8f78f0874f866f1cdd2f201eccc8e0ebd872ec8a",
    # tree digest (see tree_digest); equal to `git archive v1.0.20260223`
    "tree": "cb450a7c07a9bdf6c830de6db89bc2cec5b1838cca0098db0beab3d581ee13ed",
    "package": REPO / "packages/wireguard-tools",
    # stripped wg from this script (1.0.20260223-tch2)
    "wg_sha256": "e469ea0e0010c303915eddd82983e3d9d5b8d576aba4931b0f725f2c3341985e",
    # the hand build shipped in 1.0.20260223-tch1: wg.o was compiled with CFLAGS=-O2, the other 11 objects with the
    # default -O3 (an interrupted first make); --tch1 reproduces that mix
    "wg_sha256_tch1": "8528ac6239bcee126c77222c3cc3e2fbc7811ddca29864e3ea6f410b4aa83a55",
}

MCM = {
    "commit": "227df8b99103f9c59f6570babf892978e293082f",
    "url": "https://github.com/richfelker/musl-cross-make/archive/227df8b99103f9c59f6570babf892978e293082f.tar.gz",
    "top": "musl-cross-make-227df8b99103f9c59f6570babf892978e293082f",
    # tree digest; equal to `git archive 227df8b` (GitHub's tarball bytes are generated, so the tree is pinned)
    "tree": "4e386de87f9ea14011a4dd1fd4d0691f40d9b574946830c9de6b7470fafdc956",
}
# Sources musl-cross-make needs for MCM_CONFIG (its hashes/*.sha1 are checked too, by musl-cross-make).
SOURCES = {
    "gcc-11.2.0.tar.xz": ("https://ftpmirror.gnu.org/gnu/gcc/gcc-11.2.0/gcc-11.2.0.tar.xz",
                          "d08edc536b54c372a1010ff6619dd274c0f1603aa49212ba20f7aa2cda36fa8b"),
    "binutils-2.33.1.tar.xz": ("https://ftpmirror.gnu.org/gnu/binutils/binutils-2.33.1.tar.xz",
                               "ab66fc2d1c3ec0359b8e08843c9f33b63e8707efdff5e4cc5c200eae24722cbf"),
    "musl-1.2.3.tar.gz": ("https://musl.libc.org/releases/musl-1.2.3.tar.gz",
                          "7d5b0b6062521e4627e099e4c9dc8248d32a30285e959b7eecaa780cf8cfd4a4"),
    "gmp-6.1.2.tar.bz2": ("https://ftpmirror.gnu.org/gnu/gmp/gmp-6.1.2.tar.bz2",
                          "5275bb04f4863a13516b2f39392ac5e272f5e1bb8057b18aec1c9b79d73d8fb2"),
    "mpc-1.1.0.tar.gz": ("https://ftpmirror.gnu.org/gnu/mpc/mpc-1.1.0.tar.gz",
                         "6985c538143c1208dcb1ac42cedad6ff52e267b47e5f970183a3e75125b43c2e"),
    "mpfr-4.0.2.tar.bz2": ("https://ftpmirror.gnu.org/gnu/mpfr/mpfr-4.0.2.tar.bz2",
                           "c05e3f02d09e0e9019384cdd58e0f19c64e6db1fd6f5ecf77b4b1c61ca253acc"),
    "linux-headers-4.19.88-1.tar.xz": ("https://ftp.barfooze.de/pub/sabotage/tarballs/linux-headers-4.19.88-1.tar.xz",
                                       "995bc76ccf0c40d752b5ea67c022232a17eef6c9ec80ea74ea742e3c19992813"),
    "config.sub": ("https://git.savannah.gnu.org/gitweb/?p=config.git;a=blob_plain;f=config.sub;hb=3d5db9ebe860",
                   "75d5d255a2a273b6e651f82eecfabf6cbcd8eaeae70e86b417384c8f4a58d8d3"),
}
# The configuration of the tch-static toolchains (config/musl-cross-make-arm-cortex-a9.mak), which also build the
# static dnsmasq of dnsmasq-upgrade: ARMv7-A Cortex-A9, ARM mode, soft-float EABI (the stock userland ABI), default PIE.
MCM_CONFIG = """\
TARGET = arm-linux-musleabi

GCC_VER = 11.2.0
BINUTILS_VER = 2.33.1
MUSL_VER = 1.2.3
GMP_VER = 6.1.2
MPC_VER = 1.1.0
MPFR_VER = 4.0.2
LINUX_VER = headers-4.19.88-1

GCC_CONFIG += --with-cpu=cortex-a9 --with-float=soft
GCC_CONFIG += --enable-default-pie

COMMON_CONFIG += CFLAGS="-g0 -O2" CXXFLAGS="-g0 -O2" LDFLAGS="-s"
COMMON_CONFIG += --disable-nls
GCC_CONFIG += --disable-libquadmath --disable-decimal-float --disable-multilib
"""
GCC_VERSION = "arm-linux-musleabi-gcc (GCC) 11.2.0"
# Toolchain files that go into wg or produce it. The reference values are those of two builds of this toolchain
# (different build directories), which agree on these. They disagree on the gcc driver, cc1, libgcc.a and libgcc_eh.a,
# yet produce byte-identical objects and the same stripped wg, so those four are only reported.
TOOLCHAIN_REFERENCE = {
    f"libexec/gcc/{TARGET}/11.2.0/collect2": "9bcdf2a66b499150d6a439acdbf825f3d1288a6bfe1b516f9f0127fae8385296",
    f"{TARGET}/bin/as": "907895110322a62663ecfc470e056a4573d3c76d481186688c70d5e246c23fc6",
    f"{TARGET}/bin/ld.bfd": "ddba2898e9933f44ed89a7123458f488b603755a179de4743b591788ae928c68",
    f"{TARGET}/bin/strip": "f30f2662a3b9ec428926dfe92d0f72707882089da0754234515741c6303ee94c",
    f"lib/gcc/{TARGET}/11.2.0/crtbeginS.o": "7ad615689393d3c1340461a79330831570da817afa0bb2b99c9beb46b458077f",
    f"lib/gcc/{TARGET}/11.2.0/crtendS.o": "d30df148043ce0e21cdce14e13060487e71e8b0a4ab3fce0acdfd270a6fdc19f",
    f"{TARGET}/lib/libc.a": "053dc6b766bfcc307ccdf4ddcc066ff020fb2ffcde4ddb20b86a14646c3d9081",
    f"{TARGET}/lib/rcrt1.o": "00229bd2459e250fa9b853d172869c23fc93cca949e45f3603cf34cb06f7a296",
    f"{TARGET}/lib/crti.o": "e72f65a643b37d8fa3100efa71dcaf35cc4bafa5c39d52d4673bb6ae9641fe13",
    f"{TARGET}/lib/crtn.o": "96c14c81b1c1b0725175d19a24f1e5733486a4e80211e43a33e880eef5da1fee",
    f"{TARGET}/include/": "e6fe8c94b57aa5b8defb9e341e42046f561819ba38cd45c5892801bd3eefce7b",
    f"lib/gcc/{TARGET}/11.2.0/include/": "fe9dd4ee3b3284fec7ad36f0fb8fe7cf7ed6d5a6a751926526cf8e0f326338a1",
}
TOOLCHAIN_FILES = [
    f"bin/{TARGET}-gcc",
    f"libexec/gcc/{TARGET}/11.2.0/cc1",
    f"libexec/gcc/{TARGET}/11.2.0/collect2",
    f"{TARGET}/bin/as",
    f"{TARGET}/bin/ld.bfd",
    f"{TARGET}/bin/strip",
    f"lib/gcc/{TARGET}/11.2.0/libgcc.a",
    f"lib/gcc/{TARGET}/11.2.0/libgcc_eh.a",
    f"lib/gcc/{TARGET}/11.2.0/crtbeginS.o",
    f"lib/gcc/{TARGET}/11.2.0/crtendS.o",
    f"{TARGET}/lib/libc.a",
    f"{TARGET}/lib/rcrt1.o",
    f"{TARGET}/lib/crti.o",
    f"{TARGET}/lib/crtn.o",
]
TOOLCHAIN_TREES = [f"{TARGET}/include", f"lib/gcc/{TARGET}/11.2.0/include"]
WG_OBJECTS = ["wg", "config", "curve25519", "encoding", "genkey", "ipc", "pubkey", "set", "setconf", "show",
              "showconf", "terminal"]


class BuildError(RuntimeError):
    pass


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def tree_digest(root):
    """sha256 over 'relative-path\\0mode\\0sha256\\n' for every regular file and symlink, sorted (as build-kmod.py)."""
    root, lines = Path(root), []
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_symlink():
            lines.append(f"{rel}\0link\0{os.readlink(p)}\n")
        elif p.is_file():
            lines.append(f"{rel}\0{'x' if os.access(p, os.X_OK) else '-'}\0{sha256(p)}\n")
    return hashlib.sha256("".join(lines).encode()).hexdigest()


def extract_tree(tarball, dest, top):
    """Extract directory TOP of TARBALL as DEST and nothing else, with build-kmod.py's tar_tree and extract: members
    outside TOP, unsafe or repeated names, a member below a non-directory and other member types are refused (GNU tar
    would extract them beside the tree or as files where tree_digest doesn't look)."""
    spec = importlib.util.spec_from_file_location("build_kmod", REPO / "scripts/build-kmod.py")
    bk = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bk)
    with tarfile.open(tarball) as tf:
        try:
            bk.extract(tf, bk.tar_tree(tf, top, tarball)[1], dest)
        except bk.BuildError as error:
            raise BuildError(str(error))


def run(cmd, log, cwd=None, env=None):
    with open(log, "a", opener=lambda path, flags: os.open(path, flags | os.O_NOFOLLOW, 0o666)) as handle:
        handle.write("$ " + " ".join(str(c) for c in cmd) + "\n")
        handle.flush()
        result = subprocess.run([str(c) for c in cmd], cwd=cwd, env=env, stdout=handle, stderr=subprocess.STDOUT)
    if result.returncode:
        raise BuildError(f"{Path(str(cmd[0])).name} failed ({result.returncode}); see {log}")


def clean_env(**extra):
    """The caller's compiler and make settings must not leak into the build."""
    drop = ("CFLAGS", "CPPFLAGS", "CXXFLAGS", "LDFLAGS", "LDLIBS", "CC", "CXX", "MAKEFLAGS", "MFLAGS", "MAKELEVEL",
            "GIT_DIR", "GIT_WORK_TREE", "PKG_CONFIG_PATH", "SOURCE_DATE_EPOCH")
    env = {k: v for k, v in os.environ.items() if k not in drop}
    env.update(LC_ALL="C", TZ="UTC", **extra)
    return env


# ---- toolchain ----

def toolchain_report(out):
    out = Path(out)
    files = {rel: sha256(out / rel) if (out / rel).is_file() else None for rel in TOOLCHAIN_FILES}
    files.update({rel + "/": tree_digest(out / rel) if (out / rel).is_dir() else None for rel in TOOLCHAIN_TREES})
    return files


def toolchain_check(out):
    gcc = Path(out) / "bin" / f"{TARGET}-gcc"
    try:
        version = subprocess.run([gcc, "--version"], capture_output=True, text=True).stdout.splitlines()[0]
    except (OSError, IndexError):
        raise BuildError(f"{gcc} not found (build it with `toolchain`)")
    if version != GCC_VERSION:
        raise BuildError(f"compiler is '{version}', expected '{GCC_VERSION}'")
    configured = subprocess.run([gcc, "-v"], capture_output=True, text=True).stderr
    for opt in ("--with-cpu=cortex-a9", "--with-float=soft", "--enable-default-pie"):
        if opt not in configured:
            raise BuildError(f"{gcc} was not configured with {opt}")
    report = toolchain_report(out)
    differ = sorted(k for k, want in TOOLCHAIN_REFERENCE.items() if report.get(k) != want)
    return version, differ


def toolchain(work, out, mcm, sources, jobs):
    work, out = Path(work).resolve(), Path(out).resolve()
    if work.exists():
        raise BuildError(f"{work} exists; use a new WORK")
    if (out / "bin" / f"{TARGET}-gcc").exists():
        raise BuildError(f"a toolchain is already installed in {out}")
    work.mkdir(parents=True)
    log = work / "toolchain.log"
    log.write_text("")
    src = work / "src"
    src.mkdir()
    tree = src / MCM["top"]
    extract_tree(mcm, tree, MCM["top"])
    digest = tree_digest(tree)
    if digest != MCM["tree"]:
        raise BuildError(f"musl-cross-make tree digest {digest} != pinned {MCM['tree']} (commit {MCM['commit']})")
    (tree / "config.mak").write_text(MCM_CONFIG)
    staged = work / "sources"
    staged.mkdir()
    for name, (url, want) in SOURCES.items():
        path = Path(sources) / name
        if not path.is_file():
            raise BuildError(f"missing source {path} ({url})")
        got = sha256(path)
        if got != want:
            raise BuildError(f"{name}: sha256 {got} != pinned {want}")
        shutil.copyfile(path, staged / name)
    env = clean_env()
    os.umask(0o022)
    run(["make", "-C", tree, f"SOURCES={staged}", "-j", str(jobs)], log, env=env)
    run(["make", "-C", tree, f"SOURCES={staged}", "OUTPUT=/", f"DESTDIR={out}", "install"], log, env=env)
    version, differ = toolchain_check(out)
    return {"toolchain": str(out), "compiler": version, "musl_cross_make": MCM["commit"],
            "files": toolchain_report(out), "differs_from_reference": differ}


# ---- wg ----

def read_source(source):
    data = Path(source).read_bytes()
    if source.name.endswith(".xz"):
        data = lzma.decompress(data)
    elif source.name.endswith(".gz"):  # GitHub's tag archive: the same tar bytes the signature covers
        data = gzip.decompress(data)
    return data


def verify_signature(tar_bytes, signature, signer_key, work):
    home = Path(tempfile.mkdtemp(prefix="gnupg-", dir=work))
    os.chmod(home, 0o700)
    tar = work / "signed.tar"
    tar.write_bytes(tar_bytes)
    try:
        env = dict(os.environ, GNUPGHOME=str(home))
        subprocess.run(["gpg", "--batch", "--quiet", "--import", str(signer_key)], env=env, check=True,
                       capture_output=True)
        status = subprocess.run(["gpg", "--batch", "--status-fd", "1", "--verify", str(signature), str(tar)],
                                env=env, capture_output=True, text=True).stdout
    except (OSError, subprocess.CalledProcessError) as error:
        raise BuildError(f"gpg: {error}")
    finally:
        tar.unlink()
        shutil.rmtree(home, ignore_errors=True)
    m = re.search(r"^\[GNUPG:\] VALIDSIG (\w+) ", status, re.M)
    if not m or m.group(1) != WG_TOOLS["signer"]:
        raise BuildError(f"signature not valid for {WG_TOOLS['signer']}")
    return m.group(1)


def wg(work, source, toolchain_dir, install=False, signature=None, signer_key=None, tch1=False):
    work, toolchain_dir = Path(work).resolve(), Path(toolchain_dir).resolve()
    work.mkdir(parents=True, exist_ok=True)
    compiler, differ = toolchain_check(toolchain_dir)
    tar_bytes = read_source(Path(source))
    got = hashlib.sha256(tar_bytes).hexdigest()
    if got != WG_TOOLS["tar_sha256"]:
        raise BuildError(f"wireguard-tools tar sha256 {got} != pinned {WG_TOOLS['tar_sha256']}")
    signer = verify_signature(tar_bytes, signature, signer_key, work) if signature else None
    top = work / "wireguard-tools"
    if top.exists():
        shutil.rmtree(top)
    top.mkdir()
    log = top / "build.log"
    log.write_text("")
    (top / "src.tar").write_bytes(tar_bytes)
    run(["tar", "-xf", top / "src.tar", "-C", top], log)
    (top / "src.tar").unlink()
    tree = top / WG_TOOLS["top"]
    digest = tree_digest(tree)
    if digest != WG_TOOLS["tree"]:
        raise BuildError(f"wireguard-tools tree digest {digest} != pinned {WG_TOOLS['tree']}")
    srcdir = tree / "src"
    bindir = toolchain_dir / "bin"
    # PWD=srcdir: the Makefile reads GIT_DIR=$(PWD)/../.git, which then doesn't exist; and the empty
    # WIREGUARD_TOOLS_VERSION on the command line leaves version.h in charge.
    env = clean_env(PATH=f"{bindir}:{os.environ.get('PATH', '/usr/bin:/bin')}", PWD=str(srcdir))
    make = ["make", "-C", srcdir, f"CC={bindir}/{TARGET}-gcc", "LDFLAGS=-static", "PLATFORM=linux",
            "WIREGUARD_TOOLS_VERSION=", "V=1"]
    if tch1:
        run(make + ["wg.o"], log, cwd=srcdir, env=dict(env, CFLAGS="-O2"))
    run(make + ["wg"], log, cwd=srcdir, env=env)
    built = srcdir / "wg"
    stripped = top / "wg"
    run([bindir / f"{TARGET}-strip", "-o", stripped, built], log, env=env)
    data = stripped.read_bytes()
    version = re.search(rb"\x00(\d+\.\d+\.\d{8})\x00", data)
    want = WG_TOOLS["wg_sha256_tch1" if tch1 else "wg_sha256"]
    result = {"wg": str(stripped), "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
              "unstripped_sha256": sha256(built), "pinned_sha256": want, "compiler": compiler,
              "toolchain_differs_from_reference": differ, "signature": signer,
              "version_string": version.group(1).decode() if version else None,
              "objects": {o: sha256(srcdir / f"{o}.o") for o in WG_OBJECTS}}
    result["matches_pin"] = result["sha256"] == want
    if result["version_string"] != WG_TOOLS["version"]:
        raise BuildError(f"version string {result['version_string']!r} != {WG_TOOLS['version']!r}")
    if install:
        if tch1 or not result["matches_pin"]:
            raise BuildError(f"wg sha256 {result['sha256']} != pinned {want} (or --tch1); not installed")
        dest = WG_TOOLS["package"] / "root/usr/bin/wg"
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(stripped, dest)
        os.chmod(dest, 0o755)
        result["installed"] = str(dest)
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("toolchain", help="build the arm-linux-musleabi toolchain")
    t.add_argument("--work", required=True, type=Path)
    t.add_argument("--out", required=True, type=Path, help="install prefix")
    t.add_argument("--mcm", required=True, type=Path, help=MCM["url"])
    t.add_argument("--sources", required=True, type=Path, help="directory with " + ", ".join(SOURCES))
    t.add_argument("--jobs", type=int, default=os.cpu_count() or 4)
    w = sub.add_parser("wg", help="build wg")
    w.add_argument("--work", required=True, type=Path)
    w.add_argument("--toolchain", required=True, type=Path, help="install prefix of `toolchain`")
    w.add_argument("--source", required=True, type=Path, help=WG_TOOLS["url"] + " (or the uncompressed .tar)")
    w.add_argument("--signature", type=Path, help=WG_TOOLS["signature_url"])
    w.add_argument("--signer-key", type=Path, help=WG_TOOLS["signer_key_url"])
    w.add_argument("--install", action="store_true", help="copy wg into the package (pinned hash only)")
    w.add_argument("--tch1", action="store_true", help="reproduce the tch1 hand build (wg.o at -O2)")
    args = ap.parse_args()
    try:
        if args.cmd == "toolchain":
            result = toolchain(args.work, args.out, args.mcm, args.sources, args.jobs)
        else:
            if bool(args.signature) != bool(args.signer_key):
                raise BuildError("--signature and --signer-key go together")
            result = wg(args.work, args.source, args.toolchain, args.install, args.signature, args.signer_key,
                        args.tch1)
    except (OSError, BuildError, lzma.LZMAError) as error:
        ap.exit(1, f"build-wireguard-tools: {error}\n")
    json.dump(result, sys.stdout, indent=2, sort_keys=True, default=str)
    print()


if __name__ == "__main__":
    main()
