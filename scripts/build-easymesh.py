#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Reproducible build of the EasyMesh daemons for 20.3.c (IOPSYS ieee1905d, mapcontroller, mapagent): static PIE,
musl, ARMv7 Cortex-A9, soft-float, EasyMesh version 6 with DPP (libdpp); and of wifimngr-tch (our wifimngr ubus API
subset over the stock hostapd, packages/wifimngr-tch/src), static, linked with the same libubox and ubus.

No vendor binary is used. Inputs, all public and pinned (SOURCES below):
  1. IOPSYS ieee1905, map-agent, map-controller, libeasy, libwifi and libdpp and OpenWrt uci at fixed commits (git),
     json-c 0.18, libnl 3.11.0, libubox and ubus as release or source archives (sha256). Each exported tree is
     checked against a tree digest (TREE DIGEST below).
  2. Our patch series easymesh/patches/series: 18 diffs, the woziwrt patch layer (easymesh/patches/woziwrt, Petr
     Wozniak's fixes for the same components plus our follow-ups), 11 more diffs; then, at build time, libdpp's
     patches/libdpp/*.patch and libeasy's OpenSSL 1.1.1 port. The three patched IOPSYS trees are checked against
     digests too; the build-time patches are checked only through the daemons' pins.
  3. The static OpenSSL: the release asset openssl-1.1.1zj-jz1.tar.gz of JohnsterID/openssl-1.1.1-continued (the
     same file scripts/build-kmod.py pins), configured no-shared for musl. Its crypto/armcap.c reads
     AT_HWCAP with getauxval() on musl (the kernels here have no NEON; a SIGILL probe would pass or fail by core).
  4. The arm-linux-musleabi toolchain from `build-wireguard-tools.py toolchain`.

Steps:
  fetch    clone the git sources into DL/git/NAME and download the archives into DL (curl); check every pin.
  source   export the pristine trees from DL into OUT, check their digests, apply the series, check the patched
           digests. OUT can then be read, diffed or built by hand.
  openssl  build the static OpenSSL prefix from the release tarball into OUT (lib/libcrypto.a, lib/libssl.a,
           include/), compare the two archives with the pins.
  build    source + openssl (or --openssl PREFIX) + easymesh/build/make-spike.sh + build-iopsys.sh + build-mapagent.sh
           in WORK, then wifimngr-tch (WIFIMNGR_TCH below) against the same headers sysroot, libubox.a and libubus.a;
           refuse a binary that carries a build path; compare the four stripped binaries with the pins.
           --out DIR copies them there, --install into the two package roots (only when all four match).

TREE DIGEST: sha256 over "path NUL kind NUL sha256-or-link-target LF" for every file and symlink, sorted by path;
kind is x for an executable file, - for another file, l for a symlink.

Host requirements: bash, git, curl, tar, xz, gzip, patch, perl and GNU make (OpenSSL's Configure), python3 >= 3.12
(tarfile's extraction filters). Nothing is run on a router.

Usage:
  build-easymesh.py fetch --dl DL
  build-easymesh.py source --dl DL --out SRC
  build-easymesh.py openssl --dl DL --toolchain TOOLCHAIN --work WORK
  build-easymesh.py build --dl DL --toolchain TOOLCHAIN --work WORK [--openssl PREFIX] [--out DIR] [--install]
"""
import argparse, hashlib, importlib.util, json, os, re, shutil, subprocess, sys, tarfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("bwt", REPO / "scripts/build-wireguard-tools.py")
bwt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bwt)
EM = REPO / "easymesh"
TARGET = "arm-linux-musleabi"
IOPSYS = "https://dev.iopsys.eu"

# name: kind, origin, pin (git commit or archive sha256), archive file name, licence, pristine tree digest
SOURCES = {
    "ieee1905": ("git", IOPSYS + "/multi-ap/ieee1905.git", "f550fd87cc9da563de101466f2d6bc1e4f6f6b2e", None,
                 "BSD-3-Clause", "301d1320a2bfef031eab3c01376eeda139d14e3b395e5fead0e2ebb7325d40df"),
    "map-agent": ("git", IOPSYS + "/multi-ap/map-agent.git", "055ca03371795b749f71406dfd16548e7bf4ee49", None,
                  "BSD-3-Clause", "fc443148596ca74e1a81e08d488c37efc4da1222d58c0d402273a1eb4f0fae46"),
    "map-controller": ("git", IOPSYS + "/multi-ap/map-controller.git", "a448f888c0afb932893da3c945c992adde232a5d",
                       None, "BSD-3-Clause", "e579d95f3756a580cf4a47049ed6a2c85fadc34fc271f9b4246d9215a6e96af0"),
    "libeasy": ("git", IOPSYS + "/hal/libeasy.git", "b981f7e1bd51f66041cd0c25d15af74ae1e3bc75", None,
                "LGPL-2.1", "ec5b4bfd3c53155f97e5f738842eefcf4efab748110406529ba5c51611835a4e"),
    "libwifi": ("git", IOPSYS + "/hal/libwifi.git", "e73af45c664cd8d65620afb0838bf062de65e38d", None,
                "LGPL-2.1-only", "0f3b9e12fd71079b08254f6c661e93feff0a4aaab64207c89e2a3d9d970e2b70"),
    "libdpp": ("git", IOPSYS + "/multi-ap/libdpp.git", "c59e005ff15d07b2e524a46ee5a144edda59bbdc", None,
               "LGPL-2.1", "a99761d5a6bf55430f109fd58bbb80b97c78dddeb9edf856b4e6989e14dc27cc"),
    "jsonc": ("archive", "https://s3.amazonaws.com/json-c_releases/releases/json-c-0.18.tar.gz",
              "876ab046479166b869afc6896d288183bbc0e5843f141200c677b3e8dfb11724", "json-c-0.18.tar.gz", "MIT",
              "e8446d259420c6e44f990c3bae137a61ff67d929a3cb637aba943bb919adf027"),
    "libnl": ("archive", "https://github.com/thom311/libnl/releases/download/libnl3_11_0/libnl-3.11.0.tar.gz",
              "2a56e1edefa3e68a7c00879496736fdbf62fc94ed3232c0baba127ecfa76874d", "libnl-3.11.0.tar.gz", "LGPL-2.1",
              "9b4e92891525c37fe6b6d9075433368ec824c3d06a819e24d38f800ff0edf9e9"),
    # openwrt/uci (git, not a codeload archive: its bytes and top directory depend on the ref it is asked for)
    "uci": ("git", "https://github.com/openwrt/uci.git", "74f6277aabffc943d026f406df57c22595134c42", None,
            "LGPL-2.1", "d52cbd212a2e4772847baf3340ce9dbc81dddf187671206c648ef310a65ce3dd"),
    # OpenWrt's source archives of libubox 7da66430 and ubus d35df8ad (the stock 20.3.c commits)
    "libubox": ("archive", "https://sources.openwrt.org/libubox-2020-02-27-7da66430.tar.xz",
                "f3b5c23280016bbe4b825de81cd455507ca817f599c5cd9f888370d9a33f6c9e",
                "libubox-2020-02-27-7da66430.tar.xz", "ISC", "eff75d4e4247bf4ddf4a446027326d7ba9bdd45a6effc141f07f1f95dd30a2ae"),
    "ubus": ("archive", "https://sources.openwrt.org/ubus-2020-01-05-d35df8ad.tar.xz",
             "bbe69a7b7df98310f6a6dba344b6190f4ba3ebcc6333b9c4b884feda0a7470e6", "ubus-2020-01-05-d35df8ad.tar.xz",
             "LGPL-2.1", "68b2b1082d6f63e332c3523097cbd40213c2a1f9ddc3cafbd0032cecaa3cefcc"),
}
PATCHED = ("ieee1905", "map-agent", "map-controller")
# the three patched components: after the 18 diffs; after the layer and diffs 20-30 as well
PINS_DIFFS = {"ieee1905": "240d22aa82597eef2771ddf68735aa778132e8a77b7e58c04359551b662aca1a",
              "map-agent": "8f718ff1ce35821ae829f082b17e81257f31b9901d16af65cc38b95425623c1c",
              "map-controller": "48b3fca346541b13224b1203b282a25b459820eca130692659527093b40b642e"}
PINS_FULL = {"ieee1905": "76a920edfc4d42812f4ea2f79199a6bd06d1037265924b022350c5353458ed34",
             "map-agent": "911a9337d1df6b6e529862a81d115b379467657dd10ad35b5c4c78534c067b17",
             "map-controller": "6db7aeaabe9f6fda4b06c2c95ccd5ab8992aac24bee0d59485d1877dac8f2dc7"}

OPENSSL = {
    "file": "openssl-1.1.1zj-jz1.tar.gz",
    "url": "https://github.com/JohnsterID/openssl-1.1.1-continued/releases/download/carry/1.1.1zj-jz1/"
           "openssl-1.1.1zj-jz1.tar.gz",
    "sha256": "57facda29610d2f4964569c34df4ab9ba5536ab9121db18aa3264ceda7c82192",
    "commit": "a8e6a73820445f647002637b9930e7e36817724a",   # tag carry/1.1.1zj-jz1
    "source_date_epoch": "1794636947",                       # the tag commit's time: OpenSSL's buildinf.h date
    "configure": ["linux-armv4", "no-shared", "no-tests", "no-engine", "no-dso", "no-async", "no-comp", "no-dtls",
                  "no-ssl3", "no-srp", "no-gost", "no-afalgeng", "-Os", "-mcpu=cortex-a9", "-mfloat-abi=soft",
                  "-ffunction-sections", "-fdata-sections", "--prefix=/opt/openssl-musl", "--openssldir=/etc/ssl"],
    "libcrypto": "be316c87b3f52983dbc3117dfee22d10d1d7f8935e14cbc19e2994f38f2df34d",
    "libssl": "ed60b213170c7545eb39a8016f59579c0eae80d27b30e12c64b93c78d6f29bd1",
}
BUILD_ENV = {"H1B_DIR": "/var/run/easymesh-agent", "EASYMESH_VERSION": "6", "USE_LIBDPP": "1",
             "SOURCE_DATE_EPOCH": "1795132800"}   # mapcontroller embeds __DATE__/__TIME__
# stripped daemons (13 Dec 2026, with diffs 25-30)
DAEMONS = {"ieee1905d": "1933d5ffb18dd637337289b43e75553bb452ecfe436f224d00a38782f5eccd52",
           "mapcontroller": "64d0b0690d65749666840d8f0ebb3c97a7686a633f36dfc5a3e2895ef0bf0edf",
           "mapagent": "320889ccdbe64d1825c9807f638ce32e4ac942fdda6bd739da7aac9a55714d98"}
# wifimngr-tch: one compile and link line (no Makefile), our source, the libubox/ubus archives build-iopsys.sh makes
# and the sysroot headers make-spike.sh lays out (libubox/*.h, libubus.h, ubusmsg.h, ubus_common.h). It uses no
# __FILE__/__LINE__/__DATE__, so comment changes leave the binary as it is.
WIFIMNGR_TCH = {
    "source": REPO / "packages/wifimngr-tch/src/wifimngr-tch.c",
    "cflags": ["-Os", "-std=gnu99", "-Wall", "-Wextra", "-Wno-unused-parameter", "-mcpu=cortex-a9", "-mfloat-abi=soft",
               "-ffunction-sections", "-fdata-sections"],
    "ldflags": ["-static", "-Wl,--gc-sections"],
    "libs": ["-lubus", "-lubox"],
    "sha256": "a6da2a2718db8489453264a9389fbe72bb19710886c343309d8fdff51d8d159b",   # stripped, 191,380 bytes
}


class BuildError(RuntimeError):
    pass


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def tree_digest(root):
    root, lines = Path(root), []
    for d, dirs, files in os.walk(root):
        dirs.sort()
        for n in list(dirs):
            p = Path(d) / n
            if p.is_symlink():
                lines.append(f"{p.relative_to(root)}\0l\0{os.readlink(p)}\n")
                dirs.remove(n)
        for n in files:
            p = Path(d) / n
            rel = p.relative_to(root)
            if p.is_symlink():
                lines.append(f"{rel}\0l\0{os.readlink(p)}\n")
            else:
                lines.append(f"{rel}\0{'x' if os.access(p, os.X_OK) else '-'}\0{sha256(p)}\n")
    return hashlib.sha256("".join(sorted(lines)).encode()).hexdigest()


def no_follow(path, flags):
    # a log is never written through a symbolic link (the patch log sits beside OUT, in a directory that exists)
    return os.open(path, flags | os.O_NOFOLLOW, 0o666)


def new_log(log):
    with open(log, "w", opener=no_follow):
        pass


def run(cmd, log=None, cwd=None, env=None, stdin=None):
    out = open(log, "a", opener=no_follow) if log else subprocess.DEVNULL
    try:
        r = subprocess.run([str(c) for c in cmd], cwd=cwd, env=env, stdin=stdin, stdout=out, stderr=subprocess.STDOUT)
    finally:
        if log:
            out.close()
    if r.returncode:
        raise BuildError(f"{' '.join(str(c) for c in cmd[:3])} ... failed ({r.returncode})" + (f"; see {log}" if log else ""))


def clean_env(**extra):
    drop = ("CFLAGS", "CPPFLAGS", "CXXFLAGS", "LDFLAGS", "LDLIBS", "CC", "CXX", "AR", "MAKEFLAGS", "MFLAGS",
            "MAKELEVEL", "GIT_DIR", "GIT_WORK_TREE", "SOURCE_DATE_EPOCH", "SPIKE", "OSSL", "TC", "LAB_CFLAGS",
            "LIBNL_FILE_PREFIX")
    env = {k: v for k, v in os.environ.items() if k not in drop}
    env.update(LC_ALL="C", TZ="UTC", **extra)
    return env


# ---- inputs ----

def fetch(dl):
    dl = Path(dl).resolve()
    dl.mkdir(parents=True, exist_ok=True)
    for name, (kind, origin, pin, fname, _lic, _dig) in SOURCES.items():
        if kind == "git":
            g = dl / "git" / name
            if not (g / ".git").exists() and not (g / "HEAD").exists():
                run(["git", "clone", "--quiet", "--no-checkout", origin, g])
            if subprocess.run(["git", "-C", g, "cat-file", "-e", pin + "^{commit}"], capture_output=True).returncode:
                run(["git", "-C", g, "fetch", "--quiet", "origin", pin])
            run(["git", "-C", g, "cat-file", "-e", pin + "^{commit}"])
        else:
            download(dl / fname, origin, pin)
    download(dl / OPENSSL["file"], OPENSSL["url"], OPENSSL["sha256"])
    return {"dl": str(dl), "ok": True}


def download(dest, url, pin):
    if not dest.is_file():
        tmp = dest.with_suffix(dest.suffix + ".part")
        run(["curl", "-fsSL", "--retry", "3", "-o", tmp, url])
        tmp.rename(dest)
    got = sha256(dest)
    if got != pin:
        raise BuildError(f"{dest.name}: sha256 {got} != pinned {pin}")


def export(name, dl, dest):
    kind, _origin, pin, fname, _lic, digest = SOURCES[name]
    dest.mkdir(parents=True)
    if kind == "git":
        g = dl / "git" / name
        a = subprocess.run(["git", "-C", str(g), "archive", pin], capture_output=True)
        if a.returncode:
            raise BuildError(f"{name}: git archive {pin} failed in {g} (run fetch)")
        subprocess.run(["tar", "-x", "-C", str(dest)], input=a.stdout, check=True)
    else:
        f = dl / fname
        if not f.is_file() or sha256(f) != pin:
            raise BuildError(f"{name}: {f} missing or not the pinned archive (run fetch)")
        x = dest.parent / (name + ".x")
        with tarfile.open(f) as t:
            top = t.getmembers()[0].name.split("/")[0]
            t.extractall(x, filter="data")
        dest.rmdir()
        (x / top).rename(dest)
        x.rmdir()
    got = tree_digest(dest)
    if got != digest:
        raise BuildError(f"{name}: tree digest {got} != pinned {digest}")


def patch(top, p, log, strict=True):
    """strict: no fuzz or offset (our diffs). The layer's patches apply with offsets; the digests check the result."""
    r = subprocess.run(["patch", "-p1", "-d", str(top), "--forward", "--batch", "--no-backup-if-mismatch", "-r", "-",
                        "-i", str(p)], capture_output=True, text=True, env=clean_env())   # LC_ALL=C: the checks read its words
    with open(log, "a", opener=no_follow) as h:
        h.write(f"$ patch {p.name}\n{r.stdout}{r.stderr}")
    if r.returncode or (strict and ("fuzz" in r.stdout or "offset" in r.stdout)):
        raise BuildError(f"{p.name} does not apply cleanly to {top}; see {log}")


def series():
    """(before-layer diffs, after-layer diffs) from easymesh/patches/series."""
    before, after, seen = [], [], False
    for line in (EM / "patches/series").read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("woziwrt/"):
            seen = True
            continue
        (after if seen else before).append(EM / "patches" / line)
    return before, after


def source(dl, out):
    dl, out = Path(dl).resolve(), Path(out).resolve()
    if out.exists() and any(out.iterdir()):
        raise BuildError(f"{out} is not empty")
    out.mkdir(parents=True, exist_ok=True)
    log = out.parent / (out.name + ".patch.log")
    new_log(log)
    for name in SOURCES:
        export(name, dl, out / name)
    before, after = series()
    for p in before:
        patch(out, p, log)
    for n in PATCHED:
        got = tree_digest(out / n)
        if got != PINS_DIFFS[n]:
            raise BuildError(f"{n} after the {len(before)} diffs: {got} != pinned {PINS_DIFFS[n]}")
    comp = {"ieee1905": "ieee1905", "map-agent": "map-agent", "map-controller": "map-controller"}
    for p in sorted((EM / "patches/woziwrt").glob("*.patch")):
        c = next((v for k, v in comp.items() if f"-{k}-" in p.name), None)
        if not c:
            raise BuildError(f"{p.name}: no component in its name")
        patch(out / c, p, log, strict=False)
    for p in after:
        patch(out, p, log)
    for n in PATCHED:
        got = tree_digest(out / n)
        if got != PINS_FULL[n]:
            raise BuildError(f"{n} after the series: {got} != pinned {PINS_FULL[n]}")
    return {"src": str(out), "components": list(SOURCES), "diffs": len(before) + len(after)}


# ---- OpenSSL ----

def openssl(dl, toolchain, work):
    dl, toolchain, work = Path(dl).resolve(), Path(toolchain).resolve(), Path(work).resolve()
    if work.exists() and any(work.iterdir()):
        raise BuildError(f"{work} is not empty")
    work.mkdir(parents=True, exist_ok=True)
    tar = dl / OPENSSL["file"]
    if not tar.is_file() or sha256(tar) != OPENSSL["sha256"]:
        raise BuildError(f"{tar} missing or not the pinned release asset (run fetch)")
    src = work / "src"
    src.mkdir()
    with tarfile.open(tar) as t:
        top = t.getmembers()[0].name.split("/")[0]
        t.extractall(src, filter="data")
    s = src / top
    armcap = (s / "crypto/armcap.c").read_text()
    if not re.search(r"^# ?(el)?if defined\(__linux__\) && !defined\(__(GLIBC|ANDROID)__\)", armcap, re.M):
        raise BuildError("crypto/armcap.c has no musl getauxval branch")
    env = clean_env(PATH=f"{toolchain / 'bin'}:/usr/local/bin:/usr/bin:/bin", CC=f"{TARGET}-gcc", AR=f"{TARGET}-ar",
                    RANLIB=f"{TARGET}-ranlib", SOURCE_DATE_EPOCH=OPENSSL["source_date_epoch"])
    log = work / "openssl.log"
    run(["./Configure"] + OPENSSL["configure"], log, cwd=s, env=env)
    run(["make", f"-j{os.cpu_count() or 4}", "build_libs"], log, cwd=s, env=env)
    run(["make", "install_dev", f"DESTDIR={work / 'stage'}"], log, cwd=s, env=env)
    prefix = work / "prefix"
    (work / "stage/opt/openssl-musl").rename(prefix)
    nm = subprocess.run([str(toolchain / "bin" / f"{TARGET}-nm"), "-A", str(prefix / "lib/libcrypto.a")],
                        capture_output=True, text=True).stdout
    if not re.search(r"armcap\.o: +U getauxval", nm):
        raise BuildError("libcrypto.a: armcap does not call getauxval")
    res = {"prefix": str(prefix), "libcrypto": sha256(prefix / "lib/libcrypto.a"), "libssl": sha256(prefix / "lib/libssl.a")}
    res["matches_pin"] = res["libcrypto"] == OPENSSL["libcrypto"] and res["libssl"] == OPENSSL["libssl"]
    (prefix / "build-info.txt").write_text(
        f"openssl 1.1.1zj-jz1 from {OPENSSL['file']} ({OPENSSL['sha256']}, tag carry/1.1.1zj-jz1 = {OPENSSL['commit']})\n"
        f"configure {' '.join(OPENSSL['configure'])}\nsource_date_epoch {OPENSSL['source_date_epoch']}\n"
        f"{res['libcrypto']}  libcrypto.a\n{res['libssl']}  libssl.a\n")
    return res


# ---- daemons ----

PINS = dict(DAEMONS, **{"wifimngr-tch": WIFIMNGR_TCH["sha256"]})


def wifimngr_tch(work, tc, env, log):
    """Compile wifimngr-tch in WORK/wifimngr-tch (a copy of the source, so no repository path reaches the compiler)."""
    d = work / "wifimngr-tch"
    d.mkdir()
    shutil.copyfile(WIFIMNGR_TCH["source"], d / "wifimngr-tch.c")
    cc = tc / f"{TARGET}-gcc"
    run([cc, *WIFIMNGR_TCH["cflags"], f"-I{work / 'spike/sysroot/include'}", *WIFIMNGR_TCH["ldflags"], "-o",
         "wifimngr-tch", "wifimngr-tch.c", f"-L{work / 'out/lib'}", *WIFIMNGR_TCH["libs"]], log, cwd=d, env=env)
    shutil.copyfile(d / "wifimngr-tch", work / "out/bin/wifimngr-tch.stripped")
    run([tc / f"{TARGET}-strip", work / "out/bin/wifimngr-tch.stripped"], log, env=env)

# where --install puts each binary (git-ignored)
INSTALL = {"ieee1905d": "packages/easymesh-agent/root/usr/lib/easymesh-agent/ieee1905d",
           "mapagent": "packages/easymesh-agent/root/usr/lib/easymesh-agent/mapagent",
           "mapcontroller": "packages/easymesh-agent/root/usr/lib/easymesh-agent/mapcontroller",
           "wifimngr-tch": "packages/wifimngr-tch/root/usr/sbin/wifimngr-tch"}


def build(dl, toolchain, work, prefix=None, out=None, install=False):
    dl, toolchain, work = Path(dl).resolve(), Path(toolchain).resolve(), Path(work).resolve()
    if work.exists() and any(work.iterdir()):
        raise BuildError(f"{work} is not empty; use a new WORK")
    work.mkdir(parents=True, exist_ok=True)
    try:
        compiler, differ = bwt.toolchain_check(toolchain)
    except bwt.BuildError as error:
        raise BuildError(str(error))
    res = {"source": source(dl, work / "src"), "compiler": compiler, "toolchain_differs_from_reference": differ}
    if prefix is None:
        res["openssl"] = openssl(dl, toolchain, work / "openssl")
        if not res["openssl"]["matches_pin"]:
            raise BuildError(f"static OpenSSL differs from the pins: {res['openssl']}")
        prefix = Path(res["openssl"]["prefix"])
    else:
        res["openssl"] = {"prefix": str(prefix), "libcrypto": sha256(Path(prefix) / "lib/libcrypto.a"),
                          "libssl": sha256(Path(prefix) / "lib/libssl.a")}
        res["openssl"]["matches_pin"] = (res["openssl"]["libcrypto"] == OPENSSL["libcrypto"]
                                         and res["openssl"]["libssl"] == OPENSSL["libssl"])
    prefix = Path(prefix).resolve()
    tc = toolchain / "bin"
    env = clean_env(PATH=f"{tc}:/usr/local/bin:/usr/bin:/bin", TC=str(tc), OSSL=str(prefix), SPIKE=str(work / "spike"),
                    **BUILD_ENV)
    b = EM / "build"
    log = work / "build.log"
    new_log(log)
    run(["bash", b / "make-spike.sh", work / "src", work / "spike"], log, env=env)
    run(["bash", b / "build-iopsys.sh", work / "src", work / "out"], log, env=env)
    run(["bash", b / "build-mapagent.sh", work / "out"], log, env=env)
    wifimngr_tch(work, tc, env, log)
    bins, bad = {}, []
    for name, pin in PINS.items():
        f = work / "out/bin" / (name + ".stripped")
        data = f.read_bytes()
        for p in (str(work), str(REPO), str(dl), str(toolchain), str(prefix)):
            if p.encode() in data:
                bad.append(f"{name} carries {p}")
        bins[name] = {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
        bins[name]["matches_pin"] = bins[name]["sha256"] == pin
    if bad:
        raise BuildError("; ".join(bad))
    res["daemons"] = bins
    res["matches_pin"] = all(v["matches_pin"] for v in bins.values()) and res["openssl"]["matches_pin"]
    if (out or install) and not res["matches_pin"]:
        raise BuildError("a binary differs from its pin; nothing copied")
    dests = []
    if out:
        out = Path(out).resolve()
        out.mkdir(parents=True, exist_ok=True)
        dests += [(name, out / name) for name in PINS]
        res["out"] = str(out)
    if install:
        dests += [(name, REPO / rel) for name, rel in INSTALL.items()]
        res["installed"] = sorted(INSTALL.values())
    for name, dest in dests:
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(work / "out/bin" / (name + ".stripped"), dest)
        os.chmod(dest, 0o755)
    return res


def main():
    os.umask(0o022)
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch")
    f.add_argument("--dl", required=True, type=Path)
    s = sub.add_parser("source")
    s.add_argument("--dl", required=True, type=Path)
    s.add_argument("--out", required=True, type=Path)
    o = sub.add_parser("openssl")
    o.add_argument("--dl", required=True, type=Path)
    o.add_argument("--toolchain", required=True, type=Path)
    o.add_argument("--work", required=True, type=Path)
    b = sub.add_parser("build")
    b.add_argument("--dl", required=True, type=Path)
    b.add_argument("--toolchain", required=True, type=Path, help="install prefix of build-wireguard-tools.py toolchain")
    b.add_argument("--work", required=True, type=Path)
    b.add_argument("--openssl", type=Path, help="an existing static OpenSSL prefix (default: build it)")
    b.add_argument("--out", type=Path, help="copy the three daemons and wifimngr-tch here (pinned hashes only)")
    b.add_argument("--install", action="store_true", help="copy them into the package roots (pinned hashes only)")
    a = ap.parse_args()
    try:
        if a.cmd == "fetch":
            res = fetch(a.dl)
        elif a.cmd == "source":
            res = source(a.dl, a.out)
        elif a.cmd == "openssl":
            res = openssl(a.dl, a.toolchain, a.work)
        else:
            res = build(a.dl, a.toolchain, a.work, a.openssl, a.out, a.install)
    except (OSError, subprocess.CalledProcessError, BuildError) as error:
        ap.exit(1, f"build-easymesh: {error}\n")
    json.dump(res, sys.stdout, indent=2, sort_keys=True)
    print()
    sys.exit(0 if res.get("matches_pin", True) else 1)


if __name__ == "__main__":
    main()
