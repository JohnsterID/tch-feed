#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Reproducible build of strongswan-static: strongSwan 6.2.0 (charon, starter, stroke, the ipsec and _updown scripts),
static PIE, musl, ARMv7 Cortex-A9, soft-float, linked against a static OpenSSL 1.1.1zj-jz3.

No vendor binary is used. Inputs, all public and pinned (scripts/fetch-sources.py fetches them):
  1. strongswan-6.2.0.tar.bz2, the GitHub release asset of tag 6.2.0 (the same file is on download.strongswan.org),
     and its detached signature by the strongSwan release key 948F158A4E76A27BF3D07532DF42C170B34DBA77; with gpg on
     the host and the armoured key (STRONGSWAN-RELEASE-PGP-KEY) in --dl, the signature is checked too.
     PATCHES lists strongSwan's own signed patches on top of a release (none for 6.2.0), checked like the tarball.
  2. openssl-1.1.1zj-jz3.tar.gz, the release asset of JohnsterID/openssl-1.1.1-continued (git archive of the signed
     tag carry/1.1.1zj-jz3), as libopenssl1.1-upgrade uses. Built static with no-asm: no NEON or VFP code
     anywhere (the routers' kernel leaves VFP off; only IKE uses OpenSSL, ESP is the kernel's).
  3. the arm-linux-musleabi toolchain from `build-wireguard-tools.py toolchain` (musl-cross-make 227df8b).

strongSwan is configured --enable-static --disable-shared --enable-monolithic, so the plugins are linked in and
register through static constructors, with --disable-defaults and an explicit plugin list (checked against
configure's summary): what tch-gui-unhide's IPsec extra uses (stroke and ipsec.conf, IKEv1 PSK+XAuth, IKEv2 PSK and
EAP-MSCHAPv2, rightsourceip=%dhcp, farp, aes256gcm16/ecp384 and the IKEv1 aes/sha/modp1024 proposals) plus X.509
certificate authentication. IKEv1 is off by default since 6.1 and enabled here. Not built: vici/swanctl (the extra uses
stroke), pki, xfrmi (no XFRM interfaces before Linux 4.19), gmp (OpenSSL does MODP), resolve (a responder must not
rewrite /etc/resolv.conf).

Not dumpable: on 20.3.c a userspace core goes to |/sbin/core-handler, which reboots the router unless the program is
in system.@coredump[0].reboot_exceptions. charon's SIGSEGV handler ends in abort(), and the GUI runs stroke on every
status poll. A constructor linked into every program (no strongSwan source change) clears the dumpable flag before
main(), so the kernel skips the core and the handler, and starter restarts a crashed charon (as lag-linkwatch does).

`strongswan` builds, strips, runs static checks (static PIE, no interpreter or NEEDED, no VFP/NEON instruction, the
constructor present) and compares every output with its pin. With qemu-arm on the host, starter and stroke are run
with VFP/NEON off. --install copies charon, starter, stroke, _updown and ipsec into packages/strongswan-static/root
and the default configuration files (etc.tar) into root/etc, except the files the package replaces (DEFAULTS_KEPT_OUT).

Host requirements: bash, GNU make, tar, bzip2, gzip, patch, perl, file, binutils (readelf), python3; gpg for the signature.

Usage:
  build-strongswan.py strongswan --work WORK --toolchain TOOLCHAIN --dl DIR [--jobs N] [--install]
"""
import argparse, hashlib, importlib.util, io, json, os, shutil, subprocess, sys, tarfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("bwt", REPO / "scripts/build-wireguard-tools.py")
bwt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bwt)
TARGET = bwt.TARGET

STRONGSWAN = {
    "version": "6.2.0",
    "tarball": "strongswan-6.2.0.tar.bz2",
    "sha256": "d67e527b9d5c4293e5f018e58736e2617f51a2c1761665ca1b6ff34cf3a0421c",
    "url": "https://github.com/strongswan/strongswan/releases/download/6.2.0/strongswan-6.2.0.tar.bz2",
    "origin_url": "https://download.strongswan.org/strongswan-6.2.0.tar.bz2",
    "sig_sha256": "70d3024076f0b430074742bf07af372770f23276da59ee4a03bd1c7c624b7f89",
    "key": "STRONGSWAN-RELEASE-PGP-KEY",
    "key_url": "https://download.strongswan.org/STRONGSWAN-RELEASE-PGP-KEY",
    "key_fpr": "948F158A4E76A27BF3D07532DF42C170B34DBA77",
    "plugins": "random nonce x509 revocation constraints pubkey pkcs1 pem openssl pkcs8 kdf drbg|attr kernel-netlink "
               "socket-default farp stroke updown eap-identity eap-mschapv2 xauth-generic dhcp counters",
    "package": REPO / "packages/strongswan-static",
}
PATCHES = []  # (file name, sha256): strongSwan's signed patches on top of the release; none for 6.2.0
OPENSSL = {
    "tarball": "openssl-1.1.1zj-jz3.tar.gz",
    "sha256": "36c8b46938892d0f06d684708198213614e9d61a519c5d7fc8642640aa6ed93d",
    "url": "https://github.com/JohnsterID/openssl-1.1.1-continued/releases/download/carry/1.1.1zj-jz3/"
           "openssl-1.1.1zj-jz3.tar.gz",
    "top": "openssl-1.1.1zj-jz3",
}
# Outputs (13 Dec 2026, three identical builds).
OUTPUTS = {
    "charon": "9aceec8765ef294281fe1333a59e4566cb2f2dac7b8660d50df5afa3a58017de",
    "starter": "bb87dd55dbd2b3a5429b0358fc937828e8c335c21a00b218c84f9c405537495e",
    "stroke": "0b60f4795673e4a1d579821626e4fe0552f59a3f0d4b0b6274d04f5139ddef9f",
    "_updown": "cda54a1c2b3c3e82a77c75221665a1306f48be215da20d813526d6aac7d2d0ef",
    "ipsec": "773a6d5bbe31a4bdd6072c6768bcd8fa17c29000ae76207fd4c4899940f0f944",
    "etc.tar": "39f3989e77075836403eff0d62fcbee848e1cfee0650105a8b3aae8ceb43de6a",  # the default /etc files
}
# Default files the package does not take from `make install`: it ships its own dhcp.conf (interface br-lan),
# and the upstream iptfs.conf configures IP-TFS, which needs Linux 6.14.
DEFAULTS_KEPT_OUT = ["strongswan.d/charon/dhcp.conf", "strongswan.d/iptfs.conf"]

BUILD = r"""
set -eo pipefail
umask 022
export LC_ALL=C TZ=UTC PKG_CONFIG_LIBDIR=/nonexistent PKG_CONFIG_PATH=
cd "$WORK"
SOURCE_DATE_EPOCH=$(tar -tvjf "$DL/$SS_TARBALL" --full-time | awk '{print $4" "$5}' | sort | tail -1 \
  | xargs -I{} date -u -d '{}' +%s)
export SOURCE_DATE_EPOCH
echo "$SOURCE_DATE_EPOCH" > "$WORK/source-date-epoch"
ARCHFLAGS="-mcpu=cortex-a9 -mfloat-abi=soft"

# OpenSSL 1.1.1zj-jz3, static libcrypto (libssl is built and unused)
tar -xzf "$DL/$OSSL_TARBALL" -C "$WORK"
OSSL=$WORK/$OSSL_TOP PREFIX=$WORK/ossl-destdir/usr
(cd "$OSSL" && CC="$TARGET-gcc" AR="$TARGET-ar" RANLIB="$TARGET-ranlib" ./Configure $OSSL_OPTS \
   $OPT $ARCHFLAGS -ffunction-sections -fdata-sections --prefix=/usr --openssldir=/etc/ssl \
   > "$WORK/openssl-configure.log" 2>&1 \
 && make -j"$JOBS" build_libs > "$WORK/openssl-build.log" 2>&1 \
 && make install_dev DESTDIR="$WORK/ossl-destdir" > "$WORK/openssl-install.log" 2>&1) || { tail -30 "$WORK"/openssl-*.log; exit 2; }
grep -q 'OPENSSL_VERSION_TEXT *"OpenSSL 1.1.1zj-jz3 ' "$PREFIX/include/openssl/opensslv.h" \
  || { echo "unexpected OpenSSL version text"; exit 2; }

# strongSwan
tar -xjf "$DL/$SS_TARBALL" -C "$WORK"
SRC=$WORK/strongswan-$SS_VERSION
for p in $SS_PATCHES; do
  patch -d "$SRC" -p1 --fuzz=0 --no-backup-if-mismatch < "$SS_PATCH_DIR/$p" || { echo "$p does not apply"; exit 2; }
done
# the patches list a header and a test suite in two Makefile.am; keep those older than Makefile.in, so make does not
# ask for automake (neither changes what is built here). conf/options/charon.conf is regenerated from charon.opt.
touch -r "$SRC/configure.ac" "$SRC/src/libstrongswan/Makefile.am" "$SRC/src/libcharon/tests/Makefile.am"
cat > "$WORK/tch-nodump.c" <<'EOF'
#include <sys/prctl.h>
__attribute__((constructor, used)) static void tch_nodump(void)
{
	prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
}
EOF
"$TARGET-gcc" $OPT $ARCHFLAGS -c -o "$WORK/tch-nodump.o" "$WORK/tch-nodump.c"
(cd "$SRC" && CC="$TARGET-gcc" CFLAGS="$OPT $ARCHFLAGS -ffunction-sections -fdata-sections -ffile-prefix-map=$WORK=/build" \
   CPPFLAGS="-I$PREFIX/include" LDFLAGS="-L$PREFIX/lib" LIBS="$WORK/tch-nodump.o" ./configure $SS_OPTS \
   > "$WORK/strongswan-configure.log" 2>&1) || { tail -30 "$WORK/strongswan-configure.log"; exit 2; }
grep -q '^checking if plugin constructors should be resolved statically... yes$' "$WORK/strongswan-configure.log" \
  || { echo "static plugin constructors not enabled"; exit 2; }
sed -n 's/^ *\(libstrongswan\|libcharon\): *//p' "$WORK/strongswan-configure.log" | paste -sd'|' - > "$WORK/plugins"
# libtool drops a plain -static when linking programs; -all-static gives a fully static link.
LINK="-L$PREFIX/lib -all-static -Wl,--gc-sections"
(make -C "$SRC" -j"$JOBS" LDFLAGS="$LINK" && make -C "$SRC" install DESTDIR="$WORK/dest" LDFLAGS="$LINK") \
  > "$WORK/strongswan-build.log" 2>&1 || { tail -40 "$WORK/strongswan-build.log"; exit 2; }
D=$WORK/dest O=$WORK/out
mkdir -p "$O/unstripped"
for b in charon starter stroke; do
  cp -p "$D/usr/lib/ipsec/$b" "$O/unstripped/$b"
  "$TARGET-strip" -s -R .comment --strip-unneeded -o "$O/$b" "$D/usr/lib/ipsec/$b"
done
cp -p "$D/usr/lib/ipsec/_updown" "$O/_updown"
cp -p "$D/usr/sbin/ipsec" "$O/ipsec"
(cd "$D/etc" && tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@"$SOURCE_DATE_EPOCH" \
   -cf "$O/etc.tar" ipsec.conf ipsec.secrets strongswan.conf strongswan.d)
# every C file the build compiled (for the licence notices): libtool's object list of each static archive and program
(cd "$SRC" && find . -name '*.o' ! -path './scripts/*' ! -path './conftest*' | sed 's/\.o$/.c/; s/\/\.libs\//\//; s/^\.\///' \
   | sed 's/\(^\|\/\)lib[a-z0-9_-]*_la-/\1/' | sort -u) > "$WORK/compiled.txt"
"""

OSSL_OPTS = ("linux-armv4 no-asm no-shared no-tests no-engine no-dso no-async no-comp no-dtls no-ssl3 no-srp no-gost "
             "no-afalgeng")
SS_OPTS = ("--host={target} --build={build} --prefix=/usr --sysconfdir=/etc --libexecdir=/usr/lib "
           "--with-ipsecdir=/usr/lib/ipsec --with-piddir=/var/run "
           "--enable-static --disable-shared --enable-monolithic --disable-defaults "
           "--enable-charon --enable-ikev1 --enable-ikev2 "
           "--enable-openssl --enable-random --enable-nonce --enable-kdf --enable-drbg "
           "--enable-x509 --enable-pubkey --enable-pkcs1 --enable-pkcs8 --enable-pem --enable-constraints "
           "--enable-revocation --enable-attr --enable-kernel-netlink --enable-socket-default --enable-updown "
           "--enable-stroke --enable-xauth-generic --enable-eap-identity --enable-eap-mschapv2 --enable-dhcp "
           "--enable-farp --disable-vici --disable-swanctl --disable-pki --disable-scripts --disable-load-warning "
           "--disable-dependency-tracking")


class BuildError(RuntimeError):
    pass


def check_inputs(dl):
    for name, want in ((STRONGSWAN["tarball"], STRONGSWAN["sha256"]), (OPENSSL["tarball"], OPENSSL["sha256"])):
        got = bwt.sha256(dl / name)
        if got != want:
            raise BuildError(f"{name}: sha256 {got} != pinned {want}")


def check_patches(work):
    """The patch files are the pinned ones and, when check_signature() could check the tarball, signed by its key."""
    d = STRONGSWAN["package"] / "patches"
    if sorted(p.name for p in d.glob("*.patch")) != sorted(n for n, _ in PATCHES):
        raise BuildError(f"{d} does not hold exactly the pinned patches")
    for name, want in PATCHES:
        if bwt.sha256(d / name) != want:
            raise BuildError(f"{name}: sha256 differs from the pin")
    home = work / "gnupg"
    if not home.is_dir():
        return "sha256 only"
    for name, _ in PATCHES:
        v = subprocess.run(["gpg", "--homedir", str(home), "--batch", "--status-fd", "1", "--verify",
                            str(d / (name + ".sig")), str(d / name)], env=dict(os.environ, LC_ALL="C"),
                           capture_output=True, text=True)
        if v.returncode or f"[GNUPG:] VALIDSIG {STRONGSWAN['key_fpr']} " not in v.stdout:
            raise BuildError(f"{name}: signature check failed:\n" + v.stdout + v.stderr)
    return f"{len(PATCHES)} good signatures by {STRONGSWAN['key_fpr']}"


def check_signature(dl, work):
    sig, key = dl / (STRONGSWAN["tarball"] + ".sig"), dl / STRONGSWAN["key"]
    if not (sig.is_file() and key.is_file() and shutil.which("gpg")):
        return "not checked (no .sig, key or gpg)"
    if bwt.sha256(sig) != STRONGSWAN["sig_sha256"]:
        raise BuildError(f"{sig.name}: sha256 differs from the pin")
    home = work / "gnupg"
    home.mkdir(mode=0o700)
    env = dict(os.environ, LC_ALL="C")
    subprocess.run(["gpg", "--homedir", str(home), "--batch", "--quiet", "--import", str(key)], env=env,
                   capture_output=True, check=True)
    fprs = subprocess.run(["gpg", "--homedir", str(home), "--batch", "--with-colons", "--fingerprint"], env=env,
                          capture_output=True, text=True, check=True).stdout
    if f"fpr:::::::::{STRONGSWAN['key_fpr']}:" not in fprs:
        raise BuildError(f"{key.name} does not hold {STRONGSWAN['key_fpr']}")
    v = subprocess.run(["gpg", "--homedir", str(home), "--batch", "--status-fd", "1", "--verify", str(sig),
                        str(dl / STRONGSWAN["tarball"])], env=env, capture_output=True, text=True)
    if v.returncode or f"[GNUPG:] VALIDSIG {STRONGSWAN['key_fpr']} " not in v.stdout:
        raise BuildError("strongSwan signature check failed:\n" + v.stdout + v.stderr)
    return f"good signature by {STRONGSWAN['key_fpr']}"


PERMISSIVE_MARKERS = ("Permission is hereby granted", "Redistribution and use", "Permission to use, copy",
                      "public domain", "Licensed under the Apache License")


def permissive_check(work):
    """Every compiled file with a non-GPL notice is in licence-notices.py's STRONGSWAN_PERMISSIVE list, and nothing
    else is: so the shipped strongswan-MIT-NOTICE can't drift from the build."""
    spec = importlib.util.spec_from_file_location("ln", REPO / "scripts/licence-notices.py")
    ln = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ln)
    listed = set(ln.HEADER_SOURCES["STRONGSWAN_PERMISSIVE"])
    src = work / f"strongswan-{STRONGSWAN['version']}"
    found = set()
    for rel in (work / "compiled.txt").read_text().split():
        f = src / rel
        if f.is_file() and any(m in f.read_text(errors="replace") for m in PERMISSIVE_MARKERS):
            found.add(rel)
    if found != listed:
        raise BuildError(f"permissive notices: not listed {sorted(found - listed)}, listed but not found "
                         f"{sorted(listed - found)} (scripts/licence-notices.py STRONGSWAN_PERMISSIVE)")
    return len(found)


def static_checks(out, bindir):
    """No interpreter, no NEEDED, static PIE, no VFP/NEON instruction, the no-dump constructor present."""
    res = {}
    for b in ("charon", "starter", "stroke"):
        hdr = subprocess.run([f"{bindir}/{TARGET}-readelf", "-hld", str(out / b)], capture_output=True, text=True).stdout
        dis = subprocess.run([f"{bindir}/{TARGET}-objdump", "-d", "--no-show-raw-insn", str(out / "unstripped" / b)],
                             capture_output=True, text=True).stdout
        vfp = 0
        for line in dis.splitlines():
            f = line.split("\t")
            if len(f) < 2:
                continue
            ins = f[1].split()
            if not ins:
                continue
            op, args = ins[0], (ins[1] if len(ins) > 1 else "")
            # no base-ARM mnemonic starts with 'v'; VFP/NEON live on coprocessors 10 and 11
            if op.startswith("v") or (op.rstrip("2l") in ("mcr", "mrc", "ldc", "stc", "cdp", "mcrr", "mrrc")
                                       and args.lstrip("p").startswith(("10,", "11,"))):
                vfp += 1
        nm = subprocess.run([f"{bindir}/{TARGET}-nm", str(out / "unstripped" / b)], capture_output=True, text=True).stdout
        r = {"interp": "INTERP" in hdr, "needed": hdr.count("(NEEDED)"), "dyn": "DYN (" in hdr,
             "vfp_neon_insns": vfp, "nodump_constructor": " t tch_nodump\n" in nm}
        if r["interp"] or r["needed"] or not r["dyn"] or vfp or not r["nodump_constructor"]:
            raise BuildError(f"{b}: static checks failed: {r}")
        res[b] = r
    for s in ("ipsec", "_updown"):
        text = (out / s).read_text()
        if text.split("\n", 1)[0].replace(" ", "") != "#!/bin/sh":
            raise BuildError(f"{s} is not a /bin/sh script")
    return res


def qemu_checks(out, work):
    qemu = shutil.which("qemu-arm-static") or shutil.which("qemu-arm")
    if not qemu:
        return None
    cpu = "cortex-a9,neon=off,vfp=off,vfp-d32=off"
    conf = work / "empty-strongswan.conf"
    conf.write_text("")
    env = dict(os.environ, STRONGSWAN_CONF=str(conf))
    res = {}
    for b, args in (("starter", ["--help"]), ("stroke", ["statusall"])):
        p = subprocess.run([qemu, "-cpu", cpu, str(out / b)] + args, env=env, capture_output=True, text=True,
                           timeout=60)
        # starter --help: usage text, exit 2; stroke with no charon socket: a connect error, exit 255, no crash
        res[b] = {"exit": p.returncode, "first_line": (p.stdout + p.stderr).strip().splitlines()[:1]}
        ok = {"starter": (2, "Usage: starter"), "stroke": (255, "connecting to 'unix:///var/run/charon.ctl' failed")}[b]
        if p.returncode != ok[0] or not res[b]["first_line"] or not res[b]["first_line"][0].startswith(ok[1]):
            raise BuildError(f"{b} under qemu: {res[b]}")
    return res


def build(work, toolchain_dir, dl, jobs, install=False):
    work, toolchain_dir, dl = Path(work).resolve(), Path(toolchain_dir).resolve(), Path(dl).resolve()
    if work.exists() and any(work.iterdir()):
        raise BuildError(f"{work} is not empty; use a new WORK")
    work.mkdir(parents=True, exist_ok=True)
    try:
        compiler, differ = bwt.toolchain_check(toolchain_dir)
    except bwt.BuildError as error:
        raise BuildError(str(error))
    check_inputs(dl)
    signature = check_signature(dl, work)
    patches = check_patches(work)
    env = bwt.clean_env(PATH=f"{toolchain_dir}/bin:/usr/local/bin:/usr/bin:/bin", TARGET=TARGET, WORK=str(work),
                        DL=str(dl), JOBS=str(jobs), OPT="-Os", SS_VERSION=STRONGSWAN["version"],
                        SS_TARBALL=STRONGSWAN["tarball"], SS_PATCHES=" ".join(n for n, _ in PATCHES),
                        SS_PATCH_DIR=str(STRONGSWAN["package"] / "patches"), OSSL_TARBALL=OPENSSL["tarball"], OSSL_TOP=OPENSSL["top"],
                        OSSL_OPTS=OSSL_OPTS,
                        SS_OPTS=SS_OPTS.format(target=TARGET, build=subprocess.run(
                            ["gcc", "-dumpmachine"], capture_output=True, text=True, check=True).stdout.strip()))
    log = work / "build.log"
    with open(log, "w") as handle:
        r = subprocess.run(["bash", "-c", BUILD], cwd=work, env=env, stdout=handle, stderr=subprocess.STDOUT)
    if r.returncode:
        raise BuildError(f"build failed ({r.returncode}); see {log}")
    plugins = (work / "plugins").read_text().strip()
    if plugins != STRONGSWAN["plugins"]:
        raise BuildError(f"unexpected plugin list: {plugins}")
    out = work / "out"
    permissive = permissive_check(work)
    res = {"compiler": compiler, "permissive_notices": permissive, "toolchain_differs_from_reference": differ, "signature": signature, "patches": patches,
           "source_date_epoch": int((work / "source-date-epoch").read_text()), "plugins": plugins,
           "outputs": {}, "static_checks": static_checks(out, toolchain_dir / "bin"), "qemu": qemu_checks(out, work),
           "compiled_sources": str(work / "compiled.txt"), "etc_tar": str(out / "etc.tar")}
    for name, want in OUTPUTS.items():
        got = bwt.sha256(out / name)
        res["outputs"][name] = {"sha256": got, "size": (out / name).stat().st_size, "matches_pin": got == want}
    res["matches_pin"] = all(o["matches_pin"] for o in res["outputs"].values())
    if install:
        if not res["matches_pin"]:
            raise BuildError("an output differs from its pin; nothing installed")
        root = STRONGSWAN["package"] / "root"
        for name in ("charon", "starter", "stroke", "_updown"):
            dest = root / "usr/lib/ipsec" / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(out / name, dest)
            os.chmod(dest, 0o755)
        dest = root / "usr/sbin/ipsec"
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(out / "ipsec", dest)
        os.chmod(dest, 0o755)
        res["installed"] = install_defaults(out / "etc.tar", root / "etc")
    return res


def install_defaults(etc_tar, dest):
    """The upstream default /etc files (etc.tar) into the package, without DEFAULTS_KEPT_OUT."""
    names = []
    with tarfile.open(etc_tar) as t:
        for m in t.getmembers():
            if not m.isfile() or m.name in DEFAULTS_KEPT_OUT:
                continue
            target = dest / m.name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(t.extractfile(m).read())
            os.chmod(target, m.mode & 0o777)
            names.append(m.name)
    return sorted(names)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("strongswan", help="build strongSwan 6.2.0 for strongswan-static")
    s.add_argument("--work", required=True, type=Path)
    s.add_argument("--toolchain", required=True, type=Path, help="install prefix of build-wireguard-tools.py toolchain")
    s.add_argument("--dl", required=True, type=Path,
                   help=f"holds {STRONGSWAN['tarball']} (+ .sig, {STRONGSWAN['key']}) and {OPENSSL['tarball']}")
    s.add_argument("--jobs", type=int, default=os.cpu_count() or 4)
    s.add_argument("--install", action="store_true", help="copy the outputs into the package (pinned hashes only)")
    args = ap.parse_args()
    try:
        result = build(args.work, args.toolchain, args.dl, args.jobs, args.install)
    except (OSError, BuildError, subprocess.CalledProcessError) as error:
        ap.exit(1, f"build-strongswan: {error}\n")
    json.dump(result, sys.stdout, indent=2, sort_keys=True, default=str)
    print()
    sys.exit(0 if result["matches_pin"] else 1)


if __name__ == "__main__":
    main()
