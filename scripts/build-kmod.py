#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Reproducible out-of-tree kernel module builds for the stock 20.3.c kernel (Linux 4.1.52, BCM63138).

No vendor binary is used or committed. The build tree comes from three pinned inputs:
  1. Broadcom's public GPL BSP 5.02L.07p1 as published by IOPSYS (bcmopen-SPHINX-dfc76b79...tar.gz);
  2. the stock kernel configuration, kernel/stock-4.1.52.config in this repository, byte for byte what every
     DJA0230/DJA0231 on 20.3.c MR21.1 exposes as /proc/config.gz (check yours with
     `ssh root@192.168.0.1 'zcat /proc/config.gz' | sha256sum`);
  3. kernel/padded-headers.patch from this repository: the stock kernel has 4 extra bytes in struct sk_buff and
     32 in struct net_device that the public tree lacks (found in the stock kernel's own code; their members are
     unknown). Modules that touch either structure must be built with them.

Steps (`prepare` once, then one build per module):
  prepare  verify and extract the BSP subset; generate bcmdrivers/Kconfig.autogen with Broadcom's recipe;
           `make olddefconfig prepare0 scripts` (O=WORK/build) from the stock config; align the generated
           autoconf.h with stock (five Broadcom options that olddefconfig enables and stock lacks off, the wireless
           extensions on: WIRELESS_EXT has no prompt in 4.1); write the padded overlay. Every derived file is
           checked against a pinned sha256.
  wireguard  verify and extract wireguard-linux-compat, apply packages/kmod-wireguard/patches/*.patch, build with
           the overlay searched before the kernel includes (NOSTDINC_FLAGS), refuse the result unless every
           compiled object resolved linux/skbuff.h and linux/netdevice.h to the overlay, check vermagic, and
           compare the module's sha256 with the pin. -fmacro-prefix-map makes __FILE__ strings independent of WORK.
  bonding  the BSP's own drivers/net/bonding (5.02L.07p1, with Broadcom's kernel-bonding hooks:
           -DCONFIG_BCM_KERNEL_BONDING=1) plus packages/kmod-bonding-bcm/patches/*.patch, built the same way and
           stripped of debug sections (strip --strip-debug).
  enet-bond-glue  packages/kmod-enet-bond-glue/src (enet_bond_glue.c, Kbuild) with -DCONFIG_BCM_KERNEL_BONDING=1, so
           net/bonding.h and net/bond_3ad.h give bonding.ko's layouts.
  ipsec-modes  the six xfrm{4,6}_mode_{transport,tunnel,beet} modules from the BSP's net/ipv4 and net/ipv6, unpatched.
  crypto-pcrypt  padata, pcrypt and crypto_user from the BSP's kernel/ and crypto/ with packages/kmod-crypto-pcrypt/
           patches, built against their own padata.h (see CRYPTO_PCRYPT).
  crypto-gcm  gf128mul, ghash-generic, ctr and gcm from the BSP's crypto/, unpatched, in one directory. They include
           neither padded header, which the overlay check then accepts (every object still compiled with the overlay).
  ipt-nat6  IPv6 NAT: nf_nat_ipv6, nf_nat_masquerade_ipv6, ip6table_nat, ip6t_MASQUERADE and ip6t_NPT from the BSP's
           net/ipv6/netfilter with packages/kmod-ipt-nat6/patches and an nf_conn overlay; --stock-modules compares
           four IPv4 twins with stock binaries (see IPT_NAT6).
  crypto-arm-asm  aes-arm, sha1-arm and sha256-arm from the BSP's arch/arm/crypto (scalar ARM assembler, NEON
           compiled out), unpatched, and ghash-arm (OpenSSL's ghash-armv4 from the pinned 1.1.1zj-jz1 tarball with
           our glue), in one directory; checked like crypto-gcm. Needs --dl with the OpenSSL tarball.
  wl-sta   packages/kmod-wl-sta/src (ours), the station side for the DJA0230's AP-only 2.4 GHz wl.ko (see WL_STA).

Host requirements: GNU make, tar, xz, gzip, perl, bc, patch, and Ubuntu 24.04's gcc-arm-linux-gnueabi
(13.3.0-6ubuntu2~24.04). Another compiler builds, but the module hash will differ (--any-compiler).
Nothing is loaded anywhere; this only builds files on the host.

Usage:
  build-kmod.py prepare   --work WORK --bsp bcmopen-SPHINX-...tar.gz [--stock-config FILE]
  build-kmod.py wireguard --work WORK --source wireguard-linux-compat-1.0.20220627.tar.xz [--install]
  build-kmod.py bonding|enet-bond-glue|ipsec-modes|crypto-gcm|crypto-pcrypt|wl-sta --work WORK [--install]
  build-kmod.py crypto-arm-asm --work WORK --dl DIR [--install]
  build-kmod.py ipt-nat6 --work WORK [--stock-modules ROOT/lib/modules/4.1.52 ...] [--install]
"""
import argparse, hashlib, json, os, re, shutil, subprocess, sys, tarfile, tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

BSP = {
    "url": "https://download.iopsys.eu/iopsys/opensdk/bcmopen-SPHINX-dfc76b792313df765ce7462954899e673cd86d27.tar.gz",
    "sha256": "6666fcff960578f7943ee3777b6f52916fedab77b3f007dd93404ec264a29d71",
    # the git tree id of the unpacked tarball: Software Heritage keeps the same content as a directory (swh:1:dir:ID)
    # and can hand it out as another tarball (fetch-sources.py), which is checked by this id instead
    "git_tree": "375a35564c35728324b25f2b55e27680eb9cbb67",
    "members": ["kernel/linux-4.1", "bcmdrivers", "shared", "hostTools", "make.common", "version.make"],
}
STOCK_CONFIG_SHA256 = "e317f9b5c5fc632bda6ce7b003a14fa6576f388c297a9a60220c6a85c67c0b67"  # zcat /proc/config.gz
# Derived files of a correct prepare (all produced on the build host; none is a vendor file).
TREE_PINS = {
    "build/.config": "eb7180d1454bb678a7b7523149919235434879ccefffe84f3bee3666dcdb6b33",
    "build/include/generated/autoconf.h.olddefconfig": "eb28c45664e587b670869558b3687cc1a8c935256f33b2fa63b278d2db9381f2",
    "build/include/generated/autoconf.h": "f905e0405d97abcc32cb2f4dc76549d1397976b22cfadb4550677c9609ffb73e",
    "build/include/generated/utsrelease.h": "4e93d2349e8150227e5f29f3a91941e468254efd18a27a031ef5f28430a878ef",
    "build/include/generated/bounds.h": "a6d99d5f6f43a0715086b1b686215d3f79ea8b0c14fd54c3ab9579fa774ee9e3",
    "build/include/generated/asm-offsets.h": "17d980d88a1d8a1f58538f8fb8f3dc3f92456e738a9c529ffe9dfd80834649fe",
}
AUTOCONF_DROP = ["CONFIG_BCM_KF_PRINTK_INT_ENABLED", "CONFIG_BCM_KF_MCAST_GR_SUPPRESSION",
                 "CONFIG_BCM_KF_BYPASS_STP_FOR_LOCAL", "CONFIG_BCM_KF_BPM_BUF_TRACKING", "CONFIG_BCM_KF_MCAST_RP_FILTER"]
AUTOCONF_ADD = ["CONFIG_WIRELESS_EXT", "CONFIG_WEXT_CORE", "CONFIG_WEXT_PRIV", "CONFIG_WEXT_PROC", "CONFIG_WEXT_SPY"]
PADDED_HEADERS = ("linux/skbuff.h", "linux/netdevice.h")
# Stock modules (CONFIG_NET_UDP_TUNNEL=m) whose exports WireGuard imports. Their Module.symvers lines are generated
# from the BSP source, so modpost records depends=udp_tunnel,ip6_udp_tunnel as a stock build would; the export
# lists equal the stock udp_tunnel.ko/ip6_udp_tunnel.ko symbol tables.
STOCK_EXPORTS = {"net/ipv4/udp_tunnel": "net/ipv4/udp_tunnel.c", "net/ipv6/ip6_udp_tunnel": "net/ipv6/ip6_udp_tunnel.c"}
VERMAGIC = "4.1.52 SMP preempt mod_unload ARMv7"
CROSS = "arm-linux-gnueabi-"
COMPILER = "arm-linux-gnueabi-gcc (Ubuntu 13.3.0-6ubuntu2~24.04) 13.3.0"

WIREGUARD = {
    "url": "https://git.zx2c4.com/wireguard-linux-compat/snapshot/wireguard-linux-compat-1.0.20220627.tar.xz",
    "top": "wireguard-linux-compat-1.0.20220627",
    # sha256 of the source tree (see tree_digest), identical to `git archive 18fbcd6`; the snapshot tarball's own
    # bytes are cgit-generated, so the tree is what is pinned.
    "tree": "92b43ab006c9890d7c8cba16007b08b56eaec0bf28919b65a3cf8428ffe99820",
    "package": REPO / "packages/kmod-wireguard",
    # Module built with this script's default prefix map (/build/...). Until tch6 the pin was bb2e7096..., built from
    # a long work path: modpost then misread the compiler command lines (see MODPOST_LINE) and wrote another srcversion.
    # Nothing else differs.
    "module_sha256": "0617e277ecb5dad958d28b40f229f0b0f92d4b59b4ec6bb78ab2026044dfa09a",
}


# LAN link aggregation (lag): the bonding driver from the BSP and our glue for the stock bcm_enet. Neither imports a
# stock module's exports, so modpost gets no extra symbols.
BONDING = {
    "package": REPO / "packages/kmod-bonding-bcm",
    "bsp_dir": "kernel/linux-4.1/drivers/net/bonding",
    "objects": "bond_main.o bond_3ad.o bond_alb.o bond_sysfs.o bond_sysfs_slave.o bond_debugfs.o bond_netlink.o "
               "bond_options.o bond_procfs.o",
    # Built here from two work paths (17 Nov 2026). Code and data equal the module the lag work ran on DJA0231
    # hardware; only one __FILE__ string differs (now /build/linux-4.1/...), shifting 109 string addends by -84.
    "module_sha256": "83a28fc46c375f633fe914a81d5bd9ffb701c52391e76b465a2d8b2b3ce215a0",
}
ENET_BOND_GLUE = {
    "package": REPO / "packages/kmod-enet-bond-glue",
    # v2.6 (flow cache flush after each map change). Same code and data as the v2.6 module that ran on the router; .modinfo
    # (description) differs.
    "module_sha256": "171bf151d4504540a8067c533c5890e5971182d4217d1c0c70ca1266ef642a4e",
}
BCM_BONDING_CFLAGS = "-DCONFIG_BCM_KERNEL_BONDING=1"

# IPsec on 20.3.c (tch-gui-unhide's IPsec extra and any other IKE daemon). The stock config has these =m, but no
# 20.3.c image ships them. Sources are the BSP's own; no patch. Without the mode modules every SA install fails with
# EPROTONOSUPPORT (93); without the GCM set the kernel has no rfc4106(gcm(aes)) for ESP.
IPSEC_MODES = {
    "package": REPO / "packages/kmod-ipsec-modes",
    # net/ipv{4,6}/<name>.c, one module directory each. Hashes as the modules ran on a DJA0231 (20 Nov 2026).
    "modules": {
        "xfrm4_mode_transport": ("net/ipv4", "3a4200515f169316ac761693280db80b3155f1f97fb1f33912d7d594a55486b1"),
        "xfrm4_mode_tunnel": ("net/ipv4", "2de1d9a8a7015c8924493fd296047a8ecb0feee6f655b952a8c33d5f32379c31"),
        "xfrm4_mode_beet": ("net/ipv4", "4644d7d7d0c7a270bc10cdd53d3c3a633665dee8523ea466475f40ae8b6ec8fd"),
        "xfrm6_mode_transport": ("net/ipv6", "4772ef7920b90559b9560d3596aea1aead049361204b8c9172a854c4315921a0"),
        "xfrm6_mode_tunnel": ("net/ipv6", "173c10c36d07545de89883bafdbd8a01c53a61891a22e6be4f914cccdd92b031"),
        "xfrm6_mode_beet": ("net/ipv6", "5af40c0cd41d0852080e064e3084eb2cea4cf0840ac6c822fdbe22e9aa902247"),
    },
}
CRYPTO_GCM = {
    "package": REPO / "packages/kmod-crypto-gcm",
    # crypto/<name>.c, built in one directory so that modpost records ghash-generic's dependency on gf128mul (and
    # gcm.c's "internal.h" is found). ctr and gcm import only the built-in crypto core.
    "modules": {
        "gf128mul": ("crypto", "1037dd8d8b2799853ef09926665a04538c4af3dade5f25c0b16809ab8579110a"),
        "ghash-generic": ("crypto", "ed5739d9bcbdcc2848b3924f5352acbd9e3a3454cdb9e91b0c8bb3494be5fe30"),
        "ctr": ("crypto", "f7f80d9f21dcc6776b9833dc4987cb61f71cbab28a922cf04e1f89109062b554"),
        "gcm": ("crypto", "4c6b556af3c9ab772afa156025aee46ab4f112210ea28cfd564ede69c5f93149"),
    },
    "headers": ["crypto/internal.h"],
}


# Wi-Fi client support for the DJA0230's AP-only 2.4 GHz wl.ko (kmod-wl-sta): our source, one composite module, not
# stripped. It imports from the kernel only and takes wl.ko's functions by name at run time, so modpost gets no extra
# symbols. The macro prefix map gives the __FILE__ strings of the pinned module: bare names for our files,
# "probe/overlay/..." for the padded headers and "src/kernel/linux-4.1/..." for the kernel's.
WL_STA = {
    "package": REPO / "packages/kmod-wl-sta",
    "cflags": "-I{bsp}/shared/opensource/include/bcm963xx",     # bcm_pkt_lengths.h, which linux/nbuff.h includes
    "srcversion": "2709942EBB8ECA2FB9FBF62",
    "module_sha256": "4ee660e213bddff93b1e54baca73c1982ffbebc08759c454d733c87ead40e3b5",
}
# modpost reads each .NAME.o.cmd line by line and stops, without an error, at a line longer than this; the module's
# srcversion then misses that source file.
MODPOST_LINE = 4095


class BuildError(RuntimeError):
    pass


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def tree_digest(root):
    """sha256 over 'relative-path\\0mode\\0sha256\\n' for every regular file and symlink, sorted."""
    root, lines = Path(root), []
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_symlink():
            lines.append(f"{rel}\0link\0{os.readlink(p)}\n")
        elif p.is_file():
            lines.append(f"{rel}\0{'x' if os.access(p, os.X_OK) else '-'}\0{sha256(p)}\n")
    return hashlib.sha256("".join(lines).encode()).hexdigest()


def tar_tree(tf, top, what):
    """The content of the open archive TF below directory TOP ("" = the archive's own root): a nested dict (name ->
    dict for a directory, (git mode, blob id) for a file or symlink) and the members as (relative name, member).
    Refuses what GNU tar could extract differently from this reading: unsafe names, a name given twice after
    normalization (directories excepted), a member below a non-directory, member types other than directory, regular
    file, symlink and hard link to an earlier file (GNU tar extracts unknown types as files), and a non-directory
    TOP."""
    root, members, files = {}, [], set()

    def blob(data):
        return hashlib.sha1(b"blob %d\0" % len(data) + data).digest()

    for m in tf:
        name = os.path.normpath(m.name)
        if name.startswith(("/", "../")) or name == "..":
            raise BuildError(f"{what}: unsafe member {m.name}")
        if not (m.isdir() or m.isfile() or m.issym() or m.islnk()):
            raise BuildError(f"{what}: {m.name} is not a directory, file or link")
        if top:
            if name == top:
                if not m.isdir():
                    raise BuildError(f"{what}: {m.name} is not a directory")
                continue
            if not name.startswith(top + "/"):
                raise BuildError(f"{what}: {m.name} is outside {top}")
            name = name[len(top) + 1:]
        if name == ".":
            continue
        node, parts = root, name.split("/")
        for p in parts[:-1]:
            node = node.setdefault(p, {})
            if not isinstance(node, dict):
                raise BuildError(f"{what}: {m.name} is below a non-directory")
        old = node.get(parts[-1])
        if m.isdir():
            if old is None:
                node[parts[-1]] = {}
            elif not isinstance(old, dict):
                raise BuildError(f"{what}: {m.name} is given twice")
        elif old is not None:
            raise BuildError(f"{what}: {m.name} is given twice")
        elif m.issym():
            node[parts[-1]] = (b"120000", blob(m.linkname.encode()))
        else:
            if m.islnk() and os.path.normpath(m.linkname) not in files:
                raise BuildError(f"{what}: {m.name} links to {m.linkname}, not an earlier file")
            node[parts[-1]] = (b"100755" if m.mode & 0o100 else b"100644", blob(tf.extractfile(m).read()))
            files.add(os.path.normpath(m.name))
        members.append((name, m))
    return root, members


def tree_id(node):
    """The git tree id (raw) of a tar_tree dict."""
    rows = []
    for n, v in node.items():
        n = n.encode()
        rows.append((n + b"/", b"40000 " + n + b"\0" + tree_id(v)) if isinstance(v, dict)
                    else (n, v[0] + b" " + n + b"\0" + v[1]))
    data = b"".join(r for _, r in sorted(rows))
    return hashlib.sha1(b"tree %d\0" % len(data) + data).digest()


def git_tree_id(tarball, top=""):
    """The git tree id of a .tar.gz's content below directory TOP ("" = the archive's own root)."""
    with tarfile.open(tarball, "r:gz") as tf:
        return tree_id(tar_tree(tf, top, tarball)[0]).hex()


def extract(tf, members, dest):
    """Write MEMBERS ((relative name, member) from tar_tree of the open TF) below DEST, a new directory: exactly the
    members tar_tree read. Files get mode 755 or 644 as in the git tree (hard links become copies); tar_tree's checks
    keep every write below DEST and off any link."""
    dest, dirs = Path(dest), []
    dest.mkdir(parents=True, exist_ok=True)
    for name, m in members:
        path = dest / name
        if m.isdir():
            path.mkdir(parents=True, exist_ok=True)
            dirs.append((path, m.mtime))
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        if m.issym():
            os.symlink(m.linkname, path)
        else:
            with tf.extractfile(m) as src, open(path, "xb") as out:
                shutil.copyfileobj(src, out)
            path.chmod(0o755 if m.mode & 0o100 else 0o644)
        os.utime(path, (m.mtime, m.mtime), follow_symlinks=False)
    for path, mtime in reversed(dirs):
        os.utime(path, (mtime, mtime))


def bsp_top(path):
    """The directory inside the BSP archive that holds the BSP: "" for the published tarball (checked by sha256), the
    swh:1:dir:ID directory for Software Heritage's bundle (checked by the git tree id)."""
    if sha256(path) == BSP["sha256"]:
        return ""
    top = "swh:1:dir:" + BSP["git_tree"]
    try:
        got = git_tree_id(path, top)
    except (tarfile.TarError, OSError) as e:
        raise BuildError(f"BSP tarball: not the pinned file and not a readable bundle ({e})")
    if got != BSP["git_tree"]:
        raise BuildError(f"BSP bundle: git tree {got} != pinned {BSP['git_tree']} ({path})")
    return top


def check(path, want, what):
    got = sha256(path)
    if got != want:
        raise BuildError(f"{what}: sha256 {got} != pinned {want} ({path})")


def no_follow(path, flags):
    # a log is never written through a symbolic link (WORK may be a directory that already exists)
    return os.open(path, flags | os.O_NOFOLLOW, 0o666)


def new_log(log):
    with open(log, "w", opener=no_follow):
        pass


def run(cmd, log, cwd=None, env=None):
    with open(log, "a", opener=no_follow) as handle:
        handle.write("$ " + " ".join(cmd) + "\n")
        handle.flush()
        result = subprocess.run(cmd, cwd=cwd, env=env, stdout=handle, stderr=subprocess.STDOUT)
    if result.returncode:
        raise BuildError(f"{cmd[0]} failed ({result.returncode}); see {log}")


def compiler_check(allow_other):
    try:
        version = subprocess.run([CROSS + "gcc", "--version"], capture_output=True, text=True).stdout.splitlines()[0]
    except (OSError, IndexError):
        raise BuildError(f"{CROSS}gcc not found (apt install gcc-arm-linux-gnueabi)")
    if version != COMPILER and not allow_other:
        raise BuildError(f"compiler is '{version}', pinned '{COMPILER}' (use --any-compiler; the hash will differ)")
    return version


def bcm_make_vars(src):
    sh, bd = src / "shared", src / "bcmdrivers"
    return ["ARCH=arm", f"CROSS_COMPILE={CROSS}", "BCM_KF=y", "BRCM_CHIP=63138", "BRCM_BOARD=bcm963xx",
            f"BUILD_DIR={src}", f"KERNEL_DIR={src}/kernel/linux-4.1", f"BRCMDRIVERS_DIR={bd}", f"SHARED_DIR={sh}",
            "PROFILE_KERNEL_VER=LINUX_4_1_0", "LINUX_VER_STR=linux-4.1",
            f"INC_BRCMDRIVER_PUB_PATH={bd}/opensource/include", f"INC_BRCMDRIVER_PRIV_PATH={bd}/broadcom/include",
            f"INC_BRCMSHARED_PUB_PATH={sh}/opensource/include", f"INC_BRCMSHARED_PRIV_PATH={sh}/broadcom/include",
            f"INC_BRCMBOARDPARMS_PATH={sh}/opensource/boardparms", f"INC_FLASH_PATH={sh}/opensource/flash",
            f"INC_UTILS_PATH={sh}/opensource/utils", f"INC_SPI_PATH={sh}/opensource/spi",
            f"HOSTTOOLS_DIR={src}/hostTools", "HOSTCFLAGS=-fcommon -O2 -std=gnu89"]  # GCC >= 10 host tools


def kconfig_autogen(bcmdrivers):
    """Broadcom's build/Makefile recipe for bcmdrivers/Kconfig.autogen (sorted, so the output is stable)."""
    out = ["", "# Automatically generated file -- do not modify manually", "", ""]
    for auto in sorted(bcmdrivers.rglob("autodetect")):
        d = auto.parent
        names = [re.split(r": *", line)[1].strip() for line in auto.read_text(errors="replace").splitlines()
                 if re.match(r"(?i)^DRIVER", line) or re.search(r"(?i)FEATURE:", line)]
        driver = (names[0] if names else d.name).upper()
        if (d / "Kconfig.autodetect").is_file():
            rel = d.relative_to(bcmdrivers).as_posix()
            out += [f'menu "{driver}"', f'source "../../bcmdrivers/{rel}/Kconfig.autodetect"', "endmenu ", ""]
    (bcmdrivers / "Kconfig.autogen").write_text("\n".join(out) + "\n")


def align_autoconf(path):
    text = path.read_text()
    shutil.copyfile(path, str(path) + ".olddefconfig")
    lines = text.splitlines(keepends=True)
    kept = [l for l in lines if not any(l == f"#define {name} 1\n" for name in AUTOCONF_DROP)]
    if len(lines) - len(kept) != len(AUTOCONF_DROP):
        raise BuildError("autoconf.h does not have the five Broadcom options olddefconfig is expected to enable")
    if any(f"#define {name} " in text for name in AUTOCONF_ADD):
        raise BuildError("autoconf.h already defines the wireless extensions")
    path.write_text("".join(kept) + "".join(f"#define {name} 1\n" for name in AUTOCONF_ADD))


def prepare(work, bsp, stock_config, allow_other=False):
    work = Path(work).resolve()
    src, build, overlay = work / "bsp", work / "build", work / "overlay"
    log = work / "prepare.log"
    if src.exists() or build.exists():
        raise BuildError(f"{work} already has a tree; use an empty WORK")
    work.mkdir(parents=True, exist_ok=True)
    new_log(log)
    compiler_check(allow_other)
    top = bsp_top(bsp)
    check(stock_config, STOCK_CONFIG_SHA256, "stock kernel config (zcat /proc/config.gz)")
    src.mkdir()
    if top:
        # The bundle is extracted here from the members whose tree id is checked again in the same reading, so the
        # tree on disk is the pinned one (GNU tar could read members this check doesn't, see tar_tree).
        with tarfile.open(bsp, "r:gz") as tf:
            root, members = tar_tree(tf, top, bsp)
            if tree_id(root).hex() != BSP["git_tree"]:
                raise BuildError(f"BSP bundle: not the pinned git tree on second reading ({bsp})")
            extract(tf, [(n, m) for n, m in members
                         if any(n == b or n.startswith(b + "/") for b in BSP["members"])], src)
    else:
        run(["tar", "--force-local", "-xzf", str(Path(bsp).resolve()), "-C", str(src)] + BSP["members"], log)
    stale = src / "kernel/linux-4.1/include/config"
    if stale.is_dir() and not any(stale.iterdir()):
        stale.rmdir()  # the tarball's empty include/config would make the source tree look configured
    kconfig_autogen(src / "bcmdrivers")
    build.mkdir()
    shutil.copyfile(stock_config, build / ".config")
    make = ["make", "-C", str(src / "kernel/linux-4.1"), f"O={build}"] + bcm_make_vars(src)
    env = dict(os.environ, KBUILD_BUILD_TIMESTAMP="", LC_ALL="C")
    run(make + ["olddefconfig"], log, env=env)
    run(make + ["prepare0", "scripts"], log, env=env)
    align_autoconf(build / "include/generated/autoconf.h")
    for rel, want in TREE_PINS.items():
        check(work / rel, want, rel)
    (overlay / "linux").mkdir(parents=True)
    for name in PADDED_HEADERS:
        shutil.copyfile(src / "kernel/linux-4.1/include" / name, overlay / name)
    run(["patch", "-p1", "-d", str(overlay), "-i", str(REPO / "kernel/padded-headers.patch")], log)
    return {"work": str(work), "pins_checked": len(TREE_PINS) + 2}


# ---- module build checks (every object must use the overlay) ----

def header_sources(cmd_text):
    found = {name: set() for name in PADDED_HEADERS}
    for token in re.split(r"[\s\\]+", cmd_text):
        for name in PADDED_HEADERS:
            if token.endswith("/" + name) and "/uapi/" not in token:
                found[name].add(token)
    return found


def module_objects(module_dir, name):
    """Follow .NAME.ko.cmd and each 'ld -r' link down to the compiled objects."""
    seen, objects, pending = set(), [], [module_dir / f"{name}.ko"]
    while pending:
        target = pending.pop(0)
        cmd = target.parent / f".{target.name}.cmd"
        text = cmd.read_text(errors="replace")
        m = re.match(r"cmd_\S+\s*:=\s*(.*)", text)
        if not m:
            raise BuildError(f"not a Kbuild command file: {cmd}")
        command = m.group(1)
        if re.search(r"^deps_\S+\s*:=", text, re.M):
            objects.append((target, text, command))
            continue
        tokens = command.split()
        if not tokens or not tokens[0].endswith("ld") or "-r" not in tokens:
            raise BuildError(f"{target} was neither compiled nor linked with ld -r")
        skip = False
        for token in tokens[1:]:
            if skip:
                skip = False
            elif token in ("-o", "-T"):
                skip = True
            elif token.endswith(".o"):
                path = Path(token) if Path(token).is_absolute() else module_dir / token
                if path not in seen:
                    seen.add(path)
                    pending.append(path)
    return objects


def check_overlay(module_dir, name, overlay, require_padded=True):
    """Every object compiled with the overlay first, and any padded header it includes resolved inside the overlay.
    With require_padded (the default), each padded header must also appear in some object's dependencies;
    require_padded=False is for modules where that need not hold (the GCM set includes neither; crypto_user includes
    skbuff.h, which still has to resolve inside the overlay)."""
    overlay = str(overlay)
    resolved = {h: set() for h in PADDED_HEADERS}
    objects = module_objects(module_dir, name)
    for target, text, command in objects:
        tokens = command.split()
        if f"-I{overlay}" not in tokens:
            raise BuildError(f"{target} was compiled without the overlay")
        if "-Iinclude" in tokens and tokens.index(f"-I{overlay}") > tokens.index("-Iinclude"):
            raise BuildError(f"{target} has the overlay after the kernel includes")
        for header, paths in header_sources(text).items():
            stray = sorted(p for p in paths if not p.startswith(overlay + "/"))
            if stray:
                raise BuildError(f"{target}: {header} resolved outside the overlay: {stray[0]}")
            resolved[header] |= paths
    for header, paths in resolved.items():
        if require_padded and not paths:
            raise BuildError(f"{header} appears in no object's dependency list")
    return len(objects)


def modinfo(ko_bytes, field):
    m = re.search(rb"\x00" + field.encode() + rb"=([^\x00]*)\x00", ko_bytes)
    return m.group(1).decode() if m else None


def stock_symvers(kernel, out):
    lines = []
    for module, source in STOCK_EXPORTS.items():
        for kind, sym in re.findall(r"^(EXPORT_SYMBOL(?:_GPL)?)\((\w+)\);", (kernel / source).read_text(), re.M):
            lines.append(f"0x00000000\t{sym}\t{module}\t{kind}\n")
    out.write_text("".join(lines))
    return out


def build_module(work, module_dir, name, prefix_map, log, stock_deps=True, extra_cflags="", require_padded=True):
    src, build, overlay = work / "bsp", work / "build", work / "overlay"
    kernel = src / "kernel/linux-4.1"
    symvers = stock_symvers(kernel, work / "stock-exports.symvers") if stock_deps else None
    maps = [f"-fmacro-prefix-map={path}={new}" for path, new in prefix_map]
    kcflags = " ".join([f"-I{module_dir}", f"-I{kernel}/arch/arm/mach-bcm963xx/include",
                        f"-I{kernel}/arch/arm/plat-bcm63xx/include"] + ([extra_cflags] if extra_cflags else []) + maps)
    env = {k: v for k, v in os.environ.items() if k not in ("EXTRA_CFLAGS", "KCPPFLAGS", "KCFLAGS")}
    env.update(NOSTDINC_FLAGS=f"-I{overlay}", KCFLAGS=kcflags, LC_ALL="C", KBUILD_BUILD_TIMESTAMP="")
    run(["make", "-C", str(kernel), f"O={build}", f"M={module_dir}", "ARCH=arm", f"CROSS_COMPILE={CROSS}",
         *([f"KBUILD_EXTRA_SYMBOLS={symvers}"] if symvers else []), "modules"], log, env=env)
    check_cmd_lines(module_dir)
    objects = check_overlay(module_dir, name, overlay, require_padded)
    data = (module_dir / f"{name}.ko").read_bytes()
    vermagic = modinfo(data, "vermagic")
    if not vermagic or not vermagic.startswith(VERMAGIC):
        raise BuildError(f"vermagic {vermagic!r} != {VERMAGIC!r}")
    return {"module": str(module_dir / f"{name}.ko"), "sha256": hashlib.sha256(data).hexdigest(),
            "vermagic": vermagic.strip(), "depends": modinfo(data, "depends"), "objects_checked": objects}


def wireguard(work, source, install=False, allow_other=False, prefix_map=None, stock_deps=True):
    work = Path(work).resolve()
    for rel in TREE_PINS:
        check(work / rel, TREE_PINS[rel], rel)  # the tree must still be the pinned one
    compiler = compiler_check(allow_other)
    top = work / "wireguard"
    if top.exists():
        shutil.rmtree(top)
    top.mkdir()
    log = top / "build.log"
    new_log(log)
    tree = top / WIREGUARD["top"]
    with tarfile.open(source) as tf:  # .tar.xz (zx2c4) or .tar.gz (GitHub tag); nothing outside its top directory
        extract(tf, tar_tree(tf, WIREGUARD["top"], source)[1], tree)
    digest = tree_digest(tree)
    if digest != WIREGUARD["tree"]:
        raise BuildError(f"wireguard-linux-compat tree digest {digest} != pinned {WIREGUARD['tree']}")
    for patch in sorted((WIREGUARD["package"] / "patches").glob("*.patch")):
        run(["patch", "-p1", "-d", str(tree), "-i", str(patch)], log)
    module_dir = tree / "src"
    if prefix_map is None:
        prefix_map = [(module_dir, "/build/wireguard-linux-compat/src"), (work / "overlay", "/build/overlay"),
                      (work / "bsp/kernel/linux-4.1", "/build/linux-4.1")]
    result = build_module(work, module_dir, "wireguard", prefix_map, log, stock_deps)
    result["compiler"] = compiler
    want = WIREGUARD["module_sha256"]
    result["pinned_sha256"] = want
    result["matches_pin"] = want == result["sha256"]
    if install:
        if not result["matches_pin"]:
            raise BuildError(f"module sha256 {result['sha256']} != pinned {want}; not installed")
        dest = WIREGUARD["package"] / "root/lib/modules/4.1.52/wireguard.ko"
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(result["module"], dest)
        os.chmod(dest, 0o644)
        result["installed"] = str(dest)
    return result


def lag_module(work, which, install=False, allow_other=False):
    """bonding.ko or enet_bond_glue.ko (see the module docstring)."""
    work = Path(work).resolve()
    for rel in TREE_PINS:
        check(work / rel, TREE_PINS[rel], rel)
    compiler = compiler_check(allow_other)
    spec, name = (BONDING, "bonding") if which == "bonding" else (ENET_BOND_GLUE, "enet_bond_glue")
    top = work / which
    if top.exists():
        shutil.rmtree(top)
    module_dir = top / "src"
    module_dir.mkdir(parents=True)
    log = top / "build.log"
    new_log(log)
    kernel = work / "bsp/kernel/linux-4.1"
    if which == "bonding":
        source = work / "bsp" / spec["bsp_dir"]
        for f in sorted(source.iterdir()):
            if f.suffix in (".c", ".h"):
                shutil.copyfile(f, module_dir / f.name)
        (module_dir / "Makefile").write_text(f"obj-m := bonding.o\nbonding-objs := {spec['objects']}\n")
        for patch in sorted((spec["package"] / "patches").glob("*.patch")):
            run(["patch", "-p4", "-d", str(module_dir), "--no-backup-if-mismatch", "-i", str(patch)], log)
        prefix_map = [(f"{module_dir}/", "drivers/net/bonding/")]
    else:
        shutil.copyfile(spec["package"] / "src/enet_bond_glue.c", module_dir / "enet_bond_glue.c")
        shutil.copyfile(spec["package"] / "src/Kbuild", module_dir / "Makefile")
        prefix_map = [(f"{module_dir}/", "")]
    prefix_map += [(work / "overlay", "/build/overlay"), (kernel, "/build/linux-4.1")]
    result = build_module(work, module_dir, name, prefix_map, log, stock_deps=False, extra_cflags=BCM_BONDING_CFLAGS)
    ko = module_dir / f"{name}.ko"
    if which == "bonding":
        run([f"{CROSS}strip", "--strip-debug", str(ko)], log)
        result["sha256"] = hashlib.sha256(ko.read_bytes()).hexdigest()
    result["compiler"] = compiler
    want = spec["module_sha256"]
    result["pinned_sha256"] = want
    result["matches_pin"] = want == result["sha256"]
    if install:
        if not result["matches_pin"]:
            raise BuildError(f"module sha256 {result['sha256']} != pinned {want}; not installed")
        dest = spec["package"] / f"root/lib/modules/4.1.52/{name}.ko"
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ko, dest)
        os.chmod(dest, 0o644)
        result["installed"] = str(dest)
    return result


def check_cmd_lines(module_dir):
    """Refuse a build whose compiler command lines modpost could not read (see MODPOST_LINE)."""
    for cmd in sorted(Path(module_dir).glob(".*.o.cmd")):
        longest = max(len(line) for line in cmd.read_bytes().split(b"\n"))
        if longest > MODPOST_LINE:
            raise BuildError(f"{cmd.name}: a line of {longest} characters, and modpost reads {MODPOST_LINE}: the module's "
                             "srcversion would be wrong; use a shorter --work path")


def wl_sta(work, install=False, allow_other=False):
    """wl_sta.ko from packages/kmod-wl-sta/src (see WL_STA)."""
    work = Path(work).resolve()
    for rel in TREE_PINS:
        check(work / rel, TREE_PINS[rel], rel)
    compiler = compiler_check(allow_other)
    top = work / "wl-sta"
    if top.exists():
        shutil.rmtree(top)
    module_dir = top / "src"
    module_dir.mkdir(parents=True)
    log = top / "build.log"
    new_log(log)
    for f in sorted((WL_STA["package"] / "src").iterdir()):
        if f.suffix in (".c", ".h"):
            shutil.copyfile(f, module_dir / f.name)
    shutil.copyfile(WL_STA["package"] / "src/Kbuild", module_dir / "Makefile")
    prefix_map = [(f"{module_dir}/", ""), (work / "overlay", "probe/overlay"),
                  (work / "bsp/kernel/linux-4.1", "src/kernel/linux-4.1")]
    result = build_module(work, module_dir, "wl_sta", prefix_map, log, stock_deps=False,
                          extra_cflags=WL_STA["cflags"].format(bsp=work / "bsp"))
    check_cmd_lines(module_dir)
    ko = module_dir / "wl_sta.ko"
    result["srcversion"] = modinfo(ko.read_bytes(), "srcversion")
    result["srcversion_matches"] = result["srcversion"] == WL_STA["srcversion"]
    result["compiler"] = compiler
    want = WL_STA["module_sha256"]
    result["pinned_sha256"] = want
    result["matches_pin"] = want == result["sha256"]
    if install:
        if not result["matches_pin"]:
            raise BuildError(f"module sha256 {result['sha256']} != pinned {want}; not installed")
        dest = WL_STA["package"] / "root/lib/modules/4.1.52/wl_sta.ko"
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ko, dest)
        os.chmod(dest, 0o644)
        result["installed"] = str(dest)
    return result


# pcrypt: parallel AEAD for IPsec over both CPUs. The stock configuration has CRYPTO_PCRYPT and CRYPTO_USER off and
# PADATA (a hidden bool only CRYPTO_PCRYPT selects) unset, and no other stock code uses padata. The BSP's
# kernel/padata.c, crypto/pcrypt.c and crypto/crypto_user.c are built out of tree with packages/kmod-crypto-pcrypt/
# patches (the linux-4.4.y padata, two pcrypt backports, and the IV-generator fix). The patched padata.h changes the
# padata structures, so the modules use their own include/linux/padata.h and include/crypto/pcrypt.h, searched after
# the padded-header overlay and before the kernel's (NOSTDINC_FLAGS += -I$(src)/include), and the build checks that
# no object saw the kernel's padata.h. padata.c needs a MODULE_LICENSE as a module (padata_license.c).
CRYPTO_PCRYPT = {
    "package": REPO / "packages/kmod-crypto-pcrypt",
    "sources": {"kernel/padata.c": "padata_core.c", "crypto/pcrypt.c": "pcrypt.c", "crypto/crypto_user.c": "crypto_user.c",
                "crypto/internal.h": "internal.h", "include/linux/padata.h": "include/linux/padata.h",
                "include/crypto/pcrypt.h": "include/crypto/pcrypt.h"},
    "license_c": '#include <linux/module.h>\nMODULE_LICENSE("GPL");\n'
                 'MODULE_DESCRIPTION("padata (kernel/padata.c) as a module");\n',
    "makefile": "NOSTDINC_FLAGS += -I$(src)/include\nobj-m += padata.o pcrypt.o crypto_user.o\n"
                "padata-y := padata_core.o padata_license.o\n",
    # padata and crypto_user as they ran on a DJA0231 (21 Nov 2026: the IV-generator fix confirmed on the crash's own
    # conditions); pcrypt rebuilt with the unload-order backport in 0002 and run on the router again
    "modules": {"padata": "b6a09e0a8fdd79367545c26b8030f2de7ccfd0a165571a21e3c7f8f7243149d3",
                "pcrypt": "60c4fa109c7f875817b36c6e2e48ab1a11e8562295dfcb03a0750bfa59b43a86",
                "crypto_user": "a52b9a6a0b2131ea59525e404f245280618864cf3ea4f7120f7c1abc82f01620"},
}


def crypto_pcrypt(work, install=False, allow_other=False):
    """padata.ko, pcrypt.ko and crypto_user.ko (see CRYPTO_PCRYPT)."""
    work = Path(work).resolve()
    for rel in TREE_PINS:
        check(work / rel, TREE_PINS[rel], rel)
    compiler = compiler_check(allow_other)
    spec = CRYPTO_PCRYPT
    kernel = work / "bsp/kernel/linux-4.1"
    top = work / "crypto-pcrypt"
    if top.exists():
        shutil.rmtree(top)
    tree, module_dir = top / "tree", top / "src"
    log = top / "build.log"
    top.mkdir()
    new_log(log)
    for rel in spec["sources"]:
        (tree / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(kernel / rel, tree / rel)
    for patch in sorted((spec["package"] / "patches").glob("*.patch")):
        run(["patch", "-p1", "--no-backup-if-mismatch", "-d", str(tree), "-i", str(patch)], log)
    for rel, dest in spec["sources"].items():
        (module_dir / dest).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(tree / rel, module_dir / dest)
    (module_dir / "padata_license.c").write_text(spec["license_c"])
    (module_dir / "Makefile").write_text(spec["makefile"])
    prefix_map = [(f"{module_dir}/", "crypto-pcrypt/"), (work / "overlay", "/build/overlay"), (kernel, "/build/linux-4.1")]
    results = []
    for name in spec["modules"]:
        r = build_module(work, module_dir, name, prefix_map, log, stock_deps=False, require_padded=False)
        want = spec["modules"][name]
        r.update(name=name, pinned_sha256=want, matches_pin=r["sha256"] == want)
        results.append(r)
    own = f"{module_dir}/include/linux/padata.h"
    for obj in ("padata_core", "pcrypt"):
        text = (module_dir / f".{obj}.o.cmd").read_text()
        if own not in text or "linux-4.1/include/linux/padata.h" in text:
            raise BuildError(f"{obj}.o was not built against the module directory's padata.h")
    result = {"compiler": compiler, "modules": results, "matches_pin": all(r["matches_pin"] for r in results),
              "patches": {p.name: sha256(p) for p in sorted((spec["package"] / "patches").glob("*.patch"))}}
    if install:
        bad = [r["name"] for r in results if not r["matches_pin"]]
        if bad:
            raise BuildError(f"sha256 differs from the pin for {', '.join(bad)}; nothing installed")
        dest = spec["package"] / "root/lib/modules/4.1.52"
        dest.mkdir(parents=True, exist_ok=True)
        for r in results:
            target = dest / Path(r["module"]).name
            shutil.copyfile(r["module"], target)
            os.chmod(target, 0o644)
        result["installed"] = str(dest)
    return result


# The BSP's ARM assembler AES, SHA-1 and SHA-256 (arch/arm/crypto: CRYPTO_AES_ARM, CRYPTO_SHA1_ARM, CRYPTO_SHA256_ARM),
# which the stock configuration doesn't set (it has no arch/arm/crypto option at all): the scalar Cortex-A9 code from
# the OpenSSL project (Andy Polyakov) with the kernel's glue, unpatched. The NEON glue is not built (stock has VFP and
# KERNEL_MODE_NEON off; sha256-arm without sha256_neon_glue, as the BSP Makefile has it); sha256-core.S still assembles
# its NEON routine, which nothing references (checked: no relocation against it, no kernel_neon_* import; each
# module's undefined symbols are pinned). "aes-asm" registers at priority 200, "sha1-asm", "sha224-asm" and
# "sha256-asm" at 150, all above the generic C (100 and 0). sha256-core.S is the BSP's sha256-core.S_shipped (the
# Makefile's perl rule regenerates it from sha256-armv4.pl only when the .pl is newer).
# ghash-arm (since 2026.11.21-2): Andy Polyakov's scalar ghash-armv4 from OpenSSL (the perlasm of the 1.1.1zj-jz1
# release tarball that strongswan-static uses; the two files are identical to OpenSSL_1_1_1w),
# generated with flavour linux32 into ghash-armv4.S (pinned), NEON code compiled out by our arm_arch.h stand-in, with
# our glue and per-key table (packages/kmod-crypto-arm-asm/src/ghash-arm, GPL-2.0-only): a "ghash" shash at priority
# 150, above ghash-generic (100).
CRYPTO_ARM_ASM = {
    "package": REPO / "packages/kmod-crypto-arm-asm",
    "sources": {"arch/arm/crypto/aes-armv4.S": "aes-armv4.S", "arch/arm/crypto/aes_glue.c": "aes_glue.c",
                "arch/arm/crypto/aes_glue.h": "aes_glue.h", "arch/arm/crypto/sha1-armv4-large.S": "sha1-armv4-large.S",
                "arch/arm/crypto/sha1_glue.c": "sha1_glue.c", "arch/arm/crypto/sha1.h": "sha1.h",
                "arch/arm/crypto/sha256-core.S_shipped": "sha256-core.S", "arch/arm/crypto/sha256_glue.c": "sha256_glue.c",
                "arch/arm/crypto/sha256_glue.h": "sha256_glue.h"},
    "makefile": "obj-m += aes-arm.o sha1-arm.o sha256-arm.o ghash-arm.o\naes-arm-y := aes-armv4.o aes_glue.o\n"
                "sha1-arm-y := sha1-armv4-large.o sha1_glue.o\nsha256-arm-y := sha256-core.o sha256_glue.o\n"
                "ghash-arm-y := ghash-armv4.o ghash-arm-glue.o\n",
    "openssl": {"tarball": "openssl-1.1.1zj-jz1.tar.gz",
                "sha256": "57facda29610d2f4964569c34df4ab9ba5536ab9121db18aa3264ceda7c82192",
                "top": "openssl-1.1.1zj-jz1",
                "members": {"crypto/modes/asm/ghash-armv4.pl":
                            "c54f94bfa356dee899ce78aec9d4381431f19e9862550a443ebbab1b83c23822",
                            "crypto/perlasm/arm-xlate.pl":
                            "50f1d3fda02dd7b00a529b9087e55dce3d4c58fcae7c1508fe4dfa546dfd1e41"},
                "generated": {"ghash-armv4.S": "be72f83ae1fe02770de8ea73f1af18c86101e15e342bf19cb642bea88c31bae0"}},
    "glue": ["ghash-arm-glue.c", "ghash-4bit-table.h", "arm_arch.h"],
    # The modules that ran on a DJA0231 (21 Nov 2026, test builds without this script, byte for byte the same).
    "modules": {"aes-arm": "7959a405cf82da14bca2f21218fdc13e93e68a4920d329cafa26ae119520e338",
                "sha1-arm": "3f4bb60335b7009f9e04d04c155f858c6fefe04f7bffca20d6f5594e81258ce8",
                "sha256-arm": "d437705b0ff51051f94323aa2814781d452441de8d266ed976534d0b828a15b2",
                "ghash-arm": "44abf58741bada2b5a090c16f2db67e2989e28f8e4f09f368b5a41a91b349260"},
    # every import is a core crypto or string export of the kernel image
    "imports": {"aes-arm": ["__aeabi_unwind_cpp_pr0", "crypto_register_alg", "crypto_unregister_alg", "memcpy"],
                "sha1-arm": ["__aeabi_unwind_cpp_pr0", "__memzero", "crypto_register_shash", "crypto_unregister_shash",
                             "memcpy", "memset"],
                "sha256-arm": ["__aeabi_unwind_cpp_pr0", "__memzero", "crypto_register_shashes",
                               "crypto_unregister_shashes", "memcpy", "memset"],
                "ghash-arm": ["__aeabi_unwind_cpp_pr0", "__memzero", "crypto_register_shash", "crypto_unregister_shash",
                              "memzero_explicit"]},
}


def ghash_armv4_source(dl_dirs, dest):
    """ghash-armv4.S into DEST: the two pinned perlasm files from the pinned OpenSSL tarball (found in DL_DIRS), run
    with perl in a directory of their own, flavour linux32; the output is pinned."""
    o = CRYPTO_ARM_ASM["openssl"]
    tarball = next((Path(d) / o["tarball"] for d in dl_dirs if (Path(d) / o["tarball"]).is_file()), None)
    if tarball is None:
        raise BuildError(f"{o['tarball']} not found in {', '.join(map(str, dl_dirs))} (fetch-sources.py fetch)")
    check(tarball, o["sha256"], o["tarball"])
    gen = Path(tempfile.mkdtemp(prefix="ghash-armv4-"))
    try:
        with tarfile.open(tarball, "r:gz") as t:
            for member, want in o["members"].items():
                try:
                    f = t.extractfile(f"{o['top']}/{member}")
                except KeyError:
                    f = None
                if f is None:
                    raise BuildError(f"{o['tarball']}: {member} missing or not a regular file")
                data = f.read()
                if hashlib.sha256(data).hexdigest() != want:
                    raise BuildError(f"{o['tarball']}: {member} sha256 differs from the pin")
                (gen / Path(member).name).write_bytes(data)
        # the generator finds arm-xlate.pl next to itself
        p = subprocess.run(["perl", "ghash-armv4.pl", "linux32", "ghash-armv4.S"], cwd=gen,
                           env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, capture_output=True, text=True)
        if p.returncode:
            raise BuildError(f"perl ghash-armv4.pl failed ({p.returncode}): {(p.stderr or p.stdout).strip()[-500:]}")
        for name, want in o["generated"].items():
            check(gen / name, want, name)
            shutil.copyfile(gen / name, Path(dest) / name)
    finally:
        shutil.rmtree(gen, ignore_errors=True)


def crypto_arm_asm(work, dl_dirs, install=False, allow_other=False):
    """aes-arm.ko, sha1-arm.ko, sha256-arm.ko and ghash-arm.ko (see CRYPTO_ARM_ASM)."""
    work = Path(work).resolve()
    for rel in TREE_PINS:
        check(work / rel, TREE_PINS[rel], rel)
    compiler = compiler_check(allow_other)
    spec = CRYPTO_ARM_ASM
    kernel = work / "bsp/kernel/linux-4.1"
    top = work / "crypto-arm-asm"
    if top.exists():
        shutil.rmtree(top)
    module_dir = top / "src"
    module_dir.mkdir(parents=True)
    log = top / "build.log"
    new_log(log)
    for rel, dest in spec["sources"].items():
        shutil.copyfile(kernel / rel, module_dir / dest)
    ghash_armv4_source(dl_dirs, module_dir)
    for name in spec["glue"]:
        shutil.copyfile(spec["package"] / "src/ghash-arm" / name, module_dir / name)
    (module_dir / "Makefile").write_text(spec["makefile"])
    prefix_map = [(f"{module_dir}/", "arch/arm/crypto/"), (work / "overlay", "/build/overlay"), (kernel, "/build/linux-4.1")]
    results = []
    for name in spec["modules"]:
        r = build_module(work, module_dir, name, prefix_map, log, stock_deps=False, require_padded=False)
        want = spec["modules"][name]
        r.update(name=name, pinned_sha256=want, matches_pin=r["sha256"] == want)
        results.append(r)
    for r in results:
        ko = r["module"]
        undef = sorted(l.split()[-1] for l in subprocess.run([f"{CROSS}nm", "-u", ko], capture_output=True, text=True,
                                                              check=True).stdout.splitlines() if l.strip())
        if undef != spec["imports"][r["name"]]:
            raise BuildError(f"{r['name']}: imports {undef} != pinned {spec['imports'][r['name']]}")
        relocs = subprocess.run([f"{CROSS}readelf", "-rW", ko], capture_output=True, text=True, check=True).stdout
        if "_neon" in relocs:
            raise BuildError(f"{r['name']}: a relocation refers to a NEON routine")
        if r["name"] == "ghash-arm":   # its NEON routines must not be assembled at all (arm_arch.h)
            defined = subprocess.run([f"{CROSS}nm", "--defined-only", ko], capture_output=True, text=True,
                                     check=True).stdout
            if "neon" in defined.lower():
                raise BuildError("ghash-arm: a NEON routine was assembled")
        r["imports"] = undef
    result = {"compiler": compiler, "modules": results, "matches_pin": all(r["matches_pin"] for r in results)}
    if install:
        bad = [r["name"] for r in results if not r["matches_pin"]]
        if bad:
            raise BuildError(f"sha256 differs from the pin for {', '.join(bad)}; nothing installed")
        dest = spec["package"] / "root/lib/modules/4.1.52"
        dest.mkdir(parents=True, exist_ok=True)
        for r in results:
            target = dest / Path(r["module"]).name
            shutil.copyfile(r["module"], target)
            os.chmod(target, 0o644)
        result["installed"] = str(dest)
    return result


def ipsec_kmods(work, which, install=False, allow_other=False):
    """The xfrm mode modules (ipsec-modes) or the AES-GCM set (crypto-gcm); see the module docstring."""
    work = Path(work).resolve()
    for rel in TREE_PINS:
        check(work / rel, TREE_PINS[rel], rel)
    compiler = compiler_check(allow_other)
    spec = IPSEC_MODES if which == "ipsec-modes" else CRYPTO_GCM
    kernel = work / "bsp/kernel/linux-4.1"
    top = work / which
    if top.exists():
        shutil.rmtree(top)
    top.mkdir()
    log = top / "build.log"
    new_log(log)
    if which == "ipsec-modes":
        groups = [([name], subdir) for name, (subdir, _) in spec["modules"].items()]
    else:
        groups = [(list(spec["modules"]), "crypto")]
    results = []
    for names, subdir in groups:
        module_dir = top / (names[0] if len(names) == 1 else "crypto") / "src"
        module_dir.mkdir(parents=True)
        for name in names:
            shutil.copyfile(kernel / subdir / f"{name}.c", module_dir / f"{name}.c")
        for header in spec.get("headers", []):
            shutil.copyfile(kernel / header, module_dir / Path(header).name)
        (module_dir / "Makefile").write_text("".join(f"obj-m += {n}.o\n" for n in names))
        prefix_map = [(f"{module_dir}/", f"{subdir}/"), (work / "overlay", "/build/overlay"), (kernel, "/build/linux-4.1")]
        # One make builds the whole directory; each call checks its own module (the later makes are no-ops).
        for name in names:
            r = build_module(work, module_dir, name, prefix_map, log, stock_deps=False,
                             require_padded=which == "ipsec-modes")
            want = spec["modules"][name][1]
            r.update(name=name, pinned_sha256=want, matches_pin=r["sha256"] == want)
            results.append(r)
    result = {"compiler": compiler, "modules": results, "matches_pin": all(r["matches_pin"] for r in results)}
    if install:
        bad = [r["name"] for r in results if not r["matches_pin"]]
        if bad:
            raise BuildError(f"sha256 differs from the pin for {', '.join(bad)}; nothing installed")
        dest = spec["package"] / "root/lib/modules/4.1.52"
        dest.mkdir(parents=True, exist_ok=True)
        for r in results:
            target = dest / Path(r["module"]).name
            shutil.copyfile(r["module"], target)
            os.chmod(target, 0o644)
        result["installed"] = str(dest)
    return result


# IPv6 NAT (kmod-ipt-nat6): the stock configuration leaves NF_NAT_IPV6, IP6_NF_NAT, NF_NAT_MASQUERADE_IPV6,
# IP6_NF_TARGET_MASQUERADE and IP6_NF_TARGET_NPT unset, so 20.3.c has no ip6tables nat table and no NPTv6. The BSP's
# net/ipv6/netfilter sources (no Broadcom change in any of the six) are built out of tree with two flow-cache patches
# (packages/kmod-ipt-nat6/patches) and an nf_conn overlay. The stock struct nf_conn has one 32-bit member after
# `mark` that the public header lacks (stock code reads ct->ext at 212, the public header gives 208; the stock
# conntrack netlink dump names it extra_mark): the build copies include/net/netfilter/nf_conntrack.h into the module
# directory with one u32 after `mark` (searched after the padded-header overlay, before the kernel's) and refuses an
# object that saw the kernel's copy. Twins (--stock-modules DIR, repeatable): the four stock IPv4 modules built from
# mirror code (nf_nat_ipv4, nf_nat_masquerade_ipv4, iptable_nat, ipt_MASQUERADE) are built the same way and, per
# function, the set of [reg, #imm] offsets is compared with the stock binary; a layout the overlay misses shows up as
# an offset only one side uses (without the overlay, three masquerade functions differ, 212 against 208).
IPT_NAT6 = {
    "package": REPO / "packages/kmod-ipt-nat6",
    "bsp_dir": "net/ipv6/netfilter",
    "sources": ["nf_nat_l3proto_ipv6.c", "nf_nat_proto_icmpv6.c", "nf_nat_masquerade_ipv6.c", "ip6table_nat.c",
                "ip6t_MASQUERADE.c", "ip6t_NPT.c"],
    "makefile": "NOSTDINC_FLAGS += -I$(src)/include\n"
                "obj-m += nf_nat_ipv6.o nf_nat_masquerade_ipv6.o ip6table_nat.o ip6t_MASQUERADE.o ip6t_NPT.o\n"
                "nf_nat_ipv6-y := nf_nat_l3proto_ipv6.o nf_nat_proto_icmpv6.o\n",
    "ct_header": "include/net/netfilter/nf_conntrack.h",
    "ct_anchor": "\tu_int32_t mark;\n",
    "ct_pad": "\tu_int32_t mark;\n"
              "\tu_int32_t __stock_extra_mark;\t/* tch-feed overlay: the stock kernel has a 32-bit member here (its\n"
              "\t\t\t\t\t * conntrack netlink dump calls it extra_mark); ext is at 212 in stock code */\n",
    "ct_header_sha256": "fd047f05b8d5b35643cecd084004565f554a23a7f07c17ad1d70847f9f6fedb6",
    # The modules that ran on a DJA0231 MR21.1 (25 Nov 2026), rebuilt byte for byte by this target.
    "modules": {"nf_nat_ipv6": "f12e4962b46dc7009e46396901106dd0a6a69f334581cc6d65f70d225dab59a1",
                "nf_nat_masquerade_ipv6": "6e3cc0a7d6ac3d3421ee3d5d0f6e1a0aa2a2c2e34bdb98b8993066e12c7e6c0b",
                "ip6table_nat": "288cf5e8d972d5fd60e60f1af19353490146d8d9db7f01acfbc7efca5d5b2dc7",
                "ip6t_MASQUERADE": "2a1a7c4c7510b28cf4107ddbc793ac5476082d797f9f3e79d8b3d41cc4891df0",
                "ip6t_NPT": "f2e0f6f131665e02c6c588413027850e1e189798e1c09cef9da2f224c5a3c88f"},
    "twin_sources": ["nf_nat_l3proto_ipv4.c", "nf_nat_proto_icmp.c", "nf_nat_masquerade_ipv4.c", "iptable_nat.c",
                     "ipt_MASQUERADE.c"],
    "twin_makefile": "NOSTDINC_FLAGS += -I$(src)/include\n"
                     "obj-m += nf_nat_ipv4.o nf_nat_masquerade_ipv4.o iptable_nat.o ipt_MASQUERADE.o\n"
                     "nf_nat_ipv4-y := nf_nat_l3proto_ipv4.o nf_nat_proto_icmp.o\n",
    "twins": ["nf_nat_ipv4", "nf_nat_masquerade_ipv4", "iptable_nat", "ipt_MASQUERADE"],
    # functions each twin must compare (DJA0230/DJA0231 MR21.1, DJA0231 MR22.1: 17/8/9/4 = 38); fewer means a wrong
    # or stripped --stock-modules tree, or a compiler that inlined differently, and the check proves nothing
    "twin_min_functions": {"nf_nat_ipv4": 17, "nf_nat_masquerade_ipv4": 8, "iptable_nat": 9, "ipt_MASQUERADE": 4},
}


def write_ct_overlay(kernel, module_dir, enabled=True):
    """The module directory's nf_conntrack.h: the kernel's with one u32 after `mark` (or unchanged, for comparing)."""
    spec = IPT_NAT6
    dest = module_dir / spec["ct_header"]
    dest.parent.mkdir(parents=True, exist_ok=True)
    text = (kernel / spec["ct_header"]).read_text()
    if enabled:
        if text.count(spec["ct_anchor"]) != 1:
            raise BuildError(f"{spec['ct_header']}: expected exactly one '{spec['ct_anchor'].strip()}' line")
        text = text.replace(spec["ct_anchor"], spec["ct_pad"])
    dest.write_text(text)
    return dest


def check_ct_header(module_dir):
    """Every object that includes nf_conntrack.h used the module directory's copy; returns how many did."""
    own, n = f"{module_dir}/{IPT_NAT6['ct_header']}", 0
    for cmd in sorted(module_dir.glob(".*.o.cmd")):
        text = cmd.read_text(errors="replace")
        if "nf_conntrack.h" in text:
            if own not in text or "linux-4.1/include/net/netfilter/nf_conntrack.h" in text:
                raise BuildError(f"{cmd.name}: built against the kernel's nf_conntrack.h, not the overlay")
            n += 1
    return n


def function_offsets(ko):
    """{function: sorted unique [reg, #imm] memory offsets} of a module's code (stack slots left out: they depend on
    the compiler, structure offsets don't)."""
    out = subprocess.run([f"{CROSS}objdump", "-d", "--no-show-raw-insn", str(ko)], capture_output=True, text=True,
                         check=True).stdout
    funcs, cur = {}, None
    for line in out.splitlines():
        m = re.match(r"^[0-9a-f]+ <([^>]+)>:$", line)
        if m:
            cur = m.group(1)
            funcs.setdefault(cur, set())
            continue
        if cur is None or "[pc" in line:
            continue
        for reg, imm in re.findall(r"\[(r\d+|ip|sp|fp|sl|lr), #(-?\d+)\]", line):
            if reg != "sp":
                funcs[cur].add(int(imm))
    return {f: sorted(v) for f, v in funcs.items() if not f.startswith("$")}


def compare_twin(stock_ko, built_ko):
    s, b = function_offsets(stock_ko), function_offsets(built_ko)
    common = sorted(set(s) & set(b))
    return {"functions_compared": len(common),
            "differ": {f: {"stock_only": sorted(set(s[f]) - set(b[f])), "built_only": sorted(set(b[f]) - set(s[f]))}
                       for f in common if s[f] != b[f]},
            "only_in_stock": sorted(set(s) - set(b)), "only_in_built": sorted(set(b) - set(s))}


def ipt_nat6(work, install=False, allow_other=False, stock_modules=(), ct_overlay=True):
    """nf_nat_ipv6, nf_nat_masquerade_ipv6, ip6table_nat, ip6t_MASQUERADE and ip6t_NPT (see IPT_NAT6)."""
    work = Path(work).resolve()
    for rel in TREE_PINS:
        check(work / rel, TREE_PINS[rel], rel)
    compiler = compiler_check(allow_other)
    spec = IPT_NAT6
    kernel = work / "bsp/kernel/linux-4.1"
    top = work / "ipt-nat6"
    if top.exists():
        shutil.rmtree(top)
    tree, module_dir = top / "tree", top / "src"
    (tree / spec["bsp_dir"]).mkdir(parents=True)
    module_dir.mkdir()
    log = top / "build.log"
    new_log(log)
    for name in spec["sources"]:
        shutil.copyfile(kernel / spec["bsp_dir"] / name, tree / spec["bsp_dir"] / name)
    patches = sorted((spec["package"] / "patches").glob("*.patch"))
    for patch in patches:
        run(["patch", "-p1", "--no-backup-if-mismatch", "-d", str(tree), "-i", str(patch)], log)
    for name in spec["sources"]:
        shutil.copyfile(tree / spec["bsp_dir"] / name, module_dir / name)
    (module_dir / "Makefile").write_text(spec["makefile"])
    header = write_ct_overlay(kernel, module_dir, ct_overlay)
    if ct_overlay:
        check(header, spec["ct_header_sha256"], "nf_conntrack.h overlay")
    prefix_map = [(f"{module_dir}/", f"{spec['bsp_dir']}/"), (work / "overlay", "/build/overlay"),
                  (kernel, "/build/linux-4.1")]
    results = []
    for name in spec["modules"]:   # one make builds the directory; each call checks its own module
        r = build_module(work, module_dir, name, prefix_map, log, stock_deps=False)
        want = spec["modules"][name]
        r.update(name=name, pinned_sha256=want, matches_pin=r["sha256"] == want)
        r["imports"] = sorted(l.split()[-1] for l in subprocess.run(
            [f"{CROSS}nm", "-u", r["module"]], capture_output=True, text=True, check=True).stdout.splitlines()
            if l.strip())
        results.append(r)
    result = {"compiler": compiler, "modules": results, "ct_overlay": ct_overlay,
              "ct_overlay_objects": check_ct_header(module_dir) if ct_overlay else 0,
              "patches": {p.name: sha256(p) for p in patches},
              "matches_pin": ct_overlay and all(r["matches_pin"] for r in results)}
    if stock_modules:
        tdir = top / "twins"
        tdir.mkdir()
        for name in spec["twin_sources"]:
            shutil.copyfile(kernel / "net/ipv4/netfilter" / name, tdir / name)
        (tdir / "Makefile").write_text(spec["twin_makefile"])
        write_ct_overlay(kernel, tdir, ct_overlay)
        tlog = top / "twins.log"
        new_log(tlog)
        tmap = [(f"{tdir}/", "net/ipv4/netfilter/"), (work / "overlay", "/build/overlay"), (kernel, "/build/linux-4.1")]
        built = {name: build_module(work, tdir, name, tmap, tlog, stock_deps=False)["module"] for name in spec["twins"]}
        if ct_overlay:
            check_ct_header(tdir)
        result["twins"] = {}
        for stock in stock_modules:
            result["twins"][str(stock)] = {name: compare_twin(Path(stock) / f"{name}.ko", built[name])
                                           for name in spec["twins"]}
        bad = sorted({f"{s}:{n}" for s, per in result["twins"].items() for n, v in per.items() if v["differ"]})
        thin = sorted(f"{s}:{n} ({v['functions_compared']})" for s, per in result["twins"].items() for n, v in per.items()
                      if v["functions_compared"] < spec["twin_min_functions"][n])
        if thin:
            raise BuildError(f"twin check compared too few functions: {', '.join(thin)}")
        result["twins_match"] = not bad
        if bad and ct_overlay:   # without the overlay the difference is the point of the run
            raise BuildError(f"twin offsets differ from stock ({', '.join(bad)}): {json.dumps(result['twins'])[:2000]}")
    if install:
        bad = [r["name"] for r in results if not r["matches_pin"]]
        if bad or not ct_overlay:
            raise BuildError(f"sha256 differs from the pin for {', '.join(bad) or 'all (no overlay)'}; nothing installed")
        dest = spec["package"] / "root/lib/modules/4.1.52"
        dest.mkdir(parents=True, exist_ok=True)
        for r in results:
            target = dest / Path(r["module"]).name
            shutil.copyfile(r["module"], target)
            os.chmod(target, 0o644)
        result["installed"] = str(dest)
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("prepare", help="extract, configure and align the kernel tree")
    p.add_argument("--work", required=True, type=Path)
    p.add_argument("--bsp", required=True, type=Path, help=f"the BSP tarball ({BSP['url']})")
    p.add_argument("--stock-config", type=Path, default=REPO / "kernel" / "stock-4.1.52.config",
                   help="the stock kernel config (default: kernel/stock-4.1.52.config; same bytes as zcat /proc/config.gz)")
    p.add_argument("--any-compiler", action="store_true")
    w = sub.add_parser("wireguard", help="build wireguard.ko")
    w.add_argument("--work", required=True, type=Path)
    w.add_argument("--source", required=True, type=Path, help=f"{WIREGUARD['url']} or its GitHub tag archive (fetch-sources.py)")
    w.add_argument("--install", action="store_true", help="copy the module into the package (pinned hash only)")
    w.add_argument("--any-compiler", action="store_true")
    w.add_argument("--no-stock-deps", action="store_true",
                   help="leave depends= empty, as the hand-made tch1 build did (for comparing with it)")
    w.add_argument("--prefix-map", action="append", default=None, metavar="OLD=NEW",
                   help="replace the default __FILE__ prefix map (repeatable; for comparing with older builds)")
    for which in ("bonding", "enet-bond-glue"):
        b = sub.add_parser(which, help=f"build {which.replace('-', '_')}.ko for lag")
        b.add_argument("--work", required=True, type=Path)
        b.add_argument("--install", action="store_true", help="copy the module into the package (pinned hash only)")
        b.add_argument("--any-compiler", action="store_true")
    for which in ("ipsec-modes", "crypto-gcm"):
        b = sub.add_parser(which, help=f"build the kmod-{which} modules")
        b.add_argument("--work", required=True, type=Path)
        b.add_argument("--install", action="store_true", help="copy the modules into the package (pinned hashes only)")
        b.add_argument("--any-compiler", action="store_true")
    a = sub.add_parser("crypto-arm-asm",
                       help="build the kmod-crypto-arm-asm modules (aes-arm, sha1-arm, sha256-arm, ghash-arm)")
    a.add_argument("--work", required=True, type=Path)
    a.add_argument("--dl", required=True, type=Path, action="append",
                   help="a directory holding openssl-1.1.1zj-jz1.tar.gz (fetch-sources.py fetch); repeatable")
    a.add_argument("--install", action="store_true", help="copy the modules into the package (pinned hashes only)")
    a.add_argument("--any-compiler", action="store_true")
    n = sub.add_parser("ipt-nat6", help="build the kmod-ipt-nat6 modules (IPv6 NAT: nf_nat_ipv6, nf_nat_masquerade_ipv6, "
                       "ip6table_nat, ip6t_MASQUERADE, ip6t_NPT)")
    n.add_argument("--work", required=True, type=Path)
    n.add_argument("--stock-modules", type=Path, action="append", default=[], metavar="DIR",
                   help="a stock root's lib/modules/4.1.52, for the twin offset check (repeatable)")
    n.add_argument("--no-ct-overlay", action="store_true",
                   help="the public BSP struct nf_conn (for comparing; never installs)")
    n.add_argument("--install", action="store_true", help="copy the modules into the package (pinned hashes only)")
    n.add_argument("--any-compiler", action="store_true")
    c = sub.add_parser("crypto-pcrypt", help="build the kmod-crypto-pcrypt modules (padata, pcrypt, crypto_user)")
    c.add_argument("--work", required=True, type=Path)
    c.add_argument("--install", action="store_true", help="copy the modules into the package (pinned hashes only)")
    c.add_argument("--any-compiler", action="store_true")
    s = sub.add_parser("wl-sta", help="build wl_sta.ko for kmod-wl-sta")
    s.add_argument("--work", required=True, type=Path)
    s.add_argument("--install", action="store_true", help="copy the module into the package (pinned hash only)")
    s.add_argument("--any-compiler", action="store_true")
    args = ap.parse_args()
    try:
        if args.cmd == "prepare":
            result = prepare(args.work, args.bsp, args.stock_config, args.any_compiler)
        elif args.cmd in ("bonding", "enet-bond-glue"):
            result = lag_module(args.work, args.cmd, args.install, args.any_compiler)
        elif args.cmd == "crypto-arm-asm":
            result = crypto_arm_asm(args.work, args.dl, args.install, args.any_compiler)
        elif args.cmd == "crypto-pcrypt":
            result = crypto_pcrypt(args.work, args.install, args.any_compiler)
        elif args.cmd == "ipt-nat6":
            result = ipt_nat6(args.work, args.install, args.any_compiler, args.stock_modules, not args.no_ct_overlay)
        elif args.cmd == "wl-sta":
            result = wl_sta(args.work, args.install, args.any_compiler)
        elif args.cmd in ("ipsec-modes", "crypto-gcm"):
            result = ipsec_kmods(args.work, args.cmd, args.install, args.any_compiler)
        else:
            pm = [tuple(x.split("=", 1)) for x in args.prefix_map] if args.prefix_map else None
            result = wireguard(args.work, args.source, args.install, args.any_compiler, pm, not args.no_stock_deps)
    except (OSError, BuildError) as error:
        ap.exit(1, f"build-kmod: {error}\n")
    json.dump(result, sys.stdout, indent=2, sort_keys=True, default=str)
    print()


if __name__ == "__main__":
    main()
