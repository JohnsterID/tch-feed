#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Licence notices that each .ipk ships under /usr/share/licenses/<package>/.

The packages carry third-party code whose licences require the notice in every copy (ISC, MIT, BSD, OpenSSL/SSLeay,
Apache-2.0) or the licence text with the program (GPL, LGPL). This script writes those files into
packages/<package>/root/usr/share/licenses/<package>/ before ipkg-build.py runs. Like the payloads, they are build
outputs and are not committed.

Every file comes verbatim from a pinned input:
  member   a licence file inside a source archive (dnsmasq's COPYING, musl's COPYRIGHT, OpenSSL's LICENSE, ...).
           The sha256 of the member itself is pinned, so any archive form works (.tar, .tar.xz, a cgit snapshot).
  headers  libubox and ubus have no licence file; each source file carries its own notice. The file gives the
           leading comment of every source file the build compiles or installs from that archive, verbatim, files
           with the same comment listed together. Each source file's sha256 is pinned.
  git      a licence file of a git source at its pinned commit (scripts/build-easymesh.py clones them into
           DL/git/NAME): the IOPSYS LICENSE files. The file's own sha256 is pinned.
  githeaders  headers, for a git source (uci has no licence file).
  repo     a file of this repository (COPYING for our own GPL-3.0-or-later scripts, LICENSES/*).

Usage:
  licence-notices.py write --dl DIR [--dl DIR ...] [--package NAME ...]   write the files (all packages by default)
  licence-notices.py check-ipk FILE.ipk [...]                              each .ipk ships exactly its expected files,
                                                                           and License: names every SPDX id it ships
  licence-notices.py check-tree                                            the same rule on packages/*
  licence-notices.py list                                                  expected files per package
--dl directories are searched for the archive names below.
"""
import argparse, hashlib, io, os, re, subprocess, sys, tarfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

DNSMASQ = "dnsmasq-2.93.tar.xz"
MUSL = "musl-1.2.3.tar.gz"
BSP = "bcmopen-SPHINX-dfc76b792313df765ce7462954899e673cd86d27.tar.gz"  # Broadcom BSP 5.02L.07p1 (IOPSYS)
GPL3_OURS = ("repo", "COPYING", "tch-feed-COPYING")  # GPL-3.0-or-later: our scripts, init files and wrappers
MUSL_COPYRIGHT = ("member", MUSL, "musl-1.2.3/COPYRIGHT", "f9bc4423732350eb0b3f7ed7e91d530298476f8fec0c6c427a1c04ade22655af",
                  "musl-COPYRIGHT")
# The EasyMesh inputs (scripts/build-easymesh.py SOURCES): git commits and archives
LIBUBOX_TAR, UBUS_TAR = "libubox-2020-02-27-7da66430.tar.xz", "ubus-2020-01-05-d35df8ad.tar.xz"
EM_LIBUBOX_STOCK = ("headers", LIBUBOX_TAR, "libubox-2020-02-27-7da66430",
                    "libubox (OpenWrt), snapshot 2020-02-27 7da66430", "LIBUBOX", "libubox-NOTICE")
EM_LIBUBOX = ("headers", LIBUBOX_TAR, "libubox-2020-02-27-7da66430", "libubox (OpenWrt), snapshot 2020-02-27 7da66430",
              "LIBUBOX_EASYMESH", "libubox-NOTICE")
EM_UBUS = ("headers", UBUS_TAR, "ubus-2020-01-05-d35df8ad",
           "ubus (OpenWrt), snapshot 2020-01-05 d35df8ad: libubus (LGPL-2.1; the text ships as LGPL-2.1.txt)", "UBUS",
           "libubus-NOTICE")
LGPL21 = ("repo", "LICENSES/LGPL-2.1-only.txt", "LGPL-2.1.txt")   # for ubus and uci, which ship no licence text

PACKAGES = {
    "dnsmasq-upgrade": [
        ("member", DNSMASQ, "dnsmasq-2.93/COPYING", "8177f97513213526df2cf6184d8ff986c675afb514d4e68a404010521b880643",
         "dnsmasq-COPYING"),
        ("member", DNSMASQ, "dnsmasq-2.93/COPYING-v3",
         "8ceb4b9ee5adedde47b31e975c1d90c73ad27b6b165a1dcd80c7c545eb65b903", "dnsmasq-COPYING-v3"),
        ("member", "libmnl-1.0.5.tar.bz2", "libmnl-1.0.5/COPYING",
         "dc626520dcd53a22f727af3ee42c770e56c97a64fe3adb063799d8ab032fe551", "libmnl-COPYING"),
        ("member", "libnfnetlink-1.0.2.tar.bz2", "libnfnetlink-1.0.2/COPYING",
         "91df39d1816bfb17a4dda2d3d2c83b1f6f2d38d53e53e41e8f97ad5ac46a0cad", "libnfnetlink-COPYING"),
        ("member", "libnetfilter_conntrack-1.1.1.tar.xz", "libnetfilter_conntrack-1.1.1/COPYING",
         "91df39d1816bfb17a4dda2d3d2c83b1f6f2d38d53e53e41e8f97ad5ac46a0cad", "libnetfilter_conntrack-COPYING"),
        ("headers", "libubox-2020-02-27-7da66430.tar.xz", "libubox-2020-02-27-7da66430",
         "libubox (OpenWrt), snapshot 2020-02-27 7da66430", "LIBUBOX", "libubox-NOTICE"),
        ("headers", "ubus-2020-01-05-d35df8ad.tar.xz", "ubus-2020-01-05-d35df8ad",
         "ubus (OpenWrt), snapshot 2020-01-05 d35df8ad: libubus", "UBUS", "libubus-NOTICE"),
        ("member", MUSL, "musl-1.2.3/COPYRIGHT", "f9bc4423732350eb0b3f7ed7e91d530298476f8fec0c6c427a1c04ade22655af",
         "musl-COPYRIGHT"),
        GPL3_OURS,
    ],
    "odhcpd-upgrade": [
        ("member", "odhcpd-6594c6b182a9065570316cf3a7a6a72a7afda150.tar.gz",
         "odhcpd-6594c6b182a9065570316cf3a7a6a72a7afda150/COPYING",
         "e6d6a009505e345fe949e1310334fcb0747f28dae2856759de102ab66b722cb4", "odhcpd-COPYING"),
        EM_LIBUBOX_STOCK,
        EM_UBUS,
        ("headers", "uci-2020-01-27-e8d83732.tar.xz", "uci-2020-01-27-e8d83732",
         "uci (OpenWrt), snapshot 2020-01-27 e8d83732: libuci (LGPL-2.1; the text ships as LGPL-2.1.txt)", "UCI_STOCK",
         "uci-NOTICE"),
        ("headers", "libnl-tiny-2019-10-29-0219008c.tar.xz", "libnl-tiny-2019-10-29-0219008c",
         "libnl-tiny (OpenWrt), snapshot 2019-10-29 0219008c (LGPL-2.1; the text ships as LGPL-2.1.txt)", "LIBNL_TINY",
         "libnl-tiny-NOTICE"),
        LGPL21,
        MUSL_COPYRIGHT,
        GPL3_OURS,
    ],
    # dropbear (MIT and the licences its LICENSE lists), its copies of libtomcrypt and libtommath (Unlicense), OpenWrt's
    # patches (GPL-2.0-only, as its repository) and musl
    "dropbear-upgrade": [
        ("member", "dropbear-2026.95.tar.bz2", "dropbear-2026.95/LICENSE",
         "a99ce657d790b761c132ee7e0de18edb437ae6361e536d991c6a12f36e770445", "dropbear-LICENSE"),
        ("headers", "dropbear-2026.95.tar.bz2", "dropbear-2026.95", "dropbear 2026.95: the notices in its source files (parts of libcrux_mlkem768_sha3.h: 2024 Eurydice Contributors)",
         "DROPBEAR", "dropbear-NOTICE", "dropbear-LICENSE"),
        ("member", "dropbear-2026.95.tar.bz2", "dropbear-2026.95/libtomcrypt/LICENSE",
         "8f196cb13afd271f5e267fd29543fc454596382ad580e7592709492843996ac8", "libtomcrypt-LICENSE"),
        ("member", "dropbear-2026.95.tar.bz2", "dropbear-2026.95/libtommath/LICENSE",
         "2fa64b163659f41965c9815882a8296d3d03ff546b76153e11445f9bdecf955a", "libtommath-LICENSE"),
        ("repo", "LICENSES/GPL-2.0-only.txt", "GPL-2.0-only.txt"),
        MUSL_COPYRIGHT,
        GPL3_OURS,
    ],
    "libopenssl1.1-upgrade": [
        ("member", "openssl-1.1.1zj-jz3.tar.gz", "openssl-1.1.1zj-jz3/LICENSE",
         "c32913b33252e71190af2066f08115c69bc9fddadf3bf29296e20c835389841c", "openssl-LICENSE"),
        GPL3_OURS,
    ],
    "wireguard-tools": [
        ("member", "wireguard-tools-1.0.20260223.tar.xz", "wireguard-tools-1.0.20260223/COPYING",
         "8177f97513213526df2cf6184d8ff986c675afb514d4e68a404010521b880643", "wireguard-tools-COPYING"),
        ("member", MUSL, "musl-1.2.3/COPYRIGHT", "f9bc4423732350eb0b3f7ed7e91d530298476f8fec0c6c427a1c04ade22655af",
         "musl-COPYRIGHT"),
        GPL3_OURS,   # the maintainer script
    ],
    "kmod-wireguard": [
        ("member", "wireguard-linux-compat-1.0.20220627.tar.xz", "wireguard-linux-compat-1.0.20220627/COPYING",
         "8177f97513213526df2cf6184d8ff986c675afb514d4e68a404010521b880643", "wireguard-linux-compat-COPYING"),
        GPL3_OURS,   # the maintainer scripts
    ],
    # LAN link aggregation. bonding.ko is the BSP kernel's own driver (the kernel tree's COPYING, a member of the
    # BSP tarball that scripts/build-kmod.py pins); the glue module is ours, GPL-2.0-only; the two packages' maintainer
    # scripts are ours, GPL-3.0-or-later.
    "kmod-bonding-bcm": [
        ("member", BSP, "kernel/linux-4.1/COPYING", "af8067302947c01fd9eee72befa54c7e3ef8a48fecde7fd71277f2290b2bf0f7",
         "linux-COPYING"),
        GPL3_OURS,   # the maintainer scripts
    ],
    # IPsec on 20.3.c: unpatched modules from the BSP kernel tree (its COPYING), plus the leading comment of every
    # source file compiled (gf128mul.c carries Dr Brian Gladman's notice, whose terms ask for it in binary copies).
    "kmod-ipsec-modes": [
        ("member", BSP, "kernel/linux-4.1/COPYING", "af8067302947c01fd9eee72befa54c7e3ef8a48fecde7fd71277f2290b2bf0f7",
         "linux-COPYING"),
        ("headers", BSP, "kernel/linux-4.1", "Linux 4.1.52 (Broadcom BSP 5.02L.07p1): the xfrm mode modules",
         "LINUX_XFRM_MODES", "linux-xfrm-modes-NOTICE"),
        GPL3_OURS,   # the maintainer scripts
    ],
    # IPv6 NAT: the BSP's net/ipv6/netfilter modules with our flow-cache patches (GPL-2.0-only, as the files they
    # patch) and a copy of include/net/netfilter/nf_conntrack.h with one member added (the nf_conn overlay).
    "kmod-ipt-nat6": [
        ("member", BSP, "kernel/linux-4.1/COPYING", "af8067302947c01fd9eee72befa54c7e3ef8a48fecde7fd71277f2290b2bf0f7",
         "linux-COPYING"),
        ("headers", BSP, "kernel/linux-4.1", "Linux 4.1.52 (Broadcom BSP 5.02L.07p1): the IPv6 NAT modules",
         "LINUX_IPT_NAT6", "linux-ipt-nat6-NOTICE"),
        GPL3_OURS,   # the maintainer scripts and the fw3 include
    ],
    "kmod-crypto-gcm": [
        ("member", BSP, "kernel/linux-4.1/COPYING", "af8067302947c01fd9eee72befa54c7e3ef8a48fecde7fd71277f2290b2bf0f7",
         "linux-COPYING"),
        ("headers", BSP, "kernel/linux-4.1", "Linux 4.1.52 (Broadcom BSP 5.02L.07p1): gf128mul, ghash-generic, ctr, gcm",
         "LINUX_CRYPTO_GCM", "linux-crypto-gcm-NOTICE"),
        GPL3_OURS,   # the maintainer scripts
    ],
    # The BSP's ARM assembler AES/SHA-1/SHA-256: Andy Polyakov's code from the OpenSSL project, "dual licensed under
    # OpenSSL and CRYPTOGAMS licenses"; GPL through the CRYPTOGAMS licence's alternative ("provided that this notice
    # is retained in full"), so its text ships with them (LICENSES/CRYPTOGAMS.txt: github.com/dot-asm/cryptogams
    # LICENSE at be32c8d1, the author's own copy of the text). The per-file basis is in the package's BUILD.md. The
    # glue files are the kernel's (GPL-2.0, sha1/sha256 glue -or-later). ghash-arm (since 2026.11.21-2): ghash-armv4
    # (the same author's dual-licence paragraph; its leading comment from the OpenSSL tarball's .pl, since the
    # generated .S carries no comments) and our GPL-2.0-only glue (src/ghash-arm; the kernel's COPYING covers it).
    "kmod-crypto-arm-asm": [
        ("member", BSP, "kernel/linux-4.1/COPYING", "af8067302947c01fd9eee72befa54c7e3ef8a48fecde7fd71277f2290b2bf0f7",
         "linux-COPYING"),
        ("headers", BSP, "kernel/linux-4.1", "Linux 4.1.52 (Broadcom BSP 5.02L.07p1): aes-arm, sha1-arm, sha256-arm",
         "LINUX_CRYPTO_ARM_ASM", "linux-crypto-arm-asm-NOTICE"),
        ("headers", "openssl-1.1.1zj-jz1.tar.gz", "openssl-1.1.1zj-jz1",
         "OpenSSL 1.1.1zj-jz1: ghash-armv4 (ghash-arm.ko; ghash-armv4.S is generated from the .pl, flavour linux32)",
         "OPENSSL_GHASH_ARMV4", "openssl-ghash-armv4-NOTICE", "openssl-LICENSE"),
        # the licence ghash-armv4.pl's 1.1.1 header names ("in the file LICENSE in the source distribution")
        ("member", "openssl-1.1.1zj-jz1.tar.gz", "openssl-1.1.1zj-jz1/LICENSE",
         "c32913b33252e71190af2066f08115c69bc9fddadf3bf29296e20c835389841c", "openssl-LICENSE"),
        ("repo", "LICENSES/CRYPTOGAMS.txt", "CRYPTOGAMS-LICENSE"),
        GPL3_OURS,   # the maintainer scripts
    ],
    # strongSwan 6.2.0 (GPL-2.0-or-later, with the OpenSSL linking exception in its LICENSE), the MIT notices of the
    # compiled files that carry them, the statically linked OpenSSL 1.1.1zj-jz3 and musl; init and maintainer
    # scripts ours.
    "strongswan-static": [
        ("member", "strongswan-6.2.0.tar.bz2", "strongswan-6.2.0/COPYING", "8177f97513213526df2cf6184d8ff986c675afb514d4e68a404010521b880643",
         "strongswan-COPYING"),
        ("member", "strongswan-6.2.0.tar.bz2", "strongswan-6.2.0/LICENSE", "0888c425aaba1286f48e9500ebeac4db100bf84c8f6c8f82d5f571aa03364793",
         "strongswan-LICENSE"),
        ("headers", "strongswan-6.2.0.tar.bz2", "strongswan-6.2.0", "strongSwan 6.2.0: files under the MIT licence",
         "STRONGSWAN_PERMISSIVE", "strongswan-MIT-NOTICE"),
        ("member", "openssl-1.1.1zj-jz3.tar.gz", "openssl-1.1.1zj-jz3/LICENSE",
         "c32913b33252e71190af2066f08115c69bc9fddadf3bf29296e20c835389841c", "openssl-LICENSE"),
        ("member", MUSL, "musl-1.2.3/COPYRIGHT", "f9bc4423732350eb0b3f7ed7e91d530298476f8fec0c6c427a1c04ade22655af",
         "musl-COPYRIGHT"),
        GPL3_OURS,
    ],
    # pcrypt: padata, pcrypt and crypto_user from the BSP kernel tree (patched; the kernel's COPYING and the files'
    # leading comments, which the patches don't touch), and pcrypt-inst (ours, GPL-3.0-or-later) static with musl.
    "kmod-crypto-pcrypt": [
        ("member", BSP, "kernel/linux-4.1/COPYING", "af8067302947c01fd9eee72befa54c7e3ef8a48fecde7fd71277f2290b2bf0f7",
         "linux-COPYING"),
        ("headers", BSP, "kernel/linux-4.1", "Linux 4.1.52 (Broadcom BSP 5.02L.07p1): padata, pcrypt, crypto_user",
         "LINUX_PCRYPT", "linux-pcrypt-NOTICE"),
        ("member", MUSL, "musl-1.2.3/COPYRIGHT", "f9bc4423732350eb0b3f7ed7e91d530298476f8fec0c6c427a1c04ade22655af",
         "musl-COPYRIGHT"),
        GPL3_OURS,   # pcrypt-inst, the init and maintainer scripts
    ],
    "kmod-enet-bond-glue": [
        ("repo", "LICENSES/GPL-2.0-only.txt", "GPL-2.0-only.txt"),
        GPL3_OURS,   # the maintainer scripts
    ],
    # Wi-Fi client support for the DJA0230's 2.4 GHz wl.ko: module and maintainer scripts are ours, GPL-2.0-only.
    "kmod-wl-sta": [
        ("repo", "LICENSES/GPL-2.0-only.txt", "GPL-2.0-only.txt"),
    ],
    # wpa_supplicant 2.11 (BSD-3-Clause: the licence text is in its README, other holders' notices in the compiled
    # files) with our backend and patches under the same licence, the statically linked OpenSSL 1.1.1zj-jz2 libcrypto
    # and musl; the maintainer scripts are ours, GPL-3.0-or-later.
    "wpa-supplicant-wl": [
        ("member", "wpa_supplicant-2.11.tar.gz", "wpa_supplicant-2.11/COPYING",
         "a87ac4e333d0f120408a9d814e40c3672cd27f365af89b4f2f6631f7a9338953", "wpa_supplicant-COPYING"),
        ("member", "wpa_supplicant-2.11.tar.gz", "wpa_supplicant-2.11/README",
         "f1b5992bbdd015c3ccb7faaadd62ef58ed821e15b9329bf2ceb27511ccc3f562", "wpa_supplicant-README"),
        ("headers", "wpa_supplicant-2.11.tar.gz", "wpa_supplicant-2.11", "wpa_supplicant 2.11: the compiled files",
         "HOSTAP_2_11", "wpa_supplicant-NOTICE", "wpa_supplicant-README"),
        ("member", "openssl-1.1.1zj-jz2.tar.gz", "openssl-1.1.1zj-jz2/LICENSE",
         "c32913b33252e71190af2066f08115c69bc9fddadf3bf29296e20c835389841c", "openssl-LICENSE"),
        MUSL_COPYRIGHT,
        GPL3_OURS,
    ],
    "wl-sta-uplink": [
        GPL3_OURS,
    ],
    "lag": [
        GPL3_OURS,
    ],
    # the early link-loss helper: our code (GPL-3.0-or-later), statically linked with musl
    "lag-linkwatch": [
        ("member", MUSL, "musl-1.2.3/COPYRIGHT", "f9bc4423732350eb0b3f7ed7e91d530298476f8fec0c6c427a1c04ade22655af",
         "musl-COPYRIGHT"),
        GPL3_OURS,
    ],
    "packet-steering": [
        GPL3_OURS,
    ],
    "netifd-proto-wireguard": [
        ("repo", "LICENSES/Apache-2.0.txt", "Apache-2.0.txt"),
        GPL3_OURS,
    ],
    # wifimngr-tch: ours (GPL-3.0-or-later), statically linked with libubox, libubus (LGPL-2.1) and musl
    "wifimngr-tch": [
        EM_LIBUBOX,
        EM_UBUS,
        LGPL21,
        MUSL_COPYRIGHT,
        GPL3_OURS,
    ],
    # easymesh-agent: IOPSYS ieee1905d, mapagent and mapcontroller (BSD-3-Clause, with the woziwrt layer and our
    # patches under the same licence), statically linked with libeasy, libwifiutils, libdpp (LGPL-2.1), json-c (MIT),
    # libnl (LGPL-2.1), uci and libubus (LGPL-2.1), libubox (ISC), OpenSSL 1.1.1zj-jz1 and musl; the init, platform
    # and UCI scripts are ours. map-agent and map-controller carry the same LICENSE text (one file each, as each
    # program names its own copyright year).
    "easymesh-agent": [
        ("git", "ieee1905", "f550fd87cc9da563de101466f2d6bc1e4f6f6b2e", "LICENSE",
         "0b5d574587ea68bb1a997a68693f28db7251cbc78c113ded2ed3d30eb8c504e0", "ieee1905-LICENSE"),
        ("git", "map-agent", "055ca03371795b749f71406dfd16548e7bf4ee49", "LICENSE",
         "cdec0a1b83bdc9f930fa0f9b22139110974bf5b8187547fbb317a52fc9c453f3", "map-agent-LICENSE"),
        ("git", "map-controller", "a448f888c0afb932893da3c945c992adde232a5d", "LICENSE",
         "cdec0a1b83bdc9f930fa0f9b22139110974bf5b8187547fbb317a52fc9c453f3", "map-controller-LICENSE"),
        ("git", "libeasy", "b981f7e1bd51f66041cd0c25d15af74ae1e3bc75", "LICENSE",
         "2e941c4a139d4ecd491fc7707aea45f0edc36887990e1331844559b7a9fd05f4", "libeasy-LICENSE"),
        ("git", "libwifi", "e73af45c664cd8d65620afb0838bf062de65e38d", "LICENSE",
         "a0386181f787cf435d72eab20039eec96058e9707dca8240f8bce7e1e24246a2", "libwifi-LICENSE"),
        ("git", "libdpp", "c59e005ff15d07b2e524a46ee5a144edda59bbdc", "LICENSE",
         "2e941c4a139d4ecd491fc7707aea45f0edc36887990e1331844559b7a9fd05f4", "libdpp-LICENSE"),
        ("member", "json-c-0.18.tar.gz", "json-c-0.18/COPYING",
         "74c1e6ca5eba76b54d0ad00d4815c8315c1b3bc45ff99de61d103dc92486284c", "json-c-COPYING"),
        ("member", "libnl-3.11.0.tar.gz", "libnl-3.11.0/COPYING",
         "dc626520dcd53a22f727af3ee42c770e56c97a64fe3adb063799d8ab032fe551", "libnl-COPYING"),
        ("githeaders", "uci", "74f6277aabffc943d026f406df57c22595134c42",
         "uci (OpenWrt), commit 74f6277a: libuci (LGPL-2.1; the text ships as LGPL-2.1.txt)", "UCI", "uci-NOTICE"),
        LGPL21,
        EM_LIBUBOX,
        EM_UBUS,
        ("member", "openssl-1.1.1zj-jz1.tar.gz", "openssl-1.1.1zj-jz1/LICENSE",
         "c32913b33252e71190af2066f08115c69bc9fddadf3bf29296e20c835389841c", "openssl-LICENSE"),
        MUSL_COPYRIGHT,
        GPL3_OURS,
    ],
    "tch-feed-keyring": [
        ("repo", "LICENSES/ISC.txt", "usign-ISC.txt"),
        ("member", MUSL, "musl-1.2.3/COPYRIGHT", "f9bc4423732350eb0b3f7ed7e91d530298476f8fec0c6c427a1c04ade22655af",
         "musl-COPYRIGHT"),
        GPL3_OURS,
    ],
}

# Lines of code that wpa_supplicant.c, wpa_cli.c and cli.c print as the licence text: strings, not notices of those files.
HOSTAP_LICENCE_STRINGS = [
    '"Copyright (c) 2003-2024, Jouni Malinen <j@w1.fi> and contributors";',
    '"Copyright (c) 2004-2024, Jouni Malinen <j@w1.fi> and contributors";',
    r'"1. Redistributions of source code must retain the above copyright\n"',
    r'"2. Redistributions in binary form must reproduce the above copyright\n"',
    r'"3. Neither the name(s) of the above-listed copyright holder(s) nor the\n"',
    r'"THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS\n"',
    r'"A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT\n"',
    r'"A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT\n";',
]

# Source files whose leading comments make up the headers notices, with their sha256: the .c files the tch-static
# recipe (scripts/dnsmasq 011ce74) compiles, uloop-epoll.c (which uloop.c includes on Linux), and the headers it
# installs (libubox: every top-level *.h; ubus: libubus.h, ubusmsg.h, ubus_common.h).
HEADER_SOURCES = {
    # kmod-crypto-pcrypt's BSP sources (before the patches, which leave the leading comments as they are)
    "LINUX_PCRYPT": {
        "crypto/crypto_user.c": "3a147b10ddeb64a654aaad70591a1ade52529d82c79e4e778b83f129379e42e7",
        "crypto/internal.h": "427d85678235fd228cc412d5df071686978c6b5d6aea8fa29ab119a0dcf22f62",
        "crypto/pcrypt.c": "c50de84d47bcf56d807e212567a911c30df15ba2b4716d6c963f9c92e8fcb163",
        "include/crypto/pcrypt.h": "c5129350161ff642782faa42d762361be70d22df0d4b12dfa6cbc5d4e9ae1d7e",
        "include/linux/padata.h": "eb0cfe0bdcd8def307c1e2ce7c28b6e28e784c8df85ba61a298a4f19c9b592f7",
        "kernel/padata.c": "28bde3d098ff436ddd90b890e8351a1d40688abfaf5078319d3e103195220180",
    },
    # wpa-supplicant-wl: every file that build-wpa-supplicant.py compiles from the wpa_supplicant tarball (the build
    # compares its own list with this one), as the tarball has them
    "HOSTAP_2_11": {
        "src/common/cli.c": ("6ea1fb91956bd3bec33f0ee89dd094e5fc355f9c8c4079ad0970d8e3d294e3a7", HOSTAP_LICENCE_STRINGS),
        "src/common/ctrl_iface_common.c": "d91df770cd8f4d164eb19fc6ed7c913fad63e2c41ad2941a02e5dfc80545e30e",
        "src/common/dragonfly.c": "e6bc9cc23f21836069941cb80b9ff3d3b93ac192e3af4abcf041b8b40b425eb2",
        "src/common/hw_features_common.c": "dc99d30f0ef1586a49aebb02b5e6848e39012d561f82665dd1e5a081e76935cc",
        "src/common/ieee802_11_common.c": "904d6f0c67148ed9e7ca6e798428309e2df28465af7a625f0ae937f120e8f354",
        "src/common/ptksa_cache.c": "43ca1175c672d59839796c8b5fc608e062742f3122ffe7e2ca81865f9a3f197f",
        "src/common/sae.c": "9207d4be78db235d99c37ddcd10e7754a069354b50cdcc43ea4281f546ed5c8d",
        "src/common/wpa_common.c": "49999cc7d32ab5a6f6ba5636e9f9c50c2de6250e7b0b5f82303c6379236c2b66",
        "src/common/wpa_ctrl.c": "482839d354b9c53e19e6a766ff5be054980607dd94e53efee9762dbda40f0f26",
        "src/crypto/crypto_openssl.c": "629f6328b9bfde95b6e7c280aea25a3b8d328c849286268b8be80662ecfb085a",
        "src/crypto/dh_groups.c": "e8e51e27b7e33ef0a325ff2a6ab62cd312d1fff12300b381e4b6663354a1ba03",
        "src/crypto/random.c": "8638da6c489334c9880d28b09d1396669236c95186eb47984368685f33e5cdf8",
        "src/crypto/sha1-prf.c": "47a71e33e3bca4bf41e302f441c023b8534efdf003aba241e1364887d374a890",
        "src/crypto/sha256-kdf.c": "6959cfad78bbfa30eae333f760ddfa2ac99d3819815ae1ca856579a52a9a77d8",
        "src/crypto/sha256-prf.c": "16b164a37ea77b11d4586d1b02537127bdd49f5d86fe28dab63cc8c60927128e",
        "src/crypto/sha256-tlsprf.c": "d6784f3015f52f7490a13365e706dad4a3372f3c9cb14202246f999b1625937d",
        "src/crypto/tls_none.c": "facd2282696e6d9877c8942d5d63e7afc9fa40f79f319d1710ec6cd8fc73dee7",
        "src/drivers/driver_common.c": "5218ec9d7cebf21013536b1b9f18f6804954988ac987460713f086b0600e7c5e",
        "src/drivers/drivers.c": "b9d98c42e321d0013d77560e00cb2a9a1615a90b6d80d7e1c65cb09c953e34c9",
        "src/l2_packet/l2_packet_linux.c": "058facd1d213e62c5f00a6112f20ace714dc2de656f881f9acd3d51fcbc3840f",
        "src/rsn_supp/pmksa_cache.c": "beab148c792bc3531ca96481674a8f28a996d68bb303783a05b20d19eea9da66",
        "src/rsn_supp/preauth.c": "5afb71ab16c80b0a17a9d9fee8c4e45a5cda5ecae0d5d476cb3f7f616b4373ae",
        "src/rsn_supp/wpa.c": "de875f763b4d355b04d63b7adb4a3ea7c5876ade7a919545c180f63fc2eb4ef9",
        "src/rsn_supp/wpa_ie.c": "48e0e5d7fcc735dfff4543bc9d2aa28a56b07b4fef9395ecdd7a91198e404782",
        "src/utils/bitfield.c": "0dea2d23e40f0ce484b000961c70117f0b58bc5361359797657df21b3cece0f0",
        "src/utils/common.c": "309edb4af12f5ddbb7b17e5f1f80d25304cdde4a985f314dc371a65b3a076ae3",
        "src/utils/config.c": "14b2fc98dfd76f528ad88a3bdcbaf39166962b3e2f7f6ef4e406336c73fdd28a",
        "src/utils/crc32.c": "677abc5885c3a40979bd40d4675f156b5d5c0851a81505015048ccdc2734e780",
        "src/utils/edit_simple.c": "82896fa9e2cf16ba75b5a378c0c423a98e2adaa86b533fd4a14d7e0912c09bb6",
        "src/utils/eloop.c": "4a3d8d9202561d5be8a70214b34c7a97f0be50105b2d961ffb10a625ba8052aa",
        "src/utils/ip_addr.c": "cd75fdd75eda556e1f1d0d95893a38d936da83ea3a3e566162d46e3198adad05",
        "src/utils/os_unix.c": "b92b2cd3503e4e837f31e0b95ca5329d2827dcb4bd3d58d4fea43546b9ea125d",
        "src/utils/wpa_debug.c": "f76e18e42eb960d8965dc24e10069b031b9c87d99d4871b50ab7cf71f59fe467",
        "src/utils/wpabuf.c": "959ae9b5d51a03d0ee52ffe6c8eec027abe9db603c99699c4fdea9d867c49e0b",
        "wpa_supplicant/bss.c": "545756d5a37e917b5e726f94c555f524ed2cf374a4ca734173a95014f6ce6d78",
        "wpa_supplicant/bssid_ignore.c": "b4383848a9420d3a82cd71ffabcc8eceb52a49a3cd111c6e1fdd0000e7b30b19",
        "wpa_supplicant/config.c": "a976566ac41030c5b15a0b1e6975afe57b3827b59170734125f1f306906785be",
        "wpa_supplicant/config_file.c": "2bc3b0dcb95bf6440267917c264a181608dc468422a77119c83c977267933ee1",
        "wpa_supplicant/ctrl_iface.c": "174ebe3f970546bc42474ec90884c72622c07f1ff4a718be82e1a36e7c1609af",
        "wpa_supplicant/ctrl_iface_unix.c": "d8e4963bd0c15c6b8ed65e12b2e23203182a0aa501eb2a3cca0f1a6146019bf3",
        "wpa_supplicant/eap_register.c": "f58e9e92ecc87b96d651df38356f511eb99e62f1b305bea4d8aa1c099de33551",
        "wpa_supplicant/events.c": "e0e9b44ccf318f667f234c8365a2b0cc31f60e6084cbca8829202d4505842ed3",
        "wpa_supplicant/main.c": "a561c86cf1c1971567a494d0c6101af369722eab17f6f7d5cd5de57669621a1b",
        "wpa_supplicant/notify.c": "819352dbaf7a84f83370f0d70e74614821eecadc32d4d4209f9f7637e0d1402e",
        "wpa_supplicant/op_classes.c": "55806935a7488035caa251b462d0e9c2c63c4a42d8bfab566e8cfe4a48c1c5a3",
        "wpa_supplicant/robust_av.c": "25c5131bad6d926428213ee764d78deb97c734530b8344e3df39f85a1615393d",
        "wpa_supplicant/rrm.c": "8c3f14f091d48bca80ef6c0c9a177aa5253f7021af08807b809efb1883ff1e99",
        "wpa_supplicant/scan.c": "8964d9f29b6ba02ba2858fa12a4a0609fb9ed10fea1d64f694e82dd1a7357a8a",
        "wpa_supplicant/sme.c": "d174557af44e0c1fe3dd0cea5c3a8194c2fd3db17bb1b236b11f9af88f4a1ba5",
        "wpa_supplicant/twt.c": "6c95f4ec228da7422bdd4c89e7918501e142e6151c6b586f3b34d8026e752d64",
        "wpa_supplicant/wmm_ac.c": "b8a8c73453650411bb2e09e8cada53c5ad02e9051a381c7471eb1002e4687ede",
        "wpa_supplicant/wpa_cli.c": ("29fa1e3a38ef01ad1ed2083ea79b8785a92740ef30872643e3eb38bb0c1928e0", HOSTAP_LICENCE_STRINGS),
        "wpa_supplicant/wpa_passphrase.c": "245a226dc3a8bf5ad402600438037e64cf71941d45dfd0b7bea2da51e0f93c9f",
        "wpa_supplicant/wpa_supplicant.c": ("54be34a0b1595d360a09e45037a6781b605310d25ff6bbeb0e61099e202045af", HOSTAP_LICENCE_STRINGS),
        "wpa_supplicant/wpas_glue.c": "14b761893be2ff15bec9d7ae259fdd8c49a0695c90d50a21ef7be1243d296d94",
    },
    # strongswan-static: the compiled strongSwan 6.2.0 files whose notices are not (only) the GPL: MIT terms, which
    # ask for the notice in all copies (scripts/build-strongswan.py lists every compiled file; the rest carry the
    # GPL-2.0-or-later notice only, or are flex/bison output). ike_vendor.c holds Cisco's vendor ID strings
    # ("Cisco Copyright (c) 2009" ...) in code; they are protocol data, not notices.
    "STRONGSWAN_PERMISSIVE": {
        "src/libcharon/daemon.c": "3d620e845e27d7665f2bad94fb777c73b1cde2f7a260f0c8008f70dd337bb39c",
        "src/libcharon/kernel/kernel_interface.c": "492975d7c6b9f4394e0e55cd9f942eecb570f406d8ac61bb5f122a71e40d9cb4",
        "src/libcharon/plugins/kernel_netlink/kernel_netlink_ipsec.c": "0e4085fb077b44767046e408b6586f149557f200c5bdfccc705effa15ac0558d",
        "src/libcharon/plugins/kernel_netlink/kernel_netlink_net.c": "0758ab589b6be9e175f2cfd7bbc46ec4209a66915bedc177447de4e5b39c19c3",
        "src/libcharon/plugins/kernel_netlink/kernel_netlink_shared.c": "864d3ab86efecb1249bcb307c2dcb2d54f6c79724069a55e19615e975ecc66af",
        "src/libcharon/sa/ike_sa.c": "ef2ac0bad4b627c73c1508d34c1b951d8f4c920ed6493551e672927c819fc1bf",
        "src/libcharon/sa/ikev1/tasks/isakmp_cert_pre.c": "6dbf8471683efd15e985a0faae133eb2430452785cb66f26a9fe50e8cdaa6a02",
        "src/libcharon/sa/ikev1/tasks/isakmp_natd.c": "4af816f9ec0b6badfa1f8615112ec10297b64c5bc4fdd40d90d89375b76c0300",
        "src/libcharon/sa/ikev1/tasks/isakmp_vendor.c": "6e3a402ec5ac55af2f237963c4d84ca4f255e1229a957b90514b4e997a280e29",
        "src/libcharon/sa/ikev1/tasks/quick_delete.c": "f749aca4de53f77aa8e8aa65a6e2f47b32bccbddd091ac469906ccd0c7bcbcf8",
        "src/libcharon/sa/ikev1/tasks/quick_mode.c": "19348d2812c0ed72ade7cb161acf9aaa30ac9ce68af6803107eab096ba3fb604",
        "src/libcharon/sa/ikev2/tasks/ike_mid_sync.c": "e198447d1f46e2d0b793b5eaf9082710f7403d33091d37578c656b6188db9223",
        "src/libcharon/sa/ikev2/tasks/ike_vendor.c": ("9ca5d21714966e04822294961750d068a727944d4e4cab6a8030dc13e60b2721", [
            '{ "Cisco Copyright (c) 2009", 0, NULL, FALSE, 0,',
            '"CISCO(COPYRIGHT)&Copyright (c) 2009 Cisco Systems, Inc." },']),
        "src/libstrongswan/crypto/proposal/proposal_keywords.c": "af0787348f10dabba3a39de0ab6975cb3525a195ed2ea30e81154e53b66a2549",
        "src/libstrongswan/plugins/openssl/openssl_crl.c": "f974d28b53fb9bad1915e50544acbe5218a037d1bf38cbacbf8620ae9d85abeb",
        "src/libstrongswan/plugins/openssl/openssl_hmac.c": "eb8c9ceda97e8c0c021c37f7e33779e2457d12abbdc9c27edf2559dac43edcbf",
        "src/libstrongswan/plugins/openssl/openssl_rng.c": "c3b711a918842037cc53b1216a21b747a056f9b0accb23525af475ca81817586",
        "src/libstrongswan/plugins/openssl/openssl_x509.c": "09c371ad78ebcbecb7011a5deffbfc5d5cae58f810ba14dc395ab20aac8221ff",
        "src/libstrongswan/utils/printf_hook/printf_hook_builtin.c": "29788994cfa0069348cdec38ac367db5a5b1ba51ca4afb01766eb6dc4fc62cb4",
    },
    # The BSP sources scripts/build-kmod.py compiles for the two IPsec kmod packages (paths under kernel/linux-4.1).
    "LINUX_XFRM_MODES": {
        "net/ipv4/xfrm4_mode_beet.c": "f06c21b04dcfd4734401148cc9b50d0e0fb1ae412cd6cd525fae2093d25d7842",
        "net/ipv4/xfrm4_mode_transport.c": "2ffc43956e7907e0406b6ddb8e9b4910e8cffb8fe87b0cef8ed4a2f2a184642f",
        "net/ipv4/xfrm4_mode_tunnel.c": "3151353cb8941a75b1fdb5597c2154520ca750c5411a874d768e09e503546edb",
        "net/ipv6/xfrm6_mode_beet.c": "2d674c9305abc572f7048235965d99e0d08a5ccf1eaba4fc345f7c7032df6cad",
        "net/ipv6/xfrm6_mode_transport.c": "247a564bc8917058eb2de2c49adf6cb157639edb1b575c769868daa3adf9781b",
        "net/ipv6/xfrm6_mode_tunnel.c": "97b6bf13b77564708f7b86db6fa1f281fea97a335ca316c45d7e8303d94bd82b",
    },
    # kmod-crypto-arm-asm (arch/arm/crypto; the .S files' leading comments are "@" lines)
    "LINUX_CRYPTO_ARM_ASM": {
        "arch/arm/crypto/aes-armv4.S": "262b62be1a4a001fad3d3104e3a2c1353f0ef004cf70aa83522091356d606ec1",
        "arch/arm/crypto/aes_glue.c": "d1c9fbbb339bd95c7bfef96f5212f8ab06ede5f32b697398556b83cc534931b9",
        "arch/arm/crypto/aes_glue.h": "9d746e2cf4205d6b57559ef270ee149425c66bf92f6e0812230ddaa8878dad08",
        "arch/arm/crypto/sha1-armv4-large.S": "6f12272333b841586346d6811043c4f59280d1e5d991fa643768ac1b4893a437",
        "arch/arm/crypto/sha1.h": "db46bfbec825cba681fa21eed5f57aa98182ea1eaf94deeeb00a255a234fa2dc",
        "arch/arm/crypto/sha1_glue.c": "d8b43a2910a86cc907699c26513e24017b6afc7fa29a33fc45a0f708220804cb",
        "arch/arm/crypto/sha256-core.S_shipped": "3a5ae9252bb1dd8b8d161dcb88377f920add0b8721f475ce93ae549c5c87de2b",
        "arch/arm/crypto/sha256_glue.c": "b7d4c076448341656df1b660c84ea693fdd405212d4fd200da560607ec2da1c7",
        "arch/arm/crypto/sha256_glue.h": "0d1e893b622616bf86862fefae8f24d234864ed1b61846501d23f720668c78e6",
    },
    "OPENSSL_GHASH_ARMV4": {
        "crypto/modes/asm/ghash-armv4.pl": "c54f94bfa356dee899ce78aec9d4381431f19e9862550a443ebbab1b83c23822",
    },
    "LINUX_CRYPTO_GCM": {
        "crypto/ctr.c": "4451a275b10e648d63715d6b83279956b0e6c5594bc89171cfc8c8168671d3b4",
        "crypto/gcm.c": "7f7fc8e90ead5afb14ba33bec0bbe0dbf01b64e59a7f0637b01b1bd464f723c6",
        "crypto/gf128mul.c": "b3e2fd6310844bc981ad849d20a2afa1f3376bc5852232a3fbc599e17ffa0cc6",
        "crypto/ghash-generic.c": "9d7f67d1284c9f4e5028c6c036d29b413756c62360de2d606c1a5903b57e7ed0",
        "crypto/internal.h": "427d85678235fd228cc412d5df071686978c6b5d6aea8fa29ab119a0dcf22f62",
    },
    # kmod-ipt-nat6 (the unpatched files as the BSP tarball has them)
    "LINUX_IPT_NAT6": {
        "include/net/netfilter/nf_conntrack.h": "0c74aebcf8324b43a297c8ea6b715d0218ecbd98d5595bf0be5cda004793d671",
        "net/ipv6/netfilter/ip6t_MASQUERADE.c": "eecad87ab600d21dfda897a21f15b33f69c4c2541fb0c7db45f7829ce26b047f",
        "net/ipv6/netfilter/ip6t_NPT.c": "79623b27b21c229c668de018205d94fcfdd7cb2442e726bd3c4cb875f04e7ca5",
        "net/ipv6/netfilter/ip6table_nat.c": "46ff1976bb622d53d766b9cf9c968d0c5e4d94a9e84cfde9897d23fc44e54eab",
        "net/ipv6/netfilter/nf_nat_l3proto_ipv6.c": "31341ed4c4281255eddca642118bb3c24cc873bc4f28830f7bebb48c8264782c",
        "net/ipv6/netfilter/nf_nat_masquerade_ipv6.c": "9690ffad8fae7f7dc9737f97c776e30ad8211306d8142606f548334ef187059a",
        "net/ipv6/netfilter/nf_nat_proto_icmpv6.c": "ef7fac5ace14f399538173fa2b7345ad820fe2570d5f80d92614f577e10c2868",
    },
    "LIBUBOX": {
        "assert.h": "c2c265083900f333af16c7ff59793907723ecb933a18c45e1047088432aedc09",
        "avl-cmp.c": "0c5eea59202178a304cedec55bb365c6d62af573ab40aa852c6e0369692a600b",
        "avl-cmp.h": "0701f4520376445975cefde699442d3747a63399cf6373f44c31dcc32a133651",
        "avl.c": "9a71bb61d1c686d73bff7318c2df8b0213a5bac64d4ad4555bfb14a66e6baa17",
        "avl.h": "f0ebf6b2c8731fa8340a6d92380390ae8ff348eb71ae4ee5c46e3b166d99dae1",
        "base64.c": "3378f8210b5bd02d19e9c73caa658b5206e61efef8d2fdedf879b13f5f0ef966",
        "blob.c": "cb0cb0adb2ab615eef2460983b813e3c9715b7365a3623bb53429c9c9c1c6917",
        "blob.h": "cb41bee15e655df145ca399ca4e2a9b47b42c5878317208be372763405262aa9",
        "blobmsg.c": "3598a9af004ba775e6c28b812c14e55424de47703a613eb1c5727958ab391894",
        "blobmsg.h": "b8b26f958c46900be0157099589ec5a7a483e040c2dcbde4e3a17ce6d6d2685f",
        "blobmsg_json.h": "eb2e141a9e64007206c75e9161fb63da27ee72bdd5e90a286495c5ff9496fbd7",
        "json_script.h": "de72da2493bc660ac046f8b03d2fc6de4253a2fb15045eadc73edd872a564ee8",
        "kvlist.c": "41b5cb7845d2bc3555610b14a838cbd46d9a7262577c5775cb724a2f75cd3541",
        "kvlist.h": "da1ed50121e6d841105fc9cacfa3e425254b97d404aaa2a1cd00de40079e8ef6",
        "list.h": "c933ff0fe9e775d0be404dbc4b4611a651eec35e15e0a9c84ec4f92dd556043e",
        "md5.c": "499726332de7041207e5a23d571611495c32babce102418e7d13d63a8ab3227b",
        "md5.h": "73415778d804af47962b6757579ef286a7d6ad3ac622e24363932cf803953457",
        "runqueue.c": "c4ca1822f680bd1489db2500c66c13a27bc0745f286a4c9ed1826b6a56fe7417",
        "runqueue.h": "9d853372ac0467aab2fa17ed0514793efa400d1126f0876bd9a014e3b865b71e",
        "safe_list.c": "2866d1b1e0f17f753dd06fc9a31e78fa23fd4154d9028386dd974f90111476c5",
        "safe_list.h": "f05dca08740153b8510c8cbbe1b2a783174f2579c62c61d466f6c2c2556edaa0",
        "ulog.c": "ee9dc2d401a335aacca0e8f91228873ea142cefb79fa613aa5c14050453766a4",
        "ulog.h": "df960ddc7c9e30c0dc39f8bc41385bf8927b472844fb046c0e8541bc0455f397",
        "uloop-epoll.c": "07acecaee47dbb0aecadf00b30f77b01ed42ea8b31662cd6d124925e1aa60868",
        "uloop.c": "4a97dcec564d77dfba663d6a7a09981143d202a242d0f8069afc92802bade79b",
        "uloop.h": "edf9ee377060af7a79d856242d51d8ccb23afab22c1425a481a489db608f2d72",
        "usock.c": "6c2759aa4561a547ed0138a6f9d20c0fa728e7c534ba9cf3ed5ef56b81c4041d",
        "usock.h": "73e7aad1f2880452fc468eefb5b18e10cb0bc7a4069ff2e9bde1a8793c6bfab3",
        "ustream-fd.c": "5cf33817d52e9baa45c657479ff60d9e9d6c49db93fd1d9cfc8c20eb9f0d2f25",
        "ustream.c": "b95a76da9ac0cbe6260f60a5d5603f56ce676bb9772294b3127c642834201fb6",
        "ustream.h": "18667806cf615b061a02f329d00615d86765aadd72710092dee9fd450c5ea854",
        "utils.c": "1bd2522038a22425f64ca43f4f3beddba300c0c49fa36738d5b765eacefb4458",
        "utils.h": "97475f490b6ced3bd25d4956af28a0bf1bee2ca1481f6c9c7799dca7a28a65d2",
        "vlist.c": "b7bd128e2c8a673cb1256e02ba321c30fdbf68f2215af93b7435476e8d07f794",
        "vlist.h": "2a18ff3c62d98653cec47c192015848c36ccf35a5859d20aebd3f8803c77ba34",
    },
    "UBUS": {
        "libubus.c": "f9cfe529d7bdfc73fc7b7154498bf6e381580b710bc85f490ce74b9e316258b0",
        "libubus-io.c": "0fa36ab3471f43a3c97d00f40bc0a455354d832b7213bdf8d85af93bffdd9f61",
        "libubus-obj.c": "67b41fd21fa5a0a1de1a658496e5e9f7e6fc0aab855f8da47913ac70683bc480",
        "libubus-sub.c": "6f283397d5f32737d0a92f0f0cad8b9695006103f8028d56736a3995c32d75ef",
        "libubus-req.c": "7286a3b79718271f1e7dbf2f448489f000c2d3b729b490cf87071a1230b7acd5",
        "libubus-acl.c": "a0c4e80931d692ba80bfbe287c3175e0fadb443a190b32b7a4068f2ff4d1b909",
        "libubus.h": "bb95827df99a800707ba3b6957b8b717c6a775adebac2f8bc9f079aee988e7e2",
        "ubusmsg.h": "96806fd99d4cb6e3cf9191caad60fc8d32bb95752d4770ee3d7bb619145ef0ed",
        "ubus_common.h": "4eb6211d9afaeeff8b1ea61f4e2fd19258ff7c529a476ef3d4f67f6faddcd5e2",
    },
}


# build-easymesh.py: libubox as dnsmasq's set plus blobmsg_json.c, which it compiles too (the same headers)
HEADER_SOURCES["LIBUBOX_EASYMESH"] = dict(HEADER_SOURCES["LIBUBOX"],
                                          **{"blobmsg_json.c": "1a0db471ee55e299eb0aa09006678c91415b3c70757afdf70f17f5cb5e3f46cc"})
# uci: the files build-iopsys.sh compiles (libuci.c includes list.c), the headers they include and the two the
# sysroot installs (uci_config.h is the build's own)
HEADER_SOURCES["UCI"] = {
    "blob.c": "ad2f75aef5f3f1a5c6753b78d44027236e017cf7c915c1ebc84d81fce55bf355",
    "delta.c": "b9d38644110d956005d9ca1bc11b9726c370eb7e75abe061819ec29ca3775086",
    "file.c": "15a038fe217cd8579ceade1f6d174a5a86706a5878f743bec771a5f5b5ba510f",
    "libuci.c": "a0a69780aaf898684d1f2eec2132eb0d565acaf870045d975920981ac4c9b48e",
    "list.c": "e2eb3dc06cdf40e3c991869cdd843a999cd32f0ce68e8b195ea697655ea1896c",
    "parse.c": "1747563f1a50096fea154fa8489b810b7fa7fd0eeee74cbc2b215047aa1c7c66",
    "uci.h": "8501ac75239f86bcc7d43223ced8d4f091f8be5bb5bb564b5ced2a5f0761fe0b",
    "uci_blob.h": "1beca9acacea8a39d55a33c5ebb6e8c32053c5a28421064a0a03e25ae2b2746f",
    "uci_internal.h": "8050f5504ae32baee4026717559337923c23061ae715ae9fcfbe601468a57f9b",
    "util.c": "8bf96f02e0f1716a98e04cd4cad62a1f97544f8571c15a0aaeb940c8fc85c5a7",
}

# odhcpd-upgrade (scripts/build-odhcpd.py): uci at the stock commit, and every file of libnl-tiny
HEADER_SOURCES["UCI_STOCK"] = {
    "blob.c": "072c1a4ec79f2ba3d88267fd53d417fcaf5e8d85fb0c271345c3c23338dc2d2c",
    "delta.c": "1c711ed52fc05f33ac94fd6a2f2c2ed6e797c0db1e70d8bc0e8ec920ebac9084",
    "file.c": "63a0c6f53a5c2ae0f409d4cef45c4367ec088318f1d0260b2b4868031fa416d2",
    "libuci.c": "31b028efd65ee6be2876728087a792296664abf3ab325de7b05bc4c7b6ea1f8b",
    "list.c": "aef0a30b4679bc4003b3ed81835cfe403f1a9dabe3a4b145ad74d1db998e01a5",
    "parse.c": "1747563f1a50096fea154fa8489b810b7fa7fd0eeee74cbc2b215047aa1c7c66",
    "uci.h": "fbd220e131c54ad4618bd8e76985bbd67cc2b45ac4e1c0bfa5bc107d0f1e7a81",
    "uci_blob.h": "1beca9acacea8a39d55a33c5ebb6e8c32053c5a28421064a0a03e25ae2b2746f",
    "uci_internal.h": "0967050eb197143fa673b66a18daff3cbfcba64267e6c9c5d56e62b056aae7c7",
    "util.c": "ef80570b144203435db4dc1d99fb2ef434cb158459c7062c6342f0a0dbf111eb",
}
HEADER_SOURCES["LIBNL_TINY"] = {
    "attr.c": "7643bd72c257e9bc5c4c5883a77767c53f689dd7b0b1b7d7b58cca52b86044df",
    "cache.c": "e2293ce82f04786c43326f8e19233d3c50d41083dc6f2c424ce41f1376a44722",
    "cache_mngt.c": "eafbbcbadd86e450aa6dcc39f839db5892d47d125bea11664725d6780c900c75",
    "error.c": "7d910570c92ecec564a3527ae94d7693e28801f4a73e1bb5a8ea640808a268d3",
    "genl.c": "754e0f1a9165c8b197eecddca96db133ddd5a3b528269d96d58d467b5af7b5a6",
    "genl_ctrl.c": "bbe833614979b49ef051b8ed66604e366bc98bc5b3c3e91d134e56f00b6aef32",
    "genl_family.c": "5ed7f29336ef528aa2ae15c154f97a0a1e077cc7603814f4a1fae39941ae58b8",
    "genl_mngt.c": "527ecece6265a31e189f5a7e4d22ea6ee48934029a24840a11e75d4ee786e565",
    "handlers.c": "ec916ff7a03b73f5e9d0e672bc238bbffd9f3a66bbb1ad9a637ff943cc6c1176",
    "include/netlink-generic.h": "9b999cd9c9cf7a95f352e8c30328c9a9e420918d902a98b68a4630329193ace6",
    "include/netlink-local.h": "1f2c0b5645b3f806bf5f5d2a3fe1feb0d52bc9d52c7a6ba0bfbc057bf729a816",
    "include/netlink-types.h": "74c0785abad0a22556cf358ac8300cf852513893ff806da2ce8f3af8e9ad2fb9",
    "include/netlink/addr.h": "d36807b3b3be12d8319a263115fed6ecfe5ed7c64b61ba1c59cd0a88966be736",
    "include/netlink/attr.h": "b8f77692862ed75fbba37f0fd6bb3776550a7d6b0e8ff2397b42526cff87bbd2",
    "include/netlink/cache-api.h": "bb051a272c6e298535e478321cd15fae283ba4e21c67aaff321eadebd8cd202c",
    "include/netlink/cache.h": "686713d37a8f6853c4c01d7f2f9e6f7ef6d3aad7f7c007c86151b67b46ea63ba",
    "include/netlink/data.h": "c04be276a5680d30b9c53f9bd33e7098323b76a08e95780b7f5f2c1a2d2115e5",
    "include/netlink/errno.h": "2c49f89c39055609b7869389fe0edd2906fe4e7db9099365f0e5f7bdcbd2e981",
    "include/netlink/genl/ctrl.h": "44f0c32c207a4579fa4d09bc36cbf92d42d3bc5cbbdde06719c6f9e5c9287ee1",
    "include/netlink/genl/family.h": "7171a9c9aecf95a168f7f5d2ae0bd3c1614782d3cd8809fffe330d370a10416e",
    "include/netlink/genl/genl.h": "d46e8cf285576f41e3cd710f11d863b1a0e7b35bdc0a6d72e27fa5a9feb1100a",
    "include/netlink/genl/mngt.h": "4e13270e72851ad927ab19233de48a997fcf535d1e14634788238b6cd6655adb",
    "include/netlink/handlers.h": "8292d669779b50f38d6ed4cc8753ceb469845f886b33f6acca8f80cc6c15276d",
    "include/netlink/list.h": "cacc9ab07cf9b826a87771d8a538a981274e3e5bd7fe5095b82074d6e216e627",
    "include/netlink/msg.h": "6856d2eeb6212050b2fbbdb23ab0bee648acb69ac444d3174320402e29283f33",
    "include/netlink/netlink-compat.h": "55acc23b2523856b5ea5bba667edf0d07e50a6e005db6192e404f786659a4cdb",
    "include/netlink/netlink-kernel.h": "ab2703cc8da828dbf6cb78b398874c010606af719b4d552ab81ec5e5192594ca",
    "include/netlink/netlink.h": "eeabb7fbce9e0eaa3680a8f5ea930b80c47facaae6d6797cc4f53724cf4a3a5f",
    "include/netlink/object-api.h": "de529b18ffefb7b3fdd9813959a26b50c0ce4b25c03b786b6ed538d9c78c6457",
    "include/netlink/object.h": "16815234ccf3ce1b91975972226c43482c7b704a68646e0576a9b76eaf0a455b",
    "include/netlink/socket.h": "1095d4fff1666eab268615cde49100ebfa3560f56a9151bc5c56c766970c63c1",
    "include/netlink/types.h": "f3114509b913de0cdbc18f2d9a5d3de75d44ef8d9a7b8ebc942141f1fd168bd2",
    "include/netlink/utils.h": "caf66bb187273271d556f7534a9a26c5c525bc067ad72d047c4911b20ffd2ee3",
    "include/netlink/version.h": "3657d13a45634a810bf43e876178dbbd702f90165cbb5e56fcf6b16e9b077219",
    "include/unl.h": "f9c5af9142d38dab1ae8ee03113eecd7e2555a5347a29d290318a00d6018e918",
    "msg.c": "b77685183d453a9e79ace3f57bc10513df9ea2f37c91bbfd97f8a4b79454f037",
    "nl.c": "dc727d36fbeb4a538ee2a577c0d8d800e44d1da08f43933f6623283e55bd1bb8",
    "object.c": "8bae063be213a74356e8f14408dd4f380fc41f7518be218285bd7a1efbc32c5c",
    "socket.c": "ba2596f272507e75bac8f9108ef05856131bf6f28fb46cd7509a51c26b57846f",
    "unl.c": "1e35e3bb4fef74e53449eb7a49e5244ceadb648afe5b7d20c026182124ccb15e",
}

# dropbear-upgrade (scripts/build-dropbear.py): every file of src/ that the build compiles, and the headers
HEADER_SOURCES["DROPBEAR"] = {
    "src/agentfwd.h": "55c5a3e30bd75feb54e786524e86af21fadc33615ceb7937cfa8e96b9b4fd478",
    "src/algo.h": "20703054cbda266747b3b0760d5a03dd0eb4773511102676944a65579a9e4ee5",
    "src/atomicio.c": "b5316656c93a62feb5c2e9903c3a4eca98eabf770161474d93037b29bf246c66",
    "src/atomicio.h": "b51768079537f213d8dfddd24dac68eb9cf9938ba2a1666a50be4c032de719fb",
    "src/auth.h": "ce63260ae6832b5574b3c8739743aee6156c11180746036a800f7a08d35de617",
    "src/bignum.c": "118465d06fa8abd30d5fd5b02dc497af7241cf211aa11c93529c627cb1c688be",
    "src/bignum.h": "54ec41962fb86f436a15932a2cdd5b0b2171ae427ab7ded396cdcb424f99c9f3",
    "src/buffer.c": "040904776cdc69129479f2328d104649b6b2bd42d872404ce2f3fb52c118bcca",
    "src/buffer.h": "4d4c1ba5c3ef12eef19dccc1986d88b5e05405cd3b67a8a9694fd41e724fe4af",
    "src/chachapoly.c": "cd282908ed3510a1a82dfdb2f0d7675e6ef8059db150246f7e5e9f6dd273438a",
    "src/chachapoly.h": "12cb1e864dbd888ea59d3d81696bb27049b13cbec98e88de6318a04ce639fa2e",
    "src/channel.h": "b43ab503f56a03421b2dd7da7985f87d136d924403b3c5e46918af3f66058f79",
    "src/chansession.h": "5449b738e34322e4e2451c18839799b71db63616956714c83451c3a29c4b2568",
    "src/circbuffer.c": "c81f1ac6c937891cde3091ad7fdd9daa103a811e86f82053bc70304bd18f0290",
    "src/circbuffer.h": "2049e9ab88424c1e43b717ad3d70bc78b627d7798ed0623e7e44034bbd7b5d80",
    "src/cli-agentfwd.c": "f6a6bfc1dcd19c77f4c54948541085c6ef0a9e44e23e207e8dfb6c8de4a0de4a",
    "src/cli-auth.c": "02fc4e4e0be118f4244afdc7eee91282cd478c41d1c29107880b7d3bc3eae828",
    "src/cli-authinteract.c": "7553f2fe52dd7b586a9fa0b52dff9d3095b1b51b6517c52f0306af4af719993b",
    "src/cli-authpasswd.c": "49a2de9dab5f45018de7f09510bef6cdbbe032daa0f6e5b096c9d37094cd7681",
    "src/cli-authpubkey.c": "c7e259d3546358d695941a461f0fc5e6fa15dae54d5fbc5e06e79f1f4752d2dc",
    "src/cli-channel.c": "6a5fd7b6ec02db98772400acbf1c443a43294a2abe29765deb737665901962e8",
    "src/cli-chansession.c": "2592bcbfdbc2e1b30d6c3a13a57d7555fa617b4b61385eb13bd6eb2ff8ad10cc",
    "src/cli-kex.c": "8ce9760eac1c1a9551c8ce37b05c4c3968068b3d4c71b27e490c406a14b6abb8",
    "src/cli-main.c": "1209ecedb2768e9031d481d5c54521120fe7bfd5dd520ee5ab13fa07044e7710",
    "src/cli-readconf.c": "0f39353d5b0ab28e51310b21e237e9cce8b841f364396976e3e03add973ecb2d",
    "src/cli-runopts.c": "09e9488e9daa4da69a4a35a6985e150003d2001f9f1f3ead4db5da06645bc676",
    "src/cli-session.c": "186d9a58854cabfd1ec79c4930162a30ec633bf62a5bd4b6c03f483c5bd6963b",
    "src/cli-tcpfwd.c": "ffd15a1e732160acaf14c35457ffd35622b0339438fe94ed5864f3655d39f544",
    "src/common-algo.c": "5f186f4d478e015af403d9fd1cf3cb499cde2688a9f396989021822e83ad78db",
    "src/common-channel.c": "8e55ed7cd1ac0ce79142f14f8807b6acf2bcb59bc40ea1b906d6933b45f03e99",
    "src/common-chansession.c": "53386ea22534dea6dc79f6cb5bd4a003d27a11399dcc6a2a21d191298293b1c1",
    "src/common-kex.c": "97549b82d43c0075f0e1d979bdbc5b45c819f9999868ab591b68f35ae853599e",
    "src/common-runopts.c": "70b891404949e8f76a832745ab33857458a9b2237db0c0cbe4339b6bfdafc775",
    "src/common-session.c": "d4c3e8f4fda13cd533b3abf6d2588b7ca328e5641e607bbf207a752dd1f4617e",
    "src/compat.c": "5e39a4b665b785ede2b6dcf91551e5832c26cd018adb202a3972ce3f77bd9c5d",
    "src/compat.h": "76a1c2cb4fa3a66cab5ff386efe77fe1e03c854be89e4af857ebd50a0b84d48b",
    "src/crypto_desc.c": "6c15cd871cf0f421f2a2a132b66caaa8cf705e1fb9a2657cc4e85a472caf9f69",
    "src/crypto_desc.h": "5fff6f0cc22165e8f52cad348103ce3e1a038876740848c59ceec4d200a78c10",
    "src/curve25519.c": "a48e0f9d56e5fb4e4e37369c5097480e1e9a65f0f283ffe51ea97ab7d5b00920",
    "src/curve25519.h": "8081668378b3e18b468e7facde56b8913df9a6ca6e00a4fe26df6f7e368e13c9",
    "src/dbctype.c": "05c5a23bec9b50ad93f8c13c58d1c5313bf7e2732341d22e313c919123b482da",
    "src/dbctype.h": "1478051781541ee500ca0dc57ef4e03eab2fafd04c08ecdbb9d7ae6d916ede7d",
    "src/dbhelpers.c": "5b0c7d15b5c48c6538c026b19db93253fdd71d165f3d5ca9e36ce4f21d65a3e7",
    "src/dbhelpers.h": "0b3df6a14e3c8026ef718d6af846c36dfd16a02665e80e4ad44ffd571d3c0fd8",
    "src/dbmalloc.c": "61a41bbfe46705d4c18d664e1f1e679afedcab31627d8652df51b48b834bc51d",
    "src/dbmalloc.h": "5698bcfe7bcfd877a1828154f503a1ee58f67c6fa57335c57c116a8ceb3ea538",
    "src/dbmulti.c": "ecad17db97dc9210313614361bb5db5c759a94548d9570aa2dcac1757043534e",
    "src/dbrandom.c": "a09cfe2cdcdfe642529e9385969e048834886e97ab4a28530fce699b4a7dfa04",
    "src/dbrandom.h": "b8a45327917f6cb526bca8f0a241c6498f76f02857766de8cfaf204f8ef34f02",
    "src/dbutil.c": "8c7ee1621b3c89c3326627606f90bd2a4429b2e72514ce93edbfd7238f8f3e5e",
    "src/dbutil.h": "b413e745b404a64df694cedb99f32f66e4c3e67bbb58cf665b2cb8e8c3abae30",
    "src/debug.h": "827b132b4ebc619a91b8cb0c835c1be231f875eb4c23c454506f703cad9961fb",
    "src/default_options.h": "4b74013021730e169f73019f045b328b3be084d8ed0434b99a4f6fd6955ccd1b",
    "src/dh_groups.c": "f914ca9b890a1524f79144165f1959ead648ac6abe4fb8e904d50e245b9d3336",
    "src/dh_groups.h": "5dbaef98f94c8de283bf13f10f9414645e996c42b2736dd0a3946d4627f01cc0",
    "src/dropbearkey.c": "a86d93ae9c13dca40b8398b204874a17b7c46155d089afd767aa0bfe5c19b320",
    "src/dss.c": "774cdc605238291694c6144dbbea151986e6d6d25ccb526263fa1ff726051e90",
    "src/dss.h": "8b992cf8759f8b57c4f371f282677cf24c88e54f974f2138080f33b061cc6bc6",
    "src/ecc.c": "0cf6fba3987889aebcf5bfce988fc626b8e0b120fe38681472ca44036a6e0683",
    "src/ecc.h": "ba1db37670a296b6cfe0fc9f2604a6104a967e5fa75bc6d6b02acf628a80a6f6",
    "src/ecdsa.c": "68ac84d6075d34a20762f9394bb19c259c50a183bee3f260946370b37124793f",
    "src/ecdsa.h": "08fb3e9bd91dd233403fc08ae48df3b0d26da14cc4d712e38926a65c0d86a4c1",
    "src/ed25519.c": "f6f9a62701cd532ea83517ae81b62b15b0e1c7ea08af3c969e89e27790e8ca06",
    "src/ed25519.h": "79857d520dc00186dd41f19c7de242765692506de51a1352b566c1f6fb5d89c6",
    "src/fake-rfc2553.c": "ab6a1f430625065fea9308522a10f2b67b4153feb37e2b6814d4ccb13da96061",
    "src/fake-rfc2553.h": "146a9661fc714547413a67a6e5d6faaafa1966edbb86774dfd0dcdaffe6410da",
    "src/forward.h": "65f2664e8d4864413bc18f7e8e467f364d535477be5027dce3eb009a4ff9675d",
    "src/fuzz-wrapfd.h": "0a0e89a354fd5b6e2cc60472cfb622d12d1a1febfa303b8c1a9c878ef6752503",
    "src/fuzz.h": "fd1bc32a38edf9fa8c176bf80921dbe04baacc112fc767c508792115a65901e9",
    "src/gcm.c": "d88286fc1b28fed9c724a3189f858df2724ac7e55796328b568f01181efc07fb",
    "src/gcm.h": "b2618c1739260904b1b4ba09add504acc53f86e9f4be690b4477f2c73d40a1ae",
    "src/gendss.c": "440742c6c7dc66d386ca26b241a9154ef070007417cffe69913b372b4370cbf3",
    "src/gendss.h": "150fb17240ed78ad51f528d8947ff59951057b80d6fd9be4ea5d0fe6b44ed993",
    "src/gened25519.c": "96c28b00073b797b0a165afe34286ba9f035550b0bb0cbae3c181a1cd69f6de3",
    "src/gened25519.h": "52654045d46b3583977eb4a31decfe684a5278c18e58297243c13360583e3020",
    "src/genrsa.c": "a6392211ebf2ac96ba945f92f7717a6f4f5075c8ddee3a98a277a5f134cc02e6",
    "src/genrsa.h": "95f3eef0a15d46855eb5b3e9593d9cfacf41f95f308cd765d5620baaaee91427",
    "src/gensignkey.c": "12ae7eee2bd10731a6c9cf534aff26f7d7b5376ff164e2d5a429ffb775439d17",
    "src/gensignkey.h": "b3c0244e8043d9bdf291989aca3aa299744f32cf102b228277e672719e105f31",
    "src/includes.h": "86e64832013139f3d342d3fa372d70d1ef0110c9472f52767cd506ed8abe9dc7",
    "src/kex-dh.c": "4cc42610c30ea79a9c481215b3945271c73308fbd603fa87b070a9341e7a6d7e",
    "src/kex-ecdh.c": "00120fcbeec70d09e00f731e0f313ce1ccd7dc545d7776e586c94b948f1206c6",
    "src/kex-pqhybrid.c": "b14239ed1aac3a5587c2e9f1c5941b811c9d3d1b098f3a0c97be5cadd3465f65",
    "src/kex-x25519.c": "1edcd0eaba641a431feb9c8d020c3d7d57deb30b16e9c1e5a5283f4b9032310a",
    "src/kex.h": "4d32a4edfc2e440ffbdc67e129ae174189020bddbc5e06a9466eb6b0596572b6",
    "src/keyimport.h": "62261116579a0fd34fd4e2f9f4a9daea16ada5f4325f826e9649d75bca0cea53",
    # (the same MIT licence for its parts, with these names: the notice's title names the second one)
    "src/libcrux_mlkem768_sha3.h": ("e830ae40297907256b75b34b53aa7c0c1c69cfb4f21a68b3ee946b24d1d23184", [
        "* SPDX-FileCopyrightText: 2024 Eurydice Contributors",
        "* SPDX-FileCopyrightText: 2024 Cryspen Sarl <info@cryspen.com>"]),
    "src/list.c": "662b17b64cbe641262f1a83346365902aa9d11801ad9a2e43df41735dde5c955",
    "src/list.h": "16390673406db49cda7fb3f7b816252ab09a964caa8a5b98a3fd016751045c1a",
    "src/listener.c": "7ccc05d94632f317757d1af6b2a3da4b0ab07e010a21bab0968d74876fa62d68",
    "src/listener.h": "86413fffafcce00183e2e947a2c8c52285389bc9b8d879a9b63662c808574a68",
    "src/loginrec.c": "dca549e4e25c9f49ceb82c59ce75bdcb3f8ab35ef45b31ef56e9435ca46d4389",
    # (after an #if; the same notice as loginrec.c)
    "src/loginrec.h": ("4f0e0496ca4c5c8057396455fdc3d3ab8cd79e3bbbb2530bd6ccdb873092ea60", [
        "* Copyright (c) 2000 Andre Lucas.  All rights reserved.",
        "* 1. Redistributions of source code must retain the above copyright",
        "* 2. Redistributions in binary form must reproduce the above copyright"]),
    "src/ltc_prng.c": "9912f07b2e173395c078d2d60ca56c741a55d6c3749a5f5a44250662d1372110",
    "src/ltc_prng.h": "1443f788a717f059cb795c03afa674a1eaccd97f9618828723d1b600b4fd6ad9",
    "src/mlkem768.c": "2db3ba80009be396912fba0aaf095a5b579d69562fa4d5995e35bf8d6bbc5a77",
    "src/mlkem768.h": "bec2f061b8ee98c91010caecd7e934ca42ffed765386c02102cc9995189127f6",
    "src/netio.c": "c65da62b37526b7de81d687e75af0d63e88c68666cb3550c43496481a22a3125",
    "src/netio.h": "d1e13614237a162488130aff13c543a3fc84bbdca4aaf8ed593d9e912cf44d12",
    "src/options.h": "aca53aac940da583511b9f841c0b0bf34d2969b85b502de02d5d8089448f221a",
    "src/packet.c": "23efb68af5e50f25fac1d0550637cc676fe9d503d3e0fba61f52995cf3847152",
    "src/packet.h": "f470d0244920a1f85ef0795eaf85fd428a8086d17f95b2b87060b2e8d948609a",
    "src/process-packet.c": "1986d8d4db42acb607ce5ce6f1dd808dfc6b43b9675d8df83fb418d931d82db9",
    # (after an #if; the same notice as progressmeter.h)
    "src/progressmeter.c": ("1c4c2df3395b0d7a66b1d6da7ec0caf1d868998de920a485814b285f9dda884d", [
        "* Copyright (c) 2003 Nils Nordman.  All rights reserved.",
        "* 1. Redistributions of source code must retain the above copyright",
        "* 2. Redistributions in binary form must reproduce the above copyright"]),
    "src/progressmeter.h": "c321d4817a736453bce03ba392108ad9fb91351d5c86d3a29553732b30059f8e",
    "src/queue.c": "2c29f7631b1b4aea6fb59a73bb376ecf27242d837a3922ee3737e00daf109fb0",
    "src/queue.h": "d2f5015473ae083629f385acc215dcfb883cfbd17ac65ccf948eaa29e2f8e27e",
    "src/rsa.c": "c9e4b0c5f9042481348a90ede498d00cb41cc3bd8c2cf97275d8fa5bb3ca151c",
    "src/rsa.h": "fa865764e12d5b2469a007676597ef77b3aa337c6de39e9ab9db8503f87a4594",
    "src/runopts.h": "0ddd4b0e53016ec98eb7961f660091d1065e571acda31f6a92b0bfb65b5f72fe",
    "src/scp.c": "786e3b5683e9b19ab8e797283ed10b1778ede4fba8c506e1af2c58f29d804eff",
    "src/scpmisc.c": "db00b1f0a404809f08ec859e8138087d0df7f9cd1bbba0f45a9318c3cf5a733c",
    "src/scpmisc.h": "a4d1cce57a2cca27ded94eb9c0a65573221ff069510e98d0de06cfd0f4ffd1bf",
    "src/service.h": "05b210b721a36e4273f6f9388cb7b0602270cf119b894c1d36fbf6f9c945c91e",
    "src/session.h": "ad6b64ac797891d74e0bd25cc33e2bdd7c7aca56690f71b8c7f228594292e1e0",
    "src/signkey.c": "89686c398531f4113b688e4d2e9135175982b05c010a05b8ad4b73e05c4362ce",
    "src/signkey.h": "dbdeaafbb54b6efe887630d456341906a3a633f89127307e48d5ff17e258cfcf",
    "src/signkey_ossh.h": "a9ea3eb52d31ca3f3e6bf04f1f43145114eec3eaf0797509ddfcb5f8e79cdfff",
    "src/sk-ecdsa.c": "0475fc3c532f8c12b5c8efdee9c5bacb1a5ac1ff090cb677aee3c1c987190462",
    "src/sk-ecdsa.h": "608042675b80b4a17e995a976de5be33f9885ec1d0dc37a034618db130e682ea",
    "src/sk-ed25519.c": "31937a69e75a03351b57dd541011c1dd7d8cd603cda691322476c7370a2069c5",
    "src/sk-ed25519.h": "df9149be8144889657a6f9372381b045b4e66f480630a900750cae4734def7db",
    "src/sntrup761.c": "a96290bb4ba2cf1b36424b068e221d2124d7d2aa00bb91d914ef547e5e89301d",
    "src/sntrup761.h": "a084b0e66f8661c5380d9921d70c2b19276352da24b8e0930753532ce535ede1",
    "src/sntrup761_compat.h": "33d6f3a26d895f844db6369f6d1ee2a9c6ce7f1a81fa1b449860c775500abe83",
    "src/ssh.h": "a1c4e9ee9fe06db82b621384ea92584eb16804b58d0cea273eaf95bec2eac96f",
    "src/sshpty.c": "0693189fc10e88e51bd8a916aa6211f82e13187c9e0b8496bbb297b33feb0535",
    "src/sshpty.h": "19d0537ccbce53f44fef2f0c02d923fb8f1890df9e51d329c448758a3c4dbf81",
    "src/svr-agentfwd.c": "b667b309ff64f8d462306c852f44700cb8712e5e493d51ce4716197fd0821257",
    "src/svr-auth.c": "dfca147785145837a6ea142a4283d129ec99791592acdfa3a023de8b6052c653",
    "src/svr-authpam.c": "8b00f4f152cc5d365f62081e58fe57d18ba38cf2f629e9d77e4534636824bddd",
    "src/svr-authpasswd.c": "71180f942efd7e5f4d3de5688810365715f1bce96602ceb4b219e2f13f238210",
    "src/svr-authpubkey.c": "862e21505559dfe89caaf6505b675d93d896141c22d3cca05150948e0077da31",
    "src/svr-authpubkeyoptions.c": "dba15024f0fe53e8297a8fd9757c9ad428e311278b25bded594c0bb9669a8f6f",
    "src/svr-chansession.c": "5711929f48dafff5969c9320db1e72d9a13724f436c15edc137096524335e8c7",
    "src/svr-forward.c": "d5f3da490e14a2d81fc503bc8ed2707e2532716b37b1642e367a0be2e3fa69f4",
    "src/svr-kex.c": "7ab93c94cfa8d6737da3070e78ca7a30e0c0793b3e159d610f23f19ac7fd45a6",
    "src/svr-main.c": "f671045310a57673df2d62a4bf8f098cd171fc6f0baed28634cab5ecaec25400",
    "src/svr-runopts.c": "b56f7deac0502dbb3b80f24016b86ee4b5735dac4b13616aeeedd54a7d12f993",
    "src/svr-service.c": "5d20713a3aafb3b093180dacdc424c5e8561d4425c595972ad17970c1b4f9d35",
    "src/svr-session.c": "d8c1eeb97a84f59fb03e75b1d8c453fb32f144e9387fd54c4e87ac3ead5a7603",
    "src/svr-streamfwd.c": "792cabfee864711185f01e0e4666d80904c64c063cec4bd7703ee5ce04bdfd88",
    "src/svr-tcpfwd.c": "00adf0d71e6eacea0a759f5391db3066074dc98f4823e56358647fe96a806c73",
    "src/svr-x11fwd.c": "0ccafc3e23558509beae92a2c5b5ca75e8cf3f791a8ba2b9fecda70e65c734f7",
    "src/sysoptions.h": "07b602eae7ab95135cd60f29a47d1d7fb8adf5781f611ce52abfb765eed639a3",
    "src/tcp-accept.c": "564062137b6a42e7585170e42079935ddb16a2fb5b4c74b49951fdaebb8c6a09",
    "src/termcodes.c": "5b07acef2332c944e0b7b1f37deda940f053be8dd7860722453a0615c3eaec81",
    "src/termcodes.h": "32bac9d625d76b54b3f281d210e8db832575e3f3ae708656153075739dac9688",
    "src/x11fwd.h": "795d480d4af21af02231f19ee37a21ebf5d7d5c1f0404c7802892e31115971d2",
}


class NoticeError(RuntimeError):
    pass


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def find_archive(name, dl_dirs):
    for d in dl_dirs:
        p = Path(d) / name
        if p.is_file():
            return p
        if name.endswith((".tar.xz", ".tar.gz", ".tar.bz2")):  # an uncompressed .tar holds the same members
            q = Path(d) / name.rsplit(".", 1)[0]
            if q.is_file():
                return q
        if name.endswith(".tar.xz"):  # fetch-sources.py takes GitHub's .tar.gz of the same tag first; members are pinned
            q = Path(d) / (name[:-7] + ".tar.gz")
            if q.is_file():
                return q
    raise NoticeError(f"{name} not found in {', '.join(map(str, dl_dirs))}")


def read_member(archive, member):
    with tarfile.open(archive, "r:*") as t:
        f = t.extractfile(member)
        if f is None:
            raise NoticeError(f"{archive}: {member} is not a regular file")
        return f.read()


def leading_comment(text, allow=()):
    """The comments a C file starts with: every /* ... */ block, // line and blank line before the first line of
    code (base64.c, for one, has three notices there), or None. Raises if a line naming a copyright lies outside
    them, so no notice further down a file is missed."""
    lines, out, i, in_block = text.split("\n"), [], 0, False
    while i < len(lines):
        s = lines[i].strip()
        if in_block:
            out.append(lines[i].rstrip())
            in_block = "*/" not in s
        elif not s or s.startswith("//"):
            out.append(lines[i].rstrip())
        elif s.startswith("/*"):
            out.append(lines[i].rstrip())
            in_block = "*/" not in s[2:]
        else:
            break
        i += 1
    rest = [l for l in lines[i:] if "copyright" in l.lower() and l.strip() not in allow]
    if rest:
        raise NoticeError(f"a copyright line lies outside the leading comments: {rest[0].strip()[:80]}")
    return "\n".join(out).strip("\n") or None


def asm_leading_comment(text, allow=()):
    """The same for an ARM assembler file, whose comments are "@" lines: the "@" and blank lines it starts with, after
    any preprocessor lines before the first comment (aes-armv4.S opens with a #define), or None."""
    lines, out, i = text.split("\n"), [], 0
    while i < len(lines) and (not lines[i].strip() or lines[i].lstrip().startswith("#")):
        i += 1
    while i < len(lines) and (not lines[i].strip() or lines[i].lstrip().startswith("@")):
        out.append(lines[i].rstrip())
        i += 1
    rest = [l for l in lines[i:] if "copyright" in l.lower() and l.strip() not in allow]
    if rest:
        raise NoticeError(f"a copyright line lies outside the leading comments: {rest[0].strip()[:80]}")
    return "\n".join(out).strip("\n") or None


def perl_leading_comment(text, allow=()):
    """The same for a perl(asm) script: the "#" and blank lines after its #! line, or None."""
    lines, out, i = text.split("\n"), [], 0
    if lines and lines[0].startswith("#!"):
        i = 1
    while i < len(lines) and (not lines[i].strip() or lines[i].lstrip().startswith("#")):
        out.append(lines[i].rstrip())
        i += 1
    rest = [l for l in lines[i:] if "copyright" in l.lower() and l.strip() not in allow]
    if rest:
        raise NoticeError(f"a copyright line lies outside the leading comments: {rest[0].strip()[:80]}")
    return "\n".join(out).strip("\n") or None


def find_git(name, dl_dirs):
    for d in dl_dirs:
        g = Path(d) / "git" / name
        if (g / ".git").exists() or (g / "HEAD").exists():
            return g
    raise NoticeError(f"git/{name} not found in {', '.join(map(str, dl_dirs))} (scripts/build-easymesh.py fetch)")


def git_file(repo, commit, path):
    r = subprocess.run(["git", "-C", str(repo), "show", f"{commit}:{path}"], capture_output=True)
    if r.returncode:
        raise NoticeError(f"{repo}: {commit}:{path} missing")
    return r.stdout


class _GitTree:
    """A source tree for headers_notice: one commit of a git repository."""
    def __init__(self, repo, commit):
        self.repo, self.commit, self.name = repo, commit, f"git {repo.name} {commit[:8]}"

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, top, name):
        return git_file(self.repo, self.commit, name)


class _Tar:
    """A source tree for headers_notice: a source archive."""
    def __init__(self, path):
        self.path, self.name = path, path.name

    def __enter__(self):
        self.t = tarfile.open(self.path, "r:*")
        return self

    def __exit__(self, *exc):
        self.t.close()

    def read(self, top, name):
        f = self.t.extractfile(f"{top}/{name}")
        if f is None:
            raise NoticeError(f"{self.path}: {top}/{name} missing")
        return f.read()


def headers_notice(archive, top, title, sources, licence_file=None):
    groups, order = {}, []
    src = archive if isinstance(archive, _GitTree) else _Tar(archive)
    with src as t:
        for name, pin in sorted(sources.items()):
            want, allow = (pin, ()) if isinstance(pin, str) else pin
            data = t.read(top, name)
            if sha256(data) != want:
                raise NoticeError(f"{src.name}: {top}/{name} sha256 {sha256(data)} != pinned {want}")
            comment = (asm_leading_comment if name.endswith((".S", ".S_shipped"))
                       else perl_leading_comment if name.endswith(".pl") else leading_comment)
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:   # sha256_glue.c's "Copyright \xa9 2015 Google Inc." is Latin-1
                text = data.decode("latin-1")
            c = comment(text, allow) or "(this file has no leading comment)"
            if c not in groups:
                groups[c] = []
                order.append(c)
            groups[c].append(name)
    if licence_file:
        lead = [f"The component's licence file ships as {licence_file}. Below is the leading comment of every file",
                "the build compiles or installs from it, verbatim. Files with the same comment are listed together."]
    else:
        lead = ["This component has no licence file; each source file carries its own notice. Below is the leading",
                "comment of every file the build compiles or installs from it, verbatim. Files with the same comment",
                "are listed together."]
    out = [title, f"({src.name})", ""] + lead + [""]
    for c in order:
        out += ["== " + ", ".join(groups[c]), c, ""]
    return "\n".join(out).encode()


def build_files(package, dl_dirs):
    files = {}
    for spec in PACKAGES[package]:
        kind = spec[0]
        if kind == "member":
            _, arch, member, want, out = spec
            data = read_member(find_archive(arch, dl_dirs), member)
            if sha256(data) != want:
                raise NoticeError(f"{arch}: {member} sha256 {sha256(data)} != pinned {want}")
        elif kind == "headers":
            _, arch, top, title, key, out = spec[:6]
            licence_file = spec[6] if len(spec) > 6 else None
            data = headers_notice(find_archive(arch, dl_dirs), top, title, HEADER_SOURCES[key], licence_file)
        elif kind == "git":
            _, name, commit, path, want, out = spec
            data = git_file(find_git(name, dl_dirs), commit, path)
            if sha256(data) != want:
                raise NoticeError(f"git {name} {commit[:8]}: {path} sha256 {sha256(data)} != pinned {want}")
        elif kind == "githeaders":
            _, name, commit, title, key, out = spec[:6]
            licence_file = spec[6] if len(spec) > 6 else None
            data = headers_notice(_GitTree(find_git(name, dl_dirs), commit), "", title, HEADER_SOURCES[key],
                                  licence_file)
        elif kind == "repo":
            _, rel, out = spec
            data = (REPO / rel).read_bytes()
        else:
            raise NoticeError(f"unknown kind {kind}")
        files[out] = data
    return files


def expected_names(package):
    return sorted(spec[5] if spec[0] in ("headers", "githeaders") else spec[-1] for spec in PACKAGES[package])


def write(packages, dl_dirs, repo=REPO):
    written = []
    for p in packages:
        dest = Path(repo) / "packages" / p / "root/usr/share/licenses" / p
        files = build_files(p, dl_dirs)
        if dest.exists():
            for old in dest.iterdir():
                if old.name not in files:
                    old.unlink()
        dest.mkdir(parents=True, exist_ok=True)
        for name, data in sorted(files.items()):
            (dest / name).write_bytes(data)
            os.chmod(dest / name, 0o644)
            written.append(str(dest / name))
    return written


SPDX_RE = re.compile(rb"SPDX-License-Identifier:[ \t]*([A-Za-z0-9.+()\- \t]+)")
OURS_TEXT = GPL3_OURS[-1]


# The kernel's older id, which SPDX has since renamed. kmod-wl-sta's sources keep it: the module's srcversion covers
# their "//" lines.
SPDX_RENAMED = {"GPL-2.0": "GPL-2.0-only"}


def spdx_terms(expr):
    """The AND terms of an SPDX expression, each a frozenset of its OR alternatives, with renamed ids under their
    present name (no parentheses or WITH here: the repository uses neither, and one is refused rather than guessed)."""
    if re.search(r"[()]|\bWITH\b", expr):
        raise NoticeError(f"SPDX expression not handled: {expr!r}")
    return [frozenset(SPDX_RENAMED.get(alt.strip(), alt.strip()) for alt in re.split(r"\s+OR\s+", term))
            for term in re.split(r"\s+AND\s+", expr.strip())]


def spdx_ids(files):
    """{SPDX expression: sorted names of the files that declare it} for the text files in files (name -> bytes).
    Binary files are skipped."""
    ids = {}
    for name, data in files.items():
        if b"\0" in data:
            continue
        for m in SPDX_RE.finditer(data):
            ids.setdefault(" ".join(m.group(1).decode().split()), set()).add(name)
    return {k: sorted(v) for k, v in ids.items()}


def licence_field(control):
    """The ids that a control file's License: field names (an AND list)."""
    line = next((l for l in control.splitlines() if l.startswith("License:")), "License:")
    return {i for t in spdx_terms(line.split(":", 1)[1]) for i in t} if line.split(":", 1)[1].strip() else set()


def declared_problems(where, control, files, notices):
    """What a package's files declare against its License: field and its notices: every AND term of a shipped
    file's SPDX expression has an alternative that License: names, and a GPL-3.0-or-later file comes with this
    repository's COPYING."""
    problems = []
    field = licence_field(control)
    needs_ours = []
    for expr, names in sorted(spdx_ids(files).items()):
        for term in spdx_terms(expr):
            if not term & field:
                verb = "declares" if len(names) == 1 else "declare"
                problems.append(f"{where}: {', '.join(names)} {verb} {expr}; License: names none of "
                                f"{' / '.join(sorted(term))}")
            if term == {"GPL-3.0-or-later"}:
                needs_ours += names
    needs_ours = sorted(set(needs_ours))
    if needs_ours and OURS_TEXT not in notices:
        verb = "is" if len(needs_ours) == 1 else "are"
        problems.append(f"{where}: {', '.join(needs_ours)} {verb} GPL-3.0-or-later; the notices lack {OURS_TEXT}")
    return problems


def ipk_contents(path):
    """(control text, {member name: bytes} of the control scripts and the data files outside the licence
    directory, names under ./usr/share/licenses/<package>/) of a built .ipk."""
    with tarfile.open(path, "r:gz") as outer:
        ctl = outer.extractfile("./control.tar.gz").read()
        data = outer.extractfile("./data.tar.gz").read()
    files = {}
    with tarfile.open(fileobj=io.BytesIO(ctl), mode="r:gz") as inner:
        control = inner.extractfile("./control").read().decode()
        for m in inner.getmembers():
            if m.isfile() and m.name != "./control":
                files["CONTROL/" + m.name[2:]] = inner.extractfile(m).read()
    pkg = next(l.split(": ", 1)[1] for l in control.splitlines() if l.startswith("Package: "))
    prefix = f"./usr/share/licenses/{pkg}/"
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as inner:
        for m in inner.getmembers():
            if m.isfile() and not m.name.startswith("./usr/share/licenses/"):
                files[m.name[2:]] = inner.extractfile(m).read()
        names = sorted(m.name[len(prefix):] for m in inner.getmembers()
                       if m.isfile() and m.name.startswith(prefix) and m.size > 0)
    return control, files, names


def check_ipk(paths):
    problems = []
    for path in paths:
        control, files, names = ipk_contents(path)
        pkg = next(l.split(": ", 1)[1] for l in control.splitlines() if l.startswith("Package: "))
        if pkg not in PACKAGES:
            problems.append(f"{path}: no licence list for package {pkg}")
        elif names != expected_names(pkg):
            problems.append(f"{path}: ships {names or 'no licence files'}, expected {expected_names(pkg)}")
        problems += declared_problems(path, control, files, names)
    return problems


def check_tree(repo=REPO):
    """The same rule on the package directories (every file, patches and sources included, the licence output
    directory and ignored payloads aside), and every package directory has a licence list."""
    problems = []
    for d in sorted(p for p in (Path(repo) / "packages").iterdir() if p.is_dir()):
        pkg = d.name
        if pkg not in PACKAGES:
            problems.append(f"packages/{pkg}: no licence list")
            continue
        files = {}
        for f in sorted(d.rglob("*")):
            rel = f.relative_to(d).as_posix()
            if f.is_file() and not f.is_symlink() and not rel.startswith("root/usr/share/licenses/"):
                files[rel] = f.read_bytes()
        problems += declared_problems(f"packages/{pkg}", (d / "control").read_text(), files, expected_names(pkg))
    return problems


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = a.add_subparsers(dest="cmd", required=True)
    w = sub.add_parser("write")
    w.add_argument("--dl", action="append", required=True)
    w.add_argument("--package", action="append", choices=sorted(PACKAGES))
    c = sub.add_parser("check-ipk")
    c.add_argument("ipk", nargs="+")
    sub.add_parser("check-tree")
    sub.add_parser("list")
    o = a.parse_args()
    try:
        if o.cmd == "write":
            for p in write(o.package or sorted(PACKAGES), o.dl):
                print(p)
        elif o.cmd == "check-ipk":
            problems = check_ipk(o.ipk)
            for p in problems:
                print(p, file=sys.stderr)
            if problems:
                return 1
            print(f"{len(o.ipk)} packages ship their licence notices")
        elif o.cmd == "check-tree":
            problems = check_tree()
            for p in problems:
                print(p, file=sys.stderr)
            if problems:
                return 1
            print("every package's License: and notices cover what its files declare")
        else:
            for p in sorted(PACKAGES):
                print(p + ": " + " ".join(expected_names(p)))
    except NoticeError as e:
        print("error: " + str(e), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
