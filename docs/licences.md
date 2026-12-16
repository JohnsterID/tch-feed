# Licences

[tch-feed](../README.md): supported firmware, the keyring and the package list.

Original work in this repository is **GPL-3.0-or-later** (`COPYING`). Third-party code keeps its own licence,
marked per file with an SPDX identifier; full texts are in `LICENSES/`:

- kernel-module patches and modules (Linux, wireguard-linux-compat, `enet_bond_glue`, `wl_sta`): **GPL-2.0-only**.
- `usign` (OpenWrt): ISC (`LICENSES/ISC.txt`, with the notices of its files).
- the netifd `wireguard` protocol handler (OpenWrt, Dan Luedtke): Apache-2.0.
- the dnsmasq patches in `packages/dnsmasq-upgrade/patches/` (upstream commits by Simon Kelley, DL6ER, Dickson
  Wu and Özgün Kültekin): dnsmasq's GPL-2.0-only OR GPL-3.0-only (the GPL version 3 text is
  `LICENSES/GPL-3.0-or-later.txt`).
- the odhcpd patches in `packages/odhcpd-upgrade/patches/` (most are upstream commits, by the authors named in them):
  GPL-2.0-only, as odhcpd; the dropbear patches in `packages/dropbear-upgrade/patches/`: OpenWrt's GPL-2.0-only
  (0001–0004), and dropbear's MIT-style licence for ours (0005).
- the EasyMesh patches in `easymesh/patches/`: BSD-3-Clause for IOPSYS ieee1905, map-agent and map-controller (ours
  and the woziwrt layer, as the code they patch), LGPL-2.1 for libdpp and libeasy.
- the wpa_supplicant patches and the `wl` backend in `packages/wpa-supplicant-wl/`: BSD-3-Clause, as wpa_supplicant.

Build outputs that the packages carry are not committed and keep their upstream licences: dnsmasq (GPL-2.0-only or
GPL-3.0-only) with libnetfilter_conntrack/libnfnetlink (GPL-2.0), libmnl and ubus (LGPL-2.1), libubox (ISC, with
BSD-2-Clause and BSD-3-Clause files) and musl (MIT); OpenSSL 1.1.1 (OpenSSL and SSLeay licences); wpa_supplicant
(BSD-3-Clause); strongSwan (GPL-2.0-or-later); dropbear (MIT-style, with the licences of its LibTomCrypt and
LibTomMath); odhcpd (GPL-2.0-only) with libnl-tiny (LGPL-2.1); the EasyMesh daemons (BSD-3-Clause) with the libraries
named below. The ARM assembler in `kmod-crypto-arm-asm` (Andy Polyakov's OpenSSL/CRYPTOGAMS code in the kernel)
ships with the CRYPTOGAMS licence text (`LICENSES/CRYPTOGAMS.txt`), whose GPL alternative the kernel uses; see that
package's `BUILD.md`.

Every package ships its licence notices under `/usr/share/licenses/<package>/`: the upstream licence files of what
it contains, verbatim (dnsmasq's `COPYING`, musl's `COPYRIGHT`, OpenSSL's `LICENSE`, ...), this repository's
`COPYING` for our scripts, and for libubox, ubus and uci, which have no licence file, the leading comments of every
source file the build uses (`libubox-NOTICE`, `libubus-NOTICE`, `uci-NOTICE`), with the LGPL-2.1 text for ubus and
uci. `easymesh-agent` links IOPSYS's LGPL-2.1 libraries (libeasy, libwifiutils, libdpp), libnl, uci and libubus
statically: the pinned sources and `scripts/build-easymesh.py` rebuild and relink them.
`scripts/licence-notices.py` writes the notices from the pinned sources: each licence file and each of those source
files is pinned by sha256. `LicenseFiles:` keeps OpenWrt's meaning (the licence files in the main source tree).
