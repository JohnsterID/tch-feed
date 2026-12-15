# wireguard-tools build

- Source: wireguard-tools `v1.0.20260223` (`49ce333`), GPL-2.0-only, the release snapshot
  `https://git.zx2c4.com/wireguard-tools/snapshot/wireguard-tools-1.0.20260223.tar.xz`. Upstream signs the
  uncompressed tar (`….tar.asc`, key `AB9942E6D4A4CFC3412620A749FC7012A5DE03AE`); the script pins that tar's sha256
  (`bed3f1a0…`) and the extracted tree (equal to `git archive v1.0.20260223`). No patches.
- Toolchain: `arm-linux-musleabi` from musl-cross-make `227df8b` (gcc 11.2.0, binutils 2.33.1, musl 1.2.3 with the
  CVE-2025-26519, CVE-2026-40200 and CVE-2026-6042 patches), Cortex-A9, soft-float EABI, default PIE: the
  configuration of the tch-static toolchains that build the static dnsmasq. Only `wg` ships; the binary is not
  committed.
- Reproducible build (`scripts/build-wireguard-tools.py`; inputs are hash-checked):

  ```sh
  # inputs: the wireguard-tools snapshot (+ .tar.asc and the signer's key, optional), the musl-cross-make archive
  # and its eight sources (URLs in the script's SOURCES; `toolchain` refuses any file whose sha256 differs)
  wget https://git.zx2c4.com/wireguard-tools/snapshot/wireguard-tools-1.0.20260223.tar.{xz,asc}
  wget https://www.zx2c4.com/keys/AB9942E6D4A4CFC3412620A749FC7012A5DE03AE.asc
  wget https://github.com/richfelker/musl-cross-make/archive/227df8b99103f9c59f6570babf892978e293082f.tar.gz
  scripts/build-wireguard-tools.py toolchain --work /tmp/tc-work --out /tmp/tc --mcm 227df8b*.tar.gz --sources DIR
  scripts/build-wireguard-tools.py wg --work /tmp/wgbuild --toolchain /tmp/tc \
      --source wireguard-tools-1.0.20260223.tar.xz --signature wireguard-tools-1.0.20260223.tar.asc \
      --signer-key AB9942E6D4A4CFC3412620A749FC7012A5DE03AE.asc --install
  ```

  `wg` runs upstream's `make -C src wg` with its default flags (`-O3` plus the Makefile's own), `LDFLAGS=-static`
  (a static PIE with this toolchain, as the default-PIE gcc links `-static` with `rcrt1.o`) and `PLATFORM=linux`,
  then `strip`. The caller's `CFLAGS`/`LDFLAGS`/`CC`/`MAKEFLAGS` are dropped, and the Makefile's `git describe`
  (which reads `$(PWD)/../.git`, so it would describe whatever repository the caller is in) is disabled; the
  version string comes from `version.h`.
- `wg` sha256 (`1.0.20260223-tch2`): `e469ea0e0010c303915eddd82983e3d9d5b8d576aba4931b0f725f2c3341985e`, 129720
  bytes. Two builds in different directories, with two separately built toolchains whose `gcc`, `cc1` and `libgcc.a`
  bytes differ, and with `CFLAGS`/`LDFLAGS` set in the caller's environment, gave the same bytes.
- `1.0.20260223-tch1` shipped `8528ac62…`, a hand build in which `wg.o` was compiled with `CFLAGS=-O2` and the other
  eleven objects with the default `-O3` (an interrupted first `make`). `--tch1` reproduces it byte for byte; tch2
  is the clean `-O3` build. The code differs only in `main` and `show_usage`.
- `1.0.20260223-tch3` ships the same `wg` with its licence notices (wireguard-tools' `COPYING` and musl's
  `COPYRIGHT`, the static C library) and a `postrm` that removes their directory; `License:` adds MIT for musl.
- `1.0.20260223-tch4` ships the same `wg` and adds this repository's `COPYING` (`tch-feed-COPYING`) to its licence
  notices: tch3's new `postrm` is GPL-3.0-or-later, but tch3 shipped no GPL-3 text and its `License:` did not name
  it (tch1 and tch2 had no maintainer scripts). `License:` is now `GPL-2.0-only AND MIT AND GPL-3.0-or-later`.
- `1.0.20260223-tch5` ships the same files; the control file gained `Maintainer` with an address, `Source` and
  `SourceDateEpoch`.
- `1.0.20260223-tch6` ships the same files and adds a `prerm` that refuses a removal while a WireGuard interface exists, as
  `kmod-wireguard` and `netifd-proto-wireguard` do. tch-gui-unhide's Packages page removes with `--force-depends`, which
  took `wg` away from a running tunnel.
- `wg-quick` is not packaged: it is a bash script (stock 20.3.c has no bash), and it expects `resolvconf`, `ip rule
  … suppress_prefixlength` policy routing and its own firewall rules, which would bypass netifd and the stock
  firewall. Configure tunnels with `netifd-proto-wireguard` (`proto 'wireguard'`), as OpenWrt does; OpenWrt's
  `wireguard-tools` package doesn't ship `wg-quick` either.
