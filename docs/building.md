# How the packages are built and checked

[tch-feed](../README.md): supported firmware, the keyring and the package list.

- Every kernel module package depends on the exact stock `kernel` package versions it was checked against:
  MR21.1 (`…bcm5_02L_07patch1-1-dd8ba54e40bfed7fbfc03841eba8fcc5`, both models) or DJA0231 MR22.1
  (`…bcm5_02L_07patch1-1-7ccab18b461e7dbcd98a4827bd1f494a`), so opkg refuses it on any other kernel. The two
  kernels differ only in configuration (fanotify, a built-in `cls_basic`, a smaller BPM pool). The exported
  symbols and the structure layouts the modules use are identical (checked in both stock kernel images).
- `tch-feed-keyring` installs `usign` (the stock `opkg-key` needs it), the feed key and `/etc/tch-feed/opkg.conf`
  with `check_signature 1`. Use `tch-opkg` (opkg with that config) for this feed; the stock `/etc/opkg.conf` and other
  feeds (tch-gui-unhide's, openwrt-wireguard-go's) are left alone.
- Packages are built reproducibly; `scripts/pack-feed.py OUTDIR` packs all of them, each with its control file's
  `SourceDateEpoch`, and writes the index: `Packages`, `Packages.gz` and, with a key, a usign `Packages.sig`. Before packing, `scripts/licence-notices.py write --dl DIR` puts each
  package's licence notices in place, and `licence-notices.py check-ipk out/*.ipk` checks the built packages:
  each ships exactly its notices, and its `License:` names every licence that a shipped file's SPDX identifier
  declares (`check-tree` applies the same rule to `packages/`). Last, `scripts/check-release.py FEED --usign USIGN`
  compares the built feed with this repository: committed files as at HEAD, build outputs with their pins, the release
  key and no other in the keyring, the index and its signature, and no package left out unless `--partial` says so.

- Kernel modules are built reproducibly from public sources (`scripts/build-kmod.py`, see
  `packages/kmod-wireguard/BUILD.md`); no vendor binary is used.
- `wg` is built reproducibly from the signed wireguard-tools release and a pinned musl toolchain
  (`scripts/build-wireguard-tools.py`, see `packages/wireguard-tools/BUILD.md`); the keyring's `usign` from OpenWrt's
  usign with the same toolchain (`scripts/build-usign.py`, see `packages/tch-feed-keyring/BUILD.md`).
- The static dnsmasq 2.93 is built with the same toolchain from the tch-static recipe (`scripts/build-dnsmasq.py`),
  and the shared OpenSSL pair with the stock userland's gcc 7.5/glibc 2.27 in a pinned container
  (`scripts/build-openssl-shared.sh`); see each package's `BUILD.md`.
- Package metadata follows OpenWrt's control-file conventions, so a later OpenWrt Makefile or apk port is
  mechanical: `kmod-*` names, the kernel pin, `Architecture: arm_cortex-a9`, SPDX `License:`, `Maintainer: Name
  <email>`, `Source:` (upstream URL and version), `SourceDateEpoch:`, `LicenseFiles:` and `conffiles` for editable
  configuration. The wire format stays `.ipk` with a usign-signed
  index, because the routers' opkg (2020-01-25, on 20.3.c and 21.4) can't install apk packages.
- Every `kmod-*` package also checks the kernel pin in its `preinst`: that opkg installs a dependency named among
  several local `.ipk` files without checking its own `Depends:`, so `Depends:` alone lets such an install
  through on another kernel.

## Installing kernel modules on a running router

The stock `modprobe` (`kmodloader`) maps every `.ko` file in `/lib/modules/4.1.52` and follows its ELF header without checking
the file's size, so it crashes on one that is only partly written. The kernel runs `modprobe` whenever a program asks for
an unknown network interface or iptables table, and the firmware reboots on a core dump. If that happens while opkg
unpacks a module, the router reboots in the middle of the installation. That was seen on a DJA0231, and provoked there with
two programs asking for an unknown interface all the time: 33 crashes in 8 installations of five of these packages, none in 12 with
the protection below. Each `kmod-*` package's
`preinst` sets `/proc/sys/kernel/modprobe` to `/bin/true`, and `postinst` sets it back to `/sbin/modprobe`; a timer does it after
60 s if the installation stops in between, also when its SSH session closes (`tests/kmod-guard/run.py`). Modules from other feeds have no such protection.

## Source code

Every binary in this feed is built from pinned public sources by the scripts in `scripts/`, plus the patches in
`packages/*/patches/`; the `BUILD.md` of each package says which. `scripts/fetch-sources.py fetch --dl DIR` downloads
all of the pinned inputs and keeps a file only when it matches its pin: a sha256, the sha256 of the uncompressed tar
for the signed wireguard-tools release, or the tree digest for archives that are generated on demand. Where a GitHub
repository holds the same pinned content, it is tried first (wireguard-linux-compat, wireguard-tools,
musl-cross-make, libnl, uci). Inputs pinned by a git commit (the IOPSYS repositories and uci) are cloned without a
checkout into `DIR/git/NAME` from the first origin that has the commit. Next comes the upstream origin. For a file pinned by its sha256, the last resort is the Software
Heritage archive (https://archive.softwareheritage.org), which serves it by content hash. `fetch-sources.py list`
prints every input with its origins, and `fetch-sources.py check --dl DIR` verifies a directory.
