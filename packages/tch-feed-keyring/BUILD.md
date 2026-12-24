# tch-feed-keyring build

The keyring ships the feed key (`etc/opkg/keys/`), `/etc/tch-feed/opkg.conf`, the `tch-opkg` wrapper and `usign`:
the stock 20.3.c firmware has no `usign`, which the stock `opkg-key` and opkg's signature check need. Only `usign` is
built; the key and the scripts are files of this tree.
The key is the release key `efafe891a5e99fe9`. For a test feed, put the test key and the feed's address into a copy of
this directory: `scripts/check-release.py` refuses a keyring with any other key.

- Source: OpenWrt's usign at commit `c4c72b1b07945ee192361dc751291a7c98d6adcd` (2025-10-03, upstream `master` on
  22 Nov 2026): ISC (Felix Fietkau: `main.c`, `base64.c`, `sha512.c`; `base64.c` also carries BIND's Internet
  Software Consortium and IBM notices), the ed25519 files public domain (Daniel Beer); all of them are in the shipped
  `usign-ISC.txt` (`LICENSES/ISC.txt`). GitHub's archive of the
  commit (the `openwrt/usign` mirror); the script pins the extracted tree (`0f0176d2…`, equal to `git archive` of
  `git.openwrt.org/project/usign.git` at that commit). git.openwrt.org serves no snapshots, so from the origin use
  `git archive --prefix=usign-c4c72b1b07945ee192361dc751291a7c98d6adcd/`. No patches.
- Toolchain: the `arm-linux-musleabi` toolchain of `packages/wireguard-tools/BUILD.md` (musl-cross-make `227df8b`,
  gcc 11.2.0, musl 1.2.3 with the CVE patches, Cortex-A9, soft-float EABI, default PIE).
- Reproducible build (`scripts/build-usign.py`; `scripts/fetch-sources.py fetch --dl DIR` fetches the source):

  ```sh
  wget https://github.com/openwrt/usign/archive/c4c72b1b07945ee192361dc751291a7c98d6adcd.tar.gz \
      -O usign-c4c72b1b07945ee192361dc751291a7c98d6adcd.tar.gz
  scripts/build-wireguard-tools.py toolchain --work /tmp/tc-work --out /tmp/tc --mcm 227df8b*.tar.gz --sources DIR
  scripts/build-usign.py --work /tmp/usign-build --toolchain /tmp/tc \
      --source usign-c4c72b1b07945ee192361dc751291a7c98d6adcd.tar.gz --install
  ```

  Upstream's `CMakeLists.txt` without libubox (so `base64.c` is built in, as in OpenWrt's host build) and with its
  own flags (`-O2 -Wall -Werror --std=gnu99 -g3 -Wmissing-declarations`) plus `-static`, in one compiler call with
  `main.c` first and the other files in alphabetical order, then `strip`. That order is the one of the 10 October
  2026 build that every keyring so far shipped, so the recipe reproduces those bytes; CMake's own order links the
  same objects in another layout (`80eabbc1…`). `-g3` changes only debug sections, which `strip` removes.
- `usign` sha256: `06c881af5a90b54d09e56dd0092213878adc768cc161da81f4b129e80d1e638e`, 54,992 bytes, static PIE (the
  binary in every `tch-feed-keyring` since 2026.10.10). Two builds in different work directories gave the same
  bytes (22 Nov 2026).
- `2026.12.12-1` ships the same files as `2026.11.16-1`; the control file gained `Maintainer` with an address, `Source`
  and `SourceDateEpoch`.
- `2026.12.13-1`: the feed address in `opkg.conf` is final, and the file explains `option no_check_certificate 1`;
  `tch-opkg update` says so when a download fails on a router without CA certificates. `usign` and the key are the same.
- `2026.12.14-1`: `tch-opkg` adds the architectures of the installed packages that `opkg.conf` doesn't list. Without
  that, opkg drops those packages (`arm_cortex-a9_neon`, for example) from its status file at the next installation or
  removal. It also refuses to reinstall the keyring with `--force-reinstall`, which would remove `usign` and the key
  before the new package is verified. The other files are the same.
