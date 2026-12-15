# libopenssl1.1-upgrade build

- Source: the [openssl-1.1.1-continued](https://github.com/JohnsterID/openssl-1.1.1-continued) release `1.1.1zj-jz3`
  (asset `openssl-1.1.1zj-jz3.tar.gz`, sha256 `36c8b469…`, a `git archive` of the signed tag `carry/1.1.1zj-jz3`;
  `SHA256SUMS` signed with the release key). It is OpenSSL's 1.1.1zj plus six carried changes: the alternate
  CVE-2025-69419 fix, unreviewed 1.1.1 backports of the CVE-2026-107496 keygen check (secadv 20261110), of the
  CVE-2026-107493 `PEM_X509_INFO_read_bio()` fix (secadv 20261117) and of the CVE-2026-84786 DANE fix (secadv
  20261124), Amazon Linux 2's backport of the CVE-2026-121482 fix (CPU use with relative CRL distribution points;
  secadv 20261124 calls 1.1.1 not affected, 1.1.1zj is), and the musl `armcap.c` fix (no effect on this glibc
  build). 1.1.1zj replaces the 1.1.1zi-jz3 backports of the five 29 Sep CVEs with OpenSSL's own code; the 1.1.1 ABI
  is unchanged. OpenWrt's 1.1.1w patch set (openwrt-22.03 `f6fa7b5d`, 13 patches) is applied.
- Configuration recovered from the stock `libopenssl1.1 1.1.1g-2`: `linux-arm-openwrt`, `no-srp no-dtls no-ec2m …`,
  `--with-rand-seed=devrandom`, ChaCha20 preferred, small footprint (the options are in the script).
- Toolchain: Ubuntu 18.04's `arm-linux-gnueabi` gcc 7.5.0, binutils 2.30, glibc 2.27 (the stock userland's gcc and
  glibc), in a network-less container pinned by digest; the 29 `.deb` files are pinned in `inputs.sha256`.
- Reproducible build (Docker):

  ```sh
  scripts/build-openssl-shared.sh fetch --cache /tmp/ossl-cache
  scripts/build-openssl-shared.sh build --cache /tmp/ossl-cache --work /tmp/ossl-work --out /tmp/ossl-out --install
  ```

  `libcrypto.so.1.1` `077a3ff630dcfec518c1f1a636c21139db4d539147bd00f08c88547ca88f9fd8`
  (1,745,076 bytes; jz2's was `bae2e5e7…`, the same size), `libssl.so.1.1`
  `d52c8032b26d44463ac84dc61bdefd0c9822bcc8b028dc318be9932d2de2ccca`
  (385,888 bytes; byte-identical to jz1's and jz2's: no fix since touches libssl). Two builds in different work
  directories gave the same stripped bytes.
- ABI against the stock pair (MR21.1 `811844e5…`/`739f13b2…` and DJA0231 MR22.1 `88c3bf13…`, whose libcrypto
  differs from MR21.1's only in its "built on" date): SONAMEs, every version node and export kept, four exports
  added under `OPENSSL_1_1_1h`, no object size change, glibc needs up to `GLIBC_2.17` (stock libc: 2.27), libgcc
  linked statically. All 1,504 symbols the 56 stock consumers import resolve to the same symbol and version.
- Package (`SOURCE_DATE_EPOCH=1796688000`): `scripts/licence-notices.py write --dl DL --package libopenssl1.1-upgrade`, then
  `scripts/ipkg-build.py packages/libopenssl1.1-upgrade OUT`.
- Offline test: `tests/libopenssl1.1-upgrade/run.py --rootfs MR21.1-ROOTFS [--rootfs22 MR22.1-ROOTFS]`.

## Design

- **Bind mount at boot.** `/etc/init.d/libopenssl1.1-upgrade` (S00, before any consumer) bind-mounts the pair over
  `/usr/lib/libcrypto.so.1.1` and `/usr/lib/libssl.so.1.1`, libcrypto first. The firmware's files are never written,
  so a reboot or power cut leaves either the stock pair or both binds. Binding under running consumers would mix
  pairs across processes, so install and upgrade take effect at the next reboot. A repackaged `libopenssl1.1` (an
  opkg upgrade of the stock package) would overwrite the stock files on the overlay with no way back to them.
- **Removal** unmounts lazily (libssl first) and restarts nginx; long-running consumers (hostapd, Transformer,
  cwmpd, …) keep the pair they mapped until they restart or the router reboots. Transformer is never restarted by
  the package (a restart can race `watchdog-tch` and reboot).
- **Fail-safe.** A pending mark on flash before binding; a detached check confirms after 300 s once nginx maps the new
  libssl and completes a TLS handshake on 127.0.0.1:443, or unbinds and restarts nginx on the stock pair at the end
  of a 600 s window. A boot that ends before the check (a crashing consumer reboots these routers) counts as failed;
  after one (`max_failed`), the stock pair stays until `/etc/init.d/libopenssl1.1-upgrade reset`.
- **1.1.1zj-jz3-1**: the libraries of the 1.1.1zj-jz3 release; scripts as in jz2-1 apart from the version text and the
  libcrypto pin.
- **1.1.1zj-jz2-1**: the libraries of the 1.1.1zj-jz2 release; the scripts are those of 1.1.1zj-jz1-5 apart from
  the version text and the libcrypto pin.
- **1.1.1zj-jz1-5** (same libraries, scripts only; the 22 Nov 2026 review's O1-O5 and X1):
  - `revert` lasts across boots and upgrades of the package (`/etc/libopenssl1.1-upgrade/reverted`) until `apply`,
    which binds again at the next boot;
  - `start` (`restart`, `reload`) while the pair is bound returns at once: it used to count the healthy boot as failed
    and drop its pending mark;
  - the pending mark and the failed count are read back; a boot that can't write them doesn't bind;
  - a soak (`soak`, an hour after the bind; the check stays until then): a bound boot that ended in a crash or
    watchdog reboot within it counts as failed, also after its confirmation, and only a boot that stays healthy that
    long clears the count (a confirmation doesn't). At S00 (before S11warmboot) the reason is still in
    `/proc/prozone/reboot` (1 CRASH, 13 WATCHDOG; PWR with a kernel panic record, read through a copy because the
    proc file reports no size). Any process's crash in the soak counts; after it, none, so a crash loop slower than an hour isn't seen. The window closes at `soak` either way; an unhealthy bind keeps its count. `reset` while bound keeps this boot's marks. Not counted: a `watchdog-tch`
    reboot after Transformer exited without a core (recorded as CLI);
  - a stale `check.pid` is signalled only when its command line is the check;
  - the health check looks for the new libssl in nginx's own maps (any process used to pass);
  - removal says that the libraries stay bound until the next reboot when they can't be unmounted.
