# kmod-crypto-arm-asm build

The kernel's ARM assembler AES, SHA-1 and SHA-256 for the stock 20.3.c kernel (4.1.52): `aes-arm`, `sha1-arm` and
`sha256-arm`; since 2026.11.21-2 also `ghash-arm`, OpenSSL's scalar `ghash-armv4` as a `ghash` shash (see GHASH below).
The stock configuration has no `arch/arm/crypto` option set (`CRYPTO_AES_ARM`, `CRYPTO_SHA1_ARM`, `CRYPTO_SHA256_ARM`),
so the kernel has only the generic C AES (built in) and SHA code. OpenWrt ships the same modules inside its
`kmod-crypto-aes`, `-sha1` and `-sha256` on ARM; those names are stock packages on 20.3.c, so the three are one package
of their own here.

- Source: `kernel/linux-4.1/arch/arm/crypto/{aes-armv4.S,aes_glue.c,aes_glue.h,sha1-armv4-large.S,sha1_glue.c,sha1.h,
  sha256-core.S_shipped,sha256_glue.c,sha256_glue.h}` of Broadcom's public BSP 5.02L.07p1, unpatched
  (`sha256-core.S_shipped` is generated from `sha256-armv4.pl` in the same directory). The NEON glue is not built:
  the stock kernel has VFP and `KERNEL_MODE_NEON` off, so `sha256-arm` builds without `sha256_neon_glue.o` as the
  BSP Makefile has it, and the NEON, bit-sliced and ARMv8 modules are not built. `sha256-core.S` still assembles its
  NEON routine (`sha256_block_data_order_neon`), which nothing references; the build checks that no relocation
  refers to a NEON routine and pins each module's undefined symbols (no `kernel_neon_*`).
- Licences, per file (O = what the files and Linux's history show, I = inference):
  - the glue: the kernel's (`aes_glue.c` has no notice of its own, so the kernel's `COPYING`, GPL-2.0;
    `sha1_glue.c` and `sha256_glue.c` GPL-2.0-or-later) (O);
  - the three `.S` files are Andy Polyakov's code from the OpenSSL project, each "dual licensed under OpenSSL and
    CRYPTOGAMS licenses depending on where you obtain it" (O). `sha256-core.S_shipped` adds "Permission to use
    under GPL terms is granted" (O). For `sha1-armv4-large.S` Linux made the GPLv2 terms explicit after confirming
    with the author (c2e415fe75bb, "crypto: clarify licensing of OpenSSL asm code", 4.18), and the author's
    public CRYPTOGAMS tree has `arm/sha1-armv4-large.pl` (O). `aes-armv4.S` has neither: Linux removed it in 4.11
    (cc477bf64573; the scalar cipher's replacement is 81edb4262975) before the 2018 clarification, and it is not in
    the public CRYPTOGAMS tree (O). Its GPL basis is the CRYPTOGAMS licence its header names, whose alternative
    allows GPL distribution "provided that this notice is retained in full", and Linux's distribution of it under
    the kernel's GPL from 3.7 to 4.10 (I).
  - Shipped: `linux-COPYING`, `linux-crypto-arm-asm-NOTICE` (each compiled file's leading comment, verbatim) and
    `CRYPTOGAMS-LICENSE` (`LICENSES/CRYPTOGAMS.txt`: the licence text from github.com/dot-asm/cryptogams `LICENSE`
    at `be32c8d1`, the author's own copy; that commit is the text's source only, not evidence that these files are
    part of the bundle). This feed relies on that basis for `aes-armv4.S`. The GPL-2.0 alternative, a backport of
    `aes-cipher-core.S` (Ard Biesheuvel; Linux 4.20 and the cache-timing-hardened 5.3), was built and compared (see
    below).
- GHASH (`ghash-arm`, 2026.11.21-2): `crypto/modes/asm/ghash-armv4.pl` and `crypto/perlasm/arm-xlate.pl` from the
  `openssl-1.1.1zj-jz1.tar.gz` release asset (`57facda2…`, the input `strongswan-static` uses and
  `libopenssl1.1-upgrade` used up to 1.1.1zj-jz1-5; both files are identical to OpenSSL_1_1_1w's), run with perl,
  flavour `linux32`, into `ghash-armv4.S` (`be72f83a…`, pinned). `src/ghash-arm/arm_arch.h` stands in for OpenSSL's
  header and sets `__ARM_MAX_ARCH__` to 0, so the NEON routines are not assembled. `src/ghash-arm/ghash-arm-glue.c`
  and `ghash-4bit-table.h` are ours (GPL-2.0-only): the 4.1 `ghash-generic` interface and streaming rules, and the
  256-byte per-key table, written from the GCM definition (entry i = i·H, low 64-bit half first, the layout the
  assembler loads). Driver `ghash-arm`, priority 150 (`ghash-generic` 100). Loading it unregisters the instances
  built on `ghash-generic`, as the AES/SHA modules do for theirs, so the same pcrypt handling covers it.
  - Licence (O): `ghash-armv4.pl` carries the same author's paragraph as `aes-armv4.S`, word for word ("dual licensed
    under OpenSSL and CRYPTOGAMS licenses depending on where you obtain it"); 1.1.1 adds the OpenSSL project's 2016
    licence block above it (OpenSSL 1.0.2u's copy has the bare paragraph). Every substantive change to the file is
    the author's. It is not in the public CRYPTOGAMS tree and Linux never shipped it (Linux's 2018 clarification,
    c2e415fe75bb, covered the files Linux then had). Its GPL basis is the same as `aes-armv4.S`'s: the CRYPTOGAMS
    licence it names, whose alternative allows GPL distribution; this feed relies on that basis for both
    files. Shipped: `openssl-ghash-armv4-NOTICE` (the `.pl`'s leading comment, verbatim; the generated `.S`
    carries no comments) and `openssl-LICENSE` (the licence that header names), next to `CRYPTOGAMS-LICENSE`.
  - Tests: 428/428 GHASH vectors under qemu-arm offline. Measured on a DJA0231 through pcrypt over `aes-asm` (RPS 0):
    AES-256-GCM 80.4/50.3 -> 89.4/53.8 Mbit/s. Two GPL-2.0 C versions of the same 4-bit method measured slower than
    `ghash-generic` (0.87), so only the assembler gains.
- Build: `scripts/build-kmod.py crypto-arm-asm --work WORK --dl DIR --install` (after `prepare`; DIR holds the OpenSSL
  tarball, `fetch-sources.py fetch`), one directory; the files include neither padded header (the overlay check
  accepts that, as for `kmod-crypto-gcm`). Their imports are core crypto and string exports of the kernel image, so
  `depends=` is empty. The hashes are pinned: `7959a405`, `3f4bb603` and `d437705b` are the test builds that ran on
  a DJA0231, reproduced byte for byte by this script, and `ghash-arm` `44abf587` is the same bytes as the build that
  ran on the router (adding it changes none of the other three).
- Priority: `aes-asm` registers at 200, `sha1-asm`, `sha224-asm` and `sha256-asm` at 150, above the generic C (AES 100,
  SHA 0). When a higher-priority cipher or hash registers, the kernel unregisters the template instances built on the
  lower one (`crypto_alg_tested()` -> `crypto_remove_spawns()`), `cbc(aes-generic)`,
  `rfc4106(gcm_base(ctr(aes-generic),...))` and every instance above them, **pcrypt's instances included**; a tfm
  already allocated (an established SA) keeps its algorithm alive and working until it is freed. Unloading a module does
  the same in reverse. So `postinst` and `prerm` read `pcrypt-inst list` (it reads `/proc/crypto` only) before they load
  or unload anything, and when `kmod-crypto-pcrypt` had instances and a module was loaded or unloaded, they run
  `/etc/init.d/pcrypt start`, which creates the instances in `/etc/pcrypt.conf` again (over the assembler code after an
  install, over the generic code after a removal). A pcrypt with no instances (stopped, or never started) is left as it
  is, enabled or not. At boot `/etc/modules.d/09-crypto-arm-asm` loads the modules (kmodloader, boot S10) long before
  `/etc/init.d/pcrypt` (S89) creates its instances, so pcrypt wraps the assembler code from the start.
- Install, removal and upgrade: `postinst` loads the modules (on an upgrade a loaded module stays the old code until
  the next boot, and `postinst` says so); `prerm` unloads those not in use (one an SA uses stays until the next
  boot, and removal goes ahead). `preinst` checks the kernel pin, as the other kmods since `kmod-ipsec-modes`.
- Not only IPsec: every kernel user that allocates `aes`, `sha1` or `sha256` after the modules load gets the
  assembler code. On a DJA0231 booted with the package, `aes-asm` had one user besides IPsec (module refcount 1, no
  SA, no cipher-mode instance in use), so a removal after such a boot leaves `aes-arm` loaded until the next boot (the
  file is gone; the next boot loads nothing of the package). In this kernel configuration the only built-in
  `crypto_alloc_cipher("aes")` caller is TCP Fast Open's key (`net/ipv4/tcp_fastopen.c`, created once per boot and
  never freed; cfg80211, lib80211 and ansi_cprng are off), so that user is most likely it. Before the package, the
  same user held `aes-generic`.
- Measured on a DJA0231 (one tunnel, NAT-T, forwarded, Mbit/s each way): AES-GCM 28.1/26.7 generic, 32.7/31.0 with
  these modules (GHASH stays generic C); AES-CBC+HMAC-SHA1 37.2/35.4 and 44.6/41.2. With `kmod-crypto-pcrypt` (RPS
  0): GCM 71/47 over the generic code, 80-82/50-51 over these; CBC+SHA1 79-81/54-55 and 93-95/57-58.
- Compared with `aes-cipher-core.S`: Linux 4.20's and 5.3's (cache-timing hardened) build unmodified against the
  stock kernel and pass the same 365 known-answer vectors through `/dev/crypto` as the generic C and this package's
  `aes-armv4.S`. Cipher throughput on a DJA0231 (cryptodev, CBC/CTR, 128/256-bit keys, 1504- and 16384-byte
  buffers): 4.20 at 0.88 and 5.3 at 0.86 of `aes-armv4.S` (geometric mean; generic C 0.72). Through pcrypt (RPS 0):
  GCM 80.7/50.1 Mbit/s with `aes-armv4.S`, 79.5/50.2 and 79.0/49.4 with 4.20 and 5.3; CBC+SHA1 93.0/56.6, 90.9/56.5
  and 88.3/56.3. `aes-armv4.S` stays: neither backport is faster on the Cortex-A9; 5.3 would add the cache-timing
  hardening (interrupts off and the tables prefetched per block) for about 5 % on CBC.
- `MODULE_LICENSE("GPL")` is the kernel's value for its GPL-2.0 crypto modules, `ghash-generic` included. Like the
  BSP's AES/SHA assembler, `ghash-armv4.S` has no unwind annotations, so a backtrace taken inside it stops there.
- Tests: `tests/kmod-crypto-arm-asm/run.py` (offline, the firmware's opkg and ash, with and without
  `kmod-crypto-pcrypt`; stateful stand-ins model the kernel's unregistering of pcrypt's instances, and drop only the
  instances each module feeds): 84/84 on the DJA0230 MR21.1, DJA0231 MR21.1 and MR22.1 roots (2026.11.21-2: four
  modules, and the upgrade from 2026.11.21-1, where only `ghash-arm` is loaded and only the GCM instance is created
  again over it); script mutants caught except prerm's offline guard, which opkg 2020 never exercises (it runs no
  prerm for an offline removal). Build errors (a missing tarball member, a perl failure) end in a `build-kmod:`
  message; `ghash-arm` is checked for any assembled NEON routine, and the table header refuses a big-endian build.

`2026.12.14-1` ships the same modules as `2026.11.21-2`; `preinst` and `postinst` now keep the kernel from running
`modprobe` while opkg unpacks ([why](../../docs/building.md#installing-kernel-modules-on-a-running-router)).
