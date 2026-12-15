# kmod-crypto-gcm build

AES-GCM for the stock 20.3.c kernel (4.1.52): `gf128mul`, `ghash-generic`, `ctr` and `gcm`. The stock configuration
has `CONFIG_CRYPTO_{GF128MUL,GHASH,CTR,GCM}=m`, but no 20.3.c image ships them, so the kernel has no
`rfc4106(gcm(aes))`, the ESP cipher of strongSwan's default proposals and of tch-gui-unhide's IPsec extra (IKEv2).
OpenWrt's name for this set is the same (there split into kmod-crypto-gf128/-ghash/-ctr/-gcm).

- Source: `kernel/linux-4.1/crypto/{gf128mul,ghash-generic,ctr,gcm}.c` (and `crypto/internal.h`) of Broadcom's
  public BSP 5.02L.07p1, unpatched. Licences: the kernel's `COPYING` (GPL-2.0-only; `ctr.c` and `gf128mul.c`
  GPL-2.0-or-later), and `linux-crypto-gcm-NOTICE` with the leading comment of each compiled file, which keeps Dr
  Brian Gladman's notice from `gf128mul.c`, whose terms ask for it in binary copies.
- Build: `scripts/build-kmod.py crypto-gcm --work WORK --install`, one directory (so modpost records
  `ghash-generic`'s dependency on `gf128mul`). The files include neither padded header, so the overlay check
  accepts that (every object is still compiled with the overlay first). Hashes pinned as for kmod-ipsec-modes.
- Depends on the stock `kmod-crypto-seqiv`: 4.1's rfc4106 uses the `seqiv` IV generator.
- Generic C only: `ctr(aes-generic)` and `ghash-generic` (the Cortex-A9 has no crypto extensions, and the stock
  kernel has VFP/NEON off). Measured on a DJA0231, 21 Nov 2026 (one flow, NAT-T, forwarded): 28/27 Mbit/s with the
  stock settings. `packet-steering` (RPS), `kmod-crypto-arm-asm` and `kmod-crypto-pcrypt` make it faster.
- Install, removal, `preinst` kernel check and tests: as kmod-ipsec-modes (`/etc/modules.d/09-crypto-gcm`).

`2026.12.14-1` ships the same modules as `2026.11.21-1`; `preinst` and `postinst` now keep the kernel from running `modprobe` while opkg unpacks
([why](../../docs/building.md#installing-kernel-modules-on-a-running-router)).
