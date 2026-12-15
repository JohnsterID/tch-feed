# kmod-crypto-pcrypt build

pcrypt for the stock 20.3.c kernel (4.1.52): an IPsec SA's ESP crypto on both Cortex-A9s. The stock configuration
has `CRYPTO_PCRYPT` and `CRYPTO_USER` off, and `PADATA` (a hidden bool that only `CRYPTO_PCRYPT` selects) unset, so no
image has them; nothing else in the stock kernel uses padata.

- Sources: `kernel/padata.c`, `crypto/pcrypt.c`, `crypto/crypto_user.c` (with `crypto/internal.h`,
  `include/linux/padata.h`, `include/crypto/pcrypt.h`) of Broadcom's public BSP 5.02L.07p1, plus `patches/`:
  - `0001` the linux-4.4.y v4.4.302 padata, which carries the upstream fixes 4.1 lacks (`padata_do_serial` on the
    job's own CPU, the reorder work instead of the timer with the `smp_mb()` pairing, refcount-based freeing instead
    of the broken queue flushing, `cpu_index` -1 for unused CPUs), with a private `cpumask_next_wrap()`;
  - `0002` pcrypt backports: the delayed write to `padata->info`, an atomic `tfm_count`, and the module-unload
    order (template unregistered before the padata instances are freed, upstream 07bfd9bdf568);
  - `0003` pcrypt wraps the AEAD *with its IV generator*: 4.1's default generator instance (seqiv, eseqiv, ...)
    copies the name, driver name and priority of the bare "nivaead" AEAD (in 4.1 rfc4106 and rfc4543; `authenc`
    has its own `givencrypt`, so the CBC AEADs were never affected), so `pcrypt_alloc_aead()`'s name lookup
    could return the bare one, whose `givencrypt` 4.1 leaves NULL. Created before any SA (at boot, or after
    `kmod-crypto-gcm` was reloaded), `pcrypt(rfc4106(gcm(aes)))` then jumped to address 0 on the first ESP packet
    (DJA0231, 21 Nov 2026: `PC is at 0x0`, `LR is at pcrypt_aead_givenc+0x18`, "Fatal exception in interrupt", a
    reboot). `crypto_lookup_aead()` returns the generator and creates it when needed.
- Build: `scripts/build-kmod.py crypto-pcrypt --work WORK --install` (after `prepare`). The patched `padata.h` changes
  the padata structures, so the modules are built against their own `include/linux/padata.h` and
  `include/crypto/pcrypt.h` (searched after the padded-header overlay, before the kernel's); the build refuses an
  object that saw the kernel's `padata.h`. `padata.c` gets a `MODULE_LICENSE` file (as a module the kernel would
  otherwise refuse it the GPL-only symbols). Every import is in the stock kernel's export list (padata's own aside).
  The module hashes are pinned: the modules that ran on the DJA0231.
- `pcrypt-inst` (`src/pcrypt-inst.c`, ours): creates, deletes and lists instances through crypto_user
  (`NETLINK_CRYPTO`); the result is read back from `/proc/crypto` (4.1 can answer ENOENT for an instance it did
  create). Static musl, `scripts/build-pcrypt-inst.py` (source and binary pinned, as `build-linkwatch.py`).
- At boot, `/etc/modules.d/30-crypto-pcrypt` loads padata and pcrypt, and `/etc/init.d/pcrypt` (S89, before ipsec's S90)
  creates `pcrypt(NAME)` for each AEAD in `/etc/pcrypt.conf` (conffile; AES-GCM and AES-CBC with HMAC-SHA1 and
  HMAC-SHA256 by default). A pcrypt instance has the inner priority + 100, so SAs created afterwards use it. A new
  install loads, enables and starts it; removal deletes the instances and unloads the modules (one an SA uses stays
  until the next boot). `preinst` checks the kernel pin, as the other kmods since `kmod-ipsec-modes`. crypto_user
  is loaded only while instances are created or deleted (its unprivileged report path had CVE-2019-19062).
  `pcrypt-inst` refuses a `pcrypt(...)` name (pcrypt over pcrypt shares the padata instances and can deadlock).
- Known and not fixed (I): with the 4.4.302 padata, changing the padata CPU masks or CPU hotplug during traffic can
  free a `parallel_data` whose reorder work is still queued (fixed upstream in 2025); the routers don't hotplug
  CPUs, and the package never changes the masks.
- Measured on a DJA0231 (one tunnel, NAT-T, forwarded, Mbit/s each way): AES-GCM 28/27 stock, 72/46 with pcrypt;
  AES-CBC+HMAC-SHA1 38/35 stock, 84/55 with pcrypt. With RPS on the WAN/LAN ports as well (a router-wide setting this
  package does not make): 74/67 and 96/54.

`2026.12.14-1` ships the same modules as `2026.11.21-1`; `preinst` and `postinst` now keep the kernel from running `modprobe` while opkg unpacks
([why](../../docs/building.md#installing-kernel-modules-on-a-running-router)).
