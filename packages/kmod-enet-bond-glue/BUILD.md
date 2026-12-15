# kmod-enet-bond-glue build

`enet_bond_glue.ko` v2.6.1: the SF2 trunk, port isolation, optional Runner bond object and bcmFun 34 that the stock
`bcm_enet.ko` (built without `CONFIG_BCM_KERNEL_BONDING`) can't do for a bond of LAN ports. The source and its
description are `src/enet_bond_glue.c` (ours, GPL-2.0-only).

- Built with `-DCONFIG_BCM_KERNEL_BONDING=1`, so `net/bonding.h` and `net/bond_3ad.h` give `bonding.ko`'s layouts,
  against the stock kernel configuration and the padded-header overlay. The module file is not committed.

  ```sh
  scripts/build-kmod.py prepare --work /tmp/kbuild --bsp bcmopen-SPHINX-*.tar.gz
  scripts/build-kmod.py enet-bond-glue --work /tmp/kbuild --install
  scripts/licence-notices.py write --package kmod-enet-bond-glue
  ```

- Module sha256: `171bf151d4504540a8067c533c5890e5971182d4217d1c0c70ca1266ef642a4e`. Two builds from different work
  directories gave the same bytes.
- **v2.6.1** differs from v2.6 in one table: it also accepts the `bonding.ko` of `kmod-bonding-bcm` 2026.11.20-2
  (srcversion `F74D4B9ACEDBA3780B83EDE`, independent control). The glue reads bonding's per-slave state only from a
  build it knows; with another build it follows carrier only. A member that collects without distributing is in
  bonding's backup state with the actor's Distributing bit clear, so the existing rule keeps it out of the trunk
  map. With independent control bonding itself waits for the partner's Collecting bit, so the glue's own wait
  for it (below) is already satisfied when a member joins.
- **v2.6, flow cache flush (`flush=1`, the default):** a learnt flow, and its Runner entry, keeps the egress member
  bonding chose when the flow was learnt, and the flow cache flushes only on device, ARP and bridge-FDB events. In an
  LACP outage carrier stays up, so the flows of a member that stopped distributing stayed on it and the partner,
  no longer collecting there, discarded them: on a DJA0231 at 940 Mbit/s (18 Nov 2026) the TCP flows on that
  member stopped for the whole outage (10 s) and took about 17 s more to get their share back. When a member
  returned, flows that had moved off it stayed where they were. After each change of a bond's SF2 map, v2.6 flushes
  the flows through that bond, so each flow re-learns on its next packet through bonding's current choice of member.
  Each flush waits until bonding's own transmit array (rebuilt by deferred work after the state change the glue
  reads) agrees with the map, or flows would re-learn onto the old choice; after an 802.3ad member joins, it also
  waits until the partner reports Collecting on it; at most 3 s, then the flush is made anyway (logged). The
  Collecting wait matters because Linux 802.3ad starts distributing once the partner reports Sync and ignores its
  Collecting bit, so for a fraction of a second the partner can still discard there; a flush in that window moved a
  recovered TCP flow back onto the member, it lost a whole burst and stalled about 19 s more (DJA0231, 18 Nov 2026).
  Members that join the map at once (balance-xor) and a member removed from a bond that stays are flushed too. The
  flush holds `blog_lock` (bottom halves off) for one walk of the flow table; the read-only parameter
  `flush_max_us` reports the longest hold.
  The flush is the flow cache's own per-device flush (`fc_npe_flush_dev`, exported by the stock `pktflow.ko`, taken
  by name at run time with `blog_lock` held, as the flow cache's synchronous device-down path does); without
  `pktflow.ko` the glue logs one line and carries on without it. `flush=0` restores v2.5 behaviour.
- **Which `bcm_enet.ko`:** the offsets the glue uses were read from the stock module's machine code. They hold for
  two builds, keyed by sha256:

  | `bcm_enet.ko` sha256 | Firmware | Checked |
  |---|---|---|
  | `a32522fc7b45763cbc6c9a83b81c6467dbadcfa2f1709f858d572e50206dff7d` | 20.3.c MR21.1, the same file on the DJA0230 and the DJA0231 | run on a DJA0231 and on a DJA0230 (one and two connected members) |
  | `25956f1f6c0ed6198689ab03c27acd2e9ef0f795d27bce78ff71a9c00cbb44c1` | DJA0231 20.3.c MR22.1 | the same code rebuilt: all 504 functions identical at the same addresses, six build-path strings differ; run on a DJA0231 (12 December 2026) |

  `preinst` refuses any other `bcm_enet.ko`, `/etc/init.d/lag` checks the hash again before every load, and the
  module's own gates refuse a layout that doesn't look like these.
- `Depends:` the two kernel pins and `kmod-bonding-bcm`.
- Nothing is loaded at install or boot; `/etc/init.d/lag` loads it. `prerm` unloads it when no bond exists and
  refuses the removal while one does.
- `2026.11.21-1` is the same module (v2.6.1); its `preinst` checks the kernel package before the `bcm_enet.ko` hash:
  opkg 2020 installs a dependency named with other local `.ipk` files without checking its own `Depends:` (found with
  tch-feed's IPsec tests, 21 Nov 2026). In an offline root (`-o`) opkg 2020 runs `preinst` only with
  `--force-postinstall`, and it does not set `IPKG_INSTROOT` itself; an image build that runs the scripts sets it
  (OpenWrt's does), and the check then reads the image's status file (observed 21 Nov 2026).
- `2026.11.20-2` is v2.6.1; `2026.11.20-1` (module `c7e0e4b6…`, for the development build of `kmod-bonding-bcm`
  of that version) is not in the feed. `2026.11.18-4` (module `965d15dd…`) is v2.6. `2026.11.18-1` (v2.5, module `5e91650f…`, no flush) was the first version built here.
  `2026.11.18-2` (module `ce077639…`, flush without the waits) and `2026.11.18-3` (`3dad1e6b…`, the Collecting wait
  only) were development builds and are not in the feed. `2026.11.17-1` (other module bytes) and `2026.11.17-2` (no GPL-3 text for the maintainer scripts) were development builds
  and are not in the feed.
- Test: `tests/lag/run.py --rootfs ROOTFS`.

`2026.12.14-1` ships the same module as `2026.11.21-1`; `preinst` and `postinst` now keep the kernel from running `modprobe` while opkg unpacks
([why](../../docs/building.md#installing-kernel-modules-on-a-running-router)).
