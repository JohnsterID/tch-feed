# kmod-bonding-bcm build

`bonding.ko` 3.7.1 for the stock 20.3.c kernel (4.1.52) of the DJA0230/DJA0231, which ships no bonding driver.

- Source: `kernel/linux-4.1/drivers/net/bonding` of Broadcom's public BSP 5.02L.07p1 (the tarball
  `scripts/build-kmod.py` pins), GPL-2.0-only, plus `patches/`:
  - `0001-bond_3ad-fast-periodic-while-defaulted.patch`: with `lacp_rate fast`, a port whose partner timed out (RX
    machine DEFAULTED) keeps the fast periodic rate instead of the Partner Admin long timeout (one LACPDU per 30 s).
    Without it, after an LACP outage neither end sends anything until a 30 s timer fires: the rejoin took 23 s and
    26 s in two runs between the router and a Linux bond, against 0-1 s with the patch (DJA0231, 1 Nov 2026).
  - `0002-bond_3ad-independent-control.patch`: 802.1AX independent control for the mux machine, after mainline
    commit `240fd405528b` ("bonding: Add independent control state machine"). Two more mux states, COLLECTING and
    DISTRIBUTING: a port first collects, distributes only while the partner reports Collecting, and stops
    distributing (and keeps collecting) as soon as the partner stops. Coupled control, this driver's behaviour so
    far and still the module's default, ignores the partner's Collecting bit and keeps transmitting into a link
    whose partner stopped collecting until the partner's information times out. Selected by the load-time module
    parameter `coupled_control` (bool, 0444, every bond; mainline has a per-bond option), so no header and no
    structure changes and `enet_bond_glue` reads the same layouts. In COLLECTING the slave is in bonding's backup
    state (left out of the transmit array) with receive open. Two differences from mainline: a COLLECTING port
    delivers what it receives (`slave->inactive` cleared; mainline clears a flag its receive path does not read),
    and COLLECTING is entered in sync only in the active aggregator, as ATTACHED is (mainline sets the actor's Sync
    bit whatever the aggregator, so a port that the selection logic has just moved into another aggregator would
    return to DISTRIBUTING instead of ATTACHED). COLLECTING also re-asserts the backup state on every tick.
  - `0003-bond_3ad-slave-array-update-on-reenable.patch`: when a port that stayed in COLLECTING_DISTRIBUTING is
    enabled again (its aggregator became active after its ports were disabled), request a rebuild of the transmit
    array, as mainline does; without it the port could stay out of the array until the next rebuild.
  - Behaviour to know with `coupled_control=0` (all per the standard): a partner that reports Sync but never
    Collecting gets nothing transmitted while the bond's carrier stays up; with `lacp_rate slow` one lost LACPDU can
    delay a member by up to 30 s; a bond that ran without a partner stops transmitting on a member for a moment when
    a partner appears.
- Built with `-DCONFIG_BCM_KERNEL_BONDING=1` (module only: flow-cache `blog_link`, bcmFun 32/35), the stock kernel
  configuration and the padded-header overlay, like `kmod-wireguard`; `strip --strip-debug`. The module file is not
  committed.

  ```sh
  scripts/build-kmod.py prepare --work /tmp/kbuild --bsp bcmopen-SPHINX-*.tar.gz
  scripts/build-kmod.py bonding --work /tmp/kbuild --install
  scripts/licence-notices.py write --dl DIR_WITH_THE_BSP_TARBALL --package kmod-bonding-bcm
  ```

- Module sha256: `83a28fc46c375f633fe914a81d5bd9ffb701c52391e76b465a2d8b2b3ce215a0`, srcversion
  `F74D4B9ACEDBA3780B83EDE` (one of the three `enet_bond_glue` 2026.11.20-2 accepts). Two builds from different work
  directories gave the same bytes. A source change needs a new pin in `scripts/build-kmod.py` and here, and its
  srcversion in the glue's list.
- Tests of 0002 and 0003 (20 Nov 2026): a user-space model of the patched mux machine (33 checks, four mutants
  caught); the patched driver between two LACP bonds on a 4.1.52 debug kernel in QEMU (lockdep, RCU, atomic-sleep
  and leak checkers; both modes, 87 checks, no finding): with coupled control half of the frames went into the link
  whose partner had stopped collecting, with independent control none did and the member still received; a source
  review, whose findings are in the patch as described above; and two runs on a DJA0231 (MR21.1) against a Linux
  802.3ad bond (`docs/link-aggregation.md`).
- `2026.11.21-1` is the same module (patches 0001 to 0003) and adds a `preinst` that refuses any kernel package but
  the two pins: `Depends:` pins them too, but when several local `.ipk` files are installed in one command, opkg 2020
  installs a dependency named on the same command line without checking its own `Depends:` (found with tch-feed's
  IPsec tests, 21 Nov 2026). In an offline root (`-o`) opkg 2020 runs `preinst` only with `--force-postinstall`, and
  it does not set `IPKG_INSTROOT` itself; an image build that runs the scripts sets it (OpenWrt's does), and the check
  then reads the image's status file (observed 21 Nov 2026).
- `2026.11.20-2` carries patches 0001 to 0003. `2026.11.20-1` (module `c012b105…`, 0002 as first written: the
  parameter writable at run time, Sync set on every COLLECTING entry) was a development build and is not in the
  feed. `2026.11.18-1` (module `820dd48b…`, srcversion `CCE64B4FF849AAB5690AB5D`, patch 0001) was the first version
  here; its code and data equal the module that the link-aggregation tests ran on a DJA0231 in October and on
  1 November 2026.
- `Depends: kernel (= ...dd8ba54e...) | kernel (= ...7ccab18b...)` (MR21.1 on both boards; DJA0231 MR22.1).
- Nothing is loaded at install or boot; `/etc/init.d/lag` (package `lag`) loads it with `max_bonds=0` and
  `coupled_control` from `/etc/config/lag`. `prerm`
  unloads it when no bond exists; with bonds it stays loaded until the next boot.
- Test: `tests/lag/run.py --rootfs ROOTFS` (all three link-aggregation packages; stock opkg and BusyBox, offline).

`2026.12.14-1` ships the same module as `2026.11.21-1`; `preinst` and `postinst` now keep the kernel from running `modprobe` while opkg unpacks
([why](../../docs/building.md#installing-kernel-modules-on-a-running-router)).
