# kmod-ipsec-modes build

The six IPsec mode modules `xfrm{4,6}_mode_{transport,tunnel,beet}.ko` for the stock 20.3.c kernel (4.1.52). The
stock configuration has `CONFIG_INET{,6}_XFRM_MODE_{TRANSPORT,TUNNEL,BEET}=m`, but no 20.3.c image ships them, so
every SA install fails with EPROTONOSUPPORT, "Protocol not supported (93)", whatever the IKE daemon (17.2 and 18.1.c
ship them; 20.4 and 21.4 build them in).

- Source: `kernel/linux-4.1/net/ipv4/xfrm4_mode_*.c` and `net/ipv6/xfrm6_mode_*.c` of Broadcom's public BSP
  5.02L.07p1 (the tarball `scripts/build-kmod.py` pins), unpatched, GPL-2.0-only (the kernel's `COPYING`).
- Build: `scripts/build-kmod.py prepare ...` once, then `scripts/build-kmod.py ipsec-modes --work WORK --install`.
  One module directory each, the overlay check and the stock vermagic as for the other modules; no stock module's
  exports are imported (all from the kernel image), so `depends=` is empty.
- Module sha256 (pinned in `build-kmod.py`): the modules that ran on a DJA0231 on 20 Nov 2026, rebuilt byte for
  byte from another work path on 21 Nov.
- Install: `postinst` loads them (boot loads them from `/etc/modules.d/32-ipsec-modes`; on an upgrade a loaded module
  stays the old code until the next boot, and `postinst` says so: the modules have no `srcversion` to compare);
  `prerm` unloads those not in use (one an SA uses stays until the next boot). `preinst` refuses any kernel but the two pins: opkg checks
  `Depends:` for a package it takes from a feed, but when several local `.ipk` files are installed in one command,
  opkg 2020 installs a dependency named on the same command line without checking its own `Depends:` (found with
  `tests/ipsec/run.py`; it applies to every kmod package of this feed installed that way).
- Depends on the stock `kmod-ipsec4` and `kmod-ipsec6` (esp4/esp6, ah, xfrm4/6_tunnel), which every 20.3.c image
  has.
- Tests: `tests/ipsec/run.py` (offline, the firmware's opkg); a DJA0231 run on 21 Nov 2026 (installed from a
  `file://` feed by name, loaded at install and at boot, removed).

`2026.12.14-1` ships the same modules as `2026.11.21-1`; `preinst` and `postinst` now keep the kernel from running `modprobe` while opkg unpacks
([why](../../docs/building.md#installing-kernel-modules-on-a-running-router)).
