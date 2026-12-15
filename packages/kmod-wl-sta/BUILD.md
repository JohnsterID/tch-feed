# kmod-wl-sta build

`wl_sta.ko` adds the Wi-Fi client (station) side that the stock 2.4 GHz `wl.ko` (7.14.170.43) of a DJA0230 on 20.3.c
MR21.1 lacks: Broadcom built that driver for access points only, so it has no join, no supplicant interface and no
station data path. The source is ours (GPL-2.0-only), in `src/`; nothing of the stock driver is copied or shipped.

## Build

```sh
scripts/build-kmod.py prepare --work /tmp/kbuild --bsp bcmopen-SPHINX-*.tar.gz
scripts/build-kmod.py wl-sta --work /tmp/kbuild --install
scripts/licence-notices.py write --dl DL --package kmod-wl-sta
```

- A composite module from the eleven `.c` files and `Kbuild` in `src/`, against the stock kernel configuration with
  the padded headers first (`wl_glue.c` reads `struct sk_buff` and `struct net_device`), like the other kmods. The BSP's
  `shared/opensource/include/bcm963xx` is needed too, for a header that the BSP's `linux/nbuff.h` includes. Nothing is stripped.
- Module sha256: `f44169a79741c240ba4a9676eafaae3632396f7b5c8ea5367c18c913d345e6d9` (`srcversion`
  `D77F19C13F420779B67B28A`, vermagic `4.1.52 SMP preempt mod_unload ARMv7`, no module dependencies). `--install`
  refuses any other bytes.
- `modpost` puts a checksum of the sources, the `srcversion`, into the module. It covers `//` comments and everything
  inside quotes, but not `/* */` comments or white space. `BUILD_BUG_ON` puts line numbers into symbol names. So a
  comment can be reworded without a new module only if it is a `/* */` comment and no line is added or removed; the
  build's pin is the check. `modpost` also skips a source file, without an error, when its compiler command line is
  longer than 4095 characters (a long `--work` path), which changes the `srcversion`: the build refuses such a path.

## How it works

- **Default load (`arm=0`):** look up every stock function it would use by name, report, and stay inert. No network
  device, no call into `wl.ko`, no register access.
- **Join mode** (what `wl-sta-uplink` loads: `arm=1 h1=1 h1b=1 h1b_shared=1 h2=1 ifname= target=`): under the stock
  driver's own lock and with its own functions, a station configuration of our own beside your access point's, a
  receive tap (the driver's monitor network device), and an entry for `target` in the station monitor that the stock
  hostapd has already enabled. `wlsta0` is then the client interface, and `/dev/wl_sta_event` carries the driver events
  that the supplicant of `wpa-supplicant-wl` reads. Joins go to `target` only. Each step checks what it needs first and
  refuses with the reason in the kernel log.
- **Keys:** the module keeps the client link's keys itself and encrypts and decrypts in software. It neither reads nor
  writes your network's keys.
- **A check once a second** that nothing else has taken over what the module set up: a lost hold ends the link and
  no join follows until the module is loaded again (`wl-sta-uplink` does that after a wait).
- **Unload:** leave the access point, then undo every step in reverse. `modinfo wl_sta.ko` describes the parameters;
  the other modes (`probe=`, `h1c=`, `sim=`) are for diagnosis and tests.
- The offsets in the comments and tables are those of one `wl.ko`, sha256
  `8068bdd8e605a5878d9857cb2813693bf8619a2177588876f20c660a1e85636a`. Before it changes anything the module walks the
  live driver's structures read-only and compares what it finds with what this build must have.

## Package

- `Depends:` the MR21.1 kernel. `preinst` checks the installed kernel package and the `wl.ko` hash before anything is
  unpacked, so a refusal leaves the router as it was; `postinst` checks the hash again. The DJA0231 on MR21.1 has the
  same `wl.ko` file, so the package installs there, but that router's radios use another driver and the module
  refuses to bind.
- Never loaded at install or at boot: no `/etc/modules.d` entry. `prerm` refuses the removal while `wl_sta` is loaded.
  An upgrade replaces the file only; the loaded module stays until `wl-sta-uplink` restarts.

## What has run

- A DJA0230 (20.3.c MR21.1) ran earlier builds. The last of them, `b3188205…`, has the same `.text` as this one and ran
  joins with WPA2-PSK + PMF, uploads with `tx_rate`, and loss and return of the access point. The holds of hours ran on
  `aabb2424…` and WPA3-SAE on `2301ceb0…`, two older builds with different code.
- This build, `f44169a7…`, ran on a DJA0230 on 12 December 2026 (about half an hour, two joins with WPA2-PSK, three with WPA3-SAE,
  no kernel error, unloaded without a trace). Compared with `b3188205…` the parameter descriptions, the version string
  and the self-test's network name differ. On a DJA0231 it was loaded in its inert and self-test modes only.
- An access point without protected management frames (PMF off) has not been tried.

Test: `tests/kmod-wl-sta/run.py --rootfs ROOTFS`.

`2026.12.14-1` ships the same module as `2026.12.12-2`; `preinst` and `postinst` now keep the kernel from running `modprobe` while opkg unpacks
([why](../../docs/building.md#installing-kernel-modules-on-a-running-router)).
