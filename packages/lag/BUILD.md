# lag

LAN link aggregation on the stock DJA0230/DJA0231: `bond0` over SF2 LAN ports in `br-lan`, built at boot by
`/etc/init.d/lag` (S99) from `/etc/config/lag`. Nothing is compiled; the modules come from `kmod-bonding-bcm` and
`kmod-enet-bond-glue`. User documentation: `docs/link-aggregation.md`.

- `start` validates the config (mode, members `eth0`..`eth3`, at least two, the bridge), checks `bcm_enet.ko` is a
  supported build (`a32522fc…` or `25956f1f…`), writes the boot guard `/etc/lag.attempt`, loads `bonding.ko
  max_bonds=0 coupled_control=<0|1>` and the glue (`runner_bond`, `track`, `hash`), creates `bond0`, takes each member out of the bridge,
  admin-down, enslaves it, then `brctl addif` `bond0` (the ioctl path, so the BCM bridge notifier fires) and flushes
  the flow cache. The guard is removed 120 s later; a guard left by a crash keeps link aggregation off at the next
  boot (`clear_guard`).
- **Member hand-over to and from netifd.** netifd claimed each member when it built `br-lan` at boot; without a
  hand-over, the first GUI LAN save after boot restarted `lan`, netifd released that claim and took the bond slaves
  admin-down (carrier back after ~3.5 s, LACP rejoin). `start` defers each member with the stock `ubus call
  network.device set_state '{"name":"ethN","defer":true}'` before it enslaves it, `stop` undefers it (netifd adds it
  back to the bridge and owns it again; `brctl addif` only if it didn't), and `05-lag` defers the slaves again after
  a netifd restart. On a DJA0231 (1 Nov 2026) three GUI saves with the hook as `05-lag` left the members up
  (the first save, with the hook as `50-lag`, took them down once; not explained). A `network restart` (26 Oct
  2026) left `bond0` and its members down; the hook raised them and put `bond0` back.
- `/etc/hotplug.d/iface/05-lag`: on `ifup` of the bridge's interface, if `bond0` exists but isn't in the bridge
  (netifd rebuilt it: `network restart`, or a GUI LAN save, whose commitapply runs `network reload` with the changed
  `lan` section), raise the members and `bond0` and put it back. Numbered 05 so it runs before the slower iface
  hooks (back ~2 s after `lan` up, against ~9 s as `50-lag`).
- Only 802.3ad and balance-xor keep routed flows over `bond0` (and `bond0.<vid>`) in the flow cache and Runner; in
  active-backup and balance-rr `bonding.ko` takes each packet off the accelerated path on transmit.
- `stop` puts the members back in the bridge and unloads both modules. `status` shows the bond, the SF2 trunk
  registers and the glue counters.
- Removal keeps an edited `/etc/config/lag` (opkg conffile rule: `uci commit` rewrites it, so even a value set back
  counts as modified).
- Installed disabled (`lag.global.enabled 0`); `postinst` adds the boot links and starts the bond only when enabled.
  `prerm` stops and disables it.
- **`coupled_control`** (`bond0`, 802.3ad only; default 0): given to `bonding.ko` at load (a load-time parameter of
  `kmod-bonding-bcm` 2026.11.20-2). 0 is 802.1AX independent control: a member stops transmitting as soon as the
  partner reports that it no longer collects on it. 1 is coupled control, bonding's behaviour before. A value other
  than 0 or 1 is refused before anything is loaded. When `bonding.ko` is already loaded with the other value (a
  bond made by hand keeps it loaded), or has no such parameter, `start` logs which control the bond uses; with 0
  and `lacp_rate slow` it logs that a lost LACPDU can delay a member by up to 30 s.
- **Add-on `lag-linkwatch`** (its own package, opt-in by installing it): when `/etc/init.d/lag-linkwatch` exists,
  `start` starts it once `bond0` is up, `stop` runs its `stop_wait` (the helper reports up, at its exit, any member
  whose loss it reported) before any member is released, and `status` says whether it runs. Without it nothing
  changes. Added in `2026.11.20-3`.
- `2026.11.20-2` adds `coupled_control`; `2026.11.20-1` (the parameter written through sysfs) was a development
  build and is not in the feed. `2026.11.18-1` is the first version here. `2026.11.17-1` and `2026.11.17-2` were development builds and are not in the feed.
- Test: `tests/lag/run.py --rootfs ROOTFS`. Licence notice: `scripts/licence-notices.py write --package lag`.
