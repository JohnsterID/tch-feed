# LAN link aggregation: install, configure, roll back

[tch-feed](../README.md): supported firmware, the keyring and the package list.

`lag` bonds two or more of the four LAN ports into `bond0` inside the LAN bridge, towards a NAS, a switch or a PC
with a bonded pair. The stock firmware has no bonding driver, so the package brings its own (`kmod-bonding-bcm`) and
a module that sets up the switch for the bond (`kmod-enet-bond-glue`). In `802.3ad` and `balance-xor` mode, routed
flows over the bond stay hardware-accelerated. One flow still uses one port, so a single transfer tops out at
1 Gbit/s; the gain is for several flows at once.

**Before you start.** 20.3.c MR21.1 (DJA0230 or DJA0231) or DJA0231 MR22.1, and the
[keyring](../README.md#the-keyring-once). The install refuses any other build of the stock Ethernet driver
(`bcm_enet.ko`). Set the other end to the same mode first: LACP active for `802.3ad`, a static group for
`balance-xor`. The LAN ports are `eth0`..`eth3`; to see which socket is which, plug in one cable and read
`/sys/class/net/ethN/carrier`.

1. **Install**: `tch-opkg install lag` (it pulls in both modules). Nothing is loaded and nothing changes yet
   (`lag.global.enabled` is 0).
2. **Configure** `/etc/config/lag`:

   ```
   config global 'global'
           option enabled '1'

   config bond 'bond0'
           option bridge 'br-lan'
           option mode '802.3ad'            # or balance-xor (static LAG), active-backup, balance-rr
           option lacp_rate 'fast'
           option coupled_control '0'       # 802.3ad: 0 independent control (default), 1 coupled control
           option xmit_hash_policy 'layer3+4'
           list member 'eth1'
           list member 'eth2'
   ```

   - Only `802.3ad` and `balance-xor` keep routed flows on the accelerated path; `active-backup` and `balance-rr`
     carry their traffic in the Linux stack.
   - Keep `lacp_rate 'fast'`: at the slow rate one lost LACPDU can hold back a member for up to 30 s.
   - With `coupled_control '0'` a member stops sending as soon as the partner reports that it no longer receives on
     it, so the flows on that member move to the others within about a second instead of stalling until the LACP
     timeout. If the bond comes up but passes no traffic, the partner doesn't report this correctly: set
     `coupled_control '1'`.
   - `global.runner_bond '1'` also creates the Runner's own bond object. The default, 0, sets up the switch trunk
     only; both spread flows over the members.
3. **Start**: `uci commit lag; /etc/init.d/lag start`, then `/etc/init.d/lag status` (the bond, the switch trunk and
   the module's counters). The member ports leave the bridge for a moment while they join the bond, so don't run
   this over a connection through one of them. From then on the bond is built at every boot.
4. **Optional, faster reaction to a pulled cable**: `tch-opkg install lag-linkwatch`. The stock Ethernet driver
   notices a lost link at its next once-a-second scan; `lag-linkwatch` reads the members' PHYs every 20 ms while
   `bond0` is up and reports a loss within about 30 ms, so fewer packets go into the dead link. `lag` starts and stops
   it with the bond. It costs about 0.5 % of one core; `/etc/init.d/lag status` says whether it runs, and it logs to
   the kernel log (`dmesg | grep linkwatch`).

**Boot guard.** `start` writes `/etc/lag.attempt` before it loads a module and removes it 120 s later. If the router
goes down in between without a clean shutdown (a crash, a watchdog reset, a power loss), the next boot turns it into
`/etc/lag.failed`, and link aggregation stays off (the members are ordinary LAN ports again) until
`/etc/init.d/lag clear_guard`. `/etc/init.d/lag status` says when it is off for this reason. A start that fails
after loading the modules undoes itself and puts the members back in the bridge.

**GUI saves and network restarts.** A LAN save in the GUI and a `network restart` rebuild the bridge without
`bond0`; the package's hotplug hook puts it back a few seconds after the LAN is up.

**Limits.**

- A pulled cable still stops some of the flows on that member for one to three seconds (less with `lag-linkwatch`):
  the packets already sent into the lost link and the sender's TCP retransmission timeout.
- It has not been tested with a managed switch as the LACP partner, only with Linux bonds.

**Roll back** (any time): `/etc/init.d/lag stop` puts the members back in the bridge and unloads both modules.
`tch-opkg remove lag-linkwatch` removes only the add-on; `tch-opkg remove lag-linkwatch lag kmod-enet-bond-glue
kmod-bonding-bcm` removes everything. An edited `/etc/config/lag` stays, as opkg keeps changed configuration files.

**Upgrades** of `lag` keep a running bond and never start one; with `bond0` not running, start it by hand or reboot.
