# LAN link aggregation: install, configure, roll back

[tch-feed](../README.md): supported firmware, the keyring and the package list.

`lag` bonds two or more of the four LAN ports (Linux names `eth0`..`eth3`; to see which socket is which, plug one
cable and read `/sys/class/net/ethN/carrier`) into `bond0` inside the LAN bridge, towards a NAS, a
switch or a PC with a bonded pair. The stock firmware has no bonding driver and its Ethernet driver doesn't know
bonds, so the package brings both parts: `kmod-bonding-bcm` (the driver) and `kmod-enet-bond-glue` (the SF2 switch
trunk, port isolation and flow-cache hooks). Routed flows over the bond stay hardware-accelerated. One flow still
uses one port, so a single transfer tops out at 1 Gbit/s; the gain is for several flows at once.

**Status.** The method ran on a DJA0231 with 20.3.c MR21.1 against a Linux 802.3ad bond (10 October to 1 November
2026): LACP up on both members, routed and NATed TCP flows spread over both (4 to 16 streams, each run limited by
the single 1 Gbit/s WAN path), an LACP outage on one member rejoined within a second, GUI LAN saves and a `network
restart` were survived with the package's hotplug hook, and the bond came back at boot (the same steps, before they were packaged). The packages
in this feed (2026.11.18-1) then ran on the same DJA0231 (18 November 2026): install, start, routed TCP spread over
both members in hardware (about 940 Mbit/s in total, the WAN's limit), an LACP outage rejoined in 0.5–1.4 s, a
member's link down and up, GUI LAN saves and a `network restart`, boot, the boot guard after a forced reboot,
`balance-xor`, and removal. That run found that during an LACP outage the flows learnt on the member that stopped
distributing stayed on it, where the partner discards them (TCP flows stalled for the outage and took about 17 s more
to recover). `kmod-enet-bond-glue` 2026.11.18-4 flushes the bond's flows in the flow cache after each change of the
switch trunk, once bonding itself has moved on and, after a member rejoins, once the partner collects on it; on the same DJA0231 (18 November
2026, routed TCP at 940 Mbit/s) no flow stalled when the router's partner stopped sending LACPDUs, flows spread again
within a second of the rejoin. When the partner instead stopped receiving LACPDUs, flows on that member still
stalled for 4–10 s: Linux bonding (coupled control) keeps sending on a member until its own LACP timeout, although
the partner has stopped collecting there. `kmod-bonding-bcm` 2026.11.20-2 adds 802.1AX independent control (a
backport of mainline's `coupled_control` option), which `lag` selects by default (`coupled_control '0'`): a member
stops transmitting as soon as the partner reports that it no longer collects on it, and goes on receiving. On the
same DJA0231 (20 November 2026, eight routed TCP flows at 940 Mbit/s, the partner's LACPDU receive cut for 12 s) no
flow stalled in five of six rounds and one flow of eight stopped for one second in the sixth (the worst one-second
total was 884–909 Mbit/s), against three to five flows at zero for 8–10 s in each of three rounds with
`coupled_control '1'` on the same packages. A member's link going down still stops some of the flows that were on
it for one to three seconds in either mode. The stock Ethernet driver learns of the loss from a once-a-second scan
of the PHYs, 0–1 s after the PHY (0.01–0.76 s in five measurements; an earlier reading of 1.1–1.5 s compared two
clocks that were a second apart), and bonding and the glue act within 0.1 s of that report. The optional
`lag-linkwatch` reports the loss within about 30 ms (step 7); in twelve 10 s link-down rounds at 940 Mbit/s the
flows were below 1 Mbit/s for 26 one-second intervals in total without it and 15 with it. The rest is the
packets already sent into the lost link and the sender's TCP retransmission timeout. On MR22.1 (same driver
code, rebuilt by the vendor) a DJA0231 ran it too: routed TCP at 940 Mbit/s over both ports, one of them unplugged and
back, a 14 s LACP outage, a network restart, a reboot and the removal (12 December 2026). A DJA0230
(MR21.1, the DJA0231's Ethernet driver file) ran it with one member connected and the other port empty: LACP up with a
Linux partner, a lost link, a restart and the removal, the other LAN ports and the WAN up throughout (13 December
2026). The same day it ran with two connected members: switched TCP at 700 Mbit/s over both, a 12 s LACP outage and
a lost link on one member without the total ever stopping, the router's downloads spread over both, and the removal.
Not run: a managed switch as the LACP partner.
The install refuses any other Ethernet driver build.

1. **Install:** `tch-opkg install lag` pulls both modules. Nothing is loaded and nothing changes yet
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

   Set the other end to the same mode first (LACP active, or a static group for `balance-xor`). Only `802.3ad` and
   `balance-xor` keep routed flows on the accelerated path. `active-backup` ran on the DJA0231 too, with its traffic
   in the Linux stack; `balance-rr` is accepted but has not been run on a router. `global.runner_bond '1'` also creates the Runner bond object (default 0: switch trunk only; both
   spread flows over the members). With `coupled_control '0'` a member transmits only while the partner reports
   Collecting on it: keep `lacp_rate 'fast'` (at the slow rate one lost LACPDU can delay a member by up to 30 s),
   and use `coupled_control '1'` for a partner that reports Sync but never sets its Collecting bit, which would
   otherwise leave the bond up with nothing transmitted.
3. **Start:** `uci commit lag; /etc/init.d/lag start`, then `/etc/init.d/lag status` (the bond, the switch trunk
   registers, the glue's counters). The member ports drop their links to the bridge for a moment while they join
   the bond, so don't run this over a connection through one of them. From then on the bond is built at every boot.
4. **Boot guard:** `start` writes `/etc/lag.attempt` before it loads a module and removes it 120 s later. If the
   router went down in between without a clean shutdown (a crash, a watchdog reset, power loss), the next boot turns it into `/etc/lag.failed` and link aggregation stays off (the
   members are ordinary LAN ports again) at every later boot, start, restart or package upgrade until
   `/etc/init.d/lag clear_guard`. `/etc/init.d/lag status` says when it is off for this reason. A start that fails
   after loading the modules undoes itself and puts the members back in the bridge.
5. A GUI LAN save makes netifd rebuild the bridge without `bond0`; a hotplug hook puts it back, 3.5–8 s after
   the save in the 18 November run (about 2 s after the LAN is up on 1 November). A `network restart` also takes
   the members and `bond0` down; the same hook raises them and puts `bond0` back about 2 s after the LAN is up.
6. **Upgrades** of `lag` keep a running bond and never start one; with `bond0` not running, start it by hand or
   reboot.
7. **Optional, faster reaction to a pulled cable:** `tch-opkg install lag-linkwatch`. While `bond0` is up, a small
   helper reads each member's PHY every 20 ms and tells the Ethernet driver about a lost link at once (the stock
   driver otherwise learns it at its next once-a-second scan); link up is left to the stock path. If it reported a
   loss the stock path never saw (a glitch of a few milliseconds), it reports the link up again 1.5 s after the
   PHY, and also when it stops, so its own reports do not leave a port without carrier. If it crashes between such
   a report and the undo, the port stays without carrier until procd has restarted it (about 6.5 s), and for good
   if it keeps crashing. `lag` starts it with the bond and stops it, waiting for its exit, before it releases the
   members. It costs about 0.5 % of one core and logs to the kernel log (`dmesg | grep linkwatch`; a member it
   refuses is logged there and the others are still watched; `/etc/init.d/lag status` says whether it runs).
   It needs `lag` 2026.11.20-3 or later. It ran on a DJA0231 with MR21.1 (20 November 2026) and
   MR22.1 (12 December 2026), and on a DJA0230 (13 December 2026).

**Roll back** (any time): `/etc/init.d/lag stop` puts the members back in the bridge and unloads both modules;
`tch-opkg remove lag-linkwatch` removes only the add-on; `tch-opkg remove lag-linkwatch lag kmod-enet-bond-glue
kmod-bonding-bcm` removes everything (an edited `/etc/config/lag` stays, as
opkg keeps changed configuration files).
