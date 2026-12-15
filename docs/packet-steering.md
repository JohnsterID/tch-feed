# Packet steering: install, check, roll back

[tch-feed](../README.md): supported firmware, the keyring and the package list.

The stock Ethernet and xDSL drivers receive in one kernel thread each (`bcmsw_rx`, `bcmxtm_rx`), which the stock
`/etc/init.d/brcm_kthrd_prios` pins to CPU0. Traffic the Runner and the flow cache don't forward then crosses the
whole network stack on CPU0. `packet-steering` sets receive packet steering (`rps_cpus`) on `eth0`–`eth4`, `ptm0` and
the ATM netdev to every online CPU except the RX thread's, which is CPU1 on these routers.

Measured on a DJA0231 (MR21.1, 21–22 November 2026; Mbit/s, one stream):

| Path | without | with |
|---|---|---|
| IPsec AES-GCM through the router, no pcrypt: client to LAN / LAN to client | 28.0 / 26.3 | 41.3 / 37.0 |
| the same with `kmod-crypto-pcrypt` and `kmod-crypto-arm-asm`: LAN to client | 53.1 | 78.8 |
| that, with 5 GHz Wi-Fi at ~580 Mbit/s at the same time: IPsec / Wi-Fi | 52.0 / 583.8 | 78.7 / 579.6 |
| forwarding with the flow cache off (the CPU path) | 158 / 213 | 207 / 268 |
| Runner-forwarded LAN–WAN, router-terminated TCP, bridged Wi-Fi | unchanged | unchanged |
| kernel WireGuard, LAN to client | 134.2 | 130.8 (−2.5 to −6 %) |
| UDP into one program on the router at 300 Mbit/s: loss | 5.7 % | 20 % |
| OpenVPN 2.6 server on the router (ChaCha20-Poly1305 / AES-256-GCM, 1 MB send buffer), WAN to LAN | 78.9 / 51.6 | 67.1 / 45.8 (−15 / −11 %) |

So it helps IPsec and anything else the router forwards in software, costs kernel WireGuard a few percent one way
and a userspace VPN such as OpenVPN more (its one thread runs on CPU1, where the steered receive work then goes;
pinning it to CPU0 is worse still), and hurts a single program receiving UDP on the router itself at more than
~250 Mbit/s. That's why it's a
separate package and not part of the IPsec packages. It is not the stock `network.globals.packet_steering` option,
which uses every CPU (no gain when a flow lands on the RX thread's CPU) and reaches neither the Ethernet ports nor
the xDSL netdevs.

1. **Install**: `tch-opkg install packet-steering`. It starts at once and at every boot (S20, after the stock S19
   pinning), and prints the masks and each port's value (`/etc/init.d/packet-steering status`).
2. **Configure** (optional, `/etc/config/packet_steering`, then `/etc/init.d/packet-steering restart`):
   `option enabled '0'` turns it off without removing it; `option mask` takes a hex CPU mask instead of `auto`;
   `list device 'eth[0-3]'` limits it to the LAN ports, which is slightly faster for IPsec with pcrypt.
3. **Check**: `cat /sys/class/net/eth4/queues/rx-0/rps_cpus` shows `2`; `logread | grep packet-steering` shows what
   it set and anything it left alone (for example, if the RX thread was not pinned).

**Roll back**: `/etc/init.d/packet-steering stop` writes back the values it found, except where something else has
changed a value since; `tch-opkg remove packet-steering` does the same and removes the boot link. Tested on a
DJA0231 with MR21.1 and MR22.1. On a DJA0230 with MR21.1 too, with a reboot (14 December 2026).
