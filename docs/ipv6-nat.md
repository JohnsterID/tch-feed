# IPv6 NAT (NAT66): install, configure, roll back

[tch-feed](../README.md): supported firmware, the keyring and the package list.

Tested on a DJA0231 (MR21.1) with a WireGuard client's IPv6 through the tunnel: the package installed from the
ipk, step 2 run as written, a reboot (all five modules loaded at boot, the NAT rule in place, no client packet on
the WAN during the boot), `firewall restart` with a busy flow (it resumed after about 3 s), and the roll back below.
On MR22.1 (DJA0231, 12 December 2026) the install, step 2, a reboot and the removal were run the same way. On a DJA0230
(12 December 2026, without a reboot) it was installed, a masquerade rule carried a LAN host's IPv6 out of a Wi-Fi uplink, and
it was removed; the router's own IPv6 internet access kept working.

`kmod-ipt-nat6` adds the ip6tables `nat` table that no 20.3.c image has: IPv6 masquerade, SNAT and DNAT (the stock
`ip6tables` and fw3 already know them). Use it for IPv6 through a VPN tunnel that gives the router one IPv6 address
(a WireGuard client, as in step 5 of the [WireGuard guide](wireguard.md), or a commercial VPN): the LAN's IPv6 leaves through the tunnel with
the tunnel's address. It is not for a router behind another router that won't delegate a prefix: there, odhcpd's
relay mode (`ra`, `dhcpv6` and `ndp` set to `relay` on the upstream and the LAN, the upstream as `master`) gives LAN
clients addresses from the upstream's prefix with no NAT at all.

**Before you start.** 20.3.c MR21.1 or DJA0231 MR22.1, and the [keyring](../README.md#the-keyring-once). The tunnel must carry IPv6: an IPv6 address on its interface and an IPv6 route into it.

1. **Install**: `tch-opkg install kmod-ipt-nat6` loads the five modules (at boot too, from
   `/etc/modules.d/ipt-nat6`) and adds the fw3 include `firewall.kmod_ipt_nat6`. Check:
   `cat /proc/net/ip6_tables_names` lists `nat`. Until the next `/etc/init.d/firewall restart` or boot, each
   firewall reload prints 14 harmless `Can't find target '…_rule'` warnings: fw3 creates its custom nat chains
   only at a start, and the table didn't exist at the last one.
2. **Configure** a NAT rule for the zone the traffic leaves through (here `vpnz`, the tunnel's zone; any zone name
   works). The stock fw3 has no `masq6` zone option, so it is a `config nat` section with `family 'ipv6'`:

   ```sh
   uci set firewall.nat6_vpnz=nat
   uci set firewall.nat6_vpnz.name='nat6-vpnz'
   uci set firewall.nat6_vpnz.src='vpnz'
   uci set firewall.nat6_vpnz.family='ipv6'
   uci set firewall.nat6_vpnz.proto='all'
   uci set firewall.nat6_vpnz.target='MASQUERADE'
   uci commit firewall; /etc/init.d/firewall reload
   ip6tables -t nat -S | grep MASQUERADE         # -A zone_vpnz_postrouting ... -j MASQUERADE
   for a in <each IPv6 address of the NATed clients>; do conntrack -D -f ipv6 -s "$a"; done
   fcctl flush                                   # their open connections take the new rule
   ```

   `src` is the egress zone: fw3 puts the rule in that zone's `zone_<zone>_postrouting` chain (checked with
   `fw3 -6 print`). IPv6 connections that were open before the rule keep their old, untranslated path (and the flow
   cache may keep it too) until their conntrack entries go: the last two lines delete only the NATed clients'
   entries, so other LAN devices' routed IPv6 connections aren't disturbed (the WAN zone drops a packet from outside
   that no longer matches an entry). Always give `-f ipv6` with `-s`: the stock conntrack ignores `-f ipv6` on its
   own and would delete the IPv4 entries too. The include deletes all IPv6 entries (`-s ::/0`) after every firewall
   start and restart, which flushes conntrack anyway: a restart rebuilds the IPv6 nat table last, and a busy flow
   can slip through untranslated.

   Example, the client of the WireGuard guide's step 5 with its IPv6 through the tunnel instead of rejected (the configuration that
   was tested; the tunnel server must route the address below back into the tunnel): give the tunnel an IPv6
   address and table (`uci add_list network.vpn.addresses='fd98::2/64'`, `uci set network.vpn.ip6table='150'`),
   add `::/0` to the peer's `allowed_ips`, and add two `rule6` sections for each of the client's IPv6 addresses,
   as step 5 does for IPv4: `src '<address>/128'`, `lookup '150'`, `priority '100'`, and the same source with
   `action 'unreachable'` at `priority '101'` (the kill switch). Keep step 5's IPv6 REJECT rule: it is the
   backstop for the moment of a `network reload`, when netifd deletes and re-adds every rule (one packet was
   caught there in the test). In the step 5 hook, add `conntrack -D -f ipv6 -s <address>` for each address.
   Then step 2 above with `src 'vpn'`. Measured: UDP and TCP translated to the tunnel address, TCP about
   80–108 Mbit/s, ICMPv6 errors (port unreachable, Packet Too Big) back to the client translated; tunnel down:
   unreachable, nothing on the WAN.

**Limits.**
- No ULA to the WAN: the vendor kernel drops forwarded IPv6 with a ULA source or destination on a WAN device
  (Ethernet WAN, PPP, xDSL, mobile) before the firewall, silently. So a ULA LAN can't be NATed onto the WAN; NAT66
  works into a tunnel (a WireGuard interface is not a WAN device) or from global addresses.
- Speed: NATed IPv6 is forwarded by Linux, not the Broadcom flow cache (which can't rewrite IPv6 addresses): about
  80–110 Mbit/s TCP on a DJA0231, against about 255 Mbit/s for routed IPv6, which keeps the flow cache.
- NPTv6: the kernel module `ip6t_NPT` is in the package, but the stock `ip6tables` has no SNPT/DNPT target and fw3
  has no option for it; not tested.
- A client's IPv6 addresses must be listed: a client that changes its address (privacy addresses) or its MAC
  leaves the policy, as in step 5.

**Roll back**: `uci delete firewall.nat6_vpnz; uci commit firewall; /etc/init.d/firewall reload`, then
`tch-opkg remove kmod-ipt-nat6`. Removal deletes the include section (if nothing was committed to the firewall
config since the install, `/etc/config/firewall` is byte for byte what it was) and unloads the modules nothing uses;
`ip6table_nat` and `nf_nat_ipv6` usually stay loaded until the next boot (fw3's nat chains hold them), and it
says so. To unload them without a reboot, empty the IPv6 NAT table just before the removal: `ip6tables -t nat -F;
ip6tables -t nat -X`.

**Upgrades**: loaded modules stay the old version until the next boot.
