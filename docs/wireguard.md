# WireGuard: install, configure, roll back

[tch-feed](../README.md): supported firmware, the keyring and the package list.

WireGuard in the kernel: about 140–165 Mbit/s through the tunnel on a DJA0231, against about
50 Mbit/s for `wireguard-go` with a tuned send buffer. It replaces openwrt-wireguard-go (tch-gui-unhide's
WireGuard extra), which must be removed first.

**Before you start.** 20.3.c MR21.1 (DJA0230 VBNT-V or DJA0231 VCNT-A, `kernel` package `…patch1-1-dd8ba54e…`)
or DJA0231 MR22.1 (`…patch1-1-7ccab18b…`). opkg refuses the module on any other firmware, including 21.4. Check
with `opkg list-installed kernel`. The module was run on both firmwares (MR22.1 on a DJA0231, 12 December 2026: about
105 Mbit/s of IPv6 and 108–159 Mbit/s of IPv4 TCP through the tunnel, also after a reboot) and on a DJA0230 (14 December
2026: 130–140 Mbit/s each way).

1. **Keyring** (once): [see the README](../README.md#the-keyring-once).

2. **If openwrt-wireguard-go is installed**, bring its interfaces down and remove it (`ifdown wg0; opkg remove
   wireguard-go`). Otherwise opkg refuses the bundle: `The following packages conflict with
   netifd-proto-wireguard: wireguard-go`. Your `wg0` and `wireguard_wg0` sections stay and work with the new
   handler. tch-gui-unhide's WireGuard extra (up to its 2026.12.12 pre-release) only knows wireguard-go, so the next
   `tch-gui-unhide` run takes its removal path: it removes the WireGuard card and modal, the `Allow-WireGuard`
   rule (`firewall.wg0`), the peer-access include (`firewall.wg0_peers`) and `wg0` from the LAN zone. `wg0` and
   its peers stay, so the interface stays up but passes no traffic. Recreate the firewall part under other
   section names, as in step 4 (`wgz`, `wgfwd`, `wgin`): the extra never touches those, so they survive later
   runs. Without the extra installed before, the extra just reports "SKIPPED - WireGuard not found".

   A version of the extra that accepts the kernel module (its line in tch-gui-unhide's `extras/README.md` says so)
   works with this feed: install the packages (step 3), run the tch-gui-unhide installer again, reboot, and the WireGuard
   card is back. The installer reports "Adding WireGuard support (kernel module)". Steps 4 and 5 are for a router
   without the card.

   Don't install `wireguard-go` again beside these packages. opkg refuses it, but the GUI's Packages page
   installs with `--force-overwrite`, and then wireguard-go's handler replaces the one from this feed.

3. **Install**: `tch-opkg install netifd-proto-wireguard` pulls `kmod-wireguard` and `wireguard-tools` and loads
   the module. netifd reads protocol handlers only when it starts, so if `postinst` says so, run
   `/etc/init.d/network restart` (it drops connections for a few seconds) or reboot. Until then, `enabled 0` on a
   running interface (the GUI's switch for the WireGuard server too) doesn't take the tunnel down, and connected peers keep their access.

4. **Configure** (a server with one peer; OpenWrt's schema):

   ```sh
   uci set network.wg0=interface
   uci set network.wg0.proto=wireguard
   uci set network.wg0.private_key=generate     # generated and committed on the first ifup
   uci set network.wg0.listen_port=51820
   uci add_list network.wg0.addresses=10.99.0.1/24
   uci set network.phone=wireguard_wg0
   uci set network.phone.public_key='<peer public key>'
   uci add_list network.phone.allowed_ips=10.99.0.2/32
   uci set network.phone.route_allowed_ips=1
   uci set network.phone.persistent_keepalive=25
   uci set firewall.wgz=zone
   uci set firewall.wgz.name=wgz
   uci add_list firewall.wgz.network=wg0
   uci set firewall.wgz.input=ACCEPT; uci set firewall.wgz.output=ACCEPT; uci set firewall.wgz.forward=ACCEPT
   uci set firewall.wgfwd=forwarding; uci set firewall.wgfwd.src=wgz; uci set firewall.wgfwd.dest=lan
   uci set firewall.wgin=rule; uci set firewall.wgin.src=wan; uci set firewall.wgin.proto=udp
   uci set firewall.wgin.dest_port=51820; uci set firewall.wgin.target=ACCEPT
   uci commit network; uci commit firewall
   /etc/init.d/firewall reload; ifup wg0
   wg show wg0 public-key                       # give this to the peer
   ```

   `wg show` lists peers and handshakes; `ifstatus wg0` shows netifd's view. A missing key gives
   `MISSING_PRIVATE_KEY`, a module that won't load `NO_DEVICE` (see `logread`).

   A peer you connect out to gets `endpoint_host` (an address or a name) and `endpoint_port` (default 51820).
   A name that doesn't resolve when `wg0` comes up (at boot before WAN/DNS, or a dynamic DNS name not yet
   published) doesn't hold up or fail the interface, unlike OpenWrt's handler: the peer is added without an
   endpoint (it can still connect in), `logread` says so, and the handler retries the name in the background
   (every 5 s to 60 s, and at once when another interface such as `wan` comes up). Once it resolves, the
   endpoint is set and `wg0` is set up again to add its host route. A name is resolved once per setup; a peer
   whose address changes later is followed only when it connects in, as in OpenWrt without its watchdog.

5. **Optional: send some LAN clients through a VPN, with a kill switch.** The router connects out to a VPN server
   (`vpn`, the provider's values in `<>`). Only the listed LAN addresses use it, and with the tunnel down their
   traffic stops instead of leaving on the WAN. Everything else keeps the normal internet route. Before you start:
   - **IPv6.** The tunnel carries IPv4 only. With IPv6 on your LAN these clients would still reach IPv6 sites over
     the WAN, so each client also gets a firewall rule that rejects its IPv6 to the WAN. It matches the client's MAC
     address, because an IPv6 client uses several addresses that change. A new IPv6 connection is refused at once,
     so dual-stack apps can use IPv4 (the tunnel); IPv6-only sites become unreachable for these clients. Check that
     every WAN-side network (`wan6`, and a mobile backup if you have one) is in the `wan` zone: the rule covers only
     that zone. IPv6 to the client from outside (pinholes, port opens) is not blocked by it.
   - **DNS.** A client that uses the router as its DNS server has its lookups sent out of the WAN by the router
     (in plaintext, tunnel up or down). Set the client's DNS servers, IPv4 and IPv6 (a client also learns an IPv6
     one from the router), to one reached through the tunnel (the provider's, or a public one). Its queries then
     follow the same rule as the rest of its traffic. tch-gui-unhide's DNS hijacking redirects DNS to the router
     even then; turn it off for these clients' sake.
   - Give each client a fixed DHCP address. A client that changes its address (a new or random MAC) no longer
     matches and uses the WAN.

   The example client is `192.168.1.50` (`vpn_c1`). Each client needs its own four sections (two `rule`s in
   `network`, two `rule`s in `firewall`, the second with its MAC address) and its address in the hook's list.

   ```sh
   uci set network.vpn=interface
   uci set network.vpn.proto=wireguard
   uci set network.vpn.private_key='<your private key>'
   uci add_list network.vpn.addresses='<your tunnel address>/32'
   uci set network.vpn.ip4table=150             # the tunnel's routes go to table 150, not the main table
   uci set network.vpnsrv=wireguard_vpn
   uci set network.vpnsrv.public_key='<server public key>'
   uci set network.vpnsrv.endpoint_host='<server>'; uci set network.vpnsrv.endpoint_port='<port>'
   uci add_list network.vpnsrv.allowed_ips=0.0.0.0/0
   uci set network.vpnsrv.route_allowed_ips=1
   uci set network.vpnsrv.persistent_keepalive=25
   uci set network.vpn_c1=rule                  # per client: through the tunnel ...
   uci set network.vpn_c1.src=192.168.1.50/32; uci set network.vpn_c1.lookup=150; uci set network.vpn_c1.priority=100
   uci set network.vpn_c1ks=rule                # ... or nowhere (the kill switch) ...
   uci set network.vpn_c1ks.src=192.168.1.50/32; uci set network.vpn_c1ks.action=unreachable
   uci set network.vpn_c1ks.priority=101
   uci set firewall.vpn_c1fw=rule               # ... and never to the WAN, in the firewall too
   uci set firewall.vpn_c1fw.name=vpn-c1-kill-switch; uci set firewall.vpn_c1fw.src=lan; uci set firewall.vpn_c1fw.dest=wan
   uci set firewall.vpn_c1fw.src_ip=192.168.1.50; uci set firewall.vpn_c1fw.family=ipv4; uci set firewall.vpn_c1fw.proto=all
   uci set firewall.vpn_c1fw.target=REJECT
   uci set firewall.vpn_c1fw6=rule              # ... and no IPv6 to the WAN (by MAC: its IPv6 addresses change)
   uci set firewall.vpn_c1fw6.name=vpn-c1-kill-switch-v6; uci set firewall.vpn_c1fw6.src=lan; uci set firewall.vpn_c1fw6.dest=wan
   uci set firewall.vpn_c1fw6.src_mac='<client MAC>'; uci set firewall.vpn_c1fw6.family=ipv6; uci set firewall.vpn_c1fw6.proto=all
   uci set firewall.vpn_c1fw6.target=REJECT
   uci set firewall.vpnz=zone; uci set firewall.vpnz.name=vpnz; uci add_list firewall.vpnz.network=vpn
   uci set firewall.vpnz.input=REJECT; uci set firewall.vpnz.output=ACCEPT; uci set firewall.vpnz.forward=REJECT
   uci set firewall.vpnz.masq=1; uci set firewall.vpnz.mtu_fix=1
   uci set firewall.vpnfwd=forwarding; uci set firewall.vpnfwd.src=lan; uci set firewall.vpnfwd.dest=vpnz
   uci commit network; uci commit firewall
   cat > /etc/hotplug.d/iface/96-vpn-policy <<'EOF'
   #!/bin/sh
   # After 20-firewall: drop the VPN clients' flows made before the VPN zone's NAT existed, and the flow cache.
   [ "$ACTION" = ifup ] && [ "$INTERFACE" = vpn ] || exit 0
   for s in 192.168.1.50; do conntrack -D -s "$s" >/dev/null 2>&1; done
   fcctl flush >/dev/null 2>&1
   EOF
   /etc/init.d/network reload; /etc/init.d/firewall reload; ifup vpn
   for a in <each IPv6 address of the client>; do conntrack -D -f ipv6 -s "$a"; done   # ip -6 neigh | grep -i '<client MAC>'
   fcctl flush                                  # its IPv6 connections that were already open would keep leaking
   ```

   `ip rule` should list both rules; `ip route get 1.1.1.1 from 192.168.1.50 iif br-lan` gives `dev vpn` with the
   tunnel up and `Network is unreachable` with it down.
   - **Why the firewall rule too.** On every `network reload` (any network change, from the GUI too), netifd deletes
     and re-adds each rule. With the tunnel down, a packet sent at that moment can leave on the WAN, and the
     router's flow cache then keeps that connection on the WAN. The firewall rule rejects it instead.
   - **Why the hook.** At boot a client's first packets can be tracked before the VPN zone's NAT exists. A
     connection that never pauses then stays broken (inside the tunnel, not on the WAN). The hook drops those
     connections when the tunnel comes up, and empties the flow cache for the whole router (it refills at once).
   - **Adding a client later:** add its four sections and its address in the hook (`for s in 192.168.1.50
     192.168.1.51; …`), commit, reload as above, then run `fcctl flush; conntrack -D -s <client>` once, and
     `conntrack -D -f ipv6 -s <address>` for each of its IPv6 addresses (`ip -6 neigh | grep -i '<client MAC>'`
     lists them). Its open connections would otherwise stay on the WAN, because the flow cache keeps them.
   - Table 150 is free on 20.3.c. Don't use 100: tch-gui-unhide's IPv6 DNS hijacking (`tproxy`) puts a `local`
     route there.
   - These clients' traffic to the router's other networks (a guest network, WireGuard peers from step 4) also
     enters the tunnel, and port forwards to them don't work.
   - Tested on a DJA0231 (MR21.1). None of the client's traffic reached the WAN in plaintext in any of these: the
     tunnel going down mid-stream, a dead server, a WAN down/up, 20 `network reload`s with the tunnel down and the
     client sending about 3,000 packets/s, and two reboots. Each of the three problems above was seen there before its fix:
     - without the firewall rule, one connection leaked (265,508 packets) during the reloads;
     - a connection already on the WAN kept leaking after its rule was added;
     - a boot without the hook left a client stuck.
   - The IPv6 rule was tested on its own on the same router, with IPv6 on its LAN (odhcpd relay mode) and a client
     sending about 1,000 IPv6 packets/s to the WAN side. A stream that was already running kept leaking after the
     rule was added, until `conntrack -D -f ipv6 -s <address>` and then `fcctl flush`; after that none of it reached
     the WAN through 5 firewall reloads and 3 network reloads. A new IPv6 connection is refused at once. With the
     client's IPv6 through the tunnel instead (the example in [IPv6 NAT](ipv6-nat.md)), the rule also held through
     `firewall restart`s and a boot (nothing of the client on the WAN); the reject-only setup was not rebooted. IPv4
     also has the `unreachable` route as a second barrier; IPv6 has it only with the tunnel variant.

   **Roll back step 5** (before removing the packages): `ifdown vpn`; `uci delete` `network.vpn`, `network.vpnsrv`, each
   client's `network.vpn_cN` and `network.vpn_cNks`, `firewall.vpn_cNfw` and `firewall.vpn_cNfw6`, `firewall.vpnz` and
   `firewall.vpnfwd`; `rm /etc/hotplug.d/iface/96-vpn-policy`; `uci commit network; uci commit firewall`;
   `/etc/init.d/network reload; /etc/init.d/firewall restart`. A firewall reload would remove the zone's rules but keep
   its empty chains until the next boot. The listed clients have no internet from the `ifdown` until the reload.

**Roll back** (any time): `ifdown wg0`, then `tch-opkg remove netifd-proto-wireguard kmod-wireguard
wireguard-tools`, and delete the `wg0`, `wireguard_wg0` and firewall sections you added. If you did step 5, roll it back first
(above). Removal refuses while a WireGuard interface exists ("bring them down first"), because without the
handler netifd can't tear it down. On the GUI's Packages page, switch the server and any client off first, then tick
`netifd-proto-wireguard`. The other two packages go with it, unless they were upgraded in the meantime: then tick them too.
`tch-opkg remove tch-feed-keyring` removes the key, `usign`, `tch-opkg` and the feed configuration. Nothing else on
the router is changed by these packages; the module is loaded at boot from `/etc/modules.d/60-wireguard` and gone
once the package is removed and the router rebooted (or after `rmmod wireguard`).

**Upgrades**: `tch-opkg update && tch-opkg upgrade kmod-wireguard wireguard-tools netifd-proto-wireguard`. An
upgrade works with the tunnel up (the stock opkg runs the old package's `prerm upgrade`, which no longer refuses).
If the new module's code differs from the running one, `postinst` says so; the new module is used after a reboot.

**Notes.**
- The flow-cache fix matters: an unpatched WireGuard module on these routers can send LAN-to-tunnel traffic on the
  WAN unencrypted while the flow cache is on. Use this module, not another build.
- `tch-opkg` is the stock opkg with `/etc/tch-feed/opkg.conf` only: it sets `OPKG_CONF_DIR` so that opkg skips
  `/etc/opkg/*.conf` (the stock `distfeeds.conf` and `customfeeds.conf`). Other feeds are neither fetched nor used, and a
  dead or unsigned feed there can't make `tch-opkg update` fail. Plain `opkg` is unchanged.
- The module needs no sysctl changes. (`net.core.wmem_default` tuning is for userspace VPNs such as wireguard-go
  and OpenVPN.)
- Known upstream issues in OpenWrt's handler, for comparison:
  - [openwrt/openwrt#24511](https://github.com/openwrt/openwrt/issues/24511): an endpoint name that doesn't resolve
    at boot holds the interface up. Not the case here (see above).
  - [#12525](https://github.com/openwrt/openwrt/issues/12525): re-resolving an endpoint name whose address changed.
    Not covered here either: a peer is followed only when it connects in.
