# IPsec: install, configure, roll back

[tch-feed](../README.md): supported firmware, the keyring and the package list.

`strongswan-static` is strongSwan 6.2.0 (IKEv2 and IKEv1) for 20.3.c, which ships no IPsec mode modules, no AES-GCM
and no strongSwan; `kmod-ipsec-modes` and `kmod-crypto-gcm` add the missing modules. Here it is set up as a
road-warrior server: clients on the internet connect to the router's WAN address, get an address from a pool and
reach the LAN and the internet through the tunnel. tch-gui-unhide's IPsec extra is not published (it is skipped in
every release) and accepts only OpenWrt's `strongswan-default` 5.6, so this page configures it from the command
line. One AES-GCM tunnel on a DJA0231 carries about 28 Mbit/s with the stock C crypto; with
`kmod-crypto-pcrypt` and `kmod-crypto-arm-asm` about 89 Mbit/s client to LAN and 54 LAN to client, and 79 LAN to
client with `packet-steering` as well. With all three a DJA0230 carried 80 and 93 Mbit/s (14 December 2026).

**Before you start.** 20.3.c MR21.1 or DJA0231 MR22.1, and the [keyring](../README.md#the-keyring-once). The router's WAN must be reachable on UDP 500 and 4500: if it sits behind another router you control,
forward both there; behind a carrier NAT (no public address) it can't be a server. IKE on IPv4 only: charon also
listens on IPv6, but nothing opens the firewall there, so clients must use the IPv4 address. The tunnels themselves
can carry IPv6 too (an IPv6 pool or site-to-site network; see step 3).

1. **Install**: `tch-opkg install strongswan-static` pulls `kmod-ipsec-modes` and `kmod-crypto-gcm` and loads
   their modules (at boot too, from `/etc/modules.d`). The service is enabled and running, with no connection.
   For faster ESP add `tch-opkg install kmod-crypto-pcrypt kmod-crypto-arm-asm` (and see [packet steering](packet-steering.md)).
2. **Configure** (IKEv2 with a pre-shared key; pool `10.99.3.0/24`, which must not overlap the LAN; LAN hosts
   reach the clients through the router, their default gateway). Replace `vpn.example.org` with the DNS name that
   clients connect to; if they connect to an IPv4 address, write it without the `@` (`leftid = 203.0.113.5`). It is
   the server's identity, and Android's built-in client accepts only the server address it was given. `rightdns` is
   the resolver the clients get: a public one (here Quad9; your ISP's works too). The router's own dnsmasq can't serve
   them: it answers only queries that arrive on its LAN interfaces, and a client's decrypted traffic arrives on the
   WAN device (tested: no answer).

   ```sh
   cat > /etc/ipsec.conf <<'CONF'
   config setup

   conn rw
     keyexchange = ikev2
     left = %any
     leftid = @vpn.example.org
     leftauth = psk
     leftsubnet = 0.0.0.0/0
     right = %any
     rightauth = psk
     rightsourceip = 10.99.3.0/24
     rightdns = 9.9.9.9
     ike = aes256gcm16-prfsha384-ecp384-curve25519
     esp = aes256gcm16-ecp384,aes256gcm16
     dpdaction = clear
     dpddelay = 30s
     auto = add
   CONF
   echo ": PSK \"$(head -c 24 /dev/urandom | base64)\"" > /etc/ipsec.secrets
   chmod 600 /etc/ipsec.secrets; cat /etc/ipsec.secrets     # the key for the clients
   /etc/init.d/ipsec reload
   ipsec statusall | grep -A2 '^Connections'               # rw: %any...%any  IKEv2
   ```

   `ike`/`esp` without `!` also accept strongSwan's default proposals, for clients that don't offer AES-GCM: AES-CBC
   with SHA-256 works as it is. The second `esp` proposal is for phones, which offer no Diffie-Hellman group there:
   without it their tunnel falls back from AES-GCM to AES-CBC at the first key change, after about 45 minutes.
   Since 6.2.0 the defaults have no SHA-1. For a client that offers nothing newer (its connection fails with
   `NO_PROPOSAL_CHOSEN`), write the older proposals out, then `/etc/init.d/ipsec reload`:

   ```
     ike = aes256gcm16-prfsha384-ecp384-curve25519,aes256-sha256-modp2048,aes256-sha1-modp2048
     esp = aes256gcm16-ecp384,aes256gcm16,aes256-sha256,aes256-sha1
   ```

   `rightsourceip = %dhcp` (addresses from the LAN's DHCP server) doesn't work on 20.3.c: the router never
   receives its own DHCP broadcast, so its dnsmasq can't answer. Keep a pool.
3. **Firewall**: the package adds the fw3 include `firewall.strongswan_static`, disabled. Turn it on:

   ```sh
   uci set firewall.strongswan_static.enabled=1; uci commit firewall
   /etc/init.d/firewall reload
   iptables -S | grep -c strongswan                         # 21 (15, the guard's 5, and 1 per remote network)
   ip6tables -S | grep -c strongswan                        # 9 (15 with one IPv6 remote network: the guard's 5 + 1 each)
   ```

   It lets IKE (UDP 500), NAT-T (UDP 4500) and ESP in from the WAN zone, accepts what arrives through an SA to the
   router and to any zone and what leaves through one (for IPv6 only what arrives: an IPv6 pool is usually
   reachable from the internet, so the WAN gets no way in to the clients), and keeps tunnel traffic out of the WAN masquerade. A DMZ
   host or a port forward takes neither those three nor the clients' own traffic to the router's WAN address. Clients' traffic to the internet is masqueraded by the stock WAN zone. Any zone that may reach the WAN
   (the LAN, the stock guest networks) can also open connections to the clients. fw3's rule options have no IPsec
   policy match, hence a script. It keeps its rules in its own chains (`strongswan_*`), so a reload never adds a
   second copy. `enabled 0` and a reload take them out of use (the chains stay, unused, until removal).
   Traffic to a remote network that would leave without an SA is rejected: a client pool (`rightsourceip` in
   `/etc/ipsec.conf`) or a site-to-site `rightsubnet`, for example a LAN host still sending to a client or a
   remote site whose SA is down. IPv4 and IPv6 addresses, CIDRs and ranges count (IPv6 ones in ip6tables), from
   conns that aren't passthrough, drop, reject or transport. For safety, a network is left out, with a message at
   the firewall reload, if it is wider than /8 (IPv4) or /32 (IPv6), overlaps one of the router's own networks
   (its LAN, WAN or guest network on the wrong side of a conn, or a directly connected route), is multicast,
   link-local or loopback, or contains a peer's `left`/`right` address. IKE and ESP always pass. Without that, it would go out of the WAN
   in plaintext, and the router's flow cache would keep that path even after the SA is back. This guard
   (`strongswan_pool`) is the one part fw3 keeps across reloads, so it has no gap while fw3 rebuilds its
   rules. It stays after `enabled 0` too, until the package is removed. The include reads the pools at each
   firewall reload, so after changing `/etc/ipsec.conf` or a file it includes (or upgrading) run
   `/etc/init.d/firewall reload` too. It follows `include`, `also=` and `conn %default` as strongSwan does.
   Two limits of the 20.3.c kernel for IPv6 through a tunnel: it drops forwarded IPv6 *from* 2001:db8::/32 and
   2001:10::/28 (documentation and ORCHID space), so a remote site numbered there can't send into the LAN; and it
   drops forwarded ULA traffic (fc00::/7) on WAN devices, so plaintext to a ULA remote network should never leave
   the WAN anyway (seen for routed ULA traffic; not run with IPsec). A guarded remote network is reachable only
   through its SA, from the hosts its `leftsubnet` covers: when an IPv6 `rightsubnet` is a site's public prefix,
   other LAN hosts, the guests and the router itself can't reach that site's public services over the internet.
4. **Client** (strongSwan on Linux, the client this was tested with; in `ipsec.secrets` the same `: PSK "…"` line):

   ```text
   conn home
     keyexchange = ikev2
     left = %defaultroute
     leftsourceip = %config
     leftauth = psk
     right = <the router's WAN address or DNS name>
     rightid = @vpn.example.org
     rightauth = psk
     rightsubnet = 0.0.0.0/0
     ike = aes256gcm16-prfsha384-ecp384!
     esp = aes256gcm16-ecp384!
     auto = add
   ```

   `ipsec up home`, then `ipsec status` on both sides.

   **Phones** (the built-in IKEv2 client with a pre-shared key). Android, "IKEv2/IPSec PSK": the server address is
   exactly the `leftid` name or address, the IPSec identifier a name of your choice, the key the one between the
   quotes. iPhone, "IKEv2" without user authentication: the server and the remote ID are both the `leftid`, the local
   ID a name of your choice, the shared secret the key. Give every device its own identifier: a second one with the
   same identifier takes over the first one's connection. Tested with a strongSwan client that sends Android's
   proposals and identities (from Android's source) and one that offers what iPhones are known to; not with a phone.
   The pool above is IPv4 only. Whether a phone then sends its IPv6 traffic outside the tunnel has not been tested;
   assume it does, or add an IPv6 pool (step 3).

**Roll back**: `uci set firewall.strongswan_static.enabled=0; uci commit firewall; /etc/init.d/firewall reload`
closes the ports to new connections and keeps the server (clients already connected stay until
`/etc/init.d/ipsec restart`). `tch-opkg remove strongswan-static kmod-ipsec-modes kmod-crypto-gcm` (with
`kmod-crypto-arm-asm kmod-crypto-pcrypt` first, if installed) stops charon, which deletes its SAs and policies, and
removes the firewall rules, the include section and the modules. opkg keeps the configuration files you edited
(`/etc/ipsec.conf`, `/etc/ipsec.secrets`): delete them yourself (`rm /etc/ipsec.conf /etc/ipsec.secrets`). If
`/etc/config/firewall` has uncommitted changes, neither install nor removal touches the section (a `uci commit
firewall` would write your changes too, as the commands in step 3 do); they print
the commands instead.

**Upgrades**: `tch-opkg update && tch-opkg upgrade strongswan-static`. charon keeps running with the old version
and its SAs until `/etc/init.d/ipsec restart`, so a security update takes effect only then; the configuration and the include's `enabled` stay as you set them.
From 6.1.0 to 6.2.0: clients that offer only SHA-1 need the two lines in step 2 first.

**Notes.**
- charon faces the internet: keep the feed updated and the pre-shared key long. For more than a few clients, use
  certificates or EAP (strongSwan's documentation; the package has the x509, eap-mschapv2 and xauth plugins).
- The programs are not dumpable: a charon crash leaves no core, so it can't trigger the stock reboot on a
  coredump; starter restarts charon.
- Don't enable this include together with tch-gui-unhide's own `ipsec_responder` include.
