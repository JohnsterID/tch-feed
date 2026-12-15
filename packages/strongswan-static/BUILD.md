# strongswan-static build

strongSwan 6.2.0 (charon, starter, stroke, `ipsec`, `_updown`) for 20.3.c: static PIE, musl, soft-float, OpenSSL
1.1.1zj-jz3 linked in. No 20.3.c strongSwan package exists any more: tch-gui-unhide's IPsec extra documents the
macoers Homeware-18 feed (5.6, OpenWrt 18.06's split packages), which now answers with a browser challenge.

## Build

- `scripts/build-strongswan.py strongswan --work WORK --toolchain TOOLCHAIN --dl DIR --install`; inputs from
  `scripts/fetch-sources.py fetch --dl DIR` (strongSwan's GitHub release asset first, its `.sig` and the release key,
  the OpenSSL fork's release asset); the toolchain from `build-wireguard-tools.py toolchain`.
- The signature is checked with gpg against the release key `948F158A4E76A27BF3D07532DF42C170B34DBA77` when gpg and
  the key are there. OpenSSL is built `no-asm` (it serves IKE only; ESP is the kernel's). strongSwan is
  `--enable-monolithic --enable-static --disable-shared --disable-defaults` with an explicit plugin list (checked
  against configure's summary); see the script's docstring for the list and what is left out.
- Every program links a constructor that clears the dumpable flag: on 20.3.c a core goes to `/sbin/core-handler`,
  which reboots the router unless the program is in `reboot_exceptions`. A charon SIGSEGV on a DJA0231 left no core
  and no reboot, and starter restarted charon.
- Reproducible: three builds in different work directories gave the same outputs (`OUTPUTS` in the script, `etc.tar`
  included); the DJA0231 ran them.
- `/etc` is upstream's default configuration (`etc.tar`), without `iptfs.conf` (IP-TFS needs Linux 6.14), and with
  this package's `strongswan.d/charon/dhcp.conf`: `interface = br-lan`. Unset, the dhcp plugin's broadcast for
  `rightsourceip = %dhcp` goes wherever 255.255.255.255 routes, which is the WAN. On 20.3.c the router does not
  receive its own DHCP broadcast, so its dnsmasq never answers `%dhcp`; use a pool.
- Every `/etc` file but the init script is a conffile (opkg keeps edited ones on upgrade, the new default next to it
  as `NAME-opkg`, and on removal; `postrm` deletes those `NAME-opkg` copies).

## Service

- Installed enabled and started (as OpenWrt's packages are; the IPsec extra only ever runs `/etc/init.d/ipsec
  restart`), with the default configuration: no connection. An upgrade keeps the service state and the running
  charon (`postinst` says to restart).
- procd runs `/usr/lib/strongswan-static/run-starter`, which execs starter in the foreground (`--nofork`) with
  respawn and `term_timeout 15`. starter supervises only a charon it started itself: after starter dies or is killed,
  its charon kept running and every later starter skipped it ("charon is already running"), so no restart replaced
  it (found on the DJA0231). A starter started outside procd (`ipsec start`, or `ipsec restart` racing procd's
  respawn) made procd's own starter exit at once. `run-starter`, at every start and respawn and from
  `service_stopped` (`run-starter reap`), waits up to 15 s for a stopping starter, ends one still there, then ends a
  charon that no starter supervises, so `stop` returns once both have exited. Use `/etc/init.d/ipsec`, not
  `ipsec start|stop|restart`, to control the service (`ipsec stop` alone is respawned by procd).
- `postinst` tells an upgrade from an install by opkg's `PKG_UPGRADE`; `opkg --force-reinstall` is a removal and a
  new install (stopped, disabled, enabled and started again), as for OpenWrt's packages.
- `/etc/ipsec.d` is created by `postinst`, not shipped: the IPsec extra replaces `cacerts` with a symlink to
  `/etc/ssl/certs`, and the user's certificates and keys must survive removal; `postrm` removes only empty
  directories.

## Firewall (6.1.0-2)

- `/usr/lib/strongswan-static/firewall.include`, run by fw3 as the include `firewall.strongswan_static` (`type
  script`, `reload 1`), which `postinst` adds with `enabled 0` when it is missing (install, and the upgrade from
  6.1.0-1) and `prerm` deletes on removal after `firewall.include stop`. With uncommitted changes in
  `/etc/config/firewall` neither touches the section (`uci commit firewall` would write them too); both print the
  commands. An image build appends the section in uci's format. `opkg --force-reinstall` is a removal and an
  install, so the section comes back disabled.
- Its rules are in six chains of its own (`strongswan_wan`, `strongswan_dmz`, `strongswan_in`, `strongswan_fwd`,
  `strongswan_out`, `strongswan_nat`), flushed and filled on every run. The jumps into fw3's chains carry fw3's
  `!fw3` comment: on 20.3.c, `fw3 reload` deletes such rules from INPUT/FORWARD/OUTPUT/POSTROUTING and keeps
  untagged ones (observed on a DJA0231), so a reload never leaves a second copy and a disabled include leaves no
  jump. `zone_wan_input` and `zone_wan_prerouting` are rebuilt by fw3 on every reload anyway.
- `strongswan_dmz` keeps IKE, NAT-T, ESP and decrypted traffic out of the stock DMZ and port forwards. fw3 jumps to
  `zone_wan_prerouting` only for packets to the WAN address, so the clients' traffic to the LAN and the internet is
  never DNATed; their traffic to the router's WAN address would be (shown on a DJA0231 with a DMZ host set).
- IKE on IPv4 only (no IPv6 WAN, DMZ or NAT chains); since 6.1.0-5 the accept chains and the guard cover IPv6
  too. Not `iptables -w`: the stock includes call `iptables` the same way while fw3 runs them.
- `/etc/init.d/ipsec reload` runs `ipsec reload` and `ipsec rereadsecrets` (6.1.0-1 ran only the first, so a key
  written after the start was not used until a restart; found on the DJA0231 by following the README).

6.1.0-3: a pool guard. `strongswan_pool` rejects traffic to each client pool (`rightsourceip` in `/etc/ipsec.conf`:
addresses, CIDRs, ranges through `iprange`; quoted values and CRLF files too; `%config`, `%dhcp` and named pools
skipped) that has no IPsec policy (`-m policy --dir out --pol none`). It is jumped from the top of FORWARD (above
`strongswan_fwd`, so a client's traffic to an offline client is caught too) and OUTPUT by rules without fw3's tag.
fw3 keeps those across a reload, and each run replaces the chain without a gap (new chain, jump, old chain out,
rename). Measured on a DJA0231:
- with the client offline, a LAN host's flow to its pool address left on the WAN in plaintext, with the LAN
  source address; after the reconnect the flow cache kept it there instead of the SA, until `fcctl flush`;
- a first version with the rules inside `strongswan_fwd` (its jump tagged) leaked through the gap of each firewall
  reload (fw3 rebuilds its rules, RELATED,ESTABLISHED accept included, before it runs the include), and so did a
  native fw3 rule for established TCP;
- with the untagged guard: 0 plaintext through 15 reloads each for a UDP flow and established TCP, and the SA
  again at once after a reconnect.

6.1.0-4: the guard also takes each site-to-site `rightsubnet`. `pools()` is now an awk parser per conn: IPv4
addresses, CIDRs and ranges from conns that aren't passthrough, drop, reject or transport. It skips (with a
message) a network wider than /8 (`0.0.0.0/0`, its `/1` splits, a full range), one overlapping an address of the
router (`ip -4 -o addr`: its own LAN, WAN or guest network on the wrong side of a conn, or a LAN shunt), and one
containing a literal `left`/`right` address (the peer). `strongswan_pool` starts with RETURN for ESP and UDP
500/4500, and rejects with `icmp-host-unreachable` (a soft error, so TCP retries). (`also=`, `include` and
`conn %default` are followed since 6.1.0-6.) These safety rules came from an independent review of a first 6.1.0-4 that took
every `rightsubnet`: a shared net-to-net file or a passthrough shunt for the LAN would have rejected the router's
replies to its own LAN. On the same DJA0231, a `conn s2s` with `rightsubnet 10.77.0.0/24` showed the
same leak with 6.1.0-3: 14,753 plaintext packets in 15 s after the SA was back, none through it, until
`fcctl flush`. With 6.1.0-4: 0 plaintext while the SA was down, through 10 firewall reloads, and the SA again at
once after it came back.

6.1.0-5: IPv6. `pools 6` takes IPv6 addresses, CIDRs and ranges from the same conns with the same safety rules
(wider than /32, overlapping a network of the router from `ip -6 -o addr` or a directly connected route in
`ip -6 route`, overlapping multicast/link-local/loopback/unspecified, containing a literal IPv6 peer);
addresses are expanded to 32 hex digits and compared as 128-bit strings, since awk has no 128-bit numbers. The IPv6
guard is ip6tables' own `strongswan_pool` (behind untagged jumps at the top of FORWARD and OUTPUT, rejecting with
`icmp6-addr-unreachable`), and `strongswan_in`/`_fwd`/`_out` exist in ip6tables too, so a remote site can open
connections to the LAN over IPv6 (before, the WAN zone's forward policy refused them). IPv6's `strongswan_fwd` has
only the inbound rule: the IPv4 "leaves through an SA" accept would let any WAN host open connections to clients
with a routable IPv6 pool (the stock zones forward LAN and guests to the WAN anyway). Both families now take a
prefix length only in plain decimal (libxtables reads `/064` as octal 52, wider than what was checked), and skip
multicast, link-local, loopback and unspecified ranges (an `ff02::/16` would reject neighbour discovery). These came
from an independent review, as did two notes: a guarded public IPv6 `rightsubnet` is reachable only through the SA
(from the `leftsubnet` hosts), and a downgrade to 6.1.0-4 leaves the IPv6 guard in place until a reboot, because
6.1.0-4's `stop` knows no ip6tables (run `/usr/lib/strongswan-static/firewall.include stop` before downgrading). On a DJA0231 with IPv6 on its
LAN (odhcpd relay mode), a site-to-site conn with IPv6 selectors over IPv4 IKE leaked with 6.1.0-4 as IPv4 did:
9,134 plaintext packets while the SA was down and 10,650 after it was back, none through it. With 6.1.0-5: 0
plaintext while it was down, through 5 firewall reloads, and the SA used again at once. The kernel drops forwarded
IPv6 from 2001:db8::/32 and 2001:10::/28 (`CONFIG_BCM_KF_IP`), so the test's remote site used 3fff:77::/64.

6.1.0-6: the guard reads what starter reads. Before, a remote network set through `include`, `also=` or
`conn %default` wasn't guarded (with the SA down, its traffic left in plaintext: 8,397 packets on a DJA0231 with
the site-to-site conn split that way), and a value that a later same-named section overrides still was. Now: each
`include` line (a line whose first word is `include`; one shell pattern, relative to the including file's directory
unless absolute; nested; limits starter doesn't have: 8 levels and 64 files in all, so a pattern that includes
itself can't stall a firewall reload) is replaced by the files it names; a double-quoted value continued with a
trailing backslash is joined; each conn's `type`, `auto`, `leftsourceip`, `rightsourceip` and `rightsubnet`
(`rightsubnetwithin` is the same keyword) are its own if it sets them (an empty value counts, as it clears an
inherited one), else its parents' in starter's order (`resolve_also_single` in `conf_parser.c`: for each `also=`,
the last one first, the section and its parents; `%default` when there are none; only each section's last
occurrence kept); same-named conns are merged, the later value winning. Only conns starter loads count (`auto` add,
route or start: the tch-gui-unhide IPsec extra's disabled profiles and `also=` templates with `auto=ignore` are no
longer guarded), and a conn with a source IP (its own or inherited) is tunnel mode whatever its `type`, as in
starter. An `also=` loop or unknown name, which makes starter reject the whole file, is left out. Not handled: file
names or conn names with spaces. The safety rules are unchanged. From an independent review (650 random
configurations through a model of starter's resolution: the same result on 17.2 and 20.3.c BusyBox).

6.1.0-7: security fixes. That build applied strongSwan's own patches of 7 Dec 2026 for 6.1.0, unchanged (6.2.0
contains them):

| CVE | Reaches this build |
|---|---|
| 2026-132817 (a responder stops on a request sent before authentication) | yes |
| 2026-132821, 2026-132816 (unprotected IKEv1 notifies; incomplete IKEv1 fragments kept for ever) | yes |
| 2026-132811 (an EAP client answers a server that has not authenticated) | yes, as a client |
| 2026-132820 (an unknown certificate extension read as a known one) | yes, with certificates |
| 2026-132812 (an old CRL sent by the peer hides a newer one) | yes, with certificates and CRLs |
| 2026-132815 (hash-and-URL certificates), 2026-132818 (very large RSA keys) | no: no fetcher plugin, and OpenSSL limits the keys; applied so that the source equals upstream's fixed 6.1.0 |

Not applied: 2026-132813 and 2026-132819 (PT-TLS and the ha plugin, not built). One default changes: CRLs that a
peer sends are ignored unless `charon.accept_crls = yes`. `_updown`, `ipsec` and the other defaults are as before. OpenSSL
moves from 1.1.1zj-jz1 to 1.1.1zj-jz3, which changes no byte (its fixes are in code strongSwan doesn't link). 6.2.0
itself also drops 3DES and SHA-1 from the default proposals, so moving to it is a separate change.
Checked: upstream's unit and exchange tests on the patched source (all suites, with the new `informational` one), two
identical builds, `tests/ipsec/run.py` on three 20.3.c images, and a DJA0231 (MR21.1): upgrade from 6.1.0-6 with the
configuration and the include kept, IKEv2 PSK, IKEv2 EAP-MSCHAPv2 and IKEv1 PSK+XAuth from an unpatched 6.1.0 client
behind NAT, the same throughput, restart, reload, stop, start and removal.

6.2.0-1: strongSwan 6.2.0, without patches: all eight are in the release. The plugin list, `_updown`, `ipsec` and the
active lines of every default configuration file are the same; charon is 14 kB larger. **What changes for clients:**
6.2.0 took SHA-1 and 3DES out of the default IKE and ESP proposals, which `ike`/`esp` lines without `!` append. Run on
a DJA0231 (MR21.1), the server's conn as in the README (AES-GCM), a client behind NAT that offers only:

| The client offers only | 6.1.0-7 | 6.2.0-1 | 6.2.0-1 with the README's line for older clients |
|---|---|---|---|
| AES-GCM (README profile), or IKEv2 EAP-MSCHAPv2, or IKEv1 PSK+XAuth | connects | connects | connects |
| AES-CBC with SHA-256, modp2048 | connects | connects | connects |
| ESP AES-CBC with SHA-1 | connects | NO_PROPOSAL_CHOSEN | connects |
| IKE AES-CBC with SHA-1 | connects | NO_PROPOSAL_CHOSEN | connects |
| ESP 3DES with SHA-1 | NO_PROPOSAL_CHOSEN | NO_PROPOSAL_CHOSEN | NO_PROPOSAL_CHOSEN |
| IKE modp1024 | NO_PROPOSAL_CHOSEN | NO_PROPOSAL_CHOSEN | NO_PROPOSAL_CHOSEN |

The first two rows with a 6.1.0 client, the first with a 6.2.0 client too. The same throughput (one stream, client to
LAN / LAN to client, Mbit/s): AES-GCM 27.9/26.1 (6.1.0-7: 27.8/26.7), AES-CBC with SHA-256 30.0/28.7 (30.0/28.5).
Also checked: upstream's own tests (66 suites), `tests/ipsec/run.py` on three images, the upgrade from 6.1.0-7 with a
configuration in place and a tunnel up (it stayed up until the restart), an IKE and a CHILD rekey with no ping lost,
restart, reload, stop, start, charon and starter killed, and the removal (state as before).

## Names and conflicts

- The name is new, not OpenWrt's `strongswan-default` (a meta-package over split `strongswan-mod-*` packages): a
  newer `strongswan-default` in another feed would otherwise try to replace this layout. `Conflicts: strongswan`
  keeps out the whole OpenWrt family (every `strongswan-*` package depends on `strongswan`); `tests/ipsec/run.py`
  checks both directions with stand-ins that have the dependency structure and file list of OpenWrt 18.06's 5.6.3-3
  packages.
- tch-gui-unhide's IPsec extra accepts only `strongswan-default` 5.6 (`opkg list-installed | grep
  strongswan-default`), so it needs a change for this package whatever its name.

## Licences

`strongswan-COPYING` and `strongswan-LICENSE` (GPL-2.0-or-later, with the OpenSSL linking exception this static link
relies on), `strongswan-MIT-NOTICE` (the 19 compiled files under MIT terms; the build fails if the compiled files with
a non-GPL notice differ from that list), `openssl-LICENSE`, `musl-COPYRIGHT`, and
this repository's `COPYING` for the init, wrapper and maintainer scripts.
