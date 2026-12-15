# kmod-ipt-nat6 build

IPv6 NAT for the stock 20.3.c kernel (4.1.52): `nf_nat_ipv6`, `nf_nat_masquerade_ipv6`, `ip6table_nat`,
`ip6t_MASQUERADE` and `ip6t_NPT`. The stock configuration leaves `NF_NAT_IPV6`, `IP6_NF_NAT`,
`NF_NAT_MASQUERADE_IPV6`, `IP6_NF_TARGET_MASQUERADE` and `IP6_NF_TARGET_NPT` unset, so the router has no ip6tables
`nat` table (`/proc/net/ip6_tables_names`: raw, mangle, filter) and no NPTv6. SNAT and DNAT need nothing more: the
stock `xt_nat.ko` is family-independent. The stock `ip6tables` 1.8.4 (`libiptext6.so`) already parses MASQUERADE,
SNAT, DNAT and NETMAP for IPv6, but has no SNPT/DNPT, so `ip6t_NPT` has no userspace on a stock router.

## Sources and build

- Source: `kernel/linux-4.1/net/ipv6/netfilter/` of Broadcom's public BSP 5.02L.07p1 (the tarball
  `scripts/build-kmod.py` pins): `nf_nat_l3proto_ipv6.c` and `nf_nat_proto_icmpv6.c` (one module, `nf_nat_ipv6`),
  `nf_nat_masquerade_ipv6.c`, `ip6table_nat.c`, `ip6t_MASQUERADE.c`, `ip6t_NPT.c`. None of the six has a Broadcom
  change. GPL-2.0-only (the kernel's `COPYING`); each file's leading comment ships in `linux-ipt-nat6-NOTICE`, and
  `scripts/licence-notices.py` pins the unpatched files' sha256.
- Patches (`patches/`, GPL-2.0-only like the files they change), applied in order:
  - `0001` (`nf_nat_l3proto_ipv6.c`): for a conntrack with a NAT binding (`IPS_NAT_MASK`), clear `IPS_BLOG_BIT` and
    `blog_skip()` the packet. `nf_conntrack_in()` then skips the blog of every later packet in both directions, the
    way the conntrack core keeps helper flows in Linux. Routed (untranslated) IPv6 keeps the flow cache.
  - `0002` (`ip6t_NPT.c`): `blog_skip()` each translated packet and clear the bit on its conntrack, if any.
  - Why: the Broadcom flow cache keeps one IPv6 tuple per flow and has no IPv6 address rewrite. Unpatched, a
    masqueraded IPv6 flow on a DJA0231 left translated for its first packet only; the flow cache sent the other
    17,012 of 17,013 with the client's own address. Per-rule SKIPLOG kept the packets translated, but busy NATed
    conntracks were still destroyed mid-flow (three TCP runs). With 0001: 100 % translated for UDP and TCP and
    through five firewall reloads. The `blog_skip` reasons are the stock ones: `ct_status_donot_blog` (4) and
    `nf_xt_skiplog` (5, what the stock `xt_SKIPLOG.ko` passes).
- Build: `scripts/build-kmod.py prepare ...` once, then

  ```sh
  scripts/build-kmod.py ipt-nat6 --work WORK \
    --stock-modules ROOT_MR21.1/lib/modules/4.1.52 --stock-modules ROOT_MR22.1/lib/modules/4.1.52 --install
  ```

  One module directory, the padded-header overlay check and the stock vermagic as for the other modules, plus the
  `nf_conn` overlay below. `--install` copies the modules only when all five match their pins; `--no-ct-overlay`
  builds with the public header for comparison and never installs. `--stock-modules` (optional, repeatable) runs
  the twin check below against a stock root's modules; the build refuses a mismatch.
- Module sha256 (pinned in `build-kmod.py`, gcc 13.3.0-6ubuntu2~24.04): the modules that ran on a DJA0231 MR21.1 on
  25 Nov 2026, reproduced byte for byte by this target (rebuilt from another work tree):

  | Module | sha256 | `depends=` | Imports |
  |---|---|---|---|
  | `nf_nat_ipv6` | `f12e4962b46dc700…` | (empty) | 31 |
  | `nf_nat_masquerade_ipv6` | `6e3cc0a7d6ac3d34…` | (empty) | 10 |
  | `ip6table_nat` | `288cf5e8d972d5fd…` | `nf_nat_ipv6` | 14 |
  | `ip6t_MASQUERADE` | `2a1a7c4c7510b28c…` | `nf_nat_masquerade_ipv6` | 6 |
  | `ip6t_NPT` | `f2e0f6f131665e02…` | (empty) | 11 |

  The modules carry no `__FILE__` path, so the `-fmacro-prefix-map` (this repository's `net/ipv6/netfilter/`, an
  earlier build's `x/`) doesn't reach the bytes. Every import is in the stock kernel's or a stock module's export list
  (checked against both firmwares' lists). `depends=` names only our own modules: modpost has no stock
  `Module.symvers` (see Autoload).

## The nf_conn overlay

The stock `struct nf_conn` is 4 bytes longer than the public BSP's: stock code reads `ct->ext` at 212, the public
header gives 208, and the stock conntrack netlink dump has an `extra_mark` next to `mark`. The first build without
this oopsed on a DJA0231 on the first masqueraded packet (`nf_nat_masquerade_ipv6+0x80`, `nfct_nat(ct)` from the
wrong word; two reboots). The build copies `include/net/netfilter/nf_conntrack.h` into the module directory with one
`u_int32_t` after `mark` (sha256 of the result pinned), searches it after the padded-header overlay and before the
kernel's includes, and refuses an object that saw the kernel's copy (six objects use it).

**Twin check.** Four stock IPv4 modules are built from the mirror code of ours: `nf_nat_ipv4`,
`nf_nat_masquerade_ipv4`, `iptable_nat`, `ipt_MASQUERADE`. The build makes them the same way (same overlays) and
compares, per function, the set of `[reg, #imm]` memory offsets with the stock binary (stack slots left out).
Register allocation differs between compilers; structure offsets don't. A layout the overlay misses shows up as an
offset only one side uses.

| Stock root (`kernel` package) | Functions compared | Differ |
|---|---|---|
| DJA0231 VCNT-A MR21.1 (`…dd8ba54e…`) | 38 (17, 8, 9, 4) | 0 |
| DJA0230 VBNT-V MR21.1 (`…dd8ba54e…`) | 38 | 0 |
| DJA0231 VCNT-A MR22.1 (`…7ccab18b…`) | 38 | 0 |
| control: MR22.1, public header (`--no-ct-overlay`) | 38 | 3, all in `nf_nat_masquerade_ipv4` (`bcm_nat_help`, `device_cmp`, `nf_nat_masquerade_ipv4`): stock 212, built 208 |

Without the overlay only `nf_nat_masquerade_ipv6` changes bytes; the other four are identical with and without it.

**MR22.1.** The stock modules that define, use or sit next to `struct nf_conn` are byte-identical in the three roots
(sha256 prefixes): `nf_conntrack` `391ae20c06c5`, `nf_conntrack_ipv6` `37ea8a00189a`, `nf_conntrack_netlink`
`792c2bd3b2d0`, `nf_defrag_ipv6` `19983b6d63d5`, `nf_nat` `1282993dc514`, `xt_connmark` `9b7f257b82e3` (it reads
the two marks at 204 and 208), `xt_nat` `6b917c2e19eb`, `ip6_tables` `8775862d8ada`, `xt_SKIPLOG` `af4fd4325a9a`, and
the four twins (`nf_nat_ipv4` `8daace538d6e`, `nf_nat_masquerade_ipv4` `6f6b7381aba1`, `iptable_nat`
`848c85623b66`, `ipt_MASQUERADE` `2df1b0904328`). The two kernels' export tables are identical, and the
function-level comparison of the two kernel images (`docs/building.md`) found one layout change, in `struct
user_struct`, which none of these modules uses. So the gate accepts both pins, as for the other kmods. The hardware
runs below were on MR21.1. On 12 December 2026 a DJA0231 on MR22.1 ran the same modules: no client packet on the WAN in
12,448 tunnelled ones, 156 of 156 ICMPv6 errors translated back, about 105 Mbit/s of TCP, a reboot and the removal.

## Autoload

`/etc/modules.d/ipt-nat6` lists the five modules in dependency order. Boot loads it with the stock `kmodloader`
(`/etc/init.d/boot`, START 10, before the firewall at 19), ubox 2019-12-31-0e34af14 in every 20.3.c root; the
choice follows that version's `kmodloader.c`:

- `main_loader()` reads `/etc/modules.d/*` in name order and marks each listed module for probing. After each line of
  a file whose name starts with a digit it runs `load_modprobe(false)` at once; other files are only marked, and
  one `load_modprobe(true)` loads everything marked at the end.
- `load_modprobe()` walks the module tree in module-name order (`avl_modcmp`, `_` weighed as `-`), not file order. A
  module is inserted when `deps_available()` finds its `depends=` modules loaded; an empty `depends=` passes at
  once. A failed insert is retried only in a later pass, once a pass loads nothing (`load_retry`), and the loop ends
  when a retry pass loads nothing.
- The stock netfilter modules ours import from (`nf_conntrack`, `nf_nat`, `ip6_tables`) are listed in the stock
  files `nf-conntrack`, `nf-nat` and `nf-ipt6`; `ip6_tables` and `nf_conntrack` are already loaded by the digit
  files `42-ip6tables` and `71-sched-connmark` (as dependencies of their modules), and `nf_nat` comes in the final
  pass.

Two ways were open: keep the empty `depends=` and pick the file name, or generate `depends=` from stock export lists
(as `kmod-wireguard` does for `udp_tunnel`). The second changes the module bytes from those that ran on the router,
so the first was taken, after a model of this `kmodloader` (`tests/kmod-ipt-nat6/run.py`: the code above over each
root's own `/etc/modules.d`, `modules-boot.d` and module symbol tables; an insert succeeds when every symbol a module
of the tree exports is in a loaded one):

- with the name `ipt-nat6` (no digit), the five load in the final pass's first walk with no failed insert:
  `nf_nat` sorts before `nf_nat_ipv6` and `nf_nat_masquerade_ipv6`, which sort before `ip6table_nat` and
  `ip6t_MASQUERADE` (gated by `depends=`); the same on all three roots;
- with a digit-prefixed name (`43-ipt-nat6`), `nf_nat_ipv6` and `nf_nat_masquerade_ipv6` are tried before `nf_nat` is
  in (a failed insert, "Unknown symbol" in the kernel log) and load in a retry.

On the router (the DJA0231 reboot run below): all five in `lsmod` after a boot, no `failed to insert` from
kmodloader in `logread`, no `Unknown symbol` in `dmesg`.

## Install, upgrade, removal

- `preinst` refuses any kernel but the two pins (opkg 2020 skips a kmod's own `Depends:` when a package that depends
  on it is named on the same command line; see `kmod-ipsec-modes`).
- `postinst` loads the five in order (`insmod`) and says that fw3 builds the IPv6 nat chains at the next
  `/etc/init.d/firewall reload` and that NAT rules are `config nat` sections with `option family 'ipv6'`. On an
  upgrade a loaded module stays the old code until the next boot (no `srcversion` to compare); it says so.
- `prerm` (removal) unloads in reverse order. The ip6tables nat table holds a reference on `ip6table_nat` while it
  has chains beyond the built-in ones, and fw3 creates the zones' nat chains at every start and reload; a
  MASQUERADE rule holds `ip6t_MASQUERADE`, and each holds the module below it. Those stay loaded until the next
  boot, with a line each ("is in use; it stays loaded until the next boot"); removal goes ahead. An upgrade keeps
  the modules loaded.
- Depends on the stock `kmod-nf-nat`, `kmod-nf-conntrack6`, `kmod-nf-ipt6` and `conntrack` (every 20.3.c image).

## The fw3 include (firewall.kmod_ipt_nat6)

`firewall restart` flushes conntrack, then builds the IPv4 tables first and the IPv6 nat table last. A busy IPv6 flow
that sends in that window gets a conntrack entry without a NAT binding and stays untranslated until it pauses long
enough for the entry to expire. The include (`/usr/lib/kmod-ipt-nat6/firewall.include`, `type script`, `reload 0`)
runs once at the end of every start and restart (boot included), never on a reload, and runs
`conntrack -D -s ::/0` when `ip6table_nat` is loaded; the flow's next packet then creates a NATed entry (seen on a
DJA0231: recovered about 2.7 s after a restart). `-s ::/0` selects exactly the IPv6 entries: the stock conntrack
ignores `-f ipv6` without an address filter, so `-F -f ipv6` or `-D -f ipv6` alone delete the IPv4 entries too. A
reload replaces each table in one step and keeps conntrack.

The section is added as text, not with `uci commit`: the stock `/etc/config/firewall` is not in uci's own format,
and a commit rewrites the whole file (and writes any uncommitted firewall change). `postinst` appends

```text

config include 'kmod_ipt_nat6'
	option type 'script'
	option path '/usr/lib/kmod-ipt-nat6/firewall.include'
	option reload '0'
```

when no such section exists (live or in an image build, `IPKG_INSTROOT`). `prerm` cuts exactly that text off the
end of the file, or the same section in uci's own form after a later `uci commit` rewrote the file, so install and
removal leave the file byte for byte as before. If the section is no longer the file's tail (edited, or sections
added after it), it is deleted with `uci delete` and `uci commit`, unless the firewall config has uncommitted
changes; then it stays and the commands are printed (as `strongswan-static` does).

## Modified sources (GPL-2.0 §2(a))

The built modules differ from the BSP sources in three files: `nf_nat_l3proto_ipv6.c` (patch 0001) and `ip6t_NPT.c`
(patch 0002), both in `patches/` (25 Nov 2026), and `include/net/netfilter/nf_conntrack.h`, into which
`scripts/build-kmod.py ipt-nat6` inserts one `u_int32_t` after `mark` (the struct nf_conn overlay above). The other
four sources are compiled unchanged.

## Tests

`tests/kmod-ipt-nat6/run.py --rootfs ROOT` (offline, the firmware's own opkg and BusyBox, `insmod`/`rmmod`/
`conntrack` as recorders): 49 checks; run one root per call (the sequences run on the first root only). On 25 Nov
2026, 49/49 on each of DJA0231 VCNT-A MR21.1, DJA0230 VBNT-V MR21.1 and DJA0231 VCNT-A MR22.1. Six mutants (block
without its leading newline, prerm never cutting, `-D -f ipv6`, a preinst accepting any kernel, forward unload order,
no duplicate check) each fail 1 to 9 checks.

Hardware, a DJA0231 VCNT-A MR21.1 on 25 Nov 2026, with odhcpd relay mode for LAN
IPv6 and a WireGuard client tunnel (one LAN client's IPv6 policy-routed into it):
- the same module bytes loaded by hand first: UDP and TCP (80.8 and 108 Mbit/s) translated to the tunnel address;
  ICMPv6 port unreachables and two Packet Too Big messages from beyond the tunnel reached the client translated,
  inner header included, and its route cache took the MTU (so 0001's RELATED path is fine);
- the ipk (`8dd527c4…`): install loaded all five (`nat` table, no unknown symbol) and appended the include; the
  README's step 2 run as written (rc 0, the rule in `zone_vpnz_postrouting`); two `firewall restart`s with a busy
  NATed flow: it resumed after 2.66 s each time, translated (without the include it had stayed broken); a reboot
  with a 50/s probe: kmodloader loaded the five with no failure, fw3's start built the nat chains with the rule, no
  client packet on the WAN during the boot, the probe NATed through the tunnel once it was up;
- removal after the README roll back: `ip6table_nat` and `nf_nat_ipv6` stayed loaded (said so), the others
  unloaded; `/etc/config/firewall` sha256 and `uci show firewall` equal to before the install.
On a DJA0230 (MR21.1, 12 December 2026): installed, a masquerade rule out of `kmod-wl-sta`'s Wi-Fi uplink (conntrack shows
the rewrite; 10.6 Mbit/s up, 11.7 down, the uplink's own speed), the router's IPv6 internet access unaffected, removed
with the nat table emptied first: all five modules unloaded, the firewall file as before. No reboot there.

## Limits

- The vendor `ip6_forward()` (`CONFIG_BCM_KF_IP`) drops forwarded IPv6 with a ULA source or destination when the
  input or output device is a WAN device (`IFF_WANDEV`: Ethernet WAN ports, PPP, xDSL, mobile), before the FORWARD
  hook, so no counter moves. A ULA LAN can't be NATed or prefix-translated onto the WAN. A WireGuard tunnel is not a
  WAN device.
- NATed IPv6 runs in Linux, not the flow cache: about 80–110 Mbit/s TCP on a DJA0231 (104 on the LAN rig, 80.8 and
  108 through WireGuard; 124 only with the flow cache disabled) against about 255 Mbit/s for
  routed IPv6 (which keeps the flow cache).
- NPT: `ip6t_NPT` is built and patched, but the stock `ip6tables` has no SNPT/DNPT target and fw3 has no NPT option;
  it was not run. NETMAP (stateful, stock userspace) covers a 1:1 prefix map.
- After the install, each firewall reload prints 14 `Can't find target '…_rule'` warnings until the next firewall
  start (restart or boot): fw3 makes its custom nat chains only at a start (seen on the DJA0231; harmless).
- Flows already learned before NAT rules are added keep bypassing them until `conntrack -D -s ::/0` and
  `fcctl flush` (as for IPv4).

`2026.12.14-1` ships the same modules as `2026.11.25-1`; `preinst` and `postinst` now keep the kernel from running `modprobe` while opkg unpacks
([why](../../docs/building.md#installing-kernel-modules-on-a-running-router)).
