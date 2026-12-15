# dnsmasq-upgrade build

- Source: dnsmasq 2.93 (released 2026-06-04; GPG-signed by Simon Kelley, `D6EACBD6…E19135A2`), built by the tch-static
  recipe `scripts/dnsmasq` at [JohnsterID/tch-static `011ce74`](https://github.com/JohnsterID/tch-static/commit/011ce74113a70be1f6c85e22c5b472b7ddc3a929)
  ("dnsmasq: carry the prpl fix for losing ubusd"; recipe sha256 `19ae9325…`). The recipe pins every tarball by
  sha256: dnsmasq 2.93, libmnl 1.0.5, libnfnetlink 1.0.2, libnetfilter_conntrack 1.1.1, and libubox `7da66430` / ubus
  `d35df8ad` (the stock OpenWrt commits). It carries the prpl Foundation fix `b2749951` (Petr Štetiar), backported to
  2.93: when ubusd goes away, 2.93 and the stock 2.83 free the ubus context in the disconnect callback, read it again
  and can free it twice (a crash; on these routers a crash reboots unless the program is in the coredump
  `reboot_exceptions`).
- `patches/` (2.93-9): eleven fixes from dnsmasq's master branch, the upstream commits cherry-picked onto 2.93 with
  their ids kept, applied in date order after the recipe's own patch. 2.94 will contain them; drop the directory
  then. The recipe's ubus-loss fix is not upstream (prpl's branch is unmerged; OpenWrt carries its own version as
  patches 210/220 since 28 Oct), so it stays after 2.94.
  - `c310853` double free in `blockdata_expand()`;
  - `ea9bd30` + `ea4645d` query-id information disclosure (2.91–2.93), which makes cache poisoning cheaper;
  - `7719737` subdomain test in `find_soa()` (CVE-2026-93008 may apply);
  - `738c049` out-of-bounds heap write in `blockdata_read()` (needs memory exhaustion);
  - `10fbc39` (DL6ER, 2 Nov) the follow-up to `738c049`: with `738c049` alone, `blockdata_alloc()` returns NULL for
    zero length, so `find_soa()` and `extract_addresses()` fail and SOA-based negative answers (NXDOMAIN, NODATA)
    and SRV answers are no longer cached (2.93-2 had this regression; a forwarding test with a counting upstream
    shows two upstream queries for a repeated name instead of one);
  - `035eaa2` (30 Nov) out-of-bounds read in `find_soa()`: the SOA's MNAME and RNAME were bounded by the packet, not
    by the record's rdlength, so for an SOA whose rdlength is shorter than its names the minimum TTL came from bytes
    after the RDATA and set the negative-cache TTL (2.93-5 cached such an NXDOMAIN with it); now that SOA is rejected
    and the answer is passed on uncached. Its CHANGELOG hunk is left out (it edits the 2.94 section);
  - `c936b17` (Dickson Wu, 4 Dec) out-of-bounds read in `check_source()`: with `--add-subnet` (not set by the stock
    init), a reply whose client-subnet option is shorter than 4 bytes had its scope byte read before the length was
    checked; without it (the stock configuration), a client's query whose client-subnet option is shorter than 3
    bytes had its source-prefix byte read past the option;
  - `1f203d2` (DL6ER, 5 Dec) the follow-up to `035eaa2`: the SOA's five numbers were still checked against the end of
    the packet only, so for an SOA whose rdlength covers just its two names they (the minimum TTL included) came from
    the next record, and 2.93-7 cached the NXDOMAIN with them; now that SOA is rejected too;
  - `4f4c6e2` (Özgün Kültekin, 9 Dec) the firmware's rule that no DHCP client may become `wpad` or `localhost` in the
    DNS (`dhcpbogushostname.conf`, CERT VU#598349) missed names with a dot: `wpad.x` was stored as `wpad`. The stock
    2.83 has the same gap. A name registered before the upgrade stays until the lease ends or the router reboots
    (`/tmp/dhcp.leases`): a renewal without an acceptable name leaves the old one;
  - `dba2f52` (Özgün Kültekin, 12 Dec) `querystr()` wrote up to two bytes past its buffer when it formats a record
    type on its own (`<TXT>`, `<type=65280>`); it runs only with query logging (`logqueries`, off by default) or in
    debug mode, the cache dump included. No test covers it.

  The other fixes of the 20 Oct batch are for code that is off by default in the stock init (TFTP, dump, leasequery,
  and since 9 Dec `e243c6a` for two `--dhcp-split-relay` lines) or not compiled (DHCPv6, DNSSEC); so is `5ef5406` (30
  Nov, `prove_non_existence_nsec()`): `src/dnssec.c` is all under `HAVE_DNSSEC`, and this build is `no-DNSSEC`; and
  `7d58e5d` (4 Dec, DHCPv6 tag loop), `f4c93b6` (9 Dec, DHCPv6 host name) and the four DNSSEC fixes of 2 to 12 Dec.
  OpenWrt's dnsmasq 2.93 patch set (PKG_RELEASE 12) lacks `ea9bd30`, `ea4645d` and `c310853`. In 2.93-2 the same five
  fixes, embedded in the recipe as one more heredoc, gave the same bytes (not repeated since).

  Not carried yet: the `connect()` series against SAD DNS (`cc32bce`, 29 Nov, with its fixes `6aee2a4`, 2 Dec, and
  `d1bf2bf`, 6 Dec; with the last one, port ranges, `--query-port` and source addresses/ports forward again, IPv4
  tested). A connected UDP socket reports an ICMP port unreachable as `POLLERR`, and master's main loop checks its
  upstream sockets for `POLLIN` only, so the error stays until the next send on that socket: after one query to a
  server that answers with port unreachable, a host build of master (`8c43e4d`) used a full CPU for the whole minute
  measured, 2.93 none. With `POLLIN | POLLERR` in the two checks (our test only, 15 s) it used none either.
- Compile options match the stock `dnsmasq-full 2.83-1` feature string (UBus, conntrack, no-RTC lease format,
  no DHCPv6, no ipset/auth), so the stock init script's `--version` probe makes the same choices:
  `IPv6 GNU-getopt no-RTC no-DBus UBus no-i18n no-IDN DHCP no-DHCPv6 no-Lua TFTP conntrack no-ipset no-nftset no-auth
  no-DNSSEC loop-detect inotify dumpfile`. Missing against stock: Technicolor's `dns-filter` (see below).
- Toolchain: the `arm-linux-musleabi` toolchain of `scripts/build-wireguard-tools.py toolchain` (musl-cross-make
  `227df8b`, gcc 11.2.0, musl 1.2.3 with the CVE-2025-26519/CVE-2026-40200/CVE-2026-6042 patches, Cortex-A9,
  soft-float, default PIE), the configuration of tch-static's `config/musl-cross-make-arm-cortex-a9.mak`. The binary
  is a static PIE (no interpreter, no `DT_NEEDED`), RELRO + BIND_NOW, non-executable stack, not UPX-packed.
- Reproducible build:

  ```sh
  wget https://raw.githubusercontent.com/JohnsterID/tch-static/011ce74113a70be1f6c85e22c5b472b7ddc3a929/scripts/dnsmasq -O recipe
  scripts/build-dnsmasq.py dnsmasq --work /tmp/dnsmasq-build --toolchain /tmp/tc --recipe recipe --dl /tmp/dl --install
  ```

  The recipe downloads a missing source into `--dl` and checks each sha256; `build-dnsmasq.py` applies `patches/`.
  `dnsmasq` sha256 (`2.93-9`): `bc4bfb2f33404684cb46b02e3b45276d6a2a6f9718f4058004ff3acc6ef058d2`, 411,632 bytes
  (`2.93-8`, patches 0001-0009: `3b1ebadf…`; `2.93-7`, patches 0001-0008: `fd215ec0…`; `2.93-6`, patches 0001-0007:
  `1dae2e89…`; `2.93-4` and `2.93-5`, patches 0001-0006: `1bacb0a4…`; `2.93-2` and `2.93-3`, patches 0001-0005:
  `7f05a04f…`; `2.93-1`, without `patches/`: `d26d5dee…`). Two builds in different directories with 8 and 3 jobs gave
  the same bytes (stripped and unstripped); a second toolchain, built separately, gives the same stripped binary (the
  unstripped one differs only in `.debug_str`, which names the toolchain's directory).
- Package (`SOURCE_DATE_EPOCH=1797206400`): `scripts/licence-notices.py write --dl DL --package dnsmasq-upgrade`, then
  `scripts/ipkg-build.py packages/dnsmasq-upgrade OUT`.
- Offline test: `tests/dnsmasq-upgrade/run.py --rootfs MR21.1-ROOTFS [--rootfs22 MR22.1-ROOTFS]` (stock opkg, BusyBox
  and both dnsmasq binaries under qemu-arm; see its docstring).
- Forwarding and cache test: `tests/dnsmasq-upgrade/cache.py [--binary FILE]` (qemu-arm, a private network namespace,
  a counting fake upstream): 14/14 on `2.93-6`, 13/14 on `2.93-4`/`2.93-5` (the malformed SOA rdlength case: the
  NXDOMAIN is cached). Before that case was added (12 checks): 12/12 on `2.93-4` and `2.93-1`, 9/12 on `2.93-2` and
  `2.93-3` (SRV, NXDOMAIN and NODATA not cached). 14/14 on `2.93-7`. With three more SOA cases (20
  checks): 20/20 on `2.93-9` and `2.93-8`, 18/20 on `2.93-7` (NXDOMAINs whose SOA rdlength omits all or the last
  byte of the numbers are cached).
- Client-subnet test: `tests/dnsmasq-upgrade/ecs.py [--binary FILE]` (the same set-up). With `--add-subnet=24`: the
  forwarded option, a matching reply answered, a mismatched one and a 3- or 2-byte one at the end of the reply
  discarded. Without it: a 2-byte client option leaves the answer cacheable, a /24 one makes it uncacheable, a /0 one
  leaves it cacheable. 15/15 on `2.93-9`, `2.93-8`, `2.93-7` and `2.93-6`: the reads `c936b17` removes stay inside
  dnsmasq's packet buffer (on UDP the bytes past a query are zeroed), so the test guards the reordered checks, not the
  reads.
- DHCP host name test: `tests/dnsmasq-upgrade/wpad.py [--binary FILE]` (qemu-arm, a private network namespace, a veth
  pair): the firmware's two rules against nine client names. 9/9 on `2.93-9`, 5/9 on `2.93-8` (four names tell the two apart).

## Design

- **Bind mount, not a file swap.** `/etc/init.d/dnsmasq-upgrade` bind-mounts `/usr/lib/dnsmasq-upgrade/dnsmasq.sh`
  over `/usr/sbin/dnsmasq` (S18 at boot, before S19dnsmasq; live on install). The firmware's file is never written,
  so a reboot or power cut at any point leaves either the stock binary or a complete bind; removal unmounts. A file
  swap would survive reboots with a bad binary, and opkg's own record of `dnsmasq-full` would no longer match.
- **The wrapper** keeps the stock init script, GUI and Transformer path unchanged. It runs 2.93 unless an instance's
  configuration needs 2.83 (`dns-filter` from UCI `dhcp.dnsrule` or TR-069 `Device.X_000E50_DNSRule`,
  `sticky-servers`, `dnsset`-tagged servers, or anything `dnsmasq --test` refuses); then that instance runs the
  stock binary from `/rom`. It also gives the `dnsmasq` ubus object to one instance: the stock init passes a bare
  `enable-ubus` to every instance, which 2.83 tolerates and 2.93 (since 2.86) refuses at startup, so the guest
  instance (and any instance tch-gui-unhide adds for a new LAN interface, or its `guest-restore` recreates) would lose
  DHCP and DNS. Transformer's `uci.dhcp.dnsmasq.{i}` map has no `ubus` parameter and tch-gui-unhide never sets it, so
  a UCI `dhcp.guest.ubus=0` would be lost whenever those tools recreate a section; the wrapper needs no UCI change.
- **Fail-safe.** A pending mark on flash before every bind; a detached check confirms after 90 s of healthy service
  (every instance running, the ubus object present, DNS on 127.0.0.1) or unbinds and restarts the stock dnsmasq at
  the end of a 300 s window. A reboot before the check counts as a failed attempt; after one (`max_failed`), the
  stock dnsmasq stays until `/etc/init.d/dnsmasq-upgrade reset`.
- **2.93-5** (same binary, scripts only; the 22 Nov 2026 review's D1-D8 and X1):
  - every instance but the ubus owner runs without `enable-ubus`, also one the wrapper keeps on the stock 2.83 (a
    guest on 2.83 could otherwise take the object before main's 2.93, which then exits at every start); the owner
    and the health check use the real section names (`uci -X`), so an anonymous `config dnsmasq` section works;
  - `revert` lasts across boots and upgrades of the package (`/etc/dnsmasq-upgrade/reverted`) until `apply`;
  - the pending mark and the failed count are read back after writing; a boot that can't write them doesn't bind,
    and a failed count that can't be written keeps the pending mark (written with `:` in a subshell: a failed
    redirection of that special built-in would end the script);
  - after the confirmation the check keeps running: every 30 s it asks procd (`ubus call service list`) for instances
    that it still has but no longer runs (procd stops respawning after repeated exits), and after two such checks it
    unbinds, restarts the stock dnsmasq and counts a failed attempt. This covers repeated 2.93 crashes at any uptime, once procd gives up: every
    stock 20.3.c image lists dnsmasq in `system.@coredump[0].reboot_exceptions`, so its crash doesn't reboot the
    router (review M1);
  - a soak (`soak`, an hour after the bind): a bound boot that the firmware records as ended by a crash or the
    watchdog within it counts as failed, also after its confirmation, and only a boot that stays healthy that long
    clears the count (a confirmation, by the check or by hand, doesn't: with any `max_failed` a crash loop adds up); the window closes at `soak` either way, and an unhealthy bind then keeps its count. `reset` while bound keeps this boot's marks. With `max_failed` 2 or more, a failure that always comes after the soak (a watch revert) never reaches the limit, because each soak clears the count first.
    `bound-boot` is written with the pending mark and removed at the end of the soak; the next boot reads the reason
    S11warmboot leaves in `/var/state` (`system.warmboot.reboot`: 1 CRASH, set by core-handler before a coredump
    reboot; 13 WATCHDOG), or `/proc/prozone/reboot` with the panic record copied first (the proc file reports no
    size). Any process's crash in the soak counts, not only dnsmasq's; after it, none (an unrelated crash weeks later
    doesn't drop the package back to the stock dnsmasq; a crash loop slower than an hour isn't seen). Not counted:
    reboots recorded as CLI, GUI, PWR and the others, including a `watchdog-tch` reboot after Transformer died without
    a core (its `reboot` goes through warmboot's stop, which records CLI). The watch counts only instances the
    wrapper started on 2.93, parses procd's reply with jshn, and needs two samples in a row; slow respawn loops that
    procd never gives up on, and hangs, aren't seen;
  - a stale `check.pid` is signalled only when its command line is the check; a failed count that can't be written
    keeps a pending mark for the next boot; a non-owner whose configuration copy can't be written
    runs the stock dnsmasq recorded as `stock-ubus`, which the health check reverts;
  - the boot hook binds only in `boot`; `start`, `restart` and `reload` by hand change nothing (they said "bound" and
    then failed the check, which held the package); `unbind` (and so `prerm upgrade`) stops a running check; after an
    upgrade whose `apply` is held, dnsmasq is restarted (`settle`), so the previous version's 2.93 doesn't stay
    running unbound; README and control state the 6.5-minute window instead of "at once".
- **2.93-6** (binary only): patch 0007 (`035eaa2`); the scripts are those of 2.93-5 with the new binary's pin.
- **2.93-7** (binary only): patch 0008 (`c936b17`); the scripts are those of 2.93-5 with the new binary's pin.
- **2.93-8** (binary only): patch 0009 (`1f203d2`); the scripts are those of 2.93-5 with the new binary's pin.
- **2.93-9** (binary only): patches 0010 and 0011 (`4f4c6e2`, `dba2f52`); the scripts are those of 2.93-5 with the new
  binary's pin.
