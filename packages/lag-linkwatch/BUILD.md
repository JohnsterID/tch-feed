# lag-linkwatch

Optional add-on to `lag`: `/usr/sbin/lag-linkwatch` tells the stock Ethernet driver about a bond member's lost link
as soon as the PHY shows it. User documentation: `docs/link-aggregation.md`, step 7.

- **Why.** The stock driver hears of a link change only from `swmdk`, which scans the PHYs once a second and sends
  the ETHSWLINKSTATUS ioctl on a change. Until then bonding and the glue see the member as up and keep sending into
  the dead link. The helper polls each member's PHY status register (BMSR, ETHGETMIIREG) every 20 ms. When two
  reads in a row show the link bit clear while the netdev still has carrier, it sends the same ioctl with link 0
  (carrier off within ~10 ms). Link up is left to `swmdk`.
- **False downs.** `swmdk` keeps the last state it saw per port and reports changes only. The helper's reads also
  clear BMSR's latched-low link bit, so `swmdk` misses glitches shorter than its scan. A loss reported by the helper
  that `swmdk` never saw would leave the port without carrier for good, so the helper reports the link up itself in
  three cases:
  - once the PHY has read up for 1.5 s with carrier still off. Speed and duplex come from the PHY's registers 0, 4,
    5, 9 and 10, or from the netdev's values before the loss if they do not resolve. A failed report is retried.
  - when it stops (SIGTERM, SIGINT, SIGHUP) with such a member pending, also for an admin-down member. If the PHY is
    still down it polls for up to 3 s, until carrier is back, the PHY is up, or the PHY has been down 1.2 s (`swmdk`
    has then seen it).
  - a member found at start with the PHY up and no carrier is taken over as pending.
- **Members.** `bond0`'s slaves at start, as `ethN:1:N` (the SF2 LAN port N is unit 1, port N in the driver). A
  member released by hand stays watched until the next `lag start`. The helper asks the driver (ETHSWGETIFNAME) and
  refuses a member whose (unit, port) names another interface. A refusal goes to the kernel log and to logread
  (procd `stderr 1`), and the other members are still watched; with none left the helper exits 2 and procd's
  respawn threshold ends the retries.
- **Crash safety.** The stock `/sbin/core-handler` reboots the router after a core dump of any binary not in
  `system.@coredump[0].reboot_exceptions`. The helper makes itself non-dumpable first (`PR_SET_DUMPABLE 0`), so a
  crash ends the helper alone. On a DJA0231 a non-dumpable SIGSEGV reached no handler; a dumpable one did.
- **Service.** `/etc/init.d/lag-linkwatch` is a procd service with no boot link (`respawn 3600 5 5`,
  `term_timeout 6`, `stderr 1`). `alive` finds the helper by `/proc/PID/exe`: `pidof` would also match a shell
  running the init script, and rc.common's own `running` is procd's view, gone as soon as the stop is sent.
  `restart` is `stop_wait` and then `start`. `/etc/init.d/lag` starts it at the end of a successful start and runs `stop_wait` (stop, then
  wait up to 8 s for the exit) before it releases any member. `postinst` starts it when `bond0` is already up;
  `prerm` runs `stop_wait`, on an upgrade too. `Depends: lag (>= 2026.11.20-3)`: older `lag`
  versions have no hooks.
- **Logging.** To the kernel log, prefix `linkwatch:`: a burst of 20 lines, then one a second.
- **Layouts.** Stock `bcm_enet.ko` `a32522fc…` (DJA0230 and DJA0231 MR21.1) and `25956f1f…` (MR22.1, the same
  code; both run on a DJA0231):
  - SIOCETHCTLOPS 0x89FB, 80 bytes: op@0, val@12, sub_port@16, phy_addr@20, phy_reg@24, flags@28. Ops 21
    (ETHGETPHYID) and 5 (ETHGETMIIREG).
  - SIOCETHSWCTLOPS 0x89FD on `bcmsw`, 456 bytes: op@0, unit@8, port@12, type@28 (3 = set), status@36, speed@256,
    duplex@260, ifname@292. Ops 44 (ETHSWLINKSTATUS) and 55 (ETHSWGETIFNAME).
  - `swmdk`, `libethswctl.so`, `ethswctl` and `ethctl` are byte-identical on the three roots.
- **Cost on a DJA0231.** About 0.5 % of one core for two members (the process's utime+stime over 10 s); 38 KB, RSS
  48 kB.
- **Build** (reproducible; the source's and the binary's sha256 are pinned in the script):

  ```sh
  scripts/build-wireguard-tools.py toolchain ...           # the same toolchain as wg (see wireguard-tools/BUILD.md)
  scripts/build-linkwatch.py --work /tmp/lwbuild --toolchain /tmp/tc --install
  scripts/licence-notices.py write --dl DIR --package lag-linkwatch   # DIR with musl-1.2.3.tar.gz
  ```

  `src/linkwatch.c` is compiled with `-std=gnu11 -Os -Wall -Wextra -Werror -mcpu=cortex-a9 -mfloat-abi=soft
  -static -Wl,--build-id=none`, with the build directory mapped to `.`, then stripped. `2026.11.20-1`:
  `cb63869d4be059e2d435fd74716b37dd5ce620620e91076ee535a3ab490f14a7`. Two builds in different
  directories, one with `CFLAGS`/`LDFLAGS` in the environment, gave the same bytes.
- **Licences.** Our code, GPL-3.0-or-later (`tch-feed-COPYING`), statically linked with musl (MIT,
  `musl-COPYRIGHT`).
- **Test:** `tests/lag-linkwatch/run.py --rootfs ROOTFS`. It runs the source's two host harnesses
  (`src/test/harness.c`, `src/test/harness_io.c`) and their mutants, then the package, install and init-script
  checks. `tests/lag/run.py` covers `lag`'s two calls.
