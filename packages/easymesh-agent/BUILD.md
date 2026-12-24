# easymesh-agent

The IOPSYS EasyMesh agent stack on a 20.3.c router, over the stock wireless: `ieee1905d` (with its map extension),
`mapagent` and, optionally, `mapcontroller`, EasyMesh version 6 with DPP (libdpp), on a private `ubusd`, with
`wifimngr-tch` serving the `wifi.*` API from the stock hostapd. EXPERIMENTAL.

2026.12.12-1 carries fixes from IOPSYS upstream (`easymesh/patches/iopsys/25`-`29`): the controller asks a client's own
agent for its capabilities (checked on a DJA0231 with a scripted second agent on the LAN), compares whole SSIDs, and
the 1905 daemon drops the link of a backhaul station that left.
2026.12.13-1 fixes a delay found on the first two-router run (`easymesh/patches/iopsys/30`): an agent that was already
running when the controller started took the controller's interface address and its AL MAC for two controllers and
refused its configuration for 80 s. From the controller's start to the applied M2: 89, 89 and 90 s before, 9, 10
and 10 s after.
2026.12.13-2 changes comments in two scripts only.
2026.12.15-1: `apply-rollback.sh` keeps its transactions in `/tmp/apply-rollback` only when that is root's own
directory (mode 0700, transactions 0700); anything else there is moved into a new directory of a random name and
logged. Its batch check refuses a `rename` to a value that looks like a password or key, as it already did for
`set`, and to anything but a plain name; a batch that would change a password or key option through its section
(deleting, re-creating or renaming it) fails its dry run. A traffic separation change installs its isolation rules
before its bridges come up, beside the applied layout's, and starts only when all of them are in. Both rule sets
stay until apply-rollback is done with the change: confirmed, the new layout's alone; rolled back (also after a
failed confirm, a failed check or, with `ts_confirm manual`, the deadline), the applied layout's alone. Meanwhile
further changes wait for it, a request made while the state is being read or confirmed is applied afterwards, and a
teardown is refused. A start that fails after apply-rollback committed the change (it gave up waiting, or a check
failed) leaves the change pending until apply-rollback has undone it. The change is recorded with the state in `/etc`
before apply-rollback starts it, and nothing starts without that record, so a service restart at any point loses
only the confirm token: the rules stay, and later changes, including one that waited, follow once apply-rollback is
done. A rollback whose reload or file restore fails ends `rollback_failed`; its layout's rules then stay, and TS
stays, until `ts.sh recovered` (after checking the running state) or a teardown. The planner works from the same copy
of the wanted layout as the isolation rules, and a copy that fails refuses the apply. A `keep none` that waited for a
pending change is applied after it. A confirm whose layout or held options can't be saved returns failure and is
finished by the next check. The apply lock is a `flock` on `/var/lock/easymesh-agent-ts.lock`, outside the run
directory a service restart empties, so a confirm a restart cuts short still holds it: no other change is admitted
before it is done, and it finishes only its own change. A change that waited is still applied when the applier for
it can't be started at once, and a writer whose edit's applier couldn't be started returns failure; the same command
again starts it. `last` keeps a `rollback_failed` result. A `recovered` keeps the record when ebtables refuses a rule
removal, when it can't list the chain (unless it lists the table without it) or when the record can't be removed, so
it can be run again, and it never finishes TS under a newer pending change. The boot guard checks its restore: a
file it could not restore leaves the change `rollback_failed`, not `rolled_back_at_boot` (the guard goes all the
same, so no later boot puts old files back over what was confirmed since). A change whose apply-rollback worker
hasn't got going 300 s after its admission is given up only through apply-rollback's `abort`, which fences off a
worker that hasn't started (it then never applies the change) or undoes one that ended before committing anything
(its staging reverted, its lock let go); a worker that runs, however late and of whichever helper version, keeps the
change pending with both rule sets. A recorded PID counts as the worker or timer only with its command line. The
record also holds the SHA-256 of the files the change was admitted on: when apply-rollback's own record is gone after
a reboot and no boot guard restored the change (a confirm cut short by a power loss), files that are the change's
layout finish it as confirmed, and files that are neither keep both layouts' rules, as after a `rollback_failed`
(checked against the held options the change was admitted with, so a confirmed move of a BSS doesn't read as an
outside edit). `abort` and the dead-man timer each claim the transaction (`timer.claim`) and the first decides, so a
timer started by a worker that died restores nothing once abort has succeeded; abort fails, and keeps the
transaction, when a revert fails, something is still staged or its result can't be written. An abort that reverted
the staging and then couldn't remove the boot guard doesn't revert again when run again (`reverted`), so an edit
staged since stays. A boot guard that could
not restore a change keeps its directory, without its backups, as a lasting record: after a further reboot `status`
still says `rollback_failed` (ts.sh drops the record with `forget` once it has read it, and tries again at its next
check when that fails), also on a full overlay; when even its `pkgs` can't be removed, the guard and its boot hook stay
whole and the next boot tries the restore again. A guard missing any of its backups (a removal cut short) restores
nothing; guards are removed by a rename out of the hook's sight first. A boot restore that verified settles the change
(`rolled_back_at_boot`) only once its guard can't restore any more (renamed away, or else its `pkgs` removed before
its backups); a guard that stays whole keeps the hook, and the change is `rollback_retrying` (restored) until the next
boot restores it again and clears it, or `retire`. A directory such a removal leaves behind is marked restored:
`status` reads it as `rolled_back_at_boot`, not as a failed restore, and a later run of the hook removes it. `abort` knows a timer
that claimed first by its command line (with any detach method, before it has written its PID), runs once at a time
per transaction (`flock`), and reverts staging only under apply-rollback's lock; the timer rolls back on TERM/INT only
after its claim, and restores nothing once the transaction was given up before its commit (aborted, or a failed
backup, staging, guard or arm), also on a signal; a signal while it restores lets the restore finish. A guard that can
still restore after a failed restore (its `pkgs` couldn't be removed at boot, or a runtime restore whose files didn't
verify) is `rollback_retrying`, not settled: ts.sh keeps the change pending, a later change of the same packages is
refused (`refused_guarded`) until a boot has restored them, `forget` keeps it (exit 3), and `retire ID` gives up such a
guard (or one a power cut left without its transaction) for an operator who keeps the files as they are. A guard
that can still restore is `rollback_retrying` also when the transaction's record in tmpfs is gone (a boot whose
hook couldn't make its directory there): `status` says so from the guard itself, so ts.sh keeps both layouts'
rules rather than take the files for a confirmed layout, and `retire` settles it as above (one the hook restored
keeps the hook's record, `failed` = `restored`, so `status` says `rolled_back_at_boot` until the next boot's hook
removes it; one that never restored, also a guard a cut installation left, keeps its directory without `pkgs` as
the record that it was given up, `rollback_failed`, until `forget`). A worker or
abort that can't record itself as the lock's owner leaves no lock and changes nothing; a lock left by a transaction
abort gave up is taken as stale by the next start. ts.sh lists a boot guard's record before it drops the transaction
and removes it after, from a list (`ts.forget`) that outlives a teardown; `cleanup` doesn't wait for a running apply
(the apply after it takes the rules out) and leaves a pending change's rules until it is settled, and a
`rollback_failed` layout's until `recovered` or a teardown. `retire` checks the record it leaves (`failed` =
`retired`) and fails, to be run again, when it can't write it. The USB copy of a
transaction's state follows the local state, never ahead of it.
`lost_live` and `rollback_failed` put both layouts' rules in at once, and keep their record when they can't. They also
keep the stock options the failed change's plan holds (`foreign.rbfail`, written whole, synced and renamed into place,
past `recovered`, until a plan's own files replace the failed change's: a confirm with no boot guard left, or an
`unchanged` plan with nothing armed; a finish or a new snapshot drops it too): where it left them, their values are
TS's too, so a teardown puts them back (it used to leave an interface's `ifname` list as the failed change had made
it). An option only the failed change held is TS's at its pre-TS value as well (its files restored after all, or a
later change put it back), so later plans aren't refused for it; a cut line of the record is skipped. A transaction an
older version admitted (no `armed.want`) has no such record.
`ts.sh links` re-syncs the rules under the apply lock when they are due (with a change on its way, the apply syncs
them). The lock files stay in `/var/lock`, also when the package is removed. A teardown
holds the apply lock until its rules are removed. Writers of the wanted layout take turns under
`flock`; one that can't get the lock in 30 s fails and says so (a lock is never taken over), and a BSS is put into a
VID together with its isolation entry, in one edit. The isolation chain's policy is RETURN, so frames it does not drop meet the FORWARD rules after
its jump (a new ebtables chain's policy is ACCEPT). It changes by difference, new rules first, and records the rules
it holds, so a rule ebtables refuses leaves the others in place; without the record (after a service restart) the
rules go in again before the listed ones are deleted (a listed rule ebtables refuses to add again keeps its copy),
and the chain is never flushed. Putting back a lost jump to it
flushes the Flow Cache flows of every interface it names, and a flush that fails is tried again at every later sync
until it succeeds. An apply whose flush failed on a netdev of a rule the new layout adds applies nothing (the applied
layout's rules alone stay): a flow learned before a rule bypasses it, and nothing syncs while a change waits for its
confirm. It is tried again by itself (after 30 s, doubling, five times; then at the next request). A failed flush the
new rules don't owe (a change that only removes rules, a teardown) holds nothing up.
`cleanup` exits 1 when ebtables refuses one of its removals (the rule stays; run it again).
A boot guard whose rename fails is marked restored (`failed` = `restored`, read back) before its `pkgs` goes, or else
stays whole (`rollback_retrying`, the hook kept); the directory keeps that record until a later boot renames it
away. The package's postinst replaces a boot hook an older version wrote (`apply-rollback.sh rehook`), so a pending or
cut-short change of that version meets this version's hook at the next boot; where the hook has gone, none is made.

## Build

`scripts/build-easymesh.py build --dl DL --toolchain TOOLCHAIN --work WORK --install` builds the three daemons from
the pinned IOPSYS sources, our patch series `easymesh/patches` and the static libraries (see `easymesh/BUILD.md`),
checks them against their pins and copies them to `root/usr/lib/easymesh-agent/` (git-ignored). The config paths
are compiled in as `/var/run/easymesh-agent` (tmpfs), the init script's run directory.

## Files

- `/etc/init.d/easymesh-agent` (procd): renders the UCI templates of `/etc/easymesh-agent/` into the run directory
  (the AL MAC, the credentials from the stock wireless configuration, the profile), and starts a private `ubusd`,
  `wifimngr-tch -S` on that bus, `ieee1905d`, `mapagent` and, with `easymesh_agent.main.controller` 1 (the
  default), `mapcontroller`.
- `/etc/config/easymesh_agent`: `main.enabled` (0 when installed), the role, the radios and the traffic separation
  options.
- `/lib/wifi/multiap`, `multiap-bsta`, `multiap-tch-apply.lua`, `multiap-tch-bsta.lua`: the platform scripts
  map-agent calls. M2 results are applied through Transformer, as the GUI does, so the stock wireless
  configuration stays the one source of truth.
- `/usr/lib/easymesh-agent/`: `apply-rollback.sh` (a configuration change with a timed rollback),
  `ts.sh`/`ts-plan.lua` (R2 traffic separation), `radio-caps`, `bsta-disallow`, and on map-agent's `PATH`
  `bin/uci` (drops map-agent's bare `uci commit wireless`, which would commit the system's pending wireless
  changes) and `bin/uuidgen` (Homeware has none).

## DPP onboarding

map-agent claims DPP onboarding in its Profile-2 AP Capability TLV. For a Wi-Fi Enrollee that needs an event tee in
the stock hostapd: the tee hands the Enrollee's DPP action frames to wifimngr-tch, and its DPP GAS filter keeps
hostapd's GAS server from answering the configuration request first (status 59). This feed ships no tee. So the
init renders the agent's `dpp_onboarding` (easymesh/patches/iopsys/24) as `1` only when the running hostapd has a
tee with the DPP GAS filter, and as `0` otherwise. It decides at each start and logs the value.
`tests/easymesh-agent/dpp_onboarding.py` covers the five cases.

## Install and remove

- `preinst` refuses a `/lib/wifi/multiap` that is not from this package.
- `postinst` enables the init script; the service starts only once `easymesh_agent.main.enabled` is 1. Turn the
  stock EasyMesh (multiap) off first.
- `prerm` stops and disables it; `postrm` removes the run directory. On an upgrade the boot link stays as it was
  and `postinst` starts the stack again if it was running.

## Licences

The daemons are BSD-3-Clause (IOPSYS), with the woziwrt patch layer and our patches under the same licence. They
link libeasy, libwifiutils, libdpp, libnl, uci and libubus (LGPL-2.1), libubox (ISC and BSD), json-c (MIT),
OpenSSL 1.1.1zj-jz1 and musl statically. `scripts/licence-notices.py` writes each notice and licence text into
`/usr/share/licenses/easymesh-agent/`. The pinned sources and `scripts/build-easymesh.py` rebuild and relink the
daemons; `scripts/fetch-sources.py` fetches the inputs (GitHub first where it holds them).
