# netifd-proto-wireguard

- Source: OpenWrt `package/network/utils/wireguard-tools/files/wireguard.sh` on `openwrt-24.10` (same file as
  `openwrt-23.05`; last changed in `5406684087815d3f66df9d8318e15db7137148f5`), sha256
  `d96d40140aa5640aec319111ef22f8fcd13be4823e3feb85ba9bb4517b23c7f6`. Its header licenses it under Apache-2.0
  (Dan Luedtke), so the adapted file keeps Apache-2.0 and lists its changes at the top; the package scripts
  (`postinst`, `prerm`, the iface hotplug hook) are GPL-3.0-or-later.
- Not based on `openwrt-25.12`: that version uses `wg syncconf` from stdin, `renew_handler` and `peer_detect`,
  which netifd 2020-03-26 (stock 20.3.c) doesn't have.
- Target (stock 20.3.c MR21.1, VBNT-V and VCNT-A imports): netifd `2020-03-26-a250e254-1`, BusyBox 1.31.1, `ip-full`
  5.5.0 (`/sbin/ip`), `uci` 2020-01-27-e8d83732, `kmodloader` as `modprobe`/`insmod`, `/lib/netifd/netifd-proto.sh`
  sha256 `4a24e374…` (identical in both imports). The stock `uci` has no `-t`, so upstream's `private_key generate`
  fails there; this version commits the generated key only when no other network changes are staged.
- Endpoint names (2026.10.11-2): upstream passes `Endpoint=<name>:<port>` to `wg setconf`, and wg retries a name
  that doesn't resolve 15 times with back-off (`WG_ENDPOINT_RESOLUTION_RETRIES`), about 155 s when DNS doesn't
  answer, then fails the whole interface (OpenWrt issue #24511; openwrt-25.12 behaves the same, main's ucode handler
  leaves such an endpoint out since 18 November 2026). This version applies names after `setconf`, one attempt per peer
  (`WG_ENDPOINT_RESOLUTION_RETRIES=0`), adds a peer whose name fails without its endpoint and retries it in
  the background; `etc/hotplug.d/iface/90-wireguard-endpoints` (GPL-3.0-or-later) wakes the retry when another
  interface comes up. Details in the handler's header. OpenWrt's `wireguard_watchdog` (cron re-resolution of
  peers with stale handshakes) is not shipped.
- Endpoint host route and uplink changes (known limitation, seen with a Wi-Fi backup uplink): as
  upstream, the handler calls `proto_add_host_dependency` for each endpoint address. netifd then adds a /32 host
  route through whichever interface routed to the endpoint at setup, and moves it only when that interface goes
  down. So a tunnel set up while only one uplink was up keeps its host route on that uplink after a better one
  comes up: an endpoint on the backup uplink's own subnet stayed routed via the main WAN, and after a failback a
  tunnel can stay on the backup uplink until that goes down. Workaround: `option tunlink '<interface>'` pins the
  dependency to one uplink. Not changed here; re-evaluating the route on every `ifup` would restart tunnels, and
  needs a test with an internet endpoint first.
- Nothing is compiled; `ipkg-build.py` packs the files as they are, after `licence-notices.py write --package
  netifd-proto-wireguard` (its notices come from this repository, so `--dl` may name any directory).
- Offline tests: `tests/netifd-proto-wireguard/run.py` (stock BusyBox under bubblewrap/qemu-arm, stub `ip`, `wg`
  with scripted name resolution, `ubus`, `modprobe`, `logger`; compares with upstream's handler) and
  `tests/wireguard-tools/run.sh --handler` (the handler with the real ARM `wg` against wireguard-go, names through
  wg's own resolver).
- `2026.12.12-1` ships the same files as `2026.10.11-3`; the control file gained `Maintainer` with an address, `Source`
  and `SourceDateEpoch`.
- `2026.12.14-1`: the handler declares `enabled` to netifd. netifd compares only declared options on a `network reload`,
  so `option enabled '0'` had no effect on a running tunnel: peers that were connected stayed connected until the next
  `ifdown` or boot (found with tch-gui-unhide's page, whose "enabled" switch does just that). OpenWrt's handler has no
  such option.
- `2026.12.15-1`: the handler's runtime files (the `wg setconf` file with the keys, the retry PID and endpoint lists)
  are in `/var/run/wireguard-netifd`, a directory that must be root's own with mode 0700 (anything else there is
  moved aside and logged), instead of `/tmp/wireguard`, which another account could create first. The background
  endpoint retry is a new shell with only the interface name, its ifindex and `nohostroute` as arguments (as a
  subshell of the handler it kept netifd's arguments, the interface configuration with `private_key`, in a command
  line any account can read); it is signalled or stopped only when its command line is that interface's retry. A
  generated private key reaches `uci` on standard input, not on a command line. `postinst` stops a retry that the
  previous handler started and hands the peers it was still waiting for to this handler's retry (in a session of its
  own, so a hangup of the installer's terminal doesn't end it), which then does what the previous one would have done
  once a name resolves (the endpoint set in place with `nohostroute 1`, the interface set up again for its host route
  otherwise), so the upgrade takes no tunnel down; only when that can't be done, or when nothing was pending and
  `nohostroute` isn't 1 (the previous retry may have resolved a name and not yet added its host route), is the
  interface set up again at once. It takes a recorded PID as that retry only when the process is root's
  and its command line is that interface's retry.
- `2026.12.15-1` (review round 7): the setup and teardown of an interface, and the postinst's handoff, take turns under
  a lock of its own (`flock`, `/var/run/wireguard-netifd/IF.lock`; the teardown waits at most 3 s, inside netifd's
  teardown timeout, a setup 30 s; every background process is started without it), so a setup during the upgrade
  keeps its pending peers and retry. The postinst waits for the previous retry to end, hands over the peers it was
  still retrying on the link it served, and sets the interface up again instead when that retry was stopped
  between its down and its up, or when a peer whose `endpoint_host` is a name has an endpoint without a host route
  (with `nohostroute` not 1; a learned endpoint is never routed and doesn't count: that of a dial-in peer, or of one
  still being retried, see round 15, unless that retry was stopped in a round of tries: the endpoint may be the one it
  had just set).
- `2026.12.15-1` (review round 8): the postinst reads every peer section (one without a public key, or disabled, is
  skipped as the handler skips it) and hands over only rows the configuration still asks for (the same key, name,
  port and keepalive), so a link this handler set up again since doesn't get back an endpoint taken out of it; a row
  the configuration no longer asks for has the interface set up again from its configuration. A setup of the previous
  handler still running under netifd is waited for (up to 15 s) before the rest. When
  `/tmp/wireguard` isn't root's own directory (another account made it first, or a link), its files aren't read. The
  previous handler's retries are found by their command line (root's, orphaned, that interface's setup), stopped, and
  their interfaces set up again.
- `2026.12.15-1` (review rounds 13 and 14): the postinst records the work a previous retry owes
  (`/var/run/wireguard-netifd/IF.legacy-owed`, with the link it served) before it stops that retry, and removes the
  record once the work is done, so a run after one cut short finishes it. The record also stays when netifd didn't take
  the restart's `down` or `up` (the `up` is tried three times): the next run (the package installed again, or upgraded)
  sets the interface up again, unless an `ifup` has since (a newer link), or it is disabled or no longer configured
  (in netifd, round 20).
  An `ifdown` in between can't be told from the missing `up`, and is undone by that run.
- `2026.12.15-1` (review round 14): the hotplug hook wakes the retry with SIGURG (ignored by default), not SIGUSR1: a wake
  while the new shell still read the handler (WAN coming up as the setup ends) ended the retry, and the name was never
  tried again. A wake between the start of the retry's sleep and its PID being known no longer waits out that sleep.
- `2026.12.15-1` (review round 15): a peer that has called in while its configured name is still unresolved has an
  endpoint, learned from its packets, and stays on the previous retry's list: it is handed over too, so its name is
  still tried (it was dropped, and with `nohostroute` not 1 the interface was set up again for it). The exception, with
  `nohostroute` not 1: a retry stopped in a round of tries (its list of the next round there) may have just set that
  endpoint, so one without a host route still has the interface set up again instead of a handover. The handover doesn't
  ask `wg` any more; when `wg show` fails while host routes are checked (`nohostroute` not 1), the interface is set up
  again (a failure was read as "nothing owed"). A previous retry is also looked for by its command line when
  `/tmp/wireguard` is gone or doesn't list it (the directory's owner, if another account made it, can rename it), and
  counts only with its output on `/dev/null`, as the handler started it: a name's lookup left by a setup netifd killed has
  the same command line. One found so whose interface has no link is stopped, or left to finish its own `up`; an
  interface taken down isn't brought up for it (a record an earlier run left still is, see rounds 13 and 14).
- `2026.12.15-1` (review round 16): when the PID file names a previous retry that is still running, or an earlier run's
  record says one was stopped, the postinst stops the interface's other previous retries found by their command line
  (root's, orphaned, output on `/dev/null`) right after it, before it decides the rest: before this, an older one
  stopped only after the handover could set a handed-over peer again with keepalive 0, and an installer cut short in
  between had the next run set the interface up again. A retry still running 40 s after its TERM (a `ubus` call times
  out after 30 s, a `wg set` makes one lookup) is killed, held while the command it runs goes first, so no `wg set` of a
  previous retry found so follows the handover. When one of those other retries was in the middle of a command (3 s or
  more to end, or killed), the interface is set up again instead of a handover if it has a link now (recorded at once):
  a peer it set need not be one still pending (its list may be of an older link). A lookup that fails slowly counts too,
  and then costs a needless restart; that takes a second previous retry of the interface. The restart's detached shell
  removes the record once netifd took the restart (or found a newer link), so an installer cut short after that and an
  `ifdown` since no longer have the next run set the interface up again.
- `2026.12.15-1` (review round 17): a previous retry stopped in a round of tries (its list of the next round there) may
  have been in a `wg set` that set a pending peer's endpoint with keepalive 0, and ended before it set the keepalive
  again; with `nohostroute 1` that peer was handed over with its keepalive off, which stayed off while its name failed.
  A peer whose `endpoint_host` is a name and whose keepalive is off now gets its configured one again (1 to 65535) on
  the link the previous retry served, at the handover or when nothing was pending: the setup gives every such peer its
  keepalive, resolved or not, so off means that `wg set`, also from another previous retry stopped just after one. A
  failing `wg show` or `wg set` there has the interface set up again instead (review round 18: also when the retry
  wasn't stopped in a round, and when nothing was pending, where it was ignored before).
  When the record of the work owed can't be written (no run directory of root's own, a full tmpfs), the postinst no
  longer stops that interface's previous retries: stopped, an installer cut short after that, or a restart netifd didn't
  take, left the work with nothing to finish it. They are left running with their files, as before this package (the
  configuration stays on their command line until they end), and said so; a retry found only by its command line whose
  `/tmp/wireguard` is renamed, gone or another user's is still stopped and its interface set up again (left running, it
  would end at its next try without trying, or go on with rows another user can change), unless this handler has no
  run directory at all (its setup can't run then, and a restart would leave the tunnel down): then it is stopped only,
  and said so; once the record can be written, an `ifup`
  sets the interface up under this handler, and they end at their next try (a reinstall of the same version is refused
  by the prerm while a WireGuard interface exists; the next upgrade's postinst stops them). A change of `nohostroute` in UCI since the setup is not followed by the retry's own policy:
  the setup that the previous retry's restart runs reads `nohostroute` from UCI as well, so the result is the same.
- `2026.12.15-1` (review round 18): with nothing pending, the keepalive is set again under the interface's lock and
  only on the link the previous retry served: an `ifup` with a changed keepalive at that moment kept the value read
  before it. Two points are known and left as they are. A keepalive committed in UCI but not yet applied is set early on
  a peer whose `endpoint_host` is a name and whose keepalive is off (the configuration's own value; limited to the rows
  of the retries' lists, the repair would miss a peer that a second previous retry of the same link set just before it
  was stopped). An `ifdown` that netifd takes between an `up` of the restart's that it didn't take and the next try is
  undone by that try: netifd shows the operator's `down` and the restart's own alike, and without the tries one lost
  request leaves the tunnel down.
- `2026.12.15-1` (review round 19): the handover and the keepalive repair no longer go on without the interface's lock
  when something else has held it for 30 s (a setup or teardown stuck that long; the handler's own steps go on without
  it then). Without the lock, the link checked there could be replaced before it was acted on, so a newer link got the
  keepalive read before an `ifup` changed it. The interface is set up again instead once the lock is free, and a newer
  link by then is left alone. A restart decided in this run, while the previous retry's link was still there after the retry
  the PID file names had ended and no previous retry was caught setting the interface up again (one removes the PID
  file before its own `down`), now leaves the interface down when that link is gone before the restart's own `down`:
  an `ifdown` came in between (or an `ifup`, whose setup then makes the link). Before, the restart's `up`
  brought the tunnel back. An earlier run's record still sets an interface without a link up again, and so does a
  restart for a previous retry stopped in its own `down` and `up` or caught in the middle of a command, because that
  `down` can't be told from an `ifdown` (rounds 13, 14 and 18). The restart's own wait for the lock still goes on after
  30 s. A setup that replaces the link between the restart's check and its `down` is then set up once more from its
  configuration.
- `2026.12.15-1` (review round 20): an `ifdown` while the postinst stopped the retry the PID file names (after it had
  read the link) was undone: with no link left once that retry had ended, the restart wasn't one this run decided with
  its link there. It now leaves the interface down when that retry's PID file is still there (the retry removes it
  before its own `down`), no earlier run's record stands, and no other previous retry was stopped beside it (one of
  those may have sent a `down` of its own; the interface is then set up again as before). An interface that had no link
  already before the stop is now left down too (before, it was set up again). A previous retry found by its command line
  (its `/tmp/wireguard` renamed, gone or another user's) is now stopped once it sleeps between two tries (two looks, up
  to 35 s, as one without a link already was, and once more just before the stop); stopped asleep, it had no `down` of
  its own under way, so an `ifdown` before the restart's `down` is no longer undone there either. One found busy keeps
  its interface's restart from being taken so for the rest of the run, whatever other retries of it sleep (the
  independent review: a second retry asleep had undone that). Whether a restart is still owed is now decided by
  netifd's own interfaces (`ubus call network.interface dump`): a WireGuard interface netifd still runs is set up again
  even when UCI has it disabled or removed and that isn't applied yet (before, the work was dropped while the tunnel ran
  on without the previous retry, so its names were no longer tried); one netifd no longer has owes nothing. UCI is read
  only when netifd can't be asked. Kept as it is: an `ifdown` that netifd takes between the restart's own `down` and its
  `up` is undone by that `up`; netifd shows both `down` requests alike (as with `/sbin/ifup`'s own `down` and `up`).
- `2026.12.15-1` (review round 21): an interface's lock file that can't be opened (something else at
  `/var/run/wireguard-netifd/IF.lock`, a directory say) now counts as a lock not had: the handover and the keepalive
  repair set the interface up again instead, as for a lock held 30 s (before, they went on without it). The restart's
  own wait still goes on without the lock then, as the handler's steps do (round 19). A previous retry found asleep for
  the stop is held (SIGSTOP) from the last look until its TERM, so a wake just after that look can't start its own
  `down` (that `down` left the tunnel down after a stop that counted as made asleep); a watcher of its own lets it go
  on after 10 s, so an installer cut short never leaves it held, and a retry left running gets a CONT. The setup
  records the link it made (`/var/run/wireguard-netifd/IF.link`, its ifindex; forgotten at its teardown and by the
  prerm, since the kernel hands an ifindex out again: after 128 a DJA0231 went back to 25). A previous retry of an
  interface since set up again under this handler serves an older link: held asleep, it is stopped with nothing owed
  (before, its pending peers were handed to the new link and the tunnel was set up again for nothing); found busy, it
  may have set a peer of the new link or sent its own `down`, and the interface is set up again; each other previous
  retry of that interface is looked at the same way (the independent reviews: a busy one was stopped with nothing
  owed, then a second one found by its command line beside one stopped asleep). A previous retry found
  by its command line with no link and busy is left to finish (it may be setting the interface up again itself; its
  `down` can wait longer than the 35 s for it to sleep only when ubusd stalls, since ubus gives up on netifd's answer
  after 30 s); before, it was stopped before its `up`. When netifd can't be asked for its interfaces, the interface is
  set up again all the same: UCI can't say what netifd runs (a disabled interface not yet applied was dropped).
- `2026.12.15-1` (review round 22): a previous retry of an older link stopped asleep on a link this handler made no
  longer counts as owing nothing outright: a round of its across that setup can have set a peer of the new link with
  keepalive 0 and failed to set the keepalive again (that handler goes on after a failed `wg set`), so the keepalives
  are set again under the interface's lock, or the interface is set up again when that fails. The work is recorded
  before the stop as a keepalive repair of that link (`keep:LINK` in `IF.legacy-owed`), so an installer cut short in
  the repair leaves it to the next run, which repairs the same link or, with the link gone or replaced since, does
  nothing (an ifdown isn't undone). When the repair fails, the record stays a repair until the restart's worker,
  just before its `down`, makes it a restart (from there on a missing link may be that `down`'s). The three
  independent reviews found the work lost to a cut, then recorded as a restart, then turned into one too early. The
  hold's watcher sends its CONT every 10 s until the retry or the postinst has ended, so a postinst
  stalled for 10 s between starting the watcher and the STOP, then cut, no longer leaves the retry stopped. When
  netifd can't be asked for its interfaces, a recorded interface that the configuration no longer has as a WireGuard
  one (its protocol changed, or taken out) is left alone with its record kept, for a run that can ask netifd: it may be
  another kind of interface under the same name now (before, it was taken down and up; a disabled WireGuard interface
  not yet applied is still set up again, round 21). Kept: a restart under `enabled 0` committed but not applied takes
  the tunnel down, since the setup reads UCI, as every setup of it does; the previous handler's own retry sets the
  interface up again just the same once a name resolves (checked on a DJA0231), and leaving the interface as it is
  drops the work that round 20 restored.
- `2026.12.15-1` (review round 23): the restart's worker turns a record of its link that doesn't say a restart (a
  keepalive repair, `keep:LINK`, or a handover, `hand:LINK`) into one just before its `down`, and sends no `down`
  when that can't be written (its answer then an empty file, which a tmpfs out of blocks still takes): the record
  stays as it was, and the tunnel up, for the next run. Before, a failed write followed by a refused `up` left the tunnel down and
  the next run dropped the repair's record for want of a link. The hold's watcher lets a held retry go only once the
  postinst has ended (it looks each second), in a session of its own (start-stop-daemon), so a kill of the installer's
  whole process group doesn't leave the retry stopped (but see round 24): a CONT before the TERM let a retry woken meanwhile send its own
  `down`, which the TERM then cut short of its `up`. A previous retry stopped asleep on a link this handler made has its
  keepalives repaired while it is still held, before the stop: when nothing could be recorded (a full tmpfs), a cut in
  the repair leaves the retry, let go, for the next run to find while it still sleeps (in part: at its next try it
  ends, its link an older one, and then nothing is left to say the repair was owed, as before; seen on a DJA0231). The handover records itself (`hand:LINK`) just before this handler's retry starts,
  and writes that retry's list beside the old one, putting it in place whole: a run cut short after the start no
  longer hands the same rows over again once that retry has resolved them and ended (which set a working endpoint to
  a later answer of the name), and one cut short in a handover made again from that list no longer loses its rows.
  The independent reviews found the list truncated in place, a handover's record not made a restart before the
  worker's `down`, the answer lost on a full tmpfs, the group kill, and a restart when this handler's retry ended
  just before the handover was made again (the list gone: done). They also found two ways an operator's `ifdown` was
  undone, one older than this round: a handover made again from an earlier run's list wrote a restart's record before
  its restart (now left to the worker, so a run cut short before it leaves the handover, which the next run finds
  done once the link is gone), and a link gone under the handover's lock counted as a failure, so a restart that
  wasn't NEW set it up again (now exit 5: when the link was there as this run looked, the restart is NEW). A handover
  record overwritten by the scan for a previous retry of the same link, which then ends by itself, is left as it is:
  the run that wrote the record had stopped every such retry.
- `2026.12.15-1` (review round 24): a handover whose record (`hand:LINK`) can't be written (a full tmpfs) still starts
  this handler's retry, and the record of the stop goes just after. Before, a run cut short after that start left the
  record, and a rerun handed the same rows over again once that retry had resolved them and ended, setting a working
  endpoint to a later answer of the name; a cut between the start and the removal still does (a restart instead would
  run the setup on the full tmpfs, which can leave the tunnel without its key). A link gone under the handover's lock
  (an operator's `ifdown`, while the link was there as the run looked) now owes nothing, and its record goes at once.
  Before, the record stayed for the restart's worker to pay, so a worker that couldn't start, or a run cut short
  before it, left a record that the next run set up again (it can't tell that `ifdown` from a `down` of its own). When
  netifd can't be asked for its interfaces, a recorded interface with no link of its name is left alone too, its
  record kept for a run that can ask netifd, unless this run's restart of it is NEW (the worker pays the record) or
  this run wrote the record after reading the link it names (a WireGuard interface netifd had, set up again; the
  independent reviews). An edit back to WireGuard, not applied yet, leaves netifd running another kind of interface
  under that name, and a restart that isn't NEW took it down and up. Limits kept, and now said:
  - An earlier run's record is left as well when the next run can't ask netifd and the link is gone: one whose `up`
    netifd didn't take, or a plain record of a previous retry stopped in its own `down`. The tunnel stays down until a
    run that can ask (or `ifup`), as it can't be told from that other interface (the independent reviews).
  - Older than this round (the independent reviews): a second previous retry of the same interface, found only by its
    command line, that sends its own `down` at its TERM and ends within 3 s, before its `up`, can leave the tunnel down
    (the restart counted NEW, or the link gone under the handover's lock, or gone only after the handover). Telling
    it from a second retry stopped asleep needs a hold and a look before each such stop; counting every such stop
    against NEW undid an operator's `ifdown` beside a second retry asleep, so it is left as it was. (Round 25: no
    previous handler's retry does this. Each removes the PID file, by its path, just before its own `down`, and with
    that file gone the interface is set up again before any handover, not NEW. The test's second retry hadn't removed
    it.)
  - The hold's watcher is a subshell in the installer's process group when it can't be started in a session of its own
    (a tmpfs out of inodes, where `mktemp -d` fails). A kill of that whole group ends it, and the held retry stays
    stopped until the next run of this script, which lets it go and finishes the work (round 25: no hold then).
  - A tmpfs out of inodes takes no answer from the restart's worker, not even an empty file. Usually the restart's own
    `mktemp -d` fails first, and the restart is reported failed at once. When the inodes run out after that, a record
    of a keepalive repair or a handover can't be made a restart's: the worker sends no `down`, the record and the
    tunnel stay as they were, and the postinst waits its 40 s and reports the restart as failed. A `restart:` record
    needs no such change (round 25, CodeRabbit): the worker sends its `down` and `up` all the same, and removes the
    record when both are taken (which frees an inode for its answer; without one, the postinst reports the restart
    as failed although it was made).
  - The restart's worker still sends its `down` without the lock when the lock is held for 30 s or its file can't be
    opened (rounds 19 and 21). A restart is what is owed, and a setup that replaces the link meanwhile is set up once
    more from its configuration.
  - A keepalive repair that a cut stops, with nothing recorded (a full tmpfs), stays lost when the retry wakes before a
    rerun (round 23).
- `2026.12.15-1` (review round 25): a restart that couldn't be recorded (a full tmpfs) is made only once netifd's
  interface of that name is known to be a WireGuard one, as for a recorded one: before, an earlier run's plain record
  for an interface since made another kind under that name had that interface taken down and up. A restart
  (or a keepalive repair) the later scan records, for a retry found only then, is still made at the end for such an
  interface. The handover's retry is
  looked for once `start-stop-daemon -b` has answered (up to 10 s, by its command line; or its list gone): that
  answer comes before its daemon has started, and a retry that never ran (its fork or exec failed) left the peers it
  was handed with no retry, the record paid. Now the interface is set up again instead. The handover also looks for a
  retry of its own by its command line before it starts one, as a full tmpfs may have kept its PID file from being
  written (the independent review); only a process of root's, in a session of its own, counts. A retry is held only once the hold's watcher is found running (looked for for
  about 5 s; `start-stop-daemon -b` puts it in a session of its own). Since round 26 (CodeRabbit) that is the process
  named in the PID file `start-stop-daemon -m` writes for it in the hold's own `mktemp -d` directory, root's, with the
  watcher's command line; before, any process whose arguments read as the watcher's counted, and one taken for it
  while the real watcher never started left the retry stopped when the installer was then cut short. Otherwise
  (`mktemp -d` fails on a tmpfs out of inodes, the watcher never starts, or its PID file can't be written) the retry is
  taken as busy, and the interface set up again: before, a fallback subshell in the installer's group, which a kill of that group ended,
  left the retry stopped. With no link as the run looked and the PID file still there, the restart is NEW also when a
  second previous retry was stopped beside it: each previous handler's retry removes that file before its own `down`,
  so none sent one, and an `ifdown` beside a busy second retry stays down (the independent review; before, any second
  retry stopped counted against NEW). Kept: a second retry that ends just after its stop with the PID file there
  (in a `wg set`) sets no restart off, as before; one that takes 3 s or more does. A handover retry that ends at once
  after its exec (its handler file can't be read) counts as started only when a look catches it; otherwise the
  interface is set up again. The restarts for a keepalive this handler's link
  lost aren't asked of netifd: a link of this handler's is there under the name. Since round 27 (CodeRabbit) a
  restart for a retry the later scan stopped whose record couldn't be written is asked of netifd first, as a recorded
  one is (before, a reload that made the interface another kind under the same name while that retry, busy, was being
  stopped had that interface taken down and up; when netifd can't be asked, the configuration decides, and one left
  alone is said to be unrecorded, with `ifup` to run if it is a WireGuard one). And the restart's worker, finding no
  link for a restart that isn't NEW, asks netifd once more under the interface's lock: a reload between the caller's
  question and the worker's look (the independent review) leaves another kind of interface alone too, nothing owed.
