#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
# EasyMesh R2 traffic separation on a wired backhaul (r2-ts-wired) for the IOPSYS map-agent on Homeware
# (easymesh-agent; DJA0230/DJA0231 20.3.c, BusyBox ash). /lib/wifi/multiap hands its `ts` actions here when
# easymesh_agent.main.ts_wired is 1.
#
#   create <VID>                        add VID to the wanted state (the primary VID comes from $PRIMARY_VID, which
#                                       map-agent exports); the first create of a TS session snapshots network,
#                                       firewall, dhcp and wireless (raw bytes) as the pre-TS state
#   keep <VID>...|none                  drop the other VIDs (and their BSSes); schedules an apply
#   reload                              schedules an apply
#   isolate_ap add|del <P> <V> <band> <ap>
#                                       BSS <ap> into VID V (V = P: back to its pre-TS network); add = guest
#                                       isolation (ebtables, our own EM_TS chain); schedules an apply
#   isolate_wds_to_ap add|del <ap> <wds>
#   isolate_wds_to_mapports add|del <wds>
#   isolate_cross_wds add|del <wds> <wds>
#                                       Wi-Fi backhaul isolation wishes (r2-ts-wifi-bh; <wds> = wds+ or a wdsR_B_N);
#                                       with ts_wifi 0 (default) only logged
#   link add|remove <dev>               a Wi-Fi backhaul link came or went (the net hotplug hook 75-easymesh-ts)
#   cleanup                             remove our ebtables rules and the isolation wishes (while a change is
#                                       pending its rules stay; the apply after it takes them out; a
#                                       rollback_failed layout's stay until 'recovered' or a teardown; exit 1
#                                       when ebtables refused a removal: run it again)
#   status | plan | teardown | confirm | links | recovered
#                                       operator tools (teardown = cleanup + keep none + apply now; links = re-sync
#                                       the Wi-Fi backhaul sub-interfaces; recovered = the running state was checked
#                                       after a rollback_failed, so its layouts' isolation rules may go)
#
# Wi-Fi backhaul (ts_wifi 1): a 4-address link (the stock dhd's
# wdsR_B_N toward a downstream bSTA, or this node's own bSTA uplink, main.bsta / ts_wifi_uplink) stays in the AL
# bridge for the primary VID (untagged). Each secondary VID V gets an 802.1Q sub-interface of the link in br-ts_V:
# tdR_B_NvV (downstream) or tu<bsta>vV (uplink). The names hold no '.', 'wds' or 'sta' on purpose: map-agent adds any
# netdev whose name holds wds or sta to the AL bridge (nl.c:336, nl.c:503), and netifd reads a dotted name as a VLAN
# of a device it looks up itself. Isolation rules use the td+ wildcard, so they don't change when links come and go.
#
# An apply builds one uci batch (ts-plan.lua: only what differs from the running config) and runs it through
# apply-rollback.sh (network firewall dhcp wireless, dead-man timer, boot guard, the switch VLAN guard). Applies are
# debounced (ts_settle s, detached with start-stop-daemon) so map-agent's create/keep/reload/isolate_ap burst lands
# as one transaction and map-agent never waits for a reload. After the reload it checks the AL bridge (and pings
# ts_check_ip when set), then confirms (ts_confirm auto) or leaves the transaction for the operator (manual). When
# nothing is wanted any more and the running files equal the snapshot (a TS-made bcmsw_ext with VLAN mode off
# aside), the snapshot's raw bytes go back and the state is removed: the pre-TS files exactly.
PATH=$PATH:/usr/sbin:/usr/bin:/sbin:/bin
D=$(dirname "$(readlink -f "$0")")
S=${EASYMESH_TS_STATE:-/etc/easymesh-agent/ts}
R=${EASYMESH_TS_RUN:-/var/run/easymesh-agent/ts}
LK=${EASYMESH_TS_LOCK:-/var/lock/easymesh-agent-ts.lock}   # the apply lock (outside $R: see lock_take)
WLK=${EASYMESH_TS_WANT_LOCK:-/var/lock/easymesh-agent-ts-want.lock}   # the wanted layout's lock (see want_put)
AR=${EASYMESH_TS_AR:-$D/apply-rollback.sh}
FL=$S.forget   # boot-guard records still to be dropped (beside $S, which a teardown removes)
EB=${EASYMESH_TS_EBTABLES:-ebtables}
FC=${EASYMESH_TS_FCCTL:-fcctl}
IPC=${EASYMESH_TS_IP:-ip}
UBUS=${EASYMESH_TS_UBUS:-ubus}
BRCTL=${EASYMESH_TS_BRCTL:-brctl}
IPT=${EASYMESH_TS_IPTABLES:-iptables}
IP6T=${EASYMESH_TS_IP6TABLES:-ip6tables}
SYSNET=${EASYMESH_TS_SYSNET:-/sys/class/net}
CHAIN=EM_TS
PKGS_ALL="network firewall dhcp wireless"
export EASYMESH_TS_NOSAVE="$R/nosave"

log() { logger -t multiap-ts "$*"; }
say() { printf '%s\n' "$*"; log "$*"; }
opt() { _v=$(uci -q get "easymesh_agent.main.$1") || _v=""; [ -n "$_v" ] && printf '%s' "$_v" || printf '%s' "$2"; }
now_up() { cut -d. -f1 /proc/uptime; }

valid_vid() {
	case "$1" in ''|0*|*[!0-9]*) return 1 ;; esac
	[ "${#1}" -le 4 ] && [ "$1" -ge 1 ] && [ "$1" -le 4094 ]
}
valid_ap() {
	case "$1" in wl[0-9] | wl[0-9]_[0-9] | wl[0-9]_[0-9][0-9]) ;; *) return 1 ;; esac
	[ "$(uci -q get "wireless.$1")" = wifi-iface ]
}
# a Wi-Fi backhaul link argument from map-agent: the wds+ wildcard (brcm_setup 1) or one stock dhd WDS netdev
valid_wds() {
	case "$1" in wds+) return 0 ;; wds[0-9]_[0-9]*_[0-9]*) ;; *) return 1 ;; esac
	case "$1" in *[!a-z0-9_]*) return 1 ;; esac
	[ "${#1}" -le 15 ]
}
wifi_on() { [ "$(opt ts_wifi 0)" = 1 ]; }
# this node's own Wi-Fi uplink(s): ts_wifi_uplink, else the wlclient bSTA the package runs (main.bsta)
uplinks() {
	_ul=$(opt ts_wifi_uplink "")
	[ -n "$_ul" ] || _ul=$(opt bsta "")
	for _u in $_ul; do
		case "$_u" in *[!a-z0-9_]* | wds*) log "links: uplink '$_u' ignored (a-z, 0-9, _; not a wds link)" ;; *) echo "$_u" ;; esac
	done
}
# band of a stock BSS from its radio (radio_2G / radio_5G)
ap_band() {
	case "$(uci -q get "wireless.$1.device")" in
	radio_2G) echo 2 ;; radio_5G) echo 5 ;; *) echo "" ;;
	esac
}

# ---------------------------------------------------------------- wanted state ($S/want)
# lines: "primary P", "vid V", "ap IF V BAND", "iso IF"
want_get() { _wf=${WF:-$S/want}; [ -f "$_wf" ] && sed -n "s/^$1 //p" "$_wf"; }
want_put() {
	# want_put FILTER-SED [LINE]: rewrite the state without the lines FILTER-SED deletes, plus LINE. The temporary file
	# is this process's own: an operator's teardown and map-agent's calls can write at the same time, and a shared
	# name made one writer's mv fail (its change lost)
	mkdir -p "$S" || return 1
	# one writer at a time: each one reads want and puts its edit in place, so without the lock the later mv drops
	# the other's edit. flock (in every 20.3.c image): the kernel lets the lock go when its holder exits, so a lock is
	# never taken over; taking over one held 10 s let the stalled holder's later mv drop the other writer's edit. A
	# writer that waits 30 s fails and says so. The lock file is in /var/lock (tmpfs), outside the state directory,
	# and nothing removes it, not even the package's removal: a lock file removed while a writer holds or waits on it
	# lets the next writer lock a new one beside it.
	mkdir -p "${WLK%/*}" || return 1
	(
		flock -w 30 9 || { _fr=$?; log "want: no lock on $WLK (flock rc $_fr; 1: held for 30 s); '$cmd' not recorded"; exit 1; }
		_wt="$S/want.tmp.$$"
		_wrc=1
		if true >"$_wt" && { [ ! -f "$S/want" ] || sed "$1" "$S/want" >"$_wt"; } &&
			{ [ -z "${2:-}" ] || printf '%s\n' "$2" >>"$_wt"; } && mv "$_wt" "$S/want"; then
			_wrc=0
		fi
		rm -f "$_wt"
		exit "$_wrc"
	) 9>>"$WLK"
}

snapshot() {
	[ -d "$S/pre" ] && return 0
	# (a record of a failed change's held options is the last TS session's: a finish cut short, or an older version's)
	rm -f "$S/foreign.rbfail" "$S/foreign.rbfail.tmp"
	mkdir -p "$S/pre.tmp" || return 1
	for _p in $PKGS_ALL; do
		[ -f "/etc/config/$_p" ] || { log "snapshot: /etc/config/$_p missing"; return 1; }
		cp -p "/etc/config/$_p" "$S/pre.tmp/$_p" || return 1
	done
	[ -z "$(for _p in $PKGS_ALL; do uci changes "$_p"; done 2>/dev/null)" ] ||
		log "snapshot: note: uncommitted changes are pending in the system's /tmp/.uci (not part of the snapshot)"
	( cd "$S/pre.tmp" && sha256sum $PKGS_ALL >SHA256SUMS ) && mv "$S/pre.tmp" "$S/pre" &&
		log "snapshot: pre-TS network firewall dhcp wireless kept in $S/pre"
}

# ---------------------------------------------------------------- scheduling (debounced, detached)
schedule() {
	mkdir -p "$R" || return 1
	_g=$(( $(cat "$R/gen" 2>/dev/null || echo 0) + 1 ))
	printf '%s\n' "$_g" >"$R/gen"
	now_up >"$R/stamp"
	if [ "${EASYMESH_TS_SYNC:-0}" = 1 ]; then
		apply_loop
		return $?
	fi
	if lock_free; then
		# the lock is the guard; a stale pid file whose pid now belongs to another sh would make -S refuse
		rm -f "$R/applier.pid"
		start-stop-daemon -S -b -m -p "$R/applier.pid" -x /bin/sh -- "$D/ts.sh" _apply 8>&- ||
			{ log "apply: could not start the detached applier"; return 1; }
	fi
	return 0
}

# $R/gen counts requests, $R/done is the last one an applier finished. Whoever lets the apply lock go starts an applier
# when they differ, so a request that found the lock taken (whoever held it, whenever it came) is never left waiting
# for the next one.
apply_loop() {
	mkdir -p "$R"
	lock_take || { log "apply: another process holds the apply lock; it starts this request when it lets go"; return 0; }
	_settle=$(opt ts_settle 5)
	case "$_settle" in ''|*[!0-9]*) _settle=5 ;; esac
	[ "${EASYMESH_TS_SYNC:-0}" = 1 ] && _settle=0
	_pass=0; _rc=0
	while [ "$_pass" -lt 5 ]; do
		while [ $(( $(now_up) - $(cat "$R/stamp" 2>/dev/null || echo 0) )) -lt "$_settle" ]; do sleep 1; done
		_gen=$(cat "$R/gen" 2>/dev/null)
		apply_once; _rc=$?
		[ "$_rc" = 3 ] && break
		[ "$(cat "$R/gen" 2>/dev/null)" = "$_gen" ] && break
		_pass=$((_pass + 1))
	done
	# (3: a request deferred but not recorded stays undone)
	[ "$_rc" = 3 ] || { mkdir -p "$R" && printf '%s\n' "$_gen" >"$R/done"; }
	lock_rel
	# a request that came in between the last check and the unlock found the lock held: take it now
	[ "$_rc" = 3 ] || [ "$(cat "$R/gen" 2>/dev/null)" = "$_gen" ] || [ "$_pass" -ge 5 ] || { apply_loop; return $?; }
	[ "$_rc" = 3 ] && return 1
	return "$_rc"
}

# ---------------------------------------------------------------- one apply
setlast() { mkdir -p "$S" && printf '%s\n' "$*" >"$S/last"; log "apply: $*"; }

# ar_state ID: apply-rollback's state of transaction ID: empty when it doesn't know the id (its exit 2), 'unknown' when
# it can't say (any other failure), which nothing takes as an end state
ar_state() {
	_ao=$("$AR" status "$1" 2>/dev/null); _arc=$?
	_as=$(printf '%s\n' "$_ao" | sed -n 's/^state=//p')
	[ -n "$_as" ] || [ "$_arc" -eq 2 ] || _as=unknown
	printf '%s' "$_as"
}

# ar_wait ID [SECONDS]: wait (up to 180 s) until apply-rollback is done with transaction ID: a rollback through its
# timer (after failed_route_check, failed_commit or rollback-now) runs every reload line again, up to 60 s each
ar_wait() {
	_w=0
	while [ "$_w" -lt "${2:-180}" ]; do
		case "$(ar_state "$1")" in
		confirmed | rolled_back* | rollback_failed | rollback_retrying | refused_* | failed_batch | failed_guard | failed_arm | failed_backup | invalid | '') return 0 ;;
		esac
		sleep 1; _w=$((_w + 1))
	done
	return 1
}

# settle_later DELAY [SECONDS]: from DELAY s on, '_settle' reconciles the pending transaction until apply-rollback is
# done with it, for up to SECONDS more (default: the transaction's timeout and its rollback)
settle_later() {
	_sm=${2:-$(( $(opt ts_timeout 300) + 300 ))}
	( sleep "$1"; exec "$D/ts.sh" _settle "$_sm" ) </dev/null >/dev/null 2>&1 8>&- &
}

# The apply lock: flock on $LK, a file outside $R. A service restart empties $R while a holder runs (a confirm by hand,
# an applier): a lock that went with it let another process admit a transaction the holder then finished as its own,
# or let the holder let go of the other's lock. The kernel lets it go when its holder exits, so nothing ever takes it
# over. A holder keeps it on fd 8 and lets go explicitly (flock -u, which also ends it for any process that inherited
# the descriptor); processes it starts that outlive it don't get fd 8 (8>&-). Like the wanted layout's lock, the
# lock needs util-linux's flock (BusyBox's applet has no link in 20.3.c images).
# lock_take / lock_rel: take it without waiting / let it go (this process; taking it twice fails)
lock_take() {
	[ "${_lk:-0}" = 0 ] || return 1
	mkdir -p "$R" "${LK%/*}" || return 1
	command exec 8>>"$LK" || { log "apply lock: $LK can't be opened"; return 1; }
	flock -n 8; _lkr=$?
	if [ "$_lkr" = 0 ]; then _lk=1; return 0; fi
	command exec 8>&-
	# 1: held; anything else is a broken lock (no util-linux flock), which would look like one held for good
	[ "$_lkr" = 1 ] || log "apply lock: flock failed (rc $_lkr)"
	return 1
}
lock_rel() { [ "${_lk:-0}" = 1 ] || return 0; flock -u 8; command exec 8>&-; _lk=0; }
# lock_free: nobody holds it now (this process neither)
lock_free() { mkdir -p "${LK%/*}" && ( flock -n 7 ) 7>>"$LK"; }
# lock_drop: lock_rel for a holder that isn't the applier: a request that came in meanwhile found the lock taken and
# left its applying to the holder: on the way out, any request no applier has finished is started
lock_drop() { lock_rel; pending_requests && schedule; return 0; }
pending_requests() { [ "$(cat "$R/gen" 2>/dev/null)" != "$(cat "$R/done" 2>/dev/null)" ]; }
# want_sched BEFORE: after a writer's edit of the wanted layout (BEFORE: its text before): an apply is scheduled when the
# layout changed, or when a request no applier finished waits with nobody holding the lock (the launch for an earlier
# edit failed), so the same command again starts it; its result is the launch's
want_sched() {
	[ "$1" = "$(cat "$S/want" 2>/dev/null)" ] && ! { pending_requests && lock_free; } && return 0
	schedule
}

# lock_wait [SECONDS]: take the apply lock, waiting up to SECONDS (default 30) for a running apply
lock_wait() {
	_lw=0
	while ! lock_take; do
		_lw=$((_lw + 1))
		[ "$_lw" -lt "${1:-30}" ] || return 1
		sleep 1
	done
}

# A transaction's record lives in $S, which a service restart (the init script empties $R) and a package upgrade leave
# alone: admit writes it before apply-rollback starts the change, so whenever the change can be
# live the record says so. $S/armed.want is its layout, armed.foreign the foreign options its plan holds, armed.at the
# uptime of the admission, armed.sums the SHA-256 of the packages' files it was admitted on, and armed.id (written
# last) its id. Only the token is in tmpfs ($R/pending: id and token); without it the change can't be confirmed and
# rolls back at its deadline.
admit() {
	{ cp "$R/next.want" "$S/armed.want.tmp" && mv "$S/armed.want.tmp" "$S/armed.want"; } || return 1
	if [ -f "$R/foreign" ]; then
		{ cp "$R/foreign" "$S/armed.foreign.tmp" && mv "$S/armed.foreign.tmp" "$S/armed.foreign"; } || return 1
	else
		rm -f "$S/armed.foreign"
	fi
	{ now_up >"$S/armed.at.tmp" && mv "$S/armed.at.tmp" "$S/armed.at"; } || return 1
	# shellcheck disable=SC2086
	{ ( cd /etc/config && sha256sum $2 ) >"$S/armed.sums.tmp" && mv "$S/armed.sums.tmp" "$S/armed.sums"; } || return 1
	{ printf '%s\n' "$1" >"$S/armed.id.tmp" && mv "$S/armed.id.tmp" "$S/armed.id"; }
}
# pending_set ID TOKEN: the token of the admitted transaction ID (- when start gave none)
pending_set() { mkdir -p "$R" && ( umask 077; printf '%s %s\n' "$1" "$2" >"$R/pending" ); }
pending_drop() {
	rm -f "$S/armed.id" "$R/pending" "$S/armed.want" "$S/armed.foreign" "$S/armed.at" "$S/armed.sums" \
		"$S/armed.id.tmp" "$S/armed.want.tmp" "$S/armed.foreign.tmp" "$S/armed.at.tmp" "$S/armed.sums.tmp"
}
# armed: a transaction apply-rollback may still hold, whether or not its token survived
armed() { [ -f "$S/armed.id" ] || [ -f "$R/pending" ]; }
armed_id() { cat "$S/armed.id" 2>/dev/null || cut -d' ' -f1 "$R/pending" 2>/dev/null; }

# A transaction whose rollback failed (rollback_failed: a file restore or a reload line failed, so which layout runs is
# unknown) keeps its layout in $S/rbfail/ID.want. Every sync keeps its rules, and TS isn't finished, until the operator
# says the running state was checked ('recovered') or tears TS down. No later transaction proves it settled:
# apply-rollback's forward reload doesn't report a failed line, and a later rollback can restore files the failed one
# left in place.
rbfail_keep() {
	[ -f "$S/armed.want" ] || return 0
	mkdir -p "$S/rbfail" && cp "$S/armed.want" "$S/rbfail/$1.want" || return 1
	# the stock options its plan holds: where it left them, their values are TS's too, so the teardown (or a later plan)
	# puts them back. Kept past 'recovered' and the teardown's removal of $S/rbfail, until a plan's own files replace
	# them (a confirm with no boot guard left, or an 'unchanged' plan with nothing armed: every option the record holds
	# is then that plan's, or back at its pre-TS value and the operator's again) or TS ends (finish; a new snapshot
	# starts without). Written whole, synced and renamed into place, so a cut write leaves the last record (a check run
	# again adds the same lines once more: the plan reads them as a set)
	[ -f "$S/armed.foreign" ] || return 0
	{ { cat "$S/foreign.rbfail" 2>/dev/null; cat "$S/armed.foreign"; } >"$S/foreign.rbfail.tmp" && sync &&
		mv "$S/foreign.rbfail.tmp" "$S/foreign.rbfail"; } || { rm -f "$S/foreign.rbfail.tmp"; return 1; }
}

# rbfail_last ID CONTEXT: after a failed transaction ID was reconciled: true when its rollback failed, and 'last' (the
# rollback_failed record reconcile_pending wrote) gets CONTEXT added instead of being replaced
rbfail_last() {
	[ -f "$S/rbfail/$1.want" ] || return 1
	setlast "$(cat "$S/last" 2>/dev/null) [$2]"
}

# confirmed_tail ID LAST: transaction confirmed: its layout and its held options become the applied ones (each saved
# before the record goes; a failed save keeps the record, and the next reconcile tries again), LAST is recorded
# (before finish, which may remove the state directory), its rules alone
confirmed_tail() {
	# another process finished it already (every caller holds the apply lock, which a restart leaves alone; an older
	# version's process doesn't know it)
	[ -f "$S/armed.id" ] || [ -f "$S/armed.want" ] || { [ -f "$R/pending" ] && [ -f "$R/pending.want" ]; } || return 0
	# ... and a newer transaction may have been admitted since (or is being admitted: admit writes armed.id last):
	# a record that isn't this id's is not this one's to finish
	_cid=$(armed_id)
	if [ "$_cid" != "$1" ]; then
		log "apply: $1 was finished already; the record there now (${_cid:-being written}) is left alone"
		return 0
	fi
	_cw="$S/armed.want"
	[ -f "$_cw" ] || _cw="$R/pending.want"   # an older version's record
	if ! { cp "$_cw" "$S/applied.tmp" && mv "$S/applied.tmp" "$S/applied"; }; then
		log "apply: $1 is confirmed, but its layout could not be saved; kept pending for the next check"
		return 1
	fi
	# the held options: an old record of them refuses the next plan ('changed outside TS') until a teardown
	_cf="$S/armed.foreign"
	[ -f "$_cf" ] || _cf="$R/foreign"   # an older version's record
	if [ -f "$_cf" ] && ! { cp "$_cf" "$S/foreign.tmp" && mv "$S/foreign.tmp" "$S/foreign"; }; then
		rm -f "$S/foreign.tmp"
		log "apply: $1 is confirmed, but its held options could not be saved; kept pending for the next check"
		return 1
	fi
	# a boot guard apply-rollback couldn't remove would put the files from before this change back at the next boot
	if "$AR" status "$1" 2>/dev/null | grep -qx 'boot_guard=armed'; then
		setlast "$2 (its boot guard could not be removed: the next boot restores the files from before it, unless" \
			"'$AR retire $1' gives the guard up first)"
	else
		setlast "$2"
		# the files are this plan's now: a failed change's held options are no longer TS's (see rbfail_keep)
		rm -f "$S/foreign.rbfail"
	fi
	pending_drop
	rm -f "$R/pending.want"
	eb_sync
	fw_gc
	finish
	links_sync
	# the result is the save's: the links are re-synced by every apply and by the hotplug hook
	return 0
}

# run_deferred: changes that came in while a transaction was pending are applied once it is settled ($S/deferred: a
# restart doesn't lose them). The marker goes when an applier claims it (apply_once), not here: a launch that fails
# leaves it for the next check.
run_deferred() {
	[ -f "$S/deferred" ] && ! armed || return 0
	schedule
}

# forget_retry: boot-guard records of a failed restore that ts.sh has read but couldn't drop ($FL, an id a line) are
# dropped now; those that still can't be stay listed. Kept apart from the transaction's record, so a cleanup error
# holds up nothing else, and outside $S, so a teardown (which removes $S) doesn't lose them: every status tries again.
# The transaction still admitted keeps its record (its id is listed before the admission goes, and a check stopped in
# between leaves both): the check reads it as rollback_failed first, and drops it after the admission.
forget_retry() {
	# the list an earlier version kept inside $S (a file): taken over
	if [ -f "$S/forget" ]; then cat "$S/forget" >>"$FL" && rm -f "$S/forget" "$S/forget.tmp"; fi
	[ -s "$FL" ] || return 0
	_fl=""
	_fa=$(armed_id)
	while read -r _fi; do
		[ -n "$_fi" ] || continue
		if [ "$_fi" = "$_fa" ]; then
			_fl="$_fl$_fi
"
			continue
		fi
		"$AR" forget "$_fi" >/dev/null 2>&1 || _fl="$_fl$_fi
"
	done <"$FL"
	if [ -n "$_fl" ]; then
		printf '%s' "$_fl" >"$FL.tmp" && mv -f "$FL.tmp" "$FL"
	else
		rm -f "$FL"
	fi
}

# A transaction is pending from its admission until apply-rollback is done with it (its record in $S, its token in
# $R/pending). Until then EM_TS holds the isolation rules of both layouts, the applied one and the pending one, and no
# other apply starts. A manual-confirm transaction whose deadline passed was restored by
# apply-rollback's own timer, which can't tell us (DJA0231, 26 Oct 2026: 'last' still said armed after the rollback):
# record that, drop the token and keep the applied layout's rules alone. rollback_failed leaves the running state
# unknown: both rule sets stay (the pending layout's through $S/rbfail).
reconcile_pending() {
	forget_retry
	_ptok=""
	if [ -f "$S/armed.id" ]; then
		read -r _pid <"$S/armed.id"
		if [ -f "$R/pending" ]; then
			read -r _x _ptok <"$R/pending"
			[ "$_x" = "$_pid" ] || _ptok=""
		fi
	elif [ -f "$R/pending" ]; then
		read -r _pid _ptok <"$R/pending"
	else
		# an older version's armed change has only 'last' to go by
		case "$(cat "$S/last" 2>/dev/null)" in armed\ * | unconfirmable\ *) ;; *) return 0 ;; esac
		_pid=$(cut -d' ' -f2 "$S/last")
	fi
	_pst=$(ar_state "$_pid")
	# admitted moments ago: apply-rollback's start may not have made the id yet (it waits up to 60 s for its worker)
	_age=-1
	if [ -f "$S/armed.at" ]; then
		_at=$(cat "$S/armed.at" 2>/dev/null)
		case "$_at" in '' | *[!0-9]*) ;; *) _age=$(( $(now_up) - _at )) ;; esac
	fi
	if [ -z "$_pst" ] && [ "$_age" -ge 0 ] && [ "$_age" -lt 120 ]; then _pst=unknown; fi
	# still 'created' (or 'staged') long after start gave up waiting for its worker (60 s): given up only when
	# apply-rollback's abort says its worker never will apply it (it hadn't started, and now won't; or it ended before
	# anything was committed). A worker that runs, however late, keeps the transaction pending, with both layouts'
	# rules: its layout can still come up.
	if [ "$_age" -ge 300 ]; then
		case "$_pst" in
		created | staged)
			"$AR" abort "$_pid" >/dev/null 2>&1; _arc=$?
			[ "$_arc" = 0 ] && _pst=gone_unstarted
			# 5: its staging is reverted, but its boot guard (or state) stays; it is pending until that is settled
			[ "$_arc" != 5 ] || log "apply: the abort of $_pid failed ($AR status $_pid; a boot guard that stays:" \
				"'$AR retire $_pid'); it stays pending"
			;;
		esac
	fi
	# apply-rollback doesn't know the id any more (its records are in tmpfs: a reboot), and no boot guard restored
	# it (the guard's own record would say so): the guard was gone before the reboot, after a confirm or a rollback by
	# apply-rollback's timer whose end ts.sh never saw. When the packages' files are still the ones it was admitted
	# on, nothing of it runs. When they are its layout (the confirm saved it already, or the plan of it finds nothing
	# to change), it was confirmed. Otherwise the files are neither (changed since): both layouts' rules stay, as
	# after a rollback_failed
	# (The plan checks the foreign options against those the admission's plan holds, armed.foreign: the change may
	# itself have moved one, which the last confirmed record, foreign, doesn't know yet. Its outputs go to a directory
	# of their own, so $R/foreign stays the last plan's.)
	if [ -z "$_pst" ] && [ -f "$S/armed.sums" ] && ! ( cd /etc/config && sha256sum -c "$S/armed.sums" ) >/dev/null 2>&1; then
		_pst=lost_live
		_lf=""
		[ -f "$S/armed.foreign" ] && _lf="$S/armed.foreign"
		if cmp -s "$S/armed.want" "$S/applied" 2>/dev/null; then
			_pst=lost_saved
		elif mkdir -p "$R/lost" && [ "$(TS_PLAN_WANT="$S/armed.want" TS_PLAN_FOREIGN="$_lf" lua "$D/ts-plan.lua" plan "$S" \
			"$R/lost/batch" "$R/lost/reload" 2>/dev/null | sed -n 's/^changes //p')" = 0 ]; then
			_pst=lost_saved
		fi
		rm -rf "${R:?}/lost"
	fi
	# the token lives in tmpfs: a service restart (the init script empties $R), a reboot or a package upgrade loses it,
	# and the change can't be confirmed; it rolls back at its deadline
	_tl=""
	[ -n "$_ptok" ] || _tl="token lost; "
	case "$_pst" in
	confirmed)
		# confirmed, but the confirm didn't get to finish its own bookkeeping (or a restart cut it short)
		confirmed_tail "$_pid" "confirmed $_pid" ;;
	rollback_failed)
		rbfail_keep "$_pid" || { log "apply: $_pid's layout could not be kept in $S/rbfail; kept pending"; return 0; }
		# both layouts' rules in now (after a boot the filter table is empty), before the record goes
		eb_sync "$S/applied" || { log "apply: $_pid: the isolation rules of both layouts could not be installed; kept pending"; return 0; }
		# the boot guard's lasting record of a failed restore, if any, goes now that it is read: listed first (a record
		# that can't be listed keeps the transaction pending: this branch runs again at the next check), so neither a
		# failed removal nor a power cut before the record goes loses it (until it goes, apply-rollback still says
		# rollback_failed); removed after the admission, as one still listed is tried again at each check
		if ! { grep -Fqx -- "$_pid" "$FL" 2>/dev/null || printf '%s\n' "$_pid" >>"$FL"; }; then
			log "apply: $_pid: the boot guard's record of it could not be listed in $FL; kept pending"
			return 0
		fi
		pending_drop
		forget_retry
		[ ! -s "$FL" ] || ! grep -Fqx -- "$_pid" "$FL" ||
			log "apply: $_pid: the boot guard's record of it could not be removed; the next check tries again"
		setlast "rollback_failed $_pid (${_tl}the isolation rules of both layouts stay: check the running state, then" \
			"'$D/ts.sh recovered', or tear down)" ;;
	lost_saved)
		confirmed_tail "$_pid" "confirmed $_pid (apply-rollback's record of it is gone, a reboot; the files are its layout)" ;;
	lost_live)
		rbfail_keep "$_pid" || { log "apply: $_pid's layout could not be kept in $S/rbfail; kept pending"; return 0; }
		_lp=$(sed 's/^[0-9a-f]*  //' "$S/armed.sums" | tr '\n' ' ')
		eb_sync "$S/applied" || { log "apply: $_pid: the isolation rules of both layouts could not be installed; kept pending"; return 0; }
		pending_drop
		setlast "rollback_failed $_pid (apply-rollback's record of it is gone, a reboot, and [${_lp% }] are neither the" \
			"files it was admitted on nor its layout: changed since; the isolation rules of both layouts stay: '$D/ts.sh" \
			"reload' brings the wanted layout up (or finds it running), then '$D/ts.sh recovered'; or tear down)" ;;
	rollback_retrying)
		# apply-rollback couldn't restore it, or restored it but couldn't remove its boot guard, which stays to restore
		# it at the next boot (until then it
		# refuses changes of its packages): not settled, so nothing else is applied; both layouts' rules (after a boot
		# the filter table is empty)
		eb_sync || log "apply: $_pid: the isolation rules of both layouts could not be installed"
		_m="rollback_retrying $_pid (apply-rollback couldn't restore it, or its boot guard; that guard restores it at the next boot:"
		_m="$_m reboot to finish it, or check the files and '$AR retire $_pid'; nothing else is applied until then)"
		# (a guard whose boot hook has gone restores nothing at a boot: apply-rollback's status says so)
		"$AR" status "$_pid" 2>/dev/null | grep -q '^note=.*no boot hook is left' &&
			_m="rollback_retrying $_pid (its boot guard can still restore it, but no boot hook is left to: check the files and '$AR retire $_pid'; nothing else is applied until then)"
		[ "$(cat "$S/last" 2>/dev/null)" = "$_m" ] || setlast "$_m" ;;
	rolled_back* | refused_* | failed_batch | failed_guard | failed_arm | failed_backup | invalid | gone_unstarted | '')
		eb_sync "$S/applied" || return 0
		pending_drop
		if [ -n "$_tl" ]; then
			setlast "${_pst:-gone} $_pid (token lost before a confirm; the timer or the boot guard restored the change)"
		else
			case "$_pst" in
			rolled_back*) setlast "$_pst $_pid (not confirmed in time)" ;;
			*) setlast "${_pst:-gone} $_pid (not kept)" ;;
			esac
		fi ;;
	*) [ -z "$_tl" ] || setlast "unconfirmable $_pid (token lost; apply-rollback restores it at the deadline)" ;;
	esac
	return 0
}

apply_once() {
	mkdir -p "$R"
	[ -d "$S" ] || { log "apply: no TS state; nothing to do"; return 0; }
	reconcile_pending
	if armed; then
		# a request that can't be recorded isn't counted as done (3): the next release of the apply lock starts it again
		if ! true >"$S/deferred"; then
			log "apply: $(armed_id) is not settled yet, and the request for the apply after it could not be recorded in" \
				"$S/deferred; it is kept for the next try"
			[ -f "$R/pending" ] || settle_later 15
			return 3
		fi
		log "apply: $(armed_id) is not settled yet (a confirm, or apply-rollback's rollback);" \
			"changes since wait for it"
		# without its token (a restart) nothing else follows it
		[ -f "$R/pending" ] || settle_later 15
		return 0
	fi
	rm -f "$S/deferred"
	# a copy that fails is no empty layout (which would plan the removal of TS)
	if [ -f "$S/want" ]; then
		cp "$S/want" "$R/next.want" || { setlast "failed the wanted layout could not be copied to $R; nothing applied"; return 1; }
	else
		true >"$R/next.want" || { setlast "failed $R/next.want could not be written; nothing applied"; return 1; }
	fi
	_out=$(TS_PLAN_WANT="$R/next.want" lua "$D/ts-plan.lua" plan "$S" "$R/batch" "$R/reload" 2>&1); _prc=$?
	if [ "$_prc" -ne 0 ]; then
		setlast "refused $(printf '%s\n' "$_out" | sed -n 's/^refused: //p' | head -n 1)"
		[ "$_prc" -eq 1 ] || log "apply: plan rc=$_prc: $_out"
		return 1
	fi
	printf '%s\n' "$_out" | sed -n 's/^note /plan note: /p' | while IFS= read -r _l; do log "$_l"; done
	_pk=$(printf '%s\n' "$_out" | sed -n 's/^pkgs //p')
	_n=$(printf '%s\n' "$_out" | sed -n 's/^changes //p')
	if [ "${_n:-0}" -gt 0 ]; then
		for _p in $_pk; do
			if [ -n "$(uci changes "$_p" 2>/dev/null)" ]; then
				setlast "refused uncommitted changes are pending for $_p (apply or revert them first)"
				return 1
			fi
		done
		_id="ts-$(now_up)-$$"
		_t=$(opt ts_timeout 300)
		_ci=$(opt ts_check_ip "")
		_br=$(uci -q get easymesh_agent.main.al_bridge) || _br=br-lan
		[ -n "$_br" ] || _br=br-lan
		log "apply $_id: $_n change(s) in [$_pk] through apply-rollback (-t $_t)"
		# the transaction is recorded before anything can change; nothing starts without the record
		if ! admit "$_id" "$_pk"; then
			pending_drop
			setlast "failed $_id the transaction could not be recorded in $S; nothing applied"
			return 1
		fi
		# the new layout's isolation rules go in before its bridges come up (ebtables matches netdev names), beside
		# the applied layout's; nothing is applied unless all of them are in, and the Flow Cache flows on the
		# netdevs of the rules it adds are gone: a flow learned before a rule bypasses it while it stays busy, and
		# nothing syncs while a change waits for its confirm (up to ts_timeout). A flush that failed is kept for the
		# next sync ($R/fc.retry); one the new rules don't owe (a layout that only removes rules, a teardown, a
		# netdev of the applied layout alone) holds nothing up. A refused change is tried again a few times
		if ! eb_sync "$S/applied" "$S/armed.want"; then
			pending_drop
			eb_sync "$S/applied"
			setlast "failed $_id isolation rules could not be installed; nothing applied"
			return 1
		fi
		_fo=$(fc_owed "$S/armed.want" | tr '\n' ' ')
		if [ -n "$_fo" ]; then
			pending_drop
			eb_sync "$S/applied"
			_ft=0
			[ -f "$R/fc.tries" ] && read -r _ft _ <"$R/fc.tries"
			case "$_ft" in ''|*[!0-9]*) _ft=0 ;; esac
			_ft=$((_ft + 1))
			if [ "$_ft" -le 5 ]; then
				# each retry has a token of its own ($R/fc.tries: count and token): it runs only while the record still
				# holds its token. A pass, an unchanged apply or a service stop or restart (which empties $R) ends the
				# episode, and a later refusal (a new episode, or another request's in this one) writes a new token, so
				# an earlier retry neither reloads early nor counts against the budget of a later one
				_tk="$(cut -d' ' -f1 /proc/uptime 2>/dev/null).$$"
				printf '%s %s\n' "$_ft" "$_tk" >"$R/fc.tries"
				_fd=$(( 30 * (1 << (_ft - 1)) ))
				( sleep "$_fd"; [ "$(cat "$R/fc.tries" 2>/dev/null)" = "$_ft $_tk" ] && exec "$D/ts.sh" reload ) \
					</dev/null >/dev/null 2>&1 8>&- &
				_fn="tried again in $_fd s"
			else
				_fn="not tried again: the next request applies it"
			fi
			setlast "failed $_id the Flow Cache flows of [${_fo% }] could not be flushed (fcctl); nothing applied ($_fn)"
			return 1
		fi
		rm -f "$R/fc.tries"
		if [ -n "$_ci" ]; then
			_so=$("$AR" start -i "$_id" -p "$_pk" -b "$R/batch" -r "$R/reload" -t "$_t" -c "$_ci" -I "$_br" 2>&1 8>&-); _arc=$?
		else
			_so=$("$AR" start -i "$_id" -p "$_pk" -b "$R/batch" -r "$R/reload" -t "$_t" 2>&1 8>&-); _arc=$?
		fi
		_tok=$(printf '%s\n' "$_so" | sed -n 's/^token=//p')
		if [ "$_arc" -ne 0 ] || [ -z "$_tok" ]; then
			_st=$(ar_state "$_id")
			case "$_st" in
			'' | refused_* | failed_batch | failed_guard | failed_arm | failed_backup | rolled_back* | invalid)
				# refused or undone before anything changed (busy, a bad batch, staged changes)
				pending_drop
				eb_sync "$S/applied"
				setlast "failed $_id start rc=$_arc state=${_st:-none}" ;;
			*)	# start gave up waiting, or saw a failure after the commit, while its worker goes on: it is pending
				# (no token, so it rolls back at its deadline) and both layouts' rules stay until it is done
				pending_set "$_id" - || log "apply $_id: $R/pending could not be written"
				settle_later 15
				setlast "failed $_id start rc=$_arc state=$_st (apply-rollback is still on it;" \
					"both layouts' rules until it is done)" ;;
			esac
			return 1
		fi
		# without its token (a restart emptied $R and took it) the change counts as pending all the same (its record)
		pending_set "$_id" "$_tok" || log "apply $_id: its token could not be kept in $R; only this apply can confirm it"
		_i=0; _st=""
		while [ "$_i" -le "$_t" ]; do
			_st=$(ar_state "$_id")
			case "$_st" in reloaded | failed_* | rolled_back* | rollback_failed | rollback_retrying | confirmed) break ;; esac
			sleep 1; _i=$((_i + 1))
		done
		if [ "$_st" != reloaded ]; then
			# failed_route_check and failed_commit roll back through the timer: both rule sets until it is done
			ar_wait "$_id"
			reconcile_pending
			if armed; then
				settle_later 15
				# (a rollback_retrying keeps the record reconcile_pending wrote)
				[ "$(ar_state "$_id")" = rollback_retrying ] ||
					setlast "failed $_id state=$_st (rolling back; the isolation rules of both layouts until it is done)"
			elif ! rbfail_last "$_id" "after state=$_st"; then
				setlast "failed $_id state=$_st"
			fi
			return 1
		fi
		if ! verify "$_br" "$_ci"; then
			"$AR" rollback-now "$_id" >/dev/null 2>&1
			ar_wait "$_id"
			reconcile_pending
			if armed; then
				settle_later 15
				[ "$(ar_state "$_id")" = rollback_retrying ] ||
					setlast "failed $_id check after reload; rolling back (the isolation rules of both layouts until it is done)"
			elif ! rbfail_last "$_id" "after a failed check after reload"; then
				setlast "failed $_id check after reload; rolled back"
			fi
			return 1
		fi
		if [ "$(opt ts_confirm auto)" = manual ]; then
			# both layouts' rules stay until the confirm; if apply-rollback's timer restores the files instead, the
			# check after the deadline (or status, or the next apply) puts back the applied layout's rules alone
			settle_later "$((_t + 15))"
			setlast "armed $_id (ts_confirm manual: '$D/ts.sh confirm' before the deadline, or it rolls back)"
			return 0
		fi
		_co=$("$AR" cancel "$_id" "$_tok" 2>&1); _crc=$?
		if [ "$_crc" -ne 0 ]; then
			# not confirmed: it rolls back at the deadline, if it hasn't already; the token stays until then
			settle_later 15
			setlast "failed $_id confirm rc=$_crc $(printf '%s\n' "$_co" | sed -n 's/^state=//p')"
			return 1
		fi
		if ! confirmed_tail "$_id" "confirmed $_id"; then
			settle_later 15
			setlast "failed $_id confirmed by apply-rollback, but its layout or held options could not be saved in $S; kept pending" \
				"(status or the next check finishes it)"
			return 1
		fi
		return 0
	else
		rm -f "$R/fc.tries"
		setlast "unchanged"
	fi
	cp "$R/next.want" "$S/applied" 2>/dev/null
	# HEADFIX: the foreign options this plan holds; with nothing armed, the files are this plan's: a failed change's held
	# options are no longer TS's (see rbfail_keep)
	{ cp "$R/foreign" "$S/foreign.tmp" && mv "$S/foreign.tmp" "$S/foreign" && ! armed && rm -f "$S/foreign.rbfail"; } 2>/dev/null
	eb_sync
	fw_gc
	finish
	links_sync
	return 0
}

verify() {
	[ -d "/sys/class/net/$1" ] || { log "check: $1 is gone"; return 1; }
	if [ -n "$2" ]; then
		ping -c 3 -W 2 "$2" >/dev/null 2>&1 || { log "check: no answer from ts_check_ip $2"; return 1; }
	fi
	return 0
}

# fw3's reload leaves the (empty) chains of a removed zone behind: zone_ts_<V>_{forward,input,output} in filter, for
# iptables and ip6tables (DJA0231, 10 Nov 2026, after a teardown),
# as it does for segments' zones. Delete them with -X only, which never touches a chain that has rules or is still
# referenced; a chain of a ts_<V> zone the running firewall config still has is never tried. The *_ts_<V>_rule
# chains (zones with custom rule chains) are covered too; a referenced leftover goes on a later pass (three at most).
fw_gc() {
	for _t in "$IPT" "$IP6T"; do
		command -v "$_t" >/dev/null 2>&1 || continue
		for _tab in filter nat mangle raw; do
			_fp=0
			while [ $_fp -lt 3 ]; do
				_fp=$((_fp + 1)) _del=0
				for _c in $("$_t" -t "$_tab" -S 2>/dev/null | sed -n \
					-e 's/^-N \(zone_ts_[0-9][0-9]*_[A-Za-z_]*\)$/\1/p' \
					-e 's/^-N \([a-z]*_ts_[0-9][0-9]*_rule\)$/\1/p'); do
					_v=${_c#*_ts_}; _v=${_v%%_*}
					[ "$(uci -q get "firewall.ts_$_v")" = zone ] && continue
					"$_t" -t "$_tab" -X "$_c" 2>/dev/null || continue
					_del=1
					log "firewall: empty $_c of a removed TS zone deleted (${_t##*/} $_tab)"
				done
				[ $_del = 1 ] || break
			done
		done
	done
	return 0
}

# TS over: if the running files equal the snapshot, its raw bytes go back (same content, original formatting and
# comments; a TS-made bcmsw_ext with VLAN mode off is the one difference allowed, and inert); then the state goes
finish() {
	# never while a transaction is pending: the snapshot, and a change that waits for it ($S/deferred), are still
	# needed; its confirm, or the apply after its rollback, finishes
	armed && return 0
	# TS goes only once the applied layout has no VID and nothing wanted since needs one (a 'keep none' that waited for
	# a pending transaction is applied after it, and that apply finishes)
	grep -q '^vid ' "$S/applied" 2>/dev/null && return 0
	[ -s "$S/want" ] && grep -q '^vid ' "$S/want" && return 0
	# a rollback_failed layout may still run: its rules and the state stay (until a clean reload or a teardown)
	_rl=""
	for _rf in "$S"/rbfail/*.want; do [ -e "$_rf" ] && _rb=${_rf##*/} && _rl="$_rl ${_rb%.want}"; done
	if [ -n "$_rl" ]; then
		log "finish: waiting: rollback_failed layout(s) [${_rl# }] keep their isolation rules until" \
			"'$D/ts.sh recovered' or a teardown"
		return 0
	fi
	# a boot-guard record still to be dropped gets another try (its list, $FL, outlives the state directory)
	forget_retry
	[ -d "$S/pre" ] || { rm -f "$S/want" "$S/applied" "$S/last" "$S"/want.tmp* "$S/foreign" "$S/foreign.rbfail" "$S/foreign.rbfail.tmp" "$S/deferred"
		rmdir "$S/want.lock" "$S" 2>/dev/null; return 0; }
	_kept=""
	for _p in $PKGS_ALL; do
		cmp -s "/etc/config/$_p" "$S/pre/$_p" && continue
		if lua "$D/ts-plan.lua" same "$S" "$_p" /etc/config; then
			cp -p "$S/pre/$_p" "/etc/config/$_p.ts-tmp" && mv "/etc/config/$_p.ts-tmp" "/etc/config/$_p"
		else
			_kept="$_kept $_p"
		fi
	done
	if [ -n "$_kept" ]; then
		log "finish: TS removed; [$_kept ] also hold other edits made since TS started, kept as they are"
	else
		log "finish: TS removed; network firewall dhcp wireless are the pre-TS files again"
	fi
	rm -rf "${S:?}/pre" && rm -f "$S/want" "$S/applied" "$S/last" "$S"/want.tmp* "$S/foreign" "$S/foreign.rbfail" "$S/foreign.rbfail.tmp" "$S/deferred" \
		&& rmdir "$S/want.lock" "$S" 2>/dev/null
	return 0
}

# ---------------------------------------------------------------- guest isolation (ebtables, our chain only)
# IOPSYS ts_isolate_ap: an isolated guest BSS can't reach the backhaul ports (except the uplink) or a same-VID BSS on
# the other band. Here the backhaul ports of VID V are ethB.V in ts_V. A satellite's first backhaul port is its
# uplink. Only the EM_TS chain is ever changed; FORWARD gets one jump to it, removed with the chain.
# eb_rules LAYOUT: the isolation rules of a layout file ($S/applied, a pending transaction's copy of $S/want)
eb_rules() {
	WF=$1
	_rules=""
	_bh=$(opt ts_backhaul_ports "")
	_role=$(opt ts_role auto)
	[ "$_role" = auto ] && { [ "$(opt controller 0)" = 1 ] && _role=gateway || _role=satellite; }
	_up=""
	# a satellite's first wired backhaul port is its uplink, unless the uplink is Wi-Fi (a bSTA)
	[ "$_role" = satellite ] && ! { wifi_on && [ -n "$(uplinks)" ]; } && _up=$(printf '%s\n' $_bh | head -n 1)
	for _if in $(want_get iso); do
		_l=$(want_get ap | sed -n "s/^$_if //p" | head -n 1)
		_v=${_l% *}; _b=${_l#* }
		[ -n "$_v" ] && [ "$_v" != "$(want_get primary)" ] || continue
		for _p in $_bh; do
			[ "$_p" = "$_up" ] && continue
			_rules="$_rules
-i $_if -o $_p.$_v -j DROP
-i $_p.$_v -o $_if -j DROP"
		done
		for _o in $(want_get ap | sed -n "s/^\([^ ]*\) $_v \([0-9]*\)$/\1 \2/p" | while read -r _oi _ob; do
			[ "$_oi" != "$_if" ] && [ "$_ob" != "$_b" ] && echo "$_oi"; done); do
			_rules="$_rules
-i $_if -o $_o -j DROP"
		done
	done
	wifi_on && _rules="$_rules$(eb_wifi_rules "$_bh" "$_up")"
	WF=""
	printf '%s\n' "$_rules"
}

# eb_sync [LAYOUT...]: EM_TS holds the rules of the layouts, all of them DROP (default: the applied one, and a pending
# transaction's while apply-rollback isn't done with it), and always those of a rollback_failed layout ($S/rbfail)
eb_sync() {
	if [ $# -eq 0 ]; then
		set -- "$S/applied"
		armed && [ -f "$S/armed.want" ] && set -- "$S/applied" "$S/armed.want"
	fi
	# ('recovered' leaves them out while their record stays until ebtables took them out)
	[ "${_skiprb:-0}" = 1 ] || for _lf in "$S"/rbfail/*.want; do [ -e "$_lf" ] && set -- "$@" "$_lf"; done
	_all=""
	for _lf in "$@"; do _all="$_all
$(eb_rules "$_lf")"; done
	eb_install "$_all"
}

# eb_install RULES: EM_TS holds exactly RULES (one per line; none: the chain and its jump go); 1 if any rule failed.
# $R/eb.rules records the rules the chain holds. When the chain matches it, only the difference changes, new rules
# first, so no rule of either set is missing in between, and a rule ebtables refused leaves the others in place;
# without a record the listing stands in for it (see below). The chain is never flushed; FORWARD gets a jump to it
# at the top when it has none.
eb_install() {
	_rules=$(printf '%s\n' "$1" | awk 'NF && !s[$0]++')
	if [ -z "$_rules" ]; then
		eb_remove
		return 0
	fi
	_ok=1
	mkdir -p "$R" || return 1
	printf '%s\n' "$_rules" >"$R/eb.want" || return 1
	# a user chain's policy decides at its end, and a new one's is ACCEPT: a frame no rule here drops would be accepted
	# in EM_TS, past the FORWARD rules after the jump (the stock EAPOL drops; DJA0231, 16 Dec 2026). RETURN, every time,
	# so a chain an older version made is mended too
	"$EB" -t filter -N "$CHAIN" >/dev/null 2>&1
	"$EB" -t filter -P "$CHAIN" RETURN || { log "ebtables: cannot set $CHAIN's policy to RETURN"; return 1; }
	_n=$("$EB" -t filter -L "$CHAIN" 2>/dev/null | grep -c '^-')
	_listed=0; _ref=""
	# an empty record goes the other way: the stock BusyBox grep takes an empty -f file as one empty pattern, which
	# matches every line (DJA0231, 17 Dec 2026), so a difference against it adds nothing
	if [ -s "$R/eb.rules" ] && [ "${_n:-x}" = "$(grep -c . "$R/eb.rules")" ]; then
		_add=$(grep -vxF -f "$R/eb.rules" "$R/eb.want")
		_del=$(grep -vxF -f "$R/eb.want" "$R/eb.rules")
		cp "$R/eb.rules" "$R/eb.have"
		_fl=$_add
	else
		# no record to go by (a service restart lost it): every rule goes in again, then each rule the chain listed
		# before is deleted once (ebtables deletes the first match, the old copy), so no rule is missing in between; a
		# wanted rule ebtables refused to add keeps its listed copy (matched option by option: the listing reorders)
		_add=$_rules; _fl=$_rules; _listed=1
		_del=$("$EB" -t filter -L "$CHAIN" 2>/dev/null | grep '^-' | sed 's/[[:space:]]*$//')
		: >"$R/eb.have"
	fi
	if ! "$EB" -t filter -L FORWARD 2>/dev/null | grep -q -- "-j ${CHAIN}[[:space:]]*\$"; then
		# flows learned while the jump was gone bypass the rules: flush them all
		_fl=$_rules
		"$EB" -t filter -I FORWARD 1 -j "$CHAIN" || { log "ebtables: no jump to $CHAIN in FORWARD"; _ok=0; }
	fi
	while IFS= read -r _r; do
		[ -n "$_r" ] || continue
		# shellcheck disable=SC2086
		if "$EB" -t filter -A "$CHAIN" $_r; then
			printf '%s\n' "$_r" >>"$R/eb.have"
		else
			log "ebtables: rule refused: $_r"; _ok=0
			[ "$_listed" = 0 ] || _ref="$_ref
$(eb_norm "$_r")	$_r"
		fi
	done <<EOF
$_add
EOF
	while IFS= read -r _r; do
		[ -n "$_r" ] || continue
		if [ -n "$_ref" ]; then
			# a refused wanted rule's listed copy stays (once), recorded under the wanted text
			_nr=$(eb_norm "$_r"); _hit=""; _rest=""
			while IFS= read -r _q; do
				[ -n "$_q" ] || continue
				if [ -z "$_hit" ] && [ "${_q%%	*}" = "$_nr" ]; then _hit=${_q#*	}; else _rest="$_rest
$_q"; fi
			done <<EOR
$_ref
EOR
			if [ -n "$_hit" ]; then
				_ref=$_rest
				printf '%s\n' "$_hit" >>"$R/eb.have"
				log "ebtables: kept the listed copy of a rule that could not be added again: $_hit"
				continue
			fi
		fi
		# shellcheck disable=SC2086
		if "$EB" -t filter -D "$CHAIN" $_r; then
			# a listed rule's deletion takes the old copy; the record keeps the one just added
			[ "$_listed" = 1 ] || { grep -vxF -- "$_r" "$R/eb.have" >"$R/eb.have.n"; mv "$R/eb.have.n" "$R/eb.have"; }
		else
			log "ebtables: rule not removed: $_r"; _ok=0
		fi
	done <<EOF
$_del
EOF
	# the record: the rules the chain holds now, whatever ebtables refused
	mv "$R/eb.have" "$R/eb.rules"
	rm -f "$R/eb.want"
	_of=""
	[ "$_ok" = 1 ] || _of=" of $(printf '%s\n' "$_rules" | grep -c .)"
	log "ebtables: $CHAIN holds $(grep -c . "$R/eb.rules") isolation rule(s)$_of"
	# Flow Cache flows learned before a rule bypass the bridge netfilter for as long as they stay busy (DJA0231,
	# 26 Oct 2026: a TCP stream ran on for 30 s with no rule hit, and stopped at once after a per-interface flush).
	# A flush that fails is tried again at every sync until it succeeds ($R/fc.retry): a later sync may add no rule
	# on that netdev, and the rules alone don't stop a flow learned before them.
	if command -v "$FC" >/dev/null 2>&1; then
		: >"$R/fc.retry.n"
		for _f in $({ printf '%s\n' "$_fl" | sed -n 's/^-i \([^ ]*\) .*/\1/p'; cat "$R/fc.retry" 2>/dev/null; } | sort -u); do
			case "$_f" in
			*+) # a wildcard (td+, wds+): every present netdev it matches
				for _d in "$SYSNET/${_f%+}"*; do
					[ -e "$_d" ] || continue
					"$FC" flush --if "${_d##*/}" >/dev/null 2>&1 ||
						{ log "fcctl: flush --if ${_d##*/} failed; tried again at the next sync"; echo "${_d##*/}" >>"$R/fc.retry.n"; }
				done ;;
			*) # a named netdev that is not there (any more, or yet: an absent ts_wifi_uplink) has no flows to flush
				[ -e "$SYSNET/$_f" ] || continue
				"$FC" flush --if "$_f" >/dev/null 2>&1 ||
					{ log "fcctl: flush --if $_f failed; tried again at the next sync"; echo "$_f" >>"$R/fc.retry.n"; } ;;
			esac
		done
		if [ -s "$R/fc.retry.n" ]; then mv "$R/fc.retry.n" "$R/fc.retry"; else rm -f "$R/fc.retry.n" "$R/fc.retry"; fi
	fi
	[ "$_ok" = 1 ]
}

# fc_owed LAYOUT: the netdevs in $R/fc.retry (flushes that failed) named by an isolation rule LAYOUT adds beyond the
# applied layout's (a wildcard rule names every netdev it matches): flows learned before those rules bypass them
fc_owed() {
	[ -s "$R/fc.retry" ] || return 0
	# (blank lines out: BusyBox's grep takes an empty pattern, or an empty -f file, as matching every line)
	( eb_rules "$S/applied" ) 2>/dev/null | awk 'NF' >"$R/fc.app"
	if [ -s "$R/fc.app" ]; then
		_nr=$( ( eb_rules "$1" ) 2>/dev/null | awk 'NF' | grep -vxF -f "$R/fc.app")
	else
		_nr=$( ( eb_rules "$1" ) 2>/dev/null | awk 'NF')
	fi
	rm -f "$R/fc.app"
	_nd=$(printf '%s\n' "$_nr" | sed -n 's/^-i \([^ ]*\) .*/\1/p' | sort -u)
	while IFS= read -r _f; do
		[ -n "$_f" ] || continue
		for _n in $_nd; do
			case "$_n" in
			*+) case "$_f" in "${_n%+}"*) printf '%s\n' "$_f"; break ;; esac ;;
			*) [ "$_n" = "$_f" ] && { printf '%s\n' "$_f"; break; } ;;
			esac
		done
	done <"$R/fc.retry"
}

# the Wi-Fi backhaul rules (ts_wifi 1), IOPSYS's ts_isolate_wds_* (script/traffic_separation:486-545) mapped onto
# the per-VID bridges: IOPSYS drops 802.1Q frames with a VID other than the primary between the wds+ ports and the
# map ports / other wds+ ports of its one VLAN-aware bridge. Here a secondary VID's traffic on a downstream link is
# its td..vV sub-interface in br-ts_V, and the primary is the raw link in the AL bridge, so:
#   isolate_wds_to_ap add <ap>    <ap> (a BSS put into a secondary VID) <-> td+
#   isolate_wds_to_mapports add   td+ <-> ethB.V for each wired backhaul port but a satellite's uplink
#   isolate_cross_wds add         td+ <-> td+ (the bridge never sends a frame back out of its ingress port)
# and, whenever a secondary VID exists, tagged frames don't cross the AL bridge through a raw link: a VID without a
# sub-interface here is not in the policy (spec 19.1.3.2 allows the discard), and a tagged frame that reached br-lan
# from elsewhere doesn't leave on a backhaul link. The uplink (bSTA) is never isolated (IOPSYS skips it too).
eb_wifi_rules() {
	_P=$(want_get primary)
	_sec=""
	for _v in $(want_get vid); do [ "$_v" = "$_P" ] || _sec="$_sec $_v"; done
	[ -n "$_sec" ] || return 0
	for _l in wds+ $(uplinks); do
		printf '\n%s' "-i $_l -p 802_1Q -j DROP" "-o $_l -p 802_1Q -j DROP"
	done
	for _if in $(want_get wap); do
		_v=$(want_get ap | sed -n "s/^$_if \([0-9]*\) .*/\1/p" | head -n 1)
		[ -n "$_v" ] && [ "$_v" != "$_P" ] || continue
		printf '\n%s' "-i $_if -o td+ -j DROP" "-i td+ -o $_if -j DROP"
	done
	if grep -qx wmp "$WF" 2>/dev/null; then
		for _v in $_sec; do
			for _p in $1; do
				[ "$_p" = "$2" ] && continue
				printf '\n%s' "-i td+ -o $_p.$_v -j DROP" "-i $_p.$_v -o td+ -j DROP"
			done
		done
	fi
	grep -qx wx "$WF" 2>/dev/null && printf '\n%s' "-i td+ -o td+ -j DROP"
	return 0
}

# eb_norm RULE: a rule's options as sorted "option value" pairs (ebtables -L lists them in its own order)
eb_norm() { printf '%s\n' "$1" | awk '{ for (i = 1; i <= NF; i += 2) print $i " " $(i + 1) }' | sort | tr '\n' ' '; }

eb_remove() {
	rm -f "$R/eb.rules" "$R/eb.want" "$R/eb.have" "$R/fc.retry"
	"$EB" -t filter -L "$CHAIN" >/dev/null 2>&1 || return 0
	while "$EB" -t filter -D FORWARD -j "$CHAIN" >/dev/null 2>&1; do :; done
	"$EB" -t filter -F "$CHAIN"
	"$EB" -t filter -X "$CHAIN"
	log "ebtables: $CHAIN removed"
}

# ---------------------------------------------------------------- Wi-Fi backhaul links (ts_wifi 1)
# the sub-interface of link $1 for VID $2: no '.', 'wds' or 'sta' (see the header), at most 15 characters
link_name() {
	case "$1" in
	wds[0-9]_*) _n="td${1#wds}v$2" ;;
	*) _n="tu${1}v$2" ;;
	esac
	case "$_n" in *wds* | *sta* | *.* | *[!a-z0-9_]*) return 1 ;; esac
	[ "${#_n}" -le 15 ] || return 1
	printf '%s' "$_n"
}
master_of() { _m=$(readlink "$SYSNET/$1/master" 2>/dev/null) && printf '%s' "${_m##*/}"; }

# the 4-address links present now: the stock dhd's wdsR_B_N (dotted names are the dongle-sae-fw rename window; the
# stock 70-broadcom_wds doesn't bridge them either) and this node's uplink bSTA
wifi_links() {
	for _d in "$SYSNET"/wds*; do
		_b=${_d##*/}
		case "$_b" in wds[0-9]_[0-9]*_[0-9]*) ;; *) continue ;; esac
		case "$_b" in *[!a-z0-9_]*) continue ;; esac
		[ -e "$_d" ] && echo "$_b"
	done
	for _u in $(uplinks); do [ -e "$SYSNET/$_u" ] && echo "$_u"; done
}

# our sub-interfaces: the record in $R/links and any present td* / tu*v<VID> name (a package upgrade clears $R; the
# uplink's name is matched without the current ts_wifi_uplink / main.bsta, which may have changed since)
managed_links() {
	{
		cat "$R/links" 2>/dev/null
		for _d in "$SYSNET"/td[0-9]*v[0-9]* "$SYSNET"/tu*v[0-9]*; do
			[ -e "$_d" ] || continue
			case "${_d##*/}" in td*v*[!0-9] | tu*v*[!0-9]) continue ;; esac
			echo "${_d##*/}"
		done
	} | sort -u
}

# link $1, VID $2, sub-interface $3 into br-ts_$2: netifd's add_device as the stock 70-broadcom_wds does for its own
# backhaul_vlan sub-interfaces (setup_interface, /lib/network/config.sh), brctl if netifd didn't bridge it
link_up() {
	_br=br-ts_$2
	if [ ! -e "$SYSNET/$3" ]; then
		"$IPC" link add link "$1" name "$3" type vlan id "$2" || { log "links: ip link add $3 ($1 VID $2) failed"; return 1; }
		log "links: $3 = $1 VID $2"
	fi
	{ echo 1 >"/proc/sys/net/ipv6/conf/$3/disable_ipv6"; } 2>/dev/null
	"$IPC" link set "$3" up >/dev/null 2>&1
	[ "$(master_of "$3")" = "$_br" ] && return 0
	"$UBUS" call "network.interface.ts_$2" add_device "{ \"name\": \"$3\" }" >/dev/null 2>&1
	_i=0
	while [ "$_i" -lt 3 ]; do
		[ "$(master_of "$3")" = "$_br" ] && { log "links: $3 in $_br"; return 0; }
		[ "$_i" -lt 2 ] && sleep 1
		_i=$((_i + 1))
	done
	"$BRCTL" addif "$_br" "$3" >/dev/null 2>&1
	[ "$(master_of "$3")" = "$_br" ] && { log "links: $3 in $_br (brctl; netifd's add_device didn't bridge it)"; return 0; }
	log "links: $3 is not in $_br"
	return 1
}

# make the sub-interfaces match the applied state: one per (present link, applied secondary VID); ours that aren't
# wanted (VID dropped, TS over, ts_wifi 0) are deleted. The kernel deletes a link's VLANs with the link itself.
links_sync() {
	mkdir -p "$R" || return 1
	_i=0
	while ! mkdir "$R/linklock" 2>/dev/null; do
		_i=$((_i + 1))
		[ "$_i" -ge 15 ] && { log "links: $R/linklock busy; not synced"; return 1; }
		sleep 1
	done
	_lrc=0
	_vids=""
	if wifi_on && [ -f "$S/applied" ]; then
		_lp=$(sed -n 's/^primary //p' "$S/applied")
		for _v in $(sed -n 's/^vid //p' "$S/applied"); do [ "$_v" = "$_lp" ] || _vids="$_vids $_v"; done
	fi
	_lw=""
	if [ -n "$_vids" ]; then
		for _l in $(wifi_links); do
			for _v in $_vids; do
				_n=$(link_name "$_l" "$_v") || { log "links: no usable sub-interface name for $_l VID $_v; skipped"; _lrc=1; continue; }
				_lw="$_lw $_n"
				link_up "$_l" "$_v" "$_n" || _lrc=1
			done
		done
	fi
	for _n in $(managed_links); do
		case " $_lw " in *" $_n "*) continue ;; esac
		[ -e "$SYSNET/$_n" ] || continue
		if "$IPC" link del "$_n" >/dev/null 2>&1; then log "links: $_n removed"; else log "links: could not remove $_n"; _lrc=1; fi
	done
	if [ -n "$_lw" ]; then printf '%s\n' $_lw >"$R/links"; else rm -f "$R/links"; fi
	rmdir "$R/linklock"
	return "$_lrc"
}

# ---------------------------------------------------------------- actions
cmd=${1:-}; [ $# -gt 0 ] && shift
case "$cmd" in
create)
	valid_vid "${1:-}" || { log "create: bad VID '${1:-}'"; exit 2; }
	P=${PRIMARY_VID:-}
	valid_vid "$P" || { log "create $1: no valid PRIMARY_VID from map-agent ('$P'); ignored"; exit 2; }
	snapshot || { log "create $1: snapshot failed; nothing changed"; exit 1; }
	_old=$(want_get primary)
	if [ -n "$_old" ] && [ "$_old" != "$P" ]; then
		log "create $1: primary VID $_old -> $P"
		want_put '/^primary /d;/^ap /d;/^iso /d;/^wap /d;/^wmp$/d;/^wx$/d' "primary $P" || exit 1
	elif [ -z "$_old" ]; then
		want_put '/^primary /d' "primary $P" || exit 1
	fi
	grep -qx "vid $1" "$S/want" || want_put "/^vid $1\$/d" "vid $1" || exit 1
	log "create $1 (primary $P)"
	;;
keep)
	[ $# -gt 0 ] || { log "keep: no arguments"; exit 2; }
	if [ "$1" = none ]; then
		[ $# -eq 1 ] || { log "keep: 'none' takes no VIDs"; exit 2; }
		set --
	fi
	for _v in "$@"; do valid_vid "$_v" || { log "keep: bad VID '$_v'"; exit 2; }; done
	[ -f "$S/want" ] || { log "keep${*:+ $*}: no TS state; nothing to remove"; exit 0; }
	_del=""
	for _v in $(want_get vid); do
		case " $* " in *" $_v "*) ;; *) _del="$_del $_v" ;; esac
	done
	# an edit that fails (its lock wait) ends the command with 1, but what was already removed is still applied: a
	# retry finds nothing left to remove and would schedule nothing
	_before=$(cat "$S/want"); _krc=0
	for _v in $_del; do
		want_put "/^vid $_v\$/d;/^ap [^ ]* $_v /d" || { _krc=1; break; }
	done
	for _i in $(want_get iso) $(want_get wap); do
		want_get ap | grep -q "^$_i " || want_put "/^iso $_i\$/d;/^wap $_i\$/d" || _krc=1
	done
	if [ "$_krc" = 0 ]; then log "keep ${*:-none}: removed [${_del# }]"
	else log "keep ${*:-none}: removed [${_del# }] in part (an edit of the wanted layout failed)"; fi
	# exit 0 when nothing is removed and nothing waits (a bare `[ -n "$_del" ] && schedule` returned 1 to map-agent)
	want_sched "$_before" || _krc=1
	exit "$_krc"
	;;
reload)
	[ -f "$S/want" ] || { log "reload: no TS state"; exit 0; }
	log "reload: scheduled"
	schedule
	;;
isolate_ap)
	_a=${1:-}; P=${2:-}; V=${3:-}; B=${4:-}; IF=${5:-}
	case "$_a" in add | del) ;; *) log "isolate_ap: action must be add or del"; exit 2 ;; esac
	valid_vid "$P" && valid_vid "$V" || { log "isolate_ap: bad VID ('$P' '$V')"; exit 2; }
	case "$B" in 2 | 5) ;; *) log "isolate_ap: band '$B' not on this router"; exit 2 ;; esac
	valid_ap "$IF" || { log "isolate_ap: '$IF' is not a stock wifi-iface"; exit 2; }
	[ "$(ap_band "$IF")" = "$B" ] || { log "isolate_ap: $IF is not on band $B"; exit 2; }
	[ -f "$S/want" ] || { log "isolate_ap $_a $IF: no TS state (no create yet); ignored"; exit 0; }
	[ "$(want_get primary)" = "$P" ] || { log "isolate_ap: PVID $P is not the TS primary '$(want_get primary)'"; exit 2; }
	if [ "$V" != "$P" ] && ! grep -qx "vid $V" "$S/want"; then
		log "isolate_ap: VID $V was not created; ignored"; exit 2
	fi
	_before=$(cat "$S/want")
	# one edit: a BSS put into a VID never goes without its 'iso' line (a writer can fail now, after its lock wait)
	if [ "$V" = "$P" ]; then
		want_put "/^ap $IF /d;/^iso $IF\$/d" || exit 1
	elif [ "$_a" = add ]; then
		{ grep -qx "ap $IF $V $B" "$S/want" && grep -qx "iso $IF" "$S/want"; } ||
			want_put "/^ap $IF /d;/^iso $IF\$/d" "ap $IF $V $B
iso $IF" || exit 1
	else
		{ grep -qx "ap $IF $V $B" "$S/want" && ! grep -qx "iso $IF" "$S/want"; } ||
			want_put "/^ap $IF /d;/^iso $IF\$/d" "ap $IF $V $B" || exit 1
	fi
	log "isolate_ap $_a $P $V $B $IF"
	want_sched "$_before"
	;;
isolate_wds_to_ap | isolate_wds_to_mapports | isolate_cross_wds)
	# r2-ts-wifi-bh: map-agent's ts_configure_isolation (nl.c:518-605). With brcm_setup 1 (this package) <wds> is
	# the wds+ wildcard and each call comes once per AP (wds_to_ap) or once per policy; with brcm_setup 0 one call per
	# WDS netdev. Either way the wish is per AP / per policy here, and the rules (eb_wifi_rules) use td+.
	if ! wifi_on; then
		log "$cmd $* (Wi-Fi backhaul isolation: not implemented, no action)"
		exit 0
	fi
	_a=${1:-}
	case "$_a" in add | del) ;; *) log "$cmd: action must be add or del"; exit 2 ;; esac
	case "$cmd" in
	isolate_wds_to_ap)
		valid_ap "${2:-}" || { log "$cmd: '${2:-}' is not a stock wifi-iface"; exit 2; }
		valid_wds "${3:-}" || { log "$cmd: '${3:-}' is not wds+ or a wdsR_B_N netdev"; exit 2; }
		_line="wap $2" ;;
	isolate_wds_to_mapports)
		valid_wds "${2:-}" || { log "$cmd: '${2:-}' is not wds+ or a wdsR_B_N netdev"; exit 2; }
		_line=wmp ;;
	isolate_cross_wds)
		valid_wds "${2:-}" && valid_wds "${3:-}" || { log "$cmd: '${2:-}' '${3:-}' are not wds+ or wdsR_B_N netdevs"; exit 2; }
		_line=wx ;;
	esac
	[ -f "$S/want" ] || { log "$cmd $*: no TS state (no create yet); ignored"; exit 0; }
	_before=$(cat "$S/want")
	if [ "$_a" = add ]; then
		grep -qx "$_line" "$S/want" || want_put "/^$_line\$/d" "$_line" || exit 1
	else
		want_put "/^$_line\$/d" || exit 1
	fi
	log "$cmd $*"
	want_sched "$_before"
	;;
link)
	# the net hotplug hook (75-easymesh-ts): a Wi-Fi backhaul link or a br-ts_V bridge came or went
	case "${1:-}" in add | register | remove | unregister) ;; *) log "link: action must be add or remove"; exit 2 ;; esac
	case "${2:-}" in '' | *[!a-z0-9_-]*) log "link: bad device name '${2:-}'"; exit 2 ;; esac
	wifi_on || [ -s "$R/links" ] || exit 0
	links_sync
	;;
links)
	links_sync; _rc=$?
	# the EM_TS uplink rules come from ts_wifi_uplink / main.bsta, which an operator may change between applies (on a
	# DJA0231 a new ts_wifi_uplink got its 802.1Q drops only at the next apply); with nothing pending, re-sync them too.
	# Under the apply lock, as every other sync: unlocked, a 'recovered' in between saw its rules out and its record
	# gone, and this sync then put the rules it had read before back
	mkdir -p "$R"
	# the lock only when there is something to re-sync (a pending change is synced by its apply); checked again under it
	if [ -f "$S/applied" ] && cmp -s "$S/want" "$S/applied"; then
		if lock_wait 30; then
			if [ -f "$S/applied" ] && cmp -s "$S/want" "$S/applied"; then eb_sync || _rc=1; fi
			lock_drop
		else
			echo "an apply is running: the isolation rules were not re-synced (the apply syncs them); try again"
			_rc=1
		fi
	fi
	cat "$R/links" 2>/dev/null
	exit "$_rc"
	;;
cleanup)
	# the rules go only once the layout no longer asks for them (the next sync would put them back). Under the apply
	# lock, as teardown: no change is admitted between the check and the removal. While a change is pending, its
	# layout's rules (and the applied one's) stay until it is settled: the apply after it takes them out
	# The wanted layout changes at once (its own lock). The rules go under the apply lock, taken without waiting (the
	# caller, map-agent, waits for this): with an apply running, the apply after it (scheduled here) takes them out
	mkdir -p "$R"
	if [ -f "$S/want" ]; then want_put '/^iso /d;/^wap /d;/^wmp$/d;/^wx$/d' || exit 1; fi
	if ! lock_take; then
		log "cleanup: an apply is running: the isolation rules go with the apply after it"
		schedule
		exit 0
	fi
	reconcile_pending
	if armed; then
		# the request has to outlast the pending change (the apply after it takes the rules out): one that can't be
		# recorded fails, and the same cleanup again records it ('true', not ':': a failed redirection of the special
		# builtin ':' ends a BusyBox ash script at once, so a check of it never runs)
		if ! true >"$S/deferred"; then
			log "cleanup: $(armed_id) is pending, and the request for the apply after it could not be recorded in" \
				"$S/deferred: the isolation rules stay; run cleanup again"
			lock_drop
			exit 1
		fi
		log "cleanup: $(armed_id) is pending: the isolation rules stay until it is settled; the apply after it takes them out"
		lock_drop
		exit 0
	fi
	# a rollback_failed layout may still run: its rules stay (until 'recovered' or a teardown), the others go
	_rl=""
	for _rf in "$S"/rbfail/*.want; do [ -e "$_rf" ] && _rb=${_rf##*/} && _rl="$_rl ${_rb%.want}"; done
	if [ -n "$_rl" ]; then
		_skiprb=1
		_crc=0
		if eb_sync "$S"/rbfail/*.want; then
			log "cleanup: isolation rules removed, but those of rollback_failed layout(s) [${_rl# }], which may run, stay" \
				"until '$D/ts.sh recovered' or a teardown"
		else
			# (ebtables refused a removal: that rule stays, beside the failed layouts' own)
			log "cleanup: ebtables refused a rule; the rules of rollback_failed layout(s) [${_rl# }] stay, and so does what" \
				"could not be removed: run cleanup again"
			_crc=1
		fi
		_skiprb=0
		lock_drop
		run_deferred
		exit "$_crc"
	else
		eb_remove
		log "cleanup: isolation rules removed"
	fi
	lock_drop
	run_deferred
	;;
status)
	# an apply running now reconciles itself
	if mkdir -p "$R" && lock_take; then
		reconcile_pending
		lock_drop
		run_deferred
	fi
	echo "state_dir=$S"
	[ -d "$S/pre" ] && echo "snapshot=$(cat "$S/pre/SHA256SUMS" 2>/dev/null | tr '\n' ';')"
	echo "--- want"; cat "$S/want" 2>/dev/null
	echo "--- applied"; cat "$S/applied" 2>/dev/null
	echo "--- last"; cat "$S/last" 2>/dev/null
	[ -f "$R/pending" ] && echo "pending=$(cut -d' ' -f1 "$R/pending")"
	[ ! -f "$R/pending" ] && [ -f "$S/armed.id" ] && echo "pending=$(cat "$S/armed.id") (token lost: it rolls back at its deadline)"
	for _rf in "$S"/rbfail/*.want; do
		[ -e "$_rf" ] && _rb=${_rf##*/} && echo "rollback_failed=${_rb%.want} (its isolation rules stay until '$D/ts.sh recovered' or a teardown)"
	done
	if wifi_on || [ -s "$R/links" ]; then
		echo "--- links"
		for _n in $(cat "$R/links" 2>/dev/null); do echo "$_n master=$(master_of "$_n")"; done
	fi
	exit 0
	;;
plan)
	mkdir -p "$R"
	mkdir -p "$R/op"   # HEADFIX: not $R, whose batch/foreign belong to a running or armed apply
	lua "$D/ts-plan.lua" plan "$S" "$R/op/batch" "$R/op/reload"; _rc=$?
	echo "--- batch"; cat "$R/op/batch" 2>/dev/null
	echo "--- reload"; cat "$R/op/reload" 2>/dev/null
	exit "$_rc"
	;;
confirm)
	mkdir -p "$R"
	lock_wait || { echo "an apply is running; try again"; exit 1; }
	if [ ! -f "$R/pending" ]; then
		lock_drop
		if [ -f "$S/armed.id" ]; then echo "$(cat "$S/armed.id")'s token was lost (a restart): it rolls back at its deadline"
		else echo "nothing pending"; fi
		exit 1
	fi
	read -r _id _tok <"$R/pending"
	if [ "$_tok" = - ]; then
		lock_drop
		echo "$_id has no token (its start gave none): it rolls back at its deadline"
		exit 1
	fi
	"$AR" cancel "$_id" "$_tok" || { _rc=$?; lock_drop; exit "$_rc"; }
	if ! confirmed_tail "$_id" "confirmed $_id (by hand)"; then
		lock_drop
		echo "$_id is confirmed, but its layout or held options could not be saved in $S: kept pending; run '$D/ts.sh confirm' again"
		exit 1
	fi
	lock_drop
	run_deferred
	;;
_settle)
	# until apply-rollback is done with the pending transaction (a rollback by its timer after a manual-confirm
	# deadline, a rollback that was still running): record it and put the applied layout's rules back alone. Under the
	# apply lock; a request that found the lock taken meanwhile is started afterwards.
	_sm=${1:-600}
	case "$_sm" in '' | *[!0-9]*) _sm=600 ;; esac
	_k=0
	while [ "$_k" -le "$_sm" ]; do
		if lock_take; then
			reconcile_pending
			lock_drop
		fi
		# done: nothing pending, and no armed change whose token a restart lost
		if ! armed; then
			case "$(cat "$S/last" 2>/dev/null)" in armed\ * | unconfirmable\ *) ;; *) break ;; esac
		fi
		sleep 15; _k=$((_k + 15))
	done
	run_deferred
	;;
recovered)
	# the operator checked the running state after a rollback_failed: its layouts' isolation rules may go
	mkdir -p "$R"
	lock_wait || { echo "an apply is running; try again"; exit 1; }
	if [ ! -d "$S/rbfail" ]; then lock_drop; echo "no rollback_failed layout"; exit 0; fi
	_rl=$(cd "$S/rbfail" && echo *.want)
	# the rules without those layouts' first; their record goes only once the chain no longer lists a rule of theirs
	# that the other layouts don't want too, so a removal ebtables refused can be run again with 'recovered'. Another
	# rule's failure (a refused add) is not theirs: it is logged, and the next sync tries it again.
	_rbr=$(for _rf in "$S"/rbfail/*.want; do eb_rules "$_rf"; done)
	_skiprb=1; eb_sync; _skiprb=0
	_cur=$(eb_rules "$S/applied"; armed && [ -f "$S/armed.want" ] && eb_rules "$S/armed.want")
	# only a listing proves a rule gone: one that failed proves nothing, unless ebtables lists the table without the
	# chain (no layout wants a rule any more, so the chain went)
	_lok=1
	if _lst=$("$EB" -t filter -L "$CHAIN" 2>/dev/null); then
		_lst=$(printf '%s\n' "$_lst" | grep '^-' | while IFS= read -r _l; do eb_norm "$_l"; echo; done)
	elif _tbl=$("$EB" -t filter -L 2>/dev/null) && ! printf '%s\n' "$_tbl" | grep -q "^Bridge chain: $CHAIN,"; then
		_lst=""
	else
		_lok=0
	fi
	_left=$(printf '%s\n' "$_rbr" | while IFS= read -r _r; do
		[ -n "$_r" ] || continue
		printf '%s\n' "$_cur" | grep -qxF -- "$_r" && continue
		printf '%s\n' "$_lst" | grep -qxF -- "$(eb_norm "$_r")" && echo "$_r"
	done)
	_rc=1
	if [ "$_lok" = 0 ]; then
		say "recovered: ebtables could not list $CHAIN, so nothing shows the rules of [$_rl] out; kept: run" \
			"'$D/ts.sh recovered' again"
	elif [ -n "$_left" ]; then
		say "recovered: ebtables didn't take every rule of [$_rl] out; kept: run '$D/ts.sh recovered' again"
	elif ! rm -rf "${S:?}/rbfail" || [ -e "$S/rbfail" ]; then
		# the record would put the rules back at the next sync
		say "recovered: the rules of [$_rl] are out, but $S/rbfail could not be removed (the next sync puts them" \
			"back); run '$D/ts.sh recovered' again once $S can be written"
	else
		_rc=0
		log "recovered: rollback_failed layout(s) [$_rl] dropped by the operator"
		finish
	fi
	lock_drop
	run_deferred
	exit "$_rc"
	;;
teardown)
	mkdir -p "$R"
	lock_wait || { log "teardown: an apply is running; try again"; exit 1; }
	reconcile_pending
	if armed; then
		lock_drop
		log "teardown: $(armed_id) is pending: '$D/ts.sh confirm' it or wait for its rollback (rollback_retrying:" \
			"reboot), then tear down"
		exit 1
	fi
	# still under the apply lock, so no change starts between the check and the rule removal; the operator's teardown
	# is also the explicit end of a rollback_failed layout
	if [ -f "$S/want" ] && ! want_put '/^iso /d;/^ap /d;/^vid /d;/^wap /d;/^wmp$/d;/^wx$/d'; then
		lock_drop
		log "teardown: the wanted layout could not be changed; nothing removed, try again"
		exit 1
	fi
	rm -rf "${S:?}/rbfail"
	eb_remove
	# the apply below reads the generation itself, so a request that found the lock taken meanwhile is covered
	lock_rel
	EASYMESH_TS_SYNC=1
	schedule
	;;
_apply)
	apply_loop
	;;
*)
	log "ts: unknown action '$cmd'"
	exit 2
	;;
esac
