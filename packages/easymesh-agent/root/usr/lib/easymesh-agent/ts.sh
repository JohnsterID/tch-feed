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
#   cleanup                             remove our ebtables rules and the isolation wishes
#   status | plan | teardown | confirm | links
#                                       operator tools (teardown = cleanup + keep none + apply now; links = re-sync
#                                       the Wi-Fi backhaul sub-interfaces)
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
AR=${EASYMESH_TS_AR:-$D/apply-rollback.sh}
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
	# want_put FILTER-SED [LINE]: rewrite the state without the lines FILTER-SED deletes, plus LINE
	mkdir -p "$S" || return 1
	: >"$S/want.tmp" || return 1
	if [ -f "$S/want" ]; then sed "$1" "$S/want" >"$S/want.tmp" || return 1; fi
	if [ -n "${2:-}" ]; then printf '%s\n' "$2" >>"$S/want.tmp" || return 1; fi
	mv "$S/want.tmp" "$S/want"
}

snapshot() {
	[ -d "$S/pre" ] && return 0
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
	if mkdir "$R/lock" 2>/dev/null; then
		rmdir "$R/lock"
		# the lock is the guard; a stale pid file whose pid now belongs to another sh would make -S refuse
		rm -f "$R/applier.pid"
		start-stop-daemon -S -b -m -p "$R/applier.pid" -x /bin/sh -- "$D/ts.sh" _apply ||
			{ log "apply: could not start the detached applier"; return 1; }
	fi
	return 0
}

apply_loop() {
	mkdir -p "$R"
	mkdir "$R/lock" 2>/dev/null || { log "apply: another applier holds $R/lock"; return 0; }
	_settle=$(opt ts_settle 5)
	case "$_settle" in ''|*[!0-9]*) _settle=5 ;; esac
	[ "${EASYMESH_TS_SYNC:-0}" = 1 ] && _settle=0
	_pass=0; _rc=0
	while [ "$_pass" -lt 5 ]; do
		while [ $(( $(now_up) - $(cat "$R/stamp" 2>/dev/null || echo 0) )) -lt "$_settle" ]; do sleep 1; done
		_gen=$(cat "$R/gen" 2>/dev/null)
		apply_once; _rc=$?
		[ "$(cat "$R/gen" 2>/dev/null)" = "$_gen" ] && break
		_pass=$((_pass + 1))
	done
	rmdir "$R/lock"
	# a request that came in between the last check and the unlock found the lock held: take it now
	[ "$(cat "$R/gen" 2>/dev/null)" = "$_gen" ] || [ "$_pass" -ge 5 ] || { apply_loop; return $?; }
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
		confirmed | rolled_back* | rollback_failed | refused_* | failed_batch | failed_guard | failed_arm | '') return 0 ;;
		esac
		sleep 1; _w=$((_w + 1))
	done
	return 1
}

# settle_later DELAY [SECONDS]: from DELAY s on, '_settle' reconciles the pending transaction until apply-rollback is
# done with it, for up to SECONDS more (default: the transaction's timeout and its rollback)
settle_later() {
	_sm=${2:-$(( $(opt ts_timeout 300) + 300 ))}
	( sleep "$1"; exec "$D/ts.sh" _settle "$_sm" ) </dev/null >/dev/null 2>&1 &
}

# lock_take / lock_drop: the apply lock for a holder that isn't the applier; a request that came in meanwhile found the
# lock taken and left its applying to the holder, so it is started on the way out
lock_take() { mkdir "$R/lock" 2>/dev/null || return 1; _lg=$(cat "$R/gen" 2>/dev/null) || _lg=""; return 0; }
lock_drop() { rmdir "$R/lock"; [ "$(cat "$R/gen" 2>/dev/null)" = "$_lg" ] || schedule; }

# lock_wait [SECONDS]: take the apply lock, waiting up to SECONDS (default 30) for a running apply
lock_wait() {
	_lw=0
	while ! lock_take; do
		_lw=$((_lw + 1))
		[ "$_lw" -lt "${1:-30}" ] || return 1
		sleep 1
	done
}

# pending_set ID TOKEN: the transaction is pending: its id and token in tmpfs ($R/pending), its layout there and in
# $S/armed.want with its id in $S/armed.id, which a service restart (the init script empties $R) doesn't lose
pending_set() {
	( umask 077; printf '%s %s\n' "$1" "$2" >"$R/pending" ) && cp "$R/next.want" "$R/pending.want" &&
		cp "$R/next.want" "$S/armed.want" && printf '%s\n' "$1" >"$S/armed.id"
}
pending_drop() { rm -f "$R/pending" "$R/pending.want" "$S/armed.want" "$S/armed.id"; }
# armed: a transaction apply-rollback may still hold, whether or not its token survived
armed() { [ -f "$R/pending" ] || [ -f "$S/armed.id" ]; }
armed_id() { cut -d' ' -f1 "$R/pending" 2>/dev/null || cat "$S/armed.id" 2>/dev/null; }

# confirmed_tail ID LAST: transaction confirmed: its layout becomes the applied one (saved before the pending record
# goes; a failed save keeps the record, and the next reconcile tries again), LAST is recorded (before finish, which
# may remove the state directory), its held options are published, its rules alone
confirmed_tail() {
	if ! { cp "$R/pending.want" "$S/applied.tmp" && mv "$S/applied.tmp" "$S/applied"; }; then
		log "apply: $1 is confirmed, but its layout could not be saved; kept pending for the next check"
		return 1
	fi
	setlast "$2"
	cp "$R/foreign" "$S/foreign" 2>/dev/null   # HEADFIX: the foreign options this plan holds
	pending_drop
	eb_sync
	fw_gc
	finish
	links_sync
}

# run_deferred: changes that came in while a transaction was pending are applied once it is settled
run_deferred() {
	[ -f "$R/deferred" ] && ! armed || return 0
	rm -f "$R/deferred"
	schedule
}

# A transaction is pending from its start until apply-rollback is done with it ($R/pending: id and token;
# $R/pending.want: the layout it applies; $S/armed.want and armed.id keep the layout and id over a restart). Until then EM_TS holds the isolation rules of both layouts, the applied one
# and the pending one, and no other apply starts. A manual-confirm transaction whose deadline passed was restored by
# apply-rollback's own timer, which can't tell us (DJA0231, 26 Oct 2026: 'last' still said armed after the rollback):
# record that, drop the token and keep the applied layout's rules alone. rollback_failed leaves the files in an
# unknown state: both rule sets stay.
reconcile_pending() {
	if [ ! -f "$R/pending" ]; then
		# the token lives in tmpfs: a service restart (the init script empties $R), a reboot or a package upgrade loses
		# it, and the change can't be confirmed. Its layout, kept in $S/armed.want, keeps its rules until apply-rollback
		# is done with it; meanwhile further changes wait (an older version's state has only 'last' to go by)
		if [ -f "$S/armed.id" ]; then
			read -r _pid <"$S/armed.id"
		else
			case "$(cat "$S/last" 2>/dev/null)" in armed\ * | unconfirmable\ *) ;; *) return 0 ;; esac
			_pid=$(cut -d' ' -f2 "$S/last")
		fi
		_pst=$(ar_state "$_pid")
		case "$_pst" in
		confirmed)
			# a confirm that the restart cut short
			if [ -f "$S/armed.want" ] && cp "$S/armed.want" "$R/pending.want"; then
				confirmed_tail "$_pid" "confirmed $_pid"
			fi ;;
		rollback_failed)
			pending_drop
			setlast "rollback_failed $_pid (token lost; the isolation rules of both layouts stay)" ;;
		rolled_back* | refused_* | failed_batch | failed_guard | failed_arm | '')
			eb_sync "$S/applied" && pending_drop &&
				setlast "${_pst:-gone} $_pid (token lost before a confirm; the timer or the boot guard restored the change)" ;;
		*) setlast "unconfirmable $_pid (token lost; apply-rollback restores it at the deadline)" ;;
		esac
		return 0
	fi
	read -r _pid _ptok <"$R/pending"
	_pst=$(ar_state "$_pid")
	case "$_pst" in
	confirmed)
		# confirmed, but the confirm didn't get to finish its own bookkeeping
		confirmed_tail "$_pid" "confirmed $_pid" ;;
	rollback_failed)
		pending_drop
		setlast "rollback_failed $_pid (the isolation rules of both layouts stay)" ;;
	rolled_back* | refused_* | failed_batch | failed_guard | failed_arm | '')
		eb_sync "$S/applied" || return 0
		pending_drop
		case "$_pst" in
		rolled_back*) setlast "$_pst $_pid (not confirmed in time)" ;;
		*) setlast "${_pst:-gone} $_pid (not kept)" ;;
		esac ;;
	esac
}

apply_once() {
	mkdir -p "$R"
	[ -d "$S" ] || { log "apply: no TS state; nothing to do"; return 0; }
	reconcile_pending
	if armed; then
		: >"$R/deferred"
		log "apply: $(armed_id) is not settled yet (a confirm, or apply-rollback's rollback);" \
			"changes since wait for it"
		# without its token (a restart) nothing else follows it
		[ -f "$R/pending" ] || settle_later 15
		return 0
	fi
	rm -f "$R/deferred"
	cp "$S/want" "$R/next.want" 2>/dev/null || : >"$R/next.want"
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
		# the new layout's isolation rules go in before its bridges come up (ebtables matches netdev names), beside
		# the applied layout's; nothing is applied unless all of them are in
		if ! eb_sync "$S/applied" "$R/next.want"; then
			eb_sync "$S/applied"
			setlast "failed $_id isolation rules could not be installed; nothing applied"
			return 1
		fi
		if [ -n "$_ci" ]; then
			_so=$("$AR" start -i "$_id" -p "$_pk" -b "$R/batch" -r "$R/reload" -t "$_t" -c "$_ci" -I "$_br" 2>&1); _arc=$?
		else
			_so=$("$AR" start -i "$_id" -p "$_pk" -b "$R/batch" -r "$R/reload" -t "$_t" 2>&1); _arc=$?
		fi
		_tok=$(printf '%s\n' "$_so" | sed -n 's/^token=//p')
		if [ "$_arc" -ne 0 ] || [ -z "$_tok" ]; then
			_st=$(ar_state "$_id")
			case "$_st" in
			'' | refused_* | failed_batch | failed_guard | failed_arm | rolled_back* | invalid)
				# refused or undone before anything changed (busy, a bad batch, staged changes)
				eb_sync "$S/applied"
				setlast "failed $_id start rc=$_arc state=${_st:-none}" ;;
			*)	# start gave up waiting, or saw a failure after the commit, while its worker goes on: it is pending
				# (no token, so it rolls back at its deadline) and both layouts' rules stay until it is done
				pending_set "$_id" -
				settle_later 15
				setlast "failed $_id start rc=$_arc state=$_st (apply-rollback is still on it;" \
					"both layouts' rules until it is done)" ;;
			esac
			return 1
		fi
		pending_set "$_id" "$_tok"
		_i=0; _st=""
		while [ "$_i" -le "$_t" ]; do
			_st=$(ar_state "$_id")
			case "$_st" in reloaded | failed_* | rolled_back* | rollback_failed | confirmed) break ;; esac
			sleep 1; _i=$((_i + 1))
		done
		if [ "$_st" != reloaded ]; then
			# failed_route_check and failed_commit roll back through the timer: both rule sets until it is done
			ar_wait "$_id"
			reconcile_pending
			if [ -f "$R/pending" ]; then
				settle_later 15
				setlast "failed $_id state=$_st (rolling back; the isolation rules of both layouts until it is done)"
			else
				setlast "failed $_id state=$_st"
			fi
			return 1
		fi
		if ! verify "$_br" "$_ci"; then
			"$AR" rollback-now "$_id" >/dev/null 2>&1
			ar_wait "$_id"
			reconcile_pending
			if [ -f "$R/pending" ]; then
				settle_later 15
				setlast "failed $_id check after reload; rolling back (the isolation rules of both layouts until it is done)"
			else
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
		cp "$R/next.want" "$S/applied" && pending_drop
		setlast "confirmed $_id"
	else
		setlast "unchanged"
	fi
	cp "$R/next.want" "$S/applied" 2>/dev/null
	cp "$R/foreign" "$S/foreign" 2>/dev/null   # HEADFIX: the foreign options this plan holds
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
			_pass=0
			while [ $_pass -lt 3 ]; do
				_pass=$((_pass + 1)) _del=0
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
	# TS goes only once the applied layout has no VID and nothing wanted since needs one (a 'keep none' that waited for
	# a pending transaction is applied after it, and that apply finishes)
	grep -q '^vid ' "$S/applied" 2>/dev/null && return 0
	[ -s "$S/want" ] && grep -q '^vid ' "$S/want" && return 0
	[ -d "$S/pre" ] || { rm -f "$S/want" "$S/applied" "$S/last" "$S/foreign"; rmdir "$S" 2>/dev/null; return 0; }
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
	rm -rf "${S:?}/pre" && rm -f "$S/want" "$S/applied" "$S/last" "$S/want.tmp" "$S/foreign" && rmdir "$S" 2>/dev/null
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
# transaction's while apply-rollback isn't done with it)
eb_sync() {
	if [ $# -eq 0 ]; then
		set -- "$S/applied"
		if [ -f "$R/pending" ]; then
			set -- "$S/applied" "$R/pending.want"
		elif [ -f "$S/armed.want" ]; then
			set -- "$S/applied" "$S/armed.want"
		fi
	fi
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
	printf '%s\n' "$_rules" >"$R/eb.want"
	# a user chain's policy decides at its end, and a new one's is ACCEPT: a frame no rule here drops would be accepted
	# in EM_TS, past the FORWARD rules after the jump (the stock EAPOL drops; DJA0231, 16 Dec 2026). RETURN, every time,
	# so a chain an older version made is mended too
	"$EB" -t filter -N "$CHAIN" >/dev/null 2>&1
	"$EB" -t filter -P "$CHAIN" RETURN || { log "ebtables: cannot set $CHAIN's policy to RETURN"; return 1; }
	_n=$("$EB" -t filter -L "$CHAIN" 2>/dev/null | grep -c '^-')
	_listed=0
	if [ -f "$R/eb.rules" ] && [ "${_n:-x}" = "$(grep -c . "$R/eb.rules")" ]; then
		_add=$(grep -vxF -f "$R/eb.rules" "$R/eb.want")
		_del=$(grep -vxF -f "$R/eb.want" "$R/eb.rules")
		cp "$R/eb.rules" "$R/eb.have"
		_fl=$_add
	else
		# no record to go by (a service restart lost it): every rule goes in again, then each rule the chain listed
		# before is deleted once (ebtables deletes the first match, the old copy), so no rule is missing in between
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
		fi
	done <<EOF
$_add
EOF
	while IFS= read -r _r; do
		[ -n "$_r" ] || continue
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
	# 26 Oct 2026: a TCP stream ran on for 30 s with no rule hit, and stopped at once after a per-interface flush)
	if command -v "$FC" >/dev/null 2>&1; then
		for _f in $(printf '%s\n' "$_fl" | sed -n 's/^-i \([^ ]*\) .*/\1/p' | sort -u); do
			case "$_f" in
			*+) # a wildcard (td+, wds+): every present netdev it matches
				for _d in "$SYSNET/${_f%+}"*; do
					[ -e "$_d" ] || continue
					"$FC" flush --if "${_d##*/}" >/dev/null 2>&1 || log "fcctl: flush --if ${_d##*/} failed"
				done ;;
			*) # a named netdev that is not there yet (an absent ts_wifi_uplink) has no flows to flush
				[ -e "$SYSNET/$_f" ] || continue
				"$FC" flush --if "$_f" >/dev/null 2>&1 || log "fcctl: flush --if $_f failed" ;;
			esac
		done
	fi
	[ "$_ok" = 1 ]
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

eb_remove() {
	rm -f "$R/eb.rules" "$R/eb.want" "$R/eb.have"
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
	for _v in $_del; do
		want_put "/^vid $_v\$/d;/^ap [^ ]* $_v /d" || exit 1
	done
	for _i in $(want_get iso) $(want_get wap); do
		want_get ap | grep -q "^$_i " || want_put "/^iso $_i\$/d;/^wap $_i\$/d"
	done
	log "keep ${*:-none}: removed [${_del# }]"
	# exit 0 when nothing is removed (a bare `[ -n "$_del" ] && schedule` returned 1 to map-agent)
	if [ -n "$_del" ]; then schedule; fi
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
	if [ "$V" = "$P" ]; then want_put "/^ap $IF /d;/^iso $IF\$/d"
	else want_put "/^ap $IF /d" "ap $IF $V $B"; fi
	if [ "$_a" = add ] && [ "$V" != "$P" ]; then
		grep -qx "iso $IF" "$S/want" || want_put "/^iso $IF\$/d" "iso $IF"
	else
		want_put "/^iso $IF\$/d"
	fi
	log "isolate_ap $_a $P $V $B $IF"
	[ "$_before" = "$(cat "$S/want")" ] || schedule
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
		grep -qx "$_line" "$S/want" || want_put "/^$_line\$/d" "$_line"
	else
		want_put "/^$_line\$/d"
	fi
	log "$cmd $*"
	[ "$_before" = "$(cat "$S/want")" ] || schedule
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
	# DJA0231 a new ts_wifi_uplink got its 802.1Q drops only at the next apply); with nothing pending, re-sync them too
	if [ -f "$S/applied" ] && cmp -s "$S/want" "$S/applied"; then eb_sync || _rc=1; fi
	cat "$R/links" 2>/dev/null
	exit "$_rc"
	;;
cleanup)
	if [ -f "$S/want" ]; then want_put '/^iso /d;/^wap /d;/^wmp$/d;/^wx$/d'; fi
	eb_remove
	log "cleanup: isolation rules removed"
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
	"$AR" cancel "$_id" "$_tok" || { _rc=$?; lock_drop; exit "$_rc"; }
	confirmed_tail "$_id" "confirmed $_id (by hand)"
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
teardown)
	mkdir -p "$R"
	lock_wait || { log "teardown: an apply is running; try again"; exit 1; }
	reconcile_pending
	lock_drop
	if armed; then
		log "teardown: $(armed_id) is pending: '$D/ts.sh confirm' it or wait for its rollback," \
			"then tear down"
		exit 1
	fi
	[ -f "$S/want" ] && want_put '/^iso /d;/^ap /d;/^vid /d;/^wap /d;/^wmp$/d;/^wx$/d'
	eb_remove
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
