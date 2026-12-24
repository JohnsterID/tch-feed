#!/bin/sh
# apply-rollback.sh -- apply a UCI change with an automatic dead-man rollback.
#
# Device-side POSIX sh for the stock BusyBox 1.31.1 ash on the DJA0230/DJA0231
# (checked offline against the stock rootfs under qemu-arm; see
# scripts/apply_rollback_lab.py). Modelled on OpenWrt's `uci apply` rollback.
#
# Use it for any change that can cut the control channel (LAN address, VLAN,
# firewall, dropbear). The transaction runs fully detached from the SSH
# session, so a dropped session can't kill it half-way:
#
#   1. back up the named packages (`uci export` plus the raw file bytes);
#   2. dry-run the batch in a scratch copy, then stage it for real;
#   3. arm the dead-man timer (a second detached process);
#   4. commit;
#   5. run the reload commands, then (with -c/-I) check from the device that
#      `ip route get <client>` leaves via the intended interface; a mismatch
#      (e.g. a more-specific guest /25 shadowing a new /24 LAN, the 2 Oct
#      failure) rolls back at once;
#   6. unless the host cancels with the transaction token in time, the timer
#      restores the backup (`uci import`, then the byte-exact raw file),
#      commits, reloads and logs.
#
# A power cycle inside the window would boot the committed (new) config and
# lose the timer, so before committing it also installs a one-shot boot guard:
# the raw backup in /etc/apply-rollback/<id>/ plus /etc/uci-defaults/
# 99-apply-rollback. The stock S10boot sources every uci-defaults file before
# S20network starts, so an unconfirmed change is reverted at the next boot.
# Cancel and rollback both remove the guard. `-g 0` disables it. A restore that
# fails at the boot leaves the guard's directory without its pkgs and backups
# (which frees their space, so the record fits on a full overlay) as a lasting
# record: `status` still says rollback_failed after a further reboot (until
# `forget`). When even its pkgs can't be removed, the guard and the hook stay
# whole, and the next boot tries the restore again: the state is then
# rollback_retrying (not settled), as after a rollback whose restore didn't
# verify (its guard stays for the next boot), and a later transaction that
# changes one of its packages is refused (refused_guarded) until that boot has
# restored them, or until `retire` gives the guard up (the transaction is then
# rollback_failed). A rollback whose files verified but whose guard can't be
# removed is rollback_retrying too. So is a guard that can still restore when
# the transaction's record in tmpfs is gone (a boot whose hook couldn't write
# it there): `status` says so from the guard itself, and `retire` settles it.
#
# It never touches flash banks, /proc/banktable, mtd, passwords or keys: batch
# lines that name a password/key-like option are refused, and reload lines are
# restricted to `/etc/init.d/<svc> reload|restart|start`, `ubus call network
# reload` and `sleep N`.
#
# Usage:
#   apply-rollback.sh preflight PKG...          read-only report
#   apply-rollback.sh check BATCH RELOAD PKG... static validation only
#   apply-rollback.sh start -i ID -p "PKG..." -b BATCH -r RELOAD
#                     [-t SECS] [-d DELAY] [-u USBDIR|none] [-g 1|0]
#                     [-c CLIENT_IP -I DEV [-s SRC_IP]]
#   apply-rollback.sh status ID
#   apply-rollback.sh cancel ID TOKEN           keep the change
#   apply-rollback.sh rollback-now ID           restore now
#   apply-rollback.sh unlock ID                 clear a stale lock (no live process)
#   apply-rollback.sh abort ID                  give up a transaction whose worker never got going
#   apply-rollback.sh forget ID                 drop the boot guard's lasting record of a failed restore
#                                               (its directory, left without pkgs or backups); a guard
#                                               that can still restore is kept (exit 3)
#   apply-rollback.sh retire ID                 give up the boot guard of a transaction that no longer runs
#                                               (it would restore its backups at the next boot); the files
#                                               stay as they are; a rollback_retrying transaction becomes
#                                               rollback_failed (its restore never verified), with a lasting
#                                               record as after a failed boot restore (until forget), or
#                                               rolled_back when only its guard had stayed
#   apply-rollback.sh rehook                    replace a boot hook an older version wrote with this one's
#                                               (the package's postinst; none is made where there is none)
#
# Exit codes: 0 ok, 2 usage/invalid input, 3 refused (busy, dirty, id reused),
# 4 batch failed (nothing committed), 5 other failure, 6 too late (rolled back).
#
# Environment (test overrides; defaults are the device values):
#   AR_ROOT (/tmp/apply-rollback), AR_USB_GLOB (/mnt/usb/*),
#   AR_MIN_TIMEOUT (30), AR_RELOAD_TIMEOUT (60), AR_DETACH (auto|ssd|setsid|nohup),
#   AR_GUARD_DIR (/etc/apply-rollback), AR_UCI_DEFAULTS (/etc/uci-defaults),
#   AR_ROUTE_WAIT (20), AR_MDKSHELL (/usr/bin/mdkshell)
#
# Switch VLAN mode: the stock `bcmswconfig load network` (run by every network
# reload) sends `mdkshell <unit>:switch vlan disable` only for a bcmsw switch
# section that still exists, and its `reset` only covers unit 0. A change or
# rollback that drops a VLAN-enabled section (the GUI's `bcmsw_ext`, unit 1)
# would leave the switch tagging LAN frames for VLANs Linux no longer has, and
# the wired LAN goes dark until a reboot (seen on a DJA0231, 11 Oct 2026). So
# when PKGS includes network, the helper sends that disable itself.

PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
set -u

AR_VERSION=1
ROOT="${AR_ROOT:-/tmp/apply-rollback}"
USB_GLOB="${AR_USB_GLOB:-/mnt/usb/*}"
MIN_T="${AR_MIN_TIMEOUT:-30}"
MAX_T=900
RELOAD_T="${AR_RELOAD_TIMEOUT:-60}"
ROUTE_WAIT="${AR_ROUTE_WAIT:-20}"
CONF=/etc/config
GUARD_DIR="${AR_GUARD_DIR:-/etc/apply-rollback}"
UCID="${AR_UCI_DEFAULTS:-/etc/uci-defaults}"
HOOK="$UCID/99-apply-rollback"
MDKSHELL="${AR_MDKSHELL:-/usr/bin/mdkshell}"

ID=""
DIR=""
USBD=""

# ------------------------------------------------------------------ helpers

now_up() { cut -d. -f1 /proc/uptime; }

stamp() { date '+%Y-%m-%dT%H:%M:%S%z' 2>/dev/null; }

log() {
	_m="$(stamp) up=$(now_up) [${ID:-?}] $*"
	[ -n "$DIR" ] && printf '%s\n' "$_m" >>"$DIR/log" 2>/dev/null
	[ -n "$USBD" ] && printf '%s\n' "$_m" >>"$USBD/log" 2>/dev/null
	logger -t apply-rollback "[${ID:-?}] $*" 2>/dev/null
	return 0
}

say() { printf '%s\n' "$*"; }

die() { say "error=$2" >&2; exit "$1"; }

# set_state STATE: 1 when the state file could not be written (the old state stays)
set_state() {
	_ss=0
	{ printf '%s\n' "$1" >"$DIR/state.tmp" && mv "$DIR/state.tmp" "$DIR/state"; } || _ss=1
	# the USB copy follows the local state, never ahead of it
	[ "$_ss" -eq 0 ] && [ -n "$USBD" ] && printf '%s\n' "$1" >"$USBD/state" 2>/dev/null
	if [ "$_ss" -eq 0 ]; then log "state=$1"; else log "state=$1 could not be written"; fi
	return "$_ss"
}

get_state() { cat "$1/state" 2>/dev/null || printf 'none\n'; }

alive() { [ -n "${1:-}" ] && kill -0 "$1" 2>/dev/null; }

pid_of() { cat "$1" 2>/dev/null; }

# is_role CMDLINE-FILE ROLE: the process's last two arguments are ROLE and this transaction's directory, as for
# `sh DIR/apply-rollback.sh ROLE DIR` (and start-stop-daemon's own command line before it runs it), compared argument
# by argument (\001 between them): a log line or a grep that quotes them is one argument, and another transaction's
# directory doesn't match by its prefix
is_role() {
	case "$(tr '\0' '\001' 2>/dev/null <"$1")" in *"$_SEP$2$_SEP$DIR$_SEP") return 0 ;; esac
	return 1
}
_SEP=$(printf '\001')

# alive_as PID ROLE: PID is alive and is this transaction's ROLE (_worker/_timer) process, not a reused PID
alive_as() {
	alive "${1:-}" || return 1
	is_role "/proc/$1/cmdline" "$2"
}

# running_as ROLE: some process is this transaction's ROLE process (by its command line, whatever its PID files say)
running_as() {
	for _f in /proc/[0-9]*/cmdline; do
		is_role "$_f" "$1" && return 0
	done
	return 1
}

sha() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }

has_applet() {
	command -v "$1" >/dev/null 2>&1 && return 0
	case "$(busybox "$1" --help 2>&1 | head -n 1)" in
	*'applet not found'*|'') return 1 ;;
	esac
	return 0
}

lower() { printf '%s' "$1" | tr 'A-Z' 'a-z'; }

valid_id() {
	case "$1" in
	# boot-guard.log and *.tmp are names in the boot guard's directory
	''|*[!A-Za-z0-9._-]*|.*|-*|lock|bin|in|boot-guard.log|*.tmp) return 1 ;;
	esac
	[ "${#1}" -le 48 ]
}

valid_ip4() {
	case "$1" in
	''|*[!0-9.]*|*..*|.*|*.) return 1 ;;
	esac
	_o=$(printf '%s' "$1" | tr '.' ' ')
	set -- $_o
	[ "$#" -eq 4 ] || return 1
	for _x in "$@"; do [ "$_x" -le 255 ] || return 1; done
	return 0
}

valid_dev() {
	case "$1" in
	''|*[!A-Za-z0-9_.-]*) return 1 ;;
	esac
	[ "${#1}" -le 15 ]
}

valid_pkg() {
	case "$1" in
	''|*[!a-z0-9_]*) return 1 ;;
	esac
	[ -f "$CONF/$1" ]
}

in_list() {
	_x="$1"; shift
	for _y in "$@"; do [ "$_x" = "$_y" ] && return 0; done
	return 1
}

# Names that suggest passwords or keys. A batch may never touch them.
sensitive() {
	case "$(lower "$1")" in
	*pass*|*psk*|*key*|*secret*|*srp*|*salt*|*verifier*|*token*|*wep*|*cert*) return 0 ;;
	esac
	return 1
}

# secrets_of EXPORT -> the password/key-like options of a `uci export`, each with its section line, sorted. A
# batch must leave them as they are, also through a section it deletes, re-creates or renames.
secrets_of() {
	awk '/^config / { sec = $0; next }
	/^[ \t]+(option|list) / { if (tolower($2) ~ /pass|psk|key|secret|srp|salt|verifier|token|wep|cert/) print sec "\t" $0 }' "$1" | sort
}

# check_batch FILE OUT PKG... -> writes the normalised batch to OUT; prints the
# first problem and returns 1 if any line is not allowed.
check_batch() {
	_in="$1"; _out="$2"; shift 2
	[ -f "$_in" ] || { say "batch_error=missing batch file"; return 1; }
	true >"$_out" || return 1
	_n=0; _ok=0
	while IFS= read -r _line || [ -n "$_line" ]; do
		_n=$((_n + 1))
		# Trim CR and surrounding blanks.
		_line=$(printf '%s' "$_line" | tr -d '\r' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
		[ -z "$_line" ] && continue
		case "$_line" in
		'#'*) say "batch_error=line $_n: comments are not allowed"; return 1 ;;
		*'`'*|*'$('*) say "batch_error=line $_n: shell syntax is not allowed"; return 1 ;;
		esac
		_cmd=${_line%%[[:space:]]*}
		_rest=${_line#"$_cmd"}
		_rest=$(printf '%s' "$_rest" | sed 's/^[[:space:]]*//')
		[ -n "$_rest" ] || { say "batch_error=line $_n: missing argument"; return 1; }
		case "$_cmd" in
		set|add_list|del_list|rename|reorder)
			case "$_rest" in
			*=*) ;;
			*) say "batch_error=line $_n: $_cmd needs path=value"; return 1 ;;
			esac
			_path=${_rest%%=*}
			_val=${_rest#*=}
			_v=$(printf '%s' "$_val" | sed -e "s/^'//" -e "s/'\$//" -e 's/^"//' -e 's/"$//')
			[ -n "$_v" ] || { say "batch_error=line $_n: empty value (uci would delete the section/option)"; return 1; }
			# rename's value is the new name: a plain uci name (no quoting or escapes that uci would undo),
			# and a password or key option can't be made out of another one
			if [ "$_cmd" = rename ]; then
				case "$_v" in
				*[!A-Za-z0-9_]*) say "batch_error=line $_n: rename needs a plain name (A-Z a-z 0-9 _)"; return 1 ;;
				esac
				if sensitive "$_v"; then
					say "batch_error=line $_n: rename to '$_v' looks like a password or key; refused"
					return 1
				fi
			fi
			;;
		delete)
			case "$_rest" in
			*=*) say "batch_error=line $_n: delete takes a path only"; return 1 ;;
			esac
			_path=$_rest
			;;
		add)
			_path=${_rest%%[[:space:]]*}
			_type=${_rest#"$_path"}
			_type=$(printf '%s' "$_type" | sed 's/^[[:space:]]*//')
			case "$_type" in
			''|*[!A-Za-z0-9_]*) say "batch_error=line $_n: add needs PKG TYPE"; return 1 ;;
			esac
			_path="$_path.$_type"
			;;
		*) say "batch_error=line $_n: command '$_cmd' is not allowed"; return 1 ;;
		esac
		case "$_path" in
		*[!A-Za-z0-9_.@\[\]-]*) say "batch_error=line $_n: bad characters in '$_path'"; return 1 ;;
		esac
		_pkg=${_path%%.*}
		case "$_path" in
		*.*) ;;
		*) say "batch_error=line $_n: whole-package operations are not allowed"; return 1 ;;
		esac
		in_list "$_pkg" "$@" || { say "batch_error=line $_n: package '$_pkg' is not in the backup set"; return 1; }
		_sub=${_path#*.}
		if sensitive "$_sub"; then
			say "batch_error=line $_n: '$_path' looks like a password or key; refused"
			return 1
		fi
		printf '%s\n' "$_line" >>"$_out"
		_ok=$((_ok + 1))
	done <"$_in"
	[ "$_ok" -gt 0 ] || { say "batch_error=empty batch"; return 1; }
	return 0
}

# check_reload FILE OUT -> only service reloads, a network reload and short sleeps.
check_reload() {
	_in="$1"; _out="$2"
	[ -f "$_in" ] || { say "reload_error=missing reload file"; return 1; }
	true >"$_out" || return 1
	_n=0
	while IFS= read -r _line || [ -n "$_line" ]; do
		_n=$((_n + 1))
		_line=$(printf '%s' "$_line" | tr -d '\r' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
		[ -z "$_line" ] && continue
		set -f
		# shellcheck disable=SC2086
		set -- $_line
		set +f
		case "$#:${1:-}:${2:-}" in
		2:/etc/init.d/*:reload|2:/etc/init.d/*:restart|2:/etc/init.d/*:start)
			_svc=${1#/etc/init.d/}
			case "$_svc" in
			''|*[!A-Za-z0-9_.-]*|.*) say "reload_error=line $_n: bad service name"; return 1 ;;
			esac
			;;
		2:sleep:*)
			case "$2" in
			''|*[!0-9]*) say "reload_error=line $_n: sleep needs whole seconds"; return 1 ;;
			esac
			[ "$2" -le 30 ] || { say "reload_error=line $_n: sleep longer than 30 s"; return 1; }
			;;
		*)
			if [ "$_line" != "ubus call network reload" ]; then
				say "reload_error=line $_n: not an allowed reload command: $_line"
				return 1
			fi
			;;
		esac
		printf '%s\n' "$_line" >>"$_out"
	done <"$_in"
	return 0
}

find_usb() {
	for _d in $USB_GLOB; do
		[ -d "$_d" ] || continue
		if mkdir -p "$_d/apply-rollback" 2>/dev/null && [ -w "$_d/apply-rollback" ]; then
			printf '%s\n' "$_d/apply-rollback"
			return 0
		fi
	done
	return 1
}

# detach PIDFILE ARGS... -- start `/bin/sh ARGS...` outside the caller's
# session. Stock BusyBox has no setsid applet; start-stop-daemon -b forks
# twice, calls setsid() and points stdio at /dev/null.
detach() {
	_pf="$1"; shift
	_mode="${AR_DETACH:-auto}"
	if [ "$_mode" = auto ]; then
		if has_applet start-stop-daemon; then _mode=ssd
		elif has_applet setsid; then _mode=setsid
		else _mode=nohup
		fi
	fi
	log "detach mode=$_mode: $*"
	case "$_mode" in
	ssd) start-stop-daemon -S -b -m -p "$_pf" -x /bin/sh -- "$@" ;;
	setsid) setsid /bin/sh "$@" </dev/null >/dev/null 2>&1 & ;;
	nohup) nohup /bin/sh "$@" </dev/null >/dev/null 2>&1 & ;;
	*) return 1 ;;
	esac
}

# flock_w: util-linux's flock is here (it waits with -w; BusyBox's applet has no -w, and 20.3.c images link flock to
# util-linux's)
flock_w() {
	[ -n "${_flw:-}" ] || { if flock --version 2>&1 | grep -q util-linux; then _flw=1; else _flw=0; fi; }
	[ "$_flw" = 1 ]
}

# The lock directory is made (with its owner) and removed only under the gate, a flock on $ROOT/.lock.gate (fd 6, held
# moments at a time; no transaction ID starts with a dot): a caller that read the lock as stale, or as its own, removes
# only the lock it read, never one another caller made since (two starts that read the same stale lock; abort's retry
# beside a start). gate_on fails when the gate isn't free within 10 s, or its file can't be opened; without
# util-linux's flock there is no gate, as before. Never nested: a second open of the file would wait for the first.
gate_on() {
	flock_w || return 0
	command exec 6>>"$ROOT/.lock.gate" || return 1
	flock -w 10 6
}
gate_off() {
	flock_w || return 0
	flock -u 6 2>/dev/null
	command exec 6>&-
	return 0
}

release_lock() {
	gate_on || log "the lock gate wasn't free in 10 s; the lock is let go without it"
	if [ "$(cat "$ROOT/lock/id" 2>/dev/null)" = "$ID" ]; then
		rm -rf "${ROOT:?}/lock"
		log "lock released"
	fi
	gate_off
}

# lock_own: writes this transaction as the owner of the lock it has just made, and reads it back
lock_own() {
	printf '%s\n' "$ID" >"$ROOT/lock/id" 2>/dev/null && [ "$(cat "$ROOT/lock/id" 2>/dev/null)" = "$ID" ]
}

# guard_blocks: prints the ID of another transaction whose boot guard can still restore one of this transaction's
# packages (a guard with its pkgs; one renamed for removal, .del-*, is out of the hook's sight)
guard_blocks() {
	for _e in "$GUARD_DIR"/*; do
		[ -f "$_e/pkgs" ] || continue
		_gi=${_e##*/}
		[ "$_gi" = "$ID" ] || [ "$_gi" = "$ID.tmp" ] && continue
		# (pkgs holds package names, as $PKGS: words)
		# shellcheck disable=SC2013
		for _gp in $(cat "$_e/pkgs" 2>/dev/null); do
			# shellcheck disable=SC2086
			in_list "$_gp" $PKGS && { printf '%s\n' "${_gi%.tmp}"; return 0; }
		done
	done
	return 1
}

# The transaction root holds the helper copy that the worker and timer run, the backups (Wi-Fi keys
# included) and the lock. It sits in the world-writable /tmp (the stock nginx and dnsmasq run as non-root
# users), so it has to be our own directory (not a link, nobody else's, mode 0700) before anything in it is
# used; one that isn't is moved aside (root may) into a new directory of a random name, or removed, and made
# again.
own_root() {
	mkdir -m 0700 "$ROOT" 2>/dev/null
	if [ -L "$ROOT" ] || [ ! -d "$ROOT" ] || [ ! -O "$ROOT" ]; then
		logger -t apply-rollback "$ROOT is not a directory of our own; moved aside" 2>/dev/null
		_aside=$(mktemp -d "$ROOT.unsafe.XXXXXX" 2>/dev/null) && mv -f "$ROOT" "$_aside/" 2>/dev/null || rm -rf "${ROOT:?}"
		mkdir -m 0700 "$ROOT" 2>/dev/null
		[ ! -L "$ROOT" ] && [ -d "$ROOT" ] && [ -O "$ROOT" ] || return 1
	fi
	chmod 0700 "$ROOT"
}

load_dir() {
	DIR="$1"
	ID=$(basename "$DIR")
	ROOT=$(dirname "$DIR")
	PKGS=$(cat "$DIR/pkgs")
	TIMEOUT=$(cat "$DIR/timeout")
	DELAY=$(cat "$DIR/delay")
	USBD=$(cat "$DIR/usb" 2>/dev/null)
	GUARD=$(cat "$DIR/guard" 2>/dev/null)
	CLIENT=$(cat "$DIR/client" 2>/dev/null)
	RDEV=$(cat "$DIR/route_dev" 2>/dev/null)
	RSRC=$(cat "$DIR/route_src" 2>/dev/null)
}

pkgs_unchanged() {
	for _p in $PKGS; do
		[ -z "$(uci changes "$_p" 2>/dev/null)" ] || return 1
	done
	return 0
}

# sw_vlan_units CONFDIR -> one line per switch unit whose 802.1Q mode bcmswconfig
# turns on for CONFDIR/network: named `switch` sections whose type (default: the
# section name) is bcmsw, with enable_vlan=1; unit defaults to 0 (disassembly of the
# stock bcmswconfig b5b52b25…, the function at 0x111f8). Anonymous sections are ignored, as
# bcmswconfig ignores them. The stock uci has no -t, so staged network changes
# would be merged in: call it only when none are staged.
sw_vlan_units() {
	[ -f "$1/network" ] || return 0
	uci -c "$1" -q show network 2>/dev/null |
		sed -n 's/^network\.\([A-Za-z0-9_]*\)=switch$/\1/p' |
		while IFS= read -r _s; do
			_t=$(uci -c "$1" -q get "network.$_s.type") || _t=$_s
			[ "$_t" = bcmsw ] || continue
			[ "$(uci -c "$1" -q get "network.$_s.enable_vlan")" = 1 ] || continue
			_u=$(uci -c "$1" -q get "network.$_s.unit") || _u=0
			printf '%s\n' "${_u:-0}"
		done
}

# sw_vlan_fix OLDDIR NEWDIR: disable 802.1Q mode on every unit that has it in
# OLDDIR's network config but not in NEWDIR's (see the header).
sw_vlan_fix() {
	[ -x "$MDKSHELL" ] || return 0
	_on=" $(sw_vlan_units "$2" | tr '\n' ' ') "
	for _u in $(sw_vlan_units "$1"); do
		case "$_on" in *" $_u "*) continue ;; esac
		log "switch unit $_u: VLAN mode off in the new config; $MDKSHELL $_u:switch vlan disable"
		"$MDKSHELL" "$_u:switch" vlan disable >>"$DIR/log" 2>&1 ||
			log "switch unit $_u: mdkshell rc=$?"
	done
}

run_reload() {
	_why="$1"
	_rbad=0
	# a list that can't be read ran nothing: a failure, not an empty list
	[ -r "$DIR/reload" ] || { log "reload($_why): $DIR/reload can't be read"; return 1; }
	while IFS= read -r _line || [ -n "$_line" ]; do
		[ -n "$_line" ] || continue
		log "reload($_why): $_line"
		# shellcheck disable=SC2086
		timeout "$RELOAD_T" /bin/sh -c "$_line" </dev/null >>"$DIR/log" 2>&1
		_rr=$?
		log "reload($_why): rc=$_rr"
		[ "$_rr" -eq 0 ] || _rbad=1
	done <"$DIR/reload" || _rbad=1
	[ "$_rbad" -eq 0 ]
}

# route_check -> 0 when `ip route get CLIENT` leaves via RDEV (and src RSRC).
# netifd applies addresses asynchronously, so poll for up to ROUTE_WAIT s.
route_check() {
	[ -n "$CLIENT" ] || return 0
	_i=0
	while :; do
		_r=$(ip -4 route get "$CLIENT" 2>&1 | head -n 1)
		_dev=$(printf '%s\n' "$_r" | sed -n 's/.* dev \([^ ]*\).*/\1/p')
		_src=$(printf '%s\n' "$_r" | sed -n 's/.* src \([^ ]*\).*/\1/p')
		if [ "$_dev" = "$RDEV" ] && { [ -z "$RSRC" ] || [ "$_src" = "$RSRC" ]; }; then
			log "route check ok: $_r"
			return 0
		fi
		[ "$_i" -ge "$ROUTE_WAIT" ] && break
		sleep 1
		_i=$((_i + 1))
	done
	log "route check FAILED: ip route get $CLIENT -> '$_r' (want dev $RDEV${RSRC:+ src $RSRC})"
	return 1
}

# ------------------------------------------------------------------ boot guard

# The hook is sourced by the stock uci_apply_defaults in a subshell at S10boot
# (before S20network) and deleted when it returns 0, so it runs once. A file it
# could not restore leaves the transaction rollback_failed (the new config may
# run), not rolled_back_at_boot, and its guard becomes a record that no later
# boot restores from: a guard kept for a later boot would put the old bytes back
# over everything confirmed since. Only when even that record can't be made (its
# pkgs can't be removed) do the guard and the hook stay, for the next boot to try
# the restore again (rollback_retrying, with no change of its packages admitted
# meanwhile). A guard missing any of its backups restores nothing (a
# removal cut short, after a confirm say, must not revert part of a change).
# Guards are removed by a rename out of the hook's sight first (.del-ID). A
# restore that verified settles the transaction (rolled_back_at_boot) only once
# its guard can't restore any more: one that stays whole (it can't be renamed,
# nor its pkgs removed) would refuse changes of its packages with no hook left
# to clear it, so the transaction is rollback_retrying (restored: 'retire'
# settles it as rolled_back) and the hook stays, for the next boot to restore
# and clear it. Without a rename it is marked restored first (failed =
# restored, read back; else the guard stays whole, as above), then its pkgs go,
# its backups only after, and the directory stays with that record (no
# recursive removal, which would take the record too): it is not read as a
# failed restore's (also after a further boot), and a later run of the hook
# renames it away and removes it.
write_hook() {
	cat <<EOF
# apply-rollback boot guard (one-shot, written by apply-rollback.sh).
# Restores the pre-change UCI files of a transaction that was never confirmed.
_g='$GUARD_DIR'
_keep=0
rm -rf "\${_g:?}"/.del-*
for _d in "\$_g"/*; do
	# what an earlier boot's verified restore left of a guard (it restores nothing): out of sight by a rename first, so
	# a removal cut short never leaves it without its record (an empty directory reads as a failed restore's)
	if [ ! -f "\$_d/pkgs" ] && [ "\$(cat "\$_d/failed" 2>/dev/null)" = restored ]; then
		mv "\$_d" "\$_g/.del-\${_d##*/}" 2>/dev/null && rm -rf "\${_g:?}/.del-\${_d##*/}"
		continue
	fi
	[ -f "\$_d/pkgs" ] || continue
	_id=\${_d##*/}
	_bad=""
	# a guard is only ever renamed into place with every backup: one missing (a removal cut short) restores nothing
	for _p in \$(cat "\$_d/pkgs"); do [ -f "\$_d/\$_p.raw" ] || _bad="\$_bad \$_p"; done
	[ -n "\$_bad" ] && _bad="\$_bad (backup missing; nothing restored)"
	for _p in \$(cat "\$_d/pkgs"); do
		[ -z "\$_bad" ] || break
		if ! { cp "\$_d/\$_p.raw" "/etc/config/.\$_p.ar-boot" && mv "/etc/config/.\$_p.ar-boot" "/etc/config/\$_p" &&
			cmp -s "\$_d/\$_p.raw" "/etc/config/\$_p"; }; then
			rm -f "/etc/config/.\$_p.ar-boot"
			_bad="\$_bad \$_p"
		fi
	done
	mkdir -p "/tmp/apply-rollback/\$_id"
	if [ -n "\$_bad" ]; then
		# lasting, unlike tmpfs: a further reboot before anyone looked must not read as a change kept. The guard's
		# directory stays as the record, without its pkgs (a later boot restores nothing from it), then without its
		# backups (which frees the space a full overlay lacked). Without its pkgs gone there is no record: the guard and
		# this hook (which then returns non-zero, so the stock uci_apply_defaults keeps it) stay whole, and the next
		# boot tries the restore again.
		if rm -f "\$_d/pkgs" && [ ! -e "\$_d/pkgs" ]; then
			echo rollback_failed >"/tmp/apply-rollback/\$_id/state"
			rm -f "\$_d"/*.raw
			echo rollback_failed >"\$_d/failed" 2>/dev/null
			sync
			echo "\$(date) boot guard could not restore [\${_bad# }] for \$_id: the change may run; check it" >>"\$_g/boot-guard.log"
		else
			# not settled: the guard can still restore (apply-rollback refuses changes of its packages until then)
			echo rollback_retrying >"/tmp/apply-rollback/\$_id/state"
			_keep=1
			sync
			echo "\$(date) boot guard could not restore [\${_bad# }] for \$_id, nor record that: the guard stays; the next boot tries again" >>"\$_g/boot-guard.log"
		fi
		logger -t apply-rollback "boot guard could not restore [\${_bad# }] for \$_id" 2>/dev/null
		continue
	fi
	_pl=\$(tr '\n' ' ' <"\$_d/pkgs")
	# out of the hook's sight in one step (a rename); else its record first (failed = restored, read back), then pkgs,
	# then its backups, and the directory stays with its record (a recursive removal would take the record with the
	# rest and could leave an empty directory, which reads as a failed restore's; a later run of the hook renames it
	# away). Without the record nothing goes: the guard stays whole
	if mv "\$_d" "\$_g/.del-\$_id" 2>/dev/null; then
		rm -rf "\${_g:?}/.del-\${_id:?}"
	else
		{ echo restored >"\$_d/failed"; } 2>/dev/null
		if [ "\$(cat "\$_d/failed" 2>/dev/null)" = restored ]; then
			# (on flash before pkgs goes: a power cut must not keep the removal without the record)
			sync
			rm -f "\$_d/pkgs"
			[ -f "\$_d/pkgs" ] || rm -f "\$_d"/*.raw
		fi
	fi
	if [ -f "\$_d/pkgs" ]; then
		# restored, but the guard stays: not settled ('true', not ':': a failed redirection of ':' ends the hook)
		echo rollback_retrying >"/tmp/apply-rollback/\$_id/state"
		true >"/tmp/apply-rollback/\$_id/restored"
		_keep=1
		sync
		echo "\$(date) boot guard restored [\${_pl% }] for \$_id, but could not be removed: the guard stays; the next boot restores again" >>"\$_g/boot-guard.log"
		logger -t apply-rollback "boot guard restored \$_id, but could not be removed" 2>/dev/null
	else
		echo rolled_back_at_boot >"/tmp/apply-rollback/\$_id/state"
		echo "\$(date) boot guard restored [\${_pl% }] for \$_id" >>"\$_g/boot-guard.log"
		logger -t apply-rollback "boot guard restored \$_id" 2>/dev/null
	fi
done
[ "\$_keep" = 0 ]
EOF
}

install_guard() {
	rm -rf "${GUARD_DIR:?}"/.del-*
	mkdir -p "$GUARD_DIR/$ID.tmp" "$UCID" || return 1
	for _p in $PKGS; do
		cp "$DIR/backup/$_p.raw" "$GUARD_DIR/$ID.tmp/$_p.raw" || return 1
	done
	printf '%s\n' "$PKGS" >"$GUARD_DIR/$ID.tmp/pkgs" || return 1
	rm -rf "${GUARD_DIR:?}/${ID:?}"
	mv "$GUARD_DIR/$ID.tmp" "$GUARD_DIR/$ID" || return 1
	# (a name of its own, hidden from the boot's uci-defaults/* loop: rehook may write the hook at the same time; on flash
	# before it replaces the hook)
	_ht="$UCID/.99-apply-rollback.$$"
	if ! { write_hook >"$_ht" && sync && mv "$_ht" "$HOOK"; }; then
		rm -f "$_ht"
		return 1
	fi
	sync
	log "boot guard installed: $GUARD_DIR/$ID + $HOOK"
}

# guards_left: 0 when a guard the boot hook would restore remains (a record of a failed restore has no pkgs and
# needs no hook)
guards_left() {
	for _e in "$GUARD_DIR"/*; do
		[ -f "$_e/pkgs" ] && return 0
	done
	return 1
}

# guard_restores: 0 when a guard of this transaction can still restore at the next boot (one with its pkgs)
guard_restores() { [ -f "$GUARD_DIR/$ID/pkgs" ] || [ -f "$GUARD_DIR/$ID.tmp/pkgs" ]; }

# remove_guard: 1 when this transaction's guard could not be taken out of the hook's sight (it restores at the next boot)
remove_guard() {
	[ "${GUARD:-0}" = 1 ] || return 0
	# out of the hook's sight first (a rename), so a removal cut short leaves no partial guard for a boot to restore
	mv "$GUARD_DIR/$ID" "$GUARD_DIR/.del-$ID" 2>/dev/null
	rm -rf "${GUARD_DIR:?}/.del-${ID:?}" "${GUARD_DIR:?}/${ID:?}" "${GUARD_DIR:?}/${ID:?}.tmp"
	# Only drop the hook when no other guarded transaction remains.
	guards_left || rm -f "$HOOK"
	rmdir "$GUARD_DIR" 2>/dev/null
	sync
	if guard_restores; then
		log "the boot guard could not be removed: it restores [$PKGS] at the next boot"
		return 1
	fi
	log "boot guard removed"
}

# ------------------------------------------------------------------ preflight

redact() {
	sed -E "s/^([[:space:]]*(option|list)[[:space:]]+[^[:space:]]*(pass|psk|key|secret|srp|salt|token|verifier|wep|cert)[^[:space:]]*[[:space:]]+).*/\\1'<redacted>'/I"
}

cmd_preflight() {
	[ "$#" -ge 1 ] || die 2 "usage: preflight PKG..."
	say "ar_version=$AR_VERSION"
	say "hostname=$(cat /proc/sys/kernel/hostname 2>/dev/null)"
	say "uptime=$(now_up)"
	say "lan_mac=$(cat /sys/class/net/br-lan/address 2>/dev/null)"
	say "tmp_fs=$(awk '$2=="/tmp"{print $3}' /proc/mounts 2>/dev/null | tail -n 1)"
	for _a in start-stop-daemon setsid nohup flock timeout logger; do
		if has_applet "$_a"; then say "applet.$_a=yes"; else say "applet.$_a=no"; fi
	done
	_u=$(find_usb_ro)
	say "usb_dir=${_u:-none}"
	if [ -d "$ROOT/lock" ]; then say "lock=$(cat "$ROOT/lock/id" 2>/dev/null)"; else say "lock=none"; fi
	if [ -f "$HOOK" ] && guards_left; then say "boot_guard=present"
	elif [ -f "$HOOK" ]; then say "boot_guard=none"; say "boot_hook=idle (no guard to restore; the next boot removes it)"
	else say "boot_guard=none"; fi
	say "uci_defaults_pending=$(ls "$UCID" 2>/dev/null | tr '\n' ' ')"
	for _p in "$@"; do
		if ! valid_pkg "$_p"; then say "pkg.$_p=missing"; continue; fi
		_c=$(uci changes "$_p" 2>/dev/null)
		say "pkg.$_p=present"
		say "changes.$_p.count=$(printf '%s' "$_c" | grep -c .)"
		say "raw.$_p.sha256=$(sha "$CONF/$_p")"
		say "export.$_p.sha256=$(uci export "$_p" 2>/dev/null | sha256sum | cut -d' ' -f1)"
		say "---- begin export $_p ----"
		uci export "$_p" 2>/dev/null | redact
		say "---- end export $_p ----"
		if [ -n "$_c" ]; then
			say "---- begin changes $_p ----"
			printf '%s\n' "$_c" | redact
			say "---- end changes $_p ----"
		fi
	done
	for _d in br-lan all; do
		for _k in rp_filter arp_ignore arp_filter; do
			say "sysctl.$_d.$_k=$(cat /proc/sys/net/ipv4/conf/$_d/$_k 2>/dev/null)"
		done
	done
	say "---- begin ip4 ----"
	ip -4 addr show 2>/dev/null | grep -E '^[0-9]+:|inet '
	say "---- end ip4 ----"
	say "---- begin route4 ----"
	ip -4 route show 2>/dev/null
	say "---- end route4 ----"
	return 0
}

find_usb_ro() {
	for _d in $USB_GLOB; do
		[ -d "$_d" ] && [ -w "$_d" ] && { printf '%s\n' "$_d"; return 0; }
	done
	return 1
}

cmd_check() {
	[ "$#" -ge 3 ] || die 2 "usage: check BATCH RELOAD PKG..."
	_b="$1"; _r="$2"; shift 2
	for _p in "$@"; do valid_pkg "$_p" || die 2 "unknown package $_p"; done
	_t=$(mktemp) || die 5 "mktemp failed"
	if ! check_batch "$_b" "$_t" "$@"; then rm -f "$_t"; exit 2; fi
	if ! check_reload "$_r" "$_t.r"; then rm -f "$_t" "$_t.r"; exit 2; fi
	rm -f "$_t" "$_t.r"
	say "check=ok"
}

# ------------------------------------------------------------------ start

cmd_start() {
	_pk=""; _b=""; _r=""; _t=90; _d=3; _u=auto; _g=1; _c=""; _I=""; _S=""
	while getopts i:p:b:r:t:d:u:g:c:I:s: _o; do
		case "$_o" in
		i) ID=$OPTARG ;;
		p) _pk=$OPTARG ;;
		b) _b=$OPTARG ;;
		r) _r=$OPTARG ;;
		t) _t=$OPTARG ;;
		d) _d=$OPTARG ;;
		u) _u=$OPTARG ;;
		g) _g=$OPTARG ;;
		c) _c=$OPTARG ;;
		I) _I=$OPTARG ;;
		s) _S=$OPTARG ;;
		*) die 2 "bad option" ;;
		esac
	done
	valid_id "$ID" || die 2 "bad or missing -i ID"
	[ -n "$_pk" ] || die 2 "missing -p PKGS"
	_pk=$(printf '%s' "$_pk" | tr ',' ' ')
	_cnt=0
	for _p in $_pk; do
		valid_pkg "$_p" || die 2 "unknown package $_p"
		_cnt=$((_cnt + 1))
	done
	[ "$_cnt" -ge 1 ] && [ "$_cnt" -le 8 ] || die 2 "need 1..8 packages"
	case "$_t" in ''|*[!0-9]*) die 2 "timeout must be whole seconds" ;; esac
	[ "$_t" -ge "$MIN_T" ] && [ "$_t" -le "$MAX_T" ] || die 2 "timeout $_t outside $MIN_T..$MAX_T"
	case "$_d" in ''|*[!0-9]*) die 2 "delay must be whole seconds" ;; esac
	[ "$_d" -le 30 ] || die 2 "delay over 30 s"
	case "$_g" in 0|1) ;; *) die 2 "-g takes 1 or 0" ;; esac
	if [ -n "$_c" ] || [ -n "$_I" ] || [ -n "$_S" ]; then
		valid_ip4 "$_c" || die 2 "-c needs the client IPv4 address"
		valid_dev "$_I" || die 2 "-I needs the expected interface (e.g. br-lan)"
		[ -z "$_S" ] || valid_ip4 "$_S" || die 2 "-s needs an IPv4 address"
	fi
	[ -n "$_b" ] && [ -n "$_r" ] || die 2 "missing -b BATCH or -r RELOAD"

	own_root || die 5 "$ROOT is not a directory of our own"
	# An ID is used once. A re-run never re-applies; it reports.
	if ! mkdir -m 0700 "$ROOT/$ID" 2>/dev/null; then
		say "id=$ID"
		say "state=$(get_state "$ROOT/$ID")"
		die 3 "id already used"
	fi
	DIR="$ROOT/$ID"
	# shellcheck disable=SC2086
	if ! check_batch "$_b" "$DIR/batch" $_pk >"$DIR/check.out"; then
		cat "$DIR/check.out"
		printf 'invalid\n' >"$DIR/state"
		exit 2
	fi
	if ! check_reload "$_r" "$DIR/reload" >"$DIR/check.out"; then
		cat "$DIR/check.out"
		printf 'invalid\n' >"$DIR/state"
		exit 2
	fi
	# a lock left by a transaction abort gave up (an abort cut short after it recorded that, before it let the lock go:
	# nothing runs it again) is stale: nothing of that transaction runs or will
	# (read and removed under the gate: another start that read the same lock may have removed it, and its worker
	# made a new one, since)
	if ! gate_on; then
		say "id=$ID"
		printf 'refused_busy\n' >"$DIR/state"
		die 3 "apply-rollback's lock gate is busy"
	fi
	_lh=$(cat "$ROOT/lock/id" 2>/dev/null); _ls=""
	if valid_id "$_lh" && [ "$(get_state "$ROOT/$_lh")" = refused_aborted ] && [ "$(cat "$ROOT/lock/id" 2>/dev/null)" = "$_lh" ]; then
		rm -rf "${ROOT:?}/lock"
		_ls=$_lh
	fi
	if [ -d "$ROOT/lock" ]; then
		gate_off
		say "id=$ID"
		say "busy_with=$(cat "$ROOT/lock/id" 2>/dev/null)"
		printf 'refused_busy\n' >"$DIR/state"
		die 3 "another transaction holds the lock"
	fi
	gate_off
	[ -z "$_ls" ] || log "start: the lock of $_ls (given up by abort) was stale; let go"
	if [ "$_u" = auto ]; then
		USBD=$(find_usb) || USBD=""
	elif [ "$_u" != none ]; then
		mkdir -p "$_u/apply-rollback" 2>/dev/null && USBD="$_u/apply-rollback"
	fi
	[ -n "$USBD" ] && { USBD="$USBD/$ID"; mkdir -p "$USBD" 2>/dev/null || USBD=""; }

	cp "$0" "$DIR/apply-rollback.sh" || die 5 "cannot copy helper"
	printf '%s\n' "$_pk" >"$DIR/pkgs"
	printf '%s\n' "$_t" >"$DIR/timeout"
	printf '%s\n' "$_d" >"$DIR/delay"
	printf '%s\n' "$USBD" >"$DIR/usb"
	printf '%s\n' "$_g" >"$DIR/guard"
	printf '%s\n' "$_c" >"$DIR/client"
	printf '%s\n' "$_I" >"$DIR/route_dev"
	printf '%s\n' "$_S" >"$DIR/route_src"
	_tok=$(head -c 16 /dev/urandom | sha256sum | cut -c1-32)
	[ -n "$_tok" ] || die 5 "no token"
	( umask 077; printf '%s\n' "$_tok" >"$DIR/token" )
	set_state created
	log "start: pkgs=[$_pk] timeout=${_t}s delay=${_d}s guard=$_g route=${_c:-none}:${_I:-}:${_S:-} usb=${USBD:-none} batch_sha256=$(sha "$DIR/batch")"
	[ -n "$USBD" ] && cp "$DIR/batch" "$DIR/reload" "$USBD/" 2>/dev/null

	detach "$DIR/worker.ssd.pid" "$DIR/apply-rollback.sh" _worker "$DIR" || die 5 "detach failed"

	# Wait for the detached worker to arm (or fail) and report. The SSH
	# session may die right after this, which no longer matters.
	_i=0; _s=created
	while [ "$_i" -lt 60 ]; do
		_s=$(get_state "$DIR")
		case "$_s" in
		armed|reloading|reloaded|confirmed|rolled_back|rollback_failed|rollback_retrying|failed_*|refused_*) break ;;
		esac
		sleep 1
		_i=$((_i + 1))
	done
	say "id=$ID"
	say "state=$_s"
	say "dir=$DIR"
	say "usb=${USBD:-none}"
	case "$_s" in
	armed|reloading|reloaded)
		say "token=$_tok"
		say "timeout=$_t"
		say "deadline_uptime=$(cat "$DIR/deadline" 2>/dev/null)"
		exit 0 ;;
	failed_batch)
		sed -n 's/^batch_error=/batch_error=/p' "$DIR/log" 2>/dev/null | tail -n 1
		grep 'uci_stderr' "$DIR/log" 2>/dev/null | tail -n 3
		exit 4 ;;
	refused_*) exit 3 ;;
	*) exit 5 ;;
	esac
}

# ------------------------------------------------------------------ worker

worker_fail() {
	# Before the timer exists: undo staging, release the lock, stop.
	for _p in $PKGS; do uci revert "$_p" >/dev/null 2>&1; done
	set_state "$1"
	release_lock
	exit "$2"
}

cmd_worker() {
	load_dir "$1"
	trap '' HUP PIPE
	printf '%s\n' "$$" >"$DIR/worker.pid"
	log "worker pid=$$ ppid=$PPID sid=$(cut -d' ' -f6 /proc/$$/stat 2>/dev/null)"
	# The caller may have given the transaction up while this worker hadn't started (abort): whichever of the two
	# makes the claim first decides, so a worker that starts late never applies a change its caller has written off.
	if ! mkdir "$DIR/claim" 2>/dev/null; then
		log "worker: the transaction was given up before this worker started (abort); nothing done"
		exit 3
	fi
	if ! gate_on; then
		log "apply-rollback's lock gate is busy"
		set_state refused_busy
		exit 3
	fi
	if ! mkdir "$ROOT/lock" 2>/dev/null; then
		gate_off
		log "lock held by $(cat "$ROOT/lock/id" 2>/dev/null)"
		set_state refused_busy
		exit 3
	fi
	# a lock without its owner would never be let go (release_lock and unlock go by it): not kept
	if ! lock_own; then
		rm -rf "${ROOT:?}/lock"
		gate_off
		log "the lock's owner could not be written; lock let go"
		set_state refused_lock
		exit 3
	fi
	gate_off
	# A boot guard of another transaction that can still restore (its restore failed, and the failure could not be
	# recorded: it tries again at the next boot) would put its backups over this change at that boot: no change of its
	# packages until it has restored, or been retired
	if _gb=$(guard_blocks); then
		# (what that guard restores: its own packages, which may be fewer than this transaction's)
		_gbd=$GUARD_DIR/$_gb
		[ -f "$_gbd/pkgs" ] || _gbd=$_gbd.tmp
		_gbp=$(tr '\n' ' ' <"$_gbd/pkgs" 2>/dev/null)
		log "the boot guard of $_gb can still restore [${_gbp% }] at the next boot; refused (the next boot restores them; or" \
			"'apply-rollback.sh retire $_gb' to give that guard up)"
		set_state refused_guarded
		release_lock
		exit 3
	fi

	if ! pkgs_unchanged; then
		for _p in $PKGS; do uci changes "$_p" 2>/dev/null | sed "s/^/pending: /" | redact >>"$DIR/log"; done
		set_state refused_dirty
		release_lock
		exit 3
	fi

	# 1. Backup.
	mkdir -p "$DIR/backup" "$DIR/expected" "$DIR/scratch/conf" "$DIR/scratch/delta"
	for _p in $PKGS; do
		uci export "$_p" >"$DIR/backup/$_p.uci" 2>>"$DIR/log" || worker_fail failed_backup 5
		cp "$CONF/$_p" "$DIR/backup/$_p.raw" || worker_fail failed_backup 5
		printf '%s  %s\n' "$(sha "$DIR/backup/$_p.raw")" "$_p.raw" >>"$DIR/backup/SHA256SUMS"
		printf '%s  %s\n' "$(sha "$DIR/backup/$_p.uci")" "$_p.uci" >>"$DIR/backup/SHA256SUMS"
		cp "$CONF/$_p" "$DIR/scratch/conf/$_p"
	done
	if [ -n "$USBD" ]; then
		mkdir -p "$USBD/backup" 2>/dev/null && cp "$DIR/backup/"* "$USBD/backup/" 2>/dev/null
		sync
	fi
	log "backup saved: $(tr '\n' ' ' <"$DIR/backup/SHA256SUMS")"

	# 2a. Dry run in a scratch copy. `uci batch` exits 0 even when a line
	# fails, so its stderr is the failure signal.
	uci -c "$DIR/scratch/conf" -P "$DIR/scratch/delta" batch <"$DIR/batch" >/dev/null 2>"$DIR/scratch/err"
	_rc=$?
	if [ "$_rc" -ne 0 ] || [ -s "$DIR/scratch/err" ]; then
		log "batch_error=dry run rc=$_rc"
		sed 's/^/uci_stderr: /' "$DIR/scratch/err" >>"$DIR/log"
		worker_fail failed_batch 4
	fi
	_changed=0
	for _p in $PKGS; do
		uci -c "$DIR/scratch/conf" -P "$DIR/scratch/delta" export "$_p" >"$DIR/expected/$_p.uci" 2>>"$DIR/log" \
			|| worker_fail failed_batch 4
		cmp -s "$DIR/expected/$_p.uci" "$DIR/backup/$_p.uci" || _changed=1
		if [ "$(secrets_of "$DIR/expected/$_p.uci")" != "$(secrets_of "$DIR/backup/$_p.uci")" ]; then
			log "batch_error=the batch changes a password or key option in $_p (through its section)"
			worker_fail failed_batch 4
		fi
	done
	[ "$_changed" -eq 1 ] || { log "batch_error=batch changes nothing"; worker_fail failed_batch 4; }

	# 2b. Stage for real and compare with the dry run. (abort reverts once this marker exists)
	true >"$DIR/staging" || { log "the staging marker could not be written; nothing staged"; worker_fail failed_backup 5; }
	uci batch <"$DIR/batch" >/dev/null 2>"$DIR/stage.err"
	_rc=$?
	if [ "$_rc" -ne 0 ] || [ -s "$DIR/stage.err" ]; then
		log "batch_error=staging rc=$_rc"
		sed 's/^/uci_stderr: /' "$DIR/stage.err" >>"$DIR/log"
		worker_fail failed_batch 4
	fi
	for _p in $PKGS; do
		if ! uci export "$_p" 2>/dev/null | cmp -s - "$DIR/expected/$_p.uci"; then
			log "batch_error=staged $_p differs from the dry run"
			worker_fail failed_batch 4
		fi
	done
	set_state staged

	# 3a. Boot guard (persistent), so a power cycle in the window reverts too.
	if [ "$GUARD" = 1 ]; then
		install_guard || { remove_guard; worker_fail failed_guard 5; }
	fi

	# 3b. Arm the dead-man timer before anything is committed.
	detach "$DIR/timer.ssd.pid" "$DIR/apply-rollback.sh" _timer "$DIR" || { remove_guard; worker_fail failed_arm 5; }
	_i=0
	while [ "$_i" -lt 20 ]; do
		alive "$(pid_of "$DIR/timer.pid")" && [ -f "$DIR/deadline" ] && break
		sleep 1
		_i=$((_i + 1))
	done
	alive "$(pid_of "$DIR/timer.pid")" || { remove_guard; worker_fail failed_arm 5; }

	# 4. Commit.
	set_state committing
	_bad=0
	for _p in $PKGS; do
		uci commit "$_p" 2>>"$DIR/log" || _bad=1
	done
	for _p in $PKGS; do
		[ -z "$(uci changes "$_p" 2>/dev/null)" ] || _bad=1
		uci export "$_p" 2>/dev/null | cmp -s - "$DIR/expected/$_p.uci" || _bad=1
	done
	if [ "$_bad" -ne 0 ]; then
		log "commit did not produce the dry-run result; asking the timer to roll back"
		set_state failed_commit
		: >"$DIR/rollback-now"
		exit 5
	fi
	log "committed: $(for _p in $PKGS; do printf '%s=%s ' "$_p" "$(sha "$CONF/$_p")"; done)"
	set_state armed
	[ -n "$USBD" ] && sync

	# 5. Reload, after a short delay so the launcher can report first.
	sleep "$DELAY"
	set_state reloading
	case " $PKGS " in
	*" network "*)
		mkdir -p "$DIR/sw-old" && cp "$DIR/backup/network.raw" "$DIR/sw-old/network" &&
			sw_vlan_fix "$DIR/sw-old" "$CONF" ;;
	esac
	run_reload apply
	if ! route_check; then
		set_state failed_route_check
		: >"$DIR/rollback-now"
		exit 5
	fi
	set_state reloaded
	[ -n "$USBD" ] && sync
	exit 0
}

# ------------------------------------------------------------------ timer

TIMER_DONE=0

do_rollback() {
	[ "$TIMER_DONE" -eq 0 ] || return 0
	TIMER_DONE=1
	set_state rolling_back
	log "rollback: $1"
	_w=$(pid_of "$DIR/worker.pid")
	if alive "$_w"; then
		log "rollback: stopping worker $_w"
		kill -TERM "$_w" 2>/dev/null
		sleep 1
		alive "$_w" && kill -KILL "$_w" 2>/dev/null
	fi
	_bad=0
	_fv=1   # every package's file verified as the backup at the end (whatever failed on the way)
	_swnet=0
	case " $PKGS " in
	*" network "*)
		uci revert network >/dev/null 2>&1
		mkdir -p "$DIR/sw-new" && cp "$CONF/network" "$DIR/sw-new/network" && _swnet=1 ;;
	esac
	for _p in $PKGS; do
		uci revert "$_p" >/dev/null 2>&1
		if ! uci import "$_p" <"$DIR/backup/$_p.uci" 2>>"$DIR/log"; then
			log "rollback: uci import $_p failed"
			_bad=1
		fi
		uci commit "$_p" 2>>"$DIR/log"
		# uci import normalises (drops comments, reorders nothing else);
		# put the exact original bytes back.
		_want=$(sha "$DIR/backup/$_p.raw")
		if [ "$(sha "$CONF/$_p")" != "$_want" ]; then
			cp "$DIR/backup/$_p.raw" "$CONF/.$_p.ar-restore" &&
				mv "$CONF/.$_p.ar-restore" "$CONF/$_p" ||
				{ log "rollback: raw restore of $_p failed"; _bad=1; }
		fi
		if [ "$(sha "$CONF/$_p")" = "$_want" ] &&
			uci export "$_p" 2>/dev/null | cmp -s - "$DIR/backup/$_p.uci" &&
			[ -z "$(uci changes "$_p" 2>/dev/null)" ]; then
			log "rollback: $_p restored exactly ($_want)"
		else
			log "rollback: $_p does NOT match the backup"
			_bad=1
			_fv=0
		fi
	done
	# Keep the boot guard if the restore did not verify: the next boot retries. Not settled while it can: the state is
	# rollback_retrying, and changes of its packages are refused until the boot has restored them. Files that verified
	# (an import that failed on the way, put right by the raw restore) need no guard
	_kept=0; _gs=0
	if [ "$_fv" = 1 ]; then
		# files verified, but a guard that couldn't be removed still restores at the next boot: not settled
		remove_guard || { _gs=1; _kept=1; }
	elif [ "${GUARD:-0}" = 1 ] && [ -f "$GUARD_DIR/$ID/pkgs" ]; then
		_kept=1
		log "rollback: the boot guard stays; it restores [$PKGS] at the next boot"
	fi
	[ "$_swnet" -eq 1 ] && sw_vlan_fix "$DIR/sw-new" "$CONF"
	# a reload line that failed leaves the running state unknown, though the files are restored: not rolled_back
	if ! run_reload rollback; then
		log "rollback: a reload line failed; the files are restored, the running state may not be"
		_bad=1
	fi
	# (restored: the files verified and every reload line ran; only the guard stayed)
	[ "$_gs" = 1 ] && [ "$_bad" -eq 0 ] && true >"$DIR/restored"
	if [ "$_bad" -eq 0 ] && [ "$_gs" = 0 ]; then set_state rolled_back
	elif [ "$_kept" = 1 ]; then set_state rollback_retrying
	else set_state rollback_failed
	fi
	[ -n "$USBD" ] && { cp "$DIR/log" "$USBD/log.final" 2>/dev/null; sync; }
	release_lock
}

# given_up: the transaction was given up before anything was committed: by abort (which refuses while the timer runs),
# or by the worker (worker_fail: its staging reverted and the lock let go, e.g. failed_arm when the timer was slow to
# write its PID). Restoring the backup then could overwrite what was committed since.
given_up() {
	case "$(get_state "$DIR")" in
	refused_* | failed_backup | failed_batch | failed_guard | failed_arm) return 0 ;;
	esac
	return 1
}

# timer_signal: a TERM/INT is not a confirmation: the timer rolls back (fail closed), once it has its claim (before it,
# nothing can have been committed: the worker commits only once this timer's PID is written, and abort may own the
# transaction) and unless the transaction was given up
timer_signal() {
	# the timer is already restoring, or confirming: that goes on to its end (a trap returns to it)
	if [ "$TIMER_DONE" = 1 ]; then
		log "timer: a TERM/INT signal while it finishes; ignored"
		return 0
	fi
	if [ "$TIMER_CLAIMED" = 1 ] && ! given_up; then
		do_rollback "timer got a TERM/INT signal"
	elif [ "$TIMER_CLAIMED" = 1 ]; then
		TIMER_DONE=1
		log "timer: a TERM/INT signal; the transaction was given up before anything was committed ($(get_state "$DIR")); nothing restored"
	fi
	exit 0
}

cmd_timer() {
	load_dir "$1"
	trap '' HUP PIPE
	# Being told to stop is not a confirmation: fail closed (timer_signal)
	TIMER_CLAIMED=0
	trap timer_signal TERM INT
	# abort may have given the transaction up after its worker died, before this timer got going: whichever of the two
	# takes the timer's claim first decides. Taken before the PID is written, so a worker never commits under a timer
	# that could still lose it.
	if ! mkdir "$DIR/timer.claim" 2>/dev/null; then
		log "timer: the transaction was given up before this timer started (abort); nothing done"
		exit 0
	fi
	TIMER_CLAIMED=1
	_dl=$(( $(now_up) + TIMEOUT ))
	printf '%s\n' "$_dl" >"$DIR/deadline"
	printf '%s\n' "$$" >"$DIR/timer.pid"
	log "timer armed pid=$$ sid=$(cut -d' ' -f6 /proc/$$/stat 2>/dev/null) deadline_uptime=$_dl (${TIMEOUT}s)"
	_tok=$(cat "$DIR/token")
	while :; do
		_s=$(get_state "$DIR")
		if given_up; then
			TIMER_DONE=1
			log "timer: the transaction was given up before anything was committed ($_s); nothing restored"
			exit 0
		fi
		if [ -f "$DIR/cancel" ] && [ "$(cat "$DIR/cancel" 2>/dev/null)" = "$_tok" ]; then
			if [ "$_s" = reloaded ]; then
				TIMER_DONE=1
				# a guard that couldn't be removed would restore the files before this change at the next boot: said, and
				# later changes of its packages are refused (refused_guarded) until that boot or 'retire'
				remove_guard || log "cancel: the change is kept, but its boot guard stays: the next boot restores [$PKGS]" \
					"as they were before it, unless 'apply-rollback.sh retire $ID' gives the guard up first"
				set_state confirmed
				log "cancel accepted: change kept"
				[ -n "$USBD" ] && { cp "$DIR/log" "$USBD/log.final" 2>/dev/null; sync; }
				release_lock
				exit 0
			fi
		fi
		if [ -f "$DIR/rollback-now" ]; then
			do_rollback "rollback requested (state was $_s)"
			exit 0
		fi
		if [ "$(now_up)" -ge "$_dl" ]; then
			do_rollback "deadline reached without a cancel (state was $_s)"
			exit 0
		fi
		sleep 1
	done
}

# ------------------------------------------------------------------ control

open_id() {
	valid_id "${1:-}" || die 2 "bad ID"
	ID=$1
	own_root || die 5 "$ROOT is not a directory of our own"
	[ -d "$ROOT/$ID" ] || die 2 "unknown id $ID"
	load_dir "$ROOT/$ID"
}

cmd_status() {
	# no record in tmpfs (a reboot whose boot hook couldn't write the state there), and a guard that still holds its
	# backups: it owns a restore (the hook keeps it, and itself, for the next boot), so the transaction isn't settled,
	# whatever the files are now
	if valid_id "${1:-}" && [ ! -d "$ROOT/$1" ] && { [ -f "$GUARD_DIR/$1/pkgs" ] || [ -f "$GUARD_DIR/$1.tmp/pkgs" ]; }; then
		say "id=$1"
		say "state=rollback_retrying"
		say "boot_guard=armed"
		if [ -f "$HOOK" ]; then
			say "note=its record in $ROOT is gone (the router has booted since), but its boot guard can still restore it: the next boot restores the files from before it, unless 'apply-rollback.sh retire $1' gives the guard up first ($GUARD_DIR/$1)"
		else
			say "note=its record in $ROOT is gone (the router has booted since), and its boot guard can still restore it, but no boot hook is left to: 'apply-rollback.sh retire $1' gives the guard up ($GUARD_DIR/$1)"
		fi
		exit 0
	fi
	# after a reboot (tmpfs gone), a transaction whose boot-guard restore failed is known from its lasting record: its
	# guard directory without pkgs (a guard is only ever renamed into place with them)
	if valid_id "${1:-}" && [ ! -d "$ROOT/$1" ] && [ -d "$GUARD_DIR/$1" ] && [ ! -f "$GUARD_DIR/$1/pkgs" ]; then
		say "id=$1"
		if [ "$(cat "$GUARD_DIR/$1/failed" 2>/dev/null)" = restored ]; then
			# what a verified boot restore left of its guard (its directory could not be removed): not a failure
			say "state=rolled_back_at_boot"
			say "boot_guard=record (restored)"
			say "note=the boot guard restored it at an earlier boot; its directory could not be removed ($GUARD_DIR/$1)"
			exit 0
		fi
		say "state=rollback_failed"
		say "boot_guard=record ($(cat "$GUARD_DIR/$1/failed" 2>/dev/null || echo failed))"
		if [ "$(cat "$GUARD_DIR/$1/failed" 2>/dev/null)" = retired ]; then
			say "note=its boot guard was retired by hand before an earlier boot; its restore was never verified ($GUARD_DIR/$1)"
		else
			say "note=the boot guard could not restore it at an earlier boot ($GUARD_DIR/$1)"
		fi
		exit 0
	fi
	open_id "${1:-}"
	say "id=$ID"
	say "state=$(get_state "$DIR")"
	say "uptime=$(now_up)"
	say "deadline_uptime=$(cat "$DIR/deadline" 2>/dev/null)"
	_w=$(pid_of "$DIR/worker.pid"); _t=$(pid_of "$DIR/timer.pid")
	if alive "$_w"; then say "worker=alive"; else say "worker=gone"; fi
	if alive "$_t"; then say "timer=alive"; else say "timer=gone"; fi
	say "usb=${USBD:-none}"
	if [ -f "$GUARD_DIR/$ID/pkgs" ] || [ -f "$GUARD_DIR/$ID.tmp/pkgs" ]; then say "boot_guard=armed"
	elif [ -d "$GUARD_DIR/$ID" ]; then say "boot_guard=record ($(cat "$GUARD_DIR/$ID/failed" 2>/dev/null || echo failed))"
	else say "boot_guard=none"; fi
	[ -n "$CLIENT" ] && say "route_now=$(ip -4 route get "$CLIENT" 2>&1 | head -n 1)"
	say "---- log tail ----"
	tail -n 15 "$DIR/log" 2>/dev/null
}

# a confirmed transaction whose boot guard stays: the next boot would restore the files from before it
cancel_guard_note() {
	guard_restores || return 0
	say "boot_guard=armed"
	say "note=the change is kept, but its boot guard could not be removed: the next boot restores [$PKGS] as they were before it, unless 'apply-rollback.sh retire $ID' gives it up first"
}

cmd_cancel() {
	open_id "${1:-}"
	_tok="${2:-}"
	[ -n "$_tok" ] || die 2 "usage: cancel ID TOKEN"
	_s=$(get_state "$DIR")
	case "$_s" in
	confirmed) say "state=confirmed"; cancel_guard_note; exit 0 ;;
	rolling_back|rolled_back|rollback_failed|rollback_retrying) say "state=$_s"; die 6 "too late: already rolled back" ;;
	esac
	[ "$_tok" = "$(cat "$DIR/token")" ] || die 2 "wrong token"
	printf '%s\n' "$_tok" >"$DIR/cancel.tmp" && mv "$DIR/cancel.tmp" "$DIR/cancel"
	log "cancel requested"
	_i=0
	while [ "$_i" -lt 15 ]; do
		_s=$(get_state "$DIR")
		case "$_s" in confirmed|rolled_back|rollback_failed|rollback_retrying) break ;; esac
		sleep 1
		_i=$((_i + 1))
	done
	say "state=$_s"
	[ "$_s" != confirmed ] || cancel_guard_note
	case "$_s" in
	confirmed) exit 0 ;;
	rolled_back|rollback_failed|rollback_retrying) exit 6 ;;
	*) exit 5 ;;
	esac
}

cmd_rollback_now() {
	open_id "${1:-}"
	: >"$DIR/rollback-now"
	log "rollback-now requested"
	say "state=$(get_state "$DIR")"
}

# abort ID: give up a transaction whose worker never got going, for a caller that has to know it never will apply
# anything (start gave up waiting with the state still created). A worker that hasn't started yet is fenced off for
# good (the claim). One that started (of this helper or of one from before the claim) is left alone while it or
# the timer runs (exit 3; a PID counts only with the worker's or timer's command line, as a reused one doesn't);
# one that ended before anything was committed (created or staged; a dead process changes nothing more) has its
# staging, boot guard and lock undone. Exit 0 and state=refused_aborted when given up.
cmd_abort() {
	open_id "${1:-}"
	# one abort of a transaction at a time: a second one waits, then finds it given up
	if flock_w && command exec 9>>"$DIR/abort.lock"; then
		flock -w 30 9 || die 3 "another abort of $ID is running"
	fi
	if [ "$(get_state "$DIR")" = refused_aborted ]; then
		# an earlier abort may have ended before it let the lock go
		release_lock
		[ "$(cat "$ROOT/lock/id" 2>/dev/null)" != "$ID" ] || die 5 "the lock of $ID could not be let go (run abort again)"
		say "state=refused_aborted"
		exit 0
	fi
	# fence off a worker that hasn't started; a worker of a helper from before the claim never claims, so the checks
	# below apply whether or not this claim was the first
	mkdir "$DIR/claim" 2>/dev/null
	if alive_as "$(pid_of "$DIR/worker.pid")" _worker; then
		say "state=$(get_state "$DIR")"
		die 3 "the worker is running"
	fi
	# A worker of a helper from before the claim (its copy never names the claim: [c] keeps this line from matching
	# itself) that started and hasn't written its PID yet goes on whatever the claim says: it is known by its command
	# line (and start-stop-daemon's before it runs it), as a timer that hasn't written its PID is. One of this helper
	# exits at its claim check, so its PID file decides alone.
	if ! grep -q 'DIR/[c]laim"' "$DIR/apply-rollback.sh" 2>/dev/null && running_as _worker; then
		say "state=$(get_state "$DIR")"
		die 3 "the worker (of a helper from before the claim) is running"
	fi
	# The worker launches no timer any more. One it launched may not have got going yet: taking the timer's claim
	# first stops it for good (it exits at its start). A timer that claimed first (or an earlier abort that failed)
	# is known by its command line: it runs from before its claim, and a timer that claimed may not have written its
	# PID yet (no start-stop-daemon PID file either with the setsid or nohup detach). A helper from before that claim
	# has a timer that never claims: its PID files and its command line decide.
	_tw=0
	if mkdir "$DIR/timer.claim" 2>/dev/null; then
		grep -q 'timer\.claim' "$DIR/apply-rollback.sh" 2>/dev/null || _tw=1
	else
		_tw=1
	fi
	if [ "$_tw" = 1 ] && { alive_as "$(pid_of "$DIR/timer.pid")" _timer || alive_as "$(pid_of "$DIR/timer.ssd.pid")" _timer ||
		running_as _timer; }; then
		say "state=$(get_state "$DIR")"
		die 3 "the timer is running"
	fi
	_s=$(get_state "$DIR")
	case "$_s" in
	created | staged) ;;
	*) say "state=$_s"; die 3 "the worker went past staging" ;;
	esac
	# a worker that reached its 'uci batch' (the marker) may have staged all or part of it with the state still created;
	# every package is reverted, and the transaction is given up only once none has anything staged
	# ($DIR/reverted: an earlier abort reverted every package and then stopped (its guard stayed): not again, as an edit
	# staged since, by someone else, would go with it)
	_rvm=1
	if { [ -e "$DIR/staging" ] || [ "$_s" = staged ]; } && [ ! -e "$DIR/reverted" ]; then
		# staging is only ever done under apply-rollback's lock: reverted only under it (this transaction's, or a free
		# one taken for the revert), never another transaction's
		if [ "$(cat "$ROOT/lock/id" 2>/dev/null)" != "$ID" ]; then
			gate_on || { say "state=$_s"; die 3 "apply-rollback's lock gate is busy: nothing reverted"; }
			if mkdir "$ROOT/lock" 2>/dev/null; then
				if ! lock_own; then
					rm -rf "${ROOT:?}/lock"
					gate_off
					say "state=$_s"
					die 5 "the lock's owner could not be written: nothing reverted (run abort again)"
				fi
				gate_off
			else
				gate_off
				say "state=$_s"
				die 3 "apply-rollback's lock is held by $(cat "$ROOT/lock/id" 2>/dev/null || echo another): nothing reverted"
			fi
		fi
		# still this transaction's lock as the revert starts (unlock, or an abort without flock, could have let it go)
		if [ "$(cat "$ROOT/lock/id" 2>/dev/null)" != "$ID" ]; then
			say "state=$_s"
			die 3 "apply-rollback's lock is no longer $ID's: nothing reverted (run abort again)"
		fi
		_rv=0
		for _p in $PKGS; do uci revert "$_p" >/dev/null 2>>"$DIR/log" || _rv=1; done
		for _p in $PKGS; do [ -z "$(uci changes "$_p" 2>/dev/null)" ] || _rv=1; done
		if [ "$_rv" -ne 0 ]; then
			log "abort: the staging could not be reverted; kept (run abort again)"
			say "state=$_s"
			die 5 "the staging could not be reverted"
		fi
		_rvm=0
		true >"$DIR/reverted" && _rvm=1
	fi
	if [ -d "$GUARD_DIR/$ID" ] || [ -d "$GUARD_DIR/$ID.tmp" ]; then
		if ! remove_guard; then
			# the staging is reverted: the lock goes (held, every later transaction would be refused busy), once the
			# checkpoint says so (without it the abort run again reverts again: the lock kept holds off other transactions,
			# though not an operator's own uci edits)
			if [ "$_rvm" != 1 ]; then
				say "state=$_s"
				die 5 "the boot guard could not be removed, nor the revert recorded ($DIR/reverted); the lock is kept (run abort again)"
			fi
			release_lock
			say "state=$_s"
			die 5 "the boot guard could not be removed; kept (run abort again, or retire it)"
		fi
	fi
	if ! set_state refused_aborted; then
		say "state=$_s"
		die 5 "refused_aborted could not be recorded; kept (run abort again)"
	fi
	release_lock
	log "abort: the worker ended at $_s (or never started), before anything was committed; given up"
	say "state=refused_aborted"
}

# forget ID: drop the lasting record of a boot-guard restore that failed (once its caller has recorded the outcome)
cmd_forget() {
	valid_id "${1:-}" || die 2 "bad ID"
	# only a record: a guard that still holds its backups is not this command's
	if [ -f "$GUARD_DIR/$1/pkgs" ]; then
		say "kept=$1"
		die 3 "the boot guard of $1 can still restore it (at the next boot); nothing forgotten (see retire)"
	fi
	if [ -d "$GUARD_DIR/$1" ]; then
		# the hook stays: forget takes no lock, so a transaction may be installing its guard, and a hook with no guard
		# to restore does nothing at the next boot, which removes it
		rm -rf "${GUARD_DIR:?}/$1" || die 5 "$GUARD_DIR/$1 could not be removed"
	fi
	say "forgotten=$1"
}

# retire ID: give up a boot guard that can still restore (one kept after a failed restore, or left by a power cut inside
# its installation), for an operator who has checked the files and keeps them as they are. Not while its transaction
# holds the lock (it runs, or its worker died holding it: abort or unlock first). A transaction that was
# rollback_retrying is settled: rolled_back when its files had verified (only the guard stayed), else rollback_failed
# (its restore was never verified: its change may run), with the guard's directory left as the lasting record a failed
# boot restore leaves (a further reboot still says so, until 'forget'). Run again after it was cut short, it finishes.
# The hook stays (as with forget: retire takes no lock, so a transaction may be installing its guard now, and a hook
# with no guard to restore does nothing at the next boot, which removes it).
cmd_retire() {
	valid_id "${1:-}" || die 2 "bad ID"
	own_root || die 5 "$ROOT is not a directory of our own"
	ID=$1
	# (its log and state, and their USB copies, as the transaction's own)
	[ -d "$ROOT/$ID" ] && DIR="$ROOT/$ID" && USBD=$(cat "$DIR/usb" 2>/dev/null)
	_rs=$(get_state "$ROOT/$ID")
	_gr=0
	{ [ -f "$GUARD_DIR/$ID/pkgs" ] || [ -f "$GUARD_DIR/$ID.tmp/pkgs" ]; } && _gr=1
	# no record in tmpfs (a reboot whose hook couldn't write the state there): a guard that can still restore is
	# rollback_retrying, as status says, and restored when the hook's record in its directory says so
	[ -z "$DIR" ] && [ "$_gr" = 1 ] && _rs=rollback_retrying
	if [ "$_gr" = 0 ] && [ "$_rs" != rollback_retrying ]; then
		say "retired=$ID"
		[ -n "$DIR" ] && say "state=$_rs"
		say "note=no boot guard of $ID can restore anything"
		exit 0
	fi
	[ "$(cat "$ROOT/lock/id" 2>/dev/null)" != "$ID" ] || die 3 "$ID holds apply-rollback's lock: it runs (or abort/unlock it first)"
	# read again past the lock check: a rollback that ended meanwhile (its guard kept) is rollback_retrying only now
	_rs=$(get_state "$ROOT/$ID")
	[ -z "$DIR" ] && [ "$_gr" = 1 ] && _rs=rollback_retrying
	_rd=0
	if [ -n "$DIR" ]; then [ -f "$DIR/restored" ] && _rd=1
	elif [ "$(cat "$GUARD_DIR/$ID/failed" 2>/dev/null)" = restored ] || [ "$(cat "$GUARD_DIR/$ID.tmp/failed" 2>/dev/null)" = restored ]; then
		_rd=1
	fi
	if [ "$_rs" = rollback_retrying ] && [ "$_rd" = 0 ]; then
		# the record first: a guard without its pkgs restores nothing (as the boot hook leaves one), then its backups go
		for _gd in "$GUARD_DIR/$ID" "$GUARD_DIR/$ID.tmp"; do
			[ -d "$_gd" ] || continue
			rm -f "${_gd:?}/pkgs"
			[ ! -e "$_gd/pkgs" ] || die 5 "the boot guard of $ID could not be removed"
			rm -f "${_gd:?}"/*.raw
		done
		if [ -d "$GUARD_DIR/$ID.tmp" ]; then
			if [ -d "$GUARD_DIR/$ID" ]; then rm -rf "${GUARD_DIR:?}/${ID:?}.tmp"
			else mv "$GUARD_DIR/$ID.tmp" "$GUARD_DIR/$ID" 2>/dev/null; fi
		fi
		mkdir -p "$GUARD_DIR/$ID" 2>/dev/null
		[ -d "$GUARD_DIR/$ID" ] || die 5 "the boot guard of $ID is given up, but its record could not be made (run retire again)"
		# its record says it was retired (after a reboot, not a failed boot restore): checked, else run retire again (still
		# rollback_retrying: the guard can't restore any more, so the next retire comes here again)
		{ printf 'retired\n' >"$GUARD_DIR/$ID/failed"; } 2>/dev/null
		[ "$(cat "$GUARD_DIR/$ID/failed" 2>/dev/null)" = retired ] ||
			die 5 "the boot guard of $ID is given up, but its record ($GUARD_DIR/$ID/failed) could not be written (run retire again)"
		sync
		# (with no record in tmpfs, the guard's record alone says so: status reads it as rollback_failed)
		if [ -n "$DIR" ]; then
			set_state rollback_failed || die 5 "the boot guard of $ID is given up, but rollback_failed could not be recorded (run retire again)"
		fi
		log "retire: the boot guard was given up by hand; the restore was never verified: rollback_failed (the files" \
			"stay as they are)"
		say "retired=$ID"
		say "state=rollback_failed"
		exit 0
	fi
	# no record in tmpfs, and the boot hook's record says it restored the files: that record stays (the guard's directory
	# without pkgs or backups, failed = restored), so status still says rolled_back_at_boot (a later run of the hook
	# removes it); without it, nothing would tell the restore from a change kept
	if [ -z "$DIR" ] && [ "$_rd" = 1 ]; then
		# (the record goes under $ID first, while pkgs still marks the guard: a rename that fails leaves it as it was,
		# for retire to try again)
		if [ -d "$GUARD_DIR/$ID.tmp" ] && [ ! -d "$GUARD_DIR/$ID" ]; then
			mv "$GUARD_DIR/$ID.tmp" "$GUARD_DIR/$ID" 2>/dev/null ||
				die 5 "the boot guard of $ID could not be moved to $GUARD_DIR/$ID (run retire again)"
		fi
		for _gd in "$GUARD_DIR/$ID" "$GUARD_DIR/$ID.tmp"; do
			[ -d "$_gd" ] || continue
			rm -f "${_gd:?}/pkgs"
			[ ! -e "$_gd/pkgs" ] || die 5 "the boot guard of $ID could not be removed"
			rm -f "${_gd:?}"/*.raw
		done
		[ -d "$GUARD_DIR/$ID.tmp" ] && rm -rf "${GUARD_DIR:?}/${ID:?}.tmp"
		[ "$(cat "$GUARD_DIR/$ID/failed" 2>/dev/null)" = restored ] || { printf 'restored\n' >"$GUARD_DIR/$ID/failed"; } 2>/dev/null
		[ "$(cat "$GUARD_DIR/$ID/failed" 2>/dev/null)" = restored ] ||
			die 5 "the boot guard of $ID is given up, but its record ($GUARD_DIR/$ID/failed) could not be written (run retire again)"
		sync
		say "retired=$ID"
		say "state=rolled_back_at_boot"
		exit 0
	fi
	# out of the hook's sight first (a rename), as remove_guard
	mv "$GUARD_DIR/$ID" "$GUARD_DIR/.del-$ID" 2>/dev/null
	mv "$GUARD_DIR/$ID.tmp" "$GUARD_DIR/.del-$ID.tmp" 2>/dev/null
	rm -rf "${GUARD_DIR:?}/.del-${ID:?}" "${GUARD_DIR:?}/.del-${ID:?}.tmp"
	if [ -f "$GUARD_DIR/$ID/pkgs" ] || [ -f "$GUARD_DIR/$ID.tmp/pkgs" ]; then
		die 5 "the boot guard of $ID could not be removed"
	fi
	sync
	[ -n "$DIR" ] && log "retire: the boot guard was given up by hand; the files stay as they are"
	# a rollback whose files verified, only its guard stuck: settled now
	if [ "$_rs" = rollback_retrying ]; then
		set_state rolled_back || die 5 "the boot guard of $ID is given up, but rolled_back could not be recorded (run retire again)"
		_rs=rolled_back
	fi
	say "retired=$ID"
	[ -n "$DIR" ] && say "state=$_rs"
	return 0
}

# rehook: put this version's boot hook in the place of one an older version wrote (an upgrade: the hook is written only
# when a guard is installed, so one written before stays, with that version's handling of a guard it can't remove).
# Only a hook that is there and is apply-rollback's: a guard whose hook has gone gets none (it would restore its
# backups over everything since). It holds no state of its own (it reads every guard at the boot), so it is written
# whatever runs; one a removal deletes meanwhile comes back without a guard, does nothing at the next boot, and goes.
cmd_rehook() {
	if [ ! -f "$HOOK" ] || [ -L "$HOOK" ]; then
		say "hook=none"
		return 0
	fi
	[ "$(head -n 1 "$HOOK" 2>/dev/null)" = "# apply-rollback boot guard (one-shot, written by apply-rollback.sh)." ] ||
		die 3 "$HOOK is not apply-rollback's boot hook; left as it is"
	# (a name of its own, hidden from the boot's uci-defaults/* loop: a transaction may install its guard at the same time;
	# on flash before it replaces the hook)
	_ht="$UCID/.99-apply-rollback.$$"
	if write_hook >"$_ht" && sync && mv "$_ht" "$HOOK"; then
		sync
		say "hook=replaced"
		return 0
	fi
	rm -f "$_ht"
	die 5 "$HOOK could not be replaced"
}

cmd_unlock() {
	open_id "${1:-}"
	[ "$(cat "$ROOT/lock/id" 2>/dev/null)" = "$ID" ] || die 2 "lock not held by $ID"
	if alive_as "$(pid_of "$DIR/worker.pid")" _worker || alive_as "$(pid_of "$DIR/timer.pid")" _timer; then
		die 3 "a worker or timer is still running"
	fi
	release_lock
	say "unlocked=$ID"
}

case "${1:-}" in
preflight) shift; cmd_preflight "$@" ;;
check) shift; cmd_check "$@" ;;
start) shift; cmd_start "$@" ;;
status) shift; cmd_status "$@" ;;
cancel) shift; cmd_cancel "$@" ;;
rollback-now) shift; cmd_rollback_now "$@" ;;
unlock) shift; cmd_unlock "$@" ;;
abort) shift; cmd_abort "$@" ;;
forget) shift; cmd_forget "$@" ;;
retire) shift; cmd_retire "$@" ;;
rehook) shift; cmd_rehook "$@" ;;
_worker) shift; cmd_worker "$@" ;;
_timer) shift; cmd_timer "$@" ;;
*) say "usage: $0 preflight|check|start|status|cancel|rollback-now|unlock|abort|forget|retire|rehook ..." >&2; exit 2 ;;
esac
