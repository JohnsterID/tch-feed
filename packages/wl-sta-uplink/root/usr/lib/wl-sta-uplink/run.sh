#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# /usr/lib/wl-sta-uplink/run.sh [teardown|check] -- the procd instance of the wl-sta-uplink service.
#
# Device-side POSIX sh for the stock BusyBox ash (DJA0230, 2.4 GHz wl.ko with kmod-wl-sta).
#
# run.sh (procd's instance, in the foreground): check the configuration, the passphrase and the radio; wait until
# hostapd has been steady; load wl_sta.ko in its join mode for the configured BSSID; bring the module's radiotap
# netdev up; start wpa_supplicant -Dwl on wlsta0 (driver_param evsrc=dev, so the supplicant reads the module's
# events at once); bring network.wlsta up (force_link 0: netifd applies the static address while the link has
# carrier, which the module sets on link up and clears on link loss); then supervise. While connected, a unicast
# ping to the gateway every 'keepalive' seconds (the AP's broadcast ARP requests are not received, see below);
# after 'keepalive_fails' failures in a row a patient check decides, in the background (10 pings over 27 s, replies
# up to LATE seconds late: a busy channel delays and drops them far beyond the 2 s of the quick ping); one reply
# keeps the link, none means it is dead. A link that goes down meanwhile ends the check. A restart (teardown, exit 1, procd respawns) follows
# when the supplicant exits, the module's hold on the radio is lost, the link is dead, or it has been down for
# 'restart_after' seconds. A down link alone is left to the supplicant's own retries until then, and so is an uplink AP
# that is simply not there: when every join the module made in those seconds found no BSS with the SSID (its kernel
# log says so), the service keeps searching instead (state "searching"), since a restart would only unload the
# module and add a backoff, and the AP would be joined late once it is back. The supplicant does not count such
# joins toward its temporary disable (wpa-supplicant-wl 2.11-3), so it tries again after 1, 2, 4, 8, 16 and then
# every 30 s (plus the module's few seconds of listening for each join). A module that hears nothing at all also
# finds no BSS, so after 'search_reload' seconds of searching (1800; 0 = never) the service reloads the module:
# a teardown and a new start at once, neither counted as a failure nor waiting out a backoff. A key handshake
# within REKEY seconds of a connected tick, with the carrier unchanged, is the AP's rekey, not a down link; a
# changed carrier count is a break even if the link is back by the next tick. A link that keeps breaking and never
# answers a keepalive is restarted after ka_max seconds.
# SIGTERM (a stop), at any point, tears everything down in order and exits 0.
#
# Backoff: every refusal and restart counts a failure in $RUN/fails (tmpfs: a reboot clears it); the next start
# first waits 60 s doubled per earlier failure, at most 3600 s, before it touches the radio. Only a healthy link
# clears the count: connected without a break for HEALTHY seconds (600) with at least one answered keepalive (or
# keepalive 0); `wl-sta-uplink apply` and an upgrade of this package clear it too. So a lasting fault (the AP off or out of range, a wrong
# passphrase, a module refusal, a link that joins and then dies) loads the module about once an hour, not once
# a minute.
#
# run.sh check: the configuration checks only (radio, BSSID, SSID, key_mgmt, the passphrase, the tunables, the keepalive
# target, the two binaries, the wl.ko gate, the station monitor); prints the refusal or "ok", counts nothing, starts
# nothing. uplink.sh apply runs it before it enables the service.
#
# run.sh teardown: the same teardown, idempotent (the init script's service_stopped backstop and the package's
# prerm). Order: the supplicant (SIGTERM: its leave sends a protected
# Deauthentication), network.wlsta down, wlsta0 down and its flow-cache entries flushed, the radiotap netdev down
# if this service brought it up,
# rmmod wl_sta if this service loaded it (never while a supplicant still holds the module's event device). It
# touches only what this service's markers in $RUN say it started.
#
# Group-addressed frames from the AP (broadcast and multicast) are not received while the radio also serves the
# household network (the radio decrypts them with the household group key, which the module never reads), so the
# uplink uses static IPv4 and no IPv6 on wlsta0. Unicast works both ways.
#
# The service refuses to run (logs why, writes the reason to the status file, counts a failure) unless: radio
# wl0; a unicast BSSID that is not one of the router's own clients; WPA-PSK or SAE with an 8-63 character passphrase in
# the secret file; the 2.4 GHz wl.ko is the build kmod-wl-sta is matched to; hostapd's station monitor is
# configured on the radio (wireless.<radio>.monitor_unassoc_station_state 1: the module shares that table and never
# enables it); wl_sta is not loaded by someone else; the radiotap netdev the module's tap uses is not already up
# (another user of it could take it down mid-join); the uplink's gateway and address
# are not on a network the router already reaches directly.
#
# Environment (test overrides): WLSU_PATH, WLSU_RUN (/var/run/wl-sta-uplink), WLSU_BIN (/usr/sbin), WLSU_UCI
# (uci), WLSU_UBUS (ubus), WLSU_SYS (/sys/class/net), WLSU_PROC (/proc: the process scan), WLSU_MODULES
# (/proc/modules), WLSU_UPTIME (/proc/uptime), WLSU_MODDIR (/lib/modules/4.1.52), WLSU_FCCTL (/usr/bin/fcctl),
# WLSU_EXPECTED (/usr/share/wl-sta/wl-sta.expected-sha256), WLSU_KMSG (/dev/kmsg), WLSU_HOSTAPD_RUN
# (/var/run), WLSU_IPV6 (/proc/sys/net/ipv6/conf), WLSU_WAIT (60 polls, 2 s apart), WLSU_TICK (5),
# WLSU_SETTLE (2), WLSU_STEADY (30: seconds hostapd must be steady), WLSU_BACKOFF (60), WLSU_BACKOFF_MAX (3600),
# WLSU_HEALTHY (600), WLSU_LATE (30), WLSU_REKEY (15)

PATH=${WLSU_PATH:-/usr/sbin:/usr/bin:/sbin:/bin}
export PATH
RUN=${WLSU_RUN:-/var/run/wl-sta-uplink}
BIN=${WLSU_BIN:-/usr/sbin}
UCI=${WLSU_UCI:-uci}
UBUS=${WLSU_UBUS:-ubus}
SYS=${WLSU_SYS:-/sys/class/net}
PROC=${WLSU_PROC:-/proc}
MODULES=${WLSU_MODULES:-/proc/modules}
UPTIME=${WLSU_UPTIME:-/proc/uptime}
MODDIR=${WLSU_MODDIR:-/lib/modules/4.1.52}
EXPECTED=${WLSU_EXPECTED:-/usr/share/wl-sta/wl-sta.expected-sha256}
KMSG=${WLSU_KMSG:-/dev/kmsg}
# our own effective uid, as sup_pids reads a process's (the real /proc, no applet needed)
MYUID=
while read -r k r e x; do [ "$k" = Uid: ] && { MYUID=$e; break; }; done 2>/dev/null < /proc/$$/status
HRUN=${WLSU_HOSTAPD_RUN:-/var/run}
FCCTL=${WLSU_FCCTL:-/usr/bin/fcctl}
IPV6=${WLSU_IPV6:-/proc/sys/net/ipv6/conf}
WAIT=${WLSU_WAIT:-60}
TICK=${WLSU_TICK:-5}
SETTLE=${WLSU_SETTLE:-2}
STEADY=${WLSU_STEADY:-30}
BACKOFF=${WLSU_BACKOFF:-60}
BACKOFF_MAX=${WLSU_BACKOFF_MAX:-3600}
HEALTHY=${WLSU_HEALTHY:-600}
# how late a reply may come before the link counts as dead (27 s was seen beside household traffic)
LATE=${WLSU_LATE:-30}
# a key handshake this soon after the last connected tick is the AP's rekey, not a lost link
REKEY=${WLSU_REKEY:-15}
latep=
DEV=wlsta0
NETIF=wlsta
CONF=$RUN/wpa.conf
STATUS=$RUN/status
umask 077

# logger only: procd also logs the instance's stdout, which carries the supplicant's own messages
log() {
	logger -t wl-sta-uplink "$*"
}

get() {
	v=$($UCI -q get "wl-sta-uplink.main.$1" 2>/dev/null) || v=$2
	echo "$v"
}

hex() {
	printf '%s' "$1" | hexdump -v -e '/1 "%02x"'
}

uptime_s() {
	cut -d. -f1 "$UPTIME"
}

# Did the module's joins since uptime $1 all find no BSS with the SSID? True only if there was at least one such
# join and its client state machine logged nothing else but the end of the association that began it (a link loss,
# or the AP's Deauthentication or Disassociation when it was switched off; no Authentication, association or SAE
# step).
absent_only() {
	since_mark | awk -v t="$1" '/wl_sta: mlme: / {
		s = $0; sub(/^\[ */, "", s); if (s + 0 < t) next
		if ($0 ~ /scan_done: target SSID not found/) nf++
		else if ($0 !~ /connect: scanning|link lost: nothing heard from the AP|(deauth|disassoc) from AP/) other = 1
	} END { exit !(nf > 0 && !other) }'
}

# The module's kernel log lines since this run's mark. If the mark has left the ring buffer, every line left is
# newer than it, so all of them count (a `dmesg -c` loses them; the keepalive still notices a dead link).
since_mark() {
	m=$(cat "$RUN/mark" 2>/dev/null)
	[ -n "$m" ] || return 0
	k=$(dmesg)
	if echo "$k" 2>/dev/null | grep -q "wl-sta-uplink: $m\$"; then
		echo "$k" | sed -n "/wl-sta-uplink: $m\$/,\$p" | grep 'wl_sta:'
	else
		echo "$k" | grep 'wl_sta:'
	fi
}

# supplicants on wlsta0 started from this package's binary, by command line (the comm first, with the shell's own
# read: no process per pid). Only processes of our own user (root) count: another user's process can take the name
# and the arguments (the stock nginx and dnsmasq run as non-root users), and it must neither stop the start nor be
# signalled. The effective uid of status, not the owner of /proc/PID (a non-dumpable process shows as root there).
sup_pids() {
	for p in "$PROC"/[0-9]*; do
		read -r n 2>/dev/null < "$p/comm" || continue
		[ "$n" = wpa_supplicant ] || continue
		u=
		while read -r k r e x; do [ "$k" = Uid: ] && { u=$e; break; }; done 2>/dev/null < "$p/status"
		[ -n "$u" ] && [ "$u" = "$MYUID" ] || continue
		c=$(tr '\0' ' ' 2>/dev/null < "$p/cmdline") || continue
		case " $c" in *" $BIN/wpa_supplicant "*"-i $DEV "*) echo "${p##*/}" ;; esac
	done
}

mod_loaded() {
	grep -q '^wl_sta ' "$MODULES" 2>/dev/null
}

netdev_up() {
	f=$(cat "$SYS/$1/flags" 2>/dev/null)
	case "$f" in 0x[0-9a-fA-F]*|[0-9]*) ;; *) return 1 ;; esac
	[ $(( f & 1 )) = 1 ]
}

# One teardown at a time (procd's SIGTERM to the instance and service_stopped can overlap); a lock whose holder
# is gone is taken over
lock() {
	i=0
	until mkdir "$RUN/lock" 2>/dev/null; do
		h=$(cat "$RUN/lock/pid" 2>/dev/null)
		if [ -n "$h" ] && [ ! -d "$PROC/$h" ] && [ ! -d "/proc/$h" ]; then
			rm -rf "$RUN/lock"
			continue
		fi
		i=$((i + 1))
		[ $i -le 40 ] || { log "teardown: lock held for 40 s; going on"; break; }
		sleep 1
	done
	mkdir -p "$RUN/lock"
	echo $$ > "$RUN/lock/pid"
}

# the patient check's ping, if one runs (see late_start)
late_stop() {
	[ -n "$latep" ] || return 0
	kill "$latep" 2>/dev/null
	wait "$latep"
	latep=
}

unlock() {
	rm -rf "$RUN/lock"
}

teardown() {
	# a stop during the teardown is recorded, not acted on (it runs to the end either way)
	trap 'stopping=1' TERM INT HUP
	late_stop
	mkdir -p "$RUN"
	lock
	pids=
	# only a supplicant this service started (its pid file or its module load says so)
	if [ -e "$RUN/wpa.pid" ] || [ -e "$RUN/loaded" ]; then
		pids=$(sup_pids)
	fi
	if [ -n "$pids" ]; then
		kill -TERM $pids 2>/dev/null
		n=0
		while [ -n "$(sup_pids)" ] && [ $n -lt 5 ]; do sleep 1; n=$((n + 1)); done
		if [ -n "$(sup_pids)" ]; then
			log "teardown: the supplicant ignored SIGTERM; SIGKILL"
			kill -KILL $(sup_pids) 2>/dev/null
			n=0
			while [ -n "$(sup_pids)" ] && [ $n -lt 3 ]; do sleep 1; n=$((n + 1)); done
		fi
		log "teardown: supplicant stopped (left: $(sup_pids | wc -l))"
	fi
	if [ -e "$RUN/ifup" ]; then
		$UBUS call "network.interface.$NETIF" down >/dev/null 2>&1
		rm -f "$RUN/ifup"
	fi
	if [ -e "$RUN/loaded" ]; then
		netdev_up "$DEV" && ip link set dev "$DEV" down
		# the flows learnt through wlsta0, once nothing can be learnt through it again and before the rmmod below
		# removes it: the hotplug hook's flush on network.wlsta's ifdown runs after that
		if [ -e "$SYS/$DEV" ] && [ -x "$FCCTL" ]; then
			"$FCCTL" flush --if "$DEV" >/dev/null 2>&1 && log "teardown: flows via $DEV flushed"
		fi
	fi
	if [ -s "$RUN/rtup" ]; then
		rt=$(cat "$RUN/rtup")
		netdev_up "$rt" && ip link set dev "$rt" down
		rm -f "$RUN/rtup"
	fi
	if [ -e "$RUN/loaded" ]; then
		if mod_loaded; then
			if [ -n "$(sup_pids)" ]; then
				log "teardown: a supplicant still holds the module's event device; wl_sta left loaded"
			elif rmmod wl_sta; then
				d=$(since_mark | grep 'wl_sta: h2: detached' | tail -n 1)
				log "teardown: wl_sta unloaded${d:+; ${d#*wl_sta: }}"
			else
				log "teardown: rmmod wl_sta failed"
			fi
		fi
		mod_loaded || rm -f "$RUN/loaded"
	fi
	rm -f "$CONF" "$CONF.tmp" "$RUN/wpa.pid" "$RUN/mark" "$RUN/wpa.status"
	echo "state stopped" > "$STATUS"
	unlock
}

if [ "$1" = teardown ]; then
	teardown
	exit 0
fi
# run.sh check (uplink.sh apply): the configuration checks below and nothing else. A refusal is printed on stdout
# (exit 2) and is not logged, written to the status file or counted; the running instance is not touched.
CHECK=
[ "$1" = check ] && CHECK=1

fails=$(cat "$RUN/fails" 2>/dev/null)
case "$fails" in ''|*[!0-9]*) fails=0 ;; esac

count_fail() {
	fails=$((fails + 1))
	echo "$fails" > "$RUN/fails"
}

# a refusal: count it (the next start backs off) and exit for procd's respawn
fail() {
	[ -z "$CHECK" ] || { echo "$*"; exit 2; }
	log "refused: $*"
	echo "state refused $*" > "$STATUS"
	echo "$*" > "$RUN/last"
	count_fail
	exit 1
}

# a refusal or restart after this run started things: undo them first
abort() {
	log "$1: $2"
	teardown
	echo "state $1 $2" > "$STATUS"
	echo "$2" > "$RUN/last"
	count_fail
	exit 1
}

stopping=0
# a stop at any point below goes through the teardown
stop_now() {
	[ "$stopping" = 1 ] || return 0
	log "stopping"
	teardown
	exit 0
}

# sleep that a stop interrupts (the stop is also checked first, so one that came just before is not slept out)
nap() {
	stop_now
	sleep "$1" &
	n_pid=$!
	wait $n_pid
	kill $n_pid 2>/dev/null
	stop_now
}

# the patient check: 10 pings over 27 s in the background, replies up to LATE seconds late; the supervision goes on
late_start() {
	ping -c 10 -i 3 -W "$LATE" -I "$DEV" "$kahost" >/dev/null 2>&1 &
	latep=$!
}

if [ -z "$CHECK" ]; then
mkdir -p "$RUN" && chmod 0700 "$RUN"
echo $$ > "$RUN/run.pid"
# a previous instance's leftovers (procd respawn after a crash of this script): start clean
teardown
trap 'stopping=1' TERM INT HUP
trap '' PIPE
stop_now

# a reload after a long search (see above) is not a failure: no backoff before the new start
reload=0
[ -f "$RUN/reload" ] && reload=1
rm -f "$RUN/reload"
if [ "$fails" -gt 0 ] && [ "$reload" = 0 ]; then
	d=$BACKOFF
	i=1
	while [ $i -lt "$fails" ] && [ "$d" -lt "$BACKOFF_MAX" ]; do d=$((d * 2)); i=$((i + 1)); done
	[ "$d" -le "$BACKOFF_MAX" ] || d=$BACKOFF_MAX
	log "backoff: $d s after $fails failure(s)"
	echo "state backoff $d s after $fails failure(s): $(cat "$RUN/last" 2>/dev/null)" > "$STATUS"
	while [ "$d" -gt 0 ]; do
		t=5
		[ "$d" -ge 5 ] || t=$d
		nap "$t"
		d=$((d - t))
	done
fi
fi

# -- configuration (nothing touches the radio before all of it passed)
radio=$(get radio wl0)
ssid=$(get ssid)
bssid=$(get bssid | tr 'A-F' 'a-f')
key_mgmt=$(get key_mgmt WPA-PSK)
secret=$(get secret_file /etc/wl-sta-uplink/psk)
keepalive=$(get keepalive 20)
ka_limit=$(get keepalive_fails 3)
restart_after=$(get restart_after 300)
search_reload=$(get search_reload 1800)
tx_rate=$(get tx_rate 24)
# the keepalive target: keepalive_host, else the configured gateway, else network.wlsta's (uplink 'manual')
kahost=$(get keepalive_host "$(get gateway)")
[ -n "$kahost" ] || kahost=$($UCI -q get "network.$NETIF.gateway" 2>/dev/null)

[ "$radio" = wl0 ] || fail "radio '$radio': wl0 only (the 2.4 GHz wl.ko kmod-wl-sta is matched to)"
echo "$bssid" | grep -q -E '^[0-9a-f][02468ace](:[0-9a-f]{2}){5}$' ||
	fail "bssid '$bssid': the uplink AP's unicast BSSID (aa:bb:cc:dd:ee:ff) is required"
[ "$bssid" != 00:00:00:00:00:00 ] || fail "bssid 00:00:00:00:00:00"
[ -n "$ssid" ] && [ ${#ssid} -le 32 ] || fail "ssid missing or longer than 32 bytes"
case "$key_mgmt" in
	WPA-PSK|SAE) ;;
	*) fail "key_mgmt '$key_mgmt': WPA-PSK or SAE" ;;
esac
[ -s "$secret" ] || fail "secret file $secret missing or empty"
chmod 0600 "$secret" 2>/dev/null
case "$keepalive" in ''|*[!0-9]*) fail "keepalive '$keepalive': seconds (0 = off)" ;; esac
[ "$keepalive" = 0 ] || [ "$keepalive" -ge 5 ] || fail "keepalive '$keepalive': 0 or at least 5"
case "$ka_limit" in ''|*[!0-9]*|0) fail "keepalive_fails '$ka_limit': at least 1" ;; esac
case "$restart_after" in ''|*[!0-9]*) fail "restart_after '$restart_after': seconds" ;; esac
[ "$restart_after" -ge 60 ] || fail "restart_after '$restart_after': at least 60"
case "$search_reload" in ''|*[!0-9]*) fail "search_reload '$search_reload': seconds (0 = never)" ;; esac
[ "$search_reload" = 0 ] || [ "$search_reload" -ge "$restart_after" ] ||
	fail "search_reload '$search_reload': 0 or at least restart_after ($restart_after)"
# the data frames' rate in Mbit/s (0 = the stock raw path's, the lowest basic rate) -> the module's 500 kbit/s units
case "$tx_rate" in
	0) txr= ;; 1) txr=2 ;; 2) txr=4 ;; 5.5) txr=11 ;; 11) txr=22 ;; 6) txr=12 ;; 9) txr=18 ;; 12) txr=24 ;;
	18) txr=36 ;; 24) txr=48 ;; 36) txr=72 ;; 48) txr=96 ;; 54) txr=108 ;;
	*) fail "tx_rate '$tx_rate': 0 (the basic rate) or a legacy rate in Mbit/s (1 2 5.5 11 6 9 12 18 24 36 48 54)" ;;
esac
[ "$keepalive" = 0 ] || echo "$kahost" | grep -q -E '^([0-9]{1,3}\.){3}[0-9]{1,3}$' ||
	fail "keepalive needs a gateway or keepalive_host (IPv4)"
[ -f "$MODDIR/wl_sta.ko" ] || fail "$MODDIR/wl_sta.ko missing (kmod-wl-sta)"
[ -x "$BIN/wpa_supplicant" ] || fail "$BIN/wpa_supplicant missing (wpa-supplicant-wl)"
# the key line now, so a bad passphrase never loads the module (one line; a CR from a DOS editor is dropped). PSK: a
# passphrase of 8-63 characters, or the 64-hex PSK itself (wpa_passphrase would silently cut anything longer).
# SAE: the passphrase (8-63 characters), which the supplicant needs itself, as hex (no quoting)
pass=$(head -n 1 "$secret" | tr -d '\r')
psk=
if [ "$key_mgmt" = SAE ]; then
	[ ${#pass} -lt 8 ] || [ ${#pass} -gt 63 ] || psk=$(hex "$pass")
elif [ ${#pass} -eq 64 ] && ! echo "$pass" | grep -q '[^0-9a-fA-F]'; then
	psk=$(echo "$pass" | tr 'A-F' 'a-f')
elif [ ${#pass} -ge 8 ] && [ ${#pass} -le 63 ]; then
	psk=$(printf '%s\n' "$pass" | "$BIN/wpa_passphrase" "$ssid" 2>/dev/null |
		sed -n 's/^[[:space:]]*psk=\([0-9a-f]\{64\}\)$/\1/p')
fi
pass=
if [ -z "$psk" ]; then
	[ "$key_mgmt" = SAE ] && fail "the passphrase in $secret is not 8-63 characters (SAE takes no 64-hex PSK)"
	fail "the passphrase in $secret is not 8-63 characters (or a 64-hex PSK)"
fi

# the wl.ko gate again (the package checked it at install; a firmware change since then must not get the module)
want=$(cut -d' ' -f1 "$EXPECTED" 2>/dev/null)
got=$(sha256sum "$MODDIR/wl.ko" 2>/dev/null | cut -d' ' -f1)
[ -n "$want" ] && [ "$got" = "$want" ] || fail "wl.ko sha256 ${got:-missing} is not the build kmod-wl-sta is matched to"

# shared mode only: hostapd's station monitor on the radio (the module adds its entry and never enables the table)
rad=$($UCI -q get "wireless.$radio.device")
[ -n "$rad" ] && [ "$($UCI -q get "wireless.$rad")" = wifi-device ] || fail "no wifi-device for $radio in wireless"
[ "$($UCI -q get "wireless.$rad.monitor_unassoc_station_state")" = 1 ] ||
	fail "wireless.$rad.monitor_unassoc_station_state is not 1 (hostapd's station monitor is required)"
[ -z "$CHECK" ] || { echo ok; exit 0; }

mod_loaded && fail "wl_sta is already loaded (not by this service): rmmod wl_sta first"
[ -z "$(sup_pids)" ] || fail "a supplicant on $DEV is already running"

# -- the radio: hostapd brings it up (S19); wait until hostapd has run with the radio up, unchanged, for STEADY
# seconds (a household Wi-Fi change restarts hostapd, and its marker and isup can both be briefly true mid-way)
echo "state starting: waiting for hostapd to run steady on $radio" > "$STATUS"
i=0
ok=0
hp=
while :; do
	p=$(cat "$HRUN/hostapd.pid" 2>/dev/null)
	if [ -e "$HRUN/hostapd_running" ] && [ "$(wl -i "$radio" isup 2>/dev/null)" = 1 ] && [ -n "$p" ] &&
	   { [ "$p" = "$hp" ] || [ "$STEADY" = 0 ]; }; then
		[ "$ok" -ge "$STEADY" ] && break
		ok=$((ok + 2))
	else
		ok=0
		i=$((i + 1))
		[ "$i" -gt "$WAIT" ] && fail "radio $radio not up with a steady hostapd"
	fi
	hp=$p
	nap 2
done
for i in $(ls "$SYS" | grep "^$radio"); do
	wl -i "$i" assoclist 2>/dev/null | tr 'A-F' 'a-f' | grep -q "$bssid" && fail "bssid $bssid is a client of $i"
done
# the uplink's own subnet must be new to the router: its gateway and address on no network
# the router is directly connected to now (the kernel's link routes of other devices)
netif=$($UCI -q get "network.$NETIF")
if [ -n "$netif" ]; then
	for a in $($UCI -q get "network.$NETIF.gateway") $($UCI -q get "network.$NETIF.ipaddr"); do
		hit=$(ip -4 route show scope link 2>/dev/null | awk -v a="${a%%/*}" -v own="$DEV" '
			function n(s,  p) { split(s, p, "."); return ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4] }
			$1 ~ /^[0-9.]+\/[0-9]+$/ {
				split($1, q, "/"); b = 2 ^ (32 - q[2]); dev = ""
				for (i = 2; i < NF; i++) if ($i == "dev") dev = $(i + 1)
				if (dev != own && int(n(a) / b) == int(n(q[1]) / b)) { print $1 " dev " dev; exit }
			}')
		[ -z "$hit" ] || fail "$a is on a network the router reaches directly ($hit)"
	done
fi

# -- the module
m="start $(cut -d' ' -f1 "$UPTIME" 2>/dev/null)-$$"
echo "$m" > "$RUN/mark"
echo "wl-sta-uplink: $m" > "$KMSG"
log "insmod wl_sta.ko (join mode, radio $radio, shared station monitor)"
echo "state starting: loading the module" > "$STATUS"
# marked before the load: a stop or crash during it must still unload what it attached (and checked again just
# before, so a wl_sta someone else loaded meanwhile is not taken for ours)
mod_loaded && fail "wl_sta is already loaded (not by this service): rmmod wl_sta first"
touch "$RUN/loaded"
# no tx_rate for 0: the module's own default. With one, the module lets the radio retry at lower rates (tx_fallback)
# A failed insmod loaded nothing of ours: drop the marker first, so the teardown leaves alone a wl_sta that
# someone else inserted between the check above and this load
insmod "$MODDIR/wl_sta.ko" arm=1 h1=1 ifname="$radio" h1b=1 h1b_shared=1 target="$bssid" h2=1 ${txr:+tx_rate=$txr} || {
	rm -f "$RUN/loaded"
	abort refused "insmod wl_sta failed${txr:+ (tx_rate needs kmod-wl-sta 2026.12.06-1 or later)}"
}
stop_now
i=0
until since_mark | grep -q "h2 $radio: bound on cfg"; do
	r=$(since_mark | grep -E 'refused|hold lost' | head -n 1)
	[ -z "$r" ] || abort refused "the module refused: ${r#*wl_sta: }"
	i=$((i + 1))
	[ $i -le 10 ] || abort refused "the module did not bind in 10 s"
	nap 1
done
# the module's tap sits on the radio's radiotap netdev; joins wait until that netdev is up
i=0
rt=
until [ -n "$rt" ]; do
	rt=$(since_mark | sed -n 's/.*wl_sta: h1: tap on \(radiotap[0-9][0-9]*\).*/\1/p' | tail -n 1)
	[ -n "$rt" ] && break
	i=$((i + 1))
	[ $i -le 10 ] || abort refused "the module's tap is not on a radiotap netdev within 10 s"
	nap 1
done
[ -e "$SYS/$rt" ] || abort refused "$rt is gone"
netdev_up "$rt" && abort refused "$rt is already up (another user of it could take it down mid-join)"
echo "$rt" > "$RUN/rtup"
ip link set dev "$rt" up || abort refused "cannot bring $rt up"
[ -e "$SYS/$DEV" ] || abort refused "no $DEV"
# no IPv6 on the uplink (no DAD, Router Solicitation or MLD from it; group frames are not received anyway)
[ -e "$IPV6/$DEV/disable_ipv6" ] && echo 1 > "$IPV6/$DEV/disable_ipv6"
# the module's once-a-second check sees the radiotap netdev running before the join
nap "$SETTLE"
ip link set dev "$DEV" up || abort refused "cannot bring $DEV up"

# ap_scan=2: the backend has no scan; the BSSID is pinned (the module joins that BSSID only); PMF optional,
# and an SAE AP requires it (ieee80211w=2 fails the supplicant's own check without scan results)
{
	echo "ctrl_interface=$RUN"
	echo "ap_scan=2"
	echo "network={"
	echo "	ssid=$(hex "$ssid")"
	echo "	bssid=$bssid"
	echo "	key_mgmt=$key_mgmt"
	echo "	proto=RSN"
	echo "	pairwise=CCMP"
	echo "	group=CCMP"
	echo "	ieee80211w=1"
	if [ "$key_mgmt" = SAE ]; then echo "	sae_password=$psk"; else echo "	psk=$psk"; fi
	echo "}"
} > "$CONF.tmp" && mv "$CONF.tmp" "$CONF" || { psk=; abort refused "cannot write $CONF"; }
psk=
stop_now

# evsrc=dev: the module's /dev/wl_sta_event (its open pins the module until the supplicant exits); bssid= puts the
# target in the join parameters (ap_scan=2 passes none otherwise)
"$BIN/wpa_supplicant" -Dwl -i "$DEV" -p "evsrc=dev bssid=$bssid" -c "$CONF" &
sup=$!
echo "$sup" > "$RUN/wpa.pid"
echo "state starting: the supplicant runs" > "$STATUS"
log "wpa_supplicant started on $DEV (pid $sup)"
if [ -n "$netif" ]; then
	touch "$RUN/ifup"
	$UBUS call "network.interface.$NETIF" up >/dev/null 2>&1
fi

# -- supervision
state=starting
down_since=$(uptime_s)
ka_last=0
ka_ok=0
ka_fail=0
ka_row=0
ka_late=0
ka_slow=0
up_since=
ka_since=0
cc_up=
# no keepalive answered for this long, across rejoins (each one starts the count of misses again): restart_after plus
# more than two rows of misses (before and after an outage) and the patient check take, so those decide on a steady link
ka_good=$down_since
ka_max=$((restart_after + 2 * (keepalive + 10) * ka_limit + LATE + 60))
hold_last=0
searching=0
search_from=
why=
reload=0
while :; do
	nap "$TICK"
	now=$(uptime_s)
	if ! kill -0 "$sup" 2>/dev/null; then
		why="the supplicant exited"
		break
	fi
	"$BIN/wpa_cli" -p "$RUN" -i "$DEV" status 2>/dev/null |
		grep -E '^(wpa_state|bssid|ssid|freq|key_mgmt|pairwise_cipher|pmf)=' > "$RUN/wpa.status"
	ws=$(sed -n 's/^wpa_state=//p' "$RUN/wpa.status")
	# the module drops the carrier at every link loss and raises it before it reports the association, so this count
	# (read after the state) moves with each rejoin and not with a rekey
	cc=$(cat "$SYS/$DEV/carrier_changes" 2>/dev/null)
	if [ "$state" = connected ] && [ "$cc" != "$cc_up" ]; then
		log "link down since the last check (now ${ws:-no state})"
		state=broken
		up_since=
		ka_row=0
		ka_slow=0
		late_stop
	fi
	if [ "$keepalive" != 0 ] && [ -z "$latep" ] && [ $((now - ka_good)) -ge "$ka_max" ]; then
		why="no keepalive answered for $ka_max s"
		break
	fi
	check_hold=0
	if [ "$ws" = COMPLETED ]; then
		if [ "$state" != connected ]; then
			log "connected to $bssid"
			searching=0
			search_from=
			state=connected
			up_since=$now
			cc_up=$cc
			ka_since=0
		fi
		down_since=$now
		# with keepalive 0, the hold is still checked every 30 s while connected
		if [ "$keepalive" = 0 ] && [ $((now - hold_last)) -ge 30 ]; then
			hold_last=$now
			check_hold=1
		fi
		if [ -n "$latep" ]; then
			check_hold=1
			if ! kill -0 "$latep" 2>/dev/null; then
				wait "$latep"
				rc=$?
				latep=
				if [ $rc != 0 ]; then
					why="$ka_row keepalive pings to $kahost unanswered, nor 10 more within $LATE s"
					break
				fi
				[ "$ka_slow" = 1 ] || log "slow link: keepalive replies late or lost (not restarted)"
				ka_slow=1
				ka_late=$((ka_late + 1))
				ka_since=$((ka_since + 1))
				ka_row=0
				ka_last=$now
				ka_good=$now
			fi
		elif [ "$keepalive" != 0 ] && [ $((now - ka_last)) -ge "$keepalive" ]; then
			ka_last=$now
			check_hold=1
			if ping -c 1 -W 2 -I "$DEV" "$kahost" >/dev/null 2>&1; then
				ka_ok=$((ka_ok + 1))
				ka_since=$((ka_since + 1))
				ka_row=0
				ka_slow=0
				ka_good=$now
			else
				ka_fail=$((ka_fail + 1))
				ka_row=$((ka_row + 1))
				[ "$ka_row" -lt "$ka_limit" ] || late_start
			fi
		fi
	elif [ "$state" = connected ] && [ $((now - down_since)) -lt "$REKEY" ] &&
	     { [ "$ws" = 4WAY_HANDSHAKE ] || [ "$ws" = GROUP_HANDSHAKE ]; }; then
		# the tick fell into a rekey: still connected (down_since stays at the last COMPLETED tick, so a handshake
		# that hangs becomes a down link once REKEY is over)
		:
	else
		[ "$state" = connected ] && log "link down (${ws:-no state})"
		state=${ws:-unknown}
		up_since=
		ka_row=0
		ka_slow=0
		late_stop
		check_hold=1
		if [ $((now - down_since)) -ge "$restart_after" ]; then
			if ! absent_only $((now - restart_after)); then
				why="not connected for $restart_after s"
				break
			fi
			if [ "$searching" != 1 ]; then
				log "uplink AP not found for $restart_after s: still searching (no restart)"
				# the status keeps the time the link went down, not the start of the last window
				search_from=$down_since
			fi
			searching=1
			down_since=$now
			ka_good=$now
			if [ "$search_reload" != 0 ] && [ $((now - search_from)) -ge "$search_reload" ]; then
				why="uplink AP not found for $((now - search_from)) s"
				reload=1
				break
			fi
		fi
		[ "$searching" = 1 ] && state=searching
	fi
	if [ "$check_hold" = 1 ]; then
		h=$(since_mark | grep 'wl_sta: h2: hold lost' | tail -n 1)
		if [ -n "$h" ]; then
			why="the module lost its hold on the radio: $(echo "$h" | sed 's/.*(\(.*\)).*/\1/')"
			break
		fi
	fi
	# a healthy link clears the failure count (the backoff)
	if [ "$fails" -gt 0 ] && [ -n "$up_since" ] && [ $((now - up_since)) -ge "$HEALTHY" ] &&
	   { [ "$keepalive" = 0 ] || [ "$ka_since" -gt 0 ]; }; then
		log "healthy for $HEALTHY s: failure count cleared"
		fails=0
		rm -f "$RUN/fails"
	fi
	# connected: since the connection; otherwise since the link went down (down_since follows every connected tick;
	# searching: search_from keeps that time)
	echo "state $state since ${up_since:-${search_from:-$down_since}} keepalive ok $ka_ok fail $ka_fail late $ka_late" > "$STATUS"
done
# a stop that came in the deciding tick is a stop, not a failure
stop_now
if [ "$reload" = 1 ]; then
	# not a failure: the next start skips the backoff (procd respawns it after its own few seconds)
	log "reload: $why: the module is loaded again (not counted)"
	teardown
	echo "state reloading $why" > "$STATUS"
	: > "$RUN/reload"
	exit 1
fi
log "restart: $why"
abort restarting "$why"
