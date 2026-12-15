# SPDX-License-Identifier: GPL-3.0-or-later
# /lib/functions/packet-steering.sh (package packet-steering): shared by /etc/init.d/packet-steering and
# /etc/hotplug.d/net/25-packet-steering. Receive packet steering (RPS) for the stock Ethernet ports and xDSL netdevs
# of 20.3.c (BCM63138, two Cortex-A9s).
#
# The stock Ethernet driver receives in one kernel thread, bcmsw_rx, and the xDSL driver in bcmxtm_rx; the stock
# /etc/init.d/brcm_kthrd_prios (S19) pins both to CPU0. A packet the Runner and the flow cache do not forward (ESP and
# the decrypted packets of an IPsec SA, the CPU forwarding path, traffic to the router itself) then crosses the whole
# stack on that CPU. RPS queues it, after the driver, on another CPU's backlog. The mask is every online CPU except
# the RX thread's (CPU1 on a BCM63138), not every CPU: a flow hashed to the RX thread's own CPU gains nothing, so an
# all-CPU mask is a coin flip per flow.
#
# State in $PS_STATE (tmpfs): mask.enet and mask.xtm (hex, or empty when that kind is left alone), devices (the
# configured selection), and one file per queue written, DEV.rx-N, holding "previous ours" (hex). A queue is recorded
# only the first time, so a hotplug and a start that race leave the stock value recorded; stop writes the recorded
# value back only where the queue still holds ours.
# PS_PROC, PS_SYSNET, PS_STATE and PS_UCI are overridable for the offline tests.

PS_PROC=${PS_PROC:-/proc}
PS_SYSNET=${PS_SYSNET:-/sys/class/net}
PS_STATE=${PS_STATE:-/var/run/packet-steering}
PS_LOCKFILE=${PS_LOCKFILE:-/var/lock/packet-steering.lock}
PS_UCI=${PS_UCI:-uci}

ps_log() {
	logger -t packet-steering "$*"
	echo "packet-steering: $*" >&2
}

# online CPUs as a mask (decimal; CPUs 0-27), from the cpuN lines of /proc/stat, which lists online CPUs only
ps_online() {
	local m=0 n
	for n in $(sed -n 's/^cpu\([0-9][0-9]*\) .*/\1/p' "$PS_PROC/stat"); do
		[ "$n" -lt 28 ] && m=$((m | (1 << n)))
	done
	echo "$m"
}

# ps_thread_mask NAME: the CPU affinity (decimal; CPUs 0-27, the last 7 hex digits) of the kernel thread NAME; fails
# when there is none
ps_thread_mask() {
	local d c
	for d in "$PS_PROC"/[0-9]*; do
		read -r c 2>/dev/null <"$d/comm" || continue
		[ "$c" = "$1" ] || continue
		c=$(sed -n 's/^Cpus_allowed:[[:space:]]*//p' "$d/status" 2>/dev/null | tr -d ',')
		case "$c" in
		"" | *[!0-9a-fA-F]*) return 1 ;;
		esac
		[ "${#c}" -gt 7 ] && c=${c#"${c%???????}"}
		echo $((0x$c))
		return 0
	done
	return 1
}

# ps_name_kind DEV: enet (an Ethernet port of the stock driver), xtm (an xDSL netdev: ptm0, or atm_VPI_VCI as in the
# stock /etc/config/xtm, e.g. atm_8_35) or nothing, from the name and the bus link alone. Stacked devices (a VLAN
# eth4.10 or ptm0.101, bridges, tunnels) and NICs with a bus device (USB) are not candidates: their packets are steered,
# if at all, where they are received.
ps_name_kind() {
	case "$1" in
	*.*) return 1 ;;
	atm_[0-9]*_[0-9]*) set -- "$1" xtm ;;
	*_*) return 1 ;;
	eth[0-9] | eth[0-9][0-9]) set -- "$1" enet ;;
	ptm[0-9]* | atm[0-9]*) set -- "$1" xtm ;;
	*) return 1 ;;
	esac
	[ -e "$PS_SYSNET/$1/device" ] && return 1
	echo "$2"
}

# ps_kind DEV: ps_name_kind, for a netdev whose rx queues exist
ps_kind() {
	[ -d "$PS_SYSNET/$1/queues" ] || return 1
	ps_name_kind "$1"
}

# ps_selected DEV: whether DEV matches the configured selection ($PS_STATE/devices, glob patterns; empty = all)
ps_selected() {
	local p sel
	read -r sel 2>/dev/null <"$PS_STATE/devices"
	[ -z "$sel" ] && return 0
	set -f
	for p in $sel; do
		case "$1" in
		$p) set +f; return 0 ;;
		esac
	done
	set +f
	return 1
}

# ps_mask_for KIND: the stored mask (hex) for KIND, empty when it is left alone
ps_mask_for() {
	local m
	read -r m 2>/dev/null <"$PS_STATE/mask.$1"
	echo "$m"
}

# ps_apply DEV MASK: record and write MASK (hex) to every rx queue of DEV
ps_apply() {
	local dev=$1 mask=$2 q f s cur n=0
	for q in "$PS_SYSNET/$dev"/queues/rx-*; do
		f=$q/rps_cpus
		[ -f "$f" ] || continue
		read -r cur 2>/dev/null <"$f" || continue
		cur=$(echo "$cur" | tr -d ',')
		s=$PS_STATE/$dev.${q##*/}
		[ -e "$s" ] || echo "$cur $mask" >"$s"
		if echo "$mask" >"$f" 2>/dev/null; then
			n=$((n + 1))
		else
			ps_log "$dev ${q##*/}: rps_cpus $mask refused"
		fi
	done
	[ "$n" -gt 0 ]
}

# ps_restore_all: write each recorded value back where the queue still holds ours, then drop the state
ps_restore_all() {
	local s base dev qn prev ours cur f
	for s in "$PS_STATE"/*.rx-*; do
		[ -f "$s" ] || continue
		base=${s##*/}
		dev=${base%.rx-*}
		qn=rx-${base##*.rx-}
		f=$PS_SYSNET/$dev/queues/$qn/rps_cpus
		read -r prev ours 2>/dev/null <"$s"
		if [ -f "$f" ] && read -r cur 2>/dev/null <"$f"; then
			cur=$(echo "$cur" | tr -d ',')
			if [ -n "$prev" ] && [ $((0x$cur)) -eq $((0x${ours:-0})) ]; then
				echo "$prev" >"$f" 2>/dev/null || ps_log "$dev $qn: restoring rps_cpus $prev refused"
			else
				ps_log "$dev $qn: rps_cpus is $cur, not ours (${ours:-?}); left as it is"
			fi
		fi
		rm -f "$s"
	done
	rm -f "$PS_STATE/mask.enet" "$PS_STATE/mask.xtm" "$PS_STATE/devices"
	rmdir "$PS_STATE" 2>/dev/null
	return 0
}

# ps_locked CMD...: run CMD under the package's lock (flock, in every 20.3.c image); unlocked if flock is missing
ps_locked() {
	if command -v flock >/dev/null 2>&1; then
		mkdir -p "${PS_LOCKFILE%/*}"
		(
			flock 9
			"$@"
		) 9>"$PS_LOCKFILE"
	else
		"$@"
	fi
}
