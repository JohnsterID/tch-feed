#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# /usr/lib/wl-sta-uplink/uplink.sh apply|remove -- keep network.wlsta and its wan zone entry in step with
# /etc/config/wl-sta-uplink, then start or stop the service.
#
# Device-side POSIX sh for the stock BusyBox ash. `wl-sta-uplink apply` runs `apply`; the package's prerm runs
# `remove`.
#
# wl-sta-uplink.main.uplink:
#   backup  (default) network.wlsta: proto static on wlsta0 (ipaddr, netmask, gateway, dns from the service's
#           config), auto 0 (run.sh brings it up once the supplicant runs), force_link 0 (the stock netifd
#           defaults static interfaces to force_link 1, which would apply the address, the default route and the
#           DNS server before association and keep them through link loss; with 0 they follow the carrier the
#           module sets), metric and dns_metric 'metric' (20: after wan's 1 and ppp's 10, so household DNS keeps
#           using the wired WAN's resolvers while it is up), ipv6 0, listed in the wan zone
#           (masquerade, input policy of that zone). Without a zone the AP side reaches the router only on
#           connections the router opened, and the LAN cannot use the uplink. Enabled: present. Disabled:
#           removed, so the network and firewall configs are the stock ones again.
#   manual  network.wlsta and the zone are left alone.
#
# The address is checked first: plain IPv4, a contiguous netmask, the gateway inside that subnet, no overlap
# with a static subnet of another network interface (the router would answer ARP for it on that network), and
# neither the address nor the gateway on a network the router reaches directly now (a link route of another
# device, such as a wired WAN on DHCP: the service refuses every start then). With a keepalive (the default), a
# gateway or keepalive_host is required (uplink 'manual': network.wlsta's gateway counts too), as the service
# requires at its start. A refused configuration changes nothing and leaves the service as it was.
#
# 'enabled' takes the init script's boolean values (1/yes/on/true/enabled; anything else is 0).
# Only differences are written; network and firewall are reloaded only when they changed.
#
# apply also clears the service's failure count (its backoff), so a corrected configuration starts at once. Before it
# enables anything it runs the service's own configuration checks (run.sh check), so a configuration the service
# would refuse at every start is refused here instead.
#
# Environment (test overrides): WLSU_PATH, WLSU_UCI (uci), WLSU_INITD (/etc/init.d), WLSU_UBUS (ubus), WLSU_RUN,
# WLSU_RUNSH (/usr/lib/wl-sta-uplink/run.sh)

PATH=${WLSU_PATH:-/usr/sbin:/usr/bin:/sbin:/bin}
export PATH
UCI=${WLSU_UCI:-uci}
INITD=${WLSU_INITD:-/etc/init.d}
UBUS=${WLSU_UBUS:-ubus}
RUN=${WLSU_RUN:-/var/run/wl-sta-uplink}
RUNSH=${WLSU_RUNSH:-/usr/lib/wl-sta-uplink/run.sh}
NETIF=wlsta
DEV=wlsta0

log() {
	logger -t wl-sta-uplink "$*"
	echo "wl-sta-uplink: $*"
}

get() {
	v=$($UCI -q get "wl-sta-uplink.main.$1" 2>/dev/null) || v=$2
	echo "$v"
}

# 'enabled' as the init script's config_get_bool reads it
enabled_on() {
	case "$(get enabled 0)" in 1|on|true|yes|enabled) return 0 ;; esac
	return 1
}

# dotted-quad IPv4, 0-255 without leading zeros (ash would read 010 as octal and 08 as an error)
is_v4() {
	echo "$1" | grep -q -E '^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$'
}

# a contiguous netmask, not /32 or /31 (a /32 has no gateway inside)
is_mask() {
	is_v4 "$1" || return 1
	seen0=0
	for o in $(echo "$1" | tr . ' '); do
		case $o in
			255) [ $seen0 = 0 ] || return 1 ;;
			0) seen0=1 ;;
			254|252|248|240|224|192|128) [ $seen0 = 0 ] || return 1; seen0=1 ;;
			*) return 1 ;;
		esac
	done
	case "$1" in 255.255.255.255|255.255.255.254) return 1 ;; esac
	return 0
}

# same_net A MASKA B MASKB: do the two subnets overlap (compared under the shorter mask)
same_net() {
	set -- $(echo "$1 $2 $3 $4" | tr . ' ')
	i=1
	while [ $i -le 4 ]; do
		eval "o1=\${$i}; m1=\${$((i + 4))}; o2=\${$((i + 8))}; m2=\${$((i + 12))}"
		m=$((m1 & m2))
		[ $((o1 & m)) = $((o2 & m)) ] || return 1
		i=$((i + 1))
	done
	return 0
}

# the first link route of another device than the uplink's whose network holds IPv4 address $1 ("NET dev DEV"),
# or nothing (the same check as run.sh's before each start)
direct_route() {
	ip -4 route show scope link 2>/dev/null | awk -v a="$1" -v own="$DEV" '
		function n(s,  p) { split(s, p, "."); return ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4] }
		$1 ~ /^[0-9.]+\/[0-9]+$/ {
			split($1, q, "/"); b = 2 ^ (32 - q[2]); dev = ""
			for (i = 2; i < NF; i++) if ($i == "dev") dev = $(i + 1)
			if (dev != own && int(n(a) / b) == int(n(q[1]) / b)) { print $1 " dev " dev; exit }
		}'
}

# the keepalive needs a target, as run.sh requires at the start: keepalive_host, else the gateway, else (uplink
# 'manual') network.wlsta's gateway
check_keepalive() {
	ka=$(get keepalive 20)
	kah=$(get keepalive_host)
	if [ -n "$kah" ]; then
		is_v4 "$kah" || { why="keepalive_host '$kah' refused: plain IPv4"; return 1; }
	fi
	[ "$ka" = 0 ] && return 0
	[ -n "$kah" ] || [ -n "$(get gateway)" ] || [ -n "$($UCI -q get "network.$NETIF.gateway")" ] ||
		{ why="keepalive $ka needs a gateway or keepalive_host (or keepalive 0)"; return 1; }
	return 0
}

# the anonymous zone section named wan, or nothing
wan_zone() {
	i=0
	while $UCI -q get "firewall.@zone[$i]" >/dev/null 2>&1; do
		if [ "$($UCI -q get "firewall.@zone[$i].name")" = wan ]; then
			echo "@zone[$i]"
			return 0
		fi
		i=$((i + 1))
	done
	return 1
}

net_changed=0
fw_changed=0

net_set() {
	[ "$($UCI -q get "network.$NETIF.$1")" = "$2" ] && return 0
	$UCI set "network.$NETIF.$1=$2" && net_changed=1
}

net_del() {
	$UCI -q get "network.$NETIF.$1" >/dev/null 2>&1 || return 0
	$UCI delete "network.$NETIF.$1" && net_changed=1
}

zone_has() {
	for n in $($UCI -q get "firewall.$1.network"); do
		[ "$n" = "$NETIF" ] && return 0
	done
	return 1
}

# check the address settings (sets ipaddr ... metric for ensure); sets why and returns 1 if refused
check() {
	ipaddr=$(get ipaddr)
	netmask=$(get netmask 255.255.255.0)
	gateway=$(get gateway)
	dns=$(get dns)
	metric=$(get metric 20)
	is_v4 "$ipaddr" || { why="ipaddr '$ipaddr' refused: plain IPv4"; return 1; }
	is_mask "$netmask" || { why="netmask '$netmask' refused: a contiguous IPv4 netmask, /30 or wider"; return 1; }
	if [ -n "$gateway" ]; then
		is_v4 "$gateway" || { why="gateway '$gateway' refused: plain IPv4"; return 1; }
		same_net "$ipaddr" "$netmask" "$gateway" "$netmask" ||
			{ why="gateway $gateway is not in $ipaddr/$netmask"; return 1; }
		[ "$gateway" != "$ipaddr" ] || { why="gateway is the uplink's own address"; return 1; }
	fi
	for d in $dns; do
		is_v4 "$d" || { why="dns '$d' refused: plain IPv4"; return 1; }
	done
	case "$metric" in ''|*[!0-9]*) why="metric '$metric' refused: a number"; return 1 ;; esac
	for s in $($UCI -q show network | sed -n "s/^network\.\([^.=]*\)=interface\$/\1/p"); do
		[ "$s" = "$NETIF" ] && continue
		a=$($UCI -q get "network.$s.ipaddr") || continue
		mk=$($UCI -q get "network.$s.netmask") || mk=255.255.255.0
		a=${a%%/*}
		is_v4 "$a" && is_mask "$mk" || continue
		same_net "$ipaddr" "$netmask" "$a" "$mk" &&
			{ why="$ipaddr/$netmask overlaps network.$s ($a/$mk)"; return 1; }
	done
	for a in $gateway $ipaddr; do
		hit=$(direct_route "$a")
		[ -z "$hit" ] || { why="$a is on a network the router reaches directly ($hit): the uplink's subnet must differ from the LAN's and the wired WAN's"; return 1; }
	done
	return 0
}

# the wan zone must exist and its network must be a list: an 'option network' string with spaces would become one
# list item, and fw3 would drop the others
zone_ok() {
	zone=$(wan_zone) || { why="no firewall zone named wan: $NETIF not added to a zone"; return 1; }
	v=$($UCI -q show "firewall.$zone.network" | sed 's/^[^=]*=//')
	case "$v" in
		*"' '"*) ;;
		*" "*) why="firewall.$zone.network is one string ($v): make it a list first; $NETIF not added"; return 1 ;;
	esac
	return 0
}

ensure() {
	if [ "$($UCI -q get "network.$NETIF")" != interface ]; then
		$UCI set "network.$NETIF=interface" && net_changed=1
	fi
	net_set proto static
	net_set ifname "$DEV"
	net_set auto 0
	net_set force_link 0
	net_set ipv6 0
	net_set ipaddr "$ipaddr"
	net_set netmask "$netmask"
	net_set metric "$metric"
	net_set dns_metric "$metric"
	if [ -n "$gateway" ]; then net_set gateway "$gateway"; else net_del gateway; fi
	if [ "$($UCI -q get "network.$NETIF.dns")" != "$(echo $dns)" ]; then
		net_del dns
		for d in $dns; do
			$UCI add_list "network.$NETIF.dns=$d" && net_changed=1
		done
	fi
	if ! zone_has "$zone"; then
		$UCI add_list "firewall.$zone.network=$NETIF" && fw_changed=1
	fi
	return 0
}

drop() {
	if $UCI -q get "network.$NETIF" >/dev/null 2>&1; then
		$UCI delete "network.$NETIF" && net_changed=1
	fi
	if zone=$(wan_zone) && zone_has "$zone"; then
		$UCI del_list "firewall.$zone.network=$NETIF" && fw_changed=1
	fi
}

commit_reload() {
	if [ "$net_changed" = 1 ]; then
		$UCI commit network && $UBUS call network reload >/dev/null 2>&1
		log "network.$NETIF updated"
	fi
	if [ "$fw_changed" = 1 ]; then
		$UCI commit firewall && "$INITD/firewall" reload >/dev/null 2>&1
		log "wan zone updated"
	fi
}

service_stop() {
	[ -x "$INITD/wl-sta-uplink" ] || return 0
	"$INITD/wl-sta-uplink" stop >/dev/null 2>&1
	"$INITD/wl-sta-uplink" disable >/dev/null 2>&1
}

apply() {
	uplink=$(get uplink backup)
	case "$uplink" in backup|manual) ;; *) log "uplink '$uplink' refused: backup or manual"; return 1 ;; esac
	if enabled_on; then
		check_keepalive || { log "not applied: $why"; return 1; }
		why=$(sh "$RUNSH" check 2>/dev/null) || { log "not applied: ${why:-the service's configuration check failed}"; return 1; }
		if [ "$uplink" = backup ]; then
			check && zone_ok || { log "not applied: $why"; return 1; }
			ensure
			commit_reload
		fi
		rm -f "$RUN/fails"
		"$INITD/wl-sta-uplink" enable >/dev/null 2>&1
		"$INITD/wl-sta-uplink" restart >/dev/null 2>&1
		log "enabled (uplink $uplink)"
	else
		service_stop
		[ "$uplink" = backup ] && { drop; commit_reload; }
		log "disabled"
	fi
	return 0
}

case "$1" in
	apply) apply ;;
	remove) service_stop; [ "$(get uplink backup)" = backup ] && { drop; commit_reload; }; exit 0 ;;
	*) echo "usage: $0 apply | remove" >&2; exit 64 ;;
esac
