#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# /usr/lib/wl-sta-uplink/flows.sh ACTION INTERFACE [DEVICE] -- move established flows off the Wi-Fi uplink when
# it stops being the default route. Run by /etc/hotplug.d/iface/25-wl-sta-uplink for netifd's ifup and ifdown
# events.
#
# Device-side POSIX sh for the stock BusyBox ash. netifd moves the IPv4 default route between wan (metric 1) and
# wlsta (metric 20) by itself, but on these kernels a route change invalidates no flow-cache entry: learnt flows,
# Runner flows included, keep their old egress until they idle out.
#   ifdown of a wan-zone interface: `fcctl flush --if <its device>` (every flow through that netdev, and its
#       Runner entry). The kernel's masquerade notifiers already drop the NAT entries of an address that goes away.
#   ifup of a wan-zone interface with an IPv4 default route of a lower metric than wlsta's, while wlsta is up
#       (failback): flush wlsta's device and delete the conntrack entries NATed to wlsta's address
#       (`conntrack -D -n`). Otherwise those flows keep half-working on the Wi-Fi uplink while they stay in the
#       flow cache, and once evicted leave the wired uplink with the Wi-Fi uplink's address.
# Only while wl-sta-uplink manages network.wlsta (enabled, uplink 'backup'); otherwise it does nothing.
#
# A device that is gone is skipped: the service's teardown flushes wlsta0 before its rmmod removes it, and the
# ifdown event of network.wlsta arrives after that.
#
# Environment (test overrides): WLSU_PATH, WLSU_UCI (uci), WLSU_UBUS (ubus), WLSU_FCCTL (/usr/bin/fcctl),
# WLSU_CONNTRACK (/usr/sbin/conntrack), WLSU_SYS (/sys/class/net)

PATH=${WLSU_PATH:-/usr/sbin:/usr/bin:/sbin:/bin}
export PATH
UCI=${WLSU_UCI:-uci}
UBUS=${WLSU_UBUS:-ubus}
FCCTL=${WLSU_FCCTL:-/usr/bin/fcctl}
CONNTRACK=${WLSU_CONNTRACK:-/usr/sbin/conntrack}
SYS=${WLSU_SYS:-/sys/class/net}
NETIF=wlsta

log() {
	logger -t wl-sta-uplink "$*"
}

get() {
	v=$($UCI -q get "wl-sta-uplink.main.$1" 2>/dev/null) || v=$2
	echo "$v"
}

# is $1 listed in the firewall zone named wan?
in_wan_zone() {
	i=0
	while $UCI -q get "firewall.@zone[$i]" >/dev/null 2>&1; do
		if [ "$($UCI -q get "firewall.@zone[$i].name")" = wan ]; then
			for n in $($UCI -q get "firewall.@zone[$i].network"); do
				[ "$n" = "$1" ] && return 0
			done
			return 1
		fi
		i=$((i + 1))
	done
	return 1
}

field() {
	jsonfilter -s "$1" -e "$2" 2>/dev/null
}

flush_dev() {
	[ -x "$FCCTL" ] || return 0
	if "$FCCTL" flush --if "$1" >/dev/null 2>&1; then
		log "flows via $1 flushed ($2)"
	else
		log "fcctl flush --if $1 failed ($2)"
	fi
}

action=$1
iface=$2
dev=$3
# 'enabled' as the init script's config_get_bool reads it
case "$(get enabled 0)" in 1|on|true|yes|enabled) ;; *) exit 0 ;; esac
[ "$(get uplink backup)" = backup ] || exit 0
[ -n "$iface" ] && in_wan_zone "$iface" || exit 0

case "$action" in
	ifdown)
		[ -n "$dev" ] || dev=$($UCI -q get "network.$iface.ifname")
		case "$dev" in
			""|@*|*" "*) exit 0 ;;
		esac
		[ -e "$SYS/$dev" ] || exit 0
		flush_dev "$dev" "$iface down"
		;;
	ifup)
		[ "$iface" = "$NETIF" ] && exit 0
		s=$($UBUS call "network.interface.$iface" status 2>/dev/null)
		[ -n "$(field "$s" "@.route[@.target='0.0.0.0'].nexthop")" ] || exit 0
		w=$($UBUS call "network.interface.$NETIF" status 2>/dev/null)
		[ "$(field "$w" '@.up')" = true ] || exit 0
		m=$(field "$s" '@.metric')
		wm=$(field "$w" '@.metric')
		[ "${m:-0}" -lt "${wm:-20}" ] 2>/dev/null || exit 0
		wdev=$(field "$w" '@.l3_device')
		[ -n "$wdev" ] && flush_dev "$wdev" "$iface up, $NETIF no longer the default"
		wip=$(field "$w" "@['ipv4-address'][0].address")
		if [ -n "$wip" ] && [ -x "$CONNTRACK" ]; then
			n=$("$CONNTRACK" -D -n "$wip" 2>&1 >/dev/null | sed -n 's/.*: \([0-9]*\) flow entries.*/\1/p')
			log "${n:-0} conntrack entries NATed to $NETIF's address deleted ($iface up)"
		fi
		;;
esac
exit 0
