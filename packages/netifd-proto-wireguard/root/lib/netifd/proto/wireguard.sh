#!/bin/sh
# Copyright 2016-2017 Dan Luedtke <mail@danrl.com>
# Licensed to the public under the Apache License 2.0.
# SPDX-License-Identifier: Apache-2.0
#
# Modified for tch-feed (Technicolor 20.3.c, netifd 2020-03-26, BusyBox 1.31.1) by JohnsterID, 2026.
# Base: OpenWrt package/network/utils/wireguard-tools/files/wireguard.sh as of openwrt-24.10
# (last changed in 5406684087815d3f66df9d8318e15db7137148f5). Changes from that file:
#  - loads the wireguard kernel module (kmod-wireguard) before creating the link;
#  - private_key 'generate' works with the stock uci, which lacks -t (see ensure_key_is_generated);
#  - stops with MISSING_PRIVATE_KEY (and blocks restarts) instead of retrying when no key is set;
#  - fails the setup cleanly if the wireguard link can't be created;
#  - honours the openwrt-wireguard-go options that tch-gui-unhide's WireGuard extra writes:
#    enabled (0 = keep the link down), ipv6 (0 = ignore IPv6 addresses, allowed_ips and prefixes)
#    and log_level (debug = log the steps to syslog; keys are never logged);
#  - an endpoint_host that is a name doesn't hold up the interface: wg's default of 15 resolution retries
#    with back-off kept 'wg setconf' (and so ifup, e.g. at boot before WAN/DNS is up) waiting for minutes and
#    then failed the whole interface. Names are now resolved after setconf, one attempt per peer; a peer
#    whose name doesn't resolve is added without an endpoint (it can still connect in), and a background
#    retry (back-off 5 s to 60 s, woken by /etc/hotplug.d/iface/90-wireguard-endpoints when another interface
#    comes up) sets the endpoint once it resolves, then sets the interface up again so the endpoint gets its
#    host route, as when the name resolves at setup. IP literal endpoints are applied as before.
# The UCI schema is otherwise the upstream one: interface options private_key, listen_port, addresses,
# mtu, fwmark, ip6prefix, nohostroute, tunlink; wireguard_<interface> peer sections with public_key,
# preshared_key, allowed_ips, route_allowed_ips, endpoint_host, endpoint_port, persistent_keepalive, disabled.

WG=/usr/bin/wg
if [ ! -x $WG ]; then
	logger -t "wireguard" "error: missing wireguard-tools (${WG})"
	exit 0
fi

[ -n "$INCLUDE_ONLY" ] || {
	. /lib/functions.sh
	. ../netifd-proto.sh
	init_proto "$@"
}

proto_wireguard_init_config() {
	proto_config_add_string "private_key"
	proto_config_add_int "listen_port"
	proto_config_add_int "mtu"
	proto_config_add_string "fwmark"
	# netifd compares only declared options on a reload: without this one "enabled 0" left the tunnel up
	proto_config_add_boolean "enabled"
	available=1
	no_proto_task=1
}

wireguard_debug() {
	[ "${log_level}" = "debug" ] && logger -t wireguard -p daemon.debug "$*"
	return 0
}

wireguard_endpoint_is_literal() {
	case "$1" in
		*:*) return 0 ;;
		""|*[!0-9.]*) return 1 ;;
	esac
	return 0
}

# Stops a background endpoint retry of interface $1 (by the PID it recorded) and forgets its peers.
wireguard_stop_retry() {
	local pidfile="/tmp/wireguard/$1.retry.pid" pid
	if [ -f "${pidfile}" ]; then
		read -r pid < "${pidfile}"
		[ -n "${pid}" ] && grep -q wireguard.sh "/proc/${pid}/cmdline" 2>/dev/null && kill "${pid}" 2>/dev/null
		rm -f "${pidfile}"
	fi
	rm -f "/tmp/wireguard/$1.pending" "/tmp/wireguard/$1.pending.new"
}

# Applies the endpoint names deferred by proto_wireguard_setup_peer, all peers in parallel, one
# resolution attempt each. Peers whose name doesn't resolve keep no endpoint and go to $wg_pending.
wireguard_resolve_endpoints() {
	local config="$1" key endpoint keepalive
	while read -r key endpoint keepalive; do
		(
			if WG_ENDPOINT_RESOLUTION_RETRIES=0 ${WG} set "${config}" peer "${key}" endpoint "${endpoint}" \
					${keepalive:+persistent-keepalive "${keepalive}"} 2>/dev/null; then
				wireguard_debug "${config}: peer ${key} endpoint ${endpoint} resolved"
			else
				[ -n "${keepalive}" ] && ${WG} set "${config}" peer "${key}" persistent-keepalive "${keepalive}"
				echo "${key} ${endpoint} ${keepalive}" >> "${wg_pending}"
				logger -t wireguard -p daemon.warn "${config}: endpoint ${endpoint} of peer ${key} doesn't resolve now; peer added without it, retrying in the background"
			fi
		) &
	done < "${wg_eps}"
	wait
}

# Runs in the background while $wg_pending lists peers: retries their names (back-off 5 s to 60 s;
# SIGUSR1 from the iface hotplug hook retries at once) until all resolve or the link is replaced.
wireguard_retry_endpoints() {
	local config="$1" ifindex="$2" nohostroute="$3"
	local pending="/tmp/wireguard/${config}.pending" pidfile="/tmp/wireguard/${config}.retry.pid"
	local delay=5 now=0 sleeper="" resolved key endpoint keepalive
	trap 'now=1; [ -n "${sleeper}" ] && kill "${sleeper}" 2>/dev/null' USR1
	trap '[ -n "${sleeper}" ] && kill "${sleeper}" 2>/dev/null; exit 0' TERM
	while [ -s "${pending}" ]; do
		if [ "${now}" = 0 ]; then
			sleep "${delay}" &
			sleeper=$!
			wait "${sleeper}"
			sleeper=""
		fi
		now=0
		# the link is gone or was replaced by a newer setup, whose files these now are
		[ "$(cat "/sys/class/net/${config}/ifindex" 2>/dev/null)" = "${ifindex}" ] || exit 0
		resolved=0
		: > "${pending}.new"
		while read -r key endpoint keepalive; do
			# keepalive 0 first, so that setting it again below sends the first keepalive (handshake)
			if WG_ENDPOINT_RESOLUTION_RETRIES=0 ${WG} set "${config}" peer "${key}" endpoint "${endpoint}" \
					${keepalive:+persistent-keepalive 0} 2>/dev/null; then
				[ -n "${keepalive}" ] && ${WG} set "${config}" peer "${key}" persistent-keepalive "${keepalive}"
				logger -t wireguard -p daemon.notice "${config}: endpoint ${endpoint} of peer ${key} resolved"
				resolved=1
			else
				echo "${key} ${endpoint} ${keepalive}" >> "${pending}.new"
			fi
		done < "${pending}"
		mv -f "${pending}.new" "${pending}"
		if [ "${resolved}" = 1 ] && [ "${nohostroute}" != "1" ]; then
			# set the interface up again, so the handler adds the endpoint's host route
			rm -f "${pidfile}"
			logger -t wireguard -p daemon.notice "${config}: setting the interface up again for the endpoint's host route"
			ubus call network.interface down "{ \"interface\": \"${config}\" }"
			ubus call network.interface up "{ \"interface\": \"${config}\" }"
			exit 0
		fi
		[ "${delay}" -lt 60 ] && delay=$((delay * 2))
		[ "${delay}" -gt 60 ] && delay=60
	done
	rm -f "${pidfile}" "${pending}"
	exit 0
}

wireguard_load_module() {
	[ -d /sys/module/wireguard ] && return 0
	modprobe wireguard >/dev/null 2>&1
	[ -d /sys/module/wireguard ] && return 0
	logger -t wireguard -p daemon.err "cannot load the wireguard kernel module (kmod-wireguard)"
	return 1
}

proto_wireguard_setup_peer() {
	local peer_config="$1"

	local disabled
	local public_key
	local preshared_key
	local allowed_ips
	local route_allowed_ips
	local endpoint_host
	local endpoint_port
	local persistent_keepalive

	config_get_bool disabled "${peer_config}" "disabled" 0
	config_get public_key "${peer_config}" "public_key"
	config_get preshared_key "${peer_config}" "preshared_key"
	config_get allowed_ips "${peer_config}" "allowed_ips"
	config_get_bool route_allowed_ips "${peer_config}" "route_allowed_ips" 0
	config_get endpoint_host "${peer_config}" "endpoint_host"
	config_get endpoint_port "${peer_config}" "endpoint_port"
	config_get persistent_keepalive "${peer_config}" "persistent_keepalive"

	if [ "${disabled}" -eq 1 ]; then
		# skip disabled peers
		return 0
	fi

	if [ -z "$public_key" ]; then
		echo "Skipping peer config $peer_config because public key is not defined."
		return 0
	fi

	# openwrt-wireguard-go compatibility: ipv6=0 drops IPv6 allowed IPs
	if [ "${ipv6}" = "0" ]; then
		local allowed_ip kept=""
		for allowed_ip in ${allowed_ips}; do
			case "${allowed_ip}" in
				*:*) wireguard_debug "${peer_config}: ignored ${allowed_ip} (ipv6=0)" ;;
				*) append kept "${allowed_ip}" ;;
			esac
		done
		allowed_ips="${kept}"
	fi
	wireguard_debug "${peer_config}: allowed_ips=${allowed_ips} route_allowed_ips=${route_allowed_ips}"

	echo "[Peer]" >> "${wg_cfg}"
	echo "PublicKey=${public_key}" >> "${wg_cfg}"
	if [ "${preshared_key}" ]; then
		echo "PresharedKey=${preshared_key}" >> "${wg_cfg}"
	fi
	for allowed_ip in $allowed_ips; do
		echo "AllowedIPs=${allowed_ip}" >> "${wg_cfg}"
	done
	if [ "${endpoint_host}" ]; then
		case "${endpoint_host}" in
			*:*)
				endpoint="[${endpoint_host}]"
				;;
			*)
				endpoint="${endpoint_host}"
				;;
		esac
		if [ "${endpoint_port}" ]; then
			endpoint="${endpoint}:${endpoint_port}"
		else
			endpoint="${endpoint}:51820"
		fi
		if wireguard_endpoint_is_literal "${endpoint_host}"; then
			echo "Endpoint=${endpoint}" >> "${wg_cfg}"
		else
			# a name: applied after setconf with its keepalive (wireguard_resolve_endpoints)
			echo "${public_key} ${endpoint} ${persistent_keepalive}" >> "${wg_eps}"
			persistent_keepalive=""
		fi
	fi
	if [ "${persistent_keepalive}" ]; then
		echo "PersistentKeepalive=${persistent_keepalive}" >> "${wg_cfg}"
	fi

	if [ ${route_allowed_ips} -ne 0 ]; then
		for allowed_ip in ${allowed_ips}; do
			case "${allowed_ip}" in
				*:*/*)
					proto_add_ipv6_route "${allowed_ip%%/*}" "${allowed_ip##*/}"
					;;
				*.*/*)
					proto_add_ipv4_route "${allowed_ip%%/*}" "${allowed_ip##*/}"
					;;
				*:*)
					proto_add_ipv6_route "${allowed_ip%%/*}" "128"
					;;
				*.*)
					proto_add_ipv4_route "${allowed_ip%%/*}" "32"
					;;
			esac
		done
	fi
}

ensure_key_is_generated() {
	local private_key
	private_key="$(uci -q get network."$1".private_key)"

	if [ "$private_key" == "generate" ]; then
		# The stock uci has no -t (private save directory), so a commit here would also commit
		# anyone else's staged network changes. Refuse while there are any.
		if [ -n "$(uci -q changes network)" ]; then
			logger -t wireguard -p daemon.err "$1: private_key 'generate' needs uncommitted network changes committed or reverted first"
			return 1
		fi
		oldmask="$(umask)"
		umask 077
		private_key="$("${WG}" genkey)"
		uci -q set network."$1".private_key="$private_key" && \
			uci -q commit network
		umask "$oldmask"
	fi
	return 0
}

proto_wireguard_setup() {
	local config="$1"
	local wg_dir="/tmp/wireguard"
	local wg_cfg="${wg_dir}/${config}"
	local wg_eps="${wg_dir}/${config}.endpoints"
	local wg_pending="${wg_dir}/${config}.pending"

	local private_key
	local listen_port
	local mtu
	local enabled ipv6 log_level

	if ! ensure_key_is_generated "${config}"; then
		proto_notify_error "${config}" KEY_GENERATION_FAILED
		proto_block_restart "${config}"
		return 1
	fi

	config_load network
	config_get private_key "${config}" "private_key"
	config_get listen_port "${config}" "listen_port"
	config_get addresses "${config}" "addresses"
	config_get mtu "${config}" "mtu"
	config_get fwmark "${config}" "fwmark"
	config_get ip6prefix "${config}" "ip6prefix"
	config_get nohostroute "${config}" "nohostroute"
	config_get tunlink "${config}" "tunlink"
	config_get enabled "${config}" "enabled"
	config_get ipv6 "${config}" "ipv6" 1
	config_get log_level "${config}" "log_level"

	wireguard_stop_retry "${config}"
	ip link del dev "${config}" 2>/dev/null

	if [ "${enabled}" = "0" ]; then
		# as openwrt-wireguard-go: a disabled interface keeps no link
		wireguard_debug "${config}: enabled=0, not starting"
		return 0
	fi

	if [ -z "${private_key}" ]; then
		logger -t wireguard -p daemon.err "${config}: no private_key"
		proto_notify_error "${config}" MISSING_PRIVATE_KEY
		proto_block_restart "${config}"
		return 1
	fi

	if ! wireguard_load_module || ! ip link add dev "${config}" type wireguard; then
		logger -t wireguard -p daemon.err "${config}: cannot create the wireguard link"
		proto_notify_error "${config}" NO_DEVICE
		proto_setup_failed "${config}"
		exit 1
	fi

	if [ "${mtu}" ]; then
		ip link set mtu "${mtu}" dev "${config}"
	fi

	proto_init_update "${config}" 1

	umask 077
	mkdir -p "${wg_dir}"
	rm -f "${wg_eps}"
	echo "[Interface]" > "${wg_cfg}"
	echo "PrivateKey=${private_key}" >> "${wg_cfg}"
	if [ "${listen_port}" ]; then
		echo "ListenPort=${listen_port}" >> "${wg_cfg}"
	fi
	if [ "${fwmark}" ]; then
		echo "FwMark=${fwmark}" >> "${wg_cfg}"
	fi
	config_foreach proto_wireguard_setup_peer "wireguard_${config}"

	# apply configuration file
	${WG} setconf ${config} "${wg_cfg}"
	WG_RETURN=$?
	wireguard_debug "${config}: wg setconf returned ${WG_RETURN}"

	rm -f "${wg_cfg}"

	if [ ${WG_RETURN} -ne 0 ]; then
		rm -f "${wg_eps}"
		sleep 5
		proto_setup_failed "${config}"
		exit 1
	fi

	if [ -s "${wg_eps}" ]; then
		wireguard_resolve_endpoints "${config}"
	fi
	rm -f "${wg_eps}"

	for address in ${addresses}; do
		case "${address}" in
			*:*/*)
				[ "${ipv6}" = "0" ] || proto_add_ipv6_address "${address%%/*}" "${address##*/}"
				;;
			*.*/*)
				proto_add_ipv4_address "${address%%/*}" "${address##*/}"
				;;
			*:*)
				[ "${ipv6}" = "0" ] || proto_add_ipv6_address "${address%%/*}" "128"
				;;
			*.*)
				proto_add_ipv4_address "${address%%/*}" "32"
				;;
		esac
	done

	[ "${ipv6}" = "0" ] || for prefix in ${ip6prefix}; do
		proto_add_ipv6_prefix "$prefix"
	done

	# endpoint dependency
	if [ "${nohostroute}" != "1" ]; then
		wg show "${config}" endpoints | \
		sed -E 's/\[?([0-9.:a-f]+)\]?:([0-9]+)/\1 \2/' | \
		while IFS=$'\t ' read -r key address port; do
			[ -n "${port}" ] || continue
			proto_add_host_dependency "${config}" "${address}" "${tunlink}"
		done
	fi

	proto_send_update "${config}"

	if [ -s "${wg_pending}" ]; then
		wireguard_retry_endpoints "${config}" "$(cat "/sys/class/net/${config}/ifindex" 2>/dev/null)" \
			"${nohostroute}" </dev/null >/dev/null 2>&1 &
		echo $! > "${wg_dir}/${config}.retry.pid"
	fi
}

proto_wireguard_teardown() {
	local config="$1"
	wireguard_stop_retry "${config}"
	ip link del dev "${config}" >/dev/null 2>&1
}

[ -n "$INCLUDE_ONLY" ] || {
	add_protocol wireguard
}
