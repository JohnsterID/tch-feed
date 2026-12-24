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
#    host route, as when the name resolves at setup. IP literal endpoints are applied as before;
#  - runtime files (the setconf file with the keys, pending endpoints, the retry's PID) are kept in
#    /var/run/wireguard-netifd (not wg's UAPI socket directory /var/run/wireguard), a directory of root's own
#    (0700) that the handler checks before use, not in the world-writable /tmp: another local user (the stock
#    nginx and dnsmasq run as non-root users) can't make the directory or put files or links in it first; the
#    retry's PID is only trusted for this interface's own retry; a generated private_key goes to uci on
#    stdin, not on a command line;
#  - the background retry is a new shell that sources this file (INCLUDE_ONLY) and gets the interface name,
#    its ifindex and nohostroute as arguments: netifd passes the interface's configuration, private_key
#    included, as an argument of the handler, and a subshell would keep it in /proc/PID/cmdline, which any
#    local user can read, for as long as a name doesn't resolve;
#  - the setup and teardown of an interface hold its lock (wireguard_lock), which the package's postinst takes
#    too when it hands a previous handler's pending peers to this handler's retry; the setup records the link it
#    made ($WG_RUN/IF.link, its ifindex), which tells the postinst a previous handler's retry serves an older one.
# The UCI schema is otherwise the upstream one: interface options private_key, listen_port, addresses,
# mtu, fwmark, ip6prefix, nohostroute, tunlink; wireguard_<interface> peer sections with public_key,
# preshared_key, allowed_ips, route_allowed_ips, endpoint_host, endpoint_port, persistent_keepalive, disabled.

WG=/usr/bin/wg
WG_RUN=/var/run/wireguard-netifd
WG_RETRY=wireguard-endpoint-retry	# the retry's $0, which its PID file is checked against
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

# Makes sure $WG_RUN is a directory of our own (not a link, nobody else's, mode 0700) before anything in it is
# read or written. /var/run is root's (0755), so this is a backstop: one that is not ours is moved aside and made again.
wireguard_rundir() {
	mkdir -m 0700 "${WG_RUN}" 2>/dev/null
	if [ -L "${WG_RUN}" ] || [ ! -d "${WG_RUN}" ] || [ ! -O "${WG_RUN}" ]; then
		logger -t wireguard -p daemon.warn "${WG_RUN} is not a directory of our own; moved aside"
		mv -f "${WG_RUN}" "${WG_RUN}.unsafe.$$" 2>/dev/null
		mkdir -m 0700 "${WG_RUN}" 2>/dev/null
		if [ -L "${WG_RUN}" ] || [ ! -d "${WG_RUN}" ] || [ ! -O "${WG_RUN}" ]; then
			logger -t wireguard -p daemon.err "cannot make ${WG_RUN} a directory of our own"
			return 1
		fi
	fi
	chmod 0700 "${WG_RUN}"
}

# Takes interface $1's lock (descriptor 7, in $WG_RUN, which wireguard_rundir checked first) for as long as this
# process runs: its setup, its teardown and the postinst's handoff of a previous handler's peers then don't write its
# pending list or retry PID at the same time. Every background process is started without it (7>&-): the retry, and
# the name lookups, which outlive a setup netifd kills. Without flock, or after $2 s (default 30; the teardown waits 3,
# inside netifd's teardown timeout), it goes on without the lock (logged).
wireguard_lock() {
	command -v flock >/dev/null 2>&1 || return 0
	command exec 7>>"${WG_RUN}/$1.lock" || return 0
	flock -w "${2:-30}" 7 || logger -t wireguard -p daemon.warn "$1: its lock was held for ${2:-30} s; going on without it"
	return 0
}

# True if PID $1 is the background endpoint retry of interface $2 (see proto_wireguard_setup).
wireguard_is_retry() {
	case "$(tr '\0' ' ' 2>/dev/null < "/proc/$1/cmdline")" in
		*" ${WG_RETRY} $2 "*) return 0 ;;
	esac
	return 1
}

# Stops a background endpoint retry of interface $1 (by the PID it recorded) and forgets its peers and its link.
wireguard_stop_retry() {
	local pidfile="${WG_RUN}/$1.retry.pid" pid
	if [ -f "${pidfile}" ]; then
		read -r pid < "${pidfile}"
		[ -n "${pid}" ] && wireguard_is_retry "${pid}" "$1" && kill "${pid}" 2>/dev/null
		rm -f "${pidfile}"
	fi
	rm -f "${WG_RUN}/$1.pending" "${WG_RUN}/$1.pending.new" "${WG_RUN}/$1.link"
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
		) 7>&- &
	done < "${wg_eps}"
	wait
}

# Runs in the background while $wg_pending lists peers: retries their names (back-off 5 s to 60 s;
# SIGURG from the iface hotplug hook retries at once) until all resolve or the link is replaced. The wake is a signal
# that is ignored by default: one that comes before the new shell has set its trap doesn't end it (the first try is then
# 5 s away); its launch sets 'now' until this function's trap does.
wireguard_retry_endpoints() {
	local config="$1" ifindex="$2" nohostroute="$3"
	local pending="${WG_RUN}/${config}.pending" pidfile="${WG_RUN}/${config}.retry.pid"
	local delay=5 now="${now:-0}" sleeper="" resolved key endpoint keepalive
	trap 'now=1; [ -n "${sleeper}" ] && kill "${sleeper}" 2>/dev/null' URG
	trap '[ -n "${sleeper}" ] && kill "${sleeper}" 2>/dev/null; exit 0' TERM
	while [ -s "${pending}" ]; do
		if [ "${now}" = 0 ]; then
			sleep "${delay}" &
			sleeper=$!
			# a wake before its PID was known: not waited for (a kill this soon may be lost on it: the child
			# still has the shell's traps; a sleep left over does nothing)
			[ "${now}" = 1 ] || wait "${sleeper}"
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
		# on stdin (a here-document is a pipe in ash), so the key never shows in a process's arguments
		uci -q batch <<-EOF
			set network.$1.private_key='${private_key}'
			commit network
		EOF
		umask "$oldmask"
	fi
	return 0
}

proto_wireguard_setup() {
	local config="$1"
	local wg_dir="${WG_RUN}"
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

	if ! wireguard_rundir; then
		proto_notify_error "${config}" NO_RUNTIME_DIR
		proto_setup_failed "${config}"
		exit 1
	fi
	wireguard_lock "${config}"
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
	cat "/sys/class/net/${config}/ifindex" > "${WG_RUN}/${config}.link" 2>/dev/null

	if [ "${mtu}" ]; then
		ip link set mtu "${mtu}" dev "${config}"
	fi

	proto_init_update "${config}" 1

	umask 077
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
		# a new shell, not a subshell: the handler's own arguments hold the private key (see the header)
		local self="$0"
		case "${self}" in /*) ;; *) self="${PWD}/${self#./}" ;; esac
		INCLUDE_ONLY=1 /bin/sh -c 'trap "now=1" URG; . "$4" && wireguard_retry_endpoints "$1" "$2" "$3"' "${WG_RETRY}" "${config}" \
			"$(cat "/sys/class/net/${config}/ifindex" 2>/dev/null)" "${nohostroute}" "${self}" \
			</dev/null >/dev/null 2>&1 7>&- &
		echo $! > "${wg_dir}/${config}.retry.pid"
	fi
}

proto_wireguard_teardown() {
	local config="$1"
	wireguard_rundir && wireguard_lock "${config}" 3 && wireguard_stop_retry "${config}"
	ip link del dev "${config}" >/dev/null 2>&1
}

[ -n "$INCLUDE_ONLY" ] || {
	add_protocol wireguard
}
