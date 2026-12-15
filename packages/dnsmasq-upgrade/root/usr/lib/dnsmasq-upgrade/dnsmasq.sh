#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
#
# dnsmasq-upgrade: /etc/init.d/dnsmasq-upgrade bind-mounts this file over /usr/sbin/dnsmasq, so the stock
# /etc/init.d/dnsmasq and procd start it with the stock arguments (-C /var/etc/dnsmasq.conf.<instance> -k -x <pid>).
# It execs dnsmasq 2.93 (the pid stays the one procd started), except where the configuration needs the stock 2.83:
#   - a dns-filter or sticky-servers line (UCI dhcp.dnsrule, sticky_servers: Technicolor options 2.93 refuses);
#   - a network interface with option dnsset (netifd tags its resolv.conf servers "# dnsset:"; 2.83 keeps them for
#     the matching dns-filter rules, 2.93 would use them for every query);
#   - any configuration that 2.93's --test refuses.
# The stock init gives every dnsmasq instance enable-ubus with the same object name, "dnsmasq". 2.83 lets the
# losers run without an object; 2.93 (since 2.86) exits at startup, so the guest instance (and any instance that
# tch-gui-unhide adds for a new LAN interface) would lose DHCP and DNS. Only the owner keeps enable-ubus: the first
# dnsmasq section of /etc/config/dhcp that isn't disabled and doesn't set ubus 0 (by its real name, also for an
# anonymous section). Every other instance runs from a copy of its configuration without that line, which is what
# `uci set dhcp.<instance>.ubus=0` would generate, with no UCI change; also an instance kept on the stock 2.83, so
# that it can't take the object before the owner's 2.93 starts (2.93 would then exit). Nothing in the stock firmware
# calls or subscribes to the dnsmasq object.
# Each decision goes to syslog (dnsmasq-upgrade) and to /var/run/dnsmasq-upgrade/instance.<instance>.

NEW=${DNSMASQ_UPGRADE_NEW:-/usr/lib/dnsmasq-upgrade/dnsmasq}
STOCK=${DNSMASQ_UPGRADE_STOCK:-/rom/usr/sbin/dnsmasq}
RUN=${DNSMASQ_UPGRADE_RUN:-/var/run/dnsmasq-upgrade}

conf= prev=
for a do
	case $prev in -C|--conf-file) conf=$a ;; esac
	case $a in --conf-file=*) conf=${a#--conf-file=} ;; esac
	prev=$a
done
[ -x "$NEW" ] || exec "$STOCK" "$@"
# no configuration file (the init script's --version probe, --help, ...): 2.93 answers
[ -n "$conf" ] && [ -f "$conf" ] || exec "$NEW" "$@"

inst=${conf##*/}
case $inst in dnsmasq.conf.?*) inst=${inst#dnsmasq.conf.} ;; *) inst=default ;; esac

record() { # BINARY CONF NOTE
	mkdir -p "$RUN" 2>/dev/null
	printf 'binary=%s\nconf=%s\nnote=%s\n' "$1" "$2" "$3" >"$RUN/instance.$inst" 2>/dev/null
	logger -t dnsmasq-upgrade "instance $inst: dnsmasq $1${3:+ ($3)}" 2>/dev/null
	return 0
}

# Run CMD with the -C value $conf replaced by $use; MODE exec replaces this shell (procd keeps the pid).
with_conf() { # MODE CMD ARGS...
	mode=$1 cmd=$2
	shift 2
	prev=
	for a do
		shift
		orig=$a
		case $prev in -C|--conf-file) [ "$a" = "$conf" ] && a=$use ;; esac
		[ "$a" = "--conf-file=$conf" ] && a=--conf-file=$use
		set -- "$@" "$a"
		prev=$orig
	done
	[ "$mode" = exec ] && exec "$cmd" "$@"
	"$cmd" --test "$@" >/dev/null 2>&1
}

files=$conf
for f in $(sed -n 's/^conf-file=//p' "$conf" 2>/dev/null); do
	[ -f "$f" ] && files="$files $f"
done
resolv=$(sed -n 's/^resolv-file=//p' $files 2>/dev/null)

# The ubus owner, by the real section names (-X: the stock init names an anonymous section's instance cfgXXXXXX).
owner=$(uci -q -X show dhcp 2>/dev/null | tr -d "'" | awk -F'[.=]' '
	NF == 3 && $3 == "dnsmasq" { order[++n] = $2; next }
	$3 == "disabled" && $4 ~ /^(1|on|true|yes|enabled)$/ { off[$2] = 1 }
	$3 == "ubus" && $4 ~ /^(0|off|false|no|disabled)$/ { off[$2] = 1 }
	END { for (i = 1; i <= n; i++) if (!(order[i] in off)) { print order[i]; exit } }')
# Every other instance runs without enable-ubus, whichever binary it gets (2.83 runs fine without it).
use=$conf note=
if [ "$inst" != "$owner" ] && grep -qE '^enable-ubus(=|$)' "$conf"; then
	mkdir -p "$RUN" 2>/dev/null
	if grep -vE '^enable-ubus(=|$)' "$conf" >"$RUN/dnsmasq.conf.$inst.tmp" 2>/dev/null &&
		mv -f "$RUN/dnsmasq.conf.$inst.tmp" "$RUN/dnsmasq.conf.$inst"; then
		use=$RUN/dnsmasq.conf.$inst
		note="ubus object left to ${owner:-no instance}"
	else
		# it keeps enable-ubus: the health check reverts the attempt (binary stock-ubus)
		record stock-ubus "$conf" "could not write $RUN/dnsmasq.conf.$inst"
		exec "$STOCK" "$@"
	fi
fi

reason=
if grep -qE '^[[:space:]]*(dns-filter|sticky-servers)([[:space:]=]|$)' $files 2>/dev/null; then
	reason="dns-filter or sticky-servers in the configuration"
elif uci -q show network 2>/dev/null | grep -q '^network\.[^.]*\.dnsset='; then
	reason="an interface has option dnsset"
elif [ -n "$resolv" ] && grep -qs '# dnsset:' $resolv; then
	reason="dnsset-tagged servers in $resolv"
fi
if [ -n "$reason" ]; then
	record stock "$use" "$reason${note:+; $note}"
	with_conf exec "$STOCK" "$@"
fi

if ! with_conf test "$NEW" "$@"; then
	record stock "$use" "dnsmasq 2.93 refuses the configuration (--test)${note:+; $note}"
	with_conf exec "$STOCK" "$@"
fi
record 2.93 "$use" "$note"
with_conf exec "$NEW" "$@"
