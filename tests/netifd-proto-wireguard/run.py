#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Offline test of the wireguard netifd protocol handler under the stock 20.3.c userland.

Runs the handler the way netifd does (`cd /lib/netifd/proto; ./wireguard.sh wireguard setup <iface> <json> <ifname>`)
inside bubblewrap, with the stock root filesystem mounted read-only, so the shell is the stock BusyBox 1.31.1 ash
(ARM, run by qemu-arm through the host binfmt handler with the F flag), and /lib/functions.sh, netifd-proto.sh,
jshn and uci are the stock ones. `ip`, `wg`, `ubus`, `modprobe`/`insmod` and `logger` are stubs that record their
arguments (`ubus` records the JSON netifd would receive); nothing touches the host network or kernel.

Usage: run.py --rootfs ROOTFS --handler wireguard.sh [--upstream upstream-wireguard.sh] --out OUTDIR
With --upstream (OpenWrt's file, e.g. openwrt-24.10 package/network/utils/wireguard-tools/files/wireguard.sh),
each comparable case also runs upstream's handler and the two recordings are diffed.
Keys below are throwaway test keys generated for these fixtures; they protect nothing.
"""
import argparse, difflib, json, os, re, shutil, subprocess, sys, tempfile

HOOK = None

K = {  # private, public
    "if":  ("ECGSgDh/HIa8X5lbjuU247a1o20bI8C469qQ7tzr82U=", "Ia6oSs/OZdw9cYnWRecUyfsb7L3tgJUGtcpFnJhM+Ug="),
    "p1":  ("IEDb/juSrnKb+/KmM0v91Ahc0CfDyd+oFDYEGY9dzW8=", "GEu67R+f/B7DckdTOLbBHDvpf5PbAgj6z1p0vW2C9mg="),
    "p2":  ("QFC19r2ksrb/i3KX44YS08yRvNLpXuv3RONhw1dZ3kg=", "kpQt1FzkDQ8P7IkamlnH0cJ0gP4wMyRPJvuvuH/k/Qw="),
    # public keys only (the endpoint cases need more peers)
    "p3":  (None, "sQ1RnpNc84jlp79bDZkDad7A/qUwuCyLj4GiPNrF3Wk="),
    "p4":  (None, "rrsy6WaKXpQEjiDTn08EmF0wYMeaY5wp1mdXiN4A8Ek="),
    "p5":  (None, "ovebf5jHd2mLOMiWtB3dvIIxV2YDk7wEzO7+DLX+lgM="),
    "p6":  (None, "0zQEkVpOAb2Fs/HrCeM2iPzoBvbK9iCwgoDrbsJ3RBM="),
}
PSK = "qk5WT3U2U7eGFXGLn1+VrXXNzRzzrEHwIqPoqzVXB/0="
GENKEY = "YF0gJtRbtj5eCgqJJ9Y0NUXF7mqf0cZEFLzBdg6mWXk="

STUB_LOG = 'echo "$(basename "$0") $*" >> /tmp/rec.log\n'
STUBS = {
    "ip": "#!/bin/sh\n" + 'echo "ip $*" >> /tmp/rec.log\n' + r'''
# routes: /tmp/.routes lists the addresses that have a host route (as netifd's host dependency adds one:
# "ADDR via 192.168.0.1 dev eth4 proto static metric 1"); `ip [-4|-6] route show [table all] [exact] ADDR[/LEN]`
case " $* " in *" route show "*|*" route list "*)
	for a; do l=$a; done; l=${l%/*}
	grep -qxF -- "$l" /tmp/.routes 2>/dev/null && echo "$l via 192.168.0.1 dev eth4 proto static metric 1"
	exit 0 ;;
esac
case "$1 $2" in
"link add")
	[ -e /tmp/.fail-link-add ] && { echo "RTNETLINK answers: Operation not supported" >&2; exit 2; }
	[ -e "/tmp/.link-$4" ] && { echo "RTNETLINK answers: File exists" >&2; exit 2; }
	: > "/tmp/.link-$4"
	n=$(($(cat /tmp/.ifindex 2>/dev/null || echo 10) + 1)); echo $n > /tmp/.ifindex
	mkdir -p "/sys/class/net/$4"; echo $n > "/sys/class/net/$4/ifindex" ;;
"link del")
	[ -e "/tmp/.link-$4" ] || { echo "Cannot find device \"$4\"" >&2; exit 1; }
	rm -rf "/tmp/.link-$4" "/tmp/.wgconf-$4" "/tmp/.wgstate-$4" "/sys/class/net/$4" ;;
esac
exit 0
''',
    "kmodloader": "#!/bin/sh\n" + STUB_LOG + r'''
case "$(basename "$0")" in
modprobe|insmod)
	[ -e /tmp/.fail-modprobe ] && exit 1
	mkdir -p /sys/module/wireguard ;;
esac
exit 0
''',
    # (MODE=instcut: the installer is cut once its first 'down' has reached netifd: the postinst killed, its process
    # group hung up, as when opkg's terminal goes, or a session through this very tunnel)
    "ubus": "#!/bin/sh\n" + STUB_LOG + r'''# netifd's interfaces (wg0 a wireguard one, but after a reload that dropped it: /tmp/.netifd-nowg0)
# (MODE=scanlate, herelate: a reload just after the first dump answered: wg0 made a static interface, its link deleted)
if [ "$2 $3" = "network.interface dump" ] && [ -f /tmp/.latereload ]; then
	rm -f /tmp/.latereload
	echo '{"interface":[{"interface":"lan","up":true,"proto":"static"},{"interface":"wg0","up":true,"proto":"wireguard"}]}'
	uci set network.wg0.proto=static; uci commit network; : > /tmp/.netifd-wg0static; rm -rf /sys/class/net/wg0 /tmp/.link-wg0
	echo "--- a reload just after that dump: wg0 made a static interface (link deleted)" >> /tmp/rec.log
	exit 0
fi
if [ "$2 $3" = "network.interface dump" ]; then
	# (MODE=dumpfail: netifd can't be asked, as while it restarts)
	[ -f /tmp/.dump-fail ] && { echo "Command failed: Request timed out" >&2; exit 7; }
	if [ -f /tmp/.netifd-wg0static ]; then echo '{"interface":[{"interface":"lan","up":true,"proto":"static"},{"interface":"wg0","up":true,"proto":"static"}]}'
	elif [ -f /tmp/.netifd-nowg0 ]; then echo '{"interface":[{"interface":"lan","up":true,"proto":"static"}]}'
	else echo '{"interface":[{"interface":"lan","up":true,"proto":"static"},{"interface":"wg0","up":true,"proto":"wireguard"}]}'; fi
	exit 0
fi
# (MODE=wakegap, midlong: a previous retry's own 'down' (/tmp/.slowdown, written by it, holding the seconds netifd takes
# to answer): netifd's teardown deletes the link at once, its answer comes late)
if [ -f /tmp/.slowdown ] && [ "$2 $3" = "network.interface down" ]; then
	s=$(cat /tmp/.slowdown); rm -f /tmp/.slowdown; rm -rf /sys/class/net/wg0 /tmp/.link-wg0
	echo "--- netifd took the retry's own down: wg0 torn down, its answer in $s s" >> /tmp/rec.log
	: > /tmp/.indown; sleep "$s"
fi
# (MODE=downgap: the operator's ifdown reaches netifd just after the restart's 'down', before its 'up')
if [ -f /tmp/.downgap ] && [ "$2 $3" = "network.interface down" ]; then
	rm -f /tmp/.downgap; echo "--- the operator's ifdown (between the restart's down and up)" >> /tmp/rec.log
	echo 'ubus call network.interface down { "interface": "wg0" } (the operator)' >> /tmp/rec.log
fi
if [ -f /tmp/.instcut ] && [ "$2 $3" = "network.interface down" ]; then
	rm -f /tmp/.instcut; pi=""
	for s in /proc/[0-9]*; do case "$(tr '\0' ' ' < $s/cmdline 2>/dev/null)" in *"sh /tmp/postinst ") pi=${s#/proc/} ;; esac; done
	if [ -n "$pi" ]; then
		echo "--- the installer was cut after its down" >> /tmp/rec.log
		# its process group hung up member by member (in the sandbox it is group 1, and 'kill -HUP -1' would reach all)
		g=$(cut -d' ' -f5 /proc/$pi/stat); kill -9 $pi
		for s in /proc/[0-9]*; do [ "$(cut -d' ' -f5 $s/stat 2>/dev/null)" = "$g" ] && kill -HUP ${s#/proc/} 2>/dev/null; done
	fi
fi
# /tmp/.fail-down, /tmp/.fail-up: netifd doesn't take the request (holding "once": this one only); after a 'down' it
# took, the link is gone
if [ "$2" = network.interface ]; then case "$3" in down|up) if [ -f "/tmp/.fail-$3" ]; then
	[ "$(cat "/tmp/.fail-$3")" = once ] && rm -f "/tmp/.fail-$3"; echo "--- netifd didn't take the $3" >> /tmp/rec.log
	[ "$3" = up ] && [ ! -f /tmp/.fail-down ] && rm -rf /sys/class/net/wg0 /tmp/.link-wg0
	exit 7
fi ;; esac; fi
exit 0
''',
    "logger": "#!/bin/sh\n" + STUB_LOG + "exit 0\n",
    # pgrep (BusyBox's): MODE=wakegap (/tmp/.pgrep-wake holding the previous retry's PID): at the postinst's third look
    # for a sleep (-f: two looks of asleep, then the one just before the stop) the answer is taken, then the retry is
    # woken (its sleep ended) and the answer given only once the retry is in its own 'down' (up to 5 s): as when the
    # postinst isn't scheduled between that look and the stop until then
    "pgrep": "#!/bin/sh\n" + r'''if [ -f /tmp/.pgrep-wake ]; then case " $* " in *" -f "*)
	n=$(($(cat /tmp/.pgrep-n 2>/dev/null || echo 0) + 1)); echo $n > /tmp/.pgrep-n
	if [ "$n" = 3 ]; then
		o=$(/bin/busybox pgrep "$@"); r=$?; rp=$(cat /tmp/.pgrep-wake); rm -f /tmp/.pgrep-wake
		echo "--- the postinst's last look: $([ -n "$o" ] && echo asleep || echo "not asleep"); the retry woken" >> /tmp/rec.log
		for c in $(/bin/busybox pgrep -P "$rp"); do kill "$c"; done
		k=0; while [ ! -f /tmp/.indown ] && [ $k -lt 5 ]; do sleep 1; k=$((k + 1)); done
		echo "--- $([ -f /tmp/.indown ] && echo "the retry is in its own down" || echo "the retry didn't reach its down in 5 s") as that look's answer is given" >> /tmp/rec.log
		[ -n "$o" ] && echo "$o"; exit $r
	fi ;; esac; fi
# MODE=stopcut, stopcut2 (/tmp/.pgrep-cut): the installer is cut (the postinst killed) at that third look, the retry held
if [ -f /tmp/.pgrep-cut ]; then case " $* " in *" -f "*)
	n=$(($(cat /tmp/.pgrep-n 2>/dev/null || echo 0) + 1)); echo $n > /tmp/.pgrep-n
	if [ "$n" = 3 ]; then rm -f /tmp/.pgrep-cut
		for s in /proc/[0-9]*; do case "$(tr '\0' ' ' < $s/cmdline 2>/dev/null)" in *"sh /tmp/postinst ")
			pp=$(sed -n 's/^PPid:[[:space:]]*//p' $s/status)
			case "$(tr '\0' ' ' < /proc/$pp/cmdline 2>/dev/null)" in *"sh /tmp/postinst ") ;; *) pi=${s#/proc/} ;; esac ;; esac; done
		echo "--- the installer was cut at its last look (the retry held)" >> /tmp/rec.log; kill -9 $pi; exit 1
	fi ;; esac; fi
exec /bin/busybox pgrep "$@"
''',
    # readlink (BusyBox's): MODE=secondcut (/tmp/.rlcut): the installer is cut at its first look at a process's stdout
    # (its scan by command line, after the handoff), as for shortcut
    "readlink": "#!/bin/sh\n" + r'''if [ -f /tmp/.rlcut ]; then case "$1" in /proc/*/fd/1)
	rm -f /tmp/.rlcut; pi=""
	for s in /proc/[0-9]*; do case "$(tr '\0' ' ' < $s/cmdline 2>/dev/null)" in *"sh /tmp/postinst ")
		pp=$(sed -n 's/^PPid:[[:space:]]*//p' $s/status)
		case "$(tr '\0' ' ' < /proc/$pp/cmdline 2>/dev/null)" in *"sh /tmp/postinst ") ;; *) pi=${s#/proc/} ;; esac ;; esac; done
	if [ -n "$pi" ]; then
		echo "--- the installer was cut at its scan by command line" >> /tmp/rec.log
		g=$(cut -d' ' -f5 /proc/$pi/stat); kill -9 $pi
		for s in /proc/[0-9]*; do [ "${s#/proc/}" != $$ ] && [ "$(cut -d' ' -f5 $s/stat 2>/dev/null)" = "$g" ] && kill -HUP ${s#/proc/} 2>/dev/null; done
		exit 1
	fi ;; esac; fi
exec /bin/busybox readlink "$@"
''',
    # start-stop-daemon (BusyBox's, ahead of it on PATH): MODE=succrace: as the postinst launches its restart of wg0,
    # netifd sets wg0 up again under this handler first (/tmp/.succrace holds the setup's command), a successor link
    # MODE=replay (/tmp/.ssdcut): the installer is cut just after it launched its restart (its worker goes on alone)
    "start-stop-daemon": "#!/bin/sh\n" + r'''if [ -f /tmp/.ssdcut ]; then case " $* " in *" wg-postinst-restart "*)
	rm -f /tmp/.ssdcut; /bin/busybox start-stop-daemon "$@"; r=$?; pi=$PPID
	echo "--- the installer was cut after it launched its restart" >> /tmp/rec.log
	g=$(cut -d' ' -f5 /proc/$pi/stat); kill -9 $pi
	for s in /proc/[0-9]*; do [ "${s#/proc/}" != $$ ] && [ "$(cut -d' ' -f5 $s/stat 2>/dev/null)" = "$g" ] && kill -HUP ${s#/proc/} 2>/dev/null; done
	exit $r ;; esac; fi
# MODE=keepdown, shortdown (/tmp/.ssddown): the operator takes wg0 down (ifdown: netifd's teardown deletes the link) after
# the postinst has decided to set it up again, before the restart's worker looks at the link
if [ -f /tmp/.ssddown ]; then case " $* " in *" wg-postinst-restart "*)
	rm -f /tmp/.ssddown; echo "--- the operator's ifdown (before the restart's worker)" >> /tmp/rec.log
	ubus call network.interface down '{ "interface": "wg0" }'; rm -rf /sys/class/net/wg0 /tmp/.link-wg0 /tmp/.wgstate-wg0 ;; esac; fi
# MODE=holdnopid (round 26): the hold's watcher starts, but no PID file is written for it (as when start-stop-daemon -m
# can't write one on a full tmpfs): its -m left out
if [ -f /tmp/.hnopid ]; then case " $* " in *" wg-postinst-hold "*)
	for a; do shift; [ "$a" = -m ] || set -- "$@" "$a"; done
	echo "--- the hold's watcher started without its PID file" >> /tmp/rec.log ;; esac; fi
# MODE=holdspoof (round 26): as holdnostart, and an unrelated process carries the watcher's arguments (its directory
# too), reparented to init as the watcher would be; it writes no PID file there
if [ -f /tmp/.hspoof ]; then case " $* " in *" wg-postinst-hold "*)
	rm -f /tmp/.hspoof; while [ "$#" -gt 0 ] && [ "$1" != -c ]; do shift; done; shift 2
	( sh -c 'sleep 30; :' "$@" </dev/null >/dev/null 2>&1 & )
	echo "--- the hold's watcher answered for, never started; an unrelated process with its arguments: $*" >> /tmp/rec.log; exit 0 ;; esac; fi
# MODE=holdnostart (round 25): start-stop-daemon answers 0 for the hold's watcher, which never starts (as when its fork
# or exec fails after the answer: -b answers before its daemon has started)
if [ -f /tmp/.hnostart ]; then case " $* " in *" wg-postinst-hold "*)
	rm -f /tmp/.hnostart; echo "--- the hold's watcher answered for, never started" >> /tmp/rec.log; exit 0 ;; esac; fi
# MODE=handnostart (round 25): start-stop-daemon answers 0 for the handover's retry, which never starts
if [ -f /tmp/.nostart ]; then case " $* " in *" wireguard-endpoint-retry "*)
	rm -f /tmp/.nostart; echo "--- the handover retry answered for, never started" >> /tmp/rec.log; exit 0 ;; esac; fi
# MODE=exitnow (round 25, third independent review): the handover's retry ends at once after its exec (its script replaced by 'exit 0')
if [ -f /tmp/.exitnow ]; then case " $* " in *" wireguard-endpoint-retry "*)
	rm -f /tmp/.exitnow; n=0; for a; do shift; if [ "$n" = 1 ]; then set -- "$@" 'exit 0'; n=0; else set -- "$@" "$a"; fi; [ "$a" = -c ] && n=1; done
	echo "--- the handover retry ends at once after its exec" >> /tmp/rec.log ;; esac; fi
if [ -f /tmp/.nostart ]; then case " $* " in *" wireguard-endpoint-retry "*)
	rm -f /tmp/.nostart; echo "--- the handover retry answered for, never started" >> /tmp/rec.log; exit 0 ;; esac; fi
if [ -f /tmp/.succrace ]; then case " $* " in *" wg-postinst-restart "*)
	mv /tmp/.succrace /tmp/.succrace.run; ( cd /lib/netifd/proto && sh /tmp/.succrace.run >/dev/null 2>&1 7>&- )
	echo "--- successor set up: ifindex $(cat /sys/class/net/wg0/ifindex 2>/dev/null)" >> /tmp/rec.log ;; esac; fi
exec /bin/busybox start-stop-daemon "$@"
''',
    # wg keeps per-link state in /tmp/.wgstate-IF ("key endpoint keepalive", "-" for none). Endpoint names
    # resolve through /tmp/.resolve ("name address" lines); any other name fails as wg does when DNS doesn't
    # answer: after STALL s with wg's default retries (it stands for 15 retries with back-off, 155 s in the
    # qemu run), after LOOKUP s with WG_ENDPOINT_RESOLUTION_RETRIES=0 (one resolver timeout, about 5 s).
    "wg": "#!/bin/sh\n" + 'echo "wg $*$(case "$1" in set|setconf) echo " [retries=${WG_ENDPOINT_RESOLUTION_RETRIES-default}]";; esac)" >> /tmp/rec.log\n' + r'''
STALL=4; LOOKUP=$(cat /tmp/.lookup 2>/dev/null || echo 1)
resolve() {
	case "$1" in \[*) echo "$1"; return 0 ;; esac
	h=${1%:*}; p=${1##*:}
	case "$h" in *[!0-9.]*) ;; *) echo "$1"; return 0 ;; esac
	a=$(awk -v h="$h" '$1 == h { print $2; exit }' /tmp/.resolve 2>/dev/null)
	if [ -n "$a" ]; then
		case "$a" in *:*) echo "[$a]:$p" ;; *) echo "$a:$p" ;; esac
		return 0
	fi
	if [ "${WG_ENDPOINT_RESOLUTION_RETRIES-15}" = 0 ]; then sleep $LOOKUP; else sleep $STALL; fi
	echo "Try again: \`$1'" >&2
	return 1
}
lock() { while ! mkdir /tmp/.wglock 2>/dev/null; do :; done; }
unlock() { rmdir /tmp/.wglock; }
# (MODE=shortcut: the installer is cut at its first look at wg0's endpoints, after it stopped the previous
# retry: the postinst killed, its process group hung up, as for instcut)
if [ -f /tmp/.wgcut ] && [ "$1 $2 $3" = "show wg0 endpoints" ]; then
	rm -f /tmp/.wgcut; pi=""
	# the postinst itself, not one of its subshells (the same command line): the one whose parent isn't the postinst
	for s in /proc/[0-9]*; do case "$(tr '\0' ' ' < $s/cmdline 2>/dev/null)" in *"sh /tmp/postinst ")
		pp=$(sed -n 's/^PPid:[[:space:]]*//p' $s/status)
		case "$(tr '\0' ' ' < /proc/$pp/cmdline 2>/dev/null)" in *"sh /tmp/postinst ") ;; *) pi=${s#/proc/} ;; esac ;; esac; done
	if [ -n "$pi" ]; then
		echo "--- the installer was cut at its look at wg0's endpoints" >> /tmp/rec.log
		g=$(cut -d' ' -f5 /proc/$pi/stat); kill -9 $pi
		for s in /proc/[0-9]*; do [ "${s#/proc/}" != $$ ] && [ "$(cut -d' ' -f5 $s/stat 2>/dev/null)" = "$g" ] && kill -HUP ${s#/proc/} 2>/dev/null; done
		exit 1
	fi
fi
case "$1" in
genkey) echo "''' + GENKEY + r'''" ;;
setconf)
	echo "  mode $(ls -ln "$3" | cut -c1-10)" >> /tmp/rec.log
	sed 's/^/  | /' "$3" >> /tmp/rec.log
	[ -e "/tmp/.link-$2" ] || { echo "Unable to modify interface: No such device" >&2; exit 1; }
	k="$(sed -n 's/^PrivateKey=//p' "$3")"
	[ ${#k} -eq 44 ] || { echo "Key is not the correct length or format: \`$k'" >&2; exit 1; }
	awk -F= '
		/^\[Peer\]/ { if (pk != "") print pk, ep, ka; pk = ""; ep = "-"; ka = "-" }
		/^PublicKey=/ { pk = substr($0, 11) }
		/^Endpoint=/ { ep = substr($0, 10) }
		/^PersistentKeepalive=/ { ka = substr($0, 21) }
		END { if (pk != "") print pk, ep, ka }' "$3" > "/tmp/.wgparse-$2"
	: > "/tmp/.wgnew-$2"
	while read -r pk ep ka; do
		if [ "$ep" != - ]; then ep=$(resolve "$ep") || { echo "Configuration parsing error" >&2; exit 1; }; fi
		echo "$pk $ep $ka" >> "/tmp/.wgnew-$2"
	done < "/tmp/.wgparse-$2"
	lock; mv "/tmp/.wgnew-$2" "/tmp/.wgstate-$2"; unlock
	cp "$3" "/tmp/.wgconf-$2" ;;
set)
	[ -e "/tmp/.link-$2" ] || { echo "Unable to modify interface: No such device" >&2; exit 1; }
	i=$2; shift 2
	[ "$1" = peer ] || exit 0
	pk=$2; shift 2; ep=""; ka=""
	while [ $# -gt 0 ]; do
		case "$1" in endpoint) ep=$2; shift 2 ;; persistent-keepalive) ka=$2; shift 2 ;; *) shift ;; esac
	done
	if [ -n "$ep" ]; then ep=$(resolve "$ep") || { echo "Configuration parsing error" >&2; exit 1; }; fi
	# (/tmp/.wg-ka-fail: a 'wg set' of a keepalive alone fails, as for want of memory)
	[ -z "$ep" ] && [ -n "$ka" ] && [ -f /tmp/.wg-ka-fail ] && { echo "Unable to modify interface: Out of memory" >&2; exit 1; }
	# (MODE=keeprace, /tmp/.karace: before the postinst's 'wg set' of P1's keepalive alone takes effect, the operator
	# changes it in the configuration and sets wg0 up again: the hook, once, without the caller's descriptors 3-9)
	if [ -z "$ep" ] && [ "$pk $ka" = "P1 25" ] && [ -f /tmp/.karace ]; then
		mv /tmp/.karace /tmp/.karace.run; sh /tmp/.karace.run 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-
		[ -e "/tmp/.link-$i" ] || { echo "Unable to modify interface: No such device" >&2; exit 1; }
	fi
	lock
	awk -v pk="$pk" -v ep="$ep" -v ka="$ka" '$1 == pk { if (ep != "") $2 = ep; if (ka != "") $3 = ka } { print }' \
		"/tmp/.wgstate-$i" > "/tmp/.wgset-$i" && mv "/tmp/.wgset-$i" "/tmp/.wgstate-$i"
	unlock ;;
show)
	# (/tmp/.wg-show-fail: the query fails, as for want of memory; holding "once": this one only)
	if [ "$3" = endpoints ] && [ -f /tmp/.wg-show-fail ]; then
		[ "$(cat /tmp/.wg-show-fail)" = once ] && rm -f /tmp/.wg-show-fail
		echo "Unable to access interface: Out of memory" >&2; exit 1
	fi
	[ "$3" = endpoints ] && [ -e "/tmp/.wgstate-$2" ] && awk '{ print $1 "\t" ($2 == "-" ? "(none)" : $2) }' "/tmp/.wgstate-$2"
	[ "$3" = persistent-keepalive ] && [ -f /tmp/.wg-ka-show-fail ] && { echo "Unable to access interface: Out of memory" >&2; exit 1; }
	[ "$3" = persistent-keepalive ] && [ -e "/tmp/.wgstate-$2" ] && awk '{ print $1 "\t" ($3 == "-" || $3 == "0" ? "off" : $3) }' "/tmp/.wgstate-$2" ;;
esac
exit 0
''',
}


def uci(sections):
    out = []
    for kind, name, opts in sections:
        out.append(f"config {kind}" + (f" '{name}'" if name else ""))
        for k, v in opts.items():
            for item in (v if isinstance(v, list) else [v]):
                out.append(f"\t{'list' if isinstance(v, list) else 'option'} {k} '{item}'")
        out.append("")
    return "\n".join(out) + "\n"


LAN = ("interface", "lan", {"ifname": "eth0", "proto": "static", "ipaddr": "192.168.0.1", "netmask": "255.255.255.0"})


def wg0(**o):
    base = {"proto": "wireguard", "private_key": K["if"][0], "listen_port": "51820"}
    base.update(o)
    return ("interface", "wg0", {k: v for k, v in base.items() if v is not None})


def peer(name, **o):
    return ("wireguard_wg0", name, o)


NAMEPEER = peer("remote", public_key=K["p1"][1], allowed_ips=["10.99.0.2/32"], route_allowed_ips="1",
                endpoint_host="vpn.example.net", endpoint_port="51820", persistent_keepalive="25")

# Runs the setup the way netifd does, times it, then the case's "after" steps in the same sandbox (so a
# background endpoint retry keeps running). $1 is the interface JSON.
DRIVER = r'''
mark() { echo "--- $* (+$(awk -v t0="$T0" '{ printf "%.1f", $1 - t0 }' /proc/uptime) s)" >> /tmp/rec.log; }
snap() {
	{ echo "--- state:"; sed 's/^/  wg /' /tmp/.wgstate-wg0 2>/dev/null
	  for f in /var/run/wireguard-netifd/wg0.pending /var/run/wireguard-netifd/wg0.retry.pid; do [ -e "$f" ] && sed "s|^|  ${f##*/}: |" "$f"; done
	  p=$(cat /var/run/wireguard-netifd/wg0.retry.pid 2>/dev/null); [ -n "$p" ] && [ -d "/proc/$p" ] && echo "  retry running" &&
	  case "$(tr '\0' ' ' < /proc/$p/cmdline)" in *private_key*) echo "  retry argv: has the interface config" ;;
	    *" wireguard-endpoint-retry wg0 "*) echo "  retry argv: name, ifindex, nohostroute" ;; esac
	  [ -d /sys/class/net/wg0 ] && echo "  link ifindex $(cat /sys/class/net/wg0/ifindex)"; } >> /tmp/rec.log
}
waitfor() { local n=$1; shift; while [ $n -gt 0 ]; do eval "$*" && return 0; sleep 1; n=$((n - 1)); done
	echo "--- waitfor timed out: $*" >> /tmp/rec.log; return 1; }
T0=$(cut -d' ' -f1 /proc/uptime)
BEFORE
./wireguard.sh wireguard setup wg0 "$1" wg0
rc=$?
awk -v t0="$T0" -v rc=$rc '{ printf "%d %.2f\n", rc, $1 - t0 }' /proc/uptime > /tmp/.setup-time
'''


CASES = [
    # name, UCI sections, comparable with upstream, flags
    ("two-peers", [LAN, wg0(addresses=["10.99.0.1/24", "fd00:99::1/64"], mtu="1420", fwmark="0x51"),
                   peer("remote", public_key=K["p1"][1], preshared_key=PSK, allowed_ips=["10.99.0.2/32", "198.51.100.0/24"],
                        route_allowed_ips="1", endpoint_host="198.51.100.91", endpoint_port="51820",
                        persistent_keepalive="25"),
                   peer("phone", public_key=K["p2"][1], allowed_ips=["10.99.0.3"], route_allowed_ips="0")],
     True, {}),
    ("one-peer-route-0", [LAN, wg0(addresses=["10.99.0.1/24"]),
                          peer("remote", public_key=K["p1"][1], allowed_ips=["0.0.0.0/0"], route_allowed_ips="0",
                               endpoint_host="vpn.example.net")],
     True, {"resolve": {"vpn.example.net": "203.0.113.5"}}),
    ("ipv6", [LAN, wg0(addresses=["10.99.0.1/24", "fd00:99::1/64", "fd00:98::1"], ip6prefix=["fd00:97::/48"]),
              peer("v6", public_key=K["p1"][1], allowed_ips=["::/0", "fd00:99::2/128", "fd00:96::5", "10.99.0.2/32"],
                   route_allowed_ips="1", endpoint_host="2001:db8::91", endpoint_port="51821")],
     True, {}),
    ("disabled-and-keyless-peers", [LAN, wg0(addresses=["10.99.0.1/24"]),
                                    peer("off", public_key=K["p1"][1], allowed_ips=["10.99.0.2/32"], disabled="1",
                                         route_allowed_ips="1"),
                                    peer("nokey", allowed_ips=["10.99.0.4/32"], route_allowed_ips="1"),
                                    peer("ok", public_key=K["p2"][1], allowed_ips=["10.99.0.3/32"], route_allowed_ips="1")],
     True, {}),
    ("generate-key", [LAN, wg0(private_key="generate", addresses=["10.99.0.1/24"]),
                      peer("remote", public_key=K["p1"][1], allowed_ips=["10.99.0.2/32"])],
     True, {}),
    ("generate-key-pending-changes", [LAN, wg0(private_key="generate", addresses=["10.99.0.1/24"]),
                                      peer("remote", public_key=K["p1"][1], allowed_ips=["10.99.0.2/32"])],
     True, {"pending": "network.lan.proto='dhcp'\n"}),
    ("nohostroute", [LAN, wg0(addresses=["10.99.0.1/24"], nohostroute="1"),
                     peer("remote", public_key=K["p1"][1], allowed_ips=["10.99.0.2/32"], endpoint_host="198.51.100.91")],
     True, {}),
    ("missing-key", [LAN, wg0(private_key=None, addresses=["10.99.0.1/24"]),
                     peer("remote", public_key=K["p1"][1], allowed_ips=["10.99.0.2/32"])],
     True, {}),
    ("module-not-loaded", [LAN, wg0(addresses=["10.99.0.1/24"]),
                           peer("remote", public_key=K["p1"][1], allowed_ips=["10.99.0.2/32"])],
     False, {"module": False}),
    ("module-load-fails", [LAN, wg0(addresses=["10.99.0.1/24"]),
                           peer("remote", public_key=K["p1"][1], allowed_ips=["10.99.0.2/32"])],
     False, {"module": False, "fail_modprobe": True}),
    ("gui-style-ipv6-0-debug", [LAN, wg0(addresses=["172.23.1.1/24", "fd12:3456:789a:2301::1/120"], enabled="1",
                                         ipv6="0", log_level="debug"),
                                peer("phone", public_key=K["p2"][1], allowed_ips=["172.23.1.2/32", "fd12:3456:789a:2301::2/128"],
                                     route_allowed_ips="1", wan_access="1", lan_access="1")],
     False, {}),
    ("gui-style-enabled-0", [LAN, wg0(addresses=["172.23.1.1/24"], enabled="0"),
                             peer("phone", public_key=K["p2"][1], allowed_ips=["172.23.1.2/32"])],
     False, {}),
    # endpoint names (an unresolvable name used to hold 'wg setconf' for about 155 s)
    ("name-resolvable", [LAN, wg0(addresses=["10.99.0.1/24"]), NAMEPEER],
     True, {"resolve": {"vpn.example.net": "203.0.113.5"}}),
    ("name-unresolvable", [LAN, wg0(addresses=["10.99.0.1/24"]), NAMEPEER,
                           peer("phone", public_key=K["p2"][1], allowed_ips=["10.99.0.3/32"], route_allowed_ips="1")],
     True, {"after": "sleep 1; snap"}),
    ("name-resolves-later", [LAN, wg0(addresses=["10.99.0.1/24"]), NAMEPEER],
     False, {"after": "snap; mark resolvable; echo 'vpn.example.net 203.0.113.5' > /tmp/.resolve; "
                      "waitfor 12 'grep -q \"network.interface up\" /tmp/rec.log'; snap; mark done"}),
    ("name-resolves-later-nohostroute", [LAN, wg0(addresses=["10.99.0.1/24"], nohostroute="1"), NAMEPEER],
     False, {"after": "mark resolvable; echo 'vpn.example.net 203.0.113.5' > /tmp/.resolve; "
                      "waitfor 12 '! [ -e /var/run/wireguard-netifd/wg0.retry.pid ]'; snap; mark done"}),
    ("name-hotplug-wake", [LAN, wg0(addresses=["10.99.0.1/24"]), NAMEPEER],
     False, {"after": "mark resolvable; echo 'vpn.example.net 203.0.113.5' > /tmp/.resolve; "
                      "ACTION=ifup INTERFACE=wg0 sh /tmp/hook; ACTION=ifdown INTERFACE=wan sh /tmp/hook; sleep 1; "
                      "mark hotplug-wan; ACTION=ifup INTERFACE=wan sh /tmp/hook; "
                      "waitfor 12 'grep -q \"network.interface up\" /tmp/rec.log'; mark done"}),
    # another interface comes up just after the setup started the retry: the hook's wake comes while the new shell still
    # reads the handler (the handler, read by the retry, runs the hook there itself), before the retry's own trap: it
    # neither ends the retry nor waits for the end of its first sleep (20 s here)
    ("name-wake-at-launch", [LAN, wg0(addresses=["10.99.0.1/24"]), NAMEPEER],
     False, {"patch": [("local delay=5 ", "local delay=20 "),
                       ("WG=/usr/bin/wg\n", 'WG=/usr/bin/wg\nif [ "$0" = wireguard-endpoint-retry ] && [ -f /tmp/.wakenow ]; then\n'
                        "\trm -f /tmp/.wakenow; echo 'vpn.example.net 203.0.113.5' > /tmp/.resolve; while [ ! -s /var/run/wireguard-netifd/wg0.retry.pid ]; do :; done\n"
                        "\tACTION=ifup INTERFACE=wan sh /tmp/hook; echo '--- woken while it starts' >> /tmp/rec.log\nfi\n")],
             "before": ": > /tmp/.wakenow",
             "after": "waitfor 12 'grep -q \"network.interface up\" /tmp/rec.log'; mark done"}),
    # the wake comes just after the retry started its sleep, before it knows the sleep's PID (what the trap does then, set
    # at once; its kill does nothing: this soon it is mostly lost, on a DJA0231 18 times of 20, on a child that hasn't
    # yet reset the shell's traps): the retry, its first sleep 20 s here, doesn't wait for the end of that sleep
    ("name-wake-before-sleep", [LAN, wg0(addresses=["10.99.0.1/24"]), NAMEPEER],
     False, {"patch": [("local delay=5 ", "local delay=20 woken=0 "),
                       ('sleep "${delay}" &\n', "[ ${woken} = 1 ] || { echo 'vpn.example.net 203.0.113.5' > /tmp/.resolve; "
                        "echo '--- woken before its sleep is known' >> /tmp/rec.log; }\n"
                        '\t\t\tsleep "${delay}" &\n\t\t\t[ ${woken} = 1 ] || { woken=1; now=1; kill() { :; }; }\n')],
             "after": "waitfor 12 'grep -q \"network.interface up\" /tmp/rec.log'; mark done"}),
    ("name-link-replaced", [LAN, wg0(addresses=["10.99.0.1/24"]), NAMEPEER],
     False, {"after": "p=$(cat /var/run/wireguard-netifd/wg0.retry.pid); echo 99 > /sys/class/net/wg0/ifindex; "
                      "echo 'other pending' > /var/run/wireguard-netifd/wg0.pending; "
                      "echo 'vpn.example.net 203.0.113.5' > /tmp/.resolve; ACTION=ifup INTERFACE=wan sh /tmp/hook; sleep 2; snap; "
                      "[ -d /proc/$p ] && echo '--- old retry still running' >> /tmp/rec.log"}),
    ("name-teardown-stops-retry", [LAN, wg0(addresses=["10.99.0.1/24"]), NAMEPEER],
     False, {"after": "snap; mark teardown; ./wireguard.sh wireguard teardown wg0 \"$1\" wg0; sleep 1; snap"}),
    ("names-mixed", [LAN, wg0(addresses=["10.99.0.1/24", "fd00:99::1/64"]),
                     peer("v4lit", public_key=K["p1"][1], allowed_ips=["10.99.0.2/32"], endpoint_host="198.51.100.91",
                          endpoint_port="51820", persistent_keepalive="25"),
                     peer("v6lit", public_key=K["p2"][1], allowed_ips=["10.99.0.3/32"], endpoint_host="2001:db8::91",
                          endpoint_port="51821"),
                     peer("v6name", public_key=K["p3"][1], allowed_ips=["10.99.0.4/32"], endpoint_host="v6.example.net",
                          persistent_keepalive="15"),
                     peer("bad1", public_key=K["p4"][1], allowed_ips=["10.99.0.5/32"], endpoint_host="bad1.example.net",
                          endpoint_port="51900", persistent_keepalive="25"),
                     peer("bad2", public_key=K["p5"][1], allowed_ips=["10.99.0.6/32"], endpoint_host="bad2.example.net"),
                     peer("dialin", public_key=K["p6"][1], allowed_ips=["10.99.0.7/32"], persistent_keepalive="25")],
     True, {"resolve": {"v6.example.net": "2001:db8::7"},
            "after": "sleep 1; snap; mark resolvable; echo 'bad2.example.net 198.51.100.9' >> /tmp/.resolve; "
                     "ACTION=ifup INTERFACE=wan sh /tmp/hook; waitfor 12 'grep -q \"network.interface up\" /tmp/rec.log'; "
                     "snap; mark done"}),
    # Another local user's plants (the stock nginx and dnsmasq run as non-root users). A link in place of the runtime
    # directory (at both the old /tmp/wireguard and /var/run/wireguard-netifd) to a directory holding a 0666 file under the
    # key file's name, kept open: the handler moves the link aside, writes the keys only into a directory of its own,
    # and nothing can be read through the open file.
    ("rundir-link-planted", [LAN, wg0(addresses=["10.99.0.1/24"]), peer("p", public_key=K["p1"][1],
                                                                        preshared_key=PSK, allowed_ips=["10.99.0.2/32"])],
     False, {"before": "mkdir -p /tmp/evil && chmod 0777 /tmp/evil && : > /tmp/evil/wg0 && chmod 0666 /tmp/evil/wg0 && "
                       "ln -s /tmp/evil /var/run/wireguard-netifd && ln -s /tmp/evil /tmp/wireguard && exec 9< /tmp/evil/wg0",
             "after": "{ echo \"--- leaked: $(grep -c 'PrivateKey\\|PresharedKey' <&9)\"; "
                      "echo \"--- rundir: $([ -L /var/run/wireguard-netifd ] && echo link || echo dir) $(ls -ldn /var/run/wireguard-netifd | cut -c1-10)\"; "
                      "ls -d /var/run/wireguard-netifd.unsafe.* >/dev/null 2>&1 && echo '--- moved aside'; } >> /tmp/rec.log"}),
    # A retry PID file naming another interface's retry: the setup of wg0 leaves that process alone.
    ("retry-pid-other-interface", [LAN, wg0(addresses=["10.99.0.1/24"]), NAMEPEER],
     False, {"before": "sh -c 'sleep 30; :' wireguard-endpoint-retry wg1 7 0 /lib/netifd/proto/wireguard.sh "
                       "</dev/null >/dev/null 2>&1 & echo $! > /tmp/.other; "
                       "for d in /var/run/wireguard-netifd /tmp/wireguard; do mkdir -m 0700 $d; cp /tmp/.other $d/wg0.retry.pid; done",
             "after": "o=$(cat /tmp/.other); [ -n \"$o\" ] && [ -d /proc/$o ] && echo '--- other handler alive' >> /tmp/rec.log; "
                      "kill $o 2>/dev/null; snap"}),
    # netifd aborts a setup that is resolving a name (SIGTERM to the handler shell, as proto-shell does on a teardown
    # during setup), then runs the teardown, which it kills after 5 s: the name lookups the setup left behind must not
    # hold the interface's lock (independent review of round 7)
    ("teardown-after-aborted-setup", [LAN, wg0(addresses=["10.99.0.1/24"]), NAMEPEER],
     False, {"before": "echo 8 > /tmp/.lookup; echo '0 0' > /tmp/.setup-time; "
                       "./wireguard.sh wireguard setup wg0 \"$1\" wg0 & s=$!; sleep 2; mark abort-setup; kill -TERM $s; "
                       "sleep 1; kill -KILL $s 2>/dev/null; mark teardown; "
                       "timeout -s KILL 5 ./wireguard.sh wireguard teardown wg0 \"$1\" wg0; echo \"--- teardown rc=$?\" >> /tmp/rec.log; "
                       "[ -e /tmp/.link-wg0 ] && echo '--- link still present after the teardown' >> /tmp/rec.log; "
                       "ps w | grep -v grep | grep -q 'wg set' && echo '--- a lookup still runs' >> /tmp/rec.log; snap; exit 0"}),
]


def run_handler(rootfs, handler, usrbin, case, workdir):
    name, sections, _, flags = case
    tmp, sysd, etc, netifd = (os.path.join(workdir, d) for d in ("tmp", "sys", "etc-config", "netifd"))
    for d in (tmp, sysd, etc):
        os.makedirs(d)
    os.makedirs(os.path.join(tmp, "run"))  # /var/run (/var -> tmp in the stock root), made at boot on the router
    if flags.get("module", True):
        os.makedirs(os.path.join(sysd, "module", "wireguard"))
    if flags.get("fail_modprobe"):
        open(os.path.join(tmp, ".fail-modprobe"), "w").close()
    if flags.get("resolve"):
        with open(os.path.join(tmp, ".resolve"), "w") as f:
            f.writelines(f"{n} {a}\n" for n, a in flags["resolve"].items())
    shutil.copy(HOOK, os.path.join(tmp, "hook"))
    if flags.get("pending"):  # someone else's staged, uncommitted change
        os.makedirs(os.path.join(tmp, ".uci"))
        open(os.path.join(tmp, ".uci", "network"), "w").write(flags["pending"])
    shutil.copytree(os.path.join(rootfs, "lib/netifd"), netifd, symlinks=True)
    shutil.copy(handler, os.path.join(netifd, "proto", "wireguard.sh"))
    if flags.get("patch"):  # a case's own change of the handler's copy
        t = open(os.path.join(netifd, "proto", "wireguard.sh")).read()
        for old, new in flags["patch"]:
            assert t.count(old) == 1, old
            t = t.replace(old, new)
        open(os.path.join(netifd, "proto", "wireguard.sh"), "w").write(t)
    os.chmod(os.path.join(netifd, "proto", "wireguard.sh"), 0o755)
    with open(os.path.join(etc, "network"), "w") as f:
        f.write(uci(sections))
    stubs = os.path.join(workdir, "stubs")
    os.makedirs(stubs)
    for n in ("ip", "kmodloader", "ubus"):
        p = os.path.join(stubs, n)
        open(p, "w").write(STUBS[n])
        os.chmod(p, 0o755)
    iface = next(o for k, n, o in sections if n == "wg0")
    data = json.dumps({k: (int(v) if k in ("listen_port", "mtu") else v)
                       for k, v in iface.items() if k in ("private_key", "listen_port", "mtu", "fwmark")},
                      separators=(",", ":"))
    base = ["bwrap", "--unshare-all", "--uid", "0", "--gid", "0", "--die-with-parent", "--new-session",
            "--ro-bind", rootfs, "/", "--proc", "/proc", "--dev", "/dev",
            "--ro-bind", usrbin, "/usr/bin", "--ro-bind", netifd, "/lib/netifd",
            "--bind", etc, "/etc/config", "--bind", tmp, "/tmp", "--bind", sysd, "/sys",
            "--ro-bind", os.path.join(stubs, "ip"), "/usr/libexec/ip-full",
            "--ro-bind", os.path.join(stubs, "ubus"), "/bin/ubus",
            "--ro-bind", os.path.join(stubs, "kmodloader"), "/sbin/kmodloader",
            "--chdir", "/lib/netifd/proto", "--clearenv",
            "--setenv", "PATH", "/usr/sbin:/usr/bin:/sbin:/bin", "--"]
    steps = {}
    log = os.path.join(tmp, "rec.log")
    driver = DRIVER.replace("BEFORE", flags.get("before", "")) + flags.get("after", "") + "\nexit $rc\n"
    for step, argv in (("dump", ["./wireguard.sh", "", "dump"]),
                       ("setup", ["/bin/sh", "-c", driver, "sh", data]),
                       ("teardown", ["./wireguard.sh", "wireguard", "teardown", "wg0", data, "wg0"])):
        if os.path.exists(log):
            os.remove(log)
        p = subprocess.run(base + argv, capture_output=True, text=True, timeout=180)
        rec = open(log).read().splitlines() if os.path.exists(log) else []
        steps[step] = {"rc": p.returncode, "stdout": p.stdout.strip().splitlines(),
                       "stderr": p.stderr.strip().splitlines(), "recorded": rec}
        if step == "setup":
            rc_t = open(os.path.join(tmp, ".setup-time")).read().split()
            steps[step]["handler_rc"], steps[step]["elapsed"] = int(rc_t[0]), float(rc_t[1])
            # the setconf file: upstream's /tmp/wireguard/wg0, this handler's /var/run/wireguard-netifd/wg0
            steps[step]["leftover_wg_cfg"] = any(os.path.exists(os.path.join(tmp, *p, "wg0"))
                                                 for p in (("wireguard",), ("run", "wireguard-netifd")))
            steps[step]["link_present_after"] = os.path.exists(os.path.join(tmp, ".link-wg0"))
    steps["teardown"]["link_present_after"] = os.path.exists(os.path.join(tmp, ".link-wg0"))
    steps["network_after"] = open(os.path.join(etc, "network")).read().splitlines()
    return steps


def flat(steps):
    lines = []
    for s in ("dump", "setup", "teardown"):
        st = steps[s]
        lines.append(f"## {s} rc={st['rc']}")
        lines += ["  stdout: " + l for l in st["stdout"]]
        lines += ["  stderr: " + l for l in st["stderr"]]
        # upstream keeps its runtime files in /tmp/wireguard, this handler in /var/run/wireguard-netifd
        lines += [l.replace("/var/run/wireguard-netifd", "/tmp/wireguard") for l in st["recorded"]]
        for k in ("leftover_wg_cfg", "link_present_after"):
            if k in st:
                lines.append(f"  {k}={st[k]}")
    lines.append("## /etc/config/network after: private_key " +
                 " ".join(l.split("'")[1] for l in steps["network_after"] if "private_key" in l) +
                 ", lan proto " + " ".join(l.split("'")[1] for l in steps["network_after"] if "option proto 'static'" in l
                                           or "option proto 'dhcp'" in l))
    return lines


def netifd_view(steps):
    """What netifd sees from the setup (the ubus calls before any "after" step) and the handler's exit status."""
    rec = steps["setup"]["recorded"]
    rec = rec[:next((i for i, l in enumerate(rec) if l.startswith("--- ")), len(rec))]
    return [f"rc={steps['setup']['handler_rc']}"] + [l for l in rec if l.startswith("ubus ")]


def state(rec, nth=-1):
    """Peer lines ("key endpoint keepalive") of the nth "--- state:" snapshot, plus its other lines."""
    snaps, cur = [], None
    for l in rec:
        if l == "--- state:":
            cur = []
            snaps.append(cur)
        elif cur is not None and l.startswith("  "):
            cur.append(l.strip())
        else:
            cur = None
    return snaps[nth] if snaps else []


def host_deps(rec):
    return sorted(m.group(1) for l in rec if "notify_proto" in l for m in [re.search(r'"host": "([^"]+)"', l)] if m)


def mark_time(rec, name):
    return next((float(l.split("(+")[1].split(" s")[0]) for l in rec if l.startswith(f"--- {name} ")), None)


def checks(name, e, limit=2.5):
    """Expected behaviour of the endpoint-name cases (and that literal cases stay as upstream)."""
    o = e["ours"]["setup"]
    rec, up = o["recorded"], e.get("upstream", {}).get("setup")
    p1, p2, p4, p5 = K["p1"][1], K["p2"][1], K["p4"][1], K["p5"][1]
    c = []
    # what netifd compares on "network reload": a switched-off interface has to count as changed
    c.append(("handler declares enabled", any('[ "enabled", 7 ]' in l for l in e["ours"]["dump"]["stdout"])))
    if name in ("two-peers", "ipv6", "nohostroute", "disabled-and-keyless-peers"):
        c.append(("IP literals: identical to upstream", e.get("identical_to_upstream", True)))
    if name in ("name-resolvable", "one-peer-route-0"):
        c.append(("netifd sees the same as with upstream", netifd_view(e["ours"]) == netifd_view(e["upstream"]) if up else True))
        c.append(("host dependency on the resolved address", host_deps(rec) == ["203.0.113.5"]))
        c.append(("no background retry", not any("retry.pid" in l for l in rec)))
    if name == "name-resolvable":
        c.append(("endpoint and keepalive in one wg set", any(l.startswith(f"wg set wg0 peer {p1} endpoint vpn.example.net:51820 "
                                                                          "persistent-keepalive 25 [retries=0]") for l in rec)))
    if name.startswith("name-") and name != "name-resolvable" or name == "names-mixed":
        c.append(("setup succeeds", o["handler_rc"] == 0))
        # against the case whose name resolves at once, so that the host's speed under qemu doesn't count
        c.append((f"setup quick (one 1 s lookup per name, in parallel: < {limit:.1f} s here)", o["elapsed"] < limit))
        c.append(("interface sent up (proto_send_update)", any("notify_proto" in l and '"action": 0' in l for l in rec)))
        c.append(("no name resolved with wg's default retries",
                  not any(re.search(r"endpoint [a-z].*\[retries=default\]", l) or re.match(r"  \| Endpoint=[a-z]", l) for l in rec)))
    if name == "name-unresolvable":
        st = state(rec)
        c.append(("peer present without endpoint, keepalive applied", f"wg {p1} - 25" in st))
        c.append(("other peer unaffected", f"wg {p2} - -" in st))
        c.append(("pending lists the peer", f"wg0.pending: {p1} vpn.example.net:51820 25" in st))
        c.append(("background retry running", "retry running" in st))
        c.append(("the retry's command line has no interface config (private_key), only its own arguments",
                  "retry argv: name, ifindex, nohostroute" in st))
        c.append(("no host dependency", host_deps(rec) == []))
        if up:
            c.append(("upstream: setup fails", up["handler_rc"] != 0))
            c.append(("upstream: setconf waits with default retries (stall)", up["elapsed"] >= 4 + 5))
    if name == "name-resolves-later":
        st0, st1 = state(rec, 0), state(rec, -1)
        t = mark_time(rec, "done") - mark_time(rec, "resolvable")
        c.append(("before: no endpoint", f"wg {p1} - 25" in st0))
        c.append(("probe sets endpoint with keepalive 0, then keepalive 25",
                  any(l.startswith(f"wg set wg0 peer {p1} endpoint vpn.example.net:51820 persistent-keepalive 0 [retries=0]") for l in rec)
                  and any(l.startswith(f"wg set wg0 peer {p1} persistent-keepalive 25") for l in rec)))
        c.append(("then the interface is set up again (ubus down, up)",
                  [l.split()[3] for l in rec if re.match(r"ubus call network.interface (down|up) ", l)] == ["down", "up"]))
        c.append((f"resolved by the first retry (~5 s; took {t:.1f} s)", 3 <= t <= 8))
        c.append(("retry exited and cleaned up", "retry running" not in st1 and not any("pending" in l or "retry.pid" in l for l in st1)))
    if name == "name-resolves-later-nohostroute":
        st = state(rec)
        c.append(("endpoint set, keepalive restored", f"wg {p1} 203.0.113.5:51820 25" in st))
        c.append(("no interface restart", not any(re.match(r"ubus call network.interface (down|up) ", l) for l in rec)))
        c.append(("retry exited and cleaned up", "retry running" not in st and not any("pending" in l for l in st)))
    if name == "name-hotplug-wake":
        t = mark_time(rec, "done") - mark_time(rec, "hotplug-wan")
        c.append((f"wan ifup wakes the retry at once (< 3 s, before the 5 s timer; took {t:.1f} s)", t < 3))
        before = rec[:next(i for i, l in enumerate(rec) if l.startswith("--- hotplug-wan"))]
        c.append(("ifup of wg0 itself and ifdown of wan don't wake it", not any(l.startswith("wg set") and "[retries=0]" in l
                                                                               for l in before[next(i for i, l in enumerate(before) if l.startswith("--- resolvable")):])))
    if name == "name-wake-at-launch":
        c.append(("a wake while the retry starts neither ends it nor is lost: the name is retried at once",
                  "--- woken while it starts" in rec and "ubus call network.interface up" in "\n".join(rec)
                  and not any(l.startswith("--- waitfor timed out") for l in rec)))
    if name == "name-wake-before-sleep":
        c.append(("a wake before the retry knows its sleep's PID isn't lost: the name is retried at once, not after the sleep",
                  "--- woken before its sleep is known" in rec and "ubus call network.interface up" in "\n".join(rec)
                  and not any(l.startswith("--- waitfor timed out") for l in rec)))
    if name == "name-link-replaced":
        st = state(rec)
        c.append(("a retry whose link was replaced exits without touching the newer files",
                  "wg0.pending: other pending" in st and any(x.startswith("wg0.retry.pid: ") for x in st)
                  and "retry running" not in st and "--- old retry still running" not in rec
                  and not any(l.startswith("wg set") and "persistent-keepalive 0" in l for l in rec)))
    if name == "name-teardown-stops-retry":
        st = state(rec)
        c.append(("teardown: retry stopped, files and link gone", st == []))
    if name == "names-mixed":
        st0, st1 = state(rec, 0), state(rec, -1)
        c.append(("literals and resolvable v6 name applied; dial-in peer kept",
                  all(x in st0 for x in (f"wg {K['p1'][1]} 198.51.100.91:51820 25", f"wg {p2} [2001:db8::91]:51821 -",
                                         f"wg {K['p3'][1]} [2001:db8::7]:51820 15", f"wg {K['p6'][1]} - 25"))))
        c.append(("both unresolvable peers present without endpoints", f"wg {p4} - 25" in st0 and f"wg {p5} - -" in st0))
        c.append(("host dependencies for the literals and the resolved name",
                  host_deps(rec[:next(i for i, l in enumerate(rec) if l.startswith("--- "))]) == sorted(["198.51.100.91", "2001:db8::91", "2001:db8::7"])))
        c.append(("pending lists the two", sum(1 for x in st0 if x.startswith("wg0.pending: ")) == 2))
        c.append(("one resolves later: endpoint set, the other stays pending, interface set up again",
                  f"wg {p5} 198.51.100.9:51820 -" in st1 and any(l.startswith("ubus call network.interface up") for l in rec)))
        if up:
            c.append(("upstream: whole interface fails", up["handler_rc"] != 0))
    if name == "rundir-link-planted":
        c.append(("setup succeeds", o["handler_rc"] == 0))
        c.append(("setconf read a file in the handler's own directory, mode 0600",
                  any(l.startswith("wg setconf wg0 /var/run/wireguard-netifd/wg0 ") for l in rec) and "  mode -rw-------" in rec))
        c.append(("nothing readable through the planted file", "--- leaked: 0" in rec))
        c.append(("the link was moved aside, the directory is root's own 0700",
                  "--- moved aside" in rec and "--- rundir: dir drwx------" in rec))
        c.append(("the key file is gone after setconf", not o["leftover_wg_cfg"]))
    if name == "teardown-after-aborted-setup":
        c.append(("a lookup outlived the killed setup (the case reached its point)", "--- a lookup still runs" in rec))
        c.append(("the teardown after it finishes in time and deletes the link",
                  "--- teardown rc=0" in rec and "--- link still present after the teardown" not in rec))
    if name == "retry-pid-other-interface":
        c.append(("setup succeeds", o["handler_rc"] == 0))
        c.append(("another interface's retry named by the PID file is left running", "--- other handler alive" in rec))
    return c


# The postinst over a previous handler's (before 2026.12.15-1) background endpoint retry: a subshell of the handler,
# its command line holding the interface configuration, its files in /tmp/wireguard. wg0 has two peers: one working
# (an IP literal endpoint), one whose name doesn't resolve yet. Returns the recording.
POSTINST_DRIVER = r"""
mkdir -p /tmp/run
[ -n "$NOLINK" ] || { mkdir -p /sys/class/net/wg0; echo 11 > /sys/class/net/wg0/ifindex; : > /tmp/.link-wg0; }
printf '%s\n' "P1 - 25" "P2 198.51.100.7:51820 -" > /tmp/.wgstate-wg0
# MODE=unsafe: /tmp/wireguard is another user's link to a directory of theirs (the handler before 2026.12.15-1 used
# it all the same), so its PID and pending files can't be trusted
case "$MODE" in unsafe|norec|norec2|nodir|unsafefail|unsafestale|wakegap|midlong|scanproto|scanprotodump) mkdir -m 0700 /tmp/wgx; ln -s wgx /tmp/wireguard ;; scanlate) mkdir -m 0700 /tmp/wgx; ln -s wgx /tmp/wireguard ;; *) mkdir -m 0700 /tmp/wireguard ;; esac
# MODE=wgfail: 'wg show' fails throughout the postinst; wgonce: its first query only (as short: P3 resolved, no host route)
[ "$MODE" = wgfail ] && : > /tmp/.wg-show-fail
[ "$MODE" = wgonce ] && echo once > /tmp/.wg-show-fail
# MODE=nodir: as unsafe, and this handler's run directory can't be made (the mkdir shim refuses it)
[ "$MODE" = nodir ] && : > /tmp/.fail-rundir
# MODE=norec: as unsafe, and the record of the work owed can't be written (a directory in its place); norecpid: the
# record unwritable, the retry named by its PID file in root's own /tmp/wireguard, as short (a restart owed), the
# installer cut at its first look at wg0's endpoints; norecup: as norecpid, not cut, netifd not taking an 'up' (then
# the postinst is run again);
# norecok: as norecpid, not cut, and the record can be written again (the directory in its place gone) when the
# postinst is run again
case "$MODE" in norec|norec2|norecup|norecpid|norecok|scanproto|scanprotodump|scanlate) mkdir -m 0700 /var/run/wireguard-netifd; mkdir /var/run/wireguard-netifd/wg0.legacy-owed ;; esac
echo "P1 peer.example:51820 25" > /tmp/wireguard/wg0.pending
# the literal endpoint's host route (netifd's host dependency, nohostroute 0); the next link gets ifindex 12
[ "$NHR" = 1 ] || echo 198.51.100.7 > /tmp/.routes; echo 11 > /tmp/.ifindex
# MODE=short: the previous retry had just resolved P3 (its endpoint set, no host route yet) and published the
# shortened list (P1 still pending) when it was stopped, before it set the interface up again
case "$MODE" in short|shortdown|shortdownother|downgap|unappshort|replay|instcut|shortcut|replaydown|norecpid|norecok|norecup|succrace|upfail|upfaildump|uponce|downfail|ifupafter|gone|disabled|wgonce) ;; *) false ;; esac && printf '%s\n' "P1 - 25" "P2 198.51.100.7:51820 -" "P3 203.0.113.9:51822 -" > /tmp/.wgstate-wg0
# MODE=roam: P4 is a dial-in peer (no endpoint_host) whose endpoint wg learned from its packets: no host route, none owed
[ "$MODE" = roam ] && printf '%s\n' "P1 - 25" "P2 198.51.100.7:51820 -" "P4 203.0.113.50:41234 -" > /tmp/.wgstate-wg0
# MODE=learned: P1, whose name doesn't resolve yet, has called in: its endpoint is learned from its packets (no host
# route), its row still pending. midtry: the same state, but the retry was stopped in a round of tries (its list of the
# next round is there): P1's endpoint may be the one it had just set, its host route owed
case "$MODE" in learned|midtry) printf '%s\n' "P1 203.0.113.60:40000 25" "P2 198.51.100.7:51820 -" > /tmp/.wgstate-wg0 ;; esac
[ "$MODE" = midtry ] && : > /tmp/wireguard/wg0.pending.new
# MODE=sameip: as learned, P1 calling in from P2's address (the same NAT), which has P2's host route
[ "$MODE" = sameip ] && printf '%s\n' "P1 198.51.100.7:40000 25" "P2 198.51.100.7:51820 -" > /tmp/.wgstate-wg0
# MODE=cutrow: the pending list's last line was cut short (a full tmpfs)
[ "$MODE" = cutrow ] && printf 'P1 peer.exam' > /tmp/wireguard/wg0.pending
# MODE=race: a setup of wg0 under this handler starts while the postinst hands the peers over (its copy of the
# pending list: /tmp/.cp-hook, a cp shim), its configuration naming new.example for P1
[ "$MODE" = race ] && cat > /tmp/.cp-hook <<'HOOK'
( cd /lib/netifd/proto && ./wireguard.sh wireguard setup wg0 '{"private_key":"PRIVKEY","listen_port":51820}' wg0 >/dev/null 2>&1; touch /tmp/.setup-done ) &
n=0; while [ ! -f /tmp/.setup-done ] && [ $n -lt 4 ]; do sleep 1; n=$((n+1)); done
HOOK
# MODE=keyless: as short, with a peer section without a public key (the handler skips it) before the others
[ "$MODE" = keyless ] && printf '%s\n' "P1 - 25" "P2 198.51.100.7:51820 -" "P3 203.0.113.9:51822 -" > /tmp/.wgstate-wg0
# MODE=empty: the previous retry had just resolved its last name (P1 set, nothing pending), and had yet to set the
# interface up again for its host route
# emptycut: as empty with nohostroute 1 (nothing left to do), secondcut's older retry beside it, and the installer cut at
# its scan by command line (the older retry not stopped yet), then run again
case "$MODE" in empty|emptycut) true ;; *) false ;; esac && { : > /tmp/wireguard/wg0.pending; printf '%s\n' "P1 203.0.113.5:51820 25" "P2 198.51.100.7:51820 -" > /tmp/.wgstate-wg0; }
# MODE=keepfail: as empty (nohostroute 1: nothing left to do), but P1's keepalive was left off (another retry of the
# previous handler's, stopped just after a 'wg set' with keepalive 0), and setting it again fails (wg set)
# keeprace: as keepfail, setting it again works, and the operator changes P1's keepalive to 10 and sets wg0 up again
# (link 12, the name resolvable now) as the postinst sets the one it read (25)
case "$MODE" in keepfail|keeprace|keepdown|keeplock|keepnolock) : > /tmp/wireguard/wg0.pending; printf '%s\n' "P1 203.0.113.5:51820 0" "P2 198.51.100.7:51820 -" > /tmp/.wgstate-wg0 ;; esac
case "$MODE" in keepfail|keepdown) : > /tmp/.wg-ka-fail ;; esac
# MODE=keepdown: as keepfail, and the operator takes wg0 down after the postinst decided to set it up again (for the
# keepalive), before the restart's worker looks at the link; shortdown: the same after short's decision (a host route owed)
case "$MODE" in keepdown|shortdown|shortdownother|scandown) : > /tmp/.ssddown ;; esac
# MODE=downgap: as short; the operator's ifdown just after the restart's 'down' (the ubus stub)
[ "$MODE" = downgap ] && : > /tmp/.downgap
# MODE=unappdis: as dirgone, and wg0 disabled in the configuration, committed but not applied (no reload: netifd still has
# it, up, its retry the one stopped); unappshort: the same over short (a host route owed)
case "$MODE" in unappdis|unappshort|dumpfail) uci set network.wg0.disabled=1; uci commit network ;; esac
# MODE=dumpfail: as unappdis, and netifd can't be asked for its interfaces (the ubus stub)
[ "$MODE" = dumpfail ] && : > /tmp/.dump-fail
# MODE=keepnolock: as keeprace, but wg0's lock can't be opened (a directory in its place), for the handler's own steps
# too; handnolock: the same at the handover (P1 pending, nohostroute 1)
case "$MODE" in keepnolock|handnolock) mkdir -m 0700 -p /var/run/wireguard-netifd; mkdir /var/run/wireguard-netifd/wg0.lock ;; esac
case "$MODE" in keeprace|keeplock|keepnolock) true ;; *) false ;; esac && cat > /tmp/.karace <<'HOOK'
uci set network.k1.persistent_keepalive=10; uci commit network; echo "peer.example 203.0.113.5" > /tmp/.resolve
( cd /lib/netifd/proto && ./wireguard.sh wireguard setup wg0 '{"private_key":"PRIVKEY","listen_port":51820}' wg0 >/dev/null 2>&1; touch /tmp/.setup-done ) &
n=0; while [ ! -f /tmp/.setup-done ] && [ $n -lt 4 ]; do sleep 1; n=$((n+1)); done
echo "--- the operator's ifup: $([ -f /tmp/.setup-done ] && echo done || echo waiting) as the postinst sets P1's keepalive" >> /tmp/rec.log
HOOK
# MODE=keepgone: as keeprace, but the operator takes wg0 down instead (its teardown, which waits only 3 s for the
# interface's lock, went on without it): the link is gone, and the postinst's 'wg set' fails
# keepgonepend: the same at the handover (P1 pending, its keepalive left off, the name failing)
[ "$MODE" = keepgonepend ] && printf '%s\n' "P1 203.0.113.77:51820 0" "P2 198.51.100.7:51820 -" > /tmp/.wgstate-wg0
case "$MODE" in keepgone|keepgonepend) true ;; *) false ;; esac && { [ "$MODE" = keepgone ] && : > /tmp/wireguard/wg0.pending; [ "$MODE" = keepgone ] && printf '%s\n' "P1 203.0.113.5:51820 0" "P2 198.51.100.7:51820 -" > /tmp/.wgstate-wg0
	printf '%s\n' 'echo "--- the operator'"'"'s ifdown" >> /tmp/rec.log; ubus call network.interface down '"'"'{ "interface": "wg0" }'"'"'; rm -rf /sys/class/net/wg0 /tmp/.link-wg0 /tmp/.wgstate-wg0' > /tmp/.karace; }
# MODE=keeplock: as keeprace, but something else holds wg0's lock (a setup or teardown stuck that long) when the postinst
# comes to the keepalive, and lets it go 1 s after the postinst gave up waiting for it (30 s); handlock: the same at the
# handover (P1 pending, nohostroute 1)
case "$MODE" in keeplock|handlock) true ;; *) false ;; esac && { mkdir -m 0700 -p /var/run/wireguard-netifd
	( exec 9>>/var/run/wireguard-netifd/wg0.lock; flock -x 9; echo "--- another holds wg0's lock" >> /tmp/rec.log; n=0
	  while [ $n -lt 80 ] && ! grep -q "lock was held for 30 s" /tmp/rec.log /tmp/postinst.out 2>/dev/null; do sleep 1; n=$((n+1)); done
	  sleep 1; echo "--- wg0's lock let go" >> /tmp/rec.log ) &
	n=0; while ! grep -q "another holds" /tmp/rec.log 2>/dev/null && [ $n -lt 10 ]; do sleep 1; n=$((n+1)); done; }
# MODE=showfail: as fastother, and 'wg show' of the keepalives fails (as for want of memory)
[ "$MODE" = showfail ] && : > /tmp/.wg-ka-show-fail
if [ "$MODE" = stuck ]; then
	# MODE=stuck: as slowset, but the previous retry ignores TERM and its lookup takes 50 s: it is killed with that command
	echo 'sleep 50; wg set wg0 peer P1 endpoint 203.0.113.77:51820 persistent-keepalive 0' > /tmp/slowwg.sh
	printf '%s\n' "trap '' TERM" "sh /tmp/slowwg.sh" > /tmp/legacy.sh
	sh /tmp/legacy.sh ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0 &
elif [ "$MODE" = slowset ]; then
	# MODE=slowset: the previous retry is in a 'wg set' of P1 (keepalive 0 first, as it sets it) whose one lookup
	# takes 30 s and then succeeds (another address of the name); its TERM trap ends it once that returns, before it
	# sets the keepalive again, as that handler's retry does
	echo 'sleep 30; wg set wg0 peer P1 endpoint 203.0.113.77:51820 persistent-keepalive 0' > /tmp/slowwg.sh
	cat > /tmp/legacy.sh <<'LEG'
trap 'exit 0' TERM
sh /tmp/slowwg.sh
wg set wg0 peer P1 persistent-keepalive 25
LEG
	sh /tmp/legacy.sh ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0 &
elif [ "$MODE" = cutset ]; then
	# MODE=cutset: the previous retry is stopped in a round of tries (its list of the next round there), in a 'wg set'
	# that sets P1's endpoint with keepalive 0 (its lookup takes 8 s, then succeeds: another address of the name); its
	# TERM trap ends it once that returns, before it sets the keepalive again. The name fails afterwards
	echo 'sleep 8; wg set wg0 peer P1 endpoint 203.0.113.77:51820 persistent-keepalive 0' > /tmp/slowwg.sh
	cat > /tmp/legacy.sh <<'LEG'
trap 'exit 0' TERM
: > /tmp/wireguard/wg0.pending.new
sh /tmp/slowwg.sh
wg set wg0 peer P1 persistent-keepalive 25
LEG
	sh /tmp/legacy.sh ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0 &
elif [ "$MODE" = stopdown ] || [ "$MODE" = stopdownother ]; then
	# MODE=stopdown: the operator takes wg0 down (ifdown) while the postinst stops the previous retry (asleep), after it
	# read wg0's link (stood in for by the retry's TERM trap); the retry's PID file stays (this handler's teardown doesn't
	# touch /tmp/wireguard); stopdownother: the same, an older retry of wg0 (second's) beside it
	cat > /tmp/legacy.sh <<'LEG'
trap 'echo "--- the ifdown by the operator (during the stop)" >> /tmp/rec.log; ubus call network.interface down "{ \"interface\": \"wg0\" }"; rm -rf /sys/class/net/wg0 /tmp/.link-wg0 /tmp/.wgstate-wg0; exit 0' TERM
sleep 60 & wait
LEG
	sh /tmp/legacy.sh ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0 &
elif [ "$MODE" = scanbusy ]; then
	# MODE=scanbusy: as dirgone, but the retry is in a 'wg set' of P1 (its lookup 3 s, then resolved: nohostroute 0) and
	# then sets the interface up again itself (down, up): it never sleeps while the postinst looks
	echo 'sleep 3; wg set wg0 peer P1 endpoint 203.0.113.77:51820 persistent-keepalive 0' > /tmp/slowwg.sh
	cat > /tmp/busy.sh <<'BUSY'
trap 'exit 0' TERM
sh /tmp/slowwg.sh
echo "--- the retry's own down, up" >> /tmp/rec.log
ubus call network.interface down "{ \"interface\": \"wg0\" }"
ubus call network.interface up "{ \"interface\": \"wg0\" }"
BUSY
	( sh /tmp/busy.sh ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0 </dev/null >/dev/null 2>&1 & echo $! > /tmp/.oldpid )
	mv /tmp/wireguard /tmp/wgx
elif [ "$MODE" = wakegap ]; then
	# MODE=wakegap: as unsafe (the retry found by its command line, its files there for it all the same: it goes on
	# with them), the retry asleep (as that handler's: 'sleep & wait'), and woken (the pgrep shim) just
	# after the postinst's last look; it resolved its name (nohostroute 0) and sends its own 'down', its 'up' to follow
	# (netifd answers the 'down' in 3 s)
	cat > /tmp/wake.sh <<'LEG'
trap '[ -n "$sl" ] && kill "$sl" 2>/dev/null; exit 0' TERM
sleep 60 & sl=$!; wait $sl; sl=""
echo "--- the retry woke, resolved its name: its own down" >> /tmp/rec.log
echo 3 > /tmp/.slowdown
ubus call network.interface down "{ \"interface\": \"wg0\" }"
echo "--- the retry's own up" >> /tmp/rec.log
ubus call network.interface up "{ \"interface\": \"wg0\" }"
LEG
	( sh /tmp/wake.sh ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0 </dev/null >/dev/null 2>&1 & echo $! > /tmp/.oldpid )
	cp /tmp/.oldpid /tmp/.pgrep-wake
elif [ "$MODE" = holdwake ] || [ "$MODE" = holdwake2 ]; then
	# MODE=holdwake (round 23): as dirgone (the retry found by its command line, asleep); the installer stalls for 14 s
	# after the STOP, before stop's TERM (a line the test puts into its copy of the postinst, see run_postinst), and the
	# retry's sleep ends meanwhile: let go before its TERM, it resolves its name (nohostroute 0) and sends its own 'down'
	# (netifd answers in 6 s), its 'up' to follow. holdwake2: the same retry named by its PID file, wg0 set up again under
	# this handler since (link 12, succres's)
	cat > /tmp/wake.sh <<'LEG'
trap '[ -n "$sl" ] && kill "$sl" 2>/dev/null; exit 0' TERM
sleep 60 & sl=$!; wait $sl; sl=""
echo "--- the retry woke, resolved its name: its own down" >> /tmp/rec.log
echo 6 > /tmp/.slowdown
ubus call network.interface down "{ \"interface\": \"wg0\" }"
echo "--- the retry's own up" >> /tmp/rec.log
ubus call network.interface up "{ \"interface\": \"wg0\" }"
LEG
	if [ "$MODE" = holdwake ]; then
		( sh /tmp/wake.sh ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0 </dev/null >/dev/null 2>&1 & echo $! > /tmp/.oldpid )
		mv /tmp/wireguard /tmp/wgx
	else
		sh /tmp/wake.sh ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0 </dev/null >/dev/null 2>&1 &
	fi
elif [ "$MODE" = oursbusy ]; then
	# MODE=oursbusy (round 21, independent review): the previous retry checked its link (11) before wg0 was set up again
	# under this handler (link 12), and is in a slow 'wg set' of P1 (keepalive 0 first) on the new link when the
	# postinst looks
	echo 'echo x > /tmp/.inset; sleep 3; wg set wg0 peer P1 endpoint 203.0.113.5:51820 persistent-keepalive 0' > /tmp/slowwg.sh
	sh -c 'trap "exit 0" TERM; while [ ! -f /tmp/.succ-done ]; do sleep 1; done; sh /tmp/slowwg.sh; wg set wg0 peer P1 persistent-keepalive 25; echo "--- the old retry finished its try" >> /tmp/rec.log' ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0 </dev/null >/dev/null 2>&1 &
elif [ "$MODE" = oursdown ]; then
	# MODE=oursdown: as oursbusy, the retry past its 'wg set' (its directory renamed: found by its command line): its PID
	# file removed, its own 'down' sent, netifd's teardown and answer still to come (a wait of 45 s, longer than the postinst's 35 s for a retry to sleep, in a child that isn't
	# a sleep of its own, as ubus is), its 'up' to follow
	echo 'echo x > /tmp/.inset; sleep 45' > /tmp/slowdown.sh
	( sh -c 'trap "exit 0" TERM; while [ ! -f /tmp/.succ-done ]; do sleep 1; done; rm -f /tmp/wgx/wg0.retry.pid; ubus call network.interface down "{ \"interface\": \"wg0\" }"; sh /tmp/slowdown.sh; echo "--- the old retry own up" >> /tmp/rec.log; ubus call network.interface up "{ \"interface\": \"wg0\" }"' ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0 </dev/null >/dev/null 2>&1 & echo $! > /tmp/.oldpid )
	mv /tmp/wireguard /tmp/wgx
elif [ "$MODE" = midlong ]; then
	# MODE=midlong: as midup, but /tmp/wireguard as unsafe's (its files there for the retry), and netifd answers the
	# retry's own 'down' only after 60 s (its teardown deleted the link at once): the retry's 'up' is still to come
	# when the postinst's wait for it (35 s) ends
	cat > /tmp/upping.sh <<'UP'
trap 'exit 0' TERM
echo 60 > /tmp/.slowdown
ubus call network.interface down "{ \"interface\": \"wg0\" }"
echo "--- the retry's own up" >> /tmp/rec.log
ubus call network.interface up "{ \"interface\": \"wg0\" }"
UP
	( sh /tmp/upping.sh ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0 </dev/null >/dev/null 2>&1 & echo $! > /tmp/.oldpid )
	n=0; while [ ! -f /tmp/.indown ] && [ $n -lt 5 ]; do sleep 1; n=$((n+1)); done
elif [ "$MODE" = downcutdump ]; then
	# MODE=downcutdump (round 24, independent review): as downcut, netifd's teardown deleting the link at that 'down'; netifd can't be asked
	# for its interfaces (the ubus stub)
	cat > /tmp/legacy.sh <<'LEG'
trap 'rm -f /tmp/wireguard/wg0.retry.pid; ubus call network.interface down "{ \"interface\": \"wg0\" }"; rm -rf /sys/class/net/wg0 /tmp/.link-wg0; echo "--- the retry stopped after its own down (link deleted)" >> /tmp/rec.log; exit 0' TERM
sleep 60 & wait
LEG
	sh /tmp/legacy.sh ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0 &
	: > /tmp/.dump-fail
elif [ "$MODE" = downcut ]; then
	# the previous retry is stopped as it sets the interface up again: its PID file removed, its 'down' sent, and its
	# TERM trap ends it once that call returns, before its 'up'
	cat > /tmp/legacy.sh <<'LEG'
trap 'rm -f /tmp/wireguard/wg0.retry.pid; ubus call network.interface down "{ \"interface\": \"wg0\" }"; exit 0' TERM
sleep 60 & wait
LEG
	sh /tmp/legacy.sh ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0 &
elif [ "$MODE" = norec2 ]; then
	# MODE=norec2 (round 20, independent review): as norec, two retries of wg0 found by command line; R1 busy (never
	# asleep), and when stopped it ends just after its own 'down' (netifd's teardown deletes the link 2 s later); R2 asleep
	printf '%s\n' 'sleep 2; rm -rf /sys/class/net/wg0 /tmp/.link-wg0; echo "--- netifd teardown after R1 down: link deleted" >> /tmp/rec.log' > /tmp/td.sh
	cat > /tmp/r1.sh <<'LEG'
trap 'echo "--- R1 stopped: its own down" >> /tmp/rec.log; ubus call network.interface down "{ \"interface\": \"wg0\" }"; sh /tmp/td.sh </dev/null >/dev/null 2>&1 & exit 0' TERM
while :; do :; done
LEG
	( sh /tmp/r1.sh ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0 </dev/null >/dev/null 2>&1 & echo $! > /tmp/.oldpid )
	( sh -c 'sleep 60; :' ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0 </dev/null >/dev/null 2>&1 & echo $! > /tmp/.oldpid2 )
	echo "--- R1 $(cat /tmp/.oldpid) R2 $(cat /tmp/.oldpid2) glob order: $(ls -d /proc/[0-9]* | grep -n -e "/$(cat /tmp/.oldpid)\$" -e "/$(cat /tmp/.oldpid2)\$" | tr '\n' ' ')" >> /tmp/rec.log
elif [ "$MODE" = scanproto ] || [ "$MODE" = scanprotodump ]; then
	# MODE=scanproto (round 27): as norec (/tmp/wireguard another user's link, the record of the work unwritable), the retry
	# found by its command line busy (never asleep); as it is stopped, a reload applies an edit that made wg0 a static
	# interface under the same name (netifd tears the WireGuard link down and runs its static wg0, with no device of that
	# name), stood in for by its TERM trap. scanprotodump: the same, netifd can't be asked for its interfaces (the ubus stub)
	cat > /tmp/r1.sh <<'LEG'
trap 'uci set network.wg0.proto=static; uci commit network; : > /tmp/.netifd-wg0static; rm -rf /sys/class/net/wg0 /tmp/.link-wg0; echo "--- the retry stopped (busy); a reload made wg0 a static interface (link deleted)" >> /tmp/rec.log; exit 0' TERM
while :; do :; done
LEG
	( sh /tmp/r1.sh ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0 </dev/null >/dev/null 2>&1 & echo $! > /tmp/.oldpid )
	[ "$MODE" = scanprotodump ] && : > /tmp/.dump-fail
elif [ "$MODE" = scanlate ] || [ "$MODE" = herelate ]; then
	# MODE=scanlate (round 27, independent review): as scanproto, but the reload comes just after the postinst has asked
	# netifd (its dump answered: wg0 a WireGuard interface), before the restart's worker looks at the link (the ubus
	# stub); the retry busy, its TERM trap ends it. herelate: the same with the record written (dirgone: /tmp/wireguard
	# another user's directory, renamed by them since)
	echo "trap 'exit 0' TERM; while :; do :; done" > /tmp/r1.sh
	( sh /tmp/r1.sh ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0 </dev/null >/dev/null 2>&1 & echo $! > /tmp/.oldpid )
	[ "$MODE" = herelate ] && mv /tmp/wireguard /tmp/wgx
	: > /tmp/.latereload
elif [ "$MODE" = scanpre ] || [ "$MODE" = scanpost ]; then
	# MODE=scanpre, scanpost (round 24, third independent review): as dirgone (the retry found by its command line only), the retry busy (never asleep), and at its TERM it
	# sends its own 'down' (netifd's teardown deleting the link) and ends before its 'up'; netifd can't be asked.
	# scanpre: an earlier run's record restart:11 for that very link stands (that run cut short after it wrote it at the
	# scan, before the stop); scanpost: no record (the control)
	cat > /tmp/r1.sh <<'LEG'
trap 'echo "--- the retry stopped (busy): its own down sent (link deleted), its up not" >> /tmp/rec.log; ubus call network.interface down "{ \"interface\": \"wg0\" }"; rm -rf /sys/class/net/wg0 /tmp/.link-wg0; exit 0' TERM
while :; do :; done
LEG
	( sh /tmp/r1.sh ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0 </dev/null >/dev/null 2>&1 & echo $! > /tmp/.oldpid )
	mv /tmp/wireguard /tmp/wgx; : > /tmp/.dump-fail
	[ "$MODE" = scanpre ] && { mkdir -m 0700 -p /var/run/wireguard-netifd; echo restart:11 > /var/run/wireguard-netifd/wg0.legacy-owed; }
elif [ "$MODE" = unsafe ] || [ "$MODE" = norec ] || [ "$MODE" = nodir ] || [ "$MODE" = unsafefail ] || [ "$MODE" = unsafestale ]; then
	# orphaned, as the previous handler's retry is once its setup has returned
	( sh -c 'sleep 60; :' ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0 </dev/null >/dev/null 2>&1 & echo $! > /tmp/.oldpid )
elif [ "$MODE" = dirgone ] || [ "$MODE" = dirnew ] || [ "$MODE" = scandown ] || [ "$MODE" = unappdis ] || [ "$MODE" = dumpfail ] || [ "$MODE" = stopcut ] || [ "$MODE" = stopcut2 ] || [ "$MODE" = holdstall ] || [ "$MODE" = oursfail2 ] || [ "$MODE" = ourscut2 ] || [ "$MODE" = ourscutdown2 ] || [ "$MODE" = oursrepcut2 ] || [ "$MODE" = keepcut2 ]; then
	# MODE=dirgone: /tmp/wireguard was another user's directory, renamed by them once the retry had started; dirnew: and
	# root's own is there now (another interface's setup under the previous handler made it)
	( sh -c 'sleep 60; :' ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0 </dev/null >/dev/null 2>&1 & echo $! > /tmp/.oldpid )
	mv /tmp/wireguard /tmp/wgx; [ "$MODE" = dirnew ] && mkdir -m 0700 /tmp/wireguard
elif [ "$MODE" = opgone ] || [ "$MODE" = midup ]; then
	# MODE=opgone, midup: as dirgone, and wg0 has no link: the operator took it down (that teardown didn't find the retry's
	# PID file), the retry asleep; or the retry has sent its own 'down' and is about to send its 'up' (a sleep of its last
	# round left over beside it, as after a wake that came before the sleep's own shell was ready)
	echo 'n=0; while [ $n -lt 6 ]; do sleep 1; n=$((n+1)); done' > /tmp/waiting.sh
	cat > /tmp/upping.sh <<'UP'
trap 'exit 0' TERM
sleep 60 &
ubus call network.interface down "{ \"interface\": \"wg0\" }"
sh /tmp/waiting.sh
echo "--- the retry's own up" >> /tmp/rec.log
ubus call network.interface up "{ \"interface\": \"wg0\" }"
UP
	[ "$MODE" = midup ] && a=/tmp/upping.sh || { a=/tmp/asleep.sh; echo "trap 'exit 0' TERM; sleep 60 & wait" > $a; }
	( sh $a ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0 </dev/null >/dev/null 2>&1 & echo $! > /tmp/.oldpid )
	mv /tmp/wireguard /tmp/wgx; rm -rf /sys/class/net/wg0 /tmp/.link-wg0; sleep 1
elif [ "$MODE" = lookup ] || [ "$MODE" = protochg ] || [ "$MODE" = protoback ] || [ "$MODE" = protoplain ] || [ "$MODE" = protorecfail ] || [ "$MODE" = protorecfaildump ]; then
	# MODE=lookup: no previous handler's retry: a name's lookup left by a setup netifd killed (orphaned, the setup's
	# command line, its output netifd's log pipe)
	rm -rf /tmp/wireguard
	( sh -c 'sleep 60; :' ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0 </dev/null >/tmp/.netifdlog 2>&1 & echo $! > /tmp/.oldpid )
else
	sh -c 'sleep 60; :' ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0 &
fi
old=$!; case "$MODE" in scanlate|herelate|scanproto|scanprotodump|scanpre|scanpost|unsafe|norec|norec2|nodir|unsafefail|unsafestale|dirgone|dirnew|opgone|midup|lookup|protochg|protoback|protoplain|protorecfail|protorecfaildump|scandown|unappdis|scanbusy|wakegap|midlong|dumpfail|oursdown|stopcut|stopcut2|holdstall|oursfail2|ourscut2|ourscutdown2|oursrepcut2|holdwake|keepcut2) old=$(cat /tmp/.oldpid) ;; esac
# MODE=second: an older retry of wg0 is there as well (dirgone's), for a link replaced since
# (secondcut: in a session of its own, as a retry started under netifd is outside the installer's process group)
case "$MODE" in secondcut|emptycut) true ;; *) false ;; esac && { start-stop-daemon -S -b -m -p /tmp/.oldpid2 -x /bin/sh -- -c 'sleep 60; :' ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0; sleep 1; }
# MODE=slowother: as secondcut's older retry (no PID file names it), but in a 'wg set' of P1 whose lookup takes 30 s
# when the postinst comes (its TERM trap ends it once that returns), the PID file's retry asleep
# (the name resolves from the start: this handler's retry sets P1 at its first try, ahead of that late 'wg set' unless the
# older retry was stopped first)
# MODE=stuckother: as slowother, but the older retry ignores TERM and its lookup takes 50 s: killed at 40 s, late too
[ "$MODE" = stuckother ] && { echo "peer.example 203.0.113.5" > /tmp/.resolve; echo 'sleep 50; wg set wg0 peer P1 endpoint 203.0.113.77:51820 persistent-keepalive 0' > /tmp/slowwg.sh
	start-stop-daemon -S -b -m -p /tmp/.oldpid2 -x /bin/sh -- -c "trap '' TERM; sh /tmp/slowwg.sh; :" ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0; sleep 1; }
[ "$MODE" = slowother ] && { echo "peer.example 203.0.113.5" > /tmp/.resolve; echo 'sleep 30; wg set wg0 peer P1 endpoint 203.0.113.77:51820 persistent-keepalive 0' > /tmp/slowwg.sh
	start-stop-daemon -S -b -m -p /tmp/.oldpid2 -x /bin/sh -- -c 'trap "exit 0" TERM; sh /tmp/slowwg.sh; wg set wg0 peer P1 persistent-keepalive 25' ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0; sleep 1; }
# MODE=fastother: as slowother, but the older retry loops over a 'wg set' of P1 with keepalive 0 whose lookup takes 2 s
# and then sets the keepalive again: stopped, it ends within 3 s (not late), most likely just after the first, with no
# list of a round of its own (the PID file's retry is asleep)
case "$MODE" in fastother|fastnolink|showfail) true ;; *) false ;; esac && { echo 'sleep 2; wg set wg0 peer P1 endpoint 203.0.113.77:51820 persistent-keepalive 0' > /tmp/slowwg.sh
	start-stop-daemon -S -b -m -p /tmp/.oldpid2 -x /bin/sh -- -c 'trap "exit 0" TERM; while :; do sh /tmp/slowwg.sh; wg set wg0 peer P1 persistent-keepalive 25; done' ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0; sleep 1; }
# MODE=fastdownstop (round 25, second independent review): the older retry busy in a loop of quick 'wg set's (never
# asleep, ending within 3 s of its stop, its PID file there), and the operator's ifdown comes while the postinst stops it
# (stood in for by its TERM trap): that retry sent no 'down' of its own
[ "$MODE" = fastdownstop ] && { echo 'wg set wg0 peer P1 endpoint 203.0.113.77:51820 persistent-keepalive 0' > /tmp/slowwg.sh
	cat > /tmp/r2f.sh <<'LEG'
trap 'echo "--- the ifdown by the operator (during the stop of the busy retry)" >> /tmp/rec.log; ubus call network.interface down "{ \"interface\": \"wg0\" }"; rm -rf /sys/class/net/wg0 /tmp/.link-wg0; exit 0' TERM
while :; do sh /tmp/slowwg.sh; wg set wg0 peer P1 persistent-keepalive 25; done
LEG
	start-stop-daemon -S -b -m -p /tmp/.oldpid2 -x /bin/sh -- /tmp/r2f.sh ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0; sleep 1; }
# MODE=otherdown (round 24, independent review; round 25: busy, as a retry in its own 'down' is, not asleep: a previous
# retry stopped asleep runs nothing more): beside the PID file's retry (asleep), a second previous retry R2 that only
# its command line names, busy, which sends its own 'down' at its TERM (as a retry stopped in its own 'down', whose TERM
# trap runs once that returns; netifd's teardown deleting the link) and ends before its 'up', within 3 s; the PID file
# removed by its path first, as each previous handler's retry does before its 'down' (round 25, second review)
[ "$MODE" = otherdown ] && { cat > /tmp/r2.sh <<'LEG'
trap 'rm -f /tmp/wireguard/wg0.retry.pid; ubus call network.interface down "{ \"interface\": \"wg0\" }"; rm -rf /sys/class/net/wg0 /tmp/.link-wg0; echo "--- R2 stopped: its own down sent (link deleted), its up not" >> /tmp/rec.log; exit 0' TERM
while :; do :; done
LEG
	( sh /tmp/r2.sh ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0 </dev/null >/dev/null 2>&1 & echo $! > /tmp/.oldpid2 ); }
# MODE=otherdownlate (round 24, second independent review): as otherdown, but netifd's teardown for R2's 'down' comes as it does (the handler's
# teardown, started after the ubus answer, waits up to 3 s for wg0's lock): here once the postinst holds that lock. R2 is
# busy (not asleep) when stopped, as a retry in its own 'down' is
[ "$MODE" = otherdownlate ] && { cat > /tmp/td2.sh <<'TD'
exec 9>>/var/run/wireguard-netifd/wg0.lock
n=0; while [ $n -lt 3000 ] && flock -n 9; do flock -u 9; n=$((n+1)); done
echo "--- netifd teardown for R2's down: wg0's lock $([ $n -lt 3000 ] && echo "held by the postinst: waits up to 3 s" || echo "never seen held")" >> /tmp/rec.log
flock -w 3 9; rm -rf /sys/class/net/wg0 /tmp/.link-wg0; echo "--- netifd teardown after R2's down: link deleted" >> /tmp/rec.log
TD
	cat > /tmp/r2.sh <<'LEG'
trap 'rm -f /tmp/wireguard/wg0.retry.pid; ubus call network.interface down "{ \"interface\": \"wg0\" }"; sh /tmp/td2.sh </dev/null >/dev/null 2>&1 & echo "--- R2 stopped: its own down sent (teardown to come), its up not" >> /tmp/rec.log; exit 0' TERM
while :; do :; done
LEG
	( sh /tmp/r2.sh ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0 </dev/null >/dev/null 2>&1 & echo $! > /tmp/.oldpid2 ); }
# (shortdownother, round 24, second independent review: as shortdown, beside an older retry asleep that only its command
# line names)
case "$MODE" in second|stopdownother|shortdownother) true ;; *) false ;; esac && ( sh -c 'sleep 60; :' ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0 </dev/null >/dev/null 2>&1 & echo $! > /tmp/.oldpid2 )
case "$MODE" in oursdown) ;; herelate|scanpre|scanpost|dirgone|dirnew|opgone|midup|scandown|unappdis|scanbusy|dumpfail|stopcut|stopcut2|holdstall|oursfail2|ourscut2|ourscutdown2|oursrepcut2|holdwake|keepcut2) echo $old > /tmp/wgx/wg0.retry.pid ;; lookup|protochg|protoback|protoplain|protorecfail|protorecfaildump) ;; *) echo $old > /tmp/wireguard/wg0.retry.pid ;; esac
# MODE=fastnolink (round 25, independent review): as fastother (the older retry busy, never asleep), and the operator took
# wg0 down before the postinst (the PID file's retry asleep, its PID file there: no retry sent a 'down' of its own)
[ "$MODE" = fastnolink ] && { ubus call network.interface down '{ "interface": "wg0" }'; rm -rf /sys/class/net/wg0 /tmp/.link-wg0; echo "--- the operator's ifdown before the postinst; PID file $([ -f /tmp/wireguard/wg0.retry.pid ] && echo there || echo gone)" >> /tmp/rec.log; }
# MODE=successor: once this handler is installed and before its postinst runs, netifd sets wg0 up again under it
# (link 12), its configuration now with P1 as a dial-in peer (its endpoint_host removed): no retry of its own
# succres: the configuration unchanged, and P1's name resolving at that setup (203.0.113.5): no retry of its own either;
# the name gives 203.0.113.6 afterwards (another address of it)
case "$MODE" in succres|oursbusy|oursdown|oursother|oursother2|oursfail|oursfail2|oursrep|oursrepcut|oursrepcut2|ourscut|ourscut2|ourscutdown|ourscutdown2|ourscutrep|convfail|holdwake2|keepcut|keepcut2|keepcut3|holdkill|holdkill2|holdnopid|holdnostart|holdspoof) echo "peer.example 203.0.113.5" > /tmp/.resolve ;; esac
case "$MODE" in successor|succres|oursbusy|oursdown|oursother|oursother2|oursfail|oursfail2|oursrep|oursrepcut|oursrepcut2|ourscut|ourscut2|ourscutdown|ourscutdown2|ourscutrep|convfail|holdwake2|keepcut|keepcut2|keepcut3|holdkill|holdkill2|holdnopid|holdnostart|holdspoof) ./wireguard.sh wireguard setup wg0 '{"private_key":"PRIVKEY","listen_port":51820}' wg0 >/dev/null 2>&1
	echo "--- successor set up: ifindex $(cat /sys/class/net/wg0/ifindex)" >> /tmp/rec.log; : > /tmp/.succ-done ;; esac
# MODE=oursother (round 21, second independent review): the PID file's retry asleep (the default); a second previous
# retry of wg0 that only its command line names (orphaned, output /dev/null), which checked its link (11) before wg0 was
# set up again under this handler (link 12), is in a slow 'wg set' of P1 (keepalive 0 first) on the new link: one
# round, then asleep again (nohostroute 1). oursother2: that second retry has sent its own 'down' (netifd's answer
# slow), its 'up' to follow
[ "$MODE" = oursother ] && { echo 'echo x > /tmp/.inset2; sleep 8; wg set wg0 peer P1 endpoint 203.0.113.5:51820 persistent-keepalive 0' > /tmp/slowwg2.sh
	start-stop-daemon -S -b -m -p /tmp/.oldpid2 -x /bin/sh -- -c 'trap "exit 0" TERM; sh /tmp/slowwg2.sh; wg set wg0 peer P1 persistent-keepalive 25; echo "--- the second retry finished its try" >> /tmp/rec.log; sleep 60 & wait' ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0; sleep 1; }
[ "$MODE" = oursother2 ] && { echo 'echo x > /tmp/.inset2; sleep 8' > /tmp/slowdown2.sh
	start-stop-daemon -S -b -m -p /tmp/.oldpid2 -x /bin/sh -- -c 'trap "exit 0" TERM; ubus call network.interface down "{ \"interface\": \"wg0\" }"; sh /tmp/slowdown2.sh; echo "--- the second retry own up" >> /tmp/rec.log; ubus call network.interface up "{ \"interface\": \"wg0\" }"' ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0; sleep 1; }
[ "$MODE" = succres ] && echo "peer.example 203.0.113.6" > /tmp/.resolve
# MODE=oursfail (round 22): as succres (nohostroute 1), but the previous retry, which had checked its link (11) before wg0
# was set up again under this handler (link 12), set P1 on the new link in that round ('wg set' by the interface's name,
# keepalive 0 first), and setting P1's keepalive again failed (that handler goes on); its other peer still pending, it is
# asleep again. oursfail2: the same retry found by its command line (dirgone's layout). oursrep: as oursfail, and
# setting a keepalive alone fails throughout the postinst. ourscut, ourscut2 (round 22, independent review): as
# oursfail, oursfail2, and the installer is cut once the retry is stopped, before the keepalive repair (a line the test
# puts into its copy of the postinst, see run_postinst); the postinst is then run again. ourscutdown, ourscutdown2
# (the second review): as ourscut, ourscut2, and the operator takes wg0 down before the run again; ourscutrep: as
# ourscut, and setting a keepalive alone fails in the run again. oursrepcut, oursrepcut2 (the third review): as oursrep
# (oursrepcut2: the retry found by its command line), the installer cut at its restart (its first do_restart), after
# the failed repair; then the operator takes wg0 down, and the postinst is run again
case "$MODE" in oursfail|oursfail2|oursrep|oursrepcut|oursrepcut2|ourscut|ourscut2|ourscutdown|ourscutdown2|ourscutrep|convfail|keepcut|keepcut2|keepcut3|holdkill|holdkill2|holdnopid|holdnostart|holdspoof) wg set wg0 peer P1 endpoint 203.0.113.5:51820 persistent-keepalive 0
	echo "--- the previous retry's round on link 12: P1 set, keepalive 0, setting it again failed" >> /tmp/rec.log ;; esac
case "$MODE" in oursrep|oursrepcut|oursrepcut2|convfail) : > /tmp/.wg-ka-fail ;; esac
# MODE=convfail (round 23): as oursrep, and the restart's worker can't turn the record into a restart (a directory in place
# of its temporary file, as for a full tmpfs), and netifd doesn't take an 'up'; then the postinst is run again, both
# working again. keepcut, keepcut2: as ourscut, ourscut2, and the record can't be written (a directory in its place)
[ "$MODE" = convfail ] && { mkdir /var/run/wireguard-netifd/.wg0.legacy-owed.w; : > /tmp/.fail-up; }
case "$MODE" in keepcut|keepcut2|keepcut3) mkdir /var/run/wireguard-netifd/wg0.legacy-owed ;; esac
# MODE=handcut (round 23): nohostroute 1, P1 pending (the default): the installer is cut once the handover has started
# this handler's retry, before its record goes (a line the test puts into its copy of the postinst, see run_postinst);
# that retry then resolves P1 (203.0.113.5) and ends; the name gives 203.0.113.6 afterwards (another address of it), and
# the postinst is run again
case "$MODE" in handcut|handend|handowefail) : > /tmp/.handcut ;; esac
# MODE=handowefail (round 24): as handcut, and the handover's record can't be written (a line the test puts into its copy
# of the postinst, see run_postinst)
[ "$MODE" = handowefail ] && : > /tmp/.howefail
# MODE=holdkill2 (round 24): as holdkill, and the hold's watcher can't be started in a session of its own (see run_postinst)
[ "$MODE" = holdkill2 ] && : > /tmp/.hmkfail
# MODE=holdnopid (round 26): as holdkill2, and the watcher starts but has no PID file (the stub above)
[ "$MODE" = holdnopid ] && : > /tmp/.hnopid
# MODE=holdnostart (round 25): as holdkill, and the hold's watcher, answered for by start-stop-daemon, never starts
[ "$MODE" = holdnostart ] && : > /tmp/.hnostart
# MODE=holdspoof (round 26): as holdnostart, and an unrelated process with the watcher's arguments runs (the stub above)
[ "$MODE" = holdspoof ] && : > /tmp/.hspoof
# MODE=handnostart (round 25): nohostroute 1, P1 pending (the default): the handover's start-stop-daemon answers 0, and
# its retry never starts (the stub above)
[ "$MODE" = handnostart ] && : > /tmp/.nostart
# MODE=protochg (round 22): no previous retry (lookup's layout: a name's lookup only); a record of an earlier run's
# restart (link 11) stands, and wg0 has since been made a static interface under the same name (applied: no link of
# that name); netifd can't be asked for its interfaces (the ubus stub)
# MODE=protoback (round 24): as protochg, but the configuration has wg0 as a WireGuard interface again (that edit not
# applied: netifd runs the static one, no link of that name); netifd can't be asked
[ "$MODE" = protoback ] && { mkdir -m 0700 /var/run/wireguard-netifd; echo restart:11 > /var/run/wireguard-netifd/wg0.legacy-owed
	rm -rf /sys/class/net/wg0 /tmp/.link-wg0; : > /tmp/.dump-fail; }
# MODE=protoplain (round 24, second independent review): as protoback, the record an earlier run's plain LINK (its
# previous retry stopped, the run cut short) and /tmp/wireguard there
[ "$MODE" = protoplain ] && { mkdir -m 0700 /tmp/wireguard /var/run/wireguard-netifd; echo 11 > /var/run/wireguard-netifd/wg0.legacy-owed
	rm -rf /sys/class/net/wg0 /tmp/.link-wg0; : > /tmp/.dump-fail; }
# MODE=protorecfail (round 25): an earlier run's plain record (link 11, its previous retry stopped, the run cut short),
# /tmp/wireguard there; wg0 has since been made a static interface under the same name (applied: netifd runs it, no link
# of that name, its dump says so); this run can't make the record a restart's (a directory in place of its temporary
# file, as for a full tmpfs). protorecfaildump: as protoplain (the edit back to WireGuard not applied, netifd can't be
# asked), the same record write failing
case "$MODE" in protorecfail|protorecfaildump) mkdir -m 0700 /tmp/wireguard /var/run/wireguard-netifd; echo 11 > /var/run/wireguard-netifd/wg0.legacy-owed
	rm -rf /sys/class/net/wg0 /tmp/.link-wg0; : > /tmp/.rrfail ;; esac
[ "$MODE" = protorecfail ] && { uci set network.wg0.proto=static; uci commit network; : > /tmp/.netifd-wg0static; }
[ "$MODE" = protorecfaildump ] && : > /tmp/.dump-fail
[ "$MODE" = protochg ] && { mkdir -m 0700 /var/run/wireguard-netifd; echo restart:11 > /var/run/wireguard-netifd/wg0.legacy-owed
	uci set network.wg0.proto=static; uci commit network; rm -rf /sys/class/net/wg0 /tmp/.link-wg0; : > /tmp/.dump-fail; }
# MODE=wait: a setup of wg0 under the previous handler, netifd's child, still runs when the postinst starts (a name's
# resolution: one wg lookup per name, in parallel, which gave up after 5 s on a DJA0231 with a DNS server that doesn't
# answer); it ends only once the postinst waits for it (a 'sleep 1' of the postinst's, whose first is that wait: it saw
# the setup; up to 60 s; a postinst that doesn't wait reaches a later one, after it looked at the retries),
# then stops the previous retry and starts its own, the configuration on its command line, as that handler does. The
# postinst waits for it (up to 15 s) before it looks at the retries
if [ "$MODE" = wait ]; then
	# /tmp/netifd: the host's static qemu-arm (copied in), so the process is named netifd as it runs this script
	cat > /tmp/latesetup.sh <<'LATE'
n=0
while [ $n -lt 60 ]; do
	for s in /proc/[0-9]*; do
		case "$(tr '\0' ' ' < $s/cmdline 2>/dev/null)" in
		# (under binfmt a command line starts with the interpreter's path)
		*"sleep 1 ") pp=$(sed -n 's/^PPid:[[:space:]]*//p' $s/status 2>/dev/null)
			case "$(tr '\0' ' ' < /proc/$pp/cmdline 2>/dev/null)" in *"sh /tmp/postinst ") n=60 ;; esac ;;
		esac
	done
	[ $n -ge 60 ] || { sleep 1; n=$((n+1)); }
done
sleep 2
kill $(cat /tmp/wireguard/wg0.retry.pid)
( sh -c "sleep 120; :" ./wireguard.sh wireguard setup wg0 "{\"private_key\":\"KEY\"}" wg0 & echo $! > /tmp/wireguard/wg0.retry.pid; echo $! > /tmp/.lateretry )
LATE
	cat > /tmp/netifd.sh <<'NETIFD'
sh /tmp/latesetup.sh ./wireguard.sh wireguard setup wg0 '{"private_key":"KEY"}' wg0 &
echo $! > /tmp/.latesetup
sleep 200
NETIFD
	/tmp/netifd /bin/sh /tmp/netifd.sh & nf=$!
	n=0; while [ ! -f /tmp/.latesetup ] && [ $n -lt 10 ]; do sleep 1; n=$((n+1)); done; sleep 1
	echo "--- setup running: $(pidof netifd | wc -w) netifd, its parent $([ "$(sed -n 's/^PPid:[[:space:]]*//p' /proc/$(cat /tmp/.latesetup)/status)" = "$(pidof netifd)" ] && echo netifd)" >> /tmp/rec.log
fi
# MODE=hup: the installer's terminal hangs up while opkg goes on (the whole process group gets SIGHUP)
[ "$MODE" = hup ] && trap 'echo "--- the installer got SIGHUP" >> /tmp/rec.log' HUP
# MODE=instcut: as short; the installer is cut once its first 'down' reached netifd (the ubus stub)
[ "$MODE" = instcut ] && { trap 'echo "--- the installer got SIGHUP" >> /tmp/rec.log' HUP; : > /tmp/.instcut; }
# MODE=killcut (nohostroute 1, a peer pending: a handoff) and shortcut (as short: a restart owed): the installer is cut
# after it stopped the previous retry, as the handoff copies its pending list (the cp shim), or at its first look at
# wg0's endpoints (the wg stub), and run again (opkg configure)
case "$MODE" in killcut|shortcut|replaydown|norecpid|secondcut|emptycut|replay) trap 'echo "--- the installer got SIGHUP" >> /tmp/rec.log' HUP ;; esac
case "$MODE" in shortcut|replaydown|norecpid) : > /tmp/.wgcut ;; esac
[ "$MODE" = killcut ] && cat > /tmp/.cp-hook <<'HOOK'
for s in /proc/[0-9]*; do case "$(tr '\0' ' ' < $s/cmdline 2>/dev/null)" in *"sh /tmp/postinst ")
	pp=$(sed -n 's/^PPid:[[:space:]]*//p' $s/status)
	case "$(tr '\0' ' ' < /proc/$pp/cmdline 2>/dev/null)" in *"sh /tmp/postinst ") ;; *) pi=${s#/proc/} ;; esac ;; esac; done
echo "--- the installer was cut at its copy of the pending list" >> /tmp/rec.log
g=$(cut -d' ' -f5 /proc/$pi/stat); kill -9 $pi
for s in /proc/[0-9]*; do [ "${s#/proc/}" != $$ ] && [ "$(cut -d' ' -f5 $s/stat 2>/dev/null)" = "$g" ] && kill -HUP ${s#/proc/} 2>/dev/null; done
HOOK
# MODE=succrace: as short; netifd sets wg0 up again under this handler as the postinst launches its restart
[ "$MODE" = succrace ] && echo "./wireguard.sh wireguard setup wg0 '{\"private_key\":\"PRIVKEY\",\"listen_port\":51820}' wg0" > /tmp/.succrace
# netifd doesn't take the restart's 'up' (upfail, unsafefail, ifupafter, gone, disabled; upfaildir: with a file of
# another name in /tmp/wireguard, which stays; uponce: its first 'up' only), or its 'down' (downfail; its 'up' is taken);
# the postinst is then run again (the package installed again), netifd answering again. In between: ifupafter: the
# operator's ifup sets wg0 up (link 12); gone: wg0 is taken out of the configuration; disabled: it is disabled in it
case "$MODE" in upfail|upfaildump|unsafefail|ifupafter|gone|disabled|upfaildir|norecup) : > /tmp/.fail-up ;; uponce) echo once > /tmp/.fail-up ;;
downfail) : > /tmp/.fail-down ;; esac
[ "$MODE" = upfaildir ] && : > /tmp/wireguard/other
# MODE=stalerec, unsafestale: a record of an earlier run is there (link 9), and an earlier handler has set wg0 up since
# (link 11, with a retry of its own)
case "$MODE" in stalerec|unsafestale) mkdir -m 0700 /var/run/wireguard-netifd; echo 9 > /var/run/wireguard-netifd/wg0.legacy-owed ;; esac
case "$MODE" in secondcut|emptycut) : > /tmp/.rlcut ;; esac
[ "$MODE" = replay ] && : > /tmp/.ssdcut
case "$MODE" in oursbusy|oursdown) true ;; *) false ;; esac && { n=0; while [ ! -f /tmp/.inset ] && [ $n -lt 8 ]; do sleep 1; n=$((n+1)); done; echo "--- old retry in its wg set: $([ -f /tmp/.inset ] && echo yes || echo no)" >> /tmp/rec.log; }
case "$MODE" in stopcut|stopcut2|holdstall) : > /tmp/.pgrep-cut ;; esac
# MODE=holdstall (round 22): as stopcut, and the installer stalls for 12 s between starting the hold's watcher and the
# STOP (a line the test puts into its copy of the postinst, see run_postinst)
[ "$MODE" = holdstall ] && : > /tmp/.holdstall
case "$MODE" in holdwake|holdwake2) : > /tmp/.stopstall ;; esac
case "$MODE" in rehandcut|handrecfail|handdown) : > /tmp/.hcut1 ;; esac
case "$MODE" in predown|predowncut) : > /tmp/.hcut2 ;; esac
[ "$MODE" = exitnow ] && : > /tmp/.exitnow
# MODE=spoof (round 25, third independent review): an unrelated process whose arguments read as this handler's retry of wg0's link
[ "$MODE" = spoof ] && { sh -c 'sleep 60; :' wireguard-endpoint-retry wg0 "$(cat /sys/class/net/wg0/ifindex)" x </dev/null >/dev/null 2>&1 & echo "--- an unrelated process: $(tr '\0' ' ' < /proc/$!/cmdline)" >> /tmp/rec.log; }
sh /tmp/postinst > /tmp/postinst.out 2>&1; echo "--- postinst rc=$?" >> /tmp/rec.log
case "$MODE" in spoof|exitnow) sleep 2; R=/var/run/wireguard-netifd; echo "--- after the run: record $(cat $R/wg0.legacy-owed 2>/dev/null); pending: $(cat $R/wg0.pending 2>/dev/null | tr '\n' '|'); retry $(p=$(cat $R/wg0.retry.pid 2>/dev/null); [ -n "$p" ] && [ -d /proc/$p ] && tr '\0' ' ' < /proc/$p/cmdline || echo none)" >> /tmp/rec.log; sed 's/^/  out: /' /tmp/postinst.out >> /tmp/rec.log ;; esac
[ "$MODE" = handnostart ] && { sleep 2; R=/var/run/wireguard-netifd; echo "--- after the run: record $(cat $R/wg0.legacy-owed 2>/dev/null); pending: $(cat $R/wg0.pending 2>/dev/null | tr '\n' '|'); retry $(p=$(cat $R/wg0.retry.pid 2>/dev/null); [ -n "$p" ] && [ -d /proc/$p ] && echo running || echo none)" >> /tmp/rec.log; }
if [ "$MODE" = rehandcut ] || [ "$MODE" = handrecfail ]; then
	R=/var/run/wireguard-netifd
	sed 's/^/  out1: /' /tmp/postinst.out >> /tmp/rec.log
	echo "--- after run 1: record $(cat $R/wg0.legacy-owed 2>/dev/null); pending: $(cat $R/wg0.pending 2>/dev/null | tr '\n' '|'); retry.pid $([ -f $R/wg0.retry.pid ] && echo there || echo none); ifindex $(cat /sys/class/net/wg0/ifindex 2>/dev/null)" >> /tmp/rec.log
	if [ "$MODE" = rehandcut ]; then : > /tmp/.hcut2; else
		# the configuration changed since (P1's port): the handover's row is stale; the record can't be written; netifd doesn't take an 'up'
		uci set network.@wireguard_wg0[0].endpoint_port=51821; uci commit network; : > /tmp/.mv-fail; : > /tmp/.fail-up
	fi
	sh /tmp/postinst > /tmp/postinst.out 2>&1; echo "--- postinst (run 2) rc=$?" >> /tmp/rec.log
	sed 's/^/  out2: /' /tmp/postinst.out >> /tmp/rec.log
	rm -f /tmp/.mv-fail /tmp/.fail-up
	echo "--- after run 2: record $(cat $R/wg0.legacy-owed 2>/dev/null); pending: $(cat $R/wg0.pending 2>/dev/null | tr '\n' '|'); pending.handoff: $(cat $R/wg0.pending.handoff 2>/dev/null | tr '\n' '|'); retry.pid $([ -f $R/wg0.retry.pid ] && echo there || echo none); ifindex $(cat /sys/class/net/wg0/ifindex 2>/dev/null)" >> /tmp/rec.log
	echo "--- run 3" >> /tmp/rec.log
	sh /tmp/postinst > /tmp/postinst.out 2>&1; echo "--- postinst (run 3) rc=$?" >> /tmp/rec.log
fi
if [ "$MODE" = handdown ] || [ "$MODE" = predown ] || [ "$MODE" = predowncut ]; then
	R=/var/run/wireguard-netifd
	sed 's/^/  out1: /' /tmp/postinst.out >> /tmp/rec.log
	echo "--- after run 1: record $(cat $R/wg0.legacy-owed 2>/dev/null); pending: $(cat $R/wg0.pending 2>/dev/null | tr '\n' '|'); ifindex $(cat /sys/class/net/wg0/ifindex 2>/dev/null)" >> /tmp/rec.log
	: > /tmp/.hdown; case "$MODE" in handdown|predowncut) : > /tmp/.drcut ;; esac
	echo "--- run 2" >> /tmp/rec.log
	sh /tmp/postinst > /tmp/postinst.out 2>&1; echo "--- postinst (run 2) rc=$?" >> /tmp/rec.log
	sed 's/^/  out2: /' /tmp/postinst.out >> /tmp/rec.log
	echo "--- after run 2: record $(cat $R/wg0.legacy-owed 2>/dev/null); ifindex $(cat /sys/class/net/wg0/ifindex 2>/dev/null)" >> /tmp/rec.log
	rm -f /tmp/.hdown /tmp/.drcut
	echo "--- run 3" >> /tmp/rec.log
	sh /tmp/postinst > /tmp/postinst.out 2>&1; echo "--- postinst (run 3) rc=$?" >> /tmp/rec.log
fi
case "$MODE" in ourscut|ourscut2|ourscutdown|ourscutdown2|ourscutrep|oursrepcut|oursrepcut2|keepcut|keepcut2|keepcut3) sed 's/^/  out: /' /tmp/postinst.out >> /tmp/rec.log; sed 's/^/  wgstate-after-cut: /' /tmp/.wgstate-wg0 >> /tmp/rec.log
	echo "--- owed records after the cut: $(ls /var/run/wireguard-netifd/*.legacy-owed 2>/dev/null | wc -l) ($(cat /var/run/wireguard-netifd/wg0.legacy-owed 2>/dev/null))" >> /tmp/rec.log; sleep 2
	case "$MODE" in ourscutdown|ourscutdown2|oursrepcut|oursrepcut2) rm -rf /sys/class/net/wg0 /tmp/.link-wg0; echo "--- the operator's ifdown before the run again" >> /tmp/rec.log ;; esac
	[ "$MODE" = ourscutrep ] && : > /tmp/.wg-ka-fail
	# (keepcut3, round 24: the retry, let go by the watcher, wakes before the run again (its sleep ended) and ends at
	# that try, its link an older one)
	[ "$MODE" = keepcut3 ] && { kill $(pgrep -P $old) 2>/dev/null; n=0; while kill -0 $old 2>/dev/null && [ $n -lt 10 ]; do sleep 1; n=$((n+1)); done
		echo "--- the retry woke after the cut and $(kill -0 $old 2>/dev/null && echo "is still running" || echo "has ended") before the run again" >> /tmp/rec.log; }
	sh /tmp/postinst > /tmp/postinst.out 2>&1; echo "--- postinst (again) rc=$?" >> /tmp/rec.log ;; esac
# (stopcut2: the operator's ifdown after the cut; the retry's sleep ends meanwhile; the postinst run again)
[ "$MODE" = stopcut2 ] && { rm -rf /sys/class/net/wg0 /tmp/.link-wg0; echo "--- the operator's ifdown; the retry's sleep ends meanwhile" >> /tmp/rec.log; sleep 62
	sh /tmp/postinst >> /tmp/postinst.out 2>&1; echo "--- postinst (again) rc=$?" >> /tmp/rec.log
	echo "--- retry state after the second run: $(sed -n 's/^State:[[:space:]]*//p' /proc/$old/status 2>/dev/null)" >> /tmp/rec.log; kill -CONT $old; }
case "$MODE" in holdkill2|holdnopid) ;; *) false ;; esac && { sleep 5; echo "--- retry state 5 s after the kill: $(sed -n 's/^State:[[:space:]]*//p' /proc/$old/status 2>/dev/null)" >> /tmp/rec.log
	sh /tmp/postinst > /tmp/postinst.out 2>&1; echo "--- postinst (again) rc=$?" >> /tmp/rec.log; sed 's/^/  out2: /' /tmp/postinst.out >> /tmp/rec.log; }
case "$MODE" in holdnostart|holdspoof) ;; *) false ;; esac && { sleep 5; echo "--- retry state 5 s after the run (or the kill): $(sed -n 's/^State:[[:space:]]*//p' /proc/$old/status 2>/dev/null)" >> /tmp/rec.log; kill -CONT $old; }
[ "$MODE" = holdkill ] && { sleep 5; echo "--- retry state 5 s after the kill: $(sed -n 's/^State:[[:space:]]*//p' /proc/$old/status 2>/dev/null)" >> /tmp/rec.log; kill -CONT $old; }
[ "$MODE" = holdstall ] && { sleep 15; echo "--- retry state 15 s after the cut: $(sed -n 's/^State:[[:space:]]*//p' /proc/$old/status 2>/dev/null)" >> /tmp/rec.log; kill -CONT $old; }
[ "$MODE" = stopcut ] && { sleep 12; echo "--- retry state 12 s after the cut: $(sed -n 's/^State:[[:space:]]*//p' /proc/$old/status 2>/dev/null)" >> /tmp/rec.log; kill -CONT $old; }
# (midlong: a retry left to finish its own 'up' ends after the postinst)
[ "$MODE" = midlong ] && { n=0; while kill -0 $old 2>/dev/null && [ $n -lt 45 ]; do sleep 1; n=$((n+1)); done; }
case "$MODE" in killcut|shortcut|replaydown|norecpid|norecup|norecok|upfail|upfaildump|upfaildir|unsafefail|downfail|ifupafter|gone|disabled|secondcut|emptycut|replay|convfail|handcut|handend|handowefail)
	rm -f /tmp/.fail-up /tmp/.fail-down
	[ "$MODE" = handowefail ] && { rmdir /var/run/wireguard-netifd/.wg0.legacy-owed.* 2>/dev/null; echo "--- after the first run: record $(cat /var/run/wireguard-netifd/wg0.legacy-owed 2>/dev/null)" >> /tmp/rec.log; }
	[ "$MODE" = convfail ] && { rmdir /var/run/wireguard-netifd/.wg0.legacy-owed.w; echo "--- the record: $(cat /var/run/wireguard-netifd/wg0.legacy-owed 2>/dev/null); ifindex $(cat /sys/class/net/wg0/ifindex 2>/dev/null)" >> /tmp/rec.log; }
	if [ "$MODE" = handend ]; then
		R=/var/run/wireguard-netifd; hp=$(cat $R/wg0.retry.pid 2>/dev/null)
		echo "--- after the cut: record $(cat $R/wg0.legacy-owed 2>/dev/null); this handler's retry $([ -n "$hp" ] && [ -d /proc/$hp ] && echo alive || echo gone); pending: $(cat $R/wg0.pending 2>/dev/null | tr '\n' '|')" >> /tmp/rec.log
		# this handler's retry resolves P1 (its endpoint set) and ends as it does (rm -f pidfile pending): the PID file
		# is gone before the run again looks, the list only after the final loop's look, as the handover copies it
		wg set wg0 peer P1 endpoint 203.0.113.5:51820 persistent-keepalive 25 >/dev/null 2>&1
		kill $hp 2>/dev/null; n=0; while [ -d /proc/$hp ] && [ $n -lt 10 ]; do sleep 1; n=$((n+1)); done; rm -f $R/wg0.retry.pid
		echo 'rm -f /var/run/wireguard-netifd/wg0.pending; echo "--- (hook) this handler retry ended: its list removed, after the final loop looked, before the handover copied it" >> /tmp/rec.log' > /tmp/.cp-hook
		sed 's/^/  wgstate-before-again: /' /tmp/.wgstate-wg0 >> /tmp/rec.log
	fi
	if [ "$MODE" = handcut ] || [ "$MODE" = handowefail ]; then
		echo "peer.example 203.0.113.5" > /tmp/.resolve; ACTION=ifup INTERFACE=wan sh /tmp/hook
		n=0; while [ -f /var/run/wireguard-netifd/wg0.retry.pid ] && [ $n -lt 15 ]; do sleep 1; n=$((n+1)); done
		echo "--- this handler's retry $([ -f /var/run/wireguard-netifd/wg0.retry.pid ] && echo "still running" || echo "has ended"); record: $(cat /var/run/wireguard-netifd/wg0.legacy-owed 2>/dev/null)" >> /tmp/rec.log
		sed 's/^/  wgstate-handed: /' /tmp/.wgstate-wg0 >> /tmp/rec.log; echo "peer.example 203.0.113.6" > /tmp/.resolve
	fi
	echo "--- owed records after the first run: $(ls /var/run/wireguard-netifd/*.legacy-owed 2>/dev/null | wc -l)" >> /tmp/rec.log
	# replay: the restart's worker has set wg0 up again (link 12); the operator then takes wg0 down (ifdown)
	if [ "$MODE" = replay ]; then
		sleep 6; echo "--- after the restart: $(ls /var/run/wireguard-netifd/*.legacy-owed 2>/dev/null | wc -l) owed records" >> /tmp/rec.log
		ubus call network.interface down '{ "interface": "wg0" }'; rm -rf /sys/class/net/wg0 /tmp/.link-wg0
		echo "--- the operator's ifdown" >> /tmp/rec.log
	fi
	[ "$MODE" = ifupafter ] && { ( cd /lib/netifd/proto && ./wireguard.sh wireguard setup wg0 '{"private_key":"PRIVKEY","listen_port":51820}' wg0 >/dev/null 2>&1 )
		echo "--- the operator's ifup: ifindex $(cat /sys/class/net/wg0/ifindex)" >> /tmp/rec.log; }
	[ "$MODE" = upfaildump ] && { : > /tmp/.dump-fail; echo "--- before the run again: record $(cat /var/run/wireguard-netifd/wg0.legacy-owed 2>/dev/null); ifindex $(cat /sys/class/net/wg0/ifindex 2>/dev/null); netifd can't be asked now" >> /tmp/rec.log; }
	[ "$MODE" = gone ] && { uci delete network.wg0; uci commit network; : > /tmp/.netifd-nowg0; }
	# replaydown: as shortcut, and the operator takes wg0 down just before the second run's restart worker
	[ "$MODE" = replaydown ] && : > /tmp/.ssddown
	[ "$MODE" = norecok ] && { rmdir /var/run/wireguard-netifd/wg0.legacy-owed; echo "--- legacy retry $(kill -0 $old 2>/dev/null && echo alive || echo gone) after the first run; the record can be written now" >> /tmp/rec.log; }
	[ "$MODE" = disabled ] && { uci set network.wg0.disabled=1; uci commit network; : > /tmp/.netifd-nowg0; }
	sed 's/^/  out: /' /tmp/postinst.out >> /tmp/rec.log; sleep 1
	echo "--- the postinst run again" >> /tmp/rec.log
	sh /tmp/postinst > /tmp/postinst.out 2>&1; echo "--- postinst (again) rc=$?" >> /tmp/rec.log ;;
esac
[ "$MODE" = hup ] && { kill -HUP 0; sleep 1; }
if [ "$MODE" = wait ]; then
	kill -0 $(cat /tmp/.latesetup) 2>/dev/null && echo "--- setup still running" >> /tmp/rec.log
	[ -f /tmp/.lateretry ] && kill -0 $(cat /tmp/.lateretry) 2>/dev/null && echo "--- its retry alive" >> /tmp/rec.log
	for s in /proc/[0-9]*; do case "$(tr '\0' ' ' < $s/cmdline 2>/dev/null)" in *private_key*KEY*) echo "--- a process holds the key: $(tr '\0' ' ' < $s/cmdline)" >> /tmp/rec.log ;; esac; done
	kill $nf 2>/dev/null
fi
sed 's/^/  out: /' /tmp/postinst.out >> /tmp/rec.log
case "$MODE" in keeplock|keepnolock) true ;; *) false ;; esac && [ -f /tmp/.karace.run ] && { n=0; while [ ! -f /tmp/.setup-done ] && [ $n -lt 40 ]; do sleep 1; n=$((n+1)); done; echo "--- the operator's ifup: ifindex $(cat /sys/class/net/wg0/ifindex)" >> /tmp/rec.log; }
[ "$MODE" = keeprace ] && { n=0; while [ ! -f /tmp/.setup-done ] && [ $n -lt 40 ]; do sleep 1; n=$((n+1)); done; echo "--- the operator's ifup: ifindex $(cat /sys/class/net/wg0/ifindex)" >> /tmp/rec.log; }
case "$MODE" in oursbusy|oursdown) sleep 5 ;; oursother|oursother2) sleep 10 ;; esac
case "$MODE" in cutset|fastother|showfail|keepfail|keeprace|keeplock|keepnolock|oursbusy|oursother|oursother2|oursfail|oursfail2|oursrep|oursrepcut|oursrepcut2|ourscut|ourscut2|ourscutdown|ourscutdown2|ourscutrep|convfail|holdwake2|keepcut|keepcut2|keepcut3|holdkill2|holdnopid|holdnostart|holdspoof) sed 's/^/  wgstate-postinst: /' /tmp/.wgstate-wg0 >> /tmp/rec.log ;; esac
sleep 1
[ "$MODE" = instcut ] && sleep 3
# netifd acts on the last request: after a 'down' with no 'up' after it, its teardown deletes the link
[ "$(grep -o 'network.interface [a-z]*' /tmp/rec.log | tail -n 1)" = "network.interface down" ] &&
	{ rm -rf /sys/class/net/wg0 /tmp/.link-wg0; echo "--- netifd: wg0 torn down" >> /tmp/rec.log; }
[ "$MODE" = race ] && { n=0; while [ ! -f /tmp/.setup-done ] && [ $n -lt 15 ]; do sleep 1; n=$((n+1)); done; sleep 1; }
kill -0 $old 2>/dev/null && echo "--- legacy retry alive" >> /tmp/rec.log
[ -f /tmp/.oldpid2 ] && kill -0 $(cat /tmp/.oldpid2) 2>/dev/null && echo "--- older retry alive" >> /tmp/rec.log
[ -e /tmp/wireguard ] && echo "--- /tmp/wireguard left" >> /tmp/rec.log
echo "--- owed records: $(ls /var/run/wireguard-netifd/*.legacy-owed 2>/dev/null | wc -l)" >> /tmp/rec.log
echo "--- ifindex $(cat /sys/class/net/wg0/ifindex 2>/dev/null) link $([ -e /tmp/.link-wg0 ] && echo up || echo gone)" >> /tmp/rec.log
p=$(cat /var/run/wireguard-netifd/wg0.retry.pid 2>/dev/null)
if [ -n "$p" ] && [ -d /proc/$p ]; then
	echo "--- new retry running: $(tr '\0' ' ' < /proc/$p/cmdline)" >> /tmp/rec.log
	sed 's/^/  pending: /' /var/run/wireguard-netifd/wg0.pending >> /tmp/rec.log
	case "$MODE" in short|instcut|race|keyless|successor|killcut|shortcut|replaydown|succrace|stalerec) sed 's/^/  wgstate: /' /tmp/.wgstate-wg0 >> /tmp/rec.log; exit 0 ;; esac
	echo "--- resolvable now" >> /tmp/rec.log
	case "$MODE" in succres|handcut|handowefail) ;; *) echo "peer.example 203.0.113.5" > /tmp/.resolve ;; esac; ACTION=ifup INTERFACE=wan sh /tmp/hook
	n=0; while [ -d /proc/$p ] && [ $n -lt 20 ]; do sleep 1; n=$((n+1)); done
	[ -d /proc/$p ] && echo "--- new retry still running" >> /tmp/rec.log
fi
sed 's/^/  wgstate: /' /tmp/.wgstate-wg0 >> /tmp/rec.log
if [ "$MODE" = slowset ] || [ "$MODE" = stuck ] || [ "$MODE" = slowother ] || [ "$MODE" = stuckother ] || [ "$MODE" = fastother ] || [ "$MODE" = showfail ]; then
	case "$MODE" in slowother|stuckother|fastother|showfail) old=$(cat /tmp/.oldpid2) ;; esac
	n=0; while kill -0 $old 2>/dev/null && [ $n -lt 45 ]; do sleep 1; n=$((n+1)); done
	# (stuck: past the end of the killed command's 50 s, had it gone on)
	case "$MODE" in stuck|stuckother) sleep 20 ;; esac
	sed 's/^/  wgstate-final: /' /tmp/.wgstate-wg0 >> /tmp/rec.log
fi
"""


def static_elf(path):
    """True for an ELF file without a program interpreter (statically linked, or static-pie)."""
    try:
        with open(path, "rb") as f:
            h = f.read(64)
            if h[:4] != b"\x7fELF" or h[4] != 2:
                return False
            phoff, phentsize, phnum = (int.from_bytes(h[32:40], "little"), int.from_bytes(h[54:56], "little"),
                                       int.from_bytes(h[56:58], "little"))
            f.seek(phoff)
            ph = f.read(phentsize * phnum)
        return not any(int.from_bytes(ph[i * phentsize:i * phentsize + 4], "little") == 3 for i in range(phnum))
    except (OSError, IndexError):
        return False


def static_qemu_arm():
    """A statically linked qemu-arm: qemu-arm-static, the qemu-arm binfmt handler's interpreter, or a static qemu-arm."""
    cands = [shutil.which("qemu-arm-static"), "/usr/bin/qemu-arm-static"]
    try:
        for l in open("/proc/sys/fs/binfmt_misc/qemu-arm"):
            if l.startswith("interpreter "):
                cands.append(l.split(None, 1)[1].strip())
    except OSError:
        pass
    cands.append(shutil.which("qemu-arm"))
    for c in cands:
        if c and os.path.isfile(c) and static_elf(os.path.realpath(c)):
            return os.path.realpath(c)
    return None


def run_postinst(rootfs, handler, postinst, usrbin, nohostroute, workdir, nolink=False, mode=""):
    tmp, sysd, etc, netifd = (os.path.join(workdir, d) for d in ("tmp", "sys", "etc-config", "netifd"))
    for d in (tmp, sysd, etc):
        os.makedirs(d)
    os.makedirs(os.path.join(sysd, "module", "wireguard"))
    shutil.copytree(os.path.join(rootfs, "lib/netifd"), netifd, symlinks=True)
    shutil.copy(handler, os.path.join(netifd, "proto", "wireguard.sh"))
    os.chmod(os.path.join(netifd, "proto", "wireguard.sh"), 0o755)
    shutil.copy(postinst, os.path.join(tmp, "postinst"))
    if mode in ("ourscut", "ourscut2", "ourscutdown", "ourscutdown2", "ourscutrep", "keepcut", "keepcut2", "keepcut3"):
        # (the cut: at the start of keptoff, which runs once the retry is stopped)
        t = open(os.path.join(tmp, "postinst")).read()
        h = t.index("\nkeptoff() {\n") + len("\nkeptoff() {\n")
        open(os.path.join(tmp, "postinst"), "w").write(t[:h] + "  [ -f /tmp/.kocut ] && { rm -f /tmp/.kocut; echo \"--- the installer "
                                                      "was cut after the stop, before the keepalive repair\" >> /tmp/rec.log; kill -9 $$; }\n" + t[h:])
        open(os.path.join(tmp, ".kocut"), "w").write("")
    if mode in ("oursrepcut", "oursrepcut2"):
        # (the cut: at the start of do_restart)
        t = open(os.path.join(tmp, "postinst")).read()
        h = t.index("\ndo_restart() {\n") + len("\ndo_restart() {\n")
        open(os.path.join(tmp, "postinst"), "w").write(t[:h] + "  [ -f /tmp/.kocut ] && { rm -f /tmp/.kocut; echo \"--- the installer "
                                                      "was cut after the failed repair, before the restart\" >> /tmp/rec.log; kill -9 $$; }\n" + t[h:])
        open(os.path.join(tmp, ".kocut"), "w").write("")
    if mode in ("holdkill", "holdkill2", "holdnostart", "holdspoof", "holdnopid"):
        # (the kill: at the start of keptoff, the retry held; every process of the installer's, its subshells too, as a
        # kill of its whole process group)
        t = open(os.path.join(tmp, "postinst")).read()
        h = t.index("\nkeptoff() {\n") + len("\nkeptoff() {\n")
        open(os.path.join(tmp, "postinst"), "w").write(t[:h] + "  [ -f /tmp/.kokill ] && { rm -f /tmp/.kokill; echo \"--- the installer's "
                                                      "process group was killed at the keepalive repair\" >> /tmp/rec.log; for s in /proc/[0-9]*; do "
                                                      "[ \"${s#/proc/}\" = $$ ] || case \"$(tr '\\0' ' ' < $s/cmdline 2>/dev/null)\" in *\"sh /tmp/postinst \"*) kill -9 ${s#/proc/} ;; esac; done; kill -9 $$; }\n" + t[h:])
        open(os.path.join(tmp, ".kokill"), "w").write("")
    if mode in ("holdwake", "holdwake2"):
        # (the stall: at the start of stop(), once the retry is held; its sleep ends meanwhile)
        t = open(os.path.join(tmp, "postinst")).read()
        h = t.index("\nstop() {\n") + len("\nstop() {\n")
        open(os.path.join(tmp, "postinst"), "w").write(t[:h] + "  [ -f /tmp/.stopstall ] && { rm -f /tmp/.stopstall; echo \"--- the "
                                                      "installer stalls 14 s after the STOP, before the TERM; the retry's sleep ends\" >> /tmp/rec.log; "
                                                      "echo \"--- retry state at the stall: $(sed -n 's/^State:[[:space:]]*//p' /proc/$1/status)\" >> /tmp/rec.log; "
                                                      "kill $(pgrep -P \"$1\") 2>/dev/null; sleep 14; }\n" + t[h:])
    if mode in ("handcut", "handend", "handowefail"):
        # (the cut: once the handover has started this handler's retry, before its record goes)
        t = open(os.path.join(tmp, "postinst")).read()
        h = t.index("\n", t.index('handoff "$i" "$p" "$x"; r=$?')) + 1
        open(os.path.join(tmp, "postinst"), "w").write(t[:h] + "      [ -f /tmp/.handcut ] && [ \"$r\" = 0 ] && { rm -f /tmp/.handcut; echo \"--- the "
                                                      "installer was cut after the handover, before its record went\" >> /tmp/rec.log; kill -9 $$; }\n" + t[h:])
    if mode in ("handowefail",):
        # (round 24: the handover's record can't be written: a directory in place of its temporary file, as for a full
        # tmpfs; only while /tmp/.howefail is there)
        t = open(os.path.join(tmp, "postinst")).read()
        h = t.rindex("\n", 0, t.index('owe "$1" "hand:$3"')) + 1
        t = t[:h] + ("    [ -f /tmp/.howefail ] && { rm -f /tmp/.howefail; mkdir \"$od/.$1.legacy-owed.$$\"; echo \"--- the handover's "
                     "record can't be written (a directory in place of its temporary file)\" >> /tmp/rec.log; }\n") + t[h:]
        open(os.path.join(tmp, "postinst"), "w").write(t)
    if mode == "holdkill2":
        # (round 24: as holdkill, and the hold's watcher can't be started in a session of its own (mktemp fails, as for a
        # full tmpfs): the fallback subshell, in the installer's process group, is killed with it)
        t = open(os.path.join(tmp, "postinst")).read()
        a = "  _ht=$(mktemp -d /tmp/wg-postinst.XXXXXX) || return 1"
        if a in t:
            h = t.index(a)
            t = t[:h] + "  _ht=$([ ! -f /tmp/.hmkfail ] && mktemp -d /tmp/wg-postinst.XXXXXX) || return 1" + t[h + len(a):]
        else:
            # (a postinst before round 25: a fallback subshell when mktemp fails)
            a = "  if _ht=$(mktemp -d /tmp/wg-postinst.XXXXXX); then"
            h = t.index(a)
            t = t[:h] + "  if [ ! -f /tmp/.hmkfail ] && _ht=$(mktemp -d /tmp/wg-postinst.XXXXXX); then" + t[h + len(a):]
        open(os.path.join(tmp, "postinst"), "w").write(t)
    if mode in ("protorecfail", "protorecfaildump"):
        # (round 25: the record can't be made a restart's: a directory in place of its temporary file, as for a full
        # tmpfs; only while /tmp/.rrfail is there)
        t = open(os.path.join(tmp, "postinst")).read()
        a = '    owe "$i" "restart:$x" && {'
        h = t.index(a)
        t = t[:h] + ("    [ -f /tmp/.rrfail ] && { rm -f /tmp/.rrfail; mkdir \"$od/.$i.legacy-owed.$$\"; echo \"--- the record can't be "
                     "made a restart's (a directory in place of its temporary file)\" >> /tmp/rec.log; }\n") + t[h:]
        open(os.path.join(tmp, "postinst"), "w").write(t)
    if mode in ("handdown", "predown", "predowncut"):
        # review3: the operator's ifdown inside handoff, once it holds the lock, before it reads the link (only while
        # /tmp/.hdown is there); the installer cut at the start of do_restart (only while /tmp/.drcut is there)
        t = open(os.path.join(tmp, "postinst")).read()
        a = '    x=$(cat "/sys/class/net/$1/ifindex" 2>/dev/null)\n'
        h = t.index(a)
        t = t[:h] + ("    [ -f /tmp/.hdown ] && { rm -f /tmp/.hdown; echo 'ubus call network.interface down { \"interface\": \"wg0\" } (the operator)' >> /tmp/rec.log; "
                     "rm -rf /sys/class/net/wg0 /tmp/.link-wg0 /tmp/.wgstate-wg0 /var/run/wireguard-netifd/wg0.pending; echo \"--- the operator's ifdown inside the handover (link deleted)\" >> /tmp/rec.log; }\n") + t[h:]
        a = "\ndo_restart() {\n"
        h = t.index(a) + len(a)
        t = t[:h] + ("  [ -f /tmp/.drcut ] && { rm -f /tmp/.drcut; echo \"--- the installer was cut at its restart of $1 (record: $(cat /var/run/wireguard-netifd/wg0.legacy-owed 2>/dev/null))\" >> /tmp/rec.log; kill -9 $$; }\n") + t[h:]
        open(os.path.join(tmp, "postinst"), "w").write(t)
    if mode in ("rehandcut", "handrecfail", "handdown", "predown", "predowncut"):
        # review1: cut1 inside handoff once its record is written (cand) / at the same point (head), before its retry starts;
        # cut2 just after handoff truncated wg0's pending list (only while /tmp/.hcut2 is there)
        t = open(os.path.join(tmp, "postinst")).read()
        a = "    # in a session of its own (as netifd's child is outside any terminal)"
        h = t.index(a)
        t = t[:h] + ("    [ -f /tmp/.hcut1 ] && { rm -f /tmp/.hcut1; echo \"--- cut1: the installer was cut in the handover, before its "
                     "retry started (record: $(cat /var/run/wireguard-netifd/wg0.legacy-owed 2>/dev/null))\" >> /tmp/rec.log; kill -9 $$; exit 9; }\n") + t[h:]
        a = ': > "$WG_RUN/$1.pending" || exit 1\n'
        # (a version that writes the list beside it: cut just before it is put in place)
        h = t.index(a) + len(a) if a in t else t.index('    mv -f "$WG_RUN/$1.pending.w" "$WG_RUN/$1.pending"')
        t = t[:h] + ("    [ -f /tmp/.hcut2 ] && { rm -f /tmp/.hcut2; echo \"--- cut2: the installer was cut just after the handover "
                     "truncated the pending list, or before it put the new one in place (source $2)\" >> /tmp/rec.log; kill -9 $$; exit 9; }\n") + t[h:]
        open(os.path.join(tmp, "postinst"), "w").write(t)
    if mode == "holdstall":
        # (the stall: after the line of hold() that starts its watcher)
        t = open(os.path.join(tmp, "postinst")).read()
        h = t.index("\nhold() {\n")
        if "trap '' HUP INT TERM" in t[h:t.index("\n}\n", h)]:
            w = t.index("\n", t.index("trap '' HUP INT TERM", h)) + 1
        else:
            # (round 25: no fallback subshell; the watcher found running, just before the STOP)
            w = t.index('  kill -STOP "$1" 2>/dev/null\n}\n', h)
        open(os.path.join(tmp, "postinst"), "w").write(t[:w] + "  [ -f /tmp/.holdstall ] && { rm -f /tmp/.holdstall; echo \"--- the "
                                                      "installer stalls 12 s between the watcher's start and the STOP\" >> /tmp/rec.log; sleep 12; }\n" + t[w:])
    shutil.copy(HOOK, os.path.join(tmp, "hook"))
    if mode == "wait":
        # a process named netifd (its comm) running the ARM shell: the host's static qemu-arm under that name (it runs
        # inside the sandbox, without the host's libraries: a dynamically linked qemu-arm can't)
        qemu = static_qemu_arm()
        if not qemu:
            return ["(no recording) the wait case needs a statically linked qemu-arm on the host (qemu-arm-static, or the "
                    "binfmt handler's interpreter)"]
        shutil.copy(qemu, os.path.join(tmp, "netifd"))
    open(os.path.join(tmp, "driver.sh"), "w").write(POSTINST_DRIVER.replace("PRIVKEY", K["if"][0]))
    with open(os.path.join(etc, "network"), "w") as f:
        # the peers' configuration (the postinst hands over only the rows it still asks for)
        p1 = peer("k1", public_key="P1", allowed_ips=["10.99.0.2/32"], endpoint_host="new.example" if mode in ("race", "upfaildir")
                  else "peer.example", endpoint_port="51820", persistent_keepalive="25")
        p2 = peer("k2", public_key="P2", allowed_ips=["10.99.0.3/32"], endpoint_host="198.51.100.7", endpoint_port="51820")
        peers = {"race": [p1, p2],
                 "short": [p1, p2, peer("k3", public_key="P3", allowed_ips=["10.99.0.4/32"], endpoint_host="r7b.example",
                                        endpoint_port="51822")],
                 "roam": [p1, p2, peer("k4", public_key="P4", allowed_ips=["10.99.0.5/32"])],
                 **{m: [p1, p2, peer("k3", public_key="P3", allowed_ips=["10.99.0.4/32"], endpoint_host="r7b.example",
                                     endpoint_port="51822")] for m in ("replaydown",)},
                 "shortcut": [p1, p2, peer("k3", public_key="P3", allowed_ips=["10.99.0.4/32"], endpoint_host="r7b.example",
                                           endpoint_port="51822")],
                 "replay": [p1, p2, peer("k3", public_key="P3", allowed_ips=["10.99.0.4/32"], endpoint_host="r7b.example",
                                         endpoint_port="51822")],
                 "succrace": [p1, p2, peer("k3", public_key="P3", allowed_ips=["10.99.0.4/32"], endpoint_host="r7b.example",
                                           endpoint_port="51822")],
                 **{m: [p1, p2, peer("k3", public_key="P3", allowed_ips=["10.99.0.4/32"], endpoint_host="r7b.example",
                                     endpoint_port="51822")] for m in ("shortdown", "shortdownother", "downgap", "unappshort", "upfail", "upfaildump", "uponce", "downfail", "ifupafter", "gone", "disabled", "wgonce", "norecpid", "norecok", "norecup")},
                 "instcut": [p1, p2, peer("k3", public_key="P3", allowed_ips=["10.99.0.4/32"], endpoint_host="r7b.example",
                                          endpoint_port="51822")],
                 "keyless": [peer("k0", allowed_ips=["10.99.0.9/32"], endpoint_host="nokey.example", endpoint_port="51829"),
                             p1, p2, peer("k3", public_key="P3", allowed_ips=["10.99.0.4/32"], endpoint_host="r7b.example",
                                          endpoint_port="51822")],
                 "successor": [peer("k1", public_key="P1", allowed_ips=["10.99.0.2/32"]), p2]}.get(mode, [p1, p2])
        f.write(uci([LAN, wg0(addresses=["10.99.0.1/24"], nohostroute=nohostroute)] + peers))
    stubs = os.path.join(workdir, "stubs")
    os.makedirs(stubs)
    for n in ("ip", "kmodloader", "ubus"):
        open(os.path.join(stubs, n), "w").write(STUBS[n])
        os.chmod(os.path.join(stubs, n), 0o755)
    p = subprocess.run(["bwrap", "--unshare-all", "--uid", "0", "--gid", "0", "--die-with-parent", "--new-session",
                        "--ro-bind", rootfs, "/", "--proc", "/proc", "--dev", "/dev",
                        "--ro-bind", usrbin, "/usr/bin", "--ro-bind", netifd, "/lib/netifd",
                        "--bind", etc, "/etc/config", "--bind", tmp, "/tmp", "--bind", sysd, "/sys",
                        "--ro-bind", os.path.join(stubs, "ip"), "/usr/libexec/ip-full",
                        "--ro-bind", os.path.join(stubs, "ubus"), "/bin/ubus",
                        "--ro-bind", os.path.join(stubs, "kmodloader"), "/sbin/kmodloader",
                        "--chdir", "/lib/netifd/proto", "--clearenv",
                        "--setenv", "PATH", "/usr/sbin:/usr/bin:/sbin:/bin", "--setenv", "NOLINK", "1" if nolink else "",
                        "--setenv", "MODE", mode, "--setenv", "NHR", nohostroute, "--", "/bin/sh", "/tmp/driver.sh"],
                       capture_output=True, text=True, timeout=180)
    log = os.path.join(tmp, "rec.log")
    return open(log).read().splitlines() if os.path.exists(log) else ["(no recording) " + p.stderr]


def postinst_checks(nohostroute, rec, mode=""):
    before, _, after = "\n".join(rec).partition("--- resolvable now")
    cyc = lambda t: "network.interface down" in t or "network.interface up" in t
    if mode == "empty":
        c = [("postinst rc 0", "--- postinst rc=0" in rec),
             ("the previous handler's retry is stopped", "--- legacy retry alive" not in rec),
             ("nothing pending: no retry is started", not any(l.startswith("--- new retry running") for l in rec))]
        if nohostroute == "1":
            c.append(("nohostroute 1, nothing pending: the tunnel is left up (nothing left to do)",
                      not cyc(before) and "--- ifindex 11 link up" in rec))
        else:
            c.append(("nohostroute 0, nothing pending: one down/up for the host route of the name the previous retry "
                      "had just resolved", before.count("network.interface down") == 1
                      and before.count("network.interface up") == 1))
        return c
    last = [l.split()[3] for l in rec if re.match(r"ubus call network.interface (down|up) ", l)]
    if mode == "short":
        return [("postinst rc 0", "--- postinst rc=0" in rec),
                ("the previous handler's retry is stopped", "--- legacy retry alive" not in rec),
                ("nohostroute 0, a name the previous retry had just resolved (no host route yet), another still pending: "
                 "the interface is set up again at the upgrade (down, up), as the previous retry was about to",
                 last[-2:] == ["down", "up"]),
                ("the restart reports success (no 'could not be restarted')",
                 not any("could not be restarted" in l for l in rec))]
    if mode == "instcut":
        return [("the installer is cut just after its 'down' reached netifd (the postinst killed, its process group hung up)",
                 "--- the installer was cut after its down" in rec),
                ("the interface is set up again all the same: the last request is 'up', the link not torn down",
                 bool(last) and last[-1] == "up" and "--- netifd: wg0 torn down" not in rec)]
    if mode == "killcut":
        return [("the installer is cut after it stopped the previous retry, before the handoff",
                 "--- the installer was cut at its copy of the pending list" in rec),
                ("run again, the postinst finishes the handoff from its record: this handler's retry carries the pending "
                 "peer, the tunnel not taken down", "--- postinst (again) rc=0" in rec and "--- legacy retry alive" not in rec
                 and any(l.startswith("--- new retry running: ") and "wireguard-endpoint-retry wg0 11 1 " in l for l in rec)
                 and "  pending: P1 peer.example:51820 25" in rec and not cyc(before)),
                ("nothing left behind (the record, /tmp/wireguard)", "--- owed records: 0" in rec
                 and "--- /tmp/wireguard left" not in rec)]
    if mode == "shortcut":
        return [("the installer is cut after it stopped the previous retry, before it set the interface up again",
                 "--- the installer was cut at its look at wg0's endpoints" in rec and "--- legacy retry alive" not in rec),
                ("run again, the postinst sets the interface up again from its record (down, up; the link not left torn down)",
                 "--- postinst (again) rc=0" in rec and last[-2:] == ["down", "up"] and "--- netifd: wg0 torn down" not in rec),
                ("nothing left behind (the record, /tmp/wireguard)", "--- owed records: 0" in rec
                 and "--- /tmp/wireguard left" not in rec)]
    if mode == "replaydown":
        ups = [i for i, l in enumerate(rec) if l.startswith("ubus call network.interface up ")]
        stop = rec.index("--- the operator's ifdown (before the restart's worker)") if "--- the operator's ifdown (before the restart's worker)" in rec else -1
        return [("the installer is cut before its restart, and run again; the operator's ifdown came before that run's "
                 "restart worker (the case reached its point)", "--- the installer was cut at its look at wg0's endpoints" in rec
                 and "--- postinst (again) rc=0" in rec and stop > rec.index("--- the postinst run again")),
                ("an earlier run's record (the retry stopped, its 'down' maybe sent) is still made in full: an ifdown "
                 "then is undone (down, up after it; BUILD.md rounds 13, 14 and 19), nothing owed",
                 any(i > stop for i in ups) and last[-2:] == ["down", "up"] and "--- owed records: 0" in rec)]
    if mode == "succrace":
        after_succ = "\n".join(rec).partition("--- successor set up: ifindex 12")[2]
        return [("postinst rc 0", "--- postinst rc=0" in rec),
                ("netifd set wg0 up again under this handler (link 12) as the postinst launched its restart",
                 "--- successor set up: ifindex 12" in rec),
                ("the restart, bound to the link the previous retry served (11), leaves the successor up: no 'down' after it",
                 "network.interface down" not in after_succ and "--- ifindex 12 link up" in rec
                 and any("was set up again since" in l for l in rec))]
    if mode in ("upfail", "upfaildir", "unsafefail", "downfail", "ifupafter", "gone", "disabled"):
        first, _, again = before.partition("--- the postinst run again")
        reqs = re.findall(r"^ubus call network.interface (down|up) ", again, re.M)
        what = "down" if mode == "downfail" else "up"
        c = [("netifd doesn't take the restart's '%s': reported, with what to run (ifup wg0)" % what,
              "--- netifd didn't take the " + what in first and "--- postinst rc=0" in first
              and "wg0 could not be restarted" in first and "run 'ifup wg0'" in first),
             ("one 'down' in that run, the 'up' tried %s, and the work still owed after it (its record kept)"
              % ("all the same" if what == "down" else "three times"), first.count("network.interface down") == 1
              and first.count("network.interface up") == (1 if what == "down" else 3) and "--- owed records after the first run: 1" in first)]
        if mode == "ifupafter":
            c.append(("the operator's ifup set wg0 up since (link 12): run again, the postinst leaves it up",
                      "--- the operator's ifup: ifindex 12" in rec and not reqs and "--- ifindex 12 link up" in rec))
        elif mode in ("gone", "disabled"):
            c.append(("wg0 %s since, and applied (netifd no longer has it): run again, the postinst asks netifd for "
                      "nothing and says so" % ("disabled" if mode == "disabled" else "taken out of the configuration"),
                not reqs and "wg0 is disabled or no longer configured" in "\n".join(rec)))
        else:
            c.append(("run again, the postinst sets the interface up again (down, up)", reqs == ["down", "up"]
                      and "could not be restarted" not in again))
        c.append(("nothing owed any more", "--- postinst (again) rc=0" in rec and "--- owed records: 0" in rec))
        return c
    if mode == "uponce":
        return [("netifd doesn't take the restart's first 'up': tried again in the same run, the tunnel not left down",
                 "--- netifd didn't take the up" in rec and "--- postinst rc=0" in rec and last == ["down", "up", "up"]
                 and not any("could not be restarted" in l for l in rec) and "--- netifd: wg0 torn down" not in rec),
                ("nothing owed any more", "--- owed records: 0" in rec)]
    if mode == "stalerec":
        return [("postinst rc 0, the previous handler's retry is stopped", "--- postinst rc=0" in rec
                 and "--- legacy retry alive" not in rec),
                ("an earlier run's record names an older link than the one this retry serves: its pending peer is handed "
                 "over all the same, the tunnel not taken down", not cyc(before)
                 and any(l.startswith("--- new retry running: ") and "wireguard-endpoint-retry wg0 11 1 " in l for l in rec)
                 and "  pending: P1 peer.example:51820 25" in rec),
                ("nothing owed any more", "--- owed records: 0" in rec)]
    if mode == "unsafestale":
        return [("postinst rc 0, the previous handler's retry is stopped", "--- postinst rc=0" in rec
                 and "--- legacy retry alive" not in rec),
                ("as unsafe, with an earlier run's record of an older link: the interface is set up again (down, up)",
                 last == ["down", "up"]),
                ("nothing owed any more", "--- owed records: 0" in rec)]
    if mode == "wgfail" and nohostroute == "1":
        return [("postinst rc 0, the previous handler's retry is stopped", "--- postinst rc=0" in rec
                 and "--- legacy retry alive" not in rec),
                ("'wg show' fails: not taken for 'nothing owed': the pending peer is handed over, the tunnel not taken down",
                 not cyc(before) and any(l.startswith("--- new retry running: ") for l in rec)
                 and "  pending: P1 peer.example:51820 25" in rec)]
    if mode in ("wgfail", "wgonce"):
        return [("postinst rc 0, the previous handler's retry is stopped", "--- postinst rc=0" in rec
                 and "--- legacy retry alive" not in rec),
                ("'wg show' fails" + (" once, a name just resolved (no host route yet)" if mode == "wgonce" else "") +
                 ": not taken for 'nothing owed': the interface is set up again (down, up), which resolves its names afresh",
                 last == ["down", "up"] and not any(l.startswith("--- new retry running") for l in rec)),
                ("nothing owed any more", "--- owed records: 0" in rec)]
    if mode in ("learned", "sameip"):
        return [("postinst rc 0, the previous handler's retry is stopped", "--- postinst rc=0" in rec
                 and "--- legacy retry alive" not in rec),
                ("the pending peer has called in (a learned endpoint): the tunnel is not taken down by the upgrade",
                 not cyc(before) and "--- ifindex 11 link up" in rec),
                ("its configured name is still retried by this handler's retry",
                 any(l.startswith("--- new retry running: ") and "wireguard-endpoint-retry wg0 11 %s " % nohostroute in l for l in rec)
                 and "  pending: P1 peer.example:51820 25" in rec),
                ("once the name resolves, the configured endpoint is set", "  wgstate: P1 203.0.113.5:51820 25" in rec)]
    if mode == "midtry":
        return [("postinst rc 0, the previous handler's retry is stopped", "--- postinst rc=0" in rec
                 and "--- legacy retry alive" not in rec),
                ("stopped in a round of tries, a pending peer's endpoint without a host route may be the one it had just "
                 "set: the interface is set up again (down, up)", last == ["down", "up"])]
    if mode == "cutrow":
        return [("a pending list cut short in its last line isn't taken for 'nothing owed': the interface is set up again "
                 "(down, up)", "--- postinst rc=0" in rec and last == ["down", "up"] and "--- owed records: 0" in rec)]
    if mode == "secondcut":
        first, _, again = before.partition("--- the postinst run again")
        return [("as second; the installer is cut at its first look at a process's output by command line (the older retry "
                 "not stopped yet)", "--- the installer was cut at its scan by command line" in first),
                ("run again, the postinst stops the older retry and leaves the tunnel up: the handoff is done (no down/up)",
                 "--- postinst (again) rc=0" in rec and not cyc(before) and "--- ifindex 11 link up" in rec
                 and "--- legacy retry alive" not in rec and "--- older retry alive" not in rec),
                ("this handler's retry still carries the pending peer", any(l.startswith("--- new retry running: ") for l in rec)),
                ("nothing owed any more", "--- owed records: 0" in rec)]
    if mode == "emptycut":
        first, _, again = before.partition("--- the postinst run again")
        return [("nohostroute 1, nothing pending, an older retry beside it: the installer is cut at its first look at a "
                 "process's output by command line (the older retry not stopped yet)", "--- the installer was cut at its scan by command line" in first
                 and "--- owed records after the first run: 1" in first),
                ("run again, the postinst stops the older retry and leaves the tunnel up (no down/up)",
                 "--- postinst (again) rc=0" in rec and not cyc(before) and "--- ifindex 11 link up" in rec
                 and "--- legacy retry alive" not in rec and "--- older retry alive" not in rec),
                ("nothing owed any more", "--- owed records: 0" in rec)]
    if mode == "replay":
        first, _, again = before.partition("--- the postinst run again")
        reqs = re.findall(r"^ubus call network.interface (down|up) ", again, re.M)
        return [("as short; the installer is cut once its restart is launched, which sets the interface up again alone",
                 "--- the installer was cut after it launched its restart" in first
                 and re.findall(r"^ubus call network.interface (down|up) ", first.partition("--- after the restart")[0], re.M) == ["down", "up"]),
                ("the restart netifd took removes the record itself", "--- after the restart: 0 owed records" in first),
                ("the operator then takes wg0 down (ifdown); run again, the postinst doesn't bring it up (the restart it "
                 "owed was made)", "--- postinst (again) rc=0" in rec and not reqs and "link gone" in rec.__str__()),
                ("nothing owed any more", "--- owed records: 0" in rec)]
    if mode == "stuck":
        return [("postinst rc 0; the previous retry, which ignores TERM, is killed after 40 s with the command it runs, "
                 "and said so", "--- postinst rc=0" in rec and "--- legacy retry alive" not in rec
                 and any("didn't end in 40 s: killed" in l for l in rec)),
                ("its 'wg set' never runs: P1 ends with its configured endpoint and keepalive",
                 "  wgstate-final: P1 203.0.113.5:51820 25" in rec and not any("203.0.113.77" in l for l in rec))]
    if mode == "stuckother":
        return [("postinst rc 0; the older retry, which ignores TERM, is killed after 40 s with the command it runs",
                 "--- postinst rc=0" in rec and "--- older retry alive" not in rec
                 and any("didn't end in 40 s: killed" in l for l in rec)),
                ("killed, it counts as late: no handover; the interface is set up again (down, up), and its 'wg set' never "
                 "runs", last == ["down", "up"] and not any("took over" in l for l in rec)
                 and any("was stopped while setting a peer" in l for l in rec) and not any("203.0.113.77" in l for l in rec))]
    if mode == "slowother":
        return [("postinst rc 0; both previous retries have ended", "--- postinst rc=0" in rec
                 and "--- legacy retry alive" not in rec and "--- older retry alive" not in rec),
                ("the older one, found by its command line, is stopped first, and was in the middle of a 'wg set': no "
                 "handover; the interface is set up again (down, up) once it has ended, which sets every peer again from "
                 "the configuration", last == ["down", "up"] and not any("took over" in l for l in rec)
                 and any("was stopped while setting a peer" in l for l in rec))]
    if mode == "norecok":
        first, _, again = "\n".join(rec).partition("--- the postinst run again")
        return [("postinst rc 0, run twice", "--- postinst rc=0" in rec and "--- postinst (again) rc=0" in rec),
                ("the record unwritable at the first run: the previous retry left running, the tunnel not taken down",
                 "--- legacy retry alive after the first run; the record can be written now" in rec and not cyc(first)),
                ("run again with the record writable: the retry is stopped, its files gone, and the interface set up again "
                 "for the name it had just resolved (down, up), nothing owed after", "--- legacy retry alive" not in rec
                 and re.findall(r"^ubus call network.interface (down|up) ", again, re.M)[-2:] == ["down", "up"]
                 and "--- /tmp/wireguard left" not in rec and "--- owed records: 0" in rec)]
    if mode == "keepfail":
        return [("postinst rc 0, the previous handler's retry has ended", "--- postinst rc=0" in rec and "--- legacy retry alive" not in rec),
                ("nohostroute 1, nothing pending, P1's keepalive off and setting it again fails: the interface is set up "
                 "again (down, up), which gives P1 its keepalive; nothing owed after", last[-2:] == ["down", "up"]
                 and "--- owed records: 0" in rec and any("could not be set again" in l for l in rec))]
    if mode == "keeprace":
        return [("postinst rc 0, the previous handler's retry has ended", "--- postinst rc=0" in rec and "--- legacy retry alive" not in rec),
                ("the operator's ifup reached its point (as the postinst set P1's keepalive) and set wg0 up (link 12)",
                 any(l.startswith("--- the operator's ifup: ") and "as the postinst" in l for l in rec)
                 and "--- the operator's ifup: ifindex 12" in rec),
                ("the new link keeps the keepalive the operator configured (10), not the one the postinst had read (25)",
                 "  wgstate-postinst: P1 203.0.113.5:51820 10" in rec)]
    if mode in ("keepgone", "keepgonepend"):
        ups = [i for i, l in enumerate(rec) if l.startswith("ubus call network.interface up ")]
        stop = rec.index("--- the operator's ifdown") if "--- the operator's ifdown" in rec else -1
        return [("postinst rc 0; the operator's ifdown came as the postinst set P1's keepalive (the case reached its point)",
                 "--- postinst rc=0" in rec and stop >= 0),
                ("the link is gone: nothing is set up again (no 'up' after the operator's ifdown), nothing owed",
                 not any(i > stop for i in ups) and "--- owed records: 0" in rec)]
    if mode in ("stopdown", "stopdownother"):
        ups = [i for i, l in enumerate(rec) if l.startswith("ubus call network.interface up ")]
        stop = rec.index("--- the ifdown by the operator (during the stop)") if "--- the ifdown by the operator (during the stop)" in rec else -1
        c = [("postinst rc 0; the operator's ifdown came while the postinst stopped the previous retry, after it had read "
              "wg0's link (the case reached its point)", "--- postinst rc=0" in rec and stop >= 0
              and "--- legacy retry alive" not in rec and "--- older retry alive" not in rec)]
        if mode == "stopdown":
            c.append(("that retry's PID file still there (no 'down' of its own): the interface the operator took down stays "
                      "down (no 'up' after the ifdown), nothing owed, no link", not any(i > stop for i in ups)
                      and "--- owed records: 0" in rec and "--- ifindex  link gone" in rec))
        else:
            # (round 25: the other retry is stopped asleep, held for the look: it sent no 'down' of its own)
            c.append(("another previous retry stopped asleep beside it (no 'down' of its own): the interface the operator "
                      "took down stays down (no 'up' after the ifdown), nothing owed, no link", not any(i > stop for i in ups)
                      and "--- owed records: 0" in rec and "--- ifindex  link gone" in rec))
        return c
    if mode == "scandown":
        ups = [i for i, l in enumerate(rec) if l.startswith("ubus call network.interface up ")]
        stop = rec.index("--- the operator's ifdown (before the restart's worker)") if "--- the operator's ifdown (before the restart's worker)" in rec else -1
        return [("postinst rc 0; the retry found by its command line (its directory renamed, asleep, the link there) is "
                 "stopped, and the operator's ifdown came before the restart's worker (the case reached its point)",
                 "--- postinst rc=0" in rec and "--- legacy retry alive" not in rec and stop >= 0),
                ("the interface the operator took down stays down: no 'up' after the ifdown, nothing owed, no link",
                 not any(i > stop for i in ups) and "--- owed records: 0" in rec and "--- ifindex  link gone" in rec)]
    if mode == "scanbusy":
        own = rec.index("--- the retry's own down, up") if "--- the retry's own down, up" in rec else -1
        return [("postinst rc 0; the retry found by its command line, never asleep, set the interface up again itself "
                 "(the case reached its point) and has ended", "--- postinst rc=0" in rec and own >= 0
                 and "--- legacy retry alive" not in rec),
                ("the interface ends up: the last requests are 'down', 'up', the link there, nothing owed",
                 last[-2:] == ["down", "up"] and "--- netifd: wg0 torn down" not in rec and "--- owed records: 0" in rec)]
    if mode == "downgap":
        gap = rec.index("--- the operator's ifdown (between the restart's down and up)") if "--- the operator's ifdown (between the restart's down and up)" in rec else -1
        ups = [i for i, l in enumerate(rec) if l.startswith("ubus call network.interface up ")]
        return [("postinst rc 0; the operator's ifdown came just after the restart's 'down' (the case reached its point)",
                 "--- postinst rc=0" in rec and gap >= 0),
                ("(the claim) the restart's 'up' follows the operator's ifdown: wg0 is set up again",
                 any(i > gap for i in ups) and last[-1] == "up")]
    if mode in ("unappdis", "unappshort", "dumpfail"):
        return [("postinst rc 0, the previous handler's retry has ended", "--- postinst rc=0" in rec
                 and "--- legacy retry alive" not in rec),
                ("wg0 disabled in the configuration but not applied (netifd still has it, up): its work is still done, the "
                 "interface set up again (down, up), not dropped as no longer configured",
                 last[-2:] == ["down", "up"] and not any("disabled or no longer configured" in l for l in rec)
                 and "--- owed records: 0" in rec)]
    if mode in ("keepdown", "shortdown", "shortdownother"):
        ups = [i for i, l in enumerate(rec) if l.startswith("ubus call network.interface up ")]
        stop = rec.index("--- the operator's ifdown (before the restart's worker)") if "--- the operator's ifdown (before the restart's worker)" in rec else -1
        return [("postinst rc 0; the operator's ifdown came after the postinst decided to set wg0 up again, before the "
                 "restart's worker (the case reached its point)", "--- postinst rc=0" in rec and stop >= 0
                 and any(("could not be set again" if mode == "keepdown" else "no host route yet") in l for l in rec)),
                ("the interface the operator took down stays down: no 'up' after the ifdown, nothing owed, no link",
                 not any(i > stop for i in ups) and "--- owed records: 0" in rec and "--- ifindex  link gone" in rec)]
    if mode == "succres":
        return [("postinst rc 0; the previous handler's retry is stopped; wg0 was set up again under this handler (link "
                 "12) before the postinst, P1's name resolving then (the case reached its point)", "--- postinst rc=0" in rec
                 and "--- legacy retry alive" not in rec and "--- successor set up: ifindex 12" in rec),
                ("that link isn't the previous retry's: none of its peers is handed over, no retry started, wg0 not set "
                 "up again; P1 keeps the endpoint its setup resolved, nothing owed",
                 not any(l.startswith("--- new retry running") for l in rec) and not cyc("\n".join(rec))
                 and "  wgstate: P1 203.0.113.5:51820 25" in rec and "--- owed records: 0" in rec)]
    if mode == "stopcut":
        return [("the installer was cut while the retry was held for the last look (the case reached its point)",
                 "--- the installer was cut at its last look (the retry held)" in rec),
                ("the retry isn't left held: let go within 10 s (12 s after the cut it isn't stopped)",
                 any(l.startswith("--- retry state 12 s after the cut: ") for l in rec)
                 and not any("retry state 12 s after the cut: T" in l for l in rec))]
    if mode == "stopcut2":
        return [("the installer was cut while the retry was held; the postinst ran again after an ifdown (the case "
                 "reached its point)", "--- the installer was cut at its last look (the retry held)" in rec
                 and "--- postinst (again) rc=0" in rec),
                ("the retry isn't left stopped after the second run", not any("retry state after the second run: T" in l for l in rec))]
    if mode in ("oursother", "oursother2"):
        return [("postinst rc 0; wg0 set up again under this handler (link 12); the PID file's previous retry asleep, a "
                 "second one, found by its command line, mid-try (the case reached its point)",
                 "--- postinst rc=0" in rec and "--- successor set up: ifindex 12" in rec),
                ("P1's keepalive on this handler's link is not left off (keepalive 0 from that second retry's 'wg set')",
                 any(l.startswith("  wgstate-postinst: P1 ") for l in rec)
                 and not any(l.startswith("  wgstate-postinst: P1 ") and l.endswith(" 0") for l in rec)),
                ("the tunnel isn't left down: the link not torn down after the second retry's own 'down'",
                 "--- netifd: wg0 torn down" not in rec)]
    if mode in ("oursfail", "oursfail2"):
        return [("postinst rc 0; wg0 set up again under this handler (link 12); the previous retry, asleep, had left P1's "
                 "keepalive off on it (the case reached its point)", "--- postinst rc=0" in rec
                 and "--- successor set up: ifindex 12" in rec
                 and "--- the previous retry's round on link 12: P1 set, keepalive 0, setting it again failed" in rec
                 and "--- legacy retry alive" not in rec),
                ("P1's keepalive is set again (25), without a restart: the link kept (12), nothing owed",
                 "  wgstate-postinst: P1 203.0.113.5:51820 25" in rec and not cyc("\n".join(rec))
                 and "--- ifindex 12 link up" in rec and "--- owed records: 0" in rec)]
    if mode in ("ourscut", "ourscut2"):
        return [("the installer was cut after the stop of the previous retry, before the keepalive repair, and run again "
                 "(the case reached its point)", "--- the installer was cut after the stop, before the keepalive repair" in rec
                 and "--- postinst (again) rc=0" in rec and "--- legacy retry alive" not in rec),
                ("the work was recorded before the stop, as a keepalive repair of link 12: the run again sets P1's keepalive "
                 "again (25), without a restart; nothing owed after it", "--- owed records after the cut: 1 (keep:12)" in rec
                 and "  wgstate-postinst: P1 203.0.113.5:51820 25" in rec and not cyc("\n".join(rec)) and "--- owed records: 0" in rec)]
    if mode in ("ourscutdown", "ourscutdown2"):
        return [("as ourscut, and the operator took wg0 down before the run again (the case reached its point)",
                 "--- the installer was cut after the stop, before the keepalive repair" in rec
                 and "--- the operator's ifdown before the run again" in rec and "--- postinst (again) rc=0" in rec),
                ("the ifdown isn't undone (the retry stopped asleep sent no 'down'): no 'down' or 'up', no link, nothing owed",
                 "--- owed records after the cut: 1 (keep:12)" in rec and not cyc("\n".join(rec))
                 and "--- ifindex  link gone" in rec and "--- owed records: 0" in rec)]
    if mode in ("oursrepcut", "oursrepcut2"):
        return [("the repair failed, the installer was cut before the restart, the operator took wg0 down, the postinst "
                 "ran again (the case reached its point)", "--- the installer was cut after the failed repair, before the restart" in rec
                 and "--- the operator's ifdown before the run again" in rec and "--- postinst (again) rc=0" in rec),
                ("the ifdown isn't undone (the retry stopped asleep sent no 'down'): no 'down' or 'up', nothing owed",
                 not cyc("\n".join(rec)) and "--- ifindex  link gone" in rec and "--- owed records: 0" in rec)]
    if mode == "ourscutrep":
        return [("as ourscut, and P1's keepalive can't be set again in the run again (the case reached its point)",
                 "--- the installer was cut after the stop, before the keepalive repair" in rec and "--- postinst (again) rc=0" in rec),
                ("the interface is set up again instead: down, up, nothing owed",
                 "--- owed records after the cut: 1 (keep:12)" in rec and last[-2:] == ["down", "up"] and "--- owed records: 0" in rec)]
    if mode == "oursrep":
        return [("postinst rc 0; as oursfail, and P1's keepalive can't be set again (the case reached its point)",
                 "--- postinst rc=0" in rec and "--- successor set up: ifindex 12" in rec
                 and "--- legacy retry alive" not in rec),
                ("the interface is set up again instead (its setup gives P1 its keepalive): down, up, nothing owed",
                 last[-2:] == ["down", "up"] and "--- owed records: 0" in rec)]
    if mode == "convfail":
        return [("as oursrep, the record can't be turned into a restart and netifd doesn't take an 'up'; the postinst ran "
                 "again (the case reached its point)", "--- postinst rc=0" in rec and "--- successor set up: ifindex 12" in rec
                 and "--- the postinst run again" in rec and "--- postinst (again) rc=0" in rec),
                ("no 'down' is sent while the record can't say a restart is owed: the first run leaves wg0 up (link 12) with "
                 "its record of the keepalive repair", "--- the record: keep:12; ifindex 12" in rec),
                ("the run again sets wg0 up again (down, up): the link there, nothing owed",
                 last == ["down", "up"] and "--- ifindex 12 link up" in rec and "--- owed records: 0" in rec)]
    if mode in ("holdwake", "holdwake2"):
        return [("postinst rc 0; the installer stalled after the STOP, before the TERM, the retry's sleep ended meanwhile "
                 "(the case reached its point)", "--- postinst rc=0" in rec
                 and "--- the installer stalls 14 s after the STOP, before the TERM; the retry's sleep ends" in rec
                 and "--- legacy retry alive" not in rec and (mode == "holdwake" or "--- successor set up: ifindex 12" in rec)),
                ("the retry is held (state T) at the stall: the hold found the watcher it started (round 26: by its PID file)",
                 "--- retry state at the stall: T (stopped)" in rec),
                ("the held retry isn't let go before its TERM while the installer runs: no 'down' of its own",
                 "--- the retry woke, resolved its name: its own down" not in rec),
                ("the tunnel isn't left down: a link at the end, the link not torn down, nothing owed",
                 "--- netifd: wg0 torn down" not in rec and not any(l.startswith("--- ifindex  ") for l in rec)
                 and "--- owed records: 0" in rec)]
    if mode in ("keepcut", "keepcut2"):
        return [("as ourscut, the record unwritable: the installer was cut before the keepalive repair, and run again "
                 "(the case reached its point)", "--- the installer was cut after the stop, before the keepalive repair" in rec
                 and "--- postinst (again) rc=0" in rec and "--- legacy retry alive" not in rec),
                ("with nothing recorded, the repair isn't lost to the cut: P1's keepalive set again (25) by the run again, "
                 "without a restart", "  wgstate-postinst: P1 203.0.113.5:51820 25" in rec and not cyc("\n".join(rec))
                 and "--- ifindex 12 link up" in rec)]
    if mode == "otherdownlate":
        return [("postinst rc 0; R2 (found by command line) was stopped just after its own down, netifd's teardown for it waiting for wg0's lock (the case reached its point)",
                 "--- postinst rc=0" in rec and "--- R2 stopped: its own down sent (teardown to come), its up not" in rec
                 and "--- netifd teardown after R2's down: link deleted" in rec and "--- older retry alive" not in rec),
                ("R2's own down (no up) is followed by an up: the last request is 'up', the link not torn down",
                 bool(last) and last[-1] == "up" and "--- netifd: wg0 torn down" not in rec)]
    if mode == "otherdown":
        return [("postinst rc 0; R2 (found by command line) was stopped just after its own down (the case reached its point)",
                 "--- postinst rc=0" in rec and "--- R2 stopped: its own down sent (link deleted), its up not" in rec
                 and "--- older retry alive" not in rec),
                ("R2's own down (no up) is followed by an up: the last request is 'up', the link not torn down",
                 bool(last) and last[-1] == "up" and "--- netifd: wg0 torn down" not in rec)]
    if mode in ("scanpre", "scanpost"):
        return [("postinst rc 0; the retry (command line only, busy) stopped after its own down; netifd can't be asked (the case reached its point)",
                 "--- postinst rc=0" in rec and "--- the retry stopped (busy): its own down sent (link deleted), its up not" in rec),
                ("the interface is set up again (the last request is 'up'), nothing owed",
                 bool(last) and last[-1] == "up" and "--- netifd: wg0 torn down" not in rec and "--- owed records: 0" in rec)]
    if mode == "downcutdump":
        return [("postinst rc 0; the retry stopped between its own down and up; netifd can't be asked (the case reached its point)",
                 "--- postinst rc=0" in rec and "--- the retry stopped after its own down (link deleted)" in rec),
                ("the interface is set up again (the last request is 'up'), nothing owed",
                 bool(last) and last[-1] == "up" and "--- netifd: wg0 torn down" not in rec and "--- owed records: 0" in rec)]
    if mode == "upfaildump":
        return [("first run: netifd didn't take the up, the record stays; the run again can't ask netifd (the case reached its point)",
                 "--- netifd didn't take the up" in rec and "--- postinst (again) rc=0" in rec
                 and any(l.startswith("--- before the run again: record restart:11; ifindex ;") for l in rec)),
                ("the run again sets wg0 up (the last request is 'up'), nothing owed",
                 bool(last) and last[-1] == "up" and "--- netifd: wg0 torn down" not in rec and "--- owed records: 0" in rec)]
    if mode in ("protoback", "protoplain"):
        return [("postinst rc 0; an earlier run's record of wg0's restart stands, wg0 has no link (netifd runs another "
                 "kind of interface under that name), the configuration has it as a WireGuard one again (not applied), "
                 "netifd can't be asked (the case reached its point)", "--- postinst rc=0" in rec and "--- ifindex  link gone" in rec),
                ("wg0 isn't taken down or set up (netifd's interface of that name may not be a WireGuard one): no 'down' "
                 "or 'up'; the record kept for a run that can ask netifd", not cyc("\n".join(rec)) and "--- owed records: 1" in rec)]
    if mode == "handowefail":
        again = rec[rec.index("--- the postinst run again"):] if "--- the postinst run again" in rec else []
        return [("the handover's record couldn't be written; the postinst ran again (the case reached its point)",
                 "--- the handover's record can't be written (a directory in place of its temporary file)" in rec
                 and "--- postinst (again) rc=0" in rec),
                ("the run again doesn't hand P1 over again (no retry started, P1's endpoint not set again), nothing owed",
                 not any(l.startswith("wg set wg0 peer P1 endpoint") for l in again)
                 and not any(l.startswith("--- new retry running") for l in rec) and "--- owed records: 0" in rec)]
    if mode == "holdnopid":
        # (round 26: the watcher runs, but without the PID file it isn't taken for this hold's: the retry is taken as busy)
        return [("the hold's watcher started without its PID file: the retry isn't held, so the kill at the keepalive "
                 "repair isn't reached; the postinst ran twice (the case reached its point)",
                 "--- the hold's watcher started without its PID file" in rec and "--- postinst (again) rc=0" in rec
                 and "--- the installer's process group was killed at the keepalive repair" not in rec),
                ("the retry is never left stopped (not in state T after the run), and wg0 is set up again (down, up) as for a "
                 "busy retry, nothing owed", any(l.startswith("--- retry state 5 s after the kill: ") for l in rec)
                 and not any("retry state 5 s after the kill: T" in l for l in rec) and "--- legacy retry alive" not in rec
                 and last[-2:] == ["down", "up"] and "--- owed records: 0" in rec)]
    if mode == "holdkill2":
        # (round 25: no hold without a watcher in a session of its own: the retry is taken as busy)
        return [("the hold's watcher can't be started (mktemp fails): the retry isn't held, so the kill at the keepalive "
                 "repair isn't reached; the postinst ran twice (the case reached its point)", "--- postinst (again) rc=0" in rec
                 and "--- the installer's process group was killed at the keepalive repair" not in rec),
                ("the retry is never left stopped (not in state T after the run), and wg0 is set up again (down, up) as for a "
                 "busy retry (its setup sets P1's keepalive again), nothing owed", any(l.startswith("--- retry state 5 s after the kill: ") for l in rec)
                 and not any("retry state 5 s after the kill: T" in l for l in rec) and "--- legacy retry alive" not in rec
                 and last[-2:] == ["down", "up"] and "--- owed records: 0" in rec)]
    if mode in ("scanlate", "herelate"):
        return [("postinst rc 0; the previous retry, found by its command line only, busy, is stopped; "
                 + ("its record unwritable" if mode == "scanlate" else "its record written") + "; a reload made wg0 a static "
                 "interface just after the postinst asked netifd (the case reached its point)", "--- postinst rc=0" in rec
                 and "--- legacy retry alive" not in rec
                 and "--- a reload just after that dump: wg0 made a static interface (link deleted)" in rec
                 and "--- ifindex  link gone" in rec),
                ("the restart's worker asks netifd once more (no link, not NEW): wg0 isn't taken down or set up, said so, "
                 "nothing owed", not cyc("\n".join(rec)) and "--- owed records: 0" in rec
                 and any("now has it as no WireGuard interface" in l for l in rec if l.startswith("  out: ")))]
    if mode in ("scanproto", "scanprotodump"):
        return [("postinst rc 0; the previous retry, found by its command line only (its files another user's), busy, its "
                 "record unwritable, is stopped, and a reload made wg0 a static interface under the same name meanwhile (no "
                 "link of that name; " + ("netifd's dump says so" if mode == "scanproto" else "netifd can't be asked, the "
                 "configuration says so") + ") (the case reached its point)", "--- postinst rc=0" in rec
                 and "--- legacy retry alive" not in rec
                 and "--- the retry stopped (busy); a reload made wg0 a static interface (link deleted)" in rec
                 and "--- ifindex  link gone" in rec),
                ("wg0 isn't taken down or set up (netifd's interface of that name is a static one), and said so: no 'down' "
                 "or 'up'", not cyc("\n".join(rec)) and any("not set up again" in l or "left alone" in l for l in rec if l.startswith("  out: ")))]
    if mode in ("protorecfail", "protorecfaildump"):
        return [("postinst rc 0; an earlier run's plain record of wg0 stands, wg0 has no link (netifd runs another kind of "
                 "interface under that name: " + ("applied, its dump says so" if mode == "protorecfail" else
                                                   "the edit back to WireGuard not applied, netifd can't be asked")
                 + "), and the record couldn't be made a restart's (the case reached its point)", "--- postinst rc=0" in rec
                 and "--- the record can't be made a restart's (a directory in place of its temporary file)" in rec
                 and "--- ifindex  link gone" in rec),
                ("wg0 isn't taken down or set up (netifd's interface of that name "
                 + ("is a static one" if mode == "protorecfail" else "may not be a WireGuard one") + "): no 'down' or 'up'",
                 not cyc("\n".join(rec)))]
    if mode == "fastnolink":
        stop = rec.index("--- the operator's ifdown before the postinst; PID file there") if "--- the operator's ifdown before the postinst; PID file there" in rec else -1
        return [("postinst rc 0; the operator took wg0 down before the postinst, the PID file there, the older retry busy "
                 "(the case reached its point)", "--- postinst rc=0" in rec and stop >= 0 and "--- older retry alive" not in rec),
                ("the interface the operator took down stays down (no 'up' after the ifdown), nothing owed, no link",
                 not any(i > stop and l.startswith("ubus call network.interface up ") for i, l in enumerate(rec))
                 and "--- owed records: 0" in rec and "--- ifindex  link gone" in rec)]
    if mode == "fastdownstop":
        ups = [i for i, l in enumerate(rec) if l.startswith("ubus call network.interface up ")]
        stop = rec.index("--- the ifdown by the operator (during the stop of the busy retry)") if "--- the ifdown by the operator (during the stop of the busy retry)" in rec else -1
        return [("postinst rc 0; the operator's ifdown came during the stop of the busy older retry (reached)", "--- postinst rc=0" in rec and stop >= 0),
                ("the interface the operator took down stays down (no 'up' after the ifdown), nothing owed, no link",
                 not any(i > stop for i in ups) and "--- owed records: 0" in rec and "--- ifindex  link gone" in rec)]
    if mode == "exitnow":
        return [("postinst rc 0; the handover's retry ended at once after its exec (the case reached its point)",
                 "--- postinst rc=0" in rec and "--- the handover retry ends at once after its exec" in rec),
                ("not counted as started unless a look caught it: P1 isn't left without a retry (the interface set up "
                 "again: down, up; or a retry of this handler's running), nothing owed",
                 ((last[-2:] == ["down", "up"] and not any("took over the peer endpoints" in l for l in rec))
                  or any(l.startswith("--- after the run:") and "wireguard-endpoint-retry" in l for l in rec))
                 and "--- owed records: 0" in rec)]
    if mode == "handnostart":
        return [("postinst rc 0; the handover's retry, its start answered for, failed before it started trying (the case "
                 "reached its point)", "--- postinst rc=0" in rec and "--- the handover retry answered for, never started" in rec),
                ("P1 isn't left without a retry: the interface is set up again instead (down, up; its setup starts a retry of "
                 "its own for P1), nothing owed", last[-2:] == ["down", "up"] and "--- owed records: 0" in rec
                 and not any("took over the peer endpoints" in l for l in rec))]
    if mode == "holdspoof":
        return [("the hold's watcher was answered for and never started, and an unrelated process carries its arguments "
                 "(the case reached its point)",
                 any(l.startswith("--- the hold's watcher answered for, never started; an unrelated process with its arguments: "
                                  "wg-postinst-hold ") for l in rec)),
                ("that process isn't taken for the watcher: 5 s after the run (or the kill of the installer's group) the retry "
                 "isn't in state T",
                 any(l.startswith("--- retry state 5 s after the run (or the kill): ") for l in rec)
                 and not any("retry state 5 s after the run (or the kill): T" in l for l in rec))]
    if mode == "holdnostart":
        return [("the hold's watcher was answered for and never started (the case reached its point)",
                 "--- the hold's watcher answered for, never started" in rec),
                ("the retry isn't left stopped: 5 s after the run (or the kill of the installer's group) it isn't in state T",
                 any(l.startswith("--- retry state 5 s after the run (or the kill): ") for l in rec)
                 and not any("retry state 5 s after the run (or the kill): T" in l for l in rec))]
    if mode == "keepcut3":
        return [("as keepcut, and the retry woke and ended before the postinst ran again (the case reached its point)",
                 "--- the installer was cut after the stop, before the keepalive repair" in rec
                 and "--- the retry woke after the cut and has ended before the run again" in rec and "--- postinst (again) rc=0" in rec),
                ("the repair isn't lost to the cut: P1's keepalive set again (25) by the run again",
                 "  wgstate-postinst: P1 203.0.113.5:51820 25" in rec)]
    if mode == "handend":
        again = rec[rec.index("--- the postinst run again"):] if "--- the postinst run again" in rec else []
        return [("as handcut, and this handler's retry ended (its list removed) between the run again's look and the "
                 "handover's copy (the case reached its point)", "--- the installer was cut after the handover, before its record went" in rec
                 and any(l.startswith("--- (hook) this handler retry ended") for l in rec) and "--- postinst (again) rc=0" in rec),
                ("the working tunnel isn't restarted for it: no 'down' or 'up' in the run again, nothing owed",
                 not any("network.interface down" in l or "network.interface up" in l for l in again) and "--- owed records: 0" in rec)]
    if mode == "rehandcut":
        return [("the installer was cut in the handover before this handler's retry started, then again in the handover "
                 "made again from this handler's list (the case reached its point)", any(l.startswith("--- cut1:") for l in rec)
                 and any(l.startswith("--- cut2:") for l in rec) and "--- postinst (run 3) rc=0" in rec),
                ("the third run still hands P1 over: this handler's retry runs with P1 pending",
                 any(l.startswith("--- new retry running") for l in rec) and "  pending: P1 peer.example:51820 25" in rec)]
    if mode == "handrecfail":
        r3 = rec[rec.index("--- run 3"):] if "--- run 3" in rec else []
        return [("cut in the handover; then the row stale, the record unwritable and an 'up' refused in run 2 (the case "
                 "reached its point)", any(l.startswith("--- cut1:") for l in rec) and "--- postinst (run 3) rc=0" in rec),
                ("the tunnel isn't left down: run 3 sets wg0 up again (down, up), a link at the end, nothing owed",
                 any("network.interface up" in l for l in r3) and not any(l.startswith("--- ifindex  ") for l in rec)
                 and "--- owed records: 0" in rec)]
    if mode in ("handdown", "predown", "predowncut"):
        m = "--- the operator's ifdown inside the handover (link deleted)"
        after = rec[rec.index(m):] if m in rec else []
        return [("the case reached its point (the operator's ifdown inside the handover"
                 + (", then the installer cut at its restart)" if mode == "handdown" else ", then the installer to be cut at a restart, if any)"
                    if mode == "predowncut" else ")"),
                 bool(after) and (mode != "handdown" or any(l.startswith("--- the installer was cut at its restart") for l in rec))
                 and "--- postinst (run 3) rc=0" in rec),
                ("the operator's ifdown isn't undone: no 'up' after it", not any("network.interface up" in l for l in after))]
    if mode == "holdkill":
        return [("the installer's processes were all killed while the retry was held, at the keepalive repair (the case "
                 "reached its point)", "--- the installer's process group was killed at the keepalive repair" in rec),
                ("the retry isn't left stopped: 5 s after the kill it isn't in state T",
                 any(l.startswith("--- retry state 5 s after the kill: ") for l in rec)
                 and not any("retry state 5 s after the kill: T" in l for l in rec))]
    if mode == "handcut":
        again = rec[rec.index("--- the postinst run again"):] if "--- the postinst run again" in rec else []
        return [("the installer was cut once the handover had started this handler's retry, which then resolved P1 and "
                 "ended; the postinst ran again (the case reached its point)",
                 "--- the installer was cut after the handover, before its record went" in rec
                 and any(l.startswith("--- this handler's retry has ended") for l in rec)
                 and "  wgstate-handed: P1 203.0.113.5:51820 25" in rec and "--- postinst (again) rc=0" in rec),
                ("the run again doesn't hand the finished work over again: no retry started, P1's endpoint not set again "
                 "(203.0.113.5 kept), nothing owed", not any(l.startswith("wg set wg0 peer P1 endpoint") for l in again)
                 and not any(l.startswith("--- new retry running") for l in rec)
                 and "  wgstate: P1 203.0.113.5:51820 25" in rec and "--- owed records: 0" in rec and not cyc("\n".join(rec)))]
    if mode == "holdstall":
        return [("the installer stalled between the watcher's start and the STOP, then was cut while the retry was held "
                 "(the case reached its point)", "--- the installer stalls 12 s between the watcher's start and the STOP" in rec
                 and "--- the installer was cut at its last look (the retry held)" in rec),
                ("the retry isn't left held: 15 s after the cut it isn't stopped",
                 any(l.startswith("--- retry state 15 s after the cut: ") for l in rec)
                 and not any("retry state 15 s after the cut: T" in l for l in rec))]
    if mode == "protochg":
        return [("postinst rc 0; an earlier run's record of wg0's restart stands, wg0 is now a static interface, netifd "
                 "can't be asked (the case reached its point)", "--- postinst rc=0" in rec),
                ("wg0 isn't taken down or set up (it may not be a WireGuard interface any more): no 'down' or 'up'; the "
                 "record kept for a run that can ask netifd", not cyc("\n".join(rec)) and "--- owed records: 1" in rec)]
    if mode == "oursdown":
        return [("postinst rc 0; wg0 set up again under this handler (link 12) while the previous retry was busy, its own "
                 "'down' sent (the case reached its point)", "--- postinst rc=0" in rec and "--- successor set up: ifindex 12" in rec
                 and "--- old retry in its wg set: yes" in rec),
                ("the tunnel isn't left down: the last request is 'up', the link not torn down",
                 bool(last) and last[-1] == "up" and "--- netifd: wg0 torn down" not in rec)]
    if mode == "oursbusy":
        return [("postinst rc 0; wg0 set up again under this handler (link 12) while the previous retry was in a 'wg set' "
                 "of P1 on it (the case reached its point)", "--- postinst rc=0" in rec and "--- successor set up: ifindex 12" in rec
                 and "--- old retry in its wg set: yes" in rec),
                ("P1's keepalive on this handler's link is not left off (keepalive 0 from that 'wg set')",
                 any(l.startswith("  wgstate-postinst: P1 ") for l in rec)
                 and not any(l.startswith("  wgstate-postinst: P1 ") and l.endswith(" 0") for l in rec))]
    if mode == "wakegap":
        woke = rec.index("--- the retry woke, resolved its name: its own down") if "--- the retry woke, resolved its name: its own down" in rec else len(rec)
        return [("postinst rc 0; the retry found by its command line (asleep at the looks) was woken just after the "
                 "postinst's last look (the case reached its point), and has ended", "--- postinst rc=0" in rec
                 and "--- the postinst's last look: asleep; the retry woken" in rec and "--- legacy retry alive" not in rec),
                ("the tunnel isn't left down: the last request is 'up', the link there, nothing owed",
                 bool(last) and last[-1] == "up" and "--- netifd: wg0 torn down" not in rec and "--- owed records: 0" in rec
                 and not any("had no link" in l for l in rec[woke:]))]
    if mode == "midlong":
        return [("postinst rc 0; the retry found by its command line sent its own 'down' (wg0's link gone) and netifd "
                 "answered it only after the postinst's wait (the case reached its point)", "--- postinst rc=0" in rec
                 and "--- netifd took the retry's own down: wg0 torn down, its answer in 60 s" in rec),
                ("that retry is left to finish its own 'up': the interface comes up (the last requests 'down', 'up'), "
                 "the retry has ended, nothing owed", "--- the retry's own up" in rec and last[-2:] == ["down", "up"]
                 and "--- legacy retry alive" not in rec and "--- owed records: 0" in rec)]
    if mode == "keepnolock":
        return [("postinst rc 0, the previous handler's retry has ended", "--- postinst rc=0" in rec
                 and "--- legacy retry alive" not in rec),
                ("wg0's lock can't be opened: no keepalive is set without it (the operator's ifup, going on without "
                 "the lock too, can replace the link meanwhile)", not any(l.startswith("wg set wg0 peer P1 persistent-keepalive ")
                                                                           for l in rec)),
                ("instead the interface is set up again (down, up), nothing owed", last[-2:] == ["down", "up"]
                 and "--- owed records: 0" in rec)]
    if mode == "handnolock":
        return [("postinst rc 0, the previous handler's retry has ended", "--- postinst rc=0" in rec
                 and "--- legacy retry alive" not in rec),
                ("wg0's lock can't be opened: no handover without it (no list written, no retry started); the interface "
                 "is set up again instead (down, up), nothing owed", not any("took over" in l for l in rec)
                 and not any(l.startswith("--- new retry running: ") for l in rec) and last[-2:] == ["down", "up"]
                 and "--- owed records: 0" in rec)]
    if mode in ("keeplock", "handlock"):
        held = rec.index("--- another holds wg0's lock") if "--- another holds wg0's lock" in rec else -1
        let = rec.index("--- wg0's lock let go") if "--- wg0's lock let go" in rec else len(rec)
        during = rec[held + 1:let]
        return [("postinst rc 0; another held wg0's lock for 30 s when the postinst came to it, and let it go after (the "
                 "case reached its point)", "--- postinst rc=0" in rec and held >= 0 and let < len(rec)
                 and any("lock was held for 30 s" in l for l in rec)),
                ("nothing of wg0's is done without its lock: no keepalive set, no list written, no retry started while "
                 "another holds it", not any(l.startswith("wg set wg0 ") or "going on without it" in l
                                             or l.startswith("cp ") for l in during)),
                ("instead the interface is set up again (down, up) once the lock is let go; nothing owed, no retry of this "
                 "handler's left with the previous one's peers", last[-2:] == ["down", "up"]
                 and min(i for i, l in enumerate(rec) if l.startswith("ubus call network.interface down ")) > let
                 and "--- owed records: 0" in rec and not any(l.startswith("--- new retry running: ") for l in rec)
                 and "  wgstate-postinst: P1 203.0.113.5:51820 25" not in rec)]
    if mode == "showfail":
        return [("postinst rc 0; both previous retries have ended", "--- postinst rc=0" in rec
                 and "--- legacy retry alive" not in rec and "--- older retry alive" not in rec),
                ("the keepalives can't be read (wg show) after a retry was stopped: the interface is set up again (down, "
                 "up), not handed over with P1's keepalive maybe off", last[-2:] == ["down", "up"]
                 and not any(l.startswith("--- new retry running: ") for l in rec))]
    if mode == "fastother":
        return [("postinst rc 0; both previous retries have ended", "--- postinst rc=0" in rec
                 and "--- legacy retry alive" not in rec and "--- older retry alive" not in rec),
                # (round 25: busy when stopped, its PID file there: no 'down' of its own)
                ("the older one, stopped just after a 'wg set' of P1 with keepalive 0 (not late: no restart), left the "
                 "keepalive off; the postinst sets the configured one again, the tunnel not taken down",
                 any(l.startswith("  wgstate-postinst: P1 ") and l.rstrip().endswith(" 25") for l in rec) and not cyc(before))]
    if mode == "cutset":
        return [("postinst rc 0, the previous handler's retry has ended", "--- postinst rc=0" in rec
                 and "--- legacy retry alive" not in rec),
                ("stopped in a round, in a 'wg set' that set P1's endpoint with keepalive 0, it ended before it set the "
                 "keepalive again: the postinst sets the configured keepalive again, the tunnel not taken down, P1 handed "
                 "over (its name fails now)", "  wgstate-postinst: P1 203.0.113.77:51820 25" in rec and not cyc(before)
                 and any(l.startswith("--- new retry running: ") for l in rec) and "  pending: P1 peer.example:51820 25" in rec)]
    if mode == "slowset":
        return [("postinst rc 0, the previous handler's retry has ended (not left running beside this handler's)",
                 "--- postinst rc=0" in rec and "--- legacy retry alive" not in rec),
                ("its late 'wg set' doesn't undo the handed-over peer: P1 ends with its configured endpoint and keepalive",
                 "  wgstate-final: P1 203.0.113.5:51820 25" in rec)]
    if mode in ("second", "opgone", "midup"):
        c = [("postinst rc 0, the previous handler's retry is stopped or has ended", "--- postinst rc=0" in rec
              and "--- legacy retry alive" not in rec and "--- older retry alive" not in rec)]
        if mode == "second":
            c.append(("an older retry of the interface, whose directory was renamed, is stopped; the pending peer is handed "
                      "over all the same, the tunnel not taken down", not cyc(before) and "--- ifindex 11 link up" in rec
                      and any(l.startswith("--- new retry running: ") for l in rec)))
        elif mode == "opgone":
            c.append(("the interface was taken down (no link), a retry of it still asleep: it isn't brought up", not last))
        else:
            c.append(("a retry between its own 'down' and 'up' (no link) is left to finish: the interface comes up, no "
                      "request of the postinst's", last == ["down", "up"] and "--- the retry's own up" in rec))
        return c + [("nothing owed any more", "--- owed records: 0" in rec)]
    if mode in ("dirgone", "dirnew"):
        return [("postinst rc 0", "--- postinst rc=0" in rec),
                ("/tmp/wireguard was renamed by its owner after the previous retry started" +
                 (", root's own there now" if mode == "dirnew" else "") + ": that retry (its command line holds the key) is "
                 "found and stopped all the same", "--- legacy retry alive" not in rec),
                ("the interface is set up again (down, up), which resolves its names afresh", last == ["down", "up"]),
                ("nothing owed any more", "--- owed records: 0" in rec)]
    if mode == "lookup":
        return [("postinst rc 0", "--- postinst rc=0" in rec),
                ("a name's lookup left by a setup netifd killed isn't taken for a previous handler's retry: not stopped, the "
                 "interface not set up again", "--- legacy retry alive" in rec and not cyc("\n".join(rec)))]
    if mode == "roam":
        return [("postinst rc 0", "--- postinst rc=0" in rec),
                ("a dial-in peer's learned endpoint has no host route (none is owed): no down/up at the upgrade",
                 not cyc(before)),
                ("the pending peer is handed over", any(l.startswith("--- new retry running: ") for l in rec)
                 and "  pending: P1 peer.example:51820 25" in rec)]
    if mode == "keyless":
        return [("postinst rc 0", "--- postinst rc=0" in rec),
                ("a peer section without a public key before the others doesn't end the scan: the name the previous "
                 "retry had just resolved (no host route yet) is found, the interface set up again (down, up)",
                 last[-2:] == ["down", "up"])]
    if mode == "unsafe":
        return [("postinst rc 0", "--- postinst rc=0" in rec),
                ("/tmp/wireguard is another user's link: the previous handler's retry (its command line holds the key) is "
                 "stopped all the same", "--- legacy retry alive" not in rec),
                ("its files not trusted: the interface is set up again (down, up), which resolves its names afresh",
                 last[-2:] == ["down", "up"] and not any(l.startswith("--- new retry running") for l in rec))]
    if mode == "norec2":
        return [("postinst rc 0, both retries ended", "--- postinst rc=0" in rec and "--- legacy retry alive" not in rec
                 and "--- older retry alive" not in rec and "--- R1 stopped: its own down" in rec),
                ("R1's own down (no up) is followed by a restart: the tunnel ends up (down, up), link there",
                 last[-2:] == ["down", "up"] and "--- netifd: wg0 torn down" not in rec)]
    if mode == "norec":
        return [("postinst rc 0", "--- postinst rc=0" in rec),
                ("as unsafe, with the record of the work owed unwritable (a directory in its place): the previous retry, "
                 "whose files are another user's, is stopped all the same (left running, it would go on with rows that user "
                 "can change)", "--- legacy retry alive" not in rec),
                ("not recorded, so this run sets the interface up again itself (down, up)",
                 last[-2:] == ["down", "up"] and not any(l.startswith("--- new retry running") for l in rec))]
    if mode == "nodir":
        return [("postinst rc 0", "--- postinst rc=0" in rec),
                ("as unsafe, and this handler has no run directory of its own (it can't be made): the previous retry, "
                 "whose files are another user's, is stopped", "--- legacy retry alive" not in rec),
                ("the interface is not set up again (this handler's setup can't run, a restart would leave it down), and "
                 "said so", not cyc("\n".join(rec)) and "--- ifindex 11 link up" in rec
                 and any("is not set up again" in l for l in rec))]
    if mode in ("norecup", "norecpid"):
        return ([("postinst rc 0, run twice", "--- postinst rc=0" in rec and "--- postinst (again) rc=0" in rec),
                ({"norecup": "the retry named by its PID file, a restart owed, netifd not taking an 'up'",
                  "norecpid": "the retry named by its PID file, a restart owed, the installer cut at its first look at the "
                  "endpoints"}[mode] + ", with the record of the work owed unwritable (a directory in its place): the "
                 "previous retry is left running, and said so", "--- legacy retry alive" in rec
                 and any("can't be recorded" in l and "left running" in l for l in rec)),
                ("the tunnel is not taken down (no down/up), nothing of this handler's started",
                 not cyc("\n".join(rec)) and "--- ifindex 11 link up" in rec
                 and not any(l.startswith("--- new retry running") for l in rec))]
                + ([("its files are kept", "--- /tmp/wireguard left" in rec)] if mode == "norecpid" else []))
    if mode == "successor":
        return [("postinst rc 0", "--- postinst rc=0" in rec),
                ("the previous handler's retry is stopped", "--- legacy retry alive" not in rec),
                ("the link was set up again under this handler with P1 now a dial-in peer: the previous retry's row for P1 "
                 "is not handed over (P1 keeps no endpoint); that link is this handler's own, set up from the "
                 "configuration already (round 21): not set up again, nothing owed",
                 "--- successor set up: ifindex 12" in rec and not any(l.startswith("--- new retry running") for l in rec)
                 and "  wgstate: P1 - -" in rec and not last and "--- owed records: 0" in rec)]
    if mode == "wait":
        return [("postinst rc 0", "--- postinst rc=0" in rec),
                ("a setup under the previous handler (netifd's) was running as the postinst started",
                 "--- setup running: 1 netifd, its parent netifd" in rec),
                ("the postinst waited for it: the retry it started is the one stopped, and no process is left with the "
                 "configuration (the key) on its command line",
                 "--- postinst rc=0" in rec and "--- setup still running" not in rec and "--- its retry alive" not in rec
                 and not any(l.startswith("--- a process holds the key") for l in rec)),
                ("the pending peer is handed over to this handler's retry, the tunnel not taken down",
                 any(l.startswith("--- new retry running: ") and "private_key" not in l for l in rec)
                 and "  pending: P1 peer.example:51820 25" in rec and not any("network.interface down" in l for l in rec))]
    if mode == "downcut":
        return [("postinst rc 0", "--- postinst rc=0" in rec),
                ("the previous handler's retry is stopped", "--- legacy retry alive" not in rec),
                ("stopped between its 'down' and its 'up': the interface is set up again (the last request is 'up')",
                 bool(last) and last[-1] == "up" and "--- netifd: wg0 torn down" not in rec)]
    if mode == "race":
        return [("postinst rc 0", "--- postinst rc=0" in rec),
                ("a setup during the handoff: its configuration's endpoint is the one retried (new.example), by a retry "
                 "of the new link", "  pending: P1 new.example:51820 25" in rec
                 and any(l.startswith("--- new retry running: ") and "wireguard-endpoint-retry wg0 12 " in l for l in rec))]
    if nohostroute == "nolink":
        return [("postinst rc 0", "--- postinst rc=0" in rec),
                ("the previous handler's retry is stopped", "--- legacy retry alive" not in rec),
                ("no link (taken down since that retry's last try, its PID file still there: not by a 'down' of its own): "
                 "the interface is left down and said so, nothing handed over, nothing owed (BUILD.md round 20)",
                 not cyc(before) and any("had no link" in l for l in rec) and "--- owed records: 0" in rec
                 and not any(l.startswith("--- new retry running") for l in rec))]
    c = [("postinst rc 0", "--- postinst rc=0" in rec),
         ("the previous handler's retry (its command line holds the key) is stopped", "--- legacy retry alive" not in rec),
         ("/tmp/wireguard is gone", "--- /tmp/wireguard left" not in rec),
         ("the tunnel is not taken down and up by the upgrade (the working peer keeps its link)",
          not cyc(before) and "--- ifindex 11 link up" in rec),
         ("this handler's retry carries on with the pending peer, its command line without the configuration",
          any(l.startswith("--- new retry running: ") and "wireguard-endpoint-retry wg0 11 %s " % nohostroute in l
              and "private_key" not in l for l in rec) and "  pending: P1 peer.example:51820 25" in rec),
         ("once the name resolves, the endpoint is set in place", "  wgstate: P1 203.0.113.5:51820 25" in rec
          and "  wgstate: P2 198.51.100.7:51820 -" in rec and "--- new retry still running" not in rec)]
    if nohostroute == "1":
        c.append(("nohostroute 1: still no down/up after the name resolved (as the previous handler's retry)", not cyc(after)))
    else:
        c.append(("nohostroute 0: one down/up after the name resolved, for the endpoint's host route (as before)",
                  after.count("network.interface down") == 1 and after.count("network.interface up") == 1))
    return c


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--rootfs", required=True)
    a.add_argument("--handler", required=True)
    a.add_argument("--upstream")
    a.add_argument("--out", required=True)
    a.add_argument("--only")
    a.add_argument("--hook", help="the iface hotplug hook (default: next to the handler in the package root)")
    a.add_argument("--postinst", help="the package's postinst (default: the package next to the handler's root)")
    o = a.parse_args()
    global HOOK
    HOOK = o.hook or os.path.join(os.path.dirname(os.path.realpath(o.handler)), "../../../etc/hotplug.d/iface/90-wireguard-endpoints")
    rootfs = os.path.realpath(o.rootfs)
    for need in ("bin/busybox", "sbin/uci", "lib/netifd/netifd-proto.sh", "usr/bin/jshn"):
        if not os.path.exists(os.path.join(rootfs, need)):
            sys.exit(f"{rootfs} lacks {need}")
    os.makedirs(o.out, exist_ok=True)
    work = tempfile.mkdtemp(prefix="wgproto-")
    usrbin = os.path.join(work, "usrbin")
    shutil.copytree(os.path.join(rootfs, "usr/bin"), usrbin, symlinks=True)
    # a cp that runs /tmp/.cp-hook (once, without the caller's descriptors 3-9) before a copy to wg0's pending list
    STUBS["cp"] = ("#!/bin/sh\nfor a; do l=$a; done\nif [ -f /tmp/.cp-hook ]; then case \"$l\" in "
                   "/var/run/wireguard-netifd/wg0.pending*) mv /tmp/.cp-hook /tmp/.cp-hook.run; sh /tmp/.cp-hook.run "
                   "3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&- ;; esac; fi\nexec /bin/cp \"$@\"\n")
    # a mkdir that refuses this handler's run directory while /tmp/.fail-rundir is there (MODE=nodir)
    STUBS["mkdir"] = ("#!/bin/sh\nif [ -f /tmp/.fail-rundir ]; then for a; do case \"$a\" in */wireguard-netifd) "
                      "echo \"mkdir: can't create directory '$a': No space left on device\" >&2; exit 1 ;; esac; done; fi\n"
                      "exec /bin/busybox mkdir \"$@\"\n")
    STUBS["mv"] = ("#!/bin/sh\nfor a; do l=$a; done\nif [ -f /tmp/.mv-fail ]; then case \"$l\" in */wg0.legacy-owed) "
                   "echo \"--- mv onto the record refused (full tmpfs)\" >> /tmp/rec.log; exit 1 ;; esac; fi\nexec /bin/busybox mv \"$@\"\n")
    for n in ("wg", "logger", "cp", "start-stop-daemon", "readlink", "mkdir", "pgrep", "mv"):
        p = os.path.join(usrbin, n)
        if os.path.lexists(p):
            os.remove(p)
        open(p, "w").write(STUBS[n])
        os.chmod(p, 0o755)
    results, report = {}, []
    for case in CASES:
        name, _, comparable, _ = case
        if o.only and name != o.only:
            continue
        ours = run_handler(rootfs, o.handler, usrbin, case, os.path.join(work, name + "-ours"))
        entry = {"ours": ours}
        report.append(f"# {name}")
        report += flat(ours)
        if o.upstream and comparable:
            up = run_handler(rootfs, o.upstream, usrbin, case, os.path.join(work, name + "-upstream"))
            entry["upstream"] = up
            mine = [l.replace(', [ "enabled", 7 ]', "") for l in flat(ours)]   # declared on purpose, see checks()
            diff = list(difflib.unified_diff(flat(up), mine, "upstream", "ours", lineterm="", n=1))
            entry["identical_to_upstream"] = not diff
            report.append(f"## diff upstream -> ours: {'identical' if not diff else str(len(diff)) + ' lines'}")
            report += ["  " + l for l in diff]
        results[name] = entry
        report.append("")
    postinst = o.postinst or os.path.join(os.path.dirname(os.path.realpath(o.handler)), "../../../../postinst")
    pi = {}
    for key in ("1", "0", "nolink", "1-hup", "empty-1", "empty-0", "short-0", "instcut-0", "downcut-0", "race-1", "roam-0",
                "keyless-0", "unsafe-1", "norec-1", "successor-1", "wait-1", "killcut-1", "shortcut-0", "succrace-0",
                "upfail-0", "upfaildir-1", "unsafefail-1", "downfail-0", "ifupafter-0", "gone-0", "disabled-0", "uponce-0",
                "stalerec-1", "unsafestale-1", "wgfail-1", "wgonce-0", "learned-1", "learned-0", "midtry-0", "sameip-0", "wgfail-0", "cutrow-1",
                "dirgone-1", "dirnew-1", "second-1", "opgone-1", "midup-0", "lookup-1",
                "secondcut-1", "replay-0", "slowset-1", "stuck-1", "slowother-1", "emptycut-1", "stuckother-1",
                "cutset-1", "norecup-0", "norecpid-0", "norecok-0", "fastother-1", "nodir-1",
                "keepfail-1", "keeprace-1", "showfail-1", "keepgone-1", "keepgonepend-1",
                "keepdown-1", "shortdown-0", "keeplock-1", "handlock-1", "replaydown-0",
                "norec2-1", "stopdown-0", "stopdown-1", "stopdownother-1", "scandown-1", "scanbusy-0", "unappdis-1", "unappshort-0",
                "keepnolock-1", "handnolock-1", "wakegap-0", "midlong-0", "succres-1", "succres-0", "dumpfail-1",
                "oursbusy-1", "oursdown-1", "stopcut-1", "stopcut2-1", "oursother-1", "oursother2-1",
                "oursfail-1", "oursfail2-1", "oursrep-1", "ourscut-1", "ourscut2-1", "ourscutdown-1", "ourscutdown2-1",
                "ourscutrep-1", "oursrepcut-1", "oursrepcut2-1", "holdstall-1", "protochg-0",
                "convfail-1", "holdwake-0", "holdwake2-0", "keepcut-1", "keepcut2-1", "handcut-1", "rehandcut-1", "handrecfail-1",
                "holdkill-1", "handend-1", "handdown-1", "predown-1",
                "protoback-0", "handowefail-1", "holdkill2-1", "holdnopid-1", "predowncut-1", "downcutdump-0", "shortdownother-0", "protoplain-0", "scanpre-1", "scanpost-1",
                "otherdown-1", "otherdownlate-1", "protorecfail-0", "protorecfaildump-0", "scanproto-1", "scanproto-0", "scanprotodump-1", "scanlate-1", "herelate-1", "handnostart-1", "holdnostart-1", "holdspoof-1", "fastnolink-1", "fastdownstop-1", "spoof-1", "exitnow-1") + (
                # (points kept, BUILD.md rounds 20 and 24: run with --only, not in the suite)
                ("downgap-0", "keepcut3-1", "upfaildump-0") if o.only else ()):
        name = ("postinst-legacy-" + key) if not key[0].isdigit() and key != "nolink" else ("postinst-legacy-retry-nohostroute-" + key)
        if o.only and name != o.only:
            continue
        nhr = key.rsplit("-", 1)[-1] if not key[0].isdigit() and key != "nolink" else key.split("-")[0]
        mode = key.split("-")[0] if not key[0].isdigit() and key != "nolink" else ("hup" if key.endswith("hup") else "")
        pi[key] = (nhr, mode, run_postinst(rootfs, o.handler, postinst, usrbin, "1" if nhr == "nolink" else nhr,
                                           os.path.join(work, name), nolink=nhr == "nolink", mode=mode))
        report.append(f"# {name}")
        report += ["  " + l for l in pi[key][2]] + [""]
    json.dump(results, open(os.path.join(o.out, "results.json"), "w"), indent=1)
    open(os.path.join(o.out, "report.txt"), "w").write("\n".join(report) + "\n")
    shutil.rmtree(work)
    fails = total = 0
    limit = results["name-resolvable"]["ours"]["setup"]["elapsed"] + 1.6 if "name-resolvable" in results else 2.5
    for n, e in results.items():
        s = e["ours"]["setup"]
        print(f"{n:32} setup rc={s['handler_rc']} {s['elapsed']:5.2f} s link={s['link_present_after']} "
              f"cfg_left={s['leftover_wg_cfg']} teardown_link={e['ours']['teardown']['link_present_after']}"
              + (f" upstream_identical={e['identical_to_upstream']} (upstream rc={e['upstream']['setup']['handler_rc']}"
                 f" {e['upstream']['setup']['elapsed']:.2f} s)" if "identical_to_upstream" in e else ""))
        for desc, good in checks(n, e, limit):
            total += 1
            fails += not good
            print(f"  {'ok  ' if good else 'FAIL'} {desc}")
    for key, (nhr, mode, rec) in pi.items():
        print(("postinst-legacy-" + key) if mode not in ("", "hup") else ("postinst-legacy-retry-nohostroute-" + key))
        for desc, good in postinst_checks(nhr, rec, mode):
            total += 1
            fails += not good
            print(f"  {'ok  ' if good else 'FAIL'} {desc}")
    print(f"{total - fails}/{total} checks passed")
    sys.exit(min(fails, 100))


if __name__ == "__main__":
    main()
