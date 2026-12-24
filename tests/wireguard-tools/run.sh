#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
# Offline test of the ARM wg (packages/wireguard-tools) on an x86 host, through qemu-arm (binfmt handler).
# qemu-user doesn't pass generic netlink, so wg talks to a userspace WireGuard over its UAPI socket instead:
# an ARM wireguard-go (e.g. /usr/bin/wireguard-go from openwrt-wireguard-go) under qemu-arm, in a private
# user, network and mount namespace (`unshare -rnm`, no root needed) with a tmpfs on /run. That covers wg's
# parser, its UAPI client, show/showconf formatting and genkey/pubkey; the kernel netlink path needs hardware.
# With --handler-configs DIR (files written by the netifd handler, e.g. extracted from
# tests/netifd-proto-wireguard's results.json) each one goes through `wg setconf`, and with --rootfs the
# handler's endpoint pipeline (`wg show IF endpoints | sed -E … | while read`) runs in the stock BusyBox.
# With --handler FILE (and --rootfs) the netifd handler itself runs in the stock BusyBox (bubblewrap, as in
# tests/netifd-proto-wireguard) with this wg against wireguard-go, so endpoint names go through wg's real
# musl resolver: DNS is 127.0.0.1 with nothing listening (no answer, as before WAN/DNS is up) and names
# resolve only from a hosts file the test writes. `ip`, `ubus` (which runs teardown and setup again for
# `network.interface down/up`, as netifd would) and `logger` are stubs. --old-handler FILE also times a
# handler without the endpoint fix on the unresolvable case (about 160 s).
# Keys are the throwaway fixture keys of tests/netifd-proto-wireguard; they protect nothing.
# Usage: run.sh WG WIREGUARD_GO [--handler-configs DIR] [--rootfs ROOTFS] [--handler FILE [--old-handler FILE]]
# (WGT_LOGS=DIR keeps each handler case's stub recording and timings there.)
# Exit status: number of failed checks.
set -u
[ "${WGT_INNER:-}" = 1 ] || { WGT_INNER=1 exec unshare -rnm "$0" "$@"; }
WG=$(readlink -f "$1"); GO=$(readlink -f "$2"); shift 2; CFGS=""; ROOTFS=""; HANDLER=""; OLD=""
while [ $# -gt 0 ]; do case "$1" in --handler-configs) CFGS=$2; shift 2;; --rootfs) ROOTFS=$2; shift 2;;
  --handler) HANDLER=$(readlink -f "$2"); shift 2;; --old-handler) OLD=$(readlink -f "$2"); shift 2;; *) exit 64;; esac; done
PRIV=ECGSgDh/HIa8X5lbjuU247a1o20bI8C469qQ7tzr82U= PUB=Ia6oSs/OZdw9cYnWRecUyfsb7L3tgJUGtcpFnJhM+Ug=
P1=GEu67R+f/B7DckdTOLbBHDvpf5PbAgj6z1p0vW2C9mg= P2=kpQt1FzkDQ8P7IkamlnH0cJ0gP4wMyRPJvuvuH/k/Qw=
PSK=qk5WT3U2U7eGFXGLn1+VrXXNzRzzrEHwIqPoqzVXB/0=
fail=0; n=0
ok() { n=$((n+1)); if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got '$2', want '$3'"; fail=$((fail+1)); fi; }
mount -t tmpfs none /run && mkdir -p /run/wireguard && ip link set lo up || exit 99
T=/run/t; mkdir -p $T; umask 077
start() { WG_PROCESS_FOREGROUND=1 "$GO" -f "$1" > $T/go-$1.log 2>&1 & GP=$!
          i=0; while [ ! -S /run/wireguard/$1.sock ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done; }
stop() { kill $GP; wait $GP 2>/dev/null; rm -f /run/wireguard/*.sock; }

ok "version" "$("$WG" --version | cut -d' ' -f1-2)" "wireguard-tools v1.0.20260223"
ok "pubkey of a known key" "$(echo $PRIV | "$WG" pubkey)" "$PUB"
# RFC 7748 6.1, Alice: private 77076d0a…, public 8520f009…
ok "pubkey RFC 7748" "$(echo dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo= | "$WG" pubkey)" "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo="
k1=$("$WG" genkey); k2=$("$WG" genkey)
ok "genkey length" "${#k1}" 44; ok "genkey differs" "$([ "$k1" != "$k2" ] && echo y)" y
ok "genpsk length" "$("$WG" genpsk | wc -c)" 45

start wgt0
echo $PRIV > $T/k; echo $PSK > $T/psk
"$WG" set wgt0 private-key $T/k listen-port 51820; ok "set interface" $? 0
ok "public-key" "$("$WG" show wgt0 public-key)" "$PUB"
"$WG" set wgt0 peer $P1 allowed-ips 10.99.0.2/32,fd99:99::2/128 endpoint 192.0.2.1:51900 persistent-keepalive 25 preshared-key $T/psk
ok "set peer 1" $? 0
"$WG" set wgt0 peer $P2 allowed-ips 10.99.0.3 endpoint [2001:db8::1]:51901; ok "set peer 2" $? 0
ok "peers" "$("$WG" show wgt0 peers | wc -l)" 2
ok "endpoints" "$("$WG" show wgt0 endpoints | grep $P1 | cut -f2) $("$WG" show wgt0 endpoints | grep $P2 | cut -f2)" "192.0.2.1:51900 [2001:db8::1]:51901"
ok "allowed-ips" "$("$WG" show wgt0 allowed-ips | grep $P1 | cut -f2)" "10.99.0.2/32 fd99:99::2/128"
ok "interfaces" "$("$WG" show interfaces)" wgt0
"$WG" showconf wgt0 > $T/c1; "$WG" setconf wgt0 $T/c1; ok "setconf from showconf" $? 0
# wireguard-go may list peers in another order after setconf, so compare the sorted lines
"$WG" showconf wgt0 > $T/c2; ok "showconf round trip" "$(sort $T/c2 > $T/c2.s; sort $T/c1 | cmp -s - $T/c2.s && echo same)" same
awk -v k=$P2 'BEGIN{RS="";ORS="\n\n"} index($0,k)==0' $T/c1 > $T/c3
"$WG" syncconf wgt0 $T/c3; ok "syncconf removes a peer" "$("$WG" show wgt0 peers)" "$P1"
printf '[Peer]\nPublicKey = %s\nAllowedIPs = 10.99.0.4/32\n' $P2 > $T/c4
"$WG" addconf wgt0 $T/c4; ok "addconf adds a peer" "$("$WG" show wgt0 peers | wc -l)" 2
"$WG" set wgt0 peer $P1 remove; ok "peer remove" "$("$WG" show wgt0 peers)" "$P2"
"$WG" set wgt0 listen-port 70000 2>/dev/null; ok "bad port refused" $? 1
"$WG" set wgt0 peer notakey 2>/dev/null; ok "bad key refused" $? 1
"$WG" set wgt0 peer $P1 allowed-ips 10.0.0.1/33 2>/dev/null; ok "bad cidr refused" $? 1
WG_ENDPOINT_RESOLUTION_RETRIES=0 "$WG" set wgt0 peer $P1 endpoint nonexistent.invalid:1 2>/dev/null; ok "unresolvable endpoint refused" $? 1
stop

if [ -n "$CFGS" ]; then
  for f in "$CFGS"/*.conf; do
    name=$(basename "$f" .conf); start wgc0
    # qemu-user doesn't translate SO_MARK, so FwMark is checked by the parser only (the daemon then fails)
    grep -v '^FwMark=' "$f" > $T/h.conf
    WG_ENDPOINT_RESOLUTION_RETRIES=0 "$WG" setconf wgc0 $T/h.conf 2>$T/err; rc=$?
    want=0; grep -q '^Endpoint=[a-z]' "$f" && want=1  # hostnames don't resolve here
    ok "handler config $name: setconf" $rc $want
    if [ $rc = 0 ]; then
      ok "handler config $name: peers" "$("$WG" show wgc0 peers | wc -l)" "$(grep -c '^PublicKey=' "$f")"
      if [ -n "$ROOTFS" ]; then
        deps=$("$WG" show wgc0 endpoints | qemu-arm -L "$ROOTFS" "$ROOTFS/bin/busybox" sh -c \
          "sed -E 's/\[?([0-9.:a-f]+)\]?:([0-9]+)/\1 \2/' | while IFS=\$'\t ' read -r key address port; do [ -n \"\${port}\" ] || continue; echo \"\${address}\"; done" | sort | tr '\n' ' ')
        ok "handler config $name: host dependencies" "$deps" "$(sed -n 's/^Endpoint=\[\{0,1\}\([0-9a-f.:]*\)\]\{0,1\}:[0-9]*$/\1/p' "$f" | sort | tr '\n' ' ')"
      fi
    fi
    stop
  done
fi
if [ -n "$HANDLER" ]; then
  [ -n "$ROOTFS" ] || { echo "--handler needs --rootfs"; exit 64; }
  ROOTFS=$(readlink -f "$ROOTFS"); HOOK=$(dirname "$HANDLER")/../../../etc/hotplug.d/iface/90-wireguard-endpoints
  P3=sQ1RnpNc84jlp79bDZkDad7A/qUwuCyLj4GiPNrF3Wk= P4=rrsy6WaKXpQEjiDTn08EmF0wYMeaY5wp1mdXiN4A8Ek=
  P5=ovebf5jHd2mLOMiWtB3dvIIxV2YDk7wEzO7+DLX+lgM= P6=0zQEkVpOAb2Fs/HrCeM2iPzoBvbK9iCwgoDrbsJ3RBM=
  W=$T/h; mkdir -p "$W/stubs"; cp -a "$ROOTFS/usr/bin" "$W/usrbin"; rm -f "$W/usrbin/wg" "$W/usrbin/logger"; cp "$WG" "$W/usrbin/wg"
  printf '#!/bin/sh\necho "logger $*" >> /tmp/rec.log\n' > "$W/usrbin/logger"
  cat > "$W/stubs/ip" <<'EOF'
#!/bin/sh
echo "ip $*" >> /tmp/rec.log
case "$1 $2" in
"link add") n=$(($(cat /tmp/.ifindex 2>/dev/null || echo 10) + 1)); echo $n > /tmp/.ifindex
	mkdir -p "/sys/class/net/$4"; echo $n > "/sys/class/net/$4/ifindex" ;;
"link del") rm -rf "/sys/class/net/$4" ;;
esac
exit 0
EOF
  cat > "$W/stubs/ubus" <<'EOF'
#!/bin/sh
echo "ubus $*" >> /tmp/rec.log
# netifd: `network.interface down/up` runs the handler's teardown and setup (here synchronously; in netifd's
# environment, not the caller's: the handler's retry runs with INCLUDE_ONLY=1)
if [ "$1 $2" = "call network.interface" ]; then
	unset INCLUDE_ONLY
	i=$(echo "$4" | sed -n 's/.*"interface": *"\([^"]*\)".*/\1/p')
	case "$3" in
	down) (cd /lib/netifd/proto && ./wireguard.sh wireguard teardown "$i" "$(cat /tmp/.data)" "$i") ;;
	up) (cd /lib/netifd/proto && ./wireguard.sh wireguard setup "$i" "$(cat /tmp/.data)" "$i"); echo "resetup_done=1" >> /tmp/out ;;
	esac
fi
exit 0
EOF
  printf '#!/bin/sh\nexit 0\n' > "$W/stubs/kmodloader"; chmod 755 "$W"/stubs/* "$W/usrbin/logger"
  DATA='{"private_key":"'$PRIV'","listen_port":51820}'
  # hscen NAME HANDLER HOSTS-LINES UCI-PEERS AFTER: setup (then AFTER) in one sandbox; leaves wireguard-go up
  hscen() {
    rm -rf "${W:?}/tmp" "${W:?}/sys" "${W:?}/etc" "${W:?}/netifd"
    mkdir -p "$W/tmp/run/wireguard" "$W/sys/module/wireguard" "$W/etc"
    cp -a "$ROOTFS/lib/netifd" "$W/netifd"; cp "$2" "$W/netifd/proto/wireguard.sh"; chmod 755 "$W/netifd/proto/wireguard.sh"
    [ -f "$HOOK" ] && cp "$HOOK" "$W/tmp/hook"
    echo "nameserver 127.0.0.1" > "$W/tmp/resolv.conf"; printf '127.0.0.1 localhost\n%s' "$3" > "$W/hosts"
    echo "$DATA" > "$W/tmp/.data"
    printf "config interface 'wg0'\n\toption proto 'wireguard'\n\toption private_key '%s'\n\toption listen_port '51820'\n\tlist addresses '10.99.0.1/24'\n%s" "$PRIV" "$4" > "$W/etc/network"
    start wg0
    bwrap --unshare-user --uid 0 --gid 0 --unshare-pid --unshare-ipc --share-net --die-with-parent \
      --ro-bind "$ROOTFS" / --proc /proc --dev /dev --ro-bind "$W/usrbin" /usr/bin --ro-bind "$W/netifd" /lib/netifd \
      --bind "$W/tmp" /tmp --bind /run/wireguard /tmp/run/wireguard --bind "$W/sys" /sys --bind "$W/etc" /etc/config \
      --bind "$W/hosts" /etc/hosts --ro-bind "$W/stubs/ip" /usr/libexec/ip-full --ro-bind "$W/stubs/ubus" /bin/ubus \
      --ro-bind "$W/stubs/kmodloader" /sbin/kmodloader --chdir /lib/netifd/proto --clearenv \
      --setenv PATH /usr/sbin:/usr/bin:/sbin:/bin -- /bin/sh -c '
el() { awk -v t0="$T0" "{ printf \"%.1f\", \$1 - t0 }" /proc/uptime; }
since() { awk -v t0="$(cat "$1")" -v t1="$(el)" "BEGIN { printf \"%.1f\", t1 - t0 }"; }
waitfor() { n=$1; shift; while [ $n -gt 0 ]; do eval "$*" && return 0; sleep 1; n=$((n - 1)); done; return 1; }
T0=$(cut -d" " -f1 /proc/uptime)
./wireguard.sh wireguard setup wg0 "$1" wg0; echo "setup_rc=$? setup_s=$(el)" >> /tmp/out
p=$(cat /var/run/wireguard-netifd/wg0.retry.pid 2>/dev/null)
echo "pending=$(cat /var/run/wireguard-netifd/wg0.pending 2>/dev/null | wc -l) retry=$([ -n "$p" ] && [ -d /proc/$p ] && echo running || echo none)" >> /tmp/out
'"$5" sh "$DATA" > "$W/sandbox.log" 2>&1
    cp "$W/tmp/rec.log" "${WGT_LOGS:-$T}/rec-$1.log" 2>/dev/null; cp "$W/tmp/out" "${WGT_LOGS:-$T}/out-$1.txt" 2>/dev/null
    echo "  $1: $(tr '\n' ' ' < "$W/tmp/out")"
  }
  outv() { tr ' ' '\n' < "$W/tmp/out" | sed -n "s/^$1=//p" | tail -1; }
  ep() { "$WG" show wg0 endpoints | grep "^$1" | cut -f2; }
  ka() { "$WG" show wg0 persistent-keepalive | grep "^$1" | cut -f2; }
  le() { awk -v a="$1" -v b="$2" 'BEGIN { exit !(a != "" && a <= b) }'; }
  NAMEPEER="config wireguard_wg0 'remote'
	option public_key '$P1'
	list allowed_ips '10.99.0.2/32'
	option route_allowed_ips '1'
	option endpoint_host 'vpn.example.net'
	option endpoint_port '51820'
	option persistent_keepalive '25'
"
  echo "handler: $HANDLER"
  # 1. the name doesn't resolve (DNS doesn't answer): up after one lookup, peer without endpoint
  hscen unresolvable "$HANDLER" "" "$NAMEPEER" ''
  ok "unresolvable: setup rc" "$(outv setup_rc)" 0
  ok "unresolvable: setup within one resolver timeout (<= 8 s; $(outv setup_s) s)" "$(le "$(outv setup_s)" 8 && echo y)" y
  ok "unresolvable: peer without endpoint" "$(ep $P1)" "(none)"
  ok "unresolvable: keepalive applied" "$(ka $P1)" 25
  ok "unresolvable: pending, retry running" "$(outv pending) $(outv retry)" "1 running"
  ok "unresolvable: no host dependency" "$(grep -c '"host"' "$W/tmp/rec.log")" 0
  stop
  # 2. then the name resolves (hosts file): the retry sets it, netifd (stub) sets the interface up again
  hscen resolves-later "$HANDLER" "" "$NAMEPEER" '
el > /tmp/t0; echo "192.0.2.7 vpn.example.net" >> /etc/hosts
waitfor 30 "grep -q resetup_done /tmp/out"; echo "resolved_s=$(since /tmp/t0)" >> /tmp/out
echo "after_pending=$(cat /var/run/wireguard-netifd/wg0.pending 2>/dev/null | wc -l) after_retry=$(ls /var/run/wireguard-netifd/wg0.retry.pid 2>/dev/null | wc -l)" >> /tmp/out'
  ok "resolves later: endpoint set" "$(ep $P1)" "192.0.2.7:51820"
  ok "resolves later: keepalive" "$(ka $P1)" 25
  ok "resolves later: by the first retry (<= 8 s; $(outv resolved_s) s)" "$(le "$(outv resolved_s)" 8 && echo y)" y
  ok "resolves later: set up again with the host dependency" "$(grep -c '"host": "192.0.2.7"' "$W/tmp/rec.log")" 1
  ok "resolves later: nothing pending" "$(outv after_pending) $(outv after_retry)" "0 0"
  stop
  # 3. hotplug: an interface coming up (wan) makes the retry try at once
  hscen hotplug "$HANDLER" "" "$NAMEPEER" '
echo "192.0.2.7 vpn.example.net" >> /etc/hosts; el > /tmp/t0; ACTION=ifup INTERFACE=wan sh /tmp/hook
waitfor 30 "grep -q resetup_done /tmp/out"; echo "woken_s=$(since /tmp/t0)" >> /tmp/out'
  ok "hotplug: endpoint set" "$(ep $P1)" "192.0.2.7:51820"
  ok "hotplug: before the 5 s timer (< 4 s; $(outv woken_s) s)" "$(le "$(outv woken_s)" 3.9 && echo y)" y
  stop
  # 4. resolvable at setup: as upstream (endpoint and keepalive at once, host dependency, no retry)
  hscen resolvable "$HANDLER" "192.0.2.7 vpn.example.net
" "$NAMEPEER" ''
  ok "resolvable: setup rc, quick (<= 3 s; $(outv setup_s) s)" "$(outv setup_rc) $(le "$(outv setup_s)" 3 && echo y)" "0 y"
  ok "resolvable: endpoint, keepalive" "$(ep $P1) $(ka $P1)" "192.0.2.7:51820 25"
  ok "resolvable: host dependency, no retry" "$(grep -c '"host": "192.0.2.7"' "$W/tmp/rec.log") $(outv pending) $(outv retry)" "1 0 none"
  stop
  # 5. mixed: IPv4 and IPv6 literals, a name resolving to IPv6, two names that don't resolve, a dial-in peer
  hscen mixed "$HANDLER" "2001:db8::7 v6.example.net
" "config wireguard_wg0 'v4lit'
	option public_key '$P1'
	list allowed_ips '10.99.0.2/32'
	option endpoint_host '198.51.100.91'
	option persistent_keepalive '25'
config wireguard_wg0 'v6lit'
	option public_key '$P2'
	list allowed_ips '10.99.0.3/32'
	option endpoint_host '2001:db8::91'
	option endpoint_port '51821'
config wireguard_wg0 'v6name'
	option public_key '$P3'
	list allowed_ips '10.99.0.4/32'
	option endpoint_host 'v6.example.net'
	option persistent_keepalive '15'
config wireguard_wg0 'bad1'
	option public_key '$P4'
	list allowed_ips '10.99.0.5/32'
	option endpoint_host 'bad1.example.net'
	option persistent_keepalive '25'
config wireguard_wg0 'bad2'
	option public_key '$P5'
	list allowed_ips '10.99.0.6/32'
	option endpoint_host 'bad2.example.net'
config wireguard_wg0 'dialin'
	option public_key '$P6'
	list allowed_ips '10.99.0.7/32'
" ''
  ok "mixed: setup rc" "$(outv setup_rc)" 0
  ok "mixed: two lookups in parallel (<= 8 s; $(outv setup_s) s)" "$(le "$(outv setup_s)" 8 && echo y)" y
  ok "mixed: endpoints" "$(ep $P1) $(ep $P2) $(ep $P3) $(ep $P4) $(ep $P5) $(ep $P6)" \
    "198.51.100.91:51820 [2001:db8::91]:51821 [2001:db8::7]:51820 (none) (none) (none)"
  ok "mixed: keepalives" "$(ka $P1) $(ka $P3) $(ka $P4) $(ka $P5)" "25 15 25 off"
  ok "mixed: host dependencies" "$(grep -o '"host": "[^"]*"' "$W/tmp/rec.log" | sort | tr '\n' ' ')" \
    '"host": "198.51.100.91" "host": "2001:db8::7" "host": "2001:db8::91" '
  ok "mixed: pending, retry running" "$(outv pending) $(outv retry)" "2 running"
  stop
  if [ -n "$OLD" ]; then
    hscen old-unresolvable "$OLD" "" "$NAMEPEER" ''
    ok "old handler: an unresolvable name fails the interface ($(outv setup_s) s)" "$(outv setup_rc)" 1
    stop
  fi
fi
echo "$((n-fail))/$n checks passed"
exit $fail
