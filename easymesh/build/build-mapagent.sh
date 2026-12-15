#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
# Static ARMv7 soft-float musl build of IOPSYS mapagent, after build-iopsys.sh OUT_DIR (it reuses OUT/src, OUT/inc,
# OUT/lib and the ieee1905/map objects in OUT/obj). Same environment as build-iopsys.sh. Our compile lines only.
# usage: build-mapagent.sh OUT_DIR       exit status 0 only if every object compiled and mapagent linked
set -u; HERE=$(cd "$(dirname "$0")" && pwd); O=$(cd "$1" && pwd); S=$O/src
TC=${TC:?TC: the toolchain bin directory}
CC=$TC/arm-linux-musleabi-gcc STRIP=$TC/arm-linux-musleabi-strip
SPIKE=${SPIKE:?SPIKE: make-spike.sh output}
OSSL=${OSSL:?OSSL: static OpenSSL prefix}
EMV=${EASYMESH_VERSION:-2}; USE_LIBDPP=${USE_LIBDPP:-0}; DPPCF=""; DPPLIB=""
[ -f "$OSSL/lib/libcrypto.a" ] || { echo "no OpenSSL prefix at $OSSL"; exit 1; }
. "$HERE/openssl-armcap-musl.sh"
ossl_prefix_check "$OSSL" "$TC/arm-linux-musleabi-nm" || exit 1
if [ "$USE_LIBDPP" = 1 ]; then
  [ -f "$O/lib/libdpp.a" ] || { echo "USE_LIBDPP=1: run build_iopsys_arm.sh with USE_LIBDPP=1 first"; exit 1; }
  DPPCF="-DUSE_LIBDPP -I$O/src/libdpp/lib"; DPPLIB="-ldpp"
fi
BASE="-Os -g -mcpu=cortex-a9 -mfloat-abi=soft -ffunction-sections -fdata-sections -D_GNU_SOURCE \
 -Wno-error=implicit-function-declaration -I$O/inc -I$SPIKE/sysroot/include -I$OSSL/include \
 -I$S/libwifi/libwifiutils -I$S/libwifi/libwifi -idirafter $SPIKE/shim ${LAB_CFLAGS:-}"
A=$S/map-agent/src; I=$S/ieee1905/src
CF="-I$A -I$A/utils -I$I -I$I/extensions/map -I$S/libnl/include -DCONFIG_ALL_RADIOS -DVENDOR_EXTENSION \
 -DEASYMESH_VERSION=$EMV $DPPCF -Wno-error"
rm -rf "$O/obj/agent" "$O/bin/mapagent" "$O/bin/mapagent.stripped"   # nothing of an earlier run survives a failure
mkdir -p "$O/obj/agent"; : > "$O/logs/agent.log"; fail=0
cd "$A"
for f in utils/debug.c utils/libcrypto.c utils/liblist.c utils/utils.c utils/1905_ubus.c utils/allmac.c timer.c \
  timeutils.c wifi_ubus.c wifi_opclass.c wifi_caps.c wifi_scanresults.c wifi.c steer_rules.c agent_ubus.c \
  agent_ubus_dbg.c agent_ubus_events.c agent.c agent_map.c agent_tlv.c agent_cmdu.c assoc_ctrl.c autoconfig.c \
  backhaul.c backhaul_blacklist.c backhaul_monitor.c config.c main.c nl.c dpp.c dppfrag.c dpphandler.c qos.c scan.c \
  unasta.c dynbh/dynbh.c dynbh/dynbh_nl.c dynbh/dynbh_config.c dynbh/dynbh_ubus.c zt.c mld.c extension.c; do
  b=$(echo "${f%.c}" | tr '/' '_')
  $CC $BASE $CF -c "$f" -o "$O/obj/agent/$b.o" >> "$O/logs/agent.log" 2>&1 || { echo "FAIL agent/$f" | tee -a "$O/logs/agent.log"; fail=$((fail+1)); }
done
NL="-L$SPIKE/lib -lnl-route-3 -lnl-genl-3 -lnl-3 -L$OSSL/lib -lssl -lcrypto"
$CC -static -o "$O/bin/mapagent" -Wl,--gc-sections -Wl,--allow-multiple-definition "$O"/obj/agent/*.o \
  "$O/obj/i1905/util.o" "$O/obj/i1905/midgen.o" "$O/obj/i1905/cmdu.o" "$O/obj/i1905/cmdu_ackq.o" \
  "$O/obj/i1905/i1905_wsc.o" "$O/obj/i1905/timer.o" "$O/obj/map2/maputil.o" "$O/obj/map2/tlv_checker.o" \
  "$O/obj/map2/cmduchecker.o" "$O/obj/map2/policy.o" \
  -L"$O/lib" $DPPLIB -lubus -lubox -luci -leasy -lwifiutils -ljson-c $NL -pthread -lm \
  >> "$O/logs/agent.log" 2>&1 || { echo "FAIL link mapagent"; fail=$((fail+1)); }
[ -f "$O/bin/mapagent" ] && $STRIP -o "$O/bin/mapagent.stripped" "$O/bin/mapagent"
echo "failures: $fail"; ls -la "$O/bin/mapagent"* 2>/dev/null; sha256sum "$O/bin/mapagent.stripped" 2>/dev/null
[ "$fail" = 0 ]
