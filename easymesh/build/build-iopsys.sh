#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
# Static ARMv7 soft-float musl build of IOPSYS ieee1905d (with its map extension) and mapcontroller for 20.3.c, over
# a source tree that scripts/build-easymesh.py has exported from the pins and patched. Our compile lines only; no
# upstream Makefile or CMake is run. Every config path the daemons read is set at build time to $H1B_DIR (tmpfs on
# the router, the init script's run directory):
#   - libuci's UCI_CONFDIR/UCI_SAVEDIR -> $H1B_DIR/config, $H1B_DIR/uci
#   - ieee1905's IEEE1905_CONFFILE_PATH -> $H1B_DIR/config; map-agent's AUTOCFG_FILE -> $H1B_DIR/wsc_m2.json
# ubusd is not built: the router's /sbin/ubusd runs a private instance.
#
# usage: build-iopsys.sh SRC_DIR OUT_DIR
#   SRC_DIR holds ieee1905 map-agent map-controller libeasy libwifi ubus libubox uci jsonc libnl libdpp
# env (all required unless a default is given):
#   TC         toolchain bin directory (arm-linux-musleabi-*)
#   SPIKE      the headers sysroot, config headers and libnl archives from make-spike.sh
#   OSSL       static OpenSSL 1.1.1 prefix (lib/libcrypto.a, lib/libssl.a, include/) whose armcap reads AT_HWCAP
#   H1B_DIR    run directory compiled in; EASYMESH_VERSION (default 2) .. 6; USE_LIBDPP 1 builds DPP in (needs
#              EASYMESH_VERSION >= 3): libeasy's ecc_cryptutil.c with patches/libeasy/0001 (OpenSSL 1.1.1), and libdpp
#              from SRC_DIR/libdpp with patches/libdpp/*.patch
#   LAB_CFLAGS extra compile flags (default none), e.g. -DLAB_ADVERTISE_1905_SECURITY (see patches/iopsys/03, 12)
# Exit status 0 only if every object compiled and both daemons linked.
set -u; HERE=$(cd "$(dirname "$0")" && pwd); P=$(cd "$HERE/../patches" && pwd)
SRC=$(cd "$1" && pwd); O=$2; mkdir -p "$O"; O=$(cd "$O" && pwd)
TC=${TC:?TC: the toolchain bin directory}
CC=$TC/arm-linux-musleabi-gcc AR=$TC/arm-linux-musleabi-ar STRIP=$TC/arm-linux-musleabi-strip
SPIKE=${SPIKE:?SPIKE: make-spike.sh output}
OSSL=${OSSL:?OSSL: static OpenSSL prefix}
. "$HERE/openssl-armcap-musl.sh"; ossl_prefix_check "$OSSL" "$TC/arm-linux-musleabi-nm" || exit 1
EMV=${EASYMESH_VERSION:-2}; USE_LIBDPP=${USE_LIBDPP:-0}; LIBDPP_SRC=$SRC/libdpp
LIBDPP_PATCHES=$(ls "$P"/libdpp/*.patch)
[ -f "$OSSL/lib/libcrypto.a" ] || { echo "no OpenSSL prefix at $OSSL (scripts/build-easymesh.py openssl)"; exit 1; }
DPPCF=""; DPPLIB=""
[ "$USE_LIBDPP" = 1 ] && { [ "$EMV" -ge 3 ] || { echo "USE_LIBDPP needs EASYMESH_VERSION >= 3"; exit 1; }
  DPPCF="-DUSE_LIBDPP -I$LIBDPP_SRC/lib"; DPPLIB="-ldpp"; }
H1B_DIR=${H1B_DIR:-/tmp/p1b}
NLI="-I$SRC/libnl/include"   # public libnl headers only (its config.h would shadow json-c's)
BASE="-Os -g -mcpu=cortex-a9 -mfloat-abi=soft -ffunction-sections -fdata-sections -D_GNU_SOURCE \
 -Wno-error=implicit-function-declaration -I$O/inc -I$SPIKE/sysroot/include -I$OSSL/include \
 -I$SRC/libwifi/libwifiutils -I$SRC/libwifi/libwifi -idirafter $SPIKE/shim ${LAB_CFLAGS:-}"
# no outputs of an earlier run: a failed compile or link must not leave the last run's objects or binaries in place
rm -rf "$O/obj" "$O/lib" "$O/bin"
mkdir -p "$O/obj" "$O/lib" "$O/inc" "$O/logs" "$O/bin" "$O/src"; : > "$O/logs/build.log"; fail=0
if [ "$EMV" -ge 3 ] && [ ! -f "$OSSL/include/openssl/types.h" ]; then   # agent_map.c includes the 3.x name
  mkdir -p "$O/inc/openssl"; printf '%s\n' '/* shim: OpenSSL 1.1.1 has ossl_typ.h, OpenSSL 3 renamed it types.h */' \
    '#include <openssl/ossl_typ.h>' > "$O/inc/openssl/types.h"
fi

# build copy of the sources with the tmpfs config paths (build configuration, our lines)
rm -rf "$O/src"; mkdir -p "$O/src"; cp -a "$SRC"/. "$O/src/"; S=$O/src
sed -i -e "s|#define UCI_CONFDIR \"/etc/config\"|#define UCI_CONFDIR \"$H1B_DIR/config\"|" \
       -e "s|#define UCI_SAVEDIR \"/tmp/.uci\"|#define UCI_SAVEDIR \"$H1B_DIR/uci\"|" "$S/uci/uci.h"
sed -i "s|#define IEEE1905_CONFFILE_PATH        \"/etc/config\"|#define IEEE1905_CONFFILE_PATH        \"$H1B_DIR/config\"|" \
  "$S/ieee1905/src/util.h"
grep -q "$H1B_DIR/config" "$S/uci/uci.h" && grep -q "$H1B_DIR/config" "$S/ieee1905/src/util.h" \
  || { echo "path rewrite failed"; exit 1; }
# map-agent's applied-M2 hashes (autoconfig.c, per radio and MLD; a compile-time path): $H1B_DIR, not /etc/multiap on
# flash. Without the file the agent hashes its current config at the first M2 (autoconfig_gen_radio_hash_from_uci),
# as on a first start; a stale flash copy would skip a needed re-apply after a reboot
if [ -f "$S/map-agent/src/autoconfig.h" ]; then
  sed -i "s|#define AUTOCFG_FILE \"/etc/multiap/wsc_m2.json\"|#define AUTOCFG_FILE \"$H1B_DIR/wsc_m2.json\"|" \
    "$S/map-agent/src/autoconfig.h"
  grep -q "#define AUTOCFG_FILE \"$H1B_DIR/wsc_m2.json\"" "$S/map-agent/src/autoconfig.h" \
    || { echo "map-agent AUTOCFG_FILE rewrite failed"; exit 1; }
fi
cp "$S/uci/uci.h" "$O/inc/uci.h"   # the sysroot copy has the stock path; this one shadows it (-I$O/inc first)

cc1() { # objdir cflags src...
  local d=$1 cf=$2; shift 2; mkdir -p "$O/obj/$d"
  for f in "$@"; do b=$(basename "$f" .c); [ "$d" = cntlr ] && case "$f" in utils/*) b=utils_$b;; esac
    $CC $BASE $cf -c "$f" -o "$O/obj/$d/$b.o" >>"$O/logs/build.log" 2>&1 || { echo "FAIL $d/$f" | tee -a "$O/logs/build.log"; fail=$((fail+1)); }
  done; }
lib() { rm -f "$O/lib/lib$1.a"; $AR rcs "$O/lib/lib$1.a" "$O"/obj/$1/*.o; }
cd "$S/jsonc"; cc1 json-c "-I$SPIKE/cfg/jsonc -I$S/jsonc -I$SPIKE/sysroot/include/json-c" arraylist.c debug.c \
  json_c_version.c json_object.c json_object_iterator.c json_pointer.c json_patch.c json_tokener.c json_util.c \
  json_visit.c linkhash.c printbuf.c random_seed.c strerror_override.c; lib json-c
cd "$S/libubox"; cc1 ubox "-iquote $S/libubox -I$SPIKE/sysroot/include/json-c -DJSONC" avl-cmp.c avl.c base64.c \
  blob.c blobmsg.c blobmsg_json.c kvlist.c md5.c runqueue.c safe_list.c ulog.c uloop.c usock.c ustream-fd.c ustream.c \
  utils.c vlist.c; lib ubox
cd "$S/ubus"; cc1 ubus "-I$S/ubus -DUBUS_UNIX_SOCKET=\"/var/run/ubus.sock\" -DUBUS_MAX_MSGLEN=1048576" libubus.c \
  libubus-io.c libubus-obj.c libubus-req.c libubus-sub.c libubus-acl.c; lib ubus
cd "$S/uci"; cc1 uci "-I$S/uci" libuci.c file.c util.c delta.c parse.c blob.c; lib uci
E=$(ls -d "$S/libeasy/libeasy" 2>/dev/null || echo "$S/libeasy"); cd "$E"
cc1 easy "-I$E $NLI" base64.c base64url.c cryptutil.c debug.c event.c if_utils.c timestamp.c utils.c
if [ "$USE_LIBDPP" = 1 ]; then   # EC helpers for libdpp: stock ecc_cryptutil.c on OpenSSL 3, our port on 1.1.1
  if [ ! -f "$OSSL/include/openssl/core_names.h" ]; then
    grep -q 'OpenSSL 1.1.1: the same functions' ecc_cryptutil.c \
      || patch -p1 --no-backup-if-mismatch -s < "$P/libeasy/0001-ecc_cryptutil-openssl-1.1.1-port.patch" \
      || { echo "ecc_cryptutil.c patch failed"; exit 1; }
  fi
  cc1 easy "-I$E" aes-siv.c ecc_cryptutil.c
  rm -rf "$O/src/libdpp"; mkdir -p "$O/src/libdpp"; cp -a "$LIBDPP_SRC/lib" "$O/src/libdpp/"
  for p in $LIBDPP_PATCHES; do (cd "$O/src/libdpp" && patch -p1 --no-backup-if-mismatch -s < "$p") \
    || { echo "libdpp patch $p failed"; exit 1; }; done
  cd "$O/src/libdpp/lib"; cc1 dpp "-I. -I$S/libwifi/libwifiutils" debug.c json_helper.c util.c timer.c utf8.c \
    dpputils.c dpp_api.c dpp_sm.c; lib dpp; LIBDPP_SRC=$O/src/libdpp; DPPCF="-DUSE_LIBDPP -I$LIBDPP_SRC/lib"
fi
lib easy
cd "$S/libwifi/libwifiutils"; cc1 wifiutils "-I. -I$S/libwifi/libwifiutils" opclass.c wifiutils.c; lib wifiutils
I=$S/ieee1905/src; cd "$I"; IF="-I$I -I$I/extensions/map $NLI -DHAS_UBUS -DEXTENSION_ALLOWED -DEASYMESH_VERSION=$EMV -Wno-error"
cc1 i1905 "$IF" cmdu.c cmdu_ackq.c cmdu_input.c cmdu_output.c cmdufrag.c config.c debug.c i1905.c i1905_al.c \
  i1905_cmd.c i1905_cmdresp.c i1905_dm.c i1905_extension.c i1905_netlink.c i1905_tlvs.c i1905_ubus.c i1905_wsc.c \
  main.c midgen.c neigh.c policy.c timer.c util.c
cd "$I/extensions/map"; cc1 map2 "$IF" map.c map_module.c maputil.c tlv_checker.c cmduchecker.c policy.c
$CC $BASE -c "$HERE/static_dl.c" -o "$O/obj/static_dl.o" >>"$O/logs/build.log" 2>&1 || fail=$((fail+1))
NL="-L$SPIKE/lib -lnl-route-3 -lnl-genl-3 -lnl-3 -L$OSSL/lib -lssl -lcrypto"
$CC -static -o "$O/bin/ieee1905d" -Wl,--gc-sections -Wl,--allow-multiple-definition "$O"/obj/i1905/*.o \
  "$O"/obj/map2/*.o "$O/obj/static_dl.o" -L"$O/lib" -lubus -lubox -luci -leasy -lwifiutils -ljson-c $NL -pthread \
  >>"$O/logs/build.log" 2>&1 || { echo "FAIL link ieee1905d"; fail=$((fail+1)); }
C=$S/map-controller/src; cd "$C"
cc1 cntlr "-I$C -I$C/utils -I$I -I$I/extensions/map -DEASYMESH_VERSION=$EMV $DPPCF -Wno-error" timeutils.c timer.c \
  utils/debug.c utils/liblist.c utils/utils.c wifi_opclass.c assoc_ctrl.c sta.c mactable.c topology.c cntlr_apis.c \
  cntlr_commands.c cntlr_commands_impl.c cntlr_ubus.c cntlr.c cntlr_map.c cntlr_tlv.c cntlr_cmdu.c acs.c qos.c \
  config.c main.c dpp.c scan.c steer.c steer_module.c son.c cntlr_plugin.c
$CC -static -o "$O/bin/mapcontroller" -Wl,--gc-sections -Wl,--allow-multiple-definition "$O"/obj/cntlr/*.o \
  "$O/obj/i1905/util.o" "$O/obj/i1905/midgen.o" "$O/obj/i1905/cmdu.o" "$O/obj/i1905/cmdu_ackq.o" \
  "$O/obj/i1905/i1905_wsc.o" "$O/obj/i1905/timer.o" "$O/obj/map2/maputil.o" "$O/obj/map2/tlv_checker.o" \
  "$O/obj/map2/cmduchecker.o" "$O/obj/map2/policy.o" \
  -L"$O/lib" $DPPLIB -lubus -lubox -luci -leasy -lwifiutils -ljson-c $NL -pthread \
  >>"$O/logs/build.log" 2>&1 || { echo "FAIL link mapcontroller"; fail=$((fail+1)); }
for b in ieee1905d mapcontroller; do [ -f "$O/bin/$b" ] && $STRIP -o "$O/bin/$b.stripped" "$O/bin/$b"; done
{ echo "EASYMESH_VERSION=$EMV USE_LIBDPP=$USE_LIBDPP"; [ -n "${LAB_CFLAGS:-}" ] && echo "LAB_CFLAGS=$LAB_CFLAGS"
  [ "$USE_LIBDPP" = 1 ] && for p in $LIBDPP_PATCHES; do echo "libdpp + $(basename "$p") $(sha256sum < "$p" | cut -c1-64)"; done
  head -2 "$OSSL/build-info.txt" 2>/dev/null || echo "openssl $OSSL"; } \
  > "$O/logs/config.txt"
echo "failures: $fail"; ls -la "$O/bin"; (cd "$O/bin" && sha256sum *.stripped 2>/dev/null)
[ "$fail" = 0 ]   # the exit status says whether everything compiled and linked
