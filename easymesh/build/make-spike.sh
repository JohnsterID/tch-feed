#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
# The build inputs of build-iopsys.sh and build-mapagent.sh that are not sources: the headers sysroot, json-c's
# config.h, the shim headers and the static libnl 3.11.0 archives. Everything comes from the exported source tree
# (SRC) and spike/ (see its README). libnl's archives are made with `ar rcsD` (no timestamps).
#
# usage: make-spike.sh SRC OUT     then: SPIKE=OUT build-iopsys.sh ... / build-mapagent.sh ...
#   env: TC (toolchain bin directory, required)
#        LIBNL_FILE_PREFIX (default /build/libnl): what libnl's __FILE__ strings say instead of SRC/libnl (49 of its
#        98 objects carry them, BUG/assert paths; the linked daemons keep 8-12), so no build path reaches a binary.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd); D=$HERE/spike
SRC=$(cd "${1:?usage: make_spike.sh SRC OUT}" && pwd); mkdir -p "${2:?usage: make_spike.sh SRC OUT}"; B=$(cd "$2" && pwd)
TC=${TC:?TC: the toolchain bin directory}
CC=$TC/arm-linux-musleabi-gcc AR=$TC/arm-linux-musleabi-ar
I=$B/sysroot/include
rm -rf "${I:?}" "${B:?}/cfg" "${B:?}/shim" "${B:?}/nlcfg" "${B:?}/obj/nl" "${B:?}/lib" "${B:?}/logs"
mkdir -p "$I/easy" "$I/json-c" "$I/libubox" "$B/cfg/jsonc" "$B/shim" "$B/nlcfg" "$B/lib" "$B/logs"

# headers, unchanged from the pinned tree
for h in bufutil cryptutil debug easy ecc_cryptutil event hlist if_utils timestamp utils; do
  cp "$SRC/libeasy/$h.h" "$I/easy/"; done
for h in arraylist debug json_c_version json_inttypes json_object json_object_iterator json_object_private \
         json_patch json_pointer json_pointer_private json_tokener json_types json_util json_visit linkhash \
         math_compat printbuf random_seed snprintf_compat strdup_compat strerror_override vasprintf_compat; do
  cp "$SRC/jsonc/$h.h" "$I/json-c/"; done
for h in assert avl-cmp avl blob blobmsg blobmsg_json json_script kvlist list md5 runqueue safe_list ulog uloop \
         usock ustream utils vlist; do
  cp "$SRC/libubox/$h.h" "$I/libubox/"; done
cp "$SRC/ubus/libubus.h" "$SRC/ubus/ubus_common.h" "$SRC/ubus/ubusmsg.h" "$SRC/uci/uci.h" "$SRC/uci/uci_blob.h" "$I/"
# generated and hand-written ones
sed -e 's|^@JSON_H_JSON_PATCH@$|#include "json_patch.h"|' -e 's|^@JSON_H_JSON_POINTER@$|#include "json_pointer.h"|' \
  "$SRC/jsonc/json.h.cmakein" > "$I/json-c/json.h"
if grep -q '@JSON_H_' "$I/json-c/json.h"; then echo "json.h: a template line was not replaced" >&2; exit 1; fi
cp "$D/json_config.h" "$I/json-c/json_config.h"
cp "$D/uci_config.h" "$I/uci_config.h"
cp "$D/jsonc-config.h" "$B/cfg/jsonc/config.h"
cp "$D/shim/util.h" "$D/shim/version.h" "$D/shim/wpactrl_util.h" "$B/shim/"

# libnl 3.11.0: core, genl and route, the spike's flags and source lists
N=$SRC/libnl; FP=${LIBNL_FILE_PREFIX:-/build/libnl}
cp "$D/libnl-config.h" "$B/nlcfg/config.h"
# the two path defines keep their quotes inside the word, as the spike's flags did (the objects equal the spike's)
# shellcheck disable=SC2089
CF="-Os -mcpu=cortex-a9 -mfloat-abi=soft -ffunction-sections -fdata-sections -D_GNU_SOURCE
    -D_NL_SYSCONFDIR_LIBNL=\"/etc/libnl\" -D_NL_PKGLIBDIR=\"/usr/lib/libnl\" -I$B/nlcfg -I$N/include/linux-private -I$N/include -I$N/lib/route -I$N/lib -fmacro-prefix-map=$N=$FP"
fail=0
for part in core:libnl-3 genl:libnl-genl-3 route:libnl-route-3; do
  d=${part%%:*} a=${part#*:}; mkdir -p "$B/obj/nl/$d"; objs=()
  while read -r f; do
    o=$B/obj/nl/$d/$(echo "${f#lib/}" | tr / _ | sed 's/\.c$/.o/')
    # shellcheck disable=SC2086,SC2090
    $CC $CF -c "$N/$f" -o "$o" >>"$B/logs/libnl.log" 2>&1 || { echo "FAIL $f" | tee -a "$B/logs/libnl.log"; fail=$((fail+1)); }
    objs+=("$o")
  done < "$D/libnl-$d.lst"
  $AR rcsD "$B/lib/$a.a" "${objs[@]}"
done
[ "$fail" = 0 ] || { echo "libnl: $fail compile failures (see $B/logs/libnl.log)" >&2; exit 1; }
echo "spike inputs in $B"
