#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
# Host fuzzing of wifimngr-tch's input parsers (tests/wifimngr-tch/fuzz_wifimngr.c). Host-only; nothing runs on a
# router. Inputs, from the environment:
#   CC             clang with the sanitizer and libFuzzer runtimes (default: clang on PATH)
#   UBOX_SRC       a libubox source tree (blob.c, blobmsg.c and its headers; the same tree as the static libubox.a
#                  the package links): WORK/src/libubox of a scripts/build-easymesh.py work tree
#   UBOX_INC       the include directory with libubox/ and json-c/: WORK/spike/sysroot/include of the same tree
#   EASYMESH_WORK  instead of the two above: the build-easymesh.py work tree (build --work WORK), giving both
#   OUT            where the binaries, corpus and crashes go (default: a scratch directory under ${TMPDIR:-/tmp},
#                  removed after a regress run)
#   fuzz.sh regress            ASan+UBSan build, replay the built-in regression records (exit 0 = ALL PASS)
#   fuzz.sh fuzz [SECS] [JOBS] libFuzzer with ASan+UBSan; corpus and crashes under $OUT
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
CC=${CC:-clang}
if [ -n "${EASYMESH_WORK:-}" ]; then
  UBOX_SRC=${UBOX_SRC:-$EASYMESH_WORK/src/libubox}
  UBOX_INC=${UBOX_INC:-$EASYMESH_WORK/spike/sysroot/include}
fi
: "${UBOX_SRC:?set UBOX_SRC (a libubox source tree) or EASYMESH_WORK (a build-easymesh.py work tree)}"
: "${UBOX_INC:?set UBOX_INC (the include directory) or EASYMESH_WORK (a build-easymesh.py work tree)}"
[ -f "$UBOX_SRC/blobmsg.c" ] || { echo "fuzz.sh: no blobmsg.c in $UBOX_SRC" >&2; exit 2; }
SCRATCH=
if [ -z "${OUT:-}" ]; then
  OUT=$(mktemp -d "${TMPDIR:-/tmp}/wifimngr-fuzz.XXXXXX")
  SCRATCH=$OUT
fi
SAN="-g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all"
CFLAGS="-std=gnu99 -Wall -Wextra -Wno-unused-parameter -Wno-unused-function -isystem $UBOX_INC -I$UBOX_SRC/.."
UBOX="$UBOX_SRC/blob.c $UBOX_SRC/blobmsg.c"
mkdir -p "$OUT"
case "${1:-regress}" in
regress)
  [ -n "$SCRATCH" ] && trap 'rm -rf "$SCRATCH"' EXIT
  # shellcheck disable=SC2086
  "$CC" $SAN $CFLAGS -o "$OUT/regress" "$HERE/fuzz_wifimngr.c" $UBOX
  "$OUT/regress" ;;
fuzz)
  SECS=${2:-300}; JOBS=${3:-4}
  mkdir -p "$OUT/corpus" "$OUT/crashes"
  # shellcheck disable=SC2086
  "$CC" $SAN $CFLAGS -o "$OUT/regress" "$HERE/fuzz_wifimngr.c" $UBOX
  WIFIMNGR_SEED_DIR="$OUT/corpus" "$OUT/regress" > /dev/null
  # shellcheck disable=SC2086
  "$CC" $SAN -fsanitize=fuzzer -DWIFIMNGR_LIBFUZZER $CFLAGS -o "$OUT/fuzz" "$HERE/fuzz_wifimngr.c" $UBOX
  cd "$OUT"
  ./fuzz -max_total_time="$SECS" -jobs="$JOBS" -workers="$JOBS" -max_len=4096 \
    -artifact_prefix="$OUT/crashes/" "$OUT/corpus"
  echo "fuzz.sh: corpus and crashes in $OUT" ;;
*) echo "usage: $0 regress | fuzz [SECS] [JOBS]" >&2; exit 2 ;;
esac
