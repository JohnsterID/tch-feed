#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
#
# Reproducible build of the shared OpenSSL pair in libopenssl1.1-upgrade (libssl.so.1.1, libcrypto.so.1.1): the
# JohnsterID/openssl-1.1.1-continued release 1.1.1zj-jz3, configured like the stock 20.3.c libopenssl1.1 1.1.1g-2,
# for its glibc 2.27 soft-float ARMv7 userland, so the stock consumers bind to it unchanged.
#
# Usage:
#   scripts/build-openssl-shared.sh fetch --cache DIR
#   scripts/build-openssl-shared.sh build --cache DIR --work WORK --out OUT [--container-path /build] [--install]
#
#   fetch   download any missing pinned input into DIR and check every hash against
#           packages/libopenssl1.1-upgrade/inputs.sha256 (network and Docker; nothing is built)
#   build   build in a network-less Ubuntu 18.04 container (pinned by digest) in which only the pinned, cached .deb
#           files are installed: gcc 7.5.0, binutils 2.30 and glibc 2.27 for arm-linux-gnueabi (soft-float EABI5),
#           the gcc and glibc versions of the stock userspace. OpenWrt's 1.1.1w patch set (openwrt-22.03 f6fa7b5d) is
#           applied, and Configure gets the options recovered from the stock libraries. WORK must be empty or
#           absent. The stripped libraries are compared with the pins; --install copies them into the package.
#
# Inputs (all public): the release asset openssl-1.1.1zj-jz3.tar.gz (a `git archive` of the signed tag
# carry/1.1.1zj-jz3; SHA256SUMS signed with the release key), OpenWrt's patches, 29 Ubuntu bionic .deb files and the
# ubuntu image digest. Host: bash, curl, Docker. About a minute per build, ~110 MB of work tree.
set -eo pipefail

VERSION=1.1.1zj-jz3
OPENWRT_COMMIT=f6fa7b5d43879a48fb6c49db9bb6d560be0659ac   # openwrt-22.03 "openssl: update to version 1.1.1w"
IMAGE="ubuntu@sha256:152dc042452c496007f07ca9127571cb9c29697f42acbfad72324b2bb2e43c98"
# libopenssl1.1-upgrade 1.1.1zj-jz3-1 (stripped)
PIN_LIBCRYPTO=077a3ff630dcfec518c1f1a636c21139db4d539147bd00f08c88547ca88f9fd8
PIN_LIBSSL=d52c8032b26d44463ac84dc61bdefd0c9822bcc8b028dc318be9932d2de2ccca
# Configure options recovered from the stock 1.1.1g-2 libraries: the exported symbol set, `openssl version -a`,
# `openssl list -disabled` and the default cipher order.
CONFIGURE_OPTIONS="shared no-blake2 -DOPENSSL_PREFER_CHACHA_OVER_GCM no-async no-ec2m no-aria no-sm2 no-sm3 no-sm4 \
no-camellia no-idea no-seed no-mdc2 no-whirlpool no-rfc3779 -DOPENSSL_SMALL_FOOTPRINT no-afalgeng no-hw-padlock \
no-gost no-dtls no-comp no-nextprotoneg no-srp --with-rand-seed=devrandom"
# OpenWrt TARGET_CFLAGS for cortex-a9 soft-float without the OpenWrt-only -fhonour-copts, with the stock's missing
# stack protector made explicit (Ubuntu's gcc enables it by default) and -g instead of -g3.
TARGET_CFLAGS="-Os -pipe -mcpu=cortex-a9 -marm -mfloat-abi=soft -fno-caller-saves -fno-stack-protector \
-Wno-error=unused-but-set-variable -Wno-error=unused-result -g -Wformat -Werror=format-security -D_FORTIFY_SOURCE=2 \
-Wl,-z,now -Wl,-z,relro -fpic -ffunction-sections -fdata-sections"
# OpenWrt TARGET_LDFLAGS plus link options that reproduce the stock dynamic section: both hash styles, no build-id,
# and no Ubuntu --as-needed default.
TARGET_LDFLAGS="-znow -zrelro -Wl,--gc-sections -Wl,--hash-style=both -Wl,--build-id=none -Wl,--no-as-needed"

inside() {
  local jobs="$1" uid="$2" gid="$3"
  dpkg -i /debs/*.deb > /tmp/dpkg.log 2>&1 || { tail -n 30 /tmp/dpkg.log; exit 2; }
  # The base image has no setpriv; coreutils chroot drops to the invoking host uid/gid.
  exec chroot --userspec="$uid:$gid" --groups="$gid" / /usr/bin/env HOME=/tmp BUILD_PATH="$BUILD_PATH" \
    /bin/bash /script/build-openssl-shared.sh --build "$jobs"
}

build_inside() {
  local jobs="$1"
  export LC_ALL=C TZ=UTC
  umask 022
  cd "$BUILD_PATH"
  tar -xzf "/dl/openssl-$VERSION.tar.gz"
  # SOURCE_DATE_EPOCH: the newest mtime in the release tarball, so buildinf.h is fixed by the source alone.
  SOURCE_DATE_EPOCH="$(find "openssl-$VERSION" -type f -printf '%T@\n' | sort -n | tail -n 1 | cut -d. -f1)"
  export SOURCE_DATE_EPOCH
  cd "openssl-$VERSION"
  for p in /patches/*.patch; do
    patch -p1 --no-backup-if-mismatch -s < "$p"
  done
  export CC=gcc-7
  # shellcheck disable=SC2086
  ./Configure linux-arm-openwrt --prefix=/usr --libdir=lib --openssldir=/etc/ssl \
    --cross-compile-prefix=arm-linux-gnueabi- $TARGET_LDFLAGS $CONFIGURE_OPTIONS > ../configure.log 2>&1
  make -j "$jobs" OPENWRT_OPTIMIZATION_FLAGS="$TARGET_CFLAGS" SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" \
    all > ../make.log 2>&1 || { tail -n 40 ../make.log; exit 2; }
  # OpenWrt's default package strip: everything but the dynamic symbols, and no .comment/.note.
  for f in libcrypto.so.1.1 libssl.so.1.1; do
    cp -p "$f" "/out/$f.unstripped"
    arm-linux-gnueabi-strip --strip-all -R .comment -R .note -o "/out/$f" "$f"
  done
  {
    echo "version $VERSION"
    echo "container_path $BUILD_PATH"
    echo "jobs $jobs"
    echo "source_date_epoch $SOURCE_DATE_EPOCH"
    echo "gcc $(arm-linux-gnueabi-gcc-7 --version | head -n 1)"
    echo "binutils $(arm-linux-gnueabi-ld --version | head -n 1)"
    echo "glibc $(dpkg-query -W -f='${Version}' libc6-dev-armel-cross)"
    echo "configure_options $CONFIGURE_OPTIONS $TARGET_LDFLAGS"
    echo "target_cflags $TARGET_CFLAGS"
    for p in /patches/*.patch; do echo "patch $(sha256sum "$p" | cut -d' ' -f1) $(basename "$p")"; done
  } > /out/build-info.txt
  (cd /out && sha256sum libcrypto.so.1.1 libssl.so.1.1 libcrypto.so.1.1.unstripped libssl.so.1.1.unstripped \
     >> build-info.txt)
}

private_dir() {  # the documented directories are under /tmp: they must be ours and closed to other accounts
  if [ ! -O "$1" ] || [ -n "$(find "$1" -maxdepth 0 -perm /go+w)" ]; then
    echo "$1 is not owned by $(id -un) or is writable by its group or other accounts" >&2; exit 2
  fi
}

check_inputs() {
  # no links: Docker mounts these directories, and a link would resolve elsewhere in the container than here
  [ -z "$(find "$CACHE/debs" "$CACHE/dl" "$CACHE/openwrt" -type l)" ] || { echo "links in $CACHE" >&2; exit 2; }
  (cd "$CACHE" && sha256sum --quiet -c "$MANIFEST") || { echo "input hash mismatch (see $MANIFEST)" >&2; exit 2; }
  local listed present
  listed="$(grep -c ' debs/' "$MANIFEST")"
  present="$(find "$CACHE/debs" -maxdepth 1 -name '*.deb' | wc -l)"
  [ "$listed" = "$present" ] || { echo "unlisted .deb files in $CACHE/debs" >&2; exit 2; }
}

fetch() {
  mkdir -p "$CACHE/dl" "$CACHE/debs" "$CACHE/openwrt/$OPENWRT_COMMIT/patches"
  local sum path url debs=()
  while read -r sum path; do
    [ -f "$CACHE/$path" ] && continue
    case "$path" in
      dl/openssl-$VERSION.tar.gz)
        url="https://github.com/JohnsterID/openssl-1.1.1-continued/releases/download/carry/$VERSION/${path#dl/}";;
      openwrt/*)
        url="https://raw.githubusercontent.com/openwrt/openwrt/$OPENWRT_COMMIT/package/libs/openssl/patches/$(basename "$path")";;
      debs/*)
        local base name version
        base="$(basename "$path" .deb)"; name="${base%%_*}"; version="${base#*_}"; version="${version%_*}"
        debs+=("$name=${version//%3a/:}"); continue;;
      *) echo "unknown manifest path $path" >&2; exit 2;;
    esac
    curl -fsSL -o "$CACHE/$path" "$url"
  done < "$MANIFEST"
  if [ ${#debs[@]} -gt 0 ]; then
    docker run --rm -v "$CACHE/debs:/debs" "$IMAGE" bash -c \
      "apt-get update -qq > /dev/null && cd /debs && apt-get download ${debs[*]} && chown $(id -u):$(id -g) /debs/*.deb"
  fi
  check_inputs
  echo "all $(wc -l < "$MANIFEST") pinned inputs present and verified in $CACHE"
}

if [ "$1" = "--inside" ]; then shift; inside "$@"; exit; fi
if [ "$1" = "--build" ]; then shift; build_inside "$@"; exit; fi

REPO="$(cd "$(dirname "$0")/.." && pwd)"
MANIFEST="$REPO/packages/libopenssl1.1-upgrade/inputs.sha256"
cmd="$1"; shift || true
CACHE= WORK= OUT= CPATH_IN=/build INSTALL=0
while [ $# -gt 0 ]; do
  case "$1" in
    --cache) CACHE="$2"; shift 2;;
    --work) WORK="$2"; shift 2;;
    --out) OUT="$2"; shift 2;;
    --container-path) CPATH_IN="$2"; shift 2;;
    --install) INSTALL=1; shift;;
    *) echo "unknown argument $1" >&2; exit 64;;
  esac
done
[ -n "$CACHE" ] || { echo "usage: $0 fetch --cache DIR | $0 build --cache DIR --work WORK --out OUT [--container-path P] [--install]" >&2; exit 64; }
mkdir -p "$CACHE"; CACHE="$(cd "$CACHE" && pwd)"
private_dir "$CACHE"
case "$cmd" in
  fetch) fetch; exit;;
  build) ;;
  *) echo "unknown command $cmd" >&2; exit 64;;
esac
[ -n "$WORK" ] && [ -n "$OUT" ] || { echo "build needs --work and --out" >&2; exit 64; }
case "$CPATH_IN" in /*) ;; *) echo "--container-path must be absolute" >&2; exit 64;; esac
check_inputs
PATCHES="$CACHE/openwrt/$OPENWRT_COMMIT/patches"
[ "$(find "$PATCHES" -name '*.patch' | wc -l)" = "$(grep -c " openwrt/$OPENWRT_COMMIT/patches/" "$MANIFEST")" ] \
  || { echo "unlisted patch in $PATCHES" >&2; exit 2; }
mkdir -p "$WORK" "$OUT"
WORK="$(cd "$WORK" && pwd)"; OUT="$(cd "$OUT" && pwd)"
private_dir "$WORK"; private_dir "$OUT"
[ -z "$(ls -A "$WORK")" ] || { echo "WORK must be empty: $WORK" >&2; exit 64; }

docker run --rm --network none \
  -e BUILD_PATH="$CPATH_IN" \
  -v "$CACHE/debs:/debs:ro" -v "$CACHE/dl:/dl:ro" -v "$PATCHES:/patches:ro" -v "$REPO/scripts:/script:ro" \
  -v "$WORK:$CPATH_IN" -v "$OUT:/out" \
  "$IMAGE" /bin/bash /script/build-openssl-shared.sh --inside "${JOBS:-8}" "$(id -u)" "$(id -g)"
cat "$OUT/build-info.txt"
# check and install a private copy, so what is installed is what was checked
snap="$(mktemp -d)"; trap 'rm -rf "$snap"' EXIT
cp "$OUT/libcrypto.so.1.1" "$OUT/libssl.so.1.1" "$snap/"
got_c="$(sha256sum "$snap/libcrypto.so.1.1" | cut -d' ' -f1)"
got_s="$(sha256sum "$snap/libssl.so.1.1" | cut -d' ' -f1)"
if [ "$got_c" != "$PIN_LIBCRYPTO" ] || [ "$got_s" != "$PIN_LIBSSL" ]; then
  echo "built libraries differ from the pins (libcrypto $got_c, libssl $got_s)" >&2
  exit 1
fi
echo "matches the pins"
if [ "$INSTALL" = 1 ]; then
  dest="$REPO/packages/libopenssl1.1-upgrade/root/usr/lib/libopenssl1.1-upgrade"
  mkdir -p "$dest"
  install -m 644 "$snap/libcrypto.so.1.1" "$snap/libssl.so.1.1" "$dest/"
  echo "installed into $dest"
fi
