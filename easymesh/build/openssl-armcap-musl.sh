# shellcheck shell=bash
# The musl no-NEON fix for OpenSSL's crypto/armcap.c, for the static musl builds (source this file).
#
# OpenSSL (1.1.1 and 3.x, master as of 12 Oct 2026) reads AT_HWCAP with getauxval() only for glibc, Android and the
# BSDs; on musl it trusts SIGILL probes, which pass or fail by core on the DJA kernels (NEON runs on CPU0, traps on
# CPU1; a core reboots the router).
#
# armcap_musl_fix FILE   leaves FILE alone if it already has a musl Linux getauxval branch (the fork's carried fix
#                        from carry/1.1.1zi-jz3, "# elif defined(__linux__) && !defined(__ANDROID__) ...", or this
#                        edit), else inserts this edit before the glibc branch (1.1.1 "# if" or 3.x "#if" style).
#                        Sets ARMCAP_STATE to "in-source" or "patched"; returns 1 if it can do neither.
# armcap_musl_note       the build-info line: "armcap in-source: ..." or "armcap patched: ..."
armcap_musl_has() {
  grep -Eq '^# ?(el)?if defined\(__linux__\) && !defined\(__(GLIBC|ANDROID)__\)' "$1"
}

armcap_musl_fix() {
  local f=$1
  ARMCAP_STATE=
  [ -f "$f" ] || { echo "armcap_musl_fix: no $f" >&2; return 1; }
  if armcap_musl_has "$f"; then
    ARMCAP_STATE=in-source
    return 0
  fi
  if grep -q '^# if defined(__GLIBC__) && defined(__GLIBC_PREREQ)$' "$f"; then
    sed -i 's|^# if defined(__GLIBC__) && defined(__GLIBC_PREREQ)$|# if defined(__linux__) \&\& !defined(__GLIBC__) \&\& !defined(__ANDROID__)\n#  include <sys/auxv.h>\n#  define OSSL_IMPLEMENT_GETAUXVAL\n# elif defined(__GLIBC__) \&\& defined(__GLIBC_PREREQ)|' "$f"
  elif grep -q '^#if defined(__GLIBC__) && defined(__GLIBC_PREREQ)$' "$f"; then
    sed -i 's|^#if defined(__GLIBC__) && defined(__GLIBC_PREREQ)$|#if defined(__linux__) \&\& !defined(__GLIBC__) \&\& !defined(__ANDROID__)\n#include <sys/auxv.h>\n#define OSSL_IMPLEMENT_GETAUXVAL\n#elif defined(__GLIBC__) \&\& defined(__GLIBC_PREREQ)|' "$f"
  else
    echo "armcap_musl_fix: $f has neither a musl branch nor the glibc branch to extend" >&2
    return 1
  fi
  armcap_musl_has "$f" || { echo "armcap_musl_fix: edit of $f failed" >&2; return 1; }
  ARMCAP_STATE=patched
}

armcap_musl_note() {
  case "$ARMCAP_STATE" in
    in-source) echo "armcap in-source: the source already reads AT_HWCAP with getauxval() on musl; not edited" ;;
    patched) echo "armcap patched: musl uses getauxval(AT_HWCAP) (scripts/lib/openssl_armcap_musl.sh)" ;;
    *) echo "armcap unknown" ;;
  esac
}

# ossl_prefix_check PREFIX NM   a static OpenSSL prefix is fit for a router build if its libcrypto.a has armcap code
#                               that calls getauxval() (the fix is compiled in, whichever way it got there). Prints
#                               one line for build logs: libcrypto.a sha256 and the build-info armcap line if any.
ossl_prefix_check() {
  local p=$1 nm=$2 a
  a=$p/lib/libcrypto.a
  [ -f "$a" ] && [ -f "$p/include/openssl/opensslv.h" ] || { echo "ossl_prefix_check: no static OpenSSL in $p" >&2; return 1; }
  # grep reads all of nm's output (no -q): under `set -o pipefail` an early exit would SIGPIPE nm and fail the check
  "$nm" -A "$a" 2>/dev/null | grep -E 'armcap\.o: +U getauxval' >/dev/null ||
    { echo "ossl_prefix_check: $a: armcap does not call getauxval (no musl no-NEON fix; SIGILL risk on the routers)" >&2; return 1; }
  echo "openssl prefix $p: libcrypto.a $(sha256sum "$a" | cut -c1-16), armcap calls getauxval; $(grep -m1 '^armcap' "$p/build-info.txt" 2>/dev/null || echo 'no build-info')"
}
