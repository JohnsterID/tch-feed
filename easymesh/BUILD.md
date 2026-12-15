# EasyMesh daemons: reproducible build

`scripts/build-easymesh.py` builds the three daemons of the EasyMesh agent stack for 20.3.c from public, pinned
sources: IOPSYS `ieee1905d` (with its map extension), `mapcontroller` and `mapagent`, static PIE, musl, ARMv7
Cortex-A9, soft-float, EasyMesh version 6 with DPP (libdpp), and `wifimngr-tch` (`packages/wifimngr-tch/src`, ours)
against the same libubox and ubus. No vendor binary is used. The packages are `packages/easymesh-agent` and
`packages/wifimngr-tch`; this directory holds the patches and compile lines.

## Inputs

| Component | Origin | Pin | Licence |
|---|---|---|---|
| ieee1905 | dev.iopsys.eu/multi-ap/ieee1905 | `f550fd87` | BSD-3-Clause |
| map-agent | dev.iopsys.eu/multi-ap/map-agent | `055ca033` | BSD-3-Clause |
| map-controller | dev.iopsys.eu/multi-ap/map-controller | `a448f888` | BSD-3-Clause |
| libeasy | dev.iopsys.eu/iopsys/libeasy | `b981f7e1` | LGPL-2.1 |
| libwifi (libwifiutils) | dev.iopsys.eu/hal/libwifi | `e73af45c` | LGPL-2.1-only |
| libdpp | dev.iopsys.eu/multi-ap/libdpp | `c59e005f` | LGPL-2.1 |
| json-c | json-c-0.18.tar.gz | sha256 `876ab046…` | MIT |
| libnl | libnl-3.11.0.tar.gz | sha256 `2a56e1ed…` | LGPL-2.1 |
| uci | github.com/openwrt/uci | `74f6277a` | LGPL-2.1 |
| libubox | OpenWrt source archive `7da66430` | sha256 `f3b5c232…` | ISC |
| ubus | OpenWrt source archive `d35df8ad` | sha256 `bbe69a7b…` | LGPL-2.1 |
| OpenSSL | openssl-1.1.1zj-jz1.tar.gz (JohnsterID/openssl-1.1.1-continued release, as `strongswan-static`) | sha256 `57facda2…` | OpenSSL |
| toolchain | `build-wireguard-tools.py toolchain` (musl-cross-make 227df8b) | | |

Each exported source tree is checked against a tree digest (the script's `SOURCES`), and the three patched
components against digests after the patch series.

## Patches (`patches/`)

`patches/series` gives the order: `iopsys/01`–`18`, then every `woziwrt/*.patch` in name order (each into the
component its name gives), then `iopsys/20`–`30` (`25`–`28` are fixes from IOPSYS upstream). At build time
`build/build-iopsys.sh` applies `libdpp/*.patch` to libdpp and `libeasy/0001` (the OpenSSL 1.1.1 port of
`ecc_cryptutil.c`) to libeasy.

- `iopsys/`: ours (each file's header says what it changes and why). They keep the code's own
  `tch-feed patch (...)` markers, which `build.sh`-style checks look for.
- `woziwrt/`: Petr Wozniak's fixes for the same IOPSYS components (BSD-3-Clause, as the code they patch), with our
  follow-ups `02a`, `09a`, `12a`, `19a`; `woziwrt/README.md` lists them.
- `libdpp/`, `libeasy/`: ours, LGPL-2.1 like the libraries.

## Build (`build/`)

`make-spike.sh` makes the headers sysroot, the hand-written configuration headers of `build/spike/` and the static
libnl archives (libnl's `__FILE__` strings at `/build/libnl`, so no build path reaches a binary);
`build-iopsys.sh` and `build-mapagent.sh` hold the compile lines (no upstream Makefile is run); `static_dl.c`
replaces `dlopen()` of the map extension in a static binary; `openssl-armcap-musl.sh` checks that the static
`libcrypto.a` reads `AT_HWCAP` (the kernels have no NEON; a SIGILL probe passes or fails by core).

```
scripts/fetch-sources.py fetch --dl DL      # or: scripts/build-easymesh.py fetch --dl DL
scripts/build-easymesh.py build --dl DL --toolchain TOOLCHAIN --work WORK [--out DIR] [--install]
```

`build` exports and patches the sources, builds the static OpenSSL (`libcrypto.a` `be316c87…`, `libssl.a`
`ed60b213…`), the spike inputs and the daemons with `H1B_DIR=/var/run/easymesh-agent EASYMESH_VERSION=6
USE_LIBDPP=1 SOURCE_DATE_EPOCH=1795132800`, then `wifimngr-tch` with one compile line against the spike's headers
and the build's `libubox.a`/`libubus.a`; it refuses a binary that carries a build path and compares the four
stripped binaries with the pins (`DAEMONS`, `WIFIMNGR_TCH`). `--install` copies them into the two package roots.

| Binary | sha256 (stripped) |
|---|---|
| `ieee1905d` | `1933d5ffb18dd637337289b43e75553bb452ecfe436f224d00a38782f5eccd52` |
| `mapagent` | `320889ccdbe64d1825c9807f638ce32e4ac942fdda6bd739da7aac9a55714d98` |
| `mapcontroller` | `64d0b0690d65749666840d8f0ebb3c97a7686a633f36dfc5a3e2895ef0bf0edf` |
| `wifimngr-tch` | `a6da2a2718db8489453264a9389fbe72bb19710886c343309d8fdff51d8d159b` |

A comment change in the patches moves the three patched trees' digests (`PINS_DIFFS`, `PINS_FULL`) but not
these binaries, unless it moves a line that a `__LINE__` (assert, debug macros) reports: then the build says so.
