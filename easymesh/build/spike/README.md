# Build inputs that are not sources

`../make-spike.sh SRC OUT` makes the headers and archives that `build-iopsys.sh` and `build-mapagent.sh` take besides
the sources. `SRC` is the exported and patched source tree (`scripts/build-easymesh.py`). The outputs are
`OUT/sysroot/include`, `OUT/cfg/jsonc/config.h`, `OUT/shim/` and `OUT/lib/libnl-{3,genl-3,route-3}.a`.

The files here are kept byte for byte as they were first written, so the binaries stay the same. That is why they
carry no SPDX line; this README gives their licence.

- `jsonc-config.h` (json-c's `config.h`), `libnl-config.h` (libnl's `config.h`), `json_config.h`, `uci_config.h`:
  configuration headers written by hand for musl/Linux in place of the upstream configure steps. Ours,
  GPL-3.0-or-later.
- `shim/util.h`, `shim/wpactrl_util.h`: one-line compatibility includes for renamed easy-soc-libs/libwifi headers;
  `shim/version.h`: the version strings `ieee1905` reads (`githash` = the pinned ieee1905 commit). Ours,
  GPL-3.0-or-later.
- `libnl-core.lst`, `libnl-genl.lst`, `libnl-route.lst`: the libnl 3.11.0 sources compiled into each archive, in
  the archive member order of the first build (libnl's `Makefile.am` source lists).

`json-c/json.h` is generated from json-c's `json.h.cmakein`, with the json_patch and json_pointer includes
switched on, as json-c's CMake build does by default. Every other header is copied unchanged from the pinned tree.
