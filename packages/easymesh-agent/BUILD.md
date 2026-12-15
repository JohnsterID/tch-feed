# easymesh-agent

The IOPSYS EasyMesh agent stack on a 20.3.c router, over the stock wireless: `ieee1905d` (with its map extension),
`mapagent` and, optionally, `mapcontroller`, EasyMesh version 6 with DPP (libdpp), on a private `ubusd`, with
`wifimngr-tch` serving the `wifi.*` API from the stock hostapd. EXPERIMENTAL. Run on a DJA0231 (MR21.1 and MR22.1) from these
ipks: install over an older build, onboarding with and without a tee (the DPP onboarding bit set and cleared on the
wire), the boot path, a backhaul BSS named by the agent (`wl1.1`), and removal. Also run on a DJA0230 (MR21.1)
from these ipks (13 December 2026): both radios onboarded, the M2 applied with no change, a client steered from 5 GHz
to 2.4 GHz and back, and removal; and as the controller of a second router, a DJA0231 agent on its LAN, whose M2 apply ran
in its report-only mode.
2026.12.12-1 carries fixes from IOPSYS upstream (`easymesh/patches/iopsys/25`-`29`): the controller asks a client's own
agent for its capabilities (checked on a DJA0231 with a scripted second agent on the LAN), compares whole SSIDs, and
the 1905 daemon drops the link of a backhaul station that left.
2026.12.13-1 fixes a delay found on the first two-router run (`easymesh/patches/iopsys/30`): an agent that was already
running when the controller started took the controller's interface address and its AL MAC for two controllers and
refused its configuration for 80 s. From the controller's start to the applied M2: 89, 89 and 90 s before, 9, 10 and 10 s
after.
2026.12.13-2 changes comments in two scripts only.

## Build

`scripts/build-easymesh.py build --dl DL --toolchain TOOLCHAIN --work WORK --install` builds the three daemons from
the pinned IOPSYS sources, our patch series `easymesh/patches` and the static libraries (see `easymesh/BUILD.md`),
checks them against their pins and copies them to `root/usr/lib/easymesh-agent/` (git-ignored). The config paths
are compiled in as `/var/run/easymesh-agent` (tmpfs), the init script's run directory.

## Files

- `/etc/init.d/easymesh-agent` (procd): renders the UCI templates of `/etc/easymesh-agent/` into the run directory
  (the AL MAC, the credentials from the stock wireless configuration, the profile), and starts a private `ubusd`,
  `wifimngr-tch -S` on that bus, `ieee1905d`, `mapagent` and, with `easymesh_agent.main.controller` 1 (the
  default), `mapcontroller`.
- `/etc/config/easymesh_agent`: `main.enabled` (0 when installed), the role, the radios and the traffic separation
  options.
- `/lib/wifi/multiap`, `multiap-bsta`, `multiap-tch-apply.lua`, `multiap-tch-bsta.lua`: the platform scripts
  map-agent calls. M2 results are applied through Transformer, as the GUI does, so the stock wireless
  configuration stays the one source of truth.
- `/usr/lib/easymesh-agent/`: `apply-rollback.sh` (a configuration change with a timed rollback),
  `ts.sh`/`ts-plan.lua` (R2 traffic separation), `radio-caps`, `bsta-disallow`, and on map-agent's `PATH`
  `bin/uci` (drops map-agent's bare `uci commit wireless`, which would commit the system's pending wireless
  changes) and `bin/uuidgen` (Homeware has none).

## DPP onboarding

map-agent claims DPP onboarding in its Profile-2 AP Capability TLV. For a Wi-Fi Enrollee that needs an event tee in
the stock hostapd: the tee hands the Enrollee's DPP action frames to wifimngr-tch, and its DPP GAS filter keeps
hostapd's GAS server from answering the configuration request first (status 59). This feed ships no tee. So the
init renders the agent's `dpp_onboarding` (easymesh/patches/iopsys/24) as `1` only when the running hostapd has a
tee with the DPP GAS filter, and as `0` otherwise. It decides at each start and logs the value.
`tests/easymesh-agent/dpp_onboarding.py` covers the five cases.

## Install and remove

- `preinst` refuses a `/lib/wifi/multiap` that is not from this package.
- `postinst` enables the init script; the service starts only once `easymesh_agent.main.enabled` is 1. Turn the
  stock EasyMesh (multiap) off first.
- `prerm` stops and disables it; `postrm` removes the run directory. On an upgrade the boot link stays as it was
  and `postinst` starts the stack again if it was running (run on a DJA0230, 13 December 2026).

## Licences

The daemons are BSD-3-Clause (IOPSYS), with the woziwrt patch layer and our patches under the same licence. They
link libeasy, libwifiutils, libdpp, libnl, uci and libubus (LGPL-2.1), libubox (ISC and BSD), json-c (MIT),
OpenSSL 1.1.1zj-jz1 and musl statically. `scripts/licence-notices.py` writes each notice and licence text into
`/usr/share/licenses/easymesh-agent/`. The pinned sources and `scripts/build-easymesh.py` rebuild and relink the
daemons; `scripts/fetch-sources.py` fetches the inputs (GitHub first where it holds them).
