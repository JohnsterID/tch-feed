# wifimngr-tch

The subset of the IOPSYS wifimngr ubus API that IOPSYS map-agent uses (`wifi.radio.<radio>`, `wifi.ap.<ifname>`,
`wifi.bsta.<if>` and the `wifi.sta`/`wifi.iface` events), served from the stock 20.3.c hostapd ubus API
(`wireless.*`), `wlctl` and the dongle event tee. All code is ours (`src/wifimngr-tch.c`, GPL-3.0-or-later); no
wifimngr source is used. `easymesh-agent` depends on it and runs its own instance on a private bus.

## Build

`scripts/build-easymesh.py build --dl DL --toolchain TOOLCHAIN --work WORK --install` compiles it after the EasyMesh
daemons, with one compile and link line (`WIFIMNGR_TCH` in the script), against the libubox (`7da66430`) and ubus
(`d35df8ad`) archives the same build makes from their pinned sources (client side, socket `/var/run/ubus.sock` as
stock): static, musl, `-Os -mcpu=cortex-a9 -mfloat-abi=soft`, stripped. The result is pinned:
`a6da2a2718db8489453264a9389fbe72bb19710886c343309d8fdff51d8d159b` (191,380 bytes, 0 compiler warnings). The source
uses no `__FILE__`, `__LINE__` or `__DATE__`, so a comment change leaves the binary as it is.

## Install gate (`preinst`, also `/usr/lib/wifimngr-tch/gate.sh`)

It maps the ubus API of two stock hostapd builds and the dongle event layouts of 20.3.c, so it refuses what has not
been run:
- a board other than the DJA0231 (VCNT-A) or the DJA0230 (VBNT-V), from `env.rip.board_mnemonic` (or
  `/proc/rip/0040`);
- a `/usr/sbin/hostapd` other than MR21.1's `f0f852aa…` and the DJA0231 MR22.1's `cafe082a…`. Both list the same ubus
  objects, methods and arguments. 2026.12.12-1 accepts the second, after a run on a DJA0231 (12 December 2026):
  onboarding, a new SSID from the controller, a BTM request with its answer, disconnect and timed block, station
  measurement, a radio scan of 25 channels, and the start at boot;
- dongle firmware other than the stock images (the same files in MR21.1 and MR22.1), or `dongle-sae-fw`'s `.116` images on the 4366c0 path: two
  builds (`be482454…`, `7be39000…`), each also as the ppr160 copy that `dongle-sae-fw`'s `ppr160` option binds
  (`f60d5104…`, `33ff4812…`; only the power-per-rate table differs). 2026.11.24-1 accepted the plain copies only,
  so it refused a router with `ppr160` on (found on a DJA0231 on 24 Nov 2026).

On a DJA0230 it prints a notice: the 2.4 GHz BCM4360 (`wl.ko`) gives association frames, BTM Responses and probe
requests only through an event tee on `/dev/wl_event`, which this feed does not ship. An image build
(`IPKG_INSTROOT`) checks the root's files and skips the board. `WIFIMNGR_TCH_GATE=off` in opkg's environment skips
the gate for a test on firmware not yet run, and says so.

The same file is the `preinst` and `/usr/lib/wifimngr-tch/gate.sh`, and its argument picks what a failed check does:
- `install` (opkg's fresh install): refuse. opkg installs nothing, and `easymesh-agent` in the same call isn't
  installed either.
- `upgrade`: warn and exit 0. When a preinst fails an upgrade, the stock 20.3.c opkg empties the installed
  package's file list (and, in the same call, `easymesh-agent`'s), marks it `deinstall` and keeps its files. A later
  removal then leaves them behind, and `easymesh-agent`'s own preinst refuses the next install over its unowned
  `/lib/wifi/multiap`. 2026.11.24-1 refused upgrades and did this (24 Nov 2026, on a DJA0231 and with the stock opkg
  offline).
- `check`: report and exit 1. The `wifimngr-tch` init script and `easymesh-agent`'s run it before every start, so the
  shim still doesn't start on firmware the gate doesn't know, including firmware changed after the install.
  `WIFIMNGR_TCH_GATE=off` in the start command's environment skips it for that one start: a reboot, or procd's reload
  after `uci commit easymesh_agent`, runs the check again and stops the stack.

`easymesh-agent` 2026.11.24-3 and `wifimngr-tch` 2026.11.24-2 are the first published versions, and the agent needs
this `wifimngr-tch` (`Depends: wifimngr-tch (>= 2026.11.24-2)`). From `easymesh-agent` 2026.11.30-1 the agent needs `wifimngr-tch` 2026.11.30-1 (`Depends: wifimngr-tch (>= 2026.11.30-1)`), so that an agent upgrade also brings the `set_qos_map` driver check; from `easymesh-agent` 2026.12.10-1 it needs `wifimngr-tch` 2026.12.10-1 (`Depends: wifimngr-tch (>= 2026.12.10-1)`), for the bSTA state at attach. An `easymesh-agent` before 2026.11.24-3 (never
published) has no start check, so with one installed an upgrade of `wifimngr-tch` alone over unknown firmware would let
the old agent start the shim; upgrade both together. `opkg install --force-reinstall` over unknown firmware removes
the package first, then the preinst sees `install` and refuses: `wifimngr-tch` ends up removed, with no files left and
a consistent database (stock opkg, offline), and `easymesh-agent` won't start without it.

## Runtime

- `block_sta` keeps its own runtime block list on hostapd's dynamic ACL deny list, never the user's wireless ACL;
  entries expire. `mbo_disallow_assoc` writes the firmware's per-BSS MBO attribute only on a change and never clears
  the firmware's own full-BSS reason. Both are released at exit, at the next start after a crash and by `prerm`
  (`wifimngr-tch -C`), from the state in `/var/run/wifimngr-tch`.
- `/etc/init.d/wifimngr-tch` (system bus, procd) is installed disabled.

## Design and API mapping

`wifimngr-tch` stands in for IOPSYS `wifimngr` under IOPSYS `ieee1905d` + `mapagent` on a 20.3.c router. It serves only
what map-agent calls, translated onto the stock Technicolor hostapd ubus API (`wireless.*`, hostapd `f0f852aa…`),
`wlctl` and, where a dongle event tee runs in the stock hostapd, its event copies. The event tee is not in this feed:
without one, the rows whose stock source is the tee send nothing. It is our own code (GPL-3.0-or-later): it matches the
ubus API that map-agent consumes and copies nothing from wifimngr (GPL-2.0-only) or libwifi (LGPL-2.1). Every method
map-agent calls that is not mapped answers `UBUS_STATUS_NOT_SUPPORTED`, so map-agent sees a defined error, not a missing
method.

Labels: **O** observed (source line, disassembly, or a test); **I** inference; **U** unknown. "done" in the tables
means implemented and tested offline (a row that also ran on a DJA0231 says so); the dates are when that
happened. Building and the install gate are above.

### Language: static C, not Lua (O)

The first plan was Lua on the stock `ubus.so`/`uloop.so`. A test in `tests/wifimngr-tch/run.py` settles it against Lua:

- map-agent reads every reply with `blobmsg_parse`, and libubox drops a field whose blob type differs from the
  policy (`blobmsg.c:174`, libubox 2020-02-27). map-agent's policies use **INT64** for every counter (AP, station,
  radio statistics, `in_network`, channel diagnostics) and **INT8** for `rx_streams`/`tx_streams`.
- The stock libubus-lua encodes every Lua number as **INT32** (`lua_tointeger` then `blobmsg_add_field` type 5;
  disassembly of stock `ubus.so` at `0x2414`) and booleans as INT8 0/1. Nothing emits INT64. The test's
  `lua.typedemo` object shows it: `6000000000` arrives as int32 `0`, `streams = 3` as int32.
- A Lua shim would therefore deliver no traffic counters, no association time and no stream counts to map-agent:
  AP Metrics, Associated STA Traffic Stats and the radio capability TLVs would carry zeros.

So: **static C**, musl, soft-float cortex-a9, against libubox 2020-02-27 and libubus 2020-01-05 (the stock client
protocol). The stripped binary is 101 KB. The ARM build talks to the stock `ubusd` (O, test under qemu-arm over the
stock rootfs). It links nothing from the stock image.

### Object naming

- Radios are named after their primary interface, `wl0` and `wl1` (IOPSYS Broadcom style). Stock keys are
  `radio_2G` and `radio_5G`; the link is `wireless.ssid <if>.radio`. The radio MAC is the primary BSS's
  `mac_address` (I).
- One `wifi.ap.<ifname>` per `wireless.accesspoint` entry (`apN.ssid` → `wlX[_Y]`): `wl0`, `wl0_1`, `wl1`, `wl1_1`,
  `wl1_2`. map-agent's name template (UCI `netdev`/`ifprefix`; default `wl%.` with `brcm_setup`, else `wlan%_`;
  `config_calc_ifname`) names only the BSSes it adds itself; those are served as aliases (below).
- `wifi.bsta.<if>` only for a station named with `-b IF[:DIR]` (a `wpa_supplicant -Dwl` control socket): the stock
  radios have no station interface, and this feed ships no such station.
- **Aliases (`-A FILE`, 2026.11.20-1):** map-agent names a BSS it adds for a new controller credential `<radio>.<n>`
  (`wl1.1`; its platform script would create a netdev of that name). Homeware's BSSes are fixed, so easymesh-agent's
  apply picks the Homeware BSS for it by role (the radio's one switched-on backhaul BSS, not the index: Homeware's
  `wl1_1` is the guest BSS in the stock layout, `wl1_2` the backhaul) and writes `AGENT HOMEWARE` lines to
  `$RUN/ifalias`. The shim serves that BSS a second time as `wifi.ap.<AGENT>` (same methods and state) and names it
  `AGENT` in its `wifi.sta`/`wifi.iface` events (station `connected`/`disconnected` keep the Homeware name: map-agent
  finds those by `data.bssid`, and ieee1905d, their other reader, takes the name as a netdev) and in that object's
  `status`; a new alias is announced with `wifi.radio` `ap-updated` (map-agent re-reads its APs; without it the BSS
  stayed `enabled false` and out of the AP Operational BSS TLV), and an MBO disallow set through an alias is released
  when the alias goes. Only `<radio>.<n>` names of the BSS's own radio, one per BSS; never a Homeware name. The file is
  checked every second (`WIFIMNGR_TCH_ALIAS_POLL_MS`), read again on a change, and read at start, so a respawned shim
  serves the alias at once. Stock `wireless.*` calls, `wl` calls and the state files keep the Homeware name. Without it,
  the agent's calls on its own backhaul BSS (status, stations, metrics, `mbo_disallow_assoc` for Client Association
  Control) found no object.

### Method mapping (map-agent 055ca033 → stock)

Sources: the method list is every `ubus_invoke` in map-agent `src/wifi_ubus.c` and the `ubus_call_object*` calls
in `agent.c`/`backhaul.c`; the stock side is the hostapd ubus table from disassembly (27 object types, 61 methods with
argument policies) and its reply builders. "done" as above.

#### `wifi.radio.<r>` (8 methods)

| map-agent call | Stock source | Status |
|---|---|---|
| `status` (required: `band`, `opclass`, `channel`, `macaddr`; `agent.c` `parse_radio`) | `wireless.radio get` (`band`, `channel`, `channel_width`, `country`, `allowed_channels`, `requested_channel`, `oper_state`, `max_phy_rate`, `standard`; reply builder `the function at 0x7e8c0`, O) + `wireless.radio.acs.channel_stats get` (`noise`) + `wireless.radio.stats get` + `wireless.ssid get` (MAC) + `wl txchain/rxchain`. `opclass` computed (Annex E). `vendor_id` from `wlctl revinfo` (`0x14e4`); `ap_akms`/`sta_akms`/`ap_ciphers` from the `-K` capability file (26 Oct; map-agent puts `ap_akms` in the AKM TLV's backhaul list and `sta_akms` in its fronthaul list). `ap_caps` (HT/VHT capability bytes): not yet | done (HT/VHT caps U) |
| `stats` | `wireless.radio.stats get` (`tx_errors`→`tx_error_packets`, `tx_discards`→`tx_dropped_packets`, …) + `diagnostics` (cumulative int64 µs airtime counters integrated from the `wlctl chanim_stats` percentages, else stock `channel_stats`; map-agent's Radio Metrics and AP Metrics utilisation) + `noise` (chanim `knoise`, else stock) | done |
| `scanresults` (all 7 fields required) | `wireless.radio.bsslist get`: `{radio: {bssid: {ssid, channel, chan_descr, rssi, sec, cap}}}` (reply builder `the function at 0x80494`, O). Stock `channel` is the centre channel; the control channel and width come from `chan_descr` (`<control>[/<width>]`, O on a DJA0231, 11 Oct); no load element → `load_stas`/`load_utilization` 0 | done |
| `channels_info` | `allowed_channels` + `wireless.radio.acs.channel_stats get` (`medium_available`, `txtime`, `rx_inside_bss`, `rx_outside_bss`, `glitch`, `noise`, `measurement_interval`; `the function at 0x802fc`, O) for the operating channel; other channels: `noise` from `wlctl chanim_stats all` (20 MHz rows of the last scan). Units U | partial |
| `opclass_preferences` (required `opclass`, `bandwidth`, `txpower`, `channels`; per channel `channel`, `score`, `dfs`; map-agent's lookup needs `ctrl_channels`) | computed from `allowed_channels` and the current width, IEEE Annex E layout (128/129 list centre channels; every channel has `ctrl_channels`); DFS state from `wireless.radio.dfs get` (`available_channel`, `usable_channel`, `unusable_channel`, `closed_channel`; `the function at 0x7f348`, O) | done (scores flat) |
| `scan_ex` | `wlctl scan -c` (one channel per request, 10.5 s apart, passive 20 ms off-channel on a DFS home; one request elsewhere) and `wlctl scanresults` (17 Oct); rejected channels are tracked per channel (8 Nov) | done |
| `start_cac` / `stop_cac` | none: no hostapd method; `wl` `dfs_ap_move`/`bgdfs` exist in the dongle (write, U) | missing |

#### `wifi.ap.<if>` (29 methods)

| map-agent call | Stock source | Status |
|---|---|---|
| `status` (required `channel`, `bssid`, `ssid`, `utilization`, `num_stations`, `enabled`, `max_stations`) | `wireless.ssid get` + `wireless.accesspoint get` (`public`→`hidden`, `max_assoc`, states) + `wireless.accesspoint.security get` (`mode`→`encryption`) + station count + radio channel/width; `utilization` = (100 − `medium_available`) × 255 / 100 (I) | done |
| `stats` (21 INT64 counters) | `wireless.ssid.stats get` (retry/ack/aggregate counters absent → 0) | done |
| `stations` {`sta`} (required `macaddr`, `bssid`, `channel`, `rssi`/`rssi_avg`; `tx/rx_rate_latest` need all six of rate, mcs, bandwidth, sgi, nss, phy: from `sta_info` (v8 ratespecs on `.116`, `WLC_GET_VAR`), else the stock phy rate with the rest 0) | `wireless.accesspoint.station get {name}`: `{apN: {mac: {state, rssi, last_rssi, av_rssi, tx/rx_bytes, tx/rx_packets, tx/rx_phy_rate (kbps, I), assoc_time, tx_noack_failures, rx_sec_failures}}}` (names: hostapd strings, O; layout: stock Lua helpers, O); only `state` containing `Associated` | done |
| `assoclist` | same, MAC list | done |
| `blocked_stas` | the shim's own runtime list (never the user's ACL entries; map-agent unblocks any listed MAC it doesn't hold) | done |
| `disconnect` {sta, reason} | `wireless.accesspoint.station deauth {name, macaddr, reason}` (stock `map_legacy_sta_steer`) | done (write) |
| `request_btm` {sta, target_ap[{bssid, channel, …}], mode, disassoc_tmo, validity_int} | `wireless.accesspoint.station send_bss_transition_request {name, macaddr, validity_interval, abridged, disassoc_timer, target_bss_list[{bssid, channel}]}` (stock `map_btm_sta_steer`; request mode always 4, O). `abridged` = `mode` bit 1; timers passed through in beacon intervals (stock units U); `bssid_info`/`reg`/`phy` dropped (no stock field) | done (write) |
| `request_neighbor` {client, opclass, channel, bssid, mode, duration, reporting_detail, ssid, channel_report[]} (beacon report request) | `send_beacon_report_request {name, macaddr, mode, max_duration, ssid, report_detail, target_bss_list[{bssid, channel, rclass, ap_operating_class_list[{operating_class, channel_list[]}]}]}`. disassembly (hostapd `the function at 0x84994`, list parser `the function at 0x842b0`): `mode` only `active` (default) or `passive`, anything else is refused; `max_duration` default 100, `timeout` default 5000; each target needs `bssid` and `channel`. No `bssid` → wildcard. `request_element` has no stock field (dropped). Report → event `…station.beacon_report` (mapped: see the `bcn-report` row) | done (write + report; on a DJA0231, 11 Oct 2026) |
| `block_sta` {client, block, band, validity} | `wireless.accesspoint.acl deny/delete {name, macaddr}` (stock `map_apply_acl`). disassembly (hostapd f0f852aa, 25 Oct): deny/delete set and clear only the *dynamic* bit of an ACL entry; the user's static `acl_deny_list` is never changed, dynamic entries are never written to UCI and work in the default `unlock` mode. A MAC already on `deny_list`/`dynamic_deny_list` (`acl get`) is listed, not sent. Own state file `/var/run/wifimngr-tch/blocks`; release on unblock, expiry (`validity` or the 24 h ceiling), SIGTERM, the next start after a crash and `-C` (prerm) | done |
| `monitor_add` / `monitor_del` / `monitor_get` {sta} | `wireless.radio.monitor.station add {name, macaddr}` (never a channel: an off-channel chanspec makes the dongle hop outside the DFS scan gates) / `delete` / `get` → `measurements {<mac>: {age, rssi, channel, channel_width, event}}`; stock is one-shot (first RSSI → `completed`, none in 4.5 s → `timeout`, disassembly `the function at 0x725fc`). `monitor_get` answers `{sta: {macaddr, seen, rssi_avg, rssi[4]}}` only for a `completed` measurement since the first add, else NO_DATA; radio with `monitor_unassoc_station_state` off → NOT_SUPPORTED. On-channel only (map-agent's API has no channel). | done (offline 25 Oct 2026) |
| `add_neighbor` / `del_neighbor` / `list_neighbor` | no hostapd method. `wl rrm_nbr_add_nbr`/`rrm_nbr_list` in `wl.ko` (O, disassembly); dongle U. A shim-local list for `list_neighbor` first | partial (todo) |
| `add_vendor_ie` / `del_vendor_ie` {mgmt, oui, data} | `wlctl -i <if> add_ie 15 <3 + data bytes> <oui> <hex>` / `del_ie` (pktflag 15 and `mgmt` ignored, as IOPSYS libwifi's Broadcom module `bcmwl_iface_add_vendor_ie`); at most 4 IEs of ≤ 64 bytes per BSS; a repeat add sends nothing; del without data deletes the held IEs of that OUI. The firmware keeps them per bsscfg; survival across a stock `hostapd reload` is U, so held IEs are checked with `wlctl list_ie` every 30 s and added again when gone (logged). The DPP CCE is OUI `50:6f:9a`, data `1e` | done (offline 26 Oct 2026) |
| `chan_switch` | `wireless.radio.acs forced_acs_channel {name, channel, …}` (no CSA; BSS restarts) | partial (todo) |
| `up` / `down` | UCI `wireless.<if>.state` + `hostapd reload` through Transformer, as the stock helpers do | todo (write) |
| `dump_beacon` | `wl -i <if> beacon_info` (read-only iovar; libwifi `bcm.c` uses it) | todo |
| `subscribe_frame` / `unsubscribe_frame` | none (frames come from the event tee whether subscribed or not) | not supported |
| `send_action` {dst, freq, wait, frame} | `wlctl -i <if> actframe <dst> <hex> [<channel> <dwell ≤ 1000>]` (checked on a DJA0231, 17 Oct). map-agent's Proxy sends without `freq` (on-channel) | done |
| `set_qos_map` {set: [octets]} / `send_qos_map_conf` {sta} | none on stock (the hostapd `qos_map_set` path loses the length in its config merge, O). The shim sets dhd's per-BSS DSCP→UP table itself (`bsscfg:dhd_ie`, the buffer a `dhd_ie` test sent on a DJA0231; refused unless `wl_set_up_table` accepts it; pending until the netdev exists, set again when it is re-created) and sends QoS Map Configure (`wlctl actframe <sta> 01046e<len><map>`) to authorized STAs that advertised QoS Map or whose request wasn't seen, on a change and after each association; `-Q` turns both off. Only a dhd interface gets either: before the `dhd_ie` SET the netdev is asked DHD_GET_MAGIC (cmd 0 with the dhd magic in `ioc.driver`, a read on both drivers: dhd answers `0x444944`, `wl.ko` ignores the field and answers `WLC_GET_MAGIC`), and an interface that does not answer as dhd (the DJA0230's 2.4 GHz `wl.ko` radio, where the same buffer is `WLC_DOWN` and takes the radio down; since 2026.11.30-1) gets `NOT_SUPPORTED` and keeps no map | done (offline 27 Oct 2026; the `wl.ko` refusal offline 30 Nov 2026) |
| `mbo_disallow_assoc` {reason} | `wlctl -i <bss> mbo ap_assoc_disallowed [N]` (per BSS; 5 GHz only, the 2.4 GHz radio answers "Unsupported" → NOT_SUPPORTED). The `.116` firmware sets reason 2 itself at `bss_maxassoc` and clears only that one; a written reason survives departures (DJA0231, 6 Nov 2026). Written only on a change; owned values are cleared on reason 0, at exit, by the next start after a crash and by `-C` (state file `/var/run/wifimngr-tch/mbo`); the firmware's own 2 is never cleared | done (2026.11.06-2) |
| `dpp_listen` / `dpp_stop_listen` | map-agent calls these on `wifi.bsta.<if>` only (see below) | not supported on APs |

#### Others

| map-agent call | Stock source | Status |
|---|---|---|
| `wifi.bsta.<if>` `status`, `4addr`, `disconnect`; events `scan-started`, `scan-failed`, `connected` {macaddr, freq}, `disconnected` {macaddr} | a `wpa_supplicant -Dwl` control socket (`-b IF[:DIR]`; this feed ships no such station). The shim attaches to a new supplicant at its next try (every 5 s after the old one's TERMINATING), so a join that finished before that (1 s after a start is common) was never reported, and map-agent ran `set_uplink` only at its own periodic bSTA status check (about a minute later). **Since 2026.12.10-1** it reads STATUS after each ATTACH: `connected` (BSSID, frequency) when the supplicant is already COMPLETED; `disconnected` (with the reported BSSID, if there was one) when the last report said connected and the supplicant is neither COMPLETED nor in a key handshake (a rekey on a working link). A CONNECTED between the ATTACH and the STATUS reaches map-agent twice; its connect path repeats harmlessly. A STATUS without an answer is tried again at the next liveness tick. While attached it sends PING every 10 s (`WIFIMNGR_TCH_BSTA_PING_MS`) on the attached socket: a supplicant that ended without TERMINATING (SIGKILL) left that socket silently dead, and a refused send now makes the shim attach again. A supplicant that dropped this monitor but still answers is not detected | done |
| `wifi.bsta.<if>` `send_action` {dst, freq, wait, frame} (map-agent's DPP Enrollee: the chirp and its replies) | `wlctl -i <bsta> actframe <dst> <hex> <channel> <dwell>`: channel = `freq`'s, else the radio's home channel; dwell = min(`wait`, 20 ms) (`WIFIMNGR_TCH_AF_DWELL_MS`); a channel on the other band refused; off the home channel refused while the 5 GHz DFS mover is busy and counted as an off-channel scan for the CAC gap. On a STA bsscfg the dongle sends through its scan engine, so its DFS-home gate applies (disassembly). **Since 2026.10.30-1** (off with `-P`): map-agent's Enrollee sends its Auth Response, GAS request and Configuration Result to ff:ff:ff:ff:ff:ff (libdpp's responder peer has the broadcast address), so a broadcast DPP frame other than a Presence/Reconfiguration Announcement, or a GAS Initial/Comeback Request, goes to the exchange's peer (the sender of the last Enrollee-bound frame reported for the bSTA, within 5 s, `WIFIMNGR_TCH_DPP_PEND_MS`); a unicast DPP frame or GAS request for the home channel goes out as `bsscfg:actframe` on the radio's primary AP (bsscfg 0, channel 0, dwell 0, wildcard BSSID, packet id `0x5b……`) while the bSTA isn't associated and has that AP's address (sysfs), so BGDFS can't refuse it; its event 60 on that AP is logged by packet id (hostapd's own ids ignored). Address mismatch or an iovar failure: the STA path. The chirp stays broadcast on the STA path; testing-only `WIFIMNGR_TCH_CHIRP_DA=MAC` sends it unicast instead. `WIFIMNGR_TCH_AF_LOG=FILE` logs the iovar buffer instead (tests) | done (offline 26 Oct 2026; Enrollee path offline 30 Oct 2026) |
| `wifi.bsta.<if>` `dpp_listen` {freq} / `dpp_stop_listen` | home channel: OK (frames to the STA arrive as event 75); another channel: NOT_SUPPORTED and logged (the radio stays with its APs; only the dwell after a send there listens). Since 2026.10.30-1 listening no longer decides where frames go (see `wifi.sta` `action`) | done (offline 26 Oct 2026) |
| `wifi.wps` `start` | `wireless.accesspoint.wps enrollee_pbc {name, event}` | todo |
| `wifi.apmld.*`, `wifi.bstamld.*` | MLO only (EasyMesh ≥ 6), no Wi-Fi 7 radio | out of scope |

Total: 42 methods (8 radio, 29 AP, 4 bSTA, 1 WPS). Each row's Status column is its current state.

### Event mapping (map-agent `agent_ubus_events.c`, handlers subscribed to `wifi.*`)

| map-agent event (`event` value) | Stock source | Status |
|---|---|---|
| `wifi.sta` `connected` / `disconnected` | `wireless.accesspoint.station` `{ap_name, macaddr, state}`; `Associated` → connected, `Disconnected` → disconnected (stock sends `StateChanged`, `Authorized`, `Associated` for one join; hostmanager and the 2019 platform use `Associated`, O) | done |
| `wifi.sta` `btm-resp` | `wireless.accesspoint.station.btm_report` `{ap_name, macaddr, response_code INT32, target_mac, body}` (disassembly 0x7C7A4); `status` goes out as a decimal STRING (map-agent's policy; an int was dropped until 25 Oct) | done |
| `wifi.iface` `frame-rx` {action: Radio Measurement Report} (what map-agent builds the Beacon Metrics Response from; its `wifi.sta` `bcn-report` only sets a capability flag) | `wireless.accesspoint.station.beacon_report` `{event: response\|timeout, ap_name, macaddr, [bssid, channel, rcpi, rsni,] body}`, one event per reported BSS, then one with an empty body (disassembly hostapd `the function at 0x7c618`). `body` is the hex of one complete Measurement Report element (EID 0x27). The shim collects a request's elements per STA and sends one synthesized action frame (addr2 = STA, category 5, action 1, the first element's token) on the empty-body event, on `timeout`, or 2 s after the last element | done (DJA0231: 8 reports → one 307-byte frame, 11 Oct 2026) |
| `wifi.sta` `assoc`, `reassoc` `{macaddr, raw, bssid, assoc\|reassoc}` | dongle events 8/10/186 from the event tee (slot 1): elements found by the AP's SSID element at 0, 4 or 10 (event 186 is the whole frame, disassembly: elements at 28/34); `raw` = cap info + listen interval (synthesized for elements-only data) + elements, as map-controller reads it; the `assoc`/`reassoc` key is the whole frame for map-agent's Tunneled message (types 0/1): event 186's bytes, else a written header (A1 = A3 = BSSID, A2 = STA) + fixed fields (+ current AP, zeros when absent) + elements; not sent over 1400 bytes (map-agent's Tunneled TLV copy has no bound check). One event per association: once a radio has posted 186 (`.116`), its 8/10 wait 300 ms for the 186 of the same STA, which replaces them (the station's own cap info and a reassociation's Current AP; 2026.10.27-3). A BSS another daemon runs with its own SSID (a sidecar hostapd) is matched by the driver's SSID and reported with the driver's BSSID (`wlctl ssid`/`bssid`, cached 5 s) | done (offline 26 Oct 2026: 2026.10.26-3; hold and driver SSID 27 Oct: 2026.10.27-3) |
| `wifi.sta` `deauth` `{macaddr, reason, bssid}` | dongle events 5/6/11/12 from the tee, reason = the event's 802.11 reason code (11 isn't in stock hostapd's event mask, disassembly); a held association of the STA goes out first; the driver's BSSID on a BSS found running another SSID | done (offline) |
| `wifi.sta` `disconnected` `reason` (Client Disassociation Stats) | the tee's deauth/disassoc reason for that STA and AP within 10 s, put on the next stock `Disconnected` (station tracking); else none (map-agent: 1) | done (offline 26 Oct 2026) |
| `wifi.sta` `assoc-failure` `{macaddr, status}` (Failed Connection) | dongle event 23 (prune) on an AP: privacy mismatch / unsupported auth algorithm (disassembly); status as IOPSYS libwifi maps prune reasons (3/4 → 12, 16 → 17, 10 → 18, else 1). Stock hostapd's mask lacks 23, and other refusals post no event (disassembly), so on stock the Failed Connection comes from `deauth` with a handshake reason | done (offline; source U on the device) |
| `wifi.iface` `action` `{action}` (Tunneled types 2/3/4) | tee event 75: BTM Query (10/6), WNM Notification Request (10/26), ANQP GAS Initial Request (4/10, advertisement protocol 0) with a written header (FC 0xD0, A1 = A3 = BSSID, A2 = sender); ANQP needs our map-agent patch (`check_protocol` TODO upstream; easymesh/patches/iopsys/08). 10/s, burst 20 (`WIFIMNGR_TCH_REPORT_RATE`, shared with `assoc-failure`) | done (offline 26 Oct 2026) |
| `wifi.sta` `wds-station-added/removed` | `wireless.wds get` (poll) | todo |
| `wifi.iface` `frame-rx` (other than beacon reports) | the stock hostapd's event tee: `dhd_event_tee.so` fan-out slot `/var/run/dhd_event.tee.1` (`-t PATH\|none`), event 75 (`WLC_E_ACTION_FRAME_RX`): wl_event_msg_t + 16-byte rx header + body from the category octet; sent with the beacon-report header (addr2 = sender); `wl0.1`-style names mapped to `wl0_1`; category 5 left to the beacon-report path | done offline (18 Oct 2026: run.py check, fuzz regress, 60 s libFuzzer); needs an event tee with a fan-out slot in the stock hostapd (not in this feed). On a DJA0230 the BCM4360 `wl.ko` radio (`wl0`) posts to `/dev/wl_event` instead; an event tee (not in this feed) copies those to `/var/run/wl_event.tee.1` (`-T PATH\|none`), read by the same dispatcher (same framing and rx header, disassembly of `wl.ko`). |
| `wifi.sta` `action` {macaddr, raw} (map-agent's `dpp_sta_event_handler`: DPP Public Action and GAS by frame type to the bSTA or AP named by `ifname`) | tee event 75, category 4 frames that are DPP (`04 09 50 6f 9a 1a`) or GAS Initial Request/Response or Comeback Response with the DPP advertisement protocol; `raw` = the body from the category; also `frame-rx` for AP interfaces as before. Frames for the STA bsscfg (`-b` ifname) are DPP only. An Enrollee-bound frame (Auth Request/Confirm, Peer Discovery Response, GAS Initial/Comeback Response) that arrives on an AP of the bSTA's radio is reported for the bSTA (no `frame-rx`) only while an exchange is pending: a bSTA DPP/GAS-request send within 5 s, and then from its destination (DPP and GAS responses), or after a broadcast send from anyone (DPP only); and only if that AP has the bSTA's address (the -Dwl backend's `wl_sib_take`). Taken frames are logged; the rest stays on the AP. map-agent drops an Auth Request/Confirm reported for an AP (`dpp_enrollee_rx_handler` finds no bSTA of that name) and relays none of them | done (offline 26 Oct 2026; sibling rule 30 Oct 2026) |
| `wifi.sta` `probe-req` `{macaddr, rssi}` | event 137 on the tee (in stock hostapd's mask; event 44 isn't): whole frame after a 16-byte rx header with the RSSI as a big-endian int32 at +4 (disassembly), posted on the radio's primary BSS; one per STA and radio per 1000 ms (`WIFIMNGR_TCH_PROBE_STA_MS`), 10/s burst 10 (`WIFIMNGR_TCH_PROBE_RATE`, 0 = off). map-agent reads it only with `EASYMESH_VENDOR_EXT` (not our build) | done (offline 26 Oct 2026) |
| `wifi.iface` `ap-enabled`, `ap-disabled`, `ap-updated`, `bss-up` | `wireless.ssid` / `wireless.radio` events (payload U) or poll `oper_state` | todo |
| `wifi.radio` `ap-chan-change`, `csa-finished`, `ap-csa-finished` | `wireless.radio` event or poll `channel`/`channel_width` | todo |
| `wifi.radio` `radar`, `cac-start`, `cac-end` | `wireless.radio.dfs get` (poll; event U) | todo |
| `wifi.radio` `scan_finished`, `scan_aborted`, `survey` | at the end of `scan_ex`: `survey` for the home channel (`chanim_stats`, else `acs.channel_stats`) and for each accepted off-channel (`chanim_stats all`: noise, obss + nocat + nopkt); `scan_finished` with `not_scanned` (rejected channels; 8 Nov); `scan_aborted` when every request was rejected or the mover got busy | done |
| `wifi.bsta` *, `wps_credentials`, `wifi.mld` | none (no bSTA, no MLO) | out of scope |

## Not covered

- Boards other than the two above.
- On a DJA0230, the 2.4 GHz events that need the event tee.
