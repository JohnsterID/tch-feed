# EasyMesh (experimental): install, configure, roll back

[tch-feed](../README.md): supported firmware, the keyring and the package list.

`easymesh-agent` runs the IOPSYS EasyMesh stack on a 20.3.c router (MR21.1 or MR22.1), alongside the stock wireless
rather than in place of it: `ieee1905d`, `mapagent` and, by default, `mapcontroller`, built from IOPSYS's public sources with
the patches in `easymesh/patches` (`scripts/build-easymesh.py`). They talk over a private `ubusd`. `wifimngr-tch`
serves them the wifimngr API from the stock hostapd. Configuration that the controller sends (M2) is applied through
Transformer, as the GUI applies it, so the stock wireless configuration stays the one source of truth.

What has been run: a DJA0231 (MR21.1 and MR22.1) as controller and agent in one router, covering install, upgrade,
onboarding, a new SSID from the controller, steering requests and blocking of a client, scans, the boot path and
removal; a DJA0230 (MR21.1), installed with opkg, with both radios onboarded, a client steered between them, and
removed again (13 December 2026); and the two together over Ethernet (13 December 2026): the DJA0230 as controller and
agent, the DJA0231 as agent, whose M2 was received, checked against its configuration and reported, but not applied
(its own network stayed as it was). A Wi-Fi backhaul between two routers has not been run. `wifimngr-tch`'s install
gate refuses other boards, a hostapd other than the MR21.1 and MR22.1 builds and dongle firmware it hasn't been run
with. The same check runs before every start: when `wifimngr-tch` is already installed, an upgrade over unknown
firmware installs with a warning, and the stack doesn't start until the firmware is one the gate knows.

1. **Turn the stock EasyMesh off** in the GUI (`multiap.agent.enabled` and `multiap.controller.enabled` 0). The
   init refuses to start while it, or the stock `wifi-conductor`, is enabled or running, and it warns while the
   stock band steering is on (both steer clients).
2. **Install**: `tch-opkg install easymesh-agent` (it pulls in `wifimngr-tch`). Nothing starts yet:
   `easymesh_agent.main.enabled` is 0.
3. **Configure** `/etc/config/easymesh_agent`:
   - `enabled '1'`;
   - `controller '1'` (default) runs the controller on this router;
   - `profile '2'` (default);
   - `ssid`/`key_file`: the credentials the controller hands out. Left empty, they are this router's own per band,
     so applying the controller's configuration changes nothing here.
   - `debug`, `logdir` for troubleshooting.

   Then run `/etc/init.d/easymesh-agent start`. The `bsta` options need a backhaul station that this feed does not
   ship.
4. **Check**: `logread | grep easymesh-agent` shows `started (controller 1, profile 2, AL …, DPP onboarding 0)` and
   each radio's capabilities. `ubus -s /var/run/easymesh-agent/ubus.sock call map.controller status` counts the
   onboarded agents (`num_nodes`).

DPP onboarding of Wi-Fi Enrollees needs an event tee in the stock hostapd, which this feed does not ship. So the
agent does not claim DPP onboarding to the controller (`DPP onboarding 0`).

Tunnelled ANQP (a client's ANQP query passed to the controller as a Tunneled message) works for clients without
PMF. A client with PMF sends the query as a protected frame (category 9). The stock 5 GHz dongle firmware
(4366c0 10.10.131.4201, the same file on the DJA0230 and the DJA0231) does not pass that frame to the router, so
neither the stock hostapd nor the agent sees it and the client gets no ANQP answer. On a DJA0231 with the 4366c0
10.10.131.116 firmware the frame is passed, answered and tunnelled (24 Nov 2026).

**Roll back**: set `enabled '0'` and run `/etc/init.d/easymesh-agent stop`, or
`tch-opkg remove easymesh-agent wifimngr-tch`. That removes the daemons, the scripts and the run directory.
`wifimngr-tch`'s `prerm` releases any client blocks and MBO settings it made. Wireless changes that the controller
applied through Transformer stay, as a GUI change would; with the default credentials there are none.

**Upgrades** restart a running stack and leave a stopped one stopped.
