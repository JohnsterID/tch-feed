# WPA2/WPA3 Wi-Fi uplink on the DJA0230's 2.4 GHz radio

[tch-feed](../README.md): supported firmware, the keyring and the package list.

`wl-sta-uplink` lets a DJA0230 join another access point (the "uplink AP") from its 2.4 GHz radio while that radio
keeps serving your own Wi-Fi network, and uses the link as a backup internet uplink behind the wired WAN. The stock
2.4 GHz driver was built for access points only and can't do this. `kmod-wl-sta` adds the missing client side in
memory, without changing the driver file. `wpa-supplicant-wl` does the WPA2 and WPA3 key exchange.

**What has been run.** One DJA0230 (MR21.1) ran the service with earlier builds of the module for about 11 hours in
all: WPA2-PSK and WPA3-SAE joins, key changes, loads beside a busy client of the router's own network, the uplink AP
off and back, a channel change, a wired-WAN outage and a reboot. **The packages in this feed ran there on 12 December
2026 for about half an hour**: a WPA2-PSK uplink with 11 Mbit/s up and 13 Mbit/s down, the access point away for 25 seconds during
an upload, WPA3-SAE with two rejoins, and removal without a trace. On 14 December 2026 they joined a phone's hotspot
(2.4 GHz, "WPA2 or WPA3", joined with SAE): about 10 Mbit/s each way, and with the wired WAN down the LAN stayed online
through it, DNS included. The long holds and the reboot ran on the older builds only. It is one router: have another way into yours (Ethernet) for the first start.

**Limits.**
- Firmware and router: a DJA0230 on 20.3.c MR21.1 only. The package refuses another kernel and any 2.4 GHz driver file
  (`wl.ko`) but the one it is matched to. A DJA0231 on MR21.1 has the same file, so the packages install there, but its
  radios use another driver and the module refuses to start on them.
- Group-addressed frames from the uplink AP (broadcast and multicast: ARP requests, DHCP broadcasts, IPv6 router
  advertisements and neighbour discovery) are not received while the 2.4 GHz radio also serves your own Wi-Fi network,
  because the radio decrypts them with your network's group key. Unicast traffic in both directions works. The module
  never reads your network's keys.
- So the uplink needs **static addressing**: an IPv4 address, gateway and DNS server that you set by hand, outside the
  uplink AP's DHCP pool (or reserved there). No DHCP and no IPv6 on the uplink.
  A phone's hotspot can use another network after it was switched off and on (seen on one phone): the addresses must
  then be set again.
- One radio, one channel: the uplink AP must be on the channel your own 2.4 GHz network uses. Set a fixed 2.4 GHz
  channel on the router and put the uplink AP on it. With automatic channels the link stays down until they match.
- WPA2-PSK or WPA3-SAE, with AES (CCMP) only: an uplink AP in mixed WPA/WPA2 or TKIP mode is not joined. No open, OWE
  or enterprise networks. WPA2 was run with protected management frames (PMF) on; an AP with PMF off has not been tried.
- Speed: a backup, not a main line. With the uplink AP close by on a quiet channel 11.5 Mbit/s up and 12.7 Mbit/s down;
  beside a busy client of your own network 0.3 to 1.2 Mbit/s, and it takes airtime from that client.

**Before you start.** 20.3.c MR21.1 on a DJA0230 and the [keyring](../README.md#the-keyring-once). Note the uplink AP's BSSID, its
channel and the addresses of its network, which must not overlap your LAN or the wired WAN. The stock setting
`wireless.radio_2G.monitor_unassoc_station_state` must be 1 (it is unless you changed it).

1. **Install**: `tch-opkg install wl-sta-uplink` (it pulls in `kmod-wl-sta` and `wpa-supplicant-wl`). Nothing is loaded
   or enabled.
2. **Fix the 2.4 GHz channel** in the GUI to the uplink AP's channel.
3. **Configure** (the addresses are examples):

   ```sh
   uci set wl-sta-uplink.main.ssid='Uplink AP'
   uci set wl-sta-uplink.main.bssid='aa:bb:cc:dd:ee:ff'
   uci set wl-sta-uplink.main.ipaddr='192.0.2.10'
   uci set wl-sta-uplink.main.netmask='255.255.255.0'
   uci set wl-sta-uplink.main.gateway='192.0.2.1'
   uci set wl-sta-uplink.main.dns='192.0.2.1'
   uci set wl-sta-uplink.main.enabled='1'
   uci commit wl-sta-uplink
   (umask 077; printf 'Passphrase: '; IFS= read -r -s p; echo; printf '%s\n' "$p" > /etc/wl-sta-uplink/psk)
   ```

   For WPA3 also `uci set wl-sta-uplink.main.key_mgmt='SAE'` before the commit. The passphrase is typed at a prompt, so
   it stays out of the shell history.
4. **Apply**: `wl-sta-uplink apply` checks the settings, refuses with the reason what the service would refuse, adds
   `network.wlsta` (metric 20, after the wired WAN) to the `wan` zone, and enables and starts the service. Run it again
   after every change of `/etc/config/wl-sta-uplink`.
5. **Check**: after up to a minute or two `wl-sta-uplink status` shows the supplicant `COMPLETED`, `wlsta0` with carrier 1
   and your address, and no failures; `ping -I wlsta0 192.0.2.1` is answered. `ip route` shows a second default route
   through `wlsta0` with metric 20. If it doesn't start, `status` and `logread | grep wl-sta-uplink` give the reason.

The service pings the gateway every 20 s, so the uplink AP keeps the router's address. If the gateway doesn't
answer pings, set `keepalive_host` to an address there that does. A link that fails is restarted after a wait that
doubles from one minute to an hour; an uplink AP that is switched off is searched for and joined when it is back.
`/usr/share/doc/wl-sta-uplink/README` on the router describes every option and the behaviour.

**Roll back**: `wl-sta-uplink remove` stops the service, unloads the module and takes `network.wlsta` and its zone entry
out again. Then `tch-opkg remove wl-sta-uplink kmod-wl-sta wpa-supplicant-wl`, which also deletes the passphrase. opkg
keeps an edited `/etc/config/wl-sta-uplink`; delete it by hand.

**Upgrades**: an upgrade of `wl-sta-uplink` restarts the service. After one of `kmod-wl-sta` or `wpa-supplicant-wl` alone
the link keeps what it started with until `/etc/init.d/wl-sta-uplink restart`.
