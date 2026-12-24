# wl-sta-uplink

The service that turns `kmod-wl-sta` and `wpa-supplicant-wl` into a Wi-Fi backup uplink on the DJA0230's 2.4 GHz radio.
Scripts only (ours, GPL-3.0-or-later), nothing to build:

```sh
scripts/licence-notices.py write --dl DL --package wl-sta-uplink
scripts/ipkg-build.py packages/wl-sta-uplink out
```

The user's documentation is `docs/wifi-uplink.md` and
`/usr/share/doc/wl-sta-uplink/README` in the package.

- `/etc/init.d/wl-sta-uplink`: procd, `START=99`, one instance (`run.sh`) with `limits core=1`, because a core dump of
  any program reboots these routers. No reload trigger: `wl-sta-uplink apply` applies a changed configuration.
- `run.sh`, in this order: the checks (configuration, passphrase, the `wl.ko` hash, hostapd's station monitor, the
  uplink's subnet being new to the router, `wl_sta` not loaded by anything else), hostapd steady for 30 s, the module,
  its radiotap interface, the supplicant with `evsrc=dev bssid=`, `network.wlsta`. Then it supervises the link every
  5 s. A stop at any point runs the teardown in reverse, the `rmmod` last. The teardown touches only what this service's
  own markers in `/var/run/wl-sta-uplink` say it started.
- **Backoff:** every refusal and restart counts; the next start waits 60 s doubled per earlier failure, at most an hour.
  Only a link that stayed up for 10 minutes with an answered keepalive clears the count (or `apply`, or an upgrade): a
  link that joins and then dies would otherwise reload the module every few minutes.
- **Keepalive:** the access point can't reach the router by a broadcast ARP request, so the router pings the gateway
  every 20 s and the access point's entry stays fresh. Three missed pings start a patient check (10 pings, answers up
  to 30 s late), since a busy channel delays answers that much; only a link without any answer is restarted.
- **An access point that is gone** is searched for with the module loaded, told apart from a fault by the module's
  own log lines ("no BSS with the SSID").
- `uplink.sh` (`apply`, `remove`): `network.wlsta` with `force_link 0` (the stock netifd defaults a static interface to
  1, which would keep the address and the default route without a link), metric and `dns_metric` 20, in the `wan`
  zone. It writes differences only.
- `flows.sh`, from the hotplug hook: on these kernels a route change leaves learnt flows on their old interface, so at
  failback the flows through `wlsta0` are flushed and their conntrack entries deleted.
- `WLSU_*` environment variables override paths and times for the tests.
- `postinst` carries one old default forward: the pre-release versions before 2026.12.08 wrote `tx_rate '0'` into the
  configuration, and an upgrade from one of those turns exactly that value into `24`, once, and logs it.

`2026.12.15-1`: a `wpa_supplicant` that is already running on `wlsta0` counts only if it runs as the same user as the
script (root); a process of another account with that name no longer stops the start.

Test: `tests/wl-sta-uplink/run.py --rootfs ROOTFS`.
