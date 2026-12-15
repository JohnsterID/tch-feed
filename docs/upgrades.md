# dnsmasq, odhcpd, dropbear and OpenSSL upgrades: install, check, roll back

[tch-feed](../README.md): supported firmware, the keyring and the package list.

These packages leave the firmware's files alone: they bind-mount their files over the stock ones (`mount --bind`), so
unmounting, removing the package, or a reboot with it disabled brings the stock files back. None changes UCI
configuration. All refuse any firmware other than 20.3.c MR21.1 (DJA0230, DJA0231) and DJA0231 MR22.1: the kernel pin,
the stock package version (`dnsmasq-full 2.83-1`, `odhcpd 2020-03-14-6594c6b1-3`, `dropbear 2019.78-4`,
`libopenssl1.1 1.1.1g-2`) and the stock files' sha256.

**What has been run.** All four on a DJA0231 and on a DJA0230 with MR21.1: installed, rebooted, in use together, and
removed or, for odhcpd and dropbear on the DJA0230, left in use (14 December 2026). On a DJA0231 with MR22.1:
dnsmasq-upgrade and libopenssl1.1-upgrade (12 December 2026); **odhcpd-upgrade and dropbear-upgrade were only tested
offline against MR22.1's files**, so have another way into the router there when you install dropbear-upgrade.

**dnsmasq-upgrade** (dnsmasq 2.93):

- `tch-opkg install dnsmasq-upgrade` switches at once: it binds a small wrapper over `/usr/sbin/dnsmasq` and restarts
  dnsmasq (DNS and DHCP pause for about a second; leases are kept). From then on it is bound at boot (S18).
  A LAN device can no longer register itself as `wpad` in the router's DNS by sending a name such as `wpad.x`, which
  the stock dnsmasq allows; one that did so before the install keeps the name until its lease ends or the router
  reboots.
- The wrapper starts each dnsmasq instance with 2.93, with two exceptions. An instance whose configuration uses
  Technicolor's own additions (the GUI's "DNS rules" `dhcp.dnsrule`, TR-069 `Device.X_000E50_DNSRule`,
  `sticky_servers`, an interface with `dnsset`) or anything else 2.93 refuses keeps the stock 2.83. And only the first
  dnsmasq section (`main` on stock) keeps the `dnsmasq` ubus object; 2.93 refuses a second object of the same name,
  so without this the guest instance (and any instance tch-gui-unhide adds for another LAN) would not start. The
  other instances run without it also when they keep 2.83, so a stock guest can't take the object first.
- The install refuses a configuration with `dnsrule`, `sticky_servers` or `dnsset` (2.93 would do nothing there).
- `/etc/init.d/dnsmasq-upgrade state` shows what runs and why. A start is confirmed after 90 s once every instance
  runs, the ubus object is there and DNS answers on 127.0.0.1; if that hasn't happened 300 s later (6.5 minutes after
  the start, `confirm_after` + `confirm_window`), the stock dnsmasq is restarted. A reboot before the confirmation
  counts as a failed attempt. After the confirmation the check keeps watching: if procd stops respawning an instance
  (it gives up after repeated crashes; a dnsmasq crash doesn't reboot these routers, because the stock
  `reboot_exceptions` list dnsmasq), the stock dnsmasq is restarted and the attempt counts as failed. A reboot the
  firmware records as a crash or watchdog reboot within an hour of the bind (`soak`) also counts, whichever process
  crashed; only a boot that stays healthy that long clears the count. After one failed attempt, the stock dnsmasq
  stays until `/etc/init.d/dnsmasq-upgrade reset`; after that, `apply` or the next boot binds 2.93 again. A boot that
  can't write the fail-safe's marks (a full overlay) doesn't bind.
- Note: a crashing dnsmasq reboots these routers unless `dnsmasq` is in `system.@coredump[0].reboot_exceptions`;
  `state` says which. The package carries the fix for the crash after losing ubusd that the stock 2.83 also has.
- **Roll back:** `tch-opkg remove dnsmasq-upgrade` (unbinds and restarts the stock dnsmasq), or
  `/etc/init.d/dnsmasq-upgrade revert` to keep the package installed but unused, across reboots and upgrades of the
  package, until `/etc/init.d/dnsmasq-upgrade apply`. The boot hook binds only at boot: `start` or `restart` of
  `dnsmasq-upgrade` by hand changes nothing.

**odhcpd-upgrade** (the stock version with 33 patches) and **dropbear-upgrade** (dropbear 2026.95) work like
`dnsmasq-upgrade`: they switch at install and are bound at boot, `/etc/init.d/PACKAGE state` shows what runs, a start is
confirmed after 90 s or the stock program comes back, one failed attempt keeps the stock program until `reset`, and
`revert`, `apply` and removal do the same. No configuration changes. Neither program is in the stock
`reboot_exceptions`, so a crash of odhcpd reboots the router, and so does an abort of dropbear (it catches segfaults and
procd starts it again), with the stock versions as well.

- odhcpd: the stock version can be made to write outside its buffers by DHCPv6 messages from the LAN (CVE-2026-53921
  and others, listed in the package's `BUILD.md`). At the switch the DHCPv6 leases are dropped and clients get them
  again when they renew; a client's DHCPv6 address changes once. Addresses that clients make from the router's
  advertisements stay. If you don't install it and don't need DHCPv6, `uci set dhcp.lan.dhcpv6=disabled; uci commit
  dhcp; /etc/init.d/odhcpd reload` turns that part off; router advertisements go on.
- dropbear: **keep the session you install from open and log in with a second one before you close it.** Running
  sessions stay on the old program. Host keys, `authorized_keys` and the port settings stay as they are; Ed25519 keys
  and RSA keys with SHA-2 signatures work now.
  - **An SSH window left alone closes after 10 minutes.** The firmware's configuration has always asked for this
    (`option IdleTimeout '600'`), but with the stock dropbear the client's automatic replies to keep-alives counted as
    activity, so an open shell never timed out. The new version follows the setting.
    Keep-alives of the client don't count. To keep one window open, run this in it (it ends with the window):
    `while sleep 300 && printf '\0'; do :; done &`. `IdleTimeout=0` would switch the limit off for every login, so
    that a forgotten window stays logged in as root.
  - SHA-1 is gone, so clients from before about 2018 can't connect. Check yours with the second login. If it fails, run
    `tch-opkg remove dropbear-upgrade` in the session that is still open.
  - Logins are written to the system log (`logread`), where the stock version writes nothing. A line "Failed loading
    /etc/dropbear/dropbear_ed25519_host_key" at each login means only that this key type doesn't exist. To add it:
    `dropbearkey -t ed25519 -f /etc/dropbear/dropbear_ed25519_host_key`.
  - **Make a new ECDSA host key afterwards.** Signatures of the stock version leak the old one bit by bit to whoever can
    open many connections (CVE-2026-146431), and the switch keeps the key: `rm
    /etc/dropbear/dropbear_ecdsa_host_key; /etc/init.d/dropbear restart` makes a new one. SSH clients then warn once
    that the router's key changed. The stock version reads the new key too.

**libopenssl1.1-upgrade** (OpenSSL 1.1.1zj-jz3, from the openssl-1.1.1-continued release):

- `tch-opkg install libopenssl1.1-upgrade`, then reboot. If you have just installed `dnsmasq-upgrade`, first wait until
  `/etc/init.d/dnsmasq-upgrade state` says `pending=no` (about two minutes): a reboot before that counts as a failed
  attempt, and the stock dnsmasq then stays until `/etc/init.d/dnsmasq-upgrade reset` and `apply`. At S00, before any
  consumer starts, it binds the new `libcrypto.so.1.1` and `libssl.so.1.1` over the stock pair; nginx (the GUI), Transformer, hostapd, cwmpd, curl and the
  other stock consumers then use it unchanged (same SONAMEs, version nodes and exports). Nothing is bound at install
  time, so no process mixes the two pairs.
- `/etc/init.d/libopenssl1.1-upgrade state` shows the binds and how many processes map the new pair. A boot is
  confirmed after 300 s once nginx maps the new libssl and completes a TLS handshake on 127.0.0.1:443; otherwise nginx is
  restarted on the stock pair, and a boot that ends before the check counts as failed. A reboot the firmware records
  as a crash or watchdog reboot within an hour of the bind (`soak`) also counts, whichever process crashed (a crashing
  consumer such as hostapd reboots the router); only a boot that stays healthy that long clears the count, and a crash loop slower than that isn't seen. After one,
  the stock pair stays until `/etc/init.d/libopenssl1.1-upgrade reset`. A boot that can't write the fail-safe's
  marks (a full overlay) doesn't bind.
- **Roll back:** `tch-opkg remove libopenssl1.1-upgrade` unbinds now and restarts nginx; other running consumers keep
  the 1.1.1zj-jz3 copy until they restart, so reboot to finish. Or `/etc/init.d/libopenssl1.1-upgrade revert`: the
  same, but the package stays installed and the stock pair stays, across reboots and upgrades of the package, until
  `/etc/init.d/libopenssl1.1-upgrade apply` (which binds at the next boot). An upgrade of the package applies at the
  next reboot.
