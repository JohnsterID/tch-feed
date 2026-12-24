# dropbear-upgrade build

- Source: dropbear 2026.95, the release archive (its signature verifies with the release key
  `F7347EF2EE2E07A267628CA944931494F29C6773`). The stock 20.3.c package is 2019.78 with OpenWrt's patches.
- `patches/`:
  - 0001–0004: OpenWrt's patches for 2026.95, unchanged, for what the stock dropbear does too. Without 0001, root's
    public keys would be read from `~/.ssh` and not from `/etc/dropbear/authorized_keys`, so logins by key would stop.
    0004 keeps the stock behaviour for a root account without a password.
  - 0005: ours; keeps the shape of `dropbearkey`'s fingerprint line for the web interface's SSH page.
  - Not taken: OpenWrt's patch that turns assertions off, and its build-system patches.
- Options: upstream's defaults, except what `OPTIONS` in the build script sets (no version in the greeting, the
  firmware's `PATH`, no `/etc/motd`, no forwarding to or from Unix sockets on the router, the faster cipher code).
- Build (static, musl, the toolchain of `build-wireguard-tools.py toolchain`; the sha256 is compared with its pin):

  ```sh
  scripts/fetch-sources.py fetch --dl DL dropbear-2026.95.tar.bz2
  scripts/build-dropbear.py --work WORK --toolchain TOOLCHAIN --dl DL --install
  scripts/licence-notices.py write --dl DL --package dropbear-upgrade
  ```

- Differences from the stock program that show: `MaxAuthTries` allows one more try than its number; logins are written
  to the system log (the stock one logs nothing); SHA-1 is gone (`ssh-rsa` signatures, `hmac-sha1`, the old
  Diffie-Hellman groups), so clients from before about 2018 can't connect; `-c`, `-m` and the help texts list other
  algorithms; a new ECDSA host key is P-384, not P-256, and `dropbearkey` leaves its public half beside it (`.pub`).
- The health check reverts too when an instance can't start with the stock version either (two enabled sections for
  the same port).
- Test: `tests/dropbear-upgrade/run.py --rootfs ROOTFS [--rootfs22 ROOTFS]` (the firmware's own opkg and shell).
