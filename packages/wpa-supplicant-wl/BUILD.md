# wpa-supplicant-wl build

`wpa_supplicant` 2.11, `wpa_cli` and `wpa_passphrase` with a backend (`-Dwl`) for Broadcom's `wl` drivers. Those have no
cfg80211 and no wireless extensions, so no stock or OpenWrt supplicant can use them. `wl-sta-uplink` runs it on
`wlsta0`, the client interface of `kmod-wl-sta`.

```sh
scripts/fetch-sources.py fetch --dl DL
scripts/build-wireguard-tools.py toolchain ...          # once, the musl toolchain (see packages/wireguard-tools)
scripts/build-wpa-supplicant.py wpa-supplicant --work WORK --toolchain TOOLCHAIN --dl DL --install
scripts/licence-notices.py write --dl DL --package wpa-supplicant-wl
```

- **Sources:** the w1.fi release tarball `wpa_supplicant-2.11.tar.gz` (sha256 `912ea06f…`, signed by Jouni Malinen,
  key `EC4AA0A991A5F2464582D52D2B6EF432EFC895FA`) and the release asset `openssl-1.1.1zj-jz2.tar.gz` (sha256
  `0b1b55d6…`) of `JohnsterID/openssl-1.1.1-continued`, static `libcrypto` only.
- **`src/driver_wl.c`**, the backend (BSD, as wpa_supplicant): the stock private ioctls for the join and the keys,
  wpa_supplicant's external-authentication flow for SAE, and driver events from a device or a socket. Its leading
  comment describes the `driver_param` options; `wl-sta-uplink` uses `evsrc=dev` and `bssid=`.
- **Patches:**

  | Patch | What |
  |---|---|
  | `0001` | registers the backend |
  | `0002` | `wpa_passphrase` reads the passphrase from a pipe |
  | `0003` | a join that no access point answered is not counted toward the temporary disable; it is tried again after 1, 2, 4, 8, 16 and then every 30 s. A refused join, a failed key handshake and a failed SAE exchange still count |
  | `0004` | upstream `f12d55ff` (w1.fi advisory 2026-3): NULL pointer dereference on an SAE H2E commit |
  | `0005` | upstream `de5e73a0` (advisory 2026-2): a PMKSA entry must belong to the same network and key management |
  | `0006` | upstream `63acf6ea8`: a freed anti-clogging token kept after a malformed H2E token request |

  `wl-sta-uplink` writes one network and leaves H2E off, so 0004 to 0006 are not reachable with it. They are here for
  a configuration of your own.
- **Configuration** (`src/wpa_supplicant.config`): WPA2-PSK and SAE, control interface, file debug. No EAP, no PMKSA
  cache, no test options.
- **OpenSSL on these routers:** NEON code runs on one of the two cores only and a crashing program reboots the router.
  This release asks the kernel (`AT_HWCAP`) instead of trying a NEON instruction; the build refuses a source without
  that test and runs `wpa_passphrase` under `qemu-arm` with NEON and VFP off.
- Outputs (the build compares them; `--install` refuses any other):

  ```text
  1841a0704f66286a09c3d7c43a49704b84be329bfea25709930bf98ea7cd562e  wpa_supplicant
  c7247097333b3cc993c81492b845a19e00e92bdb32310f6391dae18f6337ecc8  wpa_cli
  702d8fcae27dc237d543732d1f3ab065606c449a02366632c86c8dcaee480507  wpa_passphrase
  ```

- **Licences:** BSD-3-Clause (wpa_supplicant, the backend, patches 0001-0003), OpenSSL and SSLeay (libcrypto), MIT
  (musl), GPL-3.0-or-later (the maintainer scripts). `wpa_supplicant-NOTICE` holds the leading comment of every
  compiled file, as some name other copyright holders; the build fails when the list no longer matches what it compiled.
- **Package:** installs three programs and starts nothing. An upgrade with a supplicant running says that the old
  binary stays in use until its service restarts.
- **What has run:** these binaries on a DJA0231 (its 5 GHz radio joined another access point with WPA2-PSK and with
  SAE), and version 2.11-7 on a DJA0230 with `kmod-wl-sta` (WPA2-PSK and SAE, joins and rejoins).

Test: `tests/wpa-supplicant-wl/run.py --rootfs ROOTFS`.
