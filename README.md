# tch-feed

A signed opkg package feed for Technicolor routers on firmware 20.3.c (BCM63138, kernel 4.1.52). It carries what the
tch-gui-unhide ecosystem can't: kernel modules built against the stock kernel's ABI, and newer versions of a few
system programs. No package replaces a firmware file: the newer programs are mounted over the stock ones.

**Status: experimental.** Keep another way into the router (Ethernet, a second SSH session) while you try a package.

| Router | Firmware | |
|---|---|---|
| DJA0230 (VBNT-V) | 20.3.c MR21.1 | supported |
| DJA0231 (VCNT-A) | 20.3.c MR21.1 | supported |
| DJA0231 (VCNT-A) | 20.3.c MR22.1 | supported, except `wl-sta-uplink` and `kmod-wl-sta`; what has run there is in each guide |
| any | 21.4 and others | not supported |

`opkg list-installed kernel` shows the firmware: the version ends in `dd8ba54e…` (MR21.1) or `7ccab18b…` (MR22.1).
Packages with a kernel module, and those that stand in for a firmware program, refuse any other firmware.

## The keyring (once)

The keyring package has the feed's signing key and its configuration. Install it once, in one of two ways.

### In the GUI

For this the Configuration tab of tch-gui-unhide's Packages page needs an **Add Feed** button; an older version doesn't
have it.

1. **Configuration**: **Add Feed**, name `tch_feed`, address `https://johnsterid.github.io/tch-feed`, then **Update Now**.
   The feed is listed as "Not checked".
2. **Available**: tick only `tch-feed-keyring`, **Save**. The other packages come after step 3.
3. **Configuration**: **Update Now** again. The feed must now be listed as "Checked": from here on every package list
   is checked against the feed's key.

Steps 1 and 2 trust the https connection alone. Over SSH you compare the keyring with the sha256 below as well, so
that way is stricter.

Then install packages on the **Available** tab, and remove them on the **User Installed** tab. The package lists are in
RAM, so press **Update Now** after each restart of the router. After an installation the page only says "Done", but a
few packages need another step:

| Package | After the installation |
|---|---|
| `libopenssl1.1-upgrade` | reboot |
| `netifd-proto-wireguard` | reboot; if you use tch-gui-unhide's WireGuard extra, run its installer again first ([guide](docs/wireguard.md)) |
| `lag`, `strongswan-static`, `wl-sta-uplink`, `easymesh-agent` | they change nothing until you configure them over SSH, as their guides say |

A refused removal is shown on the page. Mostly the package is still in use, for example by a WireGuard interface that is up.

### Over SSH

Download the keyring package and install it if its sha256 is the one here (`OK`; don't go on
after `FAILED`):

```sh
cd /tmp; K=tch-feed-keyring_2026.12.14-1_arm_cortex-a9.ipk; rm -f $K
wget https://johnsterid.github.io/tch-feed/$K
echo "8f78e93c5751d2e416ca1d51555860689d6020d27d3545449a0bb12baad1ea76  $K" | sha256sum -c - && opkg install ./$K
tch-opkg update                            # "Signature check passed"; exits 1 if the check fails
```

### If it doesn't work

- **"Invalid SSL certificate", or "wget returned 5":** the router has no current CA certificates
  (`ls /etc/ssl/certs/*.crt` finds nothing). The stock firmware has none that its `wget` can use; de-telstra
  installs them (`ca-bundle`, `ca-certificates`). Without them, use `wget --no-check-certificate` for the keyring,
  where the sha256 is what protects you, and uncomment `option no_check_certificate 1` in
  `/etc/tch-feed/opkg.conf` before `tch-opkg update`. opkg then still refuses an index that the feed's key didn't
  sign and a package that doesn't match the index. In the GUI these are failed updates, and SSH is the way around them.
- **"Signature check failed" within minutes of a new release:** GitHub Pages caches each file for ten minutes, so
  the index and its signature can be of different releases for that long. The keyring can be missing for as long (a
  404). Run the step again later. If it still fails after that, don't install anything, and report it.

Use `tch-opkg` for this feed: it is opkg with the feed's own configuration, `/etc/tch-feed/opkg.conf`, and checks the
signature (usign key `efafe891a5e99fe9`). The stock `/etc/opkg.conf` and your other feeds are left alone.

To remove several packages in one command, name a package before the ones it needs, as the guides do: opkg works through
the names in order and refuses to remove one that another installed package still needs.

After a firmware upgrade or a reset, the keyring and the feed's packages are gone, and tch-gui-unhide's restore-config
doesn't install them again: install the keyring as above, then the packages you had.

## Guides and packages

Every guide has the installation, the configuration, the checks and the way back, and says on which router it was run.

| Guide | Install | What you get |
|---|---|---|
| [WireGuard](docs/wireguard.md) | `netifd-proto-wireguard` | WireGuard in the kernel: 130 to 165 Mbit/s instead of about 50 with `wireguard-go` |
| [Newer system programs](docs/upgrades.md) | `dnsmasq-upgrade`, `odhcpd-upgrade`, `dropbear-upgrade`, `libopenssl1.1-upgrade` | dnsmasq 2.93, odhcpd with upstream's security fixes, dropbear 2026.95, OpenSSL 1.1.1zj; each falls back to the stock program by itself |
| [IPsec](docs/ipsec.md) | `strongswan-static` | strongSwan 6.2.0 as a server for phones and computers (IKEv2) |
| [IPv6 NAT](docs/ipv6-nat.md) | `kmod-ipt-nat6` | NAT66, for IPv6 through a VPN that gives the router one address |
| [LAN link aggregation](docs/link-aggregation.md) | `lag`, optionally `lag-linkwatch` | two or more LAN ports as one link (LACP or static), still hardware accelerated |
| [Packet steering](docs/packet-steering.md) | `packet-steering` | receive work on both CPUs: faster IPsec and VPN clients |
| [Wi-Fi uplink](docs/wifi-uplink.md) | `wl-sta-uplink` | DJA0230 only: a 2.4 GHz WPA2/WPA3 network, such as a phone's hotspot, as backup for the wired WAN |
| [EasyMesh](docs/easymesh.md) | `easymesh-agent` | experimental: an EasyMesh controller and agent over the stock Wi-Fi |

The other packages are pulled in by these, or are add-ons that a guide names:

| Package | What it is |
|---|---|
| `tch-feed-keyring` | the signing key, `usign`, `tch-opkg` and its configuration |
| `kmod-wireguard`, `wireguard-tools` | the WireGuard module with a fix for the router's flow cache; `wg` (no `wg-quick`) |
| `kmod-ipsec-modes`, `kmod-crypto-gcm` | the IPsec modes and AES-GCM that no 20.3.c image ships |
| `kmod-crypto-pcrypt`, `kmod-crypto-arm-asm` | faster IPsec: both CPUs, ARM assembler (add-ons) |
| `kmod-bonding-bcm`, `kmod-enet-bond-glue` | the bonding driver, and the link to the switch and its acceleration |
| `kmod-wl-sta`, `wpa-supplicant-wl` | the client side that the DJA0230's 2.4 GHz driver lacks; `wpa_supplicant` 2.11 for Broadcom's drivers |
| `wifimngr-tch` | what `easymesh-agent` needs to work with the stock `hostapd` |

Each package's `BUILD.md` under `packages/` has the details: sources, patches, tests and measurements.

## More

- [How the packages are built and checked](docs/building.md), with the sources.
- [Licences](docs/licences.md): our work is GPL-3.0-or-later (`COPYING`); third-party code keeps its own licence, and
  every package installs its notices under `/usr/share/licenses/`.
- `SECURITY.md`: how to report a vulnerability. `RELEASING.md`: how a release is made.
