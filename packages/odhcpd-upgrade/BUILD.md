# odhcpd-upgrade build

- Source: OpenWrt's odhcpd at `6594c6b1` (2020-03-14), the commit of the stock 20.3.c package, so the configuration,
  the ubus object, the lease file and the arguments stay the same. A newer odhcpd needs newer libraries and another
  configuration.
- `patches/`, in order:
  - 0001–0015: upstream's fixes, cherry-picked from the 24.10 branch. CVE-2026-53921 (0010–0012: the reply builder
    writes past its buffer), CVE-2026-53918 (0013, 0014: a lease used after it was freed), CVE-2026-53920 (0006: a
    short IA option read before its length is checked), CVE-2026-53922 (0009: a size underflow), and the ones without a
    CVE: the relay depth and length checks (0003, 0005, 0007), neighbour solicitations that did not come from the link
    (0004), the log line's length (0001), a failed allocation (0002), a full reply buffer (0008), shifts by the whole
    width (0015). Two had to be adapted to this version by hand (0005's neighbours and 0013).
  - 0016, 0017: what newer upstream versions do, written for this one: host names are escaped in the lease file
    (`b3c111d6`, CVE-2026-62948) and its lines are written with stdio (`940ecbb`, `f6f2ef2`); the length of the client
    ID in a reply is set, not added to (`a3bf57a`).
  - 0018, 0019: musl with its 64-bit `time_t`. 0020: the DNS search domain read from `/etc/resolv.conf`, because
    musl's `res_init()` does not fill it in.
  - 0021–0030: more upstream fixes, from the 24.10 branch (0021) and from master. A timer still queued for an
    interface that was deleted, which would crash this build (0021, `d8118f6`); a DHCPv4 host name that was not set
    (0022), options (0025) and an interface name read too far (0029); an address change while the interface has no
    lease list (0023); the receive loop on errors (0024); routes for prefixes shorter than the interface's own (0026,
    `f97b5d3`); an address option inside a prefix request (0027); relay messages with nothing in them (0028); room for
    the longest client ID in a Reconfigure message (0030, after `ae16476`). 0026–0029 were adapted by hand.
  - 0031–0033: where musl differs from the stock program's C library: unprintable characters in a client's host name
    (`?` instead of stock's `\010`), text after the MAC address of a static lease, the order of equal prefixes.
  - `5669df2` and `df87c38` repair features this version does not have. Upstream's other changes since 2020 are
    features and restructuring; the fixes above are the ones found to matter for this version.
- `scripts/build-odhcpd.py` compiles it with the stock versions of libubox, ubus, uci and libnl-tiny into one static
  program (musl, the toolchain of `build-wireguard-tools.py toolchain`) and compares the sha256 with its pin:

  ```sh
  scripts/fetch-sources.py fetch --dl DL odhcpd-6594c6b182a9065570316cf3a7a6a72a7afda150.tar.gz \
    libubox-2020-02-27-7da66430.tar.xz ubus-2020-01-05-d35df8ad.tar.xz uci-2020-01-27-e8d83732.tar.xz \
    libnl-tiny-2019-10-29-0219008c.tar.xz
  scripts/build-odhcpd.py --work WORK --toolchain TOOLCHAIN --dl DL --install
  scripts/licence-notices.py write --dl DL --package odhcpd-upgrade
  ```

- Differences from the stock program that show: static (about 240 KB on flash, 0.3 MB in memory instead of 1.8 MB),
  with the stack protector. The address a DHCPv6 client gets changes once after the switch, because it comes from
  the C library's `rand()`.
- Test: `tests/odhcpd-upgrade/run.py --rootfs ROOTFS [--rootfs22 ROOTFS]` (the firmware's own opkg and shell).
