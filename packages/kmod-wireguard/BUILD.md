# kmod-wireguard build

- Source: wireguard-linux-compat `v1.0.20220627` (`18fbcd6`), GPL-2.0-only, plus `patches/`:
  - `0001-blog_skip-on-xmit-and-udp-receive.patch` keeps tunnel skbs off the Broadcom flow cache (without it,
    LAN-to-tunnel traffic can leave the WAN in clear while the flow cache is on);
  - `0002-compat-fallthrough-for-linux-4.1.patch` defines `fallthrough` for 4.1 (compat/siphash needs it).
- Built out of tree against Broadcom's public BSP 5.02L.07p1 kernel tree (Linux 4.1.52) configured with the stock kernel
  configuration (`kernel/stock-4.1.52.config`) and the padded-header overlay (`kernel/padded-headers.patch`), vermagic
  `4.1.52 SMP preempt mod_unload ARMv7`. The module file is not committed.
- Reproducible build (`scripts/build-kmod.py`; inputs and every derived file are hash-checked):

  ```sh
  # inputs: the BSP tarball (482 MB, public) and the wireguard-linux-compat release tarball; the stock config is
  # kernel/stock-4.1.52.config (optional cross-check on a router: zcat /proc/config.gz | sha256sum gives e317f9b5…);
  # GitHub's .tar.gz of the wireguard-linux-compat release works as well as the .tar.xz
  wget https://download.iopsys.eu/iopsys/opensdk/bcmopen-SPHINX-dfc76b792313df765ce7462954899e673cd86d27.tar.gz
  wget https://git.zx2c4.com/wireguard-linux-compat/snapshot/wireguard-linux-compat-1.0.20220627.tar.xz
  scripts/build-kmod.py prepare --work /tmp/kbuild --bsp bcmopen-SPHINX-*.tar.gz
  scripts/build-kmod.py wireguard --work /tmp/kbuild --source wireguard-linux-compat-1.0.20220627.tar.xz --install
  ```

  Host: Ubuntu 24.04 with `gcc-arm-linux-gnueabi` 13.3.0-6ubuntu2~24.04, make, perl, bc, patch, xz. `prepare` takes
  about 10 s after extraction; the module build about 5 s.
- `1.0.20220627-tch3` ships the same module as tch2. Only the control file changed: `Depends` also accepts the DJA0231
  MR22.1 kernel (`…7ccab18b…`), whose exports and structure layouts are identical to MR21.1's. The module ran on a
  DJA0231 on MR22.1 with it. The control file also gained `Maintainer` with an address, `Source`, `SourceDateEpoch`
  (pack with `SOURCE_DATE_EPOCH=1792022400`; ipk sha256
  `f74e7c3c868871f7bdbb5cd0cb12ce140ea7ccf2902bf74ed0d184a872017b56`) and `LicenseFiles`.
- `1.0.20220627-tch4` ships the same module with its licence notice (`/usr/share/licenses/kmod-wireguard/`,
  `scripts/licence-notices.py`) and a `postrm` that removes that directory. Note: the package's `./lib/` entry sets
  `/lib` to 0755 on install, which changes MR22.1's (0775 in the firmware); removal leaves it 0755.
- `1.0.20220627-tch5` ships the same module and adds this repository's `COPYING` (`tch-feed-COPYING`) to its
  licence notices. The maintainer scripts (`postinst` and `prerm` since tch1, `postrm` since tch4) are
  GPL-3.0-or-later, but tch1–tch4 said `License: GPL-2.0-only` and shipped no GPL-3 text: tch1–tch3 had no notices,
  and tch4's had only wireguard-linux-compat's GPL-2 `COPYING`. tch5 says `License: GPL-2.0-only AND
  GPL-3.0-or-later` (the module GPL-2.0-only, the scripts GPL-3.0-or-later).
- `1.0.20220627-tch6` ships the same module and adds a `preinst` that refuses any kernel package but the two pins:
  `Depends:` pins them too, but when several local `.ipk` files are installed in one command, opkg 2020 installs a
  dependency named on the same command line without checking its own `Depends:` (found with tch-feed's IPsec tests, 21
  Nov 2026). In an offline root (`-o`) opkg 2020 runs `preinst` only with `--force-postinstall`, and it does not set
  `IPKG_INSTROOT` itself; an image build that runs the scripts sets it (OpenWrt's does), and the check then reads the
  image's status file (observed 21 Nov 2026). A refused bundle install of local files leaves the other two packages
  installed (opkg installs them before it reaches the kmod); remove them with `opkg remove`.
- `1.0.20220627-tch7` ships a rebuilt module, `0617e277…`. Its code and data are identical to tch2–tch6's `bb2e7096…`;
  only `srcversion` in `.modinfo` and the build id differ. The earlier file was built in a long work path: modpost
  stops, without an error, at a compiler command line longer than 4095 characters, and then records a `srcversion`
  that misses source files. So a build in a short path could not reproduce it (found on 12 December 2026 by a full
  rebuild from a clean clone). `build-kmod.py` now refuses such a path for every module.
- Module sha256 (`1.0.20220627-tch7`): `0617e277ecb5dad958d28b40f229f0b0f92d4b59b4ec6bb78ab2026044dfa09a`. The
  build maps source paths to `/build/...` (`-fmacro-prefix-map`), so it doesn't depend on the work directory; two
  builds in different directories gave the same bytes.
- `depends=udp_tunnel,ip6_udp_tunnel`: WireGuard imports six symbols from the stock `udp_tunnel.ko` and
  `ip6_udp_tunnel.ko` (`CONFIG_NET_UDP_TUNNEL=m`; packages `kmod-udptunnel4`/`6`, loaded at boot from
  `/etc/modules.d/32-udptunnel*`). The build generates their Module.symvers lines from the BSP source (the export
  lists equal the stock modules' symbol tables), so modpost records the dependency as the stock `l2tp_core.ko`
  does, and the package depends on both.
- `1.0.20220627-tch1` shipped `18d3e2be…`, built by hand with an empty `depends=`. With
  `--no-stock-deps` and the prefix map pointed at that build's directories, this script reproduces `18d3e2be…`
  byte for byte. So tch1 and tch2 have the same code (`.text`, `.rodata`, `.data` and relocations identical) and
  differ only in `depends=` and the `__FILE__` strings of eight `WARN`/`BUG` sites. The hand build carried `0002`
  as an unrecorded local edit; it is now a patch here.
- Code paths: the scalar ARM ChaCha20 and Poly1305 (`chacha20_arm`, `poly1305_blocks_arm`) are used. The stock
  kernel has no `CONFIG_KERNEL_MODE_NEON` (VFP is off), so the NEON paths are compiled out: the module has no
  `*_neon` symbol and no NEON instruction.

`1.0.20220627-tch8` ships the same module as `1.0.20220627-tch7`; `preinst` and `postinst` now keep the kernel from
running `modprobe` while opkg unpacks ([why](../../docs/building.md#installing-kernel-modules-on-a-running-router)).
