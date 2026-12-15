#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Install gate, also shipped as /usr/lib/wifimngr-tch/gate.sh (the same bytes). wifimngr-tch maps the ubus API of
# two stock hostapd builds and the dongle event layouts of 20.3.c, so it refuses what has not been run:
#   - a board other than the DJA0231 (VCNT-A) or the DJA0230 (VBNT-V), from the RIP board mnemonic;
#   - a /usr/sbin/hostapd other than MR21.1's f0f852aa and the DJA0231 MR22.1's cafe082a;
#   - dongle firmware other than the stock files (the same in MR21.1 and MR22.1), or dongle-sae-fw's .116 images
#     for the 4366c0 (two builds, each plain or as its ppr160 copy).
# $1 is opkg's preinst argument, or "check" from an init script:
#   install  refuse (exit 1): opkg then installs nothing, and easymesh-agent in the same call isn't installed either;
#   upgrade  warn and exit 0: a preinst that fails an upgrade makes the stock opkg empty the installed package's file
#            list (and, in the same call, easymesh-agent's) while its files stay, so a later removal leaves them
#            behind. The init scripts run the check instead, so the shim still doesn't start;
#   check    report and exit 1 (wifimngr-tch's and easymesh-agent's init scripts, before every start).
# easymesh-agent depends on this package, so the gate covers it too. An image build (IPKG_INSTROOT) checks the
# root's files and skips the board, which only the device's RIP knows. For a test on firmware not yet run,
# WIFIMNGR_TCH_GATE=off in the environment (of opkg, or of the init script's start) skips the gate and says so.
R=${IPKG_INSTROOT:-}
M=${1:-install}
[ "${WIFIMNGR_TCH_GATE:-}" = off ] && { echo "wifimngr-tch: install gate skipped (WIFIMNGR_TCH_GATE=off)" >&2; exit 0; }
fail() {
	case "$M" in
	check) echo "wifimngr-tch gate: $1" >&2; exit 1 ;;
	upgrade)
		echo "wifimngr-tch: $1. Upgrading anyway (opkg would lose the installed package's file list if this" \
			"upgrade were refused), but wifimngr-tch and easymesh-agent won't start until the gate passes" \
			"(/usr/lib/wifimngr-tch/gate.sh check; WIFIMNGR_TCH_GATE=off skips it for a test)" >&2
		exit 0 ;;
	*) echo "wifimngr-tch: $1; not installing (WIFIMNGR_TCH_GATE=off skips this gate for a test)" >&2; exit 1 ;;
	esac
}
h() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }

if [ -z "$R" ]; then
	b=$(uci -q get env.rip.board_mnemonic)
	[ -z "$b" ] && [ -r /proc/rip/0040 ] && b=$(tr -d '\n' < /proc/rip/0040)
	case "$b" in
	VCNT-A) ;;
	VBNT-V)
		[ "$M" = check ] ||
		echo "wifimngr-tch: DJA0230 (VBNT-V): its 2.4 GHz BCM4360 (wl.ko) gives association frames, BTM Responses" \
			"and probe requests only through an event tee on /dev/wl_event, which this feed does not ship; without it" \
			"that radio gives the stock hostapd's events only. The 5 GHz path is the DJA0231's" >&2 ;;
	*) fail "board ${b:-unknown} is not a DJA0231 (VCNT-A) or DJA0230 (VBNT-V)" ;;
	esac
fi

got=$(h "$R/usr/sbin/hostapd")
case "$got" in
f0f852aa6315206ae6f762317fc238106b407b477c8e3887c1ef23f777b34201) ;;	# 20.3.c MR21.1
cafe082a2fcf3b4e5f60d01e496875e4e73e20b93535c4f522558cbeff84a06b) ;;	# 20.3.c MR22.1
*) fail "/usr/sbin/hostapd is ${got:-missing}, not the 20.3.c MR21.1 or MR22.1 build whose ubus API this maps" ;;
esac

# dongle-sae-fw binds its .116 image over the live 4366c0 path; the squashfs original stays under /rom. With its
# ppr160 option it binds a copy that differs only in the power-per-rate table (the same code and event layouts).
f=etc/wlan_dhd/4366c0/rtecdc.bin
got=$(h "$R/$f")
case "$got" in
0a66df51c13a0517b9cccd1605b8f1831d7927d80cb56959e77d8d8ac60b7c4f) ;;
be482454e7efdb864b9666cb08f78dad618ca81064166d868235abdff3d2106f | 7be3900075299644d767c4fa3ba6b08aa14b6a363704df9ccb9391570aa1fb04) ;;
f60d5104499d273f19de71c58390ab9f54a9f00dfdd6a164d570d6bbb043b0d2 | 33ff481215ffdb028fd72abac06c61a03abe1a7cf9092afc3a1ce018a348c6ff) ;;	# ppr160
*) fail "/$f is ${got:-missing}, not the stock .4201 or a dongle-sae-fw .116 image" ;;
esac
f=etc/wlan_dhd/4363c0/rtecdc.bin
got=$(h "$R/$f")
[ "$got" = c7cefc16591844d9b048085a5a4bfb6e71787ba6475974709e35a866fe13cc61 ] ||
	fail "/$f is ${got:-missing}, not the stock MR21.1 4363c0 image"
exit 0
