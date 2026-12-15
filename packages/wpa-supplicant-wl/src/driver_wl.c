/*
 * WPA Supplicant - driver interface for the Broadcom wl private ioctl
 * (DJA0230/DJA0231: the stock dhd driver, and kmod-wl-sta's wlsta0)
 * Copyright (c) 2026, JohnsterID
 * This software may be distributed under the terms of the BSD license.
 * See README for more details.
 * SPDX-License-Identifier: BSD-3-Clause
 * The wl driver has no cfg80211 and no wireless extensions. This backend
 * talks to it through SIOCDEVPRIVATE (wl_ioctl_t) on a STA bsscfg created
 * with "wl -i wlX interface_create sta". Association is driven by the
 * firmware (ap_scan=2); wpa_supplicant runs the 4-way and group-key
 * handshakes over l2_packet and installs CCMP keys with the "wsec_key"
 * iovar. Link state is polled (WLC_GET_BSSID), so no Broadcom event socket
 * is needed for WPA2-PSK with CCMP.
 *
 * WPA2-PSK-SHA256 (AKM 6, the AKM of a stock "pmf required" BSS) sets
 * wpa_auth 0x8000, the value the firmware's bcmwpa_akm2WPAauth gives AKM 6
 * and the one brcmfmac sets for a PSK-SHA256 STA. The EAPOL-Key MIC (AES-CMAC)
 * and the SHA-256 KDF stay in wpa_supplicant. The join match itself is not
 * traced in the firmware, so driver_param psk256_auth= replaces 0x8000 and
 * psk256_wsec= adds wsec bits (e.g. 0x800, MFP_SHA256, the stock AP's way of
 * signalling AKM 6) for a hardware test of the alternatives.
 *
 * WPA3-SAE (CONFIG_SAE) uses wpa_supplicant's external-auth flow on firmware
 * that hands SAE to the host (VCNT-8 4366c0 10.10.131.85): the firmware posts
 * an external-auth start (event 193, which stock dhd leaves masked, so the
 * backend enables it) and the AP's SAE frames (WLC_E_AUTH) to the stock dhd's
 * /dev/dhd_event, and takes the host's SAE frames as raw 802.11 auth frames
 * through ioctl 325. After SAE the "scb_assoc" iovar makes the firmware send
 * the association request.
 *
 * The stock dhd keeps one global queue behind /dev/dhd_event: a read pops the
 * message for every holder and any close stops queueing for all of them. So
 * while the stock hostapd runs (it holds the device), the backend must not
 * open it; with driver_param evsrc=tee it receives copies of hostapd's
 * messages from an event tee preloaded into hostapd (dhd_event_tee.so, not
 * part of this package; TEE_PATH, its fan-out slot 0; evpath= picks another
 * slot). A slot another reader still receives on is refused, and close removes
 * the path only while it is still our socket.
 * Without hostapd it opens the device itself, only for an SAE association.
 *
 * Where events are available (the SAE path), they shortcut the poll: a
 * WLC_E_LINK with the link flag set reports the association at once (the AP's
 * first EAPOL-Key frame was lost while the 1 s poll lagged), one with the
 * flag clear ends it at once (the poll needs WL_LOST_POLLS seconds), and a
 * failed WLC_E_SET_SSID while
 * connecting is reported as a timed-out association reject, so wpa_supplicant
 * retries at once instead of waiting out its 60 s SAE authentication timeout
 * (both seen on a DJA0231: a join whose scan missed the hidden backhaul BSS,
 * status 3, cost 60 s). With patch 0003 such a timed-out join is
 * not counted toward a temporary disable: the AP may simply be gone, and the
 * next tries follow 1, 2, 4, 8, 16 and then every 30 s.
 * A failed SAE exchange (a wrong password,
 * a refusal by the AP) is reported as a refused association for the same
 * reason, as a cfg80211 driver does; wpa_supplicant then retries after 0.1 s,
 * 0.5 s and 1 s, and from the fourth failure on disables the network for 10 s,
 * 20 s, 30 s, 60 s and so on (at most 300 s). The AP's SAE frames are passed on
 * only while an exchange runs: wpa_supplicant answers any other one (a repeated
 * confirm, a forged frame) with a failure status.
 *
 * Four-address backhaul (driver_param map=4 and/or dwds=1): before every join
 * the backend writes the bsscfg "map" iovar (4 = Multi-AP backhaul STA; the
 * 10.10 dongle firmware then adds the Multi-AP IE with the backhaul-STA bit to
 * its association request) and/or "dwds". The AP creates its wds<r>_<b>_<n>
 * link when the STA is authorized. The dongle accepts both only while the
 * radio is down (BCME_NOTDOWN otherwise), so a
 * value that differs is written inside a radio down/up, which briefly drops
 * every BSS on that radio. dwds isn't needed on the STA (map=4 alone gave a
 * working four-address link). A value that doesn't stick fails the join, so
 * the STA never comes up as a plain three-address client by mistake.
 *
 * driver_param map_profile=N (VCNT-8 .85: "map_profile", radio down only)
 * adds the Multi-AP Profile subelement to the association request; without
 * it the firmware sends only the Multi-AP Extension subelement (Profile 1).
 *
 * driver_param evsrc=dev [evpath=/dev/wl_sta_event] reads the events from a
 * character device that returns one bcm_event_t per read(), as kmod-wl-sta's
 * /dev/wl_sta_event does (sim=2; WPA3-SAE needs its event 193 and WLC_E_AUTH
 * records). No hostapd holds that device, so no tee is involved; the open
 * pins the module until the supplicant exits.
 *
 * Protected management frames on that device (kmod-wl-sta):
 * the module verifies the AP's robust management frames itself (CCMP, BIP)
 * and posts WLC_E_DEAUTH_IND / WLC_E_DISASSOC_IND with the frame's reason
 * (reported as EVENT_DEAUTH / EVENT_DISASSOC), the same events with status
 * WL_STA_EVST_UNPROT for an unprotected one it dropped under PMF (reported
 * as EVENT_UNPROT_DEAUTH / EVENT_UNPROT_DISASSOC, so wpa_supplicant runs its
 * SA Query procedure, sme.c), and WLC_E_ACTION_FRAME_RX (a 16-byte
 * wl_event_rx_frame_data header, then the Action body from the category on,
 * as brcmfmac p2p.c reads it) for a robust Action frame, reported as
 * EVENT_RX_MGMT with the 802.11 header rebuilt. The module answers the AP's
 * SA Query Requests itself and never posts them. send_action passes
 * wpa_supplicant's Action frames (its SA Query Requests) to the "actframe"
 * iovar (wl_af_params, cut to the used length); the module protects them.
 *
 * driver_param grx=1 feeds a grx_shim kernel module (not part of this package): on a
 * STA bsscfg made with interface_create the dongle firmware hands group frames
 * to the host still encrypted, and grx_shim decrypts them with the GTK. On every group key the backend writes
 * "IFNAME BSSID GTK RSC" to its parameter (root-only sysfs, never logged), and
 * "off" when the association ends. Without the module loaded it does nothing.
 *
 * driver_param joinchan=cur restricts the firmware's join scan to the radio's
 * current control channel. A backhaul STA shares its radio with the router's
 * own APs, so the uplink must be on that channel anyway, and a full join scan
 * takes the radio off-channel for ~2.3 s, long enough for the APs' clients
 * to drop on missed beacons. With it a re-SAE took 0.2 s instead of 2.4 s.
 *
 * driver_param samechan_kick=1 works around a 4363c0 (2.4 GHz) receive
 * fault: a STA bsscfg that joins on the channel its radio's AP already uses
 * associates, but the ucode then treats the AP's unicast data frames (the
 * first EAPOL-Key frame) as addressed to another station (rxdtocast) and
 * never ACKs them, so the 4-way handshake never starts. A join that moved
 * the radio to another channel works, and so does a stuck one after any
 * short single-channel scan elsewhere: the scan's return to the home
 * channel re-programs the receive state (on a DJA0231 0/5 vs 7/7;
 * re-setting cur_etheraddr and "wl reinit" didn't help). With it, a 2.4 GHz
 * join that left the radio on its channel is followed at once by one 20 ms scan of a
 * channel 5 away; hostapd's next M1 retry then gets through.
 * The join-time channel can be wrong, for example while hostapd is still
 * bringing the radio up after a restart (no kick, M1
 * lost, a 10 s authentication timeout). So any other 2.4 GHz association
 * is watched too: if no pairwise key is installed 1.5 s later, the same
 * kick runs then (a normal 4-way handshake took about 0.7 s).
 *
 * Layouts (wl_ioctl_t, wlc_ssid_t, wl_join_params_t, wl_wsec_key_t,
 * wl_bss_info_t version 109) follow the public Broadcom wlioctl.h ABI; the
 * byte offsets were checked against the stock firmware interface on the
 * DJA0231.
 */

#include "includes.h"
#include <sys/ioctl.h>
#include <fcntl.h>
#include <signal.h>
#include <net/if.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

#include "common.h"
#include "eloop.h"
#include "driver.h"
#include "common/ieee802_11_defs.h"
#include "common/wpa_common.h"

#define WLC_IOCTL_MAGIC		0x14e46c77
#define WL_SIOC			(SIOCDEVPRIVATE + 0)	/* 0x89f0 */

#define WLC_GET_MAGIC		0
#define WLC_UP			2
#define WLC_DOWN		3
#define WLC_SET_INFRA		20
#define WLC_SET_AUTH		22
#define WLC_GET_BSSID		23
#define WLC_GET_SSID		25
#define WLC_SET_SSID		26
#define WLC_GET_CHANNEL		29
#define WLC_SCAN		50
#define WLC_DISASSOC		52
#define WLC_SCB_AUTHORIZE	121
#define WLC_SCB_DEAUTHORIZE	122
#define WLC_SET_WSEC		134
#define WLC_GET_BSS_INFO	136
#define WLC_SET_WPA_AUTH	165
#define WLC_GET_VAR		262
#define WLC_SET_VAR		263
#define WLC_SAE_AUTH_FRAME	325	/* host SAE auth frame (raw 802.11) */

#define AES_ENABLED		0x0004
#define WPA2_AUTH_PSK		0x0080
#define WPA2_AUTH_PSK_SHA256	0x8000	/* AKM 6 */
#define WPA3_AUTH_SAE_PSK	0x40000
#define WL_AUTH_OPEN		0
#define WL_AUTH_SAE		3	/* "auth" iovar only; ioctl 22 clamps to 1 */
#define CRYPTO_ALGO_AES_CCM	4
#define CRYPTO_ALGO_BIP		13
#define WL_PRIMARY_KEY		(1 << 1)
#define WL_BSS_INFO_VERSION	109

#define WL_BSS_INFO_BUF		8192
#define WL_POLL_SEC		1
#define WL_KICK_WATCH_MS	1500	/* samechan_kick: no PTK this long after association */
#define WL_LOST_POLLS		3
/* A join the firmware accepted but dropped silently (the radio went down and
 * up under it, as a hostapd restart does) ends no other way than by
 * wpa_supplicant's 60 s ap_scan=2 timeout. Past this many
 * polls without an association it is reported as failed. A full join scan
 * takes about 2.3 s on 2.4 GHz. */
#define WL_JOIN_POLLS		12
#define WL_JOIN_HOST_TIMEOUT	0x100	/* wl_join_failed status: the poll gave up */
#define WL_JOIN_SAE_TIMEOUT	0x101	/* ... the SAE exchange got no answer */
/* An SAE exchange that has not finished this long after the external-auth
 * start is given up: wpa_supplicant does not
 * retransmit in external-auth mode, and kmod-wl-sta has no join timer of its
 * own, so a lost AP Confirm otherwise waited out the 60 s authentication
 * timeout. */
#define WL_SAE_EXCHANGE_SEC	5

#define WL_EVENT_DEV		"/dev/dhd_event"
#define WL_EVENT_TEE		"/var/run/dhd_event.tee"	/* dhd_event_tee.c */
#define HOSTAPD_PID_FILE	"/var/run/hostapd.pid"
#define WL_EVENT_BUF		2048
#define WL_EVENT_HDR		72	/* event data follows wl_event_msg_t */
#define WLC_E_SET_SSID		0
#define WLC_E_AUTH		3
#define WLC_E_DEAUTH_IND	6
#define WLC_E_ASSOC		7
#define WLC_E_DISASSOC_IND	12
#define WLC_E_LINK		16
#define WLC_E_LINK_UP_FLAG	0x01	/* wl_event_msg_t flags bit 0 */
#define WLC_E_ACTION_FRAME_RX	75
#define WLC_E_EXT_AUTH_START	193
#define WL_STA_EVST_UNPROT	0x8001	/* kmod-wl-sta: dropped under PMF */
#define WL_RX_FRAME_DATA_LEN	16	/* wl_event_rx_frame_data_t */
#define WL_AF_PARAMS_HDR	28	/* wl_af_params up to action_frame.data */
#define WL_AF_DATA_MAX		1800
#define EVENTMSGS_VER		1
#define EVENTMSGS_SET_MASK	3
#define WL_EVENT_MASK_MAX	32	/* bytes; events 0-255 */

struct wl_ioctl {
	u32 cmd;
	void *buf;
	u32 len;
	u8 set;
	u32 used;
	u32 needed;
};

struct wl_wsec_key {
	u32 index;
	u32 len;
	u8 data[32];
	u32 pad_1[18];
	u32 algo;
	u32 flags;
	u32 pad_2[2];
	int pad_3;
	int iv_initialized;
	int pad_4;
	struct {
		u32 hi;
		u16 lo;
	} rxiv;
	u32 pad_5[2];
	u8 ea[ETH_ALEN];
};

/* "scb_assoc" bsscfg iovar: after host SAE the firmware sends the association
 * request only on this (wlc_assoc_continue_post_auth1). Same layout as the
 * event 193 data; 52 bytes minimum. */
struct wl_scb_assoc {
	u32 ssid_len;
	u8 ssid[SSID_MAX_LEN];
	u8 bssid[ETH_ALEN];
	u8 pad[10];
};

struct wl_join_params {
	u32 ssid_len;
	u8 ssid[SSID_MAX_LEN];
	u8 bssid[ETH_ALEN];
	u16 bssid_cnt;
	s32 chanspec_num;
	u16 chanspec_list[1];	/* sent only with joinchan=cur */
};

/* d11ac chanspec, 20 MHz: band | bandwidth | control channel */
#define WL_CHSPEC_BAND_2G	0x0000
#define WL_CHSPEC_BAND_5G	0xc000
#define WL_CHSPEC_BW_20		0x1000

/* wl_bss_info_t, version 109: only the fields this backend reads */
#define BSS_INFO_VERSION_OFF	0
#define BSS_INFO_LENGTH_OFF	4
#define BSS_INFO_BSSID_OFF	8
#define BSS_INFO_IE_OFFSET_OFF	116	/* u16 */
#define BSS_INFO_IE_LENGTH_OFF	120	/* u32 */
#define BSS_INFO_FIXED_LEN	124

struct wpa_driver_wl_data {
	void *ctx;
	int sock;
	char ifname[IFNAMSIZ + 1];
	u8 target_bssid[ETH_ALEN];	/* driver_param bssid=, or learnt */
	u8 fixed_bssid[ETH_ALEN];	/* driver_param bssid= only */
	int connecting;
	int associated;
	int lost_polls;
	int raised_up;		/* init set IFF_UP; deinit clears it again */
	u8 *wpa_ie;
	size_t wpa_ie_len;

	/* SAE (external auth) */
	int sae;		/* current association uses SAE */
	int sae_started;	/* external auth start raised */
	int sae_done;		/* host reported SAE success */
	u16 sae_status;		/* why the exchange failed (wl_ext_auth_failed) */
	int sae_heard;		/* an SAE frame from the AP was passed up in this exchange */
	int evfd;		/* /dev/dhd_event or the tee socket, or -1 */
	int ev_tee;		/* driver_param evsrc=tee */
	int ev_wlsock;		/* driver_param evsrc=wlsock (NIC wl / kmod-wl-sta) */
	int ev_dev;		/* driver_param evsrc=dev (kmod-wl-sta /dev/wl_sta_event) */
	char ev_path[108];	/* driver_param evpath= (wlsock or tee socket path) */
	char ev_bound[108];	/* the socket path we bound, or "" */
	dev_t ev_bound_dev;	/* ... and its inode: unlink only our own */
	ino_t ev_bound_ino;
	unsigned int ev_other;	/* tee messages for other interfaces */
	char evif[IFNAMSIZ + 1];	/* driver_param evif=: event ifname, default ifname */
	u8 ssid[SSID_MAX_LEN];
	size_t ssid_len;
	int events_always;	/* driver_param events=1: log events for WPA2 too */
	u32 bip_algo;		/* driver_param bip_algo= */
	int mlme_set;		/* driver_param mlme_set= (ioctl 325 set flag) */
	int map;		/* driver_param map=: bsscfg "map" iovar, -1 = leave */
	int dwds;		/* driver_param dwds=: bsscfg "dwds" iovar, -1 = leave */
	int map_profile;	/* driver_param map_profile=: bsscfg "map_profile" iovar, -1 = leave */
	u32 psk256_auth;	/* driver_param psk256_auth=: wpa_auth for AKM 6 */
	u32 psk256_wsec;	/* driver_param psk256_wsec=: extra wsec bits for AKM 6 */
	int joinchan_cur;	/* driver_param joinchan=cur: join scan on the radio's channel only */
	int samechan_kick;	/* driver_param samechan_kick=1 */
	unsigned int join_freq;	/* radio frequency when the join was issued */
	unsigned int kick_freq;	/* samechan_kick watch: the association's frequency */
	int ptk_set;		/* a pairwise key was installed since the last association */
	int join_polls;		/* polls since the join was issued, without an association */
	int grx;		/* driver_param grx=1: feed the GTK to grx_shim */
	int grx_armed;		/* grx_shim was armed by this backend */
};

#define GRX_SHIM_KEY "/sys/module/grx_shim/parameters/key"


static int wl_grx_write(const char *s)
{
	int fd, ret;

	fd = open(GRX_SHIM_KEY, O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	ret = write(fd, s, os_strlen(s)) == (ssize_t) os_strlen(s) ? 0 : -1;
	close(fd);
	return ret;
}


/* the association ended or a new one starts: stop grx_shim decrypting with
 * the old GTK */
static void wl_grx_off(struct wpa_driver_wl_data *drv)
{
	if (!drv->grx_armed)
		return;
	drv->grx_armed = 0;
	wpa_printf(MSG_DEBUG, "wl: grx_shim off ret=%d", wl_grx_write("off"));
}


/* a group CCMP key was installed: arm grx_shim with it, seeded with the RSC
 * (the AP's group PN when it sent the key) */
static void wl_grx_arm(struct wpa_driver_wl_data *drv, const u8 *key,
		       const u8 *seq, size_t seq_len)
{
	char buf[128];
	u64 rsc = 0;
	size_t i;
	int ret, n;

	if (!drv->grx || is_zero_ether_addr(drv->target_bssid))
		return;
	n = os_snprintf(buf, sizeof(buf), "%s %02x%02x%02x%02x%02x%02x ",
			drv->ifname, MAC2STR(drv->target_bssid));
	for (i = 0; i < 16; i++)
		n += os_snprintf(buf + n, sizeof(buf) - n, "%02x", key[i]);
	if (seq && seq_len == 6) {
		for (i = 0; i < 6; i++)	/* RSC: PN0 first */
			rsc |= (u64) seq[i] << (8 * i);
		os_snprintf(buf + n, sizeof(buf) - n, " %012llx",
			    (unsigned long long) rsc);
	}
	ret = wl_grx_write(buf);
	forced_memzero(buf, sizeof(buf));
	if (ret == 0)
		drv->grx_armed = 1;
	wpa_printf(ret < 0 ? MSG_INFO : MSG_DEBUG,
		   "wl: grx_shim %s (rsc %llu)",
		   ret < 0 ? "not armed: is grx_shim loaded?" : "armed",
		   (unsigned long long) rsc);
}

static void wpa_driver_wl_poll(void *eloop_ctx, void *timeout_ctx);
static void wl_sae_exchange_timeout(void *eloop_ctx, void *timeout_ctx);
static void wl_ext_auth_failed(void *eloop_ctx, void *timeout_ctx);
#ifdef CONFIG_SAE
static void wl_check_assoc(struct wpa_driver_wl_data *drv);
#endif /* CONFIG_SAE */
static unsigned int wl_current_freq(struct wpa_driver_wl_data *drv);


static int wl_ioctl_raw(struct wpa_driver_wl_data *drv, u32 cmd, void *buf,
			u32 len, int set, int quiet)
{
	struct ifreq ifr;
	struct wl_ioctl ioc;
	int ret;

	os_memset(&ifr, 0, sizeof(ifr));
	os_memset(&ioc, 0, sizeof(ioc));
	os_strlcpy(ifr.ifr_name, drv->ifname, IFNAMSIZ);
	ioc.cmd = cmd;
	ioc.buf = buf;
	ioc.len = len;
	ioc.set = !!set;
	ifr.ifr_data = (void *) &ioc;
	ret = ioctl(drv->sock, WL_SIOC, &ifr);
	if (ret < 0)
		wpa_printf(quiet ? MSG_MSGDUMP : MSG_DEBUG,
			   "wl: ioctl %u set=%d failed: %s",
			   cmd, set, strerror(errno));
	return ret;
}


static int wl_ioctl(struct wpa_driver_wl_data *drv, u32 cmd, void *buf,
		    u32 len, int set)
{
	return wl_ioctl_raw(drv, cmd, buf, len, set, 0);
}


static int wl_set_int(struct wpa_driver_wl_data *drv, u32 cmd, u32 val)
{
	return wl_ioctl(drv, cmd, &val, sizeof(val), 1);
}


static int wl_iovar_set(struct wpa_driver_wl_data *drv, const char *name,
			const void *val, size_t val_len)
{
	u8 buf[1024];
	size_t nlen = os_strlen(name) + 1;
	int ret;

	if (nlen + val_len > sizeof(buf))
		return -1;
	os_memcpy(buf, name, nlen);
	if (val_len)
		os_memcpy(buf + nlen, val, val_len);
	ret = wl_ioctl(drv, WLC_SET_VAR, buf, nlen + val_len, 1);
	wpa_printf(MSG_DEBUG, "wl: iovar %s set ret=%d", name, ret);
	forced_memzero(buf, sizeof(buf));
	return ret;
}


static int wl_iovar_get_u32(struct wpa_driver_wl_data *drv, const char *name,
			    u32 *val)
{
	u8 buf[64];
	size_t nlen = os_strlen(name) + 1;

	if (nlen > sizeof(buf))
		return -1;
	os_memset(buf, 0, sizeof(buf));
	os_memcpy(buf, name, nlen);
	if (wl_ioctl(drv, WLC_GET_VAR, buf, sizeof(buf), 0) < 0)
		return -1;
	os_memcpy(val, buf, sizeof(*val));
	return 0;
}


/* Write a bsscfg iovar the firmware takes only while the radio is down. */
static int wl_iovar_set_u32_down(struct wpa_driver_wl_data *drv,
				 const char *name, u32 v)
{
	u32 cur;
	int ret;

	if (wl_iovar_get_u32(drv, name, &cur) == 0 && cur == v)
		return 0;
	if (wl_iovar_set(drv, name, &v, sizeof(v)) == 0 &&
	    wl_iovar_get_u32(drv, name, &cur) == 0 && cur == v)
		return 0;
	wpa_printf(MSG_INFO, "wl: radio down/up to set %s=%u", name, v);
	if (wl_set_int(drv, WLC_DOWN, 1) < 0)
		return -1;
	ret = wl_iovar_set(drv, name, &v, sizeof(v));
	if (wl_set_int(drv, WLC_UP, 1) < 0)
		ret = -1;
	if (ret == 0 && (wl_iovar_get_u32(drv, name, &cur) < 0 || cur != v))
		ret = -1;
	return ret;
}


static int wpa_driver_wl_get_bssid(void *priv, u8 *bssid)
{
	struct wpa_driver_wl_data *drv = priv;

	os_memset(bssid, 0, ETH_ALEN);
	/* fails with EINVAL (BCME_NOTASSOCIATED) until associated */
	return wl_ioctl_raw(drv, WLC_GET_BSSID, bssid, ETH_ALEN, 0, 1) < 0 ?
		-1 : 0;
}


static int wpa_driver_wl_get_ssid(void *priv, u8 *ssid)
{
	struct wpa_driver_wl_data *drv = priv;
	struct {
		u32 len;
		u8 ssid[SSID_MAX_LEN];
	} s;

	os_memset(&s, 0, sizeof(s));
	if (wl_ioctl(drv, WLC_GET_SSID, &s, sizeof(s), 0) < 0 ||
	    s.len > SSID_MAX_LEN)
		return -1;
	os_memcpy(ssid, s.ssid, s.len);
	return s.len;
}


static int wpa_driver_wl_set_key(void *priv,
				 struct wpa_driver_set_key_params *params)
{
	struct wpa_driver_wl_data *drv = priv;
	struct wl_wsec_key key;
	int pairwise, ret;

	if (params->alg == WPA_ALG_NONE)
		return 0; /* the firmware drops keys on disassociation */
	if (params->alg == WPA_ALG_BIP_CMAC_128 && params->key_len == 16 &&
	    (params->key_idx == 4 || params->key_idx == 5)) {
		os_memset(&key, 0, sizeof(key));
		key.index = params->key_idx;
		key.len = params->key_len;
		os_memcpy(key.data, params->key, params->key_len);
		key.algo = drv->bip_algo;
		if (params->seq && params->seq_len == 6) {
			key.rxiv.lo = WPA_GET_LE16(params->seq);
			key.rxiv.hi = WPA_GET_LE32(params->seq + 2);
			key.iv_initialized = 1;
		}
		ret = wl_iovar_set(drv, "wsec_key", &key, sizeof(key));
		forced_memzero(&key, sizeof(key));
		/* Not fatal: without the IGTK only protected group-addressed
		 * management frames from the AP go unchecked. */
		wpa_printf(ret < 0 ? MSG_INFO : MSG_DEBUG,
			   "wl: IGTK idx=%d algo=%u ret=%d%s", params->key_idx,
			   drv->bip_algo, ret,
			   ret < 0 ? " (ignored)" : "");
		return 0;
	}
	if (params->alg != WPA_ALG_CCMP || params->key_len != 16 ||
	    params->key_idx < 0 || params->key_idx > 3) {
		wpa_printf(MSG_INFO, "wl: unsupported key alg=%d len=%zu idx=%d",
			   params->alg, params->key_len, params->key_idx);
		return -1;
	}

	pairwise = (params->key_flag & KEY_FLAG_PAIRWISE) &&
		params->addr && !is_broadcast_ether_addr(params->addr);

	os_memset(&key, 0, sizeof(key));
	key.index = params->key_idx;
	key.len = params->key_len;
	os_memcpy(key.data, params->key, params->key_len);
	key.algo = CRYPTO_ALGO_AES_CCM;
	if (pairwise)
		os_memcpy(key.ea, params->addr, ETH_ALEN);
	else
		key.flags = WL_PRIMARY_KEY;
	/* A pairwise key starts at RSC 0; the VCNT-8 4366c0 10.10.131.85
	 * firmware rejects one with iv_initialized set (BCME_BADARG). */
	if (!pairwise && params->seq && params->seq_len == 6) {
		key.rxiv.lo = WPA_GET_LE16(params->seq);
		key.rxiv.hi = WPA_GET_LE32(params->seq + 2);
		key.iv_initialized = 1;
	}

	ret = wl_iovar_set(drv, "wsec_key", &key, sizeof(key));
	forced_memzero(&key, sizeof(key));
	if (pairwise && ret >= 0)
		drv->ptk_set = 1;
	if (!pairwise && ret >= 0)
		wl_grx_arm(drv, params->key, params->seq, params->seq_len);
	wpa_printf(MSG_DEBUG, "wl: %s CCMP key idx=%d ret=%d",
		   pairwise ? "pairwise" : "group", params->key_idx, ret);
	return ret < 0 ? -1 : 0;
}


static int wpa_driver_wl_deauthenticate(void *priv, const u8 *addr,
					u16 reason_code)
{
	struct wpa_driver_wl_data *drv = priv;

	drv->connecting = 0;
	drv->associated = 0;
	drv->sae_started = drv->sae_done = 0;
	eloop_cancel_timeout(wl_ext_auth_failed, drv, NULL);
	wl_grx_off(drv);
	return wl_ioctl(drv, WLC_DISASSOC, NULL, 0, 1) < 0 ? -1 : 0;
}


/* The firmware gave up a join (WLC_E_SET_SSID status: 1 fail, 2 timeout,
 * 3 no networks, ...), or the poll did (WL_JOIN_HOST_TIMEOUT). Report it as
 * an association reject so that wpa_supplicant retries now instead of after
 * its authentication timeout. Timed out (no AP answered: with patch 0003 not
 * counted toward the temporary disable) for status 2 and 3, the poll, and
 * kmod-wl-sta's status 1 (evsrc=dev) without an 802.11 status code (target
 * not found, or no answer); refused (counted, as before) for status 1 from
 * the firmware and kmod-wl-sta's status 1 with the AP's status code in the
 * reason (the module clears that code at every join: wl_sta_mlme_init in
 * arm_cb_start_join). A failure after the AP answered an SAE exchange is
 * refused too, whatever the firmware's status: the AP is there. */
static void wl_join_failed(struct wpa_driver_wl_data *drv, u32 status,
			   u32 reason)
{
	union wpa_event_data data;
	int refused = (status == 1 && (!drv->ev_dev || reason != 0)) ||
		drv->sae_heard;

	drv->connecting = 0;
	drv->sae_started = 0;
	drv->sae_done = 0;
	drv->sae_heard = 0;
	eloop_cancel_timeout(wl_sae_exchange_timeout, drv, NULL);
	if (status == WL_JOIN_HOST_TIMEOUT)
		wpa_printf(MSG_DEBUG, "wl: join failed (no association after %d polls)",
			   WL_JOIN_POLLS);
	else if (status == WL_JOIN_SAE_TIMEOUT)
		wpa_printf(MSG_DEBUG, "wl: join failed (no SAE frame from the AP in %d s)",
			   WL_SAE_EXCHANGE_SEC);
	else
		wpa_printf(MSG_DEBUG, "wl: join failed (SET_SSID status %u reason %u%s)",
			   status, reason, refused ? ", refused" : "");
	os_memset(&data, 0, sizeof(data));
	data.assoc_reject.bssid = is_zero_ether_addr(drv->target_bssid) ?
		NULL : drv->target_bssid;
	data.assoc_reject.status_code = refused && reason > 0 && reason < 0xffff ?
		reason : WLAN_STATUS_UNSPECIFIED_FAILURE;
	data.assoc_reject.timed_out = !refused;
	wpa_supplicant_event(drv->ctx, EVENT_ASSOC_REJECT, &data);
}


#ifdef CONFIG_SAE
static void wl_raise_ext_auth_start(struct wpa_driver_wl_data *drv,
				    const u8 *bssid, const char *why)
{
	union wpa_event_data data;

	if (drv->sae_started)
		return;
	drv->sae_started = 1;
	drv->sae_heard = 0;
	eloop_cancel_timeout(wl_sae_exchange_timeout, drv, NULL);
	eloop_register_timeout(WL_SAE_EXCHANGE_SEC, 0, wl_sae_exchange_timeout,
			       drv, NULL);
	os_memcpy(drv->target_bssid, bssid, ETH_ALEN);
	wpa_printf(MSG_DEBUG, "wl: SAE external auth start with " MACSTR " (%s)",
		   MAC2STR(bssid), why);
	os_memset(&data, 0, sizeof(data));
	data.external_auth.action = EXT_AUTH_START;
	data.external_auth.bssid = drv->target_bssid;
	data.external_auth.ssid = drv->ssid;
	data.external_auth.ssid_len = drv->ssid_len;
	data.external_auth.key_mgmt_suite = RSN_AUTH_KEY_MGMT_SAE;
	wpa_supplicant_event(drv->ctx, EVENT_EXTERNAL_AUTH, &data);
}


static void wl_event_rx_auth(struct wpa_driver_wl_data *drv, const u8 *peer,
			     const u8 *body, size_t body_len)
{
	union wpa_event_data data;
	struct ieee80211_hdr *hdr;
	u8 *frame;

	if (!drv->sae_started || drv->sae_done || body_len < 6 ||
	    WPA_GET_LE16(body) != WLAN_AUTH_SAE ||
	    !ether_addr_equal(peer, drv->target_bssid)) {
		wpa_printf(MSG_DEBUG, "wl: ignore auth event from " MACSTR
			   " (len %zu)", MAC2STR(peer), body_len);
		return;
	}
	frame = os_zalloc(IEEE80211_HDRLEN + body_len);
	if (!frame)
		return;
	hdr = (struct ieee80211_hdr *) frame;
	hdr->frame_control = IEEE80211_FC(WLAN_FC_TYPE_MGMT,
					  WLAN_FC_STYPE_AUTH);
	/* addr1 (own address) is not used by the external-auth receive path */
	os_memcpy(hdr->addr2, peer, ETH_ALEN);
	os_memcpy(hdr->addr3, peer, ETH_ALEN);
	os_memcpy(frame + IEEE80211_HDRLEN, body, body_len);
	wpa_printf(MSG_DEBUG, "wl: SAE auth frame from " MACSTR
		   " seq=%u status=%u len=%zu", MAC2STR(peer),
		   WPA_GET_LE16(body + 2), WPA_GET_LE16(body + 4), body_len);
	drv->sae_heard = 1;
	os_memset(&data, 0, sizeof(data));
	data.rx_mgmt.frame = frame;
	data.rx_mgmt.frame_len = IEEE80211_HDRLEN + body_len;
	wpa_supplicant_event(drv->ctx, EVENT_RX_MGMT, &data);
	os_free(frame);
}



/* our interface address, for the frames the backend rebuilds */
static int wl_own_addr(struct wpa_driver_wl_data *drv, u8 *addr)
{
	struct ifreq ifr;

	os_memset(&ifr, 0, sizeof(ifr));
	os_strlcpy(ifr.ifr_name, drv->ifname, sizeof(ifr.ifr_name));
	if (ioctl(drv->sock, SIOCGIFHWADDR, &ifr) < 0) {
		wpa_printf(MSG_DEBUG, "wl: SIOCGIFHWADDR: %s", strerror(errno));
		return -1;
	}
	os_memcpy(addr, ifr.ifr_hwaddr.sa_data, ETH_ALEN);
	return 0;
}


/* wpa_supplicant's Action frames (its SA Query Requests) to the "actframe"
 * iovar: wl_af_params (channel, dwell, BSSID, then da, LE16 len, packet id,
 * data = the body from the category on), sent cut to the used length. */
static int wpa_driver_wl_send_action(void *priv, unsigned int freq,
				     unsigned int wait, const u8 *dst,
				     const u8 *src, const u8 *bssid,
				     const u8 *data, size_t data_len,
				     int no_cck)
{
	struct wpa_driver_wl_data *drv = priv;
	u8 af[WL_AF_PARAMS_HDR + 256];
	int ret;

	(void) freq;
	(void) wait;
	(void) src;
	(void) no_cck;
	if (!data_len || data_len > sizeof(af) - WL_AF_PARAMS_HDR ||
	    data_len > WL_AF_DATA_MAX)
		return -1;
	os_memset(af, 0, WL_AF_PARAMS_HDR);
	os_memcpy(af + 8, bssid, ETH_ALEN);
	os_memcpy(af + 16, dst, ETH_ALEN);
	WPA_PUT_LE16(af + 22, data_len);
	os_memcpy(af + WL_AF_PARAMS_HDR, data, data_len);
	ret = wl_iovar_set(drv, "actframe", af, WL_AF_PARAMS_HDR + data_len);
	wpa_printf(MSG_DEBUG, "wl: Action frame to " MACSTR " category %u len %zu ret=%d",
		   MAC2STR(dst), data[0], data_len, ret);
	return ret < 0 ? -1 : 0;
}


/* kmod-wl-sta posts a verified Deauthentication/Disassociation with the
 * frame's reason, or (status WL_STA_EVST_UNPROT) an unprotected one it
 * dropped while PMF is active: wpa_supplicant then decides on SA Query
 * (sme_event_unprot_disconnect: reason 6/7 only, rate limited). */
static void wl_event_disconnect(struct wpa_driver_wl_data *drv, int deauth,
				u32 status, u32 reason, const u8 *peer)
{
	union wpa_event_data data;
	u8 own[ETH_ALEN];

	os_memset(&data, 0, sizeof(data));
	if (status == WL_STA_EVST_UNPROT) {
		if (wl_own_addr(drv, own) < 0)
			return;
		if (deauth) {
			data.unprot_deauth.sa = peer;
			data.unprot_deauth.da = own;
			data.unprot_deauth.reason_code = (u16) reason;
		} else {
			data.unprot_disassoc.sa = peer;
			data.unprot_disassoc.da = own;
			data.unprot_disassoc.reason_code = (u16) reason;
		}
		wpa_printf(MSG_DEBUG, "wl: unprotected %s from " MACSTR
			   " dropped by the driver (reason %u)",
			   deauth ? "deauth" : "disassoc", MAC2STR(peer), reason);
		wpa_supplicant_event(drv->ctx, deauth ? EVENT_UNPROT_DEAUTH :
				     EVENT_UNPROT_DISASSOC, &data);
		return;
	}
	if (status != 0 || !drv->associated)
		return;
	drv->associated = 0;
	drv->lost_polls = 0;
	wl_grx_off(drv);
	wpa_printf(MSG_DEBUG, "wl: %s from " MACSTR " (reason %u)",
		   deauth ? "deauth" : "disassoc", MAC2STR(peer), reason);
	if (deauth) {
		data.deauth_info.addr = peer;
		data.deauth_info.reason_code = (u16) reason;
	} else {
		data.disassoc_info.addr = peer;
		data.disassoc_info.reason_code = (u16) reason;
	}
	wpa_supplicant_event(drv->ctx, deauth ? EVENT_DEAUTH : EVENT_DISASSOC,
			     &data);
}


/* WLC_E_ACTION_FRAME_RX: wl_event_rx_frame_data_t, then the Action body from
 * the category on; rebuild the header (DA = us, SA = the peer, BSSID = the
 * AP) for EVENT_RX_MGMT. */
static void wl_event_rx_action(struct wpa_driver_wl_data *drv, const u8 *peer,
			       const u8 *data, size_t datalen)
{
	union wpa_event_data ev;
	struct ieee80211_hdr *hdr;
	size_t blen;
	u8 *frame;

	if (datalen <= WL_RX_FRAME_DATA_LEN)
		return;
	blen = datalen - WL_RX_FRAME_DATA_LEN;
	frame = os_zalloc(IEEE80211_HDRLEN + blen);
	if (!frame)
		return;
	hdr = (struct ieee80211_hdr *) frame;
	hdr->frame_control = IEEE80211_FC(WLAN_FC_TYPE_MGMT,
					  WLAN_FC_STYPE_ACTION);
	if (wl_own_addr(drv, hdr->addr1) < 0) {
		os_free(frame);
		return;
	}
	os_memcpy(hdr->addr2, peer, ETH_ALEN);
	os_memcpy(hdr->addr3, is_zero_ether_addr(drv->target_bssid) ?
		  peer : drv->target_bssid, ETH_ALEN);
	os_memcpy(frame + IEEE80211_HDRLEN, data + WL_RX_FRAME_DATA_LEN, blen);
	wpa_printf(MSG_DEBUG, "wl: Action frame from " MACSTR
		   " category %u len %zu", MAC2STR(peer),
		   frame[IEEE80211_HDRLEN], blen);
	os_memset(&ev, 0, sizeof(ev));
	ev.rx_mgmt.frame = frame;
	ev.rx_mgmt.frame_len = IEEE80211_HDRLEN + blen;
	wpa_supplicant_event(drv->ctx, EVENT_RX_MGMT, &ev);
	os_free(frame);
}


/* One message per read(); read() returns 0 when the queue is empty. The
 * embedded wl_event_msg_t starts at +24 and its scalars are big-endian. */
static void wl_event_receive(int sock, void *eloop_ctx, void *sock_ctx)
{
	struct wpa_driver_wl_data *drv = eloop_ctx;
	u8 buf[WL_EVENT_BUF];
	int i;

	for (i = 0; i < 32; i++) {
		ssize_t len = read(sock, buf, sizeof(buf));
		u32 et, status, reason, datalen;
		const u8 *peer, *data;

		if (len <= 0)
			return;
		if (len < WL_EVENT_HDR) {
			wpa_printf(MSG_DEBUG, "wl: short event (%zd bytes)", len);
			continue;
		}
		/* the tee also carries hostapd's own interfaces */
		if (os_strncmp((const char *) buf + 54,
				drv->evif[0] ? drv->evif : drv->ifname, 16) != 0) {
			wpa_printf(MSG_EXCESSIVE, "wl: event %u for ifname=%.16s bsscfg=%u (not ours)",
				   WPA_GET_BE32(buf + 28), (const char *) buf + 54, buf[71]);
			drv->ev_other++;
			continue;
		}
		et = WPA_GET_BE32(buf + 28);
		status = WPA_GET_BE32(buf + 32);
		reason = WPA_GET_BE32(buf + 36);
		datalen = WPA_GET_BE32(buf + 44);
		peer = buf + 48;
		data = buf + WL_EVENT_HDR;
		wpa_printf(MSG_DEBUG, "wl: event %u status=%u reason=%u flags=0x%x "
			   "peer=" MACSTR " ifname=%.16s bsscfg=%u datalen=%u",
			   et, status, reason, WPA_GET_BE16(buf + 26),
			   MAC2STR(peer), (const char *) buf + 54, buf[71],
			   datalen);
		if (datalen > (size_t) len - WL_EVENT_HDR) {
			wpa_printf(MSG_DEBUG, "wl: event data truncated (%zd bytes)",
				   len);
			continue;
		}
		wpa_hexdump(MSG_MSGDUMP, "wl: event data", data, datalen);

		switch (et) {
		case WLC_E_EXT_AUTH_START:
			/* a late one, after the join ended, starts nothing */
			if (!drv->sae || !drv->connecting)
				break;
			if (datalen >= 42 && is_zero_ether_addr(peer))
				peer = data + 36;
			if (!is_zero_ether_addr(drv->fixed_bssid) &&
			    !ether_addr_equal(peer, drv->fixed_bssid)) {
				wpa_printf(MSG_DEBUG, "wl: ext auth start for another BSSID");
				break;
			}
			wl_raise_ext_auth_start(drv, peer, "event 193");
			break;
		case WLC_E_AUTH:
			wl_event_rx_auth(drv, peer, data, datalen);
			break;
		case WLC_E_DEAUTH_IND:
		case WLC_E_DISASSOC_IND:
			wl_event_disconnect(drv, et == WLC_E_DEAUTH_IND,
					    status, reason, peer);
			break;
		case WLC_E_ACTION_FRAME_RX:
			wl_event_rx_action(drv, peer, data, datalen);
			break;
		case WLC_E_ASSOC:
			/* the BSSID poll reports the association */
			break;
		case WLC_E_LINK:
			if (WPA_GET_BE16(buf + 26) & WLC_E_LINK_UP_FLAG) {
				/* report it now rather than at the next poll:
				 * the AP's first EAPOL-Key frame follows at once
				 * and was lost while the poll lagged (~1 s) */
				wl_check_assoc(drv);
			} else if (drv->associated) {
				drv->associated = 0;
				drv->lost_polls = 0;
				wl_grx_off(drv);
				wpa_printf(MSG_DEBUG, "wl: link down event (reason %u)",
					   reason);
				wpa_supplicant_event(drv->ctx, EVENT_DISASSOC, NULL);
			}
			break;
		case WLC_E_SET_SSID:
			if (status != 0 && drv->connecting && !drv->associated)
				wl_join_failed(drv, status, reason);
			break;
		}
	}
}


/* Stock dhd enables firmware events 0-191 only (a 24-byte event_msgs_ext),
 * so set the external-auth start bit (193) in the firmware's mask. */
static int wl_enable_ext_auth_event(struct wpa_driver_wl_data *drv)
{
	static const char name[] = "event_msgs_ext";
	u8 buf[sizeof(name) + 4 + WL_EVENT_MASK_MAX];
	u8 *ev = buf + sizeof(name);
	u8 mask[WL_EVENT_MASK_MAX];
	size_t len, need = WLC_E_EXT_AUTH_START / 8 + 1;

	os_memset(buf, 0, sizeof(buf));
	os_memcpy(buf, name, sizeof(name));
	ev[0] = EVENTMSGS_VER;
	ev[2] = WL_EVENT_MASK_MAX;	/* mask bytes wanted */
	if (wl_ioctl(drv, WLC_GET_VAR, buf, sizeof(buf), 0) < 0)
		return -1;
	/* The reply replaces the buffer: ver, command, len, maxgetsize, mask.
	 * Never write back a mask that lacks dhd's own events. */
	len = buf[2];
	if (len < 16 || len > WL_EVENT_MASK_MAX ||
	    !(buf[4] & BIT(WLC_E_AUTH))) {
		wpa_printf(MSG_ERROR, "wl: unexpected event_msgs_ext reply (len %zu)",
			   len);
		return -1;
	}
	os_memset(mask, 0, sizeof(mask));
	os_memcpy(mask, buf + 4, len);
	if (mask[WLC_E_EXT_AUTH_START / 8] & BIT(WLC_E_EXT_AUTH_START % 8)) {
		wpa_printf(MSG_DEBUG, "wl: event %d already enabled",
			   WLC_E_EXT_AUTH_START);
		return 0;
	}
	mask[WLC_E_EXT_AUTH_START / 8] |= BIT(WLC_E_EXT_AUTH_START % 8);
	if (len < need)
		len = need;
	ev[0] = EVENTMSGS_VER;
	ev[1] = EVENTMSGS_SET_MASK;
	ev[2] = len;
	ev[3] = 0;
	os_memcpy(ev + 4, mask, len);
	if (wl_iovar_set(drv, name, ev, 4 + len) < 0)
		return -1;
	wpa_printf(MSG_DEBUG, "wl: enabled event %d (mask %zu bytes)",
		   WLC_E_EXT_AUTH_START, len);
	return 0;
}


/* Remove the socket path we bound, but only while it is still our socket: another reader that took the path
 * after us (unlink + bind) keeps it. Sharing tee slot 0 with the WPA3 sidecar left the sidecar bound to a
 * deleted path after every SAE run. */
static void wl_event_unlink_own(struct wpa_driver_wl_data *drv)
{
	struct stat st;

	if (!drv->ev_bound[0])
		return;
	if (lstat(drv->ev_bound, &st) == 0 && S_ISSOCK(st.st_mode) &&
	    st.st_dev == drv->ev_bound_dev && st.st_ino == drv->ev_bound_ino)
		unlink(drv->ev_bound);
	else
		wpa_printf(MSG_DEBUG, "wl: %s is no longer our socket; left alone",
			   drv->ev_bound);
	drv->ev_bound[0] = '\0';
}


static void wl_event_close(struct wpa_driver_wl_data *drv)
{
	if (drv->evfd < 0)
		return;
	eloop_unregister_read_sock(drv->evfd);
	close(drv->evfd);
	drv->evfd = -1;
	wl_event_unlink_own(drv);
	if (drv->ev_tee) {
		/* hostapd read these, so its own event path kept working */
		wpa_printf(MSG_DEBUG, "wl: tee carried %u events for other interfaces",
			   drv->ev_other);
		drv->ev_other = 0;
	}
}


/* True if the stock hostapd (which holds /dev/dhd_event) is running. */
static int wl_hostapd_running(void)
{
	char buf[16];
	int fd, pid;
	ssize_t len;

	fd = open(HOSTAPD_PID_FILE, O_RDONLY);
	if (fd < 0)
		return 0;
	len = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (len <= 0)
		return 0;
	buf[len] = '\0';
	pid = atoi(buf);
	return pid > 1 && (kill(pid, 0) == 0 || errno == EPERM);
}


/* Bind our own AF_UNIX datagram socket and receive events on it. Used both for
 * evsrc=tee (dhd_event_tee.so posts hostapd's dongle events here) and for
 * evsrc=wlsock, where the NIC wl.ko / kmod-wl-sta userspace relay posts its
 * synthesized WLC_E_* events. Same datagram
 * format in both cases: a bcm_event_t that wl_event_receive() parses. */
static int wl_event_open_sock(struct wpa_driver_wl_data *drv, const char *path)
{
	struct sockaddr_un addr;
	struct stat st;
	int rcvbuf = 256 * 1024, probe;

	os_memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	os_strlcpy(addr.sun_path, path, sizeof(addr.sun_path));
	/* A path someone still receives on belongs to another reader: taking it (unlink + bind) would cut that
	 * reader off without an error. Only a dead path (nobody bound, ECONNREFUSED) is removed. */
	probe = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (probe >= 0) {
		int busy = connect(probe, (struct sockaddr *) &addr,
				   sizeof(addr)) == 0;

		close(probe);
		if (busy) {
			wpa_printf(MSG_ERROR, "wl: %s is in use by another reader; give this one its own driver_param evpath=",
				   path);
			return -1;
		}
	}
	drv->evfd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
			   0);
	if (drv->evfd < 0) {
		wpa_printf(MSG_ERROR, "wl: event socket: %s", strerror(errno));
		return -1;
	}
	unlink(path);
	if (bind(drv->evfd, (struct sockaddr *) &addr, sizeof(addr)) < 0 ||
	    chmod(path, 0600) < 0 || lstat(path, &st) < 0) {
		wpa_printf(MSG_ERROR, "wl: %s: %s", path, strerror(errno));
		close(drv->evfd);
		drv->evfd = -1;
		return -1;
	}
	os_strlcpy(drv->ev_bound, path, sizeof(drv->ev_bound));
	drv->ev_bound_dev = st.st_dev;
	drv->ev_bound_ino = st.st_ino;
	setsockopt(drv->evfd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
	if (eloop_register_read_sock(drv->evfd, wl_event_receive, drv,
				     NULL) < 0) {
		close(drv->evfd);
		drv->evfd = -1;
		wl_event_unlink_own(drv);
		return -1;
	}
	wpa_printf(MSG_DEBUG, "wl: receiving %s events on %s",
		   drv->ev_wlsock ? "wl-sta" : "hostapd's", path);
	return 0;
}


static int wl_event_open(struct wpa_driver_wl_data *drv)
{
	u8 buf[WL_EVENT_BUF];
	int n = 0;

	if (drv->evfd >= 0)
		return 0;
	if (drv->ev_wlsock) {
		if (!drv->ev_path[0])
			os_strlcpy(drv->ev_path, "/var/run/wl_sta.event",
				   sizeof(drv->ev_path));
		return wl_event_open_sock(drv, drv->ev_path);
	}
	if (drv->ev_dev) {
		/* kmod-wl-sta: one bcm_event_t per read(), nobody else reads it */
		if (!drv->ev_path[0])
			os_strlcpy(drv->ev_path, "/dev/wl_sta_event",
				   sizeof(drv->ev_path));
		drv->evfd = open(drv->ev_path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
		if (drv->evfd < 0) {
			wpa_printf(MSG_ERROR, "wl: %s: %s", drv->ev_path,
				   strerror(errno));
			return -1;
		}
		/* drop records queued before this association */
		while (n < 256 && read(drv->evfd, buf, sizeof(buf)) > 0)
			n++;
		if (n)
			wpa_printf(MSG_DEBUG, "wl: dropped %d queued events", n);
		if (eloop_register_read_sock(drv->evfd, wl_event_receive, drv,
					     NULL) < 0) {
			close(drv->evfd);
			drv->evfd = -1;
			return -1;
		}
		wpa_printf(MSG_DEBUG, "wl: receiving wl-sta events from %s",
			   drv->ev_path);
		return 0;
	}
	if (drv->ev_tee)
		return wl_event_open_sock(drv, drv->ev_path[0] ? drv->ev_path :
					  WL_EVENT_TEE);
	/* A second open succeeds, but would steal hostapd's events, and our
	 * close would stop the queue for hostapd too. */
	if (wl_hostapd_running()) {
		wpa_printf(MSG_ERROR, "wl: hostapd holds %s; preload dhd_event_tee.so into hostapd and use driver_param evsrc=tee",
			   WL_EVENT_DEV);
		return -1;
	}
	drv->evfd = open(WL_EVENT_DEV, O_RDONLY | O_NONBLOCK);
	if (drv->evfd < 0) {
		wpa_printf(MSG_ERROR, "wl: %s: %s (SAE needs the event device; "
			   "is hostapd holding it?)", WL_EVENT_DEV,
			   strerror(errno));
		return -1;
	}
	/* drop stale messages queued before this association */
	while (n < 256 && read(drv->evfd, buf, sizeof(buf)) > 0)
		n++;
	if (n)
		wpa_printf(MSG_DEBUG, "wl: dropped %d queued events", n);
	if (eloop_register_read_sock(drv->evfd, wl_event_receive, drv,
				     NULL) < 0) {
		close(drv->evfd);
		drv->evfd = -1;
		return -1;
	}
	return 0;
}


static int wpa_driver_wl_send_mlme(void *priv, const u8 *data,
				   size_t data_len, int noack,
				   unsigned int freq, const u16 *csa_offs,
				   size_t csa_offs_len, int no_encrypt,
				   unsigned int wait, int link_id)
{
	struct wpa_driver_wl_data *drv = priv;
	const struct ieee80211_mgmt *mgmt = (const struct ieee80211_mgmt *) data;
	u8 *frame;
	int ret;

	if (!drv->sae || data_len < IEEE80211_HDRLEN + 6 ||
	    WLAN_FC_GET_TYPE(le_to_host16(mgmt->frame_control)) !=
	    WLAN_FC_TYPE_MGMT ||
	    WLAN_FC_GET_STYPE(le_to_host16(mgmt->frame_control)) !=
	    WLAN_FC_STYPE_AUTH) {
		wpa_printf(MSG_DEBUG, "wl: send_mlme: only SAE auth frames are supported");
		return -1;
	}
	frame = os_memdup(data, data_len);
	if (!frame)
		return -1;
	/* the firmware sends to Address1 and replaces Address2/3 itself */
	os_memcpy(frame + 4, drv->target_bssid, ETH_ALEN);
	ret = wl_ioctl(drv, WLC_SAE_AUTH_FRAME, frame, data_len, drv->mlme_set);
	wpa_printf(MSG_DEBUG, "wl: SAE auth frame to " MACSTR " seq=%u status=%u "
		   "len=%zu ret=%d", MAC2STR(drv->target_bssid),
		   WPA_GET_LE16(frame + IEEE80211_HDRLEN + 2),
		   WPA_GET_LE16(frame + IEEE80211_HDRLEN + 4), data_len, ret);
	os_free(frame);
	return ret < 0 ? -1 : 0;
}


/* The SAE exchange failed: give up the join and report it as refused by the
 * AP, so that wpa_supplicant retries with its own backoff instead of waiting
 * out its 60 s authentication timeout. Not marked as timed out: that would
 * keep a PMKSA cache entry. Deferred, because the status comes from inside
 * wpa_supplicant's SAE code. */
static void wl_ext_auth_failed(void *eloop_ctx, void *timeout_ctx)
{
	struct wpa_driver_wl_data *drv = eloop_ctx;
	union wpa_event_data data;

	wpa_printf(MSG_DEBUG, "wl: join failed (SAE status %u)",
		   drv->sae_status);
	os_memset(&data, 0, sizeof(data));
	data.assoc_reject.bssid = drv->target_bssid;
	data.assoc_reject.status_code = drv->sae_status;
	wpa_supplicant_event(drv->ctx, EVENT_ASSOC_REJECT, &data);
}


static int wl_ext_auth_give_up(struct wpa_driver_wl_data *drv, u16 status)
{
	drv->sae_started = drv->sae_done = 0;
	drv->sae_heard = 0;
	drv->connecting = 0;
	drv->sae_status = status;
	eloop_cancel_timeout(wl_sae_exchange_timeout, drv, NULL);
	eloop_cancel_timeout(wl_ext_auth_failed, drv, NULL);
	eloop_register_timeout(0, 0, wl_ext_auth_failed, drv, NULL);
	return wl_ioctl(drv, WLC_DISASSOC, NULL, 0, 1) < 0 ? -1 : 0;
}


static int wpa_driver_wl_send_external_auth_status(void *priv,
						   struct external_auth *params)
{
	struct wpa_driver_wl_data *drv = priv;
	struct wl_scb_assoc sa;
	int ret;

	wpa_printf(MSG_DEBUG, "wl: SAE external auth status %u", params->status);
	if (params->status == WLAN_STATUS_SUCCESS) {
		/* The firmware's post-auth timer is 350 ms. */
		os_memset(&sa, 0, sizeof(sa));
		sa.ssid_len = host_to_le32(drv->ssid_len);
		os_memcpy(sa.ssid, drv->ssid, drv->ssid_len);
		os_memcpy(sa.bssid, drv->target_bssid, ETH_ALEN);
		ret = wl_iovar_set(drv, "scb_assoc", &sa, sizeof(sa));
		if (ret < 0) {
			wpa_printf(MSG_INFO, "wl: scb_assoc failed; the firmware will not associate");
			wl_ext_auth_give_up(drv, WLAN_STATUS_UNSPECIFIED_FAILURE);
			return -1;
		}
		drv->sae_done = 1;
		eloop_cancel_timeout(wl_sae_exchange_timeout, drv, NULL);
		return 0;
	}
	if (!drv->sae_started || drv->sae_done) {
		wpa_printf(MSG_DEBUG, "wl: no SAE exchange is running; ignored");
		return 0;
	}
	return wl_ext_auth_give_up(drv, params->status);
}


/* The SAE exchange did not finish in WL_SAE_EXCHANGE_SEC. If the AP sent any
 * SAE frame it is there, and an exchange it does not complete is a refusal
 * (counted: a wrong password whose rejection never arrives still backs off);
 * if it sent nothing, the join timed out like one that found no AP. */
static void wl_sae_exchange_timeout(void *eloop_ctx, void *timeout_ctx)
{
	struct wpa_driver_wl_data *drv = eloop_ctx;

	if (!drv->sae_started || drv->sae_done)
		return;
	if (drv->sae_heard) {
		wpa_printf(MSG_DEBUG, "wl: SAE exchange with " MACSTR
			   " not finished after %d s (the AP answered)",
			   MAC2STR(drv->target_bssid), WL_SAE_EXCHANGE_SEC);
		wl_ext_auth_give_up(drv, WLAN_STATUS_UNSPECIFIED_FAILURE);
		return;
	}
	wl_ioctl(drv, WLC_DISASSOC, NULL, 0, 1);
	wl_join_failed(drv, WL_JOIN_SAE_TIMEOUT, 0);
}
#else /* CONFIG_SAE */
static void wl_sae_exchange_timeout(void *eloop_ctx, void *timeout_ctx)
{
}



static void wl_ext_auth_failed(void *eloop_ctx, void *timeout_ctx)
{
}


static int wl_enable_ext_auth_event(struct wpa_driver_wl_data *drv)
{
	return -1;
}


static void wl_event_close(struct wpa_driver_wl_data *drv)
{
}


static int wl_event_open(struct wpa_driver_wl_data *drv)
{
	return -1;
}
#endif /* CONFIG_SAE */


static int wpa_driver_wl_associate(void *priv,
				   struct wpa_driver_associate_params *params)
{
	struct wpa_driver_wl_data *drv = priv;
	struct wl_join_params join;
	const u8 *bssid;
	u32 mfp, auth, wpa_auth;
	size_t len;
	int sae = 0, psk_sha256;

#ifdef CONFIG_SAE
	sae = params->key_mgmt_suite == WPA_KEY_MGMT_SAE;
#endif /* CONFIG_SAE */
	psk_sha256 = params->key_mgmt_suite == WPA_KEY_MGMT_PSK_SHA256;
	if (!params->ssid || params->ssid_len < 1 ||
	    params->ssid_len > SSID_MAX_LEN ||
	    params->pairwise_suite != WPA_CIPHER_CCMP ||
	    (params->key_mgmt_suite != WPA_KEY_MGMT_PSK && !psk_sha256 &&
	     !sae) ||
	    params->wpa_ie_len > 256) {
		wpa_printf(MSG_INFO,
			   "wl: only WPA2-PSK, WPA2-PSK-SHA256 or SAE with CCMP is supported (key_mgmt=0x%x pairwise=0x%x)",
			   params->key_mgmt_suite, params->pairwise_suite);
		return -1;
	}
	if (sae && params->mgmt_frame_protection != MGMT_FRAME_PROTECTION_REQUIRED &&
	    params->mgmt_frame_protection != MGMT_FRAME_PROTECTION_OPTIONAL) {
		wpa_printf(MSG_INFO, "wl: SAE needs PMF (ieee80211w=1 or 2)");
		return -1;
	}

	drv->connecting = 0;
	drv->associated = 0;
	drv->lost_polls = 0;
	wl_grx_off(drv);
	drv->sae = sae;
	drv->sae_started = drv->sae_done = 0;
	drv->sae_heard = 0;
	eloop_cancel_timeout(wl_sae_exchange_timeout, drv, NULL);
	os_memcpy(drv->ssid, params->ssid, params->ssid_len);
	drv->ssid_len = params->ssid_len;
	eloop_cancel_timeout(wl_ext_auth_failed, drv, NULL);

	if (sae || drv->events_always || drv->ev_wlsock || drv->ev_dev) {
		if (wl_event_open(drv) < 0 && sae)
			return -1;
		if (sae && wl_enable_ext_auth_event(drv) < 0) {
			wpa_printf(MSG_ERROR, "wl: cannot enable the external-auth event");
			return -1;
		}
	} else {
		wl_event_close(drv);
	}

	if (sae)
		wpa_auth = WPA3_AUTH_SAE_PSK;
	else if (psk_sha256)
		wpa_auth = drv->psk256_auth;
	else
		wpa_auth = WPA2_AUTH_PSK;
	if (wl_ioctl(drv, WLC_DISASSOC, NULL, 0, 1) < 0 ||
	    wl_set_int(drv, WLC_SET_INFRA, 1) < 0 ||
	    wl_set_int(drv, WLC_SET_AUTH, 0) < 0 ||
	    wl_set_int(drv, WLC_SET_WSEC, AES_ENABLED |
		       (psk_sha256 ? drv->psk256_wsec : 0)) < 0 ||
	    wl_set_int(drv, WLC_SET_WPA_AUTH, wpa_auth) < 0)
		return -1;

	/* The bsscfg auth type is written only by the "auth" iovar (SAE = 3).
	 * Older firmware lacks it, which is fine for open authentication. */
	auth = sae ? WL_AUTH_SAE : WL_AUTH_OPEN;
	if (wl_iovar_set(drv, "auth", &auth, sizeof(auth)) < 0 && sae)
		return -1;

	/* Without PMF keep the firmware from advertising MFPC in its own RSN
	 * IE. Older firmware lacks "mfp". */
	switch (params->mgmt_frame_protection) {
	case MGMT_FRAME_PROTECTION_REQUIRED:
		mfp = 2;
		break;
	case MGMT_FRAME_PROTECTION_OPTIONAL:
		mfp = 1;
		break;
	default:
		mfp = 0;
		break;
	}
	if (wl_iovar_set(drv, "mfp", &mfp, sizeof(mfp)) < 0 && mfp)
		return -1;

	if (drv->map >= 0 && wl_iovar_set_u32_down(drv, "map", drv->map) < 0) {
		wpa_printf(MSG_ERROR, "wl: map=%d refused", drv->map);
		return -1;
	}
	if (drv->map_profile >= 0 &&
	    wl_iovar_set_u32_down(drv, "map_profile", drv->map_profile) < 0) {
		wpa_printf(MSG_ERROR, "wl: map_profile=%d refused", drv->map_profile);
		return -1;
	}
	if (drv->dwds >= 0 &&
	    wl_iovar_set_u32_down(drv, "dwds", drv->dwds) < 0) {
		wpa_printf(MSG_ERROR, "wl: dwds=%d refused", drv->dwds);
		return -1;
	}

	if (wl_iovar_set(drv, "wpaie", params->wpa_ie, params->wpa_ie_len) < 0)
		wpa_printf(MSG_INFO,
			   "wl: wpaie unavailable; firmware builds the RSN IE");

	os_free(drv->wpa_ie);
	drv->wpa_ie = os_memdup(params->wpa_ie, params->wpa_ie_len);
	drv->wpa_ie_len = drv->wpa_ie ? params->wpa_ie_len : 0;

	bssid = params->bssid;
	if (!bssid && !is_zero_ether_addr(drv->fixed_bssid))
		bssid = drv->fixed_bssid;
	if (bssid)
		os_memcpy(drv->target_bssid, bssid, ETH_ALEN);
	else
		os_memset(drv->target_bssid, 0, ETH_ALEN);

	os_memset(&join, 0, sizeof(join));
	join.ssid_len = params->ssid_len;
	os_memcpy(join.ssid, params->ssid, params->ssid_len);
	len = offsetof(struct wl_join_params, bssid);
	if (bssid) {
		os_memcpy(join.bssid, bssid, ETH_ALEN);
		len = offsetof(struct wl_join_params, chanspec_list);
	}
	if (drv->joinchan_cur) {
		/* A STA beside an AP on the same radio: a full join scan takes
		 * the radio off-channel for ~2.3 s, so the AP's own clients lose
		 * its beacons (a station that keeps
		 * the backhaul AP up dropped, and the two links fed each other's
		 * failures). Scan only the radio's current control channel. */
		unsigned int f = wl_current_freq(drv);

		if (f) {
			u16 ch = f > 4000 ? (f - 5000) / 5 : (f == 2484 ? 14 : (f - 2407) / 5);

			if (!bssid)
				os_memset(join.bssid, 0xff, ETH_ALEN);
			join.chanspec_num = 1;
			join.chanspec_list[0] = WL_CHSPEC_BW_20 | ch |
				(f > 4000 ? WL_CHSPEC_BAND_5G : WL_CHSPEC_BAND_2G);
			len = sizeof(join);
			wpa_printf(MSG_DEBUG, "wl: join scan on chanspec 0x%04x only",
				   join.chanspec_list[0]);
		} else {
			wpa_printf(MSG_INFO, "wl: joinchan=cur: radio channel unknown, full join scan");
		}
	}
	drv->join_freq = drv->samechan_kick ? wl_current_freq(drv) : 0;
	if (wl_ioctl(drv, WLC_SET_SSID, &join, len, 1) < 0)
		return -1;
	drv->connecting = 1;
	drv->join_polls = 0;
	return 0;
}


/* Primary channel of the current association, as a frequency (0 if unknown) */
static unsigned int wl_current_freq(struct wpa_driver_wl_data *drv)
{
	struct {
		s32 hw_channel;
		s32 target_channel;
		s32 scan_channel;
	} ci;

	os_memset(&ci, 0, sizeof(ci));
	if (wl_ioctl(drv, WLC_GET_CHANNEL, &ci, sizeof(ci), 0) < 0)
		return 0;
	if (ci.hw_channel >= 1 && ci.hw_channel <= 13)
		return 2407 + 5 * ci.hw_channel;
	if (ci.hw_channel == 14)
		return 2484;
	if (ci.hw_channel >= 32 && ci.hw_channel <= 177)
		return 5000 + 5 * ci.hw_channel;
	return 0;
}


/* samechan_kick: one short single-channel scan away from the 2.4 GHz home
 * channel (wl_scan_params_t: 64 fixed bytes, then the chanspec list) */
static void wl_samechan_kick(struct wpa_driver_wl_data *drv, unsigned int freq)
{
	u8 p[64 + 2];
	u16 ch, kick;

	if (freq < 2412 || freq > 2472) {
		wpa_printf(MSG_DEBUG, "wl: samechan_kick: %u MHz is not a 2.4 GHz channel 1-13, no kick", freq);
		return;
	}
	ch = (freq - 2407) / 5;
	kick = ch <= 6 ? ch + 5 : ch - 5;
	os_memset(p, 0, sizeof(p));
	os_memset(p + 36, 0xff, ETH_ALEN);	/* bssid: any */
	p[42] = 2;				/* bss_type: any */
	WPA_PUT_LE32(p + 44, (u32) -1);		/* nprobes: default */
	WPA_PUT_LE32(p + 48, 20);		/* active_time ms */
	WPA_PUT_LE32(p + 52, 20);		/* passive_time ms */
	WPA_PUT_LE32(p + 56, (u32) -1);		/* home_time: default */
	WPA_PUT_LE32(p + 60, 1);		/* one channel, no SSIDs */
	WPA_PUT_LE16(p + 64, WL_CHSPEC_BW_20 | WL_CHSPEC_BAND_2G | kick);
	if (wl_ioctl(drv, WLC_SCAN, p, sizeof(p), 1) < 0)
		wpa_printf(MSG_INFO, "wl: samechan_kick: scan of channel %u rejected", kick);
	else
		wpa_printf(MSG_DEBUG, "wl: samechan_kick: joined on the home channel %u, scanned channel %u for 20 ms",
			   ch, kick);
}


/* samechan_kick: an association the join-time check didn't catch, still
 * without a pairwise key WL_KICK_WATCH_MS later */
static void wl_kick_watch(void *eloop_ctx, void *timeout_ctx)
{
	struct wpa_driver_wl_data *drv = eloop_ctx;

	if (!drv->associated || drv->ptk_set)
		return;
	wpa_printf(MSG_DEBUG, "wl: samechan_kick: no pairwise key %d ms after association, kicking",
		   WL_KICK_WATCH_MS);
	wl_samechan_kick(drv, drv->kick_freq);
}


static void wl_report_assoc(struct wpa_driver_wl_data *drv, const u8 *bssid)
{
	union wpa_event_data data;
	u8 *buf;
	u32 version, length, ie_len;
	u16 ie_off;

	buf = os_zalloc(WL_BSS_INFO_BUF);
	if (!buf)
		return;
	WPA_PUT_LE32(buf, WL_BSS_INFO_BUF);
	if (wl_ioctl(drv, WLC_GET_BSS_INFO, buf, WL_BSS_INFO_BUF, 0) < 0)
		goto out;

	/* the reply starts with a u32 count/length word, then wl_bss_info */
	version = WPA_GET_LE32(buf + 4 + BSS_INFO_VERSION_OFF);
	length = WPA_GET_LE32(buf + 4 + BSS_INFO_LENGTH_OFF);
	ie_off = WPA_GET_LE16(buf + 4 + BSS_INFO_IE_OFFSET_OFF);
	ie_len = WPA_GET_LE32(buf + 4 + BSS_INFO_IE_LENGTH_OFF);
	if (version != WL_BSS_INFO_VERSION || length > WL_BSS_INFO_BUF - 4 ||
	    ie_off < BSS_INFO_FIXED_LEN || ie_off > length ||
	    length - ie_off < ie_len ||
	    os_memcmp(buf + 4 + BSS_INFO_BSSID_OFF, bssid, ETH_ALEN) != 0) {
		wpa_printf(MSG_INFO,
			   "wl: unusable bss_info version=%u length=%u ie_off=%u ie_len=%u",
			   version, length, ie_off, ie_len);
		goto out;
	}

	os_memset(&data, 0, sizeof(data));
	data.assoc_info.req_ies = drv->wpa_ie;
	data.assoc_info.req_ies_len = drv->wpa_ie_len;
	data.assoc_info.beacon_ies = buf + 4 + ie_off;
	data.assoc_info.beacon_ies_len = ie_len;
	data.assoc_info.addr = bssid;
	data.assoc_info.freq = wl_current_freq(drv);
	drv->connecting = 0;
	drv->associated = 1;
	drv->lost_polls = 0;
	drv->ptk_set = 0;
	eloop_cancel_timeout(wl_kick_watch, drv, NULL);
	wpa_printf(MSG_DEBUG, "wl: associated with " MACSTR " (%u IE bytes, %u MHz)",
		   MAC2STR(bssid), ie_len, data.assoc_info.freq);
	wpa_supplicant_event(drv->ctx, EVENT_ASSOC, &data);
	if (drv->samechan_kick && drv->join_freq &&
	    data.assoc_info.freq == drv->join_freq) {
		wl_samechan_kick(drv, data.assoc_info.freq);
	} else if (drv->samechan_kick && data.assoc_info.freq >= 2412 &&
		   data.assoc_info.freq <= 2472) {
		drv->kick_freq = data.assoc_info.freq;
		eloop_register_timeout(0, WL_KICK_WATCH_MS * 1000, wl_kick_watch,
				       drv, NULL);
	}
out:
	os_free(buf);
}


/* While connecting: report the association once the firmware has the
 * target BSSID (after SAE, only once the host reported SAE success). */
static void wl_check_assoc_bssid(struct wpa_driver_wl_data *drv,
				 const u8 *bssid)
{
	if (drv->associated || !drv->connecting ||
	    (drv->sae && !drv->sae_done))
		return;
	if (is_zero_ether_addr(drv->target_bssid))
		os_memcpy(drv->target_bssid, bssid, ETH_ALEN);
	if (ether_addr_equal(bssid, drv->target_bssid))
		wl_report_assoc(drv, bssid);
}


#ifdef CONFIG_SAE
/* only the event path (SAE builds) checks outside the poll */
static void wl_check_assoc(struct wpa_driver_wl_data *drv)
{
	u8 bssid[ETH_ALEN];

	if (wpa_driver_wl_get_bssid(drv, bssid) == 0 &&
	    !is_zero_ether_addr(bssid))
		wl_check_assoc_bssid(drv, bssid);
}
#endif /* CONFIG_SAE */


static void wpa_driver_wl_poll(void *eloop_ctx, void *timeout_ctx)
{
	struct wpa_driver_wl_data *drv = eloop_ctx;
	u8 bssid[ETH_ALEN];
	int ok;

	ok = wpa_driver_wl_get_bssid(drv, bssid) == 0 &&
		!is_zero_ether_addr(bssid);

	if (drv->associated) {
		if (ok && ether_addr_equal(bssid, drv->target_bssid)) {
			drv->lost_polls = 0;
		} else if (++drv->lost_polls >= WL_LOST_POLLS) {
			drv->associated = 0;
			drv->lost_polls = 0;
			wl_grx_off(drv);
			wpa_printf(MSG_DEBUG, "wl: association lost");
			wpa_supplicant_event(drv->ctx, EVENT_DISASSOC, NULL);
		}
	} else if (ok) {
		wl_check_assoc_bssid(drv, bssid);
	}
	/* SAE joins are paced by the external authentication, not polled out */
	if (drv->connecting && !drv->associated && !drv->sae &&
	    ++drv->join_polls >= WL_JOIN_POLLS) {
		drv->join_polls = 0;
		wl_join_failed(drv, WL_JOIN_HOST_TIMEOUT, 0);
	}

	eloop_register_timeout(WL_POLL_SEC, 0, wpa_driver_wl_poll, drv, NULL);
}


static int wpa_driver_wl_set_supp_port(void *priv, int authorized)
{
	struct wpa_driver_wl_data *drv = priv;
	u8 bssid[ETH_ALEN];
	int ret;

	if (is_zero_ether_addr(drv->target_bssid))
		return 0;
	os_memcpy(bssid, drv->target_bssid, ETH_ALEN);
	ret = wl_ioctl(drv, authorized ? WLC_SCB_AUTHORIZE :
		       WLC_SCB_DEAUTHORIZE, bssid, ETH_ALEN, 1);
	wpa_printf(MSG_DEBUG, "wl: port authorized=%d ret=%d", authorized, ret);
	return ret < 0 ? -1 : 0;
}


static int wpa_driver_wl_get_capa(void *priv, struct wpa_driver_capa *capa)
{
	os_memset(capa, 0, sizeof(*capa));
	capa->key_mgmt = WPA_DRIVER_CAPA_KEY_MGMT_WPA2_PSK |
		WPA_DRIVER_CAPA_KEY_MGMT_PSK_SHA256;
	capa->enc = WPA_DRIVER_CAPA_ENC_CCMP | WPA_DRIVER_CAPA_ENC_BIP;
#ifdef CONFIG_SAE
	capa->key_mgmt |= WPA_DRIVER_CAPA_KEY_MGMT_SAE;
	capa->flags |= WPA_DRIVER_FLAGS_SAE;
#endif /* CONFIG_SAE */
	capa->auth = WPA_DRIVER_AUTH_OPEN;
	capa->max_scan_ssids = 1;
	return 0;
}


static int wpa_driver_wl_set_param(void *priv, const char *param)
{
	struct wpa_driver_wl_data *drv = priv;
	const char *pos;

	if (!param || !*param)
		return 0;
	if (os_strstr(param, "events=1"))
		drv->events_always = 1;
	if (os_strstr(param, "evsrc=tee"))
		drv->ev_tee = 1;
	if (os_strstr(param, "evsrc=wlsock"))
		drv->ev_wlsock = 1;
	if (os_strstr(param, "evsrc=dev"))
		drv->ev_dev = 1;
	pos = os_strstr(param, "evpath=");
	if (pos) {
		size_t n = strcspn(pos + 7, " ");

		if (n == 0 || n >= sizeof(drv->ev_path)) {
			wpa_printf(MSG_ERROR, "wl: invalid evpath in driver_param '%s'", param);
			return -1;
		}
		os_memcpy(drv->ev_path, pos + 7, n);
		drv->ev_path[n] = '\0';
	}
	pos = os_strstr(param, "evif=");
	if (pos) {
		size_t n = strcspn(pos + 5, " ");

		if (n == 0 || n > IFNAMSIZ) {
			wpa_printf(MSG_ERROR, "wl: invalid evif in driver_param '%s'", param);
			return -1;
		}
		os_memcpy(drv->evif, pos + 5, n);
		drv->evif[n] = '\0';
	}
	pos = os_strstr(param, "bip_algo=");
	if (pos)
		drv->bip_algo = atoi(pos + 9);
	pos = os_strstr(param, "mlme_set=");
	if (pos)
		drv->mlme_set = !!atoi(pos + 9);
	pos = os_strstr(param, "map=");
	if (pos) {
		drv->map = atoi(pos + 4);
		if (drv->map < 0 || drv->map > 7) {
			wpa_printf(MSG_ERROR, "wl: invalid map in driver_param '%s'", param);
			return -1;
		}
	}
	pos = os_strstr(param, "map_profile=");
	if (pos) {
		drv->map_profile = atoi(pos + 12);
		if (drv->map_profile < 1 || drv->map_profile > 6) {
			wpa_printf(MSG_ERROR, "wl: invalid map_profile in driver_param '%s'", param);
			return -1;
		}
	}
	pos = os_strstr(param, "dwds=");
	if (pos) {
		drv->dwds = atoi(pos + 5);
		if (drv->dwds < 0 || drv->dwds > 1) {
			wpa_printf(MSG_ERROR, "wl: invalid dwds in driver_param '%s'", param);
			return -1;
		}
	}
	pos = os_strstr(param, "psk256_auth=");
	if (pos)
		drv->psk256_auth = strtoul(pos + 12, NULL, 0);
	pos = os_strstr(param, "psk256_wsec=");
	if (pos)
		drv->psk256_wsec = strtoul(pos + 12, NULL, 0);
	if (os_strstr(param, "joinchan=cur"))
		drv->joinchan_cur = 1;
	if (os_strstr(param, "samechan_kick=1"))
		drv->samechan_kick = 1;
	if (os_strstr(param, "grx=1"))
		drv->grx = 1;
	pos = os_strstr(param, "bssid=");
	if (!pos)
		return 0;
	if (hwaddr_aton(pos + 6, drv->fixed_bssid) < 0) {
		wpa_printf(MSG_ERROR, "wl: invalid driver_param '%s'", param);
		return -1;
	}
	return 0;
}


/* Set IFF_UP on (up=1) or off; returns 1 if the flag changed, 0 if it was
 * already in that state, -1 on error. */
static int wl_set_ifup(struct wpa_driver_wl_data *drv, int up)
{
	struct ifreq ifr;

	os_memset(&ifr, 0, sizeof(ifr));
	os_strlcpy(ifr.ifr_name, drv->ifname, IFNAMSIZ);
	if (ioctl(drv->sock, SIOCGIFFLAGS, &ifr) < 0) {
		wpa_printf(MSG_ERROR, "wl: SIOCGIFFLAGS %s: %s", drv->ifname,
			   strerror(errno));
		return -1;
	}
	if (!!(ifr.ifr_flags & IFF_UP) == !!up)
		return 0;
	if (up)
		ifr.ifr_flags |= IFF_UP;
	else
		ifr.ifr_flags &= ~IFF_UP;
	if (ioctl(drv->sock, SIOCSIFFLAGS, &ifr) < 0) {
		wpa_printf(MSG_ERROR, "wl: SIOCSIFFLAGS %s %s: %s", drv->ifname,
			   up ? "up" : "down", strerror(errno));
		return -1;
	}
	wpa_printf(MSG_DEBUG, "wl: interface %s set %s", drv->ifname,
		   up ? "up" : "down");
	return 1;
}


static void * wpa_driver_wl_init(void *ctx, const char *ifname)
{
	struct wpa_driver_wl_data *drv;
	u32 magic = 0;

	drv = os_zalloc(sizeof(*drv));
	if (!drv)
		return NULL;
	drv->ctx = ctx;
	drv->evfd = -1;
	drv->map = -1;
	drv->map_profile = -1;
	drv->dwds = -1;
	drv->psk256_auth = WPA2_AUTH_PSK_SHA256;
	drv->bip_algo = CRYPTO_ALGO_BIP;
	os_strlcpy(drv->ifname, ifname, sizeof(drv->ifname));
	drv->sock = socket(PF_INET, SOCK_DGRAM, 0);
	if (drv->sock < 0) {
		wpa_printf(MSG_ERROR, "wl: socket: %s", strerror(errno));
		os_free(drv);
		return NULL;
	}
	if (wl_ioctl(drv, WLC_GET_MAGIC, &magic, sizeof(magic), 0) < 0 ||
	    magic != WLC_IOCTL_MAGIC) {
		wpa_printf(MSG_ERROR, "wl: %s is not a Broadcom wl interface",
			   ifname);
		close(drv->sock);
		os_free(drv);
		return NULL;
	}
	/* l2_packet cannot send or receive EAPOL on a down netdev. The routers'
	 * wl interfaces are already up, but a fresh STA netdev (kmod-wl-sta's
	 * wlsta0) is not, so raise it here as the nl80211 driver does, and put
	 * it back down on deinit only if this backend raised it. */
	if (wl_set_ifup(drv, 1) == 1)
		drv->raised_up = 1;
	eloop_register_timeout(WL_POLL_SEC, 0, wpa_driver_wl_poll, drv, NULL);
	return drv;
}


static void wpa_driver_wl_deinit(void *priv)
{
	struct wpa_driver_wl_data *drv = priv;

	eloop_cancel_timeout(wpa_driver_wl_poll, drv, NULL);
	eloop_cancel_timeout(wl_kick_watch, drv, NULL);
	wl_ioctl(drv, WLC_DISASSOC, NULL, 0, 1);
	wl_grx_off(drv);
	wl_event_close(drv);
	if (drv->raised_up)
		wl_set_ifup(drv, 0);
	eloop_cancel_timeout(wl_ext_auth_failed, drv, NULL);
	eloop_cancel_timeout(wl_sae_exchange_timeout, drv, NULL);
	close(drv->sock);
	os_free(drv->wpa_ie);
	os_free(drv);
}


const struct wpa_driver_ops wpa_driver_wl_ops = {
	.name = "wl",
	.desc = "Broadcom wl private ioctl (WPA2-PSK and SAE, CCMP)",
	.get_bssid = wpa_driver_wl_get_bssid,
	.get_ssid = wpa_driver_wl_get_ssid,
	.set_key = wpa_driver_wl_set_key,
	.init = wpa_driver_wl_init,
	.deinit = wpa_driver_wl_deinit,
	.set_param = wpa_driver_wl_set_param,
	.deauthenticate = wpa_driver_wl_deauthenticate,
	.associate = wpa_driver_wl_associate,
	.get_capa = wpa_driver_wl_get_capa,
	.set_supp_port = wpa_driver_wl_set_supp_port,
#ifdef CONFIG_SAE
	.send_mlme = wpa_driver_wl_send_mlme,
	.send_external_auth_status = wpa_driver_wl_send_external_auth_status,
	.send_action = wpa_driver_wl_send_action,
#endif /* CONFIG_SAE */
};
