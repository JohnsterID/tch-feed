/* SPDX-License-Identifier: GPL-2.0 */
/*
 * wl_sim2_core.h - the portable half of kmod-wl-sta's sim=2 mode.
 *
 * sim=2 presents a real wpa_supplicant (-Dwl backend) with a wlsta0 netdev
 * whose "radio" is the in-module fake AP. The wiring between
 * the wl-ioctl ABI handler, the STA MLME, the fake AP and the event records
 * is here, as plain C behind a small ops
 * vtable, so the very same code runs in the kernel module and in the
 * host-side stand-in that lets the real
 * wpa_supplicant 2.11 binary drive it offline, WPA2-PSK and WPA3-SAE.
 *
 * What stays in the glue: locks, the netdev, NAPI/Blog, the event ring and
 * /dev/wl_sta_event, the timer, sysfs. The caller serialises every call on
 * one wl_sim2 (the glue's fsmlock), EXCEPT wl_sim2_sae_work(), which must run
 * WITHOUT that lock (SAE P-256 math, milliseconds on the A9) and is safe
 * against concurrent ticks/xmits because it only touches the AP's SAE fields.
 * The caller's ioctl path is single-threaded (the glue's ioctl mutex), and
 * only an ioctl can start a join or queue an SAE frame.
 */
#ifndef WL_STA_SIM2_CORE_H
#define WL_STA_SIM2_CORE_H

#include "mlme_core.h"
#include "sim_ap.h"
#include "wl_ioctl_core.h"

#define WL_SIM2_QLEN		32
#define WL_SIM2_EVDATA_MAX	512	/* largest event payload (an SAE commit is 104) */

/* bcm_event_t (WLC_E_*) numbers the module posts */
#define WL_SIM2_E_SET_SSID	0
#define WL_SIM2_E_AUTH		3
#define WL_SIM2_E_DEAUTH_IND	6
#define WL_SIM2_E_ASSOC		7
#define WL_SIM2_E_DISASSOC_IND	12
#define WL_SIM2_E_LINK		16
#define WL_SIM2_E_EXT_AUTH_START 193

struct wl_sim2_ops {
	/* an 802.3 frame for the stack (queue it; never deliver inline) */
	void (*deliver_up)(void *ctx, const u8 *eth, size_t len);
	/* one bcm_event_t record (the glue builds the 72-byte header) */
	void (*post_event)(void *ctx, u32 event, u32 status, u32 reason,
			   u16 flags, const u8 *peer, const u8 *data, u32 datalen);
	void (*carrier)(void *ctx, int on);
	u64  (*now_ms)(void *ctx);
	void (*log)(void *ctx, const char *who, const char *msg);
	void (*rng)(void *ctx, u8 *buf, size_t n);	/* optional */
	/* optional: an EAP-Response for the EAP server (the host
	 * stand-in relays it to a RADIUS server); the answer comes back through
	 * wl_sim2_eap_reply. Required for akm WL_SIM_AKM_EAP. */
	void (*eap_server)(void *ctx, const u8 *sta, const u8 *eap, size_t len);
};

struct wl_sim2_cfg {
	u8 self[6];
	u8 bssid[6];
	u8 ssid[32];
	u8 ssid_len;
	u8 channel;
	const char *password;		/* PSK passphrase = SAE password, 8..63 */
	int akm;			/* enum wl_sim_akm */
	int reflect;			/* sim_reflect */
	/* knobs: an AP without PMF, and for OWE the number of group
	 * 19 requests refused with status 77 / a response without DH element */
	int pmf_off;
	int owe_reject77;
	int owe_nodh;
};

enum wl_sim2_dir { WL_SIM2_AP_MGMT, WL_SIM2_AP_DATA, WL_SIM2_STA_MGMT, WL_SIM2_STA_DATA };
struct wl_sim2_frame {
	enum wl_sim2_dir dir;
	u8 buf[WL_STA_MAX_FRAME];
	size_t len;
};

/* Counters that survive the per-join reset of the AP and STA structs
 * (cumulative since wl_sim2_init; wl_sim2_totals adds the live ones). */
struct wl_sim2_totals {
	unsigned sae_commit, sae_confirm, sae_ok, sae_fail, assoc_reject;
	unsigned deauth_prot, deauth_bip, deauth_spoof;
	unsigned ap_rx_deauth, ap_rx_deauth_drop;
	unsigned sta_unprot_drop, sta_prot_ok, sta_prot_bad, sta_bip_ok, sta_bip_bad;
	unsigned m1, m4, ptk_rekey, gtk_rekey, mic_fail;
	unsigned owe_ok, owe_77, owe_fail, eap_ok, eap_fail, mfp_skip;
};

struct wl_sim2 {
	struct wl_sim2_ops ops;
	void *ctx;
	struct wl_sta_mlme sta;
	struct wl_sim_ap   ap;
	struct wl_sta_dev  wl;		/* wl-ioctl ABI state */

	struct wl_sim2_frame q[WL_SIM2_QLEN];
	int head, tail;
	struct wl_sim2_frame cur;	/* frame being pumped (off the stack) */

	u8  self[6], bssid[6], ssid[32];
	u8  ssid_len, channel;
	int akm, reflect;
	int pmf_off, owe77, owe_nodh;	/* knobs (owe77 counts down) */
	char password[WL_SIM_PW_MAX];
	u8  pmk[WL_SIM_PMK_LEN];	/* PBKDF2, derived once in wl_sim2_init */
	u8  sae_pwe[64];		/* SAE PWE for (self, bssid), likewise */
	int sae_pwe_ok;

	int linked;			/* carrier/"associated" view */
	int fail_posted;		/* this join's failure was reported */
	unsigned long c_join, c_link_up, c_link_down, c_ctl;
	unsigned long c_ev_ext_auth, c_ev_auth, c_ev_masked, c_scb_assoc;
	unsigned long c_sae_frames, c_igtk, c_sae_work;
	struct wl_sim2_totals tot;	/* from earlier joins */
};

/* Cumulative counters (earlier joins + the current one). */
void wl_sim2_totals(const struct wl_sim2 *s, struct wl_sim2_totals *t);

/* Copy the config, derive the PSK PMK (PBKDF2, 4096 rounds) and the SAE PWE.
 * Heavy: call in process context with no lock held. Returns 0, or -1 for a
 * bad password or AKM mode. */
int  wl_sim2_init(struct wl_sim2 *s, const struct wl_sim2_ops *ops, void *ctx,
		  const struct wl_sim2_cfg *cfg);

/* One wl ioctl from the supplicant (after the glue's copy-in). */
int  wl_sim2_ioctl(struct wl_sim2 *s, u32 cmd, int set, const u8 *in,
		   u32 in_len, u8 *out, u32 out_cap, u32 *used, u32 *needed);

/* An 802.3 frame the stack transmits on wlsta0 (EAPOL or data). */
void wl_sim2_xmit(struct wl_sim2 *s, const u8 *eth, size_t len);

/* 250 ms tick: the AP's EAPOL-Key retransmits. */
void wl_sim2_tick(struct wl_sim2 *s);

/* sim_ctl: deauth | disassoc | rekey_ptk | rekey_gtk | hold_m3 | release |
 * deauth_bcast | deauth_spoof. Returns 0, -1 if refused in this state,
 * -2 for an unknown command. */
int  wl_sim2_ctl(struct wl_sim2 *s, const char *cmd);

/* SAE crypto split (see the header comment). */
int  wl_sim2_sae_pending(const struct wl_sim2 *s);
void wl_sim2_sae_work(struct wl_sim2 *s);	/* WITHOUT the FSM lock */
void wl_sim2_sae_flush(struct wl_sim2 *s);	/* with it */
/* The EAP server's answer (wl_sim_ap_eap_reply), with the lock. */
int  wl_sim2_eap_reply(struct wl_sim2 *s, int kind, const u8 *eap, size_t len,
		       const u8 *msk, size_t msk_len);

#endif /* WL_STA_SIM2_CORE_H */
