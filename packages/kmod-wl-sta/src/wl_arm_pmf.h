/* SPDX-License-Identifier: GPL-2.0 */
/*
 * wl_arm_pmf.h - the arm=1 STA's robust management frames (IEEE 802.11w,
 * management frame protection), as portable C.
 *
 * The arm=1 RX tap (wl_sta_arm_tap_rx) sees every frame the stamon/monitor
 * copy carries. It splits off the AP's SAE Authentication frames; this
 * core takes the robust management frames a PMF STA must handle:
 * Deauthentication, Disassociation and robust Action frames (IEEE 802.11-2020,
 * the Category values of 9.4.1.11 for which Action frames are robust).
 * The clause numbers are the 2020
 * numbering as recalled, and the behaviour is pinned to the reference code
 * (mac80211 of the 4.1 tree, wpa_supplicant 2.11, hostap wlantest).
 *
 * Receive rules (802.11-2020 12.5.3 CCMP, 12.5.4 BIP, 11.13 SA Query; mac80211
 * ieee80211_drop_unencrypted_mgmt and wpa_supplicant sme.c as the reference):
 *  - only frames FROM the joined BSSID (A2 = A3 = BSSID) to us (A1 = self) or
 *    to a group address are considered; anything else is left alone.
 *  - PMF active (MFP negotiated and the PTK installed): an individually
 *    addressed robust frame must be CCMP-protected under the TK with the
 *    standard management construction (nonce flags 0x10, subtype kept in the
 *    AAD; 12.5.3.3.3/12.5.3.3.4) and a PN above the single management replay
 *    counter (12.5.3.4.4). A group-addressed one must end with a valid
 *    BIP-CMAC-128 MMIE (12.5.4) under the IGTK its key id names (4 or 5), with
 *    an IPN above that IGTK's replay counter (12.5.4.5).
 *  - PMF active, an unprotected (or MMIE-less) Deauthentication or
 *    Disassociation is dropped but REPORTED, so the supplicant can run the SA
 *    Query procedure (11.13) instead of ignoring the AP for ever; any other
 *    unprotected robust frame is dropped.
 *  - MFP negotiated but no PTK yet: unprotected Deauth/Disassoc are processed
 *    (the AP can still tear down a half-done handshake); robust Action frames
 *    are dropped (mac80211: "Action frames are not allowed prior to having
 *    configured keys").
 *  - no MFP: unprotected frames are processed, protected ones dropped (no key).
 *
 * SA Query (11.13): this core answers an accepted SA Query Request itself by
 * building the Response (category 8, action 1, the same transaction id), as
 * mac80211 does in the kernel (ieee80211_process_sa_query_req); the request is
 * NOT passed up, or wpa_supplicant's sme_process_sa_query_request would answer
 * a second time. Responses (and every other accepted Action frame) go up to
 * the supplicant, which owns the STA-initiated SA Query (timers, the 10 s rate
 * limit, the reason-6/7 trigger and the final deauth; sme.c).
 *
 * Transmit (wl_arm_pmf_protect): robust management frames to the AP are
 * CCMP-protected here with the standard construction. The stock wl.ko
 * software recipe (wlc_mfp_tx_ucast) uses the data-frame construction (nonce
 * 0x00, subtype masked), which a standard peer rejects, so it is
 * kept for data frames only. The PN comes from tx_pn_next: the glue points
 * it at the stock PTK's TX IV (wlc_key + 56/60, the counter wlc_key_iv_update
 * pre-increments for data frames), so data and management frames under the
 * same TK share one PN space and no PN is used twice.
 *
 * No kernel or libc dependency beyond memcpy/memcmp/memset; the crypto is
 * sim_crypto.c (CCMP-128, BIP-CMAC-128). Callers serialise all calls on one
 * context (the glue's tap lock / TX lock).
 */
#ifndef WL_STA_ARM_PMF_H
#define WL_STA_ARM_PMF_H

#include "sim_crypto.h"

#define WL_PMF_IGTK_SLOTS	2	/* key id 4 and 5 (12.7.1.4 IGTK KDE) */
#define WL_PMF_PN_MAX		0xffffffffffffULL	/* 48-bit PN/IPN */
#define WL_PMF_MMIE_LEN		18	/* EID 76, len 16, key id, IPN, MIC(8) */

/* /dev/wl_sta_event: what the tap posts for these frames (Broadcom event
 * numbers as brcmfmac fweh.h lists them) */
#define WL_PMF_E_DEAUTH_IND	6
#define WL_PMF_E_DISASSOC_IND	12
#define WL_PMF_E_LINK		16
#define WL_PMF_E_ACTION_FRAME_RX 75	/* data: wl_event_rx_frame_data + body */
/* module-private event status: "dropped by the PMF rules" (an unprotected
 * Deauth/Disassoc while PMF is active); reason = the frame's reason code.
 * Clear of the firmware's WLC_E_STATUS_* range (0..~20); the -Dwl backend
 * maps it to EVENT_UNPROT_DEAUTH/DISASSOC. */
#define WL_PMF_EVST_UNPROT	0x8001
/* wl_event_rx_frame_data_t / brcmf_rx_mgmt_data: BE16 version, BE16
 * chanspec, BE32 rssi, BE32 mactime, BE32 rate; the Action body follows */
#define WL_PMF_RXFRAME_HDR	16
#define WL_PMF_RXFRAME_VER	1

struct wl_arm_pmf_igtk {
	u8  key[16];
	u64 ipn;		/* last accepted IPN (the IGTK KDE's value at install) */
	int valid;
};

struct wl_arm_pmf {
	u8  self[6];
	u8  bssid[6];
	int mfp;		/* MFPC on both RSN IEs: MFP negotiated */
	int tk_valid;
	u8  tk[16];
	int tk_kid;		/* PTK key id (0; 1 only with Extended Key ID) */
	u64 rx_pn;		/* last accepted PN, unicast robust mgmt (12.5.3.4.4) */
	struct wl_arm_pmf_igtk igtk[WL_PMF_IGTK_SLOTS];	/* [0] = id 4, [1] = id 5 */
	u64 tx_pn;		/* own TX PN, used only when tx_pn_next is NULL */
	/* the PTK's shared TX PN counter: returns the next PN (pre-incremented,
	 * as wlc_key_iv_update does), 0 if none is available */
	u64 (*tx_pn_next)(void *ctx);
	void *ctx;

	/* counters (the status line and the tests read them) */
	unsigned c_prot_ok, c_bip_ok, c_unprot_ok;
	unsigned c_unprot_deauth, c_unprot_drop, c_nokey, c_replay, c_mic, c_short;
	unsigned c_saq_req, c_saq_resp_built, c_tx_prot, c_tx_plain, c_tx_refused;
};

enum wl_pmf_rx {
	WL_PMF_RX_NOT_MGMT = 0,	/* not a management frame: the data core's */
	WL_PMF_RX_IGNORE,	/* management, but not ours or not robust */
	WL_PMF_RX_DEAUTH,	/* accepted Deauthentication (reason set) */
	WL_PMF_RX_DISASSOC,	/* accepted Disassociation (reason set) */
	WL_PMF_RX_ACTION,	/* accepted Action frame for the supplicant */
	WL_PMF_RX_SAQ_REQ,	/* accepted SA Query Request: answer it here */
	WL_PMF_RX_UNPROT_DEAUTH,	/* dropped under PMF; report (SA Query) */
	WL_PMF_RX_UNPROT_DISASSOC,
	WL_PMF_RX_DROP_UNPROT,	/* unprotected robust Action under PMF */
	WL_PMF_RX_DROP_NOKEY,	/* protected/BIP with no (or the wrong) key */
	WL_PMF_RX_DROP_REPLAY,	/* PN/IPN not above the replay counter */
	WL_PMF_RX_DROP_MIC,	/* CCMP MIC or BIP MIC failed */
	WL_PMF_RX_DROP_SHORT,	/* malformed / too short */
};

/* Is an Action category robust (IEEE 802.11-2020 Category values, 9.4.1.11,
 * "Robust" column; HE 30 from 802.11ax-2021)? Not robust: Public 4, HT 7, Unprotected WNM 11,
 * TDLS 12, Self-protected 15, Unprotected DMG 20, VHT 21, Unprotected S1G 22,
 * FILS 26, HE 30, Vendor-specific 127; 128..255 are error returns, refused. */
int wl_arm_pmf_robust_category(u8 cat);

void wl_arm_pmf_init(struct wl_arm_pmf *p, const u8 self[6]);
/* A new association with `bssid`; mfp = MFPC on both sides. Clears the keys
 * and every replay counter. */
void wl_arm_pmf_assoc(struct wl_arm_pmf *p, const u8 bssid[6], int mfp);
/* The PTK's TK (16 bytes, CCMP-128). Resets the management RX replay counter
 * (a new TK starts its PN space at 0, 12.5.3.4.4) and the own TX PN. */
int wl_arm_pmf_set_ptk(struct wl_arm_pmf *p, const u8 *tk, u32 len, int kid);
/* An IGTK (key id 4 or 5, 16 bytes) and its IPN (6 bytes LE, as in the IGTK
 * KDE / the wsec_key rxiv; NULL = 0). Returns 0, -1 for a bad id/length. */
int wl_arm_pmf_set_igtk(struct wl_arm_pmf *p, int kid, const u8 *key, u32 len,
			const u8 *ipn6);
/* The association ended: forget the keys (MFP stays as negotiated). */
void wl_arm_pmf_clear(struct wl_arm_pmf *p);
/* PMF active: MFP negotiated and the PTK installed. */
int wl_arm_pmf_active(const struct wl_arm_pmf *p);

/*
 * Classify, verify and unprotect one captured MPDU (no FCS). On DEAUTH,
 * DISASSOC, ACTION and SAQ_REQ, out[] holds the plaintext frame (24-byte
 * header with the Protected bit clear, the body without the CCMP header/MIC or
 * the MMIE) and *out_len its length. *reason gets the reason code for the
 * four Deauth/Disassoc results. Replay counters advance only on an accepted
 * frame, after the MIC verified.
 */
enum wl_pmf_rx wl_arm_pmf_rx(struct wl_arm_pmf *p, const u8 *mpdu, u32 len,
			     u8 *out, u32 out_cap, u32 *out_len, u16 *reason);

/* Build the plaintext SA Query Response to an accepted request (out of
 * wl_arm_pmf_rx): A1 = A3 = BSSID, A2 = self, category 8, action 1, the same
 * 2-byte transaction id. Returns the length (28), 0 on a short buffer. */
u32 wl_arm_pmf_saq_response(struct wl_arm_pmf *p, const u8 *req, u32 req_len,
			    u8 *out, u32 out_cap);

/* Build a plaintext management frame to the AP: FC subtype, A1 = A3 = BSSID,
 * A2 = self, then body. Returns the length, 0 on a short buffer. */
u32 wl_arm_pmf_build_mgmt(const struct wl_arm_pmf *p, u8 subtype,
			  const u8 *body, u32 body_len, u8 *out, u32 out_cap);

/*
 * Protect one outgoing management frame for the raw-TX path. An individually
 * addressed robust frame (Deauth, Disassoc, robust Action) is CCMP-protected
 * (standard construction, PN from tx_pn_next or the own counter) when PMF is
 * active. Unprotected copy: any frame when MFP is not negotiated, a
 * Deauth/Disassoc before the PTK. Refused (returns 0): a robust Action with
 * MFP but no PTK, a group-addressed robust frame (a STA sends none), a PN
 * that is 0 or past 48 bits, a short buffer. Returns the output length.
 */
u32 wl_arm_pmf_protect(struct wl_arm_pmf *p, const u8 *frame, u32 len,
		       u8 *out, u32 out_cap);

#endif /* WL_STA_ARM_PMF_H */
