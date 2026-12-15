// SPDX-License-Identifier: GPL-2.0
/*
 * wl_arm_core.c - arm=1 key store + downlink-RX core for kmod-wl-sta.
 *
 * Portable C (no kernel/libc dep beyond memcpy/memmove/memcmp/memset). The
 * wl.ko primitives are reached only through struct wl_arm_prims, so the same
 * object links into the kernel glue and the offline tests. See
 * wl_arm_core.h.
 */
#include "wl_arm_core.h"
#include "mlme_core.h"		/* wl_sta_decap_data */
#include "sim_crypto.h"		/* wl_ccmp_decrypt */

/* 48-bit CCMP PN out of the 8-byte CCMP header at `c`:
 *   c[0]=PN0 c[1]=PN1 c[2]=rsvd c[3]=keyid c[4]=PN2 c[5]=PN3 c[6]=PN4 c[7]=PN5 */
static u64 ccmp_pn(const u8 *c)
{
	return (u64)c[0] | ((u64)c[1] << 8) | ((u64)c[4] << 16) |
	       ((u64)c[5] << 24) | ((u64)c[6] << 32) | ((u64)c[7] << 40);
}

int wl_arm_cfg_soft_crypto(struct wl_arm_prims *p)
{
	const u32 want = WL_ARM_WSEC_AES | WL_ARM_WSEC_SWFLAG;
	u32 v;

	if (!p || !p->sta_cfg || !p->cfg_u32 || !p->cfg_set_u32)
		return -1;
	v = p->cfg_u32(p->sta_cfg, WL_ARM_CFG_OFF_WSEC);
	if ((v & want) != want)
		p->cfg_set_u32(p->sta_cfg, WL_ARM_CFG_OFF_WSEC, v | want);
	v = p->cfg_u32(p->sta_cfg, WL_ARM_CFG_OFF_WSEC);
	return (v & want) == want ? 0 : -1;
}

/* the permanent marker, then the hold bits (AUTHENTICATED only,
 * WL_ARM_SCB_HOLD_BITS) */
void wl_arm_ap_scb_set_assoc(struct wl_arm_prims *p)
{
	if (p && p->scb_setstatebit && p->ap_scb) {
		((u8 *)p->ap_scb)[WL_ARM_SCB_OFF_PERMANENT] = 1;
		p->scb_setstatebit(p->ap_scb, WL_ARM_SCB_HOLD_BITS);
	}
}

/*
 * The release frees the SCB. An SCB
 * left on our cfg unassociated draws a stock Deauthentication from our MAC
 * for a late frame from the AP; with no SCB the stock code is quiet.
 * The order is the one the stock free needs: the marker first
 * (wlc_scbfree returns at once for a marked SCB, 0x1f34c4), then both state
 * bits (with ASSOCIATED still set, the cubby deinit wlc_ap_scb_free_notify
 * would post a DISASSOC_IND on our cfg), then wlc_scbfree on the caller's
 * pointer, which it found again with wlc_scbfind under WL_LOCK. ap_scb is
 * cleared before the free, so nothing here keeps the freed pointer.
 */
int wl_arm_ap_scb_release(struct wl_arm_prims *p)
{
	void *scb;

	if (!p || !p->ap_scb)
		return 0;
	scb = p->ap_scb;
	p->ap_scb = (void *)0;
	((u8 *)scb)[WL_ARM_SCB_OFF_PERMANENT] = 0;
	if (p->scb_clearstatebit)
		p->scb_clearstatebit(scb, WL_ARM_SCB_AUTHENTICATED |
					  WL_ARM_SCB_ASSOCIATED);
	if (!p->scb_free || !p->wlc)
		return 0;
	return p->scb_free(p->wlc, scb) != 0;
}

/* ---- the module-owned keys ---- */
void wl_arm_keys_clear(struct wl_arm_keys *ks)
{
	if (ks)
		memset(ks, 0, sizeof(*ks));
}

static void key_set(struct wl_arm_key *k, const u8 *tk, u64 rx_start)
{
	int t;

	memcpy(k->tk, tk, WL_ARM_KEY_LEN);
	for (t = 0; t < WL_ARM_RX_TIDS; t++)
		k->rx_pn[t] = rx_start;
	k->valid = 1;
}

/*
 * The first PTK of an association starts the TX PN at
 * 1; a rekey of a live PTK keeps counting from where the old one stopped. The
 * reason: after a PTK rekey an AP with dhd firmware kept its receive
 * replay counter and dropped every frame of ours with the restarted PN
 * (ccmpreplay +64) until it deauthenticated us 77 s later. A receiver that
 * resets its counter for the new key accepts any PN above 0, so continuing
 * is accepted either way; the RX PNs still restart (the AP's own count may
 * restart under the new key). A leave clears the store (wl_arm_keys_clear),
 * so the next association starts again at 1. A counter at the 48-bit limit
 * (TX refused until a rekey) restarts with the new key.
 */
int wl_arm_keys_set_ptk(struct wl_arm_keys *ks, const u8 *tk, u32 len)
{
	if (!ks || !tk || len != WL_ARM_KEY_LEN)
		return -1;
	if (!ks->ptk.valid || ks->tx_pn >= WL_ARM_PN_MAX)
		ks->tx_pn = 0;
	key_set(&ks->ptk, tk, 0);
	return 0;
}

int wl_arm_keys_set_gtk(struct wl_arm_keys *ks, u32 kid, const u8 *gtk,
			u32 len, const u8 *rsc6)
{
	u64 rsc = 0;
	int i;

	if (!ks || !gtk || len != WL_ARM_KEY_LEN || kid < 1 ||
	    kid >= WL_ARM_GTK_IDS)
		return -1;
	if (rsc6)
		for (i = 5; i >= 0; i--)
			rsc = (rsc << 8) | rsc6[i];
	key_set(&ks->gtk[kid], gtk, rsc);
	return 0;
}

u64 wl_arm_keys_tx_pn_next(struct wl_arm_keys *ks)
{
	if (!ks || !ks->ptk.valid || ks->tx_pn >= WL_ARM_PN_MAX)
		return 0;
	return ++ks->tx_pn;
}

int wl_arm_ssid_hidden(const u8 *ssid, u32 len)
{
	u32 i;

	if (!ssid || !len)
		return 1;
	for (i = 0; i < len; i++)
		if (ssid[i])
			return 0;
	return 1;
}

u32 wl_arm_build_probe_req(const u8 *self, const u8 *bssid, const u8 *ssid,
			   u8 ssid_len, u16 seq, u8 *out, u32 cap)
{
	/* the Association Request's rates (mlme_core wl_sta_build_assoc_req) */
	static const u8 rates[] = { 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24 };
	u32 n = 24;

	if (!self || !bssid || !out || (ssid_len && !ssid) || ssid_len > 32 ||
	    cap < 24 + 2 + (u32)ssid_len + 2 + sizeof(rates))
		return 0;
	out[0] = 0x40;			/* management, subtype 4: Probe Request */
	out[1] = 0;
	out[2] = 0;			/* duration: the radio fills it */
	out[3] = 0;
	memcpy(out + 4, bssid, 6);	/* A1: directed to the target */
	memcpy(out + 10, self, 6);
	memcpy(out + 16, bssid, 6);	/* A3: the BSSID, not wildcard */
	out[22] = (u8)(seq << 4);
	out[23] = (u8)(seq >> 4);
	out[n++] = 0;			/* SSID */
	out[n++] = ssid_len;
	memcpy(out + n, ssid, ssid_len);
	n += ssid_len;
	out[n++] = 1;			/* Supported Rates */
	out[n++] = (u8)sizeof(rates);
	memcpy(out + n, rates, sizeof(rates));
	return n + (u32)sizeof(rates);
}

enum wl_arm_rx_result wl_arm_keys_rx_data(struct wl_arm_keys *ks,
					  const u8 *self, const u8 *bssid,
					  const u8 *mpdu, u32 mpdu_len,
					  u8 *scratch, u8 *out, u32 out_cap,
					  u32 *out_len)
{
	struct wl_arm_key *key;
	const u8 *a1;
	size_t plen, en;
	u64 pn;
	u32 hdr;
	u16 fc;
	int ismulti, kid, tid;

	if (out_len)
		*out_len = 0;
	if (!ks || !self || !bssid || !mpdu || mpdu_len < 24 || !scratch || !out)
		return WL_ARM_RX_DROP_SHORT;
	fc = (u16)mpdu[0] | ((u16)mpdu[1] << 8);
	if ((fc & 0x000c) != 0x0008)		/* not a data frame */
		return WL_ARM_RX_DROP_NOTOURS;
	if ((fc & 0x0300) != 0x0200)		/* FromDS only: AP -> STA */
		return WL_ARM_RX_DROP_NOTOURS;
	a1 = mpdu + 4;
	if (memcmp(mpdu + 10, bssid, 6) != 0)	/* A2 = TA = our AP */
		return WL_ARM_RX_DROP_NOTOURS;
	ismulti = a1[0] & 1;
	if (!ismulti && memcmp(a1, self, 6) != 0)
		return WL_ARM_RX_DROP_NOTOURS;	/* unicast to someone else */
	hdr = 24;
	tid = 0;
	if (fc & 0x0080) {			/* QoS data: +2 QoS control */
		if (mpdu_len < 26)
			return WL_ARM_RX_DROP_SHORT;
		tid = mpdu[24] & 0x0f;
		hdr = 26;
	}
	if (!(fc & 0x4000)) {
		/* An unprotected EAPOL frame to us (LLC/SNAP 0x888E)
		 * is delivered as it is (the 4-way before the PTK, EAP); any
		 * other unprotected data is left to the stock path. */
		static const u8 eapol_snap[8] = { 0xaa, 0xaa, 0x03, 0x00, 0x00,
						  0x00, 0x88, 0x8e };

		if (ismulti || mpdu_len < hdr + sizeof(eapol_snap) + 4 ||
		    memcmp(mpdu + hdr, eapol_snap, sizeof(eapol_snap)) != 0)
			return WL_ARM_RX_DROP_NOTOURS;
		en = wl_sta_decap_data(mpdu, mpdu_len, out, out_cap);
		if (!en)
			return WL_ARM_RX_DROP_SHORT;
		*out_len = (u32)en;
		return WL_ARM_RX_DELIVER;
	}
	if (mpdu_len < hdr + 8 + 8 || mpdu_len > WL_ARM_MAX_FRAME)
		return WL_ARM_RX_DROP_SHORT;	/* CCMP header + MIC, no body */
	if (!(mpdu[hdr + 3] & 0x20))
		return WL_ARM_RX_DROP_SHORT;	/* no ExtIV: not CCMP */
	kid = mpdu[hdr + 3] >> 6;
	/* unicast: the PTK, key id 0 (no Extended Key ID); group: the GTK */
	key = ismulti ? (kid ? &ks->gtk[kid] : (struct wl_arm_key *)0) :
			(kid == 0 ? &ks->ptk : (struct wl_arm_key *)0);
	if (!key || !key->valid)
		return WL_ARM_RX_DROP_NOKEY;
	pn = ccmp_pn(mpdu + hdr);
	/* a retransmitted MPDU keeps its PN, so the
	 * AP's retry of the frame accepted last (our ACK was lost) is a
	 * duplicate, not a replay; any other PN at or below the last is */
	if ((fc & 0x0800) && pn && pn == key->rx_pn[tid])
		return WL_ARM_RX_DROP_DUP;
	if (pn <= key->rx_pn[tid])		/* replay: not above the last */
		return WL_ARM_RX_DROP_REPLAY;
	if (wl_ccmp_decrypt(key->tk, mpdu, mpdu_len, scratch, WL_ARM_MAX_FRAME,
			    &plen, (u64 *)0, (int *)0) != 0)
		return WL_ARM_RX_DROP_MIC;
	en = wl_sta_decap_data(scratch, plen, out, out_cap);
	if (!en)
		return WL_ARM_RX_DROP_SHORT;
	*out_len = (u32)en;
	key->rx_pn[tid] = pn;			/* accepted: move the window */
	return WL_ARM_RX_DELIVER;
}

/* ---- the downlink CCMP readout ---- */
void wl_arm_rx_diag_note(struct wl_arm_rx_diag *d, enum wl_arm_rx_result r,
			 const u8 *mpdu, u32 len, const u8 *scratch)
{
	static const u8 snap[6] = { 0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00 };
	struct wl_arm_fail_rec *e;
	u32 hdr = 24;
	u16 fc;
	int grp, kid, qos = 0, sn;

	if (!d || !mpdu || len < 24 ||
	    (r != WL_ARM_RX_DELIVER && r != WL_ARM_RX_DROP_MIC &&
	     r != WL_ARM_RX_DROP_NOKEY))
		return;
	fc = (u16)mpdu[0] | ((u16)mpdu[1] << 8);
	if ((fc & 0x000c) != 0x0008 || !(fc & 0x4000))
		return;			/* not protected data (EAPOL in clear) */
	if ((fc & 0x0300) == 0x0300)
		hdr += 6;		/* A4 (not ours today: FromDS only) */
	if (fc & 0x0080) {
		if (len < hdr + 2)
			return;
		qos = mpdu[hdr];
		hdr += 2;
	}
	if (len < hdr + 8)
		return;
	grp = mpdu[4] & 1;
	kid = mpdu[hdr + 3] >> 6;
	if (r == WL_ARM_RX_DELIVER) {
		if (grp)
			d->ok_grp[kid]++;
		else
			d->ok_uc++;
		return;
	}
	if (r == WL_ARM_RX_DROP_NOKEY) {
		if (grp)
			d->nokey_grp[kid]++;
		else
			d->nokey_uc++;
		return;
	}
	/* the CTR output sits at scratch + hdr (header copied, CCMP header
	 * dropped); a frame too short to carry the SNAP header counts as 0 */
	sn = scratch && len >= hdr + 8 + sizeof(snap) + 8 &&
	     !memcmp(scratch + hdr, snap, sizeof(snap));
	if (grp) {
		d->fail_grp[kid]++;
		d->snap_grp[kid] += (u32)sn;
	} else {
		d->fail_uc++;
		d->snap_uc += (u32)sn;
	}
	if (d->nrec >= WL_ARM_FAIL_RECS ||
	    d->nrec_kid[kid] >= WL_ARM_FAIL_PER_KID)
		return;
	d->nrec_kid[kid]++;
	e = &d->rec[d->nrec++];
	e->fc = fc;
	e->len = (u16)len;
	e->seq = (u16)(((u16)mpdu[22] | ((u16)mpdu[23] << 8)) >> 4);
	e->kid = (u8)kid;
	e->grp = (u8)grp;
	e->qos = (u8)qos;
	e->snap = (u8)sn;
	e->pn = (u64)mpdu[hdr] | ((u64)mpdu[hdr + 1] << 8) |
		((u64)mpdu[hdr + 4] << 16) | ((u64)mpdu[hdr + 5] << 24) |
		((u64)mpdu[hdr + 6] << 32) | ((u64)mpdu[hdr + 7] << 40);
}

/*
 * Classify a captured management frame. An SAE Authentication frame
 * on the arm=1 tap must become a WLC_E_AUTH record; it is a management frame
 * (FC type 00, subtype 0xB = Authentication), unprotected, FROM the joined
 * BSSID (A2 = TA) TO us (A1 = RA), with A3 = the BSSID, and auth algorithm 3
 * (SAE). The fixed Authentication body (alg | seq | status) is 6 bytes, so the
 * shortest SAE frame we accept is MGMT_HDR(24) + 6. mlme_core's rx_ext_auth
 * uses the same alg/A3 test behind the FSM; the tap adds the A1/A2 match
 * because it sees every frame on the channel.
 */
#define WL_ARM_MGMT_HDR		24	/* 802.11 management header */
#define WL_ARM_AUTH_FIXED	6	/* alg(2) | seq(2) | status(2) */
#define WL_ARM_FC_TYPE_MASK	0x000c	/* FC type field (<<2) */
#define WL_ARM_FC_TYPE_MGMT	0x0000
#define WL_ARM_FC_SUBTYPE_AUTH		0x00b0	/* subtype 0xB (Authentication) */
#define WL_ARM_FC_SUBTYPE_ASSOC_RESP	0x0010	/* subtype 0x1 (Assoc Response) */
#define WL_ARM_FC_SUBTYPE_REASSOC_RESP	0x0030	/* subtype 0x3 (Reassoc Response) */
#define WL_ARM_FC_SUBTYPE_PROBE_RESP	0x0050	/* subtype 0x5 (Probe Response) */
#define WL_ARM_FC_SUBTYPE_BEACON	0x0080	/* subtype 0x8 (Beacon) */
#define WL_ARM_BCN_FIXED	12	/* timestamp(8) | interval(2) | capab(2) */
#define WL_ARM_FC_SUBTYPE_MASK	0x00f0
#define WL_ARM_FC_PROTECTED	0x4000
#define WL_ARM_AUTH_ALG_OPEN	0
#define WL_ARM_AUTH_ALG_SAE	3

enum wl_arm_mgmt_kind wl_arm_mgmt_classify(const u8 *mpdu, u32 len,
					   const u8 *self, const u8 *bssid,
					   u32 *peer_off, u32 *body_off,
					   u32 *body_len)
{
	u16 fc, subtype, alg;
	enum wl_arm_mgmt_kind kind;
	u32 bo, bl;

	if (!mpdu || !self || !bssid ||
	    len < WL_ARM_MGMT_HDR + WL_ARM_AUTH_FIXED)
		return WL_ARM_MGMT_NONE;

	fc = (u16)mpdu[0] | ((u16)mpdu[1] << 8);
	if ((fc & WL_ARM_FC_TYPE_MASK) != WL_ARM_FC_TYPE_MGMT)
		return WL_ARM_MGMT_NONE;
	/*
	 * All frames this STA consumes from the tap come FROM the joined BSSID
	 * (A2 = TA, A3 = BSSID) TO us (A1 = RA), unprotected: SAE/Open Auth and
	 * the (Re)Association Response are all sent in the clear. The tap sees
	 * every frame on the channel, so the transmitter/receiver match is done
	 * here (mlme_core's own checks run behind the FSM).
	 */
	if (fc & WL_ARM_FC_PROTECTED)
		return WL_ARM_MGMT_NONE;
	if (memcmp(mpdu + 10, bssid, 6) != 0)	/* A2 (TA) = the AP */
		return WL_ARM_MGMT_NONE;
	if (memcmp(mpdu + 16, bssid, 6) != 0)	/* A3 = the BSSID */
		return WL_ARM_MGMT_NONE;

	subtype = fc & WL_ARM_FC_SUBTYPE_MASK;
	/*
	 * The target BSS's own Beacon (A1 = broadcast)
	 * or Probe Response (A1 = us, or broadcast) -- the BSS description the
	 * join FSM selects on while it scans. Fixed fields are 12 bytes
	 * (timestamp 8, beacon interval 2, capability 2). The caller decides
	 * whether a scan is running; otherwise it treats the frame as NONE.
	 */
	if (subtype == WL_ARM_FC_SUBTYPE_BEACON ||
	    subtype == WL_ARM_FC_SUBTYPE_PROBE_RESP) {
		static const u8 bcast[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
		int to_us = memcmp(mpdu + 4, self, 6) == 0;
		int to_all = memcmp(mpdu + 4, bcast, 6) == 0;

		if (len < WL_ARM_MGMT_HDR + WL_ARM_BCN_FIXED)
			return WL_ARM_MGMT_NONE;
		if (!to_all && !(to_us && subtype == WL_ARM_FC_SUBTYPE_PROBE_RESP))
			return WL_ARM_MGMT_NONE;
		if (peer_off)
			*peer_off = 10;
		if (body_off)
			*body_off = 0;
		if (body_len)
			*body_len = len;
		return WL_ARM_MGMT_BSS;
	}
	if (memcmp(mpdu + 4, self, 6) != 0)	/* A1 (RA) = us (unicast) */
		return WL_ARM_MGMT_NONE;
	if (subtype == WL_ARM_FC_SUBTYPE_AUTH) {
		alg = (u16)mpdu[WL_ARM_MGMT_HDR] |
		      ((u16)mpdu[WL_ARM_MGMT_HDR + 1] << 8);
		if (alg == WL_ARM_AUTH_ALG_SAE) {
			/* SAE: to the -Dwl backend as a WLC_E_AUTH record. The
			 * body slice (alg|seq|status|...) is what sim2_post_event
			 * wants. */
			kind = WL_ARM_MGMT_EXT_AUTH;
			bo = WL_ARM_MGMT_HDR;
			bl = len - WL_ARM_MGMT_HDR;
		} else if (alg == WL_ARM_AUTH_ALG_OPEN) {
			/* Open System Authentication Response -> the join FSM. */
			kind = WL_ARM_MGMT_RX_MLME;
			bo = 0;
			bl = len;
		} else {
			return WL_ARM_MGMT_NONE;
		}
	} else if (subtype == WL_ARM_FC_SUBTYPE_ASSOC_RESP ||
		   subtype == WL_ARM_FC_SUBTYPE_REASSOC_RESP) {
		/* (Re)Association Response -> the join FSM, whole frame kept so
		 * the response IEs (OWE DH element, RSN) reach assoc_resp_ies. */
		kind = WL_ARM_MGMT_RX_MLME;
		bo = 0;
		bl = len;
	} else {
		return WL_ARM_MGMT_NONE;
	}

	if (peer_off)
		*peer_off = 10;			/* A2 = the peer */
	if (body_off)
		*body_off = bo;
	if (body_len)
		*body_len = bl;
	return kind;
}

/* See wl_arm_core.h */
int wl_arm_auth_dup(struct wl_arm_auth_seen *s, const u8 *mpdu, u32 len)
{
	u16 sc;
	int dup;

	if (len < WL_ARM_MGMT_HDR)
		return 0;
	sc = (u16)mpdu[22] | ((u16)mpdu[23] << 8);
	dup = s->valid && (mpdu[1] & 0x08) && sc == s->seqctl;	/* Retry */
	s->seqctl = sc;
	s->valid = 1;
	return dup;
}

/*
 * The MPDU inside a monitor-netdev frame: radiotap header and trailing FCS
 * off (see wl_arm_core.h).
 * The only radiotap field before FLAGS (bit 1) is TSFT (bit 0, u64,
 * 8-aligned from the start of the header).
 */
static u32 rt_le32(const u8 *b)
{
	return (u32)b[0] | ((u32)b[1] << 8) | ((u32)b[2] << 16) | ((u32)b[3] << 24);
}

int wl_radiotap_mpdu(const u8 *buf, u32 len, u32 *mpdu_off, u32 *mpdu_len)
{
	u32 it_len, present, word, off, n;
	u8 flags = 0;

	if (!buf || len < 8)
		return -1;
	if (buf[0] != 0)		/* radiotap version 0 only */
		return -1;
	it_len = (u32)buf[2] | ((u32)buf[3] << 8);
	if (it_len < 8 || it_len >= len)
		return -1;
	present = rt_le32(buf + 4);
	off = 4;
	word = present;
	while (word & 0x80000000u) {	/* extended it_present words */
		off += 4;
		if (off + 4 > it_len)
			return -1;
		word = rt_le32(buf + off);
	}
	off += 4;			/* first field */
	if (present & 0x1)		/* TSFT */
		off = ((off + 7) & ~7u) + 8;
	if (present & 0x2) {		/* FLAGS */
		if (off + 1 > it_len)
			return -1;
		flags = buf[off];
	}
	if (flags & WL_RT_F_BADFCS)
		return -2;
	if (flags & WL_RT_F_DATAPAD)
		return -1;
	n = len - it_len;
	if (flags & WL_RT_F_FCS) {
		if (n <= 4)
			return -1;
		n -= 4;
	}
	if (mpdu_off)
		*mpdu_off = it_len;
	if (mpdu_len)
		*mpdu_len = n;
	return 0;
}

/* ---- acknowledgements of our data frames (wl_arm_core.h) ---- */
void wl_arm_ack_join(struct wl_arm_ack *a)
{
	a->run = 0;
	a->hold = 0;
	a->old = a->inflight;
}

enum wl_arm_ack_verdict wl_arm_ack_next(const struct wl_arm_ack *a,
					unsigned long now, unsigned long hz)
{
	if (a->hold)
		return !a->inflight && now - a->probe_at >= hz / 4 ?
		       WL_ARM_ACK_SEND : WL_ARM_ACK_DROP;
	return a->inflight < (a->run >= WL_ARM_ACK_SUSPECT ?
			      WL_ARM_ACK_INFLIGHT_LOW : WL_ARM_ACK_INFLIGHT) ?
	       WL_ARM_ACK_SEND : WL_ARM_ACK_WAIT;
}

void wl_arm_ack_sent(struct wl_arm_ack *a, unsigned long now)
{
	if (!a->inflight++)
		a->done_at = now;
	a->probe_at = now;
}

void wl_arm_ack_unseen(struct wl_arm_ack *a, unsigned long now)
{
	a->probe_at = now;
}

void wl_arm_ack_forget(struct wl_arm_ack *a)
{
	a->inflight = 0;
	a->old = 0;
}

int wl_arm_ack_done(struct wl_arm_ack *a, u32 txs, unsigned long now,
		    unsigned long hz)
{
	if (a->inflight)
		a->inflight--;
	a->done_at = now;
	if (a->old) {
		a->old--;
		a->c_other++;
		return 0;
	}
	if (txs & WL_ARM_TXS_ACKED) {
		int was = a->hold;

		a->c_ack++;
		a->run = 0;
		a->hold = 0;
		return was ? -1 : 0;
	}
	if ((txs & WL_ARM_TXS_SUPPR) || !(txs & WL_ARM_TXS_COUNT)) {
		a->c_other++;		/* never on the air: says nothing */
		return 0;
	}
	a->c_noack++;
	if (!a->run++)
		a->first = now;
	if (a->hold || !a->c_ack || a->run < WL_ARM_ACK_HOLD_RUN ||
	    now - a->first < hz)
		return 0;
	a->hold = 1;
	a->c_hold++;
	return 1;
}

int wl_arm_ack_stuck(const struct wl_arm_ack *a, unsigned long now,
		     unsigned long hz)
{
	return a->inflight && now - a->done_at >= 5 * hz;
}
