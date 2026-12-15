// SPDX-License-Identifier: GPL-2.0
/*
 * wl_arm_pmf.c - arm=1 robust management frames (IEEE 802.11w) for
 * kmod-wl-sta; see wl_arm_pmf.h.
 *
 * Portable C, no kernel/libc dependency beyond memcpy/memcmp/memset; the
 * CCMP-128 and BIP-CMAC-128 primitives are sim_crypto.c's (byte-exact with
 * pycryptodome and the hostap wlantest vectors).
 */
#include "wl_arm_pmf.h"

#define HDR		24
#define FC_TYPE_MASK	0x0c
#define FC_TYPE_MGMT	0x00
#define ST_DISASSOC	0x0a
#define ST_DEAUTH	0x0c
#define ST_ACTION	0x0d
#define ST_ACTION_NOACK	0x0e
#define FC1_PROTECTED	0x40
#define CAT_SA_QUERY	8
#define SAQ_REQUEST	0
#define SAQ_RESPONSE	1
#define SAQ_TRID_LEN	2
#define EID_MMIE	76
#define CCMP_OVERHEAD	16	/* 8-byte CCMP header + 8-byte MIC */

static int is_group(const u8 *a)
{
	return a[0] & 1;
}

int wl_arm_pmf_robust_category(u8 cat)
{
	switch (cat) {
	case 4:		/* Public */
	case 7:		/* HT */
	case 11:	/* Unprotected WNM */
	case 12:	/* TDLS */
	case 15:	/* Self-protected */
	case 20:	/* Unprotected DMG */
	case 21:	/* VHT */
	case 22:	/* Unprotected S1G */
	case 26:	/* FILS */
	case 30:	/* HE */
	case 127:	/* Vendor-specific */
		return 0;
	default:
		return cat < 128;	/* 128..255: error returns, not robust */
	}
}

void wl_arm_pmf_init(struct wl_arm_pmf *p, const u8 self[6])
{
	memset(p, 0, sizeof(*p));
	memcpy(p->self, self, 6);
}

void wl_arm_pmf_clear(struct wl_arm_pmf *p)
{
	memset(p->tk, 0, sizeof(p->tk));
	p->tk_valid = 0;
	p->tk_kid = 0;
	p->rx_pn = 0;
	p->tx_pn = 0;
	memset(p->igtk, 0, sizeof(p->igtk));
}

void wl_arm_pmf_assoc(struct wl_arm_pmf *p, const u8 bssid[6], int mfp)
{
	wl_arm_pmf_clear(p);
	memcpy(p->bssid, bssid, 6);
	p->mfp = mfp ? 1 : 0;
}

int wl_arm_pmf_set_ptk(struct wl_arm_pmf *p, const u8 *tk, u32 len, int kid)
{
	if (!tk || len != 16 || kid < 0 || kid > 1)
		return -1;
	memcpy(p->tk, tk, 16);
	p->tk_kid = kid;
	p->tk_valid = 1;
	p->rx_pn = 0;
	p->tx_pn = 0;
	return 0;
}

int wl_arm_pmf_set_igtk(struct wl_arm_pmf *p, int kid, const u8 *key, u32 len,
			const u8 *ipn6)
{
	struct wl_arm_pmf_igtk *g;

	if ((kid != 4 && kid != 5) || !key || len != 16)
		return -1;
	g = &p->igtk[kid - 4];
	memcpy(g->key, key, 16);
	g->ipn = 0;
	if (ipn6) {
		int i;

		for (i = 0; i < 6; i++)
			g->ipn |= (u64)ipn6[i] << (8 * i);
	}
	g->valid = 1;
	return 0;
}

int wl_arm_pmf_active(const struct wl_arm_pmf *p)
{
	return p->mfp && p->tk_valid;
}

static u16 le16(const u8 *b)
{
	return (u16)(b[0] | (b[1] << 8));
}

/* The frame's robustness: 1 robust, 0 not, -1 too short to tell. A
 * Protected Action frame is robust (its category is encrypted; the sender
 * made it robust), as in mac80211's _ieee80211_is_robust_mgmt_frame. */
static int robust(const u8 *f, u32 len, u8 st)
{
	if (st == ST_DEAUTH || st == ST_DISASSOC)
		return 1;
	if (f[1] & FC1_PROTECTED)
		return 1;
	if (len < HDR + 1)
		return -1;
	return wl_arm_pmf_robust_category(f[HDR]);
}


/* Verdict for an accepted plaintext frame in out[0..n): Deauth/Disassoc
 * need the 2-byte reason; an Action frame needs its category; an SA Query
 * Request (category 8, action 0, 2-byte transaction id) is answered here. */
static enum wl_pmf_rx accepted(struct wl_arm_pmf *p, const u8 *out, u32 n,
			       u8 st, u16 *reason)
{
	if (st == ST_DEAUTH || st == ST_DISASSOC) {
		if (n < HDR + 2) {
			p->c_short++;
			return WL_PMF_RX_DROP_SHORT;
		}
		if (reason)
			*reason = le16(out + HDR);
		return st == ST_DEAUTH ? WL_PMF_RX_DEAUTH : WL_PMF_RX_DISASSOC;
	}
	if (n < HDR + 1) {
		p->c_short++;
		return WL_PMF_RX_DROP_SHORT;
	}
	if (out[HDR] == CAT_SA_QUERY) {
		if (n < HDR + 2 + SAQ_TRID_LEN) {
			p->c_short++;
			return WL_PMF_RX_DROP_SHORT;
		}
		if (is_group(out + 4))
			return WL_PMF_RX_IGNORE;	/* SA Query is unicast only */
		if (out[HDR + 1] == SAQ_REQUEST) {
			p->c_saq_req++;
			return WL_PMF_RX_SAQ_REQ;
		}
	}
	return WL_PMF_RX_ACTION;
}

/* copy an unprotected frame through unchanged */
static enum wl_pmf_rx pass_plain(struct wl_arm_pmf *p, const u8 *f, u32 len,
				 u8 st, u8 *out, u32 cap, u32 *out_len,
				 u16 *reason)
{
	if (len > cap) {
		p->c_short++;
		return WL_PMF_RX_DROP_SHORT;
	}
	memcpy(out, f, len);
	*out_len = len;
	p->c_unprot_ok++;
	return accepted(p, out, len, st, reason);
}

/* Individually addressed robust frame from the AP to us. */
static enum wl_pmf_rx rx_unicast(struct wl_arm_pmf *p, const u8 *f, u32 len,
				 u8 st, u8 *out, u32 cap, u32 *out_len,
				 u16 *reason)
{
	const u8 *iv;
	size_t n = 0;
	u64 pn, pn_dec = 0;
	int kid = -1;

	if (!(f[1] & FC1_PROTECTED)) {
		if (wl_arm_pmf_active(p)) {
			if (st == ST_DEAUTH || st == ST_DISASSOC) {
				if (len < HDR + 2) {
					p->c_short++;
					return WL_PMF_RX_DROP_SHORT;
				}
				*reason = le16(f + HDR);
				p->c_unprot_deauth++;
				return st == ST_DEAUTH ? WL_PMF_RX_UNPROT_DEAUTH :
							 WL_PMF_RX_UNPROT_DISASSOC;
			}
			p->c_unprot_drop++;
			return WL_PMF_RX_DROP_UNPROT;
		}
		if (p->mfp && st != ST_DEAUTH && st != ST_DISASSOC) {
			p->c_nokey++;		/* MFP, no PTK yet: no robust Action */
			return WL_PMF_RX_DROP_NOKEY;
		}
		if (!p->mfp && len > HDR && f[HDR] == CAT_SA_QUERY &&
		    st != ST_DEAUTH && st != ST_DISASSOC)
			return WL_PMF_RX_IGNORE;	/* SA Query needs MFP */
		return pass_plain(p, f, len, st, out, cap, out_len, reason);
	}

	/* Protected: CCMP under the TK, standard management construction */
	if (!wl_arm_pmf_active(p)) {
		p->c_nokey++;
		return WL_PMF_RX_DROP_NOKEY;
	}
	if (len < HDR + CCMP_OVERHEAD + 1) {
		p->c_short++;
		return WL_PMF_RX_DROP_SHORT;
	}
	iv = f + HDR;
	if (!(iv[3] & 0x20) || (iv[3] >> 6) != p->tk_kid) {
		p->c_nokey++;			/* no ExtIV, or not the PTK's id */
		return WL_PMF_RX_DROP_NOKEY;
	}
	pn = (u64)iv[0] | ((u64)iv[1] << 8) | ((u64)iv[4] << 16) |
	     ((u64)iv[5] << 24) | ((u64)iv[6] << 32) | ((u64)iv[7] << 40);
	if (pn <= p->rx_pn) {			/* replay check before the MIC */
		p->c_replay++;
		return WL_PMF_RX_DROP_REPLAY;
	}
	if (cap < len - CCMP_OVERHEAD ||
	    wl_ccmp_decrypt(p->tk, f, len, out, cap, &n, &pn_dec, &kid) != 0) {
		p->c_mic++;
		return WL_PMF_RX_DROP_MIC;
	}
	p->rx_pn = pn;				/* advance only after the MIC */
	p->c_prot_ok++;
	*out_len = (u32)n;
	return accepted(p, out, (u32)n, st, reason);
}

/* Group-addressed robust frame from the AP: BIP-CMAC-128 MMIE at the end. */
static enum wl_pmf_rx rx_group(struct wl_arm_pmf *p, const u8 *f, u32 len,
			       u8 st, u8 *out, u32 cap, u32 *out_len,
			       u16 *reason)
{
	const u8 *m;
	struct wl_arm_pmf_igtk *g;
	u64 ipn = 0;
	int kid, i, has_mmie;

	if (f[1] & FC1_PROTECTED) {		/* BIP never sets Protected */
		p->c_nokey++;
		return WL_PMF_RX_DROP_NOKEY;
	}
	m = f;
	has_mmie = 0;
	if (len >= HDR + WL_PMF_MMIE_LEN) {
		m = f + len - WL_PMF_MMIE_LEN;
		has_mmie = m[0] == EID_MMIE && m[1] == WL_PMF_MMIE_LEN - 2;
	}
	if (!wl_arm_pmf_active(p))		/* pre-PMF rules: as is */
		return pass_plain(p, f, len, st, out, cap, out_len, reason);
	if (!has_mmie) {			/* absent or short MMIE */
		if (st == ST_DEAUTH || st == ST_DISASSOC) {
			if (len < HDR + 2) {
				p->c_short++;
				return WL_PMF_RX_DROP_SHORT;
			}
			*reason = le16(f + HDR);
			p->c_unprot_deauth++;
			return st == ST_DEAUTH ? WL_PMF_RX_UNPROT_DEAUTH :
						 WL_PMF_RX_UNPROT_DISASSOC;
		}
		p->c_unprot_drop++;
		return WL_PMF_RX_DROP_UNPROT;
	}
	kid = m[2] | (m[3] << 8);
	if ((kid != 4 && kid != 5) || !p->igtk[kid - 4].valid) {
		p->c_nokey++;
		return WL_PMF_RX_DROP_NOKEY;
	}
	g = &p->igtk[kid - 4];
	for (i = 0; i < 6; i++)
		ipn |= (u64)m[4 + i] << (8 * i);
	if (ipn <= g->ipn) {			/* replay check before the MIC */
		p->c_replay++;
		return WL_PMF_RX_DROP_REPLAY;
	}
	if (wl_bip_verify(g->key, kid, f, len, (u64 *)0) != 0) {
		p->c_mic++;
		return WL_PMF_RX_DROP_MIC;
	}
	if (len - WL_PMF_MMIE_LEN > cap) {
		p->c_short++;
		return WL_PMF_RX_DROP_SHORT;
	}
	g->ipn = ipn;				/* advance only after the MIC */
	p->c_bip_ok++;
	memcpy(out, f, len - WL_PMF_MMIE_LEN);	/* the MMIE stripped */
	*out_len = len - WL_PMF_MMIE_LEN;
	return accepted(p, out, *out_len, st, reason);
}

enum wl_pmf_rx wl_arm_pmf_rx(struct wl_arm_pmf *p, const u8 *mpdu, u32 len,
			     u8 *out, u32 out_cap, u32 *out_len, u16 *reason)
{
	u16 dummy = 0;
	u32 dn = 0;
	u8 st;
	int r;

	if (!out_len)
		out_len = &dn;
	if (!reason)
		reason = &dummy;
	*out_len = 0;
	*reason = 0;
	if (!p || !mpdu || !out || len < HDR)
		return len < HDR ? WL_PMF_RX_NOT_MGMT : WL_PMF_RX_DROP_SHORT;
	if ((mpdu[0] & FC_TYPE_MASK) != FC_TYPE_MGMT)
		return WL_PMF_RX_NOT_MGMT;
	st = (u8)(mpdu[0] >> 4);
	if (st != ST_DEAUTH && st != ST_DISASSOC && st != ST_ACTION &&
	    st != ST_ACTION_NOACK)
		return WL_PMF_RX_IGNORE;	/* beacon, auth, ... not here */
	if (memcmp(mpdu + 10, p->bssid, 6) || memcmp(mpdu + 16, p->bssid, 6))
		return WL_PMF_RX_IGNORE;	/* not from our AP */
	if (!is_group(mpdu + 4) && memcmp(mpdu + 4, p->self, 6))
		return WL_PMF_RX_IGNORE;	/* unicast to someone else */
	r = robust(mpdu, len, st);
	if (r < 0) {
		p->c_short++;
		return WL_PMF_RX_DROP_SHORT;
	}
	if (!r)
		return WL_PMF_RX_IGNORE;	/* non-robust Action: not here */
	if (is_group(mpdu + 4))
		return rx_group(p, mpdu, len, st, out, out_cap, out_len, reason);
	return rx_unicast(p, mpdu, len, st, out, out_cap, out_len, reason);
}

u32 wl_arm_pmf_build_mgmt(const struct wl_arm_pmf *p, u8 subtype,
			  const u8 *body, u32 body_len, u8 *out, u32 out_cap)
{
	if (!p || !out || out_cap < HDR || body_len > out_cap - HDR ||
	    (body_len && !body))
		return 0;
	memset(out, 0, HDR);
	out[0] = (u8)((subtype & 0x0f) << 4);	/* type 0 = management */
	memcpy(out + 4, p->bssid, 6);		/* A1 = the AP */
	memcpy(out + 10, p->self, 6);		/* A2 = us */
	memcpy(out + 16, p->bssid, 6);		/* A3 = BSSID */
	if (body_len)
		memcpy(out + HDR, body, body_len);
	return HDR + body_len;
}

u32 wl_arm_pmf_saq_response(struct wl_arm_pmf *p, const u8 *req, u32 req_len,
			    u8 *out, u32 out_cap)
{
	u8 body[2 + SAQ_TRID_LEN];
	u32 n;

	if (!p || !req || req_len < HDR + 2 + SAQ_TRID_LEN ||
	    req[HDR] != CAT_SA_QUERY || req[HDR + 1] != SAQ_REQUEST)
		return 0;
	body[0] = CAT_SA_QUERY;
	body[1] = SAQ_RESPONSE;
	memcpy(body + 2, req + HDR + 2, SAQ_TRID_LEN);	/* same transaction id */
	n = wl_arm_pmf_build_mgmt(p, ST_ACTION, body, sizeof(body), out, out_cap);
	if (n)
		p->c_saq_resp_built++;
	return n;
}

/* the next TX PN under the TK: the shared stock counter if wired */
static u64 next_tx_pn(struct wl_arm_pmf *p)
{
	if (p->tx_pn_next)
		return p->tx_pn_next(p->ctx);
	if (p->tx_pn >= WL_PMF_PN_MAX)
		return 0;
	return ++p->tx_pn;
}

u32 wl_arm_pmf_protect(struct wl_arm_pmf *p, const u8 *frame, u32 len,
		       u8 *out, u32 out_cap)
{
	u8 st;
	int r;
	u64 pn;
	size_t n;

	if (!p || !frame || !out || len < HDR ||
	    (frame[0] & FC_TYPE_MASK) != FC_TYPE_MGMT ||
	    (frame[1] & FC1_PROTECTED))
		goto refuse;
	st = (u8)(frame[0] >> 4);
	r = (st == ST_DEAUTH || st == ST_DISASSOC || st == ST_ACTION ||
	     st == ST_ACTION_NOACK) ? robust(frame, len, st) : 0;
	if (r < 0)
		goto refuse;
	if (r && is_group(frame + 4))
		goto refuse;			/* a STA sends no group robust frame */
	if (!r || !p->mfp || (!p->tk_valid &&
			      (st == ST_DEAUTH || st == ST_DISASSOC))) {
		if (len > out_cap)
			goto refuse;
		memmove(out, frame, len);
		p->c_tx_plain++;
		return len;
	}
	if (!p->tk_valid)
		goto refuse;			/* robust Action, MFP, no PTK */
	if (out_cap < len + CCMP_OVERHEAD)
		goto refuse;
	pn = next_tx_pn(p);
	if (!pn || pn > WL_PMF_PN_MAX)
		goto refuse;
	n = wl_ccmp_encrypt(p->tk, frame, len, pn, p->tk_kid, out, out_cap);
	if (!n)
		goto refuse;
	p->c_tx_prot++;
	return (u32)n;
refuse:
	if (p)
		p->c_tx_refused++;
	return 0;
}
