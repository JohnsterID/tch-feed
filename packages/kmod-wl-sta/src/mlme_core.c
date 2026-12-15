// SPDX-License-Identifier: GPL-2.0
/*
 * mlme_core.c - portable STA MLME for kmod-wl-sta. See mlme_core.h.
 *
 * No kernel/libc dependency beyond memcpy/memcmp/memset. 802.11 little-endian
 * fields are written/read byte-wise so the object is endian-safe and needs no
 * headers. Frame layouts follow IEEE 802.11-2012 and were checked against real
 * hostapd/wpa_supplicant frames captured over mac80211_hwsim,
 * offline.
 */
#include "mlme_core.h"
#include "sim_crypto.h"	/* CCMP / BIP for the PMF receive checks */

/* ---- 802.11 constants ---- */
#define FC_TYPE_MGMT      0x00
#define FC_SUBTYPE_SHIFT  4
#define ST_ASSOC_RESP     0x1
#define ST_PROBE_RESP     0x5
#define ST_BEACON         0x8
#define ST_DISASSOC       0xA
#define ST_AUTH           0xB
#define ST_DEAUTH         0xC

#define MGMT_HDR_LEN      24
#define CAP_PRIVACY       0x0010

#define EID_SSID          0
#define EID_RATES         1
#define EID_EXT_RATES     50	/* Extended Supported Rates */
#define EID_DSPARAM       3
#define EID_RSN           48

#define AUTH_ALG_OPEN     0
#define AUTH_ALG_SAE      3
#define STATUS_SUCCESS    0
#define FC1_PROTECTED     0x40
#define RSN_CAP_MFPC      0x0080

/* ---- little-endian helpers ---- */
static void put16(u8 *p, u16 v) { p[0] = (u8)v; p[1] = (u8)(v >> 8); }
static u16  get16(const u8 *p)  { return (u16)(p[0] | (p[1] << 8)); }

static int mac_eq(const u8 *a, const u8 *b)
{
	return memcmp(a, b, WL_STA_ETH_ALEN) == 0;
}

static void mlog(struct wl_sta_mlme *m, const char *s)
{
	if (m->ops.log)
		m->ops.log(m->ctx, s);
}

static void set_state(struct wl_sta_mlme *m, enum wl_sta_state s)
{
	m->state = s;
	m->t_state = m->ops.now_ms ? m->ops.now_ms(m->ctx) : 0;
}

/* Write the common 24-byte mgmt header. fc_subtype is the 4-bit subtype.
 * A STA sends to-AP: addr1=BSSID (RA), addr2=self (TA), addr3=BSSID. */
static void put_mgmt_hdr(u8 *o, u8 subtype, const u8 *bssid, const u8 *self,
			 u16 seqno)
{
	o[0] = (u8)((subtype << FC_SUBTYPE_SHIFT) | FC_TYPE_MGMT);
	o[1] = 0x00;			/* flags: ToDS=0,FromDS=0 for mgmt */
	put16(o + 2, 0);		/* duration (HW fills) */
	memcpy(o + 4,  bssid, WL_STA_ETH_ALEN);   /* addr1 RA   */
	memcpy(o + 10, self,  WL_STA_ETH_ALEN);   /* addr2 TA   */
	memcpy(o + 16, bssid, WL_STA_ETH_ALEN);   /* addr3 BSSID*/
	put16(o + 22, (u16)(seqno << 4));	  /* seq<<4, frag=0 */
}

size_t wl_sta_build_auth_open(const u8 *self, const u8 *bssid, u16 seqno,
			      u8 *out, size_t outcap)
{
	if (outcap < MGMT_HDR_LEN + 6)
		return 0;
	put_mgmt_hdr(out, ST_AUTH, bssid, self, seqno);
	put16(out + 24, AUTH_ALG_OPEN);		/* algorithm */
	put16(out + 26, 1);			/* transaction seq 1 */
	put16(out + 28, STATUS_SUCCESS);	/* status */
	return MGMT_HDR_LEN + 6;
}

size_t wl_sta_build_assoc_req(const u8 *self, const u8 *bssid,
			      const u8 *ssid, u8 ssid_len,
			      const u8 *rsn_ie, size_t rsn_len,
			      u16 seqno, u8 *out, size_t outcap)
{
	size_t n = MGMT_HDR_LEN;
	static const u8 rates[] = { 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24 };
	/*
	 * 24, 36, 48 and 54 Mbps in an
	 * Extended Supported Rates element. wl.ko's AP refuses (status 18) a
	 * request that lacks one of the BSS's basic rates (wlc_ap_process_assocreq
	 * 0x1ad290..0x1ad2cc, basic bit masked), and some BSSs have 24 Mbps
	 * basic. Directly after Supported Rates, as IEEE 802.11-2020 Table 9-35
	 * orders the Association Request body.
	 */
	static const u8 ext_rates[] = { 0x30, 0x48, 0x60, 0x6c };
	u16 capab = 0x0001;			/* ESS */

	if (ssid_len > WL_STA_MAX_SSID)
		return 0;
	if (rsn_ie && rsn_len)
		capab |= CAP_PRIVACY;
	if (outcap < n + 4 + 2 + ssid_len + 2 + sizeof(rates) + 2 + sizeof(ext_rates) +
		     rsn_len)
		return 0;

	put_mgmt_hdr(out, 0 /* Association Request subtype */, bssid, self, seqno);

	put16(out + n, capab); n += 2;		/* capability info */
	put16(out + n, 3);     n += 2;		/* listen interval */

	out[n++] = EID_SSID;
	out[n++] = ssid_len;
	memcpy(out + n, ssid, ssid_len); n += ssid_len;

	out[n++] = EID_RATES;
	out[n++] = (u8)sizeof(rates);
	memcpy(out + n, rates, sizeof(rates)); n += sizeof(rates);

	out[n++] = EID_EXT_RATES;
	out[n++] = (u8)sizeof(ext_rates);
	memcpy(out + n, ext_rates, sizeof(ext_rates)); n += sizeof(ext_rates);

	if (rsn_ie && rsn_len) {
		memcpy(out + n, rsn_ie, rsn_len);   /* passthrough from supplicant */
		n += rsn_len;
	}
	return n;
}

/* ---- uplink data header (ToDS; the glue owns this) ---- */
static const u8 LLC_SNAP[6] = { 0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00 };

#define FC_TYPE_DATA      0x02
#define FC_SUBTYPE_QOS    0x08	/* QoS-data subtype bit */
#define FC_FLAG_TODS      0x01

size_t wl_sta_build_data_hdr(const u8 *self, const u8 *bssid, const u8 *da,
			     int qos, u8 qos_tid, u16 seqno,
			     u8 *out, size_t outcap)
{
	size_t hdr = qos ? MGMT_HDR_LEN + 2 : MGMT_HDR_LEN;

	if (outcap < hdr)
		return 0;
	/* FC: data (0x08) [| QoS 0x80], ToDS in the flags byte */
	out[0] = (u8)(FC_TYPE_DATA << 2);
	if (qos)
		out[0] |= (FC_SUBTYPE_QOS << FC_SUBTYPE_SHIFT);
	out[1] = FC_FLAG_TODS;
	put16(out + 2, 0);			/* duration (HW fills) */
	memcpy(out + 4,  bssid, WL_STA_ETH_ALEN);   /* addr1 RA  = BSSID */
	memcpy(out + 10, self,  WL_STA_ETH_ALEN);   /* addr2 TA  = self  */
	memcpy(out + 16, da,    WL_STA_ETH_ALEN);   /* addr3     = DA    */
	put16(out + 22, (u16)(seqno << 4));	    /* seq<<4, frag=0 */
	if (qos)
		put16(out + 24, (u16)(qos_tid & 0x0007));   /* QoS control */
	return hdr;
}

size_t wl_sta_build_uplink(const u8 *self, const u8 *bssid,
			   const u8 *eth, size_t eth_len,
			   int qos, u8 qos_tid, u16 seqno,
			   u8 *out, size_t outcap)
{
	size_t hdr, n;

	if (eth_len < 14)			/* dst+src+etype */
		return 0;
	hdr = wl_sta_build_data_hdr(self, bssid, eth /* dst = A3 */,
				    qos, qos_tid, seqno, out, outcap);
	if (!hdr)
		return 0;
	n = hdr;
	if (outcap < n + 8 + (eth_len - 14))
		return 0;
	memcpy(out + n, LLC_SNAP, 6); n += 6;
	memcpy(out + n, eth + 12, 2); n += 2;	/* ethertype from the 802.3 frame */
	memcpy(out + n, eth + 14, eth_len - 14);
	n += eth_len - 14;
	return n;
}

size_t wl_sta_decap_data(const u8 *frame, size_t len, u8 *out, size_t outcap)
{
	size_t hdr = MGMT_HDR_LEN;
	const u8 *a1, *a2, *a3, *da, *sa, *payload;
	size_t paylen;

	if (len < MGMT_HDR_LEN + 8)
		return 0;
	if ((frame[0] & 0x0c) != (FC_TYPE_DATA << 2))		/* type == data */
		return 0;
	if (frame[0] & (FC_SUBTYPE_QOS << FC_SUBTYPE_SHIFT))	/* QoS: +2 */
		hdr += 2;
	if (len < hdr + 8)
		return 0;
	if (memcmp(frame + hdr, LLC_SNAP, 6) != 0)		/* LLC/SNAP only */
		return 0;
	a1 = frame + 4; a2 = frame + 10; a3 = frame + 16;
	/* DS bits: FromDS -> DA=A1, SA=A3; ToDS -> DA=A3, SA=A2; else DA=A1,SA=A2 */
	if (frame[1] & 0x02) {		/* FromDS (the AP -> us case) */
		da = a1; sa = a3;
	} else if (frame[1] & 0x01) {	/* ToDS */
		da = a3; sa = a2;
	} else {
		da = a1; sa = a2;
	}
	payload = frame + hdr + 6;	/* after LLC/SNAP OUI; keep ethertype */
	paylen = len - hdr - 6;		/* ethertype(2) + data */
	if (outcap < 12 + paylen)
		return 0;
	memcpy(out, da, 6);
	memcpy(out + 6, sa, 6);
	memcpy(out + 12, payload, paylen);
	return 12 + paylen;
}

int wl_sta_mlme_tx_8023(struct wl_sta_mlme *m, const u8 *eth, size_t len)
{
	size_t n;

	if (m->state != WL_STA_RUN) {
		m->c_tx_drop++;
		return -1;
	}
	n = wl_sta_build_uplink(m->self, m->sel.bssid, eth, len,
				0, 0, ++m->txseq, m->txbuf, sizeof(m->txbuf));
	if (!n) {
		m->c_tx_drop++;
		return -1;
	}
	if (m->ops.tx_data)
		return m->ops.tx_data(m->ctx, m->txbuf, n);
	if (m->ops.send_mgmt)
		return m->ops.send_mgmt(m->ctx, m->txbuf, n);
	return -1;
}

int wl_sta_rsn_parse(const u8 *ie, size_t len, u32 *akms, u16 *caps)
{
	size_t off = 2, end, i, cnt;

	*akms = 0;
	*caps = 0;
	if (len < 4 || ie[0] != EID_RSN || (size_t)ie[1] + 2 > len || ie[1] < 2)
		return -1;
	end = (size_t)ie[1] + 2;
	if (get16(ie + 2) != 1)			/* version */
		return -1;
	off = 4;
	if (off + 4 > end)
		return 0;			/* defaults only */
	off += 4;				/* group cipher */
	if (off + 2 > end)
		return -1;
	cnt = get16(ie + off); off += 2;
	if (off + 4 * cnt > end)
		return -1;
	off += 4 * cnt;				/* pairwise ciphers */
	if (off + 2 > end)
		return 0;
	cnt = get16(ie + off); off += 2;
	if (off + 4 * cnt > end)
		return -1;
	for (i = 0; i < cnt; i++, off += 4)
		if (ie[off] == 0x00 && ie[off + 1] == 0x0f && ie[off + 2] == 0xac &&
		    ie[off + 3] < 32)
			*akms |= 1u << ie[off + 3];
	if (off + 2 <= end)
		*caps = get16(ie + off);
	return 0;
}

int wl_sta_parse_bcn_prb(const u8 *frame, size_t len, struct wl_sta_bss *bss)
{
	const u8 *ie;
	size_t off;

	if (len < MGMT_HDR_LEN + 12)
		return -1;
	memset(bss, 0, sizeof(*bss));
	memcpy(bss->bssid, frame + 16, WL_STA_ETH_ALEN);	/* addr3 */
	/* fixed params: timestamp(8) beacon-int(2) capab(2) */
	bss->capab = get16(frame + MGMT_HDR_LEN + 10);
	bss->privacy = (bss->capab & CAP_PRIVACY) ? 1 : 0;

	off = MGMT_HDR_LEN + 12;
	ie = frame;
	while (off + 2 <= len) {
		u8 id = ie[off];
		u8 l  = ie[off + 1];
		if (off + 2 + l > len)
			break;
		switch (id) {
		case EID_SSID:
			if (l <= WL_STA_MAX_SSID) {
				memcpy(bss->ssid, ie + off + 2, l);
				bss->ssid_len = l;
			}
			break;
		case EID_DSPARAM:
			if (l >= 1)
				bss->channel = ie[off + 2];
			break;
		case EID_RSN:
			bss->rsn_present = 1;
			wl_sta_rsn_parse(ie + off, (size_t)l + 2, &bss->rsn_akms,
					 &bss->rsn_caps);
			break;
		default:
			break;
		}
		off += 2 + l;
	}
	return 0;
}

/* ---- lifecycle ---- */
void wl_sta_mlme_init(struct wl_sta_mlme *m, const struct wl_sta_ops *ops,
		      void *ctx, const u8 self[WL_STA_ETH_ALEN])
{
	memset(m, 0, sizeof(*m));
	m->ops = *ops;
	m->ctx = ctx;
	memcpy(m->self, self, WL_STA_ETH_ALEN);
	m->state = WL_STA_IDLE;
	m->timeout_ms = 2000;
}

int wl_sta_mlme_connect(struct wl_sta_mlme *m, const u8 *ssid, u8 ssid_len,
			int want_privacy)
{
	if (ssid_len > WL_STA_MAX_SSID)
		return -1;
	memcpy(m->target_ssid, ssid, ssid_len);
	m->target_ssid_len = ssid_len;
	m->want_privacy = want_privacy;
	m->nbss = 0;
	m->aid = 0;
	m->reason = WL_STA_R_NONE;
	set_state(m, WL_STA_SCANNING);
	mlog(m, "connect: scanning");
	return 0;
}

int wl_sta_mlme_set_rsn_ie(struct wl_sta_mlme *m, const u8 *ie, size_t len)
{
	if (!ie || !len) {
		m->rsn_len = 0;
		return 0;
	}
	if (len > sizeof(m->rsn_ie))
		return -1;
	memcpy(m->rsn_ie, ie, len);
	m->rsn_len = (u16)len;
	m->own_rsn_caps = 0;
	{
		/* the blob may hold more than the RSN IE (the OWE DH
		 * element follows it); the caps come from the first RSN IE */
		size_t off = 0;
		u32 akms;

		while (off + 2 <= len && off + 2 + (size_t)ie[off + 1] <= len) {
			if (ie[off] == EID_RSN) {
				if (wl_sta_rsn_parse(ie + off, len - off, &akms,
						     &m->own_rsn_caps) < 0)
					m->own_rsn_caps = 0;
				break;
			}
			off += 2 + (size_t)ie[off + 1];
		}
	}
	return 0;
}

void wl_sta_mlme_set_mfp(struct wl_sta_mlme *m, int mfp)
{
	m->mfp_req = mfp;
}

/* add/update a BSS in the list from a beacon/probe-resp */
static void note_bss(struct wl_sta_mlme *m, const struct wl_sta_bss *b)
{
	int i;
	for (i = 0; i < m->nbss; i++) {
		if (mac_eq(m->bsslist[i].bssid, b->bssid)) {
			m->bsslist[i] = *b;
			return;
		}
	}
	if (m->nbss < WL_STA_MAX_BSS)
		m->bsslist[m->nbss++] = *b;
}

/* pick the BSS matching target_ssid (and privacy intent) with best rssi */
static int select_bss(struct wl_sta_mlme *m)
{
	int i, best = -1;
	for (i = 0; i < m->nbss; i++) {
		struct wl_sta_bss *b = &m->bsslist[i];
		if (b->ssid_len != m->target_ssid_len)
			continue;
		if (memcmp(b->ssid, m->target_ssid, b->ssid_len) != 0)
			continue;
		if (m->mfp_req == 2 && !(b->rsn_present &&
					 (b->rsn_caps & RSN_CAP_MFPC))) {
			m->c_mfp_skip++;	/* mfp 2: PMF required */
			continue;
		}
		if (best < 0 || b->rssi > m->bsslist[best].rssi)
			best = i;
	}
	if (best < 0)
		return -1;
	m->sel = m->bsslist[best];
	return 0;
}

int wl_sta_mlme_scan_done(struct wl_sta_mlme *m)
{
	u8 *frame = m->txbuf;
	size_t n;

	if (m->state != WL_STA_SCANNING)
		return -1;
	if (select_bss(m) != 0) {
		m->reason = WL_STA_R_TIMEOUT;
		set_state(m, WL_STA_FAIL);
		mlog(m, "scan_done: target SSID not found");
		return -1;
	}
	if (m->ops.set_channel && m->sel.channel)
		m->ops.set_channel(m->ctx, m->sel.channel);
	if (m->ops.set_bssid)
		m->ops.set_bssid(m->ctx, m->sel.bssid);

	if (m->ext_auth) {
		/* SAE: userspace runs commit/confirm through ext_auth_tx/_rx */
		m->c_ext_auth++;
		set_state(m, WL_STA_EXTAUTH);
		mlog(m, "scan_done: SAE external auth started");
		if (m->ops.ext_auth_start)
			m->ops.ext_auth_start(m->ctx, m->sel.bssid);
		return 0;
	}

	n = wl_sta_build_auth_open(m->self, m->sel.bssid, ++m->txseq,
				   frame, WL_STA_MAX_MGMT);
	if (!n || !m->ops.send_mgmt) {
		set_state(m, WL_STA_FAIL);
		return -1;
	}
	m->auth_seq_sent = 1;
	if (m->ops.send_mgmt(m->ctx, frame, n) != 0) {
		set_state(m, WL_STA_FAIL);
		return -1;
	}
	m->c_txauth++;
	set_state(m, WL_STA_AUTHING);
	mlog(m, "scan_done: auth(open) sent");
	return 0;
}

static int send_assoc(struct wl_sta_mlme *m)
{
	u8 *frame = m->txbuf;
	size_t n;
	/* wpa_supplicant supplies the RSN IE for a secured BSS; for open it is
	 * empty and the assoc req carries SSID + rates only. */
	n = wl_sta_build_assoc_req(m->self, m->sel.bssid,
				   m->target_ssid, m->target_ssid_len,
				   m->rsn_len ? m->rsn_ie : 0, m->rsn_len,
				   ++m->txseq, frame, WL_STA_MAX_MGMT);
	if (!n || !m->ops.send_mgmt)
		return -1;
	if (m->ops.send_mgmt(m->ctx, frame, n) != 0)
		return -1;
	m->c_txassoc++;
	set_state(m, WL_STA_ASSOCING);
	mlog(m, "assoc req sent");
	return 0;
}

/* ---- RX dispatch ---- */
static void rx_auth(struct wl_sta_mlme *m, const u8 *f, size_t len)
{
	u16 alg, seq, status;

	if (len < MGMT_HDR_LEN + 6)
		return;
	if (!mac_eq(f + 16, m->sel.bssid))	/* addr3 == our AP */
		return;
	alg    = get16(f + 24);
	seq    = get16(f + 26);
	status = get16(f + 28);
	if (alg != AUTH_ALG_OPEN)
		return;
	if (seq != 2)				/* AP's open-auth response */
		return;
	if (status != STATUS_SUCCESS) {
		m->c_rxauth_rej++;
		m->status = status;
		m->reason = WL_STA_R_AUTH_REJECT;
		set_state(m, WL_STA_FAIL);
		mlog(m, "auth rejected");
		return;
	}
	m->c_rxauth_ok++;
	mlog(m, "auth ok -> assoc");
	send_assoc(m);
}

/* SAE: hand the AP's Authentication frame body to userspace (EXTAUTH) */
static void rx_ext_auth(struct wl_sta_mlme *m, const u8 *f, size_t len)
{
	if (len < MGMT_HDR_LEN + 6 || !mac_eq(f + 16, m->sel.bssid) ||
	    get16(f + 24) != AUTH_ALG_SAE)
		return;
	m->c_sae_rx++;
	if (m->ops.ext_auth_rx)
		m->ops.ext_auth_rx(m->ctx, f + 10, f + MGMT_HDR_LEN,
				   len - MGMT_HDR_LEN);
}

void wl_sta_mlme_set_ext_auth(struct wl_sta_mlme *m, int on)
{
	m->ext_auth = on ? 1 : 0;
}

int wl_sta_mlme_ext_auth_tx(struct wl_sta_mlme *m, const u8 *f, size_t len)
{
	u8 *o = m->txbuf;

	if (m->state != WL_STA_EXTAUTH || len < MGMT_HDR_LEN + 6 ||
	    len > sizeof(m->txbuf) || !m->ops.send_mgmt)
		return -1;
	if ((f[0] & 0x0c) != (FC_TYPE_MGMT << 2) ||
	    ((f[0] >> FC_SUBTYPE_SHIFT) & 0x0f) != ST_AUTH ||
	    get16(f + 24) != AUTH_ALG_SAE)
		return -1;
	memcpy(o, f, len);
	put_mgmt_hdr(o, ST_AUTH, m->sel.bssid, m->self, ++m->txseq);
	m->c_sae_tx++;
	return m->ops.send_mgmt(m->ctx, o, len) ? -1 : 0;
}

int wl_sta_mlme_ext_auth_done(struct wl_sta_mlme *m, int ok)
{
	if (m->state != WL_STA_EXTAUTH)
		return -1;
	if (!ok) {
		m->reason = WL_STA_R_AUTH_REJECT;
		set_state(m, WL_STA_FAIL);
		mlog(m, "SAE external auth failed");
		return 0;
	}
	mlog(m, "SAE external auth done -> assoc");
	return send_assoc(m) ? -1 : 0;
}

int wl_sta_mlme_igtk_from_supplicant(struct wl_sta_mlme *m, int kid,
				     const u8 *key, size_t len, const u8 *ipn6)
{
	int i;

	if ((kid != 4 && kid != 5) || len != 16)
		return -1;
	memcpy(m->igtk, key, 16);
	m->igtk_kid = kid;
	m->igtk_ipn = 0;
	if (ipn6)
		for (i = 0; i < 6; i++)
			m->igtk_ipn |= (u64)ipn6[i] << (8 * i);
	mlog(m, "IGTK installed");
	return 0;
}

int wl_sta_mlme_send_deauth(struct wl_sta_mlme *m, u16 reason)
{
	u8 *o = m->txbuf;
	size_t n = MGMT_HDR_LEN + 2;
	int sent = -1, assoc = m->state == WL_STA_4WAY || m->state == WL_STA_RUN;

	if (assoc && m->ops.send_mgmt) {
		put_mgmt_hdr(o, ST_DEAUTH, m->sel.bssid, m->self, ++m->txseq);
		put16(o + MGMT_HDR_LEN, reason);
		if (wl_sta_mlme_pmf_active(m)) {
			n = wl_ccmp_encrypt(m->tk, o, n, ++m->mgmt_tx_pn, 0,
					    m->mgmtbuf, sizeof(m->mgmtbuf));
			o = m->mgmtbuf;
		}
		if (n && m->ops.send_mgmt(m->ctx, o, n) == 0)
			sent = 0;
	}
	m->tk_valid = 0;
	m->igtk_kid = 0;
	m->reason = WL_STA_R_NONE;
	set_state(m, WL_STA_IDLE);
	return sent;
}

void wl_sta_mlme_peer_left(struct wl_sta_mlme *m, int is_deauth)
{
	if (m->state != WL_STA_4WAY && m->state != WL_STA_RUN)
		return;
	if (is_deauth) {
		m->c_rxdeauth++;
		m->reason = WL_STA_R_DEAUTH;
	} else {
		m->c_rxdisassoc++;
		m->reason = WL_STA_R_DISASSOC;
	}
	m->tk_valid = 0;
	m->igtk_kid = 0;
	set_state(m, WL_STA_DEAUTHED);
	mlog(m, is_deauth ? "deauth from AP (verified by the arm=1 tap)" :
			    "disassoc from AP (verified by the arm=1 tap)");
}

void wl_sta_mlme_link_lost(struct wl_sta_mlme *m)
{
	if (m->state != WL_STA_RUN)
		return;
	m->reason = WL_STA_R_LINK_LOST;
	m->tk_valid = 0;
	m->igtk_kid = 0;
	set_state(m, WL_STA_DEAUTHED);
	mlog(m, "link lost: nothing heard from the AP (arm=1 monitor hook)");
}

static void rx_assoc_resp(struct wl_sta_mlme *m, const u8 *f, size_t len)
{
	u16 status, aid;

	if (len < MGMT_HDR_LEN + 6)
		return;
	if (!mac_eq(f + 16, m->sel.bssid))
		return;
	/* capab(2) status(2) aid(2) */
	status = get16(f + MGMT_HDR_LEN + 2);
	aid    = get16(f + MGMT_HDR_LEN + 4);
	/* keep the response IEs (the OWE DH element and RSN IE go
	 * to the supplicant through the "assoc_resp_ies" iovar) */
	m->resp_ies_len = 0;
	if (len - (MGMT_HDR_LEN + 6) <= sizeof(m->resp_ies)) {
		m->resp_ies_len = (u16)(len - (MGMT_HDR_LEN + 6));
		memcpy(m->resp_ies, f + MGMT_HDR_LEN + 6, m->resp_ies_len);
	}
	if (status != STATUS_SUCCESS) {
		m->c_rxassoc_rej++;
		m->status = status;
		m->reason = WL_STA_R_ASSOC_REJECT;
		set_state(m, WL_STA_FAIL);
		mlog(m, "assoc rejected");
		return;
	}
	m->c_rxassoc_ok++;
	m->aid = aid & 0x3fff;
	if (m->want_privacy) {
		set_state(m, WL_STA_4WAY);
		mlog(m, "assoc ok -> 4-way (EAPOL to userspace)");
	} else {
		set_state(m, WL_STA_RUN);
		mlog(m, "assoc ok -> RUN (open)");
	}
}

int wl_sta_mlme_pmf_active(const struct wl_sta_mlme *m)
{
	return m->tk_valid && (m->own_rsn_caps & RSN_CAP_MFPC) &&
	       (m->sel.rsn_caps & RSN_CAP_MFPC);
}

/* IEEE 802.11w receive rules for a deauth/disassoc once PMF is active:
 * unicast must be CCMP-protected under the TK with a fresh PN; a group-
 * addressed one must carry a valid BIP MMIE with a fresh IPN. Returns the
 * frame to act on (the decrypted copy for unicast), or NULL to drop. */
static const u8 *pmf_rx_check(struct wl_sta_mlme *m, const u8 *f, size_t *len)
{
	size_t n;
	u64 pn;

	if (f[4] & 0x01) {			/* group-addressed A1 */
		if (!m->igtk_kid ||
		    wl_bip_verify(m->igtk, m->igtk_kid, f, *len, &pn) != 0) {
			m->c_bip_bad++;
			mlog(m, "PMF: group deauth/disassoc without a valid MMIE dropped");
			return 0;
		}
		if (pn <= m->igtk_ipn) {
			m->c_bip_bad++;
			mlog(m, "PMF: BIP replay dropped");
			return 0;
		}
		m->igtk_ipn = pn;
		m->c_bip_ok++;
		return f;
	}
	if (!(f[1] & FC1_PROTECTED)) {
		m->c_unprot_drop++;
		mlog(m, "PMF: unprotected deauth/disassoc dropped");
		return 0;
	}
	if (*len > sizeof(m->mgmtbuf) ||
	    wl_ccmp_decrypt(m->tk, f, *len, m->mgmtbuf, sizeof(m->mgmtbuf), &n,
			    &pn, 0) != 0 || pn <= m->mgmt_rx_pn) {
		m->c_prot_bad++;
		mlog(m, "PMF: protected deauth/disassoc failed CCMP or replay check");
		return 0;
	}
	m->mgmt_rx_pn = pn;
	m->c_prot_ok++;
	*len = n;
	return m->mgmtbuf;
}

static void rx_deauth_disassoc(struct wl_sta_mlme *m, const u8 *f, size_t len,
			       int is_deauth)
{
	if (len < MGMT_HDR_LEN)
		return;
	if (!mac_eq(f + 16, m->sel.bssid))
		return;
	if (wl_sta_mlme_pmf_active(m)) {
		f = pmf_rx_check(m, f, &len);
		if (!f)
			return;
	} else if (f[1] & FC1_PROTECTED) {
		m->c_prot_bad++;		/* no key to check it with */
		return;
	}
	if (is_deauth) {
		m->c_rxdeauth++;
		m->reason = WL_STA_R_DEAUTH;
	} else {
		m->c_rxdisassoc++;
		m->reason = WL_STA_R_DISASSOC;
	}
	set_state(m, WL_STA_DEAUTHED);
	mlog(m, is_deauth ? "deauth from AP" : "disassoc from AP");
}

void wl_sta_mlme_rx_mgmt(struct wl_sta_mlme *m, const u8 *f, size_t len)
{
	u8 subtype;

	if (len < MGMT_HDR_LEN)
		return;
	if ((f[0] & 0x0c) != (FC_TYPE_MGMT << 2))	/* type == mgmt */
		return;
	subtype = (f[0] >> FC_SUBTYPE_SHIFT) & 0x0f;

	switch (subtype) {
	case ST_BEACON:
	case ST_PROBE_RESP: {
		struct wl_sta_bss b;
		if (wl_sta_parse_bcn_prb(f, len, &b) == 0) {
			m->c_rxbeacon++;
			note_bss(m, &b);
			m->c_scan_results++;
			if (m->ops.scan_result)
				m->ops.scan_result(m->ctx, &b);
		}
		break;
	}
	case ST_AUTH:
		if (m->state == WL_STA_AUTHING)
			rx_auth(m, f, len);
		else if (m->state == WL_STA_EXTAUTH)
			rx_ext_auth(m, f, len);
		break;
	case ST_ASSOC_RESP:
		if (m->state == WL_STA_ASSOCING)
			rx_assoc_resp(m, f, len);
		break;
	case ST_DEAUTH:
		rx_deauth_disassoc(m, f, len, 1);
		break;
	case ST_DISASSOC:
		rx_deauth_disassoc(m, f, len, 0);
		break;
	default:
		break;
	}
}

/* ---- EAPOL ---- */
/* data frame: 24-byte hdr (+QoS 2 if subtype&0x8) then LLC/SNAP (8) then
 * ethertype 0x888E payload. We only need to find the EAPOL payload. */
void wl_sta_mlme_rx_data(struct wl_sta_mlme *m, const u8 *f, size_t len)
{
	size_t hdr = MGMT_HDR_LEN;
	const u8 llc_eapol[8] = { 0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8e };

	if (len < MGMT_HDR_LEN + 8)
		return;
	if ((f[0] & 0x0c) != (0x02 << 2))	/* type == data */
		return;
	if ((f[0] & 0x80))			/* QoS data: +2 */
		hdr += 2;
	if (len < hdr + 8)
		return;
	if (memcmp(f + hdr, llc_eapol, 8) != 0) {
		/* non-EAPOL data from the AP: decapsulate to 802.3 and hand up */
		size_t en = wl_sta_decap_data(f, len, m->rxbuf, sizeof(m->rxbuf));

		if (en && m->ops.deliver_data)
			m->ops.deliver_data(m->ctx, m->rxbuf, en);
		return;
	}
	m->c_eapol_up++;
	if (m->ops.deliver_eapol) {
		m->ops.deliver_eapol(m->ctx, f + hdr + 8, len - hdr - 8);
	} else if (m->ops.deliver_data) {
		/* netdev / l2_packet model: no separate EAPOL callback, so hand
		 * the EAPOL up as an 802.3 frame (dst/src/0x888e + payload) via
		 * netif_rx, where wpa_supplicant's l2_packet socket reads it. */
		size_t en = wl_sta_decap_data(f, len, m->rxbuf, sizeof(m->rxbuf));

		if (en)
			m->ops.deliver_data(m->ctx, m->rxbuf, en);
	}
}

int wl_sta_mlme_eapol_from_supplicant(struct wl_sta_mlme *m,
				      const u8 *data, size_t len)
{
	/* Build a ToDS data frame carrying the EAPOL payload (A1=BSSID, A2=self,
	 * A3=BSSID since EAPOL is addressed to the AP) and inject it via the
	 * uplink op. In the kernel glue tx_data is the raw-inject path and the
	 * glue applies encryption explicitly; the userspace
	 * test harness treats tx_data/send_mgmt as "put on the air". */
	u8 *frame = m->txbuf;
	size_t n = MGMT_HDR_LEN;
	int rc;

	m->c_eapol_down++;
	if (len > sizeof(m->txbuf) - (MGMT_HDR_LEN + 8))
		return -1;
	if (!wl_sta_build_data_hdr(m->self, m->sel.bssid, m->sel.bssid,
				   0, 0, ++m->txseq, frame, sizeof(m->txbuf)))
		return -1;
	memcpy(frame + n, LLC_SNAP, 6); n += 6;
	frame[n++] = 0x88; frame[n++] = 0x8e;		/* EAPOL ethertype */
	memcpy(frame + n, data, len); n += len;
	if (m->ops.tx_data)
		rc = m->ops.tx_data(m->ctx, frame, n);
	else if (m->ops.send_mgmt)
		rc = m->ops.send_mgmt(m->ctx, frame, n);
	else
		rc = -1;
	return rc;
}

int wl_sta_mlme_key_from_supplicant(struct wl_sta_mlme *m, int idx,
				    int pairwise, const u8 *key, size_t len,
				    const u8 *addr)
{
	int rc = 0;
	if (m->ops.key_install)
		rc = m->ops.key_install(m->ctx, idx, pairwise, key, len, addr);
	if (rc == 0) {
		m->c_keys++;
		if (pairwise && len == 16) {	/* TK for the PMF checks */
			memcpy(m->tk, key, 16);
			m->tk_valid = 1;
			m->mgmt_rx_pn = 0;
			m->mgmt_tx_pn = 0;
		}
		/* pairwise + group installed means the link is usable */
		if (m->state == WL_STA_4WAY && !pairwise)
			set_state(m, WL_STA_RUN);
		else if (m->state == WL_STA_4WAY && pairwise)
			mlog(m, "PTK installed");
	}
	return rc;
}

void wl_sta_mlme_tick(struct wl_sta_mlme *m)
{
	u64 now = m->ops.now_ms ? m->ops.now_ms(m->ctx) : 0;

	switch (m->state) {
	case WL_STA_AUTHING:
	case WL_STA_EXTAUTH:
	case WL_STA_ASSOCING:
	case WL_STA_4WAY:
		if (m->timeout_ms && now - m->t_state > m->timeout_ms) {
			m->reason = WL_STA_R_TIMEOUT;
			set_state(m, WL_STA_FAIL);
			mlog(m, "state timeout");
		}
		break;
	default:
		break;
	}
}

enum wl_sta_state wl_sta_mlme_state(const struct wl_sta_mlme *m)
{
	return m->state;
}

const char *wl_sta_mlme_state_name(enum wl_sta_state s)
{
	switch (s) {
	case WL_STA_IDLE:     return "IDLE";
	case WL_STA_SCANNING: return "SCANNING";
	case WL_STA_AUTHING:  return "AUTHING";
	case WL_STA_EXTAUTH:  return "EXTAUTH";
	case WL_STA_ASSOCING: return "ASSOCING";
	case WL_STA_4WAY:     return "4WAY";
	case WL_STA_RUN:      return "RUN";
	case WL_STA_DEAUTHED: return "DEAUTHED";
	case WL_STA_FAIL:     return "FAIL";
	}
	return "?";
}
