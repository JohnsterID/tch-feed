// SPDX-License-Identifier: GPL-2.0
/*
 * sim_ap.c - radio-free fake AP for kmod-wl-sta sim mode. See sim_ap.h.
 *
 * No kernel/libc dependency beyond memcpy/memcmp/memset. Byte-wise little-endian
 * 802.11, matching mlme_core.c, so the STA core and this AP interoperate with no
 * hardware. Nothing here calls wl.ko or touches a radio.
 */
#include "sim_ap.h"
#include "sim_crypto.h"
#include "sim_sae.h"
#include "mlme_core.h"	/* wl_sta_rsn_parse */

#define FC_TYPE_MGMT   0x00
#define FC_TYPE_DATA   0x02
#define ST_ASSOC_RESP  0x1
#define ST_BEACON      0x8
#define ST_AUTH        0xB
#define ST_DISASSOC    0xA
#define ST_DEAUTH      0xC
#define SUBSHIFT       4
#define HDR            24
#define CAP_PRIVACY    0x0010

static void put16(u8 *p, u16 v) { p[0] = (u8)v; p[1] = (u8)(v >> 8); }
static u16  get16(const u8 *p)  { return (u16)(p[0] | (p[1] << 8)); }
static int  mac_eq(const u8 *a, const u8 *b) { return memcmp(a, b, 6) == 0; }
static void put_be16(u8 *p, u16 v) { p[0] = (u8)(v >> 8); p[1] = (u8)v; }
static u16  get_be16(const u8 *p)  { return (u16)((p[0] << 8) | p[1]); }

static const u8 LLC_SNAP[6] = { 0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00 };

static void simlog(struct wl_sim_ap *ap, const char *s);

/* ===== WPA2-PSK 4-way authenticator (Key Descriptor Version 2: HMAC-SHA1
 * MIC + AES key wrap). EAPOL-Key offsets inside the EAPOL frame: */
#define EAPOL_VER        2
#define EAPOL_TYPE_KEY   3
#define EAPOL_HDR        4		/* ver(1) type(1) len(2) */
#define KDE_DESC_TYPE    2		/* RSN key descriptor */
#define KI_VER2          0x0002
#define KI_VER_MASK      0x0007
#define KI_PAIRWISE      0x0008
#define KI_INSTALL       0x0040
#define KI_ACK           0x0080
#define KI_MIC           0x0100
#define KI_SECURE        0x0200
#define KI_REQUEST       0x0800
#define KI_ENCRYPTED     0x1000
/* field offsets from the start of the key descriptor (after EAPOL_HDR) */
#define K_INFO           1		/* +0 is descriptor type */
#define K_KEYLEN         3
#define K_REPLAY         5
#define K_NONCE          13
#define K_IV             45
#define K_RSC            61
#define K_RSVD           69
#define K_MIC            77
#define K_DATALEN        93
#define K_DATA           95		/* key-descriptor length without data */

/* A fixed, sim-only RSN IE (WPA2-PSK/CCMP) the AP advertises and expects. */
static const u8 SIM_RSN_IE[] = {
	0x30, 0x14, 0x01, 0x00,			/* RSN IE, len 20, version 1 */
	0x00, 0x0f, 0xac, 0x04,			/* group cipher CCMP */
	0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,	/* 1 pairwise: CCMP */
	0x01, 0x00, 0x00, 0x0f, 0xac, 0x02,	/* 1 AKM: PSK */
	0x00, 0x00				/* RSN capabilities */
};

/* WPA3-Personal only (SAE, AKM 8; MFPR|MFPC) and transition mode
 * (PSK + SAE, MFPC). BIP-CMAC-128 is the default group management cipher, so
 * no Group Management Cipher Suite field follows (as hostapd). */
static const u8 SIM_RSN_IE_SAE[] = {
	0x30, 0x14, 0x01, 0x00,
	0x00, 0x0f, 0xac, 0x04,
	0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
	0x01, 0x00, 0x00, 0x0f, 0xac, 0x08,	/* 1 AKM: SAE */
	0xc0, 0x00				/* MFPR | MFPC */
};
static const u8 SIM_RSN_IE_TRANS[] = {
	0x30, 0x18, 0x01, 0x00,
	0x00, 0x0f, 0xac, 0x04,
	0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
	0x02, 0x00, 0x00, 0x0f, 0xac, 0x02,	/* 2 AKMs: PSK, SAE */
	0x00, 0x0f, 0xac, 0x08,
	0x80, 0x00				/* MFPC */
};
/* WPA2-PSK-SHA256 only (AKM 6; MFPR|MFPC), the stock "pmf required" BSS */
static const u8 SIM_RSN_IE_PSK256[] = {
	0x30, 0x14, 0x01, 0x00,
	0x00, 0x0f, 0xac, 0x04,
	0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
	0x01, 0x00, 0x00, 0x0f, 0xac, 0x06,	/* 1 AKM: PSK-SHA256 */
	0xc0, 0x00				/* MFPR | MFPC */
};

/* Enhanced Open (OWE, AKM 18) and WPA3-Enterprise only (AKM 1 and
 * 5, as hostapd's wpa_key_mgmt=WPA-EAP WPA-EAP-SHA256 ieee80211w=2) */
static const u8 SIM_RSN_IE_OWE[] = {
	0x30, 0x14, 0x01, 0x00,
	0x00, 0x0f, 0xac, 0x04,
	0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
	0x01, 0x00, 0x00, 0x0f, 0xac, 0x12,	/* 1 AKM: OWE */
	0xc0, 0x00				/* MFPR | MFPC */
};
static const u8 SIM_RSN_IE_EAP[] = {
	0x30, 0x18, 0x01, 0x00,
	0x00, 0x0f, 0xac, 0x04,
	0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
	0x02, 0x00, 0x00, 0x0f, 0xac, 0x01,	/* 2 AKMs: 802.1X, 802.1X-SHA256 */
	0x00, 0x0f, 0xac, 0x05,
	0xc0, 0x00				/* MFPR | MFPC */
};

static void build_rsn_ie(struct wl_sim_ap *ap)
{
	const u8 *ie;
	size_t n;

	switch (ap->akm_mode) {
	case WL_SIM_AKM_SAE:    ie = SIM_RSN_IE_SAE;    n = sizeof(SIM_RSN_IE_SAE); break;
	case WL_SIM_AKM_TRANS:  ie = SIM_RSN_IE_TRANS;  n = sizeof(SIM_RSN_IE_TRANS); break;
	case WL_SIM_AKM_PSK256: ie = SIM_RSN_IE_PSK256; n = sizeof(SIM_RSN_IE_PSK256); break;
	case WL_SIM_AKM_OWE:    ie = SIM_RSN_IE_OWE;    n = sizeof(SIM_RSN_IE_OWE); break;
	case WL_SIM_AKM_EAP:    ie = SIM_RSN_IE_EAP;    n = sizeof(SIM_RSN_IE_EAP); break;
	default:                ie = SIM_RSN_IE;        n = sizeof(SIM_RSN_IE); break;
	}
	memcpy(ap->rsnbuf, ie, n);
	if (ap->pmf_off)		/* RSN capabilities are the last two bytes */
		ap->rsnbuf[n - 2] &= (u8)~0xc0;
	ap->rsnlen = n;
}

const u8 *wl_sim_ap_rsn_ie(const struct wl_sim_ap *ap, size_t *len)
{
	if (ap->rsnlen) {
		*len = ap->rsnlen;
		return ap->rsnbuf;
	}
	*len = sizeof(SIM_RSN_IE);
	return SIM_RSN_IE;
}

const char *wl_sim_ap_akm_name(int mode)
{
	return mode == WL_SIM_AKM_SAE ? "sae" : mode == WL_SIM_AKM_TRANS ? "trans" :
	       mode == WL_SIM_AKM_PSK256 ? "psk256" : mode == WL_SIM_AKM_OWE ? "owe" :
	       mode == WL_SIM_AKM_EAP ? "eap" : "psk";
}

void wl_sim_ap_set_pmf_off(struct wl_sim_ap *ap, int off)
{
	ap->pmf_off = off;
	build_rsn_ie(ap);
}

void wl_sim_ap_set_owe_knobs(struct wl_sim_ap *ap, int reject77, int nodh)
{
	ap->owe_reject77 = reject77;
	ap->owe_nodh = nodh;
}

int wl_sim_ap_set_akm(struct wl_sim_ap *ap, int mode, const char *password)
{
	size_t n = 0;

	if (mode < WL_SIM_AKM_PSK || mode > WL_SIM_AKM_MAX || !password)
		return -1;
	while (password[n])
		n++;
	if (n == 0 || n >= WL_SIM_PW_MAX)
		return -1;
	ap->akm_mode = mode;
	memcpy(ap->password, password, n + 1);
	ap->pw_len = n;
	build_rsn_ie(ap);
	return 0;
}

void wl_sim_ap_set_psk(struct wl_sim_ap *ap, const char *passphrase)
{
	u8 pmk[WL_SIM_PMK_LEN];

	wl_pbkdf2_sha1(passphrase, ap->ssid, ap->ssid_len, 4096,
		       pmk, WL_SIM_PMK_LEN);
	wl_sim_ap_set_pmk(ap, pmk);
}

void wl_sim_ap_set_pmk(struct wl_sim_ap *ap, const u8 pmk[WL_SIM_PMK_LEN])
{
	int i;

	memcpy(ap->pmk, pmk, WL_SIM_PMK_LEN);
	/* deterministic ANonce/GTK (sim only; not secret) */
	for (i = 0; i < 32; i++)
		ap->anonce[i] = (u8)(0xA0 + i);
	for (i = 0; i < WL_SIM_GTK_LEN; i++)
		ap->gtk[i] = (u8)(0x70 + i);
	for (i = 0; i < 16; i++)
		ap->igtk[i] = (u8)(0x50 + 3 * i);
	ap->igtk_idx = 4;
	ap->ipn = 0;
	ap->replay = 0;
	ap->ptk_valid = 0;
	ap->gtk_idx = 1;
	ap->kdv = 2;
}

/* PTK = PRF-384(PMK, "Pairwise key expansion",
 *               min(AA,SPA)|max(AA,SPA)|min(ANonce,SNonce)|max(ANonce,SNonce)) */
static void derive_ptk(struct wl_sim_ap *ap, u8 *out)
{
	u8 data[76];
	const u8 *aa = ap->bssid, *spa = ap->sta;
	const u8 *an = ap->anonce, *sn = ap->snonce;
	size_t p = 0;

	if (memcmp(aa, spa, 6) < 0) {
		memcpy(data + p, aa, 6); p += 6;
		memcpy(data + p, spa, 6); p += 6;
	} else {
		memcpy(data + p, spa, 6); p += 6;
		memcpy(data + p, aa, 6); p += 6;
	}
	if (memcmp(an, sn, 32) < 0) {
		memcpy(data + p, an, 32); p += 32;
		memcpy(data + p, sn, 32); p += 32;
	} else {
		memcpy(data + p, sn, 32); p += 32;
		memcpy(data + p, an, 32); p += 32;
	}
	if (ap->sae_assoc)	/* AKM 8: KDF-SHA-256, PMK from SAE */
		wl_sha256_prf(ap->sae.pmk, WL_SIM_PMK_LEN, "Pairwise key expansion",
			      data, p, out, WL_SIM_PTK_LEN);
	else if (ap->kdv == 3 || ap->owe_assoc)
		/* AKM 6 (PMK from the PSK), AKM 5 (from the MSK), AKM 18 (from
		 * the OWE exchange): KDF-SHA-256 */
		wl_sha256_prf(ap->pmk, WL_SIM_PMK_LEN, "Pairwise key expansion",
			      data, p, out, WL_SIM_PTK_LEN);
	else
		wl_sha1_prf(ap->pmk, WL_SIM_PMK_LEN, "Pairwise key expansion",
			    data, p, out, WL_SIM_PTK_LEN);
}

/* EAPOL-Key MIC: HMAC-SHA1-128 (descriptor version 2) or AES-128-CMAC for
 * AKM 6 (version 3) and AKM 8 (SAE, "AKM-defined" version 0), as
 * wpa_eapol_key_mic does. */
static void eapol_mic(struct wl_sim_ap *ap, const u8 *kck, const u8 *buf,
		      size_t len, u8 mic[16])
{
	if (ap->owe_assoc) {	/* AKM 18, group 19: HMAC-SHA-256-128 */
		u8 full[WL_SHA256_DIGEST];

		wl_hmac_sha256(kck, 16, buf, len, full);
		memcpy(mic, full, 16);
	} else if (ap->kdv == 0 || ap->kdv == 3) {
		wl_aes128_cmac(kck, buf, len, mic);
	} else {
		u8 full[WL_SHA1_DIGEST];

		wl_hmac_sha1(kck, 16, buf, len, full);
		memcpy(mic, full, 16);
	}
}

/* Verify the KCK MIC over an EAPOL frame (eapol[0..eapol_len), MIC field at
 * key-desc offset K_MIC). Returns 1 if valid. */
static int verify_mic(struct wl_sim_ap *ap, const u8 *kck, const u8 *eapol,
		      size_t eapol_len)
{
	u8 *tmp = ap->micbuf, mic[16], want[16];

	if (eapol_len > sizeof(ap->micbuf) || eapol_len < EAPOL_HDR + K_MIC + 16)
		return 0;
	/* the descriptor version must be the one this AKM uses */
	if ((get_be16(eapol + EAPOL_HDR + K_INFO) & KI_VER_MASK) != ap->kdv)
		return 0;
	memcpy(tmp, eapol, eapol_len);
	memcpy(want, tmp + EAPOL_HDR + K_MIC, 16);
	memset(tmp + EAPOL_HDR + K_MIC, 0, 16);
	eapol_mic(ap, kck, tmp, eapol_len, mic);
	return memcmp(mic, want, 16) == 0;
}

/* Build an EAPOL-Key frame into out (EAPOL header + key descriptor + key data).
 * mic!=0 computes HMAC-SHA1 MIC with kck over the whole frame. Returns length. */
static size_t build_eapol_key(struct wl_sim_ap *ap, u8 *out, u16 key_info,
			      const u8 *nonce, const u8 *kck,
			      const u8 *key_data, u16 key_data_len)
{
	size_t body = (size_t)K_DATA + key_data_len;	/* key-desc length */
	size_t total = EAPOL_HDR + body;

	memset(out, 0, total);
	out[0] = EAPOL_VER;
	out[1] = EAPOL_TYPE_KEY;
	put_be16(out + 2, (u16)body);
	out[EAPOL_HDR + 0] = KDE_DESC_TYPE;
	/* callers pass KI_VER2; the AKM decides the real descriptor version */
	key_info = (u16)((key_info & ~KI_VER_MASK) | ap->kdv);
	put_be16(out + EAPOL_HDR + K_INFO, key_info);
	/* key length: 16 (CCMP TK) for pairwise; 0 for an RSN group message */
	put_be16(out + EAPOL_HDR + K_KEYLEN, (key_info & KI_PAIRWISE) ? 16 : 0);
	/* replay counter (big-endian 64-bit) */
	{
		int i;

		for (i = 0; i < 8; i++)
			out[EAPOL_HDR + K_REPLAY + i] =
				(u8)(ap->replay >> (56 - i * 8));
	}
	if (nonce)
		memcpy(out + EAPOL_HDR + K_NONCE, nonce, 32);
	put_be16(out + EAPOL_HDR + K_DATALEN, key_data_len);
	if (key_data_len)
		memcpy(out + EAPOL_HDR + K_DATA, key_data, key_data_len);
	if (kck) {
		u8 mic[16];

		eapol_mic(ap, kck, out, total, mic);
		memcpy(out + EAPOL_HDR + K_MIC, mic, 16);
	}
	return total;
}

/* EAPOL frames are built in place at ap->txbuf + EAPOL_AT (after the 24-byte
 * FromDS header and LLC/SNAP+ethertype), so nothing large sits on the stack. */
#define EAPOL_AT (HDR + 8)

/* Fill the FromDS 802.11 data header (A1=STA, A2=A3=BSSID, LLC/SNAP+0x888e)
 * in front of the EAPOL already at txbuf+EAPOL_AT and send via ops->tx_data. */
static void send_eapol(struct wl_sim_ap *ap, size_t elen)
{
	u8 *o = ap->txbuf;
	size_t n;

	if (EAPOL_AT + elen > sizeof(ap->txbuf))
		return;
	o[0] = (u8)(FC_TYPE_DATA << 2); o[1] = 0x02;	/* data, FromDS */
	put16(o + 2, 0);
	memcpy(o + 4,  ap->sta,   6);
	memcpy(o + 10, ap->bssid, 6);
	memcpy(o + 16, ap->bssid, 6);
	put16(o + 22, (u16)(ap->txseq++ << 4));
	n = HDR;
	memcpy(o + n, LLC_SNAP, 6); n += 6;
	o[n++] = 0x88; o[n++] = 0x8e;
	n += elen;
	ap->c_tx_eapol++;
	ap->c_tx_data++;
	ap->t_last_tx = ap->ops.now_ms ? ap->ops.now_ms(ap->ctx) : 0;
	if (ap->ops.tx_data)
		ap->ops.tx_data(ap->ctx, o, n);
}

static void send_m1(struct wl_sim_ap *ap)
{
	u8 kde[22];
	size_t n;

	/* SAE: M1 carries the PMKID KDE (as hostapd), so the supplicant picks
	 * the PMKSA its SAE exchange just created */
	kde[0] = 0xdd; kde[1] = 20;
	kde[2] = 0x00; kde[3] = 0x0f; kde[4] = 0xac; kde[5] = 0x04;
	memcpy(kde + 6, ap->sae_assoc ? ap->sae.pmkid : ap->m1_pmkid, 16);
	ap->replay++;
	/* OWE and 802.1X carry it too (hostapd __wpa_send_eapol) */
	n = build_eapol_key(ap, ap->txbuf + EAPOL_AT, KI_VER2 | KI_PAIRWISE | KI_ACK,
			    ap->anonce, NULL,
			    ap->sae_assoc || ap->m1_pmkid_ok ? kde : NULL,
			    ap->sae_assoc || ap->m1_pmkid_ok ? sizeof(kde) : 0);
	ap->c_m1++;
	ap->await = WL_SIM_AW_M2;
	simlog(ap, "4way: tx M1 (ANonce)");
	send_eapol(ap, n);
}

/* ---- the 802.1X authenticator (EAP pass-through) ---- */
#define EAPOL_TYPE_EAP   0
#define EAPOL_TYPE_START 1

/* an EAP packet to the STA as EAPOL-EAP (version 2, as hostapd) */
static void send_eap(struct wl_sim_ap *ap, const u8 *eap, size_t len)
{
	u8 *e = ap->txbuf + EAPOL_AT;

	if (EAPOL_AT + EAPOL_HDR + len > sizeof(ap->txbuf))
		return;
	e[0] = EAPOL_VER;
	e[1] = EAPOL_TYPE_EAP;
	put_be16(e + 2, (u16)len);
	memcpy(e + EAPOL_HDR, eap, len);
	ap->c_eap_req++;
	send_eapol(ap, EAPOL_HDR + len);
}

/* a request (code 1) is kept for retransmission until the STA answers */
static void send_eap_req(struct wl_sim_ap *ap, const u8 *eap, size_t len)
{
	if (len > sizeof(ap->eap_last))
		return;
	memcpy(ap->eap_last, eap, len);
	ap->eap_last_len = len;
	ap->eap_wait_sta = 1;
	send_eap(ap, eap, len);
}

/* the authenticator's own EAP-Request/Identity (hostapd's EAP state machine
 * in pass-through mode sends it before any RADIUS exchange) */
static void eap_start(struct wl_sim_ap *ap)
{
	u8 req[5];

	ap->await = WL_SIM_AW_EAP;
	ap->retries = 0;
	req[0] = 1;			/* Request */
	req[1] = ++ap->eap_id;
	put_be16(req + 2, 5);
	req[4] = 1;			/* Identity */
	simlog(ap, "eap: tx Request/Identity");
	send_eap_req(ap, req, sizeof(req));
}

/* PMKID = HMAC-Hash(PMK, "PMK Name" | AA | SPA)[0..15]: SHA-256 for AKM 5,
 * SHA-1 for AKM 1 (IEEE 802.11-2020 12.7.1.3) */
static void eap_pmkid(struct wl_sim_ap *ap)
{
	u8 in[8 + 12], full[WL_SHA256_DIGEST];

	memcpy(in, "PMK Name", 8);
	memcpy(in + 8, ap->bssid, 6);
	memcpy(in + 14, ap->sta, 6);
	if (ap->eap_akm == 5)
		wl_hmac_sha256(ap->pmk, WL_SIM_PMK_LEN, in, sizeof(in), full);
	else
		wl_hmac_sha1(ap->pmk, WL_SIM_PMK_LEN, in, sizeof(in), full);
	memcpy(ap->m1_pmkid, full, 16);
	ap->m1_pmkid_ok = 1;
}

/* EAPOL-EAP / EAPOL-Start from the STA */
static void rx_eapol_eap(struct wl_sim_ap *ap, const u8 *eapol, size_t elen)
{
	size_t n;

	if (!ap->eap_assoc || ap->state != WL_SIM_4WAY || elen < EAPOL_HDR)
		return;
	if (eapol[1] == EAPOL_TYPE_START) {
		ap->c_eap_start++;
		if (ap->await == WL_SIM_AW_EAP) {
			simlog(ap, "eap: rx EAPOL-Start -> Request/Identity");
			eap_start(ap);
		}
		return;
	}
	n = get_be16(eapol + 2);
	if (eapol[1] != EAPOL_TYPE_EAP || ap->await != WL_SIM_AW_EAP ||
	    n < 4 || EAPOL_HDR + n > elen || eapol[EAPOL_HDR] != 2 /* Response */)
		return;
	ap->c_eap_resp++;
	ap->eap_wait_sta = 0;
	ap->retries = 0;
	if (!ap->ops.eap_to_server) {
		simlog(ap, "eap: no EAP server");
		wl_sim_ap_eap_reply(ap, 2, NULL, 0, NULL, 0);
		return;
	}
	ap->ops.eap_to_server(ap->ctx, ap->sta, eapol + EAPOL_HDR, n);
}

int wl_sim_ap_eap_reply(struct wl_sim_ap *ap, int kind, const u8 *eap,
			size_t len, const u8 *msk, size_t msk_len)
{
	u8 fail[4];

	if (!ap->eap_assoc || ap->state != WL_SIM_4WAY || ap->await != WL_SIM_AW_EAP)
		return -1;
	if (kind == 0) {			/* Access-Challenge */
		if (!len)
			return -1;
		send_eap_req(ap, eap, len);
		return 0;
	}
	ap->eap_wait_sta = 0;
	if (kind == 1 && msk && msk_len >= 32) {	/* Access-Accept */
		if (len)
			send_eap(ap, eap, len);	/* EAP-Success */
		memcpy(ap->pmk, msk, WL_SIM_PMK_LEN);
		eap_pmkid(ap);
		ap->c_eap_ok++;
		ap->retries = 0;
		simlog(ap, "eap: accepted (PMK = MSK[0..31]) -> M1");
		send_m1(ap);
		return 0;
	}
	/* Access-Reject (or an Accept without keys) */
	if (!len) {
		fail[0] = 4;			/* Failure */
		fail[1] = ap->eap_last_len > 1 ? ap->eap_last[1] : ap->eap_id;
		put_be16(fail + 2, 4);
		eap = fail;
		len = sizeof(fail);
	}
	send_eap(ap, eap, len);
	ap->c_eap_fail++;
	ap->await = WL_SIM_AW_NONE;
	simlog(ap, "eap: rejected -> EAP-Failure, deauth (23)");
	wl_sim_ap_deauth(ap, 23 /* IEEE 802.1X authentication failed */, 0);
	return 0;
}

/* GTK KDE (current GTK under gtk_idx) at plain+0, padded to a multiple of 8
 * (802.11: 0xdd then zeros). Returns the padded length. */
static size_t put_gtk_kde(struct wl_sim_ap *ap, u8 *plain)
{
	size_t np = 0;

	plain[np++] = 0xdd;				/* GTK KDE */
	plain[np++] = (u8)(6 + WL_SIM_GTK_LEN);		/* len: OUI(3)+type(1)+id(1)+rsvd(1)+GTK */
	plain[np++] = 0x00; plain[np++] = 0x0f; plain[np++] = 0xac;
	plain[np++] = 0x01;				/* data type 1 = GTK */
	plain[np++] = (u8)(ap->gtk_idx & 0x03);		/* key id (bits 0-1), tx bit 0 */
	plain[np++] = 0x00;				/* reserved */
	memcpy(plain + np, ap->gtk, WL_SIM_GTK_LEN); np += WL_SIM_GTK_LEN;
	return np;
}

/* IGTK KDE (PMF): key id (LE16), IPN (LE48), IGTK */
static size_t put_igtk_kde(struct wl_sim_ap *ap, u8 *plain)
{
	size_t np = 0;
	int i;

	plain[np++] = 0xdd;
	plain[np++] = 4 + 2 + 6 + 16;
	plain[np++] = 0x00; plain[np++] = 0x0f; plain[np++] = 0xac;
	plain[np++] = 0x09;				/* data type 9 = IGTK */
	plain[np++] = ap->igtk_idx; plain[np++] = 0;
	for (i = 0; i < 6; i++)
		plain[np++] = (u8)(ap->ipn >> (8 * i));
	memcpy(plain + np, ap->igtk, 16); np += 16;
	return np;
}

static size_t pad8(u8 *plain, size_t np)
{
	if (np % 8 != 0) {
		plain[np++] = 0xdd;
		while (np % 8 != 0)
			plain[np++] = 0x00;
	}
	return np;
}

static void send_m3(struct wl_sim_ap *ap)
{
	u8 plain[112], kd[120];
	const u8 *kek = ap->ptk + 16;
	const u8 *ie;
	size_t rsn, kdlen, np, n;

	/* key data (plaintext) = the beacon's RSN IE + GTK KDE [+ IGTK KDE
	 * with PMF]; pad to an 8-byte multiple. */
	ie = wl_sim_ap_rsn_ie(ap, &rsn);
	memcpy(plain, ie, rsn);
	np = rsn;
	np += put_gtk_kde(ap, plain + np);
	if (ap->pmf)
		np += put_igtk_kde(ap, plain + np);
	np = pad8(plain, np);

	wl_aes_wrap(kek, np / 8, plain, kd);	/* (np/8 + 1) * 8 bytes */
	kdlen = np + 8;

	ap->replay++;
	n = build_eapol_key(ap, ap->txbuf + EAPOL_AT,
			    KI_VER2 | KI_PAIRWISE | KI_INSTALL | KI_ACK |
			    KI_MIC | KI_SECURE | KI_ENCRYPTED,
			    ap->anonce, ap->ptk /*KCK*/, kd, (u16)kdlen);
	ap->c_m3++;
	ap->await = WL_SIM_AW_M4;
	simlog(ap, "4way: tx M3 (GTK, MIC)");
	send_eapol(ap, n);
}

/* Group-key handshake message 1: Secure|MIC|Ack|Encrypted, group (no Pairwise
 * bit), key data = the AES-wrapped GTK KDE, MIC with the current KCK. */
static void send_g1(struct wl_sim_ap *ap)
{
	u8 plain[64], kd[72];
	const u8 *kek = ap->ptk + 16;
	size_t np, n;

	np = put_gtk_kde(ap, plain);
	if (ap->pmf)
		np += put_igtk_kde(ap, plain + np);
	np = pad8(plain, np);
	wl_aes_wrap(kek, np / 8, plain, kd);
	ap->replay++;
	n = build_eapol_key(ap, ap->txbuf + EAPOL_AT,
			    KI_VER2 | KI_ACK | KI_MIC | KI_SECURE | KI_ENCRYPTED,
			    NULL, ap->ptk /*KCK*/, kd, (u16)(np + 8));
	ap->c_g1++;
	ap->await = WL_SIM_AW_G2;
	simlog(ap, "group: tx G1 (new GTK, MIC)");
	send_eapol(ap, n);
}

void wl_sim_ap_tick(struct wl_sim_ap *ap)
{
	u64 now;

	if (ap->await == WL_SIM_AW_NONE || ap->await == WL_SIM_AW_M3_HELD)
		return;
	/* EAP requests are retransmitted only while the STA owes
	 * the response, never while the EAP server is working */
	if (ap->await == WL_SIM_AW_EAP && !ap->eap_wait_sta)
		return;
	now = ap->ops.now_ms ? ap->ops.now_ms(ap->ctx) : 0;
	if (now - ap->t_last_tx < 1000)
		return;
	if (ap->retries >= 10) {
		enum wl_sim_await aw = ap->await;

		ap->await = WL_SIM_AW_NONE;
		ap->c_give_up++;
		simlog(ap, "eapol-key: retransmit budget exhausted");
		/* hostapd: a failed rekey disconnects the STA (15 = 4-way
		 * timeout, 16 = group-key timeout); the initial 4-way just
		 * stops and the supplicant times out and rejoins. */
		if (ap->state == WL_SIM_RUN)
			wl_sim_ap_deauth(ap, aw == WL_SIM_AW_G2 ? 16 : 15, 0);
		return;
	}
	ap->retries++;
	switch (ap->await) {
	case WL_SIM_AW_M2:
		simlog(ap, "4way: M1 retransmit");
		send_m1(ap);
		break;
	case WL_SIM_AW_M4:
		simlog(ap, "4way: M3 retransmit");
		send_m3(ap);
		break;
	case WL_SIM_AW_G2:
		simlog(ap, "group: G1 retransmit");
		send_g1(ap);
		break;
	case WL_SIM_AW_EAP:
		simlog(ap, "eap: request retransmit");
		send_eap(ap, ap->eap_last, ap->eap_last_len);
		break;
	default:
		break;
	}
}

int wl_sim_ap_hold_m3(struct wl_sim_ap *ap, int hold)
{
	if (hold) {
		if (!ap->privacy)
			return -1;
		ap->hold_m3 = 1;
		simlog(ap, "4way: M3 hold armed");
		return 0;
	}
	ap->hold_m3 = 0;
	if (ap->await == WL_SIM_AW_M3_HELD) {
		ap->retries = 0;
		simlog(ap, "4way: M3 released");
		send_m3(ap);
	}
	return 0;
}

const char *wl_sim_ap_hold_name(const struct wl_sim_ap *ap)
{
	return ap->await == WL_SIM_AW_M3_HELD ? "held" : ap->hold_m3 ? "armed" : "off";
}

int wl_sim_ap_rekey_ptk(struct wl_sim_ap *ap)
{
	int i;

	if (ap->state != WL_SIM_RUN || ap->await != WL_SIM_AW_NONE || !ap->privacy)
		return -1;
	/* fresh deterministic ANonce per rekey (sim only; not secret) */
	ap->anonce[0]++;
	for (i = 1; i < 32; i++)
		ap->anonce[i] = (u8)(ap->anonce[i] + 0x11);
	ap->rekeying = 1;
	ap->retries = 0;
	simlog(ap, "rekey: PTK (new 4-way, M1)");
	send_m1(ap);
	return 0;
}

int wl_sim_ap_rekey_gtk(struct wl_sim_ap *ap)
{
	int i;

	if (ap->state != WL_SIM_RUN || ap->await != WL_SIM_AW_NONE || !ap->privacy ||
	    !ap->ptk_valid)
		return -1;
	ap->gtk_idx = ap->gtk_idx == 1 ? 2 : 1;
	for (i = 0; i < WL_SIM_GTK_LEN; i++)
		ap->gtk[i] = (u8)(ap->gtk[i] + 0x35 + i);
	if (ap->pmf) {		/* the IGTK rotates with it (4 <-> 5), as hostapd */
		ap->igtk_idx = ap->igtk_idx == 4 ? 5 : 4;
		for (i = 0; i < 16; i++)
			ap->igtk[i] = (u8)(ap->igtk[i] + 0x1b + i);
		ap->ipn = 0;
	}
	ap->retries = 0;
	simlog(ap, "rekey: GTK (group-key handshake, G1)");
	send_g1(ap);
	return 0;
}

/* Handle a received EAPOL-Key (M2, M4, G2 or a key request) from the STA.
 * Which reply it is comes from the outstanding exchange (ap->await), with the
 * Pairwise bit as a cross-check, not from the Secure bit (see sim_ap.h). */
static void rx_eapol_key(struct wl_sim_ap *ap, const u8 *eapol, size_t elen)
{
	u16 key_info;
	int pairwise;

	if (elen < EAPOL_HDR + K_DATA || eapol[1] != EAPOL_TYPE_KEY)
		return;
	key_info = get_be16(eapol + EAPOL_HDR + K_INFO);
	pairwise = (key_info & KI_PAIRWISE) != 0;
	if (!(key_info & KI_MIC) || (key_info & KI_ACK))
		return;				/* every STA->AP key frame has MIC, no Ack */

	if (key_info & KI_REQUEST) {
		/* EAPOL-Key request (e.g. wpa_ptk_rekey): MIC under the current
		 * PTK, then start the requested rekey. */
		if (ap->state != WL_SIM_RUN || !ap->ptk_valid ||
		    !verify_mic(ap, ap->ptk, eapol, elen)) {
			ap->mic_fail += ap->ptk_valid ? 1 : 0;
			return;
		}
		ap->c_key_request++;
		simlog(ap, "eapol-key: request from STA");
		if (pairwise)
			wl_sim_ap_rekey_ptk(ap);
		else
			wl_sim_ap_rekey_gtk(ap);
		return;
	}

	switch (ap->await) {
	case WL_SIM_AW_M2:
		if (!pairwise)
			return;
		/* M2: SNonce + MIC; derive the candidate PTK, keep it only if
		 * the MIC verifies under its KCK. */
		memcpy(ap->snonce, eapol + EAPOL_HDR + K_NONCE, 32);
		derive_ptk(ap, ap->ptk_tmp);
		if (!verify_mic(ap, ap->ptk_tmp /*KCK*/, eapol, elen)) {
			ap->mic_fail++;
			simlog(ap, "4way: M2 MIC FAILED");
			return;
		}
		memcpy(ap->ptk, ap->ptk_tmp, WL_SIM_PTK_LEN);
		ap->ptk_valid = 1;
		ap->c_m2++;
		ap->retries = 0;
		if (ap->hold_m3) {
			ap->hold_m3 = 0;
			ap->c_m3_held++;
			ap->await = WL_SIM_AW_M3_HELD;
			simlog(ap, "4way: rx M2 ok (PTK derived, MIC ok) -> M3 held");
			return;
		}
		simlog(ap, "4way: rx M2 ok (PTK derived, MIC ok) -> M3");
		send_m3(ap);
		return;
	case WL_SIM_AW_M4:
		if (!pairwise)
			return;
		if (!verify_mic(ap, ap->ptk, eapol, elen)) {
			ap->mic_fail++;
			simlog(ap, "4way: M4 MIC FAILED");
			return;
		}
		ap->c_m4++;
		ap->await = WL_SIM_AW_NONE;
		ap->handshake_done = 1;
		ap->state = WL_SIM_RUN;
		if (ap->rekeying) {
			ap->rekeying = 0;
			ap->c_ptk_rekey++;
			simlog(ap, "4way: rx M4 ok -> PTK rekey complete");
		} else {
			simlog(ap, "4way: rx M4 ok -> RUN (keys installed)");
		}
		return;
	case WL_SIM_AW_G2:
		if (pairwise)
			return;
		if (!verify_mic(ap, ap->ptk, eapol, elen)) {
			ap->mic_fail++;
			simlog(ap, "group: G2 MIC FAILED");
			return;
		}
		ap->c_g2++;
		ap->c_gtk_rekey++;
		ap->await = WL_SIM_AW_NONE;
		simlog(ap, "group: rx G2 ok -> GTK rekey complete");
		return;
	default:
		return;
	}
}

static void simlog(struct wl_sim_ap *ap, const char *s)
{
	if (ap->ops.log)
		ap->ops.log(ap->ctx, s);
}

/* FromDS mgmt header: A1=STA (RA), A2=BSSID (TA), A3=BSSID. */
static size_t mgmt_hdr(struct wl_sim_ap *ap, u8 *o, u8 subtype)
{
	o[0] = (u8)((subtype << SUBSHIFT) | FC_TYPE_MGMT);
	o[1] = 0x00;
	put16(o + 2, 0);
	memcpy(o + 4,  ap->sta,   6);
	memcpy(o + 10, ap->bssid, 6);
	memcpy(o + 16, ap->bssid, 6);
	put16(o + 22, (u16)(ap->txseq++ << 4));
	return HDR;
}

void wl_sim_ap_init(struct wl_sim_ap *ap, const struct wl_sim_ops *ops,
		    void *ctx, const u8 bssid[6], const char *ssid,
		    u8 channel, int privacy)
{
	size_t sl = 0;

	memset(ap, 0, sizeof(*ap));
	ap->ops = *ops;
	ap->ctx = ctx;
	memcpy(ap->bssid, bssid, 6);
	while (ssid && ssid[sl] && sl < sizeof(ap->ssid))
		sl++;
	if (sl)		/* ssid may be NULL; memcpy(NULL, 0) is UB */
		memcpy(ap->ssid, ssid, sl);
	ap->ssid_len = (u8)sl;
	ap->channel = channel;
	ap->privacy = privacy;
	ap->state = WL_SIM_IDLE;
}

int wl_sim_ap_beacon(struct wl_sim_ap *ap)
{
	u8 o[128];
	size_t n;

	/* broadcast DA beacon */
	o[0] = (ST_BEACON << SUBSHIFT); o[1] = 0; put16(o + 2, 0);
	memset(o + 4, 0xff, 6);
	memcpy(o + 10, ap->bssid, 6);
	memcpy(o + 16, ap->bssid, 6);
	put16(o + 22, (u16)(ap->txseq++ << 4));
	n = HDR;
	memset(o + n, 0, 8); n += 8;			/* timestamp */
	put16(o + n, 100); n += 2;			/* beacon interval */
	put16(o + n, (u16)(0x0001 | (ap->privacy ? CAP_PRIVACY : 0))); n += 2;
	o[n++] = 0; o[n++] = ap->ssid_len;
	memcpy(o + n, ap->ssid, ap->ssid_len); n += ap->ssid_len;
	o[n++] = 1; o[n++] = 4;
	o[n++] = 0x82; o[n++] = 0x84; o[n++] = 0x8b; o[n++] = 0x96;	/* rates */
	o[n++] = 3; o[n++] = 1; o[n++] = ap->channel;			/* DS */
	if (ap->privacy) {		/* the BSS's RSN IE (per AKM mode) */
		size_t rl;
		const u8 *rsn = wl_sim_ap_rsn_ie(ap, &rl);

		memcpy(o + n, rsn, rl);
		n += rl;
	}
	return ap->ops.tx_mgmt ? ap->ops.tx_mgmt(ap->ctx, o, n) : -1;
}

static void send_auth(struct wl_sim_ap *ap)
{
	u8 o[64];
	size_t n = mgmt_hdr(ap, o, ST_AUTH);

	put16(o + n, 0);  put16(o + n + 2, 2);  put16(o + n + 4, 0);	/* open seq2 ok */
	n += 6;
	ap->c_tx_auth++;
	if (ap->ops.tx_mgmt)
		ap->ops.tx_mgmt(ap->ctx, o, n);
}

/* optional IEs after capab/status/AID (OWE: RSN IE + DH element) */
static void send_assoc_resp_ies(struct wl_sim_ap *ap, u16 status,
				const u8 *ies, size_t ies_len)
{
	u8 o[HDR + 6 + 112];
	size_t n = mgmt_hdr(ap, o, ST_ASSOC_RESP);

	if (ies_len > sizeof(o) - HDR - 6)
		ies_len = 0;
	put16(o + n, 0x0001); n += 2;			/* capab */
	put16(o + n, status); n += 2;			/* status */
	put16(o + n, (u16)(status ? 0 : (ap->aid | 0xc000))); n += 2;	/* aid */
	if (ies_len) {
		memcpy(o + n, ies, ies_len);
		n += ies_len;
	}
	ap->c_tx_assoc++;
	if (ap->ops.tx_mgmt)
		ap->ops.tx_mgmt(ap->ctx, o, n);
}

static void send_assoc_resp(struct wl_sim_ap *ap, u16 status)
{
	send_assoc_resp_ies(ap, status, NULL, 0);
}

/* A robust management frame to the STA: CCMP-protected with the TK once the
 * association negotiated PMF and the PTK is in place (IEEE 802.11w). */
static void tx_robust(struct wl_sim_ap *ap, u8 *o, size_t n)
{
	if (ap->pmf && ap->ptk_valid) {
		size_t pn = wl_ccmp_encrypt(ap->ptk + 32, o, n, ++ap->mgmt_tx_pn, 0,
					    ap->mgmtbuf, sizeof(ap->mgmtbuf));

		if (!pn)
			return;
		ap->c_deauth_prot++;
		if (ap->ops.tx_mgmt)
			ap->ops.tx_mgmt(ap->ctx, ap->mgmtbuf, pn);
		return;
	}
	if (ap->ops.tx_mgmt)
		ap->ops.tx_mgmt(ap->ctx, o, n);
}

static void ap_drop_assoc(struct wl_sim_ap *ap)
{
	ap->state = WL_SIM_IDLE;
	ap->await = WL_SIM_AW_NONE;
	ap->rekeying = 0;
	ap->handshake_done = 0;
	ap->ptk_valid = 0;
	ap->sae_ok_sta = 0;
	ap->sae_state = WL_SIM_SAE_NOTHING;
	ap->mgmt_rx_pn = 0;
}

int wl_sim_ap_deauth_bcast(struct wl_sim_ap *ap, u16 reason)
{
	u8 o[32];
	size_t n;

	if (ap->state == WL_SIM_IDLE)
		return -1;
	n = mgmt_hdr(ap, o, ST_DEAUTH);
	memset(o + 4, 0xff, 6);				/* A1 = broadcast */
	put16(o + n, reason); n += 2;
	if (ap->pmf) {					/* BIP: MMIE with the IGTK */
		n = wl_bip_protect(ap->igtk, ap->igtk_idx, ++ap->ipn, o, n,
				   ap->mgmtbuf, sizeof(ap->mgmtbuf));
		if (!n)
			return -1;
		ap->c_deauth_bip++;
	} else {
		memcpy(ap->mgmtbuf, o, n);
	}
	ap->c_deauth_tx++;
	ap_drop_assoc(ap);
	simlog(ap, ap->pmf ? "tx broadcast deauth (BIP) -> IDLE" : "tx broadcast deauth -> IDLE");
	if (ap->ops.tx_mgmt)
		ap->ops.tx_mgmt(ap->ctx, ap->mgmtbuf, n);
	return 0;
}

int wl_sim_ap_deauth_spoof(struct wl_sim_ap *ap, u16 reason)
{
	u8 o[32];
	size_t n;

	if (ap->state == WL_SIM_IDLE)
		return -1;
	n = mgmt_hdr(ap, o, ST_DEAUTH);
	put16(o + n, reason); n += 2;
	ap->c_deauth_spoof++;
	simlog(ap, "tx forged unprotected deauth (AP stays associated)");
	if (ap->ops.tx_mgmt)
		ap->ops.tx_mgmt(ap->ctx, o, n);
	return 0;
}

int wl_sim_ap_deauth(struct wl_sim_ap *ap, u16 reason, int disassoc)
{
	u8 o[32];
	size_t n;

	if (ap->state == WL_SIM_IDLE)
		return -1;
	n = mgmt_hdr(ap, o, disassoc ? ST_DISASSOC : ST_DEAUTH);
	put16(o + n, reason); n += 2;
	if (disassoc)
		ap->c_disassoc_tx++;
	else
		ap->c_deauth_tx++;
	simlog(ap, disassoc ? "tx disassoc -> IDLE" : "tx deauth -> IDLE");
	tx_robust(ap, o, n);		/* protected while the PTK is still valid */
	ap_drop_assoc(ap);
	return 0;
}

/* Auth response with a status (open seq 2, or an SAE refusal) */
static void send_auth_status(struct wl_sim_ap *ap, u16 alg, u16 seq, u16 status)
{
	u8 o[64];
	size_t n = mgmt_hdr(ap, o, ST_AUTH);

	put16(o + n, alg); put16(o + n + 2, seq); put16(o + n + 4, status);
	n += 6;
	ap->c_tx_auth++;
	if (ap->ops.tx_mgmt)
		ap->ops.tx_mgmt(ap->ctx, o, n);
}

/* Association policy: pick the AKM and PMF from the STA's RSN IE.
 * Returns the status code (0 = accept). Legacy callers that send no RSN IE
 * get PSK without PMF unless the BSS is SAE-only. */
#define OWE_DEFER	0xffff	/* assoc_policy: OWE request accepted for the work step */
#define EID_EXT		255
#define EID_EXT_OWE_DH	32

/* OWE (AKM 18). hostapd's order: the AKM and the DH element are
 * checked first (status 43), then the group (77); the ECDH runs later. */
static u16 owe_policy(struct wl_sim_ap *ap, u32 akms, u16 caps, const u8 *dh,
		      size_t dh_len)
{
	if (!(akms & (1u << 18)))
		return 43;
	if (!ap->pmf_off && !(caps & 0x0080))
		return 31;			/* PMF required */
	if (!dh || dh_len < 2) {
		simlog(ap, "owe: no DH Parameter element");
		return 43;			/* hostapd: AKMP not valid */
	}
	ap->owe_group = get16(dh);
	if (ap->owe_group != WL_OWE_GROUP || ap->owe_reject77 > 0) {
		if (ap->owe_group == WL_OWE_GROUP)
			ap->owe_reject77--;
		ap->c_owe_77++;
		simlog(ap, "owe: group refused -> status 77");
		return 77;
	}
	ap->owe_assoc = 1;
	ap->pmf = !ap->pmf_off && (caps & 0x0080);
	ap->kdv = 0;
	return OWE_DEFER;
}

/* 802.1X (AKM 5 preferred over 1), PMF required unless pmf_off */
static u16 eap_policy(struct wl_sim_ap *ap, u32 akms, u16 caps)
{
	if (!(akms & ((1u << 1) | (1u << 5))))
		return 43;
	if (!ap->pmf_off && !(caps & 0x0080))
		return 31;
	ap->eap_assoc = 1;
	ap->eap_akm = (akms & (1u << 5)) ? 5 : 1;
	ap->kdv = ap->eap_akm == 5 ? 3 : 2;
	ap->pmf = !ap->pmf_off && (caps & 0x0080);
	return 0;
}

static u16 assoc_policy(struct wl_sim_ap *ap, const u8 *f, size_t len)
{
	size_t off = HDR + 4;			/* capab(2) listen interval(2) */
	const u8 *rsn = NULL, *dh = NULL;
	size_t dh_len = 0;
	u32 akms = 0;
	u16 caps = 0;

	ap->sae_assoc = 0;
	ap->owe_assoc = 0;
	ap->eap_assoc = 0;
	ap->m1_pmkid_ok = 0;
	ap->pmf = 0;
	ap->kdv = 2;
	while (off + 2 <= len) {
		u8 id = f[off], l = f[off + 1];

		if (off + 2 + l > len)
			break;
		if (id == 48)
			rsn = f + off;
		if (id == EID_EXT && l >= 1 && f[off + 2] == EID_EXT_OWE_DH) {
			dh = f + off + 3;	/* group(LE16) | public key */
			dh_len = (size_t)l - 1;
		}
		off += 2 + (size_t)l;
	}
	if (!ap->privacy)
		return 0;
	if (ap->akm_mode == WL_SIM_AKM_OWE || ap->akm_mode == WL_SIM_AKM_EAP) {
		if (!rsn)
			return 43;
		if (wl_sta_rsn_parse(rsn, (size_t)rsn[1] + 2, &akms, &caps) < 0)
			return 72;
		return ap->akm_mode == WL_SIM_AKM_OWE ?
		       owe_policy(ap, akms, caps, dh, dh_len) :
		       eap_policy(ap, akms, caps);
	}
	if (!rsn)
		return ap->akm_mode == WL_SIM_AKM_SAE ||
		       ap->akm_mode == WL_SIM_AKM_PSK256 ? 43 : 0;
	if (wl_sta_rsn_parse(rsn, (size_t)rsn[1] + 2, &akms, &caps) < 0)
		return 72;			/* invalid RSNE */
	if ((akms & (1u << 8)) && ap->akm_mode != WL_SIM_AKM_PSK) {
		if (!ap->sae_ok_sta)
			return 1;		/* no SAE authentication first */
		if (!(caps & 0x0080))
			return 31;		/* robust management frame policy */
		ap->sae_assoc = 1;
		ap->pmf = 1;
		ap->kdv = 0;
		return 0;
	}
	if (ap->akm_mode == WL_SIM_AKM_PSK256) {
		if (!(akms & (1u << 6)))
			return 43;
		if (!(caps & 0x0080))
			return 31;		/* MFPR: PMF required */
		ap->pmf = 1;
		ap->kdv = 3;
		return 0;
	}
	if ((akms & (1u << 2)) && ap->akm_mode != WL_SIM_AKM_SAE) {
		/* transition mode is PMF capable; PSK-only offers no PMF */
		if ((caps & 0x0040) && ap->akm_mode == WL_SIM_AKM_PSK)
			return 31;
		ap->pmf = ap->akm_mode == WL_SIM_AKM_TRANS && (caps & 0x0080);
		return 0;
	}
	return 43;				/* invalid AKMP */
}

/* A deauth/disassoc from the STA: with PMF it must be protected (CCMP under
 * the PTK, PN beyond the last one), or it is dropped. */
static void rx_sta_leave(struct wl_sim_ap *ap, const u8 *f, size_t len)
{
	size_t n;
	u64 pn;

	if (ap->state == WL_SIM_IDLE || !mac_eq(f + 10, ap->sta))
		return;
	if (ap->pmf && ap->ptk_valid) {
		if (!(f[1] & 0x40) || len > sizeof(ap->mgmtbuf) ||
		    wl_ccmp_decrypt(ap->ptk + 32, f, len, ap->mgmtbuf,
				    sizeof(ap->mgmtbuf), &n, &pn, NULL) ||
		    pn <= ap->mgmt_rx_pn || n < HDR + 2) {
			ap->c_rx_deauth_drop++;
			simlog(ap, "rx STA deauth/disassoc: unprotected or bad, dropped (PMF)");
			return;
		}
		ap->mgmt_rx_pn = pn;
	} else if (f[1] & 0x40) {
		ap->c_rx_deauth_drop++;
		return;
	}
	ap->c_rx_deauth++;
	simlog(ap, "rx STA deauth/disassoc -> IDLE");
	ap_drop_assoc(ap);
}

void wl_sim_ap_rx_mgmt(struct wl_sim_ap *ap, const u8 *f, size_t len)
{
	u8 subtype;
	u16 alg, status;

	if (len < HDR)
		return;
	if ((f[0] & 0x0c) != (FC_TYPE_MGMT << 2))
		return;
	subtype = (f[0] >> SUBSHIFT) & 0x0f;

	switch (subtype) {
	case ST_AUTH:
		if (len < HDR + 6 || !mac_eq(f + 4, ap->bssid))
			return;
		alg = get16(f + 24);
		if (alg == 3) {				/* SAE */
			memcpy(ap->sta, f + 10, 6);
			if ((ap->akm_mode != WL_SIM_AKM_SAE &&
			     ap->akm_mode != WL_SIM_AKM_TRANS) || !ap->privacy) {
				send_auth_status(ap, 3, get16(f + 26), 13);
				return;
			}
			if (len > sizeof(ap->sae_in))
				return;
			memcpy(ap->sae_in, f, len);	/* crypto runs in sae_work */
			ap->sae_in_len = len;
			ap->sae_pending = 1;
			return;
		}
		memcpy(ap->sta, f + 10, 6);		/* learn the STA (A2) */
		if (alg != 0 || get16(f + 26) != 1)	/* open, seq1 */
			return;
		ap->c_rx_auth++;
		ap->state = WL_SIM_AUTHED;
		ap->await = WL_SIM_AW_NONE;
		ap->handshake_done = 0;
		ap->sae_ok_sta = 0;			/* open auth replaces SAE */
		simlog(ap, "rx auth(open) -> auth resp");
		send_auth(ap);
		break;
	case 0x0:	/* Association Request */
		if (ap->state != WL_SIM_AUTHED || !mac_eq(f + 10, ap->sta))
			return;
		ap->c_rx_assoc++;
		status = assoc_policy(ap, f, len);
		if (status == OWE_DEFER) {
			/* the ECDH runs in sae_work, the response
			 * goes out from sae_flush (owe_assoc_done) */
			if (len > sizeof(ap->sae_in)) {
				status = 1;
			} else {
				memcpy(ap->sae_in, f, len);
				ap->sae_in_len = len;
				ap->owe_pending = 1;
				return;
			}
		}
		ap->last_status = status;
		if (status) {
			ap->c_assoc_reject++;
			simlog(ap, "rx assoc -> REJECTED (AKM/PMF policy)");
			send_assoc_resp(ap, status);
			ap->state = WL_SIM_IDLE;
			ap->sae_ok_sta = 0;
			return;
		}
		ap->aid = 1;
		ap->state = ap->privacy ? WL_SIM_4WAY : WL_SIM_RUN;
		ap->mgmt_rx_pn = 0;
		ap->mgmt_tx_pn = 0;
		simlog(ap, !ap->privacy ? "rx assoc -> assoc resp (RUN, open)" :
		       ap->sae_assoc ? "rx assoc -> assoc resp (4WAY, SAE/AKM 8, PMF)" :
		       ap->eap_assoc ? "rx assoc -> assoc resp (802.1X, EAP first)" :
		       ap->pmf ? "rx assoc -> assoc resp (4WAY, PSK, PMF)" :
		       "rx assoc -> assoc resp (4WAY)");
		send_assoc_resp(ap, 0);
		if (ap->privacy) {
			ap->ptk_valid = 0;
			ap->handshake_done = 0;
			ap->rekeying = 0;
			ap->retries = 0;
			if (ap->eap_assoc)
				eap_start(ap);	/* EAP, then the 4-way */
			else
				send_m1(ap);	/* kick off the 4-way */
		}
		break;
	case ST_DEAUTH:
	case ST_DISASSOC:
		rx_sta_leave(ap, f, len);
		break;
	default:
		break;
	}
}

/* ---- SAE ---- */
int wl_sim_ap_sae_pending(const struct wl_sim_ap *ap)
{
	return ap->sae_pending || ap->owe_pending == 1;	/* and OWE */
}

static void sae_random(struct wl_sim_ap *ap, u8 out[32])
{
	if (ap->ops.rng) {
		ap->ops.rng(ap->ctx, out, 32);
	} else {	/* deterministic test stream: SHA-256(counter | "sim-sae") */
		u8 in[11];

		in[0] = (u8)(ap->rng_ctr >> 24); in[1] = (u8)(ap->rng_ctr >> 16);
		in[2] = (u8)(ap->rng_ctr >> 8);  in[3] = (u8)ap->rng_ctr;
		memcpy(in + 4, "sim-sae", 7);
		ap->rng_ctr++;
		wl_sha256(in, sizeof(in), out);
	}
}

/* Build the reply body (alg 3 | seq | status | ...) into sae_out. */
static void sae_reply(struct wl_sim_ap *ap, u16 seq, u16 status)
{
	put16(ap->sae_out, 3);
	put16(ap->sae_out + 2, seq);
	put16(ap->sae_out + 4, status);
	ap->sae_out_len = 6;
	if (status)
		return;
	if (seq == 1) {
		wl_sae_write_commit(&ap->sae, ap->sae_out + 6);
		ap->sae_out_len += WL_SAE_COMMIT_LEN;
	} else {
		wl_sae_write_confirm(&ap->sae, ap->sae_out + 6);
		ap->sae_out_len += WL_SAE_CONFIRM_LEN;
	}
}

/* ---- OWE, the deferred part (the request is in sae_in) ---- */
static const u8 *find_owe_dh(const u8 *f, size_t len, size_t *dh_len)
{
	size_t off = HDR + 4;

	while (off + 2 <= len && off + 2 + (size_t)f[off + 1] <= len) {
		if (f[off] == EID_EXT && f[off + 1] >= 1 &&
		    f[off + 2] == EID_EXT_OWE_DH) {
			*dh_len = (size_t)f[off + 1] - 1;
			return f + off + 3;
		}
		off += 2 + (size_t)f[off + 1];
	}
	return NULL;
}

/* without the FSM lock: the AP's key pair, z, prk, PMK and PMKID */
static void owe_work(struct wl_sim_ap *ap)
{
	const u8 *dh;
	size_t dh_len = 0;
	u8 r[32];
	int tries, rc = -1;

	ap->owe_pending = 2;			/* the flush sends the answer */
	ap->owe_status = 1;			/* hostapd: invalid peer key */
	dh = find_owe_dh(ap->sae_in, ap->sae_in_len, &dh_len);
	if (!dh || dh_len < 2)
		return;
	for (tries = 0; tries < 8; tries++) {
		sae_random(ap, r);
		rc = wl_owe_derive(&ap->owe, r, dh + 2, dh_len - 2, 1);
		if (rc != -2)			/* -2: rand mod r <= 1, draw again */
			break;
	}
	memset(r, 0, sizeof(r));
	if (rc == 0)
		ap->owe_status = 0;
}

/* under the lock: the Association Response, then M1 */
static void owe_flush(struct wl_sim_ap *ap)
{
	u8 ies[112];
	const u8 *rsn;
	size_t rl, n;

	ap->owe_pending = 0;
	if (ap->state != WL_SIM_AUTHED)
		return;				/* the STA went away meanwhile */
	ap->last_status = ap->owe_status;
	if (ap->owe_status) {
		ap->c_owe_fail++;
		ap->c_assoc_reject++;
		ap->owe_assoc = 0;
		simlog(ap, "owe: bad peer key -> REJECTED");
		send_assoc_resp(ap, ap->owe_status);
		ap->state = WL_SIM_IDLE;
		return;
	}
	/* RSN IE with PMKID count 1 + the PMKID (hostapd wpa_write_rsn_ie with
	 * the new PMKSA), then the DH element: ext id 32, group, x(A) */
	rsn = wl_sim_ap_rsn_ie(ap, &rl);
	memcpy(ies, rsn, rl);
	ies[1] = (u8)(ies[1] + 2 + 16);
	put16(ies + rl, 1);
	memcpy(ies + rl + 2, ap->owe.pmkid, 16);
	n = rl + 2 + 16;
	if (!ap->owe_nodh) {
		ies[n++] = EID_EXT;
		ies[n++] = 1 + 2 + WL_OWE_PUB_LEN;
		ies[n++] = EID_EXT_OWE_DH;
		put16(ies + n, WL_OWE_GROUP);
		n += 2;
		memcpy(ies + n, ap->owe.own_pub, WL_OWE_PUB_LEN);
		n += WL_OWE_PUB_LEN;
	}
	memcpy(ap->pmk, ap->owe.pmk, WL_SIM_PMK_LEN);
	memcpy(ap->m1_pmkid, ap->owe.pmkid, 16);
	ap->m1_pmkid_ok = 1;
	ap->c_owe_ok++;
	ap->aid = 1;
	ap->state = WL_SIM_4WAY;
	ap->mgmt_rx_pn = 0;
	ap->mgmt_tx_pn = 0;
	simlog(ap, ap->owe_nodh ? "owe: accepted, DH element withheld (knob) -> 4WAY" :
				  "owe: accepted (group 19, PMK from ECDH) -> 4WAY");
	send_assoc_resp_ies(ap, 0, ies, n);
	ap->ptk_valid = 0;
	ap->handshake_done = 0;
	ap->rekeying = 0;
	ap->retries = 0;
	send_m1(ap);
}

void wl_sim_ap_sae_work(struct wl_sim_ap *ap)
{
	const u8 *body = ap->sae_in + HDR + 6;
	size_t blen;
	u16 seq, status;
	int tries, rc;

	if (ap->owe_pending == 1) {
		owe_work(ap);
		return;
	}
	if (!ap->sae_pending)
		return;
	ap->sae_pending = 0;
	ap->sae_out_len = 0;
	ap->sae_result = 0;
	if (ap->sae_in_len < HDR + 6)
		return;
	blen = ap->sae_in_len - HDR - 6;
	seq = get16(ap->sae_in + 26);
	status = get16(ap->sae_in + 28);
	if (seq == 1) {
		ap->c_sae_commit++;
		if (status != 0) {		/* H2E (126) / PK are not offered */
			sae_reply(ap, 1, 1);
			ap->sae_result = -1;
			return;
		}
		if (!ap->sae.pwe_ok || !mac_eq(ap->sae_pwe_for, ap->sta)) {
			if (wl_sae_derive_pwe(&ap->sae, (const u8 *)ap->password,
					      ap->pw_len, ap->bssid, ap->sta) < 0) {
				sae_reply(ap, 1, 1);
				ap->sae_result = -1;
				return;
			}
			memcpy(ap->sae_pwe_for, ap->sta, 6);
		}
		for (tries = 0; tries < 8; tries++) {
			u8 r[32], m[32];

			sae_random(ap, r);
			sae_random(ap, m);
			rc = wl_sae_commit(&ap->sae, r, m);
			memset(r, 0, sizeof(r));
			memset(m, 0, sizeof(m));
			if (rc == 0)
				break;
		}
		rc = tries < 8 ? wl_sae_process_commit(&ap->sae, body, blen) : -1;
		if (rc) {
			sae_reply(ap, 1, 1);	/* unspecified failure */
			ap->sae_result = -1;
			return;
		}
		ap->sae_state = WL_SIM_SAE_COMMITTED;
		sae_reply(ap, 1, 0);
		return;
	}
	if (seq == 2) {
		ap->c_sae_confirm++;
		if (ap->sae_state != WL_SIM_SAE_COMMITTED || status != 0 ||
		    wl_sae_check_confirm(&ap->sae, body, blen)) {
			sae_reply(ap, 2, 1);
			ap->sae_result = -1;
			return;
		}
		if (ap->sae.send_confirm < 0xffff)
			ap->sae.send_confirm++;
		sae_reply(ap, 2, 0);
		ap->sae_result = 1;
	}
}

void wl_sim_ap_sae_flush(struct wl_sim_ap *ap)
{
	u8 o[HDR + sizeof(ap->sae_out)];
	size_t n;

	if (ap->owe_pending == 2) {
		owe_flush(ap);
		return;
	}
	if (ap->sae_result == 1) {
		ap->sae_state = WL_SIM_SAE_ACCEPTED;
		ap->sae_ok_sta = 1;
		ap->state = WL_SIM_AUTHED;
		ap->await = WL_SIM_AW_NONE;
		ap->handshake_done = 0;
		ap->c_sae_ok++;
		simlog(ap, "sae: confirm ok -> accepted (AUTHED)");
	} else if (ap->sae_result == -1) {
		ap->sae_state = WL_SIM_SAE_NOTHING;
		ap->sae_ok_sta = 0;
		ap->c_sae_fail++;
		simlog(ap, "sae: refused");
	} else if (ap->sae_out_len) {
		simlog(ap, "sae: rx commit -> tx commit");
	}
	ap->sae_result = 0;
	if (!ap->sae_out_len)
		return;
	n = mgmt_hdr(ap, o, ST_AUTH);
	memcpy(o + n, ap->sae_out, ap->sae_out_len);
	n += ap->sae_out_len;
	ap->sae_out_len = 0;
	ap->c_tx_auth++;
	if (ap->ops.tx_mgmt)
		ap->ops.tx_mgmt(ap->ctx, o, n);
}

/* FromDS data header in ap->txbuf: A1=STA, A2=BSSID, A3=sa; then LLC/SNAP +
 * ethertype. Returns the offset where the payload goes. */
static size_t fromds_hdr(struct wl_sim_ap *ap, const u8 *sa, u16 etype)
{
	u8 *o = ap->txbuf;

	o[0] = (u8)(FC_TYPE_DATA << 2); o[1] = 0x02;	/* data, FromDS */
	put16(o + 2, 0);
	memcpy(o + 4,  ap->sta,   6);			/* A1 = STA */
	memcpy(o + 10, ap->bssid, 6);			/* A2 = BSSID */
	memcpy(o + 16, sa,        6);			/* A3 = SA */
	put16(o + 22, (u16)(ap->txseq++ << 4));
	memcpy(o + HDR, LLC_SNAP, 6);
	put_be16(o + HDR + 6, etype);
	return HDR + 8;
}

static void tx_built(struct wl_sim_ap *ap, size_t n)
{
	ap->c_tx_data++;
	if (ap->ops.tx_data)
		ap->ops.tx_data(ap->ctx, ap->txbuf, n);
}

/* Loop a unicast STA uplink frame back FromDS: the STA
 * sent ToDS A1=BSSID, A2=STA, A3=DA; we return A1=STA, A2=BSSID, A3=STA with
 * the same SNAP + ethertype + payload, so it decapsulates to the same frame. */
static void loopback_data(struct wl_sim_ap *ap, const u8 *f, size_t len, size_t hdr)
{
	size_t body = len - hdr;	/* LLC/SNAP + etype + payload */

	if (HDR + body > sizeof(ap->txbuf))
		return;
	fromds_hdr(ap, f + 10, 0);
	memcpy(ap->txbuf + HDR, f + hdr, body);
	ap->c_loopback++;
	tx_built(ap, HDR + body);
}

static u16 csum16(const u8 *p, size_t n)
{
	u32 sum = 0;
	size_t i;

	for (i = 0; i + 1 < n; i += 2)
		sum += (u32)((p[i] << 8) | p[i + 1]);
	if (n & 1)
		sum += (u32)(p[n - 1] << 8);
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (u16)~sum;
}

/* ARP request -> reply with the BSSID as the answering MAC (any target IP). */
static int gw_arp(struct wl_sim_ap *ap, const u8 *a, size_t alen)
{
	size_t off;
	u8 *r;

	if (alen < 28 || get_be16(a) != 1 || get_be16(a + 2) != 0x0800 ||
	    a[4] != 6 || a[5] != 4 || get_be16(a + 6) != 1)
		return 0;
	off = fromds_hdr(ap, ap->bssid, 0x0806);
	r = ap->txbuf + off;
	memcpy(r, a, 6);			/* htype, ptype, hlen, plen */
	put_be16(r + 6, 2);			/* op = reply */
	memcpy(r + 8, ap->bssid, 6);		/* sha = BSSID */
	memcpy(r + 14, a + 24, 4);		/* spa = requested IP */
	memcpy(r + 18, a + 8, 6);		/* tha = requester MAC */
	memcpy(r + 24, a + 14, 4);		/* tpa = requester IP */
	ap->c_arp_reply++;
	tx_built(ap, off + 28);
	return 1;
}

/* IPv4 ICMP echo request -> echo reply (any destination IP). */
static int gw_icmp(struct wl_sim_ap *ap, const u8 *ip, size_t plen)
{
	size_t tl, off;
	u8 *r;

	if (plen < 28 || ip[0] != 0x45 || ip[9] != 1)
		return 0;
	tl = get_be16(ip + 2);
	if (tl < 28 || tl > plen || (ip[6] & 0x3f) || ip[7] || ip[20] != 8)
		return 0;				/* not an unfragmented echo req */
	off = fromds_hdr(ap, ap->bssid, 0x0800);
	if (off + tl > sizeof(ap->txbuf))
		return 0;
	r = ap->txbuf + off;
	memcpy(r, ip, tl);
	memcpy(r + 12, ip + 16, 4);		/* src = old dst */
	memcpy(r + 16, ip + 12, 4);		/* dst = old src */
	r[8] = 64;				/* ttl */
	r[10] = 0; r[11] = 0;
	put_be16(r + 10, csum16(r, 20));
	r[20] = 0;				/* echo reply */
	r[22] = 0; r[23] = 0;
	put_be16(r + 22, csum16(r + 20, tl - 20));
	ap->c_icmp_reply++;
	tx_built(ap, off + tl);
	return 1;
}

/* IPv4 unicast TCP/UDP -> the same packet back from its destination
 * (addresses and ports swapped; every checksum stays valid, see sim_ap.h). */
static int gw_reflect(struct wl_sim_ap *ap, const u8 *ip, size_t plen)
{
	size_t ihl, tl, off;
	u8 *r;
	u8 tmp[4];

	if (!ap->reflect || plen < 20 || (ip[0] >> 4) != 4)
		return 0;
	ihl = (size_t)(ip[0] & 0x0f) * 4;
	tl = get_be16(ip + 2);
	if (ihl < 20 || tl < ihl || tl > plen)
		return 0;
	if ((get_be16(ip + 6) & 0x3fff) || ip[16] >= 224)
		return 0;			/* fragment, or group destination */
	if (!((ip[9] == 17 && tl >= ihl + 8) || (ip[9] == 6 && tl >= ihl + 20)))
		return 0;
	off = fromds_hdr(ap, ap->bssid, 0x0800);
	if (off + tl > sizeof(ap->txbuf))
		return 0;
	r = ap->txbuf + off;
	memcpy(r, ip, tl);
	memcpy(tmp, r + 12, 4); memcpy(r + 12, r + 16, 4); memcpy(r + 16, tmp, 4);
	memcpy(tmp, r + ihl, 2); memcpy(r + ihl, r + ihl + 2, 2); memcpy(r + ihl + 2, tmp, 2);
	ap->c_reflect++;
	tx_built(ap, off + tl);
	return 1;
}

void wl_sim_ap_set_reflect(struct wl_sim_ap *ap, int on)
{
	ap->reflect = on ? 1 : 0;
}

void wl_sim_ap_rx_data(struct wl_sim_ap *ap, const u8 *f, size_t len)
{
	size_t hdr = HDR;
	u16 etype;

	if (len < HDR + 8)
		return;
	if ((f[0] & 0x0c) != (FC_TYPE_DATA << 2))
		return;
	if (f[0] & 0x80)
		hdr += 2;
	if (len < hdr + 8 || memcmp(f + hdr, LLC_SNAP, 6) != 0)
		return;
	ap->c_rx_data++;
	etype = get_be16(f + hdr + 6);
	if (etype == 0x888e) {
		/* EAPOL from the STA: drive the WPA2-PSK 4-way authenticator. */
		ap->c_rx_eapol++;
		if (len - hdr - 8 >= EAPOL_HDR && f[hdr + 9] != EAPOL_TYPE_KEY)
			rx_eapol_eap(ap, f + hdr + 8, len - hdr - 8);
		else
			rx_eapol_key(ap, f + hdr + 8, len - hdr - 8);
		return;
	}
	if (ap->state != WL_SIM_RUN)
		return;				/* controlled port closed */
	if (etype == 0x0806 && gw_arp(ap, f + hdr + 8, len - hdr - 8))
		return;
	if (etype == 0x0800 && gw_icmp(ap, f + hdr + 8, len - hdr - 8))
		return;
	if (etype == 0x0800 && gw_reflect(ap, f + hdr + 8, len - hdr - 8))
		return;
	if (f[16] & 0x01)			/* other group-addressed: drop */
		return;
	loopback_data(ap, f, len, hdr);
}

const char *wl_sim_ap_state_name(enum wl_sim_state s)
{
	switch (s) {
	case WL_SIM_IDLE:    return "IDLE";
	case WL_SIM_AUTHED:  return "AUTHED";
	case WL_SIM_ASSOCED: return "ASSOCED";
	case WL_SIM_4WAY:    return "4WAY";
	case WL_SIM_RUN:     return "RUN";
	}
	return "?";
}
