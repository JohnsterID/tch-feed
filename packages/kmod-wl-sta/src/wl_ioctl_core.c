// SPDX-License-Identifier: GPL-2.0
/*
 * wl_ioctl_core.c - portable Broadcom wl-ioctl ABI handler. See the header.
 *
 * Plain C, no kernel/libc dependency beyond memcpy/memcmp/memset. Offsets and
 * the magic mirror patches/wpa_supplicant/driver_wl.c; the layout was checked
 * against the stock wl.ko's code (wl_ioctl 0x1736cc, 24-byte wl_ioctl_t).
 */
#include "wl_ioctl_core.h"

/* errors (negative, like the stock BCME_* the backend treats as "< 0") */
#define WL_E_ERROR   (-1)
#define WL_E_BADARG  (-2)
#define WL_E_BUFTOOSHORT (-3)
#define WL_E_NOTASSOC (-4)

/* wl_bss_info_t v109 field offsets the backend reads (driver_wl.c). */
#define BSS_VERSION 109
#define BSS_OFF_VERSION   0
#define BSS_OFF_LENGTH    4
#define BSS_OFF_BSSID     8
#define BSS_OFF_IE_OFFSET 116	/* u16 */
#define BSS_OFF_IE_LENGTH 120	/* u32 */
#define BSS_FIXED_LEN     124

/* wl_wsec_key offsets (driver_wl.c struct wl_wsec_key) */
#define WSEC_OFF_INDEX 0
#define WSEC_OFF_LEN   4
#define WSEC_OFF_DATA  8	/* 32 bytes */
#define WSEC_OFF_ALGO  (8 + 32 + 18 * 4)	/* after data[32] + pad_1[18] */
#define WSEC_OFF_FLAGS (WSEC_OFF_ALGO + 4)
#define WSEC_OFF_IVINIT (WSEC_OFF_FLAGS + 4 + 2 * 4 + 4)	/* iv_initialized */
#define WSEC_OFF_RXIV_HI (WSEC_OFF_IVINIT + 4 + 4)		/* rxiv.hi (u32) */
#define WSEC_OFF_RXIV_LO (WSEC_OFF_RXIV_HI + 4)		/* rxiv.lo (u16) */
#define WSEC_OFF_EA    (WSEC_OFF_FLAGS + 4 + 2 * 4 + 4 + 4 + 4 + 8 + 2 * 4)
#define WSEC_SIZE      (WSEC_OFF_EA + 6)

static void put_le16(u8 *p, u16 v) { p[0] = (u8)v; p[1] = (u8)(v >> 8); }
static void put_le32(u8 *p, u32 v)
{
	p[0] = (u8)v; p[1] = (u8)(v >> 8); p[2] = (u8)(v >> 16); p[3] = (u8)(v >> 24);
}
static u32 get_le32(const u8 *p)
{
	return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

void wl_sta_ioctl_parse_hdr(const u8 raw[24], u32 in_cap, struct wl_ioc_req *r)
{
	u32 v[3];

	memcpy(v, raw, sizeof(v));		/* native endian, as the user wrote it */
	r->cmd = v[0];
	r->buf = v[1];
	r->len = v[2];
	r->set = raw[12] != 0;
	r->in_len = r->buf ? (r->len < in_cap ? r->len : in_cap) : 0;
}

u32 wl_sta_ioctl_copyout_len(u32 used, u32 user_len, u32 out_cap)
{
	u32 n = used;

	if (n > user_len)
		n = user_len;
	if (n > out_cap)
		n = out_cap;
	return n;
}

void wl_sta_dev_init(struct wl_sta_dev *d)
{
	memset(d, 0, sizeof(*d));
	memset(d->evmask, 0xff, 24);	/* events 0-191, as the stock dhd */
}

int wl_sta_dev_event_enabled(const struct wl_sta_dev *d, u32 ev)
{
	return ev < WL_IOC_EVMASK_MAX * 8 && (d->evmask[ev / 8] >> (ev % 8)) & 1;
}

u32 wl_sta_build_bss_info(const struct wl_sta_dev *d, u8 *out, u32 out_cap)
{
	u32 ie_off = BSS_FIXED_LEN;
	u32 length = ie_off + d->ie_len;	/* wl_bss_info length field */
	u32 total = 4 + length;			/* leading u32 + the struct */

	if (out_cap < total)
		return 0;
	memset(out, 0, total);
	/* driver_wl.c reads everything at buf + 4 */
	put_le32(out + 4 + BSS_OFF_VERSION, BSS_VERSION);
	put_le32(out + 4 + BSS_OFF_LENGTH, length);
	memcpy(out + 4 + BSS_OFF_BSSID, d->cur_bssid, 6);
	put_le16(out + 4 + BSS_OFF_IE_OFFSET, (u16)ie_off);
	put_le32(out + 4 + BSS_OFF_IE_LENGTH, d->ie_len);
	if (d->ie_len)
		memcpy(out + 4 + ie_off, d->ies, d->ie_len);
	return total;
}

/* WLC_SET_SSID join params: {u32 ssid_len; u8 ssid[32]; u8 bssid[6]; ...} */
static int do_set_ssid(struct wl_sta_dev *d, const u8 *in, u32 in_len)
{
	u32 ssid_len;
	u8 bssid[6] = {0};

	if (in_len < 4)
		return WL_E_BADARG;
	ssid_len = get_le32(in);
	if (ssid_len > 32 || in_len < 4 + ssid_len)
		return WL_E_BADARG;
	memcpy(d->cur_ssid, in + 4, ssid_len);
	d->cur_ssid_len = (u8)ssid_len;
	if (in_len >= 4 + 32 + 6)
		memcpy(bssid, in + 4 + 32, 6);
	if (d->start_join)
		return d->start_join(d->ctx, d->cur_ssid, d->cur_ssid_len,
				     bssid) ? WL_E_ERROR : 0;
	return 0;
}

/* a "wsec_key" iovar value -> key_install */
static int do_wsec_key(struct wl_sta_dev *d, const u8 *v, u32 vlen)
{
	u32 index, klen, algo, flags;
	int pairwise;

	if (vlen < WSEC_SIZE)
		return WL_E_BADARG;
	index = get_le32(v + WSEC_OFF_INDEX);
	klen  = get_le32(v + WSEC_OFF_LEN);
	algo  = get_le32(v + WSEC_OFF_ALGO);
	flags = get_le32(v + WSEC_OFF_FLAGS);
	if (klen > 32)
		return WL_E_BADARG;
	if (algo == WL_IOC_BIP_ALGO && (index == 4 || index == 5)) {
		u8 ipn[6];

		memset(ipn, 0, sizeof(ipn));
		if (get_le32(v + WSEC_OFF_IVINIT)) {
			ipn[0] = v[WSEC_OFF_RXIV_LO];
			ipn[1] = v[WSEC_OFF_RXIV_LO + 1];
			memcpy(ipn + 2, v + WSEC_OFF_RXIV_HI, 4);
		}
		if (!d->igtk_install)
			return WL_E_BADARG;
		return d->igtk_install(d->ctx, index, v + WSEC_OFF_DATA, klen, ipn) ?
			WL_E_ERROR : 0;
	}
	/* pairwise: a non-zero unicast ea; group keys carry WL_PRIMARY_KEY in flags */
	pairwise = !(flags & (1 << 1)) &&
		   !(v[WSEC_OFF_EA] == 0 && v[WSEC_OFF_EA + 1] == 0 &&
		     v[WSEC_OFF_EA + 2] == 0 && v[WSEC_OFF_EA + 3] == 0 &&
		     v[WSEC_OFF_EA + 4] == 0 && v[WSEC_OFF_EA + 5] == 0);
	if (d->key_install) {
		int rc;

		/* the RSC (a GTK's start PN) for the callback */
		d->key_rsc_set = get_le32(v + WSEC_OFF_IVINIT) ? 1 : 0;
		d->key_rsc[0] = v[WSEC_OFF_RXIV_LO];
		d->key_rsc[1] = v[WSEC_OFF_RXIV_LO + 1];
		memcpy(d->key_rsc + 2, v + WSEC_OFF_RXIV_HI, 4);
		rc = d->key_install(d->ctx, index, pairwise, algo,
				    v + WSEC_OFF_DATA, klen, v + WSEC_OFF_EA);
		d->key_rsc_set = 0;
		memset(d->key_rsc, 0, sizeof(d->key_rsc));
		return rc ? WL_E_ERROR : 0;
	}
	return 0;
}

static int do_iovar(struct wl_sta_dev *d, int set, const u8 *in, u32 in_len,
		    u8 *out, u32 out_cap, u32 *used)
{
	const char *name = (const char *)in;
	u32 nlen = 0;
	const u8 *val;
	u32 vlen;

	while (nlen < in_len && in[nlen])
		nlen++;
	if (nlen >= in_len)			/* no NUL terminator */
		return WL_E_BADARG;
	val = in + nlen + 1;
	vlen = in_len - (nlen + 1);

	if (set) {
		if (!strcmp(name, "wsec_key"))
			return do_wsec_key(d, val, vlen);
		if (!strcmp(name, "event_msgs_ext")) {
			/* ver(1) command(1) len(1) pad(1) mask[len]; command 3 = set */
			u32 n;

			if (vlen < 4 || val[0] != 1 || val[1] != 3)
				return WL_E_BADARG;
			n = val[2];
			if (n > WL_IOC_EVMASK_MAX || vlen < 4 + n)
				return WL_E_BADARG;
			memset(d->evmask, 0, sizeof(d->evmask));
			memcpy(d->evmask, val + 4, n);
			return 0;
		}
		if (!strcmp(name, "scb_assoc")) {
			u32 sl;

			if (vlen < WL_IOC_SCB_ASSOC_LEN)
				return WL_E_BADARG;
			sl = get_le32(val);
			if (sl > 32)
				return WL_E_BADARG;
			return d->scb_assoc ? (d->scb_assoc(d->ctx, val + 4, (u8)sl,
							    val + 36) ? WL_E_ERROR : 0)
					    : WL_E_ERROR;
		}
		if (!strcmp(name, "actframe")) {
			/* wl_af_params (brcmfmac fwil_types.h
			 * brcmf_fil_af_params_le): LE32 channel @0, LE32 dwell
			 * @4, bssid @8, pad @14, then the action frame: da @16,
			 * LE16 len @22, LE32 packet_id @24, data[len] @28 (the
			 * Action body from the category on; the 1800-byte data
			 * array may be cut to len). */
			u32 alen;

			if (vlen < WL_IOC_AF_HDR + 1)
				return WL_E_BADARG;
			alen = (u32)val[22] | ((u32)val[23] << 8);
			if (!alen || alen > WL_IOC_AF_MAX || vlen < WL_IOC_AF_HDR + alen)
				return WL_E_BADARG;
			return d->action_tx ? (d->action_tx(d->ctx, val + 16,
							    val + WL_IOC_AF_HDR, alen) ?
					       WL_E_ERROR : 0) : WL_E_ERROR;
		}
		if (!strcmp(name, "auth") && vlen >= 4)
			d->auth_alg = get_le32(val);
		else if (!strcmp(name, "mfp") && vlen >= 4)
			d->mfp = get_le32(val);
		else if (!strcmp(name, "wpaie")) {
			if (vlen > sizeof(d->wpaie))
				return WL_E_BADARG;
			memcpy(d->wpaie, val, vlen);
			d->wpaie_len = (u16)vlen;
		}
		/* auth/mfp/map/dwds/wpaie/event_msgs/scb_assoc: accept; let the
		 * glue/test observe via set_iovar. wpaie is the STA's own RSN IE,
		 * not what GET_BSS_INFO returns (that is the AP's beacon IE). */
		if (d->set_iovar)
			return d->set_iovar(d->ctx, name, val, vlen) ? WL_E_ERROR : 0;
		return 0;
	}
	/* GET_VAR: the backend reads "cap"/"event_msgs" etc.; return zeros of the
	 * requested size (vlen is the caller's buffer, echoed in in_len). */
	if (out_cap < vlen)
		return WL_E_BUFTOOSHORT;
	if (!strcmp(name, "event_msgs_ext")) {
		/* reply replaces the buffer: ver, command, len, maxgetsize, mask
		 * (driver_wl.c wl_enable_ext_auth_event) */
		u32 want = vlen >= 3 ? val[2] : 0, n;

		if (vlen < 4 || val[0] != 1)
			return WL_E_BADARG;
		n = want < WL_IOC_EVMASK_MAX ? want : WL_IOC_EVMASK_MAX;
		if (out_cap < 4 + n)
			return WL_E_BUFTOOSHORT;
		out[0] = 1;
		out[1] = 0;
		out[2] = (u8)n;
		out[3] = WL_IOC_EVMASK_MAX;
		memcpy(out + 4, d->evmask, n);
		*used = 4 + n;
		return 0;
	}
	if (!strcmp(name, "assoc_info")) {
		/* wl_assoc_info_t (broadcom-sta reads req_len and
		 * resp_len, then fetches the two IE blobs) */
		if (out_cap < WL_IOC_ASSOC_INFO_LEN)
			return WL_E_BUFTOOSHORT;
		memset(out, 0, WL_IOC_ASSOC_INFO_LEN);
		put_le32(out, d->assoc_req_len);
		put_le32(out + 4, d->assoc_resp_len);
		out[12] = 0x01;			/* req capab: ESS */
		out[14] = 3;			/* listen interval (mlme_core) */
		out[22] = 0x01;			/* resp capab: ESS */
		out[24] = (u8)d->assoc_resp_status;
		out[25] = (u8)(d->assoc_resp_status >> 8);
		out[26] = (u8)d->assoc_resp_aid;
		out[27] = (u8)(d->assoc_resp_aid >> 8);
		*used = WL_IOC_ASSOC_INFO_LEN;
		return 0;
	}
	if (!strcmp(name, "assoc_req_ies") || !strcmp(name, "assoc_resp_ies")) {
		int req = !strcmp(name, "assoc_req_ies");
		u32 n = req ? d->assoc_req_len : d->assoc_resp_len;

		if (out_cap < n || vlen < n)
			return WL_E_BUFTOOSHORT;
		memcpy(out, req ? d->assoc_req_ies : d->assoc_resp_ies, n);
		*used = n;
		return 0;
	}
	memset(out, 0, vlen);
	*used = vlen;
	return 0;
}

int wl_sta_ioctl(struct wl_sta_dev *d, u32 cmd, int set,
		 const u8 *in, u32 in_len, u8 *out, u32 out_cap,
		 u32 *used, u32 *needed)
{
	u32 u = 0;

	if (needed)
		*needed = 0;
	switch (cmd) {
	case WL_IOC_GET_MAGIC:
		if (out_cap < 4)
			return WL_E_BUFTOOSHORT;
		put_le32(out, WL_IOCTL_MAGIC);
		u = 4;
		break;
	case WL_IOC_GET_BSSID:
		if (!d->associated)
			return WL_E_NOTASSOC;
		if (out_cap < 6)
			return WL_E_BUFTOOSHORT;
		memcpy(out, d->cur_bssid, 6);
		u = 6;
		break;
	case WL_IOC_GET_SSID:
		/* {u32 len; u8 ssid[32]} */
		if (out_cap < 4 + 32)
			return WL_E_BUFTOOSHORT;
		memset(out, 0, 4 + 32);
		put_le32(out, d->cur_ssid_len);
		memcpy(out + 4, d->cur_ssid, d->cur_ssid_len);
		u = 4 + 32;
		break;
	case WL_IOC_GET_CHANNEL:
		/* {s32 hw; s32 target; s32 scan} - backend reads hw_channel */
		if (out_cap < 12)
			return WL_E_BUFTOOSHORT;
		memset(out, 0, 12);
		put_le32(out, (u32)d->channel);
		u = 12;
		break;
	case WL_IOC_GET_BSS_INFO:
		u = wl_sta_build_bss_info(d, out, out_cap);
		if (!u) {
			if (needed)
				*needed = 4 + BSS_FIXED_LEN + d->ie_len;
			return WL_E_BUFTOOSHORT;
		}
		break;
	case WL_IOC_SET_SSID:
		return set ? do_set_ssid(d, in, in_len) : WL_E_BADARG;
	case WL_IOC_DISASSOC:
		d->associated = 0;
		d->authorized = 0;
		if (d->disassoc)
			d->disassoc(d->ctx);
		break;
	case WL_IOC_SET_INFRA:
		if (in_len >= 4)
			d->infra = get_le32(in);
		break;
	case WL_IOC_SET_AUTH:
		if (in_len >= 4)
			d->auth_type = get_le32(in);
		break;
	case WL_IOC_SET_WSEC:
		if (in_len >= 4)
			d->wsec = get_le32(in);
		break;
	case WL_IOC_SET_WPA_AUTH:
		if (in_len >= 4)
			d->wpa_auth = get_le32(in);
		break;
	case WL_IOC_SCB_AUTHORIZE:
		d->authorized = 1;
		break;
	case WL_IOC_SCB_DEAUTHORIZE:
		d->authorized = 0;
		break;
	case WL_IOC_SAE_AUTH_FRAME:
		/* wpa_supplicant's send_mlme (driver_wl.c; its set flag is the
		 * mlme_set driver_param, so either value is accepted) */
		if (!d->sae_frame || in_len < 30 || in_len > 1024)
			return WL_E_BADARG;
		return d->sae_frame(d->ctx, in, in_len) ? WL_E_ERROR : 0;
	case WL_IOC_SET_VAR:
	case WL_IOC_GET_VAR:
		return do_iovar(d, cmd == WL_IOC_SET_VAR, in, in_len,
				out, out_cap, used ? used : &u);
	default:
		return WL_E_ERROR;	/* unsupported -> backend sees "< 0" */
	}
	if (used)
		*used = u;
	return 0;
}
