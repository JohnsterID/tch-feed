// SPDX-License-Identifier: GPL-2.0
/*
 * wl_sim2_core.c - the portable half of sim=2. See wl_sim2_core.h.
 *
 * Behind the wl-ioctl ABI, for WPA2-PSK:
 * the queued medium between the STA MLME and the fake AP, the join on
 * WLC_SET_SSID, the carrier/event view of the FSM, the key installs. It also
 * has the WPA3-SAE external-auth path the -Dwl backend drives
 * (patches/wpa_supplicant/driver_wl.c): event 193 and WLC_E_AUTH records,
 * ioctl 325, the "scb_assoc" iovar, IGTK installs, and the PMF sim_ctl knobs.
 */
#include "wl_sim2_core.h"
#include "sim_crypto.h"

static void s2log(struct wl_sim2 *s, const char *who, const char *msg)
{
	if (s->ops.log)
		s->ops.log(s->ctx, who, msg);
}

static void post(struct wl_sim2 *s, u32 ev, u32 status, u32 reason, u16 flags,
		 const u8 *data, u32 len)
{
	if (!wl_sta_dev_event_enabled(&s->wl, ev)) {
		s->c_ev_masked++;
		return;
	}
	if (len > WL_SIM2_EVDATA_MAX)
		len = WL_SIM2_EVDATA_MAX;
	if (s->ops.post_event)
		s->ops.post_event(s->ctx, ev, status, reason, flags, s->bssid, data, len);
}

/* ---- the queued medium (the caller holds its FSM lock) ---- */
static void enq(struct wl_sim2 *s, enum wl_sim2_dir d, const u8 *f, size_t n)
{
	struct wl_sim2_frame *fr;

	if (n > sizeof(fr->buf) || (s->tail + 1) % WL_SIM2_QLEN == s->head)
		return;
	fr = &s->q[s->tail];
	fr->dir = d;
	fr->len = n;
	memcpy(fr->buf, f, n);
	s->tail = (s->tail + 1) % WL_SIM2_QLEN;
}

static void pump(struct wl_sim2 *s)
{
	struct wl_sim2_frame *fr = &s->cur;

	while (s->head != s->tail) {
		*fr = s->q[s->head];
		s->head = (s->head + 1) % WL_SIM2_QLEN;
		switch (fr->dir) {
		case WL_SIM2_AP_MGMT:  wl_sim_ap_rx_mgmt(&s->ap, fr->buf, fr->len); break;
		case WL_SIM2_AP_DATA:  wl_sim_ap_rx_data(&s->ap, fr->buf, fr->len); break;
		case WL_SIM2_STA_MGMT: wl_sta_mlme_rx_mgmt(&s->sta, fr->buf, fr->len); break;
		case WL_SIM2_STA_DATA: wl_sta_mlme_rx_data(&s->sta, fr->buf, fr->len); break;
		}
	}
}

/* ---- STA and AP ops ---- */
static int sta_send_mgmt(void *c, const u8 *f, size_t n) { enq(c, WL_SIM2_AP_MGMT, f, n); return 0; }
static int sta_tx_data(void *c, const u8 *f, size_t n) { enq(c, WL_SIM2_AP_DATA, f, n); return 0; }
static int sta_set_bssid(void *c, const u8 *b) { (void)c; (void)b; return 0; }
static int sta_set_chan(void *c, u8 ch) { (void)c; (void)ch; return 0; }
static void sta_deliver(void *c, const u8 *e, size_t n)
{
	struct wl_sim2 *s = c;

	if (s->ops.deliver_up)
		s->ops.deliver_up(s->ctx, e, n);
}
static u64 now(void *c)
{
	struct wl_sim2 *s = c;

	return s->ops.now_ms ? s->ops.now_ms(s->ctx) : 0;
}
static void sta_log(void *c, const char *m) { s2log(c, "sta", m); }
static void ap_log(void *c, const char *m) { s2log(c, "ap", m); }
static int ap_tx_mgmt(void *c, const u8 *f, size_t n) { enq(c, WL_SIM2_STA_MGMT, f, n); return 0; }
static int ap_tx_data(void *c, const u8 *f, size_t n) { enq(c, WL_SIM2_STA_DATA, f, n); return 0; }
static void ap_rng(void *c, u8 *b, size_t n)
{
	struct wl_sim2 *s = c;

	s->ops.rng(s->ctx, b, n);
}
static void ap_eap(void *c, const u8 *sta, const u8 *eap, size_t n)
{
	struct wl_sim2 *s = c;

	if (s->ops.eap_server)
		s->ops.eap_server(s->ctx, sta, eap, n);
}

/* SAE: the join reached EXTAUTH -> WLC_E_EXT_AUTH_START (event 193), data =
 * {ssid_len LE32, ssid[32], bssid[6], pad[10]} as the 4366c0 firmware's */
static void sta_ext_auth_start(void *c, const u8 *bssid)
{
	struct wl_sim2 *s = c;
	u8 d[WL_IOC_SCB_ASSOC_LEN];

	memset(d, 0, sizeof(d));
	d[0] = s->ssid_len;
	memcpy(d + 4, s->ssid, s->ssid_len);
	memcpy(d + 36, bssid, 6);
	s->c_ev_ext_auth++;
	post(s, WL_SIM2_E_EXT_AUTH_START, 0, 0, 0, d, sizeof(d));
}

/* SAE: an Authentication frame from the AP -> WLC_E_AUTH with its body */
static void sta_ext_auth_rx(void *c, const u8 *peer, const u8 *body, size_t len)
{
	struct wl_sim2 *s = c;

	(void)peer;
	s->c_ev_auth++;
	post(s, WL_SIM2_E_AUTH, 0, 0, 0, body, (u32)len);
}

static const struct wl_sta_ops STA_OPS = {
	.send_mgmt = sta_send_mgmt, .tx_data = sta_tx_data,
	.set_bssid = sta_set_bssid, .set_channel = sta_set_chan,
	.deliver_eapol = 0,		/* EAPOL comes up as 802.3 via deliver_data */
	.deliver_data = sta_deliver, .now_ms = now, .log = sta_log,
	.ext_auth_start = sta_ext_auth_start, .ext_auth_rx = sta_ext_auth_rx,
};

/* reflect the STA FSM into the wl-ioctl "associated" view + carrier + events.
 * Tracked by s->linked, not wl.associated: WLC_DISASSOC clears wl.associated
 * in wl_ioctl_core before its callback runs. */
static void sync_assoc(struct wl_sim2 *s)
{
	enum wl_sta_state st = wl_sta_mlme_state(&s->sta);
	int assoc = (st == WL_STA_4WAY || st == WL_STA_RUN);

	/* a refused join (auth/assoc status != 0): report it as the firmware
	 * does, WLC_E_SET_SSID with status 1 (fail); the -Dwl backend turns
	 * that into EVENT_ASSOC_REJECT at once instead of waiting out its
	 * 12 polls (reason = the AP's status code, for the log) */
	if ((st == WL_STA_FAIL && !s->fail_posted) || (assoc && !s->linked)) {
		/* the "assoc_info"/"assoc_*_ies" view (the OWE DH
		 * element and the AP's RSN IE reach the supplicant this way) */
		memcpy(s->wl.assoc_req_ies, s->sta.rsn_ie, s->sta.rsn_len);
		s->wl.assoc_req_len = s->sta.rsn_len;
		memcpy(s->wl.assoc_resp_ies, s->sta.resp_ies, s->sta.resp_ies_len);
		s->wl.assoc_resp_len = s->sta.resp_ies_len;
		s->wl.assoc_resp_status = s->sta.status;
		s->wl.assoc_resp_aid = s->sta.aid;
	}
	if (st == WL_STA_FAIL && !s->fail_posted) {
		s->fail_posted = 1;
		post(s, WL_SIM2_E_ASSOC, 1, s->sta.status, 0, 0, 0);
		post(s, WL_SIM2_E_SET_SSID, 1, s->sta.status, 0, 0, 0);
	}
	if (assoc && !s->linked) {
		memcpy(s->wl.cur_bssid, s->bssid, 6);
		memcpy(s->wl.cur_ssid, s->ssid, s->ssid_len);
		s->wl.cur_ssid_len = s->ssid_len;
		s->wl.channel = s->channel;
		s->wl.associated = 1;
		s->linked = 1;
		s->c_link_up++;
		if (s->ops.carrier)
			s->ops.carrier(s->ctx, 1);
		post(s, WL_SIM2_E_ASSOC, 0, 0, 0, 0, 0);
		post(s, WL_SIM2_E_LINK, 0, 0, 0x01 /* link up */, 0, 0);
	} else if (!assoc && s->linked) {
		u32 r = s->sta.reason;

		s->wl.associated = 0;
		s->linked = 0;
		s->c_link_down++;
		if (s->ops.carrier)
			s->ops.carrier(s->ctx, 0);
		if (r == WL_STA_R_DEAUTH)
			post(s, WL_SIM2_E_DEAUTH_IND, 0, 0, 0, 0, 0);
		else if (r == WL_STA_R_DISASSOC)
			post(s, WL_SIM2_E_DISASSOC_IND, 0, 0, 0, 0, 0);
		post(s, WL_SIM2_E_LINK, 0, r, 0 /* link down */, 0, 0);
	}
}

static void ap_reset(struct wl_sim2 *s)
{
	static const struct wl_sim_ops AP_OPS = {
		.tx_mgmt = ap_tx_mgmt, .tx_data = ap_tx_data, .now_ms = now,
		.log = ap_log, .eap_to_server = ap_eap,
	};
	static const struct wl_sim_ops AP_OPS_RNG = {
		.tx_mgmt = ap_tx_mgmt, .tx_data = ap_tx_data, .now_ms = now,
		.log = ap_log, .rng = ap_rng, .eap_to_server = ap_eap,
	};

	wl_sim_ap_init(&s->ap, s->ops.rng ? &AP_OPS_RNG : &AP_OPS, s,
		       s->bssid, (const char *)s->ssid, s->channel, 1);
	wl_sim_ap_set_pmk(&s->ap, s->pmk);	/* cached: no PBKDF2 under the lock */
	wl_sim_ap_set_akm(&s->ap, s->akm, s->password);
	wl_sim_ap_set_pmf_off(&s->ap, s->pmf_off);
	wl_sim_ap_set_owe_knobs(&s->ap, s->owe77, s->owe_nodh);
	wl_sim_ap_set_reflect(&s->ap, s->reflect);
	if (s->sae_pwe_ok) {			/* cached: no PWE loop under the lock */
		memcpy(s->ap.sae.pwe, s->sae_pwe, 64);
		s->ap.sae.pwe_ok = 1;
		memcpy(s->ap.sae_pwe_for, s->self, 6);
	}
}

static void add_ap(const struct wl_sim2 *s, struct wl_sim2_totals *t)
{
	t->sae_commit += s->ap.c_sae_commit;
	t->sae_confirm += s->ap.c_sae_confirm;
	t->sae_ok += s->ap.c_sae_ok;
	t->sae_fail += s->ap.c_sae_fail;
	t->assoc_reject += s->ap.c_assoc_reject;
	t->deauth_prot += s->ap.c_deauth_prot;
	t->deauth_bip += s->ap.c_deauth_bip;
	t->deauth_spoof += s->ap.c_deauth_spoof;
	t->ap_rx_deauth += s->ap.c_rx_deauth;
	t->ap_rx_deauth_drop += s->ap.c_rx_deauth_drop;
	t->m1 += s->ap.c_m1;
	t->m4 += s->ap.c_m4;
	t->ptk_rekey += s->ap.c_ptk_rekey;
	t->gtk_rekey += s->ap.c_gtk_rekey;
	t->mic_fail += (unsigned)s->ap.mic_fail;
	t->owe_ok += s->ap.c_owe_ok;
	t->owe_77 += s->ap.c_owe_77;
	t->owe_fail += s->ap.c_owe_fail;
	t->eap_ok += s->ap.c_eap_ok;
	t->eap_fail += s->ap.c_eap_fail;
}

static void add_sta(const struct wl_sim2 *s, struct wl_sim2_totals *t)
{
	t->sta_unprot_drop += s->sta.c_unprot_drop;
	t->sta_prot_ok += s->sta.c_prot_ok;
	t->sta_prot_bad += s->sta.c_prot_bad;
	t->sta_bip_ok += s->sta.c_bip_ok;
	t->sta_bip_bad += s->sta.c_bip_bad;
	t->mfp_skip += s->sta.c_mfp_skip;
}

void wl_sim2_totals(const struct wl_sim2 *s, struct wl_sim2_totals *t)
{
	*t = s->tot;
	add_ap(s, t);
	add_sta(s, t);
}

/* ---- wl-ioctl ABI callbacks ---- */
static int cb_start_join(void *c, const u8 *ssid, u8 ssid_len, const u8 *bssid)
{
	struct wl_sim2 *s = c;
	int hold = s->ap.hold_m3;	/* a sim_ctl hold_m3 armed before this join */
	int sae = (s->wl.wpa_auth & 0x40000) || s->wl.auth_alg == 3;
	static const u8 RSN_PSK[] = {
		0x30,0x14,0x01,0x00,0x00,0x0f,0xac,0x04,0x01,0x00,0x00,0x0f,0xac,
		0x04,0x01,0x00,0x00,0x0f,0xac,0x02,0x00,0x00 };

	(void)bssid;
	s->c_join++;
	s->fail_posted = 0;
	add_ap(s, &s->tot);	/* keep the counters across the reset */
	add_sta(s, &s->tot);
	/* reset both FSMs and run the join to quiescence against the fake AP */
	wl_sta_mlme_init(&s->sta, &STA_OPS, s, s->self);
	ap_reset(s);
	if (hold)
		wl_sim_ap_hold_m3(&s->ap, 1);
	/* the supplicant's own RSN IE ("wpaie"), as a real assoc request carries
	 * it; the fixed IE when it sent none */
	if (s->wl.wpaie_len)
		wl_sta_mlme_set_rsn_ie(&s->sta, s->wl.wpaie, s->wl.wpaie_len);
	else
		wl_sta_mlme_set_rsn_ie(&s->sta, RSN_PSK, sizeof(RSN_PSK));
	wl_sta_mlme_set_ext_auth(&s->sta, sae);
	wl_sta_mlme_set_mfp(&s->sta, (int)s->wl.mfp);	/* mfp 2 */
	wl_sta_mlme_connect(&s->sta, ssid, ssid_len, 1 /* privacy */);
	wl_sim_ap_beacon(&s->ap);
	pump(s);
	wl_sta_mlme_scan_done(&s->sta);
	pump(s);
	s->owe77 = s->ap.owe_reject77;	/* the knob counts down across joins */
	sync_assoc(s);		/* PSK: STA at 4WAY, M1 queued up; SAE: EXTAUTH */
	pump(s);
	/* Like the firmware, WLC_SET_SSID only starts the join: a refusal
	 * reaches the supplicant as WLC_E_SET_SSID status 1 (sync_assoc) or
	 * through its GET_BSSID poll, not as an ioctl error (before,
	 * a refused association failed the ioctl itself). Only a scan that did
	 * not find the SSID fails it. */
	return wl_sta_mlme_state(&s->sta) == WL_STA_FAIL &&
	       !s->sta.status ? -1 : 0;
}

static int cb_disassoc(void *c)
{
	struct wl_sim2 *s = c;

	/* leave with a Deauthentication (CCMP-protected under PMF),
	 * so the AP drops the association too */
	if (wl_sta_mlme_state(&s->sta) != WL_STA_IDLE) {
		wl_sta_mlme_send_deauth(&s->sta, 3 /* leaving */);
		add_sta(s, &s->tot);
		wl_sta_mlme_init(&s->sta, &STA_OPS, s, s->self);
	}
	pump(s);
	sync_assoc(s);
	return 0;
}

static int cb_key_install(void *c, u32 index, int pairwise, u32 algo,
			  const u8 *key, u32 key_len, const u8 *ea)
{
	struct wl_sim2 *s = c;

	if (algo != WL_IOC_CCMP_ALGO)
		return -1;
	/* keys are looped back in plaintext in sim; record the install so the
	 * STA FSM advances to RUN, and keep the TK for the PMF checks */
	wl_sta_mlme_key_from_supplicant(&s->sta, (int)index, pairwise, key,
					key_len, ea);
	if (!pairwise)
		sync_assoc(s);
	return 0;
}

static int cb_igtk(void *c, u32 index, const u8 *key, u32 key_len, const u8 *ipn6)
{
	struct wl_sim2 *s = c;

	s->c_igtk++;
	return wl_sta_mlme_igtk_from_supplicant(&s->sta, (int)index, key,
						key_len, ipn6);
}

static int cb_sae_frame(void *c, const u8 *frame, u32 len)
{
	struct wl_sim2 *s = c;
	int rc;

	s->c_sae_frames++;
	rc = wl_sta_mlme_ext_auth_tx(&s->sta, frame, len);
	pump(s);		/* the AP stores it; the crypto runs in sae_work */
	return rc;
}

static int cb_scb_assoc(void *c, const u8 *ssid, u8 ssid_len, const u8 *bssid)
{
	struct wl_sim2 *s = c;
	int rc;

	(void)ssid; (void)ssid_len;
	s->c_scb_assoc++;
	if (memcmp(bssid, s->bssid, 6) != 0)
		return -1;
	rc = wl_sta_mlme_ext_auth_done(&s->sta, 1);
	pump(s);
	sync_assoc(s);		/* STA at 4WAY: link up, M1 queued up */
	pump(s);
	return rc;
}

int wl_sim2_init(struct wl_sim2 *s, const struct wl_sim2_ops *ops, void *ctx,
		 const struct wl_sim2_cfg *cfg)
{
	size_t pl = 0;

	memset(s, 0, sizeof(*s));
	s->ops = *ops;
	s->ctx = ctx;
	if (!cfg->password)
		return -1;
	while (cfg->password[pl])
		pl++;
	if (pl < 8 || pl > 63 || cfg->akm < WL_SIM_AKM_PSK ||
	    cfg->akm > WL_SIM_AKM_MAX || cfg->ssid_len > 32 ||
	    (cfg->akm == WL_SIM_AKM_EAP && !ops->eap_server))
		return -1;
	memcpy(s->self, cfg->self, 6);
	memcpy(s->bssid, cfg->bssid, 6);
	memcpy(s->ssid, cfg->ssid, cfg->ssid_len);
	s->ssid_len = cfg->ssid_len;
	s->channel = cfg->channel;
	s->akm = cfg->akm;
	s->reflect = cfg->reflect;
	s->pmf_off = cfg->pmf_off;
	s->owe77 = cfg->owe_reject77;
	s->owe_nodh = cfg->owe_nodh;
	memcpy(s->password, cfg->password, pl + 1);

	wl_sta_dev_init(&s->wl);
	s->wl.ctx = s;
	s->wl.start_join = cb_start_join;
	s->wl.disassoc = cb_disassoc;
	s->wl.key_install = cb_key_install;
	s->wl.igtk_install = cb_igtk;
	s->wl.sae_frame = cb_sae_frame;
	s->wl.scb_assoc = cb_scb_assoc;

	/* PBKDF2 (4096 iterations) and the SAE PWE once here, in process
	 * context, never under the IRQ-off lock */
	wl_pbkdf2_sha1(s->password, s->ssid, s->ssid_len, 4096, s->pmk,
		       WL_SIM_PMK_LEN);
	if (s->akm == WL_SIM_AKM_SAE || s->akm == WL_SIM_AKM_TRANS) {
		struct wl_sae *t = &s->ap.sae;	/* scratch; ap_reset clears it */

		s->sae_pwe_ok = wl_sae_derive_pwe(t, (const u8 *)s->password, pl,
						  s->bssid, s->self) > 0;
		memcpy(s->sae_pwe, t->pwe, 64);
	}
	/* bring the FSMs up idle; a WLC_SET_SSID (re)initialises them */
	wl_sta_mlme_init(&s->sta, &STA_OPS, s, s->self);
	ap_reset(s);
	/* the AP's RSN IE the backend reads back via GET_BSS_INFO */
	{
		size_t n;
		const u8 *ie = wl_sim_ap_rsn_ie(&s->ap, &n);

		memcpy(s->wl.ies, ie, n);
		s->wl.ie_len = (u16)n;
	}
	return 0;
}

int wl_sim2_ioctl(struct wl_sim2 *s, u32 cmd, int set, const u8 *in,
		  u32 in_len, u8 *out, u32 out_cap, u32 *used, u32 *needed)
{
	return wl_sta_ioctl(&s->wl, cmd, set, in, in_len, out, out_cap, used,
			    needed);
}

void wl_sim2_xmit(struct wl_sim2 *s, const u8 *eth, size_t len)
{
	if (len < 14)
		return;
	if (eth[12] == 0x88 && eth[13] == 0x8e)
		/* EAPOL from wpa_supplicant's l2_packet -> to the AP */
		wl_sta_mlme_eapol_from_supplicant(&s->sta, eth + 14, len - 14);
	else
		wl_sta_mlme_tx_8023(&s->sta, eth, len);
	pump(s);		/* deliver the AP's reply back up */
	sync_assoc(s);
}

void wl_sim2_tick(struct wl_sim2 *s)
{
	wl_sim_ap_tick(&s->ap);
	pump(s);
	sync_assoc(s);
}

static int streq(const char *a, const char *b)
{
	while (*a && *a == *b) {
		a++;
		b++;
	}
	/* sysfs writes end in a newline */
	return (*a == 0 || (*a == '\n' && a[1] == 0)) && *b == 0;
}

int wl_sim2_ctl(struct wl_sim2 *s, const char *cmd)
{
	int rc;

	if (streq(cmd, "deauth"))
		rc = wl_sim_ap_deauth(&s->ap, 3 /* leaving */, 0);
	else if (streq(cmd, "disassoc"))
		rc = wl_sim_ap_deauth(&s->ap, 8 /* leaving BSS */, 1);
	else if (streq(cmd, "rekey_ptk"))
		rc = wl_sim_ap_rekey_ptk(&s->ap);
	else if (streq(cmd, "rekey_gtk"))
		rc = wl_sim_ap_rekey_gtk(&s->ap);
	else if (streq(cmd, "hold_m3"))
		rc = wl_sim_ap_hold_m3(&s->ap, 1);
	else if (streq(cmd, "release"))
		rc = wl_sim_ap_hold_m3(&s->ap, 0);
	else if (streq(cmd, "deauth_bcast"))
		rc = wl_sim_ap_deauth_bcast(&s->ap, 3);
	else if (streq(cmd, "deauth_spoof"))
		rc = wl_sim_ap_deauth_spoof(&s->ap, 7);
	else
		return -2;
	s->c_ctl++;
	pump(s);
	sync_assoc(s);
	return rc ? -1 : 0;
}

int wl_sim2_sae_pending(const struct wl_sim2 *s)
{
	return wl_sim_ap_sae_pending(&s->ap);
}

void wl_sim2_sae_work(struct wl_sim2 *s)
{
	s->c_sae_work++;
	wl_sim_ap_sae_work(&s->ap);
}

void wl_sim2_sae_flush(struct wl_sim2 *s)
{
	wl_sim_ap_sae_flush(&s->ap);
	pump(s);		/* the AP's frame -> STA -> WLC_E_AUTH */
	sync_assoc(s);
}

int wl_sim2_eap_reply(struct wl_sim2 *s, int kind, const u8 *eap, size_t len,
		      const u8 *msk, size_t msk_len)
{
	int rc = wl_sim_ap_eap_reply(&s->ap, kind, eap, len, msk, msk_len);

	pump(s);		/* EAP / M1 -> STA -> up */
	sync_assoc(s);
	return rc;
}
