// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 JohnsterID
//
// Host fuzz harness for wifimngr-tch: the real source is included and every libubus call is replaced by a stub, so
// the input parsers run exactly as built. Nothing connects to a bus and nothing touches a router.
//
// What arrives from outside is raw bytes: libubus hands an event's or a method call's data and a `get` reply's data
// to the callbacks without checking the blobmsg attributes inside (names, string terminators, nested lengths). The
// input is a sequence of records [op:1][len:2 LE][bytes:len]; the bytes become the data of one blob attribute:
//   op 0..2      stock events: wireless.accesspoint.station / .btm_report / .beacon_report (ev_station/btm/bcn)
//   op 3..8      method calls from map-agent on wifi.ap.<if>: request_btm, request_neighbor, disconnect, block_sta,
//                stations, blocked_stas
//   op 9..13     wifi.radio.<r> status, stats, scanresults, channels_info, opclass_preferences; ap status, stats
//   op 17        wlctl text parsers (dfs_ap_move, dfs_status_all, chan_info, chanim_stats, chanspec, mbo)
//   op 18..20    wifi.ap.<if> monitor_add, monitor_get, monitor_del (stock wireless.radio.monitor.station replies
//                queued with 0x80)
//   op 21        a raw sta_info reply (stainfo_decode, the MAC check against 02:4c:41:42:02:01)
//   op 23        wlctl list_ie text (vie_listed against the CCE) and a raw action body (dpp_kind)
//   op 24..26    wifi.bsta.wlc1 send_action, dpp_listen; wifi.ap.<if> add_vendor_ie then del_vendor_ie (the bSTA
//                shares wl1's address in the fixture's /sys and has a broadcast send pending; a unicast DPP frame on
//                the home channel goes to bsscfg:actframe only when a regression names an AF log file)
//   op 27        wifi.ap.<if> set_qos_map then send_qos_map_conf (r3-service-prio; no ifindex in the fixture's /sys,
//                so a valid map stays pending and no dhd ioctl is made; wlctl off)
//   op 28        every held 8/10 association indication goes out (its hold timer; the uloop stub never fires one)
//   (op 16 also covers the r2-tunneled paths: event 75 BTM Query/WNM Notification/ANQP -> wifi.iface action, 137
//   probe requests, 23 prune -> assoc-failure, 186 whole (re)association frames; once a radio posted 186, its 8/10
//   are held for op 28 or a 186; op 17 also parses wlctl ssid/bssid text)
//   op 0x80|k    queue bytes as the reply of the next stock `get` (k ignored); unqueued gets fail
//
// Builds (tests/wifimngr-tch/fuzz.sh): with -DWIFIMNGR_LIBFUZZER and -fsanitize=fuzzer it is a libFuzzer target;
// without, main() replays the built-in regression records (and any files given as arguments) and exits 0 when no
// sanitizer fired.
#include <stdint.h>
#include <stddef.h>

#define main wifimngr_tch_main
#include "../../packages/wifimngr-tch/src/wifimngr-tch.c"
#undef main

/* ---------------------------------------------------------------- libubus / uloop stubs */

#define MAXREPLY 8
static struct blob_attr *replies[MAXREPLY];
static int nreplies, nextreply;
static int n_writes, n_events;	/* stock write calls made, wifi.* events sent */

int ubus_lookup_id(struct ubus_context *ctx, const char *path, uint32_t *id)
{
	(void)ctx; (void)path;
	*id = 1;
	return 0;
}

int ubus_invoke_fd(struct ubus_context *ctx, uint32_t obj, const char *method, struct blob_attr *msg,
		   ubus_data_handler_t cb, void *priv, int timeout, int fd)
{
	struct ubus_request r = { .priv = priv };

	(void)ctx; (void)obj; (void)method; (void)msg; (void)timeout; (void)fd;
	if (!cb) {
		n_writes++;
		return 0;
	}
	if (nextreply >= nreplies)
		return UBUS_STATUS_NOT_FOUND;
	cb(&r, 0, replies[nextreply++]);
	return 0;
}

int ubus_send_reply(struct ubus_context *ctx, struct ubus_request_data *req, struct blob_attr *msg)
{
	(void)ctx; (void)req; (void)msg;
	return 0;
}

int ubus_send_event(struct ubus_context *ctx, const char *id, struct blob_attr *data)
{
	(void)ctx; (void)id; (void)data;
	n_events++;
	return 0;
}

int ubus_add_object(struct ubus_context *ctx, struct ubus_object *obj) { (void)ctx; (void)obj; return 0; }
int ubus_register_event_handler(struct ubus_context *ctx, struct ubus_event_handler *ev, const char *pattern)
{
	(void)ctx; (void)ev; (void)pattern;
	return 0;
}
struct ubus_context *ubus_connect(const char *path) { (void)path; return NULL; }
void ubus_free(struct ubus_context *ctx) { (void)ctx; }
int uloop_fd_add(struct uloop_fd *sock, unsigned int flags) { (void)sock; (void)flags; return 0; }
int uloop_init(void) { return 0; }
int uloop_run_timeout(int timeout) { (void)timeout; return 0; }
void uloop_done(void) { }
int uloop_timeout_set(struct uloop_timeout *t, int msecs) { (void)msecs; t->pending = true; return 0; }
int uloop_timeout_cancel(struct uloop_timeout *t) { t->pending = false; return 0; }

/* ---------------------------------------------------------------- fixture: a stock radio/AP layout */

/* the bSTA's DPP exchange state for the next records (regressions set these; libFuzzer keeps the defaults):
 * fx_sib 0 = a broadcast send pending, 1 = none, 2 = a unicast send to 02:4c:41:42:02:01 (the tee's sender) pending,
 * 3 = one to 02:4c:41:42:0c:01 pending; fx_af_log names the bsscfg:actframe log (NULL: no AP-path send);
 * fx_dpp_ap 0 = -P; fx_chirp_da 1 = WIFIMNGR_TCH_CHIRP_DA=02:4c:41:42:0c:01 */
static int fx_sib, fx_dpp_ap = 1, fx_chirp_da;
static const char *fx_af_log;
#define FUZZ_SYS "/tmp/wifimngr-fuzz-sys"

/* /sys/class/net/<if>/address only (no ifindex: QoS maps stay pending): wlc1 shares wl1's, wl1.1 and wl0 their own */
static void fuzz_sys(void)
{
	static int done;
	static const char *const a[][2] = { { "wl0", "02:4c:41:42:00:10" }, { "wl1", "02:4c:41:42:00:20" },
					    { "wl1.1", "02:4c:41:42:00:21" }, { "wlc1", "02:4c:41:42:00:20" } };
	char path[128];

	if (done)
		return;
	done = 1;
	mkdir(FUZZ_SYS, 0755);
	mkdir(FUZZ_SYS "/class", 0755);
	mkdir(FUZZ_SYS "/class/net", 0755);
	for (size_t i = 0; i < sizeof(a) / sizeof(a[0]); i++) {
		FILE *f;

		snprintf(path, sizeof(path), FUZZ_SYS "/class/net/%s", a[i][0]);
		mkdir(path, 0755);
		snprintf(path, sizeof(path), FUZZ_SYS "/class/net/%s/address", a[i][0]);
		if ((f = fopen(path, "w"))) {
			fprintf(f, "%s\n", a[i][1]);
			fclose(f);
		}
	}
}

static void fixture(void)
{
	static const char *const rn[][2] = { { "wl0", "radio_2G" }, { "wl1", "radio_5G" } };
	static const char *const an[][3] = { { "wl0", "ap0", "0" }, { "wl0_1", "ap1", "0" }, { "wl1", "ap2", "1" },
					     { "wl1_1", "ap3", "1" }, { "wl1_2", "ap4", "1" } };

	memset(radios, 0, sizeof(radios));
	memset(aps, 0, sizeof(aps));
	memset(bcn, 0, sizeof(bcn));
	nradios = 2;
	naps = 5;
	for (int i = 0; i < nradios; i++) {
		snprintf(radios[i].name, sizeof(radios[i].name), "%s", rn[i][0]);
		snprintf(radios[i].stock, sizeof(radios[i].stock), "%s", rn[i][1]);
	}
	for (int i = 0; i < naps; i++) {
		snprintf(aps[i].ifname, sizeof(aps[i].ifname), "%s", an[i][0]);
		snprintf(aps[i].stock_ap, sizeof(aps[i].stock_ap), "%s", an[i][1]);
		aps[i].radio = &radios[an[i][2][0] - '0'];
	}
	memset(&bsta, 0, sizeof(bsta));	/* a listening bSTA on wl1's radio (DPP over Wi-Fi) */
	bsta_n = 1;
	snprintf(bsta.ifname, sizeof(bsta.ifname), "wlc1");
	bsta.radio = &radios[1];
	bsta.listen_ch = 60;
	if (fx_sib != 1) {
		static const unsigned char p2[] = { 0x02, 0x4c, 0x41, 0x42, 0x02, 0x01 }, p3[] = { 0x02, 0x4c, 0x41, 0x42, 0x0c, 0x01 };

		memcpy(bsta.pend, fx_sib == 0 ? bcast6 : fx_sib == 2 ? p2 : p3, 6);
		bsta.pend_until = (long long)1 << 62;
	}
	dpp_ap = fx_dpp_ap;
	af_log = fx_af_log;
	af_seq = 0;
	chirp_da_set = fx_chirp_da;
	memcpy(chirp_da, "\x02\x4c\x41\x42\x0c\x01", 6);
	dpp_pend_ms = 5000;
	wl_tool = NULL;		/* never fork wlctl */
	state_dir = "/tmp/wifimngr-fuzz-state";	/* block_sta's state file */
	memset(assoc_seen, 0, sizeof(assoc_seen));
	memset(probe_seen, 0, sizeof(probe_seen));	/* r2-tunneled: limits start full for every input */
	memset(btm_seen, 0, sizeof(btm_seen));	/* BTM Responses already sent (btm_dup) */
	rep_rl = (struct rlim){ 10, 20, 0, 0 };
	probe_rl = (struct rlim){ 10, 10, 0, 0 };
	probe_sta_ms = 1000;
	qm_on = 1;	/* r3-service-prio: never a dhd ioctl (no netdev under this /sys), never wlctl */
	fuzz_sys();
	qm_sys = FUZZ_SYS;
	memset(qm_pend, 0, sizeof(qm_pend));
	for (int i = 0; i < MAX_HELD; i++)	/* r2-tunneled: held (re)association indications */
		free(assoc_held[i].data);
	memset(assoc_held, 0, sizeof(assoc_held));
	assoc_hold_ms = ASSOC_HOLD_MS;
}

static void invariants(void)
{
	for (int i = 0; i < MAX_HELD; i++)
		if (assoc_held[i].ap && (!assoc_held[i].data || assoc_held[i].o >= assoc_held[i].len ||
					 assoc_held[i].ap < aps || assoc_held[i].ap >= aps + naps || !assoc_held[i].t.pending))
			abort();
	for (int i = 0; i < BCN_MAX_STA; i++) {
		if (bcn[i].len < 0 || bcn[i].len > BCN_MAX_BYTES)
			abort();
		if (bcn[i].mac[0] && strlen(bcn[i].mac) != 17)
			abort();
	}
	for (int i = 0; i < naps; i++)
		if (aps[i].nblocked < 0 || aps[i].nblocked > MAX_BLOCKED)
			abort();
	for (int i = 0; i < naps; i++)
		if (aps[i].nvie < 0 || aps[i].nvie > MAX_VIE)
			abort();
	for (int i = 0; i < naps; i++)	/* a stored QoS map is always one dhd's wl_set_up_table accepts */
		if (aps[i].qmlen < 0 || aps[i].qmlen > 58 || (aps[i].qmlen && qm_bad(aps[i].qm, aps[i].qmlen)) || aps[i].qm_set)
			abort();
	for (int i = 0; i < QM_PEND; i++)
		if (qm_pend[i].ap && strlen(qm_pend[i].mac) != 17)
			abort();
	for (int i = 0; i < nradios; i++) {
		if (radios[i].nmon < 0 || radios[i].nmon > MAX_MON)
			abort();
		for (int k = 0; k < radios[i].nmon; k++)
			if (strlen(radios[i].mon[k].mac) != 17)
				abort();
	}
}

/* one blob attribute (id 0) holding `len` raw bytes, in its own allocation so ASan sees its end. The allocation
 * includes the padding to 4 bytes: libubus only passes attributes whose padded length lies inside the received
 * message, and blob_memdup copies the padded length. */
static struct blob_attr *mkattr(const uint8_t *p, size_t len)
{
	size_t pad = (len + 3) & ~(size_t)3;
	struct blob_attr *a = calloc(1, sizeof(*a) + pad);

	if (!a)
		abort();
	a->id_len = 0;		/* id 0, not extended: a container as libubus passes it (UBUS_ATTR_DATA) */
	blob_set_raw_len(a, (unsigned int)(sizeof(*a) + len));
	memcpy(a + 1, p, len);
	return a;
}

static void dispatch(int op, struct blob_attr *m)
{
	struct ap *ap = &aps[2];	/* wl1 on radio_5G */
	struct radio *r = &radios[1];

	nextreply = 0;
	switch (op) {
	case 0: ev_station(NULL, NULL, "", m); break;
	case 1: ev_btm(NULL, NULL, "", m); break;
	case 2: ev_bcn(NULL, NULL, "", m); break;
	case 3: ap_request_btm(NULL, &ap->obj, NULL, "", m); break;
	case 4: ap_request_neighbor(NULL, &ap->obj, NULL, "", m); break;
	case 5: ap_disconnect(NULL, &ap->obj, NULL, "", m); break;
	case 6: ap_block_sta(NULL, &ap->obj, NULL, "", m); break;
	case 7: ap_stations(NULL, &ap->obj, NULL, "", m); break;
	case 8: ap_blocked_stas(NULL, &ap->obj, NULL, "", m); break;
	case 9: radio_status(NULL, &r->obj, NULL, "", m); break;
	case 10: radio_stats(NULL, &r->obj, NULL, "", m); break;
	case 11: radio_scanresults(NULL, &r->obj, NULL, "", m); break;
	case 12: radio_channels_info(NULL, &r->obj, NULL, "", m); break;
	case 13: radio_opclass_preferences(NULL, &r->obj, NULL, "", m); break;
	case 14: ap_status(NULL, &ap->obj, NULL, "", m); break;
	case 15: ap_stats(NULL, &ap->obj, NULL, "", m); break;
	case 16: tee_frame(blob_data(m), blob_len(m)); break;	/* a raw dhd_event_tee datagram */
	case 17: {	/* wlctl text (dfs_ap_move, dfs_status_all, chan_info, chanim_stats, a chanspec) */
		static char txt[4096];
		struct dfs_sub sub[4];
		char tg[24];
		int l[8], nop;
		struct chanim cm;
		size_t n = blob_len(m) < sizeof(txt) - 1 ? blob_len(m) : sizeof(txt) - 1;

		memcpy(txt, blob_data(m), n);
		txt[n] = 0;
		parse_mover(txt, tg, sizeof(tg));
		if (parse_dfs_status_all(txt, sub, 4) > 4)
			abort();
		parse_chan_info(txt, 52, &nop);
		{	/* wlctl mbo ap_assoc_disallowed (mbo_disallow_assoc) */
			int v = parse_mbo_disallowed(txt);

			if (v < -1 || v > 255)
				abort();
		}
		if (parse_chanim_row(txt, &cm) == 0 && (cm.idle < 0 || cm.idle > 100 || cm.knoise > 0))
			abort();
		if (cs_chans(txt, l, 8) > 8)
			abort();
		{	/* wlctl ssid / bssid (run_ids) */
			char ss[33], bs[18];

			if (!parse_cur_ssid(txt, ss, sizeof(ss)) && (!*ss || strlen(ss) > 32 || strchr(ss, '\\')))
				abort();
			if (!parse_bssid_txt(txt, bs) && !valid_mac(bs))
				abort();
		}
		{
			static int nz[MAX_CH], ut[MAX_CH];

			if (parse_chanim_all(txt, nz, ut) > MAX_CH)
				abort();
			for (int k = 0; k < MAX_CH; k++)	/* a busy percentage only for a channel with a noise row */
				if (ut[k] < -1 || ut[k] > 100 || (ut[k] >= 0 && !nz[k]))
					abort();
		}
		break;
	}
	case 18: ap_monitor_add(NULL, &ap->obj, NULL, "", m); break;
	case 19: ap_monitor_get(NULL, &ap->obj, NULL, "", m); break;
	case 20: ap_monitor_del(NULL, &ap->obj, NULL, "", m); break;
	case 21: {
		static const unsigned char mac[6] = { 0x02, 0x4c, 0x41, 0x42, 0x02, 0x01 };
		struct stainfo si;

		if (stainfo_decode(blob_data(m), blob_len(m), mac, &si) == 0 && si.rspec && blob_len(m) < 292)
			abort();
		stainfo_decode(blob_data(m), blob_len(m), NULL, &si);
		break;
	}
	case 22: {	/* capability-file text (-K) and wlctl revinfo text */
		static char txt[2048];
		char sel[CAP_MAX][9], v[8];
		size_t n = blob_len(m) < sizeof(txt) - 1 ? blob_len(m) : sizeof(txt) - 1;
		int k;

		memcpy(txt, blob_data(m), n);
		txt[n] = 0;
		for (int j = 0; j < 3; j++) {
			static const char *const keys[] = { "bbss_akms", "fbss_akms", "ciphers" };

			k = caps_lookup(txt, j ? "wl1" : "wl0", keys[j], sel, CAP_MAX);
			if (k < 0 || k > CAP_MAX)
				abort();
			for (int i = 0; i < k; i++)
				if (strlen(sel[i]) != 8 || !is_sel(sel[i], 8))
					abort();
		}
		if (parse_revinfo_vendor(txt, v, sizeof(v)) == 0 && (strlen(v) != 6 || strncmp(v, "0x", 2)))
			abort();
		break;
	}
	case 23: {	/* wlctl list_ie text against the CCE; the same bytes as an action body */
		static char txt[4096];
		static const struct vie cce = { "50:6f:9a", "1e" };
		size_t n = blob_len(m) < sizeof(txt) - 1 ? blob_len(m) : sizeof(txt) - 1;
		int k;

		memcpy(txt, blob_data(m), n);
		txt[n] = 0;
		(void)vie_listed(txt, &cce);
		k = dpp_kind(blob_data(m), blob_len(m));
		if (k < 0 || k > 2 || (k && (blob_len(m) < 3 || ((const uint8_t *)blob_data(m))[0] != 4)))
			abort();
		break;
	}
	case 24: bsta_send_action(NULL, &bsta.obj, NULL, "", m); break;
	case 25: bsta_dpp_listen(NULL, &bsta.obj, NULL, "", m); break;
	case 26: ap_add_vendor_ie(NULL, &ap->obj, NULL, "", m); ap_del_vendor_ie(NULL, &ap->obj, NULL, "", m); break;
	case 27: ap_set_qos_map(NULL, &ap->obj, NULL, "", m); ap_send_qos_map_conf(NULL, &ap->obj, NULL, "", m); break;
	case 28:
		for (int i = 0; i < MAX_HELD; i++)
			if (assoc_held[i].ap)
				held_post(&assoc_held[i]);
		break;
	default: break;
	}
	for (int i = 0; i < nreplies; i++)
		free(replies[i]);
	nreplies = nextreply = 0;
}

static int run_one(const uint8_t *d, size_t n)
{
	fixture();
	while (n >= 3) {
		int op = d[0];
		size_t len = (size_t)d[1] | (size_t)d[2] << 8;
		struct blob_attr *a;

		d += 3; n -= 3;
		if (len > n)
			len = n;
		a = mkattr(d, len);
		d += len; n -= len;
		if (op & 0x80) {
			if (nreplies < MAXREPLY)
				replies[nreplies++] = a;
			else
				free(a);
			continue;
		}
		dispatch(op % 29, a);
		free(a);
		invariants();
	}
	for (int i = 0; i < nreplies; i++)
		free(replies[i]);
	nreplies = 0;
	return 0;
}

#ifdef WIFIMNGR_LIBFUZZER
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)
{
	return run_one(d, n);
}
#else
/* ---------------------------------------------------------------- regression records */

static uint8_t rec[4096];
static size_t reclen;

static void put(int op, const void *p, size_t len)
{
	if (reclen + 3 + len > sizeof(rec))
		abort();
	rec[reclen++] = (uint8_t)op;
	rec[reclen++] = (uint8_t)(len & 0xff);
	rec[reclen++] = (uint8_t)(len >> 8);
	memcpy(rec + reclen, p, len);
	reclen += len;
}

/* the data of a well-formed table built with libubox */
static void put_buf(int op, struct blob_buf *b)
{
	put(op, blob_data(b->head), blob_len(b->head));
}

/* one blobmsg attribute by hand: type, declared name length, name bytes (no terminator added), payload */
static size_t raw_attr(uint8_t *o, int type, unsigned namelen, const char *name, size_t nlen, const void *pl,
		       size_t plen)
{
	struct blob_attr *a = (struct blob_attr *)o;
	struct blobmsg_hdr *h = (struct blobmsg_hdr *)(a + 1);
	size_t hl = sizeof(*h) + nlen;

	memset(o, 'A', sizeof(*a) + ((hl + 3) & ~(size_t)3) + ((plen + 3) & ~(size_t)3));	/* no stray NULs */

	h->namelen = cpu_to_be16((uint16_t)namelen);
	memcpy(h->name, name, nlen);
	hl = (hl + 3) & ~(size_t)3;
	memcpy((uint8_t *)h + hl, pl, plen);
	a->id_len = cpu_to_be32(BLOB_ATTR_EXTENDED | (uint32_t)type << BLOB_ATTR_ID_SHIFT |
				(uint32_t)(sizeof(*a) + hl + plen));
	return blob_pad_len(a);
}

/* a well-formed table followed by one hand-made attribute */
static void put_mixed(int op, struct blob_buf *b, const uint8_t *raw, size_t n)
{
	uint8_t tmp[1024];
	size_t bl = blob_len(b->head);

	if (bl + n > sizeof(tmp))
		abort();
	memcpy(tmp, blob_data(b->head), bl);
	memcpy(tmp + bl, raw, n);
	put(op, tmp, bl + n);
}

static int replay(const char *what)
{
	const char *dir = getenv("WIFIMNGR_SEED_DIR");	/* fuzz.sh fuzz: the records seed the libFuzzer corpus */
	static int seq;
	int rc;

	if (dir) {
		char path[512];
		FILE *f;

		snprintf(path, sizeof(path), "%s/regress-%02d", dir, seq++);
		f = fopen(path, "wb");
		if (f) {
			fwrite(rec, 1, reclen, f);
			fclose(f);
		}
	}
	rc = run_one(rec, reclen);

	printf("ok %s (%zu bytes)\n", what, reclen);
	reclen = 0;
	return rc;
}

/* a dhd_event_tee datagram: 24 bytes of Ethernet + bcmeth, wl_event_msg_t (network order), 16-byte rx header, body */
static size_t mk_tee(uint8_t *o, uint32_t ev, const char *ifname, const uint8_t *body, size_t bl, int dlen)
{
	uint32_t dl = dlen >= 0 ? (uint32_t)dlen : (uint32_t)(16 + bl);
	uint8_t *m = o + 24;

	memset(o, 0, 24 + 48 + 16);
	m[4] = ev >> 24; m[5] = ev >> 16; m[6] = ev >> 8; m[7] = ev;
	m[20] = dl >> 24; m[21] = dl >> 16; m[22] = dl >> 8; m[23] = dl;
	memcpy(m + 24, "\x02\x4c\x41\x42\x02\x01", 6);
	memcpy(m + 30, ifname, strlen(ifname) < 16 ? strlen(ifname) : 16);
	memcpy(o + 24 + 48 + 16, body, bl);
	return 24 + 48 + 16 + bl;
}

static void tee_case(const char *what, uint32_t ev, const char *ifname, const uint8_t *body, size_t bl, int dlen,
		     int want)
{
	uint8_t d[512];

	put(16, d, mk_tee(d, ev, ifname, body, bl, dlen));
	n_events = 0;
	replay(what);
	if (n_events != want) {
		printf("FAIL %s: %d events, want %d\n", what, n_events, want);
		exit(1);
	}
}

/* a tee datagram for a non-action event: the data straight after wl_event_msg_t (reason at +12) */
static size_t mk_ev(uint8_t *o, uint32_t ev, uint32_t reason, const char *ifname, const uint8_t *data, size_t dl,
		    int dlen)
{
	uint32_t d = dlen >= 0 ? (uint32_t)dlen : (uint32_t)dl;
	uint8_t *m = o + 24;

	memset(o, 0, 24 + 48);
	m[4] = ev >> 24; m[5] = ev >> 16; m[6] = ev >> 8; m[7] = ev;
	m[12] = reason >> 24; m[13] = reason >> 16; m[14] = reason >> 8; m[15] = reason;
	m[20] = d >> 24; m[21] = d >> 16; m[22] = d >> 8; m[23] = d;
	memcpy(m + 24, "\x02\x4c\x41\x42\x02\x01", 6);
	memcpy(m + 30, ifname, strlen(ifname) < 16 ? strlen(ifname) : 16);
	memcpy(o + 72, data, dl);
	return 72 + dl;
}

/* queue the stock wireless.ssid get reply for wl1 (SSID tch-5), or nothing when ssid is NULL */
static void put_ssid(const char *ssid)
{
	static struct blob_buf s;
	void *t;

	if (!ssid)
		return;
	blob_buf_init(&s, 0);
	t = blobmsg_open_table(&s, "wl1");
	blobmsg_add_string(&s, "ssid", ssid);
	blobmsg_add_string(&s, "bssid", "02:4c:41:42:00:20");
	blobmsg_close_table(&s, t);
	put_buf(0x80, &s);
}

static void ev_case(const char *what, uint32_t ev, uint32_t reason, const uint8_t *data, size_t dl, int dlen,
		    const char *ssid, int want)
{
	uint8_t d[600];

	put_ssid(ssid);
	put(16, d, mk_ev(d, ev, reason, "wl1", data, dl, dlen));
	n_events = 0;
	replay(what);
	if (n_events != want) {
		printf("FAIL %s: %d events, want %d\n", what, n_events, want);
		exit(1);
	}
}

/* r2-tunneled: an event-75 datagram on wl1 with (or without) the wireless.ssid reply that gives the BSSID */
static void tun_case(const char *what, const uint8_t *body, size_t bl, const char *ssid, int want)
{
	static uint8_t d[2048];

	put_ssid(ssid);
	put(16, d, mk_tee(d, 75, "wl1", body, bl, -1));
	n_events = 0;
	replay(what);
	if (n_events != want) {
		printf("FAIL %s: %d events, want %d\n", what, n_events, want);
		exit(1);
	}
}

/* r2-tunneled: event 137 datagrams on wl1 (rx header RSSI big-endian at +4, then a probe request from SA); all in one
 * input, so the per-STA limit applies across them */
static size_t mk_probe(uint8_t *d, const char *ifname, int32_t rssi, uint8_t sa_last, uint8_t fc)
{
	uint8_t fr[24 + 7] = { fc, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0x4c, 0x41, 0x42, 0x07, sa_last,
			       0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0x00, 0x05, 't', 'c', 'h', '-', '5' };
	size_t n = mk_tee(d, 137, ifname, fr, sizeof(fr), -1);

	d[24 + 48 + 4] = (uint8_t)((uint32_t)rssi >> 24); d[24 + 48 + 5] = (uint8_t)((uint32_t)rssi >> 16);
	d[24 + 48 + 6] = (uint8_t)((uint32_t)rssi >> 8); d[24 + 48 + 7] = (uint8_t)rssi;
	return n;
}

/* the bSTA as DPP Enrollee on a STA that shares wl1's address: which event-75
 * frames of wl1 are the bSTA's (the -Dwl backend's wl_sib_take rules), where map-agent's broadcast replies go, the
 * bsscfg:actframe buffer and its event 60 */
static void sib_case(const char *what, int sib, const char *ifname, const uint8_t *body, size_t bl, int want)
{
	fx_sib = sib;
	tee_case(what, 75, ifname, body, bl, -1, want);
	fx_sib = 0;
}

static size_t af_log_read(const char *path, char *buf, size_t len)
{
	FILE *f = fopen(path, "r");
	size_t n = 0;

	buf[0] = 0;
	if (f) {
		n = fread(buf, 1, len - 1, f);
		buf[n] = 0;
		fclose(f);
	}
	return n;
}

static void dpp_phase4_cases(void)
{
	static const uint8_t areq[] = { 0x04, 0x09, 0x50, 0x6f, 0x9a, 0x1a, 0x01, 0x00, 0x02, 0x10 },
		gresp[] = { 0x04, 0x0b, 0x05, 0, 0, 0, 0, 0x6c, 0x08, 0x7f, 0xdd, 0x05, 0x50, 0x6f, 0x9a, 0x1a, 0x01,
			    0x02, 0x00, 0xab, 0xcd };
	const char *log = "/tmp/wifimngr-fuzz-af.log";
	/* bsscfg:actframe, bsscfg 0, channel 0, dwell 0, wildcard BSSID, DA 02:4c:41:42:02:01, 8 octets, id 0x5b000001 */
	const char *want1 = "wl1 56 6273736366673a6163746672616d6500000000000000000000000000ffffffffffff0000024c4142020108000100005b0409506f9a1a0101\n";
	char got[1024];
	uint8_t d[128];
	struct blob_buf b = { 0 }, rr = { 0 };
	void *t;

	sib_case("sib: DPP Auth Request on wl1, no bSTA send: AP (action + frame-rx)", 1, "wl1", areq, sizeof(areq), 2);
	sib_case("sib: GAS Initial Response on wl1 after a broadcast send: AP", 0, "wl1", gresp, sizeof(gresp), 2);
	sib_case("sib: GAS Initial Response from the pending peer: bSTA", 2, "wl1", gresp, sizeof(gresp), 1);
	sib_case("sib: DPP Auth Request from the pending peer: bSTA", 2, "wl1", areq, sizeof(areq), 1);
	sib_case("sib: DPP Auth Request, another peer pending: AP", 3, "wl1", areq, sizeof(areq), 2);
	sib_case("sib: DPP Auth Request on wl1_1 (another address): AP", 2, "wl1_1", areq, sizeof(areq), 2);
	sib_case("sib: DPP Auth Request on wl0 (another radio): AP", 2, "wl0", areq, sizeof(areq), 2);

	/* the stock radio reply radio_info reads (wl1 on 60, 5 GHz), for every send_action of a replay */
	blob_buf_init(&rr, 0);
	t = blobmsg_open_table(&rr, "radio_5G");
	blobmsg_add_u32(&rr, "channel", 60);
	blobmsg_add_string(&rr, "band", "5GHz");
	blobmsg_close_table(&rr, t);

	/* map-agent's broadcast Auth Response after an Auth Request taken from wl1 -> the peer, bsscfg:actframe on wl1;
	 * an event 60 with hostapd's id leaves it pending */
	unlink(log);
	fx_af_log = log;
	put(16, d, mk_tee(d, 75, "wl1", areq, sizeof(areq), -1));
	put_buf(0x80, &rr);
	blob_buf_init(&b, 0);
	blobmsg_add_string(&b, "dst", "ff:ff:ff:ff:ff:ff");
	blobmsg_add_u32(&b, "freq", 5300);
	blobmsg_add_u32(&b, "wait", 2000);
	blobmsg_add_string(&b, "frame", "0409506f9a1a0101");
	put_buf(24, &b);
	put(16, d, mk_ev(d, 60, 0, "wl1", (const uint8_t *)"\x34\x12\x00\x00", 4, -1));
	replay("phase 4: broadcast Auth Response -> the peer from wl1's bsscfg 0; hostapd's event 60 ignored");
	af_log_read(log, got, sizeof(got));
	if (strcmp(got, want1) || bsta.af_id != 0x5b000001 || bsta.pend[5] != 0x01 || bsta.pend[4] != 0x02) {
		printf("FAIL phase 4 AP send: af log '%s', af_id %08x\n", got, (unsigned)bsta.af_id);
		exit(1);
	}
	/* the same with our event 60 (little-endian id): logged and cleared */
	unlink(log);
	put(16, d, mk_tee(d, 75, "wl1", areq, sizeof(areq), -1));
	put_buf(0x80, &rr);
	put_buf(24, &b);
	put(16, d, mk_ev(d, 60, 0, "wl1", (const uint8_t *)"\x01\x00\x00\x5b", 4, -1));
	replay("phase 4: the bSTA's event 60 by packet id");
	if (bsta.af_id) {
		printf("FAIL phase 4 event 60 not matched: af_id %08x\n", (unsigned)bsta.af_id);
		exit(1);
	}
	/* the chirp stays broadcast on the STA path (no AF log line) after a peer is known */
	unlink(log);
	put(16, d, mk_tee(d, 75, "wl1", areq, sizeof(areq), -1));
	put_buf(0x80, &rr);
	blob_buf_init(&b, 0);
	blobmsg_add_string(&b, "dst", "ff:ff:ff:ff:ff:ff");
	blobmsg_add_u32(&b, "freq", 5300);
	blobmsg_add_string(&b, "frame", "0409506f9a1a010d0210200022222222");
	put_buf(24, &b);
	replay("phase 4: the chirp stays broadcast");
	if (af_log_read(log, got, sizeof(got)) || memcmp(bsta.pend, bcast6, 6)) {
		printf("FAIL phase 4 chirp left the STA path: '%s'\n", got);
		exit(1);
	}
	/* WIFIMNGR_TCH_CHIRP_DA: the chirp unicast to that address, from wl1's bsscfg 0 */
	fx_chirp_da = 1;
	put_buf(0x80, &rr);
	put_buf(24, &b);
	replay("phase 4: WIFIMNGR_TCH_CHIRP_DA chirp");
	fx_chirp_da = 0;
	if (!af_log_read(log, got, sizeof(got)) || !strstr(got, "024c41420c01") || bsta.pend[4] != 0x0c) {
		printf("FAIL phase 4 CHIRP_DA: '%s'\n", got);
		exit(1);
	}
	/* -P: map-agent's broadcast Auth Response stays broadcast, STA path */
	unlink(log);
	fx_dpp_ap = 0;
	put(16, d, mk_tee(d, 75, "wl1", areq, sizeof(areq), -1));
	put_buf(0x80, &rr);
	blob_buf_init(&b, 0);
	blobmsg_add_string(&b, "dst", "ff:ff:ff:ff:ff:ff");
	blobmsg_add_u32(&b, "freq", 5300);
	blobmsg_add_string(&b, "frame", "0409506f9a1a0101");
	put_buf(24, &b);
	replay("phase 4: -P keeps map-agent's broadcast and the STA path");
	fx_dpp_ap = 1;
	if (af_log_read(log, got, sizeof(got)) || memcmp(bsta.pend, bcast6, 6)) {
		printf("FAIL phase 4 -P: '%s'\n", got);
		exit(1);
	}
	/* off the home channel: STA path even for a unicast frame */
	put_buf(0x80, &rr);
	blob_buf_init(&b, 0);
	blobmsg_add_string(&b, "dst", "02:4c:41:42:02:01");
	blobmsg_add_u32(&b, "freq", 5180);
	blobmsg_add_string(&b, "frame", "0409506f9a1a0101");
	put_buf(24, &b);
	replay("phase 4: unicast off the home channel stays on the STA path");
	if (af_log_read(log, got, sizeof(got))) {
		printf("FAIL phase 4 off-channel AP send: '%s'\n", got);
		exit(1);
	}
	fx_af_log = NULL;
	unlink(log);
	blob_buf_free(&b);
	blob_buf_free(&rr);
}

static void regressions(void)
{
	static struct blob_buf b, a;
	uint8_t raw[256];
	size_t n;
	void *t;

	/* a beacon-report event with a malformed macaddr: the slot must be released (fixed 11 Oct 2026), so after
	 * eight such STAs a real STA still gets a slot and its report is accumulated */
	for (int i = 0; i < BCN_MAX_STA; i++) {
		char mac[18];

		snprintf(mac, sizeof(mac), "zz:00:00:00:00:%02x", i);
		blob_buf_init(&b, 0);
		blobmsg_add_string(&b, "event", "response");
		blobmsg_add_string(&b, "ap_name", "ap2");
		blobmsg_add_string(&b, "macaddr", mac);
		blobmsg_add_string(&b, "body", "270a01050173240000000000");
		put_buf(2, &b);
		blob_buf_init(&b, 0);
		blobmsg_add_string(&b, "event", "timeout");
		blobmsg_add_string(&b, "ap_name", "ap2");
		blobmsg_add_string(&b, "macaddr", mac);
		put_buf(2, &b);
	}
	blob_buf_init(&b, 0);
	blobmsg_add_string(&b, "event", "response");
	blobmsg_add_string(&b, "ap_name", "ap2");
	blobmsg_add_string(&b, "macaddr", "02:4c:41:42:02:01");
	blobmsg_add_string(&b, "body", "270a01050173240000000000");
	put_buf(2, &b);
	run_one(rec, reclen);
	{
		int found = 0;

		for (int i = 0; i < BCN_MAX_STA; i++)
			if (!strcmp(bcn[i].mac, "02:4c:41:42:02:01") && bcn[i].len == 12)
				found = 1;
		if (!found) {
			printf("FAIL beacon slots leaked by malformed macaddr\n");
			exit(1);
		}
	}
	printf("ok beacon slot released after a malformed macaddr\n");
	reclen = 0;

	/* station event: valid macaddr/state, then an ap_name string with no terminator inside its attribute */
	blob_buf_init(&b, 0);
	blobmsg_add_string(&b, "macaddr", "02:4c:41:42:02:01");
	blobmsg_add_string(&b, "state", "Associated");
	n = raw_attr(raw, BLOBMSG_TYPE_STRING, 7, "ap_name", 8, "ap2X", 4);
	put_mixed(0, &b, raw, n);
	replay("station event, unterminated string");

	/* station event: valid ap_name/state, then a macaddr whose declared name length runs past the attribute */
	blob_buf_init(&b, 0);
	blobmsg_add_string(&b, "ap_name", "ap2");
	blobmsg_add_string(&b, "state", "Associated");
	n = raw_attr(raw, BLOBMSG_TYPE_STRING, 200, "macaddr", 8, "02:4c", 5);
	put_mixed(0, &b, raw, n);
	replay("station event, name length past the attribute");

	/* btm_report: valid macaddr, then an unterminated ap_name; beacon_report: an unterminated hex body */
	blob_buf_init(&b, 0);
	blobmsg_add_string(&b, "macaddr", "02:4c:41:42:02:01");
	n = raw_attr(raw, BLOBMSG_TYPE_STRING, 7, "ap_name", 8, "ap2X", 4);
	put_mixed(1, &b, raw, n);
	replay("btm_report, unterminated string");
	blob_buf_init(&b, 0);
	blobmsg_add_string(&b, "ap_name", "ap2");
	blobmsg_add_string(&b, "macaddr", "02:4c:41:42:02:01");
	blobmsg_add_string(&b, "event", "response");
	n = raw_attr(raw, BLOBMSG_TYPE_STRING, 4, "body", 5, "2704", 4);
	put_mixed(2, &b, raw, n);
	replay("beacon_report, unterminated body");

	/* request_btm whose target_ap array holds a table with a name length past the array */
	{
		uint8_t inner[64], outer[160];
		size_t ni = raw_attr(inner, BLOBMSG_TYPE_TABLE, 0, "", 0, "", 0);
		size_t no;

		((struct blobmsg_hdr *)((struct blob_attr *)inner + 1))->namelen = cpu_to_be16(120);
		no = raw_attr(outer, BLOBMSG_TYPE_ARRAY, 9, "target_ap", 10, inner, ni);
		blob_buf_init(&b, 0);
		blobmsg_add_string(&b, "sta", "02:4c:41:42:02:01");
		memcpy(rec + 3, blob_data(b.head), blob_len(b.head));
		n = blob_len(b.head);
		memcpy(rec + 3 + n, outer, no);
		n += no;
		rec[0] = 3; rec[1] = (uint8_t)(n & 0xff); rec[2] = (uint8_t)(n >> 8);
		reclen = 3 + n;
		replay("request_btm, nested table name length past its array");
	}

	/* stations: a stock `get` reply whose station table has an unterminated name */
	{
		uint8_t sta[64];
		size_t ns = raw_attr(sta, BLOBMSG_TYPE_TABLE, 6, "02:4c:", 6, "", 0);

		n = raw_attr(raw, BLOBMSG_TYPE_TABLE, 3, "ap2", 4, sta, ns);
		put(0x80, raw, n);
		put(7, "", 0);
	}
	replay("stations, malformed stock reply");

	/* stations: a stock reply whose station table's padded name header ends past the attribute (raw length 9,
	 * name "ab"): blobmsg_check_attr accepts it, blobmsg_data_len() wraps (libFuzzer, 11 Oct 2026) */
	{
		uint8_t sta[12] = { 0 };
		struct blob_attr *a = (struct blob_attr *)sta;
		struct blobmsg_hdr *h = (struct blobmsg_hdr *)(a + 1);

		a->id_len = cpu_to_be32(BLOB_ATTR_EXTENDED | (uint32_t)BLOBMSG_TYPE_TABLE << BLOB_ATTR_ID_SHIFT | 9);
		h->namelen = cpu_to_be16(2);
		memcpy(h->name, "ab", 3);
		n = raw_attr(raw, BLOBMSG_TYPE_TABLE, 3, "ap2", 4, sta, sizeof(sta));
		put(0x80, raw, n);
		put(7, "", 0);
		replay("stations, container header past its attribute");
	}

	/* well-formed request_btm round trip (must still be accepted) */
	blob_buf_init(&b, 0);
	blobmsg_add_string(&b, "sta", "02:4c:41:42:02:01");
	t = blobmsg_open_array(&b, "target_ap");
	{
		void *e = blobmsg_open_table(&b, NULL);

		blobmsg_add_string(&b, "bssid", "02:4c:41:42:00:10");
		blobmsg_add_u32(&b, "channel", 6);
		blobmsg_close_table(&b, e);
	}
	blobmsg_close_array(&b, t);
	put_buf(3, &b);
	n_writes = 0;
	replay("request_btm, well formed");
	if (n_writes != 1) {
		printf("FAIL well-formed request_btm made %d stock calls\n", n_writes);
		exit(1);
	}

	/* dhd_event_tee datagrams (frame-rx): one wifi.iface event for a well-formed action frame, none otherwise */
	{
		static const uint8_t dpp[] = { 0x04, 0x09, 0x50, 0x6f, 0x9a, 0x1a, 0x01, 0x0d }, rm[] = { 0x05, 0x01, 0x01 };

		/* a DPP frame on an AP: wifi.sta action (map-agent's DPP path) and wifi.iface frame-rx */
		tee_case("tee: event 75 on wl1, well formed", 75, "wl1", dpp, sizeof(dpp), -1, 2);
		tee_case("tee: virtual BSS wl1.1", 75, "wl1.1", dpp, sizeof(dpp), -1, 2);
		tee_case("tee: radio measurement left to beacon_report", 75, "wl1", rm, sizeof(rm), -1, 0);
		tee_case("tee: other event type", 137, "wl1", dpp, sizeof(dpp), -1, 0);
		tee_case("tee: unknown interface", 75, "wl9", dpp, sizeof(dpp), -1, 0);
		tee_case("tee: ifname with no NUL in 16 bytes", 75, "wl1_2xxxxxxxxxxxxxxx", dpp, sizeof(dpp), -1, 0);
		tee_case("tee: datalen past the datagram", 75, "wl1", dpp, sizeof(dpp), 300, 0);
		tee_case("tee: datalen below the rx header", 75, "wl1", dpp, sizeof(dpp), 10, 0);
		tee_case("tee: datalen huge (wraps when added)", 75, "wl1", dpp, sizeof(dpp), 0x7fffffff, 0);
		tee_case("tee: rx header only", 75, "wl1", dpp, 0, -1, 0);
		{
			static const uint8_t areq[] = { 0x04, 0x09, 0x50, 0x6f, 0x9a, 0x1a, 0x01, 0x00, 0x02, 0x10 },
				gas[] = { 0x04, 0x0d, 0x07, 0, 0, 0x80, 0, 0, 0x6c, 0x08, 0x7f, 0xdd, 0x05, 0x50, 0x6f, 0x9a,
					  0x1a, 0x01, 0x02, 0x00, 0xab, 0xcd },
				gas_cut[] = { 0x04, 0x0b, 0x07, 0, 0, 0, 0, 0x6c, 0x08, 0x7f, 0xdd, 0x05, 0x50, 0x6f },
				wnm[] = { 0x0a, 0x1a, 0x01 };

			tee_case("tee: DPP Auth Request to the bSTA (wlc1)", 75, "wlc1", areq, sizeof(areq), -1, 1);
			tee_case("tee: DPP Auth Request on wl1 after the bSTA's broadcast send: bSTA only", 75, "wl1", areq,
				 sizeof(areq), -1, 1);
			tee_case("tee: DPP Auth Request on wl0 (other radio): AP", 75, "wl0", areq, sizeof(areq), -1, 2);
			tee_case("tee: DPP GAS Comeback Response to the bSTA", 75, "wlc1", gas, sizeof(gas), -1, 1);
			tee_case("tee: GAS cut inside the advertisement protocol: frame-rx only", 75, "wl1", gas_cut,
				 sizeof(gas_cut), -1, 1);
			tee_case("tee: non-DPP action to the bSTA: nothing", 75, "wlc1", wnm, sizeof(wnm), -1, 0);
			tee_case("tee: DPP header cut at 5 bytes to the bSTA: nothing", 75, "wlc1", areq, 5, -1, 0);
		}
		dpp_phase4_cases();
		{	/* r2-tunneled: event 75 frames map-agent tunnels -> frame-rx and a wifi.iface action */
			static const uint8_t btmq[] = { 0x0a, 0x06, 0x01, 0x00 },
				wnmn[] = { 0x0a, 0x1a, 0x02, 0xdd, 0x05, 0x50, 0x6f, 0x9a, 0x16, 0x01 },
				anqp[] = { 0x04, 0x0a, 0x06, 0x6c, 0x02, 0x00, 0x00, 0x06, 0x00, 0x01, 0x01, 0x02, 0x00, 0x05 },
				anqp_cut[] = { 0x04, 0x0a, 0x06, 0x6c, 0x02, 0x00, 0x00, 0x06 },
				gas_vendor[] = { 0x04, 0x0a, 0x06, 0x6c, 0x02, 0x00, 0xdd, 0x00, 0x00 },
				btmq3[] = { 0x0a, 0x06, 0x01 };
			static uint8_t big[1500];

			tun_case("tee: BTM Query on wl1: frame-rx and action", btmq, sizeof(btmq), "tch-5", 2);
			tun_case("tee: WNM Notification Request: frame-rx and action", wnmn, sizeof(wnmn), "tch-5", 2);
			tun_case("tee: ANQP GAS Initial Request: frame-rx and action", anqp, sizeof(anqp), "tch-5", 2);
			tun_case("tee: ANQP request cut before the query length: frame-rx only", anqp_cut, sizeof(anqp_cut),
				 "tch-5", 1);
			tun_case("tee: GAS Initial Request, vendor advertisement protocol: frame-rx only", gas_vendor,
				 sizeof(gas_vendor), "tch-5", 1);
			tun_case("tee: BTM Query of 3 bytes: frame-rx only", btmq3, sizeof(btmq3), "tch-5", 1);
			tun_case("tee: BTM Query, no wireless.ssid reply: frame-rx only", btmq, sizeof(btmq), NULL, 1);
			memcpy(big, btmq, sizeof(btmq));
			tun_case("tee: BTM Query of 1400 bytes (over TUN_MAX): frame-rx only", big, 1400, "tch-5", 1);
			tun_case("tee: BTM Query of 1376 bytes (TUN_MAX): frame-rx and action", big, 1376, "tch-5", 2);
		}
		{	/* the token bucket: a burst of 3 at 10/s gives 3, then none until refilled */
			struct rlim r = { 10, 3, 0, 0 };
			int got = rl_take(&r) + rl_take(&r) + rl_take(&r) + rl_take(&r);
			struct rlim off = { 0, 3, 0, 0 };

			if (got != 3 || rl_take(&off)) {
				printf("FAIL rl_take: %d of 4 from a burst of 3, or a rate-0 bucket gave one\n", got);
				exit(1);
			}
			printf("ok rl_take burst and rate 0\n");
		}
		{	/* probe requests (event 137): one per STA per interval; group SA, bad RSSI, non-probe FC: none */
			static uint8_t d[2][256];
			static const struct { const char *what; int32_t rssi; uint8_t sa, fc; const char *ifn; int want; } pc[] = {
				{ "tee: probe request on wl1, RSSI -61", -61, 1, 0x40, "wl1", 1 },
				{ "tee: probe request with RSSI 0 (unknown)", 0, 1, 0x40, "wl1", 0 },
				{ "tee: probe request with RSSI -200", -200, 1, 0x40, "wl1", 0 },
				{ "tee: event 137 that isn't a probe request", -61, 1, 0x80, "wl1", 0 },
				{ "tee: probe request on an unknown interface", -61, 1, 0x40, "wl9", 0 },
			};

			for (size_t i = 0; i < sizeof(pc) / sizeof(pc[0]); i++) {
				put(16, d[0], mk_probe(d[0], pc[i].ifn, pc[i].rssi, pc[i].sa, pc[i].fc));
				n_events = 0;
				replay(pc[i].what);
				if (n_events != pc[i].want) {
					printf("FAIL %s: %d events, want %d\n", pc[i].what, n_events, pc[i].want);
					exit(1);
				}
			}
			put(16, d[0], mk_probe(d[0], "wl1", -61, 1, 0x40));
			put(16, d[1], mk_probe(d[1], "wl1", -60, 1, 0x40));
			put(16, d[1], mk_probe(d[1], "wl1", -60, 2, 0x40));
			n_events = 0;
			replay("tee: two probes of one STA within the interval and one of another STA");
			if (n_events != 2) {
				printf("FAIL per-STA probe limit: %d events, want 2\n", n_events);
				exit(1);
			}
			{
				size_t n = mk_probe(d[0], "wl1", -61, 1, 0x40);

				d[0][24 + 48 + 16 + 10] = 0x03;	/* group SA */
				put(16, d[0], n);
				n_events = 0;
				replay("tee: probe request from a group address");
				if (n_events) {
					printf("FAIL group-address probe request sent %d events\n", n_events);
					exit(1);
				}
			}
		}
		put(16, dpp, sizeof(dpp));	/* shorter than the headers */
		n_events = 0;
		replay("tee: truncated datagram");
		if (n_events) {
			printf("FAIL truncated tee datagram sent %d events\n", n_events);
			exit(1);
		}
	}
	/* wlctl text parsers (op 17): the formats run.py's stub prints, and broken variants */
	{
		static const char *const t[] = {
			"version=1, move status=4\nAP Target Chanspec 100/80 (0xe06a)\n", "move status=", "move status=99",
			"version: 1, num_sub_status: 2\n@0: state: IDLE, time elapsed: 300ms, chanspec: 149/80 (0xE09B), "
			"chanspec last cleared: 36/160 (0xE832), sub type: 0x00\n@1: state: PRE-ISM Channel Availability "
			"Check(CAC), time elapsed: 19050ms, chanspec: 100/80 (0xE06A), chanspec last cleared: none, sub type: 0x00\n",
			"version: 1, num_sub_status: 3\n@0: state: IDLE, time elapsed: 300ms, chanspec: none",
			"Channel 52\tA Band, RADAR Sensitive, Passive, Temporarily Out of Service for 31 minutes \n",
			"Channel 52\tA Band, RADAR Sensitive, Temporarily Out of Service for ", "version: 3 \nchanspec tx knoise idle\n"
			"0xe03a\t3\t-86\t77\n0xe03a\t3", "100/160", "177/80", "36u", "",
			"Stats during last scan:\n chanspec: 0xd024 crsglitch cnt: 0 bad plcp: 0 noise: -86\n\t cca_txdur: 0\n"
			" chanspec: 0xd0ff crsglitch cnt: 1 noise: -1\n chanspec: 0xe03a noise: -80\n chanspec: 0x noise: -9\n"
			" chanspec: 0x1001 noise: -300\n chanspec: 0x1001 noise: -70x\n chanspec: 0xfffff1001 noise: -70\n",
			/* off-channel busy percentage (8 Nov): a cca line without its row, out of range, a sum over 100,
			 * trailing text, a repeated channel whose second row has no cca line, a cut line */
			"\t cca_txdur: 1 cca_inbss: 0 cca_obss:0 cca_nocat: 0 cca_nopkt: 0\n"
			" chanspec: 0xd068 crsglitch cnt: 3 bad plcp: 12 noise: -90\n\t cca_txdur: 0 cca_inbss: 0 cca_obss:7 "
			"cca_nocat: 3 cca_nopkt: 2 \n chanspec: 0xd064 crsglitch cnt: 0 bad plcp: 0 noise: -93\n\t cca_txdur: 101 "
			"cca_inbss: 0 cca_obss:0 cca_nocat: 0 cca_nopkt: 0\n chanspec: 0xd024 noise: -86\n\t cca_txdur: 60 "
			"cca_inbss: 30 cca_obss:20 cca_nocat: 0 cca_nopkt: 0\n chanspec: 0xd028 noise: -92\n\t cca_txdur: 1 "
			"cca_inbss: 1 cca_obss:1 cca_nocat: 1 cca_nopkt: 1 x\n chanspec: 0xd068 noise: -88\n"
			" chanspec: 0xd02c noise: -91\n\t cca_txdur: 0 cca_inbss: -1 cca_obss:0 cca_nocat: 0 cca_nopkt: 0\n"
			" chanspec: 0xd030 noise: -91\n\t cca_txdur: 0 cca_inbss: 0 cca_obss:",
			"ap attribute assoc disallowed : 2\n", "ap attribute assoc disallowed : ", "assoc disallowed : 999",
			"assoc disallowed : -1", "assoc disallowed : 2x", "wl: Unsupported\n" };

		for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
			put(17, t[i], strlen(t[i]));
			replay("wlctl text");
		}
	}
	/* capability file and revinfo text (op 22): run.py's file, more selectors than CAP_MAX, long lines, no
	 * newline at the end, NUL-free junk, revinfo variants */
	{
		static const char *const t[] = {
			"wl1 bbss_akms 000fac02 000fac06\nwl1 fbss_akms 000FAC02 000fac06 000fac08 00fac08 000fac0g\n"
			"wl1 ciphers 000fac04 000fac02\nwl9 fbss_akms 000fac12\nwl1\njunk line\n",
			"wl0 fbss_akms 000fac01 000fac02 000fac03 000fac04 000fac05 000fac06 000fac07 000fac08 000fac09 000fac0a",
			"wl0 bbss_akms", "wl0", " wl0 ciphers 000fac04", "wl0\tciphers\t000fac04\r\n",
			"wl0 fbss_akms 000fac0200000000000000000000000000000000000000000000000000000000000000000000000000000000"
			"0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
			"0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
			" 000fac08",
			"vendorid 0x14e4\ndeviceid 0x43c4\n", "vendorid 0x\n", "vendorid 0x1ffff\n", "vendorid zz\n",
			"vendorid 0", "vendorid " };

		for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
			put(22, t[i], strlen(t[i]));
			replay("caps/revinfo text");
		}
	}
	/* monitor_* (op 18..20): a stock get reply with oper_state, then the add; get against well-formed, wrong-typed and
	 * hostile measurement tables; del; bad arguments */
	{
		void *t0, *t1, *t2;

		for (int v = 0; v < 4; v++) {
			blob_buf_init(&b, 0);
			t0 = blobmsg_open_table(&b, "radio_5G");
			blobmsg_add_u32(&b, "oper_state", v == 3 ? 0 : 1);
			t1 = blobmsg_open_table(&b, "measurements");
			t2 = blobmsg_open_table(&b, "02:4c:41:42:03:01");
			if (v == 1)
				blobmsg_add_string(&b, "age", "x");
			else
				blobmsg_add_u32(&b, "age", 0);
			blobmsg_add_u32(&b, "rssi", v == 2 ? 5 : (uint32_t)-58);
			blobmsg_add_string(&b, "event", "completed");
			blobmsg_close_table(&b, t2);
			blobmsg_close_table(&b, t1);
			blobmsg_close_table(&b, t0);
			put_buf(0x80, &b);	/* get for monitor_add */
			put_buf(0x80, &b);	/* get for monitor_get */
			blob_buf_init(&a, 0);
			blobmsg_add_string(&a, "sta", "02:4C:41:42:03:01");
			put_buf(18, &a);
			put_buf(19, &a);
			put_buf(20, &a);
			put_buf(19, &a);
			replay("monitor add/get/del");
		}
		blob_buf_init(&b, 0);
		t0 = blobmsg_open_table(&b, "radio_5G");
		blobmsg_add_u32(&b, "oper_state", 1);
		blobmsg_close_table(&b, t0);
		for (int i = 0; i < 40; i++) {	/* more adds than MAX_MON: the oldest drops */
			char m[18];

			snprintf(m, sizeof(m), "02:4c:41:42:%02x:%02x", i / 256, i % 256);
			blob_buf_init(&a, 0);
			blobmsg_add_string(&a, "sta", m);
			put_buf(0x80, &b);
			put_buf(18, &a);
		}
		replay("monitor add x40");
		blob_buf_init(&a, 0);
		blobmsg_add_u32(&a, "sta", 1);
		put_buf(18, &a);
		put_buf(19, &a);
		put(20, "", 0);
		replay("monitor: wrong type, empty");
		blob_buf_free(&a);
	}
	/* sta_info (op 21): v8 with ratespecs, v4 short, wrong MAC, truncated, bad version, len beyond the reply */
	{
		uint8_t si[352];

		memset(si, 0, sizeof(si));
		si[0] = 8; si[2] = 352 & 0xff; si[3] = 352 >> 8;
		memcpy(si + 16, "\x02\x4c\x41\x42\x02\x01", 6);
		si[68] = 0x10; si[284] = 0x29; si[287] = 0x02;
		put(21, si, sizeof(si));
		put(21, si, 291);
		si[0] = 4; si[2] = 200;
		put(21, si, 200);
		si[16] = 0;
		put(21, si, 200);
		put(21, si, 75);
		si[0] = 9;
		put(21, si, 352);
		si[0] = 8; si[2] = 0xff; si[3] = 0xff;
		put(21, si, 100);
		replay("sta_info decode");
	}
	/* station tracking from the tee (ops 16 + queued wireless.ssid replies): (re)association elements found by the
	 * SSID element at 0, 4 or 10; one event per association; deauth/disassoc with reason and bssid */
	{
		static const uint8_t ies[] = { 0x00, 0x05, 't', 'c', 'h', '-', '5', 0x01, 0x02, 0x8c, 0x12,
					       0x30, 0x02, 0x01, 0x00, 0x7f, 0x03, 0x00, 0x00, 0x08 };
		uint8_t body[64];

		memcpy(body, "\x31\x04\x0a\x00", 4);
		memcpy(body + 4, ies, sizeof(ies));
		ev_case("tee: assoc request, fixed fields + elements", 8, 0, body, 4 + sizeof(ies), -1, "tch-5", 1);
		{	/* the same association as event 186 right after event 8: one event */
			uint8_t d[600];

			put_ssid("tch-5");
			put(16, d, mk_ev(d, 8, 0, "wl1", body, 4 + sizeof(ies), -1));
			put_ssid("tch-5");
			put(16, d, mk_ev(d, 186, 0, "wl1", body, 4 + sizeof(ies), -1));
			n_events = 0;
			replay("tee: event 8 then 186 of one association");
			if (n_events != 1) {
				printf("FAIL duplicate association: %d events\n", n_events);
				exit(1);
			}
		}
		memcpy(body, "\x31\x04\x0a\x00\x02\x4c\x41\x42\x00\x10", 10);
		memcpy(body + 10, ies, sizeof(ies));
		ev_case("tee: reassoc body (current AP) as event 186", 186, 0, body, 10 + sizeof(ies), -1, "tch-5", 1);
		ev_case("tee: elements only", 10, 0, ies, sizeof(ies), -1, "tch-5", 1);
		ev_case("tee: other SSID", 8, 0, ies, sizeof(ies), -1, "tch-24", 0);
		ev_case("tee: no wireless.ssid reply", 8, 0, ies, sizeof(ies), -1, NULL, 0);
		ev_case("tee: SSID element cut short", 8, 0, ies, 4, -1, "tch-5", 0);
		ev_case("tee: assoc datalen past the datagram", 8, 0, ies, sizeof(ies), 500, "tch-5", 0);
		ev_case("tee: empty assoc data", 8, 0, ies, 0, -1, "tch-5", 0);
		ev_case("tee: deauth indication", 6, 23, ies, 0, -1, "tch-5", 1);
		ev_case("tee: disassoc indication", 12, 8, ies, 0, -1, "tch-5", 1);
		ev_case("tee: deauth without a BSSID", 6, 23, ies, 0, -1, NULL, 0);
		{	/* event 156 (BTM Response body from the category octet): one btm-resp per AP, STA and token */
			static const struct { const char *what; uint8_t b[16]; size_t bl; int dlen, want; } bt[] = {
				{ "tee: BTM Response accept with target", { 10, 8, 0x41, 0, 0, 2, 0x4c, 0x41, 0x42, 0, 0x10 },
				  11, -1, 1 },
				{ "tee: BTM Response accept, target cut", { 10, 8, 0x42, 0, 0, 2, 0x4c }, 7, -1, 1 },
				{ "tee: BTM Response reject", { 10, 8, 0x43, 7, 0 }, 5, -1, 1 },
				{ "tee: BTM Response of 4 bytes", { 10, 8, 0x44, 0 }, 4, -1, 0 },
				{ "tee: BTM Request as event 156", { 10, 7, 0x45, 0, 0 }, 5, -1, 0 },
				{ "tee: BTM Response datalen past the datagram", { 10, 8, 0x46, 0, 0 }, 5, 400, 0 },
			};
			uint8_t d[200];
			size_t k;

			for (k = 0; k < sizeof(bt) / sizeof(bt[0]); k++) {
				put(16, d, mk_ev(d, 156, 0, "wl1", bt[k].b, bt[k].bl, bt[k].dlen));
				n_events = 0;
				replay(bt[k].what);
				if (n_events != bt[k].want) {
					printf("FAIL %s: %d events, want %d\n", bt[k].what, n_events, bt[k].want);
					exit(1);
				}
			}
			/* one response from both sources (tee first, then the stock report with its body; then the tee's
			 * copy of another token's stock report) and a new token: three events */
			put(16, d, mk_ev(d, 156, 0, "wl1", bt[2].b, bt[2].bl, -1));
			{
				static const uint8_t b50[] = { 10, 8, 0x50, 0, 0 }, b51[] = { 10, 8, 0x51, 0, 0 };
				struct blob_buf bb = { 0 };

				blob_buf_init(&bb, 0);
				blobmsg_add_string(&bb, "ap_name", "ap2");
				blobmsg_add_string(&bb, "macaddr", "02:4C:41:42:02:01");
				blobmsg_add_u32(&bb, "response_code", 7);
				blobmsg_add_string(&bb, "body", "0a08430700");
				put_buf(1, &bb);
				blob_buf_init(&bb, 0);
				blobmsg_add_string(&bb, "ap_name", "ap2");
				blobmsg_add_string(&bb, "macaddr", "02:4c:41:42:02:01");
				blobmsg_add_u32(&bb, "response_code", 0);
				blobmsg_add_string(&bb, "body", "0a08500000");
				put_buf(1, &bb);
				blob_buf_free(&bb);
				put(16, d, mk_ev(d, 156, 0, "wl1", b50, sizeof(b50), -1));
				put(16, d, mk_ev(d, 156, 0, "wl1", b51, sizeof(b51), -1));
			}
			n_events = 0;
			replay("tee: BTM Response from the tee and btm_report: once each");
			if (n_events != 3) {
				printf("FAIL BTM Response de-duplication: %d events, want 3\n", n_events);
				exit(1);
			}
		}
		{	/* r2-tunneled: event 186 as a whole frame (24-byte header first; disassembly), prune -> assoc-failure */
			uint8_t fr[96];

			memset(fr, 0, 24);
			memcpy(fr + 10, "\x02\x4c\x41\x42\x02\x01", 6);
			memcpy(fr + 24, "\x31\x04\x0a\x00", 4);
			memcpy(fr + 28, ies, sizeof(ies));
			ev_case("tee: whole association request as event 186", 186, 0, fr, 28 + sizeof(ies), -1, "tch-5", 1);
			fr[0] = 0x20;
			memcpy(fr + 28, "\x02\x4c\x41\x42\x00\x10", 6);
			memcpy(fr + 34, ies, sizeof(ies));
			ev_case("tee: whole reassociation request as event 186", 186, 0, fr, 34 + sizeof(ies), -1, "tch-5", 1);
			fr[0] = 0x40;
			ev_case("tee: event 186 with a probe-request FC: nothing", 186, 0, fr, 34 + sizeof(ies), -1, "tch-5", 0);
			fr[0] = 0x20;
			ev_case("tee: whole reassociation cut inside the header", 186, 0, fr, 20, -1, "tch-5", 0);
			ev_case("tee: prune on an AP (privacy mismatch) -> assoc-failure", 23, 1, ies, 0, -1, NULL, 1);
			ev_case("tee: prune, MAC deny", 23, 3, ies, 0, -1, NULL, 1);
		}
		{	/* 27 Oct: once wl1's radio posted a 186 (first record of each), its 8/10 are held: a 186 of the same
			 * STA replaces the held one, op 28 (the hold timer) or a deauth of the STA sends it, a full table
			 * sends the oldest; a duplicate 186 stays dropped. Peers 02:..:02:<n> */
			static const struct { const char *what; int seq[12][2]; int want; } hc[] = {
				{ "tee: held 10 replaced by the whole reassociation (186), duplicate 186 dropped",
				  { { 186, 1 }, { 10, 2 }, { 1186, 2 }, { 1186, 2 }, { 28, 0 } }, 2 },
				{ "tee: held 8 sent when the hold ends", { { 186, 1 }, { 8, 2 }, { 28, 0 } }, 2 },
				{ "tee: held 8 still held without the timer", { { 186, 1 }, { 8, 2 } }, 1 },
				{ "tee: second indication of a held association", { { 186, 1 }, { 8, 2 }, { 10, 2 }, { 28, 0 } },
				  2 },
				{ "tee: held 8 sent before a deauth of its STA", { { 186, 1 }, { 8, 2 }, { 6, 2 } }, 3 },
				{ "tee: 8 then 186 on a radio without an earlier 186: one event", { { 8, 2 }, { 186, 2 },
				  { 28, 0 } }, 1 },
				{ "tee: held table full: the oldest goes out", { { 186, 1 }, { 8, 2 }, { 8, 3 }, { 8, 4 },
				  { 8, 5 }, { 8, 6 }, { 8, 7 }, { 8, 8 }, { 8, 9 }, { 8, 10 } }, 2 },
				{ "tee: held table full, then the timers", { { 186, 1 }, { 8, 2 }, { 8, 3 }, { 8, 4 }, { 8, 5 },
				  { 8, 6 }, { 8, 7 }, { 8, 8 }, { 8, 9 }, { 8, 10 }, { 28, 0 } }, 10 },
			};
			uint8_t fr[96], d[600];

			memset(fr, 0, 24);
			fr[0] = 0x20;
			memcpy(fr + 10, "\x02\x4c\x41\x42\x02\x02", 6);
			memcpy(fr + 24, "\x11\x11\x0a\x00\x02\x4c\x41\x42\x00\x21", 10);
			memcpy(fr + 34, ies, sizeof(ies));
			memcpy(body, "\x31\x04\x0a\x00", 4);
			memcpy(body + 4, ies, sizeof(ies));
			for (size_t c = 0; c < sizeof(hc) / sizeof(hc[0]); c++) {
				for (int k = 0; k < 12 && hc[c].seq[k][0]; k++) {
					int ev = hc[c].seq[k][0];
					size_t n;

					if (ev == 28) {
						put(28, "", 0);
						continue;
					}
					put_ssid("tch-5");	/* one stock reply per op */
					if (ev == 1186)		/* the whole reassociation */
						n = mk_ev(d, 186, 0, "wl1", fr, 34 + sizeof(ies), -1);
					else if (ev == 10)
						n = mk_ev(d, 10, 0, "wl1", ies, sizeof(ies), -1);
					else if (ev == 6)
						n = mk_ev(d, 6, 3, "wl1", ies, 0, -1);
					else
						n = mk_ev(d, (uint32_t)ev, 0, "wl1", body, 4 + sizeof(ies), -1);
					d[24 + 24 + 5] = (uint8_t)hc[c].seq[k][1];
					put(16, d, n);
				}
				n_events = 0;
				replay(hc[c].what);
				if (n_events != hc[c].want) {
					printf("FAIL %s: %d events, want %d\n", hc[c].what, n_events, hc[c].want);
					exit(1);
				}
			}
		}
		{	/* wlctl ssid / bssid text (op 17 parses it too) */
			static const struct { const char *t; int ok; } st[] = {
				{ "Current SSID: \"tch-wpa3-5\"\n", 1 }, { "Current SSID: \"\"\n", 0 },
				{ "Current SSID: \"Gu\\x01est\"\n", 0 }, { "Current SSID: \"a\"b\"\n", 0 },
				{ "Current SSID: \"tch", 0 }, { "SSID: \"tch\"", 0 },
				{ "Current SSID: \"0123456789abcdef0123456789abcdef0\"", 0 },
			};
			static const struct { const char *t; int ok; } bt[] = {
				{ "02:4C:41:42:00:2E\n", 1 }, { "00:00:00:00:00:00\n", 0 }, { "02:4c:41:42:00\n", 0 },
				{ "02:4c:41:42:00:2e x\n", 0 }, { "wl: Unsupported\n", 0 },
			};
			char ss[33], bs[18];

			for (size_t k = 0; k < sizeof(st) / sizeof(st[0]); k++) {
				if ((parse_cur_ssid(st[k].t, ss, sizeof(ss)) == 0) != st[k].ok) {
					printf("FAIL wlctl ssid text %zu\n", k);
					exit(1);
				}
				put(17, st[k].t, strlen(st[k].t));
			}
			for (size_t k = 0; k < sizeof(bt) / sizeof(bt[0]); k++) {
				if ((parse_bssid_txt(bt[k].t, bs) == 0) != bt[k].ok || (bt[k].ok && strcmp(bs, "02:4c:41:42:00:2e"))) {
					printf("FAIL wlctl bssid text %zu\n", k);
					exit(1);
				}
				put(17, bt[k].t, strlen(bt[k].t));
			}
			replay("wlctl ssid and bssid text");
		}
	}
	/* btm_report response_code: int32 (the stock type) and decimal strings give one btm-resp; junk none */
	{
		static const char *const sv[] = { "3", "x", "", "300", "-1" };
		static const int want[] = { 1, 0, 0, 0, 0 };

		blob_buf_init(&b, 0);
		blobmsg_add_string(&b, "ap_name", "ap2");
		blobmsg_add_string(&b, "macaddr", "02:4c:41:42:02:01");
		blobmsg_add_u32(&b, "response_code", 0);
		blobmsg_add_string(&b, "target_mac", "02:4c:41:42:00:10");
		put_buf(1, &b);
		n_events = 0;
		replay("btm_report, int32 response_code");
		if (n_events != 1) {
			printf("FAIL btm_report int32: %d events\n", n_events);
			exit(1);
		}
		for (int i = 0; i < 5; i++) {
			blob_buf_init(&b, 0);
			blobmsg_add_string(&b, "ap_name", "ap2");
			blobmsg_add_string(&b, "macaddr", "02:4c:41:42:02:01");
			blobmsg_add_string(&b, "response_code", sv[i]);
			put_buf(1, &b);
			n_events = 0;
			replay("btm_report, string response_code");
			if (n_events != want[i]) {
				printf("FAIL btm_report \"%s\": %d events\n", sv[i], n_events);
				exit(1);
			}
		}
	}
	/* block_sta (op 6) with a queued acl get reply: a MAC already on the user's deny_list is listed, never sent; a
	 * new one is denied; an unblock of a MAC not on the shim's list sends nothing; a negative validity is refused */
	{
		static const char *const lists[][2] = { { "02:4c:41:42:02:09 aa:bb:cc:dd:ee:ff", "" },
							{ "", "02:4C:41:42:02:09" }, { "", "02:4c:41:42:02:090" } };
		static const int want[] = { 0, 0, 1 };

		for (int i = 0; i < 3; i++) {
			blob_buf_init(&b, 0);
			t = blobmsg_open_table(&b, "ap2");
			blobmsg_add_string(&b, "mode", "unlock");
			blobmsg_add_string(&b, "deny_list", lists[i][0]);
			blobmsg_add_string(&b, "dynamic_deny_list", lists[i][1]);
			blobmsg_close_table(&b, t);
			put_buf(0x80, &b);
			blob_buf_init(&a, 0);
			blobmsg_add_string(&a, "client", "02:4c:41:42:02:09");
			blobmsg_add_u32(&a, "block", 1);
			put_buf(6, &a);
			n_writes = 0;
			replay("block_sta against the stock lists");
			if (n_writes != want[i] || aps[2].nblocked != 1 || aps[2].blocked[0].owned != want[i]) {
				printf("FAIL block_sta list %d: %d writes, %d entries\n", i, n_writes, aps[2].nblocked);
				exit(1);
			}
		}
		blob_buf_init(&a, 0);
		blobmsg_add_string(&a, "client", "02:4c:41:42:02:0b");
		blobmsg_add_u32(&a, "block", 0);
		put_buf(6, &a);
		blob_buf_init(&a, 0);
		blobmsg_add_string(&a, "client", "02:4c:41:42:02:0b");
		blobmsg_add_u32(&a, "validity", (uint32_t)-5);
		put_buf(6, &a);
		n_writes = 0;
		replay("block_sta: unblock unknown, negative validity");
		if (n_writes || aps[2].nblocked) {
			printf("FAIL block_sta unknown/negative: %d writes\n", n_writes);
			exit(1);
		}
		blob_buf_init(&a, 0);
		blobmsg_add_string(&a, "client", "02:4c:41:42:02:0c");
		blobmsg_add_u32(&a, "block", 1);
		blobmsg_add_u32(&a, "validity", 30);
		put_buf(6, &a);
		put_buf(8, &a);
		blob_buf_init(&a, 0);
		blobmsg_add_string(&a, "client", "02:4c:41:42:02:0c");
		blobmsg_add_u32(&a, "block", 0);
		put_buf(6, &a);
		n_writes = 0;
		replay("block_sta: timed block then unblock (no acl get reply: owned)");
		if (n_writes != 2 || aps[2].nblocked) {
			printf("FAIL timed block/unblock: %d writes, %d entries\n", n_writes, aps[2].nblocked);
			exit(1);
		}
	}
	/* list_ie text, dpp_kind, the bSTA DPP methods and the vendor IE methods (wlctl never runs here) */
	{
		static const char *const txts[] = {
			"\nIE index = 0\n-----------------\nPkt Flg = 0xf\nLength  = 4\nOUI     = 50:6f:9a\nData:\n1e \n",
			"OUI     = 50:6f:9a\nData:\n", "OUI = 50:6f:9", "OUIOUIOUI 50:6f:9a Data", "Data 1e OUI 50:6f:9a",
			"OUI     = 50:6F:9A\nData:\n" "1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e"
			" 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e"
			" 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e 1e\n", "" };
		struct blob_buf a = { 0 };

		for (size_t i = 0; i < sizeof(txts) / sizeof(txts[0]); i++)
			put(23, txts[i], strlen(txts[i]));
		replay("list_ie text and dpp_kind");
		if (!vie_listed(txts[0], &(struct vie){ "50:6f:9a", "1e" }) || vie_listed(txts[1], &(struct vie){ "50:6f:9a", "1e" }) ||
		    vie_listed(txts[0], &(struct vie){ "50:6f:9a", "1f" })) {
			printf("FAIL vie_listed\n");
			exit(1);
		}
		blob_buf_init(&a, 0);
		blobmsg_add_string(&a, "dst", "ff:ff:ff:ff:ff:ff");
		blobmsg_add_u32(&a, "freq", 5180);
		blobmsg_add_u32(&a, "wait", 2000);
		blobmsg_add_string(&a, "frame", "0409506f9a1a010d");
		put_buf(24, &a);
		blob_buf_init(&a, 0);
		blobmsg_add_u32(&a, "freq", 5300);
		put_buf(25, &a);
		blob_buf_init(&a, 0);
		blobmsg_add_u32(&a, "mgmt", 3);
		blobmsg_add_string(&a, "oui", "50:6f:9a");
		blobmsg_add_string(&a, "data", "1e");
		put_buf(26, &a);
		blob_buf_init(&a, 0);
		blobmsg_add_string(&a, "oui", "5:06f:9a:");
		put_buf(26, &a);
		put(24, "", 0);
		put(25, "", 0);
		put(26, "", 0);
		n_events = 0;
		replay("bSTA DPP and vendor IE methods (no wlctl, no stock replies)");
		if (aps[2].nvie || n_events) {
			printf("FAIL vendor IE held without wlctl: %d, events %d\n", aps[2].nvie, n_events);
			exit(1);
		}
		blob_buf_free(&a);
	}
	{	/* r3-service-prio: set_qos_map/send_qos_map_conf (op 27) */
		static const int map[] = { 46, 6, 0, 7, 8, 15, 16, 23, 24, 31, 32, 39, 40, 47, 48, 55, 56, 63 };
		struct blob_buf q = { 0 };
		void *arr;

		blob_buf_init(&q, 0);	/* a DSCP map (46 -> UP 6), then the STA argument send_qos_map_conf reads */
		arr = blobmsg_open_array(&q, "set");
		for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); i++)
			blobmsg_add_u32(&q, NULL, (uint32_t)map[i]);
		blobmsg_close_array(&q, arr);
		blobmsg_add_string(&q, "sta", "02:4c:41:42:02:01");
		put_buf(27, &q);
		replay("set_qos_map: a DSCP map (pending: no netdev), send_qos_map_conf (no stock reply)");
		if (aps[2].qmlen != 18 || aps[2].qm_set || aps[2].qm[0] != 46) {
			printf("FAIL set_qos_map: qmlen %d set %d\n", aps[2].qmlen, aps[2].qm_set);
			exit(1);
		}
		blob_buf_init(&q, 0);	/* 60 octets, a string element, a nested table, a value over 255, a bad range */
		arr = blobmsg_open_array(&q, "set");
		for (int i = 0; i < 60; i++)
			blobmsg_add_u32(&q, NULL, 7);
		blobmsg_close_array(&q, arr);
		put_buf(27, &q);
		blob_buf_init(&q, 0);
		arr = blobmsg_open_array(&q, "set");
		blobmsg_add_string(&q, NULL, "46");
		blobmsg_close_array(&q, arr);
		put_buf(27, &q);
		blob_buf_init(&q, 0);
		arr = blobmsg_open_array(&q, "set");
		t = blobmsg_open_table(&q, NULL);
		blobmsg_add_u32(&q, "x", 1);
		blobmsg_close_table(&q, t);
		blobmsg_close_array(&q, arr);
		put_buf(27, &q);
		blob_buf_init(&q, 0);
		arr = blobmsg_open_array(&q, "set");
		for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); i++)
			blobmsg_add_u32(&q, NULL, i == 1 ? 256u : (i == 4 ? 16u : (uint32_t)map[i]));
		blobmsg_close_array(&q, arr);
		put_buf(27, &q);
		n = raw_attr(raw, BLOBMSG_TYPE_ARRAY, 3, "set", 3, "\xff\xff\xff\xff\x00", 5);	/* array with junk */
		put(27, raw, n);
		put(27, "", 0);
		replay("set_qos_map: refused bodies and malformed arrays");
		if (aps[2].qmlen != 0) {
			printf("FAIL set_qos_map stored a refused body: qmlen %d\n", aps[2].qmlen);
			exit(1);
		}
		blob_buf_free(&q);
	}
	/* well-formed station event still becomes a wifi.sta event */
	blob_buf_init(&b, 0);
	blobmsg_add_string(&b, "ap_name", "ap2");
	blobmsg_add_string(&b, "macaddr", "02:4c:41:42:02:01");
	blobmsg_add_string(&b, "state", "Associated");
	put_buf(0, &b);
	n_events = 0;
	replay("station event, well formed");
	if (n_events != 1) {
		printf("FAIL well-formed station event sent %d events\n", n_events);
		exit(1);
	}
	blob_buf_free(&b);
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	regressions();
	for (int i = 1; i < argc; i++) {
		FILE *f = fopen(argv[i], "rb");
		static uint8_t buf[1 << 16];
		size_t n;

		if (!f) {
			perror(argv[i]);
			return 2;
		}
		n = fread(buf, 1, sizeof(buf), f);
		fclose(f);
		run_one(buf, n);
		printf("ok %s\n", argv[i]);
	}
	printf("ALL PASS\n");
	return 0;
}
#endif
