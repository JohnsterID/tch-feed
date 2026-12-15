// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 JohnsterID
//
// wifimngr-tch: serves the subset of the IOPSYS wifimngr ubus API (wifi.radio.<radio>, wifi.ap.<ifname>,
// wifi.sta/wifi.iface events) that IOPSYS map-agent uses, on top of the stock Technicolor hostapd ubus API
// (wireless.*) of 20.3.c. Own code: it only matches the API that map-agent consumes; no wifimngr source is used.
//
// Skeleton (phase 2): the read-only methods, the steering writes (disconnect, block_sta with a runtime block list that
// never touches the user's ACL, request_btm), the station tracking events (assoc/reassoc with the request frame and
// deauth from the dongle event tee, btm-resp with a string status) and the
// beacon-report request (request_neighbor), scan/CAC, frames, the R2 metrics (monitor_add/del/get over the stock
// wireless.radio.monitor.station, radio diagnostics from chanim_stats, per-STA rates from sta_info) and the R2 tunneled
// messages and station reports (whole (re)association, BTM Query, WNM Notification and ANQP request frames,
// assoc-failure, probe-req, the disconnect reason; rate-limited) and R3 service prioritisation (set_qos_map ->
// dhd's per-BSS DSCP->UP table, QoS Map Configure frames with wl actframe; send_qos_map_conf) and DPP over Wi-Fi (the
// Proxy's frames, and the bSTA as Enrollee on a STA that shares its radio's address: replies taken from the radio's
// AP while an exchange is pending, its unicast frames sent from the AP bsscfg on channel 0) are implemented;
// every other write method is registered and answers UBUS_STATUS_NOT_SUPPORTED. On stock wireless.* it calls `get`, and for the writes only the methods the stock
// multiap_agent Lua helpers use (station deauth, acl deny/delete, send_bss_transition_request,
// send_beacon_report_request); plus the read-only `wlctl -i <if> txchain|rxchain` (optional, WIFIMNGR_TCH_WL= to
// disable).
// Field types follow map-agent's blobmsg policies: counters are INT64, streams INT8, the rest INT32/STRING.

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <libubox/blobmsg.h>
#include <libubox/uloop.h>
#include <libubus.h>

#define MAX_RADIOS 4
#define MAX_APS 16
#define MAX_BLOCKED 32
#define MAX_VIE 4		/* vendor IEs held per BSS (add_vendor_ie) */
#define VIE_HEX 128		/* at most 64 data bytes each (the DPP CCE has 1) */

#define MAX_SCAN_CH 64
#define MAX_WLBSS 64

/* a BSS from the shim's own `wlctl scanresults` (scan_ex): the stock wireless.radio.bsslist doesn't take them in */
struct wlbss {
	char bssid[18];
	char ssid[33];
	int channel, bandwidth, rssi;
	time_t ts;
};

/* channel load of a radio: percentages of the last sample and the noise in dBm (src 1 = chanim_stats, 2 = the stock
 * acs.channel_stats); util = the tx/inbss/obss/busy percentages are valid */
struct load {
	int ok, util, src, noise, tx, inbss, obss, busy;
};

/* a STA under unassociated-STA monitoring (monitor_add): MAC (lower case) and the monotonic second of the first add */
#define MAX_MON 32
struct mon {
	char mac[18];
	long long added_s;
};

struct radio {
	char name[16];		/* IOPSYS radio name: the primary interface, e.g. wl0 */
	char stock[24];		/* stock radio object key, e.g. radio_2G */
	char objname[40];
	struct ubus_object obj;
	/* scan_ex: directed scans through wlctl, one channel per request on a DFS home channel (firmware gate) */
	int scan_ch[MAX_SCAN_CH], scan_n, scan_i, scan_rejected, scan_collect, scan_multi;
	unsigned char scan_rej[MAX_SCAN_CH];	/* the request for scan_ch[i] was rejected */
	struct uloop_timeout scan_t;
	struct wlbss bss[MAX_WLBSS];
	int nbss;
	int scan_sent;			/* requests sent in this scan_ex */
	long long last_offscan_ms;	/* monotonic time of the last off-channel scan request (0: none) */
	/* start_cac: wlctl dfs_ap_move (background CAC on the 3+1 core, then the AP moves) */
	int cac_channel, cac_bw;
	long long cac_start_ms;
	long long s4_since_ms;		/* first read of mover status 4 in the current run of 4s (0: not in 4) */
	struct uloop_timeout cac_t;
	/* channel load: the last reading (kept 1 s) and the cumulative airtime counters (us) built from it */
	struct load ld;
	long long ld_ms, dg_ms;
	uint64_t dg_cca, dg_tx, dg_rx, dg_obss, dg_busy;
	/* monitor_add/del/get over the stock wireless.radio.monitor.station (one list per radio, as stock) */
	struct mon mon[MAX_MON];
	int nmon;
	/* vendor_id (wlctl revinfo), read once */
	char vendor[8];
	int vendor_tried;
	int ev186;		/* 1 once the tee brought event 186 (the whole request frame) from this radio (tee_assoc) */
};

struct ap {
	char ifname[16];	/* wl0, wl0_1, wl1_2 ... */
	char stock_ap[16];	/* ap0 ... (wireless.accesspoint key) */
	struct radio *radio;
	char objname[40];
	struct ubus_object obj;
	struct blk {		/* block_sta entries (association control); see "association control" below */
		char mac[18];
		long long expiry_ms;	/* now_ms() when the block ends by itself; 0 = never */
		int owned;		/* 1: this shim added the stock dynamic deny entry and deletes it on release */
	} blocked[MAX_BLOCKED];
	int nblocked;
	struct vie {		/* add_vendor_ie entries this shim holds on the BSS (re-added when they vanish) */
		char oui[9];	/* "50:6f:9a" */
		char data[VIE_HEX + 1];	/* lower-case hex */
	} vie[MAX_VIE];
	int nvie;
	unsigned char qm[58];	/* set_qos_map: the QoS Map Set body (qmlen 0 = none) */
	int qmlen, qm_ifindex, qm_set;	/* netdev ifindex when dhd's table was set; qm_set 1 = set on it */
	/* the running BSS's SSID and BSSID from the driver (run_ids), for a BSS another daemon runs with its own SSID */
	char run_ssid[33], run_bssid[18];
	long long run_ms;	/* now_ms() of the last read (0: never) */
	int run_ok, run_differs;	/* the read gave both; its SSID isn't the stock one */
	/* -A: the name map-agent gave this BSS ("wl1.1"), served as a second object, wifi.ap.<alias>; see "aliases" */
	char alias[16];
	char aobjname[40];
	struct ubus_object aobj;
	int aobj_on;
};

static struct ubus_context *srv;	/* serves wifi.* */
static struct ubus_context *cli;	/* calls wireless.* */
static struct radio radios[MAX_RADIOS];
static struct ap aps[MAX_APS];
static int nradios, naps;
static struct blob_buf out, req;
static const char *wl_tool = "/usr/bin/wlctl";
static const char *fc_tool = "/usr/bin/fcctl";
static int verbose;

/* ---------------------------------------------------------------- input validation */

/* libubus hands event data, method-call data and `get` reply data to the callbacks without checking the blobmsg
 * attributes inside, and blobmsg_parse checks only the top level. Check every attribute once at the boundary
 * (name terminated and inside the attribute, strings terminated, fixed-size integers, tables and arrays
 * recursively) so the readers below never leave the message. */
static int blobmsg_valid(const void *data, size_t len, bool names, int depth)
{
	const struct blob_attr *c;
	size_t rem = len;

	if (depth > 8)
		return 0;
	__blob_for_each_attr(c, data, rem) {
		size_t hl;

		if (!blobmsg_check_attr(c, names))
			return 0;
		if (blobmsg_type(c) != BLOBMSG_TYPE_TABLE && blobmsg_type(c) != BLOBMSG_TYPE_ARRAY)
			continue;
		/* blobmsg_check_attr does not bound a container's data: the padded name header can end past the
		 * attribute, and blobmsg_data_len() then wraps */
		hl = (size_t)((const char *)blobmsg_data(c) - (const char *)blob_data(c));
		if (hl > blob_len(c) ||
		    !blobmsg_valid(blobmsg_data(c), blob_len(c) - hl, blobmsg_type(c) == BLOBMSG_TYPE_TABLE, depth + 1))
			return 0;
	}
	return 1;
}

/* the data of an event, call or reply (a plain blob attribute holding named blobmsg attributes); NULL is valid */
static int msg_valid(const struct blob_attr *msg)
{
	return !msg || blobmsg_valid(blob_data(msg), blob_len(msg), true, 0);
}

/* ---------------------------------------------------------------- stock calls */

struct reply {
	struct blob_attr *msg;
};

static void reply_cb(struct ubus_request *r, int type, struct blob_attr *msg)
{
	struct reply *rp = r->priv;

	(void)type;
	free(rp->msg);
	rp->msg = msg && msg_valid(msg) ? blob_memdup(msg) : NULL;
}

/* Call <object> get [{name}] and return the reply (caller frees), NULL on error. Only `get` is ever called. */
static struct blob_attr *stock_get(const char *object, const char *name)
{
	struct reply rp = { 0 };
	uint32_t id;

	if (ubus_lookup_id(cli, object, &id))
		return NULL;
	blob_buf_init(&req, 0);
	if (name)
		blobmsg_add_string(&req, "name", name);
	if (ubus_invoke(cli, id, "get", req.head, reply_cb, &rp, 3000)) {
		free(rp.msg);
		return NULL;
	}
	return rp.msg;
}

/* Call a stock write method (<object> <method> with the prepared `req` buffer). Returns the ubus status. Only the
 * write methods the stock Lua helpers of multiap_agent also use are ever called (deauth, acl deny/delete,
 * send_bss_transition_request). */
static int stock_call(const char *object, const char *method)
{
	uint32_t id;
	int ret;

	if (ubus_lookup_id(cli, object, &id))
		return UBUS_STATUS_NOT_FOUND;
	ret = ubus_invoke(cli, id, method, req.head, NULL, NULL, 3000);
	if (verbose)
		fprintf(stderr, "wifimngr-tch: %s %s -> %d\n", object, method, ret);
	return ret;
}

static int valid_mac(const char *m)
{
	int i;

	if (!m || strlen(m) != 17)
		return 0;
	for (i = 0; i < 17; i++)
		if (i % 3 == 2 ? m[i] != ':' : !isxdigit((unsigned char)m[i]))
			return 0;
	return 1;
}

/* child table `key` of a reply (blob_attr from blob_memdup: top level is a blob, members are blobmsg) */
static struct blob_attr *tbl(struct blob_attr *t, const char *key, int top)
{
	struct blob_attr *c;
	size_t rem;

	if (!t)
		return NULL;
	if (top) {
		blob_for_each_attr(c, t, rem)
			if (!strcmp(blobmsg_name(c), key) && blobmsg_type(c) == BLOBMSG_TYPE_TABLE)
				return c;
		return NULL;
	}
	blobmsg_for_each_attr(c, t, rem)
		if (!strcmp(blobmsg_name(c), key) && blobmsg_type(c) == BLOBMSG_TYPE_TABLE)
			return c;
	return NULL;
}

static struct blob_attr *field(struct blob_attr *t, const char *key)
{
	struct blob_attr *c;
	size_t rem;

	if (!t)
		return NULL;
	blobmsg_for_each_attr(c, t, rem)
		if (!strcmp(blobmsg_name(c), key))
			return c;
	return NULL;
}

static const char *fstr(struct blob_attr *t, const char *key, const char *def)
{
	struct blob_attr *c = field(t, key);

	return c && blobmsg_type(c) == BLOBMSG_TYPE_STRING ? blobmsg_get_string(c) : def;
}

static long long fint(struct blob_attr *t, const char *key, long long def)
{
	struct blob_attr *c = field(t, key);

	if (!c)
		return def;
	switch (blobmsg_type(c)) {
	case BLOBMSG_TYPE_INT64: return (long long)blobmsg_get_u64(c);
	case BLOBMSG_TYPE_INT32: return (int32_t)blobmsg_get_u32(c);
	case BLOBMSG_TYPE_INT16: return (int16_t)blobmsg_get_u16(c);
	case BLOBMSG_TYPE_INT8: return blobmsg_get_u8(c);
	case BLOBMSG_TYPE_STRING: {
		char *e;
		long long v = strtoll(blobmsg_get_string(c), &e, 10);
		return e != blobmsg_get_string(c) ? v : def;
	}
	default: return def;
	}
}

/* ---------------------------------------------------------------- translation helpers */

static int width_mhz(const char *w)
{
	int v = atoi(w ? w : "");	/* "20MHz", "80MHz" ... ; "auto" -> 0 */

	return v == 20 || v == 40 || v == 80 || v == 160 ? v : 0;
}

/* Global operating class (IEEE 802.11 Annex E, table E-4) of the current channel. */
static int opclass_of(int band5, int ch, int bw, const char *ext)
{
	int upper = ext && !strcmp(ext, "upper");	/* secondary above (HT40+) */

	if (!band5) {
		if (bw == 40)
			return upper ? 83 : 84;
		return ch == 14 ? 82 : 81;
	}
	if (bw == 160)
		return 129;
	if (bw == 80)
		return 128;
	if (bw == 40) {
		int plus = ((ch / 4) % 2) == 1;	/* 36,44,52,60,100,... are HT40+ */
		if (ch <= 48) return plus ? 116 : 117;
		if (ch <= 64) return plus ? 119 : 120;
		if (ch <= 144) return plus ? 122 : 123;
		return plus ? 126 : 127;
	}
	if (ch <= 48) return 115;
	if (ch <= 64) return 118;
	if (ch <= 144) return 121;
	if (ch <= 161) return 124;
	return 125;
}

static int chan_freq(int ch)
{
	if (ch >= 1 && ch <= 13) return 2407 + 5 * ch;
	if (ch == 14) return 2484;
	return 5000 + 5 * ch;
}

/* read-only `wlctl -i <if> txchain|rxchain` -> number of chains (bits set); -1 if unavailable */
static int wl_chains(const char *ifname, const char *iovar)
{
	int fd[2], status, n = -1;
	char buf[64] = { 0 };
	ssize_t len;
	pid_t pid;

	if (!wl_tool || !*wl_tool || access(wl_tool, X_OK) || pipe(fd))
		return -1;
	pid = fork();
	if (pid == 0) {
		dup2(fd[1], 1);
		close(fd[0]);
		close(fd[1]);
		execl(wl_tool, wl_tool, "-i", ifname, iovar, (char *)NULL);
		_exit(127);
	}
	close(fd[1]);
	len = pid > 0 ? read(fd[0], buf, sizeof(buf) - 1) : -1;
	close(fd[0]);
	if (pid > 0)
		waitpid(pid, &status, 0);
	if (len > 0) {
		char *e;
		unsigned long v = strtoul(buf, &e, 0);
		if (e != buf && v && v < 256)
			for (n = 0; v; v >>= 1)
				n += v & 1;
	}
	return n;
}

/* run `wlctl -i <if> <args...>` (NULL-terminated), stdout+stderr into OUT (may be NULL); returns the exit status,
 * or -1 when wlctl can't run. Only for the scan and DFS iovars below. */
static int wl_cmd(const char *ifname, char *outbuf, size_t outlen, const char *const *args)
{
	const char *argv[16];
	int fd[2], status = -1, n = 0;
	size_t got = 0;
	pid_t pid;

	if (outbuf && outlen)
		outbuf[0] = 0;
	if (!wl_tool || !*wl_tool || access(wl_tool, X_OK) || pipe(fd))
		return -1;
	argv[n++] = wl_tool;
	argv[n++] = "-i";
	argv[n++] = ifname;
	for (int i = 0; args[i] && n < 15; i++)
		argv[n++] = args[i];
	argv[n] = NULL;
	pid = fork();
	if (pid == 0) {
		dup2(fd[1], 1);
		dup2(fd[1], 2);
		close(fd[0]);
		close(fd[1]);
		execv(wl_tool, (char *const *)argv);
		_exit(127);
	}
	close(fd[1]);
	if (pid > 0) {
		char sink[256];
		ssize_t len;

		while (1) {
			if (outbuf && got + 1 < outlen)
				len = read(fd[0], outbuf + got, outlen - 1 - got);
			else
				len = read(fd[0], sink, sizeof(sink));
			if (len <= 0)
				break;
			if (outbuf && got + 1 < outlen)
				got += (size_t)len;
		}
		if (outbuf && outlen)
			outbuf[got] = 0;
		waitpid(pid, &status, 0);
		status = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
	}
	close(fd[0]);
	return status;
}

/* `fcctl flush --if <netdev>`: a new DSCP->UP table reaches only flows learnt after it, and the Flow Cache keys bridged
 * flows without ports, so a LAN -> Wi-Fi stream on a new port keeps the old AC until its flow goes (O, DJA0231 27 Oct
 * 2026: all -> UP 1 left EF on AC3 until this flush) */
static void fc_flush(const char *ifname)
{
	const char *argv[] = { fc_tool, "flush", "--if", ifname, NULL };
	int status;
	pid_t pid;

	if (!fc_tool || !*fc_tool || access(fc_tool, X_OK))
		return;
	pid = fork();
	if (pid == 0) {
		int fd = open("/dev/null", O_WRONLY);

		if (fd >= 0) {
			dup2(fd, 1);
			dup2(fd, 2);
		}
		execv(fc_tool, (char *const *)argv);
		_exit(127);
	}
	if (pid > 0)
		waitpid(pid, &status, 0);
}

static const char *encryption_of(const char *mode)
{
	if (!mode || !strcmp(mode, "none")) return "NONE";
	if (!strcmp(mode, "wpa2-psk")) return "WPA2PSK";
	if (!strcmp(mode, "wpa-wpa2-psk")) return "WPAPSK+WPA2PSK";
	if (!strcmp(mode, "wpa2")) return "WPA2";
	if (!strcmp(mode, "wpa-wpa2")) return "WPA+WPA2";
	if (!strcmp(mode, "wpa3-psk")) return "WPA3PSK";
	if (!strcmp(mode, "wpa2-wpa3-psk")) return "WPA2PSK+WPA3PSK";
	if (!strcmp(mode, "wep")) return "WEP";
	return "UNKNOWN";
}

static int sta_is_associated(struct blob_attr *s)
{
	const char *st = fstr(s, "state", "");

	return strstr(st, "Associated") != NULL;
}

static struct radio *radio_of_obj(struct ubus_object *o)
{
	for (int i = 0; i < nradios; i++)
		if (&radios[i].obj == o)
			return &radios[i];
	return NULL;
}

static struct ap *ap_of_obj(struct ubus_object *o)
{
	for (int i = 0; i < naps; i++)
		if (&aps[i].obj == o || (aps[i].aobj_on && &aps[i].aobj == o))
			return &aps[i];
	return NULL;
}

/* the name events carry for the BSS P: map-agent's own name for it while an alias is served (-A), else the Homeware
 * name (station connected/disconnected excepted: send_sta_event_r). Stock wireless.* lookups, wl calls and the
 * state files always use p->ifname. */
static const char *ev_name(const struct ap *p)
{
	return p->aobj_on ? p->alias : p->ifname;
}

/* the same for a Homeware BSS name (an AP this shim serves, else the name unchanged) */
static const char *ev_name_of(const char *ifname)
{
	for (int i = 0; i < naps; i++)
		if (!strcmp(aps[i].ifname, ifname))
			return ev_name(&aps[i]);
	return ifname;
}

static struct ap *ap_of_stock(const char *stock_ap)
{
	for (int i = 0; i < naps; i++)
		if (!strcmp(aps[i].stock_ap, stock_ap))
			return &aps[i];
	return NULL;
}

/* primary BSS MAC of a radio (wireless.ssid <name>.mac_address) */
static void radio_mac(struct radio *r, char *mac, size_t len)
{
	struct blob_attr *s = stock_get("wireless.ssid", r->name);
	struct blob_attr *t = tbl(s, r->name, 1);

	snprintf(mac, len, "%s", fstr(t, "mac_address", fstr(t, "bssid", "")));
	free(s);
}

/* ------------------------------------------------- DFS mover, DFS channel state and channel load from wlctl
 * Read-only iovars only (`dfs_ap_move` get, `dfs_status_all`, `chan_info <ch>`, `chanim_stats`). The text formats
 * and where each is recorded (O = seen on a DJA0231, I = inferred):
 *   dfs_ap_move    "version=1, move status=N" then "AP Target Chanspec 100/80 (0xe06a)" (O, 17 Oct). N: -1 idle,
 *                  0 radar free, 1 radar found, 2 radar scan in progress, 3 aborted, 4 RSDB mode switch in progress
 *                  for scan (stock wl usage text). Status 4 waits for a mode-switch callback that can never come
 *                  (disassembly); `-1`/`-2` do nothing there.
 *   dfs_status_all "version: 1, num_sub_status: 2" then one "@i: state: S, time elapsed: Nms, chanspec: CS (0x..),
 *                  chanspec last cleared: CS (0x..), sub type: 0xNN" line per core (layout O in the 8 Oct capture,
 *                  clm160 step 6; that the block is `dfs_status_all`'s output is I). Parsed strictly: any other
 *                  layout is ignored and logged once.
 *   chan_info <ch> "Channel 52<TAB>A Band, RADAR Sensitive, Passive, Temporarily Out of Service for 31 minutes"
 *                  (O, 8 Oct). A cleared DFS channel is "RADAR Sensitive" without "Passive" (I, as IOPSYS libwifi
 *                  reads it).
 *   chanim_stats   "version: 3", a header row (chanspec tx inbss obss ... knoise idle timestamp) and one row for the
 *                  current chanspec (O, MR22.1 soak captures). Columns are found by their header names. */
#define MOVER_UNKNOWN (-9)
static int cac_gap_ms = 60000;		/* least time from the last off-channel scan to a CAC */
static int cac_stall_ms = 90000;	/* status 4 (or no move) this long ends a CAC with success 0 */
static int restart_min_ms = 600000;	/* least time between two radio restarts */
static const char *restart_cmd;		/* -R PATH: run "PATH restart" when the mover is stalled (off by default) */
static long long last_restart_ms;
static int dsa_bad_logged;

static long long now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* log lines that matter (refusals, CAC start/end, stalls, restarts) go out always; procd sends stderr to syslog */
static void logm(const char *fmt, ...)
{
	va_list ap;

	fputs("wifimngr-tch: ", stderr);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
}

static const char *mover_text(int st)
{
	switch (st) {
	case -1: return "idle";
	case 0: return "radar free";
	case 1: return "radar found";
	case 2: return "radar scan in progress";
	case 3: return "radar scan aborted";
	case 4: return "RSDB mode switch in progress for scan";
	default: return "unreadable";
	}
}

/* the next line of TEXT at *P into LINE (cut to N-1 bytes); 0 at the end */
static int next_line(const char **p, char *line, size_t n)
{
	const char *s = *p, *e;
	size_t l;

	if (!s || !*s)
		return 0;
	e = strchr(s, '\n');
	l = e ? (size_t)(e - s) : strlen(s);
	*p = e ? e + 1 : s + l;
	if (l >= n)
		l = n - 1;
	memcpy(line, s, l);
	line[l] = 0;
	if (l && line[l - 1] == '\r')
		line[l - 1] = 0;
	return 1;
}

static int blank(const char *s)
{
	while (*s && isspace((unsigned char)*s))
		s++;
	return !*s;
}

/* `dfs_ap_move` get text -> move status (-1..4) or MOVER_UNKNOWN; the target chanspec ("100/80") into TARGET */
static int parse_mover(const char *o, char *target, size_t tl)
{
	const char *p = strstr(o, "move status="), *t;
	char *e;
	long v;

	if (target && tl)
		target[0] = 0;
	if (!p)
		return MOVER_UNKNOWN;
	p += 12;
	v = strtol(p, &e, 10);
	if (e == p || v < -1 || v > 4 || (*e && !isspace((unsigned char)*e)))
		return MOVER_UNKNOWN;
	if (target && tl && (t = strstr(o, "AP Target Chanspec "))) {
		size_t k = 0;

		for (t += 19; t[k] && !isspace((unsigned char)t[k]) && k + 1 < tl; k++)
			target[k] = t[k];
		target[k] = 0;
	}
	return (int)v;
}

/* the 20 MHz channels of a 5 GHz chanspec text ("100", "100l", "104u", "100/80", "36/160", "100/40"); 0 if none */
static int cs_chans(const char *cs, int *out, int max)
{
	char *e;
	long ch = strtol(cs, &e, 10);
	int first, n;

	if (e == cs || ch < 36 || ch > 177 || max < 8)
		return 0;
	if (*e == 'l' || *e == 'u') {
		first = *e == 'l' ? (int)ch : (int)ch - 4;
		n = 2;
	} else if (*e == '/') {
		int bw = atoi(e + 1);

		if (bw == 20) {
			first = (int)ch;
			n = 1;
		} else if (bw == 40) {
			first = ch >= 149 ? 149 + (((int)ch - 149) / 8) * 8 : 36 + (((int)ch - 36) / 8) * 8;
			n = 2;
		} else if (bw == 80) {
			first = ch >= 149 ? 149 + (((int)ch - 149) / 16) * 16 : 36 + (((int)ch - 36) / 16) * 16;
			n = 4;
		} else if (bw == 160) {
			first = ch < 100 ? 36 : ch < 149 ? 100 : 149;
			n = 8;
		} else {
			return 0;
		}
	} else if (!*e || isspace((unsigned char)*e) || *e == ',') {
		first = (int)ch;
		n = 1;
	} else {
		return 0;
	}
	for (int i = 0; i < n; i++)
		out[i] = first + 4 * i;
	return n;
}

struct dfs_sub {
	int cac;		/* the state is a Channel Availability Check */
	int elapsed_ms;
	char cs[24];		/* chanspec text, e.g. "100/80"; "none" */
};

/* copy the token after LABEL in LINE (up to a space, comma or the end) into OUT; the end of the token, or NULL */
static const char *label_tok(const char *line, const char *label, char *out, size_t n)
{
	const char *p = strstr(line, label);
	size_t k = 0;

	if (!p)
		return NULL;
	for (p += strlen(label); p[k] && p[k] != ' ' && p[k] != ',' && k + 1 < n; k++)
		out[k] = p[k];
	out[k] = 0;
	return k ? p + k : NULL;
}

/* `dfs_status_all` text -> number of sub-states (each core), or -1 for any other layout */
static int parse_dfs_status_all(const char *o, struct dfs_sub *sub, int max)
{
	char line[256] = "", tok[24];
	int ver, n, pos = 0, got = 0;
	const char *p = o;

	while (next_line(&p, line, sizeof(line)) && blank(line))
		;
	if (sscanf(line, "version: %d, num_sub_status: %d%n", &ver, &n, &pos) != 2 || ver != 1 || n < 1 || n > max ||
	    !blank(line + pos))
		return -1;
	while (got < n && next_line(&p, line, sizeof(line))) {
		const char *st, *el, *cs, *cl, *ty;
		int idx, k = 0;
		char *e;
		long ms;

		if (sscanf(line, "@%d: state: %n", &idx, &k) != 1 || !k || idx != got)
			return -1;
		st = line + k;
		el = strstr(st, ", time elapsed: ");
		cs = el ? strstr(el, ", chanspec: ") : NULL;
		cl = cs ? strstr(cs + 12, ", chanspec last cleared: ") : NULL;
		ty = cl ? strstr(cl, ", sub type: 0x") : NULL;
		if (!ty)
			return -1;
		ms = strtol(el + 16, &e, 10);
		if (e == el + 16 || strncmp(e, "ms,", 3) || ms < 0 || ms > 86400000L)
			return -1;
		if (!label_tok(cs, ", chanspec: ", tok, sizeof(tok)))
			return -1;
		sub[got].cac = strstr(st, "Channel Availability Check") && strstr(st, "Channel Availability Check") < el;
		sub[got].elapsed_ms = (int)ms;
		snprintf(sub[got].cs, sizeof(sub[got].cs), "%s", tok);
		got++;
	}
	if (got != n)
		return -1;
	while (next_line(&p, line, sizeof(line)))
		if (!blank(line))
			return -1;
	return n;
}

enum { DS_UNKNOWN, DS_NONDFS, DS_AVAILABLE, DS_USABLE, DS_NOP, DS_CAC };

/* `chan_info <ch>` text -> DS_NONDFS, DS_AVAILABLE, DS_USABLE or DS_NOP (remaining seconds in *NOP_S); DS_UNKNOWN
 * for any other layout */
static int parse_chan_info(const char *o, int ch, int *nop_s)
{
	char line[256] = "";
	const char *p = o, *t;
	int c, k = 0;

	*nop_s = 0;
	while (next_line(&p, line, sizeof(line)) && blank(line))
		;
	if (sscanf(line, "Channel %d%n", &c, &k) != 1 || c != ch || (line[k] != '\t' && line[k] != ' '))
		return DS_UNKNOWN;
	if (!strstr(line, " Band"))
		return DS_UNKNOWN;
	if (!strstr(line, "RADAR Sensitive"))
		return DS_NONDFS;
	if ((t = strstr(line, "Temporarily Out of Service for "))) {
		int m;

		if (sscanf(t + 31, "%d minutes", &m) != 1 || m < 0 || m > 1440)
			return DS_UNKNOWN;
		*nop_s = m * 60;
		return DS_NOP;
	}
	return strstr(line, "Passive") ? DS_USABLE : DS_AVAILABLE;
}

/* one `chanim_stats` row, columns found by header name: tx, inbss, obss and idle are percentages of the last sample
 * (Broadcom chanim_stats_t; the live .116 row 25 Oct 2026 reads tx 1, obss 1, idle 99), knoise is dBm, glitch a
 * count. knoise and idle are required, the rest default to -1. The last row counts; 0 on success. */
struct chanim {
	int tx, inbss, obss, idle, knoise, glitch;
};

static int parse_chanim_row(const char *o, struct chanim *c)
{
	static const char *const want[] = { "tx", "inbss", "obss", "idle", "knoise", "glitch" };
	char line[512] = "", *names[24], *save = NULL;
	const char *p = o;
	int nn = 0, idx[6] = { -1, -1, -1, -1, -1, -1 }, ok = -1;

	while (next_line(&p, line, sizeof(line)) && strncmp(line, "chanspec", 8))
		;
	if (strncmp(line, "chanspec", 8))
		return -1;
	{
		static char hdr[512];

		snprintf(hdr, sizeof(hdr), "%s", line);
		for (char *t = strtok_r(hdr, " \t", &save); t && nn < 24; t = strtok_r(NULL, " \t", &save))
			names[nn++] = t;
	}
	for (int i = 0; i < nn; i++)
		for (int k = 0; k < 6; k++)
			if (idx[k] < 0 && !strcmp(names[i], want[k]))
				idx[k] = i;
	if (idx[3] < 0 || idx[4] < 0)
		return -1;
	while (next_line(&p, line, sizeof(line))) {
		char *v[24];
		int n = 0, val[6];

		if (strncmp(line, "0x", 2))
			continue;
		save = NULL;
		for (char *t = strtok_r(line, " \t", &save); t && n < 24; t = strtok_r(NULL, " \t", &save))
			v[n++] = t;
		if (n != nn)
			return -1;
		for (int k = 0; k < 6; k++) {
			char *e;
			long x;

			val[k] = -1;
			if (idx[k] < 0)
				continue;
			x = strtol(v[idx[k]], &e, 10);
			if (*e || (k == 4 ? (x < -128 || x > 0) : k == 5 ? (x < 0 || x > 1000000) : (x < 0 || x > 100)))
				return -1;
			val[k] = (int)x;
		}
		c->tx = val[0];
		c->inbss = val[1];
		c->obss = val[2];
		c->idle = val[3];
		c->knoise = val[4];
		c->glitch = val[5];
		ok = 0;
	}
	return ok;
}

/* `chanim_stats all`: the per-channel rows the firmware keeps from its last scan, "chanspec: 0xd028 crsglitch cnt: 11
 * bad plcp: 407 noise: -92" then a "cca_txdur: 0 cca_inbss: 0 cca_obss:2 cca_nocat: 4 cca_nopkt: 2" line (O, live
 * .116 25 Oct 2026). wlctl prints both lines from one chanim_stats_t record of the list (O, disassembly of libwlctl.so
 * 27926ee3..., the function at 0x6045c): the cca_* values are ccastats[0..4],
 * the same bytes the current-channel row prints as tx inbss obss nocat nopkt, so they are percentages like those (I).
 * Only 20 MHz chanspecs count, whose low byte is the channel. Fills NOISE[ch] (1..MAX_CH-1, 0 = none) and, when UTIL
 * is given, UTIL[ch] = the busy percentage obss + nocat + nopkt (capped at 100; -1 = no cca line right after the
 * chanspec line, or any of the five values out of 0..100). txdur and inbss are left out: on a DJA0231 (8 Nov) passive
 * off-channel rows had txdur 3 and inbss 11/13, which can't be that channel's traffic (no transmit in a passive dwell,
 * the AP's own BSS is elsewhere), so they are the home channel's time in the sample (I). Returns the number of
 * channels found. */
#define MAX_CH 200
static int parse_chanim_all(const char *o, int *noise, int *util)
{
	char line[512];
	const char *p = o;
	int n = 0, last = 0;

	for (int i = 0; i < MAX_CH; i++) {
		noise[i] = 0;
		if (util)
			util[i] = -1;
	}
	while (next_line(&p, line, sizeof(line))) {
		const char *c = strstr(line, "chanspec: 0x"), *q;
		unsigned long cs;
		long nv;
		char *e;
		int ch;

		if (!c) {
			const char *k = strstr(line, "cca_txdur: ");
			int v[5], used = 0, sum = 0, ok = 1;

			if (last && util && k && sscanf(k, "cca_txdur: %d cca_inbss: %d cca_obss:%d cca_nocat: %d cca_nopkt: %d%n",
							 &v[0], &v[1], &v[2], &v[3], &v[4], &used) == 5
			    && !k[used + strspn(k + used, " \t")]) {
				for (int j = 0; j < 5; j++) {
					ok &= v[j] >= 0 && v[j] <= 100;
					if (j >= 2)	/* obss, nocat, nopkt */
						sum += v[j];
				}
				if (ok)
					util[last] = sum > 100 ? 100 : sum;
			}
			last = 0;
			continue;
		}
		last = 0;
		if (!(q = strstr(c, " noise: ")))
			continue;
		cs = strtoul(c + 10, &e, 16);
		if (e == c + 10 || (*e && *e != ' ') || cs > 0xffff || (cs & 0x3800) != 0x1000)
			continue;
		nv = strtol(q + 8, &e, 10);
		if (e == q + 8 || (*e && *e != ' ') || nv < -128 || nv >= 0)
			continue;
		ch = (int)(cs & 0xff);
		if (ch <= 0 || ch >= MAX_CH)
			continue;
		if (!noise[ch])
			n++;
		noise[ch] = (int)nv;
		if (util)
			util[ch] = -1;	/* a later row of the same channel counts only with its own cca line */
		last = ch;
	}
	return n;
}

/* read the mover status of radio R (MOVER_UNKNOWN if wlctl fails or the text doesn't parse) and track how long it
 * has been in status 4 */
static int mover_read(struct radio *r, char *target, size_t tl)
{
	static char o[1024];
	const char *const a[] = { "dfs_ap_move", NULL };
	int st;

	if (target && tl)
		target[0] = 0;
	st = wl_cmd(r->name, o, sizeof(o), a) == 0 ? parse_mover(o, target, tl) : MOVER_UNKNOWN;

	if (st == 4) {
		if (!r->s4_since_ms)
			r->s4_since_ms = now_ms();
	} else if (st != MOVER_UNKNOWN) {
		r->s4_since_ms = 0;
	}
	if (verbose)
		fprintf(stderr, "wifimngr-tch: %s mover status %d (%s)%s%s\n", r->name, st, mover_text(st),
			target && *target ? ", target " : "", target && *target ? target : "");
	return st;
}

static int mover_busy(int st)
{
	return st == 2 || st == 4 || st == MOVER_UNKNOWN;
}

static int mover_stalled(struct radio *r)
{
	return r->s4_since_ms && now_ms() - r->s4_since_ms >= cac_stall_ms;
}

/* the only reset that clears a stalled mover is a radio restart (17 Oct: `/etc/init.d/hostapd restart`). It drops
 * every client on every radio, so it runs only with -R and at most once per restart_min_ms; never dfs_ap_move -1/-2
 * for status 4 (both provably do nothing there). Detached: the shim doesn't wait for it. */
static void radio_restart(struct radio *r)
{
	long long now = now_ms();
	pid_t pid;

	if (!restart_cmd) {
		logm("%s: mover stalled in status 4; only a radio restart clears it, and that is off (-R)", r->name);
		return;
	}
	if (last_restart_ms && now - last_restart_ms < restart_min_ms) {
		logm("%s: mover stalled in status 4; restart skipped, the last one was %lld s ago (at most one per %d s)",
		     r->name, (now - last_restart_ms) / 1000, restart_min_ms / 1000);
		return;
	}
	last_restart_ms = now;
	logm("%s: mover stalled in status 4: running '%s restart' (radio restart; clients reconnect)", r->name,
	     restart_cmd);
	pid = fork();
	if (pid == 0) {
		if (fork() == 0) {
			setsid();
			for (int fd = 3; fd < 256; fd++)
				close(fd);
			execl(restart_cmd, restart_cmd, "restart", (char *)NULL);
			_exit(127);
		}
		_exit(0);
	}
	if (pid > 0)
		waitpid(pid, NULL, 0);
	else
		logm("%s: restart: fork failed", r->name);
	r->s4_since_ms = 0;
}

/* CAC time of a 20 MHz channel: 600 s for the weather-radar channels outside US/JP, 60 s otherwise */
static int cac_full_s(const char *cc, int ch)
{
	if (!strncmp(cc, "US", 2) || !strncmp(cc, "JP", 2))
		return 60;
	return ch >= 120 && ch <= 128 ? 600 : 60;
}

struct chstate {
	int st, nop_s, cac_rem_s;
};

static int in_list(const char *list, int ch)
{
	char buf[256];
	char *save = NULL;

	snprintf(buf, sizeof(buf), "%s", list ? list : "");
	for (char *t = strtok_r(buf, " ,", &save); t; t = strtok_r(NULL, " ,", &save))
		if (atoi(t) == ch)
			return 1;
	return 0;
}

/* DFS state of every 20 MHz channel in CHANS[N] of a 5 GHz radio, read now (no cache): chan_info per DFS channel
 * (NOP with remaining time, usable, available), then the CACs in progress from dfs_status_all and the mover's
 * target (remaining = CAC time - elapsed). Stock wireless.radio.dfs lists (DT) are the fallback for a channel whose
 * chan_info doesn't parse. */
static void dfs_states(struct radio *r, const int *chans, int n, struct chstate *cs, const char *cc,
		       struct blob_attr *dt)
{
	static char o[1024];
	char target[24];
	struct dfs_sub sub[4];
	int nsub, st, list[8], nl;

	for (int i = 0; i < n; i++) {
		char a1[8];
		const char *const a[] = { "chan_info", a1, NULL };

		memset(&cs[i], 0, sizeof(cs[i]));
		if (chans[i] < 52 || chans[i] > 144) {
			cs[i].st = DS_NONDFS;
			continue;
		}
		snprintf(a1, sizeof(a1), "%d", chans[i]);
		cs[i].st = wl_cmd(r->name, o, sizeof(o), a) == 0 ? parse_chan_info(o, chans[i], &cs[i].nop_s) : DS_UNKNOWN;
		if (cs[i].st == DS_NONDFS)	/* the firmware has the final word on radar channels */
			continue;
		if (cs[i].st == DS_UNKNOWN && dt) {
			if (in_list(fstr(dt, "available_channel", ""), chans[i]))
				cs[i].st = DS_AVAILABLE;
			else if (in_list(fstr(dt, "usable_channel", ""), chans[i]))
				cs[i].st = DS_USABLE;
			else if (in_list(fstr(dt, "unusable_channel", ""), chans[i]) ||
				 in_list(fstr(dt, "closed_channel", ""), chans[i]))
				cs[i].st = DS_NOP;
		}
	}
	{
		const char *const a[] = { "dfs_status_all", NULL };

		nsub = wl_cmd(r->name, o, sizeof(o), a) == 0 ? parse_dfs_status_all(o, sub, 4) : -1;
		if (nsub < 0 && !dsa_bad_logged++)
			logm("%s: dfs_status_all unreadable or in an unknown layout; CAC progress from the mover only", r->name);
	}
	for (int s = 0; s < nsub; s++) {
		if (!sub[s].cac)
			continue;
		nl = cs_chans(sub[s].cs, list, 8);
		for (int k = 0; k < nl; k++)
			for (int i = 0; i < n; i++)
				if (chans[i] == list[k] && cs[i].st != DS_NONDFS) {
					cs[i].st = DS_CAC;
					cs[i].cac_rem_s = cac_full_s(cc, list[k]) - sub[s].elapsed_ms / 1000;
				}
	}
	st = mover_read(r, target, sizeof(target));
	if (st == 2 && (nl = cs_chans(target, list, 8)) > 0) {
		long long el = -1;

		for (int s = 0; s < nsub; s++)	/* the background core's elapsed time for the target, if listed */
			if (sub[s].cac && !strcmp(sub[s].cs, target))
				el = sub[s].elapsed_ms;
		if (el < 0 && r->cac_channel && r->cac_start_ms)	/* else our own start time */
			for (int k = 0; k < nl; k++)
				if (list[k] == r->cac_channel)
					el = now_ms() - r->cac_start_ms;
		for (int k = 0; k < nl; k++)
			for (int i = 0; i < n; i++)
				if (chans[i] == list[k] && cs[i].st != DS_NONDFS) {
					cs[i].st = DS_CAC;
					cs[i].cac_rem_s = cac_full_s(cc, list[k]) - (el > 0 ? (int)(el / 1000) : 0);
				}
	}
	for (int i = 0; i < n; i++)
		if (cs[i].st == DS_CAC && cs[i].cac_rem_s < 1)
			cs[i].cac_rem_s = 1;
}

/* ------------------------------------------------- channel load, radio diagnostics and per-STA rates (R2 metrics)
 * Channel load of the operating channel: `wlctl chanim_stats` (preferred: the same counters stock hostapd's ACS
 * reads), else the stock acs.channel_stats (txtime, rx_inside_bss, rx_outside_bss, medium_available: percentages, I).
 * A reading is kept for 1 s so the several metrics calls of one map-agent cycle fork wlctl once.
 * map-agent wants radio `diagnostics` as cumulative counters (agent.c parse_radio_diag: it takes the difference of
 * two reads and scales each to 255 of cca_time; every counter <= cca_time, none may go down). Stock has only the
 * percentages of the last sample, so the shim integrates them: each read adds (time since the last read) x percent
 * to each counter, in microseconds (I: the unit doesn't matter to map-agent, only the ratios). tx_airtime = tx,
 * rx_airtime = inbss, obss_airtime = obss, channel_busy = 100 - idle. The first read counts as 1 s. */
static int radio_load(struct radio *r, struct load *ld)
{
	static char o[2048];
	const char *const a[] = { "chanim_stats", NULL };
	long long now = now_ms();
	struct chanim c;

	if (r->ld_ms && now >= r->ld_ms && now - r->ld_ms < 1000) {
		*ld = r->ld;
		return ld->ok ? 0 : -1;
	}
	memset(ld, 0, sizeof(*ld));
	if (wl_cmd(r->name, o, sizeof(o), a) == 0 && parse_chanim_row(o, &c) == 0) {
		ld->ok = ld->util = 1;
		ld->src = 1;
		ld->noise = c.knoise;
		ld->tx = c.tx < 0 ? 0 : c.tx;
		ld->inbss = c.inbss < 0 ? 0 : c.inbss;
		ld->obss = c.obss < 0 ? 0 : c.obss;
		ld->busy = 100 - c.idle;
	} else {
		struct blob_attr *cs = stock_get("wireless.radio.acs.channel_stats", r->stock), *cst = tbl(cs, r->stock, 1);
		long long av = fint(cst, "medium_available", -1);

		if (field(cst, "noise")) {
			long long n = fint(cst, "noise", 0);

			ld->ok = n >= -128 && n <= 0;
			ld->noise = (int)n;
			ld->src = 2;
		}
		if (ld->ok && av >= 0 && av <= 100) {
			long long t = fint(cst, "txtime", 0), i = fint(cst, "rx_inside_bss", 0), x = fint(cst, "rx_outside_bss", 0);

			ld->util = 1;
			ld->busy = 100 - (int)av;
			ld->tx = t < 0 || t > 100 ? 0 : (int)t;
			ld->inbss = i < 0 || i > 100 ? 0 : (int)i;
			ld->obss = x < 0 || x > 100 ? 0 : (int)x;
		}
		free(cs);
	}
	r->ld = *ld;
	r->ld_ms = now;
	return ld->ok ? 0 : -1;
}

/* add `diagnostics` (cumulative, see above) and `noise` of radio R to `out`; nothing when there is no reading */
static void add_radio_load(struct radio *r)
{
	struct load ld;
	long long now, dt;
	void *d;

	if (radio_load(r, &ld))
		return;
	if (ld.util) {
		now = now_ms();
		dt = r->dg_ms ? now - r->dg_ms : 1000;
		if (dt < 0)
			dt = 0;
		if (dt > 3600000)
			dt = 3600000;
		if (dt > 0) {
			uint64_t us = (uint64_t)dt * 1000;

			r->dg_cca += us;
			r->dg_tx += us * (uint64_t)ld.tx / 100;
			r->dg_rx += us * (uint64_t)ld.inbss / 100;
			r->dg_obss += us * (uint64_t)ld.obss / 100;
			r->dg_busy += us * (uint64_t)ld.busy / 100;
			r->dg_ms = now;
		}
		/* before `noise`: map-agent parses this table with blob_len() of the attribute (its name header past the
		 * end), so what follows it must not look like one of its fields */
		d = blobmsg_open_table(&out, "diagnostics");
		blobmsg_add_u64(&out, "tx_airtime", r->dg_tx);
		blobmsg_add_u64(&out, "rx_airtime", r->dg_rx);
		blobmsg_add_u64(&out, "channel_busy", r->dg_busy);
		blobmsg_add_u64(&out, "obss_airtime", r->dg_obss);
		blobmsg_add_u64(&out, "cca_time", r->dg_cca);
		blobmsg_close_table(&out, d);
	}
	blobmsg_add_u32(&out, "noise", (uint32_t)ld.noise);
}

/* `sta_info` of one STA (WLC_GET_VAR through the interface, read-only), layout from disassembly of the .116 fill function
 * (wl's sta_info layout): ver u16 at 0, len u16 at 2, ea at 16, tx_rate and rx_rate (kbps, the
 * rate of the last data frame) at 68 and 72 for v4 and later, rssi[4] (int8 dBm per chain, 0 = no chain) at 144;
 * v8 (.116) adds the tx and rx ratespecs at 284 and 288. The stock MR21.1 `wl` can't print v8, hence the ioctl.
 * The stock hostapd can't either: on .116 its station `rssi`/`last_rssi`/`av_rssi` are garbage (DJA0231, 25 Oct:
 * rssi -402653181, last_rssi 1340367029), so `stations` falls back to the chain mean read here. */
#define WLC_GET_VAR 262
#define WLC_SET_VAR 263
#define STA_INFO_LEN 352
struct stainfo {
	unsigned int tx_kbps, rx_kbps, tx_rspec, rx_rspec;
	int rspec;
	int rssi, has_rssi;	/* mean of the chains that report (dBm) */
};

static unsigned int le32(const unsigned char *b)
{
	return b[0] | b[1] << 8 | b[2] << 16 | (unsigned int)b[3] << 24;
}

/* a stock RSSI that is a plausible dBm value */
static int rssi_ok(long long r)
{
	return r < 0 && r >= -120;
}

static int stainfo_decode(const unsigned char *b, size_t n, const unsigned char *mac, struct stainfo *si)
{
	unsigned int ver, len;

	if (n < 76)
		return -1;
	ver = b[0] | b[1] << 8;
	len = b[2] | b[3] << 8;
	if (ver < 4 || ver > 8 || len < 76)
		return -1;
	if (len > n)
		len = (unsigned int)n;
	if (mac && memcmp(b + 16, mac, 6))
		return -1;
	memset(si, 0, sizeof(*si));
	si->tx_kbps = le32(b + 68);
	si->rx_kbps = le32(b + 72);
	if (len >= 148) {
		int i, sum = 0, k = 0;

		for (i = 0; i < 4; i++) {
			int r = (signed char)b[144 + i];

			if (r < 0 && r >= -120) {
				sum += r;
				k++;
			}
		}
		if (k) {
			si->rssi = (sum - k / 2) / k;	/* rounded towards the nearer dB */
			si->has_rssi = 1;
		}
	}
	if (ver == 8 && len >= 292) {
		si->tx_rspec = le32(b + 284);
		si->rx_rspec = le32(b + 288);
		si->rspec = 1;
	}
	return 0;
}

#ifndef SIOCDEVPRIVATE
#define SIOCDEVPRIVATE 0x89F0
#endif
/* wl_ioctl_t plus the 4 bytes dhd also reads (dhd_ioctl_entry copies 28): driver = 0 (the memset), so dhd always takes
 * the call as a wl ioctl for the dongle, never as one of its own (its magic 0x444944 there); wl.ko copies only the
 * first 24 */
struct wl_ioc {
	unsigned int cmd;
	void *buf;
	unsigned int len;
	unsigned char set;
	unsigned int used, needed;
	unsigned int driver;
};

/* read sta_info for MAC ("xx:xx:..") on the AP interface IFNAME (wl1_2 -> kernel wl1.2). Test hook:
 * WIFIMNGR_TCH_STAINFO_DIR=DIR reads the reply as hex from DIR/<ifname>-<mac> instead. */
static int sta_info_read(const char *ifname, const char *macs, struct stainfo *si)
{
	static unsigned char buf[512];
	const char *dir = getenv("WIFIMNGR_TCH_STAINFO_DIR");
	unsigned char mac[6];
	unsigned int m[6];
	size_t n = 0;

	if (!valid_mac(macs) || sscanf(macs, "%x:%x:%x:%x:%x:%x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6)
		return -1;
	for (int i = 0; i < 6; i++)
		mac[i] = (unsigned char)m[i];
	memset(buf, 0, sizeof(buf));
	if (dir && *dir) {
		char path[256], hex[2 * sizeof(buf) + 2];
		FILE *f;
		size_t got;

		snprintf(path, sizeof(path), "%s/%s-%s", dir, ifname, macs);
		for (char *q = path + strlen(dir); *q; q++)
			*q = (char)tolower((unsigned char)*q);
		if (!(f = fopen(path, "r")))
			return -1;
		got = fread(hex, 1, sizeof(hex) - 1, f);
		fclose(f);
		for (size_t i = 0; i + 1 < got && n < sizeof(buf) && isxdigit((unsigned char)hex[i]) &&
				   isxdigit((unsigned char)hex[i + 1]); i += 2) {
			char h[3] = { hex[i], hex[i + 1], 0 };

			buf[n++] = (unsigned char)strtoul(h, NULL, 16);
		}
	} else {
		struct wl_ioc ioc;
		struct ifreq ifr;
		int s;

		if (!wl_tool || !*wl_tool)	/* wl access disabled (WIFIMNGR_TCH_WL=) */
			return -1;
		memcpy(buf, "sta_info", 9);
		memcpy(buf + 9, mac, 6);
		memset(&ioc, 0, sizeof(ioc));
		ioc.cmd = WLC_GET_VAR;
		ioc.buf = buf;
		ioc.len = sizeof(buf);
		memset(&ifr, 0, sizeof(ifr));
		snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
		for (char *q = ifr.ifr_name; *q; q++)
			if (*q == '_')
				*q = '.';
		ifr.ifr_data = (void *)&ioc;
		if ((s = socket(AF_INET, SOCK_DGRAM, 0)) < 0)
			return -1;
		if (ioctl(s, SIOCDEVPRIVATE, &ifr) < 0) {
			close(s);
			return -1;
		}
		close(s);
		n = STA_INFO_LEN;
	}
	return stainfo_decode(buf, n, mac, si);
}

/* Radio capabilities for map-agent's AKM Suite Capabilities, Supported Cipher Suites and Device Inventory TLVs.
 *
 * AKMs and ciphers come from the capability file named by -K (easymesh-agent writes it at start from what is
 * installed: the stock security modes and PMF setting, wpa3-sidecar + the .116 SAE firmware on 5 GHz). One line per
 * radio and key, "RADIO KEY SEL [SEL...]", each SEL 8 hex digits (OUI + type, e.g. 000fac02 = PSK); keys:
 *   bbss_akms  AKMs a backhaul BSS on this radio can offer -> "ap_akms"  (map-agent puts ap_akms in the TLV's
 *              backhaul BSS list and sta_akms in its fronthaul BSS list: agent_tlv.c agent_gen_akm_suite_cap)
 *   fbss_akms  AKMs a fronthaul BSS on this radio can offer -> "sta_akms"
 *   ciphers    pairwise/group data ciphers                  -> "ap_ciphers"
 * Without -K, or with no line for a radio, the fields are left out and map-agent keeps its defaults (from its own
 * radio "encryption" list). Malformed selectors are skipped; at most CAP_MAX per key.
 * vendor_id is the chip's PCI vendor ID from `wlctl -i IF revinfo` ("vendorid 0x14e4"), as IOPSYS libwifi's
 * Broadcom module reports it (bcm.c: "0x%4x" of WLC_GET_REVINFO's vendorid); read once per radio. */
#define CAP_MAX 8
static const char *caps_path;

static int is_sel(const char *s, size_t n)
{
	if (n != 8)
		return 0;
	for (size_t i = 0; i < n; i++)
		if (!isxdigit((unsigned char)s[i]))
			return 0;
	return 1;
}

/* the selectors on TEXT's line "RADIO KEY ..." into SEL (lower case, NUL-terminated); returns how many (0..max) */
static int caps_lookup(const char *text, const char *radio, const char *key, char sel[][9], int max)
{
	const char *p = text;
	char line[256];
	int n = 0;

	while (n == 0 && next_line(&p, line, sizeof(line))) {
		char *save = NULL, *t = strtok_r(line, " \t", &save);

		if (!t || strcmp(t, radio) || !(t = strtok_r(NULL, " \t", &save)) || strcmp(t, key))
			continue;
		while (n < max && (t = strtok_r(NULL, " \t", &save))) {
			if (!is_sel(t, strlen(t)))
				continue;
			for (int i = 0; i < 8; i++)
				sel[n][i] = (char)tolower((unsigned char)t[i]);
			sel[n][8] = 0;
			n++;
		}
	}
	return n;
}

/* "vendorid 0x14e4" in wlctl revinfo output -> "0x14e4"; 0 on success */
static int parse_revinfo_vendor(const char *o, char *out, size_t n)
{
	const char *p = o;
	char line[128];

	while (next_line(&p, line, sizeof(line))) {
		char *e;
		unsigned long v;

		if (strncmp(line, "vendorid ", 9))
			continue;
		v = strtoul(line + 9, &e, 16);
		if (e == line + 9 || !v || v > 0xffff)
			return -1;
		snprintf(out, n, "0x%04lx", v);
		return 0;
	}
	return -1;
}

static void add_radio_caps(struct radio *r)
{
	static const char *const map[][2] = { { "bbss_akms", "ap_akms" }, { "fbss_akms", "sta_akms" },
					      { "ciphers", "ap_ciphers" } };
	char text[2048], sel[CAP_MAX][9];
	size_t len = 0;
	FILE *f;

	if (!r->vendor_tried) {
		static const char *const args[] = { "revinfo", NULL };
		char o[1024];

		r->vendor_tried = 1;
		if (wl_cmd(r->name, o, sizeof(o), args) == 0)
			parse_revinfo_vendor(o, r->vendor, sizeof(r->vendor));
	}
	if (r->vendor[0])
		blobmsg_add_string(&out, "vendor_id", r->vendor);
	if (!caps_path || !(f = fopen(caps_path, "r")))
		return;
	len = fread(text, 1, sizeof(text) - 1, f);
	fclose(f);
	text[len] = 0;
	for (size_t k = 0; k < ARRAY_SIZE(map); k++) {
		int n = caps_lookup(text, r->name, map[k][0], sel, CAP_MAX);
		void *c;

		if (!n)
			continue;
		c = blobmsg_open_array(&out, map[k][1]);
		for (int i = 0; i < n; i++)
			blobmsg_add_string(&out, NULL, sel[i]);
		blobmsg_close_array(&out, c);
	}
}

/* tx_rate_latest / rx_rate_latest {rate (Mbps), mcs, bandwidth, sgi, nss, phy}: map-agent's wifi_ubus_get_sta_rate
 * drops the whole table unless all six are present (INT32). rate comes from sta_info (kbps), else the stock
 * tx/rx_phy_rate (kbps, I); the rest from the v8 ratespec (bits from the ROM's wf_rspec_to_rate: encoding 24-25,
 * 0 legacy in 500 kbps units, 1 HT, 2 VHT; MCS 0-3 (HT 0-6), NSS 4-7, bandwidth 16-18 = 1 20 .. 4 160 MHz, SGI 23),
 * else 0 = unknown and the radio's width. phy is IEEE's PHY type as libwifi's enum: 2 DSSS, 4 OFDM, 7 HT, 9 VHT. */
static void add_rate(const char *name, unsigned int kbps, unsigned int rs, int have_rs, int bw_radio)
{
	static const int bws[8] = { 0, 20, 40, 80, 160, 0, 0, 0 };
	int mcs = 0, nss = 0, bw = bw_radio, sgi = 0, phy = 0;
	void *d;

	if (have_rs) {
		unsigned int enc = (rs >> 24) & 3;

		if (enc == 0) {
			unsigned int r500 = rs & 0xff;

			nss = 1;
			bw = 20;
			phy = r500 == 2 || r500 == 4 || r500 == 11 || r500 == 22 ? 2 : 4;
		} else if (enc == 1 || enc == 2) {
			if (enc == 1) {
				mcs = (int)(rs & 0x7f) % 8;
				nss = (int)(rs & 0x7f) / 8 + 1;
				phy = 7;
			} else {
				mcs = (int)(rs & 0xf);
				nss = (int)((rs >> 4) & 0xf);
				phy = 9;
			}
			bw = bws[(rs >> 16) & 7] ? bws[(rs >> 16) & 7] : bw_radio;
			sgi = (rs >> 23) & 1;
		}
	}
	d = blobmsg_open_table(&out, name);
	blobmsg_add_u32(&out, "rate", kbps / 1000);
	blobmsg_add_u32(&out, "mcs", (uint32_t)mcs);
	blobmsg_add_u32(&out, "bandwidth", (uint32_t)bw);
	blobmsg_add_u32(&out, "sgi", (uint32_t)sgi);
	blobmsg_add_u32(&out, "nss", (uint32_t)nss);
	blobmsg_add_u32(&out, "phy", (uint32_t)phy);
	blobmsg_close_table(&out, d);
}

/* ---------------------------------------------------------------- wifi.radio.<r> */

static int radio_status(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
			const char *method, struct blob_attr *msg)
{
	struct radio *r = radio_of_obj(obj);
	struct blob_attr *g, *t, *st, *stt;
	struct load ld;
	char mac[24];
	int band5, ch, bw, nch = 0, rx, tx;
	void *c;

	(void)method; (void)msg;
	if (!r)
		return UBUS_STATUS_NOT_FOUND;
	g = stock_get("wireless.radio", r->stock);
	t = tbl(g, r->stock, 1);
	if (!t) {
		free(g);
		return UBUS_STATUS_UNKNOWN_ERROR;
	}
	st = stock_get("wireless.radio.stats", r->stock);
	stt = tbl(st, r->stock, 1);
	radio_mac(r, mac, sizeof(mac));

	band5 = !strncmp(fstr(t, "band", ""), "5", 1);
	ch = (int)fint(t, "channel", 0);
	bw = width_mhz(fstr(t, "channel_width", ""));
	if (!bw)
		bw = 20;

	blob_buf_init(&out, 0);
	blobmsg_add_string(&out, "radio", r->name);
	blobmsg_add_u8(&out, "isup", fint(t, "oper_state", 0) == 1);
	blobmsg_add_string(&out, "band", band5 ? "5GHz" : "2.4GHz");
	if (radio_load(r, &ld) == 0)
		blobmsg_add_u32(&out, "noise", (uint32_t)ld.noise);
	rx = wl_chains(r->name, "rxchain");
	tx = wl_chains(r->name, "txchain");
	if (rx > 0)
		blobmsg_add_u8(&out, "rx_streams", (uint8_t)rx);
	if (tx > 0)
		blobmsg_add_u8(&out, "tx_streams", (uint8_t)tx);
	blobmsg_add_u32(&out, "opclass", opclass_of(band5, ch, bw, fstr(t, "ext_channel_location", "")));
	blobmsg_add_u32(&out, "channel", ch);
	blobmsg_add_u32(&out, "bandwidth", bw);
	blobmsg_add_string(&out, "regdomain", fstr(t, "country", "  "));
	blobmsg_add_u32(&out, "txpower", 100);	/* percent; stock exposes only an adjust offset (U) */
	blobmsg_add_string(&out, "macaddr", mac);
	blobmsg_add_string(&out, "acs_mode", !strcmp(fstr(t, "requested_channel", ""), "auto") ? "enabled" : "disabled");
	blobmsg_add_string(&out, "standard", fstr(t, "standard", ""));
	blobmsg_add_u32(&out, "maxrate", (uint32_t)(fint(t, "max_phy_rate", 0) / 1000));	/* kbps -> Mbps */

	c = blobmsg_open_array(&out, "supp_channels");
	{
		char buf[256];
		snprintf(buf, sizeof(buf), "%s", fstr(t, "allowed_channels", ""));
		for (char *p = strtok(buf, " ,"); p; p = strtok(NULL, " ,"))
			if (isdigit((unsigned char)*p) && ++nch)
				blobmsg_add_u32(&out, NULL, atoi(p));
	}
	blobmsg_close_array(&out, c);

	/* background CAC (dfs_ap_move on the 3+1 core) = map-agent's "mimo-reduced", the only method start_cac runs;
	 * only on 5 GHz and only while the mover is idle (read now: a busy or stalled mover refuses start_cac) */
	c = blobmsg_open_array(&out, "cac_methods");
	if (band5) {
		int ms = mover_read(r, NULL, 0);

		if (!mover_busy(ms))
			blobmsg_add_string(&out, NULL, "mimo-reduced");
		else if (verbose)
			fprintf(stderr, "wifimngr-tch: %s status: no CAC method advertised, mover %s\n", r->name,
				mover_text(ms));
	}
	blobmsg_close_array(&out, c);

	/* stats (with the radio diagnostics and noise, which map-agent's parse_radio_stats reads from here too) before
	 * max_iface_ap: map-agent parses this table with blob_len() of the attribute, past its end */
	c = blobmsg_open_table(&out, "stats");
	blobmsg_add_u64(&out, "tx_bytes", fint(stt, "tx_bytes", 0));
	blobmsg_add_u64(&out, "tx_packets", fint(stt, "tx_packets", 0));
	blobmsg_add_u64(&out, "tx_error_packets", fint(stt, "tx_errors", 0));
	blobmsg_add_u64(&out, "tx_dropped_packets", fint(stt, "tx_discards", 0));
	blobmsg_add_u64(&out, "rx_bytes", fint(stt, "rx_bytes", 0));
	blobmsg_add_u64(&out, "rx_packets", fint(stt, "rx_packets", 0));
	blobmsg_add_u64(&out, "rx_error_packets", fint(stt, "rx_errors", 0));
	blobmsg_add_u64(&out, "rx_dropped_packets", fint(stt, "rx_discards", 0));
	add_radio_load(r);
	blobmsg_close_table(&out, c);

	{
		int n = 0;
		for (int i = 0; i < naps; i++)
			n += aps[i].radio == r;
		blobmsg_add_u32(&out, "max_iface_ap", n);
	}
	add_radio_caps(r);	/* after max_iface_ap (see the stats comment) */

	ubus_send_reply(ctx, rq, out.head);
	free(g);
	free(st);
	return 0;
}

static int radio_stats(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
		       const char *method, struct blob_attr *msg)
{
	struct radio *r = radio_of_obj(obj);
	struct blob_attr *st, *stt;

	(void)method; (void)msg;
	if (!r)
		return UBUS_STATUS_NOT_FOUND;
	st = stock_get("wireless.radio.stats", r->stock);
	stt = tbl(st, r->stock, 1);
	if (!stt) {
		free(st);
		return UBUS_STATUS_UNKNOWN_ERROR;
	}
	blob_buf_init(&out, 0);
	blobmsg_add_u64(&out, "tx_bytes", fint(stt, "tx_bytes", 0));
	blobmsg_add_u64(&out, "tx_packets", fint(stt, "tx_packets", 0));
	blobmsg_add_u64(&out, "tx_error_packets", fint(stt, "tx_errors", 0));
	blobmsg_add_u64(&out, "tx_dropped_packets", fint(stt, "tx_discards", 0));
	blobmsg_add_u64(&out, "rx_bytes", fint(stt, "rx_bytes", 0));
	blobmsg_add_u64(&out, "rx_packets", fint(stt, "rx_packets", 0));
	blobmsg_add_u64(&out, "rx_error_packets", fint(stt, "rx_errors", 0));
	blobmsg_add_u64(&out, "rx_dropped_packets", fint(stt, "rx_discards", 0));
	blobmsg_add_u64(&out, "rx_unknown_packets", 0);
	add_radio_load(r);	/* diagnostics, noise */
	ubus_send_reply(ctx, rq, out.head);
	free(st);
	return 0;
}

/* scanresults: the stock ACS scan cache (wireless.radio.bsslist), {radio: {bssid: {ssid, channel, chan_descr, rssi,
 * sec, cap}}} (key names from the stock hostapd reply builder). Stock "channel" is the centre channel; chan_descr is
 * "<control>[/<width>]" (DJA0231, 11 Oct 2026). No load element in stock: 0. */
static int radio_scanresults(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
			     const char *method, struct blob_attr *msg)
{
	struct radio *r = radio_of_obj(obj);
	struct blob_attr *g, *t, *b;
	size_t rem;
	void *a;

	(void)method; (void)msg;
	if (!r)
		return UBUS_STATUS_NOT_FOUND;
	g = stock_get("wireless.radio.bsslist", r->stock);
	t = tbl(g, r->stock, 1);
	blob_buf_init(&out, 0);
	a = blobmsg_open_array(&out, "accesspoints");
	if (t) {
		blobmsg_for_each_attr(b, t, rem) {
			const char *descr;
			int bw = 20, ch;
			void *e;

			if (blobmsg_type(b) != BLOBMSG_TYPE_TABLE)
				continue;
			descr = fstr(b, "chan_descr", "");
			if (strchr(descr, '/'))
				bw = width_mhz(strchr(descr, '/') + 1) ? width_mhz(strchr(descr, '/') + 1) : 20;
			else if (width_mhz(descr))
				bw = width_mhz(descr);
			/* stock "channel" is the centre of a 40/80/160 MHz BSS (42 for 36/80); map-agent wants the
			 * control channel, which is the number chan_descr starts with */
			ch = atoi(descr);
			if (ch <= 0)
				ch = (int)fint(b, "channel", 0);
			e = blobmsg_open_table(&out, NULL);
			blobmsg_add_string(&out, "ssid", fstr(b, "ssid", ""));
			blobmsg_add_string(&out, "bssid", blobmsg_name(b));
			blobmsg_add_u32(&out, "channel", (uint32_t)ch);
			blobmsg_add_u32(&out, "bandwidth", bw);
			blobmsg_add_u32(&out, "rssi", (uint32_t)(int32_t)fint(b, "rssi", -100));
			blobmsg_add_u32(&out, "load_stas", 0);
			blobmsg_add_u32(&out, "load_utilization", 0);
			blobmsg_close_table(&out, e);
		}
	}
	/* BSSes from the shim's own directed scans (scan_ex) that the stock list doesn't have, for 5 minutes */
	for (int i = 0; i < r->nbss; i++) {
		struct wlbss *w = &r->bss[i];
		void *e;

		if (time(NULL) - w->ts > 300 || (t && field(t, w->bssid)))
			continue;
		e = blobmsg_open_table(&out, NULL);
		blobmsg_add_string(&out, "ssid", w->ssid);
		blobmsg_add_string(&out, "bssid", w->bssid);
		blobmsg_add_u32(&out, "channel", (uint32_t)w->channel);
		blobmsg_add_u32(&out, "bandwidth", (uint32_t)w->bandwidth);
		blobmsg_add_u32(&out, "rssi", (uint32_t)(int32_t)w->rssi);
		blobmsg_add_u32(&out, "load_stas", 0);
		blobmsg_add_u32(&out, "load_utilization", 0);
		blobmsg_close_table(&out, e);
	}
	blobmsg_close_array(&out, a);
	ubus_send_reply(ctx, rq, out.head);
	free(g);
	return 0;
}

/* channels_info: statistics for the operating channel from the stock acs.channel_stats; for other channels only the
 * noise the firmware kept from its last scan (`chanim_stats all`). */
static int radio_channels_info(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
			       const char *method, struct blob_attr *msg)
{
	struct radio *r = radio_of_obj(obj);
	struct blob_attr *g, *t, *cs, *cst;
	static int offnoise[MAX_CH];
	char buf[256];
	void *a;
	int cur;

	(void)method; (void)msg;
	if (!r)
		return UBUS_STATUS_NOT_FOUND;
	g = stock_get("wireless.radio", r->stock);
	t = tbl(g, r->stock, 1);
	if (!t) {
		free(g);
		return UBUS_STATUS_UNKNOWN_ERROR;
	}
	cs = stock_get("wireless.radio.acs.channel_stats", r->stock);
	cst = tbl(cs, r->stock, 1);
	cur = (int)fint(t, "channel", 0);
	{
		static char o[4096];
		const char *const args[] = { "chanim_stats", "all", NULL };

		if (wl_cmd(r->name, o, sizeof(o), args) != 0 || parse_chanim_all(o, offnoise, NULL) <= 0)
			memset(offnoise, 0, sizeof(offnoise));
	}
	snprintf(buf, sizeof(buf), "%s", fstr(t, "allowed_channels", ""));
	blob_buf_init(&out, 0);
	a = blobmsg_open_array(&out, "channels");
	for (char *p = strtok(buf, " ,"); p; p = strtok(NULL, " ,")) {
		int ch = atoi(p);
		void *e, *d;

		if (ch <= 0)
			continue;
		e = blobmsg_open_table(&out, NULL);
		blobmsg_add_u32(&out, "channel", ch);
		blobmsg_add_u32(&out, "freq", chan_freq(ch));
		if (ch == cur && cst) {
			long long avail = fint(cst, "medium_available", 100);

			blobmsg_add_u32(&out, "noise", (uint32_t)(int32_t)fint(cst, "noise", 0));
			d = blobmsg_open_table(&out, "diagnostics");
			/* stock reports percentages (I); scaled to per-mille of the measurement interval is U */
			blobmsg_add_u64(&out, "channel_busy", (uint64_t)(100 - avail));
			blobmsg_add_u64(&out, "tx_airtime", (uint64_t)fint(cst, "txtime", 0));
			blobmsg_add_u64(&out, "rx_airtime", (uint64_t)fint(cst, "rx_inside_bss", 0));
			blobmsg_add_u64(&out, "obss_airtime", (uint64_t)fint(cst, "rx_outside_bss", 0));
			blobmsg_add_u64(&out, "cca_time", (uint64_t)fint(cst, "measurement_interval", 0));
			blobmsg_add_u64(&out, "false_cca_count", (uint64_t)fint(cst, "glitch", 0));
			blobmsg_close_table(&out, d);
		} else if (ch != cur && ch < MAX_CH && offnoise[ch]) {
			/* other channels: the noise the firmware kept from its last scan (chanim_stats all) */
			blobmsg_add_u32(&out, "noise", (uint32_t)offnoise[ch]);
		}
		blobmsg_close_table(&out, e);
	}
	blobmsg_close_array(&out, a);
	ubus_send_reply(ctx, rq, out.head);
	free(g);
	free(cs);
	return 0;
}

/* 5 GHz 80/160 MHz channel blocks (IEEE 802.11 Annex E, opclass 128/129): centre channel index, first control
 * channel and the number of 20 MHz control channels. map-agent matches a scan entry or the current channel to an
 * opclass by bandwidth plus ctrl_channels only (wifi_opclass_find_id_chan_from_channel), so every channel entry
 * carries its control channels, as map-agent's own built-in table does. */
static const struct { int centre, first, n; } wide_blocks[] = {
	{ 42, 36, 4 }, { 58, 52, 4 }, { 106, 100, 4 }, { 122, 116, 4 }, { 138, 132, 4 }, { 155, 149, 4 },
	{ 171, 165, 4 }, { 50, 36, 8 }, { 114, 100, 8 }, { 163, 149, 8 },
};

static int chan_allowed(const int *chans, int n, int ch)
{
	for (int i = 0; i < n; i++)
		if (chans[i] == ch)
			return 1;
	return 0;
}

/* one channel entry; its DFS state is that of its 20 MHz control channels CTRL (states CS of CHANS[N], NULL on
 * 2.4 GHz): unavailable (NOP, longest remaining) before cac (longest remaining) before usable before available.
 * cac_time is the CAC duration, or the remaining seconds while a CAC runs (map-agent's CAC Status Report reads it
 * as such); nop_time the remaining non-occupancy seconds. */
static void pref_channel(int ch, const int *ctrl, int nctrl, const struct chstate *cs, const int *chans, int n,
			 const char *cc)
{
	static const char *const names[] = { "unknown", "", "available", "usable", "unavailable", "cac" };
	int st = DS_NONDFS, nop = 0, rem = 0, full = 0;
	void *ce, *c;

	for (int k = 0; cs && k < nctrl; k++)
		for (int i = 0; i < n; i++) {
			const struct chstate *x = &cs[i];
			static const int rank[] = { 2, 0, 1, 3, 5, 4 };	/* by DS_*: NOP > CAC > usable > unknown > available */

			if (chans[i] != ctrl[k] || x->st == DS_NONDFS)
				continue;
			if (cac_full_s(cc, ctrl[k]) > full)
				full = cac_full_s(cc, ctrl[k]);
			if (st == DS_NONDFS || rank[x->st] > rank[st])
				st = x->st;
			if (x->st == DS_NOP && x->nop_s > nop)
				nop = x->nop_s;
			if (x->st == DS_CAC && x->cac_rem_s > rem)
				rem = x->cac_rem_s;
		}
	ce = blobmsg_open_table(&out, NULL);
	blobmsg_add_u32(&out, "channel", ch);
	blobmsg_add_u32(&out, "score", 15);
	blobmsg_add_u32(&out, "dfs", st != DS_NONDFS);
	if (st != DS_NONDFS) {
		blobmsg_add_string(&out, "dfs_state", names[st]);
		blobmsg_add_u32(&out, "cac_time", (uint32_t)(st == DS_CAC ? rem : full));
		if (st == DS_NOP && nop)
			blobmsg_add_u32(&out, "nop_time", (uint32_t)nop);
	}
	c = blobmsg_open_array(&out, "ctrl_channels");
	for (int i = 0; i < nctrl; i++)
		blobmsg_add_u32(&out, NULL, ctrl[i]);
	blobmsg_close_array(&out, c);
	blobmsg_close_table(&out, ce);
}

/* opclass_preferences: computed from the allowed channel list (preference 15 for every allowed channel at 20 MHz and
 * at the radio's current width). 20/40 MHz classes list control channels; 80/160 MHz classes list the centre channel
 * of each block whose control channels are all allowed. DFS state, CAC time and NOP time per channel, read at call
 * time from wlctl (dfs_states: chan_info, dfs_status_all, dfs_ap_move), with the stock wireless.radio.dfs lists as
 * the fallback. map-agent builds its CAC Capabilities and CAC Status Report TLVs from these fields. */
static int radio_opclass_preferences(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
				     const char *method, struct blob_attr *msg)
{
	struct radio *r = radio_of_obj(obj);
	struct blob_attr *g, *t, *dg, *dt;
	char buf[256];
	int chans[64], n = 0, band5, bw, widths[2], nw;
	struct chstate cs[64];
	char cc[4];
	void *a;

	(void)method; (void)msg;
	if (!r)
		return UBUS_STATUS_NOT_FOUND;
	g = stock_get("wireless.radio", r->stock);
	t = tbl(g, r->stock, 1);
	if (!t) {
		free(g);
		return UBUS_STATUS_UNKNOWN_ERROR;
	}
	dg = stock_get("wireless.radio.dfs", r->stock);
	dt = tbl(dg, r->stock, 1);
	band5 = !strncmp(fstr(t, "band", ""), "5", 1);
	snprintf(cc, sizeof(cc), "%s", fstr(t, "country", ""));
	bw = width_mhz(fstr(t, "channel_width", ""));
	snprintf(buf, sizeof(buf), "%s", fstr(t, "allowed_channels", ""));
	for (char *p = strtok(buf, " ,"); p && n < 64; p = strtok(NULL, " ,"))
		if (atoi(p) > 0)
			chans[n++] = atoi(p);
	widths[0] = 20;
	nw = 1;
	if (bw && bw != 20)
		widths[nw++] = bw;
	if (band5)
		dfs_states(r, chans, n, cs, cc, dt);

	blob_buf_init(&out, 0);
	a = blobmsg_open_array(&out, "pref_opclass");
	for (int w = 0; w < nw; w++) {
		int done[8] = { 0 }, nd = 0;

		if (band5 && widths[w] >= 80) {
			int oc = widths[w] == 160 ? 129 : 128, nb = widths[w] / 20, open = 0;
			void *e = NULL, *ca = NULL;

			for (size_t b = 0; b < sizeof(wide_blocks) / sizeof(wide_blocks[0]); b++) {
				int ctrl[8], all = 1;

				if (wide_blocks[b].n != nb)
					continue;
				for (int i = 0; i < nb; i++) {
					ctrl[i] = wide_blocks[b].first + 4 * i;
					all &= chan_allowed(chans, n, ctrl[i]);
				}
				if (!all)
					continue;
				if (!open) {
					e = blobmsg_open_table(&out, NULL);
					blobmsg_add_u32(&out, "opclass", oc);
					blobmsg_add_u32(&out, "bandwidth", widths[w]);
					blobmsg_add_u32(&out, "txpower", 20);
					ca = blobmsg_open_array(&out, "channels");
					open = 1;
				}
				pref_channel(wide_blocks[b].centre, ctrl, nb, cs, chans, n, cc);
			}
			if (open) {
				blobmsg_close_array(&out, ca);
				blobmsg_close_table(&out, e);
			}
			continue;
		}
		for (int i = 0; i < n; i++) {
			int oc = opclass_of(band5, chans[i], widths[w], NULL), seen = 0;
			void *e, *ca;

			for (int k = 0; k < nd; k++)
				seen |= done[k] == oc;
			if (seen || nd >= 8)
				continue;
			done[nd++] = oc;
			e = blobmsg_open_table(&out, NULL);
			blobmsg_add_u32(&out, "opclass", oc);
			blobmsg_add_u32(&out, "bandwidth", widths[w]);
			blobmsg_add_u32(&out, "txpower", 20);
			ca = blobmsg_open_array(&out, "channels");
			for (int j = 0; j < n; j++) {
				if (opclass_of(band5, chans[j], widths[w], NULL) != oc)
					continue;
				pref_channel(chans[j], &chans[j], 1, band5 ? cs : NULL, chans, n, cc);
			}
			blobmsg_close_array(&out, ca);
			blobmsg_close_table(&out, e);
		}
	}
	blobmsg_close_array(&out, a);
	ubus_send_reply(ctx, rq, out.head);
	free(g);
	free(dg);
	return 0;
}

/* ---------------------------------------------------------------- wifi.ap.<if> */

static int ap_status(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
		     const char *method, struct blob_attr *msg)
{
	struct ap *p = ap_of_obj(obj);
	struct blob_attr *sg, *st, *ag, *at, *rg, *rt, *eg, *et, *xg, *xt, *s;
	struct load ld;
	int nsta = 0, bw, enabled, maxsta;
	size_t rem;

	(void)method; (void)msg;
	if (!p)
		return UBUS_STATUS_NOT_FOUND;
	sg = stock_get("wireless.ssid", p->ifname);
	st = tbl(sg, p->ifname, 1);
	ag = stock_get("wireless.accesspoint", p->stock_ap);
	at = tbl(ag, p->stock_ap, 1);
	rg = stock_get("wireless.radio", p->radio->stock);
	rt = tbl(rg, p->radio->stock, 1);
	if (!st || !at || !rt) {
		free(sg); free(ag); free(rg);
		return UBUS_STATUS_UNKNOWN_ERROR;
	}
	eg = stock_get("wireless.accesspoint.security", p->stock_ap);
	et = tbl(eg, p->stock_ap, 1);
	xg = stock_get("wireless.accesspoint.station", p->stock_ap);
	xt = tbl(xg, p->stock_ap, 1);
	if (xt)
		blobmsg_for_each_attr(s, xt, rem)
			if (blobmsg_type(s) == BLOBMSG_TYPE_TABLE && sta_is_associated(s))
				nsta++;
	bw = width_mhz(fstr(rt, "channel_width", ""));
	enabled = fint(at, "admin_state", 0) == 1 && fint(st, "admin_state", 0) == 1;
	maxsta = (int)fint(at, "max_assoc", 0);

	blob_buf_init(&out, 0);
	blobmsg_add_string(&out, "ifname", p->aobj_on && obj == &p->aobj ? p->alias : p->ifname);
	blobmsg_add_string(&out, "status", fint(st, "oper_state", 0) == 1 && fint(at, "oper_state", 0) == 1 ? "running" : "down");
	blobmsg_add_string(&out, "ssid", fstr(st, "ssid", ""));
	blobmsg_add_string(&out, "bssid", fstr(st, "bssid", fstr(st, "mac_address", "")));
	blobmsg_add_string(&out, "band", !strncmp(fstr(rt, "band", ""), "5", 1) ? "5GHz" : "2.4GHz");
	blobmsg_add_u32(&out, "channel", (uint32_t)fint(rt, "channel", 0));
	blobmsg_add_u32(&out, "bandwidth", bw ? bw : 20);
	blobmsg_add_string(&out, "standard", fstr(rt, "standard", ""));
	blobmsg_add_string(&out, "encryption", encryption_of(fstr(et, "mode", NULL)));
	blobmsg_add_u32(&out, "num_stations", nsta);
	blobmsg_add_u8(&out, "enabled", enabled);
	blobmsg_add_u32(&out, "hidden", fint(at, "public", 1) == 0);
	blobmsg_add_u32(&out, "max_stations", maxsta > 0 ? maxsta : 64);	/* stock 0 = no limit */
	/* utilization 0..255 from the busy percentage of the channel (chanim_stats, else stock medium_available; I) */
	blobmsg_add_u32(&out, "utilization", radio_load(p->radio, &ld) == 0 && ld.util ? (uint32_t)(ld.busy * 255 / 100) : 0);
	ubus_send_reply(ctx, rq, out.head);
	free(sg); free(ag); free(rg); free(xg); free(eg);
	return 0;
}

static int ap_stats(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
		    const char *method, struct blob_attr *msg)
{
	struct ap *p = ap_of_obj(obj);
	struct blob_attr *g, *t;
	static const char *const zero[] = { "tx_retrans_packets", "tx_retrans_fail_packets", "tx_retry_packets",
		"tx_multi_retry_packets", "ack_fail_packets", "aggregate_packets", "rx_unknown_packets" };

	(void)method; (void)msg;
	if (!p)
		return UBUS_STATUS_NOT_FOUND;
	g = stock_get("wireless.ssid.stats", p->ifname);
	t = tbl(g, p->ifname, 1);
	if (!t) {
		free(g);
		return UBUS_STATUS_UNKNOWN_ERROR;
	}
	blob_buf_init(&out, 0);
	blobmsg_add_u64(&out, "tx_bytes", fint(t, "tx_bytes", 0));
	blobmsg_add_u64(&out, "tx_packets", fint(t, "tx_packets", 0));
	blobmsg_add_u64(&out, "tx_unicast_packets", fint(t, "tx_unicast_packets", 0));
	blobmsg_add_u64(&out, "tx_multicast_packets", fint(t, "tx_multicast_packets", 0));
	blobmsg_add_u64(&out, "tx_broadcast_packets", fint(t, "tx_broadcast_packets", 0));
	blobmsg_add_u64(&out, "tx_error_packets", fint(t, "tx_errors", 0));
	blobmsg_add_u64(&out, "tx_dropped_packets", fint(t, "tx_discards", 0));
	blobmsg_add_u64(&out, "rx_bytes", fint(t, "rx_bytes", 0));
	blobmsg_add_u64(&out, "rx_packets", fint(t, "rx_packets", 0));
	blobmsg_add_u64(&out, "rx_unicast_packets", fint(t, "rx_unicast_packets", 0));
	blobmsg_add_u64(&out, "rx_multicast_packets", fint(t, "rx_multicast_packets", 0));
	blobmsg_add_u64(&out, "rx_broadcast_packets", fint(t, "rx_broadcast_packets", 0));
	blobmsg_add_u64(&out, "rx_error_packets", fint(t, "rx_errors", 0));
	blobmsg_add_u64(&out, "rx_dropped_packets", fint(t, "rx_discards", 0));
	for (size_t i = 0; i < sizeof(zero) / sizeof(zero[0]); i++)
		blobmsg_add_u64(&out, zero[i], 0);
	ubus_send_reply(ctx, rq, out.head);
	free(g);
	return 0;
}

enum { STA_ARG, __STA_MAX };
static const struct blobmsg_policy sta_policy[__STA_MAX] = {
	[STA_ARG] = { .name = "sta", .type = BLOBMSG_TYPE_STRING },
};

static int ap_stations_common(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
			      struct blob_attr *msg, int full)
{
	struct ap *p = ap_of_obj(obj);
	struct blob_attr *tb[__STA_MAX] = { 0 }, *xg, *xt, *sg, *st, *rg, *rt, *s;
	const char *only = NULL, *bssid;
	struct stainfo si;
	size_t rem;
	int ch, bw;
	void *a;

	if (!p)
		return UBUS_STATUS_NOT_FOUND;
	if (!msg_valid(msg))
		return UBUS_STATUS_INVALID_ARGUMENT;
	if (msg)
		blobmsg_parse(sta_policy, __STA_MAX, tb, blob_data(msg), blob_len(msg));
	if (tb[STA_ARG])
		only = blobmsg_get_string(tb[STA_ARG]);
	xg = stock_get("wireless.accesspoint.station", p->stock_ap);
	xt = tbl(xg, p->stock_ap, 1);
	sg = stock_get("wireless.ssid", p->ifname);
	st = tbl(sg, p->ifname, 1);
	rg = stock_get("wireless.radio", p->radio->stock);
	rt = tbl(rg, p->radio->stock, 1);
	bssid = fstr(st, "bssid", fstr(st, "mac_address", ""));
	ch = (int)fint(rt, "channel", 0);
	bw = width_mhz(fstr(rt, "channel_width", ""));
	if (!bw)
		bw = 20;

	blob_buf_init(&out, 0);
	a = blobmsg_open_array(&out, full ? "stations" : "assoclist");
	if (xt) {
		blobmsg_for_each_attr(s, xt, rem) {
			void *e, *d;
			long long rssi, ravg;
			int have_si;

			if (blobmsg_type(s) != BLOBMSG_TYPE_TABLE || !sta_is_associated(s))
				continue;
			if (only && strcasecmp(only, blobmsg_name(s)))
				continue;
			if (!full) {
				blobmsg_add_string(&out, NULL, blobmsg_name(s));
				continue;
			}
			rssi = fint(s, "last_rssi", fint(s, "rssi", -100));
			have_si = sta_info_read(p->ifname, blobmsg_name(s), &si) == 0;
			ravg = fint(s, "av_rssi", rssi);
			if (!rssi_ok(rssi) && have_si && si.has_rssi)
				rssi = si.rssi;
			if (!rssi_ok(ravg))
				ravg = rssi;
			e = blobmsg_open_table(&out, NULL);
			blobmsg_add_string(&out, "macaddr", blobmsg_name(s));
			blobmsg_add_string(&out, "bssid", bssid);
			blobmsg_add_u32(&out, "channel", ch);
			blobmsg_add_u32(&out, "rssi", (uint32_t)(int32_t)rssi);
			blobmsg_add_u32(&out, "rssi_avg", (uint32_t)(int32_t)ravg);
			blobmsg_add_u64(&out, "in_network", (uint64_t)fint(s, "assoc_time", 0));
			blobmsg_add_u32(&out, "maxrate", (uint32_t)(fint(s, "tx_phy_rate", 0) / 1000));
			d = blobmsg_open_table(&out, "stats");
			blobmsg_add_u64(&out, "tx_total_pkts", (uint64_t)fint(s, "tx_packets", 0));
			blobmsg_add_u64(&out, "tx_total_bytes", (uint64_t)fint(s, "tx_bytes", 0));
			blobmsg_add_u64(&out, "tx_failures", (uint64_t)fint(s, "tx_noack_failures", 0));
			blobmsg_add_u64(&out, "tx_pkts_retries", 0);
			blobmsg_add_u64(&out, "rx_data_pkts", (uint64_t)fint(s, "rx_packets", 0));
			blobmsg_add_u64(&out, "rx_data_bytes", (uint64_t)fint(s, "rx_bytes", 0));
			blobmsg_add_u64(&out, "rx_failures", (uint64_t)fint(s, "rx_sec_failures", 0));
			blobmsg_close_table(&out, d);
			if (have_si) {
				add_rate("tx_rate_latest", si.tx_kbps, si.tx_rspec, si.rspec, bw);
				add_rate("rx_rate_latest", si.rx_kbps, si.rx_rspec, si.rspec, bw);
			} else {
				long long tk = fint(s, "tx_phy_rate", 0), rk = fint(s, "rx_phy_rate", 0);

				add_rate("tx_rate_latest", tk > 0 && tk < 0xffffffffLL ? (unsigned int)tk : 0, 0, 0, bw);
				add_rate("rx_rate_latest", rk > 0 && rk < 0xffffffffLL ? (unsigned int)rk : 0, 0, 0, bw);
			}
			blobmsg_close_table(&out, e);
		}
	}
	blobmsg_close_array(&out, a);
	ubus_send_reply(ctx, rq, out.head);
	free(xg); free(sg); free(rg);
	return 0;
}

static int ap_stations(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
		       const char *method, struct blob_attr *msg)
{
	(void)method;
	return ap_stations_common(ctx, obj, rq, msg, 1);
}

static int ap_assoclist(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
			const char *method, struct blob_attr *msg)
{
	(void)method;
	return ap_stations_common(ctx, obj, rq, msg, 0);
}

/* ---------------------------------------------------------------- association control (block_sta)
 * Stock store (read from the MR21.1 hostapd, sha256 f0f852aa…): `acl deny` (0x7DB48) and
 * `acl delete` (0x7DB24) set and clear only the *dynamic* bit of an entry in hostapd's per-AP ACL array. The user's
 * own acl_deny_list/acl_accept_list entries (the static bit, from UCI; 0x77EE8) are never removed by them, dynamic
 * entries are never written to UCI (0x78510), and they live in hostapd's memory only. The deny works in the stock
 * default acl_mode 'unlock' and kicks an associated STA (0x4724C).
 * The shim keeps its own runtime list per AP: an entry it added itself ("owned") is deleted again on unblock, on
 * expiry, at exit (SIGTERM) and by the next start after a crash or by `-C` (prerm), from the state file. A MAC that is
 * already on the AP's deny_list or dynamic_deny_list (the user's list, or the stock band steering's) is listed for
 * map-agent but never sent to hostapd, so its release can't remove someone else's entry. Every entry ends by itself
 * after the optional validity (block_sta "validity", seconds; map-agent sends none and keeps its own timers) or the
 * safety ceiling (block_max_s, default 24 h, 0 = none; WIFIMNGR_TCH_BLOCK_MAX_S). Nothing goes to UCI. */
static const char *state_dir = "/var/run/wifimngr-tch";
static int block_max_s = 86400;
static struct uloop_timeout blk_timer;

static int acl_call(const char *stock_ap, const char *mac, const char *method)
{
	blob_buf_init(&req, 0);
	blobmsg_add_string(&req, "name", stock_ap);
	blobmsg_add_string(&req, "macaddr", mac);
	return stock_call("wireless.accesspoint.acl", method);
}

/* 1 when mac is a word of the space-separated list s (any case) */
static int in_maclist(const char *s, const char *mac)
{
	while (s && *s) {
		while (*s == ' ')
			s++;
		if (!strncasecmp(s, mac, 17) && (s[17] == ' ' || !s[17]))
			return 1;
		while (*s && *s != ' ')
			s++;
	}
	return 0;
}

/* 1 when the stock ACL already denies mac on this AP (acl get {name} -> {<ap>: {deny_list, dynamic_deny_list}},
 * reply builder 0x81618); 0 otherwise or when the stock reply is missing */
static int acl_denied(struct ap *p, const char *mac)
{
	struct blob_attr *g = stock_get("wireless.accesspoint.acl", p->stock_ap);
	struct blob_attr *t = tbl(g, p->stock_ap, 1);
	int r = in_maclist(fstr(t, "deny_list", ""), mac) || in_maclist(fstr(t, "dynamic_deny_list", ""), mac);

	free(g);
	return r;
}

static void blk_path(char *b, size_t n, int tmp)
{
	snprintf(b, n, "%s/blocks%s", state_dir, tmp ? ".tmp" : "");
}

/* the owned entries, one "<stock_ap> <mac>" per line, so a later start or -C can delete them from hostapd */
static void blk_save(void)
{
	char path[256], tmp[256];
	FILE *f;
	int n = 0;

	blk_path(path, sizeof(path), 0);
	blk_path(tmp, sizeof(tmp), 1);
	for (int i = 0; i < naps; i++)
		for (int k = 0; k < aps[i].nblocked; k++)
			n += aps[i].blocked[k].owned;
	if (!n) {
		unlink(path);
		return;
	}
	mkdir(state_dir, 0700);
	if (!(f = fopen(tmp, "w"))) {
		logm("cannot write %s: %s", tmp, strerror(errno));
		return;
	}
	for (int i = 0; i < naps; i++)
		for (int k = 0; k < aps[i].nblocked; k++)
			if (aps[i].blocked[k].owned)
				fprintf(f, "%s %s\n", aps[i].stock_ap, aps[i].blocked[k].mac);
	if (fclose(f) || rename(tmp, path))
		logm("cannot write %s: %s", path, strerror(errno));
}

/* delete every entry the state file names (a previous instance's blocks), then the file; returns the count */
static int blk_release_file(void)
{
	char path[256], line[64], apn[16], mac[18];
	FILE *f;
	int n = 0;

	blk_path(path, sizeof(path), 0);
	if (!(f = fopen(path, "r")))
		return 0;
	while (fgets(line, sizeof(line), f))
		if (sscanf(line, "%15s %17s", apn, mac) == 2 && valid_mac(mac) && !acl_call(apn, mac, "delete"))
			n++;
	fclose(f);
	unlink(path);
	if (n)
		logm("released %d block(s) left by a previous instance", n);
	return n;
}

static void blk_remove(struct ap *p, int i, const char *why)
{
	struct blk *b = &p->blocked[i];

	if (b->owned)
		acl_call(p->stock_ap, b->mac, "delete");
	logm("%s: %s released (%s)", p->ifname, b->mac, why);
	memmove(b, b + 1, (size_t)(--p->nblocked - i) * sizeof(*b));
}

static void blk_arm(void)
{
	long long next = 0, now = now_ms();

	for (int i = 0; i < naps; i++)
		for (int k = 0; k < aps[i].nblocked; k++)
			if (aps[i].blocked[k].expiry_ms && (!next || aps[i].blocked[k].expiry_ms < next))
				next = aps[i].blocked[k].expiry_ms;
	if (!next) {
		uloop_timeout_cancel(&blk_timer);
		return;
	}
	uloop_timeout_set(&blk_timer, next > now ? (int)(next - now < 0x7fffffff ? next - now : 0x7fffffff) : 0);
}

static void blk_expire(struct uloop_timeout *t)
{
	long long now = now_ms();
	int changed = 0;

	(void)t;
	for (int i = 0; i < naps; i++)
		for (int k = 0; k < aps[i].nblocked;)
			if (aps[i].blocked[k].expiry_ms && aps[i].blocked[k].expiry_ms <= now) {
				blk_remove(&aps[i], k, "validity expired");
				changed = 1;
			} else
				k++;
	if (changed)
		blk_save();
	blk_arm();
}

/* at exit: every owned entry goes; the user's list is what remains in hostapd */
static void blk_release_all(void)
{
	for (int i = 0; i < naps; i++)
		while (aps[i].nblocked)
			blk_remove(&aps[i], aps[i].nblocked - 1, "shim exit");
	blk_save();
}

/* blocked_stas: the STAs on this shim's list (map-agent assoc_ctrl_apply_restriction unblocks any listed MAC it
 * doesn't hold itself, so the user's ACL entries are never reported) */
static int ap_blocked_stas(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
			   const char *method, struct blob_attr *msg)
{
	struct ap *p = ap_of_obj(obj);
	void *a;
	int i;

	(void)method; (void)msg;
	if (!p)
		return UBUS_STATUS_NOT_FOUND;
	blob_buf_init(&out, 0);
	a = blobmsg_open_array(&out, "blocked");
	for (i = 0; i < p->nblocked; i++)
		blobmsg_add_string(&out, NULL, p->blocked[i].mac);
	blobmsg_close_array(&out, a);
	ubus_send_reply(ctx, rq, out.head);
	return 0;
}

/* disconnect {sta, reason} -> wireless.accesspoint.station deauth {name, macaddr, reason} (the stock legacy-steer
 * path, multiap_agent_sta_steer.lua map_legacy_sta_steer) */
enum { DIS_STA, DIS_REASON, __DIS_MAX };
static const struct blobmsg_policy dis_policy[__DIS_MAX] = {
	[DIS_STA] = { .name = "sta", .type = BLOBMSG_TYPE_STRING },
	[DIS_REASON] = { .name = "reason", .type = BLOBMSG_TYPE_INT32 },
};

static int ap_disconnect(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
			 const char *method, struct blob_attr *msg)
{
	struct ap *p = ap_of_obj(obj);
	struct blob_attr *tb[__DIS_MAX] = { 0 };
	const char *sta;

	(void)ctx; (void)rq; (void)method;
	if (!p)
		return UBUS_STATUS_NOT_FOUND;
	if (!msg_valid(msg))
		return UBUS_STATUS_INVALID_ARGUMENT;
	blobmsg_parse(dis_policy, __DIS_MAX, tb, blob_data(msg), blob_len(msg));
	sta = tb[DIS_STA] ? blobmsg_get_string(tb[DIS_STA]) : NULL;
	if (!valid_mac(sta))
		return UBUS_STATUS_INVALID_ARGUMENT;
	blob_buf_init(&req, 0);
	blobmsg_add_string(&req, "name", p->stock_ap);
	blobmsg_add_string(&req, "macaddr", sta);
	blobmsg_add_u32(&req, "reason", tb[DIS_REASON] ? blobmsg_get_u32(tb[DIS_REASON]) : 1);
	return stock_call("wireless.accesspoint.station", "deauth");
}

/* block_sta {client, block, band, validity} -> wireless.accesspoint.acl deny|delete {name, macaddr} (the stock
 * association control path, ieee1905_set.lua map_apply_acl). block 1: a new MAC is checked against the stock list
 * first (acl get); a MAC this shim owns gets deny again (hostapd loses dynamic entries on a restart) and a new
 * validity. block 0: only an owned entry is deleted; a MAC not on the shim's list is left alone. */
enum { BLK_CLIENT, BLK_BLOCK, BLK_VALIDITY, __BLK_MAX };
static const struct blobmsg_policy blk_policy[__BLK_MAX] = {
	[BLK_CLIENT] = { .name = "client", .type = BLOBMSG_TYPE_STRING },
	[BLK_BLOCK] = { .name = "block", .type = BLOBMSG_TYPE_INT32 },
	[BLK_VALIDITY] = { .name = "validity", .type = BLOBMSG_TYPE_INT32 },
};

static int ap_block_sta(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
			const char *method, struct blob_attr *msg)
{
	struct ap *p = ap_of_obj(obj);
	struct blob_attr *tb[__BLK_MAX] = { 0 };
	struct blk *b;
	char mac[18];
	long long v;
	int block, i, ret;

	(void)ctx; (void)rq; (void)method;
	if (!p)
		return UBUS_STATUS_NOT_FOUND;
	if (!msg_valid(msg))
		return UBUS_STATUS_INVALID_ARGUMENT;
	blobmsg_parse(blk_policy, __BLK_MAX, tb, blob_data(msg), blob_len(msg));
	if (!tb[BLK_CLIENT] || !valid_mac(blobmsg_get_string(tb[BLK_CLIENT])))
		return UBUS_STATUS_INVALID_ARGUMENT;
	for (i = 0; i < 17; i++)
		mac[i] = tolower((unsigned char)blobmsg_get_string(tb[BLK_CLIENT])[i]);
	mac[17] = 0;
	block = tb[BLK_BLOCK] ? !!blobmsg_get_u32(tb[BLK_BLOCK]) : 1;
	v = tb[BLK_VALIDITY] ? (int32_t)blobmsg_get_u32(tb[BLK_VALIDITY]) : 0;
	if (v < 0)
		return UBUS_STATUS_INVALID_ARGUMENT;
	if (block_max_s > 0 && (!v || v > block_max_s))
		v = block_max_s;
	for (i = 0; i < p->nblocked && strcmp(p->blocked[i].mac, mac); i++)
		;
	if (!block) {
		if (i < p->nblocked) {
			blk_remove(p, i, "unblock");
			blk_save();
			blk_arm();
		}
		return 0;
	}
	if (i == p->nblocked) {
		if (p->nblocked == MAX_BLOCKED)
			return UBUS_STATUS_NO_DATA;
		b = &p->blocked[p->nblocked];
		memset(b, 0, sizeof(*b));
		memcpy(b->mac, mac, sizeof(mac));
		b->owned = !acl_denied(p, mac);
		if (b->owned && (ret = acl_call(p->stock_ap, mac, "deny")))
			return ret;
		p->nblocked++;
		if (!b->owned)
			logm("%s: %s is already on the stock ACL deny list; listed, not sent", p->ifname, mac);
	} else {
		b = &p->blocked[i];
		if (b->owned && (ret = acl_call(p->stock_ap, mac, "deny")))
			return ret;
	}
	b->expiry_ms = v ? now_ms() + v * 1000 : 0;
	blk_save();
	blk_arm();
	return 0;
}

/* request_btm {sta, target_ap[{bssid, bssid_info, reg, channel, phy}], mode, disassoc_tmo, validity_int,
 * dialog_token} -> wireless.accesspoint.station send_bss_transition_request {name, macaddr, validity_interval,
 * abridged, disassoc_timer, target_bss_list[{bssid, channel}]} (the stock BTM path, map_btm_sta_steer).
 * mode is the 802.11 request-mode bitmap (bit 1 abridged); stock hostapd sets the request mode itself (4, O).
 * Both timers are passed through in beacon intervals, as map-agent computes them (stock units U). */
enum { BTM_STA, BTM_TARGETS, BTM_MODE, BTM_DISASSOC, BTM_VALIDITY, __BTM_MAX };
static const struct blobmsg_policy btm_policy[__BTM_MAX] = {
	[BTM_STA] = { .name = "sta", .type = BLOBMSG_TYPE_STRING },
	[BTM_TARGETS] = { .name = "target_ap", .type = BLOBMSG_TYPE_ARRAY },
	[BTM_MODE] = { .name = "mode", .type = BLOBMSG_TYPE_INT32 },
	[BTM_DISASSOC] = { .name = "disassoc_tmo", .type = BLOBMSG_TYPE_INT32 },
	[BTM_VALIDITY] = { .name = "validity_int", .type = BLOBMSG_TYPE_INT32 },
};
enum { TGT_BSSID, TGT_CHANNEL, __TGT_MAX };
static const struct blobmsg_policy tgt_policy[__TGT_MAX] = {
	[TGT_BSSID] = { .name = "bssid", .type = BLOBMSG_TYPE_STRING },
	[TGT_CHANNEL] = { .name = "channel", .type = BLOBMSG_TYPE_INT32 },
};

static int ap_request_btm(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
			  const char *method, struct blob_attr *msg)
{
	struct ap *p = ap_of_obj(obj);
	struct blob_attr *tb[__BTM_MAX] = { 0 }, *tg[__TGT_MAX], *c;
	const char *sta;
	int n = 0;
	size_t rem;
	void *a, *e;

	(void)ctx; (void)rq; (void)method;
	if (!p)
		return UBUS_STATUS_NOT_FOUND;
	if (!msg_valid(msg))
		return UBUS_STATUS_INVALID_ARGUMENT;
	blobmsg_parse(btm_policy, __BTM_MAX, tb, blob_data(msg), blob_len(msg));
	sta = tb[BTM_STA] ? blobmsg_get_string(tb[BTM_STA]) : NULL;
	if (!valid_mac(sta))
		return UBUS_STATUS_INVALID_ARGUMENT;
	blob_buf_init(&req, 0);
	blobmsg_add_string(&req, "name", p->stock_ap);
	blobmsg_add_string(&req, "macaddr", sta);
	if (tb[BTM_VALIDITY])
		blobmsg_add_u32(&req, "validity_interval", blobmsg_get_u32(tb[BTM_VALIDITY]));
	blobmsg_add_u32(&req, "abridged", tb[BTM_MODE] ? !!(blobmsg_get_u32(tb[BTM_MODE]) & 0x02) : 1);
	if (tb[BTM_DISASSOC])
		blobmsg_add_u32(&req, "disassoc_timer", blobmsg_get_u32(tb[BTM_DISASSOC]));
	a = blobmsg_open_array(&req, "target_bss_list");
	if (tb[BTM_TARGETS]) {
		blobmsg_for_each_attr(c, tb[BTM_TARGETS], rem) {
			if (blobmsg_type(c) != BLOBMSG_TYPE_TABLE)
				continue;
			memset(tg, 0, sizeof(tg));
			blobmsg_parse(tgt_policy, __TGT_MAX, tg, blobmsg_data(c), blobmsg_data_len(c));
			if (!tg[TGT_BSSID] || !valid_mac(blobmsg_get_string(tg[TGT_BSSID])))
				continue;
			e = blobmsg_open_table(&req, NULL);
			blobmsg_add_string(&req, "bssid", blobmsg_get_string(tg[TGT_BSSID]));
			blobmsg_add_u32(&req, "channel", tg[TGT_CHANNEL] ? blobmsg_get_u32(tg[TGT_CHANNEL]) : 0);
			blobmsg_close_table(&req, e);
			n++;
		}
	}
	blobmsg_close_array(&req, a);
	if (!n)
		return UBUS_STATUS_INVALID_ARGUMENT;
	return stock_call("wireless.accesspoint.station", "send_bss_transition_request");
}

/* request_neighbor {client, opclass, channel, bssid, mode, duration, reporting_detail, ssid,
 * channel_report[{opclass, channels[]}], request_element[]} -> wireless.accesspoint.station
 * send_beacon_report_request {name, macaddr, mode, max_duration, ssid, report_detail, target_bss_list[{bssid,
 * channel, rclass, ap_operating_class_list[{operating_class, channel_list[]}]}]}. Stock handler (disassembly, hostapd
 * f0f852aa the functions at 0x84994/0x842b0): mode only "active" (default) or "passive", max_duration default 100, timeout
 * default 5000; each target needs bssid and channel. request_element has no stock field and is dropped. The
 * report itself arrives as the stock wireless.accesspoint.station.beacon_report event (ev_bcn: a frame-rx action). */
enum { BCN_CLIENT, BCN_OPCLASS, BCN_CHANNEL, BCN_BSSID, BCN_MODE, BCN_DURATION, BCN_DETAIL, BCN_SSID, BCN_REPORTS,
       __BCN_MAX };
static const struct blobmsg_policy bcn_policy[__BCN_MAX] = {
	[BCN_CLIENT] = { .name = "client", .type = BLOBMSG_TYPE_STRING },
	[BCN_OPCLASS] = { .name = "opclass", .type = BLOBMSG_TYPE_INT32 },
	[BCN_CHANNEL] = { .name = "channel", .type = BLOBMSG_TYPE_INT32 },
	[BCN_BSSID] = { .name = "bssid", .type = BLOBMSG_TYPE_STRING },
	[BCN_MODE] = { .name = "mode", .type = BLOBMSG_TYPE_STRING },
	[BCN_DURATION] = { .name = "duration", .type = BLOBMSG_TYPE_INT32 },
	[BCN_DETAIL] = { .name = "reporting_detail", .type = BLOBMSG_TYPE_INT32 },
	[BCN_SSID] = { .name = "ssid", .type = BLOBMSG_TYPE_STRING },
	[BCN_REPORTS] = { .name = "channel_report", .type = BLOBMSG_TYPE_ARRAY },
};
enum { REP_OPCLASS, REP_CHANNELS, __REP_MAX };
static const struct blobmsg_policy rep_policy[__REP_MAX] = {
	[REP_OPCLASS] = { .name = "opclass", .type = BLOBMSG_TYPE_INT32 },
	[REP_CHANNELS] = { .name = "channels", .type = BLOBMSG_TYPE_ARRAY },
};

static int ap_request_neighbor(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
			       const char *method, struct blob_attr *msg)
{
	struct ap *p = ap_of_obj(obj);
	struct blob_attr *tb[__BCN_MAX] = { 0 }, *rp[__REP_MAX], *c, *ch;
	const char *sta, *bssid = "ff:ff:ff:ff:ff:ff", *mode = "active";
	size_t rem, rem2;
	void *a, *e, *l, *o, *cl;

	(void)ctx; (void)rq; (void)method;
	if (!p)
		return UBUS_STATUS_NOT_FOUND;
	if (!msg_valid(msg))
		return UBUS_STATUS_INVALID_ARGUMENT;
	blobmsg_parse(bcn_policy, __BCN_MAX, tb, blob_data(msg), blob_len(msg));
	sta = tb[BCN_CLIENT] ? blobmsg_get_string(tb[BCN_CLIENT]) : NULL;
	if (!valid_mac(sta))
		return UBUS_STATUS_INVALID_ARGUMENT;
	if (tb[BCN_BSSID]) {
		bssid = blobmsg_get_string(tb[BCN_BSSID]);
		if (!valid_mac(bssid))
			return UBUS_STATUS_INVALID_ARGUMENT;
	}
	if (tb[BCN_MODE]) {
		mode = blobmsg_get_string(tb[BCN_MODE]);
		if (strcmp(mode, "active") && strcmp(mode, "passive"))
			return UBUS_STATUS_INVALID_ARGUMENT;	/* stock refuses anything else (no "table" mode) */
	}
	blob_buf_init(&req, 0);
	blobmsg_add_string(&req, "name", p->stock_ap);
	blobmsg_add_string(&req, "macaddr", sta);
	blobmsg_add_string(&req, "mode", mode);
	if (tb[BCN_DURATION])
		blobmsg_add_u32(&req, "max_duration", blobmsg_get_u32(tb[BCN_DURATION]));
	if (tb[BCN_SSID])
		blobmsg_add_string(&req, "ssid", blobmsg_get_string(tb[BCN_SSID]));
	if (tb[BCN_DETAIL])
		blobmsg_add_u32(&req, "report_detail", blobmsg_get_u32(tb[BCN_DETAIL]));
	a = blobmsg_open_array(&req, "target_bss_list");
	e = blobmsg_open_table(&req, NULL);
	blobmsg_add_string(&req, "bssid", bssid);
	blobmsg_add_u32(&req, "channel", tb[BCN_CHANNEL] ? blobmsg_get_u32(tb[BCN_CHANNEL]) : 0);
	if (tb[BCN_OPCLASS])
		blobmsg_add_u32(&req, "rclass", blobmsg_get_u32(tb[BCN_OPCLASS]));
	if (tb[BCN_REPORTS]) {
		l = blobmsg_open_array(&req, "ap_operating_class_list");
		blobmsg_for_each_attr(c, tb[BCN_REPORTS], rem) {
			if (blobmsg_type(c) != BLOBMSG_TYPE_TABLE)
				continue;
			memset(rp, 0, sizeof(rp));
			blobmsg_parse(rep_policy, __REP_MAX, rp, blobmsg_data(c), blobmsg_data_len(c));
			if (!rp[REP_OPCLASS])
				continue;
			o = blobmsg_open_table(&req, NULL);
			blobmsg_add_u32(&req, "operating_class", blobmsg_get_u32(rp[REP_OPCLASS]));
			cl = blobmsg_open_array(&req, "channel_list");
			if (rp[REP_CHANNELS])
				blobmsg_for_each_attr(ch, rp[REP_CHANNELS], rem2)
					if (blobmsg_type(ch) == BLOBMSG_TYPE_INT32)
						blobmsg_add_u32(&req, NULL, blobmsg_get_u32(ch));
			blobmsg_close_array(&req, cl);
			blobmsg_close_table(&req, o);
		}
		blobmsg_close_array(&req, l);
	}
	blobmsg_close_table(&req, e);
	blobmsg_close_array(&req, a);
	return stock_call("wireless.accesspoint.station", "send_beacon_report_request");
}

static int not_supported(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
			 const char *method, struct blob_attr *msg)
{
	(void)ctx; (void)rq; (void)msg;
	if (verbose)
		fprintf(stderr, "wifimngr-tch: %s %s: not supported yet\n", obj->name, method);
	return UBUS_STATUS_NOT_SUPPORTED;
}

/* ------------------------------------------------- scan_ex, start_cac, stop_cac (wlctl; DJA0231 probes 17 Oct 2026)
 * Firmware facts (dongle ROM disassembly; DJA0231 probes): while the AP serves a DFS channel, `wl scan` is rejected for more
 * than one channel per request, within 10 s of the last accepted scan, and for a dwell over 20 ms off-channel. So on
 * a DFS home channel scan_ex runs one channel per request, 10.5 s apart, passive 20 ms off-channel; elsewhere one
 * request for all channels. Results are read with `wlctl scanresults` (the stock bsslist doesn't take them in) and
 * merged into scanresults. At the end: a "survey" event for the home channel when it was scanned (noise and
 * utilization from chanim_stats, else the stock acs.channel_stats) and one for each other scanned channel whose
 * request was accepted and that has a row in `chanim_stats all` (noise and busy percentage the firmware kept from
 * that scan), then "scan_finished", whose data lists the channels whose request was rejected as "not_scanned"
 * (easymesh-agent with iopsys-mapagent-scan-not-scanned.diff reports them with status 0x04; a stock map-agent
 * ignores the data); "scan_aborted" when every request was rejected or the DFS mover got busy mid-scan (map-agent
 * reports status 0x05 then).
 * start_cac -> `dfs_ap_move <chanspec>` (background CAC on the 3+1 core, then the AP moves; cac-start/cac-end
 * events), stop_cac -> `dfs_ap_move -1` (abort, stock wl usage text).
 * The stalled mover: a CAC request can wait in move status 4
 * forever; nothing times it out and `-1`/`-2` do nothing there. So: no CAC within cac_gap_ms of an off-channel scan,
 * no CAC and no scan while the mover is busy (2, 4 or unreadable), status 4 for cac_stall_ms ends the CAC with
 * success 0 ("mover stalled"), and the only reset, a radio restart, runs only with -R. */
static int scan_step_ms = 10500, scan_collect_ms = 1500, cac_poll_ms = 3000;

static int is_dfs_ch(int ch) { return ch >= 52 && ch <= 144; }

/* the current channel of R (0 if unknown); band5 = a 5 GHz radio */
static int radio_info(struct radio *r, int *band5)
{
	struct blob_attr *g = stock_get("wireless.radio", r->stock), *t = tbl(g, r->stock, 1);
	int ch = (int)fint(t, "channel", 0);

	if (band5)
		*band5 = strstr(fstr(t, "band", ""), "5") != NULL;
	free(g);
	return ch;
}

static void send_radio_event(struct radio *r, const char *event, int channel, int bw, const char *success)
{
	void *d;

	blob_buf_init(&out, 0);
	blobmsg_add_string(&out, "ifname", r->name);
	blobmsg_add_string(&out, "event", event);
	d = blobmsg_open_table(&out, "data");
	if (channel > 0)
		blobmsg_add_u32(&out, "channel", (uint32_t)channel);
	if (bw > 0)
		blobmsg_add_u32(&out, "bandwidth", (uint32_t)bw);
	if (success)
		blobmsg_add_string(&out, "success", success);
	blobmsg_close_table(&out, d);
	ubus_send_event(srv, "wifi.radio", out.head);
}

/* "survey" {channel, noise, utilization} (map-agent wifi_radio_handle_survey_evt: all three INT32, utilization in
 * percent) for the home channel: chanim_stats of the current chanspec, else the stock acs.channel_stats
 * (100 - medium_available). Off-channel scans have no utilization source on stock (U), so no event for them. */
static void send_survey(struct radio *r, int home)
{
	struct load ld;
	void *d;

	if (radio_load(r, &ld) || !ld.util) {
		if (verbose)
			fprintf(stderr, "wifimngr-tch: %s no survey for channel %d (no channel load source)\n", r->name, home);
		return;
	}
	blob_buf_init(&out, 0);
	blobmsg_add_string(&out, "ifname", r->name);
	blobmsg_add_string(&out, "event", "survey");
	d = blobmsg_open_table(&out, "data");
	blobmsg_add_u32(&out, "channel", (uint32_t)home);
	blobmsg_add_u32(&out, "noise", (uint32_t)ld.noise);
	blobmsg_add_u32(&out, "utilization", (uint32_t)ld.busy);
	blobmsg_close_table(&out, d);
	ubus_send_event(srv, "wifi.radio", out.head);
}

/* "survey" for an off-channel scanned channel: the noise and busy percentage `chanim_stats all` kept (I: from the
 * scan just done, since the request for the channel was accepted). Read once per scan; no event for a channel
 * without a row or without its cca line (map-agent needs all three fields). Returns the number of events. */
static int send_offchannel_surveys(struct radio *r, int home)
{
	static char o[8192];
	static int noise[MAX_CH], util[MAX_CH];
	const char *const args[] = { "chanim_stats", "all", NULL };
	int sent = 0;

	if (wl_cmd(r->name, o, sizeof(o), args) != 0 || parse_chanim_all(o, noise, util) <= 0)
		return 0;
	for (int i = 0; i < r->scan_n; i++) {
		int ch = r->scan_ch[i];
		void *d;
		int dup = 0;

		for (int j = 0; j < i; j++)
			dup |= r->scan_ch[j] == ch;
		if (dup || ch == home || r->scan_rej[i] || ch >= MAX_CH || !noise[ch] || util[ch] < 0)
			continue;
		blob_buf_init(&out, 0);
		blobmsg_add_string(&out, "ifname", r->name);
		blobmsg_add_string(&out, "event", "survey");
		d = blobmsg_open_table(&out, "data");
		blobmsg_add_u32(&out, "channel", (uint32_t)ch);
		blobmsg_add_u32(&out, "noise", (uint32_t)noise[ch]);
		blobmsg_add_u32(&out, "utilization", (uint32_t)util[ch]);
		blobmsg_close_table(&out, d);
		ubus_send_event(srv, "wifi.radio", out.head);
		sent++;
	}
	return sent;
}

/* "scan_finished" with data.not_scanned = the channels whose request was rejected (none: empty data) */
static int send_scan_finished(struct radio *r, char *list, size_t ll)
{
	void *d, *a = NULL;
	size_t l = 0;
	int n = 0;

	list[0] = 0;
	blob_buf_init(&out, 0);
	blobmsg_add_string(&out, "ifname", r->name);
	blobmsg_add_string(&out, "event", "scan_finished");
	d = blobmsg_open_table(&out, "data");
	for (int i = 0; i < r->scan_n; i++) {
		int dup = 0;

		if (!r->scan_rej[i])
			continue;
		for (int j = 0; j < i; j++)
			dup |= r->scan_rej[j] && r->scan_ch[j] == r->scan_ch[i];
		if (dup)
			continue;
		if (!a)
			a = blobmsg_open_array(&out, "not_scanned");
		blobmsg_add_u32(&out, NULL, (uint32_t)r->scan_ch[i]);
		if (l + 6 < ll)
			l += (size_t)snprintf(list + l, ll - l, "%s%d", n ? "," : "", r->scan_ch[i]);
		n++;
	}
	if (a)
		blobmsg_close_array(&out, a);
	blobmsg_close_table(&out, d);
	ubus_send_event(srv, "wifi.radio", out.head);
	return n;
}

/* parse `wlctl scanresults` text into r->bss (update by BSSID) */
static void scan_collect(struct radio *r)
{
	static char buf[16384];
	const char *const args[] = { "scanresults", NULL };
	struct wlbss cur;
	char *line, *save = NULL;
	int have = 0;

	if (wl_cmd(r->name, buf, sizeof(buf), args) != 0)
		return;
	memset(&cur, 0, sizeof(cur));
	for (line = strtok_r(buf, "\n", &save); ; line = strtok_r(NULL, "\n", &save)) {
		if (!line || !strncmp(line, "SSID: ", 6)) {
			if (have && valid_mac(cur.bssid) && cur.channel > 0) {
				int i;

				for (i = 0; i < r->nbss && strcmp(r->bss[i].bssid, cur.bssid); i++)
					;
				if (i == r->nbss) {
					if (r->nbss < MAX_WLBSS)
						r->nbss++;
					else {	/* replace the oldest */
						i = 0;
						for (int j = 1; j < MAX_WLBSS; j++)
							if (r->bss[j].ts < r->bss[i].ts)
								i = j;
					}
				}
				cur.ts = time(NULL);
				r->bss[i] = cur;
			}
			if (!line)
				break;
			memset(&cur, 0, sizeof(cur));
			cur.bandwidth = 20;
			cur.rssi = -100;
			have = 1;
			{
				const char *q1 = strchr(line, '"'), *q2 = strrchr(line, '"');

				if (q1 && q2 > q1) {
					size_t l = (size_t)(q2 - q1 - 1);

					if (l > 32)
						l = 32;
					memcpy(cur.ssid, q1 + 1, l);
					cur.ssid[l] = 0;
					for (size_t k = 0; k < l; k++)
						if ((unsigned char)cur.ssid[k] < 0x20)
							cur.ssid[k] = '?';
				}
			}
			continue;
		}
		if (!have)
			continue;
		char *p;
		if ((p = strstr(line, "RSSI: ")))
			cur.rssi = atoi(p + 6);
		if ((p = strstr(line, "BSSID: "))) {
			int k;

			for (k = 0; k < 17 && p[7 + k]; k++)
				cur.bssid[k] = (char)tolower((unsigned char)p[7 + k]);
			cur.bssid[k] = 0;
		}
		if ((p = strstr(line, "Chanspec: ")) && (p = strstr(p, "MHz")) && p > line) {
			char *q = p;

			while (q > line && isdigit((unsigned char)q[-1]))
				q--;
			if (q < p && atoi(q) >= 20 && atoi(q) <= 160)
				cur.bandwidth = atoi(q);
		}
		if ((p = strstr(line, "Primary channel: ")))
			cur.channel = atoi(p + 17);
	}
}

static void scan_end(struct radio *r, int aborted, const char *why)
{
	char ns[160] = "";
	int nsv = 0;

	if (!aborted) {
		int home = radio_info(r, NULL);

		for (int i = 0; i < r->scan_n; i++)
			if (r->scan_ch[i] == home) {
				send_survey(r, home);
				break;
			}
		nsv = send_offchannel_surveys(r, home);
		send_scan_finished(r, ns, sizeof(ns));
	} else
		send_radio_event(r, "scan_aborted", 0, 0, NULL);
	logm("%s scan_ex %s: %d of %d requests sent, %d rejected, %d BSS cached, %d off-channel surveys%s%s%s%s", r->name,
	     aborted ? "aborted" : "done", r->scan_sent, r->scan_multi ? 1 : r->scan_n, r->scan_rejected, r->nbss, nsv,
	     *ns ? ", not scanned: " : "", ns, why ? ": " : "", why ? why : "");
	r->scan_n = 0;
	r->scan_collect = 0;
}

static void scan_timer(struct uloop_timeout *t)
{
	struct radio *r = container_of(t, struct radio, scan_t);
	char ch[400], dwell[8] = "20", outb[256];
	int home, band5 = 0, off = 0;

	if (r->scan_collect) {		/* the previous request has had time: read its results */
		scan_collect(r);
		r->scan_collect = 0;
		if (r->scan_i >= r->scan_n) {
			scan_end(r, r->scan_sent && r->scan_rejected == r->scan_sent,
				 r->scan_sent && r->scan_rejected == r->scan_sent ? "every request rejected" : NULL);
			return;
		}
		uloop_timeout_set(t, r->scan_multi ? 0 : scan_step_ms - scan_collect_ms);
		return;
	}
	home = radio_info(r, &band5);
	if (band5) {		/* a scan landing in a background CAC is the lead for the status-4 stall */
		int ms = mover_read(r, NULL, 0);

		if (mover_busy(ms)) {
			char why[96];

			snprintf(why, sizeof(why), "DFS mover busy (status %d, %s) before channel %d", ms, mover_text(ms),
				 r->scan_ch[r->scan_i]);
			scan_end(r, 1, why);
			return;
		}
	}
	if (r->scan_multi) {
		size_t l = 0;

		ch[0] = 0;
		for (int i = 0; i < r->scan_n && l + 5 < sizeof(ch); i++) {
			l += (size_t)snprintf(ch + l, sizeof(ch) - l, "%s%d", i ? "," : "", r->scan_ch[i]);
			off |= r->scan_ch[i] != home;
		}
		r->scan_i = r->scan_n;
	} else {
		off = r->scan_ch[r->scan_i] != home;
		snprintf(ch, sizeof(ch), "%d", r->scan_ch[r->scan_i++]);
	}
	if (off)
		r->last_offscan_ms = now_ms();
	r->scan_sent++;
	{
		const char *const on[] = { "scan", "-c", ch, NULL };
		const char *const offa[] = { "scan", "-c", ch, "-p", dwell, NULL };
		int rc = wl_cmd(r->name, outb, sizeof(outb), (!r->scan_multi && off) ? offa : on);

		if (rc != 0 || strstr(outb, "Rejected")) {
			r->scan_rejected++;
			if (r->scan_multi)	/* one request for every channel */
				memset(r->scan_rej, 1, sizeof(r->scan_rej));
			else
				r->scan_rej[r->scan_i - 1] = 1;
			if (verbose)
				fprintf(stderr, "wifimngr-tch: %s scan -c %s rejected (rc %d)\n", r->name, ch, rc);
		}
	}
	r->scan_collect = 1;
	uloop_timeout_set(t, r->scan_multi ? 3 * scan_collect_ms : scan_collect_ms);
}

enum { SCAN_CHANNEL, __SCAN_MAX };
static const struct blobmsg_policy scan_policy[__SCAN_MAX] = {
	[SCAN_CHANNEL] = { .name = "channel", .type = BLOBMSG_TYPE_ARRAY },
};

/* map-agent turns any non-zero return into Channel Scan status 0x03 "too busy" */
static int radio_scan_ex(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
			 const char *method, struct blob_attr *msg)
{
	struct radio *r = radio_of_obj(obj);
	struct blob_attr *tb[__SCAN_MAX], *c;
	size_t rem;
	int home, band5 = 0, n = 0, list[MAX_SCAN_CH];

	(void)ctx; (void)rq; (void)method;
	if (!r)
		return UBUS_STATUS_NOT_FOUND;
	if (r->scan_n || r->cac_channel) {
		logm("%s scan_ex refused: %s", r->name, r->scan_n ? "a scan is running" : "a CAC is running");
		return UBUS_STATUS_UNKNOWN_ERROR;	/* one scan at a time, none during a CAC */
	}
	blobmsg_parse(scan_policy, __SCAN_MAX, tb, blob_data(msg), blob_len(msg));
	if (tb[SCAN_CHANNEL]) {
		blobmsg_for_each_attr(c, tb[SCAN_CHANNEL], rem) {
			int ch;

			if (blobmsg_type(c) != BLOBMSG_TYPE_INT32)
				return UBUS_STATUS_INVALID_ARGUMENT;
			ch = (int)blobmsg_get_u32(c);
			if (ch < 1 || ch > 196)
				return UBUS_STATUS_INVALID_ARGUMENT;
			if (n < MAX_SCAN_CH)
				list[n++] = ch;
		}
	}
	home = radio_info(r, &band5);
	if (!n) {			/* no list: the operating channel */
		if (home <= 0)
			return UBUS_STATUS_UNKNOWN_ERROR;
		list[n++] = home;
	}
	if (band5) {
		int ms = mover_read(r, NULL, 0);

		if (mover_busy(ms)) {
			logm("%s scan_ex refused: DFS mover busy (status %d, %s)", r->name, ms, mover_text(ms));
			return UBUS_STATUS_UNKNOWN_ERROR;
		}
	}
	memcpy(r->scan_ch, list, sizeof(int) * (size_t)n);
	r->scan_n = n;
	r->scan_multi = !is_dfs_ch(home);
	r->scan_i = 0;
	r->scan_sent = 0;
	r->scan_rejected = 0;
	memset(r->scan_rej, 0, sizeof(r->scan_rej));
	r->scan_collect = 0;
	r->scan_t.cb = scan_timer;
	uloop_timeout_set(&r->scan_t, 0);
	return 0;
}

enum { CAC_CHANNEL, CAC_BANDWIDTH, CAC_METHOD, __CAC_MAX };
static const struct blobmsg_policy cac_policy[__CAC_MAX] = {
	[CAC_CHANNEL] = { .name = "channel", .type = BLOBMSG_TYPE_INT32 },
	[CAC_BANDWIDTH] = { .name = "bandwidth", .type = BLOBMSG_TYPE_INT32 },
	[CAC_METHOD] = { .name = "method", .type = BLOBMSG_TYPE_INT32 },
};

/* <ch>, <ch>l|u, <ch>/80, <ch>/160 for wlctl (5 GHz) */
static int chanspec_of(int ch, int bw, char *cs, size_t n)
{
	if (bw == 20)
		return snprintf(cs, n, "%d", ch) > 0;
	if (bw == 40)
		return snprintf(cs, n, "%d%c", ch, (ch >= 149 ? (ch - 149) % 8 == 0 : ch % 8 == 4) ? 'l' : 'u') > 0;
	if (bw == 80 || bw == 160)
		return snprintf(cs, n, "%d/%d", ch, bw) > 0;
	return 0;
}

static void cac_end(struct radio *r, int ok, const char *why, const char *cs)
{
	uloop_timeout_cancel(&r->cac_t);
	send_radio_event(r, "cac-end", r->cac_channel, r->cac_bw, ok ? "1" : "0");
	logm("%s CAC %d/%d ended, success %d after %lld s: %s (chanspec %s)", r->name, r->cac_channel, r->cac_bw, ok,
	     (now_ms() - r->cac_start_ms) / 1000, why, cs && *cs ? cs : "?");
	r->cac_channel = 0;
}

/* Poll the mover. Success = the AP is on the target; failure = radar found or aborted, status 4 for cac_stall_ms
 * (the stall: then the opt-in radio restart), or no move after cac_stall_ms (700 s while status 2: a 10 min
 * weather-radar CAC). */
static void cac_timer(struct uloop_timeout *t)
{
	struct radio *r = container_of(t, struct radio, cac_t);
	const char *const csa[] = { "chanspec", NULL };
	char c[64], *nl;
	int st = mover_read(r, NULL, 0);
	long long el = now_ms() - r->cac_start_ms;

	if (wl_cmd(r->name, c, sizeof(c), csa) != 0)
		c[0] = 0;
	if ((nl = strchr(c, '\n')))
		*nl = 0;
	if (atoi(c) == r->cac_channel)
		cac_end(r, 1, "the AP is on the target", c);
	else if (st == 1 || st == 3)
		cac_end(r, 0, mover_text(st), c);
	else if (st == 4 && (el >= cac_stall_ms || mover_stalled(r))) {
		cac_end(r, 0, "mover stalled (status 4, RSDB mode switch for scan, never completes)", c);
		radio_restart(r);
	} else if (el >= (st == 2 ? 700000 : cac_stall_ms))
		cac_end(r, 0, st == 2 ? "CAC still running after 700 s" : "no move", c);
	else
		uloop_timeout_set(t, cac_poll_ms);
}

static int radio_start_cac(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
			   const char *method, struct blob_attr *msg)
{
	struct radio *r = radio_of_obj(obj);
	struct blob_attr *tb[__CAC_MAX];
	char cs[16], o[256], tgt[24];
	int ch, bw, band5 = 0, ms;

	(void)ctx; (void)rq; (void)method;
	if (!r)
		return UBUS_STATUS_NOT_FOUND;
	blobmsg_parse(cac_policy, __CAC_MAX, tb, blob_data(msg), blob_len(msg));
	if (!tb[CAC_CHANNEL])
		return UBUS_STATUS_INVALID_ARGUMENT;
	ch = (int)blobmsg_get_u32(tb[CAC_CHANNEL]);
	bw = tb[CAC_BANDWIDTH] ? (int)blobmsg_get_u32(tb[CAC_BANDWIDTH]) : 20;
	if (tb[CAC_METHOD] && blobmsg_get_u32(tb[CAC_METHOD]) != 2) {	/* libwifi enum: 2 = WIFI_CAC_MIMO_REDUCED */
		logm("%s start_cac %d/%d refused: method %u not supported (only 2, MIMO-reduced background CAC)", r->name,
		     ch, bw, blobmsg_get_u32(tb[CAC_METHOD]));
		return UBUS_STATUS_NOT_SUPPORTED;
	}
	radio_info(r, &band5);
	if (!is_dfs_ch(ch) || !chanspec_of(ch, bw, cs, sizeof(cs)) || !band5) {	/* DFS channels of 5 GHz radios */
		logm("%s start_cac %d/%d refused: not a DFS channel of a 5 GHz radio", r->name, ch, bw);
		return UBUS_STATUS_INVALID_ARGUMENT;
	}
	if (r->cac_channel || r->scan_n) {
		logm("%s start_cac %s refused: %s", r->name, cs, r->cac_channel ? "a CAC is running" : "a scan is running");
		return UBUS_STATUS_UNKNOWN_ERROR;	/* one CAC at a time, none during scan_ex */
	}
	if (r->last_offscan_ms && now_ms() - r->last_offscan_ms < cac_gap_ms) {
		logm("%s start_cac %s refused: last off-channel scan %lld ms ago, less than %d ms", r->name, cs,
		     now_ms() - r->last_offscan_ms, cac_gap_ms);
		return UBUS_STATUS_UNKNOWN_ERROR;
	}
	ms = mover_read(r, tgt, sizeof(tgt));
	if (mover_busy(ms)) {
		logm("%s start_cac %s refused: DFS mover busy (status %d, %s%s%s)", r->name, cs, ms, mover_text(ms),
		     *tgt ? ", target " : "", tgt);
		if (ms == 4 && mover_stalled(r)) {
			logm("%s: mover stalled: status 4 for %lld s", r->name, (now_ms() - r->s4_since_ms) / 1000);
			radio_restart(r);
		}
		return UBUS_STATUS_UNKNOWN_ERROR;
	}
	{
		const char *const args[] = { "dfs_ap_move", cs, NULL };

		if (wl_cmd(r->name, o, sizeof(o), args) != 0) {
			logm("%s start_cac %s: dfs_ap_move failed: %.80s", r->name, cs, o);
			return UBUS_STATUS_UNKNOWN_ERROR;
		}
	}
	r->cac_channel = ch;
	r->cac_bw = bw;
	r->cac_start_ms = now_ms();
	logm("%s CAC %s started (dfs_ap_move; mover was %s)", r->name, cs, mover_text(ms));
	send_radio_event(r, "cac-start", ch, bw, NULL);
	r->cac_t.cb = cac_timer;
	uloop_timeout_set(&r->cac_t, cac_poll_ms);
	return 0;
}

/* dfs_ap_move -1, except in status 4: there it returns BCME_BUSY and changes nothing (disassembly), so it isn't sent; a CAC
 * this shim runs is ended with success 0 either way, and the call fails when nothing could be aborted */
static int radio_stop_cac(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
			  const char *method, struct blob_attr *msg)
{
	struct radio *r = radio_of_obj(obj);
	const char *const args[] = { "dfs_ap_move", "-1", NULL };
	int ms;

	(void)ctx; (void)rq; (void)method; (void)msg;
	if (!r)
		return UBUS_STATUS_NOT_FOUND;
	ms = mover_read(r, NULL, 0);
	if (ms == 4) {
		logm("%s stop_cac: mover in status 4, where dfs_ap_move -1 does nothing; not sent%s", r->name,
		     restart_cmd ? "" : " (a radio restart clears it; -R allows the shim to run one)");
		if (r->cac_channel)
			cac_end(r, 0, "stopped; mover left in status 4", NULL);
		return UBUS_STATUS_UNKNOWN_ERROR;
	}
	if (wl_cmd(r->name, NULL, 0, args) != 0) {
		logm("%s stop_cac: dfs_ap_move -1 failed (mover %s)", r->name, mover_text(ms));
		return UBUS_STATUS_UNKNOWN_ERROR;
	}
	if (r->cac_channel)
		cac_end(r, 0, "stopped (dfs_ap_move -1)", NULL);
	return 0;
}

static struct ubus_method radio_methods[] = {
	UBUS_METHOD_NOARG("status", radio_status),
	UBUS_METHOD_NOARG("stats", radio_stats),
	UBUS_METHOD_NOARG("scanresults", radio_scanresults),
	UBUS_METHOD_NOARG("channels_info", radio_channels_info),
	UBUS_METHOD_NOARG("opclass_preferences", radio_opclass_preferences),
	/* writes through wlctl (probed on a DJA0231, 17 Oct 2026) */
	UBUS_METHOD("scan_ex", radio_scan_ex, scan_policy),
	UBUS_METHOD("start_cac", radio_start_cac, cac_policy),
	UBUS_METHOD_NOARG("stop_cac", radio_stop_cac),
};

/* send_action {dst, freq, wait, frame (hex: the action frame body from the category byte)} -> `wlctl -i <ap> actframe
 * <dst> <hex> [<channel> <dwell>]`, the iovar stock hostapd itself uses for action frames (the function at 0x90bb0, 0x724-byte
 * wl_af_params, at most 1800 bytes of frame). map-agent wifi_ubus.c wifi_ubus_ap_send_actframe;
 * checked on a DJA0231. */
static int freq_chan(int f);

enum { ACT_DST, ACT_FREQ, ACT_WAIT, ACT_FRAME, __ACT_MAX };
static const struct blobmsg_policy act_policy[__ACT_MAX] = {
	[ACT_DST] = { .name = "dst", .type = BLOBMSG_TYPE_STRING },
	[ACT_FREQ] = { .name = "freq", .type = BLOBMSG_TYPE_INT32 },
	[ACT_WAIT] = { .name = "wait", .type = BLOBMSG_TYPE_INT32 },
	[ACT_FRAME] = { .name = "frame", .type = BLOBMSG_TYPE_STRING },
};

/* the checked send_action arguments: DST, FRAME (hex from the category octet), CH (0 = no freq given), WAIT (ms) */
static int act_parse(struct blob_attr *msg, const char **dst, const char **frame, int *ch, unsigned *wait)
{
	struct blob_attr *tb[__ACT_MAX];
	size_t n;

	blobmsg_parse(act_policy, __ACT_MAX, tb, blob_data(msg), blob_len(msg));
	if (!tb[ACT_DST] || !tb[ACT_FRAME])
		return -1;
	*dst = blobmsg_get_string(tb[ACT_DST]);
	*frame = blobmsg_get_string(tb[ACT_FRAME]);
	n = strlen(*frame);
	if (!valid_mac(*dst) || n < 2 || n > 3600 || (n & 1))
		return -1;
	for (size_t i = 0; i < n; i++)
		if (!isxdigit((unsigned char)(*frame)[i]))
			return -1;
	*ch = 0;
	*wait = tb[ACT_WAIT] ? blobmsg_get_u32(tb[ACT_WAIT]) : 0;
	if (tb[ACT_FREQ] && blobmsg_get_u32(tb[ACT_FREQ]) && (*ch = freq_chan((int)blobmsg_get_u32(tb[ACT_FREQ]))) <= 0)
		return -1;
	return 0;
}

static int ap_send_action(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
			  const char *method, struct blob_attr *msg)
{
	struct ap *p = container_of(obj, struct ap, obj);
	const char *dst, *frame;
	char ch[12], dwell[12], o[256];
	unsigned w;
	int c;

	(void)ctx; (void)rq; (void)method;
	if (act_parse(msg, &dst, &frame, &c, &w))
		return UBUS_STATUS_INVALID_ARGUMENT;
	if (c) {
		snprintf(ch, sizeof(ch), "%d", c);
		snprintf(dwell, sizeof(dwell), "%u", w > 1000 ? 1000 : w);
		{
			const char *const args[] = { "actframe", dst, frame, ch, dwell, NULL };

			return wl_cmd(p->ifname, o, sizeof(o), args) == 0 ? 0 : UBUS_STATUS_UNKNOWN_ERROR;
		}
	}
	{
		const char *const args[] = { "actframe", dst, frame, NULL };

		return wl_cmd(p->ifname, o, sizeof(o), args) == 0 ? 0 : UBUS_STATUS_UNKNOWN_ERROR;
	}
}

/* ------------------------------------------------- add_vendor_ie / del_vendor_ie (the DPP CCE, r3-dpp-proxy)
 * map-agent wifi_ubus.c wifi_ubus_add/del_vendor_ie: {mgmt (int), oui (string), data (hex string; optional for del)}.
 * IOPSYS libwifi's Broadcom module (wlctrl.c bcmwl_iface_add_vendor_ie) runs `wlctl -i IF add_ie 15 <len> <oui> <hex>`
 * (pktflag 15: Beacon, Probe/Assoc/Auth Response) and ignores mgmt; so does this. The CCE (DPP Configurator
 * Connectivity element) is OUI 50:6f:9a, data 1e. The firmware keeps the list per bsscfg (vndr_ie); whether a stock
 * hostapd reload keeps it is U, so the IEs this shim added are listed (`wlctl list_ie`, Broadcom wlu.c layout: an
 * "OUI = xx:xx:xx" line, then "Data:" and the bytes in hex) every vie_check_ms and added again when gone. */
enum { VIE_MGMT, VIE_OUI, VIE_DATA, __VIE_MAX };
static const struct blobmsg_policy vie_policy[__VIE_MAX] = {
	[VIE_MGMT] = { .name = "mgmt", .type = BLOBMSG_TYPE_INT32 },
	[VIE_OUI] = { .name = "oui", .type = BLOBMSG_TYPE_STRING },
	[VIE_DATA] = { .name = "data", .type = BLOBMSG_TYPE_STRING },
};
static int vie_check_ms = 30000;
static struct uloop_timeout vie_t;

/* OUI "506f9a", "50:6f:9a" or "50-6F-9A" -> V->oui "50:6f:9a"; data even-length hex, 1..64 bytes (empty only when
 * DATA_OPT) -> lower case. 0 if valid. */
static int vie_arg(struct blob_attr *msg, int data_opt, struct vie *v)
{
	struct blob_attr *tb[__VIE_MAX];
	const char *o, *d;
	int k = 0;
	size_t n;

	memset(v, 0, sizeof(*v));
	if (!msg || !msg_valid(msg))
		return -1;
	blobmsg_parse(vie_policy, __VIE_MAX, tb, blob_data(msg), blob_len(msg));
	if (!tb[VIE_OUI])
		return -1;
	o = blobmsg_get_string(tb[VIE_OUI]);
	for (size_t i = 0; o[i]; i++) {
		if ((o[i] == ':' || o[i] == '-') && i && k % 2 == 0 && k < 6)
			continue;
		if (!isxdigit((unsigned char)o[i]) || k >= 6)
			return -1;
		v->oui[k / 2 * 3 + k % 2] = (char)tolower((unsigned char)o[i]);
		k++;
	}
	if (k != 6)
		return -1;
	v->oui[2] = v->oui[5] = ':';
	d = tb[VIE_DATA] ? blobmsg_get_string(tb[VIE_DATA]) : "";
	n = strlen(d);
	if ((n & 1) || n > VIE_HEX || (!n && !data_opt))
		return -1;
	for (size_t i = 0; i < n; i++) {
		if (!isxdigit((unsigned char)d[i]))
			return -1;
		v->data[i] = (char)tolower((unsigned char)d[i]);
	}
	return 0;
}

static int vie_wl(struct ap *p, const char *op, const struct vie *v)
{
	char len[12], o[256];
	const char *const args[] = { op, "15", len, v->oui, v->data, NULL };

	snprintf(len, sizeof(len), "%zu", 3 + strlen(v->data) / 2);
	return wl_cmd(p->ifname, o, sizeof(o), args);
}

/* true when TXT (wlctl list_ie output) lists an IE with V's OUI and data */
static int vie_listed(const char *txt, const struct vie *v)
{
	const char *p = txt;

	while ((p = strstr(p, "OUI"))) {
		const char *eol = strchr(p, '\n'), *d, *end, *nx, *ix;
		char oui[9] = "", got[VIE_HEX + 1];
		size_t gl = 0;
		int bad = 0;

		if (!eol)
			eol = p + strlen(p);
		for (const char *q = p + 3; q + 8 <= eol && !oui[0]; q++)
			if (isxdigit((unsigned char)q[0]) && isxdigit((unsigned char)q[1]) && q[2] == ':' &&
			    isxdigit((unsigned char)q[3]) && isxdigit((unsigned char)q[4]) && q[5] == ':' &&
			    isxdigit((unsigned char)q[6]) && isxdigit((unsigned char)q[7]))
				for (int i = 0; i < 8; i++)
					oui[i] = (char)tolower((unsigned char)q[i]);
		p = eol;
		if (strcmp(oui, v->oui))
			continue;
		nx = strstr(p, "OUI");
		ix = strstr(p, "IE index");
		end = p + strlen(p);
		if (nx && nx < end)
			end = nx;
		if (ix && ix < end)
			end = ix;
		d = strstr(p, "Data");
		if (!d || d >= end)
			continue;
		for (d += 4; d + 1 < end && !bad; d++) {
			if (!isxdigit((unsigned char)d[0]) || !isxdigit((unsigned char)d[1]) ||
			    (d + 2 < end && isxdigit((unsigned char)d[2])) || isxdigit((unsigned char)d[-1]))
				continue;
			if (gl + 2 > VIE_HEX) {
				bad = 1;
				break;
			}
			got[gl++] = (char)tolower((unsigned char)d[0]);
			got[gl++] = (char)tolower((unsigned char)d[1]);
		}
		got[gl] = 0;
		if (!bad && !strcmp(got, v->data))
			return 1;
	}
	return 0;
}

static void vie_timer(struct uloop_timeout *t)
{
	static char o[4096];
	int held = 0;

	for (int i = 0; i < naps; i++) {
		struct ap *p = &aps[i];
		const char *const args[] = { "list_ie", NULL };

		if (!p->nvie)
			continue;
		held = 1;
		if (wl_cmd(p->ifname, o, sizeof(o), args) != 0)
			continue;
		for (int k = 0; k < p->nvie; k++)
			if (!vie_listed(o, &p->vie[k]))
				logm("%s vendor IE %s %s was gone from the BSS: %s", p->ifname, p->vie[k].oui, p->vie[k].data,
				     vie_wl(p, "add_ie", &p->vie[k]) == 0 ? "added again" : "add_ie failed");
	}
	if (held)
		uloop_timeout_set(t, vie_check_ms);
}

static int ap_add_vendor_ie(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
			    const char *method, struct blob_attr *msg)
{
	struct ap *p = ap_of_obj(obj);
	struct vie v;

	(void)ctx; (void)rq; (void)method;
	if (!p)
		return UBUS_STATUS_NOT_FOUND;
	if (vie_arg(msg, 0, &v))
		return UBUS_STATUS_INVALID_ARGUMENT;
	for (int k = 0; k < p->nvie; k++)
		if (!strcmp(p->vie[k].oui, v.oui) && !strcmp(p->vie[k].data, v.data))
			return 0;	/* held already: a second add_ie would put the element in twice */
	if (p->nvie == MAX_VIE) {
		logm("%s add_vendor_ie %s %s: %d IEs held already", p->ifname, v.oui, v.data, MAX_VIE);
		return UBUS_STATUS_NOT_SUPPORTED;
	}
	if (vie_wl(p, "add_ie", &v) != 0)
		return UBUS_STATUS_UNKNOWN_ERROR;
	p->vie[p->nvie++] = v;
	if (!vie_t.pending) {
		vie_t.cb = vie_timer;
		uloop_timeout_set(&vie_t, vie_check_ms);
	}
	return 0;
}

/* del_vendor_ie: with data, that IE (del_ie is sent even when this shim doesn't hold it, e.g. after a restart);
 * without data, every held IE with that OUI */
static int ap_del_vendor_ie(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
			    const char *method, struct blob_attr *msg)
{
	struct ap *p = ap_of_obj(obj);
	struct vie v;
	int rc = 0;

	(void)ctx; (void)rq; (void)method;
	if (!p)
		return UBUS_STATUS_NOT_FOUND;
	if (vie_arg(msg, 1, &v))
		return UBUS_STATUS_INVALID_ARGUMENT;
	if (v.data[0] && vie_wl(p, "del_ie", &v) != 0)
		rc = UBUS_STATUS_UNKNOWN_ERROR;
	for (int k = 0; k < p->nvie; k++) {
		if (strcmp(p->vie[k].oui, v.oui) || (v.data[0] && strcmp(p->vie[k].data, v.data)))
			continue;
		if (!v.data[0] && vie_wl(p, "del_ie", &p->vie[k]) != 0)
			rc = UBUS_STATUS_UNKNOWN_ERROR;
		memmove(&p->vie[k], &p->vie[k + 1], sizeof(p->vie[0]) * (size_t)(p->nvie - k - 1));
		p->nvie--;
		k--;
	}
	return rc;
}

/* ------------------------------------------------- monitor_add / monitor_del / monitor_get (unassociated STA metrics)
 * map-agent (unasta.c, wifi_ubus.c wifi_ubus_monitor_*) calls these on the radio's first AP with {sta}; there is no
 * channel argument, so a measurement is always on the operating channel (map-agent itself skips off-channel query
 * entries unless its off_channel_monitor option is set, and then it would still ask on the serving channel).
 * Stock (disassembly, hostapd f0f852aa):
 *   wireless.radio.monitor.station add {name, macaddr[, channel, channel_width]} queues a one-shot request (no
 *   channel = the current chanspec; 128 per radio). A 750 ms timer gives up to 4 requests at a time to the dongle's
 *   `sta_monitor` iovar and polls their RSSI; the first non-zero RSSI is stored as a measurement {age (s), rssi (dBm),
 *   channel, channel_width, event "completed"}, after 6 polls without one as event "timeout", and the request ends.
 *   get {name} -> {radio: {admin_state, oper_state, requests: {mac: {..}}, measurements: {mac: {..}}}} (MACs lower
 *   case). oper_state is 0 when the radio's monitor_unassoc_station_state is off; add then does nothing.
 * The shim never passes a channel: with a chanspec other than the current one the dongle hops off channel for 10 ms
 * (suspend MAC, set chanspec; no scan engine, so none of the DFS scan gates), which the P7/CAC rules forbid.
 * monitor_get answers only a "completed" measurement taken since this STA's first monitor_add; anything else is
 * UBUS_STATUS_NO_DATA, and map-agent then re-adds and retries (3 s, 5 tries). */
static const char *const mon_obj = "wireless.radio.monitor.station";

enum { MON_STA, __MON_MAX };
static const struct blobmsg_policy mon_policy[__MON_MAX] = {
	[MON_STA] = { .name = "sta", .type = BLOBMSG_TYPE_STRING },
};

/* the lower-case MAC of a monitor_* call into M (18 bytes); 0 if valid */
static int mon_arg(struct blob_attr *msg, char *m)
{
	struct blob_attr *tb[__MON_MAX] = { 0 };
	const char *s;

	if (!msg || !msg_valid(msg))
		return -1;
	blobmsg_parse(mon_policy, __MON_MAX, tb, blob_data(msg), blob_len(msg));
	s = tb[MON_STA] ? blobmsg_get_string(tb[MON_STA]) : NULL;
	if (!valid_mac(s))
		return -1;
	for (int i = 0; i < 18; i++)
		m[i] = (char)tolower((unsigned char)s[i]);
	return 0;
}

static struct mon *mon_find(struct radio *r, const char *m)
{
	for (int i = 0; i < r->nmon; i++)
		if (!strcmp(r->mon[i].mac, m))
			return &r->mon[i];
	return NULL;
}

static int ap_monitor_add(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
			  const char *method, struct blob_attr *msg)
{
	struct ap *p = ap_of_obj(obj);
	struct blob_attr *g, *t;
	char m[18];
	long long oper;
	int rc;

	(void)ctx; (void)rq; (void)method;
	if (!p)
		return UBUS_STATUS_NOT_FOUND;
	if (mon_arg(msg, m))
		return UBUS_STATUS_INVALID_ARGUMENT;
	g = stock_get(mon_obj, p->radio->stock);
	t = tbl(g, p->radio->stock, 1);
	oper = fint(t, "oper_state", -1);
	free(g);
	if (oper != 1) {
		if (verbose)
			fprintf(stderr, "wifimngr-tch: %s monitor_add %s: stock STA monitor %s on %s\n", p->ifname, m,
				oper < 0 ? "unreadable" : "off (monitor_unassoc_station_state)", p->radio->stock);
		return UBUS_STATUS_NOT_SUPPORTED;
	}
	blob_buf_init(&req, 0);
	blobmsg_add_string(&req, "name", p->radio->stock);
	blobmsg_add_string(&req, "macaddr", m);
	rc = stock_call(mon_obj, "add");
	if (rc == 0 && !mon_find(p->radio, m)) {
		struct radio *r = p->radio;

		if (r->nmon == MAX_MON) {	/* drop the oldest */
			memmove(&r->mon[0], &r->mon[1], sizeof(r->mon[0]) * (MAX_MON - 1));
			r->nmon--;
		}
		snprintf(r->mon[r->nmon].mac, sizeof(r->mon[0].mac), "%s", m);
		r->mon[r->nmon++].added_s = now_ms() / 1000;
	}
	return rc;
}

static int ap_monitor_del(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
			  const char *method, struct blob_attr *msg)
{
	struct ap *p = ap_of_obj(obj);
	struct mon *e;
	char m[18];

	(void)ctx; (void)rq; (void)method;
	if (!p)
		return UBUS_STATUS_NOT_FOUND;
	if (mon_arg(msg, m))
		return UBUS_STATUS_INVALID_ARGUMENT;
	if ((e = mon_find(p->radio, m))) {
		struct radio *r = p->radio;
		int i = (int)(e - r->mon);

		memmove(&r->mon[i], &r->mon[i + 1], sizeof(r->mon[0]) * (size_t)(r->nmon - i - 1));
		r->nmon--;
	}
	blob_buf_init(&req, 0);
	blobmsg_add_string(&req, "name", p->radio->stock);
	blobmsg_add_string(&req, "macaddr", m);
	return stock_call(mon_obj, "delete");
}

static int ap_monitor_get(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
			  const char *method, struct blob_attr *msg)
{
	struct ap *p = ap_of_obj(obj);
	struct blob_attr *g, *t, *ms, *x = NULL, *c;
	struct mon *e;
	long long age, rssi, since;
	const char *ev;
	char m[18];
	size_t rem;
	void *d, *a;

	(void)method;
	if (!p)
		return UBUS_STATUS_NOT_FOUND;
	if (mon_arg(msg, m))
		return UBUS_STATUS_INVALID_ARGUMENT;
	if (!(e = mon_find(p->radio, m)))
		return UBUS_STATUS_NO_DATA;
	g = stock_get(mon_obj, p->radio->stock);
	t = tbl(g, p->radio->stock, 1);
	ms = tbl(t, "measurements", 0);
	if (ms)
		blobmsg_for_each_attr(c, ms, rem)
			if (blobmsg_type(c) == BLOBMSG_TYPE_TABLE && !strcasecmp(blobmsg_name(c), m))
				x = c;
	ev = fstr(x, "event", "");
	age = fint(x, "age", -1);
	rssi = fint(x, "rssi", 0);
	since = now_ms() / 1000 - e->added_s;
	if (!x || strcmp(ev, "completed") || rssi >= 0 || rssi < -127 || age < 0 || age > since + 1) {
		if (verbose)
			fprintf(stderr, "wifimngr-tch: %s monitor_get %s: no measurement (%s, rssi %lld, age %lld, added %lld s ago)\n",
				p->ifname, m, x ? ev : "none", rssi, age, since);
		free(g);
		return UBUS_STATUS_NO_DATA;
	}
	blob_buf_init(&out, 0);
	d = blobmsg_open_table(&out, "sta");
	blobmsg_add_string(&out, "macaddr", m);
	blobmsg_add_u32(&out, "seen", (uint32_t)age);		/* seconds since the measurement */
	blobmsg_add_u32(&out, "rssi_avg", (uint32_t)(int32_t)rssi);
	/* map-agent requires 4 per-chain values; stock has one RSSI: repeated (I) */
	a = blobmsg_open_array(&out, "rssi");
	for (int i = 0; i < 4; i++)
		blobmsg_add_u32(&out, NULL, (uint32_t)(int32_t)rssi);
	blobmsg_close_array(&out, a);
	blobmsg_close_table(&out, d);
	ubus_send_reply(ctx, rq, out.head);
	free(g);
	return 0;
}

/* ------------------------------------------------- service prioritisation: set_qos_map / send_qos_map_conf
 * (r3-service-prio)
 * map-agent 055ca033 (qos.c qos_apply_dscp_rules) turns the highest-precedence always-match Service Prioritization
 * rule into a QoS Map Set body (dscp_pcp2qosmap: DSCP exceptions, then 8 UP ranges) and calls
 * wifi.ap.<if> set_qos_map {set: [octets as INT32]} on every AP of its config, after each Service Prioritization
 * Request; qos_sync_rules_to_nodes then calls send_qos_map_conf {sta} with each 1905 node's AL MAC on every AP. The
 * stock hostapd can't carry a QoS map (its wifi-hotspot qos_map_set loses the length in the config merge, disassembly
 * f0f852aa the function at 0x6e090), so this shim does both halves itself:
 *   downlink: dhd's per-interface DSCP->UP table (dhd.ko 1cc3b9fd: iovar "bsscfg:dhd_ie" with an ie_setbuf_t head
 *     and element 110; checked on a DJA0231, 19 Oct). dhd checks nothing and enables the table even for a body
 *     wl_set_up_table rejects, and has no "off", so a body is checked here first. The table is lost when dhd
 *     re-creates the interface (dhd_allocate_if/dhd_remove_if: a new netdev), so the netdev's ifindex is read every
 *     qm_check_ms and the map set again when it changes; a BSS without a netdev keeps the map pending until it has one.
 *   clients: a QoS Map Configure action frame (category 1, action 4, element 110) with `wl actframe`, to each
 *     authorized STA of the AP whose (re)association request had Extended Capabilities bit 32 (QoS Map) or whose
 *     request wasn't seen, when the map changes and after each new association (polled until hostapd lists the STA
 *     as Authorized, so a PMF STA has its keys first).
 * Only a dhd interface gets either half. A DJA0230's 2.4 GHz radio is the BCM4360 under wl.ko, which takes the same
 * SIOCDEVPRIVATE buffer as a wl ioctl and ignores the dhd magic in it: the dhd_ie SET (cmd 3) would be WLC_DOWN there
 * (disassembly of wl.ko 8068bdd8: _wlc_ioctl 0x18f9c4 calls wl_down and returns 0), taking the radio down. So before
 * any dhd_ie SET the netdev is asked DHD_GET_MAGIC, a read on both drivers (qm_is_dhd), and an interface that does
 * not answer as dhd gets NOT_SUPPORTED and keeps no map (no table, no Configure frames).
 * Nothing is undone at exit: dhd keeps the table until the interface is re-created (or a reboot), and clients keep
 * the map until they reassociate. -Q turns both methods off (NOT_SUPPORTED, as before). Test hooks:
 * WIFIMNGR_TCH_DHDIE_LOG=FILE logs the dhd ioctl buffer instead of the ioctl, WIFIMNGR_TCH_SYS=DIR replaces /sys. */
#define DHD_SET_VAR 3
#define DHD_IOCTL_MAGIC 0x444944
struct dhd_ioc { unsigned int cmd; void *buf; unsigned int len, set, used, needed, driver; };
static int qm_on = 1;
static int qm_poll_ms = 300, qm_tries = 30, qm_check_ms = 10000;
static const char *qm_sys = "/sys";
static struct uloop_timeout qm_pend_t, qm_check_t;
#define QM_PEND 32
static struct { struct ap *ap; char mac[18]; int tries; } qm_pend[QM_PEND];
static int sta_qm_cap(const char *mac);	/* 0 unknown, 1 not advertised, 2 QoS Map (station tracking below) */

/* wl_set_up_table's rules (dhd.ko 0x3f0c4): 16..58 octets, even; the last 16 are 8 (low, high) UP ranges, each
 * low <= high <= 63 or 255,255; the octets before them are (DSCP <= 63, UP <= 7) exceptions (dhd skips bad ones
 * silently, so they are refused here) */
static const char *qm_bad(const unsigned char *m, int n)
{
	int i, e = n - 16;

	if (n < 16 || n > 58 || (n & 1))
		return "length must be 16..58 and even";
	for (i = 0; i < e; i += 2)
		if (m[i] > 63 || m[i + 1] > 7)
			return "exception needs DSCP <= 63 and UP <= 7";
	for (i = e; i < n; i += 2)
		if (!(m[i] == 255 && m[i + 1] == 255) && (m[i] > m[i + 1] || m[i + 1] > 63))
			return "range needs low <= high <= 63 (or 255,255)";
	return NULL;
}

/* kernel netdev and bsscfg index of an AP: wl1 -> wl1, 0; wl1_2 -> wl1.2, 2 */
static int qm_kname(const struct ap *p, char *k, size_t kl)
{
	const char *u = strchr(p->ifname, '_');

	snprintf(k, kl, "%s", p->ifname);
	if (!u)
		return 0;
	k[u - p->ifname] = '.';
	return atoi(u + 1);
}

static int qm_ifindex(const struct ap *p)
{
	char k[IFNAMSIZ], path[160], b[16] = "";
	FILE *f;

	qm_kname(p, k, sizeof(k));
	snprintf(path, sizeof(path), "%s/class/net/%s/ifindex", qm_sys, k);
	if (!(f = fopen(path, "r")))
		return -1;
	if (!fgets(b, sizeof(b), f))
		b[0] = 0;
	fclose(f);
	return atoi(b) > 0 ? atoi(b) : -1;
}

/* dhd or not, by a read both drivers answer: cmd 0 with the dhd magic in ioc.driver. dhd takes the buffer itself
 * (dhd_ioctl_process tests ioc.driver) and answers DHD_GET_MAGIC with 0x444944 (dhd.ko 1cc3b9fd, dhd_ioctl 0x1be6c);
 * wl.ko ignores ioc.driver and answers cmd 0 as WLC_GET_MAGIC, 0x14e46c77 (wl.ko 8068bdd8, _wlc_ioctl 0x18f988).
 * 1 = dhd, 0 = wl.ko (answered 0x14e46c77), -1 = no answer either way (the socket or the ioctl failed, e.g. while
 * the netdev is re-created): no SET then, and the map stays pending for qm_check. With WIFIMNGR_TCH_DHDIE_LOG set
 * (tests) no ioctl is made: the kernel names listed in WIFIMNGR_TCH_QM_WLKO (separated by spaces) answer as wl.ko,
 * every other as dhd. */
static int qm_is_dhd(const char *k)
{
	const char *log = getenv("WIFIMNGR_TCH_DHDIE_LOG");
	unsigned int magic = 0;
	struct dhd_ioc ioc;
	struct ifreq ifr;
	int s, rc;

	if (log && *log) {
		const char *l = getenv("WIFIMNGR_TCH_QM_WLKO");
		size_t kl = strlen(k);

		for (const char *q = l ? l : ""; *q; ) {
			size_t n = strcspn(q, " ");

			if (n == kl && !strncmp(q, k, kl))
				return 0;
			q += n;
			q += strspn(q, " ");
		}
		return 1;
	}
	memset(&ioc, 0, sizeof(ioc));
	ioc.cmd = 0;
	ioc.buf = &magic;
	ioc.len = sizeof(magic);
	ioc.set = 0;
	ioc.driver = DHD_IOCTL_MAGIC;
	memset(&ifr, 0, sizeof(ifr));
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", k);
	ifr.ifr_data = (void *)&ioc;
	if ((s = socket(AF_INET, SOCK_DGRAM, 0)) < 0)
		return -1;
	rc = ioctl(s, SIOCDEVPRIVATE, &ifr);
	close(s);
	if (rc == 0 && magic == DHD_IOCTL_MAGIC)
		return 1;
	if (rc == 0 && magic == 0x14e46c77)	/* WLC_IOCTL_MAGIC */
		return 0;
	return -1;
}

/* dhd_ie SET: "bsscfg:dhd_ie\0" | u32 bssidx | "add\0" | u32 iecount 1 | u32 pktflag 0 | 110 | len | body
 * (the buffer a dhd_ie test sent on a DJA0231) over SIOCDEVPRIVATE on the AP's netdev */
static int qm_dhd_set(struct ap *p)
{
	unsigned char b[96];
	char k[IFNAMSIZ];
	unsigned int bss = (unsigned int)qm_kname(p, k, sizeof(k)), one = 1, zero = 0;
	const char *log = getenv("WIFIMNGR_TCH_DHDIE_LOG");
	size_t n = 0;
	int rc = 0;

	memcpy(b, "bsscfg:dhd_ie", 14);
	n = 14;
	memcpy(b + n, &bss, 4); n += 4;
	memcpy(b + n, "add", 4); n += 4;
	memcpy(b + n, &one, 4); n += 4;
	memcpy(b + n, &zero, 4); n += 4;
	b[n++] = 110;
	b[n++] = (unsigned char)p->qmlen;
	memcpy(b + n, p->qm, (size_t)p->qmlen);
	n += (size_t)p->qmlen;
	if (log && *log) {
		FILE *f = fopen(log, "a");

		if (!f)
			return -1;
		fprintf(f, "%s %zu ", k, n);
		for (size_t i = 0; i < n; i++)
			fprintf(f, "%02x", b[i]);
		fputc('\n', f);
		fclose(f);
	} else {
		struct dhd_ioc ioc;
		struct ifreq ifr;
		int s;

		memset(&ioc, 0, sizeof(ioc));
		ioc.cmd = DHD_SET_VAR;
		ioc.buf = b;
		ioc.len = (unsigned int)n;
		ioc.set = 1;
		ioc.driver = DHD_IOCTL_MAGIC;
		memset(&ifr, 0, sizeof(ifr));
		snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", k);
		ifr.ifr_data = (void *)&ioc;
		if ((s = socket(AF_INET, SOCK_DGRAM, 0)) < 0)
			return -1;
		rc = ioctl(s, SIOCDEVPRIVATE, &ifr) < 0 ? -errno : 0;
		close(s);
	}
	logm("%s: dhd_ie %s (%s bss %u, %d octets)%s", p->ifname, rc ? "failed" : "set", k, bss, p->qmlen,
	     rc ? strerror(-rc) : "");
	if (!rc)
		fc_flush(p->ifname);
	return rc;
}

/* set the table now if the netdev exists, else leave it pending for qm_check (returns 0 then); 1 = not a dhd
 * interface (the map is dropped), -1 = the dhd_ie SET failed */
static int qm_apply(struct ap *p)
{
	char k[IFNAMSIZ];
	int idx = qm_ifindex(p);

	qm_kname(p, k, sizeof(k));
	p->qm_ifindex = idx;
	if (idx < 0) {
		p->qm_set = 0;
		if (verbose)
			logm("%s: no netdev yet, QoS map pending", p->ifname);
		return 0;
	}
	switch (qm_is_dhd(k)) {
	case 0:
		logm("%s: %s does not answer as dhd (a wl.ko radio?): no DSCP->UP table, QoS map dropped", p->ifname, k);
		p->qm_set = 0;
		p->qmlen = 0;
		return 1;
	case -1:
		logm("%s: %s did not answer the driver probe, QoS map pending", p->ifname, k);
		p->qm_set = 0;	/* qm_check tries again */
		return 0;
	}
	p->qm_set = qm_dhd_set(p) == 0;
	return p->qm_set ? 0 : -1;
}

/* 0 not listed or not associated, 1 associated, 2 associated and authorized (hostapd's station state) */
static int qm_sta_state(struct ap *p, const char *mac)
{
	struct blob_attr *xg = stock_get("wireless.accesspoint.station", p->stock_ap), *xt = tbl(xg, p->stock_ap, 1), *s;
	size_t rem;
	int st = 0;

	if (xt)
		blobmsg_for_each_attr(s, xt, rem)
			if (blobmsg_type(s) == BLOBMSG_TYPE_TABLE && !strcasecmp(blobmsg_name(s), mac) && sta_is_associated(s))
				st = strstr(fstr(s, "state", ""), "Authorized") ? 2 : 1;
	free(xg);
	return st;
}

/* QoS Map Configure: category 1 (QoS), action 4, QoS Map Set element */
static int qm_send(struct ap *p, const char *mac)
{
	char hex[2 * (3 + 1 + 58) + 1], o[256];
	const char *const args[] = { "actframe", mac, hex, NULL };
	int n = snprintf(hex, sizeof(hex), "01046e%02x", p->qmlen), rc;

	for (int i = 0; i < p->qmlen; i++)
		n += snprintf(hex + n, sizeof(hex) - (size_t)n, "%02x", p->qm[i]);
	rc = wl_cmd(p->ifname, o, sizeof(o), args);
	if (verbose || rc)
		logm("%s: QoS Map Configure to %s %s", p->ifname, mac, rc ? "failed" : "sent");
	return rc;
}

static void qm_pend_cb(struct uloop_timeout *t)
{
	int left = 0;

	for (int i = 0; i < QM_PEND; i++) {
		struct ap *p = qm_pend[i].ap;
		int st;

		if (!p)
			continue;
		st = p->qmlen ? qm_sta_state(p, qm_pend[i].mac) : 0;
		if (st == 2 || !p->qmlen || ++qm_pend[i].tries >= qm_tries) {
			if (st == 2 && sta_qm_cap(qm_pend[i].mac) != 1)
				qm_send(p, qm_pend[i].mac);
			else if (st == 2 && verbose)
				logm("%s: %s did not advertise QoS Map, no Configure", p->ifname, qm_pend[i].mac);
			else if (st != 2 && p->qmlen && verbose)
				logm("%s: %s not authorized in time, no Configure", p->ifname, qm_pend[i].mac);
			qm_pend[i].ap = NULL;
			continue;
		}
		left = 1;
	}
	if (left)
		uloop_timeout_set(t, qm_poll_ms);
}

/* send the map to MAC on p once hostapd lists it as authorized (a repeat call restarts its wait) */
static void qm_queue(struct ap *p, const char *mac)
{
	int i, f = -1;

	if (!qm_on || !p->qmlen || !valid_mac(mac))
		return;
	for (i = 0; i < QM_PEND; i++) {
		if (qm_pend[i].ap == p && !strcasecmp(qm_pend[i].mac, mac)) {
			qm_pend[i].tries = 0;
			return;
		}
		if (!qm_pend[i].ap && f < 0)
			f = i;
	}
	if (f < 0) {
		logm("%s: QoS Map queue full, %s skipped", p->ifname, mac);
		return;
	}
	qm_pend[f].ap = p;
	snprintf(qm_pend[f].mac, sizeof(qm_pend[f].mac), "%s", mac);
	qm_pend[f].tries = 0;
	qm_pend_t.cb = qm_pend_cb;
	uloop_timeout_set(&qm_pend_t, qm_poll_ms);
}

/* every associated STA of p */
static void qm_queue_all(struct ap *p)
{
	struct blob_attr *xg = stock_get("wireless.accesspoint.station", p->stock_ap), *xt = tbl(xg, p->stock_ap, 1), *s;
	size_t rem;

	if (xt)
		blobmsg_for_each_attr(s, xt, rem)
			if (blobmsg_type(s) == BLOBMSG_TYPE_TABLE && sta_is_associated(s))
				qm_queue(p, blobmsg_name(s));
	free(xg);
}

/* a re-created netdev (new ifindex) lost dhd's table; a pending or failed one is tried again */
static void qm_check_cb(struct uloop_timeout *t)
{
	int any = 0;

	for (int i = 0; i < naps; i++) {
		struct ap *p = &aps[i];
		int idx;

		if (!p->qmlen)
			continue;
		any = 1;
		idx = qm_ifindex(p);
		if (idx < 0) {
			if (p->qm_set && verbose)
				logm("%s: netdev gone, QoS map pending", p->ifname);
			p->qm_set = 0;
			p->qm_ifindex = -1;
			continue;
		}
		if (idx != p->qm_ifindex || !p->qm_set) {
			if (p->qm_ifindex > 0 && idx != p->qm_ifindex)
				logm("%s: netdev re-created (ifindex %d -> %d), QoS map set again", p->ifname, p->qm_ifindex, idx);
			qm_apply(p);
		}
	}
	if (any)
		uloop_timeout_set(t, qm_check_ms);
}

/* ---------------------------------------------------------------- MBO association disallowed (mbo_disallow_assoc)
 * map-agent sends {reason}: 0 = allow, 2 = disallow (its only values; 1-5 are the MBO reason codes). It calls this
 * when its BSS fills or empties, for a Client Association Control block of the broadcast address on a backhaul BSS,
 * and with "allow" for every BSS at start. Firmware iovar `wl -i <bss> mbo ap_assoc_disallowed [N]`, text
 * "ap attribute assoc disallowed : N"; per BSS (O, DJA0231 6 Nov 2026: wl1 and wl1_2 independent); the 2.4 GHz radio
 * has no MBO iovar ("wl: Unsupported"). The .116 firmware sets reason 2 by itself while bss_maxassoc is reached and
 * clears only that one when a station leaves; a value written here survives departures (O). So the shim writes only
 * when the requested reason differs from the current one, owns only what it wrote (cleared again on "allow", at exit,
 * by the next start after a crash and by -C, from the state file), and never clears the firmware's own reason 2
 * (map-agent's start-up "allow"). */
static int parse_mbo_disallowed(const char *o)
{
	const char *t = strstr(o, "assoc disallowed : ");
	char *e;
	long v;

	if (!t)
		return -1;
	v = strtol(t + 19, &e, 10);
	if (e == t + 19 || v < 0 || v > 255 || (*e && !isspace((unsigned char)*e)))
		return -1;
	return (int)v;
}

static int mbo_read(const char *ifname)
{
	const char *const a[] = { "mbo", "ap_assoc_disallowed", NULL };
	char o[128];

	return wl_cmd(ifname, o, sizeof(o), a) == 0 ? parse_mbo_disallowed(o) : -1;
}

static int mbo_write(const char *ifname, int reason)
{
	char n[8];
	const char *const a[] = { "mbo", "ap_assoc_disallowed", n, NULL };
	char o[128];

	snprintf(n, sizeof(n), "%d", reason);
	return wl_cmd(ifname, o, sizeof(o), a) == 0 && !strstr(o, "wl:") ? 0 : -1;
}

static int mbo_owned[MAX_APS];	/* the reason this shim wrote on aps[i] (0 = none) */

static void mbo_path(char *b, size_t n, int tmp)
{
	snprintf(b, n, "%s/mbo%s", state_dir, tmp ? ".tmp" : "");
}

/* one "<ifname> <reason>" line per BSS this shim set, so a later start or -C can clear it */
static void mbo_save(void)
{
	char path[256], tmp[256];
	FILE *f;
	int n = 0;

	mbo_path(path, sizeof(path), 0);
	mbo_path(tmp, sizeof(tmp), 1);
	for (int i = 0; i < naps; i++)
		n += mbo_owned[i] != 0;
	if (!n) {
		unlink(path);
		return;
	}
	mkdir(state_dir, 0700);
	if (!(f = fopen(tmp, "w"))) {
		logm("cannot write %s: %s", tmp, strerror(errno));
		return;
	}
	for (int i = 0; i < naps; i++)
		if (mbo_owned[i])
			fprintf(f, "%s %d\n", aps[i].ifname, mbo_owned[i]);
	if (fclose(f) || rename(tmp, path))
		logm("cannot write %s: %s", path, strerror(errno));
}

static int valid_ifname(const char *s)
{
	size_t n = strlen(s);

	if (!n || n > 15)
		return 0;
	for (size_t i = 0; i < n; i++)
		if (!isalnum((unsigned char)s[i]) && s[i] != '_' && s[i] != '.')
			return 0;
	return 1;
}

/* clear every BSS the state file names whose attribute still reads the reason written there, then the file */
static int mbo_release_file(void)
{
	char path[256], line[64], ifn[16];
	FILE *f;
	int n = 0, r;

	mbo_path(path, sizeof(path), 0);
	if (!(f = fopen(path, "r")))
		return 0;
	while (fgets(line, sizeof(line), f))
		if (sscanf(line, "%15s %d", ifn, &r) == 2 && valid_ifname(ifn) && r > 0 && mbo_read(ifn) == r &&
		    !mbo_write(ifn, 0))
			n++;
	fclose(f);
	unlink(path);
	if (n)
		logm("cleared MBO association-disallowed on %d BSS(es) left by a previous instance", n);
	return n;
}

static void mbo_release_all(void)
{
	for (int i = 0; i < naps; i++)
		if (mbo_owned[i]) {
			if (mbo_read(aps[i].ifname) == mbo_owned[i])
				mbo_write(aps[i].ifname, 0);
			logm("%s: MBO association-disallowed %d released (shim exit)", aps[i].ifname, mbo_owned[i]);
			mbo_owned[i] = 0;
		}
	mbo_save();
}

enum { MBO_REASON, __MBO_MAX };
static const struct blobmsg_policy mbo_policy[__MBO_MAX] = {
	[MBO_REASON] = { .name = "reason", .type = BLOBMSG_TYPE_INT32 },
};

static int ap_mbo_disallow_assoc(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
				 const char *method, struct blob_attr *msg)
{
	struct ap *p = ap_of_obj(obj);
	struct blob_attr *tb[__MBO_MAX] = { 0 };
	int i, want, cur;

	(void)ctx; (void)rq; (void)method;
	if (!p)
		return UBUS_STATUS_NOT_FOUND;
	blobmsg_parse(mbo_policy, __MBO_MAX, tb, blob_data(msg), blob_len(msg));
	if (!tb[MBO_REASON])
		return UBUS_STATUS_INVALID_ARGUMENT;
	want = (int)blobmsg_get_u32(tb[MBO_REASON]);
	if (want < 0 || want > 5)
		return UBUS_STATUS_INVALID_ARGUMENT;
	i = (int)(p - aps);
	if ((cur = mbo_read(p->ifname)) < 0)
		return UBUS_STATUS_NOT_SUPPORTED;	/* no MBO on this radio (2.4 GHz) */
	if (!want) {
		if (!mbo_owned[i])
			return 0;	/* not ours: the firmware's own full-BSS reason, or nothing set */
		if (cur == mbo_owned[i] && mbo_write(p->ifname, 0))
			return UBUS_STATUS_UNKNOWN_ERROR;
		logm("%s: MBO association-disallowed %d cleared", p->ifname, mbo_owned[i]);
		mbo_owned[i] = 0;
		mbo_save();
		return 0;
	}
	if (cur == want)
		return 0;	/* already on the air (e.g. the firmware's reason 2 at a full BSS): not taken over */
	if (mbo_write(p->ifname, want))
		return UBUS_STATUS_UNKNOWN_ERROR;
	logm("%s: MBO association-disallowed %d set (was %d)", p->ifname, want, cur);
	mbo_owned[i] = want;
	mbo_save();
	return 0;
}

enum { QM_SET, __QM_MAX };
static const struct blobmsg_policy qm_policy[__QM_MAX] = {
	[QM_SET] = { .name = "set", .type = BLOBMSG_TYPE_ARRAY },
};

static int ap_set_qos_map(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
			  const char *method, struct blob_attr *msg)
{
	struct ap *p = ap_of_obj(obj);
	struct blob_attr *tb[__QM_MAX] = { 0 }, *c;
	unsigned char m[64];
	const char *bad;
	int n = 0, changed, rc;
	size_t rem;

	(void)ctx; (void)rq; (void)method;
	if (!qm_on)
		return UBUS_STATUS_NOT_SUPPORTED;
	if (!p)
		return UBUS_STATUS_NOT_FOUND;
	if (!msg_valid(msg))
		return UBUS_STATUS_INVALID_ARGUMENT;
	blobmsg_parse(qm_policy, __QM_MAX, tb, blob_data(msg), blob_len(msg));
	if (!tb[QM_SET])
		return UBUS_STATUS_INVALID_ARGUMENT;
	blobmsg_for_each_attr(c, tb[QM_SET], rem) {
		uint32_t v;

		if (blobmsg_type(c) != BLOBMSG_TYPE_INT32 || n >= 58)
			return UBUS_STATUS_INVALID_ARGUMENT;
		if ((v = blobmsg_get_u32(c)) > 255)
			return UBUS_STATUS_INVALID_ARGUMENT;
		m[n++] = (unsigned char)v;
	}
	if ((bad = qm_bad(m, n))) {
		logm("%s: set_qos_map refused (%d octets): %s", p->ifname, n, bad);
		return UBUS_STATUS_INVALID_ARGUMENT;
	}
	changed = n != p->qmlen || memcmp(m, p->qm, (size_t)n);
	memcpy(p->qm, m, (size_t)n);
	p->qmlen = n;
	if ((rc = qm_apply(p)) > 0)
		return UBUS_STATUS_NOT_SUPPORTED;	/* not dhd: nothing kept, nothing sent */
	qm_check_t.cb = qm_check_cb;
	uloop_timeout_set(&qm_check_t, qm_check_ms);	/* also retries a failed SET (qm_set 0) */
	if (rc < 0)
		return UBUS_STATUS_UNKNOWN_ERROR;
	if (changed)
		qm_queue_all(p);
	return 0;
}

static int ap_send_qos_map_conf(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
				const char *method, struct blob_attr *msg)
{
	struct ap *p = ap_of_obj(obj);
	struct blob_attr *tb[__STA_MAX] = { 0 };
	const char *mac;
	int st;

	(void)ctx; (void)rq; (void)method;
	if (!qm_on)
		return UBUS_STATUS_NOT_SUPPORTED;
	if (!p)
		return UBUS_STATUS_NOT_FOUND;
	if (!msg_valid(msg))
		return UBUS_STATUS_INVALID_ARGUMENT;
	blobmsg_parse(sta_policy, __STA_MAX, tb, blob_data(msg), blob_len(msg));
	if (!tb[STA_ARG] || !valid_mac(mac = blobmsg_get_string(tb[STA_ARG])))
		return UBUS_STATUS_INVALID_ARGUMENT;
	if (!p->qmlen)
		return UBUS_STATUS_NO_DATA;
	if (!(st = qm_sta_state(p, mac)))
		return UBUS_STATUS_NOT_FOUND;	/* as hostapd's send_qos_map_conf for a STA it doesn't have */
	if (sta_qm_cap(mac) == 1)
		return UBUS_STATUS_NOT_SUPPORTED;
	if (st == 1) {
		qm_queue(p, mac);
		return 0;
	}
	return qm_send(p, mac) ? UBUS_STATUS_UNKNOWN_ERROR : 0;
}

static struct ubus_method ap_methods[] = {
	UBUS_METHOD_NOARG("status", ap_status),
	UBUS_METHOD_NOARG("stats", ap_stats),
	UBUS_METHOD("stations", ap_stations, sta_policy),
	UBUS_METHOD_NOARG("assoclist", ap_assoclist),
	UBUS_METHOD_NOARG("blocked_stas", ap_blocked_stas),
	UBUS_METHOD("disconnect", ap_disconnect, dis_policy),
	UBUS_METHOD("request_btm", ap_request_btm, btm_policy),
	UBUS_METHOD("block_sta", ap_block_sta, blk_policy),
	UBUS_METHOD("request_neighbor", ap_request_neighbor, bcn_policy),
	/* writes / not on stock yet (mapping in BUILD.md) */
	UBUS_METHOD("monitor_add", ap_monitor_add, mon_policy),
	UBUS_METHOD("monitor_del", ap_monitor_del, mon_policy),
	UBUS_METHOD("monitor_get", ap_monitor_get, mon_policy),
	UBUS_METHOD_NOARG("add_neighbor", not_supported),
	UBUS_METHOD_NOARG("del_neighbor", not_supported),
	UBUS_METHOD_NOARG("list_neighbor", not_supported),
	UBUS_METHOD("add_vendor_ie", ap_add_vendor_ie, vie_policy),
	UBUS_METHOD("del_vendor_ie", ap_del_vendor_ie, vie_policy),
	UBUS_METHOD_NOARG("chan_switch", not_supported),
	UBUS_METHOD_NOARG("subscribe_frame", not_supported),
	UBUS_METHOD_NOARG("unsubscribe_frame", not_supported),
	UBUS_METHOD("send_action", ap_send_action, act_policy),
	UBUS_METHOD("set_qos_map", ap_set_qos_map, qm_policy),
	UBUS_METHOD("send_qos_map_conf", ap_send_qos_map_conf, sta_policy),
	UBUS_METHOD("mbo_disallow_assoc", ap_mbo_disallow_assoc, mbo_policy),
	UBUS_METHOD_NOARG("dump_beacon", not_supported),
	UBUS_METHOD_NOARG("up", not_supported),
	UBUS_METHOD_NOARG("down", not_supported),
	UBUS_METHOD_NOARG("dpp_listen", not_supported),
	UBUS_METHOD_NOARG("dpp_stop_listen", not_supported),
};

static struct ubus_object_type radio_type = UBUS_OBJECT_TYPE("wifi.radio", radio_methods);
static struct ubus_object_type ap_type = UBUS_OBJECT_TYPE("wifi.ap", ap_methods);

/* ---------------------------------------------------------------- events */

/* wifi.sta connected/disconnected with the AP's BSSID: map-agent's process_sta_con_dis_evt drops a station
 * event without data.bssid, so the STA reached the controller only through the agent's 60 s assoclist poll and an
 * early steer failed with INVALID_ARGUMENT (DJA0231, 12 Oct 2026). */
static void send_sta_event_r(struct ap *p, const char *event, const char *mac, int reason)
{
	struct blob_attr *sg = stock_get("wireless.ssid", p->ifname);
	struct blob_attr *st = tbl(sg, p->ifname, 1);
	const char *bssid = fstr(st, "bssid", fstr(st, "mac_address", ""));
	void *d;

	blob_buf_init(&out, 0);
	/* connected/disconnected keep the Homeware (netdev) name even for an aliased BSS: map-agent finds their AP by
	 * data.bssid (process_sta_con_dis_evt), and ieee1905d, the other reader, takes the name as a netdev (its
	 * neighbour entry, arping -I, the relay of its Topology Notification) */
	blobmsg_add_string(&out, "ifname", p->ifname);
	blobmsg_add_string(&out, "event", event);
	d = blobmsg_open_table(&out, "data");
	blobmsg_add_string(&out, "macaddr", mac);
	if (valid_mac(bssid))
		blobmsg_add_string(&out, "bssid", bssid);
	if (reason >= 0)	/* map-agent's process_sta_con_dis_evt: INT32, the Client Disassociation Stats reason */
		blobmsg_add_u32(&out, "reason", (uint32_t)reason);
	blobmsg_close_table(&out, d);
	free(sg);
	ubus_send_event(srv, "wifi.sta", out.head);
}

static void send_sta_event(struct ap *p, const char *event, const char *mac)
{
	send_sta_event_r(p, event, mac, -1);
}

/* Last AP each STA associated to, for roam ordering (bounded; the oldest slot is reused when full). */
#define MAX_STA_LOC 128
struct sta_loc {
	char mac[18];
	struct ap *ap;
	unsigned int seq;
	struct ap *rs_ap;	/* the last deauth/disassoc from the tee: AP, time, 802.11 reason code */
	long long rs_ms;
	unsigned int reason;
	int qm_cap;		/* from the tee's (re)association request: 0 unknown, 1 no QoS Map bit, 2 QoS Map */
};
#define DISC_REASON_MS 10000	/* how long a tee reason waits for the stock Disconnected event */
static struct sta_loc sta_locs[MAX_STA_LOC];
static unsigned int sta_loc_seq;

static struct sta_loc *sta_loc_get(const char *mac, int create)
{
	struct sta_loc *l, *old = &sta_locs[0];

	for (l = sta_locs; l < sta_locs + MAX_STA_LOC; l++) {
		if (l->mac[0] && !strcasecmp(l->mac, mac))
			return l;
		if (l->seq < old->seq)
			old = l;
	}
	if (!create)
		return NULL;
	memset(old, 0, sizeof(*old));
	snprintf(old->mac, sizeof(old->mac), "%s", mac);
	old->seq = ++sta_loc_seq;
	return old;
}

static int sta_qm_cap(const char *mac)
{
	struct sta_loc *l = sta_loc_get(mac, 0);

	return l ? l->qm_cap : 0;
}

/* A STA that roams to AP p: report the old AP's disconnect first and record p. map-agent attaches an assoc event's
 * frame to the STA entry it already has, and a later disconnected(old) or connected(p) frees that entry, so the
 * Client Capability Report then fails with "no assoc frame" (0x03; O, DJA0231 25 Oct 2026). */
static void sta_loc_move(struct ap *p, const char *mac)
{
	struct sta_loc *l = sta_loc_get(mac, 1);

	if (l->ap && l->ap != p)
		send_sta_event(l->ap, "disconnected", mac);
	l->ap = p;
	l->seq = ++sta_loc_seq;
}

/* the STAs associated before this instance started (a restart, or map-agent's own start), so the first roam is
 * ordered too */
static void sta_loc_seed(void)
{
	struct blob_attr *xg, *xt, *s;
	size_t rem;
	int i;

	for (i = 0; i < naps; i++) {
		xg = stock_get("wireless.accesspoint.station", aps[i].stock_ap);
		xt = tbl(xg, aps[i].stock_ap, 1);
		if (xt)
			blobmsg_for_each_attr(s, xt, rem)
				if (blobmsg_type(s) == BLOBMSG_TYPE_TABLE && sta_is_associated(s) && valid_mac(blobmsg_name(s)))
					sta_loc_get(blobmsg_name(s), 1)->ap = &aps[i];
		free(xg);
	}
}

/* stock: wireless.accesspoint.station {ap_name, macaddr, state} (state Associated/Authorized/Disconnected/...)
 * IOPSYS: wifi.sta {ifname, event: connected|disconnected, data: {macaddr}} */
static void ev_station(struct ubus_context *ctx, struct ubus_event_handler *ev, const char *type, struct blob_attr *msg)
{
	const char *apn = NULL, *mac = NULL, *state = NULL;
	struct blob_attr *c;
	struct ap *p;
	size_t rem;

	(void)ctx; (void)ev; (void)type;
	if (!msg_valid(msg))
		return;
	blobmsg_for_each_attr(c, msg, rem) {
		if (blobmsg_type(c) != BLOBMSG_TYPE_STRING)
			continue;
		if (!strcmp(blobmsg_name(c), "ap_name")) apn = blobmsg_get_string(c);
		else if (!strcmp(blobmsg_name(c), "macaddr")) mac = blobmsg_get_string(c);
		else if (!strcmp(blobmsg_name(c), "state")) state = blobmsg_get_string(c);
	}
	if (!apn || !mac || !state || !valid_mac(mac) || !(p = ap_of_stock(apn)))
		return;
	if (!strcmp(state, "Associated")) {
		/* Cross-radio roam: stock hostapd reports the new association before the old radio's disassociation
		 * (O, DJA0231 11 Oct 2026). map-agent keeps one entry per STA, so connected(new) then disconnected(old)
		 * deletes the STA it just added and the controller keeps the old BSS. Emit the old disconnect first
		 * (already done when the tee's assoc event came first). */
		struct sta_loc *l;

		sta_loc_move(p, mac);
		/* a new association on this AP ends any reason still waiting from the last session (stock reports
		 * Disconnected before Associated on the same AP) */
		if ((l = sta_loc_get(mac, 0)) && l->rs_ap == p)
			l->rs_ap = NULL;
		send_sta_event(p, "connected", mac);
		qm_queue(p, mac);	/* QoS Map Configure once it is Authorized */
	} else if (!strcmp(state, "Authorized")) {
		qm_queue(p, mac);
	} else if (!strcmp(state, "Disconnected")) {
		struct sta_loc *l = sta_loc_get(mac, 0);
		int reason = -1;

		if (l && l->ap && l->ap != p)
			return;	/* the old radio's late disassociation after a roam: already reported */
		if (l) {
			l->ap = NULL;
			/* the 802.11 reason of the tee's deauth/disassoc for this AP (it comes first, I), else none:
			 * map-agent then reports 1 (unspecified) */
			if (l->rs_ap == p && now_ms() - l->rs_ms <= DISC_REASON_MS)
				reason = (int)l->reason;
			l->rs_ap = NULL;
		}
		send_sta_event_r(p, "disconnected", mac, reason);
	}
}

/* stock: wireless.accesspoint.station.btm_report {ap_name STRING, macaddr STRING, response_code INT32, target_mac
 * STRING, body STRING} (hostapd f0f852aa, the function at 0x7c7a4: response_code is the report's status byte, added as
 * blobmsg INT32 at 0x7C854)
 * IOPSYS: wifi.sta {ifname, event: btm-resp, data: {macaddr, target_bssid, status}}. map-agent's policy
 * (agent_ubus_events.c process_sta_btm_resp_evt) has status as a STRING and drops the event without it, so the
 * Client Steering BTM Report and Steering Completed never went out: status is the decimal string.
 * A second source is the dongle's event 156 on the tee (tee_btm): hostapd builds btm_report from that event but drops
 * it when it has no entry for the STA (disassembly f0f852aa the function at 0x4a328). Each
 * response goes out once: whichever source comes first, keyed on (AP, STA, dialog token) for btm_dup_ms (btm_dup).
 * map-agent sends one Client Steering BTM Report per btm-resp, so a copy from both would reach the controller twice. */
#define BTM_DUP_MS 3000
#define BTM_SEEN 16
static int btm_dup_ms = BTM_DUP_MS;
static struct btm_seen {
	const struct ap *ap;
	char mac[18];
	int token;		/* the response's dialog token, -1 unknown (a stock report without its body) */
	long long ms;
} btm_seen[BTM_SEEN];

/* 1 if this AP reported a response from MAC with this dialog token (or with either token unknown) in the last
 * btm_dup_ms; else it is recorded (over the oldest entry) and 0 */
static int btm_dup(const struct ap *p, const char *mac, int token)
{
	struct btm_seen *s, *old = btm_seen;
	long long now = now_ms();

	for (s = btm_seen; s < btm_seen + BTM_SEEN; s++) {
		if (s->ap == p && !strcasecmp(s->mac, mac) && now - s->ms <= btm_dup_ms &&
		    (s->token == token || s->token < 0 || token < 0))
			return 1;
		if (s->ms < old->ms)
			old = s;
	}
	old->ap = p;
	snprintf(old->mac, sizeof(old->mac), "%s", mac);
	old->token = token;
	old->ms = now;
	return 0;
}

static void btm_post(const struct ap *p, const char *mac, const char *tgt, const char *st)
{
	void *d;

	blob_buf_init(&out, 0);
	blobmsg_add_string(&out, "ifname", ev_name(p));
	blobmsg_add_string(&out, "event", "btm-resp");
	d = blobmsg_open_table(&out, "data");
	blobmsg_add_string(&out, "macaddr", mac);
	if (valid_mac(tgt))
		blobmsg_add_string(&out, "target_bssid", tgt);
	blobmsg_add_string(&out, "status", st);
	blobmsg_close_table(&out, d);
	ubus_send_event(srv, "wifi.sta", out.head);
}

/* the dialog token of a stock report's body (hex of the action body from the category octet: 0a 08 token status
 * ...), -1 without one */
static int btm_body_token(const char *body)
{
	unsigned v;

	if (!body || strlen(body) < 8 || strncasecmp(body, "0a08", 4) || !isxdigit((unsigned char)body[4]) ||
	    !isxdigit((unsigned char)body[5]) || sscanf(body + 4, "%2x", &v) != 1)
		return -1;
	return (int)v;
}

static void ev_btm(struct ubus_context *ctx, struct ubus_event_handler *ev, const char *type, struct blob_attr *msg)
{
	const char *apn, *mac, *tgt;
	struct blob_attr *rc;
	char st[12];
	struct ap *p;

	(void)ctx; (void)ev; (void)type;
	if (!msg_valid(msg))
		return;
	apn = fstr(msg, "ap_name", NULL);
	mac = fstr(msg, "macaddr", NULL);
	rc = field(msg, "response_code");
	if (!apn || !mac || !valid_mac(mac) || !rc || !(p = ap_of_stock(apn)))
		return;
	if (blobmsg_type(rc) == BLOBMSG_TYPE_STRING) {
		char *e;
		long v = strtol(blobmsg_get_string(rc), &e, 10);

		if (e == blobmsg_get_string(rc) || *e || v < 0 || v > 255)
			return;
		snprintf(st, sizeof(st), "%ld", v);
	} else
		snprintf(st, sizeof(st), "%lld", fint(msg, "response_code", 0) & 0xff);
	tgt = fstr(msg, "target_mac", NULL);
	if (btm_dup(p, mac, btm_body_token(fstr(msg, "body", NULL)))) {
		if (verbose)
			logm("btm_report %s %s: already sent from the tee", p->ifname, mac);
		return;
	}
	btm_post(p, mac, tgt, st);
}

/* stock: wireless.accesspoint.station.beacon_report, one event per reported BSS, then one with an empty body:
 *   {event: response|timeout, ap_name, macaddr, [bssid, channel, rcpi, rsni,] body}
 * (O, disassembly of hostapd f0f852aa the function at 0x7c618; DJA0231 capture 11 Oct 2026). "body" is the hex of one complete Measurement
 * Report element (EID 0x27, type 5 = Beacon), exactly what the STA sent. IOPSYS map-agent builds its Beacon Metrics
 * Response from a received Radio Measurement Report action frame (wifi.iface frame-rx {action: <hex frame>}), so the
 * elements of one request are collected per STA and handed over as one synthesized action frame: 802.11 header
 * (action, addr2 = STA; addr1/addr3 unknown here, zero), category 5, action 1, the first element's token, elements.
 * The frame is flushed on the empty-body (end) event, on "timeout", or 2 s after the last element. */
#define BCN_MAX_STA 8
#define BCN_MAX_BYTES 1024
struct bcn_acc {
	char mac[18];
	char ifname[16];
	unsigned char buf[BCN_MAX_BYTES];
	int len;
	struct uloop_timeout t;
};
static struct bcn_acc bcn[BCN_MAX_STA];

static int hexval(int c)
{
	return isdigit(c) ? c - '0' : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : -1;
}

static int parse_mac(const char *s, unsigned char *m)
{
	for (int i = 0; i < 6; i++) {
		int h = hexval(s[3 * i]), l = hexval(s[3 * i + 1]);

		if (h < 0 || l < 0 || (i < 5 && s[3 * i + 2] != ':'))
			return -1;
		m[i] = (unsigned char)(h << 4 | l);
	}
	return s[17] ? -1 : 0;
}

static void bcn_flush(struct bcn_acc *b)
{
	static const char hx[] = "0123456789abcdef";
	unsigned char hdr[27] = { 0xd0, 0x00 };	/* FC: management, action; duration, addr1 zero */
	char *str;
	void *d;
	int n = 27 + b->len;

	uloop_timeout_cancel(&b->t);
	if (!b->len || parse_mac(b->mac, hdr + 10)) {
		b->len = 0;
		b->mac[0] = 0;	/* release the slot */
		return;
	}
	hdr[24] = 5;		/* category: radio measurement */
	hdr[25] = 1;		/* action: radio measurement report */
	hdr[26] = b->buf[2];	/* dialog token: the first element's measurement token */
	str = malloc(2 * n + 1);
	if (str) {
		for (int i = 0; i < n; i++) {
			unsigned char c = i < 27 ? hdr[i] : b->buf[i - 27];

			str[2 * i] = hx[c >> 4];
			str[2 * i + 1] = hx[c & 15];
		}
		str[2 * n] = 0;
		blob_buf_init(&out, 0);
		blobmsg_add_string(&out, "ifname", ev_name_of(b->ifname));
		blobmsg_add_string(&out, "event", "frame-rx");
		d = blobmsg_open_table(&out, "data");
		blobmsg_add_string(&out, "action", str);
		blobmsg_close_table(&out, d);
		ubus_send_event(srv, "wifi.iface", out.head);
		free(str);
	}
	b->len = 0;
	b->mac[0] = 0;
}

static void bcn_timer(struct uloop_timeout *t)
{
	bcn_flush(container_of(t, struct bcn_acc, t));
}

static void ev_bcn(struct ubus_context *ctx, struct ubus_event_handler *ev, const char *type, struct blob_attr *msg)
{
	const char *apn, *mac, *evn, *body;
	struct bcn_acc *b = NULL, *freeb = NULL;
	unsigned char el[BCN_MAX_BYTES], m6[6];
	size_t hl;
	char lmac[18];
	struct ap *p;

	(void)ctx; (void)ev; (void)type;
	if (!msg_valid(msg))
		return;
	apn = fstr(msg, "ap_name", NULL);
	mac = fstr(msg, "macaddr", NULL);
	evn = fstr(msg, "event", "");
	body = fstr(msg, "body", "");
	hl = strlen(body);
	if (!apn || !mac || strlen(mac) != 17 || parse_mac(mac, m6) || !(p = ap_of_stock(apn)))
		return;
	for (int i = 0; i < 17; i++)
		lmac[i] = (char)tolower((unsigned char)mac[i]);
	lmac[17] = 0;
	for (int i = 0; i < BCN_MAX_STA; i++) {
		if (!strcmp(bcn[i].mac, lmac) && !strcmp(bcn[i].ifname, p->ifname))
			b = &bcn[i];
		else if (!bcn[i].mac[0] && !freeb)
			freeb = &bcn[i];
	}
	if (!hl || strcmp(evn, "response")) {	/* end of this request's reports, or timeout */
		if (b)
			bcn_flush(b);
		return;
	}
	/* one complete Measurement Report element: EID 0x27, length byte matching the body */
	if (hl % 2 || hl / 2 > sizeof(el) || hl < 10)
		return;
	for (size_t i = 0; i < hl / 2; i++) {
		int h = hexval(body[2 * i]), l = hexval(body[2 * i + 1]);

		if (h < 0 || l < 0)
			return;
		el[i] = (unsigned char)(h << 4 | l);
	}
	if (el[0] != 0x27 || (size_t)el[1] + 2 != hl / 2)
		return;
	if (!b) {
		if (!freeb)
			return;
		b = freeb;
		snprintf(b->mac, sizeof(b->mac), "%s", lmac);
		snprintf(b->ifname, sizeof(b->ifname), "%s", p->ifname);
		b->len = 0;
		b->t.cb = bcn_timer;
	}
	if (b->len + (int)(hl / 2) > BCN_MAX_BYTES)
		bcn_flush(b);
	if (!b->mac[0]) {	/* flushed above: start again for this STA */
		snprintf(b->mac, sizeof(b->mac), "%s", lmac);
		snprintf(b->ifname, sizeof(b->ifname), "%s", p->ifname);
	}
	memcpy(b->buf + b->len, el, hl / 2);
	b->len += (int)(hl / 2);
	uloop_timeout_set(&b->t, 2000);
}

static struct ubus_event_handler eh_station = { .cb = ev_station };
static struct ubus_event_handler eh_btm = { .cb = ev_btm };
static struct ubus_event_handler eh_bcn = { .cb = ev_bcn };

/* Dongle events from the stock hostapd's event tee (dhd_event_tee.so, fan-out slot TEE_PATH.1; slot 0 belongs to
 * wlclient's -Dwl supplicant): Ethernet (14) + bcmeth (10) + wl_event_msg_t in network byte order (48: version,
 * flags, event_type, status, reason, auth_type, datalen, addr[6], ifname[16], ifidx, bsscfgidx), then the data.
 * - WLC_E_ACTION_FRAME_RX (75): a 16-byte rx header and the frame body from its category octet (O, DJA0231 17 Oct
 *   2026) -> wifi.iface frame-rx {action: <hex frame>} with the header
 *   bcn_flush synthesizes (addr2 = the sender). Radio measurement (category 5) is left to ev_bcn: hostapd reports
 *   those through its beacon_report event.
 * - 8/10/186 (re)association request elements -> wifi.sta assoc|reassoc {macaddr, raw, bssid} (tee_assoc). The stock
 *   hostapd sends no ubus event with them (disassembly f0f852aa; its station get report_assoc_frame has an unverified
 *   layout), and map-agent needs the frame for the Client Capability Report (reason 0x03 without it). A radio that
 *   posts 186 too (.116) posts 8/10 first (O, DJA0231 26/27 Oct 2026), so there an 8/10 waits up to assoc_hold_ms for
 *   the 186 of the same association, whose own bytes (the station's capability, a reassociation's Current AP) win.
 * - 5/6/11/12 deauthentication/disassociation -> wifi.sta deauth {macaddr, reason, bssid} (tee_deauth).
 * - 156 BTM Response -> wifi.sta btm-resp, when the stock btm_report has not already sent it (tee_btm).
 * The AP's SSID and BSSID are the stock ones, or the driver's for a BSS another daemon runs with its own SSID
 * (ap_ids, run_ids). */
#define TEE_SLOT "/var/run/dhd_event.tee.1"
/* The BCM4360 wl.ko radio (DJA0230 2.4 GHz) posts its events to /dev/wl_event instead, in the same framing with the
 * same 16-byte rx header for 75 and 137 (disassembly of wl.ko); the tee
 * copies them to its own socket set, read here from slot .1 the same way. A radio's records come from one set only. */
#define WL_TEE_SLOT "/var/run/wl_event.tee.1"
#define WLC_E_ACTION_FRAME_RX 75
static const char *tee_path = TEE_SLOT;
static const char *wl_tee_path = WL_TEE_SLOT;
static struct uloop_fd tee_fd = { .fd = -1 };
static struct uloop_fd wl_tee_fd = { .fd = -1 };

static uint32_t be32(const unsigned char *p)
{
	return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static const char hx[] = "0123456789abcdef";

static int dpp_rx(struct ap *p, const unsigned char *m, size_t dlen);
static void dpp_txs(const struct ap *p, const unsigned char *m, size_t dlen);
static int is_bsta(const char *ifname);

static void tee_action(struct ap *p, const unsigned char *m, size_t dlen)
{
	const unsigned char *body = m + 24 + 48 + 16;
	size_t blen, fl;
	char *str;
	void *d;

	if (dlen < 16 + 1)
		return;
	blen = dlen - 16;
	if (body[0] == 5)
		return;
	fl = 24 + blen;
	str = malloc(2 * fl + 1);
	if (!str)
		return;
	for (size_t k = 0; k < fl; k++) {
		unsigned char c = k >= 24 ? body[k - 24] : k == 0 ? 0xd0 : k >= 10 && k < 16 ? m[24 + 24 + k - 10] : 0;

		str[2 * k] = hx[c >> 4];
		str[2 * k + 1] = hx[c & 15];
	}
	str[2 * fl] = 0;
	blob_buf_init(&out, 0);
	blobmsg_add_string(&out, "ifname", ev_name(p));
	blobmsg_add_string(&out, "event", "frame-rx");
	d = blobmsg_open_table(&out, "data");
	blobmsg_add_string(&out, "action", str);
	blobmsg_close_table(&out, d);
	ubus_send_event(srv, "wifi.iface", out.head);
	free(str);
}

static int ie_has(const unsigned char *d, size_t n, int id)
{
	for (size_t o = 0; o + 2 <= n && o + 2 + d[o + 1] <= n; o += 2 + (size_t)d[o + 1])
		if (d[o] == id)
			return 1;
	return 0;
}

/* the AP's SSID and BSSID from the stock wireless.ssid get (0 when the BSSID is unknown) */
static int stock_ids(struct ap *p, char *ssid, size_t sl, char *bssid)
{
	struct blob_attr *sg = stock_get("wireless.ssid", p->ifname);
	struct blob_attr *st = tbl(sg, p->ifname, 1);
	const char *b = fstr(st, "bssid", fstr(st, "mac_address", ""));
	int ok = valid_mac(b);

	snprintf(ssid, sl, "%s", fstr(st, "ssid", ""));
	if (ok)
		snprintf(bssid, 18, "%s", b);
	free(sg);
	return ok;
}

/* `wlctl -i <if> ssid` -> 0 and the SSID for `Current SSID: "<1..32 printable ASCII>"` and nothing but white space
 * after it; wl writes other octets as \xNN escapes, so a backslash or a quote inside is refused (-1) */
static int parse_cur_ssid(const char *o, char *ssid, size_t sl)
{
	const char *s, *e;
	size_t n;

	while (*o == ' ' || *o == '\t')
		o++;
	if (strncmp(o, "Current SSID: \"", 15))
		return -1;
	s = o + 15;
	if (!(e = strchr(s, '"')) || (n = (size_t)(e - s)) == 0 || n > 32 || n >= sl)
		return -1;
	for (size_t k = 0; k < n; k++)
		if (s[k] < 0x20 || s[k] > 0x7e || s[k] == '\\')
			return -1;
	for (e++; *e; e++)
		if (!isspace((unsigned char)*e))
			return -1;
	memcpy(ssid, s, n);
	ssid[n] = 0;
	return 0;
}

/* `wlctl -i <if> bssid` -> 0 and the lower-case MAC for one MAC (any case) and white space; all zero (a BSS that is
 * down) is refused */
static int parse_bssid_txt(const char *o, char *bssid)
{
	char b[18];
	size_t n = 0;

	while (isspace((unsigned char)*o))
		o++;
	while (o[n] && !isspace((unsigned char)o[n]))
		n++;
	if (n != 17)
		return -1;
	for (size_t k = 0; k < 17; k++)
		b[k] = (char)tolower((unsigned char)o[k]);
	b[17] = 0;
	for (o += n; *o; o++)
		if (!isspace((unsigned char)*o))
			return -1;
	if (!valid_mac(b) || !strcmp(b, "00:00:00:00:00:00"))
		return -1;
	memcpy(bssid, b, 18);
	return 0;
}

/* The running BSS's SSID and BSSID from the driver (wlctl ssid, bssid: two forks), read at most once per RUN_IDS_MS
 * per AP; 1 when both are valid. run_differs: they are and the SSID isn't STOCK_SSID. For a BSS another daemon runs
 * with its own SSID: a sidecar hostapd ran wl1_2 with an SSID of its own while the stock wireless.ssid gives the UCI SSID
 * (O, DJA0231 27 Oct 2026), so no (re)association request carries the stock SSID. Whether the stock BSSID differs too
 * is U; the driver's is used with the driver's SSID. */
#define RUN_IDS_MS 5000
static int run_ids(struct ap *p, const char *stock_ssid)
{
	static const char *const a_ssid[] = { "ssid", NULL }, *const a_bssid[] = { "bssid", NULL };
	long long now = now_ms();
	char o[128];

	if (p->run_ms && now - p->run_ms < RUN_IDS_MS)
		return p->run_ok;
	p->run_ms = now ? now : 1;
	p->run_ok = wl_cmd(p->ifname, o, sizeof(o), a_ssid) == 0 && !parse_cur_ssid(o, p->run_ssid, sizeof(p->run_ssid))
		    && wl_cmd(p->ifname, o, sizeof(o), a_bssid) == 0 && !parse_bssid_txt(o, p->run_bssid);
	p->run_differs = p->run_ok && strcmp(p->run_ssid, stock_ssid);
	if (verbose && p->run_differs)
		logm("%s: the driver runs SSID \"%s\" (BSSID %s), not the stock \"%s\"", p->ifname, p->run_ssid,
		     p->run_bssid, stock_ssid);
	return p->run_ok;
}

/* the AP's SSID and BSSID for the tee's events (0 when the BSSID is unknown): the stock ones, or the driver's once
 * tee_assoc found a (re)association request with the driver's SSID on it and while that SSID still differs */
static int ap_ids(struct ap *p, char *ssid, size_t sl, char *bssid)
{
	int ok = stock_ids(p, ssid, sl, bssid);

	if (p->run_differs && run_ids(p, ssid) && p->run_differs) {
		snprintf(ssid, sl, "%s", p->run_ssid);
		snprintf(bssid, 18, "%s", p->run_bssid);
		return 1;
	}
	return ok;
}

/* recent (re)association events per AP and STA, so one association gives one event */
#define ASSOC_DUP_MS 2000
static struct { char mac[18]; struct ap *ap; long long t; } assoc_seen[16];

/* ------------------------------------------------- EasyMesh R2 tunneled messages and station reports (r2-tunneled)
 * map-agent 055ca033 (agent_ubus_events.c, agent_map.c) builds these R2 messages from the shim's events:
 *   wifi.sta assoc|reassoc {macaddr, raw, bssid, assoc|reassoc: <frame>}: process_sta_assoc_frm -> wifi_parse_all_frame
 *     -> Tunneled message, type 0/1 (get_frame_type picks the type by strstr("reassoc"/"assoc") on the data's JSON
 *     and reads the frame from the key of that name);
 *   wifi.iface action {action: <frame>}: wifi_parse_all_frame -> check_protocol (category at 24): category 10
 *     action 6 (BTM Query) -> type 2, after which map-agent sends its own BTM request with A3 as the candidate;
 *     action 26 (WNM Notification Request) -> type 3; ANQP (category 4, GAS Initial Request) is a "TODO" there
 *     (type stays 0xff and prepare_tunneled_message drops it) until our map-agent patch maps it to 4;
 *   wifi.sta assoc-failure {macaddr, status INT32}: Failed Connection (report_sta_assocfails, map-agent's own rate)
 *     and, for a known STA, a Topology Notification;
 *   wifi.sta probe-req {macaddr, rssi INT32}: a vendor CMDU, only in map-agent builds with EASYMESH_VENDOR_EXT
 *     (not our build);
 *   wifi.sta disconnected {.., reason INT32}: the Client Disassociation Stats reason (default 1).
 * <frame> is the hex of a whole 802.11 frame: map-agent takes the STA from A2 (offset 10) and the BSSID from A3 (16)
 * and puts the frame as it is in the Tunneled TLV. The dongle events carry no header (except event 186), so the shim
 * writes one: A1 = A3 = the AP's BSSID, A2 = the sender, duration and sequence 0. A frame longer than TUN_MAX isn't
 * tunneled: agent_gen_tunneled (agent_tlv.c) copies it into a 1500-byte CMDU before any bound check. Reports pass a
 * token bucket (rep_rl); probe requests another (probe_rl) and one per STA and radio per probe_sta_ms.
 * Sources (disassembly): the dongles post event 75 for action categories 1, 4,
 * (9 on .116) and 10 before any internal handling; stock hostapd keeps only category 4 of it (it answers ANQP itself),
 * and its event mask has 137 (probe request: 16-byte rx header, RSSI big-endian at +4, then the whole frame) but not
 * 23 (prune), 44 or 186. */
#define TUN_MAX 1400
struct rlim { int rate, burst; long long milli, last; };
static struct rlim rep_rl = { 10, 20, 0, 0 }, probe_rl = { 10, 10, 0, 0 };
static int probe_sta_ms = 1000;
#define PROBE_MAX_STA 64
static struct { unsigned char mac[6]; struct radio *r; long long t; } probe_seen[PROBE_MAX_STA];

/* token bucket: RATE per second, at most BURST at once; 0 when empty (or the rate is 0: off) */
static int rl_take(struct rlim *r)
{
	long long now = now_ms(), full = (long long)r->burst * 1000;

	if (r->rate <= 0 || r->burst <= 0)
		return 0;
	if (!r->last || now - r->last > 1000000)
		r->milli = full;
	else if ((r->milli += (now - r->last) * r->rate) > full)
		r->milli = full;
	r->last = now;
	if (r->milli < 1000)
		return 0;
	r->milli -= 1000;
	return 1;
}

/* hex of A (al bytes) followed by B (bl bytes); NULL without memory */
static char *hex2(const unsigned char *a, size_t al, const unsigned char *b, size_t bl)
{
	char *str = malloc(2 * (al + bl) + 1);

	if (!str)
		return NULL;
	for (size_t k = 0; k < al + bl; k++) {
		unsigned char c = k < al ? a[k] : b[k - al];

		str[2 * k] = hx[c >> 4];
		str[2 * k + 1] = hx[c & 15];
	}
	str[2 * (al + bl)] = 0;
	return str;
}

/* a management header: frame control (type 0, SUBTYPE), duration 0, A1 = A3 = BSS, A2 = STA, sequence 0 */
static void mgmt_hdr(unsigned char *h, int subtype, const unsigned char *sta, const unsigned char *bss)
{
	memset(h, 0, 24);
	h[0] = (unsigned char)(subtype << 4);
	memcpy(h + 4, bss, 6);
	memcpy(h + 10, sta, 6);
	memcpy(h + 16, bss, 6);
}

/* (Re)Association Request -> wifi.sta assoc|reassoc {macaddr, raw, bssid, assoc|reassoc}. map-agent keeps "raw" for
 * the Client Capability Report and map-controller reads it with a fixed 4-byte header (cap info, listen interval;
 * map-controller sta.c sta_update_capabilities) followed by the elements (BTM support from Extended Capabilities, RM,
 * MBO, multi-band). The dongle's data holds the elements at offset 0, 4 (association request: fixed fields first) or
 * 10 (reassociation: plus the current AP); event 186 carries the whole frame, 24-byte header first (disassembly: .4201
 * the function at 0x2457c4, .116 the function at 0x246124), so its elements are at 28 or 34. The offset is the one where this AP's SSID element is
 * (as a sidecar's wl_assoc_ies). raw = the frame's own cap info and listen interval when present (a
 * reassociation's current-AP field is dropped to keep the controller's 4-byte header), else a synthesized pair: ESS,
 * privacy when there is an RSN element, radio measurement when there is an RM Enabled Capabilities element; listen
 * interval 10 (I). The assoc|reassoc key is the whole frame for the Tunneled message: event 186's own bytes, else
 * mgmt_hdr + the fixed fields + the current AP (zero when the event doesn't carry it, I) + the elements. Only
 * accepted associations post these events (disassembly .4201 the function at 0x2458e0: a non-zero status returns before them).
 * One event per association (ASSOC_DUP_MS per AP and STA). On .116 the dongle posts 8/10 (elements only) and then 186
 * (the whole frame) for one association, in the same second (O, DJA0231 26/27 Oct 2026); posting the first tunneled a
 * reassociation with Current AP 00:00:00:00:00:00 and a synthesized cap info (0x1011 for the station's 0x1111). So
 * once a radio has posted a 186 (ev186; the dongle's event mask is the union of its consumers', and .4201 has no 186
 * at all), its 8/10 waits assoc_hold_ms (assoc_hold) and a 186 of the same AP and STA replaces it; the held
 * indication goes out by itself when none comes, or at once before a deauth of that STA (so the order stays). Until
 * a radio's first 186, its 8/10 go out at once and the 186 that follows is the duplicate (I: the first association
 * after a start is reported from 8/10). assoc_note runs when the indication arrives, as before. */
#define ASSOC_HOLD_MS 300
#define MAX_HELD 8
static int assoc_hold_ms = ASSOC_HOLD_MS;
static struct assoc_hold {
	struct uloop_timeout t;
	struct ap *ap;		/* NULL: free */
	uint32_t ev;
	unsigned char peer[6];
	unsigned char *data;	/* a copy of the event data */
	size_t len, o;		/* its length and the offset of the elements in it */
	char bssid[18];
	long long since;
} assoc_held[MAX_HELD];

/* the offset of the (re)association elements in DATA: where SSID's element is, at 0, 4 or 10, or (event 186, whole
 * frame) 28 or 34; -1 when it isn't there */
static long assoc_off(uint32_t ev, const unsigned char *data, size_t len, const char *ssid)
{
	static const size_t offs[] = { 0, 4, 10, 28, 34 };
	size_t sl = strlen(ssid);

	for (int i = 0; i < 5; i++) {
		size_t o = offs[i];

		if (o >= 24 && (ev != 186 || len < 24 || data[0] != (o == 28 ? 0x00 : 0x20)))
			continue;	/* a whole frame (event 186): FC of an association (0x00) or reassociation (0x20) */
		if (o + 2 + sl > len || data[o] != 0 || data[o + 1] != sl || memcmp(data + o + 2, ssid, sl))
			continue;
		return (long)o;
	}
	return -1;
}

/* what a (re)association tells at once: the STA is on P now (the old AP's disconnected goes out first), and whether it
 * takes a QoS Map (Extended Capabilities bit 32, octet 4 bit 0; IEEE 802.11 9.4.2.26) */
static void assoc_note(struct ap *p, const char *mac, const unsigned char *ies, size_t il)
{
	const unsigned char *x = NULL;

	sta_loc_move(p, mac);	/* before the frame: it must land on the new STA entry */
	for (size_t q = 0; q + 2 <= il && q + 2 + ies[q + 1] <= il; q += 2 + (size_t)ies[q + 1])
		if (ies[q] == 127) {
			x = ies + q;
			break;
		}
	sta_loc_get(mac, 1)->qm_cap = x && x[1] >= 5 && (x[6] & 0x01) ? 2 : 1;
}

/* the event for one (re)association: elements at O of DATA (LEN bytes), the AP's BSSID */
static void assoc_post(struct ap *p, uint32_t ev, const unsigned char *peer, const unsigned char *data, size_t len,
		       size_t o, const char *bssid)
{
	static const unsigned char zero6[6];
	const unsigned char *ies = data + o, *cur = zero6;
	unsigned char fix[4], hdr[24], bss[6], body[10];
	size_t il = len - o;
	char mac[18], *str, *fstr_ = NULL;
	long long now = now_ms();
	int i, slot = 0, re;
	void *d;

	snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x", peer[0], peer[1], peer[2], peer[3], peer[4], peer[5]);
	for (i = 0; i < 16; i++)
		if (assoc_seen[i].t < assoc_seen[slot].t)
			slot = i;
	snprintf(assoc_seen[slot].mac, sizeof(assoc_seen[slot].mac), "%s", mac);
	assoc_seen[slot].ap = p;
	assoc_seen[slot].t = now;
	assoc_note(p, mac, ies, il);
	qm_queue(p, mac);
	re = ev == 10 || (ev == 186 && (o == 10 || o == 34));
	if (o >= 24)
		memcpy(fix, data + 24, 4);
	else if (o >= 4)
		memcpy(fix, data, 4);
	else {
		unsigned int cap = 0x0001 | (ie_has(ies, il, 48) ? 0x0010 : 0) | (ie_has(ies, il, 70) ? 0x1000 : 0);

		fix[0] = cap & 0xff; fix[1] = cap >> 8; fix[2] = 10; fix[3] = 0;
	}
	if (o == 10 || o == 34)
		cur = data + o - 6;
	str = hex2(fix, 4, ies, il);
	if (!str)
		return;
	/* the whole frame for the Tunneled message, when it fits */
	if (o >= 24 && len <= TUN_MAX)
		fstr_ = hex2(data, len, NULL, 0);
	else if (o < 24 && 24 + 4 + (re ? 6 : 0) + il <= TUN_MAX && !parse_mac(bssid, bss)) {
		unsigned char *f = malloc(24 + 10 + il);

		if (f) {
			mgmt_hdr(hdr, re ? 2 : 0, peer, bss);
			memcpy(body, fix, 4);
			memcpy(body + 4, cur, 6);
			memcpy(f, hdr, 24);
			memcpy(f + 24, body, re ? 10 : 4);
			memcpy(f + 24 + (re ? 10 : 4), ies, il);
			fstr_ = hex2(f, 24 + (re ? 10 : 4) + il, NULL, 0);
			free(f);
		}
	} else if (verbose)
		logm("%s: %s request from %s (%zu bytes) not tunneled: over %d bytes", p->ifname, re ? "reassociation" :
		     "association", mac, 24 + 4 + il, TUN_MAX);
	blob_buf_init(&out, 0);
	blobmsg_add_string(&out, "ifname", ev_name(p));
	blobmsg_add_string(&out, "event", re ? "reassoc" : "assoc");
	d = blobmsg_open_table(&out, "data");
	blobmsg_add_string(&out, "macaddr", mac);
	blobmsg_add_string(&out, "raw", str);
	blobmsg_add_string(&out, "bssid", bssid);
	if (fstr_)
		blobmsg_add_string(&out, re ? "reassoc" : "assoc", fstr_);
	blobmsg_close_table(&out, d);
	ubus_send_event(srv, "wifi.sta", out.head);
	free(str);
	free(fstr_);
}

static void held_free(struct assoc_hold *h)
{
	uloop_timeout_cancel(&h->t);
	free(h->data);
	h->data = NULL;
	h->ap = NULL;
}

/* a held indication goes out (no 186 came, a deauth of its STA, or the table is full) */
static void held_post(struct assoc_hold *h)
{
	assoc_post(h->ap, h->ev, h->peer, h->data, h->len, h->o, h->bssid);
	held_free(h);
}

static void held_timer(struct uloop_timeout *t)
{
	held_post(container_of(t, struct assoc_hold, t));
}

static struct assoc_hold *held_of(const struct ap *p, const unsigned char *peer)
{
	for (int i = 0; i < MAX_HELD; i++)
		if (assoc_held[i].ap == p && !memcmp(assoc_held[i].peer, peer, 6))
			return &assoc_held[i];
	return NULL;
}

/* hold an 8/10 indication for assoc_hold_ms; with the table full the oldest goes out now. 0 without memory */
static int assoc_hold(struct ap *p, uint32_t ev, const unsigned char *peer, const unsigned char *data, size_t len,
		      size_t o, const char *bssid)
{
	struct assoc_hold *h = NULL, *old = NULL;
	unsigned char *c = malloc(len);

	if (!c)
		return 0;
	memcpy(c, data, len);
	for (int i = 0; i < MAX_HELD && !h; i++)
		if (!assoc_held[i].ap)
			h = &assoc_held[i];
		else if (!old || assoc_held[i].since < old->since)
			old = &assoc_held[i];
	if (!h) {
		held_post(old);
		h = old;
	}
	h->ap = p;
	h->ev = ev;
	memcpy(h->peer, peer, 6);
	h->data = c;
	h->len = len;
	h->o = o;
	snprintf(h->bssid, sizeof(h->bssid), "%s", bssid);
	h->since = now_ms();
	h->t.cb = held_timer;
	uloop_timeout_set(&h->t, assoc_hold_ms);
	return 1;
}

static void tee_assoc(struct ap *p, uint32_t ev, const unsigned char *peer, const unsigned char *data, size_t len)
{
	char ssid[33], bssid[18], mac[18];
	struct assoc_hold *h;
	long o = -1;
	int i;

	snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x", peer[0], peer[1], peer[2], peer[3], peer[4], peer[5]);
	if (stock_ids(p, ssid, sizeof(ssid), bssid))
		o = assoc_off(ev, data, len, ssid);
	/* not the stock SSID: the BSS may run with another one (run_ids) */
	if (o < 0 && run_ids(p, ssid) && p->run_differs && (o = assoc_off(ev, data, len, p->run_ssid)) >= 0)
		snprintf(bssid, sizeof(bssid), "%s", p->run_bssid);
	if (o < 0) {
		if (verbose)
			logm("%s: event %u from %s has no association elements (len %zu)", p->ifname, ev, mac, len);
		return;
	}
	h = held_of(p, peer);
	if (ev == 186) {
		if (p->radio)
			p->radio->ev186 = 1;
		if (h)
			held_free(h);	/* the whole frame replaces the held indication */
	} else if (h)
		return;			/* a second indication of the held association */
	for (i = 0; i < 16; i++)
		if (assoc_seen[i].ap == p && !strcmp(assoc_seen[i].mac, mac) && now_ms() - assoc_seen[i].t < ASSOC_DUP_MS)
			return;
	if (ev != 186 && p->radio && p->radio->ev186 && assoc_hold_ms > 0 &&
	    assoc_hold(p, ev, peer, data, len, (size_t)o, bssid)) {
		assoc_note(p, mac, data + o, len - (size_t)o);	/* now, before the stock Associated's connected */
		return;
	}
	assoc_post(p, ev, peer, data, len, (size_t)o, bssid);
}

/* deauthentication/disassociation (5 WLC_E_DEAUTH, 6 DEAUTH_IND, 11 DISASSOC, 12 DISASSOC_IND) -> wifi.sta deauth
 * {macaddr, reason, bssid}: map-agent's process_sta_deauth_evt needs all three and sends a Failed Connection message
 * for the connection-failure reason codes (report_sta_assocfails). reason = the event's 802.11 reason code. */
static void tee_deauth(struct ap *p, const unsigned char *peer, uint32_t reason)
{
	char ssid[33], bssid[18], mac[18];
	struct assoc_hold *h = held_of(p, peer);
	struct sta_loc *l;
	void *d;

	if (h)
		held_post(h);	/* a held association of this STA goes out first */
	if (!ap_ids(p, ssid, sizeof(ssid), bssid))
		return;
	snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x", peer[0], peer[1], peer[2], peer[3], peer[4], peer[5]);
	if (!(peer[0] & 1)) {	/* the reason for the stock Disconnected event that follows (ev_station) */
		l = sta_loc_get(mac, 1);
		/* the first one wins: after a STA's deauth (6, reason 3) the dongle posts its own DISASSOC_IND with
		 * reason 8 (O, DJA0231 26 Oct 2026), and the Client Disassociation Stats want the peer's reason */
		if (l->rs_ap != p || now_ms() - l->rs_ms > DISC_REASON_MS) {
			l->rs_ap = p;
			l->rs_ms = now_ms();
			l->reason = reason & 0xffff;
		}
	}
	blob_buf_init(&out, 0);
	blobmsg_add_string(&out, "ifname", ev_name(p));
	blobmsg_add_string(&out, "event", "deauth");
	d = blobmsg_open_table(&out, "data");
	blobmsg_add_string(&out, "macaddr", mac);
	blobmsg_add_u32(&out, "reason", reason & 0xffff);
	blobmsg_add_string(&out, "bssid", bssid);
	blobmsg_close_table(&out, d);
	ubus_send_event(srv, "wifi.sta", out.head);
}

/* event 156 (the dongle's BTM Response handler; disassembly .116 the function at 0x28f774 0x28F7C0, .4201 both chips): the action body from
 * the category octet, no rx header: 0a 08 token status termination-delay [target BSSID when status is 0 (Accept)]
 * [candidates]. Posted for a known SCB on a BSS with WNM BSS-Transition, before hostapd looks the STA up (its
 * the function at 0x4a328 drops the report for a STA it has no entry for). -> wifi.sta btm-resp, the same as ev_btm, once (btm_dup) */
static void tee_btm(struct ap *p, const unsigned char *peer, const unsigned char *b, size_t len)
{
	char mac[18], tgt[18] = "", st[4];

	if (len < 5 || b[0] != 10 || b[1] != 8 || (peer[0] & 1))
		return;
	snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x", peer[0], peer[1], peer[2], peer[3], peer[4], peer[5]);
	if (b[3] == 0 && len >= 11)
		snprintf(tgt, sizeof(tgt), "%02x:%02x:%02x:%02x:%02x:%02x", b[5], b[6], b[7], b[8], b[9], b[10]);
	snprintf(st, sizeof(st), "%u", b[3]);
	if (btm_dup(p, mac, b[2])) {
		if (verbose)
			logm("tee BTM response %s %s token %u: already sent from btm_report", p->ifname, mac, b[2]);
		return;
	}
	btm_post(p, mac, tgt, st);
}

/* event 75 from STA PEER: BTM Query (category 10 action 6) -> 2, WNM Notification Request (10/26) -> 3, a GAS Initial
 * Request (4/10, or 9/10: the Protected Dual of Public Action frame a PMF station sends once associated, with the
 * Public Action field values; the 3160 on a DJA0231, 6 Nov 2026) whose first advertisement protocol is ANQP (0) -> 4
 * (map-agent's tunneled message types); else 0. Minimum lengths: the dialog token and one more field; for GAS the
 * whole Advertisement Protocol element (108) and the query length. */
static int tun_kind(const unsigned char *b, size_t n)
{
	if (n >= 4 && b[0] == 10 && (b[1] == 6 || b[1] == 26))
		return b[1] == 6 ? 2 : 3;
	if (n >= 7 && (b[0] == 4 || b[0] == 9) && b[1] == 10 && b[3] == 108 && b[4] >= 2 && (size_t)b[4] + 7 <= n && b[6] == 0)
		return 4;
	return 0;
}

/* event 75: a frame map-agent tunnels -> wifi.iface action {action: mgmt_hdr + the body from the category octet} */
static void tee_tunnel(struct ap *p, const unsigned char *m, size_t dlen)
{
	const unsigned char *body = m + 24 + 48 + 16, *peer = m + 24 + 24;
	unsigned char hdr[24], bss[6];
	char ssid[33], bssid[18], *str;
	size_t blen;
	int kind;
	void *d;

	if (dlen < 16 + 4)
		return;
	blen = dlen - 16;
	if (!(kind = tun_kind(body, blen)) || (peer[0] & 1))
		return;
	if (24 + blen > TUN_MAX) {
		if (verbose)
			logm("%s: tunneled frame type %d (%zu bytes) dropped: over %d bytes", p->ifname, kind, 24 + blen,
			     TUN_MAX);
		return;
	}
	if (!rl_take(&rep_rl)) {
		if (verbose)
			logm("%s: tunneled frame type %d dropped by the rate limit", p->ifname, kind);
		return;
	}
	if (!ap_ids(p, ssid, sizeof(ssid), bssid) || parse_mac(bssid, bss))
		return;
	mgmt_hdr(hdr, 13, peer, bss);
	if (!(str = hex2(hdr, 24, body, blen)))
		return;
	blob_buf_init(&out, 0);
	blobmsg_add_string(&out, "ifname", ev_name(p));
	blobmsg_add_string(&out, "event", "action");
	d = blobmsg_open_table(&out, "data");
	blobmsg_add_string(&out, "action", str);
	blobmsg_close_table(&out, d);
	ubus_send_event(srv, "wifi.iface", out.head);
	free(str);
}

/* event 137 (probe request: a 16-byte rx header with the RSSI as a big-endian int32 at 4, then the whole frame; posted
 * on the radio's primary BSS; disassembly .116 the function at 0x27d5cc, stock hostapd the function at 0x8a02c) -> wifi.sta probe-req {macaddr, rssi}, at
 * most one per STA and radio per probe_sta_ms and probe_rl overall. Group SAs and implausible RSSI are dropped. */
static void tee_probe(struct ap *p, const unsigned char *m, size_t dlen)
{
	const unsigned char *rx = m + 24 + 48, *fr = rx + 16, *sa = fr + 10;
	long long now = now_ms();
	int32_t rssi;
	int i, slot = 0;
	char mac[18];
	void *d;

	if (dlen < 16 + 24 || (fr[0] & 0xfc) != 0x40 || (sa[0] & 1))
		return;
	rssi = (int32_t)be32(rx + 4);
	if (rssi < -127 || rssi >= 0)
		return;
	for (i = 0; i < PROBE_MAX_STA; i++) {
		if (probe_seen[i].r == p->radio && !memcmp(probe_seen[i].mac, sa, 6)) {
			if (now - probe_seen[i].t < probe_sta_ms)
				return;
			slot = i;
			break;
		}
		if (probe_seen[i].t < probe_seen[slot].t)
			slot = i;
	}
	if (!rl_take(&probe_rl))
		return;
	memcpy(probe_seen[slot].mac, sa, 6);
	probe_seen[slot].r = p->radio;
	probe_seen[slot].t = now;
	snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x", sa[0], sa[1], sa[2], sa[3], sa[4], sa[5]);
	blob_buf_init(&out, 0);
	blobmsg_add_string(&out, "ifname", ev_name(p));
	blobmsg_add_string(&out, "event", "probe-req");
	d = blobmsg_open_table(&out, "data");
	blobmsg_add_string(&out, "macaddr", mac);
	blobmsg_add_u32(&out, "rssi", (uint32_t)rssi);
	blobmsg_close_table(&out, d);
	ubus_send_event(srv, "wifi.sta", out.head);
}

/* event 23 (WLC_E_PRUNE) on an AP: the dongle refused a STA's authentication or association (disassembly .4201: privacy
 * mismatch in the association request, 0x247014; an unsupported authentication algorithm, 0x247552; both reason 1)
 * -> wifi.sta assoc-failure {macaddr, status}, the status from the prune reason as IOPSYS libwifi's Broadcom module
 * maps it (MAC deny/not allowed 12, QBSS load 17, basic rates 18, else 1). Stock hostapd doesn't enable event 23, so
 * this needs another mask writer (U). Other refusals (AP full: status 17, rates, ...) post no event at all (disassembly). */
static void tee_prune(struct ap *p, const unsigned char *peer, uint32_t reason)
{
	unsigned int st = reason == 3 || reason == 4 ? 12 : reason == 16 ? 17 : reason == 10 ? 18 : 1;
	char mac[18];
	void *d;

	if ((peer[0] & 1) || !(peer[0] | peer[1] | peer[2] | peer[3] | peer[4] | peer[5]) || !rl_take(&rep_rl))
		return;
	snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x", peer[0], peer[1], peer[2], peer[3], peer[4], peer[5]);
	blob_buf_init(&out, 0);
	blobmsg_add_string(&out, "ifname", ev_name(p));
	blobmsg_add_string(&out, "event", "assoc-failure");
	d = blobmsg_open_table(&out, "data");
	blobmsg_add_string(&out, "macaddr", mac);
	blobmsg_add_u32(&out, "status", st);
	blobmsg_close_table(&out, d);
	ubus_send_event(srv, "wifi.sta", out.head);
}

/* one tee datagram: Ethernet + bcmeth (24), wl_event_msg_t (48, network order: event_type at 4, reason at 12,
 * datalen at 20, peer at 24, ifname at 30), data at 72 */
static void tee_frame(const unsigned char *m, size_t n)
{
	char ifname[17];
	uint32_t ev, dlen;
	struct ap *p = NULL;
	int i;

	if (n < 24 + 48)
		return;
	ev = be32(m + 24 + 4);
	dlen = be32(m + 24 + 20);
	if (dlen > n - 24 - 48)
		return;
	memcpy(ifname, m + 24 + 30, 16);
	ifname[16] = 0;
	for (i = 0; ifname[i]; i++)	/* a virtual BSS may be named wl0.1 by the dongle, wl0_1 here */
		if (ifname[i] == '.')
			ifname[i] = '_';
	for (i = 0; i < naps && !p; i++)
		if (!strcmp(aps[i].ifname, ifname))
			p = &aps[i];
	if (!p) {
		if (ev == WLC_E_ACTION_FRAME_RX && is_bsta(ifname))
			dpp_rx(NULL, m, dlen);	/* unicast DPP/GAS to the STA bsscfg */
		return;
	}
	switch (ev) {
	case WLC_E_ACTION_FRAME_RX:
		if (!dpp_rx(p, m, dlen))
			tee_action(p, m, dlen);
		tee_tunnel(p, m, dlen);	/* BTM Query, WNM Notification Request, ANQP request: also wifi.iface action */
		break;
	case 60:	/* WLC_E_ACTION_FRAME_COMPLETE: a bSTA DPP frame sent from this AP's bsscfg */
		dpp_txs(p, m, dlen);
		break;
	case 137:	/* probe request */
		tee_probe(p, m, dlen);
		break;
	case 23:	/* prune: an authentication or association refused by the dongle */
		tee_prune(p, m + 24 + 24, be32(m + 24 + 12));
		break;
	case 8: case 10: case 186:	/* ASSOC_IND, REASSOC_IND, the association request body (.116) */
		tee_assoc(p, ev, m + 24 + 24, m + 24 + 48, dlen);
		break;
	case 5: case 6: case 11: case 12:
		tee_deauth(p, m + 24 + 24, be32(m + 24 + 12));
		break;
	case 156:	/* BSS Transition Management Response (body from the category octet) */
		tee_btm(p, m + 24 + 24, m + 24 + 48, dlen);
		break;
	default:
		break;
	}
}

static void tee_cb(struct uloop_fd *u, unsigned int events)
{
	unsigned char b[2048];
	ssize_t n;

	(void)events;
	while ((n = recv(u->fd, b, sizeof(b), MSG_DONTWAIT)) > 0)
		tee_frame(b, (size_t)n);
}

static void tee_bind(struct uloop_fd *u, const char *path)
{
	struct sockaddr_un a = { .sun_family = AF_UNIX };

	if (!strcmp(path, "none") || strlen(path) >= sizeof(a.sun_path))
		return;
	strcpy(a.sun_path, path);
	u->fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	unlink(path);
	if (u->fd < 0 || bind(u->fd, (struct sockaddr *)&a, sizeof(a)) < 0) {
		fprintf(stderr, "wifimngr-tch: no frame-rx: cannot bind %s: %s\n", path, strerror(errno));
		if (u->fd >= 0)
			close(u->fd);
		u->fd = -1;
		return;
	}
	u->cb = tee_cb;
	uloop_fd_add(u, ULOOP_READ);
}

static void tee_open(void)
{
	tee_bind(&tee_fd, tee_path);		/* the dongle radios (/dev/dhd_event) */
	tee_bind(&wl_tee_fd, wl_tee_path);	/* a wl.ko radio (/dev/wl_event), on a DJA0230 */
}

/* ---------------------------------------------------------------- discovery and main */

static struct radio *radio_by_stock(const char *stock)
{
	for (int i = 0; i < nradios; i++)
		if (!strcmp(radios[i].stock, stock))
			return &radios[i];
	return NULL;
}

static int discover(void)
{
	struct blob_attr *sg = stock_get("wireless.ssid", NULL), *ag = stock_get("wireless.accesspoint", NULL), *c, *a;
	size_t rem, rem2;

	if (!sg || !ag) {
		free(sg); free(ag);
		return -1;
	}
	/* radios: one per stock radio, named after its primary interface (wl0, wl1: no '_' in the name) */
	blob_for_each_attr(c, sg, rem) {
		const char *rad = fstr(c, "radio", NULL);

		if (blobmsg_type(c) != BLOBMSG_TYPE_TABLE || !rad || strchr(blobmsg_name(c), '_'))
			continue;
		if (nradios < MAX_RADIOS && !radio_by_stock(rad)) {
			struct radio *r = &radios[nradios++];

			snprintf(r->name, sizeof(r->name), "%s", blobmsg_name(c));
			snprintf(r->stock, sizeof(r->stock), "%s", rad);
		}
	}
	/* APs: every wireless.accesspoint whose ssid is a known interface on a known radio */
	blob_for_each_attr(a, ag, rem) {
		const char *ifname = fstr(a, "ssid", NULL);
		struct radio *r = NULL;

		if (blobmsg_type(a) != BLOBMSG_TYPE_TABLE || !ifname || naps >= MAX_APS)
			continue;
		blob_for_each_attr(c, sg, rem2)
			if (!strcmp(blobmsg_name(c), ifname))
				r = radio_by_stock(fstr(c, "radio", ""));
		if (!r)
			continue;
		snprintf(aps[naps].ifname, sizeof(aps[naps].ifname), "%s", ifname);
		snprintf(aps[naps].stock_ap, sizeof(aps[naps].stock_ap), "%s", blobmsg_name(a));
		aps[naps].radio = r;
		naps++;
	}
	free(sg);
	free(ag);
	return nradios ? 0 : -1;
}

/* ------------------------------------------------- wifi.bsta.<if> over the wlclient wpa_supplicant (-b IF[:DIR])
 * map-agent's backhaul STA contract (map-agent 055ca033 wifi_ubus.c wifi_ubus_bsta_status/_disconnect,
 * agent_ubus_events.c wifi_bsta_event_handler): object wifi.bsta.<if> with "status" {status, macaddr, 4addr
 * (required), channel, bandwidth, bssid, ssid, frequency} and "disconnect" {reason}; events "wifi.bsta"
 * {ifname, event connected|disconnected|scan-started|scan-failed, data {macaddr = BSSID, freq}}.
 * The supplicant is a wpa_supplicant with a -Dwl backend, run by wlclient (ctrl_interface /var/run/wlclient). One request
 * socket (STATUS, DISCONNECT) and one ATTACHed event socket, both re-opened every 5 s while the supplicant is away. */
struct bsta {
	char ifname[16];
	char ctrl[96];		/* <dir>/<ifname> */
	char objname[40];
	struct ubus_object obj;
	struct uloop_fd ev;	/* attached socket */
	struct uloop_timeout retry;
	char evlocal[108];	/* the attached socket's own path: wpa_supplicant sends events to it */
	struct radio *radio;	/* the radio the STA bsscfg lives on (learned on first DPP use) */
	int listen_ch;		/* dpp_listen channel; 0 = not listening */
	/* DPP Enrollee on a STA bsscfg that shares its radio's address (see "DPP over Wi-Fi" below) */
	unsigned char pend[6];	/* destination of the last DPP/GAS-request send (ff:.. after a broadcast) */
	long long pend_until;	/* ... and when its exchange window closes (now_ms) */
	unsigned char peer[6];	/* sender of the last Enrollee-bound frame reported for this bSTA */
	long long peer_until;	/* ... while broadcast replies go to it */
	uint32_t af_id;		/* packet id of the last frame sent from the AP bsscfg (0: none pending) */
	char af_ap[16];		/* ... the AP interface it went out on, for its event 60 */
	unsigned char af_dst[6];
	int reported;		/* the last connected/disconnected event sent said connected */
	char rbssid[18];	/* ... to this BSSID ("" if the event had none) */
	int sync_pending;	/* the STATUS after the last ATTACH got no answer */
};
static struct bsta bsta;
static int bsta_n;

static int wpa_open(struct bsta *b, char *local, size_t llen)
{
	struct sockaddr_un a = { .sun_family = AF_UNIX }, l = { .sun_family = AF_UNIX };
	static int seq;
	int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return -1;
	snprintf(l.sun_path, sizeof(l.sun_path), "/tmp/wifimngr-tch-%d-%d", (int)getpid(), seq++);
	unlink(l.sun_path);
	if (bind(fd, (struct sockaddr *)&l, sizeof(l)) < 0) {
		close(fd);
		return -1;
	}
	snprintf(a.sun_path, sizeof(a.sun_path), "%s", b->ctrl);
	if (connect(fd, (struct sockaddr *)&a, sizeof(a)) < 0) {
		close(fd);
		unlink(l.sun_path);
		return -1;
	}
	snprintf(local, llen, "%s", l.sun_path);
	return fd;
}

/* one request/reply on a fresh socket; returns the reply length or -1 (1 s timeout) */
static int wpa_request(struct bsta *b, const char *cmd, char *reply, size_t rlen)
{
	char local[108];
	struct timeval tv = { 1, 0 };
	int fd = wpa_open(b, local, sizeof(local)), n = -1;

	if (fd < 0)
		return -1;
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	if (send(fd, cmd, strlen(cmd), 0) >= 0) {
		for (int tries = 0; tries < 8; tries++) {	/* skip unsolicited "<N>" messages */
			n = (int)recv(fd, reply, rlen - 1, 0);
			if (n <= 0 || reply[0] != '<')
				break;
		}
	}
	if (n >= 0)
		reply[n] = 0;
	close(fd);
	unlink(local);
	return n;
}

static const char *kv(const char *text, const char *key, char *out, size_t olen)
{
	size_t kl = strlen(key);
	const char *p = text;

	out[0] = 0;
	while (p && *p) {
		if (!strncmp(p, key, kl) && p[kl] == '=') {
			size_t i = 0;

			p += kl + 1;
			while (p[i] && p[i] != '\n' && i + 1 < olen) {
				out[i] = p[i];
				i++;
			}
			out[i] = 0;
			return out;
		}
		p = strchr(p, '\n');
		if (p)
			p++;
	}
	return NULL;
}

static int freq_chan(int f)
{
	if (f >= 2412 && f <= 2472) return (f - 2407) / 5;
	if (f == 2484) return 14;
	if (f >= 5000 && f < 5925) return (f - 5000) / 5;
	return 0;
}

static int bsta_status(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
		       const char *method, struct blob_attr *msg)
{
	struct bsta *b = container_of(obj, struct bsta, obj);
	char rep[2048], v[80], st[24], mac[24], bssid[24], ssid[80], fr[16];
	int f;

	(void)method; (void)msg;
	if (wpa_request(b, "STATUS", rep, sizeof(rep)) < 0)
		rep[0] = 0;
	kv(rep, "wpa_state", st, sizeof(st));
	kv(rep, "address", mac, sizeof(mac));
	kv(rep, "bssid", bssid, sizeof(bssid));
	kv(rep, "ssid", ssid, sizeof(ssid));
	f = atoi(kv(rep, "freq", fr, sizeof(fr)) ? fr : "0");
	if (!valid_mac(mac)) {	/* supplicant away: the interface's own address */
		FILE *a;

		snprintf(v, sizeof(v), "/sys/class/net/%s/address", b->ifname);
		mac[0] = 0;
		if ((a = fopen(v, "r"))) {
			if (!fgets(mac, sizeof(mac), a))
				mac[0] = 0;
			fclose(a);
		}
		mac[strcspn(mac, "\n")] = 0;
		if (!valid_mac(mac))
			snprintf(mac, sizeof(mac), "00:00:00:00:00:00");
	}
	blob_buf_init(&out, 0);
	blobmsg_add_string(&out, "status", !strcmp(st, "COMPLETED") ? "connected" : "disconnected");
	blobmsg_add_string(&out, "macaddr", mac);
	blobmsg_add_u8(&out, "4addr", 1);	/* wlclient's -Dwl backhaul STA runs map=4 (4-address) */
	if (!strcmp(st, "COMPLETED")) {
		if (valid_mac(bssid))
			blobmsg_add_string(&out, "bssid", bssid);
		for (size_t i = 0; ssid[i]; i++)	/* wpa_supplicant escapes; keep it printable */
			if ((unsigned char)ssid[i] < 0x20)
				ssid[i] = '?';
		blobmsg_add_string(&out, "ssid", ssid);
		if (f > 0) {
			blobmsg_add_u32(&out, "frequency", (uint32_t)f);
			blobmsg_add_u32(&out, "channel", (uint32_t)freq_chan(f));
		}
	}
	ubus_send_reply(ctx, rq, out.head);
	return 0;
}

static int bsta_disconnect(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
			   const char *method, struct blob_attr *msg)
{
	struct bsta *b = container_of(obj, struct bsta, obj);
	char rep[64];

	(void)ctx; (void)rq; (void)method; (void)msg;
	if (wpa_request(b, "DISCONNECT", rep, sizeof(rep)) < 0 || strncmp(rep, "OK", 2))
		return UBUS_STATUS_UNKNOWN_ERROR;
	return 0;
}

/* `4addr`: map-agent's agent_manage_bsta asks this (wifi_ubus_get_4addr, no arguments, reply {enable}) before it
 * keeps a connected bSTA in its bridge; without the method it took the bSTA for a three-address link and deleted
 * it from br-lan on every pass (DJA0231, 25 Oct 2026). wifi_mod_bridge sets {enable: 0} after removing a bSTA from
 * the bridge: wlclient's -Dwl backhaul STA is map=4 by construction (a change needs a supplicant restart through
 * wlclient), so 0 is refused and 1 is accepted as already true. */
enum { BSTA_4ADDR_ENABLE, __BSTA_4ADDR_MAX };
static const struct blobmsg_policy bsta_4addr_policy[__BSTA_4ADDR_MAX] = {
	[BSTA_4ADDR_ENABLE] = { .name = "enable", .type = BLOBMSG_TYPE_UNSPEC },
};

static int bsta_4addr(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
		      const char *method, struct blob_attr *msg)
{
	struct blob_attr *tb[__BSTA_4ADDR_MAX];

	(void)obj; (void)method;
	blobmsg_parse(bsta_4addr_policy, __BSTA_4ADDR_MAX, tb, blob_data(msg), blob_len(msg));
	if (tb[BSTA_4ADDR_ENABLE]) {
		long long v;

		switch (blobmsg_type(tb[BSTA_4ADDR_ENABLE])) {
		case BLOBMSG_TYPE_INT8: v = blobmsg_get_u8(tb[BSTA_4ADDR_ENABLE]); break;
		case BLOBMSG_TYPE_INT32: v = blobmsg_get_u32(tb[BSTA_4ADDR_ENABLE]); break;
		default: return UBUS_STATUS_INVALID_ARGUMENT;
		}
		return v ? 0 : UBUS_STATUS_NOT_SUPPORTED;
	}
	blob_buf_init(&out, 0);
	blobmsg_add_u8(&out, "enable", 1);
	ubus_send_reply(ctx, rq, out.head);
	return 0;
}

/* ------------------------------------------------- DPP over Wi-Fi (EasyMesh R3 r3-dpp-wifi, r3-dpp-proxy)
 * map-agent 055ca033 built with USE_LIBDPP (our easymesh-agent) is itself the DPP Enrollee of an unonboarded bSTA and
 * the Proxy Agent for its APs; it never runs wpa_cli dpp_* (script/dpp has no caller). Its calls (dpp.c,
 * dpphandler.c, agent_map.c, wifi_ubus.c):
 *   wifi.bsta.<if> send_action {dst, freq, wait 2000, frame}  the chirp (dst broadcast) and the Enrollee's frames
 *   wifi.bsta.<if> dpp_listen {freq} / dpp_stop_listen        around every chirp channel change
 *   wifi.ap.<if> send_action {dst, wait 2000, frame}           the Proxy's frames to the Enrollee (no freq)
 *   wifi.sta event "action" {ifname, data {macaddr, raw}}      every received DPP frame: dpp_sta_event_handler
 *     hands Auth Request/Confirm, Peer Discovery Response and GAS Initial/Comeback Response to the bSTA named by
 *     ifname (dpp_enrollee_rx_handler, agent_get_bsta_by_ifname) and Presence Announcement, Auth Response,
 *     Configuration Result, Peer Discovery Request, Connection Status Result and GAS Initial Request to the AP
 *     named by ifname (dpp_relay_rx_handler: Chirp Notification or Proxied Encap DPP to the controller).
 *     An Auth Request or Confirm reported for an AP is dropped there (no bSTA of that name), not relayed.
 *   The Enrollee answers to ff:ff:ff:ff:ff:ff: libdpp's responder peer has the broadcast address
 *   (dpp_create_responder_instance) and map-agent's DPP_EVENT_TX_FRAME passes it as dst (dpphandler.c).
 * The dongle (disassembly and a DJA0231):
 *   - event 75 carries public action frames (categories 1, 4, 9, 10) before any internal handling, with a 16-byte
 *     rx header and the body from the category octet; the bsscfg is the scb's, else the one whose BSSID is A3,
 *     else the one whose address is A1, else bsscfg 0 (a broadcast chirp with wildcard A3 lands on the primary AP).
 *     A STA made with interface_create shares the radio's address, so unicast frames to it come up on the AP
 *     (bsscfg 0), never on the STA (DJA0231, 30 Oct); with an address of its own it ACKs nothing;
 *   - actframe on a STA bsscfg with a channel goes through the scan engine (a one-channel scan of type 11 with
 *     active = passive = dwell), so the DFS-home scan gate applies: with an AP up on a DFS channel, a dwell over
 *     scan_dfs_home_away_duration (20 ms) or a second request within scan_dfs_home_min_dwell (10 s) is refused,
 *     and every one is refused while a background CAC (BGDFS) runs. bsscfg:actframe on the AP's bsscfg 0 with
 *     channel 0 and dwell 0 goes out at once from the AP bsscfg with A2 = the shared address; its TX status (event
 *     60, data = packet id) comes up on the AP (DJA0231, 30 Oct; the -Dwl backend's dpp_ap).
 *     A STA radio can't be held on another channel without moving its APs, so dpp_listen off the home channel is
 *     refused (NOT_SUPPORTED) and only the dwell after each off-channel send listens there.
 * So:
 *   - send_action on the bSTA -> `wlctl -i <bsta> actframe <dst> <hex> <channel> <dwell>` (channel = freq's, else the
 *     home channel; dwell = min(wait, af_dwell_ms = 20)); off-channel sends are refused while the 5 GHz DFS mover
 *     is busy and count as off-channel scans for the CAC gap (as scan_ex);
 *   - (-P turns these off) a broadcast DPP frame other than a Presence/Reconfiguration Announcement, or a GAS
 *     request, goes to the peer of the exchange (the sender of the Enrollee-bound frame last reported for the bSTA,
 *     within dpp_pend_ms); a unicast DPP frame or GAS request on the home channel goes out as bsscfg:actframe on
 *     the radio's primary AP (bsscfg 0, channel 0, dwell 0, packet id 0x5b......) while the bSTA isn't associated
 *     and has the AP's address; its event 60 is logged. Else, or if the iovar fails, the STA path above. The chirp
 *     stays broadcast on the STA path (from the AP bsscfg a group DA gets the AP's BSSID as A3, §2.1);
 *   - received DPP/GAS frames -> wifi.sta action, also frame-rx as before for AP interfaces. An Enrollee-bound
 *     frame on an AP of the bSTA's radio is reported for the bSTA instead (no frame-rx) while an exchange is
 *     pending (a DPP/GAS-request send of the bSTA within dpp_pend_ms: from its destination, or any sender of a DPP
 *     frame after a broadcast send) and the AP has the bSTA's address; the rules of the -Dwl backend's
 *     wl_sib_take. Frames to the STA bsscfg itself are always the bSTA's. */
static int af_dwell_ms = 20;
static int dpp_pend_ms = 5000;		/* exchange window (WIFIMNGR_TCH_DPP_PEND_MS) */
static int dpp_ap = 1;			/* -P: 0 = the bSTA's DPP frames only as map-agent asks, on the STA path */
static const char *af_log;		/* WIFIMNGR_TCH_AF_LOG=FILE: log the bsscfg:actframe buffer instead of the ioctl */
static unsigned char chirp_da[6];	/* WIFIMNGR_TCH_CHIRP_DA=MAC (testing only): the chirp unicast to that address */
static int chirp_da_set;
static uint32_t af_seq;
#define AF_ID_AP 0x5b000000u		/* packet ids of the bSTA's frames sent from the AP bsscfg */
#define WL_AF_PARAMS_HDR 28		/* wl_af_params up to action_frame.data */

static const unsigned char bcast6[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

/* 0: not DPP; 1: a frame for an Enrollee (DPP Auth Request 0, Auth Confirm 2, Peer Discovery Response 6, GAS
 * Initial/Comeback Response with the DPP advertisement protocol); 2: another DPP frame (for a Configurator/Proxy) */
static int dpp_kind(const unsigned char *b, size_t n)
{
	static const unsigned char wfa[] = { 0x50, 0x6f, 0x9a, 0x1a };
	static const unsigned char adv[] = { 0xdd, 0x05, 0x50, 0x6f, 0x9a, 0x1a, 0x01 };

	if (n < 3 || b[0] != 4)
		return 0;
	if (b[1] == 9)
		return n < 8 || memcmp(b + 2, wfa, sizeof(wfa)) ? 0 : (b[7] == 0 || b[7] == 2 || b[7] == 6) ? 1 : 2;
	if (b[1] == 0x0a || b[1] == 0x0b || b[1] == 0x0d)
		for (size_t o = 3; o + sizeof(adv) <= n && o <= 16; o++)
			if (!memcmp(b + o, adv, sizeof(adv)))
				return b[1] == 0x0a ? 2 : 1;
	return 0;
}

static void mac_str(char *o, size_t ol, const unsigned char *a)
{
	snprintf(o, ol, "%02x:%02x:%02x:%02x:%02x:%02x", a[0], a[1], a[2], a[3], a[4], a[5]);
}

/* the netdev address of IFNAME (wl1_2 -> wl1.2) from <sys>/class/net/<k>/address; 0 = read */
static int if_addr(const char *ifname, unsigned char *a)
{
	char k[IFNAMSIZ], path[160], b[32] = "";
	unsigned int m[6];
	FILE *f;

	snprintf(k, sizeof(k), "%s", ifname);
	for (char *q = k; *q; q++)
		if (*q == '_')
			*q = '.';
	snprintf(path, sizeof(path), "%s/class/net/%s/address", qm_sys, k);
	if (!(f = fopen(path, "r")))
		return -1;
	if (!fgets(b, sizeof(b), f))
		b[0] = 0;
	fclose(f);
	b[strcspn(b, "\n")] = 0;
	if (!valid_mac(b) || sscanf(b, "%x:%x:%x:%x:%x:%x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6)
		return -1;
	for (int i = 0; i < 6; i++)
		a[i] = (unsigned char)m[i];
	return 0;
}

/* 1 when IFNAME and the bSTA have the same (readable) address */
static int same_addr_as_bsta(const char *ifname)
{
	unsigned char a[6], s[6];

	return !if_addr(ifname, a) && !if_addr(bsta.ifname, s) && !memcmp(a, s, 6);
}

/* an Enrollee-bound frame (DPP if dpp, else a GAS response) from PEER on the AP P: the bSTA's? (wl_sib_take) */
static int dpp_sib_take(const struct ap *p, const unsigned char *peer, int dpp)
{
	char mac[18], pm[18];
	const char *why = NULL;

	mac_str(mac, sizeof(mac), peer);
	mac_str(pm, sizeof(pm), bsta.pend);
	if (!bsta.radio || bsta.radio != p->radio)
		why = "not the bSTA's radio";
	else if (now_ms() >= bsta.pend_until)
		why = "no DPP/GAS exchange pending";
	else if (!memcmp(bsta.pend, bcast6, 6) ? !dpp : memcmp(peer, bsta.pend, 6))
		why = !memcmp(bsta.pend, bcast6, 6) ? "a GAS response after a broadcast send" : "not the pending peer";
	else if (!same_addr_as_bsta(p->ifname))
		why = "not an interface with the bSTA's address";
	if (why) {
		if (verbose)
			fprintf(stderr, "wifimngr-tch: DPP frame from %s on %s left for the AP: %s (pending %s)\n", mac,
				p->ifname, why, pm);
		return 0;
	}
	logm("DPP %s from %s on %s taken for %s (exchange pending)", dpp ? "frame" : "GAS response", mac, p->ifname,
	     bsta.ifname);
	return 1;
}

/* event 75 datagram M (P = its AP, NULL = the bSTA): DPP/GAS -> wifi.sta action {macaddr = sender, raw = hex body from
 * the category}. Returns 1 when the frame was reported for the bSTA instead of P (no frame-rx then). */
static int dpp_rx(struct ap *p, const unsigned char *m, size_t dlen)
{
	const unsigned char *body = m + 24 + 48 + 16, *peer = m + 24 + 24;
	const char *ifname;
	char mac[18], *str;
	size_t blen;
	int kind, mine;
	void *d;

	if (dlen < 16 + 3)
		return 0;
	blen = dlen - 16;
	if (!(kind = dpp_kind(body, blen)))
		return 0;
	mine = !p || (kind == 1 && bsta_n && dpp_sib_take(p, peer, body[1] == 9));
	if (mine && kind == 1 && !(peer[0] & 1)) {	/* the exchange's peer, for the bSTA's broadcast replies */
		memcpy(bsta.peer, peer, 6);
		bsta.peer_until = now_ms() + dpp_pend_ms;
	}
	ifname = mine ? bsta.ifname : ev_name(p);
	if (!(str = malloc(2 * blen + 1)))
		return 0;
	for (size_t k = 0; k < blen; k++) {
		str[2 * k] = hx[body[k] >> 4];
		str[2 * k + 1] = hx[body[k] & 15];
	}
	str[2 * blen] = 0;
	mac_str(mac, sizeof(mac), peer);
	blob_buf_init(&out, 0);
	blobmsg_add_string(&out, "ifname", ifname);
	blobmsg_add_string(&out, "event", "action");
	d = blobmsg_open_table(&out, "data");
	blobmsg_add_string(&out, "macaddr", mac);
	blobmsg_add_string(&out, "raw", str);
	blobmsg_close_table(&out, d);
	ubus_send_event(srv, "wifi.sta", out.head);
	free(str);
	if (verbose)
		fprintf(stderr, "wifimngr-tch: DPP %s frame from %s on %s%s\n", kind == 1 ? "Enrollee" : "Configurator/Proxy",
			mac, p ? p->ifname : bsta.ifname, mine && p ? " (for the bSTA)" : "");
	return mine && p;
}

/* event 60 (WLC_E_ACTION_FRAME_COMPLETE, data = packet id) on the AP P: the TX status of the bSTA's frame sent there */
static void dpp_txs(const struct ap *p, const unsigned char *m, size_t dlen)
{
	const unsigned char *d = m + 24 + 48;
	uint32_t st = be32(m + 24 + 8), le, be;
	char mac[18];

	if (!bsta_n || !bsta.af_id || dlen < 4 || strcmp(p->ifname, bsta.af_ap))
		return;
	le = (uint32_t)d[0] | (uint32_t)d[1] << 8 | (uint32_t)d[2] << 16 | (uint32_t)d[3] << 24;
	be = be32(d);
	if (le != bsta.af_id && be != bsta.af_id)
		return;		/* hostapd's own frames */
	mac_str(mac, sizeof(mac), bsta.af_dst);
	logm("%s DPP frame 0x%08x to %s: TX status %u (%s)", bsta.ifname, (unsigned)bsta.af_id, mac, (unsigned)st,
	     st ? "not acknowledged" : "acknowledged");
	bsta.af_id = 0;
}

static int is_bsta(const char *ifname)
{
	return bsta_n && !strcmp(ifname, bsta.ifname);
}

/* the bSTA's radio: the radio of the band its chanspec is on (else the band of CH), learned once */
static struct radio *bsta_radio(struct bsta *b, int ch)
{
	if (!b->radio) {
		char o[64];
		const char *const args[] = { "chanspec", NULL };
		int c = 0, band5;

		if (wl_cmd(b->ifname, o, sizeof(o), args) == 0)
			c = atoi(o);
		if (c <= 0)
			c = ch;
		for (int i = 0; c > 0 && i < nradios && !b->radio; i++)
			if (radio_info(&radios[i], &band5) > 0 && band5 == (c > 14))
				b->radio = &radios[i];
	}
	return b->radio;
}

/* the bSTA's frame (DST, hex FRAME) as bsscfg:actframe on R's primary AP: bsscfg 0, channel 0, dwell 0, wildcard
 * BSSID. Only while the bSTA isn't associated and shares that AP's address. 0 = sent; -1 = take the STA path. */
static int bsta_ap_send(struct bsta *b, struct radio *r, const unsigned char *dst, const char *frame)
{
	static unsigned char buf[16 + 4 + WL_AF_PARAMS_HDR + 1800];
	static const char name[] = "bsscfg:actframe";
	char rep[512], st[24], mac[18];
	size_t n = strlen(frame) / 2, len = sizeof(name) + 4 + WL_AF_PARAMS_HDR + n;
	unsigned char *af = buf + sizeof(name) + 4;
	uint32_t id;
	int rc;

	mac_str(mac, sizeof(mac), dst);
	if (wpa_request(b, "STATUS", rep, sizeof(rep)) > 0 && kv(rep, "wpa_state", st, sizeof(st)) &&
	    !strcmp(st, "COMPLETED"))
		return -1;	/* associated: the STA's own path */
	if (!same_addr_as_bsta(r->name)) {
		logm("%s DPP frame to %s: %s doesn't have %s's address; STA path", b->ifname, mac, r->name, b->ifname);
		return -1;
	}
	if (n > 1800)
		return -1;
	id = AF_ID_AP | (++af_seq & 0xffffff);
	if (!(id & 0xffffff))
		id = AF_ID_AP | (++af_seq & 0xffffff);
	memset(buf, 0, sizeof(name) + 4 + WL_AF_PARAMS_HDR);
	memcpy(buf, name, sizeof(name));	/* bsscfg index 0 (LE32), then wl_af_params */
	/* channel 0 (the current one), dwell 0 */
	memcpy(af + 8, bcast6, 6);		/* BSSID: wildcard, the peer isn't associated to the AP */
	memcpy(af + 16, dst, 6);
	af[22] = (unsigned char)(n & 0xff);
	af[23] = (unsigned char)(n >> 8);
	af[24] = (unsigned char)(id & 0xff);
	af[25] = (unsigned char)(id >> 8);
	af[26] = (unsigned char)(id >> 16);
	af[27] = (unsigned char)(id >> 24);
	for (size_t i = 0; i < n; i++) {
		char h[3] = { frame[2 * i], frame[2 * i + 1], 0 };

		af[WL_AF_PARAMS_HDR + i] = (unsigned char)strtoul(h, NULL, 16);
	}
	if (af_log && *af_log) {
		FILE *f = fopen(af_log, "a");

		rc = f ? 0 : -ENOENT;
		if (f) {
			fprintf(f, "%s %zu ", r->name, len);
			for (size_t i = 0; i < len; i++)
				fprintf(f, "%02x", buf[i]);
			fputc('\n', f);
			fclose(f);
		}
	} else {
		struct wl_ioc ioc;
		struct ifreq ifr;
		int s;

		if (!wl_tool || !*wl_tool)	/* wl access disabled (WIFIMNGR_TCH_WL=) */
			return -1;
		memset(&ioc, 0, sizeof(ioc));
		ioc.cmd = WLC_SET_VAR;
		ioc.buf = buf;
		ioc.len = (unsigned int)len;
		ioc.set = 1;
		memset(&ifr, 0, sizeof(ifr));
		snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", r->name);
		ifr.ifr_data = (void *)&ioc;
		if ((s = socket(AF_INET, SOCK_DGRAM, 0)) < 0)
			return -1;
		rc = ioctl(s, SIOCDEVPRIVATE, &ifr) < 0 ? -errno : 0;
		close(s);
	}
	if (rc) {
		logm("%s DPP frame to %s: bsscfg:actframe on %s failed (%s); STA path", b->ifname, mac, r->name,
		     strerror(-rc));
		return -1;
	}
	b->af_id = id;
	memcpy(b->af_dst, dst, 6);
	snprintf(b->af_ap, sizeof(b->af_ap), "%s", r->name);
	logm("%s DPP frame to %s: actframe on %s bsscfg 0, channel 0 (packet id 0x%08x)", b->ifname, mac, r->name,
	     (unsigned)id);
	return 0;
}

static int bsta_send_action(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
			    const char *method, struct blob_attr *msg)
{
	struct bsta *b = container_of(obj, struct bsta, obj);
	const char *dst, *frame;
	char ch[12], dwell[12], o[256], dm[18];
	unsigned char hb[8], d[6];
	unsigned int m6[6];
	struct radio *r;
	unsigned w;
	int c, home, band5 = 0, pa = 0, gasreq, dppx, t = -1, sub = 0;

	(void)ctx; (void)rq; (void)method;
	if (!msg || !msg_valid(msg) || act_parse(msg, &dst, &frame, &c, &w))
		return UBUS_STATUS_INVALID_ARGUMENT;
	if (!(r = bsta_radio(b, c)) || (home = radio_info(r, &band5)) <= 0)
		return UBUS_STATUS_UNKNOWN_ERROR;
	if (!c)
		c = home;
	if ((c > 14) != band5) {
		logm("%s send_action: channel %d is not on %s's band", b->ifname, c, r->name);
		return UBUS_STATUS_INVALID_ARGUMENT;
	}
	if (c != home) {
		if (band5) {
			int ms = mover_read(r, NULL, 0);

			if (mover_busy(ms)) {
				logm("%s send_action on channel %d refused: DFS mover busy (status %d, %s)", b->ifname, c, ms,
				     mover_text(ms));
				return UBUS_STATUS_NOT_SUPPORTED;
			}
		}
		r->last_offscan_ms = now_ms();
	}
	/* what the frame is: a DPP public action frame (type t) or a GAS Initial/Comeback Request */
	memset(hb, 0, sizeof(hb));
	for (size_t i = 0; i < sizeof(hb) && frame[2 * i]; i++) {
		char h[3] = { frame[2 * i], frame[2 * i + 1], 0 };

		hb[i] = (unsigned char)strtoul(h, NULL, 16);
	}
	if (strlen(frame) >= 16 && hb[0] == 4 && hb[1] == 9 && !memcmp(hb + 2, "\x50\x6f\x9a\x1a", 4)) {
		pa = 1;
		t = hb[7];
	}
	gasreq = strlen(frame) >= 4 && hb[0] == 4 && (hb[1] == 0x0a || hb[1] == 0x0c);
	dppx = pa || gasreq;	/* frames that start or continue an exchange */
	sscanf(dst, "%x:%x:%x:%x:%x:%x", &m6[0], &m6[1], &m6[2], &m6[3], &m6[4], &m6[5]);
	for (int i = 0; i < 6; i++)
		d[i] = (unsigned char)m6[i];
	if (dpp_ap && dppx && !memcmp(d, bcast6, 6)) {
		long long now = now_ms();

		if (pa && t == 13 && chirp_da_set) {
			memcpy(d, chirp_da, 6);
			sub = 1;
			mac_str(dm, sizeof(dm), d);
			logm("%s chirp to %s (WIFIMNGR_TCH_CHIRP_DA)", b->ifname, dm);
		} else if (!(pa && (t == 13 || t == 14)) && now < b->peer_until) {
			memcpy(d, b->peer, 6);
			sub = 1;
			b->peer_until = now + dpp_pend_ms;
			mac_str(dm, sizeof(dm), d);
			logm("%s broadcast DPP %s %d sent to the exchange's peer %s", b->ifname, pa ? "frame type" : "GAS action",
			     pa ? t : hb[1], dm);
		}
	}
	mac_str(dm, sizeof(dm), d);
	if (dppx) {	/* the exchange window for replies that arrive on the radio's AP (dpp_sib_take) */
		memcpy(b->pend, d, 6);
		b->pend_until = now_ms() + dpp_pend_ms;
	}
	if (dpp_ap && dppx && !(d[0] & 1) && c == home && bsta_ap_send(b, r, d, frame) == 0)
		return 0;
	snprintf(ch, sizeof(ch), "%d", c);
	snprintf(dwell, sizeof(dwell), "%u", w > (unsigned)af_dwell_ms ? (unsigned)af_dwell_ms : w);
	{
		const char *const args[] = { "actframe", sub ? dm : dst, frame, ch, dwell, NULL };

		return wl_cmd(b->ifname, o, sizeof(o), args) == 0 ? 0 : UBUS_STATUS_UNKNOWN_ERROR;
	}
}

enum { DL_FREQ, __DL_MAX };
static const struct blobmsg_policy dl_policy[__DL_MAX] = {
	[DL_FREQ] = { .name = "freq", .type = BLOBMSG_TYPE_INT32 },
};

static int bsta_dpp_listen(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
			   const char *method, struct blob_attr *msg)
{
	struct bsta *b = container_of(obj, struct bsta, obj);
	struct blob_attr *tb[__DL_MAX];
	struct radio *r;
	int c, home, band5 = 0;

	(void)ctx; (void)rq; (void)method;
	if (!msg || !msg_valid(msg))
		return UBUS_STATUS_INVALID_ARGUMENT;
	blobmsg_parse(dl_policy, __DL_MAX, tb, blob_data(msg), blob_len(msg));
	if (!tb[DL_FREQ] || (c = freq_chan((int)blobmsg_get_u32(tb[DL_FREQ]))) <= 0)
		return UBUS_STATUS_INVALID_ARGUMENT;
	if (!(r = bsta_radio(b, c)) || (home = radio_info(r, &band5)) <= 0)
		return UBUS_STATUS_UNKNOWN_ERROR;
	if ((c > 14) != band5)
		return UBUS_STATUS_INVALID_ARGUMENT;
	b->listen_ch = c;
	if (c == home) {
		if (verbose)
			fprintf(stderr, "wifimngr-tch: %s dpp_listen on channel %d (home)\n", b->ifname, c);
		return 0;
	}
	logm("%s dpp_listen on channel %d: %s stays on channel %d (its APs); channel %d is heard only in the %d ms after "
	     "each send_action there", b->ifname, c, r->name, home, c, af_dwell_ms);
	return UBUS_STATUS_NOT_SUPPORTED;
}

static int bsta_dpp_stop_listen(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *rq,
				const char *method, struct blob_attr *msg)
{
	struct bsta *b = container_of(obj, struct bsta, obj);

	(void)ctx; (void)rq; (void)method; (void)msg;
	b->listen_ch = 0;
	return 0;
}

static struct ubus_method bsta_methods[] = {
	UBUS_METHOD_NOARG("status", bsta_status),
	UBUS_METHOD_NOARG("disconnect", bsta_disconnect),
	UBUS_METHOD("4addr", bsta_4addr, bsta_4addr_policy),
	UBUS_METHOD("send_action", bsta_send_action, act_policy),
	UBUS_METHOD("dpp_listen", bsta_dpp_listen, dl_policy),
	UBUS_METHOD_NOARG("dpp_stop_listen", bsta_dpp_stop_listen),
};
static struct ubus_object_type bsta_type = UBUS_OBJECT_TYPE("wifi.bsta", bsta_methods);

static void send_bsta_event(struct bsta *b, const char *event, const char *bssid, int freq)
{
	void *d;

	blob_buf_init(&out, 0);
	blobmsg_add_string(&out, "ifname", b->ifname);
	blobmsg_add_string(&out, "event", event);
	d = blobmsg_open_table(&out, "data");
	if (bssid && valid_mac(bssid))
		blobmsg_add_string(&out, "macaddr", bssid);
	if (freq > 0)
		blobmsg_add_u32(&out, "freq", (uint32_t)freq);
	blobmsg_close_table(&out, d);
	ubus_send_event(srv, "wifi.bsta", out.head);
	if (!strcmp(event, "connected")) {
		b->reported = 1;
		snprintf(b->rbssid, sizeof(b->rbssid), "%s", bssid && valid_mac(bssid) ? bssid : "");
	} else if (!strcmp(event, "disconnected")) {
		b->reported = 0;
	}
}

/* The station's events reach map-agent only while this shim is attached, and it attaches to a new supplicant only at
 * its next try (every 5 s). A join that completed before that (1 s after a wlclient start or restart with the
 * backend's dongle events, DJA0231, 10 Dec 2026) sent its CTRL-EVENT-CONNECTED to nobody, so map-agent ran set_uplink
 * only at its own periodic bSTA status check (agent_check_bsta_connections at each AP-Autoconfig search, about a
 * minute later on that run). So after each ATTACH, report the state those events would have reported: connected
 * (BSSID, frequency) when the supplicant is COMPLETED; disconnected when the last report said connected and the
 * supplicant is neither COMPLETED nor in a key handshake (a PTK or GTK rekey on a working link shows
 * 4WAY_HANDSHAKE or GROUP_HANDSHAKE, and its end sends no CONNECTED). A CONNECTED that arrives between the ATTACH and
 * the STATUS reaches map-agent twice; it runs its connect path again, which repeats harmlessly. A STATUS that gets
 * no answer leaves the sync pending for the next liveness tick. */
static int bsta_ping_ms = 10000;	/* liveness PING on the attached socket (WIFIMNGR_TCH_BSTA_PING_MS) */

static void bsta_sync(struct bsta *b)
{
	char rep[2048], st[24], bssid[24], fr[16];

	if (wpa_request(b, "STATUS", rep, sizeof(rep)) < 0) {
		if (!b->sync_pending)
			logm("%s: no STATUS answer after the attach; trying again in %d ms", b->ifname, bsta_ping_ms);
		b->sync_pending = 1;
		return;
	}
	b->sync_pending = 0;
	kv(rep, "wpa_state", st, sizeof(st));
	if (!strcmp(st, "COMPLETED")) {
		kv(rep, "bssid", bssid, sizeof(bssid));
		logm("%s: connected to %s at this attach; reporting it", b->ifname, valid_mac(bssid) ? bssid : "?");
		send_bsta_event(b, "connected", bssid, atoi(kv(rep, "freq", fr, sizeof(fr)) ? fr : "0"));
	} else if (b->reported && strcmp(st, "4WAY_HANDSHAKE") && strcmp(st, "GROUP_HANDSHAKE")) {
		logm("%s: %s at this attach, connected at the last report; reporting disconnected", b->ifname,
		     st[0] ? st : "no state");
		send_bsta_event(b, "disconnected", b->rbssid, 0);
	}
}

static void bsta_attach(struct uloop_timeout *t);

/* Leave the attached socket and try to attach again after DELAY ms. */
static void bsta_detach(struct bsta *b, int delay)
{
	uloop_fd_delete(&b->ev);
	close(b->ev.fd);
	b->ev.fd = -1;
	unlink(b->evlocal);
	b->retry.cb = bsta_attach;
	uloop_timeout_set(&b->retry, delay);
}

/* While attached, b->retry is this liveness tick. A supplicant that ends without TERMINATING (SIGKILL, for example
 * procd's after a stop timeout) gives a connected datagram socket no event and no error until it sends, so the shim
 * would stay attached to the dead socket and its successor's events would reach nobody. PING on the attached socket,
 * as wpa_cli does: a refused send means the peer is gone, so attach again now (which syncs the state). Its PONG
 * arrives with the events and matches none of them. Not covered: a supplicant that dropped this monitor after
 * failed sends to it, but still answers. */
static void bsta_ping(struct uloop_timeout *t)
{
	struct bsta *b = container_of(t, struct bsta, retry);

	if (send(b->ev.fd, "PING", 4, MSG_DONTWAIT) < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
		logm("%s: the attached supplicant is gone (%s); attaching again", b->ifname, strerror(errno));
		bsta_detach(b, 0);
		return;
	}
	if (b->sync_pending)
		bsta_sync(b);
	uloop_timeout_set(t, bsta_ping_ms);
}

static void bsta_ev_cb(struct uloop_fd *u, unsigned int events)
{
	struct bsta *b = container_of(u, struct bsta, ev);
	char m[512], mac[24];
	ssize_t n;

	(void)events;
	while ((n = recv(u->fd, m, sizeof(m) - 1, MSG_DONTWAIT)) > 0) {
		char *p;

		m[n] = 0;
		mac[0] = 0;
		if ((p = strstr(m, "CTRL-EVENT-CONNECTED"))) {
			char rep[2048], fr[16];

			if ((p = strstr(p, "Connection to ")) && strlen(p + 14) >= 17) {
				memcpy(mac, p + 14, 17);
				mac[17] = 0;
			}
			if (wpa_request(b, "STATUS", rep, sizeof(rep)) < 0)
				rep[0] = 0;
			send_bsta_event(b, "connected", mac, atoi(kv(rep, "freq", fr, sizeof(fr)) ? fr : "0"));
		} else if ((p = strstr(m, "CTRL-EVENT-DISCONNECTED"))) {
			if ((p = strstr(p, "bssid=")) && strlen(p + 6) >= 17) {
				memcpy(mac, p + 6, 17);
				mac[17] = 0;
			}
			send_bsta_event(b, "disconnected", mac, 0);
		} else if (strstr(m, "CTRL-EVENT-SCAN-STARTED")) {
			send_bsta_event(b, "scan-started", NULL, 0);
		} else if (strstr(m, "CTRL-EVENT-SCAN-FAILED")) {
			send_bsta_event(b, "scan-failed", NULL, 0);
		} else if (strstr(m, "CTRL-EVENT-TERMINATING")) {
			n = 0;
			break;
		}
	}
	if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK))	/* supplicant gone: re-attach later */
		bsta_detach(b, 5000);
}

static void bsta_attach(struct uloop_timeout *t)
{
	struct bsta *b = container_of(t, struct bsta, retry);
	char local[108], rep[16];
	int fd;

	t->cb = bsta_attach;
	struct timeval tv = { 1, 0 };

	if ((fd = wpa_open(b, local, sizeof(local))) < 0) {
		uloop_timeout_set(t, 5000);
		return;
	}
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	if (send(fd, "ATTACH", 6, 0) < 0 || (int)recv(fd, rep, sizeof(rep) - 1, 0) < 2 || strncmp(rep, "OK", 2)) {
		close(fd);
		unlink(local);
		uloop_timeout_set(t, 5000);
		return;
	}
	snprintf(b->evlocal, sizeof(b->evlocal), "%s", local);
	b->ev.fd = fd;
	b->ev.cb = bsta_ev_cb;
	uloop_fd_add(&b->ev, ULOOP_READ);
	if (verbose)
		fprintf(stderr, "wifimngr-tch: attached to %s\n", b->ctrl);
	bsta_sync(b);
	t->cb = bsta_ping;
	uloop_timeout_set(t, bsta_ping_ms);
}

/* ------------------------------------------------- aliases (-A FILE)
 * map-agent names a BSS it adds for a new controller credential "<radio>.<n>" (wl1.1, IOPSYS style: its platform
 * script would create a netdev of that name). Homeware's BSSes are fixed (wl1_1, wl1_2 ...), so easymesh-agent's apply
 * (multiap-tch-apply.lua) picks the Homeware BSS for it by role (the radio's one switched-on backhaul BSS; not the
 * index: Homeware's wl1_1 may be the guest BSS) and writes "AGENT HOMEWARE" lines to FILE. This shim then serves
 * that BSS a second time as wifi.ap.<AGENT> and names it AGENT in its events, so map-agent's calls on its own name
 * (status, stations, mbo_disallow_assoc, disconnect ...) reach the radio; a new alias is announced with a wifi.radio
 * ap-updated event (map-agent then re-reads its APs). Only names of the form wl<radio>.<n> of the
 * BSS's own radio are taken, never a Homeware name; one alias per BSS. FILE is checked every
 * WIFIMNGR_TCH_ALIAS_POLL_MS (1000) and read again when it changes; its absence means no aliases. */
static const char *alias_path;
static int alias_poll_ms = 1000;
static struct uloop_timeout alias_t;
static struct stat alias_st;
static int alias_seen;		/* alias_st is valid */
static int alias_retry;		/* an add failed: alias_load again at the next tick */

static int alias_name_ok(const char *a, const struct ap *p)
{
	size_t rl = strlen(p->radio->name);
	const char *n = a + rl + 1;

	if (strlen(a) > 15 || strncmp(a, p->radio->name, rl) || a[rl] != '.' || !*n)
		return 0;
	for (; *n; n++)
		if (!isdigit((unsigned char)*n))
			return 0;
	for (int i = 0; i < naps; i++)
		if (!strcmp(aps[i].ifname, a))
			return 0;
	return 1;
}

static void alias_set(struct ap *p, const char *a)
{
	if (p->aobj_on && !strcmp(p->alias, a))
		return;
	if (p->aobj_on) {
		if (ubus_remove_object(srv, &p->aobj)) {	/* still registered: left as it is until the next change */
			logm("%s: cannot remove %s", p->ifname, p->aobjname);
			return;
		}
		logm("%s: alias %s removed", p->ifname, p->alias);
		p->aobj_on = 0;
		p->alias[0] = 0;
		/* map-agent set an MBO disallow through that name and can no longer clear it: release it */
		if (mbo_owned[p - aps]) {
			if (mbo_read(p->ifname) == mbo_owned[p - aps])
				mbo_write(p->ifname, 0);
			logm("%s: MBO association-disallowed %d released (alias gone)", p->ifname, mbo_owned[p - aps]);
			mbo_owned[p - aps] = 0;
			mbo_save();
		}
	}
	if (!*a)
		return;
	memset(&p->aobj, 0, sizeof(p->aobj));
	snprintf(p->alias, sizeof(p->alias), "%.15s", a);
	snprintf(p->aobjname, sizeof(p->aobjname), "wifi.ap.%.15s", a);
	p->aobj.name = p->aobjname;
	p->aobj.type = &ap_type;
	p->aobj.methods = ap_methods;
	p->aobj.n_methods = ARRAY_SIZE(ap_methods);
	/* set first: a call can arrive as soon as the object is on the bus */
	p->aobj_on = 1;
	if (ubus_add_object(srv, &p->aobj)) {
		logm("%s: cannot serve %s (tried again in %d ms)", p->ifname, p->aobjname, alias_poll_ms);
		p->aobj_on = 0;
		p->alias[0] = 0;
		alias_retry = 1;
		return;
	}
	logm("%s: served as %s too (map-agent's name for it)", p->ifname, p->aobjname);
	/* map-agent reads a BSS's status into what it reports (bssid, enabled: the AP Operational BSS TLV) only when it
	 * re-reads every AP (agent_init_wifi_radios), which a wifi.radio ap-updated event schedules; without it the BSS
	 * stayed "enabled false" and out of the topology (DJA0231, 20 Nov 2026) */
	send_radio_event(p->radio, "ap-updated", 0, 0, NULL);
}

static void alias_load(void)
{
	char want[MAX_APS][16], line[96], a[32], h[32];
	FILE *f;
	int n = 0;

	memset(want, 0, sizeof(want));
	alias_retry = 0;
	if ((f = fopen(alias_path, "r"))) {
		while (fgets(line, sizeof(line), f) && n < 64) {
			struct ap *p = NULL;
			int dup = 0;

			n++;
			if (sscanf(line, "%31s %31s", a, h) != 2 || a[0] == '#')
				continue;
			for (int i = 0; i < naps; i++)
				if (!strcmp(aps[i].ifname, h))
					p = &aps[i];
			if (!p || !alias_name_ok(a, p)) {
				logm("alias '%.31s' for '%.31s' refused (%s)", a, h,
				     p ? "not <radio>.<n> of that BSS's radio" : "no such BSS");
				continue;
			}
			for (int i = 0; i < naps; i++)
				if (!strcmp(want[i], a) || (&aps[i] == p && want[i][0]))
					dup = 1;
			if (dup) {
				logm("alias '%s' for '%s' refused (a second alias of that name or for that BSS)", a, h);
				continue;
			}
			snprintf(want[p - aps], sizeof(want[0]), "%.15s", a);
		}
		fclose(f);
	}
	/* removals first, so a name can move from one BSS to another in one change */
	for (int i = 0; i < naps; i++)
		if (aps[i].aobj_on && strcmp(aps[i].alias, want[i]))
			alias_set(&aps[i], "");
	for (int i = 0; i < naps; i++)
		alias_set(&aps[i], want[i]);
}

static void alias_timer(struct uloop_timeout *t)
{
	struct stat st;
	int have = !stat(alias_path, &st);

	if (alias_retry || have != alias_seen || (have && (st.st_mtime != alias_st.st_mtime || st.st_size != alias_st.st_size ||
					    st.st_ino != alias_st.st_ino || st.st_ctime != alias_st.st_ctime))) {
		alias_seen = have;
		if (have)
			alias_st = st;
		alias_load();
	}
	uloop_timeout_set(t, alias_poll_ms);
}

static int register_objects(void)
{
	if (bsta_n) {
		snprintf(bsta.objname, sizeof(bsta.objname), "wifi.bsta.%.15s", bsta.ifname);
		bsta.obj.name = bsta.objname;
		bsta.obj.type = &bsta_type;
		bsta.obj.methods = bsta_methods;
		bsta.obj.n_methods = ARRAY_SIZE(bsta_methods);
		if (ubus_add_object(srv, &bsta.obj))
			return -1;
		bsta.ev.fd = -1;
		bsta.retry.cb = bsta_attach;
		uloop_timeout_set(&bsta.retry, 0);
	}
	for (int i = 0; i < nradios; i++) {
		struct radio *r = &radios[i];

		snprintf(r->objname, sizeof(r->objname), "wifi.radio.%.15s", r->name);
		r->obj.name = r->objname;
		r->obj.type = &radio_type;
		r->obj.methods = radio_methods;
		r->obj.n_methods = ARRAY_SIZE(radio_methods);
		if (ubus_add_object(srv, &r->obj))
			return -1;
	}
	for (int i = 0; i < naps; i++) {
		struct ap *p = &aps[i];

		snprintf(p->objname, sizeof(p->objname), "wifi.ap.%.15s", p->ifname);
		p->obj.name = p->objname;
		p->obj.type = &ap_type;
		p->obj.methods = ap_methods;
		p->obj.n_methods = ARRAY_SIZE(ap_methods);
		if (ubus_add_object(srv, &p->obj))
			return -1;
	}
	return 0;
}

int main(int argc, char **argv)
{
	const char *sock = NULL, *ssock = NULL, *e = getenv("WIFIMNGR_TCH_WL");
	struct ubus_context *evc;
	int o, tries, cleanup = 0;

	if (e)
		wl_tool = e;
	if ((e = getenv("WIFIMNGR_TCH_FCCTL")))
		fc_tool = e;
	if ((e = getenv("WIFIMNGR_TCH_SCAN_STEP_MS")) && atoi(e) > 0)	/* test hooks */
		scan_step_ms = atoi(e);
	if ((e = getenv("WIFIMNGR_TCH_VIE_CHECK_MS")) && atoi(e) > 0)
		vie_check_ms = atoi(e);
	if ((e = getenv("WIFIMNGR_TCH_AF_DWELL_MS")) && atoi(e) >= 0 && atoi(e) <= 1000)	/* test override */
		af_dwell_ms = atoi(e);
	if ((e = getenv("WIFIMNGR_TCH_DPP_PEND_MS")) && atoi(e) > 0 && atoi(e) <= 60000)
		dpp_pend_ms = atoi(e);
	if ((e = getenv("WIFIMNGR_TCH_BSTA_PING_MS")) && atoi(e) >= 200 && atoi(e) <= 600000)	/* test override */
		bsta_ping_ms = atoi(e);
	if ((e = getenv("WIFIMNGR_TCH_AF_LOG")) && *e == '/')	/* test hook: the bsscfg:actframe buffer to a file */
		af_log = e;
	if ((e = getenv("WIFIMNGR_TCH_CHIRP_DA")) && valid_mac(e)) {	/* testing only: unicast chirp (see DPP over Wi-Fi) */
		unsigned int m6[6];

		if (sscanf(e, "%x:%x:%x:%x:%x:%x", &m6[0], &m6[1], &m6[2], &m6[3], &m6[4], &m6[5]) == 6 && !(m6[0] & 1)) {
			for (int i = 0; i < 6; i++)
				chirp_da[i] = (unsigned char)m6[i];
			chirp_da_set = 1;
		}
	}
	if ((e = getenv("WIFIMNGR_TCH_CAC_POLL_MS")) && atoi(e) > 0)
		cac_poll_ms = atoi(e);
	if ((e = getenv("WIFIMNGR_TCH_CAC_GAP_MS")) && atoi(e) >= 0)
		cac_gap_ms = atoi(e);
	if ((e = getenv("WIFIMNGR_TCH_CAC_STALL_MS")) && atoi(e) > 0)
		cac_stall_ms = atoi(e);
	if ((e = getenv("WIFIMNGR_TCH_RESTART_MIN_MS")) && atoi(e) >= 0)
		restart_min_ms = atoi(e);
	if ((e = getenv("WIFIMNGR_TCH_BLOCK_MAX_S")) && atoi(e) >= 0)
		block_max_s = atoi(e);
	if ((e = getenv("WIFIMNGR_TCH_STATE_DIR")) && *e == '/')
		state_dir = e;
	if ((e = getenv("WIFIMNGR_TCH_REPORT_RATE")) && atoi(e) >= 0 && atoi(e) <= 1000) {	/* per second; 0 = off */
		rep_rl.rate = atoi(e);
		rep_rl.burst = 2 * rep_rl.rate;
	}
	if ((e = getenv("WIFIMNGR_TCH_PROBE_RATE")) && atoi(e) >= 0 && atoi(e) <= 1000)	/* per second; 0 = off */
		probe_rl.rate = probe_rl.burst = atoi(e);
	if ((e = getenv("WIFIMNGR_TCH_PROBE_STA_MS")) && atoi(e) >= 0)
		probe_sta_ms = atoi(e);
	if ((e = getenv("WIFIMNGR_TCH_ASSOC_HOLD_MS")) && atoi(e) >= 0 && atoi(e) <= 5000)	/* 0 = post 8/10 at once */
		assoc_hold_ms = atoi(e);
	if ((e = getenv("WIFIMNGR_TCH_BTM_DUP_MS")) && atoi(e) >= 0 && atoi(e) <= 60000)
		btm_dup_ms = atoi(e);
	if ((e = getenv("WIFIMNGR_TCH_QM_POLL_MS")) && atoi(e) > 0)
		qm_poll_ms = atoi(e);
	if ((e = getenv("WIFIMNGR_TCH_QM_CHECK_MS")) && atoi(e) > 0)
		qm_check_ms = atoi(e);
	if ((e = getenv("WIFIMNGR_TCH_SYS")) && *e == '/')
		qm_sys = e;
	if (scan_collect_ms >= scan_step_ms)
		scan_collect_ms = scan_step_ms / 2;
	if ((e = getenv("WIFIMNGR_TCH_ALIAS_POLL_MS")) && atoi(e) > 0)
		alias_poll_ms = atoi(e);
	while ((o = getopt(argc, argv, "s:S:b:t:T:R:K:A:CPQv")) != -1) {
		if (o == 's') sock = optarg;
		else if (o == 'A') alias_path = optarg;	/* -A FILE: "AGENT HOMEWARE" BSS names (easymesh-agent's apply) */
		else if (o == 'K') caps_path = optarg;	/* -K FILE: radio AKM/cipher capability lines (easymesh-agent) */
		else if (o == 'C') cleanup = 1;	/* -C: delete the blocks the state file names (prerm), then exit */
		else if (o == 'R') {	/* -R PATH: allow "PATH restart" (e.g. /etc/init.d/hostapd) for a stalled mover */
			if (*optarg != '/' || access(optarg, X_OK)) {
				fprintf(stderr, "wifimngr-tch: -R needs an executable absolute path: %s\n", optarg);
				return 2;
			}
			restart_cmd = optarg;
		}
		else if (o == 't') tee_path = optarg;	/* -t PATH|none: the event-tee slot for frame-rx */
		else if (o == 'T') wl_tee_path = optarg;	/* -T PATH|none: the same for a wl.ko radio's events */
		else if (o == 'S') ssock = optarg;
		else if (o == 'v') verbose = 1;
		else if (o == 'Q') qm_on = 0;	/* -Q: no set_qos_map/send_qos_map_conf (NOT_SUPPORTED) */
		else if (o == 'P') dpp_ap = 0;	/* -P: the bSTA's DPP frames as map-agent asks, STA path only */
		else if (o == 'b') {	/* -b IFNAME[:CTRL_DIR]: backhaul STA (wlclient wpa_supplicant), default /var/run/wlclient */
			char *c = strchr(optarg, ':');
			size_t l = c ? (size_t)(c - optarg) : strlen(optarg);

			if (!l || l > 15 || strchr(c ? c + 1 : "", '\'') ||
			    strlen(c ? c + 1 : "/var/run/wlclient") + l + 2 > sizeof(bsta.ctrl)) {
				fprintf(stderr, "wifimngr-tch: bad -b %s\n", optarg);
				return 2;
			}
			memcpy(bsta.ifname, optarg, l);
			bsta.ifname[l] = 0;
			snprintf(bsta.ctrl, sizeof(bsta.ctrl), "%s/%s", c ? c + 1 : "/var/run/wlclient", bsta.ifname);
			bsta_n = 1;
		} else {
			fprintf(stderr, "usage: %s [-s ubus-socket] [-S serve-socket] [-b bsta-ifname[:ctrl-dir]] [-t tee-slot|none] [-T wl-tee-slot|none] [-R restart-path] [-K caps-file] [-A alias-file] [-C] [-P] [-Q] [-v]\n", argv[0]);
			return 2;
		}
	}
	/* -S: serve wifi.* on another ubusd (e.g. a private one shared with ieee1905d/mapagent) while the stock
	 * wireless.* objects and their events stay on -s (the system bus) */
	uloop_init();
	if (cleanup) {	/* the system bus has hostapd's wireless.* objects */
		if (!(cli = ubus_connect(sock))) {
			fprintf(stderr, "wifimngr-tch: cannot connect to ubus\n");
			return 1;
		}
		blk_release_file();
		mbo_release_file();
		ubus_free(cli);
		return 0;
	}
	srv = ubus_connect(ssock ? ssock : sock);
	cli = ubus_connect(sock);
	if (!srv || !cli) {
		fprintf(stderr, "wifimngr-tch: cannot connect to ubus\n");
		return 1;
	}
	for (tries = 0; discover() && tries < 30; tries++)	/* wait for hostapd's wireless.* objects */
		sleep(2);
	if (!nradios) {
		fprintf(stderr, "wifimngr-tch: no stock radios found on ubus\n");
		return 1;
	}
	blk_release_file();	/* a previous instance that didn't exit cleanly */
	mbo_release_file();
	blk_timer.cb = blk_expire;
	if (register_objects()) {
		fprintf(stderr, "wifimngr-tch: ubus_add_object failed\n");
		return 1;
	}
	if (alias_path) {	/* read now (a restarted shim serves the aliases at once), then watched */
		alias_t.cb = alias_timer;
		alias_timer(&alias_t);
	}
	sta_loc_seed();
	evc = ssock ? cli : srv;	/* stock events arrive on the bus that has hostapd */
	ubus_register_event_handler(evc, &eh_station, "wireless.accesspoint.station");
	ubus_register_event_handler(evc, &eh_btm, "wireless.accesspoint.station.btm_report");
	ubus_register_event_handler(evc, &eh_bcn, "wireless.accesspoint.station.beacon_report");
	tee_open();
	ubus_add_uloop(srv);
	if (ssock)
		ubus_add_uloop(cli);
	if (verbose)
		fprintf(stderr, "wifimngr-tch: %d radios, %d APs\n", nradios, naps);
	uloop_run();	/* SIGTERM/SIGINT end it (uloop) */
	blk_release_all();
	mbo_release_all();
	ubus_free(srv);
	ubus_free(cli);
	uloop_done();
	return 0;
}
