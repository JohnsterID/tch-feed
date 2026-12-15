/* SPDX-License-Identifier: GPL-2.0 */
/*
 * mlme_core.h - portable STA MLME for the AP-only wl.ko (kmod-wl-sta).
 *
 * This is the client join state machine the AP-only 2.4 GHz wl.ko
 * (7.14.170.43, 8068bdd8...) does NOT carry (no wlc_join*, no assoc FSM, no
 * *_client Auth/AssocResp handlers). It is plain C with NO kernel and NO libc
 * dependency beyond memcpy/memcmp/memset, reached through a narrow "ops"
 * vtable so the same object links into:
 *   - the kernel glue (patches/wl-sta/wl_glue.c), where the ops map onto
 *     wl.ko internals resolved by kallsyms (wlc_send80211_raw, wlc_set_bssid,
 *     wlc_key_insert, ...); and
 *   - a userspace test harness, where the ops map
 *     onto an 802.11 monitor socket and a real AP over mac80211_hwsim.
 *
 * The core never touches hardware itself; it only builds/parses frames and
 * advances the FSM, and asks the ops to transmit, tune, set the BSSID and
 * install keys. EAPOL is handed to userspace (deliver_eapol); the 4-way
 * handshake and PMK/PTK derivation are NOT done here (wpa_supplicant owns them).
 */
#ifndef WL_STA_MLME_CORE_H
#define WL_STA_MLME_CORE_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/string.h>
#else
#include <stdint.h>
#include <stddef.h>
#include <string.h>
typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int16_t  s16;
#endif

#define WL_STA_ETH_ALEN   6
#define WL_STA_MAX_SSID   32
#define WL_STA_MAX_MGMT   512   /* our built frames are small */
#define WL_STA_MAX_BSS    16
#define WL_STA_MAX_IES    256   /* assoc req/resp IE blobs */
/* Largest 802.11 data frame / 802.3 frame the data path carries: an MTU-1500
 * 802.3 frame (1514, +4 for a VLAN tag) becomes 26 (QoS hdr) + 8 (LLC/SNAP) +
 * 1500 = 1534 bytes of 802.11. Was WL_STA_MAX_MGMT + 256 (768), which
 * silently dropped every frame over ~730 bytes. */
#define WL_STA_MAX_FRAME  1600

enum wl_sta_state {
	WL_STA_IDLE = 0,
	WL_STA_SCANNING,	/* waiting for beacons / scan complete */
	WL_STA_AUTHING,		/* open-auth seq 1 sent, waiting seq 2 */
	WL_STA_EXTAUTH,		/* SAE external auth, run by userspace */
	WL_STA_ASSOCING,	/* assoc req sent, waiting assoc resp */
	WL_STA_4WAY,		/* associated, EAPOL to userspace in progress */
	WL_STA_RUN,		/* keys installed, link up */
	WL_STA_DEAUTHED,	/* AP tore us down */
	WL_STA_FAIL,		/* local failure (parse/timeout/reject) */
};

/* FSM reason codes surfaced to the driver/event path. */
enum wl_sta_reason {
	WL_STA_R_NONE = 0,
	WL_STA_R_AUTH_REJECT,
	WL_STA_R_ASSOC_REJECT,
	WL_STA_R_DEAUTH,
	WL_STA_R_DISASSOC,
	WL_STA_R_TIMEOUT,
	WL_STA_R_BADFRAME,
	WL_STA_R_LINK_LOST,	/* nothing heard from the AP */
};

struct wl_sta_bss {
	u8  bssid[WL_STA_ETH_ALEN];
	u8  ssid[WL_STA_MAX_SSID];
	u8  ssid_len;
	u8  channel;
	s16 rssi;
	u16 capab;
	u8  privacy;		/* capab & 0x10 */
	u8  rsn_present;	/* RSN IE (48) seen */
	u16 rsn_caps;		/* RSN capabilities (MFPC 0x80, MFPR 0x40) */
	u32 rsn_akms;		/* bit n = AKM 00-0f-ac:n offered */
};

/*
 * The narrow interface the core drives. Every entry point is optional to call
 * but send_mgmt/set_bssid/set_channel/now_ms must be provided. Return 0 on
 * success, negative on error. ctx is the caller's opaque pointer.
 */
struct wl_sta_ops {
	int  (*send_mgmt)(void *ctx, const u8 *frame, size_t len);
	/* Transmit an already-built 802.11 ToDS data frame (24/26-byte hdr +
	 * LLC/SNAP + payload). In the kernel glue this is the raw-inject uplink
	 * (wlc_prep80211_raw/wlc_send80211_prepped); the glue applies encryption
	 * explicitly. NULL -> core falls back to send_mgmt
	 * so the userspace harness can treat it as "put on the air". */
	int  (*tx_data)(void *ctx, const u8 *frame, size_t len);
	int  (*set_bssid)(void *ctx, const u8 *bssid);
	int  (*set_channel)(void *ctx, u8 channel);
	int  (*key_install)(void *ctx, int idx, int pairwise,
			    const u8 *key, size_t len, const u8 *addr);
	int  (*deliver_eapol)(void *ctx, const u8 *data, size_t len);
	/* AP->us: a decapsulated 802.3 frame (dst/src/ethertype + payload) ready
	 * for the host stack (the kernel glue hands it to netif_rx on wlsta0). */
	void (*deliver_data)(void *ctx, const u8 *eth, size_t len);
	void (*scan_result)(void *ctx, const struct wl_sta_bss *bss);
	u64  (*now_ms)(void *ctx);
	void (*log)(void *ctx, const char *msg);
	/* optional: SAE external authentication. ext_auth_start fires
	 * when the join reaches EXTAUTH (the glue posts WLC_E_EXT_AUTH_START);
	 * ext_auth_rx hands up each SAE Authentication frame body from the AP
	 * (alg | seq | status | ...; the glue posts WLC_E_AUTH with it). */
	void (*ext_auth_start)(void *ctx, const u8 *bssid);
	void (*ext_auth_rx)(void *ctx, const u8 *peer, const u8 *body, size_t len);
};

struct wl_sta_mlme {
	struct wl_sta_ops ops;
	void *ctx;

	enum wl_sta_state  state;
	enum wl_sta_reason reason;

	u8 self[WL_STA_ETH_ALEN];

	u8 target_ssid[WL_STA_MAX_SSID];
	u8 target_ssid_len;
	int want_privacy;		/* join a secured BSS -> expect EAPOL */

	/* The supplicant's IEs for the assoc req ("wpaie"): the RSN IE, and
	 * whatever follows it (the OWE Diffie-Hellman Parameter
	 * element); carried verbatim. */
	u8 rsn_ie[WL_STA_MAX_IES];
	u16 rsn_len;

	struct wl_sta_bss sel;		/* selected BSS once scan picks one */
	struct wl_sta_bss bsslist[WL_STA_MAX_BSS];
	int nbss;

	u16 txseq;			/* our 802.11 sequence counter */
	u16 auth_seq_sent;		/* last auth transaction seq we sent */
	u16 aid;			/* association id from assoc resp */
	u16 status;			/* status code of a refused auth/assoc */
	u64 t_state;			/* time we entered the current state */
	u32 timeout_ms;			/* per-state timeout */

	/* Frame scratch buffers, kept in the struct rather than on the (8 KiB
	 * ARM kernel) stack: txbuf for uplink/EAPOL builds, rxbuf for downlink
	 * decapsulation. Callers serialise all calls on one context (the glue
	 * holds its FSM lock), and the ops copy what they are handed. */
	u8 txbuf[WL_STA_MAX_FRAME];
	u8 rxbuf[WL_STA_MAX_FRAME];

	/* SAE external auth + PMF (IEEE 802.11w) receive checks */
	int ext_auth;			/* join with SAE: scan -> EXTAUTH, not open auth */
	u16 own_rsn_caps;		/* from the supplicant's RSN IE */
	u8  tk[16];			/* pairwise TK (from the supplicant's key install) */
	int tk_valid;
	u8  igtk[16];			/* BIP-CMAC-128 */
	int igtk_kid;			/* 4 or 5; 0 = none */
	u64 igtk_ipn;			/* last accepted IPN */
	u64 mgmt_rx_pn;			/* last accepted CCMP PN of a robust mgmt frame */
	u64 mgmt_tx_pn;
	u8  mgmtbuf[WL_STA_MAX_MGMT];	/* unprotect/protect scratch */
	unsigned c_ext_auth, c_sae_tx, c_sae_rx;
	unsigned c_unprot_drop;		/* unprotected robust mgmt dropped (PMF) */
	unsigned c_prot_ok, c_prot_bad;	/* CCMP-protected mgmt: accepted / bad MIC or replay */
	unsigned c_bip_ok, c_bip_bad;	/* group mgmt with MMIE: accepted / bad */

	/* the AP's Association Response IEs (after capab/status/AID;
	 * kept for a refusal too), and the "mfp" policy: 2 = required, so only
	 * a BSS whose RSN IE has MFPC is joined (as the firmware's mfp 2) */
	u8  resp_ies[WL_STA_MAX_IES];
	u16 resp_ies_len;
	int mfp_req;
	unsigned c_mfp_skip;		/* BSSs skipped for mfp 2 */

	/* observable counters (used by the tests) */
	unsigned c_scan_results, c_txauth, c_txassoc, c_rxbeacon;
	unsigned c_rxauth_ok, c_rxauth_rej, c_rxassoc_ok, c_rxassoc_rej;
	unsigned c_rxdeauth, c_rxdisassoc, c_eapol_up, c_eapol_down, c_keys;
	unsigned c_tx_drop;		/* uplink frames refused (state/size) */
};

/* ---- lifecycle ---- */
void wl_sta_mlme_init(struct wl_sta_mlme *m, const struct wl_sta_ops *ops,
		      void *ctx, const u8 self[WL_STA_ETH_ALEN]);

/* Begin a connection attempt: record target, go SCANNING. */
int  wl_sta_mlme_connect(struct wl_sta_mlme *m, const u8 *ssid, u8 ssid_len,
			 int want_privacy);

/* Supply the IEs wpa_supplicant wants in the assoc req (NULL/0 clears): the
 * RSN IE first, then any others (the OWE DH element), up to
 * WL_STA_MAX_IES bytes. The first RSN IE sets own_rsn_caps. */
int  wl_sta_mlme_set_rsn_ie(struct wl_sta_mlme *m, const u8 *ie, size_t len);
/* The "mfp" iovar (0 off, 1 capable, 2 required); call before
 * wl_sta_mlme_scan_done. With 2 a BSS without MFPC is not selected. */
void wl_sta_mlme_set_mfp(struct wl_sta_mlme *m, int mfp);

/* ---- RX from the air (driver feeds raw 802.11, incl. the 24-byte hdr) ---- */
void wl_sta_mlme_rx_mgmt(struct wl_sta_mlme *m, const u8 *frame, size_t len);

/* ---- scan control ---- */
/* Pick the best BSS matching target_ssid; tune + set BSSID + send Auth. */
int  wl_sta_mlme_scan_done(struct wl_sta_mlme *m);

/* ---- EAPOL plumbing to/from userspace supplicant ---- */
/* AP->us: extract the EAPOL payload from a data frame and hand it up. */
void wl_sta_mlme_rx_data(struct wl_sta_mlme *m, const u8 *frame, size_t len);
/* supplicant->us: wrap EAPOL and send it to the AP (via ops->send_mgmt which,
 * in the kernel glue, routes data TX). Returns 0 ok. */
int  wl_sta_mlme_eapol_from_supplicant(struct wl_sta_mlme *m,
				       const u8 *data, size_t len);
/* supplicant installs a key it derived. */
int  wl_sta_mlme_key_from_supplicant(struct wl_sta_mlme *m, int idx,
				     int pairwise, const u8 *key, size_t len,
				     const u8 *addr);

/* ---- SAE external auth and PMF ---- */
/* Join with SAE (WPA3): after the scan the FSM waits in EXTAUTH for
 * userspace to run SAE, instead of sending Open System auth. */
void wl_sta_mlme_set_ext_auth(struct wl_sta_mlme *m, int on);
/* Userspace's SAE Authentication frame (wpa_supplicant's send_mlme through
 * ioctl 325): only an auth frame with algorithm 3, only in EXTAUTH. The
 * addresses are rewritten (A1 = A3 = BSSID, A2 = self), as the firmware
 * does. Returns 0, or -1. */
int  wl_sta_mlme_ext_auth_tx(struct wl_sta_mlme *m, const u8 *frame, size_t len);
/* Userspace's external-auth result (the "scb_assoc" iovar on success):
 * ok -> send the association request; else FAIL. Returns 0, or -1 when not
 * in EXTAUTH. */
int  wl_sta_mlme_ext_auth_done(struct wl_sta_mlme *m, int ok);
/* The IGTK (BIP-CMAC-128, key id 4/5) and its IPN (6 bytes, LE) from the
 * supplicant's key install. Returns 0, or -1 for a bad id/length. */
int  wl_sta_mlme_igtk_from_supplicant(struct wl_sta_mlme *m, int kid,
				      const u8 *key, size_t len, const u8 *ipn6);
/* Leave: a Deauthentication to the AP, CCMP-protected when PMF is active.
 * Returns 0 if a frame was sent. The FSM goes IDLE either way. */
int  wl_sta_mlme_send_deauth(struct wl_sta_mlme *m, u16 reason);
/* The AP's Deauth/Disassoc was already verified by the caller
 * (the arm=1 tap's wl_arm_pmf core): move to DEAUTHED and forget the keys,
 * without mlme's own PMF check. No-op unless associated (4WAY/RUN). */
void wl_sta_mlme_peer_left(struct wl_sta_mlme *m, int is_deauth);
/* The caller heard nothing from the AP for its
 * link-loss time (the arm=1 monitor hook): DEAUTHED with WL_STA_R_LINK_LOST,
 * keys forgotten, no frame sent (the AP is not there to hear it). No-op
 * unless in RUN. */
void wl_sta_mlme_link_lost(struct wl_sta_mlme *m);
/* PMF active: both RSN IEs have MFPC and the TK is installed. */
int  wl_sta_mlme_pmf_active(const struct wl_sta_mlme *m);
/* Parse an RSN IE (id 48): bit n of *akms = AKM suite 00-0f-ac:n (n < 32),
 * *caps = RSN capabilities (0 if absent). Returns 0, or -1 if malformed. */
int  wl_sta_rsn_parse(const u8 *ie, size_t len, u32 *akms, u16 *caps);

/* ---- timers / status ---- */
void wl_sta_mlme_tick(struct wl_sta_mlme *m);   /* call periodically */
enum wl_sta_state wl_sta_mlme_state(const struct wl_sta_mlme *m);
const char *wl_sta_mlme_state_name(enum wl_sta_state s);

/* ---- frame helpers (exposed for the tests / byte-level comparison) ---- */
/* Build an Open-System Auth seq-1 request. Returns length, 0 on overflow. */
size_t wl_sta_build_auth_open(const u8 *self, const u8 *bssid, u16 seqno,
			      u8 *out, size_t outcap);
/* Build an Association Request (SSID + Supported Rates + Extended Supported
 * Rates [+ RSN passthrough]). */
size_t wl_sta_build_assoc_req(const u8 *self, const u8 *bssid,
			      const u8 *ssid, u8 ssid_len,
			      const u8 *rsn_ie, size_t rsn_len,
			      u16 seqno, u8 *out, size_t outcap);
/* Parse a beacon/probe-resp body into bss. Returns 0 on success. */
int wl_sta_parse_bcn_prb(const u8 *frame, size_t len, struct wl_sta_bss *bss);

/* ---- uplink data path (the glue owns the ToDS header) ---- */
/*
 * Build the 802.11 ToDS data header for a STA uplink frame:
 *   FC = 0x0108 (data, ToDS) or 0x0188 (QoS data, ToDS) when qos != 0,
 *   A1 = BSSID (RA), A2 = self (TA/SA), A3 = DA.
 * This is the addressing the stock wl.ko TX path does NOT emit (it hard-codes
 * FromDS; wlc_d11hdrs sets A1=DA, A2=BSSID). Returns the header length
 * (24, or 26 with QoS), or 0 on a short buffer. qos_tid (0..7) fills the QoS
 * control when qos != 0.
 */
size_t wl_sta_build_data_hdr(const u8 *self, const u8 *bssid, const u8 *da,
			     int qos, u8 qos_tid, u16 seqno,
			     u8 *out, size_t outcap);
/* Build a full uplink frame from an 802.3 frame (dst(6) src(6) etype(2) + body):
 * ToDS 802.11 header + LLC/SNAP + ethertype + body. Returns total length or 0. */
size_t wl_sta_build_uplink(const u8 *self, const u8 *bssid,
			   const u8 *eth, size_t eth_len,
			   int qos, u8 qos_tid, u16 seqno,
			   u8 *out, size_t outcap);
/* Decapsulate an 802.11 data frame (any DS) to an 802.3 frame in `out`:
 * dst = addr1 or addr3 per DS bits, src = addr3 or addr2, then the SNAP
 * ethertype + payload. Returns the 802.3 length or 0 if not LLC/SNAP data. */
size_t wl_sta_decap_data(const u8 *frame, size_t len, u8 *out, size_t outcap);

/* ---- host data path (netdev) ---- */
/* Host (wlsta0) -> AP: encapsulate an 802.3 frame as a ToDS data frame and
 * transmit it via ops->tx_data (or send_mgmt). Only in WL_STA_RUN. 0 on ok. */
int wl_sta_mlme_tx_8023(struct wl_sta_mlme *m, const u8 *eth, size_t len);

#endif /* WL_STA_MLME_CORE_H */
