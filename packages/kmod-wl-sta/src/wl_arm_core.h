/* SPDX-License-Identifier: GPL-2.0 */
/*
 * wl_arm_core.h - the arm=1 key store and downlink-RX logic of kmod-wl-sta,
 * as portable C (the keys are the
 * module's own).
 *
 * The AP-only wl.ko (8068bdd8...) tosses every non-WDS AP->STA data frame in
 * wlc_recvdata (rxbadds, 0x21a2e4..0x21a31c), before any key lookup, and its
 * raw TX path takes no key (wlc_d11hdrs key = NULL). So the stock driver never
 * uses a key of this STA, and the module keeps them itself
 * (struct wl_arm_keys): the TK, the GTKs by key id, the per-TID RX replay
 * counters and the one TX PN shared by data and protected management frames.
 * Putting them into the stock key store through wlc_key_insert
 * would cost an A2 address-match entry for the AP, a zero-address one shared by all
 * group key ids (one object for ids 1 and 2), the wlc_key
 * field offsets, and the wl+212 lock around every TX PN draw. None of it is
 * needed now. The RX tap hands each FromDS frame here, and this core
 *   - accepts FromDS data with A2 = the joined BSSID and A1 = self or group,
 *   - picks the PTK (unicast, key id 0) or the GTK of the frame's key id,
 *   - checks the CCMP PN against that key's per-TID replay counter,
 *   - decrypts with the module's own CCMP (sim_crypto.c, wl_ccmp_decrypt),
 *   - stores the PN only after the MIC verified, and strips the CCMP header.
 * The AP's SCB is still given AUTHENTICATED|ASSOCIATED with the stock
 * wlc_scb_setstatebit at join, so the class-3 check in the stock RX path does
 * not Deauth the AP (reason 7), and the bits are cleared again with the stock
 * wlc_scb_clearstatebit when the association ends.
 *
 * The wl.ko functions are reached only through struct wl_arm_prims (the glue
 * fills it from kallsyms; the offline tests run the stock functions
 * themselves). No kernel or libc dependency
 * beyond memcpy/memmove/memcmp/memset. Callers serialise all calls on one
 * context.
 */
#ifndef WL_STA_ARM_CORE_H
#define WL_STA_ARM_CORE_H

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
#endif

/* wl.ko constants (its code, 8068bdd8) */
#define WL_ARM_SCB_AUTHENTICATED 0x01	/* scb+36 state bits (wlc_scb_setstatebit) */
#define WL_ARM_SCB_ASSOCIATED	0x02
/*
 * The bits the module gives the AP's SCB
 * on our cfg: AUTHENTICATED only. Compared by test against
 * AUTHENTICATED|ASSOCIATED: with the
 * sta_monitor hold, every frame class from the AP is quiet with AUTH only,
 * while with ASSOCIATED an unprotected SA Query Request, a BTM Query, an ADDBA
 * Request and four Action kinds draw stock answers. ASSOCIATED also fires the
 * two SCB-state subscribers (its code): wlc_ap_scb_state_upd_cb counts our cfg's
 * associated stations (cfg+962) and sets the radio's current regulatory class
 * (wlc_bsscfg_update_rclass, radio-wide; the clear at release would set it to
 * 1 under the household's clients), and wlc_txbf_scb_state_upd_cb runs
 * wlc_txbf_init_link (shm/AMT, MAC suspend). And wlc_scbfree's deinit
 * wlc_ap_scb_free_notify posts a DISASSOC_IND for an ASSOCIATED SCB. Without
 * the hold, an AUTH-only SCB draws a Disassociation from our MAC for class-3
 * frames, so the hold is checked once a second and its loss ends the link.
 */
#define WL_ARM_SCB_HOLD_BITS	WL_ARM_SCB_AUTHENTICATED
/*
 * scb+0x25 (u8) is the stock "permanent"
 * marker that wl.ko sets on a WDS peer's SCB (the function at 0x207f4c 0x2080f0, wlc_wds_ioctl
 * 0x20827c) and on an internal SCB (wlc_internalscb_alloc 0x1f3d90). Every stock
 * ageing path skips such an SCB: the watchdog's 300 s sweep (0x182fbc), the AP
 * watchdog's unauthorized-STA timeout (0x1aa744) and idle probe / free (0x1aa5fc),
 * and the SCB reclaim in the function at 0x1f3dc4 (0x1f3ef0, 0x1f3f78); wlc_scbfree returns at
 * once for one (0x1f34c4). Stock clears it again before every free
 * (wlc_internalscb_free 0x1f37d8, wlc_scb_wds_free 0x208c44, and
 * wlc_scb_bsscfg_scbclear(.., 1) from wlc_scb_bsscfg_deinit 0x1f3840).
 */
#define WL_ARM_SCB_OFF_PERMANENT 0x25
/* The tap cannot see the d11 RxStatus1 (radiotap has no DECATMPT);
 * the hardware holds no key of ours, so the value is unused. */
#define WL_ARM_RXS_UNKNOWN	(-1)

/*
 * Software-only keys for our STA bsscfg.
 * cfg+80 is bsscfg->wsec (wlc_wsec 0x17ba5c stores val & 0x4F there). Bit 3 is
 * Broadcom's WSEC_SWFLAG. With it set, wlc_key_update (0x1d6b38) skips the
 * hardware write for every key installed on that cfg, so wlc_key_hw_init never
 * puts the PTK into the SHM key table or binds it to an A2-match AMT entry for
 * the AP's MAC (attr 0x8004). Without it the d11 engine would decrypt the
 * unicast downlink in place, the monitor tap's copy would be plaintext with
 * the Protected bit still set (radiotap does not say so, see below), and the
 * software CCMP here would fail every frame. The function at 0x1f69ac and wlc_prep_sdu also
 * honour the flag. NOT through the stock wlc_wsec(): when the flag changes
 * while the driver is up, it re-runs wlc_key_hw_init for EVERY key slot with
 * the caller's cfg as the gate, i.e. it would disable the AP clients' HW keys
 * too. No key of ours reaches the stock store any more; the bits are
 * still set on our cfg at bind, so that nothing the stock code installs on it
 * later can reach the hardware either.
 */
#define WL_ARM_CFG_OFF_WSEC	80	/* bsscfg->wsec (u32) */
#define WL_ARM_WSEC_AES		0x0004	/* AES_ENABLED */
#define WL_ARM_WSEC_SWFLAG	0x0008	/* WSEC_SWFLAG: software crypto */

/* radiotap FLAGS (field bit 1) as wl_monitor (0x174cb8) sets them */
#define WL_RT_F_FCS		0x10	/* frame ends with the 4-byte FCS (always set) */
#define WL_RT_F_DATAPAD		0x20	/* never set by wl_monitor; refused */
#define WL_RT_F_BADFCS		0x40	/* rxsts pkterror & 1 (RxStatus1 FCSERR) */

#define WL_ARM_MAX_FRAME 1600	/* = WL_STA_MAX_FRAME */
/*
 * The wl.ko primitives and objects this core borrows. Signatures mirror the
 * stock ABI (wl.ko 8068bdd8's code):
 *   wlc_scb_setstatebit(scb, bits)    0x1f3898: scb+36 |= bits, listeners told
 *   wlc_scb_clearstatebit(scb, bits)  0x1f39a8: scb+36 &= ~bits, the same
 *                                     listeners told
 * The first three fields keep their offsets (the offline tests fill them).
 */
struct wl_arm_prims {
	/* opaque wl.ko objects the glue resolves/holds */
	void *wlc;		/* struct wlc_info * */
	void *sta_cfg;		/* our non-AP bsscfg */
	void *ap_scb;		/* the joined AP's SCB in sta_cfg */

	void (*scb_setstatebit)(void *scb, int bits);
	void (*scb_clearstatebit)(void *scb, int bits);
	/* the stock wlc_scbfree(wlc, scb), or NULL (no free) */
	int  (*scb_free)(void *wlc, void *scb);

	/* a WL_ARM_MAX_FRAME-byte scratch for the decrypt copy,
	 * caller storage (a 1.6 KiB local array would be a 1688-byte frame in
	 * the RX softirq path); the glue passes a static buffer serialised by
	 * its tap lock. */
	u8 *scratch;

	/* read/write a u32 in our STA bsscfg (cfg+80 = wsec) */
	u32  (*cfg_u32)(void *cfg, u32 off);
	void (*cfg_set_u32)(void *cfg, u32 off, u32 v);
};

/*
 * The module-owned keys.
 *
 * One TK (pairwise, key id 0; no Extended Key ID) and up to three GTKs (key
 * ids 1..3), each with a replay counter per TID: the last PN accepted, as
 * IEEE 802.11-2020 12.5.3.4.4 keeps them (non-QoS data uses TID 0, as
 * mac80211 does; robust management frames have their own counter in
 * wl_arm_pmf). The TX PN is the last one sent under the TK; data and
 * protected management frames draw from it (one PN space per TK), so no PN
 * is used twice. A new TK (a PTK rekey) restarts both at 0; a GTK starts at
 * the RSC the supplicant gives (the AP's last PN under it), so a frame at or
 * below the RSC is a replay.
 */
#define WL_ARM_KEY_LEN		16	/* CCMP-128 */
#define WL_ARM_RX_TIDS		16
#define WL_ARM_GTK_IDS		4	/* indexed by key id; 1..3 used */
#define WL_ARM_PN_MAX		0xffffffffffffULL

struct wl_arm_key {
	u8  valid;
	u8  tk[WL_ARM_KEY_LEN];
	u64 rx_pn[WL_ARM_RX_TIDS];	/* last accepted PN per TID */
};

struct wl_arm_keys {
	struct wl_arm_key ptk;
	u64 tx_pn;			/* last PN sent under the PTK */
	struct wl_arm_key gtk[WL_ARM_GTK_IDS];
};

/* Forget every key and counter (memset; the glue wipes with
 * memzero_explicit after this). */
void wl_arm_keys_clear(struct wl_arm_keys *ks);

/* The PTK (a new one is a rekey: TX and RX PNs restart). 0, -1 bad key. */
int wl_arm_keys_set_ptk(struct wl_arm_keys *ks, const u8 *tk, u32 len);

/* A GTK for key id 1..3. rsc6 = its RSC as the wsec_key iovar carries it
 * (PN0..PN5, little-endian), or NULL for 0. 0, -1 bad id or key. */
int wl_arm_keys_set_gtk(struct wl_arm_keys *ks, u32 kid, const u8 *gtk,
			u32 len, const u8 *rsc6);

/* The next TX PN under the PTK (pre-increment, from 1). 0 = no PTK or the
 * 48-bit space is used up: the caller must not transmit (a rekey is due). */
u64 wl_arm_keys_tx_pn_next(struct wl_arm_keys *ks);

/* An SSID the AP hides in its Beacons (empty, or all zero
 * bytes); the join then asks with a directed Probe Request. */
int wl_arm_ssid_hidden(const u8 *ssid, u32 len);

/* A directed Probe Request (A1 = A3 = bssid, SSID element = ssid, the same
 * eight rates the Association Request carries). seq is the sequence number
 * (the caller's counter). Returns the length, 0 if it does not fit. */
u32 wl_arm_build_probe_req(const u8 *self, const u8 *bssid, const u8 *ssid,
			   u8 ssid_len, u16 seq, u8 *out, u32 cap);

enum wl_arm_rx_result {
	WL_ARM_RX_DELIVER = 0,	/* plaintext 802.3 in out[], out_len set */
	WL_ARM_RX_DROP_NOTOURS,	/* not FromDS-to-us / wrong BSSID: leave to stock */
	WL_ARM_RX_DROP_NOKEY,	/* no key for this kid */
	WL_ARM_RX_DROP_REPLAY,	/* PN <= last seen */
	WL_ARM_RX_DROP_MIC,	/* decrypt / MIC failed */
	WL_ARM_RX_DROP_SHORT,	/* malformed / too short */
	WL_ARM_RX_MGMT_EVENT,	/* a management frame the tap turned
				 * into a /dev/wl_sta_event record (not data) */
	WL_ARM_RX_DROP_DUP,	/* the AP's retry of the frame
				 * accepted last (Retry bit, the same PN) */
};

/*
 * The arm=1 RX tap also sees management frames.
 * SAE needs the AP's Authentication frames (alg 3, commit/confirm) to reach
 * the -Dwl wpa_supplicant backend as WLC_E_AUTH records, exactly as the sim=2
 * path produces them (wl_sim2_core sta_ext_auth_rx -> post_event). The tap's
 * copy carries every frame on the channel, so unlike mlme_core's rx_ext_auth
 * (which already runs behind the join FSM and checks only A3 and the alg) the
 * tap classifier must also match the transmitter and receiver: an SAE
 * Authentication frame FROM the joined BSSID (A2) TO us (A1), unprotected.
 * Anything else (data, a foreign TA, a non-SAE auth, a protected frame) is
 * left to the data core (op_rx_data) or dropped.
 */
enum wl_arm_mgmt_kind {
	WL_ARM_MGMT_NONE = 0,	/* not a management frame the STA consumes here */
	WL_ARM_MGMT_EXT_AUTH,	/* SAE Authentication (alg 3) from the AP to us */
	WL_ARM_MGMT_RX_MLME,	/* an Open Authentication
				 * (alg 0) or (Re)Association Response from the AP
				 * to us -- fed whole to wl_sta_mlme_rx_mgmt so
				 * the join FSM (and OWE's DH / the RSN check in
				 * the assoc response IEs) runs. SAE still goes to
				 * the -Dwl backend as WL_ARM_MGMT_EXT_AUTH. */
	WL_ARM_MGMT_BSS,	/* a Beacon or Probe
				 * Response of the BSSID given -- the BSS the join
				 * FSM selects while it scans. Whole frame, as
				 * RX_MLME. The caller passes the join target as
				 * `bssid` and ignores the kind when no scan runs. */
};

/*
 * Classify one captured MPDU.
 *
 * On WL_ARM_MGMT_EXT_AUTH (SAE), *peer_off is the offset of the peer (A2 = the
 * AP) in the MPDU, *body_off the offset of the Authentication frame body
 * (alg | seq | status | ...), and *body_len its length -- the three values
 * sim2_post_event / the -Dwl backend want for a WLC_E_AUTH record.
 *
 * On WL_ARM_MGMT_RX_MLME: *peer_off is still A2 (= 10), but *body_off
 * is 0 and *body_len is the whole MPDU length, because wl_sta_mlme_rx_mgmt wants
 * the complete 802.11 management frame (header + fixed fields + IEs), not just a
 * body slice -- it re-reads the header and keeps the assoc-response IEs itself.
 *
 * Any out pointer may be NULL. No crypto, no allocation.
 */
enum wl_arm_mgmt_kind wl_arm_mgmt_classify(const u8 *mpdu, u32 len,
					   const u8 *self, const u8 *bssid,
					   u32 *peer_off, u32 *body_off,
					   u32 *body_len);

/*
 * Duplicate detection for the AP's SAE
 * Authentication frames. The tap sees the AP's retransmissions after a lost
 * ACK, which a station's own receive path drops (IEEE 802.11 10.3.2.14: the
 * Retry bit and the Sequence Control of the frame received last). The
 * supplicant answers a repeated confirm with a failure, which ends the join.
 * Reset `s` (zero) at every join. Returns 1 for a duplicate.
 */
struct wl_arm_auth_seen {
	u16 seqctl;
	u8 valid;
};
int wl_arm_auth_dup(struct wl_arm_auth_seen *s, const u8 *mpdu, u32 len);

/*
 * Make our STA cfg software-crypto only: cfg->wsec |= AES | WSEC_SWFLAG, by a
 * direct field write (never the stock wlc_wsec, see above). Idempotent.
 * Returns 0 if the flag is set afterwards, -1 without the cfg accessors.
 */
int wl_arm_cfg_soft_crypto(struct wl_arm_prims *p);

/* Give the AP's SCB the hold bits (AUTHENTICATED only,
 * WL_ARM_SCB_HOLD_BITS), so the stock class-2 RX check does not Deauth the AP
 * (reason 7) on the first downlink frame; with the sta_monitor hold the
 * class-3 check is quiet too. And the permanent marker
 * (WL_ARM_SCB_OFF_PERMANENT), so no stock ageing path selects it while we are
 * associated. Caller holds WL_LOCK. */
void wl_arm_ap_scb_set_assoc(struct wl_arm_prims *p);

/* Take both bits away again when the association ends
 * (wlc_scb_clearstatebit), and forget the SCB. No-op without one.
 * The permanent marker is cleared first, as stock does before a free.
 * Then the SCB is freed (scb_free, the stock wlc_scbfree), so a late
 * frame from the AP finds no SCB on our cfg. Caller holds WL_LOCK and found
 * p->ap_scb again with wlc_scbfind under it. Returns 1 if the stock free
 * reported a free (it returns 0 for a marked SCB or one already
 * being freed), else 0. When the glue may not call wl.ko it
 * passes no SCB: the SCB then stays marked and AUTHENTICATED, as quiet as
 * while joined, and the cfg's own stock teardown frees it. */
int wl_arm_ap_scb_release(struct wl_arm_prims *p);

/*
 * Handle one downlink 802.11 data frame the RX tap captured (full MPDU incl.
 * the 24/26-byte header) with the module's keys. self/bssid are our MAC and
 * the joined BSSID; scratch is WL_ARM_MAX_FRAME bytes of caller storage. On
 * WL_ARM_RX_DELIVER, out[] holds the decapsulated 802.3 frame (dst/src/
 * ethertype + payload) and *out_len its length; the key's replay counter
 * for the frame's TID has then moved to its PN. An unprotected EAPOL frame
 * to us is delivered as it is.
 */
enum wl_arm_rx_result wl_arm_keys_rx_data(struct wl_arm_keys *ks,
					  const u8 *self, const u8 *bssid,
					  const u8 *mpdu, u32 mpdu_len,
					  u8 *scratch, u8 *out, u32 out_cap,
					  u32 *out_len);

/*
 * What the downlink's CCMP results looked like,
 * for the h2 readout. On a router every group frame from the AP failed
 * (ccmp_fail=17) while every unicast frame decrypted. This splits decrypted
 * protected frames, MIC failures and "no key" drops by A1 group bit and key
 * id, and keeps up to WL_ARM_FAIL_PER_KID MIC failures per key id (header
 * fields only, no payload), so a key-id 1 -> 2 rekey inside one run keeps
 * records of both ids.
 * snap: after a MIC failure the scratch still holds the CTR output under the
 * selected key (wl_ccmp_decrypt decrypts before it compares the MIC). 1 if it
 * begins with LLC/SNAP aa aa 03 00 00 00: the payload's keystream matched, so
 * the ciphertext reached the tap under this key and only the MIC input
 * differs (the MIC bytes, a length change such as a stripped MIC or a kept
 * FCS, or an authenticated header field). 0: the keystream did not match
 * (the payload was changed before the tap, e.g. decrypted under another key;
 * another key or nonce) or the payload is not LLC/SNAP (an A-MSDU; the QoS
 * A-MSDU bit is kept in the record's qos field). Only the verdict is kept,
 * never plaintext.
 */
#define WL_ARM_FAIL_PER_KID 2
#define WL_ARM_FAIL_RECS (4 * WL_ARM_FAIL_PER_KID)
struct wl_arm_fail_rec {
	u64 pn;
	u16 fc;
	u16 len;
	u16 seq;		/* sequence number (SC >> 4) */
	u8  kid;
	u8  grp;		/* A1 group bit */
	u8  qos;		/* the QoS control's low byte (TID, A-MSDU bit 7), 0 non-QoS */
	u8  snap;		/* 1: the CTR output begins with LLC/SNAP */
};

struct wl_arm_rx_diag {
	u32 ok_uc;		/* protected unicast decrypted */
	u32 ok_grp[4];		/* protected group decrypted, by key id */
	u32 fail_uc;		/* MIC failures, unicast */
	u32 fail_grp[4];	/* MIC failures, group, by key id */
	u32 snap_uc;		/* ... of which the CTR output had LLC/SNAP */
	u32 snap_grp[4];
	u32 nokey_uc;		/* protected, no key for the key id */
	u32 nokey_grp[4];
	u32 nrec;
	u8  nrec_kid[4];
	struct wl_arm_fail_rec rec[WL_ARM_FAIL_RECS];
};

/* Note one wl_arm_keys_rx_data result: mpdu/len as passed to it, scratch the
 * same scratch, read only after WL_ARM_RX_DROP_MIC. That result comes only
 * from the CCM compare in wl_ccmp_decrypt (its earlier checks repeat ones
 * rx_data has passed), so the scratch was written for this frame.
 * DELIVER, DROP_MIC and DROP_NOKEY of protected data are counted; other
 * results and unprotected frames are not. The counts run for the module's
 * load (one join per load in h2). */
void wl_arm_rx_diag_note(struct wl_arm_rx_diag *d, enum wl_arm_rx_result r,
			 const u8 *mpdu, u32 len, const u8 *scratch);

/*
 * Find the MPDU in a frame the wl.ko monitor netdev delivered.
 * The monitor/promisc
 * tap in wlc_recv (0x21a7a4) duplicates each matched frame and sends it, via
 * wlc_monitor.constprop.50 -> wl_monitor (0x174cb8) -> netif_rx, onto a
 * wl-created radiotap netdev (wl_set_monitor type 2/3, "radiotap<unit>").
 * A dev_add_pack ptype on that netdev is the module's RX hook.
 *
 * wl_monitor copies len-6 bytes from data+6 of a packet
 * that is PLCP(6) + MPDU + FCS(4) (wlc_recv computes the MPDU length as
 * len-10), so the frame ENDS WITH THE FCS, and radiotap FLAGS always carries
 * F_FCS (0x10); frames the MAC flagged FCSERR reach the tap too, with
 * F_BADFCS (0x40). With the FCS left on as the last 4 MIC
 * bytes, every frame would fail the CCMP MIC.
 *
 * This walks the it_present words (bit 31 = another word follows) to the
 * FLAGS byte: the only field before it is TSFT (bit 0, 8 bytes, 8-aligned
 * from the header start). Then it strips the FCS if F_FCS is set.
 * Returns 0 and sets *mpdu_off / *mpdu_len (the MPDU without the FCS) on
 * success; -1 if malformed (short, version != 0, it_len past the buffer,
 * FLAGS past it_len, DATAPAD, or nothing left after the FCS); -2 if F_BADFCS.
 *
 * radiotap carries no d11 RxStatus1 (DECATMPT/DECERR): wlc_monitor maps only
 * DECERR to rxsts pkterror 0x80 and wl_monitor drops that, and FLAGS 0x04
 * (WEP) is just the frame's Protected bit. So the tap cannot see a hardware
 * decrypt; the caller passes WL_ARM_RXS_UNKNOWN and the module keeps the
 * hardware out of it instead (WSEC_SWFLAG above).
 */
int wl_radiotap_mpdu(const u8 *buf, u32 len, u32 *mpdu_off, u32 *mpdu_len);

/*
 * Which data frames the uplink AP acknowledged,
 * and what follows from it. An AP that is heard but acknowledges nothing costs
 * the household's channel about 30 ms per frame (the fallback rates), so
 * after a second without one acknowledgement the data frames are held: one
 * goes out every quarter second with the full chain, the others are dropped,
 * and the first acknowledgement ends it. A link that gets one frame in five
 * through keeps its throughput; at one in ten about a tenth of it is lost
 * (arm_selftest.c). The limit on the frames inside the driver keeps what is
 * already queued there short. No hold before the first acknowledgement since
 * the bind: a radio that never reports one is no reason to stop.
 *
 * Times are a free-running counter (jiffies) and its rate per second. The
 * caller serialises all calls on one context.
 */
#define WL_ARM_ACK_INFLIGHT	32	/* data frames inside the stock driver */
#define WL_ARM_ACK_SUSPECT	4	/* this many in a row unacknowledged: */
#define WL_ARM_ACK_INFLIGHT_LOW	4	/* ... only so many at a time */
#define WL_ARM_ACK_HOLD_RUN	16	/* a hold needs this many in a row */

/* the status word of a stock packet callback (wlc_txs_alias_to_old_fmt,
 * 0x176ad0): 2 = acknowledged, bits 2-5 = why it was suppressed (0 = it was
 * sent; four bits on this core), bits 12-15 = the number of transmissions, of
 * the data frame and not of an RTS before it (16 would read as 0; the rate
 * chain ends at 7). A packet that is freed without having been sent reports 0
 * (osl_pktfree, 0x210bb8). */
#define WL_ARM_TXS_ACKED	0x0002
#define WL_ARM_TXS_SUPPR	0x003c
#define WL_ARM_TXS_COUNT	0xf000

struct wl_arm_ack {
	unsigned long first;	/* the run of unacknowledged frames began */
	unsigned long probe_at;	/* the last frame sent while holding */
	unsigned long done_at;	/* the last completion */
	u32 run;		/* unacknowledged frames in a row */
	u32 inflight;		/* sent and not completed */
	u32 old;		/* ... of them from before the last join */
	u32 hold;
	u32 c_ack, c_noack, c_other, c_hold;
};

enum wl_arm_ack_verdict { WL_ARM_ACK_SEND, WL_ARM_ACK_WAIT, WL_ARM_ACK_DROP };

/* a new join: the next AP starts without a history. The frames in flight stay
 * and complete first (one FIFO); their results say nothing about this AP. */
void wl_arm_ack_join(struct wl_arm_ack *a);
/* what to do with the next data frame */
enum wl_arm_ack_verdict wl_arm_ack_next(const struct wl_arm_ack *a,
					unsigned long now, unsigned long hz);
/* one frame goes to the driver with a callback */
void wl_arm_ack_sent(struct wl_arm_ack *a, unsigned long now);
/* one frame goes without a callback: it is the hold's frame all the same */
void wl_arm_ack_unseen(struct wl_arm_ack *a, unsigned long now);
/* the callbacks of every frame in flight were taken back */
void wl_arm_ack_forget(struct wl_arm_ack *a);
/* its callback; returns 1 when the hold begins, -1 when it ends, else 0 */
int wl_arm_ack_done(struct wl_arm_ack *a, u32 txs, unsigned long now,
		    unsigned long hz);
/* frames in flight and no completion for 5 s: callbacks were lost */
int wl_arm_ack_stuck(const struct wl_arm_ack *a, unsigned long now,
		     unsigned long hz);

#endif /* WL_STA_ARM_CORE_H */
