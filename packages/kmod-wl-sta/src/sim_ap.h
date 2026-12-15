/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sim_ap.h - a radio-free in-process fake AP for kmod-wl-sta "sim=1" mode.
 *
 * This is the other end of the MLME core (mlme_core.c): a portable, kernel-free
 * 802.11 AP state machine that answers Open auth and assoc, and - for a secured
 * BSS - relays EAPOL to a pluggable WPA2-PSK authenticator and loops data
 * frames back to the STA. It builds/parses the same byte-wise 802.11 frames as
 * mlme_core, so the pair can be driven end to end with no hardware and no radio.
 *
 * In the kernel glue (sim=1) the sim AP sits behind the same "ops" the real
 * glue uses: mlme_core transmits a frame -> the glue routes it to sim_ap_rx()
 * instead of wl.ko -> sim_ap emits its reply via a tx callback the glue feeds
 * straight back into mlme_core. sim mode NEVER calls wl.ko text and NEVER
 * touches the radio. The same object links into the offline
 * unit tests, native and under qemu-arm.
 *
 * The WPA2 4-way key derivation (PBKDF2/PRF/MIC) is NOT done here; it is handed
 * to a wl_sim_crypto vtable so the unit test can plug a scripted/host backend
 * and the kernel can plug the kernel crypto API. Without a crypto backend the
 * sim AP still runs the full Open path (association + data loopback), which is
 * what sim=1 exercises.
 */
#ifndef WL_STA_SIM_AP_H
#define WL_STA_SIM_AP_H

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

#include "sim_sae.h"

#define WL_SIM_ETH_ALEN 6
#define WL_SIM_PMK_LEN  32
#define WL_SIM_PTK_LEN  48	/* KCK(16)+KEK(16)+TK(16) for CCMP */
#define WL_SIM_GTK_LEN  16
#define WL_SIM_PW_MAX   64	/* SAE password (the sim_psk passphrase), NUL incl. */

/* Which AKMs the fake AP's BSS offers (wl_sim_ap_set_akm). */
enum wl_sim_akm {
	WL_SIM_AKM_PSK = 0,	/* WPA2-PSK (AKM 2), no PMF */
	WL_SIM_AKM_SAE = 1,	/* WPA3-Personal only: SAE (AKM 8), PMF required */
	WL_SIM_AKM_TRANS = 2,	/* transition: PSK + SAE, PMF capable (MFPC) */
	WL_SIM_AKM_PSK256 = 3,	/* WPA2-PSK-SHA256 (AKM 6), PMF required */
	WL_SIM_AKM_OWE = 4,	/* Enhanced Open (OWE, AKM 18), PMF
				 * required, DH group 19 */
	WL_SIM_AKM_EAP = 5,	/* WPA3-Enterprise only (AKM 1 and 5),
				 * PMF required; EAP via ops->eap_to_server */
};
#define WL_SIM_AKM_MAX WL_SIM_AKM_EAP

/* SAE exchange state of the AP side (hostapd's infrastructure order: the
 * AP answers a commit with its commit, and a valid confirm with its confirm) */
enum wl_sim_sae_state {
	WL_SIM_SAE_NOTHING = 0,
	WL_SIM_SAE_COMMITTED,
	WL_SIM_SAE_ACCEPTED,
};

enum wl_sim_state {
	WL_SIM_IDLE = 0,
	WL_SIM_AUTHED,		/* open auth done, waiting for assoc */
	WL_SIM_ASSOCED,		/* assoc done; open -> RUN, secured -> 4WAY */
	WL_SIM_4WAY,		/* EAPOL handshake in progress */
	WL_SIM_RUN,		/* data frames flow (open: plaintext loopback) */
};

/*
 * tx: the sim AP emits a built 802.11 frame "onto the air"; the glue/test feeds
 *     it straight into the STA's mlme_core RX.
 * eapol_tx: deliver an EAPOL payload (M1/M3) to the STA as a FromDS data frame.
 * now_ms/log as in mlme_core.
 */
struct wl_sim_ops {
	int  (*tx_mgmt)(void *ctx, const u8 *frame, size_t len);
	int  (*tx_data)(void *ctx, const u8 *frame, size_t len);
	u64  (*now_ms)(void *ctx);
	void (*log)(void *ctx, const char *msg);
	/* optional: n random bytes (SAE rand/mask). Without it a
	 * deterministic SHA-256 counter stream is used (tests). */
	void (*rng)(void *ctx, u8 *buf, size_t n);
	/* optional: an EAP-Response from the STA for the EAP server
	 * (an 802.1X authenticator in pass-through, as hostapd with a RADIUS
	 * server). The answer comes back through wl_sim_ap_eap_reply. Without
	 * it an 802.1X association is refused with EAP-Failure. */
	void (*eap_to_server)(void *ctx, const u8 *sta, const u8 *eap, size_t len);
};

/* Which EAPOL-Key reply the authenticator is waiting for. M2 and M4
 * are told apart by this expectation, not by the Secure bit: wpa_supplicant
 * sets Secure in M2 of a PTK rekey, which made M2 look like M4. */
enum wl_sim_await {
	WL_SIM_AW_NONE = 0,
	WL_SIM_AW_M2,		/* M1 sent */
	WL_SIM_AW_M4,		/* M3 sent */
	WL_SIM_AW_G2,		/* group-key message 1 sent */
	WL_SIM_AW_M3_HELD,	/* M2 verified, M3 withheld (sim_ctl hold_m3) */
	WL_SIM_AW_EAP,		/* 802.1X EAP exchange before the 4-way */
};

struct wl_sim_ap {
	struct wl_sim_ops ops;
	void *ctx;

	u8  bssid[WL_SIM_ETH_ALEN];
	u8  sta[WL_SIM_ETH_ALEN];	/* learnt from the STA's auth frame */
	u8  ssid[32];
	u8  ssid_len;
	u8  channel;
	int privacy;			/* secured BSS -> run the 4-way */

	enum wl_sim_state state;
	u16 txseq;
	u16 aid;

	/* WPA2-PSK authenticator state (privacy BSS only) */
	u8  pmk[WL_SIM_PMK_LEN];
	u8  anonce[32];
	u8  snonce[32];
	u8  ptk[WL_SIM_PTK_LEN];	/* derived on M2 */
	u8  gtk[WL_SIM_GTK_LEN];
	int ptk_valid;
	u64 replay;			/* EAPOL-Key replay counter (we increment) */
	u64 t_last_tx;			/* when M1/M3/G1 was last sent (retransmit) */
	unsigned retries;		/* M1/M3/G1 retransmissions so far */
	enum wl_sim_await await;	/* outstanding EAPOL-Key exchange */
	int rekeying;			/* the outstanding 4-way is a PTK rekey */
	u8  gtk_idx;			/* GTK key id (1 or 2; toggles per rekey) */
	u8  ptk_tmp[WL_SIM_PTK_LEN];	/* PTK derived from an M2 before its MIC checks */
	int hold_m3;			/* one-shot: withhold M3 after the next good M2 */
	int reflect;			/* IPv4 TCP/UDP reflector (see below) */

	/* frame build buffer: kept in the struct, not on the (kernel) stack */
	u8  txbuf[1600];
	u8  micbuf[512];		/* MIC verification copy (off the stack too) */

	/* ---- AKM / SAE / PMF ---- */
	int akm_mode;			/* enum wl_sim_akm, the BSS configuration */
	int sae_assoc;			/* the current association uses SAE (AKM 8) */
	int pmf;			/* the current association negotiated PMF */
	u8  kdv;			/* EAPOL-Key descriptor version: 2, 3 for AKM 6, 0 for AKM 8 */
	u16 last_status;		/* status of the last assoc response */
	char password[WL_SIM_PW_MAX];	/* SAE password (the PSK passphrase) */
	size_t pw_len;
	struct wl_sae sae;		/* SAE state (crypto in wl_sim_ap_sae_work) */
	u8  sae_pwe_for[WL_SIM_ETH_ALEN];	/* STA the PWE was derived for */
	enum wl_sim_sae_state sae_state;
	int sae_ok_sta;			/* SAE accepted for ap->sta: may associate */
	u8  sae_in[512];		/* the STA's SAE frame awaiting the work step */
	size_t sae_in_len;
	int sae_pending;
	u8  sae_out[256];		/* the AP's reply body, sent by the flush */
	size_t sae_out_len;
	int sae_result;			/* flush: 1 accepted, -1 failed, 0 none */
	u32 rng_ctr;			/* deterministic stream without ops->rng */
	u8  igtk[16];			/* BIP-CMAC-128 key (PMF) */
	u8  igtk_idx;			/* 4 or 5 */
	u64 ipn;			/* last IPN used */
	u64 mgmt_tx_pn;			/* CCMP PN of protected management TX */
	u64 mgmt_rx_pn;			/* replay window of protected management RX */
	u8  mgmtbuf[256];		/* protected-management scratch */
	unsigned c_sae_commit, c_sae_confirm, c_sae_ok, c_sae_fail;
	unsigned c_assoc_reject;	/* AKM / PMF policy rejections */
	unsigned c_deauth_prot, c_deauth_bip, c_deauth_spoof;
	unsigned c_rx_deauth, c_rx_deauth_drop;	/* STA deauth/disassoc: ok / dropped */

	/* ---- OWE and 802.1X ---- */
	int pmf_off;			/* knob: BSS without MFPC/MFPR (wl_sim_ap_set_pmf_off) */
	u8  rsnbuf[48];			/* the advertised RSN IE (mode + pmf_off) */
	size_t rsnlen;
	int owe_assoc;			/* the current association uses OWE */
	int owe_pending;		/* an OWE assoc req waits for the work step (in sae_in) */
	u16 owe_status;			/* work result: 0 or a status code */
	u16 owe_group;			/* group of the last DH element seen */
	int owe_reject77;		/* knob: refuse the next N OWE requests with 77 */
	int owe_nodh;			/* knob: accept without the DH element (STA must fail) */
	struct wl_owe owe;
	u8  m1_pmkid[16];		/* PMKID KDE for M1 (OWE, 802.1X) */
	int m1_pmkid_ok;
	int eap_assoc;			/* the current association uses 802.1X */
	int eap_akm;			/* 1 or 5 */
	u8  eap_id;			/* id of the AP's own EAP-Request/Identity */
	int eap_wait_sta;		/* a request is out, no response yet (retransmit) */
	u8  eap_last[1500];		/* last EAP request to the STA (retransmit) */
	size_t eap_last_len;
	unsigned c_owe_ok, c_owe_77, c_owe_fail;
	unsigned c_eap_req, c_eap_resp, c_eap_start, c_eap_ok, c_eap_fail;

	/* counters for the tests */
	unsigned c_rx_auth, c_rx_assoc, c_rx_eapol, c_rx_data;
	unsigned c_tx_auth, c_tx_assoc, c_tx_eapol, c_tx_data;
	unsigned c_loopback;
	unsigned c_m1, c_m2, c_m3, c_m4;	/* 4-way message counters */
	unsigned c_arp_reply, c_icmp_reply;	/* gateway responder */
	int      handshake_done;		/* M4 verified, keys installed */
	int      mic_fail;			/* a received EAPOL MIC failed */
	unsigned c_g1, c_g2;			/* group-key handshake messages */
	unsigned c_ptk_rekey, c_gtk_rekey;	/* completed rekeys */
	unsigned c_key_request;			/* EAPOL-Key requests from the STA */
	unsigned c_deauth_tx, c_disassoc_tx;	/* AP-initiated teardowns */
	unsigned c_give_up;			/* retransmit budget exhausted */
	unsigned c_m3_held;			/* M3s withheld by hold_m3 */
	unsigned c_reflect;			/* frames returned by the reflector */
};

/* ---- lifecycle ---- */
void wl_sim_ap_init(struct wl_sim_ap *ap, const struct wl_sim_ops *ops,
		    void *ctx, const u8 bssid[WL_SIM_ETH_ALEN],
		    const char *ssid, u8 channel, int privacy);

/* Set the WPA2 PSK for a privacy BSS (derives the PMK from passphrase+SSID).
 * Also seeds the ANonce and GTK (deterministic in sim, fixed values are
 * fine). Call after wl_sim_ap_init, before the association. */
void wl_sim_ap_set_psk(struct wl_sim_ap *ap, const char *passphrase);

/* Same, from an already-derived 32-byte PMK (no PBKDF2). The kernel glue
 * derives the PMK once at load, outside any lock, and uses this on each join
 * so no 4096-iteration PBKDF2 ever runs with interrupts disabled. */
void wl_sim_ap_set_pmk(struct wl_sim_ap *ap, const u8 pmk[WL_SIM_PMK_LEN]);

/* Emit one beacon for the STA's scan (via ops->tx_mgmt). */
int wl_sim_ap_beacon(struct wl_sim_ap *ap);

/* A management frame arrived from the STA (auth/assoc). Drives the AP FSM and
 * emits the matching response through ops. */
void wl_sim_ap_rx_mgmt(struct wl_sim_ap *ap, const u8 *frame, size_t len);

/* A data frame arrived from the STA. EAPOL -> the WPA2-PSK authenticator. In
 * RUN the AP acts as a minimal gateway: an ARP request is answered with the
 * BSSID as the MAC, an IPv4 ICMP echo request gets an echo reply (any target
 * IP), with reflect=1 IPv4 TCP/UDP unicast is reflected (wl_sim_ap_set_reflect),
 * other unicast frames are looped back FromDS, and other group-addressed
 * frames are dropped (so e.g. IPv6 DAD probes are not reflected). */
void wl_sim_ap_rx_data(struct wl_sim_ap *ap, const u8 *frame, size_t len);

/* Periodic: retransmit M1/M3/G1 (1 s, up to 10 tries) while an EAPOL-Key
 * exchange is outstanding, as hostapd does. The STA's supplicant may drop an
 * M1 that arrives before it has processed the association. When the budget
 * runs out during a rekey the AP deauthenticates the STA (reason 15/16, as
 * hostapd does); during the initial 4-way it just stops retransmitting. */
void wl_sim_ap_tick(struct wl_sim_ap *ap);

/* Start a PTK rekey (a new 4-way on the existing association: M1 with a fresh
 * ANonce). Data keeps flowing while it runs. Returns 0, or -1 unless the AP is
 * in RUN with no EAPOL-Key exchange outstanding. */
int wl_sim_ap_rekey_ptk(struct wl_sim_ap *ap);

/* Start a GTK rekey (group-key handshake: a new GTK under the other key id,
 * AES-wrapped in message 1, MIC-checked message 2). Same return as above. */
int wl_sim_ap_rekey_gtk(struct wl_sim_ap *ap);

/* Tear the association down from the AP side: send a Deauthentication
 * (disassoc=0) or Disassociation (disassoc=1) frame with `reason` to the STA
 * and return to IDLE. Returns -1 if no STA is associated or authenticated. */
int wl_sim_ap_deauth(struct wl_sim_ap *ap, u16 reason, int disassoc);

/* Test knob for a true mid-handshake freeze: hold=1 arms a one-shot hold, so
 * the next M2 that verifies derives the PTK but M3 is not sent (and not
 * retransmitted) until hold=0 releases it; the AP then sends M3 and the usual
 * retransmit/give-up rules apply. hold=0 with nothing held just disarms.
 * Returns 0, or -1 for hold=1 on an open BSS. */
int wl_sim_ap_hold_m3(struct wl_sim_ap *ap, int hold);

/* Test knob for the flow cache: with reflect=1, an IPv4 unicast
 * TCP or UDP frame from the STA (not a fragment) comes back FromDS from the
 * BSSID with the IPv4 addresses and the L4 ports swapped. Swapping operands
 * of a one's-complement sum leaves the IP, TCP and UDP checksums valid, so the
 * reply is a well-formed packet from the original destination: a UDP echo
 * server for every address behind the AP, and for TCP the original socket
 * sees its own segments come back (a simultaneous open, then an echo of its
 * own stream). Forwarded flows through wlsta0 then have a real return path
 * without a second host. reflect=0 (the init default) keeps the plain
 * loopback. Not persistent across wl_sim_ap_init. */
void wl_sim_ap_set_reflect(struct wl_sim_ap *ap, int on);

/* ---- WPA3-SAE and PMF ---- */

/* Offer PSK, SAE or both (enum wl_sim_akm) with `password` (the PSK
 * passphrase doubles as the SAE password). Call after wl_sim_ap_set_pmk;
 * not persistent across wl_sim_ap_init. Returns -1 for a bad mode/password. */
int wl_sim_ap_set_akm(struct wl_sim_ap *ap, int mode, const char *password);

/* The RSN IE the BSS advertises (beacon, GET_BSS_INFO and M3 must agree). */
const u8 *wl_sim_ap_rsn_ie(const struct wl_sim_ap *ap, size_t *len);

/* SAE Authentication frames are not processed inside wl_sim_ap_rx_mgmt: the
 * frame is stored and wl_sim_ap_sae_pending() turns true. The caller then runs
 * wl_sim_ap_sae_work() WITHOUT its FSM lock (P-256 scalar multiplications,
 * milliseconds on the A9; it touches only the SAE fields and calls only
 * ops->rng), and wl_sim_ap_sae_flush() under the lock, which sends the reply
 * and applies the state change. Same order as hostapd in an infrastructure
 * BSS: commit -> commit; confirm (valid) -> confirm + accepted. */
int  wl_sim_ap_sae_pending(const struct wl_sim_ap *ap);
void wl_sim_ap_sae_work(struct wl_sim_ap *ap);
void wl_sim_ap_sae_flush(struct wl_sim_ap *ap);

/* PMF test knobs (sim_ctl): a broadcast deauth (BIP-protected when PMF is on),
 * and a forged, unprotected unicast deauth that leaves the AP associated (a
 * PMF STA must ignore it). Return -1 when there is nothing to tear down. */
int wl_sim_ap_deauth_bcast(struct wl_sim_ap *ap, u16 reason);
int wl_sim_ap_deauth_spoof(struct wl_sim_ap *ap, u16 reason);

const char *wl_sim_ap_akm_name(int mode);

/* ---- OWE (RFC 8110) and WPA3-Enterprise ---- */

/* PMF off: the BSS advertises no MFPC/MFPR and never negotiates PMF (a
 * station that requires PMF must refuse it). Call after wl_sim_ap_set_akm. */
void wl_sim_ap_set_pmf_off(struct wl_sim_ap *ap, int off);

/* OWE: an Association Request with AKM 18 must carry an OWE Diffie-Hellman
 * Parameter element; group 19 is accepted, any other gets status 77 (finite
 * cyclic group not supported, as hostapd with owe_groups=19), and so do the
 * next reject77 requests (a knob for the STA's group retry). The P-256 work
 * is deferred like SAE: wl_sim_ap_sae_pending() turns true, sae_work() does
 * the ECDH and HKDF, sae_flush() sends the response (RSN IE with the PMKID,
 * then the AP's DH element unless nodh) and M1 (PMKID KDE). The 4-way uses
 * the AKM-defined descriptor (version 0): KDF-SHA-256 and an HMAC-SHA-256
 * MIC truncated to 128 bits (wpa_eapol_key_mic for OWE group 19). */
void wl_sim_ap_set_owe_knobs(struct wl_sim_ap *ap, int reject77, int nodh);

/* 802.1X: after a successful association the AP sends EAP-Request/Identity
 * (and again on EAPOL-Start); each EAP-Response goes to ops->eap_to_server.
 * The server's answer: kind 0 = a further request (Access-Challenge),
 * 1 = success (Access-Accept, msk = the 64-byte MSK; PMK = MSK[0..31], then
 * M1 with the PMKID KDE), 2 = failure (Access-Reject: EAP-Failure, then a
 * deauthentication with reason 23). eap may be empty. AKM 5 uses descriptor
 * version 3 (KDF-SHA-256, AES-CMAC), AKM 1 version 2. Returns -1 when no
 * EAP exchange is outstanding. */
int wl_sim_ap_eap_reply(struct wl_sim_ap *ap, int kind, const u8 *eap,
			size_t len, const u8 *msk, size_t msk_len);

/* "off", "armed" or "held" (for status output). */
const char *wl_sim_ap_hold_name(const struct wl_sim_ap *ap);

const char *wl_sim_ap_state_name(enum wl_sim_state s);

#endif /* WL_STA_SIM_AP_H */
