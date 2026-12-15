/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sim_sae.h - portable NIST P-256 arithmetic and the SAE (WPA3-Personal)
 * exchange for kmod-wl-sta sim mode.
 *
 * The sim=2 fake AP gains an SAE mode so the real wpa_supplicant 2.11 -Dwl
 * external-auth path can run WPA3-SAE against it with no radio. The kernel has
 * no ECC the module could borrow (the stock kernel exports neither an ECDH nor
 * a KPP interface to modules), so, like sim_crypto.c, this is plain C with no
 * kernel or libc dependency beyond memcpy/memset/memcmp.
 *
 * Scope: group 19 (P-256) only, hunting-and-pecking PWE (IEEE 802.11-2020
 * 12.4.4.2.2, as wpa_supplicant's sae_derive_pwe_ecc), commit and confirm
 * (12.4.5), keyseed / KCK / PMK / PMKID (12.4.5.4, as sae_derive_keys for a
 * non-H2E exchange). No H2E, no anti-clogging, no password identifiers.
 *
 * NOT CONSTANT TIME. The arithmetic and the PWE loop leak timing (the loop
 * stops at the first hit; wpa_supplicant runs at least 40 rounds with
 * blinding). That is fine for a radio-free simulator whose password is a
 * module parameter; it must never be used for a real authenticator.
 *
 * Known-answer check: IEEE 802.11-2020 Annex J.10 (the vector wpa_supplicant
 * carries in common_module_tests.c), plus P-256 point multiplications checked
 * against an independent implementation.
 */
#ifndef WL_STA_SIM_SAE_H
#define WL_STA_SIM_SAE_H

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
typedef int64_t  s64;
#endif

#define WL_SAE_GROUP		19
#define WL_SAE_PRIME_LEN	32
#define WL_SAE_COMMIT_LEN	(2 + 32 + 64)	/* group + scalar + element */
#define WL_SAE_CONFIRM_LEN	(2 + 32)	/* send-confirm + confirm */

/* ---- P-256 (exposed for the tests) ---- */
/* Affine point as 64 bytes x || y, big-endian. Returns 0 if on the curve. */
int wl_p256_point_valid(const u8 pt[64]);
/* out = k * in (k 32 bytes big-endian, in affine). Returns 0, or -1 if in is
 * not on the curve or the result is the point at infinity. */
int wl_p256_mul(const u8 k[32], const u8 in[64], u8 out[64]);
/* out = a + b (affine). Returns 0, or -1 for the point at infinity. */
int wl_p256_add(const u8 a[64], const u8 b[64], u8 out[64]);
/* The generator, for tests. */
void wl_p256_generator(u8 out[64]);

/* ---- SAE ---- */
struct wl_sae {
	u8  pwe[64];			/* password element (affine) */
	int pwe_ok;
	u8  rand[32];			/* private, mod r */
	u8  own_scalar[32];		/* (rand + mask) mod r */
	u8  own_element[64];		/* -(mask * PWE) */
	u8  peer_scalar[32];
	u8  peer_element[64];
	u8  kck[32];
	u8  pmk[32];
	u8  pmkid[16];
	int keys_ok;
	u16 send_confirm;		/* own Send-Confirm counter */
};

/* PWE by hunting-and-pecking for addresses a1/a2 (order does not matter: the
 * pwd-seed key is max || min, as in the standard). Returns the counter that
 * found it (1..), or -1. */
int wl_sae_derive_pwe(struct wl_sae *s, const u8 *password, size_t pw_len,
		      const u8 a1[6], const u8 a2[6]);

/* Commit values from rand and mask (32 bytes each, big-endian; both are
 * reduced mod r). Returns 0, or -1 if the scalar is not in (1, r). */
int wl_sae_commit(struct wl_sae *s, const u8 rand[32], const u8 mask[32]);

/* Write group(LE16) | scalar | element (WL_SAE_COMMIT_LEN bytes). */
void wl_sae_write_commit(const struct wl_sae *s, u8 *out);

/* Parse and process the peer's commit body (group | scalar | element ...):
 * group 19, 1 < scalar < r, element on the curve and not a reflection of our
 * own commit; then K = rand * (peer_scalar * PWE + PEER-ELEMENT), keyseed,
 * KCK, PMK, PMKID. Returns 0, or a negative reason:
 * -1 short, -2 group, -3 scalar range, -4 element, -5 reflection, -6 K = O. */
int wl_sae_process_commit(struct wl_sae *s, const u8 *body, size_t len);

/* confirm = HMAC-SHA256(KCK, sc | own scalar | own element | peer scalar |
 * peer element); write_confirm writes sc(LE16) | confirm. */
void wl_sae_confirm(const struct wl_sae *s, u16 sc, u8 out[32]);
void wl_sae_write_confirm(const struct wl_sae *s, u8 *out);
/* Check the peer's confirm body (sc(LE16) | confirm). Returns 0 if valid. */
int wl_sae_check_confirm(const struct wl_sae *s, const u8 *body, size_t len);

/* ---- OWE (Opportunistic Wireless Encryption, RFC 8110, AKM 18)
 * group 19 only, on the same P-256 code. The public keys in the Diffie-
 * Hellman Parameter element (Element ID 255, extension 32) are the x
 * coordinate only (RFC 8110 4.3, as hostapd's crypto_ecdh_get_pubkey with
 * inc_y = 0); z is the x coordinate of the shared point. Same caveat as SAE:
 * not constant time, sim AP only. */
#define WL_OWE_GROUP		19
#define WL_OWE_PUB_LEN		32

struct wl_owe {
	u8  priv[32];			/* own private key, 1 < priv < r */
	u8  own_pub[WL_OWE_PUB_LEN];	/* x(priv * G) */
	u8  peer_pub[WL_OWE_PUB_LEN];
	u8  pmk[32];
	u8  pmkid[16];
	int ok;
};

/* The affine point (x | y) with this x coordinate, either y (ECDH uses only
 * x of the product). Returns 0, or -1 if x >= p or x is not on the curve. */
int wl_p256_from_x(const u8 x[32], u8 out[64]);

/* One side of the OWE exchange: priv = rand mod r (refused unless > 1), own
 * public key, z = x(priv * peer), and with C = the STA's key, A = the AP's
 * (ap = 1: we are the AP, so C = peer; ap = 0: C = own):
 *   prk   = HMAC-SHA-256(C | A | group(LE16), z)      (HKDF-Extract)
 *   PMK   = HMAC-SHA-256(prk, "OWE Key Generation" | 0x01)  (HKDF-Expand, 32)
 *   PMKID = Truncate-128(SHA-256(C | A))
 * as hostapd owe_process_assoc_req and wpa_supplicant owe_process_assoc_resp.
 * Returns 0, or -1 short/bad peer key, -2 bad rand, -3 z = O. */
int wl_owe_derive(struct wl_owe *o, const u8 rand[32], const u8 *peer_pub,
		  size_t peer_len, int ap);

#endif /* WL_STA_SIM_SAE_H */
