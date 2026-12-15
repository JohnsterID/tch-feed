/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sim_crypto.h - portable WPA2-PSK handshake crypto for kmod-wl-sta sim mode.
 *
 * The stock 4.1.52 kernel exports crypto_shash_* but NO block-cipher
 * alloc (no crypto_alloc_cipher / crypto_blkcipher alloc), so the sim WPA2
 * authenticator cannot lean on the kernel crypto API for AES. Like mlme_core.c
 * and sim_ap.c, this is therefore plain C with NO kernel and NO libc dependency
 * beyond memcpy/memset: SHA-1, HMAC-SHA-1, the IEEE 802.11 SHA-1 PRF, AES-128
 * (encrypt only) and the RFC 3394 AES key wrap/unwrap, which are all the 4-way
 * handshake needs (the post-handshake data path is looped back in plaintext
 * inside the module; see sim_ap.c). The same object links into the offline
 * unit tests (with RFC/IEEE known-answer
 * vectors) and into the module's sim=1 path.
 *
 * Nothing here is loaded on a router by default; sim=1 is radio-free and never
 * calls wl.ko. These primitives are standard and carry their own test vectors;
 * they are NOT a hardware or firmware claim.
 */
#ifndef WL_STA_SIM_CRYPTO_H
#define WL_STA_SIM_CRYPTO_H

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

/* SHA-1 */
#define WL_SHA1_DIGEST 20
struct wl_sha1 {
	u32 h[5];
	u64 len;		/* total message bytes */
	u8  blk[64];
	u32 blen;		/* bytes buffered in blk */
};
void wl_sha1_init(struct wl_sha1 *c);
void wl_sha1_update(struct wl_sha1 *c, const u8 *data, size_t len);
void wl_sha1_final(struct wl_sha1 *c, u8 out[WL_SHA1_DIGEST]);
void wl_sha1(const u8 *data, size_t len, u8 out[WL_SHA1_DIGEST]);

/* HMAC-SHA-1 (key any length) */
void wl_hmac_sha1(const u8 *key, size_t key_len,
		  const u8 *data, size_t data_len, u8 out[WL_SHA1_DIGEST]);
/* HMAC-SHA-1 over a vector of (data,len) chunks (for the PRF). */
void wl_hmac_sha1_vec(const u8 *key, size_t key_len,
		      size_t n, const u8 *const *chunks, const size_t *lens,
		      u8 out[WL_SHA1_DIGEST]);

/* IEEE 802.11 SHA-1 PRF: PRF-<bits>(key, label, data) -> out[bits/8]. */
void wl_sha1_prf(const u8 *key, size_t key_len,
		 const char *label, const u8 *data, size_t data_len,
		 u8 *out, size_t out_len);

/* PBKDF2-HMAC-SHA-1 -> the WPA PSK (passphrase + ssid, 4096 iters, 32 bytes). */
void wl_pbkdf2_sha1(const char *passphrase, const u8 *ssid, size_t ssid_len,
		    unsigned int iterations, u8 *out, size_t out_len);

/* AES-128 single-block encrypt (key schedule derived each call; the handshake
 * wraps at most a couple of blocks, so no persistent context is kept). */
void wl_aes128_encrypt_block(const u8 key[16], const u8 in[16], u8 out[16]);

/* RFC 3394 AES key wrap / unwrap with a 128-bit KEK.
 * n = number of 64-bit blocks of plaintext (key material). wrap writes
 * (n+1)*8 bytes; unwrap reads (n+1)*8 and writes n*8. unwrap returns 0 on a
 * valid IV (0xA6A6A6A6A6A6A6A6), -1 otherwise. */
int wl_aes_wrap(const u8 kek[16], size_t n, const u8 *plain, u8 *cipher);
int wl_aes_unwrap(const u8 kek[16], size_t n, const u8 *cipher, u8 *plain);

/* ---- WPA3-SAE / PMF primitives (sim mode) ---- */

/* SHA-256 */
#define WL_SHA256_DIGEST 32
struct wl_sha256 {
	u32 h[8];
	u64 len;
	u8  blk[64];
	u32 blen;
};
void wl_sha256_init(struct wl_sha256 *c);
void wl_sha256_update(struct wl_sha256 *c, const u8 *data, size_t len);
void wl_sha256_final(struct wl_sha256 *c, u8 out[WL_SHA256_DIGEST]);
void wl_sha256(const u8 *data, size_t len, u8 out[WL_SHA256_DIGEST]);

/* HMAC-SHA-256 (also HKDF-Extract: wl_hmac_sha256(salt, ikm)) */
void wl_hmac_sha256(const u8 *key, size_t key_len,
		    const u8 *data, size_t data_len, u8 out[WL_SHA256_DIGEST]);
void wl_hmac_sha256_vec(const u8 *key, size_t key_len,
			size_t n, const u8 *const *chunks, const size_t *lens,
			u8 out[WL_SHA256_DIGEST]);

/* IEEE 802.11 KDF-SHA-256, byte-exact with wpa_supplicant's sha256_prf_bits:
 * HMAC-SHA256(key, i(LE16) || label || data || out_bits(LE16)), i = 1.. */
void wl_sha256_prf_bits(const u8 *key, size_t key_len, const char *label,
			const u8 *data, size_t data_len, u8 *out,
			size_t out_bits);
void wl_sha256_prf(const u8 *key, size_t key_len, const char *label,
		   const u8 *data, size_t data_len, u8 *out, size_t out_len);

/* AES-128-CMAC (RFC 4493): the AKM-8 (SAE) EAPOL-Key MIC and BIP */
void wl_aes128_cmac(const u8 key[16], const u8 *data, size_t len, u8 mac[16]);
void wl_aes128_cmac_vec(const u8 key[16], size_t n, const u8 *const *chunks,
			const size_t *lens, u8 mac[16]);

/* CCMP-128 on a whole 802.11 MPDU (data or management; header length from
 * the FC). encrypt: out = header (Protected set) | CCMP header (PN, ExtIV,
 * key id) | ciphertext | MIC(8); out may equal frame (in place, needs
 * len + 16 bytes). Returns the new length, 0 on a short buffer.
 * decrypt: out = header (Protected cleared) | plaintext; returns 0 on a good
 * MIC, -1 otherwise (out then holds garbage); pn_out and keyid are filled if non-NULL. */
size_t wl_ccmp_encrypt(const u8 tk[16], const u8 *frame, size_t len,
		       u64 pn, int keyid, u8 *out, size_t outcap);
int wl_ccmp_decrypt(const u8 tk[16], const u8 *frame, size_t len, u8 *out,
		    size_t outcap, size_t *out_len, u64 *pn_out, int *keyid);

/* BIP-CMAC-128 for a group-addressed robust management frame (24-byte
 * header + body): protect appends the 18-byte MMIE (key id, IPN, 8-byte MIC);
 * verify checks the MMIE key id and MIC and returns the IPN (the caller does
 * the replay check). */
size_t wl_bip_protect(const u8 igtk[16], int keyid, u64 ipn, const u8 *frame,
		      size_t len, u8 *out, size_t outcap);
int wl_bip_verify(const u8 igtk[16], int keyid, const u8 *frame, size_t len,
		  u64 *ipn_out);

#endif /* WL_STA_SIM_CRYPTO_H */
