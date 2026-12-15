// SPDX-License-Identifier: GPL-2.0
/*
 * sim_crypto.c - portable WPA2-PSK handshake crypto. See sim_crypto.h.
 *
 * Plain C, no kernel/libc dependency beyond memcpy/memset. Byte-wise so it is
 * endian/arch clean (checked on the host and on ARM
 * against RFC/IEEE known-answer vectors). Not performance-tuned: the 4-way
 * handshake runs these a handful of times, not on the data path.
 */
#include "sim_crypto.h"

/* ===== SHA-1 ===== */
static u32 rol32(u32 v, unsigned s) { return (v << s) | (v >> (32 - s)); }

static void sha1_block(struct wl_sha1 *c, const u8 *p)
{
	u32 w[80], a, b, cc, d, e, f, k, t;
	int i;

	for (i = 0; i < 16; i++)
		w[i] = ((u32)p[i * 4] << 24) | ((u32)p[i * 4 + 1] << 16) |
		       ((u32)p[i * 4 + 2] << 8) | (u32)p[i * 4 + 3];
	for (i = 16; i < 80; i++)
		w[i] = rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);

	a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3]; e = c->h[4];
	for (i = 0; i < 80; i++) {
		if (i < 20)      { f = (b & cc) | (~b & d);            k = 0x5a827999; }
		else if (i < 40) { f = b ^ cc ^ d;                     k = 0x6ed9eba1; }
		else if (i < 60) { f = (b & cc) | (b & d) | (cc & d);  k = 0x8f1bbcdc; }
		else             { f = b ^ cc ^ d;                     k = 0xca62c1d6; }
		t = rol32(a, 5) + f + e + k + w[i];
		e = d; d = cc; cc = rol32(b, 30); b = a; a = t;
	}
	c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d; c->h[4] += e;
}

void wl_sha1_init(struct wl_sha1 *c)
{
	c->h[0] = 0x67452301; c->h[1] = 0xefcdab89; c->h[2] = 0x98badcfe;
	c->h[3] = 0x10325476; c->h[4] = 0xc3d2e1f0;
	c->len = 0; c->blen = 0;
}

void wl_sha1_update(struct wl_sha1 *c, const u8 *data, size_t len)
{
	c->len += len;
	while (len) {
		u32 n = 64 - c->blen;

		if (n > len)
			n = (u32)len;
		memcpy(c->blk + c->blen, data, n);
		c->blen += n; data += n; len -= n;
		if (c->blen == 64) {
			sha1_block(c, c->blk);
			c->blen = 0;
		}
	}
}

void wl_sha1_final(struct wl_sha1 *c, u8 out[WL_SHA1_DIGEST])
{
	u64 bits = c->len * 8;
	u8 pad = 0x80;
	int i;

	wl_sha1_update(c, &pad, 1);
	pad = 0x00;
	while (c->blen != 56)
		wl_sha1_update(c, &pad, 1);
	for (i = 7; i >= 0; i--) {
		u8 b = (u8)(bits >> (i * 8));
		wl_sha1_update(c, &b, 1);
	}
	for (i = 0; i < 5; i++) {
		out[i * 4]     = (u8)(c->h[i] >> 24);
		out[i * 4 + 1] = (u8)(c->h[i] >> 16);
		out[i * 4 + 2] = (u8)(c->h[i] >> 8);
		out[i * 4 + 3] = (u8)c->h[i];
	}
}

void wl_sha1(const u8 *data, size_t len, u8 out[WL_SHA1_DIGEST])
{
	struct wl_sha1 c;

	wl_sha1_init(&c);
	wl_sha1_update(&c, data, len);
	wl_sha1_final(&c, out);
}

/* ===== HMAC-SHA-1 ===== */
void wl_hmac_sha1_vec(const u8 *key, size_t key_len,
		      size_t n, const u8 *const *chunks, const size_t *lens,
		      u8 out[WL_SHA1_DIGEST])
{
	u8 k[64], ipad[64], opad[64], inner[WL_SHA1_DIGEST];
	struct wl_sha1 c;
	size_t i;

	memset(k, 0, sizeof(k));
	if (key_len > 64) {
		wl_sha1(key, key_len, k);		/* K = H(K) */
	} else {
		memcpy(k, key, key_len);
	}
	for (i = 0; i < 64; i++) {
		ipad[i] = k[i] ^ 0x36;
		opad[i] = k[i] ^ 0x5c;
	}
	wl_sha1_init(&c);
	wl_sha1_update(&c, ipad, 64);
	for (i = 0; i < n; i++)
		wl_sha1_update(&c, chunks[i], lens[i]);
	wl_sha1_final(&c, inner);

	wl_sha1_init(&c);
	wl_sha1_update(&c, opad, 64);
	wl_sha1_update(&c, inner, WL_SHA1_DIGEST);
	wl_sha1_final(&c, out);
}

void wl_hmac_sha1(const u8 *key, size_t key_len,
		  const u8 *data, size_t data_len, u8 out[WL_SHA1_DIGEST])
{
	const u8 *chunks[1] = { data };
	size_t lens[1] = { data_len };

	wl_hmac_sha1_vec(key, key_len, 1, chunks, lens, out);
}

/* ===== IEEE 802.11 SHA-1 PRF =====
 * For i = 0..: HMAC-SHA1(key, label || 0x00 || data || i), concatenated. */
void wl_sha1_prf(const u8 *key, size_t key_len,
		 const char *label, const u8 *data, size_t data_len,
		 u8 *out, size_t out_len)
{
	u8 counter = 0;
	size_t label_len = 0;
	u8 zero = 0x00;
	size_t pos = 0;

	while (label[label_len])
		label_len++;
	while (pos < out_len) {
		const u8 *chunks[4];
		size_t lens[4];
		u8 digest[WL_SHA1_DIGEST];
		size_t n;

		chunks[0] = (const u8 *)label; lens[0] = label_len;
		chunks[1] = &zero;             lens[1] = 1;
		chunks[2] = data;              lens[2] = data_len;
		chunks[3] = &counter;          lens[3] = 1;
		wl_hmac_sha1_vec(key, key_len, 4, chunks, lens, digest);

		n = out_len - pos;
		if (n > WL_SHA1_DIGEST)
			n = WL_SHA1_DIGEST;
		memcpy(out + pos, digest, n);
		pos += n;
		counter++;
	}
}

/* ===== PBKDF2-HMAC-SHA-1 (WPA PSK) ===== */
void wl_pbkdf2_sha1(const char *passphrase, const u8 *ssid, size_t ssid_len,
		    unsigned int iterations, u8 *out, size_t out_len)
{
	size_t pass_len = 0;
	u32 block = 1;
	size_t pos = 0;

	while (passphrase[pass_len])
		pass_len++;
	while (pos < out_len) {
		u8 u[WL_SHA1_DIGEST], t[WL_SHA1_DIGEST], be[4];
		const u8 *chunks[2];
		size_t lens[2];
		unsigned int it;
		size_t n;
		int j;

		be[0] = (u8)(block >> 24); be[1] = (u8)(block >> 16);
		be[2] = (u8)(block >> 8);  be[3] = (u8)block;
		chunks[0] = ssid; lens[0] = ssid_len;
		chunks[1] = be;   lens[1] = 4;
		wl_hmac_sha1_vec((const u8 *)passphrase, pass_len, 2, chunks, lens, u);
		memcpy(t, u, WL_SHA1_DIGEST);
		for (it = 1; it < iterations; it++) {
			wl_hmac_sha1((const u8 *)passphrase, pass_len,
				     u, WL_SHA1_DIGEST, u);
			for (j = 0; j < WL_SHA1_DIGEST; j++)
				t[j] ^= u[j];
		}
		n = out_len - pos;
		if (n > WL_SHA1_DIGEST)
			n = WL_SHA1_DIGEST;
		memcpy(out + pos, t, n);
		pos += n;
		block++;
	}
}

/* ===== AES-128 (encrypt only; FIPS-197) ===== */
static const u8 AES_SBOX[256] = {
0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16 };

static u8 xtime(u8 x) { return (u8)((x << 1) ^ ((x & 0x80) ? 0x1b : 0)); }

void wl_aes128_encrypt_block(const u8 key[16], const u8 in[16], u8 out[16])
{
	u8 rk[176];	/* 11 round keys */
	u8 st[16];
	static const u8 rcon[10] = {0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36};
	int r, i, c;

	memcpy(rk, key, 16);
	for (i = 4; i < 44; i++) {
		u8 t[4];

		memcpy(t, rk + (i - 1) * 4, 4);
		if (i % 4 == 0) {
			u8 tmp = t[0];

			t[0] = (u8)(AES_SBOX[t[1]] ^ rcon[i / 4 - 1]);
			t[1] = AES_SBOX[t[2]];
			t[2] = AES_SBOX[t[3]];
			t[3] = AES_SBOX[tmp];
		}
		for (c = 0; c < 4; c++)
			rk[i * 4 + c] = (u8)(rk[(i - 4) * 4 + c] ^ t[c]);
	}

	for (i = 0; i < 16; i++)
		st[i] = (u8)(in[i] ^ rk[i]);

	for (r = 1; r <= 10; r++) {
		u8 tmp[16];

		for (i = 0; i < 16; i++)		/* SubBytes */
			st[i] = AES_SBOX[st[i]];
		/* ShiftRows (state is column-major: byte index = col*4 + row) */
		memcpy(tmp, st, 16);
		for (c = 0; c < 4; c++)
			for (i = 0; i < 4; i++)
				st[c * 4 + i] = tmp[((c + i) % 4) * 4 + i];
		if (r != 10) {				/* MixColumns */
			for (c = 0; c < 4; c++) {
				u8 *col = st + c * 4;
				u8 a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];

				col[0] = (u8)(xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3);
				col[1] = (u8)(a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3);
				col[2] = (u8)(a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3));
				col[3] = (u8)((xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3));
			}
		}
		for (i = 0; i < 16; i++)		/* AddRoundKey */
			st[i] ^= rk[r * 16 + i];
	}
	memcpy(out, st, 16);
}

/* ===== AES-128 decrypt (needed only for key unwrap in the test supplicant) ===== */
static u8 aes_inv_sbox(u8 x)
{
	int i;

	for (i = 0; i < 256; i++)
		if (AES_SBOX[i] == x)
			return (u8)i;
	return 0;
}

static u8 gmul(u8 a, u8 b)
{
	u8 p = 0;
	int i;

	for (i = 0; i < 8; i++) {
		if (b & 1)
			p ^= a;
		a = xtime(a);
		b >>= 1;
	}
	return p;
}

static void aes128_decrypt_block(const u8 key[16], const u8 in[16], u8 out[16])
{
	u8 rk[176], st[16];
	static const u8 rcon[10] = {0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36};
	int r, i, c;

	memcpy(rk, key, 16);
	for (i = 4; i < 44; i++) {
		u8 t[4];

		memcpy(t, rk + (i - 1) * 4, 4);
		if (i % 4 == 0) {
			u8 tmp = t[0];

			t[0] = (u8)(AES_SBOX[t[1]] ^ rcon[i / 4 - 1]);
			t[1] = AES_SBOX[t[2]];
			t[2] = AES_SBOX[t[3]];
			t[3] = AES_SBOX[tmp];
		}
		for (c = 0; c < 4; c++)
			rk[i * 4 + c] = (u8)(rk[(i - 4) * 4 + c] ^ t[c]);
	}

	for (i = 0; i < 16; i++)
		st[i] = (u8)(in[i] ^ rk[10 * 16 + i]);

	for (r = 9; r >= 0; r--) {
		u8 tmp[16];

		/* InvShiftRows */
		memcpy(tmp, st, 16);
		for (c = 0; c < 4; c++)
			for (i = 0; i < 4; i++)
				st[c * 4 + i] = tmp[((c - i + 4) % 4) * 4 + i];
		for (i = 0; i < 16; i++)		/* InvSubBytes */
			st[i] = aes_inv_sbox(st[i]);
		for (i = 0; i < 16; i++)		/* AddRoundKey */
			st[i] ^= rk[r * 16 + i];
		if (r != 0) {				/* InvMixColumns */
			for (c = 0; c < 4; c++) {
				u8 *col = st + c * 4;
				u8 a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];

				col[0] = (u8)(gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9));
				col[1] = (u8)(gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13));
				col[2] = (u8)(gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11));
				col[3] = (u8)(gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14));
			}
		}
	}
	memcpy(out, st, 16);
}

/* ===== RFC 3394 AES key wrap / unwrap ===== */
static void put_be64(u8 *p, u64 v)
{
	int i;

	for (i = 0; i < 8; i++)
		p[i] = (u8)(v >> (56 - i * 8));
}

int wl_aes_wrap(const u8 kek[16], size_t n, const u8 *plain, u8 *cipher)
{
	u8 a[8], b[16];
	size_t i, j, t;

	if (n < 1)
		return -1;
	memset(a, 0xa6, 8);
	for (i = 0; i < n; i++)
		memcpy(cipher + 8 + i * 8, plain + i * 8, 8);
	for (j = 0; j < 6; j++) {
		for (i = 1; i <= n; i++) {
			memcpy(b, a, 8);
			memcpy(b + 8, cipher + i * 8, 8);
			wl_aes128_encrypt_block(kek, b, b);
			t = n * j + i;
			memcpy(a, b, 8);
			a[7] ^= (u8)(t);
			a[6] ^= (u8)(t >> 8);
			a[5] ^= (u8)(t >> 16);
			memcpy(cipher + i * 8, b + 8, 8);
		}
	}
	memcpy(cipher, a, 8);
	return 0;
}

int wl_aes_unwrap(const u8 kek[16], size_t n, const u8 *cipher, u8 *plain)
{
	u8 a[8], b[16];
	size_t i, j, t;
	int k;

	if (n < 1)
		return -1;
	memcpy(a, cipher, 8);
	for (i = 0; i < n; i++)
		memcpy(plain + i * 8, cipher + 8 + i * 8, 8);
	for (j = 0; j < 6; j++) {
		for (i = n; i >= 1; i--) {
			t = n * (5 - j) + i;
			memcpy(b, a, 8);
			b[7] ^= (u8)(t);
			b[6] ^= (u8)(t >> 8);
			b[5] ^= (u8)(t >> 16);
			memcpy(b + 8, plain + (i - 1) * 8, 8);
			aes128_decrypt_block(kek, b, b);
			memcpy(a, b, 8);
			memcpy(plain + (i - 1) * 8, b + 8, 8);
		}
	}
	for (k = 0; k < 8; k++)
		if (a[k] != 0xa6)
			return -1;
	(void)put_be64;
	return 0;
}

/* =====================================================================
 * For WPA3-SAE / PMF in sim mode: SHA-256, HMAC-SHA-256, the IEEE
 * 802.11 KDF (sha256_prf_bits), AES-128-CMAC, CCMP-128 on an MPDU and
 * BIP-CMAC-128. Same rules as above: plain C, byte-wise, no tables beyond
 * the AES S-box, not tuned (a handshake and a few management frames).
 * ===================================================================== */

/* ===== SHA-256 (FIPS 180-4) ===== */
static const u32 SHA256_K[64] = {
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2 };

static u32 ror32(u32 v, unsigned s) { return (v >> s) | (v << (32 - s)); }

static void sha256_block(struct wl_sha256 *c, const u8 *p)
{
	u32 w[64], a, b, cc, d, e, f, g, h, t1, t2;
	int i;

	for (i = 0; i < 16; i++)
		w[i] = ((u32)p[i * 4] << 24) | ((u32)p[i * 4 + 1] << 16) |
		       ((u32)p[i * 4 + 2] << 8) | (u32)p[i * 4 + 3];
	for (i = 16; i < 64; i++) {
		u32 s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
		u32 s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);

		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}
	a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3];
	e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
	for (i = 0; i < 64; i++) {
		t1 = h + (ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25)) +
		     ((e & f) ^ (~e & g)) + SHA256_K[i] + w[i];
		t2 = (ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22)) +
		     ((a & b) ^ (a & cc) ^ (b & cc));
		h = g; g = f; f = e; e = d + t1;
		d = cc; cc = b; b = a; a = t1 + t2;
	}
	c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
	c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}

void wl_sha256_init(struct wl_sha256 *c)
{
	static const u32 iv[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
				   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };

	memcpy(c->h, iv, sizeof(iv));
	c->len = 0; c->blen = 0;
}

void wl_sha256_update(struct wl_sha256 *c, const u8 *data, size_t len)
{
	c->len += len;
	while (len) {
		u32 n = 64 - c->blen;

		if (n > len)
			n = (u32)len;
		memcpy(c->blk + c->blen, data, n);
		c->blen += n; data += n; len -= n;
		if (c->blen == 64) {
			sha256_block(c, c->blk);
			c->blen = 0;
		}
	}
}

void wl_sha256_final(struct wl_sha256 *c, u8 out[WL_SHA256_DIGEST])
{
	u64 bits = c->len * 8;
	u8 pad = 0x80, z = 0, lb[8];
	int i;

	wl_sha256_update(c, &pad, 1);
	while (c->blen != 56)
		wl_sha256_update(c, &z, 1);
	for (i = 0; i < 8; i++)
		lb[i] = (u8)(bits >> (56 - i * 8));
	wl_sha256_update(c, lb, 8);
	for (i = 0; i < 8; i++) {
		out[i * 4]     = (u8)(c->h[i] >> 24);
		out[i * 4 + 1] = (u8)(c->h[i] >> 16);
		out[i * 4 + 2] = (u8)(c->h[i] >> 8);
		out[i * 4 + 3] = (u8)c->h[i];
	}
}

void wl_sha256(const u8 *data, size_t len, u8 out[WL_SHA256_DIGEST])
{
	struct wl_sha256 c;

	wl_sha256_init(&c);
	wl_sha256_update(&c, data, len);
	wl_sha256_final(&c, out);
}

/* ===== HMAC-SHA-256 ===== */
void wl_hmac_sha256_vec(const u8 *key, size_t key_len,
			size_t n, const u8 *const *chunks, const size_t *lens,
			u8 out[WL_SHA256_DIGEST])
{
	u8 k[64], pad[64], inner[WL_SHA256_DIGEST];
	struct wl_sha256 c;
	size_t i;

	memset(k, 0, sizeof(k));
	if (key_len > 64)
		wl_sha256(key, key_len, k);
	else if (key_len)
		memcpy(k, key, key_len);
	for (i = 0; i < 64; i++)
		pad[i] = k[i] ^ 0x36;
	wl_sha256_init(&c);
	wl_sha256_update(&c, pad, 64);
	for (i = 0; i < n; i++)
		if (lens[i])
			wl_sha256_update(&c, chunks[i], lens[i]);
	wl_sha256_final(&c, inner);
	for (i = 0; i < 64; i++)
		pad[i] = k[i] ^ 0x5c;
	wl_sha256_init(&c);
	wl_sha256_update(&c, pad, 64);
	wl_sha256_update(&c, inner, WL_SHA256_DIGEST);
	wl_sha256_final(&c, out);
}

void wl_hmac_sha256(const u8 *key, size_t key_len,
		    const u8 *data, size_t data_len, u8 out[WL_SHA256_DIGEST])
{
	const u8 *chunks[1] = { data };
	size_t lens[1] = { data_len };

	wl_hmac_sha256_vec(key, key_len, 1, chunks, lens, out);
}

/* ===== IEEE 802.11 KDF-SHA-256 (wpa_supplicant sha256_prf_bits) =====
 * For i = 1..: HMAC-SHA256(key, i(LE16) || label || data || bits(LE16)). */
void wl_sha256_prf_bits(const u8 *key, size_t key_len, const char *label,
			const u8 *data, size_t data_len, u8 *out,
			size_t out_bits)
{
	size_t out_len = (out_bits + 7) / 8, pos = 0, label_len = 0;
	u16 counter = 1;
	u8 ctr[2], lenb[2], digest[WL_SHA256_DIGEST];

	while (label[label_len])
		label_len++;
	lenb[0] = (u8)out_bits; lenb[1] = (u8)(out_bits >> 8);
	while (pos < out_len) {
		const u8 *chunks[4];
		size_t lens[4], n;

		ctr[0] = (u8)counter; ctr[1] = (u8)(counter >> 8);
		chunks[0] = ctr;               lens[0] = 2;
		chunks[1] = (const u8 *)label; lens[1] = label_len;
		chunks[2] = data;              lens[2] = data_len;
		chunks[3] = lenb;              lens[3] = 2;
		wl_hmac_sha256_vec(key, key_len, 4, chunks, lens, digest);
		n = out_len - pos;
		if (n > WL_SHA256_DIGEST)
			n = WL_SHA256_DIGEST;
		memcpy(out + pos, digest, n);
		pos += n;
		counter++;
	}
	if (out_bits % 8)
		out[out_len - 1] &= (u8)(0xff << (8 - out_bits % 8));
	memset(digest, 0, sizeof(digest));
}

void wl_sha256_prf(const u8 *key, size_t key_len, const char *label,
		   const u8 *data, size_t data_len, u8 *out, size_t out_len)
{
	wl_sha256_prf_bits(key, key_len, label, data, data_len, out, out_len * 8);
}

/* ===== AES-128-CMAC (RFC 4493 / NIST SP 800-38B) ===== */
static void cmac_dbl(u8 *b)
{
	u8 carry = b[0] & 0x80;
	int i;

	for (i = 0; i < 15; i++)
		b[i] = (u8)((b[i] << 1) | (b[i + 1] >> 7));
	b[15] = (u8)((b[15] << 1) ^ (carry ? 0x87 : 0));
}

void wl_aes128_cmac_vec(const u8 key[16], size_t n, const u8 *const *chunks,
			const size_t *lens, u8 mac[16])
{
	u8 x[16], blk[16], k1[16];
	size_t total = 0, done = 0, c, off, fill = 0;

	for (c = 0; c < n; c++)
		total += lens[c];
	memset(x, 0, 16);
	wl_aes128_encrypt_block(key, x, k1);		/* L = E(0) */
	cmac_dbl(k1);					/* K1 */
	/* stream the chunks into 16-byte blocks; the last block is special */
	for (c = 0; c < n; c++) {
		for (off = 0; off < lens[c]; off++) {
			blk[fill++] = chunks[c][off];
			done++;
			if (fill == 16 && done < total) {
				int i;

				for (i = 0; i < 16; i++)
					x[i] ^= blk[i];
				wl_aes128_encrypt_block(key, x, x);
				fill = 0;
			}
		}
	}
	if (total && fill == 16) {
		int i;

		for (i = 0; i < 16; i++)
			x[i] ^= blk[i] ^ k1[i];
	} else {
		int i;

		cmac_dbl(k1);				/* K2 */
		blk[fill++] = 0x80;
		while (fill < 16)
			blk[fill++] = 0;
		for (i = 0; i < 16; i++)
			x[i] ^= blk[i] ^ k1[i];
	}
	wl_aes128_encrypt_block(key, x, mac);
	memset(k1, 0, sizeof(k1));
}

void wl_aes128_cmac(const u8 key[16], const u8 *data, size_t len, u8 mac[16])
{
	const u8 *chunks[1] = { data };
	size_t lens[1] = { len };

	wl_aes128_cmac_vec(key, 1, chunks, lens, mac);
}

/* ===== CCMP-128 on an 802.11 MPDU (IEEE 802.11-2012 11.4.3) =====
 * AAD and nonce as mac80211 builds them: FC with Retry/PwrMgt/MoreData
 * cleared (and the subtype bits 4-6 for data frames), Protected set; A1-A3;
 * SC with only the fragment number; A4 for 4-address frames; QC (TID only)
 * for QoS data. Nonce: flags (TID, 0x10 = management) | A2 | PN5..PN0. */
static size_t ccmp_hdrlen(const u8 *f)
{
	size_t h = 24;

	if ((f[0] & 0x0c) == 0x08) {			/* data */
		if ((f[1] & 0x03) == 0x03)
			h += 6;				/* A4 */
		if (f[0] & 0x80)
			h += 2;				/* QoS control */
	}
	return h;
}

static void ccmp_aad_nonce(const u8 *f, size_t hdrlen, u64 pn, u8 *aad,
			   size_t *aad_len, u8 nonce[13])
{
	int data = (f[0] & 0x0c) == 0x08;
	int qos = data && (f[0] & 0x80);
	u8 tid = 0;
	size_t n = 0;
	int i;

	aad[n++] = data ? (u8)(f[0] & 0x8f) : f[0];
	aad[n++] = (u8)((f[1] & ~0x38) | 0x40);
	memcpy(aad + n, f + 4, 18); n += 18;		/* A1 A2 A3 */
	aad[n++] = (u8)(f[22] & 0x0f);			/* SC: fragment only */
	aad[n++] = 0;
	if (data && (f[1] & 0x03) == 0x03) {
		memcpy(aad + n, f + 24, 6); n += 6;
	}
	if (qos) {
		tid = (u8)(f[hdrlen - 2] & 0x0f);
		aad[n++] = tid;
		aad[n++] = 0;
	}
	*aad_len = n;
	nonce[0] = (u8)(tid | (data ? 0 : 0x10));
	memcpy(nonce + 1, f + 10, 6);			/* A2 */
	for (i = 0; i < 6; i++)
		nonce[7 + i] = (u8)(pn >> (40 - 8 * i));
}

/* CCM with M=8, L=2: CBC-MAC over B0 | len(aad) | aad | pad | data | pad,
 * CTR from counter 1, MIC = T xor S0. enc=1 encrypts in place, else
 * decrypts in place; mic_out gets the computed (enc) MIC, or for dec it is
 * compared against mic_in. */
static int ccm_crypt(const u8 tk[16], const u8 nonce[13], const u8 *aad,
		     size_t aad_len, u8 *data, size_t len, int enc, u8 mic[8])
{
	u8 x[16], a[16], s[16], b[16];
	size_t i, j, off;
	int diff = 0;

	/* CTR keystream first for decryption (MAC is over the plaintext) */
	if (!enc) {
		for (off = 0, i = 1; off < len; off += 16, i++) {
			a[0] = 0x01; memcpy(a + 1, nonce, 13);
			a[14] = (u8)(i >> 8); a[15] = (u8)i;
			wl_aes128_encrypt_block(tk, a, s);
			for (j = 0; j < 16 && off + j < len; j++)
				data[off + j] ^= s[j];
		}
	}
	/* CBC-MAC */
	b[0] = 0x59; memcpy(b + 1, nonce, 13);
	b[14] = (u8)(len >> 8); b[15] = (u8)len;
	wl_aes128_encrypt_block(tk, b, x);
	memset(b, 0, 16);
	b[0] = (u8)(aad_len >> 8); b[1] = (u8)aad_len;
	for (i = 0, j = 2; i < aad_len; i++) {
		b[j++] = aad[i];
		if (j == 16) {
			for (j = 0; j < 16; j++)
				x[j] ^= b[j];
			wl_aes128_encrypt_block(tk, x, x);
			memset(b, 0, 16);
			j = 0;
		}
	}
	if (j) {
		for (j = 0; j < 16; j++)
			x[j] ^= b[j];
		wl_aes128_encrypt_block(tk, x, x);
	}
	for (off = 0; off < len; off += 16) {
		for (j = 0; j < 16; j++)
			x[j] ^= off + j < len ? data[off + j] : 0;
		wl_aes128_encrypt_block(tk, x, x);
	}
	a[0] = 0x01; memcpy(a + 1, nonce, 13); a[14] = 0; a[15] = 0;
	wl_aes128_encrypt_block(tk, a, s);
	for (j = 0; j < 8; j++)
		x[j] ^= s[j];
	if (enc) {
		memcpy(mic, x, 8);
		for (off = 0, i = 1; off < len; off += 16, i++) {
			a[0] = 0x01; memcpy(a + 1, nonce, 13);
			a[14] = (u8)(i >> 8); a[15] = (u8)i;
			wl_aes128_encrypt_block(tk, a, s);
			for (j = 0; j < 16 && off + j < len; j++)
				data[off + j] ^= s[j];
		}
		return 0;
	}
	for (j = 0; j < 8; j++)
		diff |= x[j] ^ mic[j];
	return diff ? -1 : 0;
}

size_t wl_ccmp_encrypt(const u8 tk[16], const u8 *frame, size_t len,
		       u64 pn, int keyid, u8 *out, size_t outcap)
{
	u8 aad[32], nonce[13];
	size_t hdrlen, aad_len, plen;

	if (len < 24)
		return 0;
	hdrlen = ccmp_hdrlen(frame);
	if (len < hdrlen || outcap < len + 16)
		return 0;
	plen = len - hdrlen;
	memmove(out + hdrlen + 8, frame + hdrlen, plen);
	if (out != frame)
		memcpy(out, frame, hdrlen);
	out[1] |= 0x40;					/* Protected */
	out[hdrlen + 0] = (u8)pn;
	out[hdrlen + 1] = (u8)(pn >> 8);
	out[hdrlen + 2] = 0;
	out[hdrlen + 3] = (u8)(0x20 | ((keyid & 3) << 6));	/* ExtIV */
	out[hdrlen + 4] = (u8)(pn >> 16);
	out[hdrlen + 5] = (u8)(pn >> 24);
	out[hdrlen + 6] = (u8)(pn >> 32);
	out[hdrlen + 7] = (u8)(pn >> 40);
	ccmp_aad_nonce(out, hdrlen, pn, aad, &aad_len, nonce);
	ccm_crypt(tk, nonce, aad, aad_len, out + hdrlen + 8, plen, 1,
		  out + hdrlen + 8 + plen);
	return len + 16;
}

int wl_ccmp_decrypt(const u8 tk[16], const u8 *frame, size_t len, u8 *out,
		    size_t outcap, size_t *out_len, u64 *pn_out, int *keyid)
{
	u8 aad[32], nonce[13], mic[8];
	size_t hdrlen, aad_len, plen;
	const u8 *iv;
	u64 pn;

	if (len < 24 || !(frame[1] & 0x40))
		return -1;
	hdrlen = ccmp_hdrlen(frame);
	if (len < hdrlen + 16 || outcap < len - 16)
		return -1;
	iv = frame + hdrlen;
	if (!(iv[3] & 0x20))
		return -1;				/* ExtIV required */
	pn = (u64)iv[0] | ((u64)iv[1] << 8) | ((u64)iv[4] << 16) |
	     ((u64)iv[5] << 24) | ((u64)iv[6] << 32) | ((u64)iv[7] << 40);
	plen = len - hdrlen - 16;
	ccmp_aad_nonce(frame, hdrlen, pn, aad, &aad_len, nonce);
	memcpy(mic, frame + len - 8, 8);
	if (out != frame)
		memcpy(out, frame, hdrlen);
	memmove(out + hdrlen, frame + hdrlen + 8, plen);
	if (ccm_crypt(tk, nonce, aad, aad_len, out + hdrlen, plen, 0, mic))
		return -1;
	out[1] &= (u8)~0x40;
	*out_len = hdrlen + plen;
	if (pn_out)
		*pn_out = pn;
	if (keyid)
		*keyid = iv[3] >> 6;
	return 0;
}

/* ===== BIP-CMAC-128 (IEEE 802.11-2012 11.4.4) =====
 * MMIE = EID 76, len 16, KeyID (LE16), IPN (LE48), MIC (8). The MIC is
 * AES-128-CMAC(IGTK, AAD || body with the MIC field zeroed) truncated to 8,
 * AAD = FC (Retry/PwrMgt/MoreData cleared) || A1 || A2 || A3. */
#define MMIE_LEN 18

static void bip_mic(const u8 igtk[16], const u8 *frame, size_t len, u8 mic[8])
{
	u8 aad[20], zero[8], full[16];
	const u8 *chunks[3];
	size_t lens[3];

	aad[0] = frame[0];
	aad[1] = (u8)(frame[1] & ~0x38);
	memcpy(aad + 2, frame + 4, 18);
	memset(zero, 0, 8);
	chunks[0] = aad;         lens[0] = 20;
	chunks[1] = frame + 24;  lens[1] = len - 24 - 8;	/* body up to the MIC */
	chunks[2] = zero;        lens[2] = 8;
	wl_aes128_cmac_vec(igtk, 3, chunks, lens, full);
	memcpy(mic, full, 8);
}

size_t wl_bip_protect(const u8 igtk[16], int keyid, u64 ipn, const u8 *frame,
		      size_t len, u8 *out, size_t outcap)
{
	u8 *m;
	int i;

	if (len < 24 || outcap < len + MMIE_LEN)
		return 0;
	if (out != frame)
		memmove(out, frame, len);
	m = out + len;
	m[0] = 76; m[1] = 16;
	m[2] = (u8)keyid; m[3] = (u8)(keyid >> 8);
	for (i = 0; i < 6; i++)
		m[4 + i] = (u8)(ipn >> (8 * i));
	memset(m + 10, 0, 8);
	bip_mic(igtk, out, len + MMIE_LEN, m + 10);
	return len + MMIE_LEN;
}

int wl_bip_verify(const u8 igtk[16], int keyid, const u8 *frame, size_t len,
		  u64 *ipn_out)
{
	const u8 *m;
	u8 mic[8];
	u64 ipn = 0;
	int i, diff = 0;

	if (len < 24 + MMIE_LEN)
		return -1;
	m = frame + len - MMIE_LEN;
	if (m[0] != 76 || m[1] != 16 || (m[2] | (m[3] << 8)) != keyid)
		return -1;
	for (i = 0; i < 6; i++)
		ipn |= (u64)m[4 + i] << (8 * i);
	bip_mic(igtk, frame, len, mic);
	for (i = 0; i < 8; i++)
		diff |= mic[i] ^ m[10 + i];
	if (diff)
		return -1;
	if (ipn_out)
		*ipn_out = ipn;
	return 0;
}
