/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Per-key table for the "4-bit" GHASH routines gcm_ghash_4bit/gcm_gmult_4bit
 * (OpenSSL's ghash-armv4, scalar code path).
 *
 * Written for tch-feed from the GCM definition
 * (McGrew & Viega; NIST SP 800-38D): entry i holds i * H in GF(2^128) for the
 * 4-bit index i, where bit 3 of i is the coefficient of x^0 (GCM's reflected
 * bit order), so table[8] = H and table[4], [2], [1] = H * x, H * x^2, H * x^3.
 * Multiplying by x in GCM's bit order is a right shift of the 128-bit
 * big-endian value with the reduction constant 0xE1 || 0^120.
 *
 * The assembler loads an entry as four 32-bit words, least significant word
 * first, so on a little-endian CPU each entry is stored as the low 64-bit half
 * followed by the high one (both native order). Big-endian ARM is not supported
 * by this code (the BCM63138 kernel is little-endian).
 *
 * Shared by the kernel glue and a host-side test; the includer provides u8,
 * u32, u64 and size_t.
 */
#ifndef GHASH_4BIT_TABLE_H
#define GHASH_4BIT_TABLE_H

#if defined(__ARMEB__) || defined(CONFIG_CPU_BIG_ENDIAN)
#error "ghash-4bit-table.h: the table layout is little-endian only"
#endif

struct ghash4_entry {
	union {
		struct {
			u64 lo;
			u64 hi;
		};
		u32 w[4];	/* the same bits as four words, least significant first */
	};
};

static inline u64 ghash4_load_be64(const u8 *p)
{
	return ((u64)p[0] << 56) | ((u64)p[1] << 48) | ((u64)p[2] << 40) |
	       ((u64)p[3] << 32) | ((u64)p[4] << 24) | ((u64)p[5] << 16) |
	       ((u64)p[6] << 8) | (u64)p[7];
}

static inline void ghash4_init_table(struct ghash4_entry t[16], const u8 key[16])
{
	u64 hi = ghash4_load_be64(key), lo = ghash4_load_be64(key + 8);
	int i, j;

	t[0].hi = 0;
	t[0].lo = 0;
	t[8].hi = hi;
	t[8].lo = lo;
	for (i = 4; i > 0; i >>= 1) {
		/* multiply by x: shift right, reduce with 0xE1 << 120 */
		u64 mask = 0 - (lo & 1);

		lo = (lo >> 1) | (hi << 63);
		hi = (hi >> 1) ^ (0xE100000000000000ULL & mask);
		t[i].hi = hi;
		t[i].lo = lo;
	}
	for (i = 2; i < 16; i <<= 1)
		for (j = 1; j < i; j++) {
			t[i + j].hi = t[i].hi ^ t[j].hi;
			t[i + j].lo = t[i].lo ^ t[j].lo;
		}
}

/* The two routines of ghash-armv4.S (scalar code path). Xi is the 16-byte GHASH
 * state in GCM byte order, len a non-zero multiple of 16. */
void gcm_gmult_4bit(u8 Xi[16], const struct ghash4_entry Htable[16]);
void gcm_ghash_4bit(u8 Xi[16], const struct ghash4_entry Htable[16],
		    const u8 *inp, size_t len);

/*
 * Streaming state with the semantics of the 4.1 kernel's ghash-generic
 * (crypto/ghash-generic.c): input is XORed into buffer; "bytes" counts the bytes
 * still missing from a partial block; the final flush pads it with zeros.
 */
struct ghash4_desc {
	u8 buffer[16];
	u32 bytes;
};

static inline void ghash4_update(struct ghash4_desc *d,
				 const struct ghash4_entry t[16],
				 const u8 *src, unsigned int srclen)
{
	u8 *dst = d->buffer;
	unsigned int n;

	if (d->bytes) {
		u8 *pos = dst + (16 - d->bytes);

		n = srclen < d->bytes ? srclen : d->bytes;
		d->bytes -= n;
		srclen -= n;
		while (n--)
			*pos++ ^= *src++;
		if (!d->bytes)
			gcm_gmult_4bit(dst, t);
	}

	n = srclen & ~15U;
	if (n) {
		gcm_ghash_4bit(dst, t, src, n);
		src += n;
		srclen -= n;
	}

	if (srclen) {
		d->bytes = 16 - srclen;
		while (srclen--)
			*dst++ ^= *src++;
	}
}

static inline void ghash4_flush(struct ghash4_desc *d,
				const struct ghash4_entry t[16])
{
	if (d->bytes)
		gcm_gmult_4bit(d->buffer, t);
	d->bytes = 0;
}

#endif
