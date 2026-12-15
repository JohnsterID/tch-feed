// SPDX-License-Identifier: GPL-2.0
/*
 * sim_sae.c - NIST P-256 and the SAE exchange for kmod-wl-sta sim mode.
 * See sim_sae.h (scope, and why this is NOT constant time).
 *
 * Field elements are 8 x 32-bit limbs, least significant first. Products are
 * reduced with the NIST fast reduction for p256 (FIPS 186-4 D.2.3). Points
 * use Jacobian coordinates (a = -3 doubling, general addition); Z = 0 is the
 * point at infinity. Scalars are processed MSB first (double-and-add).
 * All large state lives in the caller's struct wl_sae; the deepest call
 * (wl_p256_mul) keeps about 0.5 KiB on the stack.
 */
#include "sim_sae.h"
#include "sim_crypto.h"

typedef struct { u32 v[8]; } fe;
struct jpt { fe x, y, z; };

static const u32 P[8] = { 0xffffffff, 0xffffffff, 0xffffffff, 0x00000000, 0x00000000, 0x00000000, 0x00000001, 0xffffffff };
static const u32 N[8] = { 0xfc632551, 0xf3b9cac2, 0xa7179e84, 0xbce6faad, 0xffffffff, 0xffffffff, 0x00000000, 0xffffffff };
static const u32 B[8] = { 0x27d2604b, 0x3bce3c3e, 0xcc53b0f6, 0x651d06b0, 0x769886bc, 0xb3ebbd55, 0xaa3a93e7, 0x5ac635d8 };
static const u32 GX[8] = { 0xd898c296, 0xf4a13945, 0x2deb33a0, 0x77037d81, 0x63a440f2, 0xf8bce6e5, 0xe12c4247, 0x6b17d1f2 };
static const u32 GY[8] = { 0x37bf51f5, 0xcbb64068, 0x6b315ece, 0x2bce3357, 0x7c0f9e16, 0x8ee7eb4a, 0xfe1a7f9b, 0x4fe342e2 };
static const u32 P_M2[8] = { 0xfffffffd, 0xffffffff, 0xffffffff, 0x00000000, 0x00000000, 0x00000000, 0x00000001, 0xffffffff };
static const u32 P_SQRT[8] = { 0x00000000, 0x00000000, 0x40000000, 0x00000000, 0x00000000, 0x40000000, 0xc0000000, 0x3fffffff };
static const u32 P_HALF[8] = { 0xffffffff, 0xffffffff, 0x7fffffff, 0x00000000, 0x00000000, 0x80000000, 0x80000000, 0x7fffffff };

/* ---- raw 256-bit helpers ---- */
static void be_to_limbs(u32 *r, const u8 *b)
{
	int i;

	for (i = 0; i < 8; i++)
		r[i] = ((u32)b[31 - 4 * i]) | ((u32)b[30 - 4 * i] << 8) |
		       ((u32)b[29 - 4 * i] << 16) | ((u32)b[28 - 4 * i] << 24);
}

static void limbs_to_be(u8 *b, const u32 *r)
{
	int i;

	for (i = 0; i < 8; i++) {
		b[31 - 4 * i] = (u8)r[i];
		b[30 - 4 * i] = (u8)(r[i] >> 8);
		b[29 - 4 * i] = (u8)(r[i] >> 16);
		b[28 - 4 * i] = (u8)(r[i] >> 24);
	}
}

static int cmp256(const u32 *a, const u32 *b)
{
	int i;

	for (i = 7; i >= 0; i--) {
		if (a[i] > b[i])
			return 1;
		if (a[i] < b[i])
			return -1;
	}
	return 0;
}

static int is_zero256(const u32 *a)
{
	u32 x = 0;
	int i;

	for (i = 0; i < 8; i++)
		x |= a[i];
	return x == 0;
}

static u32 add256(u32 *r, const u32 *a, const u32 *b)
{
	u64 c = 0;
	int i;

	for (i = 0; i < 8; i++) {
		c += (u64)a[i] + b[i];
		r[i] = (u32)c;
		c >>= 32;
	}
	return (u32)c;
}

static u32 sub256(u32 *r, const u32 *a, const u32 *b)
{
	u64 br = 0;
	int i;

	for (i = 0; i < 8; i++) {
		u64 d = (u64)a[i] - b[i] - br;

		r[i] = (u32)d;
		br = (d >> 32) & 1;
	}
	return (u32)br;
}

/* r = (a + b) mod m, inputs < m */
static void addmod(u32 *r, const u32 *a, const u32 *b, const u32 *m)
{
	if (add256(r, a, b) || cmp256(r, m) >= 0)
		sub256(r, r, m);
}

/* r = (a - b) mod m, inputs < m */
static void submod(u32 *r, const u32 *a, const u32 *b, const u32 *m)
{
	if (sub256(r, a, b))
		add256(r, r, m);
}

/* ---- field mod p ---- */
static void fe_add(fe *r, const fe *a, const fe *b) { addmod(r->v, a->v, b->v, P); }
static void fe_sub(fe *r, const fe *a, const fe *b) { submod(r->v, a->v, b->v, P); }

/* NIST P-256 fast reduction of a 512-bit product t[16] (FIPS 186-4 D.2.3):
 * T + 2S1 + 2S2 + S3 + S4 - D1 - D2 - D3 - D4, per 32-bit word. */
static void p256_reduce(u32 *r, const u32 *t)
{
	const s64 c0 = t[0], c1 = t[1], c2 = t[2], c3 = t[3], c4 = t[4], c5 = t[5],
		  c6 = t[6], c7 = t[7], c8 = t[8], c9 = t[9], c10 = t[10],
		  c11 = t[11], c12 = t[12], c13 = t[13], c14 = t[14], c15 = t[15];
	s64 w[8], c = 0;
	int i;

	w[0] = c0 + c8 + c9 - c11 - c12 - c13 - c14;
	w[1] = c1 + c9 + c10 - c12 - c13 - c14 - c15;
	w[2] = c2 + c10 + c11 - c13 - c14 - c15;
	w[3] = c3 + 2 * c11 + 2 * c12 + c13 - c15 - c8 - c9;
	w[4] = c4 + 2 * c12 + 2 * c13 + c14 - c9 - c10;
	w[5] = c5 + 2 * c13 + 2 * c14 + c15 - c10 - c11;
	w[6] = c6 + 3 * c14 + 2 * c15 + c13 - c8 - c9;
	w[7] = c7 + 3 * c15 + c8 - c10 - c11 - c12 - c13;
	for (i = 0; i < 8; i++) {
		s64 x = w[i] + c;

		r[i] = (u32)x;
		c = x >> 32;	/* arithmetic shift (GCC; no 64-bit division helper) */
	}
	while (c < 0)
		c += add256(r, r, P);
	while (c > 0 || cmp256(r, P) >= 0)
		c -= sub256(r, r, P);
}

static void fe_mul(fe *r, const fe *a, const fe *b)
{
	u32 t[16];
	int i, j;

	memset(t, 0, sizeof(t));
	for (i = 0; i < 8; i++) {
		u64 carry = 0;

		for (j = 0; j < 8; j++) {
			u64 x = (u64)a->v[i] * b->v[j] + t[i + j] + carry;

			t[i + j] = (u32)x;
			carry = x >> 32;
		}
		t[i + 8] = (u32)carry;
	}
	p256_reduce(r->v, t);
}

static void fe_sqr(fe *r, const fe *a) { fe_mul(r, a, a); }

static void fe_pow(fe *r, const fe *a, const u32 *e)
{
	fe acc, base = *a;
	int i, started = 0;

	memset(&acc, 0, sizeof(acc));
	acc.v[0] = 1;
	for (i = 255; i >= 0; i--) {
		if (started)
			fe_sqr(&acc, &acc);
		if ((e[i / 32] >> (i % 32)) & 1) {
			fe_mul(&acc, &acc, &base);
			started = 1;
		}
	}
	*r = acc;
}

static void fe_inv(fe *r, const fe *a) { fe_pow(r, a, P_M2); }

static void fe_set(fe *r, const u32 *v) { memcpy(r->v, v, 32); }

/* y^2 = x^3 - 3x + b */
static void curve_rhs(fe *r, const fe *x)
{
	fe x3, t, b;

	fe_sqr(&x3, x);
	fe_mul(&x3, &x3, x);
	fe_add(&t, x, x);
	fe_add(&t, &t, x);
	fe_sub(&x3, &x3, &t);
	fe_set(&b, B);
	fe_add(r, &x3, &b);
}

/* 1 if a is a non-zero quadratic residue mod p (Euler's criterion) */
static int fe_is_qr(const fe *a)
{
	fe t;
	int i;

	if (is_zero256(a->v))
		return 0;
	fe_pow(&t, a, P_HALF);
	if (t.v[0] != 1)
		return 0;
	for (i = 1; i < 8; i++)
		if (t.v[i])
			return 0;
	return 1;
}

/* ---- points ---- */
static void j_set_inf(struct jpt *r) { memset(r, 0, sizeof(*r)); }
static int j_is_inf(const struct jpt *p) { return is_zero256(p->z.v); }

static void j_from_affine(struct jpt *r, const fe *x, const fe *y)
{
	r->x = *x;
	r->y = *y;
	memset(&r->z, 0, sizeof(r->z));
	r->z.v[0] = 1;
}

/* dbl-2001-b, a = -3 */
static void j_dbl(struct jpt *r, const struct jpt *p)
{
	fe delta, gamma, beta, alpha, t1, t2, x3, y3, z3;

	if (j_is_inf(p)) {
		j_set_inf(r);
		return;
	}
	fe_sqr(&delta, &p->z);
	fe_sqr(&gamma, &p->y);
	fe_mul(&beta, &p->x, &gamma);
	fe_sub(&t1, &p->x, &delta);
	fe_add(&t2, &p->x, &delta);
	fe_mul(&alpha, &t1, &t2);
	fe_add(&t1, &alpha, &alpha);
	fe_add(&alpha, &t1, &alpha);			/* 3 (x - d)(x + d) */
	fe_sqr(&x3, &alpha);
	fe_add(&t1, &beta, &beta);			/* 2 beta */
	fe_add(&t1, &t1, &t1);				/* 4 beta */
	fe_add(&t2, &t1, &t1);				/* 8 beta */
	fe_sub(&x3, &x3, &t2);
	fe_add(&z3, &p->y, &p->z);
	fe_sqr(&z3, &z3);
	fe_sub(&z3, &z3, &gamma);
	fe_sub(&z3, &z3, &delta);
	fe_sub(&t1, &t1, &x3);				/* 4 beta - x3 */
	fe_mul(&y3, &alpha, &t1);
	fe_sqr(&t2, &gamma);
	fe_add(&t2, &t2, &t2);
	fe_add(&t2, &t2, &t2);
	fe_add(&t2, &t2, &t2);				/* 8 gamma^2 */
	fe_sub(&y3, &y3, &t2);
	r->x = x3; r->y = y3; r->z = z3;
}

/* add-2007-bl */
static void j_add(struct jpt *r, const struct jpt *p, const struct jpt *q)
{
	fe z1z1, z2z2, u1, u2, s1, s2, h, rr, i, j, v, t, x3, y3, z3;

	if (j_is_inf(p)) {
		*r = *q;
		return;
	}
	if (j_is_inf(q)) {
		*r = *p;
		return;
	}
	fe_sqr(&z1z1, &p->z);
	fe_sqr(&z2z2, &q->z);
	fe_mul(&u1, &p->x, &z2z2);
	fe_mul(&u2, &q->x, &z1z1);
	fe_mul(&s1, &p->y, &q->z);
	fe_mul(&s1, &s1, &z2z2);
	fe_mul(&s2, &q->y, &p->z);
	fe_mul(&s2, &s2, &z1z1);
	fe_sub(&h, &u2, &u1);
	fe_sub(&rr, &s2, &s1);
	if (is_zero256(h.v)) {
		if (is_zero256(rr.v))
			j_dbl(r, p);
		else
			j_set_inf(r);
		return;
	}
	fe_add(&rr, &rr, &rr);
	fe_add(&i, &h, &h);
	fe_sqr(&i, &i);
	fe_mul(&j, &h, &i);
	fe_mul(&v, &u1, &i);
	fe_sqr(&x3, &rr);
	fe_sub(&x3, &x3, &j);
	fe_sub(&x3, &x3, &v);
	fe_sub(&x3, &x3, &v);
	fe_sub(&t, &v, &x3);
	fe_mul(&y3, &rr, &t);
	fe_mul(&t, &s1, &j);
	fe_add(&t, &t, &t);
	fe_sub(&y3, &y3, &t);
	fe_add(&z3, &p->z, &q->z);
	fe_sqr(&z3, &z3);
	fe_sub(&z3, &z3, &z1z1);
	fe_sub(&z3, &z3, &z2z2);
	fe_mul(&z3, &z3, &h);
	r->x = x3; r->y = y3; r->z = z3;
}

static int j_to_affine(const struct jpt *p, u8 out[64])
{
	fe zi, zi2, x, y;

	if (j_is_inf(p))
		return -1;
	fe_inv(&zi, &p->z);
	fe_sqr(&zi2, &zi);
	fe_mul(&x, &p->x, &zi2);
	fe_mul(&zi2, &zi2, &zi);
	fe_mul(&y, &p->y, &zi2);
	limbs_to_be(out, x.v);
	limbs_to_be(out + 32, y.v);
	return 0;
}

static void j_mul(struct jpt *r, const u32 *k, const struct jpt *p)
{
	struct jpt acc;
	int i;

	j_set_inf(&acc);
	for (i = 255; i >= 0; i--) {
		j_dbl(&acc, &acc);
		if ((k[i / 32] >> (i % 32)) & 1)
			j_add(&acc, &acc, p);
	}
	*r = acc;
}

static int affine_load(struct jpt *r, const u8 pt[64])
{
	fe x, y, rhs, y2;

	be_to_limbs(x.v, pt);
	be_to_limbs(y.v, pt + 32);
	if (cmp256(x.v, P) >= 0 || cmp256(y.v, P) >= 0)
		return -1;
	curve_rhs(&rhs, &x);
	fe_sqr(&y2, &y);
	if (cmp256(rhs.v, y2.v) != 0)
		return -1;
	j_from_affine(r, &x, &y);
	return 0;
}

int wl_p256_point_valid(const u8 pt[64])
{
	struct jpt t;

	return affine_load(&t, pt);
}

int wl_p256_mul(const u8 k[32], const u8 in[64], u8 out[64])
{
	struct jpt p, r;
	u32 kl[8];

	if (affine_load(&p, in))
		return -1;
	be_to_limbs(kl, k);
	j_mul(&r, kl, &p);
	return j_to_affine(&r, out);
}

int wl_p256_add(const u8 a[64], const u8 b[64], u8 out[64])
{
	struct jpt p, q, r;

	if (affine_load(&p, a) || affine_load(&q, b))
		return -1;
	j_add(&r, &p, &q);
	return j_to_affine(&r, out);
}

void wl_p256_generator(u8 out[64])
{
	limbs_to_be(out, GX);
	limbs_to_be(out + 32, GY);
}

/* ---- SAE ---- */
static void reduce_n(u32 *r, const u8 *be)
{
	be_to_limbs(r, be);
	while (cmp256(r, N) >= 0)		/* < 2r for any 256-bit input */
		sub256(r, r, N);
}

static int gt_one(const u32 *a)
{
	int i;

	for (i = 1; i < 8; i++)
		if (a[i])
			return 1;
	return a[0] > 1;
}

int wl_sae_derive_pwe(struct wl_sae *s, const u8 *password, size_t pw_len,
		      const u8 a1[6], const u8 a2[6])
{
	u8 addrs[12], seed[32], val[32], prime[32];
	int counter;

	s->pwe_ok = 0;
	if (memcmp(a1, a2, 6) > 0) {
		memcpy(addrs, a1, 6);
		memcpy(addrs + 6, a2, 6);
	} else {
		memcpy(addrs, a2, 6);
		memcpy(addrs + 6, a1, 6);
	}
	limbs_to_be(prime, P);
	for (counter = 1; counter <= 200; counter++) {
		u8 ctr = (u8)counter;
		const u8 *ch[2] = { password, &ctr };
		size_t ln[2] = { pw_len, 1 };
		fe x, rhs, y;

		wl_hmac_sha256_vec(addrs, 12, 2, ch, ln, seed);
		wl_sha256_prf_bits(seed, 32, "SAE Hunting and Pecking",
				   prime, 32, val, 256);
		be_to_limbs(x.v, val);
		if (cmp256(x.v, P) >= 0)
			continue;
		curve_rhs(&rhs, &x);
		if (!fe_is_qr(&rhs))
			continue;
		fe_pow(&y, &rhs, P_SQRT);
		if ((y.v[0] & 1) != (u32)(seed[31] & 1))
			fe_sub(&y, &(fe){ { 0 } }, &y);	/* p - y */
		limbs_to_be(s->pwe, x.v);
		limbs_to_be(s->pwe + 32, y.v);
		s->pwe_ok = 1;
		memset(seed, 0, sizeof(seed));
		return counter;
	}
	return -1;
}

int wl_sae_commit(struct wl_sae *s, const u8 rand[32], const u8 mask[32])
{
	u32 r[8], m[8], sc[8];
	struct jpt pwe, e;
	u8 mbe[32];
	fe y;

	if (!s->pwe_ok)
		return -1;
	reduce_n(r, rand);
	reduce_n(m, mask);
	if (!gt_one(r) || !gt_one(m))
		return -1;
	addmod(sc, r, m, N);
	if (!gt_one(sc))
		return -1;
	if (affine_load(&pwe, s->pwe))
		return -1;
	j_mul(&e, m, &pwe);
	if (j_to_affine(&e, s->own_element))
		return -1;
	be_to_limbs(y.v, s->own_element + 32);		/* element = -(mask * PWE) */
	fe_sub(&y, &(fe){ { 0 } }, &y);
	limbs_to_be(s->own_element + 32, y.v);
	limbs_to_be(s->rand, r);
	limbs_to_be(s->own_scalar, sc);
	limbs_to_be(mbe, m);
	memset(mbe, 0, sizeof(mbe));
	s->keys_ok = 0;
	s->send_confirm = 0;
	return 0;
}

void wl_sae_write_commit(const struct wl_sae *s, u8 *out)
{
	out[0] = WL_SAE_GROUP;
	out[1] = 0;
	memcpy(out + 2, s->own_scalar, 32);
	memcpy(out + 34, s->own_element, 64);
}

int wl_sae_process_commit(struct wl_sae *s, const u8 *body, size_t len)
{
	u32 ps[8], os[8], rnd[8], val[8];
	struct jpt pwe, pe, t, k;
	u8 kbin[64], zero[32], keyseed[32], valb[32], keys[64];

	if (len < WL_SAE_COMMIT_LEN)
		return -1;
	if ((body[0] | (body[1] << 8)) != WL_SAE_GROUP)
		return -2;
	be_to_limbs(ps, body + 2);
	if (!gt_one(ps) || cmp256(ps, N) >= 0)
		return -3;
	if (affine_load(&pe, body + 34))
		return -4;
	if (!memcmp(body + 2, s->own_scalar, 32) &&
	    !memcmp(body + 34, s->own_element, 64))
		return -5;
	if (affine_load(&pwe, s->pwe))
		return -4;
	memcpy(s->peer_scalar, body + 2, 32);
	memcpy(s->peer_element, body + 34, 64);
	/* K = rand * (peer-scalar * PWE + PEER-ELEMENT) */
	j_mul(&t, ps, &pwe);
	j_add(&t, &t, &pe);
	be_to_limbs(rnd, s->rand);
	j_mul(&k, rnd, &t);
	if (j_to_affine(&k, kbin))
		return -6;
	/* keyseed = HMAC-SHA256(<0>32, k); KCK | PMK = KDF-512(keyseed,
	 * "SAE KCK and PMK", (scalar + peer-scalar) mod r); PMKID = L(val, 0, 128) */
	memset(zero, 0, sizeof(zero));
	wl_hmac_sha256(zero, 32, kbin, 32, keyseed);
	be_to_limbs(os, s->own_scalar);
	addmod(val, os, ps, N);
	limbs_to_be(valb, val);
	wl_sha256_prf(keyseed, 32, "SAE KCK and PMK", valb, 32, keys, 64);
	memcpy(s->kck, keys, 32);
	memcpy(s->pmk, keys + 32, 32);
	memcpy(s->pmkid, valb, 16);
	s->keys_ok = 1;
	memset(keys, 0, sizeof(keys));
	memset(keyseed, 0, sizeof(keyseed));
	memset(kbin, 0, sizeof(kbin));
	return 0;
}

static void cn(const u8 *kck, u16 sc, const u8 *s1, const u8 *e1,
	       const u8 *s2, const u8 *e2, u8 out[32])
{
	u8 scb[2];
	const u8 *ch[5];
	size_t ln[5] = { 2, 32, 64, 32, 64 };

	scb[0] = (u8)sc; scb[1] = (u8)(sc >> 8);
	ch[0] = scb; ch[1] = s1; ch[2] = e1; ch[3] = s2; ch[4] = e2;
	wl_hmac_sha256_vec(kck, 32, 5, ch, ln, out);
}

void wl_sae_confirm(const struct wl_sae *s, u16 sc, u8 out[32])
{
	cn(s->kck, sc, s->own_scalar, s->own_element, s->peer_scalar,
	   s->peer_element, out);
}

void wl_sae_write_confirm(const struct wl_sae *s, u8 *out)
{
	out[0] = (u8)s->send_confirm;
	out[1] = (u8)(s->send_confirm >> 8);
	wl_sae_confirm(s, s->send_confirm, out + 2);
}

int wl_sae_check_confirm(const struct wl_sae *s, const u8 *body, size_t len)
{
	u8 want[32];
	int i, diff = 0;

	if (len < WL_SAE_CONFIRM_LEN || !s->keys_ok)
		return -1;
	cn(s->kck, (u16)(body[0] | (body[1] << 8)), s->peer_scalar,
	   s->peer_element, s->own_scalar, s->own_element, want);
	for (i = 0; i < 32; i++)
		diff |= want[i] ^ body[2 + i];
	return diff ? -1 : 0;
}

/* ---- OWE group 19 (RFC 8110) ---- */
int wl_p256_from_x(const u8 x[32], u8 out[64])
{
	fe fx, rhs, y;

	be_to_limbs(fx.v, x);
	if (cmp256(fx.v, P) >= 0)
		return -1;
	curve_rhs(&rhs, &fx);
	if (!fe_is_qr(&rhs))
		return -1;
	fe_pow(&y, &rhs, P_SQRT);	/* p = 3 mod 4: y = rhs^((p+1)/4) */
	limbs_to_be(out, fx.v);
	limbs_to_be(out + 32, y.v);
	return 0;
}

int wl_owe_derive(struct wl_owe *o, const u8 rand[32], const u8 *peer_pub,
		  size_t peer_len, int ap)
{
	static const char info[] = "OWE Key Generation";
	u8 peer[64], g[64], pt[64], salt[2 * WL_OWE_PUB_LEN + 2], prk[32];
	u8 one = 1;
	u32 k[8];
	const u8 *c, *a, *ch[2];
	size_t ln[2];
	struct wl_sha256 h;
	u8 dig[32];
	int rc = 0;

	o->ok = 0;
	if (peer_len != WL_OWE_PUB_LEN || wl_p256_from_x(peer_pub, peer))
		return -1;
	reduce_n(k, rand);
	if (!gt_one(k))
		return -2;
	limbs_to_be(o->priv, k);
	memcpy(o->peer_pub, peer_pub, WL_OWE_PUB_LEN);
	wl_p256_generator(g);
	if (wl_p256_mul(o->priv, g, pt))
		return -2;
	memcpy(o->own_pub, pt, WL_OWE_PUB_LEN);
	if (wl_p256_mul(o->priv, peer, pt)) {	/* z = x(priv * peer) */
		rc = -3;
		goto out;
	}
	c = ap ? o->peer_pub : o->own_pub;
	a = ap ? o->own_pub : o->peer_pub;
	memcpy(salt, c, WL_OWE_PUB_LEN);
	memcpy(salt + WL_OWE_PUB_LEN, a, WL_OWE_PUB_LEN);
	salt[2 * WL_OWE_PUB_LEN] = WL_OWE_GROUP;
	salt[2 * WL_OWE_PUB_LEN + 1] = 0;
	wl_hmac_sha256(salt, sizeof(salt), pt, 32, prk);
	ch[0] = (const u8 *)info;
	ln[0] = sizeof(info) - 1;
	ch[1] = &one;
	ln[1] = 1;
	wl_hmac_sha256_vec(prk, sizeof(prk), 2, ch, ln, o->pmk);
	wl_sha256_init(&h);
	wl_sha256_update(&h, c, WL_OWE_PUB_LEN);
	wl_sha256_update(&h, a, WL_OWE_PUB_LEN);
	wl_sha256_final(&h, dig);
	memcpy(o->pmkid, dig, 16);
	o->ok = 1;
out:
	memset(pt, 0, sizeof(pt));
	memset(prk, 0, sizeof(prk));
	memset(k, 0, sizeof(k));
	return rc;
}
