// SPDX-License-Identifier: GPL-2.0
/*
 * wl_arm_bind.c - find and check the live wl.ko instance, read-only.
 *
 * Portable C (memcmp/memset only). Every read of wl.ko memory goes through the
 * caller's reader; nothing is written. Each pointer is tested for 0 before it
 * is followed; the kernel reader also refuses non-lowmem and unaligned reads. Offsets and where the stock code sets them are in
 * wl_arm_bind.h. The walk stops at the first failed check, so on a host whose
 * netdev is not a wl.ko one (a DJA0231's wl0 is dhd's) it reads nothing beyond
 * the netdev itself.
 */
#ifdef __KERNEL__
#include <linux/string.h>
#else
#include <string.h>
#endif
#include "wl_arm_bind.h"

static const char *const wlb_names[WLB_E_MAX] = {
	[WLB_OK] = "ok",
	[WLB_E_ARGS] = "bad arguments",
	[WLB_E_NOT_WL] = "the netdev is not a wl.ko interface",	/* neither ioctl */
	[WLB_E_READ] = "a read faulted",
	[WLB_E_WLIF] = "no wl_if behind the netdev",
	[WLB_E_WL] = "no wl, or its wl_ioctl guard word is 0",
	[WLB_E_WLC] = "no wlc",
	[WLB_E_BACKPTR] = "wlc->wl is not wl",
	[WLB_E_OSH] = "wlc->osh is not wl->osh",
	[WLB_E_CFGARR] = "no bsscfg array or primary cfg",
	[WLB_E_CFG0] = "bsscfg[0] is not the primary cfg, or cfg0->wlc is not wlc",
	[WLB_E_MAC] = "the primary cfg's MAC is not the netdev's",
	[WLB_E_SLOT] = "a cfg's wlc or index does not match its slot",
};

const char *wlb_err_name(int err)
{
	if (err < 0 || err >= WLB_E_MAX)
		return "?";
	return wlb_names[err];
}

struct wlb_walk {
	wlb_read_fn rd;
	void *ctx;
	struct wlb_found *f;
};

/* read a u32 at a + off; on a fault record the check it belonged to */
static int rd32(struct wlb_walk *w, u32 a, u32 off, u32 *v, int check)
{
	u8 b[4];

	if (w->rd(w->ctx, a + off, b, 4)) {
		w->f->read_fail_at = check;
		return -1;
	}
	*v = (u32)b[0] | (u32)b[1] << 8 | (u32)b[2] << 16 | (u32)b[3] << 24;
	return 0;
}

static int rdn(struct wlb_walk *w, u32 a, u32 off, void *buf, unsigned int n,
	       int check)
{
	if (w->rd(w->ctx, a + off, buf, n)) {
		w->f->read_fail_at = check;
		return -1;
	}
	return 0;
}

/* one informational read: on a fault set the field's bit */
static void pre_rd(struct wlb_walk *w, u32 a, u32 off, void *buf,
		   unsigned int n, u32 bit)
{
	if (!a || w->rd(w->ctx, a + off, buf, n))
		w->f->pre.faults |= bit;
}

static u32 le32(const u8 *b)
{
	return (u32)b[0] | (u32)b[1] << 8 | (u32)b[2] << 16 | (u32)b[3] << 24;
}

static void wlb_pre(struct wlb_walk *w)
{
	struct wlb_found *f = w->f;
	struct wlb_h1pre *p = &f->pre;
	u8 b[4];
	unsigned int i, j;

	pre_rd(w, f->wlc, WLB_WLC_OFF_MON_ON, &p->mon_on, 1, WLB_PRE_MON_ON);
	pre_rd(w, f->pub, WLB_PUB_OFF_STAMON, &p->stamon, 1, WLB_PRE_STAMON);
	pre_rd(w, f->wlc, WLB_WLC_OFF_MACMASK, &p->mac_mask, 1, WLB_PRE_MASK);
	pre_rd(w, f->wlc, WLB_WLC_OFF_MACBASE, p->base_mac, 6, WLB_PRE_BASE);
	pre_rd(w, f->pub, WLB_PUB_OFF_ETHER, p->pub_mac, 6, WLB_PRE_PUBMAC);
	pre_rd(w, f->wlc, WLB_WLC_OFF_MONCTX, b, 4, WLB_PRE_MONCTX);
	if (!(p->faults & WLB_PRE_MONCTX))
		p->monctx = le32(b);
	if (!p->monctx)
		p->faults |= WLB_PRE_MONCTX;
	pre_rd(w, p->monctx, WLB_MONCTX_OFF_LEVEL, b, 4, WLB_PRE_LEVEL);
	if (!(p->faults & WLB_PRE_LEVEL))
		p->promisc_level = le32(b);
	pre_rd(w, f->wlc, WLB_WLC_OFF_CFGINFO, b, 4, WLB_PRE_CFGINFO);
	if (!(p->faults & WLB_PRE_CFGINFO))
		p->cfginfo = le32(b);
	if (!p->cfginfo)
		p->faults |= WLB_PRE_CFGINFO;
	pre_rd(w, p->cfginfo, WLB_CFGINFO_OFF_SIZE, b, 4, WLB_PRE_SIZE);
	if (!(p->faults & WLB_PRE_SIZE))
		p->cfg_size = le32(b);
	for (i = 0; i < WLB_MAXBSSCFG; i++)
		for (j = i + 1; j < WLB_MAXBSSCFG; j++)
			if (f->cfg[i].cfg && f->cfg[j].cfg &&
			    !memcmp(f->cfg[i].mac, f->cfg[j].mac, 6))
				p->dup_cfg_mac++;
	pre_rd(w, f->pub, WLB_PUB_OFF_ANYUP, &p->any_up, 1, WLB_PRE_ANYUP);
	pre_rd(w, f->wl, WLB_WL_OFF_MONDEV, b, 4, WLB_PRE_MONDEV);
	if (!(p->faults & WLB_PRE_MONDEV))
		p->wl_mondev = le32(b);
	p->next_ok = f->free_idx > 0 &&
		     wlb_next_mac(f, f->free_idx, p->next_mac) == 0;
	p->clear = !(p->faults & (WLB_PRE_MON_ON | WLB_PRE_STAMON | WLB_PRE_LEVEL)) &&
		   !f->monitor && !p->mon_on && !p->promisc_level && !p->stamon;
	/* the same with sta_monitor enabled by another user (exactly 1) */
	f->sh.h1 = !(p->faults & (WLB_PRE_MON_ON | WLB_PRE_STAMON | WLB_PRE_LEVEL)) &&
		   !f->monitor && !p->mon_on && !p->promisc_level && p->stamon == 1;
}

#define FAIL(e) do { f->err = (e); return f->err; } while (0)
#define RD32(a, off, v, chk) \
	do { if (rd32(&w, (a), (off), (v), (chk))) FAIL(WLB_E_READ); } while (0)
#define RDN(a, off, buf, n, chk) \
	do { if (rdn(&w, (a), (off), (buf), (n), (chk))) FAIL(WLB_E_READ); } while (0)

int wlb_find(wlb_read_fn rd, void *ctx, u32 dev, u32 dev_ioctl,
	     u32 wl_ioctl_addr, u32 dslcpe_ioctl_addr, const u8 dev_mac[6],
	     struct wlb_found *f)
{
	struct wlb_walk w = { rd, ctx, f };
	u32 v, gate;
	unsigned int i;

	if (!f)
		return WLB_E_ARGS;
	memset(f, 0, sizeof(*f));
	f->free_idx = -1;
	f->dev = dev;
	if (!rd || !dev || !dev_mac)
		FAIL(WLB_E_ARGS);
	/* 1. only a netdev whose ioctl is wl.ko's own is walked at all: wl_ioctl,
	 * or wl_dslcpe_ioctl on the PCI-probed NIC netdev (wl_arm_bind.h) */
	if (wl_ioctl_addr && dev_ioctl == wl_ioctl_addr)
		f->via_dslcpe = 0;
	else if (dslcpe_ioctl_addr && dev_ioctl == dslcpe_ioctl_addr)
		f->via_dslcpe = 1;
	else
		FAIL(WLB_E_NOT_WL);
	/* 2. dev -> wl_if -> wl, as wl_ioctl does (it returns -100 on a 0) */
	RD32(dev, WLB_DEV_OFF_PRIV, &f->wlif, WLB_E_WLIF);
	if (!f->wlif)
		FAIL(WLB_E_WLIF);
	RD32(f->wlif, WLB_WLIF_OFF_WL, &f->wl, WLB_E_WL);
	if (!f->wl)
		FAIL(WLB_E_WL);
	RD32(f->wl, WLB_WL_OFF_GATE, &gate, WLB_E_WL);
	if (!gate)
		FAIL(WLB_E_WL);
	RD32(f->wlif, WLB_WLIF_OFF_WLCIF, &f->wlcif, WLB_E_WLIF);
	/* 3. wl -> wlc, and wlc's own pointers back */
	RD32(f->wl, WLB_WL_OFF_WLC, &f->wlc, WLB_E_WLC);
	if (!f->wlc)
		FAIL(WLB_E_WLC);
	RD32(f->wlc, WLB_WLC_OFF_WL, &v, WLB_E_BACKPTR);
	if (v != f->wl)
		FAIL(WLB_E_BACKPTR);
	RD32(f->wlc, WLB_WLC_OFF_OSH, &f->osh, WLB_E_OSH);
	RD32(f->wl, WLB_WL_OFF_OSH, &v, WLB_E_OSH);
	if (!f->osh || v != f->osh)
		FAIL(WLB_E_OSH);
	RD32(f->wlc, WLB_WLC_OFF_PUB, &f->pub, WLB_E_BACKPTR);
	RD32(f->wl, WLB_WL_OFF_PUB, &f->wl_pub, WLB_E_BACKPTR);
	f->pub_match = f->pub && f->pub == f->wl_pub;
	/* 4. the bsscfg array and the primary cfg */
	RD32(f->wlc, WLB_WLC_OFF_BSSCFG, &f->cfgarr, WLB_E_CFGARR);
	RD32(f->wlc, WLB_WLC_OFF_CFG, &f->cfg0, WLB_E_CFGARR);
	if (!f->cfgarr || !f->cfg0)
		FAIL(WLB_E_CFGARR);
	RD32(f->cfgarr, 0, &v, WLB_E_CFG0);
	if (v != f->cfg0)
		FAIL(WLB_E_CFG0);
	RD32(f->cfg0, WLB_CFG_OFF_WLC, &v, WLB_E_CFG0);
	if (v != f->wlc)
		FAIL(WLB_E_CFG0);
	/* 5. every listed cfg belongs to this wlc and sits in its own slot */
	for (i = 0; i < WLB_MAXBSSCFG; i++) {
		struct wlb_cfg *c = &f->cfg[i];
		u8 b[4];

		if (i == 0) {
			c->cfg = f->cfg0;	/* read and checked in step 4 */
		} else {
			RD32(f->cfgarr, 4 * i, &c->cfg, WLB_E_SLOT);
			if (!c->cfg) {
				if (f->free_idx < 0)
					f->free_idx = (int)i;
				continue;
			}
			/* the cheap ownership checks before any other field */
			RD32(c->cfg, WLB_CFG_OFF_WLC, &v, WLB_E_SLOT);
			if (v != f->wlc)
				FAIL(WLB_E_SLOT);
		}
		RDN(c->cfg, WLB_CFG_OFF_IDX, &c->idx, 1, WLB_E_SLOT);
		if (c->idx != i)
			FAIL(WLB_E_SLOT);
		RDN(c->cfg, WLB_CFG_OFF_UP, b, 3, WLB_E_SLOT);
		RD32(c->cfg, WLB_CFG_OFF_WLCIF, &c->wlcif, WLB_E_SLOT);
		RDN(c->cfg, WLB_CFG_OFF_ETHER, c->mac, 6, WLB_E_SLOT);
		c->up = b[0];
		c->enable = b[1];
		c->ap = b[2];
		f->ncfg++;
		f->nap += c->ap != 0;
		f->nup += c->up != 0;
	}
	/* 6. the primary cfg carries the netdev's MAC */
	if (memcmp(f->cfg[0].mac, dev_mac, 6))
		FAIL(WLB_E_MAC);
	/* 7. informational reads */
	RDN(f->wl, WLB_WL_OFF_DISPATCH, &f->dispatch, 1, WLB_E_WL);
	RD32(f->wlc, WLB_WLC_OFF_MONITOR, &f->monitor, WLB_E_WLC);
	RD32(f->wlc, WLB_WLC_OFF_AMT_SHADOW, &f->amt_shadow, WLB_E_WLC);
	/* 8. what H1 reads before it changes anything. A fault here
	 * leaves the walk's verdict alone and is reported per field. */
	wlb_pre(&w);
	f->err = WLB_OK;
	return WLB_OK;
}

static const char *const wlb_h1_names[WLB_H1_E_MAX] = {
	[WLB_H1_OK] = "ok",
	[WLB_H1_E_WALK] = "the bind walk did not pass",
	[WLB_H1_E_FAULT] = "a field H1 needs was not read",
	[WLB_H1_E_MONITOR] = "monitor or promisc level already set, or stamon is neither 0 nor 1",
	[WLB_H1_E_NOTUP] = "cfg0 is not an up AP, or no BSS is up",
	[WLB_H1_E_NOSLOT] = "no free bsscfg slot",
	[WLB_H1_E_MAC] = "no unique MAC for the new cfg",
	[WLB_H1_E_SIZE] = "the cfg size is out of range",
	[WLB_H1_E_MONDEV] = "a monitor netdev already exists",
	[WLB_H1_E_PUB] = "wl->pub is not wlc->pub",
};

const char *wlb_h1_name(int why)
{
	if (why < 0 || why >= WLB_H1_E_MAX)
		return "?";
	return wlb_h1_names[why];
}

int wlb_h1_check(const struct wlb_found *f)
{
	const struct wlb_h1pre *p = &f->pre;

	if (f->err != WLB_OK)
		return WLB_H1_E_WALK;
	if (p->faults & ~(u32)WLB_PRE_PUBMAC)
		return WLB_H1_E_FAULT;
	if (!p->clear && !f->sh.h1)
		return WLB_H1_E_MONITOR;
	if (!f->cfg[0].up || !f->cfg[0].ap || p->any_up != 1)
		return WLB_H1_E_NOTUP;
	if (f->free_idx <= 0)
		return WLB_H1_E_NOSLOT;
	if (!p->next_ok || p->dup_cfg_mac)
		return WLB_H1_E_MAC;
	if (p->cfg_size < WLB_CFG_SIZE_MIN || p->cfg_size > WLB_CFG_SIZE_MAX)
		return WLB_H1_E_SIZE;
	if (p->wl_mondev)
		return WLB_H1_E_MONDEV;
	if (!f->pub_match)
		return WLB_H1_E_PUB;
	return WLB_H1_OK;
}

int wlb_next_mac(const struct wlb_found *f, int idx, u8 mac[6])
{
	const struct wlb_h1pre *p = &f->pre;
	u8 base[6];
	unsigned int v2, tries, s;
	int zero = 1;

	/* a base that was not read is not a zero base */
	if (p->faults & (WLB_PRE_BASE | WLB_PRE_MASK))
		return -1;
	for (s = 0; s < 6; s++)
		zero &= p->base_mac[s] == 0;
	if (zero) {
		/* 0x1bf558..0x1bf580: from pub + 4, locally administered, + 1 */
		if (p->faults & WLB_PRE_PUBMAC)
			return -1;
		memcpy(base, p->pub_mac, 6);
		base[0] |= 2;
		base[5] = (u8)(base[5] + 1);
	} else {
		memcpy(base, p->base_mac, 6);
	}
	v2 = base[5];
	for (tries = 16; tries; tries--) {
		int hit = 0;

		for (s = 0; s < WLB_MAXBSSCFG; s++) {
			if ((int)s == idx || !f->cfg[s].cfg)
				continue;
			if (!(p->mac_mask & (f->cfg[s].mac[5] ^ v2))) {
				hit = 1;
				break;
			}
		}
		if (!hit) {
			memcpy(mac, base, 5);
			mac[5] = (u8)v2;
			/* stock writes an all-zero MAC and returns -21 */
			if (!(mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]))
				return -1;
			return 0;
		}
		/* 0x1bf544 */
		v2 = (u8)((p->mac_mask & ((v2 + 1) ^ v2)) ^ v2);
	}
	return -1;
}

/*
 * H1b's reads. The stamon object is
 * wlc_stamon_attach's (0x1f8170): + 4 = + 52 the entries, + 8 their size
 * (28 * n, n <= 8), + 12 the count, + 32 the disable time, + 36/+ 44 the two
 * timers, + 40 their armed bits, + 50 the home chanspec. The key table
 * (wlc + 668, 192 u32, wlc_attach 0x18b23c) holds key objects; 1 marks a
 * slot reserved by stamon (the function at 0x1f7d50) or macfltr, and every stock reader
 * tests > 1 before it follows an entry. A key object's ea is at + 0.
 */
static void pb_rd(struct wlb_walk *w, u32 a, u32 off, void *buf, unsigned int n, u32 bit)
{
	if (!a || w->rd(w->ctx, a + off, buf, n))
		w->f->pb.faults |= bit;
}

int wlb_h1b_scan(wlb_read_fn rd, void *ctx, struct wlb_found *f, const u8 *target)
{
	struct wlb_walk w = { rd, ctx, f };
	struct wlb_h1bpre *p;
	u8 b[WLB_ST_ENT_SIZE];
	u32 rsv[WLB_KEYS_N / 32];	/* the key slots that hold 1 */
	u32 v, i, j, n, last;
	int keyed = 0, sh_ok;

	if (!f || !rd || f->err != WLB_OK)
		return -1;
	p = &f->pb;
	memset(p, 0, sizeof(*p));
	memset(rsv, 0, sizeof(rsv));
	f->sh.h1b = 0;
	memset(f->sh.slot, 0xFF, sizeof(f->sh.slot));
	pb_rd(&w, f->wlc, WLB_WLC_OFF_STAMON, b, 4, WLB_PB_STAMON);
	if (!(p->faults & WLB_PB_STAMON))
		p->stamon = le32(b);
	if (!p->stamon)
		p->faults |= WLB_PB_STAMON;
	if (p->stamon) {
		u8 o[52];

		pb_rd(&w, p->stamon, 0, o, sizeof(o), WLB_PB_STOBJ);
		if (!(p->faults & WLB_PB_STOBJ)) {
			p->st_wlc = le32(o + WLB_ST_OFF_WLC);
			p->st_ent = le32(o + WLB_ST_OFF_ENT);
			p->st_size = le32(o + WLB_ST_OFF_SIZE);
			p->st_count = (u16)(o[WLB_ST_OFF_COUNT] | o[WLB_ST_OFF_COUNT + 1] << 8);
			p->st_dtime = le32(o + WLB_ST_OFF_DTIME);
			p->st_tdis = le32(o + WLB_ST_OFF_TDIS);
			p->st_flags = o[WLB_ST_OFF_FLAGS];
			p->st_toff = le32(o + WLB_ST_OFF_TOFF);
			p->st_home = (u16)(o[WLB_ST_OFF_HOME] | o[WLB_ST_OFF_HOME + 1] << 8);
		}
		/* the entries, only where attach puts them and within its cap */
		if (!(p->faults & WLB_PB_STOBJ) && p->st_ent == p->stamon + 52 &&
		    p->st_size && p->st_size % WLB_ST_ENT_SIZE == 0 &&
		    p->st_size <= WLB_ST_ENT_SIZE * WLB_ST_MAXENT) {
			for (i = 0; i < p->st_size / WLB_ST_ENT_SIZE; i++) {
				if (rd(ctx, p->st_ent + WLB_ST_ENT_SIZE * i, b, WLB_ST_ENT_SIZE)) {
					p->faults |= WLB_PB_STENT;
					break;
				}
				if (b[0] | b[1] | b[2] | b[3] | b[4] | b[5] ||
				    (b[WLB_STE_OFF_FLAGS] & 1))
					p->st_dirty++;
				if (b[WLB_STE_OFF_SLOT] != 0xFF)
					p->st_slotted++;
				f->sh.slot[i] = (signed char)b[WLB_STE_OFF_SLOT];
			}
		}
	}
	pb_rd(&w, f->pub, WLB_PUB_OFF_COREREV, b, 4, WLB_PB_PUB);
	if (!(p->faults & WLB_PB_PUB))
		p->corerev = le32(b);
	pb_rd(&w, f->pub, WLB_PUB_OFF_NKEYS, b, 4, WLB_PB_PUB);
	if (!(p->faults & WLB_PB_PUB))
		p->nkeys = le32(b);
	pb_rd(&w, f->pub, WLB_PUB_OFF_TXBF, &p->txbf, 1, WLB_PB_PUB);
	pb_rd(&w, f->pub, WLB_PUB_OFF_UP, &p->up, 1, WLB_PB_PUB);
	/* the TXBF AMT range starts at *(u16 *)(txbf + 58) */
	p->txbf_lo = WLB_TXBF_AMT_LO_DEF;
	pb_rd(&w, f->wlc, WLB_WLC_OFF_TXBF, b, 4, WLB_PB_TXBF);
	if (!(p->faults & WLB_PB_TXBF) && le32(b)) {
		u8 lo[2];

		pb_rd(&w, le32(b), WLB_TXBF_OFF_AMT_LO, lo, 2, WLB_PB_TXBF);
		if (!(p->faults & WLB_PB_TXBF))
			p->txbf_lo = (u32)lo[0] | (u32)lo[1] << 8;
	}
	pb_rd(&w, f->wlc, WLB_WLC_OFF_KEYS, b, 4, WLB_PB_KEYS);
	if (!(p->faults & WLB_PB_KEYS))
		p->keys = le32(b);
	if (!p->keys)
		p->faults |= WLB_PB_KEYS;
	/* the slots the function at 0x1f7d50 reserves: 4 .. nkeys + 3; the key objects
	 * anywhere in 4 .. 191, the stock search's range for an AP cfg
	 * (the function at 0x1d5ee8 0x1d5efc) */
	if (p->keys && !(p->faults & WLB_PB_PUB) && p->nkeys >= 1 &&
	    p->nkeys <= WLB_KEYS_N - WLB_KEYS_FIRST) {
		last = p->nkeys + WLB_KEYS_FIRST - 1;
		for (i = WLB_KEYS_FIRST; i < WLB_KEYS_N; i++) {
			if (rd32(&w, p->keys, 4 * i, &v, 0)) {
				p->faults |= WLB_PB_KEYTAB;
				break;
			}
			if (v == 0) {
				if (i <= last) {
					p->key_free++;
					if (!p->key_first)
						p->key_first = i;
				}
			} else if (v == 1) {
				p->key_rsv += i <= last;
				rsv[i / 32] |= 1u << (i % 32);
			} else if (target) {
				u8 ea[6];

				if (rd(ctx, v + WLB_KEY_OFF_EA, ea, 6)) {
					p->faults |= WLB_PB_KEYTAB;
					break;
				}
				keyed += !memcmp(ea, target, 6);
			}
		}
	}	/* an nkeys out of range is wlb_h1b_check's NKEYS, not a fault */
	n = p->st_size / WLB_ST_ENT_SIZE;
	p->clear = !p->faults && !f->pre.stamon && !(f->pre.faults & WLB_PRE_STAMON) &&
		   p->st_count == 0 && !p->st_dirty && !p->st_slotted && !p->st_flags &&
		   !p->st_home && !p->st_dtime && n >= 1;
	/*
	 * Another user's ENABLE (the function at 0x1f7d50 gave every entry a key
	 * slot, value 1, 0x1f7db4) with nothing listed and no timer. Each entry
	 * must sit on its own reserved slot inside 4 .. nkeys + 3: the stock ADD
	 * then writes the new entry's AMT index = its slot byte (0x1f8b0c).
	 */
	sh_ok = n >= 1 && n <= WLB_ST_MAXENT && p->st_slotted == n;
	for (i = 0; sh_ok && i < n; i++) {
		int s = f->sh.slot[i];
		u32 k = (u32)s + WLB_KEYS_FIRST;

		if (s < 0 || (u32)s >= p->nkeys || k >= WLB_KEYS_N ||
		    !(rsv[k / 32] & 1u << (k % 32)))
			sh_ok = 0;
		for (j = 0; sh_ok && j < i; j++)
			if (f->sh.slot[j] == s)
				sh_ok = 0;
	}
	f->sh.h1b = !p->faults && f->pre.stamon == 1 && !(f->pre.faults & WLB_PRE_STAMON) &&
		    p->st_count == 0 && !p->st_dirty && !p->st_flags && !p->st_home &&
		    !p->st_dtime && sh_ok;
	return p->faults ? -1 : keyed;
}

static const char *const wlb_h1b_names[WLB_H1B_E_MAX] = {
	[WLB_H1B_OK] = "ok",
	[WLB_H1B_E_FAULT] = "a field H1b needs was not read",
	[WLB_H1B_E_CORE] = "corerev <= 39 (RCMTA path not analysed)",
	[WLB_H1B_E_NKEYS] = "the key slot count is out of range",
	[WLB_H1B_E_SHADOW] = "the macfltr AMT shadow is present",
	[WLB_H1B_E_BUSY] = "sta_monitor is neither idle nor another user's empty enabled table",
	[WLB_H1B_E_OBJ] = "the sta_monitor object is not as wlc_stamon_attach builds it",
	[WLB_H1B_E_NOSLOT] = "too few free key slots",
	[WLB_H1B_E_TARGET] = "the target is zero, group or one of this radio's MACs",
	[WLB_H1B_E_KEYED] = "a key on this radio carries the target's address",
	[WLB_H1B_E_DOWN] = "the radio is down",
	[WLB_H1B_E_TXBF] = "our AMT index maps into the TXBF AMT range or onto a reserved one (62/63)",
};

const char *wlb_h1b_name(int why)
{
	if (why < 0 || why >= WLB_H1B_E_MAX)
		return "?";
	return wlb_h1b_names[why];
}

int wlb_h1b_check(const struct wlb_found *f, const u8 target[6], int keyed)
{
	const struct wlb_h1bpre *p = &f->pb;
	unsigned int i, n;

	if (f->err != WLB_OK || p->faults || keyed < 0)
		return WLB_H1B_E_FAULT;
	if (p->corerev <= WLB_COREREV_AMT)
		return WLB_H1B_E_CORE;
	if (p->nkeys < 1 || p->nkeys > WLB_KEYS_N - WLB_KEYS_FIRST)
		return WLB_H1B_E_NKEYS;
	if (f->amt_shadow)
		return WLB_H1B_E_SHADOW;
	if (!p->up)
		return WLB_H1B_E_DOWN;
	n = p->st_size / WLB_ST_ENT_SIZE;
	if (p->st_wlc != f->wlc || p->st_ent != p->stamon + 52 || !n ||
	    p->st_size % WLB_ST_ENT_SIZE || n > WLB_ST_MAXENT || !p->st_tdis || !p->st_toff)
		return WLB_H1B_E_OBJ;
	if (!p->clear && !f->sh.h1b)
		return WLB_H1B_E_BUSY;
	if (f->sh.h1b) {
		/* no key slot is taken; the stock ADD gives our ea the
		 * first entry without one (the function at 0x1f80ec), entry 0 of the
		 * empty table, whose slot byte is our AMT index; below the TXBF
		 * range and below the reserved 62/63 (the walk-time
		 * twin of h1b_recheck_locked's bound) */
		if ((u32)f->sh.slot[0] >= p->txbf_lo || f->sh.slot[0] >= WLB_AMT_RESERVED_LO)
			return WLB_H1B_E_TXBF;
	} else {
		if (p->key_free < n + WLB_H1B_KEY_MARGIN || !p->key_first)
			return WLB_H1B_E_NOSLOT;
		if (p->key_first - WLB_KEYS_FIRST >= p->txbf_lo)
			return WLB_H1B_E_TXBF;
	}
	if (!target)		/* H0b: the target-independent verdict */
		return WLB_H1B_OK;
	if (!(target[0] | target[1] | target[2] | target[3] | target[4] | target[5]) ||
	    (target[0] & 1) || !memcmp(target, f->pre.pub_mac, 6) ||
	    (f->pre.next_ok && !memcmp(target, f->pre.next_mac, 6)))
		return WLB_H1B_E_TARGET;
	for (i = 0; i < WLB_MAXBSSCFG; i++)
		if (f->cfg[i].cfg && !memcmp(target, f->cfg[i].mac, 6))
			return WLB_H1B_E_TARGET;
	if (keyed)
		return WLB_H1B_E_KEYED;
	return WLB_H1B_OK;
}

static int hexval(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

int wlb_parse_mac(const char *s, u8 mac[6])
{
	unsigned int i;

	if (!s || !mac)
		return -1;
	for (i = 0; i < 6; i++) {
		int h = hexval(s[3 * i]), l = h < 0 ? -1 : hexval(s[3 * i + 1]);

		if (h < 0 || l < 0)
			return -1;
		if (s[3 * i + 2] != (i == 5 ? '\0' : ':'))
			return -1;
		mac[i] = (u8)(h << 4 | l);
	}
	return 0;
}
