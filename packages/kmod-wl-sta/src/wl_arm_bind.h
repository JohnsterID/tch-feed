/* SPDX-License-Identifier: GPL-2.0 */
/*
 * kmod-wl-sta: find the live wl.ko instance behind a net_device and
 * check it, read-only. Portable: it reads wl.ko memory only
 * through the caller's reader. In the kernel that refuses anything but aligned
 * lowmem and then uses probe_kernel_read() (which recovers from translation
 * and permission faults, not from an external abort); in the host tests it is
 * an arena.
 *
 * Offsets are for wl.ko 7.14.170.43, sha256 8068bdd8...636a (from its code):
 *   wl_dslcpe_probe 0x1210 (the PCI probe of a NIC-mode radio, the DJA0230's
 *     wl0): after wl_pci_probe it copies the netdev's 0xdc-byte ops into.
 * LANCHOR0 0x39ea48 (0x1270), points dev + 436 at the copy (0x1278) and
 *     puts wl_dslcpe_ioctl 0x1150 in its ndo_do_ioctl slot, + 40 (0x1290);
 *     wl_dslcpe_ioctl answers SIOCDEVPRIVATE + 1..15 itself and hands every
 *     other command to wl_ioctl(dev, ifr, cmd) (0x11f0), so the walk below is
 *     the same for both (seen on a DJA0230);
 *   wl_ioctl 0x1736cc: wlif = *(dev + 1216), wl = *(wlif + 8), the -100 guard
 *     on *(wl + 16), wlc_ioctl(*(wl + 8), ..., *(wlif + 16)), the error code at
 *     *(wl + 4) + 104, the buffer freed with *(wl + 12), WL_LOCK at wl + 472/36/20;
 *   wlc_bsscfg_free 0x1c0490: wlc + 4 = osh, wlc + 8 = wl (wl_del_if), wlc + 604
 *     the bsscfg array (16 slots, wlc_bsscfg_get_free_idx 0x1c0434), wlc + 608
 *     the primary cfg;
 *   the cfg init body 0x1c13c4: cfg + 0 = wlc, + 6 = _ap, + 12 = wlcif,
 *     + 210..215 = the MAC; wlc_bsscfg_alloc 0x1c1784: + 68 = the index.
 *
 * The reads H1 needs first, still read-only:
 *   _wlc_ioctl case 108 (0x18f37c/0x18f380): u8 wlc + 0x202 = (value != 0),
 *     u32 wlc + 0x1FC = value; wlc + 0x660 = the monitor context (osl_malloc,
 *     wlc_monitor_attach 0x1e0bfc), u32 promisc level at + 4
 *     (wlc_monitor_get_mctl_promisc_bits 0x1e0d00);
 *   u8 pub + 0xF6: the stamon enable flag (wlc_recv 0x21aa40, the function at 0x2195e8);
 *   the function at 0x1bf44c (the MAC a non-primary cfg gets): u8 base[6] at wlc + 612, and if
 *     it is all 0 the base is set from pub + 4 with the locally-administered
 *     bit and last byte + 1 (0x1bf558..0x1bf580, a write the stock alloc does,
 *     not the probe); u8 mask at wlc + 1267; only the last byte is varied;
 *   the function at 0x1bf868 (cfg malloc, 0x1bf884): the cfg size is u32 *(*(wlc + 296) + 4),
 *     set to 1096 by wlc_bsscfg_attach 0x1bfd90 (osl_mallocz) plus the cubbies;
 *   u8 pub + 0x3B: "any STA associated or any AP BSS up" (the function at 0x1a6c94, from
 *     wlc_bss_up/wlc_ap_down); with it 0 and monitor set, wlc_recvdata frees
 *     even frames to a local cfg (0x21a0d4), so H1 needs it 1.
 */
#ifndef WL_ARM_BIND_H
#define WL_ARM_BIND_H

#ifdef __KERNEL__
#include <linux/types.h>
#else
#include <stddef.h>
#include <stdint.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
#endif

#define WLB_DEV_OFF_PRIV	1216	/* netdev_priv(dev) - dev on 4.1.52 */
#define WLB_WLIF_OFF_WL		8
#define WLB_WLIF_OFF_WLCIF	16	/* 0 for the primary interface (stock
					 * wlc_bsscfg_find_by_wlcif maps 0 to cfg0) */
#define WLB_WL_OFF_PUB		4
#define WLB_WL_OFF_WLC		8
#define WLB_WL_OFF_OSH		12
#define WLB_WL_OFF_GATE		16	/* wl_ioctl returns -100 if 0 */
#define WLB_WL_OFF_SEM		20
#define WLB_WL_OFF_LOCK		36
#define WLB_WL_OFF_DISPATCH	472	/* u8: passivemode == 0 */
#define WLB_WLC_OFF_PUB		0
#define WLB_WLC_OFF_OSH		4
#define WLB_WLC_OFF_WL		8
#define WLB_WLC_OFF_MONITOR	508	/* 0x1FC: the WLC_SET_MONITOR value */
#define WLB_WLC_OFF_MON_ON	514	/* 0x202, u8: WLC_SET_MONITOR value != 0 */
#define WLB_WLC_OFF_CFGINFO	296	/* bsscfg module info; cfg size at + 4 */
#define WLB_CFGINFO_OFF_SIZE	4
#define WLB_WLC_OFF_MACBASE	612	/* u8[6]: base of derived cfg MACs */
#define WLB_WLC_OFF_MACMASK	1267	/* u8: bits of the last byte varied */
#define WLB_WLC_OFF_MONCTX	1632	/* 0x660: monitor context (a pointer) */
#define WLB_MONCTX_OFF_LEVEL	4	/* u32: monitor_promisc_level */
#define WLB_PUB_OFF_ETHER	4	/* u8[6]: the radio's own address */
#define WLB_PUB_OFF_STAMON	246	/* 0xF6, u8: sta_monitor enabled */
#define WLB_PUB_OFF_ANYUP	59	/* 0x3B, u8: any STA associated or AP BSS up */
#define WLB_WL_OFF_MONDEV	108	/* struct net_device *: wl_set_monitor's netdev */
#define WLB_CFG_SIZE_MIN	1096	/* wlc_bsscfg_attach's base size */
#define WLB_CFG_SIZE_MAX	8192	/* sanity bound for H1 */
#define WLB_WLC_OFF_BSSCFG	604	/* bsscfg_t *bsscfg[16] (a pointer) */
#define WLB_WLC_OFF_CFG		608	/* the primary bsscfg */
#define WLB_WLC_OFF_AMT_SHADOW	1828	/* AMT slot-usage shadow (a pointer) */
/* H1b, the sta_monitor (stamon) entry */
#define WLB_WLC_OFF_STAMON	1628	/* stamon object (a pointer) */
#define WLB_WLC_OFF_KEYS	668	/* u32 keys[192]: key objects, 1 = reserved */
#define WLB_WLC_OFF_BAND	32	/* wlc->band; bandunit at + 4 (wlc_scbfind) */
#define WLB_PUB_OFF_COREREV	16	/* u32 d11 corerev: > 39 = the AMT path */
#define WLB_PUB_OFF_NKEYS	188	/* u32 hardware key slots: 61 on corerev > 39 */
#define WLB_PUB_OFF_TXBF	259	/* u8: wlc_set_addrmatch also calls txfbf (1 on corerev > 39) */
#define WLB_PUB_OFF_UP		24	/* u8 pub->up: the sta_monitor iovar (flag 0x40) needs it
					 * (wlc_iovar_check 0x1796ec) */
#define WLB_WLC_OFF_TXBF	1684	/* txbf object (wlc_txbf_attach 0x2037b8) */
#define WLB_TXBF_OFF_AMT_LO	58	/* u16: first TXBF AMT index (34, 0x203910) */
#define WLB_TXBF_AMT_LO_DEF	34	/* the attach value, when there is no txbf object */
#define WLB_AMT_RESERVED_LO	62	/* AMT 62 = BSSID, 63 = primary self-MAC (wl_glue.c
					 * ARM_AMT_RESERVED_SLOT) */
#define WLB_KEYS_N		192	/* wlc_attach 0x18b23c: 768 bytes */
#define WLB_KEYS_FIRST		4	/* [0..3] are the default keys */
#define WLB_KEY_OFF_EA		0	/* key object: ea (wlc_key_add_bssid) */
#define WLB_ST_OFF_WLC		0
#define WLB_ST_OFF_ENT		4	/* = stamon + 52 */
#define WLB_ST_OFF_SIZE		8	/* bytes; 28 * n, n = 4 unless nvram max_stamon_entry */
#define WLB_ST_OFF_COUNT	12	/* u16 entries in use (deleted ones included) */
#define WLB_ST_OFF_DTIME	32	/* u32 disable time (ms; 0 = no disable timer) */
#define WLB_ST_OFF_TDIS		36	/* the "stamon_disable" timer */
#define WLB_ST_OFF_FLAGS	40	/* u8: bit 0 disable timer armed, bit 1 offchan */
#define WLB_ST_OFF_TOFF		44	/* the "stamon_offchannel" timer */
#define WLB_ST_OFF_HOME		50	/* u16 home chanspec while off channel */
#define WLB_ST_ENT_SIZE		28
#define WLB_ST_MAXENT		8	/* wlc_stamon_attach caps n at 8 */
#define WLB_STE_OFF_EA		0
#define WLB_STE_OFF_SLOT	6	/* s8 key slot - 4 (= AMT index), -1 none */
#define WLB_STE_OFF_CHSPEC	12	/* u16 */
#define WLB_STE_OFF_OFFTIME	16	/* u32 offchan time: 0 = never off channel */
#define WLB_STE_OFF_FLAGS	20	/* u32: bit 0 deleted (the watchdog clears it) */
#define WLB_COREREV_AMT		39	/* corerev > 39: AMT + amtinfo, not RCMTA */
#define WLB_CFG_OFF_WLC		0
#define WLB_CFG_OFF_UP		4	/* BSS_UP */
#define WLB_CFG_OFF_ENABLE	5
#define WLB_CFG_OFF_AP		6
#define WLB_CFG_OFF_WLCIF	12
#define WLB_CFG_OFF_IDX		68
#define WLB_CFG_OFF_ETHER	210
#define WLB_MAXBSSCFG		16

/* Reader: copy n bytes at address addr into buf; 0, or nonzero on a fault. */
typedef int (*wlb_read_fn)(void *ctx, u32 addr, void *buf, unsigned int n);

/* First failed check (0 = all passed). */
enum {
	WLB_OK = 0,
	WLB_E_ARGS,		/* NULL dev or reader */
	WLB_E_NOT_WL,		/* the netdev's ioctl is neither wl_ioctl nor wl_dslcpe_ioctl */
	WLB_E_READ,		/* a read faulted */
	WLB_E_WLIF,		/* *(dev + priv) is 0 */
	WLB_E_WL,		/* wlif->wl is 0, or its wl_ioctl guard word is 0 */
	WLB_E_WLC,		/* wl->wlc is 0 */
	WLB_E_BACKPTR,		/* wlc->wl != wl */
	WLB_E_OSH,		/* wlc->osh != wl->osh */
	WLB_E_CFGARR,		/* the bsscfg array or the primary cfg is 0 */
	WLB_E_CFG0,		/* bsscfg[0] != the primary cfg, or cfg0->wlc != wlc */
	WLB_E_MAC,		/* the primary cfg's MAC is not the netdev's */
	WLB_E_SLOT,		/* a listed cfg's ->wlc or index does not match its slot */
	WLB_E_MAX
};

struct wlb_cfg {
	u32 cfg;		/* 0 = free slot */
	u32 wlcif;
	u8 up, enable, ap, idx;
	u8 mac[6];
};

struct wlb_found {
	int err;		/* WLB_OK or the first failed check */
	int read_fail_at;	/* the check whose read faulted (WLB_E_*) */
	u32 dev, wlif, wl, wlc, wlcif, pub, osh, cfgarr, cfg0;
	u32 wl_pub;		/* *(wl + 4), compared with wlc->pub */
	int pub_match;		/* informational: wl->pub == wlc->pub */
	u8 dispatch;		/* wl + 472: 1 = spinlock WL_LOCK, 0 = semaphore */
	u8 via_dslcpe;		/* the netdev's ioctl was wl_dslcpe_ioctl (in dispatch's padding) */
	u32 monitor;		/* wlc + 508 */
	u32 amt_shadow;		/* wlc + 1828 */
	int free_idx;		/* first free slot >= 1, or -1 */
	unsigned int ncfg, nap, nup;
	struct wlb_cfg cfg[WLB_MAXBSSCFG];
	/* read after the walk passed (offsets above stay as they were) */
	struct wlb_h1pre {
		u32 faults;	/* WLB_PRE_* bits whose read faulted (or had no pointer) */
		u8 mon_on;	/* wlc + 0x202 */
		u8 stamon;	/* pub + 0xF6 */
		u8 mac_mask;	/* wlc + 1267 */
		u8 base_mac[6];	/* wlc + 612..617 */
		u8 pub_mac[6];	/* pub + 4 (used only if base_mac is all 0) */
		u32 monctx;	/* wlc + 0x660 */
		u32 promisc_level; /* *(monctx + 4) */
		u32 cfginfo;	/* wlc + 296 */
		u32 cfg_size;	/* *(cfginfo + 4) */
		int dup_cfg_mac; /* pairs of listed cfgs with the same MAC */
		int next_ok;	/* the function at 0x1bf44c would give free_idx a MAC */
		u8 next_mac[6];	/* that MAC (never printed) */
		int clear;	/* monitor, mon_on, level, stamon all 0 and read */
		u8 any_up;	/* pub + 0x3B */
		u32 wl_mondev;	/* wl + 108: a monitor netdev exists */
	} pre;
	/* what H1b needs, read after the walk passed */
	struct wlb_h1bpre {
		u32 faults;	/* WLB_PB_* bits whose read faulted (or had no pointer) */
		u32 stamon;	/* wlc + 1628 */
		u32 st_wlc, st_ent, st_size, st_dtime, st_tdis, st_toff;
		u16 st_count, st_home;
		u8 st_flags;
		u8 st_dirty;	/* entries with an ea or the deleted bit */
		u8 txbf;	/* pub + 259 */
		u32 corerev;	/* pub + 16 */
		u32 nkeys;	/* pub + 188 */
		u32 keys;	/* wlc + 668 */
		u32 key_free;	/* entries == 0 in 4 .. nkeys + 3 */
		u32 key_rsv;	/* entries == 1 there (reserved by stamon or macfltr) */
		u32 key_first;	/* the lowest free slot there (0 = none): ENABLE gives it to
				 * entry 0, whose AMT index is key_first - 4 */
		u32 txbf_lo;	/* the first TXBF AMT index */
		u8 up;		/* pub + 24 */
		u8 st_slotted;	/* entries whose slot byte is not -1 */
		int clear;	/* the stamon object is idle and every read worked */
	} pb;
	/*
	 * sta_monitor enabled by another user. The
	 * stock hostapd turns uci monitor_unassoc_station_state=1 (the stock
	 * default) into an ENABLE and keeps
	 * it; its table is empty except while a ubus monitor request runs.
	 * Appended here, so every offset above stays as it was.
	 */
	struct wlb_shared {
		int h1;		/* as pre.clear, but pub + 0xF6 reads 1: H1a may attach and leaves it alone */
		int h1b;	/* enabled, no entry, no timer, every entry on its own reserved key slot:
				 * H1b may ADD (and only DEL at its undo) */
		signed char slot[WLB_ST_MAXENT];	/* each entry's slot byte (-1 none) */
	} sh;
};

enum {
	WLB_PB_STAMON = 1 << 0,	/* the pointer read, or 0 */
	WLB_PB_STOBJ = 1 << 1,	/* the stamon object's fields */
	WLB_PB_STENT = 1 << 2,	/* its entries */
	WLB_PB_PUB = 1 << 3,	/* corerev, nkeys, txbf */
	WLB_PB_KEYS = 1 << 4,	/* the key table pointer, or 0 */
	WLB_PB_KEYTAB = 1 << 5,	/* its entries */
	WLB_PB_TXBF = 1 << 6,	/* the txbf object's AMT bound */
};

/* Why H1b would refuse; WLB_H1B_OK = it may go (after wlb_h1_check). */
enum {
	WLB_H1B_OK = 0,
	WLB_H1B_E_FAULT,	/* a field H1b needs was not read */
	WLB_H1B_E_CORE,		/* corerev <= 39 (the RCMTA path, not analysed) */
	WLB_H1B_E_NKEYS,	/* pub + 188 outside 1..188 */
	WLB_H1B_E_SHADOW,	/* wlc + 1828 set: macfltr, where a reserved slot is dereferenced */
	WLB_H1B_E_BUSY,		/* the stamon object is neither idle nor another user's enabled, empty table */
	WLB_H1B_E_OBJ,		/* the stamon object does not look like wlc_stamon_attach's */
	WLB_H1B_E_NOSLOT,	/* fewer free key slots than stamon entries plus a margin */
	WLB_H1B_E_TARGET,	/* the target is zero, group, or one of the radio's own MACs */
	WLB_H1B_E_KEYED,	/* a key object carries the target's address */
	WLB_H1B_E_DOWN,		/* pub + 24 (up) is 0 */
	WLB_H1B_E_TXBF,		/* our AMT index would fall in the TXBF range,
				 * or, shared mode, on the reserved 62/63 */
	WLB_H1B_E_MAX
};

/* free key slots H1b leaves the household AP after ENABLE's reservation */
#define WLB_H1B_KEY_MARGIN	16

/*
 * Read H1b's fields after a passed walk, and with target set also
 * every key object's ea; returns the number of key objects whose ea is the
 * target (or -1 when a read failed). Reads only.
 */
int wlb_h1b_scan(wlb_read_fn rd, void *ctx, struct wlb_found *f, const u8 *target);

/* H1b's preconditions on what wlb_find and wlb_h1b_scan read; with target
 * NULL only the target-independent ones (the H0b line). It passes
 * either on an idle table (pb.clear: H1b ENABLEs and DISABLEs itself) or on
 * another user's enabled, empty one (sh.h1b: ADD and DEL only). */
int wlb_h1b_check(const struct wlb_found *f, const u8 target[6], int keyed);
const char *wlb_h1b_name(int why);

/* "aa:bb:cc:dd:ee:ff" (two hex digits per octet, ':' only) -> 0, else -1 */
int wlb_parse_mac(const char *s, u8 mac[6]);

enum {
	WLB_PRE_MON_ON = 1 << 0,
	WLB_PRE_STAMON = 1 << 1,
	WLB_PRE_MASK = 1 << 2,
	WLB_PRE_BASE = 1 << 3,
	WLB_PRE_PUBMAC = 1 << 4,
	WLB_PRE_MONCTX = 1 << 5,	/* the pointer read, or 0 */
	WLB_PRE_LEVEL = 1 << 6,
	WLB_PRE_CFGINFO = 1 << 7,	/* the pointer read, or 0 */
	WLB_PRE_SIZE = 1 << 8,
	WLB_PRE_ANYUP = 1 << 9,
	WLB_PRE_MONDEV = 1 << 10,
};

/* Why H1 would refuse this radio; WLB_H1_OK = it may go. */
enum {
	WLB_H1_OK = 0,
	WLB_H1_E_WALK,		/* the walk did not pass */
	WLB_H1_E_FAULT,		/* a field H1 needs was not read */
	WLB_H1_E_MONITOR,	/* monitor, mon_on or promisc level is set, or stamon is neither 0 nor 1 */
	WLB_H1_E_NOTUP,		/* cfg0 is not an up AP, or pub + 0x3B is 0 */
	WLB_H1_E_NOSLOT,	/* no free bsscfg slot */
	WLB_H1_E_MAC,		/* no derived MAC, or two cfgs already share one */
	WLB_H1_E_SIZE,		/* the cfg size is outside 1096..8192 */
	WLB_H1_E_MONDEV,	/* wl + 108: a monitor netdev exists or is being deleted */
	WLB_H1_E_PUB,		/* wl->pub is not wlc->pub */
	WLB_H1_E_MAX
};

/*
 * Walk dev -> wlif -> wl -> wlc -> the bsscfg array and check every link.
 * dev_ioctl: the netdev's ndo_do_ioctl; wl_ioctl_addr: kallsyms "wl_ioctl";
 * dslcpe_ioctl_addr: kallsyms "wl_dslcpe_ioctl" (0 if absent); dev_mac:
 * dev->dev_addr. Writes nothing to wl.ko memory. Returns f->err.
 */
int wlb_find(wlb_read_fn rd, void *ctx, u32 dev, u32 dev_ioctl,
	     u32 wl_ioctl_addr, u32 dslcpe_ioctl_addr, const u8 dev_mac[6],
	     struct wlb_found *f);

const char *wlb_err_name(int err);

/*
 * the function at 0x1bf44c's choice for a cfg in slot idx (0x1bf474..0x1bf548), from what
 * wlb_find read: start from base[5] (or the pub-derived base when base is all
 * 0), skip slot idx, and while a listed cfg's last MAC byte equals the
 * candidate under the mask, step the candidate within the mask; at most 16
 * tries. Returns 0 and the MAC, or -1 when the stock rule finds none (always
 * with a zero mask and another cfg present), lands on an all-zero MAC (-21 in
 * stock), or a field it needs was not read. With no MAC found the stock
 * wlc_bsscfg_alloc does not fail: the cfg keeps the address it copied in first
 * (pub + 4 for a NULL ea, the radio's own MAC), so H1 must refuse;
 * an ea H1 passed in would be replaced whenever a
 * candidate exists, so H1 passes NULL.
 */
int wlb_next_mac(const struct wlb_found *f, int idx, u8 mac[6]);

/* H1's preconditions on what wlb_find read (no read of its own). */
int wlb_h1_check(const struct wlb_found *f);
const char *wlb_h1_name(int why);

#endif
