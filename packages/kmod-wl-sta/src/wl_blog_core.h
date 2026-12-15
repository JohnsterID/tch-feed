/* SPDX-License-Identifier: GPL-2.0 */
/*
 * wl_blog_core.h - portable per-frame decisions for the wlsta0 Blog/fcache
 * hooks.
 *
 * The kernel glue (wl_glue.c) calls blog_sinit() on each 802.3 frame it
 * delivers up wlsta0, so routed STA traffic is learnt and then forwarded by
 * the Broadcom software flow cache. A frame that ends in a LOCAL socket must
 * not keep a Blog: stock tcp_v4_rcv only releases Blogs whose receive PHY is
 * ENET/EPON/GPON/XTM, and TCP coalescing (kfree_skb_partial) and IP
 * reassembly free skbs without blog_free(), which leaks the Blog until the
 * pool is exhausted router-wide.
 *
 * This file holds the kernel-free part of that decision so it can be unit
 * tested natively and under qemu-arm: parse the Ethernet frame and say
 * whether to Blog it, skip the Blog (IP fragment), or ask the glue to look up
 * an established local TCP socket (whose segments then skip the Blog; the
 * lookup is NAT-safe, unlike a "destination is a local address" test).
 * Only the linear bytes passed in are read.
 */
#ifndef WL_STA_BLOG_CORE_H
#define WL_STA_BLOG_CORE_H

#ifdef __KERNEL__
#include <linux/types.h>
#else
#include <stdint.h>
#include <stddef.h>
typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
#endif

enum wl_blog_rx_verdict {
	WLB_RX_BLOG = 0,	/* blog_sinit() it (forwarding candidate) */
	WLB_RX_SKIP_FRAG,	/* IPv4/IPv6 fragment: deliver without a Blog */
	WLB_RX_TCP_LOOKUP,	/* TCP: no Blog if an established local socket matches */
};

/* The 4-tuple of a TCP segment, as the bytes appear on the wire (addresses
 * and ports in network order), for __inet_lookup_established /
 * __inet6_lookup_established. */
struct wl_blog_tcp_tuple {
	int family;		/* 4 or 6 */
	u8  saddr[16];
	u8  daddr[16];
	u8  sport[2];
	u8  dport[2];
};

/* Classify one Ethernet II frame (dst MAC first). Group-addressed frames,
 * VLAN-tagged frames, non-IP frames and anything too short to parse get
 * WLB_RX_BLOG (stock behaviour); only well-formed IPv4/IPv6 unicast frames
 * can get another verdict. `t` is filled for WLB_RX_TCP_LOOKUP. */
enum wl_blog_rx_verdict wl_blog_rx_classify(const u8 *eth, u32 len,
					    struct wl_blog_tcp_tuple *t);

const char *wl_blog_rx_verdict_name(enum wl_blog_rx_verdict v);

#endif /* WL_STA_BLOG_CORE_H */
