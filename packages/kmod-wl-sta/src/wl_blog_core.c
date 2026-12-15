// SPDX-License-Identifier: GPL-2.0
/*
 * wl_blog_core.c - portable per-frame Blog decision for wlsta0.
 * See wl_blog_core.h. No kernel or libc dependency beyond memcpy.
 */
#include "wl_blog_core.h"

#ifdef __KERNEL__
#include <linux/string.h>
#else
#include <string.h>
#endif

#define ETH_HDR		14
#define IP6_HDR		40
#define TCP_MIN		20
#define PROTO_TCP	6
#define NH_FRAG		44	/* IPv6 Fragment extension header */

static u16 be16(const u8 *p) { return (u16)((p[0] << 8) | p[1]); }

enum wl_blog_rx_verdict wl_blog_rx_classify(const u8 *eth, u32 len,
					    struct wl_blog_tcp_tuple *t)
{
	const u8 *ip;
	u32 plen;
	u16 etype;

	if (!eth || len < ETH_HDR || (eth[0] & 0x01))
		return WLB_RX_BLOG;		/* runt or group-addressed */
	etype = be16(eth + 12);
	ip = eth + ETH_HDR;
	plen = len - ETH_HDR;

	if (etype == 0x0800) {
		u32 ihl;

		if (plen < 20 || (ip[0] >> 4) != 4)
			return WLB_RX_BLOG;
		ihl = (u32)(ip[0] & 0x0f) * 4;
		if (ihl < 20 || plen < ihl)
			return WLB_RX_BLOG;
		if (ip[16] >= 224)		/* multicast, broadcast, class E */
			return WLB_RX_BLOG;
		if (be16(ip + 6) & 0x3fff)	/* MF or a fragment offset */
			return WLB_RX_SKIP_FRAG;
		if (ip[9] != PROTO_TCP || plen < ihl + TCP_MIN)
			return WLB_RX_BLOG;
		if (t) {
			memset(t, 0, sizeof(*t));
			t->family = 4;
			memcpy(t->saddr, ip + 12, 4);
			memcpy(t->daddr, ip + 16, 4);
			memcpy(t->sport, ip + ihl, 2);
			memcpy(t->dport, ip + ihl + 2, 2);
		}
		return WLB_RX_TCP_LOOKUP;
	}
	if (etype == 0x86dd) {
		if (plen < IP6_HDR || (ip[0] >> 4) != 6)
			return WLB_RX_BLOG;
		if (ip[24] == 0xff)		/* multicast destination */
			return WLB_RX_BLOG;
		if (ip[6] == NH_FRAG)
			return WLB_RX_SKIP_FRAG;
		/* TCP straight after the fixed header only; extension headers
		 * keep the Blog (the LOCAL_IN release still covers them). */
		if (ip[6] != PROTO_TCP || plen < IP6_HDR + TCP_MIN)
			return WLB_RX_BLOG;
		if (t) {
			memset(t, 0, sizeof(*t));
			t->family = 6;
			memcpy(t->saddr, ip + 8, 16);
			memcpy(t->daddr, ip + 24, 16);
			memcpy(t->sport, ip + IP6_HDR, 2);
			memcpy(t->dport, ip + IP6_HDR + 2, 2);
		}
		return WLB_RX_TCP_LOOKUP;
	}
	return WLB_RX_BLOG;			/* ARP, EAPOL, VLAN, ... */
}

const char *wl_blog_rx_verdict_name(enum wl_blog_rx_verdict v)
{
	switch (v) {
	case WLB_RX_BLOG:	return "BLOG";
	case WLB_RX_SKIP_FRAG:	return "SKIP_FRAG";
	case WLB_RX_TCP_LOOKUP:	return "TCP_LOOKUP";
	}
	return "?";
}
