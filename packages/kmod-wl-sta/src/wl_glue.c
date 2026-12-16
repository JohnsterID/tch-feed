// SPDX-License-Identifier: GPL-2.0
/*
 * wl_glue.c - kernel glue for kmod-wl-sta.
 *
 * Maps the portable MLME core (mlme_core.c) onto the AP-only wl.ko
 * (7.14.170.43, 8068bdd8...) internals, which it resolves at load time from
 * the already-loaded wl.ko via kallsyms_lookup_name() (exported on 4.1.52).
 *
 * SAFETY MODEL
 * ------------
 * Default load (arm=0): RESOLVE every borrowed wl.ko primitive + required
 * kernel symbol, run a self-check, log coverage, and stay resident INERT. It
 * registers no netdev, allocates no bsscfg, and CALLS NO wl.ko internal and
 * touches NO hardware. rmmod is clean.
 *
 * arm=1 allows the stages below; modinfo says what each of them needs. Each
 * checks what it needs first, refuses with the reason in the kernel log, and
 * is undone in reverse at rmmod. The comments name them after their parameters:
 *   H0b  probe=1  find the radio's live wl.ko state and print it, read-only;
 *   H1a  h1=1     a station configuration of our own and a receive tap;
 *   H1b  h1b=1    the target AP's entry in the radio's station monitor;
 *   H1c  h1c=1    a diagnostic: directed Probe Requests, no join;
 *   H2   h2=1     join the target AP as a client, on wlsta0.
 * arm=1 alone resolves the symbols and starts nothing.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kallsyms.h>
#include <linux/jiffies.h>
#include <linux/string.h>
#include <linux/netdevice.h>
#include <linux/etherdevice.h>
#include <linux/skbuff.h>
#include <linux/miscdevice.h>
#include <linux/fs.h>
#include <linux/poll.h>
#include <linux/uaccess.h>
#include <linux/wait.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>
#include <linux/semaphore.h>
#include <linux/timer.h>
#include <linux/workqueue.h>
#include <linux/sched.h>
#include <linux/ktime.h>
#include <linux/if.h>
#include <linux/if_arp.h>
#include <linux/notifier.h>
#include <linux/delay.h>
#include <linux/rtnetlink.h>
#include <linux/sockios.h>
#include <linux/capability.h>
#include <net/net_namespace.h>

#include <linux/atomic.h>
#include <linux/bottom_half.h>

/*
 * Broadcom Blog/fcache hooks on wlsta0, built
 * when the kernel has the BSP's Blog + NBuff support (the stock 4.1.52 does).
 */
#if defined(CONFIG_BCM_KF_BLOG) && defined(CONFIG_BLOG) && defined(CONFIG_BCM_KF_NBUFF)
#define WLSTA_BLOG 1
#include <linux/blog.h>
#include <linux/nbuff.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <net/inet_hashtables.h>
#include <net/inet6_hashtables.h>
#include <net/tcp.h>
#endif

#include "mlme_core.h"
#include "sim_ap.h"
#include "sim_crypto.h"
#include "wl_ioctl_core.h"
#include "wl_arm_core.h"
#include "wl_arm_pmf.h"
#include "wl_blog_core.h"
#include "wl_sim2_core.h"
#include "wl_arm_bind.h"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("JohnsterID");
MODULE_DESCRIPTION("STA MLME shim for AP-only wl.ko (resolve + self-check by default; arm=/sim= gated)");
MODULE_VERSION("2026.12.15-1");

static int arm;
module_param(arm, int, 0444);
MODULE_PARM_DESC(arm, "0 = only check that the stock wl.ko symbols resolve, then stay inert (default); 1 = allow the radio options probe=, h1= and tx_rate= (alone it starts nothing)");

/*
 * With arm=1, probe=1 finds the live wl.ko
 * instance behind `ifname` and checks it, read-only (every read through
 * probe_kernel_read, no lock taken, nothing written), prints what it found and
 * stays inert. Nothing is bound: this is step H0b.
 */
static int wlsta_probe;
module_param_named(probe, wlsta_probe, int, 0444);
MODULE_PARM_DESC(probe, "with arm=1: 1 = read-only check of the radio behind ifname (find the stock driver's state and print it; nothing written, nothing bound)");

/*
 * With arm=1, h1=1 is step H1a on
 * `ifname`: after the probe's walk and H1's checks, under WL_LOCK, a station
 * bsscfg from the stock wlc_bsscfg_alloc (flags 0x800: own wlcif, no netdev,
 * ap 0), refused on a duplicate MAC; the monitor fields set directly
 * (wlc + 0x1FC = 3 only) and the stock wl_set_monitor(wl, 3) for
 * the radiotap netdev, so no WLC_SET_MONITOR and no maccontrol write; a
 * counting-only tap on that netdev. No stamon entry, no scan, no TX. rmmod
 * undoes it in reverse.
 */
static int wlsta_h1;
module_param_named(h1, wlsta_h1, int, 0444);
MODULE_PARM_DESC(h1, "with arm=1: 1 = add a station configuration and a receive tap on the radio behind ifname (the tap only counts frames unless h2=1); undone at unload");

/*
 * With h1=1, h1b=1 is step H1b: after
 * H1a's attach, under the same WL_LOCK hold, the stock wlc_stamon_sta_config
 * ADD (chanspec 0: the current channel, off-channel time 0) of `target` and
 * ENABLE, which reserves free key slots (value 1, skipped by every stock key
 * reader) and writes the target's A2 AMT entry (attr 0x8004, amtinfo 0x400):
 * an AMT/shm write as for any client key, not maccontrol. Refused unless the
 * stamon object is idle, the macfltr AMT shadow is absent, corerev > 39, enough
 * key slots stay free and the target is no MAC, station or key of this radio.
 * The tap counts the target's frames. rmmod: DISABLE, DEL, and a wait for the
 * stock watchdog to clear the deleted entry, before H1a's undo. ENABLE writes
 * the AMT entry inside the stock call, so the checks after it can only undo:
 * the checks before it (idle object, free slots below the TXBF range, no
 * shadow, radio up) are what keep that write to a free slot.
 */
static int wlsta_h1b;
module_param_named(h1b, wlsta_h1b, int, 0444);
MODULE_PARM_DESC(h1b, "with h1=1: 1 = add target to the radio's station monitor on the current channel, so its frames reach the tap; undone at unload");

/*
 * Link loss. While associated (RUN), a frame
 * from the AP (any frame whose TA is the joined BSSID: Beacons, data, management) on
 * the monitor hook refreshes arm_ap_heard_j; after bcn_loss seconds with none,
 * the tick ends the association as the firmware does on a beacon loss: no
 * frame sent, WLC_E_LINK down (reason WLC_E_LINK_BCN_LOSS 1), keys wiped, the
 * AP's SCB released. 0 turns it off.
 */
static int wlsta_bcn_loss = 8;
module_param_named(bcn_loss, wlsta_bcn_loss, int, 0444);
MODULE_PARM_DESC(bcn_loss, "with h2=1: seconds without a frame from the joined AP before the link is reported lost (default 8; 0 or more than 3600 = never)");

/*
 * The device script sets this when uci says hostapd
 * enables sta_monitor on the radio (monitor_unassoc_station_state=1). H1b then
 * runs only in shared mode. Without it, a flag that happens to read 0 at the
 * walk (hostapd restarting) would select own mode, whose rmmod DISABLE would
 * later clear an enable hostapd made in between.
 */
static int wlsta_h1b_shared;
module_param_named(h1b_shared, wlsta_h1b_shared, int, 0444);
MODULE_PARM_DESC(h1b_shared, "with h1b=1: 1 = refuse unless another user, such as hostapd, has already enabled the station monitor and its table is empty (then only target's entry is added, and removed at unload)");

static char *wlsta_target;
module_param_named(target, wlsta_target, charp, 0);	/* not in sysfs */
MODULE_PARM_DESC(target, "with h1b=1: the access point's BSSID, aa:bb:cc:dd:ee:ff, the only AP that h2 joins (never printed)");

/*
 * With h1b=1, h1c=1 is step H1c. H1a's
 * station cfg gets our A1 AMT entry (attr 0x8008, as the bind writes it,
 * a key slot reserved with value 1, its AMT index cleared, then
 * written), but there is no bind, no wlsta0 and no join. Directed Probe
 * Requests from that cfg's MAC to `target` for `ssid` go out one a second
 * through the stock raw chain (wlc_frame_get_ctl, wlc_send80211_raw) under
 * WL_LOCK: first h1c_ctl of them with no A1 entry (the control: a response
 * must not reach the tap), then the A1 entry, then h1c_probes more. The tap
 * counts the target's Probe Responses to our MAC by phase, by sequence
 * number (a repeat = the radio did not ACK the first copy) and by retry bit.
 * The A1 entry is checked once a second as in the bind (a household
 * wlc_init erases it). rmmod clears it before H1b's and H1a's undo.
 */
static int wlsta_h1c;
module_param_named(h1c, wlsta_h1c, int, 0444);
MODULE_PARM_DESC(h1c, "with h1b=1: 1 = diagnostic, no join: directed Probe Requests to target, before and after the station's receive-address entry is added; replies counted; undone at unload");
static char *wlsta_ssid;
module_param_named(ssid, wlsta_ssid, charp, 0);	/* not in sysfs either */
MODULE_PARM_DESC(ssid, "with h1c=1: target's SSID for the Probe Requests (1..32 bytes; never printed)");
static int wlsta_h1c_probes = 10;
module_param_named(h1c_probes, wlsta_h1c_probes, int, 0444);
MODULE_PARM_DESC(h1c_probes, "with h1c=1: Probe Requests after the receive-address entry, one a second (1..60, default 10)");
static int wlsta_h1c_ctl = 3;
module_param_named(h1c_ctl, wlsta_h1c_ctl, int, 0444);
MODULE_PARM_DESC(h1c_ctl, "with h1c=1: Probe Requests before the receive-address entry, as a control (0..10, default 3)");

/*
 * With h1=1 h1b=1 h1b_shared=1 and
 * target=, h2=1 is step H2: after H1a and H1b, wl_sta_arm_bind on
 * H1a's cfg without the A1 entry (the radio ACKs the AP's unicast to our MAC
 * without it), wlsta0 and /dev/wl_sta_event for the stock
 * -Dwl wpa_supplicant, H1a's tap handing every frame to the arm path, joins
 * to `target` only, and a hold check once a second (our sta_monitor entry,
 * the station rule, the radiotap netdev up): a lost hold ends the link and no
 * join follows. rmmod: leave (the release frees the AP's SCB), unbind, then
 * H1b's and H1a's undo. h1c is refused with it.
 */
static int wlsta_h2;
module_param_named(h2, wlsta_h2, int, 0444);
MODULE_PARM_DESC(h2, "with h1b_shared=1 and target=: 1 = join target as a client: wlsta0 and /dev/wl_sta_event for wpa_supplicant (-Dwl); no other AP is joined; at unload the module leaves the AP and undoes everything");

static char *wlsta_ifname = "wl0";
module_param_named(ifname, wlsta_ifname, charp, 0444);
MODULE_PARM_DESC(ifname, "the stock wl.ko interface of the radio to use (default wl0)");

/*
 * The rate of the data frames the module sends. The
 * stock raw chain builds every frame's TX header against the band's
 * hardware-rateset SCB with no rate override, so wlc_d11hdrs falls through to
 * that SCB's rate selection, which only ever gives the lowest basic rate
 * (1 Mbit/s CCK on 2.4 GHz; on a router the uplink AP received
 * every data frame at 1 Mbit/s and TCP went no faster than ~1.4 Mbit/s up).
 * A non-zero tx_rate sends data frames (not EAPOL or management, which stay
 * on the stock chain at the basic rate) with that rate as wlc_d11hdrs's rate
 * override, the way the stock pkteng sender wlc_tx_testframe does. Fixed:
 * the override is also the fallback rate, and the raw chain reports no TX
 * status to adapt on.
 */
static unsigned int wlsta_tx_rate;
module_param_named(tx_rate, wlsta_tx_rate, uint, 0444);
MODULE_PARM_DESC(tx_rate, "with arm=1 and h2=1, data frames only: legacy rate in 500 kbit/s units (2 4 11 22 CCK; 12 18 24 36 48 72 96 108 OFDM); 0 = the band's lowest basic rate (default)");

/*
 * With tx_rate, each data frame also carries lower
 * rates (6 Mbit/s for a faster OFDM tx_rate, then the lowest basic rate), which
 * the radio uses by itself when the AP does not acknowledge the first ones.
 * 0 = tx_rate only.
 */
static bool wlsta_tx_fallback = true;
module_param_named(tx_fallback, wlsta_tx_fallback, bool, 0444);
MODULE_PARM_DESC(tx_fallback, "with tx_rate: let the radio retry a data frame at lower rates (default 1)");

/*
 * Follow the acknowledgements of the data frames. When
 * the uplink AP acknowledges none for a second, only one data frame every
 * quarter second goes out until it does again, so that an upload to an AP that
 * is heard but does not answer no longer fills the household's channel. Also
 * limits the data frames waiting inside the stock driver. 0 = off.
 */
static bool wlsta_tx_hold = true;
module_param_named(tx_hold, wlsta_tx_hold, bool, 0444);
MODULE_PARM_DESC(tx_hold, "hold data frames back while the uplink AP acknowledges none (default 1)");

static int sim;
module_param(sim, int, 0444);
MODULE_PARM_DESC(sim, "radio-free tests, no wl.ko: 1 = join and loopback against a built-in test AP, then stay inert; 2 = wlsta0 and /dev/wl_sta_event so a real wpa_supplicant can join the built-in test AP (see sim_akm). Not with arm=1.");

static char *sim_psk = "sim-lab-secret";
module_param(sim_psk, charp, 0400);	/* a passphrase: root only in sysfs */
MODULE_PARM_DESC(sim_psk, "sim=2: the built-in test AP's passphrase, also its SAE password (8..63 characters)");

static char *sim_akm = "psk";
module_param(sim_akm, charp, 0444);
MODULE_PARM_DESC(sim_akm, "sim=2: the built-in test AP's security: psk (WPA2-PSK, default), sae (WPA3-Personal, PMF required), trans (PSK + SAE, PMF capable) or owe (Enhanced Open, PMF required)");

static int sim_reflect;
module_param(sim_reflect, int, 0444);
MODULE_PARM_DESC(sim_reflect, "sim=2: 1 = the built-in test AP returns IPv4 TCP/UDP unicast with addresses and ports swapped, so forwarded flows through wlsta0 get replies; 0 = plain loopback (default)");

#ifdef WLSTA_BLOG
/*
 * Blog/fcache on wlsta0. The rules come from
 * the stock kernel's Blog handling: a Blog that is never freed leaks until the
 * pool is empty, which stops acceleration and can crash the router:
 *  - RX: blog_sinit() each frame before eth_type_trans, in the NAPI poll
 *    (softirq), never under fsmlock or inside our own ndo_start_xmit, because
 *    a flow hit makes fcache call an egress driver's xmit inline. Frames that
 *    fcache consumes (PKT_DONE) count against the NAPI budget.
 *  - TX: fcache calls ndo_start_xmit directly, from another driver's softirq,
 *    with an FKB or skb, without HARD_TX_LOCK and without refreshing
 *    trans_start. The xmit takes the queue _xmit_lock unless this CPU owns
 *    it, sets trans_start, nbuff_xlate()s, and blog_emit()s linear non-GSO
 *    skbs only.
 *  - Local delivery must not keep a Blog: TCP segments of an established
 *    local socket and IP fragments skip blog_sinit (blog_local=1), and a
 *    LOCAL_IN hook blog_skip()s whatever still carries one in from wlsta0.
 *  - PHY BLOG_EXTRA1PHY: the BSP's "WLAN, hardware acceleration disabled"
 *    type (BLOG_IS_HWACC_DISABLED_WLAN_EXTRAPHY). Stock pktflow's
 *    fhw_chk_support_hw refuses any flow with RX or TX phy 8, and stock
 *    pktrunner's __L2L3ParseBlogFlowParams supports neither, so a wlsta0
 *    flow stays in the software cache whatever another driver writes into
 *    the Blog's wl word (stock code). The wl word is cleared too.
 */
static int wlsta_blog = 1;
module_param_named(blog, wlsta_blog, int, 0644);
MODULE_PARM_DESC(blog, "wlsta0 Blog/fcache hooks: 1 = on (default), 0 = off (TX still translates FKBs, since flows learnt earlier may still point at wlsta0 until fcache flushes them).");

static int wlsta_blog_local = 1;
module_param_named(blog_local, wlsta_blog_local, int, 0644);
MODULE_PARM_DESC(blog_local, "1 = TCP segments of an established local socket and IP fragments are delivered without a Blog (default); 0 = Blog every RX frame (the LOCAL_IN release still frees what reaches a local socket).");

static int wlsta_blog_localin = 1;
module_param_named(blog_localin, wlsta_blog_localin, int, 0644);
MODULE_PARM_DESC(blog_localin, "1 = release (blog_skip) the Blog of any packet from wlsta0 that reaches LOCAL_IN (default); 0 = testing only: a local TCP packet then keeps its Blog");

static int wlsta_blog_phy = BLOG_EXTRA1PHY;
module_param_named(blog_phy, wlsta_blog_phy, int, 0444);
MODULE_PARM_DESC(blog_phy, "Blog PHY type for wlsta0: 8 = BLOG_EXTRA1PHY (default, software flow cache only) or 6 = BLOG_WLANPHY (testing only)");

static int blog_ok;		/* layout check passed at load */
static atomic_long_t wlsta_localin_skipped = ATOMIC_LONG_INIT(0);
static int wlsta_ifindex;	/* wlsta0, for the LOCAL_IN hook */

#define WLSTA_SKB_BLOG_OFF	36	/* skb->blog_p, stock tcp_v4_rcv */
#define WLSTA_BLOG_SIZE		768	/* sizeof(Blog_t), stock blog_extend */
#define WLSTA_BLOG_RXPHY	401	/* rx.info.phyHdrType, upper nibble */
#define WLSTA_BLOG_TXPHY	337	/* tx.info.phyHdrType, upper nibble (stock pktrunner) */
#define WLSTA_BLOG_WLHI		15	/* wl word, top byte: is_rx/is_tx_hw_acc_en (stock wl.ko) */

/* nbuff.h's _IS_BPTR_: a kernel pointer without the FKB tag bits. */
static inline bool wlsta_is_bptr(const void *p)
{
	return (uintptr_t)p > 0x0FFFFFFF && !((uintptr_t)p & 3);
}

/* The header's Blog_t must match the stock kernel's, byte for byte, where
 * this module or the stock binaries read it; otherwise blog stays off. */
static int wlsta_blog_layout_check(void)
{
	static struct blog_t probe;
	const u8 *raw = (const u8 *)&probe;
	int i, hits = 0;

	BUILD_BUG_ON(offsetof(struct sk_buff, blog_p) != WLSTA_SKB_BLOG_OFF);
	if (sizeof(struct blog_t) != WLSTA_BLOG_SIZE)
		return -EINVAL;
	memset(&probe, 0, sizeof(probe));
	probe.rx.info.phyHdrType = 0xF;
	probe.tx.info.phyHdrType = 0xF;
	probe.wl_hw_support.is_rx_hw_acc_en = 1;
	probe.wl_hw_support.is_tx_hw_acc_en = 1;
	for (i = 0; i < (int)sizeof(probe); i++)
		if (raw[i])
			hits++;
	if (hits != 3 || raw[WLSTA_BLOG_RXPHY] != 0xF0 ||
	    raw[WLSTA_BLOG_TXPHY] != 0xF0 || raw[WLSTA_BLOG_WLHI] != 0xC0)
		return -EINVAL;
	return 0;
}

static inline bool wlsta_blog_on(void)
{
	return blog_ok && READ_ONCE(wlsta_blog);
}

/* blog_local: does this RX frame end in a local TCP socket, or is it an IP
 * fragment? Then it is delivered without a Blog. NAT-safe: conntrack keeps
 * NAT tuples and local-socket tuples apart (cdc_ncm 0003 mode 2). */
static bool wlsta_rx_skip_blog(struct net_device *dev, const struct sk_buff *skb)
{
	struct wl_blog_tcp_tuple t;
	struct sock *sk = NULL;
	struct net *net = dev_net(dev);

	switch (wl_blog_rx_classify(skb->data, skb_headlen(skb), &t)) {
	case WLB_RX_SKIP_FRAG:
		return true;
	case WLB_RX_TCP_LOOKUP:
		break;
	default:
		return false;
	}
	if (t.family == 4) {
		__be32 sa, da;
		__be16 sp, dp;

		memcpy(&sa, t.saddr, 4); memcpy(&da, t.daddr, 4);
		memcpy(&sp, t.sport, 2); memcpy(&dp, t.dport, 2);
		sk = __inet_lookup_established(net, &tcp_hashinfo, sa, sp,
					       da, ntohs(dp), dev->ifindex);
#if IS_ENABLED(CONFIG_IPV6)
	} else if (t.family == 6) {
		struct in6_addr sa, da;
		__be16 sp, dp;

		memcpy(&sa, t.saddr, 16); memcpy(&da, t.daddr, 16);
		memcpy(&sp, t.sport, 2); memcpy(&dp, t.dport, 2);
		sk = __inet6_lookup_established(net, &tcp_hashinfo, &sa, sp,
						&da, ntohs(dp), dev->ifindex);
#endif
	}
	if (!sk)
		return false;
	sock_gen_put(sk);
	return true;
}

/* LOCAL_IN, last priority: a packet that came in on wlsta0 and still holds a
 * Blog is about to reach a local socket; give the Blog back (blog_skip frees
 * it). Forwarded packets never reach LOCAL_IN. */
static unsigned int wlsta_localin_hook(const struct nf_hook_ops *ops,
				       struct sk_buff *skb,
				       const struct nf_hook_state *state)
{
	(void)ops;
	if (READ_ONCE(wlsta_blog_localin) && state->in &&
	    state->in->ifindex == READ_ONCE(wlsta_ifindex) &&
	    wlsta_is_bptr(skb->blog_p)) {
		blog_skip(skb, blog_skip_reason_unknown);
		atomic_long_inc(&wlsta_localin_skipped);
	}
	return NF_ACCEPT;
}

static struct nf_hook_ops wlsta_localin_ops[] = {
	{ .hook = wlsta_localin_hook, .owner = THIS_MODULE, .pf = NFPROTO_IPV4,
	  .hooknum = NF_INET_LOCAL_IN, .priority = NF_IP_PRI_LAST },
	{ .hook = wlsta_localin_hook, .owner = THIS_MODULE, .pf = NFPROTO_IPV6,
	  .hooknum = NF_INET_LOCAL_IN, .priority = NF_IP6_PRI_LAST },
};
#endif /* WLSTA_BLOG */

/*
 * Primitives the shim borrows from the loaded wl.ko. Every name was confirmed
 * PRESENT in the stock 8068bdd8 symbol table.
 * Grouped by the ops they back.
 */
static const char * const wl_primitives[] = {
	/* scan engine */
	"wlc_scan", "wlc_scan_request_ex", "wlc_scan_abort",
	/* beacon/probe RX parse + the BSS list the FSM reads */
	"wlc_recv_process_beacon", "wlc_recv_parse_bcn_prb", "wlc_bss_list_free",
	/* monitor / promisc: raw RX of mgmt frames aimed at us */
	"wl_set_monitor", "wlc_monitor_promisc_enable", "wlc_mac_promisc",
	/* raw mgmt TX (Auth/Assoc/Deauth from a non-AP role) */
	"wlc_send80211_raw", "wlc_send80211_prepped", "wlc_sendauth", "wlc_senddeauth",
	/* SCB (per-peer state) for the remote AP; clearstatebit takes
	 * AUTHENTICATED|ASSOCIATED away again when the association ends */
	"wlc_scbfind", "wlc_scblookup", "wlc_scb_set_auth", "wlc_scb_setstatebit",
	"wlc_scb_clearstatebit",
	/* the release frees the AP's SCB */
	"wlc_scbfree",
	/* stock key store (unused: the module owns its keys;
	 * kept as the candidates checked present in 8068bdd8). The module
	 * does not use wlc_key_insert, wlc_key_lookup, rijndaelKeySetupEnc and
	 * aes_ccmp_decrypt. */
	"wlc_key_add_bssid", "wlc_key_update",
	/* BSSID / TSF sync with the remote AP */
	"wlc_set_bssid", "wlc_tsf_adj", "wlc_tsf64_to_next_tbtt64",
	/* MAC control / suspend around ucode state changes */
	"wlc_mctrl", "wlc_enable_mac", "wlc_suspend_mac_and_wait",
	/* bsscfg alloc (alloc path honours the requested _ap flag) */
	"wlc_bsscfg_alloc",
	/* RX classification + event indication: the least-invasive hook points */
	"wlc_bsscfg_find_by_hwaddr", "wlc_bsscfg_find_by_target_bssid",
	"wlc_eventq_register_ind", "wlc_bss_assoc_state_register",
	"wlc_internalscb_alloc",
	/* the monitor/promisc RX tap attach.
	 * wl_set_monitor + wlc_monitor_promisc_enable are listed above; the
	 * sta_monitor TA list is driven through wlc_stamon_sta_config. */
	"wlc_stamon_sta_config",
	/* the A1/RA AMT entry for unicast auto-ACK
	 * (wlc_clear_addrmatch is wlc_set_addrmatch(.., zero, 0), no separate sym) */
	"wlc_set_addrmatch",
	/* reading the A1 entry back, and its amtinfo
	 * word (shm 2 * (idx + 820)), for the shadow-free path */
	"wlc_get_addrmatch", "wlc_write_amtinfo_by_idx",
	/* the TX packet for the raw chain.
	 * wlc_frame_get_ctl(wlc, len) is the stock raw-frame allocator
	 * (osl_pktget(osh, len + 192), 192 bytes of TX headroom pulled, prio 0);
	 * osl_pktfree(osh, pkt, 0) returns a packet the chain never took. */
	"wlc_frame_get_ctl", "osl_pktfree",
	/* with tx_rate, data frames take the steps of
	 * wlc_prep80211_raw with a rate override: osl_pktsetprio, then the TX
	 * header from wlc_d11hdrs (wlc_send80211_prepped is listed above) */
	"wlc_d11hdrs", "osl_pktsetprio",
	/* the stock per-packet TX callback and its
	 * cancel, for the acknowledgements of the data frames */
	"wlc_pcb_fn_register", "wlc_pcb_fn_find",
};

/*
 * The client half the AP-only build does NOT carry; the MLME core implements
 * these itself (or delegates to userspace). All confirmed ABSENT from 8068bdd8.
 */
static const char * const wl_missing[] = {
	"wlc_join", "wlc_assoc_init", "wlc_set_ssid",
	"wlc_authresp_client", "wlc_assocresp_client",
	"wlc_bsscfg_sta_init", "wlc_sup_init", "wlc_roam_scan",
};

/* Resolved addresses, filled at init. Indexed by wl_primitives[]. */
static unsigned long resolved[ARRAY_SIZE(wl_primitives)];

/* Look up a resolved primitive by name (small table; called at arm=1 wiring
 * only). Returns 0 if not present. */
static unsigned long resolved_addr(const char *name)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(wl_primitives); i++)
		if (!strcmp(wl_primitives[i], name))
			return resolved[i];
	return 0;
}

/* The MLME context is statically allocated so the glue needs no slab export. */
static struct wl_sta_mlme mlme;

/* ===================================================================
 * arm=1 wiring onto the stock wl.ko primitives.
 * The keys are the module's own (struct
 * wl_arm_keys, below); of the stock key path only the AP SCB's state bits
 * remain. h2=1 uses it on a
 * radio; the offline tests run the same code.
 * =================================================================== */
/* stock wl.ko ABI prototypes (its code, 8068bdd8) */
typedef void (*fn_setstatebit)(void *scb, int bits);

static struct wl_arm_prims arm_prims;

/*
 * Whether the arm path may still call
 * wl.ko on our cfg. 0 = yes; 1 = the radio is down; 2 = our cfg is not the
 * one H1a made. At 1 or 2 nothing is sent, nothing retaken, no join started,
 * and the release only forgets the AP's SCB: it stays marked and
 * AUTHENTICATED (as quiet as while joined) and the cfg's own stock teardown
 * frees it. Only H2 raises it: arm_wl_gate_locked inside every WL_LOCK
 * section before such a call, its hold check, its detach. Never lowered
 * while bound.
 */
static int arm_wl_limit;
static int arm_wl_gate_locked(void);	/* the H2 block below */
/* wl_arm_keys_rx_data's decrypt copy, off the RX softirq stack;
 * serialised by arm_tap_lock (the only caller is wl_sta_arm_tap_rx) */
static u8 arm_scratch[WL_ARM_MAX_FRAME];

/* our STA bsscfg is a kernel pointer too (cfg+80 = wsec) */
static u32  arm_cfg_u32(void *cfg, u32 off) { return *(u32 *)((u8 *)cfg + off); }
static void arm_cfg_set_u32(void *cfg, u32 off, u32 v) { *(u32 *)((u8 *)cfg + off) = v; }

/* Fill arm_prims from the resolved kallsyms addresses. Returns 0 if every
 * borrowed primitive resolved. Does NOT touch hardware. */
static noinline int arm_prims_wire(void *wlc, void *sta_cfg, void *ap_scb)
{
	arm_prims.wlc = wlc;
	arm_prims.sta_cfg = sta_cfg;
	arm_prims.ap_scb = ap_scb;
	arm_prims.scratch = arm_scratch;
	arm_prims.scb_setstatebit =
		(fn_setstatebit)resolved_addr("wlc_scb_setstatebit");
	arm_prims.scb_clearstatebit =
		(fn_setstatebit)resolved_addr("wlc_scb_clearstatebit");
	/* optional here (the bind requires it) */
	arm_prims.scb_free = (int (*)(void *, void *))resolved_addr("wlc_scbfree");
	arm_prims.cfg_u32 = arm_cfg_u32;
	arm_prims.cfg_set_u32 = arm_cfg_set_u32;
	if (!arm_prims.scb_setstatebit || !arm_prims.scb_clearstatebit)
		return -ENODEV;
	return 0;
}

/*
 * The A1/RA AMT entry for the STA.
 * Unicast auto-ACK is driven by an A1/RA address-match entry (attribute 0x8008),
 * not the A2/TA entry (0x8004) that key install and stamon program. wlc_set_mac
 * writes the self-MAC A1 to slot 63 only for the PRIMARY cfg, so our non-primary
 * ap_flag=0 STA cfg gets no A1 slot and the radio would not ACK the AP's downlink
 * unicast (association stalls). We program one through the stock wlc_set_addrmatch
 * (0x198e50) -- NOT wlc_macfltr_find_and_add_addrmatch (an A2 entry) -- into a FREE
 * slot (a write merges attr with the slot's existing one), chosen
 * from the slot-usage shadow at wlc+1828 (1 = empty, 2 = occupied), below the
 * reserved 62/63 (BSSID / primary self-MAC), or, with no shadow (the DJA0230's
 * BCM4360), from the key table (below). Removed on teardown. The set/clear
 * byte behaviour was checked by running the stock wl.ko code.
 * Skipped while arm_prims.wlc is NULL.
 */
typedef int (*fn_set_addrmatch)(void *wlc, int slot, const u8 *mac, int attr);
#define ARM_AMT_A1_ATTR		0x8008	/* valid(0x8000) | type 8 (A1/RA) */
#define ARM_AMT_SHADOW_OFF	1828	/* wlc+1828 = a1[457] slot-usage shadow */
#define ARM_AMT_RESERVED_SLOT	WLB_AMT_RESERVED_LO	/* 62 = BSSID, 63 = primary self-MAC */
static int arm_a1_slot = -1;		/* the slot we programmed, or -1 */
static int arm_a1_key = -1;		/* the key-table slot we reserved, or -1 */
static u8 arm_self[6];			/* our station MAC (the bind's self) */

/*
 * Without the shadow, the stock way to own an AMT
 * index is the key table (wl_arm_bind.h): key slot i (4 .. nkeys + 3)
 * is AMT index i - 4, and sta_monitor's ENABLE (the function at 0x1f7d50) reserves a free one
 * by writing 1 there, which every stock key reader skips and the free-slot
 * search the function at 0x1d5ee8 passes over. The DJA0230's BCM4360 has no shadow (H0b),
 * so the shadow scan alone would refuse the bind.
 * Here: the first free slot whose AMT index is below the TXBF range
 * (*(u16 *)(txbf + 58), 34 without a txbf object) and below 62, reserved,
 * its AMT entry cleared and then written as A1 (wlc_bmac_write_amt ORs the old
 * attr into a valid write). 0x8008 & 0x8004 != 0x8004, so the
 * stock wlc_txfbf_update_amt_idx returns at once for it. Caller holds WL_LOCK.
 */
typedef int (*fn_get_addrmatch)(void *wlc, int slot, u8 *mac, u16 *attr);
typedef void *(*fn_write_amtinfo)(void *wlc, int idx, int val);
static unsigned long arm_a1_check_at;	/* the next A1 check (jiffies) */
static int arm_a1_rewrites;

/* an AMT index is taken only if it is empty */
static int arm_a1_amt_empty(int slot)
{
	fn_get_addrmatch get = (fn_get_addrmatch)resolved_addr("wlc_get_addrmatch");
	u8 mac[6];
	u16 attr = 0xFFFF;

	if (!get)
		return 0;
	get(arm_prims.wlc, slot, mac, &attr);
	return attr == 0;
}

static int arm_a1_reserve_key_slot(void)
{
	const u8 *wlc = arm_prims.wlc;
	const u8 *pub = *(const u8 * const *)(wlc + WLB_WLC_OFF_PUB);
	u32 *keys = *(u32 * const *)(wlc + WLB_WLC_OFF_KEYS);
	const u8 *txbf = *(const u8 * const *)(wlc + WLB_WLC_OFF_TXBF);
	u32 nkeys, lo, i;

	if (!pub || !keys)
		return -ENODEV;
	if (*(const u32 *)(pub + WLB_PUB_OFF_COREREV) <= WLB_COREREV_AMT)
		return -ENODEV;		/* the RCMTA path: not analysed */
	nkeys = *(const u32 *)(pub + WLB_PUB_OFF_NKEYS);
	if (nkeys < 1 || nkeys > WLB_KEYS_N - WLB_KEYS_FIRST)
		return -ENODEV;
	lo = txbf ? *(const u16 *)(txbf + WLB_TXBF_OFF_AMT_LO) : WLB_TXBF_AMT_LO_DEF;
	for (i = WLB_KEYS_FIRST; i < nkeys + WLB_KEYS_FIRST; i++) {
		if (i - WLB_KEYS_FIRST >= lo || i - WLB_KEYS_FIRST >= ARM_AMT_RESERVED_SLOT)
			break;
		if (!keys[i] && arm_a1_amt_empty((int)(i - WLB_KEYS_FIRST))) {
			keys[i] = 1;
			return (int)i;
		}
	}
	return -ENOSPC;
}

/* the A1 entry at arm_a1_slot: amtinfo 0, cleared, written */
static void arm_a1_write(const u8 *self)
{
	fn_set_addrmatch set = (fn_set_addrmatch)resolved_addr("wlc_set_addrmatch");
	fn_write_amtinfo info = (fn_write_amtinfo)resolved_addr("wlc_write_amtinfo_by_idx");
	static const u8 zero_mac[6];

	if (arm_a1_key >= 0 && info)
		info(arm_prims.wlc, arm_a1_slot, 0);
	if (arm_a1_key >= 0)
		set(arm_prims.wlc, arm_a1_slot, zero_mac, 0);	/* drop a stale attr first */
	set(arm_prims.wlc, arm_a1_slot, self, ARM_AMT_A1_ATTR);
}

static __used int wl_sta_arm_amt_a1_add(const u8 *self)
{
	fn_set_addrmatch set = (fn_set_addrmatch)resolved_addr("wlc_set_addrmatch");
	const u8 *shadow, *pub;
	int slot, k;

	if (!set || !arm_prims.wlc || !self)
		return -ENODEV;
	/* no AMT write on a core that is down */
	pub = *(const u8 * const *)((const u8 *)arm_prims.wlc + WLB_WLC_OFF_PUB);
	if (!pub || !pub[WLB_PUB_OFF_UP])
		return -ENETDOWN;
	shadow = *(const u8 * const *)((const u8 *)arm_prims.wlc + ARM_AMT_SHADOW_OFF);
	if (shadow) {
		/* the macfltr shadow (1 = empty, 2 = occupied) */
		for (slot = 0; slot < ARM_AMT_RESERVED_SLOT; slot++)
			if (shadow[slot] == 1)
				break;
		if (slot >= ARM_AMT_RESERVED_SLOT)
			return -ENOSPC;
	} else {
		if (!resolved_addr("wlc_get_addrmatch") ||
		    !resolved_addr("wlc_write_amtinfo_by_idx"))
			return -ENODEV;
		k = arm_a1_reserve_key_slot();
		if (k < 0)
			return k;
		arm_a1_key = k;
		slot = k - WLB_KEYS_FIRST;
	}
	arm_a1_slot = slot;
	arm_a1_write(self);
	arm_a1_check_at = jiffies + HZ;
	return 0;
}

/* our A1 entry, valid and alone: attr 0x8008 without the A2 bit, and our MAC
 * (a merged attr is someone else's entry, not ours) */
static int arm_a1_is_ours(const u8 *mac, u16 attr)
{
	return (attr & 0x800C) == ARM_AMT_A1_ATTR && !memcmp(mac, arm_self, 6);
}

/* forget the A1 index; give our key slot back if it is still ours */
static void arm_a1_forget(void)
{
	u32 *keys = *(u32 * const *)((const u8 *)arm_prims.wlc + WLB_WLC_OFF_KEYS);

	if (arm_a1_key >= 0 && keys && keys[arm_a1_key] == 1)
		keys[arm_a1_key] = 0;
	arm_a1_key = -1;
	arm_a1_slot = -1;
}

/*
 * The A1 entry's check, from the work once a
 * second, WL_LOCK held, only while the radio is up. Every household wlc_init
 * zeroes the AMT (wlc_bmac_init 0x1bdf94) and wlc_key_hw_init_all (0x1d6990)
 * writes back only real keys, so a lost A1 entry is written again, but only
 * into an EMPTY index (with the macfltr shadow keeping the books
 * a reinit can hand our index to a client's key; then ours is dropped, never
 * written over it). If the shadow appears after a shadow-free bind (the
 * acksupr iovar), the key-slot reservation would become a slot macfltr's
 * branch of the function at 0x1d5ee8 can hand out and dereference: the entry is dropped and
 * the slot given back at once (no hand-over).
 */
static void arm_a1_check_locked(void)
{
	fn_set_addrmatch set = (fn_set_addrmatch)resolved_addr("wlc_set_addrmatch");
	fn_get_addrmatch get = (fn_get_addrmatch)resolved_addr("wlc_get_addrmatch");
	static const u8 zero_mac[6];
	const u8 *wlc = arm_prims.wlc;
	const u8 *pub;
	u32 *keys;
	u8 mac[6];
	u16 attr = 0;

	if (arm_a1_slot < 0 || !wlc || !get || !set)
		return;
	pub = *(const u8 * const *)(wlc + WLB_WLC_OFF_PUB);
	if (!pub || !pub[WLB_PUB_OFF_UP])
		return;
	keys = *(u32 * const *)(wlc + WLB_WLC_OFF_KEYS);
	if (arm_a1_key >= 0 && (!keys || keys[arm_a1_key] != 1)) {
		arm_a1_key = -1;	/* not ours: leave the table and the AMT alone */
		arm_a1_slot = -1;
		pr_warn("wl_sta: arm: the A1 key slot was taken by the stock code; A1 entry dropped\n");
		return;
	}
	get((void *)wlc, arm_a1_slot, mac, &attr);
	if (arm_a1_key >= 0 && *(u8 * const *)(wlc + ARM_AMT_SHADOW_OFF)) {
		if (arm_a1_is_ours(mac, attr))
			set((void *)wlc, arm_a1_slot, zero_mac, 0);
		arm_a1_forget();
		pr_warn("wl_sta: arm: the macfltr AMT shadow appeared; the A1 entry was dropped (no unicast ACK until a new bind)\n");
		return;
	}
	if (arm_a1_is_ours(mac, attr))
		return;
	if (attr) {
		/* someone else's entry now: never written over */
		arm_a1_forget();
		pr_warn("wl_sta: arm: the A1 index now holds another entry; A1 entry dropped\n");
		return;
	}
	arm_a1_write(arm_self);
	if (arm_a1_rewrites++ < 8)
		pr_info("wl_sta: arm: the A1 entry was gone (a radio reinit); written again\n");
}

static __used void wl_sta_arm_amt_a1_del(void)
{
	fn_set_addrmatch set = (fn_set_addrmatch)resolved_addr("wlc_set_addrmatch");
	fn_get_addrmatch get = (fn_get_addrmatch)resolved_addr("wlc_get_addrmatch");
	fn_write_amtinfo info = (fn_write_amtinfo)resolved_addr("wlc_write_amtinfo_by_idx");
	static const u8 zero_mac[6];
	const u8 *pub;
	u8 mac[6];
	u16 attr = 0;

	if (arm_a1_slot < 0 || !set || !arm_prims.wlc || READ_ONCE(arm_wl_limit) >= 2)
		return;
	pub = *(const u8 * const *)((const u8 *)arm_prims.wlc + WLB_WLC_OFF_PUB);
	/* no AMT access on a core that is down (the next
	 * wlc_init zeroes the AMT anyway); N-M1: only our own entry is cleared */
	if (pub && pub[WLB_PUB_OFF_UP]) {
		if (get)
			get(arm_prims.wlc, arm_a1_slot, mac, &attr);
		if (!get || arm_a1_is_ours(mac, attr)) {
			/* wlc_set_addrmatch(wlc, slot, zero_mac, 0) == wlc_clear_addrmatch(0x198f6c) */
			set(arm_prims.wlc, arm_a1_slot, zero_mac, 0);
			if (arm_a1_key >= 0 && info)
				info(arm_prims.wlc, arm_a1_slot, 0);
		}
	}
	arm_a1_forget();
}

/* ---- ops backed by wl.ko internals (only ever called when arm=1) ---- */
/*
 * The STA's management
 * and data uplink. The MLME core hands a fully built 802.11 frame; it goes out
 * through the stock raw chain (checked by running the
 * stock code and this module's own
 * code off the router):
 *   wlc_send80211_raw(wlc, wlcif, pkt, ac)            (0x1916dc)
 *     -> wlc_prep80211_raw(wlc, wlcif, ac, 0, pkt, 0) (0x18cbf8): the d11 TX
 *        header through wlc_d11hdrs against the band's hwrs_scb
 *        (*(*(wlc+32)+24)) with key = NULL (no HW crypt); packet prio from the
 *        AC ({BE 0, BK 1, VI 5, VO 6}); pkttag scb = hwrs_scb
 *     -> wlc_send80211_prepped(wlc, wlcif, pkt)       (0x1915a4):
 *        wlc_prec_enq_head on *(wlcif+12)+4 (the wlc_if's TX queue) at
 *        wlc_prio2prec_map[prio]+1, then wlc_send_q_part_48 when that queue is
 *        the active one. Returns 1 queued, 0 refused (packet freed).
 * wl.ko 8068bdd8's code:
 *  - Argument 2 is a wlc_if, NOT a bsscfg: wlc_bsscfg_find_by_wlcif (0x1c0654)
 *    reads the type byte at +4 (1 = BSS -> the cfg at +16) and the queue comes
 *    from +12. Not the bsscfg, whose +12 is its wlc_if pointer
 *    (the function at 0x1c13c4 0x1c14d0: cfg+12 = wlc_wlcif_alloc(wlc, osh, 1, wlc[348])),
 *    so the stock enqueue would have used the wlc_if itself as the packet
 *    queue. The module now passes *(sta_cfg+12).
 *  - Argument 4 is an access category, not a FIFO: 1 was AC_BK (prio 1,
 *    precedence 3, behind all best-effort traffic of the AP). Management and
 *    EAPOL now go at AC_VO (precedence 13), data at AC_BE (precedence 5).
 *  - The packet comes from the stock wlc_frame_get_ctl (0x17d01c), the
 *    allocator stock raw frames use: counted in the osh (osl_pktfree's
 *    accounting at TX completion) and with the 192-byte headroom wlc_d11hdrs
 *    pushes its TX header into.
 * Callers hold the perimeter lock (arm_tx_perim_lock): every stock TX entry
 * (wl_start_int_0, the dpc) runs under WL_LOCK (wl+36 or the
 * semaphore at wl+20, not the TX queue's wl+212), and the chain takes no lock.
 * arm=1 declines without a bound radio.
 */
typedef int (*fn_send80211_raw)(void *wlc, void *wlcif, void *pkt, int ac);
typedef void *(*fn_frame_get_ctl)(void *wlc, int len);
typedef void (*fn_osl_pktfree)(void *osh, void *pkt, int send);

#define ARM_CFG_OFF_WLCIF	12	/* bsscfg->wlcif */
#define ARM_WLC_OFF_OSH		4	/* wlc->osh */
#define ARM_TX_AC_BE		0	/* data */
#define ARM_TX_AC_VO		3	/* management, EAPOL */

/* One stock TX packet holding the frame, or NULL. The stock allocator returns
 * a linear sk_buff with len = n; anything else is handed back untouched. */
static void *arm_alloc_tx_pkt(const u8 *f, size_t n)
{
	fn_frame_get_ctl get = (fn_frame_get_ctl)resolved_addr("wlc_frame_get_ctl");
	fn_osl_pktfree pfree = (fn_osl_pktfree)resolved_addr("osl_pktfree");
	struct sk_buff *p;

	if (!get || !pfree)
		return NULL;
	p = get(arm_prims.wlc, (int)n);
	if (!p)
		return NULL;
	if (p->len != n || skb_is_nonlinear(p)) {
		pfree(*(void **)((u8 *)arm_prims.wlc + ARM_WLC_OFF_OSH), p, 0);
		return NULL;
	}
	memcpy(p->data, f, n);
	return p;
}

/*
 * A data frame at tx_rate. wlc_send80211_raw is
 * wlc_prep80211_raw(wlc, wlcif, ac, 0, pkt, NULL) then
 * wlc_send80211_prepped(wlc, wlcif, pkt), and wlc_prep80211_raw (0x18cbf8,
 * the code of 8068bdd8) never reads its fourth (rate) argument: it calls
 * wlc_d11hdrs(wlc, pkt, hwrs_scb, 0, 0, 1, fifo, 0, NULL, 0, 0). These are
 * the same steps with the override in the tenth argument. On the BCM4360
 * (ACPHY) wlc_d11hdrs takes its second header branch, where a non-zero
 * override (0x1854d0) becomes the frame's only rate entry (one entry, so the
 * ucode retries at that rate, as it retries the stock chain's basic rate),
 * the way the stock pkteng sender wlc_tx_testframe (0x1917d0) calls it
 * against the same SCB (not the other branch, 0x185054):
 *  - hwrs_scb: with pub + 0x3B set (an AP BSS up, as on the router) the
 *    bandstate of the chanspec's band, wlc + 40 (2.4 GHz) or wlc + 44 when
 *    (u16 at wlc + 1090) & 0xC000 == 0xC000; otherwise wlc->band (wlc + 32);
 *    the SCB at band + 24.
 *  - FIFO: when scb + 4 & 0x10040 and pub + 52 (WME) are set, the stock table
 *    prio2fifo (0x2f6fcc: 1 0 0 1 2 2 3 3) indexed by the AC, so 1 for AC_BE;
 *    otherwise 3.
 *  - prio: ac2prio (wme_fifo2ac + 4084 = 0x2f7fb8: 0 1 5 6), so 0 for AC_BE.
 *  - afterwards pkt + 112 = the SCB (the packet tag wlc_send80211_prepped
 *    reads) and pkt + 105 = the index byte of the SCB's bsscfg (+ 16, + 68).
 * The module writes nothing stock apart from the packet; wlc_d11hdrs updates
 * its own state as for any raw frame (the sequence counter at wlc + 838, the
 * SCB's last rate at hwrs_scb + 312, now tx_rate). TX
 * beamforming is chosen by wlc_txbf_sel from the SCB's own TXBF state, which
 * for CCK the implicit path skips and for OFDM depends on that state
 * (a check on the radio, not a safety one: the stock raw path runs
 * the same code for this SCB). The caller holds WL_LOCK, as for the stock
 * chain.
 */
#define ARM_WLC_OFF_PUB		0
#define ARM_PUB_OFF_WME		52	/* u32 */
#define ARM_PUB_OFF_ANYUP	0x3B	/* u8 */
#define ARM_WLC_OFF_CHSPEC	1090	/* u16 */
#define ARM_WLC_OFF_BAND	32
#define ARM_WLC_OFF_BANDST0	40
#define ARM_WLC_OFF_BANDST1	44
#define ARM_BAND_OFF_HWRS	24
#define ARM_SCB_OFF_FLAGS	4
#define ARM_SCB_OFF_CFG		16
#define ARM_CFG_OFF_IDX		68
#define ARM_PKT_OFF_SCB		112
#define ARM_PKT_OFF_CFGIDX	105
#define ARM_FIFO_AC_BE		1	/* prio2fifo[AC_BE] */
#define ARM_FIFO_NOWME		3
#define ARM_PRIO_AC_BE		0	/* ac2prio[AC_BE] */

typedef int (*fn_d11hdrs)(void *wlc, void *pkt, void *scb, int short_preamble,
			  int frag, unsigned int nfrags, int fifo,
			  int next_frag_len, void *key, u32 rspec, int a11);
typedef void (*fn_pktsetprio)(void *pkt, int prio);
typedef int (*fn_send80211_prepped)(void *wlc, void *wlcif, void *pkt);

/* the band's hardware-rateset SCB, as wlc_prep80211_raw picks it, or NULL */
static u8 *arm_hwrs_scb(u8 *wlc)
{
	u8 *pub = *(u8 **)(wlc + ARM_WLC_OFF_PUB), *band;
	int off = ARM_WLC_OFF_BAND;

	if (!pub)
		return NULL;
	if (pub[ARM_PUB_OFF_ANYUP])
		off = (*(u16 *)(wlc + ARM_WLC_OFF_CHSPEC) & 0xC000) == 0xC000 ?
		      ARM_WLC_OFF_BANDST1 : ARM_WLC_OFF_BANDST0;
	band = *(u8 **)(wlc + off);
	return band ? *(u8 **)(band + ARM_BAND_OFF_HWRS) : NULL;
}

/*
 * The rate entries of the corerev >= 40 TX header.
 * wlc_d11hdrs (0x185308..0x1871e0) pushes 124 bytes with up to four entries of
 * 20 bytes from + 20 on, and then, on this radio (wlc + 1493 set by wlc_attach,
 * 0x18b408, and wlc + 1492 clear), the 4-byte prefix 02 00 00 00 of
 * wlc_toe_add_hdr (0x187204). Its override path writes one entry; its loop for
 * the stock rate control writes four, OR-ing the two MAC control words (+ 2, + 4) over
 * the entries, marks the last one (0x20 in the entry's word + 16) and clears
 * the fixed-rate bit (2 in the word at + 4, 0x1887b4), so that the ucode moves
 * down the entries as it retries. Here wlc_d11hdrs runs once per rate, lowest
 * rate last (like its loop: the Duration field is the last entry's), and the
 * entries are put together the same way. Each extra run takes one more frame ID
 * from wlc + 838 (only the last one is used) and stores its rate at scb + 312,
 * the hardware-rateset SCB's last TX rate, which ends as the lowest one.
 * At completion wlc_dotxstatus reads the first entry only, and the stock rate
 * control is updated only for packets with 0x8000000 in their tag flags
 * (pkt + 96), which the override path never sets.
 */
#define ARM_PKT_OFF_WLFLAGS	96	/* u32 */
#define ARM_SCB_OFF_RATE0	64	/* rateset, lowest rate first; 0x80 = basic */
#define ARM_TXH_LEN		124
#define ARM_TXH_PREFIX_LEN	4	/* wlc_toe_add_hdr's */
#define ARM_TXH_PREFIX		2	/* ... its u32 */
#define ARM_TXH_OFF_MACCTL	2	/* u16 */
#define ARM_TXH_OFF_MACCTL1	4	/* u16 */
#define ARM_TXH_FIXED_RATE	0x0002	/* ... in MACCTL1 */
#define ARM_TXH_OFF_RATES	20
#define ARM_TXH_RATE_LEN	20
#define ARM_TXH_RATE_OFF_FLAGS	16	/* u16 */
#define ARM_TXH_RATE_LAST	0x0020	/* ... in the entry's flags */
#define ARM_RATE_CHAIN		4	/* the header's entries: all or one, like stock */
#define ARM_RATE_OFDM6		12	/* 500 kbit/s units */

static bool arm_rate_is_cck(u32 r)
{
	return r == 2 || r == 4 || r == 11 || r == 22;
}

/*
 * The data frames' rates, highest first; returns how many: one, or all four with
 * the lowest one repeated (stock's loop always fills the four).
 */
static int arm_rate_chain(const u8 *scb, u32 *r)
{
	u32 basic = scb[ARM_SCB_OFF_RATE0] & 0x7f;
	int n = 0;

	r[n++] = wlsta_tx_rate;
	if (!wlsta_tx_fallback)
		return n;
	if (!arm_rate_is_cck(wlsta_tx_rate) && wlsta_tx_rate > ARM_RATE_OFDM6)
		r[n++] = ARM_RATE_OFDM6;
	if ((arm_rate_is_cck(basic) || basic == ARM_RATE_OFDM6) &&
	    basic < r[n - 1])
		r[n++] = basic;
	if (n == 1)
		return n;
	for (; n < ARM_RATE_CHAIN; n++)
		r[n] = r[n - 1];
	return n;
}

/* wlc_d11hdrs for the packet, with one rate entry per rate of the chain */
static void arm_rate_hdrs(fn_d11hdrs d11, void *wlc, u8 *pkt, u8 *scb, int fifo)
{
	struct sk_buff *p = (struct sk_buff *)pkt;
	u8 ent[ARM_RATE_CHAIN][ARM_TXH_RATE_LEN], *frame = p->data, *txh;
	u32 rate[ARM_RATE_CHAIN], flags = *(u32 *)(pkt + ARM_PKT_OFF_WLFLAGS);
	int n = arm_rate_chain(scb, rate), i, len;
	u16 ctl = 0, ctl1 = 0;

	for (i = 0; ; i++) {
		d11(wlc, pkt, scb, 0, 0, 1, fifo, 0, NULL, rate[i], 0);
		if (n == 1)
			return;
		txh = p->data;
		len = frame - txh;
		if (len == ARM_TXH_LEN + ARM_TXH_PREFIX_LEN &&
		    *(u32 *)txh == ARM_TXH_PREFIX)
			txh += ARM_TXH_PREFIX_LEN;
		else if (len != ARM_TXH_LEN)
			goto unknown;
		memcpy(ent[i], txh + ARM_TXH_OFF_RATES, ARM_TXH_RATE_LEN);
		if (!(*(u16 *)(ent[i] + ARM_TXH_RATE_OFF_FLAGS) & ARM_TXH_RATE_LAST))
			goto unknown;
		ctl |= *(u16 *)(txh + ARM_TXH_OFF_MACCTL);
		ctl1 |= *(u16 *)(txh + ARM_TXH_OFF_MACCTL1);
		if (i == n - 1)
			break;
		__skb_pull(p, len);
		*(u32 *)(pkt + ARM_PKT_OFF_WLFLAGS) = flags;
	}
	for (i = 0; i < n - 1; i++)
		*(u16 *)(ent[i] + ARM_TXH_RATE_OFF_FLAGS) &= ~ARM_TXH_RATE_LAST;
	memcpy(txh + ARM_TXH_OFF_RATES, ent, n * ARM_TXH_RATE_LEN);
	*(u16 *)(txh + ARM_TXH_OFF_MACCTL) = ctl;
	*(u16 *)(txh + ARM_TXH_OFF_MACCTL1) = ctl1 & ~ARM_TXH_FIXED_RATE;
	pr_info_once("wl_sta: arm: tx_fallback: data frames carry the rates %u %u %u %u (500 kbit/s units)\n",
		     rate[0], rate[1], rate[2], rate[3]);
	return;
unknown:
	/* not the header described above: the frame goes out as it was built */
	pr_warn_once("wl_sta: arm: tx_fallback: TX header not recognised (%d bytes), one rate per frame\n",
		     len);
}

/*
 * The radio's result for each data frame, through the
 * stock packet callbacks (8068bdd8's code). wlc_pcb_fn_register(pcb, fn, arg,
 * pkt) (0x1e15b8) takes a free entry of the pool at pcb + 8 (12 bytes each,
 * pcb + 4 of them: 128, wlc_attach_malloc 0x19ad20) and links it to the packet
 * (pkt + 104); stock does that for its own CSA, Deauthentication, BAR and
 * operating-mode frames. When the packet completes, wlc_dotxstatus (0x214780)
 * calls fn(wlc, status, arg) and the entry is free again. A packet freed on
 * any other way comes through osl_pktfree(.., 1), which calls it with status 0.
 * The one exception is suppression code 2 (0x214a9c): stock leaks that packet
 * and its entry. Nothing in wl.ko asks for it; arm_ack_upkeep would cope.
 * wlc_pcb_fn_find(pcb, fn, arg, 1) (0x226960) turns every entry of ours into
 * the stock no-op, so nothing points into this module after the unbind. All
 * of it runs under WL_LOCK. The frames keep the BSS index wlc_prep80211_raw
 * gives them: completion still finds no SCB for them, as before.
 */
#define ARM_WLC_OFF_PCB		1140	/* wlc[285] (0x214764) */
#define ARM_PCB_OFF_WLC		0
#define ARM_PCB_OFF_N		4	/* entries */
#define ARM_PCB_OFF_TBL		8
#define ARM_PCB_ENT_LEN		12	/* fn, arg, next */
typedef void (*fn_pcb)(void *wlc, unsigned int txs, void *arg);
typedef int (*fn_pcb_register)(void *pcb, fn_pcb fn, void *arg, void *pkt);
typedef int (*fn_pcb_find)(void *pcb, fn_pcb fn, void *arg, int cancel);

static DEFINE_SPINLOCK(arm_ack_lock);	/* a leaf: arm_ack, arm_ack_told */
static struct wl_arm_ack arm_ack;
static u32 arm_ack_told;		/* the hold the log knows about */
/* readable while loaded; the bind sets them to 0 */
module_param_named(tx_acked, arm_ack.c_ack, uint, 0444);
MODULE_PARM_DESC(tx_acked, "(counter) data frames the AP acknowledged, with tx_hold");
module_param_named(tx_unacked, arm_ack.c_noack, uint, 0444);
MODULE_PARM_DESC(tx_unacked, "(counter) data frames sent and not acknowledged, with tx_hold");
module_param_named(tx_holds, arm_ack.c_hold, uint, 0444);
MODULE_PARM_DESC(tx_holds, "(counter) times tx_hold held the data frames back");
static int arm_ack_on;			/* under WL_LOCK */
static fn_pcb_register arm_pcb_register;
static fn_pcb_find arm_pcb_find;
static struct sk_buff_head arm_waitq;	/* data frames waiting for arm_ack */
static unsigned long c_arm_hold_drop, c_arm_wait, c_arm_ack_lost;
static void arm_kick(void);

static void arm_tx_done(void *wlc, unsigned int txs, void *arg)
{
	unsigned long f;
	int e;

	(void)wlc;
	(void)arg;
	spin_lock_irqsave(&arm_ack_lock, f);
	e = wl_arm_ack_done(&arm_ack, txs, jiffies, HZ);
	spin_unlock_irqrestore(&arm_ack_lock, f);
	if (e || skb_queue_len(&arm_waitq))
		arm_kick();
}

/* the packet of a data frame; WL_LOCK held. Without a free entry the frame
 * goes out unobserved (and cannot end a hold: the next observed one does). */
static void arm_ack_track(void *pkt)
{
	unsigned long f;
	int rc;

	if (!arm_ack_on)
		return;
	rc = arm_pcb_register(*(void **)((u8 *)arm_prims.wlc + ARM_WLC_OFF_PCB),
			      arm_tx_done, &arm_ack, pkt);
	spin_lock_irqsave(&arm_ack_lock, f);
	if (rc)
		wl_arm_ack_unseen(&arm_ack, jiffies);
	else
		wl_arm_ack_sent(&arm_ack, jiffies);
	spin_unlock_irqrestore(&arm_ack_lock, f);
}

/* take every callback of ours back; WL_LOCK held */
static void arm_ack_cancel_locked(void)
{
	unsigned long f;

	if (!arm_ack_on)
		return;
	arm_pcb_find(*(void **)((u8 *)arm_prims.wlc + ARM_WLC_OFF_PCB),
		     arm_tx_done, &arm_ack, 1);
	spin_lock_irqsave(&arm_ack_lock, f);
	wl_arm_ack_forget(&arm_ack);
	spin_unlock_irqrestore(&arm_ack_lock, f);
}

/* the pool's entries in use, 1..n; WL_LOCK held. An entry taken back stays in
 * use until its packet completes. */
static u32 arm_pcb_used(u32 *n)
{
	u8 *pcb = *(u8 **)((u8 *)arm_prims.wlc + ARM_WLC_OFF_PCB);
	u8 *t = *(u8 **)(pcb + ARM_PCB_OFF_TBL);
	u32 i, used = 0;

	*n = *(u32 *)(pcb + ARM_PCB_OFF_N);
	for (i = 1; i <= *n; i++)
		used += *(u32 *)(t + i * ARM_PCB_ENT_LEN) != 0;
	return used;
}

/* at the bind, WL_LOCK held: the pool as described above, or no tracking */
static void arm_ack_start_locked(void)
{
	u8 *pcb = *(u8 **)((u8 *)arm_prims.wlc + ARM_WLC_OFF_PCB);

	memset(&arm_ack, 0, sizeof(arm_ack));
	arm_ack_told = 0;
	arm_ack_on = 0;
	if (!wlsta_tx_hold)
		return;
	arm_pcb_register = (fn_pcb_register)resolved_addr("wlc_pcb_fn_register");
	arm_pcb_find = (fn_pcb_find)resolved_addr("wlc_pcb_fn_find");
	if (!arm_pcb_register || !arm_pcb_find ||
	    !pcb || *(void **)(pcb + ARM_PCB_OFF_WLC) != arm_prims.wlc ||
	    *(u32 *)(pcb + ARM_PCB_OFF_N) < 2 * WL_ARM_ACK_INFLIGHT ||
	    *(u32 *)(pcb + ARM_PCB_OFF_N) > 254 || !*(void **)(pcb + ARM_PCB_OFF_TBL)) {
		pr_warn("wl_sta: arm: tx_hold: the packet callback pool is not the expected one; data frames are not followed\n");
		return;
	}
	arm_ack_on = 1;
}

/* 0 = queued. The caller holds the perimeter lock and has checked the gate. */
static int arm_rate_inject(void *wlcif, const u8 *f, size_t n)
{
	fn_d11hdrs d11 = (fn_d11hdrs)resolved_addr("wlc_d11hdrs");
	fn_pktsetprio setprio = (fn_pktsetprio)resolved_addr("osl_pktsetprio");
	fn_send80211_prepped prepped =
		(fn_send80211_prepped)resolved_addr("wlc_send80211_prepped");
	u8 *wlc = arm_prims.wlc, *scb, *cfg;
	u8 *pkt;
	int fifo = ARM_FIFO_NOWME;

	if (!d11 || !setprio || !prepped)
		return -ENODEV;
	scb = arm_hwrs_scb(wlc);
	if (!scb) {
		pr_warn_once("wl_sta: tx_rate: no hardware-rateset SCB on the band; data frames are not sent\n");
		return -ENODEV;
	}
	if ((*(u32 *)(scb + ARM_SCB_OFF_FLAGS) & 0x10040) &&
	    *(u32 *)(*(u8 **)(wlc + ARM_WLC_OFF_PUB) + ARM_PUB_OFF_WME))
		fifo = ARM_FIFO_AC_BE;
	pkt = arm_alloc_tx_pkt(f, n);
	if (!pkt)
		return -ENOMEM;
	arm_ack_track(pkt);
	setprio(pkt, ARM_PRIO_AC_BE);
	arm_rate_hdrs(d11, wlc, pkt, scb, fifo);
	*(u8 **)(pkt + ARM_PKT_OFF_SCB) = scb;
	cfg = *(u8 **)(scb + ARM_SCB_OFF_CFG);
	if (cfg)
		pkt[ARM_PKT_OFF_CFGIDX] = cfg[ARM_CFG_OFF_IDX];
	/* 1 = queued; 0 = the queue refused it and the chain freed the packet */
	return prepped(wlc, wlcif, pkt) ? 0 : -ENOBUFS;
}

/* 0 = queued by the stock chain. The caller holds the perimeter lock. */
static int arm_raw_inject(const u8 *f, size_t n, int ac)
{
	fn_send80211_raw raw = (fn_send80211_raw)resolved_addr("wlc_send80211_raw");
	void *wlcif, *pkt;

	/* no TX through a cfg H2 no longer trusts,
	 * decided here under the caller's WL_LOCK */
	if (arm_wl_gate_locked())
		return -ENODEV;
	if (!raw || !arm_prims.wlc || !arm_prims.sta_cfg || !f ||
	    n < 24 || n > WL_ARM_MAX_FRAME)
		return -ENODEV;
	wlcif = *(void **)((u8 *)arm_prims.sta_cfg + ARM_CFG_OFF_WLCIF);
	if (!wlcif)
		return -ENODEV;		/* a cfg without its own wlc_if */
	/* data frames at tx_rate, everything else on the stock chain */
	if (ac == ARM_TX_AC_BE && wlsta_tx_rate)
		return arm_rate_inject(wlcif, f, n);
	pkt = arm_alloc_tx_pkt(f, n);
	if (!pkt)
		return -ENOMEM;
	if (ac == ARM_TX_AC_BE)
		arm_ack_track(pkt);
	/* 1 = queued; 0 = the queue refused it and the chain freed the packet */
	return raw(arm_prims.wlc, wlcif, pkt, ac) ? 0 : -ENOBUFS;
}

/*
 * The MLME's ops only QUEUE: they run under fsmlock with interrupts
 * off, from the tap's softirq, the xmit path or an ioctl, and the stock TX
 * chain must be entered under the perimeter lock with interrupts on. The
 * frames are sent by arm_work_fn (process context); see the uplink block.
 */
static int arm_tx_mgmt(const u8 *f, size_t n);	/* the uplink block below */
static int arm_tx_data(const u8 *f, size_t n);
static void arm_ext_auth_start(const u8 *bssid);

static int op_send_mgmt(void *c, const u8 *f, size_t n) { (void)c; return arm_tx_mgmt(f, n); }
static int op_tx_data(void *c, const u8 *f, size_t n) { (void)c; return arm_tx_data(f, n); }
/* The STA runs on the AP's channel (one radio, one channel) and the receive
 * filter is the stamon TA entry the bring-up programs; nothing to do here. */
static int op_set_bssid(void *c, const u8 *b) { (void)c;(void)b; return 0; }
static int op_set_channel(void *c, u8 ch) { (void)c;(void)ch; return 0; }
/*
 * The MLME's key op only records. The keys are installed by the
 * wl-ioctl callback (arm_cb_key_install) BEFORE it tells the MLME.
 * Into the module's own store (arm_keys, under arm_tap_lock), not the stock
 * wlc_key_insert any more.
 */
static int op_key_install(void *c, int i, int p, const u8 *k, size_t l, const u8 *a)
{
	(void)c; (void)i; (void)p; (void)k; (void)l; (void)a;
	return 0;
}
static void op_ext_auth_start(void *c, const u8 *bssid) { (void)c; arm_ext_auth_start(bssid); }
/*
 * op_rx_data (arm=1):
 * the stock wlc_recvdata of this AP-only build tosses EVERY
 * non-WDS data frame that is group-addressed or not ToDS (rxbadds, 0x21a2e4),
 * so AP->STA unicast and broadcast never reach the key lookup. The glue takes
 * each FromDS data frame from its own RX tap and hands it here.
 * wl_arm_keys_rx_data accepts A2 == BSSID with A1 == self or group, picks the
 * module's PTK or the GTK of the key id, replay-checks the CCMP PN against
 * that key's counter for the TID, decrypts with the module's CCMP, strips the
 * CCMP header + MIC, and returns the 802.3 frame, which the glue hands up.
 * The hardware holds no key of ours, so the tap's copy is always ciphertext
 * (rx_status1 is not needed). The AP's SCB must carry AUTH|ASSOC first
 * (wl_arm_ap_scb_set_assoc), or the class-3 check in the same stock RX path
 * Deauths the AP (reason 7) from our address. Caller holds arm_tap_lock.
 */
static struct wl_arm_keys arm_keys;	/* under arm_tap_lock */
static struct wl_arm_rx_diag arm_rx_diag;	/* under arm_tap_lock */

static int op_rx_data(const u8 *mpdu, u32 mpdu_len, int rx_status1,
		      u8 *out, u32 out_cap, u32 *out_len)
{
	(void)rx_status1;
	return (int)wl_arm_keys_rx_data(&arm_keys, mlme.self, mlme.sel.bssid,
					mpdu, mpdu_len, arm_scratch, out,
					out_cap, out_len);
}

/* Forget every key of the association (arm_tap_lock held); the explicit
 * form of wl_arm_keys_clear, which the compiler may not drop. */
static void arm_keys_wipe(void)
{
	memzero_explicit(&arm_keys, sizeof(arm_keys));
}
static int op_deliver_eapol(void *c, const u8 *d, size_t l) { (void)c;(void)d;(void)l; return -ENODEV; }
static void op_deliver_data(void *c, const u8 *e, size_t l) { (void)c;(void)e;(void)l; }
static u64 op_now_ms(void *c) { (void)c; return jiffies_to_msecs(jiffies); }
static void op_log(void *c, const char *s) { (void)c; pr_info("wl_sta: mlme: %s\n", s); }

static const struct wl_sta_ops glue_ops = {
	.send_mgmt     = op_send_mgmt,
	.tx_data       = op_tx_data,
	.set_bssid     = op_set_bssid,
	.set_channel   = op_set_channel,
	.key_install   = op_key_install,
	.deliver_eapol = op_deliver_eapol,
	.deliver_data  = op_deliver_data,
	.scan_result   = NULL,
	.now_ms        = op_now_ms,
	.log           = op_log,
	.ext_auth_start = op_ext_auth_start,	/* SAE -> event 193 */
};

/* ===================================================================
 * sim=1: radio-free in-kernel FSM check against an in-module fake AP.
 * No wl.ko call, no netdev, no hardware - it only links mlme_core.c and
 * sim_ap.c and runs them on the live kernel, so a load without a radio shows that the
 * STA join + data-loopback FSM runs on real 4.1.52 ARM.
 * Frames are queued (not delivered inline) so each side completes its own
 * transition before the peer's reply, exactly as the real glue would defer.
 * =================================================================== */
#ifndef WL_STA_NO_SIM
enum sim_dir { SD_AP_MGMT, SD_AP_DATA, SD_STA_MGMT, SD_STA_DATA };
/* MTU-sized (was 600, which dropped every frame over 600 bytes) */
struct sim_frame { enum sim_dir dir; u8 buf[WL_STA_MAX_FRAME]; size_t len; };
struct sim_world {
	struct wl_sta_mlme sta;
	struct wl_sim_ap ap;
	struct sim_frame q[32];
	int head, tail;
	u8 rx_eth[WL_STA_MAX_FRAME];
	size_t rx_eth_len;
	int rx_ok;
};
/* Static (not slab-allocated) so the module pulls in no kmalloc/kmem export;
 * only instantiated by the sim=1 path, which the default load never enters. */
static struct sim_world sim_world_storage;
static struct sim_world *simw;

static void sim_enq(enum sim_dir d, const u8 *f, size_t n)
{
	struct sim_frame *fr;

	if (!simw || n > sizeof(fr->buf) || (simw->tail + 1) % 32 == simw->head)
		return;
	fr = &simw->q[simw->tail];
	fr->dir = d; fr->len = n; memcpy(fr->buf, f, n);
	simw->tail = (simw->tail + 1) % 32;
}
static void sim_pump(void)
{
	while (simw && simw->head != simw->tail) {
		struct sim_frame *fr = &simw->q[simw->head];

		simw->head = (simw->head + 1) % 32;
		switch (fr->dir) {
		case SD_AP_MGMT:  wl_sim_ap_rx_mgmt(&simw->ap, fr->buf, fr->len); break;
		case SD_AP_DATA:  wl_sim_ap_rx_data(&simw->ap, fr->buf, fr->len); break;
		case SD_STA_MGMT: wl_sta_mlme_rx_mgmt(&simw->sta, fr->buf, fr->len); break;
		case SD_STA_DATA: wl_sta_mlme_rx_data(&simw->sta, fr->buf, fr->len); break;
		}
	}
}
/* STA ops -> queue toward AP */
static int sim_sta_send_mgmt(void *c, const u8 *f, size_t n){ (void)c; sim_enq(SD_AP_MGMT,f,n); return 0; }
static int sim_sta_tx_data(void *c, const u8 *f, size_t n){ (void)c; sim_enq(SD_AP_DATA,f,n); return 0; }
static int sim_sta_set_bssid(void *c, const u8 *b){ (void)c;(void)b; return 0; }
static int sim_sta_set_chan(void *c, u8 ch){ (void)c;(void)ch; return 0; }
static void sim_sta_deliver_data(void *c, const u8 *e, size_t n)
{
	(void)c;
	if (!simw)
		return;
	memcpy(simw->rx_eth, e, n < sizeof(simw->rx_eth) ? n : sizeof(simw->rx_eth));
	simw->rx_eth_len = n;
	simw->rx_ok = 1;
}
static u64 sim_now(void *c){ (void)c; return jiffies_to_msecs(jiffies); }
static void sim_sta_log(void *c, const char *s){ (void)c; pr_info("wl_sta: sim/sta: %s\n", s); }
static void sim_ap_log(void *c, const char *s){ (void)c; pr_info("wl_sta: sim/ap:  %s\n", s); }
/* AP ops -> queue toward STA */
static int sim_ap_tx_mgmt(void *c, const u8 *f, size_t n){ (void)c; sim_enq(SD_STA_MGMT,f,n); return 0; }
static int sim_ap_tx_data(void *c, const u8 *f, size_t n){ (void)c; sim_enq(SD_STA_DATA,f,n); return 0; }

static const struct wl_sta_ops sim_sta_ops = {
	.send_mgmt=sim_sta_send_mgmt, .tx_data=sim_sta_tx_data,
	.set_bssid=sim_sta_set_bssid, .set_channel=sim_sta_set_chan,
	.deliver_data=sim_sta_deliver_data, .now_ms=sim_now, .log=sim_sta_log,
};
static const struct wl_sim_ops sim_ap_ops = {
	.tx_mgmt=sim_ap_tx_mgmt, .tx_data=sim_ap_tx_data, .now_ms=sim_now, .log=sim_ap_log,
};

static int wl_sta_sim_run(void)
{
	static const u8 bssid[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0x01};
	static const u8 self[6]  = {0x02,0x11,0x22,0x33,0x44,0x55};
	u8 eth[64];
	int ok = 1;
	size_t i;

	simw = &sim_world_storage;
	memset(simw, 0, sizeof(*simw));

	wl_sta_mlme_init(&simw->sta, &sim_sta_ops, NULL, self);
	wl_sim_ap_init(&simw->ap, &sim_ap_ops, NULL, bssid, "TestAP", 6, 0);

	pr_info("wl_sta: sim: driving open join TestAP...\n");
	wl_sta_mlme_connect(&simw->sta, (const u8 *)"TestAP", 6, 0);
	wl_sim_ap_beacon(&simw->ap);
	sim_pump();
	wl_sta_mlme_scan_done(&simw->sta);
	sim_pump();

	if (wl_sta_mlme_state(&simw->sta) != WL_STA_RUN) {
		pr_warn("wl_sta: sim: STA not in RUN (state=%s)\n",
			wl_sta_mlme_state_name(wl_sta_mlme_state(&simw->sta)));
		ok = 0;
	}
	if (simw->ap.state != WL_SIM_RUN) {
		pr_warn("wl_sta: sim: AP not in RUN\n");
		ok = 0;
	}

	/* data round-trip: a host 802.3 frame uplinked and looped back */
	memcpy(eth, (const u8[6]){0x02,0x99,0x88,0x77,0x66,0x55}, 6);
	memcpy(eth + 6, self, 6);
	eth[12] = 0x08; eth[13] = 0x00;
	for (i = 14; i < sizeof(eth); i++)
		eth[i] = (u8)(i * 7 + 3);
	simw->rx_ok = 0;
	wl_sta_mlme_tx_8023(&simw->sta, eth, sizeof(eth));
	sim_pump();
	if (!simw->rx_ok || simw->rx_eth_len != sizeof(eth) ||
	    memcmp(simw->rx_eth + 12, eth + 12, sizeof(eth) - 12) != 0) {
		pr_warn("wl_sta: sim: data round-trip FAILED (ok=%d len=%zu)\n",
			simw->rx_ok, simw->rx_eth_len);
		ok = 0;
	}

	pr_info("wl_sta: sim: join=%s loopback=%u -> %s\n",
		simw->ap.state == WL_SIM_RUN ? "RUN" : "FAIL",
		simw->ap.c_loopback, ok ? "PASS" : "FAIL");
	simw = NULL;
	return ok ? 0 : -EIO;
}
#else
static int wl_sta_sim_run(void) { return -ENOSYS; }
#endif

/* ===================================================================
 * sim=2: full sim bring-up. Register the wlsta0 netdev and the
 * /dev/wl_sta_event misc char device so a real -Dwl wpa_supplicant can
 * drive the in-module fake AP through the wl-ioctl ABI and l2_packet,
 * completing the WPA2-PSK 4-way with no wl.ko and no radio.
 * Everything is in-process: wpa_supplicant's ioctls hit ndo_do_ioctl ->
 * wl_ioctl_core; its EAPOL/data egress on wlsta0 hits ndo_start_xmit ->
 * mlme_core -> (queued) sim AP -> replies netif_rx'd back up wlsta0.
 * =================================================================== */
#ifndef WL_STA_NO_SIM
#define WLSTA_IFNAME  "wlsta0"
#define WLSTA_EVRING  16
#define WLSTA_EVHDR   72		/* bcm_event_t header (driver_wl.c WL_EVENT_HDR) */

static const u8 SIM2_BSSID[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0x01};
static const u8 SIM2_SELF[6]  = {0x02,0x11,0x22,0x33,0x44,0x55};
static const u8 SIM2_SSID[]   = "TestAP";
#define SIM2_SSID_LEN 6

/* one bcm_event_t record: the 72-byte header, then the event data
 * (WLC_E_AUTH carries the AP's SAE frame body, event 193 the SSID/BSSID) */
struct sim_ev { u8 buf[WLSTA_EVHDR + WL_SIM2_EVDATA_MAX]; size_t len; };

struct wlsta_glue {
	struct net_device *dev;
	/* the portable sim=2 world (STA MLME, fake AP, wl-ioctl ABI,
	 * queued medium) shared with the host stand-in; see wl_sim2_core.h */
	struct wl_sim2 s;

	spinlock_t fsmlock;	/* serialises FSM mutation (ioctl/xmit/tick/sim_ctl) */
	struct mutex ioctl_mtx;	/* serialises ndo_do_ioctl's static buffers and
				 * the SAE work that runs outside fsmlock */
	struct timer_list tick;	/* 250 ms: AP M1/M3 retransmit + pump */
	int stopping;
	int linked;		/* carrier/"associated" view currently up */
	int arm_mode;		/* wlsta0 owned by arm=1 (no sim world) */

	/* frames for the stack, queued under fsmlock and moved to napi_q only
	 * after it is dropped (see sim2_flush_rx) */
	struct sk_buff_head rxq;
	unsigned long c_rx_drop;

	/* RX delivery in a NAPI poll (softirq), the context a real
	 * driver's RX runs in and the one blog_sinit/fcache forwarding expect */
	struct napi_struct napi;
	struct sk_buff_head napi_q;	/* own lock; filled by sim2_flush_rx */
	unsigned long c_napi_drop;
	int localin_on;			/* LOCAL_IN Blog release registered */
	/* Blog counters: RX (NAPI poll, one instance at a time), TX (under the
	 * queue _xmit_lock) */
	unsigned long c_rx_done, c_rx_blog, c_rx_norm, c_rx_bypass, c_rx_bdrop;
	unsigned long c_tx_fkb, c_tx_emit, c_tx_stopdrop, c_tx_fcache_lock;
	unsigned long c_ev_drop;	/* event records lost to a full ring */
	u32 sae_us_last, sae_us_max;	/* SAE work time outside fsmlock (us) */

	/* /dev/wl_sta_event record ring */
	struct sim_ev ev[WLSTA_EVRING];
	int ev_head, ev_tail;
	spinlock_t evlock;
	wait_queue_head_t evwq;
};
static struct wlsta_glue g_sim2_storage;
static struct wlsta_glue *G;
/* Serialises sim_ctl (sysfs) against teardown: module parameters stay
 * writable until after module_exit returns, so a write racing rmmod must
 * see G->stopping and back off. */
static DEFINE_MUTEX(sim2_life);

/* --- event record builder (mirrors wl_event_src.c / driver_wl.c offsets) --- */
static void sim2_ev_put_be16(u8 *p, u16 v){ p[0]=(u8)(v>>8); p[1]=(u8)v; }
static void sim2_ev_put_be32(u8 *p, u32 v){ p[0]=(u8)(v>>24); p[1]=(u8)(v>>16); p[2]=(u8)(v>>8); p[3]=(u8)v; }

/* wl_sim2 post_event op: one bcm_event_t into the ring (called under fsmlock) */
static void sim2_post_event(void *ctx, u32 event, u32 status, u32 reason,
			    u16 evflags, const u8 *peer, const u8 *data,
			    u32 datalen)
{
	struct sim_ev *e;
	unsigned long flags;
	int next;
	u8 *b;

	(void)ctx;
	if (!G)
		return;
	if (datalen > WL_SIM2_EVDATA_MAX)
		datalen = WL_SIM2_EVDATA_MAX;
	spin_lock_irqsave(&G->evlock, flags);
	next = (G->ev_tail + 1) % WLSTA_EVRING;
	if (next == G->ev_head) {		/* ring full: drop oldest */
		G->ev_head = (G->ev_head + 1) % WLSTA_EVRING;
		G->c_ev_drop++;
	}
	e = &G->ev[G->ev_tail];
	b = e->buf;
	memset(b, 0, WLSTA_EVHDR);
	if (peer)
		memcpy(b + 6, peer, 6);		/* eth src */
	sim2_ev_put_be16(b + 12, 0x886c);	/* ETHER_TYPE_BRCM */
	b[17] = 0x01;
	sim2_ev_put_be16(b + 20, 0x0001);
	sim2_ev_put_be16(b + 26, evflags);	/* flags: 0x01 = link up (WLC_E_LINK) */
	sim2_ev_put_be32(b + 28, event);
	sim2_ev_put_be32(b + 32, status);
	sim2_ev_put_be32(b + 36, reason);
	sim2_ev_put_be32(b + 44, datalen);	/* datalen */
	if (peer)
		memcpy(b + 48, peer, 6);	/* addr */
	memcpy(b + 54, WLSTA_IFNAME, sizeof(WLSTA_IFNAME) - 1);
	b[71] = 0;				/* bsscfg idx */
	if (datalen)
		memcpy(b + WLSTA_EVHDR, data, datalen);
	e->len = WLSTA_EVHDR + datalen;
	G->ev_tail = next;
	spin_unlock_irqrestore(&G->evlock, flags);
	wake_up_interruptible(&G->evwq);
}

static void sim2_deliver_up(const u8 *eth, size_t len);	/* fwd */

/* --- wl_sim2 ops --- */
static void s2_deliver_up(void *c, const u8 *e, size_t n) { (void)c; sim2_deliver_up(e, n); }
static void s2_carrier(void *c, int on)
{
	(void)c;
	G->linked = on;
	if (on)
		netif_carrier_on(G->dev);
	else
		netif_carrier_off(G->dev);
}
static u64 s2_now(void *c) { (void)c; return jiffies_to_msecs(jiffies); }
static void s2_log(void *c, const char *who, const char *m)
{
	(void)c;
	pr_info("wl_sta: sim2/%s: %s\n", who, m);
}
static void s2_rng(void *c, u8 *b, size_t n) { (void)c; get_random_bytes(b, (int)n); }

static const struct wl_sim2_ops s2_ops = {
	.deliver_up = s2_deliver_up, .post_event = sim2_post_event,
	.carrier = s2_carrier, .now_ms = s2_now, .log = s2_log, .rng = s2_rng,
};

/* Queue an 802.3 frame (from the fake AP) for the stack on wlsta0. Caller
 * holds fsmlock (IRQs off), so the skb is only queued here; sim2_flush_rx
 * moves it to the NAPI queue after the lock is dropped, and the NAPI poll
 * delivers it. Delivering under the lock could run the RX softirq inline,
 * whose replies re-enter ndo_start_xmit and would deadlock on fsmlock.
 * The frame stays raw Ethernet here (no eth_type_trans), because
 * blog_sinit in the poll parses it from the MAC header. */
#define SIM2_RXQ_MAX 64
#define SIM2_NAPIQ_MAX 1024
#define SIM2_NAPI_WEIGHT 64
static void sim2_deliver_up(const u8 *eth, size_t len)
{
	struct sk_buff *skb;

	if (!G || !G->dev || len < 14 || len > WL_STA_MAX_FRAME)
		return;
	if (skb_queue_len(&G->rxq) >= SIM2_RXQ_MAX) {
		G->c_rx_drop++;
		return;
	}
	skb = netdev_alloc_skb(G->dev, len + NET_IP_ALIGN);
	if (!skb) {
		G->c_rx_drop++;
		return;
	}
	skb_reserve(skb, NET_IP_ALIGN);
	memcpy(skb_put(skb, len), eth, len);
	__skb_queue_tail(&G->rxq, skb);
}

/* Under fsmlock: move the queued frames to a caller-local list. */
static void sim2_take_rx(struct sk_buff_head *local)
{
	skb_queue_splice_tail_init(&G->rxq, local);
}

/* After fsmlock is dropped: move the frames to the NAPI queue and schedule
 * the poll. Works from any context: in process context (ioctl, sim_ctl) the
 * local_bh_enable runs the poll at once; from the timer or ndo_start_xmit
 * the poll runs when the current softirq/BH section ends. Never delivers
 * inline, so no RX (and no fcache forwarding) runs inside our own xmit. */
static void sim2_flush_rx(struct sk_buff_head *local)
{
	struct sk_buff *skb;
	unsigned long flags;

	if (skb_queue_empty(local))
		return;
	spin_lock_irqsave(&G->napi_q.lock, flags);
	while ((skb = __skb_dequeue(local)) != NULL) {
		if (skb_queue_len(&G->napi_q) >= SIM2_NAPIQ_MAX) {
			G->c_napi_drop++;
			dev_kfree_skb_any(skb);
			continue;
		}
		__skb_queue_tail(&G->napi_q, skb);
	}
	spin_unlock_irqrestore(&G->napi_q.lock, flags);
	local_bh_disable();
	napi_schedule(&G->napi);	/* no-op while wlsta0 is down (NAPI off) */
	local_bh_enable();
}

/* One frame up wlsta0 (NAPI poll, softirq). Mirrors the stock RX hooks:
 * usbnet_skb_return and wl.ko's wl_handle_blog_sinit call blog_sinit on the
 * raw Ethernet frame before eth_type_trans; PKT_DONE means fcache forwarded
 * or freed it (not counted in rx_packets, as usbnet); PKT_DROP is dropped
 * (as enet). The arm=1 downlink will reuse this once it owns a wlsta0. */
static void wlsta_rx_one(struct net_device *dev, struct sk_buff *skb)
{
	unsigned int len = skb->len;

#ifdef WLSTA_BLOG
	if (wlsta_blog_on()) {
		if (READ_ONCE(wlsta_blog_local) && wlsta_rx_skip_blog(dev, skb)) {
			G->c_rx_bypass++;
		} else {
			BlogAction_t a;

			skb->dev = dev;
			a = blog_sinit(skb, dev, TYPE_ETH, 0, wlsta_blog_phy);
			if (a == PKT_DONE) {
				G->c_rx_done++;
				return;
			}
			if (a == PKT_DROP) {
				G->c_rx_bdrop++;
				dev->stats.rx_dropped++;
				kfree_skb(skb);
				return;
			}
			if (a == PKT_BLOG && wlsta_is_bptr(skb->blog_p)) {
				/* stock wl_handle_blog_sinit clears is_rx_hw_acc_en
				 * on PKT_BLOG; clear the whole wl word */
				skb->blog_p->wl = 0;
				G->c_rx_blog++;
			} else {
				G->c_rx_norm++;
			}
		}
	}
#endif
	skb->protocol = eth_type_trans(skb, dev);
	dev->stats.rx_packets++;
	dev->stats.rx_bytes += len;
	netif_receive_skb(skb);
}

/* NAPI poll: every frame counts against the budget, including the ones
 * fcache consumes (r8152 patch 0002, enet's bcm63xx_rx loop). */
static int wlsta_napi_poll(struct napi_struct *napi, int budget)
{
	struct sk_buff *skb;
	int work = 0;

	while (work < budget && (skb = skb_dequeue(&G->napi_q)) != NULL) {
		work++;
		wlsta_rx_one(napi->dev, skb);
	}
	if (work < budget) {
		napi_complete(napi);
		/* an enqueue that raced the last dequeue found SCHED still set */
		if (!skb_queue_empty(&G->napi_q))
			napi_schedule(napi);
	}
	return work;
}

/* --- /dev/wl_sta_event misc char device (one bcm_event_t per read) --- */
static DEFINE_MUTEX(ev_read_mtx);	/* the bounce buffer below */
static struct sim_ev ev_bounce;		/* off the stack (up to 584 bytes) */

static ssize_t wlsta_ev_read(struct file *fp, char __user *ubuf, size_t n, loff_t *off)
{
	unsigned long flags;
	ssize_t ret;
	int got = 0;

	(void)off;
	if (!G)
		return -ENODEV;
	mutex_lock(&ev_read_mtx);
	for (;;) {
		spin_lock_irqsave(&G->evlock, flags);
		if (G->ev_head != G->ev_tail) {
			ev_bounce = G->ev[G->ev_head];
			G->ev_head = (G->ev_head + 1) % WLSTA_EVRING;
			got = 1;
		}
		spin_unlock_irqrestore(&G->evlock, flags);
		if (got)
			break;
		if (fp->f_flags & O_NONBLOCK) {
			ret = -EAGAIN;
			goto out;
		}
		if (wait_event_interruptible(G->evwq, G->ev_head != G->ev_tail)) {
			ret = -ERESTARTSYS;
			goto out;
		}
	}
	if (n < ev_bounce.len)
		ret = -EINVAL;
	else if (copy_to_user(ubuf, ev_bounce.buf, ev_bounce.len))
		ret = -EFAULT;
	else
		ret = (ssize_t)ev_bounce.len;
out:
	mutex_unlock(&ev_read_mtx);
	return ret;
}
static unsigned int wlsta_ev_poll(struct file *fp, poll_table *wait)
{
	if (!G)
		return 0;
	poll_wait(fp, &G->evwq, wait);
	return (G->ev_head != G->ev_tail) ? (POLLIN | POLLRDNORM) : 0;
}
static const struct file_operations wlsta_ev_fops = {
	.owner = THIS_MODULE,
	.read  = wlsta_ev_read,
	.poll  = wlsta_ev_poll,
	.llseek = no_llseek,
};
static struct miscdevice wlsta_ev_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name  = "wl_sta_event",
	.fops  = &wlsta_ev_fops,
};

/* --- wlsta0 net_device_ops --- */
static int wlsta_ndo_open(struct net_device *dev)
{
	/* The carrier follows the association. sim2_sync_assoc
	 * only acts on a linked transition, so an unconditional carrier_off
	 * here left an associated wlsta0 without carrier after "ip link set
	 * down; up". */
	if (G->linked)
		netif_carrier_on(dev);
	else
		netif_carrier_off(dev);
	napi_enable(&G->napi);
	netif_start_queue(dev);
	local_bh_disable();
	napi_schedule(&G->napi);	/* frames queued while down */
	local_bh_enable();
	return 0;
}
static int wlsta_ndo_stop(struct net_device *dev)
{
	netif_stop_queue(dev);
	napi_disable(&G->napi);
	skb_queue_purge(&G->napi_q);
	return 0;
}
/*
 * Fcache calls this directly for a flow hit, from the receiving
 * driver's softirq, with an FKB or an skb as the "skb" argument, without the
 * qdisc, without HARD_TX_LOCK and without refreshing trans_start
 * (a USB Ethernet driver hung that way). So: take the queue _xmit_lock with BH off
 * unless this CPU already owns it (the stack's own call), drop while the
 * queue is stopped (device going down), refresh trans_start, translate the
 * NBuff, and only then touch skb fields. The FSM itself is still serialised
 * by fsmlock, and no RX is delivered from in here (sim2_flush_rx defers it).
 */
static netdev_tx_t wlsta_ndo_xmit(struct sk_buff *skb_in, struct net_device *dev)
{
	struct netdev_queue *txq = netdev_get_tx_queue(dev, 0);
	struct sk_buff *skb;
	const u8 *eth;
	unsigned int len;
	bool locked = false;
	int cpu;

	local_bh_disable();
	cpu = smp_processor_id();
	if (READ_ONCE(txq->xmit_lock_owner) != cpu) {
		__netif_tx_lock(txq, cpu);
		locked = true;
	}
#ifdef WLSTA_BLOG
	if (netif_xmit_stopped(txq)) {
		skb = NULL;
	} else {
		if (!IS_SKBUFF_PTR(skb_in) && G)
			G->c_tx_fkb++;
		skb = nbuff_xlate((pNBuff_t)skb_in);
	}
	if (!skb) {
		dev->stats.tx_dropped++;
		if (G)
			G->c_tx_stopdrop++;
		nbuff_free((pNBuff_t)skb_in);
		goto out;
	}
	if (locked && G)
		G->c_tx_fcache_lock++;
#else
	skb = skb_in;
	if (netif_xmit_stopped(txq)) {
		dev->stats.tx_dropped++;
		dev_kfree_skb(skb);
		goto out;
	}
#endif
	txq->trans_start = jiffies;

	/* the stack linearises for a non-SG device; be defensive anyway */
	if (skb_linearize(skb)) {
		dev->stats.tx_dropped++;
		dev_kfree_skb(skb);
		goto out;
	}
#ifdef WLSTA_BLOG
	/* usbnet/r8152 rule: learn flows only from linear, non-GSO frames */
	if (wlsta_blog_on() && wlsta_is_bptr(skb->blog_p) &&
	    !skb_is_gso(skb) && !skb_is_nonlinear(skb)) {
		skb->blog_p->wl = 0;	/* no WFD/HW-acc claims for wlsta0 */
		blog_emit(skb, dev, TYPE_ETH, 0, wlsta_blog_phy);
		if (G)
			G->c_tx_emit++;
	}
#endif
	eth = skb->data;
	len = skb->len;
	if (G && len >= 14) {
		struct sk_buff_head rx;
		unsigned long flags;

		__skb_queue_head_init(&rx);
		spin_lock_irqsave(&G->fsmlock, flags);
		if (G->arm_mode) {
			/* arm=1: the ToDS uplink through the MLME core to
			 * op_tx_data, which queues it for the work (CCMP with
			 * the PTK once it is installed, then the stock raw
			 * chain). EAPOL takes the
			 * supplicant entry, as in sim=2 -- wl_sta_mlme_tx_8023
			 * refuses everything before RUN, so M2 and M4 of the
			 * 4-way were dropped. */
			if (eth[12] != 0x88 || eth[13] != 0x8e)
				wl_sta_mlme_tx_8023(&mlme, eth, len);
			else if (wl_sta_mlme_state(&mlme) == WL_STA_4WAY ||
				 wl_sta_mlme_state(&mlme) == WL_STA_RUN)
				wl_sta_mlme_eapol_from_supplicant(&mlme, eth + 14,
								  len - 14);
			else
				mlme.c_tx_drop++;	/* no BSS to address it to */
		} else
			/* EAPOL or data to the AP; its reply is queued back up */
			wl_sim2_xmit(&G->s, eth, len);
		sim2_take_rx(&rx);
		spin_unlock_irqrestore(&G->fsmlock, flags);
		sim2_flush_rx(&rx);
		dev->stats.tx_packets++;
		dev->stats.tx_bytes += len;
	}
	dev_kfree_skb(skb);
out:
	if (locked)
		__netif_tx_unlock(txq);
	local_bh_enable();
	return NETDEV_TX_OK;
}
static int arm_ioctl(u32 cmd, int set, const u8 *in, u32 in_len, u8 *out,
		     u32 out_cap, u32 *used, u32 *needed);

static int wlsta_ndo_ioctl(struct net_device *dev, struct ifreq *ifr, int cmd)
{
	/* wl_ioctl_t (24 bytes): parsed and clamped by wl_sta_ioctl_parse_hdr /
	 * wl_sta_ioctl_copyout_len in wl_ioctl_core.c, so the bounds used here
	 * are the ones the offline fuzz test exercises. */
	static u8 inbuf[2048];
	static u8 outbuf[8192];
	struct wl_ioc_req req;
	struct sk_buff_head rx;
	void __user *ubuf;
	u32 used = 0, needed = 0, cp;
	unsigned long flags;
	u8 raw[24];
	int rc, ret = 0;

	if (cmd != SIOCDEVPRIVATE)
		return -EOPNOTSUPP;
	/* dev_ioctl passes SIOCDEVPRIVATE on without the CAP_NET_ADMIN check
	 * it makes for SIOCSIF* (Linux 4.1), and these commands join, install
	 * keys and disconnect: for the network administrator only (the
	 * supplicant and wl-sta-uplink run as root), reads included. */
	if (!ns_capable(dev_net(dev)->user_ns, CAP_NET_ADMIN))
		return -EPERM;
	if (!ifr->ifr_data || !G)
		return -EINVAL;

	/* process context only (dev_ioctl, under RTNL); a mutex serialises
	 * the static buffers */
	mutex_lock(&G->ioctl_mtx);

	if (copy_from_user(raw, ifr->ifr_data, sizeof(raw))) {
		ret = -EFAULT;
		goto out;
	}
	wl_sta_ioctl_parse_hdr(raw, sizeof(inbuf), &req);
	ubuf = (void __user *)(unsigned long)req.buf;
	memset(inbuf, 0, sizeof(inbuf));
	if (req.in_len && copy_from_user(inbuf, ubuf, req.in_len)) {
		ret = -EFAULT;
		goto out;
	}

	if (G->arm_mode) {
		/* the arm=1 wl-ioctl view. Its callbacks take
		 * fsmlock and the perimeter lock themselves (stock calls must
		 * not run with interrupts off). */
		rc = arm_ioctl(req.cmd, req.set, inbuf, req.in_len, outbuf,
			       sizeof(outbuf), &used, &needed);
		goto ioctl_done;
	}
	__skb_queue_head_init(&rx);
	spin_lock_irqsave(&G->fsmlock, flags);	/* start_join/key/pump run here */
	rc = wl_sim2_ioctl(&G->s, req.cmd, req.set, inbuf, req.in_len,
			   outbuf, sizeof(outbuf), &used, &needed);
	sim2_take_rx(&rx);
	spin_unlock_irqrestore(&G->fsmlock, flags);
	sim2_flush_rx(&rx);			/* e.g. M1 queued by a join */

	/* An SAE frame (ioctl 325) leaves the fake AP with P-256 work
	 * (milliseconds on the A9). It runs here, in process context, holding
	 * ioctl_mtx (the only path that can queue an SAE frame or restart a
	 * join) but NOT the IRQ-off fsmlock; the reply is sent under the lock.
	 * No heavy crypto ever runs in softirq or under a spinlock
	 * (that starves the receive path). */
	while (wl_sim2_sae_pending(&G->s)) {
		ktime_t t0 = ktime_get();
		u32 us;

		wl_sim2_sae_work(&G->s);
		us = (u32)ktime_us_delta(ktime_get(), t0);
		G->sae_us_last = us;
		if (us > G->sae_us_max)
			G->sae_us_max = us;
		__skb_queue_head_init(&rx);
		spin_lock_irqsave(&G->fsmlock, flags);
		wl_sim2_sae_flush(&G->s);
		sim2_take_rx(&rx);
		spin_unlock_irqrestore(&G->fsmlock, flags);
		sim2_flush_rx(&rx);
	}
ioctl_done:
	if (rc < 0) {
		ret = -EINVAL;		/* backend treats any <0 as failure */
		goto out;
	}

	cp = ubuf ? wl_sta_ioctl_copyout_len(used, req.len, sizeof(outbuf)) : 0;
	if (cp && copy_to_user(ubuf, outbuf, cp)) {
		ret = -EFAULT;
		goto out;
	}
	/* write back used/needed into the user's wl_ioctl_t (offsets 16,20) */
	{
		u32 fields[2] = { used, needed };

		if (copy_to_user((u8 __user *)ifr->ifr_data + 16, fields, sizeof(fields)))
			ret = -EFAULT;
	}
out:
	mutex_unlock(&G->ioctl_mtx);
	return ret;
}
static const struct net_device_ops wlsta_netdev_ops = {
	.ndo_open       = wlsta_ndo_open,
	.ndo_stop       = wlsta_ndo_stop,
	.ndo_start_xmit = wlsta_ndo_xmit,
	.ndo_do_ioctl   = wlsta_ndo_ioctl,
};

static void wlsta_setup(struct net_device *dev)
{
	ether_setup(dev);
	dev->netdev_ops = &wlsta_netdev_ops;
	dev->tx_queue_len = 100;
}

/* 250 ms tick (softirq): retransmit M1/M3 while the 4-way is outstanding
 * and deliver whatever that queued. The STA FSM is NOT ticked: in sim=2
 * wpa_supplicant owns the handshake timeout. */
static void sim2_tick_fn(unsigned long data)
{
	struct sk_buff_head rx;
	unsigned long flags;

	(void)data;
	if (!G || G->stopping)
		return;
	__skb_queue_head_init(&rx);
	spin_lock_irqsave(&G->fsmlock, flags);
	wl_sim2_tick(&G->s);
	sim2_take_rx(&rx);
	spin_unlock_irqrestore(&G->fsmlock, flags);
	sim2_flush_rx(&rx);
	if (!G->stopping)
		mod_timer(&G->tick, jiffies + msecs_to_jiffies(250));
}

static int wl_sta_sim2_start(void)
{
	int rc, akm;
	size_t pl = sim_psk ? strlen(sim_psk) : 0;
	struct wl_sim2_cfg cfg;

	if (pl < 8 || pl > 63) {
		pr_err("wl_sta: sim2: sim_psk must be 8..63 characters; refusing.\n");
		return -EINVAL;
	}
	if (!sim_akm || !strcmp(sim_akm, "psk")) {
		akm = WL_SIM_AKM_PSK;
	} else if (!strcmp(sim_akm, "sae")) {
		akm = WL_SIM_AKM_SAE;
	} else if (!strcmp(sim_akm, "trans")) {
		akm = WL_SIM_AKM_TRANS;
	} else if (!strcmp(sim_akm, "owe")) {
		/* the OWE ECDH runs in the deferred SAE work step, in
		 * ndo_do_ioctl after fsmlock is dropped, as SAE does */
		akm = WL_SIM_AKM_OWE;
	} else {
		pr_err("wl_sta: sim2: sim_akm must be psk, sae, trans or owe; refusing.\n");
		return -EINVAL;
	}

	G = &g_sim2_storage;
	memset(G, 0, sizeof(*G));
	spin_lock_init(&G->fsmlock);
	spin_lock_init(&G->evlock);
	mutex_init(&G->ioctl_mtx);
	skb_queue_head_init(&G->rxq);
	skb_queue_head_init(&G->napi_q);
	init_waitqueue_head(&G->evwq);

	/* PBKDF2 (4096 iterations) and, for SAE, the PWE loop run once here,
	 * in process context, no lock held (wl_sim2_init) */
	memset(&cfg, 0, sizeof(cfg));
	memcpy(cfg.self, SIM2_SELF, 6);
	memcpy(cfg.bssid, SIM2_BSSID, 6);
	memcpy(cfg.ssid, SIM2_SSID, SIM2_SSID_LEN);
	cfg.ssid_len = SIM2_SSID_LEN;
	cfg.channel = 6;
	cfg.password = sim_psk;
	cfg.akm = akm;
	cfg.reflect = sim_reflect;
	if (wl_sim2_init(&G->s, &s2_ops, NULL, &cfg)) {
		pr_err("wl_sta: sim2: init refused the configuration\n");
		G = NULL;
		return -EINVAL;
	}
	if ((akm == WL_SIM_AKM_SAE || akm == WL_SIM_AKM_TRANS) && !G->s.sae_pwe_ok) {
		pr_err("wl_sta: sim2: no SAE password element; refusing\n");
		G = NULL;
		return -EINVAL;
	}

	rc = misc_register(&wlsta_ev_misc);
	if (rc) {
		pr_err("wl_sta: sim2: misc_register(/dev/wl_sta_event) failed %d\n", rc);
		G = NULL;
		return rc;
	}

	G->dev = alloc_netdev(0, WLSTA_IFNAME, NET_NAME_UNKNOWN, wlsta_setup);
	if (!G->dev) {
		misc_deregister(&wlsta_ev_misc);
		G = NULL;
		return -ENOMEM;
	}
	eth_hw_addr_random(G->dev);
	memcpy(G->dev->dev_addr, SIM2_SELF, 6);
	netif_napi_add(G->dev, &G->napi, wlsta_napi_poll, SIM2_NAPI_WEIGHT);

	rc = register_netdev(G->dev);
	if (rc) {
		pr_err("wl_sta: sim2: register_netdev(wlsta0) failed %d\n", rc);
		netif_napi_del(&G->napi);
		free_netdev(G->dev);
		misc_deregister(&wlsta_ev_misc);
		G = NULL;
		return rc;
	}
#ifdef WLSTA_BLOG
	WRITE_ONCE(wlsta_ifindex, G->dev->ifindex);
	if (blog_ok) {
		rc = nf_register_hooks(wlsta_localin_ops,
				       ARRAY_SIZE(wlsta_localin_ops));
		if (rc) {
			/* never leave a Blog path without the local release */
			pr_warn("wl_sta: sim2: LOCAL_IN hook failed %d; blog off\n", rc);
			blog_ok = 0;
		} else {
			G->localin_on = 1;
		}
	}
	pr_info("wl_sta: sim2: wlsta0 Blog/fcache hooks %s (blog=%d blog_local=%d phy=%d, LOCAL_IN release %s)\n",
		blog_ok ? "available" : "UNAVAILABLE", wlsta_blog,
		wlsta_blog_local, wlsta_blog_phy, G->localin_on ? "on" : "off");
#endif
	setup_timer(&G->tick, sim2_tick_fn, 0);
	mod_timer(&G->tick, jiffies + msecs_to_jiffies(250));
	pr_info("wl_sta: sim2: wlsta0 + /dev/wl_sta_event up; drive with "
		"wpa_supplicant -Dwl -iwlsta0 (SSID %s, akm %s%s)\n", SIM2_SSID,
		wl_sim_ap_akm_name(akm),
		akm == WL_SIM_AKM_PSK ? "" : akm == WL_SIM_AKM_OWE ?
		", PMF; OWE needs key_mgmt=OWE owe_only=1" :
		", PMF; SAE needs driver_param evsrc=dev");
	return 0;
}

static void wl_sta_sim2_stop(void)
{
	struct wl_sim2_totals t;

	if (!G)
		return;
	mutex_lock(&sim2_life);		/* waits out an in-flight sim_ctl */
	G->stopping = 1;
	mutex_unlock(&sim2_life);
	del_timer_sync(&G->tick);	/* callback won't re-arm once stopping */
	/* waits out xmit and (RTNL) ioctls; GOING_DOWN/DOWN make fcache flush
	 * every flow on wlsta0 (stock fcacheDrvNetDevNotifier,
	 * blog_notify_async_wait) before the device goes */
	unregister_netdev(G->dev);
#ifdef WLSTA_BLOG
	if (G->localin_on)
		nf_unregister_hooks(wlsta_localin_ops,
				    ARRAY_SIZE(wlsta_localin_ops));
	WRITE_ONCE(wlsta_ifindex, 0);
#endif
	netif_napi_del(&G->napi);
	__skb_queue_purge(&G->rxq);	/* nothing queues once the above stop */
	skb_queue_purge(&G->napi_q);
	free_netdev(G->dev);
	misc_deregister(&wlsta_ev_misc);	/* no open fd: it pins the module */
	/* cumulative SAE counters (the per-join ones in G->s.ap are
	 * reset at every join) */
	wl_sim2_totals(&G->s, &t);
	pr_info("wl_sta: sim2: stop (joins=%lu link up/down=%lu/%lu rx_drop=%lu napi_drop=%lu ctl=%lu sae ok/fail=%u/%u ev_drop=%lu)\n",
		G->s.c_join, G->s.c_link_up, G->s.c_link_down, G->c_rx_drop,
		G->c_napi_drop, G->s.c_ctl, t.sae_ok, t.sae_fail,
		G->c_ev_drop);
#ifdef WLSTA_BLOG
	pr_info("wl_sta: sim2: blog rx done/blog/norm/bypass/drop=%lu/%lu/%lu/%lu/%lu tx fkb/emit/stopdrop/fcache=%lu/%lu/%lu/%lu localin_skip=%ld\n",
		G->c_rx_done, G->c_rx_blog, G->c_rx_norm, G->c_rx_bypass,
		G->c_rx_bdrop, G->c_tx_fkb, G->c_tx_emit, G->c_tx_stopdrop,
		G->c_tx_fcache_lock, atomic_long_read(&wlsta_localin_skipped));
#endif
	G = NULL;
}

/*
 * sim_ctl (sim=2 only; root-only sysfs, /sys/module/wl_sta/parameters/sim_ctl):
 * write "deauth", "disassoc", "rekey_ptk" or "rekey_gtk" to make the fake AP
 * tear down the association or start a rekey; "hold_m3" makes it withhold M3
 * after the next good M2 (a real half-finished 4-way: PTK derived, nothing
 * installed) until "release"; with PMF, "deauth_bcast" sends a
 * broadcast deauth (BIP-protected when the association has PMF) and
 * "deauth_spoof" a forged unprotected unicast one that leaves the AP
 * associated (a PMF STA must ignore it); with PMF, "deauth"/"disassoc" are
 * CCMP-protected. Read for a one-line status (the SAE/PMF counters are
 * cumulative across joins). Runs in process context.
 */
static int sim_ctl_set(const char *val, const struct kernel_param *kp)
{
	struct sk_buff_head rx;
	unsigned long flags;
	int rc;

	(void)kp;
	mutex_lock(&sim2_life);
	if (!G || G->stopping) {
		mutex_unlock(&sim2_life);
		return -ENODEV;
	}
	__skb_queue_head_init(&rx);
	spin_lock_irqsave(&G->fsmlock, flags);
	rc = wl_sim2_ctl(&G->s, val);
	sim2_take_rx(&rx);
	spin_unlock_irqrestore(&G->fsmlock, flags);
	sim2_flush_rx(&rx);
	mutex_unlock(&sim2_life);
	return rc == -2 ? -EINVAL : rc ? -EBUSY : 0;
}

static int sim_ctl_get(char *buf, const struct kernel_param *kp)
{
	static struct wl_sim2_totals t;	/* under sim2_life; off the stack */
	unsigned long flags;
	int n;

	(void)kp;
	mutex_lock(&sim2_life);
	if (!G || G->stopping) {
		mutex_unlock(&sim2_life);
		return scnprintf(buf, PAGE_SIZE, "inactive\n");
	}
	spin_lock_irqsave(&G->fsmlock, flags);
	n = scnprintf(buf, PAGE_SIZE,
		      "sta=%s ap=%s linked=%d joins=%lu up=%lu down=%lu m1=%u m2=%u m3=%u m4=%u "
		      "m3_hold=%s m3_held=%u ptk_rekey=%u gtk_rekey=%u keyreq=%u deauth=%u disassoc=%u giveup=%u "
		      "mic_fail=%d icmp=%u arp=%u loop=%u rx_drop=%lu tx_drop=%u ",
		      wl_sta_mlme_state_name(wl_sta_mlme_state(&G->s.sta)),
		      wl_sim_ap_state_name(G->s.ap.state), G->linked, G->s.c_join,
		      G->s.c_link_up, G->s.c_link_down, G->s.ap.c_m1, G->s.ap.c_m2,
		      G->s.ap.c_m3, G->s.ap.c_m4, wl_sim_ap_hold_name(&G->s.ap),
		      G->s.ap.c_m3_held, G->s.ap.c_ptk_rekey, G->s.ap.c_gtk_rekey,
		      G->s.ap.c_key_request, G->s.ap.c_deauth_tx, G->s.ap.c_disassoc_tx,
		      G->s.ap.c_give_up, G->s.ap.mic_fail, G->s.ap.c_icmp_reply,
		      G->s.ap.c_arp_reply, G->s.ap.c_loopback, G->c_rx_drop,
		      G->s.sta.c_tx_drop);
	n += scnprintf(buf + n, PAGE_SIZE - n,
		       "reflect=%u napi_drop=%lu",
		       G->s.ap.c_reflect, G->c_napi_drop);
	/* SAE / PMF (cumulative across joins) */
	wl_sim2_totals(&G->s, &t);
	n += scnprintf(buf + n, PAGE_SIZE - n,
		       " akm=%s assoc_akm=%s pmf=%d sae_commit=%u sae_confirm=%u sae_ok=%u sae_fail=%u"
		       " ev_ext_auth=%lu ev_auth=%lu ev_masked=%lu ev_drop=%lu scb_assoc=%lu igtk=%lu"
		       " assoc_reject=%u deauth_prot=%u deauth_bip=%u deauth_spoof=%u ap_rx_deauth=%u ap_rx_deauth_drop=%u"
		       " sta_unprot_drop=%u sta_prot_ok=%u sta_prot_bad=%u sta_bip_ok=%u sta_bip_bad=%u"
		       " sae_us_last=%u sae_us_max=%u",
		       wl_sim_ap_akm_name(G->s.akm),
		       G->s.ap.sae_assoc ? "sae" : "psk", G->s.ap.pmf,
		       t.sae_commit, t.sae_confirm, t.sae_ok, t.sae_fail,
		       G->s.c_ev_ext_auth, G->s.c_ev_auth,
		       G->s.c_ev_masked, G->c_ev_drop, G->s.c_scb_assoc, G->s.c_igtk,
		       t.assoc_reject, t.deauth_prot, t.deauth_bip, t.deauth_spoof,
		       t.ap_rx_deauth, t.ap_rx_deauth_drop, t.sta_unprot_drop,
		       t.sta_prot_ok, t.sta_prot_bad, t.sta_bip_ok, t.sta_bip_bad,
		       G->sae_us_last, G->sae_us_max);
#ifdef WLSTA_BLOG
	n += scnprintf(buf + n, PAGE_SIZE - n,
		       " blog=%d blog_ok=%d blog_local=%d blog_localin=%d rx_done=%lu rx_blog=%lu rx_norm=%lu rx_bypass=%lu rx_bdrop=%lu "
		       "tx_fkb=%lu tx_emit=%lu tx_stopdrop=%lu tx_fcache=%lu localin_skip=%ld",
		       READ_ONCE(wlsta_blog), blog_ok, READ_ONCE(wlsta_blog_local),
		       READ_ONCE(wlsta_blog_localin),
		       G->c_rx_done, G->c_rx_blog, G->c_rx_norm, G->c_rx_bypass,
		       G->c_rx_bdrop, G->c_tx_fkb, G->c_tx_emit, G->c_tx_stopdrop,
		       G->c_tx_fcache_lock,
		       atomic_long_read(&wlsta_localin_skipped));
#endif
	n += scnprintf(buf + n, PAGE_SIZE - n, "\n");
	spin_unlock_irqrestore(&G->fsmlock, flags);
	mutex_unlock(&sim2_life);
	return n;
}

static const struct kernel_param_ops sim_ctl_ops = {
	.set = sim_ctl_set,
	.get = sim_ctl_get,
};
module_param_cb(sim_ctl, &sim_ctl_ops, NULL, 0600);
MODULE_PARM_DESC(sim_ctl, "sim=2: write deauth|disassoc|rekey_ptk|rekey_gtk|hold_m3|release|deauth_bcast|deauth_spoof to drive the built-in test AP; read for status");

/* ===================================================================
 * The arm=1 downlink feeds the NAPI/Blog path.
 * wl_sta_arm_tap_rx() is the entry the arm=1 RX tap
 * calls with one captured 802.11 MPDU (from wl.ko's RX path, which runs in
 * the wl_dpc tasklet, i.e. softirq). It runs the downlink core
 * (op_rx_data -> wl_arm_keys_rx_data: classify, the module's
 * key for the key id, PN replay check, software CCMP, 802.3 decap) and
 * queues the frame on the same napi_q that sim=2 uses, so the same
 * wlsta_napi_poll -> wlsta_rx_one runs blog_sinit (phy 8) before
 * eth_type_trans/netif_receive_skb. Uplink: the same fcache-safe xmit,
 * which in arm mode hands the frame to the MLME core (op_tx_data).
 * COMPILED AND LINK-CHECKED ONLY: arm=1 still declines to start without a
 * bound BCM4360, so wl_sta_arm_netdev_start() is referenced, not called.
 * =================================================================== */
static DEFINE_SPINLOCK(arm_tap_lock);	/* the tap's static frame buffer */

/* Offsets an offline test of this BUILT module reads
 * (it runs wl_sta_arm_tap_rx and
 * wlsta_napi_poll from the .ko); 48 bytes of .rodata. */
static const u32 wlsta_emu_layout[] __used = {
	0x574c5354,				/* "WLST" */
	offsetof(struct wlsta_glue, dev),
	offsetof(struct wlsta_glue, arm_mode),
	offsetof(struct wlsta_glue, napi),
	offsetof(struct wlsta_glue, napi_q),
	offsetof(struct wlsta_glue, c_rx_done),
	offsetof(struct wlsta_glue, c_rx_blog),
	offsetof(struct wlsta_glue, c_rx_norm),
	offsetof(struct napi_struct, dev),
	offsetof(struct wl_sta_mlme, self),
	offsetof(struct wl_sta_mlme, sel) + offsetof(struct wl_sta_bss, bssid),
	offsetof(struct sk_buff, blog_p),
	/* the /dev/wl_sta_event ring, so the test can read the
	 * WLC_E_AUTH record the SAE tap posts.
	 * Appended: the first 12 entries keep their meaning. */
	offsetof(struct wlsta_glue, ev),
	offsetof(struct wlsta_glue, ev_head),
	offsetof(struct wlsta_glue, ev_tail),
	(u32)sizeof(struct sim_ev),
	WLSTA_EVHDR,
	/* the arm_pmf state (wl_arm_pmf.h), appended */
	offsetof(struct wl_arm_pmf, tk_valid),
	offsetof(struct wl_arm_pmf, rx_pn),
	offsetof(struct wl_arm_pmf, igtk),
	(u32)sizeof(struct wl_arm_pmf_igtk),
	offsetof(struct wl_arm_pmf, mfp),
	offsetof(struct wl_sta_dev, igtk_install),
	offsetof(struct wl_sta_dev, action_tx),
	(u32)sizeof(struct wl_sta_dev),
	/* the join harness,
	 * appended. The sk_buff offsets are also the cross-check that this
	 * module's struct sk_buff is the one the stock wl.ko packet code
	 * writes (osl_pktget: data +40, len +44, tail +316). */
	offsetof(struct sk_buff, data),
	offsetof(struct sk_buff, len),
	offsetof(struct sk_buff, tail),
	offsetof(struct sk_buff, head),
	offsetof(struct sk_buff, end),
	offsetof(struct sk_buff, cb),
	(u32)sizeof(struct sk_buff),
	offsetof(struct sk_buff_head, qlen),
	offsetof(struct net_device, dev_addr),
	(u32)sizeof(struct net_device),
	offsetof(struct wl_sta_mlme, state),
	offsetof(struct wlsta_glue, linked),
	offsetof(struct wl_sta_dev, associated),
	offsetof(struct wlsta_glue, fsmlock),
	offsetof(struct wlsta_glue, evlock),
	offsetof(struct wlsta_glue, ioctl_mtx),
	offsetof(struct net_device, _tx),
	(u32)sizeof(struct netdev_queue),
	offsetof(struct sk_buff_head, lock),
	/* the module-owned keys (arm_keys, struct wl_arm_keys) */
	offsetof(struct wl_arm_key, valid),
	offsetof(struct wl_arm_key, tk),
	offsetof(struct wl_arm_key, rx_pn),
	(u32)sizeof(struct wl_arm_key),
	offsetof(struct wl_arm_keys, tx_pn),
	offsetof(struct wl_arm_keys, gtk),
	/* netif_running reads dev->state (H2's radiotap check) */
	offsetof(struct net_device, state),
};
static u8 arm_tap_out[WL_STA_MAX_FRAME];
static unsigned long c_arm_tap_ok, c_arm_tap_left, c_arm_tap_drop;
static unsigned long c_arm_tap_auth;	/* SAE auth frames -> events */
static unsigned long c_arm_auth_dup, c_arm_auth_late;	/* the AP's retries; outside an SAE exchange */
static struct wl_arm_auth_seen arm_auth_seen;		/* under fsmlock */
static unsigned long c_arm_tap_mlme;	/* open-auth/assoc-resp -> MLME */
static unsigned long c_arm_tap_bss;	/* the target's Beacon -> scan done */
static unsigned long c_arm_tap_mic, c_arm_tap_replay, c_arm_tap_dup;	/* CCMP failures, replays, the AP's retries */
static unsigned long c_arm_retake, c_arm_scb_free;	/* re-asserts, release frees */

/* ===================================================================
 * Robust management frames on arm=1.
 * arm_pmf holds the PMF state (wl_arm_pmf.c); the tap verifies and
 * unprotects Deauth/Disassoc/robust Action from the AP and posts events,
 * answers SA Query Requests through a deferred TX, and protected TX draws
 * its PN from the one TX counter of the PTK, which data frames use too.
 * That counter is the module's (arm_keys.tx_pn), not
 * the stock key's TX IV, so the draw needs only arm_tap_lock, which covers
 * arm_pmf, arm_keys and the tap buffers. The perimeter lock
 * (arm_tx_perim_lock, below) covers every call into wl.ko and is taken BEFORE
 * arm_tap_lock (the tap never takes it). It is the driver's WL_LOCK
 * (not wl+212), falling back to a module mutex off-hardware.
 * =================================================================== */
static struct wl_arm_pmf arm_pmf;
static DEFINE_MUTEX(arm_tx_mtx);	/* the perimeter without a bound wl */
/* the join sequencing's state; see the block below */
static int arm_bound;			/* wl_sta_arm_bind done */
static int arm_linked;			/* association reflected; under fsmlock */
static int arm_scan_on;			/* a join waits for the target's Beacon */
static u8 arm_join_bssid[6];		/* the join target (the tap's TA filter) */
static void arm_kick(void);
static int arm_scb_check;		/* set by the tap, taken by the work */
static unsigned long arm_scb_check_at;	/* the next periodic SCB check */
static unsigned long arm_ap_heard_j;	/* the AP's last frame on the hook */
static unsigned long arm_loss_j;	/* bcn_loss in jiffies, 0 = off */
static unsigned long c_arm_link_lost;
static unsigned long c_arm_keep_probe;	/* keep-alive Probe Requests */
#define ARM_E_LINK_BCN_LOSS	1	/* WLC_E_LINK reason: beacon loss */
static void arm_note_bss_ies(const u8 *f, u32 len);
/* directed Probe Requests while the join scans;
 * under fsmlock. A hidden BSS's Beacon carries no usable SSID, so the join
 * asks the target itself, at once for a hidden Beacon and from the tick when
 * nothing with the SSID came for ARM_PROBE_J; at most one per ARM_PROBE_J. */
#define ARM_PROBE_J		(HZ / 2)
static unsigned long arm_probe_at;	/* the last probe, or the join start */
static int arm_probe_n;			/* probes of this join */
static void arm_probe_locked(void);

/*
 * The perimeter: wl.ko's WL_LOCK (8068bdd8's code).
 * The wlc layer takes no lock of its own; every stock entry into
 * it holds WL_LOCK, which is a spinlock at wl+36 when wl+472 != 0 and the
 * semaphore at wl+20 otherwise: wl_start_int_0 (0x211a28..0x211a98) around
 * wlc_sendpkt, wl_dpc_rxwork (0x212094..0x2120ec) around wlc_dpc and so
 * wlc_recv, wl_ioctl (0x173890..0x1738c0) around wlc_ioctl. wl+472 is
 * (passivemode == 0) (wl_attach at 0x173bc4, 0x173d44, "wl: passivemode=%x");
 * passivemode is 1 in the image (0x394a9c) and the stock /etc/init.d/wireless
 * passes none, so the routers run on the semaphore.
 * Not wl+212: that is only the lock of wl's own software TX
 * queue (wl_start enqueues under it and wl_start_txqwork drops it before
 * wl_start_int_0), so it never serialised the module against wlc_dpc or
 * wlc_sendpkt. Because WL_LOCK may be a semaphore, every caller is in process
 * context with no spinlock held (the SA Query flush runs in the work item,
 * not from a timer). arm_wl is the wl handle wl_sta_arm_bind
 * sets; without it a module mutex stands in. The tap never holds this.
 */
#define ARM_WL_OFF_SEM		20	/* wl->sem (WL_LOCK, passive mode) */
#define ARM_WL_OFF_LOCK		36	/* wl->lock (WL_LOCK otherwise) */
#define ARM_WL_OFF_DISPATCH	472	/* u8: passivemode == 0 */
static void *arm_wl;		/* wl wrapper: WL_LOCK lives in it */

static void arm_tx_perim_lock(unsigned long *flags)
{
	(void)flags;
	if (!arm_wl)
		mutex_lock(&arm_tx_mtx);
	else if (*((u8 *)arm_wl + ARM_WL_OFF_DISPATCH))
		raw_spin_lock_bh((raw_spinlock_t *)((u8 *)arm_wl + ARM_WL_OFF_LOCK));
	else
		down((struct semaphore *)((u8 *)arm_wl + ARM_WL_OFF_SEM));
}

static void arm_tx_perim_unlock(unsigned long *flags)
{
	(void)flags;
	if (!arm_wl)
		mutex_unlock(&arm_tx_mtx);
	else if (*((u8 *)arm_wl + ARM_WL_OFF_DISPATCH))
		raw_spin_unlock_bh((raw_spinlock_t *)((u8 *)arm_wl + ARM_WL_OFF_LOCK));
	else
		up((struct semaphore *)((u8 *)arm_wl + ARM_WL_OFF_SEM));
}

/* the one TX PN of the PTK (data and protected management); arm_tap_lock */
static u64 arm_pmf_tx_pn(void *ctx)
{
	(void)ctx;
	return wl_arm_keys_tx_pn_next(&arm_keys);
}

/* A new association: MFP negotiated (MFPC in both RSN IEs) or not. Starts
 * with no keys. */
static __used void wl_sta_arm_pmf_join(const u8 *bssid, int mfp)
{
	unsigned long f;

	spin_lock_irqsave(&arm_tap_lock, f);
	wl_arm_pmf_init(&arm_pmf, mlme.self);
	wl_arm_pmf_assoc(&arm_pmf, bssid, mfp);
	arm_pmf.tx_pn_next = arm_pmf_tx_pn;
	arm_keys_wipe();
	spin_unlock_irqrestore(&arm_tap_lock, f);
}

/* The PTK: into the module's store for data, and into arm_pmf
 * for the management CCMP; a new one (a rekey) restarts the RX PNs, and the
 * TX PN keeps counting.
 * Returns 0, or -1 for a bad key. */
static __used int wl_sta_arm_pmf_ptk(const u8 *tk, u32 len)
{
	unsigned long f;
	int rc;

	spin_lock_irqsave(&arm_tap_lock, f);
	rc = wl_arm_keys_set_ptk(&arm_keys, tk, len);
	if (!rc)
		rc = wl_arm_pmf_set_ptk(&arm_pmf, tk, len, 0);
	if (rc)
		arm_keys.ptk.valid = 0;
	spin_unlock_irqrestore(&arm_tap_lock, f);
	return rc;
}

/* A GTK and its RSC; 0 or -1 */
static __used int wl_sta_arm_gtk(u32 kid, const u8 *key, u32 len,
				 const u8 *rsc6)
{
	unsigned long f;
	int rc;

	spin_lock_irqsave(&arm_tap_lock, f);
	rc = wl_arm_keys_set_gtk(&arm_keys, kid, key, len, rsc6);
	spin_unlock_irqrestore(&arm_tap_lock, f);
	return rc;
}

/* An IGTK (key id 4/5) and its IPN (6 bytes LE) from wsec_key algo 13. */
static __used int wl_sta_arm_pmf_igtk(int kid, const u8 *key, u32 len,
				      const u8 *ipn6)
{
	unsigned long f;
	int rc;

	spin_lock_irqsave(&arm_tap_lock, f);
	rc = wl_arm_pmf_set_igtk(&arm_pmf, kid, key, len, ipn6);
	spin_unlock_irqrestore(&arm_tap_lock, f);
	return rc;
}

/* one 802.3 frame for the stack -> napi_q. Queue only: the caller holds
 * arm_tap_lock with IRQs off, and local_bh_enable must not run there
 * (__local_bh_enable_ip WARNs on irqs_disabled()), so
 * the caller schedules the poll with wlsta_rx_kick after its unlock, as
 * sim2_flush_rx does after fsmlock. */
static int wlsta_rx_enqueue(const u8 *eth, size_t len)
{
	struct sk_buff *skb;
	unsigned long flags;

	if (!G || !G->dev || len < 14 || len > WL_STA_MAX_FRAME)
		return -EINVAL;
	skb = netdev_alloc_skb(G->dev, len + NET_IP_ALIGN);
	if (!skb) {
		G->c_rx_drop++;
		return -ENOMEM;
	}
	skb_reserve(skb, NET_IP_ALIGN);
	memcpy(skb_put(skb, len), eth, len);
	spin_lock_irqsave(&G->napi_q.lock, flags);
	if (skb_queue_len(&G->napi_q) >= SIM2_NAPIQ_MAX) {
		spin_unlock_irqrestore(&G->napi_q.lock, flags);
		G->c_napi_drop++;
		dev_kfree_skb_any(skb);
		return -ENOBUFS;
	}
	__skb_queue_tail(&G->napi_q, skb);
	spin_unlock_irqrestore(&G->napi_q.lock, flags);
	return 0;
}

/* schedule the poll for what wlsta_rx_enqueue queued; IRQs on, no
 * spinlock of ours held (the tap runs in NET_RX softirq, where the
 * bh disable/enable pair only nests) */
static void wlsta_rx_kick(void)
{
	struct wlsta_glue *g = READ_ONCE(G);

	if (!g || !g->dev)
		return;
	local_bh_disable();
	napi_schedule(&g->napi);	/* no-op while wlsta0 is down (NAPI off) */
	local_bh_enable();
}

/* the tap's PMF buffers (serialised by arm_tap_lock) and counters */
static u8 arm_pmf_out[WL_ARM_MAX_FRAME];
static u8 arm_pmf_ev[WL_PMF_RXFRAME_HDR + WL_SIM2_EVDATA_MAX];
static unsigned long c_arm_pmf_ev, c_arm_pmf_unprot, c_arm_pmf_drop;
static void arm_saq_queue(const u8 *req, u32 len);	/* below */

/*
 * Turn one wl_arm_pmf_rx verdict into /dev/wl_sta_event records (the -Dwl
 * backend's formats; brcmfmac fweh.h numbers). Caller holds arm_tap_lock.
 *  DEAUTH/DISASSOC: event 6/12, status 0, reason = the frame's, then
 *    WLC_E_LINK down with the same reason; the PMF keys are forgotten and
 *    the MLME leaves RUN.
 *  UNPROT_*: event 6/12 with status WL_PMF_EVST_UNPROT (the supplicant may
 *    start SA Query); nothing else changes.
 *  ACTION: event 75 (ACTION_FRAME_RX): wl_event_rx_frame_data (BE16 version
 *    1, BE16 chanspec 0 = unknown, BE32 rssi/mactime/rate 0) + the Action
 *    body from the category on, as brcmfmac's p2p.c reads it.
 *  SAQ_REQ: answered by the module (arm_saq_queue), not passed up.
 */
static int arm_pmf_deliver(enum wl_pmf_rx v, const u8 *out, u32 n, u16 reason,
			   const u8 *peer)
{
	u32 ev;

	switch (v) {
	case WL_PMF_RX_DEAUTH:
	case WL_PMF_RX_DISASSOC:
		ev = v == WL_PMF_RX_DEAUTH ? WL_PMF_E_DEAUTH_IND : WL_PMF_E_DISASSOC_IND;
		sim2_post_event(NULL, ev, 0, reason, 0, peer, NULL, 0);
		sim2_post_event(NULL, WL_PMF_E_LINK, 0, reason, 0, peer, NULL, 0);
		wl_arm_pmf_clear(&arm_pmf);
		arm_keys_wipe();	/* the AP left; no key stays */
		if (G) {
			/* the FSM is mutated under fsmlock here too
			 * (taken inside arm_tap_lock; nothing takes them in the
			 * other order), and the link-down events above are the
			 * whole report: arm_sync_assoc posts no second one */
			unsigned long ff;

			spin_lock_irqsave(&G->fsmlock, ff);
			wl_sta_mlme_peer_left(&mlme, v == WL_PMF_RX_DEAUTH);
			arm_linked = 0;
			spin_unlock_irqrestore(&G->fsmlock, ff);
		} else {
			wl_sta_mlme_peer_left(&mlme, v == WL_PMF_RX_DEAUTH);
		}
		if (G) {
			G->linked = 0;
			if (G->dev)
				netif_carrier_off(G->dev);
		}
		/* the work releases the AP's SCB (a wl.ko call,
		 * not from here) */
		arm_kick();
		c_arm_pmf_ev++;
		return WL_ARM_RX_MGMT_EVENT;
	case WL_PMF_RX_UNPROT_DEAUTH:
	case WL_PMF_RX_UNPROT_DISASSOC:
		ev = v == WL_PMF_RX_UNPROT_DEAUTH ? WL_PMF_E_DEAUTH_IND :
						     WL_PMF_E_DISASSOC_IND;
		sim2_post_event(NULL, ev, WL_PMF_EVST_UNPROT, reason, 0, peer,
				NULL, 0);
		c_arm_pmf_unprot++;
		/* the stock RX path may free or clear our AP SCB
		 * for this frame; the work takes it again (arm_scb_retake) */
		WRITE_ONCE(arm_scb_check, 1);
		arm_kick();
		return WL_ARM_RX_MGMT_EVENT;
	case WL_PMF_RX_ACTION:
		if (n <= 24 || n - 24 > WL_SIM2_EVDATA_MAX - WL_PMF_RXFRAME_HDR) {
			c_arm_pmf_drop++;
			return WL_ARM_RX_DROP_SHORT;
		}
		memset(arm_pmf_ev, 0, WL_PMF_RXFRAME_HDR);
		arm_pmf_ev[1] = WL_PMF_RXFRAME_VER;	/* BE16 version */
		memcpy(arm_pmf_ev + WL_PMF_RXFRAME_HDR, out + 24, n - 24);
		sim2_post_event(NULL, WL_PMF_E_ACTION_FRAME_RX, 0, 0, 0, peer,
				arm_pmf_ev, WL_PMF_RXFRAME_HDR + n - 24);
		c_arm_pmf_ev++;
		return WL_ARM_RX_MGMT_EVENT;
	case WL_PMF_RX_SAQ_REQ:
		arm_saq_queue(out, n);
		return WL_ARM_RX_MGMT_EVENT;
	default:
		c_arm_pmf_drop++;
		return WL_ARM_RX_DROP_NOTOURS;
	}
}

/* arm=1 RX tap entry: returns the wl_arm_rx_result; anything but
 * WL_ARM_RX_DELIVER is left to (or dropped by) the stock path. __used keeps
 * it (and what it calls) in the .ko for the offline test; h2=1
 * calls it for each captured frame. */
static __used int wl_sta_arm_tap_rx(const u8 *mpdu, u32 len, int rx_status1)
{
	unsigned long flags;
	u32 n = 0;
	int rc, kick = 0;

	if (!G || !G->arm_mode)
		return WL_ARM_RX_DROP_NOTOURS;
	/* any frame with the joined BSSID as TA (A2) keeps the link */
	if (len >= 16 && READ_ONCE(arm_linked) && !memcmp(mpdu + 10, mlme.sel.bssid, 6))
		WRITE_ONCE(arm_ap_heard_j, jiffies);

	/*
	 * A management frame the tap captured.
	 * An SAE Authentication frame (alg 3) from the joined BSSID to us
	 * becomes a WLC_E_AUTH record on /dev/wl_sta_event, byte-for-byte as
	 * the sim=2 path builds it (sim2_post_event), so the same -Dwl
	 * wpa_supplicant external-auth backend drives SAE on the arm=1 path.
	 * The data core (op_rx_data) only accepts data frames, so the auth
	 * frame must be split off here. The stock path still frees its own
	 * duplicate copy; this only consumes the record, not the skb.
	 */
	{
		u32 po = 0, bo = 0, bl = 0;
		enum wl_arm_mgmt_kind k;

		k = wl_arm_mgmt_classify(mpdu, len, mlme.self,
					 READ_ONCE(arm_scan_on) ? arm_join_bssid :
					 mlme.sel.bssid, &po, &bo, &bl);
		if (k == WL_ARM_MGMT_BSS) {
			/*
			 * The join target's Beacon or
			 * Probe Response while the join scans. If it carries
			 * the SSID asked for, the FSM notes the BSS, selects
			 * it and sends the first Authentication frame (queued:
			 * op_send_mgmt). A Beacon with another SSID leaves the
			 * scan running until the tick's deadline; a hidden one
			 * (empty or zeroed SSID) is answered with a directed
			 * Probe Request. With no scan the frame is
			 * not ours: fall through as before.
			 */
			struct wl_sta_bss b;
			unsigned long ff;
			int took = 0;

			if (READ_ONCE(arm_scan_on) &&
			    wl_sta_parse_bcn_prb(mpdu, len, &b) == 0) {
				spin_lock_irqsave(&G->fsmlock, ff);
				if (arm_scan_on &&
				    wl_sta_mlme_state(&mlme) == WL_STA_SCANNING &&
				    b.ssid_len == mlme.target_ssid_len &&
				    !memcmp(b.ssid, mlme.target_ssid, b.ssid_len)) {
					arm_note_bss_ies(mpdu, len);
					wl_sta_mlme_rx_mgmt(&mlme, mpdu, len);
					wl_sta_mlme_scan_done(&mlme);
					arm_scan_on = 0;
					took = 1;
				} else if (arm_scan_on &&
					   wl_sta_mlme_state(&mlme) == WL_STA_SCANNING &&
					   wl_arm_ssid_hidden(b.ssid, b.ssid_len) &&
					   (!arm_probe_n ||
					    time_after_eq(jiffies,
							  arm_probe_at + ARM_PROBE_J))) {
					/* the target hides its
					 * SSID: a directed Probe Request; the
					 * Probe Response (to us) carries it */
					arm_probe_locked();
				}
				spin_unlock_irqrestore(&G->fsmlock, ff);
			}
			if (took) {
				c_arm_tap_bss++;
				arm_kick();
				return WL_ARM_RX_MGMT_EVENT;
			}
			k = WL_ARM_MGMT_NONE;
		}
		if (k == WL_ARM_MGMT_EXT_AUTH) {
			/*
			 * Only while the join runs SAE,
			 * and not the AP's retry of the frame posted last. The
			 * supplicant answers any other SAE frame with a failure
			 * status, and the backend turns that into WLC_DISASSOC:
			 * a repeated confirm ended the join, and one forged
			 * (unprotected) frame a running link, PMF or not.
			 */
			unsigned long ff;

			spin_lock_irqsave(&G->fsmlock, ff);
			if (wl_sta_mlme_state(&mlme) != WL_STA_EXTAUTH) {
				c_arm_auth_late++;
			} else if (wl_arm_auth_dup(&arm_auth_seen, mpdu, len)) {
				c_arm_auth_dup++;
			} else {
				sim2_post_event(NULL, WL_SIM2_E_AUTH, 0, 0, 0,
						mpdu + po, mpdu + bo, bl);
				c_arm_tap_auth++;
			}
			spin_unlock_irqrestore(&G->fsmlock, ff);
			return WL_ARM_RX_MGMT_EVENT;
		}
		if (k == WL_ARM_MGMT_RX_MLME) {
			/*
			 * An Open Authentication or a
			 * (Re)Association Response from the AP. Hand the whole
			 * frame to the join FSM under fsmlock, exactly as the
			 * sim=2 path delivers to wl_sta_mlme_rx_mgmt -- the FSM
			 * advances auth->assoc->4-way and keeps the assoc
			 * response IEs for "assoc_resp_ies". The tap only
			 * consumes the record; the stock path frees its own copy.
			 */
			unsigned long ff;

			spin_lock_irqsave(&G->fsmlock, ff);
			wl_sta_mlme_rx_mgmt(&mlme, mpdu + bo, bl);
			spin_unlock_irqrestore(&G->fsmlock, ff);
			c_arm_tap_mlme++;
			arm_kick();	/* the reply + the assoc sync */
			return WL_ARM_RX_MGMT_EVENT;
		}
	}

	spin_lock_irqsave(&arm_tap_lock, flags);
	/*
	 * Robust management frames (Deauth,
	 * Disassoc, robust Action) from the joined AP, verified and unprotected
	 * by wl_arm_pmf (standard CCMP management construction, BIP-CMAC-128,
	 * replay counters), then posted for the -Dwl backend or, for an SA
	 * Query Request, answered by the module. Data frames fall through.
	 */
	{
		enum wl_pmf_rx v;
		u16 reason = 0;

		v = wl_arm_pmf_rx(&arm_pmf, mpdu, len, arm_pmf_out,
				  sizeof(arm_pmf_out), &n, &reason);
		if (v != WL_PMF_RX_NOT_MGMT) {
			rc = v == WL_PMF_RX_IGNORE ? WL_ARM_RX_DROP_NOTOURS :
			     arm_pmf_deliver(v, arm_pmf_out, n, reason, mpdu + 10);
			if (rc != WL_ARM_RX_MGMT_EVENT)
				c_arm_tap_left++;
			spin_unlock_irqrestore(&arm_tap_lock, flags);
			return rc;
		}
		n = 0;
	}
	rc = op_rx_data(mpdu, len, rx_status1, arm_tap_out,
			sizeof(arm_tap_out), &n);
	/* the CCMP readout (header fields and the SNAP verdict) */
	wl_arm_rx_diag_note(&arm_rx_diag, (enum wl_arm_rx_result)rc, mpdu, len,
			    arm_scratch);
	if (rc == WL_ARM_RX_DELIVER) {
		if (wlsta_rx_enqueue(arm_tap_out, n) == 0) {
			c_arm_tap_ok++;
			kick = 1;
		} else {
			c_arm_tap_drop++;
		}
	} else {
		c_arm_tap_left++;
		if (rc == WL_ARM_RX_DROP_MIC)
			c_arm_tap_mic++;
		else if (rc == WL_ARM_RX_DROP_REPLAY)
			c_arm_tap_replay++;
		else if (rc == WL_ARM_RX_DROP_DUP)
			c_arm_tap_dup++;
	}
	spin_unlock_irqrestore(&arm_tap_lock, flags);
	if (kick)
		wlsta_rx_kick();	/* after the IRQ-off section */
	return rc;
}

/*
 * Management TX on arm=1. The tap (NET_RX softirq, not under
 * wl.ko's lock) only builds the plaintext SA Query Response into a one-slot
 * pending buffer and kicks the work item, which flushes it (from
 * process context, as WL_LOCK may be a semaphore, so not from a
 * timer). Every direct management TX goes through arm_mgmt_send_locked under
 * the perimeter (WL_LOCK): the PN draw from the PTK's one counter and the
 * CCMP (wl_arm_pmf_protect, under arm_tap_lock) and the raw inject.
 * op_send_mgmt only queues onto arm_txq; arm_last_tx keeps the last
 * frame for the offline test.
 */
static u8 arm_saq_pend[64];		/* under arm_tap_lock */
static u32 arm_saq_pend_len;
static u8 arm_tx_plain[WL_ARM_MAX_FRAME];	/* under the perimeter */
static u8 arm_tx_frame[WL_ARM_MAX_FRAME];
static u8 arm_last_tx[WL_ARM_MAX_FRAME];
static u32 arm_last_tx_len;
static unsigned long c_arm_mgmt_tx, c_arm_mgmt_tx_fail, c_arm_saq_resp;

/* tap side (arm_tap_lock held): queue the response, kick the work */
static void arm_saq_queue(const u8 *req, u32 len)
{
	u32 n = wl_arm_pmf_saq_response(&arm_pmf, req, len, arm_saq_pend,
					sizeof(arm_saq_pend));

	if (!n)
		return;
	arm_saq_pend_len = n;
	c_arm_saq_resp++;
	arm_kick();
}

/* protect (arm_tap_lock taken inside) and hand to the raw path; the caller
 * holds the perimeter. Returns the raw path's result, -EINVAL if refused. */
static int arm_mgmt_send_locked(const u8 *plain, u32 len)
{
	unsigned long f;
	u32 n;
	int rc;

	spin_lock_irqsave(&arm_tap_lock, f);
	n = wl_arm_pmf_protect(&arm_pmf, plain, len, arm_tx_frame,
			       sizeof(arm_tx_frame));
	spin_unlock_irqrestore(&arm_tap_lock, f);
	if (!n) {
		c_arm_mgmt_tx_fail++;
		return -EINVAL;
	}
	memcpy(arm_last_tx, arm_tx_frame, n);
	arm_last_tx_len = n;
	/* straight into the stock chain -- the caller holds the
	 * perimeter lock; op_send_mgmt (the MLME's op) only queues */
	rc = arm_raw_inject(arm_tx_frame, n, ARM_TX_AC_VO);
	if (rc)
		c_arm_mgmt_tx_fail++;
	else
		c_arm_mgmt_tx++;
	return rc;
}

/* send the pending SA Query Response, if any (the work, or a test) */
static __used void wl_sta_arm_mgmt_flush(void)
{
	unsigned long f1, f2;
	u32 n;

	if (!READ_ONCE(arm_saq_pend_len))
		return;			/* nothing pending: no WL_LOCK */
	arm_tx_perim_lock(&f1);
	spin_lock_irqsave(&arm_tap_lock, f2);
	n = arm_saq_pend_len;
	if (n)
		memcpy(arm_tx_plain, arm_saq_pend, n);
	arm_saq_pend_len = 0;
	spin_unlock_irqrestore(&arm_tap_lock, f2);
	if (n)
		(void)arm_mgmt_send_locked(arm_tx_plain, n);
	arm_tx_perim_unlock(&f1);
}

/* Leave: a Deauthentication to the AP (protected under PMF, plain before
 * the PTK or without MFP), then forget the PMF keys. Returns the TX result. */
static __used int wl_sta_arm_leave(u16 reason)
{
	unsigned long f1, f2;
	u8 body[2];
	u32 n;
	int rc;

	body[0] = (u8)reason;
	body[1] = (u8)(reason >> 8);
	arm_tx_perim_lock(&f1);
	spin_lock_irqsave(&arm_tap_lock, f2);
	n = wl_arm_pmf_build_mgmt(&arm_pmf, 0x0c, body, 2, arm_tx_plain,
				  sizeof(arm_tx_plain));
	spin_unlock_irqrestore(&arm_tap_lock, f2);
	rc = n ? arm_mgmt_send_locked(arm_tx_plain, n) : -EINVAL;
	spin_lock_irqsave(&arm_tap_lock, f2);
	wl_arm_pmf_clear(&arm_pmf);
	arm_keys_wipe();
	arm_saq_pend_len = 0;
	spin_unlock_irqrestore(&arm_tap_lock, f2);
	arm_tx_perim_unlock(&f1);
	return rc;
}

/* An Action frame from the supplicant ("actframe" iovar): to the AP only;
 * robust categories are protected under PMF, refused with MFP but no PTK. */
static __used int wl_sta_arm_action_tx(const u8 *da, const u8 *body, u32 len)
{
	unsigned long f1, f2;
	u32 n = 0;
	int rc;

	if (!da || !body || !len)
		return -EINVAL;
	arm_tx_perim_lock(&f1);
	spin_lock_irqsave(&arm_tap_lock, f2);
	if (!memcmp(da, arm_pmf.bssid, 6))
		n = wl_arm_pmf_build_mgmt(&arm_pmf, 0x0d, body, len,
					  arm_tx_plain, sizeof(arm_tx_plain));
	spin_unlock_irqrestore(&arm_tap_lock, f2);
	rc = n ? arm_mgmt_send_locked(arm_tx_plain, n) : -EINVAL;
	arm_tx_perim_unlock(&f1);
	return rc;
}

/*
 * The wl_ioctl_core callbacks for a BIP IGTK (wsec_key algo 13)
 * and the "actframe" iovar. wl_sta_arm_bind sets them, with the
 * join/key/SAE callbacks of the uplink block, on arm_dev, the wl-ioctl view
 * wlsta0's ndo_do_ioctl serves in arm mode.
 */
static __used int arm_ioc_igtk_install(void *ctx, u32 index, const u8 *key,
				       u32 len, const u8 *ipn6)
{
	(void)ctx;
	return wl_sta_arm_pmf_igtk((int)index, key, len, ipn6);
}

static __used int arm_ioc_action_tx(void *ctx, const u8 *da, const u8 *body,
				    u32 len)
{
	(void)ctx;
	return wl_sta_arm_action_tx(da, body, len);
}

/* ===================================================================
 * The arm=1 join, sequenced end to end.
 *
 * Until now the arm=1 pieces existed side by side: the MLME core, the tap,
 * the key and PMF feeds, the raw-TX ops. Nothing started a join, reflected
 * the FSM into events and the carrier, or sent a frame the FSM built. This
 * block is that sequencing; it is what wl_sim2_core.c is for sim=2, minus the
 * fake AP, and it is driven the same way: the -Dwl backend's wl ioctls on
 * wlsta0 (arm_dev), l2_packet on wlsta0 for EAPOL, /dev/wl_sta_event.
 *
 * Contexts and locks:
 *  - The MLME runs under fsmlock (interrupts off): from the tap (softirq),
 *    wlsta0's xmit, an ioctl callback, the tick. Its ops never call wl.ko;
 *    op_send_mgmt/op_tx_data copy the frame onto arm_txq and schedule
 *    arm_work.
 *  - arm_work_fn (process context) sends them: for a data frame flagged at
 *    enqueue time (the PTK was installed then), the CCMP PN is drawn from
 *    the module's PTK counter under arm_tap_lock, the frame is
 *    encrypted with no lock held, and the stock raw chain is entered under
 *    the perimeter lock.
 *    The flag is fixed at enqueue so that message 4 of the 4-way, queued
 *    before the supplicant installs the PTK, still leaves unprotected. Data
 *    frames keep their PN order (one work item, never run twice at once);
 *    protected management frames draw from the same counter on their own
 *    path, which is fine: a receiver keeps a separate replay counter for
 *    management frames (12.5.3.4.4).
 *  - Every wl.ko call (raw chain, SCB lookup/state, AMT) is made in process
 *    context under the perimeter (WL_LOCK, which may be a semaphore), never
 *    under fsmlock or arm_tap_lock. Keys never enter wl.ko.
 *  - Order: ioctl_mtx -> arm_sync_mtx -> perimeter -> arm_tap_lock -> fsmlock
 *    -> evlock. The work takes no ioctl_mtx, so an ioctl may flush it.
 *    arm_ack_lock is a leaf below all of them.
 *
 * The offline tests run the built module's code with the stock wl.ko
 * TX/SCB code underneath. arm=1 alone
 * starts nothing; h2=1 calls wl_sta_arm_bind.
 * =================================================================== */
#define ARM_TXQ_MAX		256
#define ARM_TXF_DATA		0x01	/* data frame (else management) */
#define ARM_TXF_PROTECT		0x02	/* CCMP with the PTK (fixed at enqueue) */
#define ARM_TXF_VO		0x04	/* AC_VO: management and EAPOL */
#define ARM_TICK_J		(HZ / 4)
#define ARM_SCAN_J		(3 * HZ)	/* wait for the target's Beacon */

static struct wl_sta_dev arm_dev;	/* the wl-ioctl view (ioctl_mtx) */
static DEFINE_MUTEX(arm_sync_mtx);	/* arm_sync_assoc's transitions */
static struct sk_buff_head arm_txq;
static struct work_struct arm_work;
static struct timer_list arm_tick_timer;
static unsigned long arm_scan_deadline;
static int arm_fail_posted;		/* under fsmlock */
static u8 arm_bss_ies[64];		/* the target's RSN + RSNX elements */
static u16 arm_bss_ies_len;		/* under fsmlock */
static u8 arm_txd_frame[WL_ARM_MAX_FRAME];	/* the work's CCMP output */
/* the address of the SCB the join gave AUTH|ASSOC (the stock
 * code may free that SCB; it is found again by this, under WL_LOCK) */
typedef void *(*fn_scbfind)(void *wlc, void *cfg, const u8 *ea);
static u8 arm_scb_ea[6];			/* under arm_sync_mtx */
static unsigned long c_arm_txq_drop, c_arm_tx_ok, c_arm_tx_fail;
static unsigned long c_arm_tx_prot, c_arm_tx_nokey, c_arm_join;

static void arm_kick(void)
{
	if (arm_bound)
		schedule_work(&arm_work);
}

/* any context; the frame is copied */
static int arm_tx_enqueue(const u8 *f, size_t n, u8 flags)
{
	struct sk_buff *skb;

	/* 16 = the CCMP header and MIC the work may add */
	if (!arm_bound || !f || n < 24 || n > WL_ARM_MAX_FRAME - 16)
		return -ENODEV;
	if (skb_queue_len(&arm_txq) >= ARM_TXQ_MAX) {
		c_arm_txq_drop++;
		return -ENOBUFS;
	}
	skb = alloc_skb(n, GFP_ATOMIC);
	if (!skb) {
		c_arm_txq_drop++;
		return -ENOMEM;
	}
	memcpy(skb_put(skb, n), f, n);
	skb->cb[0] = flags;
	skb_queue_tail(&arm_txq, skb);
	schedule_work(&arm_work);
	return 0;
}

static int arm_tx_mgmt(const u8 *f, size_t n)
{
	return arm_tx_enqueue(f, n, ARM_TXF_VO);
}

/* One directed Probe Request to the join target for its SSID;
 * fsmlock held (the tap or the tick), queued like every management frame. */
static u8 arm_probe_buf[24 + 2 + 32 + 2 + 8];	/* under fsmlock */
static unsigned long c_arm_probe;

static void arm_probe_locked(void)
{
	u32 n = wl_arm_build_probe_req(arm_self, arm_join_bssid,
				       mlme.target_ssid, mlme.target_ssid_len,
				       ++mlme.txseq, arm_probe_buf,
				       sizeof(arm_probe_buf));

	arm_probe_at = jiffies;
	arm_probe_n++;
	if (n && arm_tx_mgmt(arm_probe_buf, n) == 0)
		c_arm_probe++;
}

static int arm_tx_data(const u8 *f, size_t n)
{
	static const u8 eapol_snap[8] = { 0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00,
					  0x88, 0x8e };
	int eapol = n >= 32 && !(f[0] & 0x80) && !memcmp(f + 24, eapol_snap, 8);
	u8 fl = ARM_TXF_DATA;

	if (READ_ONCE(arm_keys.ptk.valid)) {
		fl |= ARM_TXF_PROTECT;
	} else if (!eapol && mlme.sel.privacy) {
		c_arm_tx_nokey++;	/* never plaintext data into a protected BSS */
		return -ENOKEY;
	}
	if (eapol)
		fl |= ARM_TXF_VO;
	return arm_tx_enqueue(f, n, fl);
}

/* SAE: the join reached EXTAUTH -> WLC_E_EXT_AUTH_START (event 193), data =
 * {ssid_len LE32, ssid[32], bssid[6], pad[10]} (as wl_sim2_core and the 4366c0
 * firmware). Called by the MLME under fsmlock. */
static void arm_ext_auth_start(const u8 *bssid)
{
	u8 d[WL_IOC_SCB_ASSOC_LEN];

	memset(d, 0, sizeof(d));
	d[0] = mlme.target_ssid_len;
	memcpy(d + 4, mlme.target_ssid, mlme.target_ssid_len);
	memcpy(d + 36, bssid, 6);
	sim2_post_event(NULL, WL_SIM2_E_EXT_AUTH_START, 0, 0, 0, bssid, d,
			sizeof(d));
}

/* The target's RSN (48) and RSNX (244) elements, verbatim, for GET_BSS_INFO:
 * the supplicant compares them with the ones in message 3. fsmlock held. */
static void arm_note_bss_ies(const u8 *f, u32 len)
{
	u32 off = 24 + 12;

	arm_bss_ies_len = 0;
	while (off + 2 <= len && off + 2 + f[off + 1] <= len) {
		u32 el = 2 + f[off + 1];

		if ((f[off] == 48 || f[off] == 244) &&
		    arm_bss_ies_len + el <= sizeof(arm_bss_ies)) {
			memcpy(arm_bss_ies + arm_bss_ies_len, f + off, el);
			arm_bss_ies_len += (u16)el;
		}
		off += el;
	}
}

/*
 * Reflect the join FSM into the wl-ioctl view, the carrier and the event
 * device (as wl_sim2_core's sync_assoc), and do what a new association needs
 * on the PMF side. Process context, any number of callers.
 * Once no join or association is left (IDLE, DEAUTHED, FAIL),
 * the AP's SCB loses the bits the join gave it (stock wlc_scb_clearstatebit,
 * under WL_LOCK) and is freed (stock wlc_scbfree, after the
 * marker and the bits: wl_arm_ap_scb_release) and forgotten. The SCB is
 * found again by its address first (stock wlc_scbfind, under WL_LOCK): the
 * stock RX path FREES it when the AP's Deauthentication arrives (wlc_recv
 * 0x21bc90..0x21bd94: wlc_scb_disassoc_cleanup, then for an AUTHENTICATED
 * SCB wlc_deauth_ind_complete and wlc_scbfree), so the pointer the join took
 * may be gone. The keys are already wiped by then (arm_keys_wipe on every
 * leave), and the module programs no AMT entry but its own A1 one, which
 * stays until unbind. arm_cb_start_join holds arm_sync_mtx while it takes a
 * new SCB, so a release here never meets a join that has just begun.
 */
/*
 * While we stay associated, the
 * stock AP-role RX path may still act on the AP's frames to our address. An
 * unprotected Deauthentication passes wlc_mfp_rx (0x1de388: our SCB has no MFP
 * flag, and with one but no stock key in scb+12 it passes too, 0x1de514), and
 * wlc_recv then frees an AUTHENTICATED SCB (0x21bd5c..0x21bd94); a Disassoc
 * clears its state bits (0x21be80). Under PMF the module only reports such a
 * frame and the link stays up, so the SCB is found again here and re-taken
 * (wlc_scblookup) or given its bits back. Until then the stock class-2/3 check
 * (the function at 0x2195e8) would answer the AP's class-3 frames with a Disassoc
 * (0x2197e4) from our address unless the AP's BSSID is in the sta_monitor
 * list: the live bind holds that entry for the whole association (the tap
 * needs it anyway). Not every branch
 * honours the list. For an SCB that is not AUTHENTICATED, the function at 0x2195e8 sends a
 * Deauth (0x219770) without testing it, which is why the release frees the SCB
 * instead of leaving it unauthenticated on our cfg. The
 * bits are AUTHENTICATED only (WL_ARM_SCB_HOLD_BITS), quiet with the hold for
 * every class, so the hold is checked once a second (h2_hold_check_locked). WL_LOCK and
 * arm_sync_mtx held by the caller's order: sync_mtx, then WL_LOCK here.
 * The join marks our SCB permanent (scb+0x25), and stock
 * wlc_scbfree returns at once for such an SCB (0x1f34c4), so that free is now
 * refused and only the bits need giving back; the wlc_scblookup branch stays
 * for an SCB that went anyway (wlc_scb_bsscfg_deinit clears the marker first).
 */
typedef void *(*fn_scblookup)(void *wlc, void *cfg, const u8 *ea);
#define ARM_SCB_OFF_STATE	36	/* u8 state bits (wlc_scb_setstatebit 0x1f3898) */
static int arm_retake_prints;		/* the first eight only: no ratelimit import */

static void arm_scb_retake(void)
{
	fn_scbfind find = (fn_scbfind)resolved_addr("wlc_scbfind");
	fn_scblookup lookup = (fn_scblookup)resolved_addr("wlc_scblookup");
	unsigned long f1;
	void *scb;
	int retaken = 0, fixed = 0;

	if (!find || !lookup || READ_ONCE(arm_wl_limit))
		return;
	arm_tx_perim_lock(&f1);
	if (arm_wl_gate_locked()) {
		arm_tx_perim_unlock(&f1);
		return;
	}
	scb = find(arm_prims.wlc, arm_prims.sta_cfg, arm_scb_ea);
	if (!scb) {
		scb = lookup(arm_prims.wlc, arm_prims.sta_cfg, arm_scb_ea);
		retaken = scb != NULL;
	}
	arm_prims.ap_scb = scb;
	/* also when the permanent marker is gone */
	/* the hold bits are AUTHENTICATED only (WL_ARM_SCB_HOLD_BITS) */
	if (scb && ((((u8 *)scb)[ARM_SCB_OFF_STATE] & WL_ARM_SCB_HOLD_BITS) !=
		    WL_ARM_SCB_HOLD_BITS ||
		    !((u8 *)scb)[WL_ARM_SCB_OFF_PERMANENT])) {
		wl_arm_ap_scb_set_assoc(&arm_prims);
		fixed = 1;
	}
	arm_tx_perim_unlock(&f1);
	if (retaken || fixed)
		c_arm_retake++;		/* the H2 detach line */
	if ((retaken || fixed) && arm_retake_prints < 8 && ++arm_retake_prints)
		pr_info("wl_sta: arm: the AP's SCB was %s by the stock code; %s\n",
				    retaken ? "freed" : "cleared",
				    scb ? "taken again" : "NOT taken again (no SCB)");
}

static void arm_sync_assoc(void)
{
	unsigned long f, f1;
	enum wl_sta_state st;
	int assoc, up = 0, down = 0, fail = 0, mfp = 0, rel, keep, lost = 0;
	u32 reason = 0, status = 0;
	u8 bssid[6];

	if (!G || !arm_bound)
		return;
	mutex_lock(&arm_sync_mtx);
	spin_lock_irqsave(&G->fsmlock, f);
	st = wl_sta_mlme_state(&mlme);
	assoc = st == WL_STA_4WAY || st == WL_STA_RUN;
	memcpy(bssid, mlme.sel.bssid, 6);
	status = mlme.status;
	if (st == WL_STA_FAIL && !arm_fail_posted) {
		arm_fail_posted = 1;
		fail = 1;
	}
	if (fail || (assoc && !arm_linked)) {
		memcpy(arm_dev.assoc_req_ies, mlme.rsn_ie, mlme.rsn_len);
		arm_dev.assoc_req_len = mlme.rsn_len;
		memcpy(arm_dev.assoc_resp_ies, mlme.resp_ies, mlme.resp_ies_len);
		arm_dev.assoc_resp_len = mlme.resp_ies_len;
		arm_dev.assoc_resp_status = mlme.status;
		arm_dev.assoc_resp_aid = mlme.aid;
	}
	if (assoc && !arm_linked) {
		arm_linked = 1;
		up = 1;
		WRITE_ONCE(arm_ap_heard_j, jiffies);
		/* MFP negotiated: MFPC (bit 7) in our RSN IE and the AP's */
		mfp = (mlme.own_rsn_caps & 0x80) && mlme.sel.rsn_present &&
		      (mlme.sel.rsn_caps & 0x80);
		memcpy(arm_dev.cur_bssid, bssid, 6);
		memcpy(arm_dev.cur_ssid, mlme.target_ssid, mlme.target_ssid_len);
		arm_dev.cur_ssid_len = mlme.target_ssid_len;
		arm_dev.channel = mlme.sel.channel;
		memcpy(arm_dev.ies, arm_bss_ies, arm_bss_ies_len);
		arm_dev.ie_len = arm_bss_ies_len;
		arm_dev.associated = 1;
	} else if (!assoc && arm_linked) {
		arm_linked = 0;
		down = 1;
		reason = mlme.reason;
		lost = reason == WL_STA_R_LINK_LOST;
		arm_dev.associated = 0;
	}
	rel = arm_prims.ap_scb && (st == WL_STA_IDLE || st == WL_STA_DEAUTHED ||
				   st == WL_STA_FAIL);
	keep = assoc && arm_linked;
	spin_unlock_irqrestore(&G->fsmlock, f);

	if (fail) {
		/* a refused or timed-out join, as the firmware reports it */
		sim2_post_event(NULL, WL_SIM2_E_ASSOC, 1, status, 0, bssid, NULL, 0);
		sim2_post_event(NULL, WL_SIM2_E_SET_SSID, 1, status, 0, bssid, NULL, 0);
	}
	if (up) {
		wl_sta_arm_pmf_join(bssid, mfp);
		G->linked = 1;
		if (G->dev)
			netif_carrier_on(G->dev);
		sim2_post_event(NULL, WL_SIM2_E_ASSOC, 0, 0, 0, bssid, NULL, 0);
		sim2_post_event(NULL, WL_SIM2_E_LINK, 0, 0, 0x01, bssid, NULL, 0);
	}
	if (down) {
		/* a local leave or a timeout; the AP's own Deauth/Disassoc is
		 * reported by the tap (arm_pmf_deliver) */
		G->linked = 0;
		if (G->dev)
			netif_carrier_off(G->dev);
		if (lost) {
			/* as the tap's Deauth path, no key stays;
			 * sync_mtx -> tap_lock is in the declared order */
			unsigned long ft;

			spin_lock_irqsave(&arm_tap_lock, ft);
			wl_arm_pmf_clear(&arm_pmf);
			arm_keys_wipe();
			arm_saq_pend_len = 0;
			spin_unlock_irqrestore(&arm_tap_lock, ft);
			reason = ARM_E_LINK_BCN_LOSS;
		} else {
			/* a WLC_E_LINK reason, not the MLME's
			 * enum: 2 = WLC_E_LINK_DISASSOC for a local leave or a
			 * timeout (the backend reads only the flag) */
			reason = 2;
		}
		sim2_post_event(NULL, WL_SIM2_E_LINK, 0, reason, 0, bssid, NULL, 0);
	}
	if (rel) {
		fn_scbfind find = (fn_scbfind)resolved_addr("wlc_scbfind");

		arm_tx_perim_lock(&f1);
		/* with a limit no wl.ko call; the
		 * SCB is only forgotten, still marked and AUTHENTICATED (an
		 * unmarked SCB would draw stock frames from our MAC), and the
		 * cfg's own stock teardown frees it */
		arm_prims.ap_scb = find && !arm_wl_gate_locked() ?
				   find(arm_prims.wlc, arm_prims.sta_cfg, arm_scb_ea) : NULL;
		if (wl_arm_ap_scb_release(&arm_prims))
			c_arm_scb_free++;	/* the stock free reported one */
		arm_tx_perim_unlock(&f1);
		WRITE_ONCE(arm_scb_check, 0);	/* nothing to take again after a leave */
	} else if (keep && xchg(&arm_scb_check, 0)) {
		arm_scb_retake();
	}
	mutex_unlock(&arm_sync_mtx);
}

/* what arm_ack says about the next data frame */
static enum wl_arm_ack_verdict arm_ack_verdict(void)
{
	enum wl_arm_ack_verdict v;
	unsigned long f;

	spin_lock_irqsave(&arm_ack_lock, f);
	v = wl_arm_ack_next(&arm_ack, jiffies, HZ);
	spin_unlock_irqrestore(&arm_ack_lock, f);
	return v;
}

/*
 * The next frame the work may send, or NULL. Management and EAPOL
 * frames never wait. Data frames keep their order: those waiting in arm_waitq
 * go first, and while there are any a new one queues behind them. arm_tx_done
 * schedules the work again when a completion makes room (it looks at
 * arm_waitq after arm_ack changed, this looks at arm_ack after the frame is
 * in arm_waitq, so one of the two sees the other).
 */
static struct sk_buff *arm_tx_next(void)
{
	enum wl_arm_ack_verdict v = WL_ARM_ACK_SEND;
	struct sk_buff *skb;

	for (;;) {
		if (skb_queue_len(&arm_waitq) &&
		    (v = arm_ack_verdict()) != WL_ARM_ACK_WAIT) {
			skb = skb_dequeue(&arm_waitq);
			if (!skb)
				continue;
		} else {
			skb = skb_dequeue(&arm_txq);
			if (!skb)
				return NULL;
			if (!(skb->cb[0] & ARM_TXF_DATA) || (skb->cb[0] & ARM_TXF_VO))
				return skb;
			if (skb_queue_len(&arm_waitq) ||
			    (v = arm_ack_verdict()) == WL_ARM_ACK_WAIT) {
				if (skb_queue_len(&arm_waitq) >= ARM_TXQ_MAX) {
					c_arm_txq_drop++;
					dev_kfree_skb(skb);
				} else {
					c_arm_wait++;
					skb_queue_tail(&arm_waitq, skb);
				}
				continue;
			}
		}
		if (v == WL_ARM_ACK_SEND)
			return skb;
		c_arm_hold_drop++;
		dev_kfree_skb(skb);
	}
}

/*
 * No completion for 5 s, and the log lines for a hold (one in 10 s).
 * Without a completion either callbacks were lost or the radio sends nothing.
 * Taking ours back lets the uplink go on in the first case; in the second their
 * entries stay in use until the packets complete, so it is done only while ours
 * cannot get past half of the pool: the other half is for stock's own frames.
 * Nothing for a minute ends the tracking for this bind (as with tx_hold=0),
 * so that entries that never come back cannot hold the uplink.
 */
static void arm_ack_upkeep(void)
{
	static unsigned long next;
	unsigned long f, f1;
	u32 run, told = 0, hold, n;
	int stuck, dead;

	spin_lock_irqsave(&arm_ack_lock, f);
	stuck = wl_arm_ack_stuck(&arm_ack, jiffies, HZ);
	run = arm_ack.run;
	hold = arm_ack.hold;
	if (hold != arm_ack_told &&
	    (!hold || !next || time_after_eq(jiffies, next))) {
		arm_ack_told = hold;
		told = 1;
	}
	spin_unlock_irqrestore(&arm_ack_lock, f);
	if (stuck) {
		arm_tx_perim_lock(&f1);
		spin_lock_irqsave(&arm_ack_lock, f);
		stuck = wl_arm_ack_stuck(&arm_ack, jiffies, HZ);
		spin_unlock_irqrestore(&arm_ack_lock, f);
		if (stuck && arm_ack_on) {
			u32 used = arm_pcb_used(&n);

			spin_lock_irqsave(&arm_ack_lock, f);
			dead = jiffies - arm_ack.done_at >= 60 * HZ;
			if (dead)
				wl_arm_ack_join(&arm_ack);	/* no hold */
			spin_unlock_irqrestore(&arm_ack_lock, f);
			if (dead || used + WL_ARM_ACK_INFLIGHT <= n / 2) {
				arm_ack_cancel_locked();
				c_arm_ack_lost++;
			}
			if (dead) {
				arm_ack_on = 0;
				pr_warn("wl_sta: arm: tx_hold: no result for a data frame in 60 s (%u of %u callbacks in use): data frames are no longer followed\n",
					used, n);
			}
		}
		arm_tx_perim_unlock(&f1);
	}
	if (!told)
		return;
	next = (jiffies + 10 * HZ) | 1;
	if (hold)
		pr_info("wl_sta: arm: the AP acknowledges no data frame (%u in a row): holding them back\n", run);
	else
		pr_info("wl_sta: arm: the AP acknowledges data frames again (%lu dropped so far)\n", c_arm_hold_drop);
}

static void arm_work_fn(struct work_struct *w)
{
	struct sk_buff *skb;
	unsigned long f1, f2;

	(void)w;
	wl_sta_arm_mgmt_flush();	/* a pending SA Query Response */
	if (arm_a1_slot >= 0 && time_after_eq(jiffies, arm_a1_check_at)) {
		arm_a1_check_at = jiffies + HZ;
		arm_tx_perim_lock(&f1);		/* the A1 entry still there */
		arm_a1_check_locked();
		arm_tx_perim_unlock(&f1);
	}
	/*
	 * The AP's SCB once a second while
	 * associated, not only after a reported unprotected Deauth,
	 * because of the stock ageing paths that clear or Deauth an idle
	 * SCB (the wlc_watchdog_timer 300 s sweep 0x182fbc, wlc_ap_watchdog's
	 * unauthorized-STA timeout 0x1aa744 and idle probe 0x1aa5fc, the
	 * the function at 0x1f3dc4 reclaim) all skip our SCB, which the join marks permanent
	 * (wl_arm_ap_scb_set_assoc). This check stays as the fallback for a
	 * state-bit clear the tap does not see: the same re-assert
	 * (arm_scb_retake, in arm_sync_assoc) gives the bits back; with the
	 * bits intact it is one wlc_scbfind.
	 */
	if (time_after_eq(jiffies, arm_scb_check_at)) {
		arm_scb_check_at = jiffies + HZ;
		if (READ_ONCE(arm_linked))
			WRITE_ONCE(arm_scb_check, 1);
	}
	arm_ack_upkeep();
	while ((skb = arm_tx_next()) != NULL) {
		const u8 *f = skb->data;
		u32 n = skb->len;
		u8 fl = skb->cb[0];
		int rc;

		if (fl & ARM_TXF_PROTECT) {
			u8 tk[16];
			u64 pn = 0;

			/* the PN from the module's PTK counter,
			 * under arm_tap_lock alone (no stock key, no WL_LOCK) */
			spin_lock_irqsave(&arm_tap_lock, f2);
			if (arm_keys.ptk.valid) {
				memcpy(tk, arm_keys.ptk.tk, sizeof(tk));
				pn = wl_arm_keys_tx_pn_next(&arm_keys);
			}
			spin_unlock_irqrestore(&arm_tap_lock, f2);
			/* the AES work: no lock held, process context */
			n = pn ? (u32)wl_ccmp_encrypt(tk, skb->data, skb->len, pn, 0,
						      arm_txd_frame,
						      sizeof(arm_txd_frame)) : 0;
			memzero_explicit(tk, sizeof(tk));
			if (!n) {
				c_arm_tx_nokey++;	/* the link went away */
				dev_kfree_skb(skb);
				continue;
			}
			f = arm_txd_frame;
			c_arm_tx_prot++;
		}
		arm_tx_perim_lock(&f1);
		rc = arm_raw_inject(f, n, (fl & ARM_TXF_VO) ? ARM_TX_AC_VO :
							      ARM_TX_AC_BE);
		arm_tx_perim_unlock(&f1);
		if (rc)
			c_arm_tx_fail++;
		else
			c_arm_tx_ok++;
		dev_kfree_skb(skb);
		cond_resched();
	}
	arm_sync_assoc();
}

/* 250 ms: the FSM's state timeouts, the directed probes and the scan deadline
 * (no Beacon or Probe Response with the SSID from the join target: the join
 * fails as "not found") */
static void arm_tick_fn(unsigned long data)
{
	enum wl_sta_state a, b;
	unsigned long f;
	int lk, pk = 0;

	(void)data;
	if (!arm_bound || !G)
		return;
	spin_lock_irqsave(&G->fsmlock, f);
	a = wl_sta_mlme_state(&mlme);
	lk = arm_linked;
	if (arm_scan_on && time_after(jiffies, arm_scan_deadline)) {
		arm_scan_on = 0;
		wl_sta_mlme_scan_done(&mlme);
	}
	/* no Beacon with the SSID yet, ARM_PROBE_J after the
	 * start or the last probe: ask the target directly */
	if (arm_scan_on && time_after_eq(jiffies, arm_probe_at + ARM_PROBE_J))
		arm_probe_locked();
	wl_sta_mlme_tick(&mlme);
	/*
	 * link loss (nothing from the AP for bcn_loss seconds).
	 * The hook may not pass the AP's Beacons (MCTL_BCNS_PROMISC
	 * off), so after half that silence a directed Probe Request asks the
	 * AP once a second; its Probe Response to our A1 refreshes the link.
	 */
	if (arm_loss_j && lk && a == WL_STA_RUN) {
		unsigned long h = READ_ONCE(arm_ap_heard_j);

		if (time_after(jiffies, h + arm_loss_j)) {
			wl_sta_mlme_link_lost(&mlme);
			c_arm_link_lost++;
		} else if (time_after(jiffies, h + arm_loss_j / 2) &&
			   time_after_eq(jiffies, arm_probe_at + HZ)) {
			arm_probe_locked();
			c_arm_keep_probe++;
			pk = 1;
		}
	}
	b = wl_sta_mlme_state(&mlme);
	spin_unlock_irqrestore(&G->fsmlock, f);
	spin_lock_irqsave(&arm_ack_lock, f);
	if (wl_arm_ack_stuck(&arm_ack, jiffies, HZ))
		pk = 1;
	spin_unlock_irqrestore(&arm_ack_lock, f);
	if (a != b || pk || (arm_a1_slot >= 0 && time_after_eq(jiffies, arm_a1_check_at)) ||
	    (lk && time_after_eq(jiffies, arm_scb_check_at)))
		arm_kick();
	mod_timer(&arm_tick_timer, jiffies + ARM_TICK_J);
}

/* ---- the wl-ioctl callbacks (process context, under ioctl_mtx) ---- */
static int arm_cb_disassoc(void *c);

/*
 * WLC_SET_SSID with a BSSID: start the join. The BSSID is required: the tap's
 * receive filter is per transmitter (the stamon TA entry), so "any BSS with
 * this SSID" cannot be heard. The join then waits for that BSS's Beacon on
 * the tap (wl_sta_arm_tap_rx, WL_ARM_MGMT_BSS). The AP's SCB is looked up (or
 * created) in our cfg by the stock wlc_scblookup(wlc, cfg, ea) (0x1f41e0) and
 * given AUTHENTICATED|ASSOCIATED before any frame of the AP arrives, so the
 * class-3 check in the stock RX path never Deauths the AP from our address.
 */
static int h2_join_bits(const u8 *bssid);	/* below */
static int wl_sta_probe_rd(void *ctx, u32 addr, void *buf, unsigned int n);

/*
 * On a router each of the supplicant's five
 * WLC_SET_SSID calls was refused here (joins=0, EINVAL) and nothing said why.
 * Each refusal now counts its reason, the first of each reason prints one
 * line, and the h2 detach line carries the counts. For a NULL from the stock
 * wlc_scblookup the same WL_LOCK section also records, read only through
 * wl_sta_probe_rd, the inputs of that function's NULL paths (the code of wl.ko
 * 8068bdd8): the radio's SCB count (scbstate+8, u16) against the maxscb
 * tunable (pub->tunables+16) in its allocation helper at 0x1f3dc4, and our
 * cfg's MAC-filter mode and list length (the cubby at cfg + the offset at
 * macfltr+4) in wlc_macfltr_addr_match. Nothing is written.
 */
#define ARM_WLC_OFF_SCBSTATE	292	/* wlc[73] (wlc_scblookup 0x1f4228) */
#define ARM_SCBST_OFF_NSCB	8	/* u16 (the function at 0x1f3dc4 0x1f3df8) */
#define ARM_PUB_OFF_TUNABLES	28	/* pub->tunables (0x1f3df8) */
#define ARM_TUN_OFF_MAXSCB	16
#define ARM_WLC_OFF_MACFLTR	1524	/* wlc[381] (wlc_scblookup 0x1f420c) */
#define ARM_MF_OFF_CUBBY	4	/* the cfg cubby offset (0x1dd1f4) */
enum { ARM_JR_ARGS, ARM_JR_H2, ARM_JR_GATE, ARM_JR_LOOKUP, ARM_JR_N };
static const char *const arm_jr_name[ARM_JR_N] = { "args", "h2", "gate", "lookup" };
static unsigned long c_arm_jr[ARM_JR_N];
static int arm_jr_h2bits;		/* h2_join_bits at the last h2 refusal */
/* which argument check refused: 1 not bound, 2 wlc_scblookup
 * unresolved, 4 no BSSID, 8 a zero BSSID, 16 a group BSSID */
static int arm_jr_argbits;
/* nscb maxscb mf_mode mf_n mf_listed (whether the BSSID is in our
 * cfg's MAC-filter list, so mode 1/2 with n > 0 is decided too) */
static s32 arm_jr_scb[5] = { -1, -1, -1, -1, -1 };
#define ARM_MF_OFF_LIST		8	/* cubby word 2: u8 list[n][6] (0x1dd214) */
#define ARM_MF_LIST_MAX		64	/* entries compared at most */
/* WLC_SET_SSID calls on wlsta0, those that failed (any reason,
 * also before start_join: unbound, a bad length), the last call's length */
static unsigned long c_arm_ssid_calls, c_arm_ssid_err;
static u32 arm_ssid_len;

/* the lookup's inputs, read only; -1 for a value that could not be read */
static noinline void arm_jr_read_scb_locked(void *wlc, void *cfg, const u8 *bssid)
{
	u32 a = 0, off = 0, v = 0, lst = 0, i;
	u16 n16 = 0;
	u8 e[6];
	s32 r[5] = { -1, -1, -1, -1, -1 };

	if (!wl_sta_probe_rd(NULL, (u32)(unsigned long)wlc + ARM_WLC_OFF_SCBSTATE, &a, 4) &&
	    !wl_sta_probe_rd(NULL, a + ARM_SCBST_OFF_NSCB, &n16, 2))
		r[0] = n16;
	if (!wl_sta_probe_rd(NULL, (u32)(unsigned long)wlc, &a, 4) &&
	    !wl_sta_probe_rd(NULL, a + ARM_PUB_OFF_TUNABLES, &a, 4) &&
	    !wl_sta_probe_rd(NULL, a + ARM_TUN_OFF_MAXSCB, &v, 4))
		r[1] = (s32)v;
	if (!wl_sta_probe_rd(NULL, (u32)(unsigned long)wlc + ARM_WLC_OFF_MACFLTR, &a, 4) &&
	    !wl_sta_probe_rd(NULL, a + ARM_MF_OFF_CUBBY, &off, 4) && off < 0x10000) {
		a = (u32)(unsigned long)cfg + off;
		if (!wl_sta_probe_rd(NULL, a, &v, 4))
			r[2] = (s32)v;
		if (!wl_sta_probe_rd(NULL, a + 4, &v, 4))
			r[3] = (s32)v;
		/* the list as wlc_macfltr_addr_match walks it */
		if (r[3] == 0)
			r[4] = 0;
		else if (r[3] > 0 && r[3] <= ARM_MF_LIST_MAX &&
			 !wl_sta_probe_rd(NULL, a + ARM_MF_OFF_LIST, &lst, 4)) {
			r[4] = 0;
			for (i = 0; i < (u32)r[3]; i++) {
				if (wl_sta_probe_rd(NULL, lst + 6 * i, e, 6)) {
					r[4] = -1;
					break;
				}
				if (!memcmp(e, bssid, 6)) {
					r[4] = 1;
					break;
				}
			}
		}
	}
	memcpy(arm_jr_scb, r, sizeof(r));
}

static noinline void arm_join_refused(int why, int bits)
{
	if (why == ARM_JR_H2)
		arm_jr_h2bits = bits;	/* the bits that refused */
	else if (why == ARM_JR_ARGS)
		arm_jr_argbits = bits;
	if (++c_arm_jr[why] != 1)
		return;
	if (why == ARM_JR_H2)
		pr_info("wl_sta: h2: join refused (h2: bits 0x%x = 1 not the target, 2 radiotap netdev not seen up, 4 lost, 8 stopping)\n",
			arm_jr_h2bits);
	else if (why == ARM_JR_LOOKUP)
		pr_info("wl_sta: h2: join refused (lookup: the stock wlc_scblookup gave no SCB; nscb=%d maxscb=%d macfltr mode=%d n=%d listed=%d)\n",
			arm_jr_scb[0], arm_jr_scb[1], arm_jr_scb[2], arm_jr_scb[3], arm_jr_scb[4]);
	else if (why == ARM_JR_ARGS)
		pr_info("wl_sta: h2: join refused (args: bits 0x%x = 1 not bound, 2 no wlc_scblookup, 4 no BSSID, 8 zero BSSID, 16 group BSSID)\n",
			arm_jr_argbits);
	else
		pr_info("wl_sta: h2: join refused (%s)\n", arm_jr_name[why]);
}

static int arm_cb_start_join(void *c, const u8 *ssid, u8 ssid_len, const u8 *bssid)
{
	static const u8 zero[6];
	fn_scblookup lookup = (fn_scblookup)resolved_addr("wlc_scblookup");
	int sae = (arm_dev.wpa_auth & 0x40000) || arm_dev.auth_alg == 3;
	unsigned long f, f1;
	void *scb;
	int rc, gated, bits;

	bits = (!arm_bound ? 1 : 0) | (!lookup ? 2 : 0) | (!bssid ? 4 : 0) |
	       (bssid && !memcmp(bssid, zero, 6) ? 8 : 0) | (bssid && (bssid[0] & 1) ? 16 : 0);
	if (bits) {
		arm_join_refused(ARM_JR_ARGS, bits);
		return -1;
	}
	/* under h2 only the target, only
	 * with the radiotap netdev seen up, and never after a lost hold.
	 * The bits are computed once */
	bits = h2_join_bits(bssid);
	if (bits) {
		arm_join_refused(ARM_JR_H2, bits);
		return -1;
	}
	arm_cb_disassoc(c);		/* leave a current association first */

	mutex_lock(&arm_sync_mtx);	/* no SCB release meanwhile */
	arm_tx_perim_lock(&f1);
	/* the gate under the same WL_LOCK as the lookup */
	gated = arm_wl_gate_locked();
	scb = gated ? NULL : lookup(arm_prims.wlc, arm_prims.sta_cfg, bssid);
	arm_prims.ap_scb = scb;
	if (scb) {
		wl_arm_ap_scb_set_assoc(&arm_prims);
		memcpy(arm_scb_ea, bssid, 6);
	} else if (!gated) {
		arm_jr_read_scb_locked(arm_prims.wlc, arm_prims.sta_cfg, bssid);
	}
	arm_tx_perim_unlock(&f1);
	if (!scb) {
		mutex_unlock(&arm_sync_mtx);
		arm_join_refused(gated ? ARM_JR_GATE : ARM_JR_LOOKUP, 0);
		return -1;		/* no SCB (table full, MAC filter) */
	}

	spin_lock_irqsave(&G->fsmlock, f);
	wl_sta_mlme_init(&mlme, &glue_ops, NULL, arm_self);
	if (arm_dev.wpaie_len)
		wl_sta_mlme_set_rsn_ie(&mlme, arm_dev.wpaie, arm_dev.wpaie_len);
	wl_sta_mlme_set_ext_auth(&mlme, sae);
	wl_sta_mlme_set_mfp(&mlme, (int)arm_dev.mfp);
	memcpy(arm_join_bssid, bssid, 6);
	memset(&arm_auth_seen, 0, sizeof(arm_auth_seen));
	spin_lock(&arm_ack_lock);
	wl_arm_ack_join(&arm_ack);
	arm_ack_told = 0;
	spin_unlock(&arm_ack_lock);
	arm_fail_posted = 0;
	arm_bss_ies_len = 0;
	rc = wl_sta_mlme_connect(&mlme, ssid, ssid_len,
				 arm_dev.wsec || arm_dev.wpaie_len);
	arm_scan_deadline = jiffies + ARM_SCAN_J;
	arm_scan_on = rc == 0;
	arm_probe_at = jiffies;
	arm_probe_n = 0;
	spin_unlock_irqrestore(&G->fsmlock, f);
	/* a frame the work had in its hands while the leave purged */
	skb_queue_purge(&arm_waitq);
	mutex_unlock(&arm_sync_mtx);
	c_arm_join++;
	return rc ? -1 : 0;
}

/* WLC_DISASSOC: a Deauthentication to the AP (protected under PMF), sent now
 * under the perimeter lock, then everything of the association is dropped. */
static int arm_cb_disassoc(void *c)
{
	unsigned long f;
	int assoc;

	(void)c;
	if (!arm_bound)
		return 0;
	skb_queue_purge(&arm_txq);
	skb_queue_purge(&arm_waitq);
	/* an association the work has not reflected yet: wl_sta_arm_leave
	 * builds the Deauthentication from the PMF state arm_sync_assoc sets */
	arm_sync_assoc();
	spin_lock_irqsave(&G->fsmlock, f);
	assoc = wl_sta_mlme_state(&mlme) == WL_STA_4WAY ||
		wl_sta_mlme_state(&mlme) == WL_STA_RUN;
	spin_unlock_irqrestore(&G->fsmlock, f);
	if (assoc)
		(void)wl_sta_arm_leave(3 /* leaving */);
	spin_lock_irqsave(&G->fsmlock, f);
	arm_scan_on = 0;
	wl_sta_mlme_init(&mlme, &glue_ops, NULL, arm_self);
	spin_unlock_irqrestore(&G->fsmlock, f);
	arm_sync_assoc();		/* link down, carrier off */
	return 0;
}

/*
 * wsec_key (CCMP): the key goes into the module's own
 * store (arm_keys; the PTK also into arm_pmf for the management CCMP), then
 * the MLME is told (PTK + GTK -> RUN). No stock key insert, so no AMT entry
 * for the AP or for the zero address, and every GTK id has its own key. A PTK
 * must be for the AP of this association. A GTK starts at the RSC the
 * supplicant passes with it (iv_initialized + rxiv; wl_ioctl_core keeps it in
 * arm_dev.key_rsc while this runs), so the AP's frames at or below it are
 * replays. Before a PTK the queued frames are sent: message 4 was queued
 * unprotected (and, in a PTK rekey, protected under the previous TK), and it
 * must leave before the new TK replaces that.
 */
static int arm_cb_key_install(void *c, u32 index, int pairwise, u32 algo,
			      const u8 *key, u32 len, const u8 *ea)
{
	unsigned long f;
	int rc;

	(void)c;
	if (!arm_bound || algo != WL_IOC_CCMP_ALGO || len != 16 || !key)
		return -1;
	if (pairwise)
		flush_work(&arm_work);
	arm_sync_assoc();	/* a link-up not yet reflected: PMF state first */
	spin_lock_irqsave(&G->fsmlock, f);
	rc = arm_linked && (!pairwise || (ea && !memcmp(ea, mlme.sel.bssid, 6)));
	spin_unlock_irqrestore(&G->fsmlock, f);
	if (!rc)
		return -1;	/* no association to key, or another peer's PTK */
	if (pairwise)
		rc = wl_sta_arm_pmf_ptk(key, len);
	else
		rc = wl_sta_arm_gtk(index, key, len,
				    arm_dev.key_rsc_set ? arm_dev.key_rsc : NULL);
	if (rc)
		return -1;
	spin_lock_irqsave(&G->fsmlock, f);
	wl_sta_mlme_key_from_supplicant(&mlme, (int)index, pairwise, key, len, ea);
	spin_unlock_irqrestore(&G->fsmlock, f);
	return 0;
}

/* ioctl 325: an SAE Authentication frame from the supplicant */
static int arm_cb_sae_frame(void *c, const u8 *frame, u32 len)
{
	unsigned long f;
	int rc;

	(void)c;
	if (!arm_bound)
		return -1;
	spin_lock_irqsave(&G->fsmlock, f);
	rc = wl_sta_mlme_ext_auth_tx(&mlme, frame, len);
	spin_unlock_irqrestore(&G->fsmlock, f);
	return rc;
}

/* the "scb_assoc" iovar: SAE is done, associate */
static int arm_cb_scb_assoc(void *c, const u8 *ssid, u8 ssid_len, const u8 *bssid)
{
	unsigned long f;
	int rc = -1;

	(void)c; (void)ssid; (void)ssid_len;
	if (!arm_bound || !bssid)
		return -1;
	spin_lock_irqsave(&G->fsmlock, f);
	if (!memcmp(bssid, mlme.sel.bssid, 6))
		rc = wl_sta_mlme_ext_auth_done(&mlme, 1);
	spin_unlock_irqrestore(&G->fsmlock, f);
	return rc;
}

/* wlsta0's ndo_do_ioctl in arm mode (under G->ioctl_mtx) */
static noinline int arm_ioctl(u32 cmd, int set, const u8 *in, u32 in_len, u8 *out,
		     u32 out_cap, u32 *used, u32 *needed)
{
	int rc, ssid = cmd == 26 && set;	/* WLC_SET_SSID */

	if (ssid) {
		c_arm_ssid_calls++;
		arm_ssid_len = in_len;
	}
	if (!arm_bound) {
		c_arm_ssid_err += ssid;
		return -1;
	}
	rc = wl_sta_ioctl(&arm_dev, cmd, set, in, in_len, out, out_cap, used,
			  needed);
	if (ssid && rc < 0)
		c_arm_ssid_err++;
	arm_sync_assoc();
	return rc;
}

static int wl_sta_arm_netdev_start(const u8 *self);	/* below */
static void wl_sta_arm_netdev_stop(void);
/* H2 binds without the A1 entry */
static int arm_bind_no_a1;

/*
 * Bind the arm=1 path to a live driver instance: wl (the wrapper that holds
 * WL_LOCK, the perimeter), its wlc, and our non-AP bsscfg (which must own a
 * wlc_if: cfg+12). Creates wlsta0 and the wl-ioctl view, programs the A1/RA
 * AMT entry for `self`, starts the tick. The AP's SCB is found per join.
 * Process context.
 */
static __used int wl_sta_arm_bind(void *wl, void *wlc, void *sta_cfg,
				  const u8 *self)
{
	unsigned long f1;
	int rc;

	if (arm_bound)
		return -EBUSY;
	if (!wl || !wlc || !sta_cfg || !self)
		return -EINVAL;
	if (arm_prims_wire(wlc, sta_cfg, NULL) ||
	    !resolved_addr("wlc_send80211_raw") ||
	    !resolved_addr("wlc_frame_get_ctl") || !resolved_addr("osl_pktfree") ||
	    !resolved_addr("wlc_scblookup") || !resolved_addr("wlc_set_addrmatch") ||
	    !resolved_addr("wlc_scbfind") || !arm_prims.scb_free ||
	    !*(void **)((u8 *)sta_cfg + ARM_CFG_OFF_WLCIF)) {
		arm_prims_wire(NULL, NULL, NULL);
		return -ENODEV;
	}
	/* our cfg is software-crypto only from the start (no key of
	 * ours goes to the stock store any more, and nothing the stock code
	 * installs on it reaches the d11). The cfg
	 * write under WL_LOCK, as every other write to a live cfg */
	arm_wl = wl;
	arm_tx_perim_lock(&f1);
	rc = wl_arm_cfg_soft_crypto(&arm_prims);
	arm_tx_perim_unlock(&f1);
	arm_wl = NULL;
	if (rc) {
		arm_prims_wire(NULL, NULL, NULL);
		return -ENODEV;
	}
	memcpy(arm_self, self, 6);
	wl_sta_mlme_init(&mlme, &glue_ops, NULL, self);
	rc = wl_sta_arm_netdev_start(self);
	if (rc) {
		arm_prims_wire(NULL, NULL, NULL);
		return rc;
	}
	wl_sta_dev_init(&arm_dev);
	arm_dev.start_join = arm_cb_start_join;
	arm_dev.disassoc = arm_cb_disassoc;
	arm_dev.key_install = arm_cb_key_install;
	arm_dev.igtk_install = arm_ioc_igtk_install;
	arm_dev.sae_frame = arm_cb_sae_frame;
	arm_dev.scb_assoc = arm_cb_scb_assoc;
	arm_dev.action_tx = arm_ioc_action_tx;
	skb_queue_head_init(&arm_txq);
	skb_queue_head_init(&arm_waitq);
	INIT_WORK(&arm_work, arm_work_fn);
	setup_timer(&arm_tick_timer, arm_tick_fn, 0);
	arm_linked = 0;
	arm_scan_on = 0;
	arm_scb_check_at = jiffies + HZ;
	arm_loss_j = wlsta_bcn_loss > 0 && wlsta_bcn_loss <= 3600 ?
		     (unsigned long)wlsta_bcn_loss * HZ : 0;
	arm_keys_wipe();		/* nothing else runs yet */
	arm_wl = wl;
	rc = 0;
	arm_tx_perim_lock(&f1);
	arm_ack_start_locked();
	if (!arm_bind_no_a1)
		rc = wl_sta_arm_amt_a1_add(self);
	arm_tx_perim_unlock(&f1);
	if (rc) {
		arm_wl = NULL;
		wl_sta_arm_netdev_stop();
		arm_prims_wire(NULL, NULL, NULL);
		return rc;
	}
	arm_bound = 1;
	mod_timer(&arm_tick_timer, jiffies + ARM_TICK_J);
	return 0;
}

static __used void wl_sta_arm_unbind(void)
{
	unsigned long f1, f2;

	if (!arm_bound)
		return;
	mutex_lock(&G->ioctl_mtx);
	arm_cb_disassoc(NULL);		/* Deauth the AP if associated */
	mutex_unlock(&G->ioctl_mtx);
	arm_bound = 0;			/* no new frames, no new work */
	del_timer_sync(&arm_tick_timer);
	/* no callback into this module after this section, and none
	 * registered by a work that still runs; then the work, which a
	 * callback may have scheduled until here */
	arm_tx_perim_lock(&f1);
	arm_ack_cancel_locked();
	arm_ack_on = 0;
	arm_tx_perim_unlock(&f1);
	cancel_work_sync(&arm_work);
	skb_queue_purge(&arm_txq);
	skb_queue_purge(&arm_waitq);
	arm_tx_perim_lock(&f1);
	wl_sta_arm_amt_a1_del();
	arm_tx_perim_unlock(&f1);
	spin_lock_irqsave(&arm_tap_lock, f2);
	arm_keys_wipe();		/* nothing left behind */
	spin_unlock_irqrestore(&arm_tap_lock, f2);
	pr_info("wl_sta: arm: unbind (joins=%lu tx ok/fail/prot/nokey/qdrop=%lu/%lu/%lu/%lu/%lu bss=%lu probe=%lu lost=%lu keep=%lu retake=%lu scb_free=%lu)\n",
		c_arm_join, c_arm_tx_ok, c_arm_tx_fail, c_arm_tx_prot,
		c_arm_tx_nokey, c_arm_txq_drop, c_arm_tap_bss, c_arm_probe,
		c_arm_link_lost, c_arm_keep_probe, c_arm_retake, c_arm_scb_free);
	pr_info("wl_sta: arm: data frames acked/unacked/unsent=%u/%u/%u holds=%u dropped=%lu waited=%lu lost=%lu\n",
		arm_ack.c_ack, arm_ack.c_noack, arm_ack.c_other, arm_ack.c_hold,
		c_arm_hold_drop, c_arm_wait, c_arm_ack_lost);
	arm_wl = NULL;
	wl_sta_arm_netdev_stop();
	arm_prims_wire(NULL, NULL, NULL);
}

/*
 * The RX tap's wl.ko hook point;
 * from 8068bdd8's code.
 *
 * The monitor/promisc path in wlc_recv (0x21a7a4) runs BEFORE
 * wlc_recvdata's DS-filter (which drops every AP->STA data frame as rxbadds,
 * 0x21a2e4..0x21a31c). It needs wlc->monitor (wlc+0x1FC, the
 * WLC_SET_MONITOR value) != 0 (with it 0 a stamon match only updates
 * the stamon statistics), and then either the monitor promisc bits
 * (wlc_monitor_get_mctl_promisc_bits != 0) or the frame's A2 in the enabled
 * sta_monitor TA list (pub+246 && wlc_stamon_sta_find). wlc_recv then
 * osl_pktdup()s the frame and calls wlc_monitor.constprop.50 -> wl_monitor
 * (0x174cb8) -> netif_rx onto "radiotap<unit>" (wl_set_monitor type 2/3).
 * Checked by running the stock code off the router.
 *
 * Attach recipe (stock code), all stock entry points,
 * no wl.ko .text patch:
 *   1. WLC_SET_MONITOR (ioctl 108) = 3: _wlc_ioctl stores wlc+0x1FC, calls
 *      wlc_monitor_promisc_enable(mon, 1) and wl_set_monitor(wl, 3), which
 *      creates the radiotap netdev from deferred work.
 *   2. iovar monitor_promisc_level = 0 (wlc_monitor_doiovar: mon->flags = 0,
 *      then wlc_mac_promisc). Without it the promisc bits stay set and the tap
 *      duplicates EVERY frame the radio delivers (on a running AP the hardware
 *      MCTL_PROMISC is masked by wlc_mac_promisc, but the software gate only
 *      tests the bits).
 *   3. wlc_stamon_sta_config cmd 1 (ADD, ea = the joined BSSID at +4,
 *      chanspec +14 = 0 for the current one), then cmd 2 (ENABLE: pub+246 = 1
 *      and an A2-match AMT entry, attr 0x8004, for each TA).
 *      cmd 0 = DEL, cmd 3 = DISABLE.
 *   4. dev_add_pack on radiotap<unit>; each duplicate arrives as radiotap +
 *      MPDU + FCS; wl_radiotap_mpdu finds the MPDU and drops F_BADFCS frames.
 * Teardown: stamon cmd 3 + cmd 0 (ff:ff:ff:ff:ff:ff = all), WLC_SET_MONITOR 0.
 * The normal RX path is untouched (the tap works on a copy), so wl.ko keeps
 * its AP role and loses no offload on the frames it still handles.
 *
 * State at this tap: the MPDU after any hardware decrypt, without the d11
 * RxStatus1 word (radiotap has no DECATMPT; wl_monitor even drops the DECERR
 * that wlc_monitor maps to pkterror 0x80), so the tap passes
 * WL_ARM_RXS_UNKNOWN and the module keeps its keys out of the hardware
 * instead (WSEC_SWFLAG on our cfg, wl_arm_cfg_soft_crypto): then the copy is
 * ciphertext and the software CCMP is right. COMPILED AND LINK-CHECKED ONLY:
 * arm=1 declines to start with no bound BCM4360, so none of this runs on a
 * host without the radio.
 */
static __used int wl_sta_arm_monitor_rx(const u8 *buf, u32 len)
{
	u32 off = 0, mlen = 0;

	if (wl_radiotap_mpdu(buf, len, &off, &mlen))
		return WL_ARM_RX_DROP_SHORT;	/* malformed or bad FCS */
	return wl_sta_arm_tap_rx(buf + off, mlen, WL_ARM_RXS_UNKNOWN);
}

/* The dev_add_pack handler on the wl monitor netdev: pull the linear frame and
 * feed it to wl_sta_arm_monitor_rx, then consume the skb (the tap owns the
 * copy; nothing else should see these radiotap frames). */
static int wl_sta_arm_ptype_rcv(struct sk_buff *skb, struct net_device *dev,
				struct packet_type *pt, struct net_device *orig)
{
	(void)dev; (void)pt; (void)orig;
	if (skb_linearize(skb) == 0)
		wl_sta_arm_monitor_rx(skb->data, skb->len);
	kfree_skb(skb);
	return 0;
}

static __used struct packet_type wl_sta_arm_ptype = {
	.func = wl_sta_arm_ptype_rcv,
};

/*
 * arm=1-day attach (plan, link-checked only): step 4 of the recipe above
 * (bind the ptype to radiotap<unit>, ARPHRD 803, once wl_set_monitor's deferred
 * work has created it). Steps 1-3 (monitor on, promisc level 0, stamon ADD the
 * BSSID then ENABLE) and finding the live wlc/wl objects are the H stages'
 * work (wl_arm_bind.h).
 */
static __used void wl_sta_arm_monitor_attach(struct net_device *mon_dev)
{
	if (!mon_dev)
		return;
	wl_sta_arm_ptype.type = htons(ETH_P_ALL);
	wl_sta_arm_ptype.dev = mon_dev;
	dev_add_pack(&wl_sta_arm_ptype);
}

static __used void wl_sta_arm_monitor_detach(void)
{
	if (wl_sta_arm_ptype.dev) {
		dev_remove_pack(&wl_sta_arm_ptype);
		wl_sta_arm_ptype.dev = NULL;
	}
}

static const struct net_device_ops wlsta_arm_netdev_ops = {
	.ndo_open       = wlsta_ndo_open,
	.ndo_stop       = wlsta_ndo_stop,
	.ndo_start_xmit = wlsta_ndo_xmit,
	.ndo_do_ioctl   = wlsta_ndo_ioctl,	/* arm_ioctl */
};

static void wlsta_arm_setup(struct net_device *dev)
{
	ether_setup(dev);
	dev->netdev_ops = &wlsta_arm_netdev_ops;
	dev->tx_queue_len = 100;
}

/* arm=1 wlsta0: the netdev, NAPI and the LOCAL_IN Blog release exactly as
 * sim=2 sets them up, without the sim world, the event device or the timer */
static int wl_sta_arm_netdev_start(const u8 *self)
{
	int rc;

	G = &g_sim2_storage;
	memset(G, 0, sizeof(*G));
	G->arm_mode = 1;
	spin_lock_init(&G->fsmlock);
	spin_lock_init(&G->evlock);
	mutex_init(&G->ioctl_mtx);
	skb_queue_head_init(&G->rxq);
	skb_queue_head_init(&G->napi_q);
	init_waitqueue_head(&G->evwq);
	G->dev = alloc_netdev(0, WLSTA_IFNAME, NET_NAME_UNKNOWN, wlsta_arm_setup);
	if (!G->dev) {
		G = NULL;
		return -ENOMEM;
	}
	memcpy(G->dev->dev_addr, self, 6);
	netif_napi_add(G->dev, &G->napi, wlsta_napi_poll, SIM2_NAPI_WEIGHT);
	rc = register_netdev(G->dev);
	if (rc) {
		netif_napi_del(&G->napi);
		free_netdev(G->dev);
		G = NULL;
		return rc;
	}
#ifdef WLSTA_BLOG
	WRITE_ONCE(wlsta_ifindex, G->dev->ifindex);
	if (blog_ok) {
		if (nf_register_hooks(wlsta_localin_ops, ARRAY_SIZE(wlsta_localin_ops)))
			blog_ok = 0;	/* never a Blog path without the release */
		else
			G->localin_on = 1;
	}
#endif
	return 0;
}

static void wl_sta_arm_netdev_stop(void)
{
	if (!G || !G->arm_mode)
		return;
	unregister_netdev(G->dev);
#ifdef WLSTA_BLOG
	if (G->localin_on)
		nf_unregister_hooks(wlsta_localin_ops, ARRAY_SIZE(wlsta_localin_ops));
	WRITE_ONCE(wlsta_ifindex, 0);
#endif
	netif_napi_del(&G->napi);
	skb_queue_purge(&G->napi_q);
	free_netdev(G->dev);
	pr_info("wl_sta: arm: wlsta0 stop (tap ok/left/drop=%lu/%lu/%lu auth/mlme=%lu/%lu napi_drop=%lu)\n",
		c_arm_tap_ok, c_arm_tap_left, c_arm_tap_drop,
		c_arm_tap_auth, c_arm_tap_mlme, G->c_napi_drop);
	pr_info("wl_sta: arm: pmf ev/unprot/drop=%lu/%lu/%lu saq_resp=%lu mgmt_tx ok/fail=%lu/%lu last_tx=%u\n",
		c_arm_pmf_ev, c_arm_pmf_unprot, c_arm_pmf_drop, c_arm_saq_resp,
		c_arm_mgmt_tx, c_arm_mgmt_tx_fail, arm_last_tx_len);
	G = NULL;
}
#else
static int wl_sta_sim2_start(void) { return -ENOSYS; }
static void wl_sta_sim2_stop(void) { }
static int wl_sta_arm_tap_rx(const u8 *m, u32 l, int r) { (void)m; (void)l; (void)r; return -ENOSYS; }
static int wl_sta_arm_netdev_start(const u8 *self) { (void)self; return -ENOSYS; }
static void wl_sta_arm_netdev_stop(void) { }
static void wl_sta_arm_unbind(void) { }
static int arm_tx_mgmt(const u8 *f, size_t n) { (void)f; (void)n; return -ENOSYS; }
static int arm_tx_data(const u8 *f, size_t n) { (void)f; (void)n; return -ENOSYS; }
static void arm_ext_auth_start(const u8 *bssid) { (void)bssid; }
#endif

/*
 * Stage H0b, the read-only bind probe.
 * The netdev is held with dev_get_by_name for the walk; no WL_LOCK is taken
 * (taking it through a wrong offset would itself be a write). wl.ko memory is
 * read only through wl_sta_probe_rd: probe_kernel_read recovers from
 * translation and permission faults only, and an external abort (an
 * ioremapped or unbacked physical address) would still oops, so the reader
 * first refuses anything but lowmem (virt_addr_valid: where kmalloc'd objects
 * such as wl.ko's and the netdev live) and unaligned words.
 * MACs are not printed, only whether cfg0's equals the netdev's and each
 * cfg's locally-administered bit.
 */
static noinline int wl_sta_probe_rd_ok(unsigned long a, unsigned int n)
{
	if (!n || a + n < a || (n == 4 && (a & 3)))
		return 0;
	return virt_addr_valid((void *)a) && virt_addr_valid((void *)(a + n - 1));
}

static int wl_sta_probe_rd(void *ctx, u32 addr, void *buf, unsigned int n)
{
	(void)ctx;
	if (!wl_sta_probe_rd_ok(addr, n))
		return -EFAULT;
	return probe_kernel_read(buf, (const void *)(unsigned long)addr, n) ? -EFAULT : 0;
}

static void wl_sta_arm_probe(void)
{
	struct wlb_found *f;
	struct net_device *dev;
	unsigned long wl_ioctl_addr = kallsyms_lookup_name("wl_ioctl");
	/* the NIC netdev's ioctl after wl_dslcpe_probe (wl_arm_bind.h) */
	unsigned long dslcpe_ioctl_addr = kallsyms_lookup_name("wl_dslcpe_ioctl");
	unsigned int i;
	int rc;

	/* netdev_priv() must be where wl_ioctl (0x1736dc) reads it */
	BUILD_BUG_ON(ALIGN(sizeof(struct net_device), NETDEV_ALIGN) != WLB_DEV_OFF_PRIV);
	f = kzalloc(sizeof(*f), GFP_KERNEL);
	if (!f) {
		pr_warn("wl_sta: probe: no memory\n");
		return;
	}
	dev = dev_get_by_name(&init_net, wlsta_ifname);
	if (!dev) {
		pr_warn("wl_sta: probe: no netdev %s\n", wlsta_ifname);
		kfree(f);
		return;
	}
	rc = wlb_find(wl_sta_probe_rd, NULL, (u32)(unsigned long)dev,
		      (u32)(unsigned long)(dev->netdev_ops ? dev->netdev_ops->ndo_do_ioctl : NULL),
		      (u32)wl_ioctl_addr, (u32)dslcpe_ioctl_addr, dev->dev_addr, f);
	if (rc == WLB_E_READ) {
		pr_warn("wl_sta: probe %s: FAIL %d (%s, at check %d: %s)\n",
			wlsta_ifname, rc, wlb_err_name(rc), f->read_fail_at,
			wlb_err_name(f->read_fail_at));
	} else if (rc) {
		pr_warn("wl_sta: probe %s: FAIL %d (%s); wl_ioctl %s, wl_dslcpe_ioctl %s\n",
			wlsta_ifname, rc, wlb_err_name(rc),
			wl_ioctl_addr ? "resolved" : "unresolved",
			dslcpe_ioctl_addr ? "resolved" : "unresolved");
	} else {
		pr_info("wl_sta: probe %s: OK wlif=%08x wl=%08x wlc=%08x wlcif=%08x cfg0=%08x pub_match=%d ioctl=%s\n",
			wlsta_ifname, f->wlif, f->wl, f->wlc, f->wlcif, f->cfg0, f->pub_match,
			f->via_dslcpe ? "wl_dslcpe_ioctl" : "wl_ioctl");
		pr_info("wl_sta: probe %s: WL_LOCK=%s (wl+472=%u) monitor=%u amt_shadow=%s cfgs=%u ap=%u up=%u free_idx=%d\n",
			wlsta_ifname, f->dispatch ? "spinlock" : "semaphore", f->dispatch,
			f->monitor, f->amt_shadow ? "present" : "absent",
			f->ncfg, f->nap, f->nup, f->free_idx);
		for (i = 0; i < WLB_MAXBSSCFG; i++)
			if (f->cfg[i].cfg)
				pr_info("wl_sta: probe %s: cfg[%u] up=%u enable=%u ap=%u wlcif=%s la=%u\n",
					wlsta_ifname, i, f->cfg[i].up, f->cfg[i].enable,
					f->cfg[i].ap, f->cfg[i].wlcif ? "yes" : "no",
					(f->cfg[i].mac[0] >> 1) & 1);
		/* H1's preconditions, read-only;
		 * a set bit in faults means that field was not read */
		{
			const struct wlb_h1pre *p = &f->pre;
			int bz = !(p->base_mac[0] | p->base_mac[1] | p->base_mac[2] |
				   p->base_mac[3] | p->base_mac[4] | p->base_mac[5]);

			pr_info("wl_sta: probe %s: h1pre mon_on=%u promisc_level=%u stamon=%u mac_mask=0x%02x base=%s base_la=%u cfg_size=%u dup_mac=%d next_mac=%s next_la=%u clear=%d faults=0x%x shared=%d check=%d\n",
				wlsta_ifname, p->mon_on, p->promisc_level, p->stamon,
				p->mac_mask, bz ? "zero" : "set", (p->base_mac[0] >> 1) & 1,
				p->cfg_size, p->dup_cfg_mac,
				p->next_ok ? "derived" : "none",
				p->next_ok ? (p->next_mac[0] >> 1) & 1 : 0,
				p->clear, p->faults,
				/* stamon enabled by another user; H1a's verdict */
				f->sh.h1, wlb_h1_check(f));
		}
		/* H1b's preconditions, read-only */
		{
			const struct wlb_h1bpre *b = &f->pb;
			int kr = wlb_h1b_scan(wl_sta_probe_rd, NULL, f, NULL);

			pr_info("wl_sta: probe %s: h1bpre stamon=%s st_wlc=%d st_size=%u count=%u dirty=%u slotted=%u flags=0x%x home=0x%x dtime=%u timers=%d%d up=%u corerev=%u nkeys=%u txbf=%u txbf_lo=%u keys=%s key_free=%u key_first=%u key_rsv=%u clear=%d check=%d faults=0x%x shared=%d slot0=%d\n",
				wlsta_ifname, b->stamon ? "present" : "absent",
				b->st_wlc == f->wlc, b->st_size, b->st_count, b->st_dirty,
				b->st_slotted, b->st_flags, b->st_home, b->st_dtime,
				!!b->st_tdis, !!b->st_toff, b->up,
				b->corerev, b->nkeys, b->txbf, b->txbf_lo, b->keys ? "present" : "absent",
				b->key_free, b->key_first, b->key_rsv, b->clear,
				kr < 0 ? -1 : wlb_h1b_check(f, NULL, 0), b->faults,
				/* another user's enabled, empty table */
				f->sh.h1b, (int)f->sh.slot[0]);
		}
	}
	dev_put(dev);
	kfree(f);
}

/*
 * Stage H1a.
 * Offsets are the walk's (wl_arm_bind.h). wl + 108 holds the radiotap
 * netdev once wl.ko's deferred _wl_add_monitor_if has registered it;
 * wl_set_monitor(wl, 0) queues _wl_del_monitor, which dereferences wl + 108
 * without a NULL test (0x172d70), so it is queued only for the netdev this
 * run created and saw, decided with rtnl and then WL_LOCK held (the stock
 * order: private ioctls run under rtnl). Only wlc + 0x1FC is
 * written: wlc + 0x202 is read by wlc_mac_bcn_promisc (0x177aec, the
 * u32 at wlc + 0x200 masked 0xFFFFFF) and so feeds MCTL_BCNS_PROMISC;
 * no RX path reads it. wl.ko is pinned while h1 holds
 * pointers into it. Process context only: WL_LOCK may be the
 * semaphore (the live primary, H0b). rtnl is only ever taken before
 * WL_LOCK, never inside it, and no stock call that could take rtnl runs
 * with both held.
 */
#define H1_ALLOC_FLAGS		0x800	/* no wl_add_if: no second netdev */
/*
 * wlc + 0x5C8 holds the monitor copy of an A-MSDU's
 * first buffer until its last one (wlc_recv 0x21a9c8..0x21aa2c, monitor != 0
 * and the frame tapped). If the level goes back to 0 in between, the stock
 * code frees that one packet only at the next radio down or the next tapped
 * A-MSDU. Read-only here: reported in the detach line.
 */
#define H1_WLC_OFF_MON_AMSDU	0x5C8
#define H1_POLL_J		(HZ / 10)
#define H1_POLLS		50	/* 5 s for the radiotap netdev */
#define H1_WAIT_MS		20
#define H1_WAITS		500	/* 10 s at rmmod for a queued add */

typedef void *(*h1_alloc_fn)(void *wlc, int idx, u32 flags, const u8 *ea, int ap);
typedef void (*h1_free_fn)(void *wlc, void *cfg);
typedef void (*h1_setmon_fn)(void *wl, int val);
/* the SCB cubby of our cfg. wlc_recv sends a
 * unicast management frame to the cfg owning its A1 into wlc_scbbssfindband,
 * which hashes into that cfg's SCB cubby; wlc_bsscfg_alloc leaves it zero (the
 * cubby inits run only in wlc_bsscfg_init_0, the AP init), and without it the
 * target's Probe Response to our MAC divided by its zero size (wl.ko oops). */
typedef int (*h1_scbinit_fn)(void *scbstate, void *cfg);
#define H1_WLC_OFF_SCBSTATE	292	/* wlc->scbstate (wlc_scbbssfindband, wlc_scb_attach) */
#define H1_SCBST_OFF_CUBBY	24	/* scbstate + 24: the cfg cubby offset */
#define H1_SCB_CUBBY_SIZE	16	/* wlc_scb_attach's reservation */
#define H1_SCB_OFF_NHASH	8	/* cubby + 8: buckets (wlc_scb_bsscfg_init 0x1f2fa4) */

static struct {
	int on;			/* the cfg and the monitor field are ours */
	int stopping;
	u8 dispatch;		/* wl + 472 at attach */
	int idx;
	u8 *wl, *wlc, *cfg;
	u8 *pub;
	u8 st_was;		/* pub + 0xF6 at the walk (1 = another user's enable) */
	u8 amsdu_was;		/* wlc + 0x5C8 was set before the attach */
	struct module *wlmod;	/* wl.ko, pinned while on */
	h1_alloc_fn alloc;
	h1_free_fn free;
	h1_setmon_fn setmon;
	h1_scbinit_fn scbinit, scbdeinit;
	u8 *scbst;		/* wlc->scbstate at the init */
	int scb_on;		/* our cfg's SCB cubby came from the stock init */
	u8 scb_nhash;
	u32 scb_coff, scb_tbl;	/* the cubby and its table at the init */
	u32 cfg_wlcif;		/* our cfg's identity for the detach */
	u8 cfg_mac[6];
	struct net_device *mon;	/* held while the tap is attached (rtnl) */
	struct net_device *seen; /* the radiotap netdev this run saw (rtnl) */
	int gone;		/* it was unregistered under us (rtnl) */
	int closing;		/* rmmod: the notifier's own replay is not news (rtnl) */
	int notifier;
	int polls;
	struct timer_list timer;
	struct work_struct work;
	atomic_t rx, rx_mgmt, rx_ctl, rx_data, rx_bad;
} h1;

static void h1_lock(void)
{
	if (h1.dispatch)
		raw_spin_lock_bh((raw_spinlock_t *)(h1.wl + WLB_WL_OFF_LOCK));
	else
		down((struct semaphore *)(h1.wl + WLB_WL_OFF_SEM));
}

static void h1_unlock(void)
{
	if (h1.dispatch)
		raw_spin_unlock_bh((raw_spinlock_t *)(h1.wl + WLB_WL_OFF_LOCK));
	else
		up((struct semaphore *)(h1.wl + WLB_WL_OFF_SEM));
}

/*
 * Stage H1b: the stamon entry. The stock
 * facts (wl.ko 8068bdd8's code) are in wl_arm_bind.h's H1b block.
 * Everything here runs with WL_LOCK held (h1_lock), as the stock
 * sta_monitor iovar does, and never with rtnl inside it.
 */
struct h1b_cmd {			/* wlc_stamon_sta_config's argument */
	u32 cmd;			/* 0 DEL, 1 ADD, 2 ENABLE, 3 DISABLE */
	u8 ea[6];
	u16 ver;			/* + 10: the iovar wants 1 */
	u16 len;			/* + 12: the iovar wants >= 24 */
	u16 chanspec;			/* + 14: 0 = the current channel */
	u32 dtime;			/* + 16: cmd 7 only */
	u32 offtime;			/* + 20: off-channel time, 0 */
} __packed;

typedef int (*h1b_stcfg_fn)(void *stamon, struct h1b_cmd *cmd);
typedef void *(*h1b_scbfind_fn)(void *wlc, void *cfg, const u8 *ea);
typedef int (*h1b_getamt_fn)(void *wlc, int slot, u8 *mac, u16 *attr);

static struct {
	int want;			/* h1b=1 and target parsed */
	int added;			/* our ADD ran (the watchdog must clear it) */
	int on;				/* our ADD is in the list */
	int enabled;			/* our ENABLE holds pub + 246 */
	/*
	 * pub + 246 was already 1 at the walk, set
	 * by another user (the stock hostapd with monitor_unassoc_station_state
	 * = 1). Then H1b never ENABLEs or DISABLEs: the stock ADD writes our A2
	 * AMT entry in the entry's already-reserved slot (0x1f8b0c), and the
	 * undo is the stock DEL alone (0x1f8ad8 clears that AMT entry).
	 */
	int foreign;
	h1b_getamt_fn getamt;		/* wlc_get_addrmatch, foreign mode only */
	/* the other user's reservation as it was at our ADD,
	 * compared again before our DEL */
	int nent;
	s8 slots[WLB_ST_MAXENT];
	int tap;			/* the tap compares A2 with the target */
	u8 target[6];
	u8 *stamon, *pub;
	u32 *keys;
	u32 nkeys;
	int ent, slot, nrsv;
	u32 first, txbf_lo;		/* the lock-time first free slot and TXBF bound */
	u16 chspec;
	h1b_stcfg_fn stcfg;
	h1b_scbfind_fn scbfind;
	u32 rsv[WLB_KEYS_N / 32];	/* the key slots our ENABLE reserved */
	u32 snap[WLB_KEYS_N];		/* the key table before ENABLE */
	atomic_t rx_tgt, rx_tgt_bcn, rx_tgt_data, rx_other;
} h1b;

/* the tap with H1b on: is this frame's A2 the target? (mgmt beacon = 0x80) */
static noinline void h1b_tap_count(const u8 *buf, u32 len)
{
	u32 off = 0, mlen = 0;

	if (wl_radiotap_mpdu(buf, len, &off, &mlen) || mlen < 16)
		return;
	if (memcmp(buf + off + 10, h1b.target, 6)) {
		atomic_inc(&h1b.rx_other);
		return;
	}
	atomic_inc(&h1b.rx_tgt);
	if (buf[off] == 0x80)
		atomic_inc(&h1b.rx_tgt_bcn);
	else if (((buf[off] >> 2) & 3) == 2)
		atomic_inc(&h1b.rx_tgt_data);
}

/*
 * Stage H1c (the parameter block above).
 * All of the stock work (the A1 entry, the raw chain, the A1 check) runs in
 * h1c_work_fn with WL_LOCK held (h1_lock), never from the tap or a timer.
 */
#define H1C_SEQS	64
#define H1C_TAP_WAITS	10	/* seconds */
#define H1C_PROBE_LEN	(24 + 2 + 32 + 2 + 8)
static struct {
	int want;			/* h1c=1 and ssid valid (init) */
	int on;				/* the prims are wired to H1a's cfg (tap counts) */
	int a1;				/* our A1 entry was written: responses count as "after" */
	int a1_rc;			/* wl_sta_arm_amt_a1_add's refusal, 0 if none */
	int stopping;
	int n_ctl, n_post;		/* probes wanted before / after the A1 entry */
	int sent_ctl, sent_post, txfail;
	int tap_waits;			/* seconds waited for H1a's tap */
	int notap;			/* the tap never attached: nothing sent */
	int tap_lost;			/* the tap went away during the run */
	int dropped;			/* arm_a1_check_locked dropped our entry */
	u16 seq;
	u8 self[6];			/* H1a's cfg MAC */
	u8 ssid[32];
	u8 ssid_len;
	struct timer_list timer;
	struct work_struct work;
	spinlock_t lock;		/* the tap's ring of seen sequence numbers */
	u16 ring[H1C_SEQS];
	int ring_n;
	atomic_t pre, post, uniq, dup, retry;
	/* the control phase
	 * counts as the A1 phase does (on a router the target's
	 * Probe Response reached the host before our entry); other = any other
	 * frame of 24+ bytes to our MAC, which stops H1c before the entry */
	atomic_t pre_uniq, pre_dup, pre_retry, other;
	int a1_skipped;
} h1c;

/* the tap with H1c on: a Probe Response (0x50) with A1 = our MAC and A2 =
 * the target, counted by phase (before our A1 entry: the control, which the
 * MBSS mask already passes; after it), by sequence number and retry bit, so
 * the readout compares the ACK evidence of the two phases */
static noinline void h1c_tap_count(const u8 *buf, u32 len)
{
	u32 off = 0, mlen = 0;
	const u8 *m;
	unsigned long f;
	u16 seq;
	int i, seen = 0, post;

	if (wl_radiotap_mpdu(buf, len, &off, &mlen) || mlen < 24)
		return;
	m = buf + off;
	if (memcmp(m + 4, h1c.self, 6))
		return;
	if (m[0] != 0x50 || memcmp(m + 10, h1b.target, 6)) {
		atomic_inc(&h1c.other);
		return;
	}
	post = READ_ONCE(h1c.a1);
	atomic_inc(post ? &h1c.post : &h1c.pre);
	if (m[1] & 0x08)		/* Retry */
		atomic_inc(post ? &h1c.retry : &h1c.pre_retry);
	seq = (u16)((m[22] | (m[23] << 8)) >> 4);
	spin_lock_irqsave(&h1c.lock, f);
	for (i = 0; i < h1c.ring_n && i < H1C_SEQS; i++)
		if (h1c.ring[i] == seq)
			seen = 1;
	if (!seen)
		h1c.ring[h1c.ring_n++ % H1C_SEQS] = seq;
	spin_unlock_irqrestore(&h1c.lock, f);
	if (post)
		atomic_inc(seen ? &h1c.dup : &h1c.uniq);
	else
		atomic_inc(seen ? &h1c.pre_dup : &h1c.pre_uniq);
}

/* one directed Probe Request from H1a's cfg; WL_LOCK held (the perimeter
 * lock arm_raw_inject wants) */
static void h1c_probe_locked(int *cnt)
{
	u8 buf[H1C_PROBE_LEN];
	u32 n = wl_arm_build_probe_req(h1c.self, h1b.target, h1c.ssid, h1c.ssid_len,
				       ++h1c.seq, buf, sizeof(buf));

	(*cnt)++;
	if (!n || arm_raw_inject(buf, n, ARM_TX_AC_VO))
		h1c.txfail++;
}

static void h1c_timer_fn(unsigned long data)
{
	(void)data;
	if (!READ_ONCE(h1c.stopping))
		schedule_work(&h1c.work);
}

/* once a second: the control probes, then the A1 entry, then the probes
 * after it (each second also the A1 check); then only the A1 check */
static void h1c_work_fn(struct work_struct *w)
{
	int rc = 0, wrote = 0, skipped = 0;

	(void)w;
	if (READ_ONCE(h1c.stopping) || h1c.notap)
		return;
	/* nothing is sent before the counting tap is on, or the
	 * control would read 0 for want of a tap; H1a's netdev poll gives up
	 * after H1_POLLS (5 s), so 10 s here is the end */
	if (!READ_ONCE(h1.mon)) {
		if (h1c.sent_ctl || h1c.a1) {
			h1c.tap_lost = 1;
		} else if (READ_ONCE(h1.gone) || ++h1c.tap_waits > H1C_TAP_WAITS) {
			h1c.notap = 1;
			pr_warn("wl_sta: h1c: no tap after %d s; nothing sent\n", h1c.tap_waits);
			return;
		} else {
			mod_timer(&h1c.timer, jiffies + HZ);
			return;
		}
	}
	h1_lock();
	if (h1c.sent_ctl < h1c.n_ctl) {
		h1c_probe_locked(&h1c.sent_ctl);
	} else if (!h1c.a1 && !h1c.a1_rc && !h1c.a1_skipped) {
		/* a frame to our MAC other than the target's Probe
		 * Responses in the control phase stops H1c before the entry */
		if (atomic_read(&h1c.other)) {
			h1c.a1_skipped = 1;
			skipped = 1;
		} else {
			rc = wl_sta_arm_amt_a1_add(h1c.self);
			if (rc)
				h1c.a1_rc = rc;
			else
				WRITE_ONCE(h1c.a1, 1);
			wrote = !rc;
		}
	} else if (h1c.a1) {
		arm_a1_check_locked();
		if (arm_a1_slot < 0)
			h1c.dropped = 1;	/* the check gave it up: no more probes */
		else if (h1c.sent_post < h1c.n_post)
			h1c_probe_locked(&h1c.sent_post);
	}
	h1_unlock();
	if (rc)
		pr_warn("wl_sta: h1c: A1 entry refused (%d); no probes after it\n", rc);
	else if (wrote)
		pr_info("wl_sta: h1c: A1 entry on (AMT slot %d, key slot %d)\n", arm_a1_slot, arm_a1_key);
	else if (skipped)
		pr_warn("wl_sta: h1c: A1 entry skipped (%d other frames to our MAC in the control phase); no probes after it\n",
			atomic_read(&h1c.other));
	if (!h1c.a1_rc && !h1c.a1_skipped && !READ_ONCE(h1c.stopping))
		mod_timer(&h1c.timer, jiffies + HZ);
}

/* attach, from H1a/H1b's attach after a clean H1b; WL_LOCK held */
static const char *h1c_start_locked(const u8 *cfg)
{
	/* the primitives H1c calls, checked before anything */
	static const char * const need[] = {
		"wlc_send80211_raw", "wlc_frame_get_ctl", "osl_pktfree",
		"wlc_set_addrmatch", "wlc_get_addrmatch", "wlc_write_amtinfo_by_idx",
	};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(need); i++)
		if (!resolved_addr(need[i]))
			return "a primitive is unresolved";
	if (arm_prims_wire(h1.wlc, (void *)cfg, NULL)) {
		arm_prims_wire(NULL, NULL, NULL);
		return "a primitive is unresolved";
	}
	memcpy(h1c.self, cfg + WLB_CFG_OFF_ETHER, 6);
	memcpy(arm_self, h1c.self, 6);	/* arm_a1_is_ours compares with it */
	WRITE_ONCE(h1c.on, 1);
	return NULL;
}

/* rmmod, before H1b's undo: no more work, then our A1 entry cleared and its
 * key slot given back (wl_sta_arm_amt_a1_del: only an entry still ours) */
static void wl_sta_arm_h1c_detach(void)
{
	int slot, key, up;
	const char *st;

	WRITE_ONCE(h1c.stopping, 1);
	del_timer_sync(&h1c.timer);
	cancel_work_sync(&h1c.work);
	del_timer_sync(&h1c.timer);
	h1_lock();
	slot = arm_a1_slot;
	key = arm_a1_key;
	up = h1.pub && h1.pub[WLB_PUB_OFF_UP];
	/* "cleared" only for an entry still ours on an up core */
	st = h1c.a1_rc ? "REFUSED" : h1c.a1_skipped ? "SKIPPED (other frames to our MAC)" :
	     !h1c.a1 ? "never written" :
	     h1c.dropped || slot < 0 ? "DROPPED during the run" :
	     !up ? "left on a core that is down" : "cleared";
	wl_sta_arm_amt_a1_del();
	arm_prims_wire(NULL, NULL, NULL);
	h1_unlock();
	WRITE_ONCE(h1c.on, 0);
	pr_info("wl_sta: h1c: detached (probes before=%d after=%d txfail=%d; A1 %s, slot %d key %d, rewrites %d; tap %s) responses before=%d unique=%d repeated=%d retry=%d after=%d unique=%d repeated=%d retry=%d other=%d\n",
		h1c.sent_ctl, h1c.sent_post, h1c.txfail, st, slot, key, arm_a1_rewrites,
		h1c.notap ? "NEVER ON" : h1c.tap_lost ? "LOST during the run" : "on throughout",
		atomic_read(&h1c.pre), atomic_read(&h1c.pre_uniq), atomic_read(&h1c.pre_dup),
		atomic_read(&h1c.pre_retry), atomic_read(&h1c.post),
		atomic_read(&h1c.uniq), atomic_read(&h1c.dup), atomic_read(&h1c.retry),
		atomic_read(&h1c.other));
}

/*
 * Stage H2, on H1a's cfg and
 * tap and H1b's shared sta_monitor entry for the target.
 */
#define H2_CHECK_J		HZ

static int h1b_find_ent_locked(void);	/* below, with the H1b helpers */

static struct {
	int want;			/* h2=1, parameters checked */
	int on;				/* bound: h1_ptype_rcv feeds the arm path */
	int bound;			/* wl_sta_arm_bind succeeded */
	int misc;			/* /dev/wl_sta_event registered */
	int stopping;
	int rt_up;			/* the radiotap netdev was seen running */
	int lost;			/* the hold ended: left, no join after */
	const char *why;
	int slot0;			/* our entry's slot byte at the attach */
	unsigned long checks;
	unsigned long rt_downs;		/* netdev down while idle */
	struct timer_list timer;
	struct work_struct work;
	atomic_t passed;		/* frames handed to wl_sta_arm_monitor_rx */
	/* from the target to our MAC, unprotected */
	atomic_t addba, saq, btmq, acterr, leave;
} h2;

/* 1 = refuse this join (the tests' entry; arm_cb_start_join uses the bits) */
static __used noinline int h2_join_refused(const u8 *bssid)
{
	return h2_join_bits(bssid) != 0;
}

/* which of h2_join_refused's conditions hold (0 = none) */
static noinline int h2_join_bits(const u8 *bssid)
{
	if (!READ_ONCE(h2.want))
		return 0;
	return (memcmp(bssid, h1b.target, 6) ? 1 : 0) | (!READ_ONCE(h2.rt_up) ? 2 : 0) |
	       (READ_ONCE(h2.lost) ? 4 : 0) | (READ_ONCE(h2.stopping) ? 8 : 0);
}

/* count the item-2 classes (the frames that draw stock answers once our cfg
 * holds an SCB for the AP): the target's unicast,
 * unprotected management frames to our MAC */
static noinline void h2_tap_count(const u8 *buf, u32 len)
{
	u32 off = 0, mlen = 0;
	const u8 *m;

	if (wl_radiotap_mpdu(buf, len, &off, &mlen) || mlen < 24)
		return;
	m = buf + off;
	if ((m[0] & 0x0c) || (m[1] & 0x40) || memcmp(m + 10, h1b.target, 6) ||
	    memcmp(m + 4, h1.cfg_mac, 6))
		return;			/* not mgmt, protected, or not target -> us */
	switch (m[0] & 0xf0) {
	case 0xa0:			/* Disassociation */
	case 0xc0:			/* Deauthentication */
		atomic_inc(&h2.leave);
		return;
	case 0xd0:			/* Action */
		if (mlen < 25)
			return;
		switch (m[24]) {
		case 3:			/* Block Ack: action 0 = ADDBA Request */
			if (mlen >= 26 && m[25] == 0)
				atomic_inc(&h2.addba);
			return;
		case 8:			/* SA Query */
			atomic_inc(&h2.saq);
			return;
		case 10:		/* WNM: a BTM Query is action 6 */
			if (mlen >= 26 && m[25] == 6)
				atomic_inc(&h2.btmq);
			return;
		case 6: case 11: case 15:	/* FT, unprotected WNM, self-protected */
			atomic_inc(&h2.acterr);
			return;
		}
	}
}

/* wlc_scbfind reads a cfg's SCB cubby: 1 if this cfg has a table (as
 * h1b_recheck_locked tests it), 0 if none, -1 if the offsets look wrong */
static int h2_cfg_scb_tbl_locked(u8 *cfg)
{
	u8 *scbst = *(u8 **)(h1.wlc + 292);
	u8 *band = *(u8 **)(h1.wlc + WLB_WLC_OFF_BAND);
	u32 coff, unit;

	if (!scbst || !band)
		return -1;
	coff = *(u32 *)(scbst + 24);
	unit = *(u32 *)(band + 4);
	if (unit > 1 || coff < WLB_CFG_SIZE_MIN || coff + 16 > *(u32 *)(*(u8 **)(h1.wlc +
	    WLB_WLC_OFF_CFGINFO) + WLB_CFGINFO_OFF_SIZE))
		return -1;
	return *(u8 **)(cfg + coff + 4 * unit) != NULL;
}

/*
 * The station rule after the AP's SCB exists: no other
 * cfg has the target as a station and no key object carries its address;
 * with ours=1 our cfg must not have it either (after the release's free).
 * WL_LOCK held.
 */
static noinline const char *h2_station_rule_locked(u8 *const *arr, int ours)
{
	u32 i;

	for (i = 0; i < WLB_MAXBSSCFG; i++) {
		u8 *cfg = arr[i];
		int t;

		if (!cfg || (cfg == h1.cfg && !ours))
			continue;
		t = h2_cfg_scb_tbl_locked(cfg);
		if (t < 0)
			return "the band unit or the SCB cubby offset is out of range";
		if (t && h1b.scbfind(h1.wlc, cfg, h1b.target))
			return cfg == h1.cfg ? "the target's SCB is still on our cfg" :
					       "the target is a station of another cfg";
	}
	if (*(u32 **)(h1.wlc + WLB_WLC_OFF_KEYS) != h1b.keys ||
	    *(u32 *)(h1b.pub + WLB_PUB_OFF_NKEYS) != h1b.nkeys)
		return "the key table moved";
	for (i = WLB_KEYS_FIRST; i < WLB_KEYS_N; i++) {
		u32 k = h1b.keys[i];

		if (k <= 1)
			continue;
		if (!wl_sta_probe_rd_ok((unsigned long)k + WLB_KEY_OFF_EA, 6))
			return "a key object is not lowmem";
		if (!memcmp((u8 *)(unsigned long)k + WLB_KEY_OFF_EA, h1b.target, 6))
			return "a key on this radio carries the target's address";
	}
	return NULL;
}

/*
 * What the arm path may still do through wl.ko (arm_wl_limit):
 * 2 if our cfg is not the one H1a made (H1a's detach identity test), 1 if
 * the radio is down, else 0. *why gets the reason when it is not 0.
 * A changed sta_monitor object is a plain loss (the hold check), since
 * our cfg itself passed. WL_LOCK held; h1's fields are fixed while bound.
 */
static noinline int h2_wl_limit_locked(const char **why)
{
	u8 *const *arr = *(u8 *const **)(h1.wlc + WLB_WLC_OFF_BSSCFG);

	if (!arr || arr[h1.idx] != h1.cfg || *(u8 **)h1.cfg != h1.wlc ||
	    h1.cfg[WLB_CFG_OFF_AP] || memcmp(h1.cfg + WLB_CFG_OFF_ETHER, h1.cfg_mac, 6) ||
	    *(u32 *)(h1.cfg + WLB_CFG_OFF_WLCIF) != h1.cfg_wlcif ||
	    (h1.scb_on && *(u32 *)(h1.cfg + h1.scb_coff) != h1.scb_tbl)) {
		*why = "our cfg left its slot or is not the one H1a made";
		return 2;
	}
	if (!h1.pub[WLB_PUB_OFF_UP]) {
		*why = "the radio is down";
		return 1;
	}
	return 0;
}

/* under h2, inside the caller's WL_LOCK section and right
 * before its wl.ko call on our cfg, so nothing runs through a cfg that went
 * since the last once-a-second check. Raises arm_wl_limit (the next hold
 * check then reports the loss); 0 = the call may go ahead. */
static noinline int arm_wl_gate_locked(void)
{
	const char *why = NULL;
	int lim = READ_ONCE(arm_wl_limit), now;

	if (lim >= 2 || !READ_ONCE(h2.bound))
		return lim;
	now = h2_wl_limit_locked(&why);
	if (now > lim) {
		lim = now;
		WRITE_ONCE(arm_wl_limit, lim);
	}
	return lim;
}

/* the hold; WL_LOCK held. *lim gets
 * h2_wl_limit_locked's verdict */
static noinline const char *h2_hold_check_locked(int *lim)
{
	const char *why = NULL;
	u8 *const *arr;
	u8 *e;
	int ent, sl;

	*lim = h2_wl_limit_locked(&why);
	if (*lim < READ_ONCE(arm_wl_limit)) {	/* a gate refused */
		*lim = READ_ONCE(arm_wl_limit);
		why = "a wl.ko call was refused since the last check";
	}
	if (*lim)
		return why;
	if (*(u8 **)(h1.wlc + WLB_WLC_OFF_STAMON) != h1b.stamon)
		return "the sta_monitor object changed";
	if (h1b.pub[WLB_PUB_OFF_STAMON] != 1)
		return "sta_monitor is not enabled";
	ent = h1b_find_ent_locked();
	if (ent < 0)
		return "our sta_monitor entry is gone";
	e = *(u8 **)(h1b.stamon + WLB_ST_OFF_ENT) + WLB_ST_ENT_SIZE * ent;
	if (e[WLB_STE_OFF_FLAGS] & 1)
		return "our sta_monitor entry is marked deleted";
	sl = (s8)e[WLB_STE_OFF_SLOT];
	if (sl != h2.slot0 && sl != -1)		/* -1: a wlc_reset freed it */
		return "our sta_monitor entry's slot moved";
	arr = *(u8 *const **)(h1.wlc + WLB_WLC_OFF_BSSCFG);
	return h2_station_rule_locked(arr, 0);	/* arr checked by the limit */
}

static void h2_timer_fn(unsigned long data)
{
	(void)data;
	if (!READ_ONCE(h2.stopping))
		schedule_work(&h2.work);
}

/* once a second: the radiotap netdev (rtnl), then the hold (WL_LOCK); a
 * loss leaves (our own Deauthentication, the link reported down) and no
 * join follows. Not under either lock while leaving: ioctl_mtx ->
 * arm_sync_mtx -> WL_LOCK is the documented order. */
static void h2_work_fn(struct work_struct *w)
{
	const char *why = NULL;
	unsigned long f;
	int lim = 0, idle;

	(void)w;
	if (READ_ONCE(h2.stopping) || READ_ONCE(h2.lost))
		return;
	spin_lock_irqsave(&G->fsmlock, f);
	idle = wl_sta_mlme_state(&mlme) == WL_STA_IDLE;
	spin_unlock_irqrestore(&G->fsmlock, f);
	rtnl_lock();
	if (h1.gone)
		why = "the radiotap netdev was deleted";
	else if (h1.mon && netif_running(h1.mon))
		WRITE_ONCE(h2.rt_up, 1);
	else if (READ_ONCE(h2.rt_up)) {
		/* with no join under way (the script takes the
		 * netdev down after the supplicant's leave) a down netdev only
		 * refuses joins again; during a join it is a loss */
		if (idle && h1.mon) {
			WRITE_ONCE(h2.rt_up, 0);
			h2.rt_downs++;
		} else {
			why = h1.mon ? "the radiotap netdev went down" : "the tap is gone";
		}
	}
	rtnl_unlock();
	if (!why) {
		h1_lock();
		why = h2_hold_check_locked(&lim);
		h1_unlock();
	}
	h2.checks++;
	if (why) {
		h2.why = why;
		/* set before the leave, so it sends nothing and
		 * calls nothing through a cfg that is not ours any more */
		if (lim > READ_ONCE(arm_wl_limit))
			WRITE_ONCE(arm_wl_limit, lim);
		WRITE_ONCE(h2.lost, 1);
		mutex_lock(&G->ioctl_mtx);
		arm_cb_disassoc(NULL);
		mutex_unlock(&G->ioctl_mtx);
		pr_warn("wl_sta: h2: hold lost after %lu checks (%s); left, no join after\n",
			h2.checks, why);
		return;
	}
	if (!READ_ONCE(h2.stopping))
		mod_timer(&h2.timer, jiffies + H2_CHECK_J);
}

/* after H1a and a clean H1b (process context, no lock held) */
static noinline void wl_sta_arm_h2_attach(void)
{
	u8 self[6];
	int rc, ent;

	h1_lock();
	ent = h1b_find_ent_locked();
	h2.slot0 = ent < 0 ? -2 :
		   (s8)(*(u8 **)(h1b.stamon + WLB_ST_OFF_ENT))[WLB_ST_ENT_SIZE * ent +
							       WLB_STE_OFF_SLOT];
	memcpy(self, h1.cfg + WLB_CFG_OFF_ETHER, 6);
	h1_unlock();
	if (ent < 0) {
		pr_warn("wl_sta: h2 %s: refused (our sta_monitor entry is not listed); H1a and H1b stay attached\n",
			wlsta_ifname);
		return;
	}
	arm_bind_no_a1 = 1;
	rc = wl_sta_arm_bind(h1.wl, h1.wlc, h1.cfg, self);
	if (rc) {
		pr_warn("wl_sta: h2 %s: refused (bind %d); H1a and H1b stay attached\n",
			wlsta_ifname, rc);
		return;
	}
	h2.bound = 1;
	rc = misc_register(&wlsta_ev_misc);
	if (rc) {
		wl_sta_arm_unbind();
		h2.bound = 0;
		pr_warn("wl_sta: h2 %s: refused (misc_register(/dev/wl_sta_event) %d); unbound, H1a and H1b stay attached\n",
			wlsta_ifname, rc);
		return;
	}
	h2.misc = 1;
	WRITE_ONCE(h2.on, 1);
	mod_timer(&h2.timer, jiffies + H2_CHECK_J);
	pr_info("wl_sta: h2 %s: bound on cfg[%d] (no A1 entry; wlsta0 + /dev/wl_sta_event; joins to the target only, once the radiotap netdev is up; hold checked once a second; entry %d slot %d)\n",
		wlsta_ifname, h1.idx, ent, h2.slot0);
}

/* rmmod, first: no check and no join any more */
static void wl_sta_arm_h2_quiesce(void)
{
	WRITE_ONCE(h2.stopping, 1);
	del_timer_sync(&h2.timer);
	cancel_work_sync(&h2.work);
	del_timer_sync(&h2.timer);
}

/* The downlink CCMP readout, after the detach
 * line. The tap is unhooked by now; the copy is taken under its lock anyway. */
static void wl_sta_arm_h2_ccmp_readout(void)
{
	static struct wl_arm_rx_diag d;	/* rmmod only: one caller */
	unsigned long f;
	u32 i;

	spin_lock_irqsave(&arm_tap_lock, f);
	d = arm_rx_diag;
	spin_unlock_irqrestore(&arm_tap_lock, f);
	pr_info("wl_sta: h2: ccmp ok uc=%u grp kid0-3=%u/%u/%u/%u fail uc=%u grp kid0-3=%u/%u/%u/%u snap uc=%u grp kid0-3=%u/%u/%u/%u nokey uc=%u grp kid0-3=%u/%u/%u/%u recs=%u\n",
		d.ok_uc, d.ok_grp[0], d.ok_grp[1], d.ok_grp[2], d.ok_grp[3],
		d.fail_uc, d.fail_grp[0], d.fail_grp[1], d.fail_grp[2],
		d.fail_grp[3], d.snap_uc, d.snap_grp[0], d.snap_grp[1],
		d.snap_grp[2], d.snap_grp[3], d.nokey_uc, d.nokey_grp[0],
		d.nokey_grp[1], d.nokey_grp[2], d.nokey_grp[3], d.nrec);
	for (i = 0; i < d.nrec && i < WL_ARM_FAIL_RECS; i++)
		pr_info("wl_sta: h2: ccmp fail %u: fc=0x%04x len=%u seq=%u kid=%u grp=%u qos=0x%02x pn=%llu snap=%u\n",
			i, d.rec[i].fc, d.rec[i].len, d.rec[i].seq,
			d.rec[i].kid, d.rec[i].grp, d.rec[i].qos,
			(unsigned long long)d.rec[i].pn, d.rec[i].snap);
}

/* rmmod, after the tap is dropped and before H1b's DEL:
 * the leave and unbind (the release frees the AP's SCB), the event device,
 * then the station rule again with our cfg included */
static void wl_sta_arm_h2_detach(void)
{
	const char *rule = "not checked";
	u8 *const *arr;

	WRITE_ONCE(h2.on, 0);
	synchronize_net();		/* no h1_ptype_rcv is in the arm path now */
	if (h2.bound) {
		const char *why = NULL;
		int lim;

		/* the leave and the release only through a cfg
		 * that is still ours, on a radio that is up */
		h1_lock();
		lim = h2_wl_limit_locked(&why);
		h1_unlock();
		if (lim > READ_ONCE(arm_wl_limit))
			WRITE_ONCE(arm_wl_limit, lim);
		if (lim)
			pr_warn("wl_sta: h2: unbind with limit %d (%s)\n", lim, why);
		wl_sta_arm_unbind();
		h2.bound = 0;
	}
	if (h2.misc) {
		misc_deregister(&wlsta_ev_misc);	/* no open fd: it pins the module */
		h2.misc = 0;
	}
	h1_lock();
	arr = *(u8 *const **)(h1.wlc + WLB_WLC_OFF_BSSCFG);
	{
		const char *why = NULL;

		if (!h2_wl_limit_locked(&why)) {
			rule = h2_station_rule_locked(arr, 1);
			if (!rule)
				rule = "pass";
		}
	}
	h1_unlock();
	pr_info("wl_sta: h2: detached (hold %s%s%s after %lu checks; station rule after the release: %s) passed=%d delivered=%lu ccmp_fail=%lu replay=%lu dup=%lu target_unprot: addba=%d saquery=%d btm_query=%d action_err=%d deauth_disassoc=%d retake=%lu link_lost=%lu scb_free=%lu rt_downs=%lu wl_limit=%d set_ssid=%lu err=%lu len=%u joins=%lu refused args/h2/gate/lookup=%lu/%lu/%lu/%lu argbits=0x%x h2bits=0x%x nscb=%d maxscb=%d macfltr=%d/%d/%d sae=%lu/%lu/%lu\n",
		h2.lost ? "LOST (" : "intact", h2.lost ? h2.why : "", h2.lost ? ")" : "",
		h2.checks, rule, atomic_read(&h2.passed), c_arm_tap_ok, c_arm_tap_mic,
		c_arm_tap_replay, c_arm_tap_dup, atomic_read(&h2.addba), atomic_read(&h2.saq),
		atomic_read(&h2.btmq), atomic_read(&h2.acterr), atomic_read(&h2.leave),
		c_arm_retake, c_arm_link_lost, c_arm_scb_free, h2.rt_downs,
		READ_ONCE(arm_wl_limit), c_arm_ssid_calls, c_arm_ssid_err, arm_ssid_len, c_arm_join,
		c_arm_jr[ARM_JR_ARGS], c_arm_jr[ARM_JR_H2], c_arm_jr[ARM_JR_GATE],
		c_arm_jr[ARM_JR_LOOKUP], arm_jr_argbits, arm_jr_h2bits, arm_jr_scb[0],
		arm_jr_scb[1], arm_jr_scb[2], arm_jr_scb[3], arm_jr_scb[4],
		c_arm_tap_auth, c_arm_auth_dup, c_arm_auth_late);
	wl_sta_arm_h2_ccmp_readout();
}

/* the tap's verdict on one radiotap frame: 0 mgmt, 1 ctl, 2 data, -1 bad */
static noinline int h1_tap_classify(const u8 *buf, u32 len)
{
	u32 off = 0, mlen = 0;

	if (wl_radiotap_mpdu(buf, len, &off, &mlen) || mlen < 2)
		return -1;
	switch ((buf[off] >> 2) & 3) {
	case 0: return 0;
	case 1: return 1;
	case 2: return 2;
	default: return -1;
	}
}

/* the tap: count what wl_monitor hands the radiotap netdev, keep nothing */
static int h1_ptype_rcv(struct sk_buff *skb, struct net_device *dev,
			struct packet_type *pt, struct net_device *orig)
{
	(void)dev; (void)pt; (void)orig;
	atomic_inc(&h1.rx);
	switch (h1_tap_classify(skb->data, skb_headlen(skb))) {
	case 0: atomic_inc(&h1.rx_mgmt); break;
	case 1: atomic_inc(&h1.rx_ctl); break;
	case 2: atomic_inc(&h1.rx_data); break;
	default: atomic_inc(&h1.rx_bad); break;
	}
	if (READ_ONCE(h1b.tap))
		h1b_tap_count(skb->data, skb_headlen(skb));
	if (READ_ONCE(h1c.on))
		h1c_tap_count(skb->data, skb_headlen(skb));
	/* H2 hands each frame to the arm path
	 * after the counting; the linear head only (the skb is shared) */
	if (READ_ONCE(h2.on)) {
		h2_tap_count(skb->data, skb_headlen(skb));
		atomic_inc(&h2.passed);
		(void)wl_sta_arm_monitor_rx(skb->data, skb_headlen(skb));
	}
	consume_skb(skb);
	return 0;
}

static struct packet_type h1_ptype = {
	.func = h1_ptype_rcv,
};

/* drop the tap and its reference; rtnl held */
static void h1_tap_drop_locked(void)
{
	if (!h1.mon)
		return;
	dev_remove_pack(&h1_ptype);
	h1_ptype.dev = NULL;
	dev_put(h1.mon);
	h1.mon = NULL;
}

/* an outside delete of the radiotap netdev (WLC_SET_MONITOR 0, wl.ko going)
 * must never wait on our reference */
static noinline int h1_netdev_event(struct notifier_block *nb, unsigned long ev, void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);

	(void)nb;
	/* unregister_netdevice_notifier replays NETDEV_UNREGISTER for every
	 * netdev */
	if (ev == NETDEV_UNREGISTER && dev && dev == h1.seen && !h1.closing) {
		h1_tap_drop_locked();
		h1.gone = 1;
		pr_info("wl_sta: h1: %s unregistered by someone else; tap dropped\n", dev->name);
	}
	return NOTIFY_DONE;
}

static struct notifier_block h1_nb = {
	.notifier_call = h1_netdev_event,
};

static void h1_timer_fn(unsigned long data)
{
	(void)data;
	if (!READ_ONCE(h1.stopping))
		schedule_work(&h1.work);
}

/* wait for wl.ko's radiotap netdev, then attach the counting tap (under
 * rtnl, so the netdev cannot be unregistered while we look at it) */
static void h1_work_fn(struct work_struct *w)
{
	struct net_device *mon;
	int again = 0;

	(void)w;
	if (READ_ONCE(h1.stopping))
		return;
	rtnl_lock();
	if (h1.mon || h1.gone) {
		rtnl_unlock();
		return;
	}
	mon = READ_ONCE(*(struct net_device **)(h1.wl + WLB_WL_OFF_MONDEV));
	if (mon && mon->reg_state == NETREG_REGISTERED) {
		h1.seen = mon;
		if (mon->type != ARPHRD_IEEE80211_RADIOTAP ||
		    memcmp(mon->name, "radiotap", 8)) {
			pr_warn("wl_sta: h1: wl+108 is not a radiotap netdev (type %u); no tap\n",
				mon->type);
		} else {
			dev_hold(mon);
			h1_ptype.type = htons(ETH_P_ALL);
			h1_ptype.dev = mon;
			dev_add_pack(&h1_ptype);
			h1.mon = mon;
			pr_info("wl_sta: h1: tap on %s after %d polls\n", mon->name, h1.polls);
		}
	} else if (++h1.polls < H1_POLLS) {
		again = 1;
	} else {
		pr_warn("wl_sta: h1: no radiotap netdev after %d polls; no tap\n", h1.polls);
	}
	rtnl_unlock();
	if (again && !READ_ONCE(h1.stopping))
		mod_timer(&h1.timer, jiffies + H1_POLL_J);
}

static int h1_cfg_dup_mac(u8 *const *arr, const u8 *cfg)
{
	int i;

	for (i = 0; i < WLB_MAXBSSCFG; i++)
		if (arr[i] && arr[i] != cfg &&
		    !memcmp(arr[i] + WLB_CFG_OFF_ETHER, cfg + WLB_CFG_OFF_ETHER, 6))
			return 1;
	return 0;
}

/*
 * Under WL_LOCK, right after the alloc, the stock
 * wlc_scb_bsscfg_init for our cfg only (the SCB module's cubby init: an
 * osl_malloc of 8 * buckets, the size at cubby + 8, the two band tables at
 * cubby + 0/+4), so the stock RX path's SCB lookups on our cfg have a table.
 * Only this cubby: the AP init wlc_bsscfg_init_0 would set the AP byte, and the
 * other 21 cubby inits bring wlc-wide writes (the RRM enable among them).
 * Refused (nothing left: the caller frees the cfg) unless the offset is inside
 * the cfg, the cubby is empty before and complete after. NULL = done.
 */
static noinline const char *h1_scb_init_locked(u8 *cfg)
{
	u8 *st = *(u8 **)(h1.wlc + H1_WLC_OFF_SCBSTATE);
	u8 *info = *(u8 **)(h1.wlc + WLB_WLC_OFF_CFGINFO);
	u32 coff, size, i;
	int rc;

	if (!st || !info)
		return "no SCB module or bsscfg info";
	/*
	 * wlc_attach calls
	 * wlc_scb_attach(wlc), which stores the wlc at scbstate + 0 and the wlc's
	 * pub (*(wlc + 0)) at scbstate + 4; the stock init and deinit take the osh
	 * and the tunables from that pub (+20, +28). Not a comparison of + 4 with the
	 * wlc, which no live radio can match.
	 */
	if (*(u8 **)(st + 0) != h1.wlc || *(u8 **)(st + 4) != *(u8 **)h1.wlc)
		return "the SCB module is not this radio's";
	coff = *(u32 *)(st + H1_SCBST_OFF_CUBBY);
	size = *(u32 *)(info + WLB_CFGINFO_OFF_SIZE);
	/* no overflow in the bound */
	if (coff < WLB_CFG_SIZE_MIN || size < H1_SCB_CUBBY_SIZE || coff > size - H1_SCB_CUBBY_SIZE)
		return "the SCB cubby offset is out of range";
	for (i = 0; i < H1_SCB_CUBBY_SIZE; i++)
		if (cfg[coff + i])
			return "the new cfg's SCB cubby is not empty";
	rc = h1.scbinit(st, cfg);
	if (rc)
		return "wlc_scb_bsscfg_init failed";
	if (!cfg[coff + H1_SCB_OFF_NHASH] || !*(u32 *)(cfg + coff) || !*(u32 *)(cfg + coff + 4)) {
		h1.scbdeinit(st, cfg);	/* NULL-safe; frees a table it set */
		memset(cfg + coff, 0, H1_SCB_CUBBY_SIZE);
		return "wlc_scb_bsscfg_init left no table";
	}
	h1.scbst = st;
	h1.scb_nhash = cfg[coff + H1_SCB_OFF_NHASH];
	h1.scb_coff = coff;
	h1.scb_tbl = *(u32 *)(cfg + coff);
	h1.cfg_wlcif = *(u32 *)(cfg + WLB_CFG_OFF_WLCIF);
	memcpy(h1.cfg_mac, cfg + WLB_CFG_OFF_ETHER, 6);
	h1.scb_on = 1;
	return NULL;
}

/* pin the module that holds all the stock functions */
static struct module *h1_pin_wl(void)
{
	struct module *m;

	preempt_disable();
	m = __module_text_address((unsigned long)h1.setmon);
	if (!m || __module_text_address((unsigned long)h1.alloc) != m ||
	    __module_text_address((unsigned long)h1.free) != m ||
	    __module_text_address((unsigned long)h1.scbinit) != m ||
	    __module_text_address((unsigned long)h1.scbdeinit) != m ||
	    (h1b.want && (__module_text_address((unsigned long)h1b.stcfg) != m ||
			  __module_text_address((unsigned long)h1b.scbfind) != m ||
			  (h1b.foreign &&
			   __module_text_address((unsigned long)h1b.getamt) != m))) ||
	    !try_module_get(m))
		m = NULL;
	preempt_enable();
	return m;
}

/* the H1b helpers below run with WL_LOCK held (h1_lock) */
static int h1b_find_ent_locked(void)
{
	u8 *st = h1b.stamon;
	u8 *ent = *(u8 **)(st + WLB_ST_OFF_ENT);
	u32 i, n = *(u32 *)(st + WLB_ST_OFF_SIZE) / WLB_ST_ENT_SIZE;

	for (i = 0; i < n && i < WLB_ST_MAXENT; i++)
		if (!memcmp(ent + WLB_ST_ENT_SIZE * i + WLB_STE_OFF_EA, h1b.target, 6))
			return (int)i;
	return -1;
}

static void h1b_cmd_init(struct h1b_cmd *c, u32 cmd, const u8 *ea)
{
	BUILD_BUG_ON(sizeof(struct h1b_cmd) != 24);
	BUILD_BUG_ON(offsetof(struct h1b_cmd, ea) != 4 || offsetof(struct h1b_cmd, ver) != 10 ||
		     offsetof(struct h1b_cmd, len) != 12 || offsetof(struct h1b_cmd, chanspec) != 14 ||
		     offsetof(struct h1b_cmd, offtime) != 20);
	memset(c, 0, sizeof(*c));
	c->cmd = cmd;
	memcpy(c->ea, ea, 6);
	c->ver = 1;
	c->len = sizeof(*c);
}

/* the stamon object is as the walk saw it and still idle; the radio's
 * cfgs and keys do not carry the target */
static noinline const char *h1b_recheck_locked(u8 *const *arr)
{
	u8 *st = h1b.stamon;
	u8 *ent, *txbf;
	u32 i, n, nfree = 0, first = 0, lo;

	if (*(u8 **)(h1.wlc + WLB_WLC_OFF_STAMON) != st ||
	    *(u32 *)(h1.wlc + WLB_WLC_OFF_AMT_SHADOW) ||
	    *(u32 **)(h1.wlc + WLB_WLC_OFF_KEYS) != h1b.keys ||
	    *(u32 *)(h1b.pub + WLB_PUB_OFF_NKEYS) != h1b.nkeys)
		return "the radio changed between the walk and the lock";
	n = *(u32 *)(st + WLB_ST_OFF_SIZE) / WLB_ST_ENT_SIZE;
	/* pub + 246 must still be what the walk saw (0, or another
	 * user's 1); nothing listed and no timer either way */
	if (h1b.pub[WLB_PUB_OFF_STAMON] != (h1b.foreign ? 1 : 0) ||
	    *(u16 *)(st + WLB_ST_OFF_COUNT) ||
	    st[WLB_ST_OFF_FLAGS] || *(u16 *)(st + WLB_ST_OFF_HOME) ||
	    *(u32 *)(st + WLB_ST_OFF_DTIME) || !n || n > WLB_ST_MAXENT)
		return "sta_monitor is not idle any more";
	ent = *(u8 **)(st + WLB_ST_OFF_ENT);
	for (i = 0; i < n; i++) {
		u8 *e = ent + WLB_ST_ENT_SIZE * i;
		int sl = (s8)e[WLB_STE_OFF_SLOT];
		u32 j;

		if (e[0] | e[1] | e[2] | e[3] | e[4] | e[5] || (e[WLB_STE_OFF_FLAGS] & 1))
			return "sta_monitor is not idle any more";
		if (!h1b.foreign) {
			if (e[WLB_STE_OFF_SLOT] != 0xFF)
				return "sta_monitor is not idle any more";
			continue;
		}
		/* the other user's reservation: one key slot (value 1) per entry */
		if (sl < 0 || (u32)sl >= h1b.nkeys || h1b.keys[sl + WLB_KEYS_FIRST] != 1)
			return "sta_monitor's reserved slots are not as the walk saw them";
		for (j = 0; j < i; j++)
			if ((s8)ent[WLB_ST_ENT_SIZE * j + WLB_STE_OFF_SLOT] == sl)
				return "sta_monitor's reserved slots are not as the walk saw them";
	}
	/* the free slots, the first one's AMT index
	 * against the TXBF range, and every key object up to slot 191 */
	for (i = WLB_KEYS_FIRST; i < WLB_KEYS_N; i++) {
		u32 k = h1b.keys[i];

		if (k == 0 && i < h1b.nkeys + WLB_KEYS_FIRST) {
			nfree++;
			if (!first)
				first = i;
		}
		if (k <= 1)
			continue;
		/* only lowmem is followed, as in the walk */
		if (!wl_sta_probe_rd_ok((unsigned long)k + WLB_KEY_OFF_EA, 6))
			return "a key object is not lowmem";
		if (!memcmp((u8 *)(unsigned long)k + WLB_KEY_OFF_EA, h1b.target, 6))
			return "a key on this radio carries the target's address";
	}
	txbf = *(u8 **)(h1.wlc + WLB_WLC_OFF_TXBF);
	lo = txbf ? *(u16 *)(txbf + WLB_TXBF_OFF_AMT_LO) : WLB_TXBF_AMT_LO_DEF;
	if (h1b.foreign) {
		/*
		 * No key slot is taken. The stock ADD gives our ea the
		 * first entry without one (the function at 0x1f80ec), entry 0 of this empty
		 * table, and writes AMT index = its slot byte: below the TXBF
		 * range, and empty now (a valid write ORs
		 * the old attr in).
		 */
		int s0 = (s8)ent[WLB_STE_OFF_SLOT];
		u8 mac[6];
		u16 attr = 0xFFFF;

		/* also below the reserved AMT indexes 62/63 */
		if ((u32)s0 >= lo || s0 >= ARM_AMT_RESERVED_SLOT)
			return "the entry's AMT index is in the TXBF AMT range or reserved (62/63)";
		h1b.getamt(h1.wlc, s0, mac, &attr);
		if (attr)
			return "the entry's AMT index is not empty";
		h1b.first = (u32)s0 + WLB_KEYS_FIRST;
	} else {
		h1b.first = first;
		if (nfree < n + WLB_H1B_KEY_MARGIN || !first)
			return "too few free key slots";
		if (first - WLB_KEYS_FIRST >= lo)
			return "the first free key slot maps into the TXBF AMT range";
	}
	h1b.txbf_lo = lo;
	/* wlc_scbfind reads the cfg's SCB cubby: only for cfgs whose table exists */
	if (!*(u8 **)(h1.wlc + 292) || !*(u8 **)(h1.wlc + WLB_WLC_OFF_BAND))
		return "no SCB module or band";
	for (i = 0; i < WLB_MAXBSSCFG; i++) {
		u8 *cfg = arr[i];
		u32 coff = *(u32 *)(*(u8 **)(h1.wlc + 292) + 24);
		u32 band = *(u32 *)(*(u8 **)(h1.wlc + WLB_WLC_OFF_BAND) + 4);
		u8 *tbl;

		if (!cfg)
			continue;
		/* wlc_scb_attach 0x1f3214: a 16-byte cubby from
		 * wlc_bsscfg_cubby_reserve, i.e. inside 1096 .. cfg size */
		if (band > 1 || coff < WLB_CFG_SIZE_MIN || coff + 16 > *(u32 *)(*(u8 **)(h1.wlc +
		    WLB_WLC_OFF_CFGINFO) + WLB_CFGINFO_OFF_SIZE))
			return "the band unit or the SCB cubby offset is out of range";
		tbl = *(u8 **)(cfg + coff + 4 * band);
		if (!tbl)
			continue;	/* no SCB table: no station on this cfg */
		if (!wl_sta_probe_rd_ok((unsigned long)tbl, 4))
			return "a cfg's SCB table is not lowmem";
		if (h1b.scbfind(h1.wlc, cfg, h1b.target))
			return "the target is a station of this radio";
	}
	return NULL;
}

/* ADD (chanspec 0) and ENABLE, then check what the stock code did */
static noinline const char *h1b_add_locked(int *rcp)
{
	struct h1b_cmd c;
	u8 *st = h1b.stamon, *e;
	u32 i, last = h1b.nkeys + WLB_KEYS_FIRST - 1;
	int rc;

	memcpy(h1b.snap, h1b.keys, sizeof(h1b.snap));
	h1b_cmd_init(&c, 1, h1b.target);
	rc = h1b.stcfg(st, &c);
	*rcp = rc;
	if (rc)
		return "ADD failed";
	h1b.added = 1;
	h1b.on = 1;
	h1b.ent = h1b_find_ent_locked();
	if (h1b.ent < 0)
		return "ADD left no entry";
	e = *(u8 **)(st + WLB_ST_OFF_ENT) + WLB_ST_ENT_SIZE * h1b.ent;
	h1b.chspec = *(u16 *)(e + WLB_STE_OFF_CHSPEC);
	if (*(u16 *)(st + WLB_ST_OFF_COUNT) != 1 || *(u32 *)(e + WLB_STE_OFF_OFFTIME) ||
	    (e[WLB_STE_OFF_FLAGS] & 1) || !h1b.chspec || st[WLB_ST_OFF_FLAGS])
		return "the entry after ADD is not as expected";
	if (h1b.foreign) {
		u8 mac[6];
		u16 attr = 0;

		/* the enable is another user's; the stock ADD has
		 * written our A2 AMT entry already. No ENABLE, no slot of ours. */
		if (h1b.pub[WLB_PUB_OFF_STAMON] != 1)
			return "sta_monitor was disabled under us";
		if (*(u16 *)(st + WLB_ST_OFF_HOME))
			return "the radio is off channel";
		if (memcmp(h1b.keys, h1b.snap, sizeof(h1b.snap)))
			return "ADD changed the key table";
		h1b.slot = (s8)e[WLB_STE_OFF_SLOT];
		if (h1b.ent != 0 || h1b.slot != (int)(h1b.first - WLB_KEYS_FIRST) ||
		    (u32)h1b.slot >= h1b.txbf_lo)
			return "the entry's AMT index is not the checked one";
		h1b.getamt(h1.wlc, h1b.slot, mac, &attr);
		/* the index read empty before, so exactly 0x8004.
		 * That value is the stock ADD's (0x1f8b0c), executed
		 * off the router; any other read-back
		 * is a "refused after add", undone by the stock DEL at once. */
		if (memcmp(mac, h1b.target, 6) || attr != 0x8004)
			return "the AMT entry after ADD is not the target's";
		h1b.nent = (int)(*(u32 *)(st + WLB_ST_OFF_SIZE) / WLB_ST_ENT_SIZE);
		if (h1b.nent > WLB_ST_MAXENT)
			h1b.nent = WLB_ST_MAXENT;
		for (i = 0; (int)i < h1b.nent; i++)
			h1b.slots[i] = (s8)(*(u8 **)(st + WLB_ST_OFF_ENT))[WLB_ST_ENT_SIZE * i +
									 WLB_STE_OFF_SLOT];
		return NULL;
	}
	h1b_cmd_init(&c, 2, h1b.target);
	rc = h1b.stcfg(st, &c);
	*rcp = rc;
	h1b.enabled = h1b.pub[WLB_PUB_OFF_STAMON] == 1;
	if (rc || !h1b.enabled)
		return "ENABLE failed";
	if (st[WLB_ST_OFF_FLAGS] & 3 || *(u16 *)(st + WLB_ST_OFF_HOME))
		return "a sta_monitor timer is armed or the radio is off channel";
	for (i = 0; i < WLB_KEYS_N; i++) {
		if (h1b.keys[i] == h1b.snap[i])
			continue;
		if (h1b.snap[i] || h1b.keys[i] != 1 || i < WLB_KEYS_FIRST || i > last)
			return "ENABLE changed a key slot that was not free";
		h1b.rsv[i / 32] |= 1u << (i % 32);
		h1b.nrsv++;
	}
	h1b.slot = (s8)e[WLB_STE_OFF_SLOT];
	/* our AMT index is the one the lock-time check cleared */
	if (h1b.slot != (int)(h1b.first - WLB_KEYS_FIRST) || (u32)h1b.slot >= h1b.txbf_lo)
		return "the entry's AMT index is not the checked first free slot";
	if (h1b.slot < 0 || h1b.slot + WLB_KEYS_FIRST > (int)last ||
	    !(h1b.rsv[(h1b.slot + WLB_KEYS_FIRST) / 32] & 1u << ((h1b.slot + WLB_KEYS_FIRST) % 32)))
		return "the entry has no key slot of its own";
	return NULL;
}

/* entries other than ours that carry an ea (another sta_monitor user) */
static int h1b_others_locked(int ours)
{
	u8 *ent = *(u8 **)(h1b.stamon + WLB_ST_OFF_ENT);
	u32 i, n = *(u32 *)(h1b.stamon + WLB_ST_OFF_SIZE) / WLB_ST_ENT_SIZE;
	int k = 0;

	for (i = 0; i < n && i < WLB_ST_MAXENT; i++) {
		u8 *e = ent + WLB_ST_ENT_SIZE * i;

		if ((int)i != ours && (e[0] | e[1] | e[2] | e[3] | e[4] | e[5]))
			k++;
	}
	return k;
}

/*
 * DISABLE (only if the enable is ours, still on and nobody else's entry is
 * listed: hostapd drives sta_monitor from monitor_unassoc_station_state and
 * map-agent requests) and DEL our entry. *left = our reserved
 * slots still marked 1; *shared = another user's entry kept us from
 * disabling; *outside = our entry was deleted or gone before our DEL (a
 * radio down, wlc_reset or another user). In
 * shared mode: *moved = the other user's reservation is not as it was at our
 * ADD (an entry's slot byte changed, or its key slot no longer holds 1: a
 * DISABLE and ENABLE onto other slots, or a wlc_reset, during the hold).
 */
static noinline void h1b_undo_locked(int *dis, int *del, int *left, int *shared, int *outside,
				     int *moved)
{
	struct h1b_cmd c;
	int ent;
	u32 i;

	*dis = *del = *left = *shared = *outside = *moved = 0;
	if (*(u8 **)(h1.wlc + WLB_WLC_OFF_STAMON) != h1b.stamon)
		return;
	if (h1b.foreign && h1b.on && h1b.nent) {
		const u8 *e = *(u8 **)(h1b.stamon + WLB_ST_OFF_ENT);

		for (i = 0; (int)i < h1b.nent; i++) {
			int sl = h1b.slots[i];

			if ((s8)e[WLB_ST_ENT_SIZE * i + WLB_STE_OFF_SLOT] != sl || sl < 0 ||
			    (u32)sl >= h1b.nkeys || h1b.keys[sl + WLB_KEYS_FIRST] != 1)
				*moved = 1;
		}
	}
	ent = h1b_find_ent_locked();
	if (h1b.on && (ent < 0 ||
		       (*(u8 **)(h1b.stamon + WLB_ST_OFF_ENT))[WLB_ST_ENT_SIZE * ent + WLB_STE_OFF_FLAGS] & 1))
		*outside = 1;
	if (h1b.enabled && h1b.pub[WLB_PUB_OFF_STAMON]) {
		if (h1b_others_locked(ent)) {
			*shared = 1;
		} else {
			h1b_cmd_init(&c, 3, h1b.target);
			h1b.stcfg(h1b.stamon, &c);
			*dis = 1;
		}
	}
	h1b.enabled = 0;
	if (h1b.on && h1b_find_ent_locked() >= 0) {
		h1b_cmd_init(&c, 0, h1b.target);
		h1b.stcfg(h1b.stamon, &c);
		*del = 1;
	}
	h1b.on = 0;
	for (i = 0; i < WLB_KEYS_N; i++)
		if ((h1b.rsv[i / 32] & 1u << (i % 32)) && h1b.keys[i] == 1)
			(*left)++;
}

static noinline void wl_sta_arm_h1_attach(void)
{
	struct wlb_found *f;
	struct net_device *dev;
	unsigned long wl_ioctl_addr = kallsyms_lookup_name("wl_ioctl");
	unsigned long dslcpe_ioctl_addr = kallsyms_lookup_name("wl_dslcpe_ioctl");
	u8 *const *arr;
	u8 *pub, *ctx, *cfg = NULL;
	int rc, why, match, brc = 0, bdis = 0, bdel = 0, bleft = 0, bshared = 0, boutside = 0, bmoved = 0;
	const char *bad = NULL, *bbad = NULL, *cbad = NULL;

	f = kzalloc(sizeof(*f), GFP_KERNEL);
	if (!f) {
		pr_warn("wl_sta: h1: no memory\n");
		return;
	}
	dev = dev_get_by_name(&init_net, wlsta_ifname);
	if (!dev) {
		pr_warn("wl_sta: h1: no netdev %s\n", wlsta_ifname);
		kfree(f);
		return;
	}
	rc = wlb_find(wl_sta_probe_rd, NULL, (u32)(unsigned long)dev,
		      (u32)(unsigned long)(dev->netdev_ops ? dev->netdev_ops->ndo_do_ioctl : NULL),
		      (u32)wl_ioctl_addr, (u32)dslcpe_ioctl_addr, dev->dev_addr, f);
	dev_put(dev);
	why = wlb_h1_check(f);
	if (why) {
		pr_warn("wl_sta: h1 %s: refused (%d: %s; walk %d, faults 0x%x)\n",
			wlsta_ifname, why, wlb_h1_name(why), rc, f->pre.faults);
		kfree(f);
		return;
	}
	if (h1b.want) {
		int kr = wlb_h1b_scan(wl_sta_probe_rd, NULL, f, h1b.target);

		why = wlb_h1b_check(f, h1b.target, kr);
		if (why) {
			pr_warn("wl_sta: h1b %s: refused (%d: %s; faults 0x%x); H1a not attached either\n",
				wlsta_ifname, why, wlb_h1b_name(why), f->pb.faults);
			kfree(f);
			return;
		}
		if (wlsta_h1b_shared && !f->sh.h1b) {
			pr_warn("wl_sta: h1b %s: refused (h1b_shared=1, but sta_monitor is not another user's empty enabled table; faults 0x%x); H1a not attached either\n",
				wlsta_ifname, f->pb.faults);
			kfree(f);
			return;
		}
		h1b.stcfg = (h1b_stcfg_fn)kallsyms_lookup_name("wlc_stamon_sta_config");
		h1b.scbfind = (h1b_scbfind_fn)kallsyms_lookup_name("wlc_scbfind");
		h1b.foreign = f->sh.h1b;	/* ADD/DEL only */
		h1b.getamt = (h1b_getamt_fn)kallsyms_lookup_name("wlc_get_addrmatch");
		if (!h1b.stcfg || !h1b.scbfind || (h1b.foreign && !h1b.getamt)) {
			pr_warn("wl_sta: h1b %s: refused (wlc_stamon_sta_config, wlc_scbfind or wlc_get_addrmatch unresolved)\n",
				wlsta_ifname);
			kfree(f);
			return;
		}
		h1b.stamon = (u8 *)(unsigned long)f->pb.stamon;
		h1b.keys = (u32 *)(unsigned long)f->pb.keys;
		h1b.nkeys = f->pb.nkeys;
		h1b.pub = (u8 *)(unsigned long)f->pub;
	}
	h1.alloc = (h1_alloc_fn)kallsyms_lookup_name("wlc_bsscfg_alloc");
	h1.free = (h1_free_fn)kallsyms_lookup_name("wlc_bsscfg_free");
	h1.setmon = (h1_setmon_fn)kallsyms_lookup_name("wl_set_monitor");
	h1.scbinit = (h1_scbinit_fn)kallsyms_lookup_name("wlc_scb_bsscfg_init");
	h1.scbdeinit = (h1_scbinit_fn)kallsyms_lookup_name("wlc_scb_bsscfg_deinit");
	h1.scb_on = 0;
	if (!h1.alloc || !h1.free || !h1.setmon || !h1.scbinit || !h1.scbdeinit) {
		pr_warn("wl_sta: h1 %s: refused (wlc_bsscfg_alloc, wlc_bsscfg_free, wl_set_monitor or wlc_scb_bsscfg_init/deinit unresolved)\n",
			wlsta_ifname);
		kfree(f);
		return;
	}
	h1.wlmod = h1_pin_wl();
	if (!h1.wlmod) {
		pr_warn("wl_sta: h1 %s: refused (wl.ko could not be pinned)\n", wlsta_ifname);
		kfree(f);
		return;
	}
	h1.wl = (u8 *)(unsigned long)f->wl;
	h1.wlc = (u8 *)(unsigned long)f->wlc;
	h1.idx = f->free_idx;
	h1.dispatch = f->dispatch;
	pub = (u8 *)(unsigned long)f->pub;
	ctx = (u8 *)(unsigned long)f->pre.monctx;
	h1.pub = pub;
	h1.st_was = f->pre.stamon;	/* 0, or 1 = another user's enable (wlb_h1_check) */

	h1_lock();
	/* what the walk read may have changed: read it again under the lock */
	arr = *(u8 *const **)(h1.wlc + WLB_WLC_OFF_BSSCFG);
	if ((u32)(unsigned long)arr != f->cfgarr || arr[h1.idx] ||
	    *(u32 *)(h1.wlc + WLB_WLC_OFF_MONITOR) ||
	    *(h1.wlc + WLB_WLC_OFF_MON_ON) ||
	    *(u8 **)(h1.wlc + WLB_WLC_OFF_MONCTX) != ctx ||
	    *(u32 *)(ctx + WLB_MONCTX_OFF_LEVEL) ||
	    /* unchanged since the walk; a 1 is not ours and stays */
	    pub[WLB_PUB_OFF_STAMON] != h1.st_was ||
	    *(void **)(h1.wl + WLB_WL_OFF_MONDEV) ||
	    /* still up, as the stock iovar gate wants */
	    !pub[WLB_PUB_OFF_UP] || !arr[0] || !arr[0][WLB_CFG_OFF_UP] ||
	    pub[WLB_PUB_OFF_ANYUP] != 1) {
		h1_unlock();
		module_put(h1.wlmod);
		h1.wlmod = NULL;
		pr_warn("wl_sta: h1 %s: refused (the radio changed between the walk and the lock)\n",
			wlsta_ifname);
		kfree(f);
		return;
	}
	if (h1b.want) {
		bad = h1b_recheck_locked(arr);
		if (bad) {
			h1_unlock();
			module_put(h1.wlmod);
			h1.wlmod = NULL;
			pr_warn("wl_sta: h1b %s: refused (%s); H1a not attached either\n",
				wlsta_ifname, bad);
			kfree(f);
			return;
		}
	}
	cfg = h1.alloc(h1.wlc, h1.idx, H1_ALLOC_FLAGS, NULL, 0);
	if (!cfg)
		bad = "wlc_bsscfg_alloc failed";
	else if (arr[h1.idx] != cfg || *(u8 **)cfg != h1.wlc ||
		 cfg[WLB_CFG_OFF_IDX] != h1.idx || cfg[WLB_CFG_OFF_AP] ||
		 !*(u32 *)(cfg + WLB_CFG_OFF_WLCIF))
		bad = "the new cfg is not a station cfg in its slot";
	else if (h1_cfg_dup_mac(arr, cfg))
		bad = "the new cfg's MAC is another cfg's";
	else
		bad = h1_scb_init_locked(cfg);
	if (bad) {
		int in_slot = cfg && arr[h1.idx] == cfg;

		if (in_slot)
			h1.free(h1.wlc, cfg);
		h1_unlock();
		module_put(h1.wlmod);
		h1.wlmod = NULL;
		/* the alloc ran (IF events, wlc counters): not "nothing changed" */
		pr_warn("wl_sta: h1 %s: refused after alloc (%s)%s\n", wlsta_ifname, bad,
			cfg && !in_slot ? "; NOT freed: not in its slot" : "; cfg freed");
		kfree(f);
		return;
	}
	match = !memcmp(cfg + WLB_CFG_OFF_ETHER, f->pre.next_mac, 6);
	h1.amsdu_was = *(u32 *)(h1.wlc + H1_WLC_OFF_MON_AMSDU) != 0;
	/* _wlc_ioctl case 108's u32 store only (0x18f380): no
	 * wlc_monitor_promisc_enable, no wlc_mac_promisc, and not the
	 * wlc + 0x202 byte that wlc_mac_bcn_promisc reads */
	WRITE_ONCE(*(u32 *)(h1.wlc + WLB_WLC_OFF_MONITOR), 3);
	h1.setmon(h1.wl, 3);
	h1.cfg = cfg;
	h1.on = 1;
	if (h1b.want) {
		bbad = h1b_add_locked(&brc);
		if (bbad)
			h1b_undo_locked(&bdis, &bdel, &bleft, &bshared, &boutside, &bmoved);
		else
			WRITE_ONCE(h1b.tap, 1);
	}
	/* H1c only on a clean H1b (its tap and its hold of the target) */
	if (h1c.want && h1b.want && !bbad)
		cbad = h1c_start_locked(cfg);
	h1_unlock();
	pr_info("wl_sta: h1 %s: attached cfg[%d] (flags 0x%x, ap 0, own wlcif, la=%u, mac_as_predicted=%d); monitor=3 by field, maccontrol not written; WL_LOCK=%s; sta_monitor %s; scb cubby %u buckets\n",
		wlsta_ifname, h1.idx, H1_ALLOC_FLAGS, (cfg[WLB_CFG_OFF_ETHER] >> 1) & 1,
		match, h1.dispatch ? "spinlock" : "semaphore",
		h1.st_was ? "on (another user's, left as found)" : "off", h1.scb_nhash);
	if (h1b.want && bbad)
		pr_warn("wl_sta: h1b %s: refused after add (%s, rc %d); undone: disable=%d del=%d reserved_left=%d shared=%d outside=%d\n",
			wlsta_ifname, bbad, brc, bdis, bdel, bleft, bshared, boutside);
	else if (h1b.want && h1b.foreign)
		pr_info("wl_sta: h1b %s: stamon on (shared: another user's enable kept, no ENABLE of ours; entry %d, AMT slot %d, no key slot taken, chanspec 0x%04x, offchan time 0, timers off, AMT read back); maccontrol not written\n",
			wlsta_ifname, h1b.ent, h1b.slot, h1b.chspec);
	else if (h1b.want)
		pr_info("wl_sta: h1b %s: stamon on (entry %d, AMT slot %d, %d key slots reserved, %u free before, chanspec 0x%04x, offchan time 0, timers off); maccontrol not written\n",
			wlsta_ifname, h1b.ent, h1b.slot, h1b.nrsv, f->pb.key_free, h1b.chspec);
	kfree(f);
	h1.notifier = register_netdevice_notifier(&h1_nb) == 0;
	if (!h1.notifier)
		pr_warn("wl_sta: h1: no netdev notifier; an outside monitor delete would wait for rmmod\n");
	h1.polls = 0;
	mod_timer(&h1.timer, jiffies + H1_POLL_J);
	if (h1c.want && cbad)
		pr_warn("wl_sta: h1c %s: refused (%s); H1a and H1b stay attached\n", wlsta_ifname, cbad);
	else if (h1c.want && h1b.want && bbad)
		pr_warn("wl_sta: h1c %s: not started (H1b refused)\n", wlsta_ifname);
	else if (READ_ONCE(h1c.on)) {
		pr_info("wl_sta: h1c %s: on (%d probes before the A1 entry, %d after it, one a second, from cfg[%d]); maccontrol not written\n",
			wlsta_ifname, h1c.n_ctl, h1c.n_post, h1.idx);
		mod_timer(&h1c.timer, jiffies + HZ);
	}
	/* H2 only on a clean H1b in shared mode */
	if (h2.want && h1b.want && !bbad && h1b.foreign)
		wl_sta_arm_h2_attach();
	else if (h2.want)
		pr_warn("wl_sta: h2 %s: not started (H1b %s)\n", wlsta_ifname,
			bbad ? "refused" : "not in shared mode");
}

/* H1b's undo, before H1a's: DISABLE + DEL under WL_LOCK, then wait for
 * the stock watchdog (1 s ticks, three of them) to clear the deleted entry */
#define H1B_WAIT_MS		100
#define H1B_WAITS		60	/* 6 s */

static void wl_sta_arm_h1b_detach(void)
{
	int dis = 0, del = 0, left = 0, shared = 0, outside = 0, waits = 0, slept = 0;
	int ent = -1, count = -1, gone = 0, moved = 0;

	WRITE_ONCE(h1b.tap, 0);
	h1_lock();
	h1b_undo_locked(&dis, &del, &left, &shared, &outside, &moved);
	h1_unlock();
	if (h1b.added) {
		for (;;) {
			h1_lock();
			gone = *(u8 **)(h1.wlc + WLB_WLC_OFF_STAMON) != h1b.stamon;
			if (!gone) {
				ent = h1b_find_ent_locked();
				count = *(u16 *)(h1b.stamon + WLB_ST_OFF_COUNT);
			}
			h1_unlock();
			/* with another user's entry listed the count never reaches 0 */
			if (gone || (ent < 0 && (count == 0 || shared || h1b.foreign)) ||
			    waits++ >= H1B_WAITS)
				break;
			msleep(H1B_WAIT_MS);
			slept++;
		}
	}
	/* mode=shared is the ADD/DEL-only path; its clean line reads
	 * disable=0 del=1 reserved_left=0 stamon=1 shared=0 outside=0 */
	pr_info("wl_sta: h1b: detached (disable=%d del=%d reserved_left=%d stamon=%u shared=%d outside=%d entry %s after %d ms) tap target=%d beacons=%d data=%d other=%d mode=%s hold=%s\n",
		dis, del, left, h1b.pub[WLB_PUB_OFF_STAMON], shared, outside,
		!h1b.added ? "never added" : gone ? "OBJECT GONE" :
		ent < 0 && (count == 0 || shared || h1b.foreign) ? "cleared by the watchdog" : "STILL LISTED",
		slept * H1B_WAIT_MS,
		atomic_read(&h1b.rx_tgt), atomic_read(&h1b.rx_tgt_bcn),
		atomic_read(&h1b.rx_tgt_data), atomic_read(&h1b.rx_other),
		h1b.foreign ? "shared" : "own",
		/* shared mode only; own mode has reserved_left */
		!h1b.foreign ? "n/a" : moved ? "moved" : "intact");
}

static void wl_sta_arm_h1_detach(void)
{
	u8 *const *arr;
	struct net_device *cur;
	int restored = 0, freed = 0, scbfreed = 0, deleted = 0, waits = 0, gone, seen;
	unsigned int stn, amsdu;

	WRITE_ONCE(h1.stopping, 1);
	if (h2.want)
		wl_sta_arm_h2_quiesce();	/* no hold check, no join */
	del_timer_sync(&h1.timer);
	cancel_work_sync(&h1.work);
	del_timer_sync(&h1.timer);
	rtnl_lock();
	h1_tap_drop_locked();
	seen = h1.seen != NULL;
	rtnl_unlock();
	if (!h1.on)
		return;
	if (h2.want)
		wl_sta_arm_h2_detach();		/* the leave + free, before H1b's DEL */
	if (h1c.want)
		wl_sta_arm_h1c_detach();	/* before H1b's DEL */
	if (h1b.want)
		wl_sta_arm_h1b_detach();
	/* a radiotap add this run queued but never saw would register after our
	 * undo: wait for it, up to 10 s (wl + 60 also counts wl
	 * timers, so it says nothing here) */
	while (!seen && !READ_ONCE(*(struct net_device **)(h1.wl + WLB_WL_OFF_MONDEV)) &&
	       waits++ < H1_WAITS)
		msleep(H1_WAIT_MS);
	/* the delete decision with rtnl and then WL_LOCK held, the stock order,
	 * so nothing registers or unregisters it in between */
	rtnl_lock();
	h1_lock();
	if (*(u32 *)(h1.wlc + WLB_WLC_OFF_MONITOR) == 3) {
		WRITE_ONCE(*(u32 *)(h1.wlc + WLB_WLC_OFF_MONITOR), 0);
		restored = 1;
	}
	gone = h1.gone;
	cur = *(struct net_device **)(h1.wl + WLB_WL_OFF_MONDEV);
	if (restored && cur && !gone && (!h1.seen || cur == h1.seen) &&
	    cur->reg_state == NETREG_REGISTERED) {
		h1.setmon(h1.wl, 0);
		deleted = 1;
	}
	h1_unlock();
	h1.closing = 1;
	rtnl_unlock();
	if (h1.notifier)
		unregister_netdevice_notifier(&h1_nb);
	/* the cfg under WL_LOCK alone: its free flushes the wlc event queue */
	h1_lock();
	arr = *(u8 *const **)(h1.wlc + WLB_WLC_OFF_BSSCFG);
	/* the cfg in our slot must still be the one we made
	 * (a reallocated stock cfg at the same address would have another MAC,
	 * wlc_if or table) and still a station cfg (L1: the stock free of an AP
	 * cfg runs the cubby deinits itself) */
	if (arr && arr[h1.idx] == h1.cfg && *(u8 **)h1.cfg == h1.wlc &&
	    !h1.cfg[WLB_CFG_OFF_AP] &&
	    !memcmp(h1.cfg + WLB_CFG_OFF_ETHER, h1.cfg_mac, 6) &&
	    *(u32 *)(h1.cfg + WLB_CFG_OFF_WLCIF) == h1.cfg_wlcif &&
	    (!h1.scb_on || *(u32 *)(h1.cfg + h1.scb_coff) == h1.scb_tbl)) {
		/* the SCB cubby's stock deinit first (it clears any SCB
		 * the stock code put on our cfg and frees the table), then the free */
		if (h1.scb_on && *(u8 **)(h1.wlc + H1_WLC_OFF_SCBSTATE) == h1.scbst) {
			h1.scbdeinit(h1.scbst, h1.cfg);
			/* the deinit frees the table but leaves the
			 * pointers; nothing may find them again */
			memset(h1.cfg + h1.scb_coff, 0, H1_SCB_CUBBY_SIZE);
			scbfreed = 1;
		}
		h1.free(h1.wlc, h1.cfg);
		freed = 1;
	}
	h1.scb_on = 0;
	stn = h1.pub[WLB_PUB_OFF_STAMON];	/* never written by H1a */
	amsdu = *(u32 *)(h1.wlc + H1_WLC_OFF_MON_AMSDU) != 0;
	h1_unlock();
	h1.on = 0;
	module_put(h1.wlmod);
	h1.wlmod = NULL;
	pr_info("wl_sta: h1: detached (monitor field %s, cfg[%d] %s, radiotap %s) tap rx=%d mgmt=%d ctl=%d data=%d bad=%d sta_monitor=%u (was %u) amsdu_pending=%u (was %u) scb=%s\n",
		restored ? "restored to 0" : "NOT ours any more, left as found",
		h1.idx, freed ? "freed" : "NOT freed (no longer ours)",
		deleted ? "delete queued" : gone ? "already deleted" : cur ? "NOT ours, left" :
		waits > H1_WAITS ? "add NEVER SEEN (queued or failed)" : "none",
		atomic_read(&h1.rx), atomic_read(&h1.rx_mgmt), atomic_read(&h1.rx_ctl),
		atomic_read(&h1.rx_data), atomic_read(&h1.rx_bad), stn, h1.st_was,
		amsdu, h1.amsdu_was, scbfreed ? "freed" : "NOT freed");
}

static int __init wl_sta_init(void)
{
	size_t i, got = 0, miss_present = 0;
	int self_check_ok = 1;

	pr_info("wl_sta: init (arm=%d sim=%d)\n", arm, sim);

	if (arm && sim) {
		pr_err("wl_sta: arm=1 and sim>=1 are mutually exclusive; refusing to load.\n");
		return -EINVAL;
	}
	if (sim < 0 || sim > 2) {
		pr_err("wl_sta: sim must be 0, 1 or 2; refusing to load.\n");
		return -EINVAL;
	}
	switch (wlsta_tx_rate) {
	case 0: case 2: case 4: case 11: case 22: case 12: case 18: case 24:
	case 36: case 48: case 72: case 96: case 108:
		break;
	default:
		pr_err("wl_sta: tx_rate must be 0 or a legacy rate in 500 kbit/s units (2 4 11 22 12 18 24 36 48 72 96 108); refusing to load.\n");
		return -EINVAL;
	}
	if (wlsta_tx_rate && (!arm || sim)) {
		pr_err("wl_sta: tx_rate needs arm=1 without sim; refusing to load.\n");
		return -EINVAL;
	}
	if (wlsta_probe < 0 || wlsta_probe > 1 || (wlsta_probe && (!arm || sim))) {
		pr_err("wl_sta: probe must be 0 or 1, and probe=1 needs arm=1 without sim; refusing to load.\n");
		return -EINVAL;
	}
	if (wlsta_h1 < 0 || wlsta_h1 > 1 || (wlsta_h1 && (!arm || sim || wlsta_probe))) {
		pr_err("wl_sta: h1 must be 0 or 1, and h1=1 needs arm=1 without sim or probe; refusing to load.\n");
		return -EINVAL;
	}
	if (wlsta_h1b < 0 || wlsta_h1b > 1 || (wlsta_h1b && !wlsta_h1)) {
		pr_err("wl_sta: h1b must be 0 or 1, and h1b=1 needs h1=1; refusing to load.\n");
		return -EINVAL;
	}
	if (wlsta_h1b_shared < 0 || wlsta_h1b_shared > 1 || (wlsta_h1b_shared && !wlsta_h1b)) {
		pr_err("wl_sta: h1b_shared must be 0 or 1, and h1b_shared=1 needs h1b=1; refusing to load.\n");
		return -EINVAL;
	}
	if (wlsta_h1b) {
		if (wlb_parse_mac(wlsta_target, h1b.target)) {
			pr_err("wl_sta: h1b=1 needs target=aa:bb:cc:dd:ee:ff; refusing to load.\n");
			return -EINVAL;
		}
		h1b.want = 1;
	}
	if (wlsta_h1c < 0 || wlsta_h1c > 1 || (wlsta_h1c && !wlsta_h1b) ||
	    (wlsta_h1c && (wlsta_h1c_probes < 1 || wlsta_h1c_probes > 60 ||
			   wlsta_h1c_ctl < 0 || wlsta_h1c_ctl > 10))) {
		pr_err("wl_sta: h1c must be 0 or 1 and needs h1b=1; h1c_probes 1..60, h1c_ctl 0..10; refusing to load.\n");
		return -EINVAL;
	}
	if (wlsta_h2 < 0 || wlsta_h2 > 1 ||
	    (wlsta_h2 && (!wlsta_h1b || !wlsta_h1b_shared || wlsta_h1c))) {
		pr_err("wl_sta: h2 must be 0 or 1, and h2=1 needs h1b=1 h1b_shared=1 and target=, without h1c; refusing to load.\n");
		return -EINVAL;
	}
	if (wlsta_h2) {
		setup_timer(&h2.timer, h2_timer_fn, 0);
		INIT_WORK(&h2.work, h2_work_fn);
		h2.want = 1;
	}
	if (wlsta_h1c) {
		size_t n = 0;

		while (wlsta_ssid && n <= 32 && wlsta_ssid[n])
			n++;
		if (n < 1 || n > 32) {
			pr_err("wl_sta: h1c=1 needs ssid= of 1..32 bytes; refusing to load.\n");
			return -EINVAL;
		}
		memcpy(h1c.ssid, wlsta_ssid, n);
		h1c.ssid_len = (u8)n;
		h1c.n_ctl = wlsta_h1c_ctl;
		h1c.n_post = wlsta_h1c_probes;
		spin_lock_init(&h1c.lock);
		setup_timer(&h1c.timer, h1c_timer_fn, 0);
		INIT_WORK(&h1c.work, h1c_work_fn);
		h1c.want = 1;
	}
#ifdef WLSTA_BLOG
	if (wlsta_blog_phy != BLOG_EXTRA1PHY && wlsta_blog_phy != BLOG_WLANPHY) {
		pr_err("wl_sta: blog_phy must be %d or %d; refusing to load.\n",
		       BLOG_EXTRA1PHY, BLOG_WLANPHY);
		return -EINVAL;
	}
	blog_ok = wlsta_blog_layout_check() == 0;
	if (!blog_ok)
		pr_warn("wl_sta: Blog_t layout differs from the stock kernel (size %zu); wlsta0 Blog hooks off\n",
			sizeof(struct blog_t));
#endif

	for (i = 0; i < ARRAY_SIZE(wl_primitives); i++) {
		resolved[i] = kallsyms_lookup_name(wl_primitives[i]);
		if (resolved[i]) {
			got++;
		} else {
			pr_warn("wl_sta:   MISSING borrowed %-30s (wl.ko not loaded?)\n",
				wl_primitives[i]);
			self_check_ok = 0;
		}
	}
	for (i = 0; i < ARRAY_SIZE(wl_missing); i++) {
		if (kallsyms_lookup_name(wl_missing[i])) {
			pr_warn("wl_sta:   UNEXPECTED client sym present: %s\n",
				wl_missing[i]);
			miss_present++;
			self_check_ok = 0;
		}
	}

	pr_info("wl_sta: resolved %zu/%zu borrowed primitives; %zu/%zu client-FSM pieces correctly ABSENT\n",
		got, ARRAY_SIZE(wl_primitives),
		ARRAY_SIZE(wl_missing) - miss_present, ARRAY_SIZE(wl_missing));

	/* with tx_rate, data frames need these three; refuse the load
	 * rather than lose every data frame while EAPOL still works */
	if (wlsta_tx_rate && arm && (!resolved_addr("wlc_d11hdrs") ||
				     !resolved_addr("osl_pktsetprio") ||
				     !resolved_addr("wlc_send80211_prepped"))) {
		pr_err("wl_sta: tx_rate needs wlc_d11hdrs, osl_pktsetprio and wlc_send80211_prepped; refusing to load.\n");
		return -ENOENT;
	}
	if (!self_check_ok)
		pr_warn("wl_sta: self-check INCOMPLETE (is the stock wl.ko loaded?)\n");
	else
		pr_info("wl_sta: self-check OK\n");

	if (sim == 1) {
		/*
		 * Radio-free sim self-check: drive the MLME core against the
		 * in-module fake AP. Never calls wl.ko text, never touches the
		 * radio. The resolve result above is informational only here.
		 */
		int rc = wl_sta_sim_run();

		if (rc) {
			pr_warn("wl_sta: sim self-check FAILED (%d); unloading.\n", rc);
			return rc;
		}
		pr_info("wl_sta: sim=1, in-kernel fake-AP join + loopback PASS; staying inert. rmmod to unload.\n");
		return 0;	/* stays resident, inert, clean rmmod */
	}

	if (sim == 2) {
		/*
		 * Full sim: register wlsta0 + /dev/wl_sta_event so a real
		 * wpa_supplicant drives the WPA2-PSK 4-way against the fake AP.
		 * Still never calls wl.ko text and never touches the radio.
		 */
		int rc = wl_sta_sim2_start();

		if (rc) {
			pr_warn("wl_sta: sim=2 bring-up FAILED (%d); unloading.\n", rc);
			return rc;
		}
		return 0;	/* stays resident; wlsta0 live; rmmod to unload */
	}

	if (!arm) {
		pr_info("wl_sta: arm=0, staying inert (no netdev, no wl.ko call, no hardware). rmmod to unload.\n");
		return 0;	/* stays resident, inert, clean rmmod */
	}

	if (wlsta_probe) {
		/* step H0b: read-only; nothing wired, nothing bound */
		wl_sta_arm_probe();
		pr_info("wl_sta: arm=1 probe=1 done; staying inert. rmmod to unload.\n");
		return 0;
	}

	if (wlsta_h1) {
		/* step H1a: undone at rmmod */
		setup_timer(&h1.timer, h1_timer_fn, 0);
		INIT_WORK(&h1.work, h1_work_fn);
		wl_sta_arm_h1_attach();
		pr_info("wl_sta: arm=1 h1=1 %s. rmmod to undo and unload.\n",
			h1.on ? "attached" : "not attached; staying inert");
		return 0;
	}

	/*
	 * arm=1: wire the ops and the MLME, but DECLINE to start without a bound
	 * radio. The stages (h1=, h1b=, h2=) bind one and
	 * start the MLME; arm=1 without them only checks that the
	 * wiring resolves.
	 */
	wl_sta_mlme_init(&mlme, &glue_ops, NULL, (const u8[6]){0,0,0,0,0,0});
	/*
	 * Wire the key + downlink-RX ops onto the resolved wl.ko primitives, but
	 * with NULL wlc/cfg/scb: there is no bound BCM4360 on this host, so the
	 * ops are link-checked yet cannot be driven. The H2 bind
	 * (wl_sta_arm_bind)
	 * passes the live wlc/sta_cfg/ap_scb here, then
	 * wl_arm_ap_scb_set_assoc(&arm_prims) before the first downlink frame.
	 */
	if (arm_prims_wire(NULL, NULL, NULL))
		pr_warn("wl_sta: arm=1: an SCB primitive did not resolve; wiring incomplete.\n");
	else
		pr_info("wl_sta: arm=1: SCB state + downlink-RX ops wired (module-owned keys; inert: no device).\n");
	/* reference the arm=1 entry points so they are retained and type-checked
	 * even though nothing drives them here */
	if (0) {
		u8 scratch[4];
		u32 n = 0;

		wl_arm_ap_scb_set_assoc(&arm_prims);
		(void)op_rx_data(scratch, 0, WL_ARM_RXS_UNKNOWN, scratch, 0, &n);
		/* the downlink into NAPI/Blog and the arm wlsta0 */
		if (wl_sta_arm_netdev_start(mlme.self) == 0) {
			(void)wl_sta_arm_tap_rx(scratch, 0, WL_ARM_RXS_UNKNOWN);
			/* the monitor-netdev RX tap */
			(void)wl_sta_arm_monitor_rx(scratch, 0);
			/* robust management */
			wl_sta_arm_pmf_join(mlme.self, 1);
			(void)wl_sta_arm_pmf_ptk(scratch, 0);
			(void)wl_sta_arm_gtk(1, scratch, 0, NULL);
			(void)wl_sta_arm_pmf_igtk(4, scratch, 0, NULL);
			/* A1/RA AMT entry + perimeter lock */
			arm_wl = NULL;		/* the live bind sets the wl handle */
			(void)wl_sta_arm_amt_a1_add(mlme.self);
			wl_sta_arm_amt_a1_del();
			wl_sta_arm_mgmt_flush();
			(void)wl_sta_arm_action_tx(scratch, scratch, 0);
			(void)wl_sta_arm_leave(3);
			wl_sta_arm_monitor_attach(G->dev);
			wl_sta_arm_monitor_detach();
			wl_sta_arm_netdev_stop();
		}
	}
	pr_warn("wl_sta: arm=1 requested but no BCM4360 bind path on this host; MLME wired, not started.\n");
	return 0;
}

static void __exit wl_sta_exit(void)
{
	if (sim == 2)
		wl_sta_sim2_stop();
	else if (arm && wlsta_h1)
		wl_sta_arm_h1_detach();
	else if (arm)
		wl_sta_arm_unbind();		/* no-op: arm=1 never bound */
	pr_info("wl_sta: exit\n");
}

module_init(wl_sta_init);
module_exit(wl_sta_exit);
