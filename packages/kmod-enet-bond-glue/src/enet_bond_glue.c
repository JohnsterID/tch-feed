// SPDX-License-Identifier: GPL-2.0-only
/*
 * enet_bond_glue v2.6.1 (v2.2 first ran on a DJA0231 on 10 Oct 2026; v2.3 adds
 * distribution tracking for 802.3ad/LACP and link loss, 11 Oct 2026; v2.4 re-checks bonding.ko
 * at every join, so a reloaded bonding module is tracked again, 11 Oct 2026; v2.5 also accepts
 * the patched bonding.ko of kmod-bonding-bcm, 1 Nov 2026; v2.6 flushes a bond's flow cache flows after each
 * change of its SF2 map, 18 Nov 2026; v2.6.1 also accepts the bonding.ko with kmod-bonding-bcm's patches 0002
 * and 0003 (802.3ad independent control), 20 Nov 2026: no other change).
 *
 * Repeats iopsys 5.02L.07p1 enet/impl7 enet_update_bond_config() (compiled out of the
 * stock MR21.1/20.3.c bcm_enet.ko a32522fc...) from outside the driver, so that a bonding.ko
 * built with CONFIG_BCM_KERNEL_BONDING can drive the SF2 trunk and, optionally, the Runner
 * bond port.
 *
 * Offsets were read from the stock module's machine code (its disassembly, "Step 2" and the
 * v2 review). They are valid ONLY for the bcm_enet.ko builds sha256
 * a32522fc... (MR21.1) and 25956f1f... (MR22.1, the same code rebuilt); the lag init script checks
 * that hash before insmod and the init gates below refuse anything that does not look like it.
 *
 * Scope: LAN ports on the SF2 (p.parent_sw == sf2_sw) only. No LAN/WAN bonds, no runner-root
 * ports (they stay pure software slaves), at most 2 groups (the SF2 has two trunk groups).
 *
 * Parameters:
 *   runner_bond=0  SF2 group map only (port_sf2_sw_config_trunk); no rdpa bond object and no
 *                  blog_chnl_rx grouping (Runner still sees two ports, so grouping would only
 *                  push the second member's flows off the hardware path).
 *   runner_bond=1  sw op config_trunk (SF2 map + rdpa bond0+grp link) plus the 07p1 grouping.
 *   dry_run=1      log what would be done; write nothing to enet memory or the switch, and do
 *                  not register bcmFun 34.
 *   fast_age=1     flush the SF2 dynamic ARL after each membership change.
 *   track=1        (v2.3) the SF2 group map follows bonding's per-slave transmit state: a member
 *                  is in the map only while it has carrier, bonding's link is up, the slave is
 *                  active (not backup) and, in 802.3ad, its aggregator is the active one and
 *                  its mux is DISTRIBUTING. track=0 is the v2.2 behaviour (every member always
 *                  in the map).
 *   poll_ms=100    (v2.3) how often bonding's slave state is re-read while members exist.
 *                  802.3ad mux changes raise no in-kernel event on 4.1 (BOND_SLAVE_NOTIFY_LATER
 *                  sends only rtnetlink), so they are polled; carrier and bonding link/backup
 *                  changes (NETDEV_CHANGE/UP/DOWN/BONDING_INFO) act at once.
 *   hash=-1        (v2.3) SF2 trunk hash while the glue owns the trunk: -1 keep, 0 DA+SA, 1 DA,
 *                  2 SA (page 0x32 reg 0x00 bits 1:0); the original value returns with the last
 *                  member.
 *   flush=1        (v2.6) after each change of a bond's SF2 map, flush the flow cache flows through that bond
 *                  (pktflow fc_npe_flush_dev under blog_lock), so learnt flows leave a member that stopped
 *                  distributing and spread again when it returns. The flush waits until bonding's transmit
 *                  array agrees with the map and, after an 802.3ad join, until the partner collects (at most 3 s).
 *                  Without pktflow the glue logs once and skips it. flush_max_us: longest blog_lock hold.
 *
 * Bond modes (v2.3, read from struct bonding): balance-rr, active-backup, balance-xor and
 * 802.3ad use the SF2 trunk; broadcast, balance-tlb and balance-alb stay software-only (the
 * peer of those modes expects independent ports, not a trunk).
 *
 * Bonding state is read through include/net/bonding.h and bond_3ad.h, compiled with the same
 * CONFIG_BCM_KERNEL_BONDING=1 as our bonding.ko (step 1), so the layout matches by
 * construction. Runtime checks per member (bonding srcversion, rx_handler identity,
 * slave->dev/bond back-pointers, 802.3ad port->slave) fall back to carrier-only tracking.
 *
 * Earlier versions (draft1 to v2.5) are not part of this feed; BUILD.md describes v2.6.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kallsyms.h>
#include <linux/netdevice.h>
#include <linux/rtnetlink.h>
#include <linux/rcupdate.h>
#include <linux/semaphore.h>
#include <linux/spinlock.h>
#include <linux/if_bridge.h>
#include <linux/workqueue.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <linux/bcm_log.h>
#include <net/bonding.h>
#include <net/bond_3ad.h>

/* Kernel exports (stock __ksymtab); bcm_enet's extsw_rreg_wrap/extsw_wreg_wrap call these. */
extern spinlock_t sf2_reg_config;
extern void sf2_rreg(int page, int reg, void *data_out, int len);
extern void sf2_wreg(int page, int reg, void *data_in, int len);
/* Kernel exports (stock __ksymtab; pktflow imports both). */
extern void blog_lock(void);
extern void blog_unlock(void);
/* pktflow export (stock pktflow.ko 84488f73, 0x1ca1c), looked up with __symbol_get so the glue loads without it. */
typedef void (*fc_npe_flush_dev_fn)(struct net_device *dev);
#define FC_FLUSH_DEV_SYM "fc_npe_flush_dev"

MODULE_LICENSE("GPL v2");
MODULE_DESCRIPTION("Kernel-bonding glue for the stock bcm_enet (a32522fc, 25956f1f)");
MODULE_VERSION("2.6.1");

/* ---- stock bcm_enet layout (from the a32522fc machine code; O = read in the binary) ---- */
#define OFF_PORT_CLASS         0    /* O: _port_traverse_ports 0x2e6c (*p == 1 sw, == 2 port) */
#define PORT_CLASS_SW          1
#define PORT_CLASS_PORT        2
#define OFF_DEV                44   /* O: tr_port_by_netdev 0x130f4 */
#define OFF_P_MAC              88   /* O: port_sf2_sw_config_trunk 0xf918 (mac->mac_id at +4) */
#define MAC_ID_OFF             4
#define OFF_P_PORT_ID          104  /* O: port_runner_sw_config_trunk 0x7fa8 (41 = rdpa_if_none) */
#define OFF_P_OPS              112  /* O: bcmenet_lag_port_get 0x7a0 */
#define OFF_P_PARENT_SW        116  /* O: tr_sw_update_br_pbvlan 0x66c, port_sf2_port_stp_set */
#define OFF_P_CHILD_SW         120  /* O: sw_create 0x22b8 (parent_port->p.child_sw = sw) */
#define OFF_P_BOND_GRP         128  /* O: _enet_dev_role_update 0x1c14 (only stock reader, NULL test) */
#define OFF_S_CONF_SEM         88   /* O: sw_create inits sem at +88; config_trunk down(sf2_sw+88) */
#define OFF_S_OPS              104  /* O: tr_sw_update_br_pbvlan */
#define OFF_S_PARENT_PORT      108  /* O: sw_create 0x22b8 stores the parent port at +108 */
#define OFF_S_STP_DIS_MAP      136  /* O: port_sf2_port_stp_set root_sw+136 */
#define OFF_N_BLOG_PHY         352  /* O: port_sf2_port_init 0x85b8 a1[88] = 2 */
#define OFF_N_BLOG_CHNL        356  /* O: a1[89] = mac_id | 8 for SF2 ports */
#define OFF_N_BLOG_CHNL_RX     360  /* O: a1[90]; chan_thread_handler -> blog_finit_args */
#define OFF_N_ROLE             364  /* O: _enet_dev_role_update a1[91] == 2 is WAN */
#define SWOPS_CONFIG_TRUNK     10   /* O: port_sf2_sw +40 = port_sf2_runner_sw_config_trunk */
#define SWOPS_UPDATE_PBVLAN    11   /* O: +44 = port_sf2_sw_update_pbvlan */
#define SWOPS_FAST_AGE         14   /* O: +56 = port_sf2_sw_fast_age */
#define PORTOPS_STP_SET        11   /* O: port_sf2_port +44 = port_sf2_port_stp_set */
#define STP_MODE_DISABLE       0    /* O: stp_set a2 == 0 sets the disabled-map bit */
#define STP_MODE_ENABLE        1
#define STP_STATE_UNCHANGED    (-1)
#define ROLE_WAN               2
#define RDPA_IF_NONE           41
#define SF2_BLOG_PHY           2
#define SF2_CHNL_FLAG          8
#define SF2_IMP_MAC_ID         8    /* O: tr_reassign_undef_ports: mac_id 8 -> bcmswlpbk0, port_id 16 */
#define MAX_GRPS               2
#define MAX_MEMBERS            8
#define SF2_PAGE_TRUNK         0x32
#define SF2_REG_TRUNK_CTL      0x00
#define SF2_REG_TRUNK_GRP      0x10
#define TRUNK_EN_LOCAL         0x08
#define TRUNK_HASH_MASK        0x03
/* 07p1 bond_3ad.c (private there): actor_oper_port_state bit set in the mux DISTRIBUTING state */
#define GLUE_AD_STATE_COLLECTING   0x10
#define GLUE_AD_STATE_DISTRIBUTING 0x20
/* srcversions of our bonding.ko builds. All come from the same headers (struct slave, struct bonding and the
 * 802.3ad structs are unchanged); only bond_3ad.c code differs.
 *   6B2FC70C...: step 1, unpatched 07p1 (53cdd53d / strip-debug e936ac06; = the DX5401 module's)
 *   CCE64B4F...: v2.5 kit, patches/bonding-bcm 0001 (fast periodic while defaulted; strip-debug 383e8ccd)
 *   F74D4B9A...: patches/bonding-bcm 0001 to 0003 (independent control, the coupled_control parameter). In the
 *                COLLECTING state the slave is in bonding's backup state and the actor Distributing bit is clear,
 *                so glue_want() keeps it out of the map without a change here */
static const char *const bonding_srcversions[] = {
	"6B2FC70C787BD4B0D13AA03",
	"CCE64B4FF849AAB5690AB5D",
	"F74D4B9ACEDBA3780B83EDE",
};

#define FLD(p, off, T)  (*(T *)((char *)(p) + (off)))
typedef void enetx_port_t;
typedef int  (*config_trunk_fn)(enetx_port_t *sw, enetx_port_t *port, int grp, int add);
typedef int  (*update_pbvlan_fn)(enetx_port_t *sw, unsigned int pmap);
typedef void (*fast_age_fn)(enetx_port_t *sw);
typedef int  (*stp_set_fn)(enetx_port_t *port, int mode, int state);
typedef int  (*port_by_netdev_fn)(struct net_device *dev, enetx_port_t **port);

/* 07p1 bond_info_t (16 bytes). Stock only NULL-tests p.bond_grp, but keep the ABI. */
struct glue_grp {
	u32 is_lan_wan_cfg:1, port_count:3, grp_idx:3, reserved:25;
	u32 blog_chnl_rx;
	enetx_port_t *lan_wan_port;
	struct net_device *bond_dev;
};
struct glue_member {
	enetx_port_t *port;
	struct net_device *dev;        /* root enet netdev */
	int grp;                       /* -1 = free */
	int stp_was_enabled;
	u8 portctl;                    /* SF2 page 0 port control at join (bits 7:5 = STP state) */
	int in_map;                    /* v2.3: the port's bit is set in the SF2 group map */
	int tracked;                   /* v2.3: bonding layout checks passed at join */
	int mode;                      /* v2.3: bond mode at join (-1 unknown) */
};

static struct glue_grp grps[MAX_GRPS];
#define FLUSH_LEAVE 1
#define FLUSH_JOIN  2
static u8 flush_pend[MAX_GRPS];                /* v2.6: FLUSH_LEAVE | FLUSH_JOIN waiting in this group */
static unsigned long flush_deadline[MAX_GRPS];  /* v2.6: jiffies after which a waiting flush is made anyway */
static struct glue_member members[MAX_MEMBERS];
static enetx_port_t *g_root_sw, *g_sf2_sw;   /* derived: data symbols are not in module kallsyms */
static port_by_netdev_fn k_port_by_netdev;
static config_trunk_fn k_sf2_only_trunk;      /* port_sf2_sw_config_trunk: SF2 map only */
static unsigned long a_ct, a_upd, a_stp, a_rct, a_fage;
static struct module *enet_mod;
static int trunk_ctl_saved = -1;
static int bcmfun34_ours;
static int glue_ready;
static unsigned long a_bond_rx;               /* bonding:bond_handle_frame (kallsyms, re-read at every join) */
static int bonding_ok;                        /* bonding.ko srcversion matched (re-checked at every join) */
static struct delayed_work poll_work;

static int runner_bond;
module_param(runner_bond, int, 0444);
MODULE_PARM_DESC(runner_bond, "0 (default): SF2 group map only; 1: SF2 map + rdpa bond0+grp + blog_chnl_rx grouping");
static int dry_run;
module_param(dry_run, int, 0444);
MODULE_PARM_DESC(dry_run, "1: log only; no writes to enet memory or the switch");
static int fast_age = 1;
module_param(fast_age, int, 0444);
MODULE_PARM_DESC(fast_age, "1 (default): flush SF2 dynamic ARL after each membership change");
static int track = 1;
module_param(track, int, 0444);
MODULE_PARM_DESC(track, "1 (default): SF2 group map follows bonding's per-slave transmit state; 0: v2.2 (all members)");
static int poll_ms = 100;
module_param(poll_ms, int, 0444);
MODULE_PARM_DESC(poll_ms, "slave-state poll period in ms while members exist (20..2000; 802.3ad mux changes)");
static int trunk_hash = -1;
module_param_named(hash, trunk_hash, int, 0444);
MODULE_PARM_DESC(hash, "SF2 trunk hash while the glue owns the trunk: -1 keep (default), 0 DA+SA, 1 DA, 2 SA");
static int dist_changes;
module_param(dist_changes, int, 0444);
MODULE_PARM_DESC(dist_changes, "read-only: SF2 group-map changes made by tracking");
static int flush = 1;
module_param(flush, int, 0444);
MODULE_PARM_DESC(flush, "1 (default): flush the flow cache flows through a bond after each change of its SF2 map (v2.6)");
static int flushes;
module_param(flushes, int, 0444);
MODULE_PARM_DESC(flushes, "read-only: flow cache flushes made after map changes");
static int flush_max_us;
module_param(flush_max_us, int, 0444);
MODULE_PARM_DESC(flush_max_us, "read-only: longest flush so far, microseconds with blog_lock held (bh off)");
static int flush_unavailable;

#define GLUE "enet_bond_glue: "

static void *sw_op(enetx_port_t *sw, int slot)
{
	void **ops = FLD(sw, OFF_S_OPS, void **);
	return ops ? ops[slot] : NULL;
}

static int obj_class(enetx_port_t *p)
{
	return FLD(p, OFF_PORT_CLASS, int);
}

/* port_by_netdev() traverses with class mask SW|PORT, so the root switch netdev (bcmsw)
 * returns a switch object. Only PORT_CLASS_PORT objects have the p.* and n.* port fields. */
static enetx_port_t *enet_port(struct net_device *dev)
{
	enetx_port_t *p = NULL;

	if (!dev || k_port_by_netdev(dev, &p) || !p)
		return NULL;
	return obj_class(p) == PORT_CLASS_PORT ? p : NULL;
}

static int mac_id(enetx_port_t *p)
{
	return FLD(FLD(p, OFF_P_MAC, char *), MAC_ID_OFF, int);
}

/* mac_id 8 is the SF2 IMP port; stock gives it the bcmswlpbk0 netdev (tr_reassign_undef_ports 0x87c0). */
static int is_sf2_lan(enetx_port_t *p, struct net_device *dev)
{
	return FLD(p, OFF_P_PARENT_SW, enetx_port_t *) == g_sf2_sw && mac_id(p) < SF2_IMP_MAC_ID &&
	       FLD(p, OFF_N_ROLE, int) != ROLE_WAN && !(dev->priv_flags & IFF_WANDEV);
}

static config_trunk_fn trunk_op(void)
{
	return runner_bond ? (config_trunk_fn)sw_op(g_sf2_sw, SWOPS_CONFIG_TRUNK) : k_sf2_only_trunk;
}

static unsigned long lookup(const char *name)
{
	char buf[80];

	snprintf(buf, sizeof(buf), "bcm_enet:%s", name);
	return kallsyms_lookup_name(buf);
}

static int any_members(void)
{
	int i, n = 0;

	for (i = 0; i < MAX_GRPS; i++)
		n += grps[i].port_count;
	return n;
}

static void log_regs(const char *what)
{
	u8 ctl;
	u16 g0, g1;

	spin_lock_bh(&sf2_reg_config);
	sf2_rreg(SF2_PAGE_TRUNK, SF2_REG_TRUNK_CTL, &ctl, 1);
	sf2_rreg(SF2_PAGE_TRUNK, SF2_REG_TRUNK_GRP, &g0, 2);
	sf2_rreg(SF2_PAGE_TRUNK, SF2_REG_TRUNK_GRP + 2, &g1, 2);
	spin_unlock_bh(&sf2_reg_config);
	pr_info(GLUE "%s: trunk ctl 0x%02x grp0 0x%04x grp1 0x%04x\n", what, ctl, g0, g1);
}

/* ---- SF2 global trunk enable (07p1 _extsw_port_trunk_init, compiled out of stock) ---- */
static void trunk_enable(int on)
{
	u8 v;

	spin_lock_bh(&sf2_reg_config);
	sf2_rreg(SF2_PAGE_TRUNK, SF2_REG_TRUNK_CTL, &v, 1);
	if (on && trunk_ctl_saved < 0) {
		trunk_ctl_saved = v;
		v |= TRUNK_EN_LOCAL;             /* keep the hash bits as found, unless hash= */
		if (trunk_hash >= 0)
			v = (v & ~TRUNK_HASH_MASK) | (trunk_hash & TRUNK_HASH_MASK);
		sf2_wreg(SF2_PAGE_TRUNK, SF2_REG_TRUNK_CTL, &v, 1);
	} else if (!on && trunk_ctl_saved >= 0) {
		v = trunk_ctl_saved;
		trunk_ctl_saved = -1;
		sf2_wreg(SF2_PAGE_TRUNK, SF2_REG_TRUNK_CTL, &v, 1);
	}
	spin_unlock_bh(&sf2_reg_config);
}

/* SF2 page 0 register <port> holds the port's STP state in bits 7:5 (the stp_set writer at 0xa3b0 keeps
 * bits 4:0 the same way). stp_set(ENABLE) writes FORWARDING (0xA0), but stock LAN ports sit at 0x00 (no spanning
 * tree) on a DJA0231, so leave restores the saved bits after the enable. */
static u8 portctl_get(int id)
{
	u8 v;

	spin_lock_bh(&sf2_reg_config);
	sf2_rreg(0, id, &v, 1);
	spin_unlock_bh(&sf2_reg_config);
	return v;
}

static void portctl_restore_stp(int id, u8 saved)
{
	u8 v;

	spin_lock_bh(&sf2_reg_config);
	sf2_rreg(0, id, &v, 1);
	v = (saved & 0xE0) | (v & 0x1F);
	sf2_wreg(0, id, &v, 1);
	spin_unlock_bh(&sf2_reg_config);
}

/* Process context only (rtnl held, not inside RCU): conf_sem is a sleeping lock and fast
 * aging busy-waits up to ~100 ms. Same lock as port_sf2_sw_hw_sw_state_set uses around it. */
static void sf2_fast_age(void)
{
	fast_age_fn fa = sw_op(g_sf2_sw, SWOPS_FAST_AGE);
	struct semaphore *sem = &FLD(g_sf2_sw, OFF_S_CONF_SEM, struct semaphore);

	if (!fast_age || !fa)
		return;
	down(sem);
	fa(g_sf2_sw);
	up(sem);
}

/* ---- port isolation (stock tr_sw_update_br_pbvlan has no bond-master branch) ---- */
static unsigned int bond_members_map(struct net_device *bond_dev)
{
	unsigned int map = 0;
	int i;

	for (i = 0; i < MAX_MEMBERS; i++) {
		struct glue_member *m = &members[i];

		if (m->grp < 0 || grps[m->grp].bond_dev != bond_dev)
			continue;
		if (!is_sf2_lan(m->port, m->dev))
			continue;
		map |= 1u << mac_id(m->port);
	}
	return map;
}

/* Called inside rcu_read_lock (bridge_get_next_port requires it); must not sleep. */
static void refresh_pbvlan_bridge(char *br_name, int force)
{
	update_pbvlan_fn upd = sw_op(g_sf2_sw, SWOPS_UPDATE_PBVLAN);
	unsigned int br_port = 0xFFFFFFFF, pmap = 0, bonded = 0;
	struct net_device *dev;
	enetx_port_t *port;

	while ((dev = bridge_get_next_port(br_name, &br_port)) != NULL) {
		dev = netdev_path_get_root(dev);
		if (netif_is_bond_master(dev)) {
			unsigned int m = bond_members_map(dev);

			pmap |= m;
			bonded |= m;
		} else if ((port = enet_port(dev)) != NULL && is_sf2_lan(port, dev)) {
			pmap |= 1u << mac_id(port);
		}
	}
	/* Without a bonded member in this bridge, stock already wrote the same map; after a leave
	 * (force) write it anyway so the departed member drops out of the other ports' maps. */
	if (upd && pmap && (bonded || force)) {
		if (dry_run)
			pr_info(GLUE "dry_run: would set PBVLAN %#x for %s\n", pmap, br_name);
		else
			upd(g_sf2_sw, pmap);
	}
}

static void refresh_pbvlan_all(int force)
{
	char list[64], *t = list, *name;

	rcu_read_lock();
	bridge_get_br_list(list, sizeof(list));
	while (t && *t) {
		name = t;
		t = strchr(t, ',');
		if (t)
			*t++ = '\0';
		refresh_pbvlan_bridge(name, force);
	}
	rcu_read_unlock();
}

/* ---- blog channel grouping (07p1 update_bond_grp_blog_chnl_rx); runner_bond=1 only ---- */
static void update_grp_chnl(int g)
{
	u32 low = 0xffffffff;
	int i;

	if (!grps[g].port_count)
		return;
	for (i = 0; i < MAX_MEMBERS; i++)
		if (members[i].grp == g && FLD(members[i].port, OFF_N_BLOG_CHNL, u32) < low)
			low = FLD(members[i].port, OFF_N_BLOG_CHNL, u32);
	grps[g].blog_chnl_rx = low;
	for (i = 0; i < MAX_MEMBERS; i++) {
		enetx_port_t *p = members[i].port;

		if (members[i].grp != g)
			continue;
		if (FLD(p, OFF_N_BLOG_CHNL, u32) == low)
			netdev_path_set_hw_port(grps[g].bond_dev, low, FLD(p, OFF_N_BLOG_PHY, int));
		WRITE_ONCE(FLD(p, OFF_N_BLOG_CHNL_RX, u32), low);
	}
}

/* ---- bcmFun 34: BCM_FUN_ID_ENET_IS_DEV_IN_SLAVE_PATH (pktflow fc_isDevInSlavePath) ----
 * Called from softirq / bh-disabled pktflow paths without locks: read-only, no sleeping. */
static int glue_is_dev_in_slave_path(void *ctxt)
{
	BCM_BondDevInfo *info = ctxt;
	struct net_device *root, *bd;
	int i;

	if (!info || !info->slave_dev || !info->bond_dev)
		return 0;
	root = netdev_path_get_root(info->slave_dev);
	for (i = 0; i < MAX_MEMBERS; i++) {
		int g = READ_ONCE(members[i].grp);

		if (g < 0 || g >= MAX_GRPS)
			continue;
		smp_rmb();
		if (READ_ONCE(members[i].dev) != root)
			continue;
		bd = READ_ONCE(grps[g].bond_dev);
		if (!bd)
			return 0;
		if (*info->bond_dev == NULL) {
			*info->bond_dev = bd;
			return 1;
		}
		return *info->bond_dev == bd;
	}
	return 0;
}

static struct glue_member *member_by_dev(struct net_device *dev)
{
	int i;

	for (i = 0; i < MAX_MEMBERS; i++)
		if (members[i].grp >= 0 && members[i].dev == dev)
			return &members[i];
	return NULL;
}

static int grp_for(struct net_device *bond_dev)
{
	int g;

	for (g = 0; g < MAX_GRPS; g++)
		if (grps[g].bond_dev == bond_dev)
			return g;
	for (g = 0; g < MAX_GRPS; g++)
		if (!grps[g].bond_dev)
			return g;
	return -1;
}

static int stp_enabled(enetx_port_t *port)
{
	int bit = mac_id(port);

	if (FLD(port, OFF_P_PARENT_SW, enetx_port_t *) != g_root_sw)
		bit |= 8;
	return !((FLD(g_root_sw, OFF_S_STP_DIS_MAP, u32) >> bit) & 1);
}

static void put_member(struct glue_member *m, int g)
{
	if (--grps[g].port_count == 0) {
		memset(&grps[g], 0, sizeof(grps[g]));
		flush_pend[g] = 0;
	}
	else if (runner_bond && !dry_run)
		update_grp_chnl(g);
}

/* ---- v2.3: distribution tracking (which members may carry SF2-switched traffic) ---- */

static const char *mode_name(int mode)
{
	static const char *const n[] = { "balance-rr", "active-backup", "balance-xor", "broadcast",
					 "802.3ad", "balance-tlb", "balance-alb" };

	return mode >= 0 && mode < (int)ARRAY_SIZE(n) ? n[mode] : "unknown";
}

/* Bond modes whose peer expects a static or LACP trunk (one logical port). */
static int mode_uses_trunk(int mode)
{
	return mode == BOND_MODE_ROUNDROBIN || mode == BOND_MODE_ACTIVEBACKUP ||
	       mode == BOND_MODE_XOR || mode == BOND_MODE_8023AD;
}

/* The bonding.ko we built (step 1). Its struct layouts come from the same headers as ours. */
static int bonding_matches(void)
{
	struct module *bm;
	int ok = 0;

	mutex_lock(&module_mutex);
	bm = find_module("bonding");
	if (bm && bm->srcversion) {
		size_t i;

		for (i = 0; i < ARRAY_SIZE(bonding_srcversions); i++)
			if (!strcmp(bm->srcversion, bonding_srcversions[i]))
				ok = 1;
	}
	mutex_unlock(&module_mutex);
	return ok;
}

/* rtnl held. NULL unless dev is a slave of bond_dev in the layout we compiled against. */
static struct slave *glue_slave(struct net_device *dev, struct net_device *bond_dev)
{
	struct slave *s;

	if (!bonding_ok || !a_bond_rx || (unsigned long)rcu_access_pointer(dev->rx_handler) != a_bond_rx)
		return NULL;
	s = bond_slave_get_rtnl(dev);
	if (!s || s->dev != dev || !s->bond || s->bond->dev != bond_dev)
		return NULL;
	if (BOND_MODE(s->bond) == BOND_MODE_8023AD &&
	    (!SLAVE_AD_INFO(s) || SLAVE_AD_INFO(s)->port.slave != s))
		return NULL;
	return s;
}

/* Pure decision, kept separate for the tests: may this member be in the SF2 group map? */
struct glue_view {
	int running, carrier;          /* netdev state */
	int tracked;                   /* bonding's slave state below is valid */
	int mode, link, backup;        /* bonding: mode, slave->link, slave->backup */
	int agg_active, distributing;  /* 802.3ad: port->aggregator->is_active, mux DISTRIBUTING */
};

static int glue_want(const struct glue_view *v, const char **why)
{
	*why = "ok";
	if (!v->running || !v->carrier) {
		*why = "no carrier";
		return 0;
	}
	if (!v->tracked) {
		*why = "carrier only (bonding state not tracked)";
		return 1;
	}
	if (v->link != BOND_LINK_UP) {
		*why = "bonding link not up";
		return 0;
	}
	if (v->backup) {
		*why = "backup slave";
		return 0;
	}
	if (v->mode == BOND_MODE_8023AD) {
		if (!v->agg_active) {
			*why = "aggregator not active";
			return 0;
		}
		if (!v->distributing) {
			*why = "LACP not distributing";
			return 0;
		}
	}
	return 1;
}

static int member_want(struct glue_member *m, const char **why)
{
	struct glue_view v = { 0 };
	struct slave *s;

	if (!track) {
		*why = "track=0";
		return 1;
	}
	v.running = netif_running(m->dev);
	v.carrier = netif_carrier_ok(m->dev);
	s = m->tracked ? glue_slave(m->dev, grps[m->grp].bond_dev) : NULL;
	if (s) {
		v.tracked = 1;
		v.mode = BOND_MODE(s->bond);
		v.link = s->link;
		v.backup = bond_slave_state(s);
		if (v.mode == BOND_MODE_8023AD) {
			struct port *p = &SLAVE_AD_INFO(s)->port;
			struct aggregator *agg = READ_ONCE(p->aggregator);

			v.agg_active = agg && READ_ONCE(agg->is_active);
			v.distributing = !!(READ_ONCE(p->actor_oper_port_state) & GLUE_AD_STATE_DISTRIBUTING);
		}
	}
	return glue_want(&v, why);
}

/* v2.6: flow cache flush after a map change. A learnt flow (pktflow, and its Runner entry) keeps the egress member
 * bonding chose when it was learnt, and pktflow flushes only on device, ARP and bridge-FDB events. When carrier stays
 * up (an LACP outage), the flows of a member that stopped distributing therefore stay on it, and the partner, no
 * longer collecting there, discards them; when a member returns, flows moved off it never come back (seen on a
 * DJA0231, 18 Nov 2026). Flushing every flow through the bond lets each flow re-learn
 * on its next packet through bonding's current slave choice. The call is pktflow's own synchronous device flush
 * (fc_npe_notify for a device going down in synchronous notify mode: blog_lock held, fc_npe_flush_dev(dev), which
 * evicts flows whose rx/tx device or any virtual device in their path is dev, Runner entries included). pktflow's
 * event thread takes blog_lock around each chunk of the same walk, so holding it here excludes the thread; unlike
 * the thread (which runs a device flush in chunks of 8 in its default hybrid mode), this holds blog_lock, bottom
 * halves off, for the whole table walk: flush_max_us records the longest hold. rtnl held, process context; never
 * called with blog_lock held (not from bcmFun 34). */
static void flow_flush(unsigned int grps_changed)
{
	fc_npe_flush_dev_fn fn;
	ktime_t t0;
	s64 us;
	int g;

	if (!flush || dry_run || !grps_changed)
		return;
	fn = (fc_npe_flush_dev_fn)__symbol_get(FC_FLUSH_DEV_SYM);
	if (!fn) {
		if (!flush_unavailable++)
			pr_info(GLUE "flush: pktflow %s not available; flows are not flushed\n", FC_FLUSH_DEV_SYM);
		return;
	}
	for (g = 0; g < MAX_GRPS; g++) {
		struct net_device *bd = grps[g].bond_dev;

		if (!(grps_changed & (1u << g)) || !bd)
			continue;
		t0 = ktime_get();
		blog_lock();
		fn(bd);
		blog_unlock();
		us = ktime_us_delta(ktime_get(), t0);
		if (us > flush_max_us)
			flush_max_us = us;
		flushes++;
	}
	__symbol_put(FC_FLUSH_DEV_SYM);
}

/* v2.6: when to flush after a map change. The flush must come after bonding itself has moved on, or the flows
 * re-learn onto the old choice:
 *  - bonding's transmit array (bond->slave_arr, which 802.3ad and xor transmit through) is rebuilt by deferred work
 *    that needs rtnl, after the mux or link change the glue reads; a flush before it lets flows re-learn onto a
 *    member that just stopped. So every flush waits until slave_arr agrees with the map.
 *  - Linux 802.3ad (coupled control) distributes once the partner reports Sync and ignores its Collecting bit; the
 *    partner collects only after our next LACPDU. A join's flush at that moment moved a recovered TCP flow onto the
 *    member while the partner still discarded there (DJA0231 18 Nov 2026: a lost burst, ~19 s more stall). So a
 *    join's flush also waits until every in-map member's partner reports Collecting.
 * A leave flushes as soon as slave_arr agrees (and takes a waiting join's flush with it). Anything still waiting
 * after 3 s is flushed anyway; with poll_ms=0 (no poll to look again) at once. */
static void flush_mark(int g, int what)
{
	if (!flush_pend[g])
		flush_deadline[g] = jiffies + msecs_to_jiffies(3000);
	flush_pend[g] |= what;
}

/* rtnl held: slave_arr is replaced under rtnl and freed after RCU */
static int slave_in_arr(struct slave *s)
{
	struct bond_up_slave *arr;
	unsigned int i;
	int in = 0;

	rcu_read_lock();
	arr = rcu_dereference(s->bond->slave_arr);
	if (arr)
		for (i = 0; i < arr->count; i++)
			if (arr->arr[i] == s) {
				in = 1;
				break;
			}
	rcu_read_unlock();
	return in;
}

static int grp_arr_settled(int g)
{
	int i;

	for (i = 0; i < MAX_MEMBERS; i++) {
		struct glue_member *m = &members[i];
		struct slave *s;

		if (m->grp != g || !m->tracked || (m->mode != BOND_MODE_8023AD && m->mode != BOND_MODE_XOR))
			continue;
		s = glue_slave(m->dev, grps[g].bond_dev);
		if (s && slave_in_arr(s) != !!m->in_map)
			return 0;
	}
	return 1;
}

static int partner_collecting(struct glue_member *m)
{
	struct slave *s;

	if (!m->tracked || m->mode != BOND_MODE_8023AD)
		return 1;
	s = glue_slave(m->dev, grps[m->grp].bond_dev);
	if (!s)
		return 1;
	return !!(READ_ONCE(SLAVE_AD_INFO(s)->port.partner_oper.port_state) & GLUE_AD_STATE_COLLECTING);
}

static int grp_partners_collecting(int g)
{
	int i;

	for (i = 0; i < MAX_MEMBERS; i++)
		if (members[i].grp == g && members[i].in_map && !partner_collecting(&members[i]))
			return 0;
	return 1;
}

static unsigned int flush_due(void)
{
	unsigned int due = 0;
	int g, ready;

	for (g = 0; g < MAX_GRPS; g++) {
		if (!flush_pend[g])
			continue;
		ready = grp_arr_settled(g);
		if (ready && !(flush_pend[g] & FLUSH_LEAVE))
			ready = grp_partners_collecting(g);
		if (!ready && !poll_ms)
			ready = 1;
		if (!ready && time_after_eq(jiffies, flush_deadline[g])) {
			pr_info(GLUE "flush grp %d: bonding or the partner not settled after 3 s; flushing anyway\n", g);
			ready = 1;
		}
		if (ready) {
			flush_pend[g] = 0;
			due |= 1u << g;
		}
	}
	return due;
}

/* rtnl held, process context (config_trunk takes conf_sem; fast-age sleeps). */
static void glue_sync(const char *trigger)
{
	int i, changed = 0;

	if (!READ_ONCE(glue_ready))
		return;
	for (i = 0; i < MAX_MEMBERS; i++) {
		struct glue_member *m = &members[i];
		const char *why;
		int w;

		if (m->grp < 0)
			continue;
		w = member_want(m, &why);
		if (w == m->in_map)
			continue;
		pr_info(GLUE "dist %s %s grp %d (%s; %s)%s\n", m->dev->name, w ? "on" : "off", m->grp, why, trigger,
			dry_run ? " [dry_run]" : "");
		if (!dry_run)
			k_sf2_only_trunk(g_sf2_sw, m->port, m->grp, w);
		m->in_map = w;
		dist_changes++;
		changed = 1;
		flush_mark(m->grp, w ? FLUSH_JOIN : FLUSH_LEAVE);
	}
	if (changed && !dry_run) {
		sf2_fast_age();
		log_regs("after dist");
	}
	flow_flush(flush_due());
}

static void glue_poll(struct work_struct *work)
{
	int again;

	if (!READ_ONCE(glue_ready))
		return;
	if (!rtnl_trylock()) {
		schedule_delayed_work(&poll_work, 1);
		return;
	}
	glue_sync("poll");
	again = track && any_members() && READ_ONCE(glue_ready);
	rtnl_unlock();
	if (again)
		schedule_delayed_work(&poll_work, msecs_to_jiffies(poll_ms));
}

/* rtnl held (netdevice notifier or module exit). */
static int glue_join(struct net_device *bond_dev, struct net_device *dev, enetx_port_t *port)
{
	enetx_port_t *sf2 = g_sf2_sw;
	config_trunk_fn ct = trunk_op();
	stp_set_fn stp = FLD(port, OFF_P_OPS, void **)[PORTOPS_STP_SET];
	struct glue_member *m = NULL;
	struct slave *s;
	const char *why;
	int g, i, rc, mode;

	if (!is_sf2_lan(port, dev)) {
		pr_warn(GLUE "%s is not an SF2 LAN port; software bonding only\n", dev->name);
		return 0;
	}
	if (FLD(port, OFF_P_BOND_GRP, void *)) {
		pr_warn(GLUE "%s already has bond_grp; not touching\n", dev->name);
		return 0;
	}
	mode = -1;
	/* v2.4: re-read both at every join. bonding.ko may have been unloaded and loaded again since the
	 * last join (all members of the old instance left as it released its slaves): at another address
	 * a cached a_bond_rx made every member carrier-only (backup slaves in the map, balance-alb
	 * trunked); another build at the same address would have passed with the old srcversion result. */
	bonding_ok = bonding_matches();
	a_bond_rx = kallsyms_lookup_name("bonding:bond_handle_frame");
	s = glue_slave(dev, bond_dev);
	if (s) {
		mode = BOND_MODE(s->bond);
		if (!mode_uses_trunk(mode)) {
			pr_warn(GLUE "%s: bond mode %s does not use a switch trunk; %s stays software-only\n",
				bond_dev->name, mode_name(mode), dev->name);
			return 0;
		}
	} else {
		pr_warn(GLUE "%s: bonding state unreadable (bonding srcversion %s, rx_handler %s); carrier-only tracking, mode unchecked\n",
			dev->name, bonding_ok ? "ok" : "differs", a_bond_rx ? "checked" : "unknown");
	}
	g = grp_for(bond_dev);
	if (g < 0) {
		pr_warn(GLUE "no free trunk group for %s; %s stays software-only\n", bond_dev->name, dev->name);
		return 0;
	}
	for (i = 0; i < MAX_MEMBERS; i++)
		if (members[i].grp < 0) {
			m = &members[i];
			break;
		}
	if (!m)
		return 0;

	if (!grps[g].port_count)
		grps[g].bond_dev = bond_dev;
	grps[g].port_count++;
	grps[g].grp_idx = g;
	m->port = port;
	m->dev = dev;
	m->stp_was_enabled = stp_enabled(port);
	m->portctl = portctl_get(mac_id(port));
	m->tracked = s != NULL;
	m->mode = mode;
	m->in_map = 1;                  /* config_trunk below sets the bit; glue_sync may clear it */
	smp_wmb();
	WRITE_ONCE(m->grp, g);
	pr_info(GLUE "join %s (mac_id %d chnl %#x phy %d port_id %d stp_was_enabled %d portctl 0x%02x) -> %s grp %d mode %s tracked %d%s\n",
		dev->name, mac_id(port), FLD(port, OFF_N_BLOG_CHNL, u32), FLD(port, OFF_N_BLOG_PHY, int),
		FLD(port, OFF_P_PORT_ID, int), m->stp_was_enabled, m->portctl, bond_dev->name, g,
		mode_name(mode), m->tracked, dry_run ? " [dry_run]" : "");
	if (dry_run) {
		refresh_pbvlan_all(0);
		glue_sync("join");
		return 0;
	}

	/* 07p1 order: bond_grp, stp_set(DISABLE), blog_chnl_rx grouping, config_trunk, pbvlan. */
	FLD(port, OFF_P_BOND_GRP, void *) = &grps[g];
	if (stp)
		stp(port, STP_MODE_DISABLE, STP_STATE_UNCHANGED);
	if (runner_bond)
		update_grp_chnl(g);
	trunk_enable(1);
	if (!runner_bond && track && !member_want(m, &why)) {
		/* v2.3: not transmitting yet (802.3ad before DISTRIBUTING, AB backup, no link): the SF2-only
		 * op would only set the bit for glue_sync to clear it again; leave it clear. */
		m->in_map = 0;
		pr_info(GLUE "dist %s off grp %d (%s; join)\n", dev->name, g, why);
		rc = 0;
	} else {
		rc = ct ? ct(sf2, port, g, 1) : -1;   /* SF2 group map bit (+ rdpa bond0+g link) */
	}
	if (rc) {
		pr_err(GLUE "config_trunk(%s, grp %d) = %d; rolling back\n", dev->name, g, rc);
		if (ct)
			ct(sf2, port, g, 0);
		FLD(port, OFF_P_BOND_GRP, void *) = NULL;
		WRITE_ONCE(FLD(port, OFF_N_BLOG_CHNL_RX, u32), FLD(port, OFF_N_BLOG_CHNL, u32));
		WRITE_ONCE(m->grp, -1);
		if (stp && m->stp_was_enabled)
			stp(port, STP_MODE_ENABLE, STP_STATE_UNCHANGED);
		portctl_restore_stp(mac_id(port), m->portctl);
		put_member(m, g);
		if (!any_members())
			trunk_enable(0);
		log_regs("after rollback");
		return rc;
	}
	sf2_fast_age();
	refresh_pbvlan_all(0);
	log_regs("after join");
	if (m->in_map)
		flush_mark(g, FLUSH_JOIN);      /* v2.6: flows spread onto a member that joins the map at once */
	if (track) {
		glue_sync("join");
		if (poll_ms)
			schedule_delayed_work(&poll_work, msecs_to_jiffies(poll_ms));
	} else {
		flow_flush(flush_due());
	}
	return 0;
}

static void glue_leave(struct glue_member *m)
{
	enetx_port_t *sf2 = g_sf2_sw, *port = m->port;
	config_trunk_fn ct = trunk_op();
	stp_set_fn stp = FLD(port, OFF_P_OPS, void **)[PORTOPS_STP_SET];
	int g = m->grp;

	pr_info(GLUE "leave %s grp %d%s\n", m->dev->name, g, dry_run ? " [dry_run]" : "");
	if (dry_run) {
		WRITE_ONCE(m->grp, -1);
		put_member(m, g);
		refresh_pbvlan_all(1);
		return;
	}
	if (ct)
		ct(sf2, port, g, 0);   /* clears the group bit; destroys the rdpa bond with its last link */
	FLD(port, OFF_P_BOND_GRP, void *) = NULL;
	WRITE_ONCE(FLD(port, OFF_N_BLOG_CHNL_RX, u32), FLD(port, OFF_N_BLOG_CHNL, u32));
	WRITE_ONCE(m->grp, -1);
	if (stp && m->stp_was_enabled)
		stp(port, STP_MODE_ENABLE, STP_STATE_UNCHANGED);
	portctl_restore_stp(mac_id(port), m->portctl);
	put_member(m, g);
	if (grps[g].port_count)
		flush_mark(g, FLUSH_LEAVE);     /* v2.6: the bond stays; the next poll flushes its flows */
	if (!any_members())
		trunk_enable(0);
	sf2_fast_age();
	refresh_pbvlan_all(1);
	log_regs("after leave");
}

static int glue_netdev_event(struct notifier_block *nb, unsigned long event, void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);
	struct net_device *upper;
	struct glue_member *m;
	enetx_port_t *port;

	if (!READ_ONCE(glue_ready))
		return NOTIFY_DONE;
	switch (event) {
	case NETDEV_CHANGE:             /* carrier (linkwatch, under rtnl) */
	case NETDEV_UP:
	case NETDEV_DOWN:
	case NETDEV_BONDING_INFO:       /* bonding link state, active/backup changes */
		ASSERT_RTNL();
		if (member_by_dev(dev))
			glue_sync(event == NETDEV_CHANGE ? "carrier" : event == NETDEV_BONDING_INFO ? "bonding" :
				  event == NETDEV_UP ? "up" : "down");
		return NOTIFY_DONE;
	case NETDEV_CHANGEUPPER:
		break;
	default:
		return NOTIFY_DONE;
	}
	ASSERT_RTNL();
	upper = netdev_master_upper_dev_get(dev);
	m = member_by_dev(dev);
	if (m) {
		if (upper == grps[m->grp].bond_dev)
			return NOTIFY_DONE;     /* unrelated upper change */
		glue_leave(m);          /* unlinked (or moved): leave without relying on IFF_SLAVE */
	}
	if (!upper || !netif_is_bond_master(upper) || !netif_is_bond_slave(dev))
		return NOTIFY_DONE;
	if (!netdev_path_is_root(dev)) {
		pr_warn(GLUE "%s is not a root device; software bonding only\n", dev->name);
		return NOTIFY_DONE;
	}
	port = enet_port(dev);
	if (!port)
		return NOTIFY_DONE;     /* not an enet port (e.g. a USB NIC): pure software slave */
	glue_join(upper, dev, port);
	return NOTIFY_DONE;
}

/* br_ioctl add/del-if, rtnl + rcu_read_lock held. Runs after bcm_enet's bridge_notifier
 * (priority 0) and re-adds the bonded members it leaves out. */
static int glue_bridge_event(struct notifier_block *nb, unsigned long event, void *info)
{
	if (event == BREVT_IF_CHANGED && READ_ONCE(glue_ready))
		refresh_pbvlan_all(0);
	return NOTIFY_DONE;
}

static struct notifier_block glue_netdev_nb = { .notifier_call = glue_netdev_event };
static struct notifier_block glue_bridge_nb = { .notifier_call = glue_bridge_event, .priority = -10 };

/* Gate for every SF2 port: values port_sf2_port_init (0x85b8) or, for the IMP port (mac_id 8,
 * bcmswlpbk0), tr_reassign_undef_ports (0x87c0) writes; stp-op identity for the LAN ports. */
static int sf2_port_sane(enetx_port_t *p)
{
	int id;

	if (!FLD(p, OFF_P_MAC, char *))
		return 0;
	id = mac_id(p);
	return id >= 0 && id <= SF2_IMP_MAC_ID &&
	       FLD(p, OFF_P_OPS, unsigned long *) &&
	       (id == SF2_IMP_MAC_ID || FLD(p, OFF_P_OPS, unsigned long *)[PORTOPS_STP_SET] == a_stp) &&
	       FLD(p, OFF_N_BLOG_PHY, int) == SF2_BLOG_PHY &&
	       FLD(p, OFF_N_BLOG_CHNL, u32) == (u32)(id | SF2_CHNL_FLAG) &&
	       FLD(p, OFF_P_PORT_ID, int) != RDPA_IF_NONE;
}

static int __init glue_init(void)
{
	struct net_device *dev;
	int rc = -ENODEV, nsf2 = 0;

	BUILD_BUG_ON(BCM_FUN_ID_ENET_IS_DEV_IN_SLAVE_PATH != 34);
	BUILD_BUG_ON(offsetof(struct net_device, path.next_dev) != 396);
	BUILD_BUG_ON(offsetof(struct net_device, priv_flags) != 452);
	BUILD_BUG_ON(IFF_WANDEV != 0x4000000);
	if (runner_bond != 0 && runner_bond != 1)
		return -EINVAL;
	if ((track != 0 && track != 1) || (poll_ms && (poll_ms < 20 || poll_ms > 2000)) || trunk_hash < -1 || trunk_hash > 2)
		return -EINVAL;
	INIT_DELAYED_WORK(&poll_work, glue_poll);
	{
		int i;
		for (i = 0; i < MAX_MEMBERS; i++)
			members[i].grp = -1;
	}
	/* Pin bcm_enet first: everything below points into it. */
	mutex_lock(&module_mutex);
	enet_mod = find_module("bcm_enet");
	if (enet_mod && !try_module_get(enet_mod))
		enet_mod = NULL;
	mutex_unlock(&module_mutex);
	if (!enet_mod)
		return -ENODEV;

	/* CONFIG_KALLSYMS_ALL is unset: module kallsyms hold text symbols only, so root_sw,
	 * sf2_sw and the ops tables cannot be looked up. Use functions, derive the rest. */
	k_port_by_netdev = (void *)lookup("port_by_netdev");
	a_ct = lookup("port_sf2_runner_sw_config_trunk");
	a_upd = lookup("port_sf2_sw_update_pbvlan");
	a_stp = lookup("port_sf2_port_stp_set");
	a_rct = lookup("port_runner_sw_config_trunk");
	a_fage = lookup("port_sf2_sw_fast_age");
	k_sf2_only_trunk = (void *)lookup("port_sf2_sw_config_trunk");
	if (!k_port_by_netdev || !a_ct || !a_upd || !a_stp || !a_rct || !a_fage || !k_sf2_only_trunk) {
		pr_err(GLUE "bcm_enet symbol lookup failed\n");
		rc = -ENOENT;
		goto put;
	}

	/* Gate 1: find the SF2 switch from a port object, check the ops slots read in the binary, then
	 * derive root_sw through sf2_sw->s.parent_port (the IMP port; its p.child_sw is sf2_sw). */
	rtnl_lock();
	for_each_netdev(&init_net, dev) {
		enetx_port_t *port = enet_port(dev), *sw;
		unsigned long *sops;

		if (!port)
			continue;
		sw = FLD(port, OFF_P_PARENT_SW, enetx_port_t *);
		if (!sw || obj_class(sw) != PORT_CLASS_SW)
			continue;
		sops = FLD(sw, OFF_S_OPS, unsigned long *);
		if (sops && sops[SWOPS_CONFIG_TRUNK] == a_ct && sops[SWOPS_UPDATE_PBVLAN] == a_upd &&
		    sops[SWOPS_FAST_AGE] == a_fage && sf2_port_sane(port)) {
			g_sf2_sw = sw;
			break;
		}
	}
	if (g_sf2_sw) {
		enetx_port_t *imp = FLD(g_sf2_sw, OFF_S_PARENT_PORT, enetx_port_t *);
		enetx_port_t *r = NULL;

		if (imp && obj_class(imp) == PORT_CLASS_PORT && FLD(imp, OFF_P_CHILD_SW, enetx_port_t *) == g_sf2_sw)
			r = FLD(imp, OFF_P_PARENT_SW, enetx_port_t *);
		if (r && obj_class(r) == PORT_CLASS_SW && FLD(r, OFF_S_OPS, unsigned long *) &&
		    FLD(r, OFF_S_OPS, unsigned long *)[SWOPS_CONFIG_TRUNK] == a_rct)
			g_root_sw = r;
	}
	rtnl_unlock();
	if (!g_sf2_sw || !g_root_sw) {
		pr_err(GLUE "SF2/root switch not found (sf2 %p root %p); not loading\n", g_sf2_sw, g_root_sw);
		goto put;
	}

	/* register_netdevice_notifier takes rtnl itself; events stay ignored until glue_ready. */
	register_netdevice_notifier(&glue_netdev_nb);
	rtnl_lock();
	/* Gate 2: every enet port object is unbonded with ungrouped blog channels, every SF2 port
	 * carries the values port_sf2_port_init wrote, and no enet port is already a bond slave. */
	for_each_netdev(&init_net, dev) {
		enetx_port_t *port = enet_port(dev);
		int bad;

		if (!port)
			continue;
		bad = FLD(port, OFF_DEV, struct net_device *) != dev ||
		      FLD(port, OFF_P_BOND_GRP, void *) != NULL ||
		      FLD(port, OFF_N_BLOG_CHNL_RX, u32) != FLD(port, OFF_N_BLOG_CHNL, u32) ||
		      netif_is_bond_slave(dev);
		if (!bad && FLD(port, OFF_P_PARENT_SW, enetx_port_t *) == g_sf2_sw) {
			bad = !sf2_port_sane(port);
			nsf2++;
			if (!bad)
				pr_info(GLUE "SF2 port %s mac_id %d chnl %#x port_id %d role %d%s\n", dev->name,
					mac_id(port), FLD(port, OFF_N_BLOG_CHNL, u32), FLD(port, OFF_P_PORT_ID, int),
					FLD(port, OFF_N_ROLE, int), (dev->priv_flags & IFF_WANDEV) ? " WAN" : "");
		}
		if (bad) {
			rtnl_unlock();
			unregister_netdevice_notifier(&glue_netdev_nb);
			pr_err(GLUE "%s fails the layout/state gate; not loading\n", dev->name);
			goto put;
		}
	}
	if (!nsf2) {
		rtnl_unlock();
		unregister_netdevice_notifier(&glue_netdev_nb);
		pr_err(GLUE "no SF2 port netdevs; not loading\n");
		goto put;
	}
	register_bridge_notifier(&glue_bridge_nb);   /* raw chain: br_ioctl calls it under rtnl */
	if (!dry_run && !bcmFun_get(BCM_FUN_ID_ENET_IS_DEV_IN_SLAVE_PATH)) {
		bcmFun_reg(BCM_FUN_ID_ENET_IS_DEV_IN_SLAVE_PATH, glue_is_dev_in_slave_path);
		bcmfun34_ours = 1;
	}
	WRITE_ONCE(glue_ready, 1);
	rtnl_unlock();
	pr_info(GLUE "v2.6.1 loaded: sf2_sw %p root_sw %p, %d SF2 ports, runner_bond=%d dry_run=%d fast_age=%d track=%d poll_ms=%d hash=%d flush=%d bcmFun34=%d\n",
		g_sf2_sw, g_root_sw, nsf2, runner_bond, dry_run, fast_age, track, poll_ms, trunk_hash, flush, bcmfun34_ours);
	log_regs("at load");
	return 0;
put:
	module_put(enet_mod);
	return rc;
}

static void __exit glue_exit(void)
{
	int i;

	/* No new joins/leaves from events after this (it takes rtnl; replayed events are ignored). */
	unregister_netdevice_notifier(&glue_netdev_nb);
	rtnl_lock();
	WRITE_ONCE(glue_ready, 0);
	unregister_bridge_notifier(&glue_bridge_nb);
	for (i = 0; i < MAX_MEMBERS; i++)
		if (members[i].grp >= 0)
			glue_leave(&members[i]);
	/* Under rtnl, so rtnl-holding pktflow paths (netdev notifiers) can't be mid-call. */
	if (bcmfun34_ours)
		bcmFun_dereg(BCM_FUN_ID_ENET_IS_DEV_IN_SLAVE_PATH);
	rtnl_unlock();
	/* glue_ready is 0, so a running poll returns without requeueing; cancel any queued one. */
	cancel_delayed_work_sync(&poll_work);
	/* pktflow calls bcmFun 34 from softirq/bh-disabled code: under PREEMPT_RCU, plain
	 * synchronize_rcu (synchronize_net) does not wait for those, synchronize_sched does. */
	synchronize_net();
	synchronize_sched();
	synchronize_rcu_bh();
	log_regs("at unload");
	module_put(enet_mod);
	pr_info(GLUE "unloaded\n");
}

module_init(glue_init);
module_exit(glue_exit);
