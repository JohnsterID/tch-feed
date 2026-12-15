/* Host test harness for linkwatch.c: the real decision logic and lw_main (argument checks, start, loop, stop) against
 * a simulated router on a virtual clock. Model (bcm_enet and swmdk as read from the stock MR21.1 binaries on 20 Nov 2026):
 *  - PHY per port: a timeline of the true link state and the negotiated speed/duplex (registers 0, 4, 5, 9, 10);
 *    BMSR's link bit latches low: a read returns "up" only if the link is up and has not dropped since the last read
 *    (by anyone), and every read clears the latch. A read costs 2 ms.
 *  - Driver: carrier and MAC speed/duplex per port; ETHSWLINKSTATUS set: link 0 = carrier off, link 1 = MAC set to
 *    the given speed/duplex and carrier on. (unit 1, port N) names "ethN".
 *  - swmdk: scans every 1000 ms (phase configurable), reads each port's BMSR (sharing the latch), compares with its
 *    cache and on a change reports with the PHY's negotiated speed.
 * Build: cc -Wall -Wextra -Werror -DLW_TEST -o harness harness.c (it includes ../linkwatch.c). Exit 0 when all pass.
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 JohnsterID
 */
#include "../linkwatch.c"

#define NP 4
static long long now;
struct seg { long long at; int up, speed, full; };	/* true PHY state from 'at' on */
struct port {
	struct seg tl[8]; int ntl;
	int dropped;			/* the link went down since the last BMSR read (the latch) */
	int last_up;			/* true state at the last evaluation */
	long long last_t;		/* time of the last evaluation */
	int carrier, mac_speed, mac_full;
	int sw_cache;			/* swmdk's view */
	long long fail_from, fail_to;	/* MII reads fail in [from, to) */
	int fail_bmsr_only;		/* ... only BMSR reads */
	long long junk_from, junk_to;	/* BMSR reads return 0x0000 in [from, to) */
	int bmcr, c9, lpa_zero;		/* registers: BMCR (0 = default 0x1140), 1000BASE-T control, LPA all zero */
	int report_fail;		/* the next N up reports fail with -EINTR */
	long long ext_down_at; int ext_done;	/* something else turns carrier off at this time */
	int admin_down;			/* carrier unreadable */
	int exists;
} P[NP];
static long long sw_phase = 300, sw_next;
static long long stop_at = -1;
struct rep { long long t; int src, unit, port, link, speed, full; };	/* src 0 = helper, 1 = swmdk */
static struct rep R[64]; static int nr;
static char logbuf[16384]; static int nlog;
static int fails, checks;

static struct seg cur(int p)
{
	struct seg s = { 0, 1, 1000, 1 };
	for (int i = 0; i < P[p].ntl; i++)
		if (now >= P[p].tl[i].at)
			s = P[p].tl[i];
	return s;
}
static void phy_eval(int p)
{
	int up = cur(p).up;
	if (P[p].last_up && !up)
		P[p].dropped = 1;
	for (int i = 0; i < P[p].ntl; i++)	/* a down stretch that began since the last evaluation */
		if (!P[p].tl[i].up && P[p].tl[i].at > P[p].last_t && P[p].tl[i].at <= now)
			P[p].dropped = 1;
	P[p].last_up = up;
	P[p].last_t = now;
}
static int phy_bmsr(int p)	/* one BMSR read: link bit with the latch */
{
	phy_eval(p);
	int v = (cur(p).up && !P[p].dropped) ? 0x79ed : 0x79c9;
	P[p].dropped = 0;
	return v;
}
static void drv_report(int src, int unit, int port, int link, int speed, int full)
{
	if (nr < 64)
		R[nr++] = (struct rep){ now, src, unit, port, link, speed, full };
	if (unit != 1 || port < 0 || port >= NP || !P[port].exists)
		return;
	P[port].carrier = link ? 1 : 0;
	if (link) { P[port].mac_speed = speed; P[port].mac_full = full; }
}
static void tick(void)
{
	for (int p = 0; p < NP; p++) {
		if (!P[p].exists) continue;
		phy_eval(p);
		if (P[p].ext_down_at && !P[p].ext_done && now >= P[p].ext_down_at) { P[p].ext_done = 1; P[p].carrier = 0; }
	}
	while (now >= sw_next) {	/* swmdk scans (at their own time, approximately) */
		for (int p = 0; p < NP; p++) {
			if (!P[p].exists) continue;
			int l = (phy_bmsr(p) & 4) ? 1 : 0;
			if (l != P[p].sw_cache) {
				struct seg s = cur(p);
				drv_report(1, 1, p, l, s.speed, s.full);
				P[p].sw_cache = l;
			}
		}
		sw_next += 1000;
	}
	if (stop_at >= 0 && now >= stop_at)
		stop = 1;
}

/* the I/O of linkwatch.c */
long long lw_now_ms(void) { tick(); return now; }
void lw_sleep(const struct timespec *ts) { now += ts->tv_sec * 1000LL + ts->tv_nsec / 1000000; tick(); }
static int portof(const char *n) { return (n[0] == 'e' && n[1] == 't' && n[2] == 'h' && n[3] >= '0' && n[3] < '0' + NP && !n[4]) ? n[3] - '0' : -1; }
int lw_phy_id(struct member *m) { int p = portof(m->ifname); if (p < 0 || !P[p].exists) return -1; m->phy_addr = 8 + p; m->flags = 0; return 0; }
static int tbl_regs[32];
int lw_mii(struct member *m, int reg)
{
	int p = portof(m->ifname);
	if (!strcmp(m->ifname, "tbl")) return reg < 32 ? tbl_regs[reg] : 0;
	tick();
	if (p < 0 || !P[p].exists || m->phy_addr != 8 + p) return -1;
	now += 2;
	if (now >= P[p].fail_from && now < P[p].fail_to && (!P[p].fail_bmsr_only || reg == 1)) return -1;
	if (reg == 1 && now >= P[p].junk_from && now < P[p].junk_to) return 0x0000;
	struct seg s = cur(p);
	switch (reg) {
	case 0: return P[p].bmcr ? P[p].bmcr : 0x1140;	/* AN enabled, full */
	case 1: return phy_bmsr(p);
	case 4: return 0x01e1;	/* 10/100 half/full */
	case 5: return P[p].lpa_zero ? 0 : s.speed == 100 ? (s.full ? 0x0100 : 0x0080) | 0x4001 : s.speed == 10 ? (s.full ? 0x40 : 0x20) | 0x4001 : 0x41e1;
	case 9: return P[p].c9 ? P[p].c9 : 0x0200;	/* advertise 1000 full */
	case 10: return P[p].lpa_zero ? 0 : s.speed == 1000 ? (s.full ? 0x3800 : 0x3400) : 0x3000;
	default: return 0;
	}
}
int lw_carrier(const char *n) { int p = portof(n); tick(); if (p < 0 || !P[p].exists || P[p].admin_down) return -1; return P[p].carrier; }
int lw_ifname(int unit, int port, char name[16]) { if (unit != 1 || port < 0 || port >= NP || !P[port].exists) return -1; snprintf(name, 16, "eth%d", port); return 0; }
int lw_report(int unit, int port, int link, int speed, int duplex)
{
	tick();
	if (link && unit == 1 && port >= 0 && port < NP && P[port].report_fail) { P[port].report_fail--; return -EINTR; }
	drv_report(0, unit, port, link, speed, duplex);
	return 0;
}
void lw_netdev_speed(const char *n, int *sp, int *du) { int p = portof(n); if (p >= 0 && P[p].carrier) { *sp = P[p].mac_speed; *du = P[p].mac_full; } }
void lw_emit(const char *line)
{
	size_t l = strlen(logbuf);
	nlog++;
	snprintf(logbuf + l, sizeof(logbuf) - l, "%lld %s\n", now, line);
}

static void reset(void)
{
	memset(P, 0, sizeof(P)); now = 0; nr = 0; logbuf[0] = 0; nlog = 0; stop_at = 30000;	/* a safety stop */
	 sw_phase = 300; sw_next = 300;
	lw_tokens = 20; lw_tok_ms = -1; lw_dropped = 0;
	for (int p = 0; p < NP; p++) { P[p].exists = 1; P[p].last_up = 1; P[p].last_t = -1; P[p].carrier = 1; P[p].mac_speed = 1000; P[p].mac_full = 1; P[p].sw_cache = 1; }
	P[3].exists = 0;
}
static void seg(int p, long long at, int up, int speed, int full) { P[p].tl[P[p].ntl++] = (struct seg){ at, up, speed, full }; }
static int run(int argc, ...)	/* lw_main with these arguments */
{
	char *av[16]; va_list ap; int i;
	av[0] = "linkwatch";
	va_start(ap, argc);
	for (i = 1; i <= argc && i < 15; i++) av[i] = va_arg(ap, char *);
	va_end(ap);
	av[i] = NULL;
	sw_next = sw_phase;
	return lw_main(i, av);
}
static int nrep(int src, int link) { int k = 0; for (int i = 0; i < nr; i++) if (R[i].src == src && (link < 0 || R[i].link == link)) k++; return k; }
static struct rep *rep(int src, int idx) { for (int i = 0; i < nr; i++) if (R[i].src == src && idx-- == 0) return &R[i]; return NULL; }
static int count(const char *s) { int k = 0; for (const char *q = logbuf; (q = strstr(q, s)); q++) k++; return k; }

#define CHECK(c, ...) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d ", __func__, __LINE__); printf(__VA_ARGS__); printf("\n--- log:\n%s---\n", logbuf); } } while (0)

static void t_true_down(void)
{
	reset(); seg(2, 1000, 0, 1000, 1); seg(2, 2500, 1, 1000, 1); sw_phase = 600;
	CHECK(run(3, "-t", "5", "eth2:1:2") == 0, "rc");
	struct rep *r = rep(0, 0);
	CHECK(nrep(0, -1) == 1 && r && r->link == 0 && r->unit == 1 && r->port == 2, "helper reports %d", nrep(0, -1));
	CHECK(r && r->t - 1000 <= 50, "down after %lld ms", r ? r->t - 1000 : -1);
	CHECK(nrep(1, 1) == 1, "swmdk up reports %d", nrep(1, 1));
	CHECK(count("carrier back") == 1, "carrier back %d", count("carrier back"));
	CHECK(P[2].carrier == 1 && P[2].mac_speed == 1000, "carrier %d mac %d", P[2].carrier, P[2].mac_speed);
}
static void t_second_loss_after_recovery(void)
{
	reset(); seg(2, 1000, 0, 1000, 1); seg(2, 2500, 1, 1000, 1); seg(2, 5000, 0, 1000, 1); seg(2, 6500, 1, 1000, 1);
	sw_phase = 600;
	run(3, "-t", "9", "eth2:1:2");
	CHECK(nrep(0, 0) == 2 && rep(0, 1) && rep(0, 1)->t - 5000 <= 50, "helper downs %d", nrep(0, 0));
	CHECK(count("carrier back") == 2 && P[2].carrier == 1, "carrier back %d carrier %d", count("carrier back"), P[2].carrier);
}
static void t_latch_glitch_ignored(void)
{
	reset(); seg(2, 1000, 0, 1000, 1); seg(2, 1005, 1, 1000, 1);	/* shorter than a poll */
	run(3, "-t", "4", "eth2:1:2");
	CHECK(nrep(0, -1) == 0 && nrep(1, -1) == 0 && P[2].carrier == 1, "reports %d/%d carrier %d", nrep(0, -1), nrep(1, -1), P[2].carrier);
}
static void t_false_down_undone(void)
{
	reset(); seg(2, 1000, 0, 1000, 1); seg(2, 1060, 1, 1000, 1); sw_phase = 600;	/* swmdk scans at 600, 1600: misses it */
	run(3, "-t", "6", "eth2:1:2");
	CHECK(nrep(1, -1) == 0, "swmdk reported %d", nrep(1, -1));
	CHECK(nrep(0, 0) == 1 && nrep(0, 1) == 1, "helper %d down %d up", nrep(0, 0), nrep(0, 1));
	struct rep *u = rep(0, 1);
	CHECK(u && u->t - 1060 >= 1500 && u->t - 1060 < 1600, "undo at %lld", u ? u->t : -1);
	CHECK(P[2].carrier == 1 && P[2].mac_speed == 1000 && P[2].mac_full == 1, "carrier %d mac %d/%d", P[2].carrier, P[2].mac_speed, P[2].mac_full);
}
static void t_undo_uses_phy_speed(void)
{
	reset(); seg(2, 1000, 0, 1000, 1); seg(2, 1060, 1, 100, 0); sw_phase = 600;	/* renegotiated to 100 half */
	run(3, "-t", "6", "eth2:1:2");
	struct rep *u = rep(0, 1);
	CHECK(u && u->link == 1 && u->speed == 100 && u->full == 0, "undo %d/%d", u ? u->speed : -1, u ? u->full : -1);
	CHECK(P[2].carrier == 1 && P[2].mac_speed == 100 && P[2].mac_full == 0, "mac %d/%d", P[2].mac_speed, P[2].mac_full);
}
static void t_swmdk_saw_it_no_undo(void)
{
	reset(); seg(2, 1000, 0, 1000, 1); seg(2, 1700, 1, 1000, 1); sw_phase = 1300;	/* scan at 1300 sees it down */
	run(3, "-t", "5", "eth2:1:2");
	CHECK(nrep(0, 1) == 0 && nrep(1, 1) == 1 && count("carrier back") == 1, "helper ups %d swmdk ups %d", nrep(0, 1), nrep(1, 1));
	CHECK(P[2].carrier == 1, "carrier %d", P[2].carrier);
}
static void t_stays_down(void)
{
	reset(); seg(2, 1000, 0, 1000, 1);
	run(3, "-t", "6", "eth2:1:2");
	CHECK(nrep(0, 0) == 1 && nrep(0, 1) == 0 && P[2].carrier == 0, "helper %d/%d carrier %d", nrep(0, 0), nrep(0, 1), P[2].carrier);
}
static void t_two_members(void)
{
	reset(); seg(1, 1000, 0, 1000, 1); seg(1, 2500, 1, 1000, 1); sw_phase = 600;
	run(4, "-t", "4", "eth1:1:1", "eth2:1:2");
	CHECK(nrep(0, -1) == 1 && rep(0, 0)->port == 1, "reports %d", nrep(0, -1));
	CHECK(P[1].carrier == 1 && P[2].carrier == 1, "carriers %d %d", P[1].carrier, P[2].carrier);
}
static void t_dry_never_sends(void)
{
	/* a glitch the helper sees, then something else turns carrier off with the PHY up: in dry mode no undo */
	reset(); seg(2, 1000, 0, 1000, 1); seg(2, 1200, 1, 1000, 1); P[2].ext_down_at = 1100; sw_phase = 600;
	run(4, "-n", "-t", "5", "eth2:1:2");
	CHECK(nrep(0, -1) == 0, "helper sent %d", nrep(0, -1));
	CHECK(strstr(logbuf, "reported down (unit 1 port 2, dry 0") != NULL, "no dry line");
	CHECK(P[2].carrier == 0, "carrier %d", P[2].carrier);
}
static void t_read_failure_while_down(void)
{
	/* a true loss, then MII reads fail for 3 s: no undo while the PHY cannot be read */
	reset(); seg(2, 1000, 0, 1000, 1); P[2].fail_from = 1200; P[2].fail_to = 4200; P[2].fail_bmsr_only = 1;
	run(3, "-t", "6", "eth2:1:2");
	CHECK(nrep(0, 0) == 1 && nrep(0, 1) == 0 && P[2].carrier == 0, "helper %d/%d carrier %d", nrep(0, 0), nrep(0, 1), P[2].carrier);
}
static void t_read_failure_while_up(void)
{
	reset(); P[2].fail_from = 1000; P[2].fail_to = 2000;
	run(3, "-t", "3", "eth2:1:2");
	CHECK(nrep(0, -1) == 0 && P[2].carrier == 1, "reports %d", nrep(0, -1));
}
static void t_stop_with_false_down_pending(void)
{
	/* B1: SIGTERM 500 ms after the PHY came back, before the undo: the helper reports up on its way out */
	reset(); seg(2, 1000, 0, 1000, 1); seg(2, 1060, 1, 1000, 1); sw_phase = 600; stop_at = 1560;
	run(1, "eth2:1:2");
	CHECK(nrep(0, 0) == 1 && nrep(0, 1) == 1 && rep(0, 1)->t < 1700, "helper %d/%d", nrep(0, 0), nrep(0, 1));
	CHECK(P[2].carrier == 1 && strstr(logbuf, "stopping with our down pending") != NULL, "carrier %d", P[2].carrier);
}
static void t_stop_while_really_down(void)
{
	reset(); seg(2, 1000, 0, 1000, 1); stop_at = 1500;
	run(1, "eth2:1:2");
	CHECK(nrep(0, 1) == 0 && P[2].carrier == 0, "helper ups %d", nrep(0, 1));
}
static void t_adopt_at_start(void)
{
	/* a previous instance died between its down and its undo: PHY up, carrier 0, swmdk thinks up */
	reset(); P[2].carrier = 0;
	run(3, "-t", "4", "eth2:1:2");
	CHECK(nrep(0, 1) == 1 && rep(0, 0)->t >= 1500 && P[2].carrier == 1, "helper ups %d carrier %d", nrep(0, 1), P[2].carrier);
	CHECK(strstr(logbuf, "taken over as pending") != NULL, "no adopt line");
}
static void t_admin_down_not_undone(void)
{
	reset(); seg(2, 1000, 0, 1000, 1); seg(2, 1060, 1, 1000, 1); sw_phase = 600; P[2].fail_to = 0;
	/* the glitch is seen, then the netdev goes admin-down (carrier unreadable) before the undo */
	struct member m; parse_member("eth2:1:2", &m); lw_phy_id(&m);
	for (now = 0; now < 1300; now += 20) lw_step(&m, 0, 1500);
	P[2].admin_down = 1;
	for (; now < 5000; now += 20) lw_step(&m, 0, 1500);
	CHECK(nrep(0, 1) == 0 && count("carrier unreadable") == 1, "ups %d unreadable lines %d", nrep(0, 1), count("carrier unreadable"));
}
static void t_log_rate_limit(void)
{
	/* a link flapping every 100 ms for 10 s, carrier turned back on by something else each time */
	reset();
	for (int i = 0; i < 8; i++) { seg(2, 1000 + i * 100, (i & 1), 1000, 1); }
	struct member m; parse_member("eth2:1:2", &m); lw_phy_id(&m);
	for (now = 0; now < 12000; now += 20) {
		int phase = (int)((now / 100) & 1);
		P[2].ntl = 0; seg(2, 0, phase, 1000, 1);
		if (phase) P[2].carrier = 1;
		lw_step(&m, 0, 1500);
	}
	CHECK(nlog <= 20 + 12 + 1, "%d lines in 12 s", nlog);
	CHECK(strstr(logbuf, "lines suppressed") != NULL, "no suppressed count");
}
static void t_driver_first(void)
{
	/* something else turned carrier off just before the PHY dropped: no report of ours */
	reset(); P[2].ext_down_at = 900; seg(2, 1000, 0, 1000, 1); seg(2, 2500, 1, 1000, 1); sw_phase = 600;
	run(3, "-t", "4", "eth2:1:2");
	CHECK(nrep(0, -1) == 0, "helper sent %d", nrep(0, -1));
}
static void t_flap_during_undo(void)
{
	/* a false down, then the PHY drops again before the undo: the undo waits for a new 1.5 s stretch */
	reset(); seg(2, 1000, 0, 1000, 1); seg(2, 1060, 1, 1000, 1); seg(2, 2000, 0, 1000, 1); seg(2, 2100, 1, 1000, 1);
	sw_phase = 1800;	/* scans at 1800, 2800: never inside a down stretch */
	run(3, "-t", "6", "eth2:1:2");
	struct rep *u = rep(0, 1);
	CHECK(nrep(1, -1) == 0, "swmdk reported %d", nrep(1, -1));
	CHECK(u && u->link == 1 && u->t - 2100 >= 1500, "undo at %lld", u ? u->t : -1);
	CHECK(P[2].carrier == 1, "carrier %d", P[2].carrier);
}
static void t_unresolved_speed_fallback(void)
{
	/* R1: the PHY's speed does not resolve (LPA reads 0): the undo uses the netdev's speed from before our down */
	reset(); P[2].mac_speed = 100; P[2].mac_full = 1;
	seg(2, 1000, 0, 100, 1); seg(2, 1060, 1, 100, 1); sw_phase = 600;
	P[2].lpa_zero = 1;
	run(3, "-t", "6", "eth2:1:2");
	struct rep *u = rep(0, 1);
	CHECK(u && u->link == 1 && u->speed == 100 && u->full == 1, "undo %d/%d", u ? u->speed : -1, u ? u->full : -1);
	CHECK(P[2].carrier == 1 && count("PHY speed unresolved") == 1, "carrier %d fallback lines %d", P[2].carrier, count("PHY speed unresolved"));
}
static void t_failed_up_report_retried(void)
{
	/* R5: the first up report fails; the member stays pending and the next poll sends it again */
	reset(); seg(2, 1000, 0, 1000, 1); seg(2, 1060, 1, 1000, 1); sw_phase = 600; P[2].report_fail = 1;
	run(3, "-t", "6", "eth2:1:2");
	CHECK(nrep(0, 1) == 1 && P[2].carrier == 1 && count("rc -4") == 1, "ups %d carrier %d", nrep(0, 1), P[2].carrier);
}
static void t_stop_admin_down_pending(void)
{
	/* R2: a false down pending, the member goes admin-down, then the helper stops: it reports up anyway */
	reset(); seg(2, 1000, 0, 1000, 1); seg(2, 1060, 1, 1000, 1); sw_phase = 600; stop_at = 1700;
	P[2].ext_down_at = 0;
	struct member m; parse_member("eth2:1:2", &m); lw_phy_id(&m);
	for (now = 0; now < 1300; now += 20) lw_step(&m, 0, 1500);
	P[2].admin_down = 1;
	CHECK(m.reported == 1, "not pending");
	m.up_since = 0;
	CHECK(lw_finish(&m, 0) == 0 && nrep(0, 1) == 1 && P[2].carrier == 1, "finish: ups %d carrier %d", nrep(0, 1), P[2].carrier);
}
static void t_stop_during_short_down(void)
{
	/* R4: a 300 ms real down, SIGTERM 100 ms into it, swmdk's scans miss it: the grace poll reports the return */
	reset(); seg(2, 1000, 0, 1000, 1); seg(2, 1300, 1, 1000, 1); sw_phase = 700; stop_at = 1100;
	run(1, "eth2:1:2");
	CHECK(nrep(1, -1) == 0, "swmdk reported %d", nrep(1, -1));
	CHECK(nrep(0, 0) == 1 && nrep(0, 1) == 1 && P[2].carrier == 1, "helper %d/%d carrier %d", nrep(0, 0), nrep(0, 1), P[2].carrier);
	CHECK(now < 1100 + 3100, "grace took until %lld", now);
}
static void t_stop_during_long_down(void)
{
	/* stop during a long down: the grace ends once the PHY has been down 1.2 s; swmdk has it cached as down */
	reset(); seg(2, 1000, 0, 1000, 1); sw_phase = 700; stop_at = 1100;
	run(1, "eth2:1:2");
	CHECK(nrep(0, 1) == 0 && P[2].sw_cache == 0 && now <= 1100 + 1400, "ups %d swmdk cache %d now %lld", nrep(0, 1), P[2].sw_cache, now);
	CHECK(count("its return is left to the driver") == 1, "no hand-over line");
}
static void t_junk_bmsr_reads(void)
{
	/* N1: BMSR reads of 0x0000 (a broken read) while the link is up are not a loss */
	reset(); P[2].junk_from = 1000; P[2].junk_to = 1300;
	run(3, "-t", "3", "eth2:1:2");
	CHECK(nrep(0, -1) == 0 && P[2].carrier == 1, "reports %d", nrep(0, -1));
}
static void t_adopt_needs_two_reads(void)
{
	/* carrier 0 at start and the PHY drops between the two reads: not taken over */
	reset(); P[2].carrier = 0; P[2].sw_cache = 0; seg(2, 3, 0, 1000, 1); seg(2, 4000, 1, 1000, 1);	/* reads at 2 and 4 ms */
	run(3, "-t", "1", "eth2:1:2");
	CHECK(strstr(logbuf, "taken over as pending") == NULL, "adopted");
}
static void t_gone_resets_undo_timer(void)
{
	/* a pending member goes admin-down for 1 s and comes back without carrier: the undo waits a full 1.5 s again */
	reset(); seg(2, 1000, 0, 1000, 1); seg(2, 1060, 1, 1000, 1); sw_phase = 600;
	struct member m; parse_member("eth2:1:2", &m); lw_phy_id(&m);
	for (now = 0; now < 2000; now += 20) lw_step(&m, 0, 1500);
	P[2].admin_down = 1;
	for (; now < 3000; now += 20) lw_step(&m, 0, 1500);
	P[2].admin_down = 0;
	long long back = now;
	for (; now < 6000; now += 20) lw_step(&m, 0, 1500);
	struct rep *u = rep(0, 1);
	CHECK(u && u->t - back >= 1400, "undo %lld ms after the return", u ? u->t - back : -1);
}
static void t_phy_speed_table(void)
{
	struct { int bmcr, c9, s10, adv, lpa, ok, sp, du; } T[] = {
		{ 0x2100, 0, 0, 0, 0, 0, 100, 1 },		/* forced 100 full */
		{ 0x2000, 0, 0, 0, 0, 0, 100, 0 },		/* forced 100 half */
		{ 0x0140, 0, 0, 0, 0, 0, 1000, 1 },		/* forced 1000 full */
		{ 0x0100, 0, 0, 0, 0, 0, 10, 1 },		/* forced 10 full */
		{ 0x0000, 0, 0, 0, 0, -1, 0, 0 },		/* a read of 0: unknown */
		{ 0x1140, 0x0300, 0x0c00, 0x1e1, 0x41e1, 0, 1000, 1 },	/* AN 1000 full */
		{ 0x1140, 0x0100, 0x0400, 0x1e1, 0x41e1, 0, 1000, 0 },	/* AN 1000 half */
		{ 0x1140, 0x0200, 0x0000, 0x1e1, 0x4101, 0, 100, 1 },	/* AN 100 full */
		{ 0x1140, 0x0200, 0x0000, 0x0a1, 0x4081, 0, 100, 0 },	/* AN 100 half */
		{ 0x1140, 0x0200, 0x0000, 0x061, 0x4041, 0, 10, 1 },	/* AN 10 full */
		{ 0x1140, 0x0200, 0x0000, 0x021, 0x4021, 0, 10, 0 },	/* AN 10 half */
		{ 0x1140, 0x0200, 0x0000, 0x1e1, 0x0000, -1, 0, 0 },	/* AN, nothing in common */
	};
	for (unsigned i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
		tbl_regs[0] = T[i].bmcr; tbl_regs[9] = T[i].c9; tbl_regs[10] = T[i].s10; tbl_regs[4] = T[i].adv; tbl_regs[5] = T[i].lpa;
		struct member m; memset(&m, 0, sizeof(m)); strcpy(m.ifname, "tbl");
		int sp = 0, du = 0, rc = lw_phy_speed(&m, &sp, &du);
		CHECK(rc == T[i].ok && (rc || (sp == T[i].sp && du == T[i].du)), "row %u: rc %d %d/%d", i, rc, sp, du);
	}
}
static void t_admin_down_at_start(void)
{
	reset(); P[2].admin_down = 1;
	CHECK(run(3, "-t", "1", "eth2:1:2") == 0, "an admin-down member refused");
}
static void t_parse(void)
{
	struct member m;
	CHECK(parse_member("eth2:1:23", &m) == 0 && m.unit == 1 && m.port == 23, "port 23");
	CHECK(parse_member("eth2:1:24", &m) != 0, "port 24");
	CHECK(parse_member("eth2:0:0", &m) == 0, "unit 0 port 0");
	CHECK(parse_member("eth2:1:+2", &m) != 0, "signed");
	CHECK(parse_member("0123456789abcdef:1:2", &m) != 0, "16-character name");
}
static void t_args(void)
{
	reset();
	CHECK(run(1, "eth2") == 2, "no colons");
	CHECK(run(1, "eth3:1:3") == 2, "missing netdev");
	CHECK(run(1, "eth2:2:2") == 2, "unit 2");
	CHECK(run(1, "eth2:1:24") == 2, "port 24");
	CHECK(run(1, "eth2::2") == 2, "empty unit");
	CHECK(run(1, "eth2:1:") == 2, "empty port");
	CHECK(run(1, "eth2:1:-0") == 2, "signed port");
	CHECK(run(1, "eth2:1:1") == 2, "pair names another interface");
	reset();
	CHECK(run(4, "-t", "1", "eth1:1:1", "eth2:1:3") == 0 && strstr(logbuf, "eth2: refused, unit 1 port 3") != NULL
	      && strstr(logbuf, "start: eth1 unit 1 port 1") != NULL && strstr(logbuf, "start: eth2") == NULL,
	      "one refused member: the other still watched, the refusal logged");
	reset();
	CHECK(run(1, "eth2:1:1") == 2 && strstr(logbuf, "no member left to watch") != NULL, "none left: logged, exit 2");
	reset();
	CHECK(run(3, "-i", "1", "eth2:1:2") == 2, "interval 1");
	CHECK(run(3, "-t", "abc", "eth2:1:2") == 2, "-t abc");
	CHECK(run(0) == 2, "no member");
	CHECK(nrep(0, -1) == 0, "a refused start sent %d reports", nrep(0, -1));
}

int main(void)
{
	t_true_down(); t_second_loss_after_recovery(); t_latch_glitch_ignored(); t_false_down_undone();
	t_undo_uses_phy_speed(); t_swmdk_saw_it_no_undo(); t_stays_down(); t_two_members(); t_dry_never_sends();
	t_read_failure_while_down(); t_read_failure_while_up(); t_stop_with_false_down_pending(); t_stop_while_really_down();
	t_adopt_at_start(); t_admin_down_not_undone(); t_log_rate_limit(); t_driver_first(); t_flap_during_undo();
	t_unresolved_speed_fallback(); t_failed_up_report_retried(); t_stop_admin_down_pending(); t_stop_during_short_down();
	t_stop_during_long_down(); t_junk_bmsr_reads(); t_adopt_needs_two_reads(); t_gone_resets_undo_timer(); t_phy_speed_table();
	t_admin_down_at_start(); t_parse(); t_args();
	printf("%d checks, %d failed\n", checks, fails);
	return fails != 0;
}
