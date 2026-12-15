/* linkwatch: early link-loss reporter for LAG members on a BCM63138 Technicolor router (stock bcm_enet, swmdk).
 *
 * The stock driver hears of a lost link from swmdk's once-a-second PHY scan (0-1 s late). This helper polls the PHY
 * status register (BMSR) of each member every INTERVAL ms and, when two reads in a row show the link bit (0x0004)
 * clear while the netdev still has carrier, sends the report swmdk would send: SIOCETHSWCTLOPS ETHSWLINKSTATUS (type
 * set, link 0) on "bcmsw", which runs the driver's link_change_handler at once (carrier off, the driver's "Link DOWN"
 * line). Link up is left to swmdk.
 *
 * False downs. swmdk keeps the last state it saw per port and reports changes only. Our polling also clears BMSR's
 * latched-low link bit, so swmdk misses short glitches. If the PHY reads up again after our down report and carrier
 * stays off for UNDO ms, swmdk never saw the loss and will not report up: the helper reports up itself, with the speed
 * and duplex resolved from the PHY's registers (as swmdk does; if they do not resolve, the netdev's speed and duplex
 * from before our down). A failed up report is retried at the next poll. When the helper stops (SIGTERM, SIGINT,
 * SIGHUP, -t) with such a member pending it reports up at once if the PHY is up (also when the netdev is admin-down);
 * if the PHY is still down it keeps polling for up to 3 s until carrier is back, the PHY is up (then it reports up),
 * or the PHY has been down for 1.2 s (swmdk has then scanned it and will report the return). A member found at start
 * with the PHY up and no carrier is taken over as pending (a previous instance may have died between its down and its
 * undo); nothing else on this firmware holds carrier off with the PHY up, so this cannot override another owner.
 *
 * Layouts (stock MR21.1 bcm_enet a32522fc...; MR22.1 bcm_enet 25956f1f is the same code; read on 20 Nov 2026):
 *   SIOCETHCTLOPS 0x89FB on the member, 80-byte request: op@0, val@12, sub_port@16, phy_addr@20, phy_reg@24, flags@28.
 *     op 21 ETHGETPHYID: phy_addr and flags of the netdev's PHY (sub_port -1 = a crossbar's active PHY);
 *     op 5 ETHGETMIIREG: val = register phy_reg of that PHY.
 *   SIOCETHSWCTLOPS 0x89FD on "bcmsw", 456-byte request: op@0, unit@8, port@12, type@28, status@36, speed@256,
 *     duplex@260, ifname@292. op 44 ETHSWLINKSTATUS with type 3 (set): link, speed (Mbit/s), duplex (1 = full).
 *     op 55 ETHSWGETIFNAME: the netdev name of (unit, port); used to refuse a member whose pair names another port
 *     (logged; the other members are still watched, and with none left the helper exits 2).
 *   The SF2 Link Status Summary register is no early source: it follows the driver's state (it went down at our
 *   report with the PHY up, and at a real loss only with the driver's report; DJA0231, 20 Nov 2026).
 *
 * Usage: linkwatch [-n] [-v] [-i INTERVAL_MS] [-u UNDO_MS] [-t SECS] IF:UNIT:PORT [IF:UNIT:PORT ...]
 *        linkwatch -p IF[:UNIT:PORT]   prints the PHY address, flags, BMSR and resolved speed (nothing is sent)
 *   -n observe only (log the losses, send nothing; note that the polling still clears BMSR's latch for swmdk);
 *   -v also log to stdout; -t run for SECS (default: until SIGTERM/SIGINT/SIGHUP).
 * Logs go to /dev/kmsg ("linkwatch: ..."), at most a burst of 20 lines and then one a second.
 * On a DJA0231 the polling costs ~0.5 % of one core for two members at 20 ms: the process's own utime+stime from
 * /proc/PID/stat over 10 s (system-wide busy varied 2-15 % with other daemons, so it does not resolve this).
 * Crash safety: the stock core handler (/sbin/core-handler) reboots the router after any core dump whose binary is
 * not in system.@coredump[0].reboot_exceptions. main() makes the process non-dumpable first (PR_SET_DUMPABLE 0), so
 * a crash ends the helper alone: the kernel skips the dump before the core pattern is used (DJA0231, 20 Nov 2026: a
 * non-dumpable SIGSEGV reached no handler, a dumpable one did). procd's core limit would not help (pipe patterns
 * ignore RLIMIT_CORE).
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 JohnsterID
 */
#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define MAXM 8
#define BMSR_LINK 0x0004

struct member {
	char ifname[16];
	int unit, port;
	int phy_addr, flags;	/* from ETHGETPHYID */
	int reported;		/* 1: our down report is pending (carrier off, swmdk may not know) */
	long long up_since;	/* ms when the PHY was first read up after our report, 0 = not yet */
	int gone;		/* carrier unreadable (netdev gone or down): logged once */
	int speed, duplex;	/* the netdev's, saved before our down (fallback for the undo) */
	int fallback_logged;
};

/* I/O: the real implementations at the end; the host test harnesses provide their own or wrap these. */
long long lw_now_ms(void);
int lw_phy_id(struct member *m);			/* 0 ok */
int lw_mii(struct member *m, int reg);			/* 0..0xffff, or -1 */
int lw_carrier(const char *ifname);			/* 1, 0, or -1 */
int lw_ifname(int unit, int port, char name[16]);	/* 0 ok */
void lw_netdev_speed(const char *ifname, int *speed, int *duplex);	/* sets only what it can read */
int lw_report(int unit, int port, int link, int speed, int duplex);	/* 0 or -errno */
void lw_emit(const char *line);				/* one log line, no newline */
void lw_sleep(const struct timespec *ts);		/* the poll interval */

int lw_verbose;
static volatile sig_atomic_t stop;
static void on_sig(int s) { (void)s; stop = 1; }

/* log with a token bucket: a burst of 20 lines, then one a second; suppressed lines are counted */
static double lw_tokens = 20;
static long long lw_tok_ms = -1;
static int lw_dropped;
void lw_log(const char *fmt, ...)
{
	char b[300], o[340];
	va_list ap;
	long long t = lw_now_ms();

	if (lw_tok_ms >= 0)
		lw_tokens += (double)(t - lw_tok_ms) / 1000.0;
	if (lw_tokens > 20)
		lw_tokens = 20;
	lw_tok_ms = t;
	if (lw_tokens < 1) {
		lw_dropped++;
		return;
	}
	lw_tokens -= 1;
	va_start(ap, fmt);
	vsnprintf(b, sizeof(b), fmt, ap);
	va_end(ap);
	if (lw_dropped) {
		snprintf(o, sizeof(o), "%s (%d lines suppressed)", b, lw_dropped);
		lw_dropped = 0;
		lw_emit(o);
	} else {
		lw_emit(b);
	}
}

/* BMSR, or -1 for a failed read or a value no PHY returns (all zeros, all ones) */
static int lw_bmsr(struct member *m)
{
	int v = lw_mii(m, 1);
	return (v <= 0 || v == 0xffff) ? -1 : v;
}

/* speed and duplex the PHY has negotiated (IEEE 802.3 clause 28/40 resolution), 0 ok, -1 unknown */
int lw_phy_speed(struct member *m, int *speed, int *duplex)
{
	int bmcr = lw_mii(m, 0), c9, s10, adv, lpa, c;

	if (bmcr <= 0 || bmcr == 0xffff)
		return -1;	/* 0 would mean forced 10/half: taken as a failed read */
	if (!(bmcr & 0x1000)) {	/* autonegotiation off: forced */
		*speed = (bmcr & 0x0040) ? 1000 : (bmcr & 0x2000) ? 100 : 10;
		*duplex = !!(bmcr & 0x0100);
		return 0;
	}
	c9 = lw_mii(m, 9);
	s10 = lw_mii(m, 10);
	if (c9 >= 0 && s10 >= 0 && s10 != 0xffff) {
		if ((c9 & 0x0200) && (s10 & 0x0800)) { *speed = 1000; *duplex = 1; return 0; }
		if ((c9 & 0x0100) && (s10 & 0x0400)) { *speed = 1000; *duplex = 0; return 0; }
	}
	adv = lw_mii(m, 4);
	lpa = lw_mii(m, 5);
	if (adv < 0 || lpa < 0 || lpa == 0xffff)
		return -1;
	c = adv & lpa;
	if (c & 0x0100) { *speed = 100; *duplex = 1; return 0; }
	if (c & 0x0080) { *speed = 100; *duplex = 0; return 0; }
	if (c & 0x0040) { *speed = 10; *duplex = 1; return 0; }
	if (c & 0x0020) { *speed = 10; *duplex = 0; return 0; }
	return -1;
}

/* report up for a pending member whose PHY is up; 0 when sent */
static int lw_undo(struct member *m, const char *why, long long elapsed)
{
	int sp, du, rc;
	const char *src = "PHY";

	if (lw_phy_speed(m, &sp, &du)) {
		sp = m->speed;
		du = m->duplex;
		src = "saved";
		if (!m->fallback_logged)
			lw_log("%s: PHY speed unresolved, using the netdev's %d/%s from before our down", m->ifname, sp,
			       du ? "full" : "half");
		m->fallback_logged = 1;
	}
	rc = lw_report(m->unit, m->port, 1, sp, du);
	lw_log("%s %s: reported up %d/%s (%s) after %lld ms with the PHY up and no carrier (rc %d, carrier now %d)",
	       m->ifname, why, sp, du ? "full" : "half", src, elapsed, rc, lw_carrier(m->ifname));
	if (rc)
		return -1;	/* still pending: retried at the next poll */
	m->reported = 0;
	m->up_since = 0;
	m->fallback_logged = 0;
	return 0;
}

/* One poll of one member: the decision logic. */
void lw_step(struct member *m, int dry, long long undo_ms)
{
	int a, b, c, rc;

	c = lw_carrier(m->ifname);
	if (c < 0) {
		if (!m->gone)
			lw_log("%s: carrier unreadable (netdev gone or down), not watched until it returns", m->ifname);
		m->gone = 1;
		m->up_since = 0;
		return;
	}
	if (m->gone) {
		m->gone = 0;
		lw_log("%s: carrier readable again", m->ifname);
	}
	a = lw_bmsr(m);
	if (a < 0)
		return;
	if (!(a & BMSR_LINK)) {
		b = lw_bmsr(m);
		if (b < 0 || (b & BMSR_LINK))
			return;	/* one clear read: BMSR's latch, or a glitch that is over */
		if (!m->reported && c == 1) {
			lw_netdev_speed(m->ifname, &m->speed, &m->duplex);
			rc = dry ? 0 : lw_report(m->unit, m->port, 0, 1000, 1);
			m->reported = 1;
			m->up_since = 0;
			lw_log("%s phy link clear twice, reported down (unit %d port %d, %s %d, carrier now %d)", m->ifname,
			       m->unit, m->port, dry ? "dry" : "rc", rc, lw_carrier(m->ifname));
		} else if (m->reported) {
			m->up_since = 0;	/* down again: the undo waits for a new stretch of link up */
		}
		return;
	}
	if (!m->reported)
		return;
	if (c == 1) {
		m->reported = 0;
		m->up_since = 0;
		lw_log(dry ? "%s PHY up again (dry)" : "%s carrier back (reported up by the driver's own path)", m->ifname);
	} else if (!m->up_since) {
		m->up_since = lw_now_ms();
	} else if (!dry && lw_now_ms() - m->up_since >= undo_ms) {
		lw_undo(m, "our down was false", lw_now_ms() - m->up_since);
	}
}

/* at start: a member with the PHY up (two reads) and no carrier is taken over as pending */
void lw_adopt(struct member *m)
{
	int a = lw_bmsr(m), b;

	if (a < 0 || !(a & BMSR_LINK) || lw_carrier(m->ifname) != 0)
		return;
	b = lw_bmsr(m);
	if (b < 0 || !(b & BMSR_LINK))
		return;
	m->reported = 1;
	m->up_since = lw_now_ms();
	lw_log("%s: PHY up and no carrier at start, taken over as pending (undo armed)", m->ifname);
}

/* at exit: never leave a false down behind */
int lw_finish(struct member *m, int dry)	/* 1: still to be watched (the PHY is down) */
{
	int a, c;

	if (dry || !m->reported)
		return 0;
	c = lw_carrier(m->ifname);
	if (c == 1) {
		m->reported = 0;
		return 0;
	}
	a = lw_bmsr(m);
	if (a < 0)
		return 1;
	if (!(a & BMSR_LINK)) {
		if (!m->up_since)	/* reused at stop: the time the PHY was first seen down */
			m->up_since = lw_now_ms();
		if (lw_now_ms() - m->up_since >= 1200) {
			m->reported = 0;	/* swmdk has scanned it down: it reports the return */
			lw_log("%s: stopping with the PHY down for 1.2 s, its return is left to the driver's own path", m->ifname);
			return 0;
		}
		return 1;
	}
	m->up_since = 0;
	/* PHY up, carrier off or unreadable (admin-down): report up now */
	return lw_undo(m, "stopping with our down pending", 0) ? 1 : 0;
}

static int parse_uint(const char *s, size_t n, int max, int *out)
{
	long v = 0;
	size_t i;

	if (n == 0 || n > 6)
		return -1;
	for (i = 0; i < n; i++) {
		if (s[i] < '0' || s[i] > '9')
			return -1;
		v = v * 10 + (s[i] - '0');
	}
	if (v > max)
		return -1;
	*out = (int)v;
	return 0;
}

static int parse_member(const char *s, struct member *m)
{
	const char *c1 = strchr(s, ':'), *c2;
	size_t n;

	if (!c1 || !(c2 = strchr(c1 + 1, ':')))
		return -1;
	n = (size_t)(c1 - s);
	if (n == 0 || n >= sizeof(m->ifname))
		return -1;
	memset(m, 0, sizeof(*m));
	memcpy(m->ifname, s, n);
	if (parse_uint(c1 + 1, (size_t)(c2 - c1 - 1), 1, &m->unit) || parse_uint(c2 + 1, strlen(c2 + 1), 23, &m->port))
		return -1;
	m->speed = 1000;
	m->duplex = 1;
	return 0;
}

static int optnum(const char *s, int min, int max, long *out)
{
	int v;

	if (parse_uint(s, strlen(s), max, &v) || v < min)
		return -1;
	*out = v;
	return 0;
}

static void usage(void)
{
	fprintf(stderr, "usage: linkwatch [-n] [-v] [-i INTERVAL_MS] [-u UNDO_MS] [-t SECS] IF:UNIT:PORT [IF:UNIT:PORT ...]\n"
			"       linkwatch -p IF[:UNIT:PORT]\n");
}

/* the member's (unit, port) must name its own netdev in the driver; a refusal goes to stderr and the kernel log */
static int check_member(struct member *m, int quiet)
{
	char name[16];

	if (lw_phy_id(m)) {	/* an admin-down member is accepted: it is watched once its carrier is readable */
		fprintf(stderr, "%s: no netdev or no PHY\n", m->ifname);
		if (!quiet)
			lw_log("%s: refused, no netdev or no PHY", m->ifname);
		return -1;
	}
	if (lw_ifname(m->unit, m->port, name) || strncmp(name, m->ifname, sizeof(name))) {
		fprintf(stderr, "%s: unit %d port %d is not this interface in the driver\n", m->ifname, m->unit, m->port);
		if (!quiet)
			lw_log("%s: refused, unit %d port %d is not this interface in the driver", m->ifname, m->unit, m->port);
		return -1;
	}
	return 0;
}

int lw_main(int argc, char **argv)
{
	struct member ms[MAXM];
	int n = 0, dry = 0, opt, i, sp = 0, du = 0;
	long interval = 20, undo = 1500, secs = 0;
	long long end = 0;
	const char *probe = NULL;
	struct timespec ts;
	struct sigaction sa;

	optind = 1;
	stop = 0;
	while ((opt = getopt(argc, argv, "nvi:u:t:p:")) != -1) {
		switch (opt) {
		case 'n': dry = 1; break;
		case 'v': lw_verbose = 1; break;
		case 'i': if (optnum(optarg, 5, 1000, &interval)) { usage(); return 2; } break;
		case 'u': if (optnum(optarg, 200, 10000, &undo)) { usage(); return 2; } break;
		case 't': if (optnum(optarg, 1, 86400, &secs)) { usage(); return 2; } break;
		case 'p': probe = optarg; break;
		default: usage(); return 2;
		}
	}
	if (probe) {
		struct member m;
		memset(&m, 0, sizeof(m));
		if (strchr(probe, ':')) {
			if (parse_member(probe, &m) || check_member(&m, 1))
				return 1;
		} else {
			snprintf(m.ifname, sizeof(m.ifname), "%s", probe);
			if (lw_phy_id(&m)) {
				fprintf(stderr, "%s: no PHY id (%s)\n", probe, strerror(errno));
				return 1;
			}
		}
		i = lw_phy_speed(&m, &sp, &du);
		printf("%s phy_addr 0x%x flags 0x%x bmsr 0x%04x carrier %d speed %s%d/%s\n", m.ifname, m.phy_addr, m.flags,
		       lw_mii(&m, 1), lw_carrier(m.ifname), i ? "unresolved " : "", i ? 0 : sp, i ? "-" : du ? "full" : "half");
		return 0;
	}
	if (optind >= argc) {
		usage();
		return 2;
	}
	for (i = optind; i < argc; i++) {
		if (n == MAXM || parse_member(argv[i], &ms[n])) {
			fprintf(stderr, "bad member %s (IF:UNIT:PORT, unit 0-1, port 0-23, at most %d)\n", argv[i], MAXM);
			return 2;
		}
		if (check_member(&ms[n], 0))
			continue;	/* refused and logged: the other members are still watched */
		n++;
	}
	if (!n) {
		lw_log("no member left to watch; exiting");
		return 2;
	}
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_sig;
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);
	if (secs)
		end = lw_now_ms() + secs * 1000LL;
	for (i = 0; i < n; i++)
		lw_log("start: %s unit %d port %d phy 0x%x flags 0x%x, every %ld ms, undo %ld ms%s", ms[i].ifname, ms[i].unit,
		       ms[i].port, ms[i].phy_addr, ms[i].flags, interval, undo, dry ? ", dry" : "");
	if (!dry)
		for (i = 0; i < n; i++)
			lw_adopt(&ms[i]);
	ts.tv_sec = interval / 1000;
	ts.tv_nsec = (interval % 1000) * 1000000L;
	while (!stop && (!end || lw_now_ms() < end)) {
		for (i = 0; i < n; i++)
			lw_step(&ms[i], dry, undo);
		lw_sleep(&ts);
	}
	for (i = 0; i < n; i++)
		if (ms[i].reported)
			ms[i].up_since = 0;
	end = lw_now_ms() + 3000;	/* at most 3 s of grace for members still down */
	for (;;) {
		int left = 0;
		for (i = 0; i < n; i++)
			left += lw_finish(&ms[i], dry);
		if (!left || lw_now_ms() >= end)
			break;
		lw_sleep(&ts);
	}
	for (i = 0; i < n; i++)
		if (ms[i].reported)
			lw_log("%s: stopping with our down still pending", ms[i].ifname);
	lw_log("end");
	return 0;
}

#ifndef LW_TEST
#include <fcntl.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>

#define SIOCETHCTLOPS 0x89FB
#define SIOCETHSWCTLOPS 0x89FD
#ifndef LW_SYSFS
#define LW_SYSFS "/sys/class/net"
#endif
#ifndef LW_KMSG
#define LW_KMSG "/dev/kmsg"
#endif

static int sock = -1;

static int sk(void)
{
	if (sock < 0)
		sock = socket(AF_INET, SOCK_DGRAM, 0);
	return sock;
}

static void put32(unsigned char *b, int off, int v) { memcpy(b + off, &v, 4); }
static int get32(const unsigned char *b, int off) { int v; memcpy(&v, b + off, 4); return v; }

static int do_ioctl(const char *ifname, unsigned long req, unsigned char *data)
{
	struct ifreq ifr;

	memset(&ifr, 0, sizeof(ifr));
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
	ifr.ifr_data = (char *)data;
	return ioctl(sk(), req, &ifr) ? -errno : 0;
}

long long lw_now_ms(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1000LL + t.tv_nsec / 1000000;
}

void lw_sleep(const struct timespec *ts) { nanosleep(ts, NULL); }

int lw_phy_id(struct member *m)
{
	unsigned char r[80];

	memset(r, 0, sizeof(r));
	put32(r, 0, 21);
	put32(r, 16, -1);
	if (do_ioctl(m->ifname, SIOCETHCTLOPS, r))
		return -1;
	m->phy_addr = get32(r, 20);
	m->flags = get32(r, 28);
	return 0;
}

int lw_mii(struct member *m, int reg)
{
	unsigned char r[80];

	memset(r, 0, sizeof(r));
	put32(r, 0, 5);
	put32(r, 16, -1);
	put32(r, 20, m->phy_addr);
	put32(r, 24, reg);
	put32(r, 28, m->flags);
	if (do_ioctl(m->ifname, SIOCETHCTLOPS, r))
		return -1;
	return get32(r, 12) & 0xffff;
}

int lw_carrier(const char *ifname)
{
	char p[80], b[8];
	int fd, k;

	snprintf(p, sizeof(p), LW_SYSFS "/%s/carrier", ifname);
	fd = open(p, O_RDONLY);
	if (fd < 0)
		return -1;
	k = (int)read(fd, b, sizeof(b) - 1);
	close(fd);
	if (k <= 0)
		return -1;	/* EINVAL while the netdev is admin-down */
	return b[0] == '1' ? 1 : b[0] == '0' ? 0 : -1;
}

void lw_netdev_speed(const char *ifname, int *speed, int *duplex)
{
	char p[80], b[16];
	int fd, k, v;

	snprintf(p, sizeof(p), LW_SYSFS "/%s/speed", ifname);
	if ((fd = open(p, O_RDONLY)) >= 0) {
		k = (int)read(fd, b, sizeof(b) - 1);
		close(fd);
		if (k > 0) {
			b[k] = 0;
			v = atoi(b);
			if (v == 10 || v == 100 || v == 1000 || v == 2500 || v == 10000)
				*speed = v;
		}
	}
	snprintf(p, sizeof(p), LW_SYSFS "/%s/duplex", ifname);
	if ((fd = open(p, O_RDONLY)) >= 0) {
		k = (int)read(fd, b, sizeof(b) - 1);
		close(fd);
		if (k >= 4)
			*duplex = strncmp(b, "half", 4) != 0;
	}
}

int lw_ifname(int unit, int port, char name[16])
{
	unsigned char r[456];

	memset(r, 0, sizeof(r));
	put32(r, 0, 55);
	put32(r, 8, unit);
	put32(r, 12, port);
	if (do_ioctl("bcmsw", SIOCETHSWCTLOPS, r))
		return -1;
	memcpy(name, r + 292, 16);
	name[15] = 0;
	return 0;
}

int lw_report(int unit, int port, int link, int speed, int duplex)
{
	unsigned char r[456];

	memset(r, 0, sizeof(r));
	put32(r, 0, 44);
	put32(r, 8, unit);
	put32(r, 12, port);
	put32(r, 28, 3);
	put32(r, 36, link);
	put32(r, 256, speed);
	put32(r, 260, duplex);
	return do_ioctl("bcmsw", SIOCETHSWCTLOPS, r);
}

void lw_emit(const char *line)
{
	char k[360];
	int fd, n;
	struct timespec t;

	if (lw_verbose) {
		clock_gettime(CLOCK_MONOTONIC, &t);
		printf("%ld.%03ld %s\n", (long)t.tv_sec, t.tv_nsec / 1000000, line);
		fflush(stdout);
	}
	fd = open(LW_KMSG, O_WRONLY | O_NONBLOCK | O_APPEND);
	if (fd >= 0) {
		n = snprintf(k, sizeof(k), "linkwatch: %s\n", line);
		if (write(fd, k, (size_t)n) < 0) { /* best effort */ }
		close(fd);
	}
}

/* no core dump, so a crash cannot trigger the stock reboot-on-coredump */
int lw_harden(void) { return prctl(PR_SET_DUMPABLE, 0, 0, 0, 0); }

#ifndef LW_IOTEST
int main(int argc, char **argv)
{
	if (lw_harden())
		fprintf(stderr, "linkwatch: PR_SET_DUMPABLE failed: %s\n", strerror(errno));
	return lw_main(argc, argv);
}
#endif
#endif
