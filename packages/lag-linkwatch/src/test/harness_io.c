/* Host test of linkwatch.c's real I/O layer: the ioctl requests are checked byte by byte against the stock layouts
 * (stock bcm_enet MR21.1, read 20 Nov 2026) by a mock ioctl; sysfs and /dev/kmsg are files in a test directory.
 * Build: cc -Wall -Wextra -Werror -DLW_IOTEST -DLW_SYSFS='"DIR/sys"' -DLW_KMSG='"DIR/kmsg"' -o hio harness_io.c
 * Run: hio DIR  (DIR/sys/eth2/carrier must exist). Exit 0 when all pass.
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 JohnsterID
 */
#include <stdarg.h>
#include <signal.h>
#include <sys/wait.h>
#include <net/if.h>
#include <sys/ioctl.h>
int mock_ioctl(int fd, unsigned long req, ...);
#define ioctl mock_ioctl
#include "../linkwatch.c"
#undef ioctl

static int fails, checks;
#define CHECK(c, ...) do { checks++; if (!(c)) { fails++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)
static int g32(const unsigned char *b, int o) { int v; memcpy(&v, b + o, 4); return v; }
static void p32(unsigned char *b, int o, int v) { memcpy(b + o, &v, 4); }

static int link_up = 1, nset;
static unsigned char lastset[456];
static char lastset_if[IFNAMSIZ];

int mock_ioctl(int fd, unsigned long req, ...)
{
	va_list ap;
	struct ifreq *ifr;
	unsigned char *d;

	(void)fd;
	va_start(ap, req);
	ifr = va_arg(ap, struct ifreq *);
	va_end(ap);
	d = (unsigned char *)ifr->ifr_data;
	if (req == 0x89FB) {	/* SIOCETHCTLOPS, 80 bytes */
		if (strcmp(ifr->ifr_name, "eth2")) { errno = ENODEV; return -1; }
		switch (g32(d, 0)) {
		case 21:
			CHECK(g32(d, 16) == -1, "phyid sub_port %d", g32(d, 16));
			p32(d, 20, 0xa); p32(d, 28, 0);
			return 0;
		case 5: {
			int reg = g32(d, 24);
			CHECK(g32(d, 20) == 0xa && g32(d, 28) == 0 && g32(d, 16) == -1, "mii addr %d flags %d sub %d", g32(d, 20), g32(d, 28), g32(d, 16));
			int v = reg == 1 ? (link_up ? 0x79ed : 0x79c9) : reg == 0 ? 0x1140 : reg == 9 ? 0x0200 : reg == 10 ? 0x3800 : reg == 4 ? 0x01e1 : reg == 5 ? 0x41e1 : 0;
			p32(d, 12, v | 0x5a5a0000);	/* the upper half must be masked off */
			return 0;
		}
		}
		errno = EOPNOTSUPP;
		return -1;
	}
	if (req == 0x89FD) {	/* SIOCETHSWCTLOPS, 456 bytes */
		if (strcmp(ifr->ifr_name, "bcmsw")) { errno = ENODEV; return -1; }
		switch (g32(d, 0)) {
		case 55:
			if (g32(d, 8) == 1 && g32(d, 12) == 2) { memcpy(d + 292, "eth2\0\0\0\0\0\0\0\0\0\0\0x", 16); return 0; }
			errno = EFAULT;
			return -1;
		case 44:
			memcpy(lastset, d, 456);
			snprintf(lastset_if, sizeof(lastset_if), "%s", ifr->ifr_name);
			nset++;
			return 0;
		}
		errno = EOPNOTSUPP;
		return -1;
	}
	errno = ENOTTY;
	return -1;
}

static void wr(const char *dir, const char *rel, const char *s)
{
	char p[300];
	FILE *f;
	snprintf(p, sizeof(p), "%s/%s", dir, rel);
	f = fopen(p, "w");
	if (f) { fputs(s, f); fclose(f); }
}

int main(int argc, char **argv)
{
	struct member m;
	char name[16];
	int sp = 0, du = 0;
	const char *dir = argc > 1 ? argv[1] : ".";

	wr(dir, "kmsg", "");	/* /dev/kmsg exists on the router; the code never creates it */

	CHECK(lw_harden() == 0 && prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) == 0, "not made non-dumpable");
	memset(&m, 0, sizeof(m));
	snprintf(m.ifname, sizeof(m.ifname), "eth2");
	CHECK(lw_phy_id(&m) == 0 && m.phy_addr == 0xa && m.flags == 0, "phy id");
	CHECK(lw_mii(&m, 1) == 0x79ed, "bmsr masked to 16 bits: %x", lw_mii(&m, 1));
	CHECK(lw_phy_speed(&m, &sp, &du) == 0 && sp == 1000 && du == 1, "speed %d/%d", sp, du);
	CHECK(lw_ifname(1, 2, name) == 0 && !strcmp(name, "eth2"), "ifname %s", name);
	CHECK(lw_ifname(1, 3, name) != 0, "ifname of an unknown port");

	CHECK(lw_report(1, 2, 0, 1000, 1) == 0 && nset == 1, "report");
	CHECK(!strcmp(lastset_if, "bcmsw"), "on %s", lastset_if);
	CHECK(g32(lastset, 0) == 44 && g32(lastset, 8) == 1 && g32(lastset, 12) == 2 && g32(lastset, 28) == 3 &&
	      g32(lastset, 36) == 0 && g32(lastset, 256) == 1000 && g32(lastset, 260) == 1,
	      "op %d unit %d port %d type %d link %d speed %d duplex %d", g32(lastset, 0), g32(lastset, 8), g32(lastset, 12),
	      g32(lastset, 28), g32(lastset, 36), g32(lastset, 256), g32(lastset, 260));
	int other = 0;
	for (int i = 0; i < 456; i++)
		if (lastset[i] && !(i < 4 || (i >= 8 && i < 16) || (i >= 28 && i < 32) || (i >= 36 && i < 40) || (i >= 256 && i < 264)))
			other++;
	CHECK(other == 0, "%d stray bytes in the request", other);

	CHECK(lw_report(1, 2, 1, 100, 0) == 0 && g32(lastset, 36) == 1 && g32(lastset, 256) == 100 && g32(lastset, 260) == 0,
	      "up report: link %d speed %d duplex %d", g32(lastset, 36), g32(lastset, 256), g32(lastset, 260));
	for (int i = 40; i < 256; i++)
		if (lastset[i]) { CHECK(0, "stray byte at %d", i); break; }
	wr(dir, "sys/eth2/carrier", "1\n");
	CHECK(lw_carrier("eth2") == 1, "carrier 1");
	wr(dir, "sys/eth2/carrier", "0\n");
	CHECK(lw_carrier("eth2") == 0, "carrier 0");
	wr(dir, "sys/eth2/carrier", "");
	CHECK(lw_carrier("eth2") == -1, "empty carrier (admin down)");
	CHECK(lw_carrier("eth9") == -1, "no netdev");
	wr(dir, "sys/eth2/carrier", "x\n");
	CHECK(lw_carrier("eth2") == -1, "junk carrier is unreadable, not 0");
	wr(dir, "sys/eth2/speed", "100\n"); wr(dir, "sys/eth2/duplex", "half\n");
	sp = 1000; du = 1;
	lw_netdev_speed("eth2", &sp, &du);
	CHECK(sp == 100 && du == 0, "netdev speed %d/%d", sp, du);
	wr(dir, "sys/eth2/speed", "-1\n"); wr(dir, "sys/eth2/duplex", "unknown\n");
	sp = 1000; du = 1;
	lw_netdev_speed("eth2", &sp, &du);
	CHECK(sp == 1000 && du == 1, "unknown netdev speed kept the defaults: %d/%d", sp, du);

	/* lw_main end to end on the real I/O: the link is down, carrier is 1, so one down report is sent */
	wr(dir, "sys/eth2/carrier", "1\n");
	link_up = 0;
	nset = 0;
	char *av[] = { "linkwatch", "-t", "1", "eth2:1:2", NULL };
	CHECK(lw_main(4, av) == 0, "lw_main rc");
	CHECK(nset == 1 && g32(lastset, 36) == 0, "reports %d", nset);
	char *bad[] = { "linkwatch", "eth2:1:3", NULL };
	CHECK(lw_main(2, bad) == 2, "a pair that names another port is refused");

	/* real signals: SIGHUP ends a run without -t cleanly; with -v and stdout a closed pipe SIGPIPE does not kill it */
	link_up = 1;
	wr(dir, "sys/eth2/carrier", "1\n");
	for (int k = 0; k < 2; k++) {
		int fds[2], st = 0;
		if (pipe(fds)) { CHECK(0, "pipe"); break; }
		pid_t c = fork();
		if (c == 0) {
			if (k == 1) { close(fds[0]); dup2(fds[1], 1); } else close(fds[1]);
			char *a0[] = { "linkwatch", "eth2:1:2", NULL };
			char *a1[] = { "linkwatch", "-v", "-t", "1", "eth2:1:2", NULL };
			_exit(k == 0 ? lw_main(2, a0) : lw_main(5, a1));
		}
		close(fds[0]);
		if (k == 0) close(fds[1]);
		usleep(300000);
		if (k == 0) kill(c, SIGHUP);
		waitpid(c, &st, 0);
		if (k == 1) close(fds[1]);
		CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "%s: status 0x%x", k ? "SIGPIPE run" : "SIGHUP run", st);
	}

	char p[300], buf[4096];
	FILE *f;
	size_t k = 0;
	snprintf(p, sizeof(p), "%s/kmsg", dir);
	f = fopen(p, "r");
	if (f) { k = fread(buf, 1, sizeof(buf) - 1, f); fclose(f); }
	buf[k] = 0;
	CHECK(strstr(buf, "linkwatch: start: eth2 unit 1 port 2 phy 0xa") != NULL, "kmsg start line");
	CHECK(strstr(buf, "linkwatch: eth2 phy link clear twice, reported down") != NULL, "kmsg down line");
	CHECK(strstr(buf, "linkwatch: end\n") != NULL, "kmsg end line");
	printf("%d checks, %d failed\n", checks, fails);
	return fails != 0;
}
