// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 JohnsterID
//
// pcrypt-inst: create, delete and list pcrypt instances of kernel AEADs through crypto_user (NETLINK_CRYPTO), for
// kmod-crypto-pcrypt on 20.3.c (Linux 4.1.52), which has no crconf.
//
//   pcrypt-inst add AEAD     e.g. pcrypt-inst add 'rfc4106(gcm(aes))'  -> instance pcrypt(rfc4106(gcm(aes)))
//   pcrypt-inst del AEAD     delete every pcrypt instance of AEAD (busy while an SA uses it; none: exit 0)
//   pcrypt-inst list         the pcrypt instances in /proc/crypto: name (the inner AEAD's), driver, refcnt
//
// A 4.1 pcrypt instance keeps the inner AEAD's name (so that lookups by that name find it) and has the driver name
// pcrypt(<inner driver>). The kernel creates it while answering the request for pcrypt(AEAD), but then answers
// ENOENT (no algorithm of that name appears), so the outcome is read back from /proc/crypto: "add" succeeds when a
// pcrypt(...) driver with the name AEAD is listed. A new pcrypt instance takes the inner AEAD's priority + 100, so
// IPsec SAs created afterwards use it. Exit status: 0 done, 1 failed, 2 busy (del), 64 usage.
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <linux/netlink.h>

#define NETLINK_CRYPTO_ 21
#define CRYPTO_MSG_NEWALG 0x10
#define CRYPTO_MSG_DELALG 0x11
#define CRYPTO_ALG_TYPE_AEAD 0x3
#define CRYPTO_ALG_TYPE_MASK 0xf
#define NAMELEN 64

struct crypto_user_alg {
	char cru_name[NAMELEN];
	char cru_driver_name[NAMELEN];
	char cru_module_name[NAMELEN];
	unsigned int cru_type, cru_mask, cru_refcnt, cru_flags;
};

struct inst {
	char name[NAMELEN], driver[NAMELEN];
	int refcnt;
};

// The pcrypt instances listed in /proc/crypto (at most max).
static int list_pcrypt(struct inst *out, int max)
{
	FILE *f = fopen("/proc/crypto", "r");
	char line[256];
	struct inst cur;
	int n = 0;

	if (!f)
		return -1;
	memset(&cur, 0, sizeof(cur));
	while (fgets(line, sizeof(line), f)) {
		char key[32], val[NAMELEN];

		if (sscanf(line, "%31s : %63s", key, val) != 2) {
			if (line[0] == '\n')
				memset(&cur, 0, sizeof(cur));
			continue;
		}
		if (!strcmp(key, "name"))
			snprintf(cur.name, sizeof(cur.name), "%s", val);
		else if (!strcmp(key, "driver"))
			snprintf(cur.driver, sizeof(cur.driver), "%s", val);
		else if (!strcmp(key, "refcnt")) {
			cur.refcnt = atoi(val);
			if (!strncmp(cur.driver, "pcrypt(", 7) && n < max)
				out[n++] = cur;
		}
	}
	fclose(f);
	return n;
}

static int send_req(int type, const char *driver)
{
	struct {
		struct nlmsghdr h;
		struct crypto_user_alg a;
	} req;
	struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
	char buf[512];
	ssize_t n;
	int fd, err;

	memset(&req, 0, sizeof(req));
	req.h.nlmsg_len = sizeof(req);
	req.h.nlmsg_type = type;
	req.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	req.h.nlmsg_seq = 1;
	snprintf(req.a.cru_driver_name, sizeof(req.a.cru_driver_name), "%s", driver);
	req.a.cru_type = CRYPTO_ALG_TYPE_AEAD;
	req.a.cru_mask = CRYPTO_ALG_TYPE_MASK;
	fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_CRYPTO_);
	if (fd < 0) {
		err = -errno;
		fprintf(stderr, "pcrypt-inst: socket(NETLINK_CRYPTO): %s (is crypto_user loaded?)\n", strerror(-err));
		return err;
	}
	if (sendto(fd, &req, sizeof(req), 0, (struct sockaddr *)&kernel, sizeof(kernel)) < 0) {
		err = -errno;
		close(fd);
		return err;
	}
	n = recv(fd, buf, sizeof(buf), 0);
	close(fd);
	if (n < (ssize_t)(sizeof(struct nlmsghdr) + sizeof(struct nlmsgerr)))
		return -EIO;
	if (((struct nlmsghdr *)buf)->nlmsg_type != NLMSG_ERROR)
		return -EIO;
	return ((struct nlmsgerr *)NLMSG_DATA((struct nlmsghdr *)buf))->error;
}

int main(int argc, char **argv)
{
	struct inst have[32];
	char want[NAMELEN];
	int n, i, err, rc = 0, found = 0;

	if (argc == 2 && !strcmp(argv[1], "list")) {
		n = list_pcrypt(have, 32);
		if (n < 0)
			return 1;
		for (i = 0; i < n; i++)
			printf("%s %s refcnt %d\n", have[i].name, have[i].driver, have[i].refcnt);
		return 0;
	}
	if (argc != 3 || (strcmp(argv[1], "add") && strcmp(argv[1], "del")) ||
	    snprintf(want, sizeof(want), "pcrypt(%s)", argv[2]) >= (int)sizeof(want)) {
		fprintf(stderr, "usage: pcrypt-inst add|del AEAD | list\n");
		return 64;
	}
	/* pcrypt over pcrypt shares the pencrypt/pdecrypt padata instances and can deadlock */
	if (!strncmp(argv[2], "pcrypt(", 7)) {
		fprintf(stderr, "pcrypt-inst: give the inner AEAD, not a pcrypt instance (%s)\n", argv[2]);
		return 64;
	}
	if (!strcmp(argv[1], "add")) {
		n = list_pcrypt(have, 32);
		for (i = 0; i < n; i++)
			if (!strcmp(have[i].name, argv[2]))
				return 0;	/* already there */
		err = send_req(CRYPTO_MSG_NEWALG, want);
		n = list_pcrypt(have, 32);
		for (i = 0; i < n; i++)
			if (!strcmp(have[i].name, argv[2])) {
				printf("pcrypt-inst: %s (%s)\n", want, have[i].driver);
				return 0;
			}
		fprintf(stderr, "pcrypt-inst: %s not created: %s\n", want, strerror(err < 0 ? -err : EIO));
		return 1;
	}
	n = list_pcrypt(have, 32);
	for (i = 0; i < n; i++) {
		if (strcmp(have[i].name, argv[2]))
			continue;
		found = 1;
		err = send_req(CRYPTO_MSG_DELALG, have[i].driver);
		if (err == -EBUSY) {
			fprintf(stderr, "pcrypt-inst: %s is in use (an SA); kept\n", have[i].driver);
			rc = rc ? rc : 2;
		} else if (err) {
			fprintf(stderr, "pcrypt-inst: deleting %s: %s\n", have[i].driver, strerror(-err));
			rc = 1;
		}
	}
	(void)found;
	return rc;
}
