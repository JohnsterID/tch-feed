// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 JohnsterID
// Test-only stand-in for a wpa_supplicant control socket (wifimngr-tch's wifi.bsta tests): STATUS, ATTACH, DISCONNECT,
// PING; after ATTACH it sends SCAN-STARTED (1 s) and CONNECTED (4 s); DISCONNECT answers OK and sends DISCONNECTED.
// MODE pre: COMPLETED from the start, idle: never connects; neither sends SCAN-STARTED or CONNECTED after ATTACH. At
// exit (SIGTERM or after 40 s) it sends TERMINATING to the attached client (a real supplicant that is associated sends
// DISCONNECTED before it; the tests use its absence). SIGKILL sends nothing.
// Commands received are appended to LOG. usage: fake_wpa_ctrl CTRL_PATH LOG [pre|idle]
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t stop;

static void on_term(int sig)
{
	(void)sig;
	stop = 1;
}

int main(int argc, char **argv)
{
	struct sigaction sa = { .sa_handler = on_term };
	struct sockaddr_un a = { .sun_family = AF_UNIX }, cl, att;
	socklen_t al = 0, cll;
	int fd, connected = 0, attached = 0;
	time_t t0 = time(NULL), ta = 0;
	FILE *log;
	char buf[256];

	int quiet = argc > 3;

	if (argc < 3)
		return 2;
	if (quiet && strcmp(argv[3], "pre") && strcmp(argv[3], "idle"))
		return 2;
	if (quiet)
		connected = !strcmp(argv[3], "pre");
	sigaction(SIGTERM, &sa, NULL);	/* no SA_RESTART: select() returns and the loop ends */
	log = fopen(argv[2], "a");
	snprintf(a.sun_path, sizeof(a.sun_path), "%s", argv[1]);
	unlink(a.sun_path);
	fd = socket(AF_UNIX, SOCK_DGRAM, 0);
	if (fd < 0 || bind(fd, (struct sockaddr *)&a, sizeof(a)) < 0)
		return 1;
	while (!stop && time(NULL) - t0 < 40) {
		struct timeval tv = { 0, 200000 };
		fd_set r;
		ssize_t n;

		if (attached == 1 && !quiet && time(NULL) - ta >= 1) {
			const char *m = "<3>CTRL-EVENT-SCAN-STARTED ";
			sendto(fd, m, strlen(m), 0, (struct sockaddr *)&att, al);
			attached = 2;
		}
		if (attached == 2 && time(NULL) - ta >= 4) {
			const char *m = "<3>CTRL-EVENT-CONNECTED - Connection to 02:4c:41:42:00:30 completed [id=0 id_str=]";
			connected = 1;
			sendto(fd, m, strlen(m), 0, (struct sockaddr *)&att, al);
			attached = 3;
		}
		FD_ZERO(&r);
		FD_SET(fd, &r);
		if (select(fd + 1, &r, NULL, NULL, &tv) <= 0)
			continue;
		cll = sizeof(cl);
		n = recvfrom(fd, buf, sizeof(buf) - 1, 0, (struct sockaddr *)&cl, &cll);
		if (n <= 0)
			continue;
		buf[n] = 0;
		if (log) {
			fprintf(log, "%s\n", buf);
			fflush(log);
		}
		if (!strcmp(buf, "STATUS")) {
			const char *m = connected ?
				"bssid=02:4c:41:42:00:30\nfreq=5180\nssid=bh-test\nid=0\nmode=station\npairwise_cipher=CCMP\n"
				"key_mgmt=WPA2-PSK\nwpa_state=COMPLETED\naddress=02:4c:41:42:00:40\n" :
				"wpa_state=SCANNING\naddress=02:4c:41:42:00:40\n";
			sendto(fd, m, strlen(m), 0, (struct sockaddr *)&cl, cll);
		} else if (!strcmp(buf, "ATTACH")) {
			att = cl;
			al = cll;
			attached = 1;
			ta = time(NULL);
			sendto(fd, "OK\n", 3, 0, (struct sockaddr *)&cl, cll);
		} else if (!strcmp(buf, "DISCONNECT")) {
			const char *m = "<3>CTRL-EVENT-DISCONNECTED bssid=02:4c:41:42:00:30 reason=3 locally_generated=1";
			sendto(fd, "OK\n", 3, 0, (struct sockaddr *)&cl, cll);
			connected = 0;
			if (attached)
				sendto(fd, m, strlen(m), 0, (struct sockaddr *)&att, al);
		} else if (!strcmp(buf, "PING")) {
			sendto(fd, "PONG\n", 5, 0, (struct sockaddr *)&cl, cll);
		} else {
			sendto(fd, "UNKNOWN COMMAND\n", 16, 0, (struct sockaddr *)&cl, cll);
		}
	}
	if (attached) {
		const char *m = "<3>CTRL-EVENT-TERMINATING ";
		sendto(fd, m, strlen(m), 0, (struct sockaddr *)&att, al);
	}
	unlink(a.sun_path);
	return 0;
}
