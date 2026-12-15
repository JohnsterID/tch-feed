#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""DHCP host name check of the packaged dnsmasq (ARM, run by qemu-arm through the host binfmt handler).

The firmware's /usr/share/dnsmasq/dhcpbogushostname.conf keeps a DHCP client from registering the names `wpad` and
`localhost` in the DNS (CERT VU#598349). Before dnsmasq master 4f4c6e2 (patch 0010) the comparison missed a name with
a dot: a client calling itself `wpad.x` was stored as `wpad`. The test re-runs itself in a private user and network
namespace (`unshare -rn`; no root, no host port), gives dnsmasq one end of a veth pair and the firmware's rules, takes
a lease per name from the other end, and asks dnsmasq for the resulting name.

Usage: wpad.py [--binary packages/dnsmasq-upgrade/root/usr/lib/dnsmasq-upgrade/dnsmasq] [--rule=--dnsmasq-option ...]
"""
import argparse, os, signal, socket, struct, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
BINARY = os.path.join(HERE, "../../packages/dnsmasq-upgrade/root/usr/lib/dnsmasq-upgrade/dnsmasq")
SERVER = "10.77.0.1"
RULES = ["--dhcp-ignore-names=tag:dhcp_bogus_hostname", "--dhcp-name-match=set:dhcp_bogus_hostname,localhost",
         "--dhcp-name-match=set:dhcp_bogus_hostname,wpad"]
# name the client sends -> (name to look up, whether it may be registered); "wpad." was refused before the patch too
CASES = [("wpad", "wpad.lan", False), ("wpad.x", "wpad.lan", False), ("wpad.lan", "wpad.lan", False),
         ("WPAD.x", "wpad.lan", False), ("wpad.", "wpad.lan", False), ("localhost.x", "localhost.lan", False),
         ("wpadx", "wpadx.lan", True), ("phone", "phone.lan", True), ("printer.lan", "printer.lan", True)]


def csum(b):
    s = sum(struct.unpack(">%dH" % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xffff)
    return ~(s + (s >> 16)) & 0xffff


def dhcp(sock, mac, kind, name, extra=b""):
    """One broadcast request; returns (yiaddr, message type) of the answer to this MAC, or None."""
    opts = b"\x63\x82\x53\x63" + bytes([53, 1, kind]) + bytes([12, len(name)]) + name.encode() + extra + b"\xff"
    boot = struct.pack(">BBBBIHH", 1, 1, 6, 0, int.from_bytes(mac[2:], "big"), 0, 0x8000) + bytes(16) + mac.ljust(16, b"\0")
    boot += bytes(192) + opts.ljust(64, b"\0")
    udp = struct.pack(">HHHH", 68, 67, 8 + len(boot), 0) + boot
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, bytes(4), b"\xff" * 4)
    ip = ip[:10] + struct.pack(">H", csum(ip)) + ip[12:]
    sock.send(b"\xff" * 6 + mac + b"\x08\x00" + ip + udp)
    end = time.time() + 5
    while time.time() < end:
        sock.settimeout(max(0.1, end - time.time()))
        try:
            f = sock.recv(2048)
        except socket.timeout:
            break
        if f[12:14] == b"\x08\x00" and f[23] == 17 and f[36:38] == b"\x00\x44" and f[42] == 2 and f[70:76] == mac:
            o = f[42 + 240:]
            return f[58:62], o[o.index(b"\x35\x01") + 2]
    return None


def lease(sock, mac, name):
    r = dhcp(sock, mac, 1, name)
    if not r or r[1] != 2:
        return None
    r = dhcp(sock, mac, 3, name, bytes([50, 4]) + r[0] + bytes([54, 4]) + socket.inet_aton(SERVER))
    return socket.inet_ntoa(r[0]) if r and r[1] == 5 else None


def ask(name):
    q = struct.pack(">HHHHHH", 7, 0x100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    s.sendto(q + b"\0" + struct.pack(">HH", 1, 1), (SERVER, 53))
    d = s.recv(512)
    if d[:2] != q[:2] or d[3] & 15 not in (0, 3):   # an address, no data or NXDOMAIN; anything else is no answer
        raise RuntimeError(f"{name}: unexpected DNS reply, rcode {d[3] & 15}")
    return socket.inet_ntoa(d[-4:]) if struct.unpack(">H", d[6:8])[0] else None


def inner(binary, extra):
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))   # so that `finally` stops dnsmasq
    for c in ("link set lo up", "link add v0 type veth peer name v1", f"addr add {SERVER}/24 dev v0", "link set v0 up",
              "link set v1 up"):
        subprocess.run(["ip"] + c.split(), check=True)
    bad = 0
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
    sock.bind(("v1", 0))
    with tempfile.TemporaryDirectory() as d:
        for i, (name, query, allowed) in enumerate(CASES):
            p = subprocess.Popen([binary, "--no-daemon", "--conf-file=/dev/null", "--no-resolv", "--no-hosts", "--no-ping",
                                  "--user=root", "--group=root", "--interface=v0", "--bind-interfaces", "--domain=lan",
                                  "--local=/lan/", "--expand-hosts", "--dhcp-authoritative", f"--pid-file={d}/pid",
                                  "--dhcp-range=10.77.0.10,10.77.0.99,255.255.255.0,1h", f"--dhcp-leasefile={d}/l{i}"]
                                 + RULES + extra, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                time.sleep(1)
                ip = lease(sock, bytes([2, 0, 0, 0, 1, i]), name)
                got = ask(query) if ip else None
                stored = [l.split()[3] for l in open(f"{d}/l{i}") if l.split()[2:3] == [ip]]
                ok = (bool(ip) and p.poll() is None and got == (ip if allowed else None)
                      and stored == [query.split(".")[0] if allowed else "*"])
                bad += not ok
                print(("PASS" if ok else "FAIL"), f"client {name!r}: lease {ip}, {query} -> {got or 'no address'}"
                      f" ({'expected' if allowed else 'must not be'} registered)")
            finally:
                p.terminate()
                try:
                    p.wait(5)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
    print(f"{len(CASES) - bad}/{len(CASES)}")
    return 1 if bad else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--binary", default=BINARY)
    ap.add_argument("--rule", action="append", default=[], help="another dnsmasq option, to try a configuration")
    ap.add_argument("--inner", action="store_true", help=argparse.SUPPRESS)
    a = ap.parse_args()
    b = os.path.abspath(a.binary)
    if a.inner:
        sys.exit(inner(b, a.rule))
    sys.exit(subprocess.run(["unshare", "-rn", sys.executable, "-I", os.path.abspath(__file__), "--binary", b,
                             "--inner"] + ["--rule=" + r for r in a.rule], timeout=300).returncode)
