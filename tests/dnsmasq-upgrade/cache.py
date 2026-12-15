#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Forwarding and cache test of the packaged dnsmasq (ARM, run by qemu-arm through the host binfmt handler).

The test re-runs itself in a private user and network namespace (`unshare -rn`, loopback only; no root, no host
port). A fake upstream on 127.0.0.1:5353 answers fixed records (RFC 6761 `.test` names, 192.0.2.0/24) and counts
the queries it receives; dnsmasq on 127.0.0.1:5300 forwards to it. Each name is asked twice: an answer that dnsmasq
caches reaches the upstream once. Checked: SRV, CNAME chains, NXDOMAIN and NODATA (negative caching by the SOA),
the answers themselves, and that dnsmasq is still running. MX and TXT are not cached by 2.93 (not checked).
Regression covered: with dnsmasq master 738c049 alone, zero-length blockdata_alloc() returns NULL, find_soa() fails
and negative and SRV answers are no longer cached (fixed by 10fbc39, patch 0006).
Malformed SOA rdlength: an NXDOMAIN whose authority SOA declares an rdlength shorter than its MNAME and RNAME
occupy (TTL 3600, the minimum field 1234 after them, outside the declared RDATA). Before 035eaa2 (patch 0007)
find_soa() read the minimum from there and cached the NXDOMAIN for 1234 s; with it, find_soa() rejects the record,
so the answer is passed on but not cached (no --neg-ttl), and the upstream sees the repeat.
Second case: an SOA whose rdlength covers MNAME and RNAME only, followed by an A record. Before 1f203d2 (patch 0009)
find_soa() took the five numbers, the minimum included, from the A record's bytes and cached the NXDOMAIN; with it,
the record is rejected the same way. So is one whose rdlength is a byte short; a correct SOA followed by another
record is still cached.

Usage: cache.py [--binary packages/dnsmasq-upgrade/root/usr/lib/dnsmasq-upgrade/dnsmasq]
"""
import argparse, os, socket, struct, subprocess, sys, threading, time

UP, LISTEN = ("127.0.0.1", 5353), ("127.0.0.1", 5300)
A, NS, CNAME, SOA, MX, TXT, AAAA, SRV = 1, 2, 5, 6, 15, 16, 28, 33
hits = {}


def enc_name(n):
    return b"".join(bytes([len(p)]) + p.encode() for p in n.rstrip(".").split(".") if p) + b"\0"


def rr(name, t, ttl, rdata):
    return enc_name(name) + struct.pack(">HHIH", t, 1, ttl, len(rdata)) + rdata


def soa_rdata(minimum=300):
    return enc_name("ns.test") + enc_name("host.test") + struct.pack(">IIIII", 1, 3600, 600, 86400, minimum)


def rr_rdlength(name, t, ttl, rdata, rdlength):
    """An RR whose RDLENGTH field is rdlength, followed by all of rdata (a malformed record)."""
    return enc_name(name) + struct.pack(">HHIH", t, 1, ttl, rdlength) + rdata


ZONE = {  # (name, type) -> (rcode, answers, authority)
    ("a.test", A): (0, [rr("a.test", A, 300, bytes([192, 0, 2, 1]))], []),
    ("mx.test", MX): (0, [rr("mx.test", MX, 300, struct.pack(">H", 10) + enc_name("mail.test"))], []),
    ("_x._tcp.test", SRV): (0, [rr("_x._tcp.test", SRV, 300, struct.pack(">HHH", 1, 1, 80) + enc_name("a.test"))], []),
    ("txt.test", TXT): (0, [rr("txt.test", TXT, 300, b"\x05hello")], []),
    ("cname.test", A): (0, [rr("cname.test", CNAME, 300, enc_name("a.test")),
                            rr("a.test", A, 300, bytes([192, 0, 2, 1]))], []),
    ("nx.test", A): (3, [], [rr("test", SOA, 300, soa_rdata())]),
    ("nodata.test", AAAA): (0, [], [rr("test", SOA, 300, soa_rdata())]),
    # rdlength 10 covers MNAME (9 bytes) and one byte of RNAME (11 bytes); the 20 fixed bytes follow
    ("soa-rdlen.test", A): (3, [], [rr_rdlength("test", SOA, 3600, soa_rdata(1234), 10)]),
    # rdlength 20 covers MNAME and RNAME; the next record's first 20 bytes stand where the five numbers belong
    ("soa-names.test", A): (3, [], [rr("test", SOA, 3600, enc_name("ns.test") + enc_name("host.test")),
                                    rr("next.test", A, 1200, bytes([192, 0, 2, 2]))]),
    # one byte short of the 40 the RDATA needs: rejected; a correct SOA before another record: still cached
    ("soa-short.test", A): (3, [], [rr_rdlength("test", SOA, 3600, soa_rdata(), 39)]),
    ("soa-next.test", A): (3, [], [rr("test", SOA, 300, soa_rdata()), rr("next.test", A, 1200, bytes([192, 0, 2, 2]))]),
}


def parse_q(pkt):
    i, labels = 12, []
    while pkt[i]:
        labels.append(pkt[i + 1:i + 1 + pkt[i]].decode())
        i += 1 + pkt[i]
    t, c = struct.unpack(">HH", pkt[i + 1:i + 5])
    return ".".join(labels).lower(), t, pkt[12:i + 5]


def upstream(sock):
    while True:
        try:
            pkt, addr = sock.recvfrom(4096)
        except OSError:
            return
        name, t, q = parse_q(pkt)
        hits[f"{name}/{t}"] = hits.get(f"{name}/{t}", 0) + 1
        rcode, ans, auth = ZONE.get((name, t), (3, [], [rr("test", SOA, 300, soa_rdata())]))
        flags = 0x8180 | rcode
        hdr = pkt[:2] + struct.pack(">HHHHH", flags, 1, len(ans), len(auth), 0)
        sock.sendto(hdr + q + b"".join(ans) + b"".join(auth), addr)


def ask(name, t):
    qid = os.getpid() & 0xFFFF ^ (hash((name, t, time.time())) & 0xFFFF)
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + enc_name(name) + struct.pack(">HH", t, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    try:
        s.sendto(q, LISTEN)
        r, _ = s.recvfrom(4096)
    except OSError as e:
        return {"err": type(e).__name__}
    finally:
        s.close()
    flags, qd, an, ns, ar = struct.unpack(">HHHHH", r[2:12])
    out = {"rcode": flags & 15, "an": an, "ns": ns}
    if an == 0 and ns:
        try:  # the TTL of the first authority record, for the failure detail
            i = skip_name(r, 12) + 4
            out["ns_ttl"] = struct.unpack(">I", r[skip_name(r, i) + 4:skip_name(r, i) + 8])[0]
        except (IndexError, struct.error):
            pass
    return out


def skip_name(pkt, i):
    while pkt[i]:
        if pkt[i] >= 0xC0:
            return i + 2
        i += 1 + pkt[i]
    return i + 1


CACHED = ("_x._tcp.test/33", "cname.test/1", "nx.test/1", "nodata.test/28", "soa-next.test/1")
NOT_CACHED = ("soa-names.test/1", "soa-rdlen.test/1", "soa-short.test/1")  # malformed SOA rdlength: no negative cache entry
EXPECT = {"_x._tcp.test/33": (0, 1), "a.test/1": (0, 1), "cname.test/1": (0, 2), "mx.test/15": (0, 1),
          "nodata.test/28": (0, 0), "nx.test/1": (3, 0), "soa-names.test/1": (3, 0), "soa-next.test/1": (3, 0),
          "soa-rdlen.test/1": (3, 0), "soa-short.test/1": (3, 0),
          "txt.test/16": (0, 1)}


def run(binary):
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    us.bind(UP)
    threading.Thread(target=upstream, args=(us,), daemon=True).start()
    p = subprocess.Popen([binary, "--no-daemon", "--keep-in-foreground", "--port=5300", "--listen-address=127.0.0.1",
                          "--bind-interfaces", "--no-resolv", "--no-hosts", "--server=127.0.0.1#5353",
                          "--cache-size=150", "--user=root", "--group=root", "--pid-file=", "--log-facility=-",
                          "--conf-file=/dev/null"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            if ask("a.test", A).get("rcode") is not None:
                break
            time.sleep(0.1)
        hits.clear()
        out = {}
        for name, t in sorted(ZONE):
            first, second = ask(name, t), (time.sleep(0.2), ask(name, t))[1]
            out[f"{name}/{t}"] = {"first": first, "second": second, "upstream_queries": hits.get(f"{name}/{t}", 0)}
        alive = p.poll() is None
    finally:
        p.terminate()
        p.wait(5)
    return alive, out


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--binary", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..",
                                                     "packages/dnsmasq-upgrade/root/usr/lib/dnsmasq-upgrade/dnsmasq"))
    a.add_argument("--in-namespace", action="store_true", help=argparse.SUPPRESS)
    o = a.parse_args()
    binary = os.path.abspath(o.binary)
    if not o.in_namespace:
        r = subprocess.run(["unshare", "-rn", sys.executable, "-I", os.path.abspath(__file__), "--binary", binary,
                            "--in-namespace"], capture_output=True, text=True, timeout=300)
        sys.stdout.write(r.stdout)
        sys.stderr.write(r.stderr[-2000:])
        return r.returncode
    alive, out = run(binary)
    fails = 0

    def check(label, ok, detail=""):
        nonlocal fails
        print(("ok   " if ok else "FAIL ") + label + ("" if ok else ": " + detail))
        fails += 0 if ok else 1

    for k, (rcode, an) in EXPECT.items():
        r = out[k]
        check(f"{k}: answered (rcode {rcode}, {an} answers) twice",
              all(x.get("rcode") == rcode and x.get("an") == an for x in (r["first"], r["second"])), str(r))
    for k in CACHED:
        check(f"{k}: the repeat comes from the cache", out[k]["upstream_queries"] == 1,
              f"upstream saw {out[k]['upstream_queries']} queries")
    for k in NOT_CACHED:
        check(f"{k}: malformed SOA rdlength, the repeat goes upstream (not cached)", out[k]["upstream_queries"] == 2,
              f"upstream saw {out[k]['upstream_queries']} queries; repeat's authority TTL "
              f"{out[k]['second'].get('ns_ttl')}")
    check("dnsmasq still running", alive)
    total = len(EXPECT) + len(CACHED) + len(NOT_CACHED) + 1
    print(f"dnsmasq-upgrade cache: {total - fails}/{total} passed")
    return min(fails, 100)


if __name__ == "__main__":
    sys.exit(main())
