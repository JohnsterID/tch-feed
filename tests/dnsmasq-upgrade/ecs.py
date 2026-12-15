#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""EDNS0 client-subnet (--add-subnet) reply check of the packaged dnsmasq (ARM, qemu-arm via binfmt).

Same set-up as cache.py (a private user and network namespace, a fake upstream on 127.0.0.1:5353, dnsmasq on
127.0.0.1:5300), with dnsmasq run as `--add-subnet=24`. dnsmasq adds an ECS option (family 1, source prefix 24,
127.0.0.0/24) to each forwarded query, and check_source() compares the option in the reply with it (RFC 7871 §9.2):
a reply whose option differs is discarded ("subnet option mismatch"), so the client gets no answer.

Cases: the upstream echoes the option with scope 24 (answered); echoes it with another address (discarded); ends
the reply with an ECS option only 3 or 2 bytes long, the last bytes of the packet (discarded). The short ones are
the input of dnsmasq master c936b17 (patch 0008): before it, check_source() read the scope byte p[3] before checking
the option length, one (3-byte option) or two bytes past the reply. That read stays inside dnsmasq's packet buffer
and the reply is discarded either way, so it is not observable here; these cases check that the reordered check
still accepts a matching option and discards the bad ones, the forwarded option, and that dnsmasq keeps running.

Second run, without --add-subnet (the stock configuration): a client that sends its own ECS option makes the answer
uncacheable unless the option's source prefix is 0 (check_source() with peer NULL, from add_source_addr()). c936b17's
second hunk skips an option shorter than 3 bytes there; before it, a 2-byte option at the end of the query had its
source-prefix byte read from just past the query. Checked: a 2-byte client option leaves the answer cacheable, a /24
one makes it uncacheable, a /0 one leaves it cacheable. 2.93-4 to 2.93-6 pass too: on UDP dnsmasq zeroes its buffer
after the query (forward.c, after recvmsg()), so the stray byte read 0; an attempt over TCP with the buffer filled
with 0xff first did not show a difference either (5 Dec). So neither run tells the versions apart; both guard the
reordered checks.

Usage: ecs.py [--binary packages/dnsmasq-upgrade/root/usr/lib/dnsmasq-upgrade/dnsmasq]
"""
import argparse, os, socket, struct, subprocess, sys, threading, time

UP, LISTEN = ("127.0.0.1", 5353), ("127.0.0.1", 5300)
A, OPT, ECS = 1, 41, 8
seen = {}  # name -> list of ECS option bodies the upstream received


def enc_name(n):
    return b"".join(bytes([len(p)]) + p.encode() for p in n.rstrip(".").split(".") if p) + b"\0"


def skip_name(pkt, i):
    while pkt[i]:
        if pkt[i] >= 0xC0:
            return i + 2
        i += 1 + pkt[i]
    return i + 1


def parse_query(pkt):
    """(name, qtype, question bytes, ECS option body or None) of a query with at most one additional OPT RR."""
    i, labels = 12, []
    while pkt[i]:
        labels.append(pkt[i + 1:i + 1 + pkt[i]].decode())
        i += 1 + pkt[i]
    qtype = struct.unpack(">H", pkt[i + 1:i + 3])[0]
    q, i = pkt[12:i + 5], i + 5
    ecs = None
    arcount = struct.unpack(">H", pkt[10:12])[0]
    for _ in range(arcount):
        j = skip_name(pkt, i)
        t, _cls, _ttl, rdlen = struct.unpack(">HHIH", pkt[j:j + 10])
        rd = pkt[j + 10:j + 10 + rdlen]
        if t == OPT:
            k = 0
            while k + 4 <= len(rd):
                code, olen = struct.unpack(">HH", rd[k:k + 4])
                if code == ECS:
                    ecs = rd[k + 4:k + 4 + olen]
                k += 4 + olen
        i = j + 10 + rdlen
    return ".".join(labels).lower(), qtype, q, ecs


def opt_rr(options):
    rdata = b"".join(struct.pack(">HH", code, len(body)) + body for code, body in options)
    return b"\0" + struct.pack(">HHIH", OPT, 1232, 0, len(rdata)) + rdata


def reply_ecs(name, ecs):
    """The ECS option the fake upstream puts in its reply for name, given the one it received."""
    if ecs is None or len(ecs) < 4:
        return None
    family, source = struct.unpack(">HB", ecs[:3])
    if name == "ecs-ok.test":
        return struct.pack(">HBB", family, source, source) + ecs[4:]
    if name == "ecs-bad.test":  # another address: 192.0.2.0/24
        return struct.pack(">HBB", family, source, source) + bytes([192, 0, 2])[:len(ecs) - 4]
    if name == "ecs-short.test":  # a 2-byte option at the very end of the reply
        return ecs[:2]
    if name == "ecs-short3.test":  # a 3-byte option (no scope byte) at the very end of the reply
        return ecs[:3]
    return None


def answer(pkt):
    name, qtype, q, ecs = parse_query(pkt)
    seen.setdefault(name, []).append(ecs)
    if qtype == A:
        ans = [enc_name(name) + struct.pack(">HHIH", A, 1, 300, 4) + bytes([192, 0, 2, 1])]
    else:
        ans = []
    body = reply_ecs(name, ecs)
    add = [opt_rr([(ECS, body)])] if body is not None else []
    hdr = pkt[:2] + struct.pack(">HHHHH", 0x8180, 1, len(ans), 0, len(add))
    return hdr + q + b"".join(ans) + b"".join(add)


def upstream(sock):
    while True:
        try:
            pkt, addr = sock.recvfrom(4096)
        except OSError:
            return
        sock.sendto(answer(pkt), addr)


def ask(name, t=A, timeout=3, ecs=None):
    """Ask dnsmasq; with ecs, the query ends with an OPT RR whose only option is an ECS option with body ecs."""
    qid = (os.getpid() ^ hash((name, time.time()))) & 0xFFFF
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 1 if ecs is not None else 0) + enc_name(name) + \
        struct.pack(">HH", t, 1) + (opt_rr([(ECS, ecs)]) if ecs is not None else b"")
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(q, LISTEN)
        r, _ = s.recvfrom(4096)
    except OSError as e:
        return {"err": type(e).__name__}
    finally:
        s.close()
    flags, qd, an, ns, ar = struct.unpack(">HHHHH", r[2:12])
    return {"rcode": flags & 15, "an": an}


def start(binary, extra):
    p = subprocess.Popen([binary, "--no-daemon", "--keep-in-foreground", "--port=5300", "--listen-address=127.0.0.1",
                          "--bind-interfaces", "--no-resolv", "--no-hosts", "--server=127.0.0.1#5353", "--user=root",
                          "--group=root", "--pid-file=", "--log-facility=-", "--conf-file=/dev/null"] + extra,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        if ask("ready.test", timeout=0.5).get("rcode") is not None:
            break
        time.sleep(0.1)
    return p


def stop(p):
    alive = p.poll() is None
    p.terminate()
    p.wait(5)
    return alive


def run(binary):
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    us.bind(UP)
    threading.Thread(target=upstream, args=(us,), daemon=True).start()
    p = start(binary, ["--add-subnet=24", "--cache-size=0"])
    try:
        out = {n: ask(n) for n in ("ecs-ok.test", "ecs-bad.test", "ecs-short3.test", "ecs-short.test")}
        out["after"] = ask("ecs-ok.test")
    finally:
        out["alive"] = stop(p)
    # second run: stock configuration (no --add-subnet), the client sends ECS; cacheability of the answer
    p = start(binary, ["--cache-size=150"])
    try:
        cases = {"cli-short.test": bytes([0, 1]), "cli-24.test": bytes([0, 1, 24, 0, 198, 51, 100]),
                 "cli-0.test": bytes([0, 1, 0, 0])}
        for n, body in cases.items():
            seen.pop(n, None)
            first = ask(n, ecs=body)
            time.sleep(0.2)
            second = ask(n, ecs=body)
            out[n] = {"first": first, "second": second, "upstream_queries": len(seen.get(n, []))}
    finally:
        out["alive2"] = stop(p)
    return out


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
    out = run(binary)
    fails = 0

    def check(label, ok, detail=""):
        nonlocal fails
        print(("ok   " if ok else "FAIL ") + label + ("" if ok else ": " + detail))
        fails += 0 if ok else 1

    sent = (seen.get("ecs-ok.test") or [None])[0]
    check("the forwarded query carries ECS 127.0.0.0/24 (family 1, source 24, scope 0)",
          sent == bytes([0, 1, 24, 0, 127, 0, 0]), repr(sent))
    check("matching ECS in the reply: answered", out["ecs-ok.test"] == {"rcode": 0, "an": 1}, str(out["ecs-ok.test"]))
    check("ECS with another address: discarded (no answer)", "err" in out["ecs-bad.test"], str(out["ecs-bad.test"]))
    check("3-byte ECS at the end of the reply: discarded (no answer)", "err" in out["ecs-short3.test"],
          str(out["ecs-short3.test"]))
    check("2-byte ECS at the end of the reply: discarded (no answer)", "err" in out["ecs-short.test"],
          str(out["ecs-short.test"]))
    check("the upstream answered ecs-bad and ecs-short (the discard is dnsmasq's)",
          bool(seen.get("ecs-bad.test")) and bool(seen.get("ecs-short.test")), str(sorted(seen)))
    check("answers again afterwards", out["after"] == {"rcode": 0, "an": 1}, str(out["after"]))
    check("dnsmasq still running", out["alive"])
    for n, want, why in (("cli-short.test", 1, "2-byte client ECS: cacheable, the repeat comes from the cache"),
                         ("cli-24.test", 2, "client ECS /24: uncacheable, the repeat goes upstream"),
                         ("cli-0.test", 1, "client ECS /0: the repeat comes from the cache")):
        r = out[n]
        check(f"{n}: answered twice", all(x == {"rcode": 0, "an": 1} for x in (r["first"], r["second"])), str(r))
        check(f"{n}: {why}", r["upstream_queries"] == want, f"upstream saw {r['upstream_queries']} queries")
    check("dnsmasq still running (second run)", out["alive2"])
    total = 15
    print(f"dnsmasq-upgrade ecs: {total - fails}/{total} passed")
    return min(fails, 100)


if __name__ == "__main__":
    sys.exit(main())
