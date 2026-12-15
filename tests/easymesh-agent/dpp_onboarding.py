#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Offline test of easymesh-agent's DPP onboarding claim (easymesh/patches/iopsys/24) with the firmware's own opkg,
BusyBox ash and uci (tests/pkgroot.py).

map-agent claims DPP onboarding in its Profile-2 AP Capability TLV only when its agent section has dpp_onboarding '1'.
The init renders that option at each start from the running hostapd's event tee: '1' only for a tee with the DPP GAS
filter, '0' with no hostapd, no tee in hostapd, a replaced (deleted) library or one from before the filter. The
existing log lines for those cases stay. Also: the patch is in the series and its option name is in the built
mapagent when that is present, and the package installs and removes cleanly.

Usage: dpp_onboarding.py --rootfs ROOTFS   (a stock 20.3.c MR21.1 root; the board is seeded as a DJA0231)
"""
import argparse, os, subprocess, sys, tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pkgroot

REPO = pkgroot.REPO
ALMAC = "02:00:00:00:0a:24"

# procd and logger stubs; rc.common's own helpers come from the stock /lib/functions.sh
HARNESS = r"""
. /lib/functions.sh
procd_open_instance() { echo "INST $1"; }
procd_set_param() { echo "PARAM $*"; }
procd_close_instance() { :; }
procd_add_reload_trigger() { :; }
logger() { shift 2; echo "LOG $*" >> /tmp/w/log; }
ubus() { :; }
pidof() { return 1; }
. /etc/init.d/easymesh-agent
start_service; echo "RC $?"
uci -q -c /var/run/easymesh-agent/config get mapagent.agent.dpp_onboarding | sed 's/^/DPPOB=/'
"""
FAKE_HP = ("echo 4242 > /var/run/hostapd.pid; mkdir -p /tmp/w/proc/4242; "
           "echo 'b6f00000-b6f01000 r-xp 00000000 00:0e 77 /usr/lib/dhd_event_tee.so%s' > /tmp/w/proc/4242/maps; "
           "printf 'x\\000%s\\000' > /usr/lib/dhd_event_tee.so; ")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rootfs", required=True)
    a = ap.parse_args()
    rep = pkgroot.Report("easymesh-agent dpp_onboarding")
    series = open(os.path.join(REPO, "easymesh/patches/series")).read()
    rep.check("patch 24 is in the series", "iopsys/24-iopsys-mapagent-dpp-onboarding-option.diff" in series.split())
    tpl = open(os.path.join(REPO, "packages/easymesh-agent/root/etc/easymesh-agent/mapagent")).read()
    rep.check("the agent template renders dpp_onboarding", "option dpp_onboarding '@DPPOB@'" in tpl)
    built = os.path.join(REPO, "packages/easymesh-agent/root/usr/lib/easymesh-agent/mapagent")
    if os.path.exists(built):
        rep.check("the installed mapagent reads dpp_onboarding", b"dpp_onboarding" in open(built, "rb").read())
    out = tempfile.mkdtemp(prefix="dppob-")
    ipks = [pkgroot.build_ipk(os.path.join(REPO, "packages", n), out) for n in ("wifimngr-tch", "easymesh-agent")]
    p = pkgroot.Root(a.rootfs)
    try:
        p.sh("touch /etc/config/env; uci set env.rip=rip; uci set env.rip.board_mnemonic=VCNT-A; uci commit env")
        base = p.snapshot()
        names = " ".join(p.put(i) for i in ipks)
        rc, o = p.opkg("install " + names)
        rep.check("opkg install wifimngr-tch + easymesh-agent", rc == 0 and "Configuring easymesh-agent" in o, o)
        p.write("h.sh", HARNESS)
        br = ["--tmpfs", "/sys", "--dir", "/sys/class/net/br-lan/bridge", "--tmpfs", "/var/run"]
        setup = ("uci set multiap.agent.enabled=0; uci set multiap.controller.enabled=0; "
                 "uci set multiap.controller.macaddress=%s; uci set easymesh_agent.main.enabled=1; "
                 "uci set wireless.wl0.ssid=tchfeed; uci set wireless.ap0.wpa_psk_key=goodkey12; "
                 "uci set wireless.wl1.ssid=tchfeed; uci set wireless.ap2.wpa_psk_key=goodkey12; uci commit\n" % ALMAC)

        def start(prep):
            log = os.path.join(p.work, "log")
            if os.path.exists(log):
                os.remove(log)
            rc, o = p.sh(setup + prep + "EASYMESH_PROC=/tmp/w/proc sh /tmp/w/h.sh; rm -rf /tmp/w/proc "
                         "/usr/lib/dhd_event_tee.so /var/run/hostapd.pid", extra=br)
            return o, (open(log).read() if os.path.exists(log) else "")

        cases = [
            ("no hostapd", "", "0", "not loaded in hostapd"),
            ("hostapd without the tee", "echo 4242 > /var/run/hostapd.pid; mkdir -p /tmp/w/proc/4242; "
             "echo > /tmp/w/proc/4242/maps; ", "0", "not loaded in hostapd"),
            ("a replaced tee library", FAKE_HP % (" (deleted)", "/var/run/dhd_event_tee.dpp_gas"), "0", "replaced"),
            ("a tee from before the DPP GAS filter", FAKE_HP % ("", "/var/run/dhd_event.tee"), "0",
             "predates the DPP GAS filter"),
            ("a tee with the DPP GAS filter", FAKE_HP % ("", "/var/run/dhd_event_tee.dpp_gas"), "1", None),
        ]
        for name, prep, want, logged in cases:
            o, log = start(prep)
            got = [l[6:] for l in o.splitlines() if l.startswith("DPPOB=")]
            ok = "RC 0" in o and got == [want] and f"DPP onboarding {want})" in log
            ok = ok and (logged in log if logged else "dhd_event_tee" not in log)
            rep.check(f"{name}: dpp_onboarding '{want}', logged", ok, o + log)
        rc, o = p.opkg("remove easymesh-agent wifimngr-tch")
        d = pkgroot.diff(base, p.snapshot())
        rep.check("removal: the root as before the install (the test's own config edits aside)",
                  rc == 0 and all(k.startswith("etc/config/") for k in d), str(sorted(d)))
    finally:
        p.close()
        subprocess.run(["rm", "-rf", out])
    return rep.done()


if __name__ == "__main__":
    sys.exit(main())
