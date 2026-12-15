#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Offline test of the wifimngr-tch skeleton under the stock 20.3.c userland.

Runs inside bubblewrap over the stock root filesystem (read-only): stock ubusd and ubus CLI, a fake stock hostapd
written in Lua on the stock libubus-lua (object, method and reply key names of stock hostapd f0f852aa: object/method
table and reply builders from disassembly; values from a test wireless model), the ARM static wifimngr-tch, and a
test-only typed client (ubus-typed-call) that prints every reply field with its blobmsg type. Each IOPSYS method
reply is checked against the blobmsg policy IOPSYS map-agent (055ca033) parses it with: blobmsg_parse drops any
field whose type differs, so types matter as much as names. Events are injected with the stock `ubus send` in the
stock hostapd payload layout and captured with `ubus listen`.

Inputs:
  --rootfs ROOTFS    a stock 20.3.c MR21.1 root filesystem (bound read-only; nothing is written into it)
  --wifimngr FILE    the ARM static wifimngr-tch (default: the package root's usr/sbin/wifimngr-tch, where
                     scripts/build-easymesh.py installs it)
  the two test-only ARM helpers, ubus-typed-call (ubus-typed-call.c) and fake_wpa_ctrl (fake_wpa_ctrl.c), either
  --helpers DIR      prebuilt, or built here into a scratch directory with
  --toolchain DIR    the arm-linux-musleabi toolchain's bin directory (or its parent; TC in the environment), and
  --easymesh-work WORK  a scripts/build-easymesh.py work tree (build --work WORK; EASYMESH_WORK in the environment):
                     its WORK/spike/sysroot/include headers and WORK/out/lib static libubox.a and libubus.a, the same
                     ones wifimngr-tch links (--incdir and --libdir name the two directories directly instead)
  --out OUTDIR       optional: keep the captured outputs (OUTDIR/out) and OUTDIR/result.json
The scan and CAC checks run against real time (sleeps in the drive script); on a loaded host rerun them alone.
Usage: run.py --rootfs ROOTFS (--helpers DIR | --toolchain DIR --easymesh-work WORK) [--wifimngr FILE] [--out OUTDIR]
              [--no-alias-opt]   (--no-alias-opt: start the shim without -A, the negative control of the alias check)
"""
import argparse, json, os, re, shutil, socket, struct, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
HELPERS = ("ubus-typed-call", "fake_wpa_ctrl")


def build_helpers(tc, incdir, libdir, outdir):
    """Build the two test-only ARM helpers into OUTDIR with the musl toolchain in TC, as static binaries (the compile
    lines wifimngr-tch's own build uses)."""
    if not os.path.isfile(os.path.join(tc, "arm-linux-musleabi-gcc")) and os.path.isdir(os.path.join(tc, "bin")):
        tc = os.path.join(tc, "bin")
    cc, strip = os.path.join(tc, "arm-linux-musleabi-gcc"), os.path.join(tc, "arm-linux-musleabi-strip")
    arch = ["-Os", "-std=gnu99", "-Wall", "-Wextra", "-mcpu=cortex-a9", "-mfloat-abi=soft"]
    for argv in ([cc] + arch + ["-Wno-unused-parameter", "-ffunction-sections", "-fdata-sections", "-I" + incdir,
                                "-static", "-Wl,--gc-sections", "-o", os.path.join(outdir, "ubus-typed-call"),
                                os.path.join(HERE, "ubus-typed-call.c"), "-L" + libdir, "-lubus", "-lubox"],
                 [cc] + arch + ["-static", "-o", os.path.join(outdir, "fake_wpa_ctrl"),
                                os.path.join(HERE, "fake_wpa_ctrl.c")],
                 [strip] + [os.path.join(outdir, h) for h in HELPERS]):
        r = subprocess.run(argv, capture_output=True, text=True)
        if r.returncode:
            sys.exit("helper build failed: %s\n%s" % (" ".join(argv), r.stdout + r.stderr))

STA1, STA2, STA3 = "02:4c:41:42:01:01", "02:4c:41:42:02:01", "02:4c:41:42:02:02"
# unassociated STAs for monitor_*: MON1 is heard by the fake stock monitor (RSSI -58), MON2 never (timeout), STALE has
# a 100 s old measurement in the stock list from before the shim's monitor_add
MON1, MON2, STALE = "02:4c:41:42:03:01", "02:4c:41:42:03:02", "02:4c:41:42:03:03"
# association control: USERMAC is on the user's own acl_deny_list of ap2 (UCI, the stock static list); STA10..STA14 are
# blocked by the shim in the timed, crash, cleanup and SIGTERM cases
USERMAC, OTHER = "02:4c:41:42:05:01", "02:4c:41:42:05:02"
STA10, STA11, STA12, STA13, STA14 = ("02:4c:41:42:06:%02x" % i for i in (10, 11, 12, 13, 14))
ACL = {"ap0": {"deny_list": []}, "ap1": {"deny_list": []}, "ap2": {"deny_list": [USERMAC]}, "ap3": {"deny_list": []},
       "ap4": {"deny_list": []}}


def stainfo_v8(mac, tx_kbps, rx_kbps, tx_rspec, rx_rspec, rssi=(0, 0, 0, 0)):
    """A sta_info version-8 reply (352 bytes; offsets of the .116 firmware's fill function)."""
    b = bytearray(352)
    struct.pack_into("<HH", b, 0, 8, 352)
    b[16:22] = bytes.fromhex(mac.replace(":", ""))
    struct.pack_into("<II", b, 68, tx_kbps, rx_kbps)
    struct.pack_into("<4b", b, 144, *rssi)
    struct.pack_into("<II", b, 284, tx_rspec, rx_rspec)
    return b.hex()


# STA2 on wl1: tx VHT MCS 9 NSS 2 80 MHz SGI, rx VHT MCS 7 NSS 2 80 MHz (ratespec bits: enc 24-25, MCS 0-3, NSS 4-7,
# bandwidth 16-18, SGI 23)
STAINFO = {f"wl1-{STA2}": stainfo_v8(STA2, 866700, 650000, 0x2000000 | 3 << 16 | 1 << 23 | 2 << 4 | 9,
                                     0x2000000 | 3 << 16 | 2 << 4 | 7, rssi=(-60, -56, -56, -59))}


def _bcn_el(token, opclass, ch, rcpi, bssid):
    """A Beacon Report Measurement Report element as a STA sends it (layout of a DJA0231 capture, 11 Oct 2026)."""
    body = bytes([token, 0, 5, opclass, ch]) + bytes(8) + bytes([0x64, 0, 7, rcpi, 0xff]) + \
        bytes.fromhex(bssid.replace(":", "")) + bytes([0]) + bytes.fromhex("7f28042f") + bytes.fromhex("02020100")
    return (bytes([0x27, len(body)]) + body).hex()


BCN_EL1 = _bcn_el(1, 81, 6, 138, "02:4c:41:42:00:10")
BCN_EL2 = _bcn_el(1, 81, 6, 94, "02:4c:41:42:00:11")
BCN_EL3 = _bcn_el(7, 115, 36, 120, "02:4c:41:42:00:21")


def tee_msg(ev, ifname, addr, body, rx=b"\x00\x02\x00\x01" + bytes(12), dlen=None, reason=0):
    """One dhd_event_tee copy as hostapd reads it from /dev/dhd_event: Ethernet (14) + bcmeth (10) + wl_event_msg_t
    in network order (version, flags, event_type, status, reason, auth_type, datalen, addr, ifname[16], ifidx,
    bsscfgidx) + data (for event 75: a 16-byte rx header, then the action body from its category octet)."""
    data = rx + body
    msg = struct.pack(">HHIIIII", 2, 0, ev, 0, reason, 0, len(data) if dlen is None else dlen) + \
        bytes.fromhex(addr.replace(":", "")) + ifname.encode().ljust(16, b"\0") + bytes([0, 0])
    return bytes(14) + bytes(10) + msg + data


DPP_PA = "0409506f9a1a010d"            # Public Action, DPP Presence Announcement (a frame captured on a DJA0231)
# (Re)Association Request parts: cap info 0x1431 (ESS, privacy, short preamble, RM), listen interval 10; elements
# SSID, rates, RSN, RM Enabled Capabilities (70), Extended Capabilities with BSS Transition (bit 19)
ASSOC_FIX = "31140a00"
def _ies(ssid):
    return "00%02x%s" % (len(ssid), ssid.encode().hex()) + "01088c129824b048606c" + \
        "30140100000fac040100000fac040100000fac020c00" + "46057000000000" + "7f080000080000000040"
IES5, IES24 = _ies("tch-5"), _ies("tch-24")
STA4 = "02:4c:41:42:04:01"
# cross-radio roam seen first by the tee (DJA0231, 25 Oct 2026): STA2 (associated on ap2 when the shim started) to wl0,
# then back to wl1; each assoc follows the old AP's disconnected, so map-agent keeps the frame on the new STA entry
ASSOC_SENDS = [tee_msg(8, "wl0", STA2, bytes.fromhex(ASSOC_FIX + IES24), rx=b""),         # roam: disconnected wl1 first
               tee_msg(8, "wl1", STA2, bytes.fromhex(ASSOC_FIX + IES5), rx=b""),          # assoc: fixed + IEs
               tee_msg(186, "wl1", STA2, bytes.fromhex(ASSOC_FIX + IES5), rx=b""),        # wl1's first 186: the 8
                                                                                          # went out at once, so this
                                                                                          # is the duplicate; from now
                                                                                          # wl1's radio holds 8/10
               tee_msg(10, "wl0", STA4, bytes.fromhex(IES24), rx=b""),                    # reassoc, elements only
               tee_msg(8, "wl0", STA1, bytes.fromhex(ASSOC_FIX + IES5), rx=b""),          # wl0's SSID is tch-24: no
               tee_msg(6, "wl1", STA4, b"", rx=b"", reason=23),                            # deauth indication
               tee_msg(12, "wl7", STA4, b"", rx=b"")]                                      # unknown AP
WNM_NOTIF = "0a1a01dd0a"               # WNM Notification Request (category 10)
TEE_SENDS = [tee_msg(75, "wl0", STA1, bytes.fromhex(DPP_PA)),
             tee_msg(75, "wl1.1", STA2, bytes.fromhex(WNM_NOTIF)),        # dongle-style virtual BSS name
             tee_msg(75, "wl0", STA1, bytes.fromhex("0501" + BCN_EL1)),  # radio measurement: left to beacon_report
             tee_msg(137, "wl0", STA1, bytes.fromhex(DPP_PA)),           # not an action-frame event
             tee_msg(75, "wl7", STA1, bytes.fromhex(DPP_PA)),            # no such AP
             tee_msg(75, "wl0", STA1, bytes.fromhex(DPP_PA), dlen=400),  # datalen beyond the datagram
             tee_msg(75, "wl0", STA1, b"")] + ASSOC_SENDS                # rx header only

# DPP over Wi-Fi (r3-dpp-wifi / r3-dpp-proxy): frames as map-agent's dpp_sta_event_handler classifies them. The bSTA
# wlc1 lives on wl1's radio (the stub's chanspec 60/80) and shares wl1's address (the fake /sys, as interface_create
# on a DJA0231); wl1_2 and wl0 have their own. Phase 2a runs before any bSTA send (no exchange pending), phase 2 after
# its broadcast chirp, phase 3 after its unicast sends to CONF (the rules of the -Dwl backend's wl_sib_take).
CONF, ENR = "02:4c:41:42:0c:01", "02:4c:41:42:0e:01"
DPP_AUTH_REQ = "0409506f9a1a0100" + "0210" + "2000" + "11" * 32          # type 0 + an I-bootstrap hash attribute
DPP_AUTH_CONF = "0409506f9a1a0102" + "0010" + "0100" + "00"              # type 2
DPP_CHIRP = "0409506f9a1a010d" + "0210" + "2000" + "22" * 32             # type 13 Presence Announcement
DPP_GAS_REQ = "040a05" + "6c08" + "00dd05506f9a1a01" + "0400" + "01020304"  # GAS Initial Request, DPP adv proto
DPP_GAS_CB_RESP = "040d07" + "0000" + "80" + "0000" + "6c08" + "7fdd05506f9a1a01" + "0200" + "abcd"  # Comeback Response
ANQP_REQ = "040a06" + "6c02" + "0000" + "0600" + "000102001001"          # GAS Initial Request, ANQP (Query List: Neighbor Report 272): not DPP
DPP_GAS_INIT_RESP = "040b05" + "0000" + "0000" + "6c087fdd05506f9a1a01" + "0200" + "abcd"  # GAS Initial Response
A_WL0, A_WL1, A_WL1_2 = "02:4c:41:42:00:10", "02:4c:41:42:00:20", "02:4c:41:42:00:22"   # netdev addresses (fake /sys)
DPP_SENDS0 = [tee_msg(75, "wl1", CONF, bytes.fromhex(DPP_AUTH_REQ))]       # no bSTA send yet: stays wl1 (left)
DPP_SENDS = [tee_msg(75, "wlc1", CONF, bytes.fromhex(DPP_AUTH_REQ)),       # to the STA bsscfg itself
             tee_msg(75, "wl1", CONF, bytes.fromhex(DPP_AUTH_CONF)),       # after the broadcast chirp: taken (bSTA)
             tee_msg(75, "wl1", ENR, bytes.fromhex(DPP_CHIRP)),            # chirp on the primary AP: proxy
             tee_msg(75, "wl1", ENR, bytes.fromhex(DPP_GAS_REQ)),          # Enrollee's GAS request: proxy
             tee_msg(75, "wl1", STA2, bytes.fromhex(ANQP_REQ)),            # ANQP: frame-rx only
             tee_msg(75, "wl0", CONF, bytes.fromhex(DPP_AUTH_REQ)),        # Enrollee-bound, other radio: stays wl0
             tee_msg(75, "wlc1", CONF, bytes.fromhex("0409506f9a")),       # too short: nothing
             tee_msg(75, "wlc1", CONF, bytes.fromhex(DPP_GAS_CB_RESP)),    # GAS Comeback Response: bSTA
             tee_msg(75, "wl1", CONF, bytes.fromhex(DPP_GAS_INIT_RESP))]   # GAS after a broadcast send: left (wl1)
# after the bSTA's unicast sends to CONF (dpp_stop_listen doesn't matter any more); event 60 of the last frame it sent
# from wl1's bsscfg (packet id 0x5b000004, little-endian as the dongle posts it) and one of hostapd's (another id)
DPP_SENDS3 = [tee_msg(75, "wl1", CONF, bytes.fromhex(DPP_AUTH_REQ)),       # the pending peer: taken (bSTA)
              tee_msg(75, "wl1", ENR, bytes.fromhex(DPP_AUTH_CONF)),       # not the pending peer: left (wl1)
              tee_msg(75, "wl1_2", CONF, bytes.fromhex(DPP_AUTH_CONF)),    # an AP with another address: left (wl1_2)
              tee_msg(75, "wl1", CONF, bytes.fromhex(DPP_GAS_INIT_RESP)),  # GAS response from the pending peer: taken
              tee_msg(60, "wl1", CONF, b"", rx=struct.pack("<I", 0x00001234)),   # hostapd's frame: not logged
              tee_msg(60, "wl1", CONF, b"", rx=struct.pack("<I", 0x5b000004)),   # ours: TX status 0 logged
              tee_msg(60, "wl1", CONF, b"", rx=struct.pack("<I", 0x5b000004))]   # a repeat: not logged again

# EasyMesh R2 tunneled messages and station reports (r2-tunneled), tee phases 4 and 5. Frames built per IEEE 802.11:
# BTM Query (category 10, action 6: token, query reason, a Neighbor Report element 52 as a candidate entry), WNM
# Notification Request (10/26: token, type 221 vendor, one vendor subelement), GAS Initial Request carrying an ANQP
# Query List (4/10: token, Advertisement Protocol element 108 {query response info 0x7f, protocol ID 0 = ANQP},
# query length 8, ANQP element Query List (Info ID 256, length 4, NAI Realm 263 and Neighbor Report 272: map-agent's
# tunneled type 4 is "ANQP request for Neighbor Report")); a BTM Request (10/7) and a
# GAS request with a vendor advertisement protocol are not tunneled. Probe requests (event 137): a 16-byte rx header
# (version 1, chanspec, RSSI as a big-endian int32 at 4, as the .116 the function at 0x27c008 fills it) and the whole frame.
TSTA1, TSTA2, TSTA3, TSTA4, TSTA5 = ("02:4c:41:42:07:%02x" % i for i in range(1, 6))
B_WL0, B_WL1, B_WL1_1 = "02:4c:41:42:00:10", "02:4c:41:42:00:20", "02:4c:41:42:00:21"
BTM_QUERY = "0a0606" + "13" + "340d" + B_WL1_1.replace(":", "") + "8f000000" + "73" + "24" + "09"
WNM_REQ = "0a1a07" + "dd" + "dd06" + "506f9a" + "16" + "0101"
ANQP_Q = "040a08" + "6c02" + "7f00" + "0800" + "0001" + "0400" + "0701" + "1001"
BTM_REQ = "0a0709" + "01" + "0000" + "ff"                                     # BTM Request: not tunneled
GAS_VENDOR = "040a0a" + "6c02" + "7fdd" + "0200" + "abcd"                     # vendor advertisement protocol
# an Intel client's query (6 Nov 2026, PMF 1): a Protected Dual of Public Action GAS Initial Request (category 9)
ANQP_PQ = "090a0a" + "6c02" + "0000" + "0600" + "0001" + "0200" + "1001"
GAS_PVENDOR = "090a0c" + "6c02" + "7fdd" + "0200" + "abcd"                    # protected, vendor protocol
def rxhdr(rssi, chspec=0xd024):
    return struct.pack(">HHiII", 1, chspec, rssi, 0, 0)
def probe(sta, fc=0x40):
    return bytes([fc, 0]) + bytes(2) + b"\xff" * 6 + bytes.fromhex(sta.replace(":", "")) + b"\xff" * 6 + bytes(2) + \
        bytes.fromhex("0000" + "010882848b960c121824")
def mgmt(fc, sta, bss, body, seq="0000"):
    """a management frame as hex: frame control, duration 0, A1 = BSS, A2 = STA, A3 = BSS, sequence, body"""
    m = lambda x: x.replace(":", "")
    return fc + "0000" + m(bss) + m(sta) + m(bss) + seq + body
WHOLE_ASSOC = mgmt("0000", TSTA5, B_WL1, ASSOC_FIX + IES5, seq="3012")      # event 186: the frame as received
TUN_SENDS = [tee_msg(75, "wl1", TSTA1, bytes.fromhex(BTM_QUERY)),            # frame-rx + action (type 2)
             tee_msg(75, "wl0", TSTA2, bytes.fromhex(WNM_REQ)),              # frame-rx + action (type 3)
             tee_msg(75, "wl1", TSTA1, bytes.fromhex(ANQP_Q)),               # frame-rx + action (type 4 when patched)
             tee_msg(75, "wl1", TSTA2, bytes.fromhex(ANQP_PQ)),              # protected: frame-rx + action (type 4)
             tee_msg(75, "wl1", TSTA2, bytes.fromhex(GAS_PVENDOR)),          # protected vendor GAS: frame-rx only
             tee_msg(75, "wl1", TSTA1, bytes.fromhex(BTM_REQ)),              # frame-rx only
             tee_msg(75, "wl1", TSTA1, bytes.fromhex(GAS_VENDOR)),           # frame-rx only
             tee_msg(137, "wl1", TSTA3, probe(TSTA3), rx=rxhdr(-61)),         # probe-req
             tee_msg(137, "wl1", TSTA3, probe(TSTA3), rx=rxhdr(-62)),         # same STA within 1 s: nothing
             tee_msg(137, "wl0", TSTA3, probe(TSTA3), rx=rxhdr(-70, 0x1006)), # other radio: probe-req
             tee_msg(137, "wl1", TSTA4, probe(TSTA4), rx=rxhdr(0)),           # RSSI 0 (unknown): nothing
             tee_msg(137, "wl1", TSTA4, probe(TSTA4, fc=0x50), rx=rxhdr(-50)),  # probe response: nothing
             tee_msg(23, "wl1", TSTA4, b"", rx=b"", reason=1),               # prune (privacy) -> assoc-failure 1
             tee_msg(23, "wl0", TSTA5, b"", rx=b"", reason=3),               # prune (MAC deny) -> assoc-failure 12
             tee_msg(186, "wl1", TSTA5, bytes.fromhex(WHOLE_ASSOC), rx=b""),  # whole frame: tunneled as it is
             tee_msg(6, "wl1", TSTA1, b"", rx=b"", reason=15),               # reason for the stock Disconnected
             tee_msg(12, "wl1", TSTA1, b"", rx=b"", reason=8),               # the dongle's own reason 8 after it: ignored
             tee_msg(5, "wl0", TSTA2, b"", rx=b"", reason=2)]                 # reason on wl0, Disconnected on wl1
# 27 Oct 2026 (DJA0231): .116 posts 8/10 (elements only) and then 186 (the whole frame) for one association. wl1's radio
# has posted a 186 since phase 1, so its 8/10 wait (test hold WIFIMNGR_TCH_ASSOC_HOLD_MS=1000) and a 186 of the same
# STA replaces them; wl0 never posted one. A wpa3-sidecar runs wl1_2 as tch-wpa3-5 (the fake wlctl's ssid and
# bssid) while the stock wireless.ssid says Telstra_BH; wl1_1's driver SSID is escaped (refused).
TSTA6, TSTA7, TSTA8, TSTA9, TSTA10 = ("02:4c:41:42:07:%02x" % i for i in range(6, 11))
B_SC = "02:4c:41:42:00:2e"
REASSOC_FIX = "11110a00"               # the station's own cap info 0x1111 and listen interval 10 (DJA0231, 27 Oct)
WHOLE_REASSOC = mgmt("2000", TSTA6, B_WL1, REASSOC_FIX + B_WL1_1.replace(":", "") + IES5, seq="4012")
IES_SC = _ies("tch-wpa3-5")
TUN_SENDS += [tee_msg(10, "wl1", TSTA6, bytes.fromhex(IES5), rx=b""),                 # held (wl1 posts 186)
              tee_msg(186, "wl1", TSTA6, bytes.fromhex(WHOLE_REASSOC), rx=b""),       # replaces it: one reassoc
              tee_msg(186, "wl1", TSTA6, bytes.fromhex(WHOLE_REASSOC), rx=b""),       # duplicate 186: dropped
              tee_msg(8, "wl1", TSTA7, bytes.fromhex(ASSOC_FIX + IES5), rx=b""),      # held, no 186: after the hold
              tee_msg(8, "wl0", TSTA8, bytes.fromhex(ASSOC_FIX + IES24), rx=b""),     # wl0 never posted 186: at once
              tee_msg(8, "wl1_2", TSTA9, bytes.fromhex(ASSOC_FIX + IES_SC), rx=b""),  # sidecar SSID: driver ids, held
              tee_msg(6, "wl1_2", TSTA9, b"", rx=b"", reason=3),                       # deauth: held assoc goes first
              tee_msg(75, "wl1_2", TSTA9, bytes.fromhex(BTM_QUERY)),                  # tunneled with the driver BSSID
              tee_msg(8, "wl1_1", TSTA10, bytes.fromhex(ASSOC_FIX + IES_SC), rx=b"")]  # escaped driver SSID: nothing
# phase 5, back to back: 40 BTM Queries (report bucket 10/s, burst 20) and 40 probes from 40 STAs (10/s, burst 10)
TUN_BURST = [tee_msg(75, "wl1", TSTA1, bytes.fromhex(BTM_QUERY))] * 40 + \
    [tee_msg(137, "wl1", "02:4c:41:42:08:%02x" % i, probe("02:4c:41:42:08:%02x" % i), rx=rxhdr(-55)) for i in range(40)]

# r3-service-prio (tee phase 6): (re)association requests on wl1 with Extended Capabilities bit 32 (QoS Map, octet 4
# bit 0) from QSTA1 and without it from QSTA2 (IES5's octet 4 is 0); QSTA3 sends none (unknown: gets the map), QSTA4
# never becomes Authorized. QM_MAP is a DSCP map (DSCP 46 -> UP 6, otherwise DSCP/8; as run on a DJA0231, 19 Oct).
QSTA1, QSTA2, QSTA3, QSTA4 = ("02:4c:41:42:0a:%02x" % i for i in range(1, 5))
IES5_QM = IES5[:-20] + "7f080000080001000040"
QM_MAP = [46, 6, 0, 7, 8, 15, 16, 23, 24, 31, 32, 39, 40, 47, 48, 55, 56, 63]
QM_SENDS = [tee_msg(8, "wl1", QSTA1, bytes.fromhex(ASSOC_FIX + IES5_QM), rx=b""),
            tee_msg(8, "wl1", QSTA2, bytes.fromhex(ASSOC_FIX + IES5), rx=b"")]


def dhd_ie_buf(bss, m):
    """The dhd_ie SET buffer (bsscfg:dhd_ie, bss index, "add", the QoS Map Set element 110), as dhd takes it."""
    return b"bsscfg:dhd_ie\0" + struct.pack("<I", bss) + b"add\0" + struct.pack("<II", 1, 0) + bytes([110, len(m)]) \
        + bytes(m)


def mapagent_qosmap(dscp_pcp):
    """Python model of map-agent 055ca033 qos.c dscp_pcp2qosmap (lines 91-234), quirks kept: the biggest run of DSCPs
    per PCP becomes its range, the rest exceptions; at the 21st exception it stops with TOO_MANY_EXC and leaves the
    length 0, which qos_apply_dscp_rules still sends (an empty set_qos_map). Returns the octets map-agent sends."""
    pcp_dscp = [[0] * 64 for _ in range(8)]
    for d, pcp in enumerate(dscp_pcp):
        pcp_dscp[min(pcp, 7)][d] = 1
    lo, hi = [255] * 8, [255] * 8
    for i in range(8):
        ranges, inside, big, bigval = [], 0, -1, 0
        for j in range(64):
            if pcp_dscp[i][j]:
                if not inside:
                    inside = 1
                    ranges.append([j, j, 1])
                    if big == -1:
                        big, bigval = len(ranges) - 1, 1
                else:
                    ranges[-1][1] = j
                    ranges[-1][2] += 1
                    if bigval < ranges[-1][2]:
                        big, bigval = len(ranges) - 1, bigval + 1
            else:
                inside = 0
        if big != -1:
            lo[i], hi[i] = ranges[big][0], ranges[big][1]
    exc, too_many = [], False
    for d, pcp in enumerate(dscp_pcp):
        if d < lo[pcp] or d > hi[pcp]:
            exc += [d, pcp]
            if len(exc) == 42:
                too_many = True
                break
    if too_many:
        return []
    out = exc[:]
    for i in range(8):
        out += [lo[i], hi[i]]
    return out


# BTM Responses from the tee (event 156: the action body from the category octet, no rx header) against the stock
# btm_report (btm_dup, WIFIMNGR_TCH_BTM_DUP_MS=1500 here). Phase 7: responses only the tee sees, then BTMTEST sends
# stock copies (one of the tee's token 6, one new token 5); phase 8: the tee's copy of token 5.
BSTA1, BSTA2 = "02:4c:41:42:0b:01", "02:4c:41:42:0b:02"
def _btm(token, status, tgt=None, extra=""):
    return "0a08%02x%02x00" % (token, status) + (tgt.replace(":", "") if tgt else "") + extra
BTM_SENDS1 = [tee_msg(156, "wl1", BSTA1, bytes.fromhex(_btm(6, 0, A_WL0, "340d")), rx=b""),   # accept: target
              tee_msg(156, "wl0", BSTA2, bytes.fromhex(_btm(9, 7)), rx=b""),                  # reject: no target
              tee_msg(156, "wl1", BSTA2, bytes.fromhex("0a08"), rx=b""),                      # too short
              tee_msg(156, "wl1", BSTA2, bytes.fromhex("0a070a0000"), rx=b""),                # not a response
              tee_msg(156, "wl7", BSTA1, bytes.fromhex(_btm(1, 0, A_WL0)), rx=b""),           # unknown AP
              tee_msg(156, "wl1", "ff:ff:ff:ff:ff:ff", bytes.fromhex(_btm(2, 0, A_WL0)), rx=b""),  # group address
              tee_msg(156, "wl1", BSTA2, bytes.fromhex(_btm(3, 0) + "024c41"), rx=b""),       # accept, target cut
              tee_msg(156, "wl1.2", BSTA2, bytes.fromhex(_btm(4, 0, A_WL0)), rx=b"")]         # dongle-style name
BTM_SENDS2 = [tee_msg(156, "wl1", BSTA1, bytes.fromhex(_btm(5, 0, A_WL0)), rx=b"")]          # the stock one's copy


WL_TEE_PHASES = ("tee-go", "tee-go7")  # phases whose wl0 records go through the wl.ko tee socket (-T) instead


def tee_ifname(m):
    return m[24 + 30:24 + 46].split(b"\0")[0].decode()


def tee_sender(t):
    """Host side: for each phase, wait for drive.sh's go mark, send that phase's datagrams to the shim's tee slot,
    then mark them sent. In WL_TEE_PHASES the wl0 records go to the second slot (-T, the BCM4360 wl.ko radio's
    /dev/wl_event copies on a DJA0230): the shim dispatches by ifname, so every expected output stays the same."""
    path = os.path.join(t, "tee.1")
    wl_path = os.path.join(t, "wltee.1")
    for go, sent, msgs in (("tee-go", "tee-sent", TEE_SENDS), ("tee-go2a", "tee-sent2a", DPP_SENDS0),
                           ("tee-go2", "tee-sent2", DPP_SENDS),
                           ("tee-go3", "tee-sent3", DPP_SENDS3), ("tee-go4", "tee-sent4", TUN_SENDS),
                           ("tee-go5", "tee-sent5", TUN_BURST), ("tee-go6", "tee-sent6", QM_SENDS),
                           ("tee-go7", "tee-sent7", BTM_SENDS1), ("tee-go8", "tee-sent8", BTM_SENDS2)):
        end = time.time() + 600
        while not os.path.exists(os.path.join(t, go)) and time.time() < end:
            time.sleep(0.1)
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            for m in msgs:
                s.sendto(m, wl_path if go in WL_TEE_PHASES and tee_ifname(m) == "wl0" else path)
                if msgs is not TUN_BURST:
                    time.sleep(0.05)
            s.close()
        except OSError as e:
            open(os.path.join(t, "out", "tee-send-error.txt"), "a").write(str(e))
        open(os.path.join(t, sent), "w").close()
RADIO = {
    "radio_2G": {"admin_state": 1, "oper_state": 1, "band": "2.4GHz", "channel": 6, "channel_width": "20MHz",
                 "country": "AU", "allowed_channels": "1 2 3 4 5 6 7 8 9 10 11 12 13", "requested_channel": "auto",
                 "max_phy_rate": 300000, "standard": "bgn", "ext_channel_location": "upper"},
    "radio_5G": {"admin_state": 1, "oper_state": 1, "band": "5GHz", "channel": 60, "channel_width": "80MHz",
                 "country": "AU", "allowed_channels": "36 40 44 48 52 56 60 64 100 104 108 112 132 136 149 153 157 161",
                 "requested_channel": "60", "max_phy_rate": 1733000, "standard": "anac"},
}
SSID = {
    "wl0": {"radio": "radio_2G", "bssid": "02:4c:41:42:00:10", "mac_address": "02:4c:41:42:00:10", "ssid": "tch-24",
            "admin_state": 1, "oper_state": 1},
    "wl0_1": {"radio": "radio_2G", "bssid": "02:4c:41:42:00:11", "mac_address": "02:4c:41:42:00:11", "ssid": "Guest1",
              "admin_state": 1, "oper_state": 0},
    "wl1": {"radio": "radio_5G", "bssid": "02:4c:41:42:00:20", "mac_address": "02:4c:41:42:00:20", "ssid": "tch-5",
            "admin_state": 1, "oper_state": 1},
    "wl1_1": {"radio": "radio_5G", "bssid": "02:4c:41:42:00:21", "mac_address": "02:4c:41:42:00:21", "ssid": "Guest5",
              "admin_state": 1, "oper_state": 0},
    "wl1_2": {"radio": "radio_5G", "bssid": "02:4c:41:42:00:22", "mac_address": "02:4c:41:42:00:22", "ssid": "Telstra_BH",
              "admin_state": 1, "oper_state": 1},
}
AP = {"ap0": {"ssid": "wl0", "admin_state": 1, "oper_state": 1, "public": 1, "max_assoc": 0},
      "ap1": {"ssid": "wl0_1", "admin_state": 0, "oper_state": 0, "public": 1, "max_assoc": 0},
      "ap2": {"ssid": "wl1", "admin_state": 1, "oper_state": 1, "public": 1, "max_assoc": 32},
      "ap3": {"ssid": "wl1_1", "admin_state": 0, "oper_state": 0, "public": 1, "max_assoc": 0},
      "ap4": {"ssid": "wl1_2", "admin_state": 1, "oper_state": 1, "public": 0, "max_assoc": 0}}
SEC = {k: {"mode": "none" if k == "ap4" else "wpa2-psk", "supported_modes": "none wpa2-psk wpa-wpa2-psk"} for k in AP}
STATION = {
    "ap0": {STA1: {"state": "Associated Authenticated Authorized", "rssi": -48, "last_rssi": -47, "av_rssi": -50,
                   "tx_bytes": 9600000, "rx_bytes": 1800000, "tx_packets": 12000, "rx_packets": 9000,
                   "tx_phy_rate": 144000, "rx_phy_rate": 130000, "assoc_time": 3600, "tx_noack_failures": 3}},
    "ap1": {}, "ap3": {}, "ap4": {},
    # STA2's RSSI fields are what the stock hostapd reports on .116, which it can't parse (DJA0231, 25 Oct): the shim
    # takes the sta_info chain mean instead (-60 -56 -56 -59 -> -58)
    "ap2": {STA2: {"state": "Associated Authenticated Authorized", "rssi": -402653181, "last_rssi": 1340367029,
                   "av_rssi": -60673686,
                   "tx_bytes": 3840000, "rx_bytes": 720000, "tx_packets": 4800, "rx_packets": 3600,
                   "tx_phy_rate": 866000, "rx_phy_rate": 780000, "assoc_time": 120},
            STA3: {"state": "Disconnected", "rssi": -80}},
}
STATS = {"tx_bytes": 9600000, "tx_packets": 12000, "tx_errors": 1, "tx_discards": 2, "rx_bytes": 1800000,
         "rx_packets": 9000, "rx_errors": 3, "rx_discards": 4, "tx_unicast_packets": 11000,
         "tx_multicast_packets": 400, "tx_broadcast_packets": 600, "rx_unicast_packets": 8800,
         "rx_multicast_packets": 100, "rx_broadcast_packets": 100}
CHSTATS = {"radio_2G": {"measurement_interval": 1000, "medium_available": 80, "glitch": 12, "txtime": 5,
                        "rx_inside_bss": 7, "rx_outside_bss": 8, "noise": -91},
           "radio_5G": {"measurement_interval": 1000, "medium_available": 95, "glitch": 2, "txtime": 2,
                        "rx_inside_bss": 1, "rx_outside_bss": 2, "noise": -95}}
BSSLIST = {"radio_2G": {"aa:bb:cc:00:00:01": {"ssid": "neighbour-24", "channel": 1, "chan_descr": "1", "rssi": -70,
                                              "sec": "WPA2", "cap": "0431"}},
           "radio_5G": {"aa:bb:cc:00:00:02": {"ssid": "neighbour-5", "channel": 42, "chan_descr": "36/80", "rssi": -75,
                                              "sec": "WPA2", "cap": "1111"},
                        "aa:bb:cc:00:00:03": {"ssid": "", "channel": 149, "chan_descr": "149", "rssi": -88,
                                              "sec": "", "cap": "0001"}}}
DFS = {"radio_5G": {"available_channel": "52 56 60 64", "usable_channel": "100 104", "unusable_channel": "",
                    "closed_channel": ""}}

OBJECTS = {
    "wireless.radio": RADIO, "wireless.ssid": SSID, "wireless.accesspoint": AP,
    "wireless.accesspoint.security": SEC, "wireless.accesspoint.station": STATION,
    "wireless.radio.stats": {k: STATS for k in RADIO}, "wireless.ssid.stats": {k: STATS for k in SSID},
    "wireless.radio.acs.channel_stats": CHSTATS, "wireless.radio.bsslist": BSSLIST, "wireless.radio.dfs": DFS,
}
# write methods of stock hostapd (disassembly table) that the fake also registers, to catch any call from the shim
WRITES = {"wireless.accesspoint.station": ["send_bss_transition_request", "send_beacon_report_request", "deauth",
                                           "disassoc", "reset"],
          "wireless.radio.acs": ["rescan", "forced_acs_channel"]}

FAKE_HOSTAPD = r'''
-- fake stock hostapd: same object, method and argument names as hostapd f0f852aa; get {name} filters by key
local uloop = require("uloop"); local ubus = require("ubus"); local json = require("dkjson")
uloop.init(); local conn = assert(ubus.connect())
local data = json.decode(io.open("/tmp/t/hostapd-data.json"):read("*a"))
local writes = json.decode(io.open("/tmp/t/hostapd-writes.json"):read("*a"))
local log = io.open("/tmp/t/out/hostapd-calls.log", "a")
local objs = {}
local function getter(obj)
  return function(req, msg)
    log:write(obj, " get ", msg and msg.name or "", "\n"); log:flush()
    local all, rep = data[obj], {}
    local ov = io.open("/tmp/t/hostapd-overlay.json")
    if ov then local o = json.decode(ov:read("*a")); ov:close(); for k, v in pairs(o[obj] or {}) do all[k] = v end end
    if msg and msg.name then rep[msg.name] = all[msg.name] else rep = all end
    conn:reply(req, rep or {})
  end
end
local function writer(obj, m)
  return function(req, msg)
    log:write(obj, " ", m, " ", json.encode(msg or {}), "\n"); log:flush(); conn:reply(req, {})
  end
end
local wpol = { name = ubus.STRING, macaddr = ubus.STRING, reason = ubus.INT32, validity_interval = ubus.INT32,
               abridged = ubus.INT32, disassoc_timer = ubus.INT32, target_bss_list = ubus.ARRAY, mode = ubus.STRING,
               max_duration = ubus.INT32, timeout = ubus.INT32, ssid = ubus.STRING, report_detail = ubus.INT32 }
for obj in pairs(data) do
  objs[obj] = { get = { getter(obj), { name = ubus.STRING } } }
end
for obj, ms in pairs(writes) do
  objs[obj] = objs[obj] or {}
  for _, m in ipairs(ms) do objs[obj][m] = { writer(obj, m), wpol } end
end
-- wireless.radio.monitor.station (disassembly: hostapd the functions at 0x7e154/0x7e008/0x7fb30, the 750 ms timer the function at 0x725fc): add
-- queues a one-shot request; a heard STA becomes a "completed" measurement, an unheard one "timeout" (rssi 0) after
-- 4.5 s; get {name} -> {radio: {admin_state, oper_state, requests, measurements}}; radio_2G has monitoring off
local mon = { radio_2G = { oper = 0, req = {}, meas = {} }, radio_5G = { oper = 1, req = {}, meas = {} } }
local heard = { ["02:4c:41:42:03:01"] = -58 }
mon.radio_5G.meas["02:4c:41:42:03:03"] = { ts = os.time() - 100, rssi = -70, event = "completed" }
local function mon_tick(r)
  local now = os.time()
  for mac, q in pairs(r.req) do
    if heard[mac] and now - q.ts >= 2 then r.meas[mac] = { ts = now, rssi = heard[mac], event = "completed" }; r.req[mac] = nil
    elseif now - q.ts >= 5 then r.meas[mac] = { ts = now, rssi = 0, event = "timeout" }; r.req[mac] = nil end
  end
end
local mpol = { name = ubus.STRING, macaddr = ubus.STRING, channel = ubus.INT32, channel_width = ubus.INT32 }
objs["wireless.radio.monitor.station"] = {
  get = { function(req, msg)
    log:write("wireless.radio.monitor.station get ", msg and msg.name or "", "\n"); log:flush()
    local rep = {}
    for name, r in pairs(mon) do
      if not (msg and msg.name) or msg.name == name then
        mon_tick(r)
        local rq, ms = {}, {}
        for mac, _ in pairs(r.req) do rq[mac] = { channel = 58, channel_width = 80 } end
        for mac, m in pairs(r.meas) do
          ms[mac] = { age = os.time() - m.ts, rssi = m.rssi, channel = 58, channel_width = 80, event = m.event }
        end
        rep[name] = { admin_state = r.oper, oper_state = r.oper, requests = rq, measurements = ms }
      end
    end
    conn:reply(req, rep)
  end, { name = ubus.STRING } },
  add = { function(req, msg)
    log:write("wireless.radio.monitor.station add ", json.encode(msg or {}), "\n"); log:flush()
    local r = mon[msg.name or ""]
    if not r or not msg.macaddr then return 2 end
    if r.oper == 1 then r.req[msg.macaddr] = { ts = os.time() } end
    conn:reply(req, {})
  end, mpol },
  delete = { function(req, msg)
    log:write("wireless.radio.monitor.station delete ", json.encode(msg or {}), "\n"); log:flush()
    local r = mon[msg.name or ""]
    if r and msg.macaddr then r.req[msg.macaddr] = nil end
    conn:reply(req, {})
  end, mpol },
  flush = { function(req, msg)
    log:write("wireless.radio.monitor.station flush ", json.encode(msg or {}), "\n"); log:flush(); conn:reply(req, {})
  end, { name = ubus.STRING } },
}
-- wireless.accesspoint.acl (disassembly hostapd f0f852aa: deny 0x7DB48 / delete 0x7DB24 set and clear only the dynamic bit
-- of an entry, store 0x47584/0x472E0; get 0x8181C -> {<ap>: {mode, state, registration_time, block_probe_response,
-- accept_list, deny_list, dynamic_deny_list}}, MACs space-separated). The static lists are the user's UCI lists.
local acl = json.decode(io.open("/tmp/t/hostapd-acl.json"):read("*a"))
local function lst(t) local k = {} for m in pairs(t) do k[#k + 1] = m end table.sort(k) return table.concat(k, " ") end
for _, v in pairs(acl) do
  local st = {} for _, m in ipairs(v.deny_list or {}) do st[m:lower()] = true end
  v.static = st; v.dyn = {}
end
local apol = { name = ubus.STRING, macaddr = ubus.STRING }
objs["wireless.accesspoint.acl"] = {
  get = { function(req, msg)
    log:write("wireless.accesspoint.acl get ", msg and msg.name or "", "\n"); log:flush()
    local rep = {}
    for ap, v in pairs(acl) do
      if not (msg and msg.name) or msg.name == ap then
        rep[ap] = { mode = "unlock", state = "unlock", registration_time = 60, block_probe_response = 0,
                    accept_list = "", deny_list = lst(v.static), dynamic_deny_list = lst(v.dyn) }
      end
    end
    conn:reply(req, rep)
  end, { name = ubus.STRING } },
  deny = { function(req, msg)
    log:write("wireless.accesspoint.acl deny ", json.encode(msg or {}), "\n"); log:flush()
    local v = acl[msg.name or ""]
    if not v or not msg.macaddr then return 2 end
    v.dyn[msg.macaddr:lower()] = true; conn:reply(req, {})
  end, apol },
  delete = { function(req, msg)
    log:write("wireless.accesspoint.acl delete ", json.encode(msg or {}), "\n"); log:flush()
    local v = acl[msg.name or ""]
    if not v or not msg.macaddr then return 2 end
    v.dyn[msg.macaddr:lower()] = nil; conn:reply(req, {})
  end, apol },
  flush = { function(req, msg)
    log:write("wireless.accesspoint.acl flush ", json.encode(msg or {}), "\n"); log:flush()
    local v = acl[msg.name or ""]; if v then v.dyn = {} end; conn:reply(req, {})
  end, { name = ubus.STRING } },
}
conn:add(objs)
uloop.run()
'''

# map-agent 055ca033 consumer policies (file:function) -> {field: type}; "req" = fields whose absence fails the parse
I32, I64, I8, S, T, A = "int32", "int64", "int8", "string", "table", "array"
POL = {
    "radio.status": ({"isup": I8, "band": S, "noise": I32, "rx_streams": I8, "tx_streams": I8, "supp_channels": A,
                      "opclass": I32, "channel": I32, "regdomain": S, "txpower": I32, "macaddr": S, "bandwidth": I32,
                      "stats": T, "cac_methods": A, "acs_mode": S, "max_iface_ap": I32,
                      "vendor_id": S, "ap_akms": A, "sta_akms": A, "ap_ciphers": A},
                     ["band", "opclass", "channel", "macaddr"]),            # agent.c parse_radio
    "radio.stats": ({"tx_bytes": I64, "tx_packets": I64, "tx_error_packets": I64, "tx_dropped_packets": I64,
                     "rx_bytes": I64, "rx_packets": I64, "rx_error_packets": I64, "rx_dropped_packets": I64,
                     "rx_unknown_packets": I64, "noise": I32, "diagnostics": T}, []),  # agent.c parse_radio_stats
    "radio.diag": ({k: I64 for k in ["tx_airtime", "rx_airtime", "channel_busy", "obss_airtime", "cca_time"]},
                   ["tx_airtime", "rx_airtime", "channel_busy", "obss_airtime", "cca_time"]),  # agent.c parse_radio_diag
    "rate": ({k: I32 for k in ["rate", "mcs", "bandwidth", "sgi", "nss", "phy"]},
             ["rate", "mcs", "bandwidth", "sgi", "nss", "phy"]),            # wifi_ubus.c wifi_ubus_get_sta_rate (all six)
    "monsta": ({"macaddr": S, "seen": I32, "rssi_avg": I32, "rssi": A}, ["macaddr", "seen", "rssi_avg", "rssi"]),
                                                                            # wifi_ubus.c wifi_ubus_monitor_get_cb
    "ap.status": ({"channel": I32, "bssid": S, "ssid": S, "utilization": I32, "standard": S, "bandwidth": I32,
                   "status": S, "num_stations": I32, "enabled": I8, "encryption": S, "hidden": I32,
                   "max_stations": I32, "ifname": S, "band": S},
                  ["channel", "bssid", "ssid", "utilization", "num_stations", "enabled", "max_stations"]),  # wifi_ubus_ap_status_cb
    "ap.stats": ({k: I64 for k in ["tx_bytes", "tx_packets", "tx_unicast_packets", "tx_multicast_packets",
                                   "tx_broadcast_packets", "tx_error_packets", "tx_retrans_packets",
                                   "tx_retrans_fail_packets", "tx_retry_packets", "tx_multi_retry_packets",
                                   "tx_dropped_packets", "ack_fail_packets", "aggregate_packets", "rx_bytes",
                                   "rx_packets", "rx_unicast_packets", "rx_multicast_packets", "rx_broadcast_packets",
                                   "rx_error_packets", "rx_dropped_packets", "rx_unknown_packets"]}, []),  # wifi_ubus_ap_stats_cb
    "sta": ({"macaddr": S, "bssid": S, "channel": I32, "rssi": I32, "stats": T, "in_network": I64, "maxrate": I32,
             "rssi_avg": I32, "tx_rate_latest": T, "rx_rate_latest": T}, ["macaddr", "bssid", "channel"]),  # wifi_ubus_parse_sta
    "sta.stats": ({k: I64 for k in ["tx_total_pkts", "tx_total_bytes", "tx_failures", "tx_pkts_retries",
                                    "rx_data_pkts", "rx_data_bytes", "rx_failures"]}, []),  # wifi_ubus_get_sta_stats
    "bsta.status": ({"status": S, "channel": I32, "bandwidth": I32, "macaddr": S, "bssid": S, "ssid": S, "4addr": I8,
                     "frequency": I32}, ["status", "macaddr", "4addr"]),  # wifi_ubus_bsta_status_cb (BOOL = int8)
    "scan.bss": ({"ssid": S, "bssid": S, "channel": I32, "bandwidth": I32, "rssi": I32, "load_stas": I32,
                  "load_utilization": I32}, ["ssid", "bssid", "channel", "bandwidth", "rssi", "load_stas",
                                             "load_utilization"]),           # wifi_ubus_radio_scanresults_cb
    "chan": ({"channel": I32, "freq": I32, "noise": I32, "diagnostics": T}, ["channel"]),  # wifi_ubus_channels_info_cb
    "chan.diag": ({k: I64 for k in ["channel_busy", "tx_airtime", "rx_airtime", "obss_airtime", "cca_time",
                                    "false_cca_count"]}, []),
    "pref": ({"opclass": I32, "bandwidth": I32, "txpower": I32, "channels": A},
             ["opclass", "bandwidth", "txpower", "channels"]),               # wifi_ubus_opclass_preferences_cb
    "pref.chan": ({"channel": I32, "score": I32, "dfs": I32, "dfs_state": S, "cac_time": I32, "nop_time": I32,
                   "ctrl_channels": A},
                  ["channel", "score", "dfs", "ctrl_channels"]),
}


def check_policy(tbl, key, errs, where):
    pol, req = POL[key]
    for f in req:
        if f not in tbl:
            errs.append(f"{where}: required field {f} missing")
    for f, v in tbl.items():
        if f in pol and v["t"] != pol[f]:
            errs.append(f"{where}: {f} is {v['t']}, map-agent expects {pol[f]}")


def pg(t, k):
    return plain(t[k]) if k in t else None


def plain(v):
    if v["t"] == "table":
        return {k: plain(x) for k, x in v["v"].items()}
    if v["t"] == "array":
        return [plain(x) for x in v["v"]]
    return v["v"]


WLSTUB = r"""#!/bin/sh
# wl stub (offline test): txchain/rxchain bitmaps, scans (channel 100 rejected), scanresults, a stateful DFS mover,
# chanspec, chan_info, dfs_status_all, chanim_stats. Output layouts and where they come from:
#   dfs_ap_move get  "version=1, move status=N" + "AP Target Chanspec ..." (DJA0231 runs, 17 Oct)
#   chan_info <ch>   a DJA0231 capture (8 Oct) for non-DFS, usable and NOP channels; the line of a
#                    cleared DFS channel ("RADAR Sensitive" without "Passive") is ASSUMED (IOPSYS libwifi's reading)
#   dfs_status_all   the "version: 1, num_sub_status: 2" block of the same 8 Oct capture; that this block is
#                    dfs_status_all's output is ASSUMED (the capture doesn't name the command)
#   chanim_stats     the MR22.1 soak capture layout (version 3, header row, one row); values changed for the test
# Mover modes (file mode): idle; ok (status 2 for 8 reads, then idle on the target); fail (2 for 2 reads, then 1);
# stuck (status 4 for ever, as on 17 Oct). File force overrides the status (x = unreadable output).
echo "$*" >> /tmp/t/out/wl-calls.log
S=/tmp/t/out/wlstate; mkdir -p $S
mode=$(cat $S/mode 2>/dev/null || echo idle)
case "$3" in
revinfo) case "$2" in wl0) c=0x4363;; wl1) c=0x4366;; *) echo 'wl: Unsupported'; exit 1;; esac
         printf 'vendorid 0x14e4\ndeviceid 0x43c4\nradiorev 0x2103eb\nchipnum %s\nchiprev 0x4\nchippackage 0x0\ncorerev 0x41\nboardid 0x85d\n' "$c";;
txchain) echo 0x3;;
rxchain) echo 0x7;;
actframe) ;;
add_ie|del_ie) f=$S/ie.$2; line="$4 $5 $6 $7"
	if [ "$3" = add_ie ]; then echo "$line" >> $f
	else grep -vxF "$line" $f > $f.n 2>/dev/null; mv $f.n $f; fi;;
list_ie) i=0; [ -f $S/ie.$2 ] && while read -r fl len oui data; do
	  printf '\nIE index = %d\n-----------------\nPkt Flg = 0x%x\nLength  = %s\nOUI     = %s\nData:\n' $i $fl $len $oui
	  echo "$data" | sed 's/../& /g'; i=$((i+1)); done < $S/ie.$2; true;;
scan) if [ -f $S/busy_after_scan ]; then rm -f $S/busy_after_scan; echo 2 > $S/force; fi
      case "$*" in *"-c 100 "*|*"-c 100") echo "wl: Scan Rejected"; exit 1;; esac;;
scanresults) printf 'SSID: "nb-5"\nMode: Managed\tRSSI: -70 dBm\tSNR: 20 dB\tnoise: -90 dBm\tFlags: \tChannel: 104/80\nBSSID: 02:4C:41:42:09:99\tCapability: ESS\nChanspec: 5GHz channel 106 80MHz (0xe06a)\nPrimary channel: 104\n\nSSID: "known"\nMode: Managed\tRSSI: -55 dBm\nBSSID: AA:BB:CC:00:00:02\tCapability: ESS\nChanspec: 5GHz channel 42 80MHz (0xe02a)\nPrimary channel: 36\n';;
dfs_ap_move)
	case "$4" in
	"") if [ -f $S/force ]; then f=$(cat $S/force)
	        if [ "$f" = x ]; then echo "wl: Unsupported"; exit 0; fi
	        printf 'version=1, move status=%s\nAP Target Chanspec 116/80 (0xe07a)\n' "$f"; exit 0; fi
	    n=$(cat $S/polls 2>/dev/null || echo 0); echo $((n+1)) > $S/polls; tg=$(cat $S/target 2>/dev/null)
	    case "$mode" in
	    stuck) printf 'version=1, move status=4\nAP Target Chanspec %s (0xe06a)\n' "$tg";;
	    ok) if [ "$n" -lt 8 ]; then printf 'version=1, move status=2\nAP Target Chanspec %s (0xe06a)\n' "$tg"
	        else touch $S/moved; printf 'version=1, move status=-1\ndfs AP move in IDLE state\n'; fi;;
	    fail) if [ "$n" -lt 2 ]; then printf 'version=1, move status=2\nAP Target Chanspec %s (0xe06a)\n' "$tg"
	          else printf 'version=1, move status=1\nRadar Found On Channel\n'; fi;;
	    *) printf 'version=1, move status=-1\ndfs AP move in IDLE state\n';;
	    esac;;
	-1) if [ "$mode" = stuck ]; then echo "wl: Busy"; exit 1; fi; rm -f $S/target $S/moved; echo idle > $S/mode;;
	*) echo "$4" > $S/target; echo 0 > $S/polls; rm -f $S/moved
	   if [ -f $S/stick ]; then echo stuck > $S/mode; elif [ "$4" = 108 ]; then echo fail > $S/mode; else echo ok > $S/mode; fi;;
	esac;;
dfs_status_all)
	n=$(cat $S/polls 2>/dev/null || echo 0); tg=$(cat $S/target 2>/dev/null)
	printf 'version: 1, num_sub_status: 2\n@0: state: In-Service Monitoring(ISM), time elapsed: 2864850ms, chanspec: 60/80 (0xE03A), chanspec last cleared: 60/80 (0xE03A), sub type: 0x00\n'
	if [ "$mode" = ok ] && [ "$n" -lt 8 ]; then
	  printf '@1: state: PRE-ISM Channel Availability Check(CAC), time elapsed: 19050ms, chanspec: %s (0xE06A), chanspec last cleared: none, sub type: 0x00\n' "$tg"
	else printf '@1: state: IDLE, time elapsed: 0ms, chanspec: none, chanspec last cleared: none, sub type: 0x00\n'; fi;;
chan_info)
	case "$4" in
	52|56|60|64) printf 'Channel %s\tA Band, RADAR Sensitive \n' "$4";;
	100|104|108|112) printf 'Channel %s\tA Band, RADAR Sensitive, Passive \n' "$4";;
	132|136) printf 'Channel %s\tA Band, RADAR Sensitive, Passive, Temporarily Out of Service for 31 minutes \n' "$4";;
	*) printf 'Channel %s\tA Band \n' "$4";;
	esac;;
chanim_stats) [ "$2" = wl1 ] || exit 1
	if [ "$4" = all ]; then
	  # the live .116 layout (25 Oct 2026): per-channel rows from the last scan; 0xe03a (80 MHz) is ignored; 104 (0xd068)
	  # is the off-channel survey of s.wl1 (busy obss+nocat+nopkt 7+3+2 = 12 %; txdur/inbss as on a DJA0231's 8 Nov passive
	  # rows, left out); 100 has a row but its scan request is rejected
	  printf 'version: 3 \nCHAN Interference Measurement:\nStats during last scan:\n chanspec: 0xd024 crsglitch cnt: 0 bad plcp: 0 noise: -86\n\t cca_txdur: 0 cca_inbss: 0 cca_obss:0 cca_nocat: 0 cca_nopkt: 0\n chanspec: 0xd028 crsglitch cnt: 11 bad plcp: 407 noise: -92\n\t cca_txdur: 0 cca_inbss: 0 cca_obss:2 cca_nocat: 4 cca_nopkt: 2\n chanspec: 0xd064 crsglitch cnt: 0 bad plcp: 39 noise: -93\n\t cca_txdur: 0 cca_inbss: 0 cca_obss:0 cca_nocat: 1 cca_nopkt: 1\n chanspec: 0xd068 crsglitch cnt: 3 bad plcp: 12 noise: -90\n\t cca_txdur: 3 cca_inbss: 11 cca_obss:7 cca_nocat: 3 cca_nopkt: 2\n chanspec: 0xe03a crsglitch cnt: 0 bad plcp: 1 noise: -80\n'
	  exit 0
	fi
	printf 'version: 3 \nchanspec tx   inbss   obss   nocat   nopkt   doze     txop     goodtx  badtx   glitch   badplcp  knoise  idle  timestamp\n0xe03a\t3\t9\t6\t1\t1\t0\t79\t1\t0\t0\t8\t-86\t77\t70652509\n';;
mbo) [ "$4" = ap_assoc_disallowed ] || exit 1
     case "$2" in wl1*) ;; *) echo "wl: Unsupported"; exit 0;; esac
     if [ -n "${5:-}" ]; then echo "$5" > $S/mbo.$2
     else echo "ap attribute assoc disallowed : $(cat $S/mbo.$2 2>/dev/null || echo 0)"; fi;;
ssid) case "$2" in wl0) echo 'Current SSID: "tch-24"';; wl1_2) echo 'Current SSID: "tch-wpa3-5"';;
      wl1_1) printf '%s\n' 'Current SSID: "Gu\x01est5"';; *) exit 1;; esac;;
bssid) case "$2" in wl0) echo 02:4C:41:42:00:10;; wl1_2) echo 02:4C:41:42:00:2E;; *) exit 1;; esac;;
chanspec) if [ -f $S/moved ]; then echo "$(cat $S/target) (0xe06a)"; else echo "60/80 (0xe03a)"; fi;;
*) exit 1;;
esac
"""

RESTART = r"""#!/bin/sh
# radio restart stub (-R): records the call and clears the stuck mover, as /etc/init.d/hostapd restart did on 17 Oct
echo "$*" >> /tmp/t/out/restart.log
S=/tmp/t/out/wlstate; rm -f $S/stick $S/target $S/moved; echo idle > $S/mode
"""

SCANCAC = r"""
W=/tmp/t/out/wlstate
c() { n=$1; shift; ubus call "$@" > /tmp/t/out/$n.txt 2>&1; echo rc=$? >> /tmp/t/out/$n.txt; }
/tmp/t/ubus-typed-call wifi.bsta.wlc1 status > /tmp/t/out/bsta.status1.json 2>&1
c b.disc wifi.bsta.wlc1 disconnect '{}'
/tmp/t/ubus-typed-call wifi.bsta.wlc1 4addr > /tmp/t/out/bsta.4addr.json 2>&1
c b.4on wifi.bsta.wlc1 4addr '{"enable":1}'
c b.4off wifi.bsta.wlc1 4addr '{"enable":0}'
c b.4bad wifi.bsta.wlc1 4addr '{"enable":"x"}'
c a.on wifi.ap.wl0 send_action '{"dst":"02:4c:41:42:01:01","wait":2000,"frame":"0409506f9a1a010d"}'
c a.off wifi.ap.wl1 send_action '{"dst":"02:4c:41:42:02:01","freq":5180,"wait":2000,"frame":"0409506F9A1A"}'
c a.badmac wifi.ap.wl0 send_action '{"dst":"nope","frame":"0409"}'
c a.badhex wifi.ap.wl0 send_action '{"dst":"02:4c:41:42:01:01","frame":"04g9"}'
c a.odd wifi.ap.wl0 send_action '{"dst":"02:4c:41:42:01:01","frame":"040"}'
c a.nofreq wifi.ap.wl0 send_action '{"dst":"02:4c:41:42:01:01","freq":3000,"frame":"0409"}'
sleep 1
/tmp/t/ubus-typed-call wifi.bsta.wlc1 status > /tmp/t/out/bsta.status2.json 2>&1
ubus listen wifi.radio > /tmp/t/out/radio-events.txt 2>&1 & RL=$!; sleep 1
tc() { n=$1; shift; /tmp/t/ubus-typed-call "$@" > /tmp/t/out/$n.json 2>&1; }
# A scan or an ok-mode CAC takes several wl forks per step under qemu (an ok CAC ends after the stub's 9th mover poll:
# 4-5 s on a loaded host, against the 4 s a fixed sleep allowed), so wait for the radio event instead: until the
# listener has N EVENT records in all, in whole seconds (the stock BusyBox sleep takes no fractions), at most 20.
wev() { i=0; while [ "$(grep -c "\"$1\"" /tmp/t/out/radio-events.txt)" -lt "$2" ] && [ $i -lt 20 ]; do sleep 1; i=$((i+1)); done; }
wcac() { wev cac-end "$1"; sleep 1; }
c s.wl1 wifi.radio.wl1 scan_ex '{"channel":[60,100,104]}'
c s.busy wifi.radio.wl1 scan_ex '{"channel":[36]}'
c s.bad wifi.radio.wl0 scan_ex '{"channel":[0]}'
c s.badtype wifi.radio.wl0 scan_ex '{"channel":["x"]}'
wev scan_finished 1
c c.gap wifi.radio.wl1 start_cac '{"channel":100,"bandwidth":80}'
c s.wl0 wifi.radio.wl0 scan_ex '{"channel":[1,6,11]}'
wev scan_finished 2
sleep 1
tc radio.wl1.scanresults_after wifi.radio.wl1 scanresults
c c.nondfs wifi.radio.wl1 start_cac '{"channel":36,"bandwidth":80}'
c c.24 wifi.radio.wl0 start_cac '{"channel":100,"bandwidth":20}'
c c.meth wifi.radio.wl1 start_cac '{"channel":100,"bandwidth":80,"method":0}'
c c.ok wifi.radio.wl1 start_cac '{"channel":100,"bandwidth":80,"method":2}'
tc radio.wl1.status_cac wifi.radio.wl1 status
tc pref.during wifi.radio.wl1 opclass_preferences
c c.busy wifi.radio.wl1 start_cac '{"channel":104,"bandwidth":80}'
wcac 1
c c.fail wifi.radio.wl1 start_cac '{"channel":108,"bandwidth":20}'
sleep 2
c c.stop wifi.radio.wl1 stop_cac '{}'
echo 2 > $W/force
c c.mv2 wifi.radio.wl1 start_cac '{"channel":100,"bandwidth":80}'
c s.mv2 wifi.radio.wl1 scan_ex '{"channel":[100]}'
tc radio.wl1.status_mv2 wifi.radio.wl1 status
echo 4 > $W/force
c c.mv4 wifi.radio.wl1 start_cac '{"channel":100,"bandwidth":80}'
echo x > $W/force
c c.mvx wifi.radio.wl1 start_cac '{"channel":100,"bandwidth":80}'
c s.mvx wifi.radio.wl1 scan_ex '{"channel":[100]}'
rm -f $W/force
touch $W/stick
c c.st1 wifi.radio.wl1 start_cac '{"channel":100,"bandwidth":80}'
sleep 3
c c.st2 wifi.radio.wl1 start_cac '{"channel":100,"bandwidth":80}'
wcac 4
touch $W/stick
c c.st3 wifi.radio.wl1 start_cac '{"channel":100,"bandwidth":80}'
sleep 1
c c.stop4 wifi.radio.wl1 stop_cac '{}'
sleep 2
c c.st5 wifi.radio.wl1 start_cac '{"channel":100,"bandwidth":80}'
rm -f $W/stick $W/target; echo idle > $W/mode
c s.rej wifi.radio.wl1 scan_ex '{"channel":[100]}'
sleep 2
touch $W/busy_after_scan
c s.abort wifi.radio.wl1 scan_ex '{"channel":[104,112]}'
sleep 3; rm -f $W/force
sleep 1; kill $RL; kill $BL; kill $F
"""

# The station state at ATTACH (wifimngr-tch bsta_sync) and the liveness PING (bsta_ping, 1 s here): the shim attaches
# to a new supplicant only at its next try (every 5 s after the old one's TERMINATING), so a join completed before
# that never reached it as an event. A supplicant already COMPLETED at the attach -> one connected event (BSSID,
# freq); after that one terminates without DISCONNECTED, a new one not connected -> one disconnected event (the
# reported BSSID); after that one terminates, another one not connected -> nothing (the last report already said
# disconnected); that one SIGKILLed (no TERMINATING) and a COMPLETED one in its place -> the PING finds the old one
# gone, the shim attaches again -> connected.
ATTACHSYNC = r"""
ubus listen wifi.bsta > /tmp/t/out/bsta-events2.txt 2>&1 & BL=$!; sleep 1
wbev() { i=0; while [ "$(grep -c '"wifi.bsta"' /tmp/t/out/bsta-events2.txt)" -lt "$1" ] && [ $i -lt 12 ]; do sleep 1; i=$((i+1)); done; }
/tmp/t/fake_wpa_ctrl /tmp/t/wlc/wlc1 /tmp/t/out/wpa-cmds2.log pre & F=$!
wbev 1; /tmp/t/ubus-typed-call wifi.bsta.wlc1 status > /tmp/t/out/bsta.status3.json 2>&1
kill $F; wait $F
/tmp/t/fake_wpa_ctrl /tmp/t/wlc/wlc1 /tmp/t/out/wpa-cmds3.log idle & F=$!
wbev 2; kill $F; wait $F
/tmp/t/fake_wpa_ctrl /tmp/t/wlc/wlc1 /tmp/t/out/wpa-cmds4.log idle & F=$!
i=0; while ! grep -q STATUS /tmp/t/out/wpa-cmds4.log 2>/dev/null && [ $i -lt 12 ]; do sleep 1; i=$((i+1)); done
sleep 2; kill -9 $F; wait $F
/tmp/t/fake_wpa_ctrl /tmp/t/wlc/wlc1 /tmp/t/out/wpa-cmds5.log pre & F=$!
wbev 3; sleep 1; kill $F; wait $F; kill $BL
"""

# R2 metrics: monitor_add/del/get over the stock monitor (one-shot requests), radio diagnostics sampled twice
MONITOR = f"""
echo --monitor >> /tmp/t/out/hostapd-calls.log
c() {{ n=$1; shift; ubus call "$@" > /tmp/t/out/$n.txt 2>&1; echo rc=$? >> /tmp/t/out/$n.txt; }}
tc() {{ n=$1; shift; /tmp/t/ubus-typed-call "$@" > /tmp/t/out/$n.json 2>&1; }}
tc diag.wl1.a wifi.radio.wl1 stats; tc diag.wl0.a wifi.radio.wl0 stats; tc diag.wl1.st wifi.radio.wl1 status
c m.bad wifi.ap.wl1 monitor_add '{{"sta":"nope"}}'
c m.nosta wifi.ap.wl1 monitor_get '{{}}'
c m.unknown wifi.ap.wl1 monitor_get '{{"sta":"{MON2}"}}'
c m.add1 wifi.ap.wl1 monitor_add '{{"sta":"{MON1.upper()}"}}'
c m.early wifi.ap.wl1 monitor_get '{{"sta":"{MON1}"}}'
c m.add2 wifi.ap.wl1 monitor_add '{{"sta":"{MON2}"}}'
c m.stale_add wifi.ap.wl1 monitor_add '{{"sta":"{STALE}"}}'
c m.stale wifi.ap.wl1 monitor_get '{{"sta":"{STALE}"}}'
c m.off wifi.ap.wl0 monitor_add '{{"sta":"{MON1}"}}'
sleep 2
tc m.get1 wifi.ap.wl1 monitor_get sta={MON1}
c m.get1txt wifi.ap.wl1 monitor_get '{{"sta":"{MON1}"}}'
tc diag.wl1.b wifi.radio.wl1 stats; tc diag.wl0.b wifi.radio.wl0 stats
sleep 4
c m.get2 wifi.ap.wl1 monitor_get '{{"sta":"{MON2}"}}'
c m.del1 wifi.ap.wl1 monitor_del '{{"sta":"{MON1}"}}'
c m.after_del wifi.ap.wl1 monitor_get '{{"sta":"{MON1}"}}'
c m.del_bad wifi.ap.wl1 monitor_del '{{"sta":"02:4c:41:42:03"}}'
"""


# DPP over Wi-Fi and the CCE: bSTA send_action/dpp_listen/dpp_stop_listen with the tee phases 2 and 3, then
# add_vendor_ie/del_vendor_ie on wl1 and wl1_2 with a vendor-IE wipe (a hostapd reload) between; the DFS mover is idle
DPPTEST = f"""
W=/tmp/t/out/wlstate; rm -f $W/force $W/target $W/moved $W/stick; echo idle > $W/mode
c() {{ n=$1; shift; ubus call "$@" > /tmp/t/out/$n.txt 2>&1; echo rc=$? >> /tmp/t/out/$n.txt; }}
echo --dpp >> /tmp/t/out/wl-calls.log
ubus listen wifi.sta wifi.iface > /tmp/t/out/dpp-events.txt 2>&1 & L=$!; sleep 1
c d.listen wifi.bsta.wlc1 dpp_listen '{{"freq":5300}}'
touch /tmp/t/tee-go2a; i=0; while [ ! -f /tmp/t/tee-sent2a ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done
sleep 1
c d.chirp0 wifi.bsta.wlc1 send_action '{{"dst":"ff:ff:ff:ff:ff:ff","freq":5300,"wait":2000,"frame":"{DPP_CHIRP}"}}'
touch /tmp/t/tee-go2; i=0; while [ ! -f /tmp/t/tee-sent2 ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done
sleep 1
c d.chirp wifi.bsta.wlc1 send_action '{{"dst":"ff:ff:ff:ff:ff:ff","freq":5180,"wait":2000,"frame":"{DPP_CHIRP}"}}'
c d.resp wifi.bsta.wlc1 send_action '{{"dst":"ff:ff:ff:ff:ff:ff","freq":5300,"wait":2000,"frame":"0409506f9a1a0101"}}'
c d.home wifi.bsta.wlc1 send_action '{{"dst":"{CONF}","wait":5,"frame":"0409506f9a1a0103"}}'
c d.band wifi.bsta.wlc1 send_action '{{"dst":"{CONF}","freq":2412,"frame":"0409"}}'
c d.bad wifi.bsta.wlc1 send_action '{{"dst":"{CONF}","freq":5180,"frame":"04g9"}}'
c d.off wifi.bsta.wlc1 dpp_listen '{{"freq":5180}}'
c d.lbad wifi.bsta.wlc1 dpp_listen '{{"freq":3000}}'
echo 4 > $W/force
c d.busy wifi.bsta.wlc1 send_action '{{"dst":"{CONF}","freq":5180,"frame":"0409506f9a1a0101"}}'
rm -f $W/force
echo 02:4c:41:42:00:4f > /tmp/t/sys/class/net/wlc1/address
c d.diff wifi.bsta.wlc1 send_action '{{"dst":"{CONF}","freq":5300,"wait":2000,"frame":"0409506f9a1a0102"}}'
echo {A_WL1} > /tmp/t/sys/class/net/wlc1/address
mv /tmp/t/out/af /tmp/t/out/af.hold
c d.fail wifi.bsta.wlc1 send_action '{{"dst":"{CONF}","freq":5300,"wait":2000,"frame":"{DPP_GAS_REQ}"}}'
mv /tmp/t/out/af.hold /tmp/t/out/af
c d.gas wifi.bsta.wlc1 send_action '{{"dst":"ff:ff:ff:ff:ff:ff","freq":5300,"wait":2000,"frame":"{DPP_GAS_REQ}"}}'
c d.stop wifi.bsta.wlc1 dpp_stop_listen '{{}}'
touch /tmp/t/tee-go3; i=0; while [ ! -f /tmp/t/tee-sent3 ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done
sleep 1; kill $L
echo --cce >> /tmp/t/out/wl-calls.log
c v.add wifi.ap.wl1 add_vendor_ie '{{"mgmt":3,"oui":"506f9a","data":"1E"}}'
c v.again wifi.ap.wl1 add_vendor_ie '{{"mgmt":3,"oui":"50:6f:9a","data":"1e"}}'
c v.other wifi.ap.wl1_2 add_vendor_ie '{{"mgmt":1,"oui":"00-90-4C","data":"0101"}}'
c v.badoui wifi.ap.wl1 add_vendor_ie '{{"oui":"506f","data":"1e"}}'
c v.odd wifi.ap.wl1 add_vendor_ie '{{"oui":"506f9a","data":"1e0"}}'
c v.nodata wifi.ap.wl1 add_vendor_ie '{{"oui":"506f9a"}}'
cp $W/ie.wl1 /tmp/t/out/ie-wl1-added.txt
sleep 1; rm -f $W/ie.wl1; sleep 2
cp $W/ie.wl1 /tmp/t/out/ie-wl1-readded.txt
c v.del wifi.ap.wl1 del_vendor_ie '{{"mgmt":3,"oui":"506f9a"}}'
c v.del2 wifi.ap.wl1_2 del_vendor_ie '{{"mgmt":1,"oui":"00904c","data":"0101"}}'
echo --cce-end >> /tmp/t/out/wl-calls.log
sleep 3
echo --cce-quiet >> /tmp/t/out/wl-calls.log
"""


# r2-tunneled: tee phase 4 (tunneled frames, probes, prunes, a whole frame as event 186, deauth reasons), then the
# stock Disconnected events that pick up the tee's reason (TSTA1 on the same AP, TSTA2 on another, TSTA3 none); phase 5
# after the buckets refill: the bursts
_disc = "\n".join("ubus send wireless.accesspoint.station '%s'" % json.dumps({"ap_name": a_, "macaddr": m_,
                   "state": "Disconnected"}) for a_, m_ in (("ap2", TSTA1), ("ap2", TSTA2), ("ap0", TSTA3)))
TUNTEST = f"""
ubus listen wifi.sta wifi.iface > /tmp/t/out/tun-events.txt 2>&1 & L=$!; sleep 1
touch /tmp/t/tee-go4; i=0; while [ ! -f /tmp/t/tee-sent4 ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done
{_disc}
sleep 2; kill $L; sleep 3
ubus listen wifi.sta wifi.iface > /tmp/t/out/tun-burst.txt 2>&1 & L=$!; sleep 1
touch /tmp/t/tee-go5; i=0; while [ ! -f /tmp/t/tee-sent5 ] && [ $i -lt 300 ]; do sleep 0.1; i=$((i+1)); done
sleep 2; kill $L
"""

# r3-service-prio: set_qos_map on wl0, wl1 (twice), wl1_2 (map-agent's own conversion of a DSCP table) and wl1_1 (no
# netdev: pending); refused bodies; send_qos_map_conf; the new associations of tee phase 6 + stock events, then the
# stock station list marks them Authorized (overlay); then wl1's netdev is re-created and wl1.1 appears, and so does
# wl0.1, which answers the driver probe as wl.ko (WIFIMNGR_TCH_QM_WLKO): its pending map is dropped with no dhd_ie
# SET (on wl.ko that buffer would be WLC_DOWN), then set_qos_map there is NOT_SUPPORTED and send_qos_map_conf NO_DATA
QM_TABLE = [d >> 3 for d in range(64)]
QM_TABLE[46] = 6
QM_MODEL = mapagent_qosmap(QM_TABLE)
QM_ALT = mapagent_qosmap([d & 1 for d in range(64)])                  # 32 exceptions: map-agent sends []
QM_SIMPLE = [255, 255, 0, 63] + [255, 255] * 6                           # dscp_pcp2qosmap_simple(1): every DSCP -> UP 1
_qset = lambda m: json.dumps({"set": m})
_qev = "\n".join("ubus send wireless.accesspoint.station '%s'" % json.dumps({"ap_name": "ap2", "macaddr": m_,
                  "state": "Associated"}) for m_ in (QSTA1, QSTA2, QSTA3, QSTA4))
QOSTEST = f"""
c() {{ n=$1; shift; ubus call "$@" > /tmp/t/out/$n.txt 2>&1; echo rc=$? >> /tmp/t/out/$n.txt; }}
echo --qos >> /tmp/t/out/wl-calls.log
c q.set0 wifi.ap.wl0 set_qos_map '{_qset(QM_MAP)}'
c q.set1 wifi.ap.wl1 set_qos_map '{_qset(QM_MAP)}'
c q.same wifi.ap.wl1 set_qos_map '{_qset(QM_MAP)}'
c q.bss wifi.ap.wl1_2 set_qos_map '{_qset(QM_MODEL)}'
c q.down wifi.ap.wl1_1 set_qos_map '{_qset(QM_MAP)}'
c q.short wifi.ap.wl1 set_qos_map '{_qset(QM_MAP[:14])}'
c q.odd wifi.ap.wl1 set_qos_map '{_qset(QM_MAP[:17])}'
c q.range wifi.ap.wl1 set_qos_map '{_qset([46, 6] + QM_MAP[2:4] + [16, 15] + QM_MAP[6:])}'
c q.exc wifi.ap.wl1 set_qos_map '{_qset([64, 6] + QM_MAP[2:])}'
c q.up wifi.ap.wl1 set_qos_map '{_qset([46, 8] + QM_MAP[2:])}'
c q.big wifi.ap.wl1 set_qos_map '{_qset([46, 256] + QM_MAP[2:])}'
c q.long wifi.ap.wl1 set_qos_map '{_qset([46, 6] * 22 + QM_MAP[2:])}'
c q.str wifi.ap.wl1 set_qos_map '{{"set":["46","6"]}}'
c q.empty wifi.ap.wl1 set_qos_map '{_qset(QM_ALT)}'
c q.none wifi.ap.wl1 set_qos_map '{{}}'
sleep 1
echo --qos-conf >> /tmp/t/out/wl-calls.log
c q.conf wifi.ap.wl0 send_qos_map_conf '{{"sta":"{STA1}"}}'
c q.conf_nocap wifi.ap.wl1 send_qos_map_conf '{{"sta":"{STA2}"}}'
c q.conf_unknown wifi.ap.wl1 send_qos_map_conf '{{"sta":"02:4c:41:42:09:09"}}'
c q.conf_nomap wifi.ap.wl0_1 send_qos_map_conf '{{"sta":"{STA1}"}}'
c q.conf_bad wifi.ap.wl1 send_qos_map_conf '{{"sta":"x"}}'
c q.simple wifi.ap.wl0_1 set_qos_map '{_qset(QM_SIMPLE)}'
sleep 1
echo --qos-assoc >> /tmp/t/out/wl-calls.log
touch /tmp/t/tee-go6; i=0; while [ ! -f /tmp/t/tee-sent6 ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done
{_qev}
sleep 1
echo --qos-auth >> /tmp/t/out/wl-calls.log
cp /tmp/t/hostapd-overlay.next.json /tmp/t/hostapd-overlay.json
sleep 2
echo --qos-recreate >> /tmp/t/out/wl-calls.log
echo 99 > /tmp/t/sys/ifindex.new; mv /tmp/t/sys/ifindex.new /tmp/t/sys/class/net/wl1/ifindex
mkdir -p /tmp/t/sys/class/net/wl1.1; echo 41 > /tmp/t/sys/class/net/wl1.1/ifindex
mkdir -p /tmp/t/sys/class/net/wl0.1; echo 42 > /tmp/t/sys/class/net/wl0.1/ifindex
sleep 2
c q.wlko wifi.ap.wl0_1 set_qos_map '{_qset(QM_MAP)}'
c q.wlko_conf wifi.ap.wl0_1 send_qos_map_conf '{{"sta":"{STA1}"}}'
sleep 1
echo --qos-end >> /tmp/t/out/wl-calls.log
"""

# mbo_disallow_assoc: write only a change, own only what the shim wrote, never clear the firmware's own
# full-BSS reason 2; the 2.4 GHz radio has no MBO iovar; wl1_1 keeps reason 1 for the crash/-C case in BLKRESTART
W = "/tmp/t/out/wlstate"
MBOTEST = f"""
c() {{ n=$1; shift; ubus call "$@" > /tmp/t/out/$n.txt 2>&1; echo rc=$? >> /tmp/t/out/$n.txt; }}
echo --mbo >> /tmp/t/out/wl-calls.log
c mb.set wifi.ap.wl1 mbo_disallow_assoc '{{"reason":2}}'
cat {W}/mbo.wl1 > /tmp/t/out/mbo-wl1-set.txt; cat /var/run/wifimngr-tch/mbo > /tmp/t/out/mbo-state-set.txt 2>&1
c mb.same wifi.ap.wl1 mbo_disallow_assoc '{{"reason":2}}'
c mb.clr wifi.ap.wl1 mbo_disallow_assoc '{{"reason":0}}'
cat {W}/mbo.wl1 > /tmp/t/out/mbo-wl1-clr.txt; ls /var/run/wifimngr-tch > /tmp/t/out/mbo-state-clr.txt 2>&1
echo 2 > {W}/mbo.wl1_2
c mb.fw wifi.ap.wl1_2 mbo_disallow_assoc '{{"reason":2}}'
c mb.fwclr wifi.ap.wl1_2 mbo_disallow_assoc '{{"reason":0}}'
cat {W}/mbo.wl1_2 > /tmp/t/out/mbo-wl1_2-fw.txt; echo 0 > {W}/mbo.wl1_2
c mb.u wifi.ap.wl0 mbo_disallow_assoc '{{"reason":2}}'
c mb.bad wifi.ap.wl1 mbo_disallow_assoc '{{"reason":7}}'
c mb.none wifi.ap.wl1 mbo_disallow_assoc '{{}}'
c mb.keep wifi.ap.wl1_1 mbo_disallow_assoc '{{"reason":1}}'
echo --mbo-end >> /tmp/t/out/wl-calls.log
"""

# aliases (-A): map-agent's own name for a BSS it added ("wl1.1") served as a second object of the Homeware BSS the
# apply picked by role (here wl1_2, the stock layout's backhaul BSS; wl1_1 is the guest), its events under that name;
# refused lines: another radio's name, not dotted, no such BSS, a second alias for wl1_2, no Homeware name. Then the
# alias moves (wl1.2) and the file goes (no alias). Before the file exists the shim serves no dotted name.
ASTA = "02:4c:41:42:0d:01"
_abtm = "ubus send wireless.accesspoint.station.btm_report '%s'" % json.dumps({"ap_name": "ap4", "macaddr": ASTA,
    "response_code": 0, "target_mac": "02:4c:41:42:00:10", "body": ""})
_aev = lambda st: "ubus send wireless.accesspoint.station '%s'" % json.dumps({"ap_name": "ap4", "macaddr": ASTA, "state": st})
ALIASTEST = f"""
c() {{ n=$1; shift; ubus call "$@" > /tmp/t/out/$n.txt 2>&1; echo rc=$? >> /tmp/t/out/$n.txt; }}
ubus list > /tmp/t/out/al.list0.txt 2>&1
echo --alias >> /tmp/t/out/wl-calls.log
ubus listen wifi.sta > /tmp/t/out/al-events.txt 2>&1 & L=$!
ubus listen wifi.radio > /tmp/t/out/al-radio.txt 2>&1 & LR=$!; sleep 1
printf '# map-agent name, Homeware BSS\nwl1.1 wl1_2\nwl0.1 wl1_1\nwl1_9 wl1_1\nwl1.3 wl9_9\nwl1.4 wl1_2\nwl1.1x wl1_1\nwl1.\n' > /tmp/t/ifalias.tmp
mv /tmp/t/ifalias.tmp /tmp/t/ifalias; sleep 1
ubus list > /tmp/t/out/al.list1.txt 2>&1
/tmp/t/ubus-typed-call wifi.ap.wl1.1 status > /tmp/t/out/al.status.json 2>&1
/tmp/t/ubus-typed-call wifi.ap.wl1_2 status > /tmp/t/out/al.status_hw.json 2>&1
c al.mbo1 wifi.ap.wl1.1 mbo_disallow_assoc '{{"reason":1}}'
cat {W}/mbo.wl1_2 > /tmp/t/out/al.mbo-wl1_2-set.txt; cat /var/run/wifimngr-tch/mbo > /tmp/t/out/al.mbo-state.txt 2>&1
c al.mbo0 wifi.ap.wl1.1 mbo_disallow_assoc '{{"reason":0}}'
cat {W}/mbo.wl1_2 > /tmp/t/out/al.mbo-wl1_2-clr.txt
{_aev("Associated")}
{_abtm}
sleep 1
/tmp/t/ubus-typed-call wifi.ap.wl1.1 assoclist > /tmp/t/out/al.assoclist.json 2>&1
c al.mbo1b wifi.ap.wl1.1 mbo_disallow_assoc '{{"reason":1}}'
printf 'wl1.2 wl1_2\n' > /tmp/t/ifalias.tmp; mv /tmp/t/ifalias.tmp /tmp/t/ifalias; sleep 1
cat {W}/mbo.wl1_2 > /tmp/t/out/al.mbo-wl1_2-moved.txt; cat /var/run/wifimngr-tch/mbo > /tmp/t/out/al.mbo-state-moved.txt 2>&1
ubus list > /tmp/t/out/al.list2.txt 2>&1
{_aev("Disconnected")}
sleep 1
rm -f /tmp/t/ifalias; sleep 1
ubus list > /tmp/t/out/al.list3.txt 2>&1
c al.gone wifi.ap.wl1.2 status
kill $L $LR
echo --alias-end >> /tmp/t/out/wl-calls.log
"""

# BTM Response sources (btm_dup): tee phase 7, the stock copy of its token 6 (upper-case MAC: dropped) and a new
# stock token 5 (sent), tee phase 8 (the tee's token 5: dropped), then after the 1.5 s window token 6 again (sent)
_bst = lambda mac, tok: "ubus send wireless.accesspoint.station.btm_report '%s'" % json.dumps({"ap_name": "ap2",
    "macaddr": mac, "response_code": 0, "target_mac": A_WL0, "body": _btm(tok, 0, A_WL0)})
BTMTEST = f"""
ubus listen wifi.sta > /tmp/t/out/btm-events.txt 2>&1 & L=$!; sleep 1
touch /tmp/t/tee-go7; i=0; while [ ! -f /tmp/t/tee-sent7 ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done
{_bst(BSTA1.upper(), 6)}
{_bst(BSTA1, 5)}
touch /tmp/t/tee-go8; i=0; while [ ! -f /tmp/t/tee-sent8 ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done
sleep 2
{_bst(BSTA1, 6)}
sleep 1; kill $L
"""

# association control timing (test ceiling WIFIMNGR_TCH_BLOCK_MAX_S=4): STA10 with validity 2 s on wl1, STA14 with none
# (the ceiling) on wl0; read the shim's lists after 3 s and 6 s
STEER = f"""
c() {{ n=$1; shift; ubus call "$@" > /tmp/t/out/$n.txt 2>&1; echo rc=$? >> /tmp/t/out/$n.txt; }}
echo --w.timed >> /tmp/t/out/hostapd-calls.log
c t.block10 wifi.ap.wl1 block_sta '{{"client":"{STA10}","block":1,"validity":2}}'
c t.block14 wifi.ap.wl0 block_sta '{{"client":"{STA14}","block":1}}'
sleep 3
c t.mid1 wifi.ap.wl1 blocked_stas '{{}}'
c t.mid0 wifi.ap.wl0 blocked_stas '{{}}'
sleep 3
c t.end1 wifi.ap.wl1 blocked_stas '{{}}'
c t.end0 wifi.ap.wl0 blocked_stas '{{}}'
"""

# restart mid-validity: a crash (kill -9) leaves the state file; -C (prerm) releases it; the next start after a crash
# releases what the crashed instance held; SIGTERM releases at exit. The stock ACL must end as the user's list.
BLKRESTART = f"""
c() {{ n=$1; shift; ubus call "$@" > /tmp/t/out/$n.txt 2>&1; echo rc=$? >> /tmp/t/out/$n.txt; }}
start_shim() {{ /tmp/t/wifimngr-tch -v -t none -T none 2>> /tmp/t/out/shim.err & S=$!; sleep 3; }}
echo --r.crash >> /tmp/t/out/hostapd-calls.log
c r.block wifi.ap.wl1 block_sta '{{"client":"{STA11}","block":1,"validity":60}}'
kill -9 $S; sleep 1
cat /var/run/wifimngr-tch/blocks > /tmp/t/out/state-after-crash.txt 2>&1
cat /var/run/wifimngr-tch/mbo > /tmp/t/out/mbo-after-crash.txt 2>&1; cat /tmp/t/out/wlstate/mbo.wl1_1 > /tmp/t/out/mbo-wl1_1-crash.txt
echo --r.cleanup >> /tmp/t/out/hostapd-calls.log
/tmp/t/wifimngr-tch -C > /tmp/t/out/cleanup.txt 2>&1; echo rc=$? >> /tmp/t/out/cleanup.txt
cat /tmp/t/out/wlstate/mbo.wl1_1 > /tmp/t/out/mbo-wl1_1-cleanup.txt
ls /var/run/wifimngr-tch > /tmp/t/out/state-after-cleanup.txt 2>&1
echo --r.start2 >> /tmp/t/out/hostapd-calls.log
start_shim
c r.block2 wifi.ap.wl1 block_sta '{{"client":"{STA12}","block":1}}'
c r.mbo2 wifi.ap.wl1_2 mbo_disallow_assoc '{{"reason":3}}'
kill -9 $S; sleep 1
echo --r.start3 >> /tmp/t/out/hostapd-calls.log
start_shim
c r.block3 wifi.ap.wl0 block_sta '{{"client":"{STA13}","block":1}}'
cat /tmp/t/out/wlstate/mbo.wl1_2 > /tmp/t/out/mbo-wl1_2-start3.txt
c r.mbo3 wifi.ap.wl1 mbo_disallow_assoc '{{"reason":1}}'
echo --r.term >> /tmp/t/out/hostapd-calls.log
kill $S; sleep 2
ls /var/run/wifimngr-tch > /tmp/t/out/state-after-term.txt 2>&1
cat /tmp/t/out/wlstate/mbo.wl1 > /tmp/t/out/mbo-wl1-term.txt
ubus call wireless.accesspoint.acl get > /tmp/t/out/acl-final.json 2>&1
"""


# capability file as easymesh-agent writes it (-K): wl1 with the sidecar's SAE on the fronthaul list, wl0 with none
# (no line: the fields are left out); junk and malformed selectors are skipped
RADIO_CAPS = """# comment
wl1 bbss_akms 000fac02 000fac06
wl1 fbss_akms 000FAC02 000fac06 000fac08 00fac08 000fac0g
wl1 ciphers 000fac04 000fac02
wl9 fbss_akms 000fac12
wl1
junk line
"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rootfs", required=True, help="a stock 20.3.c MR21.1 root filesystem (read-only)")
    ap.add_argument("--wifimngr", default=os.path.join(REPO, "packages/wifimngr-tch/root/usr/sbin/wifimngr-tch"),
                    help="the ARM static wifimngr-tch (default: the package root's)")
    ap.add_argument("--helpers", help="a directory with prebuilt ubus-typed-call and fake_wpa_ctrl")
    ap.add_argument("--toolchain", default=os.environ.get("TC"), help="the arm-linux-musleabi toolchain (bin directory)")
    ap.add_argument("--easymesh-work", default=os.environ.get("EASYMESH_WORK"),
                    help="a scripts/build-easymesh.py work tree (headers and static libubox/libubus)")
    ap.add_argument("--incdir", help="headers for the helpers (default: WORK/spike/sysroot/include)")
    ap.add_argument("--libdir", help="libubox.a and libubus.a for the helpers (default: WORK/out/lib)")
    ap.add_argument("--out", help="keep the captured outputs and result.json here")
    ap.add_argument("--no-alias-opt", action="store_true",
                    help="start the shim without -A (a build before 2026.11.20-1: the negative control of the alias check)")
    a = ap.parse_args()
    if not os.path.isfile(a.wifimngr):
        sys.exit("no wifimngr-tch binary at %s (scripts/build-easymesh.py installs it; or give --wifimngr)" % a.wifimngr)
    work = tempfile.mkdtemp(prefix="wifimngr-tch-test-")
    t = os.path.join(work, "t")
    os.makedirs(os.path.join(t, "out"))
    helpers = a.helpers
    if not helpers:
        incdir = a.incdir or (a.easymesh_work and os.path.join(a.easymesh_work, "spike/sysroot/include"))
        libdir = a.libdir or (a.easymesh_work and os.path.join(a.easymesh_work, "out/lib"))
        if not (a.toolchain and incdir and libdir):
            shutil.rmtree(work)
            sys.exit("give --helpers DIR, or --toolchain (TC) and --easymesh-work (EASYMESH_WORK) to build them")
        helpers = os.path.join(work, "helpers")
        os.makedirs(helpers)
        build_helpers(a.toolchain, incdir, libdir, helpers)
    shutil.copy(a.wifimngr, os.path.join(t, "wifimngr-tch"))
    for f in HELPERS:
        shutil.copy(os.path.join(helpers, f), os.path.join(t, f))
    json.dump(OBJECTS, open(os.path.join(t, "hostapd-data.json"), "w"))
    json.dump(WRITES, open(os.path.join(t, "hostapd-writes.json"), "w"))
    json.dump(ACL, open(os.path.join(t, "hostapd-acl.json"), "w"))
    open(os.path.join(t, "fake_hostapd.lua"), "w").write(FAKE_HOSTAPD)
    open(os.path.join(t, "typedemo.lua"), "w").write(
        'local u = require("ubus"); local l = require("uloop"); l.init(); local c = u.connect()\n'
        'c:add({ ["lua.typedemo"] = { get = { function(r) c:reply(r, { small = 7, big = 6000000000, flag = true,'
        ' streams = 3 }) end, {} } } }); l.run()\n')
    open(os.path.join(t, "wlstub.sh"), "w").write(WLSTUB)
    os.chmod(os.path.join(t, "wlstub.sh"), 0o755)
    open(os.path.join(t, "fcctl"), "w").write('#!/bin/sh\necho "$*" >> /tmp/t/out/fcctl.log\n')
    os.chmod(os.path.join(t, "fcctl"), 0o755)
    os.makedirs(os.path.join(t, "stainfo"))
    for k, v in STAINFO.items():
        open(os.path.join(t, "stainfo", k), "w").write(v + "\n")
    open(os.path.join(t, "radio-caps"), "w").write(RADIO_CAPS)
    for k_, v_ in (("wl0", 10), ("wl1", 11), ("wl1.2", 13)):          # /sys/class/net: no wl0.1, no wl1.1 (yet)
        os.makedirs(os.path.join(t, "sys", "class", "net", k_))
        open(os.path.join(t, "sys", "class", "net", k_, "ifindex"), "w").write("%d\n" % v_)
    for k_, v_ in (("wl0", A_WL0), ("wl1", A_WL1), ("wl1.2", A_WL1_2), ("wlc1", A_WL1)):   # wlc1 shares wl1's
        os.makedirs(os.path.join(t, "sys", "class", "net", k_), exist_ok=True)
        open(os.path.join(t, "sys", "class", "net", k_, "address"), "w").write(v_ + "\n")
    os.makedirs(os.path.join(t, "out", "af"))
    ov_ap2 = dict(STATION["ap2"])
    for m_ in (QSTA1, QSTA2, QSTA3):
        ov_ap2[m_] = {"state": "Associated Authenticated Authorized", "rssi": -50}
    ov_ap2[QSTA4] = {"state": "Associated", "rssi": -50}
    json.dump({"wireless.accesspoint.station": {"ap2": ov_ap2}}, open(os.path.join(t, "hostapd-overlay.next.json"), "w"))
    open(os.path.join(t, "restart.sh"), "w").write(RESTART)
    os.chmod(os.path.join(t, "restart.sh"), 0o755)
    calls = [("radio.wl0.status", "wifi.radio.wl0 status"), ("radio.wl1.status", "wifi.radio.wl1 status"),
             ("radio.wl0.stats", "wifi.radio.wl0 stats"), ("radio.wl1.scanresults", "wifi.radio.wl1 scanresults"),
             ("radio.wl0.scanresults", "wifi.radio.wl0 scanresults"),
             ("radio.wl1.channels_info", "wifi.radio.wl1 channels_info"),
             ("radio.wl1.opclass_preferences", "wifi.radio.wl1 opclass_preferences"),
             ("radio.wl0.opclass_preferences", "wifi.radio.wl0 opclass_preferences"),
             ("ap.wl0.status", "wifi.ap.wl0 status"), ("ap.wl1.status", "wifi.ap.wl1 status"),
             ("ap.wl1_2.status", "wifi.ap.wl1_2 status"), ("ap.wl0_1.status", "wifi.ap.wl0_1 status"),
             ("ap.wl0.stats", "wifi.ap.wl0 stats"), ("ap.wl1.stations", "wifi.ap.wl1 stations"),
             ("ap.wl0.stations", "wifi.ap.wl0 stations"), ("ap.wl1.stations_one", f"wifi.ap.wl1 stations sta={STA2}"),
             ("ap.wl1.stations_none", f"wifi.ap.wl1 stations sta={STA1}"), ("ap.wl1.assoclist", "wifi.ap.wl1 assoclist"),
             ("ap.wl1.blocked_before", "wifi.ap.wl1 blocked_stas")]
    # steering writes, sent with the stock ubus CLI (JSON numbers become int32, as map-agent's blobmsg_add_u32)
    STA9 = "02:4C:41:42:02:09"
    writes = [("w.disconnect", "wifi.ap.wl1", "disconnect", {"sta": STA2, "reason": 5}),
              ("w.disconnect_bad", "wifi.ap.wl1", "disconnect", {"sta": "not-a-mac", "reason": 5}),
              ("w.block", "wifi.ap.wl1", "block_sta", {"client": STA9, "block": 1, "band": 5}),
              ("w.block_again", "wifi.ap.wl1", "block_sta", {"client": STA9.lower(), "block": 1}),
              ("w.blocked_after", "wifi.ap.wl1", "blocked_stas", {}),
              ("w.unblock", "wifi.ap.wl1", "block_sta", {"client": STA9, "block": 0}),
              ("w.blocked_final", "wifi.ap.wl1", "blocked_stas", {}),
              ("w.block_user", "wifi.ap.wl1", "block_sta", {"client": USERMAC.upper(), "block": 1}),
              ("w.blocked_user", "wifi.ap.wl1", "blocked_stas", {}),
              ("w.unblock_user", "wifi.ap.wl1", "block_sta", {"client": USERMAC, "block": 0}),
              ("w.unblock_unknown", "wifi.ap.wl1", "block_sta", {"client": OTHER, "block": 0}),
              ("w.block_badval", "wifi.ap.wl1", "block_sta", {"client": OTHER, "validity": -1}),
              ("w.btm", "wifi.ap.wl0", "request_btm",
               {"sta": STA1, "target_ap": [{"bssid": "02:4c:41:42:00:20", "bssid_info": 143, "reg": 128,
                                            "channel": 60, "phy": 9},
                                           {"bssid": "02:4c:41:42:00:21", "channel": 60}],
                "mode": 0x07, "disassoc_tmo": 100, "validity_int": 200, "dialog_token": 3}),
              ("w.btm_notarget", "wifi.ap.wl0", "request_btm", {"sta": STA1, "target_ap": [], "mode": 1}),
              ("w.bcn", "wifi.ap.wl1", "request_neighbor",
               {"client": STA2, "opclass": 115, "channel": 255, "bssid": "02:4c:41:42:00:21", "mode": "passive",
                "duration": 100, "reporting_detail": 1, "ssid": "tch-5",
                "channel_report": [{"opclass": 115, "channels": [36, 40]}, {"opclass": 118, "channels": [52]}],
                "request_element": [0, 221]}),
              ("w.bcn_min", "wifi.ap.wl0", "request_neighbor", {"client": STA1}),
              ("w.bcn_badmode", "wifi.ap.wl0", "request_neighbor", {"client": STA1, "mode": "table"})]
    callsh = "\n".join(f"/tmp/t/ubus-typed-call {c} > /tmp/t/out/{n}.json 2>&1" for n, c in calls)
    callsh += "\n" + "\n".join(
        "echo %s >> /tmp/t/out/hostapd-calls.log; ubus call %s %s '%s' > /tmp/t/out/%s.txt 2>&1; echo rc=$? >> /tmp/t/out/%s.txt"
        % ("--" + n, o_, m_, json.dumps(a_), n, n) for n, o_, m_, a_ in writes)
    events = [
        ("wireless.accesspoint.station", {"ap_name": "ap2", "macaddr": "02:4c:41:42:02:09", "state": "Associated"}),
        ("wireless.accesspoint.station", {"ap_name": "ap2", "macaddr": "02:4c:41:42:02:09", "state": "Authorized"}),
        ("wireless.accesspoint.station", {"ap_name": "ap0", "macaddr": STA1, "state": "Disconnected"}),
        ("wireless.accesspoint.station", {"ap_name": "ap9", "macaddr": STA1, "state": "Associated"}),
        # cross-radio roam in the stock order (DJA0231, 11 Oct 2026): new association first, old disassociation late
        ("wireless.accesspoint.station", {"ap_name": "ap0", "macaddr": "02:4c:41:42:02:0a", "state": "Associated"}),
        ("wireless.accesspoint.station", {"ap_name": "ap2", "macaddr": "02:4C:41:42:02:0A", "state": "Associated"}),
        ("wireless.accesspoint.station", {"ap_name": "ap0", "macaddr": "02:4c:41:42:02:0a", "state": "Disconnected"}),
        ("wireless.accesspoint.station", {"ap_name": "ap2", "macaddr": "02:4c:41:42:02:0a", "state": "Disconnected"}),
        ("wireless.accesspoint.station.btm_report", {"ap_name": "ap2", "macaddr": STA2,
                                                      "target_mac": "02:4c:41:42:00:10", "response_code": 0}),
        # reject (status 7, no target), and a report from an unknown AP
        ("wireless.accesspoint.station.btm_report", {"ap_name": "ap0", "macaddr": STA1, "response_code": 7,
                                                      "body": ""}),
        ("wireless.accesspoint.station.btm_report", {"ap_name": "ap9", "macaddr": STA1, "response_code": 0}),
    ]
    # beacon reports: the stock event layout (disassembly hostapd the function at 0x7c618; a DJA0231 capture, 11 Oct 2026, test MACs here): one
    # event per reported BSS with "body" = one Measurement Report element (EID 0x27, Beacon), then an empty body
    bcn_events = [
        ("wireless.accesspoint.station.beacon_report", {"event": "response", "ap_name": "ap0", "macaddr": STA1.upper(),
         "bssid": "02:4c:41:42:00:10", "channel": 6, "rcpi": 138, "rsni": 255, "body": BCN_EL1}),
        ("wireless.accesspoint.station.beacon_report", {"event": "response", "ap_name": "ap0", "macaddr": STA1,
         "bssid": "02:4c:41:42:00:11", "channel": 6, "rcpi": 94, "rsni": 255, "body": BCN_EL2}),
        ("wireless.accesspoint.station.beacon_report", {"event": "response", "ap_name": "ap0", "macaddr": STA1,
         "body": "26" + BCN_EL2[2:]}),                       # not EID 0x27: ignored
        ("wireless.accesspoint.station.beacon_report", {"event": "response", "ap_name": "ap0", "macaddr": STA1,
         "body": BCN_EL2[:-2]}),                             # length byte doesn't match: ignored
        ("wireless.accesspoint.station.beacon_report", {"event": "response", "ap_name": "ap0", "macaddr": STA1, "body": ""}),
        ("wireless.accesspoint.station.beacon_report", {"event": "response", "ap_name": "ap2", "macaddr": STA2,
         "bssid": "02:4c:41:42:00:21", "channel": 36, "rcpi": 120, "rsni": 255, "body": BCN_EL3}),
        ("wireless.accesspoint.station.beacon_report", {"event": "timeout", "ap_name": "ap2", "macaddr": STA2, "body": ""}),
        ("wireless.accesspoint.station.beacon_report", {"event": "response", "ap_name": "ap9", "macaddr": STA1, "body": BCN_EL1}),
    ]
    events += bcn_events
    sends = "\n".join("ubus send %s '%s'" % (e, json.dumps(m)) for e, m in events)
    script = f"""
set -u; cd /tmp/t
/sbin/ubusd & sleep 1
lua /tmp/t/fake_hostapd.lua & sleep 1
mkdir -p /tmp/t/wlc; /tmp/t/fake_wpa_ctrl /tmp/t/wlc/wlc1 /tmp/t/out/wpa-cmds.log & F=$!
ubus listen wifi.bsta > /tmp/t/out/bsta-events.txt 2>&1 & BL=$!; sleep 1
export WIFIMNGR_TCH_STAINFO_DIR=/tmp/t/stainfo WIFIMNGR_TCH_WL=/tmp/t/wlstub.sh WIFIMNGR_TCH_SCAN_STEP_MS=1200 \
  WIFIMNGR_TCH_CAC_POLL_MS=300 WIFIMNGR_TCH_CAC_GAP_MS=4000 WIFIMNGR_TCH_CAC_STALL_MS=1500 \
  WIFIMNGR_TCH_RESTART_MIN_MS=60000 WIFIMNGR_TCH_BLOCK_MAX_S=4 WIFIMNGR_TCH_VIE_CHECK_MS=1000 \
  WIFIMNGR_TCH_DHDIE_LOG=/tmp/t/out/dhdie.log WIFIMNGR_TCH_SYS=/tmp/t/sys WIFIMNGR_TCH_QM_POLL_MS=200 WIFIMNGR_TCH_QM_WLKO=wl0.1 \
  WIFIMNGR_TCH_QM_CHECK_MS=500 WIFIMNGR_TCH_FCCTL=/tmp/t/fcctl WIFIMNGR_TCH_ASSOC_HOLD_MS=1000 WIFIMNGR_TCH_BTM_DUP_MS=1500 \
  WIFIMNGR_TCH_AF_LOG=/tmp/t/out/af/log WIFIMNGR_TCH_DPP_PEND_MS=10000 WIFIMNGR_TCH_ALIAS_POLL_MS=200 WIFIMNGR_TCH_BSTA_PING_MS=1000
/tmp/t/wifimngr-tch -v -b wlc1:/tmp/t/wlc -t /tmp/t/tee.1 -T /tmp/t/wltee.1 -R /tmp/t/restart.sh -K /tmp/t/radio-caps {"" if a.no_alias_opt else "-A /tmp/t/ifalias"} 2> /tmp/t/out/shim.err & S=$!; sleep 2
/tmp/t/ubus-typed-call wifi.bsta.wlc1 status > /tmp/t/out/bsta.status0.json 2>&1
sleep 2
ubus list > /tmp/t/out/ubus-list.txt
ubus -v list wifi.ap.wl0 > /tmp/t/out/ap-methods.txt 2>&1
ubus -v list wifi.radio.wl0 > /tmp/t/out/radio-methods.txt 2>&1
{callsh}
lua /tmp/t/typedemo.lua & T=$!; sleep 1
/tmp/t/ubus-typed-call lua.typedemo get > /tmp/t/out/lua-typedemo.json 2>&1; kill $T
ubus listen wifi.sta wifi.iface > /tmp/t/out/events.txt 2>&1 & L=$!; sleep 1
{sends}
sleep 2; kill $L
ubus listen wifi.iface wifi.sta > /tmp/t/out/tee-events.txt 2>&1 & L=$!; sleep 1
touch /tmp/t/tee-go; i=0; while [ ! -f /tmp/t/tee-sent ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done
sleep 1; kill $L
{STEER}
{SCANCAC}
{ATTACHSYNC}
{MONITOR}
{DPPTEST}
{TUNTEST}
{QOSTEST}
{MBOTEST}
{ALIASTEST}
{BTMTEST}
ps > /tmp/t/out/ps.txt
{BLKRESTART}
kill $S; sleep 1
"""
    open(os.path.join(t, "drive.sh"), "w").write(script)
    cmd = ["bwrap", "--unshare-all", "--uid", "0", "--gid", "0", "--die-with-parent", "--new-session",
           "--ro-bind", a.rootfs, "/", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/var/run",
           "--bind", t, "/tmp/t", "--clearenv", "--setenv", "PATH", "/usr/sbin:/usr/bin:/sbin:/bin",
           "--setenv", "LUA_PATH", "/usr/lib/lua/?.lua;;", "--", "/bin/sh", "/tmp/t/drive.sh"]
    th = threading.Thread(target=tee_sender, args=(t,), daemon=True)
    th.start()
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    th.join(5)
    o = os.path.join(t, "out")

    def r(n):
        txt = open(os.path.join(o, n + ".json")).read().strip()
        return json.loads(txt) if txt.startswith("{") else {"error": txt}

    errs = {}
    def pol(name, tbl, key, where=None):
        e = []
        check_policy(tbl, key, e, where or name)
        errs.setdefault(name, []).extend(e)
        return not e

    res = {n: r(n) for n, _ in calls}
    rs0, rs1 = res["radio.wl0.status"], res["radio.wl1.status"]
    ok_rs = pol("radio.status", rs0, "radio.status") and pol("radio.status", rs1, "radio.status")
    ok_rs = ok_rs and plain(rs0["band"]) == "2.4GHz" and plain(rs0["opclass"]) == 81 and plain(rs0["channel"]) == 6 \
        and plain(rs0["macaddr"]) == "02:4c:41:42:00:10" and plain(rs1["opclass"]) == 128 \
        and plain(rs1["bandwidth"]) == 80 and plain(rs1["band"]) == "5GHz" and plain(rs0["rx_streams"]) == 3 \
        and plain(rs0["tx_streams"]) == 2 and plain(rs0["noise"]) == -91 and plain(rs0["acs_mode"]) == "enabled" \
        and plain(rs1["acs_mode"]) == "disabled" and plain(rs1["max_iface_ap"]) == 3 \
        and len(plain(rs1["supp_channels"])) == 18
    ok_caps = pg(rs1, "ap_akms") == ["000fac02", "000fac06"] \
        and pg(rs1, "sta_akms") == ["000fac02", "000fac06", "000fac08"] \
        and pg(rs1, "ap_ciphers") == ["000fac04", "000fac02"] and "sta_ciphers" not in rs1 \
        and not any(k in rs0 for k in ("ap_akms", "sta_akms", "ap_ciphers")) \
        and pg(rs0, "vendor_id") == "0x14e4" and pg(rs1, "vendor_id") == "0x14e4" \
        and list(rs1).index("max_iface_ap") < list(rs1).index("ap_akms") \
        and list(rs1).index("stats") < list(rs1).index("max_iface_ap")
    st = res["radio.wl0.stats"]
    ok_st = pol("radio.stats", st, "radio.stats") and plain(st["tx_bytes"]) == 9600000 and plain(st["rx_dropped_packets"]) == 4
    sc1, sc0 = res["radio.wl1.scanresults"], res["radio.wl0.scanresults"]
    bss = [x for x in sc1["accesspoints"]["v"]]
    ok_sc = len(bss) == 2 and len(sc0["accesspoints"]["v"]) == 1 and all(pol("scanresults", b["v"], "scan.bss") for b in bss)
    bw = {plain(b["v"]["bssid"]): plain(b["v"]["bandwidth"]) for b in bss}
    ok_sc = ok_sc and bw == {"aa:bb:cc:00:00:02": 80, "aa:bb:cc:00:00:03": 20}
    ch = res["radio.wl1.channels_info"]["channels"]["v"]
    cur = [c["v"] for c in ch if plain(c["v"]["channel"]) == 60]
    offn = {plain(c["v"]["channel"]): plain(c["v"]["noise"]) for c in ch if plain(c["v"]["channel"]) != 60 and "noise" in c["v"]}
    ok_ch = len(ch) == 18 and all(pol("channels_info", c["v"], "chan") for c in ch) and len(cur) == 1 \
        and pol("channels_info", cur[0]["diagnostics"]["v"], "chan.diag") and plain(cur[0]["freq"]) == 5300 \
        and offn == {36: -86, 40: -92, 100: -93, 104: -90}
    pr1, pr0 = res["radio.wl1.opclass_preferences"]["pref_opclass"]["v"], res["radio.wl0.opclass_preferences"]["pref_opclass"]["v"]
    ok_pr = all(pol("opclass_preferences", x["v"], "pref") and all(pol("opclass_preferences", c["v"], "pref.chan")
                                                                  for c in x["v"]["channels"]["v"]) for x in pr1 + pr0)
    ocs1 = sorted(plain(x["v"]["opclass"]) for x in pr1)
    ocs0 = sorted(plain(x["v"]["opclass"]) for x in pr0)
    ok_pr = ok_pr and ocs1 == [115, 118, 121, 124, 128] and ocs0 == [81]
    # map-agent's lookup (wifi_opclass_find_id_chan_from_channel): bandwidth, then the control channel in
    # ctrl_channels. 80 MHz entries are IEEE centre channels; 132/136 alone (no 140/144) make no 80 MHz block.
    def find_oc(prefs, ctrl, bwv):
        for x in prefs:
            if plain(x["v"]["bandwidth"]) != bwv:
                continue
            for c in x["v"]["channels"]["v"]:
                if ctrl in plain(c["v"]["ctrl_channels"]):
                    return plain(x["v"]["opclass"]), plain(c["v"]["channel"])
        return 0, 0
    oc80 = [x for x in pr1 if plain(x["v"]["opclass"]) == 128]
    blocks = {plain(c["v"]["channel"]): plain(c["v"]["ctrl_channels"]) for c in oc80[0]["v"]["channels"]["v"]} if oc80 else {}
    ok_pr = ok_pr and blocks == {42: [36, 40, 44, 48], 58: [52, 56, 60, 64], 106: [100, 104, 108, 112],
                                 155: [149, 153, 157, 161]}
    ok_pr = ok_pr and all(plain(c["v"]["ctrl_channels"]) == [plain(c["v"]["channel"])]
                          for x in pr1 + pr0 if plain(x["v"]["bandwidth"]) == 20 for c in x["v"]["channels"]["v"])
    sch = {plain(b["v"]["bssid"]): plain(b["v"]["channel"]) for b in bss}
    ok_sc = ok_sc and sch == {"aa:bb:cc:00:00:02": 36, "aa:bb:cc:00:00:03": 149}
    ok_pr = ok_pr and find_oc(pr1, 36, 80) == (128, 42) and find_oc(pr1, 149, 20) == (124, 149) \
        and find_oc(pr0, 1, 20) == (81, 1) and find_oc(pr1, 60, 80) == (128, 58)
    a0, a1, a12, a01 = res["ap.wl0.status"], res["ap.wl1.status"], res["ap.wl1_2.status"], res["ap.wl0_1.status"]
    ok_as = all(pol("ap.status", x, "ap.status", n) for x, n in ((a0, "wl0"), (a1, "wl1"), (a12, "wl1_2"), (a01, "wl0_1")))
    ok_as = ok_as and plain(a0["bssid"]) == "02:4c:41:42:00:10" and plain(a0["num_stations"]) == 1 \
        and plain(a1["num_stations"]) == 1 and plain(a1["max_stations"]) == 32 and plain(a0["max_stations"]) == 64 \
        and plain(a12["hidden"]) == 1 and plain(a12["encryption"]) == "NONE" and plain(a0["encryption"]) == "WPA2PSK" \
        and plain(a01["enabled"]) == 0 and plain(a01["status"]) == "down" and plain(a0["status"]) == "running" \
        and plain(a0["utilization"]) == 51 and plain(a1["channel"]) == 60
    ast = res["ap.wl0.stats"]
    ok_ast = pol("ap.stats", ast, "ap.stats") and plain(ast["tx_error_packets"]) == 1 and len(ast) == 21
    s1 = res["ap.wl1.stations"]["stations"]["v"]
    s0 = res["ap.wl0.stations"]["stations"]["v"]
    ok_sta = len(s1) == 1 and len(s0) == 1 and all(pol("stations", s["v"], "sta") and pol("stations", s["v"]["stats"]["v"], "sta.stats")
                                                   for s in s1 + s0)
    ok_sta = ok_sta and plain(s1[0]["v"]["macaddr"]) == STA2 and plain(s1[0]["v"]["bssid"]) == "02:4c:41:42:00:20" \
        and plain(s1[0]["v"]["rssi"]) == -58 and plain(s1[0]["v"]["rssi_avg"]) == -58 \
        and plain(s0[0]["v"]["rssi"]) == -47 and plain(s0[0]["v"]["rssi_avg"]) == -50 \
        and plain(s0[0]["v"]["stats"])["tx_total_bytes"] == 9600000 and plain(s0[0]["v"]["tx_rate_latest"])["rate"] == 144
    ok_one = len(res["ap.wl1.stations_one"]["stations"]["v"]) == 1 and len(res["ap.wl1.stations_none"]["stations"]["v"]) == 0
    ok_assoc = plain(res["ap.wl1.assoclist"]["assoclist"]) == [STA2]
    ok_ns = True  # scan_ex/start_cac/stop_cac are implemented now; see ok_scan/ok_cac

    def wout(n):
        txt = open(os.path.join(o, n + ".txt")).read()
        rc = int(txt.strip().splitlines()[-1].split("=")[1])
        body = "\n".join(txt.strip().splitlines()[:-1])
        return rc, (json.loads(body) if body.strip().startswith("{") else body)
    # hostapd log, split per write by the "--name" markers
    seg, cur = {}, None
    for line in open(os.path.join(o, "hostapd-calls.log")).read().splitlines():
        if line.startswith("--"):
            cur = line[2:]; seg[cur] = []
        elif cur is not None and not line.split()[1] == "get":
            obj_, m_, js = line.split(" ", 2)
            seg[cur].append((obj_, m_, json.loads(js)))
    W = {n: wout(n) for n, _, _, _ in writes}
    ok_dis = W["w.disconnect"][0] == 0 and seg["w.disconnect"] == [
        ("wireless.accesspoint.station", "deauth", {"name": "ap2", "macaddr": STA2, "reason": 5})] \
        and W["w.disconnect_bad"][0] != 0 and seg["w.disconnect_bad"] == []
    low = STA9.lower()
    ok_blk = W["w.block"][0] == 0 and seg["w.block"] == [("wireless.accesspoint.acl", "deny", {"name": "ap2", "macaddr": low})] \
        and seg["w.block_again"] == seg["w.block"] and plain(res["ap.wl1.blocked_before"]["blocked"]) == [] \
        and W["w.blocked_after"][1] == {"blocked": [low]} \
        and seg["w.unblock"] == [("wireless.accesspoint.acl", "delete", {"name": "ap2", "macaddr": low})] \
        and W["w.blocked_final"][1] == {"blocked": []}
    btm = seg["w.btm"]
    ok_btm = W["w.btm"][0] == 0 and len(btm) == 1 and btm[0][:2] == ("wireless.accesspoint.station", "send_bss_transition_request") \
        and btm[0][2] == {"name": "ap0", "macaddr": STA1, "validity_interval": 200, "abridged": 1, "disassoc_timer": 100,
                          "target_bss_list": [{"bssid": "02:4c:41:42:00:20", "channel": 60},
                                              {"bssid": "02:4c:41:42:00:21", "channel": 60}]} \
        and W["w.btm_notarget"][0] != 0 and seg["w.btm_notarget"] == []
    B = "wireless.accesspoint.station", "send_beacon_report_request"
    ok_bcn = W["w.bcn"][0] == 0 and seg["w.bcn"] == [B + ({
        "name": "ap2", "macaddr": STA2, "mode": "passive", "max_duration": 100, "ssid": "tch-5", "report_detail": 1,
        "target_bss_list": [{"bssid": "02:4c:41:42:00:21", "channel": 255, "rclass": 115, "ap_operating_class_list": [
            {"operating_class": 115, "channel_list": [36, 40]}, {"operating_class": 118, "channel_list": [52]}]}]},)] \
        and W["w.bcn_min"][0] == 0 and seg["w.bcn_min"] == [B + ({
            "name": "ap0", "macaddr": STA1, "mode": "active",
            "target_bss_list": [{"bssid": "ff:ff:ff:ff:ff:ff", "channel": 0}]},)] \
        and W["w.bcn_badmode"][0] != 0 and seg["w.bcn_badmode"] == []
    # association control: the user's own deny entry is listed
    # for map-agent but never sent; unblocking a MAC the shim doesn't hold sends nothing; negative validity refused
    A = "wireless.accesspoint.acl"
    ok_user = W["w.block_user"][0] == 0 and seg["w.block_user"] == [] \
        and W["w.blocked_user"][1] == {"blocked": [USERMAC]} \
        and W["w.unblock_user"][0] == 0 and seg["w.unblock_user"] == [] \
        and W["w.unblock_unknown"][0] == 0 and seg["w.unblock_unknown"] == [] \
        and W["w.block_badval"][0] == 2 and seg["w.block_badval"] == [] \
        and "02:4c:41:42:05:01 is already on the stock ACL deny list; listed, not sent" in open(os.path.join(o, "shim.err")).read()
    tw = {n: wout(n) for n in ("t.block10", "t.block14", "t.mid1", "t.mid0", "t.end1", "t.end0")}
    ok_timed = tw["t.block10"][0] == 0 and tw["t.block14"][0] == 0 \
        and seg.get("w.timed", [])[:4] == [(A, "deny", {"name": "ap2", "macaddr": STA10}),
                                           (A, "deny", {"name": "ap0", "macaddr": STA14}),
                                           (A, "delete", {"name": "ap2", "macaddr": STA10}),
                                           (A, "delete", {"name": "ap0", "macaddr": STA14})] \
        and tw["t.mid1"][1] == {"blocked": []} and tw["t.mid0"][1] == {"blocked": [STA14]} \
        and tw["t.end1"][1] == {"blocked": []} and tw["t.end0"][1] == {"blocked": []}
    def rd(n):
        f_ = os.path.join(o, n)
        return open(f_).read() if os.path.exists(f_) else "missing"
    acl_final = rd("acl-final.json")
    acl_final = json.loads(acl_final) if acl_final.strip().startswith("{") else {}
    ok_restart = seg.get("r.crash") == [(A, "deny", {"name": "ap2", "macaddr": STA11})] \
        and rd("state-after-crash.txt").split() == ["ap2", STA11] \
        and seg.get("r.cleanup") == [(A, "delete", {"name": "ap2", "macaddr": STA11})] \
        and rd("cleanup.txt").strip().endswith("rc=0") and rd("state-after-cleanup.txt").strip() == "" \
        and seg.get("r.start2") == [(A, "deny", {"name": "ap2", "macaddr": STA12})] \
        and seg.get("r.start3") == [(A, "delete", {"name": "ap2", "macaddr": STA12}),
                                    (A, "deny", {"name": "ap0", "macaddr": STA13})] \
        and seg.get("r.term") == [(A, "delete", {"name": "ap0", "macaddr": STA13})] \
        and rd("state-after-term.txt").strip() == "" \
        and acl_final.get("ap2", {}).get("deny_list") == USERMAC \
        and all(v.get("dynamic_deny_list") == "" for v in acl_final.values()) and len(acl_final) == 5
    ubus_list = open(os.path.join(o, "ubus-list.txt")).read().split()
    ok_objs = sorted(x for x in ubus_list if x.startswith("wifi.")) == \
        ["wifi.ap.wl0", "wifi.ap.wl0_1", "wifi.ap.wl1", "wifi.ap.wl1_1", "wifi.ap.wl1_2", "wifi.bsta.wlc1", "wifi.radio.wl0",
         "wifi.radio.wl1"]
    hcalls = [l.split() for l in open(os.path.join(o, "hostapd-calls.log")).read().splitlines() if not l.startswith("--")]
    allowed = {("wireless.accesspoint.station", "deauth"), ("wireless.accesspoint.acl", "deny"),
               ("wireless.accesspoint.acl", "delete"), ("wireless.accesspoint.station", "send_bss_transition_request"),
               ("wireless.accesspoint.station", "send_beacon_report_request"),
               ("wireless.radio.monitor.station", "add"), ("wireless.radio.monitor.station", "delete")}
    ok_ro = all(c[1] == "get" or (c[0], c[1]) in allowed for c in hcalls) and len(hcalls) > 20 \
        and sum(c[1] != "get" for c in hcalls) == 21
    wlcalls = open(os.path.join(o, "wl-calls.log")).read().split("\n") if os.path.exists(os.path.join(o, "wl-calls.log")) else []
    ok_wl = all(not l or l.startswith("--") or l.split()[2] in (
                "txchain", "rxchain", "scan", "scanresults", "dfs_ap_move", "chanspec", "actframe", "chan_info",
                "dfs_status_all", "chanim_stats", "revinfo", "add_ie", "del_ie", "list_ie", "ssid", "bssid", "mbo")
                and (l.split()[2] != "mbo" or l.split()[3:4] == ["ap_assoc_disallowed"])
                for l in wlcalls)
    scans = [l for l in wlcalls if l.split()[2:3] == ["scan"]]
    sc_txt = {n: open(os.path.join(o, n + ".txt")).read() for n in (
        "s.wl1", "s.wl0", "s.busy", "s.bad", "s.badtype", "s.mv2", "s.mvx", "s.rej", "s.abort", "c.ok", "c.nondfs",
        "c.24", "c.busy", "c.stop", "c.gap", "c.meth", "c.fail", "c.mv2", "c.mv4", "c.mvx", "c.st1", "c.st2", "c.st3",
        "c.stop4", "c.st5")}
    after = r("radio.wl1.scanresults_after")
    aft = [x["v"] for x in after.get("accesspoints", {}).get("v", [])]
    newb = [b for b in aft if plain(b["bssid"]) == "02:4c:41:42:09:99"]
    ok_scan = scans == ["-i wl1 scan -c 60", "-i wl1 scan -c 100 -p 20", "-i wl1 scan -c 104 -p 20",
                        "-i wl0 scan -c 1,6,11", "-i wl1 scan -c 100 -p 20", "-i wl1 scan -c 104 -p 20"] \
        and "rc=0" in sc_txt["s.wl1"] and "rc=0" in sc_txt["s.wl0"] and "rc=0" not in sc_txt["s.busy"] \
        and "rc=0" not in sc_txt["s.bad"] and "rc=0" not in sc_txt["s.badtype"] \
        and len(newb) == 1 and plain(newb[0]["channel"]) == 104 and plain(newb[0]["bandwidth"]) == 80 \
        and plain(newb[0]["rssi"]) == -70 and plain(newb[0]["ssid"]) == "nb-5" \
        and sum(1 for b in aft if plain(b["bssid"]) == "aa:bb:cc:00:00:02") == 1 and len(aft) == 3 \
        and all(pol("scanresults", b, "scan.bss") for b in aft)
    rev = []
    for line in open(os.path.join(o, "radio-events.txt")).read().splitlines():
        try:
            rev.append(json.loads(line)["wifi.radio"])
        except (ValueError, KeyError):
            pass
    revs = [(e["ifname"], e["event"], e["data"]) for e in rev]
    cacs = [e for e in revs if e[1] in ("cac-start", "cac-end")]	# the CAC checks don't depend on scan event counts
    dfs = [l for l in wlcalls if l.split()[2:3] == ["dfs_ap_move"]]
    b0, b1, b2 = r("bsta.status0"), r("bsta.status1"), r("bsta.status2")
    bev = []
    for line in open(os.path.join(o, "bsta-events.txt")).read().splitlines():
        try:
            e = json.loads(line)["wifi.bsta"]
            bev.append((e["ifname"], e["event"], e["data"]))
        except (ValueError, KeyError):
            pass
    wcmds = open(os.path.join(o, "wpa-cmds.log")).read().split() if os.path.exists(os.path.join(o, "wpa-cmds.log")) else []
    ok_bsta = all(pol("bsta.status", x, "bsta.status") for x in (b0, b1, b2)) \
        and plain(b0["status"]) == "disconnected" and plain(b0["macaddr"]) == "02:4c:41:42:00:40" and plain(b0["4addr"]) == 1 \
        and "bssid" not in b0 and plain(b1["status"]) == "connected" and plain(b1["bssid"]) == "02:4c:41:42:00:30" \
        and plain(b1["frequency"]) == 5180 and plain(b1["channel"]) == 36 and plain(b1["ssid"]) == "bh-test" \
        and plain(b2["status"]) == "disconnected" and "rc=0" in open(os.path.join(o, "b.disc.txt")).read() \
        and bev == [("wlc1", "scan-started", {}), ("wlc1", "connected", {"macaddr": "02:4c:41:42:00:30", "freq": 5180}),
                    ("wlc1", "disconnected", {"macaddr": "02:4c:41:42:00:30"})] \
        and wcmds.count("ATTACH") == 1 and "DISCONNECT" in wcmds \
        and plain(r("bsta.4addr")["enable"]) == 1 \
        and "rc=0" in open(os.path.join(o, "b.4on.txt")).read() \
        and "rc=8" in open(os.path.join(o, "b.4off.txt")).read() \
        and "rc=2" in open(os.path.join(o, "b.4bad.txt")).read()
    bev2 = []
    for line in open(os.path.join(o, "bsta-events2.txt")).read().splitlines():
        try:
            e = json.loads(line)["wifi.bsta"]
            bev2.append((e["ifname"], e["event"], e["data"]))
        except (ValueError, KeyError):
            pass
    wc = {n: open(os.path.join(o, "wpa-cmds%d.log" % n)).read().split() if os.path.exists(os.path.join(o, "wpa-cmds%d.log" % n))
          else [] for n in (2, 3, 4, 5)}
    b3 = r("bsta.status3")
    serr = open(os.path.join(o, "shim.err")).read()
    ok_bsync = bev2 == [("wlc1", "connected", {"macaddr": "02:4c:41:42:00:30", "freq": 5180}),
                        ("wlc1", "disconnected", {"macaddr": "02:4c:41:42:00:30"}),
                        ("wlc1", "connected", {"macaddr": "02:4c:41:42:00:30", "freq": 5180})] \
        and all(wc[n].count("ATTACH") == 1 and "STATUS" in wc[n] for n in (2, 3, 4, 5)) and "PING" in wc[4] \
        and serr.count("wlc1: the attached supplicant is gone (") == 1 \
        and plain(b3["status"]) == "connected" and plain(b3["bssid"]) == "02:4c:41:42:00:30" \
        and serr.count("wlc1: connected to 02:4c:41:42:00:30 at this attach; reporting it") == 2 \
        and serr.count("wlc1: SCANNING at this attach, connected at the last report; reporting disconnected") == 1
    pre_qos = wlcalls[:wlcalls.index("--qos")] if "--qos" in wlcalls else wlcalls
    act = [l for l in pre_qos if l.split()[2:3] == ["actframe"] and not l.startswith("-i wlc1 ")]
    atxt = {n: open(os.path.join(o, n + ".txt")).read() for n in ("a.on", "a.off", "a.badmac", "a.badhex", "a.odd", "a.nofreq")}
    ok_act = act == ["-i wl0 actframe 02:4c:41:42:01:01 0409506f9a1a010d", "-i wl1 actframe 02:4c:41:42:02:01 0409506F9A1A 36 1000"] \
        and "rc=0" in atxt["a.on"] and "rc=0" in atxt["a.off"] \
        and all("Invalid argument" in atxt[n] for n in ("a.badmac", "a.badhex", "a.odd", "a.nofreq"))
    shim_err = open(os.path.join(o, "shim.err")).read()
    moves = [l.split()[3] for l in dfs if len(l.split()) > 3]
    ok_cac = "rc=0" in sc_txt["c.ok"] and "rc=0" not in sc_txt["c.nondfs"] and "rc=0" not in sc_txt["c.24"] \
        and "rc=0" in sc_txt["c.stop"] and "Invalid argument" in sc_txt["c.24"] and "rc=0" not in sc_txt["c.busy"] \
        and "not supported" in sc_txt["c.meth"] and "rc=0" in sc_txt["c.fail"] \
        and not [l for l in dfs if " wl0 " in l] \
        and moves == ["100/80", "108", "-1", "100/80", "100/80", "100/80"] \
        and cacs[0:4] == [("wl1", "cac-start", {"channel": 100, "bandwidth": 80}),
                          ("wl1", "cac-end", {"channel": 100, "bandwidth": 80, "success": "1"}),
                          ("wl1", "cac-start", {"channel": 108, "bandwidth": 20}),
                          ("wl1", "cac-end", {"channel": 108, "bandwidth": 20, "success": "0"})]
    # avoidance and recovery: the gap after off-channel scans,
    # refusals while the mover is busy (2, 4, unreadable) for CACs and scans, status 4 for the stall time -> cac-end 0
    # and the opt-in restart (once; a second stall within restart_min_ms is logged, not restarted); stop_cac in status
    # 4 sends no -1; recovery after the restart
    restarts = open(os.path.join(o, "restart.log")).read().split("\n") if os.path.exists(os.path.join(o, "restart.log")) else []
    refused = lambda n: "rc=0" not in sc_txt[n]
    ok_avoid = refused("c.gap") and "start_cac 100/80 refused: last off-channel scan" in shim_err \
        and refused("c.mv2") and refused("s.mv2") and refused("c.mv4") and refused("c.mvx") and refused("s.mvx") \
        and "start_cac 100/80 refused: DFS mover busy (status 2, radar scan in progress, target 116/80)" in shim_err \
        and "start_cac 100/80 refused: DFS mover busy (status 4, RSDB mode switch in progress for scan" in shim_err \
        and "start_cac 100/80 refused: DFS mover busy (status -9, unreadable)" in shim_err \
        and "scan_ex refused: DFS mover busy (status 2" in shim_err and "scan_ex refused: DFS mover busy (status -9" in shim_err
    ok_stall = "rc=0" in sc_txt["c.st1"] and "rc=0" in sc_txt["c.st2"] and "rc=0" in sc_txt["c.st3"] \
        and refused("c.stop4") and refused("c.st5") and cacs[4:10] == [
            ("wl1", "cac-start", {"channel": 100, "bandwidth": 80}),
            ("wl1", "cac-end", {"channel": 100, "bandwidth": 80, "success": "0"}),
            ("wl1", "cac-start", {"channel": 100, "bandwidth": 80}),
            ("wl1", "cac-end", {"channel": 100, "bandwidth": 80, "success": "1"}),
            ("wl1", "cac-start", {"channel": 100, "bandwidth": 80}),
            ("wl1", "cac-end", {"channel": 100, "bandwidth": 80, "success": "0"})] \
        and [x for x in restarts if x] == ["restart"] \
        and re.search(r"ended, success 0 after [123] s: mover stalled \(status 4", shim_err) \
        and "running '/tmp/t/restart.sh restart'" in shim_err and "restart skipped, the last one was" in shim_err \
        and "stop_cac: mover in status 4, where dfs_ap_move -1 does nothing; not sent" in shim_err \
        and moves.count("-1") == 1 and "dfs_ap_move -2" not in " ".join(dfs)
    # CAC reporting: cac_methods ["mimo-reduced"] on 5 GHz with the mover idle, none while busy or on 2.4 GHz; per
    # channel DFS state/cac_time/nop_time from chan_info, dfs_status_all and the mover, read at call time
    st_cac, st_mv2 = r("radio.wl1.status_cac"), r("radio.wl1.status_mv2")
    pdur = r("pref.during").get("pref_opclass", {}).get("v", [])
    def chans_of(prefs):
        return {(plain(x["v"]["opclass"]), plain(c["v"]["channel"])): {k: v for k, v in plain(c).items()
                                                                     if k in ("dfs_state", "cac_time", "nop_time")}
                for x in prefs for c in x["v"]["channels"]["v"]}
    p0, p1 = chans_of(pr1), chans_of(pdur)
    av, us, nop = {"dfs_state": "available", "cac_time": 60}, {"dfs_state": "usable", "cac_time": 60}, \
        {"dfs_state": "unavailable", "cac_time": 60, "nop_time": 1860}
    cac41 = {"dfs_state": "cac", "cac_time": 41}
    want0 = {**{(118, c): av for c in (52, 56, 60, 64)}, **{(121, c): us for c in (100, 104, 108, 112)},
             **{(121, c): nop for c in (132, 136)}, (128, 58): av, (128, 106): us,
             **{(oc, c): {} for oc, cs_ in ((115, (36, 40, 44, 48)), (124, (149, 153, 157, 161))) for c in cs_},
             (128, 42): {}, (128, 155): {}}
    want1 = {**want0, **{(121, c): cac41 for c in (100, 104, 108, 112)}, (128, 106): cac41}
    # map-agent's TLVs from these (agent_tlv.c): CAC Status Report = available (DFS available, plus non-DFS) / NOP
    # (nop_time) / ongoing (cac_time); CAC Capabilities = per method and duration (60, 600) the DFS channels whose
    # cac_time equals it
    def status_report(cm):
        return (sorted(k for k, v in cm.items() if v.get("dfs_state") in (None, "available")),
                sorted((k, v["nop_time"]) for k, v in cm.items() if v.get("dfs_state") == "unavailable"),
                sorted((k, v["cac_time"]) for k, v in cm.items() if v.get("dfs_state") == "cac"))
    rep0, rep1 = status_report(p0), status_report(p1)
    caps60 = sorted(k for k, v in p0.items() if v.get("dfs_state") and v.get("cac_time") == 60)
    ok_cacrep = plain(rs1["cac_methods"]) == ["mimo-reduced"] and plain(rs0["cac_methods"]) == [] \
        and plain(st_cac.get("cac_methods", {"t": "array", "v": [1]})) == [] \
        and plain(st_mv2.get("cac_methods", {"t": "array", "v": [1]})) == [] \
        and pol("radio.status", st_cac, "radio.status") \
        and all(pol("opclass_preferences", c["v"], "pref.chan") for x in pdur for c in x["v"]["channels"]["v"]) \
        and p0 == want0 and p1 == want1 \
        and rep0[1] == [((121, 132), 1860), ((121, 136), 1860)] and rep0[2] == [] \
        and rep1[2] == [((121, c), 41) for c in (100, 104, 108, 112)] + [((128, 106), 41)] \
        and (118, 52) in rep0[0] and (121, 100) not in rep0[0] and (115, 36) in rep0[0] \
        and caps60 == sorted([(118, c) for c in (52, 56, 60, 64)] + [(121, c) for c in (100, 104, 108, 112, 132, 136)]
                             + [(128, 58), (128, 106)])
    # channel scan completeness: survey (home channel noise/utilization; off-channel noise and busy percentage from
    # chanim_stats all for each accepted channel with a row: 104, not the rejected 100) before scan_finished, whose data
    # lists the rejected channels as not_scanned (map-agent with easymesh/patches/iopsys/16 -> status 0x04);
    # scan_aborted when every request was rejected or the mover got busy mid-scan; map-agent maps a refused scan_ex to
    # status 0x03 (busy).
    ok_survey = revs[0:5] == [("wl1", "survey", {"channel": 60, "noise": -86, "utilization": 23}),
                              ("wl1", "survey", {"channel": 104, "noise": -90, "utilization": 12}),
                              ("wl1", "scan_finished", {"not_scanned": [100]}),
                              ("wl0", "survey", {"channel": 6, "noise": -91, "utilization": 20}),
                              ("wl0", "scan_finished", {})] \
        and len(cacs) == 10 and revs[5:15] == cacs \
        and revs[15:] == [("wl1", "scan_aborted", {}), ("wl1", "scan_aborted", {})] \
        and "scan_ex done: 3 of 3 requests sent, 1 rejected, 2 BSS cached, 1 off-channel surveys, not scanned: 100" in shim_err \
        and "scan_ex done: 1 of 1 requests sent, 0 rejected" in shim_err \
        and "rc=0" in sc_txt["s.rej"] and "rc=0" in sc_txt["s.abort"] \
        and "scan_ex aborted: 1 of 1 requests sent, 1 rejected" in shim_err \
        and "scan_ex aborted: 1 of 2 requests sent, 0 rejected" in shim_err \
        and "DFS mover busy (status 2, radar scan in progress) before channel 112" in shim_err
    evtxt = open(os.path.join(o, "events.txt")).read()
    evs = [json.loads(l) for l in evtxt.splitlines() if l.strip().startswith("{")]
    evs = [e["wifi.sta"] for e in evs if "wifi.sta" in e]
    # station events carry the AP's BSSID: map-agent's process_sta_con_dis_evt drops them without data.bssid
    B0, B1 = "02:4c:41:42:00:10", "02:4c:41:42:00:20"
    want = [{"ifname": "wl1", "event": "connected", "data": {"macaddr": "02:4c:41:42:02:09", "bssid": B1}},
            {"ifname": "wl0", "event": "disconnected", "data": {"macaddr": STA1, "bssid": B0}},
            {"ifname": "wl0", "event": "connected", "data": {"macaddr": "02:4c:41:42:02:0a", "bssid": B0}},
            {"ifname": "wl0", "event": "disconnected", "data": {"macaddr": "02:4C:41:42:02:0A", "bssid": B0}},
            {"ifname": "wl1", "event": "connected", "data": {"macaddr": "02:4C:41:42:02:0A", "bssid": B1}},
            {"ifname": "wl1", "event": "disconnected", "data": {"macaddr": "02:4c:41:42:02:0a", "bssid": B1}},
            {"ifname": "wl1", "event": "btm-resp", "data": {"macaddr": STA2, "target_bssid": "02:4c:41:42:00:10",
                                                              "status": "0"}},
            {"ifname": "wl0", "event": "btm-resp", "data": {"macaddr": STA1, "status": "7"}}]
    ok_ev = evs == want
    bev = [json.loads(l) for l in open(os.path.join(o, "btm-events.txt")).read().splitlines() if l.strip().startswith("{")]
    bev = [e["wifi.sta"] for e in bev if "wifi.sta" in e]
    _br = lambda ifn, mac, st, tgt=None: {"ifname": ifn, "event": "btm-resp", "data": dict(
        [("macaddr", mac)] + ([("target_bssid", tgt)] if tgt else []) + [("status", st)])}
    want_btm = [_br("wl1", BSTA1, "0", A_WL0), _br("wl0", BSTA2, "7"), _br("wl1", BSTA2, "0"),
                _br("wl1_2", BSTA2, "0", A_WL0), _br("wl1", BSTA1, "0", A_WL0), _br("wl1", BSTA1, "0", A_WL0)]
    ok_btm_tee = bev == want_btm and \
        "btm_report wl1 %s: already sent from the tee" % BSTA1.upper() in open(os.path.join(o, "shim.err")).read() and \
        "tee BTM response wl1 %s token 5: already sent from btm_report" % BSTA1 in open(os.path.join(o, "shim.err")).read()
    ifev = [json.loads(l) for l in evtxt.splitlines() if l.strip().startswith("{")]
    ifev = [e["wifi.iface"] for e in ifev if "wifi.iface" in e]
    def frame(sta, els):
        hdr = "d000" + "00" * 8 + sta.replace(":", "") + "00" * 8 + "0501" + els[0][4:6]
        return hdr + "".join(els)
    want_if = [{"ifname": "wl0", "event": "frame-rx", "data": {"action": frame(STA1, [BCN_EL1, BCN_EL2])}},
               {"ifname": "wl1", "event": "frame-rx", "data": {"action": frame(STA2, [BCN_EL3])}}]
    # map-agent's own parse (agent_ubus_events.c wifi_process_action_frame): src at 10, category 5 / action 1 at 24,
    # Measurement Report elements from 27; one Beacon Metrics Response per frame with this many reports
    def agent_parse(h):
        b = bytes.fromhex(h); tags = b[27:]; pos = n = 0
        while pos < len(tags):
            pos += tags[pos + 1] + 2; n += 1
        return b[10:16].hex(":"), b[24], b[25], n, pos == len(tags)
    ok_bcnev = ifev == want_if and [agent_parse(e["data"]["action"]) for e in ifev] == \
        [(STA1, 5, 1, 2, True), (STA2, 5, 1, 1, True)]
    # frame-rx from the event tee: action frames other than radio measurement, header as for beacon reports,
    # virtual BSS wl1.1 -> wl1_1; category 5, other events, unknown interfaces and malformed datagrams dropped
    tev = [json.loads(l) for l in open(os.path.join(o, "tee-events.txt")).read().splitlines() if l.strip().startswith("{")]
    tev_all = [e["wifi.iface"] for e in tev if "wifi.iface" in e]
    tev = [e for e in tev_all if e["event"] == "frame-rx"]
    def afr(sta, body):
        return "d000" + "00" * 8 + sta.replace(":", "") + "00" * 8 + body
    ok_tee = tev == [{"ifname": "wl0", "event": "frame-rx", "data": {"action": afr(STA1, DPP_PA)}},
                     {"ifname": "wl1_1", "event": "frame-rx", "data": {"action": afr(STA2, WNM_NOTIF)}}] \
        and [agent_parse(e["data"]["action"])[:3] for e in tev] == [(STA1, 4, 9), (STA2, 10, 26)]
    # station tracking from the tee: (re)association request -> wifi.sta assoc/reassoc {macaddr, raw, bssid} (raw =
    # cap info + listen interval + elements, as map-controller sta_update_capabilities reads it), deauth with an int32
    # reason; the duplicate 186, a foreign SSID and an unknown AP give nothing
    sev = [json.loads(l) for l in open(os.path.join(o, "tee-events.txt")).read().splitlines() if l.strip().startswith("{")]
    sev = [e["wifi.sta"] for e in sev if "wifi.sta" in e and e["wifi.sta"]["event"] != "action"]
    # phase 1's DPP chirp on wl0 also goes out as wifi.sta action (map-agent's DPP path); checked with ok_dpp
    act1 = [e["wifi.sta"] for e in (json.loads(l) for l in open(os.path.join(o, "tee-events.txt")).read().splitlines()
                                    if l.strip().startswith("{")) if "wifi.sta" in e and e["wifi.sta"]["event"] == "action"]
    # r2-tunneled: the assoc|reassoc key carries the whole frame (header written by the shim; a reassociation without
    # the current-AP field in the event gets zeros there)
    want_sta = [{"ifname": "wl1", "event": "disconnected", "data": {"macaddr": STA2, "bssid": "02:4c:41:42:00:20"}},
                {"ifname": "wl0", "event": "assoc", "data": {"macaddr": STA2, "raw": ASSOC_FIX + IES24,
                                                             "bssid": "02:4c:41:42:00:10",
                                                             "assoc": mgmt("0000", STA2, B_WL0, ASSOC_FIX + IES24)}},
                {"ifname": "wl0", "event": "disconnected", "data": {"macaddr": STA2, "bssid": "02:4c:41:42:00:10"}},
                {"ifname": "wl1", "event": "assoc", "data": {"macaddr": STA2, "raw": ASSOC_FIX + IES5,
                                                             "bssid": "02:4c:41:42:00:20",
                                                             "assoc": mgmt("0000", STA2, B_WL1, ASSOC_FIX + IES5)}},
                {"ifname": "wl0", "event": "reassoc", "data": {"macaddr": STA4, "raw": "11100a00" + IES24,
                                                               "bssid": "02:4c:41:42:00:10",
                                                               "reassoc": mgmt("2000", STA4, B_WL0, "11100a00" +
                                                                               "00" * 6 + IES24)}},
                {"ifname": "wl1", "event": "deauth", "data": {"macaddr": STA4, "reason": 23,
                                                              "bssid": "02:4c:41:42:00:20"}}]
    def ctrl_caps(raw):
        """map-controller sta.c: fixed 4-byte header, then elements; BTM = Extended Capabilities bit 19, RM = EID 70"""
        b = bytes.fromhex(raw)[4:]; pos = 0; caps = {}
        while pos + 2 <= len(b):
            caps[b[pos]] = b[pos + 2:pos + 2 + b[pos + 1]]; pos += 2 + b[pos + 1]
        return pos == len(b), bool(len(caps.get(127, b"")) > 2 and caps[127][2] & 0x08), 70 in caps
    ok_assoc_ev = sev == want_sta and [ctrl_caps(e["data"]["raw"]) for e in sev if "raw" in e["data"]] == \
        [(True, True, True)] * 3
    lt = r("lua-typedemo")
    ok_lua = {k: v["t"] for k, v in lt.items()} == {"small": I32, "big": I32, "flag": I8, "streams": I32} \
        and plain(lt["big"]) != 6000000000
    # monitor_add/del/get (unassociated STA link metrics): stock add/delete {name, macaddr} only (never a channel:
    # an off-channel chanspec makes the dongle hop), lower-cased MAC; a reply only for a "completed" measurement
    # taken since the first add (map-agent's monitor_get policy: sta {macaddr, seen, rssi_avg, rssi[4]}), else
    # UBUS_STATUS_NO_DATA (5); invalid MAC 2; radio with monitoring off 8 and nothing sent
    def mrc(n):
        return wout(n)[0]
    MON = "wireless.radio.monitor.station"
    mg = r("m.get1")
    msta = mg.get("sta", {}).get("v", {})
    ok_mon = seg.get("monitor") == [(MON, "add", {"name": "radio_5G", "macaddr": MON1}),
                                    (MON, "add", {"name": "radio_5G", "macaddr": MON2}),
                                    (MON, "add", {"name": "radio_5G", "macaddr": STALE}),
                                    (MON, "delete", {"name": "radio_5G", "macaddr": MON1})] \
        and pol("monitor_get", msta, "monsta") and plain(msta["macaddr"]) == MON1 and plain(msta["rssi_avg"]) == -58 \
        and 0 <= plain(msta["seen"]) <= 3 and [x["t"] for x in msta["rssi"]["v"]] == [I32] * 4 \
        and plain(msta["rssi"]) == [-58] * 4 \
        and {n: mrc(n) for n in ("m.bad", "m.nosta", "m.unknown", "m.add1", "m.early", "m.add2", "m.stale_add",
                                 "m.stale", "m.off", "m.get1txt", "m.get2", "m.del1", "m.after_del", "m.del_bad")} == \
        {"m.bad": 2, "m.nosta": 2, "m.unknown": 5, "m.add1": 0, "m.early": 5, "m.add2": 0, "m.stale_add": 0,
         "m.stale": 5, "m.off": 8, "m.get1txt": 0, "m.get2": 5, "m.del1": 0, "m.after_del": 5, "m.del_bad": 2} \
        and "stock STA monitor off (monitor_unassoc_station_state) on radio_2G" in shim_err
    # radio diagnostics: cumulative int64 counters (map-agent parse_radio_diag: difference of two reads, each <=
    # cca_time, scaled to 255) from chanim_stats on wl1 (tx 3, inbss 9, obss 6, idle 77) and from the stock
    # channel_stats on wl0 (txtime 5, rx_inside 7, rx_outside 8, medium_available 80); noise from the same source
    def agent_diag(a_, b_):
        da, db = plain(a_["diagnostics"]), plain(b_["diagnostics"])
        if any(not (0 <= db[k] - da[k] <= db["cca_time"] - da["cca_time"]) for k in da) or db["cca_time"] <= da["cca_time"]:
            return None
        if any(db[k] > db["cca_time"] for k in db):
            return None
        dc = db["cca_time"] - da["cca_time"]
        return tuple((db[k] - da[k]) * 255 // dc for k in ("tx_airtime", "rx_airtime", "channel_busy", "obss_airtime"))
    dA, dB, d0a, d0b, dst = r("diag.wl1.a"), r("diag.wl1.b"), r("diag.wl0.a"), r("diag.wl0.b"), r("diag.wl1.st")
    u1, u0 = agent_diag(dA, dB), agent_diag(d0a, d0b)
    near = lambda u, w: u is not None and all(abs(x - y) <= 1 for x, y in zip(u, w))
    stt_ = dst.get("stats", {}).get("v", {})
    ok_diag = all(pol("radio.stats", x, "radio.stats") and pol("radio.stats", x["diagnostics"]["v"], "radio.diag")
                  for x in (dA, dB, d0a, d0b)) \
        and near(u1, (7, 22, 58, 15)) and near(u0, (12, 17, 51, 20)) \
        and plain(dA["noise"]) == -86 and plain(d0a["noise"]) == -91 \
        and pol("radio.status", dst, "radio.status") and plain(dst["noise"]) == -86 \
        and "diagnostics" in stt_ and plain(stt_["noise"]) == -86 \
        and list(dst.keys()).index("stats") < list(dst.keys()).index("max_iface_ap")
    # STA rates for the Associated STA Extended Link Metrics: all six rate fields (map-agent drops the table
    # otherwise); STA2 from its sta_info v8 ratespecs, STA1 from the stock phy rates (mcs/nss/phy 0 = unknown)
    r2 = {k: plain(s1[0]["v"][k]) for k in ("tx_rate_latest", "rx_rate_latest")}
    r1 = {k: plain(s0[0]["v"][k]) for k in ("tx_rate_latest", "rx_rate_latest")}
    ok_rate = all(pol("stations", x["v"][k]["v"], "rate") for x in s1 + s0 for k in ("tx_rate_latest", "rx_rate_latest")) \
        and r2 == {"tx_rate_latest": {"rate": 866, "mcs": 9, "bandwidth": 80, "sgi": 1, "nss": 2, "phy": 9},
                   "rx_rate_latest": {"rate": 650, "mcs": 7, "bandwidth": 80, "sgi": 0, "nss": 2, "phy": 9}} \
        and r1 == {"tx_rate_latest": {"rate": 144, "mcs": 0, "bandwidth": 20, "sgi": 0, "nss": 0, "phy": 0},
                   "rx_rate_latest": {"rate": 130, "mcs": 0, "bandwidth": 20, "sgi": 0, "nss": 0, "phy": 0}}
    shim_alive = "wifimngr-tch" in open(os.path.join(o, "ps.txt")).read()
    # DPP over Wi-Fi: wifi.sta action {macaddr, raw} as map-agent's dpp_sta_event_handler reads it (raw from the
    # category octet; its frame-type parse at raw[1..7]); Enrollee-bound frames on the bSTA's radio while it listens
    # go to wlc1 without a frame-rx; the proxy's frames stay on the AP with frame-rx; ANQP and short frames aren't DPP
    dl = [json.loads(l) for l in open(os.path.join(o, "dpp-events.txt")).read().splitlines() if l.strip().startswith("{")]
    dact = [(e["wifi.sta"]["ifname"], e["wifi.sta"]["data"]["macaddr"], e["wifi.sta"]["data"]["raw"])
            for e in dl if "wifi.sta" in e and e["wifi.sta"]["event"] == "action"]
    dfr = [(e["wifi.iface"]["ifname"], e["wifi.iface"]["data"]["action"][20:32], e["wifi.iface"]["data"]["action"][48:])
           for e in dl if "wifi.iface" in e and e["wifi.iface"]["event"] == "frame-rx"]
    def mapagent_dpp(raw):    # dpp.c: *frame == 0x04, then FRAME_IS_DPP_PUB_AF / GAS on frame + 1
        b = bytes.fromhex(raw)
        return b[0] == 4 and (b[1:6] == bytes.fromhex("09506f9a1a") or b[1] in (0x0a, 0x0b, 0x0d))
    want_dact = [("wl1", CONF, DPP_AUTH_REQ),                                                    # 2a: no exchange
                 ("wlc1", CONF, DPP_AUTH_REQ), ("wlc1", CONF, DPP_AUTH_CONF), ("wl1", ENR, DPP_CHIRP),
                 ("wl1", ENR, DPP_GAS_REQ), ("wl0", CONF, DPP_AUTH_REQ), ("wlc1", CONF, DPP_GAS_CB_RESP),
                 ("wl1", CONF, DPP_GAS_INIT_RESP),                                                # 2: after the chirp
                 ("wlc1", CONF, DPP_AUTH_REQ), ("wl1", ENR, DPP_AUTH_CONF), ("wl1_2", CONF, DPP_AUTH_CONF),
                 ("wlc1", CONF, DPP_GAS_INIT_RESP)]                                               # 3: CONF pending
    c_, e_, s_ = CONF.replace(":", ""), ENR.replace(":", ""), STA2.replace(":", "")
    want_dfr = [("wl1", c_, DPP_AUTH_REQ),
                ("wl1", e_, DPP_CHIRP), ("wl1", e_, DPP_GAS_REQ), ("wl1", s_, ANQP_REQ), ("wl0", c_, DPP_AUTH_REQ),
                ("wl1", c_, DPP_GAS_INIT_RESP),
                ("wl1", e_, DPP_AUTH_CONF), ("wl1_2", c_, DPP_AUTH_CONF)]
    dtx = {n: open(os.path.join(o, n + ".txt")).read() for n in (
        "d.listen", "d.chirp0", "d.chirp", "d.resp", "d.home", "d.band", "d.bad", "d.off", "d.lbad", "d.busy",
        "d.diff", "d.fail", "d.gas", "d.stop")}
    # the bSTA's unicast DPP/GAS frames on the home channel: bsscfg:actframe on wl1 (bsscfg 0, channel 0, dwell 0,
    # wildcard BSSID, packet id 0x5b......), the buffer a -Dwl wpa_supplicant's dpp_ap sends; map-agent's broadcast
    # Auth Response and GAS request go to the pending peer (CONF); id 3 went to the failed iovar
    def af_buf(dst, body, pid):
        b = bytes.fromhex(body)
        return b"bsscfg:actframe\0" + bytes(4) + struct.pack("<Ii6s2x6sHI", 0, 0, b"\xff" * 6,
                                                               bytes.fromhex(dst.replace(":", "")), len(b), pid) + b
    want_af = ["wl1 %d %s" % (len(x), x.hex()) for x in (af_buf(CONF, "0409506f9a1a0101", 0x5b000001),
                                                          af_buf(CONF, "0409506f9a1a0103", 0x5b000002),
                                                          af_buf(CONF, DPP_GAS_REQ, 0x5b000004))]
    af_lines = open(os.path.join(o, "af", "log")).read().splitlines() if os.path.exists(os.path.join(o, "af", "log")) else []
    wl_log = open(os.path.join(o, "wl-calls.log")).read().splitlines()
    dseg = wl_log[wl_log.index("--dpp"):wl_log.index("--cce")]
    dact_wl = [l for l in dseg if l.split()[2:3] == ["actframe"]]
    shim_err_d = open(os.path.join(o, "shim.err")).read()
    ok_dpp = dact == want_dact and all(mapagent_dpp(r_) for _, _, r_ in dact) and dfr == want_dfr \
        and act1 == [{"ifname": "wl0", "event": "action", "data": {"macaddr": STA1, "raw": DPP_PA}}] \
        and dact_wl == [f"-i wlc1 actframe ff:ff:ff:ff:ff:ff {DPP_CHIRP} 60 20",
                        f"-i wlc1 actframe ff:ff:ff:ff:ff:ff {DPP_CHIRP} 36 20",
                        f"-i wlc1 actframe {CONF} 0409506f9a1a0102 60 20",
                        f"-i wlc1 actframe {CONF} {DPP_GAS_REQ} 60 20"] \
        and af_lines == want_af \
        and all("rc=0" in dtx[n] for n in ("d.listen", "d.chirp0", "d.chirp", "d.resp", "d.home", "d.diff",
                                           "d.fail", "d.gas", "d.stop")) \
        and all("Invalid argument" in dtx[n] for n in ("d.band", "d.bad", "d.lbad")) \
        and "rc=8" in dtx["d.off"] and "rc=8" in dtx["d.busy"] \
        and "dpp_listen on channel 36: wl1 stays on channel 60" in shim_err_d \
        and "send_action on channel 36 refused: DFS mover busy (status 4" in shim_err_d \
        and all(x in shim_err_d for x in (
            f"DPP frame from {CONF} on wl1 left for the AP: no DPP/GAS exchange pending",
            f"DPP frame from {CONF} on wl1 taken for wlc1 (exchange pending)",
            f"DPP GAS response from {CONF} on wl1 taken for wlc1 (exchange pending)",
            f"DPP frame from {CONF} on wl0 left for the AP: not the bSTA's radio",
            f"DPP frame from {CONF} on wl1 left for the AP: a GAS response after a broadcast send",
            f"DPP frame from {ENR} on wl1 left for the AP: not the pending peer (pending {CONF})",
            f"DPP frame from {CONF} on wl1_2 left for the AP: not an interface with the bSTA's address",
            f"wlc1 broadcast DPP frame type 1 sent to the exchange's peer {CONF}",
            f"wlc1 broadcast DPP GAS action 10 sent to the exchange's peer {CONF}",
            f"wlc1 DPP frame to {CONF}: actframe on wl1 bsscfg 0, channel 0 (packet id 0x5b000001)",
            f"wlc1 DPP frame to {CONF}: wl1 doesn't have wlc1's address; STA path",
            f"wlc1 DPP frame to {CONF}: bsscfg:actframe on wl1 failed",
            f"wlc1 DPP frame 0x5b000004 to {CONF}: TX status 0 (acknowledged)")) \
        and shim_err_d.count("TX status") == 1 \
        and shim_err_d.count("sent to the exchange's peer") == 2
    # CCE: add_vendor_ie -> wl add_ie 15 <3 + data bytes> <oui> <hex> as IOPSYS libwifi's Broadcom module; a repeat
    # adds nothing; bad OUI, odd data and missing data refused; an IE gone from the BSS (hostapd reload) is listed
    # missing and added again within the check interval, the other BSS's isn't; del_vendor_ie without data deletes the
    # held IEs of that OUI; nothing held -> no more list_ie
    vtx = {n: open(os.path.join(o, n + ".txt")).read() for n in (
        "v.add", "v.again", "v.other", "v.badoui", "v.odd", "v.nodata", "v.del", "v.del2")}
    vseg = wl_log[wl_log.index("--cce"):wl_log.index("--cce-end")]
    vquiet = wl_log[wl_log.index("--cce-end"):wl_log.index("--cce-quiet")]
    vie_wl = [" ".join(l.split()[1:]) for l in vseg if l.split()[2:3] in (["add_ie"], ["del_ie"])]
    ok_vie = vie_wl == ["wl1 add_ie 15 4 50:6f:9a 1e", "wl1_2 add_ie 15 5 00:90:4c 0101", "wl1 add_ie 15 4 50:6f:9a 1e",
                        "wl1 del_ie 15 4 50:6f:9a 1e", "wl1_2 del_ie 15 5 00:90:4c 0101"] \
        and all("rc=0" in vtx[n] for n in ("v.add", "v.again", "v.other", "v.del", "v.del2")) \
        and all("Invalid argument" in vtx[n] for n in ("v.badoui", "v.odd", "v.nodata")) \
        and open(os.path.join(o, "ie-wl1-added.txt")).read().split() == ["15", "4", "50:6f:9a", "1e"] \
        and open(os.path.join(o, "ie-wl1-readded.txt")).read().split() == ["15", "4", "50:6f:9a", "1e"] \
        and "wl1 vendor IE 50:6f:9a 1e was gone from the BSS: added again" in shim_err_d \
        and "wl1_2 vendor IE" not in shim_err_d \
        and any(l.split()[2:3] == ["list_ie"] for l in vseg) and not any("list_ie" in l for l in vquiet)
    # r2-tunneled: map-agent's own reading (agent_ubus_events.c get_frame_type/check_protocol, agent_map.c
    # prepare_tunneled_message) of what the shim sent: the type from strstr on the data's JSON, the category/action at
    # 24/25, STA from A2 (10), BSSID from A3 (16), the whole frame into the Tunneled TLV. "patched" adds the
    # map-agent change (easymesh/patches/iopsys/08-iopsys-mapagent-tunneled.diff, gas_is_anqp_nbr_req: a GAS Initial Request
    # whose first Advertisement Protocol is ANQP and whose Query List asks for the Neighbor Report, 272 -> 4; with
    # easymesh/patches/iopsys/11-iopsys-mapagent-anqp-protected.diff also as a category 9 frame); the stock build drops ANQP
    # (0xff).
    def anqp_nbr_req(body):
        if len(body) < 7 or body[3] != 0x6c or body[4] < 2 or body[6] != 0:
            return False
        q = 5 + body[4]
        if q + 2 > len(body):
            return False
        end = q + 2 + int.from_bytes(body[q:q + 2], "little")
        q += 2
        if end > len(body):
            return False
        while q + 4 <= end:
            iid, el = int.from_bytes(body[q:q + 2], "little"), int.from_bytes(body[q + 2:q + 4], "little")
            q += 4
            if q + el > end:
                return False
            if iid == 256 and any(int.from_bytes(body[q + i:q + i + 2], "little") == 272 for i in range(0, el - 1, 2)):
                return True
            q += el
        return False
    def ma_tunnel(data, patched=False):
        js = json.dumps(data)
        key = "reassoc" if "reassoc" in js else "assoc" if "assoc" in js else "action" if "action" in js else None
        h = data.get(key) if key else None
        if not isinstance(h, str):
            return None
        b = bytes.fromhex(h)
        if key == "action":
            proto = 0xff
            if len(b) >= 26 and b[24] == 0x0a:
                proto = {6: 2, 0x1a: 3}.get(b[25], 0xff)
            elif patched and len(b) >= 26 and b[24] in (4, 9) and b[25] == 0x0a and anqp_nbr_req(b[24:]):
                proto = 4
        else:
            proto = 1 if key == "reassoc" else 0
        if proto > 4 or len(b) < 22:
            return None
        return proto, b[10:16].hex(":"), b[16:22].hex(":"), h
    def evl(name):
        return [json.loads(l) for l in open(os.path.join(o, name)).read().splitlines() if l.strip().startswith("{")]
    tl = evl("tun-events.txt")
    t_if = [e["wifi.iface"] for e in tl if "wifi.iface" in e]
    t_sta = [e["wifi.sta"] for e in tl if "wifi.sta" in e]
    t_act = [(e["ifname"], ma_tunnel(e["data"]), ma_tunnel(e["data"], True)) for e in t_if if e["event"] == "action"]
    t1 = (2, TSTA1, B_WL1, mgmt("d000", TSTA1, B_WL1, BTM_QUERY))
    t2 = (3, TSTA2, B_WL0, mgmt("d000", TSTA2, B_WL0, WNM_REQ))
    t9 = (2, TSTA9, B_SC, mgmt("d000", TSTA9, B_SC, BTM_QUERY))
    want_act = [("wl1", t1, t1), ("wl0", t2, t2),
                ("wl1", None, (4, TSTA1, B_WL1, mgmt("d000", TSTA1, B_WL1, ANQP_Q))),
                ("wl1", None, (4, TSTA2, B_WL1, mgmt("d000", TSTA2, B_WL1, ANQP_PQ))), ("wl1_2", t9, t9)]
    t_fr = [e["data"]["action"][48:] for e in t_if if e["event"] == "frame-rx"]
    t_probe = [(e["ifname"], e["data"]) for e in t_sta if e["event"] == "probe-req"]
    t_fail = [(e["ifname"], e["data"]) for e in t_sta if e["event"] == "assoc-failure"]
    t_assoc = [(e["ifname"], e["event"], ma_tunnel(e["data"]), e["data"].get("raw")) for e in t_sta
               if e["event"] in ("assoc", "reassoc")]
    t_disc = [(e["ifname"], e["data"]["macaddr"].lower(), e["data"].get("reason")) for e in t_sta
              if e["event"] == "disconnected"]
    # phase 1's WNM Notification Request on wl1.1 and phase 2's ANQP request: also wifi.iface action
    p1_act = [(e["ifname"], ma_tunnel(e["data"])) for e in tev_all if e["event"] == "action"]
    p2_act = [(e["wifi.iface"]["ifname"], ma_tunnel(e["wifi.iface"]["data"], True)) for e in dl
              if "wifi.iface" in e and e["wifi.iface"]["event"] == "action"]
    tb = evl("tun-burst.txt")
    n_bact = sum(1 for e in tb if "wifi.iface" in e and e["wifi.iface"]["event"] == "action")
    n_bfr = sum(1 for e in tb if "wifi.iface" in e and e["wifi.iface"]["event"] == "frame-rx")
    n_bprobe = sum(1 for e in tb if "wifi.sta" in e and e["wifi.sta"]["event"] == "probe-req")
    # the sidecar STA: its held assoc before its deauth, both with the driver's BSSID
    t_sc = [(e["ifname"], e["event"], e["data"].get("bssid")) for e in t_sta if e["data"].get("macaddr") == TSTA9]
    want_assoc = [("wl1", "assoc", (0, TSTA5, B_WL1, WHOLE_ASSOC), ASSOC_FIX + IES5),
                  ("wl1", "reassoc", (1, TSTA6, B_WL1, WHOLE_REASSOC), REASSOC_FIX + IES5),
                  ("wl0", "assoc", (0, TSTA8, B_WL0, mgmt("0000", TSTA8, B_WL0, ASSOC_FIX + IES24)), ASSOC_FIX + IES24),
                  ("wl1_2", "assoc", (0, TSTA9, B_SC, mgmt("0000", TSTA9, B_SC, ASSOC_FIX + IES_SC)),
                   ASSOC_FIX + IES_SC),
                  ("wl1", "assoc", (0, TSTA7, B_WL1, mgmt("0000", TSTA7, B_WL1, ASSOC_FIX + IES5)), ASSOC_FIX + IES5)]
    sc_calls = [l.split()[1:3] for l in wlcalls if l.split()[2:3] in (["ssid"], ["bssid"])]
    ok_tun = t_act == want_act and t_fr == [BTM_QUERY, WNM_REQ, ANQP_Q, ANQP_PQ, GAS_PVENDOR, BTM_REQ, GAS_VENDOR, BTM_QUERY] \
        and t_probe == [("wl1", {"macaddr": TSTA3, "rssi": -61}), ("wl0", {"macaddr": TSTA3, "rssi": -70})] \
        and t_fail == [("wl1", {"macaddr": TSTA4, "status": 1}), ("wl0", {"macaddr": TSTA5, "status": 12})] \
        and t_disc == [("wl1", TSTA1, 15), ("wl1", TSTA2, None), ("wl0", TSTA3, None)] \
        and p1_act == [("wl1_1", (3, STA2, B_WL1_1, mgmt("d000", STA2, B_WL1_1, WNM_NOTIF)))] \
        and p2_act == [("wl1", (4, STA2, B_WL1, mgmt("d000", STA2, B_WL1, ANQP_REQ)))] \
        and n_bfr == 40 and 20 <= n_bact < 40 and 10 <= n_bprobe <= 14 \
        and "tunneled frame type 2 dropped by the rate limit" in open(os.path.join(o, "shim.err")).read()
    ok_hold = t_assoc == want_assoc and t_sc == [("wl1_2", "assoc", B_SC), ("wl1_2", "deauth", B_SC)] \
        and sc_calls == [["wl0", "ssid"], ["wl0", "bssid"], ["wl1_2", "ssid"], ["wl1_2", "bssid"], ["wl1_1", "ssid"]]
    tun_detail = {"act": t_act, "fr": t_fr, "probe": t_probe, "fail": t_fail, "assoc": t_assoc, "disc": t_disc,
                  "sc": t_sc, "sc_calls": sc_calls,
                  "p1": p1_act, "p2": p2_act, "burst": [n_bfr, n_bact, n_bprobe]}
    def qseg(a_, b_):
        i_, j_ = wlcalls.index(a_) if a_ in wlcalls else -1, wlcalls.index(b_) if b_ in wlcalls else -1
        return [l for l in wlcalls[i_ + 1:j_]] if 0 <= i_ < j_ else None
    mrd = lambda n: open(os.path.join(o, n)).read().strip() if os.path.exists(os.path.join(o, n)) else None
    mbrc = {n: (mrd(n + ".txt") or "").splitlines()[-1:] for n in
            ("mb.set", "mb.same", "mb.clr", "mb.fw", "mb.fwclr", "mb.u", "mb.bad", "mb.none", "mb.keep", "r.mbo2",
             "r.mbo3")}
    want_mbrc = {"mb.set": ["rc=0"], "mb.same": ["rc=0"], "mb.clr": ["rc=0"], "mb.fw": ["rc=0"], "mb.fwclr": ["rc=0"],
                 "mb.u": ["rc=8"], "mb.bad": ["rc=2"], "mb.none": ["rc=2"], "mb.keep": ["rc=0"], "r.mbo2": ["rc=0"],
                 "r.mbo3": ["rc=0"]}
    mseg = qseg("--mbo", "--mbo-end")
    mwrites = [l for l in (mseg or []) if l.split()[-1].isdigit()]
    ok_mbo = mbrc == want_mbrc and mwrites == ["-i wl1 mbo ap_assoc_disallowed 2", "-i wl1 mbo ap_assoc_disallowed 0",
                                             "-i wl1_1 mbo ap_assoc_disallowed 1"] \
        and mrd("mbo-wl1-set.txt") == "2" and mrd("mbo-state-set.txt") == "wl1 2" and mrd("mbo-wl1-clr.txt") == "0" \
        and "mbo" not in (mrd("mbo-state-clr.txt") or "").split() and mrd("mbo-wl1_2-fw.txt") == "2" \
        and mrd("mbo-after-crash.txt") == "wl1_1 1" and mrd("mbo-wl1_1-crash.txt") == "1" \
        and mrd("mbo-wl1_1-cleanup.txt") == "0" and mrd("mbo-wl1_2-start3.txt") == "0" and mrd("mbo-wl1-term.txt") == "0"
    # aliases
    objs = lambda n: sorted(l.strip() for l in (mrd(n) or "").splitlines() if l.startswith("wifi.ap."))
    alst = lambda: json.loads(mrd("al.status.json")) if (mrd("al.status.json") or "").startswith("{") else {}
    alhw = json.loads(mrd("al.status_hw.json")) if (mrd("al.status_hw.json") or "").startswith("{") else {}
    if not all(isinstance(v, dict) and "t" in v for v in alhw.values()):
        alhw = {}
    als = alst()
    if not all(isinstance(v, dict) and "t" in v for v in als.values()):    # no such object: an error, not a reply
        als = {}
    aseg = qseg("--alias", "--alias-end")
    aev = [json.loads(l) for l in (mrd("al-events.txt") or "").splitlines() if l.startswith("{")]
    aev_names = [(list(e.values())[0].get("ifname"), list(e.values())[0].get("event")) for e in aev
                 if list(e.values())[0].get("data", {}).get("macaddr", "").lower() == ASTA]
    arad = [json.loads(l)["wifi.radio"] for l in (mrd("al-radio.txt") or "").splitlines() if l.startswith("{")]
    arad = [(e.get("ifname"), e.get("event")) for e in arad if e.get("event") == "ap-updated"]
    alc = json.loads(mrd("al.assoclist.json")) if (mrd("al.assoclist.json") or "").startswith("{") else {}
    if not isinstance(alc.get("assoclist"), dict):
        alc = {}
    base_objs = ["wifi.ap.wl0", "wifi.ap.wl0_1", "wifi.ap.wl1", "wifi.ap.wl1_1", "wifi.ap.wl1_2"]
    serr = open(os.path.join(o, "shim.err")).read() if os.path.exists(os.path.join(o, "shim.err")) else ""
    alias_detail = {"list0": objs("al.list0.txt"), "list1": objs("al.list1.txt"), "list2": objs("al.list2.txt"),
                    "list3": objs("al.list3.txt"), "status": {k: plain(v) for k, v in als.items()},
                    "seg": aseg, "events": aev_names, "assoclist": alc, "radio_events": arad,
                    "mbo": [mrd(n) for n in ("al.mbo1.txt", "al.mbo-wl1_2-set.txt", "al.mbo-state.txt", "al.mbo0.txt",
                                             "al.mbo-wl1_2-clr.txt", "al.gone.txt")]}
    ok_alias = alias_detail["list0"] == base_objs and alias_detail["list1"] == sorted(base_objs + ["wifi.ap.wl1.1"]) \
        and alias_detail["list2"] == sorted(base_objs + ["wifi.ap.wl1.2"]) and alias_detail["list3"] == base_objs \
        and bool(als) and pol("ap.status", als, "ap.status", "wl1.1 (alias)") and plain(als["ifname"]) == "wl1.1" \
        and plain(alhw.get("ifname", {"v": ""})) == "wl1_2" \
        and all(plain(als[k]) == plain(alhw[k]) for k in alhw if k not in ("ifname", "utilization")) \
        and plain(als["bssid"]) == "02:4c:41:42:00:22" and plain(als["hidden"]) == 1 \
        and [l for l in (aseg or []) if l.split()[-1].isdigit()] == ["-i wl1_2 mbo ap_assoc_disallowed 1",
                                                                       "-i wl1_2 mbo ap_assoc_disallowed 0",
                                                                       "-i wl1_2 mbo ap_assoc_disallowed 1",
                                                                       "-i wl1_2 mbo ap_assoc_disallowed 0"] \
        and mrd("al.mbo-wl1_2-moved.txt") == "0" and (mrd("al.mbo-state-moved.txt") or "").split() == ["wl1_1", "1"] \
        and "wl1_2: MBO association-disallowed 1 released (alias gone)" in serr \
        and [alias_detail["mbo"][i] for i in (0, 1, 3, 4)] == ["rc=0", "1", "rc=0", "0"] \
        and sorted((alias_detail["mbo"][2] or "").splitlines()) == ["wl1_1 1", "wl1_2 1"] \
        and (alias_detail["mbo"][5] or "").splitlines()[-1:] == ["rc=4"] \
        and aev_names == [("wl1_2", "connected"), ("wl1.1", "btm-resp"), ("wl1_2", "disconnected")] \
        and arad == [("wl1", "ap-updated"), ("wl1", "ap-updated")] \
        and plain(alc.get("assoclist", {"v": None})) == [] \
        and sum(1 for l in serr.splitlines() if l.startswith("wifimngr-tch: alias '") and " refused (" in l) == 5 and "wl1_2: served as wifi.ap.wl1.1 too" in serr \
        and "wl1_2: alias wl1.1 removed" in serr and "wl1_2: alias wl1.2 removed" in serr
    qframe = "01046e%02x" % len(QM_MAP) + bytes(QM_MAP).hex()
    qrc = {n: open(os.path.join(o, n + ".txt")).read() for n in (
        "q.set0", "q.set1", "q.same", "q.bss", "q.down", "q.short", "q.odd", "q.range", "q.exc", "q.up", "q.big",
        "q.long", "q.str", "q.empty", "q.none", "q.conf", "q.conf_nocap", "q.conf_unknown", "q.conf_nomap",
        "q.conf_bad", "q.simple", "q.wlko", "q.wlko_conf")}
    want_rc = {"q.set0": 0, "q.set1": 0, "q.same": 0, "q.bss": 0, "q.down": 0, "q.short": 2, "q.odd": 2,
               "q.range": 2, "q.exc": 2, "q.up": 2, "q.big": 2, "q.long": 2, "q.str": 2, "q.empty": 2, "q.none": 2,
               "q.conf": 0, "q.conf_nocap": 8, "q.conf_unknown": 4, "q.conf_nomap": 5, "q.conf_bad": 2, "q.simple": 0,
               "q.wlko": 8, "q.wlko_conf": 5}
    got_rc = {n: (v.strip().splitlines() or ["?"])[-1] for n, v in qrc.items()}
    dhd_log = open(os.path.join(o, "dhdie.log")).read().splitlines() if os.path.exists(os.path.join(o, "dhdie.log")) else []
    fc_log = open(os.path.join(o, "fcctl.log")).read().splitlines() if os.path.exists(os.path.join(o, "fcctl.log")) else []
    want_dhd = ["%s %d %s" % (k_, len(b_), b_.hex()) for k_, b_ in (
        ("wl0", dhd_ie_buf(0, QM_MAP)), ("wl1", dhd_ie_buf(0, QM_MAP)),
        ("wl1", dhd_ie_buf(0, QM_MAP)), ("wl1.2", dhd_ie_buf(2, QM_MODEL)), ("wl1", dhd_ie_buf(0, QM_MAP)),
        ("wl1.1", dhd_ie_buf(1, QM_MAP)))]
    qsegs = {"set": qseg("--qos", "--qos-conf"), "conf": qseg("--qos-conf", "--qos-assoc"),
             "assoc": qseg("--qos-assoc", "--qos-auth"), "auth": qseg("--qos-auth", "--qos-recreate"),
             "recreate": qseg("--qos-recreate", "--qos-end")}
    want_segs = {"set": ["-i wl0 actframe %s %s" % (STA1, qframe)], "conf": ["-i wl0 actframe %s %s" % (STA1, qframe)],
                 "assoc": [], "auth": ["-i wl1 actframe %s %s" % (QSTA1, qframe), "-i wl1 actframe %s %s" % (QSTA3, qframe)],
                 "recreate": []}
    ok_qos = got_rc == {n: "rc=%d" % v for n, v in want_rc.items()} and dhd_log[:4] == want_dhd[:4] and sorted(dhd_log[4:]) == sorted(want_dhd[4:]) and qsegs == want_segs \
        and len(dhd_ie_buf(0, QM_MAP)) == 50 and QM_MODEL == [46, 6, 47, 5, 0, 7, 8, 15, 16, 23, 24, 31, 32, 39, 40, 45,
                                                               48, 55, 56, 63] and QM_ALT == [] \
        and "netdev re-created (ifindex 11 -> 99)" in open(os.path.join(o, "shim.err")).read() \
        and open(os.path.join(o, "shim.err")).read().count("wl0_1: wl0.1 does not answer as dhd (a wl.ko radio?): no DSCP->UP table, QoS map dropped") == 2 \
        and not [l for l in dhd_log if l.startswith("wl0.1 ")] \
        and sorted(fc_log) == sorted("flush --if " + l.split()[0].replace(".", "_") for l in dhd_log)
    qos_detail = {"rc": got_rc, "dhd": dhd_log, "segs": qsegs, "model": QM_MODEL, "fcctl": fc_log}
    checks = {
        "objects wifi.radio.wl0/wl1, one wifi.ap per stock AP, wifi.bsta.wlc1": ok_objs,
        "radio status: map-agent policy (required band/opclass/channel/macaddr, types), opclass 81/128, streams from wl": ok_rs,
        "radio stats: int64 counters": ok_st,
        "scanresults: all 7 required fields typed, width and control channel from chan_descr": ok_sc,
        "channels_info: allowed channels, current-channel diagnostics int64; other channels' noise from chanim_stats all (20 MHz rows only)": ok_ch,
        "opclass_preferences: required fields, opclasses 115/118/121/124/128 and 81, ctrl_channels and IEEE 80 MHz centres; map-agent's lookup finds every scan entry": ok_pr,
        "ap status: required fields and types, counts, hidden/encryption/enabled/max_stations": ok_as,
        "ap stats: 21 int64 counters": ok_ast,
        "stations: associated only, policy types, stats int64, rate Mbps": ok_sta,
        "stations sta= filter": ok_one,
        "assoclist: associated MACs only": ok_assoc,
        "unimplemented write methods answer UBUS_STATUS_NOT_SUPPORTED (8)": ok_ns,
        "disconnect -> station deauth {name, macaddr, reason}; bad MAC refused, nothing sent": ok_dis,
        "block_sta -> acl deny/delete after an acl get check (MAC lower-cased; a repeat re-sends deny, listed once), blocked_stas lists the shim's blocks": ok_blk,
        "request_btm -> send_bss_transition_request (targets, abridged from mode bit 1, timers); no target refused": ok_btm,
        "request_neighbor -> send_beacon_report_request (mode, duration, ssid, detail, target with rclass and AP channel reports; wildcard default); bad mode refused": ok_bcn,
        "stock hostapd: only get plus the stock-helper writes (deauth, acl deny/delete x16 incl. the expiry and restart cases, BTM, beacon request x2, monitor x4)": ok_ro,
        "wl: only txchain/rxchain, scan/scanresults, dfs_ap_move, chanspec (and the others listed), mbo ap_assoc_disallowed only": ok_wl,
        "scan_ex: one channel per request off a DFS home (passive 20 ms; a rejected one skipped), one request on a non-DFS home; busy/bad refused; wl scanresults merged without duplicates; scan_finished": ok_scan,
        "send_action -> wl actframe <dst> <hex> [<channel> <dwell <= 1000>]; bad MAC, non-hex, odd length and unknown freq refused before wl": ok_act,
        "wifi.bsta.<if> at each ATTACH: a supplicant COMPLETED before it -> connected (BSSID, freq); one not connected after a connected report -> disconnected (that BSSID) once; again not connected -> nothing; a SIGKILLed supplicant found by the liveness PING -> attach again (connected)": ok_bsync,
        "wifi.bsta.<if> over the wlclient wpa_supplicant ctrl socket: status (map-agent policy; 4addr get/set as map-agent calls it; disconnected/connected with bssid, frequency, channel, ssid), disconnect -> DISCONNECT; events scan-started/connected(BSSID, freq)/disconnected": ok_bsta,
        "start_cac -> dfs_ap_move <chanspec>, cac-start/cac-end(success from the final chanspec); non-DFS, 2.4 GHz and methods other than MIMO-reduced refused, one at a time; stop_cac -> dfs_ap_move -1": ok_cac,
        "CAC avoidance: refused within the gap after an off-channel scan, and CAC and scan_ex refused while the mover is in status 2, 4 or unreadable (logged)": ok_avoid,
        "CAC recovery: status 4 for the stall time -> cac-end 0 'mover stalled' and the opt-in -R restart (once; the next stall within the minimum interval logged, not restarted); stop_cac in status 4 sends no -1; never -2; a CAC after the restart succeeds": ok_stall,
        "CAC reporting: cac_methods mimo-reduced only on 5 GHz with the mover idle; dfs_state/cac_time/nop_time per channel (available, usable, NOP with remaining s, cac with remaining s) read at call time; map-agent's CAC Status Report and Capabilities built from them": ok_cacrep,
        "scan completeness: survey (noise, utilization; chanim_stats, else stock acs.channel_stats) for a scanned home channel and (chanim_stats all) for each accepted off-channel with a row, before scan_finished with the rejected channels as not_scanned; scan_aborted when every request was rejected or the mover got busy mid-scan": ok_survey,
        "events: wifi.sta connected/disconnected/btm-resp (status a decimal string, map-agent's STRING policy; no target when absent), ifname mapped, unknown AP and non-Associated states ignored, roam reordered": ok_ev,
        "station tracking from the tee: (re)association request -> wifi.sta assoc/reassoc {macaddr, raw = cap info + listen interval + elements, bssid} (synthesized fixed fields for an elements-only event; map-controller reads BTM and RM support), one event per association, a cross-radio roam (also of a STA associated before the shim started) reported as the old AP's disconnected before the new assoc; deauth/disassoc -> wifi.sta deauth {macaddr, reason int32, bssid}": ok_assoc_ev,
        "association control vs the user's ACL: a MAC on the user's acl_deny_list is listed, never sent to hostapd; unblocking a MAC the shim doesn't hold sends nothing; negative validity refused": ok_user,
        "association control expiry: validity 2 s and the safety ceiling (4 s in the test) end the block by themselves (acl delete), blocked_stas follows": ok_timed,
        "BTM Response from the tee (event 156) -> wifi.sta btm-resp as from the stock btm_report (target only for an accept with a whole BSSID; short, non-response, group-address and unknown-AP events ignored; wl1.2 -> wl1_2); one event per (AP, STA, dialog token) across both sources within the window (MAC case ignored), again after it": ok_btm_tee,
        "mbo_disallow_assoc -> wl mbo ap_assoc_disallowed per BSS: a change is written and owned, a repeat or the firmware's own reason 2 is not written, allow clears only what the shim wrote (the firmware's 2 stays), 2.4 GHz NOT_SUPPORTED, reason > 5 or none refused; a crash leaves the state file, -C and the next start clear what it names, SIGTERM clears at exit": ok_mbo,
        "aliases (-A): the apply's 'wl1.1 wl1_2' -> wifi.ap.wl1.1 served for wl1_2 (status as wl1_2's with ifname wl1.1, mbo_disallow_assoc -> wl -i wl1_2, the state file names wl1_2, assoclist answered), its events named wl1.1 (btm-resp) except connected/disconnected (Homeware name: map-agent matches them by bssid, ieee1905d reads the name as a netdev); another radio's, undotted, unknown-BSS, second-for-the-BSS and malformed names refused (logged); each new alias announced with wifi.radio ap-updated (wl1; map-agent re-reads its APs); a new name replaces the old object; an MBO disallow set through the alias is released when the alias goes; no file -> no alias (NOT_FOUND)": ok_alias,
        "association control across restarts: kill -9 leaves the state file, -C (prerm) deletes its blocks, the next start after a crash releases them, SIGTERM releases at exit; the stock ACL ends as the user's list (dynamic lists empty)": ok_restart,
        "beacon reports: stock beacon_report bodies -> one wifi.iface frame-rx Radio Measurement Report per request (end/timeout flush), map-agent parse counts, bad bodies and unknown AP ignored": ok_bcnev,
        "frame-rx from the hostapd event tee (slot -t): event 75 action frames -> wifi.iface frame-rx with addr2 = sender, wl1.1 -> wl1_1; radio measurement, other events, unknown interfaces, short/oversized datagrams dropped": ok_tee,
        "monitor_add/del/get -> stock wireless.radio.monitor.station add/delete {name, macaddr} (no channel); monitor_get: a completed measurement since the add as sta {macaddr, seen, rssi_avg, rssi[4]}, else NO_DATA (early, timeout, stale, deleted); monitoring off -> NOT_SUPPORTED; bad MAC refused": ok_mon,
        "radio diagnostics: cumulative int64 airtime counters (chanim_stats, else stock channel_stats) that map-agent turns into tx/rx/busy/obss utilisation; noise from the same source; in stats and status.stats": ok_diag,
        "station rates: tx/rx_rate_latest with all six fields (sta_info v8 ratespecs, else stock phy rate)": ok_rate,
        "radio capabilities (-K file): ap_akms = backhaul-BSS AKMs, sta_akms = fronthaul-BSS AKMs, ap_ciphers, as map-agent's parse_radio reads them (hex selectors, lower case, malformed ones and other radios skipped, no line -> left out, after max_iface_ap); vendor_id 0x14e4 from wlctl revinfo": ok_caps,
        "DPP over Wi-Fi: received DPP/GAS frames -> wifi.sta action {macaddr, raw} (map-agent's dpp_sta_event_handler); an Enrollee-bound frame on an AP of the bSTA's radio with the bSTA's address -> wlc1, no frame-rx, only while an exchange is pending (after a broadcast send: DPP frames from anyone; after a unicast send: DPP and GAS responses from that peer), else left on the AP (no send yet, GAS after a broadcast, another peer, another radio, another address); proxy frames stay on the AP with frame-rx; ANQP and short frames not DPP; wifi.bsta send_action: the chirp and off-channel frames -> wl -i wlc1 actframe <dst> <hex> <channel> <dwell <= 20>; map-agent's broadcast Auth Response/GAS request -> the exchange's peer; unicast DPP/GAS requests on the home channel -> bsscfg:actframe on wl1 bsscfg 0, channel 0, packet id 0x5b......, its event 60 logged by id (hostapd's ignored); STA path when the addresses differ or the iovar fails; other band, bad hex, bad freq refused; off-channel refused while the DFS mover is busy; dpp_listen off the home channel NOT_SUPPORTED (logged)": ok_dpp,
        "CCE: add_vendor_ie/del_vendor_ie -> wl add_ie/del_ie 15 <len> <oui> <hex> (no duplicate add; bad OUI, odd or missing data refused); an IE gone from the BSS is added again (list_ie check), others untouched; nothing held -> no checks": ok_vie,
        "r2-tunneled: BTM Query / WNM Notification Request / ANQP request (event 75) -> wifi.iface action {action: whole frame, A1 = A3 = BSSID, A2 = STA} as map-agent tunnels them (types 2, 3; ANQP 4 only with the feed's map-agent patch), other actions frame-rx only; (re)association -> assoc|reassoc key with the whole frame (event 186 verbatim); probe requests (event 137) -> probe-req {macaddr, rssi} once per STA and radio per second, bad RSSI/FC dropped; prune (event 23) -> assoc-failure {macaddr, status 1/12}; the tee's first deauth reason (not the dongle's later DISASSOC_IND 8) on the next stock Disconnected of that AP; bursts limited (reports 10/s burst 20, probes 10/s burst 10)": ok_tun,
        "r2-tunneled, 27 Oct: on a radio that has posted event 186, an 8/10 waits for the 186 of the same association, which replaces it (reassoc with the station's cap info and the real Current AP; a second 186 dropped) or goes out after the hold (after an immediate one from a radio without 186) or before a deauth of its STA; a BSS running another SSID than the stock one (sidecar) gets the driver's SSID/BSSID (wlctl ssid/bssid, cached) for assoc, deauth and tunneled frames; an escaped driver SSID is refused": ok_hold,
        "r3-service-prio: set_qos_map -> dhd's per-BSS DSCP->UP table, then fcctl flush --if that netdev (bsscfg:dhd_ie with bssidx from the name, the dhd_ie buffer; wl_set_up_table's rules checked first: short, odd, bad range/exception/UP, > 58, non-int and map-agent's empty TOO_MANY_EXC map refused; map-agent's own conversion of a DSCP table accepted), pending until a netdev exists, set again when the netdev is re-created; QoS Map Configure (wl actframe 01 04 + element 110) to each authorized STA that advertised QoS Map (Extended Capabilities bit 32) or sent no request seen, on a map change and after each new association once Authorized; send_qos_map_conf: sent, NOT_SUPPORTED (no QoS Map bit), NOT_FOUND (not associated), NO_DATA (no map), bad MAC refused; a netdev that does not answer the driver probe as dhd (a wl.ko radio, where the dhd_ie SET would be WLC_DOWN) gets no dhd_ie SET: its pending map is dropped, set_qos_map there is NOT_SUPPORTED, send_qos_map_conf NO_DATA, no Configure": ok_qos,
        "shim still running after all calls": shim_alive,
        "why C: stock libubus-lua sends every number as int32 (6e9 truncated) and booleans as int8": ok_lua,
    }
    out = {"rc": p.returncode, "stderr_tail": p.stderr.strip().splitlines()[-10:], "checks": checks, "tun": tun_detail, "qos": qos_detail,
           "alias": alias_detail,
           "policy_errors": {k: v for k, v in errs.items() if v}, "hostapd_calls": len(hcalls)}
    if a.out:
        shutil.rmtree(os.path.join(a.out, "out"), ignore_errors=True)
        shutil.copytree(o, os.path.join(a.out, "out"))
        json.dump(out, open(os.path.join(a.out, "result.json"), "w"), indent=1)
    shutil.rmtree(work)
    for k, v in checks.items():
        print(("PASS " if v else "FAIL ") + k)
    if out["policy_errors"]:
        print(json.dumps(out["policy_errors"], indent=1))
    print("wifimngr-tch: %d/%d passed" % (sum(1 for v in checks.values() if v), len(checks)))
    sys.exit(0 if all(checks.values()) else 1)


if __name__ == "__main__":
    main()
