# woziwrt IOPSYS patch layer

A patch layer over the IOPSYS sources of the EasyMesh daemons (ieee1905, map-agent, map-controller). It goes on top
of `../iopsys/01`–`18` and before `../iopsys/20` (see `../series`).

- **Origin:** [woziwrt/openwrt-easymesh-wifi7](https://github.com/woziwrt/openwrt-easymesh-wifi7), commit
  `948995c787a41577e746e2e987e916dc5b7f960e` (4 Oct 2026), directory `iopsys/overlay/<component>/patches/`. Author
  Petr Wozniak. The project's README says it was made "in collaboration with Claude, an AI assistant by Anthropic".
  BSD-3-Clause: the project's `LICENSE` and `LICENSES.md` say each patch takes the licence of the package it
  patches, and IOPSYS ieee1905, map-agent and map-controller are BSD-3-Clause. Each file keeps its
  `From:`/`Subject:`/`Signed-off-by:` header. The file names put a series number and the component before the
  upstream name.
- **Ours:** `02a`, `09a`, `12a` and `19a` (follow-ups; their first lines say what they do).
- **Review (17 Nov 2026, line by line against our tree and against IOPSYS HEAD of 3/13 Nov):**
  - Every carried woziwrt patch still applies to upstream HEAD unchanged, so upstream has neither this fix nor
    another one for these code lines (I).
  - No added line executes, opens files or sockets, or holds encoded data.
  - Per-patch verdicts: the table below.
- **Apply:** `scripts/build-easymesh.py source`: `*.patch` in this directory, in name order, `-p1` in each
  component. Any reject or an already-applied patch stops it.

| File | What it changes | Verdict |
|---|---|---|
| `01-ieee1905-0005` | a received CMDU's sender comes from a direct neighbour entry first (two passes over the list) | carry: correct, lookup otherwise unchanged |
| `02-ieee1905-0006` | a unicast CMDU no path could send goes out through a 1905 bridge interface as the last resort | carry: correct; floods the bridge when its FDB lacks the AL MAC, and reports "sent" without knowing about delivery |
| `02a-ieee1905-0006-pass-relay` | ours: passes our `relay` argument on in 0006's send | carry |
| `03-ieee1905-0011-chirp-bounds-only` | the DPP chirp checker tests the length before reading `data[0]`/`data[7]` | carry: an out-of-bounds read fixed |
| `04-ieee1905-0013` | the relay duplicate check keys on {origin AL address, MID}, 16 entries instead of 4 MIDs | carry: matches what a 1905 duplicate is |
| `06-map-agent-981` | Associated Clients TLV: a BSS with no AP object is not counted; writes stay inside the 512-byte reserve | carry: correct |
| `07-map-agent-982` | `map.agent status`: `backhaul` becomes an array (the old output was not valid JSON) | carry: none of our code reads that key |
| `08-map-agent-99997` | `wifi_add_sta()` returns the known entry instead of NULL | carry: a repeated connect event now also sends a Topology Notification (harmless) |
| `09-map-agent-9999998` | Client Association Control mode 0 also blocks when every listed STA is on the target BSS (Error Code TLV 0x01 per STA still sent); the block for an affiliated AP covers every link of its MLD | carry with `09a`: the first half breaks EasyMesh 6.1 §11.6 (and removes the STA here), the `wifi_ubus.c` half is kept |
| `09a-map-agent-assoc-control-block-skips-associated` | ours: mode 0 blocks only the listed STAs that are not on the target BSS; a STA on it gets Error Code 0x01 and nothing else (§11.6), also in the mixed case, where upstream blocked it too | carry: host run of the real handler in three trees, A/B on a DJA0231 |
| `11-map-agent-99999993` | three TLV builders count what they wrote | carry: correct (BSS Configuration Report reachable in our v6 build) |
| `12-map-controller-986` | a send that got message id 0 is reported as failure | carry with `12a` |
| `12a-ieee1905-mid-never-zero` | ours: ieee1905d's allocator never hands out 0 (it wrapped to 0 after 0xfffe), so 12 can't misreport | carry |
| `14-map-controller-9992` | no NULL `radio_el` dereference in the two MLD configuration senders | carry: guard only |
| `15-map-controller-99991` | `steer` starts from the `src_bssid` the caller gave, else from the record as before | carry: tested on a DJA0231 |
| `17-map-controller-99999995` | a station's list head is initialised at allocation | carry: correct |
| `18-map-controller-99999996` | children's `bh.parent`/`parent_iface` are cleared before their parent device is freed | carry: every reader checks `bh.parent` |
| `19-map-controller-99999999b` | `steer_backhaul`: target BSS lookup falls back to the radio lists, a backhaul-only BSS is preferred, no stale list cursor, bSTA fallbacks, opclass/channel filled from the target radio | carry: correct by reading; named target needs a second unit (U) |
| `19a-map-controller-no-bstamld` | ours: drops 19's bSTA-MLD fallback | carry |

Not carried (not in this tree):

| File | Why |
|---|---|
| `05-map-agent-977` | patches IOPSYS's `src/script/multiap`; the package ships its own Homeware `/lib/wifi/multiap`, which never calls `map_genconf` |
| `10-map-agent-99999992` | the defect needs AP-MLD links without wireless sections (MLO only); the patch also adds a `max_bss` count over the agent's own AP list, a behaviour change with nothing to gain on our radios |
| `13-map-controller-987` | logging only (`dbg` → `err`), and its message names one cause ("not a direct 1905 neighbour") for every send failure |
| `16-map-controller-99999995` (first of the two) | already upstream as `d7362dc` (30 Sep 2026, before our pin), in a broader form; its hunk rejects |
| `20-map-controller-99999999h` | sends the Controller Capability TLV at 2 octets to suit MediaTek's mapd; this changes the TLV encoding from the specified one octet and gains nothing with our agents |

Not ported on 25 Oct: `ieee1905 0012` and `map-controller 99999999e` (they don't apply), `map-agent 99999994`
(defence in depth only on our tree; its `agent_tlv.c` hunk needs a manual port).
