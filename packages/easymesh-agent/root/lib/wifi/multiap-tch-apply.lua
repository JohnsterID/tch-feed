-- SPDX-License-Identifier: GPL-3.0-or-later
-- Copyright (C) 2026 JohnsterID
-- Homeware helper for the IOPSYS map-agent's /lib/wifi/multiap (easymesh-agent; DJA0230/DJA0231 20.3.c).
--
-- apply (default): reads the agent's own `mapagent` UCI (the M2 result: one `ap` section per BSS with
--   ssid/key/encryption/type/enabled, and `hidden` from an R6 BSS Advanced Configuration TLV) and applies it to the
--   stock wireless stack the way the stock agent does (`ieee1905_set.lua` `set_wifi_params`, MR21.1 `d1799336…`):
--   Transformer `rpc.wireless.ssid.@<if>.ssid`, `rpc.wireless.ap.@<ap>.security.{mode,wpa_psk_passphrase}`,
--   `rpc.wireless.ap.@<ap>.public` (hidden), `uci.wireless.wifi-iface.@<if>.{fronthaul,backhaul,state}`, then one
--   `apply`. sae-mixed on the 5 GHz radio, with wpa3-sidecar and the .116 SAE firmware installed (radio-caps), puts
--   the PSK half on the stock BSS and SAE on the sidecar BSS (same SSID and key); sae alone, sae anywhere else, OWE,
--   TKIP-only and Enterprise are refused (exit 1). PMF stays the user's stock `pmf`: the M2 carries none, and
--   map-agent's ieee80211w for psk2 is only its default 0. Keys never reach argv or logs.
-- --teardown / --credentials: the two edits of the agent's own view (`mapagent`, the `wireless` stub) that the
--   shell script used to make with `uci -c`. --credentials (map-agent's write_credentials, run inside its M2
--   handler before it builds the BSS Configuration Extended Report) also puts the PMF each stock BSS will run into
--   the view's `ieee80211w`, which that report's RSN IE (MFPC/MFPR) is built from (EasyMesh item F). The stock 20.3.c uci CLI has no -t and its -P breaks commit, so its
--   deltas went to the system's /tmp/.uci between each set and commit. A Lua cursor with its own save directory
--   commits from memory: nothing reaches /tmp/.uci (task 17).
--
-- Usage: lua multiap-tch-apply.lua <confdir> [dry]                 (one status line per BSS; exit 1 on a refusal)
--        lua multiap-tch-apply.lua --teardown <confdir> <ifname>
--        lua multiap-tch-apply.lua --credentials <confdir>
-- Save directory: $MULTIAP_SAVEDIR, else <confdir>/../uci.
local uci = require("uci")

local function savedir(confdir)
  return os.getenv("MULTIAP_SAVEDIR") or (confdir:gsub("/+$", ""):gsub("/[^/]*$", "") .. "/uci")
end

local function agent_cursor(confdir)
  local sd = savedir(confdir)
  os.execute("mkdir -p '" .. sd:gsub("'", "") .. "'")
  return uci.cursor(confdir, sd)
end

-- section name of the first `stype` section in `config` whose `ifname` is `ifname`
local function by_ifname(c, config, stype, ifname)
  local name
  c:foreach(config, stype, function(s)
    if not name and s.ifname == ifname then name = s[".name"] end
  end)
  return name
end

-- The PMF the stock BSS of `ifname` runs once the agent's `enc` is applied, as map-agent's ieee80211w (0/1/2), or nil
-- when this layer leaves the BSS's mode alone (a refused mode: the view keeps what map-agent wrote). Stock hostapd
-- (f0f852aa): `pmf` disabled 0 / enabled 1 / required 2, forced to 0
-- unless the security mode is AES only (wpa2-psk); an absent or unknown `pmf` leaves its flag clear (0). sae-mixed
-- puts wpa2-psk on the stock BSS (the SAE half is the sidecar's); map-agent keeps at least MFPC for it anyway.
local pmf_w = { disabled = "0", enabled = "1", required = "2" }
local function stock_pmf(ifname, enc)
  if enc == "none" or enc == "psk-mixed" or enc == "psk-mixed+tkip+aes" then return "0" end
  if enc ~= "psk2" and enc ~= "sae-mixed" then return nil end
  local c, ap = uci.cursor(), nil
  c:foreach("wireless", "wifi-ap", function(s) if s.iface == ifname then ap = s[".name"] end end)
  local v = ap and (pmf_w[c:get("wireless", ap, "pmf") or ""] or "0")
  c:close()
  return v
end

local mode_arg = arg[1]

if mode_arg == "--teardown" then
  -- The agent's view only: IOPSYS disables the wifi-iface and the mapagent ap until the M2 apply re-enables
  -- them. Touching the real BSS here would flap it on every M2; the apply step decides.
  local confdir, ifname = arg[2], arg[3]
  if not confdir or not ifname then io.stderr:write("usage: --teardown <confdir> <ifname>\n"); os.exit(2) end
  local c = agent_cursor(confdir)
  local s = by_ifname(c, "mapagent", "ap", ifname)
  if s then c:set("mapagent", s, "enabled", "0") end
  local w = by_ifname(c, "wireless", "wifi-iface", ifname)
  if w then
    c:set("wireless", w, "disabled", "1")
    c:delete("wireless", w, "multi_ap_backhaul_ssid")
    c:delete("wireless", w, "multi_ap_backhaul_key")
  end
  c:commit("mapagent")
  c:commit("wireless")
  c:close()
  print(("teardown_iface %s (agent view: ap %s, iface %s)"):format(ifname, s or "none", w or "none"))
  os.exit(0)
end

if mode_arg == "--credentials" then
  -- IOPSYS: copy each enabled bBSS's SSID/key onto the fBSSes of the same radio (backhaul onboarding of
  -- downstream agents through WPS). Kept in the agent's view; no Homeware equivalent is set.
  local confdir = arg[2]
  if not confdir then io.stderr:write("usage: --credentials <confdir>\n"); os.exit(2) end
  local c = agent_cursor(confdir)
  local aps = {}
  c:foreach("mapagent", "ap", function(s) aps[#aps + 1] = s end)
  local n = 0
  for _, b in ipairs(aps) do
    if b.type == "backhaul" and b.enabled ~= "0" then
      for _, f in ipairs(aps) do
        if f.type == "fronthaul" and f.device == b.device and f.ifname then
          local w = by_ifname(c, "wireless", "wifi-iface", f.ifname)
          if w then
            c:set("wireless", w, "multi_ap_backhaul_ssid", b.ssid or "")
            c:set("wireless", w, "multi_ap_backhaul_key", b.key or "")
            n = n + 1
          end
        end
      end
    end
  end
  local pm = {}
  for _, s in ipairs(aps) do
    local w = s.ifname and by_ifname(c, "wireless", "wifi-iface", s.ifname)
    local v = w and s.enabled ~= "0" and stock_pmf(s.ifname, s.encryption or "")
    if v then
      c:set("wireless", w, "ieee80211w", v)
      pm[#pm + 1] = s.ifname .. " " .. v
    end
  end
  c:commit("wireless")
  c:close()
  print(("write_credentials (%d fronthaul(s)); ieee80211w from the stock pmf: %s"):format(n,
    #pm > 0 and table.concat(pm, ", ") or "none"))
  os.exit(0)
end

-- apply
local proxy = require("datamodel")
local confdir, dry = arg[1] or "/etc/config", arg[2] == "dry"
local disable_ok = os.getenv("MULTIAP_HW_DISABLE") == "1"
-- the package's run directory ($RUN): the capability file (radio-caps) and the hidden-flag state live there
local rundir = os.getenv("MULTIAP_RUNDIR") or confdir:gsub("/+$", ""):gsub("/[^/]*$", "")
local sc_conf = os.getenv("MULTIAP_SIDECAR_CONFDIR") or "/etc/config"
local sc_init = os.getenv("MULTIAP_SIDECAR_INIT") or "/etc/init.d/wpa3-sidecar"

-- map-agent encryption strings (config.c get_encryption_value: the M2's WSC authentication type, plus "+tkip" or
-- "+tkip+aes" for its encryption type) -> Homeware security modes. sae/sae-mixed apply directly only where the stock
-- AP lists the mode (no 20.3.c image does); otherwise sae-mixed goes the wpa3-sidecar route below. WPA-only, TKIP-only,
-- Enterprise (wpa/wpa2: no RADIUS from EasyMesh) and OWE ("invalid", "owe") are refused.
local modes = {
  ["none"] = "none", ["psk2"] = "wpa2-psk", ["psk-mixed"] = "wpa-wpa2-psk", ["psk-mixed+tkip+aes"] = "wpa-wpa2-psk",
  ["sae"] = "wpa3-psk", ["sae-mixed"] = "wpa2-wpa3-psk",
}
local haul = { fronthaul = { "1", "0" }, backhaul = { "0", "1" }, combined = { "1", "1" } }

local function get(path)
  local r = proxy.get(path)
  return r and r[1] and r[1].value
end

local function ap_of(ifname)
  local c, ap = uci.cursor(), nil
  c:foreach("wireless", "wifi-ap", function(s) if s.iface == ifname then ap = s[".name"] end end)
  c:close()
  return ap
end

-- map-agent names a BSS it adds for a new controller credential "<radio>.<n>" (IOPSYS style, e.g. wl1.1); Homeware
-- has no such interface, and its own wl1_1 may be the guest BSS, so the index is not used. A backhaul one maps to the
-- single switched-on Homeware BSS of that radio set up as backhaul (uci backhaul '1' and state '1', e.g. wl1_1; the
-- disabled wpa3-sidecar BSS wl1_2 of a DJA0231 also has backhaul '1'); none or several: skipped as before (DJA0231, 6 Nov
-- 2026: "apply wl1.1: skip (no Homeware wifi-ap)", so item I never reached the firmware).
-- Returns the Homeware ifname (or the view's name unchanged) and, when it translated, the view's name.
local function hw_ifname(s)
  local radio = s.ifname:match("^(wl%d+)%.%d+$")
  if not radio or s.type ~= "backhaul" then return s.ifname end
  local c, found = uci.cursor(), {}
  c:foreach("wireless", "wifi-iface", function(w)
    local n = w[".name"]
    if n:match("^" .. radio .. "_%d+$") and get(("uci.wireless.wifi-iface.@%s.backhaul"):format(n)) == "1"
        and get(("uci.wireless.wifi-iface.@%s.state"):format(n)) == "1" then
      found[#found + 1] = n
    end
  end)
  c:close()
  if #found == 1 then return found[1], s.ifname end
  return s.ifname, nil, #found
end

local function readf(p)
  local f = io.open(p, "rb")
  if not f then return nil end
  local d = f:read("*a")
  f:close()
  return d
end

-- write D to P with MODE (default 600) through a temporary file in the same directory and a rename; a missing
-- directory is made 0700 (an existing one keeps its mode). The paths are fixed or from UCI, never from the M2.
local function writef(p, d, mode)
  assert(not p:find("'", 1, true), "quote in path")
  local dir = p:gsub("/[^/]*$", "")
  os.execute("[ -d '" .. dir .. "' ] || mkdir -p -m 700 '" .. dir .. "'")
  local t = p .. ".tmp"
  os.remove(t)
  local f = assert(io.open(t, "wb"))
  os.execute("chmod " .. (mode or "600") .. " '" .. t .. "'")
  f:write(d)
  f:close()
  assert(os.rename(t, p))
end
local writef600 = writef

-- "RADIO sae_sidecar IFACE" from $RUN/radio-caps (written at start by radio-caps)
local function sidecar_iface(radio)
  local caps = readf(rundir .. "/radio-caps") or ""
  for r, i in caps:gmatch("([%w_]+) sae_sidecar ([%w_]+)") do
    if r == radio then return i end
  end
end

-- disallow_bsta_profile (map-agent: "1" Profile-1, "2" Profile-2 bSTA disallowed, from the M2's Multi-AP Extension
-- or a Policy Config Request's Backhaul BSS Configuration TLV) as a mask: 1, 2 or 3
local function disallow_mask(v)
  local p1, p2 = false, false
  if type(v) == "string" then v = { v } end
  for _, x in ipairs(v or {}) do
    if x == "1" then p1 = true elseif x == "2" then p2 = true end
  end
  return (p1 and 1 or 0) + (p2 and 2 or 0)
end
local pnames = { "Profile-1", "Profile-2", "Profile-1 and Profile-2" }

local agent = uci.cursor(confdir, savedir(confdir))
local changed, failed, lines, sc_want, bd, alias = false, false, {}, {}, {}, {}
local function note(ifname, msg) lines[#lines + 1] = ifname .. ": " .. msg end
local function set(path, want, unset_as)
  local cur = get(path)
  if cur == want or ((cur == nil or cur == "") and want == unset_as) then return end
  if not dry then
    local ok, err = proxy.set(path, want)
    if not ok then error(path .. ": " .. tostring(err and err[1] and err[1].errmsg or err)) end
  end
  changed = true
  return true
end

-- the wpa3-sidecar's own config (cursor with a private save directory, so nothing reaches /tmp/.uci)
local function sc_cursor()
  local sd = savedir(confdir) .. "/sys"
  os.execute("mkdir -p '" .. sd .. "'")
  return uci.cursor(sc_conf, sd)
end
local sc_state
local function sidecar()
  if sc_state == nil then
    local c = sc_cursor()
    sc_state = c:get_all("wpa3-sidecar", "main") or false
    c:close()
  end
  return sc_state or nil
end

-- hidden (map-agent writes the ap's "hidden" from the BSS Advanced Configuration TLV of an R6 M2 or a BSS
-- Configuration Extended Request; "advertise" deletes the option): 1 -> stock public 0, with the original kept in
-- $RUN/hidden.<ap>; without the option a public value this layer changed is put back. A BSS the user hid is never
-- made public: "advertise" and "no instruction" look the same in the agent's view.
local function apply_hidden(ap, hidden, what)
  local st = rundir .. "/hidden." .. ap
  local path = ("rpc.wireless.ap.@%s.public"):format(ap)
  if hidden == "1" then
    local cur = get(path) or "1"
    if cur ~= "0" then
      if not dry and not readf(st) then writef600(st, cur) end
      if set(path, "0") then what[#what + 1] = "hidden" end
    end
    return true
  end
  local orig = readf(st)
  if orig then
    if set(path, orig) then what[#what + 1] = "public=" .. orig end
    if not dry then os.remove(st) end
  end
  return (get(path) or (orig or "1")) == "0"
end

agent:foreach("mapagent", "ap", function(s)
  if not s.ifname then return end
  local ifname, viewname, nbh = hw_ifname(s)
  if viewname then note(ifname, "the agent's " .. viewname .. " (the radio's one Homeware backhaul BSS)") end
  if nbh and nbh > 1 then note(ifname, ("skip (%d Homeware backhaul BSSes on this radio; none picked)"):format(nbh)); return end
  local radio = s.device or ifname:match("^(wl%d)")
  local sc = sidecar()
  if sc and sc.iface == ifname and sc.enabled == "1" then
    note(ifname, "REFUSED: " .. ifname .. " is the wpa3-sidecar's BSS; the stock hostapd must not raise it")
    failed = true
    return
  end
  local ap = ap_of(ifname)
  if not ap then note(ifname, "skip (no Homeware wifi-ap)"); return end
  -- the agent calls wifi.ap.<its own name> for this BSS (status, stations, mbo_disallow_assoc, disconnect ...):
  -- wifimngr-tch serves it under that name too ($RUN/ifalias, below) once the BSS runs the agent's config (applied
  -- or unchanged) or the agent tore it down; never for a refused one, which still runs the user's own config
  local function want_alias() if viewname then alias[#alias + 1] = viewname .. " " .. ifname end end
  if s.enabled == "0" then
    want_alias()
    if disable_ok then
      if set(("uci.wireless.wifi-iface.@%s.state"):format(ifname), "0") then note(ifname, "disabled") end
      sc_want[radio] = sc_want[radio] or "release"
    else
      note(ifname, "torn down by the agent; real BSS left up (MULTIAP_HW_DISABLE unset)")
    end
    return
  end
  local enc = s.encryption or ""
  local mode = modes[enc]
  local supported = " " .. (get(("rpc.wireless.ap.@%s.security.supported_modes"):format(ap)) or "") .. " "
  local sc_if
  if mode and not supported:find(" " .. mode .. " ", 1, true) then
    if enc == "sae-mixed" then
      sc_if = sc and sidecar_iface(radio)	-- the caps file and the sidecar's own config must both be there
      if sc_if and sc and sc.enabled == "1" and sc.easymesh ~= "1" then
        note(ifname, "REFUSED: encryption 'sae-mixed': the wpa3-sidecar (" .. sc_if .. ") serves the user's own BSS; left alone")
        failed = true
        return
      end
      if sc_if then mode = "wpa2-psk" end	-- the PSK half on the stock BSS; SAE on the sidecar (same SSID and key)
    end
    if not sc_if then
      local why = "not supported here"
      if enc == "sae" then
        why = sidecar_iface(radio) and "WPA3-only: the stock BSS has no SAE and the wpa3-sidecar can only add SAE beside it (sae-mixed)"
          or "no SAE on this radio"
      elseif enc == "sae-mixed" then
        why = "no SAE on this radio (stock hostapd; no wpa3-sidecar with the .116 SAE firmware)"
      end
      note(ifname, "REFUSED: encryption '" .. enc .. "': " .. why)
      failed = true
      return
    end
  elseif not mode then
    note(ifname, "REFUSED: encryption '" .. tostring(s.encryption) .. "' not supported here")
    failed = true
    return
  end
  if not s.ssid or s.ssid == "" or #s.ssid > 32 or s.ssid:find("\n", 1, true)
      or (mode ~= "none" and (not s.key or #s.key < 8 or #s.key > 63 or s.key:find("\n", 1, true))) then
    note(ifname, "REFUSED: empty or long SSID, or a key outside 8-63 characters")
    failed = true
    return
  end
  local ok, err = pcall(function()
    local what = {}
    if set(("rpc.wireless.ssid.@%s.ssid"):format(ifname), s.ssid) then what[#what + 1] = "ssid" end
    if set(("rpc.wireless.ap.@%s.security.mode"):format(ap), mode) then what[#what + 1] = "mode=" .. mode end
    if mode ~= "none" and set(("rpc.wireless.ap.@%s.security.wpa_psk_passphrase"):format(ap), s.key) then
      what[#what + 1] = "key"
    end
    local h = haul[s.type or "fronthaul"] or haul.fronthaul
    if set(("uci.wireless.wifi-iface.@%s.fronthaul"):format(ifname), h[1], "0") then what[#what + 1] = "fronthaul=" .. h[1] end
    if set(("uci.wireless.wifi-iface.@%s.backhaul"):format(ifname), h[2], "0") then what[#what + 1] = "backhaul=" .. h[2] end
    local hid = apply_hidden(ap, s.hidden, what)
    if set(("uci.wireless.wifi-iface.@%s.state"):format(ifname), "1") then what[#what + 1] = "state=1" end
    if h[2] == "1" then bd[#bd + 1] = { ifname = ifname, radio = radio, mask = disallow_mask(s.disallow_bsta_profile) } end
    if sc_if then
      sc_want[radio] = { iface = sc_if, ssid = s.ssid, key = s.key, hidden = hid and "1" or "0" }
      what[#what + 1] = "+ SAE on the wpa3-sidecar " .. sc_if .. " (same SSID and key)"
    else
      sc_want[radio] = sc_want[radio] or "release"
    end
    note(ifname, (#what > 0 and table.concat(what, " ") or "unchanged") .. " (" .. ap .. ")")
  end)
  if ok then want_alias() else note(ifname, "ERROR " .. tostring(err)); failed = true end
end)
agent:close()

-- the wpa3-sidecar: take it (first time: keep the user's config and secret as pre-easymesh.*), update it, or give it
-- back (restore those files) when its radio no longer asks for SAE. Only a disabled sidecar, or one this layer
-- took (wpa3-sidecar.main.easymesh '1'), is ever changed.
local function sc_restart(how)
  if dry then return end
  os.execute("'" .. sc_init .. "' " .. how .. " > /dev/null 2>&1")
end
local sc = sidecar()
local secret = sc and (sc.secret_file ~= "" and sc.secret_file) or "/etc/wpa3-sidecar/psk"
local bdir = secret:gsub("/[^/]*$", "")
for _, want in pairs(sc_want) do
  if type(want) == "table" and sc then
    local cfg = { enabled = "1", easymesh = "1", ssid = want.ssid, mode = "wpa3", hidden = want.hidden, transition_disable = "0" }
    local diff = {}
    for k, v in pairs(cfg) do if sc[k] ~= v then diff[#diff + 1] = k end end
    local key_diff = readf(secret) ~= want.key
    if #diff > 0 or key_diff then
      table.sort(diff)
      if key_diff then diff[#diff + 1] = "key" end
      if not dry then
        if sc.easymesh ~= "1" then
          writef600(bdir .. "/pre-easymesh.config", readf(sc_conf .. "/wpa3-sidecar") or "")
          local old = readf(secret)
          if old then writef600(bdir .. "/pre-easymesh.psk", old) end
        end
        local c = sc_cursor()
        for k, v in pairs(cfg) do c:set("wpa3-sidecar", "main", k, v) end
        c:commit("wpa3-sidecar")
        c:close()
        if key_diff then writef600(secret, want.key) end
      end
      sc_restart("restart")
      lines[#lines + 1] = "wpa3-sidecar " .. want.iface .. ": " .. table.concat(diff, " ") .. (sc.easymesh ~= "1" and " (taken; the previous config kept as pre-easymesh.*)" or "")
    else
      lines[#lines + 1] = "wpa3-sidecar " .. want.iface .. ": unchanged"
    end
    sc.easymesh = "1"
  end
end
-- given back only when the sidecar's own radio was applied without SAE (or disabled with MULTIAP_HW_DISABLE)
if sc and sc.easymesh == "1" and sc_want[(sc.iface or "wl1_2"):match("^(wl%d)") or "wl1"] == "release" then
  if not dry then
    local conf = readf(bdir .. "/pre-easymesh.config")
    if conf then writef(sc_conf .. "/wpa3-sidecar", conf, "644") end
    local old = readf(bdir .. "/pre-easymesh.psk")
    if old then writef600(secret, old) else os.remove(secret) end
    os.remove(bdir .. "/pre-easymesh.config")
    os.remove(bdir .. "/pre-easymesh.psk")
  end
  sc_restart("restart")
  lines[#lines + 1] = "wpa3-sidecar: given back (the pre-EasyMesh config and secret restored)"
end

-- Profile-1/2 bSTA disallowed: wanted per backhaul
-- BSS in $RUN/bsta-disallow for /usr/lib/easymesh-agent/bsta-disallow, which sets it after hostapd's bring-up
-- (hostapd's own `map` write at every bring-up clears it). Only a radio with "RADIO bsta_disallow 1" in
-- $RUN/radio-caps can (the .116 firmware's map_profile); elsewhere it is left out, and map-agent, told the same by
-- the radio section's bsta_disallow, doesn't report it. The hold keeps the bounce until the reload of this apply
-- has had its time.
do
  local caps, want = readf(rundir .. "/radio-caps") or "", {}
  for _, b in ipairs(bd) do
    if b.mask > 0 then
      if ("\n" .. caps .. "\n"):find("\n" .. b.radio .. " bsta_disallow 1\n", 1, true) then
        want[#want + 1] = ("%s %s %d"):format(b.ifname, b.radio, b.mask)
      else
        lines[#lines + 1] = ("%s: %s bSTA disallowed not run: %s's firmware has no map_profile (not reported)"):format(
          b.ifname, pnames[b.mask], b.radio)
      end
    end
  end
  table.sort(want)
  local path = rundir .. "/bsta-disallow"
  local old = (readf(path) or ""):gsub("^hold %d+\n", "")
  local body = #want > 0 and (table.concat(want, "\n") .. "\n") or ""
  if not dry and (body ~= old or (changed and body ~= "")) then
    if body == "" then
      os.remove(path)
    else
      local up = tonumber(((readf(os.getenv("MULTIAP_UPTIME") or "/proc/uptime") or "0"):match("^(%d+)"))) or 0
      writef600(path, ("hold %d\n"):format(up + (changed and (tonumber(os.getenv("MULTIAP_BSTA_HOLD")) or 15) or 0)) .. body)
    end
  end
  if body ~= old then
    for _, w in ipairs(want) do
      local i, _, m = w:match("^(%S+) (%S+) (%d)$")
      lines[#lines + 1] = ("%s: %s bSTA disallowed (set by bsta-disallow after hostapd's bring-up)"):format(i, pnames[tonumber(m)])
    end
    if body == "" and old ~= "" then lines[#lines + 1] = "bsta-disallow: none wanted (bsta-disallow undoes what it set)" end
  end
end

-- map-agent's names for the Homeware BSSes it was given ("wl1.1 wl1_1"): wifimngr-tch (-A) serves each Homeware BSS
-- under the agent's name as well and names its events so; without this the agent's own calls on a BSS it added
-- (Client Association Control of a backhaul BSS: mbo_disallow_assoc; its status, stations and metrics) found no
-- wifi.ap object. Written only on a change, removed when empty.
do
  table.sort(alias)
  local path = rundir .. "/ifalias"
  local body = #alias > 0 and (table.concat(alias, "\n") .. "\n") or ""
  if body ~= (readf(path) or "") then
    if not dry then
      if body == "" then os.remove(path) else writef(path, body, "644") end
    end
    lines[#lines + 1] = #alias > 0 and ("ifalias: " .. table.concat(alias, ", ") .. " (wifimngr-tch serves wifi.ap.<agent name>)")
      or "ifalias: none"
  end
end

if changed and not dry then proxy.apply() end
for _, l in ipairs(lines) do print(l) end
print(("apply: %s%s"):format(changed and (dry and "would change" or "applied") or "no change", failed and ", with refusals" or ""))
os.exit(failed and 1 or 0)
