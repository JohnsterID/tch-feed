-- SPDX-License-Identifier: GPL-3.0-or-later
-- Copyright (C) 2026 JohnsterID
-- UCI side of the backhaul-STA (bSTA) hooks of the Homeware /lib/wifi/multiap (easymesh-agent; 20.3.c).
--
-- map-agent keeps its bSTA state in the `bsta` sections of its own `mapagent` view (ifname, band, enabled,
-- onboarded, priority, bssid, and ssid/key/encryption once a BSS Configuration (M2), WPS or DPP gave
-- credentials). The bSTA itself is the wlclient package's -Dwl wpa_supplicant (wlclient.main, backhaul '1'),
-- whose run.sh builds the supplicant config from /etc/config/wlclient and the root-only secret file at every
-- start. This helper edits both through Lua uci cursors with their own save directory ($MULTIAP_SAVEDIR), so no
-- delta reaches the system's /tmp/.uci (task 17), and writes the secret file itself: the key never reaches argv,
-- stdout or a log.
--
-- Usage (confdir = the agent's view, $MULTIAP_CONFDIR):
--   list <confdir>                          one line per bsta: IFNAME ENABLED ONBOARDED PRIORITY BSSID|-
--   agent <confdir> enable <ifname|all>     enabled 1
--   agent <confdir> clear-bssid <ifname|all> enabled 1, bssid deleted (IOPSYS bsta_clear_bssid)
--   agent <confdir> disable-lower <ifname>  ifname enabled 1, every bsta of a higher priority number enabled 0;
--                                           prints the ifnames it disabled (IOPSYS bsta_disable_lower_priority)
--   creds <confdir> <ifname>                agent view -> wlclient: ssid, key_mgmt, bssid and the secret file;
--                                           prints changed|bssid|unchanged (exit 0) or REFUSED: why (exit 1)
--   bssid <confdir> <bssid|"">              wlclient.main.bssid (pinned BSSID); prints changed|unchanged
-- Environment: MULTIAP_SAVEDIR, MULTIAP_WLCLIENT_CONFDIR (/etc/config).
local uci = require("uci")

local function savedir(confdir)
  local d = os.getenv("MULTIAP_SAVEDIR") or (confdir:gsub("/+$", ""):gsub("/[^/]*$", "") .. "/uci")
  return d
end

local function cursor(confdir, sd)
  os.execute("mkdir -p '" .. sd:gsub("'", "") .. "'")
  return uci.cursor(confdir, sd)
end

local function ifname_ok(s) return type(s) == "string" and #s >= 1 and #s <= 15 and s:match("^[a-z0-9_]+$") end

local function mac(s)
  if s == nil or s == "" then return "" end
  local m = s:lower()
  if not m:match("^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$") then return nil end
  if m == "00:00:00:00:00:00" then return "" end
  return m
end

local function bstas(c)
  local t = {}
  c:foreach("mapagent", "bsta", function(s)
    if ifname_ok(s.ifname) then t[#t + 1] = s end
  end)
  return t
end

-- map-agent encryption strings (config.c get_encryption_value for M2, libdpp dpp_akm_str for DPP) -> wlclient
-- key_mgmt. run.sh offers RSN/CCMP only, so TKIP, WPA1-only "wpa*", open, enterprise and DPP-only are refused.
-- "psk" is DPP's WPA2-PSK (an M2 "psk" is WPA1-PSK, which no backhaul BSS may use; RSN is tried anyway).
local akm = {
  ["psk"] = "WPA-PSK", ["psk2"] = "WPA-PSK", ["psk-mixed"] = "WPA-PSK",
  ["sae"] = "SAE", ["dpp+sae"] = "SAE",
  ["sae-mixed"] = "WPA-PSK SAE", ["psk+sae"] = "WPA-PSK SAE", ["dpp+psk+sae"] = "WPA-PSK SAE",
}

local mode, confdir = arg[1], arg[2]
if not mode or not confdir then io.stderr:write("usage: see the header\n"); os.exit(2) end
local sd = savedir(confdir)
local wconf = os.getenv("MULTIAP_WLCLIENT_CONFDIR") or "/etc/config"

if mode == "list" then
  local c = cursor(confdir, sd)
  for _, s in ipairs(bstas(c)) do
    print(("%s %s %s %s %s"):format(s.ifname, s.enabled == "0" and "0" or "1", s.onboarded == "1" and "1" or "0",
      tostring(tonumber(s.priority) or 2), mac(s.bssid) ~= "" and mac(s.bssid) or "-"))
  end
  c:close()
  os.exit(0)
end

if mode == "agent" then
  local op, who = arg[3], arg[4]
  if not who or (who ~= "all" and not ifname_ok(who)) then io.stderr:write("agent: bad ifname\n"); os.exit(2) end
  local c = cursor(confdir, sd)
  local list = bstas(c)
  if op == "enable" or op == "clear-bssid" then
    for _, s in ipairs(list) do
      if who == "all" or s.ifname == who then
        c:set("mapagent", s[".name"], "enabled", "1")
        if op == "clear-bssid" then c:delete("mapagent", s[".name"], "bssid") end
      end
    end
  elseif op == "disable-lower" then
    local prio
    for _, s in ipairs(list) do if s.ifname == who then prio = tonumber(s.priority) or 2 end end
    if prio then
      for _, s in ipairs(list) do
        if s.ifname == who then
          c:set("mapagent", s[".name"], "enabled", "1")
        elseif (tonumber(s.priority) or 2) > prio then
          c:set("mapagent", s[".name"], "enabled", "0")
          print(s.ifname)
        end
      end
    end
  else
    io.stderr:write("agent: unknown operation\n"); os.exit(2)
  end
  c:commit("mapagent")
  c:close()
  os.exit(0)
end

local function wl_cursor()
  local c = cursor(wconf, sd)
  if c:get("wlclient", "main") ~= "wlclient" then return nil end
  return c
end

if mode == "bssid" then
  local b = mac(arg[3])
  if not b then print("REFUSED: bad BSSID"); os.exit(1) end
  local c = wl_cursor()
  if not c then print("REFUSED: no wlclient.main"); os.exit(1) end
  if (c:get("wlclient", "main", "bssid") or "") == b then print("unchanged"); os.exit(0) end
  if b == "" then c:delete("wlclient", "main", "bssid") else c:set("wlclient", "main", "bssid", b) end
  c:commit("wlclient")
  c:close()
  print("changed")
  os.exit(0)
end

if mode == "creds" then
  local who = arg[3]
  if not ifname_ok(who) then print("REFUSED: bad ifname"); os.exit(1) end
  local a = cursor(confdir, sd)
  local s
  for _, b in ipairs(bstas(a)) do if b.ifname == who then s = b end end
  a:close()
  if not s then print("REFUSED: no bsta section for " .. who); os.exit(1) end
  local km = akm[s.encryption or ""]
  if not km then print("REFUSED: encryption '" .. tostring(s.encryption) .. "' (RSN/CCMP PSK or SAE only)"); os.exit(1) end
  local ssid, key, bssid = s.ssid or "", s.key or "", mac(s.bssid)
  if #ssid < 1 or #ssid > 32 or ssid:find("[%z\n\r]") then print("REFUSED: SSID must be 1-32 bytes"); os.exit(1) end
  if not bssid then print("REFUSED: bad BSSID"); os.exit(1) end
  local c = wl_cursor()
  if not c then print("REFUSED: no wlclient.main"); os.exit(1) end
  local secret = c:get("wlclient", "main", "secret_file") or "/etc/wlclient/psk"
  if not secret:match("^/[%w_./-]+$") or secret:find("%.%.") then c:close(); print("REFUSED: bad wlclient secret_file"); os.exit(1) end
  local f = io.open(secret, "r")
  local old = f and f:read("*l") or ""
  if f then f:close() end
  if key == "" then
    -- pre-provisioned bSTA (the init script gives the agent no key): keep the stored secret
    if old == "" then c:close(); print("REFUSED: no key from the agent and no stored secret"); os.exit(1) end
    key = old
  end
  if #key < 8 or #key > 63 or not key:match("^[\32-\126]+$") then
    c:close(); print("REFUSED: the key must be 8-63 printable ASCII characters"); os.exit(1)
  end
  local changed = false
  if c:get("wlclient", "main", "ssid") ~= ssid then c:set("wlclient", "main", "ssid", ssid); changed = true end
  if c:get("wlclient", "main", "key_mgmt") ~= km then c:set("wlclient", "main", "key_mgmt", km); changed = true end
  local bchanged = (c:get("wlclient", "main", "bssid") or "") ~= bssid
  if bchanged then
    if bssid == "" then c:delete("wlclient", "main", "bssid") else c:set("wlclient", "main", "bssid", bssid) end
  end
  if key ~= old then
    local dir = secret:gsub("/[^/]*$", "")
    -- not psk.new: that is rpc.wlclient.passphrase's pending file (a GUI set before its commit)
    local tmp = secret .. ".bsta"
    -- a missing directory is made 0700; an existing one keeps its mode (only wlclient's own is forced to 0700, as
    -- its rpc map does: secret_file could point into /etc). Lua 5.1: os.execute returns the exit status; the file
    -- is created 0600 before Lua writes into it.
    local fix = dir == "/etc/wlclient" and (" && chmod 0700 '" .. dir .. "'") or ""
    if os.execute("umask 077; mkdir -p '" .. dir .. "'" .. fix .. " && rm -f '" .. tmp .. "' && : > '" .. tmp .. "'") ~= 0 then
      c:close(); print("REFUSED: cannot write the secret file"); os.exit(1)
    end
    local w = io.open(tmp, "w")
    if not w then c:close(); print("REFUSED: cannot write the secret file"); os.exit(1) end
    w:write(key, "\n")
    w:close()
    os.rename(tmp, secret)
    changed = true
  end
  key, old = nil, nil
  if changed or bchanged then c:commit("wlclient") end
  c:close()
  print(changed and "changed" or (bchanged and "bssid" or "unchanged"))
  os.exit(0)
end

io.stderr:write("unknown mode\n")
os.exit(2)
