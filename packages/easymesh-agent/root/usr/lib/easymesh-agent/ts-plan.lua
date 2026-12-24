-- SPDX-License-Identifier: GPL-3.0-or-later
-- Copyright (C) 2026 JohnsterID
-- EasyMesh R2 traffic separation on a wired backhaul (r2-ts-wired), Homeware side: the plan generator for ts.sh.
-- Turns the wanted TS state (ts.sh's state file: primary VID, VIDs, BSS -> VID) into one uci batch for
-- apply-rollback.sh, in the GUI's switch-VLAN model (tch-gui-unhide
-- ethernet-vlan_helper.lua add_switch/add_vlan/fix_ifnames) plus one bridge per secondary VID
-- as follows:
--   network.bcmsw_ext (switch, unit 1, enable_vlan 1)   only when the pre-TS config has none; kept with enable_vlan 0
--                                                       when TS ends (removing a VLAN-enabled section strands the LAN)
--   network.ts_sw_<P> (switch_vlan)  the primary VID: every LAN port untagged + PVID ('N*'), the backhaul port too
--                                    (as IOPSYS does) or tagged with ts_primary_tagged 1; CPU '8t'
--   network.ts_sw_<V> (switch_vlan)  a secondary VID: the backhaul port(s) tagged, CPU '8t'
--   network.lan.ifname               ethN -> ethN.<P> for the LAN ports (the GUI's fix_ifnames)
--   network.ts_<V> (interface)       type bridge, ifname ethB.<V>; gateway: static 10.0.<V mod 256>.1/24
--                                    (ts_gw_net), satellite: proto none
--   wireless.<if>.network            ts_<V> for a BSS put into V (the stock GUI's uci.wireless.wifi-iface.@<if>.network,
--                                    bridge-grouping-modal.lp); the BSS leaves any other interface's ifname list
--   firewall.ts_<V>* / dhcp.ts_<V>   gateway only: a guest-like zone (input DROP, forward REJECT, -> wan), DHCP/DNS/ICMP
--                                    rules, a lan -> gateway-address drop (no lan <-> ts_<V> forward drops: they shadowed
--                                    Firewall Rules exceptions), a DHCP pool on the guest dnsmasq instance
-- With ts_wifi 1 (Wi-Fi backhaul) ts_backhaul_ports may be empty: then no
-- switch VLANs at all (bcmsw_ext, ts_sw_*, lan.ifname untouched) and ts_<V> is an empty bridge (bridge_empty 1) that
-- ts.sh fills with the 4-address links' VLAN sub-interfaces; with wired ports too, ts_<V> also gets bridge_empty 1.
-- The batch only holds what differs from the running config, so a repeated plan is empty. With nothing wanted the
-- target is the pre-TS config (ts.sh's snapshot): every ts_* section goes and every touched option gets its
-- pre-TS value back.
--
-- Usage: lua ts-plan.lua plan <statedir> <batch-out> <reload-out>
--          prints "pkgs <list>", "changes <n>", "note ..." lines; exit 1 with "refused: <reason>"
--        lua ts-plan.lua same <statedir> <pkg> <confdir>
--          exit 0 when <confdir>/<pkg> equals the snapshot (a TS-made bcmsw_ext with enable_vlan 0 ignored)
local uci = require("uci")

local mode, sdir = arg[1], arg[2]
if not mode or not sdir then io.stderr:write("usage: ts-plan.lua plan|same <statedir> ...\n"); os.exit(2) end
local nosave = os.getenv("EASYMESH_TS_NOSAVE") or "/var/run/easymesh-agent/ts/nosave"
os.execute("mkdir -p '" .. nosave:gsub("'", "") .. "'")

local function refuse(msg) print("refused: " .. msg); os.exit(1) end

local function ordered(c, pkg)
  local all, list = c:get_all(pkg) or {}, {}
  for _, s in pairs(all) do list[#list + 1] = s end
  table.sort(list, function(a, b) return (a[".index"] or 0) < (b[".index"] or 0) end)
  return list
end

-- a canonical text of PKG in cursor C (section order, types, names of named sections, options; anonymous
-- sections by position), skipping sections for which SKIP(s) is true
local function canon(c, pkg, skip)
  local out = {}
  for _, s in ipairs(ordered(c, pkg)) do
    if not (skip and skip(s)) then
      local keys = {}
      for k in pairs(s) do if k:sub(1, 1) ~= "." then keys[#keys + 1] = k end end
      table.sort(keys)
      out[#out + 1] = "S " .. s[".type"] .. " " .. (s[".anonymous"] and "-" or s[".name"])
      for _, k in ipairs(keys) do
        local v = s[k]
        out[#out + 1] = "  " .. k .. "=" .. (type(v) == "table" and ("[" .. table.concat(v, "\1") .. "]") or v)
      end
    end
  end
  return table.concat(out, "\n")
end

if mode == "same" then
  local pkg, confdir = arg[3], arg[4]
  local pre = uci.cursor(sdir .. "/pre", nosave)
  local cur = uci.cursor(confdir, nosave)
  local pre_has_sw = pre:get("network", "bcmsw_ext") ~= nil
  local skip = function(s)
    return pkg == "network" and not pre_has_sw and s[".name"] == "bcmsw_ext" and s[".type"] == "switch"
      and s.enable_vlan == "0"
  end
  os.exit(canon(cur, pkg) == canon(pre, pkg) and 0 or (canon(cur, pkg, skip) == canon(pre, pkg) and 0 or 1))
end

if mode ~= "plan" then io.stderr:write("unknown mode\n"); os.exit(2) end
local batch_out, reload_out = arg[3], arg[4]

-- wanted state
local want = { vids = {}, vidset = {}, aps = {}, aporder = {} }
do
  -- ts.sh passes the copy it took (TS_PLAN_WANT), so the batch and the isolation rules come from the same layout; a
  -- copy that can't be read is an error, not an empty layout (which plans the removal of TS)
  local wp = os.getenv("TS_PLAN_WANT")
  local f = io.open(wp or (sdir .. "/want"))
  if not f and wp then io.stderr:write("cannot read the wanted layout " .. wp .. "\n"); os.exit(2) end
  if f then
    for l in f:lines() do
      local k, a, b, c = l:match("^(%S+)%s*(%S*)%s*(%S*)%s*(%S*)$")
      if k == "primary" then want.primary = a
      elseif k == "vid" and not want.vidset[a] then want.vids[#want.vids + 1] = a; want.vidset[a] = true
      elseif k == "ap" then
        if not want.aps[a] then want.aporder[#want.aporder + 1] = a end
        want.aps[a] = { vid = b, band = c }
      end
    end
    f:close()
  end
end
local active = #want.vids > 0
local have_pre = io.open(sdir .. "/pre/network") ~= nil
if active and not have_pre then refuse("no pre-TS snapshot in " .. sdir .. "/pre") end

local sys = uci.cursor()
local pre = have_pre and uci.cursor(sdir .. "/pre", nosave) or sys
local opt = function(o, d) local v = sys:get("easymesh_agent", "main", o); if v == nil or v == "" then return d end return v end
if type(opt("ts_backhaul_ports", "")) == "table" then refuse("ts_backhaul_ports must be one option, not a list") end

local P = want.primary
local role = opt("ts_role", "auto")
if role == "auto" then role = opt("controller", "0") == "1" and "gateway" or "satellite" end
if role ~= "gateway" and role ~= "satellite" then refuse("ts_role must be auto, gateway or satellite") end
local primary_tagged = opt("ts_primary_tagged", "0") == "1"
local wifi = opt("ts_wifi", "0") == "1"
local gwnet = opt("ts_gw_net", "10.0")

local function words(s)
  local t = {}
  if type(s) == "table" then for _, v in ipairs(s) do t[#t + 1] = v end return t end
  for w in tostring(s or ""):gmatch("%S+") do t[#t + 1] = w end
  return t
end
local function has(t, x) for _, v in ipairs(t) do if v == x then return true end end return false end
local function safe(v, what)
  if type(v) == "table" then for _, x in ipairs(v) do safe(x, what) end return end
  if v:find("['\n`]") or v:find("$(", 1, true) then refuse(what .. " holds a character the batch can't carry") end
end

-- LAN ports from the pre-TS lan bridge (eth0..eth3 on the DJA0231's SF2, unit 1; port number = N)
local pre_lan_ifname = pre:get("network", "lan", "ifname") or ""
local lanports = {}
for _, w in ipairs(words(pre_lan_ifname)) do
  local n = w:match("^eth([0-3])$")
  if n then lanports[#lanports + 1] = tonumber(n) end
end
table.sort(lanports)
local bh = {}
if active then
  if pre:get("network", "lan") ~= "interface" then refuse("no network.lan interface") end
  local raw = opt("ts_backhaul_ports", "")
  -- only a wired backhaul needs raw LAN ports; a Wi-Fi-only TS must still work after the GUI's VLAN mode turned
  -- lan.ifname into ethN.1
  if #words(raw) > 0 and #lanports == 0 then refuse("network.lan.ifname has no eth0..eth3 port") end
  for _, w in ipairs(words(raw)) do
    local n = w:match("^eth([0-3])$")
    if not n then refuse("ts_backhaul_ports: '" .. w .. "' is not eth0..eth3") end
    if not has(lanports, tonumber(n)) then refuse("ts_backhaul_ports: " .. w .. " is not in network.lan.ifname") end
    if not has(bh, tonumber(n)) then bh[#bh + 1] = tonumber(n) end
  end
  if #bh == 0 and not wifi then refuse("ts_backhaul_ports is empty (the agent doesn't say which port is the backhaul)") end
  if not P or not P:match("^%d+$") or tonumber(P) < 1 or tonumber(P) > 4094 then refuse("no valid primary VID") end
  if not want.vidset[P] then refuse("the primary VID " .. P .. " is not among the VIDs") end
  if #want.vids > 9 then refuse("more than 8 secondary VIDs") end
  if not gwnet:match("^%d+%.%d+$") then refuse("ts_gw_net must be two octets, e.g. 10.0") end
  -- VLAN mode must be TS's alone: the GUI's own VLANs (enable_vlan 1, or switch_vlan sections that would come
  -- back to life when TS turns VLAN mode on) are not merged
  -- (a Wi-Fi-only TS doesn't touch the switch, so the GUI's VLANs don't matter to it)
  if #bh > 0 and pre:get("network", "bcmsw_ext", "enable_vlan") == "1" then
    refuse("VLAN mode is already on (network.bcmsw_ext, the GUI's VLANs); TS doesn't merge with them")
  end
  for _, s in ipairs(#bh > 0 and ordered(pre, "network") or {}) do
    if s[".type"] == "switch_vlan" and s.device == "bcmsw_ext" then
      refuse("network has GUI switch_vlan sections on bcmsw_ext (" .. s[".name"] .. "); remove them first")
    end
  end
  -- the segments package is the other writer of this model (switch VLANs, bridges, BSS moves, zones); it refuses
  -- on ts_* sections, so TS refuses on its seg_* sections (also a bond0- or Wi-Fi-only segment, which has no
  -- switch_vlan for the check above to see)
  for _, s in ipairs(ordered(sys, "network")) do
    if s[".name"]:match("^seg_") then
      refuse("segments sections (network." .. s[".name"] .. ") exist; TS and segments don't share the switch")
    end
  end
  -- lag moves the bonded LAN ports out of br-lan at run time; wired TS rewrites them in lan.ifname (ethN -> ethN.P)
  if #bh > 0 and sys:get("lag", "global", "enabled") == "1" then
    refuse("lag is enabled (lag.global.enabled 1): its bond members can't carry TS switch VLANs")
  end
end
local wired = #bh > 0

local changes, pkgs, notes = {}, {}, {}
local function emit(pkg, line) changes[#changes + 1] = line; pkgs[pkg] = true end
local function note(s) notes[#notes + 1] = s end

-- make option O of PKG.SEC equal WANT (nil = absent; a table = a list)
local function want_opt(pkg, sec, o, wantv)
  local cur = sys:get(pkg, sec, o)
  local function same(a, b)
    if a == nil or b == nil then return a == b end
    if type(a) ~= type(b) then return false end
    if type(a) == "table" then return table.concat(a, "\1") == table.concat(b, "\1") end
    return a == b
  end
  if same(cur, wantv) then return end
  if wantv == nil or (type(wantv) == "string" and wantv == "") or (type(wantv) == "table" and #wantv == 0) then
    if cur ~= nil then emit(pkg, ("delete %s.%s.%s"):format(pkg, sec, o)) end
    return
  end
  safe(wantv, pkg .. "." .. sec .. "." .. o)
  if type(wantv) == "table" then
    if cur ~= nil then emit(pkg, ("delete %s.%s.%s"):format(pkg, sec, o)) end
    for _, v in ipairs(wantv) do emit(pkg, ("add_list %s.%s.%s='%s'"):format(pkg, sec, o, v)) end
  else
    emit(pkg, ("set %s.%s.%s='%s'"):format(pkg, sec, o, wantv))
  end
end

-- The foreign (stock) options TS holds, as its last confirmed plan left them (<statedir>/foreign: path<TAB>value,
-- lists space-joined). One changed since (tch-gui-unhide's Wi-Fi
-- Networks tab, the stock Bridges modal) refuses a plan while TS runs, instead of being set back. At teardown (no
-- VIDs wanted) the user's value wins: the option is released, and an SSID whose network was moved is not put back
-- into the interface lists TS restores (except the one it was moved to). An option TS never changed is not
-- asserted, and a released option is not planned again (15 Nov 2026: the teardown used to empty the ifname the user
-- had moved the SSID back into).
-- An option may hold more than one value of TS's: those a change whose rollback failed (rollback_failed) left in place
-- are TS's too (<statedir>/foreign.rbfail, kept until TS ends), so the teardown, or a later plan, puts them back. One
-- that only such a change held may also be at its pre-TS value (its files restored after all, or a later change put it
-- back): that is TS's too. A line that isn't PKG.SEC.OPT<TAB>VALUE (a write cut short) is skipped.
local held, held_out, released_ssid, released = {}, {}, {}, {}
local rbonly = {}
local function read_held(fn, rb)
  local f = io.open(fn)
  if not f then return end
  for l in f:lines() do
    local k, v = l:match("^([^\t]+)\t(.*)$")
    if k and k:match("^[^.]+%.[^.]+%.[^.]+$") then
      if not held[k] then held[k] = {}; if rb then rbonly[k] = true end
      elseif not rb then rbonly[k] = nil end
      held[k][v] = true
    end
  end
  f:close()
end
local function joined(v) return table.concat(words(v), " ") end
do
  -- TS_PLAN_FOREIGN: another record of them (ts.sh's recovery passes the admitted transaction's; unset or empty: this one)
  local fp = os.getenv("TS_PLAN_FOREIGN")
  read_held((fp and fp ~= "") and fp or (sdir .. "/foreign"), false)
  read_held(sdir .. "/foreign.rbfail", true)
  for k in pairs(rbonly) do
    local p_, s_, o_ = k:match("^([^.]+)%.([^.]+)%.([^.]+)$")
    held[k][joined(pre:get(p_, s_, o_))] = true
  end
end
for path, vs in pairs(held) do
  local p_, s_, o_ = path:match("^([^.]+)%.([^.]+)%.([^.]+)$")
  local cur = joined(sys:get(p_, s_, o_))
  if not vs[cur] then
    if active then
      local tv = {}
      for v in pairs(vs) do tv[#tv + 1] = v end
      table.sort(tv)
      refuse(path .. " was changed outside TS since the last apply (now '" .. cur .. "', TS set '" ..
        table.concat(tv, "' or '") .. "'); put it back, or tear TS down first")
    end
    held[path] = nil
    released[path] = true
    if p_ == "wireless" and o_ == "network" then released_ssid[s_] = true end
    note(path .. " was changed outside TS; teardown keeps '" .. cur .. "'")
  end
end
-- a foreign option: planned when TS needs it (TOUCHED) or holds it from an earlier plan; recorded while it differs
-- from the pre-TS value
local function want_foreign(pkg, sec, o, wantv, touched)
  local path = pkg .. "." .. sec .. "." .. o
  if released[path] or (not touched and held[path] == nil) then return end
  want_opt(pkg, sec, o, wantv)
  if joined(wantv) ~= joined(pre:get(pkg, sec, o)) then held_out[path] = joined(wantv) end
end

-- make section PKG.SEC exactly TYPE with OPTS (ordered {name, value} pairs); nil TYPE = absent
local function want_sec(pkg, sec, stype, opts)
  local cur = sys:get(pkg, sec)
  if stype == nil then
    if cur ~= nil then emit(pkg, ("delete %s.%s"):format(pkg, sec)) end
    return
  end
  if cur ~= nil and cur ~= stype then emit(pkg, ("delete %s.%s"):format(pkg, sec)); cur = nil end
  if cur == nil then
    emit(pkg, ("set %s.%s=%s"):format(pkg, sec, stype))
    for _, kv in ipairs(opts) do
      safe(kv[2], pkg .. "." .. sec .. "." .. kv[1])
      if type(kv[2]) == "table" then
        for _, v in ipairs(kv[2]) do emit(pkg, ("add_list %s.%s.%s='%s'"):format(pkg, sec, kv[1], v)) end
      else
        emit(pkg, ("set %s.%s.%s='%s'"):format(pkg, sec, kv[1], kv[2]))
      end
    end
    return
  end
  local wanted = {}
  for _, kv in ipairs(opts) do wanted[kv[1]] = true; want_opt(pkg, sec, kv[1], kv[2]) end
  for k in pairs(sys:get_all(pkg, sec) or {}) do
    if k:sub(1, 1) ~= "." and not wanted[k] then emit(pkg, ("delete %s.%s.%s"):format(pkg, sec, k)) end
  end
end

-- ---------------------------------------------------------------- targets
local secondary = {}
for _, v in ipairs(want.vids) do if v ~= P then secondary[#secondary + 1] = v end end
local target = { network = {}, firewall = {}, dhcp = {} }   -- name -> {type, opts}
local function T(pkg, name, stype, opts) target[pkg][name] = { stype, opts } end
local gwip = {}

if active then
  -- the switch section: the GUI's add_switch (named, type bcmsw, unit 1)
  if wired and not pre:get("network", "bcmsw_ext") then
    T("network", "bcmsw_ext", "switch", { { "name", "bcmsw_ext" }, { "reset", "1" }, { "enable_vlan", "1" },
      { "jumbo", "0" }, { "qosimppauseenable", "0" }, { "type", "bcmsw" }, { "unit", "1" } })
  end
  local ports = {}
  for _, n in ipairs(lanports) do
    ports[#ports + 1] = n .. ((has(bh, n) and primary_tagged) and "t" or "*")
  end
  ports[#ports + 1] = "8t"
  if wired then
    T("network", "ts_sw_" .. P, "switch_vlan", { { "device", "bcmsw_ext" }, { "vlan", P }, { "ports", table.concat(ports, " ") } })
  end
  for _, v in ipairs(secondary) do
    local p, devs = {}, {}
    for _, n in ipairs(bh) do p[#p + 1] = n .. "t"; devs[#devs + 1] = ("eth%d.%s"):format(n, v) end
    p[#p + 1] = "8t"
    if wired then
      T("network", "ts_sw_" .. v, "switch_vlan", { { "device", "bcmsw_ext" }, { "vlan", v }, { "ports", table.concat(p, " ") } })
    end
    local nopts = { { "type", "bridge" } }
    if wired then nopts[#nopts + 1] = { "ifname", table.concat(devs, " ") } end
    -- the Wi-Fi links' sub-interfaces are added at run time (ts.sh links): the bridge must exist without them
    if wifi then nopts[#nopts + 1] = { "bridge_empty", "1" } end
    if role == "gateway" then
      gwip[v] = ("%s.%d.1"):format(gwnet, tonumber(v) % 256)
      for _, kv in ipairs({ { "proto", "static" }, { "ipaddr", gwip[v] }, { "netmask", "255.255.255.0" }, { "force_link", "1" } }) do
        nopts[#nopts + 1] = kv
      end
    else
      nopts[#nopts + 1] = { "proto", "none" }
    end
    T("network", "ts_" .. v, "interface", nopts)
    if role == "gateway" then
      local z = "ts_" .. v
      T("firewall", z, "zone", { { "name", z }, { "network", { z } }, { "input", "DROP" }, { "output", "ACCEPT" },
        { "forward", "REJECT" }, { "mtu_fix", "1" }, { "wan", "0" } })
      T("firewall", z .. "_fwd", "forwarding", { { "src", z }, { "dest", "wan" } })
      T("firewall", z .. "_dhcp", "rule", { { "name", "Allow-" .. z .. "_DHCP" }, { "src", z }, { "proto", "udp" },
        { "dest_port", "67" }, { "target", "ACCEPT" }, { "family", "ipv4" } })
      T("firewall", z .. "_dns", "rule", { { "name", "Allow-" .. z .. "_DNS" }, { "src", z }, { "proto", "tcp udp" },
        { "dest_port", "53" }, { "target", "ACCEPT" }, { "family", "ipv4" } })
      T("firewall", z .. "_icmp", "rule", { { "name", "Allow-" .. z .. "_ICMP" }, { "src", z }, { "proto", "icmp" },
        { "target", "ACCEPT" }, { "family", "ipv4" }, { "dest_ip", gwip[v] } })
      -- no lan <-> ts_V forward drops: with the stock defaults.forward DROP (17.2 to 21.4) a zone's forward policy only
      -- matches traffic out of its own devices, so nothing passes between lan and ts_V without a forwarding or a rule,
      -- and an explicit drop would sit ahead of every exception later added in Firewall Rules (fw3 keeps file order),
      -- which then never matches (the GUI's Add LAN Interface template had the same defect; tch-gui-unhide AX).
      -- Sections of an older plan (ts_V_drop_lan, ts_lan_drop_V) are owned and so deleted at the next plan.
      T("firewall", "ts_lan_drop_" .. v .. "_gw", "rule", { { "name", "drop-lan_2_" .. z .. "_GW" }, { "src", "lan" },
        { "proto", "all" }, { "target", "DROP" }, { "family", "ipv4" }, { "dest_ip", gwip[v] } })
      T("dhcp", z, "dhcp", { { "instance", (sys:get("dhcp", "guest") == "dnsmasq") and "guest" or "main" },
        { "interface", z }, { "start", "100" }, { "limit", "150" }, { "leasetime", "1h" }, { "force", "1" } })
    end
  end
end

-- the gateway subnets must not overlap anything else (a guest /25 inside the LAN's /24 would cut the router off)
local function ip2n(ip)
  local a, b, c, d = tostring(ip):match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  if not a then return nil end
  return ((tonumber(a) * 256 + tonumber(b)) * 256 + tonumber(c)) * 256 + tonumber(d)
end
local function prefix(mask)
  local n, p = ip2n(mask), 0
  if not n then return nil end
  for i = 31, 0, -1 do if n >= 2 ^ i then n = n - 2 ^ i; p = p + 1 else break end end
  return p
end
local third = {}
for v, ip in pairs(gwip) do
  local net = math.floor(ip2n(ip) / 256)
  if third[net] then refuse(("ts_%s and ts_%s get the same subnet %s/24 (VID mod 256)"):format(third[net], v, ip)) end
  third[net] = v
  for _, s in ipairs(ordered(sys, "network")) do
    if s[".type"] == "interface" and s[".name"]:sub(1, 3) ~= "ts_" and s.ipaddr then
      local a, p = ip2n(s.ipaddr), prefix(s.netmask or "255.255.255.0") or 24
      if a then
        local q = math.min(p, 24)
        local blk = 2 ^ (32 - q)
        if math.floor(a / blk) == math.floor(net * 256 / blk) then
          refuse(("ts_%s %s/24 overlaps network.%s %s/%d (set ts_gw_net)"):format(v, ip, s[".name"], s.ipaddr, p))
        end
      end
    end
  end
end

-- ---------------------------------------------------------------- owned sections: target vs running
local function owned(pkg, s)
  if s[".name"]:match("^ts_") then return true end
  return pkg == "network" and s[".name"] == "bcmsw_ext" and not pre:get("network", "bcmsw_ext")
end
for _, pkg in ipairs({ "network", "firewall", "dhcp" }) do
  for _, s in ipairs(ordered(sys, pkg)) do
    if owned(pkg, s) and not target[pkg][s[".name"]] then
      if pkg == "network" and s[".name"] == "bcmsw_ext" then
        -- never delete it: bcmswconfig only sends "switch vlan disable" for a section that is still there
        want_opt("network", "bcmsw_ext", "enable_vlan", "0")
      else
        want_sec(pkg, s[".name"], nil)
      end
    end
  end
  -- targets in a stable order: switch, switch_vlans, interfaces (network); zone, forwarding, rules (firewall)
  local names = {}
  for name in pairs(target[pkg]) do names[#names + 1] = name end
  table.sort(names, function(a, b)
    local ra = (a == "bcmsw_ext" and 0) or (a:match("^ts_sw_") and 1) or 2
    local rb = (b == "bcmsw_ext" and 0) or (b:match("^ts_sw_") and 1) or 2
    if ra ~= rb then return ra < rb end
    return a < b
  end)
  for _, name in ipairs(names) do want_sec(pkg, name, target[pkg][name][1], target[pkg][name][2]) end
end

-- a pre-TS bcmsw_ext with VLAN mode off (the GUI turned VLANs off earlier): only enable_vlan is TS's
if pre:get("network", "bcmsw_ext") and sys:get("network", "bcmsw_ext") then
  want_foreign("network", "bcmsw_ext", "enable_vlan", (active and wired) and "1" or pre:get("network", "bcmsw_ext", "enable_vlan"),
    active and wired)
end

-- ---------------------------------------------------------------- touched stock options
-- the LAN bridge: ethN -> ethN.P (fix_ifnames); back to the pre-TS value when TS ends
if have_pre and sys:get("network", "lan") then
  local base = pre:get("network", "lan", "ifname")
  if base then
    local t = {}
    for _, w in ipairs(words(base)) do t[#t + 1] = (active and wired and w:match("^eth[0-3]$")) and (w .. "." .. P) or w end
    want_foreign("network", "lan", "ifname", table.concat(t, " "), active and wired)
  end
end

-- BSSes: wireless.<if>.network -> ts_V; the BSS leaves other interfaces' ifname lists (bridge-grouping-modal.lp
-- setOtherBridges); everything else back to its pre-TS value
local mapped = {}
if active then
  for _, ifn in ipairs(want.aporder) do
    local a = want.aps[ifn]
    if a.vid ~= P and want.vidset[a.vid] then
      if sys:get("wireless", ifn) ~= "wifi-iface" then refuse("wireless." .. ifn .. " is not a wifi-iface") end
      if pre:get("wireless", ifn) ~= "wifi-iface" then refuse("wireless." .. ifn .. " is not in the pre-TS snapshot") end
      mapped[ifn] = a.vid
    elseif a.vid ~= P then
      note(ifn .. ": VID " .. a.vid .. " is not created; the BSS stays where it is")
    end
  end
end
if have_pre then
  for _, s in ipairs(ordered(sys, "wireless")) do
    local ifn = s[".name"]
    if s[".type"] == "wifi-iface" then
      if mapped[ifn] then
        want_foreign("wireless", ifn, "network", "ts_" .. mapped[ifn], true)
      elseif pre:get("wireless", ifn) == "wifi-iface" then
        want_foreign("wireless", ifn, "network", pre:get("wireless", ifn, "network"), (s.network or ""):match("^ts_") ~= nil)
      end
    end
  end
  for _, s in ipairs(ordered(pre, "network")) do
    local name = s[".name"]
    if s[".type"] == "interface" and name ~= "lan" and not name:match("^ts_") and s.ifname and sys:get("network", name) then
      local keep, drop = {}, false
      for _, w in ipairs(words(s.ifname)) do
        if mapped[w] or (released_ssid[w] and sys:get("wireless", w, "network") ~= name) then drop = true
        else keep[#keep + 1] = w end
      end
      want_foreign("network", name, "ifname", drop and table.concat(keep, " ") or s.ifname, drop)
    end
  end
end

-- the gateway's DHCP pools need their interface on the dnsmasq instance's list (nonwildcard)
if have_pre then
  local inst = (sys:get("dhcp", "guest") == "dnsmasq") and "guest" or "main"
  for _, d in ipairs({ "main", "guest" }) do
    if pre:get("dhcp", d) == "dnsmasq" and sys:get("dhcp", d) == "dnsmasq" then
      local base, add = pre:get("dhcp", d, "interface"), {}
      if d == inst then for _, v in ipairs(secondary) do if gwip[v] then add[#add + 1] = "ts_" .. v end end end
      if #add == 0 then
        want_foreign("dhcp", d, "interface", base, false)
      else
        local list = words(base)
        for _, x in ipairs(add) do list[#list + 1] = x end
        want_foreign("dhcp", d, "interface", list, true)
      end
    end
  end
end

-- ---------------------------------------------------------------- output
do
  local ff = assert(io.open((batch_out:gsub("/[^/]*$", "")) .. "/foreign", "w"))
  local ks = {}
  for k in pairs(held_out) do ks[#ks + 1] = k end
  table.sort(ks)
  for _, k in ipairs(ks) do ff:write(k, "\t", held_out[k], "\n") end
  ff:close()
end
local bf = assert(io.open(batch_out, "w"))
for _, l in ipairs(changes) do bf:write(l, "\n") end
bf:close()
local plist = {}
for _, p in ipairs({ "network", "firewall", "dhcp", "wireless" }) do if pkgs[p] then plist[#plist + 1] = p end end
if #plist > 0 and not pkgs.network then table.insert(plist, 1, "network") end
-- the reload lines mirror Transformer's commitapply rules for these packages (MR21.1 uci_network.ca,
-- uci_wireless.ca, uci_firewall.ca) within apply-rollback's reload grammar; network first, so the bridges exist
-- before hostapd and the firewall look for them
local rf = assert(io.open(reload_out, "w"))
if #plist > 0 then
  rf:write("/etc/init.d/network reload\n", "sleep 3\n")
  if pkgs.wireless then rf:write("/etc/init.d/hostapd reload\n") end
  if pkgs.firewall or pkgs.network then rf:write("/etc/init.d/firewall reload\n") end
  if pkgs.dhcp or pkgs.network then rf:write("/etc/init.d/dnsmasq reload\n") end
end
rf:close()
print("role " .. role)
print("pkgs " .. table.concat(plist, " "))
print("changes " .. #changes)
for _, n in ipairs(notes) do print("note " .. n) end
os.exit(0)
