#!/usr/bin/env lua
--
-- upf_stub.lua — a UPF / PGW-U / SGW-U stub: the user plane side of PFCP
-- (TS 29.244 on N4, Sxb, Sxa) over the gtp/u eBPF datapath. It stands in
-- for the open5gs UPF so an SMF / PGW-C under test drives a datapath that
-- is entirely under the test's control.
--
-- Usage:
--   LUA_CPATH=<build>/bindings/lua/?.so \
--     lua upf_stub.lua [--n3 IFACE] [--n6 IFACE] [--n3-addr A] [--node-id A]
--                      [--smf HOST] [--pfcp-addr A] [--max-sessions N]
--                      [--pin DIR] [-v|-q]
--
-- Every option has an environment twin (UPF_N3, UPF_N6, UPF_N3_ADDR,
-- UPF_NODE_ID, UPF_SMF, UPF_PFCP_ADDR, UPF_MAX_SESSIONS, UPF_PIN,
-- UPF_VERBOSE=1); the command line wins. Also UPF_STATS_MS (10000) and
-- UPF_DATAPATH: unset = use the eBPF datapath when the process may, else
-- warn and answer PFCP without forwarding; 1 = require it; 0 = never.
--
--   --n3       interface facing the RAN / SGW (GTP-U: N3, S1-U or S5/S8-U);
--              default eth0
--   --n6       interface facing the data network (N6 / SGi); default --n3
--   --n3-addr  address put in the F-TEIDs we allocate; default --n3's IPv4
--   --node-id  our PFCP Node ID; default --n3-addr
--   --smf      set the association up from this side (§6.2.6.2): send
--              Association Setup Requests to HOST every 2 s until it
--              answers, and again whenever it has been silent for 30 s (a
--              CP that restarted has lost us). Default: wait for the CP
--   --pin      pin the datapath maps here (forwarding state survives a
--              restart); default: not pinned
--
-- What it does, all on one net.Loop:
--
--   1. PFCP on :8805 (net.UdpSocket + the pfcp codec): Heartbeat,
--      Association Setup/Update/Release (CP- or UP-initiated), PFD
--      Management (accepted, no application detection), and Session
--      Establishment/Modification/Deletion. A request repeated with the
--      same bytes from the same peer is answered from a cache without
--      being applied again (§6.4); a Follow On bundle gets a bundle back.
--   2. The rules → datapath translation. Each PDR plus its FAR (+ QER)
--      becomes gtp.UserPlane entries:
--
--        PDR with a local F-TEID (uplink),  -> set_rx: decap on the TEID,
--          FAR FORW, no Outer Header           FIB-route the inner packet
--        PDR with a UE IP (downlink),       -> set_tx: encap on the UE
--          FAR FORW + Outer Header             address, or set_filter_tx
--          Creation GTP-U                      per SDF filter
--        ... FAR DROP or BUFF               -> the same key as a drop entry
--
--      Changes are diffed against what is installed, so a Session
--      Modification only touches the entries whose rules changed and a
--      changed entry is overwritten in place, never removed and re-added.
--      Where two PDRs of a session want the same key, the lower precedence
--      value wins. A datapath failure on establishment rolls the session
--      back (cause 73, rule creation/modification failure).
--   3. F-TEID CHOOSE (FTUP is advertised): TEIDs are (session slot + 1) *
--      16 + n, unique without a global table, and PDRs that share a CHOOSE
--      ID share the TEID. A CP that allocates TEIDs itself works too.
--   4. GTP-U Echo Requests on --n3-addr:2152 (the decap hands every
--      non-G-PDU to the stack), and the datapath's event ring (unknown
--      TEIDs, malformed G-PDUs) counted in the stats line.
--
-- Not implemented (answered, but with no effect on forwarding): usage
-- reporting (URRs are accepted and ignored, so no Usage Reports), QER rate
-- enforcement (only the QFI is used), buffering (BUFF drops), UE IP
-- allocation by the UP function (CHV4/CHV6 are refused), outer header
-- creation on uplink (N9/S5 relay), Ethernet PDU sessions, SDF filters
-- beyond "permit out <proto|ip> from <any|assigned|addr> [port] to
-- <any|assigned|addr> [port]" on an IPv4 UE (such a PDR stays off the
-- datapath, with a warning).
--
-- Running it: CAP_BPF + CAP_NET_ADMIN (+ CAP_PERFMON) for the datapath,
-- and IPv4 forwarding on — uplink is FIB-routed in the kernel as a router
-- would (docker: --sysctl net.ipv4.ip_forward=1). The N6 side must route
-- the UE pool to this host. Lua has no signal handling: on SIGTERM the
-- process just ends, and the TC programs go with the container's network
-- namespace; outside a container remove them with `tc qdisc del dev
-- <iface> clsact`.

local pfcp = require("pfcp") -- PFCP codec
local gtp  = require("gtp")  -- gtp.UserPlane: the eBPF GTP-U datapath
local net  = require("net")  -- event loop, UDP sockets, interface helpers

-- ---- configuration ------------------------------------------------------

local opt = {}
do
    local flags = { ["-v"] = "verbose", ["--verbose"] = "verbose",
                    ["-q"] = "quiet", ["--quiet"] = "quiet" }
    local valued = { ["--n3"] = true, ["--n6"] = true, ["--n3-addr"] = true,
                     ["--node-id"] = true, ["--smf"] = true,
                     ["--pfcp-addr"] = true, ["--max-sessions"] = true,
                     ["--pin"] = true }
    local i = 1
    while arg and arg[i] do
        local a = arg[i]
        if flags[a] then
            opt[flags[a]] = true
        elseif valued[a] and arg[i + 1] then
            opt[a:sub(3)] = arg[i + 1]
            i = i + 1
        else
            io.stderr:write("upf_stub: unknown or incomplete option " .. a .. "\n")
            os.exit(2)
        end
        i = i + 1
    end
end
local function cfg(name, env, default)
    local v = opt[name]
    if v == nil or v == "" then v = os.getenv(env) end
    if v == nil or v == "" then v = default end
    return v
end

local N3           = cfg("n3", "UPF_N3", "eth0")
local N6           = cfg("n6", "UPF_N6", N3)
local N3_ADDR      = cfg("n3-addr", "UPF_N3_ADDR", net.if_addr4(N3))
local NODE_ADDR    = cfg("node-id", "UPF_NODE_ID", N3_ADDR)
local SMF          = cfg("smf", "UPF_SMF", nil)
local PFCP_ADDR    = cfg("pfcp-addr", "UPF_PFCP_ADDR", "")
local MAX_SESSIONS = tonumber(cfg("max-sessions", "UPF_MAX_SESSIONS", "65536"))
local PIN          = cfg("pin", "UPF_PIN", "")
local VERBOSE      = opt.verbose or (os.getenv("UPF_VERBOSE") or "0") ~= "0"
local QUIET        = opt.quiet
local STATS_MS     = tonumber(os.getenv("UPF_STATS_MS") or "10000")
local DATAPATH     = os.getenv("UPF_DATAPATH") -- nil = when possible

-- Limits, as the C UPF has them.
local MAX_PDR, MAX_FAR, MAX_QER = 32, 32, 16 -- per session
local PDR_ENTRIES   = 4     -- datapath entries one PDR may expand to
local MAX_ASSOC     = 64
local RTX_SLOTS     = 4096  -- retransmission cache entries
local ASSOC_RETRY_MS = 2000 -- UP-initiated Association Setup retry
local SMF_QUIET_MS  = 30000 -- SMF silence that makes us associate again

-- Our SEIDs are generation * 2^24 + slot + 1: the slot finds the session
-- in O(1), the generation rejects a stale SEID whose slot was reused. Kept
-- under 2^53 so a Lua number holds it exactly.
local SLOT_SPAN = 2 ^ 24
local GEN_SPAN  = 2 ^ 29
if not MAX_SESSIONS or MAX_SESSIONS < 1 then MAX_SESSIONS = 65536 end
if MAX_SESSIONS > SLOT_SPAN - 1 then MAX_SESSIONS = SLOT_SPAN - 1 end

local NTP_UNIX_OFFSET = 2208988800
local RECOVERY_TS = os.time() + NTP_UNIX_OFFSET
local UP_FEATURES = string.char(pfcp.UPF_FTUP, 0) -- F-TEID allocation here

local P = pfcp -- constants, shorter at the call sites

-- ---- little helpers ---------------------------------------------------

local function log(fmt, ...) io.write(fmt:format(...) .. "\n"); io.flush() end
local function info(fmt, ...) if not QUIET then log(fmt, ...) end end
local function vlog(fmt, ...) if VERBOSE then log(fmt, ...) end end
local function why(e) return (tostring(e):gsub("^.-:%s*", "")) end
local now = net.now_ms

-- Lua 5.1 has no bit operators: is bit `b` (a power of two) set in x?
local function bit(x, b) return x % (b + b) >= b end

-- Set or clear the Follow On flag (0x04) in a message's first octet.
local function with_fo(r, on)
    local b = r:byte(1)
    if bit(b, 4) == on then return r end
    return string.char(on and b + 4 or b - 4) .. r:sub(2)
end

local st = {
    sessions = 0, associations = 0, established = 0, modified = 0,
    deleted = 0, rejected = 0, retransmits = 0, dp_errors = 0,
    ev_unknown = 0, ev_malformed = 0, ev_other = 0, echoes = 0,
}

-- ---- datapath ---------------------------------------------------------
--
-- An entry is a plain table: kind ("rx", "tx" or "tft"), key (what the
-- datapath indexes it by — two entries with one key are one map slot),
-- sig (key plus everything written there — equal sig, nothing to do) and
-- the fields to build the gtp struct from, built only when it is written
-- or removed.

local up -- gtp.UserPlane, nil when PFCP runs without a datapath

local function tunnel_obj(t)
    local o = gtp.Tunnel()
    o.local_teid  = t.local_teid
    o.remote_teid = t.remote_teid or 0
    o.ue_addr     = t.ue_addr
    o.prefix_len  = t.prefix_len or 0
    o.remote_addr = t.remote_addr or ""
    o.drop        = t.drop or false
    if t.qfi then o.qfi = t.qfi end
    return o
end

local function entry_obj(e)
    if e.obj then return e.obj end
    if e.kind == "rx" then
        local r = gtp.RxEntry()
        r.local_teid = e.teid
        r.family     = e.family
        r.fib        = true
        e.obj = r
    elseif e.kind == "tx" then
        e.obj = tunnel_obj(e.t)
    else
        local f = gtp.TrafficFilter()
        f.tunnel      = tunnel_obj(e.t)
        f.proto       = e.proto
        f.ue_port     = e.ue_port
        f.remote_port = e.remote_port
        f.ue_saddr    = e.saddr or ""
        e.obj = f
    end
    return e.obj
end

local function tsig(t)
    return table.concat({ t.local_teid, t.remote_teid or 0,
                          t.remote_addr or "", t.drop and 1 or 0,
                          t.qfi or -1 }, "|")
end

local function rx_entry(teid, family)
    local key = "rx|" .. teid
    return { kind = "rx", key = key, sig = key .. "|" .. family,
             teid = teid, family = family }
end

local function tx_entry(t)
    local key = "tx|" .. t.ue_addr .. "/" .. (t.prefix_len or 0)
    return { kind = "tx", key = key, sig = key .. "|" .. tsig(t), t = t }
end

local function tft_entry(t, f)
    local key = table.concat({ "tft", t.ue_addr, f.proto, f.ue_port,
                               f.remote_port, f.saddr or "" }, "|")
    return { kind = "tft", key = key, sig = key .. "|" .. tsig(t), t = t,
             proto = f.proto, ue_port = f.ue_port,
             remote_port = f.remote_port, saddr = f.saddr }
end

-- One map write; true on success. Without a datapath every call succeeds.
local function dp_set(e)
    if not up then return true end
    local ok, err = pcall(function()
        local o = entry_obj(e)
        if e.kind == "rx" then up:set_rx(o)
        elseif e.kind == "tx" then up:set_tx(o)
        else up:set_filter_tx(o) end
    end)
    if not ok then vlog("upf: set %s: %s", e.key, why(err)) end
    return ok
end

-- One map delete. An entry that is already gone (its set failed, or
-- another session owned the key) is not a failure: nothing to undo.
local function dp_del(e)
    if not up then return true end
    local ok, err = pcall(function()
        local o = entry_obj(e)
        if e.kind == "rx" then up:del_rx(e.teid)
        elseif e.kind == "tx" then up:del_tx(o)
        else up:del_filter_tx(o) end
    end)
    if not ok then vlog("upf: delete %s: %s", e.key, why(err)) end
    return ok
end

-- ---- SDF flow descriptions ---------------------------------------------
--
-- The IPFilterRule subset the TFT map can hold:
--   permit out <proto|ip> from <any|assigned|addr[/32|/128]> [port]
--                         to   <any|assigned|addr[/32|/128]> [port]
-- A port range collapses only when both ends are equal; masks, lists and
-- options are refused (the PDR then stays off the datapath).

local function addr_parse(s)
    local a, plen = s:match("^([^/]+)/?(%d*)$")
    if not a then return nil end
    local o1, o2, o3, o4 = a:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if o1 then
        local o = { tonumber(o1), tonumber(o2), tonumber(o3), tonumber(o4) }
        for _, v in ipairs(o) do if v > 255 then return nil end end
        if plen ~= "" and plen ~= "32" then return nil end
        return 4, table.concat(o, ".") -- normalised: "010.0.0.1" -> "10.0.0.1"
    end
    if a:find(":", 1, true) and a:match("^[%x:%.]+$") then
        if plen ~= "" and plen ~= "128" then return nil end
        return 6, a:lower()
    end
    return nil
end

local function port_parse(s)
    local a, b = s:match("^(%d+)%-(%d+)$")
    if not a then a = s:match("^(%d+)$"); b = a end
    if not a then return nil end
    a, b = tonumber(a), tonumber(b)
    if a ~= b or a > 65535 then return nil end
    return a
end

-- One end: { any | assigned | family + addr, port (0 = any) }; advances i.
local function end_parse(tok, i)
    local a = tok[i]
    if not a then return nil end
    local e = { port = 0 }
    if a == "any" then e.any = true
    elseif a == "assigned" then e.assigned = true
    else
        e.family, e.addr = addr_parse(a)
        if not e.family then return nil end
    end
    i = i + 1
    if tok[i] and tok[i]:match("^%d") then
        e.port = port_parse(tok[i])
        if not e.port then return nil end
        i = i + 1
    end
    return e, i
end

local function flow_parse(fd)
    local tok = {}
    for w in fd:gmatch("%S+") do tok[#tok + 1] = w end
    if #tok < 7 or tok[1] ~= "permit" or tok[2] ~= "out" then return nil end
    local f = { proto = 0 }
    if tok[3] ~= "ip" then
        f.proto = port_parse(tok[3])
        if not f.proto or f.proto > 255 then return nil end
    end
    if tok[4] ~= "from" then return nil end
    local i
    f.from, i = end_parse(tok, 5)
    if not f.from or tok[i] ~= "to" then return nil end
    f.to, i = end_parse(tok, i + 1)
    if not f.to or i ~= #tok + 1 then return nil end -- options: unsupported
    return f
end

-- Map one flow onto a TFT key for the UE address ue (family fam): the UE
-- end is "assigned" or the UE's own address, or — when neither end says —
-- the "to" end, the downlink direction TS 29.244 §5.2.1A.2A writes them in.
local function flow_to_tft(f, fam, ue)
    local function is_ue(e) return e.assigned or (e.family == fam and e.addr == ue) end
    local uend, rend
    if is_ue(f.to) or (not is_ue(f.from) and f.to.any) then
        uend, rend = f.to, f.from
    elseif is_ue(f.from) then
        uend, rend = f.from, f.to
    else
        return nil
    end
    if not rend.any and not rend.assigned and rend.family ~= fam then return nil end
    if fam ~= 4 then return nil end -- a v6 UE is a /64: no exact key
    return { proto = f.proto, ue_port = uend.port, remote_port = rend.port,
             saddr = (not rend.any and not rend.assigned) and rend.addr or nil }
end

-- ---- sessions ---------------------------------------------------------

local slots = {}                 -- slot -> session
local freeq, fq_head, fq_count = {}, 1, MAX_SESSIONS
for i = 1, MAX_SESSIONS do freeq[i] = i - 1 end -- FIFO: a slot (and the
local gen = 0                                   -- TEIDs from it) is reused
                                                -- as late as possible

local function session_new()
    if fq_count == 0 then return nil end
    local slot = freeq[fq_head]
    fq_head = fq_head % MAX_SESSIONS + 1
    fq_count = fq_count - 1
    gen = gen % GEN_SPAN + 1
    local s = { seid = gen * SLOT_SPAN + slot + 1, slot = slot,
                pdrs = {}, fars = {}, qers = {}, nfar = 0, nqer = 0 }
    slots[slot] = s
    st.sessions = st.sessions + 1
    return s
end

local function session_free(s)
    freeq[(fq_head - 1 + fq_count) % MAX_SESSIONS + 1] = s.slot
    fq_count = fq_count + 1
    slots[s.slot] = nil
    st.sessions = st.sessions - 1
end

local function session_find(seid)
    local idx = seid % SLOT_SPAN
    if idx == 0 or idx > MAX_SESSIONS then return nil end
    local s = slots[idx - 1]
    return s and s.seid == seid and s or nil
end

local function pdr_find(s, id)
    for _, p in ipairs(s.pdrs) do
        if not p.removed and p.id == id then return p end
    end
end

-- TEIDs come from the session's slot: (slot + 1) * 16 + n, unique without
-- a global table and never 0. PDRs sharing a CHOOSE ID share the TEID.
local function teid_alloc(s, chid)
    if chid then
        for _, p in ipairs(s.pdrs) do
            if not p.removed and p.chid == chid and p.teid then return p.teid end
        end
    end
    for n = 0, 15 do
        local t, used = (s.slot + 1) * 16 + n, false
        for _, p in ipairs(s.pdrs) do
            if not p.removed and p.teid == t then used = true; break end
        end
        if not used then return t end
    end
    return nil
end

local function stats_teid(s)
    for _, p in ipairs(s.pdrs) do
        if not p.removed and p.teid then return p.teid end
    end
    return 0
end

-- ---- PDR + FAR (+ QER) -> datapath entries ------------------------------

local AA_FORW, AA_DROP, AA_BUFF = P.AA_FORW, P.AA_DROP, P.AA_BUFF
local OHC_GTPU4, OHC_GTPU6 = P.OHC_GTPU_UDP_IPV4, P.OHC_GTPU_UDP_IPV6

local function derive(s, p)
    local out = {}
    if p.removed or not p.far_id then return out end
    local f = s.fars[p.far_id]
    if not f then return out end

    -- Uplink: a local F-TEID, decapsulated and routed on.
    if p.teid then
        if not bit(f.aa, AA_FORW) or f.ohc then return out end
        local fam = 0
        if p.ue and not (p.ue.ipv4 ~= "" and p.ue.ipv6 ~= "") then
            fam = p.ue.ipv6 ~= "" and 6 or 4
        end
        out[1] = rx_entry(p.teid, fam)
        return out
    end

    -- Downlink: traffic towards the UE address, from the network side.
    if not p.ue or p.src_if == P.IF_ACCESS or p.src_if == P.IF_CP_FUNCTION then
        return out
    end
    local base = { local_teid = stats_teid(s) }
    local ohc = f.ohc
    if bit(f.aa, AA_FORW) and ohc and (bit(ohc.desc, OHC_GTPU4) or bit(ohc.desc, OHC_GTPU6)) then
        base.remote_teid = ohc.teid
        base.remote_addr = bit(ohc.desc, OHC_GTPU4) and ohc.ipv4 or ohc.ipv6
        for _, qid in ipairs(p.qer_ids) do
            local q = s.qers[qid]
            if q and q.qfi then base.qfi = q.qfi end
        end
    elseif bit(f.aa, AA_DROP) or bit(f.aa, AA_BUFF) then
        base.drop = true
    else
        return out -- e.g. FORW towards the CP function: not in the datapath
    end
    if p.sdf_bad then return out end

    local fams = {}
    if p.ue.ipv4 ~= "" then fams[#fams + 1] = { 4, p.ue.ipv4, 0 } end
    if p.ue.ipv6 ~= "" then
        fams[#fams + 1] = { 6, p.ue.ipv6, p.ue.plen ~= 0 and p.ue.plen or 64 }
    end
    for _, fa in ipairs(fams) do
        local t = { local_teid = base.local_teid, remote_teid = base.remote_teid,
                    remote_addr = base.remote_addr, qfi = base.qfi,
                    drop = base.drop, ue_addr = fa[2], prefix_len = fa[3] }
        local catch_all = #p.sdf == 0
        for _, fl in ipairs(p.sdf) do
            if fl.proto == 0 and (fl.from.any or fl.from.assigned) and
               (fl.to.any or fl.to.assigned) and fl.from.port == 0 and
               fl.to.port == 0 then
                catch_all = true -- "permit out ip from any to assigned"
            elseif fl.proto ~= 0 and #out < PDR_ENTRIES then
                local k = flow_to_tft(fl, fa[1], fa[2])
                if k then out[#out + 1] = tft_entry(t, k) end
            end
        end
        if catch_all and #out < PDR_ENTRIES then out[#out + 1] = tx_entry(t) end
    end
    return out
end

-- Bring the datapath in line with the session's rules: entries no PDR
-- wants any more go first, then new or changed ones are written over
-- (create-or-replace, so a changed rule never leaves a gap). Returns the
-- number of failed datapath calls.
local function sync(s)
    local pdrs, want, owner = s.pdrs, {}, {}
    for i, p in ipairs(pdrs) do want[i] = derive(s, p) end

    -- One key, two PDRs: the lower precedence value wins (ties: the first).
    for i = 1, #pdrs do
        for a, e in pairs(want[i]) do
            local o = owner[e.key]
            if not o then
                owner[e.key] = { i, a }
            elseif pdrs[i].precedence < pdrs[o[1]].precedence then
                want[o[1]][o[2]] = nil
                owner[e.key] = { i, a }
            else
                want[i][a] = nil
            end
        end
    end

    local have = {}
    for _, p in ipairs(pdrs) do
        for _, e in ipairs(p.inst) do have[e.sig] = true end
    end

    local fails = 0
    for _, p in ipairs(pdrs) do
        for _, e in ipairs(p.inst) do
            if not owner[e.key] and not dp_del(e) then fails = fails + 1 end
        end
    end
    for i = 1, #pdrs do
        for _, w in pairs(want[i]) do
            if not have[w.sig] and not dp_set(w) then fails = fails + 1 end
        end
    end

    local keep = {}
    for i, p in ipairs(pdrs) do
        local inst = {}
        for a = 1, PDR_ENTRIES do
            if want[i][a] then inst[#inst + 1] = want[i][a] end
        end
        p.inst = inst
        if not p.removed then keep[#keep + 1] = p end
    end
    s.pdrs = keep

    if fails > 0 then
        st.dp_errors = st.dp_errors + fails
        log("upf: session 0x%x: %d datapath update(s) failed", s.seid, fails)
    end
    return fails
end

local function session_delete(s)
    for _, p in ipairs(s.pdrs) do p.removed = true end
    sync(s)
    session_free(s)
end

-- ---- rule parsing (grouped IEs) ---------------------------------------
--
-- Each *_apply returns nothing on success, or (cause, offending IE type).

-- A typed accessor that cannot fail the caller: value, or nil.
local function try(ie, method)
    local ok, v = pcall(ie[method], ie)
    if ok then return v end
end

local function kids(g)
    local ok, list = pcall(g.group, g)
    if ok then return list end
end

-- PDI: replaces whatever the PDR matched before (§7.5.4.2).
local function pdi_apply(s, p, pdi)
    p.teid, p.chid, p.ue, p.sdf_bad, p.sdf = nil, nil, nil, false, {}
    local list = kids(pdi)
    if not list then return P.CAUSE_MANDATORY_IE_INCORRECT, P.IE_PDI end
    local has_src = false
    for i = 0, list:count() - 1 do
        local ie = list:at(i)
        local t = ie.type
        if t == P.IE_SOURCE_INTERFACE then
            p.src_if = try(ie, "iface")
            if not p.src_if then return P.CAUSE_MANDATORY_IE_INCORRECT, t end
            has_src = true
        elseif t == P.IE_FTEID then
            local f = try(ie, "fteid")
            if not f then return P.CAUSE_MANDATORY_IE_INCORRECT, t end
            if f.ch then
                if not f.v4 then return P.CAUSE_RULE_FAILURE, t end -- IPv4 N3 only
                p.teid = teid_alloc(s, f.chid and f.choose_id or nil)
                p.chid = f.chid and f.choose_id or nil
                p.created = true
                if not p.teid then return P.CAUSE_NO_RESOURCES, t end
            elseif f.teid ~= 0 then
                p.teid = f.teid
            end
        elseif t == P.IE_UE_IP_ADDRESS then
            local u = try(ie, "ue_ip")
            if not u then return P.CAUSE_MANDATORY_IE_INCORRECT, t end
            if u.chv4 or u.chv6 then return P.CAUSE_RULE_FAILURE, t end -- no pool here
            if u.ipv4 ~= "" or u.ipv6 ~= "" then
                p.ue = { ipv4 = u.ipv4, ipv6 = u.ipv6, plen = u.ipv6_prefix_len }
            end
        elseif t == P.IE_SDF_FILTER then
            local sdf = try(ie, "sdf")
            if not sdf then return P.CAUSE_MANDATORY_IE_INCORRECT, t end
            local fd = sdf.flow_description
            if fd ~= "" then -- SPI/ToS-only filters are ignored
                local fl = #p.sdf < PDR_ENTRIES and flow_parse(fd)
                if fl then
                    p.sdf[#p.sdf + 1] = fl
                else
                    log("upf: PDR %d: SDF filter \"%s\" not supported, its "
                        .. "traffic stays on the default rule", p.id, fd)
                    p.sdf_bad = true
                end
            end
        end -- Network Instance, QFI, Application ID, ...: ignored
    end
    if not has_src then
        return P.CAUSE_MANDATORY_IE_MISSING, P.IE_SOURCE_INTERFACE
    end
end

-- Create PDR (create) or Update PDR: the fields present replace.
local function pdr_apply(s, g, create)
    local list = kids(g)
    if not list then return P.CAUSE_MANDATORY_IE_INCORRECT, g.type end
    local id = list:has(P.IE_PDR_ID) and try(list:find(P.IE_PDR_ID), "u16")
    if not id then return P.CAUSE_MANDATORY_IE_MISSING, P.IE_PDR_ID end

    local p = pdr_find(s, id)
    if create then
        if p then return P.CAUSE_RULE_FAILURE, P.IE_PDR_ID end
        if #s.pdrs >= MAX_PDR then return P.CAUSE_NO_RESOURCES, P.IE_CREATE_PDR end
        p = { id = id, qer_ids = {}, sdf = {}, inst = {} }
        s.pdrs[#s.pdrs + 1] = p
        if not list:has(P.IE_PRECEDENCE) then
            return P.CAUSE_MANDATORY_IE_MISSING, P.IE_PRECEDENCE
        end
        if not list:has(P.IE_PDI) then
            return P.CAUSE_MANDATORY_IE_MISSING, P.IE_PDI
        end
    elseif not p then
        return P.CAUSE_RULE_FAILURE, P.IE_PDR_ID
    end

    local qers = false
    for i = 0, list:count() - 1 do
        local ie = list:at(i)
        local t = ie.type
        if t == P.IE_PRECEDENCE then
            p.precedence = try(ie, "u32") or p.precedence or 0
        elseif t == P.IE_PDI then
            local c, o = pdi_apply(s, p, ie)
            if c then return c, o end
        elseif t == P.IE_FAR_ID then
            p.far_id = try(ie, "u32")
        elseif t == P.IE_QER_ID then
            if not qers then p.qer_ids = {} end -- an update lists the full set
            qers = true
            local q = try(ie, "u32")
            if q and #p.qer_ids < 4 then p.qer_ids[#p.qer_ids + 1] = q end
        end -- Outer Header Removal is implied by the F-TEID
    end
end

local function fwd_apply(f, g)
    local list = kids(g)
    if not list then return P.CAUSE_MANDATORY_IE_INCORRECT, g.type end
    for i = 0, list:count() - 1 do
        local ie = list:at(i)
        if ie.type == P.IE_DESTINATION_INTERFACE then
            f.dst_if = try(ie, "iface")
            if not f.dst_if then return P.CAUSE_MANDATORY_IE_INCORRECT, ie.type end
        elseif ie.type == P.IE_OUTER_HEADER_CREATION then
            local o = try(ie, "ohc")
            if not o then return P.CAUSE_MANDATORY_IE_INCORRECT, ie.type end
            f.ohc = { desc = o.desc, teid = o.teid, ipv4 = o.ipv4, ipv6 = o.ipv6 }
        end
    end
end

local function far_apply(s, g, create)
    local list = kids(g)
    if not list then return P.CAUSE_MANDATORY_IE_INCORRECT, g.type end
    local id = list:has(P.IE_FAR_ID) and try(list:find(P.IE_FAR_ID), "u32")
    if not id then return P.CAUSE_MANDATORY_IE_MISSING, P.IE_FAR_ID end
    local f = s.fars[id]
    if create then
        if f then return P.CAUSE_RULE_FAILURE, P.IE_FAR_ID end
        if s.nfar >= MAX_FAR then return P.CAUSE_NO_RESOURCES, P.IE_CREATE_FAR end
        if not list:has(P.IE_APPLY_ACTION) then
            return P.CAUSE_MANDATORY_IE_MISSING, P.IE_APPLY_ACTION
        end
        f = { id = id, aa = 0, dst_if = 0 }
        s.fars[id] = f
        s.nfar = s.nfar + 1
    elseif not f then
        return P.CAUSE_RULE_FAILURE, P.IE_FAR_ID
    end

    for i = 0, list:count() - 1 do
        local ie = list:at(i)
        local t = ie.type
        if t == P.IE_APPLY_ACTION then
            f.aa = try(ie, "apply_action")
            if not f.aa then f.aa = 0; return P.CAUSE_MANDATORY_IE_INCORRECT, t end
        elseif t == P.IE_FORWARDING_PARAMETERS then
            f.ohc = nil -- the whole set is replaced
            local c, o = fwd_apply(f, ie)
            if c then return c, o end
        elseif t == P.IE_UPDATE_FORWARDING_PARAMETERS then -- what is present
            local c, o = fwd_apply(f, ie)
            if c then return c, o end
        end
    end
end

local function qer_apply(s, g, create)
    local list = kids(g)
    if not list then return P.CAUSE_MANDATORY_IE_INCORRECT, g.type end
    local id = list:has(P.IE_QER_ID) and try(list:find(P.IE_QER_ID), "u32")
    if not id then return P.CAUSE_MANDATORY_IE_MISSING, P.IE_QER_ID end
    local q = s.qers[id]
    if create and not q then
        if s.nqer >= MAX_QER then return P.CAUSE_NO_RESOURCES, P.IE_CREATE_QER end
        q = { id = id }
        s.qers[id] = q
        s.nqer = s.nqer + 1
    elseif not q then
        return P.CAUSE_RULE_FAILURE, P.IE_QER_ID
    end
    if list:has(P.IE_QFI) then
        local v = try(list:find(P.IE_QFI), "u8")
        if v then q.qfi = v % 64 end
    end -- gate status / MBR / GBR: no enforcement
end

-- Apply every IE of `ietype` in m with fn; stop at the first failure.
local function apply_all(m, ietype, fn, s, create)
    for i = 0, m:count() - 1 do
        local ie = m:at(i)
        if ie.type == ietype then
            local c, o = fn(s, ie, create)
            if c then return c, o end
        end
    end
end

-- The id inside each Remove PDR/FAR/QER of m.
local function removed_ids(m, ietype, idtype, method)
    local ids = {}
    for i = 0, m:count() - 1 do
        local ie = m:at(i)
        if ie.type == ietype then
            local list = kids(ie)
            local v = list and list:has(idtype) and try(list:find(idtype), method)
            if v then ids[#ids + 1] = v end
        end
    end
    return ids
end

-- ---- associations -------------------------------------------------------

local assoc, nassoc = {}, 0 -- node key -> { rts }

-- A Node ID's identity: its value with the spare bits of the type octet
-- cleared, so the same node always maps to the same key.
local function node_key(ie)
    local d = ie.data
    if #d == 0 then return nil end
    return string.char(d:byte(1) % 16) .. d:sub(2)
end

local function delete_node_sessions(k)
    for _, s in pairs(slots) do
        if s.cp_node == k then session_delete(s) end
    end
end

-- Record an association with node k (Recovery Time Stamp rts). A node we
-- already know whose sessions are gone on its side (`restarted`) has ours
-- dropped too. Returns the cause.
local function assoc_add(k, rts, restarted)
    local a = assoc[k]
    if a then
        if restarted then delete_node_sessions(k) end
    elseif nassoc < MAX_ASSOC then
        a = {}
        assoc[k] = a
        nassoc = nassoc + 1
        st.associations = nassoc
    else
        return P.CAUSE_NO_RESOURCES
    end
    a.rts = rts
    info("upf: PFCP association set up (%d total)", nassoc)
    return P.CAUSE_ACCEPTED
end

-- ---- responses --------------------------------------------------------

local B = pfcp.Builder() -- reused: done() resets it

local function counted(cause)
    if cause ~= P.CAUSE_ACCEPTED then st.rejected = st.rejected + 1 end
    return cause
end

local function put_offending(ie)
    if ie then B:put_u16(P.IE_OFFENDING_IE, ie) end
end

-- Created PDR for every PDR that got its F-TEID from us this message.
local function put_created_pdrs(s)
    for _, p in ipairs(s.pdrs) do
        if p.created then
            p.created = false
            B:begin_group(P.IE_CREATED_PDR)
                :put_u16(P.IE_PDR_ID, p.id)
                :put_fteid(p.teid, N3_ADDR)
             :end_group()
        end
    end
end

-- ---- message handlers: each returns the response bytes, or nil ----------

local handlers = {}

handlers[P.MT_HEARTBEAT_REQUEST] = function(m)
    return B:node(P.MT_HEARTBEAT_RESPONSE):sequence(m.sequence)
        :put_u32(P.IE_RECOVERY_TIME_STAMP, RECOVERY_TS):done()
end

handlers[P.MT_ASSOCIATION_SETUP_REQUEST] = function(m)
    local cause = P.CAUSE_MANDATORY_IE_MISSING
    local k = m:has(P.IE_NODE_ID) and node_key(m:find(P.IE_NODE_ID))
    if k and m:has(P.IE_RECOVERY_TIME_STAMP) then
        local rts = try(m:find(P.IE_RECOVERY_TIME_STAMP), "u32") or 0
        -- A fresh setup from a node we know: its sessions are gone on its
        -- side (a restart, or it lost us) — drop ours too.
        cause = assoc_add(k, rts, true)
    end
    return B:node(P.MT_ASSOCIATION_SETUP_RESPONSE):sequence(m.sequence)
        :put_node_id(NODE_ADDR)
        :put_cause(counted(cause))
        :put_u32(P.IE_RECOVERY_TIME_STAMP, RECOVERY_TS)
        :put_raw(P.IE_UP_FUNCTION_FEATURES, UP_FEATURES)
        :done()
end

-- The CP's answer to our own Association Setup Request. Repeating the
-- request is harmless: the node's sessions are only dropped when its
-- Recovery Time Stamp says it restarted.
handlers[P.MT_ASSOCIATION_SETUP_RESPONSE] = function(m)
    local k = m:has(P.IE_NODE_ID) and node_key(m:find(P.IE_NODE_ID))
    local cause = m:has(P.IE_CAUSE) and try(m:find(P.IE_CAUSE), "cause")
    if not k or not cause then return nil end
    if cause ~= P.CAUSE_ACCEPTED then
        log("upf: PFCP association refused by the CP (cause %d)", cause)
        return nil
    end
    local rts = m:has(P.IE_RECOVERY_TIME_STAMP) and
                try(m:find(P.IE_RECOVERY_TIME_STAMP), "u32") or 0
    local a = assoc[k]
    assoc_add(k, rts, a ~= nil and a.rts ~= rts)
    return nil
end

handlers[P.MT_ASSOCIATION_UPDATE_REQUEST] = function(m)
    local k = m:has(P.IE_NODE_ID) and node_key(m:find(P.IE_NODE_ID))
    local cause = (k and assoc[k]) and P.CAUSE_ACCEPTED or P.CAUSE_NO_ASSOCIATION
    return B:node(P.MT_ASSOCIATION_UPDATE_RESPONSE):sequence(m.sequence)
        :put_node_id(NODE_ADDR):put_cause(counted(cause)):done()
end

handlers[P.MT_ASSOCIATION_RELEASE_REQUEST] = function(m)
    local k = m:has(P.IE_NODE_ID) and node_key(m:find(P.IE_NODE_ID))
    local cause = P.CAUSE_NO_ASSOCIATION
    if k and assoc[k] then
        delete_node_sessions(k)
        assoc[k] = nil
        nassoc = nassoc - 1
        st.associations = nassoc
        cause = P.CAUSE_ACCEPTED
        info("upf: PFCP association released (%d left)", nassoc)
    end
    return B:node(P.MT_ASSOCIATION_RELEASE_RESPONSE):sequence(m.sequence)
        :put_node_id(NODE_ADDR):put_cause(counted(cause)):done()
end

handlers[P.MT_PFD_MANAGEMENT_REQUEST] = function(m)
    -- PFDs: accepted, no application detection.
    return B:node(P.MT_PFD_MANAGEMENT_RESPONSE):sequence(m.sequence)
        :put_cause(P.CAUSE_ACCEPTED):done()
end

local function establish_rsp(m, cause, cp_seid, s, offending)
    B:session(P.MT_SESSION_ESTABLISHMENT_RESPONSE, cp_seid)
        :sequence(m.sequence)
        :put_node_id(NODE_ADDR)
        :put_cause(counted(cause))
    put_offending(offending)
    if s then
        B:put_fseid(s.seid, NODE_ADDR)
        put_created_pdrs(s)
    end
    return B:done()
end

handlers[P.MT_SESSION_ESTABLISHMENT_REQUEST] = function(m)
    local cp = m:has(P.IE_FSEID) and try(m:find(P.IE_FSEID), "fseid")
    local k = m:has(P.IE_NODE_ID) and node_key(m:find(P.IE_NODE_ID))
    if not cp or not k or not m:has(P.IE_CREATE_PDR) or not m:has(P.IE_CREATE_FAR) then
        return establish_rsp(m, P.CAUSE_MANDATORY_IE_MISSING, 0)
    end
    if not assoc[k] then
        return establish_rsp(m, P.CAUSE_NO_ASSOCIATION, cp.seid)
    end
    local s = session_new()
    if not s then return establish_rsp(m, P.CAUSE_NO_RESOURCES, cp.seid) end
    s.cp_seid, s.cp_node = cp.seid, k

    local c, o = apply_all(m, P.IE_CREATE_FAR, far_apply, s, true)
    if not c then c, o = apply_all(m, P.IE_CREATE_QER, qer_apply, s, true) end
    if not c then c, o = apply_all(m, P.IE_CREATE_PDR, pdr_apply, s, true) end
    if not c and sync(s) > 0 then c = P.CAUSE_RULE_FAILURE end
    if c then
        session_delete(s)
        return establish_rsp(m, c, cp.seid, nil, o)
    end
    st.established = st.established + 1
    vlog("upf: session 0x%x up (cp 0x%x, %d PDR, %d FAR)", s.seid, s.cp_seid,
         #s.pdrs, s.nfar)
    return establish_rsp(m, P.CAUSE_ACCEPTED, cp.seid, s)
end

handlers[P.MT_SESSION_MODIFICATION_REQUEST] = function(m)
    local s = session_find(m.seid)
    local c, o
    if not s then
        c = P.CAUSE_SESSION_NOT_FOUND
    else
        local cp = m:has(P.IE_FSEID) and try(m:find(P.IE_FSEID), "fseid")
        if cp then s.cp_seid = cp.seid end

        -- Removals, then creations, then updates; one sync at the end.
        for _, id in ipairs(removed_ids(m, P.IE_REMOVE_PDR, P.IE_PDR_ID, "u16")) do
            local p = pdr_find(s, id)
            if p then p.removed = true end
        end
        for _, id in ipairs(removed_ids(m, P.IE_REMOVE_FAR, P.IE_FAR_ID, "u32")) do
            if s.fars[id] then s.fars[id] = nil; s.nfar = s.nfar - 1 end
        end
        for _, id in ipairs(removed_ids(m, P.IE_REMOVE_QER, P.IE_QER_ID, "u32")) do
            if s.qers[id] then s.qers[id] = nil; s.nqer = s.nqer - 1 end
        end
        c, o = apply_all(m, P.IE_CREATE_FAR, far_apply, s, true)
        if not c then c, o = apply_all(m, P.IE_CREATE_QER, qer_apply, s, true) end
        if not c then c, o = apply_all(m, P.IE_CREATE_PDR, pdr_apply, s, true) end
        if not c then c, o = apply_all(m, P.IE_UPDATE_FAR, far_apply, s, false) end
        if not c then c, o = apply_all(m, P.IE_UPDATE_QER, qer_apply, s, false) end
        if not c then c, o = apply_all(m, P.IE_UPDATE_PDR, pdr_apply, s, false) end
        -- Whatever was applied goes to the datapath, even after a failed
        -- rule: the CP is told the cause and the offending IE.
        if sync(s) > 0 and not c then c = P.CAUSE_RULE_FAILURE end
        if not c then st.modified = st.modified + 1 end
    end
    B:session(P.MT_SESSION_MODIFICATION_RESPONSE, s and s.cp_seid or 0)
        :sequence(m.sequence)
        :put_cause(counted(c or P.CAUSE_ACCEPTED))
    put_offending(o)
    if s then put_created_pdrs(s) end
    return B:done()
end

handlers[P.MT_SESSION_DELETION_REQUEST] = function(m)
    local s = session_find(m.seid)
    if s then
        session_delete(s)
        st.deleted = st.deleted + 1
    end
    return B:session(P.MT_SESSION_DELETION_RESPONSE, s and s.cp_seid or 0)
        :sequence(m.sequence)
        :put_cause(counted(s and P.CAUSE_ACCEPTED or P.CAUSE_SESSION_NOT_FOUND))
        :done()
end

-- ---- datagrams: bundles + the retransmission cache (§6.4) -------------

-- Keyed on the peer and the whole request: a retransmission is the same
-- bytes, while a CP that restarted and reuses sequence numbers sends
-- different ones and is processed afresh.
local rtx, rtx_ring, rtx_pos = {}, {}, 0

local function rtx_put(key, r)
    rtx_pos = rtx_pos % RTX_SLOTS + 1
    local old = rtx_ring[rtx_pos]
    if old then rtx[old] = nil end
    rtx_ring[rtx_pos] = key
    rtx[key] = r
end

local function handle(data, host, port)
    local out, off = {}, 1
    while off <= #data do
        local chunk = off == 1 and data or data:sub(off)
        local ok, m = pcall(pfcp.parse, chunk)
        if not ok then
            vlog("upf: dropped datagram from %s:%d: %s", host, port, why(m))
            break
        end
        local h = handlers[m.type]
        local r
        if h and m:request() then
            local key = host .. "|" .. port .. "|" .. chunk:sub(1, m.size)
            r = rtx[key]
            if r then
                st.retransmits = st.retransmits + 1
            else
                local hok, res = pcall(h, m)
                if not hok then
                    log("upf: message %d from %s:%d: %s", m.type, host, port, why(res))
                else
                    r = res
                    if r then rtx_put(key, r) end
                end
            end
        elseif h then
            pcall(h, m) -- a response (Association Setup): nothing to send
        end
        if r then out[#out + 1] = with_fo(r, false) end
        off = off + m.size
        if not m.fo then break end
    end
    for i = 1, #out - 1 do out[i] = with_fo(out[i], true) end -- bundle (§6.5)
    return table.concat(out)
end

-- ---- startup ----------------------------------------------------------

if not N3_ADDR or N3_ADDR == "" then
    log("upf: no IPv4 N3 address (interface %s); set --n3-addr", N3)
    os.exit(1)
end

local n3_if, n6_if = net.if_index(N3), net.if_index(N6)

if DATAPATH ~= "0" then
    local err
    if n3_if == 0 or n6_if == 0 then
        err = "no such interface: " .. (n3_if == 0 and N3 or N6)
    elseif not gtp.UserPlane.supported() then
        err = "needs CAP_BPF + CAP_NET_ADMIN"
    else
        local ok, e = pcall(function()
            local c = gtp.UserPlaneConfig()
            c.pin_dir        = PIN
            c.uplink_ifindex = n3_if
            c.local_v4       = N3_ADDR
            local u = gtp.UserPlane(c)
            u:attach_anchor(n3_if, n6_if)
            up = u
        end)
        if not ok then err = why(e) end
    end
    if err then
        if DATAPATH == "1" then
            log("upf: datapath unavailable: %s", err)
            os.exit(1)
        end
        log("upf: WARNING datapath unavailable (%s): answering PFCP only, "
            .. "nothing is forwarded", err)
    end
end

if up then
    local f = io.open("/proc/sys/net/ipv4/ip_forward", "r")
    if f and f:read("*n") == 0 then
        log("upf: WARNING net.ipv4.ip_forward is 0: the in-kernel uplink "
            .. "route lookup will refuse to forward (docker: --sysctl "
            .. "net.ipv4.ip_forward=1)")
    end
    if f then f:close() end
end

local loop = net.Loop()

local sock = net.UdpSocket(PFCP_ADDR, pfcp.PORT)
local smf_addr, smf_heard, smf_rx, assoc_tx, assoc_seq = nil, false, 0, -ASSOC_RETRY_MS, 0

loop:add_fd(sock:fd(), net.NET_RD, function()
    while true do
        local dg = sock:recv(-1)
        if dg.timed_out then return end
        if smf_addr and dg.host == smf_addr then
            smf_heard, smf_rx = true, now()
        end
        local r = handle(dg.data, dg.host, dg.port)
        if #r > 0 then
            local ok, err = pcall(sock.sendto, sock, r, dg.host, dg.port)
            if not ok then vlog("upf: send to %s:%d: %s", dg.host, dg.port, why(err)) end
        end
    end
end)

-- GTP-U Echo (TS 29.281 §7.2.1): the decap hands every non-G-PDU to the
-- stack, so the Echo Requests a peer sends to the tunnel endpoint land
-- here. The response keeps the sequence number and carries Recovery (IE
-- 14, restart counter 0 — deprecated in R15+ but expected).
local echo = net.UdpSocket(N3_ADDR, 2152)
loop:add_fd(echo:fd(), net.NET_RD, function()
    while true do
        local dg = echo:recv(-1)
        if dg.timed_out then return end
        local b = dg.data
        if #b >= 8 and b:byte(1) >= 0x20 and b:byte(1) < 0x40 and b:byte(2) == 1 then
            local seq = (bit(b:byte(1), 2) and #b >= 12) and b:sub(9, 10) or "\0\0"
            local r = "\50\2\0\6\0\0\0\0" .. seq .. "\0\0\14\0"
            pcall(echo.sendto, echo, r, dg.host, dg.port)
            st.echoes = st.echoes + 1
        end
    end
end)

-- Datapath events: unknown TEIDs and malformed G-PDUs, for the stats line.
if up then
    local function on_event(kind, teid)
        if kind == 1 then
            st.ev_unknown = st.ev_unknown + 1
            vlog("upf: G-PDU for unknown TEID 0x%x", teid)
        elseif kind == 3 then
            st.ev_malformed = st.ev_malformed + 1
        else
            st.ev_other = st.ev_other + 1
        end
    end
    local efd = up:events_fd()
    if efd >= 0 then
        loop:add_fd(efd, net.NET_RD, function() up:poll_events(0, on_event) end)
    end
end

-- UP-initiated association: the SMF only learns about us when we ask.
local function associate()
    local t = now()
    local quiet = smf_heard and SMF_QUIET_MS or 0
    if t - smf_rx >= quiet and t - assoc_tx >= ASSOC_RETRY_MS then
        assoc_tx = t
        local ok, addr = pcall(function()
            if SMF:match("^%d+%.%d+%.%d+%.%d+$") then return SMF end
            return net.Resolver():resolve4(SMF)
        end)
        if not ok then
            log("upf: cannot resolve SMF %s: %s", SMF, why(addr))
        else
            smf_addr = addr
            assoc_seq = assoc_seq % 0xFFFFFF + 1
            local req = B:node(P.MT_ASSOCIATION_SETUP_REQUEST):sequence(assoc_seq)
                :put_node_id(NODE_ADDR)
                :put_u32(P.IE_RECOVERY_TIME_STAMP, RECOVERY_TS)
                :put_raw(P.IE_UP_FUNCTION_FEATURES, UP_FEATURES)
                :done()
            pcall(sock.sendto, sock, req, addr, pfcp.PORT)
            vlog("upf: Association Setup Request to %s (%s)", SMF, addr)
        end
    end
    loop:after(ASSOC_RETRY_MS, associate)
end
if SMF then associate() end

local function tick()
    info("upf: %d sessions, %d assoc | est %d mod %d del %d rej %d rtx %d | "
         .. "dp_err %d | unknown-teid %d malformed %d | echo %d",
         st.sessions, st.associations, st.established, st.modified,
         st.deleted, st.rejected, st.retransmits, st.dp_errors,
         st.ev_unknown, st.ev_malformed, st.echoes)
    loop:after(STATS_MS, tick)
end
loop:after(STATS_MS, tick)

info("upf: up — node %s, N3 %s (%s) N6 %s, PFCP %s:%d, %s", NODE_ADDR, N3,
     N3_ADDR, N6, PFCP_ADDR ~= "" and PFCP_ADDR or "*", pfcp.PORT,
     up and (PIN ~= "" and "pinned datapath" or "unpinned datapath")
        or "NO datapath")

local ok, err = pcall(function() loop:run() end)
if not ok then
    log("upf: loop stopped: %s", why(err))
    os.exit(1)
end
