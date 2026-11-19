#!/usr/bin/env lua
--
-- pcrf_stub.lua — a PCRF emulator on Gx (3GPP TS 29.212) and Rx (TS 29.214),
-- the policy node a PGW-C/SMF and a P-CSCF both talk Diameter to. It listens
-- where the real PCRF does; the PCEF (open5gs smf, or pgw_stub.lua) and the
-- P-CSCF's cdp connect in, and this script answers them, so a load test is
-- not bounded by the PCRF.
--
-- Usage:
--   LUA_CPATH=<build>/bindings/lua/?.so \
--     [PCRF_PORT=3868] [PCRF_PROTO=tcp|sctp] [PCRF_REALM=mnc01.mcc001.3gppnetwork.org] \
--     [PCRF_GX_PUSH=1] [PCRF_VERBOSE=0] [PCRF_STATS_MS=5000] \
--     lua pcrf_stub.lua
--
-- What it speaks:
--   * the base peer protocol — CER/CEA (advertising Gx 16777238 and Rx
--     16777236, vendor 3GPP), DWR/DWA, DPR/DPA.
--   * Gx from the PCEF — CCR-I/U/T answered with success. The CCA-I grants
--     the default bearer QoS (QCI 5, ARP 1) and an APN-AMBR of 1 Gbit/s in
--     each direction, as the open5gs PCRF of this stack does; it installs no
--     rule at attach. A Gx session is remembered by its Framed-IP-Address
--     (or Framed-IPv6-Prefix), the key an Rx session binds to.
--   * Rx from the AF (P-CSCF) — AAR answered at once with success, STR with
--     success. An AAR naming no Gx session gets Experimental-Result 5065
--     (IP-CAN_SESSION_NOT_AVAILABLE).
--   * Gx towards the PCEF — with PCRF_GX_PUSH=1 (the default) every
--     Media-Component-Description of an AAR becomes a Charging-Rule-Install
--     in a RAR: QCI 1, ARP 1, MBR = GBR = the requested bandwidth, and its
--     "permit out" Flow-Description once per direction, the way open5gs
--     translates it. The STR's session turns into a Charging-Rule-Remove. A
--     later AAR for the same session replaces the rule set. With
--     PCRF_GX_PUSH=0 the AAR is authorised and nothing is pushed, so the
--     PCEF does no per-call work: what is left under load is the IMS core.
--
-- What it does not do: subscription policy from a database, usage
-- monitoring, event triggers, Rx RAR/ASR towards the AF when the PCEF
-- reports a rule failure (a CCR-U with Charging-Rule-Report is counted and
-- logged only), PCRF-initiated session teardown.
--
-- One net.Loop drives a listening TCP (or SCTP) socket: each accepted peer
-- is framed by the Diameter header's Message Length, as in cx_hss.lua.

local net  = require("net")
local diam = require("diam")

-- ---- configuration ----------------------------------------------------

local BIND     = os.getenv("PCRF_BIND")  or "0.0.0.0"
local PORT     = tonumber(os.getenv("PCRF_PORT") or "3868")
local PROTO    = (os.getenv("PCRF_PROTO") or "tcp"):lower()
local REALM    = os.getenv("PCRF_REALM") or "mnc01.mcc001.3gppnetwork.org"
local VERBOSE  = (os.getenv("PCRF_VERBOSE") or "0") ~= "0"
local GX_PUSH  = (os.getenv("PCRF_GX_PUSH") or "1") ~= "0"
local STATS_MS = tonumber(os.getenv("PCRF_STATS_MS") or "5000")

local ORIGIN_HOST  = os.getenv("PCRF_ORIGIN_HOST")  or ("pcrf.epc." .. REALM)
local ORIGIN_REALM = os.getenv("PCRF_ORIGIN_REALM") or ("epc." .. REALM)

-- Default bearer and APN-AMBR granted at CCR-I; the media rules' QCI/ARP.
local DEF_QCI  = tonumber(os.getenv("PCRF_DEF_QCI") or "5")
local DEF_ARP  = tonumber(os.getenv("PCRF_DEF_ARP") or "1")
local AMBR     = tonumber(os.getenv("PCRF_AMBR") or "1000000000")   -- bit/s
local MEDIA_QCI = tonumber(os.getenv("PCRF_MEDIA_QCI") or "1")
local MEDIA_ARP = tonumber(os.getenv("PCRF_MEDIA_ARP") or "1")

local HOST_IP = net.if_addr4(os.getenv("PCRF_IFACE") or "eth0")
if HOST_IP == "" then HOST_IP = "127.0.0.1" end

local PROTO_ID = (PROTO == "sctp") and net.PROTO_SCTP or net.PROTO_TCP

local V3GPP     = diam.VENDOR_3GPP
local APP_GX    = diam.APP_GX
local APP_RX    = diam.APP_RX
local RC_OK     = diam.RESULT_CODE_DIAMETER_SUCCESS
local RC_NOCOMP = diam.RESULT_CODE_DIAMETER_UNABLE_TO_COMPLY
local RC_UNKNOWN_SESSION = diam.RESULT_CODE_DIAMETER_UNKNOWN_SESSION_ID
local ER_IP_CAN_SESSION_NOT_AVAILABLE = 5065   -- TS 29.214 §5.5.3

local CCR_INITIAL, CCR_UPDATE, CCR_TERMINATION = 1, 2, 3
local FLOW_DOWNLINK, FLOW_UPLINK = 1, 2        -- TS 29.212 §5.3.65
local FLOW_STATUS_ENABLED, FLOW_STATUS_REMOVED = 2, 4

-- ---- helpers ----------------------------------------------------------

local function why(e) return (tostring(e):gsub("^.-:%s*", "")) end
local function log(fmt, ...) io.write(("%s\n"):format(fmt:format(...))); io.flush() end
local function vlog(fmt, ...) if VERBOSE then log("      " .. fmt, ...) end end

local function ostr(m, code, vendor)
    vendor = vendor or 0
    if m:has(code, vendor) then return m:str(code, vendor) end
    return nil
end
local function ou32(m, code, vendor)
    vendor = vendor or 0
    if m:has(code, vendor) then return m:u32(code, vendor) end
    return nil
end

-- Children of a grouped AVP (or of a message's top level) with this code.
local function each(list, code)
    local out = {}
    for i = 0, list:size() - 1 do
        local a = list[i]
        if a.code == code then out[#out + 1] = a end
    end
    return out
end
local function child_u32(a, code)
    for _, c in ipairs(each(a.children, code)) do return c:u32() end
    return nil
end

local function ip4_text(b)
    if not b or #b ~= 4 then return "?" end
    return ("%d.%d.%d.%d"):format(b:byte(1, 4))
end

-- The key that binds an Rx session to a Gx session: the UE's IPv4 address,
-- or the /64 of its IPv6 prefix (Framed-IPv6-Prefix is reserved byte,
-- prefix length, prefix; the AF may send a /128 where the PCEF sent a /64).
local function ue_key(m)
    local v4 = ostr(m, diam.AVP_FRAMED_IP_ADDRESS)
    if v4 and #v4 == 4 then return "4:" .. v4, ip4_text(v4) end
    local v6 = ostr(m, diam.AVP_FRAMED_IPV6_PREFIX)
    if v6 and #v6 >= 10 then
        local p = v6:sub(3, 10)
        return "6:" .. p, (p:gsub(".", function(c) return ("%02x"):format(c:byte()) end)) .. "::/64"
    end
    return nil, "none"
end

-- ---- state ------------------------------------------------------------

local gx_by_sid = {}   -- Gx Session-Id -> { sid, key, ip, imsi, peer, host, realm, rx = {} }
local gx_by_key = {}   -- ue_key -> the Gx session
local rx_by_sid = {}   -- Rx Session-Id -> { sid, gx = Gx sid, rules = { name = true } }
local rar_pending = {} -- hop-by-hop of an outstanding Gx RAR -> "install" | "remove"
local n_gx, n_rx = 0, 0

local now = net.now_ms
local stats = { by_cmd = {}, total = 0, win_total = 0, win0 = now(),
                rar_ok = 0, rar_fail = 0, rar_sent = 0, rule_fail = 0, no_ipcan = 0 }
local function count(name)
    stats.total = stats.total + 1
    stats.win_total = stats.win_total + 1
    stats.by_cmd[name] = (stats.by_cmd[name] or 0) + 1
end

local hbh_seq, e2e_seq = 0, (os.time() % 0x1000) * 0x10000
local function next_ids()
    hbh_seq = (hbh_seq + 1) % 0x7FFFFFFF
    e2e_seq = (e2e_seq + 1) % 0x7FFFFFFF
    return hbh_seq, e2e_seq
end

local loop = net.Loop()
local peers = {}   -- fd -> { conn, rxbuf, addr, origin_host, closing }

local function send(peer, wire, what)
    local ok, err = pcall(function() peer.conn:send(wire, 1000) end)
    if not ok then log("   !! send %s to %s failed: %s", what, peer.origin_host or peer.addr, why(err)) end
    return ok
end

-- ---- builders ---------------------------------------------------------

local function base_answer(m)
    return diam.Builder():answer(m.cmd, m.app):ids(m.hbh, m.e2e)
        :put_u32(diam.AVP_RESULT_CODE, RC_OK)
        :put_str(diam.AVP_ORIGIN_HOST, ORIGIN_HOST)
        :put_str(diam.AVP_ORIGIN_REALM, ORIGIN_REALM)
end

-- Session-Id first (RFC 6733 §8.8), then the application and our identity.
local function app_answer(m, app)
    local b = diam.Builder():answer(m.cmd, m.app):ids(m.hbh, m.e2e)
    if m.proxiable then b:proxiable() end
    b:put_str(diam.AVP_SESSION_ID, ostr(m, diam.AVP_SESSION_ID) or "")
     :put_u32(diam.AVP_AUTH_APPLICATION_ID, app)
     :put_str(diam.AVP_ORIGIN_HOST, ORIGIN_HOST)
     :put_str(diam.AVP_ORIGIN_REALM, ORIGIN_REALM)
    return b
end

local function arp(b, level)
    return b:begin_group(diam.AVP_ALLOCATION_RETENTION_PRIORITY)
        :put_u32(diam.AVP_PRIORITY_LEVEL, level)
        :put_u32(diam.AVP_PRE_EMPTION_CAPABILITY, 1)     -- DISABLED
        :put_u32(diam.AVP_PRE_EMPTION_VULNERABILITY, 1)  -- DISABLED
        :end_group()
end

-- One Charging-Rule-Definition (TS 29.212 §5.3.4).
local function put_rule(b, r)
    b:begin_group(diam.AVP_CHARGING_RULE_DEFINITION)
        :put_str(diam.AVP_CHARGING_RULE_NAME, r.name)
    for _, desc in ipairs(r.flows) do
        for _, dir in ipairs({ FLOW_DOWNLINK, FLOW_UPLINK }) do
            b:begin_group(diam.AVP_FLOW_INFORMATION)
                :put_u32(diam.AVP_FLOW_DIRECTION, dir)
                :put_str(diam.AVP_FLOW_DESCRIPTION, desc)
             :end_group()
        end
    end
    b:put_u32(diam.AVP_FLOW_STATUS, FLOW_STATUS_ENABLED)
     :begin_group(diam.AVP_QOS_INFORMATION)
        :put_u32(diam.AVP_QOS_CLASS_IDENTIFIER, MEDIA_QCI)
    arp(b, MEDIA_ARP)
        :put_u32(diam.AVP_MAX_REQUESTED_BANDWIDTH_UL, r.ul)
        :put_u32(diam.AVP_MAX_REQUESTED_BANDWIDTH_DL, r.dl)
        :put_u32(diam.AVP_GUARANTEED_BITRATE_UL, r.ul)
        :put_u32(diam.AVP_GUARANTEED_BITRATE_DL, r.dl)
     :end_group()
     :put_u32(diam.AVP_PRECEDENCE, 1)
     :end_group()
end

-- Gx RAR towards the PCEF holding the session: install and/or remove rules.
local function gx_rar(gx, install, remove)
    if (#install == 0 and #remove == 0) or not peers[gx.peer.conn:fd()] then return end
    local hbh, e2e = next_ids()
    local b = diam.Builder():request(diam.CMD_RE_AUTH, APP_GX):ids(hbh, e2e):proxiable()
    b:put_str(diam.AVP_SESSION_ID, gx.sid)
     :put_u32(diam.AVP_AUTH_APPLICATION_ID, APP_GX)
     :put_str(diam.AVP_ORIGIN_HOST, ORIGIN_HOST)
     :put_str(diam.AVP_ORIGIN_REALM, ORIGIN_REALM)
     :put_str(diam.AVP_DESTINATION_HOST, gx.host)
     :put_str(diam.AVP_DESTINATION_REALM, gx.realm)
     :put_u32(diam.AVP_RE_AUTH_REQUEST_TYPE, 0)          -- AUTHORIZE_ONLY
    if #remove > 0 then
        b:begin_group(diam.AVP_CHARGING_RULE_REMOVE)
        for _, name in ipairs(remove) do b:put_str(diam.AVP_CHARGING_RULE_NAME, name) end
        b:end_group()
    end
    if #install > 0 then
        b:begin_group(diam.AVP_CHARGING_RULE_INSTALL)
        for _, r in ipairs(install) do put_rule(b, r) end
        b:end_group()
    end
    rar_pending[hbh] = #install > 0 and "install" or "remove"
    stats.rar_sent = stats.rar_sent + 1
    send(gx.peer, b:done(), "RAR")
    vlog("-> RAR %s +%d -%d", gx.ip, #install, #remove)
end

-- ---- base protocol ----------------------------------------------------

local function on_cer(m, peer)
    peer.origin_host = ostr(m, diam.AVP_ORIGIN_HOST) or peer.origin_host
    log("   <- CER from %s (%s)", peer.origin_host or "?", peer.addr)
    local b = base_answer(m)
        :put_addr4(diam.AVP_HOST_IP_ADDRESS, HOST_IP)
        :put_u32(diam.AVP_VENDOR_ID, V3GPP)
        :put_str(diam.AVP_PRODUCT_NAME, "pro2call-pcrf-stub")
    for _, app in ipairs({ APP_GX, APP_RX }) do
        b:put_u32(diam.AVP_AUTH_APPLICATION_ID, app)
         :begin_group(diam.AVP_VENDOR_SPECIFIC_APPLICATION_ID)
            :put_u32(diam.AVP_VENDOR_ID, V3GPP)
            :put_u32(diam.AVP_AUTH_APPLICATION_ID, app)
         :end_group()
    end
    return b:put_u32(diam.AVP_SUPPORTED_VENDOR_ID, V3GPP)
            :put_u32(diam.AVP_FIRMWARE_REVISION, 1)
            :done()
end

local function on_dwr(m) return base_answer(m):done() end

local function on_dpr(m, peer)
    log("   <- DPR from %s -- closing", peer.origin_host or peer.addr)
    peer.closing = true
    return base_answer(m):done()
end

-- ---- Gx: CCR from the PCEF --------------------------------------------

local function gx_forget(gx)
    if gx_by_sid[gx.sid] then
        gx_by_sid[gx.sid] = nil
        if gx_by_key[gx.key] == gx then gx_by_key[gx.key] = nil end
        n_gx = n_gx - 1
    end
end

local function on_ccr(m, peer)
    local sid = ostr(m, diam.AVP_SESSION_ID) or ""
    local rt  = ou32(m, diam.AVP_CC_REQUEST_TYPE) or 0
    local rn  = ou32(m, diam.AVP_CC_REQUEST_NUMBER) or 0
    local b = app_answer(m, APP_GX)
        :put_u32(diam.AVP_CC_REQUEST_TYPE, rt)
        :put_u32(diam.AVP_CC_REQUEST_NUMBER, rn)

    if rt == CCR_INITIAL then
        local key, ip = ue_key(m)
        local imsi
        for _, s in ipairs(each(m.avps, diam.AVP_SUBSCRIPTION_ID)) do
            if child_u32(s, diam.AVP_SUBSCRIPTION_ID_TYPE) == diam.SUBSCRIPTION_ID_TYPE_END_USER_IMSI then
                for _, d in ipairs(each(s.children, diam.AVP_SUBSCRIPTION_ID_DATA)) do imsi = d:str() end
            end
        end
        local old = gx_by_sid[sid]
        if old then gx_forget(old) end
        local gx = { sid = sid, key = key, ip = ip, imsi = imsi or "?", peer = peer,
                     host = ostr(m, diam.AVP_ORIGIN_HOST) or peer.origin_host or "",
                     realm = ostr(m, diam.AVP_ORIGIN_REALM) or ORIGIN_REALM }
        gx_by_sid[sid] = gx
        if key then gx_by_key[key] = gx end
        n_gx = n_gx + 1
        vlog("<- CCR-I %s %s", gx.imsi, ip)
        b:begin_group(diam.AVP_QOS_INFORMATION)
            :put_u32(diam.AVP_APN_AGGREGATE_MAX_BITRATE_UL, AMBR)
            :put_u32(diam.AVP_APN_AGGREGATE_MAX_BITRATE_DL, AMBR)
         :end_group()
         :begin_group(diam.AVP_DEFAULT_EPS_BEARER_QOS)
            :put_u32(diam.AVP_QOS_CLASS_IDENTIFIER, DEF_QCI)
        arp(b, DEF_ARP):end_group()
    elseif rt == CCR_TERMINATION then
        local gx = gx_by_sid[sid]
        if gx then gx_forget(gx) end
        vlog("<- CCR-T %s", gx and gx.ip or sid)
    else
        -- CCR-U: a rule the PCEF could not enforce comes back in a
        -- Charging-Rule-Report with PCC-Rule-Status INACTIVE (1).
        for _, r in ipairs(each(m.avps, diam.AVP_CHARGING_RULE_REPORT)) do
            if child_u32(r, diam.AVP_PCC_RULE_STATUS) == 1 then
                stats.rule_fail = stats.rule_fail + 1
                log("   !! PCEF reports a rule INACTIVE on %s", sid)
            end
        end
        if rt == CCR_UPDATE and not gx_by_sid[sid] then
            return b:put_u32(diam.AVP_RESULT_CODE, RC_UNKNOWN_SESSION):done()
        end
    end
    return b:put_u32(diam.AVP_RESULT_CODE, RC_OK):done()
end

-- ---- Rx: AAR / STR from the AF ----------------------------------------

-- The rules an AAR asks for: one per Media-Component-Description, named
-- after the Rx session and the component, carrying the "permit out" flow
-- of each Media-Sub-Component.
local function rules_of(m, rx_id)
    local out = {}
    for _, mcd in ipairs(each(m.avps, diam.AVP_MEDIA_COMPONENT_DESCRIPTION)) do
        local mcn = child_u32(mcd, diam.AVP_MEDIA_COMPONENT_NUMBER) or 0
        local st  = child_u32(mcd, diam.AVP_FLOW_STATUS) or FLOW_STATUS_ENABLED
        local r = { name = ("rx%d-%d"):format(rx_id, mcn), flows = {},
                    ul = child_u32(mcd, diam.AVP_MAX_REQUESTED_BANDWIDTH_UL) or 64000,
                    dl = child_u32(mcd, diam.AVP_MAX_REQUESTED_BANDWIDTH_DL) or 64000 }
        for _, msc in ipairs(each(mcd.children, diam.AVP_MEDIA_SUB_COMPONENT)) do
            for _, fd in ipairs(each(msc.children, diam.AVP_FLOW_DESCRIPTION)) do
                local d = fd:str()
                if d:match("^permit out") then r.flows[#r.flows + 1] = d end
            end
        end
        if st ~= FLOW_STATUS_REMOVED and #r.flows > 0 then out[#out + 1] = r end
    end
    return out
end

local rx_seq = 0

local function on_aar(m)
    local sid = ostr(m, diam.AVP_SESSION_ID) or ""
    local key, ip = ue_key(m)
    local gx = key and gx_by_key[key]
    local b = app_answer(m, APP_RX)
        :put_u32(diam.AVP_AUTH_REQUEST_TYPE, 1)      -- AUTHENTICATE_ONLY, as open5gs answers
    if not gx then
        stats.no_ipcan = stats.no_ipcan + 1
        log("   !! AAR for %s: no IP-CAN session", ip)
        return b:begin_group(diam.AVP_EXPERIMENTAL_RESULT)
                    :put_u32(diam.AVP_VENDOR_ID, V3GPP)
                    :put_u32(diam.AVP_EXPERIMENTAL_RESULT_CODE, ER_IP_CAN_SESSION_NOT_AVAILABLE)
                :end_group():done()
    end
    local rx = rx_by_sid[sid]
    if not rx then
        rx_seq = rx_seq + 1
        rx = { sid = sid, id = rx_seq, gx = gx.sid, rules = {} }
        rx_by_sid[sid] = rx
        n_rx = n_rx + 1
    end
    vlog("<- AAR %s (%s)", ip, sid)
    local ans = b:put_u32(diam.AVP_IP_CAN_TYPE, diam.IP_CAN_TYPE_3GPP_EPS)
                 :put_u32(diam.AVP_RAT_TYPE, diam.RAT_TYPE_EUTRAN)
                 :put_u32(diam.AVP_RESULT_CODE, RC_OK):done()
    if GX_PUSH then
        -- answered first, pushed after, as the open5gs PCRF does: the AF is
        -- not held up by the PCEF
        local want = rules_of(m, rx.id)
        local keep, remove = {}, {}
        for _, r in ipairs(want) do keep[r.name] = true end
        for name in pairs(rx.rules) do
            if not keep[name] then remove[#remove + 1] = name end
        end
        rx.rules = keep
        rx.push = { gx = gx, install = want, remove = remove }
    end
    return ans
end

local function on_str(m)
    local sid = ostr(m, diam.AVP_SESSION_ID) or ""
    local rx = rx_by_sid[sid]
    local b = app_answer(m, APP_RX):put_u32(diam.AVP_AUTH_REQUEST_TYPE, 1)
    if not rx then
        vlog("<- STR for an unknown Rx session %s", sid)
        return b:put_u32(diam.AVP_RESULT_CODE, RC_OK):done()
    end
    rx_by_sid[sid] = nil
    n_rx = n_rx - 1
    local gx = gx_by_sid[rx.gx]
    if GX_PUSH and gx then
        local remove = {}
        for name in pairs(rx.rules) do remove[#remove + 1] = name end
        rx.push = { gx = gx, install = {}, remove = remove }
    end
    vlog("<- STR %s", sid)
    return b:put_u32(diam.AVP_RESULT_CODE, RC_OK):done(), rx
end

-- ---- answers to our own requests --------------------------------------

local function on_answer(m)
    local kind = rar_pending[m.hbh]
    if not kind then return end
    rar_pending[m.hbh] = nil
    local rc = ou32(m, diam.AVP_RESULT_CODE)
    if rc == RC_OK then
        stats.rar_ok = stats.rar_ok + 1
    else
        stats.rar_fail = stats.rar_fail + 1
        log("   !! RAA (%s) result %s on %s", kind, tostring(rc), ostr(m, diam.AVP_SESSION_ID) or "?")
    end
end

-- ---- dispatch ---------------------------------------------------------

local HANDLERS = {
    [diam.CMD_CAPABILITIES_EXCHANGE] = { name = "CER", fn = on_cer },
    [diam.CMD_DEVICE_WATCHDOG]       = { name = "DWR", fn = on_dwr },
    [diam.CMD_DISCONNECT_PEER]       = { name = "DPR", fn = on_dpr },
    [diam.CMD_CREDIT_CONTROL]        = { name = "CCR", fn = on_ccr },
    [diam.CMD_AA]                    = { name = "AAR", fn = on_aar },
    [diam.CMD_SESSION_TERMINATION]   = { name = "STR", fn = on_str },
}

local function drop(peer)
    local fd = peer.conn:fd()
    if peers[fd] then
        peers[fd] = nil
        pcall(function() loop:del_fd(fd) end)
        peer.conn:close()
        log("   -- peer %s disconnected", peer.origin_host or peer.addr)
    end
end

local function dispatch(peer, frame)
    local ok, m = pcall(diam.parse, frame)
    if not ok then
        log("   !! unparseable %d-byte message from %s: %s", #frame, peer.addr, why(m))
        return
    end
    if not m.request then return on_answer(m) end
    local h = HANDLERS[m.cmd]
    if not h then
        log("   ?? unhandled command %d (%s) from %s", m.cmd, m:name(), peer.addr)
        send(peer, app_answer(m, m.app):put_u32(diam.AVP_RESULT_CODE, RC_NOCOMP):done(), "error")
        return
    end
    count(h.name)
    local hok, ans, rx = pcall(h.fn, m, peer)
    if not hok then
        log("   !! %s handler error: %s", h.name, why(ans))
        return
    end
    if ans and not send(peer, ans, h.name .. " answer") then return drop(peer) end
    -- the AAR handler leaves its push on the Rx session; the STR handler
    -- hands back the session it just dropped
    rx = rx or (h.name == "AAR" and rx_by_sid[ostr(m, diam.AVP_SESSION_ID) or ""])
    if rx and rx.push then
        local p = rx.push
        rx.push = nil
        gx_rar(p.gx, p.install, p.remove)
    end
    if peer.closing then drop(peer) end
end

local function frame_stream(peer)
    while #peer.rxbuf >= 20 do
        local b = peer.rxbuf
        local mlen = b:byte(2) * 65536 + b:byte(3) * 256 + b:byte(4)
        if mlen < 20 then
            log("   !! bad Message Length %d from %s -- dropping", mlen, peer.addr)
            return drop(peer)
        end
        if #b < mlen then return end
        peer.rxbuf = b:sub(mlen + 1)
        dispatch(peer, b:sub(1, mlen))
        if not peers[peer.conn:fd()] then return end
    end
end

local function on_readable(peer)
    while true do
        local ok, d = pcall(function() return peer.conn:recv(-1) end)
        if not ok then log("   !! recv error from %s: %s", peer.addr, why(d)); return drop(peer) end
        if d.closed then return drop(peer) end
        if d.timed_out then break end
        peer.rxbuf = peer.rxbuf .. d.data
    end
    frame_stream(peer)
end

local function on_accept(lst)
    while true do
        local c = lst:accept(-1)
        if not c then break end
        local peer = { conn = c, rxbuf = "",
                       addr = ("%s:%d"):format(c:peer_host(), c:peer_port()) }
        peers[c:fd()] = peer
        loop:add_fd(c:fd(), net.NET_RD, function() on_readable(peer) end)
        log("   ++ connection from %s", peer.addr)
    end
end

-- ---- periodic throughput line -----------------------------------------

local function tick()
    local t = now()
    local win = (t - stats.win0) / 1000
    local rate = win > 0 and (stats.win_total / win) or 0
    local parts = {}
    for _, k in ipairs({ "CER", "DWR", "CCR", "AAR", "STR" }) do
        if stats.by_cmd[k] then parts[#parts + 1] = ("%s=%d"):format(k, stats.by_cmd[k]) end
    end
    log("== %d req total (%.0f/s last %.0fs) | %s | RAR %d sent %d ok %d failed | Gx %d Rx %d | no IP-CAN %d, rules INACTIVE %d",
        stats.total, rate, win, table.concat(parts, " "),
        stats.rar_sent, stats.rar_ok, stats.rar_fail, n_gx, n_rx, stats.no_ipcan, stats.rule_fail)
    stats.win0, stats.win_total = t, 0
    loop:after(STATS_MS, tick)
end

-- ---- run --------------------------------------------------------------

local ok, lst = pcall(net.StreamListener, BIND, PORT, PROTO_ID)
if not ok then
    io.stderr:write(("cannot listen on %s:%d/%s: %s\n"):format(BIND, PORT, PROTO, why(lst)))
    os.exit(1)
end
loop:add_fd(lst:fd(), net.NET_RD, function() on_accept(lst) end)

log("== Gx/Rx PCRF emulator ready")
log("   listen         %s:%d/%s", BIND, PORT, PROTO)
log("   Origin-Host    %s", ORIGIN_HOST)
log("   Origin-Realm   %s", ORIGIN_REALM)
log("   default bearer QCI %d ARP %d, APN-AMBR %d bit/s", DEF_QCI, DEF_ARP, AMBR)
log("   Gx push        %s", GX_PUSH
    and ("on: AAR -> Charging-Rule-Install (QCI %d, ARP %d), STR -> Charging-Rule-Remove"):format(MEDIA_QCI, MEDIA_ARP)
    or "off: AARs authorised, no rule pushed to the PCEF")

loop:after(STATS_MS, tick)
local rok, rerr = pcall(function() loop:run() end)
if not rok then io.stderr:write("loop error: " .. why(rerr) .. "\n"); os.exit(1) end
