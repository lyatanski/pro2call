#!/usr/bin/env lua
-- Tests for the SWIG Lua pfcp module (bindings/swig/pfcp.i).
--
-- Everything here runs unprivileged and offline: the module is a pure
-- codec. Covered:
--   - the module loads and exposes the PFCP_* constants, prefix stripped;
--   - Builder -> wire -> parse round-trips for node and session
--     messages, header fields and Follow On bundles included;
--   - grouped IEs nest on encode and parse on demand (group/child);
--   - the typed IE values (Node ID, F-SEID, F-TEID incl. CHOOSE, UE IP,
--     Outer Header Creation, SDF Filter, Apply Action, interfaces)
--     round-trip through their struct and table forms;
--   - malformed input and misuse raise a Lua error naming the operation;
--   - gtp and diam load into the same interpreter without their Ie,
--     Fteid, Msg and Builder types colliding with pfcp's.
--
-- Run: LUA_CPATH=<build>/bindings/lua/?.so lua test_pfcp_bindings.lua

local pfcp = require("pfcp")

local tests, failed = 0, 0
local function check(cond, msg)
    tests = tests + 1
    if not cond then
        failed = failed + 1
        print(string.format("  FAIL %s", msg or "check"))
    end
end

-- f() must raise, and its message must contain `want`.
local function raises(f, want, msg)
    local ok, err = pcall(f)
    check(not ok and tostring(err):find(want, 1, true) ~= nil,
          (msg or want) .. " (got: " .. tostring(err) .. ")")
end

-- constants -------------------------------------------------------------
check(pfcp.PORT == 8805, "PORT")
check(pfcp.MT_HEARTBEAT_REQUEST == 1, "MT_HEARTBEAT_REQUEST")
check(pfcp.MT_SESSION_ESTABLISHMENT_REQUEST == 50, "MT_SESSION_EST_REQ")
check(pfcp.IE_CREATE_PDR == 1, "IE_CREATE_PDR")
check(pfcp.IE_CAUSE == 19, "IE_CAUSE")
check(pfcp.IE_FTEID == 21, "IE_FTEID")
check(pfcp.IE_NODE_ID == 60, "IE_NODE_ID")
check(pfcp.CAUSE_ACCEPTED == 1, "CAUSE_ACCEPTED")
check(pfcp.IF_CORE == 1, "IF_CORE")
check(pfcp.AA_FORW == 2, "AA_FORW")
check(pfcp.OHC_GTPU_UDP_IPV4 == 0x0100, "OHC_GTPU_UDP_IPV4")
check(pfcp.NODE_FQDN == 2, "NODE_FQDN")
check(pfcp.pfcp_hdr_decode == nil and pfcp.hdr_decode == nil,
      "C functions are not wrapped")

-- node message ------------------------------------------------------------
local hb = pfcp.Builder()
    :node(pfcp.MT_HEARTBEAT_REQUEST)
    :sequence(0x123456)
    :put_u32(pfcp.IE_RECOVERY_TIME_STAMP, 3900000000)
    :done()
check(#hb == 8 + 8, "heartbeat length")
local m = pfcp.parse(hb)
check(m.type == pfcp.MT_HEARTBEAT_REQUEST, "node type")
check(not m.has_seid and m.seid == 0, "node has no SEID")
check(m.sequence == 0x123456, "sequence")
check(m.size == #hb, "size")
check(m:request(), "heartbeat request is a request")
check(m:u32(pfcp.IE_RECOVERY_TIME_STAMP) == 3900000000, "recovery ts")
check(m:count() == 1 and m:at(0).type == pfcp.IE_RECOVERY_TIME_STAMP, "at")

local rsp = pfcp.parse(pfcp.Builder():node(pfcp.MT_HEARTBEAT_RESPONSE):done())
check(not rsp:request(), "heartbeat response")
check(not pfcp.parse(pfcp.Builder()
    :node(pfcp.MT_VERSION_NOT_SUPPORTED_RESPONSE):done()):request(),
      "version not supported is a response")

-- Node ID: IPv4, IPv6, FQDN -------------------------------------------------
local function node_id_of(addr)
    return pfcp.parse(pfcp.Builder()
        :node(pfcp.MT_ASSOCIATION_SETUP_REQUEST)
        :put_node_id(addr):done()):find(pfcp.IE_NODE_ID):node_id()
end
local n4 = node_id_of("10.0.0.1")
check(n4.type == pfcp.NODE_IPV4 and n4.addr == "10.0.0.1", "node id v4")
local n6 = node_id_of("2001:db8::1")
check(n6.type == pfcp.NODE_IPV6 and n6.addr == "2001:db8::1", "node id v6")
local nf = node_id_of("smf.example.net")
check(nf.type == pfcp.NODE_FQDN and nf.addr == "smf.example.net",
      "node id fqdn")
local raw = pfcp.parse(pfcp.Builder():node(pfcp.MT_ASSOCIATION_SETUP_REQUEST)
    :put_node_id("upf.n4"):done()):find(pfcp.IE_NODE_ID)
check(raw.data == "\2\3upf\2n4", "fqdn label encoding")

-- session establishment, as an SMF sends it --------------------------------
local req = pfcp.Builder()
    :session(pfcp.MT_SESSION_ESTABLISHMENT_REQUEST, 0)
    :sequence(7)
    :priority(3)
    :put_node_id("10.0.0.1")
    :put_fseid(0x1122334455, "10.0.0.1", "2001:db8::1")
    :begin_group(pfcp.IE_CREATE_PDR)
        :put_u16(pfcp.IE_PDR_ID, 1)
        :put_u32(pfcp.IE_PRECEDENCE, 255)
        :begin_group(pfcp.IE_PDI)
            :put_interface(pfcp.IE_SOURCE_INTERFACE, pfcp.IF_ACCESS)
            :put_fteid(pfcp.fteid{ ch = true, v4 = true, chid = true,
                                   choose_id = 5 })
            :put_ue_ip(pfcp.ue_ip{ ipv4 = "10.45.0.2" })
            :put_sdf(pfcp.sdf{ flow_description =
                "permit out ip from 10.1.0.0/16 to assigned",
                has_filter_id = true, filter_id = 9 })
        :end_group()
        :put_u8(pfcp.IE_OUTER_HEADER_REMOVAL, pfcp.OHR_GTPU_UDP_IPV4)
        :put_u32(pfcp.IE_FAR_ID, 1)
    :end_group()
    :begin_group(pfcp.IE_CREATE_PDR)
        :put_u16(pfcp.IE_PDR_ID, 2)
        :begin_group(pfcp.IE_PDI)
            :put_interface(pfcp.IE_SOURCE_INTERFACE, pfcp.IF_CORE)
            :put_ue_ip(pfcp.ue_ip{ ipv4 = "10.45.0.2", sd = true })
        :end_group()
        :put_u32(pfcp.IE_FAR_ID, 2)
    :end_group()
    :begin_group(pfcp.IE_CREATE_FAR)
        :put_u32(pfcp.IE_FAR_ID, 2)
        :put_apply_action(pfcp.AA_FORW)
        :begin_group(pfcp.IE_FORWARDING_PARAMETERS)
            :put_interface(pfcp.IE_DESTINATION_INTERFACE, pfcp.IF_ACCESS)
            :put_ohc(pfcp.ohc{ desc = pfcp.OHC_GTPU_UDP_IPV4,
                               teid = 0xdeadbeef, ipv4 = "10.0.0.9" })
        :end_group()
    :end_group()
    :put_vendor(40000, 18681, "\0vendor\0data")
    :done()

local s = pfcp.parse(req)
check(s.type == pfcp.MT_SESSION_ESTABLISHMENT_REQUEST and s:request(),
      "session type")
check(s.has_seid and s.seid == 0, "session SEID")
check(s.sequence == 7, "session sequence")
check(s.mp and s.priority == 3, "priority")
check(s.size == #req, "session size")
check(s:count_of(pfcp.IE_CREATE_PDR) == 2, "count_of")
check(s:nth(pfcp.IE_CREATE_PDR, 1):child(pfcp.IE_PDR_ID):u16() == 2, "nth")

local fs = s:find(pfcp.IE_FSEID):fseid()
check(fs.seid == 0x1122334455, "fseid seid")
check(fs.ipv4 == "10.0.0.1" and fs.ipv6 == "2001:db8::1", "fseid addrs")

local pdrs = pfcp.list(s, pfcp.IE_CREATE_PDR)
check(#pdrs == 2, "list by type")
check(#pfcp.list(s) == s:count(), "list all")
local pdr1 = pdrs[1]
check(pdr1:child(pfcp.IE_PDR_ID):u16() == 1, "pdr id")
check(pdr1:child(pfcp.IE_PRECEDENCE):u32() == 255, "precedence")
check(#pfcp.list(pdr1) == 5, "list of a grouped Ie")
check(pdr1:has_child(pfcp.IE_PDI) and not pdr1:has_child(pfcp.IE_QER_ID),
      "has_child")
local pdi = pdr1:child(pfcp.IE_PDI)
check(pdi:child(pfcp.IE_SOURCE_INTERFACE):iface() == pfcp.IF_ACCESS,
      "source interface")
local ft = pdi:child(pfcp.IE_FTEID):fteid()
check(ft.ch and ft.chid and ft.choose_id == 5 and ft.v4 and not ft.v6,
      "fteid CHOOSE")
check(ft.teid == 0 and ft.ipv4 == "", "CHOOSE carries no TEID/address")
local ue = pdi:child(pfcp.IE_UE_IP_ADDRESS):ue_ip()
check(ue.ipv4 == "10.45.0.2" and ue.ipv6 == "" and not ue.sd, "ue ip src")
local sdf = pdi:child(pfcp.IE_SDF_FILTER):sdf()
check(sdf.flow_description == "permit out ip from 10.1.0.0/16 to assigned",
      "sdf flow description")
check(sdf.has_filter_id and sdf.filter_id == 9 and not sdf.has_spi,
      "sdf filter id")
check(pdr1:child(pfcp.IE_OUTER_HEADER_REMOVAL):u8() == pfcp.OHR_GTPU_UDP_IPV4,
      "outer header removal")
check(pdrs[2]:child(pfcp.IE_PDI):child(pfcp.IE_UE_IP_ADDRESS):ue_ip().sd,
      "ue ip dst")

local far = s:find(pfcp.IE_CREATE_FAR)
check(far:child(pfcp.IE_APPLY_ACTION):apply_action() == pfcp.AA_FORW,
      "apply action")
local fp = far:child(pfcp.IE_FORWARDING_PARAMETERS)
check(fp:child(pfcp.IE_DESTINATION_INTERFACE):iface() == pfcp.IF_ACCESS,
      "destination interface")
local oh = fp:child(pfcp.IE_OUTER_HEADER_CREATION):ohc()
check(oh.desc == pfcp.OHC_GTPU_UDP_IPV4 and oh.teid == 0xdeadbeef and
      oh.ipv4 == "10.0.0.9" and oh.ipv6 == "", "outer header creation")

local v = s:find(40000)
check(v:vendor() and v:enterprise() == 18681, "vendor IE")
check(v:vendor_data() == "\0vendor\0data", "vendor data keeps NULs")

-- session establishment response, as a UPF answers -------------------------
local ans = pfcp.parse(pfcp.Builder()
    :session(pfcp.MT_SESSION_ESTABLISHMENT_RESPONSE, fs.seid)
    :sequence(s.sequence)
    :put_node_id("10.0.0.2")
    :put_cause(pfcp.CAUSE_ACCEPTED)
    :put_fseid(pfcp.fseid{ seid = 77, ipv4 = "10.0.0.2" })
    :begin_group(pfcp.IE_CREATED_PDR)
        :put_u16(pfcp.IE_PDR_ID, 1)
        :put_fteid(0x10, "10.0.0.2")
    :end_group()
    :done())
check(not ans:request() and ans.seid == 0x1122334455, "response header")
check(ans:cause() == pfcp.CAUSE_ACCEPTED, "Msg:cause")
local cf = ans:find(pfcp.IE_CREATED_PDR):child(pfcp.IE_FTEID):fteid()
check(not cf.ch and cf.teid == 0x10 and cf.ipv4 == "10.0.0.2" and cf.v4,
      "created fteid")
check(ans:find(pfcp.IE_FSEID):fseid().seid == 77, "fseid from a table")

-- Follow On bundle -----------------------------------------------------------
local b = pfcp.Builder()
local first = b:node(pfcp.MT_HEARTBEAT_REQUEST):sequence(1):fo():done()
local second = b:node(pfcp.MT_HEARTBEAT_REQUEST):sequence(2):done()
local bundle = first .. second
local p1 = pfcp.parse(bundle)
check(p1.fo and p1.sequence == 1, "bundle first")
local p2 = pfcp.parse(bundle:sub(p1.size + 1))
check(not p2.fo and p2.sequence == 2, "bundle second")

-- u64 -----------------------------------------------------------------------
check(pfcp.parse(pfcp.Builder():node(pfcp.MT_HEARTBEAT_REQUEST)
    :put_u64(40001, 2 ^ 40 + 5):done()):u64(40001) == 2 ^ 40 + 5, "u64")

-- errors --------------------------------------------------------------------
raises(function() pfcp.parse("") end, "parse", "empty input")
raises(function() pfcp.parse(hb:sub(1, #hb - 1)) end, "parse", "truncated")
local bad = hb:sub(1, 3) .. string.char(8) .. hb:sub(5, 8) .. "\0\96\0\9"
raises(function() pfcp.parse(bad) end, "parse", "truncated IE")
raises(function() s:find(pfcp.IE_QER_ID) end, "absent", "find absent")
raises(function() s:at(99) end, "at", "at out of range")
raises(function() s:nth(pfcp.IE_CREATE_PDR, 2) end, "nth", "nth range")
raises(function() pfcp.Builder():put_cause(1) end, "node() or session()",
       "put before start")
raises(function() pfcp.Builder():node(1):begin_group(1):done() end,
       "still open", "unclosed group")
raises(function() pfcp.Builder():node(1):end_group() end, "no open group",
       "stray end_group")
raises(function() pfcp.Builder():node(1):priority(1) end, "priority",
       "priority on a node message")
raises(function() pfcp.Builder():node(1):put_fteid(1, "10.0.0.256") end,
       "bad IPv4", "bad address")
raises(function() pfcp.Builder():node(1)
    :put_ohc(pfcp.ohc{ desc = pfcp.OHC_GTPU_UDP_IPV4, teid = 1 }) end,
       "needs an IPv4", "ohc without address")
raises(function() pfcp.fteid{ ipv44 = "10.0.0.1" } end, "unknown field",
       "typo'd table field")
raises(function() ans:find(pfcp.IE_CAUSE):fteid() end, "fteid",
       "wrong typed accessor")
raises(function() pfcp.Ie():u32() end, "u32", "short value")

-- coexistence: gtp has Ie and Fteid, diam has Msg and Builder ---------------
local gtp = require("gtp")
local diam = require("diam")
local gie = gtp.Ie()
gie.type = 3
check(gie.instance == 0, "gtp.Ie still dispatches to gtp")
local gft = gtp.Fteid()
gft.addr4 = "10.0.0.1"
check(gft.addr4 == "10.0.0.1", "gtp.Fteid still dispatches to gtp")
local dw = diam.Builder():request(diam.CMD_CREDIT_CONTROL,
                                  diam.APP_CREDIT_CONTROL):done()
check(diam.parse(dw):name() == "Credit-Control", "diam unaffected")
local again = pfcp.parse(req)
check(again:find(pfcp.IE_CREATE_PDR):child(pfcp.IE_PDI)
    :child(pfcp.IE_FTEID):fteid().choose_id == 5, "pfcp after gtp/diam")
check(pfcp.fteid{ teid = 3 }.teid == 3, "pfcp.Fteid after gtp")

print(string.format("%d checks, %d failed", tests, failed))
os.exit(failed == 0 and 0 or 1)
