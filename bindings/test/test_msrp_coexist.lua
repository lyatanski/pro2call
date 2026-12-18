#!/usr/bin/env lua
-- msrp beside every other module in ONE interpreter.
--
-- SWIG's Lua runtime keys every wrapped class's metatable in a registry
-- shared by all modules loaded into one lua_State, under the UNSCOPED
-- class name (swig_lua_class::fqname is "Builder", not "msrp::Builder").
-- A second module wrapping a class of the same name silently replaces
-- the first one's metatables, and every method on the loser's objects
-- comes back nil — at runtime, with no warning from SWIG at build or
-- load time.
--
-- msrpxx has a Header and a Uri (as sip does) and a Builder (as sip,
-- sdp, diam, pfcp and json do); swig/msrp.i registers all of its classes
-- under an Msrp prefix. An MSRP session test loads sip and sdp to set
-- the session up, net to carry it and msrp for the frames, so this is
-- not hypothetical. Load all eleven modules, msrp in the middle, and
-- check that one object of every name family still dispatches into its
-- own module's methods.
--
-- Run: LUA_CPATH=<build>/bindings/lua/?.so lua test_msrp_coexist.lua

local tests, failed = 0, 0
local function check(cond, msg)
    tests = tests + 1
    if not cond then
        failed = failed + 1
        print(string.format("  FAIL %s", msg or "check"))
    end
end

-- Load order matters to the bug: some modules register before msrp,
-- some after it.
local sip   = require("sip")
local sdp   = require("sdp")
local gtp   = require("gtp")
local net   = require("net")
local sms   = require("sms")
local msrp  = require("msrp")
local diam  = require("diam")
local pfcp  = require("pfcp")
local json  = require("json")
local rtp   = require("rtp")
local ipsec = require("ipsec")

-- msrp: Frame, Header, Uri, Builder -----------------------------------------

local TO, FROM = "msrp://10.0.0.2:2855/b;tcp", "msrp://10.0.0.1:2855/a;tcp"
local mwire = msrp.Builder():request("abcd1234", msrp.SEND)
    :header(msrp.H_TO_PATH, TO)
    :header(msrp.H_FROM_PATH, FROM)
    :header(msrp.H_CONTENT_TYPE, "text/plain")
    :done("$", "hi")
local mf = msrp.parse(mwire)
check(mf.method == msrp.SEND and mf.body == "hi", "msrp.Builder/parse")
check(mf:to_path() == TO, "msrp.Frame methods dispatch to msrp")
check(mf:header_at(0).name == "To-Path", "msrp.Header")
check(msrp.parse_uri(TO).session_id == "b", "msrp.Uri has session_id")

-- sip: Msg, Header, Uri, Builder --------------------------------------------

local swire = sip.Builder()
    :request(sip.INVITE, "sip:bob@example.com")
    :header(sip.H_VIA, "SIP/2.0/UDP h;branch=z9hG4bK1")
    :header(sip.H_CONTENT_TYPE, "application/sdp")
    :done(sdp.offer{ addr = "10.45.0.2", port = 40000, id = 1 })
local sm = sip.parse(swire)
check(sm.request and sm.method == sip.INVITE, "sip.Builder/parse")
check(sm:top_via().branch == "z9hG4bK1", "sip.Msg methods dispatch to sip")
check(sm:header_at(0).name == "Via", "sip.Header")
local su = sip.parse_uri("sip:bob@example.com:5060")
check(su.user == "bob" and su.port == 5060, "sip.Uri has user")
local ok, sid = pcall(function() return su.session_id end)
check(not ok or sid == nil, "a sip.Uri is not an msrp.Uri")
check(msrp.parse_uri(TO).user == "", "and an msrp.Uri is its own type")

-- the two Builders must not be interchangeable
check(not pcall(function() return msrp.Builder():request(sip.INVITE, "sip:x") end),
      "an msrp.Builder has no sip request()")
check(not pcall(function() return sip.Builder():request("abcd", msrp.SEND) end),
      "a sip.Builder has no msrp request()")
check(not pcall(function() return sm:to_path() end), "a sip.Msg has no to_path")
check(not pcall(function() return mf:top_via() end), "an msrp.Frame has no top_via")

-- sdp: Msg, Builder ---------------------------------------------------------

local sd = sdp.parse(sm.body)
check(sd:has_audio() and sd:audio().port == 40000, "sdp.Msg")
check(not pcall(function() return sdp.Builder():header(msrp.H_TO_PATH, TO) end),
      "an sdp.Builder has no msrp method")

-- diam: Msg, Builder --------------------------------------------------------

local dm = diam.parse(diam.Builder()
    :request(diam.CMD_MO_FORWARD_SHORT_MESSAGE, diam.APP_SGD)
    :put_str(diam.AVP_SESSION_ID, "coexist;1;1")
    :done())
check(dm:str(diam.AVP_SESSION_ID) == "coexist;1;1", "diam.Builder/Msg")

-- pfcp: Msg, Builder, Ie ----------------------------------------------------

local pm = pfcp.parse(pfcp.Builder()
    :node(pfcp.MT_HEARTBEAT_REQUEST)
    :sequence(7)
    :put_u32(pfcp.IE_RECOVERY_TIME_STAMP, 3900000000)
    :done())
check(pm.sequence == 7 and pm:u32(pfcp.IE_RECOVERY_TIME_STAMP) == 3900000000,
      "pfcp.Builder/Msg")
check(pm:at(0).type == pfcp.IE_RECOVERY_TIME_STAMP, "pfcp.Ie")

-- json: Builder, Doc --------------------------------------------------------

local jw = json.Builder():obj():field_int("a", 1):obj_end():done()
check(jw == '{"a":1}' and json.parse(jw):num("/a") == 1, "json.Builder/Doc")

-- gtp: Fteid, Ie ------------------------------------------------------------

local fteid = gtp.Fteid()
fteid.teid = 0x1234
check(fteid.teid == 0x1234, "gtp.Fteid")
check(gtp.Ie(gtp.GTP2_IE_RECOVERY, string.char(0x2a)) ~= nil, "gtp.Ie")

-- sms, rtp, net, ipsec ------------------------------------------------------

local rpdu = sms.submit{ to = "+447700900123", text = "coexist" }
check(sms.parse_rpdu(rpdu, sms.DIR_MS_TO_SC):tpdu():text() == "coexist", "sms")

local pkt = rtp.Packet()
pkt.pt, pkt.seq, pkt.ssrc, pkt.payload = rtp.PT_PCMU, 9, 1, "abc"
check(rtp.Packet.parse(pkt:encode()).seq == 9, "rtp.Packet")

check(net.Loop() ~= nil, "net.Loop")
check(ipsec.Sa() ~= nil, "ipsec.Sa")

-- an MSRP chunk carried in, and recovered from, every binary-safe path a
-- session test uses: the frame body itself
local bin = "\0msrp\0" .. string.char(255)
check(msrp.parse(msrp.Builder():request("abcd1234", msrp.SEND)
    :header(msrp.H_TO_PATH, TO):header(msrp.H_FROM_PATH, FROM)
    :done("$", bin)).body == bin, "binary msrp body with every module loaded")

-- name tables, so a swapped module table would show up here too
check(msrp.method_name(msrp.SEND) == "SEND", "msrp name table")
check(sip.method_name(sip.INVITE) == "INVITE", "sip name table")

print(string.format("\n%d checks, %d failed", tests, failed))
os.exit(failed == 0 and 0 or 1)
