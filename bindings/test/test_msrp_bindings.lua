#!/usr/bin/env lua
-- Tests for the SWIG Lua msrp module (bindings/swig/msrp.i).
--
-- Everything here runs unprivileged and offline: the module is a pure
-- codec. Covered:
--   - the module loads and exposes the enum constants and name tables;
--   - Builder -> wire -> parse round-trips for a SEND with a body, a
--     bodyless response (default and explicit comment) and a REPORT;
--   - stream framing: frame_len over a stream that arrives in three
--     partial reads, two frames in one buffer, keep-alive CRLFs;
--   - a body that contains dash runs and CRLFs is not cut early;
--   - binary bodies survive the SWIG typemap (embedded 0x00);
--   - the deep parsers: URI (IPv6, no port, msrps), path splitting,
--     Byte-Range with "*", the REPORT Status header;
--   - random identifiers are valid transaction / session ids;
--   - errors raise a Lua error naming the operation.
--
-- Run: LUA_CPATH=<build>/bindings/lua/?.so lua test_msrp_bindings.lua

local msrp = require("msrp")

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

-- constants ---------------------------------------------------------------
check(msrp.M_UNKNOWN == 0 and msrp.SEND == 1, "method constants")
check(msrp.REPORT == 2 and msrp.AUTH == 3, "REPORT and RFC 4976 AUTH")
check(msrp.H_TO_PATH == 1 and msrp.H_FROM_PATH == 2, "path header ids")
check(msrp.H_BYTE_RANGE ~= nil and msrp.H_USE_PATH ~= nil, "more header ids")
check(msrp.E_SHORT == -1 and msrp.E_FRAME ~= nil, "error codes")

-- name tables -------------------------------------------------------------
check(msrp.method_name(msrp.SEND) == "SEND", "method_name")
check(msrp.hdr_name(msrp.H_BYTE_RANGE) == "Byte-Range", "hdr_name")
check(msrp.status_phrase(200) == "OK", "status_phrase 200")
check(msrp.status_phrase(481) == "Session Does Not Exist", "status_phrase 481")

-- identifiers -------------------------------------------------------------
local tid = msrp.new_tid()
check(#tid >= 8 and #tid <= 16 and tid:match("^%w+$"), "new_tid: " .. tid)
check(msrp.new_tid() ~= tid, "new_tid is random")
local sid = msrp.new_session_id()
check(#sid >= 16 and sid:match("^%w+$"), "new_session_id: " .. sid)

-- SEND round trip ---------------------------------------------------------
local TO   = "msrp://10.0.0.2:2855/" .. sid .. ";tcp"
local FROM = "msrp://10.0.0.1:2855/s1;tcp"

local b = msrp.Builder()
local wire = b:request(tid, msrp.SEND)
    :header(msrp.H_TO_PATH, TO)
    :header(msrp.H_FROM_PATH, FROM)
    :header(msrp.H_MESSAGE_ID, "87652491")
    :header(msrp.H_BYTE_RANGE, "1-25/25")
    :header_name("X-Foo", "bar")
    :header(msrp.H_CONTENT_TYPE, "text/plain")
    :done("$", "Hey Bob, are you there?\r\n")
check(wire:sub(1, 10 + #tid) == "MSRP " .. tid .. " SEND", "first line")
local tail = "\r\n-------" .. tid .. "$\r\n"
check(wire:sub(-#tail) == tail, "the frame ends in CRLF + its end-line")
check(msrp.frame_len(wire) == #wire, "frame_len of one whole frame")

local f = msrp.parse(wire)
check(f.is_request and f.method == msrp.SEND, "SEND parsed")
check(f.method_name == "SEND", "method_name field")
check(f.tid == tid, "tid")
check(f.cont == "$", "cont")
check(f.body == "Hey Bob, are you there?\r\n", "body keeps its own CRLF")
check(f:to_path() == TO and f:from_path() == FROM, "paths")
check(f:message_id() == "87652491", "message_id")
check(f:content_type() == "text/plain", "content_type")
check(f:header("to-path") == TO, "header() is case-insensitive")
check(f:header("x-foo") == "bar", "extension header by name")
check(f:header("X-Absent") == "", "absent header is empty")
check(f:has_header("Byte-Range") and not f:has_header("Status"), "has_header")
check(f:header_count() == 6, "header_count")
local h0 = f:header_at(0)
check(h0.id == msrp.H_TO_PATH and h0.name == "To-Path", "header_at(0) is To-Path")
check(f:header_at(1).id == msrp.H_FROM_PATH, "From-Path second")
raises(function() return f:header_at(6) end, "header_at", "header_at range")

local br = f:byte_range()
check(br.start == 1 and br.end_ == 25 and br.total == 25, "byte_range")

-- the Builder is reusable: a second frame from the same object
local wire2 = b:request(tid, msrp.SEND)
    :header(msrp.H_TO_PATH, TO):header(msrp.H_FROM_PATH, FROM)
    :header(msrp.H_BYTE_RANGE, "1-*/*")
    :done("+", "abc")
local f2 = msrp.parse(wire2)
check(f2.cont == "+" and f2.body == "abc", "chunk with '+'")
local br2 = f2:byte_range()
check(br2.end_ == -1 and br2.total == -1, "'*' is -1")

-- an aborted chunk and an empty-bodied frame
local ab = msrp.parse(msrp.Builder():request("abcd", msrp.SEND)
    :header(msrp.H_TO_PATH, TO):header(msrp.H_FROM_PATH, FROM)
    :done("#", "x"))
check(ab.cont == "#", "aborted chunk")

-- responses ---------------------------------------------------------------
local resp = b:response(tid, 200)
    :header(msrp.H_TO_PATH, FROM)
    :header(msrp.H_FROM_PATH, TO)
    :done("$")
check(resp == "MSRP " .. tid .. " 200 OK\r\nTo-Path: " .. FROM ..
      "\r\nFrom-Path: " .. TO .. "\r\n-------" .. tid .. "$\r\n",
      "bodyless response, byte-exact")
local r = msrp.parse(resp)
check(not r.is_request and r.status == 200 and r.comment == "OK", "response")
check(r.body == "" and r.cont == "$", "no body")
check(r.tid == tid, "response tid")

local r2 = msrp.parse(b:response(tid, 413, "Stop now")
    :header(msrp.H_TO_PATH, FROM):header(msrp.H_FROM_PATH, TO):done())
check(r2.status == 413 and r2.comment == "Stop now", "explicit comment")

-- REPORT with a Status header
local rep = msrp.parse(b:request("dkei38ia", msrp.REPORT)
    :header(msrp.H_TO_PATH, FROM):header(msrp.H_FROM_PATH, TO)
    :header(msrp.H_MESSAGE_ID, "12339sdqwer")
    :header(msrp.H_BYTE_RANGE, "1-106/106")
    :header(msrp.H_STATUS, "000 200 OK")
    :done("$"))
check(rep.method == msrp.REPORT, "REPORT")
local st = rep:status_header()
check(st.ns == 0 and st.code == 200 and st.comment == "OK", "status_header")

-- the RFC 4975 §7.2 frame, verbatim
local rfc = "MSRP a786hjs2 SEND\r\n" ..
    "To-Path: msrp://biloxi.example.com:12763/kjhd37s2s20w2a;tcp\r\n" ..
    "From-Path: msrp://atlanta.example.com:7654/jshA7weztas;tcp\r\n" ..
    "Message-ID: 87652491\r\n" ..
    "Byte-Range: 1-25/25\r\n" ..
    "Content-Type: text/plain\r\n" ..
    "\r\n" ..
    "Hey Bob, are you there?\r\n" ..
    "-------a786hjs2$\r\n"
local rf = msrp.parse(rfc)
check(rf.body == "Hey Bob, are you there?", "RFC 4975 example body")

-- stream framing ----------------------------------------------------------
-- frame 1 (a SEND) + frame 2 (a 200) as one byte stream, delivered in
-- three reads whose boundaries fall inside frame 1's body and inside
-- frame 2's end-line.
local stream = "\r\n" .. wire .. resp
local cut1 = #wire - 20
local cut2 = #stream - 4
local reads = { stream:sub(1, cut1), stream:sub(cut1 + 1, cut2),
                stream:sub(cut2 + 1) }
local rx, got = "", {}
for i, piece in ipairs(reads) do
    rx = rx .. piece
    local n = msrp.frame_len(rx)
    if i == 1 then check(n == 0, "read 1: frame 1 incomplete") end
    while n > 0 do
        got[#got + 1] = msrp.parse(rx:sub(1, n))
        rx = rx:sub(n + 1)
        n = msrp.frame_len(rx)
    end
    if i == 2 then check(#got == 1 and #rx > 0, "read 2: frame 1 out, 2 pending") end
end
check(#got == 2 and rx == "", "read 3: both frames, nothing left over")
check(got[1].method == msrp.SEND and got[1].body == f.body, "frame 1 intact")
check(got[2].status == 200, "frame 2 intact")
check(msrp.frame_len("") == 0 and msrp.frame_len("\r\n") == 0,
      "nothing / keep-alive only is incomplete, not an error")
check(msrp.frame_len("MSR") == 0, "a prefix of the magic is incomplete")

-- a body full of end-line look-alikes is not cut early
local tricky = "line1\r\n-------\r\n-------" .. tid .. "x\r\n--------" ..
    tid .. "$\r\n-------zzzz9999$\r\n-------" .. tid .. "$ tail"
local tw = msrp.Builder():request(tid, msrp.SEND)
    :header(msrp.H_TO_PATH, TO):header(msrp.H_FROM_PATH, FROM)
    :done("$", tricky)
check(msrp.frame_len(tw .. "MSRP") == #tw, "frame_len stops at the real end-line")
check(msrp.parse(tw).body == tricky, "look-alike end-lines stay in the body")

-- binary bodies -----------------------------------------------------------
local bin = "\0\1\2\255" .. string.rep("\0", 8) .. "\r\n-\0"
local bw = msrp.Builder():request(tid, msrp.SEND)
    :header(msrp.H_TO_PATH, TO):header(msrp.H_FROM_PATH, FROM)
    :header(msrp.H_CONTENT_TYPE, "application/octet-stream")
    :done("$", bin)
local bf = msrp.parse(bw)
check(bf.body == bin and #bf.body == #bin, "binary body round-trips with NULs")

-- a large body grows the Builder instead of failing
local big = string.rep("x", 100000)
local bigf = msrp.parse(msrp.Builder():request(tid, msrp.SEND)
    :header(msrp.H_TO_PATH, TO):header(msrp.H_FROM_PATH, FROM)
    :done("$", big))
check(#bigf.body == 100000, "a 100 kB chunk")

-- URIs and paths ----------------------------------------------------------
local u = msrp.parse_uri("msrp://10.0.0.1:2855/abc;tcp")
check(u.scheme == "msrp" and u.host == "10.0.0.1" and u.port == 2855,
      "parse_uri host/port")
check(u.session_id == "abc" and u.transport == "tcp", "parse_uri sid/transport")
local u6 = msrp.parse_uri("msrps://alice@[2001:db8::5]/s%3D1;tcp;x=y")
check(u6.scheme == "msrps" and u6.host == "2001:db8::5" and u6.port == 0,
      "IPv6 without a port")
check(u6.user == "alice" and u6.session_id == "s%3D1" and u6.params == "x=y",
      "userinfo, session id, params")
raises(function() return msrp.parse_uri("msrp://h/s") end, "parse_uri",
       "a URI without a transport")
raises(function() return msrp.parse_uri("sip:bob@x") end, "MSRP URI",
       "a non-MSRP URI")

local p = msrp.path_uris("msrp://a/x;tcp msrp://b/y;tcp")
check(#p == 2 and p[1] == "msrp://a/x;tcp" and p[2] == "msrp://b/y;tcp",
      "path_uris")
check(#msrp.path_uris("") == 0, "empty path")
check(msrp.path_count("msrp://a/x;tcp") == 1, "path_count")
raises(function() return msrp.path_at("msrp://a/x;tcp", 1) end, "path_at",
       "path_at range")

local br3 = msrp.parse_byte_range("26-*/100")
check(br3.start == 26 and br3.end_ == -1 and br3.total == 100, "parse_byte_range")

-- errors ------------------------------------------------------------------
raises(function() return msrp.frame_len("GET / HTTP/1.1\r\n") end, "frame_len",
       "frame_len raises on a non-MSRP stream")
raises(function() return msrp.parse(wire:sub(1, -3)) end, "incomplete",
       "parse raises on a truncated frame")
raises(function() return msrp.parse(wire .. resp) end, "trailing",
       "parse wants exactly one frame")
raises(function() return rep:byte_range() and r:byte_range() end, "absent",
       "byte_range without the header")
raises(function() return msrp.Builder():request("ab", msrp.SEND) end, "request",
       "a too-short tid")
raises(function() return msrp.Builder():request(tid, msrp.M_UNKNOWN) end,
       "request", "an unknown method cannot be built")
raises(function() return msrp.Builder():header(msrp.H_TO_PATH, TO) end, "header",
       "a header before the first line")
raises(function()
    return msrp.Builder():request(tid, msrp.SEND):done("?")
end, "done", "a bad continuation flag")
raises(function()
    return msrp.Builder():request(tid, msrp.SEND)
        :done("$", "a\r\n-------" .. tid .. "$\r\nb")
end, "done", "a body containing its own end-line")

print(string.format("\n%d checks, %d failed", tests, failed))
os.exit(failed == 0 and 0 or 1)
