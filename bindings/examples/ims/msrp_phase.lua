-- ims/msrp_phase.lua — session-mode messaging (TS 24.247): MSRP (RFC 4975)
-- sessions between pairs of subscribers, as a phase with its own report.
--
-- Pairs are structural, as in the call phase: 1<->2, 3<->4, ... The odd index
-- offers the session, the even one answers it. Per session
--
--   MO --INVITE (m=message TCP/MSRP, a=path, a=setup:actpass)--> ... --> MT
--   MT --200 OK (its own a=path and a=setup)--> ... --> MO,  MO --ACK-->
--   the TCP connection, the active end dialling the passive one's path
--   MO --SEND x MSRP_MESSAGES--> ... --> MT, each answered 200 hop by hop
--   MT --SEND x MSRP_MESSAGES--> ... --> MO, the same way back
--   MO --BYE-->
--
-- What the UE connects to is whatever the SDP it got says: with an MSRP
-- relay in the network (an IMS-AGW's) that is the relay, on both sides, and
-- the frames carry the relay's paths. Every request that arrives must be
-- addressed to this end's own path: one To-Path URI, equal to its a=path by
-- the URI comparison rules, or it is answered 481 and dropped (RFC 4975 6.1,
-- 7.3). From-Path is not checked: RFC 4975 has no such rule, and an
-- application-aware IMS-AGW rewrites only To-Path and leaves From-Path as
-- the far UE wrote it (TS 23.334 5.19.5). Without a relay it is the other
-- UE, and both ends sit in this process, so the connection never leaves the
-- host: the phase then proves the endpoints and nothing of the network.
--
-- Connection roles (RFC 6135): the offer says actpass. An answer of passive
-- (or none, RFC 4975 5.4) has the MO connect, from its own path's port so that
-- a relay can send back on that same connection; active has the far end
-- connect to the MO's path. The MT answers passive and listens, unless the
-- offer leaves it no choice (a=setup:passive). The relay offers active to the
-- MT and answers passive to the MO, so through it both ways are exercised: the
-- UE's connection out over the uplink, the network's in over the downlink.
-- Whichever end is active sends a SEND as soon as it has connected, a
-- bodiless one if it has nothing to say yet, and the passive end sends
-- nothing until that SEND has bound the connection to the session
-- (RFC 4975 5.4, RFC 6135 4.2.2).
--
-- The connection rides the default bearer with one TCP filter toward the far
-- end's address and no ports (see access.lua, program_tcp), which is also how
-- the P-CSCF describes it on Rx: a TCP media line has only the passive end's
-- port in its SDP.
--
-- Bodies are message/cpim (RFC 3862) wrapping text/plain, as an IMS messaging
-- client sends them (MSRP_CPIM=0 sends bare text/plain), but only what the
-- far end's a=accept-types (and accept-wrapped-types) allow: CPIM falls back
-- to bare text/plain, and a peer that takes neither fails the session
-- (RFC 4975 8.6). With MSRP_SIZE set, each direction also sends one message
-- of that many bytes, in chunks of MSRP_CHUNK: the relay has to carry every
-- chunk with its Byte-Range, and the receiver has to put them back together.
-- A chunk over 2048 octets goes out with range-end "*" (RFC 4975 7.1.1,
-- TS 24.247 9.3.1.1), and a message is cut to the far end's a=max-size.
--
-- Measured, as distributions:
--   session setup     INVITE -> 200 OK at the MO
--   connect           the MO's TCP connect, or the MT's wait for the network's
--   delivery          SEND written at one end -> the whole message read at
--                     the other: one-way, both readings of ONE clock
--   SEND -> 200       the sender's transaction round trip, through every hop
--   release           BYE -> 200 OK

local net    = require("net")
local sip    = require("sip")
local sdp    = require("sdp")
local msrp   = require("msrp")
local cfg    = require("ims.cfg")
local log    = require("ims.log")
local wire   = require("ims.wire")
local stats_ = require("ims.stats")

local M = {}

-- ---- the knobs --------------------------------------------------------

M.on       = cfg.flag("IMS_MSRP", false)      -- run the phase at all
M.pairs    = cfg.num("MSRP_PAIRS")            -- nil = every eligible pair
M.messages = cfg.num("MSRP_MESSAGES", 3)      -- per direction
M.size     = cfg.num("MSRP_SIZE", 0)          -- one more of this many bytes, chunked
M.chunk    = cfg.num("MSRP_CHUNK", 2048)      -- bytes of body per SEND chunk
M.cpim     = cfg.flag("MSRP_CPIM", true)      -- message/cpim around text/plain
-- Offered session arrival rate; 0 (the default) is one burst, like the calls.
M.sps      = cfg.num("MSRP_SPS", 0)
M.t_ms     = cfg.num("MSRP_T_MS", 10000)      -- per-step deadline
M.hold_ms  = cfg.num("MSRP_HOLD_MS", 200)     -- after the last 200, before the BYE
-- The UE's MSRP port: one per subscriber above the SIP ports and below the
-- call phase's RTP. Each UE has an address of its own on S5/S8, so only the
-- ports of one subscriber have to stay apart.
M.port_base = cfg.num("MSRP_PORT_BASE", 30000)
assert(M.chunk > 0, "MSRP_CHUNK is a byte count")

-- The phase's own failure attribution: the furthest step a session reached.
local STAGES = {
    { key = "invite",  label = "INVITE (no 200 OK)" },
    { key = "sdp",     label = "answer SDP (no usable m=message)" },
    { key = "connect", label = "TCP connection" },
    { key = "forward", label = "messages MO -> MT" },
    { key = "back",    label = "messages MT -> MO" },
    { key = "release", label = "BYE" },
    { key = "guard",   label = "MSRP phase deadline" },
}

-- ---- the phase --------------------------------------------------------

function M.new(ctx)
    local loop, io_, subs = ctx.loop, ctx.io, ctx.subs
    local media_hook = ctx.media or {}
    local now = net.now_ms
    local P = {}

    local by_callid = {}
    local pending, guard, finished = 0, nil, nil
    local st = {
        pairs_total = 0, eligible = 0, attempted = 0, established = 0, connected = 0,
        released = 0, passed = 0,
        sent = 0, delivered = 0, verified = 0, acked = 0, chunks = 0,
        mismatch = 0, misaddressed = 0, refused = {},  -- MSRP non-200, by status
        by_status = {},                                -- SIP non-2xx finals
        roles = {},                                    -- "MO active", ...
        first = nil, last = nil,
        stage = {},
        kpi = { setup = {}, connect = {}, delivery = {}, rtt = {}, release = {} },
    }
    P.stats = st

    local mb = msrp.Builder()

    local function sarm(s, ms, fn)
        if s.timer then loop:cancel(s.timer) end
        s.timer = loop:after(ms, function() s.timer = nil; fn() end)
    end

    -- ---- the two ends' MSRP state -------------------------------------
    --
    -- One end of one session: its own path, the far end's path (from the SDP
    -- it got), the connection, what it has sent and is waiting a 200 for, and
    -- what it is putting together from chunks.
    local function new_end(sub, role)
        local sid = msrp.new_session_id()
        local port = M.port_base + sub.idx
        return {
            sub = sub, role = role, port = port, sid = sid,
            path = ("msrp://%s/%s;tcp"):format(wire.hostport(sub.ue_addr, port), sid),
            peer = nil,         -- the far end's path list, as its SDP gave it
            cpim = nil,         -- whether the far end takes message/cpim
            max_size = nil,     -- the far end's a=max-size, nil if none
            conn = nil, fd = nil, lst = nil, buf = "",
            txn = {},           -- tid -> { t, mid }
            inbox = {},         -- Message-ID -> { parts, got, total }
            got = 0,            -- complete messages received
            acked = 0,          -- 200s received for our SENDs
            sent = 0,
        }
    end

    -- The body a message is sent as, and the text the far end must read back
    -- out of it. CPIM puts its own headers in front (RFC 3862 3), so a relay
    -- that mangled them shows as a content mismatch too.
    local function body_of(s, from, n, size)
        local text
        if size then
            -- A large one: a recognisable pattern, so a missing or doubled
            -- chunk shows up as a mismatch, not only as a short length.
            local unit = ("%s#%d|"):format(from.sub.imsi, n)
            text = unit:rep(math.ceil(size / #unit)):sub(1, size)
        else
            text = ("msrp %d of %s, session %d"):format(n, from.sub.imsi, s.n)
        end
        if not from.cpim then return text, "text/plain", text end
        local to = (from == s.mo) and s.mt or s.mo
        local body = ("From: <%s>\r\nTo: <%s>\r\nDateTime: %s\r\n\r\n" ..
                      "Content-Type: text/plain;charset=UTF-8\r\n\r\n%s")
            :format(from.sub.impu, to.sub.impu, os.date("!%Y-%m-%dT%H:%M:%SZ"), text)
        return body, "message/cpim", text
    end

    local function text_of(body, ctype)
        if ctype:lower():find("^message/cpim") then
            -- Two header blocks, CPIM's and the MIME one of what it wraps
            local _, e1 = body:find("\r\n\r\n", 1, true)
            if not e1 then return nil end
            local _, e2 = body:find("\r\n\r\n", e1 + 1, true)
            if not e2 then return nil end
            return body:sub(e2 + 1)
        end
        return body
    end

    -- ---- the session's end --------------------------------------------

    local function close_end(e)
        if e.fd then pcall(function() loop:del_fd(e.fd) end); e.fd = nil end
        if e.conn then pcall(function() e.conn:close() end); e.conn = nil end
        if e.lfd then pcall(function() loop:del_fd(e.lfd) end); e.lfd = nil end
        if e.lst then pcall(function() e.lst:close() end); e.lst = nil end
        if e.tft and media_hook.release then
            pcall(media_hook.release, e.sub, e.tft)
            e.tft = nil
        end
    end

    local function finish(s)
        if s.done then return end
        s.done = true
        if s.timer then loop:cancel(s.timer); s.timer = nil end
        close_end(s.mo)
        close_end(s.mt)
        if not s.err then
            s.passed = true
            st.passed = st.passed + 1
        end
        st.last = now()
        pending = pending - 1
        if pending <= 0 then
            if guard then loop:cancel(guard); guard = nil end
            finished()
        end
    end

    local function fail(s, msg, status)
        if s.done then return end
        s.err = msg
        if status then stats_.bump(st.by_status, status) end
        stats_.fail(st.stage, s.stage, msg)
        log.slog(s.mo.sub, "msrp", ("session %d FAILED at %s: %s"):format(s.n, s.stage, msg))
        -- Still release the dialog: the relay holds the session ids until a
        -- BYE (or their expiry), and the AGW a call.
        if s.acked_invite and not s.bye_sent then
            s.bye_sent = true
            io_.send(s.mo.sub, "mo", s.in_dialog(sip.BYE, "BYE", s.cseq + 1, s.branch .. "-bye"), "BYE")
        end
        finish(s)
    end

    -- ---- SIP: the INVITE, the answer, the ACK and the BYE ---------------

    local function offer_sdp(e, setup)
        local fam = e.sub.ue_addr:find(":", 1, true) and "IP6" or "IP4"
        local b = sdp.Builder():version()
            :origin("-", os.time(), 1, e.sub.ue_addr, fam)
            :name("-")
            :conn(e.sub.ue_addr, fam)
            :time()
            :media_name("message", e.port, "TCP/MSRP", "*")
            :attr_name("accept-types", M.cpim and "message/cpim text/plain" or "text/plain")
        if M.cpim then b:attr_name("accept-wrapped-types", "text/plain") end
        return b:attr_name("path", e.path)
            :attr_name("setup", setup)
            :attr(sdp.A_SENDRECV)
            :done()
    end

    -- The m=message stream of a description: its path (list) and setup, or
    -- nil and why not.
    local function stream_of(body)
        if not body or body == "" then return nil, "no SDP" end
        local ok, d = pcall(sdp.parse, body)
        if not ok then return nil, "unparseable SDP: " .. log.why(d) end
        if not d:has_media(sdp.M_MESSAGE) then return nil, "no m=message" end
        local m = d:media(sdp.M_MESSAGE)
        if m:rejected() then return nil, "m=message rejected (port 0)" end
        local path = m:attr_name("path")
        if path == "" then return nil, "m=message without a=path" end
        local setup = m:attr_name("setup")
        if setup == "" then setup = d:attr_name("setup") end
        return { path = path, setup = setup, addr = m.addr,
                 accept = m:attr_name("accept-types"),
                 wrapped = m:attr_name("accept-wrapped-types"),
                 max_size = tonumber(m:attr_name("max-size")) }
    end

    -- Whether a format-list (RFC 4975 8.6) admits a media type: "*",
    -- "type/*" or the type itself, parameters ignored.
    local function lists(list, t)
        for entry in (list or ""):gmatch("%S+") do
            entry = entry:lower():gsub(";.*", "")
            if entry == "*" or entry == t
               or (entry:sub(-2) == "/*" and t:sub(1, #entry - 1) == entry:sub(1, -2)) then
                return true
            end
        end
        return false
    end

    -- What this end may send, from the far end's m=message: CPIM if it is
    -- wanted and the peer takes message/cpim with text/plain inside, else
    -- bare text/plain, else nothing — an endpoint "MUST NOT send content of
    -- a type not signaled by the peer" (RFC 4975 8.6). Returns false when
    -- the peer takes neither.
    local function adopt(e, o)
        e.peer, e.max_size = o.path, o.max_size
        if M.cpim and lists(o.accept, "message/cpim")
           and (lists(o.wrapped, "text/plain") or lists(o.accept, "text/plain")) then
            e.cpim = true
        elseif lists(o.accept, "text/plain") then
            e.cpim = false
        else
            return false
        end
        return true
    end

    local function make_session(n, mo, mt)
        local s = {
            n = n, cseq = 1, stage = "invite", t = {},
            call_id  = ("m%d@%s"):format(n, mo.ue_addr),
            from_tag = ("mo%d"):format(n),
            to_tag   = ("mt%d"):format(n),
            branch   = ("z9hG4bKm%d"):format(n),
        }
        s.mo, s.mt = new_end(mo, "mo"), new_end(mt, "mt")
        s.callee   = mt.dial
        s.from_hdr = ("<%s>;tag=%s"):format(mo.impu, s.from_tag)
        s.to_hdr   = ("<%s>"):format(s.callee)
        -- ACK and BYE from the MO, along the dialog's route set
        function s.in_dialog(method, mname, cseq, branch)
            local b = wire.builder:request(method, s.target or s.callee)
            for _, r in ipairs(s.route or {}) do b:header(sip.H_ROUTE, r) end
            b:header(sip.H_VIA, ("SIP/2.0/UDP %s;branch=%s"):format(wire.ue_at(mo), branch))
                :header_u32(sip.H_MAX_FORWARDS, 70)
                :header(sip.H_FROM, s.from_hdr)
                :header(sip.H_TO, s.to_hdr)
                :header(sip.H_CALL_ID, s.call_id)
                :header(sip.H_CSEQ, ("%d %s"):format(cseq, mname))
                -- the P-CSCF finds the registration by it (see call_phase.lua)
                :header(sip.H_CONTACT, wire.contact(mo))
            return b:done()
        end
        return s
    end

    local function build_invite(s)
        local mo = s.mo.sub
        local b = io_.preload_route(wire.builder:request(sip.INVITE, s.callee), mo)
        b:header(sip.H_VIA, ("SIP/2.0/UDP %s;branch=%s"):format(wire.ue_at(mo), s.branch))
            :header_u32(sip.H_MAX_FORWARDS, 70)
            :header(sip.H_FROM, s.from_hdr)
            :header(sip.H_TO, s.to_hdr)
            :header(sip.H_CALL_ID, s.call_id)
            :header(sip.H_CSEQ, ("%d INVITE"):format(s.cseq))
            :header(sip.H_CONTACT, wire.contact(mo))
            :header(sip.H_P_PREFERRED_IDENTITY, ("<%s>"):format(mo.impu))
            :header(sip.H_ALLOW, "INVITE, ACK, CANCEL, BYE")
            :header(sip.H_CONTENT_TYPE, "application/sdp")
        return b:done(offer_sdp(s.mo, "actpass"))
    end

    -- ---- MSRP: frames on the connection ---------------------------------

    local function send_frame(e, w)
        local ok, err = pcall(function() e.conn:send(w, 1000) end)
        if not ok then return false, log.why(err) end
        return true
    end

    -- Send one message, chunked when it is larger than MSRP_CHUNK.
    local function send_message(s, e, n, size)
        local body, ctype, text = body_of(s, e, n, size)
        -- The whole message has to fit the far end's a=max-size (RFC 4975
        -- 8.6, TS 24.247 9.3.1.1): the large one is cut to fit, anything
        -- else that does not is a failure.
        local over = e.max_size and #body - e.max_size or 0
        if over > 0 then
            if not (size and size > over) then
                return fail(s, ("message %d is %d byte(s), over the far end's a=max-size %d")
                    :format(n, #body, e.max_size))
            end
            size = size - over
            body, ctype, text = body_of(s, e, n, size)
            st.clamped = (st.clamped or 0) + 1
        end
        local mid = msrp.new_tid()
        local far = (e == s.mo) and s.mt or s.mo
        far.expect = far.expect or {}
        far.expect[mid] = { text = text, t = now(), n = n }
        local total, off = #body, 0
        repeat
            local piece = body:sub(off + 1, off + M.chunk)
            local last = off + #piece >= total
            local tid = msrp.new_tid()
            local w = mb:request(tid, msrp.SEND)
                :header(msrp.H_TO_PATH, e.peer)
                :header(msrp.H_FROM_PATH, e.path)
                :header(msrp.H_MESSAGE_ID, mid)
                -- range-end "*": a chunk over 2048 octets is interruptible
                :header(msrp.H_BYTE_RANGE, ("%d-%s/%d"):format(off + 1,
                    #piece > 2048 and "*" or tostring(off + #piece), total))
                :header(msrp.H_CONTENT_TYPE, ctype)
                :done(last and "$" or "+", piece)
            e.txn[tid] = { t = now(), mid = mid }
            local ok, why = send_frame(e, w)
            if not ok then return fail(s, "SEND failed: " .. why) end
            st.chunks = st.chunks + 1
            off = off + #piece
        until off >= total
        e.sent = e.sent + 1
        st.sent = st.sent + 1
        if cfg.verbose then
            log.slog(e.sub, "-> MSRP SEND", ("%d byte(s) in %d chunk(s), Message-ID %s")
                :format(total, math.max(1, math.ceil(total / M.chunk)), mid))
        end
    end

    -- The bodiless SEND an active end with nothing to say yet opens with: it
    -- binds the connection to the session at the passive end (RFC 4975 5.4,
    -- RFC 6135 4.2.2). No body, so no Content-Type, and a 1-0/0 Byte-Range.
    local function send_bind(s, e)
        local tid = msrp.new_tid()
        local w = mb:request(tid, msrp.SEND)
            :header(msrp.H_TO_PATH, e.peer)
            :header(msrp.H_FROM_PATH, e.path)
            :header(msrp.H_MESSAGE_ID, msrp.new_tid())
            :header(msrp.H_BYTE_RANGE, "1-0/0")
            :done("$")
        e.txn[tid] = { t = now(), bind = true }
        local ok, why = send_frame(e, w)
        if not ok then return fail(s, "binding SEND failed: " .. why) end
    end

    local function send_all(s, e)
        for i = 1, M.messages do
            send_message(s, e, i)
            if s.done then return end
        end
        if M.size > 0 then send_message(s, e, M.messages + 1, M.size) end
    end

    local function want() return M.messages + (M.size > 0 and 1 or 0) end

    -- Both directions are complete: hold a moment, then release.
    local function release(s)
        if s.done or s.bye_sent then return end
        s.stage = "release"
        sarm(s, M.hold_ms, function()
            s.bye_sent = true
            s.t.bye = now()
            io_.send(s.mo.sub, "mo", s.in_dialog(sip.BYE, "BYE", s.cseq + 1, s.branch .. "-bye"), "BYE")
            sarm(s, M.t_ms, function() fail(s, "no 200 OK to the BYE") end)
        end)
    end

    local function progress(s)
        if s.done then return end
        if s.stage == "forward" and s.mt.got >= want() and s.mo.acked >= want() then
            s.stage = "back"
            send_all(s, s.mt)
            sarm(s, M.t_ms, function()
                fail(s, ("%d of %d message(s) MT -> MO, %d of %d 200 OK")
                    :format(s.mo.got, want(), s.mt.acked, want()))
            end)
        elseif s.stage == "back" and s.mo.got >= want() and s.mt.acked >= want() then
            release(s)
        end
    end

    local connected -- the connection is up at one end; below

    -- MSRP URI equality, RFC 4975 6.1: scheme, host and transport without
    -- regard to case, port exactly, session-id case-sensitive, userinfo
    -- ignored.
    local function same_uri(a, b)
        if a == b then return true end
        local oka, ua = pcall(msrp.parse_uri, a or "")
        local okb, ub = pcall(msrp.parse_uri, b or "")
        return oka and okb
            and ua.scheme:lower() == ub.scheme:lower()
            and ua.host:lower() == ub.host:lower()
            and ua.port == ub.port
            and ua.session_id == ub.session_id
            and ua.transport:lower() == ub.transport:lower()
    end

    -- A response to request f, on the connection it came in on (RFC 4975
    -- 7.2): To-Path the leftmost From-Path URI, the previous hop. None at
    -- all under Failure-Report: no, and no 200 under partial (7.1.4).
    local function respond(e, f, status)
        local fr = f:header("Failure-Report"):lower()
        if fr == "no" or (fr == "partial" and status == 200) then return end
        local w = mb:response(f.tid, status)
            :header(msrp.H_TO_PATH, msrp.path_uris(f:from_path())[1] or "")
            :header(msrp.H_FROM_PATH, e.path)
            :done("$")
        send_frame(e, w)
    end

    local function misaddressed(e, f)
        st.misaddressed = st.misaddressed + 1
        log.slog(e.sub, "MSRP", ("misaddressed %s: To-Path <%s>, expected <%s>")
            :format(f.is_request and f.method_name or tostring(f.status), f:to_path(), e.path))
    end

    -- A frame for this end. It has to be addressed to this end's path: one
    -- To-Path URI that matches it (RFC 4975 7.3). Through a relay that is
    -- what proves the relay rewrote To-Path.
    local function on_frame(s, e, f)
        local to = msrp.path_uris(f:to_path())
        local ours = #to == 1 and same_uri(to[1], e.path)
        if not f.is_request then
            if not ours then misaddressed(e, f) end
            local tx = e.txn[f.tid]
            if not tx then return end
            e.txn[f.tid] = nil
            if f.status ~= 200 then
                stats_.bump(st.refused, f.status)
                return fail(s, ("MSRP %d %s to a %sSEND"):format(f.status, f.comment,
                    tx.bind and "binding " or ""))
            end
            if tx.bind then return end
            st.kpi.rtt[#st.kpi.rtt + 1] = now() - tx.t
            -- One message is acknowledged when its last chunk is; that is the
            -- only transaction still open for it.
            local open = false
            for _, o in pairs(e.txn) do if o.mid == tx.mid then open = true break end end
            if not open then
                e.acked = e.acked + 1
                st.acked = st.acked + 1
            end
            return progress(s)
        end
        -- Not this session's: 481 and ignore it (RFC 4975 7.3). A REPORT
        -- never gets a response (7.1.2), not even that one.
        if not ours then
            misaddressed(e, f)
            if f.method ~= msrp.REPORT then respond(e, f, 481) end
            return
        end
        -- REPORT: nothing asked for one (Success-Report: no)
        if f.method == msrp.REPORT then return end
        -- An unknown method MUST get 501 (RFC 4975 12)
        if f.method ~= msrp.SEND then return respond(e, f, 501) end
        -- A 200 OK for every SEND (Failure-Report defaults to yes, RFC 4975
        -- 7.1.1)
        respond(e, f, 200)
        -- The first SEND on a connection this end accepted binds it to the
        -- session; only then may this end send (RFC 4975 5.4).
        if e.await_bind then
            e.await_bind = nil
            connected(s, e)
            if s.done then return end
        end
        -- Bodiless: the binding SEND, or a keep-alive. Nothing to deliver.
        if #f.body == 0 and f:content_type() == "" then return end
        local mid = f:message_id()
        local box = e.inbox[mid] or { parts = {}, got = 0 }
        e.inbox[mid] = box
        local bok, br = pcall(function() return f:byte_range() end)
        local first = bok and br.start or (box.got + 1)
        if bok and br.total and br.total > 0 then box.total = br.total end
        box.parts[#box.parts + 1] = { at = first, data = f.body }
        box.got = box.got + #f.body
        box.ctype = box.ctype or f:content_type()
        if f.cont ~= "$" then return end
        -- The last chunk: put the message back together by Byte-Range
        table.sort(box.parts, function(a, b) return a.at < b.at end)
        local pieces = {}
        for i, p in ipairs(box.parts) do pieces[i] = p.data end
        local body = table.concat(pieces)
        e.inbox[mid] = nil
        e.got = e.got + 1
        st.delivered = st.delivered + 1
        local exp = e.expect and e.expect[mid]
        if exp then
            st.kpi.delivery[#st.kpi.delivery + 1] = now() - exp.t
            e.expect[mid] = nil
        end
        if exp and text_of(body, box.ctype or "") == exp.text
           and (not box.total or box.total == #body) then
            st.verified = st.verified + 1
        else
            st.mismatch = st.mismatch + 1
            log.slog(e.sub, "MSRP", ("message %s arrived altered (%d byte(s)%s)")
                :format(mid, #body, exp and "" or ", unknown Message-ID"))
        end
        progress(s)
    end

    local function read_conn(s, e)
        local eof
        while true do
            local ok, d = pcall(function() return e.conn:recv(-1) end)
            if not ok then eof = log.why(d) break end
            if d.closed then eof = "closed by the peer" break end
            if d.timed_out then break end
            e.buf = e.buf .. d.data
        end
        while e.conn do
            local ok, n = pcall(msrp.frame_len, e.buf)
            if not ok then
                eof = "unparseable MSRP: " .. log.why(n)
                e.buf = ""
                break
            end
            if n == 0 then break end
            local frame = e.buf:sub(1, n)
            e.buf = e.buf:sub(n + 1)
            local pok, f = pcall(msrp.parse, frame)
            if pok then
                log.dump(("[%d] <- MSRP"):format(e.sub.i), frame)
                on_frame(s, e, f)
            else
                log.slog(e.sub, "MSRP", "ignoring an unparseable frame: " .. log.why(f))
            end
            if s.done then return end
        end
        if eof and not s.done then
            if e.fd then pcall(function() loop:del_fd(e.fd) end); e.fd = nil end
            pcall(function() e.conn:close() end)
            e.conn = nil
            if not s.bye_sent then fail(s, ("%s connection %s"):format(e.role:upper(), eof)) end
        end
    end

    local function attach(s, e, conn)
        e.conn, e.fd = conn, conn:fd()
        loop:add_fd(e.fd, net.NET_RD, function() read_conn(s, e) end)
    end

    -- The MO's connection is up: dialled by it, or accepted and bound by the
    -- far end's first SEND. Its messages go out now.
    function connected(s, e)
        if s.connected_at then return end
        s.connected_at = now()
        st.connected = st.connected + 1
        st.kpi.connect[#st.kpi.connect + 1] = s.connected_at - (s.t.ack or s.connected_at)
        s.stage = "forward"
        send_all(s, s.mo)
        if s.done then return end
        sarm(s, M.t_ms, function()
            fail(s, ("%d of %d message(s) MO -> MT, %d of %d 200 OK")
                :format(s.mt.got, want(), s.mo.acked, want()))
        end)
    end

    -- Listen on this end's path for the far end's connection.
    local function listen(s, e)
        local ok, lst = pcall(function() return net.StreamListener(e.sub.ue_addr, e.port) end)
        if not ok then return false, log.why(lst) end
        e.lst, e.lfd = lst, lst:fd()
        loop:add_fd(e.lfd, net.NET_RD, function()
            local aok, conn = pcall(function() return lst:accept(-1) end)
            if not (aok and conn) then return end
            -- One connection per session; a second one would be a relay
            -- opening a new one per frame, which the stats should show
            if e.conn then
                log.slog(e.sub, "MSRP", ("second connection from %s:%d")
                    :format(conn:peer_host(), conn:peer_port()))
                st.extra_conns = (st.extra_conns or 0) + 1
                pcall(function() conn:close() end)
                return
            end
            if cfg.verbose then
                log.slog(e.sub, "MSRP", ("accepted %s"):format(wire.hostport(conn:peer_host(), conn:peer_port())))
            end
            attach(s, e, conn)
            -- Passive: nothing goes out before the active end's first SEND
            -- has bound the connection (RFC 4975 5.4)
            if e == s.mo then
                e.await_bind = true
                sarm(s, M.t_ms, function()
                    fail(s, "the answerer connected but sent no SEND to bind the connection")
                end)
            end
        end)
        return true
    end

    -- Dial the far end's path from this end's own: RFC 4975 5.4 has the
    -- active end's connection carry the session both ways, and a relay finds
    -- it by the address and port of this end's path.
    local function dial(s, e)
        local u = msrp.parse_uri(msrp.path_uris(e.peer)[1])
        local t0 = now()
        local ok, conn = pcall(net.stream_connect, u.host, u.port, net.PROTO_TCP,
                               M.t_ms, e.sub.ue_addr, e.port)
        if not ok then return false, log.why(conn) end
        attach(s, e, conn)
        if cfg.verbose then
            log.slog(e.sub, "MSRP", ("connected to %s in %dms")
                :format(wire.hostport(u.host, u.port), now() - t0))
        end
        return true
    end

    -- The far end's address on the default bearer: one TCP filter, no ports.
    local function steer(e)
        local u = msrp.parse_uri(msrp.path_uris(e.peer)[1])
        if media_hook.program_tcp and u.host ~= e.sub.ue_addr then
            e.tft = media_hook.program_tcp(e.sub, u.host, "MSRP")
        end
    end

    -- ---- MO: the answer -----------------------------------------------

    local function on_answered(s, m)
        s.t.ok = now()
        st.kpi.setup[#st.kpi.setup + 1] = s.t.ok - s.t.invite
        st.established = st.established + 1
        s.to_hdr = m:header("To")
        s.target = wire.contact_uri(m) or s.callee
        s.route  = wire.route_set(m, true)
        s.acked_invite = true
        s.t.ack = now()
        io_.send(s.mo.sub, "mo", s.in_dialog(sip.ACK, "ACK", s.cseq, s.branch .. "-ack"), "ACK")

        s.stage = "sdp"
        local a, why = stream_of(m.body)
        if not a then return fail(s, "answer: " .. why) end
        if not adopt(s.mo, a) then
            return fail(s, ("answer: a=accept-types <%s> takes none of what the MO sends"):format(a.accept))
        end
        steer(s.mo)
        s.stage = "connect"
        if a.setup == "active" then
            -- The far end dials us
            stats_.bump(st.roles, "MO passive")
            local ok, err = listen(s, s.mo)
            if not ok then return fail(s, "cannot listen on the MO path: " .. err) end
            sarm(s, M.t_ms, function() fail(s, "the answerer never connected to the MO") end)
            return
        end
        stats_.bump(st.roles, "MO active")
        local ok, err = dial(s, s.mo)
        if not ok then return fail(s, "MO connect: " .. err) end
        connected(s, s.mo)
    end

    -- ---- MT: the offer ------------------------------------------------

    local function on_invite(sub, s, m)
        s.t.mt_invite = now()
        s.mt_req = m
        local o, why = stream_of(m.body)
        local e = s.mt
        if not o then
            io_.send(sub, "mt", wire.response(sub, m, { status = 488,
                reason = "Not Acceptable Here", to_tag = s.to_tag }), "488 Not Acceptable Here")
            return fail(s, "offer: " .. why)
        end
        -- Nothing in the offer this end could send: 488 (RFC 4975 8.6)
        if not adopt(e, o) then
            io_.send(sub, "mt", wire.response(sub, m, { status = 488,
                reason = "Not Acceptable Here", to_tag = s.to_tag }), "488 Not Acceptable Here")
            return fail(s, ("offer: a=accept-types <%s> takes none of what the MT sends"):format(o.accept))
        end
        steer(e)
        -- passive unless the offer leaves no choice (RFC 6135)
        local setup = (o.setup == "passive") and "active" or "passive"
        e.setup = setup
        if setup == "passive" then
            local ok, err = listen(s, e)
            if not ok then
                io_.send(sub, "mt", wire.response(sub, m, { status = 500,
                    reason = "Server Internal Error", to_tag = s.to_tag }), "500")
                return fail(s, "cannot listen on the MT path: " .. err)
            end
        end
        io_.send(sub, "mt", wire.response(sub, m, { status = 200, reason = "OK",
            to_tag = s.to_tag, body = offer_sdp(e, setup) }), "200 OK (MSRP answer)")
    end

    -- ---- dispatch ----------------------------------------------------

    -- Whether a request or response belongs to this phase: a Call-ID of one of
    -- its sessions.
    function P.owns(m)
        local ok, cid = pcall(function() return m:call_id() end)
        return ok and by_callid[cid] ~= nil
    end

    function P.request(sub, m)
        local s = by_callid[m:call_id()]
        if not s then
            return log.slog(sub, "msrp", ("%s for an unknown Call-ID; ignored"):format(m.method_name))
        end
        if m.method == sip.INVITE then
            if s.t.mt_invite then return end      -- retransmission
            return on_invite(sub, s, m)
        elseif m.method == sip.ACK then
            s.t.mt_ack = now()
            -- An MT that answered active dials once the ACK confirms the
            -- session (RFC 6135 leaves the moment to it)
            if s.mt.setup == "active" and not s.mt.conn and not s.done then
                stats_.bump(st.roles, "MT active")
                local ok, err = dial(s, s.mt)
                if not ok then return fail(s, "MT connect: " .. err) end
                -- Active, nothing to send yet: bind with an empty SEND
                send_bind(s, s.mt)
            elseif s.mt.setup == "passive" then
                stats_.bump(st.roles, "MT passive")
            end
            return
        elseif m.method == sip.BYE then
            io_.send(sub, "mt", wire.response(sub, m, { status = 200, reason = "OK",
                to_tag = s.to_tag }), "200 OK (BYE)")
            if not s.done and not s.bye_sent then
                fail(s, "released by the network (BYE)")
            end
            return
        end
        if cfg.verbose then
            log.slog(sub, "msrp", ("ignoring in-dialog %s"):format(m.method_name))
        end
    end

    function P.response(sub, m)
        local s = by_callid[m:call_id()]
        if not s or s.done then return end
        local okc, cs = pcall(function() return m:cseq() end)
        local meth = okc and cs.method or sip.M_UNKNOWN
        if meth == sip.BYE then
            if m.status >= 200 then
                st.released = st.released + 1
                st.kpi.release[#st.kpi.release + 1] = now() - (s.t.bye or now())
                finish(s)
            end
            return
        end
        if meth ~= sip.INVITE or m.status < 200 then return end
        if s.t.ok then return end                  -- 200 retransmission
        if m.status < 300 then return on_answered(s, m) end
        s.to_hdr = m:header("To")
        io_.send(s.mo.sub, "mo", s.in_dialog(sip.ACK, "ACK", s.cseq, s.branch), "ACK (non-2xx)")
        fail(s, ("%d %s"):format(m.status, m.reason), m.status)
    end

    -- ---- the run -----------------------------------------------------

    local function place(n, mo, mt)
        local s = make_session(n, mo, mt)
        by_callid[s.call_id] = s
        st.attempted = st.attempted + 1
        s.t.invite = now()
        st.first = st.first or s.t.invite
        if io_.send(mo, "mo", build_invite(s), ("INVITE (MSRP session %d -> %s)"):format(n, s.callee)) then
            sarm(s, M.t_ms, function() fail(s, "no final response to the INVITE") end)
        else
            fail(s, "INVITE send failed")
        end
    end

    function P.begin(done)
        finished = done
        st.pairs_total = math.floor(#subs / 2)
        local list = {}
        for p = 1, st.pairs_total do
            local mo, mt = subs[2 * p - 1], subs[2 * p]
            local ready = mo.registered and mt.registered
                and mo.sock and mt.sock and #(mo.svc_route or {}) > 0
            if ready then
                st.eligible = st.eligible + 1
                if not M.pairs or #list < M.pairs then
                    list[#list + 1] = { mo = mo, mt = mt }
                end
            end
        end
        if #list == 0 then
            log.banner(("MSRP — no session (%d/%d pair(s) eligible; a session needs BOTH ends registered with a Service-Route)")
                :format(st.eligible, st.pairs_total))
            return done()
        end
        log.banner(("MSRP — %d session(s) of %d eligible pair(s), %d message(s) each way%s%s")
            :format(#list, st.eligible, M.messages,
                    M.size > 0 and (" + %d bytes in %d-byte chunks"):format(M.size, M.chunk) or "",
                    M.sps > 0 and (" at %.1f/s"):format(M.sps) or " in one burst"))
        log.line("content", M.cpim and "message/cpim (text/plain)" or "text/plain")
        if M.size > 0 and M.chunk < 2048 then
            log.line("chunking", ("MSRP_CHUNK %d: RFC 4975 7.1.1 says SHOULD NOT cut chunks below 2048 octets")
                :format(M.chunk))
        end
        pending = #list
        -- Every step is bounded by MSRP_T_MS; the phase as a whole by the sum
        -- of its steps, plus the arrival spread.
        local spacing = M.sps > 0 and math.floor(1000 / M.sps) or 0
        guard = loop:after(spacing * #list + 6 * M.t_ms + M.hold_ms, function()
            guard = nil
            for _, s in pairs(by_callid) do
                if not s.done then
                    s.stage = "guard"
                    fail(s, "MSRP phase deadline")
                end
            end
        end)
        for i, p in ipairs(list) do
            if spacing > 0 and i > 1 then
                loop:after((i - 1) * spacing, function() place(i, p.mo, p.mt) end)
            else
                place(i, p.mo, p.mt)
            end
        end
    end

    function P.report()
        if st.attempted == 0 then return end
        log.banner(("MSRP — %d / %d session(s) passed (%d of %d structural pair(s) eligible)")
            :format(st.passed, st.attempted, st.eligible, st.pairs_total))
        log.line("established (200 OK)", ("%d / %d"):format(st.established, st.attempted))
        log.line("connected", ("%d / %d"):format(st.connected, st.attempted))
        if next(st.roles) then
            local parts = {}
            for k, v in pairs(st.roles) do parts[#parts + 1] = ("%s %d"):format(k, v) end
            table.sort(parts)
            log.line("connection roles", table.concat(parts, ", "))
        end
        log.line("messages", ("%d sent in %d chunk(s), %d delivered, %d verified, %d acknowledged")
            :format(st.sent, st.chunks, st.delivered, st.verified, st.acked))
        if st.mismatch > 0 then
            log.line("CONTENT MISMATCHES", ("%d — the received text differs from what was sent")
                :format(st.mismatch))
        end
        if st.misaddressed > 0 then
            log.line("MISADDRESSED FRAMES", ("%d — To-Path not this end's a=path (481)")
                :format(st.misaddressed))
        end
        if (st.clamped or 0) > 0 then
            log.line("cut to a=max-size", ("%d — the large message, to fit the far end"):format(st.clamped))
        end
        if (st.extra_conns or 0) > 0 then
            log.line("extra connections", ("%d — a second connection for a session"):format(st.extra_conns))
        end
        for _, e in ipairs(stats_.ranked(st.refused)) do
            print(("     MSRP %-40s %d"):format(("%d %s"):format(e.k, msrp.status_phrase(e.k)), e.n))
        end
        local nfail = stats_.total(st.stage)
        if nfail > 0 then
            log.line("failed", tostring(nfail))
            stats_.stages(STAGES, st.stage, 28)
        end
        for _, e in ipairs(stats_.ranked(st.by_status)) do
            print(("     SIP %-40s %d"):format(("%d %s"):format(e.k, sip.status_phrase(e.k)), e.n))
        end
        local k = st.kpi
        log.banner("MSRP latency (percentiles, not means — a mean hides the knee)")
        log.line("INVITE -> 200 OK", stats_.dist(stats_.summarize(k.setup), "ms"))
        log.line("ACK -> connected", stats_.dist(stats_.summarize(k.connect), "ms"))
        log.line("SEND -> delivered", stats_.dist(stats_.summarize(k.delivery), "ms"))
        log.line("SEND -> 200 OK", stats_.dist(stats_.summarize(k.rtt), "ms"))
        log.line("BYE -> 200 OK", stats_.dist(stats_.summarize(k.release), "ms"))
        print("   SEND -> delivered is one-way: both marks are readings of ONE clock.")
    end

    function P.throughput()
        if st.delivered == 0 or not st.first then return end
        local r, w = stats_.per_s(st.delivered, st.last, st.first)
        log.line("MSRP messages delivered", w > 0
            and ("%d in %.2fs  ->  %.1f/s"):format(st.delivered, w, r)
            or  ("%d"):format(st.delivered))
    end

    -- Every session that was offered set up, carried every message both ways
    -- intact and correctly addressed, and was released.
    function P.ok()
        return st.attempted == 0
            or (st.passed == st.attempted and st.mismatch == 0 and st.misaddressed == 0)
    end

    -- Whatever is still open when the loop stops.
    function P.collect()
        for _, s in pairs(by_callid) do
            close_end(s.mo)
            close_end(s.mt)
        end
    end

    return P
end

return M
