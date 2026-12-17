#!/usr/bin/env lua
--
-- pcscf_rereg.lua — a UE that restarts and registers again while the P-CSCF
-- still holds its registration, and whether the P-CSCF moves it to the new
-- IPsec tunnel (TS 33.203 7.4: after a successful authentication the P-CSCF
-- uses the new SAs and deletes the old ones).
--
-- Each subscriber, in turn:
--
--   1. registers: the initial REGISTER leaves unprotected from a port of its
--      own, the protected one from the protected port over ESP;
--   2. SUBSCRIBEs to reg over the tunnel, and checks that the NOTIFY the
--      S-CSCF sends back reaches it over that tunnel: a request to the UE,
--      which the P-CSCF sends over the tunnel of the contact it finds;
--   3. restarts: its SAs go, without a de-REGISTER, as when a phone restarts
--      its IMS stack;
--   4. registers again, with new SPIs, from the protected port it had or from
--      a new one, and checks the NOTIFY of a new subscription the same way;
--   5. de-registers over the new tunnel.
--
-- The subscribers differ in what they do at 4:
--
--   same   the same protected port, from which it is still registered
--   moved  a new protected port, the case TS 33.203 has a UE take
--
-- and in the port the initial REGISTER's Via and Contact name: the protected
-- one, as TS 24.229 5.1.1.2.1 has it, or with -unprot the unprotected one it
-- leaves from, as some UEs do. The P-CSCF tells contacts apart by the ports
-- they came from and name, so the two make it keep the registration and the
-- offer on one contact, or on two. same-unprot is kamailio issue #5121: the
-- 401 offers the new tunnel to the contact of the unprotected REGISTER, and
-- the protected one comes from the contact still registered.
--
-- A NOTIFY counts only when it comes over the tunnel the registration made:
-- the UE holds no other SAs, its kernel drops what comes over SAs it no
-- longer has, and a policy on the protected port drops what comes in clear.
-- The port it came from tells the tunnel's apart from the one the UE had
-- before the restart.
--
-- Every check prints a line; the exit status is the number that failed.
--
-- Environment (and ims/cfg.lua's IMS_* for the realm, the IMSI range and the
-- keys; subscriber i is IMS_IMSI + i - 1):
--   PCSCF_IP           the P-CSCF                             (default pcscf)
--   IMS_UE_IFACE       the interface whose address the UE uses (default eth0)
--   PCSCF_RR_UNPROT    the port subscriber 1's initial REGISTERs leave from;
--                      subscriber i's, the one i - 1 after it    (default 5060)
--   PCSCF_RR_PORT      the first protected port; each registration that needs
--                      a new one takes the next                  (default 5100)
--   PCSCF_RR_CASES     which subscribers run, in order
--                              (default "same moved same-unprot moved-unprot")
--   PCSCF_RR_T_MS      per-step deadline                         (default 5000)

package.path = ((arg and arg[0] or ""):match("^(.*)[/\\]") or ".") .. "/?.lua;" .. package.path

local net   = require("net")
local sip   = require("sip")
local ipsec = require("ipsec")
local cfg   = require("ims.cfg")
local ue    = require("ims.ue")
local wire  = require("ims.wire")
local register = require("ims.register")

local function env(k, d)
    local v = os.getenv(k)
    if v == nil or v == "" then return d end
    return v
end

local UNPROT = tonumber(env("PCSCF_RR_UNPROT", "5060"))
local next_port = tonumber(env("PCSCF_RR_PORT", "5100"))
local T_MS   = tonumber(env("PCSCF_RR_T_MS", "5000"))
local CASES  = {}
for w in env("PCSCF_RR_CASES", "same moved same-unprot moved-unprot"):gmatch("%S+") do
    local how, contact = w:match("^(%a+)(.*)$")
    if (how ~= "same" and how ~= "moved") or (contact ~= "" and contact ~= "-unprot") then
        io.stderr:write(("PCSCF_RR_CASES: %q is not same or moved, with or without -unprot\n"):format(w))
        os.exit(2)
    end
    CASES[#CASES + 1] = { name = w, moved = how == "moved", unprot = contact ~= "" }
end
-- each subscriber its own block of SPIs (ims/cfg.lua's spis)
cfg.nsubs = #CASES

local UE_ADDR = net.if_addr4(env("IMS_UE_IFACE", "eth0"))
if UE_ADDR == "" then io.stderr:write("no IPv4 address on IMS_UE_IFACE\n"); os.exit(2) end
local PCSCF = net.Resolver():resolve4(env("PCSCF_IP", "pcscf"))

-- ---- reporting ----------------------------------------------------------

local failed, passed = 0, 0
local function check(ok, what, detail)
    if ok then
        passed = passed + 1
        print(("  ok    %s"):format(what))
    else
        failed = failed + 1
        print(("  FAIL  %s%s"):format(what, detail and ("  (" .. detail .. ")") or ""))
    end
    io.stdout:flush()
    return ok
end
local function note(s) print(("        %s"):format(s)); io.stdout:flush() end

local xfrm = ipsec.Xfrm()

-- ---- the wire -----------------------------------------------------------

-- One message off the front of a stream buffer (RFC 3261 18.3), or nil and
-- the buffer while it is short
local function frame(buf)
    buf = buf:sub(buf:match("^[\r\n]*()"))
    local he = buf:find("\r\n\r\n", 1, true)
    if not he then return nil, buf end
    local cl = buf:sub(1, he + 1):match("\r\n[Cc][Oo][Nn][Tt][Ee][Nn][Tt]%-[Ll][Ee][Nn][Gg][Tt][Hh]%s*:%s*(%d+)")
        or buf:sub(1, he + 1):match("\r\n[Ll]%s*:%s*(%d+)")
    local total = he + 3 + (tonumber(cl) or 0)
    if #buf < total then return nil, buf end
    return buf:sub(1, total), buf:sub(total + 1)
end

-- Send to where a message came from: back over its connection, or to its
-- address
local function answer(sub, src, data)
    if src.conn then
        src.conn:send(data, 1000)
    else
        sub.sock:sendto(data, src.host, src.port)
    end
end

-- What arrives at the UE's protected port, over UDP or over a connection the
-- P-CSCF opens to it: a request over 1300 bytes, a reg-event NOTIFY with its
-- reginfo, leaves the P-CSCF over TCP (udp_mtu_try_proto), from the same
-- protected client port
local function next_message(sub, sock, ms)
    local deadline = net.now_ms() + ms
    while true do
        if sub.tcp and sock == sub.sock then
            local t = sub.tcp
            local c = t.lst:accept(-1)
            while c do
                t.conns[#t.conns + 1] = { conn = c, buf = "", host = c:peer_host(),
                                          port = c:peer_port() }
                c = t.lst:accept(-1)
            end
            for _, cn in ipairs(t.conns) do
                local okr, sd = pcall(function() return cn.conn:recv(-1) end)
                if okr and not sd.timed_out and not sd.closed then
                    cn.buf = cn.buf .. sd.data
                end
                local msg
                msg, cn.buf = frame(cn.buf)
                if msg then
                    return { data = msg, host = cn.host, port = cn.port, conn = cn.conn }
                end
            end
        end
        local left = deadline - net.now_ms()
        if left <= 0 then return nil end
        local dg = sock:recv(math.min(left, 20))
        if not dg.timed_out then return { data = dg.data, host = dg.host, port = dg.port } end
    end
end

-- Every SIP message that reaches sock within ms, handed to on_msg until it
-- returns a value, which is returned. Requests it does not want are answered
-- 200 (a NOTIFY of an earlier subscription, say) so that nothing retransmits
-- into the next step.
local function await(sub, sock, ms, on_msg)
    local deadline = net.now_ms() + ms
    while true do
        local left = deadline - net.now_ms()
        if left <= 0 then return nil end
        local src = next_message(sub, sock, left)
        if not src then return nil end
        local ok, m = pcall(sip.parse, src.data)
        if ok then
            local r = on_msg(m, src)
            if r ~= nil then return r end
            if m.request and m.method ~= sip.ACK then
                answer(sub, src, wire.response(sub, m, { status = 200, reason = "OK",
                    to_tag = "ue" }))
            end
        end
    end
end

-- The response to the request with CSeq number cseq, skipping provisionals
local function final_for(sub, sock, cseq)
    return await(sub, sock, T_MS, function(m)
        if m.request or m.status < 200 then return nil end
        local okc, cs = pcall(function() return m:cseq() end)
        if okc and cs.number == cseq then return m end
    end)
end

-- ---- registration -------------------------------------------------------

-- A REGISTER whose Via names the protected port but whose response comes back
-- to the port it left from: rport (RFC 3581), as the initial REGISTER of a UE
-- that has not set up its SAs yet
local function build_register(sub, authz, sec_name, sec_hdr, expires, rport)
    local m = register.build(sub, authz, sec_name, sec_hdr, expires)
    if rport then
        m = m:gsub("(\r\nVia: SIP/2%.0/UDP [^;\r\n]+);", "%1;rport;", 1)
    end
    return m
end

-- The REGISTER over the SAs: Security-Verify mirrors the Security-Server, and
-- Security-Client repeats the offer, as TS 24.229 5.1.1.5.1 has a UE do -- the
-- P-CSCF keeps the offer from the two on a contact it has not seen
local function protected_register(sub, authz, ch, offer, expires)
    local m = register.build(sub, authz, "Security-Verify", ch.ss_raw, expires)
    return (m:gsub("\r\nSecurity%-Verify:", "\r\nSecurity-Client: " ..
        offer:gsub("%%", "%%%%") .. "\r\nSecurity-Verify:", 1))
end

-- REGISTER -> 401 -> SAs -> protected REGISTER -> 200 OK. sub.sock is the
-- protected port's socket, unprot the one the initial REGISTER leaves from.
local function do_register(sub, unprot, case)
    sub.cseq = sub.cseq + 1
    local offer = register.security_client(sub)
    local port = sub.port_uc
    if case.unprot then sub.port_uc = unprot:local_port() end
    local first = build_register(sub, register.advertise(sub), "Security-Client",
        offer, nil, true)
    sub.port_uc = port
    unprot:sendto(first, PCSCF, cfg.pcscf_port)
    local r401 = final_for(sub, unprot, sub.cseq)
    if not r401 then return nil, "no answer to the initial REGISTER" end
    if r401.status ~= 401 then
        return nil, ("initial REGISTER answered %d %s"):format(r401.status, r401.reason)
    end
    local ch = register.parse_challenge(r401)
    if not register.offers_ipsec(ch) then return nil, "401 without a Security-Server" end
    local keys = register.verify_aka(ch)

    local e = ipsec.Esp()
    e.ue,      e.pcscf   = sub.ue_addr, sub.pcscf
    e.port_uc, e.port_us = sub.port_uc, sub.port_uc
    e.spi_uc,  e.spi_us  = sub.spi_uc, sub.spi_us
    e.port_pc, e.port_ps = ch.p_port_c, ch.p_port_s
    e.spi_pc,  e.spi_ps  = ch.p_spi_c, ch.p_spi_s
    e.auth_key = keys.ik
    local bad = e:establish(xfrm)
    sub.esp, sub.ch, sub.offer = e, ch, offer
    if bad > 0 then return nil, ("%d of 8 IPsec operations refused"):format(bad) end
    note(("tunnel: UE port %d, SPIs %d/%d; P-CSCF ports %d/%d, SPIs %d/%d")
        :format(sub.port_uc, sub.spi_uc, sub.spi_us, ch.p_port_c, ch.p_port_s,
                ch.p_spi_c, ch.p_spi_s))

    sub.cseq = sub.cseq + 1
    sub.authz = register.digest(sub, ch, keys)
    sub.sock:sendto(protected_register(sub, sub.authz, ch, offer), PCSCF, ch.p_port_s)
    local r200 = final_for(sub, sub.sock, sub.cseq)
    if not r200 then return nil, "no answer to the protected REGISTER" end
    if r200.status ~= 200 then
        return nil, ("protected REGISTER answered %d %s"):format(r200.status, r200.reason)
    end
    sub.svc_route = wire.service_route(r200)
    return true
end

-- The restart: the SAs go, the registration stays at the P-CSCF
local function crash(sub)
    sub.esp:release(xfrm)
    sub.esp = nil
    sub.gen = sub.gen + 1
    sub.spi_uc, sub.spi_us = cfg.spis(sub.idx, sub.gen)
    sub.reg, sub.auth = sip.Registration(), sip.AuthChallenge()
end

-- ---- a request to the UE ------------------------------------------------

-- SUBSCRIBE reg over the tunnel, then wait for this subscription's NOTIFY.
-- Returns the port the NOTIFY came from, or nil and why.
local function notify_port(sub, tag)
    local call_id = ("rr-%s-%s@%s"):format(tag, sub.imsi, sub.ue_addr)
    sub.cseq = sub.cseq + 1
    local b = wire.builder:request(sip.SUBSCRIBE, sub.impu)
    b:header(sip.H_ROUTE, ("<sip:orig@%s;lr>"):format(wire.hostport(PCSCF, sub.ch.p_port_s)))
    for _, r in ipairs(sub.svc_route or {}) do b:header(sip.H_ROUTE, r) end
    b:header(sip.H_VIA, ("SIP/2.0/UDP %s;branch=z9hG4bK-rr-%s-%d")
                        :format(wire.ue_at(sub), tag, sub.cseq))
        :header_u32(sip.H_MAX_FORWARDS, 70)
        :header(sip.H_FROM, ("<%s>;tag=rr-%s"):format(sub.impu, tag))
        :header(sip.H_TO, ("<%s>"):format(sub.impu))
        :header(sip.H_CALL_ID, call_id)
        :header(sip.H_CSEQ, ("%d SUBSCRIBE"):format(sub.cseq))
        :header(sip.H_CONTACT, wire.contact(sub))
        :header(sip.H_P_PREFERRED_IDENTITY, ("<%s>"):format(sub.impu))
        :header(sip.H_EVENT, "reg")
        :header(sip.H_ACCEPT, "application/reginfo+xml")
        :header_u32(sip.H_EXPIRES, 600)
    sub.sock:sendto(b:done(), PCSCF, sub.ch.p_port_s)

    local accepted, from
    await(sub, sub.sock, T_MS, function(m, dg)
        if m:call_id() ~= call_id then return nil end
        if not m.request then
            if m.status >= 200 then accepted = m.status end
            return nil
        end
        if m.method ~= sip.NOTIFY then return nil end
        from = dg.port
        answer(sub, dg, wire.response(sub, m, { status = 200, reason = "OK",
            to_tag = "ue", record_route = false }))
        return true
    end)
    if from then return from end
    if not accepted then return nil, "neither the SUBSCRIBE's answer nor its NOTIFY arrived" end
    return nil, ("SUBSCRIBE answered %d, no NOTIFY arrived"):format(accepted)
end

-- The UE has one protected port for both roles (ims/register.lua's
-- security_client), so the P-CSCF can send to it from either of the tunnel's
-- ports: its client port, or its server port, as to a UE's client port
local function check_mt(sub, tag, old)
    local port, why = notify_port(sub, tag)
    if not port then return check(false, "NOTIFY over the tunnel", why) end
    if port == sub.ch.p_port_c or port == sub.ch.p_port_s then
        return check(true, "NOTIFY over the tunnel")
    end
    if old and (port == old.p_port_c or port == old.p_port_s) then
        why = ("from port %d, of the tunnel it had before the restart"):format(port)
    else
        why = ("from port %d, not one of the tunnel's, %d and %d")
            :format(port, sub.ch.p_port_c, sub.ch.p_port_s)
    end
    return check(false, "NOTIFY over the tunnel", why)
end

-- ---- one subscriber -----------------------------------------------------

-- Only ESP into the protected port: a policy below the tunnel's own (Esp's,
-- by port pair) for anything from the P-CSCF to it, so that what the
-- P-CSCF sends there in clear, from a port no SA of the UE covers, is dropped
-- as it is by a UE, instead of read as if it came over the tunnel
local CATCH_PRIORITY = 1000
local function esp_only(port)
    local p = ipsec.Policy()
    p.src, p.src_prefix = PCSCF, 32
    p.dst, p.dst_prefix = UE_ADDR, 32
    p.dport    = port
    p.dir      = ipsec.DIR_IN
    p.action   = ipsec.ALLOW
    p.priority = CATCH_PRIORITY
    p.has_tmpl = true
    p.tmpl_proto = ipsec.PROTO_ESP
    p.tmpl_mode  = ipsec.TRANSPORT
    xfrm:policy_add(p)
end
local function esp_only_off(port)
    local id = ipsec.PolicyId()
    id.src, id.src_prefix = PCSCF, 32
    id.dst, id.dst_prefix = UE_ADDR, 32
    id.dport = port
    id.dir   = ipsec.DIR_IN
    pcall(function() xfrm:policy_del(id) end)
end

-- The protected port: UDP, and a TCP listener for what the P-CSCF sends
-- over TCP
local function open_port(sub)
    sub.sock = net.UdpSocket(UE_ADDR, sub.port_uc)
    sub.tcp = { lst = net.StreamListener(UE_ADDR, sub.port_uc), conns = {} }
    esp_only(sub.port_uc)
end

local function close_port(sub)
    esp_only_off(sub.port_uc)
    if sub.tcp then
        for _, cn in ipairs(sub.tcp.conns) do pcall(function() cn.conn:close() end) end
        sub.tcp.lst:close()
        sub.tcp = nil
    end
    if sub.sock then sub.sock:close(); sub.sock = nil end
end

local function run(case, sub, unprot)
    print(("== %s: the UE registers again from %s; its initial REGISTER names the %s port")
        :format(case.name, case.moved and "a new protected port"
                or "the protected port it is registered from",
                case.unprot and "unprotected" or "protected"))
    sub.port_uc = next_port
    next_port = next_port + 1
    open_port(sub)

    local ok, why = do_register(sub, unprot, case)
    if not check(ok, "first registration", why) then return end
    check_mt(sub, "1")
    local old = sub.ch

    crash(sub)
    note("restarted: SAs removed, no de-REGISTER")
    if case.moved then
        close_port(sub)
        sub.port_uc = next_port
        next_port = next_port + 1
        open_port(sub)
    end

    ok, why = do_register(sub, unprot, case)
    if check(ok, "registration after the restart", why) then
        check_mt(sub, "2", old)
        sub.cseq = sub.cseq + 1
        sub.sock:sendto(protected_register(sub, sub.authz, sub.ch, sub.offer, 0),
            PCSCF, sub.ch.p_port_s)
        local r = final_for(sub, sub.sock, sub.cseq)
        check(r and r.status == 200, "de-registration over the new tunnel",
            r and ("%d %s"):format(r.status, r.reason) or "no answer")
    end
end

for i, case in ipairs(CASES) do
    local sub = ue.new(i)
    sub.ue_addr, sub.pcscf = UE_ADDR, PCSCF
    local unprot = net.UdpSocket(UE_ADDR, UNPROT + i - 1)
    local ok, err = pcall(run, case, sub, unprot)
    if not ok then check(false, case.name .. " ran to the end", tostring(err)) end
    if sub.esp then sub.esp:release(xfrm) end
    close_port(sub)
    unprot:close()
end

print(("%d passed, %d failed"):format(passed, failed))
os.exit(failed)
