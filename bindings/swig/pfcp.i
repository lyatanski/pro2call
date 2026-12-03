/* SWIG interface for the PFCP codec — wraps the pfcpxx C++ facade
 * (bindings/cxx/inc/pfcpxx.hpp) into a Lua module named `pfcp`. Pure
 * value types plus a fluent Builder; no callbacks, so no directors.
 * Transport is the caller's: put the bytes on a net.UdpSocket (port
 * pfcp.PORT, 8805).
 *
 * Lua quick tour:
 *
 *   local pfcp = require("pfcp")
 *
 *   local wire = pfcp.Builder()
 *       :session(pfcp.MT_SESSION_ESTABLISHMENT_RESPONSE, cp_seid)
 *       :sequence(req.sequence)
 *       :put_node_id("10.0.0.2")
 *       :put_cause(pfcp.CAUSE_ACCEPTED)
 *       :put_fseid(up_seid, "10.0.0.2")
 *       :begin_group(pfcp.IE_CREATED_PDR)
 *           :put_u16(pfcp.IE_PDR_ID, 1)
 *           :put_fteid(teid, "10.0.0.2")
 *       :end_group()
 *       :done()
 *
 *   local m = pfcp.parse(wire)              -- raises on malformed input
 *   for _, pdr in ipairs(pfcp.list(m, pfcp.IE_CREATE_PDR)) do
 *       local f = pdr:child(pfcp.IE_PDI):child(pfcp.IE_FTEID):fteid()
 *       if f.ch then ... end                -- CHOOSE: the UP allocates
 *   end
 *
 * Every PFCP_* constant is exposed with the prefix stripped: message
 * types (pfcp.MT_HEARTBEAT_REQUEST), IE types (pfcp.IE_CREATE_PDR),
 * causes (pfcp.CAUSE_ACCEPTED), interfaces (pfcp.IF_ACCESS), Apply
 * Action bits (pfcp.AA_FORW), Outer Header Creation/Removal
 * (pfcp.OHC_GTPU_UDP_IPV4, pfcp.OHR_GTPU_UDP_IPV4), Node ID types
 * (pfcp.NODE_FQDN) and pfcp.PORT.
 *
 * The typed IE structs (Fteid, UeIp, Ohc, Sdf, Fseid, NodeId) also
 * come from tables: b:put_ue_ip(pfcp.ue_ip{ipv4 = "10.45.0.2", sd = true}).
 *
 * Deliberately no %template for any std::vector: SWIG's Lua runtime keys
 * wrapped types in a registry SHARED by every module in one lua_State
 * (see swig/sdp.i). IE lists are count()/at(i) pairs; pfcp.list()
 * turns one into a Lua array. */

%module pfcp

%{
#include "pfcpxx.hpp"
%}

#define API_EXPORT

%include <stdint.i>
%include <std_string.i>
%include <exception.i>

/* shared move-on-value-return typemap */
%include "common.i"

/* ---- exceptions: pfcp::Error / std::exception -> Lua error ---- */

%exception {
    try {
        $action
    } catch (const pfcp::Error& e) {
        SWIG_exception(SWIG_RuntimeError, e.what());
    } catch (const std::exception& e) {
        SWIG_exception(SWIG_RuntimeError, e.what());
    }
}

/* Error carries data but is only ever thrown, never constructed from a
 * script. */
%ignore pfcp::Error;

/* The backing vector is at()'s business. */
%ignore pfcp::Ies::ies;

/* The C headers are wrapped for their constants only: the zero-copy
 * structs and the C codec functions are what the facade replaces. */
%rename("$ignore", regextarget=1, %$isfunction) "^pfcp_";
%rename("$ignore", regextarget=1, %$isclass) "^pfcp_";

/* Drop the PFCP_ prefix from the constants: PFCP_IE_CREATE_PDR ->
 * pfcp.IE_CREATE_PDR. Names without it (the C++ facade) pass through
 * unchanged. */
%rename("%(regex:/^PFCP_(.+)$/\\1/)s") "";

/* SWIG's Lua runtime keys class metatables in the registry by the
 * UNSCOPED class name, so two modules loaded into one interpreter must
 * not both wrap a class of the same name — gtp has Ie and Fteid, sip
 * and diam have Msg and Builder, and the later module's objects would
 * dispatch into the earlier one's methods. Register unique names and
 * alias the plain ones back below. NodeId, Fseid, UeIp, Ohc and Sdf are
 * unique across the modules as they stand; check before adding another. */
%rename(PfcpMsg)     pfcp::Msg;
%rename(PfcpBuilder) pfcp::Builder;
%rename(PfcpIe)      pfcp::Ie;
%rename(PfcpIes)     pfcp::Ies;
%rename(PfcpFteid)   pfcp::Fteid;

/* ---- fluent returns must not orphan the owner ----------------------
 *
 * See the same block in swig/diam.i. Builder's setters return *this;
 * SWIG's default `out` typemap wraps that reference in a FRESH,
 * NON-owning userdata, so in the documented idiom
 *
 *     local b = pfcp.Builder():node(pfcp.MT_HEARTBEAT_REQUEST)
 *
 * the only owning handle is unreachable the moment node() returns and
 * the next GC frees the Builder mid-chain. Hand back the caller's own
 * userdata so ownership survives the chain. */
#ifdef SWIGLUA
%typemap(out) pfcp::Builder& %{
    lua_pushvalue(L, 1);
    SWIG_arg++;
%}
#endif

%include "pfcp.h"
%include "pfcp_ie.h"
%include "pfcp_msg.h"
%include "pfcpxx.hpp"

#ifdef SWIGLUA
%luacode %{
pfcp.Msg     = pfcp.PfcpMsg
pfcp.Builder = pfcp.PfcpBuilder
pfcp.Ie      = pfcp.PfcpIe
pfcp.Ies     = pfcp.PfcpIes
pfcp.Fteid   = pfcp.PfcpFteid

-- The typed IE structs from a table, so a call site sets only the
-- fields it needs. Unknown keys are an error rather than a silent
-- no-op: a typo'd `ipv44 = ...` would otherwise send no address.
local FIELDS = {
    node_id = { pfcp.NodeId, { type = true, addr = true } },
    fseid   = { pfcp.Fseid,  { seid = true, ipv4 = true, ipv6 = true } },
    fteid   = { pfcp.Fteid,  { teid = true, ipv4 = true, ipv6 = true,
                               ch = true, chid = true, choose_id = true,
                               v4 = true, v6 = true } },
    ue_ip   = { pfcp.UeIp,   { ipv4 = true, ipv6 = true, sd = true,
                               chv4 = true, chv6 = true,
                               ipv6_prefix_len = true } },
    ohc     = { pfcp.Ohc,    { desc = true, teid = true, ipv4 = true,
                               ipv6 = true, port = true } },
    sdf     = { pfcp.Sdf,    { flow_description = true, has_tos = true,
                               has_spi = true, has_flow_label = true,
                               has_filter_id = true, tos_mask = true,
                               spi = true, flow_label = true,
                               filter_id = true } },
}

for name, spec in pairs(FIELDS) do
    local ctor, fields = spec[1], spec[2]
    pfcp[name] = function(t)
        local o = ctor()
        for k, v in pairs(t or {}) do
            if not fields[k] then
                error("pfcp." .. name .. ": unknown field '" .. tostring(k)
                      .. "'", 2)
            end
            o[k] = v
        end
        return o
    end
end

-- An IE list (a Msg, or a grouped Ie's children) as a Lua array,
-- optionally only the IEs of one type. A grouped Ie is accepted as is.
function pfcp.list(x, ietype)
    if x.group then x = x:group() end
    local out = {}
    for i = 0, x:count() - 1 do
        local ie = x:at(i)
        if ietype == nil or ie.type == ietype then out[#out + 1] = ie end
    end
    return out
end
%}
#endif
