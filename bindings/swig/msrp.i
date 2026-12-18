/* SWIG interface for the MSRP codec — wraps the msrpxx C++ facade
 * (bindings/cxx/inc/msrpxx.hpp) over the C codec (msrp/) into a Lua
 * module named `msrp`. Pure value types plus a fluent Builder; no
 * callbacks, so no directors, and no socket: scripts carry the bytes
 * over a net stream connection themselves.
 *
 * Lua quick tour — one SEND and its 200 over a TCP connection:
 *
 *   local msrp = require("msrp")
 *
 *   local tid  = msrp.new_tid()
 *   local wire = msrp.Builder()
 *       :request(tid, msrp.SEND)
 *       :header(msrp.H_TO_PATH, peer_uri)          -- To-Path first,
 *       :header(msrp.H_FROM_PATH, my_uri)          -- From-Path second
 *       :header(msrp.H_MESSAGE_ID, "m1")
 *       :header(msrp.H_BYTE_RANGE, "1-5/5")
 *       :header(msrp.H_CONTENT_TYPE, "text/plain") -- MIME headers last
 *       :done("$", "hello")
 *
 *   -- receive side: the socket delivers arbitrary pieces of the stream
 *   rx = rx .. data
 *   local n = msrp.frame_len(rx)                   -- 0 = not all there
 *   while n > 0 do
 *       local f = msrp.parse(rx:sub(1, n))
 *       rx = rx:sub(n + 1)
 *       if f.is_request and f.method == msrp.SEND then
 *           print(f.tid, f.cont, f.body, f:byte_range().total)
 *       end
 *       n = msrp.frame_len(rx)
 *   end
 *
 * Methods and header fields are enum constants (msrp.SEND,
 * msrp.H_TO_PATH, ...), resolved during the parse; an extension header
 * arrives as H_OTHER and is reachable by f:header("X-Whatever").
 *
 * Bodies are byte strings throughout. std_string.i maps std::string
 * with its length, so a binary chunk (an image, a CPIM wrapper around
 * one) survives with embedded NULs intact — test_msrp_bindings.lua
 * asserts exactly that.
 *
 * Deliberately no %template for any std::vector: SWIG's Lua runtime
 * keys wrapped types in a registry SHARED by every module in one
 * lua_State, so a second module declaring std::vector<std::string>
 * under a different name fights with sip.i's StringList over the same
 * C++ type. A path's URIs come out through path_count()/path_at(), and
 * msrp.path_uris() below turns that into a plain Lua array.
 */

%module msrp

%{
#include "msrpxx.hpp"
%}

#define API_EXPORT

%include <stdint.i>
%include <std_string.i>
%include <exception.i>

/* shared move-on-value-return typemap */
%include "common.i"

/* ---- exceptions: msrp::Error / std::exception -> Lua error ---- */

%exception {
    try {
        $action
    } catch (const msrp::Error& e) {
        SWIG_exception(SWIG_RuntimeError, e.what());
    } catch (const std::exception& e) {
        SWIG_exception(SWIG_RuntimeError, e.what());
    }
}

/* Error carries data but is only ever thrown, never constructed from a
 * script. */
%ignore msrp::Error;

/* Scripts walk headers via header_count()/header_at()/header(); the
 * backing vector stays an implementation detail. */
%ignore msrp::Frame::hdrs;

/* SWIG's Lua runtime keys class metatables in the registry by the
 * UNSCOPED class name, so two modules loaded into one interpreter must
 * not both wrap a class of the same name — the later module's objects
 * would dispatch into the earlier one's methods with no warning at
 * build or load time. sip already wraps Header, Uri and Builder (and
 * sdp/diam/pfcp/json more Builders), so every class here registers
 * under an Msrp prefix and is aliased back to its plain name below;
 * scripts keep writing msrp.Builder(). Frame, ByteRange and
 * StatusHeader are unique today but take the prefix too, so the next
 * module to add one cannot collide. test_msrp_coexist.lua loads every
 * module into one interpreter and is what catches a regression. */
%rename(MsrpFrame)        msrp::Frame;
%rename(MsrpBuilder)      msrp::Builder;
%rename(MsrpHeader)       msrp::Header;
%rename(MsrpUri)          msrp::Uri;
%rename(MsrpByteRange)    msrp::ByteRange;
%rename(MsrpStatusHeader) msrp::StatusHeader;

/* ---- fluent returns must not orphan the owner ----------------------
 *
 * See the same block in swig/sip.i and swig/sdp.i. Builder's setters
 * return *this; SWIG's default `out` typemap wraps that reference in a
 * FRESH, NON-owning userdata, so in the documented idiom
 *
 *     local b = msrp.Builder():request(tid, msrp.SEND)
 *
 * the only owning handle is unreachable the moment request() returns
 * and the next GC frees the Builder mid-chain. Hand back the caller's
 * own userdata so ownership survives the chain. */
#ifdef SWIGLUA
%typemap(out) msrp::Builder& %{
    lua_pushvalue(L, 1);
    SWIG_arg++;
%}
#endif

%include "msrpxx.hpp"

#ifdef SWIGLUA
%luacode %{
msrp.Frame        = msrp.MsrpFrame
msrp.Builder      = msrp.MsrpBuilder
msrp.Header       = msrp.MsrpHeader
msrp.Uri          = msrp.MsrpUri
msrp.ByteRange    = msrp.MsrpByteRange
msrp.StatusHeader = msrp.MsrpStatusHeader

-- A To-Path/From-Path/Use-Path value as a plain 1-based array of its
-- URI strings: the first To-Path entry is the next hop, the last one
-- the final recipient.
function msrp.path_uris(value)
    local out = {}
    for i = 0, msrp.path_count(value) - 1 do
        out[i + 1] = msrp.path_at(value, i)
    end
    return out
end
%}
#endif
