#ifndef PFCPXX_HPP
#define PFCPXX_HPP

#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "pfcp.h"
#include "pfcp_ie.h"
#include "pfcp_msg.h"

/* pfcpxx — C++ facade over the C PFCP codec (pfcp/inc/pfcp.h, the typed
 * IE values in pfcp/inc/pfcp_ie.h and the generated pfcp_msg.h constants),
 * written to be wrapped by SWIG (bindings/swig/pfcp.i) and driven from a
 * scripting language. Same rules as the other facades:
 *
 *   - value types: Msg/Ie own copies of everything, so nothing borrows
 *     from the wire buffer;
 *   - human-format fields: addresses are literal strings ("10.0.0.1",
 *     "2001:db8::1"), an FQDN Node ID is dotted text;
 *   - errors are exceptions (pfcp::Error), never return codes.
 *
 * PFCP has no dictionary that says which IE types are grouped, so
 * children are parsed on demand: ie:group() reads the value as an IE
 * list, ie:child(type) is group():find(type).
 *
 * SEIDs are uint64 on the wire but a Lua 5.1 number holds 53 bits
 * exactly: a SEID above 2^53 does not survive the trip to a script. */

namespace pfcp
{

/* Every failure surfaces as one of these; code() keeps the PFCP_E_*
 * value that caused it. */
class Error : public std::runtime_error
{
  public:
    explicit Error(const std::string& what, int code = 0)
        : std::runtime_error(what), code_(code)
    {
    }
    int code() const
    {
        return code_;
    }

  private:
    int code_;
};

/* ---- typed IE values (§8.2), the pfcp_ie.h structs in script form.
 *      An empty address string means that family is absent. ---- */

/* Node ID (§8.2.38). type is NODE_IPV4/NODE_IPV6/NODE_FQDN; addr is
 * the literal address or the dotted FQDN. */
struct NodeId {
    int         type = PFCP_NODE_IPV4;
    std::string addr;
};

/* F-SEID (§8.2.37). */
struct Fseid {
    uint64_t    seid = 0;
    std::string ipv4, ipv6;
};

/* F-TEID (§8.2.3). With ch set the UP function allocates: teid and the
 * addresses are absent, v4/v6 say which family to choose, and chid +
 * choose_id make PDRs that share the id share the F-TEID. Otherwise
 * v4/v6 follow ipv4/ipv6 and are ignored on encode. */
struct Fteid {
    uint32_t    teid = 0;
    std::string ipv4, ipv6;
    bool        ch = false, chid = false;
    uint8_t     choose_id = 0;
    bool        v4 = false, v6 = false;
};

/* UE IP Address (§8.2.62). sd: in a PDI, true = destination address. */
struct UeIp {
    std::string ipv4, ipv6;
    bool        sd   = false;
    bool        chv4 = false, chv6 = false;
    uint8_t     ipv6_prefix_len = 0;
};

/* Outer Header Creation (§8.2.56). desc is an OHC_* mask; teid for the
 * GTP-U variants, port for the UDP ones. */
struct Ohc {
    uint16_t    desc = 0;
    uint32_t    teid = 0;
    std::string ipv4, ipv6;
    uint16_t    port = 0;
};

/* SDF Filter (§8.2.5). An empty flow_description is absent; the other
 * optional fields carry a has_* flag. */
struct Sdf {
    std::string flow_description;
    bool        has_tos = false, has_spi = false;
    bool        has_flow_label = false, has_filter_id = false;
    uint16_t    tos_mask = 0;
    uint32_t    spi = 0, flow_label = 0, filter_id = 0;
};

class Ies;

/* One IE: its type and the bare value bytes. The typed accessors decode
 * the value and throw Error when it does not fit. */
struct Ie {
    uint16_t    type = 0;
    std::string data;

    /* Grouped IE: the value parsed as an IE list. Throws if it is not
     * one. */
    Ies  group() const;
    Ie   child(uint16_t type) const; /* group().find(type) */
    bool has_child(uint16_t type) const;

    /* Vendor-specific IE (type >= 32768): Enterprise ID and the rest. */
    bool        vendor() const;
    uint16_t    enterprise() const;
    std::string vendor_data() const;

    uint8_t     u8() const;
    uint16_t    u16() const;
    uint32_t    u32() const;
    uint64_t    u64() const;
    std::string str() const
    {
        return data;
    }

    uint8_t  cause() const;        /* Cause */
    uint8_t  iface() const;        /* Source/Destination Interface */
    uint16_t apply_action() const; /* AA_* mask */
    NodeId   node_id() const;
    Fseid    fseid() const;
    Fteid    fteid() const;
    UeIp     ue_ip() const;
    Ohc      ohc() const;
    Sdf      sdf() const;
};

/* An IE list: a message's top level or a grouped IE's children. find()
 * and the shortcuts take the first IE of a type; count_of()/nth() reach
 * the repeated ones (Create PDR, Created PDR, ...). */
class Ies
{
  public:
    int count() const
    {
        return (int)ies.size();
    }
    Ie   at(int i) const; /* 0-based; throws on range */
    bool has(uint16_t type) const;
    Ie   find(uint16_t type) const; /* throws if absent */
    int  count_of(uint16_t type) const;
    Ie   nth(uint16_t type, int i) const; /* i-th IE of type, 0-based */

    uint8_t     u8(uint16_t type) const;
    uint16_t    u16(uint16_t type) const;
    uint32_t    u32(uint16_t type) const;
    uint64_t    u64(uint16_t type) const;
    std::string str(uint16_t type) const;

    std::vector<Ie> ies;
};

/* A parsed message. has_seid tells session messages (types 50-57) from
 * node ones; size is the bytes this message took, so a Follow On (fo)
 * bundle is walked with parse(wire:sub(m.size + 1)). */
class Msg : public Ies
{
  public:
    uint8_t  type     = 0;
    bool     has_seid = false;
    uint64_t seid     = 0;
    uint32_t sequence = 0;
    bool     fo       = false;
    bool     mp       = false;
    uint8_t  priority = 0;
    int      size     = 0;

    bool    request() const; /* a request, not a response */
    uint8_t cause() const;   /* the Cause IE; throws if absent */
};

/* Parse the first message in wire; throws Error on anything but a
 * complete, well-formed message. */
Msg parse(const std::string& wire);

/* Builds one message into an internal buffer; done() backfills the
 * length and returns the wire bytes. node()/session() start a message,
 * the put_* calls add IEs, begin_group()/end_group() nest them.
 *
 * Calls chain: Builder():session(MT_..., seid):sequence(n):put_...:done(). */
class Builder
{
  public:
    Builder();

    Builder& node(uint8_t type);
    Builder& session(uint8_t type, uint64_t seid);

    Builder& sequence(uint32_t seq);
    Builder& priority(uint8_t prio); /* session messages only; sets MP */
    Builder& fo(bool on = true);

    Builder& put_raw(uint16_t type, const std::string& data);
    Builder& put_u8(uint16_t type, uint8_t v);
    Builder& put_u16(uint16_t type, uint16_t v);
    Builder& put_u32(uint16_t type, uint32_t v);
    Builder& put_u64(uint16_t type, uint64_t v);
    Builder& put_vendor(uint16_t type, uint16_t enterprise,
                        const std::string& data);

    Builder& put_cause(uint8_t cause);
    /* Source or Destination Interface (type picks which). */
    Builder& put_interface(uint16_t type, uint8_t iface);
    Builder& put_apply_action(uint16_t aa);
    /* A literal IPv4/IPv6 address, else an FQDN. */
    Builder& put_node_id(const std::string& addr);
    Builder& put_node_id(const NodeId& n);
    Builder& put_fseid(uint64_t seid, const std::string& ipv4,
                       const std::string& ipv6 = "");
    Builder& put_fseid(const Fseid& f);
    Builder& put_fteid(uint32_t teid, const std::string& ipv4,
                       const std::string& ipv6 = "");
    Builder& put_fteid(const Fteid& f);
    Builder& put_ue_ip(const UeIp& u);
    Builder& put_ohc(const Ohc& o);
    Builder& put_sdf(const Sdf& s);

    Builder& begin_group(uint16_t type);
    Builder& end_group();

    /* Finish: backfills the header length and returns the message.
     * The Builder resets and can build the next message. */
    std::string done();

  private:
    void     start(uint8_t type, bool s, uint64_t seid);
    void     ensure_started(const char* op);
    Builder& check(const char* op, int rc);

    std::unique_ptr<uint8_t[]> buf_;
    size_t                     cap_;
    pfcp_wbuf_t                w_;
    pfcp_hdr_t                 hdr_;
    bool                       started_ = false;
    std::vector<int>           groups_;
};

} /* namespace pfcp */

#endif /* PFCPXX_HPP */
