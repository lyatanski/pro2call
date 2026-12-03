#include "pfcpxx.hpp"

#include <arpa/inet.h>
#include <cstring>

/* pfcpxx facade implementation. The C layer parses zero-copy into
 * views; everything a script sees is copied out of them right here,
 * once, so no C++ object ever borrows from a wire buffer. */

namespace pfcp
{

static const char* errstr(int rc)
{
    switch (rc) {
    case PFCP_E_SHORT:    return "value or message truncated";
    case PFCP_E_VERSION:  return "not PFCP version 1";
    case PFCP_E_LENGTH:   return "length field inconsistent";
    case PFCP_E_OVERFLOW: return "write buffer too small";
    case PFCP_E_INVAL:    return "invalid argument";
    case PFCP_E_MISSING:  return "mandatory IE absent";
    case PFCP_E_TOO_MANY: return "too many repeated IEs";
    default:              return "error";
    }
}

[[noreturn]] static void fail(const char* op, int rc)
{
    throw Error(std::string(op) + ": " + errstr(rc), rc);
}

static pfcp_view_t view(const std::string& s)
{
    /* data must be non-NULL even for an empty value: NULL means absent. */
    return pfcp_view_t{ (const uint8_t*)s.data(), (uint16_t)s.size() };
}

/* ---- addresses: wire bytes <-> literal text ---- */

static std::string ntop(int af, const uint8_t* a)
{
    char buf[INET6_ADDRSTRLEN];
    return inet_ntop(af, a, buf, sizeof buf) ? buf : "";
}

/* Empty text leaves the family absent (returns false). */
static bool pton(const char* op, int af, const std::string& s, uint8_t* out)
{
    if (s.empty()) return false;
    if (inet_pton(af, s.c_str(), out) != 1)
        throw Error(std::string(op) + ": bad " +
                        (af == AF_INET ? "IPv4" : "IPv6") + " address '" + s +
                        "'",
                    PFCP_E_INVAL);
    return true;
}

/* FQDN Node ID: DNS label encoding (length-prefixed labels, §8.2.38). */
static std::string labels_to_dotted(const uint8_t* p, size_t n)
{
    std::string out;
    size_t      i = 0;
    while (i < n) {
        const size_t k = p[i++];
        if (k == 0) break;
        if (k > n - i) return std::string((const char*)p, n); /* malformed */
        if (!out.empty()) out += '.';
        out.append((const char*)p + i, k);
        i += k;
    }
    return out;
}

static std::string dotted_to_labels(const std::string& s)
{
    std::string out;
    size_t      i = 0;
    while (i <= s.size()) {
        size_t j = s.find('.', i);
        if (j == std::string::npos) j = s.size();
        const size_t k = j - i;
        if (k == 0 || k > 63)
            throw Error("put_node_id: bad FQDN '" + s + "'", PFCP_E_INVAL);
        out += (char)k;
        out.append(s, i, k);
        i = j + 1;
    }
    return out;
}

/* ---- Ie ---- */

static void parse_ies(const uint8_t* p, size_t len, std::vector<Ie>& out,
                      const char* op)
{
    pfcp_ie_iter_t it;
    pfcp_ie_iter_init(&it, p, len);
    pfcp_ie_view_t v;
    while (pfcp_ie_iter_next(&it, &v)) {
        Ie ie;
        ie.type = v.type;
        ie.data.assign((const char*)v.value, v.len);
        out.push_back(std::move(ie));
    }
    /* The iterator stops both at end-of-stream and on a truncated IE;
     * leftover bytes tell the two apart. */
    if (it.cur != it.end) fail(op, PFCP_E_LENGTH);
}

Ies Ie::group() const
{
    Ies g;
    parse_ies((const uint8_t*)data.data(), data.size(), g.ies, "group");
    return g;
}

Ie Ie::child(uint16_t t) const
{
    return group().find(t);
}

bool Ie::has_child(uint16_t t) const
{
    return group().has(t);
}

bool Ie::vendor() const
{
    return type >= PFCP_IE_VENDOR_MIN;
}

uint16_t Ie::enterprise() const
{
    if (!vendor() || data.size() < 2) fail("enterprise", PFCP_E_INVAL);
    return (uint16_t)((uint8_t)data[0] << 8 | (uint8_t)data[1]);
}

std::string Ie::vendor_data() const
{
    if (!vendor() || data.size() < 2) fail("vendor_data", PFCP_E_INVAL);
    return data.substr(2);
}

uint8_t Ie::u8() const
{
    uint8_t v;
    if (int rc = pfcp_dec_u8(view(data), &v)) fail("u8", rc);
    return v;
}

uint16_t Ie::u16() const
{
    uint16_t v;
    if (int rc = pfcp_dec_u16(view(data), &v)) fail("u16", rc);
    return v;
}

uint32_t Ie::u32() const
{
    uint32_t v;
    if (int rc = pfcp_dec_u32(view(data), &v)) fail("u32", rc);
    return v;
}

uint64_t Ie::u64() const
{
    if (data.size() < 8) fail("u64", PFCP_E_SHORT);
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v = v << 8 | (uint8_t)data[(size_t)i];
    return v;
}

uint8_t Ie::cause() const
{
    uint8_t v;
    if (int rc = pfcp_dec_u8(view(data), &v)) fail("cause", rc);
    return v;
}

uint8_t Ie::iface() const
{
    uint8_t v;
    if (int rc = pfcp_dec_interface(view(data), &v)) fail("iface", rc);
    return v;
}

uint16_t Ie::apply_action() const
{
    uint16_t v;
    if (int rc = pfcp_dec_apply_action(view(data), &v))
        fail("apply_action", rc);
    return v;
}

NodeId Ie::node_id() const
{
    pfcp_node_id_t c;
    if (int rc = pfcp_dec_node_id(view(data), &c)) fail("node_id", rc);
    NodeId n;
    n.type = c.type;
    switch (c.type) {
    case PFCP_NODE_IPV4: n.addr = ntop(AF_INET, c.addr); break;
    case PFCP_NODE_IPV6: n.addr = ntop(AF_INET6, c.addr); break;
    default:             n.addr = labels_to_dotted(c.fqdn.data, c.fqdn.len);
    }
    return n;
}

Fseid Ie::fseid() const
{
    pfcp_fseid_t c;
    if (int rc = pfcp_dec_fseid(view(data), &c)) fail("fseid", rc);
    Fseid f;
    f.seid = c.seid;
    if (c.v4) f.ipv4 = ntop(AF_INET, c.addr4);
    if (c.v6) f.ipv6 = ntop(AF_INET6, c.addr6);
    return f;
}

Fteid Ie::fteid() const
{
    pfcp_fteid_t c;
    if (int rc = pfcp_dec_fteid(view(data), &c)) fail("fteid", rc);
    Fteid f;
    f.ch        = c.ch;
    f.chid      = c.chid;
    f.choose_id = c.choose_id;
    f.v4        = c.v4;
    f.v6        = c.v6;
    if (!c.ch) {
        f.teid = c.teid;
        if (c.v4) f.ipv4 = ntop(AF_INET, c.addr4);
        if (c.v6) f.ipv6 = ntop(AF_INET6, c.addr6);
    }
    return f;
}

UeIp Ie::ue_ip() const
{
    pfcp_ue_ip_t c;
    if (int rc = pfcp_dec_ue_ip(view(data), &c)) fail("ue_ip", rc);
    UeIp u;
    if (c.v4) u.ipv4 = ntop(AF_INET, c.addr4);
    if (c.v6) u.ipv6 = ntop(AF_INET6, c.addr6);
    u.sd              = c.sd;
    u.chv4            = c.chv4;
    u.chv6            = c.chv6;
    u.ipv6_prefix_len = c.ipv6_prefix_len;
    return u;
}

static const uint16_t OHC_V4 =
    PFCP_OHC_GTPU_UDP_IPV4 | PFCP_OHC_UDP_IPV4 | PFCP_OHC_IPV4;
static const uint16_t OHC_V6 =
    PFCP_OHC_GTPU_UDP_IPV6 | PFCP_OHC_UDP_IPV6 | PFCP_OHC_IPV6;

Ohc Ie::ohc() const
{
    pfcp_ohc_t c;
    if (int rc = pfcp_dec_ohc(view(data), &c)) fail("ohc", rc);
    Ohc o;
    o.desc = c.desc;
    o.teid = c.teid;
    o.port = c.port;
    if (c.desc & OHC_V4) o.ipv4 = ntop(AF_INET, c.addr4);
    if (c.desc & OHC_V6) o.ipv6 = ntop(AF_INET6, c.addr6);
    return o;
}

Sdf Ie::sdf() const
{
    pfcp_sdf_t c;
    if (int rc = pfcp_dec_sdf(view(data), &c)) fail("sdf", rc);
    Sdf s;
    if (c.flow_description.data)
        s.flow_description.assign((const char*)c.flow_description.data,
                                  c.flow_description.len);
    s.has_tos        = c.has_tos;
    s.has_spi        = c.has_spi;
    s.has_flow_label = c.has_flow_label;
    s.has_filter_id  = c.has_filter_id;
    s.tos_mask       = c.tos_mask;
    s.spi            = c.spi;
    s.flow_label     = c.flow_label;
    s.filter_id      = c.filter_id;
    return s;
}

/* ---- Ies ---- */

Ie Ies::at(int i) const
{
    if (i < 0 || (size_t)i >= ies.size()) fail("at", PFCP_E_INVAL);
    return ies[(size_t)i];
}

bool Ies::has(uint16_t type) const
{
    for (const Ie& ie : ies)
        if (ie.type == type) return true;
    return false;
}

Ie Ies::find(uint16_t type) const
{
    for (const Ie& ie : ies)
        if (ie.type == type) return ie;
    throw Error("find: IE " + std::to_string(type) + " absent", PFCP_E_MISSING);
}

int Ies::count_of(uint16_t type) const
{
    int n = 0;
    for (const Ie& ie : ies)
        if (ie.type == type) n++;
    return n;
}

Ie Ies::nth(uint16_t type, int i) const
{
    int n = 0;
    for (const Ie& ie : ies)
        if (ie.type == type && n++ == i) return ie;
    throw Error("nth: IE " + std::to_string(type) + " #" + std::to_string(i) +
                    " absent",
                PFCP_E_MISSING);
}

uint8_t Ies::u8(uint16_t type) const
{
    return find(type).u8();
}

uint16_t Ies::u16(uint16_t type) const
{
    return find(type).u16();
}

uint32_t Ies::u32(uint16_t type) const
{
    return find(type).u32();
}

uint64_t Ies::u64(uint16_t type) const
{
    return find(type).u64();
}

std::string Ies::str(uint16_t type) const
{
    return find(type).str();
}

/* ---- Msg ---- */

bool Msg::request() const
{
    /* Table 7.3-1: node requests are the odd types (11 is the lone
     * unsolicited response), session requests the even ones. */
    if (type >= PFCP_MT_SESSION_ESTABLISHMENT_REQUEST) return type % 2 == 0;
    return type % 2 == 1 && type != PFCP_MT_VERSION_NOT_SUPPORTED_RESPONSE;
}

uint8_t Msg::cause() const
{
    return find(PFCP_IE_CAUSE).cause();
}

Msg parse(const std::string& wire)
{
    const uint8_t* buf = (const uint8_t*)wire.data();

    pfcp_hdr_t h;
    const int  hl = pfcp_hdr_decode(buf, wire.size(), &h);
    if (hl < 0) fail("parse", hl);
    const size_t total = (size_t)h.length + 4;
    if (total > wire.size()) fail("parse", PFCP_E_SHORT);
    if (total < (size_t)hl) fail("parse", PFCP_E_LENGTH);

    Msg m;
    m.type     = h.message_type;
    m.has_seid = h.s;
    m.seid     = h.seid;
    m.sequence = h.sequence;
    m.fo       = h.fo;
    m.mp       = h.mp;
    m.priority = h.priority;
    m.size     = (int)total;
    parse_ies(buf + hl, total - (size_t)hl, m.ies, "parse");
    return m;
}

/* ---- Builder ---- */

/* 64 KiB: the PFCP length field's own ceiling. Overflow is sticky and
 * done() throws on it, so a truncated message is never returned. */
Builder::Builder() : buf_(new uint8_t[64 * 1024]), cap_(64 * 1024)
{
    pfcp_wbuf_init(&w_, buf_.get(), cap_);
    hdr_ = pfcp_hdr_t{};
}

void Builder::start(uint8_t type, bool s, uint64_t seid)
{
    hdr_              = pfcp_hdr_t{};
    hdr_.version      = PFCP_VERSION;
    hdr_.message_type = type;
    hdr_.s            = s;
    hdr_.seid         = seid;
    pfcp_wbuf_init(&w_, buf_.get(), cap_);
    w_.off = s ? PFCP_HDR_SESSION_LEN : PFCP_HDR_NODE_LEN; /* by done() */
    groups_.clear();
    started_ = true;
}

void Builder::ensure_started(const char* op)
{
    if (!started_)
        throw Error(std::string(op) + ": call node() or session() first");
}

Builder& Builder::check(const char* op, int rc)
{
    if (rc < 0) fail(op, rc);
    return *this;
}

Builder& Builder::node(uint8_t type)
{
    start(type, false, 0);
    return *this;
}

Builder& Builder::session(uint8_t type, uint64_t seid)
{
    start(type, true, seid);
    return *this;
}

Builder& Builder::sequence(uint32_t seq)
{
    ensure_started("sequence");
    hdr_.sequence = seq & 0x00FFFFFFu;
    return *this;
}

Builder& Builder::priority(uint8_t prio)
{
    ensure_started("priority");
    if (!hdr_.s)
        throw Error("priority: node messages carry no priority", PFCP_E_INVAL);
    hdr_.mp       = true;
    hdr_.priority = prio & 0x0F;
    return *this;
}

Builder& Builder::fo(bool on)
{
    ensure_started("fo");
    hdr_.fo = on;
    return *this;
}

Builder& Builder::put_raw(uint16_t type, const std::string& data)
{
    ensure_started("put_raw");
    if (data.size() > 0xFFFF) fail("put_raw", PFCP_E_INVAL);
    return check("put_raw",
                 pfcp_ie_put(&w_, type, data.data(), (uint16_t)data.size()));
}

Builder& Builder::put_u8(uint16_t type, uint8_t v)
{
    ensure_started("put_u8");
    return check("put_u8", pfcp_ie_put_u8(&w_, type, v));
}

Builder& Builder::put_u16(uint16_t type, uint16_t v)
{
    ensure_started("put_u16");
    return check("put_u16", pfcp_ie_put_u16(&w_, type, v));
}

Builder& Builder::put_u32(uint16_t type, uint32_t v)
{
    ensure_started("put_u32");
    return check("put_u32", pfcp_ie_put_u32(&w_, type, v));
}

Builder& Builder::put_u64(uint16_t type, uint64_t v)
{
    ensure_started("put_u64");
    uint8_t b[8];
    for (int i = 0; i < 8; i++)
        b[i] = (uint8_t)(v >> (56 - 8 * i));
    return check("put_u64", pfcp_ie_put(&w_, type, b, sizeof b));
}

Builder& Builder::put_vendor(uint16_t type, uint16_t enterprise,
                             const std::string& data)
{
    ensure_started("put_vendor");
    if (data.size() > 0xFFFF - 2) fail("put_vendor", PFCP_E_INVAL);
    return check("put_vendor",
                 pfcp_ie_put_vendor(&w_, type, enterprise, data.data(),
                                    (uint16_t)data.size()));
}

Builder& Builder::put_cause(uint8_t cause)
{
    ensure_started("put_cause");
    return check("put_cause", pfcp_ie_put_u8(&w_, PFCP_IE_CAUSE, cause));
}

Builder& Builder::put_interface(uint16_t type, uint8_t iface)
{
    ensure_started("put_interface");
    return check("put_interface",
                 pfcp_ie_put_u8(&w_, type, (uint8_t)(iface & 0x0F)));
}

Builder& Builder::put_apply_action(uint16_t aa)
{
    ensure_started("put_apply_action");
    return check("put_apply_action", pfcp_put_apply_action(&w_, aa));
}

Builder& Builder::put_node_id(const std::string& addr)
{
    NodeId  n;
    uint8_t probe[16];
    if (inet_pton(AF_INET, addr.c_str(), probe) == 1) n.type = PFCP_NODE_IPV4;
    else if (inet_pton(AF_INET6, addr.c_str(), probe) == 1)
        n.type = PFCP_NODE_IPV6;
    else n.type = PFCP_NODE_FQDN;
    n.addr = addr;
    return put_node_id(n);
}

Builder& Builder::put_node_id(const NodeId& n)
{
    ensure_started("put_node_id");
    pfcp_node_id_t c{};
    c.type = (uint8_t)n.type;
    std::string fqdn;
    switch (n.type) {
    case PFCP_NODE_IPV4:
        if (!pton("put_node_id", AF_INET, n.addr, c.addr))
            fail("put_node_id", PFCP_E_INVAL);
        break;
    case PFCP_NODE_IPV6:
        if (!pton("put_node_id", AF_INET6, n.addr, c.addr))
            fail("put_node_id", PFCP_E_INVAL);
        break;
    case PFCP_NODE_FQDN:
        fqdn   = dotted_to_labels(n.addr);
        c.fqdn = view(fqdn);
        break;
    default: fail("put_node_id", PFCP_E_INVAL);
    }
    return check("put_node_id", pfcp_put_node_id(&w_, &c));
}

Builder& Builder::put_fseid(uint64_t seid, const std::string& ipv4,
                            const std::string& ipv6)
{
    Fseid f;
    f.seid = seid;
    f.ipv4 = ipv4;
    f.ipv6 = ipv6;
    return put_fseid(f);
}

Builder& Builder::put_fseid(const Fseid& f)
{
    ensure_started("put_fseid");
    pfcp_fseid_t c{};
    c.seid = f.seid;
    c.v4   = pton("put_fseid", AF_INET, f.ipv4, c.addr4);
    c.v6   = pton("put_fseid", AF_INET6, f.ipv6, c.addr6);
    return check("put_fseid", pfcp_put_fseid(&w_, &c));
}

Builder& Builder::put_fteid(uint32_t teid, const std::string& ipv4,
                            const std::string& ipv6)
{
    Fteid f;
    f.teid = teid;
    f.ipv4 = ipv4;
    f.ipv6 = ipv6;
    return put_fteid(f);
}

Builder& Builder::put_fteid(const Fteid& f)
{
    ensure_started("put_fteid");
    pfcp_fteid_t c{};
    c.ch = f.ch;
    if (f.ch) {
        c.v4        = f.v4;
        c.v6        = f.v6;
        c.chid      = f.chid;
        c.choose_id = f.choose_id;
    } else {
        c.teid = f.teid;
        c.v4   = pton("put_fteid", AF_INET, f.ipv4, c.addr4);
        c.v6   = pton("put_fteid", AF_INET6, f.ipv6, c.addr6);
    }
    return check("put_fteid", pfcp_put_fteid(&w_, &c));
}

Builder& Builder::put_ue_ip(const UeIp& u)
{
    ensure_started("put_ue_ip");
    pfcp_ue_ip_t c{};
    c.v4              = pton("put_ue_ip", AF_INET, u.ipv4, c.addr4);
    c.v6              = pton("put_ue_ip", AF_INET6, u.ipv6, c.addr6);
    c.sd              = u.sd;
    c.chv4            = u.chv4;
    c.chv6            = u.chv6;
    c.ipv6_prefix_len = u.ipv6_prefix_len;
    return check("put_ue_ip", pfcp_put_ue_ip(&w_, &c));
}

Builder& Builder::put_ohc(const Ohc& o)
{
    ensure_started("put_ohc");
    pfcp_ohc_t c{};
    c.desc = o.desc;
    c.teid = o.teid;
    c.port = o.port;
    /* The description decides which addresses go on the wire; one it
     * asks for must be given. */
    if ((o.desc & OHC_V4) && !pton("put_ohc", AF_INET, o.ipv4, c.addr4))
        throw Error("put_ohc: description needs an IPv4 address", PFCP_E_INVAL);
    if ((o.desc & OHC_V6) && !pton("put_ohc", AF_INET6, o.ipv6, c.addr6))
        throw Error("put_ohc: description needs an IPv6 address", PFCP_E_INVAL);
    return check("put_ohc", pfcp_put_ohc(&w_, &c));
}

Builder& Builder::put_sdf(const Sdf& s)
{
    ensure_started("put_sdf");
    pfcp_sdf_t c{};
    if (!s.flow_description.empty())
        c.flow_description = view(s.flow_description);
    c.has_tos        = s.has_tos;
    c.has_spi        = s.has_spi;
    c.has_flow_label = s.has_flow_label;
    c.has_filter_id  = s.has_filter_id;
    c.tos_mask       = s.tos_mask;
    c.spi            = s.spi;
    c.flow_label     = s.flow_label;
    c.filter_id      = s.filter_id;
    return check("put_sdf", pfcp_put_sdf(&w_, &c));
}

Builder& Builder::begin_group(uint16_t type)
{
    ensure_started("begin_group");
    const int h = pfcp_ie_begin(&w_, type);
    if (h < 0) fail("begin_group", h);
    groups_.push_back(h);
    return *this;
}

Builder& Builder::end_group()
{
    ensure_started("end_group");
    if (groups_.empty()) throw Error("end_group: no open group", PFCP_E_INVAL);
    const int h = groups_.back();
    groups_.pop_back();
    return check("end_group", pfcp_ie_end(&w_, h));
}

std::string Builder::done()
{
    ensure_started("done");
    if (!groups_.empty())
        throw Error("done: " + std::to_string(groups_.size()) +
                        " group(s) still open",
                    PFCP_E_INVAL);
    if (w_.overflow) fail("done", PFCP_E_OVERFLOW);

    if (w_.off - 4 > 0xFFFF) fail("done", PFCP_E_OVERFLOW);
    hdr_.length  = (uint16_t)(w_.off - 4);
    const int rc = pfcp_hdr_encode(buf_.get(), cap_, &hdr_);
    if (rc < 0) fail("done", rc);

    std::string out((const char*)buf_.get(), w_.off);
    started_ = false;
    return out;
}

} /* namespace pfcp */
