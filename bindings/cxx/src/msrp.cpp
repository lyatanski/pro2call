#include "msrpxx.hpp"

#include <cerrno>
#include <cstring>
#include <sys/random.h>

/* msrpxx facade implementation. The C layer parses zero-copy into
 * slices; everything a script sees is copied out of them right here,
 * once, so no C++ object ever borrows from a receive buffer. */

namespace msrp
{

static std::string str(msrp_str_t s)
{
    return std::string(s.p ? s.p : "", s.len);
}

static msrp_str_t slice(const std::string& s)
{
    msrp_str_t out;
    out.p   = s.data();
    out.len = (uint32_t)s.size();
    return out;
}

static const char* errstr(int rc)
{
    switch (rc) {
    case MSRP_E_SHORT:    return "frame incomplete";
    case MSRP_E_LINE:     return "malformed first line";
    case MSRP_E_HEADER:   return "malformed header field";
    case MSRP_E_HEADERS:  return "too many header fields";
    case MSRP_E_OVERFLOW: return "frame too large";
    case MSRP_E_INVAL:    return "invalid argument";
    case MSRP_E_URI:      return "malformed MSRP URI";
    case MSRP_E_MISSING:  return "header absent";
    case MSRP_E_FRAME:    return "not an MSRP frame";
    default:              return "error";
    }
}

[[noreturn]] static void fail(const char* op, int rc)
{
    throw Error(std::string(op) + ": " + errstr(rc), rc);
}

static bool ieq(const std::string& a, const std::string& b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++)
        if ((a[i] | 0x20) != (b[i] | 0x20)) return false;
    return true;
}

/* ---- Frame ---- */

int Frame::header_count() const
{
    return (int)hdrs.size();
}

Header Frame::header_at(int i) const
{
    if (i < 0 || (size_t)i >= hdrs.size()) fail("header_at", MSRP_E_INVAL);
    return hdrs[(size_t)i];
}

/* Same matching rules as the C layer: a known name (any case) matches
 * on the enum, an extension name matches literally. */
static bool matches(const Header& h, const std::string& name, int id)
{
    if (id != MSRP_H_OTHER) return h.id == id;
    return h.id == MSRP_H_OTHER && ieq(h.name, name);
}

bool Frame::has_header(const std::string& name) const
{
    int id = msrp_hdr_from(name.data(), name.size());
    for (const Header& h : hdrs)
        if (matches(h, name, id)) return true;
    return false;
}

std::string Frame::header(const std::string& name) const
{
    int id = msrp_hdr_from(name.data(), name.size());
    for (const Header& h : hdrs)
        if (matches(h, name, id)) return h.value;
    return "";
}

static const Header* find_id(const Frame& f, int id)
{
    for (const Header& h : f.hdrs)
        if (h.id == id) return &h;
    return nullptr;
}

ByteRange Frame::byte_range() const
{
    const Header* h = find_id(*this, MSRP_H_BYTE_RANGE);
    if (!h) fail("byte_range", MSRP_E_MISSING);
    return parse_byte_range(h->value);
}

StatusHeader Frame::status_header() const
{
    const Header* h = find_id(*this, MSRP_H_STATUS);
    if (!h) fail("status_header", MSRP_E_MISSING);
    return parse_status_header(h->value);
}

/* ---- parsers ---- */

int frame_len(const std::string& buf)
{
    msrp_frame_t f;
    int          rc = msrp_frame_parse(&f, buf.data(), buf.size());
    if (rc == MSRP_E_SHORT) return 0;
    if (rc < 0) fail("frame_len", rc);
    return rc;
}

Frame parse(const std::string& buf)
{
    msrp_frame_t f;
    int          rc = msrp_frame_parse(&f, buf.data(), buf.size());
    if (rc < 0) fail("parse", rc);
    if ((size_t)rc != buf.size())
        throw Error("parse: trailing bytes after the frame", MSRP_E_FRAME);

    Frame out;
    out.is_request  = f.is_request;
    out.method      = f.method;
    out.method_name = str(f.method_name);
    out.tid         = str(f.tid);
    out.status      = f.status;
    out.comment     = str(f.comment);
    out.cont        = std::string(1, f.cont);
    out.body        = str(f.body);
    out.hdrs.reserve(f.hdr_count);
    for (uint16_t i = 0; i < f.hdr_count; i++) {
        Header h;
        h.id    = f.hdrs[i].id;
        h.name  = str(f.hdrs[i].name);
        h.value = str(f.hdrs[i].value);
        out.hdrs.push_back(std::move(h));
    }
    return out;
}

Uri parse_uri(const std::string& s)
{
    msrp_uri_t u;
    int        rc = msrp_uri_parse(&u, s.data(), s.size());
    if (rc != MSRP_OK) fail("parse_uri", rc);
    Uri out;
    out.scheme     = u.scheme == MSRP_URI_MSRPS ? "msrps" : "msrp";
    out.user       = str(u.user);
    out.host       = str(u.host);
    out.port       = u.port;
    out.session_id = str(u.session_id);
    out.transport  = str(u.transport);
    out.params     = str(u.params);
    return out;
}

ByteRange parse_byte_range(const std::string& value)
{
    msrp_byte_range_t br;
    int               rc = msrp_byte_range_parse(slice(value), &br);
    if (rc != MSRP_OK) fail("byte_range", rc);
    ByteRange out;
    out.start = (long long)br.start;
    out.end_  = br.end_star ? -1 : (long long)br.end;
    out.total = br.total_star ? -1 : (long long)br.total;
    return out;
}

StatusHeader parse_status_header(const std::string& value)
{
    msrp_status_hdr_t st;
    int               rc = msrp_status_hdr_parse(slice(value), &st);
    if (rc != MSRP_OK) fail("status_header", rc);
    StatusHeader out;
    out.ns      = st.ns;
    out.code    = st.code;
    out.comment = str(st.comment);
    return out;
}

int path_count(const std::string& value)
{
    return (int)msrp_path_count(slice(value));
}

std::string path_at(const std::string& value, int i)
{
    msrp_str_t e;
    int rc = i < 0 ? MSRP_E_INVAL : msrp_path_at(slice(value), (unsigned)i, &e);
    if (rc != MSRP_OK) fail("path_at", rc);
    return str(e);
}

/* ---- name tables ---- */

std::string method_name(int method)
{
    return msrp_method_name((msrp_method_t)method);
}

std::string hdr_name(int hdr)
{
    return msrp_hdr_name((msrp_hdr_t)hdr);
}

std::string status_phrase(int status)
{
    return msrp_status_phrase((unsigned)status);
}

/* ---- identifiers ---- */

/* Ids come straight from the kernel CSPRNG. RFC 4975 wants at least 64
 * random bits in a transaction id (§7.1) and 80 in a session-id (§14.1),
 * the latter being the only secret in an MSRP URI. A PRNG seeded once
 * from a 32-bit random_device draw has at most 2^32 sequences and gives
 * its state away in its output, so it meets neither. getrandom() is read
 * in blocks, one syscall per few dozen ids. */
static unsigned char rand_byte()
{
    static thread_local unsigned char pool[256];
    static thread_local size_t        left = 0;
    while (left == 0) {
        ssize_t got = getrandom(pool, sizeof pool, 0);
        if (got > 0)
            left = (size_t)got;
        else if (got < 0 && errno != EINTR)
            throw Error(std::string("getrandom: ") + std::strerror(errno));
    }
    return pool[--left];
}

static std::string rand_ident(size_t n)
{
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    const unsigned span  = sizeof alphabet - 1; /* 62 */
    const unsigned limit = 256 - 256 % span;    /* 248: no modulo bias */
    std::string    out(n, '\0');
    for (char& c : out) {
        unsigned b;
        do
            b = rand_byte();
        while (b >= limit);
        c = alphabet[b % span];
    }
    return out;
}

std::string new_tid()
{
    return rand_ident(12);
}

std::string new_session_id()
{
    return rand_ident(16);
}

/* ---- Builder ---- */

Builder::Builder(size_t cap)
    : buf_(new char[cap ? cap : (size_t)DEFAULT_CAP]),
      cap_(cap ? cap : (size_t)DEFAULT_CAP)
{
    reset();
}

void Builder::reserve(size_t extra)
{
    if (extra <= cap_ - w_.off) return;
    size_t want = cap_;
    while (want - w_.off < extra)
        want *= 2;
    std::unique_ptr<char[]> grown(new char[want]);
    std::memcpy(grown.get(), buf_.get(), w_.off);
    size_t off = w_.off;
    buf_       = std::move(grown);
    cap_       = want;
    msrp_wbuf_init(&w_, buf_.get(), cap_);
    w_.off = off;
}

/* request()/response() write the first line, so they are always the
 * first call of a frame — reset here rather than trusting done() to
 * have run, or a build that threw mid-way poisons the next frame with
 * its leftover bytes (msrp_put_* append; they never rewind). */
Builder& Builder::request(const std::string& tid, int method)
{
    reset();
    tid_.clear();
    reserve(tid.size() + 32);
    int rc =
        msrp_put_request(&w_, tid.data(), tid.size(), (msrp_method_t)method);
    if (rc != MSRP_OK) fail("request", rc);
    tid_ = tid;
    return *this;
}

Builder& Builder::response(const std::string& tid, int status,
                           const std::string& comment)
{
    reset();
    tid_.clear();
    reserve(tid.size() + comment.size() + 64);
    int rc = msrp_put_response(&w_, tid.data(), tid.size(), (unsigned)status,
                               comment.empty() ? NULL : comment.data(),
                               comment.size());
    if (rc != MSRP_OK) fail("response", rc);
    tid_ = tid;
    return *this;
}

Builder& Builder::header(int hdr, const std::string& value)
{
    if (tid_.empty()) fail("header", MSRP_E_INVAL); /* no first line */
    reserve(32 + value.size());
    int rc = msrp_put_hdr(&w_, (msrp_hdr_t)hdr, value.data(), value.size());
    if (rc != MSRP_OK) fail("header", rc);
    return *this;
}

Builder& Builder::header_name(const std::string& name, const std::string& value)
{
    if (tid_.empty()) fail("header", MSRP_E_INVAL);
    reserve(name.size() + value.size() + 4);
    int rc = msrp_put_hdr_name(&w_, name.data(), name.size(), value.data(),
                               value.size());
    if (rc != MSRP_OK) fail("header", rc);
    return *this;
}

std::string Builder::done(const std::string& cont, const std::string& body)
{
    if (tid_.empty() || cont.size() != 1) {
        reset();
        tid_.clear();
        fail("done", MSRP_E_INVAL);
    }
    reserve(body.size() + 4 + 7 + tid_.size() + 3);
    int n = msrp_put_end(&w_, body.data(), body.size(), tid_.data(),
                         tid_.size(), cont[0]);
    if (n < 0) {
        reset();
        tid_.clear();
        fail("done", n);
    }
    std::string out(buf_.get(), (size_t)n);
    reset(); /* ready for the next */
    tid_.clear();
    return out;
}

} // namespace msrp
