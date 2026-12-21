#ifndef MSRPXX_HPP
#define MSRPXX_HPP

#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "msrp.h"

/* msrpxx — C++ facade over the C MSRP codec (msrp/inc/msrp.h), written
 * to be wrapped by SWIG (bindings/swig/msrp.i) and driven from a
 * scripting language. It follows the same rules as the other facades:
 *
 *   - value types: Frame/Header/Uri/ByteRange own copies of everything,
 *     so no lifetime coupling to the receive buffer (the C layer's
 *     zero-copy slices are materialized exactly once, here);
 *   - enums, not strings: methods and header fields keep the C
 *     library's numeric ids, so scripts dispatch on msrp.SEND or
 *     msrp.H_TO_PATH;
 *   - errors are exceptions (msrp::Error), never return codes.
 *
 * MSRP is a stream protocol, so the facade adds the one call a socket
 * reader needs on top of the codec: frame_len() says how much of the
 * receive buffer is the next whole frame, and 0 while it is not all
 * there yet. */

namespace msrp
{

/* Every failure surfaces as one of these; code() keeps the MSRP_E_*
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

/* Methods and header fields — mirrored from msrp.h so scripts get
 * named constants (msrp.SEND, msrp.H_TO_PATH, ...). */
enum Method {
    M_UNKNOWN = MSRP_M_UNKNOWN,
    SEND      = MSRP_M_SEND,
    REPORT    = MSRP_M_REPORT,
    AUTH      = MSRP_M_AUTH
};

enum Hdr {
    H_OTHER               = MSRP_H_OTHER,
    H_TO_PATH             = MSRP_H_TO_PATH,
    H_FROM_PATH           = MSRP_H_FROM_PATH,
    H_MESSAGE_ID          = MSRP_H_MESSAGE_ID,
    H_BYTE_RANGE          = MSRP_H_BYTE_RANGE,
    H_SUCCESS_REPORT      = MSRP_H_SUCCESS_REPORT,
    H_FAILURE_REPORT      = MSRP_H_FAILURE_REPORT,
    H_STATUS              = MSRP_H_STATUS,
    H_CONTENT_TYPE        = MSRP_H_CONTENT_TYPE,
    H_CONTENT_ID          = MSRP_H_CONTENT_ID,
    H_CONTENT_DESCRIPTION = MSRP_H_CONTENT_DESCRIPTION,
    H_CONTENT_DISPOSITION = MSRP_H_CONTENT_DISPOSITION,
    H_USE_PATH            = MSRP_H_USE_PATH,
    H_WWW_AUTHENTICATE    = MSRP_H_WWW_AUTHENTICATE,
    H_AUTHORIZATION       = MSRP_H_AUTHORIZATION,
    H_AUTHENTICATION_INFO = MSRP_H_AUTHENTICATION_INFO,
    H_EXPIRES             = MSRP_H_EXPIRES,
    H_MIN_EXPIRES         = MSRP_H_MIN_EXPIRES,
    H_MAX_EXPIRES         = MSRP_H_MAX_EXPIRES
};

/* Error codes, for matching Error::code() without the C header. */
enum Err {
    E_SHORT    = MSRP_E_SHORT,
    E_LINE     = MSRP_E_LINE,
    E_HEADER   = MSRP_E_HEADER,
    E_HEADERS  = MSRP_E_HEADERS,
    E_OVERFLOW = MSRP_E_OVERFLOW,
    E_INVAL    = MSRP_E_INVAL,
    E_URI      = MSRP_E_URI,
    E_MISSING  = MSRP_E_MISSING,
    E_FRAME    = MSRP_E_FRAME
};

/* One header field. id is a Hdr value; H_OTHER for extension headers,
 * which are matched by name instead. */
struct Header {
    int         id = H_OTHER;
    std::string name; /* as it appeared on the wire */
    std::string value;
};

/* Parsed msrp/msrps URI. */
struct Uri {
    std::string scheme;     /* "msrp" or "msrps"                */
    std::string user;       /* userinfo before '@', "" if none  */
    std::string host;       /* IPv6 literal without brackets    */
    int         port = 0;   /* 0 = absent                       */
    std::string session_id; /* "" if absent                     */
    std::string transport;  /* "tcp", ...                       */
    std::string params;     /* after the transport, no ';'      */
};

/* Byte-Range value. end_ is spelled with an underscore because `end` is
 * a Lua keyword; end_ and total are -1 for "*" (unknown). */
struct ByteRange {
    long long start = 0;
    long long end_  = 0;
    long long total = 0;
};

/* Status header of a REPORT: "000 200 OK". */
struct StatusHeader {
    int         ns   = 0;
    int         code = 0;
    std::string comment;
};

/* One parsed frame. Field access never throws; the typed shortcuts
 * (byte_range/status_header) throw Error(MSRP_E_MISSING) when the
 * header is absent and Error(MSRP_E_HEADER) when it does not parse. */
class Frame
{
  public:
    bool        is_request = false;
    int         method     = M_UNKNOWN; /* Method (requests)          */
    std::string method_name;
    std::string tid;
    int         status = 0; /* responses                              */
    std::string comment;    /* responses, may be empty                */
    std::string cont;       /* "$" complete, "+" more, "#" aborted     */
    std::string body;       /* binary-safe; "" when the frame has none */

    int         header_count() const;
    Header      header_at(int i) const; /* throws on range */
    bool        has_header(const std::string& name) const;
    std::string header(const std::string& name) const; /* first, "" if none */

    std::string to_path() const
    {
        return header("To-Path");
    }
    std::string from_path() const
    {
        return header("From-Path");
    }
    std::string message_id() const
    {
        return header("Message-ID");
    }
    std::string content_type() const
    {
        return header("Content-Type");
    }
    ByteRange    byte_range() const;
    StatusHeader status_header() const;

    std::vector<Header> hdrs; /* hidden from scripts */
};

/* Length of the first whole frame at the start of buf (leading CRLFs
 * included), or 0 while buf holds only part of one. Throws Error on
 * anything that cannot become a frame with more bytes — a stream that
 * is not MSRP, or a malformed first line or header. */
int frame_len(const std::string& buf);

/* Parse exactly one frame: buf must hold one whole frame and nothing
 * after it (cut it with frame_len()). Throws Error otherwise; a
 * truncated frame raises code MSRP_E_SHORT, trailing bytes
 * MSRP_E_FRAME. */
Frame parse(const std::string& buf);

Uri          parse_uri(const std::string& s);
ByteRange    parse_byte_range(const std::string& value);
StatusHeader parse_status_header(const std::string& value);

/* To-Path / From-Path / Use-Path value -> its URIs, 0-based. */
int         path_count(const std::string& value);
std::string path_at(const std::string& value, int i); /* throws on range */

/* Name tables, for pretty-printing in scripts. */
std::string method_name(int method);
std::string hdr_name(int hdr);
std::string status_phrase(int status);

/* Random identifiers from the alphabet every ident production accepts
 * (A-Z a-z 0-9): a 12-character transaction id and a 16-character
 * session id, drawn from the kernel CSPRNG (getrandom). That is ~71 and
 * ~95 random bits, above the 64 RFC 4975 §7.1 asks of a tid and the 80
 * §14.1 asks of a session-id. Throws Error if getrandom() fails. */
std::string new_tid();
std::string new_session_id();

/* Builds one frame into an internal buffer; done() returns the wire
 * bytes. Same contract as sip::Builder — the buffer is allocated once
 * and reused, request()/response() reset it before writing the first
 * line — except that it grows instead of overflowing: an MSRP chunk is
 * as large as the sender chooses, so no default capacity fits all. The
 * tid given to request()/response() is remembered for the end-line.
 *
 * Headers go out in call order. RFC 4975 §7.1 wants To-Path first and
 * From-Path second, then the rest, MIME headers (Content-*) last.
 *
 * Calls chain: Builder():request(...):header(...):done("$", body). */
class Builder
{
  public:
    enum { DEFAULT_CAP = 8 * 1024 };

    explicit Builder(size_t cap = DEFAULT_CAP);

    Builder& request(const std::string& tid, int method);
    Builder& response(const std::string& tid, int status,
                      const std::string& comment = "");

    Builder& header(int hdr, const std::string& value);
    Builder& header_name(const std::string& name, const std::string& value);

    /* Finish: the body (if any) and the end-line with flag cont ("$",
     * "+" or "#"). The Builder resets and can build the next frame. */
    std::string done(const std::string& cont = "$",
                     const std::string& body = "");

    size_t capacity() const
    {
        return cap_;
    }

  private:
    void reset()
    {
        msrp_wbuf_init(&w_, buf_.get(), cap_);
    }
    void reserve(size_t extra); /* grow so extra more bytes fit */

    /* Raw array, not std::vector<char>: vector value-initializes, which
     * costs a full memset of the capacity on every construction. */
    std::unique_ptr<char[]> buf_;
    size_t                  cap_;
    msrp_wbuf_t             w_;
    std::string             tid_;
};

} // namespace msrp

#endif /* MSRPXX_HPP */
