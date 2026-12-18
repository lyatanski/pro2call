#ifndef MSRP_H
#define MSRP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* MSRP codec — RFC 4975 (+ the RFC 4976 relay method and headers).
 *
 * Decode is zero-copy: msrp_frame_parse() fills a msrp_frame_t whose
 * every string is a msrp_str_t slice (pointer + length) into the
 * caller's buffer. Nothing is allocated and nothing is copied; the
 * buffer must remain valid while the frame (or any slice taken from it)
 * is in use. The deeper parsers (URI, path, Byte-Range, Status) slice
 * further into those slices, again without copying.
 *
 * Methods and header-field names are resolved to enums during the
 * parse, so dispatch is integer compares. Extension headers come out as
 * MSRP_H_OTHER with the name slice preserved.
 *
 * MSRP runs over a byte stream (TCP/TLS) and, unlike SIP, has no
 * Content-Length: a frame ends at its end-line, which repeats the
 * transaction id. msrp_frame_parse() therefore takes the FIRST frame in
 * a buffer and reports how many bytes it consumed, or MSRP_E_SHORT
 * while the buffer holds only a prefix of a frame — a stream reader
 * appends what it receives and loops.
 *
 * Encode writes directly into a caller-supplied buffer; no allocation.
 * Overflow on the write buffer is sticky: once any write exceeds
 * capacity every subsequent call fails, so return codes can be chained
 * and checked once at the end (mirrors sip_wbuf_t in sip/inc/sip.h).
 *
 * Wire layout reference (RFC 4975 §7.1, lines end in CRLF):
 *   first line : MSRP SP tid SP METHOD                 (request)
 *                MSRP SP tid SP code [SP comment]      (response)
 *   headers    : Name ":" SP value, To-Path first and From-Path second
 *   body       : an empty line, the body octets, then CRLF (requests
 *                with content only; without a body the end-line
 *                follows the last header line directly)
 *   end-line   : "-------" tid flag, flag one of
 *                '$' (complete), '+' (more chunks follow), '#' (aborted)
 */

/* Borrowed view into a buffer owned by someone else. Never
 * NUL-terminated; print with printf("%.*s", MSRP_STR_ARG(s)). */
typedef struct {
    const char* p;
    uint32_t    len;
} msrp_str_t;

#define MSRP_STR_ARG(s) (int)(s).len, (s).p

/* Upper bound on header fields in one frame; override at compile time
 * if a deployment needs more. A SEND carries six or seven, so 32 slots
 * leave room for extensions and keep msrp_frame_t ~1.3 KiB. */
#ifndef MSRP_MAX_HDRS
#define MSRP_MAX_HDRS 32
#endif

/* Transaction id bounds — RFC 4975 §9 `ident`: an alphanumeric then
 * 3..31 ident-chars (alphanumerics and . - + % =). */
#define MSRP_TID_MIN 4
#define MSRP_TID_MAX 32

/* The seven dashes that open every end-line. */
#define MSRP_END_DASHES 7

typedef enum {
    MSRP_OK         = 0,
    MSRP_E_SHORT    = -1, /* frame incomplete — feed more bytes */
    MSRP_E_LINE     = -2, /* malformed first line */
    MSRP_E_HEADER   = -3, /* malformed header field */
    MSRP_E_HEADERS  = -4, /* more than MSRP_MAX_HDRS header fields */
    MSRP_E_OVERFLOW = -5, /* write buffer too small */
    MSRP_E_INVAL    = -6, /* invalid argument */
    MSRP_E_URI      = -7, /* malformed MSRP URI */
    MSRP_E_MISSING  = -8, /* expected element absent */
    MSRP_E_FRAME    = -9  /* not an MSRP frame / bad end-line */
} msrp_err_t;

/* Methods — RFC 4975 §7.1 plus AUTH from RFC 4976 §5. Method names on
 * the wire are case-sensitive; anything unrecognized parses as
 * MSRP_M_UNKNOWN with the raw token preserved in method_name. */
typedef enum {
    MSRP_M_UNKNOWN = 0,
    MSRP_M_SEND    = 1,
    MSRP_M_REPORT  = 2,
    MSRP_M_AUTH    = 3, /* RFC 4976 */
    MSRP_M_MAX     = 4
} msrp_method_t;

/* Header fields — RFC 4975 §9 plus the RFC 4976 relay headers. */
typedef enum {
    MSRP_H_OTHER               = 0, /* extension header; match by name */
    MSRP_H_TO_PATH             = 1,
    MSRP_H_FROM_PATH           = 2,
    MSRP_H_MESSAGE_ID          = 3,
    MSRP_H_BYTE_RANGE          = 4,
    MSRP_H_SUCCESS_REPORT      = 5,
    MSRP_H_FAILURE_REPORT      = 6,
    MSRP_H_STATUS              = 7,
    MSRP_H_CONTENT_TYPE        = 8,
    MSRP_H_CONTENT_ID          = 9,
    MSRP_H_CONTENT_DESCRIPTION = 10,
    MSRP_H_CONTENT_DISPOSITION = 11,
    MSRP_H_USE_PATH            = 12, /* RFC 4976 */
    MSRP_H_WWW_AUTHENTICATE    = 13, /* RFC 4976 */
    MSRP_H_AUTHORIZATION       = 14, /* RFC 4976 */
    MSRP_H_AUTHENTICATION_INFO = 15, /* RFC 4976 */
    MSRP_H_EXPIRES             = 16, /* RFC 4976 */
    MSRP_H_MIN_EXPIRES         = 17, /* RFC 4976 */
    MSRP_H_MAX_EXPIRES         = 18, /* RFC 4976 */
    MSRP_H_MAX                 = 19
} msrp_hdr_t;

/* Header field view — points into the caller's input buffer. */
typedef struct {
    uint8_t    id;    /* msrp_hdr_t; MSRP_H_OTHER for extensions */
    msrp_str_t name;  /* as it appeared on the wire             */
    msrp_str_t value; /* leading/trailing whitespace trimmed    */
} msrp_hdr_view_t;

/* Parsed frame — slices over one contiguous wire buffer. */
typedef struct {
    bool            is_request;
    uint8_t         method;      /* msrp_method_t (requests)          */
    msrp_str_t      method_name; /* raw token, set even for UNKNOWN   */
    msrp_str_t      tid;         /* transaction id                    */
    uint16_t        status;      /* 3-digit code (responses)          */
    msrp_str_t      comment;     /* after the code, may be empty      */
    char            cont;        /* end-line flag: '$', '+' or '#'    */
    uint16_t        hdr_count;
    msrp_hdr_view_t hdrs[MSRP_MAX_HDRS];
    msrp_str_t      body; /* empty when the frame carries none */
} msrp_frame_t;

/* ---- Frame parse (zero-copy decode) ---- */

/* Parse the FIRST frame in buf. Returns the byte count consumed — any
 * leading CRLFs, the frame, and its end-line CRLF — so a stream reader
 * drops that many bytes and calls again for the next frame. Returns a
 * negative msrp_err_t otherwise; MSRP_E_SHORT means the buffer holds a
 * prefix of a frame (grow it and retry), every other code means the
 * stream is not MSRP and will not become MSRP with more bytes.
 *
 * The body ends at the FIRST `CRLF "-------" tid flag CRLF` after the
 * header block, where tid is this frame's own transaction id and flag
 * one of "$+#". Anything else in the body — CRLFs, dash runs, another
 * transaction's end-line — is data. RFC 4975 §7.1 makes it the sender's
 * job to pick a tid that does not occur in the body; msrp_put_end()
 * enforces that on the write side. The buffer must stay valid while the
 * frame is in use. */
API_EXPORT int msrp_frame_parse(msrp_frame_t* f, const char* buf, size_t len);

/* First header with this id, or NULL. */
API_EXPORT const msrp_hdr_view_t* msrp_frame_find(const msrp_frame_t* f,
                                                  msrp_hdr_t          id);

/* Next header carrying the same field as *prev, or NULL. For
 * MSRP_H_OTHER, "same" is a case-insensitive name match. */
API_EXPORT const msrp_hdr_view_t*
msrp_frame_find_next(const msrp_frame_t* f, const msrp_hdr_view_t* prev);

/* First header whose name matches (case-insensitive), or NULL. Meant
 * for extension headers — for known ones msrp_frame_find() is the fast
 * path. */
API_EXPORT const msrp_hdr_view_t* msrp_frame_find_name(const msrp_frame_t* f,
                                                       const char* name);

/* ---- Names and tables ---- */

/* Canonical header name; "" for MSRP_H_OTHER/out of range. */
API_EXPORT const char* msrp_hdr_name(msrp_hdr_t id);

/* Resolve a header name (case-insensitive) to its enum; MSRP_H_OTHER
 * when unknown. */
API_EXPORT msrp_hdr_t msrp_hdr_from(const char* name, size_t len);

/* Method token; "" for MSRP_M_UNKNOWN/out of range. */
API_EXPORT const char* msrp_method_name(msrp_method_t m);

/* Resolve a method token (case-sensitive, per RFC) to its enum. */
API_EXPORT msrp_method_t msrp_method_from(const char* name, size_t len);

/* Default comment for a status code (RFC 4975 §10, RFC 4976 §5);
 * "Unknown" when the code has none. */
API_EXPORT const char* msrp_status_phrase(unsigned status);

/* Whether [p, p+n) is a valid transaction id (RFC 4975 §9 `ident`). */
API_EXPORT bool msrp_tid_valid(const char* p, size_t n);

/* ---- Deep parsers (slice in, slices out — still zero-copy) ---- */

typedef enum { MSRP_URI_MSRP = 0, MSRP_URI_MSRPS = 1 } msrp_uri_scheme_t;

/* MSRP URI — RFC 4975 §9:
 *   msrp[s]://[userinfo@]host[:port][/session-id];transport[;params] */
typedef struct {
    uint8_t    scheme;     /* msrp_uri_scheme_t                      */
    msrp_str_t user;       /* userinfo before '@', empty if absent   */
    msrp_str_t host;       /* IPv6 literal without the brackets      */
    uint16_t   port;       /* 0 = absent                             */
    msrp_str_t session_id; /* after the '/', empty if absent         */
    msrp_str_t transport;  /* "tcp", ... (mandatory)                 */
    msrp_str_t params;     /* after the transport's ';', no leading ';' */
} msrp_uri_t;

API_EXPORT int msrp_uri_parse(msrp_uri_t* u, const char* buf, size_t len);

/* To-Path / From-Path / Use-Path: one or more URIs separated by
 * whitespace (RFC 4975 §9, RFC 4976 §6). The first To-Path URI is the
 * next hop, the last one the final recipient. */
API_EXPORT unsigned msrp_path_count(msrp_str_t value);

/* The i-th (0-based) URI of a path value; MSRP_E_MISSING past the end. */
API_EXPORT int msrp_path_at(msrp_str_t value, unsigned i, msrp_str_t* out);

/* Byte-Range: range-start "-" range-end "/" total (RFC 4975 §9). Either
 * of the last two may be "*" (unknown): the field is then 0 and its
 * *_star flag set, so a test of the flag — not of the value — is what
 * tells "*" apart. */
typedef struct {
    uint64_t start; /* 1-based */
    uint64_t end;   /* 0 when end_star   */
    uint64_t total; /* 0 when total_star */
    bool     end_star;
    bool     total_star;
} msrp_byte_range_t;

API_EXPORT int msrp_byte_range_parse(msrp_str_t value, msrp_byte_range_t* out);

/* Status header (REPORT): namespace SP status-code [SP comment], e.g.
 * "000 200 OK". Namespace 000 is the only one RFC 4975 defines. */
typedef struct {
    uint16_t   ns;
    uint16_t   code;
    msrp_str_t comment; /* may be empty */
} msrp_status_hdr_t;

API_EXPORT int msrp_status_hdr_parse(msrp_str_t value, msrp_status_hdr_t* out);

/* ---- Frame write (encode into caller's buffer) ---- */

/* Write buffer; overflow is sticky. off is the running length. */
typedef struct {
    char*  buf;
    size_t cap;
    size_t off;
    bool   overflow;
} msrp_wbuf_t;

API_EXPORT void msrp_wbuf_init(msrp_wbuf_t* w, char* buf, size_t cap);

/* First lines. Every put returns 0 on success or a negative
 * msrp_err_t; after an overflow all further puts return
 * MSRP_E_OVERFLOW. tid must satisfy msrp_tid_valid(). */
API_EXPORT int msrp_put_request(msrp_wbuf_t* w, const char* tid, size_t tlen,
                                msrp_method_t m);
API_EXPORT int msrp_put_response(msrp_wbuf_t* w, const char* tid, size_t tlen,
                                 unsigned status, const char* comment,
                                 size_t clen); /* NULL = default phrase,
                                                  "" = no comment       */

/* Header fields, written in call order. RFC 4975 §7.1 fixes the order
 * of the first two — To-Path, then From-Path — and puts the MIME
 * headers (Content-*) last, right before the body; the writer does not
 * reorder, so call them in that order. */
API_EXPORT int msrp_put_hdr(msrp_wbuf_t* w, msrp_hdr_t id, const char* val,
                            size_t vlen);
API_EXPORT int msrp_put_hdr_name(msrp_wbuf_t* w, const char* name, size_t nlen,
                                 const char* val, size_t vlen);

/* Terminate the frame: when blen > 0 the empty line, the body and its
 * CRLF, then the end-line "-------" tid cont CRLF. tid must be the one
 * the first line carried (the writer keeps no state to check it); cont
 * is '$', '+' or '#'. A body containing this frame's own end-line
 * (CRLF "-------" tid flag CRLF, the final CRLF possibly being the one
 * written after the body) would end the frame early on the receiver
 * and is rejected with MSRP_E_INVAL.
 * Returns the total frame length, or a negative msrp_err_t. */
API_EXPORT int msrp_put_end(msrp_wbuf_t* w, const void* body, size_t blen,
                            const char* tid, size_t tlen, char cont);

#ifdef __cplusplus
}
#endif

#endif /* MSRP_H */
