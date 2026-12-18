#include <limits.h>
#include <string.h>

#include "msrp.h"
#include "msrp_intl.h"

/* ---- name tables ---- */

typedef struct {
    const char* name;
    uint8_t     len;
} name_len_t;

static const name_len_t k_hdr[MSRP_H_MAX] = {
    [MSRP_H_OTHER]               = { "", 0 },
    [MSRP_H_TO_PATH]             = { "To-Path", 7 },
    [MSRP_H_FROM_PATH]           = { "From-Path", 9 },
    [MSRP_H_MESSAGE_ID]          = { "Message-ID", 10 },
    [MSRP_H_BYTE_RANGE]          = { "Byte-Range", 10 },
    [MSRP_H_SUCCESS_REPORT]      = { "Success-Report", 14 },
    [MSRP_H_FAILURE_REPORT]      = { "Failure-Report", 14 },
    [MSRP_H_STATUS]              = { "Status", 6 },
    [MSRP_H_CONTENT_TYPE]        = { "Content-Type", 12 },
    [MSRP_H_CONTENT_ID]          = { "Content-ID", 10 },
    [MSRP_H_CONTENT_DESCRIPTION] = { "Content-Description", 19 },
    [MSRP_H_CONTENT_DISPOSITION] = { "Content-Disposition", 19 },
    [MSRP_H_USE_PATH]            = { "Use-Path", 8 },
    [MSRP_H_WWW_AUTHENTICATE]    = { "WWW-Authenticate", 16 },
    [MSRP_H_AUTHORIZATION]       = { "Authorization", 13 },
    [MSRP_H_AUTHENTICATION_INFO] = { "Authentication-Info", 19 },
    [MSRP_H_EXPIRES]             = { "Expires", 7 },
    [MSRP_H_MIN_EXPIRES]         = { "Min-Expires", 11 },
    [MSRP_H_MAX_EXPIRES]         = { "Max-Expires", 11 }
};

static const name_len_t k_method[MSRP_M_MAX] = {
    [MSRP_M_UNKNOWN] = { "", 0 },
    [MSRP_M_SEND]    = { "SEND", 4 },
    [MSRP_M_REPORT]  = { "REPORT", 6 },
    [MSRP_M_AUTH]    = { "AUTH", 4 }
};

const char* msrp_hdr_name(msrp_hdr_t id)
{
    return ((unsigned)id < MSRP_H_MAX) ? k_hdr[id].name : "";
}

msrp_hdr_t msrp_hdr_from(const char* name, size_t len)
{
    /* Eighteen names: a length-gated linear walk is cheaper than any
     * bucketing would be to maintain. */
    for (unsigned id = 1; id < MSRP_H_MAX; id++)
        if (k_hdr[id].len == len && msrp_ieq(name, k_hdr[id].name, len))
            return (msrp_hdr_t)id;
    return MSRP_H_OTHER;
}

const char* msrp_method_name(msrp_method_t m)
{
    return ((unsigned)m < MSRP_M_MAX) ? k_method[m].name : "";
}

msrp_method_t msrp_method_from(const char* name, size_t len)
{
    /* Methods are case-sensitive tokens. */
    for (unsigned m = 1; m < MSRP_M_MAX; m++)
        if (k_method[m].len == len && memcmp(name, k_method[m].name, len) == 0)
            return (msrp_method_t)m;
    return MSRP_M_UNKNOWN;
}

const char* msrp_status_phrase(unsigned status)
{
    switch (status) {
    case 200: return "OK";
    case 400: return "Bad Request";
    case 401: return "Unauthorized"; /* RFC 4976 */
    case 403: return "Forbidden";
    case 408: return "Request Timeout";
    case 413: return "Stop Sending Message";
    case 415: return "Unsupported Media Type";
    case 423: return "Interval Out-of-Bounds"; /* RFC 4976 */
    case 481: return "Session Does Not Exist";
    case 501: return "Not Implemented";
    case 506: return "Session Already Bound";
    default:  return "Unknown";
    }
}

static bool is_ident_char(char c)
{
    return msrp_is_alnum(c) || c == '.' || c == '-' || c == '+' || c == '%' ||
           c == '=';
}

bool msrp_tid_valid(const char* p, size_t n)
{
    if (p == NULL || n < MSRP_TID_MIN || n > MSRP_TID_MAX) return false;
    if (!msrp_is_alnum(p[0])) return false;
    for (size_t i = 1; i < n; i++)
        if (!is_ident_char(p[i])) return false;
    return true;
}

/* ---- frame parse ---- */

static int parse_first_line(msrp_frame_t* f, const char* p, const char* eol)
{
    /* p is past "MSRP "; the transaction id runs to the next SP. */
    const char* sp = memchr(p, ' ', (size_t)(eol - p));
    if (MSRP_UNLIKELY(sp == NULL)) return MSRP_E_LINE;
    if (MSRP_UNLIKELY(!msrp_tid_valid(p, (size_t)(sp - p)))) return MSRP_E_LINE;
    f->tid.p   = p;
    f->tid.len = (uint32_t)(sp - p);

    const char* q = sp + 1;
    size_t      n = (size_t)(eol - q);
    if (MSRP_UNLIKELY(n == 0)) return MSRP_E_LINE;

    if (n >= 3 && msrp_is_digit(q[0]) && msrp_is_digit(q[1]) &&
        msrp_is_digit(q[2]) && (n == 3 || q[3] == ' ')) {
        /* resp-start: status-code [SP comment] */
        unsigned code = (unsigned)(q[0] - '0') * 100 +
                        (unsigned)(q[1] - '0') * 10 + (unsigned)(q[2] - '0');
        if (MSRP_UNLIKELY(code < 100)) return MSRP_E_LINE;
        f->is_request  = false;
        f->status      = (uint16_t)code;
        f->comment.p   = n > 3 ? q + 4 : eol;
        f->comment.len = n > 3 ? (uint32_t)(n - 4) : 0;
        return MSRP_OK;
    }

    /* req-start: method = 1*UPALPHA, nothing after it */
    for (size_t i = 0; i < n; i++)
        if (MSRP_UNLIKELY(q[i] < 'A' || q[i] > 'Z')) return MSRP_E_LINE;
    f->is_request      = true;
    f->method_name.p   = q;
    f->method_name.len = (uint32_t)n;
    f->method          = (uint8_t)msrp_method_from(q, n);
    return MSRP_OK;
}

/* Parses "Name: value" in [p, eol) into the next header slot. */
static int parse_header(msrp_frame_t* f, const char* p, const char* eol)
{
    const char* colon = memchr(p, ':', (size_t)(eol - p));
    if (MSRP_UNLIKELY(colon == NULL)) return MSRP_E_HEADER;

    const char* ne = colon; /* trim "Name : value" */
    while (ne > p && msrp_is_ws(ne[-1]))
        ne--;
    if (MSRP_UNLIKELY(ne == p)) return MSRP_E_HEADER;
    for (const char* c = p; c < ne; c++)
        if (MSRP_UNLIKELY(msrp_is_ws(*c))) return MSRP_E_HEADER;

    const char* v = colon + 1;
    while (v < eol && msrp_is_ws(*v))
        v++;
    const char* ve = eol;
    while (ve > v && msrp_is_ws(ve[-1]))
        ve--;

    if (MSRP_UNLIKELY(f->hdr_count >= MSRP_MAX_HDRS)) return MSRP_E_HEADERS;

    msrp_hdr_view_t* h = &f->hdrs[f->hdr_count++];
    h->id              = (uint8_t)msrp_hdr_from(p, (size_t)(ne - p));
    h->name.p          = p;
    h->name.len        = (uint32_t)(ne - p);
    h->value.p         = v;
    h->value.len       = (uint32_t)(ve - v);
    return MSRP_OK;
}

int msrp_frame_parse(msrp_frame_t* f, const char* buf, size_t len)
{
    if (MSRP_UNLIKELY(f == NULL || buf == NULL || len > (size_t)INT_MAX))
        return MSRP_E_INVAL;

    f->is_request  = false;
    f->method      = MSRP_M_UNKNOWN;
    f->method_name = (msrp_str_t){ NULL, 0 };
    f->tid         = (msrp_str_t){ NULL, 0 };
    f->status      = 0;
    f->comment     = (msrp_str_t){ NULL, 0 };
    f->cont        = 0;
    f->hdr_count   = 0;
    f->body        = (msrp_str_t){ NULL, 0 };

    const char* p   = buf;
    const char* end = buf + len;

    /* Keep-alive CRLFs may sit between frames on the stream. */
    while (p < end && (*p == '\r' || *p == '\n'))
        p++;

    /* Check the "MSRP " prefix against whatever has arrived, so a stream
     * that is not MSRP fails now instead of waiting for a line end that
     * may never come. */
    size_t avail = (size_t)(end - p);
    if (avail < 5) {
        if (memcmp(p, "MSRP ", avail) != 0) return MSRP_E_FRAME;
        return MSRP_E_SHORT;
    }
    if (MSRP_UNLIKELY(memcmp(p, "MSRP ", 5) != 0)) return MSRP_E_FRAME;

    const char* nl = memchr(p, '\n', avail);
    if (nl == NULL) return MSRP_E_SHORT;
    if (MSRP_UNLIKELY(nl[-1] != '\r')) return MSRP_E_LINE;
    int rc = parse_first_line(f, p + 5, nl - 1);
    if (MSRP_UNLIKELY(rc != MSRP_OK)) return rc;
    p = nl + 1;

    const char* tid  = f->tid.p;
    size_t      tlen = f->tid.len;

    /* Header block: ends at the end-line (no body) or at an empty line
     * (body follows). Lines are CRLF-terminated, no folding. */
    for (;;) {
        nl = memchr(p, '\n', (size_t)(end - p));
        if (nl == NULL) return MSRP_E_SHORT;
        if (MSRP_UNLIKELY(nl == p || nl[-1] != '\r')) return MSRP_E_HEADER;
        const char* eol = nl - 1;
        if (eol == p) { /* empty line: the body follows */
            p = nl + 1;
            break;
        }
        size_t n = (size_t)(eol - p);
        if (n >= MSRP_END_DASHES && memcmp(p, "-------", 7) == 0) {
            if (MSRP_UNLIKELY(n != 7 + tlen + 1 ||
                              memcmp(p + 7, tid, tlen) != 0 ||
                              !msrp_is_flag(p[7 + tlen])))
                return MSRP_E_FRAME;
            f->cont = p[7 + tlen];
            return (int)(nl + 1 - buf);
        }
        rc = parse_header(f, p, eol);
        if (MSRP_UNLIKELY(rc != MSRP_OK)) return rc;
        p = nl + 1;
    }

    /* Body: up to the first CRLF "-------" tid flag CRLF. A match on the
     * fixed part that continues with anything else (a longer id, a
     * stray byte after the flag) is data, so keep looking past it. */
    const char* body = p;
    for (const char* q = body;;) {
        const char* hit = msrp_find_end(q, end, tid, tlen);
        if (hit == NULL) return MSRP_E_SHORT;
        const char* fl = hit + 2 + 7 + tlen;
        if (fl >= end) return MSRP_E_SHORT;
        if (msrp_is_flag(*fl)) {
            if (fl + 1 >= end) return MSRP_E_SHORT;
            if (fl[1] == '\r') {
                if (fl + 2 >= end) return MSRP_E_SHORT;
                if (fl[2] == '\n') {
                    f->body.p   = body;
                    f->body.len = (uint32_t)(hit - body);
                    f->cont     = *fl;
                    return (int)(fl + 3 - buf);
                }
            }
        }
        q = hit + 1;
    }
}

const msrp_hdr_view_t* msrp_frame_find(const msrp_frame_t* f, msrp_hdr_t id)
{
    for (uint16_t i = 0; i < f->hdr_count; i++)
        if (f->hdrs[i].id == (uint8_t)id) return &f->hdrs[i];
    return NULL;
}

const msrp_hdr_view_t* msrp_frame_find_next(const msrp_frame_t*    f,
                                            const msrp_hdr_view_t* prev)
{
    if (MSRP_UNLIKELY(prev < f->hdrs || prev >= f->hdrs + f->hdr_count))
        return NULL;
    for (const msrp_hdr_view_t* h = prev + 1; h < f->hdrs + f->hdr_count; h++) {
        if (h->id != prev->id) continue;
        if (h->id != MSRP_H_OTHER) return h;
        if (h->name.len == prev->name.len &&
            msrp_ieq(h->name.p, prev->name.p, h->name.len))
            return h;
    }
    return NULL;
}

const msrp_hdr_view_t* msrp_frame_find_name(const msrp_frame_t* f,
                                            const char*         name)
{
    size_t     n  = strlen(name);
    msrp_hdr_t id = msrp_hdr_from(name, n);
    if (id != MSRP_H_OTHER) return msrp_frame_find(f, id);
    for (uint16_t i = 0; i < f->hdr_count; i++)
        if (f->hdrs[i].id == MSRP_H_OTHER && f->hdrs[i].name.len == n &&
            msrp_ieq(f->hdrs[i].name.p, name, n))
            return &f->hdrs[i];
    return NULL;
}
