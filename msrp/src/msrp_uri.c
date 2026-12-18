#include <string.h>

#include "msrp.h"
#include "msrp_intl.h"

/* All parsers here slice into the input; nothing is copied. */

static const char* find_any(const char* p, const char* end, const char* set)
{
    for (; p < end; p++)
        for (const char* s = set; *s; s++)
            if (*p == *s) return p;
    return end;
}

/* host[:port] over exactly [p, end), host maybe an [IPv6] literal. */
static int parse_hostport(const char* p, const char* end, msrp_str_t* host,
                          uint16_t* port)
{
    const char* q;
    if (p < end && *p == '[') {
        const char* close = memchr(p, ']', (size_t)(end - p));
        if (MSRP_UNLIKELY(close == NULL)) return MSRP_E_URI;
        host->p   = p + 1;
        host->len = (uint32_t)(close - p - 1);
        q         = close + 1;
    } else {
        q         = find_any(p, end, ":");
        host->p   = p;
        host->len = (uint32_t)(q - p);
    }
    if (MSRP_UNLIKELY(host->len == 0)) return MSRP_E_URI;

    *port = 0;
    if (q == end) return MSRP_OK;
    if (MSRP_UNLIKELY(*q != ':')) return MSRP_E_URI;
    uint64_t v;
    if (MSRP_UNLIKELY(!msrp_parse_u64(q + 1, (size_t)(end - q - 1), &v) ||
                      v == 0 || v > UINT16_MAX))
        return MSRP_E_URI;
    *port = (uint16_t)v;
    return MSRP_OK;
}

int msrp_uri_parse(msrp_uri_t* u, const char* buf, size_t len)
{
    if (MSRP_UNLIKELY(u == NULL || buf == NULL)) return MSRP_E_INVAL;

    const char* p   = buf;
    const char* end = buf + len;

    u->user       = (msrp_str_t){ NULL, 0 };
    u->host       = (msrp_str_t){ NULL, 0 };
    u->port       = 0;
    u->session_id = (msrp_str_t){ NULL, 0 };
    u->transport  = (msrp_str_t){ NULL, 0 };
    u->params     = (msrp_str_t){ NULL, 0 };

    /* The scheme is case-insensitive (RFC 3986 §3.1). */
    if (len >= 7 && msrp_ieq(p, "msrp://", 7)) {
        u->scheme = MSRP_URI_MSRP;
        p += 7;
    } else if (len >= 8 && msrp_ieq(p, "msrps://", 8)) {
        u->scheme = MSRP_URI_MSRPS;
        p += 8;
    } else {
        return MSRP_E_URI;
    }

    /* authority runs to the session-id's '/' or the transport's ';' */
    const char* aend = find_any(p, end, "/;");
    const char* at   = NULL;
    for (const char* q = aend; q > p;) /* last '@' wins */
        if (*--q == '@') {
            at = q;
            break;
        }
    if (at) {
        u->user.p   = p;
        u->user.len = (uint32_t)(at - p);
        p           = at + 1;
    }
    int rc = parse_hostport(p, aend, &u->host, &u->port);
    if (MSRP_UNLIKELY(rc != MSRP_OK)) return rc;
    p = aend;

    if (p < end && *p == '/') {
        const char* semi  = find_any(p + 1, end, ";");
        u->session_id.p   = p + 1;
        u->session_id.len = (uint32_t)(semi - p - 1);
        if (MSRP_UNLIKELY(u->session_id.len == 0)) return MSRP_E_URI;
        p = semi;
    }

    /* ";" transport is mandatory, URI parameters may follow it */
    if (MSRP_UNLIKELY(p == end || *p != ';')) return MSRP_E_URI;
    p++;
    const char* te   = find_any(p, end, ";");
    u->transport.p   = p;
    u->transport.len = (uint32_t)(te - p);
    if (MSRP_UNLIKELY(u->transport.len == 0)) return MSRP_E_URI;
    for (const char* c = p; c < te; c++)
        if (MSRP_UNLIKELY(!msrp_is_alnum(*c))) return MSRP_E_URI;
    if (te < end) {
        u->params.p   = te + 1;
        u->params.len = (uint32_t)(end - te - 1);
    }
    return MSRP_OK;
}

/* Next whitespace-separated element at or after *p; false at the end. */
static bool next_elem(const char** p, const char* end, msrp_str_t* out)
{
    const char* q = *p;
    while (q < end && (msrp_is_ws(*q) || *q == '\r' || *q == '\n'))
        q++;
    if (q == end) return false;
    const char* e = q;
    while (e < end && !msrp_is_ws(*e) && *e != '\r' && *e != '\n')
        e++;
    out->p   = q;
    out->len = (uint32_t)(e - q);
    *p       = e;
    return true;
}

unsigned msrp_path_count(msrp_str_t value)
{
    if (value.p == NULL) return 0;
    const char* p   = value.p;
    const char* end = value.p + value.len;
    msrp_str_t  e;
    unsigned    n = 0;
    while (next_elem(&p, end, &e))
        n++;
    return n;
}

int msrp_path_at(msrp_str_t value, unsigned i, msrp_str_t* out)
{
    if (MSRP_UNLIKELY(out == NULL)) return MSRP_E_INVAL;
    if (value.p == NULL) return MSRP_E_MISSING;
    const char* p   = value.p;
    const char* end = value.p + value.len;
    msrp_str_t  e;
    for (unsigned k = 0; next_elem(&p, end, &e); k++)
        if (k == i) {
            *out = e;
            return MSRP_OK;
        }
    return MSRP_E_MISSING;
}

/* A decimal or "*" field over exactly [p, e). */
static bool range_field(const char* p, const char* e, uint64_t* v, bool* star)
{
    *v    = 0;
    *star = (e - p == 1 && *p == '*');
    return *star || msrp_parse_u64(p, (size_t)(e - p), v);
}

int msrp_byte_range_parse(msrp_str_t value, msrp_byte_range_t* out)
{
    if (MSRP_UNLIKELY(out == NULL || value.p == NULL)) return MSRP_E_INVAL;

    const char* p   = value.p;
    const char* end = value.p + value.len;

    const char* dash  = find_any(p, end, "-");
    const char* slash = find_any(dash, end, "/");
    if (MSRP_UNLIKELY(dash == end || slash == end)) return MSRP_E_HEADER;

    bool star;
    if (MSRP_UNLIKELY(!msrp_parse_u64(p, (size_t)(dash - p), &out->start) ||
                      out->start == 0))
        return MSRP_E_HEADER;
    if (MSRP_UNLIKELY(!range_field(dash + 1, slash, &out->end, &star)))
        return MSRP_E_HEADER;
    out->end_star = star;
    if (MSRP_UNLIKELY(!range_field(slash + 1, end, &out->total, &star)))
        return MSRP_E_HEADER;
    out->total_star = star;
    return MSRP_OK;
}

int msrp_status_hdr_parse(msrp_str_t value, msrp_status_hdr_t* out)
{
    if (MSRP_UNLIKELY(out == NULL || value.p == NULL)) return MSRP_E_INVAL;

    const char* p = value.p;
    size_t      n = value.len;

    /* namespace SP status-code [SP comment] — both fields 3DIGIT */
    if (MSRP_UNLIKELY(n < 7 || p[3] != ' ' || (n > 7 && p[7] != ' ')))
        return MSRP_E_HEADER;
    for (int i = 0; i < 3; i++)
        if (MSRP_UNLIKELY(!msrp_is_digit(p[i]) || !msrp_is_digit(p[4 + i])))
            return MSRP_E_HEADER;

    out->ns   = (uint16_t)((p[0] - '0') * 100 + (p[1] - '0') * 10 + p[2] - '0');
    out->code = (uint16_t)((p[4] - '0') * 100 + (p[5] - '0') * 10 + p[6] - '0');
    out->comment.p   = n > 7 ? p + 8 : p + 7;
    out->comment.len = n > 7 ? (uint32_t)(n - 8) : 0;
    return MSRP_OK;
}
