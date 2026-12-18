#include <limits.h>
#include <string.h>

#include "msrp.h"
#include "msrp_intl.h"

/* Everything lands directly in the caller's buffer; overflow is sticky
 * so a whole frame can be written and checked once at msrp_put_end(). */

static bool put(msrp_wbuf_t* w, const void* p, size_t n)
{
    if (MSRP_UNLIKELY(w->overflow || n > w->cap - w->off)) {
        w->overflow = true;
        return false;
    }
    if (n) memcpy(w->buf + w->off, p, n);
    w->off += n;
    return true;
}

void msrp_wbuf_init(msrp_wbuf_t* w, char* buf, size_t cap)
{
    w->buf      = buf;
    w->cap      = cap > (size_t)INT_MAX ? (size_t)INT_MAX : cap;
    w->off      = 0;
    w->overflow = (buf == NULL);
}

int msrp_put_request(msrp_wbuf_t* w, const char* tid, size_t tlen,
                     msrp_method_t m)
{
    const char* name = msrp_method_name(m);
    if (MSRP_UNLIKELY(name[0] == '\0' || !msrp_tid_valid(tid, tlen)))
        return MSRP_E_INVAL;
    put(w, "MSRP ", 5);
    put(w, tid, tlen);
    put(w, " ", 1);
    put(w, name, strlen(name));
    put(w, "\r\n", 2);
    return w->overflow ? MSRP_E_OVERFLOW : MSRP_OK;
}

int msrp_put_response(msrp_wbuf_t* w, const char* tid, size_t tlen,
                      unsigned status, const char* comment, size_t clen)
{
    if (MSRP_UNLIKELY(status < 100 || status > 999 ||
                      !msrp_tid_valid(tid, tlen)))
        return MSRP_E_INVAL;
    if (comment == NULL) {
        comment = msrp_status_phrase(status);
        clen    = strlen(comment);
    }
    if (MSRP_UNLIKELY(memchr(comment, '\r', clen) != NULL ||
                      memchr(comment, '\n', clen) != NULL))
        return MSRP_E_INVAL;
    put(w, "MSRP ", 5);
    put(w, tid, tlen);
    char code[4] = { ' ', (char)('0' + status / 100),
                     (char)('0' + status / 10 % 10),
                     (char)('0' + status % 10) };
    put(w, code, 4);
    if (clen) {
        put(w, " ", 1);
        put(w, comment, clen);
    }
    put(w, "\r\n", 2);
    return w->overflow ? MSRP_E_OVERFLOW : MSRP_OK;
}

int msrp_put_hdr_name(msrp_wbuf_t* w, const char* name, size_t nlen,
                      const char* val, size_t vlen)
{
    if (MSRP_UNLIKELY(name == NULL || nlen == 0 || (val == NULL && vlen != 0)))
        return MSRP_E_INVAL;
    /* A CR or LF in either half would forge a line of its own — worse,
     * an end-line. */
    if (MSRP_UNLIKELY(
            memchr(name, '\r', nlen) || memchr(name, '\n', nlen) ||
            memchr(name, ':', nlen) ||
            (vlen && (memchr(val, '\r', vlen) || memchr(val, '\n', vlen)))))
        return MSRP_E_INVAL;
    put(w, name, nlen);
    put(w, ": ", 2);
    put(w, val, vlen);
    put(w, "\r\n", 2);
    return w->overflow ? MSRP_E_OVERFLOW : MSRP_OK;
}

int msrp_put_hdr(msrp_wbuf_t* w, msrp_hdr_t id, const char* val, size_t vlen)
{
    const char* name = msrp_hdr_name(id);
    if (MSRP_UNLIKELY(name[0] == '\0')) return MSRP_E_INVAL;
    return msrp_put_hdr_name(w, name, strlen(name), val, vlen);
}

int msrp_put_end(msrp_wbuf_t* w, const void* body, size_t blen, const char* tid,
                 size_t tlen, char cont)
{
    if (MSRP_UNLIKELY((body == NULL && blen != 0) || blen > UINT32_MAX ||
                      !msrp_tid_valid(tid, tlen) || !msrp_is_flag(cont)))
        return MSRP_E_INVAL;
    if (blen) {
        /* The receiver ends the body at the first CRLF "-------" tid flag
         * CRLF (RFC 4975 §7.1); one inside the body would truncate it
         * there. That includes one at the very end, which the CRLF
         * written after the body completes. Look-alikes that the parser
         * keeps as data are fine. */
        const char* b  = body;
        const char* be = b + blen;
        for (const char* hit = b;
             (hit = msrp_find_end(hit, be, tid, tlen)) != NULL; hit++) {
            const char* fl = hit + 2 + 7 + tlen;
            if (fl < be && msrp_is_flag(*fl) &&
                (fl + 1 == be ||
                 (be - fl >= 3 && fl[1] == '\r' && fl[2] == '\n')))
                return MSRP_E_INVAL;
        }
        put(w, "\r\n", 2);
        put(w, body, blen);
        put(w, "\r\n", 2);
    }
    put(w, "-------", 7);
    put(w, tid, tlen);
    put(w, &cont, 1);
    put(w, "\r\n", 2);
    return w->overflow ? MSRP_E_OVERFLOW : (int)w->off;
}
