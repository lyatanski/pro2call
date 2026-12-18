#ifndef MSRP_INTL_H
#define MSRP_INTL_H

/* Private helpers shared by the msrp sources. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(__GNUC__) || defined(__clang__)
#define MSRP_LIKELY(x)   __builtin_expect(!!(x), 1)
#define MSRP_UNLIKELY(x) __builtin_expect(!!(x), 0)
#else
#define MSRP_LIKELY(x)   (x)
#define MSRP_UNLIKELY(x) (x)
#endif

/* ASCII lowercase for the characters legal in tokens and header names;
 * '|0x20' maps A-Z onto a-z and leaves digits and '-' alone. */
static inline char msrp_lc(char c)
{
    return (char)(c | 0x20);
}

/* Case-insensitive equality, neither side pre-lowered. */
static inline bool msrp_ieq(const char* a, const char* b, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (msrp_lc(a[i]) != msrp_lc(b[i])) return false;
    return true;
}

static inline bool msrp_is_ws(char c)
{
    return c == ' ' || c == '\t';
}

static inline bool msrp_is_digit(char c)
{
    return c >= '0' && c <= '9';
}

static inline bool msrp_is_alnum(char c)
{
    return msrp_is_digit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

/* The continuation flags an end-line may close with. */
static inline bool msrp_is_flag(char c)
{
    return c == '$' || c == '+' || c == '#';
}

/* Parse an unsigned decimal run of exactly [p, p+n). Returns false on
 * empty input, a non-digit, or more than 19 digits (which keeps the
 * accumulator below UINT64_MAX without an overflow check per digit). */
static inline bool msrp_parse_u64(const char* p, size_t n, uint64_t* out)
{
    if (n == 0 || n > 19) return false;
    uint64_t v = 0;
    for (size_t i = 0; i < n; i++) {
        if (!msrp_is_digit(p[i])) return false;
        v = v * 10 + (uint64_t)(p[i] - '0');
    }
    *out = v;
    return true;
}

/* First occurrence of CRLF "-------" tid in [p, end), or NULL. Only the
 * fixed part is matched; the caller checks the flag and the CRLF that
 * must follow. memmem() is a GNU extension, and the needle is short
 * enough that a memchr() walk over '\r' is all it takes. */
static inline const char* msrp_find_end(const char* p, const char* end,
                                        const char* tid, size_t tlen)
{
    size_t need = 2 + 7 + tlen;
    while ((size_t)(end - p) >= need) {
        const char* cr = memchr(p, '\r', (size_t)(end - p) - need + 1);
        if (cr == NULL) return NULL;
        if (memcmp(cr, "\r\n-------", 9) == 0 && memcmp(cr + 9, tid, tlen) == 0)
            return cr;
        p = cr + 1;
    }
    return NULL;
}

#endif /* MSRP_INTL_H */
