#ifndef PFCP_H
#define PFCP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "tlv.h"

#ifdef __cplusplus
extern "C" {
#endif

/* PFCP codec — 3GPP TS 29.244 (Sx / N4 / N4mb).
 *
 * The IE layer binds the generic zero-copy TLV codec (task/inc/tlv.h)
 * to the PFCP wire profile; the message header codec is local.
 *
 * Decode is zero-copy: the iterator yields (type, length, value) views
 * over the caller's buffer. Grouped IEs are walked by nesting a second
 * iterator over the parent IE's value range.
 *
 * Encode writes directly into a caller-supplied buffer; no allocation.
 * Grouped IEs use begin/end pairs that backfill the length field.
 *
 * Wire layout reference (§7.2.2, §8.1.1):
 *   node header    (8 B) : flags | type | length(2) | seq(3) | spare
 *   session header (16 B): flags | type | length(2) | SEID(8) | seq(3) |
 *                           priority/spare
 *   flags octet           : version(3) | spare(2) | FO | MP | S
 *   IE            (4+N B) : type(2) | length(2) | value(length)
 *   vendor IE             : type >= 32768, value = Enterprise ID(2) | data
 *
 * The message-type and IE-type enums are generated from the spec tables
 * into pfcp_msg.h, together with the typed messages. */

enum {
    PFCP_VERSION         = 1,
    PFCP_PORT            = 8805, /* §4.2.2 */
    PFCP_HDR_NODE_LEN    = 8,    /* S = 0 */
    PFCP_HDR_SESSION_LEN = 16,   /* S = 1 */
    PFCP_IE_HDR_LEN      = 4,
    PFCP_IE_VENDOR_MIN   = 32768 /* §8.1.1: vendor-specific IE types */
};

typedef enum {
    PFCP_OK         = 0,
    PFCP_E_SHORT    = -1, /* input buffer truncated */
    PFCP_E_VERSION  = -2, /* not PFCP version 1 */
    PFCP_E_LENGTH   = -3, /* header length field inconsistent with buffer */
    PFCP_E_OVERFLOW = -4, /* write buffer too small */
    PFCP_E_INVAL    = -5, /* invalid argument */
    PFCP_E_MISSING  = -6, /* mandatory IE absent */
    PFCP_E_TOO_MANY = -7  /* more repeated IEs than the typed struct holds */
} pfcp_err_t;

/* Decoded header in host byte order. */
typedef struct {
    uint8_t  version;      /* must be 1 */
    bool     fo;           /* Follow On: another message follows (§6.5) */
    bool     mp;           /* message priority present (session only) */
    bool     s;            /* SEID present: false for node messages */
    uint8_t  message_type;
    uint16_t length;       /* bytes following octet 4 (incl. SEID + seq) */
    uint64_t seid;         /* 0 when !s */
    uint32_t sequence;     /* 24-bit */
    uint8_t  priority;     /* 0..15, 0 highest; 0 when !mp */
} pfcp_hdr_t;

/* IE view — points into the caller's input buffer. No ownership, no copy. */
typedef struct {
    uint16_t       type;
    uint16_t       len; /* value length */
    const uint8_t* value;
} pfcp_ie_view_t;

/* Borrowed byte range; data == NULL means the field is absent. */
typedef struct {
    const uint8_t* data;
    uint16_t       len;
} pfcp_view_t;

/* Iterator and write buffer are the generic TLV codec's types, bound to
 * the PFCP IE wire profile by the functions below. Write-buffer overflow
 * is sticky: once set, all subsequent ops fail. */
typedef tlv_iter_t pfcp_ie_iter_t;
typedef tlv_wbuf_t pfcp_wbuf_t;

/* ---- Header ---- */

/* Decode header. Returns header byte count (8 or 16) on success, or a
 * negative pfcp_err_t. The message occupies length + 4 bytes; when fo is
 * set another message starts right after it (bundling, §7.2.1A). */
API_EXPORT int pfcp_hdr_decode(const uint8_t* buf, size_t len, pfcp_hdr_t* out);

/* Encode header. Returns header byte count on success, negative on error.
 * The Length field is taken from hdr->length; use pfcp_hdr_finalize() to
 * backfill it after writing IEs. */
API_EXPORT int pfcp_hdr_encode(uint8_t* buf, size_t cap, const pfcp_hdr_t* hdr);

/* Backfill the Length field of a header written at hdr_off. Call once
 * all IEs are written. */
API_EXPORT int pfcp_hdr_finalize(pfcp_wbuf_t* w, size_t hdr_off);

/* ---- IE walk (zero-copy decode) ---- */

API_EXPORT void pfcp_ie_iter_init(pfcp_ie_iter_t* it, const uint8_t* payload,
                                  size_t len);

/* Returns true with *out filled; false at end-of-stream or on truncation. */
API_EXPORT bool pfcp_ie_iter_next(pfcp_ie_iter_t* it, pfcp_ie_view_t* out);

/* Initialize an iterator over a grouped IE's children. */
API_EXPORT void pfcp_ie_iter_grouped(pfcp_ie_iter_t* it,
                                     const pfcp_ie_view_t* grouped);

/* Same, over a grouped IE captured as a view in a typed message. */
API_EXPORT void pfcp_view_iter(pfcp_ie_iter_t* it, pfcp_view_t v);

/* Vendor-specific IE (type >= 32768): split off the Enterprise ID.
 * Returns PFCP_E_INVAL for a 3GPP IE or one too short to carry it. */
API_EXPORT int pfcp_ie_vendor(const pfcp_ie_view_t* ie, uint16_t* enterprise,
                              pfcp_view_t* data);

/* ---- IE write (encode into caller's buffer) ---- */

API_EXPORT void pfcp_wbuf_init(pfcp_wbuf_t* w, uint8_t* buf, size_t cap);

/* Returns 0 on success, negative pfcp_err_t on error. */
API_EXPORT int pfcp_ie_put(pfcp_wbuf_t* w, uint16_t type, const void* val,
                           uint16_t vlen);

/* Integer shortcuts (host -> network byte order). */
API_EXPORT int pfcp_ie_put_u8(pfcp_wbuf_t* w, uint16_t type, uint8_t v);
API_EXPORT int pfcp_ie_put_u16(pfcp_wbuf_t* w, uint16_t type, uint16_t v);
API_EXPORT int pfcp_ie_put_u32(pfcp_wbuf_t* w, uint16_t type, uint32_t v);

/* Vendor-specific IE: writes Enterprise ID then data. */
API_EXPORT int pfcp_ie_put_vendor(pfcp_wbuf_t* w, uint16_t type,
                                  uint16_t enterprise, const void* val,
                                  uint16_t vlen);

/* Grouped IE: write begin, then any child IEs, then end. The end call
 * backfills the parent's length. Begin returns a handle (offset) or a
 * negative error; pass it back to end. */
API_EXPORT int pfcp_ie_begin(pfcp_wbuf_t* w, uint16_t type);
API_EXPORT int pfcp_ie_end(pfcp_wbuf_t* w, int handle);

#ifdef __cplusplus
}
#endif

#endif /* PFCP_H */
