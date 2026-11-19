#include "pfcp.h"
#include "endian.h"

#include <string.h>

/* PFCP IE wire profile for the generic TLV codec (task/inc/tlv.h). */
static const tlv_prof_t pfcp_ie_prof = TLV_PROF_PFCP;

static int pfcp_tlv_err(int rc)
{
    switch (rc) {
    case TLV_OK:         return PFCP_OK;
    case TLV_E_OVERFLOW: return PFCP_E_OVERFLOW;
    default:             return PFCP_E_INVAL;
    }
}

int pfcp_hdr_decode(const uint8_t* buf, size_t len, pfcp_hdr_t* out)
{
    if (TASK_UNLIKELY(!buf || !out)) return PFCP_E_INVAL;
    if (TASK_UNLIKELY(len < PFCP_HDR_NODE_LEN)) return PFCP_E_SHORT;

    const uint8_t flags = buf[0];
    out->version        = (uint8_t)((flags >> 5) & 0x07);
    out->fo             = (flags & 0x04) != 0;
    out->mp             = (flags & 0x02) != 0;
    out->s              = (flags & 0x01) != 0;
    out->message_type   = buf[1];
    out->length         = be16_load(buf + 2);

    if (TASK_UNLIKELY(out->version != PFCP_VERSION)) return PFCP_E_VERSION;

    const size_t hdr_len = out->s ? PFCP_HDR_SESSION_LEN : PFCP_HDR_NODE_LEN;
    if (TASK_UNLIKELY(len < hdr_len)) return PFCP_E_SHORT;

    /* Length counts everything after the first 4 octets (§7.2.2.4.1). */
    const size_t total = (size_t)out->length + 4;
    if (TASK_UNLIKELY(total > len)) return PFCP_E_LENGTH;
    if (TASK_UNLIKELY(total < hdr_len)) return PFCP_E_LENGTH;

    const uint8_t* p = buf + 4;
    if (out->s) {
        out->seid = be64_load(p);
        p += 8;
    } else {
        out->seid = 0;
    }
    out->sequence = be24_load(p);
    p += 3;
    /* Message priority lives in bits 8-5 of the last header octet, and
     * only in the session header (§7.2.2.3). */
    out->priority = (out->s && out->mp) ? (uint8_t)((p[0] >> 4) & 0x0F) : 0;

    return (int)hdr_len;
}

int pfcp_hdr_encode(uint8_t* buf, size_t cap, const pfcp_hdr_t* hdr)
{
    if (TASK_UNLIKELY(!buf || !hdr)) return PFCP_E_INVAL;
    if (TASK_UNLIKELY(hdr->mp && !hdr->s)) return PFCP_E_INVAL;
    const size_t hdr_len = hdr->s ? PFCP_HDR_SESSION_LEN : PFCP_HDR_NODE_LEN;
    if (TASK_UNLIKELY(cap < hdr_len)) return PFCP_E_OVERFLOW;

    uint8_t flags = (uint8_t)(PFCP_VERSION << 5);
    if (hdr->fo) flags |= 0x04;
    if (hdr->mp) flags |= 0x02;
    if (hdr->s) flags |= 0x01;

    buf[0] = flags;
    buf[1] = hdr->message_type;
    be16_store(buf + 2, hdr->length);

    uint8_t* p = buf + 4;
    if (hdr->s) {
        be64_store(p, hdr->seid);
        p += 8;
    }
    be24_store(p, hdr->sequence & 0x00FFFFFFu);
    p += 3;
    p[0] = hdr->mp ? (uint8_t)((hdr->priority & 0x0F) << 4) : 0;

    return (int)hdr_len;
}

int pfcp_hdr_finalize(pfcp_wbuf_t* w, size_t hdr_off)
{
    if (TASK_UNLIKELY(w->overflow)) return PFCP_E_OVERFLOW;
    if (TASK_UNLIKELY(hdr_off + PFCP_HDR_NODE_LEN > w->off))
        return PFCP_E_INVAL;

    const size_t length_field = w->off - hdr_off - 4;
    if (TASK_UNLIKELY(length_field > 0xFFFFu)) return PFCP_E_OVERFLOW;

    be16_store(w->buf + hdr_off + 2, (uint16_t)length_field);
    return PFCP_OK;
}

void pfcp_ie_iter_init(pfcp_ie_iter_t* it, const uint8_t* payload, size_t len)
{
    tlv_iter_init(it, &pfcp_ie_prof, payload, len);
}

bool pfcp_ie_iter_next(pfcp_ie_iter_t* it, pfcp_ie_view_t* out)
{
    tlv_view_t v;
    if (!tlv_iter_next(it, &v)) return false;

    out->type  = (uint16_t)v.type;
    out->len   = (uint16_t)v.len;
    out->value = v.value;
    return true;
}

void pfcp_ie_iter_grouped(pfcp_ie_iter_t* it, const pfcp_ie_view_t* grouped)
{
    tlv_iter_init(it, &pfcp_ie_prof, grouped->value, grouped->len);
}

void pfcp_view_iter(pfcp_ie_iter_t* it, pfcp_view_t v)
{
    tlv_iter_init(it, &pfcp_ie_prof, v.data, v.data ? v.len : 0);
}

int pfcp_ie_vendor(const pfcp_ie_view_t* ie, uint16_t* enterprise,
                   pfcp_view_t* data)
{
    if (TASK_UNLIKELY(!ie || ie->type < PFCP_IE_VENDOR_MIN || ie->len < 2))
        return PFCP_E_INVAL;
    if (enterprise) *enterprise = be16_load(ie->value);
    if (data) {
        data->data = ie->value + 2;
        data->len  = (uint16_t)(ie->len - 2);
    }
    return PFCP_OK;
}

void pfcp_wbuf_init(pfcp_wbuf_t* w, uint8_t* buf, size_t cap)
{
    tlv_wbuf_init(w, buf, cap);
}

int pfcp_ie_put(pfcp_wbuf_t* w, uint16_t type, const void* val, uint16_t vlen)
{
    return pfcp_tlv_err(tlv_put(w, &pfcp_ie_prof, type, 0, val, vlen));
}

int pfcp_ie_put_u8(pfcp_wbuf_t* w, uint16_t type, uint8_t v)
{
    return pfcp_ie_put(w, type, &v, 1);
}

int pfcp_ie_put_u16(pfcp_wbuf_t* w, uint16_t type, uint16_t v)
{
    uint8_t b[2];
    be16_store(b, v);
    return pfcp_ie_put(w, type, b, sizeof b);
}

int pfcp_ie_put_u32(pfcp_wbuf_t* w, uint16_t type, uint32_t v)
{
    uint8_t b[4];
    be32_store(b, v);
    return pfcp_ie_put(w, type, b, sizeof b);
}

int pfcp_ie_put_vendor(pfcp_wbuf_t* w, uint16_t type, uint16_t enterprise,
                       const void* val, uint16_t vlen)
{
    if (TASK_UNLIKELY(type < PFCP_IE_VENDOR_MIN || vlen > 0xFFFFu - 2))
        return PFCP_E_INVAL;
    const int h = pfcp_ie_begin(w, type);
    if (h < 0) return h;
    uint8_t eid[2];
    be16_store(eid, enterprise);
    int rc = pfcp_tlv_err(tlv_wbuf_reserve(w, 2u + vlen));
    if (rc) return rc;
    memcpy(w->buf + w->off, eid, 2);
    if (vlen) memcpy(w->buf + w->off + 2, val, vlen);
    w->off += 2u + vlen;
    return pfcp_ie_end(w, h);
}

int pfcp_ie_begin(pfcp_wbuf_t* w, uint16_t type)
{
    const int h = tlv_begin(w, &pfcp_ie_prof, type, 0);
    return h < 0 ? pfcp_tlv_err(h) : h;
}

int pfcp_ie_end(pfcp_wbuf_t* w, int handle)
{
    return pfcp_tlv_err(tlv_end(w, &pfcp_ie_prof, handle));
}
