#include "pfcp_ie.h"
#include "pfcp_msg.h"
#include "endian.h"

#include <string.h>

/* Typed IE value codecs — TS 29.244 §8.2. Each decoder walks one value
 * with a bounds-checked cursor; each encoder builds the value on the
 * stack and emits it through pfcp_ie_put. */

typedef struct {
    const uint8_t* p;
    size_t         n;
} cur_t;

static bool take(cur_t* c, void* dst, size_t k)
{
    if (c->n < k) return false;
    if (dst) memcpy(dst, c->p, k);
    c->p += k;
    c->n -= k;
    return true;
}

static int start(pfcp_view_t v, cur_t* c)
{
    if (!v.data) return PFCP_E_INVAL;
    c->p = v.data;
    c->n = v.len;
    return c->n ? PFCP_OK : PFCP_E_SHORT;
}

int pfcp_dec_u8(pfcp_view_t v, uint8_t* out)
{
    if (!v.data || !out) return PFCP_E_INVAL;
    if (v.len < 1) return PFCP_E_SHORT;
    *out = v.data[0];
    return PFCP_OK;
}

int pfcp_dec_u16(pfcp_view_t v, uint16_t* out)
{
    if (!v.data || !out) return PFCP_E_INVAL;
    if (v.len < 2) return PFCP_E_SHORT;
    *out = be16_load(v.data);
    return PFCP_OK;
}

int pfcp_dec_u32(pfcp_view_t v, uint32_t* out)
{
    if (!v.data || !out) return PFCP_E_INVAL;
    if (v.len < 4) return PFCP_E_SHORT;
    *out = be32_load(v.data);
    return PFCP_OK;
}

int pfcp_dec_interface(pfcp_view_t v, uint8_t* out)
{
    int rc = pfcp_dec_u8(v, out);
    if (!rc) *out &= 0x0f;
    return rc;
}

int pfcp_dec_apply_action(pfcp_view_t v, uint16_t* out)
{
    if (!v.data || !out) return PFCP_E_INVAL;
    if (v.len < 1) return PFCP_E_SHORT;
    *out = v.data[0];
    if (v.len >= 2) *out |= (uint16_t)(v.data[1] << 8);
    return PFCP_OK;
}

int pfcp_dec_node_id(pfcp_view_t v, pfcp_node_id_t* out)
{
    cur_t c;
    int   rc = start(v, &c);
    if (rc) return rc;
    memset(out, 0, sizeof *out);
    uint8_t t;
    take(&c, &t, 1);
    out->type = t & 0x0f;
    switch (out->type) {
    case PFCP_NODE_IPV4: return take(&c, out->addr, 4) ? PFCP_OK : PFCP_E_SHORT;
    case PFCP_NODE_IPV6:
        return take(&c, out->addr, 16) ? PFCP_OK : PFCP_E_SHORT;
    case PFCP_NODE_FQDN:
        out->fqdn.data = c.p;
        out->fqdn.len  = (uint16_t)c.n;
        return PFCP_OK;
    }
    return PFCP_E_INVAL;
}

int pfcp_dec_fseid(pfcp_view_t v, pfcp_fseid_t* out)
{
    cur_t c;
    int   rc = start(v, &c);
    if (rc) return rc;
    memset(out, 0, sizeof *out);
    uint8_t f, s[8];
    take(&c, &f, 1);
    out->v6 = f & 0x01;
    out->v4 = (f & 0x02) != 0;
    if (!take(&c, s, 8)) return PFCP_E_SHORT;
    out->seid = be64_load(s);
    if (out->v4 && !take(&c, out->addr4, 4)) return PFCP_E_SHORT;
    if (out->v6 && !take(&c, out->addr6, 16)) return PFCP_E_SHORT;
    return PFCP_OK;
}

int pfcp_dec_fteid(pfcp_view_t v, pfcp_fteid_t* out)
{
    cur_t c;
    int   rc = start(v, &c);
    if (rc) return rc;
    memset(out, 0, sizeof *out);
    uint8_t f;
    take(&c, &f, 1);
    out->v4   = f & 0x01;
    out->v6   = (f & 0x02) != 0;
    out->ch   = (f & 0x04) != 0;
    out->chid = (f & 0x08) != 0;
    if (out->ch) {
        /* CH: no TEID, no addresses; V4/V6 say which family to pick. */
        if (out->chid && !take(&c, &out->choose_id, 1)) return PFCP_E_SHORT;
        return PFCP_OK;
    }
    uint8_t t[4];
    if (!take(&c, t, 4)) return PFCP_E_SHORT;
    out->teid = be32_load(t);
    if (out->v4 && !take(&c, out->addr4, 4)) return PFCP_E_SHORT;
    if (out->v6 && !take(&c, out->addr6, 16)) return PFCP_E_SHORT;
    return PFCP_OK;
}

int pfcp_dec_ue_ip(pfcp_view_t v, pfcp_ue_ip_t* out)
{
    cur_t c;
    int   rc = start(v, &c);
    if (rc) return rc;
    memset(out, 0, sizeof *out);
    uint8_t f;
    take(&c, &f, 1);
    out->v6    = f & 0x01;
    out->v4    = (f & 0x02) != 0;
    out->sd    = (f & 0x04) != 0;
    bool ipv6d = (f & 0x08) != 0;
    out->chv4  = (f & 0x10) != 0;
    out->chv6  = (f & 0x20) != 0;
    bool ip6pl = (f & 0x40) != 0;
    if (out->v4 && !take(&c, out->addr4, 4)) return PFCP_E_SHORT;
    if (out->v6 && !take(&c, out->addr6, 16)) return PFCP_E_SHORT;
    if (ipv6d && !take(&c, NULL, 1)) return PFCP_E_SHORT;
    if (ip6pl && !take(&c, &out->ipv6_prefix_len, 1)) return PFCP_E_SHORT;
    return PFCP_OK;
}

int pfcp_dec_ohc(pfcp_view_t v, pfcp_ohc_t* out)
{
    cur_t c;
    int   rc = start(v, &c);
    if (rc) return rc;
    memset(out, 0, sizeof *out);
    uint8_t d[2], t[4];
    if (!take(&c, d, 2)) return PFCP_E_SHORT;
    out->desc = be16_load(d);
    if (out->desc & (PFCP_OHC_GTPU_UDP_IPV4 | PFCP_OHC_GTPU_UDP_IPV6)) {
        if (!take(&c, t, 4)) return PFCP_E_SHORT;
        out->teid = be32_load(t);
    }
    if (out->desc &
            (PFCP_OHC_GTPU_UDP_IPV4 | PFCP_OHC_UDP_IPV4 | PFCP_OHC_IPV4) &&
        !take(&c, out->addr4, 4))
        return PFCP_E_SHORT;
    if (out->desc &
            (PFCP_OHC_GTPU_UDP_IPV6 | PFCP_OHC_UDP_IPV6 | PFCP_OHC_IPV6) &&
        !take(&c, out->addr6, 16))
        return PFCP_E_SHORT;
    if (out->desc & (PFCP_OHC_UDP_IPV4 | PFCP_OHC_UDP_IPV6)) {
        if (!take(&c, t, 2)) return PFCP_E_SHORT;
        out->port = be16_load(t);
    }
    return PFCP_OK; /* C-TAG / S-TAG (Ethernet PDU sessions) not decoded */
}

int pfcp_dec_sdf(pfcp_view_t v, pfcp_sdf_t* out)
{
    cur_t c;
    int   rc = start(v, &c);
    if (rc) return rc;
    memset(out, 0, sizeof *out);
    uint8_t f, b[4];
    take(&c, &f, 1);
    if (!take(&c, NULL, 1)) return PFCP_E_SHORT; /* spare octet */
    if (f & 0x01) {                              /* FD */
        if (!take(&c, b, 2)) return PFCP_E_SHORT;
        uint16_t n                 = be16_load(b);
        out->flow_description.data = c.p;
        out->flow_description.len  = n;
        if (!take(&c, NULL, n)) return PFCP_E_SHORT;
    }
    if (f & 0x02) { /* TTC */
        if (!take(&c, b, 2)) return PFCP_E_SHORT;
        out->has_tos  = true;
        out->tos_mask = be16_load(b);
    }
    if (f & 0x04) { /* SPI */
        if (!take(&c, b, 4)) return PFCP_E_SHORT;
        out->has_spi = true;
        out->spi     = be32_load(b);
    }
    if (f & 0x08) { /* FL */
        if (!take(&c, b, 3)) return PFCP_E_SHORT;
        out->has_flow_label = true;
        out->flow_label =
            ((uint32_t)b[0] << 16 | (uint32_t)b[1] << 8 | b[2]) & 0xFFFFF;
    }
    if (f & 0x10) { /* BID */
        if (!take(&c, b, 4)) return PFCP_E_SHORT;
        out->has_filter_id = true;
        out->filter_id     = be32_load(b);
    }
    return PFCP_OK;
}

/* ---- encode ---- */

int pfcp_put_node_id(pfcp_wbuf_t* w, const pfcp_node_id_t* n)
{
    uint8_t v[1 + 255];
    size_t  k = 1;
    v[0]      = n->type & 0x0f;
    switch (n->type) {
    case PFCP_NODE_IPV4:
        memcpy(v + 1, n->addr, 4);
        k += 4;
        break;
    case PFCP_NODE_IPV6:
        memcpy(v + 1, n->addr, 16);
        k += 16;
        break;
    case PFCP_NODE_FQDN:
        if (!n->fqdn.data || n->fqdn.len > 255) return PFCP_E_INVAL;
        memcpy(v + 1, n->fqdn.data, n->fqdn.len);
        k += n->fqdn.len;
        break;
    default: return PFCP_E_INVAL;
    }
    return pfcp_ie_put(w, PFCP_IE_NODE_ID, v, (uint16_t)k);
}

int pfcp_put_fseid(pfcp_wbuf_t* w, const pfcp_fseid_t* f)
{
    uint8_t v[1 + 8 + 4 + 16];
    size_t  k = 9;
    v[0]      = (uint8_t)((f->v6 ? 0x01 : 0) | (f->v4 ? 0x02 : 0));
    be64_store(v + 1, f->seid);
    if (f->v4) {
        memcpy(v + k, f->addr4, 4);
        k += 4;
    }
    if (f->v6) {
        memcpy(v + k, f->addr6, 16);
        k += 16;
    }
    return pfcp_ie_put(w, PFCP_IE_FSEID, v, (uint16_t)k);
}

int pfcp_put_fteid(pfcp_wbuf_t* w, const pfcp_fteid_t* f)
{
    uint8_t v[1 + 4 + 4 + 16];
    size_t  k = 1;
    v[0]      = (uint8_t)((f->v4 ? 0x01 : 0) | (f->v6 ? 0x02 : 0) |
                          (f->ch ? 0x04 : 0) | (f->ch && f->chid ? 0x08 : 0));
    if (f->ch) {
        if (f->chid) v[k++] = f->choose_id;
    } else {
        be32_store(v + 1, f->teid);
        k += 4;
        if (f->v4) {
            memcpy(v + k, f->addr4, 4);
            k += 4;
        }
        if (f->v6) {
            memcpy(v + k, f->addr6, 16);
            k += 16;
        }
    }
    return pfcp_ie_put(w, PFCP_IE_FTEID, v, (uint16_t)k);
}

int pfcp_put_ue_ip(pfcp_wbuf_t* w, const pfcp_ue_ip_t* u)
{
    uint8_t v[1 + 4 + 16 + 1];
    size_t  k = 1;
    v[0] = (uint8_t)((u->v6 ? 0x01 : 0) | (u->v4 ? 0x02 : 0) |
                     (u->sd ? 0x04 : 0) | (u->chv4 ? 0x10 : 0) |
                     (u->chv6 ? 0x20 : 0) | (u->ipv6_prefix_len ? 0x40 : 0));
    if (u->v4) {
        memcpy(v + k, u->addr4, 4);
        k += 4;
    }
    if (u->v6) {
        memcpy(v + k, u->addr6, 16);
        k += 16;
    }
    if (u->ipv6_prefix_len) v[k++] = u->ipv6_prefix_len;
    return pfcp_ie_put(w, PFCP_IE_UE_IP_ADDRESS, v, (uint16_t)k);
}

int pfcp_put_ohc(pfcp_wbuf_t* w, const pfcp_ohc_t* o)
{
    uint8_t v[2 + 4 + 4 + 16 + 2];
    size_t  k = 2;
    be16_store(v, o->desc);
    if (o->desc & (PFCP_OHC_GTPU_UDP_IPV4 | PFCP_OHC_GTPU_UDP_IPV6)) {
        be32_store(v + k, o->teid);
        k += 4;
    }
    if (o->desc &
        (PFCP_OHC_GTPU_UDP_IPV4 | PFCP_OHC_UDP_IPV4 | PFCP_OHC_IPV4)) {
        memcpy(v + k, o->addr4, 4);
        k += 4;
    }
    if (o->desc &
        (PFCP_OHC_GTPU_UDP_IPV6 | PFCP_OHC_UDP_IPV6 | PFCP_OHC_IPV6)) {
        memcpy(v + k, o->addr6, 16);
        k += 16;
    }
    if (o->desc & (PFCP_OHC_UDP_IPV4 | PFCP_OHC_UDP_IPV6)) {
        be16_store(v + k, o->port);
        k += 2;
    }
    return pfcp_ie_put(w, PFCP_IE_OUTER_HEADER_CREATION, v, (uint16_t)k);
}

int pfcp_put_sdf(pfcp_wbuf_t* w, const pfcp_sdf_t* s)
{
    uint8_t v[2 + 2 + 1024 + 2 + 4 + 3 + 4];
    size_t  k = 2;
    if (s->flow_description.data && s->flow_description.len > 1024)
        return PFCP_E_INVAL;
    v[0] = (uint8_t)((s->flow_description.data ? 0x01 : 0) |
                     (s->has_tos ? 0x02 : 0) | (s->has_spi ? 0x04 : 0) |
                     (s->has_flow_label ? 0x08 : 0) |
                     (s->has_filter_id ? 0x10 : 0));
    v[1] = 0;
    if (s->flow_description.data) {
        be16_store(v + k, s->flow_description.len);
        memcpy(v + k + 2, s->flow_description.data, s->flow_description.len);
        k += 2 + s->flow_description.len;
    }
    if (s->has_tos) {
        be16_store(v + k, s->tos_mask);
        k += 2;
    }
    if (s->has_spi) {
        be32_store(v + k, s->spi);
        k += 4;
    }
    if (s->has_flow_label) {
        v[k++] = (uint8_t)(s->flow_label >> 16 & 0x0F);
        v[k++] = (uint8_t)(s->flow_label >> 8);
        v[k++] = (uint8_t)s->flow_label;
    }
    if (s->has_filter_id) {
        be32_store(v + k, s->filter_id);
        k += 4;
    }
    return pfcp_ie_put(w, PFCP_IE_SDF_FILTER, v, (uint16_t)k);
}

int pfcp_put_apply_action(pfcp_wbuf_t* w, uint16_t aa)
{
    uint8_t v[2] = { (uint8_t)aa, (uint8_t)(aa >> 8) };
    return pfcp_ie_put(w, PFCP_IE_APPLY_ACTION, v, v[1] ? 2 : 1);
}

bool pfcp_group_find(pfcp_view_t grouped, uint16_t type, pfcp_view_t* out)
{
    if (!grouped.data) return false;
    pfcp_ie_iter_t it;
    pfcp_view_iter(&it, grouped);
    pfcp_ie_view_t ie;
    while (pfcp_ie_iter_next(&it, &ie))
        if (ie.type == type) {
            out->data = ie.value;
            out->len  = ie.len;
            return true;
        }
    return false;
}
