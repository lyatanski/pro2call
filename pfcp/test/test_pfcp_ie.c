#include "pfcp_ie.h"
#include "pfcp_msg.h"
#include "test.h"
#include <string.h>

/* Typed IE value codecs against hand-built TS 29.244 §8.2 bytes. */

static pfcp_view_t view(const uint8_t* p, size_t n)
{
    pfcp_view_t v = { p, (uint16_t)n };
    return v;
}

/* Encode one IE and hand back a view over its value. */
static pfcp_view_t value_of(const uint8_t* ie)
{
    return view(ie + 4, (size_t)(ie[2] << 8 | ie[3]));
}

spec ("pfcp_ie") {
    context ("F-TEID") {
        it ("decodes an allocated IPv4 F-TEID") {
            const uint8_t v[] = { 0x01, 0x00, 0x00, 0x30, 0x01, 10, 0, 0, 7 };
            pfcp_fteid_t  f;
            check(pfcp_dec_fteid(view(v, sizeof v), &f) == PFCP_OK);
            check(f.v4 && !f.v6 && !f.ch);
            check(f.teid == 0x3001);
            check(memcmp(f.addr4, (uint8_t[]){ 10, 0, 0, 7 }, 4) == 0);
        }

        it ("decodes CHOOSE with a CHOOSE ID and no TEID") {
            const uint8_t v[] = { 0x0D, 0x05 }; /* V4 | CH | CHID, id 5 */
            pfcp_fteid_t  f;
            check(pfcp_dec_fteid(view(v, sizeof v), &f) == PFCP_OK);
            check(f.ch && f.chid && f.v4);
            check(f.choose_id == 5);
        }

        it ("rejects a truncated F-TEID") {
            const uint8_t v[] = { 0x01, 0x00, 0x00, 0x30, 0x01, 10, 0 };
            pfcp_fteid_t  f;
            check(pfcp_dec_fteid(view(v, sizeof v), &f) == PFCP_E_SHORT);
        }

        it ("round-trips through the encoder") {
            uint8_t     buf[64];
            pfcp_wbuf_t w;
            pfcp_wbuf_init(&w, buf, sizeof buf);
            pfcp_fteid_t in = { .v4 = true, .teid = 0xdeadbeef };
            memcpy(in.addr4, (uint8_t[]){ 192, 0, 2, 1 }, 4);
            check(pfcp_put_fteid(&w, &in) == PFCP_OK);
            check(buf[0] == 0 && buf[1] == PFCP_IE_FTEID && buf[3] == 9);
            pfcp_fteid_t out;
            check(pfcp_dec_fteid(value_of(buf), &out) == PFCP_OK);
            check(out.teid == 0xdeadbeef &&
                  memcmp(out.addr4, in.addr4, 4) == 0);
        }
    }

    context ("F-SEID and Node ID") {
        it ("decodes V4 at bit 2 and V6 at bit 1") {
            const uint8_t v[] = { 0x02, 0,    0,   0, 0, 0, 0,
                                  0x12, 0x34, 192, 0, 2, 9 };
            pfcp_fseid_t  f;
            check(pfcp_dec_fseid(view(v, sizeof v), &f) == PFCP_OK);
            check(f.v4 && !f.v6 && f.seid == 0x1234);
            check(f.addr4[3] == 9);
        }

        it ("round-trips an IPv4 Node ID") {
            uint8_t     buf[32];
            pfcp_wbuf_t w;
            pfcp_wbuf_init(&w, buf, sizeof buf);
            pfcp_node_id_t n = { .type = PFCP_NODE_IPV4,
                                 .addr = { 10, 1, 2, 3 } };
            check(pfcp_put_node_id(&w, &n) == PFCP_OK);
            const uint8_t expect[] = { 0, 60, 0, 5, 0, 10, 1, 2, 3 };
            check(memcmp(buf, expect, sizeof expect) == 0);
            pfcp_node_id_t d;
            check(pfcp_dec_node_id(value_of(buf), &d) == PFCP_OK);
            check(d.type == PFCP_NODE_IPV4 && d.addr[0] == 10);
        }
    }

    context ("UE IP Address") {
        it ("decodes a destination IPv4 address") {
            const uint8_t v[] = { 0x06, 10, 45, 0, 7 }; /* V4 | S/D */
            pfcp_ue_ip_t  u;
            check(pfcp_dec_ue_ip(view(v, sizeof v), &u) == PFCP_OK);
            check(u.v4 && u.sd && !u.v6);
            check(u.addr4[3] == 7);
        }

        it ("decodes CHOOSE IPv4 with no address") {
            const uint8_t v[] = { 0x10 };
            pfcp_ue_ip_t  u;
            check(pfcp_dec_ue_ip(view(v, sizeof v), &u) == PFCP_OK);
            check(u.chv4 && !u.v4);
        }
    }

    context ("Outer Header Creation") {
        it ("decodes GTP-U/UDP/IPv4") {
            const uint8_t v[] = {
                0x01, 0x00, 0, 0, 0x40, 0x01, 198, 51, 100, 2
            };
            pfcp_ohc_t o;
            check(pfcp_dec_ohc(view(v, sizeof v), &o) == PFCP_OK);
            check(o.desc == PFCP_OHC_GTPU_UDP_IPV4);
            check(o.teid == 0x4001 && o.addr4[0] == 198);
        }

        it ("round-trips UDP/IPv4 with its port") {
            uint8_t     buf[32];
            pfcp_wbuf_t w;
            pfcp_wbuf_init(&w, buf, sizeof buf);
            pfcp_ohc_t in = { .desc  = PFCP_OHC_UDP_IPV4,
                              .addr4 = { 1, 2, 3, 4 },
                              .port  = 5004 };
            check(pfcp_put_ohc(&w, &in) == PFCP_OK);
            pfcp_ohc_t out;
            check(pfcp_dec_ohc(value_of(buf), &out) == PFCP_OK);
            check(out.port == 5004 && out.addr4[3] == 4 && out.teid == 0);
        }
    }

    context ("SDF Filter, Apply Action, interfaces") {
        it ("decodes a flow description and a filter id") {
            const char fd[] = "permit out 17 from any to assigned";
            uint8_t    v[64];
            size_t     n = 0;
            v[n++]       = 0x11; /* FD | BID */
            v[n++]       = 0;
            v[n++]       = 0;
            v[n++]       = (uint8_t)(sizeof fd - 1);
            memcpy(v + n, fd, sizeof fd - 1);
            n += sizeof fd - 1;
            memcpy(v + n, (uint8_t[]){ 0, 0, 0, 9 }, 4);
            n += 4;
            pfcp_sdf_t s;
            check(pfcp_dec_sdf(view(v, n), &s) == PFCP_OK);
            check(s.flow_description.len == sizeof fd - 1);
            check(memcmp(s.flow_description.data, fd, sizeof fd - 1) == 0);
            check(s.has_filter_id && s.filter_id == 9);
        }

        it ("reads one- and two-octet Apply Action") {
            uint16_t aa;
            check(pfcp_dec_apply_action(view((uint8_t[]){ 0x02 }, 1), &aa) ==
                  0);
            check(aa == PFCP_AA_FORW);
            check(pfcp_dec_apply_action(view((uint8_t[]){ 0x04, 0x01 }, 2),
                                        &aa) == 0);
            check(aa == (PFCP_AA_BUFF | 0x0100));
        }

        it ("masks the interface value to its 4 bits") {
            uint8_t i;
            check(pfcp_dec_interface(view((uint8_t[]){ 0xF1 }, 1), &i) == 0);
            check(i == PFCP_IF_CORE);
        }

        it ("finds a child of a grouped IE") {
            uint8_t     buf[64];
            pfcp_wbuf_t w;
            pfcp_wbuf_init(&w, buf, sizeof buf);
            int h = pfcp_ie_begin(&w, PFCP_IE_CREATE_FAR);
            pfcp_ie_put_u32(&w, PFCP_IE_FAR_ID, 7);
            pfcp_put_apply_action(&w, PFCP_AA_FORW);
            pfcp_ie_end(&w, h);
            pfcp_view_t far = value_of(buf), id, aa, none;
            check(pfcp_group_find(far, PFCP_IE_FAR_ID, &id));
            check(id.len == 4 && id.data[3] == 7);
            check(pfcp_group_find(far, PFCP_IE_APPLY_ACTION, &aa));
            check(!pfcp_group_find(far, PFCP_IE_PDR_ID, &none));
        }
    }
}
