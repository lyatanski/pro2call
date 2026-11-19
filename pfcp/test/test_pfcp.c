#include "pfcp.h"
#include "test.h"
#include <string.h>

spec ("pfcp") {
    context ("header") {
        it ("encodes a node header without SEID") {
            uint8_t          buf[16];
            const pfcp_hdr_t h = { .version      = PFCP_VERSION,
                                   .message_type = 1,
                                   .length       = 12,
                                   .sequence     = 0x010203 };
            check(pfcp_hdr_encode(buf, sizeof buf, &h) == PFCP_HDR_NODE_LEN);
            const uint8_t expect[] = { 0x20, 1, 0x00, 0x0C, 0x01, 0x02, 0x03, 0x00 };
            check(memcmp(buf, expect, sizeof expect) == 0);
        }

        it ("round-trips a session header with SEID and priority") {
            uint8_t          buf[16];
            const pfcp_hdr_t h = { .version      = PFCP_VERSION,
                                   .s            = true,
                                   .mp           = true,
                                   .fo           = true,
                                   .message_type = 50,
                                   .length       = 12,
                                   .seid         = 0x1122334455667788ull,
                                   .sequence     = 0xABCDEF,
                                   .priority     = 3 };
            check(pfcp_hdr_encode(buf, sizeof buf, &h) == PFCP_HDR_SESSION_LEN);
            check(buf[0] == 0x27); /* version 1, FO, MP, S */
            check(buf[15] == 0x30);

            pfcp_hdr_t d;
            check(pfcp_hdr_decode(buf, sizeof buf, &d) == PFCP_HDR_SESSION_LEN);
            check(d.s && d.mp && d.fo);
            check(d.seid == 0x1122334455667788ull);
            check(d.sequence == 0xABCDEF);
            check(d.priority == 3);
        }

        it ("rejects message priority on a node header") {
            uint8_t          buf[16];
            const pfcp_hdr_t h = { .version = PFCP_VERSION, .mp = true };
            check(pfcp_hdr_encode(buf, sizeof buf, &h) == PFCP_E_INVAL);
        }

        it ("rejects a wrong version and an overlong length") {
            const uint8_t v2[]  = { 0x40, 1, 0x00, 0x04, 0, 0, 1, 0 };
            const uint8_t big[] = { 0x20, 1, 0x00, 0x10, 0, 0, 1, 0 };
            pfcp_hdr_t    d;
            check(pfcp_hdr_decode(v2, sizeof v2, &d) == PFCP_E_VERSION);
            check(pfcp_hdr_decode(big, sizeof big, &d) == PFCP_E_LENGTH);
        }
    }

    context ("IEs") {
        it ("writes and walks a grouped IE") {
            uint8_t     buf[64];
            pfcp_wbuf_t w;
            pfcp_wbuf_init(&w, buf, sizeof buf);

            const int h = pfcp_ie_begin(&w, 1); /* Create PDR */
            check(h >= 0);
            check(pfcp_ie_put_u16(&w, 56, 7) == PFCP_OK);    /* PDR ID */
            check(pfcp_ie_put_u32(&w, 29, 255) == PFCP_OK);  /* Precedence */
            check(pfcp_ie_end(&w, h) == PFCP_OK);
            check(buf[2] == 0x00 && buf[3] == 14);

            pfcp_ie_iter_t it;
            pfcp_ie_iter_init(&it, buf, w.off);
            pfcp_ie_view_t ie;
            check(pfcp_ie_iter_next(&it, &ie));
            check(ie.type == 1 && ie.len == 14);

            pfcp_ie_iter_t inner;
            pfcp_ie_iter_grouped(&inner, &ie);
            pfcp_ie_view_t c;
            check(pfcp_ie_iter_next(&inner, &c));
            check(c.type == 56 && c.len == 2 && c.value[1] == 7);
            check(pfcp_ie_iter_next(&inner, &c));
            check(c.type == 29 && c.len == 4 && c.value[3] == 255);
            check(!pfcp_ie_iter_next(&inner, &c));
        }

        it ("round-trips a vendor-specific IE") {
            uint8_t     buf[32];
            pfcp_wbuf_t w;
            pfcp_wbuf_init(&w, buf, sizeof buf);
            const uint8_t data[] = { 0xAA, 0xBB };
            check(pfcp_ie_put_vendor(&w, 32770, 9999, data, sizeof data) ==
                  PFCP_OK);
            const uint8_t expect[] = { 0x80, 0x02, 0x00, 0x04,
                                       0x27, 0x0F, 0xAA, 0xBB };
            check(w.off == sizeof expect);
            check(memcmp(buf, expect, sizeof expect) == 0);

            pfcp_ie_iter_t it;
            pfcp_ie_iter_init(&it, buf, w.off);
            pfcp_ie_view_t ie;
            check(pfcp_ie_iter_next(&it, &ie));
            uint16_t    eid;
            pfcp_view_t v;
            check(pfcp_ie_vendor(&ie, &eid, &v) == PFCP_OK);
            check(eid == 9999 && v.len == 2 && v.data[0] == 0xAA);
        }

        it ("refuses the vendor split on a 3GPP IE") {
            const uint8_t        val[] = { 1, 2 };
            const pfcp_ie_view_t ie    = { .type = 96, .len = 2, .value = val };
            check(pfcp_ie_vendor(&ie, NULL, NULL) == PFCP_E_INVAL);
        }
    }
}
