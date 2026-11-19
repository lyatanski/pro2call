#include "pfcp_msg.h"
#include "test.h"
#include <string.h>

/* The generated message layer (pfcp_msg.h) exposes every IE as an opaque
 * pfcp_view_t over its wire value, grouped IEs included; repeatable IEs
 * are arrays with a count. These tests build messages through it and
 * check the wire bytes against TS 29.244 by hand. */

static const uint8_t node_id_v4[] = { 0x00, 10, 0, 0, 1 }; /* type IPv4 */
static const uint8_t recovery[]   = { 0xE8, 0xB4, 0x10, 0x00 };

spec ("pfcp_msg") {
    context ("Heartbeat Request") {
        it ("encodes known bytes") {
            uint8_t                       buf[64];
            const pfcp_heartbeat_request_t m = {
                .sequence            = 7,
                .recovery_time_stamp = { recovery, sizeof recovery },
            };
            const int n = pfcp_heartbeat_request_encode(buf, sizeof buf, &m);
            const uint8_t expect[] = {
                0x20, PFCP_MT_HEARTBEAT_REQUEST, 0x00, 0x0C, 0x00, 0x00, 0x07,
                0x00,                                 /* node header */
                0x00, 0x60, 0x00, 0x04, 0xE8, 0xB4, 0x10, 0x00 /* IE 96 */
            };
            check(n == (int)sizeof expect);
            check(memcmp(buf, expect, sizeof expect) == 0);

            pfcp_heartbeat_request_t d;
            check(pfcp_heartbeat_request_decode(buf, (size_t)n, &d) == n);
            check(d.sequence == 7);
            check(d.recovery_time_stamp.len == 4);
            check(memcmp(d.recovery_time_stamp.data, recovery, 4) == 0);
        }

        it ("refuses to encode without the mandatory Recovery Time Stamp") {
            uint8_t                        buf[64];
            const pfcp_heartbeat_request_t m = { .sequence = 1 };
            check(pfcp_heartbeat_request_encode(buf, sizeof buf, &m) ==
                  PFCP_E_MISSING);
        }

        it ("rejects a message of another type") {
            uint8_t                        buf[64];
            const pfcp_heartbeat_request_t m = {
                .recovery_time_stamp = { recovery, sizeof recovery },
            };
            const int n = pfcp_heartbeat_request_encode(buf, sizeof buf, &m);
            pfcp_heartbeat_response_t d;
            check(pfcp_heartbeat_response_decode(buf, (size_t)n, &d) ==
                  PFCP_E_INVAL);
        }
    }

    context ("Session Establishment Request") {
        /* Two Create PDRs and one Create FAR, built as grouped IEs. */
        static uint8_t grp[128];
        pfcp_wbuf_t    g;
        pfcp_wbuf_init(&g, grp, sizeof grp);
        int h = pfcp_ie_begin(&g, PFCP_IE_CREATE_PDR);
        pfcp_ie_put_u16(&g, PFCP_IE_PDR_ID, 1);
        pfcp_ie_end(&g, h);
        const size_t pdr1 = (size_t)g.off;
        h = pfcp_ie_begin(&g, PFCP_IE_CREATE_PDR);
        pfcp_ie_put_u16(&g, PFCP_IE_PDR_ID, 2);
        pfcp_ie_end(&g, h);
        const size_t pdr2 = (size_t)g.off;
        h = pfcp_ie_begin(&g, PFCP_IE_CREATE_FAR);
        pfcp_ie_put_u32(&g, PFCP_IE_FAR_ID, 1);
        pfcp_ie_end(&g, h);

        /* The views carry the IE values, i.e. after each 4-byte header. */
        pfcp_session_establishment_request_t m = {
            .sequence     = 0x000102,
            .seid         = 0,
            .node_id      = { node_id_v4, sizeof node_id_v4 },
            .cp_fseid     = { (const uint8_t*)"\x02\x00\x00\x00\x00\x00\x00\x00\x2A\x0A\x00\x00\x01", 13 },
            .n_create_pdr = 2,
            .n_create_far = 1,
        };
        m.create_pdr[0] = (pfcp_view_t){ grp + 4, (uint16_t)(pdr1 - 4) };
        m.create_pdr[1] = (pfcp_view_t){ grp + pdr1 + 4, (uint16_t)(pdr2 - pdr1 - 4) };
        m.create_far[0] = (pfcp_view_t){ grp + pdr2 + 4, (uint16_t)(g.off - pdr2 - 4) };

        it ("round-trips with repeated grouped IEs") {
            uint8_t   buf[256];
            const int n =
                pfcp_session_establishment_request_encode(buf, sizeof buf, &m);
            check(n > 0);
            check(buf[0] == 0x21); /* version 1, S */
            check(buf[1] == PFCP_MT_SESSION_ESTABLISHMENT_REQUEST);

            pfcp_session_establishment_request_t d;
            check(pfcp_session_establishment_request_decode(buf, (size_t)n, &d) == n);
            check(d.sequence == 0x000102);
            check(d.n_create_pdr == 2);
            check(d.n_create_far == 1);
            check(d.create_bar.data == NULL);

            /* A grouped view is walked with pfcp_view_iter. */
            pfcp_ie_iter_t it;
            pfcp_view_iter(&it, d.create_pdr[1]);
            pfcp_ie_view_t ie;
            check(pfcp_ie_iter_next(&it, &ie));
            check(ie.type == PFCP_IE_PDR_ID);
            check(ie.len == 2 && ie.value[1] == 2);
        }

        it ("refuses to encode without a Create FAR") {
            uint8_t                              buf[256];
            pfcp_session_establishment_request_t x = m;
            x.n_create_far                          = 0;
            check(pfcp_session_establishment_request_encode(buf, sizeof buf, &x) ==
                  PFCP_E_MISSING);
        }

        it ("does not require the N4mb-only MBS control IE") {
            uint8_t buf[256];
            check(m.mbs_session_n4mb_control_information.data == NULL);
            check(pfcp_session_establishment_request_encode(buf, sizeof buf, &m) > 0);
        }

        it ("reports more repeats than the struct holds") {
            uint8_t     buf[2048];
            pfcp_wbuf_t w;
            pfcp_wbuf_init(&w, buf, sizeof buf);
            pfcp_hdr_t hdr = { .version      = PFCP_VERSION,
                               .s            = true,
                               .message_type = PFCP_MT_SESSION_ESTABLISHMENT_REQUEST };
            w.off = (size_t)pfcp_hdr_encode(buf, sizeof buf, &hdr);
            pfcp_ie_put(&w, PFCP_IE_NODE_ID, node_id_v4, sizeof node_id_v4);
            for (int i = 0; i <= PFCP_MSG_MAX_REPEAT; i++) {
                const int hh = pfcp_ie_begin(&w, PFCP_IE_CREATE_PDR);
                pfcp_ie_put_u16(&w, PFCP_IE_PDR_ID, (uint16_t)i);
                pfcp_ie_end(&w, hh);
            }
            check(pfcp_hdr_finalize(&w, 0) == PFCP_OK);

            pfcp_session_establishment_request_t d;
            check(pfcp_session_establishment_request_decode(buf, w.off, &d) ==
                  PFCP_E_TOO_MANY);
        }
    }

    context ("Session Set Modification Response") {
        it ("exists despite the Table 7.3-1 misspelling") {
            check(PFCP_MT_SESSION_SET_MODIFICATION_RESPONSE == 17);
        }
    }

    context ("bundling") {
        it ("decodes two messages from one buffer using the returned length") {
            uint8_t                    buf[128];
            pfcp_heartbeat_request_t   a = {
                .sequence = 1, .fo = true,
                .recovery_time_stamp = { recovery, sizeof recovery } };
            pfcp_heartbeat_response_t  b = {
                .sequence = 2,
                .recovery_time_stamp = { recovery, sizeof recovery } };
            const int na = pfcp_heartbeat_request_encode(buf, sizeof buf, &a);
            check(na > 0);
            const int nb = pfcp_heartbeat_response_encode(buf + na, sizeof buf - (size_t)na, &b);
            check(nb > 0);

            pfcp_heartbeat_request_t  da;
            pfcp_heartbeat_response_t db;
            check(pfcp_heartbeat_request_decode(buf, (size_t)(na + nb), &da) == na);
            check(da.fo);
            check(pfcp_heartbeat_response_decode(buf + na, (size_t)nb, &db) == nb);
            check(!db.fo && db.sequence == 2);
        }
    }
}
