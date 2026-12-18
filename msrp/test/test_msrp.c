#include <string.h>

#include "msrp.h"
#include "test.h"

/* Slice vs C-string equality (exact). */
static int seq(msrp_str_t s, const char* z)
{
    size_t n = strlen(z);
    return s.len == n && (n == 0 || memcmp(s.p, z, n) == 0);
}

/* msrp_str_t from a string literal. */
#define S(z) (msrp_str_t){ z, (uint32_t)sizeof(z) - 1 }

/* RFC 4975 §7.2 — a complete SEND and its 200 response. */
static const char send_frame[] =
    "MSRP a786hjs2 SEND\r\n"
    "To-Path: msrp://biloxi.example.com:12763/kjhd37s2s20w2a;tcp\r\n"
    "From-Path: msrp://atlanta.example.com:7654/jshA7weztas;tcp\r\n"
    "Message-ID: 87652491\r\n"
    "Byte-Range: 1-25/25\r\n"
    "Content-Type: text/plain\r\n"
    "\r\n"
    "Hey Bob, are you there?\r\n"
    "-------a786hjs2$\r\n";

static const char ok_frame[] =
    "MSRP a786hjs2 200 OK\r\n"
    "To-Path: msrp://atlanta.example.com:7654/jshA7weztas;tcp\r\n"
    "From-Path: msrp://biloxi.example.com:12763/kjhd37s2s20w2a;tcp\r\n"
    "-------a786hjs2$\r\n";

/* RFC 4975 §7.1.2 — a success report. */
static const char report_frame[] =
    "MSRP dkei38ia REPORT\r\n"
    "To-Path: msrp://bob.example.com:8888/9di4eae923wzd;tcp\r\n"
    "From-Path: msrp://alice.example.com:7777/iau39soe2843z;tcp\r\n"
    "Message-ID: 12339sdqwer\r\n"
    "Byte-Range: 1-106/106\r\n"
    "Status: 000 200 OK\r\n"
    "-------dkei38ia$\r\n";

/* RFC 4975 §5.1 — the first chunk of a two-chunk message. */
static const char chunk_frame[] =
    "MSRP dkei38sd SEND\r\n"
    "To-Path: msrp://alice.example.com:7777/iau39soe2843z;tcp\r\n"
    "From-Path: msrp://bob.example.com:8888/9di4eae923wzd;tcp\r\n"
    "Message-ID: 456s9wlk3\r\n"
    "Byte-Range: 1-7/14\r\n"
    "Content-Type: text/plain\r\n"
    "\r\n"
    "abcdefg\r\n"
    "-------dkei38sd+\r\n";

/* A body full of things that look like an end-line but are not: a bare
 * dash run, this tid followed by a non-flag (a longer id), this tid with
 * eight dashes, another transaction's end-line, and this end-line
 * without its CRLF. */
#define TRICKY_BODY         \
    "line1\r\n"             \
    "-------\r\n"           \
    "-------abcd1234x\r\n"  \
    "--------abcd1234$\r\n" \
    "-------zzzz9999$\r\n"  \
    "-------abcd1234$ tail"

static const char tricky_frame[] = "MSRP abcd1234 SEND\r\n"
                                   "To-Path: msrp://a.example/s1;tcp\r\n"
                                   "From-Path: msrp://b.example/s2;tcp\r\n"
                                   "Content-Type: text/plain\r\n"
                                   "\r\n" TRICKY_BODY "\r\n"
                                   "-------abcd1234$\r\n";

spec ("msrp") {
    context ("frame parse") {
        it ("parses a SEND with a body") {
            msrp_frame_t f;
            int rc = msrp_frame_parse(&f, send_frame, sizeof send_frame - 1);
            check(rc == (int)(sizeof send_frame - 1));
            check(f.is_request);
            check(f.method == MSRP_M_SEND);
            check(seq(f.method_name, "SEND"));
            check(seq(f.tid, "a786hjs2"));
            check(f.cont == '$');
            check(f.hdr_count == 5);
            check(f.hdrs[0].id == MSRP_H_TO_PATH);
            check(f.hdrs[1].id == MSRP_H_FROM_PATH);
            check(seq(f.body, "Hey Bob, are you there?"));
            const msrp_hdr_view_t* h = msrp_frame_find(&f, MSRP_H_CONTENT_TYPE);
            check(h != NULL);
            check(seq(h->value, "text/plain"));
            h = msrp_frame_find(&f, MSRP_H_MESSAGE_ID);
            check(h != NULL && seq(h->value, "87652491"));
        }

        it ("parses a response with no body") {
            msrp_frame_t f;
            int rc = msrp_frame_parse(&f, ok_frame, sizeof ok_frame - 1);
            check(rc == (int)(sizeof ok_frame - 1));
            check(!f.is_request);
            check(f.status == 200);
            check(seq(f.comment, "OK"));
            check(seq(f.tid, "a786hjs2"));
            check(f.cont == '$');
            check(f.hdr_count == 2);
            check(f.body.len == 0);
        }

        it ("parses a response without a comment") {
            const char   r[] = "MSRP abcd 481\r\n"
                               "To-Path: msrp://a/x;tcp\r\n"
                               "From-Path: msrp://b/y;tcp\r\n"
                               "-------abcd$\r\n";
            msrp_frame_t f;
            check(msrp_frame_parse(&f, r, sizeof r - 1) == (int)(sizeof r - 1));
            check(f.status == 481);
            check(f.comment.len == 0);
        }

        it ("parses a REPORT and its Status header") {
            msrp_frame_t f;
            int          rc =
                msrp_frame_parse(&f, report_frame, sizeof report_frame - 1);
            check(rc == (int)(sizeof report_frame - 1));
            check(f.method == MSRP_M_REPORT);
            check(f.body.len == 0);
            const msrp_hdr_view_t* h = msrp_frame_find(&f, MSRP_H_STATUS);
            check(h != NULL);
            msrp_status_hdr_t st;
            check(msrp_status_hdr_parse(h->value, &st) == MSRP_OK);
            check(st.ns == 0 && st.code == 200);
            check(seq(st.comment, "OK"));
        }

        it ("reads the continuation flag of a chunk") {
            msrp_frame_t f;
            int rc = msrp_frame_parse(&f, chunk_frame, sizeof chunk_frame - 1);
            check(rc == (int)(sizeof chunk_frame - 1));
            check(f.cont == '+');
            check(seq(f.body, "abcdefg"));
            msrp_byte_range_t      br;
            const msrp_hdr_view_t* h = msrp_frame_find(&f, MSRP_H_BYTE_RANGE);
            check(h != NULL);
            check(msrp_byte_range_parse(h->value, &br) == MSRP_OK);
            check(br.start == 1 && br.end == 7 && br.total == 14);
            check(!br.end_star && !br.total_star);
        }

        it ("reads an aborted chunk") {
            const char   a[] = "MSRP x9y8z7 SEND\r\n"
                               "To-Path: msrp://a/x;tcp\r\n"
                               "From-Path: msrp://b/y;tcp\r\n"
                               "Byte-Range: 1-*/*\r\n"
                               "Content-Type: text/plain\r\n"
                               "\r\n"
                               "partial\r\n"
                               "-------x9y8z7#\r\n";
            msrp_frame_t f;
            check(msrp_frame_parse(&f, a, sizeof a - 1) == (int)(sizeof a - 1));
            check(f.cont == '#');
            check(seq(f.body, "partial"));
        }

        it ("takes an empty body section as an empty body") {
            const char   e[] = "MSRP abcd SEND\r\n"
                               "To-Path: msrp://a/x;tcp\r\n"
                               "From-Path: msrp://b/y;tcp\r\n"
                               "Content-Type: text/plain\r\n"
                               "\r\n"
                               "\r\n"
                               "-------abcd$\r\n";
            msrp_frame_t f;
            check(msrp_frame_parse(&f, e, sizeof e - 1) == (int)(sizeof e - 1));
            check(f.body.p != NULL && f.body.len == 0);
        }

        it ("does not end the body at a look-alike end-line") {
            msrp_frame_t f;
            int          rc =
                msrp_frame_parse(&f, tricky_frame, sizeof tricky_frame - 1);
            check(rc == (int)(sizeof tricky_frame - 1));
            check(seq(f.body, TRICKY_BODY));
            check(f.cont == '$');
        }

        it ("consumes exactly one frame of a stream, then wants more") {
            /* frame 1 whole, then the first half of frame 2 */
            char   buf[1024];
            size_t n1 = sizeof send_frame - 1;
            size_t n2 = (sizeof ok_frame - 1) / 2;
            memcpy(buf, send_frame, n1);
            memcpy(buf + n1, ok_frame, n2);
            msrp_frame_t f;
            check(msrp_frame_parse(&f, buf, n1 + n2) == (int)n1);
            check(f.method == MSRP_M_SEND);
            check(msrp_frame_parse(&f, buf + n1, n2) == MSRP_E_SHORT);
        }

        it ("skips keep-alive CRLFs and counts them as consumed") {
            char buf[512] = "\r\n\r\n";
            memcpy(buf + 4, ok_frame, sizeof ok_frame - 1);
            msrp_frame_t f;
            check(msrp_frame_parse(&f, buf, 4 + sizeof ok_frame - 1) ==
                  (int)(4 + sizeof ok_frame - 1));
            check(f.status == 200);
        }

        it ("reports MSRP_E_SHORT on truncation, any cut point",
            (int)sizeof send_frame - 1) {
            msrp_frame_t f;
            check(msrp_frame_parse(&f, send_frame, (size_t)i) == MSRP_E_SHORT);
        }

        it ("reports MSRP_E_SHORT on a truncated bodyless frame",
            (int)sizeof ok_frame - 1) {
            msrp_frame_t f;
            check(msrp_frame_parse(&f, ok_frame, (size_t)i) == MSRP_E_SHORT);
        }

        it ("reports MSRP_E_SHORT on a truncated tricky body",
            (int)sizeof tricky_frame - 1) {
            msrp_frame_t f;
            check(msrp_frame_parse(&f, tricky_frame, (size_t)i) ==
                  MSRP_E_SHORT);
        }

        it ("rejects garbage") {
            msrp_frame_t f;
            const char   b1[] = "HTTP/1.1 200 OK\r\n";
            check(msrp_frame_parse(&f, b1, sizeof b1 - 1) == MSRP_E_FRAME);
            check(msrp_frame_parse(&f, "GE", 2) == MSRP_E_FRAME);
            const char b2[] = "MSRP ab SEND\r\n"; /* tid too short */
            check(msrp_frame_parse(&f, b2, sizeof b2 - 1) == MSRP_E_LINE);
            const char b3[] = "MSRP abcd send\r\n"; /* method not UPALPHA */
            check(msrp_frame_parse(&f, b3, sizeof b3 - 1) == MSRP_E_LINE);
            const char b4[] = "MSRP abcd SEND\r\nNoColon\r\n";
            check(msrp_frame_parse(&f, b4, sizeof b4 - 1) == MSRP_E_HEADER);
            const char b5[] =
                "MSRP abcd SEND\r\nTo-Path: x\r\n-------wxyz$\r\n";
            check(msrp_frame_parse(&f, b5, sizeof b5 - 1) == MSRP_E_FRAME);
            const char b6[] =
                "MSRP abcd SEND\r\nTo-Path: x\r\n-------abcd!\r\n";
            check(msrp_frame_parse(&f, b6, sizeof b6 - 1) == MSRP_E_FRAME);
            const char b7[] = "MSRP abcd SEND\nTo-Path: x\r\n";
            check(msrp_frame_parse(&f, b7, sizeof b7 - 1) == MSRP_E_LINE);
        }

        it ("keeps an unknown method as a token") {
            const char   m[] = "MSRP abcd NICKNAME\r\n"
                               "To-Path: msrp://a/x;tcp\r\n"
                               "From-Path: msrp://b/y;tcp\r\n"
                               "-------abcd$\r\n";
            msrp_frame_t f;
            check(msrp_frame_parse(&f, m, sizeof m - 1) == (int)(sizeof m - 1));
            check(f.is_request);
            check(f.method == MSRP_M_UNKNOWN);
            check(seq(f.method_name, "NICKNAME"));
        }

        it ("finds extension and repeated headers") {
            const char   m[] = "MSRP abcd SEND\r\n"
                               "To-Path: msrp://a/x;tcp\r\n"
                               "From-Path: msrp://b/y;tcp\r\n"
                               "X-Foo: one\r\n"
                               "x-foo: two\r\n"
                               "-------abcd$\r\n";
            msrp_frame_t f;
            check(msrp_frame_parse(&f, m, sizeof m - 1) > 0);
            const msrp_hdr_view_t* h = msrp_frame_find_name(&f, "X-FOO");
            check(h != NULL && h->id == MSRP_H_OTHER);
            check(seq(h->value, "one"));
            h = msrp_frame_find_next(&f, h);
            check(h != NULL && seq(h->value, "two"));
            check(msrp_frame_find_next(&f, h) == NULL);
            check(msrp_frame_find_name(&f, "to-path") == &f.hdrs[0]);
            check(msrp_frame_find_name(&f, "X-Absent") == NULL);
        }
    }

    context ("name tables") {
        it ("round-trips every header id through its name", MSRP_H_MAX - 1) {
            msrp_hdr_t  id   = (msrp_hdr_t)(i + 1);
            const char* name = msrp_hdr_name(id);
            check(name[0] != '\0');
            check(msrp_hdr_from(name, strlen(name)) == id);
        }

        it ("round-trips every method", MSRP_M_MAX - 1) {
            msrp_method_t mt   = (msrp_method_t)(i + 1);
            const char*   name = msrp_method_name(mt);
            check(name[0] != '\0');
            check(msrp_method_from(name, strlen(name)) == mt);
        }

        it ("treats methods as case-sensitive, headers not") {
            check(msrp_method_from("send", 4) == MSRP_M_UNKNOWN);
            check(msrp_hdr_from("TO-PATH", 7) == MSRP_H_TO_PATH);
            check(msrp_hdr_from("byte-range", 10) == MSRP_H_BYTE_RANGE);
            check(msrp_hdr_from("X-Custom", 8) == MSRP_H_OTHER);
        }

        it ("knows the RFC 4975 phrases") {
            check(strcmp(msrp_status_phrase(200), "OK") == 0);
            check(strcmp(msrp_status_phrase(481), "Session Does Not Exist") ==
                  0);
            check(strcmp(msrp_status_phrase(299), "Unknown") == 0);
        }

        it ("validates transaction ids") {
            check(msrp_tid_valid("a786hjs2", 8));
            check(msrp_tid_valid("a.-+%=", 6));
            check(!msrp_tid_valid("abc", 3));
            check(!msrp_tid_valid("-abc", 4));
            check(!msrp_tid_valid("ab cd", 5));
            check(!msrp_tid_valid("abcdefghijklmnopqrstuvwxyz0123456", 33));
        }
    }

    context ("uri and path") {
        it ("parses a full msrp uri") {
            const char s[] = "msrp://bob:pw@biloxi.example.com:12763/"
                             "kjhd37s2s20w2a;tcp;foo=bar";
            msrp_uri_t u;
            check(msrp_uri_parse(&u, s, sizeof s - 1) == MSRP_OK);
            check(u.scheme == MSRP_URI_MSRP);
            check(seq(u.user, "bob:pw"));
            check(seq(u.host, "biloxi.example.com"));
            check(u.port == 12763);
            check(seq(u.session_id, "kjhd37s2s20w2a"));
            check(seq(u.transport, "tcp"));
            check(seq(u.params, "foo=bar"));
        }

        it ("parses IPv6, msrps and a missing port") {
            const char v6[] = "msrps://[2001:db8::1]:2855/abc/def;tcp";
            msrp_uri_t u;
            check(msrp_uri_parse(&u, v6, sizeof v6 - 1) == MSRP_OK);
            check(u.scheme == MSRP_URI_MSRPS);
            check(seq(u.host, "2001:db8::1"));
            check(u.port == 2855);
            check(seq(u.session_id, "abc/def"));
            check(u.params.len == 0);

            const char np[] = "msrp://relay.example.net;tcp";
            check(msrp_uri_parse(&u, np, sizeof np - 1) == MSRP_OK);
            check(seq(u.host, "relay.example.net"));
            check(u.port == 0);
            check(u.session_id.len == 0);
            check(u.user.len == 0);
            check(seq(u.transport, "tcp"));

            const char v6np[] = "MSRP://[::1]/s;tcp";
            check(msrp_uri_parse(&u, v6np, sizeof v6np - 1) == MSRP_OK);
            check(seq(u.host, "::1") && u.port == 0);
        }

        it ("rejects junk uris") {
            msrp_uri_t u;
            check(msrp_uri_parse(&u, "sip:x@y", 7) == MSRP_E_URI);
            check(msrp_uri_parse(&u, "msrp://h/s", 10) == MSRP_E_URI);
            check(msrp_uri_parse(&u, "msrp://h:0/s;tcp", 16) == MSRP_E_URI);
            check(msrp_uri_parse(&u, "msrp://h:99999;tcp", 18) == MSRP_E_URI);
            check(msrp_uri_parse(&u, "msrp://;tcp", 11) == MSRP_E_URI);
            check(msrp_uri_parse(&u, "msrp://h/s;", 11) == MSRP_E_URI);
            check(msrp_uri_parse(&u, "msrp://[::1/s;tcp", 17) == MSRP_E_URI);
        }

        it ("splits a path into its uris") {
            msrp_str_t v = S("msrp://r1.example/a;tcp  msrp://r2.example/b;tcp "
                             "msrp://ue.example:2855/c;tcp");
            check(msrp_path_count(v) == 3);
            msrp_str_t e;
            check(msrp_path_at(v, 0, &e) == MSRP_OK);
            check(seq(e, "msrp://r1.example/a;tcp"));
            check(msrp_path_at(v, 2, &e) == MSRP_OK);
            check(seq(e, "msrp://ue.example:2855/c;tcp"));
            check(msrp_path_at(v, 3, &e) == MSRP_E_MISSING);
            check(msrp_path_count(S("")) == 0);
        }
    }

    context ("typed headers") {
        it ("parses Byte-Range with and without stars") {
            msrp_byte_range_t br;
            check(msrp_byte_range_parse(S("1-25/25"), &br) == MSRP_OK);
            check(br.start == 1 && br.end == 25 && br.total == 25);
            check(msrp_byte_range_parse(S("26-*/*"), &br) == MSRP_OK);
            check(br.start == 26 && br.end == 0 && br.end_star);
            check(br.total == 0 && br.total_star);
            check(msrp_byte_range_parse(S("1-100/*"), &br) == MSRP_OK);
            check(br.end == 100 && !br.end_star && br.total_star);
            check(msrp_byte_range_parse(S("0-1/1"), &br) == MSRP_E_HEADER);
            check(msrp_byte_range_parse(S("1-2"), &br) == MSRP_E_HEADER);
            check(msrp_byte_range_parse(S("1-x/2"), &br) == MSRP_E_HEADER);
            check(msrp_byte_range_parse(S("*-1/2"), &br) == MSRP_E_HEADER);
        }

        it ("parses Status") {
            msrp_status_hdr_t st;
            check(msrp_status_hdr_parse(S("000 413"), &st) == MSRP_OK);
            check(st.ns == 0 && st.code == 413 && st.comment.len == 0);
            check(msrp_status_hdr_parse(S("000 200 All good"), &st) == MSRP_OK);
            check(seq(st.comment, "All good"));
            check(msrp_status_hdr_parse(S("200 OK"), &st) == MSRP_E_HEADER);
            check(msrp_status_hdr_parse(S("000-200"), &st) == MSRP_E_HEADER);
        }
    }

    context ("frame write") {
        it ("builds a SEND that parses back") {
            char        buf[512];
            msrp_wbuf_t w;
            msrp_wbuf_init(&w, buf, sizeof buf);
            const char tid[]  = "k3j9x0q2";
            const char to[]   = "msrp://10.0.0.2:2855/s2;tcp";
            const char from[] = "msrp://10.0.0.1:2855/s1;tcp";
            const char body[] = "hello\r\n-------\r\nworld";
            check(msrp_put_request(&w, tid, 8, MSRP_M_SEND) == MSRP_OK);
            check(msrp_put_hdr(&w, MSRP_H_TO_PATH, to, sizeof to - 1) ==
                  MSRP_OK);
            check(msrp_put_hdr(&w, MSRP_H_FROM_PATH, from, sizeof from - 1) ==
                  MSRP_OK);
            check(msrp_put_hdr(&w, MSRP_H_MESSAGE_ID, "m1", 2) == MSRP_OK);
            check(msrp_put_hdr(&w, MSRP_H_BYTE_RANGE, "1-21/21", 7) == MSRP_OK);
            check(msrp_put_hdr_name(&w, "X-Foo", 5, "bar", 3) == MSRP_OK);
            check(msrp_put_hdr(&w, MSRP_H_CONTENT_TYPE, "text/plain", 10) ==
                  MSRP_OK);
            int n = msrp_put_end(&w, body, sizeof body - 1, tid, 8, '$');
            check(n > 0);

            msrp_frame_t f;
            check(msrp_frame_parse(&f, buf, (size_t)n) == n);
            check(f.method == MSRP_M_SEND);
            check(seq(f.tid, "k3j9x0q2"));
            check(seq(f.body, "hello\r\n-------\r\nworld"));
            check(f.cont == '$');
            check(f.hdr_count == 6);
            check(f.hdrs[0].id == MSRP_H_TO_PATH && seq(f.hdrs[0].value, to));
            check(f.hdrs[1].id == MSRP_H_FROM_PATH);
            const msrp_hdr_view_t* h = msrp_frame_find_name(&f, "x-foo");
            check(h != NULL && seq(h->value, "bar"));
        }

        it ("builds a bodyless response with the default comment") {
            char        buf[256];
            msrp_wbuf_t w;
            msrp_wbuf_init(&w, buf, sizeof buf);
            check(msrp_put_response(&w, "abcd", 4, 200, NULL, 0) == MSRP_OK);
            check(msrp_put_hdr(&w, MSRP_H_TO_PATH, "msrp://a/x;tcp", 14) ==
                  MSRP_OK);
            int n = msrp_put_end(&w, NULL, 0, "abcd", 4, '$');
            check(n > 0);
            const char want[] = "MSRP abcd 200 OK\r\n"
                                "To-Path: msrp://a/x;tcp\r\n"
                                "-------abcd$\r\n";
            check((size_t)n == sizeof want - 1);
            check(memcmp(buf, want, sizeof want - 1) == 0);

            msrp_wbuf_init(&w, buf, sizeof buf);
            check(msrp_put_response(&w, "abcd", 4, 481, "", 0) == MSRP_OK);
            n = msrp_put_end(&w, NULL, 0, "abcd", 4, '$');
            msrp_frame_t f;
            check(msrp_frame_parse(&f, buf, (size_t)n) == n);
            check(f.status == 481 && f.comment.len == 0);
        }

        it ("keeps overflow sticky") {
            char        tiny[24]; /* the first line fits, nothing more */
            msrp_wbuf_t w;
            msrp_wbuf_init(&w, tiny, sizeof tiny);
            check(msrp_put_request(&w, "abcdefgh", 8, MSRP_M_SEND) == MSRP_OK);
            check(msrp_put_hdr(&w, MSRP_H_TO_PATH, "msrp://a/x;tcp", 14) ==
                  MSRP_E_OVERFLOW);
            check(msrp_put_hdr(&w, MSRP_H_MESSAGE_ID, "1", 1) ==
                  MSRP_E_OVERFLOW);
            check(msrp_put_end(&w, NULL, 0, "abcdefgh", 8, '$') ==
                  MSRP_E_OVERFLOW);
            check(w.overflow);
        }

        it ("rejects invalid puts without touching the buffer") {
            char        buf[128];
            msrp_wbuf_t w;
            msrp_wbuf_init(&w, buf, sizeof buf);
            check(msrp_put_request(&w, "abcd", 4, MSRP_M_UNKNOWN) ==
                  MSRP_E_INVAL);
            check(msrp_put_request(&w, "ab", 2, MSRP_M_SEND) == MSRP_E_INVAL);
            check(msrp_put_response(&w, "abcd", 4, 99, NULL, 0) ==
                  MSRP_E_INVAL);
            check(msrp_put_hdr(&w, MSRP_H_OTHER, "x", 1) == MSRP_E_INVAL);
            check(msrp_put_hdr(&w, MSRP_H_TO_PATH, "x\r\ny", 4) ==
                  MSRP_E_INVAL);
            check(msrp_put_end(&w, NULL, 0, "abcd", 4, '!') == MSRP_E_INVAL);
            const char evil[] = "a\r\n-------abcd$\r\nb";
            check(msrp_put_end(&w, evil, sizeof evil - 1, "abcd", 4, '$') ==
                  MSRP_E_INVAL);
            const char tail[] = "a\r\n-------abcd#"; /* the CRLF completes it */
            check(msrp_put_end(&w, tail, sizeof tail - 1, "abcd", 4, '$') ==
                  MSRP_E_INVAL);
            check(w.off == 0);
            check(!w.overflow);
        }

        it ("writes a look-alike body that parses back whole") {
            char        buf[512];
            msrp_wbuf_t w;
            msrp_wbuf_init(&w, buf, sizeof buf);
            check(msrp_put_request(&w, "abcd1234", 8, MSRP_M_SEND) == MSRP_OK);
            int n = msrp_put_end(&w, TRICKY_BODY, sizeof TRICKY_BODY - 1,
                                 "abcd1234", 8, '+');
            check(n > 0);
            msrp_frame_t f;
            check(msrp_frame_parse(&f, buf, (size_t)n) == n);
            check(seq(f.body, TRICKY_BODY));
            check(f.cont == '+');
        }
    }
}
