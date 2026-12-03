#include "upf.h"

#include "endian.h"
#include "pfcp_ie.h"
#include "pfcp_msg.h"
#include "test.h"

#include <string.h>
#include <sys/socket.h>

/* The PFCP node against a recording datapath: what a CP function sends,
 * what comes back, and which datapath entries are live afterwards.
 *
 * Topology: UPF node/N3 10.0.0.1, CP 10.0.0.2, UE 10.45.0.9, the RAN/SGW
 * end of the tunnel 192.0.2.10, a media peer 198.51.100.7. */

static const uint8_t UPF[4]   = { 10, 0, 0, 1 };
static const uint8_t CP[4]    = { 10, 0, 0, 2 };
static const uint8_t UE[4]    = { 10, 45, 0, 9 };
static const uint8_t UE2[4]   = { 10, 45, 0, 10 };
static const uint8_t RAN[4]   = { 192, 0, 2, 10 };
static const uint8_t PEER[4]  = { 198, 51, 100, 7 };
static const char    PEERID[] = "cp:8805";

/* ===================================================================
 * recording datapath: the live table plus counters per op
 * =================================================================== */

enum { LIVE_MAX = 64 };

static struct {
    gtpu_rx_t     rx[LIVE_MAX];
    int           nrx;
    gtpu_tunnel_t tx[LIVE_MAX];
    int           ntx;
    gtpu_tft_t    tft[LIVE_MAX];
    int           ntft;
    int           sets, dels;
    int           fail_next; /* make the next set fail */
} dp;

static bool tx_key_eq(const gtpu_tunnel_t* a, const gtpu_tunnel_t* b)
{
    return a->inner_family == b->inner_family &&
           a->inner_prefixlen == b->inner_prefixlen &&
           !memcmp(a->inner_addr, b->inner_addr, 16);
}

static bool tft_key_eq(const gtpu_tft_t* a, const gtpu_tft_t* b)
{
    return a->proto == b->proto && a->ue_port == b->ue_port &&
           a->remote_port == b->remote_port &&
           !memcmp(a->inner_saddr, b->inner_saddr, 16) &&
           tx_key_eq(&a->tunnel, &b->tunnel);
}

static int m_rx_set(void* c, const gtpu_rx_t* r)
{
    (void)c;
    dp.sets++;
    if (dp.fail_next) return dp.fail_next = 0, GTPU_E_SYS;
    for (int i = 0; i < dp.nrx; i++)
        if (dp.rx[i].local_teid == r->local_teid) return dp.rx[i] = *r, 0;
    dp.rx[dp.nrx++] = *r;
    return 0;
}

static int m_rx_del(void* c, uint32_t teid)
{
    (void)c;
    dp.dels++;
    for (int i = 0; i < dp.nrx; i++)
        if (dp.rx[i].local_teid == teid) return dp.rx[i] = dp.rx[--dp.nrx], 0;
    return GTPU_E_NOENT;
}

static int m_tx_set(void* c, const gtpu_tunnel_t* t)
{
    (void)c;
    dp.sets++;
    if (dp.fail_next) return dp.fail_next = 0, GTPU_E_SYS;
    for (int i = 0; i < dp.ntx; i++)
        if (tx_key_eq(&dp.tx[i], t)) return dp.tx[i] = *t, 0;
    dp.tx[dp.ntx++] = *t;
    return 0;
}

static int m_tx_del(void* c, const gtpu_tunnel_t* t)
{
    (void)c;
    dp.dels++;
    for (int i = 0; i < dp.ntx; i++)
        if (tx_key_eq(&dp.tx[i], t)) return dp.tx[i] = dp.tx[--dp.ntx], 0;
    return GTPU_E_NOENT;
}

static int m_tft_set(void* c, const gtpu_tft_t* f)
{
    (void)c;
    dp.sets++;
    for (int i = 0; i < dp.ntft; i++)
        if (tft_key_eq(&dp.tft[i], f)) return dp.tft[i] = *f, 0;
    dp.tft[dp.ntft++] = *f;
    return 0;
}

static int m_tft_del(void* c, const gtpu_tft_t* f)
{
    (void)c;
    dp.dels++;
    for (int i = 0; i < dp.ntft; i++)
        if (tft_key_eq(&dp.tft[i], f)) return dp.tft[i] = dp.tft[--dp.ntft], 0;
    return GTPU_E_NOENT;
}

static gtpu_rx_t* live_rx(uint32_t teid)
{
    for (int i = 0; i < dp.nrx; i++)
        if (dp.rx[i].local_teid == teid) return &dp.rx[i];
    return NULL;
}

static gtpu_tunnel_t* live_tx(const uint8_t ue[4])
{
    for (int i = 0; i < dp.ntx; i++)
        if (dp.tx[i].inner_family == AF_INET &&
            !memcmp(dp.tx[i].inner_addr, ue, 4))
            return &dp.tx[i];
    return NULL;
}

/* ===================================================================
 * request builders — grouped IEs go into one scratch arena
 * =================================================================== */

static uint8_t     arena[16384];
static pfcp_wbuf_t aw;

static void arena_reset(void)
{
    pfcp_wbuf_init(&aw, arena, sizeof arena);
}

static pfcp_view_t value_at(size_t o)
{
    pfcp_view_t v = { arena + o + 4, (uint16_t)(aw.off - o - 4) };
    return v;
}

static pfcp_view_t v_node(void)
{
    size_t         o = aw.off;
    pfcp_node_id_t n = { .type = PFCP_NODE_IPV4 };
    memcpy(n.addr, CP, 4);
    pfcp_put_node_id(&aw, &n);
    return value_at(o);
}

static pfcp_view_t v_fseid(uint64_t seid)
{
    size_t       o = aw.off;
    pfcp_fseid_t f = { .seid = seid, .v4 = true };
    memcpy(f.addr4, CP, 4);
    pfcp_put_fseid(&aw, &f);
    return value_at(o);
}

static pfcp_view_t v_u32(uint32_t v)
{
    size_t o = aw.off;
    pfcp_ie_put_u32(&aw, 0, v);
    return value_at(o);
}

/* Create/Update FAR: ohc_teid 0 = no Outer Header Creation. */
static pfcp_view_t g_far(uint16_t type, uint32_t id, uint16_t aa, uint8_t dst,
                         uint32_t ohc_teid)
{
    size_t o = aw.off;
    int    h = pfcp_ie_begin(&aw, type);
    pfcp_ie_put_u32(&aw, PFCP_IE_FAR_ID, id);
    if (aa) pfcp_put_apply_action(&aw, aa);
    int f = pfcp_ie_begin(&aw, type == PFCP_IE_CREATE_FAR
                                   ? PFCP_IE_FORWARDING_PARAMETERS
                                   : PFCP_IE_UPDATE_FORWARDING_PARAMETERS);
    pfcp_ie_put_u8(&aw, PFCP_IE_DESTINATION_INTERFACE, dst);
    if (ohc_teid) {
        pfcp_ohc_t ohc = { .desc = PFCP_OHC_GTPU_UDP_IPV4, .teid = ohc_teid };
        memcpy(ohc.addr4, RAN, 4);
        pfcp_put_ohc(&aw, &ohc);
    }
    pfcp_ie_end(&aw, f);
    pfcp_ie_end(&aw, h);
    return value_at(o);
}

typedef struct {
    uint16_t       id;
    uint32_t       prec;
    uint8_t        src;
    bool           ch;   /* F-TEID CHOOSE */
    uint8_t        chid; /* 0 = no CHOOSE ID */
    const uint8_t* ue;   /* NULL = none */
    const char*    sdf;  /* NULL = none */
    uint32_t       far;
    uint32_t       qer; /* 0 = none */
} pdr_spec_t;

static pfcp_view_t g_pdr(uint16_t type, const pdr_spec_t* s)
{
    size_t o = aw.off;
    int    h = pfcp_ie_begin(&aw, type);
    pfcp_ie_put_u16(&aw, PFCP_IE_PDR_ID, s->id);
    if (s->prec) pfcp_ie_put_u32(&aw, PFCP_IE_PRECEDENCE, s->prec);
    int p = pfcp_ie_begin(&aw, PFCP_IE_PDI);
    pfcp_ie_put_u8(&aw, PFCP_IE_SOURCE_INTERFACE, s->src);
    if (s->ch) {
        pfcp_fteid_t f = {
            .v4 = true, .ch = true, .chid = s->chid != 0, .choose_id = s->chid
        };
        pfcp_put_fteid(&aw, &f);
    }
    if (s->ue) {
        pfcp_ue_ip_t u = { .v4 = true, .sd = s->src == PFCP_IF_CORE };
        memcpy(u.addr4, s->ue, 4);
        pfcp_put_ue_ip(&aw, &u);
    }
    if (s->sdf) {
        pfcp_sdf_t f = { .flow_description = { (const uint8_t*)s->sdf,
                                               (uint16_t)strlen(s->sdf) } };
        pfcp_put_sdf(&aw, &f);
    }
    pfcp_ie_end(&aw, p);
    if (s->ch) pfcp_ie_put_u8(&aw, PFCP_IE_OUTER_HEADER_REMOVAL, 0);
    pfcp_ie_put_u32(&aw, PFCP_IE_FAR_ID, s->far);
    if (s->qer) pfcp_ie_put_u32(&aw, PFCP_IE_QER_ID, s->qer);
    pfcp_ie_end(&aw, h);
    return value_at(o);
}

static pfcp_view_t g_id(uint16_t type, uint16_t idtype, uint32_t id)
{
    size_t o = aw.off;
    int    h = pfcp_ie_begin(&aw, type);
    if (idtype == PFCP_IE_PDR_ID) pfcp_ie_put_u16(&aw, idtype, (uint16_t)id);
    else pfcp_ie_put_u32(&aw, idtype, id);
    pfcp_ie_end(&aw, h);
    return value_at(o);
}

static pfcp_view_t g_qer(uint32_t id, uint8_t qfi)
{
    size_t o = aw.off;
    int    h = pfcp_ie_begin(&aw, PFCP_IE_CREATE_QER);
    pfcp_ie_put_u32(&aw, PFCP_IE_QER_ID, id);
    uint8_t gate = 0;
    pfcp_ie_put(&aw, PFCP_IE_GATE_STATUS, &gate, 1);
    pfcp_ie_put_u8(&aw, PFCP_IE_QFI, qfi);
    pfcp_ie_end(&aw, h);
    return value_at(o);
}

/* ===================================================================
 * exchange helpers
 * =================================================================== */

static upf_t*  u;
static uint8_t req[8192], rsp[8192];
static int     rsp_len;

static int send_req(size_t n)
{
    rsp_len = upf_handle(u, PEERID, sizeof PEERID, req, n, rsp, sizeof rsp);
    return rsp_len;
}

static int associate(uint32_t seq)
{
    arena_reset();
    static const uint8_t             rts[4] = { 0xE8, 0, 0, 1 };
    pfcp_association_setup_request_t m;
    memset(&m, 0, sizeof m);
    m.sequence            = seq;
    m.node_id             = v_node();
    m.recovery_time_stamp = (pfcp_view_t){ rts, 4 };
    int n = pfcp_association_setup_request_encode(req, sizeof req, &m);
    return n > 0 ? send_req((size_t)n) : n;
}

/* The CP's Association Setup Response to our upf_assoc_request. */
static int cp_answers(uint32_t seq, uint8_t cause, uint32_t rts)
{
    arena_reset();
    uint8_t ts[4] = { (uint8_t)(rts >> 24), (uint8_t)(rts >> 16),
                      (uint8_t)(rts >> 8), (uint8_t)rts };
    pfcp_association_setup_response_t m;
    memset(&m, 0, sizeof m);
    m.sequence            = seq;
    m.node_id             = v_node();
    m.cause               = (pfcp_view_t){ &cause, 1 };
    m.recovery_time_stamp = (pfcp_view_t){ ts, 4 };
    int n = pfcp_association_setup_response_encode(req, sizeof req, &m);
    return n > 0 ? send_req((size_t)n) : n;
}

static uint8_t cause_of(pfcp_view_t v)
{
    return v.data && v.len ? v.data[0] : 0;
}

/* Default bearer as a PGW-C (Sxb) sends it: uplink with CHOOSE F-TEID,
 * downlink towards the SGW-U F-TEID already known. */
static int establish(uint32_t seq, uint64_t cp_seid, const uint8_t* ue,
                     uint32_t                               dl_teid,
                     pfcp_session_establishment_response_t* out)
{
    arena_reset();
    pfcp_session_establishment_request_t m;
    memset(&m, 0, sizeof m);
    m.sequence = seq;
    m.node_id  = v_node();
    m.cp_fseid = v_fseid(cp_seid);
    m.create_far[m.n_create_far++] =
        g_far(PFCP_IE_CREATE_FAR, 1, PFCP_AA_FORW, PFCP_IF_CORE, 0);
    m.create_far[m.n_create_far++] =
        g_far(PFCP_IE_CREATE_FAR, 2, dl_teid ? PFCP_AA_FORW : PFCP_AA_BUFF,
              PFCP_IF_ACCESS, dl_teid);
    pdr_spec_t ul = { .id   = 1,
                      .prec = 200,
                      .src  = PFCP_IF_ACCESS,
                      .ch   = true,
                      .chid = 1,
                      .ue   = ue,
                      .far  = 1 };
    pdr_spec_t dl = {
        .id = 2, .prec = 200, .src = PFCP_IF_CORE, .ue = ue, .far = 2
    };
    m.create_pdr[m.n_create_pdr++] = g_pdr(PFCP_IE_CREATE_PDR, &ul);
    m.create_pdr[m.n_create_pdr++] = g_pdr(PFCP_IE_CREATE_PDR, &dl);
    int n = pfcp_session_establishment_request_encode(req, sizeof req, &m);
    if (n <= 0) return n;
    if (send_req((size_t)n) <= 0) return -1;
    return pfcp_session_establishment_response_decode(rsp, (size_t)rsp_len,
                                                      out);
}

static uint64_t up_seid(const pfcp_session_establishment_response_t* r)
{
    pfcp_fseid_t f;
    return pfcp_dec_fseid(r->up_fseid, &f) ? 0 : f.seid;
}

static uint32_t created_teid(pfcp_view_t created, uint16_t* pdr_id)
{
    pfcp_view_t  v;
    pfcp_fteid_t f;
    if (pdr_id && pfcp_group_find(created, PFCP_IE_PDR_ID, &v))
        pfcp_dec_u16(v, pdr_id);
    if (!pfcp_group_find(created, PFCP_IE_FTEID, &v) || pfcp_dec_fteid(v, &f))
        return 0;
    return f.teid;
}

static int modify(uint32_t seq, uint64_t seid,
                  pfcp_session_modification_request_t*  m,
                  pfcp_session_modification_response_t* out)
{
    m->sequence = seq;
    m->seid     = seid;
    int n       = pfcp_session_modification_request_encode(req, sizeof req, m);
    if (n <= 0) return n;
    if (send_req((size_t)n) <= 0) return -1;
    return pfcp_session_modification_response_decode(rsp, (size_t)rsp_len, out);
}

static int delete_session(uint32_t seq, uint64_t seid,
                          pfcp_session_deletion_response_t* out)
{
    pfcp_session_deletion_request_t m;
    memset(&m, 0, sizeof m);
    m.sequence = seq;
    m.seid     = seid;
    int n      = pfcp_session_deletion_request_encode(req, sizeof req, &m);
    if (n <= 0) return n;
    if (send_req((size_t)n) <= 0) return -1;
    return pfcp_session_deletion_response_decode(rsp, (size_t)rsp_len, out);
}

static void fresh(void)
{
    upf_free(u);
    memset(&dp, 0, sizeof dp);
    upf_cfg_t cfg;
    memset(&cfg, 0, sizeof cfg);
    memcpy(cfg.node_addr, UPF, 4);
    memcpy(cfg.n3_addr, UPF, 4);
    cfg.recovery_ts  = 0xE8000002;
    cfg.max_sessions = 128;
    upf_dp_t d       = { NULL,     m_rx_set,  m_rx_del, m_tx_set,
                         m_tx_del, m_tft_set, m_tft_del };
    u                = upf_new(&cfg, &d);
}

spec ("upf") {
    pfcp_session_establishment_response_t er;
    pfcp_session_modification_response_t  mr;
    pfcp_session_deletion_response_t      dr;
    pfcp_session_modification_request_t   mq;
    upf_stats_t                           st;
    uint64_t                              seid = 0;

    context ("node procedures") {
        it ("answers a heartbeat with its own recovery time stamp") {
            fresh();
            static const uint8_t     rts[4] = { 1, 2, 3, 4 };
            pfcp_heartbeat_request_t m = { .sequence            = 77,
                                           .recovery_time_stamp = { rts, 4 } };
            int n = pfcp_heartbeat_request_encode(req, sizeof req, &m);
            check(send_req((size_t)n) > 0);
            pfcp_heartbeat_response_t r;
            check(pfcp_heartbeat_response_decode(rsp, (size_t)rsp_len, &r) > 0);
            check(r.sequence == 77);
            check(be32_load(r.recovery_time_stamp.data) == 0xE8000002);
        }

        it ("refuses a session before the association") {
            check(establish(1, 0xc1, UE, 0x5005, &er) > 0);
            check(cause_of(er.cause) == PFCP_CAUSE_NO_ASSOCIATION);
            check(er.seid == 0xc1);
            check(dp.sets == 0);
        }

        it ("sets up an association and advertises FTUP") {
            check(associate(2) > 0);
            pfcp_association_setup_response_t r;
            check(pfcp_association_setup_response_decode(rsp, (size_t)rsp_len,
                                                         &r) > 0);
            check(r.sequence == 2);
            check(cause_of(r.cause) == PFCP_CAUSE_ACCEPTED);
            check(r.up_function_features.data[0] & PFCP_UPF_FTUP);
            pfcp_node_id_t node;
            check(pfcp_dec_node_id(r.node_id, &node) == PFCP_OK);
            check(!memcmp(node.addr, UPF, 4));
        }

        it ("answers a bundle with a bundle, Follow On set on all but the "
            "last") {
            static const uint8_t     rts[4] = { 1, 2, 3, 4 };
            pfcp_heartbeat_request_t m = { .sequence            = 5,
                                           .fo                  = true,
                                           .recovery_time_stamp = { rts, 4 } };
            int n1     = pfcp_heartbeat_request_encode(req, sizeof req, &m);
            m.sequence = 6;
            m.fo       = false;
            int n2 =
                pfcp_heartbeat_request_encode(req + n1, sizeof req - n1, &m);
            check(send_req((size_t)(n1 + n2)) == 2 * 16);
            check(rsp[0] & 0x04);
            check(!(rsp[16] & 0x04));
            check(be24_load(rsp + 4) == 5 && be24_load(rsp + 16 + 4) == 6);
        }
    }

    context ("session establishment") {
        it ("allocates the uplink F-TEID and programs both directions") {
            check(establish(10, 0xc1, UE, 0x5005, &er) > 0);
            check(cause_of(er.cause) == PFCP_CAUSE_ACCEPTED);
            check(er.seid == 0xc1); /* header carries the CP's SEID */
            seid = up_seid(&er);
            check(seid != 0);
            check(er.n_created_pdr == 1);
            uint16_t pid  = 0;
            uint32_t teid = created_teid(er.created_pdr[0], &pid);
            check(pid == 1 && teid != 0);

            gtpu_rx_t* rx = live_rx(teid);
            check(rx && rx->fib && rx->inner_family == AF_INET);
            check(rx && !rx->inner_addr[0]); /* anchor: no inner-dst check */

            gtpu_tunnel_t* tx = live_tx(UE);
            check(tx && tx->remote_teid == 0x5005);
            check(tx && !memcmp(tx->remote_addr, RAN, 4));
            check(tx && tx->outer_family == AF_INET && !tx->drop);
            check(tx && tx->local_teid == teid); /* stats slot */
        }

        it ("answers a retransmission from the cache without a second "
            "session") {
            uint8_t first[512];
            int     flen = rsp_len;
            memcpy(first, rsp, (size_t)rsp_len);
            int sets = dp.sets;
            check(establish(10, 0xc1, UE, 0x5005, &er) > 0);
            check(rsp_len == flen && !memcmp(rsp, first, (size_t)flen));
            upf_stats(u, &st);
            check(st.sessions == 1 && st.retransmits == 1);
            check(dp.sets == sets);
        }

        it ("buffers (drops) downlink until the access F-TEID is known") {
            check(establish(11, 0xc2, UE2, 0, &er) > 0);
            check(cause_of(er.cause) == PFCP_CAUSE_ACCEPTED);
            gtpu_tunnel_t* tx = live_tx(UE2);
            check(tx && tx->drop);
        }
    }

    context ("session modification") {
        it ("switches a FAR between BUFF and FORW in place") {
            int dels = dp.dels;
            arena_reset();
            memset(&mq, 0, sizeof mq);
            mq.update_far[mq.n_update_far++] =
                g_far(PFCP_IE_UPDATE_FAR, 2, PFCP_AA_BUFF, PFCP_IF_ACCESS, 0);
            check(modify(20, seid, &mq, &mr) > 0);
            check(cause_of(mr.cause) == PFCP_CAUSE_ACCEPTED);
            check(mr.seid == 0xc1);
            gtpu_tunnel_t* tx = live_tx(UE);
            check(tx && tx->drop);

            arena_reset();
            memset(&mq, 0, sizeof mq);
            mq.update_far[mq.n_update_far++] = g_far(
                PFCP_IE_UPDATE_FAR, 2, PFCP_AA_FORW, PFCP_IF_ACCESS, 0x6006);
            check(modify(21, seid, &mq, &mr) > 0);
            tx = live_tx(UE);
            check(tx && !tx->drop && tx->remote_teid == 0x6006);
            check(dp.dels == dels); /* replaced, never removed */
        }

        it ("adds a dedicated bearer: SDF-steered downlink, new uplink "
            "F-TEID") {
            arena_reset();
            memset(&mq, 0, sizeof mq);
            mq.create_far[mq.n_create_far++] = g_far(
                PFCP_IE_CREATE_FAR, 3, PFCP_AA_FORW, PFCP_IF_ACCESS, 0x7007);
            mq.create_far[mq.n_create_far++] =
                g_far(PFCP_IE_CREATE_FAR, 4, PFCP_AA_FORW, PFCP_IF_CORE, 0);
            pdr_spec_t dl = {
                .id   = 3,
                .prec = 100,
                .src  = PFCP_IF_CORE,
                .ue   = UE,
                .sdf  = "permit out 17 from 198.51.100.7 5004 to assigned 6000",
                .far  = 3
            };
            pdr_spec_t ul                    = { .id   = 4,
                                                 .prec = 100,
                                                 .src  = PFCP_IF_ACCESS,
                                                 .ch   = true,
                                                 .chid = 2,
                                                 .ue   = UE,
                                                 .far  = 4 };
            mq.create_pdr[mq.n_create_pdr++] = g_pdr(PFCP_IE_CREATE_PDR, &dl);
            mq.create_pdr[mq.n_create_pdr++] = g_pdr(PFCP_IE_CREATE_PDR, &ul);
            check(modify(22, seid, &mq, &mr) > 0);
            check(cause_of(mr.cause) == PFCP_CAUSE_ACCEPTED);
            check(mr.n_created_pdr == 1);
            uint16_t pid  = 0;
            uint32_t teid = created_teid(mr.created_pdr[0], &pid);
            check(pid == 4 && live_rx(teid));

            check(dp.ntft == 1);
            gtpu_tft_t* f = &dp.tft[0];
            check(f->proto == 17 && f->remote_port == 5004 &&
                  f->ue_port == 6000);
            check(!memcmp(f->inner_saddr, PEER, 4));
            check(!memcmp(f->tunnel.inner_addr, UE, 4));
            check(f->tunnel.remote_teid == 0x7007);
            /* the default bearer's catch-all is untouched */
            check(live_tx(UE) && live_tx(UE)->remote_teid == 0x6006);
        }

        it ("leaves an SDF it cannot express to the default rule") {
            arena_reset();
            memset(&mq, 0, sizeof mq);
            pdr_spec_t dl = {
                .id   = 5,
                .prec = 50,
                .src  = PFCP_IF_CORE,
                .ue   = UE,
                .sdf  = "permit out 17 from 198.51.100.0/24 to assigned",
                .far  = 3
            };
            mq.create_pdr[mq.n_create_pdr++] = g_pdr(PFCP_IE_CREATE_PDR, &dl);
            check(modify(23, seid, &mq, &mr) > 0);
            check(cause_of(mr.cause) == PFCP_CAUSE_ACCEPTED);
            check(dp.ntft == 1);
        }

        it ("removes the dedicated bearer's rules") {
            arena_reset();
            memset(&mq, 0, sizeof mq);
            mq.remove_pdr[mq.n_remove_pdr++] =
                g_id(PFCP_IE_REMOVE_PDR, PFCP_IE_PDR_ID, 3);
            mq.remove_pdr[mq.n_remove_pdr++] =
                g_id(PFCP_IE_REMOVE_PDR, PFCP_IE_PDR_ID, 4);
            mq.remove_pdr[mq.n_remove_pdr++] =
                g_id(PFCP_IE_REMOVE_PDR, PFCP_IE_PDR_ID, 5);
            mq.remove_far[mq.n_remove_far++] =
                g_id(PFCP_IE_REMOVE_FAR, PFCP_IE_FAR_ID, 3);
            mq.remove_far[mq.n_remove_far++] =
                g_id(PFCP_IE_REMOVE_FAR, PFCP_IE_FAR_ID, 4);
            check(modify(24, seid, &mq, &mr) > 0);
            check(cause_of(mr.cause) == PFCP_CAUSE_ACCEPTED);
            check(dp.ntft == 0);
            check(dp.nrx == 2); /* UE's and UE2's default uplink */
            check(live_tx(UE) != NULL);
        }

        it ("reports an unknown SEID") {
            arena_reset();
            memset(&mq, 0, sizeof mq);
            check(modify(25, 0xdead00000001ULL, &mq, &mr) > 0);
            check(cause_of(mr.cause) == PFCP_CAUSE_SESSION_NOT_FOUND);
            check(mr.seid == 0);
        }

        it ("names the offending rule when an update refers to nothing") {
            arena_reset();
            memset(&mq, 0, sizeof mq);
            mq.update_far[mq.n_update_far++] =
                g_far(PFCP_IE_UPDATE_FAR, 99, PFCP_AA_DROP, PFCP_IF_ACCESS, 0);
            check(modify(26, seid, &mq, &mr) > 0);
            check(cause_of(mr.cause) == PFCP_CAUSE_RULE_FAILURE);
            check(mr.offending_ie.len == 2 &&
                  be16_load(mr.offending_ie.data) == PFCP_IE_FAR_ID);
        }
    }

    context ("rule resolution") {
        it ("gives PDRs sharing a CHOOSE ID one F-TEID and one decap entry") {
            fresh();
            check(associate(1) > 0);
            arena_reset();
            pfcp_session_establishment_request_t m;
            memset(&m, 0, sizeof m);
            m.sequence = 2;
            m.node_id  = v_node();
            m.cp_fseid = v_fseid(0xc5);
            m.create_far[m.n_create_far++] =
                g_far(PFCP_IE_CREATE_FAR, 1, PFCP_AA_FORW, PFCP_IF_CORE, 0);
            /* 5G: two QoS flows on one N3 tunnel, matched by QFI upstream */
            pdr_spec_t a                   = { .id   = 1,
                                               .prec = 10,
                                               .src  = PFCP_IF_ACCESS,
                                               .ch   = true,
                                               .chid = 7,
                                               .ue   = UE,
                                               .far  = 1 };
            pdr_spec_t b                   = { .id   = 2,
                                               .prec = 20,
                                               .src  = PFCP_IF_ACCESS,
                                               .ch   = true,
                                               .chid = 7,
                                               .ue   = UE,
                                               .far  = 1 };
            m.create_pdr[m.n_create_pdr++] = g_pdr(PFCP_IE_CREATE_PDR, &a);
            m.create_pdr[m.n_create_pdr++] = g_pdr(PFCP_IE_CREATE_PDR, &b);
            int n =
                pfcp_session_establishment_request_encode(req, sizeof req, &m);
            check(send_req((size_t)n) > 0);
            check(pfcp_session_establishment_response_decode(
                      rsp, (size_t)rsp_len, &er) > 0);
            check(er.n_created_pdr == 2);
            check(created_teid(er.created_pdr[0], NULL) ==
                  created_teid(er.created_pdr[1], NULL));
            check(dp.nrx == 1);
        }

        it ("lets the lower precedence value win a shared downlink key, with "
            "its QFI") {
            fresh();
            check(associate(1) > 0);
            arena_reset();
            pfcp_session_establishment_request_t m;
            memset(&m, 0, sizeof m);
            m.sequence                     = 2;
            m.node_id                      = v_node();
            m.cp_fseid                     = v_fseid(0xc6);
            m.create_far[m.n_create_far++] = g_far(
                PFCP_IE_CREATE_FAR, 1, PFCP_AA_FORW, PFCP_IF_ACCESS, 0x1111);
            m.create_far[m.n_create_far++] = g_far(
                PFCP_IE_CREATE_FAR, 2, PFCP_AA_FORW, PFCP_IF_ACCESS, 0x2222);
            m.create_qer[m.n_create_qer++] = g_qer(1, 9);
            pdr_spec_t lo                  = {
                .id = 1, .prec = 255, .src = PFCP_IF_CORE, .ue = UE, .far = 1
            };
            pdr_spec_t hi                  = { .id   = 2,
                                               .prec = 10,
                                               .src  = PFCP_IF_CORE,
                                               .ue   = UE,
                                               .far  = 2,
                                               .qer  = 1 };
            m.create_pdr[m.n_create_pdr++] = g_pdr(PFCP_IE_CREATE_PDR, &lo);
            m.create_pdr[m.n_create_pdr++] = g_pdr(PFCP_IE_CREATE_PDR, &hi);
            int n =
                pfcp_session_establishment_request_encode(req, sizeof req, &m);
            check(send_req((size_t)n) > 0);
            check(pfcp_session_establishment_response_decode(
                      rsp, (size_t)rsp_len, &er) > 0);
            check(cause_of(er.cause) == PFCP_CAUSE_ACCEPTED);
            check(dp.ntx == 1);
            check(live_tx(UE) && live_tx(UE)->remote_teid == 0x2222);
            check(live_tx(UE) && live_tx(UE)->has_qfi && live_tx(UE)->qfi == 9);
        }

        it ("rolls a session back when the datapath refuses it") {
            fresh();
            check(associate(1) > 0);
            dp.fail_next = 1;
            check(establish(2, 0xc7, UE, 0x5005, &er) > 0);
            check(cause_of(er.cause) == PFCP_CAUSE_RULE_FAILURE);
            upf_stats(u, &st);
            check(st.sessions == 0 && st.dp_errors >= 1);
            check(dp.nrx == 0 && dp.ntx == 0);
        }
    }

    context ("UPF-initiated association") {
        it ("builds an Association Setup Request with its node and FTUP") {
            fresh();
            int n = upf_assoc_request(u, 41, req, sizeof req);
            check(n > 0);
            pfcp_association_setup_request_t m;
            check(pfcp_association_setup_request_decode(req, (size_t)n, &m) >
                  0);
            check(m.sequence == 41);
            pfcp_node_id_t node;
            check(pfcp_dec_node_id(m.node_id, &node) == PFCP_OK);
            check(!memcmp(node.addr, UPF, 4));
            check(be32_load(m.recovery_time_stamp.data) == 0xE8000002);
            check(m.up_function_features.data[0] & PFCP_UPF_FTUP);
        }

        it ("is associated once the CP accepts, and keeps sessions over a "
            "repeat") {
            check(cp_answers(41, PFCP_CAUSE_ACCEPTED, 0xE8000001) == 0);
            upf_stats(u, &st);
            check(st.associations == 1);
            check(establish(42, 0xd1, UE, 0x5005, &er) > 0);
            check(cause_of(er.cause) == PFCP_CAUSE_ACCEPTED);
            check(cp_answers(43, PFCP_CAUSE_ACCEPTED, 0xE8000001) == 0);
            upf_stats(u, &st);
            check(st.associations == 1 && st.sessions == 1);
        }

        it ("drops the sessions when the CP's recovery time stamp changes") {
            check(cp_answers(44, PFCP_CAUSE_ACCEPTED, 0xE8000009) == 0);
            upf_stats(u, &st);
            check(st.associations == 1 && st.sessions == 0);
            check(dp.nrx == 0 && dp.ntx == 0);
        }

        it ("stays unassociated when the CP refuses") {
            fresh();
            check(cp_answers(45, PFCP_CAUSE_NO_RESOURCES, 1) == 0);
            upf_stats(u, &st);
            check(st.associations == 0);
            check(establish(46, 0xd2, UE, 0x5005, &er) > 0);
            check(cause_of(er.cause) == PFCP_CAUSE_NO_ASSOCIATION);
        }
    }

    context ("teardown") {
        it ("deletes a session and every entry it installed") {
            fresh();
            check(associate(1) > 0);
            check(establish(2, 0xc8, UE, 0x5005, &er) > 0);
            seid = up_seid(&er);
            check(dp.nrx == 1 && dp.ntx == 1);
            check(delete_session(3, seid, &dr) > 0);
            check(cause_of(dr.cause) == PFCP_CAUSE_ACCEPTED);
            check(dr.seid == 0xc8);
            check(dp.nrx == 0 && dp.ntx == 0);
            check(delete_session(4, seid, &dr) > 0);
            check(cause_of(dr.cause) == PFCP_CAUSE_SESSION_NOT_FOUND);
        }

        it ("drops a node's sessions when it releases the association") {
            check(establish(5, 0xc9, UE, 0x5005, &er) > 0);
            check(establish(6, 0xca, UE2, 0x5006, &er) > 0);
            check(dp.nrx == 2);
            arena_reset();
            pfcp_association_release_request_t m = { .sequence = 7,
                                                     .node_id  = v_node() };
            int                                n =
                pfcp_association_release_request_encode(req, sizeof req, &m);
            check(send_req((size_t)n) > 0);
            pfcp_association_release_response_t r;
            check(pfcp_association_release_response_decode(rsp, (size_t)rsp_len,
                                                           &r) > 0);
            check(cause_of(r.cause) == PFCP_CAUSE_ACCEPTED);
            upf_stats(u, &st);
            check(st.sessions == 0 && st.associations == 0);
            check(dp.nrx == 0 && dp.ntx == 0);
        }

        it ("removes everything on free") {
            check(associate(8) > 0);
            check(establish(9, 0xcb, UE, 0x5005, &er) > 0);
            check(dp.nrx == 1);
            upf_free(u);
            u = NULL;
            check(dp.nrx == 0 && dp.ntx == 0);
        }
    }
    (void)v_u32;
}
