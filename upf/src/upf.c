#include "upf.h"

#include "endian.h"
#include "mesg.h"
#include "pfcp_ie.h"
#include "pfcp_msg.h"

#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

/* PFCP user plane function — see upf.h for the model. One session is a
 * handful of growable rule arrays; the datapath entries each PDR expands
 * to are kept beside it (pdr_t.inst) so every change is a diff. */

/* ---- datapath entries ---- */

enum { DP_NONE, DP_RX, DP_TX, DP_TFT };

typedef struct {
    uint8_t kind;
    union {
        gtpu_rx_t     rx;
        gtpu_tunnel_t tx;
        gtpu_tft_t    tft;
    } u;
} dp_entry_t;

/* ---- rules ---- */

/* One end of an SDF flow description ("from ..." / "to ..."). */
typedef struct {
    bool     any;      /* "any" */
    bool     assigned; /* "assigned": the UE's own address */
    uint8_t  family;
    uint8_t  addr[16];
    uint16_t port; /* 0 = any */
} flow_end_t;

typedef struct {
    uint8_t    proto; /* 0 = "ip" (any) */
    flow_end_t from, to;
} flow_t;

typedef struct {
    uint16_t     id;
    uint32_t     precedence;
    uint8_t      src_if;
    bool         has_teid;
    uint32_t     teid;
    bool         has_chid;
    uint8_t      chid;
    bool         has_ue;
    pfcp_ue_ip_t ue;
    bool         has_far;
    uint32_t     far_id;
    uint8_t      nqer;
    uint32_t     qer_id[4];
    uint8_t      nsdf;
    flow_t       sdf[UPF_PDR_ENTRIES];
    bool         sdf_bad; /* a filter the datapath cannot express */
    bool         created; /* allocated an F-TEID in the current message */
    bool         removed;
    dp_entry_t   inst[UPF_PDR_ENTRIES]; /* what is in the datapath now */
} pdr_t;

typedef struct {
    uint32_t   id;
    uint16_t   aa;
    uint8_t    dst_if;
    bool       has_ohc;
    pfcp_ohc_t ohc;
} far_t;

typedef struct {
    uint32_t id;
    bool     has_qfi;
    uint8_t  qfi;
} qer_t;

typedef struct {
    uint8_t len;
    uint8_t b[1 + 255];
} node_key_t;

typedef struct {
    uint64_t   seid; /* ours: generation << 32 | slot + 1 */
    uint64_t   cp_seid;
    node_key_t cp_node;
    uint32_t   slot;
    pdr_t*     pdr;
    far_t*     far;
    qer_t*     qer;
    uint16_t   npdr, nfar, nqer;
    uint16_t   cpdr, cfar, cqer;
} session_t;

/* ---- node ---- */

enum { RTX_SLOTS = 4096, MAX_ASSOC = 64 };

typedef struct {
    uint64_t key;
    uint16_t len;
    uint8_t* rsp;
} rtx_t;

typedef struct {
    node_key_t node;
    uint32_t   recovery_ts;
} assoc_t;

struct upf {
    upf_cfg_t   cfg;
    upf_dp_t    dp;
    upf_stats_t st;

    session_t** slots;
    uint32_t*   freeq; /* FIFO of free slots: a slot (and the TEIDs derived
                        * from it) is reused as late as possible */
    uint32_t fq_head, fq_count;
    uint32_t gen;

    assoc_t assoc[MAX_ASSOC];
    int     nassoc;

    rtx_t rtx[RTX_SLOTS];

    dp_entry_t want[UPF_MAX_PDR][UPF_PDR_ENTRIES]; /* sync() scratch */
    uint8_t    scratch[8192];                      /* response IE values */
};

/* ===================================================================
 * datapath
 * =================================================================== */

static int dp_set(upf_t* u, const dp_entry_t* e)
{
    switch (e->kind) {
    case DP_RX:  return u->dp.rx_set(u->dp.ctx, &e->u.rx);
    case DP_TX:  return u->dp.tx_set(u->dp.ctx, &e->u.tx);
    case DP_TFT: return u->dp.tft_set(u->dp.ctx, &e->u.tft);
    }
    return 0;
}

static int dp_del(upf_t* u, const dp_entry_t* e)
{
    switch (e->kind) {
    case DP_RX:  return u->dp.rx_del(u->dp.ctx, e->u.rx.local_teid);
    case DP_TX:  return u->dp.tx_del(u->dp.ctx, &e->u.tx);
    case DP_TFT: return u->dp.tft_del(u->dp.ctx, &e->u.tft);
    }
    return 0;
}

static bool same_key(const dp_entry_t* a, const dp_entry_t* b)
{
    if (a->kind != b->kind) return false;
    switch (a->kind) {
    case DP_RX: return a->u.rx.local_teid == b->u.rx.local_teid;
    case DP_TX:
        return a->u.tx.inner_family == b->u.tx.inner_family &&
               a->u.tx.inner_prefixlen == b->u.tx.inner_prefixlen &&
               !memcmp(a->u.tx.inner_addr, b->u.tx.inner_addr, 16);
    case DP_TFT:
        return a->u.tft.tunnel.inner_family == b->u.tft.tunnel.inner_family &&
               a->u.tft.proto == b->u.tft.proto &&
               a->u.tft.ue_port == b->u.tft.ue_port &&
               a->u.tft.remote_port == b->u.tft.remote_port &&
               !memcmp(a->u.tft.tunnel.inner_addr, b->u.tft.tunnel.inner_addr,
                       16) &&
               !memcmp(a->u.tft.inner_saddr, b->u.tft.inner_saddr, 16);
    }
    return false;
}

/* Entries are always built from a memset, so a byte compare is equality. */
static bool same_entry(const dp_entry_t* a, const dp_entry_t* b)
{
    return memcmp(a, b, sizeof *a) == 0;
}

/* ===================================================================
 * SDF flow descriptions — the IPFilterRule subset the TFT map can hold:
 *   permit out <proto|ip> from <any|assigned|addr[/32|/128]> [port]
 *                         to   <any|assigned|addr[/32|/128]> [port]
 * Port ranges collapse only when both ends are equal; masks, lists and
 * options are refused (the PDR is then left to the default entry).
 * =================================================================== */

static int addr_parse(const char* s, uint8_t* fam, uint8_t addr[16])
{
    char        buf[64];
    const char* slash = strchr(s, '/');
    size_t      n     = slash ? (size_t)(slash - s) : strlen(s);
    if (n >= sizeof buf) return -1;
    memcpy(buf, s, n);
    buf[n] = 0;
    memset(addr, 0, 16);
    if (inet_pton(AF_INET, buf, addr) == 1) {
        *fam = AF_INET;
        if (slash && strcmp(slash, "/32")) return -1;
        return 0;
    }
    if (inet_pton(AF_INET6, buf, addr) == 1) {
        *fam = AF_INET6;
        if (slash && strcmp(slash, "/128")) return -1;
        return 0;
    }
    return -1;
}

static int port_parse(const char* s, uint16_t* port)
{
    char* end;
    long  a = strtol(s, &end, 10);
    long  b = a;
    if (*end == '-') b = strtol(end + 1, &end, 10);
    if (*end || a < 0 || a > 65535 || a != b) return -1;
    *port = (uint16_t)a;
    return 0;
}

static bool is_num(const char* s)
{
    return *s >= '0' && *s <= '9';
}

static int end_parse(char** tok, int ntok, int* i, flow_end_t* e)
{
    memset(e, 0, sizeof *e);
    if (*i >= ntok) return -1;
    const char* a = tok[(*i)++];
    if (!strcmp(a, "any")) e->any = true;
    else if (!strcmp(a, "assigned")) e->assigned = true;
    else if (addr_parse(a, &e->family, e->addr)) return -1;
    if (*i < ntok && is_num(tok[*i]))
        if (port_parse(tok[(*i)++], &e->port)) return -1;
    return 0;
}

static int flow_parse(pfcp_view_t fd, flow_t* f)
{
    char  buf[256];
    char* tok[16];
    int   ntok = 0;
    if (!fd.data || fd.len >= sizeof buf) return -1;
    memcpy(buf, fd.data, fd.len);
    buf[fd.len] = 0;
    for (char* p = strtok(buf, " \t"); p && ntok < 16; p = strtok(NULL, " \t"))
        tok[ntok++] = p;

    memset(f, 0, sizeof *f);
    if (ntok < 7 || strcmp(tok[0], "permit") || strcmp(tok[1], "out"))
        return -1;
    if (strcmp(tok[2], "ip")) {
        uint16_t p;
        if (port_parse(tok[2], &p) || p > 255) return -1;
        f->proto = (uint8_t)p;
    }
    int i = 3;
    if (strcmp(tok[i++], "from") || end_parse(tok, ntok, &i, &f->from))
        return -1;
    if (i >= ntok || strcmp(tok[i++], "to") || end_parse(tok, ntok, &i, &f->to))
        return -1;
    return i == ntok ? 0 : -1; /* options (frag, ...) are not supported */
}

/* ===================================================================
 * sessions
 * =================================================================== */

static session_t* session_find(upf_t* u, uint64_t seid)
{
    uint32_t idx = (uint32_t)seid;
    if (!idx || idx > u->cfg.max_sessions) return NULL;
    session_t* s = u->slots[idx - 1];
    return s && s->seid == seid ? s : NULL;
}

static session_t* session_new(upf_t* u)
{
    if (!u->fq_count) return NULL;
    session_t* s = calloc(1, sizeof *s);
    if (!s) return NULL;
    s->slot    = u->freeq[u->fq_head];
    u->fq_head = (u->fq_head + 1) % u->cfg.max_sessions;
    u->fq_count--;
    s->seid           = (uint64_t)++u->gen << 32 | (s->slot + 1);
    u->slots[s->slot] = s;
    u->st.sessions++;
    return s;
}

static void session_free(upf_t* u, session_t* s)
{
    uint32_t tail  = (u->fq_head + u->fq_count) % u->cfg.max_sessions;
    u->freeq[tail] = s->slot;
    u->fq_count++;
    u->slots[s->slot] = NULL;
    u->st.sessions--;
    free(s->pdr);
    free(s->far);
    free(s->qer);
    free(s);
}

#define GROW(arr, n, cap, max) \
    ((n) < (cap)      ? true   \
     : (cap) >= (max) ? false  \
                      : grow((void**)&(arr), &(cap), sizeof *(arr), (max)))

static bool grow(void** arr, uint16_t* cap, size_t elem, uint16_t max)
{
    uint16_t ncap = *cap ? (uint16_t)(*cap * 2) : 4;
    if (ncap > max) ncap = max;
    void* p = realloc(*arr, ncap * elem);
    if (!p) return false;
    *arr = p;
    *cap = ncap;
    return true;
}

static pdr_t* pdr_find(session_t* s, uint16_t id)
{
    for (uint16_t i = 0; i < s->npdr; i++)
        if (!s->pdr[i].removed && s->pdr[i].id == id) return &s->pdr[i];
    return NULL;
}

static far_t* far_find(session_t* s, uint32_t id)
{
    for (uint16_t i = 0; i < s->nfar; i++)
        if (s->far[i].id == id) return &s->far[i];
    return NULL;
}

static qer_t* qer_find(session_t* s, uint32_t id)
{
    for (uint16_t i = 0; i < s->nqer; i++)
        if (s->qer[i].id == id) return &s->qer[i];
    return NULL;
}

/* TEIDs come from the session's slot: (slot + 1) << 4 | n, so they are
 * unique without a global table and never 0. */
static uint32_t teid_alloc(session_t* s, const pfcp_fteid_t* f)
{
    if (f->chid)
        for (uint16_t i = 0; i < s->npdr; i++)
            if (!s->pdr[i].removed && s->pdr[i].has_chid &&
                s->pdr[i].chid == f->choose_id)
                return s->pdr[i].teid;
    for (uint32_t n = 0; n < 16; n++) {
        uint32_t t    = (s->slot + 1) << 4 | n;
        bool     used = false;
        for (uint16_t i = 0; i < s->npdr && !used; i++)
            used =
                !s->pdr[i].removed && s->pdr[i].has_teid && s->pdr[i].teid == t;
        if (!used) return t;
    }
    return 0;
}

static uint32_t stats_teid(const session_t* s)
{
    for (uint16_t i = 0; i < s->npdr; i++)
        if (!s->pdr[i].removed && s->pdr[i].has_teid) return s->pdr[i].teid;
    return 0;
}

/* ---- PDR + FAR (+ QER) -> datapath entries ---- */

static int ue_families(const pfcp_ue_ip_t* ue, uint8_t fam[2])
{
    int n = 0;
    if (ue->v4) fam[n++] = AF_INET;
    if (ue->v6) fam[n++] = AF_INET6;
    return n;
}

static void ue_addr(const pfcp_ue_ip_t* ue, uint8_t fam, uint8_t out[16])
{
    memset(out, 0, 16);
    if (fam == AF_INET) memcpy(out, ue->addr4, 4);
    else memcpy(out, ue->addr6, 16);
}

/* Map one flow onto a TFT key: the UE end is "assigned" (or the UE's own
 * address, or — when neither end says — the "to" end, the downlink
 * direction TS 29.244 §5.2.1A.2A writes them in). */
static bool flow_to_tft(const flow_t* f, uint8_t fam, const uint8_t ue[16],
                        gtpu_tft_t* t)
{
    const flow_end_t *uend, *rend;
    bool              to_ue =
        f->to.assigned || (f->to.family == fam && !memcmp(f->to.addr, ue, 16));
    bool from_ue = f->from.assigned ||
                   (f->from.family == fam && !memcmp(f->from.addr, ue, 16));
    if (to_ue || (!from_ue && f->to.any)) {
        uend = &f->to;
        rend = &f->from;
    } else if (from_ue) {
        uend = &f->from;
        rend = &f->to;
    } else {
        return false;
    }
    if (!rend->any && !rend->assigned && rend->family != fam) return false;
    if (fam != AF_INET) return false; /* a v6 UE is a /64: no exact key */

    t->proto       = f->proto;
    t->ue_port     = uend->port;
    t->remote_port = rend->port;
    if (!rend->any && !rend->assigned) memcpy(t->inner_saddr, rend->addr, 16);
    return true;
}

static int derive(session_t* s, const pdr_t* p, dp_entry_t out[UPF_PDR_ENTRIES])
{
    memset(out, 0, sizeof(dp_entry_t) * UPF_PDR_ENTRIES);
    if (p->removed || !p->has_far) return 0;
    far_t* f = far_find(s, p->far_id);
    if (!f) return 0;

    /* Uplink: a local F-TEID, decapsulated and routed on. */
    if (p->has_teid) {
        if (!(f->aa & PFCP_AA_FORW) || f->has_ohc) return 0;
        out[0].kind              = DP_RX;
        out[0].u.rx.local_teid   = p->teid;
        out[0].u.rx.inner_family = !p->has_ue || (p->ue.v4 && p->ue.v6)
                                       ? AF_UNSPEC
                                   : p->ue.v6 ? AF_INET6
                                              : AF_INET;
        out[0].u.rx.fib          = true;
        return 1;
    }

    /* Downlink: traffic towards the UE address, from the network side. */
    if (!p->has_ue || p->src_if == PFCP_IF_ACCESS ||
        p->src_if == PFCP_IF_CP_FUNCTION)
        return 0;

    gtpu_tunnel_t t;
    memset(&t, 0, sizeof t);
    t.local_teid = stats_teid(s);
    if ((f->aa & PFCP_AA_FORW) && f->has_ohc &&
        (f->ohc.desc & (PFCP_OHC_GTPU_UDP_IPV4 | PFCP_OHC_GTPU_UDP_IPV6))) {
        t.remote_teid = f->ohc.teid;
        if (f->ohc.desc & PFCP_OHC_GTPU_UDP_IPV4) {
            t.outer_family = AF_INET;
            memcpy(t.remote_addr, f->ohc.addr4, 4);
        } else {
            t.outer_family = AF_INET6;
            memcpy(t.remote_addr, f->ohc.addr6, 16);
        }
        for (uint8_t i = 0; i < p->nqer; i++) {
            qer_t* q = qer_find(s, p->qer_id[i]);
            if (q && q->has_qfi) {
                t.has_qfi = true;
                t.qfi     = q->qfi;
            }
        }
    } else if (f->aa & (PFCP_AA_DROP | PFCP_AA_BUFF)) {
        t.drop = true;
    } else {
        return 0; /* e.g. FORW towards the CP function: not in the datapath */
    }
    if (p->sdf_bad) return 0;

    uint8_t fam[2];
    int     nfam = ue_families(&p->ue, fam), n = 0;
    for (int i = 0; i < nfam; i++) {
        gtpu_tunnel_t ft = t;
        ft.inner_family  = fam[i];
        ue_addr(&p->ue, fam[i], ft.inner_addr);
        if (fam[i] == AF_INET6)
            ft.inner_prefixlen =
                p->ue.ipv6_prefix_len ? p->ue.ipv6_prefix_len : 64;

        bool catch_all = !p->nsdf;
        for (uint8_t k = 0; k < p->nsdf; k++) {
            const flow_t* fl = &p->sdf[k];
            if (!fl->proto && (fl->from.any || fl->from.assigned) &&
                (fl->to.any || fl->to.assigned) && !fl->from.port &&
                !fl->to.port) {
                catch_all = true; /* "permit out ip from any to assigned" */
                continue;
            }
            gtpu_tft_t tft;
            memset(&tft, 0, sizeof tft);
            tft.tunnel = ft;
            if (!fl->proto || !flow_to_tft(fl, fam[i], ft.inner_addr, &tft))
                continue;
            if (n == UPF_PDR_ENTRIES) break;
            out[n].kind = DP_TFT;
            memcpy(&out[n].u.tft, &tft, sizeof tft);
            n++;
        }
        if (catch_all && n < UPF_PDR_ENTRIES) {
            out[n].kind = DP_TX;
            memcpy(&out[n].u.tx, &ft, sizeof ft);
            n++;
        }
    }
    return n;
}

/* Bring the datapath in line with the session's rules: entries no PDR
 * wants any more go first, then new or changed ones are written over
 * (create-or-replace, so a changed rule never leaves a gap). Where two
 * PDRs want the same key, the lower precedence value wins. Returns the
 * number of failed datapath calls. */
static int sync(upf_t* u, session_t* s)
{
    int fails = 0;
    for (uint16_t i = 0; i < s->npdr; i++)
        derive(s, &s->pdr[i], u->want[i]);

    for (uint16_t i = 0; i < s->npdr; i++)
        for (int a = 0; a < UPF_PDR_ENTRIES; a++) {
            dp_entry_t* w = &u->want[i][a];
            if (!w->kind) continue;
            for (uint16_t j = i + 1; j < s->npdr; j++)
                for (int b = 0; b < UPF_PDR_ENTRIES; b++) {
                    dp_entry_t* x = &u->want[j][b];
                    if (!x->kind || !same_key(w, x)) continue;
                    if (s->pdr[j].precedence < s->pdr[i].precedence)
                        w->kind = DP_NONE;
                    else x->kind = DP_NONE;
                }
        }

    for (uint16_t i = 0; i < s->npdr; i++)
        for (int a = 0; a < UPF_PDR_ENTRIES; a++) {
            dp_entry_t* e = &s->pdr[i].inst[a];
            if (!e->kind) continue;
            bool wanted = false;
            for (uint16_t j = 0; j < s->npdr && !wanted; j++)
                for (int b = 0; b < UPF_PDR_ENTRIES && !wanted; b++)
                    wanted = u->want[j][b].kind && same_key(e, &u->want[j][b]);
            /* NOENT: already gone (its set failed, or another session
             * owned the key) — nothing left to undo. */
            if (!wanted) {
                int rc = dp_del(u, e);
                if (rc && rc != GTPU_E_NOENT) fails++;
            }
        }

    for (uint16_t i = 0; i < s->npdr; i++)
        for (int a = 0; a < UPF_PDR_ENTRIES; a++) {
            dp_entry_t* w = &u->want[i][a];
            if (!w->kind) continue;
            bool have = false;
            for (uint16_t j = 0; j < s->npdr && !have; j++)
                for (int b = 0; b < UPF_PDR_ENTRIES && !have; b++)
                    have = same_entry(w, &s->pdr[j].inst[b]);
            if (!have && dp_set(u, w)) fails++;
        }

    uint16_t keep = 0;
    for (uint16_t i = 0; i < s->npdr; i++) {
        memcpy(s->pdr[i].inst, u->want[i], sizeof s->pdr[i].inst);
        if (s->pdr[i].removed) continue;
        if (keep != i) memcpy(&s->pdr[keep], &s->pdr[i], sizeof s->pdr[i]);
        keep++;
    }
    s->npdr = keep;

    if (fails) {
        u->st.dp_errors += (uint64_t)fails;
        MESG_WARN("upf: session 0x%llx: %d datapath update(s) failed",
                  (unsigned long long)s->seid, fails);
    }
    return fails;
}

static void session_delete(upf_t* u, session_t* s)
{
    for (uint16_t i = 0; i < s->npdr; i++)
        s->pdr[i].removed = true;
    sync(u, s);
    session_free(u, s);
}

/* ===================================================================
 * rule parsing (grouped IEs)
 * =================================================================== */

typedef struct {
    uint8_t  cause;
    uint16_t offending; /* IE type, 0 = none */
} fail_t;

static bool fail(fail_t* f, uint8_t cause, uint16_t ie)
{
    f->cause     = cause;
    f->offending = ie;
    return false;
}

static bool child_u32(pfcp_view_t g, uint16_t type, uint32_t* out)
{
    pfcp_view_t v;
    return pfcp_group_find(g, type, &v) && pfcp_dec_u32(v, out) == PFCP_OK;
}

static bool child_u16(pfcp_view_t g, uint16_t type, uint16_t* out)
{
    pfcp_view_t v;
    return pfcp_group_find(g, type, &v) && pfcp_dec_u16(v, out) == PFCP_OK;
}

/* PDI: replaces whatever the PDR matched before (§7.5.4.2). */
static bool pdi_apply(upf_t* u, session_t* s, pdr_t* p, pfcp_view_t pdi,
                      fail_t* fl)
{
    p->has_teid = p->has_chid = p->has_ue = p->sdf_bad = false;
    p->nsdf                                            = 0;
    bool has_src                                       = false;
    pfcp_ie_iter_t it;
    pfcp_view_iter(&it, pdi);
    pfcp_ie_view_t ie;
    while (pfcp_ie_iter_next(&it, &ie)) {
        pfcp_view_t v = { ie.value, ie.len };
        switch (ie.type) {
        case PFCP_IE_SOURCE_INTERFACE:
            if (pfcp_dec_interface(v, &p->src_if))
                return fail(fl, PFCP_CAUSE_MANDATORY_IE_INCORRECT, ie.type);
            has_src = true;
            break;
        case PFCP_IE_FTEID: {
            pfcp_fteid_t f;
            if (pfcp_dec_fteid(v, &f))
                return fail(fl, PFCP_CAUSE_MANDATORY_IE_INCORRECT, ie.type);
            if (f.ch) {
                if (!f.v4) /* we only hold an IPv4 N3 address */
                    return fail(fl, PFCP_CAUSE_RULE_FAILURE, ie.type);
                p->teid     = teid_alloc(s, &f);
                p->has_chid = f.chid;
                p->chid     = f.choose_id;
                p->created  = true;
                if (!p->teid) return fail(fl, PFCP_CAUSE_NO_RESOURCES, ie.type);
            } else {
                p->teid = f.teid;
            }
            p->has_teid = p->teid != 0;
            break;
        }
        case PFCP_IE_UE_IP_ADDRESS:
            if (pfcp_dec_ue_ip(v, &p->ue))
                return fail(fl, PFCP_CAUSE_MANDATORY_IE_INCORRECT, ie.type);
            if (p->ue.chv4 || p->ue.chv6) /* no UE address pool here */
                return fail(fl, PFCP_CAUSE_RULE_FAILURE, ie.type);
            p->has_ue = p->ue.v4 || p->ue.v6;
            break;
        case PFCP_IE_SDF_FILTER: {
            pfcp_sdf_t sdf;
            if (pfcp_dec_sdf(v, &sdf))
                return fail(fl, PFCP_CAUSE_MANDATORY_IE_INCORRECT, ie.type);
            if (!sdf.flow_description.data) break; /* SPI/ToS-only: ignored */
            if (p->nsdf == UPF_PDR_ENTRIES ||
                flow_parse(sdf.flow_description, &p->sdf[p->nsdf])) {
                MESG_WARN("upf: PDR %u: SDF filter \"%.*s\" not supported, "
                          "its traffic stays on the default rule",
                          p->id, (int)sdf.flow_description.len,
                          (const char*)sdf.flow_description.data);
                p->sdf_bad = true;
                break;
            }
            p->nsdf++;
            break;
        }
        default: break; /* Network Instance, QFI, Application ID, ... */
        }
    }
    (void)u;
    return has_src ? true
                   : fail(fl, PFCP_CAUSE_MANDATORY_IE_MISSING,
                          PFCP_IE_SOURCE_INTERFACE);
}

/* Create PDR (create) or Update PDR (!create): fields present replace. */
static bool pdr_apply(upf_t* u, session_t* s, pfcp_view_t g, bool create,
                      fail_t* fl)
{
    uint16_t id;
    if (!child_u16(g, PFCP_IE_PDR_ID, &id))
        return fail(fl, PFCP_CAUSE_MANDATORY_IE_MISSING, PFCP_IE_PDR_ID);

    pdr_t* p = pdr_find(s, id);
    if (create) {
        if (p) return fail(fl, PFCP_CAUSE_RULE_FAILURE, PFCP_IE_PDR_ID);
        if (!GROW(s->pdr, s->npdr, s->cpdr, UPF_MAX_PDR))
            return fail(fl, PFCP_CAUSE_NO_RESOURCES, PFCP_IE_CREATE_PDR);
        p = &s->pdr[s->npdr++];
        memset(p, 0, sizeof *p);
        p->id = id;
        if (!child_u32(g, PFCP_IE_PRECEDENCE, &p->precedence))
            return fail(fl, PFCP_CAUSE_MANDATORY_IE_MISSING,
                        PFCP_IE_PRECEDENCE);
        pfcp_view_t pdi;
        if (!pfcp_group_find(g, PFCP_IE_PDI, &pdi))
            return fail(fl, PFCP_CAUSE_MANDATORY_IE_MISSING, PFCP_IE_PDI);
    } else if (!p) {
        return fail(fl, PFCP_CAUSE_RULE_FAILURE, PFCP_IE_PDR_ID);
    }

    bool qers = false;
    pfcp_ie_iter_t it;
    pfcp_view_iter(&it, g);
    pfcp_ie_view_t ie;
    while (pfcp_ie_iter_next(&it, &ie)) {
        pfcp_view_t v = { ie.value, ie.len };
        switch (ie.type) {
        case PFCP_IE_PRECEDENCE: pfcp_dec_u32(v, &p->precedence); break;
        case PFCP_IE_PDI:
            if (!pdi_apply(u, s, p, v, fl)) return false;
            break;
        case PFCP_IE_FAR_ID:
            p->has_far = pfcp_dec_u32(v, &p->far_id) == PFCP_OK;
            break;
        case PFCP_IE_QER_ID:
            if (!qers) p->nqer = 0; /* an update lists the full set */
            qers = true;
            if (p->nqer < 4 && !pfcp_dec_u32(v, &p->qer_id[p->nqer])) p->nqer++;
            break;
        default: break; /* Outer Header Removal is implied by the F-TEID */
        }
    }
    return true;
}

static bool fwd_params_apply(far_t* f, pfcp_view_t g, fail_t* fl)
{
    pfcp_ie_iter_t it;
    pfcp_view_iter(&it, g);
    pfcp_ie_view_t ie;
    while (pfcp_ie_iter_next(&it, &ie)) {
        pfcp_view_t v = { ie.value, ie.len };
        if (ie.type == PFCP_IE_DESTINATION_INTERFACE) {
            if (pfcp_dec_interface(v, &f->dst_if))
                return fail(fl, PFCP_CAUSE_MANDATORY_IE_INCORRECT, ie.type);
        } else if (ie.type == PFCP_IE_OUTER_HEADER_CREATION) {
            if (pfcp_dec_ohc(v, &f->ohc))
                return fail(fl, PFCP_CAUSE_MANDATORY_IE_INCORRECT, ie.type);
            f->has_ohc = true;
        }
    }
    return true;
}

static bool far_apply(session_t* s, pfcp_view_t g, bool create, fail_t* fl)
{
    uint32_t id;
    if (!child_u32(g, PFCP_IE_FAR_ID, &id))
        return fail(fl, PFCP_CAUSE_MANDATORY_IE_MISSING, PFCP_IE_FAR_ID);
    far_t* f = far_find(s, id);
    if (create) {
        if (f) return fail(fl, PFCP_CAUSE_RULE_FAILURE, PFCP_IE_FAR_ID);
        if (!GROW(s->far, s->nfar, s->cfar, UPF_MAX_FAR))
            return fail(fl, PFCP_CAUSE_NO_RESOURCES, PFCP_IE_CREATE_FAR);
        f = &s->far[s->nfar++];
        memset(f, 0, sizeof *f);
        f->id = id;
        pfcp_view_t aa;
        if (!pfcp_group_find(g, PFCP_IE_APPLY_ACTION, &aa))
            return fail(fl, PFCP_CAUSE_MANDATORY_IE_MISSING,
                        PFCP_IE_APPLY_ACTION);
    } else if (!f) {
        return fail(fl, PFCP_CAUSE_RULE_FAILURE, PFCP_IE_FAR_ID);
    }

    pfcp_ie_iter_t it;
    pfcp_view_iter(&it, g);
    pfcp_ie_view_t ie;
    while (pfcp_ie_iter_next(&it, &ie)) {
        pfcp_view_t v = { ie.value, ie.len };
        switch (ie.type) {
        case PFCP_IE_APPLY_ACTION:
            if (pfcp_dec_apply_action(v, &f->aa))
                return fail(fl, PFCP_CAUSE_MANDATORY_IE_INCORRECT, ie.type);
            break;
        case PFCP_IE_FORWARDING_PARAMETERS:
            f->has_ohc = false; /* the whole set is replaced */
            if (!fwd_params_apply(f, v, fl)) return false;
            break;
        case PFCP_IE_UPDATE_FORWARDING_PARAMETERS: /* only what is present */
            if (!fwd_params_apply(f, v, fl)) return false;
            break;
        default: break;
        }
    }
    return true;
}

static bool qer_apply(session_t* s, pfcp_view_t g, bool create, fail_t* fl)
{
    uint32_t id;
    if (!child_u32(g, PFCP_IE_QER_ID, &id))
        return fail(fl, PFCP_CAUSE_MANDATORY_IE_MISSING, PFCP_IE_QER_ID);
    qer_t* q = qer_find(s, id);
    if (create && !q) {
        if (!GROW(s->qer, s->nqer, s->cqer, UPF_MAX_QER))
            return fail(fl, PFCP_CAUSE_NO_RESOURCES, PFCP_IE_CREATE_QER);
        q = &s->qer[s->nqer++];
        memset(q, 0, sizeof *q);
        q->id = id;
    } else if (!q) {
        return fail(fl, PFCP_CAUSE_RULE_FAILURE, PFCP_IE_QER_ID);
    }
    pfcp_view_t v;
    if (pfcp_group_find(g, PFCP_IE_QFI, &v) && !pfcp_dec_u8(v, &q->qfi)) {
        q->qfi &= 0x3f;
        q->has_qfi = true;
    }
    return true; /* gate status / MBR / GBR: no enforcement */
}

/* ===================================================================
 * association
 * =================================================================== */

static bool node_key(pfcp_view_t v, node_key_t* k)
{
    if (!v.data || !v.len || v.len > sizeof k->b) return false;
    k->len = (uint8_t)v.len;
    memcpy(k->b, v.data, v.len);
    k->b[0] &= 0x0f;
    return true;
}

static assoc_t* assoc_find(upf_t* u, const node_key_t* k)
{
    for (int i = 0; i < u->nassoc; i++)
        if (u->assoc[i].node.len == k->len &&
            !memcmp(u->assoc[i].node.b, k->b, k->len))
            return &u->assoc[i];
    return NULL;
}

static void delete_node_sessions(upf_t* u, const node_key_t* k)
{
    for (uint32_t i = 0; i < u->cfg.max_sessions; i++) {
        session_t* s = u->slots[i];
        if (s && s->cp_node.len == k->len &&
            !memcmp(s->cp_node.b, k->b, k->len))
            session_delete(u, s);
    }
}

/* ===================================================================
 * responses
 * =================================================================== */

typedef struct {
    pfcp_wbuf_t w;
    uint8_t     cause;
    uint8_t     recovery[4];
    uint8_t     offending[2];
} rsp_ctx_t;

static void rsp_init(upf_t* u, rsp_ctx_t* r, uint8_t cause)
{
    pfcp_wbuf_init(&r->w, u->scratch, sizeof u->scratch);
    r->cause = cause;
    be32_store(r->recovery, u->cfg.recovery_ts);
    if (cause != PFCP_CAUSE_ACCEPTED) u->st.rejected++;
}

static pfcp_view_t vw(const void* p, size_t n)
{
    pfcp_view_t v = { p, (uint16_t)n };
    return v;
}

/* Write one IE into the scratch buffer and return a view of its value. */
static pfcp_view_t value_from(pfcp_wbuf_t* w, size_t off)
{
    if (w->overflow || w->off < off + 4) return vw(NULL, 0);
    return vw(w->buf + off + 4, w->off - off - 4);
}

static pfcp_view_t our_node_id(upf_t* u, rsp_ctx_t* r)
{
    pfcp_node_id_t n;
    memset(&n, 0, sizeof n);
    n.type = PFCP_NODE_IPV4;
    memcpy(n.addr, u->cfg.node_addr, 4);
    size_t o = r->w.off;
    pfcp_put_node_id(&r->w, &n);
    return value_from(&r->w, o);
}

static pfcp_view_t cause_view(rsp_ctx_t* r)
{
    return vw(&r->cause, 1);
}

static pfcp_view_t offending_view(rsp_ctx_t* r, uint16_t ie)
{
    if (!ie) return vw(NULL, 0);
    be16_store(r->offending, ie);
    return vw(r->offending, 2);
}

/* Created PDR for every PDR that got its F-TEID from us this message. */
static uint16_t created_pdrs(upf_t* u, rsp_ctx_t* r, session_t* s,
                             pfcp_view_t out[PFCP_MSG_MAX_REPEAT])
{
    uint16_t n = 0;
    for (uint16_t i = 0; i < s->npdr && n < PFCP_MSG_MAX_REPEAT; i++) {
        pdr_t* p = &s->pdr[i];
        if (!p->created) continue;
        p->created = false;
        size_t o   = r->w.off;
        int    h   = pfcp_ie_begin(&r->w, PFCP_IE_CREATED_PDR);
        pfcp_ie_put_u16(&r->w, PFCP_IE_PDR_ID, p->id);
        pfcp_fteid_t f;
        memset(&f, 0, sizeof f);
        f.v4   = true;
        f.teid = p->teid;
        memcpy(f.addr4, u->cfg.n3_addr, 4);
        pfcp_put_fteid(&r->w, &f);
        pfcp_ie_end(&r->w, h);
        out[n++] = value_from(&r->w, o);
    }
    return n;
}

/* ===================================================================
 * message handlers — each returns the response length (or <= 0)
 * =================================================================== */

static int on_heartbeat(upf_t* u, const uint8_t* m, size_t n, uint8_t* out,
                        size_t cap)
{
    pfcp_heartbeat_request_t req;
    if (pfcp_heartbeat_request_decode(m, n, &req) < 0) return 0;
    rsp_ctx_t r;
    rsp_init(u, &r, PFCP_CAUSE_ACCEPTED);
    pfcp_heartbeat_response_t rsp;
    memset(&rsp, 0, sizeof rsp);
    rsp.sequence            = req.sequence;
    rsp.recovery_time_stamp = vw(r.recovery, 4);
    return pfcp_heartbeat_response_encode(out, cap, &rsp);
}

static const uint8_t up_features[2] = { PFCP_UPF_FTUP, 0 };

/* Record an association with node k (Recovery Time Stamp rts). A node we
 * already know whose sessions are gone on its side (`restarted`) has ours
 * dropped too. Returns the cause. */
static uint8_t assoc_add(upf_t* u, const node_key_t* k, uint32_t rts,
                         bool restarted)
{
    assoc_t* a = assoc_find(u, k);
    if (a) {
        if (restarted) delete_node_sessions(u, k);
    } else if (u->nassoc < MAX_ASSOC) {
        a = &u->assoc[u->nassoc++];
        u->st.associations++;
    } else {
        return PFCP_CAUSE_NO_RESOURCES;
    }
    a->node        = *k;
    a->recovery_ts = rts;
    MESG_INFO("upf: PFCP association set up (%u total)", u->st.associations);
    return PFCP_CAUSE_ACCEPTED;
}

static int on_assoc_setup(upf_t* u, const uint8_t* m, size_t n, uint8_t* out,
                          size_t cap)
{
    pfcp_association_setup_request_t req;
    int        rc = pfcp_association_setup_request_decode(m, n, &req);
    pfcp_hdr_t h;
    if (rc < 0 && pfcp_hdr_decode(m, n, &h) < 0) return 0;

    node_key_t k;
    uint8_t    cause = PFCP_CAUSE_MANDATORY_IE_MISSING;
    uint32_t   rts   = 0;
    if (rc >= 0 && node_key(req.node_id, &k)) {
        pfcp_dec_u32(req.recovery_time_stamp, &rts);
        /* A fresh setup from a node we know: its sessions are gone on its
         * side (a restart, or it lost us) — drop ours too. */
        cause = assoc_add(u, &k, rts, true);
    }

    rsp_ctx_t r;
    rsp_init(u, &r, cause);

    pfcp_association_setup_response_t rsp;
    memset(&rsp, 0, sizeof rsp);
    rsp.sequence             = rc < 0 ? h.sequence : req.sequence;
    rsp.node_id              = our_node_id(u, &r);
    rsp.cause                = cause_view(&r);
    rsp.recovery_time_stamp  = vw(r.recovery, 4);
    rsp.up_function_features = vw(up_features, sizeof up_features);
    return pfcp_association_setup_response_encode(out, cap, &rsp);
}

/* The CP's answer to our own Association Setup Request (upf_assoc_request).
 * Repeating the request is harmless: the node's sessions are only dropped
 * when its Recovery Time Stamp says it restarted. */
static int on_assoc_setup_rsp(upf_t* u, const uint8_t* m, size_t n)
{
    pfcp_association_setup_response_t rsp;
    node_key_t                        k;
    uint32_t                          rts = 0;
    if (pfcp_association_setup_response_decode(m, n, &rsp) < 0 ||
        !node_key(rsp.node_id, &k) || rsp.cause.len != 1)
        return 0;
    if (rsp.cause.data[0] != PFCP_CAUSE_ACCEPTED) {
        MESG_WARN("upf: PFCP association refused by the CP (cause %u)",
                  rsp.cause.data[0]);
        return 0;
    }
    pfcp_dec_u32(rsp.recovery_time_stamp, &rts);
    assoc_t* a = assoc_find(u, &k);
    assoc_add(u, &k, rts, a && a->recovery_ts != rts);
    return 0;
}

int upf_assoc_request(upf_t* u, uint32_t seq, uint8_t* out, size_t cap)
{
    if (!u || !out) return PFCP_E_INVAL;
    rsp_ctx_t r;
    pfcp_wbuf_init(&r.w, u->scratch, sizeof u->scratch);
    be32_store(r.recovery, u->cfg.recovery_ts);

    pfcp_association_setup_request_t req;
    memset(&req, 0, sizeof req);
    req.sequence             = seq;
    req.node_id              = our_node_id(u, &r);
    req.recovery_time_stamp  = vw(r.recovery, 4);
    req.up_function_features = vw(up_features, sizeof up_features);
    return pfcp_association_setup_request_encode(out, cap, &req);
}

static int on_assoc_update(upf_t* u, const uint8_t* m, size_t n, uint8_t* out,
                           size_t cap)
{
    pfcp_association_update_request_t req;
    if (pfcp_association_update_request_decode(m, n, &req) < 0) return 0;
    node_key_t k;
    uint8_t    cause = node_key(req.node_id, &k) && assoc_find(u, &k)
                           ? PFCP_CAUSE_ACCEPTED
                           : PFCP_CAUSE_NO_ASSOCIATION;
    rsp_ctx_t  r;
    rsp_init(u, &r, cause);
    pfcp_association_update_response_t rsp;
    memset(&rsp, 0, sizeof rsp);
    rsp.sequence = req.sequence;
    rsp.node_id  = our_node_id(u, &r);
    rsp.cause    = cause_view(&r);
    return pfcp_association_update_response_encode(out, cap, &rsp);
}

static int on_assoc_release(upf_t* u, const uint8_t* m, size_t n, uint8_t* out,
                            size_t cap)
{
    pfcp_association_release_request_t req;
    if (pfcp_association_release_request_decode(m, n, &req) < 0) return 0;
    node_key_t k;
    uint8_t    cause = PFCP_CAUSE_NO_ASSOCIATION;
    assoc_t*   a     = node_key(req.node_id, &k) ? assoc_find(u, &k) : NULL;
    if (a) {
        delete_node_sessions(u, &k);
        *a = u->assoc[--u->nassoc];
        u->st.associations--;
        cause = PFCP_CAUSE_ACCEPTED;
        MESG_INFO("upf: PFCP association released (%u left)",
                  u->st.associations);
    }
    rsp_ctx_t r;
    rsp_init(u, &r, cause);
    pfcp_association_release_response_t rsp;
    memset(&rsp, 0, sizeof rsp);
    rsp.sequence = req.sequence;
    rsp.node_id  = our_node_id(u, &r);
    rsp.cause    = cause_view(&r);
    return pfcp_association_release_response_encode(out, cap, &rsp);
}

static int on_pfd(upf_t* u, const uint8_t* m, size_t n, uint8_t* out,
                  size_t cap)
{
    pfcp_pfd_management_request_t req;
    if (pfcp_pfd_management_request_decode(m, n, &req) < 0) return 0;
    rsp_ctx_t r;
    rsp_init(u, &r, PFCP_CAUSE_ACCEPTED); /* PFDs: no application detection */
    pfcp_pfd_management_response_t rsp;
    memset(&rsp, 0, sizeof rsp);
    rsp.sequence = req.sequence;
    rsp.cause    = cause_view(&r);
    return pfcp_pfd_management_response_encode(out, cap, &rsp);
}

static int establish_rsp(upf_t* u, rsp_ctx_t* r, uint32_t seq, uint64_t cp_seid,
                         session_t* s, uint16_t offending, uint8_t* out,
                         size_t cap)
{
    pfcp_session_establishment_response_t rsp;
    memset(&rsp, 0, sizeof rsp);
    rsp.sequence     = seq;
    rsp.seid         = cp_seid;
    rsp.node_id      = our_node_id(u, r);
    rsp.cause        = cause_view(r);
    rsp.offending_ie = offending_view(r, offending);
    if (s) {
        pfcp_fseid_t f;
        memset(&f, 0, sizeof f);
        f.seid = s->seid;
        f.v4   = true;
        memcpy(f.addr4, u->cfg.node_addr, 4);
        size_t o = r->w.off;
        pfcp_put_fseid(&r->w, &f);
        rsp.up_fseid      = value_from(&r->w, o);
        rsp.n_created_pdr = created_pdrs(u, r, s, rsp.created_pdr);
    }
    return pfcp_session_establishment_response_encode(out, cap, &rsp);
}

static int on_establish(upf_t* u, const uint8_t* m, size_t n, uint8_t* out,
                        size_t cap)
{
    pfcp_session_establishment_request_t req;
    int        rc = pfcp_session_establishment_request_decode(m, n, &req);
    pfcp_hdr_t h;
    if (pfcp_hdr_decode(m, n, &h) < 0) return 0;

    rsp_ctx_t    r;
    pfcp_fseid_t cp;
    node_key_t   node;
    if (rc < 0 || pfcp_dec_fseid(req.cp_fseid, &cp) ||
        !node_key(req.node_id, &node)) {
        rsp_init(u, &r,
                 rc == PFCP_E_TOO_MANY ? PFCP_CAUSE_NO_RESOURCES
                                       : PFCP_CAUSE_MANDATORY_IE_MISSING);
        return establish_rsp(u, &r, h.sequence, 0, NULL, 0, out, cap);
    }
    if (!assoc_find(u, &node)) {
        rsp_init(u, &r, PFCP_CAUSE_NO_ASSOCIATION);
        return establish_rsp(u, &r, h.sequence, cp.seid, NULL, 0, out, cap);
    }
    session_t* s = session_new(u);
    if (!s) {
        rsp_init(u, &r, PFCP_CAUSE_NO_RESOURCES);
        return establish_rsp(u, &r, h.sequence, cp.seid, NULL, 0, out, cap);
    }
    s->cp_seid = cp.seid;
    s->cp_node = node;

    fail_t fl = { PFCP_CAUSE_ACCEPTED, 0 };
    bool   ok = true;
    for (uint16_t i = 0; ok && i < req.n_create_far; i++)
        ok = far_apply(s, req.create_far[i], true, &fl);
    for (uint16_t i = 0; ok && i < req.n_create_qer; i++)
        ok = qer_apply(s, req.create_qer[i], true, &fl);
    for (uint16_t i = 0; ok && i < req.n_create_pdr; i++)
        ok = pdr_apply(u, s, req.create_pdr[i], true, &fl);
    if (ok && sync(u, s)) fl.cause = PFCP_CAUSE_RULE_FAILURE, ok = false;

    if (!ok) {
        session_delete(u, s);
        rsp_init(u, &r, fl.cause);
        return establish_rsp(u, &r, h.sequence, cp.seid, NULL, fl.offending,
                             out, cap);
    }
    u->st.established++;
    MESG_DBUG("upf: session 0x%llx up (cp 0x%llx, %u PDR, %u FAR)",
              (unsigned long long)s->seid, (unsigned long long)s->cp_seid,
              s->npdr, s->nfar);
    rsp_init(u, &r, PFCP_CAUSE_ACCEPTED);
    return establish_rsp(u, &r, h.sequence, cp.seid, s, 0, out, cap);
}

static uint16_t remove_id16(pfcp_view_t g, uint16_t type)
{
    uint16_t id = 0;
    child_u16(g, type, &id);
    return id;
}

static int on_modify(upf_t* u, const uint8_t* m, size_t n, uint8_t* out,
                     size_t cap)
{
    pfcp_session_modification_request_t req;
    int        rc = pfcp_session_modification_request_decode(m, n, &req);
    pfcp_hdr_t h;
    if (pfcp_hdr_decode(m, n, &h) < 0) return 0;

    session_t* s = session_find(u, h.seid);
    rsp_ctx_t  r;
    fail_t     fl      = { PFCP_CAUSE_ACCEPTED, 0 };
    uint64_t   cp_seid = s ? s->cp_seid : 0;
    bool       ok      = true;

    if (!s) fl.cause = PFCP_CAUSE_SESSION_NOT_FOUND, ok = false;
    else if (rc < 0)
        fl.cause = rc == PFCP_E_TOO_MANY ? PFCP_CAUSE_NO_RESOURCES
                                         : PFCP_CAUSE_MANDATORY_IE_MISSING,
        ok       = false;

    if (ok) {
        pfcp_fseid_t cp;
        if (req.cp_fseid.data && !pfcp_dec_fseid(req.cp_fseid, &cp))
            s->cp_seid = cp_seid = cp.seid;

        /* Removals, then creations, then updates; one sync at the end. */
        for (uint16_t i = 0; i < req.n_remove_pdr; i++) {
            pdr_t* p =
                pdr_find(s, remove_id16(req.remove_pdr[i], PFCP_IE_PDR_ID));
            if (p) p->removed = true;
        }
        for (uint16_t i = 0; i < req.n_remove_far; i++) {
            uint32_t id = 0;
            child_u32(req.remove_far[i], PFCP_IE_FAR_ID, &id);
            far_t* f = far_find(s, id);
            if (f) *f = s->far[--s->nfar];
        }
        for (uint16_t i = 0; i < req.n_remove_qer; i++) {
            uint32_t id = 0;
            child_u32(req.remove_qer[i], PFCP_IE_QER_ID, &id);
            qer_t* q = qer_find(s, id);
            if (q) *q = s->qer[--s->nqer];
        }
        for (uint16_t i = 0; ok && i < req.n_create_far; i++)
            ok = far_apply(s, req.create_far[i], true, &fl);
        for (uint16_t i = 0; ok && i < req.n_create_qer; i++)
            ok = qer_apply(s, req.create_qer[i], true, &fl);
        for (uint16_t i = 0; ok && i < req.n_create_pdr; i++)
            ok = pdr_apply(u, s, req.create_pdr[i], true, &fl);
        for (uint16_t i = 0; ok && i < req.n_update_far; i++)
            ok = far_apply(s, req.update_far[i], false, &fl);
        for (uint16_t i = 0; ok && i < req.n_update_qer; i++)
            ok = qer_apply(s, req.update_qer[i], false, &fl);
        for (uint16_t i = 0; ok && i < req.n_update_pdr; i++)
            ok = pdr_apply(u, s, req.update_pdr[i], false, &fl);
        /* Whatever was applied goes to the datapath, even after a failed
         * rule: the CP is told the cause and the offending IE. */
        if (sync(u, s) && ok) fl.cause = PFCP_CAUSE_RULE_FAILURE, ok = false;
        if (ok) u->st.modified++;
    }

    rsp_init(u, &r, fl.cause);
    pfcp_session_modification_response_t rsp;
    memset(&rsp, 0, sizeof rsp);
    rsp.sequence     = h.sequence;
    rsp.seid         = cp_seid;
    rsp.cause        = cause_view(&r);
    rsp.offending_ie = offending_view(&r, fl.offending);
    if (s) rsp.n_created_pdr = created_pdrs(u, &r, s, rsp.created_pdr);
    return pfcp_session_modification_response_encode(out, cap, &rsp);
}

static int on_delete(upf_t* u, const uint8_t* m, size_t n, uint8_t* out,
                     size_t cap)
{
    pfcp_hdr_t h;
    if (pfcp_hdr_decode(m, n, &h) < 0) return 0;
    session_t* s       = session_find(u, h.seid);
    uint64_t   cp_seid = s ? s->cp_seid : 0;
    rsp_ctx_t  r;
    if (s) {
        session_delete(u, s);
        u->st.deleted++;
    }
    rsp_init(u, &r, s ? PFCP_CAUSE_ACCEPTED : PFCP_CAUSE_SESSION_NOT_FOUND);
    pfcp_session_deletion_response_t rsp;
    memset(&rsp, 0, sizeof rsp);
    rsp.sequence = h.sequence;
    rsp.seid     = cp_seid;
    rsp.cause    = cause_view(&r);
    return pfcp_session_deletion_response_encode(out, cap, &rsp);
}

/* ===================================================================
 * retransmission cache (§6.4)
 * =================================================================== */

/* Keyed on the peer and the whole request: a retransmission is the same
 * bytes, while a CP that restarted and reuses sequence numbers sends
 * different ones and is processed afresh. */
static uint64_t rtx_key(const void* peer, size_t plen, const uint8_t* m,
                        size_t n)
{
    uint64_t       h = 1469598103934665603ULL;
    const uint8_t* p = peer;
    for (size_t i = 0; i < plen; i++)
        h = (h ^ p[i]) * 1099511628211ULL;
    for (size_t i = 0; i < n; i++)
        h = (h ^ m[i]) * 1099511628211ULL;
    return h ? h : 1;
}

static bool is_request(uint8_t t)
{
    switch (t) {
    case PFCP_MT_HEARTBEAT_REQUEST:
    case PFCP_MT_PFD_MANAGEMENT_REQUEST:
    case PFCP_MT_ASSOCIATION_SETUP_REQUEST:
    case PFCP_MT_ASSOCIATION_UPDATE_REQUEST:
    case PFCP_MT_ASSOCIATION_RELEASE_REQUEST:
    case PFCP_MT_SESSION_ESTABLISHMENT_REQUEST:
    case PFCP_MT_SESSION_MODIFICATION_REQUEST:
    case PFCP_MT_SESSION_DELETION_REQUEST:      return true;
    }
    return false;
}

static int dispatch(upf_t* u, uint8_t type, const uint8_t* m, size_t n,
                    uint8_t* out, size_t cap)
{
    switch (type) {
    case PFCP_MT_HEARTBEAT_REQUEST:      return on_heartbeat(u, m, n, out, cap);
    case PFCP_MT_PFD_MANAGEMENT_REQUEST: return on_pfd(u, m, n, out, cap);
    case PFCP_MT_ASSOCIATION_SETUP_REQUEST:
        return on_assoc_setup(u, m, n, out, cap);
    case PFCP_MT_ASSOCIATION_SETUP_RESPONSE: return on_assoc_setup_rsp(u, m, n);
    case PFCP_MT_ASSOCIATION_UPDATE_REQUEST:
        return on_assoc_update(u, m, n, out, cap);
    case PFCP_MT_ASSOCIATION_RELEASE_REQUEST:
        return on_assoc_release(u, m, n, out, cap);
    case PFCP_MT_SESSION_ESTABLISHMENT_REQUEST:
        return on_establish(u, m, n, out, cap);
    case PFCP_MT_SESSION_MODIFICATION_REQUEST:
        return on_modify(u, m, n, out, cap);
    case PFCP_MT_SESSION_DELETION_REQUEST: return on_delete(u, m, n, out, cap);
    }
    return 0; /* other responses (we never send those requests), unknown */
}

int upf_handle(upf_t* u, const void* peer, size_t peer_len, const uint8_t* req,
               size_t len, uint8_t* rsp, size_t cap)
{
    if (!u || !req || !rsp) return PFCP_E_INVAL;
    size_t off = 0, olen = 0, last = 0;
    bool   any = false;

    while (off < len) {
        pfcp_hdr_t h;
        int        rc = pfcp_hdr_decode(req + off, len - off, &h);
        if (rc < 0) return any ? (int)olen : rc;
        size_t mlen = (size_t)h.length + 4;
        any         = true;

        int n = 0;
        if (!is_request(h.message_type)) {
            dispatch(u, h.message_type, req + off, mlen, rsp, 0);
        } else {
            uint64_t key = rtx_key(peer, peer_len, req + off, mlen);
            rtx_t*   c   = &u->rtx[key % RTX_SLOTS];
            if (c->key == key && c->rsp && c->len <= cap - olen) {
                memcpy(rsp + olen, c->rsp, c->len);
                n = c->len;
                u->st.retransmits++;
            } else {
                n = dispatch(u, h.message_type, req + off, mlen, rsp + olen,
                             cap - olen);
                if (n > 0) {
                    uint8_t* copy = realloc(c->rsp, (size_t)n);
                    if (copy) {
                        memcpy(copy, rsp + olen, (size_t)n);
                        c->rsp = copy;
                        c->len = (uint16_t)n;
                        c->key = key;
                    }
                }
            }
        }
        if (n > 0) {
            rsp[olen] &= (uint8_t)~0x04; /* a cached copy may carry FO */
            if (olen) rsp[last] |= 0x04; /* Follow On: bundle (§6.5) */
            last = olen;
            olen += (size_t)n;
        }
        off += mlen;
        if (!h.fo) break;
    }
    return (int)olen;
}

/* ===================================================================
 * lifecycle
 * =================================================================== */

upf_t* upf_new(const upf_cfg_t* cfg, const upf_dp_t* dp)
{
    if (!cfg || !dp || !dp->rx_set || !dp->rx_del || !dp->tx_set ||
        !dp->tx_del || !dp->tft_set || !dp->tft_del)
        return NULL;
    upf_t* u = calloc(1, sizeof *u);
    if (!u) return NULL;
    u->cfg = *cfg;
    u->dp  = *dp;
    if (!u->cfg.max_sessions) u->cfg.max_sessions = UPF_DEFAULT_SESSIONS;
    if (u->cfg.max_sessions > (1u << 24)) u->cfg.max_sessions = 1u << 24;
    u->slots = calloc(u->cfg.max_sessions, sizeof *u->slots);
    u->freeq = malloc(u->cfg.max_sessions * sizeof *u->freeq);
    if (!u->slots || !u->freeq) {
        upf_free(u);
        return NULL;
    }
    for (uint32_t i = 0; i < u->cfg.max_sessions; i++)
        u->freeq[i] = i;
    u->fq_count = u->cfg.max_sessions;
    return u;
}

void upf_free(upf_t* u)
{
    if (!u) return;
    if (u->slots)
        for (uint32_t i = 0; i < u->cfg.max_sessions; i++)
            if (u->slots[i]) session_delete(u, u->slots[i]);
    for (int i = 0; i < RTX_SLOTS; i++)
        free(u->rtx[i].rsp);
    free(u->slots);
    free(u->freeq);
    free(u);
}

void upf_stats(const upf_t* u, upf_stats_t* out)
{
    if (u && out) *out = u->st;
}

/* ===================================================================
 * the gtp/u datapath behind the vtable
 * =================================================================== */

static int e_rx_set(void* c, const gtpu_rx_t* r)
{
    return gtpu_rx_set(c, r);
}
static int e_rx_del(void* c, uint32_t t)
{
    return gtpu_rx_del(c, t);
}
static int e_tx_set(void* c, const gtpu_tunnel_t* t)
{
    return gtpu_tx_set(c, t);
}
static int e_tx_del(void* c, const gtpu_tunnel_t* t)
{
    return gtpu_tx_del(c, t);
}
static int e_tft_set(void* c, const gtpu_tft_t* f)
{
    return gtpu_tft_tx_set(c, f);
}
static int e_tft_del(void* c, const gtpu_tft_t* f)
{
    return gtpu_tft_tx_del(c, f);
}

upf_dp_t upf_dp_ebpf(gtpu_ebpf_t* g)
{
    upf_dp_t d = { g,        e_rx_set,  e_rx_del, e_tx_set,
                   e_tx_del, e_tft_set, e_tft_del };
    return d;
}
