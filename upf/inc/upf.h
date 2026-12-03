#ifndef UPF_H
#define UPF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "gtpu_ebpf.h"

#ifndef API_EXPORT
#define API_EXPORT
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* A lightweight UPF / PGW-U / SGW-U: the user plane side of PFCP
 * (TS 29.244 on N4, Sxb, Sxa) over the gtp/u eBPF datapath.
 *
 * Everything per packet happens in the kernel — the TC programs decap
 * uplink and route it on in-kernel (gtpu_rx_t.fib), and encapsulate
 * downlink as it arrives on N6 (gtpu_ebpf_attach_anchor). This module is
 * only the control side: it answers PFCP, keeps the sessions' PDRs, FARs
 * and QERs, and turns each PDR + its FAR into datapath entries:
 *
 *   PDR with a local F-TEID (uplink)   -> gtpu_rx_set: decap TEID, then
 *       FAR FORW, no outer header         FIB-route the inner packet
 *   PDR with a UE IP (downlink)        -> gtpu_tx_set: encap on the UE
 *       FAR FORW + Outer Header           address (LPM), or gtpu_tft_tx_set
 *       Creation GTP-U                    when the PDR carries SDF filters
 *   ... FAR DROP or BUFF               -> the same key, as a drop entry
 *
 * Changes are diffed against what is installed, so a Session Modification
 * only touches the entries whose rules changed and never opens a gap.
 *
 * upf_handle() is a pure request -> response function over the session
 * state: no sockets, no clock. The daemon (app/upfd.c) owns the UDP
 * socket and the loop; tests drive it directly with a recording datapath.
 *
 * Not implemented (answered, but with no effect on forwarding): usage
 * reporting (URRs are accepted and ignored, so no Usage Reports), QER
 * rate enforcement (only the QER's QFI is used), buffering (BUFF drops),
 * UE IP allocation by the UP function (CHV4/CHV6 are refused), outer
 * header creation on uplink (N9/S5 relay), Ethernet PDU sessions. */

/* The datapath behind the sessions — the split-direction calls of
 * gtpu_ebpf.h, behind a vtable so tests can record instead. */
typedef struct {
    void* ctx;
    int (*rx_set)(void* ctx, const gtpu_rx_t*);
    int (*rx_del)(void* ctx, uint32_t local_teid);
    int (*tx_set)(void* ctx, const gtpu_tunnel_t*);
    int (*tx_del)(void* ctx, const gtpu_tunnel_t*);
    int (*tft_set)(void* ctx, const gtpu_tft_t*);
    int (*tft_del)(void* ctx, const gtpu_tft_t*);
} upf_dp_t;

/* The vtable over a loaded gtp/u datapath. */
API_EXPORT upf_dp_t upf_dp_ebpf(gtpu_ebpf_t*);

typedef struct {
    uint8_t  node_addr[4]; /* our Node ID (IPv4) */
    uint8_t  n3_addr[4];   /* address put in F-TEIDs we allocate */
    uint32_t recovery_ts;  /* Recovery Time Stamp, NTP seconds */
    uint32_t max_sessions; /* 0 = UPF_DEFAULT_SESSIONS */
} upf_cfg_t;

enum {
    UPF_DEFAULT_SESSIONS = 65536,
    UPF_MAX_PDR          = 32, /* per session */
    UPF_MAX_FAR          = 32,
    UPF_MAX_QER          = 16,
    UPF_PDR_ENTRIES      = 4 /* datapath entries one PDR may expand to:
                              * SDF filters x address families */
};

typedef struct upf upf_t;

API_EXPORT upf_t* upf_new(const upf_cfg_t*, const upf_dp_t*);

/* Removes every installed datapath entry, then frees. */
API_EXPORT void upf_free(upf_t*);

/* Handle one PFCP datagram from `peer` (any bytes naming the sender, e.g.
 * its sockaddr: keys the retransmission cache, with the request bytes). Writes
 * the response — or, for a bundled datagram, the bundle of responses — into rsp
 * and returns its length; 0 when there is nothing to send (a response, an
 * unknown type — an Association Setup Response to upf_assoc_request is still
 * applied); a negative pfcp_err_t when the datagram is not PFCP. A request
 * repeated with the same sequence number is answered from the cache
 * without being applied again (TS 29.244 §6.4). */
API_EXPORT int upf_handle(upf_t*, const void* peer, size_t peer_len,
                          const uint8_t* req, size_t len, uint8_t* rsp,
                          size_t cap);

/* An Association Setup Request from us (UPF-initiated association, TS 29.244
 * §6.2.6.2): our Node ID, Recovery Time Stamp and UP Function Features.
 * Send it to the CP; its Association Setup Response, handed to upf_handle
 * like any datagram, sets the association up. Sending it again is harmless:
 * the CP's sessions are kept unless its Recovery Time Stamp changed.
 * Returns the length, or a negative pfcp_err_t. */
API_EXPORT int upf_assoc_request(upf_t*, uint32_t seq, uint8_t* out,
                                 size_t cap);

typedef struct {
    uint32_t sessions;
    uint32_t associations;
    uint64_t established, modified, deleted;
    uint64_t rejected;    /* responses with a cause other than accepted */
    uint64_t retransmits; /* answered from the cache */
    uint64_t dp_errors;   /* datapath calls that failed */
} upf_stats_t;

API_EXPORT void upf_stats(const upf_t*, upf_stats_t*);

#ifdef __cplusplus
}
#endif

#endif /* UPF_H */
