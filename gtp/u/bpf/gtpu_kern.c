// SPDX-License-Identifier: (BSD-2-Clause OR GPL-2.0)
/* GTP-U TC datapath — decap ingress and encap egress.
 * Both programs are BPF_PROG_TYPE_SCHED_CLS, attached to the
 * clsact qdisc by the userspace loader (src/gtpu_ebpf.c).
 *
 * Decap: outer Eth+IP+UDP:2152+GTP-U is parsed, the TEID looked up in
 * teid_rx_map, the outer headers stripped in-place with
 * bpf_skb_adjust_room, and the inner packet redirected. Unknown TEIDs,
 * End Markers and malformed inners are reported through the gtpu_events
 * ring buffer; anything that is not a G-PDU falls through with
 * TC_ACT_OK to the userspace socket (Echo, Error Indication, OAM).
 *
 * Encap: the inner packet is classified first against the dedicated-
 * bearer TFT filters (teid_tft_map, exact match with wildcard tiers),
 * then against the default-bearer LPM tries (teid_tx4/6_map). On a hit
 * the outer headers are built in-place and the frame redirected to the
 * uplink. Packets matching no tunnel pass through unmodified.
 *
 * Every packet-mutating path is copy-free: adjust_room + store_bytes.
 */

#include <linux/types.h>
#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "gtpu_abi.h"

#ifndef AF_INET
#define AF_INET  2
#define AF_INET6 10
#endif

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* ---- Maps (§13.5) — pinned under /sys/fs/bpf/gtpu by the loader ---- */

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32); /* local TEID, host order */
    __type(value, struct gtpu_rx_tun);
    __uint(max_entries, GTPU_MAX_BEARERS);
} teid_rx_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __type(key, struct gtpu_lpm4_key);
    __type(value, struct gtpu_tx_tun);
    __uint(max_entries, GTPU_MAX_BEARERS);
    __uint(map_flags, BPF_F_NO_PREALLOC); /* mandatory for LPM tries */
} teid_tx4_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __type(key, struct gtpu_lpm6_key);
    __type(value, struct gtpu_tx_tun);
    __uint(max_entries, GTPU_MAX_BEARERS);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} teid_tx6_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct gtpu_tft_key);
    __type(value, struct gtpu_tx_tun);
    __uint(max_entries, GTPU_MAX_TFT);
} teid_tft_map SEC(".maps");

/* Which bearer the head of a fragmented datagram went out on.
 *
 * Only the first fragment carries the L4 header, so the ones after it have
 * no ports to classify on and a TFT keyed on a port cannot match them —
 * they would fall through unencapsulated while their head rides the tunnel,
 * and the far end never reassembles. TS 23.060 §15.3 says what to do
 * instead: every fragment follows the bearer the first one selected. This
 * is that memory, keyed by the datagram's identity (RFC 791: source,
 * destination, protocol and identification are what make a fragment belong
 * to a datagram).
 *
 * Datapath-private — the loader neither reads nor sizes it. LRU because
 * nothing here learns that a datagram was reassembled: an entry outlives
 * one sendmsg by microseconds and is then evicted rather than deleted. */
struct gtpu_frag_key {
    __u8   family;    /* AF_INET / AF_INET6 */
    __u8   proto;     /* inner IPPROTO_*, past an IPv6 Fragment header */
    __be32 id;        /* IPv4 (16-bit) or IPv6 (32-bit) identification */
    __u8   saddr[16]; /* inner src */
    __u8   daddr[16]; /* inner dst */
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct gtpu_frag_key);
    __type(value, struct gtpu_tx_tun);
    __uint(max_entries, GTPU_MAX_FRAG);
} tx_frag_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32); /* teid & GTPU_STATS_MASK */
    __type(value, struct gtpu_stats);
    __uint(max_entries, GTPU_STATS_ENTRIES);
} gtpu_stats_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, GTPU_RINGBUF_SIZE);
} gtpu_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct gtpu_config);
    __uint(max_entries, 1);
} gtpu_config_map SEC(".maps");

/* ---- Shared helpers ---- */

static __always_inline struct gtpu_config* config_get(void)
{
    __u32 key = 0;
    return bpf_map_lookup_elem(&gtpu_config_map, &key);
}

/* Per-CPU slot: plain increments, no atomics needed (§13.3). */
static __always_inline struct gtpu_stats* stats_slot(__u32 teid)
{
    __u32 key = teid & GTPU_STATS_MASK;
    return bpf_map_lookup_elem(&gtpu_stats_map, &key);
}

static __always_inline void emit_event(__u32 kind, __u32 teid, __u8 family,
                                       const __u8* addr, __be16 port,
                                       struct gtpu_stats* st)
{
    struct gtpu_event* ev = bpf_ringbuf_reserve(&gtpu_events, sizeof *ev, 0);
    if (!ev) {
        if (st) st->err_ringbuf_full++;
        return;
    }
    ev->kind       = kind;
    ev->teid       = teid;
    ev->src_family = family;
    ev->pad        = 0;
    ev->src_port   = port;
    if (addr) __builtin_memcpy(ev->src_addr, addr, 16);
    else __builtin_memset(ev->src_addr, 0, 16);
    bpf_ringbuf_submit(ev, 0);
}

static __always_inline int addr16_is_zero(const __u8* a)
{
    __u64 lo, hi;
    __builtin_memcpy(&lo, a, 8);
    __builtin_memcpy(&hi, a + 8, 8);
    return (lo | hi) == 0;
}

static __always_inline int mac_is_zero(const __u8* m)
{
    return (m[0] | m[1] | m[2] | m[3] | m[4] | m[5]) == 0;
}

/* One's-complement sum of a small, in-stack buffer. Endian-neutral:
 * summing wire-order 16-bit pairs as host loads yields the checksum in
 * the same (wire) byte order. */
static __always_inline __u16 csum16(const void* buf, __u32 words, __u32 seed)
{
    const __u16* w = buf;
    __u32        s = seed;
    for (__u32 i = 0; i < words; i++)
        s += w[i];
    s = (s & 0xffff) + (s >> 16);
    s = (s & 0xffff) + (s >> 16);
    return (__u16)s;
}

/* =====================================================================
 * Ingress: GTP-U decapsulation (§13.3)
 * ===================================================================== */

/* GTPU_RXF_FIB: route a decapsulated packet (Ethernet header kept, its
 * ethertype already the inner family's) to its next hop in-kernel. The
 * lookup is the input-path one a router does — from the ingress interface,
 * so it honours policy routing and needs forwarding enabled there. Anything
 * it cannot finish goes to the stack (TC_ACT_OK), see GTPU_RXF_FIB. */
static __always_inline int rx_forward(struct __sk_buff* skb, __u8 family)
{
    struct bpf_fib_lookup fib;
    __builtin_memset(&fib, 0, sizeof fib);
    fib.family  = family;
    fib.ifindex = skb->ingress_ifindex;

    __u8 hops;
    if (family == AF_INET) {
        struct iphdr ip;
        if (bpf_skb_load_bytes(skb, ETH_HLEN, &ip, sizeof ip)) return TC_ACT_OK;
        hops            = ip.ttl;
        fib.tos         = ip.tos;
        fib.l4_protocol = ip.protocol;
        fib.tot_len     = bpf_ntohs(ip.tot_len);
        fib.ipv4_src    = ip.saddr;
        fib.ipv4_dst    = ip.daddr;
    } else {
        struct ipv6hdr ip6;
        if (bpf_skb_load_bytes(skb, ETH_HLEN, &ip6, sizeof ip6))
            return TC_ACT_OK;
        hops            = ip6.hop_limit;
        fib.flowinfo    = *(__be32*)&ip6 & bpf_htonl(0x0FFFFFFF);
        fib.l4_protocol = ip6.nexthdr;
        fib.tot_len     = (__u16)(sizeof ip6 + bpf_ntohs(ip6.payload_len));
        __builtin_memcpy(fib.ipv6_src, &ip6.saddr, 16);
        __builtin_memcpy(fib.ipv6_dst, &ip6.daddr, 16);
    }
    if (hops <= 1) return TC_ACT_OK; /* the stack sends Time Exceeded */

    if (bpf_fib_lookup(skb, &fib, sizeof fib, 0) != BPF_FIB_LKUP_RET_SUCCESS)
        return TC_ACT_OK;

    /* This is a router hop: one off the TTL / hop limit. IPv4 patches its
     * header checksum over the 16-bit word holding TTL and protocol. */
    __u8 left = hops - 1;
    if (family == AF_INET) {
        __be16 old = bpf_htons((__u16)((__u16)hops << 8 | fib.l4_protocol));
        __be16 neu = bpf_htons((__u16)((__u16)left << 8 | fib.l4_protocol));
        if (bpf_l3_csum_replace(skb, ETH_HLEN + offsetof(struct iphdr, check),
                                old, neu, sizeof neu))
            return TC_ACT_SHOT;
        if (bpf_skb_store_bytes(skb, ETH_HLEN + offsetof(struct iphdr, ttl),
                                &left, 1, 0))
            return TC_ACT_SHOT;
    } else if (bpf_skb_store_bytes(
                   skb, ETH_HLEN + offsetof(struct ipv6hdr, hop_limit), &left,
                   1, 0)) {
        return TC_ACT_SHOT;
    }

    __u8 macs[12];
    __builtin_memcpy(macs, fib.dmac, 6);
    __builtin_memcpy(macs + 6, fib.smac, 6);
    if (bpf_skb_store_bytes(skb, 0, macs, sizeof macs, 0)) return TC_ACT_SHOT;
    return bpf_redirect(fib.ifindex, 0);
}

/* The decap proper. `pass` is what a packet this program does not consume
 * returns — anything not a G-PDU for a known bearer: TC_ACT_OK hands it to
 * the stack (gtpu_decap), TC_ACT_UNSPEC hands it to the next filter on the
 * hook (gtpu_decap_chain, ahead of an ingress encap at an anchor whose N3
 * and N6 share one interface). A decapsulated packet always ends here. */
static __always_inline int decap(struct __sk_buff* skb, const int pass)
{
    void* data     = (void*)(long)skb->data;
    void* data_end = (void*)(long)skb->data_end;

    /* Outer Ethernet: non-IP frames belong to the kernel. */
    struct ethhdr* eth = data;
    if ((void*)(eth + 1) > data_end) return pass;

    __u32 udp_off;
    __u8  src_family;
    __u8  src_addr[16] = { 0 };

    if (eth->h_proto == bpf_htons(ETH_P_IP)) {
        struct iphdr* ip = (void*)(eth + 1);
        if ((void*)(ip + 1) > data_end) return pass;
        /* IP options on the GTP-U transport are pathological — leave
         * them to the kernel/userspace path rather than fight the
         * verifier over a variable-length checksum loop. */
        if (ip->version != 4 || ip->ihl != 5) return pass;
        if (ip->protocol != IPPROTO_UDP) return pass;
        /* Fragments: no UDP header in this frame; kernel reassembly
         * delivers them to the userspace socket instead. */
        if (ip->frag_off & bpf_htons(0x3fff)) return pass;
        /* Header checksum must sum to 0xffff (checksum field included). */
        if (csum16(ip, 10, 0) != 0xffff) return TC_ACT_SHOT;
        src_family = AF_INET;
        __builtin_memcpy(src_addr, &ip->saddr, 4);
        udp_off = ETH_HLEN + sizeof *ip;
    } else if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr* ip6 = (void*)(eth + 1);
        if ((void*)(ip6 + 1) > data_end) return pass;
        /* No extension header walk on the outer: transport-grade GTP-U
         * carries UDP directly; anything else goes to the stack. */
        if (ip6->nexthdr != IPPROTO_UDP) return pass;
        src_family = AF_INET6;
        __builtin_memcpy(src_addr, &ip6->saddr, 16);
        udp_off = ETH_HLEN + sizeof *ip6;
    } else {
        return pass;
    }

    /* Read the fixed 8-byte outer UDP header at its family-dependent
     * offset with load_bytes. Direct access (data + udp_off) adds a
     * *variable* scalar to the packet pointer — udp_off is 34 for IPv4,
     * 54 for IPv6 — which the verifier rejects unless the program is
     * loaded privileged (CAP_PERFMON: "prohibited for !root"). This
     * datapath is meant to load with only CAP_BPF + CAP_NET_ADMIN, so it
     * reads variable-offset headers by offset, never by pointer math. */
    struct udphdr udp;
    if (bpf_skb_load_bytes(skb, udp_off, &udp, sizeof udp)) return pass;
    if (udp.dest != bpf_htons(GTPU_PORT)) return pass;
    const __be16 src_port = udp.source;

    /* From here on this is GTP-U traffic addressed to us: refuse to
     * forward against a stale/absent map layout (§13.5 ABI check). */
    struct gtpu_config* cfg = config_get();
    if (!cfg || cfg->abi_version != GTPU_ABI_VERSION) {
        struct gtpu_stats* st = stats_slot(0);
        if (st) st->err_abi++;
        emit_event(GTPU_EV_ABI_MISMATCH, 0, src_family, src_addr, src_port, st);
        return TC_ACT_SHOT;
    }

    /* Mandatory GTP-U header, likewise read by offset (not data + off). */
    __u32           gtpu_off = udp_off + sizeof udp;
    struct gtpu_hdr g;
    if (bpf_skb_load_bytes(skb, gtpu_off, &g, sizeof g)) return pass;
    if ((g.flags & 0xf0) != GTPU_F_VERSION_PT) /* version 1, PT=GTP only */
        return pass;

    __u32              teid = bpf_ntohl(g.teid);
    struct gtpu_stats* st   = stats_slot(teid);

    if (g.msg_type == GTPU_MT_END_MARKER) {
        /* Handover state machine runs in userspace (§13.3). */
        emit_event(GTPU_EV_END_MARKER, teid, src_family, src_addr, src_port,
                   st);
        return pass;
    }
    if (g.msg_type != GTPU_MT_GPDU)
        return pass; /* Echo/Error Indication → userspace socket */

    /* Optional area + extension header chain (variable offsets: use
     * load_bytes, direct access would fight the verifier). */
    __u32 payload_off = gtpu_off + GTPU_HDR_MIN;
    if (g.flags & (GTPU_F_EXT | GTPU_F_SEQ | GTPU_F_NPDU)) {
        payload_off += GTPU_HDR_OPT;
        if (g.flags & GTPU_F_EXT) {
            __u8 next = 0;
            if (bpf_skb_load_bytes(skb, gtpu_off + 11, &next, 1)) return pass;
            /* Unrolled deliberately, not for speed. Left as a loop, the
             * verifier widens `hop` to an unbounded scalar on the last
             * iteration and keeps the back edge, so it explores the
             * speculative side of the bound check. On that path the
             * load_bytes below writes a stack slot LLVM overlays with the
             * __u32 map key of config_get()/stats_slot(), which an
             * unprivileged verifier must sanitise for Spectre v4 — and it
             * then wants a speculation barrier *after* a call instruction,
             * which it cannot place, so it aborts the whole load with
             * "verifier bug: speculation barrier after jump instruction"
             * and EFAULT. Unrolling removes the bound check, and with it
             * the speculative path. GTPU_EXT_MAX_HOPS is 5; the body is a
             * handful of instructions. */
#pragma unroll
            for (int hop = 0; hop < GTPU_EXT_MAX_HOPS && next; hop++) {
                __u8 extlen = 0;
                if (bpf_skb_load_bytes(skb, payload_off, &extlen, 1))
                    return pass;
                if (!extlen) return pass; /* malformed chain → stack */
                payload_off += (__u32)extlen * 4;
                if (bpf_skb_load_bytes(skb, payload_off - 1, &next, 1))
                    return pass;
            }
            if (next) return pass; /* pathological chain (§13.3) */
        }
    }

    struct gtpu_rx_tun* tun = bpf_map_lookup_elem(&teid_rx_map, &teid);
    if (!tun) {
        if (st) st->err_unknown_teid++;
        /* Userspace answers with Error Indication (TS 29.281 §7.3.1). */
        emit_event(GTPU_EV_UNKNOWN_TEID, teid, src_family, src_addr, src_port,
                   st);
        return pass;
    }

    /* Validate the inner packet before touching the skb. */
    if (payload_off >= skb->len) goto malformed;
    __u32 inner_len = skb->len - payload_off;

    __u8 inner_b0 = 0;
    if (bpf_skb_load_bytes(skb, payload_off, &inner_b0, 1)) goto malformed;
    __u8 inner_ver = inner_b0 >> 4;

    /* AF_UNSPEC: a dual-stack (IPv4v6) bearer, which carries either. */
    __u8 inner_family = tun->inner_family;
    if (!inner_family) inner_family = inner_ver == 6 ? AF_INET6 : AF_INET;

    __be16 inner_proto;
    if (inner_family == AF_INET) {
        if (inner_ver != 4 || inner_len < sizeof(struct iphdr)) goto malformed;
        inner_proto = bpf_htons(ETH_P_IP);
        if (!addr16_is_zero(tun->inner_addr)) {
            __u8 dst[4];
            if (bpf_skb_load_bytes(skb, payload_off + 16, dst, 4))
                goto malformed;
            if (__builtin_memcmp(dst, tun->inner_addr, 4))
                goto malformed; /* inner dst is not the expected UE */
        }
    } else {
        if (inner_ver != 6 || inner_len < sizeof(struct ipv6hdr))
            goto malformed;
        inner_proto = bpf_htons(ETH_P_IPV6);
        if (!addr16_is_zero(tun->inner_addr)) {
            __u8 dst[16];
            if (bpf_skb_load_bytes(skb, payload_off + 24, dst, 16))
                goto malformed;
            if (__builtin_memcmp(dst, tun->inner_addr, 16)) goto malformed;
        }
    }

    /* Strip IP+UDP+GTP-U in-place, keeping the Ethernet header (§0.2:
     * bpf_skb_adjust_room, no clones). skb->protocol was set from the outer
     * header before TC ran, and the stack dispatches on it, not on the
     * ethertype rewritten below: an IPv6 PDN inside an IPv4 tunnel (or the
     * reverse) has to say so here or it is handed to ip_rcv and dropped. */
    __u64 decap = 0;
    if (inner_family != src_family)
        decap = inner_family == AF_INET6 ? BPF_F_ADJ_ROOM_DECAP_L3_IPV6
                                         : BPF_F_ADJ_ROOM_DECAP_L3_IPV4;
    if (bpf_skb_adjust_room(skb, -(__s32)(payload_off - ETH_HLEN),
                            BPF_ADJ_ROOM_MAC, decap))
        goto malformed;

    /* The exposed inner packet rides the old Ethernet header: fix the
     * ethertype to match the inner family. */
    if (bpf_skb_store_bytes(skb, offsetof(struct ethhdr, h_proto), &inner_proto,
                            sizeof inner_proto, 0))
        return TC_ACT_SHOT;

    if (st) {
        st->rx_pkts++;
        st->rx_bytes += inner_len;
    }

    if (tun->flags & GTPU_RXF_FIB) return rx_forward(skb, inner_family);
    if (tun->ifindex) return bpf_redirect(tun->ifindex, 0);
    return TC_ACT_OK; /* ifindex 0: deliver to the local stack */

malformed:
    if (st) st->err_malformed++;
    emit_event(GTPU_EV_MALFORMED, teid, src_family, src_addr, src_port, st);
    return TC_ACT_SHOT;
}

SEC("tc")
int gtpu_decap(struct __sk_buff* skb)
{
    return decap(skb, TC_ACT_OK);
}

SEC("tc")
int gtpu_decap_chain(struct __sk_buff* skb)
{
    return decap(skb, TC_ACT_UNSPEC);
}

/* =====================================================================
 * Egress: GTP-U encapsulation (§13.4)
 * ===================================================================== */

/* Probe the four port tiers of a TFT key whose family/proto/addresses are
 * already filled: {ue_port, remote_port}, {ue_port, 0}, {0, remote_port},
 * {0, 0} (see gtpu_abi.h). Mutates k->ue_port/remote_port; returns the
 * matched tunnel or NULL. */
static __always_inline struct gtpu_tx_tun*
tft_probe_ports(struct gtpu_tft_key* k, __be16 ue_port, __be16 remote_port)
{
    struct gtpu_tx_tun* tun;

    k->ue_port     = ue_port;
    k->remote_port = remote_port;
    tun            = bpf_map_lookup_elem(&teid_tft_map, k);
    if (tun) return tun;

    if (remote_port) {
        k->remote_port = 0;
        tun            = bpf_map_lookup_elem(&teid_tft_map, k);
        if (tun) return tun;
    }
    if (ue_port) {
        k->ue_port     = 0;
        k->remote_port = remote_port;
        tun            = bpf_map_lookup_elem(&teid_tft_map, k);
        if (tun) return tun;
    }
    if (ue_port || remote_port) {
        k->ue_port     = 0;
        k->remote_port = 0;
        tun            = bpf_map_lookup_elem(&teid_tft_map, k);
        if (tun) return tun;
    }
    return NULL;
}

/* Bearer classification: dedicated-bearer TFT filters first (exact
 * match with wildcard tiers, see gtpu_abi.h), then the default-bearer
 * LPM trie for the inner family. Returns NULL when the packet belongs
 * to no tunnel. */
static __always_inline struct gtpu_tx_tun*
tx_classify(__u8 family, const __u8* ue_addr, const __u8* ue_saddr, __u8 proto,
            __be16 ue_port, __be16 remote_port)
{
    struct gtpu_tft_key k;
    __builtin_memset(&k, 0, sizeof k);
    k.family = family;
    k.proto  = proto;
    __builtin_memcpy(k.ue_addr, ue_addr, 16);

    struct gtpu_tx_tun* tun;

    /* Source-specific filters first (a per-UE filter keyed on the UE's own
     * inner source keeps several UEs to one destination distinct), then
     * source-wildcard filters (ue_saddr all-zero = any source). */
    __builtin_memcpy(k.ue_saddr, ue_saddr, 16);
    tun = tft_probe_ports(&k, ue_port, remote_port);
    if (tun) return tun;

    __builtin_memset(k.ue_saddr, 0, sizeof k.ue_saddr);
    tun = tft_probe_ports(&k, ue_port, remote_port);
    if (tun) return tun;

    if (family == AF_INET) {
        struct gtpu_lpm4_key lk;
        lk.prefixlen = 32;
        __builtin_memcpy(lk.addr, ue_addr, 4);
        return bpf_map_lookup_elem(&teid_tx4_map, &lk);
    }
    struct gtpu_lpm6_key lk;
    lk.prefixlen = 128;
    __builtin_memcpy(lk.addr, ue_addr, 16);
    return bpf_map_lookup_elem(&teid_tx6_map, &lk);
}

/* IPv6 outer needs a real UDP checksum; payloads too large for the
 * bounded checksum loop fall back to the userspace path. The chunk is
 * kept at 64 (not 128, not 256) so csum_pkt_range's frame plus
 * gtpu_encap's stay within BPF's 512-byte combined call-stack limit;
 * CSUM_CHUNKS is doubled alongside it so CSUM_MAX_LEN stays at 2048 --
 * that is a behavioural threshold, tested by both fallbacks below.
 * At 128 the verifier rejects the load outright: "combined stack size
 * of 2 calls is 528. Too large". gtpu_encap's own frame is ~400, so the
 * helper has to stay at or under 112. */
#define CSUM_CHUNK   64
#define CSUM_CHUNKS  32
#define CSUM_MAX_LEN (CSUM_CHUNK * CSUM_CHUNKS)

/* One's-complement sum over a packet byte range. A real BPF subprogram
 * (not inlined) so the chunk buffer lives in its own stack frame rather
 * than adding to the caller's; the two frames together must still fit
 * BPF's 512-byte combined-stack limit (hence CSUM_CHUNK = 64).
 * Returns the running 32-bit sum, or negative on a short packet. */
static __noinline __s64 csum_pkt_range(struct __sk_buff* skb, __u32 off,
                                       __u32 remain, __u64 seed)
{
    __s64 sum = (__s64)seed;
    __u8  chunk[CSUM_CHUNK];

    for (int i = 0; i < CSUM_CHUNKS && remain; i++) {
        __u32 n = remain > CSUM_CHUNK ? CSUM_CHUNK : remain;
        if (n < CSUM_CHUNK) __builtin_memset(chunk, 0, CSUM_CHUNK);
        if (bpf_skb_load_bytes(skb, off, chunk, n)) return -1;
        /* Zero padding is checksum-neutral: always sum the full chunk
         * so the size stays constant for the verifier. */
        sum = bpf_csum_diff(0, 0, (__be32*)chunk, CSUM_CHUNK, (__u32)sum);
        if (sum < 0) return -1;
        off += n;
        remain -= n;
    }
    return sum;
}

SEC("tc")
int gtpu_encap(struct __sk_buff* skb)
{
    void* data     = (void*)(long)skb->data;
    void* data_end = (void*)(long)skb->data_end;

    struct ethhdr* eth = data;
    if ((void*)(eth + 1) > data_end) return TC_ACT_OK;

    /* ---- Parse the inner packet for classification ---- */

    __u8  family;
    __u8  proto;
    __u8  ue_addr[16]     = { 0 }; /* inner destination */
    __u8  inner_saddr[16] = { 0 }; /* inner source, for the L4 pseudo-header */
    __u32 l4_off          = 0;     /* 0 = no L4 header in this frame */
    __u32 inner_l4_len    = 0;     /* L4 header + payload; 0 = do not checksum */

    /* Fragment state, for the classification below. */
    __be32 frag_id   = 0; /* IP id: what its fragments have in common */
    __u8   frag_head = 0; /* the fragment at offset 0, the one with ports */
    __u8   frag_tail = 0; /* every fragment after it, which has none */

    if (eth->h_proto == bpf_htons(ETH_P_IP)) {
        struct iphdr* ip = (void*)(eth + 1);
        if ((void*)(ip + 1) > data_end) return TC_ACT_OK;
        if (ip->version != 4 || ip->ihl < 5) return TC_ACT_OK;
        family = AF_INET;
        proto  = ip->protocol;
        __builtin_memcpy(ue_addr, &ip->daddr, 4);
        __builtin_memcpy(inner_saddr, &ip->saddr, 4);
        __u32 ihl_bytes = (__u32)ip->ihl * 4;
        /* MF set or a non-zero offset: one piece of a larger datagram. */
        if (ip->frag_off & bpf_htons(0x3fff)) {
            frag_id   = ip->id;
            frag_tail = !!(ip->frag_off & bpf_htons(0x1fff));
            frag_head = !frag_tail;
        }
        /* Ports exist only in first fragments. */
        if (!(ip->frag_off & bpf_htons(0x1fff)))
            l4_off = ETH_HLEN + ihl_bytes;
        /* A complete L4 checksum only exists in a whole datagram (offset 0,
         * MF clear); leave fragments to the offloaded/partial checksum. */
        if (!(ip->frag_off & bpf_htons(0x3fff))) {
            __u32 tot = bpf_ntohs(ip->tot_len);
            if (tot > ihl_bytes) inner_l4_len = tot - ihl_bytes;
        }
    } else if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr* ip6 = (void*)(eth + 1);
        if ((void*)(ip6 + 1) > data_end) return TC_ACT_OK;
        family = AF_INET6;
        proto  = ip6->nexthdr;
        __builtin_memcpy(ue_addr, &ip6->daddr, 16);
        __builtin_memcpy(inner_saddr, &ip6->saddr, 16);
        if (proto == IPPROTO_FRAGMENT) {
            /* The one extension header this host's own traffic carries: the
             * kernel splits a datagram over the MTU route at the source
             * (RFC 8200 §4.5), and SIP's large responses are exactly those.
             * Any other extension header leaves the ports wildcard. */
            struct {
                __u8   nexthdr, reserved;
                __be16 frag_off; /* offset << 3 | M */
                __be32 id;
            } fh;
            if (bpf_skb_load_bytes(skb, ETH_HLEN + sizeof *ip6, &fh, sizeof fh))
                return TC_ACT_OK;
            proto     = fh.nexthdr;
            frag_id   = fh.id;
            frag_tail = !!(fh.frag_off & bpf_htons(0xfff8));
            frag_head = !frag_tail;
            if (frag_head) l4_off = ETH_HLEN + sizeof *ip6 + sizeof fh;
        } else {
            inner_l4_len = bpf_ntohs(ip6->payload_len);
            l4_off       = ETH_HLEN + sizeof *ip6;
        }
    } else {
        return TC_ACT_OK;
    }

    /* TCP, UDP and SCTP all carry src/dst ports in the first 4 bytes. */
    __be16 remote_port = 0, ue_port = 0;
    if (l4_off && (proto == IPPROTO_TCP || proto == IPPROTO_UDP ||
                   proto == IPPROTO_SCTP)) {
        __be16 ports[2];
        if (!bpf_skb_load_bytes(skb, l4_off, ports, sizeof ports)) {
            remote_port = ports[0]; /* inner src = network side */
            ue_port     = ports[1]; /* inner dst = UE side */
        }
    }

    /* A fragment after the first has no ports, so tx_classify() would probe
     * only the {0,0} tier and miss the port-keyed filter its own head just
     * matched — the head would ride the tunnel and the rest would leave in
     * the clear. Follow the head instead (see tx_frag_map), falling back to
     * classifying on what this frame does carry when there is no memory of
     * one: a port-wildcard filter (ESP, say) still matches on its own. */
    struct gtpu_frag_key fk;
    __builtin_memset(&fk, 0, sizeof fk);
    fk.family = family;
    fk.proto  = proto;
    fk.id     = frag_id;
    __builtin_memcpy(fk.saddr, inner_saddr, 16);
    __builtin_memcpy(fk.daddr, ue_addr, 16);

    struct gtpu_tx_tun* tun = NULL;
    if (frag_tail) tun = bpf_map_lookup_elem(&tx_frag_map, &fk);
    if (!tun)
        tun = tx_classify(family, ue_addr, inner_saddr, proto, ue_port,
                          remote_port);
    if (!tun) return TC_ACT_OK; /* not tunnel traffic — pass through */
    if (tun->flags & GTPU_TXF_DROP) return TC_ACT_SHOT; /* FAR: DROP/BUFF */
    if (frag_head) bpf_map_update_elem(&tx_frag_map, &fk, tun, BPF_ANY);

    struct gtpu_stats*  st  = stats_slot(tun->local_teid);
    struct gtpu_config* cfg = config_get();
    if (!cfg || cfg->abi_version != GTPU_ABI_VERSION) {
        if (st) st->err_abi++;
        emit_event(GTPU_EV_ABI_MISMATCH, tun->local_teid, 0, 0, 0, st);
        return TC_ACT_SHOT;
    }

    /* ---- Resolve outer MACs before mutating the packet ----
     * bpf_fib_lookup first (§13.4), static per-tunnel MACs as the
     * lab-topology fallback (or forced via GTPU_TXF_STATIC_MAC). */

    __u32 inner_len = skb->len - ETH_HLEN;
    __u32 oif       = tun->ifindex ? tun->ifindex : cfg->uplink_ifindex;
    __u8  smac[6], dmac[6];
    __builtin_memcpy(smac, tun->src_mac, 6);
    __builtin_memcpy(dmac, tun->dst_mac, 6);

    __u32 gtpu_len = GTPU_HDR_MIN;
    if (tun->flags & GTPU_TXF_QFI)
        gtpu_len += GTPU_HDR_OPT + 4; /* opt area + PDU Session Container */
    __u32 udp_len = sizeof(struct udphdr) + gtpu_len + inner_len;

    if (!(tun->flags & GTPU_TXF_STATIC_MAC)) {
        struct bpf_fib_lookup fib;
        __builtin_memset(&fib, 0, sizeof fib);
        fib.family  = tun->outer_family;
        fib.ifindex = oif ? oif : skb->ifindex;
        fib.tot_len = (__u16)(udp_len + (tun->outer_family == AF_INET
                                             ? sizeof(struct iphdr)
                                             : sizeof(struct ipv6hdr)));
        if (tun->outer_family == AF_INET) {
            __builtin_memcpy(&fib.ipv4_src, cfg->local_v4, 4);
            __builtin_memcpy(&fib.ipv4_dst, tun->remote_addr, 4);
        } else {
            __builtin_memcpy(fib.ipv6_src, cfg->local_v6, 16);
            __builtin_memcpy(fib.ipv6_dst, tun->remote_addr, 16);
        }
        if (bpf_fib_lookup(skb, &fib, sizeof fib, 0) ==
            BPF_FIB_LKUP_RET_SUCCESS) {
            __builtin_memcpy(smac, fib.smac, 6);
            __builtin_memcpy(dmac, fib.dmac, 6);
            oif = fib.ifindex;
        }
    }
    if (mac_is_zero(dmac) || !oif) {
        /* An established tunnel we cannot emit on: dropping loudly
         * beats leaking the inner packet unencapsulated. */
        if (st) st->err_tx_no_neigh++;
        return TC_ACT_SHOT;
    }

    const int v4 = tun->outer_family == AF_INET;
    if (!v4 && udp_len > CSUM_MAX_LEN)
        return TC_ACT_OK; /* userspace path computes the v6 checksum */

    __u32 outer_l3  = v4 ? sizeof(struct iphdr) : sizeof(struct ipv6hdr);
    __u32 outer_len = outer_l3 + sizeof(struct udphdr) + gtpu_len;

    /* ---- Grow the skb, then write each header from its own fixed stack
     * object with store_bytes ----
     *
     * Overlaying udp/g on one buffer at `hdr + outer_l3` is pointer
     * arithmetic with a per-path scalar (outer_l3 is 20 or 40), which the
     * verifier forbids unless the program is loaded privileged. Building
     * each header in its own object keeps every pointer offset constant;
     * the store_bytes *destination offset* may vary freely — it is a
     * helper argument, not pointer math. cfg/tun are map values and stay
     * valid across bpf_skb_adjust_room (only packet pointers are killed). */

    if (bpf_skb_adjust_room(skb, (__s32)outer_len, BPF_ADJ_ROOM_MAC,
                            BPF_F_ADJ_ROOM_FIXED_GSO))
        return TC_ACT_SHOT;

    struct ethhdr neweth;
    __builtin_memcpy(neweth.h_dest, dmac, 6);
    __builtin_memcpy(neweth.h_source, smac, 6);
    neweth.h_proto = v4 ? bpf_htons(ETH_P_IP) : bpf_htons(ETH_P_IPV6);
    if (bpf_skb_store_bytes(skb, 0, &neweth, sizeof neweth, 0))
        return TC_ACT_SHOT;

    /* Outer L3, built and written inside each family branch so the store
     * size is a compile-time constant. */
    if (v4) {
        struct iphdr ip = { 0 };
        ip.version  = 4;
        ip.ihl      = 5;
        ip.tot_len  = bpf_htons((__u16)(outer_l3 + udp_len));
        ip.ttl      = 64;
        ip.protocol = IPPROTO_UDP;
        __builtin_memcpy(&ip.saddr, cfg->local_v4, 4);
        __builtin_memcpy(&ip.daddr, tun->remote_addr, 4);
        ip.check = (__u16)~csum16(&ip, 10, 0);
        if (bpf_skb_store_bytes(skb, ETH_HLEN, &ip, sizeof ip, 0))
            return TC_ACT_SHOT;
    } else {
        struct ipv6hdr ip6 = { 0 };
        ip6.version     = 6;
        ip6.payload_len = bpf_htons((__u16)udp_len);
        ip6.nexthdr     = IPPROTO_UDP;
        ip6.hop_limit   = 64;
        __builtin_memcpy(&ip6.saddr, cfg->local_v6, 16);
        __builtin_memcpy(&ip6.daddr, tun->remote_addr, 16);
        if (bpf_skb_store_bytes(skb, ETH_HLEN, &ip6, sizeof ip6, 0))
            return TC_ACT_SHOT;
    }

    /* Outer UDP: fixed stack struct, written at the (variable) L3 offset. */
    struct udphdr udp = { 0 };
    udp.source = bpf_htons(GTPU_PORT);
    udp.dest   = tun->remote_port;
    udp.len    = bpf_htons((__u16)udp_len);
    udp.check  = 0; /* optional for IPv4 (§13.4); v6 computed below */
    if (bpf_skb_store_bytes(skb, ETH_HLEN + outer_l3, &udp, sizeof udp, 0))
        return TC_ACT_SHOT;

    /* GTP-U header (+ optional PDU Session Container) in a fixed buffer. */
    __u32            gtpu_hdr_off = ETH_HLEN + outer_l3 + sizeof(struct udphdr);
    __u8             gbuf[GTPU_HDR_MIN + GTPU_HDR_OPT + 4] = { 0 };
    struct gtpu_hdr* g                                     = (struct gtpu_hdr*)gbuf;
    g->msg_type                                            = GTPU_MT_GPDU;
    g->teid = bpf_htonl(tun->remote_teid);
    if (tun->flags & GTPU_TXF_QFI) {
        /* E flag; length counts the opt area and ext header too. */
        g->flags  = GTPU_F_VERSION_PT | GTPU_F_EXT;
        g->length = bpf_htons((__u16)(inner_len + GTPU_HDR_OPT + 4));
        gbuf[GTPU_HDR_MIN + 3] = GTPU_EXT_PDU_SESSION; /* seq/n-pdu stay zero */
        gbuf[GTPU_HDR_MIN + 4] = 1;                    /* ext length, 4-byte units */
        gbuf[GTPU_HDR_MIN + 5] = 0x00;                 /* PDU type 0 = DL PSC */
        gbuf[GTPU_HDR_MIN + 6] = tun->qfi & 0x3f;
        gbuf[GTPU_HDR_MIN + 7] = GTPU_EXT_NONE;
        if (bpf_skb_store_bytes(skb, gtpu_hdr_off, gbuf,
                                GTPU_HDR_MIN + GTPU_HDR_OPT + 4, 0))
            return TC_ACT_SHOT;
    } else {
        g->flags  = GTPU_F_VERSION_PT;
        g->length = bpf_htons((__u16)inner_len);
        if (bpf_skb_store_bytes(skb, gtpu_hdr_off, gbuf, GTPU_HDR_MIN, 0))
            return TC_ACT_SHOT;
    }

    if (!v4) {
        /* Mandatory IPv6 UDP checksum: pseudo-header sum plus a bounded
         * walk over the written UDP+GTP-U+inner bytes. (The plan's
         * bpf_l4_csum_replace only patches an existing checksum; a
         * from-scratch header needs the full sum.) */
        struct {
            __u8   src[16], dst[16];
            __be32 len;
            __u8   zero[3], nexthdr;
        } ph;
        __builtin_memcpy(ph.src, cfg->local_v6, 16);
        __builtin_memcpy(ph.dst, tun->remote_addr, 16);
        ph.len     = bpf_htonl(udp_len);
        ph.zero[0] = ph.zero[1] = ph.zero[2] = 0;
        ph.nexthdr                           = IPPROTO_UDP;

        __s64 sum = bpf_csum_diff(0, 0, (__be32*)&ph, sizeof ph, 0);
        if (sum < 0) return TC_ACT_SHOT;

        sum = csum_pkt_range(skb, ETH_HLEN + outer_l3, udp_len, (__u64)sum);
        if (sum < 0) return TC_ACT_SHOT;

        __u32 s     = (__u32)sum;
        s           = (s & 0xffff) + (s >> 16);
        s           = (s & 0xffff) + (s >> 16);
        __u16 check = (__u16)~s;
        if (!check) check = 0xffff; /* RFC 8200: zero means "no checksum" */
        if (bpf_skb_store_bytes(
                skb, ETH_HLEN + outer_l3 + offsetof(struct udphdr, check),
                &check, sizeof check, 0))
            return TC_ACT_SHOT;
    }

    /* ---- Finalize the INNER L4 checksum in software ----
     *
     * A locally-generated UDP/TCP datagram reaches this egress hook with
     * ip_summed == CHECKSUM_PARTIAL: the L4 checksum field holds only the
     * pseudo-header partial sum, to be completed by the NIC (or
     * skb_checksum_help) at transmit. But we prepend the outer headers and
     * bpf_redirect the frame, so that completion never runs — the peer UPF
     * then decapsulates and forwards the inner packet with a bogus checksum,
     * and the P-CSCF's kernel drops it before any socket sees it (tcpdump
     * still shows it arriving, which is exactly the "packet reaches the
     * container but is never processed" symptom).
     *
     * Recompute the checksum from scratch here: pseudo-header sum plus a
     * bounded walk over the L4 bytes with the check field zeroed. This is
     * idempotent for packets that already carry a correct checksum, so it is
     * safe to run unconditionally. The inner L4 sits at l4_off + outer_len
     * once the room has grown. SCTP (CRC32c, not the internet checksum) is
     * left to the stack; oversized inners keep the offloaded checksum (MTU
     * keeps SIP well within CSUM_MAX_LEN). */
    __u32 min_l4 = proto == IPPROTO_UDP ? sizeof(struct udphdr) : 20;
    if (l4_off && (proto == IPPROTO_UDP || proto == IPPROTO_TCP) &&
        inner_l4_len >= min_l4 && inner_l4_len <= CSUM_MAX_LEN) {
        __u32 l4  = l4_off + outer_len; /* inner L4 offset after the growth */
        __u32 ck  = l4 + (proto == IPPROTO_UDP ? offsetof(struct udphdr, check)
                                               : 16 /* TCP checksum field */);
        __u16 zero = 0;
        if (bpf_skb_store_bytes(skb, ck, &zero, sizeof zero, 0))
            return TC_ACT_SHOT;

        __s64 isum;
        if (family == AF_INET) {
            struct {
                __be32 src, dst;
                __u8   zero, proto;
                __be16 len;
            } ph4;
            __builtin_memcpy(&ph4.src, inner_saddr, 4);
            __builtin_memcpy(&ph4.dst, ue_addr, 4);
            ph4.zero  = 0;
            ph4.proto = proto;
            ph4.len   = bpf_htons((__u16)inner_l4_len);
            isum      = bpf_csum_diff(0, 0, (__be32*)&ph4, sizeof ph4, 0);
        } else {
            struct {
                __u8   src[16], dst[16];
                __be32 len;
                __u8   zero[3], nexthdr;
            } ph6;
            __builtin_memcpy(ph6.src, inner_saddr, 16);
            __builtin_memcpy(ph6.dst, ue_addr, 16);
            ph6.len     = bpf_htonl(inner_l4_len);
            ph6.zero[0] = ph6.zero[1] = ph6.zero[2] = 0;
            ph6.nexthdr                             = proto;
            isum        = bpf_csum_diff(0, 0, (__be32*)&ph6, sizeof ph6, 0);
        }
        if (isum < 0) return TC_ACT_SHOT;

        isum = csum_pkt_range(skb, l4, inner_l4_len, (__u64)isum);
        if (isum < 0) return TC_ACT_SHOT;

        __u32 s      = (__u32)isum;
        s            = (s & 0xffff) + (s >> 16);
        s            = (s & 0xffff) + (s >> 16);
        __u16 icheck = (__u16)~s;
        /* RFC 768: a computed 0 is transmitted as 0xffff so it is not read
         * as "no checksum". A genuine TCP checksum of 0 is left as is. */
        if (proto == IPPROTO_UDP && !icheck) icheck = 0xffff;
        if (bpf_skb_store_bytes(skb, ck, &icheck, sizeof icheck, 0))
            return TC_ACT_SHOT;
    }

    if (st) {
        st->tx_pkts++;
        st->tx_bytes += inner_len;
    }

    return bpf_redirect(oif, 0);
}
