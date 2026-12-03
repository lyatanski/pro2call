#ifndef PFCP_IE_H
#define PFCP_IE_H

#include "pfcp.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Typed value codecs for the PFCP IEs a user plane function lives on —
 * 3GPP TS 29.244 §8.2. The generated message layer (pfcp_msg.h) hands
 * every IE over as an opaque pfcp_view_t; these decode one IE's VALUE
 * (the bytes after its 4-byte type/length header) into a plain struct,
 * and the *_put functions write a whole IE (header included) through a
 * pfcp_wbuf_t.
 *
 * Decoders return PFCP_OK or PFCP_E_SHORT (value too short for the flags
 * it carries) / PFCP_E_INVAL (absent view or a value the struct cannot
 * represent). Addresses are wire order; integers host order. */

/* ---- Cause (§8.2.1), the values a UP function answers with ---- */
enum {
    PFCP_CAUSE_ACCEPTED               = 1,
    PFCP_CAUSE_REJECTED               = 64,
    PFCP_CAUSE_SESSION_NOT_FOUND      = 65,
    PFCP_CAUSE_MANDATORY_IE_MISSING   = 66,
    PFCP_CAUSE_CONDITIONAL_IE_MISSING = 67,
    PFCP_CAUSE_INVALID_LENGTH         = 68,
    PFCP_CAUSE_MANDATORY_IE_INCORRECT = 69,
    PFCP_CAUSE_INVALID_FORWARDING     = 70,
    PFCP_CAUSE_NO_ASSOCIATION         = 72,
    PFCP_CAUSE_RULE_FAILURE           = 73,
    PFCP_CAUSE_NO_RESOURCES           = 75,
    PFCP_CAUSE_SERVICE_NOT_SUPPORTED  = 76,
    PFCP_CAUSE_SYSTEM_FAILURE         = 77
};

/* ---- Source / Destination Interface (§8.2.2, §8.2.24) ---- */
enum {
    PFCP_IF_ACCESS      = 0,
    PFCP_IF_CORE        = 1,
    PFCP_IF_SGI_LAN     = 2, /* N6-LAN */
    PFCP_IF_CP_FUNCTION = 3,
    PFCP_IF_LI_FUNCTION = 4 /* destination only; 5G VN internal as source */
};

/* ---- Apply Action (§8.2.26), first two octets as a host-order u16:
 *      octet 5 in the low byte, octet 6 (when present) in the high ---- */
enum {
    PFCP_AA_DROP = 0x0001,
    PFCP_AA_FORW = 0x0002,
    PFCP_AA_BUFF = 0x0004,
    PFCP_AA_NOCP = 0x0008,
    PFCP_AA_DUPL = 0x0010
};

/* ---- Outer Header Creation Description (§8.2.56), octets 5-6 as a
 *      big-endian u16: octet 5 is the high byte ---- */
enum {
    PFCP_OHC_GTPU_UDP_IPV4 = 0x0100,
    PFCP_OHC_GTPU_UDP_IPV6 = 0x0200,
    PFCP_OHC_UDP_IPV4      = 0x0400,
    PFCP_OHC_UDP_IPV6      = 0x0800,
    PFCP_OHC_IPV4          = 0x1000,
    PFCP_OHC_IPV6          = 0x2000
};

/* ---- Outer Header Removal Description (§8.2.64) ---- */
enum {
    PFCP_OHR_GTPU_UDP_IPV4 = 0,
    PFCP_OHR_GTPU_UDP_IPV6 = 1,
    PFCP_OHR_UDP_IPV4      = 2,
    PFCP_OHR_UDP_IPV6      = 3,
    PFCP_OHR_IPV4          = 4,
    PFCP_OHR_IPV6          = 5,
    PFCP_OHR_GTPU_UDP_IP   = 6
};

/* ---- UP Function Features (§8.2.25), octet 5 ---- */
enum { PFCP_UPF_FTUP = 0x10 }; /* F-TEID allocation in the UP function */

/* ---- Node ID (§8.2.38) ---- */
enum { PFCP_NODE_IPV4 = 0, PFCP_NODE_IPV6 = 1, PFCP_NODE_FQDN = 2 };

typedef struct {
    uint8_t     type;     /* PFCP_NODE_* */
    uint8_t     addr[16]; /* IPv4 in the first 4 bytes */
    pfcp_view_t fqdn;     /* DNS label encoding, borrowed */
} pfcp_node_id_t;

/* ---- F-SEID (§8.2.37) ---- */
typedef struct {
    uint64_t seid;
    bool     v4, v6;
    uint8_t  addr4[4];
    uint8_t  addr6[16];
} pfcp_fseid_t;

/* ---- F-TEID (§8.2.3) ---- */
typedef struct {
    bool     v4, v6;
    bool     ch;   /* CHOOSE: the UP function allocates (no TEID/addresses) */
    bool     chid; /* choose_id is set: PDRs sharing it share the F-TEID */
    uint8_t  choose_id;
    uint32_t teid;
    uint8_t  addr4[4];
    uint8_t  addr6[16];
} pfcp_fteid_t;

/* ---- UE IP Address (§8.2.62) ---- */
typedef struct {
    bool    v4, v6;
    bool    sd; /* in a PDI: 1 = destination address, 0 = source */
    bool    chv4, chv6;
    uint8_t addr4[4];
    uint8_t addr6[16];
    uint8_t ipv6_prefix_len; /* IP6PL, else 0 */
} pfcp_ue_ip_t;

/* ---- Outer Header Creation (§8.2.56) ---- */
typedef struct {
    uint16_t desc; /* PFCP_OHC_* mask */
    uint32_t teid; /* GTP-U variants */
    uint8_t  addr4[4];
    uint8_t  addr6[16];
    uint16_t port; /* UDP variants */
} pfcp_ohc_t;

/* ---- SDF Filter (§8.2.5) ---- */
typedef struct {
    pfcp_view_t
             flow_description; /* FD: IPFilterRule text (RFC 6733), borrowed */
    bool     has_tos, has_spi, has_flow_label, has_filter_id;
    uint16_t tos_mask; /* ToS/Traffic Class (1) + mask (1) */
    uint32_t spi;
    uint32_t flow_label; /* 20 bits */
    uint32_t filter_id;
} pfcp_sdf_t;

/* ---- decode: one IE value ---- */
API_EXPORT int pfcp_dec_u8(pfcp_view_t v, uint8_t* out);
API_EXPORT int pfcp_dec_u16(pfcp_view_t v, uint16_t* out);
API_EXPORT int pfcp_dec_u32(pfcp_view_t v, uint32_t* out);
API_EXPORT int pfcp_dec_node_id(pfcp_view_t v, pfcp_node_id_t* out);
API_EXPORT int pfcp_dec_fseid(pfcp_view_t v, pfcp_fseid_t* out);
API_EXPORT int pfcp_dec_fteid(pfcp_view_t v, pfcp_fteid_t* out);
API_EXPORT int pfcp_dec_ue_ip(pfcp_view_t v, pfcp_ue_ip_t* out);
API_EXPORT int pfcp_dec_ohc(pfcp_view_t v, pfcp_ohc_t* out);
API_EXPORT int pfcp_dec_sdf(pfcp_view_t v, pfcp_sdf_t* out);
/* Apply Action: one or two octets, see PFCP_AA_*. */
API_EXPORT int pfcp_dec_apply_action(pfcp_view_t v, uint16_t* out);
/* Source/Destination Interface: low 4 bits of the one octet. */
API_EXPORT int pfcp_dec_interface(pfcp_view_t v, uint8_t* out);

/* ---- encode: whole IE ---- */
API_EXPORT int pfcp_put_node_id(pfcp_wbuf_t* w, const pfcp_node_id_t* n);
API_EXPORT int pfcp_put_fseid(pfcp_wbuf_t* w, const pfcp_fseid_t* f);
API_EXPORT int pfcp_put_fteid(pfcp_wbuf_t* w, const pfcp_fteid_t* f);
API_EXPORT int pfcp_put_ue_ip(pfcp_wbuf_t* w, const pfcp_ue_ip_t* u);
API_EXPORT int pfcp_put_ohc(pfcp_wbuf_t* w, const pfcp_ohc_t* o);
API_EXPORT int pfcp_put_sdf(pfcp_wbuf_t* w, const pfcp_sdf_t* s);
API_EXPORT int pfcp_put_apply_action(pfcp_wbuf_t* w, uint16_t aa);

/* The first IE of `type` among a grouped IE's children; false if absent. */
API_EXPORT bool pfcp_group_find(pfcp_view_t grouped, uint16_t type,
                                pfcp_view_t* out);

#ifdef __cplusplus
}
#endif

#endif /* PFCP_IE_H */
