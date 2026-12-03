# gtpu

GTP-U eBPF TC datapath — 3GPP TS 29.281

Two `BPF_PROG_TYPE_SCHED_CLS` programs on the clsact qdisc do the
per-packet work in the kernel, copy-free (`bpf_skb_adjust_room` +
`bpf_skb_store_bytes`, no clone helpers):

- **`gtpu_decap`** (ingress, GTP-U-facing interface): parses outer
  Eth + IPv4/IPv6 + UDP:2152 + GTP-U including the extension-header
  chain, looks the TEID up in `teid_rx_map`, strips the outer headers
  in-place and redirects the inner packet (`bpf_redirect`) or hands it
  to the local stack. Unknown TEIDs, End Markers and malformed inners
  are reported to userspace through a ring buffer; Echo and Error
  Indication fall through to the userspace socket untouched.
- **`gtpu_encap`** (egress, inner-traffic-facing interface): classifies
  the inner packet onto a bearer, grows headroom, writes the outer
  Eth + IP + UDP + GTP-U headers in-place and redirects to the uplink.
  Packets matching no tunnel pass through unmodified.

## Dedicated bearers / TEID

Each bearer is a TEID pair. RX side, dedicated bearers are just more
`teid_rx_map` entries. TX side, classification runs in two stages:

1. **TFT filters** (`teid_tft_map`, exact-match hash): the eBPF subset
   of a TS 24.008 TFT packet filter — inner `{family, protocol,
   UE port, remote port}` with 0 as wildcard, probed in four tiers from
   most to least specific. Port ranges expand to multiple entries.
2. **Default bearer** (`teid_tx4/6_map`, LPM trie): longest-prefix match
   on the inner destination (UE) address; supports per-UE /32 or /128
   entries as well as aggregate test prefixes.

5G QoS flows: a tunnel with `has_qfi` set emits the PDU Session
Container extension header (type 0x85) carrying the QFI.

## Which end of the bearer

A tunnel's `inner_addr` is the UE address: it keys the encap LPM entry
and, by default, is the inner destination decap validates. Both hold at
an **access-side** node, where the bearer's traffic in either direction
is UE-bound (an SGW decapsulating downlink from the PGW and
encapsulating it toward the eNB). At the **anchor** — a PGW/UPF — decap
takes uplink coming *from* the UE, whose inner destination is the remote
host, so those tunnels set `core_side`: the encap keeps steering on the
UE address while the decap check is left out. A destination-steered TFT
(whose `inner_addr` is the filter's remote peer, not the UE) drops the
same check for the same reason.

## Anchor mode (PFCP UPF)

At a UPF the two directions are provisioned by separate rules — the
uplink PDR's local F-TEID and the downlink FAR's peer F-TEID, often in
different PFCP messages — so the loader also writes each half on its own:
`gtpu_rx_set/del` (decap entry), `gtpu_tx_set/del` (encap LPM entry) and
`gtpu_tft_tx_set/del` (encap filter), each create-or-replace.

`gtpu_ebpf_attach_anchor(n3, n6)` keeps both directions out of the IP
stack: decap on N3 ingress, encap on N6 **ingress** (downlink is
encapsulated as it arrives and redirected to N3). When N3 and N6 are one
interface the decap goes first in its chaining form (`gtpu_decap_chain`),
which returns `TC_ACT_UNSPEC` for anything it does not consume so the
encap filter behind it sees it.

Two flags complete the hop:

- `GTPU_RXF_FIB` (`gtpu_rx_t.fib`): after decap, `bpf_fib_lookup` routes
  the inner packet from the ingress interface, rewrites Ethernet,
  decrements the TTL / hop limit and redirects. A lookup that does not
  resolve (no neighbour yet, local destination, over the route MTU, TTL
  expiring, forwarding disabled) hands the packet to the stack, which
  finishes the hop and primes the neighbour entry for the next packets.
  Needs IP forwarding enabled on the ingress interface.
- `GTPU_TXF_DROP` (`gtpu_tunnel_t.drop`): the encap entry classifies and
  discards — a FAR that drops or buffers — instead of the packet missing
  and leaving unencapsulated.

Both live in former padding: map layouts and `GTPU_ABI_VERSION` are
unchanged, and 0 keeps the previous behaviour.

## Userspace

`gtpu_ebpf.h` wraps loading (libbpf skeleton), attachment
(`bpf_tc_hook_create`/`bpf_tc_attach`, no `tc` CLI), map pinning under
`/sys/fs/bpf/gtpu` (state survives reloads; ABI-versioned, mismatches
refuse to load), the control-plane table ops (`gtpu_teid_add/update/del`,
`gtpu_tft_add/del`), per-TEID stats (per-CPU, summed on read) and the
event ring buffer. Without CAP_BPF/CAP_NET_ADMIN — or when built
without the toolchain — `gtpu_ebpf_open()` returns
`GTPU_E_UNSUPPORTED` so callers fall back to the userspace datapath.

The map/wire contract shared by both sides lives in `gtpu_abi.h`;
`test_gtpu` locks its layout.

## Build

clang, bpftool and libbpf ≥ 1.0 are auto-detected
(`cmake/BpfCompile.cmake`); BPF objects compile with
`clang -target bpf -g -O2`, DWARF stripped (BTF kept), skeletons via
`bpftool gen skeleton`.

```cmake
add_subdirectory(gtp/u)
target_link_libraries(your_target PRIVATE gtpu)
```

## Tests

`test_gtpu` runs anywhere. `test_gtpu_bpf` pushes crafted frames
through both programs with `BPF_PROG_TEST_RUN` — decap/encap field
checks, TFT tier selection, IPv6 outer UDP checksum validation, and a
decap(encap(pkt)) round trip — and skips cleanly without privileges:

```sh
sudo ./build/gtpu/test/test_gtpu_bpf
```

## Deviations from PLAN.md worth knowing

- Outer IPv4 packets with IP options and outer IPv6 with extension
  headers fall through to the stack (verifier-bounded parsing).
- The IPv4 header checksum is computed in-program over the 20 bytes we
  build (`bpf_l3_csum_replace` patches existing checksums; a
  from-scratch header needs the full sum). Same reasoning for the
  IPv6 UDP checksum, computed with `bpf_csum_diff` over 256-byte
  chunks; IPv6-outer payloads over 2 KB fall back to userspace.
- MAC resolution tries `bpf_fib_lookup` first with static per-tunnel
  MACs as fallback; `static_mac` skips the FIB entirely for
  deterministic lab topologies.
