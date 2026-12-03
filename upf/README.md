# upf

A lightweight UPF / PGW-U / SGW-U: the user plane side of PFCP
(3GPP TS 29.244 on N4, Sxb, Sxa) over the [`gtp/u`](../gtp/u) eBPF
datapath.

Every packet stays in the kernel. Uplink G-PDUs are decapsulated on N3
ingress and routed on with `bpf_fib_lookup` straight to the N6 next hop;
downlink is encapsulated as it arrives on N6 ingress and redirected to
N3. Neither direction crosses the IP stack (`gtp/u` README, *Anchor
mode*). Userspace only answers PFCP and keeps the rules.

- `upf.h` / `src/upf.c` — the PFCP node: associations, the session table,
  and the PDR + FAR (+ QER) → datapath translation. `upf_handle()` maps a
  request datagram to a response with no sockets or clock, so tests drive
  it directly.
- `app/upfd.c` — the daemon: PFCP socket, GTP-U Echo on :2152, TC
  attachment, datapath event drain, a stats line every 10 s.

## Rules → datapath

| PDR | FAR | datapath entry |
| --- | --- | --- |
| local F-TEID (uplink) | FORW, no Outer Header Creation | decap on the TEID, then FIB-route the inner packet (`gtpu_rx_set`, `fib`) |
| UE IP, source CORE (downlink) | FORW + Outer Header Creation GTP-U/UDP/IPv4 or IPv6 | encap on the UE address (`gtpu_tx_set`, LPM /32, or /64 for IPv6) |
| … with SDF filters | same | one encap filter per flow (`gtpu_tft_tx_set`): protocol, the remote host, the remote and UE ports |
| downlink | DROP or BUFF | the same key as a drop entry, so traffic does not leak unencapsulated |

- **F-TEID CHOOSE** is supported (FTUP is advertised): TEIDs are
  `(session slot + 1) << 4 | n`, unique without a global table, and PDRs
  that share a CHOOSE ID share the TEID. A CP that allocates TEIDs itself
  works too.
- A QER's **QFI** goes into the PDU Session Container on downlink (5G).
- When two PDRs of a session want the same key, the lower precedence
  value wins.
- Changes are **diffed** against what is installed. A Session Modification
  only touches the entries whose rules changed, and a changed entry is
  overwritten in place, so forwarding never has a gap. A datapath failure
  on establishment rolls the session back (cause 73).
- **Retransmitted requests** (the same bytes from the same peer) are
  answered from a cache without being applied again (§6.4). A CP that
  restarts and reuses sequence numbers sends different bytes, so its
  requests are processed afresh. A repeated Association Setup from a known
  node drops that node's sessions, and so does Association Release.
- Bundled requests (Follow On) get bundled responses.

SDF flow descriptions are accepted in the subset an exact-match filter
can hold: `permit out <proto|ip> from <any|assigned|addr> [port] to
<any|assigned|addr> [port]`. The UE end is `assigned`, or the UE's own
address, or `to` when neither end says. `permit out ip from any to
assigned` is the catch-all. Anything wider (masks, port ranges, lists,
options) is logged, and that PDR's traffic stays on the session's
default rule.

## Not implemented

All of these are answered without affecting forwarding:

- Usage reporting: URRs are accepted and ignored, so no Usage Reports.
- QER rate enforcement (MBR/GBR, gate status).
- Buffering and Downlink Data Notification: BUFF drops.
- UE IP allocation by the UPF: CHV4/CHV6 are refused with cause 73.
- Outer header creation on uplink (an N9/S5 relay UPF).
- Ethernet PDU sessions, PFD-based application detection.
- Session Report Requests and UPF-initiated heartbeats (`--smf` watches
  for silence instead).
- IPv6 N3 F-TEIDs.

On the datapath, downlink GSO super-packets (TCP over veth, GRO on N6)
are encapsulated as one frame: the encap does not mark the skb as a UDP
tunnel for segmentation. That is fine for the UDP traffic (SIP/RTP) the
test stacks carry. For bulk TCP, turn GRO/TSO off on the N6 path.

## Run

```sh
docker run -d --name upf --network <net> \
  --cap-add=NET_ADMIN --cap-add=BPF --cap-add=PERFMON \
  --sysctl net.ipv4.ip_forward=1 \
  -v $PWD:/src -w /src bld ./out/upf/upfd --n3 eth0 [--n6 eth1] \
  [--smf HOST] [-v]
```

- `--n3` faces the RAN / SGW and `--n6` the data network (default: the
  same interface). `--n3-addr` is the F-TEID address handed out (default:
  `--n3`'s IPv4), `--node-id` the PFCP Node ID (default: `--n3-addr`),
  `--max-sessions` the session table size (default 65536), and `--pin DIR`
  pins the maps so forwarding state survives a restart.
- IP forwarding must be on: the in-kernel route lookup is the router's
  input-path one, and the stack takes over whatever the datapath cannot
  finish.
- The N6 side must route the UE pool to the UPF, e.g.
  `ip route add 10.45.0.0/16 via <upf>`.
- Either point the CP at it as its UPF/PGW-U (open5gs SMF:
  `pfcp.client.upf`), or let it set the association up itself with
  `--smf HOST`, as the open5gs UPF does with `pfcp.client.smf`: it sends
  Association Setup Requests every 2 s until the CP answers, and again
  after 30 s of silence from it. A repeated association keeps the CP's
  sessions unless its Recovery Time Stamp changed. This is how
  the ims stack's `stub.yml` runs it. The `pro2call` image ships it as
  `/usr/local/bin/upfd`.

Measured on one docker network (single NIC, N3 = N6), with a scripted
CP + gNB and an N6 echo host: 300/300 uplink → N6 → downlink round trips
with the kernel's `ForwDatagrams` moving by 1 (the first packet, before
the N6 neighbour entry existed), i.e. both directions otherwise entirely
in eBPF. A pipelined burst of 20000 Session Establishments (2 PDR + 2 FAR
each, a window of 256 in flight) ran at ~60k sessions/s, ~26k with `-v`
logging every session.

## Tests

`test_upf` runs the PFCP procedures against a recording datapath:
association, establishment with CHOOSE F-TEIDs, retransmission, BUFF →
FORW in place, a dedicated bearer with an SDF filter, removal, the
CHOOSE ID, precedence and QFI resolution, rollback on a datapath failure,
and teardown by deletion, association release and free. The datapath half
is covered by `test_gtpu_bpf` (*split entries*).
