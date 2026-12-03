/* upfd — a lightweight UPF / PGW-U: PFCP (N4/Sxb) in userspace, the
 * GTP-U user plane entirely in the kernel (gtp/u eBPF, TC).
 *
 *   upfd --n3 eth0 [--n6 eth1] [--n3-addr A] [--node-id A] [--smf HOST]
 *        [--pfcp-addr A] [--max-sessions N] [--pin DIR] [-v|-q]
 *
 * --n3    interface facing the RAN / SGW (GTP-U, N3 or S5/S8-U)
 * --n6    interface facing the data network (N6 / SGi); default: --n3
 * --n3-addr  F-TEID address handed out; default: --n3's IPv4 address
 * --node-id  PFCP Node ID; default: --n3-addr
 * --smf   set the association up from this side (TS 29.244 §6.2.6.2):
 *         send Association Setup Requests to HOST (name or IPv4) every 2 s
 *         until it answers, and again whenever it has been silent for 30 s
 *         (a CP that restarted has lost us). Default: wait for the CP
 * --pfcp-addr  PFCP bind address; default: any
 * --pin   pin the datapath maps here (state survives a restart);
 *         default: not pinned, the datapath goes when upfd does
 *
 * Needs CAP_BPF + CAP_NET_ADMIN, and IPv4 forwarding enabled on --n3:
 * uplink is FIB-routed in-kernel as a router would, and whatever the
 * datapath cannot finish (first packet to a new next hop, TTL expiry) is
 * handed to the stack. In docker: --sysctl net.ipv4.ip_forward=1.
 * The N6 side must route the UE pool to this host.
 *
 * The loop also answers GTP-U Echo Requests on :2152 (TS 29.281 §7.2.1)
 * and drains the datapath's event ring (unknown TEIDs, malformed G-PDUs),
 * counting them in the periodic stats line. */

#include "upf.h"

#include "mesg.h"
#include "net.h"
#include "net_loop.h"
#include "net_sock.h"

#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <ifaddrs.h>
#include <netdb.h>
#include <net/if.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/signalfd.h>
#include <time.h>
#include <unistd.h>

#define NTP_UNIX_OFFSET 2208988800u
#define STATS_MS        10000
#define ASSOC_RETRY_MS  2000  /* Association Setup Request retry */
#define SMF_QUIET_MS    30000 /* SMF silence that makes us associate again */

typedef struct {
    net_loop*    loop;
    upf_t*       upf;
    gtpu_ebpf_t* g;
    net_sock     pfcp, echo;
    uint32_t     recovery_ts;
    const char*  smf;       /* --smf, or NULL */
    net_addr     smf_addr;  /* resolved on each attempt */
    bool         smf_heard; /* any datagram from it yet */
    uint64_t     smf_rx, assoc_tx;
    uint32_t     assoc_seq;
    uint64_t     ev_unknown, ev_malformed, ev_other, echoes;
    uint8_t      rx[65536], tx[65536];
} app_t;

static int if_addr4(const char* ifname, uint8_t out[4])
{
    struct ifaddrs* ifa;
    if (getifaddrs(&ifa)) return -1;
    int rc = -1;
    for (struct ifaddrs* i = ifa; i; i = i->ifa_next)
        if (i->ifa_addr && i->ifa_addr->sa_family == AF_INET &&
            !strcmp(i->ifa_name, ifname)) {
            memcpy(out, &((struct sockaddr_in*)i->ifa_addr)->sin_addr, 4);
            rc = 0;
            break;
        }
    freeifaddrs(ifa);
    return rc;
}

static void warn_forwarding(void)
{
    FILE* f = fopen("/proc/sys/net/ipv4/ip_forward", "r");
    if (!f) return;
    int on = 0;
    if (fscanf(f, "%d", &on) != 1) on = 0;
    fclose(f);
    if (!on)
        MESG_WARN("upfd: net.ipv4.ip_forward is 0: the in-kernel uplink "
                  "route lookup will refuse to forward (docker: "
                  "--sysctl net.ipv4.ip_forward=1)");
}

/* ---- PFCP ---- */

static void on_pfcp(void* ud, int fd, unsigned ev)
{
    app_t* a = ud;
    (void)fd;
    (void)ev;
    for (int burst = 0; burst < 256; burst++) {
        net_addr from;
        ssize_t  n = net_udp_recv(&a->pfcp, a->rx, sizeof a->rx, &from, -1);
        if (n < 0) return;
        if (a->smf && net_addr_eq(&from, &a->smf_addr)) {
            a->smf_heard = true;
            a->smf_rx    = net_now_ms();
        }
        socklen_t plen = net_addr_len(&from);
        int       out = upf_handle(a->upf, &from, plen, a->rx, (size_t)n, a->tx,
                                   sizeof a->tx);
        if (out > 0) net_udp_send(&a->pfcp, a->tx, (size_t)out, &from);
    }
}

/* UPF-initiated association: the SMF only learns about us when we ask. */
static int resolve4(const char* host, net_addr* out)
{
    struct addrinfo hints, *ai;
    memset(&hints, 0, sizeof hints);
    hints.ai_family   = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(host, "8805", &hints, &ai)) return -1;
    memset(out, 0, sizeof *out);
    memcpy(&out->v4, ai->ai_addr, sizeof out->v4);
    freeaddrinfo(ai);
    return 0;
}

static void on_assoc(void* ud)
{
    app_t*   a     = ud;
    uint64_t now   = net_now_ms();
    uint64_t quiet = a->smf_heard ? SMF_QUIET_MS : 0;
    if (now - a->smf_rx >= quiet && now - a->assoc_tx >= ASSOC_RETRY_MS) {
        a->assoc_tx = now;
        if (resolve4(a->smf, &a->smf_addr)) {
            MESG_WARN("upfd: cannot resolve SMF %s", a->smf);
        } else {
            int n = upf_assoc_request(a->upf, ++a->assoc_seq & 0xffffff, a->tx,
                                      sizeof a->tx);
            if (n > 0) net_udp_send(&a->pfcp, a->tx, (size_t)n, &a->smf_addr);
            MESG_DBUG("upfd: Association Setup Request to %s", a->smf);
        }
    }
    net_loop_after(a->loop, ASSOC_RETRY_MS, on_assoc, a);
}

/* ---- GTP-U Echo (the decap hands non-G-PDU messages to the stack) ---- */

static void on_echo(void* ud, int fd, unsigned ev)
{
    app_t* a = ud;
    (void)fd;
    (void)ev;
    for (;;) {
        net_addr from;
        uint8_t* b = a->rx;
        ssize_t  n = net_udp_recv(&a->echo, b, sizeof a->rx, &from, -1);
        if (n < 0) return;
        if (n < 8 || (b[0] & 0xe0) != 0x20 || b[1] != GTPU_MT_ECHO_REQUEST)
            continue;
        /* Response: same sequence number when S is set, plus Recovery
         * (IE 14, restart counter 0 — deprecated in R15+ but expected). */
        uint8_t r[16] = {
            0x32, GTPU_MT_ECHO_RESPONSE, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0, 14, 0
        };
        if ((b[0] & GTPU_F_SEQ) && n >= 12) memcpy(r + 8, b + 8, 2);
        net_udp_send(&a->echo, r, 14, &from);
        a->echoes++;
    }
}

/* ---- datapath events ---- */

static void on_event(void* ctx, const struct gtpu_event* ev)
{
    app_t* a = ctx;
    switch (ev->kind) {
    case GTPU_EV_UNKNOWN_TEID:
        a->ev_unknown++;
        MESG_DBUG("upfd: G-PDU for unknown TEID 0x%x", ev->teid);
        break;
    case GTPU_EV_MALFORMED: a->ev_malformed++; break;
    default:                a->ev_other++; break;
    }
}

static void on_events(void* ud, int fd, unsigned ev)
{
    app_t* a = ud;
    (void)fd;
    (void)ev;
    gtpu_events_poll(a->g, 0, on_event, a);
}

static void on_signal(void* ud, int fd, unsigned ev)
{
    app_t*                  a = ud;
    struct signalfd_siginfo si;
    (void)ev;
    if (read(fd, &si, sizeof si) > 0) {
        MESG_INFO("upfd: signal %u, shutting down", si.ssi_signo);
        net_loop_stop(a->loop);
    }
}

static void on_stats(void* ud)
{
    app_t*      a = ud;
    upf_stats_t s;
    upf_stats(a->upf, &s);
    MESG_INFO(
        "upfd: %u sessions, %u assoc | est %llu mod %llu del %llu "
        "rej %llu rtx %llu | dp_err %llu | unknown-teid %llu "
        "malformed %llu | echo %llu",
        s.sessions, s.associations, (unsigned long long)s.established,
        (unsigned long long)s.modified, (unsigned long long)s.deleted,
        (unsigned long long)s.rejected, (unsigned long long)s.retransmits,
        (unsigned long long)s.dp_errors, (unsigned long long)a->ev_unknown,
        (unsigned long long)a->ev_malformed, (unsigned long long)a->echoes);
    net_loop_after(a->loop, STATS_MS, on_stats, a);
}

static void usage(const char* p)
{
    fprintf(
        stderr,
        "usage: %s --n3 IFACE [--n6 IFACE] [--n3-addr A] [--node-id A]\n"
        "          [--smf HOST]\n"
        "          [--pfcp-addr A] [--max-sessions N] [--pin DIR] [-v|-q]\n",
        p);
}

static int open_udp(net_sock* s, const char* host, uint16_t port)
{
    net_addr a;
    if (host ? net_addr_from(&a, host, port) : net_addr_any(&a, AF_INET, port))
        return -1;
    if (net_udp_open(s, &a, NET_BOUND)) return -1;
    int sz = 8 << 20; /* ride out establishment bursts */
    setsockopt(s->fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof sz);
    setsockopt(s->fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof sz);
    return 0;
}

int main(int argc, char** argv)
{
    static const struct option opts[] = {
        { "n3", required_argument, 0, '3' },
        { "n6", required_argument, 0, '6' },
        { "n3-addr", required_argument, 0, 'a' },
        { "node-id", required_argument, 0, 'n' },
        { "smf", required_argument, 0, 's' },
        { "pfcp-addr", required_argument, 0, 'p' },
        { "max-sessions", required_argument, 0, 'm' },
        { "pin", required_argument, 0, 'P' },
        { "verbose", no_argument, 0, 'v' },
        { "quiet", no_argument, 0, 'q' },
        { "help", no_argument, 0, 'h' },
        { 0, 0, 0, 0 },
    };
    const char *n3 = NULL, *n6 = NULL, *n3_addr = NULL, *node = NULL,
               *pfcp = NULL, *smf = NULL, *pin = "";
    uint32_t max = 0;
    int      c;
    while ((c = getopt_long(argc, argv, "vqh", opts, NULL)) != -1) {
        switch (c) {
        case '3': n3 = optarg; break;
        case '6': n6 = optarg; break;
        case 'a': n3_addr = optarg; break;
        case 'n': node = optarg; break;
        case 's': smf = optarg; break;
        case 'p': pfcp = optarg; break;
        case 'm': max = (uint32_t)strtoul(optarg, NULL, 10); break;
        case 'P': pin = optarg; break;
        case 'v': mesg_set_level(MESG_LEVEL_DBUG); break;
        case 'q': mesg_set_level(MESG_LEVEL_WARN); break;
        default:  usage(argv[0]); return c == 'h' ? 0 : 2;
        }
    }
    if (!n3) {
        usage(argv[0]);
        return 2;
    }
    if (!n6) n6 = n3;

    uint32_t n3_if = if_nametoindex(n3), n6_if = if_nametoindex(n6);
    if (!n3_if || !n6_if) {
        MESG_FAIL("upfd: no such interface: %s", !n3_if ? n3 : n6);
        return 1;
    }

    upf_cfg_t cfg;
    memset(&cfg, 0, sizeof cfg);
    if (n3_addr ? inet_pton(AF_INET, n3_addr, cfg.n3_addr) != 1
                : if_addr4(n3, cfg.n3_addr)) {
        MESG_FAIL("upfd: no IPv4 N3 address (%s)", n3_addr ? n3_addr : n3);
        return 1;
    }
    memcpy(cfg.node_addr, cfg.n3_addr, 4);
    if (node && inet_pton(AF_INET, node, cfg.node_addr) != 1) {
        MESG_FAIL("upfd: bad --node-id %s", node);
        return 1;
    }
    cfg.recovery_ts  = (uint32_t)time(NULL) + NTP_UNIX_OFFSET;
    cfg.max_sessions = max;
    warn_forwarding();

    static app_t    a; /* the buffers are large */
    gtpu_ebpf_cfg_t gc;
    memset(&gc, 0, sizeof gc);
    gc.pin_dir        = pin;
    gc.uplink_ifindex = n3_if;
    memcpy(gc.local_v4, cfg.n3_addr, 4);
    int rc = gtpu_ebpf_open(&a.g, &gc);
    if (rc) {
        MESG_FAIL(
            "upfd: datapath unavailable (%d): needs CAP_BPF + CAP_NET_ADMIN",
            rc);
        return 1;
    }
    rc = gtpu_ebpf_attach_anchor(a.g, n3_if, n6_if);
    if (rc) {
        MESG_FAIL("upfd: TC attach failed (%d)", rc);
        gtpu_ebpf_close(a.g);
        return 1;
    }

    upf_dp_t dp = upf_dp_ebpf(a.g);
    a.upf       = upf_new(&cfg, &dp);
    a.loop      = net_loop_new();
    if (!a.upf || !a.loop || open_udp(&a.pfcp, pfcp, 8805) ||
        open_udp(&a.echo, n3_addr, GTPU_PORT)) {
        MESG_FAIL("upfd: setup failed: %s", strerror(errno));
        return 1;
    }

    sigset_t sigs;
    sigemptyset(&sigs);
    sigaddset(&sigs, SIGINT);
    sigaddset(&sigs, SIGTERM);
    sigprocmask(SIG_BLOCK, &sigs, NULL);
    int sfd = signalfd(-1, &sigs, SFD_NONBLOCK | SFD_CLOEXEC);

    net_loop_add(a.loop, a.pfcp.fd, NET_RD, on_pfcp, &a);
    net_loop_add(a.loop, a.echo.fd, NET_RD, on_echo, &a);
    net_loop_add(a.loop, sfd, NET_RD, on_signal, &a);
    int efd = gtpu_events_fd(a.g);
    if (efd >= 0) net_loop_add(a.loop, efd, NET_RD, on_events, &a);
    net_loop_after(a.loop, STATS_MS, on_stats, &a);
    a.smf = smf;
    if (smf) on_assoc(&a);

    char ab[INET_ADDRSTRLEN], nb[INET_ADDRSTRLEN];
    MESG_INFO("upfd: up — node %s, N3 %s (%s) N6 %s, PFCP :8805, %s datapath",
              inet_ntop(AF_INET, cfg.node_addr, nb, sizeof nb), n3,
              inet_ntop(AF_INET, cfg.n3_addr, ab, sizeof ab), n6,
              pin[0] ? "pinned" : "unpinned");

    net_loop_run(a.loop);

    on_stats(&a);
    upf_free(a.upf); /* removes every session's entries */
    gtpu_ebpf_close(a.g);
    net_sock_close(&a.pfcp);
    net_sock_close(&a.echo);
    net_loop_free(a.loop);
    close(sfd);
    return 0;
}
