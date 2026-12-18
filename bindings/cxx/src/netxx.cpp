/* Event-loop and UDP-socket facade over net_loop + net_sock, wrapped by
 * bindings/swig/net.i. It is the standalone counterpart of the loop and
 * socket the gtp module embeds (bindings/cxx/src/endpoint.cpp): same
 * exception-deferral machinery so a handler callback — a SWIG director
 * calling into Python, or the Lua bridge — never unwinds through
 * net_loop's C frames; any exception it raises is captured and rethrown
 * from Loop::step()/run(). */

#include "netxx.hpp"
#include "ippool.h" /* net::IpPool — the task library's address pool */
#include "rtnl.h"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <exception>
#include <ifaddrs.h>
#include <map>
#include <memory>
#include <net/if.h>
#include <netinet/in.h>

namespace net
{

/* ---- address helpers ---- */

static net_addr addr_of(const std::string& host, uint16_t port)
{
    net_addr a;
    if (net_addr_from(&a, host.empty() ? nullptr : host.c_str(), port) !=
        NET_OK)
        throw Error("bad address: " + host);
    return a;
}

static void addr_split(const net_addr& a, std::string& host, uint16_t& port)
{
    port                       = net_addr_port(&a);
    char buf[INET6_ADDRSTRLEN] = "";
    if (a.sa.sa_family == AF_INET) {
        inet_ntop(AF_INET, &a.v4.sin_addr, buf, sizeof buf);
    } else {
        const struct in6_addr* i6 = &a.v6.sin6_addr;
        if (IN6_IS_ADDR_V4MAPPED(i6))
            inet_ntop(AF_INET, &i6->s6_addr[12], buf, sizeof buf);
        else inet_ntop(AF_INET6, i6, buf, sizeof buf);
    }
    host = buf;
}

/* ---- Loop ---- */

struct Loop::Impl {
    struct TimerCtx {
        Loop*         loop;
        TimerHandler* h;
        uint64_t      id;
    };
    struct IoCtx {
        Loop*      loop;
        IoHandler* h;
    };

    std::exception_ptr                            pending;
    std::map<uint64_t, std::unique_ptr<TimerCtx>> timers;
    std::map<int, std::unique_ptr<IoCtx>>         ios;

    /* net_loop trampolines; a nested class reaches Loop's privates. */
    static void timer_tramp(void* ud)
    {
        auto*         ctx  = static_cast<TimerCtx*>(ud);
        Loop*         loop = ctx->loop;
        TimerHandler* h    = ctx->h;
        loop->impl_->timers.erase(ctx->id); /* one-shot; ctx dies here */
        try {
            h->on_timer();
        } catch (...) {
            loop->defer_exception();
        }
    }

    static void io_tramp(void* ud, int fd, unsigned ev)
    {
        auto* ctx = static_cast<IoCtx*>(ud);
        try {
            ctx->h->on_io(fd, ev);
        } catch (...) {
            ctx->loop->defer_exception();
        }
    }
};

Loop::Loop() : impl_(new Impl), l_(net_loop_new())
{
    if (!l_) {
        delete impl_;
        throw Error("net_loop_new failed");
    }
    life_ = std::make_shared<net_loop*>(l_);
}

Loop::~Loop()
{
    *life_ = nullptr;
    net_loop_free(l_);
    delete impl_;
}

void Loop::defer_exception()
{
    if (!impl_->pending) impl_->pending = std::current_exception();
    net_loop_stop(l_);
}

void Loop::rethrow_pending()
{
    if (impl_->pending) {
        std::exception_ptr p = impl_->pending;
        impl_->pending       = nullptr;
        std::rethrow_exception(p);
    }
}

int Loop::step(int timeout_ms)
{
    int rc = net_loop_step(l_, timeout_ms);
    rethrow_pending();
    if (rc < 0) throw Error("event loop step failed", rc);
    return rc;
}

void Loop::run()
{
    net_loop_run(l_);
    rethrow_pending();
}

void Loop::stop()
{
    net_loop_stop(l_);
}

uint64_t Loop::after(uint64_t ms, TimerHandler* h)
{
    if (!h) throw Error("timer handler is null");
    auto ctx    = std::make_unique<Impl::TimerCtx>();
    ctx->loop   = this;
    ctx->h      = h;
    uint64_t id = net_loop_after(l_, ms, Impl::timer_tramp, ctx.get());
    if (id == 0) throw Error("net_loop_after failed");
    ctx->id           = id;
    impl_->timers[id] = std::move(ctx);
    return id;
}

void Loop::cancel(uint64_t timer_id)
{
    net_loop_cancel(l_, timer_id);
    impl_->timers.erase(timer_id);
}

void Loop::add_fd(int fd, unsigned events, IoHandler* h)
{
    if (!h) throw Error("io handler is null");
    auto ctx  = std::make_unique<Impl::IoCtx>();
    ctx->loop = this;
    ctx->h    = h;
    if (net_loop_add(l_, fd, events, Impl::io_tramp, ctx.get()) != NET_OK)
        throw Error("net_loop_add failed");
    impl_->ios[fd] = std::move(ctx);
}

void Loop::mod_fd(int fd, unsigned events)
{
    if (net_loop_mod(l_, fd, events) != NET_OK)
        throw Error("net_loop_mod failed");
}

void Loop::del_fd(int fd)
{
    net_loop_del(l_, fd);
    impl_->ios.erase(fd);
}

uint64_t now_ms()
{
    return net_now_ms();
}

/* ---- interface helpers ---- */

uint32_t if_index(const std::string& name)
{
    if (name.empty()) return 0;
    return if_nametoindex(name.c_str()); /* 0 when no such interface */
}

std::string if_addr4(const std::string& name)
{
    if (name.empty()) return "";
    struct ifaddrs* ifas = nullptr;
    if (getifaddrs(&ifas) != 0) return "";
    std::string out;
    for (struct ifaddrs* p = ifas; p; p = p->ifa_next) {
        if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
        if (name != p->ifa_name) continue;
        char  buf[INET_ADDRSTRLEN] = "";
        auto* sin = reinterpret_cast<struct sockaddr_in*>(p->ifa_addr);
        if (inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof buf)) {
            out = buf;
            break;
        }
    }
    freeifaddrs(ifas);
    return out;
}

/* Open a throwaway RTNETLINK socket. Address and route ops are rare and
 * stateless, so a per-call socket keeps them free functions beside
 * if_index/if_addr4, with no handle for the script to own. */
static void rtnl_begin(rtnl_sock& s)
{
    if (rtnl_open(&s) != RTNL_OK)
        throw Error(std::string("rtnl_open: ") + std::strerror(errno),
                    RTNL_E_SYS);
}

/* Turn a non-OK rtnl return into a net::Error. The kernel's own errno is
 * what separates "not permitted" from "no such process" (a delete of a
 * route that is not installed), so a rejected request reports it. */
static void rtnl_fail(const char* doing, int rc, int nl)
{
    std::string what = doing;
    if (rc == RTNL_E_ACK)
        what += std::string(": kernel rejected it (") + std::strerror(nl) + ")";
    else if (rc == RTNL_E_SYS) what += std::string(": ") + std::strerror(errno);
    else if (rc == RTNL_E_INVAL) what += ": invalid argument";
    else what += ": error";
    throw Error(what, rc);
}

static void rtnl_addr_op(const char* doing, const std::string& name,
                         const std::string& addr, uint8_t prefixlen, bool add)
{
    uint32_t idx = name.empty() ? 0 : if_nametoindex(name.c_str());
    if (idx == 0) throw Error(std::string(doing) + ": no such interface");

    rtnl_sock s;
    rtnl_begin(s);

    rtnl_addr a;
    std::memset(&a, 0, sizeof a);
    a.addr      = addr.c_str();
    a.prefixlen = prefixlen;
    a.ifindex   = idx;

    int rc = add ? rtnl_addr_add(&s, &a) : rtnl_addr_del(&s, &a);
    int nl = s.nl_errno;
    rtnl_close(&s);
    if (rc != RTNL_OK) rtnl_fail(doing, rc, nl);
}

void addr_add(const std::string& name, const std::string& addr,
              uint8_t prefixlen)
{
    rtnl_addr_op("addr_add", name, addr, prefixlen, true);
}

void addr_del(const std::string& name, const std::string& addr,
              uint8_t prefixlen)
{
    rtnl_addr_op("addr_del", name, addr, prefixlen, false);
}

void link_set_gso_max_segs(const std::string& name, uint32_t n)
{
    uint32_t idx = name.empty() ? 0 : if_nametoindex(name.c_str());
    if (idx == 0) throw Error("link_set_gso_max_segs: no such interface");

    rtnl_sock s;
    rtnl_begin(s);
    int rc = rtnl_link_gso_max_segs(&s, idx, n);
    int nl = s.nl_errno;
    rtnl_close(&s);
    if (rc != RTNL_OK) rtnl_fail("link_set_gso_max_segs", rc, nl);
}

/* The dev is optional here, unlike an address: a route through a gateway
 * needs no output interface, since the gateway's own route names one. */
static void rtnl_route_op(const char* doing, const Route& r, bool add)
{
    uint32_t idx = 0;
    if (!r.dev.empty()) {
        idx = if_nametoindex(r.dev.c_str());
        if (idx == 0) throw Error(std::string(doing) + ": no such interface");
    }

    rtnl_sock s;
    rtnl_begin(s);

    rtnl_route rt;
    std::memset(&rt, 0, sizeof rt);
    rt.dst      = r.dst.empty() ? nullptr : r.dst.c_str();
    rt.dstlen   = r.prefixlen;
    rt.gateway  = r.gateway.empty() ? nullptr : r.gateway.c_str();
    rt.ifindex  = idx;
    rt.mtu      = r.mtu;
    rt.priority = r.metric;

    int rc = add ? rtnl_route_add(&s, &rt) : rtnl_route_del(&s, &rt);
    int nl = s.nl_errno;
    rtnl_close(&s);
    if (rc != RTNL_OK) rtnl_fail(doing, rc, nl);
}

void route_add(const Route& r)
{
    rtnl_route_op("route_add", r, true);
}

void route_del(const Route& r)
{
    rtnl_route_op("route_del", r, false);
}

/* ---- UdpSocket ---- */

UdpSocket::UdpSocket(const std::string& local_host, uint16_t local_port,
                     bool reuseport, bool nonlocal_src)
{
    net_addr a     = addr_of(local_host, local_port);
    unsigned flags = NET_BOUND;
    if (reuseport) flags |= NET_REUSEPORT;
    if (nonlocal_src) flags |= NET_NONLOCAL_SRC;
    int rc = net_udp_open(&s_, &a, flags);
    if (rc != NET_OK)
        throw Error(
            "cannot bind " + local_host + ":" + std::to_string(local_port), rc);
    open_ = true;
}

UdpSocket::~UdpSocket()
{
    close();
}

void UdpSocket::close()
{
    if (txq_) {
        if (life_ && !*life_) net_txq_detach(txq_); /* loop already gone */
        else net_txq_flush(txq_);                   /* don't lose output */
        net_txq_free(txq_);
        txq_ = nullptr;
        life_.reset();
    }
    if (open_) {
        net_sock_close(&s_);
        open_ = false;
    }
}

void UdpSocket::tx_loop(Loop& loop, unsigned base_events,
                        size_t max_queue_bytes)
{
    if (!open_) throw Error("socket is closed");
    if (txq_) throw Error("output is already on a loop");
    txq_ = net_txq_new(loop.raw(), &s_, base_events, max_queue_bytes);
    if (!txq_) throw Error("net_txq_new failed");
    life_ = loop.life();
}

bool UdpSocket::tx_queued() const
{
    return txq_ != nullptr;
}

int UdpSocket::tx_flush()
{
    return txq_ ? net_txq_flush(txq_) : 0;
}

size_t UdpSocket::tx_pending() const
{
    return txq_ ? net_txq_pending(txq_) : 0;
}

uint64_t UdpSocket::tx_sent() const
{
    return txq_ ? net_txq_sent(txq_) : 0;
}

uint64_t UdpSocket::tx_calls() const
{
    return txq_ ? net_txq_calls(txq_) : 0;
}

uint64_t UdpSocket::tx_dropped() const
{
    return txq_ ? net_txq_dropped(txq_) : 0;
}

uint64_t UdpSocket::tx_blocked() const
{
    return txq_ ? net_txq_blocked(txq_) : 0;
}

void UdpSocket::connect(const std::string& host, uint16_t port)
{
    net_addr to = addr_of(host, port);
    if (net_udp_conn(&s_, &to) != NET_OK)
        throw Error("connect to " + host + ":" + std::to_string(port) +
                    " failed");
}

void UdpSocket::sendto(const std::string& data, const std::string& host,
                       uint16_t port)
{
    net_addr to = addr_of(host, port);
    if (txq_) { /* queue it; the loop pushes the batch out */
        if (net_txq_send(txq_, data.data(), data.size(), &to) != NET_OK)
            throw Error("send queue full for " + host + ":" +
                        std::to_string(port));
        return;
    }
    ssize_t n = net_udp_send(&s_, data.data(), data.size(), &to);
    if (n < 0)
        throw Error("send to " + host + ":" + std::to_string(port) + " failed",
                    static_cast<int>(n));
}

void UdpSocket::send(const std::string& data)
{
    if (txq_) {
        if (net_txq_send(txq_, data.data(), data.size(), nullptr) != NET_OK)
            throw Error("send queue full");
        return;
    }
    ssize_t n = net_udp_send(&s_, data.data(), data.size(), nullptr);
    if (n < 0) throw Error("send failed", static_cast<int>(n));
}

Datagram UdpSocket::recv(int timeout_ms)
{
    Datagram d;
    uint8_t  buf[65535];
    net_addr from;
    ssize_t  n = net_udp_recv(&s_, buf, sizeof buf, &from, timeout_ms);
    if (n == NET_TIMEOUT) {
        d.timed_out = true;
        return d;
    }
    if (n < 0) throw Error("recv failed", static_cast<int>(n));
    d.data.assign(reinterpret_cast<const char*>(buf), static_cast<size_t>(n));
    addr_split(from, d.host, d.port);
    return d;
}

std::string UdpSocket::local_host() const
{
    std::string h;
    uint16_t    p;
    addr_split(s_.local, h, p);
    return h;
}

uint16_t UdpSocket::local_port() const
{
    return net_addr_port(&s_.local);
}

int UdpSocket::fd() const
{
    return s_.fd;
}

/* ---- StreamConn ---- */

StreamConn::~StreamConn()
{
    close();
}

void StreamConn::close()
{
    if (open_) {
        net_sock_close(&s_);
        open_ = false;
    }
}

StreamData StreamConn::recv(int timeout_ms)
{
    StreamData d;
    char       buf[65536];
    ssize_t    n = net_sock_recv(&s_, buf, sizeof buf, timeout_ms);
    if (n == NET_TIMEOUT) {
        d.timed_out = true;
        return d;
    }
    if (n < 0) throw Error("recv failed", static_cast<int>(n));
    if (n == 0) {
        d.closed = true;
        return d;
    }
    d.data.assign(buf, static_cast<size_t>(n));
    return d;
}

void StreamConn::send(const std::string& data, int timeout_ms)
{
    ssize_t n = net_sock_send(&s_, data.data(), data.size(), timeout_ms);
    if (n < 0) throw Error("send failed", static_cast<int>(n));
    if (static_cast<size_t>(n) < data.size())
        throw Error("short send (" + std::to_string(n) + "/" +
                    std::to_string(data.size()) + " bytes)");
}

std::string StreamConn::peer_host() const
{
    std::string h;
    uint16_t    p;
    addr_split(s_.peer, h, p);
    return h;
}

uint16_t StreamConn::peer_port() const
{
    return net_addr_port(&s_.peer);
}

int StreamConn::fd() const
{
    return s_.fd;
}

/* ---- StreamListener ---- */

StreamListener::StreamListener(const std::string& local_host,
                               uint16_t local_port, int proto)
{
    net_addr a  = addr_of(local_host, local_port);
    int      rc = proto == IPPROTO_SCTP ? net_sctp_bind(&s_, &a, 0)
                                        : net_tcp_bind(&s_, &a, 0);
    if (rc != NET_OK)
        throw Error(
            "cannot listen on " + local_host + ":" + std::to_string(local_port),
            rc);
    open_ = true;
}

StreamListener::~StreamListener()
{
    close();
}

void StreamListener::close()
{
    if (open_) {
        net_sock_close(&s_);
        open_ = false;
    }
}

StreamConn* StreamListener::accept(int timeout_ms)
{
    net_sock out;
    int      rc = net_sock_accept(&s_, &out, timeout_ms);
    if (rc == NET_TIMEOUT) return nullptr;
    if (rc != NET_OK) throw Error("accept failed", rc);
    return new StreamConn(out);
}

std::string StreamListener::local_host() const
{
    std::string h;
    uint16_t    p;
    addr_split(s_.local, h, p);
    return h;
}

uint16_t StreamListener::local_port() const
{
    return net_addr_port(&s_.local);
}

int StreamListener::fd() const
{
    return s_.fd;
}

StreamConn* stream_connect(const std::string& host, uint16_t port, int proto,
                           int timeout_ms, const std::string& local_host,
                           uint16_t local_port)
{
    net_addr        peer = addr_of(host, port);
    net_addr        local;
    const net_addr* lp = nullptr;
    if (!local_host.empty()) {
        local = addr_of(local_host, local_port);
        lp    = &local;
    }
    net_sock s;
    int      rc = proto == IPPROTO_SCTP
                      ? net_sctp_conn(&s, lp, &peer, timeout_ms)
                      : net_tcp_conn(&s, lp, &peer, timeout_ms);
    if (rc != NET_OK) {
        /* Nothing but NET_OK yields a StreamConn, so nothing but NET_OK may
         * keep a descriptor. NET_ERR/NET_TIMEOUT closed theirs already; the
         * in-flight NET_WANT_WR of timeout_ms < 0 still holds one. */
        net_sock_close(&s);
        throw Error(
            "connect to " + host + ":" + std::to_string(port) + " failed", rc);
    }
    return new StreamConn(s);
}

/* ---- IpPool ---- */

namespace
{

/* Literal address -> the pool's binary form. inet_pton settles the
 * family, so "10.45.0.1" and "2001:db8::1" both just work. */
ippool_addr_t pool_addr(const std::string& literal)
{
    ippool_addr_t a;
    memset(&a, 0, sizeof a);
    if (inet_pton(AF_INET, literal.c_str(), a.b) == 1) {
        a.len = IPPOOL_V4;
    } else if (inet_pton(AF_INET6, literal.c_str(), a.b) == 1) {
        a.len = IPPOOL_V6;
    } else {
        throw Error("not an IP address: " + literal);
    }
    return a;
}

std::string pool_str(const ippool_addr_t& a)
{
    char buf[INET6_ADDRSTRLEN] = "";
    inet_ntop(a.len == IPPOOL_V4 ? AF_INET : AF_INET6, a.b, buf, sizeof buf);
    return buf;
}

/* Split "<address>/<prefix-len>"; throws when the form is not that. */
void pool_cidr(const std::string& cidr, ippool_addr_t& net, uint8_t& plen)
{
    const std::string::size_type slash = cidr.find('/');
    if (slash == std::string::npos || slash + 1 == cidr.size())
        throw Error("not a CIDR scope (want <address>/<prefix-len>): " + cidr);
    net = pool_addr(cidr.substr(0, slash));

    const std::string digits = cidr.substr(slash + 1);
    if (digits.find_first_not_of("0123456789") != std::string::npos)
        throw Error("bad prefix length in " + cidr);
    const unsigned long v = std::stoul(digits);
    if (v > static_cast<unsigned long>(net.len) * 8u)
        throw Error("prefix length out of range in " + cidr);
    plen = static_cast<uint8_t>(v);
}

/* One place to turn an ippool_err_t into the facade's exception. */
void pool_check(int rc, const std::string& what, const std::string& addr)
{
    if (rc == IPPOOL_OK) return;
    const char* why = "failed";
    switch (rc) {
    case IPPOOL_E_FULL: why = "pool exhausted"; break;
    case IPPOOL_E_RANGE: why = "address is not one of the pool's"; break;
    case IPPOOL_E_INUSE: why = "address already allocated"; break;
    case IPPOOL_E_FREE: why = "address is not allocated"; break;
    default: break;
    }
    throw Error(what + (addr.empty() ? "" : " " + addr) + ": " + why, rc);
}

} /* namespace */

IpPool::IpPool(const std::string& cidr) : p_(nullptr)
{
    ippool_addr_t net;
    uint8_t       plen = 0;
    pool_cidr(cidr, net, plen);
    p_ = ippool_create(&net, plen);
    if (!p_) throw Error("cannot create a pool over " + cidr);
}

IpPool::IpPool(const std::string& first, const std::string& last)
    : p_(nullptr)
{
    const ippool_addr_t f = pool_addr(first);
    const ippool_addr_t l = pool_addr(last);
    p_                    = ippool_create_range(&f, &l);
    if (!p_) throw Error("cannot create a pool over " + first + ".." + last);
}

IpPool::~IpPool()
{
    ippool_destroy(p_);
}

std::string IpPool::alloc()
{
    ippool_addr_t a;
    pool_check(ippool_alloc(p_, &a), "allocate", "");
    return pool_str(a);
}

void IpPool::reserve(const std::string& addr)
{
    const ippool_addr_t a = pool_addr(addr);
    pool_check(ippool_reserve(p_, &a), "reserve", addr);
}

void IpPool::release(const std::string& addr)
{
    const ippool_addr_t a = pool_addr(addr);
    pool_check(ippool_free(p_, &a), "release", addr);
}

void IpPool::reset()
{
    ippool_reset(p_);
}

bool IpPool::allocated(const std::string& addr) const
{
    const ippool_addr_t a = pool_addr(addr);
    return ippool_is_allocated(p_, &a);
}

uint32_t IpPool::size() const
{
    return ippool_size(p_);
}

uint32_t IpPool::used() const
{
    return ippool_used(p_);
}

uint32_t IpPool::available() const
{
    return ippool_avail(p_);
}

std::string IpPool::addr_at(uint32_t index) const
{
    ippool_addr_t a;
    pool_check(ippool_addr_at(p_, index, &a), "slot", std::to_string(index));
    return pool_str(a);
}

long IpPool::index_of(const std::string& addr) const
{
    const ippool_addr_t a = pool_addr(addr);
    return static_cast<long>(ippool_index_of(p_, &a));
}

/* ---- Resolver ---- */

namespace
{
/* Gathers the records net_dns delivers into a DnsRecord vector. Lives on
 * the stack of Resolver::resolve for the duration of one query; net_dns
 * invokes the callback exactly once (answer, rcode or timeout). */
struct SyncCollect {
    bool                   done   = false;
    int                    status = 0;
    std::vector<DnsRecord> rr;
};

void sync_dns_cb(void* ud, int status, const net_dns_rr* rr, size_t n)
{
    auto* c   = static_cast<SyncCollect*>(ud);
    c->done   = true;
    c->status = status;
    for (size_t i = 0; i < n; i++) {
        DnsRecord d;
        d.type                     = rr[i].type;
        d.ttl                      = rr[i].ttl;
        char buf[INET6_ADDRSTRLEN] = "";
        switch (rr[i].type) {
        case NET_DNS_A:
            if (inet_ntop(AF_INET, &rr[i].u.a, buf, sizeof buf)) d.addr = buf;
            break;
        case NET_DNS_AAAA:
            if (inet_ntop(AF_INET6, &rr[i].u.aaaa, buf, sizeof buf))
                d.addr = buf;
            break;
        case NET_DNS_SRV:
            d.prio   = rr[i].u.srv.prio;
            d.weight = rr[i].u.srv.weight;
            d.port   = rr[i].u.srv.port;
            d.target = rr[i].u.srv.target;
            break;
        case NET_DNS_NAPTR:
            d.order   = rr[i].u.naptr.order;
            d.pref    = rr[i].u.naptr.pref;
            d.flags   = rr[i].u.naptr.flags;
            d.service = rr[i].u.naptr.service;
            d.regexp  = rr[i].u.naptr.regexp;
            d.replace = rr[i].u.naptr.replace;
            break;
        default: continue;
        }
        c->rr.push_back(std::move(d));
    }
}
} /* namespace */

Resolver::Resolver(const std::string& server)
{
    net_addr  a;
    net_addr* sp = nullptr;
    if (!server.empty()) {
        if (net_addr_from(&a, server.c_str(), 53) != NET_OK)
            throw Error("bad DNS server address: " + server);
        sp = &a;
    }
    d_ = net_dns_new(loop_.raw(), sp);
    if (!d_) throw Error("cannot create DNS resolver");
}

Resolver::~Resolver()
{
    /* Free the engine (which deregisters its socket from loop_) while
     * loop_ is still alive: members are destroyed only after this body
     * returns, so the private loop outlives its DNS engine. */
    if (d_) net_dns_free(d_);
}

void Resolver::conf(int timeout_ms, int tries)
{
    net_dns_conf(d_, timeout_ms, tries);
}

std::vector<DnsRecord> Resolver::resolve(const std::string& name, int type)
{
    SyncCollect c;
    if (net_dns_query(d_, name.c_str(), static_cast<uint16_t>(type),
                      sync_dns_cb, &c) != NET_OK)
        throw Error("cannot start DNS query for " + name);
    /* Bounded by the engine's retransmit timer: a silent server fires the
     * timeout callback (which sets done) after the configured tries. */
    while (!c.done)
        loop_.step(-1);
    if (c.status < 0)
        throw Error("DNS resolve " + name + " timed out or failed", c.status);
    return c.rr; /* status > 0 is a DNS rcode (e.g. NXDOMAIN): empty list */
}

std::string Resolver::resolve4(const std::string& name)
{
    struct in_addr v4; /* a literal address resolves to itself */
    if (inet_pton(AF_INET, name.c_str(), &v4) == 1) return name;
    for (const auto& r : resolve(name, NET_DNS_A))
        if (r.type == NET_DNS_A) return r.addr;
    throw Error("no A record for " + name);
}

std::string Resolver::resolve6(const std::string& name)
{
    struct in6_addr v6;
    if (inet_pton(AF_INET6, name.c_str(), &v6) == 1) return name;
    for (const auto& r : resolve(name, NET_DNS_AAAA))
        if (r.type == NET_DNS_AAAA) return r.addr;
    throw Error("no AAAA record for " + name);
}

} /* namespace net */
