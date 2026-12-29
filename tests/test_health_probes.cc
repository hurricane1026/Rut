#include "receive_slice_fixture.h"
#include "route_config_fixture.h"
#include "rut/common/checked_index_range.h"
#include "rut/runtime/callbacks_impl.h"
#include "rut/runtime/epoll_event_loop.h"
#include "rut/runtime/iouring_event_loop.h"
#include "safecpp/checked_index_range.h"
#include "test.h"
#include "test_helpers.h"
#include <new>

#include <arpa/inet.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

using namespace rut;

namespace {
bool fail_connect_submit = false;

struct Socket {
    i32 fd = -1;
    ~Socket() {
        if (fd >= 0) ::close(fd);
    }
};

template <typename Loop>
struct ProbeRig {
    rut::test::RouteConfigFixture owner;
    PinnedConfigSlot active{};
    Loop* loop = nullptr;
    Socket listener;
    u16 port = 0;
    bool initialized = false;
    ShardMetrics metrics{};
    u64 upstream_recv_bytes = 0;

    bool init() {
        if (!owner.config) return false;
        listener.fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (listener.fd < 0 ||
            bind(listener.fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) ||
            listen(listener.fd, 16))
            return false;
        socklen_t kLength = sizeof(address);
        if (getsockname(listener.fd, reinterpret_cast<sockaddr*>(&address), &kLength)) return false;
        port = ntohs(address.sin_port);
        void* storage =
            mmap(nullptr, sizeof(Loop), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (storage == MAP_FAILED) return false;
        loop = new (storage) Loop();
        if (!loop->init(0, -1, 0, 128)) return false;
        initialized = true;
        active = PinnedConfigSlot::borrowed(owner.config);
        loop->config_ptr = &active;
        loop->metrics = &metrics;
        loop->upstream_timeout = 2;
        if (!owner.config->add_upstream("api", 0x7f000001u, port)) return false;
        if (!owner.config->set_upstream_health_check(0, "/healthz", 8, 1000, 200)) return false;
        loop->arm_health_on_config_change();
        return true;
    }

    u32 initialized_slots() const {
        if constexpr (requires { loop->slots_initialized; })
            return loop->slots_initialized;
        else
            return loop->connection_capacity;
    }

    void pump() {
        if constexpr (requires { loop->retry_strict_upstream_retirement_cancels(); })
            loop->retry_strict_upstream_retirement_cancels();
        IoEvent events[32]{};
        const u32 kCount = loop->backend.wait(events, 32, loop->conns, initialized_slots(), 0);
        u32 kept = 0;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < kCount; ++i) {
            if (events[i.index()].type == IoEventType::UpstreamRecv && events[i.index()].result > 0)
                test::add_test_count(upstream_recv_bytes, events[i.index()].result);
            if (events[i.index()].type != IoEventType::Timeout)
                append_mock_entry(events, kept) = events[i.index()];
        }
        loop->dispatch_batch(events, kept);
        if constexpr (requires { loop->reclaim_pending(); }) loop->reclaim_pending();
    }

    template <typename Predicate>
    bool until(Predicate predicate) {
        for ([[maybe_unused]] const auto i :
             ::safecpp::checked_index_range<3000>::constant<3000>()) {
            if (predicate()) return true;
            pump();
            usleep(1000);
        }
        return predicate();
    }

    Connection* probe() {
        const auto slots = initialized_slots();
        for (::safecpp::range_int<0> i; i < slots; ++i) {
            auto& c = loop->conns.data()[i.index()];
            if (c.is_health_probe && c.upstream_fd >= 0) return &c;
        }
        return nullptr;
    }

    bool receive_request(Socket& peer, char* request, u32 capacity) {
        u32 used = 0;
        if (capacity == 0) return false;
        const auto limit = ::rut::test::checked_test_difference<unsigned int>(capacity, 1);
        request[0] = '\0';
        return until([&] {
            if (peer.fd < 0)
                peer.fd = accept4(listener.fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
            size_t remaining = 0;
            if (peer.fd >= 0 && !sub_overflow(limit, used, &remaining) && remaining != 0) {
                const ssize_t n = recv(peer.fd, request + used, remaining, MSG_DONTWAIT);
                if (n > 0) test::add_test_count(used, n);
                request[used] = '\0';
            }
            return find_test_http_header_end(request, used) != 0;
        });
    }

    bool respond(Socket& peer, const char* response) {
        const u32 kLength = static_cast<u32>(strlen(response));
        if (send(peer.fd, response, kLength, MSG_NOSIGNAL) != static_cast<ssize_t>(kLength))
            return false;
        return until([&] { return !probe_in_flight(0, 0); });
    }

    ~ProbeRig() {
        fail_connect_submit = false;
        if (loop) {
            if (initialized) {
                loop->force_close_all();
                (void)until([&] { return loop->active_count() == 0; });
                loop->shutdown();
            }
            loop->~Loop();
            munmap(loop, sizeof(Loop));
        }
        reset_backend_health();
    }
};

template <typename Loop>
void health_and_recovery(rut::test::TestCase* _tc) {
    ProbeRig<Loop> rig;
    REQUIRE(rig.init());
    const u32 kFreeSlots = rig.loop->free_conn_slots();
    REQUIRE(start_health_probe(rig.loop, 0, 0));
    REQUIRE(rig.probe());
    CHECK(rig.probe()->fd < 0);
    CHECK_FALSE(start_health_probe(rig.loop, 0, 0));
    Socket peer;
    char request[512]{};
    REQUIRE(rig.receive_request(peer, request, sizeof(request)));
    CHECK(strstr(request, "GET /healthz HTTP/1.1\r\n") != nullptr);
    CHECK(strstr(request, "Host: 127.0.0.1:") != nullptr);
    REQUIRE(rig.respond(peer, "HTTP/1.1 500 Failed\r\nContent-Length: 0\r\n\r\n"));
    CHECK(backend_ejected(0, 0, ~u64{0}));
    CHECK_EQ(rig.loop->free_conn_slots(), kFreeSlots);
    REQUIRE(start_health_probe(rig.loop, 0, 0));
    Socket recovery;
    request[0] = '\0';
    REQUIRE(rig.receive_request(recovery, request, sizeof(request)));
    REQUIRE(rig.respond(recovery, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
    CHECK_FALSE(backend_ejected(0, 0, 0));
    CHECK_EQ(rig.loop->active_count(), 0u);
    CHECK_EQ(rig.metrics.connections_total, 0u);
    CHECK_EQ(rig.metrics.connections_closed, 0u);
    CHECK_EQ(rig.metrics.requests_total, 0u);
    CHECK_EQ(rig.metrics.requests_active, 0u);
}

template <typename Loop>
void health_thresholds(rut::test::TestCase* _tc) {
    ProbeRig<Loop> rig;
    REQUIRE(rig.init());
    REQUIRE(rig.owner.config->set_upstream_health_check(0, "/healthz", 8, 1000, 200, {2, 3}));
    const auto respond = [&](bool success) {
        Socket peer;
        char request[512]{};
        return start_health_probe(rig.loop, 0, 0) &&
               rig.receive_request(peer, request, sizeof(request)) &&
               rig.respond(peer,
                           success ? "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
                                   : "HTTP/1.1 500 Failed\r\nContent-Length: 0\r\n\r\n");
    };
    struct Outcome {
        bool success;
        bool ejected;
    };
    const Outcome outcomes[] = {{false, false},
                                {true, false},
                                {false, false},
                                {false, true},
                                {true, true},
                                {true, true},
                                {false, true},
                                {true, true},
                                {true, true},
                                {true, false}};
    for (const auto& outcome : outcomes) {
        REQUIRE(respond(outcome.success));
        record_backend_result(0, 0, true, 0);
        CHECK_EQ(backend_ejected(0, 0, ~u64{0}), outcome.ejected);
    }

    // The previous configuration's partial streak cannot eject a replacement.
    REQUIRE(respond(false));
    rig.owner.config->http_cache_identity = http_cache_config_identity();
    REQUIRE(rig.loop->arm_health_on_config_change());
    REQUIRE(start_health_probe(rig.loop, 0, 0));
    Socket stalled;
    char request[512]{};
    REQUIRE(rig.receive_request(stalled, request, sizeof(request)));
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<3>::constant<3>())
        rig.loop->dispatch({0, 1, 0, 0, IoEventType::Timeout, 0});
    REQUIRE(rig.until([&] { return !probe_in_flight(0, 0); }));
    CHECK_FALSE(backend_ejected(0, 0, ~u64{0}));
    REQUIRE(respond(false));
    CHECK(backend_ejected(0, 0, ~u64{0}));
    CHECK_EQ(rig.loop->active_count(), 0u);
}

template <typename Loop>
void unhealthy_statuses(rut::test::TestCase* _tc) {
    ProbeRig<Loop> rig;
    REQUIRE(rig.init());
    ActiveHealthStatuses unhealthy{};
    unhealthy.words[(503 - 200) / 64] = u64{1} << ((503 - 200) % 64);
    REQUIRE(rig.owner.config->set_upstream_health_check(0,
                                                        "/healthz",
                                                        8,
                                                        1000,
                                                        200,
                                                        {2, 2},
                                                        ActiveHealthType::Http,
                                                        0,
                                                        {},
                                                        {},
                                                        false,
                                                        0,
                                                        0,
                                                        unhealthy));
    const auto respond = [&](const char* response) {
        Socket peer;
        char request[512]{};
        return start_health_probe(rig.loop, 0, 0) &&
               rig.receive_request(peer, request, sizeof(request)) && rig.respond(peer, response);
    };
    auto* health = backend_health(0, 0);
    REQUIRE(health);
    REQUIRE(respond("HTTP/1.1 503 Fail\r\n\r\n"));
    CHECK_EQ(health->active_failures, 1u);
    REQUIRE(respond("HTTP/1.1 301 Neutral\r\n\r\n"));
    CHECK_EQ(health->active_failures, 1u);
    CHECK_EQ(health->active_successes, 0u);
    CHECK_FALSE(health->active_initial_success);
    REQUIRE(respond("HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 503 Fail\r\n\r\n"));
    CHECK(health->active_down);
    REQUIRE(respond("HTTP/1.1 200 OK\r\n\r\n"));
    CHECK_EQ(health->active_successes, 1u);
    REQUIRE(respond("HTTP/1.1 301 Neutral\r\n\r\n"));
    CHECK_EQ(health->active_successes, 1u);
    CHECK(health->active_down);
    REQUIRE(respond("HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\n\r\n"));
    CHECK_FALSE(health->active_down);
    CHECK(health->active_initial_success);
    REQUIRE(respond("HTTP/1.1 301 Neutral\r\n\r\n"));
    CHECK(health->active_initial_success);
    // Deliver the interim response on its own, then wait for the receive to
    // be rearmed before delivering the final response.
    REQUIRE(start_health_probe(rig.loop, 0, 0));
    Socket split;
    char request[512]{};
    REQUIRE(rig.receive_request(split, request, sizeof(request)));
    const char interim[] = "HTTP/1.1 103 Early Hints\r\n\r\n";
    REQUIRE_EQ(send(split.fd, interim, sizeof(interim) - 1, MSG_NOSIGNAL),
               static_cast<ssize_t>(sizeof(interim) - 1));
    const u64 before_interim = rig.upstream_recv_bytes;
    REQUIRE(rig.until([&] {
        u64 elapsed = 0;
        return !sub_overflow(rig.upstream_recv_bytes, before_interim, &elapsed) &&
               elapsed >= sizeof(interim) - 1;
    }));
    CHECK(probe_in_flight(0, 0));
    REQUIRE(rig.probe());
    CHECK_EQ(rig.probe()->upstream_recv_buf.len(), 0u);
    REQUIRE(rig.respond(split, "HTTP/1.1 503 Fail\r\n\r\n"));
    CHECK_EQ(health->active_failures, 1u);
    REQUIRE(respond("HTTP/1.1 200 OK\r\n\r\n"));
    REQUIRE(respond("HTTP/1.1 101 Switching Protocols\r\n\r\n"));
    CHECK_EQ(health->active_failures, 1u);
    REQUIRE(respond("garbage response\r\n\r\n"));
    CHECK(health->active_down);
    // Without the option the first response remains the legacy match target.
    REQUIRE(rig.owner.config->set_upstream_health_check(0, "/healthz", 8, 1000, 103));
    REQUIRE(respond("HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 503 Fail\r\n\r\n"));
    CHECK_FALSE(health->active_down);
}
TEST(health_probe, epoll_unhealthy_statuses) {
    unhealthy_statuses<EpollEventLoop>(_tc);
}
TEST(health_probe, iouring_unhealthy_statuses) {
    unhealthy_statuses<IoUringEventLoop>(_tc);
}

template <typename Loop>
void timeout_and_reclaim(rut::test::TestCase* _tc) {
    ProbeRig<Loop> rig;
    REQUIRE(rig.init());
    REQUIRE(start_health_probe(rig.loop, 0, 0));
    Socket peer;
    char request[512]{};
    REQUIRE(rig.receive_request(peer, request, sizeof(request)));
    Connection* probe = rig.probe();
    REQUIRE(probe);
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<3>::constant<3>())
        rig.loop->dispatch({0, 1, 0, 0, IoEventType::Timeout, 0});
    CHECK(backend_ejected(0, 0, ~u64{0}));
    if constexpr (requires { rig.loop->pending_free_count; }) {
        CHECK(probe_in_flight(0, 0));
        CHECK(probe->pending_ops > 0);
        CHECK(probe->upstream_recv_slice.data() != nullptr);
        CHECK_FALSE(start_health_probe(rig.loop, 0, 0));
    }
    REQUIRE(rig.until([&] { return !probe_in_flight(0, 0); }));
    CHECK_EQ(rig.loop->active_count(), 0u);
    REQUIRE(start_health_probe(rig.loop, 0, 0));
    rig.loop->force_close_all();
    REQUIRE(rig.until([&] { return !probe_in_flight(0, 0); }));
    CHECK_EQ(rig.loop->active_count(), 0u);
    CHECK_EQ(rig.metrics.connections_closed, 0u);
}

template <typename Loop>
void connect_timeout_wheel_ownership(rut::test::TestCase* _tc) {
    ProbeRig<Loop> rig;
    REQUIRE(rig.init());
    Connection* c = rig.loop->alloc_conn();
    REQUIRE(c);
    c->protocol = ConnProtocol::Http11;
    c->state = ConnState::Proxying;
    c->on_upstream_send = &on_upstream_connected<Loop>;
    const u32 episode = c->upstream_episode;
    auto& target = rig.owner.config->upstreams[0];
    arm_connect_timeout(rig.loop, *c, target);  // Omission leaves the timer alone.
    CHECK_EQ(c->connect_timeout_episode, 0u);
    target.connect_timeout_seconds = 2;
    c->is_health_probe = true;
    arm_connect_timeout(rig.loop, *c, target);
    CHECK_EQ(c->connect_timeout_episode, 0u);
    c->is_health_probe = false;
    c->tls_active = true;
    arm_connect_timeout(rig.loop, *c, target);
    CHECK_EQ(c->connect_timeout_episode, 0u);
    c->tls_active = false;
    target.http2 = true;
    arm_connect_timeout(rig.loop, *c, target);
    CHECK_EQ(c->connect_timeout_episode, 0u);
    target.http2 = false;
    c->on_upstream_send = nullptr;
    arm_connect_timeout(rig.loop, *c, target);
    CHECK_EQ(c->connect_timeout_episode, 0u);
    c->on_upstream_send = &on_upstream_connected<Loop>;
    arm_connect_timeout(rig.loop, *c, target);
    CHECK_EQ(c->connect_timeout_episode, episode);
    u32 expired = 0;
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<2>::constant<2>())
        rig.loop->timer.advance([&](Connection*) { test::add_test_count(expired); });
    CHECK_EQ(expired, 0u);
    rig.loop->timer.advance([&](Connection* value) {
        CHECK(value == c);
        test::add_test_count(expired);
    });
    CHECK_EQ(expired, 1u);
    c->connect_timeout_episode = 0;
    rig.loop->free_conn(*c);
}

TEST(health_probe, epoll_connect_timeout_wheel_ownership) {
    connect_timeout_wheel_ownership<EpollEventLoop>(_tc);
}
TEST(health_probe, iouring_connect_timeout_wheel_ownership) {
    connect_timeout_wheel_ownership<IoUringEventLoop>(_tc);
}

template <typename Loop>
void connect_timeout_closes_and_drains_pending_connect(rut::test::TestCase* _tc, bool tls = false) {
    ProbeRig<Loop> rig;
    REQUIRE(rig.init());
    rig.loop->upstream_timeout = 10;
    auto& target = rig.owner.config->upstreams[0];
    target.connect_timeout_seconds = 1;
    if (tls) {
        target.tls.enabled = true;
        strcpy(target.tls.ca, RUT_TLS_FIXTURES "/localhost_cert.pem");
        strcpy(target.tls.server_name, "localhost");
    }
    reset_backend_health();
    target.passive_health.enabled = true;
    target.passive_health.timeouts = 2;
    target.passive_health.successes = 1;
    target.passive_health.healthy_statuses[0] = 1;
    // A full listen queue leaves a real second loopback TCP connect pending.
    REQUIRE_EQ(listen(rig.listener.fd, 0), 0);
    Socket filler;
    filler.fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    REQUIRE(filler.fd >= 0);
    REQUIRE_EQ(connect(filler.fd,
                       reinterpret_cast<const sockaddr*>(&target.addrs[0]),
                       sizeof(target.addrs[0])),
               0);
    Socket peer;
    int downstream[2];
    REQUIRE_EQ(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, downstream), 0);
    peer.fd = downstream[1];
    Connection* c = rig.loop->alloc_conn();
    REQUIRE(c);
    const u32 id = c->id;
    c->fd = downstream[0];
    c->protocol = ConnProtocol::Http11;
    c->state = ConnState::Proxying;
    c->request_config.set_borrowed(rig.active.config_ptr());
    c->upstream_idx = 0;
    c->upstream_backend_idx = 0;
    c->upstream_attempts = 1;
    c->req_start_us = monotonic_us();
    rig.loop->epoch_enter();
    constexpr char request[] = "GET / HTTP/1.1\r\nHost: test\r\n\r\n";
    REQUIRE(c->recv_buf.write(reinterpret_cast<const u8*>(request), sizeof(request) - 1));
    c->req_initial_send_len = sizeof(request) - 1;
    c->req_method = static_cast<u8>(LogHttpMethod::Get);
    c->upstream_fd = UpstreamPool::create_socket();
    REQUIRE(c->upstream_fd >= 0);
    c->set_slots(nullptr, nullptr, nullptr, &on_upstream_connected<Loop>);
    REQUIRE(rig.loop->submit_connect(*c, &target.addrs[0], sizeof(target.addrs[0])));
    const u32 episode = c->upstream_episode;
    const auto* tls_transport = tls ? h1_tls_owner_transport(rig.loop, *c) : nullptr;
    if (tls) REQUIRE(tls_transport != nullptr);
    const auto transport_id = tls ? tls_transport->id : id;
    const auto transport_episode = tls ? tls_transport->upstream_episode : episode;
    arm_connect_timeout(rig.loop, *c, target);
    rig.pump();  // Submit any queued io_uring SQE and detect unexpected completion.
    REQUIRE_EQ(c->connect_timeout_episode, episode);
    if (tls) h1_tls_refresh_timer(rig.loop, *c);
    pollfd pending{c->upstream_fd, POLLOUT, 0};
    REQUIRE_EQ(poll(&pending, 1, 0), 0);
    rig.loop->dispatch({0, 1, 0, 0, IoEventType::Timeout, 0});
    CHECK_EQ(c->connect_timeout_episode, episode);
    rig.loop->dispatch({0, 1, 0, 0, IoEventType::Timeout, 0});
    char byte = 0;
    CHECK_EQ(recv(peer.fd, &byte, 1, 0), 0);
    BackendHealth* health = backend_health(0, 0);
    REQUIRE(health);
    CHECK_EQ(health->passive_timeouts, 1u);
    rig.loop->dispatch({0, 1, 0, 0, IoEventType::Timeout, 0});
    CHECK_EQ(health->passive_timeouts, 1u);
    if constexpr (requires { rig.loop->backend.sq_head; }) {
        const auto& transport = rig.loop->conns[transport_id];
        CHECK_EQ(transport.upstream_close_episode, transport_episode);
        CHECK((transport.upstream_close_target_owned & kUpstreamOpConnect) != 0);
    }
    REQUIRE(rig.until([&] { return rig.loop->active_count() == 0; }));
    CHECK_EQ(rig.loop->conns[id].pending_ops, 0u);
    CHECK_EQ(rig.loop->conns[transport_id].pending_ops, 0u);
    reset_backend_health();
}

template <typename Loop>
void connect_timeout_retries_pending_socket(rut::test::TestCase* _tc,
                                            bool disconnect = false,
                                            bool reload = false,
                                            bool tls = false) {
    ProbeRig<Loop> rig;
    REQUIRE(rig.init());
    auto& target = rig.owner.config->upstreams[0];
    target.connect_timeout_seconds = 1;
    if (tls) {
        target.tls.enabled = true;
        strcpy(target.tls.ca, RUT_TLS_FIXTURES "/localhost_cert.pem");
        strcpy(target.tls.server_name, "localhost");
    }
    target.passive_health.enabled = true;
    target.passive_health.timeouts = 2;
    target.passive_health.successes = 1;
    target.passive_health.healthy_statuses[0] = 1;
    reset_backend_health();
    target.connect_attempts = 2;
    target.addr_count = 2;
    Socket alternate;
    alternate.fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    REQUIRE(alternate.fd >= 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE_EQ(bind(alternate.fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)), 0);
    REQUIRE_EQ(listen(alternate.fd, 16), 0);
    socklen_t len = sizeof(address);
    REQUIRE_EQ(getsockname(alternate.fd, reinterpret_cast<sockaddr*>(&address), &len), 0);
    target.addrs[1] = address;
    REQUIRE_EQ(listen(rig.listener.fd, 0), 0);
    Socket filler;
    filler.fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    REQUIRE(filler.fd >= 0);
    REQUIRE_EQ(connect(filler.fd,
                       reinterpret_cast<const sockaddr*>(&target.addrs[0]),
                       sizeof(target.addrs[0])),
               0);
    int downstream[2];
    REQUIRE_EQ(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, downstream), 0);
    Socket peer;
    peer.fd = downstream[1];
    Connection* c = rig.loop->alloc_conn();
    REQUIRE(c);
    c->fd = downstream[0];
    c->protocol = ConnProtocol::Http11;
    c->state = ConnState::Proxying;
    c->request_config.set_borrowed(rig.active.config_ptr());
    c->upstream_idx = 0;
    c->upstream_backend_idx = 0;
    c->upstream_attempts = 1;
    c->upstream_attempted_backends = BackendMask{1};
    c->req_start_us = monotonic_us();
    rig.loop->epoch_enter();
    constexpr char request[] = "GET /retry HTTP/1.1\r\nHost: test\r\n\r\n";
    constexpr char successor[] = "GET /next HTTP/1.1\r\nHost: test\r\n\r\n";
    REQUIRE(c->recv_buf.write(reinterpret_cast<const u8*>(request), sizeof(request) - 1));
    if (!disconnect)
        REQUIRE(c->recv_buf.write(reinterpret_cast<const u8*>(successor), sizeof(successor) - 1));
    c->req_initial_send_len = sizeof(request) - 1;
    c->req_header_end = sizeof(request) - 1;
    c->req_method = static_cast<u8>(LogHttpMethod::Get);
    c->upstream_fd = UpstreamPool::create_socket();
    REQUIRE(c->upstream_fd >= 0);
    c->set_slots(nullptr, nullptr, nullptr, &on_upstream_connected<Loop>);
    REQUIRE(rig.loop->submit_connect(*c, &target.addrs[0], sizeof(target.addrs[0])));
    REQUIRE(rig.loop->submit_recv(*c));
    const auto* old_tls_transport = tls ? h1_tls_owner_transport(rig.loop, *c) : nullptr;
    if (tls) REQUIRE(old_tls_transport != nullptr);
    const auto old_transport_id = tls ? old_tls_transport->id : c->id;
    const u32 old_transport_episode = rig.loop->conns[old_transport_id].upstream_episode;
    arm_connect_timeout(rig.loop, *c, target);
    rig.pump();
    pollfd pending{c->upstream_fd, POLLOUT, 0};
    REQUIRE_EQ(poll(&pending, 1, 0), 0);
    IoEvent tick{0, 2, 0, 0, IoEventType::Timeout, 0};
    if (reload) {
        // A configuration change after retirement starts invalidates the lease
        // before any successor connect is submitted at the batch boundary.
        expire_connect_attempt(rig.loop, *c);
        rig.active = PinnedConfigSlot::borrowed(nullptr);
        rig.loop->dispatch_batch(nullptr, 0);
        REQUIRE(rig.until([&] { return rig.loop->active_count() == 0; }));
        CHECK_EQ(accept4(alternate.fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC), -1);
        return;
    }
    if (disconnect) {
        REQUIRE_EQ(shutdown(peer.fd, SHUT_WR), 0);
        IoEvent events[32]{};
        IoEvent terminal{};
        bool found = false;
        for (::safecpp::range_int<0, 3001> tries; tries < 3000 && !found; ++tries) {
            const u32 count =
                rig.loop->backend.wait(events, 32, rig.loop->conns, rig.initialized_slots(), 0);
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i) {
                if (events[i.index()].type == IoEventType::Recv &&
                    events[i.index()].conn_id == c->id && events[i.index()].result <= 0) {
                    terminal = events[i.index()];
                    found = true;
                } else if (events[i.index()].type != IoEventType::Timeout) {
                    rig.loop->dispatch(events[i.index()]);
                }
            }
            if (!found) usleep(1000);
        }
        REQUIRE(found);
        const IoEvent batch[] = {tick, terminal};
        rig.loop->dispatch_batch(batch, 2);
        REQUIRE(rig.until([&] { return rig.loop->active_count() == 0; }));
        CHECK_EQ(accept4(alternate.fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC), -1);
        BackendHealth* health = backend_health(0, 0);
        REQUIRE(health);
        CHECK_EQ(health->passive_timeouts, 1u);
        return;
    }
    if constexpr (requires { rig.loop->begin_upstream_retirement(*c, kUpstreamOpConnect); }) {
        rig.loop->dispatch_batch(&tick, 1);
    } else {
        // A success already returned by epoll in the timer's batch belongs to
        // the detached episode and must not send the request to the old peer.
        const IoEvent late_success{
            old_transport_id, 0, 0, 0, IoEventType::UpstreamConnect, 0, 0, old_transport_episode};
        const IoEvent batch[] = {tick, late_success};
        rig.loop->dispatch_batch(batch, 2);
    }
    if (tls) {
        Socket origin;
        SSL_CTX* server_context = SSL_CTX_new(TLS_server_method());
        REQUIRE(server_context);
        REQUIRE_EQ(SSL_CTX_use_certificate_chain_file(server_context,
                                                      RUT_TLS_FIXTURES "/localhost_cert.pem"),
                   1);
        REQUIRE_EQ(SSL_CTX_use_PrivateKey_file(
                       server_context, RUT_TLS_FIXTURES "/localhost_key.pem", SSL_FILETYPE_PEM),
                   1);
        SSL* server = nullptr;
        bool handshake = false;
        char wire[256]{};
        u32 used = 0;
        REQUIRE(rig.until([&] {
            if (origin.fd < 0)
                origin.fd = accept4(alternate.fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
            if (origin.fd < 0) return false;
            if (!server) {
                server = SSL_new(server_context);
                if (!server || SSL_set_fd(server, origin.fd) != 1) return false;
            }
            if (!handshake) handshake = SSL_accept(server) == 1;
            if (handshake && used < sizeof(wire)) {
                int remaining = 0;
                if (sub_overflow(sizeof(wire), used, &remaining)) test::test_arithmetic_failure();
                const int n = SSL_read(server, wire + used, remaining);
                if (n > 0) test::add_test_count(used, n);
            }
            return used >= sizeof(request) - 1;
        }));
        CHECK_EQ(used, sizeof(request) - 1);
        CHECK_EQ(memcmp(wire, request, sizeof(request) - 1), 0);
        CHECK_EQ(c->upstream_attempts, 2u);
        CHECK_EQ(c->upstream_backend_idx, 1u);
        REQUIRE(c->h1_tls_upstream);
        const auto* current_tls_transport = h1_tls_owner_transport(rig.loop, *c);
        REQUIRE(current_tls_transport != nullptr);
        CHECK(current_tls_transport->id != old_transport_id ||
              rig.loop->conns[old_transport_id].pending_ops == 0);
        REQUIRE(rig.until([&] { return rig.loop->conns[old_transport_id].pending_ops == 0; }));
        for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<10>::constant<10>())
            rig.pump();
        CHECK(SSL_read(server, wire, sizeof(wire)) <= 0);
        Socket queued_filler;
        queued_filler.fd = accept4(rig.listener.fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
        REQUIRE(queued_filler.fd >= 0);
        CHECK_EQ(accept4(rig.listener.fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC), -1);
        BackendHealth* health = backend_health(0, 0);
        REQUIRE(health);
        CHECK_EQ(health->passive_timeouts, 1u);
        SSL_free(server);
        SSL_CTX_free(server_context);
        rig.loop->close_conn(*c);
        REQUIRE(rig.until([&] { return rig.loop->active_count() == 0; }));
        return;
    }
    Socket origin;
    char wire[256]{};
    u32 used = 0;
    const bool received = rig.until([&] {
        if (origin.fd < 0)
            origin.fd = accept4(alternate.fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
        size_t remaining = 0;
        if (origin.fd >= 0 && !sub_overflow(sizeof(wire), used, &remaining) && remaining != 0) {
            const auto n = recv(origin.fd, wire + used, remaining, 0);
            if (n > 0) test::add_test_count(used, n);
        }
        return used >= sizeof(request) - 1;
    });
    REQUIRE(received);
    CHECK_EQ(used, sizeof(request) - 1);
    CHECK_EQ(memcmp(wire, request, sizeof(request) - 1), 0);
    CHECK_EQ(c->upstream_attempts, 2u);
    CHECK_EQ(c->upstream_backend_idx, 1u);
    REQUIRE(rig.until([&] { return c->pipeline_stash_len == sizeof(successor) - 1; }));
    CHECK_EQ(memcmp(c->send_buf.data() + c->retry_req_send_len, successor, sizeof(successor) - 1),
             0);
    BackendHealth* health = backend_health(0, 0);
    REQUIRE(health);
    CHECK_EQ(health->passive_timeouts, 1u);
    rig.loop->close_conn(*c);
    REQUIRE(rig.until([&] { return rig.loop->active_count() == 0; }));
}

TEST(health_probe, epoll_connect_timeout_retries_pending_socket) {
    connect_timeout_retries_pending_socket<EpollEventLoop>(_tc);
}
TEST(health_probe, iouring_connect_timeout_retries_pending_socket) {
    connect_timeout_retries_pending_socket<IoUringEventLoop>(_tc);
}

TEST(health_probe, epoll_tls_connect_timeout_retries_pending_socket) {
    connect_timeout_retries_pending_socket<EpollEventLoop>(_tc, false, false, true);
}
TEST(health_probe, iouring_tls_connect_timeout_retries_pending_socket) {
    connect_timeout_retries_pending_socket<IoUringEventLoop>(_tc, false, false, true);
}
TEST(health_probe, epoll_tls_connect_timeout_disconnect) {
    connect_timeout_retries_pending_socket<EpollEventLoop>(_tc, true, false, true);
}
TEST(health_probe, iouring_tls_connect_timeout_disconnect) {
    connect_timeout_retries_pending_socket<IoUringEventLoop>(_tc, true, false, true);
}
TEST(health_probe, epoll_tls_connect_timeout_reload) {
    connect_timeout_retries_pending_socket<EpollEventLoop>(_tc, false, true, true);
}
TEST(health_probe, iouring_tls_connect_timeout_reload) {
    connect_timeout_retries_pending_socket<IoUringEventLoop>(_tc, false, true, true);
}

TEST(health_probe, epoll_connect_timeout_same_batch_disconnect) {
    connect_timeout_retries_pending_socket<EpollEventLoop>(_tc, true);
}
TEST(health_probe, iouring_connect_timeout_same_batch_disconnect) {
    connect_timeout_retries_pending_socket<IoUringEventLoop>(_tc, true);
}

TEST(health_probe, epoll_connect_timeout_reload_before_resume) {
    connect_timeout_retries_pending_socket<EpollEventLoop>(_tc, false, true);
}
TEST(health_probe, iouring_connect_timeout_reload_before_resume) {
    connect_timeout_retries_pending_socket<IoUringEventLoop>(_tc, false, true);
}

template <typename Loop>
void tls_connect_deadline_ends_before_handshake(rut::test::TestCase* _tc) {
    ProbeRig<Loop> rig;
    REQUIRE(rig.init());
    rig.loop->upstream_timeout = 10;
    auto& target = rig.owner.config->upstreams[0];
    target.connect_timeout_seconds = 1;
    target.tls.enabled = true;
    strcpy(target.tls.ca, RUT_TLS_FIXTURES "/localhost_cert.pem");
    strcpy(target.tls.server_name, "localhost");
    int downstream[2];
    REQUIRE_EQ(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, downstream), 0);
    Socket peer;
    peer.fd = downstream[1];
    Connection* c = rig.loop->alloc_conn();
    REQUIRE(c);
    c->fd = downstream[0];
    c->protocol = ConnProtocol::Http11;
    c->state = ConnState::Proxying;
    c->request_config.set_borrowed(rig.active.config_ptr());
    c->upstream_idx = 0;
    c->upstream_attempts = 1;
    c->upstream_fd = UpstreamPool::create_socket();
    REQUIRE(c->upstream_fd >= 0);
    c->set_slots(nullptr, nullptr, nullptr, &on_upstream_connected<Loop>);
    REQUIRE(rig.loop->submit_connect(*c, &target.addrs[0], sizeof(target.addrs[0])));
    arm_connect_timeout(rig.loop, *c, target);
    REQUIRE(c->connect_timeout_episode != 0);
    Socket origin;
    REQUIRE(rig.until([&] {
        if (origin.fd < 0)
            origin.fd = accept4(rig.listener.fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
        return origin.fd >= 0 && c->connect_timeout_episode == 0;
    }));
    REQUIRE(c->h1_tls_upstream);
    auto* tls_state = h1_tls_owner_state(rig.loop, *c);
    REQUIRE(tls_state != nullptr);
    CHECK_FALSE(tls_state->ready);
    rig.loop->dispatch({0, 1, 0, 0, IoEventType::Timeout, 0});
    rig.loop->dispatch({0, 1, 0, 0, IoEventType::Timeout, 0});
    CHECK(c->h1_tls_upstream);
    tls_state = h1_tls_owner_state(rig.loop, *c);
    REQUIRE(tls_state != nullptr);
    CHECK_FALSE(tls_state->ready);
}

TEST(health_probe, epoll_tls_connect_deadline_ends_before_handshake) {
    tls_connect_deadline_ends_before_handshake<EpollEventLoop>(_tc);
}
TEST(health_probe, iouring_tls_connect_deadline_ends_before_handshake) {
    tls_connect_deadline_ends_before_handshake<IoUringEventLoop>(_tc);
}

TEST(health_probe, epoll_tls_connect_timeout_dispatch) {
    connect_timeout_closes_and_drains_pending_connect<EpollEventLoop>(_tc, true);
}
TEST(health_probe, iouring_tls_connect_timeout_dispatch) {
    connect_timeout_closes_and_drains_pending_connect<IoUringEventLoop>(_tc, true);
}

TEST(health_probe, epoll_connect_timeout_dispatch) {
    connect_timeout_closes_and_drains_pending_connect<EpollEventLoop>(_tc);
}
TEST(health_probe, iouring_connect_timeout_dispatch) {
    connect_timeout_closes_and_drains_pending_connect<IoUringEventLoop>(_tc);
}

template <typename Loop>
void zero_weight_and_slot_reserve(rut::test::TestCase* _tc) {
    ProbeRig<Loop> rig;
    REQUIRE(rig.init());
    rig.owner.config->upstreams[0].weights[0] = 0;
    CHECK_FALSE(start_health_probe(rig.loop, 0, 0));
    CHECK_FALSE(probe_in_flight(0, 0));
    CHECK_EQ(rig.loop->active_count(), 0u);
    rig.owner.config->upstreams[0].weights[0] = 1;
    Connection* held[64]{};
    for (Connection*& c : held) {
        c = rig.loop->alloc_conn();
        REQUIRE(c);
    }
    CHECK_FALSE(start_health_probe(rig.loop, 0, 0));
    CHECK_FALSE(probe_in_flight(0, 0));
    CHECK_FALSE(backend_ejected(0, 0, 0));
    for (Connection* c : held) rig.loop->free_conn(*c);
    REQUIRE(start_health_probe(rig.loop, 0, 0));
}

template <typename Loop>
void same_address_reload(rut::test::TestCase* _tc) {
    ProbeRig<Loop> rig;
    REQUIRE(rig.init());
    auto& target = rig.owner.config->upstreams[0];
    target.hc_require_initial_success = 1;
    record_active_probe_result(0, 0, true, 0);
    REQUIRE(backend_initially_ready(target, 0, 0));
    REQUIRE(start_health_probe(rig.loop, 0, 0));
    Socket peer;
    char request[512]{};
    REQUIRE(rig.receive_request(peer, request, sizeof(request)));
    rig.owner.config->http_cache_identity = http_cache_config_identity();
    REQUIRE(rig.loop->arm_health_on_config_change());
    CHECK_FALSE(backend_initially_ready(target, 0, 0));
    record_active_probe_result(0, 0, false, 0);
    REQUIRE(rig.respond(peer, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
    CHECK(backend_ejected(0, 0, ~u64{0}));
    CHECK_FALSE(backend_initially_ready(target, 0, 0));
    REQUIRE(start_health_probe(rig.loop, 0, 0));
    Socket next;
    request[0] = '\0';
    REQUIRE(rig.receive_request(next, request, sizeof(request)));
    REQUIRE(rig.respond(next, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
    CHECK_FALSE(backend_ejected(0, 0, 0));
    CHECK(backend_initially_ready(target, 0, 0));
}
template <typename Loop>
void sweep_respects_disabled_interval_and_drain(rut::test::TestCase* _tc) {
    ProbeRig<Loop> rig;
    REQUIRE(rig.init());
    rig.owner.config->upstreams[0].hc_interval_ms = 10000;
    rig.owner.config->upstreams[0].weights[0] = 0;
    rig.loop->health_probe_deadline_ns[0] = 0;
    rig.loop->sweep_health_probes();
    CHECK(rig.loop->health_probe_deadline_ns[0] > monotonic_ns());
    CHECK_EQ(rig.loop->active_count(), 0u);
    CHECK_FALSE(probe_in_flight(0, 0));
    rig.owner.config->upstreams[0].weights[0] = 1;
    rig.loop->drain(1);
    rig.loop->health_probe_deadline_ns[0] = 0;
    rig.loop->sweep_health_probes();
    CHECK_EQ(rig.loop->active_count(), 0u);
    CHECK_FALSE(probe_in_flight(0, 0));
}

template <typename Loop>
void tcp_health_and_recovery(rut::test::TestCase* _tc) {
    ProbeRig<Loop> rig;
    REQUIRE(rig.init());
    REQUIRE(rig.owner.config->set_upstream_health_check(
        0, nullptr, 0, 1000, 0, {2, 2}, ActiveHealthType::Tcp, 1000, {}, {}, true));
    const u32 kFreeSlots = rig.loop->free_conn_slots();
    ::close(rig.listener.fd);
    rig.listener.fd = -1;
    for (const auto i : ::safecpp::checked_index_range<2>::constant<2>()) {
        REQUIRE(start_health_probe(rig.loop, 0, 0));
        REQUIRE(rig.until([&] { return !probe_in_flight(0, 0); }));
        CHECK_EQ(backend_ejected(0, 0, ~u64{0}), i.to<unsigned>() == 1);
        CHECK_EQ(rig.loop->free_conn_slots(), kFreeSlots);
    }
    rig.listener.fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    REQUIRE(rig.listener.fd >= 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(rig.port);
    REQUIRE_EQ(bind(rig.listener.fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)), 0);
    REQUIRE_EQ(listen(rig.listener.fd, 16), 0);
    // TCP probes deliberately do not instantiate upstream TLS or HTTP/2 state.
    rig.owner.config->upstreams[0].tls.enabled = true;
    for (const auto i : ::safecpp::checked_index_range<2>::constant<2>()) {
        rig.owner.config->upstreams[0].http2 = i.to<unsigned>() == 1;
        REQUIRE(start_health_probe(rig.loop, 0, 0));
        Connection* probe = rig.probe();
        REQUIRE(probe);
        CHECK(probe->health_probe_tcp);
        CHECK_EQ(probe->recv_buf.len(), 0u);
        CHECK_EQ(probe->upstream_recv_slice.data(), nullptr);
        CHECK_FALSE(probe->h1_tls_transport);
        CHECK(probe->h2.empty());
        Socket peer;
        REQUIRE(rig.until([&] {
            if (peer.fd < 0)
                peer.fd = accept4(rig.listener.fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
            return peer.fd >= 0 && !probe_in_flight(0, 0);
        }));
        char data[64]{};
        CHECK_EQ(recv(peer.fd, data, sizeof(data), MSG_DONTWAIT), 0);  // EOF, no application bytes
        CHECK_EQ(backend_ejected(0, 0, 0), i.to<unsigned>() == 0);
        CHECK_EQ(backend_initially_ready(rig.owner.config->upstreams[0], 0, 0),
                 i.to<unsigned>() == 1);
        CHECK_EQ(rig.loop->free_conn_slots(), kFreeSlots);
    }
    CHECK_EQ(rig.loop->active_count(), 0u);
    CHECK_EQ(rig.metrics.connections_total, 0u);
    CHECK_EQ(rig.metrics.connections_closed, 0u);
    CHECK_EQ(rig.metrics.requests_total, 0u);
}

template <typename Loop>
void tcp_pending_timeout_and_reload(rut::test::TestCase* _tc) {
    ProbeRig<Loop> rig;
    REQUIRE(rig.init());
    rig.loop->upstream_timeout = 30;
    REQUIRE(rig.owner.config->set_upstream_health_check(
        0, nullptr, 0, 1000, 0, {}, ActiveHealthType::Tcp, 1000));
    const u32 kFreeSlots = rig.loop->free_conn_slots();
    REQUIRE(start_health_probe(rig.loop, 0, 0));
    REQUIRE(rig.probe());
    // Expire before polling the queued Connect: late successful completion must
    // drain rather than restore health or release the guard twice.
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<2>::constant<2>())
        rig.loop->dispatch({0, 1, 0, 0, IoEventType::Timeout, 0});
    CHECK(backend_ejected(0, 0, ~u64{0}));
    REQUIRE(rig.until([&] { return !probe_in_flight(0, 0); }));
    CHECK(backend_ejected(0, 0, ~u64{0}));
    CHECK_EQ(rig.loop->free_conn_slots(), kFreeSlots);
    REQUIRE(start_health_probe(rig.loop, 0, 0));
    rig.owner.config->http_cache_identity = http_cache_config_identity();
    REQUIRE(rig.loop->arm_health_on_config_change());
    record_active_probe_result(0, 0, false, 0);
    REQUIRE(rig.until([&] { return !probe_in_flight(0, 0); }));
    CHECK(backend_ejected(0, 0, ~u64{0}));  // old success ignored at same config address
    CHECK_EQ(rig.loop->free_conn_slots(), kFreeSlots);
    REQUIRE(start_health_probe(rig.loop, 0, 0));
    rig.loop->force_close_all();
    REQUIRE(rig.until([&] { return !probe_in_flight(0, 0); }));
    CHECK_EQ(rig.loop->free_conn_slots(), kFreeSlots);
    CHECK_EQ(rig.metrics.connections_closed, 0u);
}

template <typename Loop>
void explicit_http_probe_timeout(rut::test::TestCase* _tc) {
    ProbeRig<Loop> rig;
    REQUIRE(rig.init());
    rig.loop->upstream_timeout = 30;
    REQUIRE(rig.owner.config->set_upstream_health_check(
        0, "/healthz", 8, 1000, 200, {}, ActiveHealthType::Http, 1000));
    REQUIRE(start_health_probe(rig.loop, 0, 0));
    Socket peer;
    char request[512]{};
    REQUIRE(rig.receive_request(peer, request, sizeof(request)));
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<2>::constant<2>())
        rig.loop->dispatch({0, 1, 0, 0, IoEventType::Timeout, 0});
    CHECK(backend_ejected(0, 0, ~u64{0}));
    REQUIRE(rig.until([&] { return !probe_in_flight(0, 0); }));
    CHECK_EQ(rig.loop->active_count(), 0u);
}

template <typename Loop>
void tcp_mode_survives_destroyed_configuration(rut::test::TestCase* _tc) {
    rut::test::RouteConfigFixture next;
    REQUIRE(next.config);
    ProbeRig<Loop> rig;
    REQUIRE(rig.init());
    REQUIRE(rig.owner.config->set_upstream_health_check(
        0, nullptr, 0, 1000, 0, {}, ActiveHealthType::Tcp, 1000));
    REQUIRE(next.config->add_upstream("api", 0x7f000001u, rig.port));
    REQUIRE(next.config->set_upstream_health_check(0, "/next", 5, 1000, 200));
    const u32 kFreeSlots = rig.loop->free_conn_slots();
    REQUIRE(start_health_probe(rig.loop, 0, 0));
    REQUIRE(rig.probe());
    CHECK(rig.probe()->health_probe_tcp);
    rig.active = PinnedConfigSlot::borrowed(next.config);
    rig.owner.config->~RouteConfig();
    rig.owner.config = nullptr;
    rig.owner.arena.destroy();
    REQUIRE(rig.loop->arm_health_on_config_change());
    record_active_probe_result(0, 0, false, 0);
    Socket peer;
    REQUIRE(rig.until([&] {
        if (peer.fd < 0)
            peer.fd = accept4(rig.listener.fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
        return peer.fd >= 0 && !probe_in_flight(0, 0);
    }));
    char data[16]{};
    CHECK_EQ(recv(peer.fd, data, sizeof(data), MSG_DONTWAIT), 0);
    CHECK(backend_ejected(0, 0, ~u64{0}));  // never apply old TCP success to the HTTP replacement
    CHECK_EQ(rig.loop->free_conn_slots(), kFreeSlots);
    CHECK_EQ(rig.metrics.connections_closed, 0u);
}

}  // namespace

namespace rut::detail {
bool test_fail_iouring_submit(u8 operation) noexcept {
    return fail_connect_submit && operation == kTestIoUringConnectSubmit;
}
}  // namespace rut::detail

TEST(health_probe, epoll_health_and_recovery) {
    health_and_recovery<EpollEventLoop>(_tc);
}
TEST(health_probe, iouring_health_and_recovery) {
    health_and_recovery<IoUringEventLoop>(_tc);
}
TEST(health_probe, epoll_health_thresholds) {
    health_thresholds<EpollEventLoop>(_tc);
}
TEST(health_probe, iouring_health_thresholds) {
    health_thresholds<IoUringEventLoop>(_tc);
}
TEST(health_probe, epoll_timeout_and_reclaim) {
    timeout_and_reclaim<EpollEventLoop>(_tc);
}
TEST(health_probe, iouring_timeout_and_reclaim) {
    timeout_and_reclaim<IoUringEventLoop>(_tc);
}
TEST(health_probe, epoll_zero_weight_and_slot_reserve) {
    zero_weight_and_slot_reserve<EpollEventLoop>(_tc);
}
TEST(health_probe, iouring_zero_weight_and_slot_reserve) {
    zero_weight_and_slot_reserve<IoUringEventLoop>(_tc);
}
TEST(health_probe, epoll_same_address_reload) {
    same_address_reload<EpollEventLoop>(_tc);
}
TEST(health_probe, iouring_same_address_reload) {
    same_address_reload<IoUringEventLoop>(_tc);
}

TEST(health_probe, iouring_queue_capacity_tracks_only_accepted_submissions) {
    IoUringBackend backend{};
    CHECK_EQ(backend.sq_available(), 0u);
    using Count = IoUringBackend::SubmissionCount;
    Count head = UINT32_MAX;
    Count tail = head;
    Count mask = 3;
    Count indices[4]{};
    io_uring_sqe entries[4]{};
    backend.sq_head = &head;
    backend.sq_tail = &tail;
    backend.sq_ring_mask = &mask;
    backend.sq_ring_entries = 4;
    backend.sq_array = indices;
    backend.sq_entries = entries;
    backend.connection_capacity = 2;

    // Cross the cursor wrap with two staged operations and no kernel ring.
    REQUIRE(backend.add_recv(10, 0));
    REQUIRE(backend.add_recv(11, 1));
    CHECK_FALSE(backend.add_recv(12, 2));
    CHECK_EQ(tail, 1u);
    CHECK_EQ(backend.pending, 2u);
    CHECK_EQ(backend.sq_available(), 2u);
    CHECK(backend.test_flush_pending_nonblocking([] { return 0; }));
    CHECK_EQ(backend.pending, 2u);
    CHECK(backend.test_flush_pending_nonblocking([] { return 1; }));
    CHECK_EQ(head, 0u);
    CHECK_EQ(backend.pending, 1u);
    CHECK_EQ(backend.sq_available(), 3u);
    CHECK_FALSE(backend.test_flush_pending_nonblocking([] { return -EINTR; }));
    CHECK_EQ(backend.failure_code(), 0);
    CHECK_EQ(backend.pending, 1u);
    CHECK_FALSE(backend.test_flush_pending_nonblocking([] { return 2; }));
    CHECK_EQ(backend.failure_code(), EPROTO);
    CHECK_EQ(head, 0u);
    CHECK_EQ(backend.pending, 1u);
    CHECK_EQ(backend.sq_available(), 3u);
}

TEST(health_probe, iouring_submit_failure_and_queue_budget) {
    ProbeRig<IoUringEventLoop> rig;
    REQUIRE(rig.init());
    const u32 kFreeSlots = rig.loop->free_conn_slots();
    auto& target = rig.owner.config->upstreams[0];
    target.hc_unhealthy_interval_ms = 1000;
    rig.loop->health_probe_last_issue_ns[0][0] = 0;
    fail_connect_submit = true;
    rig.loop->sweep_health_probes();
    CHECK_EQ(rig.loop->health_probe_last_issue_ns[0][0], 0u);
    CHECK_FALSE(rig.loop->health_probe_issued[0][0]);
    fail_connect_submit = false;
    CHECK_FALSE(probe_in_flight(0, 0));
    CHECK_FALSE(backend_ejected(0, 0, 0));
    CHECK_EQ(rig.loop->free_conn_slots(), kFreeSlots);
    auto& backend = rig.loop->backend;
    const u32 kTail = *backend.sq_tail;
    decltype(backend.sq_ring_entries) filled = 0;
    REQUIRE(!sub_overflow(backend.sq_ring_entries, 8u, &filled));
    *backend.sq_tail = wrap_seq<RingSeqTag>(*backend.sq_head).next(filled).raw();
    const u32 kBudget = rig.loop->health_probe_issue_budget();
    *backend.sq_tail = kTail;
    CHECK_EQ(kBudget, 0u);
    CHECK_EQ(rig.loop->active_count(), 0u);
}

TEST(health_probe, iouring_cancel_retries_after_sq_pressure) {
    ProbeRig<IoUringEventLoop> rig;
    REQUIRE(rig.init());
    REQUIRE(start_health_probe(rig.loop, 0, 0));
    Socket peer;
    char request[512]{};
    REQUIRE(rig.receive_request(peer, request, sizeof(request)));
    REQUIRE(rig.until([&] { return rig.probe() && rig.probe()->upstream_recv_armed; }));
    rig.pump();  // Submit the pending recv before injecting queue pressure.
    Connection* probe = rig.probe();
    REQUIRE(probe);
    auto& backend = rig.loop->backend;
    REQUIRE(backend.pending == 0);
    const u32 kOriginalTail = *backend.sq_tail;
    *backend.sq_tail = wrap_seq<RingSeqTag>(*backend.sq_head).next(backend.sq_ring_entries).raw();
    backend.disable_full_sq_flush = true;
    rig.loop->free_health_probe(*probe);
    backend.disable_full_sq_flush = false;
    *backend.sq_tail = kOriginalTail;
    CHECK(probe_in_flight(0, 0));
    CHECK(probe->upstream_recv_slice.data() != nullptr);
    CHECK_EQ(probe->upstream_retirement_cancel_retry, kUpstreamOpRecv);
    CHECK_EQ(rig.loop->upstream_retirement_retry_count, 1u);
    CHECK_FALSE(start_health_probe(rig.loop, 0, 0));
    REQUIRE(rig.until([&] { return !probe_in_flight(0, 0); }));
    CHECK_EQ(rig.loop->upstream_retirement_retry_count, 0u);
    CHECK_EQ(rig.loop->active_count(), 0u);
    CHECK_EQ(backend.failure_code(), 0);
    CHECK_FALSE(backend_ejected(0, 0, 0));
}

TEST(health_probe, iouring_connect_address_survives_retired_config) {
    rut::test::RouteConfigFixture next_owner;
    REQUIRE(next_owner.config);
    ProbeRig<IoUringEventLoop> rig;
    REQUIRE(rig.init());
    REQUIRE(next_owner.config->add_upstream("api", 0x7f000001u, rig.port));
    REQUIRE(next_owner.config->set_upstream_health_check(0, "/next", 5, 1000, 200));
    REQUIRE(start_health_probe(rig.loop, 0, 0));
    const Connection* probe = rig.probe();
    REQUIRE(probe);
    const auto* address = reinterpret_cast<const sockaddr_in*>(probe->send_buf.data());
    CHECK_EQ(ntohs(address->sin_port), rig.port);
    rig.active = PinnedConfigSlot::borrowed(next_owner.config);
    rig.owner.config->~RouteConfig();
    rig.owner.config = nullptr;
    rig.owner.arena.destroy();
    REQUIRE(rig.loop->arm_health_on_config_change());
    record_active_probe_result(0, 0, false, 0);
    Socket peer;
    char request[512]{};
    REQUIRE(rig.receive_request(peer, request, sizeof(request)));
    CHECK(strstr(request, "GET /healthz HTTP/1.1") != nullptr);
    REQUIRE(rig.respond(peer, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
    CHECK(backend_ejected(0, 0, ~u64{0}));
    CHECK_EQ(rig.loop->active_count(), 0u);
}

TEST(health_probe, epoll_sweep_respects_disabled_interval_and_drain) {
    sweep_respects_disabled_interval_and_drain<EpollEventLoop>(_tc);
}
TEST(health_probe, iouring_sweep_respects_disabled_interval_and_drain) {
    sweep_respects_disabled_interval_and_drain<IoUringEventLoop>(_tc);
}

TEST(health_probe, epoll_tcp_health_and_recovery) {
    tcp_health_and_recovery<EpollEventLoop>(_tc);
}
TEST(health_probe, iouring_tcp_health_and_recovery) {
    tcp_health_and_recovery<IoUringEventLoop>(_tc);
}
TEST(health_probe, epoll_tcp_pending_timeout_and_reload) {
    tcp_pending_timeout_and_reload<EpollEventLoop>(_tc);
}
TEST(health_probe, iouring_tcp_pending_timeout_and_reload) {
    tcp_pending_timeout_and_reload<IoUringEventLoop>(_tc);
}
TEST(health_probe, epoll_explicit_http_probe_timeout) {
    explicit_http_probe_timeout<EpollEventLoop>(_tc);
}
TEST(health_probe, iouring_explicit_http_probe_timeout) {
    explicit_http_probe_timeout<IoUringEventLoop>(_tc);
}

TEST(health_probe, public_health_api_rejects_ambiguous_or_invalid_modes) {
    rut::test::RouteConfigFixture owner;
    REQUIRE(owner.config);
    auto& cfg = *owner.config;
    REQUIRE(cfg.add_upstream("api", 0x7f000001, 9001));
    CHECK_FALSE(cfg.set_upstream_health_check(0, "/", 1, 1000, 0, {}, ActiveHealthType::Tcp));
    CHECK_FALSE(cfg.set_upstream_health_check(0, nullptr, 0, 1000, 200, {}, ActiveHealthType::Tcp));
    CHECK_FALSE(cfg.set_upstream_health_check(
        0, nullptr, 0, 1000, 0, {}, static_cast<ActiveHealthType>(255)));
    CHECK_FALSE(
        cfg.set_upstream_health_check(0, "/", 1, 1000, 200, {}, ActiveHealthType::Http, 1500));
    CHECK_FALSE(
        cfg.set_upstream_health_check(0, "/", 1, 1000, 200, {}, ActiveHealthType::Http, 61000));
    CHECK_FALSE(cfg.set_upstream_health_check(
        0, "/", 1, 1000, 200, {}, ActiveHealthType::Http, 0xffffffffu));
    CHECK_FALSE(cfg.set_upstream_health_check(
        0, nullptr, 0, 1000, 0, {}, ActiveHealthType::Tcp, 0, {"tenant", 6}));
    CHECK_FALSE(cfg.set_upstream_health_check(
        0, "/", 1, 1000, 200, {}, ActiveHealthType::Http, 0, {"bad,host", 8}));
    CHECK_FALSE(cfg.set_upstream_health_check(
        0, "/", 1, 0, 200, {}, ActiveHealthType::Http, 0, {}, {}, false, 1000));
    auto& passive = cfg.upstreams[0].passive_health;
    passive.enabled = true;
    passive.tcp_failures = 1;
    passive.successes = 1;
    passive.healthy_statuses[0] = 1;
    CHECK_FALSE(cfg.set_upstream_health_check(
        0, "/", 1, 0, 200, {}, ActiveHealthType::Http, 0, {}, {}, true, 1000));
    CHECK_FALSE(cfg.set_upstream_health_check(
        0, "/", 1, 0, 200, {}, ActiveHealthType::Http, 0, {}, {}, false, 0));
    CHECK(cfg.set_upstream_health_check(
        0, "/", 1, 0, 200, {}, ActiveHealthType::Http, 0, {}, {}, false, 1000));
    cfg.upstreams[0].hc_enabled = false;
    CHECK_FALSE(cfg.upstreams[0].hc_enabled);
    cfg.upstreams[0].http2 = true;
    CHECK_FALSE(cfg.set_upstream_health_check(0, "/", 1, 1000, 200));
    CHECK(cfg.set_upstream_health_check(0, nullptr, 0, 1000, 0, {}, ActiveHealthType::Tcp, 60000));
    CHECK_EQ(cfg.upstreams[0].hc_type, ActiveHealthType::Tcp);
    CHECK_EQ(cfg.upstreams[0].hc_timeout_ms, 60000u);
}

TEST(health_probe, epoll_tcp_mode_survives_destroyed_configuration) {
    tcp_mode_survives_destroyed_configuration<EpollEventLoop>(_tc);
}
TEST(health_probe, iouring_tcp_mode_survives_destroyed_configuration) {
    tcp_mode_survives_destroyed_configuration<IoUringEventLoop>(_tc);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}

TEST(health_probe, iouring_tls_guard_survives_transport_reclaim) {
    ProbeRig<IoUringEventLoop> rig;
    REQUIRE(rig.init());
    Connection owner{};
    owner.is_health_probe = true;
    owner.upstream_idx = 0;
    owner.upstream_backend_idx = 0;
    set_probe_in_flight(0, 0, true);
    Connection* transport = rig.loop->alloc_conn();
    REQUIRE(transport != nullptr);
    const u32 id = transport->id;
    h1_tls_transfer_probe_guard(owner, *transport);
    release_health_probe_guard(owner);
    CHECK(probe_in_flight(0, 0));
    // Model an outstanding transport CQE: free_conn must retain the guard in
    // its deferred slot until that CQE is accounted and the slot is reclaimed.
    transport->pending_ops = 1;
    rig.loop->free_conn(*transport);
    CHECK(probe_in_flight(0, 0));
    CHECK_FALSE(start_health_probe(rig.loop, 0, 0));
    rig.loop->conns[id].pending_ops = 0;
    rig.loop->reclaim_pending();
    CHECK_FALSE(probe_in_flight(0, 0));
}

TEST(health_probe, tls_transport_close_transfers_guard_before_owner_callback) {
    ProbeRig<EpollEventLoop> rig;
    REQUIRE(rig.init());
    Connection* owner = rig.loop->alloc_conn();
    Connection* transport = rig.loop->alloc_conn();
    REQUIRE(owner != nullptr);
    REQUIRE(transport != nullptr);
    owner->is_health_probe = true;
    owner->upstream_idx = 0;
    owner->upstream_backend_idx = 0;
    owner->on_upstream_send = [](void*, Connection& c, IoEvent) { release_health_probe_guard(c); };
    set_probe_in_flight(0, 0, true);
    SliceLease state_lease = rig.loop->pool.alloc_lease();
    REQUIRE(state_lease);
    auto* state = state_lease.as<H1TlsUpstream>();
    *state = {};
    state->owner_handle = rig.loop->conn_handle_of(*owner);
    state->transport_handle = rig.loop->conn_handle_of(*transport);
    owner->h1_tls_upstream = state->transport_handle;
    transport->h1_tls_transport.store_into_empty(state_lease.transfer());
    h1_tls_closed<EpollEventLoop>(rig.loop, *transport);
    CHECK(probe_in_flight(0, 0));
    CHECK(transport->health_probe_guard_inherited);
    release_health_probe_guard(*transport);
    CHECK_FALSE(probe_in_flight(0, 0));
    rig.loop->free_conn(*transport);
    rig.loop->free_conn(*owner);
}

TEST(health_probe, iouring_tls_detach_keeps_guard_until_recv_cancel_drains) {
    ProbeRig<IoUringEventLoop> rig;
    REQUIRE(rig.init());
    auto& up = rig.owner.config->upstreams[0];
    up.hc_concurrency = 1;
    up.addr_count = 2;
    up.addrs[1] = up.addrs[0];
    up.weights[1] = 1;
    rig.loop->health_probe_last_issue_ns[0][1] = 0;
    i32 sockets[2];
    REQUIRE_EQ(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sockets), 0);
    Socket peer;
    peer.fd = sockets[1];
    Connection* owner = rig.loop->alloc_conn();
    REQUIRE(owner != nullptr);
    owner->is_health_probe = true;
    owner->upstream_idx = 0;
    owner->upstream_backend_idx = 0;
    Connection* transport = rig.loop->alloc_conn();
    REQUIRE(transport != nullptr);
    transport->fd = sockets[0];
    SliceLease state_lease = rig.loop->pool.alloc_lease();
    REQUIRE(state_lease);
    auto* state = state_lease.as<H1TlsUpstream>();
    *state = {};
    state->owner_handle = rig.loop->conn_handle_of(*owner);
    state->transport_handle = rig.loop->conn_handle_of(*transport);
    owner->h1_tls_upstream = state->transport_handle;
    transport->h1_tls_transport.store_into_empty(state_lease.transfer());
    transport->on_close = &h1_tls_closed<IoUringEventLoop>;
    set_probe_in_flight(0, 0, true);
    REQUIRE(rig.loop->submit_recv(*transport));
    rig.pump();  // Submit the receive before detach requests its cancellation.
    REQUIRE(transport->pending_ops > 0);
    h1_tls_detach(rig.loop, *owner);
    release_health_probe_guard(*owner);
    rig.loop->free_conn(*owner);
    CHECK(probe_in_flight(0, 0));
    CHECK_FALSE(start_health_probe(rig.loop, 0, 0));
    rig.loop->sweep_health_probes();
    CHECK_FALSE(probe_in_flight(0, 1));
    REQUIRE(rig.until([&] { return !probe_in_flight(0, 0); }));
    CHECK_EQ(rig.loop->active_count(), 0u);
    rig.loop->sweep_health_probes();
    CHECK(probe_in_flight(0, 1));
}

struct ProbeTlsPeer {
    i32 listener = -1;
    SSL_CTX* ctx = nullptr;
    pthread_t thread{};
    bool started = false;
    char sni[254]{};
    char request[512]{};
    bool start(i32 fd) {
        listener = fd;
        ctx = SSL_CTX_new(TLS_server_method());
        if (!ctx ||
            SSL_CTX_use_certificate_chain_file(ctx, RUT_TLS_FIXTURES "/localhost_cert.pem") != 1 ||
            SSL_CTX_use_PrivateKey_file(
                ctx, RUT_TLS_FIXTURES "/localhost_key.pem", SSL_FILETYPE_PEM) != 1)
            return false;
        started = pthread_create(&thread, nullptr, run, this) == 0;
        return started;
    }
    static void* run(void* arg) {
        auto& self = *static_cast<ProbeTlsPeer*>(arg);
        pollfd event{self.listener, POLLIN, 0};
        if (poll(&event, 1, 3000) <= 0) return nullptr;
        const i32 fd = accept(self.listener, nullptr, nullptr);
        if (fd < 0) return nullptr;
        timeval timeout{3, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
        SSL* ssl = SSL_new(self.ctx);
        if (ssl && SSL_set_fd(ssl, fd) == 1 && SSL_accept(ssl) == 1) {
            const char* name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
            if (name) snprintf(self.sni, sizeof(self.sni), "%s", name);
            if (SSL_read(ssl, self.request, sizeof(self.request) - 1) > 0) {
                static constexpr char response[] = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
                (void)SSL_write(ssl, response, sizeof(response) - 1);
            }
        }
        if (ssl) SSL_free(ssl);
        close(fd);
        return nullptr;
    }
    void join() {
        if (started) {
            pthread_join(thread, nullptr);
            started = false;
        }
    }
    ~ProbeTlsPeer() {
        join();
        if (ctx) SSL_CTX_free(ctx);
    }
};

template <typename Loop>
void tls_probe_identity_verification(rut::test::TestCase* _tc, bool mismatch) {
    ProbeRig<Loop> rig;
    REQUIRE(rig.init());
    auto& target = rig.owner.config->upstreams[0];
    target.tls.enabled = true;
    strcpy(target.tls.ca, RUT_TLS_FIXTURES "/localhost_cert.pem");
    strcpy(target.tls.server_name, "business.example");
    const char* name = mismatch ? "wrong.example" : "localhost";
    strcpy(target.hc_https_sni, name);
    target.hc_https_sni_len = static_cast<u32>(strlen(name));
    ProbeTlsPeer peer;
    REQUIRE(peer.start(rig.listener.fd));
    REQUIRE(start_health_probe(rig.loop, 0, 0));
    REQUIRE(rig.until([&] { return !probe_in_flight(0, 0); }));
    peer.join();
    CHECK_EQ(backend_ejected(0, 0, ~u64{0}), mismatch);
    if (!mismatch) {
        CHECK_EQ(strcmp(peer.sni, "localhost"), 0);
        CHECK(strstr(peer.request, "Host: 127.0.0.1:") != nullptr);
        CHECK_EQ(strcmp(target.tls.server_name, "business.example"), 0);
    }
}
TEST(health_probe, epoll_tls_probe_identity_verification) {
    tls_probe_identity_verification<EpollEventLoop>(_tc, false);
    tls_probe_identity_verification<EpollEventLoop>(_tc, true);
}
TEST(health_probe, iouring_tls_probe_identity_verification) {
    tls_probe_identity_verification<IoUringEventLoop>(_tc, false);
    tls_probe_identity_verification<IoUringEventLoop>(_tc, true);
}

template <typename Loop>
void tls_probe_identity_snapshot(rut::test::TestCase* _tc) {
    ProbeRig<Loop> rig;
    REQUIRE(rig.init());
    auto& target = rig.owner.config->upstreams[0];
    target.tls.enabled = true;
    strcpy(target.tls.ca, RUT_TLS_FIXTURES "/localhost_cert.pem");
    strcpy(target.tls.server_name, "business.example");
    strcpy(target.hc_https_sni, "localhost");
    target.hc_https_sni_len = 9;
    REQUIRE(start_health_probe(rig.loop, 0, 0));
    REQUIRE(rig.until([&] { return rig.probe() && rig.probe()->h1_tls_upstream; }));
    auto* probe_state = h1_tls_owner_state(rig.loop, *rig.probe());
    REQUIRE(probe_state != nullptr);
    CHECK_EQ(strcmp(probe_state->tls_spec.server_name, "localhost"), 0);
    CHECK_EQ(strcmp(target.tls.server_name, "business.example"), 0);
    rig.loop->force_close_all();
}

TEST(health_probe, epoll_tls_probe_identity_snapshot) {
    tls_probe_identity_snapshot<EpollEventLoop>(_tc);
}
TEST(health_probe, iouring_tls_probe_identity_snapshot) {
    tls_probe_identity_snapshot<IoUringEventLoop>(_tc);
}

template <typename Loop>
void tls_reload_during_handshake(rut::test::TestCase* _tc) {
    ProbeRig<Loop> rig;
    REQUIRE(rig.init());
    auto& tls = rig.owner.config->upstreams[0].tls;
    tls.enabled = true;
    static constexpr char kCa[] = RUT_TLS_FIXTURES "/localhost_cert.pem";
    static constexpr char kName[] = "localhost";
    static_assert(sizeof(kCa) <= sizeof(tls.ca));
    __builtin_memcpy(tls.ca, kCa, sizeof(kCa));
    static_assert(sizeof(kName) <= sizeof(tls.server_name));
    __builtin_memcpy(tls.server_name, kName, sizeof(kName));
    REQUIRE(start_health_probe(rig.loop, 0, 0));
    Socket peer;
    REQUIRE(rig.until([&] {
        peer.fd = accept4(rig.listener.fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
        return peer.fd >= 0;
    }));
    REQUIRE(rig.until([&] { return rig.probe() && rig.probe()->h1_tls_upstream; }));
    // The child is stalled in TLS negotiation. Replace the identity at the
    // same address before disconnecting it, so its failure cannot eject the
    // new target even if the numeric upstream/backend pair is reused.
    rig.owner.config->http_cache_identity = http_cache_config_identity();
    REQUIRE(rig.loop->arm_health_on_config_change());
    ::close(peer.fd);
    peer.fd = -1;
    REQUIRE(rig.until([&] { return !probe_in_flight(0, 0); }));
    CHECK_FALSE(backend_ejected(0, 0, ~u64{0}));
    CHECK_EQ(rig.loop->active_count(), 0u);

    REQUIRE(start_health_probe(rig.loop, 0, 0));
    REQUIRE(rig.until([&] {
        peer.fd = accept4(rig.listener.fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
        return peer.fd >= 0;
    }));
    REQUIRE(rig.until([&] { return rig.probe() && rig.probe()->h1_tls_upstream; }));
    rig.loop->force_close_all();
    REQUIRE(rig.until([&] { return !probe_in_flight(0, 0); }));
    CHECK_EQ(rig.loop->active_count(), 0u);
    CHECK_EQ(rig.metrics.connections_closed, 0u);
}

TEST(health_probe, epoll_tls_reload_during_handshake) {
    tls_reload_during_handshake<EpollEventLoop>(_tc);
}
TEST(health_probe, iouring_tls_reload_during_handshake) {
    tls_reload_during_handshake<IoUringEventLoop>(_tc);
}

template <typename Loop>
void tls_probe_slot_reserve(rut::test::TestCase* _tc) {
    ProbeRig<Loop> rig;
    REQUIRE(rig.init());
    auto& tls = rig.owner.config->upstreams[0].tls;
    tls.enabled = true;
    static constexpr char kCa[] = RUT_TLS_FIXTURES "/localhost_cert.pem";
    static constexpr char kName[] = "localhost";
    static_assert(sizeof(kCa) <= sizeof(tls.ca));
    __builtin_memcpy(tls.ca, kCa, sizeof(kCa));
    static_assert(sizeof(kName) <= sizeof(tls.server_name));
    __builtin_memcpy(tls.server_name, kName, sizeof(kName));
    Connection* held[63]{};
    for (Connection*& c : held) {
        c = rig.loop->alloc_conn();
        REQUIRE(c);
    }
    CHECK_EQ(rig.loop->free_conn_slots(), 65u);
    CHECK_FALSE(start_health_probe(rig.loop, 0, 0));
    CHECK_FALSE(probe_in_flight(0, 0));
    rig.loop->free_conn(*held[0]);
    held[0] = nullptr;
    CHECK_EQ(rig.loop->free_conn_slots(), 66u);
    REQUIRE(start_health_probe(rig.loop, 0, 0));
    rig.loop->force_close_all();
    REQUIRE(rig.until([&] { return !probe_in_flight(0, 0); }));
    for (Connection* c : held)
        if (c) rig.loop->free_conn(*c);
}

TEST(health_probe, epoll_tls_probe_slot_reserve) {
    tls_probe_slot_reserve<EpollEventLoop>(_tc);
}
TEST(health_probe, iouring_tls_probe_slot_reserve) {
    tls_probe_slot_reserve<IoUringEventLoop>(_tc);
}

TEST(health_probes, status_indices_preserve_endpoints) {
    constexpr auto values = [] {
        ActiveHealthStatuses statuses{};
        statuses.words[0] = 1;
        statuses.words[6] = u64{1} << 15;
        return statuses;
    }();
    static_assert(values.contains(200) && values.contains(599));
    static_assert(!values.contains(199) && !values.contains(600));
    CHECK(values.contains(200));
    CHECK(values.contains(599));
    CHECK_FALSE(values.contains(199));
    CHECK_FALSE(values.contains(600));
    CHECK(PassiveHealthPolicy::contains(values.words, 200));
    CHECK(PassiveHealthPolicy::contains(values.words, 599));
    CHECK_FALSE(PassiveHealthPolicy::contains(values.words, 199));
    CHECK_FALSE(PassiveHealthPolicy::contains(values.words, 600));
}

TEST(health_probes, tls_dns_name_boundaries) {
    char name[254]{};
    for (const auto i : ::safecpp::checked_index_range<63>::constant<63>()) name[i.index()] = 'a';
    CHECK(valid_probe_tls_name({name, 63}));
    name[63] = 'a';
    CHECK_FALSE(valid_probe_tls_name({name, 64}));
    name[63] = '.';
    for (::safecpp::range_int<64, 128> i; i < 127; ++i) name[i.index()] = 'b';
    name[127] = '.';
    for (::safecpp::range_int<128, 192> i; i < 191; ++i) name[i.index()] = 'c';
    name[191] = '.';
    for (::safecpp::range_int<192, 254> i; i < 253; ++i) name[i.index()] = 'd';
    CHECK(valid_probe_tls_name({name, 253}));
    name[253] = 'd';
    CHECK_FALSE(valid_probe_tls_name({name, 254}));
    CHECK_FALSE(valid_probe_tls_name(lit_str("-bad.example")));
    CHECK_FALSE(valid_probe_tls_name(lit_str("123.456")));
}

TEST(health_probes, upstream_tls_literal_bounds_and_profile) {
    UpstreamTlsSpec spec{};
    spec.enabled = false;
    __builtin_memset(spec.ca, '\\', sizeof(spec.ca));
    CHECK(valid_upstream_tls(spec));

    spec = {};
    spec.enabled = true;
    __builtin_memcpy(spec.ca, "CA", 3);
    __builtin_memcpy(spec.server_name, "123.456", 8);
    CHECK(valid_upstream_tls(spec));
    CHECK_FALSE(valid_probe_tls_name(lit_str("123.456")));
    __builtin_memset(spec.server_name, 's', sizeof(spec.server_name));
    CHECK_FALSE(valid_upstream_tls(spec));
    __builtin_memcpy(spec.server_name, "123.456", 8);

    __builtin_memset(spec.ca, 'a', sizeof(spec.ca));
    CHECK_FALSE(valid_upstream_tls(spec));
    spec.ca[255] = '\0';
    CHECK(valid_upstream_tls(spec));
    spec.ca[1] = '\n';
    CHECK_FALSE(valid_upstream_tls(spec));
    spec.ca[1] = '\\';
    CHECK_FALSE(valid_upstream_tls(spec));
    spec.ca[1] = 'a';

    spec.cert[0] = 'c';
    CHECK_FALSE(valid_upstream_tls(spec));
    spec.key[0] = 'k';
    CHECK(valid_upstream_tls(spec));
    __builtin_memset(spec.cert, 'c', sizeof(spec.cert));
    CHECK_FALSE(valid_upstream_tls(spec));
    spec.cert[255] = '\0';
    CHECK(valid_upstream_tls(spec));
    __builtin_memset(spec.key, 'k', sizeof(spec.key));
    CHECK_FALSE(valid_upstream_tls(spec));
    spec.key[255] = '\0';
    CHECK(valid_upstream_tls(spec));
    __builtin_memcpy(spec.server_name, "123.456", 8);
    spec.server_name[6] = '/';
    CHECK_FALSE(valid_upstream_tls(spec));
    spec.server_name[0] = '/';
    CHECK_FALSE(valid_upstream_tls(spec));
    __builtin_memset(spec.server_name, 's', 253);
    spec.server_name[253] = '\0';
    CHECK(valid_upstream_tls(spec));
    spec.server_name[252] = '/';
    CHECK_FALSE(valid_upstream_tls(spec));
}

TEST(health_probes, active_status_sets_validate_canonical_bits) {
    ActiveHealthStatuses statuses{};
    statuses.words[(200 - 200) / 64] |= u64{1} << ((200 - 200) % 64);
    statuses.words[(302 - 200) / 64] |= u64{1} << ((302 - 200) % 64);
    CHECK(valid_active_health_check(ActiveHealthType::Http, "/", 1, 1000, 0, {}, 0, statuses));
    CHECK_FALSE(
        valid_active_health_check(ActiveHealthType::Http, "/", 1, 1000, 200, {}, 0, statuses));
    CHECK_FALSE(
        valid_active_health_check(ActiveHealthType::Tcp, nullptr, 0, 1000, 0, {}, 0, statuses));
    statuses.words[6] |= u64{1} << 16;
    CHECK_FALSE(
        valid_active_health_check(ActiveHealthType::Http, "/", 1, 1000, 0, {}, 0, statuses));
    CHECK_FALSE(valid_active_health_check(ActiveHealthType::Http, "/", 1, 1000, 0, {}, 0));
    ActiveHealthStatuses unhealthy{};
    unhealthy.words[(503 - 200) / 64] = u64{1} << ((503 - 200) % 64);
    CHECK(valid_active_health_check(
        ActiveHealthType::Http, "/", 1, 1000, 200, {}, 0, {}, 0, false, false, unhealthy));
    CHECK_FALSE(valid_active_health_check(
        ActiveHealthType::Http, "/", 1, 1000, 503, {}, 0, {}, 0, false, false, unhealthy));
    CHECK_FALSE(valid_active_health_check(
        ActiveHealthType::Http, "/", 1, 1000, 103, {}, 0, {}, 0, false, false, unhealthy));
    unhealthy.words[6] |= u64{1} << 16;
    CHECK_FALSE(valid_active_health_check(
        ActiveHealthType::Http, "/", 1, 1000, 200, {}, 0, {}, 0, false, false, unhealthy));
}

template <typename Loop>
void unhealthy_cadence(rut::test::TestCase* _tc) {
    ProbeRig<Loop> rig;
    REQUIRE(rig.init());
    auto& up = rig.owner.config->upstreams[0];
    up.hc_interval_ms = 10000;
    up.hc_unhealthy_interval_ms = 1000;
    up.addr_count = 2;
    up.addrs[1] = up.addrs[0];
    up.weights[1] = 1;
    record_active_probe_result(0, 1, false, 0);
    BackendHealth* healthy = backend_health(0, 0);
    REQUIRE(healthy);
    healthy->eject_until_us = UINT64_MAX;
    CHECK_FALSE(probe_backend_latched_down(0, 0));
    healthy->passive_down = true;
    CHECK(probe_backend_latched_down(0, 0));
    healthy->passive_down = false;
    const u64 old = test_monotonic_ns_ago(2'000'000'000ull);
    rig.loop->health_probe_last_issue_ns[0][0] = old;
    rig.loop->health_probe_last_issue_ns[0][1] = old;
    // Even a latched-down target's first issue uses the ordinary interval.
    rig.loop->sweep_health_probes();
    CHECK_FALSE(probe_in_flight(0, 0));
    CHECK_FALSE(probe_in_flight(0, 1));
    rig.loop->health_probe_issued[0][0] = true;
    rig.loop->health_probe_issued[0][1] = true;
    rig.loop->sweep_health_probes();
    CHECK_FALSE(probe_in_flight(0, 0));
    CHECK(probe_in_flight(0, 1));
    CHECK_EQ(rig.loop->health_probe_last_issue_ns[0][0], old);
    CHECK(rig.loop->health_probe_last_issue_ns[0][1] > old);
    const u64 issued = rig.loop->health_probe_last_issue_ns[0][1];
    rig.loop->sweep_health_probes();
    CHECK_EQ(rig.loop->health_probe_last_issue_ns[0][1], issued);
    rig.owner.config->http_cache_identity = http_cache_config_identity();
    REQUIRE(rig.loop->arm_health_on_config_change());
    CHECK_FALSE(rig.loop->health_probe_issued[0][1]);
    CHECK(rig.loop->health_probe_last_issue_ns[0][1] >= issued);
}
template <typename Loop>
void recovery_only_cadence(rut::test::TestCase* _tc) {
    ProbeRig<Loop> rig;
    REQUIRE(rig.init());
    auto& up = rig.owner.config->upstreams[0];
    up.hc_interval_ms = 0;
    up.hc_unhealthy_interval_ms = 1000;
    up.hc_thresholds.successes = 2;
    rig.loop->sweep_health_probes();
    CHECK_FALSE(probe_in_flight(0, 0));
    BackendHealth* health = backend_health(0, 0);
    REQUIRE(health);
    up.passive_health.enabled = true;
    up.passive_health.tcp_failures = 1;
    up.passive_health.successes = 1;
    up.passive_health.healthy_statuses[0] = 1;
    record_passive_health_result(0, 0, up.passive_health, PassiveHealthOutcome::TcpFailure);
    REQUIRE(health->passive_down);
    rig.loop->sweep_health_probes();
    REQUIRE(probe_in_flight(0, 0));
    Socket failed;
    char request[512]{};
    REQUIRE(rig.receive_request(failed, request, sizeof(request)));
    REQUIRE(rig.respond(failed, "HTTP/1.1 500 Failed\r\nContent-Length: 0\r\n\r\n"));
    CHECK(health->passive_down);
    rig.loop->health_probe_last_issue_ns[0][0] = test_monotonic_ns_ago(2'000'000'000ull);
    rig.loop->sweep_health_probes();
    REQUIRE(probe_in_flight(0, 0));
    Socket first;
    request[0] = '\0';
    REQUIRE(rig.receive_request(first, request, sizeof(request)));
    REQUIRE(rig.respond(first, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
    CHECK(health->passive_down);
    rig.loop->sweep_health_probes();
    CHECK_FALSE(probe_in_flight(0, 0));
    rig.loop->health_probe_last_issue_ns[0][0] = test_monotonic_ns_ago(2'000'000'000ull);
    rig.loop->sweep_health_probes();
    REQUIRE(probe_in_flight(0, 0));
    Socket second;
    request[0] = '\0';
    REQUIRE(rig.receive_request(second, request, sizeof(request)));
    REQUIRE(rig.respond(second, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
    CHECK_FALSE(health->passive_down);
    record_passive_health_result(0, 0, up.passive_health, PassiveHealthOutcome::TcpFailure);
    REQUIRE(health->passive_down);
    rig.loop->sweep_health_probes();
    CHECK(probe_in_flight(0, 0));
}
TEST(health_probe, epoll_recovery_only_cadence) {
    recovery_only_cadence<EpollEventLoop>(_tc);
}
TEST(health_probe, iouring_recovery_only_cadence) {
    recovery_only_cadence<IoUringEventLoop>(_tc);
}

static bool write_idle_loopback_pair(i32 pair[2]) {
    Socket listener;
    listener.fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listener.fd < 0) return false;
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listener.fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) ||
        listen(listener.fd, 1))
        return false;
    socklen_t len = sizeof(addr);
    if (getsockname(listener.fd, reinterpret_cast<sockaddr*>(&addr), &len)) return false;
    pair[0] = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (pair[0] < 0 || connect(pair[0], reinterpret_cast<sockaddr*>(&addr), sizeof(addr)))
        return false;
    pair[1] = accept4(listener.fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (pair[1] < 0) return false;
    const int flags = fcntl(pair[0], F_GETFL, 0);
    return flags >= 0 && fcntl(pair[0], F_SETFL, flags | O_NONBLOCK) == 0;
}

static constexpr u32 kWriteIdleBodySize = 1024 * 1024;

template <typename Loop>
void write_idle_stalled_body(rut::test::TestCase* _tc,
                             bool reject_retirement = false,
                             bool initial_coalesced = false,
                             bool early_response = false) {
    struct MappedBody {
        void* data = mmap(nullptr,
                          kWriteIdleBodySize,
                          PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS,
                          -1,
                          0);
        ~MappedBody() {
            if (data != MAP_FAILED) munmap(data, kWriteIdleBodySize);
        }
    } body;
    REQUIRE(body.data != MAP_FAILED);
    ProbeRig<Loop> rig;
    REQUIRE(rig.init());
    rig.owner.config->upstreams[0].write_timeout_seconds = 1;
    i32 upstream[2]{-1, -1};
    i32 downstream[2]{-1, -1};
    REQUIRE(write_idle_loopback_pair(upstream));
    REQUIRE(write_idle_loopback_pair(downstream));
    Socket origin;
    origin.fd = upstream[1];
    Socket client;
    client.fd = downstream[1];
    const int small = 4096;
    REQUIRE_EQ(setsockopt(upstream[0], SOL_SOCKET, SO_SNDBUF, &small, sizeof(small)), 0);
    u8 fill[4096]{};
    bool blocked = false;
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<4096>::constant<4096>()) {
        const ssize_t n = send(upstream[0], fill, sizeof(fill), MSG_NOSIGNAL);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            blocked = true;
            break;
        }
        REQUIRE(n > 0);
    }
    REQUIRE(blocked);
    Connection* c = rig.loop->alloc_conn();
    REQUIRE(c);
    c->fd = downstream[0];
    c->upstream_fd = upstream[0];
    c->protocol = ConnProtocol::Http11;
    c->state = ConnState::Proxying;
    c->request_config.set_borrowed(rig.active.config_ptr());
    c->upstream_idx = 0;
    c->upstream_attempts = 1;
    c->req_start_us = monotonic_us();
    c->req_method = static_cast<u8>(LogHttpMethod::Post);
    c->req_body_mode = BodyMode::ContentLength;
    c->req_content_length = initial_coalesced ? kWriteIdleBodySize - 4 : kWriteIdleBodySize;
    c->req_header_end = initial_coalesced ? 4 : 0;
    c->req_initial_send_len = kWriteIdleBodySize;
    c->recv_buf.bind(static_cast<u8*>(body.data), kWriteIdleBodySize);
    c->recv_buf.set_len(kWriteIdleBodySize);
    c->set_slots(nullptr,
                 nullptr,
                 &on_early_upstream_recvd_send_inflight<Loop>,
                 initial_coalesced ? &on_upstream_request_sent<Loop> : &on_request_body_sent<Loop>);
    rig.loop->epoch_enter();
    if constexpr (requires { rig.loop->backend.active_upstream_episode[c->id]; })
        rig.loop->backend.active_upstream_episode[c->id] = c->upstream_episode;
    REQUIRE(rig.loop->submit_send_upstream(*c, c->recv_buf.data(), c->recv_buf.len()));
    REQUIRE(c->upstream_write_idle_armed);
    i64 old = 0;
    u64 old_unsigned = 0;
    REQUIRE_FALSE(__builtin_sub_overflow(monotonic_us(), u64{2'000'000}, &old_unsigned));
    REQUIRE(try_u64_to_i64(old_unsigned, &old));
    c->upstream_write_idle_progress_us = old;
    // Free a bounded part of the origin receive queue and let the backend
    // report a real partial write while the logical send remains outstanding.
    u8 received[65536];
    while (recv(origin.fd, received, sizeof(received), MSG_DONTWAIT) > 0) {
    }
    REQUIRE(rig.until([&] { return c->upstream_write_idle_progress_us > old; }));
    REQUIRE(c->upstream_write_idle_armed);
    CHECK(rig.loop->backend.upstream_send_state[c->id].offset > 0);
    CHECK(rig.loop->backend.upstream_send_state[c->id].remaining > 0);
    rig.loop->timer.remove(c);
    rig.loop->timer.add(c, 0);
    const IoEvent tick{0, 1, 0, 0, IoEventType::Timeout, 0};
    rig.loop->dispatch_batch(&tick, 1);
    CHECK(c->upstream_write_idle_armed);
    CHECK(c->fd >= 0);
    // No further progress: the same outstanding owner must now time out.
    c->upstream_write_idle_progress_us = old;
    if (reject_retirement) c->recv_paused_for_send = true;
    if (early_response) c->proxy_resp_started = true;
    rig.loop->timer.remove(c);
    rig.loop->timer.add(c, 0);
    rig.loop->dispatch_batch(&tick, 1);
    if (reject_retirement || early_response) {
        REQUIRE(rig.until([&] { return rig.loop->active_count() == 0; }));
        char byte = 0;
        CHECK_EQ(recv(client.fd, &byte, 1, MSG_DONTWAIT), 0);
        return;
    }
    char response[256]{};
    u32 used = 0;
    REQUIRE(rig.until([&] {
        size_t remaining = 0;
        if (!sub_overflow(sizeof(response), used, &remaining) && remaining != 0) {
            const ssize_t n = recv(client.fd, response + used, remaining, MSG_DONTWAIT);
            if (n > 0) test::add_test_count(used, n);
        }
        return buf_contains(response, used, "504 Gateway Timeout", 19);
    }));
}

TEST(write_idle, epoll_stalled_body_returns_504) {
    write_idle_stalled_body<EpollEventLoop>(_tc);
}
TEST(write_idle, iouring_stalled_body_returns_504) {
    write_idle_stalled_body<IoUringEventLoop>(_tc);
}
TEST(write_idle, iouring_untransferable_owner_closes_and_drains) {
    write_idle_stalled_body<IoUringEventLoop>(_tc, true);
}
TEST(write_idle, epoll_coalesced_initial_write) {
    write_idle_stalled_body<EpollEventLoop>(_tc, false, true);
}
TEST(write_idle, iouring_coalesced_initial_write) {
    write_idle_stalled_body<IoUringEventLoop>(_tc, false, true);
}
TEST(write_idle, epoll_published_response_closes_without_504) {
    write_idle_stalled_body<EpollEventLoop>(_tc, false, false, true);
}
TEST(write_idle, iouring_published_response_closes_without_504) {
    write_idle_stalled_body<IoUringEventLoop>(_tc, false, false, true);
}

template <typename Loop>
void write_idle_terminal_same_batch(rut::test::TestCase* _tc, bool timeout_first) {
    ProbeRig<Loop> rig;
    REQUIRE(rig.init());
    rig.owner.config->upstreams[0].write_timeout_seconds = 1;
    i32 upstream[2]{-1, -1};
    i32 downstream[2]{-1, -1};
    REQUIRE(write_idle_loopback_pair(upstream));
    REQUIRE(write_idle_loopback_pair(downstream));
    Socket origin;
    origin.fd = upstream[1];
    Socket client;
    client.fd = downstream[1];
    const int small = 4096;
    REQUIRE_EQ(setsockopt(upstream[0], SOL_SOCKET, SO_SNDBUF, &small, sizeof(small)), 0);
    u8 fill[4096]{};
    bool blocked = false;
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<4096>::constant<4096>()) {
        const ssize_t n = send(upstream[0], fill, sizeof(fill), MSG_NOSIGNAL);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            blocked = true;
            break;
        }
        REQUIRE(n > 0);
    }
    REQUIRE(blocked);
    Connection* c = rig.loop->alloc_conn();
    REQUIRE(c);
    c->fd = downstream[0];
    c->upstream_fd = upstream[0];
    c->protocol = ConnProtocol::Http11;
    c->state = ConnState::Proxying;
    c->request_config.set_borrowed(rig.active.config_ptr());
    c->upstream_idx = 0;
    c->upstream_attempts = 1;
    c->req_start_us = monotonic_us();
    c->req_method = static_cast<u8>(LogHttpMethod::Post);
    c->req_body_mode = BodyMode::ContentLength;
    c->req_content_length = sizeof(fill);
    c->req_initial_send_len = sizeof(fill);
    REQUIRE_EQ(c->recv_buf.write(fill, sizeof(fill)), sizeof(fill));
    REQUIRE(rig.loop->alloc_upstream_buf(*c));
    c->set_slots(nullptr,
                 nullptr,
                 &on_early_upstream_recvd_send_inflight<Loop>,
                 &on_request_body_sent<Loop>);
    rig.loop->epoch_enter();
    if constexpr (requires { rig.loop->backend.active_upstream_episode[c->id]; })
        rig.loop->backend.active_upstream_episode[c->id] = c->upstream_episode;
    REQUIRE(rig.loop->submit_send_upstream(*c, c->recv_buf.data(), c->recv_buf.len()));
    REQUIRE(c->upstream_write_idle_armed);
    u8 received[65536];
    IoEvent events[32]{};
    IoEvent terminal{};
    bool found = false;
    for (::safecpp::range_int<0, 3001> tries; tries < 3000 && !found; ++tries) {
        while (recv(origin.fd, received, sizeof(received), MSG_DONTWAIT) > 0) {
        }
        const u32 count =
            rig.loop->backend.wait(events, 32, rig.loop->conns, rig.initialized_slots(), 0);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i) {
            if (events[i.index()].type == IoEventType::UpstreamSend &&
                events[i.index()].conn_id == c->id && events[i.index()].result > 0) {
                terminal = events[i.index()];
                found = true;
            } else if (events[i.index()].type != IoEventType::Timeout) {
                rig.loop->dispatch(events[i.index()]);
            }
        }
        if (!found) usleep(1000);
    }
    REQUIRE(found);
    i64 old = 0;
    u64 old_unsigned = 0;
    REQUIRE_FALSE(__builtin_sub_overflow(monotonic_us(), u64{2'000'000}, &old_unsigned));
    REQUIRE(try_u64_to_i64(old_unsigned, &old));
    c->upstream_write_idle_progress_us = old;
    rig.loop->timer.remove(c);
    rig.loop->timer.add(c, 0);
    const IoEvent tick{0, 1, 0, 0, IoEventType::Timeout, 0};
    const IoEvent batch[] = {timeout_first ? tick : terminal, timeout_first ? terminal : tick};
    rig.loop->dispatch_batch(batch, 2);
    CHECK(c->fd >= 0);
    CHECK(c->request_upload_complete);
    CHECK_FALSE(c->upstream_write_idle_armed);
    CHECK_FALSE(c->upstream_write_idle_expiry_pending);
}
TEST(write_idle, epoll_terminal_same_batch) {
    write_idle_terminal_same_batch<EpollEventLoop>(_tc, true);
    write_idle_terminal_same_batch<EpollEventLoop>(_tc, false);
}
TEST(write_idle, iouring_terminal_same_batch) {
    write_idle_terminal_same_batch<IoUringEventLoop>(_tc, true);
    write_idle_terminal_same_batch<IoUringEventLoop>(_tc, false);
}

TEST(health_probe, epoll_unhealthy_cadence) {
    unhealthy_cadence<EpollEventLoop>(_tc);
}
TEST(health_probe, iouring_unhealthy_cadence) {
    unhealthy_cadence<IoUringEventLoop>(_tc);
}

TEST(health_probe, epoll_unhealthy_cadence_rotates_under_small_budget) {
    ProbeRig<EpollEventLoop> rig;
    REQUIRE(rig.init());
    auto& up = rig.owner.config->upstreams[0];
    up.hc_unhealthy_interval_ms = 1000;
    up.addr_count = 3;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> b; b < up.addr_count; ++b) {
        up.addrs[b.index()] = up.addrs[0];
        up.weights[b.index()] = 1;
        rig.loop->health_probe_issued[0][b.index()] = true;
        rig.loop->health_probe_last_issue_ns[0][b.index()] = 0;
    }
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> expected; expected < up.addr_count; ++expected) {
        REQUIRE(
            !sub_overflow(rig.loop->backend.kPendingCap, 17u, &rig.loop->backend.pending_count));
        rig.loop->sweep_health_probes();
        CHECK(probe_in_flight(0, expected.to<unsigned>()));
        Connection* c = rig.probe();
        REQUIRE(c);
        CHECK_EQ(c->upstream_backend_idx, expected.to<unsigned>());
        free_probe_conn(rig.loop, *c);
        rig.loop->backend.pending_count = 0;
        // A short interval can make an earlier target due again before the next sweep.
        rig.loop->health_probe_last_issue_ns[0][expected.index()] = 0;
    }
}

static bool body_idle_loopback_pair(i32 pair[2]) {
    Socket listener;
    listener.fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listener.fd < 0) return false;
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listener.fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) ||
        listen(listener.fd, 1))
        return false;
    socklen_t len = sizeof(addr);
    if (getsockname(listener.fd, reinterpret_cast<sockaddr*>(&addr), &len)) return false;
    pair[0] = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (pair[0] < 0 || connect(pair[0], reinterpret_cast<sockaddr*>(&addr), sizeof(addr)))
        return false;
    pair[1] = accept4(listener.fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (pair[1] < 0) return false;
    const int flags = fcntl(pair[0], F_GETFL, 0);
    return flags >= 0 && fcntl(pair[0], F_SETFL, flags | O_NONBLOCK) == 0;
}

template <typename Loop>
void body_idle_same_batch_progress(rut::test::TestCase* _tc, bool timeout_first, bool chunked) {
    ProbeRig<Loop> rig;
    REQUIRE(rig.init());
    rig.owner.config->upstreams[0].response_body_idle_timeout_seconds = 1;
    i32 upstream[2]{-1, -1};
    i32 downstream[2]{-1, -1};
    REQUIRE(body_idle_loopback_pair(upstream));
    REQUIRE(body_idle_loopback_pair(downstream));
    Socket origin;
    origin.fd = upstream[1];
    Socket client;
    client.fd = downstream[1];
    Connection* c = rig.loop->alloc_conn();
    REQUIRE(c);
    c->fd = downstream[0];
    c->upstream_fd = upstream[0];
    c->protocol = ConnProtocol::Http11;
    c->state = ConnState::Proxying;
    c->request_config.set_borrowed(rig.active.config_ptr());
    c->upstream_idx = 0;
    c->upstream_attempts = 1;
    c->req_start_us = monotonic_us();
    c->request_upload_complete = true;
    c->req_method = static_cast<u8>(LogHttpMethod::Get);
    c->resp_body_mode = chunked ? BodyMode::Chunked : BodyMode::ContentLength;
    c->resp_body_remaining = 2;
    if (chunked) {
        c->resp_chunk_parser.reset();
        const u8 prefix[] = {'2', '\r', '\n'};
        i64 consumed = 0, start = 0, size = 0;
        REQUIRE(c->resp_chunk_parser.feed(prefix, sizeof(prefix), &consumed, &start, &size) ==
                ChunkStatus::NeedMore);
        CHECK(c->resp_chunk_parser.state == ChunkedParser::State::Data);
    }
    c->proxy_resp_started = true;
    ReceiveSliceFixture::slot(c->upstream_recv_slice) =
        SliceSlot::from_raw(rig.loop->pool.alloc(), SlicePool::kSliceSize);
    REQUIRE(c->upstream_recv_slice.data());
    c->upstream_recv_buf.bind(c->upstream_recv_slice.data(), SlicePool::kSliceSize);
    c->set_slots(nullptr, nullptr, &on_response_body_recvd<Loop>, nullptr);
    rig.loop->epoch_enter();
    if constexpr (requires { rig.loop->backend.active_upstream_episode[c->id]; })
        rig.loop->backend.active_upstream_episode[c->id] = c->upstream_episode;
    REQUIRE(rig.loop->submit_recv_upstream(*c));
    REQUIRE(c->response_body_idle_armed);
    REQUIRE_EQ(send(origin.fd, "x", 1, MSG_NOSIGNAL), 1);
    IoEvent events[32]{};
    IoEvent progress{};
    bool found = false;
    for (::safecpp::range_int<0, 3001> tries; tries < 3000 && !found; ++tries) {
        const u32 count =
            rig.loop->backend.wait(events, 32, rig.loop->conns, rig.initialized_slots(), 0);
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i) {
            if (events[i.index()].type == IoEventType::UpstreamRecv &&
                events[i.index()].conn_id == c->id && events[i.index()].result > 0) {
                progress = events[i.index()];
                found = true;
            } else if (events[i.index()].type != IoEventType::Timeout) {
                rig.loop->dispatch(events[i.index()]);
            }
        }
        if (!found) usleep(1000);
    }
    REQUIRE(found);
    rig.loop->timer.remove(c);
    rig.loop->timer.add(c, 0);
    const IoEvent tick{0, 1, 0, 0, IoEventType::Timeout, 0};
    const IoEvent batch[] = {timeout_first ? tick : progress, timeout_first ? progress : tick};
    rig.loop->dispatch_batch(batch, 2);
    CHECK(c->fd >= 0);
    CHECK_FALSE(c->response_body_idle_expiry_pending);
    char byte = 0;
    REQUIRE(rig.until([&] { return recv(client.fd, &byte, 1, MSG_DONTWAIT) == 1; }));
    CHECK_EQ(byte, 'x');
}

TEST(body_idle, epoll_same_batch_progress) {
    for (bool chunked : {false, true}) {
        body_idle_same_batch_progress<EpollEventLoop>(_tc, true, chunked);
        body_idle_same_batch_progress<EpollEventLoop>(_tc, false, chunked);
    }
}
TEST(body_idle, iouring_same_batch_progress) {
    for (bool chunked : {false, true}) {
        body_idle_same_batch_progress<IoUringEventLoop>(_tc, true, chunked);
        body_idle_same_batch_progress<IoUringEventLoop>(_tc, false, chunked);
    }
}

template <typename Loop>
void chunked_body_idle_expiry(rut::test::TestCase* _tc, bool stale) {
    ProbeRig<Loop> rig;
    REQUIRE(rig.init());
    rig.owner.config->upstreams[0].response_body_idle_timeout_seconds = 1;
    int upstream[2]{-1, -1}, downstream[2]{-1, -1};
    REQUIRE(body_idle_loopback_pair(upstream));
    REQUIRE(body_idle_loopback_pair(downstream));
    Socket origin;
    origin.fd = upstream[1];
    Socket client;
    client.fd = downstream[1];
    Connection* c = rig.loop->alloc_conn();
    REQUIRE(c);
    c->fd = downstream[0];
    c->upstream_fd = upstream[0];
    c->protocol = ConnProtocol::Http11;
    c->state = ConnState::Proxying;
    c->request_config.set_borrowed(rig.active.config_ptr());
    c->upstream_idx = 0;
    c->upstream_attempts = 1;
    c->req_start_us = monotonic_us();
    c->request_upload_complete = true;
    c->req_method = std::to_underlying(LogHttpMethod::Get);
    c->resp_body_mode = BodyMode::Chunked;
    c->resp_chunk_parser.reset();
    c->resp_chunk_parser.state = ChunkedParser::State::Complete;
    c->proxy_resp_started = true;
    ReceiveSliceFixture::slot(c->upstream_recv_slice) =
        SliceSlot::from_raw(rig.loop->pool.alloc(), SlicePool::kSliceSize);
    REQUIRE(c->upstream_recv_slice.data());
    c->upstream_recv_buf.bind(c->upstream_recv_slice.data(), SlicePool::kSliceSize);
    c->set_slots(nullptr, nullptr, &on_response_body_recvd<Loop>, nullptr);
    rig.loop->epoch_enter();
    if constexpr (requires { rig.loop->backend.active_upstream_episode[c->id]; })
        rig.loop->backend.active_upstream_episode[c->id] = c->upstream_episode;
    rig.loop->arm_response_body_idle(*c);
    CHECK_FALSE(c->response_body_idle_armed);
    c->resp_chunk_parser.reset();
    REQUIRE(rig.loop->submit_recv_upstream(*c));
    REQUIRE(c->response_body_idle_armed);
    if (stale) {
        c->response_body_idle_episode = 0;
        REQUIRE(c->response_body_idle_episode != c->upstream_episode);
    }
    rig.loop->timer.remove(c);
    rig.loop->timer.add(c, 0);
    const IoEvent tick{0, 1, 0, 0, IoEventType::Timeout, 0};
    rig.loop->dispatch_batch(&tick, 1);
    if (stale) {
        CHECK(c->fd >= 0);
        CHECK_FALSE(c->response_body_idle_expiry_pending);
    } else {
        CHECK(c->fd < 0);
    }
}

TEST(body_idle, epoll_chunked_expiry_and_stale_episode) {
    chunked_body_idle_expiry<EpollEventLoop>(_tc, false);
    chunked_body_idle_expiry<EpollEventLoop>(_tc, true);
}
TEST(body_idle, iouring_chunked_expiry_and_stale_episode) {
    chunked_body_idle_expiry<IoUringEventLoop>(_tc, false);
    chunked_body_idle_expiry<IoUringEventLoop>(_tc, true);
}

TEST(health_probe, epoll_unhealthy_cadence_rotates_upstreams_under_small_budget) {
    ProbeRig<EpollEventLoop> rig;
    REQUIRE(rig.init());
    REQUIRE(rig.owner.config->add_upstream("second", 0x7f000001u, rig.port));
    REQUIRE(rig.owner.config->set_upstream_health_check(1, "/healthz", 8, 1000, 200));
    for (const auto u : ::safecpp::checked_index_range<2>::constant<2>()) {
        rig.owner.config->upstreams[u.index()].hc_unhealthy_interval_ms = 1000;
        rig.loop->health_probe_issued[u.index()][0] = true;
        rig.loop->health_probe_last_issue_ns[u.index()][0] = 0;
    }
    for (const auto expected : ::safecpp::checked_index_range<2>::constant<2>()) {
        REQUIRE(
            !sub_overflow(rig.loop->backend.kPendingCap, 17u, &rig.loop->backend.pending_count));
        rig.loop->sweep_health_probes();
        CHECK(probe_in_flight(::rut::test::checked_test_integer<u16>(expected.to<unsigned>()), 0));
        Connection* c = rig.probe();
        REQUIRE(c);
        CHECK_EQ(c->upstream_idx, expected.to<unsigned>());
        free_probe_conn(rig.loop, *c);
        rig.loop->backend.pending_count = 0;
        rig.loop->health_probe_last_issue_ns[expected.index()][0] = 0;
    }
}

template <typename Loop>
void concurrency_limit(rut::test::TestCase* _tc) {
    ProbeRig<Loop> rig;
    REQUIRE(rig.init());
    auto& up = rig.owner.config->upstreams[0];
    up.hc_concurrency = 1;
    up.addr_count = 2;
    up.addrs[1] = up.addrs[0];
    up.weights[1] = 1;
    REQUIRE(rig.owner.config->add_upstream("second", 0x7f000001u, rig.port));
    REQUIRE(rig.owner.config->set_upstream_health_check(1, "/healthz", 8, 1000, 200));
    rig.loop->health_probe_last_issue_ns[0][0] = 0;
    rig.loop->health_probe_last_issue_ns[0][1] = 0;
    rig.loop->health_probe_deadline_ns[1] = 0;
    rig.loop->sweep_health_probes();
    CHECK(probe_in_flight(0, 0));
    CHECK_FALSE(probe_in_flight(0, 1));
    CHECK(probe_in_flight(1, 0));
    rig.loop->sweep_health_probes();
    CHECK_FALSE(probe_in_flight(0, 1));
    rig.loop->force_close_all();
    REQUIRE(rig.until([&] { return !probe_in_flight(0, 0) && !probe_in_flight(1, 0); }));
    rig.loop->sweep_health_probes();
    CHECK(probe_in_flight(0, 1));
}
TEST(health_probe, epoll_concurrency_limit) {
    concurrency_limit<EpollEventLoop>(_tc);
}
TEST(health_probe, iouring_concurrency_limit) {
    concurrency_limit<IoUringEventLoop>(_tc);
}

template <typename Loop>
void concurrency_old_guard(rut::test::TestCase* _tc) {
    ProbeRig<Loop> rig;
    REQUIRE(rig.init());
    auto& up = rig.owner.config->upstreams[0];
    up.hc_concurrency = 1;
    up.addr_count = 2;
    up.addrs[1] = up.addrs[0];
    up.weights[1] = 1;
    REQUIRE(start_health_probe(rig.loop, 0, 1));
    up.addr_count = 1;
    rig.owner.config->http_cache_identity = http_cache_config_identity();
    REQUIRE(rig.loop->arm_health_on_config_change());
    rig.loop->health_probe_last_issue_ns[0][0] = 0;
    rig.loop->sweep_health_probes();
    CHECK_FALSE(probe_in_flight(0, 0));
    rig.loop->force_close_all();
    REQUIRE(rig.until([&] { return !probe_in_flight(0, 1); }));
    rig.loop->sweep_health_probes();
    CHECK(probe_in_flight(0, 0));
}
TEST(health_probe, epoll_concurrency_old_guard) {
    concurrency_old_guard<EpollEventLoop>(_tc);
}
TEST(health_probe, iouring_concurrency_old_guard) {
    concurrency_old_guard<IoUringEventLoop>(_tc);
}

TEST(health_probes, classified_failures_are_independent_and_disabled_are_neutral) {
    reset_backend_health();
    ActiveHealthThresholds t{};
    t.failures = 0;
    t.tcp_failures = 2;
    t.http_failures = 2;
    t.successes = 2;
    REQUIRE(t.valid());
    record_active_probe_result(0, 0, ActiveProbeOutcome::Transport, 0, t);
    record_active_probe_result(0, 0, ActiveProbeOutcome::Http, 0, t);
    CHECK_FALSE(backend_health(0, 0)->active_down);
    CHECK_EQ(backend_health(0, 0)->fails, 0u);
    record_active_probe_result(0, 0, ActiveProbeOutcome::Transport, 0, t);
    CHECK(backend_health(0, 0)->active_down);
    record_active_probe_result(0, 0, ActiveProbeOutcome::Healthy, 0, t);
    CHECK_EQ(backend_health(0, 0)->active_tcp_failures, 0u);
    CHECK_EQ(backend_health(0, 0)->active_http_failures, 0u);
    record_active_probe_result(0, 0, ActiveProbeOutcome::Timeout, 0, t);
    CHECK_EQ(backend_health(0, 0)->active_successes, 1u);
    record_active_probe_result(0, 0, ActiveProbeOutcome::Healthy, 0, t);
    CHECK_FALSE(backend_health(0, 0)->active_down);
    reset_backend_health();
}

template <typename Loop>
void classified_probe_outcomes(rut::test::TestCase* _tc) {
    ProbeRig<Loop> rig;
    REQUIRE(rig.init());
    auto& t = rig.owner.config->upstreams[0].hc_thresholds;
    t.failures = 0;
    t.tcp_failures = 2;
    t.http_failures = 2;
    t.timeouts = 1;
    t.successes = 2;
    const auto respond = [&](const char* response) {
        Socket peer;
        char request[512]{};
        return start_health_probe(rig.loop, 0, 0) &&
               rig.receive_request(peer, request, sizeof(request)) && rig.respond(peer, response);
    };
    REQUIRE(respond("HTTP/1.1 500 Failed\r\nContent-Length: 0\r\n\r\n"));
    REQUIRE(respond("bad response\r\n\r\n"));
    CHECK_FALSE(backend_health(0, 0)->active_down);
    CHECK_EQ(backend_health(0, 0)->active_http_failures, 1);
    CHECK_EQ(backend_health(0, 0)->active_tcp_failures, 1);
    REQUIRE(respond("HTTP/1.1 500 Failed\r\nContent-Length: 0\r\n\r\n"));
    CHECK(backend_health(0, 0)->active_down);
    REQUIRE(respond("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
    CHECK_EQ(backend_health(0, 0)->active_tcp_failures, 0);
    CHECK_EQ(backend_health(0, 0)->active_http_failures, 0);
    REQUIRE(respond("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
    CHECK_FALSE(backend_health(0, 0)->active_down);
    REQUIRE(start_health_probe(rig.loop, 0, 0));
    Socket peer;
    char request[512]{};
    REQUIRE(rig.receive_request(peer, request, sizeof(request)));
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<3>::constant<3>())
        rig.loop->dispatch({0, 1, 0, 0, IoEventType::Timeout, 0});
    REQUIRE(rig.until([&] { return !probe_in_flight(0, 0); }));
    CHECK(backend_health(0, 0)->active_down);
    CHECK_EQ(backend_health(0, 0)->active_timeouts, 1);
}

TEST(health_probe, epoll_classified_outcomes) {
    classified_probe_outcomes<EpollEventLoop>(_tc);
}
TEST(health_probe, iouring_classified_outcomes) {
    classified_probe_outcomes<IoUringEventLoop>(_tc);
}

TEST(health_probe, classified_policy_shared_validation) {
    ActiveHealthThresholds t{};
    t.failures = 0;
    CHECK_FALSE(t.valid());
    t.http_failures = 1;
    CHECK(t.valid());
    CHECK_FALSE(valid_active_health_check(ActiveHealthType::Tcp, nullptr, 0, 1000, 0, t, 0));
    CHECK_FALSE(valid_active_health_check(ActiveHealthType::Http, "/h", 2, 1000, 101, t, 0));
    CHECK(valid_active_health_check(ActiveHealthType::Http, "/h", 2, 1000, 200, t, 0));
    t.failures = 1;
    CHECK_FALSE(t.valid());
}

TEST(backend_ranges, rotation_wraps_after_pool_resize) {
    detail::BackendRotation rotation;
    CHECK_FALSE(rotation.start(0, 0));
    CHECK_FALSE(rotation.start(17, 0));
    for (auto index : checked_index_range<16>::constant<16>()) {
        const auto size = index + range_constant<1>();
        REQUIRE(rotation.start(size.value(), UINT16_MAX));
        range_int<1, 17> divisor;
        REQUIRE(divisor.try_set(size.value()));
        for (auto step : checked_index_range<16>::constant<16>()) {
            const auto slot = rotation.take();
            const auto position = range_constant<65535>() + step;
            CHECK_EQ(slot.value(), bounded_remainder(position.to_u64(), divisor).value());
            constexpr u16 masks[] = {
                1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768};
            CHECK_EQ(detail::backend_bit(slot), BackendMask{slot.at(masks)});
        }
    }
}

TEST(backend_ranges, maximum_weights_and_failover) {
    rut::test::RouteConfigFixture fixture;
    REQUIRE(fixture.config);
    auto& cfg = *fixture.config;
    REQUIRE(cfg.add_upstream("api", 0x7f000001, 9001));
    auto& target = cfg.upstreams[0];
    target.addr_count = 8;
    target.minimum_healthy_weight_percent = 100;
    target.hc_require_initial_success = true;
    BackendHealth saved[8];
    for (const auto i : ::safecpp::checked_index_range<8>::constant<8>()) {
        target.weights[i.index()] = UINT16_MAX;
        auto& health = *backend_health(0, i.to<::safecpp::u8>());
        saved[i.index()] = health;
        health = {};
        health.active_initial_success = true;
    }
    CHECK(upstream_capacity_available(target, 0, 0));
    ForwardLoadBalance spec{};
    spec.site = 1;
    spec.policy = LoadBalancePolicy::RoundRobin;
    auto& state = cfg.backend_selection[0];
    state.cursor[0] = UINT16_MAX;
    CHECK_EQ(select_forward_backend(&cfg, 0, spec, 0, 8, 0, BackendMask::none()), 7u);
    CHECK_EQ(state.cursor[0], 0);
    CHECK_EQ(state.weighted_current[0][7], -458745);
    CHECK_EQ(select_forward_backend(&cfg, 0, spec, 0, 8, 0, BackendMask{1}), 1u);
    spec.policy = LoadBalancePolicy::LeastRequests;
    for (auto& active : state.active[0]) active = UINT32_MAX;
    state.active[0][6] = UINT32_MAX - 1;
    CHECK_EQ(select_forward_backend(&cfg, 0, spec, 0, 8, 0, BackendMask::none()), 6u);
    target.failover_mask = BackendMask{128};
    CHECK_EQ(failover_eligible(target, 0, 0), BackendMask{127});
    backend_health(0, 0)->active_down = true;
    target.minimum_healthy_weight_percent = 88;
    CHECK_FALSE(upstream_capacity_available(target, 0, 0));
    target.minimum_healthy_weight_percent = 87;
    CHECK(upstream_capacity_available(target, 0, 0));
    CHECK_EQ(select_backend(0, 8, 0, target.weights, false, BackendMask{0x7f}, &target), 7u);
    CHECK_EQ(select_backend(0, 8, 0, target.weights, false, BackendMask{0xff}, &target), 8u);
    target.minimum_healthy_weight_percent = 0;
    for (::safecpp::range_int<1, 8> i; i < 7; ++i)
        backend_health(0, i.to<unsigned char>())->active_down = true;
    CHECK_EQ(failover_eligible(target, 0, 0), BackendMask{128});
    target.addr_count = 7;
    CHECK_EQ(failover_eligible(target, 0, 0), BackendMask::none());
    for (const auto i : ::safecpp::checked_index_range<8>::constant<8>())
        *backend_health(0, i.to<::safecpp::u8>()) = saved[i.index()];
}

TEST(backend_ranges, high_slots_and_full_mask) {
    rut::test::RouteConfigFixture fixture;
    REQUIRE(fixture.config);
    auto& cfg = *fixture.config;
    REQUIRE(cfg.add_upstream("api", 0x7f000001, 9001));
    auto& target = cfg.upstreams[0];
    target.addr_count = 16;
    for (auto i : checked_index_range<16>::constant<16>()) {
        target.weights[i.index()] = UINT16_MAX;
        *backend_health(0, i.to<decltype(target.addr_count)>()) = {};
    }
    CHECK(upstream_capacity_available(target, 0, 0));
    const ForwardLoadBalance rr{1, LoadBalancePolicy::RoundRobin};
    CHECK_EQ(select_forward_backend(&cfg, 0, rr, 0, 16, 0, BackendMask{0x7fff}), 15u);
    CHECK_EQ(select_forward_backend(&cfg, 0, rr, 0, 16, 0, BackendMask{0xffff}), 16u);
    Connection conn{};
    conn.shard_id = 0;
    conn.upstream_idx = 0;
    conn.upstream_backend_idx = 15;
    hold_backend_active(conn, &cfg);
    CHECK_EQ(cfg.backend_selection[0].active[0][15], 1u);
    conn.release_backend_active();
    conn.release_backend_active();
    CHECK_EQ(cfg.backend_selection[0].active[0][15], 0u);
    target.failover_mask = BackendMask{0x8000};
    CHECK_EQ(failover_eligible(target, 0, 0), BackendMask{0x7fff});
    for (auto i : checked_index_range<15>::constant<15>())
        backend_health(0, i.to<decltype(target.addr_count)>())->active_down = true;
    CHECK_EQ(failover_eligible(target, 0, 0), BackendMask{0x8000});
    for (auto i : checked_index_range<16>::constant<16>())
        *backend_health(0, i.to<decltype(target.addr_count)>()) = {};
}

namespace {
template <typename T>
concept HasMaskAdd = requires(T a, T b) { a + b; };
template <typename T>
concept HasMaskSub = requires(T a, T b) { a - b; };
template <typename T>
concept HasMaskPreInc = requires(T a) { ++a; };
template <typename T>
concept HasMaskPostInc = requires(T a) { a++; };
template <typename T>
concept HasMaskPreDec = requires(T a) { --a; };
template <typename T>
concept HasMaskPostDec = requires(T a) { a--; };
template <typename T>
concept HasMaskLess = requires(T a, T b) { a < b; };
template <typename T>
concept HasMaskOps = requires(T a, T b) {
    a | b;
    a & b;
    a ^ b;
    a |= b;
    a &= b;
    a ^= b;
    ~a;
    a == b;
    a != b;
    a.raw();
    a.empty();
};
static_assert([] {
    BackendMask mask{0x0001};
    mask |= BackendMask{0x8006};
    mask ^= BackendMask{0x0002};
    mask &= BackendMask{0x8001};
    return mask == BackendMask{0x8001};
}());
static_assert(!__is_convertible_to(u16, BackendMask));
static_assert(!__is_convertible_to(int, BackendMask));
static_assert(!__is_convertible_to(BackendMask, u16));
static_assert(!__is_convertible_to(BackendMask, int));
static_assert(!__is_convertible_to(BackendMask, bool));
static_assert(!HasMaskAdd<BackendMask>);
static_assert(!HasMaskSub<BackendMask>);
static_assert(!HasMaskPreInc<BackendMask>);
static_assert(!HasMaskPostInc<BackendMask>);
static_assert(!HasMaskPreDec<BackendMask>);
static_assert(!HasMaskPostDec<BackendMask>);
static_assert(!HasMaskLess<BackendMask>);
static_assert(HasMaskOps<BackendMask>);
static_assert((BackendMask{0x0001} | BackendMask{0x8000}).raw() == u16{0x8001});
static_assert((~BackendMask{0x7fff}).raw() == u16{0x8000});
}  // namespace

TEST(backend_ranges, probe_exact_space_and_invalid_lengths) {
    Connection conn{};
    UpstreamTarget target{};
    target.addr_count = 1;
    auto& addr = target.addrs[0];
    char host[kProbeHostBytes];
    CHECK_EQ(format_probe_host(host, addr).value(), 9);
    CHECK_EQ(__builtin_memcmp(host, "0.0.0.0:0", 9), 0);
    addr.sin_addr.s_addr = htonl(INADDR_BROADCAST);
    addr.sin_port = htons(UINT16_MAX);
    target.hc_headers.count = 1;
    auto& entry = target.hc_headers.entries[0];
    __builtin_memcpy(entry.name, "X-A", 3);
    entry.name_len = 3;
    entry.value[0] = 'v';
    entry.value_len = 1;
    constexpr char expected[] =
        "GET / HTTP/1.1\r\nHost: 255.255.255.255:65535\r\n"
        "Connection: close\r\nUser-Agent: rut-healthcheck\r\nX-A: v\r\n\r\n";
    u8 buf[sizeof(expected)]{};
    conn.recv_buf.bind(buf, sizeof(buf) - 2);
    CHECK_FALSE(build_probe_request(conn, target, 0));
    CHECK_EQ(conn.recv_buf.len(), 0u);
    CHECK_EQ(buf[0], 0);
    conn.recv_buf.bind(buf, sizeof(buf) - 1);
    CHECK_FALSE(build_probe_request(conn, target, 1));
    target.hc_headers.count = 9;
    CHECK_FALSE(build_probe_request(conn, target, 0));
    target.hc_headers.count = 1;
    entry.value_len = 256;
    CHECK_FALSE(build_probe_request(conn, target, 0));
    entry.value_len = 1;
    CHECK_EQ(conn.recv_buf.len(), 0u);
    REQUIRE(build_probe_request(conn, target, 0));
    CHECK_EQ(conn.recv_buf.len(), sizeof(expected) - 1);
    CHECK_EQ(__builtin_memcmp(buf, expected, sizeof(expected) - 1), 0);
    CHECK_EQ(buf[sizeof(expected) - 1], 0);
}
