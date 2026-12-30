#include "rut/common/range_int.h"
#include "rut/runtime/dynamic_endpoint_updater.h"
#include "rut/runtime/endpoint_table.h"
#include "test_helpers.h"
#ifndef __APPLE__
#include "rut/runtime/iouring_event_loop.h"
#endif

#include <atomic>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

using namespace rut;

namespace {

struct MiniOriginServer {
    i32 listen_fd = -1;
    u16 port = 0;
    const char* body = "";
    std::atomic<bool> stop_flag{false};
    pthread_t thread{};
    bool started = false;
    bool ipv6 = false;

    static void* run(void* arg) {
        auto* self = reinterpret_cast<MiniOriginServer*>(arg);
        while (!self->stop_flag.load(std::memory_order_acquire)) {
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(self->listen_fd, &rfds);
            timeval tv{};
            tv.tv_sec = 0;
            tv.tv_usec = 20000;
            if (select(self->listen_fd + 1, &rfds, nullptr, nullptr, &tv) <= 0) continue;

            i32 client = accept(self->listen_fd, nullptr, nullptr);
            if (client < 0) continue;

            char req_buf[1024]{};
            const ssize_t n = recv(client, req_buf, sizeof(req_buf) - 1, 0);
            if (n > 0) {
                char resp[256]{};
                const size_t body_len = strlen(self->body);
                const int len = snprintf(resp,
                                         sizeof(resp),
                                         "HTTP/1.1 200 OK\r\n"
                                         "Content-Length: %zu\r\n"
                                         "Connection: close\r\n"
                                         "\r\n%s",
                                         body_len,
                                         self->body);
                if (len > 0) {
                    range_int<1, sizeof(resp) + 1> send_len{};
                    if (send_len.try_set(len)) {
                        [[maybe_unused]] const ssize_t kSent =
                            send(client, resp, send_len.to_u64(), 0);
                    }
                }
            }
            close(client);
        }
        return nullptr;
    }

    [[nodiscard]] bool start_v4(const char* resp_body) {
        body = resp_body;
        ipv6 = false;
        listen_fd = socket(AF_INET, SOCK_STREAM, 0);
        if (listen_fd < 0) return false;
        int one = 1;
        setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
            listen(listen_fd, 16) != 0) {
            close(listen_fd);
            listen_fd = -1;
            return false;
        }
        socklen_t len = sizeof(addr);
        if (getsockname(listen_fd, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
            close(listen_fd);
            listen_fd = -1;
            return false;
        }
        port = ntohs(addr.sin_port);
        stop_flag.store(false, std::memory_order_release);
        if (pthread_create(&thread, nullptr, &run, this) != 0) {
            close(listen_fd);
            listen_fd = -1;
            return false;
        }
        started = true;
        return true;
    }

    [[nodiscard]] bool start_v6(const char* resp_body) {
        body = resp_body;
        ipv6 = true;
        listen_fd = socket(AF_INET6, SOCK_STREAM, 0);
        if (listen_fd < 0) return false;
        int one = 1;
        setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in6 addr{};
        addr.sin6_family = AF_INET6;
        addr.sin6_addr = in6addr_loopback;
        addr.sin6_port = 0;
        if (bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
            listen(listen_fd, 16) != 0) {
            close(listen_fd);
            listen_fd = -1;
            return false;
        }
        socklen_t len = sizeof(addr);
        if (getsockname(listen_fd, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
            close(listen_fd);
            listen_fd = -1;
            return false;
        }
        port = ntohs(addr.sin6_port);
        stop_flag.store(false, std::memory_order_release);
        if (pthread_create(&thread, nullptr, &run, this) != 0) {
            close(listen_fd);
            listen_fd = -1;
            return false;
        }
        started = true;
        return true;
    }

    void stop() {
        if (started) {
            stop_flag.store(true, std::memory_order_release);
            pthread_join(thread, nullptr);
            started = false;
        }
        if (listen_fd >= 0) {
            close(listen_fd);
            listen_fd = -1;
        }
    }
};

[[nodiscard]] bool http_get_local(u16 port, char* out, size_t out_cap) {
    out[0] = '\0';
    i32 fd = connect_to(port);
    if (fd < 0) return false;
    timeval tv{};
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    const char req[] = "GET /api HTTP/1.1\r\nHost: dynamic.test\r\nConnection: close\r\n\r\n";
    const ssize_t sent = send(fd, req, sizeof(req) - 1, 0);
    if (sent <= 0) {
        close(fd);
        return false;
    }

    i64 total = 0;
    range_int<1, 4096> cap_limit{};
    if (!cap_limit.try_set(out_cap)) {
        close(fd);
        return false;
    }
    while (total + 1 < cap_limit.value()) {
        i64 remain = 0;
        range_int<1, 4096> rem_range{};
        if (!try_difference(cap_limit.value(), total + 1, &remain) || !rem_range.try_set(remain))
            break;
        const ssize_t n = recv(fd, out + total, rem_range.to_u64(), 0);
        if (n <= 0) break;
        i64 next_total = 0;
        if (!try_sum(total, i64{n}, &next_total)) break;
        total = next_total;
    }
    out[total] = '\0';
    close(fd);
    return total > 0;
}

template <typename LoopType>
struct DynamicLoopFixture {
    MappedUnique<LoopType> loop;
    PinnedConfigSlot config_slot{};
    i32 listen_fd = -1;
    u16 port = 0;
    pthread_t thread{};
    bool running = false;

    static void* run_loop(void* arg) {
        auto* self = reinterpret_cast<DynamicLoopFixture*>(arg);
        self->loop->run();
        return nullptr;
    }

    [[nodiscard]] bool start(RouteConfig* cfg, const EndpointTableStore* store) {
        loop = make_mapped<LoopType>();
        if (!loop) return false;
        auto lfd = create_listen_socket(0);
        if (!lfd) {
            loop.reset();
            return false;
        }
        listen_fd = lfd.value();
        port = get_port(listen_fd);
        if (!loop->init(0, listen_fd)) {
            close(listen_fd);
            listen_fd = -1;
            loop.reset();
            return false;
        }
        config_slot = PinnedConfigSlot::borrowed(cfg);
        loop->config_ptr = &config_slot;
        loop->endpoint_table_store = store;
        if (pthread_create(&thread, nullptr, &run_loop, this) != 0) {
            loop->shutdown();
            close(listen_fd);
            listen_fd = -1;
            loop.reset();
            return false;
        }
        running = true;
        return true;
    }

    void stop() {
        if (running) {
            loop->stop();
            pthread_join(thread, nullptr);
            running = false;
        }
        if (loop) {
            loop->shutdown();
            loop.reset();
        }
        if (listen_fd >= 0) {
            close(listen_fd);
            listen_fd = -1;
        }
    }
};

[[nodiscard]] bool build_placeholder_proxy_config(RouteConfig* cfg) {
    // Unreachable placeholder port 1: proves traffic uses EndpointTableStore, not static addrs.
    auto uid = cfg->add_upstream("api", htonl(INADDR_LOOPBACK), 1);
    if (!uid.has_value() || uid.value() != 0) return false;
    return cfg->add_proxy("/api", /*method=*/0, /*upstream_id=*/0);
}

template <typename LoopType, typename Tc>
void run_end_to_end_dynamic_loop_suite(Tc* _tc) {
    MiniOriginServer origin_a;
    MiniOriginServer origin_b;
    REQUIRE(origin_a.start_v4("origin-A"));
    REQUIRE(origin_b.start_v4("origin-B"));

    auto cfg = make_mapped<RouteConfig>();
    REQUIRE(cfg != nullptr);
    REQUIRE(build_placeholder_proxy_config(cfg.get()));

    DynamicEndpointUpdater updater;
    DynamicLoopFixture<LoopType> server;
    if (!server.start(cfg.get(), &updater.store())) {
        origin_a.stop();
        origin_b.stop();
        return;
    }

    const u8 kLoopback4[4] = {127, 0, 0, 1};

    // 1. Notify path: encode RUTE v1 binary snapshot -> apply_snapshot_bytes -> Origin A.
    {
        const EndpointGroupSlice groups[1] = {EndpointGroupSlice{0, 0, 1}};
        const EndpointAddr eps[1] = {EndpointAddr::make_ipv4(kLoopback4, origin_a.port, 1, 1, 0)};
        u8 buf[256]{};
        auto enc = encode_endpoint_snapshot(1, groups, 1, eps, 1, buf, sizeof(buf));
        REQUIRE(enc.has_value());
        range_int<1, sizeof(buf) + 1> enc_len{};
        REQUIRE(enc_len.try_set(enc.value()));
        auto pub = updater.apply_snapshot_bytes(buf, enc_len.to_u64());
        REQUIRE(pub.has_value());
        CHECK_EQ(pub.value(), 1u);

        char resp[512]{};
        REQUIRE(http_get_local(server.port, resp, sizeof(resp)));
        CHECK(strstr(resp, "200 OK") != nullptr);
        CHECK(strstr(resp, "origin-A") != nullptr);
    }

    // 2. Pull / live update path without recompile: switch upstream 0 -> Origin B.
    {
        updater.reclaim_retired();
        const EndpointAddr eps[1] = {EndpointAddr::make_ipv4(kLoopback4, origin_b.port, 1, 2, 0)};
        auto pub = updater.apply_group_endpoints(0, eps, 1);
        REQUIRE(pub.has_value());
        CHECK_EQ(pub.value(), 2u);

        char resp[512]{};
        REQUIRE(http_get_local(server.port, resp, sizeof(resp)));
        CHECK(strstr(resp, "200 OK") != nullptr);
        CHECK(strstr(resp, "origin-B") != nullptr);
    }

    // 3. Fail-closed Draining: all endpoints draining -> 503 Service Unavailable.
    {
        updater.reclaim_retired();
        const EndpointAddr eps[1] = {EndpointAddr::make_ipv4(
            kLoopback4, origin_b.port, 1, 2, std::to_underlying(EndpointFlags::Draining))};
        auto pub = updater.apply_group_endpoints(0, eps, 1);
        REQUIRE(pub.has_value());
        CHECK_EQ(pub.value(), 3u);

        char resp[512]{};
        REQUIRE(http_get_local(server.port, resp, sizeof(resp)));
        CHECK(strstr(resp, "503") != nullptr);
    }

    // 4. Zone-aware routing (prefer zone 1 -> Origin A) + cross-zone fallback when zone 1 drains.
    {
        updater.reclaim_retired();
        server.loop->preferred_zone_id = 1;
        const EndpointAddr eps[2] = {
            EndpointAddr::make_ipv4(kLoopback4, origin_a.port, 1, 1, 0),
            EndpointAddr::make_ipv4(kLoopback4, origin_b.port, 1, 2, 0),
        };
        auto pub = updater.apply_group_endpoints(0, eps, 2);
        REQUIRE(pub.has_value());

        for (i64 k = 0; k < 3; ++k) {
            char resp[512]{};
            REQUIRE(http_get_local(server.port, resp, sizeof(resp)));
            CHECK(strstr(resp, "origin-A") != nullptr);
        }

        updater.reclaim_retired();
        const EndpointAddr drained_z1[2] = {
            EndpointAddr::make_ipv4(
                kLoopback4, origin_a.port, 1, 1, std::to_underlying(EndpointFlags::Draining)),
            EndpointAddr::make_ipv4(kLoopback4, origin_b.port, 1, 2, 0),
        };
        auto pub2 = updater.apply_group_endpoints(0, drained_z1, 2);
        REQUIRE(pub2.has_value());

        char resp[512]{};
        REQUIRE(http_get_local(server.port, resp, sizeof(resp)));
        CHECK(strstr(resp, "200 OK") != nullptr);
        CHECK(strstr(resp, "origin-B") != nullptr);
    }

    // 5. Dual-stack IPv6 loopback forwarding (when host enables IPv6 loopback).
    MiniOriginServer origin_v6;
    if (origin_v6.start_v6("origin-V6")) {
        updater.reclaim_retired();
        server.loop->preferred_zone_id = 0;
        const u8 kLoopback6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        const EndpointAddr eps[1] = {EndpointAddr::make_ipv6(kLoopback6, origin_v6.port, 1, 0, 0)};
        auto pub = updater.apply_group_endpoints(0, eps, 1);
        REQUIRE(pub.has_value());

        char resp[512]{};
        REQUIRE(http_get_local(server.port, resp, sizeof(resp)));
        CHECK(strstr(resp, "200 OK") != nullptr);
        CHECK(strstr(resp, "origin-V6") != nullptr);
        origin_v6.stop();
    }

    server.stop();
    origin_a.stop();
    origin_b.stop();
}

}  // namespace

TEST(dynamic_endpoint_updater, fail_closed_and_multi_group_merge) {
    DynamicEndpointUpdater updater;
    const u8 ip1[4] = {10, 0, 0, 1};
    const u8 ip2[4] = {10, 0, 0, 2};
    const u8 ip3[4] = {10, 0, 0, 3};

    // Invalid endpoint (port 0) rejected fail-closed.
    const EndpointAddr bad_port[1] = {EndpointAddr::make_ipv4(ip1, 0, 1)};
    CHECK(!updater.apply_group_endpoints(0, bad_port, 1).has_value());
    CHECK_EQ(updater.current_generation(), 0u);

    // Insert group 2, then group 0 -> sorted ascending [0, 2].
    const EndpointAddr g2[1] = {EndpointAddr::make_ipv4(ip2, 8082, 1)};
    auto r1 = updater.apply_group_endpoints(2, g2, 1);
    REQUIRE(r1.has_value());
    CHECK_EQ(r1.value(), 1u);

    // Retired guard: must reclaim before next publish when a previous snapshot existed.
    const EndpointAddr g0[1] = {EndpointAddr::make_ipv4(ip1, 8080, 1)};
    auto r2 = updater.apply_group_endpoints(0, g0, 1);
    REQUIRE(r2.has_value());
    CHECK_EQ(r2.value(), 2u);
    CHECK(updater.has_retired());

    // Publishing without reclaim fails closed and preserves gen 2.
    const EndpointAddr g0_v2[1] = {EndpointAddr::make_ipv4(ip3, 8083, 1)};
    CHECK(!updater.apply_group_endpoints(0, g0_v2, 1).has_value());
    CHECK_EQ(updater.current_generation(), 2u);

    updater.reclaim_retired();
    auto r3 = updater.apply_group_endpoints(0, g0_v2, 1);
    REQUIRE(r3.has_value());
    CHECK_EQ(r3.value(), 3u);

    // Both group 0 (updated to ip3:8083) and group 2 (preserved ip2:8082) are visible.
    const EndpointTableSnapshot* snap = updater.store().acquire();
    REQUIRE(snap != nullptr);
    const EndpointAddr* eps = nullptr;
    i64 count = 0;
    REQUIRE(snap->find_group(0, &eps, &count));
    CHECK_EQ(count, 1);
    CHECK_EQ(eps[0].port, 8083u);
    REQUIRE(snap->find_group(2, &eps, &count));
    CHECK_EQ(count, 1);
    CHECK_EQ(eps[0].port, 8082u);

    // Corrupted RUTE bytes rejected fail-closed.
    updater.reclaim_retired();
    u8 corrupt[64]{};
    CHECK(!updater.apply_snapshot_bytes(corrupt, sizeof(corrupt)).has_value());
    CHECK_EQ(updater.current_generation(), 3u);
}

TEST(dynamic_endpoint_loop, epoll_zero_recompile_switch_and_drain) {
    run_end_to_end_dynamic_loop_suite<RealLoop>(_tc);
}

#ifndef __APPLE__
TEST(dynamic_endpoint_loop, iouring_zero_recompile_switch_and_drain) {
    run_end_to_end_dynamic_loop_suite<IoUringEventLoop>(_tc);
}
#endif

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
