#include "receive_slice_fixture.h"
#include "rut/common/range_int.h"
#include "rut/common/request_policy.h"
#include "rut/jit/handler_abi.h"
#include "rut/runtime/callbacks_h1_tls.h"
#include "rut/runtime/dynamic_endpoint_updater.h"
#include "rut/runtime/endpoint_table.h"
#include "rut/runtime/hotload_uds.h"
#include "rut/runtime/shard_control.h"
#include "test_helpers.h"
#ifndef __APPLE__
#include "rut/runtime/iouring_event_loop.h"
#endif

#include <atomic>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

using namespace rut;

namespace {

struct MiniOriginServer {
    int listen_fd = -1;
    u16 port = 0;
    const char* body = "";
    std::atomic<bool> stop_flag{false};
    std::atomic<i64> hits{0};
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    char last_host[128]{};
    pthread_t thread{};
    bool started = false;
    bool ipv6 = false;
    bool keep_alive_resp = false;

    void copy_last_host(char* out, size_t out_cap) {
        if (out == nullptr || out_cap == 0) return;
        out[0] = '\0';
        pthread_mutex_lock(&mu);
        snprintf(out, out_cap, "%s", last_host);
        pthread_mutex_unlock(&mu);
    }

    static void* run(void* arg) {
        auto* self = reinterpret_cast<MiniOriginServer*>(arg);
        while (!self->stop_flag.load(std::memory_order_acquire)) {
            pollfd pfd{};
            pfd.fd = self->listen_fd;
            pfd.events = POLLIN;
            if (poll(&pfd, 1, 20) <= 0) continue;

            int client = accept(self->listen_fd, nullptr, nullptr);
            if (client < 0) continue;
            if (self->keep_alive_resp) {
                timeval rtv{};
                rtv.tv_sec = 0;
                rtv.tv_usec = 50000;
                setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));
            }

            while (!self->stop_flag.load(std::memory_order_acquire)) {
                char req_buf[1024]{};
                const ssize_t n = recv(client, req_buf, sizeof(req_buf) - 1, 0);
                if (n <= 0) break;
                self->hits.fetch_add(1, std::memory_order_relaxed);
                const char* host_hdr = strstr(req_buf, "\r\nHost: ");
                if (host_hdr != nullptr) {
                    host_hdr += 8;
                    const char* end = strstr(host_hdr, "\r\n");
                    if (end != nullptr) {
                        const i64 raw_len = end - host_hdr;
                        range_int<0, sizeof(self->last_host)> host_len{};
                        if (host_len.try_set(raw_len)) {
                            pthread_mutex_lock(&self->mu);
                            __builtin_memcpy(self->last_host, host_hdr, host_len.to_u64());
                            self->last_host[host_len.index()] = '\0';
                            pthread_mutex_unlock(&self->mu);
                        }
                    }
                }
                char resp[256]{};
                const size_t body_len = strlen(self->body);
                const char* conn_hdr = self->keep_alive_resp ? "keep-alive" : "close";
                const int len = snprintf(resp,
                                         sizeof(resp),
                                         "HTTP/1.1 200 OK\r\n"
                                         "Content-Length: %zu\r\n"
                                         "Connection: %s\r\n"
                                         "\r\n%s",
                                         body_len,
                                         conn_hdr,
                                         self->body);
                if (len > 0) {
                    range_int<1, sizeof(resp) + 1> send_len{};
                    if (send_len.try_set(len)) {
                        [[maybe_unused]] const ssize_t kSent =
                            send(client, resp, send_len.to_u64(), 0);
                    }
                }
                if (!self->keep_alive_resp) break;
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

[[nodiscard]] bool http_get_local_path(u16 port, const char* path, char* out, size_t out_cap) {
    out[0] = '\0';
    int fd = connect_to(port);
    if (fd < 0) return false;
    timeval tv{};
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    char req[256]{};
    const int req_len =
        snprintf(req,
                 sizeof(req),
                 "GET %s HTTP/1.1\r\nHost: dynamic.test\r\nConnection: close\r\n\r\n",
                 path);
    if (req_len <= 0) {
        close(fd);
        return false;
    }
    range_int<1, sizeof(req) + 1> send_len{};
    if (!send_len.try_set(req_len)) {
        close(fd);
        return false;
    }
    const ssize_t sent = send(fd, req, send_len.to_u64(), 0);
    if (sent <= 0) {
        close(fd);
        return false;
    }

    range_int<0, 4096> total{};
    range_int<1, 4096> cap_limit{};
    if (!cap_limit.try_set(out_cap)) {
        close(fd);
        return false;
    }
    while (total.value() + 1 < cap_limit.value()) {
        i64 remain = 0;
        range_int<1, 4096> rem_range{};
        if (!try_difference(cap_limit.value(), total.value() + 1, &remain) ||
            !rem_range.try_set(remain))
            break;
        const ssize_t n = recv(fd, out + total.index(), rem_range.to_u64(), 0);
        if (n <= 0) break;
        range_int<1, 4096> chunk{};
        if (!chunk.try_set(n) || chunk > rem_range ||
            !total.try_set_at_most(total + chunk, cap_limit))
            break;
    }
    out[total.index()] = '\0';
    close(fd);
    return total.value() > 0;
}

[[nodiscard]] bool http_get_local(u16 port, char* out, size_t out_cap) {
    return http_get_local_path(port, "/api", out, out_cap);
}

[[nodiscard]] bool send_all(int fd, const void* buf, size_t len) {
    const auto* p = reinterpret_cast<const u8*>(buf);
    range_int<0, 65536> bounded_len{};
    if (!bounded_len.try_set(len)) return false;
    range_int<0, 65536> sent_total{};
    while (sent_total < bounded_len) {
        i64 remain = 0;
        range_int<1, 65536> rem_range{};
        if (!try_difference(bounded_len.value(), sent_total.value(), &remain) ||
            !rem_range.try_set(remain))
            return false;
        const ssize_t n = send(fd, p + sent_total.index(), rem_range.to_u64(), 0);
        if (n <= 0) return false;
        range_int<1, 65536> chunk{};
        if (!chunk.try_set(n) || chunk > rem_range ||
            !sent_total.try_set_at_most(sent_total + chunk, bounded_len))
            return false;
    }
    return true;
}

[[nodiscard]] bool recv_exact(int fd, u8* buf, size_t len) {
    range_int<0, 65536> bounded_len{};
    if (!bounded_len.try_set(len)) return false;
    range_int<0, 65536> got{};
    while (got < bounded_len) {
        i64 remain = 0;
        range_int<1, 65536> rem_range{};
        if (!try_difference(bounded_len.value(), got.value(), &remain) ||
            !rem_range.try_set(remain))
            return false;
        const ssize_t n = recv(fd, buf + got.index(), rem_range.to_u64(), 0);
        if (n <= 0) return false;
        range_int<1, 65536> chunk{};
        if (!chunk.try_set(n) || chunk > rem_range ||
            !got.try_set_at_most(got + chunk, bounded_len))
            return false;
    }
    return true;
}

void parse_h2_status(const u8* payload, i64 len, u16* out_status) {
    if (out_status == nullptr) return;
    hpack::DynamicTable dyn{};
    u8 decode_buf[4096]{};
    hpack::Header decoded[16]{};
    i64 decoded_count = 0;
    if (!hpack::decode_header_block(
            dyn, payload, len, decode_buf, sizeof(decode_buf), decoded, 16, &decoded_count)) {
        return;
    }
    range_int<0, 17> count{};
    if (!count.try_set(decoded_count)) return;
    for (range_int<0, 17> i; i < count; ++i) {
        const auto& field = decoded[i.index()];
        if (field.name.len == 7 && __builtin_memcmp(field.name.ptr, ":status", 7) == 0 &&
            field.value.len == 3) {
            range_int<0, 1000> parsed{};
            bool digits = true;
            for (range_int<0, 4> k; k.value() < 3; ++k) {
                const char ch = field.value.ptr[k.index()];
                u8 raw_ch = 0;
                __builtin_memcpy(&raw_ch, &ch, 1u);
                range_int<'0', '9' + 1> digit_ch{};
                if (!digit_ch.try_set(raw_ch)) {
                    digits = false;
                    break;
                }
                const auto digit = digit_ch - range_constant<'0'>();
                if (!parsed.try_set_at_most(parsed.scaled_by<10>() + digit,
                                            range_constant<999>())) {
                    digits = false;
                    break;
                }
            }
            if (digits) *out_status = parsed.to<u16>();
        }
    }
}

[[nodiscard]] u64 decode_h2_u24(const u8 bytes[3]) noexcept {
    return shift_left_bits<16u>(range_int{bytes[0]}.to_u64()) |
           shift_left_bits<8u>(range_int{bytes[1]}.to_u64()) | range_int{bytes[2]}.to_u64();
}

[[nodiscard]] u64 decode_h2_stream_id(const u8 bytes[4]) noexcept {
    return shift_left_bits<24u>(range_int{bytes[0]}.to_u64() & 0x7fu) |
           shift_left_bits<16u>(range_int{bytes[1]}.to_u64()) |
           shift_left_bits<8u>(range_int{bytes[2]}.to_u64()) | range_int{bytes[3]}.to_u64();
}

[[nodiscard]] bool http2_get_api(u16 port, u16* out_status, char* out_body, size_t out_body_cap) {
    if (out_status != nullptr) *out_status = 0;
    if (out_body != nullptr && out_body_cap > 0) out_body[0] = '\0';
    const int fd = connect_to(port);
    if (fd < 0) return false;
    timeval tv{};
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    static constexpr char kPreface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    // Empty client SETTINGS frame (stream 0).
    static constexpr u8 kSettings[9] = {0, 0, 0, 4, 0, 0, 0, 0, 0};
    // HPACK: :method GET (0x82), :scheme http (0x86), :authority dynamic.test, :path /api.
    static constexpr u8 kHeadersPayload[] = {
        0x82, 0x86, 0x01, 0x0c, 'd', 'y',  'n',  'a', 'm', 'i', 'c',
        '.',  't',  'e',  's',  't', 0x04, 0x04, '/', 'a', 'p', 'i',
    };
    const u8 kHeadersFrame[9] = {0, 0, sizeof(kHeadersPayload), 1, 0x05, 0, 0, 0, 1};

    if (!send_all(fd, kPreface, sizeof(kPreface) - 1) ||
        !send_all(fd, kSettings, sizeof(kSettings)) ||
        !send_all(fd, kHeadersFrame, sizeof(kHeadersFrame)) ||
        !send_all(fd, kHeadersPayload, sizeof(kHeadersPayload))) {
        close(fd);
        return false;
    }

    range_int<0, 4096> body_len{};
    range_int<0, 4096> body_cap{};
    if (out_body != nullptr && !body_cap.try_set(out_body_cap)) {
        close(fd);
        return false;
    }
    bool got_headers = false;
    bool stream_done = false;
    u8 hdr[9]{};
    u8 payload[4096]{};
    for (range_int<0, 17> iter; iter.value() < 16 && !stream_done; ++iter) {
        if (!recv_exact(fd, hdr, sizeof(hdr))) break;
        const u64 raw_flen = decode_h2_u24(hdr);
        const u8 ftype = hdr[3];
        const u8 fflags = hdr[4];
        const u64 fstream = decode_h2_stream_id(hdr + 5);
        range_int<0, sizeof(payload) + 1> frame_len{};
        if (!frame_len.try_set(raw_flen)) break;
        if (frame_len.value() > 0 && !recv_exact(fd, payload, frame_len.to_u64())) break;
        if (fstream == 1 && ftype == 1) {  // HEADERS
            got_headers = true;
            parse_h2_status(payload, frame_len.value(), out_status);
            if ((fflags & 0x01u) != 0) stream_done = true;
        } else if (fstream == 1 && ftype == 0) {  // DATA
            if (out_body != nullptr && body_len.value() + 1 < body_cap.value()) {
                i64 avail = 0;
                range_int<1, 4096> avail_range{};
                if (try_difference(body_cap.value(), body_len.value() + 1, &avail) &&
                    avail_range.try_set(avail)) {
                    const auto copy_n = frame_len.value() < avail_range.value()
                                            ? frame_len.value()
                                            : avail_range.value();
                    range_int<0, 4096> copy_range{};
                    i64 next_len = 0;
                    if (copy_range.try_set(copy_n) &&
                        try_sum(body_len.value(), copy_range.value(), &next_len) &&
                        body_len.try_set(next_len)) {
                        __builtin_memcpy(out_body + (body_len.value() - copy_range.value()),
                                         payload,
                                         copy_range.to_u64());
                        out_body[body_len.index()] = '\0';
                    }
                }
            }
            if ((fflags & 0x01u) != 0) stream_done = true;
        }
    }
    close(fd);
    return got_headers && stream_done;
}

[[nodiscard]] u16 closed_loopback_port() {
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 1;
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        close(fd);
        return 1;
    }
    socklen_t len = sizeof(addr);
    u16 port = 1;
    if (getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0) {
        port = ntohs(addr.sin_port);
    }
    close(fd);
    return port;
}

u64 forward_fixed_strip_handler(
    void*, jit::HandlerCtx*, const u8*, decltype(Connection::req_header_end), void*) {
    return jit::HandlerResult{jit::HandlerAction::Forward,
                              std::to_underlying(RequestPolicyId::Http11FixedStrip),
                              0,
                              0,
                              jit::YieldKind::Forward}
        .pack();
}

template <typename LoopType>
struct DynamicLoopFixture {
    MappedUnique<LoopType> loop;
    PinnedConfigSlot config_slot{};
    ShardControlBlock control{};
    int listen_fd = -1;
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
        cfg->endpoint_table_store = store;
        config_slot = PinnedConfigSlot::borrowed(cfg);
        loop->config_ptr = &config_slot;
        loop->control = &control;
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
    auto uid = cfg->add_upstream("api", INADDR_LOOPBACK, 1);
    if (!uid.has_value() || uid.value() != 0) return false;
    return cfg->add_proxy("/api", /*method=*/0, /*upstream_id=*/0);
}

template <typename LoopType, typename Tc>
void run_retry_no_static_fallback_suite(Tc* _tc) {
    MiniOriginServer static_origin;
    REQUIRE(static_origin.start_v4("static-WRONG"));

    auto cfg = make_mapped<RouteConfig>();
    REQUIRE(cfg != nullptr);
    auto uid = cfg->add_upstream("api", INADDR_LOOPBACK, static_origin.port);
    REQUIRE(uid.has_value() && uid.value() == 0);
    REQUIRE(cfg->add_upstream_backend(0, INADDR_LOOPBACK, static_origin.port));
    cfg->upstreams[0].connect_attempts = 2;
    REQUIRE(cfg->add_proxy("/api", /*method=*/0, /*upstream_id=*/0));

    DynamicEndpointUpdater updater;
    const u8 kLoopback4[4] = {127, 0, 0, 1};
    const u16 dead_port = closed_loopback_port();
    const EndpointAddr eps[1] = {EndpointAddr::make_ipv4(kLoopback4, dead_port, 1, 0, 0)};
    auto pub = updater.apply_group_endpoints(0, eps, 1);
    REQUIRE(pub.has_value());

    DynamicLoopFixture<LoopType> server;
    if (!server.start(cfg.get(), &updater.store())) {
        static_origin.stop();
        return;
    }

    char resp[512]{};
    REQUIRE(http_get_local(server.port, resp, sizeof(resp)));
    CHECK(strstr(resp, "502") != nullptr);
    CHECK(strstr(resp, "static-WRONG") == nullptr);
    CHECK_EQ(static_origin.hits.load(std::memory_order_relaxed), 0);

    server.stop();
    static_origin.stop();
}

template <typename LoopType, typename Tc>
void run_h2_dynamic_suite(Tc* _tc) {
    MiniOriginServer origin_a;
    MiniOriginServer origin_b;
    REQUIRE(origin_a.start_v4("h2-origin-A"));
    REQUIRE(origin_b.start_v4("h2-origin-B"));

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
    {
        const EndpointAddr eps[1] = {EndpointAddr::make_ipv4(kLoopback4, origin_a.port, 1, 0, 0)};
        REQUIRE(updater.apply_group_endpoints(0, eps, 1).has_value());
        u16 status = 0;
        char body[256]{};
        REQUIRE(http2_get_api(server.port, &status, body, sizeof(body)));
        CHECK_EQ(status, 200u);
        CHECK(strstr(body, "h2-origin-A") != nullptr);
    }
    {
        updater.reclaim_retired();
        const EndpointAddr eps[1] = {EndpointAddr::make_ipv4(kLoopback4, origin_b.port, 1, 0, 0)};
        REQUIRE(updater.apply_group_endpoints(0, eps, 1).has_value());
        u16 status = 0;
        char body[256]{};
        REQUIRE(http2_get_api(server.port, &status, body, sizeof(body)));
        CHECK_EQ(status, 200u);
        CHECK(strstr(body, "h2-origin-B") != nullptr);
    }
    {
        updater.reclaim_retired();
        const EndpointAddr eps[1] = {EndpointAddr::make_ipv4(
            kLoopback4, origin_b.port, 1, 0, std::to_underlying(EndpointFlags::Draining))};
        REQUIRE(updater.apply_group_endpoints(0, eps, 1).has_value());
        u16 status = 0;
        char body[256]{};
        REQUIRE(http2_get_api(server.port, &status, body, sizeof(body)));
        CHECK_EQ(status, 503u);
    }

    MiniOriginServer origin_v6;
    if (origin_v6.start_v6("h2-origin-V6")) {
        updater.reclaim_retired();
        const u8 kLoopback6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        const EndpointAddr eps[1] = {EndpointAddr::make_ipv6(kLoopback6, origin_v6.port, 1, 0, 0)};
        REQUIRE(updater.apply_group_endpoints(0, eps, 1).has_value());
        u16 status = 0;
        char body[256]{};
        REQUIRE(http2_get_api(server.port, &status, body, sizeof(body)));
        CHECK_EQ(status, 200u);
        CHECK(strstr(body, "h2-origin-V6") != nullptr);
        origin_v6.stop();
    }

    server.stop();
    origin_a.stop();
    origin_b.stop();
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

        for (range_int<0, 4> k; k.value() < 3; ++k) {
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

TEST(dynamic_endpoint_loop, connect_retry_never_falls_back_to_static_backend_epoll) {
    run_retry_no_static_fallback_suite<RealLoop>(_tc);
}

#ifndef __APPLE__
TEST(dynamic_endpoint_loop, connect_retry_never_falls_back_to_static_backend_iouring) {
    run_retry_no_static_fallback_suite<IoUringEventLoop>(_tc);
}
#endif

TEST(dynamic_endpoint_loop, tls_idle_pool_and_retry_guards_exclude_dynamic_endpoints) {
    auto cfg = make_mapped<RouteConfig>();
    REQUIRE(cfg != nullptr);
    auto uid = cfg->add_upstream("tls_api", INADDR_LOOPBACK, 443);
    REQUIRE(uid.has_value() && uid.value() == 0);
    cfg->upstreams[0].tls.enabled = true;
    cfg->upstreams[0].connect_attempts = 2;

    auto retry_cfg = make_mapped<RouteConfig>();
    REQUIRE(retry_cfg != nullptr);
    auto retry_uid = retry_cfg->add_upstream("retry_api", INADDR_LOOPBACK, 8080);
    REQUIRE(retry_uid.has_value() && retry_uid.value() == 0);
    retry_cfg->upstreams[0].connect_attempts = 2;
    REQUIRE(retry_cfg->add_upstream_backend(0, INADDR_LOOPBACK, 8081));

    auto loop = make_mapped<RealLoop>();
    REQUIRE(loop != nullptr);
    PinnedConfigSlot slot = PinnedConfigSlot::borrowed(cfg.get());
    UpstreamPool pool{};
    pool.endpoint_capacity = 4;
    loop->config_ptr = &slot;
    loop->upstream = &pool;
    loop->h1_tls_reuse_enabled = true;

    Connection conn{};
    conn.reset();
    conn.request_config = slot;
    conn.upstream_idx = 0;
    conn.upstream_backend_idx = 0;
    conn.protocol = ConnProtocol::Http11;
    conn.req_http_version = std::to_underlying(HttpVersion::Http11);
    conn.req_method = std::to_underlying(LogHttpMethod::Get);
    conn.req_body_mode = BodyMode::None;
    conn.upstream_attempts = 1;

    CHECK(h1_tls_reuse_request_allowed(loop.get(), conn));

    conn.dynamic_endpoint_addr_len = range_constant<sizeof(sockaddr_in)>().value();
    CHECK(!h1_tls_reuse_request_allowed(loop.get(), conn));
    CHECK(!h1_tls_park(loop.get(), conn, true));
    CHECK(!h1_tls_take(loop.get(), conn));
    CHECK(!loop->submit_connect(conn, &cfg->upstreams[0].addrs[0], sizeof(sockaddr_in)));

    conn.request_config = PinnedConfigSlot::borrowed(retry_cfg.get());
    CHECK(!try_connect_next_backend(loop.get(), conn));
    CHECK(!connect_retry_identity_valid(loop.get(), conn));

    conn.request_config = slot;
    conn.clear_dynamic_endpoint();
    conn.set_dynamic_endpoint_pinned(true);
    CHECK(!h1_tls_reuse_request_allowed(loop.get(), conn));
    CHECK(!h1_tls_park(loop.get(), conn, true));
    CHECK(!h1_tls_take(loop.get(), conn));
    conn.request_config = PinnedConfigSlot::borrowed(retry_cfg.get());
    CHECK(!try_connect_next_backend(loop.get(), conn));
}

TEST(dynamic_endpoint_loop, cache_hit_and_request_boundary_clear_dynamic_pin) {
    auto cfg = make_mapped<RouteConfig>();
    REQUIRE(cfg != nullptr);
    auto uid = cfg->add_upstream("api", INADDR_LOOPBACK, 1);
    REQUIRE(uid.has_value() && uid.value() == 0);
    REQUIRE(cfg->add_proxy("/api", /*method=*/0, /*upstream_id=*/0));
    cfg->routes[0].http_cache_ttl = 60;
    cfg->http_cache_route_count = 1;
    cfg->http_cache_identity = 42;

    auto loop = make_mapped<RealLoop>();
    REQUIRE(loop != nullptr);

    static u8 recv_storage[4096];
    static u8 send_storage[4096];
    static constexpr char kReq[] = "GET /api HTTP/1.1\r\nHost: cache.test\r\n\r\n";
    time_t now = time(nullptr);
    tm utc{};
    REQUIRE(gmtime_r(&now, &utc) != nullptr);
    char date_hdr[64]{};
    REQUIRE(strftime(date_hdr, sizeof(date_hdr), "%a, %d %b %Y %H:%M:%S GMT", &utc) > 0);
    char resp_buf[256]{};
    const int resp_len = snprintf(resp_buf,
                                  sizeof(resp_buf),
                                  "HTTP/1.1 200 OK\r\nDate: %s\r\nContent-Length: 2\r\n"
                                  "Cache-Control: max-age=60\r\n\r\nok",
                                  date_hdr);
    REQUIRE(resp_len > 0);

    Connection conn{};
    conn.reset();
    conn.recv_buf.bind(recv_storage, sizeof(recv_storage));
    conn.send_buf.bind(send_storage, sizeof(send_storage));
    REQUIRE_EQ(conn.recv_buf.write(reinterpret_cast<const u8*>(kReq), sizeof(kReq) - 1),
               sizeof(kReq) - 1);
    conn.req_header_end = sizeof(kReq) - 1;
    conn.keep_alive = true;
    conn.req_keep_alive = true;
    conn.protocol = ConnProtocol::Http11;

    // Seed cache entry for GET /api.
    http_cache_prepare(conn, cfg.get(), 0, 60, conn.recv_buf.data(), conn.req_header_end);
    i64 written = 0;
    const auto miss = http_cache_lookup(conn,
                                        conn.recv_buf.data(),
                                        conn.req_header_end,
                                        true,
                                        conn.send_buf.write_ptr(),
                                        conn.send_buf.write_avail(),
                                        &written);
    REQUIRE_EQ(miss, HttpCache::Result::Miss);
    http_cache_complete(conn, reinterpret_cast<const u8*>(resp_buf), resp_len);

    // Simulate a pin created before try_http_cache_response(): hit must clear it.
    http_cache_prepare(conn, cfg.get(), 0, 60, conn.recv_buf.data(), conn.req_header_end);
    conn.dynamic_endpoint_addr_len = range_constant<sizeof(sockaddr_in)>().value();
    conn.set_dynamic_endpoint_pinned(true);
    CHECK(try_http_cache_response(loop.get(), conn, 0));
    CHECK(!conn.dynamic_endpoint_pinned());
    CHECK_EQ(conn.dynamic_endpoint_addr_len, 0);

    // Keep-alive transition also clears dynamic endpoint state.
    conn.id = 0;
    conn.dynamic_endpoint_addr_len = range_constant<sizeof(sockaddr_in)>().value();
    conn.set_dynamic_endpoint_pinned(true);
    auto permit = KeepAliveLedger::try_prove_http1_keep_alive(conn, false);
    REQUIRE(permit);
    conn.transition_to_reading_next_http1_header(permit.transfer(), &on_header_received<RealLoop>);
    CHECK(!conn.dynamic_endpoint_pinned());
    CHECK_EQ(conn.dynamic_endpoint_addr_len, 0);

    // End-to-end keep-alive: dynamic GET /api followed on same socket by static GET /static.
    MiniOriginServer dyn_origin;
    dyn_origin.keep_alive_resp = true;
    MiniOriginServer static_origin;
    REQUIRE(dyn_origin.start_v4("dyn-OK"));
    REQUIRE(static_origin.start_v4("static-OK"));

    auto e2e_cfg = make_mapped<RouteConfig>();
    REQUIRE(e2e_cfg != nullptr);
    auto u0 = e2e_cfg->add_upstream("dyn", INADDR_LOOPBACK, 1);
    auto u1 = e2e_cfg->add_upstream("static", INADDR_LOOPBACK, static_origin.port);
    REQUIRE(u0.has_value() && u0.value() == 0);
    REQUIRE(u1.has_value() && u1.value() == 1);
    REQUIRE(e2e_cfg->add_proxy("/dyn", 0, 0));
    REQUIRE(e2e_cfg->add_proxy("/static", 0, 1));

    DynamicEndpointUpdater updater;
    const u8 kLoopback4[4] = {127, 0, 0, 1};
    const EndpointAddr eps[1] = {EndpointAddr::make_ipv4(kLoopback4, dyn_origin.port, 1, 0, 0)};
    REQUIRE(updater.apply_group_endpoints(0, eps, 1).has_value());

    DynamicLoopFixture<RealLoop> server;
    if (server.start(e2e_cfg.get(), &updater.store())) {
        const int fd = connect_to(server.port);
        REQUIRE(fd >= 0);
        timeval tv{};
        tv.tv_sec = 5;
        tv.tv_usec = 0;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        static constexpr char kReq1[] =
            "GET /dyn HTTP/1.1\r\nHost: t\r\nConnection: keep-alive\r\n\r\n";
        static constexpr char kReq2[] =
            "GET /static HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
        REQUIRE(send_all(fd, kReq1, sizeof(kReq1) - 1));
        char buf1[512]{};
        const ssize_t n1 = recv(fd, buf1, sizeof(buf1) - 1, 0);
        range_int<1, sizeof(buf1)> r1{};
        REQUIRE(r1.try_set(n1));
        buf1[r1.index()] = '\0';
        CHECK(strstr(buf1, "dyn-OK") != nullptr);

        REQUIRE(send_all(fd, kReq2, sizeof(kReq2) - 1));
        char buf2[512]{};
        range_int<0, sizeof(buf2)> total2{};
        while (total2.value() + 1 < range_constant<sizeof(buf2)>().value()) {
            i64 rem = 0;
            range_int<1, sizeof(buf2)> rem_range{};
            if (!try_difference(range_constant<sizeof(buf2)>().value(), total2.value() + 1, &rem) ||
                !rem_range.try_set(rem))
                break;
            const ssize_t n2 = recv(fd, buf2 + total2.index(), rem_range.to_u64(), 0);
            if (n2 <= 0) break;
            range_int<1, sizeof(buf2)> chunk{};
            if (!chunk.try_set(n2) || chunk > rem_range ||
                !total2.try_set_at_most(total2 + chunk, range_constant<sizeof(buf2) - 1>()))
                break;
        }
        buf2[total2.index()] = '\0';
        CHECK(strstr(buf2, "static-OK") != nullptr);
        close(fd);
        server.stop();
    }
    dyn_origin.stop();
    static_origin.stop();
}

TEST(dynamic_endpoint_loop, h2_downstream_dynamic_switch_drain_and_v6_epoll) {
    run_h2_dynamic_suite<RealLoop>(_tc);
}

#ifndef __APPLE__
TEST(dynamic_endpoint_loop, h2_downstream_dynamic_switch_drain_and_v6_iouring) {
    run_h2_dynamic_suite<IoUringEventLoop>(_tc);
}
#endif

TEST(dynamic_endpoint_loop, load_balance_policy_honored_and_unsupported_fail_closed) {
    DynamicEndpointUpdater updater;
    const u8 kLoopback4[4] = {127, 0, 0, 1};
    const u8 kLoopback6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    const EndpointAddr eps[3] = {
        EndpointAddr::make_ipv4(kLoopback4, 9001, 1, 0, 0),
        EndpointAddr::make_ipv4(kLoopback4, 9002, 1, 0, 0),
        EndpointAddr::make_ipv6(kLoopback6, 9003, 1, 0, 0),
    };
    REQUIRE(updater.apply_group_endpoints(0, eps, 3).has_value());

    auto cfg = make_mapped<RouteConfig>();
    REQUIRE(cfg != nullptr);
    cfg->endpoint_table_store = &updater.store();
    auto loop = make_mapped<RealLoop>();
    REQUIRE(loop != nullptr);
    Connection conn{};

    auto pinned_port = [&]() -> u16 {
        if (conn.dynamic_endpoint_addr.ss_family == AF_INET) {
            sockaddr_in v4{};
            __builtin_memcpy(&v4, &conn.dynamic_endpoint_addr, sizeof(v4));
            return ntohs(v4.sin_port);
        }
        if (conn.dynamic_endpoint_addr.ss_family == AF_INET6) {
            sockaddr_in6 v6{};
            __builtin_memcpy(&v6, &conn.dynamic_endpoint_addr, sizeof(v6));
            return ntohs(v6.sin6_port);
        }
        return 0;
    };

    // RoundRobin rotates 9001 -> 9002 -> 9003.
    ForwardLoadBalance rr{};
    rr.site = 1;
    rr.policy = LoadBalancePolicy::RoundRobin;
    REQUIRE(loop->pin_dynamic_endpoint(conn, cfg.get(), 0, rr));
    CHECK_EQ(pinned_port(), 9001u);
    REQUIRE(loop->pin_dynamic_endpoint(conn, cfg.get(), 0, rr));
    CHECK_EQ(pinned_port(), 9002u);
    REQUIRE(loop->pin_dynamic_endpoint(conn, cfg.get(), 0, rr));
    CHECK_EQ(pinned_port(), 9003u);

    // ConsistentHash with valid digest is deterministic across repeated calls.
    ForwardLoadBalance ch{};
    ch.site = 1;
    ch.policy = LoadBalancePolicy::ConsistentHash;
    ch.hash_status = 1;
    for (range_int<0, 33> i; i.value() < 32; ++i)
        ch.hash_digest[i.index()] = (i + range_constant<1>()).to<u8>();
    REQUIRE(loop->pin_dynamic_endpoint(conn, cfg.get(), 0, ch));
    const u16 first_port = pinned_port();
    CHECK(first_port == 9001u || first_port == 9002u || first_port == 9003u);
    for (range_int<0, 9> i; i.value() < 8; ++i) {
        REQUIRE(loop->pin_dynamic_endpoint(conn, cfg.get(), 0, ch));
        CHECK_EQ(pinned_port(), first_port);
    }

    // ConsistentHash without valid hash_status fails closed.
    ForwardLoadBalance ch_bad = ch;
    ch_bad.hash_status = 0;
    CHECK(!loop->pin_dynamic_endpoint(conn, cfg.get(), 0, ch_bad));
    CHECK(!conn.dynamic_endpoint_pinned());
    CHECK_EQ(conn.dynamic_endpoint_addr_len, 0);

    // LeastRequests fails closed (multi-endpoint and single-endpoint).
    ForwardLoadBalance lr{};
    lr.site = 1;
    lr.policy = LoadBalancePolicy::LeastRequests;
    CHECK(!loop->pin_dynamic_endpoint(conn, cfg.get(), 0, lr));
    CHECK(!conn.dynamic_endpoint_pinned());

    updater.reclaim_retired();
    const EndpointAddr one[1] = {EndpointAddr::make_ipv4(kLoopback4, 9010, 1, 0, 0)};
    REQUIRE(updater.apply_group_endpoints(0, one, 1).has_value());
    CHECK(!loop->pin_dynamic_endpoint(conn, cfg.get(), 0, lr));

    // Weighted RoundRobin honors published weights (1:3 -> 2:6 over 8, 1:99 -> 1:99 over 100).
    updater.reclaim_retired();
    loop->dynamic_endpoint_site_cursor[0] = 0;
    const EndpointAddr weighted_1_3[2] = {
        EndpointAddr::make_ipv4(kLoopback4, 9101, 1, 0, 0),
        EndpointAddr::make_ipv4(kLoopback4, 9102, 3, 0, 0),
    };
    REQUIRE(updater.apply_group_endpoints(0, weighted_1_3, 2).has_value());
    range_int<0, 9> hits_9101{};
    range_int<0, 9> hits_9102{};
    for (range_int<0, 9> i; i.value() < 8; ++i) {
        REQUIRE(loop->pin_dynamic_endpoint(conn, cfg.get(), 0, rr));
        const u16 port = pinned_port();
        if (port == 9101u)
            ++hits_9101;
        else if (port == 9102u)
            ++hits_9102;
    }
    CHECK_EQ(hits_9101.value(), 2);
    CHECK_EQ(hits_9102.value(), 6);

    updater.reclaim_retired();
    loop->dynamic_endpoint_site_cursor[0] = 0;
    const EndpointAddr weighted_1_99[2] = {
        EndpointAddr::make_ipv4(kLoopback4, 9201, 1, 0, 0),
        EndpointAddr::make_ipv4(kLoopback4, 9202, 99, 0, 0),
    };
    REQUIRE(updater.apply_group_endpoints(0, weighted_1_99, 2).has_value());
    range_int<0, 101> hits_9201{};
    range_int<0, 101> hits_9202{};
    for (range_int<0, 101> i; i.value() < 100; ++i) {
        REQUIRE(loop->pin_dynamic_endpoint(conn, cfg.get(), 0, rr));
        const u16 port = pinned_port();
        if (port == 9201u)
            ++hits_9201;
        else if (port == 9202u)
            ++hits_9202;
    }
    CHECK_EQ(hits_9201.value(), 1);
    CHECK_EQ(hits_9202.value(), 99);

    // Distinct compiled forward sites keep independent round-robin cursors; native callers
    // without a site (site=0, policy=None) keep their own per-upstream fallback cursor.
    updater.reclaim_retired();
    loop->dynamic_endpoint_site_cursor[0] = 0;
    loop->dynamic_endpoint_site_cursor[1] = 0;
    loop->dynamic_endpoint_cursor[0] = 0;
    const EndpointAddr pair[2] = {
        EndpointAddr::make_ipv4(kLoopback4, 9301, 1, 0, 0),
        EndpointAddr::make_ipv4(kLoopback4, 9302, 1, 0, 0),
    };
    REQUIRE(updater.apply_group_endpoints(0, pair, 2).has_value());
    ForwardLoadBalance site_a{};
    site_a.site = 1;
    site_a.policy = LoadBalancePolicy::RoundRobin;
    ForwardLoadBalance site_b{};
    site_b.site = 2;
    site_b.policy = LoadBalancePolicy::RoundRobin;
    ForwardLoadBalance native{};
    native.site = 0;
    native.policy = LoadBalancePolicy::None;
    REQUIRE(loop->pin_dynamic_endpoint(conn, cfg.get(), 0, site_a));
    CHECK_EQ(pinned_port(), 9301u);
    REQUIRE(loop->pin_dynamic_endpoint(conn, cfg.get(), 0, site_b));
    CHECK_EQ(pinned_port(), 9301u);
    REQUIRE(loop->pin_dynamic_endpoint(conn, cfg.get(), 0, site_a));
    CHECK_EQ(pinned_port(), 9302u);
    REQUIRE(loop->pin_dynamic_endpoint(conn, cfg.get(), 0, site_b));
    CHECK_EQ(pinned_port(), 9302u);
    REQUIRE(loop->pin_dynamic_endpoint(conn, cfg.get(), 0, native));
    CHECK_EQ(pinned_port(), 9301u);
    REQUIRE(loop->pin_dynamic_endpoint(conn, cfg.get(), 0, site_a));
    CHECK_EQ(pinned_port(), 9301u);
    REQUIRE(loop->pin_dynamic_endpoint(conn, cfg.get(), 0, native));
    CHECK_EQ(pinned_port(), 9302u);
}

TEST(dynamic_endpoint_loop, config_reload_isolates_endpoint_table_stores) {
    MiniOriginServer origin_a;
    MiniOriginServer origin_b;
    REQUIRE(origin_a.start_v4("cfg-A"));
    REQUIRE(origin_b.start_v4("cfg-B"));

    DynamicEndpointUpdater updater_a;
    DynamicEndpointUpdater updater_b;
    const u8 kLoopback4[4] = {127, 0, 0, 1};
    const EndpointAddr eps_a[1] = {EndpointAddr::make_ipv4(kLoopback4, origin_a.port, 1, 0, 0)};
    const EndpointAddr eps_b[1] = {EndpointAddr::make_ipv4(kLoopback4, origin_b.port, 1, 0, 0)};
    REQUIRE(updater_a.apply_group_endpoints(0, eps_a, 1).has_value());
    REQUIRE(updater_b.apply_group_endpoints(0, eps_b, 1).has_value());

    auto cfg_a = make_mapped<RouteConfig>();
    auto cfg_b = make_mapped<RouteConfig>();
    auto cfg_c = make_mapped<RouteConfig>();
    REQUIRE(cfg_a != nullptr && cfg_b != nullptr && cfg_c != nullptr);
    REQUIRE(build_placeholder_proxy_config(cfg_a.get()));
    REQUIRE(build_placeholder_proxy_config(cfg_b.get()));
    REQUIRE(build_placeholder_proxy_config(cfg_c.get()));
    cfg_a->endpoint_table_store = &updater_a.store();
    cfg_b->endpoint_table_store = &updater_b.store();
    cfg_c->endpoint_table_store = nullptr;

    // On a single loop, concurrent requests pinned to different RouteConfigs resolve strictly
    // from their own config's EndpointTableStore (never sharing a loop-global namespace).
    auto loop = make_mapped<RealLoop>();
    REQUIRE(loop != nullptr);
    PinnedConfigSlot active_slot = PinnedConfigSlot::borrowed(cfg_c.get());
    loop->config_ptr = &active_slot;
    Connection conn{};
    ForwardLoadBalance rr{};
    rr.site = 1;
    rr.policy = LoadBalancePolicy::RoundRobin;
    auto pinned_v4_port = [&]() -> u16 {
        sockaddr_in v4{};
        __builtin_memcpy(&v4, &conn.dynamic_endpoint_addr, sizeof(v4));
        return ntohs(v4.sin_port);
    };

    CHECK(loop->has_dynamic_endpoint_group(cfg_a.get(), 0));
    CHECK(loop->has_dynamic_endpoint_group(cfg_b.get(), 0));
    CHECK(!loop->has_dynamic_endpoint_group(cfg_c.get(), 0));
    REQUIRE(loop->pin_dynamic_endpoint(conn, cfg_a.get(), 0, rr));
    CHECK_EQ(pinned_v4_port(), origin_a.port);
    REQUIRE(loop->pin_dynamic_endpoint(conn, cfg_b.get(), 0, rr));
    CHECK_EQ(pinned_v4_port(), origin_b.port);
    CHECK(!loop->pin_dynamic_endpoint(conn, cfg_c.get(), 0, rr));

    // End-to-end: separate configs each route upstream 0 to their own bound store.
    DynamicLoopFixture<RealLoop> server_a;
    if (server_a.start(cfg_a.get(), &updater_a.store())) {
        char resp[512]{};
        REQUIRE(http_get_local(server_a.port, resp, sizeof(resp)));
        CHECK(strstr(resp, "cfg-A") != nullptr);
        server_a.stop();
    }
    DynamicLoopFixture<RealLoop> server_b;
    if (server_b.start(cfg_b.get(), &updater_b.store())) {
        char resp[512]{};
        REQUIRE(http_get_local(server_b.port, resp, sizeof(resp)));
        CHECK(strstr(resp, "cfg-B") != nullptr);
        server_b.stop();
    }

    origin_a.stop();
    origin_b.stop();
}

TEST(dynamic_endpoint_loop, passive_health_ignores_dynamic_endpoints) {
    reset_backend_health();
    auto cfg = make_mapped<RouteConfig>();
    REQUIRE(cfg != nullptr);
    auto uid = cfg->add_upstream("api", INADDR_LOOPBACK, 8080);
    REQUIRE(uid.has_value() && uid.value() == 0);
    auto& policy = cfg->upstreams[0].passive_health;
    policy.enabled = true;
    policy.tcp_failures = 1;
    policy.timeouts = 1;
    policy.http_failures = 1;
    policy.successes = 1;
    policy.healthy_statuses[0] = 1ull;           // 200
    policy.unhealthy_statuses[4] = 1ull << 44u;  // 500
    REQUIRE(policy.valid());

    auto loop = make_mapped<RealLoop>();
    REQUIRE(loop != nullptr);
    PinnedConfigSlot slot = PinnedConfigSlot::borrowed(cfg.get());
    loop->config_ptr = &slot;

    Connection conn{};
    conn.reset();
    conn.request_config = slot;
    conn.upstream_idx = 0;
    conn.upstream_backend_idx = 0;
    conn.upstream_fd = 1;
    conn.upstream_episode = 1;
    conn.proxy_resp_started = false;

    // Dynamic destination (addr_len != 0) must not taint static backend 0.
    conn.dynamic_endpoint_addr_len = range_constant<sizeof(sockaddr_in)>().value();
    record_passive_connect_result(loop.get(), cfg.get(), conn, -ECONNREFUSED);
    record_passive_response_status(loop.get(), cfg.get(), conn, 500);
    record_passive_timeout(loop.get(), conn);
    CHECK(!backend_ejected(0, 0, monotonic_us()));

    // Dynamic destination (pinned flag only) must also not taint static backend 0.
    conn.clear_dynamic_endpoint();
    conn.set_dynamic_endpoint_pinned(true);
    conn.upstream_episode = 2;
    record_passive_connect_result(loop.get(), cfg.get(), conn, -ECONNREFUSED);
    record_passive_response_status(loop.get(), cfg.get(), conn, 500);
    record_passive_timeout(loop.get(), conn);
    CHECK(!backend_ejected(0, 0, monotonic_us()));

    // Control: clearing dynamic state restores passive health accounting for static backend 0.
    conn.clear_dynamic_endpoint();
    conn.upstream_episode = 3;
    record_passive_connect_result(loop.get(), cfg.get(), conn, -ECONNREFUSED);
    CHECK(backend_ejected(0, 0, monotonic_us()));
    reset_backend_health();
}

TEST(dynamic_endpoint_loop, h1ws_h2_upgrade_rejects_dynamic_endpoint_group) {
    MiniOriginServer static_origin;
    REQUIRE(static_origin.start_v4("static-H2WS-WRONG"));

    auto cfg = make_mapped<RouteConfig>();
    REQUIRE(cfg != nullptr);
    auto uid = cfg->add_upstream("ws_h2", INADDR_LOOPBACK, static_origin.port);
    REQUIRE(uid.has_value() && uid.value() == 0);
    cfg->upstreams[0].http2 = true;
    REQUIRE(cfg->add_proxy("/ws", /*method=*/0, /*upstream_id=*/0));

    DynamicEndpointUpdater updater;
    const u8 kLoopback4[4] = {127, 0, 0, 1};
    const EndpointAddr eps[1] = {EndpointAddr::make_ipv4(kLoopback4, 9301, 1, 0, 0)};
    REQUIRE(updater.apply_group_endpoints(0, eps, 1).has_value());

    // Direct guard check: h1ws_h2_start refuses dynamic group and dynamic connection state.
    auto loop = make_mapped<RealLoop>();
    REQUIRE(loop != nullptr);
    PinnedConfigSlot slot = PinnedConfigSlot::borrowed(cfg.get());
    loop->config_ptr = &slot;
    cfg->endpoint_table_store = &updater.store();
    Connection conn{};
    conn.reset();
    conn.request_config = slot;
    conn.req_wants_upgrade = true;
    CHECK(!h1ws_h2_start(loop.get(), conn, &cfg->routes[0], 0));
    cfg->endpoint_table_store = nullptr;
    conn.dynamic_endpoint_addr_len = range_constant<sizeof(sockaddr_in)>().value();
    CHECK(!h1ws_h2_start(loop.get(), conn, &cfg->routes[0], 0));
    conn.clear_dynamic_endpoint();
    conn.set_dynamic_endpoint_pinned(true);
    CHECK(!h1ws_h2_start(loop.get(), conn, &cfg->routes[0], 0));

    // End-to-end H1 WebSocket upgrade to H2 upstream with dynamic group returns 503 and never
    // touches the static origin.
    DynamicLoopFixture<RealLoop> server;
    if (server.start(cfg.get(), &updater.store())) {
        const int fd = connect_to(server.port);
        REQUIRE(fd >= 0);
        timeval tv{};
        tv.tv_sec = 5;
        tv.tv_usec = 0;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        static constexpr char kWsReq[] =
            "GET /ws HTTP/1.1\r\n"
            "Host: dynamic.test\r\n"
            "Connection: Upgrade\r\n"
            "Upgrade: websocket\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
        REQUIRE(send_all(fd, kWsReq, sizeof(kWsReq) - 1));
        char resp[512]{};
        range_int<0, sizeof(resp)> total{};
        while (total.value() + 1 < range_constant<sizeof(resp)>().value()) {
            i64 rem = 0;
            range_int<1, sizeof(resp)> rem_range{};
            if (!try_difference(range_constant<sizeof(resp)>().value(), total.value() + 1, &rem) ||
                !rem_range.try_set(rem))
                break;
            const ssize_t n = recv(fd, resp + total.index(), rem_range.to_u64(), 0);
            if (n <= 0) break;
            range_int<1, sizeof(resp)> chunk{};
            if (!chunk.try_set(n) || chunk > rem_range ||
                !total.try_set_at_most(total + chunk, range_constant<sizeof(resp) - 1>()))
                break;
        }
        resp[total.index()] = '\0';
        CHECK(strstr(resp, "503") != nullptr);
        CHECK_EQ(static_origin.hits.load(std::memory_order_relaxed), 0);
        close(fd);
        server.stop();
    }
    static_origin.stop();
}

TEST(dynamic_endpoint_loop, h2_grpc_delegation_rejects_dynamic_endpoint_group) {
    MiniOriginServer static_origin;
    REQUIRE(static_origin.start_v4("static-GRPC-WRONG"));

    auto cfg = make_mapped<RouteConfig>();
    REQUIRE(cfg != nullptr);
    auto uid = cfg->add_upstream("grpc_h2", INADDR_LOOPBACK, static_origin.port);
    REQUIRE(uid.has_value() && uid.value() == 0);
    cfg->upstreams[0].http2 = true;
    REQUIRE(cfg->add_proxy("/grpc", /*method=*/0, /*upstream_id=*/0));

    DynamicEndpointUpdater updater;
    const u8 kLoopback4[4] = {127, 0, 0, 1};
    const EndpointAddr eps[1] = {EndpointAddr::make_ipv4(kLoopback4, 9401, 1, 0, 0)};
    REQUIRE(updater.apply_group_endpoints(0, eps, 1).has_value());

    // End-to-end downstream H2 POST with application/grpc hits grpc_start() -> grpc_start_impl()
    // and fails closed with :status: 503 instead of connecting to static_origin.
    DynamicLoopFixture<RealLoop> server;
    if (server.start(cfg.get(), &updater.store())) {
        const int fd = connect_to(server.port);
        REQUIRE(fd >= 0);
        timeval tv{};
        tv.tv_sec = 5;
        tv.tv_usec = 0;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        static constexpr char kPreface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        static constexpr u8 kSettings[9] = {0, 0, 0, 4, 0, 0, 0, 0, 0};
        // HPACK: :method POST (0x83), :scheme http (0x86), :authority dynamic.test,
        // :path /grpc, content-type: application/grpc, te: trailers.
        static constexpr u8 kHeadersPayload[] = {
            0x83, 0x86, 0x01, 0x0c, 'd',  'y', 'n', 'a', 'm', 'i',  'c',  '.',  't', 'e',
            's',  't',  0x04, 0x05, '/',  'g', 'r', 'p', 'c', 0x0f, 0x10, 0x10, 'a', 'p',
            'p',  'l',  'i',  'c',  'a',  't', 'i', 'o', 'n', '/',  'g',  'r',  'p', 'c',
            0x00, 0x02, 't',  'e',  0x08, 't', 'r', 'a', 'i', 'l',  'e',  'r',  's',
        };
        const u8 kHeadersFrame[9] = {0, 0, sizeof(kHeadersPayload), 1, 0x05, 0, 0, 0, 1};
        REQUIRE(send_all(fd, kPreface, sizeof(kPreface) - 1));
        REQUIRE(send_all(fd, kSettings, sizeof(kSettings)));
        REQUIRE(send_all(fd, kHeadersFrame, sizeof(kHeadersFrame)));
        REQUIRE(send_all(fd, kHeadersPayload, sizeof(kHeadersPayload)));

        u16 status = 0;
        u8 hdr[9]{};
        u8 payload[4096]{};
        for (range_int<0, 17> iter; iter.value() < 16 && status == 0; ++iter) {
            if (!recv_exact(fd, hdr, sizeof(hdr))) break;
            const u64 raw_flen = decode_h2_u24(hdr);
            const u8 ftype = hdr[3];
            const u64 fstream = decode_h2_stream_id(hdr + 5);
            range_int<0, sizeof(payload) + 1> frame_len{};
            if (!frame_len.try_set(raw_flen)) break;
            if (frame_len.value() > 0 && !recv_exact(fd, payload, frame_len.to_u64())) break;
            if (fstream == 1 && ftype == 1) {
                parse_h2_status(payload, frame_len.value(), &status);
            }
        }
        CHECK_EQ(status, 503u);
        CHECK_EQ(static_origin.hits.load(std::memory_order_relaxed), 0);
        close(fd);
        server.stop();
    }
    static_origin.stop();
}

TEST(dynamic_endpoint_loop, request_policy_materializes_dynamic_host_and_rejects_v6) {
    MiniOriginServer origin_a;
    REQUIRE(origin_a.start_v4("pol-A"));

    auto cfg = make_mapped<RouteConfig>();
    REQUIRE(cfg != nullptr);
    auto uid = cfg->add_upstream("api", INADDR_LOOPBACK, 1);  // placeholder port 1
    REQUIRE(uid.has_value() && uid.value() == 0);
    REQUIRE(cfg->add_jit_handler("/pol", 0, &forward_fixed_strip_handler));

    DynamicEndpointUpdater updater;
    const u8 kLoopback4[4] = {127, 0, 0, 1};
    const EndpointAddr eps[1] = {EndpointAddr::make_ipv4(kLoopback4, origin_a.port, 1, 0, 0)};
    REQUIRE(updater.apply_group_endpoints(0, eps, 1).has_value());

    DynamicLoopFixture<RealLoop> server;
    if (server.start(cfg.get(), &updater.store())) {
        char resp[512]{};
        REQUIRE(http_get_local_path(server.port, "/pol", resp, sizeof(resp)));
        CHECK(strstr(resp, "200 OK") != nullptr);
        CHECK(strstr(resp, "pol-A") != nullptr);

        char expected_host[64]{};
        snprintf(expected_host, sizeof(expected_host), "127.0.0.1:%u", origin_a.port);
        char got_host[128]{};
        origin_a.copy_last_host(got_host, sizeof(got_host));
        CHECK_EQ(strcmp(got_host, expected_host), 0);

        // IPv6 dynamic endpoint with endpoint-rewriting policy fails closed (no placeholder Host).
        MiniOriginServer origin_v6;
        if (origin_v6.start_v6("pol-V6")) {
            updater.reclaim_retired();
            const u8 kLoopback6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
            const EndpointAddr v6_eps[1] = {
                EndpointAddr::make_ipv6(kLoopback6, origin_v6.port, 1, 0, 0)};
            REQUIRE(updater.apply_group_endpoints(0, v6_eps, 1).has_value());

            char resp_v6[512]{};
            REQUIRE(http_get_local_path(server.port, "/pol", resp_v6, sizeof(resp_v6)));
            CHECK(strstr(resp_v6, "400") != nullptr);
            CHECK_EQ(origin_v6.hits.load(std::memory_order_relaxed), 0);
            origin_v6.stop();
        }
        server.stop();
    }
    origin_a.stop();

    // Preserve-host policy remains usable with IPv6 dynamic endpoints.
    static u8 recv_buf[2048];
    static u8 send_buf[2048];
    static constexpr char kReq[] = "GET /pol HTTP/1.1\r\nHost: client.test\r\n\r\n";
    Connection conn{};
    conn.reset();
    ReceiveSliceFixture::slot(conn.recv_slice) =
        SliceSlot::from_raw(recv_buf, SlicePool::kSliceSize);
    conn.send_slice = SliceSlot::from_raw(send_buf, SlicePool::kSliceSize);
    conn.recv_buf.bind(recv_buf, sizeof(recv_buf));
    conn.send_buf.bind(send_buf, sizeof(send_buf));
    REQUIRE_EQ(conn.recv_buf.write(reinterpret_cast<const u8*>(kReq), sizeof(kReq) - 1),
               sizeof(kReq) - 1);
    conn.req_header_end = sizeof(kReq) - 1;
    conn.protocol = ConnProtocol::Http11;
    conn.req_http_version = std::to_underlying(HttpVersion::Http11);
    sockaddr_in6 v6{};
    v6.sin6_family = AF_INET6;
    v6.sin6_addr = in6addr_loopback;
    v6.sin6_port = htons(8443);
    __builtin_memcpy(&conn.dynamic_endpoint_addr, &v6, sizeof(v6));
    conn.dynamic_endpoint_addr_len = range_constant<sizeof(sockaddr_in6)>().value();
    CHECK(!apply_request_policy_for_target(
        conn, sockaddr_in{}, true, std::to_underlying(RequestPolicyId::Http11FixedStrip)));
    CHECK(apply_request_policy_for_target(
        conn,
        sockaddr_in{},
        true,
        std::to_underlying(RequestPolicyId::Http11PreserveHostLowercase)));
}

struct UdsPushArgs {
    const char* socket_path = nullptr;
    u64 generation = 0;
    const u8* payload = nullptr;
    i64 payload_len = 0;
    bool ok = false;
    HotloadControlHeader reply{};
};

void* uds_push_thread(void* arg) {
    auto* a = reinterpret_cast<UdsPushArgs*>(arg);
    auto rc = send_hotload_uds_frame(a->socket_path,
                                     HotloadControlOp::ApplyEndpointSnapshot,
                                     a->generation,
                                     a->payload,
                                     a->payload_len,
                                     2000);
    if (rc.has_value()) {
        a->ok = true;
        a->reply = rc.value();
    }
    return nullptr;
}

template <typename LoopType, typename Tc>
void run_hotload_uds_live_endpoint_suite(Tc* _tc, const char* tag) {
    MiniOriginServer origin_a;
    MiniOriginServer origin_b;
    REQUIRE(origin_a.start_v4("uds-origin-A"));
    REQUIRE(origin_b.start_v4("uds-origin-B"));

    auto cfg = make_mapped<RouteConfig>();
    REQUIRE(cfg != nullptr);
    REQUIRE(cfg->add_upstream("svc", INADDR_LOOPBACK, 1));
    REQUIRE(cfg->add_proxy("/api", /*method=*/0, /*upstream_id=*/0));

    EndpointTableStore store{};
    HotloadUdsServer uds{};
    char sock_path[96]{};
    range_int<0, __int128_t{INT32_MAX} + 1> pid{};
    REQUIRE(pid.try_set(getpid()));
    snprintf(sock_path, sizeof(sock_path), "/tmp/rut_ep_uds_%ld_%s.sock", pid.to<long>(), tag);
    REQUIRE(uds.bind_and_listen(sock_path).has_value());

    DynamicLoopFixture<LoopType> server;
    if (!server.start(cfg.get(), &store)) {
        uds.close();
        origin_a.stop();
        origin_b.stop();
        return;
    }

    auto push_single = [&](u64 gen, u16 port) -> bool {
        const u8 kLoopback[4] = {127, 0, 0, 1};
        const EndpointAddr eps[1] = {EndpointAddr::make_ipv4(kLoopback, port, 1, 0, 0)};
        const EndpointGroupSlice groups[1] = {{.upstream_id = 0, .offset = 0, .count = 1}};
        u8 buf[256]{};
        auto enc = encode_endpoint_snapshot(gen, groups, 1, eps, 1, buf, sizeof(buf));
        if (!enc.has_value()) return false;
        UdsPushArgs args{};
        args.socket_path = sock_path;
        args.generation = gen;
        args.payload = buf;
        args.payload_len = enc.value();
        pthread_t tid{};
        if (pthread_create(&tid, nullptr, &uds_push_thread, &args) != 0) return false;
        const i64 served = uds.poll_and_serve(&store, 2000);
        pthread_join(tid, nullptr);
        return served == 1 && args.ok && args.reply.op == HotloadControlOp::Ack &&
               args.reply.generation == gen;
    };

    // Gen 1 -> origin_a over live HotloadUdsServer.
    REQUIRE(push_single(1, origin_a.port));
    CHECK(!store.has_retired());
    char resp1[512]{};
    REQUIRE(http_get_local_path(server.port, "/api", resp1, sizeof(resp1)));
    CHECK(strstr(resp1, "uds-origin-A") != nullptr);

    // Gen 2 -> origin_b over live HotloadUdsServer (zero recompile).
    REQUIRE(push_single(2, origin_b.port));
    CHECK(store.has_retired());

    // Arm shard quiescent barrier, wait for shard poll_command() to acknowledge,
    // then reclaim retired snapshot (mirrors src/main.cc control loop).
    server.control.endpoint_barrier_pending.store(true, std::memory_order_release);
    bool cleared = false;
    for (range_int<0, 200> wait_i; wait_i < 200; ++wait_i) {
        if (!server.control.endpoint_barrier_pending.load(std::memory_order_acquire)) {
            cleared = true;
            break;
        }
        struct timespec ts = {0, 5'000'000};
        nanosleep(&ts, nullptr);
    }
    REQUIRE(cleared);
    store.reclaim_retired();
    CHECK(!store.has_retired());

    char resp2[512]{};
    REQUIRE(http_get_local_path(server.port, "/api", resp2, sizeof(resp2)));
    CHECK(strstr(resp2, "uds-origin-B") != nullptr);

    // Gen 3 -> origin_a again: proves retired snapshot was reclaimed so gen 3 succeeds.
    REQUIRE(push_single(3, origin_a.port));
    CHECK(store.has_retired());
    char resp3[512]{};
    REQUIRE(http_get_local_path(server.port, "/api", resp3, sizeof(resp3)));
    CHECK(strstr(resp3, "uds-origin-A") != nullptr);

    server.stop();
    uds.close();
    origin_a.stop();
    origin_b.stop();
}

TEST(dynamic_endpoint_loop, hotload_uds_live_switch_and_barrier_reclaim_epoll) {
    run_hotload_uds_live_endpoint_suite<RealLoop>(_tc, "epoll");
}

#ifndef __APPLE__
TEST(dynamic_endpoint_loop, hotload_uds_live_switch_and_barrier_reclaim_iouring) {
    run_hotload_uds_live_endpoint_suite<IoUringEventLoop>(_tc, "iouring");
}
#endif

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
