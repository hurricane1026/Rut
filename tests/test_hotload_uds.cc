#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/platform/socket.h"
#include "rut/runtime/endpoint_table.h"
#include "rut/runtime/hotload_controller.h"
#include "rut/runtime/hotload_uds.h"
#include "safecpp/cstring_view.h"
#include "test.h"
#include <atomic>
#include <utility>

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

using namespace rut;

namespace {

[[nodiscard]] bool make_dual_stack_snapshot_bytes(
    u64 generation, u16 v4_port, u16 v6_port, u8* out_buf, i64 out_cap, i64* out_len) noexcept {
    if (out_buf == nullptr || out_len == nullptr) return false;
    *out_len = 0;

    const u8 kV4[4] = {10, 42, 0, 7};
    const u8 kV6[16] = {
        0x20,
        0x01,
        0x0d,
        0xb8,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0x2a,
    };
    EndpointAddr eps[2]{
        EndpointAddr::make_ipv4(kV4, v4_port, 100u, 1u, 0u),
        EndpointAddr::make_ipv6(kV6, v6_port, 200u, 2u, 0u),
    };
    EndpointGroupSlice groups[1]{
        {.upstream_id = 77, .offset = 0, .count = 2},
    };
    range_int<0, __int128_t{kHotloadUdsMaxPayloadBytes} + 1> cap{};
    if (!cap.try_set(out_cap)) return false;

    auto encoded = encode_endpoint_snapshot(generation, groups, 1, eps, 2, out_buf, cap.to_u64());
    if (!encoded.has_value()) return false;
    *out_len = encoded.value();
    return true;
}

[[nodiscard]] bool send_raw_uds_and_read_header(const char* socket_path,
                                                const u8* data,
                                                i64 len,
                                                HotloadControlHeader* out_resp) noexcept {
    if (socket_path == nullptr || data == nullptr || out_resp == nullptr) return false;
    range_int<1, __int128_t{kHotloadUdsMaxFrameBytes} + 1> total{};
    if (!total.try_set(len)) return false;

    sockaddr_un addr{};
    size_t raw_path_len = 0;
    if (!::safecpp::bounded_strlen(socket_path, sizeof(addr.sun_path), &raw_path_len)) return false;
    range_int<1, sizeof(addr.sun_path)> path_len{};
    if (!path_len.try_set(raw_path_len)) return false;

    addr.sun_family = AF_UNIX;
    const auto kCopy = path_len + range_constant<1>();
    __builtin_memcpy(addr.sun_path, socket_path, kCopy.to_u64());
    constexpr i64 kOffset = offsetof(sockaddr_un, sun_path);
    const auto kAddrLen = range_constant<kOffset>() + kCopy;
#ifdef __APPLE__
    addr.sun_len = kAddrLen.to<decltype(addr.sun_len)>();
#endif

    const int kFd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (kFd < 0) return false;
    if (::connect(kFd, reinterpret_cast<const sockaddr*>(&addr), kAddrLen.to<socklen_t>()) != 0) {
        [[maybe_unused]] const int kClosed = ::close(kFd);
        return false;
    }

    range_int<0, __int128_t{kHotloadUdsMaxFrameBytes} + 1> written{};
    while (written.value() < total.value()) {
        range_int<1, __int128_t{kHotloadUdsMaxFrameBytes} + 1> rem{};
        if (!rem.try_set((total - written).value())) {
            [[maybe_unused]] const int kClosed = ::close(kFd);
            return false;
        }
        const ssize_t kN = ::send(kFd, data + written.index(), rem.to_u64(), platform::kSendFlags);
        if (kN <= 0) {
            [[maybe_unused]] const int kClosed = ::close(kFd);
            return false;
        }
        range_int<1, __int128_t{kHotloadUdsMaxFrameBytes} + 1> chunk{};
        if (!chunk.try_set(kN) || !written.try_set((written + chunk).value())) {
            [[maybe_unused]] const int kClosed = ::close(kFd);
            return false;
        }
    }

    u8 resp_buf[HotloadControlHeader::kHeaderSize]{};
    range_int<0, HotloadControlHeader::kHeaderSize + 1> recvd{};
    while (recvd.value() < HotloadControlHeader::kHeaderSize) {
        pollfd pfd{};
        pfd.fd = kFd;
        pfd.events = POLLIN;
        if (::poll(&pfd, 1u, 2000) <= 0) {
            [[maybe_unused]] const int kClosed = ::close(kFd);
            return false;
        }
        range_int<1, HotloadControlHeader::kHeaderSize + 1> rem{};
        if (!rem.try_set((range_constant<HotloadControlHeader::kHeaderSize>() - recvd).value())) {
            [[maybe_unused]] const int kClosed = ::close(kFd);
            return false;
        }
        const ssize_t kN = ::recv(kFd, resp_buf + recvd.index(), rem.to_u64(), 0);
        if (kN <= 0) {
            [[maybe_unused]] const int kClosed = ::close(kFd);
            return false;
        }
        range_int<1, HotloadControlHeader::kHeaderSize + 1> chunk{};
        if (!chunk.try_set(kN) || !recvd.try_set((recvd + chunk).value())) {
            [[maybe_unused]] const int kClosed = ::close(kFd);
            return false;
        }
    }
    [[maybe_unused]] const int kClosed = ::close(kFd);
    return decode_hotload_frame(resp_buf, HotloadControlHeader::kHeaderSize, out_resp, nullptr) ==
           HotloadFrameError::Ok;
}

struct ServerThreadContext {
    HotloadUdsServer server{};
    EndpointTableStore store{};
    std::atomic<bool> stop{false};
    std::atomic<bool> reclaim_requested{false};
    std::atomic<u64> reclaim_completed{0};
    std::atomic<i64> served_count{0};
};

[[nodiscard]] void* server_thread_main(void* arg) {
    auto* ctx = reinterpret_cast<ServerThreadContext*>(arg);
    while (!ctx->stop.load(std::memory_order_acquire)) {
        if (ctx->reclaim_requested.exchange(false, std::memory_order_acq_rel)) {
            ctx->store.reclaim_retired();
            ctx->reclaim_completed.fetch_add(1u, std::memory_order_release);
        }
        const i64 kRes = ctx->server.poll_and_serve(&ctx->store, 20);
        if (kRes > 0) {
            ctx->served_count.fetch_add(1, std::memory_order_release);
        }
    }
    return nullptr;
}

void request_and_wait_reclaim(ServerThreadContext* ctx) noexcept {
    const u64 kBefore = ctx->reclaim_completed.load(std::memory_order_acquire);
    ctx->reclaim_requested.store(true, std::memory_order_release);
    while (ctx->reclaim_completed.load(std::memory_order_acquire) == kBefore) {
        sched_yield();
    }
}

}  // namespace

TEST(hotload_uds, bind_permissions_and_non_socket_file_protection) {
    char dir_tmpl[] = "/tmp/rut_uds_perm_XXXXXX";
    char* tmp_dir = mkdtemp(dir_tmpl);
    REQUIRE(tmp_dir != nullptr);

    char regular_path[256]{};
    char link_path[256]{};
    char sock_path[256]{};
    snprintf(regular_path, sizeof(regular_path), "%s/regular.txt", tmp_dir);
    snprintf(link_path, sizeof(link_path), "%s/link.sock", tmp_dir);
    snprintf(sock_path, sizeof(sock_path), "%s/control.sock", tmp_dir);

    // Create an existing regular file and verify bind_and_listen refuses to unlink it.
    {
        const int kFd = ::open(regular_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        REQUIRE(kFd >= 0);
        const char kSentinel[] = "do-not-unlink";
        CHECK_EQ(::write(kFd, kSentinel, sizeof(kSentinel) - 1u),
                 range_constant<sizeof(kSentinel) - 1u>().value());
        CHECK_EQ(::close(kFd), 0);
    }

    HotloadUdsServer server{};
    auto reg_res = server.bind_and_listen(regular_path);
    CHECK(!reg_res.has_value());
    CHECK_EQ(reg_res.error().code, EEXIST);
    CHECK(!server.is_open());

    // Confirm regular file still exists untouched.
    struct stat reg_st{};
    CHECK_EQ(::lstat(regular_path, &reg_st), 0);
    CHECK(S_ISREG(reg_st.st_mode));

    // Confirm bind_and_listen refuses to unlink a symlink as well.
    CHECK_EQ(::symlink(regular_path, link_path), 0);
    auto link_res = server.bind_and_listen(link_path);
    CHECK(!link_res.has_value());
    CHECK_EQ(link_res.error().code, EEXIST);
    struct stat link_st{};
    CHECK_EQ(::lstat(link_path, &link_st), 0);
    CHECK(S_ISLNK(link_st.st_mode));

    // Bind cleanly on sock_path and verify 0600 owner-only permissions.
    auto bind_res = server.bind_and_listen(sock_path);
    REQUIRE(bind_res.has_value());
    CHECK(server.is_open());

    struct stat sock_st{};
    CHECK_EQ(::lstat(sock_path, &sock_st), 0);
    CHECK(S_ISSOCK(sock_st.st_mode));
    CHECK_EQ(sock_st.st_mode & 0777u, 0600u);

    // Double bind fails closed with EALREADY.
    auto double_bind = server.bind_and_listen(sock_path);
    CHECK(!double_bind.has_value());
    CHECK_EQ(double_bind.error().code, EALREADY);

    // Closing unlinks the socket path cleanly.
    server.close();
    CHECK(!server.is_open());
    CHECK_NE(::lstat(sock_path, &sock_st), 0);
    CHECK_EQ(errno, ENOENT);

    [[maybe_unused]] const int kUnlinkLink = ::unlink(link_path);
    [[maybe_unused]] const int kUnlinkReg = ::unlink(regular_path);
    [[maybe_unused]] const int kRmdir = ::rmdir(tmp_dir);
}

TEST(hotload_uds, end_to_end_apply_snapshot_switch_and_fail_closed_cases) {
    char dir_tmpl[] = "/tmp/rut_uds_e2e_XXXXXX";
    char* tmp_dir = mkdtemp(dir_tmpl);
    REQUIRE(tmp_dir != nullptr);

    char sock_path[256]{};
    snprintf(sock_path, sizeof(sock_path), "%s/hotload.sock", tmp_dir);

    auto ctx = make_mapped<ServerThreadContext>();
    REQUIRE(ctx != nullptr);
    REQUIRE(ctx->server.bind_and_listen(sock_path).has_value());

    pthread_t server_thread{};
    REQUIRE_EQ(pthread_create(&server_thread, nullptr, server_thread_main, ctx.get()), 0);

    // 1. Send ApplyEndpointSnapshot generation 1 with dual-stack IPv4 + IPv6 endpoints.
    u8 snap1_buf[512]{};
    i64 snap1_len = 0;
    REQUIRE(
        make_dual_stack_snapshot_bytes(1u, 8081u, 8441u, snap1_buf, sizeof(snap1_buf), &snap1_len));

    auto ack1 = send_hotload_uds_frame(
        sock_path, HotloadControlOp::ApplyEndpointSnapshot, 1u, snap1_buf, snap1_len, 2000);
    REQUIRE(ack1.has_value());
    CHECK_EQ(std::to_underlying(ack1.value().op), std::to_underlying(HotloadControlOp::Ack));
    CHECK_EQ(ack1.value().generation, 1u);
    CHECK_EQ(ack1.value().status_code, std::to_underlying(HotloadUdsStatus::Ok));

    const EndpointTableSnapshot* active1 = ctx->store.acquire();
    REQUIRE(active1 != nullptr);
    CHECK_EQ(active1->generation, 1u);
    const EndpointAddr* eps = nullptr;
    i64 count = 0;
    REQUIRE(active1->find_group(77, &eps, &count));
    CHECK_EQ(count, 2);
    CHECK_EQ(std::to_underlying(eps[0].family), std::to_underlying(EndpointFamily::IPv4));
    CHECK_EQ(eps[0].port, 8081u);
    CHECK_EQ(std::to_underlying(eps[1].family), std::to_underlying(EndpointFamily::IPv6));
    CHECK_EQ(eps[1].port, 8441u);

    // 2. Send ApplyEndpointSnapshot generation 2 -> atomic switch to generation 2.
    u8 snap2_buf[512]{};
    i64 snap2_len = 0;
    REQUIRE(
        make_dual_stack_snapshot_bytes(2u, 9082u, 9442u, snap2_buf, sizeof(snap2_buf), &snap2_len));

    auto ack2 = send_hotload_uds_frame(
        sock_path, HotloadControlOp::ApplyEndpointSnapshot, 2u, snap2_buf, snap2_len, 2000);
    REQUIRE(ack2.has_value());
    CHECK_EQ(std::to_underlying(ack2.value().op), std::to_underlying(HotloadControlOp::Ack));
    CHECK_EQ(ack2.value().generation, 2u);
    CHECK_EQ(ack2.value().status_code, std::to_underlying(HotloadUdsStatus::Ok));

    const EndpointTableSnapshot* active2 = ctx->store.acquire();
    REQUIRE(active2 != nullptr);
    CHECK_EQ(active2->generation, 2u);
    REQUIRE(active2->find_group(77, &eps, &count));
    CHECK_EQ(count, 2);
    CHECK_EQ(eps[0].port, 9082u);
    CHECK_EQ(eps[1].port, 9442u);

    // 3. Sending generation 3 while retired snapshot is not yet reclaimed -> Nack
    // (BusyRetiredFull).
    u8 snap3_buf[512]{};
    i64 snap3_len = 0;
    REQUIRE(make_dual_stack_snapshot_bytes(
        3u, 10083u, 10443u, snap3_buf, sizeof(snap3_buf), &snap3_len));

    auto nack_busy = send_hotload_uds_frame(
        sock_path, HotloadControlOp::ApplyEndpointSnapshot, 3u, snap3_buf, snap3_len, 2000);
    REQUIRE(nack_busy.has_value());
    CHECK_EQ(std::to_underlying(nack_busy.value().op), std::to_underlying(HotloadControlOp::Nack));
    CHECK_EQ(nack_busy.value().generation, 3u);
    CHECK_EQ(nack_busy.value().status_code, std::to_underlying(HotloadUdsStatus::BusyRetiredFull));
    CHECK_EQ(ctx->store.acquire()->generation, 2u);

    // Reclaim retired snapshot on server thread so subsequent tests exercise non-retired paths.
    request_and_wait_reclaim(ctx.get());

    // 4. Non-monotonic generation 2 again -> Nack, active store stays on generation 2.
    auto nack_dup = send_hotload_uds_frame(
        sock_path, HotloadControlOp::ApplyEndpointSnapshot, 2u, snap2_buf, snap2_len, 2000);
    REQUIRE(nack_dup.has_value());
    CHECK_EQ(std::to_underlying(nack_dup.value().op), std::to_underlying(HotloadControlOp::Nack));
    CHECK_EQ(nack_dup.value().generation, 2u);
    CHECK_EQ(nack_dup.value().status_code,
             std::to_underlying(HotloadUdsStatus::NonMonotonicGeneration));
    CHECK_EQ(ctx->store.acquire()->generation, 2u);

    // 5. Corrupted RUTH SHA-256 -> Nack (MalformedFrame), active store untouched.
    {
        HotloadControlHeader hdr{};
        hdr.op = HotloadControlOp::ApplyEndpointSnapshot;
        hdr.generation = 3u;
        hdr.payload_len = snap3_len;
        u8 wire[1024]{};
        i64 wire_len = 0;
        REQUIRE_EQ(
            std::to_underlying(encode_hotload_frame(hdr, snap3_buf, wire, sizeof(wire), &wire_len)),
            std::to_underlying(HotloadFrameError::Ok));
        // Flip a byte inside the RUTH SHA-256 field [24..56).
        wire[24] ^= 0xffu;

        HotloadControlHeader resp{};
        REQUIRE(send_raw_uds_and_read_header(sock_path, wire, wire_len, &resp));
        CHECK_EQ(std::to_underlying(resp.op), std::to_underlying(HotloadControlOp::Nack));
        CHECK_EQ(resp.status_code, std::to_underlying(HotloadUdsStatus::MalformedFrame));
        CHECK_EQ(ctx->store.acquire()->generation, 2u);
    }

    // 6. Corrupted RUTE payload inside a valid RUTH frame -> Nack (InvalidSnapshot), store
    // untouched.
    {
        u8 bad_rute[512]{};
        range_int<1, 512> copy_len{};
        REQUIRE(copy_len.try_set(snap3_len));
        __builtin_memcpy(bad_rute, snap3_buf, copy_len.to_u64());
        bad_rute[(copy_len - range_constant<1>()).index()] ^= 0x01u;

        auto nack_bad_rute = send_hotload_uds_frame(
            sock_path, HotloadControlOp::ApplyEndpointSnapshot, 3u, bad_rute, snap3_len, 2000);
        REQUIRE(nack_bad_rute.has_value());
        CHECK_EQ(std::to_underlying(nack_bad_rute.value().op),
                 std::to_underlying(HotloadControlOp::Nack));
        CHECK_EQ(nack_bad_rute.value().generation, 3u);
        CHECK_EQ(nack_bad_rute.value().status_code,
                 std::to_underlying(HotloadUdsStatus::InvalidSnapshot));
        CHECK_EQ(ctx->store.acquire()->generation, 2u);
    }

    // 7. Unsupported op (PrepareProgram without program loader) -> Nack (UnsupportedOp).
    {
        const u8 kDummy[4] = {1, 2, 3, 4};
        auto nack_op = send_hotload_uds_frame(
            sock_path, HotloadControlOp::PrepareProgram, 3u, kDummy, 4, 2000);
        REQUIRE(nack_op.has_value());
        CHECK_EQ(std::to_underlying(nack_op.value().op),
                 std::to_underlying(HotloadControlOp::Nack));
        CHECK_EQ(nack_op.value().generation, 3u);
        CHECK_EQ(nack_op.value().status_code, std::to_underlying(HotloadUdsStatus::UnsupportedOp));
        CHECK_EQ(ctx->store.acquire()->generation, 2u);
    }

    // 8. After all negative cases, valid generation 3 succeeds and switches cleanly.
    auto ack3 = send_hotload_uds_frame(
        sock_path, HotloadControlOp::ApplyEndpointSnapshot, 3u, snap3_buf, snap3_len, 2000);
    REQUIRE(ack3.has_value());
    CHECK_EQ(std::to_underlying(ack3.value().op), std::to_underlying(HotloadControlOp::Ack));
    CHECK_EQ(ack3.value().generation, 3u);
    CHECK_EQ(ack3.value().status_code, std::to_underlying(HotloadUdsStatus::Ok));

    const EndpointTableSnapshot* active3 = ctx->store.acquire();
    REQUIRE(active3 != nullptr);
    CHECK_EQ(active3->generation, 3u);
    REQUIRE(active3->find_group(77, &eps, &count));
    CHECK_EQ(count, 2);
    CHECK_EQ(eps[0].port, 10083u);
    CHECK_EQ(eps[1].port, 10443u);

    ctx->stop.store(true, std::memory_order_release);
    CHECK_EQ(pthread_join(server_thread, nullptr), 0);
    CHECK(ctx->served_count.load(std::memory_order_acquire) >= 8);

    ctx->server.close();
    [[maybe_unused]] const int kRmdir = ::rmdir(tmp_dir);
}

TEST(hotload_uds, active_listener_not_unlinked_and_stale_socket_reclaimed) {
    char dir_tmpl[] = "/tmp/rut_uds_live_XXXXXX";
    char* tmp_dir = mkdtemp(dir_tmpl);
    REQUIRE(tmp_dir != nullptr);

    char sock_path[256]{};
    char stale_path[256]{};
    snprintf(sock_path, sizeof(sock_path), "%s/live.sock", tmp_dir);
    snprintf(stale_path, sizeof(stale_path), "%s/stale.sock", tmp_dir);

    // 1. Bind server1 and start serving on sock_path.
    auto ctx = make_mapped<ServerThreadContext>();
    REQUIRE(ctx != nullptr);
    REQUIRE(ctx->server.bind_and_listen(sock_path).has_value());

    pthread_t server_thread{};
    REQUIRE_EQ(pthread_create(&server_thread, nullptr, server_thread_main, ctx.get()), 0);

    // 2. A second HotloadUdsServer attempting to bind the same live path must
    //    fail with EADDRINUSE without unlinking server1's socket.
    HotloadUdsServer server2{};
    auto conflict = server2.bind_and_listen(sock_path);
    CHECK(!conflict.has_value());
    CHECK_EQ(conflict.error().code, EADDRINUSE);
    CHECK(!server2.is_open());

    // 3. Verify server1 continues serving requests cleanly after the failed bind.
    u8 snap1_buf[512]{};
    i64 snap1_len = 0;
    REQUIRE(
        make_dual_stack_snapshot_bytes(1u, 8091u, 8451u, snap1_buf, sizeof(snap1_buf), &snap1_len));

    auto ack1 = send_hotload_uds_frame(
        sock_path, HotloadControlOp::ApplyEndpointSnapshot, 1u, snap1_buf, snap1_len, 2000);
    REQUIRE(ack1.has_value());
    CHECK_EQ(std::to_underlying(ack1.value().op), std::to_underlying(HotloadControlOp::Ack));
    CHECK_EQ(ack1.value().generation, 1u);
    CHECK_EQ(ack1.value().status_code, std::to_underlying(HotloadUdsStatus::Ok));
    REQUIRE(ctx->store.acquire() != nullptr);
    CHECK_EQ(ctx->store.acquire()->generation, 1u);

    ctx->stop.store(true, std::memory_order_release);
    CHECK_EQ(pthread_join(server_thread, nullptr), 0);
    ctx->server.close();

    // 4. Verify a genuinely stale socket (bound then closed without unlink) IS
    //    reclaimed cleanly by bind_and_listen.
    {
        sockaddr_un addr{};
        size_t raw_len = 0;
        REQUIRE(::safecpp::bounded_strlen(stale_path, sizeof(addr.sun_path), &raw_len));
        range_int<1, sizeof(addr.sun_path)> path_len{};
        REQUIRE(path_len.try_set(raw_len));
        addr.sun_family = AF_UNIX;
        const auto kCopy = path_len + range_constant<1>();
        __builtin_memcpy(addr.sun_path, stale_path, kCopy.to_u64());
        constexpr i64 kOffset = offsetof(sockaddr_un, sun_path);
        const auto kAddrLen = range_constant<kOffset>() + kCopy;
#ifdef __APPLE__
        addr.sun_len = kAddrLen.to<decltype(addr.sun_len)>();
#endif
        const int kStaleFd = ::socket(AF_UNIX, SOCK_STREAM, 0);
        REQUIRE(kStaleFd >= 0);
        REQUIRE_EQ(
            ::bind(kStaleFd, reinterpret_cast<const sockaddr*>(&addr), kAddrLen.to<socklen_t>()),
            0);
        REQUIRE_EQ(::close(kStaleFd), 0);
    }

    HotloadUdsServer server3{};
    auto reclaimed = server3.bind_and_listen(stale_path);
    REQUIRE(reclaimed.has_value());
    CHECK(server3.is_open());
    server3.close();

    [[maybe_unused]] const int kRmdir = ::rmdir(tmp_dir);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
