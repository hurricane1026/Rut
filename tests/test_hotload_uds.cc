#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/platform/socket.h"
#include "rut/runtime/endpoint_table.h"
#include "rut/runtime/hotload_controller.h"
#include "rut/runtime/hotload_uds.h"
#include "rut/runtime/tls.h"
#include "safecpp/cstring_view.h"
#include "test.h"
#include <atomic>
#include <utility>

#include <errno.h>
#include <fcntl.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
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
    TlsServerContext* tls_ctx = nullptr;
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
            if (ctx->tls_ctx != nullptr) {
                reclaim_retired_sni_cert_table(*ctx->tls_ctx);
            }
            ctx->reclaim_completed.fetch_add(1u, std::memory_order_release);
        }
        const i64 kRes = ctx->server.poll_and_serve(&ctx->store, ctx->tls_ctx, 20);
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

[[nodiscard]] EVP_PKEY* make_test_ec_key() {
    EC_KEY* ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    if (!ec || EC_KEY_generate_key(ec) != 1) {
        EC_KEY_free(ec);
        return nullptr;
    }
    EVP_PKEY* pkey = EVP_PKEY_new();
    if (!pkey || EVP_PKEY_assign_EC_KEY(pkey, ec) != 1) {
        EVP_PKEY_free(pkey);
        EC_KEY_free(ec);
        return nullptr;
    }
    return pkey;
}

[[nodiscard]] bool add_test_cert_ext(X509* cert, X509* issuer, int nid, const char* value) {
    X509V3_CTX ctx;
    X509V3_set_ctx(&ctx, issuer ? issuer : cert, cert, nullptr, nullptr, 0);
    X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, const_cast<char*>(value));
    const bool kOk = ext != nullptr && X509_add_ext(cert, ext, -1) == 1;
    X509_EXTENSION_free(ext);
    return kOk;
}

[[nodiscard]] X509* make_test_cert(EVP_PKEY* pubkey,
                                   X509* issuer,
                                   EVP_PKEY* signing_key,
                                   long serial,
                                   const char* cn,
                                   const char* san_dns,
                                   bool is_ca) {
    X509* cert = X509_new();
    char san_buf[300]{};
    if (san_dns != nullptr) {
        range_int<1, sizeof(san_buf)> n{};
        if (!n.try_set(snprintf(san_buf, sizeof(san_buf), "DNS:%.*s", 253, san_dns))) {
            X509_free(cert);
            return nullptr;
        }
    }
    const bool kOk =
        cert != nullptr && X509_set_version(cert, 2) == 1 &&
        ASN1_INTEGER_set(X509_get_serialNumber(cert), serial) == 1 &&
        X509_set_pubkey(cert, pubkey) == 1 &&
        X509_NAME_add_entry_by_txt(X509_get_subject_name(cert),
                                   "CN",
                                   MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char*>(cn),
                                   -1,
                                   -1,
                                   0) == 1 &&
        X509_set_issuer_name(cert, X509_get_subject_name(issuer ? issuer : cert)) == 1 &&
        X509_gmtime_adj(X509_getm_notBefore(cert), -60) != nullptr &&
        X509_gmtime_adj(X509_getm_notAfter(cert), 86400) != nullptr &&
        add_test_cert_ext(cert, issuer, NID_subject_key_identifier, "hash") &&
        add_test_cert_ext(cert, issuer, NID_authority_key_identifier, "keyid:always") &&
        add_test_cert_ext(cert,
                          nullptr,
                          NID_basic_constraints,
                          is_ca ? "critical,CA:TRUE" : "critical,CA:FALSE") &&
        add_test_cert_ext(cert,
                          nullptr,
                          NID_key_usage,
                          is_ca ? "critical,keyCertSign,cRLSign" : "critical,digitalSignature") &&
        (is_ca || (add_test_cert_ext(cert, nullptr, NID_ext_key_usage, "serverAuth") &&
                   add_test_cert_ext(cert, nullptr, NID_subject_alt_name, san_buf))) &&
        X509_sign(cert, signing_key, EVP_sha256()) > 0;
    if (!kOk) {
        X509_free(cert);
        return nullptr;
    }
    return cert;
}

[[nodiscard]] bool write_test_cert_file(const char* path, X509* cert) {
    FILE* f = fopen(path, "w");
    if (f == nullptr) return false;
    bool ok = PEM_write_X509(f, cert) == 1;
    if (fclose(f) != 0) ok = false;
    if (ok && chmod(path, 0600) != 0) ok = false;
    return ok;
}

[[nodiscard]] bool write_test_key_file(const char* path, EVP_PKEY* pkey) {
    FILE* f = fopen(path, "w");
    if (f == nullptr) return false;
    PKCS8_PRIV_KEY_INFO* info = EVP_PKEY2PKCS8(pkey);
    bool ok = info != nullptr && PEM_write_PKCS8_PRIV_KEY_INFO(f, info) == 1;
    PKCS8_PRIV_KEY_INFO_free(info);
    if (fclose(f) != 0) ok = false;
    if (ok && chmod(path, 0600) != 0) ok = false;
    return ok;
}

[[nodiscard]] bool write_test_identity_file(const char* path, X509* cert, EVP_PKEY* pkey) {
    FILE* f = fopen(path, "w");
    if (f == nullptr) return false;
    bool ok = PEM_write_X509(f, cert) == 1;
    PKCS8_PRIV_KEY_INFO* info = EVP_PKEY2PKCS8(pkey);
    if (ok && info != nullptr) {
        ok = PEM_write_PKCS8_PRIV_KEY_INFO(f, info) == 1;
    } else {
        ok = false;
    }
    PKCS8_PRIV_KEY_INFO_free(info);
    if (fclose(f) != 0) ok = false;
    if (ok && chmod(path, 0600) != 0) ok = false;
    return ok;
}

[[nodiscard]] bool ctx_has_cert(SSL_CTX* ssl_ctx, X509* expected) {
    if (ssl_ctx == nullptr || expected == nullptr) return false;
    X509* actual = SSL_CTX_get0_certificate(ssl_ctx);
    return actual != nullptr && X509_cmp(actual, expected) == 0;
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

TEST(hotload_uds, sni_snapshot_rotation_and_fail_closed_validation) {
    // 1. Unit checks on encode_sni_snapshot_payload fail-closed cases.
    {
        u8 small_buf[16]{};
        CHECK_EQ(encode_sni_snapshot_payload(nullptr, nullptr, 0, small_buf, sizeof(small_buf)),
                 -1);
        CHECK_EQ(encode_sni_snapshot_payload("", nullptr, 0, small_buf, sizeof(small_buf)), -1);
        CHECK_EQ(encode_sni_snapshot_payload("/a.pem", nullptr, -1, small_buf, sizeof(small_buf)),
                 -1);
        CHECK_EQ(encode_sni_snapshot_payload("/a.pem", nullptr, 1, small_buf, sizeof(small_buf)),
                 -1);
        CHECK_EQ(encode_sni_snapshot_payload(
                     "/very/long/path/that/does/not/fit.pem", nullptr, 0, small_buf, 16),
                 -1);
    }

    char dir_tmpl[] = "/tmp/rut_uds_sni_XXXXXX";
    SAFECPP_NUL_TERMINATED char* tmp_dir = mkdtemp(dir_tmpl);
    REQUIRE(tmp_dir != nullptr);

    char sock_path[256]{};
    char default_cert[256]{};
    char default_key[256]{};
    char default_id[256]{};
    char api_id[256]{};
    char wild_id[256]{};
    char rotated_id[256]{};
    char missing_id[256]{};
    snprintf(sock_path, sizeof(sock_path), "%s/sni.sock", tmp_dir);
    snprintf(default_cert, sizeof(default_cert), "%s/default.crt", tmp_dir);
    snprintf(default_key, sizeof(default_key), "%s/default.key", tmp_dir);
    snprintf(default_id, sizeof(default_id), "%s/default.pem", tmp_dir);
    snprintf(api_id, sizeof(api_id), "%s/api.pem", tmp_dir);
    snprintf(wild_id, sizeof(wild_id), "%s/wild.pem", tmp_dir);
    snprintf(rotated_id, sizeof(rotated_id), "%s/rotated.pem", tmp_dir);
    snprintf(missing_id, sizeof(missing_id), "%s/does_not_exist.pem", tmp_dir);

    // Generate in-process EC P-256 CA and server certificates.
    EVP_PKEY* ca_key = make_test_ec_key();
    EVP_PKEY* k_default = make_test_ec_key();
    EVP_PKEY* k_api = make_test_ec_key();
    EVP_PKEY* k_wild = make_test_ec_key();
    EVP_PKEY* k_rotated = make_test_ec_key();
    REQUIRE(ca_key != nullptr && k_default != nullptr && k_api != nullptr && k_wild != nullptr &&
            k_rotated != nullptr);

    X509* ca = make_test_cert(ca_key, nullptr, ca_key, 1, "UDS Test CA", nullptr, true);
    X509* cert_default =
        make_test_cert(k_default, ca, ca_key, 2, "default.test", "default.test", false);
    X509* cert_api =
        make_test_cert(k_api, ca, ca_key, 3, "api.example.com", "api.example.com", false);
    X509* cert_wild =
        make_test_cert(k_wild, ca, ca_key, 4, "*.example.com", "*.example.com", false);
    X509* cert_rotated =
        make_test_cert(k_rotated, ca, ca_key, 5, "api.example.com", "api.example.com", false);
    REQUIRE(ca != nullptr && cert_default != nullptr && cert_api != nullptr &&
            cert_wild != nullptr && cert_rotated != nullptr);

    REQUIRE(write_test_cert_file(default_cert, cert_default));
    REQUIRE(write_test_key_file(default_key, k_default));
    REQUIRE(write_test_identity_file(default_id, cert_default, k_default));
    REQUIRE(write_test_identity_file(api_id, cert_api, k_api));
    REQUIRE(write_test_identity_file(wild_id, cert_wild, k_wild));
    REQUIRE(write_test_identity_file(rotated_id, cert_rotated, k_rotated));

    auto tls_owner_res = create_tls_server_context(default_cert, default_key, false);
    REQUIRE(tls_owner_res.has_value());
    TlsServerOwner tls_owner = tls_owner_res.value().take();

    auto identity_mode_res = create_tls_server_context_from_identity_file(default_id, false);
    REQUIRE(identity_mode_res.has_value());
    TlsServerOwner identity_mode_owner = identity_mode_res.value().take();

    auto ctx = make_mapped<ServerThreadContext>();
    REQUIRE(ctx != nullptr);
    ctx->tls_ctx = nullptr;  // First verify StoreUnavailable when tls_ctx is null.
    REQUIRE(ctx->server.bind_and_listen(sock_path).has_value());

    pthread_t server_thread{};
    REQUIRE_EQ(pthread_create(&server_thread, nullptr, server_thread_main, ctx.get()), 0);

    // 2. Encode gen 1 RUTS payload: default + exact api.example.com + wildcard *.example.com.
    SniCertEntrySpec gen1_entries[2]{
        {.hostname = "api.example.com", .identity_path = api_id},
        {.hostname = "*.example.com", .identity_path = wild_id},
    };
    u8 gen1_buf[2048]{};
    const i64 kGen1Len =
        encode_sni_snapshot_payload(default_id, gen1_entries, 2, gen1_buf, sizeof(gen1_buf));
    REQUIRE(kGen1Len > kSniManifestHeaderSize);

    // Sending ApplySniSnapshot when server has tls_ctx == nullptr -> Nack (StoreUnavailable).
    {
        auto nack_no_tls = send_hotload_uds_frame(
            sock_path, HotloadControlOp::ApplySniSnapshot, 1u, gen1_buf, kGen1Len, 2000);
        REQUIRE(nack_no_tls.has_value());
        CHECK_EQ(std::to_underlying(nack_no_tls.value().op),
                 std::to_underlying(HotloadControlOp::Nack));
        CHECK_EQ(nack_no_tls.value().status_code,
                 std::to_underlying(HotloadUdsStatus::StoreUnavailable));
    }

    // Verify identity_file_mode context also fails closed with StoreUnavailable.
    ctx->stop.store(true, std::memory_order_release);
    CHECK_EQ(pthread_join(server_thread, nullptr), 0);
    ctx->stop.store(false, std::memory_order_release);
    ctx->tls_ctx = identity_mode_owner.get();
    REQUIRE_EQ(pthread_create(&server_thread, nullptr, server_thread_main, ctx.get()), 0);
    {
        auto nack_id_mode = send_hotload_uds_frame(
            sock_path, HotloadControlOp::ApplySniSnapshot, 1u, gen1_buf, kGen1Len, 2000);
        REQUIRE(nack_id_mode.has_value());
        CHECK_EQ(std::to_underlying(nack_id_mode.value().op),
                 std::to_underlying(HotloadControlOp::Nack));
        CHECK_EQ(nack_id_mode.value().status_code,
                 std::to_underlying(HotloadUdsStatus::StoreUnavailable));
        CHECK(identity_mode_owner->active_sni_table.load(std::memory_order_acquire) == nullptr);
    }

    // Stop server briefly, attach cert+key tls_ctx, and restart.
    ctx->stop.store(true, std::memory_order_release);
    CHECK_EQ(pthread_join(server_thread, nullptr), 0);
    ctx->stop.store(false, std::memory_order_release);
    ctx->tls_ctx = tls_owner.get();
    REQUIRE_EQ(pthread_create(&server_thread, nullptr, server_thread_main, ctx.get()), 0);

    // 3. Send gen 1 RUTS v1 over UDS -> Ack, verify exact / wildcard / default lookup.
    {
        auto ack1 = send_hotload_uds_frame(
            sock_path, HotloadControlOp::ApplySniSnapshot, 1u, gen1_buf, kGen1Len, 2000);
        REQUIRE(ack1.has_value());
        CHECK_EQ(std::to_underlying(ack1.value().op), std::to_underlying(HotloadControlOp::Ack));
        CHECK_EQ(ack1.value().generation, 1u);
        CHECK_EQ(ack1.value().status_code, std::to_underlying(HotloadUdsStatus::Ok));

        const SniCertTable* tbl1 = tls_owner->active_sni_table.load(std::memory_order_acquire);
        REQUIRE(tbl1 != nullptr);
        CHECK_EQ(tbl1->generation, 1u);
        CHECK(ctx_has_cert(sni_cert_table_lookup(*tbl1, "api.example.com"), cert_api));
        CHECK(ctx_has_cert(sni_cert_table_lookup(*tbl1, "web.example.com"), cert_wild));
        CHECK(ctx_has_cert(sni_cert_table_lookup(*tbl1, "other.test"), cert_default));
    }

    // 4. Send gen 2 rotating api.example.com to cert_rotated -> Ack, verify rotated lookup.
    SniCertEntrySpec gen2_entries[2]{
        {.hostname = "api.example.com", .identity_path = rotated_id},
        {.hostname = "*.example.com", .identity_path = wild_id},
    };
    u8 gen2_buf[2048]{};
    const i64 kGen2Len =
        encode_sni_snapshot_payload(default_id, gen2_entries, 2, gen2_buf, sizeof(gen2_buf));
    REQUIRE(kGen2Len > kSniManifestHeaderSize);

    {
        auto ack2 = send_hotload_uds_frame(
            sock_path, HotloadControlOp::ApplySniSnapshot, 2u, gen2_buf, kGen2Len, 2000);
        REQUIRE(ack2.has_value());
        CHECK_EQ(std::to_underlying(ack2.value().op), std::to_underlying(HotloadControlOp::Ack));
        CHECK_EQ(ack2.value().generation, 2u);
        CHECK_EQ(ack2.value().status_code, std::to_underlying(HotloadUdsStatus::Ok));

        const SniCertTable* tbl2 = tls_owner->active_sni_table.load(std::memory_order_acquire);
        REQUIRE(tbl2 != nullptr);
        CHECK_EQ(tbl2->generation, 2u);
        CHECK(ctx_has_cert(sni_cert_table_lookup(*tbl2, "api.example.com"), cert_rotated));
        CHECK(ctx_has_cert(sni_cert_table_lookup(*tbl2, "web.example.com"), cert_wild));
        CHECK(ctx_has_cert(sni_cert_table_lookup(*tbl2, "other.test"), cert_default));
    }

    // 5. Sending gen 3 before reclaiming retired gen 1 -> Nack (BusyRetiredFull).
    {
        auto nack_busy = send_hotload_uds_frame(
            sock_path, HotloadControlOp::ApplySniSnapshot, 3u, gen1_buf, kGen1Len, 2000);
        REQUIRE(nack_busy.has_value());
        CHECK_EQ(std::to_underlying(nack_busy.value().op),
                 std::to_underlying(HotloadControlOp::Nack));
        CHECK_EQ(nack_busy.value().status_code,
                 std::to_underlying(HotloadUdsStatus::BusyRetiredFull));
        const SniCertTable* active = tls_owner->active_sni_table.load(std::memory_order_acquire);
        REQUIRE(active != nullptr);
        CHECK_EQ(active->generation, 2u);
    }

    // Reclaim retired SNI table on server thread.
    request_and_wait_reclaim(ctx.get());

    // 6. Fail-closed negative cases: active SNI table must remain on gen 2 untouched.
    // 6a. Corrupted RUTS magic -> Nack (InvalidSnapshot).
    {
        u8 bad_magic[2048]{};
        range_int<1, 2048> copy_len{};
        REQUIRE(copy_len.try_set(kGen2Len));
        __builtin_memcpy(bad_magic, gen2_buf, copy_len.to_u64());
        bad_magic[0] ^= 0xffu;

        auto nack = send_hotload_uds_frame(
            sock_path, HotloadControlOp::ApplySniSnapshot, 3u, bad_magic, kGen2Len, 2000);
        REQUIRE(nack.has_value());
        CHECK_EQ(std::to_underlying(nack.value().op), std::to_underlying(HotloadControlOp::Nack));
        CHECK_EQ(nack.value().status_code, std::to_underlying(HotloadUdsStatus::InvalidSnapshot));
    }

    // 6b. Trailing garbage byte -> Nack (InvalidSnapshot).
    {
        u8 trailing[2048]{};
        range_int<1, 2047> copy_len{};
        REQUIRE(copy_len.try_set(kGen2Len));
        __builtin_memcpy(trailing, gen2_buf, copy_len.to_u64());
        trailing[copy_len.index()] = 0x42u;
        const auto kTrailingLen = copy_len + range_constant<1>();

        auto nack = send_hotload_uds_frame(sock_path,
                                           HotloadControlOp::ApplySniSnapshot,
                                           3u,
                                           trailing,
                                           kTrailingLen.value(),
                                           2000);
        REQUIRE(nack.has_value());
        CHECK_EQ(std::to_underlying(nack.value().op), std::to_underlying(HotloadControlOp::Nack));
        CHECK_EQ(nack.value().status_code, std::to_underlying(HotloadUdsStatus::InvalidSnapshot));
    }

    // 6c. Non-monotonic generation (gen 2 again) -> Nack (NonMonotonicGeneration).
    {
        auto nack = send_hotload_uds_frame(
            sock_path, HotloadControlOp::ApplySniSnapshot, 2u, gen2_buf, kGen2Len, 2000);
        REQUIRE(nack.has_value());
        CHECK_EQ(std::to_underlying(nack.value().op), std::to_underlying(HotloadControlOp::Nack));
        CHECK_EQ(nack.value().status_code,
                 std::to_underlying(HotloadUdsStatus::NonMonotonicGeneration));
    }

    // 6d. Invalid/missing cert path -> Nack (InvalidSnapshot).
    {
        SniCertEntrySpec bad_entries[1]{
            {.hostname = "api.example.com", .identity_path = missing_id},
        };
        u8 bad_path_buf[2048]{};
        const i64 kBadPathLen = encode_sni_snapshot_payload(
            default_id, bad_entries, 1, bad_path_buf, sizeof(bad_path_buf));
        REQUIRE(kBadPathLen > kSniManifestHeaderSize);

        auto nack = send_hotload_uds_frame(
            sock_path, HotloadControlOp::ApplySniSnapshot, 3u, bad_path_buf, kBadPathLen, 2000);
        REQUIRE(nack.has_value());
        CHECK_EQ(std::to_underlying(nack.value().op), std::to_underlying(HotloadControlOp::Nack));
        CHECK_EQ(nack.value().status_code, std::to_underlying(HotloadUdsStatus::InvalidSnapshot));
    }

    // Verify active SNI table is still gen 2 serving cert_rotated.
    {
        const SniCertTable* still_gen2 =
            tls_owner->active_sni_table.load(std::memory_order_acquire);
        REQUIRE(still_gen2 != nullptr);
        CHECK_EQ(still_gen2->generation, 2u);
        CHECK(ctx_has_cert(sni_cert_table_lookup(*still_gen2, "api.example.com"), cert_rotated));
    }

    // 7. Valid gen 3 after negative cases succeeds and rotates back to cert_api.
    {
        auto ack3 = send_hotload_uds_frame(
            sock_path, HotloadControlOp::ApplySniSnapshot, 3u, gen1_buf, kGen1Len, 2000);
        REQUIRE(ack3.has_value());
        CHECK_EQ(std::to_underlying(ack3.value().op), std::to_underlying(HotloadControlOp::Ack));
        CHECK_EQ(ack3.value().generation, 3u);
        CHECK_EQ(ack3.value().status_code, std::to_underlying(HotloadUdsStatus::Ok));

        const SniCertTable* tbl3 = tls_owner->active_sni_table.load(std::memory_order_acquire);
        REQUIRE(tbl3 != nullptr);
        CHECK_EQ(tbl3->generation, 3u);
        CHECK(ctx_has_cert(sni_cert_table_lookup(*tbl3, "api.example.com"), cert_api));
    }

    ctx->stop.store(true, std::memory_order_release);
    CHECK_EQ(pthread_join(server_thread, nullptr), 0);
    ctx->server.close();

    X509_free(ca);
    X509_free(cert_default);
    X509_free(cert_api);
    X509_free(cert_wild);
    X509_free(cert_rotated);
    EVP_PKEY_free(ca_key);
    EVP_PKEY_free(k_default);
    EVP_PKEY_free(k_api);
    EVP_PKEY_free(k_wild);
    EVP_PKEY_free(k_rotated);

    [[maybe_unused]] const int kU0a = ::unlink(default_cert);
    [[maybe_unused]] const int kU0b = ::unlink(default_key);
    [[maybe_unused]] const int kU1 = ::unlink(default_id);
    [[maybe_unused]] const int kU2 = ::unlink(api_id);
    [[maybe_unused]] const int kU3 = ::unlink(wild_id);
    [[maybe_unused]] const int kU4 = ::unlink(rotated_id);
    [[maybe_unused]] const int kRmdir = ::rmdir(tmp_dir);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
