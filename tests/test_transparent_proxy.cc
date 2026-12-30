#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/runtime/transparent_proxy.h"
#include "test.h"
#include <utility>

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

using namespace rut;

namespace {

[[nodiscard]] WireProtocol detect_str(const char* s, i64 len) noexcept {
    return detect_wire_protocol(reinterpret_cast<const u8*>(s), len);
}

template <size_t N>
[[nodiscard]] WireProtocol detect_lit(const char (&s)[N]) noexcept {
    static_assert(N >= 1u);
    return detect_str(s, (range_constant<N>() - range_constant<1>()).value());
}

}  // namespace

TEST(transparent_proxy, empty_and_null_inputs) {
    CHECK_EQ(std::to_underlying(detect_wire_protocol(nullptr, 0)),
             std::to_underlying(WireProtocol::NeedMoreData));
    CHECK_EQ(std::to_underlying(detect_wire_protocol(nullptr, -5)),
             std::to_underlying(WireProtocol::NeedMoreData));
    CHECK_EQ(std::to_underlying(detect_wire_protocol(nullptr, 10)),
             std::to_underlying(WireProtocol::OpaqueTcp));

    const u8 kByte = 0x16u;
    CHECK_EQ(std::to_underlying(detect_wire_protocol(&kByte, 0)),
             std::to_underlying(WireProtocol::NeedMoreData));
    CHECK_EQ(std::to_underlying(detect_wire_protocol(&kByte, -1)),
             std::to_underlying(WireProtocol::NeedMoreData));
}

TEST(transparent_proxy, tls_client_hello_full_and_incremental) {
    // TLS 1.2 legacy record version (0x03 0x01) + payload len 0x0004 + ClientHello (0x01)
    const u8 kTls12Hello[9] = {0x16u, 0x03u, 0x01u, 0x00u, 0x04u, 0x01u, 0x00u, 0x00u, 0x00u};
    // TLS 1.3 legacy record version (0x03 0x03) + payload len 0x0100 + ClientHello (0x01)
    const u8 kTls13Hello[8] = {0x16u, 0x03u, 0x03u, 0x01u, 0x00u, 0x01u, 0x00u, 0x00u};
    // TLS 1.3 record version 0x03 0x04
    const u8 kTls0304Hello[6] = {0x16u, 0x03u, 0x04u, 0x00u, 0x01u, 0x01u};

    // Byte-by-byte incremental check: 1..5 -> NeedMoreData, >= 6 -> Tls
    constexpr auto kPartialLens = checked_index_range<5>::constant<5>();
    for (const auto i : kPartialLens) {
        const auto kLen = (i + range_constant<1>()).value();
        CHECK_EQ(std::to_underlying(detect_wire_protocol(kTls12Hello, kLen)),
                 std::to_underlying(WireProtocol::NeedMoreData));
        CHECK_EQ(std::to_underlying(detect_wire_protocol(kTls13Hello, kLen)),
                 std::to_underlying(WireProtocol::NeedMoreData));
    }

    CHECK_EQ(std::to_underlying(detect_wire_protocol(kTls12Hello, 6)),
             std::to_underlying(WireProtocol::Tls));
    CHECK_EQ(std::to_underlying(detect_wire_protocol(kTls12Hello, 9)),
             std::to_underlying(WireProtocol::Tls));
    CHECK_EQ(std::to_underlying(detect_wire_protocol(kTls13Hello, 8)),
             std::to_underlying(WireProtocol::Tls));
    CHECK_EQ(std::to_underlying(detect_wire_protocol(kTls0304Hello, 6)),
             std::to_underlying(WireProtocol::Tls));

    // Invalid TLS records -> OpaqueTcp
    const u8 kBadMajor[6] = {0x16u, 0x02u, 0x01u, 0x00u, 0x04u, 0x01u};
    CHECK_EQ(std::to_underlying(detect_wire_protocol(kBadMajor, 6)),
             std::to_underlying(WireProtocol::OpaqueTcp));

    const u8 kBadMinor[6] = {0x16u, 0x03u, 0x05u, 0x00u, 0x04u, 0x01u};
    CHECK_EQ(std::to_underlying(detect_wire_protocol(kBadMinor, 6)),
             std::to_underlying(WireProtocol::OpaqueTcp));

    const u8 kZeroLen[6] = {0x16u, 0x03u, 0x03u, 0x00u, 0x00u, 0x01u};
    CHECK_EQ(std::to_underlying(detect_wire_protocol(kZeroLen, 6)),
             std::to_underlying(WireProtocol::OpaqueTcp));

    // ServerHello (0x02) instead of ClientHello (0x01) -> OpaqueTcp
    const u8 kServerHello[6] = {0x16u, 0x03u, 0x03u, 0x00u, 0x04u, 0x02u};
    CHECK_EQ(std::to_underlying(detect_wire_protocol(kServerHello, 6)),
             std::to_underlying(WireProtocol::OpaqueTcp));
}

TEST(transparent_proxy, http2_preface_full_incremental_and_corrupted) {
    static constexpr char kPreface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

    // Byte-by-byte incremental: 1..23 -> NeedMoreData
    constexpr auto kPartialLens = checked_index_range<23>::constant<23>();
    for (const auto i : kPartialLens) {
        const auto kLen = (i + range_constant<1>()).value();
        CHECK_EQ(std::to_underlying(detect_str(kPreface, kLen)),
                 std::to_underlying(WireProtocol::NeedMoreData));
    }

    // Full 24 bytes -> Http2
    CHECK_EQ(std::to_underlying(detect_str(kPreface, 24)), std::to_underlying(WireProtocol::Http2));

    // Preface + trailing SETTINGS frame bytes -> Http2
    static constexpr char kPrefacePlus[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04";
    CHECK_EQ(std::to_underlying(detect_str(kPrefacePlus, 28)),
             std::to_underlying(WireProtocol::Http2));

    // Corrupted byte 23 -> OpaqueTcp
    u8 corrupted[24]{
        'P', 'R', 'I',  ' ',  '*',  ' ',  'H', 'T', 'T',  'P',  '/',  '2',
        '.', '0', '\r', '\n', '\r', '\n', 'S', 'M', '\r', '\n', '\r', 'X',
    };
    CHECK_EQ(std::to_underlying(detect_wire_protocol(corrupted, 24)),
             std::to_underlying(WireProtocol::OpaqueTcp));
}

TEST(transparent_proxy, http1_methods_incremental_and_malformed) {
    // All standard HTTP/1.x methods
    CHECK_EQ(std::to_underlying(detect_lit("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")),
             std::to_underlying(WireProtocol::Http1));
    CHECK_EQ(std::to_underlying(detect_lit("POST /api/v1/items HTTP/1.1\r\n")),
             std::to_underlying(WireProtocol::Http1));
    CHECK_EQ(std::to_underlying(detect_lit("PUT /resource/42 HTTP/1.0\r\n")),
             std::to_underlying(WireProtocol::Http1));
    CHECK_EQ(std::to_underlying(detect_lit("DELETE /resource/42 HTTP/1.1\r\n")),
             std::to_underlying(WireProtocol::Http1));
    CHECK_EQ(std::to_underlying(detect_lit("HEAD /healthz HTTP/1.1\r\n")),
             std::to_underlying(WireProtocol::Http1));
    CHECK_EQ(std::to_underlying(detect_lit("OPTIONS * HTTP/1.1\r\n")),
             std::to_underlying(WireProtocol::Http1));
    CHECK_EQ(std::to_underlying(detect_lit("PATCH /users/1 HTTP/1.1\r\n")),
             std::to_underlying(WireProtocol::Http1));
    CHECK_EQ(std::to_underlying(detect_lit("CONNECT example.com:443 HTTP/1.1\r\n")),
             std::to_underlying(WireProtocol::Http1));
    CHECK_EQ(std::to_underlying(detect_lit("TRACE / HTTP/1.0\r\n")),
             std::to_underlying(WireProtocol::Http1));

    // Byte-by-byte incremental HTTP/1.1 request line
    static constexpr char kReq[] = "POST /submit HTTP/1.1\r\n";
    constexpr i64 kReqLen = 23;
    constexpr auto kReqPartials = checked_index_range<kReqLen - 1>::constant<kReqLen - 1>();
    for (const auto i : kReqPartials) {
        const auto kLen = (i + range_constant<1>()).value();
        CHECK_EQ(std::to_underlying(detect_str(kReq, kLen)),
                 std::to_underlying(WireProtocol::NeedMoreData));
    }
    CHECK_EQ(std::to_underlying(detect_str(kReq, kReqLen)),
             std::to_underlying(WireProtocol::Http1));

    // Malformed HTTP/1.x lines -> OpaqueTcp
    CHECK_EQ(std::to_underlying(detect_lit("GET / HTTP/2.0\r\n")),
             std::to_underlying(WireProtocol::OpaqueTcp));
    CHECK_EQ(std::to_underlying(detect_lit("GET / HTTP/0.9\r\n")),
             std::to_underlying(WireProtocol::OpaqueTcp));
    CHECK_EQ(std::to_underlying(detect_lit("GET  HTTP/1.1\r\n")),
             std::to_underlying(WireProtocol::OpaqueTcp));
    CHECK_EQ(std::to_underlying(detect_lit("GET /a b HTTP/1.1\r\n")),
             std::to_underlying(WireProtocol::OpaqueTcp));
    CHECK_EQ(std::to_underlying(detect_lit("GET / HTTP/1.1\n")),
             std::to_underlying(WireProtocol::OpaqueTcp));
    CHECK_EQ(std::to_underlying(detect_lit("GET / HTTP/1.1\rX")),
             std::to_underlying(WireProtocol::OpaqueTcp));

    // Embedded NUL / control char -> OpaqueTcp
    static constexpr char kWithNul[] = "GET /foo\0bar HTTP/1.1\r\n";
    CHECK_EQ(std::to_underlying(detect_str(kWithNul, 23)),
             std::to_underlying(WireProtocol::OpaqueTcp));
    CHECK_EQ(std::to_underlying(detect_lit("GET /foo\x07"
                                           "bar HTTP/1.1\r\n")),
             std::to_underlying(WireProtocol::OpaqueTcp));

    // Request line exceeding 8192-byte sniff bound without CRLF -> OpaqueTcp
    u8 long_req[kMaxWireProtocolSniffBytes + 16]{};
    const u8 kGetPrefix[5] = {'G', 'E', 'T', ' ', '/'};
    memcpy(long_req, kGetPrefix, 5u);
    memset(long_req + 5, 'a', kMaxWireProtocolSniffBytes + 11);
    CHECK_EQ(std::to_underlying(detect_wire_protocol(long_req, kMaxWireProtocolSniffBytes)),
             std::to_underlying(WireProtocol::OpaqueTcp));
}

TEST(transparent_proxy, opaque_tcp_protocols_and_timeout_fallback) {
    // SSH-2.0 banner
    CHECK_EQ(std::to_underlying(detect_lit("SSH-2.0-OpenSSH_9.6\r\n")),
             std::to_underlying(WireProtocol::OpaqueTcp));
    // Redis RESP
    CHECK_EQ(std::to_underlying(detect_lit("*1\r\n$4\r\nPING\r\n")),
             std::to_underlying(WireProtocol::OpaqueTcp));
    // MySQL initial handshake packet (length 0x4a, seq 0x00, protocol v10)
    const u8 kMysql[8] = {0x4au, 0x00u, 0x00u, 0x00u, 0x0au, '8', '.', '0'};
    CHECK_EQ(std::to_underlying(detect_wire_protocol(kMysql, 8)),
             std::to_underlying(WireProtocol::OpaqueTcp));
    // PostgreSQL SSLRequest (len=8, code=80877103 = 0x04d2162f)
    const u8 kPgSsl[8] = {0x00u, 0x00u, 0x00u, 0x08u, 0x04u, 0xd2u, 0x16u, 0x2fu};
    CHECK_EQ(std::to_underlying(detect_wire_protocol(kPgSsl, 8)),
             std::to_underlying(WireProtocol::OpaqueTcp));
    // Arbitrary binary
    const u8 kBinary[4] = {0xdeu, 0xadu, 0xbeu, 0xefu};
    CHECK_EQ(std::to_underlying(detect_wire_protocol(kBinary, 4)),
             std::to_underlying(WireProtocol::OpaqueTcp));

    // Timeout fallback: NeedMoreData + timed_out == true -> OpaqueTcp
    CHECK_EQ(std::to_underlying(detect_wire_protocol_with_timeout(nullptr, 0, false)),
             std::to_underlying(WireProtocol::NeedMoreData));
    CHECK_EQ(std::to_underlying(detect_wire_protocol_with_timeout(nullptr, 0, true)),
             std::to_underlying(WireProtocol::OpaqueTcp));

    const u8 kPartialGet[3] = {'G', 'E', 'T'};
    CHECK_EQ(std::to_underlying(detect_wire_protocol_with_timeout(kPartialGet, 3, false)),
             std::to_underlying(WireProtocol::NeedMoreData));
    CHECK_EQ(std::to_underlying(detect_wire_protocol_with_timeout(kPartialGet, 3, true)),
             std::to_underlying(WireProtocol::OpaqueTcp));

    // Already-identified protocol ignores timed_out == true
    static constexpr char kH1[] = "GET / HTTP/1.1\r\n";
    CHECK_EQ(std::to_underlying(
                 detect_wire_protocol_with_timeout(reinterpret_cast<const u8*>(kH1), 16, true)),
             std::to_underlying(WireProtocol::Http1));
}

TEST(transparent_proxy, parse_original_dst_sockaddr_ipv4_ipv6_and_rejections) {
    // IPv4 valid
    const u8 kIp4[4] = {10, 96, 0, 1};
    sockaddr_in sin4{};
    sin4.sin_family = AF_INET;
    sin4.sin_port = htons(443u);
    memcpy(&sin4.sin_addr, kIp4, 4u);
    sockaddr_storage ss4{};
    memcpy(&ss4, &sin4, sizeof(sin4));

    EndpointAddr out{};
    CHECK(parse_original_dst_sockaddr(&ss4, range_constant<sizeof(sockaddr_in)>().value(), &out));
    CHECK_EQ(std::to_underlying(out.family), std::to_underlying(EndpointFamily::IPv4));
    CHECK_EQ(out.port, 443u);
    CHECK_EQ(out.weight, 1u);
    CHECK_EQ(out.zone_id, 0u);
    CHECK_EQ(out.flags, 0u);
    CHECK_EQ(memcmp(out.addr, kIp4, 4u), 0);

    // IPv6 valid
    const u8 kIp6[16] = {0xfd,
                         0x00,
                         0x00,
                         0x00,
                         0x00,
                         0x00,
                         0x00,
                         0x00,
                         0x00,
                         0x00,
                         0x00,
                         0x00,
                         0x00,
                         0x00,
                         0x00,
                         0x12};
    sockaddr_in6 sin6{};
    sin6.sin6_family = AF_INET6;
    sin6.sin6_port = htons(8443u);
    memcpy(&sin6.sin6_addr, kIp6, 16u);
    sockaddr_storage ss6{};
    memcpy(&ss6, &sin6, sizeof(sin6));

    EndpointAddr out6{};
    CHECK(parse_original_dst_sockaddr(&ss6, range_constant<sizeof(sockaddr_in6)>().value(), &out6));
    CHECK_EQ(std::to_underlying(out6.family), std::to_underlying(EndpointFamily::IPv6));
    CHECK_EQ(out6.port, 8443u);
    CHECK_EQ(out6.weight, 1u);
    CHECK_EQ(out6.zone_id, 0u);
    CHECK_EQ(out6.flags, 0u);
    CHECK_EQ(memcmp(out6.addr, kIp6, 16u), 0);

    // Port 0 rejected (IPv4 & IPv6)
    sin4.sin_port = 0u;
    memcpy(&ss4, &sin4, sizeof(sin4));
    CHECK(!parse_original_dst_sockaddr(&ss4, range_constant<sizeof(sockaddr_in)>().value(), &out));

    sin6.sin6_port = 0u;
    memcpy(&ss6, &sin6, sizeof(sin6));
    CHECK(
        !parse_original_dst_sockaddr(&ss6, range_constant<sizeof(sockaddr_in6)>().value(), &out6));

    // Restore valid ports to test truncation and family rejections
    sin4.sin_port = htons(80u);
    memcpy(&ss4, &sin4, sizeof(sin4));
    sin6.sin6_port = htons(80u);
    memcpy(&ss6, &sin6, sizeof(sin6));

    // Truncated ss_len rejected
    CHECK(!parse_original_dst_sockaddr(
        &ss4, (range_constant<sizeof(sockaddr_in)>() - range_constant<1>()).value(), &out));
    CHECK(!parse_original_dst_sockaddr(
        &ss6, (range_constant<sizeof(sockaddr_in6)>() - range_constant<1>()).value(), &out6));
    CHECK(!parse_original_dst_sockaddr(&ss4, 0, &out));
    CHECK(!parse_original_dst_sockaddr(&ss4, -1, &out));

    // Invalid family rejected
    sockaddr_storage bad_family{};
    bad_family.ss_family = AF_UNIX;
    CHECK(!parse_original_dst_sockaddr(
        &bad_family, range_constant<sizeof(sockaddr_storage)>().value(), &out));

    // Null pointer rejected
    CHECK(
        !parse_original_dst_sockaddr(nullptr, range_constant<sizeof(sockaddr_in)>().value(), &out));
    CHECK(
        !parse_original_dst_sockaddr(&ss4, range_constant<sizeof(sockaddr_in)>().value(), nullptr));
}

TEST(transparent_proxy, original_dst_lookup_family_dual_stack_v4mapped) {
    // Native AF_INET -> EndpointFamily::IPv4
    sockaddr_in sin4{};
    sin4.sin_family = AF_INET;
    sin4.sin_port = htons(15001u);
    sin4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sockaddr_storage ss4{};
    memcpy(&ss4, &sin4, sizeof(sin4));

    EndpointFamily family = EndpointFamily::IPv6;
    CHECK(original_dst_lookup_family(&ss4, range_constant<sizeof(sockaddr_in)>().value(), &family));
    CHECK_EQ(std::to_underlying(family), std::to_underlying(EndpointFamily::IPv4));

    // IPv4-mapped AF_INET6 (::ffff:127.0.0.1) on dual-stack listener -> EndpointFamily::IPv4
    const u8 kV4Mapped[16] = {
        0x00u,
        0x00u,
        0x00u,
        0x00u,
        0x00u,
        0x00u,
        0x00u,
        0x00u,
        0x00u,
        0x00u,
        0xffu,
        0xffu,
        127u,
        0u,
        0u,
        1u,
    };
    sockaddr_in6 sin6_mapped{};
    sin6_mapped.sin6_family = AF_INET6;
    sin6_mapped.sin6_port = htons(15001u);
    memcpy(&sin6_mapped.sin6_addr, kV4Mapped, 16u);
    sockaddr_storage ss6_mapped{};
    memcpy(&ss6_mapped, &sin6_mapped, sizeof(sin6_mapped));

    family = EndpointFamily::IPv6;
    CHECK(original_dst_lookup_family(
        &ss6_mapped, range_constant<sizeof(sockaddr_in6)>().value(), &family));
    CHECK_EQ(std::to_underlying(family), std::to_underlying(EndpointFamily::IPv4));

    // Native IPv6 loopback (::1) -> EndpointFamily::IPv6
    const u8 kV6Loopback[16] = {
        0x00u,
        0x00u,
        0x00u,
        0x00u,
        0x00u,
        0x00u,
        0x00u,
        0x00u,
        0x00u,
        0x00u,
        0x00u,
        0x00u,
        0x00u,
        0x00u,
        0x00u,
        0x01u,
    };
    sockaddr_in6 sin6_lo{};
    sin6_lo.sin6_family = AF_INET6;
    sin6_lo.sin6_port = htons(15001u);
    memcpy(&sin6_lo.sin6_addr, kV6Loopback, 16u);
    sockaddr_storage ss6_lo{};
    memcpy(&ss6_lo, &sin6_lo, sizeof(sin6_lo));

    family = EndpointFamily::IPv4;
    CHECK(original_dst_lookup_family(
        &ss6_lo, range_constant<sizeof(sockaddr_in6)>().value(), &family));
    CHECK_EQ(std::to_underlying(family), std::to_underlying(EndpointFamily::IPv6));

    // Native IPv6 global address (2001:db8::1) -> EndpointFamily::IPv6
    const u8 kV6Global[16] = {
        0x20u,
        0x01u,
        0x0du,
        0xb8u,
        0x00u,
        0x00u,
        0x00u,
        0x00u,
        0x00u,
        0x00u,
        0x00u,
        0x00u,
        0x00u,
        0x00u,
        0x00u,
        0x01u,
    };
    sockaddr_in6 sin6_global{};
    sin6_global.sin6_family = AF_INET6;
    sin6_global.sin6_port = htons(15001u);
    memcpy(&sin6_global.sin6_addr, kV6Global, 16u);
    sockaddr_storage ss6_global{};
    memcpy(&ss6_global, &sin6_global, sizeof(sin6_global));

    family = EndpointFamily::IPv4;
    CHECK(original_dst_lookup_family(
        &ss6_global, range_constant<sizeof(sockaddr_in6)>().value(), &family));
    CHECK_EQ(std::to_underlying(family), std::to_underlying(EndpointFamily::IPv6));

    // Invalid/truncated/null inputs rejected
    sockaddr_storage bad_family{};
    bad_family.ss_family = AF_UNIX;
    CHECK(!original_dst_lookup_family(
        &bad_family, range_constant<sizeof(sockaddr_storage)>().value(), &family));
    CHECK(!original_dst_lookup_family(
        &ss4, (range_constant<sizeof(sockaddr_in)>() - range_constant<1>()).value(), &family));
    CHECK(!original_dst_lookup_family(
        &ss6_lo, (range_constant<sizeof(sockaddr_in6)>() - range_constant<1>()).value(), &family));
    CHECK(!original_dst_lookup_family(
        nullptr, range_constant<sizeof(sockaddr_in)>().value(), &family));
    CHECK(
        !original_dst_lookup_family(&ss4, range_constant<sizeof(sockaddr_in)>().value(), nullptr));
}

TEST(transparent_proxy, socket_helpers_error_handling_without_root) {
    // Invalid fd (-1) cleanly returns EBADF
    auto bad_dst = recover_original_dst(-1);
    CHECK(!bad_dst.has_value());
    CHECK_EQ(bad_dst.error().code, EBADF);

    auto bad_tproxy4 = enable_ip_transparent(-1, EndpointFamily::IPv4);
    CHECK(!bad_tproxy4.has_value());
    CHECK_EQ(bad_tproxy4.error().code, EBADF);

    auto bad_tproxy6 = enable_ip_transparent(-1, EndpointFamily::IPv6);
    CHECK(!bad_tproxy6.has_value());
    CHECK_EQ(bad_tproxy6.error().code, EBADF);

    // Ordinary loopback TCP socket (not redirected via netfilter) returns error cleanly
    const int kSock = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(kSock >= 0);
    if (kSock < 0) return;
    sockaddr_in lo{};
    lo.sin_family = AF_INET;
    lo.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    lo.sin_port = 0u;
    CHECK_EQ(bind(kSock, reinterpret_cast<sockaddr*>(&lo), sizeof(lo)), 0);

    auto loop_dst = recover_original_dst(kSock);
    CHECK(!loop_dst.has_value());
#ifndef __linux__
    CHECK_EQ(loop_dst.error().code, ENOTSUP);
#endif

    [[maybe_unused]] const int kClosed = close(kSock);
}

int main(int argc, char** argv) {
    return rut::test::run_all(argc, argv);
}
