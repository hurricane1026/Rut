#include "rut/runtime/transparent_proxy.h"

#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <sys/socket.h>

#ifdef __linux__
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6/ip6_tables.h>
#endif

namespace rut {
namespace {

constexpr i64 kHttpMethodCount = 9;
constexpr i64 kMaxHttpMethodBytes = 8;
constexpr i64 kHttp1VersionSuffixBytes = 9;
constexpr i64 kMinHttp1RequestTailBytes = 10;  // >= 1 target byte + " HTTP/1.x"

constexpr u8 kHttp2Preface[kHttp2PrefaceBytes] = {
    'P', 'R', 'I',  ' ',  '*',  ' ',  'H', 'T', 'T',  'P',  '/',  '2',
    '.', '0', '\r', '\n', '\r', '\n', 'S', 'M', '\r', '\n', '\r', '\n',
};

constexpr u8 kHttp10Suffix[kHttp1VersionSuffixBytes] = {
    ' ',
    'H',
    'T',
    'T',
    'P',
    '/',
    '1',
    '.',
    '0',
};

constexpr u8 kHttp11Suffix[kHttp1VersionSuffixBytes] = {
    ' ',
    'H',
    'T',
    'T',
    'P',
    '/',
    '1',
    '.',
    '1',
};

constexpr u8 kIpv4MappedPrefix[12] = {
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
};

struct HttpMethodToken {
    u8 bytes[kMaxHttpMethodBytes];
    i64 len;
};

constexpr HttpMethodToken kHttpMethods[kHttpMethodCount] = {
    {{'G', 'E', 'T', ' ', 0, 0, 0, 0}, 4},
    {{'P', 'O', 'S', 'T', ' ', 0, 0, 0}, 5},
    {{'P', 'U', 'T', ' ', 0, 0, 0, 0}, 4},
    {{'D', 'E', 'L', 'E', 'T', 'E', ' ', 0}, 7},
    {{'H', 'E', 'A', 'D', ' ', 0, 0, 0}, 5},
    {{'O', 'P', 'T', 'I', 'O', 'N', 'S', ' '}, 8},
    {{'P', 'A', 'T', 'C', 'H', ' ', 0, 0}, 6},
    {{'C', 'O', 'N', 'N', 'E', 'C', 'T', ' '}, 8},
    {{'T', 'R', 'A', 'C', 'E', ' ', 0, 0}, 6},
};

template <i64 MaxLen>
[[nodiscard]] bool bytes_match(const u8* data,
                               range_int<1, MaxLen + 1> count,
                               const u8* pattern) noexcept {
    checked_index_range<MaxLen> indices{};
    if (!checked_index_range<MaxLen>::try_make(count.value(), &indices)) return false;
    for (const auto i : indices) {
        if (data[i.index()] != pattern[i.index()]) return false;
    }
    return true;
}

[[nodiscard]] WireProtocol detect_tls_client_hello(const u8* data, i64 len) noexcept {
    if (len < 2) return WireProtocol::NeedMoreData;
    if (data[1] != 0x03u) return WireProtocol::OpaqueTcp;
    if (len < 3) return WireProtocol::NeedMoreData;
    if (data[2] > 0x04u) return WireProtocol::OpaqueTcp;
    if (len < 5) return WireProtocol::NeedMoreData;
    const auto kRecordLen = range_int{data[3]}.scaled_by<256>() + range_int{data[4]};
    if (kRecordLen.value() == 0) return WireProtocol::OpaqueTcp;
    if (len < kTlsClientHelloMinBytes) return WireProtocol::NeedMoreData;
    if (data[5] == 0x01u) return WireProtocol::Tls;
    return WireProtocol::OpaqueTcp;
}

[[nodiscard]] WireProtocol detect_http1_request_line(
    const u8* data, i64 len, range_int<1, kMaxHttpMethodBytes + 1> method_len) noexcept {
    range_int<0, kMaxWireProtocolSniffBytes + 1> scan_len{};
    if (len >= kMaxWireProtocolSniffBytes) {
        scan_len = range_constant<kMaxWireProtocolSniffBytes>();
    } else if (!scan_len.try_set(len)) {
        return WireProtocol::OpaqueTcp;
    }

    if (scan_len.value() < method_len.value()) return WireProtocol::NeedMoreData;

    range_int<0, kMaxWireProtocolSniffBytes + 1> rem_len{};
    if (!rem_len.try_set((scan_len - method_len).value())) return WireProtocol::OpaqueTcp;

    checked_index_range<kMaxWireProtocolSniffBytes> rel_indices{};
    if (!checked_index_range<kMaxWireProtocolSniffBytes>::try_make(rem_len.value(), &rel_indices)) {
        return WireProtocol::OpaqueTcp;
    }

    for (const auto rel : rel_indices) {
        range_int<0, kMaxWireProtocolSniffBytes> pos{};
        if (!pos.try_set((method_len + rel).value())) return WireProtocol::OpaqueTcp;
        const u8 b = data[pos.index()];
        if (b == '\r') {
            const auto kNext = pos + range_constant<1>();
            if (kNext.value() == scan_len.value()) {
                if (len >= kMaxWireProtocolSniffBytes) return WireProtocol::OpaqueTcp;
                return WireProtocol::NeedMoreData;
            }
            range_int<0, kMaxWireProtocolSniffBytes> lf_pos{};
            if (!lf_pos.try_set(kNext.value())) return WireProtocol::OpaqueTcp;
            if (data[lf_pos.index()] != '\n') return WireProtocol::OpaqueTcp;

            if (rel.value() < kMinHttp1RequestTailBytes) return WireProtocol::OpaqueTcp;

            range_int<0, kMaxWireProtocolSniffBytes> suffix_start{};
            if (!suffix_start.try_set((pos - range_constant<kHttp1VersionSuffixBytes>()).value())) {
                return WireProtocol::OpaqueTcp;
            }
            const u8* suffix_ptr = data + suffix_start.index();
            const bool kValidVersion =
                bytes_match<kHttp1VersionSuffixBytes>(
                    suffix_ptr, range_constant<kHttp1VersionSuffixBytes>(), kHttp11Suffix) ||
                bytes_match<kHttp1VersionSuffixBytes>(
                    suffix_ptr, range_constant<kHttp1VersionSuffixBytes>(), kHttp10Suffix);
            if (!kValidVersion) return WireProtocol::OpaqueTcp;

            range_int<1, kMaxWireProtocolSniffBytes> target_len{};
            if (!target_len.try_set((suffix_start - method_len).value())) {
                return WireProtocol::OpaqueTcp;
            }
            checked_index_range<kMaxWireProtocolSniffBytes> target_indices{};
            if (!checked_index_range<kMaxWireProtocolSniffBytes>::try_make(target_len.value(),
                                                                           &target_indices)) {
                return WireProtocol::OpaqueTcp;
            }
            for (const auto t : target_indices) {
                range_int<0, kMaxWireProtocolSniffBytes> tp{};
                if (!tp.try_set((method_len + t).value())) return WireProtocol::OpaqueTcp;
                if (data[tp.index()] == ' ') return WireProtocol::OpaqueTcp;
            }
            return WireProtocol::Http1;
        }
        if (b < 0x20u || b == 0x7fu) return WireProtocol::OpaqueTcp;
    }

    if (len >= kMaxWireProtocolSniffBytes) return WireProtocol::OpaqueTcp;
    return WireProtocol::NeedMoreData;
}

}  // namespace

WireProtocol detect_wire_protocol(const u8* data, i64 len) noexcept {
    if (len <= 0) return WireProtocol::NeedMoreData;
    if (data == nullptr) return WireProtocol::OpaqueTcp;

    // 1. TLS ClientHello (record type 0x16 Handshake).
    if (data[0] == 0x16u) return detect_tls_client_hello(data, len);

    // 2. HTTP/2 Client Connection Preface (RFC 9113, 24 bytes).
    range_int<1, kHttp2PrefaceBytes + 1> h2_cmp_len{};
    if (len >= kHttp2PrefaceBytes) {
        h2_cmp_len = range_constant<kHttp2PrefaceBytes>();
    } else if (!h2_cmp_len.try_set(len)) {
        return WireProtocol::OpaqueTcp;
    }
    if (bytes_match<kHttp2PrefaceBytes>(data, h2_cmp_len, kHttp2Preface)) {
        if (len >= kHttp2PrefaceBytes) return WireProtocol::Http2;
        return WireProtocol::NeedMoreData;
    }

    // 3. HTTP/1.x Request Line.
    constexpr auto kMethodIndices =
        checked_index_range<kHttpMethodCount>::constant<kHttpMethodCount>();
    for (const auto idx : kMethodIndices) {
        const HttpMethodToken& tok = kHttpMethods[idx.index()];
        range_int<1, kMaxHttpMethodBytes + 1> tok_len{};
        if (!tok_len.try_set(tok.len)) continue;

        range_int<1, kMaxHttpMethodBytes + 1> cmp_len{};
        if (len >= tok.len) {
            cmp_len = tok_len;
        } else if (!cmp_len.try_set(len)) {
            continue;
        }
        if (bytes_match<kMaxHttpMethodBytes>(data, cmp_len, tok.bytes)) {
            if (len < tok.len) return WireProtocol::NeedMoreData;
            return detect_http1_request_line(data, len, tok_len);
        }
    }

    return WireProtocol::OpaqueTcp;
}

WireProtocol detect_wire_protocol_with_timeout(const u8* data, i64 len, bool timed_out) noexcept {
    const WireProtocol kProto = detect_wire_protocol(data, len);
    if (kProto == WireProtocol::NeedMoreData && timed_out) return WireProtocol::OpaqueTcp;
    return kProto;
}

bool original_dst_lookup_family(const sockaddr_storage* local,
                                i64 local_len,
                                EndpointFamily* out_family) noexcept {
    if (local == nullptr || out_family == nullptr) return false;
    if (local_len <= 0 || local_len > range_constant<sizeof(sockaddr_storage)>().value()) {
        return false;
    }

    if (local->ss_family == AF_INET) {
        if (local_len < range_constant<sizeof(sockaddr_in)>().value()) return false;
        *out_family = EndpointFamily::IPv4;
        return true;
    }

    if (local->ss_family == AF_INET6) {
        if (local_len < range_constant<sizeof(sockaddr_in6)>().value()) return false;
        sockaddr_in6 sin6{};
        __builtin_memcpy(&sin6, local, sizeof(sin6));
        u8 ip6[16]{};
        __builtin_memcpy(ip6, &sin6.sin6_addr, 16u);
        if (bytes_match<12>(ip6, range_constant<12>(), kIpv4MappedPrefix)) {
            *out_family = EndpointFamily::IPv4;
        } else {
            *out_family = EndpointFamily::IPv6;
        }
        return true;
    }

    return false;
}

bool parse_original_dst_sockaddr(const sockaddr_storage* ss,
                                 i64 ss_len,
                                 EndpointAddr* out) noexcept {
    if (ss == nullptr || out == nullptr) return false;
    if (ss_len <= 0 || ss_len > range_constant<sizeof(sockaddr_storage)>().value()) return false;

    if (ss->ss_family == AF_INET) {
        if (ss_len < range_constant<sizeof(sockaddr_in)>().value()) return false;
        sockaddr_in sin4{};
        __builtin_memcpy(&sin4, ss, sizeof(sin4));
        const u16 kPort = ntohs(sin4.sin_port);
        if (kPort == 0u) return false;
        u8 ip4[4]{};
        __builtin_memcpy(ip4, &sin4.sin_addr, 4u);
        *out = EndpointAddr::make_ipv4(ip4, kPort, 1u, 0u, 0u);
        return true;
    }

    if (ss->ss_family == AF_INET6) {
        if (ss_len < range_constant<sizeof(sockaddr_in6)>().value()) return false;
        sockaddr_in6 sin6{};
        __builtin_memcpy(&sin6, ss, sizeof(sin6));
        const u16 kPort = ntohs(sin6.sin6_port);
        if (kPort == 0u) return false;
        u8 ip6[16]{};
        __builtin_memcpy(ip6, &sin6.sin6_addr, 16u);
        *out = EndpointAddr::make_ipv6(ip6, kPort, 1u, 0u, 0u);
        return true;
    }

    return false;
}

core::Expected<EndpointAddr, Error> recover_original_dst(i64 fd) noexcept {
    range_int<0, __int128_t{INT32_MAX} + 1> checked_fd{};
    if (!checked_fd.try_set(fd)) {
        return core::make_unexpected(Error::make(EBADF, Error::Source::Socket));
    }

#ifdef __linux__
    sockaddr_storage local_addr{};
    socklen_t local_len = range_constant<sizeof(local_addr)>().to<socklen_t>();
    if (getsockname(checked_fd.to<int>(), reinterpret_cast<sockaddr*>(&local_addr), &local_len) <
        0) {
        return core::make_unexpected(Error::from_errno(Error::Source::Socket));
    }

    EndpointFamily lookup_family = EndpointFamily::IPv4;
    if (!original_dst_lookup_family(&local_addr, range_int{local_len}.value(), &lookup_family)) {
        return core::make_unexpected(Error::make(EAFNOSUPPORT, Error::Source::Socket));
    }

    int level = SOL_IP;
    int optname = SO_ORIGINAL_DST;
    if (lookup_family == EndpointFamily::IPv6) {
        level = SOL_IPV6;
        optname = IP6T_SO_ORIGINAL_DST;
    }

    sockaddr_storage orig_dst{};
    socklen_t orig_len = range_constant<sizeof(orig_dst)>().to<socklen_t>();
    if (getsockopt(checked_fd.to<int>(), level, optname, &orig_dst, &orig_len) < 0) {
        return core::make_unexpected(Error::from_errno(Error::Source::Socket));
    }

    EndpointAddr ep{};
    if (!parse_original_dst_sockaddr(&orig_dst, range_int{orig_len}.value(), &ep)) {
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
    }
    return ep;
#else
    return core::make_unexpected(Error::make(ENOTSUP, Error::Source::Socket));
#endif
}

core::Expected<void, Error> enable_ip_transparent(i64 fd, EndpointFamily family) noexcept {
    range_int<0, __int128_t{INT32_MAX} + 1> checked_fd{};
    if (!checked_fd.try_set(fd)) {
        return core::make_unexpected(Error::make(EBADF, Error::Source::Socket));
    }

#ifdef __linux__
    int level = 0;
    int optname = 0;
    if (family == EndpointFamily::IPv4) {
        level = SOL_IP;
        optname = IP_TRANSPARENT;
    } else if (family == EndpointFamily::IPv6) {
        level = SOL_IPV6;
        optname = IPV6_TRANSPARENT;
    } else {
        return core::make_unexpected(Error::make(EAFNOSUPPORT, Error::Source::Socket));
    }

    const int kOne = 1;
    if (setsockopt(checked_fd.to<int>(), level, optname, &kOne, sizeof(kOne)) < 0) {
        return core::make_unexpected(Error::from_errno(Error::Source::Socket));
    }
    return {};
#else
    [[maybe_unused]] const EndpointFamily kUnusedFamily = family;
    return core::make_unexpected(Error::make(ENOTSUP, Error::Source::Socket));
#endif
}

}  // namespace rut
