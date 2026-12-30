#pragma once

#include "core/expected.h"
#include "rut/common/types.h"
#include "rut/runtime/endpoint_table.h"
#include "rut/runtime/error.h"

#include <sys/socket.h>

namespace rut {

inline constexpr i64 kMaxWireProtocolSniffBytes = 8192;
inline constexpr i64 kHttp2PrefaceBytes = 24;
inline constexpr i64 kTlsClientHelloMinBytes = 6;

enum class WireProtocol : u8 {
    NeedMoreData = 0,
    Tls = 1,
    Http2 = 2,
    Http1 = 3,
    OpaqueTcp = 4,
};

// First-packet wire protocol auto-detection for transparent proxy connections.
// Pure, allocation-free, bounded to kMaxWireProtocolSniffBytes.
[[nodiscard]] WireProtocol detect_wire_protocol(const u8* data, i64 len) noexcept;

// Same as detect_wire_protocol(), falling back to OpaqueTcp when NeedMoreData
// is still returned after the protocol-detection timeout expires
// (server-speaks-first protocols such as MySQL, SSH, SMTP).
[[nodiscard]] WireProtocol detect_wire_protocol_with_timeout(const u8* data,
                                                             i64 len,
                                                             bool timed_out) noexcept;

// Determines the conntrack lookup family (IPv4 vs IPv6) from the socket's local
// address returned by getsockname(). IPv4 connections accepted on a dual-stack
// AF_INET6 listener (IPV6_V6ONLY=0) have an IPv4-mapped IPv6 local address
// (::ffff:a.b.c.d) and must query SOL_IP / SO_ORIGINAL_DST rather than
// SOL_IPV6 / IP6T_SO_ORIGINAL_DST.
[[nodiscard]] bool original_dst_lookup_family(const sockaddr_storage* local,
                                              i64 local_len,
                                              EndpointFamily* out_family) noexcept;

// Converts a sockaddr_storage recovered from SO_ORIGINAL_DST / IP6T_SO_ORIGINAL_DST
// into a validated EndpointAddr (IPv4 or IPv6, non-zero port, weight=1, zone_id=0, flags=0).
[[nodiscard]] bool parse_original_dst_sockaddr(const sockaddr_storage* ss,
                                               i64 ss_len,
                                               EndpointAddr* out) noexcept;

// Recovers the pre-NAT original destination address of an intercepted socket
// using SO_ORIGINAL_DST (IPv4) or IP6T_SO_ORIGINAL_DST (IPv6) on Linux.
// Returns Error::make(ENOTSUP, Error::Source::Socket) on non-Linux platforms.
[[nodiscard]] core::Expected<EndpointAddr, Error> recover_original_dst(i64 fd) noexcept;

// Enables IP_TRANSPARENT (IPv4) or IPV6_TRANSPARENT (IPv6) on fd on Linux.
// Returns Error::make(ENOTSUP, Error::Source::Socket) on non-Linux platforms.
[[nodiscard]] core::Expected<void, Error> enable_ip_transparent(i64 fd,
                                                                EndpointFamily family) noexcept;

}  // namespace rut
