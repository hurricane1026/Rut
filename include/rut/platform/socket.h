#pragma once

#include "rut/common/range_int.h"
#include "safecpp/cstring_view.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

namespace rut::platform {

#ifdef __APPLE__
inline constexpr int kSendFlags = 0;
#else
inline constexpr int kSendFlags = MSG_NOSIGNAL;
#endif

// A write to a socket whose peer has closed raises SIGPIPE unless the call
// passes MSG_NOSIGNAL (or the socket sets SO_NOSIGPIPE). Some write paths
// cannot: the standard socket BIO uses plain write(2). A server must never be
// killed by a client disconnecting, so SIGPIPE is ignored process-wide and
// each writer handles EPIPE instead. Returns false if it cannot be ignored.
inline bool ignore_sigpipe() {
    struct sigaction ignore{};
    ignore.sa_handler = SIG_IGN;
    sigemptyset(&ignore.sa_mask);
    return sigaction(SIGPIPE, &ignore, nullptr) == 0;
}

inline bool prepare_socket(int fd) {
    const int flags = fcntl(fd, F_GETFL);
    if (flags < 0) return false;
    const u64 kNonblockingFlags = range_int{flags}.max(range_constant<0>()).to_u64() |
                                  range_int{O_NONBLOCK}.max(range_constant<0>()).to_u64();
    const int kNextFlags = bounded_remainder<u64{INT_MAX} + 1>(kNonblockingFlags).to<int>();
    if (fcntl(fd, F_SETFL, kNextFlags) < 0 || fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) return false;
#ifdef __APPLE__
    const int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) < 0) return false;
#endif
    return true;
}

inline int prepare_or_close(int fd) {
    if (fd < 0 || prepare_socket(fd)) return fd;
    const int error = errno;
    close(fd);
    errno = error;
    return -1;
}

inline int stream_socket(int family = AF_INET) {
#ifdef __APPLE__
    return prepare_or_close(socket(family, SOCK_STREAM, 0));
#else
    return socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
#endif
}

inline int datagram_socket(int family = AF_INET) {
#ifdef __APPLE__
    return prepare_or_close(socket(family, SOCK_DGRAM, 0));
#else
    return socket(family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
#endif
}

// Parse a bare address literal without resolving names or accepting IPv6 scope IDs.
inline socklen_t ip_socket_address(const char* literal, in_port_t port, sockaddr_storage& result) {
    size_t len = 0;
    if (!literal || !::safecpp::bounded_strlen(literal, INET6_ADDRSTRLEN, &len) ||
        memchr(literal, '%', len) != nullptr)
        return 0;
    sockaddr_in ipv4{};
    if (inet_pton(AF_INET, literal, &ipv4.sin_addr) == 1) {
        ipv4.sin_family = AF_INET;
        ipv4.sin_port = htons(port);
#ifdef __APPLE__
        ipv4.sin_len = sizeof(ipv4);
#endif
        __builtin_memcpy(&result, &ipv4, sizeof(ipv4));
        return sizeof(ipv4);
    }
    sockaddr_in6 ipv6{};
    if (inet_pton(AF_INET6, literal, &ipv6.sin6_addr) != 1 || IN6_IS_ADDR_V4MAPPED(&ipv6.sin6_addr))
        return 0;
    ipv6.sin6_family = AF_INET6;
    ipv6.sin6_port = htons(port);
#ifdef __APPLE__
    ipv6.sin6_len = sizeof(ipv6);
#endif
    __builtin_memcpy(&result, &ipv6, sizeof(ipv6));
    return sizeof(ipv6);
}

inline int accept_nonblocking(int listener) {
#ifdef __APPLE__
    return prepare_or_close(accept(listener, nullptr, nullptr));
#else
    return accept4(listener, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
#endif
}

}  // namespace rut::platform
