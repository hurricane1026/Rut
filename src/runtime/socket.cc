#include "rut/platform/socket.h"

#include "rut/common/range_int.h"
#include "rut/runtime/listener.h"
#include "rut/runtime/socket.h"

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

namespace rut {

core::Expected<void, Error> set_nonblocking(i32 fd) {
    i32 flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return core::make_unexpected(Error::from_errno(Error::Source::Socket));
    range_int<0, __int128_t{INT32_MAX} + 1> current_flags;
    range_int<0, __int128_t{INT32_MAX} + 1> updated_flags;
    if (!current_flags.try_set(flags) ||
        !updated_flags.try_set(current_flags.to_u64() | range_constant<O_NONBLOCK>().to_u64()))
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));
    if (fcntl(fd, F_SETFL, updated_flags.to<i32>()) < 0)
        return core::make_unexpected(Error::from_errno(Error::Source::Socket));
    return {};
}

core::Expected<i32, Error> create_listen_socket(const ListenerSpec& declared,
                                                u16 requested_port,
                                                bool reuse_port) {
    if (!declared.valid())
        return core::make_unexpected(Error::make(EAFNOSUPPORT, Error::Source::Socket));
    if (declared.port != 0u && declared.port != requested_port)
        return core::make_unexpected(Error::make(EINVAL, Error::Source::Socket));

    i32 fd = platform::stream_socket();
    if (fd < 0) return core::make_unexpected(Error::from_errno(Error::Source::Socket));

    i32 one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef __linux__
    if (reuse_port && setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) < 0) {
        auto err = Error::from_errno(Error::Source::Socket);
        close(fd);
        return core::make_unexpected(err);
    }
#else
    [[maybe_unused]] const bool kUnusedReusePort = reuse_port;
#endif
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(requested_port);
    switch (declared.address) {
        case ListenerAddress::IPv4Wildcard:
            addr.sin_addr.s_addr = htonl(INADDR_ANY);
            break;
        case ListenerAddress::IPv4Exact:
            addr.sin_addr.s_addr = htonl(declared.ipv4_host);
            break;
    }

    if (bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) {
        auto err = Error::from_errno(Error::Source::Socket);
        close(fd);
        return core::make_unexpected(err);
    }

    if (listen(fd, 4096) < 0) {
        auto err = Error::from_errno(Error::Source::Socket);
        close(fd);
        return core::make_unexpected(err);
    }

    return fd;
}

core::Expected<i32, Error> create_listen_socket(u16 port) {
    ListenerSpec wildcard{};
    wildcard.port = port;
    return create_listen_socket(wildcard, port);
}

}  // namespace rut
