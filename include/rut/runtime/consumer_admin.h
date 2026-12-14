#pragma once

#include "rut/runtime/consumer_registry.h"
#include "rut/runtime/format_integer.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

namespace rut {

// The supervisor delegates a single connected socket at startup. No listener,
// path selection or registry content is exposed by the control protocol.
class ConsumerAdmin {
    using SocketFd = int;  // RUT_32BIT: ABI POSIX socket descriptors are int.
    SocketFd fd_ = -1;
    i64 generation_ = 0;
    bool awaiting_ = false;
    ConsumerCounts counts_{};
    char packet_[160]{};
    i64 pending_ = 0;

    void disconnect() {
        if (fd_ >= 0) close(fd_);
        fd_ = -1;
        awaiting_ = false;
    }

    void flush() {
#ifdef __linux__
        range_int<1, sizeof(packet_) + 1> size;
        if (!size.try_set(pending_)) {
            disconnect();
            return;
        }
        const auto sent = send(fd_, packet_, size.to_u64(), MSG_DONTWAIT | MSG_NOSIGNAL);
        if (sent == pending_)
            pending_ = 0;
        else if (sent >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))
            disconnect();
#endif
    }

    void reply(Str result) {
        json::Writer out{packet_, sizeof(packet_)};
        char digits[kFormatIntegerBufferSize];
        out.text(lit_str("{\"result\":\""));
        out.text(result);
        out.text(lit_str("\",\"generation\":"));
        out.text(format_integer(generation_, digits));
        if (result.eq(lit_str("active"))) {
            out.text(lit_str(",\"consumers\":"));
            out.text(format_integer(counts_.consumers, digits));
            out.text(lit_str(",\"credentials\":"));
            out.text(format_integer(counts_.credentials, digits));
        }
        out.put('}');
        if (!out.ok) {
            disconnect();
            return;
        }
        pending_ = out.len;
        flush();
    }

public:
    ConsumerAdmin() = default;
    ConsumerAdmin(const ConsumerAdmin&) = delete;
    [[nodiscard]] ConsumerAdmin& operator=(const ConsumerAdmin&) = delete;
    ~ConsumerAdmin() { disconnect(); }

    [[nodiscard]] bool attach(SocketFd fd) {
#ifdef __linux__
        sockaddr_storage peer{};
        socklen_t len = sizeof(peer);
        int type = 0;
        socklen_t type_size = sizeof(type);
        if (fd < 3 || fd_ >= 0 || getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &len) != 0 ||
            peer.ss_family != AF_UNIX ||
            getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &type_size) != 0 || type != SOCK_SEQPACKET ||
            fcntl(fd, F_SETFD, FD_CLOEXEC) < 0)
            return false;
        fd_ = fd;
        return true;
#else
        (void)fd;
        return false;
#endif
    }

    [[nodiscard]] bool attached() const { return fd_ >= 0; }

    // One bounded packet per tick. A reload receives its response only after
    // validation fails or all shards acknowledge the new generation.
    [[nodiscard]] bool request(bool busy) {
#ifdef __linux__
        if (!attached() || awaiting_) return false;
        if (pending_) {
            flush();
            return false;
        }
        char packet[32];
        const auto n = recv(fd_, packet, sizeof(packet), MSG_DONTWAIT | MSG_TRUNC);
        if (n <= 0) {
            if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) disconnect();
            return false;
        }
        Str command;
        if (n > range_constant<sizeof(packet)>().value() || !Str::try_make(packet, n, &command)) {
            reply(lit_str("invalid"));
            return false;
        }
        if (command.eq(lit_str("STATUS"))) {
            if (busy)
                reply(lit_str("busy"));
            else
                reply(lit_str("active"));
            return false;
        }
        constexpr Str kPrefix = lit_str("RELOAD ");
        constexpr auto kOffset = range_constant<kPrefix.len.value()>();
        constexpr i64 offset = kOffset.value();
        if (n <= offset || !Str{packet, offset}.eq(kPrefix) || packet[kOffset.index()] == '0') {
            reply(lit_str("invalid"));
            return false;
        }
        for (i64 i = offset; i < n; ++i) {
            if (packet[i] < '0' || packet[i] > '9') {
                reply(lit_str("invalid"));
                return false;
            }
        }
        char digits[kFormatIntegerBufferSize];
        if (busy)
            reply(lit_str("busy"));
        else if (!Str{packet + kOffset.index(), n - offset}.eq(format_integer(generation_, digits)))
            reply(lit_str("stale"));
        else {
            awaiting_ = true;
            return true;
        }
#else
        (void)busy;
#endif
        return false;
    }

    [[nodiscard]] bool can_advance() const { return generation_ < INT64_MAX; }

    void adopted(Str active) {
        if (!attached()) return;
        if (can_advance()) ++generation_;
        if (!consumer_registry_counts(active, counts_)) {
            disconnect();
            return;
        }
        if (!awaiting_) return;
        awaiting_ = false;
        reply(lit_str("active"));
    }
    void rejected() {
        if (!awaiting_) return;
        awaiting_ = false;
        reply(lit_str("rejected"));
    }
};
}  // namespace rut
