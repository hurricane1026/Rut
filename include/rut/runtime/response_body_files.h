#pragma once

#include "rut/common/checked_index_range.h"
#include "rut/runtime/route_table.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

namespace rut {
inline void attach_response_body_files([[maybe_unused]] RouteConfig& cfg) {
#ifdef __linux__
    checked_index_range<RouteConfig::kMaxResponseBodies> bodies;
    if (!decltype(bodies)::try_make(cfg.response_body_count, &bodies)) return;
    for (const auto i : bodies) {
        auto& body = i.at(cfg.response_bodies);
        if (body.file_ref != 0 || body.len < RouteConfig::kFileBodyMinLen) continue;
        const auto fd = memfd_create("rut-response-body", MFD_CLOEXEC | MFD_ALLOW_SEALING);
        range_int<0, __int128_t{INT32_MAX} + 1> descriptor;
        if (!descriptor.try_set(fd)) continue;
        using BodyLength = decltype(range_int{body.len});
        using PositiveBodyLength = range_int<1, __int128_t{UINT32_MAX} + 1>;
        const BodyLength total{body.len};
        BodyLength done;
        while (done < total.value()) {
            range_int<0, UINT32_MAX> source;
            PositiveBodyLength remaining;
            if (!source.try_set(done.value()) || !remaining.try_set((total - source).value()))
                break;
            const ssize_t n = ::write(fd, body.data + source.index(), remaining.to_u64());
            PositiveBodyLength written;
            if (!written.try_set(n) || written > remaining.value() ||
                !done.try_set_at_most(source + written, total))
                break;
        }
        if (done != total.value() ||
            fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL) != 0) {
            ::close(fd);
            continue;
        }
        body.file_ref = (descriptor + range_constant<1>()).to<decltype(body.file_ref)>();
    }
#endif
}

inline void close_response_body_files(RouteConfig& cfg) {
    checked_index_range<RouteConfig::kMaxResponseBodies> bodies;
    if (!decltype(bodies)::try_make(cfg.response_body_count, &bodies)) return;
    for (const auto i : bodies) {
        auto& body = i.at(cfg.response_bodies);
        const auto fd = body.file_fd();
        if (fd >= 0) ::close(fd);
        body.file_ref = 0;
    }
}

}  // namespace rut
