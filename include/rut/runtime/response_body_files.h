#pragma once

#include "rut/runtime/route_table.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

namespace rut {
inline void attach_response_body_files([[maybe_unused]] RouteConfig& cfg) {
#ifdef __linux__
    for (i64 i = 0; i < cfg.response_body_count; ++i) {
        auto& body = cfg.response_bodies[i];
        if (body.file_ref != 0 || body.len < RouteConfig::kFileBodyMinLen) continue;
        const int fd = memfd_create("rut-response-body", MFD_CLOEXEC | MFD_ALLOW_SEALING);
        if (fd < 0) continue;
        i64 done = 0;
        const i64 total = body.len;
        while (done < total) {
            range_int<0> remaining;
            if (!remaining.try_set(total - done)) break;
            const ssize_t n = ::write(fd, body.data + done, remaining.to_u64());
            if (n <= 0) break;
            done += n;
        }
        if (done != total ||
            fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL) != 0) {
            ::close(fd);
            continue;
        }
        body.file_ref = static_cast<u32>(fd) + 1u;
    }
#endif
}

inline void close_response_body_files(RouteConfig& cfg) {
    for (i64 i = 0; i < cfg.response_body_count; ++i) {
        auto& body = cfg.response_bodies[i];
        if (body.file_ref == 0) continue;
        ::close(body.file_fd());
        body.file_ref = 0;
    }
}

}  // namespace rut
