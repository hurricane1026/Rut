#pragma once

#include "rut/common/range_int.h"
#include "rut/runtime/crypto_c.h"
#include "rut/runtime/json.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace rut {
// Bounded private input shared by rut-consumers and the gateway control thread.
struct ConsumerSigningIndex;
struct ConsumerFile {
    ConsumerSigningIndex* signers = nullptr;
    char data[json::kMaxBytes + 1]{};
    i64 len = 0;
    [[nodiscard]] Str view() const { return {data, len}; }
    ~ConsumerFile() { rut_crypto_clear_v1(data, sizeof(data)); }
};

[[nodiscard]] inline bool read_private(const char* path, ConsumerFile& result) {
    const int kFd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (kFd < 0) return false;
    struct stat st{};
    bool ok = fstat(kFd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
              (st.st_mode & 0077) == 0 && st.st_size > 0 && st.st_size <= json::kMaxBytes;
    constexpr auto kCapacity = range_constant<sizeof(result.data)>();
    range_int<0, sizeof(result.data) + 1> len;
    while (ok && len.value() < kCapacity.value()) {
        const auto kRemaining = kCapacity - len;
        const auto kN = read(kFd, result.data + len.index(), kRemaining.to_u64());
        if (kN < 0 && errno == EINTR) continue;
        if (kN < 0) {
            ok = false;
            break;
        }
        if (kN == 0) break;
        range_int<0, sizeof(result.data) + 1> chunk;
        if (!chunk.try_set(kN) || !len.try_set((len + chunk).value())) {
            ok = false;
            break;
        }
    }
    result.len = len.value();
    if (close(kFd) != 0) ok = false;
    return ok && result.len == st.st_size && result.len > 0 && result.len <= json::kMaxBytes;
}

}  // namespace rut
