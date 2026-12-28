#pragma once

#include "rut/common/shard_limits.h"
#include "rut/common/types.h"
#include "rut/runtime/jwe_binding.h"

#include <pthread.h>

namespace rut {
class JweStartupGate;
class JweStartupKey {
    friend class JweStartupGate;
    char bytes_[32]{};
    bool configured_ = false;

public:
    JweStartupKey() = default;
    JweStartupKey(const JweStartupKey&) = delete;
    [[nodiscard]] JweStartupKey& operator=(const JweStartupKey&) = delete;
    ~JweStartupKey();
    [[nodiscard]] bool load(const char* path);
    [[nodiscard]] bool configured() const { return configured_; }
    void clear();
};
class JweStartupGate {
    JweStartupKey& key_;
    pthread_mutex_t mutex_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t condition_ = PTHREAD_COND_INITIALIZER;
    range_int<0, __int128_t{kMaxShards} + 1> expected_;
    range_int<0, __int128_t{kMaxShards} + 1> ready_;
    enum class State : u8 { Pending, Run, Abort } state_ = State::Pending;

public:
    JweStartupGate(JweStartupKey& key, i64 shard_count);
    JweStartupGate(const JweStartupGate&) = delete;
    [[nodiscard]] JweStartupGate& operator=(const JweStartupGate&) = delete;
    ~JweStartupGate();
    [[nodiscard]] bool finish();
    [[nodiscard]] bool running();
    void abort();
    [[nodiscard]] bool enter(JweThreadBinding& binding);
};
}  // namespace rut
