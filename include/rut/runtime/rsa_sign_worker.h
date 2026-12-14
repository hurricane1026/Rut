#pragma once

#include "core/expected.h"
#include "rut/common/types.h"
#include "rut/runtime/error.h"

#include <pthread.h>

struct evp_pkey_st;

namespace rut {
class RsaSignWorker;
class RsaSigningKey {
    friend class RsaSignWorker;

public:
    RsaSigningKey() = default;
    ~RsaSigningKey();
    RsaSigningKey(const RsaSigningKey&) = delete;
    [[nodiscard]] RsaSigningKey& operator=(const RsaSigningKey&) = delete;
    [[nodiscard]] bool load(const char* path);
    void reset();

private:
    evp_pkey_st* key = nullptr;
};
struct RsaSignTask {
    const RsaSignWorker* owner = nullptr;
    u64 generation = 0;
    i64 slot = 0;
};
enum class RsaSignStatus : u8 { Invalid, Pending, Signed, Failed };

// Configuration-owned worker. One producer shard, one signing thread. start and
// stop require exclusive lifecycle ownership. No request memory crosses threads.
// This low-level primitive signs bytes, not authenticated JWT claims; callers
// must enforce trusted issuer policy and source verification before submitting.
class RsaSignWorker {
public:
    static constexpr i64 kCapacity = 8;
    static constexpr i64 kMaxMessageBytes = 16384;
    static constexpr i64 kMaxSignatureBytes = 512;
    RsaSignWorker() = default;
    ~RsaSignWorker();
    RsaSignWorker(const RsaSignWorker&) = delete;
    [[nodiscard]] RsaSignWorker& operator=(const RsaSignWorker&) = delete;

    // Cold startup only. path must name a regular owner-only file owned by the
    // effective uid, containing an unencrypted RSA 2048..4096 bit PEM key with
    // exponent 65537. Final-component symlinks and files over 16 KiB are rejected.
    [[nodiscard]] core::Expected<void, Error> start(const char* path);
    // Retains a reference to an already-loaded immutable startup key. The owner
    // can be released after start; never replace a worker's active key.
    [[nodiscard]] core::Expected<void, Error> start(const RsaSigningKey& key);
    void stop();
    [[nodiscard]] RsaSignTask submit(Str message);
    // Pending retains the task. Terminal results consume it; output_len is zero
    // on all non-Signed outcomes. The output buffer must hold 512 bytes.
    [[nodiscard]] RsaSignStatus poll(RsaSignTask task, u8* output, i64 capacity, i64* output_len);
    [[nodiscard]] bool cancel(RsaSignTask task);

private:
    using AtomicState = u32;  // RUT_32BIT: ABI lock-free compiler atomic storage
    enum State : AtomicState { Empty, Queued, Running, Done, CancelQueued, CancelRunning };
    struct Slot {
        AtomicState state = Empty;
        u64 generation = 0;
        char message[kMaxMessageBytes]{};
        u8 signature[kMaxSignatureBytes]{};
        i64 message_len = 0;
        i64 signature_len = 0;
    };
    Slot slots[kCapacity]{};
    evp_pkey_st* key = nullptr;
    pthread_t thread{};
    AtomicState stopping = 0;
    u64 next_generation = 1;
    bool started = false;
    [[nodiscard]] static void* entry(void* self);
    void run();
    static void wipe(Slot& slot);
    [[nodiscard]] Slot* lookup(RsaSignTask task);
};
}  // namespace rut
