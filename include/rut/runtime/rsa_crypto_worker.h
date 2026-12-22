#pragma once

#include "core/expected.h"
#include "rut/common/types.h"
#include "rut/runtime/arena.h"
#include "rut/runtime/error.h"

#include <pthread.h>

namespace rut {

enum class RsaCryptoOp : u8 {
    OaepEncrypt = 0,
    OaepDecrypt = 1,
    JweEncrypt = 2,
    JweDecrypt = 3,
};

enum class RsaCryptoStatus : u8 {
    Invalid = 0,
    Pending = 1,
    Succeeded = 2,
    Failed = 3,
};

// Bounded worker for allocating RSA-OAEP-256 and RFC 7516 JWE A256GCM operations
// (PEM parsing, EVP_PKEY_CTX allocation, private-key operations). One producer
// shard, one dedicated worker thread. Slot storage and JWE scratch live in an
// MmapArena so neither PasswordGateway nor the worker pthread stack holds large
// buffers. No request memory crosses threads.
class RsaCryptoWorker {
public:
    using ConnectionId = u32;  // RUT_32BIT: ABI accepted connection ID
    static constexpr i64 kCapacity = 8;
    static constexpr i64 kMaxPemBytes = 16384;
    static constexpr i64 kMaxInputBytes = 49152;
    static constexpr i64 kMaxOutputBytes = 49152;
    static constexpr i64 kMaxOaepOutputBytes = 512;
    static constexpr i64 kMaxJwePlaintextBytes = 32768;
    static constexpr i64 kJweScratchBytes = 32768 + 16;
    static constexpr i64 kDefaultTimeoutMs = 5000;
    static constexpr i64 kMaxTimeoutMs = 60000;

    RsaCryptoWorker() = default;
    ~RsaCryptoWorker() { stop(); }
    RsaCryptoWorker(const RsaCryptoWorker&) = delete;
    [[nodiscard]] RsaCryptoWorker& operator=(const RsaCryptoWorker&) = delete;

    [[nodiscard]] core::Expected<void, Error> start();
    void stop();

    // First call (first_call == true) validates and copies PEM/input into a free
    // bounded slot and returns Pending immediately without blocking the shard.
    // Subsequent calls (first_call == false) only poll the existing slot for
    // (connection_id, generation, op). Terminal results copy output, wipe the
    // slot, and release it.
    [[nodiscard]] RsaCryptoStatus call(bool first_call,
                                       ConnectionId connection_id,
                                       u64 generation,
                                       RsaCryptoOp op,
                                       Str pem,
                                       Str input,
                                       u64 now_ms,
                                       u8* output,
                                       i64 output_cap,
                                       i64* output_len,
                                       i64* retry_ms);
    void cancel(ConnectionId connection_id);
    void cancel(ConnectionId connection_id, u64 generation);

private:
    using AtomicState = u32;  // RUT_32BIT: ABI lock-free compiler atomic storage
    enum State : u8 { Empty, Queued, Running, Done, CancelQueued, CancelRunning };
    struct Slot {
        AtomicState state = Empty;
        ConnectionId connection_id = 0;
        u64 request_generation = 0;
        u64 slot_generation = 0;
        u64 deadline_ms = 0;
        RsaCryptoOp op = RsaCryptoOp::OaepEncrypt;
        u8 succeeded = 0;
        i64 pem_len = 0;
        i64 input_len = 0;
        i64 output_len = 0;
        char pem[kMaxPemBytes]{};
        u8 input[kMaxInputBytes]{};
        u8 output[kMaxOutputBytes]{};
    };

    struct Scratch {
        u8 bytes[kJweScratchBytes]{};
    };

    MmapArena storage;
    Slot* slots = nullptr;
    Scratch* jwe_scratch = nullptr;
    pthread_t thread{};
    AtomicState stopping = 0;
    u64 next_generation = 1;
    bool started = false;

    [[nodiscard]] static void* entry(void* self);
    void run();
    static void wipe(Slot& slot);
    static void cancel_slot(Slot& slot);
    [[nodiscard]] static i64 op_output_limit(RsaCryptoOp op);
    [[nodiscard]] static bool within_deadline(u64 now_ms, u64 deadline_ms);
};

}  // namespace rut
