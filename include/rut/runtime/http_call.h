#pragma once

#include "core/expected.h"
#include "rut/common/range_int.h"
#include "rut/runtime/arena.h"
#include "rut/runtime/connection_capacity.h"
#include "rut/runtime/error.h"
#include "rut/runtime/https_fetch.h"

#include <pthread.h>

namespace rut {
// Destination is configuration-owned; request data cannot select an address,
// trust store, TLS identity or redirect. Ordinary Rut code builds the message.
bool http_call_policy(Str configuration, HttpsEndpoint& endpoint);
bool http_call_request(
    const HttpsEndpoint& endpoint, Str document, char* out, u32 cap, u32& length);
struct HttpCallReply {
    i32 status = -1;  // 0 complete, -1 transport, -2 timeout, -3 capacity, -4 invalid request
    u32 retry_ms = 0;
    char document[8192]{};
    u32 length = 0;
};
class HttpCallWorker {
public:
    // Batch APIs are shard-thread owned; stop() runs after consumers retire all
    // batch slots. Worker and shard coordinate slot/reply lifetime through
    // acquire/release state transitions.
    static constexpr u32 kCapacity = 8;
    static constexpr u8 kMaxBatchArms = 4;
    static constexpr i64 kMaxTimeoutMs = 60000;
    using ConnectionId = range_int<0, kMaxConnectionCapacity>;
    using TimeoutMs = range_int<1, kMaxTimeoutMs + 1>;
    struct BatchReservation {
        HttpCallWorker* owner = nullptr;
        ConnectionId connection_id;
        u64 generation = 0;
        u64 race_epoch = 0;
        u8 count = 0;
        u8 slots[kMaxBatchArms]{};
        [[nodiscard]] bool valid() const {
            return owner != nullptr && generation != 0 && race_epoch != 0 && count >= 1 &&
                   count <= kMaxBatchArms;
        }
    };
    enum class BatchPoll : u8 { Invalid, Pending, Ready, Cancelled, TimedOut };
    HttpCallWorker() = default;
    HttpCallWorker(const HttpCallWorker&) = delete;
    HttpCallWorker& operator=(const HttpCallWorker&) = delete;
    ~HttpCallWorker() { stop(); }
    core::Expected<void, Error> start();
    void stop();
    [[nodiscard]] HttpCallReply call(ConnectionId connection_id,
                                     u64 generation,
                                     const HttpsEndpoint& endpoint,
                                     Str request,
                                     u64 now_ms,
                                     TimeoutMs timeout_ms);
    void cancel(ConnectionId connection_id, u64 generation = 0);
    [[nodiscard]] BatchReservation reserve_batch(ConnectionId connection_id,
                                                 u64 generation,
                                                 u64 race_epoch,
                                                 u8 count = 2);
    [[nodiscard]] bool release_batch(BatchReservation reservation);
    [[nodiscard]] bool publish_batch(BatchReservation reservation,
                                     const HttpsEndpoint* endpoints,
                                     const Str* requests,
                                     u64 now_ms,
                                     TimeoutMs timeout_ms);
    [[nodiscard]] bool publish_batch(BatchReservation reservation,
                                     const HttpsEndpoint* endpoints,
                                     const Str* requests,
                                     u64 now_ms,
                                     const TimeoutMs* timeout_ms);
    [[nodiscard]] BatchPoll inspect_batch_arm(BatchReservation reservation,
                                              u8 arm,
                                              HttpCallReply& reply,
                                              u64 now_ms = 0);
    [[nodiscard]] BatchPoll poll_race(BatchReservation reservation,
                                      u64 now_ms,
                                      u8* winner,
                                      HttpCallReply& reply);
    [[nodiscard]] BatchPoll poll_all(BatchReservation reservation,
                                     u64 now_ms,
                                     u8* timed_out_mask,
                                     HttpCallReply* replies,
                                     i64* retry_ms);
    [[nodiscard]] bool cancel_batch_arm(BatchReservation reservation, u8 arm);
    [[nodiscard]] bool cancel_batch(BatchReservation reservation);
    [[nodiscard]] bool retire_batch(BatchReservation reservation);

private:
    static constexpr i64 kEmpty = 0;
    static constexpr i64 kReserved = 1;
    static constexpr i64 kQueued = 2;
    static constexpr i64 kRunning = 3;
    static constexpr i64 kDone = 4;
    static constexpr i64 kCancelled = 5;
    static constexpr i64 kConsuming = 6;
    struct Slot {
        i64 state = kEmpty;
        ConnectionId connection_id;
        u64 generation = 0;
        u64 race_epoch = 0;
        u8 arm = 0;
        u8 batch_count = 0;
        u8 batch_slots[kMaxBatchArms]{};
        u64 started = 0;
        TimeoutMs timeout_ms;
        HttpsEndpoint endpoint{};
        char request[6144]{};
        u32 length = 0;
        HttpCallReply reply{};
    };
    // Cold, fixed-capacity storage: do not inflate every Shard's inline size.
    MmapArena storage;
    Slot* slots = nullptr;
    pthread_t thread{};
    u32 stopping = 0;
    bool started = false;
    static void* entry(void* self);
    void run();
};
// Header shared with generated LLVM frame: immutable request snapshot follows
// the frame in the request arena. Slot zero of HandlerCtx owns the frame pointer.
struct HttpCallFrameHeader {
    u32 state;
    const char* request_snapshot;
    u32 length;
    i64 http_calls_started = 0;
    i64 http_call_active = 0;
    u64 race_epoch = 0;
    u64 race_started_ms = 0;
    u64 race_meta =
        0;  // bit 0: active, bits 4..7: count, bits 8..39: slot0..3, bits 40..43: timed_out_mask

    [[nodiscard]] const u8* request_ptr() const {
        return reinterpret_cast<const u8*>(request_snapshot);
    }
    void set_request(const u8* ptr) { request_snapshot = reinterpret_cast<const char*>(ptr); }

    [[nodiscard]] bool race_active() const { return (race_meta & 1u) != 0; }
    [[nodiscard]] u8 race_count() const {
        const auto c = bounded_remainder<16>(race_meta >> 4u).to<u8>();
        return c == 0 ? u8{2} : c;
    }
    [[nodiscard]] u8 race_slot0() const { return bounded_remainder<256>(race_meta >> 8u).to<u8>(); }
    [[nodiscard]] u8 race_slot1() const {
        return bounded_remainder<256>(race_meta >> 16u).to<u8>();
    }
    [[nodiscard]] u8 race_slot(u8 arm) const {
        if (arm == 0) return bounded_remainder<256>(race_meta >> 8u).to<u8>();
        if (arm == 1) return bounded_remainder<256>(race_meta >> 16u).to<u8>();
        if (arm == 2) return bounded_remainder<256>(race_meta >> 24u).to<u8>();
        if (arm == 3) return bounded_remainder<256>(race_meta >> 32u).to<u8>();
        return 0xff;
    }
    [[nodiscard]] u8 race_timed_out_mask() const {
        return bounded_remainder<16>(race_meta >> 40u).to<u8>();
    }
    void set_race_timed_out_mask(u8 mask) {
        const u64 cleared = race_meta & ~(u64{0xf} << 40u);
        race_meta = cleared | bounded_remainder<16>(mask).scaled_by<(u64{1} << 40u)>().to_u64();
    }
    void set_race_active(u8 slot0, u8 slot1) {
        const u8 s[2] = {slot0, slot1};
        set_batch_active(2, s);
    }
    void set_batch_active(u8 count, const u8* slots) {
        u64 meta = 1u | bounded_remainder<16>(count).scaled_by<(u64{1} << 4u)>().to_u64();
        if (count >= 1) meta |= range_int{slots[0]}.scaled_by<(u64{1} << 8u)>().to_u64();
        if (count >= 2) meta |= range_int{slots[1]}.scaled_by<(u64{1} << 16u)>().to_u64();
        if (count >= 3) meta |= range_int{slots[2]}.scaled_by<(u64{1} << 24u)>().to_u64();
        if (count >= 4) meta |= range_int{slots[3]}.scaled_by<(u64{1} << 32u)>().to_u64();
        race_meta = meta;
    }
    void clear_race() {
        race_epoch = 0;
        race_started_ms = 0;
        race_meta = 0;
    }
};
static_assert(sizeof(HttpCallFrameHeader) == 64,
              "HttpCallFrameHeader must stay aligned with LLVM call_frame_type");
static_assert(__builtin_offsetof(HttpCallFrameHeader, request_snapshot) == 8,
              "HttpCallFrameHeader::request_snapshot must stay at LLVM field 1 offset");
static_assert(__builtin_offsetof(HttpCallFrameHeader, length) == 16,
              "HttpCallFrameHeader::length must stay at LLVM field 2 offset");

struct HttpRaceReply {
    i64 outcome = 0;  // 0: ready, 1: timed_out, 2: cancelled/error
    i64 winner = 0;
    i64 retry_ms = 0;
    bool pending = false;
    bool timer_won = false;
    HttpCallReply reply{};
};

struct HttpFanoutReply {
    bool pending = false;
    i64 retry_ms = 0;
    u8 count = 0;
    HttpCallReply replies[HttpCallWorker::kMaxBatchArms]{};
};

// Independent non-blocking sidecar worker for fire-and-forget HTTP callouts
// (e.g. traffic mirroring, async HTTP logging). Isolated from HttpCallWorker's
// request-blocking slots; drops immediately with atomic accounting when full.
class HttpFireWorker {
public:
    static constexpr i64 kCapacity = 32;
    static constexpr i64 kMaxTimeoutMs = 60000;
    using TimeoutMs = range_int<1, kMaxTimeoutMs + 1>;
    struct Stats {
        u64 accepted = 0;
        u64 dropped = 0;
        u64 completed = 0;
        u64 failed = 0;
        u64 timed_out = 0;
    };
    HttpFireWorker() = default;
    HttpFireWorker(const HttpFireWorker&) = delete;
    [[nodiscard]] HttpFireWorker& operator=(const HttpFireWorker&) = delete;
    ~HttpFireWorker() { stop(); }
    [[nodiscard]] core::Expected<void, Error> start();
    void stop();
    [[nodiscard]] bool enqueue(const HttpsEndpoint& endpoint,
                               Str request,
                               u64 now_ms,
                               TimeoutMs timeout_ms);
    [[nodiscard]] Stats stats() const {
        return {__atomic_load_n(&accepted_count, __ATOMIC_ACQUIRE),
                __atomic_load_n(&dropped_count, __ATOMIC_ACQUIRE),
                __atomic_load_n(&completed_count, __ATOMIC_ACQUIRE),
                __atomic_load_n(&failed_count, __ATOMIC_ACQUIRE),
                __atomic_load_n(&timed_out_count, __ATOMIC_ACQUIRE)};
    }

private:
    static constexpr i64 kEmpty = 0;
    static constexpr i64 kClaimed = 1;
    static constexpr i64 kQueued = 2;
    static constexpr i64 kRunning = 3;
    struct Slot {
        i64 state = kEmpty;
        u64 started = 0;
        TimeoutMs timeout_ms;
        HttpsEndpoint endpoint{};
        char request[6144]{};
        i64 length = 0;
    };
    MmapArena storage;
    Slot* slots = nullptr;
    HttpsFetch* fetches = nullptr;
    pthread_t thread{};
    i64 stopping = 0;
    bool started = false;
    u64 accepted_count = 0;
    u64 dropped_count = 0;
    u64 completed_count = 0;
    u64 failed_count = 0;
    u64 timed_out_count = 0;
    [[nodiscard]] static void* entry(void* self);
    void run();
};
}  // namespace rut
