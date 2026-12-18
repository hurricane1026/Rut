#pragma once

#include "rut/common/shard_limits.h"
#include "rut/runtime/cross_shard.h"
#include "rut/runtime/route_table.h"

namespace rut {

struct BackgroundTimerMessage {
    ShardWorkSchedule schedule;  // Hard start deadline.
    u64 due_at_ns = 0;
    i64 generation = 0;
    i64 sequence = 0;
    u32 timer = 0;
};

struct BackgroundTimerDispatch {
    static constexpr i32 kCapacity = RouteConfig::kMaxTimers;

    enum class Admission : u8 { Queued, Coalesced, Full, SequenceExhausted };

    struct Target {
        ShardWakeChannel wake;
        ShardSpscRing<BackgroundTimerMessage, kCapacity> ring;

        // Shard 0 writes sent. The destination alone writes acknowledged.
        alignas(64) i64 sent[kCapacity]{};
        alignas(64) std::atomic<i64> acknowledged[kCapacity]{};

        Admission stage(BackgroundTimerMessage message) {
            auto& sequence = sent[message.timer];
            if (sequence != acknowledged[message.timer].load(std::memory_order_acquire))
                return Admission::Coalesced;
            range_int<INT64_MIN, INT64_MAX> previous;
            if (!previous.try_set(sequence)) return Admission::SequenceExhausted;
            message.sequence = (previous + range_constant<1>()).value();
            if (!ring.stage(message)) return Admission::Full;
            sequence = message.sequence;
            return Admission::Queued;
        }

        void flush() {
            if (ring.publish()) wake.notify_published();
        }

        void acknowledge(const BackgroundTimerMessage& message) {
            acknowledged[message.timer].store(message.sequence, std::memory_order_release);
        }
    };

    Target targets[kMaxShards];
    u32 shard_count = 0;
};

}  // namespace rut
