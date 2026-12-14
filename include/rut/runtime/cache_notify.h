#pragma once

#include "rut/common/range_int.h"
#include "rut/common/shard_limits.h"
#include "rut/runtime/cross_shard.h"
#include "rut/runtime/mapped_array.h"

namespace rut {

// Cache declaration identity and incarnation, with owned scalar arguments.
struct CacheNotifyMessage {
    u64 identity;
    i64 value;
    u32 birth_generation;
    u32 key;
};

enum class CacheNotifyApplyResult : u8 { Applied, Discard, Retry };

class CacheNotifyDispatch {
public:
    using Apply = CacheNotifyApplyResult (*)(const CacheNotifyMessage&);

private:
    static constexpr i32 kRingCapacity = 32;
    using Ring = ShardSpscRing<CacheNotifyMessage, kRingCapacity>;

    struct Endpoint {
        ShardWakeChannel* wake = nullptr;
        std::atomic<bool> closed{false};
        range_int<0, 65> next_source;
    };

    MappedArray<Ring> rings_;
    Endpoint endpoints_[kMaxShards];
    u32 shard_count_ = 0;
    Apply apply_ = nullptr;

    Ring* ring(u32 source, u32 destination) {
        if (source >= shard_count_ || destination >= shard_count_) return nullptr;
        range_int<0, 65> bounded_source;
        range_int<0, 65> bounded_destination;
        range_int<0, 65> bounded_count;
        if (!bounded_source.try_set(source) || !bounded_destination.try_set(destination) ||
            !bounded_count.try_set(shard_count_))
            return nullptr;
        const auto flattened = bounded_destination * bounded_count + bounded_source;
        range_int<0, 4096> bounded_index;
        if (!bounded_index.try_set(flattened.value())) return nullptr;
        return &rings_[bounded_index.to<u32>()];
    }

public:
    bool init(u32 shard_count, Apply apply_operation) {
        range_int<0, 65> bounded_count;
        if (!apply_operation || !bounded_count.try_set(shard_count) || bounded_count == 0)
            return false;
        const auto ring_count = bounded_count * bounded_count;
        if (!rings_.init(ring_count.to<u32>())) return false;
        shard_count_ = bounded_count.to<u32>();
        apply_ = apply_operation;
        return true;
    }

    u32 shard_count() const { return shard_count_; }

    void attach(u32 destination, ShardWakeChannel& wake) {
        if (destination < shard_count_) endpoints_[destination].wake = &wake;
    }

    void close(u32 destination) {
        if (destination < shard_count_)
            endpoints_[destination].closed.store(true, std::memory_order_release);
    }

    bool send(u32 source, i64 target_shard, const CacheNotifyMessage& message) {
        if (source >= shard_count_) return false;
        range_int<0, 65> destination;
        if (!destination.try_set(target_shard) || destination.value() >= shard_count_) return false;
        const u32 destination_index = destination.to<u32>();
        if (destination_index == source) return apply_(message) == CacheNotifyApplyResult::Applied;
        auto& endpoint = endpoints_[destination_index];
        auto* queue = ring(source, destination_index);
        if (!queue || !endpoint.wake) return false;
        if (endpoint.closed.load(std::memory_order_acquire) || !queue->stage(message)) return false;
        queue->publish();
        endpoint.wake->notify_published();
        return true;
    }

    bool has_incoming(u32 destination) {
        if (destination >= shard_count_) return false;
        range_int<0, 65> source;
        while (source.value() < shard_count_) {
            if (source.value() != destination) {
                auto* queue = ring(source.to<u32>(), destination);
                if (!queue) return false;
                if (queue->has_incoming()) return true;
            }
            if (!source.try_set((source + range_constant<1>()).value())) return false;
        }
        return false;
    }

    void drain(u32 destination) {
        constexpr i32 kPerTurn = 16;
        constexpr i32 kPerSource = 4;
        if (destination >= shard_count_) return;
        auto& next = endpoints_[destination].next_source;
        range_int<0, 17> remaining = range_constant<kPerTurn>();
        range_int<0, 65> visited;
        while (visited.value() < shard_count_ && remaining.value() > 0) {
            if (next.value() >= shard_count_) return;
            const u32 source = next.to<u32>();
            const auto advanced = next + range_constant<1>();
            if (advanced == shard_count_ || !next.try_set(advanced.value()))
                next = range_constant<0>();
            if (source == destination) {
                if (!visited.try_set((visited + range_constant<1>()).value())) return;
                continue;
            }
            auto* queue = ring(source, destination);
            if (!queue) return;
            range_int<0, 5> count;
            while (count.value() < kPerSource && count.value() < remaining.value()) {
                CacheNotifyMessage message{};
                if (!queue->peek(message)) break;
                const CacheNotifyApplyResult result = apply_(message);
                if (result == CacheNotifyApplyResult::Retry) break;
                queue->consume_one();
                if (!count.try_set((count + range_constant<1>()).value())) return;
            }
            if (!remaining.try_set((remaining - count).value())) return;
            if (!visited.try_set((visited + range_constant<1>()).value())) return;
        }
    }
};

// Native handlers and the owning event loop run on the same shard thread.
struct CacheNotifyBinding {
    CacheNotifyDispatch* dispatch = nullptr;
    u32 shard = 0;
};

inline thread_local CacheNotifyBinding active_cache_notify;

class ScopedCacheNotify {
    CacheNotifyBinding previous_;

public:
    ScopedCacheNotify(CacheNotifyDispatch* dispatch, u32 shard) : previous_(active_cache_notify) {
        active_cache_notify = {dispatch, shard};
    }

    ScopedCacheNotify(const ScopedCacheNotify&) = delete;
    ScopedCacheNotify& operator=(const ScopedCacheNotify&) = delete;

    ~ScopedCacheNotify() {
        if (active_cache_notify.dispatch)
            active_cache_notify.dispatch->close(active_cache_notify.shard);
        active_cache_notify = previous_;
    }
};

}  // namespace rut
