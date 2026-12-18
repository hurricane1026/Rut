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
    using ShardCount = range_int<0, __int128_t{kMaxShards} + 1>;
    using ShardSlot = range_int<0, kMaxShards>;

    struct Endpoint {
        ShardWakeChannel* wake = nullptr;
        std::atomic<bool> closed{false};
        ShardSlot next_source;
    };

    MappedArray<Ring> rings_;
    Endpoint endpoints_[kMaxShards];
    ShardCount shard_count_;
    Apply apply_ = nullptr;

    [[nodiscard]] Ring* row(ShardSlot destination) {
        return rings_.data() + (destination * shard_count_).index();
    }

    [[nodiscard]] Ring& ring(ShardSlot source, ShardSlot destination) {
        return row(destination)[source.index()];
    }

public:
    bool init(u32 shard_count, Apply apply_operation) {
        ShardCount bounded_count;
        if (!apply_operation || !bounded_count.try_set(shard_count) || bounded_count == 0)
            return false;
        const auto ring_count = bounded_count * bounded_count;
        if (!rings_.init(ring_count.to<decltype(rings_.size())>())) return false;
        shard_count_ = bounded_count;
        apply_ = apply_operation;
        return true;
    }

    [[nodiscard]] decltype(rings_.size()) shard_count() const {
        return shard_count_.to<decltype(rings_.size())>();
    }

    void attach(i64 destination, ShardWakeChannel& wake) {
        ShardSlot slot;
        if (slot.try_set(destination) && slot < shard_count_.value())
            slot.at(endpoints_).wake = &wake;
    }

    void close(u32 destination) {
        ShardSlot slot;
        if (slot.try_set(destination) && slot < shard_count_.value())
            slot.at(endpoints_).closed.store(true, std::memory_order_release);
    }

    bool send(u32 source, i64 target_shard, const CacheNotifyMessage& message) {
        ShardSlot source_slot, destination;
        if (!source_slot.try_set(source) || source_slot >= shard_count_.value() ||
            !destination.try_set(target_shard) || destination >= shard_count_.value())
            return false;
        if (destination == source_slot.value())
            return apply_(message) == CacheNotifyApplyResult::Applied;
        auto& endpoint = destination.at(endpoints_);
        if (!endpoint.wake) return false;
        auto& queue = ring(source_slot, destination);
        if (endpoint.closed.load(std::memory_order_acquire) || !queue.stage(message)) return false;
        queue.publish();
        endpoint.wake->notify_published();
        return true;
    }

    bool has_incoming(u32 destination) {
        ShardSlot target;
        if (!target.try_set(destination) || target >= shard_count_.value()) return false;
        const auto* queues = row(target);
        for (ShardSlot source;;) {
            if (source != target.value() && queues[source.index()].has_incoming()) return true;
            const auto next = source + range_constant<1>();
            if (next == shard_count_.value()) return false;
            if (!source.try_set(next.value())) return false;
        }
    }

    void drain(u32 destination) {
        constexpr i32 kPerTurn = 16;
        constexpr i32 kPerSource = 4;
        ShardSlot target;
        if (!target.try_set(destination) || target >= shard_count_.value()) return;
        auto* queues = row(target);
        auto& next = target.at(endpoints_).next_source;
        range_int<0, 17> remaining = range_constant<kPerTurn>();
        ShardCount visited;
        while (visited < shard_count_.value() && remaining != 0) {
            if (next >= shard_count_.value()) return;
            const auto source = next;
            const auto advanced = source + range_constant<1>();
            if (advanced == shard_count_.value() || !next.try_set(advanced.value()))
                next = range_constant<0>();
            if (source == target.value()) {
                if (!visited.try_set((visited + range_constant<1>()).value())) return;
                continue;
            }
            auto& queue = queues[source.index()];
            range_int<0, 5> count;
            while (count.value() < kPerSource && count.value() < remaining.value()) {
                CacheNotifyMessage message{};
                if (!queue.peek(message)) break;
                const CacheNotifyApplyResult result = apply_(message);
                if (result == CacheNotifyApplyResult::Retry) break;
                queue.consume_one();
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
