#pragma once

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

class CacheNotifyDispatch {
public:
    using Apply = bool (*)(const CacheNotifyMessage&);

private:
    static constexpr i32 kRingCapacity = 32;
    using Ring = ShardSpscRing<CacheNotifyMessage, kRingCapacity>;

    struct Endpoint {
        ShardWakeChannel* wake = nullptr;
        std::atomic<bool> closed{false};
        u32 next_source = 0;
    };

    MappedArray<Ring> rings_;
    Endpoint endpoints_[kMaxShards];
    u32 shard_count_ = 0;
    Apply apply_ = nullptr;

    Ring& ring(u32 source, u32 destination) { return rings_[destination * shard_count_ + source]; }

public:
    bool init(u32 shard_count, Apply apply_operation) {
        if (!apply_operation || shard_count == 0 || shard_count > kMaxShards ||
            !rings_.init(shard_count * shard_count))
            return false;
        shard_count_ = shard_count;
        apply_ = apply_operation;
        return true;
    }

    u32 shard_count() const { return shard_count_; }

    void attach(u32 destination, ShardWakeChannel& wake) { endpoints_[destination].wake = &wake; }

    void close(u32 destination) {
        endpoints_[destination].closed.store(true, std::memory_order_release);
    }

    bool send(u32 source, u32 destination, const CacheNotifyMessage& message) {
        if (destination == source) return apply_(message);
        auto& endpoint = endpoints_[destination];
        auto& queue = ring(source, destination);
        if (endpoint.closed.load(std::memory_order_acquire) || !queue.stage(message)) return false;
        queue.publish();
        endpoint.wake->notify_published();
        return true;
    }

    bool broadcast(u32 source, const CacheNotifyMessage& message) {
        // The sender is the only producer of these rings. Once all have room,
        // consumers can only make more room before this sender stages the batch.
        for (u32 target = 0; target < shard_count_; ++target) {
            if (target == source) continue;
            if (endpoints_[target].closed.load(std::memory_order_acquire) ||
                !ring(source, target).can_stage())
                return false;
        }
        for (u32 target = 0; target < shard_count_; ++target) {
            if (target == source) continue;
            (void)ring(source, target).stage(message);
            ring(source, target).publish();
            endpoints_[target].wake->notify_published();
        }
        return true;
    }

    bool has_incoming(u32 destination) {
        for (u32 source = 0; source < shard_count_; ++source) {
            if (source != destination && ring(source, destination).has_incoming()) return true;
        }
        return false;
    }

    void drain(u32 destination) {
        constexpr i32 kPerTurn = 16;
        constexpr i32 kPerSource = 4;
        auto& next = endpoints_[destination].next_source;
        i32 remaining = kPerTurn;
        for (u32 visited = 0; visited < shard_count_ && remaining > 0; ++visited) {
            const u32 source = next;
            next = next + 1 == shard_count_ ? 0 : next + 1;
            if (source == destination) continue;
            CacheNotifyMessage messages[kPerSource];
            const i32 count = ring(source, destination)
                                  .drain(messages, remaining < kPerSource ? remaining : kPerSource);
            for (i32 i = 0; i < count; ++i) (void)apply_(messages[i]);
            remaining -= count;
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
