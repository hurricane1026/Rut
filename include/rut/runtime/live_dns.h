#pragma once

#include "rut/runtime/cross_shard.h"
#include "rut/runtime/dns.h"
#include "rut/runtime/route_table.h"
#include <atomic>

namespace rut {
// Immutable value copied from the control thread to each shard.
struct LiveDnsSnapshot {
    u32 addresses[UpstreamTarget::kMaxBackends]{};
    u32 count = 0;
    u64 stale_until = 0;

    bool set(const u32* ips, u32 size, u64 deadline) {
        if (!ips || size == 0 || size > UpstreamTarget::kMaxBackends) return false;
        LiveDnsSnapshot next{};
        next.count = size;
        next.stale_until = deadline;
        for (i32 i = 0; i < static_cast<i32>(size); ++i) {
            if (!ips[i]) return false;
            i32 j = i;
            while (j && ntohl(next.addresses[j - 1]) > ntohl(ips[i])) {
                next.addresses[j] = next.addresses[j - 1];
                --j;
            }
            next.addresses[j] = ips[i];
        }
        for (i32 i = 1; i < static_cast<i32>(size); ++i)
            if (next.addresses[i - 1] == next.addresses[i]) return false;
        *this = next;
        return true;
    }
};
struct LiveDnsSlot {
    LiveDnsSnapshot snapshot{};
    bool enabled = false;
};
struct LiveDnsControl {
    LiveDnsSlot slots[RouteConfig::kMaxUpstreams];
};
struct LiveDnsShardSlot {
    LiveDnsSnapshot snapshot{};
    bool enabled = false;
};
struct LiveDnsConfigToken {
    uintptr_t value = 0;

    [[nodiscard]] static LiveDnsConfigToken from_config(const RouteConfig* cfg) {
        return LiveDnsConfigToken{reinterpret_cast<uintptr_t>(cfg)};
    }
    [[nodiscard]] constexpr bool valid() const { return value != 0; }
    [[nodiscard]] friend constexpr bool operator==(LiveDnsConfigToken a, LiveDnsConfigToken b) {
        return a.value == b.value;
    }
    [[nodiscard]] friend constexpr bool operator!=(LiveDnsConfigToken a, LiveDnsConfigToken b) {
        return a.value != b.value;
    }
};
struct LiveDnsMessage {
    LiveDnsConfigToken config{};
    u32 upstream = 0;
    LiveDnsSnapshot snapshot{};
    u64 next_refresh = 0;
};

// The control thread is the sole producer. Each shard consumes its own ring
// and copies the update into shard-local state before using it for connects.
class LiveDnsDispatch {
    static constexpr i32 kCapacity = RouteConfig::kMaxUpstreams;
    struct Target {
        ShardWakeChannel* wake = nullptr;
        ShardSpscRing<LiveDnsMessage, kCapacity> ring;
    };
    Target targets_[kMaxShards];
    u32 shard_count_ = 0;

public:
    bool init(u32 shard_count) {
        if (shard_count == 0 || shard_count > kMaxShards) return false;
        shard_count_ = shard_count;
        return true;
    }

    u32 shard_count() const { return shard_count_; }
    void attach(u32 shard, ShardWakeChannel& wake) { targets_[shard].wake = &wake; }

    bool publish(const LiveDnsMessage& message) {
        for (u32 shard = 0; shard < shard_count_; ++shard)
            if (!targets_[shard].ring.has_stage_capacity()) return false;
        for (u32 shard = 0; shard < shard_count_; ++shard) {
            auto& target = targets_[shard];
            (void)target.ring.stage(message);
            target.ring.publish();
            target.wake->notify_published();
        }
        return true;
    }

    bool has_incoming(u32 shard) const { return targets_[shard].ring.has_incoming(); }

    bool consume(u32 shard, LiveDnsMessage& message) {
        auto& ring = targets_[shard].ring;
        if (!ring.peek(message)) return false;
        ring.consume_one();
        return true;
    }
};
}  // namespace rut
