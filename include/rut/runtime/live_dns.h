#pragma once

#include "rut/common/range_int.h"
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
        range_int<0, UpstreamTarget::kMaxBackends> i;
        while (i < size) {
            const auto index = i.index();
            if (!ips[index]) return false;
            range_int<0, UpstreamTarget::kMaxBackends> j = i;
            while (j.value() != 0) {
                auto previous = j;
                if (!previous.try_decrement()) return false;
                if (ntohl(next.addresses[previous.index()]) <= ntohl(ips[index])) break;
                next.addresses[j.index()] = next.addresses[previous.index()];
                j = previous;
            }
            next.addresses[j.index()] = ips[index];
            if (!i.try_set((i + range_constant<1>()).value())) break;
        }
        range_int<0, UpstreamTarget::kMaxBackends> duplicate_index;
        if (size > 1) {
            if (!duplicate_index.try_set(1)) return false;
            while (duplicate_index < size) {
                auto previous = duplicate_index;
                if (!previous.try_decrement()) return false;
                if (next.addresses[previous.index()] == next.addresses[duplicate_index.index()])
                    return false;
                if (!duplicate_index.try_set((duplicate_index + range_constant<1>()).value()))
                    break;
            }
        }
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
    void attach(u32 shard, ShardWakeChannel& wake) {
        if (shard >= kMaxShards) return;
        targets_[shard].wake = &wake;
    }

    bool publish(const LiveDnsMessage& message) {
        range_int<0, kMaxShards + 1> shard;
        while (shard < shard_count_) {
            auto& target = targets_[shard.index()];
            if (!target.wake || !target.ring.has_stage_capacity()) return false;
            if (!shard.try_set((shard + range_constant<1>()).value())) break;
        }
        shard = {};
        while (shard < shard_count_) {
            if (!targets_[shard.index()].ring.stage(message)) return false;
            if (!shard.try_set((shard + range_constant<1>()).value())) break;
        }
        shard = {};
        while (shard < shard_count_) {
            auto& target = targets_[shard.index()];
            if (!target.ring.publish()) return false;
            target.wake->notify_published();
            if (!shard.try_set((shard + range_constant<1>()).value())) break;
        }
        return true;
    }

    bool has_incoming(u32 shard) const {
        if (shard >= kMaxShards || shard >= shard_count_) return false;
        return targets_[shard].ring.has_incoming();
    }

    bool consume(u32 shard, LiveDnsMessage& message) {
        if (shard >= kMaxShards || shard >= shard_count_) return false;
        auto& ring = targets_[shard].ring;
        if (!ring.peek(message)) return false;
        ring.consume_one();
        return true;
    }
};
}  // namespace rut
