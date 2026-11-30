#pragma once

#include "rut/runtime/cross_shard.h"
#include "rut/runtime/dns.h"
#include "rut/runtime/route_table.h"
#include <atomic>

namespace rut {
// One writer (the control thread); each field is atomic so readers can retry
// without racing the writer. An even generation denotes a complete publication.
struct LiveDnsSlot {
    std::atomic<u64> generation{0};
    std::atomic<u32> address{0};
    std::atomic<u64> stale_until{0};
    bool enabled = false;  // fixed before shard threads start

    void publish(u32 ip, u64 deadline) {
        generation.fetch_add(1, std::memory_order_seq_cst);
        address.store(ip, std::memory_order_seq_cst);
        stale_until.store(deadline, std::memory_order_seq_cst);
        generation.fetch_add(1, std::memory_order_seq_cst);
    }
    bool snapshot(u64 now, sockaddr_in& out, u16 port) const {
        for (u32 attempt = 0; attempt < 3; ++attempt) {
            const u64 before = generation.load(std::memory_order_seq_cst);
            if (before & 1) continue;
            const u32 ip = address.load(std::memory_order_seq_cst);
            const u64 deadline = stale_until.load(std::memory_order_seq_cst);
            if (before != generation.load(std::memory_order_seq_cst)) continue;
            if (!ip || now >= deadline) return false;
            out = {};
            out.sin_family = AF_INET;
            out.sin_port = port;
            out.sin_addr.s_addr = ip;
            return true;
        }
        return false;
    }
};
struct LiveDnsControl {
    LiveDnsSlot slots[RouteConfig::kMaxUpstreams];
};

struct LiveDnsShardSlot {
    u32 address = 0;
    u64 stale_until = 0;
    bool enabled = false;

    bool snapshot(u64 now, sockaddr_in& out, u16 port) const {
        if (!address || now >= stale_until) return false;
        out = {};
        out.sin_family = AF_INET;
        out.sin_port = port;
        out.sin_addr.s_addr = address;
        return true;
    }
};

struct LiveDnsMessage {
    const RouteConfig* config = nullptr;
    u32 upstream = 0;
    u32 address = 0;
    u64 stale_until = 0;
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
