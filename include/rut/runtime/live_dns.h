#pragma once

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
}  // namespace rut
