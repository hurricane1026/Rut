#pragma once

#include "rut/common/checked_index_range.h"
#include "rut/common/shard_limits.h"
#include "rut/runtime/shard.h"

namespace rut {

enum class ConfigBatchStart : u8 { Started, Busy, Invalid, Unavailable };
enum class ConfigBatchOutcome : u8 { Pending, Installed, Cancelled, Rejected, Partial, Stale };

struct ConfigBatchSnapshot {
    u64 ticket = 0;
    i64 count = 0;
    TrackedConfigPhase phase[kMaxShards]{};
    ConfigBatchOutcome outcome = ConfigBatchOutcome::Stale;
};

// One control thread owns this object and all participating shard control APIs.
template <typename Loop, i64 N>
class ConfigReloadBatch {
    static_assert(N > 0 && N <= kMaxShards);
    Shard<Loop> (&shards_)[N];
    checked_index_range<N> indices_{};
    range_int<0, __int128_t{N} + 1> count_{};
    u64 ticket_ = 0;
    bool active_ = false;
    bool valid_count_ = false;

public:
    ConfigReloadBatch(Shard<Loop> (&shards)[N], i64 raw_count) : shards_(shards) {
        valid_count_ = count_.try_set(raw_count) && raw_count > 0 &&
                       checked_index_range<N>::try_make(count_.value(), &indices_);
    }
    ConfigReloadBatch(const ConfigReloadBatch&) = delete;
    [[nodiscard]] ConfigReloadBatch& operator=(const ConfigReloadBatch&) = delete;

    [[nodiscard]] ConfigBatchStart begin(const RouteConfig* cfg, u64 ticket) {
        if (active_) return ConfigBatchStart::Busy;
        if (!valid_count_ || !ShardControlBlock::valid_tracked_ticket(ticket) ||
            !Shard<Loop>::candidate_valid(cfg, count_.value()))
            return ConfigBatchStart::Invalid;
        for (const auto index : indices_) {
            auto& shard = index.at(shards_);
            range_int<0, N> shard_id;
            if (!shard.thread_spawned || !shard.loop || !shard_id.try_set(shard.id) ||
                shard_id.value() != index.value() || !shard.loop->is_running() ||
                shard.loop->is_draining())
                return ConfigBatchStart::Unavailable;
            if (!shard.control.can_queue_tracked(ticket)) return ConfigBatchStart::Busy;
        }
        ticket_ = ticket;
        active_ = true;
        for (const auto index : indices_) {
            auto& shard = index.at(shards_);
            // The single control thread owns both slots. Once preflight succeeds,
            // only the worker can advance a newly queued slot.
            shard.control.publish_tracked_prechecked(cfg, ticket);
        }
        return ConfigBatchStart::Started;
    }

    [[nodiscard]] ConfigBatchSnapshot poll(u64 ticket) const {
        ConfigBatchSnapshot result{};
        result.ticket = ticket;
        if (!active_ || ticket != ticket_) return result;
        result.count = count_.value();
        bool stale = false;
        bool pending = false;
        bool installed = false;
        bool cancelled = false;
        bool rejected = false;
        for (const auto index : indices_) {
            const auto phase = index.at(shards_).control.tracked_phase(ticket);
            index.at(result.phase) = phase;
            if (phase == TrackedConfigPhase::Stale || phase == TrackedConfigPhase::Idle)
                stale = true;
            else if (phase == TrackedConfigPhase::Queued || phase == TrackedConfigPhase::Installing)
                pending = true;
            else if (phase == TrackedConfigPhase::Installed)
                installed = true;
            else if (phase == TrackedConfigPhase::Cancelled)
                cancelled = true;
            else
                rejected = true;
        }
        result.outcome = stale                                  ? ConfigBatchOutcome::Stale
                         : pending                              ? ConfigBatchOutcome::Pending
                         : installed && (cancelled || rejected) ? ConfigBatchOutcome::Partial
                         : installed                            ? ConfigBatchOutcome::Installed
                         : rejected                             ? ConfigBatchOutcome::Rejected
                                                                : ConfigBatchOutcome::Cancelled;
        return result;
    }

    [[nodiscard]] ConfigBatchSnapshot cancel_queued(u64 ticket) {
        if (active_ && ticket == ticket_) {
            for (const auto index : indices_) {
                [[maybe_unused]] const bool cancelled =
                    index.at(shards_).control.cancel_tracked(ticket);
            }
        }
        return poll(ticket);
    }

    [[nodiscard]] bool consume(u64 ticket) {
        const auto snapshot = poll(ticket);
        if (snapshot.outcome == ConfigBatchOutcome::Pending ||
            snapshot.outcome == ConfigBatchOutcome::Stale)
            return false;
        for (const auto index : indices_) {
            if (!index.at(shards_).control.consume_tracked(ticket)) return false;
        }
        active_ = false;
        return true;
    }
};

}  // namespace rut
