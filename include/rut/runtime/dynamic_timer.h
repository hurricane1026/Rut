#pragma once

#include "rut/common/types.h"

namespace rut {

struct DynamicTimerHandle {
    i64 sequence = 0;
    i32 slot = -1;
    u32 shard = 0;

    friend constexpr bool operator==(DynamicTimerHandle, DynamicTimerHandle) = default;
};

// Owned by one shard. Each slot refers to a callback in the active timer table.
// A new sequence is assigned on every allocation, including after reload.
class DynamicTimers {
public:
    static constexpr i32 kCapacity = 64;
    struct Due {
        DynamicTimerHandle handle;
        i64 config_generation;
        u32 timer;
        u64 deadline_ns;
    };

private:
    struct Entry {
        i64 sequence = 0;
        i64 config_generation = 0;
        u64 deadline_ns = 0;
        u32 timer = 0;
    };
    Entry entries_[kCapacity]{};
    i64 last_sequence_ = 0;

    Entry* find(DynamicTimerHandle handle, u32 shard) {
        if (handle.shard != shard || handle.slot < 0 || handle.slot >= kCapacity ||
            handle.sequence == 0)
            return nullptr;
        auto& entry = entries_[handle.slot];
        return entry.sequence == handle.sequence ? &entry : nullptr;
    }

public:
    DynamicTimerHandle schedule(u32 shard, u32 timer, i64 generation, u64 deadline_ns) {
        if (generation <= 0 || deadline_ns == 0 || last_sequence_ >= (INT64_MAX / 64) - 1)
            return {};
        for (i32 slot = 0; slot < kCapacity; ++slot) {
            if (entries_[slot].sequence != 0) continue;
            const i64 sequence = ++last_sequence_;
            entries_[slot] = {sequence, generation, deadline_ns, timer};
            return {sequence, slot, shard};
        }
        return {};
    }

    bool sequence_exhausted() const { return last_sequence_ >= (INT64_MAX / 64) - 1; }

    DynamicTimerHandle from_token(i64 token, u32 shard) const {
        if (token <= 0 || token % 64 != range_int{shard}.to<i64>()) return {};
        const i64 sequence = token / 64;
        for (i32 slot = 0; slot < kCapacity; ++slot)
            if (entries_[slot].sequence == sequence) return {sequence, slot, shard};
        return {};
    }

    bool cancel(DynamicTimerHandle handle, u32 shard) {
        auto* entry = find(handle, shard);
        if (!entry) return false;
        *entry = {};
        return true;
    }

    bool reschedule(DynamicTimerHandle handle, u32 shard, u64 deadline_ns) {
        auto* entry = find(handle, shard);
        if (!entry || deadline_ns == 0) return false;
        entry->deadline_ns = deadline_ns;
        return true;
    }

    void cancel_callback(u32 timer) {
        for (auto& entry : entries_)
            if (entry.sequence != 0 && entry.timer == timer) entry = {};
    }

    void clear() {
        for (auto& entry : entries_) entry = {};
    }

    u64 next_deadline() const {
        u64 deadline = 0;
        for (const auto& entry : entries_) {
            if (entry.sequence != 0 && (deadline == 0 || entry.deadline_ns < deadline))
                deadline = entry.deadline_ns;
        }
        return deadline;
    }

    // Detach only the selected firing. Other due entries remain cancellable
    // while its callback runs.
    bool pop_due(u32 shard, u64 now, Due& due) {
        i32 selected = -1;
        for (i32 slot = 0; slot < kCapacity; ++slot) {
            const auto& entry = entries_[slot];
            if (entry.sequence == 0 || entry.deadline_ns > now) continue;
            if (selected < 0 || entry.deadline_ns < entries_[selected].deadline_ns ||
                (entry.deadline_ns == entries_[selected].deadline_ns &&
                 entry.sequence < entries_[selected].sequence))
                selected = slot;
        }
        if (selected < 0) return false;
        const auto entry = entries_[selected];
        due = {{entry.sequence, selected, shard},
               entry.config_generation,
               entry.timer,
               entry.deadline_ns};
        entries_[selected] = {};
        return true;
    }
};

}  // namespace rut
