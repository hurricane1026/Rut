#pragma once

#include "rut/common/range_int.h"
#include "rut/common/types.h"

namespace rut {

namespace detail {

inline constexpr i64 kDynamicTimerSequenceLimit = (INT64_MAX / 64) - 1;
using DynamicTimerSequence = range_int<0, kDynamicTimerSequenceLimit + 1>;
using DynamicTimerNonzeroSequence = range_int<1, kDynamicTimerSequenceLimit + 1>;

[[nodiscard]] inline bool try_next_dynamic_timer_sequence(DynamicTimerSequence current,
                                                          DynamicTimerNonzeroSequence* next) {
    if (!next) return false;
    const auto candidate = current + range_constant<1>();
    return next->try_set(candidate.value());
}

}  // namespace detail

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
    // A token is sequence * 64 + shard.  Keep the final product and shard
    // addition representable as a positive i64.
    static constexpr i64 kSequenceLimit = detail::kDynamicTimerSequenceLimit;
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
    detail::DynamicTimerSequence last_sequence_;

    Entry* find(DynamicTimerHandle handle, u32 shard) {
        range_int<0, kCapacity> bounded_slot;
        if (handle.shard != shard || shard >= 64 || !bounded_slot.try_set(handle.slot) ||
            handle.sequence == 0)
            return nullptr;
        auto& entry = bounded_slot.at(entries_);
        return entry.sequence == handle.sequence ? &entry : nullptr;
    }

public:
    DynamicTimerHandle schedule(u32 shard, u32 timer, i64 generation, u64 deadline_ns) {
        if (shard >= 64 || generation <= 0 || deadline_ns == 0 || last_sequence_ >= kSequenceLimit)
            return {};
        range_int<0, kCapacity> slot;
        while (slot < kCapacity) {
            if (slot.at(entries_).sequence == 0) {
                detail::DynamicTimerNonzeroSequence sequence;
                if (!detail::try_next_dynamic_timer_sequence(last_sequence_, &sequence)) return {};
                last_sequence_ = sequence;
                slot.at(entries_) = {sequence.value(), generation, deadline_ns, timer};
                return {sequence.value(),
                        slot.template to<decltype(DynamicTimerHandle::slot)>(),
                        shard};
            }
            if (!slot.try_set((slot + range_constant<1>()).value())) return {};
        }
        return {};
    }

    [[nodiscard]] bool sequence_exhausted() const { return last_sequence_ >= kSequenceLimit; }

    DynamicTimerHandle from_token(i64 token, u32 shard) const {
        if (shard >= 64) return {};
        range_int<1, kI64ExclusiveEnd> bounded_token;
        if (!bounded_token.try_set(token)) return {};
        const auto token_value = bounded_token.to_u64();
        if (bounded_remainder<64>(token_value) != shard) return {};
        const auto quotient = bounded_quotient<64>(token_value);
        range_int<1, kSequenceLimit + 1> sequence;
        if (!sequence.try_set(quotient.value())) return {};
        range_int<0, kCapacity> slot;
        while (slot < kCapacity) {
            if (slot.at(entries_).sequence == sequence.value())
                return {sequence.value(),
                        slot.template to<decltype(DynamicTimerHandle::slot)>(),
                        shard};
            if (!slot.try_set((slot + range_constant<1>()).value())) return {};
        }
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
        range_int<0, kCapacity> slot;
        while (slot < kCapacity) {
            auto& entry = slot.at(entries_);
            if (entry.sequence != 0 && entry.timer == timer) entry = {};
            if (!slot.try_set((slot + range_constant<1>()).value())) return;
        }
    }

    void clear() {
        range_int<0, kCapacity> slot;
        while (slot < kCapacity) {
            slot.at(entries_) = {};
            if (!slot.try_set((slot + range_constant<1>()).value())) return;
        }
    }

    u64 next_deadline() const {
        u64 deadline = 0;
        range_int<0, kCapacity> slot;
        while (slot < kCapacity) {
            const auto& entry = slot.at(entries_);
            if (entry.sequence != 0 && (deadline == 0 || entry.deadline_ns < deadline))
                deadline = entry.deadline_ns;
            if (!slot.try_set((slot + range_constant<1>()).value())) return deadline;
        }
        return deadline;
    }

    // Detach only the selected firing. Other due entries remain cancellable
    // while its callback runs.
    bool pop_due(u32 shard, u64 now, Due& due) {
        if (shard >= 64) return false;
        bool found = false;
        range_int<0, kCapacity> selected;
        range_int<0, kCapacity> slot;
        while (slot < kCapacity) {
            const auto& entry = slot.at(entries_);
            if (entry.sequence != 0 && entry.deadline_ns <= now) {
                if (!found || entry.deadline_ns < selected.at(entries_).deadline_ns ||
                    (entry.deadline_ns == selected.at(entries_).deadline_ns &&
                     entry.sequence < selected.at(entries_).sequence)) {
                    selected = slot;
                    found = true;
                }
            }
            if (!slot.try_set((slot + range_constant<1>()).value())) break;
        }
        if (!found) return false;
        const auto entry = selected.at(entries_);
        due = {{entry.sequence, selected.template to<decltype(DynamicTimerHandle::slot)>(), shard},
               entry.config_generation,
               entry.timer,
               entry.deadline_ns};
        selected.at(entries_) = {};
        return true;
    }
};

}  // namespace rut
