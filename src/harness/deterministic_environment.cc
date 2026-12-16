#include "rut/harness/deterministic_environment.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"

namespace rut::harness {

void DeterministicEnvironment::reset(const DeterministicCompletion* scheduled, u32 count) {
    completions = scheduled;
    completion_count = count;
    cursor = 0;
    now_us = 0;
    schedule_valid = count == 0 || scheduled != nullptr;
    if (!schedule_valid) return;

    for (range_int<1, __int128_t{UINT32_MAX} + 1> i; i < count;) {
        range_int<1, UINT32_MAX> slot;
        if (!slot.try_set(i.value())) {
            schedule_valid = false;
            return;
        }
        const auto previous_index = slot - range_constant<1>();
        const auto& previous = scheduled[previous_index.index()];
        const auto& current = scheduled[slot.index()];
        if (current.at_us < previous.at_us || current.order <= previous.order) {
            schedule_valid = false;
            return;
        }
        i = slot + range_constant<1>();
    }
}

CompletionStatus DeterministicEnvironment::next(jit::YieldKind yielded,
                                                u32 yielded_target,
                                                u64 earliest_timer_at_us,
                                                u64 max_virtual_time_us,
                                                DeterministicCompletion& completion) {
    if (!schedule_valid) return CompletionStatus::InvalidSchedule;
    if (cursor >= completion_count) return CompletionStatus::Empty;

    range_int<0, UINT32_MAX> index;
    if (!index.try_set(cursor)) return CompletionStatus::InvalidSchedule;
    const DeterministicCompletion candidate = completions[index.index()];
    if (yielded != jit::YieldKind::Any && yielded != candidate.kind)
        return CompletionStatus::KindMismatch;
    if (yielded == jit::YieldKind::Any && candidate.kind != jit::YieldKind::Recv &&
        candidate.kind != jit::YieldKind::Timer)
        return CompletionStatus::KindMismatch;
    if (yielded == jit::YieldKind::Any && earliest_timer_at_us == now_us &&
        candidate.kind == jit::YieldKind::Timer)
        return CompletionStatus::KindMismatch;
    // Production arms a real timer alongside the other operations for
    // `wait any`. If the next scripted I/O completion is later than that
    // deadline, the timer wins without consuming the later event.
    if ((yielded == jit::YieldKind::Any || yielded == jit::YieldKind::Timer) &&
        earliest_timer_at_us > now_us && candidate.at_us > earliest_timer_at_us) {
        if (earliest_timer_at_us > max_virtual_time_us) return CompletionStatus::TimeLimit;
        completion = {};
        completion.kind = jit::YieldKind::Timer;
        completion.at_us = earliest_timer_at_us;
        now_us = earliest_timer_at_us;
        return CompletionStatus::Ready;
    }
    if (yielded != jit::YieldKind::Any && yielded != jit::YieldKind::Timer &&
        candidate.target_id != DeterministicCompletion::kAnyTarget &&
        candidate.target_id != yielded_target)
        return CompletionStatus::TargetMismatch;
    if (candidate.kind == jit::YieldKind::Timer && candidate.at_us < earliest_timer_at_us)
        return CompletionStatus::TooEarly;
    if (candidate.at_us < now_us || candidate.at_us > max_virtual_time_us)
        return CompletionStatus::TimeLimit;

    completion = candidate;
    now_us = candidate.at_us;
    cursor = (index + range_constant<1>()).to<decltype(cursor)>();
    return CompletionStatus::Ready;
}

CompletionStatus DeterministicEnvironment::complete_timer(u32 delay_ms,
                                                          u64 max_virtual_time_us,
                                                          DeterministicCompletion& completion) {
    const auto delta_us = range_int{delay_ms}.scaled_by<1000>();
    u64 next_time = now_us;
    if (now_us > max_virtual_time_us || !try_add_to(&next_time, delta_us.to_u64()) ||
        next_time > max_virtual_time_us)
        return CompletionStatus::TimeLimit;

    now_us = next_time;
    completion = {};
    completion.kind = jit::YieldKind::Timer;
    completion.at_us = now_us;
    return CompletionStatus::Ready;
}

CompletionStatus DeterministicEnvironment::complete_now(jit::YieldKind kind,
                                                        i32 result,
                                                        DeterministicCompletion& completion) {
    if (!schedule_valid) return CompletionStatus::InvalidSchedule;
    completion = {};
    completion.kind = kind;
    completion.result = result;
    completion.at_us = now_us;
    return CompletionStatus::Ready;
}

}  // namespace rut::harness
