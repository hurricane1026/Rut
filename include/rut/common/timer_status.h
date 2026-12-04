#pragma once

#include "rut/common/types.h"

namespace rut {
// Positive helper results are admitted instance tokens. Failures remain attached
// to the returned opaque handle, independent of later timer operations.
enum class TimerScheduleFailure : i8 {
    Unavailable = -1,
    InvalidDelay = -2,
    Cancelled = -3,
    ShardMismatch = -4,
    Shutdown = -5,
    Capacity = -6,
    SequenceExhausted = -7,
};

[[nodiscard]] constexpr i64 timer_schedule_failure_code(TimerScheduleFailure failure) {
    using Underlying = __underlying_type(TimerScheduleFailure);
    return range_int{Underlying(failure)}.to<i64>();
}

inline constexpr Str timer_schedule_failure_name(TimerScheduleFailure failure) {
    switch (failure) {
        case TimerScheduleFailure::Unavailable:
            return {"unavailable", 11};
        case TimerScheduleFailure::InvalidDelay:
            return {"invalid_delay", 13};
        case TimerScheduleFailure::Cancelled:
            return {"cancelled", 9};
        case TimerScheduleFailure::ShardMismatch:
            return {"shard_mismatch", 14};
        case TimerScheduleFailure::Shutdown:
            return {"shutdown", 8};
        case TimerScheduleFailure::Capacity:
            return {"capacity", 8};
        case TimerScheduleFailure::SequenceExhausted:
            return {"sequence_exhausted", 18};
    }
    return {};
}
}  // namespace rut
