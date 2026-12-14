#pragma once

#include "rut/common/types.h"

namespace rut {

struct TimerControlContext {};

struct TimerControl {
    TimerControlContext* context = nullptr;
    bool (*cancel)(TimerControlContext*, const char*, i64) = nullptr;
    i64 (*schedule)(TimerControlContext*, const char*, i64, i64) = nullptr;
    bool (*change)(TimerControlContext*, i64, i64, bool) = nullptr;

    template <typename Target>
    [[nodiscard]] static Target& target(TimerControlContext* ctx) {
        return *reinterpret_cast<Target*>(ctx);
    }

    template <typename Target>
    [[nodiscard]] static TimerControlContext* encode(Target* ptr) {
        return reinterpret_cast<TimerControlContext*>(ptr);
    }
};

inline thread_local TimerControl active_timer_control;

class ScopedTimerControl {
    TimerControl previous_;

public:
    explicit ScopedTimerControl(TimerControl control) : previous_(active_timer_control) {
        active_timer_control = control;
    }
    ~ScopedTimerControl() { active_timer_control = previous_; }
    ScopedTimerControl(const ScopedTimerControl&) = delete;
    ScopedTimerControl& operator=(const ScopedTimerControl&) = delete;
};

}  // namespace rut
