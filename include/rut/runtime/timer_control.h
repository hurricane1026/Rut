#pragma once

#include "rut/common/types.h"

namespace rut {

struct TimerControl {
    void* context = nullptr;
    bool (*cancel)(void*, const char*, i64) = nullptr;
    i64 (*schedule)(void*, const char*, i64, i64) = nullptr;
    bool (*change)(void*, i64, i64, bool) = nullptr;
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
