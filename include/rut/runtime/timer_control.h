#pragma once

#include "rut/common/types.h"

namespace rut {

struct TimerControl {
    uintptr_t context = 0;
    bool (*cancel)(uintptr_t, const char*, i64) = nullptr;
    i64 (*schedule)(uintptr_t, const char*, i64, i64) = nullptr;
    bool (*change)(uintptr_t, i64, i64, bool) = nullptr;

    template <typename Target>
    [[nodiscard]] static Target& target(uintptr_t addr) {
        return *reinterpret_cast<Target*>(addr);
    }

    [[nodiscard]] static uintptr_t encode(const void* ptr) {
        return reinterpret_cast<uintptr_t>(ptr);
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
