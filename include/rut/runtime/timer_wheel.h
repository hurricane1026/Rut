#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "safecpp/checked_index_range.h"
#include <utility>

namespace rut {

struct ConnectionBase;              // forward decl
using Connection = ConnectionBase;  // alias (matches connection.h)

[[nodiscard]] constexpr u32 timer_seconds_from_ms(u32 ms) {
    const auto kRounded = range_int(ms) + range_int<999, 1000>{};
    return kRounded.divided_by<1000>().to<u32>();
}

// Timer wheel — O(1) add, refresh, tick.
// 64 slots (power of 2 for fast modulo), 1-second resolution, driven by single timerfd per shard.
// Note: timeouts > 63s wrap via modulo (e.g., 1000s → slot 40). For keepalive timeouts <= 60s
// this is fine. For longer timeouts, use a hierarchical wheel (not implemented).
//
// Usage:
//   wheel.add(&conn, 60);      // timeout in 60 seconds
//   wheel.refresh(&conn, 60);  // reset on activity
//   wheel.tick(close_fn);      // called every second, closes expired

struct TimerWheel {
    static constexpr u32 kSlots = 64;  // power of 2 for fast modulo

    // Zero is the rejection sentinel. An immediate yield uses the next slot.
    [[nodiscard]] static constexpr u32 yield_fallback_seconds(u32 ms) {
        const u32 seconds = timer_seconds_from_ms(ms);
        if (seconds >= kSlots) return 0;
        return seconds == 0 ? 1 : seconds;
    }

    ListNode slots[kSlots];
    enum class Tick : u32 {};
    Tick cursor;  // Absolute tick modulo 2^32. Only its low bits select a slot.

    // Tick is a modular timestamp. Advancement and elapsed ticks follow the same rollover.
    [[nodiscard]] friend constexpr Tick& operator++(Tick& t) {
        t = Tick{wrap_seq<ClockSeqTag>(std::to_underlying(t)).next().raw()};
        return t;
    }

    [[nodiscard]] friend constexpr Tick& operator--(Tick& t) {
        t = Tick{wrap_seq<ClockSeqTag>(std::to_underlying(t)).prev().raw()};
        return t;
    }

    [[nodiscard]] friend constexpr Tick operator++(Tick& t, int) {
        const Tick old = t;
        Tick next = old;
        t = ++next;
        return old;
    }

    [[nodiscard]] friend constexpr Tick operator--(Tick& t, int) {
        const Tick old = t;
        Tick next = old;
        t = --next;
        return old;
    }

    [[nodiscard]] constexpr Tick tick_after(u32 seconds) const {
        return Tick{wrap_seq<ClockSeqTag>(std::to_underlying(cursor)).next(seconds).raw()};
    }

    [[nodiscard]] constexpr u32 slot_after(u32 seconds) const {
        return remainder_const<kSlots>(std::to_underlying(tick_after(seconds)));
    }

    // Elapsed ticks for intervals shorter than one complete 32-bit cycle.
    [[nodiscard]] static constexpr u32 elapsed_ticks(Tick start, Tick now) {
        return wrap_seq<ClockSeqTag>(std::to_underlying(now))
            .distance_since(wrap_seq<ClockSeqTag>(std::to_underlying(start)));
    }

    [[nodiscard]] static constexpr u32 remaining_ticks(u32 timeout, u32 elapsed) {
        if (elapsed >= timeout) return 0;
        return (range_int(timeout) - range_int(elapsed)).max(range_int<0, 1>{}).to<u32>();
    }

    void init() {
        cursor = Tick{};
        for (::safecpp::range_int<0, __int128_t{kSlots} + 1> i; i < kSlots; ++i) {
            slots[i.index()].init();
        }
    }

    // Add connection with timeout in `seconds` from now. O(1).
    void add(Connection* c, u32 seconds);

    // Remove and re-add with new timeout. O(1).
    void refresh(Connection* c, u32 seconds);

    // Remove from wheel (e.g., connection closing). O(1).
    void remove(Connection* c);

    // Advance cursor, call `on_expire` for each expired connection.
    // Returns number of expired connections.
    template <typename Fn>
    [[nodiscard]] u32 tick(Fn on_expire) {
        u32 count = 0;
        advance([&](Connection* conn) {
            on_expire(conn);
            // Keep draining if the count no longer fits the return type.
            if (!try_add_to(&count, decltype(count){1})) count = UINT32_MAX;
        });
        return count;
    }

    template <typename Fn>
    void advance(Fn on_expire) {
        // Splice the current bucket into a local stack sentinel in O(1) before
        // invoking callbacks, and always pop the live head (`expiring.next`) on
        // each iteration rather than caching `node->next` across `on_expire()`.
        //
        // Reentrancy safety:
        // - If `on_expire(A)` closes a peer connection `B` sitting in the same
        //   bucket (`timer.remove(B)`), `B` detaches cleanly from `expiring`
        //   and is never visited after close.
        // - If `on_expire(A)` refreshes `B` into another bucket, `B` leaves
        //   `expiring` without redirecting iteration into the target bucket.
        // - If `on_expire(A)` arms a new node at offset 0, it enters the now-
        //   empty wheel bucket rather than mutating `expiring`.
        ListNode expiring{};
        expiring.init();
        ListNode* head = &slots[slot_after(0)];
        if (!head->empty()) {
            expiring.next = head->next;
            expiring.prev = head->prev;
            expiring.next->prev = &expiring;
            expiring.prev->next = &expiring;
            head->init();
        }
        while (!expiring.empty()) {
            ListNode* node = expiring.next;
            node->detach();
            // container_of: timer_node is at a known offset in Connection
            auto* conn =
                reinterpret_cast<Connection*>(reinterpret_cast<char*>(node) - timer_node_offset());
            on_expire(conn);
        }
        cursor = tick_after(1);
    }

    // Offset of timer_node within Connection. Defined in .cc after Connection is complete.
    [[nodiscard]] static i64 timer_node_offset();
};

}  // namespace rut
