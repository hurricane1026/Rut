#include "rut/runtime/response_read_timer.h"

#include "rut/common/checked_index_range.h"
#include "rut/common/types.h"
#include "rut/runtime/io_event.h"
#include "rut/runtime/io_timespec.h"

#include <errno.h>
#include <stdint.h>

namespace rut {
namespace {

[[nodiscard]] consteval bool timer_rearm_contract() {
    constexpr i64 kMs = 1'000'000;
    constexpr auto kMaxDelayRange =
        range_int<UINT32_MAX, __int128_t{UINT32_MAX} + 1>{}.scaled_by<kMs>();
    constexpr i64 kMaxDelay = kMaxDelayRange.value();
    constexpr u64 kMaxDelayUnsigned = kMaxDelayRange.to_u64();
    // Hold the deadline at UINT64_MAX and move now across rounding, expiry,
    // and saturation boundaries. Check the interval represented by the
    // result independently of the division used in production.
    constexpr u64 kIntervals[] = {0,
                                  1,
                                  kMs - 1,
                                  kMs,
                                  kMs + 1,
                                  kMaxDelay - kMs,
                                  kMaxDelay - 1,
                                  kMaxDelay,
                                  kMaxDelay + 1,
                                  UINT64_MAX - 1};
    for (const u64 kRemaining : kIntervals) {
        const u32 kDelay = response_read_timer_remaining_ms(1, UINT64_MAX - 1, ~kRemaining);
        const auto kCovered = range_int(kDelay).scaled_by<kMs>();
        if (kRemaining == 0) {
            if (kDelay != 0) return false;
        } else if (kRemaining > kMaxDelayUnsigned) {
            if (kDelay != UINT32_MAX) return false;
        } else if (kDelay == 0 || kCovered.to_u64() < kRemaining ||
                   (kCovered - range_int<kMs, kMs + 1>{}).max(range_int<0, 1>{}).to_u64() >=
                       kRemaining) {
            return false;
        }
    }
    return response_read_timer_remaining_ms(0, kMs, 1) == 0 &&
           response_read_timer_remaining_ms(UINT64_MAX - 1, 2, UINT64_MAX - 1) == 0 &&
           response_read_timer_remaining_ms(10, 1, 12) == 0;
}

static_assert(timer_rearm_contract(), "Response timer violates rearm interval contract");

// Model outstanding kernel operations as a two-bit set. Checking every edge
// (including rejection self-loops) also covers repeated and reordered CQEs.
[[nodiscard]] consteval bool timer_ownership_conserved() {
    using enum ResponseReadTimerPhase;
    constexpr ResponseReadTimerPhase phases[] = {None, Armed, CancelPending};
    constexpr u32 generations[] = {0, 1, 2, kResponseReadTimerGenerationMask};
    constexpr unsigned target = 1, cancel = 2;
    for (const auto phase : phases) {
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> owners; owners <= (target | cancel);
             ++owners) {
            for (const auto owner_generation : generations) {
                for (const auto generation : generations) {
                    for (auto arriving = ::rut::checked_loop_start<UINT32_MAX + 1LL>(target);
                         arriving <= cancel;
                         ++arriving) {
                        const bool live =
                            phase == CancelPending || (phase == Armed && owners == target);
                        const bool accepts = live && generation != 0 &&
                                             generation == owner_generation &&
                                             (owners.to<unsigned>() & arriving.to<unsigned>()) != 0;
                        const unsigned remaining =
                            accepts ? owners.to<unsigned>() & ~arriving.to<unsigned>()
                                    : owners.to<unsigned>();
                        const auto expected = !accepts    ? TimerCompletion::Rejected
                                              : remaining ? TimerCompletion::Pending
                                                          : TimerCompletion::Drained;
                        bool target_owned = owners.to<unsigned>() & target;
                        bool cancel_owned = owners.to<unsigned>() & cancel;
                        const u32 tag =
                            generation | (arriving == cancel ? kResponseReadTimerCancelBit : 0);
                        const auto result = consume_response_read_timer_owner(
                            phase, owner_generation, tag, &target_owned, &cancel_owned);
                        if (result != expected || target_owned != bool(remaining & target) ||
                            cancel_owned != bool(remaining & cancel))
                            return false;
                    }
                }
            }
        }
    }
    return true;
}

static_assert(timer_ownership_conserved(),
              "Response-read timer completion violates ownership contract");

// Check every transition of the two-bit observation set, including the
// second completion in either order and a replay after both have arrived.
[[nodiscard]] consteval bool timer_batch_observation_contract() {
    constexpr u32 kGeneration = 7;
    constexpr decltype(IoEvent::non_upstream_generation) kIncoming[] = {
        0,
        kGeneration,
        (range_constant<kGeneration>() + range_constant<(1u << 16u)>())
            .to<decltype(IoEvent::non_upstream_generation)>()};
    for (::safecpp::range_int<0, 5> prior; prior < 4; ++prior) {
        for (::safecpp::range_int<1, 4> kind; kind <= 2; ++kind) {
            for (const u32 kId : kIncoming) {
                for (::safecpp::range_int<0, 5> flags; flags < 4; ++flags) {
                    const bool kOwnerValid = (flags.to<unsigned>() & 1u) != 0;
                    const bool kCleanPayload = (flags.to<unsigned>() & 2u) == 0;
                    IoEvent event{};
                    event.type = IoEventType::ResponseReadTimer;
                    event.non_upstream_generation =
                        kId | (kind == 2 ? kResponseReadTimerCancelBit : 0);
                    event.result = kind == 2 ? 0 : -ETIME;
                    event.more = !kCleanPayload;
                    ResponseReadTimerBatch batch{bool(prior.to<unsigned>() & 1u),
                                                 bool(prior.to<unsigned>() & 2u)};
                    const bool kExpected = (prior.to<unsigned>() & kind.to<unsigned>()) == 0 &&
                                           kOwnerValid && kId == kGeneration && kCleanPayload;
                    if (batch.observe(event, kOwnerValid, kGeneration) != kExpected) return false;
                    const unsigned kAfter = prior.to<unsigned>() | kind.to<unsigned>();
                    if (batch.target_seen != bool(kAfter & 1u) ||
                        batch.cancel_seen != bool(kAfter & 2u))
                        return false;
                }
            }
        }
    }
    return true;
}

static_assert(timer_batch_observation_contract(),
              "Response timer violates batch observation contract");

// Cover each millisecond remainder at the bottom and top of
// the input range, including the first carry into a whole second.
[[nodiscard]] consteval bool timer_timespec_contract() {
    constexpr u32 kBases[] = {0, 1000, UINT32_MAX - 999};
    for (const u32 kBase : kBases) {
        for (const auto fraction : ::safecpp::checked_index_range<1000>::constant<1000>()) {
            u32 ms = 0;
            if (!(range_int(kBase) + range_int(fraction.to<unsigned>())).to(&ms)) return false;
            const auto kTime = io_timespec_from_ms(ms);
            i64 whole_nanos = 0;
            i64 total_nanos = 0;
            if (kTime.tv_sec < 0 || kTime.tv_nsec < 0 || kTime.tv_nsec >= 1'000'000'000)
                return false;
            if (mul_overflow(kTime.tv_sec, 1'000'000'000, &whole_nanos)) return false;
            if (add_overflow(whole_nanos, kTime.tv_nsec, &total_nanos)) return false;
            if (total_nanos != range_int(ms).scaled_by<1'000'000>().value() ||
                valid_positive_io_timespec(kTime) != (ms != 0))
                return false;
        }
    }
    // Owner validation also handles timespecs not produced by this converter.
    return valid_positive_io_timespec({0, 1}) && valid_positive_io_timespec({0, 999'999'999}) &&
           !valid_positive_io_timespec({-1, 1}) && !valid_positive_io_timespec({1, -1}) &&
           !valid_positive_io_timespec({1, 1'000'000'000});
}

static_assert(timer_timespec_contract(), "Timer timespec violates duration contract");

}  // namespace
}  // namespace rut
