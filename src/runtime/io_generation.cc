#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/types.h"
#include "rut/runtime/io_event.h"

namespace rut {
namespace {

// Compute the expected successor in a wider type so the oracle cannot wrap
// when the real counter reaches UINT32_MAX.
consteval bool allocation_matches(u32 initial, u32 maximum) {
    u32 counter = initial;
    u32 owner = 73;
    const i64 kNext = range_int{initial}.template to<i64>() + 1;
    const bool kFits = kNext <= maximum;
    const bool kIssued = allocate_io_generation(counter, owner, maximum);
    return kIssued == kFits &&
           range_int{counter}.to<i64>() == (kFits ? kNext : range_int{initial}.to<i64>()) &&
           range_int{owner}.to<i64>() == (kFits ? kNext : 73L);
}

consteval bool allocation_contract(u32 maximum) {
    if (!allocation_matches(wrapping_sub(maximum, 1u), maximum) ||
        !allocation_matches(maximum, maximum) || !allocation_matches(0xffffffffu, maximum))
        return false;
    // Exercise every carry length, and both sides of every power of two.
    for (const auto bit : checked_index_range<32>::constant<32>()) {
        const auto kPivot = 1u << bit.value();
        if (!allocation_matches(wrapping_sub(kPivot, 1u), maximum) ||
            !allocation_matches(kPivot, maximum) ||
            !allocation_matches(wrapping_add(kPivot, 1u), maximum))
            return false;
    }
    return true;
}

static_assert(kNonUpstreamSendGenerationMask == wrapping_sub(kNonUpstreamSendCancelBit, 1u) &&
                  kResponseReadTimerGenerationMask ==
                      wrapping_sub(kResponseReadTimerCancelBit, 1u) &&
                  kNonUpstreamSendCancelBit == (1u << 31) &&
                  kResponseReadTimerCancelBit == (1u << 31),
              "Cancellation marker must remain outside the generation range");
static_assert(allocation_contract(kNonUpstreamSendGenerationMask) &&
                  allocation_contract(kResponseReadTimerGenerationMask) &&
                  allocation_contract(0xffffffffu),
              "I/O generation allocation violates the non-wrapping contract");

}  // namespace
}  // namespace rut
