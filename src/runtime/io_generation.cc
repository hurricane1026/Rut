#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/modular_int.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/io_event.h"

namespace rut {
namespace {

// Compute the expected successor in a wider type so the oracle cannot wrap
// when the real counter reaches UINT32_MAX.
consteval bool allocation_matches(u32 initial, u32 maximum) {
    u32 counter = initial;
    u32 owner = 73;
    const i64 kNext = (range_int{initial} + range_constant<1>()).value();
    const bool kFits = kNext <= range_int{maximum}.value();
    const bool kIssued = allocate_io_generation(counter, owner, maximum);
    return kIssued == kFits &&
           range_int{counter}.to<i64>() == (kFits ? kNext : range_int{initial}.to<i64>()) &&
           range_int{owner}.to<i64>() == (kFits ? kNext : 73L);
}

consteval bool allocation_contract(u32 maximum) {
    if (!allocation_matches(wrap_seq<GenerationSeqTag>(maximum).prev().raw(), maximum) ||
        !allocation_matches(maximum, maximum) || !allocation_matches(0xffffffffu, maximum))
        return false;
    // Exercise every carry length, and both sides of every power of two.
    for (const auto bit : checked_index_range<32>::constant<32>()) {
        const auto kPivot = bit_mask_at<unsigned>(bit);
        if (!allocation_matches(wrap_seq<GenerationSeqTag>(kPivot).prev().raw(), maximum) ||
            !allocation_matches(kPivot, maximum) ||
            !allocation_matches(wrap_seq<GenerationSeqTag>(kPivot).next().raw(), maximum))
            return false;
    }
    return true;
}

static_assert(kNonUpstreamSendGenerationMask ==
                      wrap_seq<GenerationSeqTag>(kNonUpstreamSendCancelBit).prev().raw() &&
                  kResponseReadTimerGenerationMask ==
                      wrap_seq<GenerationSeqTag>(kResponseReadTimerCancelBit).prev().raw() &&
                  kNonUpstreamSendCancelBit == (1u << 31u) &&
                  kResponseReadTimerCancelBit == (1u << 31u),
              "Cancellation marker must remain outside the generation range");
static_assert(allocation_contract(kNonUpstreamSendGenerationMask) &&
                  allocation_contract(kResponseReadTimerGenerationMask) &&
                  allocation_contract(0xffffffffu),
              "I/O generation allocation violates the non-wrapping contract");

}  // namespace
}  // namespace rut
