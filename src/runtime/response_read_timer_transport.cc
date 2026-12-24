#include "rut/runtime/io_event.h"
#include "safecpp/checked_index_range.h"

namespace rut {
namespace {

using ResponseTimerGeneration = decltype(IoEvent::non_upstream_generation);
using ResponseTimerResult = decltype(IoEvent::result);

[[nodiscard]] consteval bool timer_result_domain_matches() {
    // Include the four documented outcomes, foreign errors, and a positive
    // byte count. The selector is the cancel bit, independent of the owner id.
    constexpr ResponseTimerResult results[] = {-ETIME, -ECANCELED, 0, -ENOENT, -EALREADY, -EIO, 1};
    constexpr ResponseTimerGeneration generations[] = {0, 1, kResponseReadTimerGenerationMask};
    constexpr ResponseTimerGeneration markers[] = {0, kResponseReadTimerCancelBit};
    for (ResponseTimerGeneration generation : generations) {
        for (ResponseTimerGeneration marker : markers) {
            for (ResponseTimerResult result : results) {
                IoEvent event{};
                event.type = IoEventType::ResponseReadTimer;
                event.non_upstream_generation = generation | marker;
                event.result = result;
                const bool target = result == -ETIME || result == -ECANCELED;
                const bool cancel = result == 0 || result == -ENOENT;
                if (valid_response_read_timer_transport_event(event) !=
                    (generation != 0 && (marker ? cancel : target)))
                    return false;
            }
        }
    }
    return true;
}

[[nodiscard]] consteval bool timer_payload_is_isolated(ResponseTimerGeneration tagged_generation,
                                                       ResponseTimerResult completion_result) {
    IoEvent event{};
    // Decomposing the production aggregate makes a new payload member a build
    // error until its meaning for a response timer has been considered.
    auto& [conn_id,
           result,
           buf_id,
           has_buf,
           type,
           more,
           aux,
           episode,
           generation,
           witness,
           deadline_generation,
           profile,
           method,
           send_ticket,
           recv_ticket,
           upstream_generation,
           begin,
           end,
           ring_empty,
           pause_generation] = event;
    conn_id = kIoUserDataMaxConnId;
    result = completion_result;
    generation = tagged_generation;
    for (const auto tag : ::safecpp::checked_index_range<256>::constant<256>()) {
        type = IoEventType{tag.to<u8>()};
        if (valid_response_read_timer_transport_event(event) !=
            (type == IoEventType::ResponseReadTimer))
            return false;
    }
    type = IoEventType::ResponseReadTimer;
    auto rejects_field = [&](auto& field, auto value) {
        const auto original = field;
        field = value;
        const bool rejected = !valid_response_read_timer_transport_event(event);
        field = original;
        return rejected;
    };
    auto rejects_int = [&](auto& field, auto value) {
        auto original = field;
        field = value.template to<decltype(original)>();
        const bool rejected = !valid_response_read_timer_transport_event(event);
        field = original;
        return rejected;
    };
    return rejects_int(buf_id, range_constant<1>()) && rejects_int(has_buf, range_constant<1>()) &&
           rejects_int(more, range_constant<1>()) && rejects_int(aux, range_constant<1>()) &&
           rejects_int(episode, range_constant<1>()) &&
           rejects_field(witness, IoEventCopyWitness::Full) &&
           rejects_field(witness, IoEventCopyWitness::Invalid) &&
           rejects_int(deadline_generation, range_constant<1>()) &&
           rejects_int(profile, range_constant<1>()) && rejects_int(method, range_constant<0>()) &&
           rejects_field(send_ticket, true) && rejects_field(recv_ticket, true) &&
           rejects_int(upstream_generation, range_constant<1>()) &&
           rejects_int(begin, range_constant<1>()) && rejects_int(end, range_constant<1>()) &&
           rejects_int(ring_empty, range_constant<1>()) &&
           rejects_int(pause_generation, range_constant<1>());
}

static_assert(timer_result_domain_matches(), "Response timer result domain mismatch");
static_assert(timer_payload_is_isolated(1, -ETIME) && timer_payload_is_isolated(1, -ECANCELED) &&
                  timer_payload_is_isolated(1u | kResponseReadTimerCancelBit, 0) &&
                  timer_payload_is_isolated(1u | kResponseReadTimerCancelBit, -ENOENT),
              "Response timer accepts unrelated event metadata");

}  // namespace
}  // namespace rut
