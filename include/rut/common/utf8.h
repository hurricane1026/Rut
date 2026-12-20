#pragma once

#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"

namespace rut {

// RFC 6455 §8.1: a Text message's payload MUST be valid UTF-8. Validate the whole
// reassembled message (rejecting overlong forms, surrogates, and out-of-range code
// points), so a terminating gateway fails the connection instead of forwarding or
// handing malformed text to a DSL filter.
[[nodiscard]] inline bool utf8_valid(const u8* s, u64 n) {
    if (n == 0) return true;
    range_int<0> length;
    if (!s || !length.try_set(n)) return false;
    const u8* const end = s + length.value();
    while (s != end) {
        const u64 c = *s++;
        range_int<1, 4> extra;
        i64 cp;
        i64 min_cp;
        if (c < 0x80u) {
            continue;
        } else if ((c & 0xE0u) == 0xC0u) {
            extra = range_int<1, 4>::constant<1>();
            cp = bounded_remainder<0x20>(c).value();
            min_cp = 0x80;
        } else if ((c & 0xF0u) == 0xE0u) {
            extra = range_int<1, 4>::constant<2>();
            cp = bounded_remainder<0x10>(c).value();
            min_cp = 0x800;
        } else if ((c & 0xF8u) == 0xF0u) {
            extra = range_int<1, 4>::constant<3>();
            cp = bounded_remainder<0x08>(c).value();
            min_cp = 0x10000;
        } else {
            return false;  // 0x80-0xBF lead, or 0xF8+ (5/6-byte forms)
        }
        if (end - s < extra) return false;  // truncated multibyte sequence
        checked_index_range<3> continuation_slots;
        if (!checked_index_range<3>::try_make(extra.value(), &continuation_slots)) return false;
        for ([[maybe_unused]] const auto slot : continuation_slots) {
            const u64 cc = *s++;
            if ((cc & 0xC0u) != 0x80u) return false;  // not a continuation byte
            range_int<0, 0x40000> prev;
            range_int<0, 64> payload;
            if (!prev.try_set(cp) || !payload.try_set(bounded_remainder<0x40>(cc).value()))
                return false;
            cp = (prev.scaled_by<64>() + payload).value();
        }
        // Reject overlong encodings, code points beyond Unicode, and surrogates.
        if (cp < min_cp || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return false;
    }
    return true;
}

}  // namespace rut
