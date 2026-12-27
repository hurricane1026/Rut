#pragma once

#include "rut/common/integer_conversion_base.h"
#include "rut/common/trap.h"
#include "safecpp/range_int.h"

namespace rut {

using ::safecpp::align_up;
using ::safecpp::bounded_quotient;
using ::safecpp::bounded_remainder;
using ::safecpp::kI64ExclusiveEnd;
using ::safecpp::range_constant;
using ::safecpp::range_i32;
using ::safecpp::range_int;
using ::safecpp::range_u32;
using ::safecpp::shift_right_bounded;
using ::safecpp::signed_wrapping_value;

// Keep the position proof through the shift. The exclusive end may equal
// the word width, so the highest bit is valid but shifting by the width is not.
template <detail::WrappingInteger Word, i64 Begin, __int128_t End>
    requires(Begin >= 0 && End <= __int128_t{sizeof(Word)} * __CHAR_BIT__)
[[nodiscard]] constexpr Word bit_mask_at(range_int<Begin, End> position) {
    return ModularBits<Word>{Word{1}}.shift_left(position).bits();
}

// Require the whole distance interval to fit the original word before promotion.
template <detail::WrappingInteger Word, i64 Begin, __int128_t End>
    requires(Begin >= 0 && End <= __int128_t{sizeof(Word)} * __CHAR_BIT__)
[[nodiscard]] constexpr Word bounded_shift_right(Word word, range_int<Begin, End> distance) {
    return ModularBits<Word>{word}.shift_right(distance).bits();
}

// IDs use zero as an absent value. Callers validate the table-specific
// upper bound before converting a present ID to a zero-based subscript.
template <typename T>
[[nodiscard]] constexpr i64 one_based_index(T id) {
    range_int<1, kI64ExclusiveEnd> present;
    if (!present.try_set(id)) RUT_TRAP("invalid one-based ID");
    return (present - range_constant<1>()).index();
}

namespace detail {

using ::safecpp::detail::kRangeProof;
using ::safecpp::detail::kRangeSourceBegin;
using ::safecpp::detail::kRangeSourceEnd;
using ::safecpp::detail::kRangeSourceSigned;
using ::safecpp::detail::ProductRange;
using ::safecpp::detail::RangeProof;
using ::safecpp::detail::RangeProofAccessor;
using ::safecpp::detail::RangeSetSource;
using ::safecpp::detail::RangeSource;
using ::safecpp::detail::SignedAbiInteger;
using ::safecpp::detail::UnsignedAbiInteger;

}  // namespace detail

}  // namespace rut

#include "rut/common/modular_int.h"
