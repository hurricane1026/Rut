#pragma once

#include "rut/common/byte_span.h"
#include "rut/common/types.h"

namespace rut {

// Selection view for bounded exact paths. Raw is zero so existing zero-filled
// metadata remains byte-compatible when a later increment carries this field.
enum class ExactPathView : u8 { Raw = 0, SlashNormalized = 1 };

static_assert(sizeof(ExactPathView) == sizeof(u8));
static_assert(ExactPathView::Raw == ExactPathView{0});
static_assert(ExactPathView::SlashNormalized == ExactPathView{1});

// Shared bound for exact path selectors. The existing strict-local-response
// bound aliases this value; normalized output is never truncated to fit it.
static constexpr u32 kMaxExactPathViewLen = 62;

enum class ExactPathNormalizationResult : u8 {
    Success = 0,
    InvalidInput = 1,
    OutputOverflow = 2,
};

// Produce a slash-normalized exact-selection key from a raw origin-form target.
//
// This helper is intentionally not a general URI validator. Its caller must
// first establish that the complete request target passed strict HTTP parsing.
// Within the path bytes (before the first '?') it nevertheless fails closed on
// fragments and ASCII controls, requires exactly one leading '/', and treats
// percent escapes and dot-segment spellings as opaque bytes. Query bytes are
// neither copied nor inspected. Embedded/trailing slash runs collapse to one;
// consequently a meaningful trailing slash is retained.
//
// The function does not allocate or mutate input. It first validates and counts
// the complete result, then writes, so output and output_len remain unchanged on
// InvalidInput or OutputOverflow. output_capacity may be smaller than the shared
// bound, but no successful output may exceed kMaxExactPathViewLen. Integer-range
// coherence checks prevent address arithmetic from wrapping; they cannot prove
// that arbitrary addresses refer to mapped storage, so callers still own valid
// storage provenance for every supplied range.
[[nodiscard]] inline ExactPathNormalizationResult normalize_exact_path_slashes(Str raw,
                                                                               char* output,
                                                                               u32 output_capacity,
                                                                               u32* output_len) {
    if (raw.ptr == nullptr || raw.len.value() <= 0 || output == nullptr || output_len == nullptr)
        return ExactPathNormalizationResult::InvalidInput;

    const uintptr_t raw_begin = reinterpret_cast<uintptr_t>(raw.ptr);
    uintptr_t raw_end = 0;
    if (!raw_byte_span_address_end(raw.ptr, raw.len.to_u64(), &raw_end))
        return ExactPathNormalizationResult::InvalidInput;

    if (raw.ptr[0] != '/') return ExactPathNormalizationResult::InvalidInput;

    // Body indices exclude INT64_MAX; the separate endpoint can represent it.
    using PathIndex = range_int<0, INT64_MAX>;
    StrLength path_end;
    PathIndex path_index;
    do {
        if (raw.ptr[path_index.index()] == '?') {
            path_end = path_index;
            break;
        }
        const u8 byte = byte_value(raw.ptr[path_index.index()]);
        if (raw.ptr[path_index.index()] == '#' || byte < 0x20 || byte == 0x7f)
            return ExactPathNormalizationResult::InvalidInput;
        path_end = path_index + range_constant<1>();
    } while (path_index.try_set((path_index + range_constant<1>()).value()) &&
             path_index < raw.len.value());
    if (path_end <= 0 || (path_end > 1 && raw.ptr[1] == '/'))
        return ExactPathNormalizationResult::InvalidInput;

    using OutputLength = range_int<0, __int128_t{kMaxExactPathViewLen} + 1>;
    OutputLength normalized_len;
    bool previous_slash = false;
    PathIndex count_index;
    do {
        const bool slash = raw.ptr[count_index.index()] == '/';
        if ((!slash || !previous_slash) &&
            !normalized_len.try_set_at_most(normalized_len + range_constant<1>(),
                                            range_constant<kMaxExactPathViewLen>()))
            return ExactPathNormalizationResult::OutputOverflow;
        previous_slash = slash;
    } while (count_index.try_set((count_index + range_constant<1>()).value()) &&
             count_index < path_end.value());
    if (normalized_len > output_capacity) return ExactPathNormalizationResult::OutputOverflow;
    const auto physical_length = normalized_len;

    // Refuse aliased storage so the transactional input/output guarantees are
    // preserved even when a caller accidentally supplies an in-place range.
    // The size bound does not constrain the uintptr_t value of either address.
    const uintptr_t output_begin = reinterpret_cast<uintptr_t>(output);
    const uintptr_t output_len_begin = reinterpret_cast<uintptr_t>(output_len);
    uintptr_t output_end = 0;
    uintptr_t output_len_end = 0;
    if (!raw_byte_span_address_end(output, physical_length.to<u32>(), &output_end))
        return ExactPathNormalizationResult::InvalidInput;
    if (!raw_byte_span_address_end(output_len, sizeof(*output_len), &output_len_end))
        return ExactPathNormalizationResult::InvalidInput;
    const auto ranges_overlap = [](uintptr_t first_begin,
                                   uintptr_t first_end,
                                   uintptr_t second_begin,
                                   uintptr_t second_end) {
        return first_begin < second_end && second_begin < first_end;
    };
    if (ranges_overlap(raw_begin, raw_end, output_begin, output_end) ||
        ranges_overlap(raw_begin, raw_end, output_len_begin, output_len_end) ||
        ranges_overlap(output_begin, output_end, output_len_begin, output_len_end))
        return ExactPathNormalizationResult::InvalidInput;

    OutputLength written;
    previous_slash = false;
    PathIndex write_index;
    do {
        const bool slash = raw.ptr[write_index.index()] == '/';
        if (!slash || !previous_slash) {
            range_int<1, __int128_t{kMaxExactPathViewLen} + 1> next;
            if (!next.try_set_at_most(written + range_constant<1>(), physical_length))
                return ExactPathNormalizationResult::OutputOverflow;
            output[(next - range_constant<1>()).index()] = raw.ptr[write_index.index()];
            written = next;
        }
        previous_slash = slash;
    } while (write_index.try_set((write_index + range_constant<1>()).value()) &&
             write_index < path_end.value());
    if (!written.to(output_len)) return ExactPathNormalizationResult::OutputOverflow;
    return ExactPathNormalizationResult::Success;
}

}  // namespace rut
