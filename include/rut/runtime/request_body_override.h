#pragma once

#include "rut/common/http_header_validation.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/format_integer.h"
#include "rut/runtime/http_parser.h"

namespace rut {
// Bounded replacement for one fully buffered HTTP/1 Content-Length body.
inline constexpr u32 kMaxForwardBodyOverride = 65536;

namespace request_body_override_detail {
inline bool content_length_line(const u8* data, u32 header_end, u32* line_start, u32* line_end) {
    const i64 kHeaderEnd = range_int{header_end}.template to<i64>();
    i64 position = 0;
    while (position + 1 < kHeaderEnd && !(data[position] == '\r' && data[position + 1] == '\n'))
        ++position;
    if (position + 1 >= kHeaderEnd) return false;
    position += 2;
    u32 found = 0;
    while (position < kHeaderEnd) {
        const i64 start = position;
        while (position + 1 < kHeaderEnd && !(data[position] == '\r' && data[position + 1] == '\n'))
            ++position;
        if (position + 1 >= kHeaderEnd) return false;
        const i64 end = position;
        position += 2;
        i64 colon = start;
        while (colon < end && data[colon] != ':') ++colon;
        if (colon == end) continue;
        if (!http_header_name_eq_ci(reinterpret_cast<const char*>(data + start),
                                    static_cast<u32>(colon - start),
                                    "Content-Length",
                                    14))
            continue;
        if (++found != 1) return false;
        *line_start = static_cast<u32>(start);
        *line_end = static_cast<u32>(end);
    }
    return found == 1;
}
}  // namespace request_body_override_detail

// Rewrites the Content-Length field and body bytes in a complete HTTP/1
// request. The input must have exactly one Content-Length and no chunked or
// other transfer coding. `total`, `header_end` and the buffer are updated in
// place; `capacity` bounds the result. Returns false without mutation for any
// unsupported or ambiguous shape. `expected_body_len` may be 0xffffffffu.
inline bool replace_h1_body_in_place(
    u8* data, u32* total, u32 capacity, u32* header_end, u32 expected_body_len, Str body) {
    if (data == nullptr || total == nullptr || header_end == nullptr ||
        (body.len.value() && body.ptr == nullptr) || body.len.value() > kMaxForwardBodyOverride)
        return false;
    const u32 old_total = *total;
    const u32 old_header_end = *header_end;
    if (old_header_end > old_total) return false;
    HttpParser parser;
    ParsedRequest request;
    parser.reset();
    request.reset();
    if (parser.parse(data, old_total, &request) != ParseStatus::Complete ||
        parser.header_end != old_header_end || request.chunked ||
        request.transfer_encoding != RequestTransferEncoding::None || !request.has_content_length ||
        request.content_length_count != 1)
        return false;
    const auto kAvailableBody = range_int{old_total} - range_int{old_header_end};
    if (request.content_length < 0 || request.content_length > kAvailableBody) return false;
    const u32 old_body_len = range_int(request.content_length)
                                 .max(range_int(u32{0}))
                                 .min(range_int(UINT32_MAX))
                                 .to<u32>();
    if (expected_body_len != 0xffffffffu && expected_body_len != old_body_len) return false;
    range_int<0, __int128_t{kMaxForwardBodyOverride} + 1> body_len;
    if (!body_len.try_set(body.len.value())) return false;
    u32 line_start = 0;
    u32 line_end = 0;
    if (!request_body_override_detail::content_length_line(
            data, old_header_end, &line_start, &line_end))
        return false;

    char digits[10];
    u32 digit_count = 0;
    u32 value = body_len.to<u32>();
    do {
        digits[digit_count++] = last_decimal_digit(value);
        value /= 10;
    } while (value);
    const u32 new_line_len = u32(16 + range_int{digit_count}.template to<i64>() + 2);
    const auto kLineSpan = (range_int{line_end} + range_int<2, 3>{}) - range_int{line_start};
    const auto kHeaderDelta = range_int{new_line_len} - kLineSpan;
    const auto kTailLen =
        range_int{old_total} - range_int{old_header_end} - range_int{old_body_len};
    const auto kNewTotal = range_int{old_header_end} + kHeaderDelta + body_len + kTailLen;
    // Growing the Content-Length line shifts the body and tail up by header_delta
    // before the body is shortened. That intermediate extent can therefore exceed
    // the final total, so bound the larger of the two writes.
    const auto kIntermediateTotal = range_int{old_total} + kHeaderDelta.max(range_int<0, 1>{});
    if (kTailLen < 0 || kNewTotal < 0 || kNewTotal > capacity || kIntermediateTotal > capacity)
        return false;

    u32 after_line = 0;
    if (!(range_int{line_end} + range_int<2, 3>{}).to(&after_line)) return false;
    u32 new_header_end = 0;
    if (!(range_int{old_header_end} + kHeaderDelta).to(&new_header_end)) return false;
    u32 tail_destination = 0;
    if (!(range_int{new_header_end} + body_len).to(&tail_destination)) return false;
    u32 shifted_len = 0;
    if (!(range_int{old_total} - range_int{after_line}).to(&shifted_len)) return false;
    u32 tail_len_u32 = 0;
    if (!kTailLen.to(&tail_len_u32)) return false;
    u32 new_total_u32 = 0;
    if (!kNewTotal.to(&new_total_u32)) return false;

    if (kHeaderDelta != 0) {
        __builtin_memmove(data + range_int{line_start}.template to<i64>() +
                              range_int{new_line_len}.template to<i64>(),
                          data + range_int{after_line}.template to<i64>(),
                          shifted_len);
    }
    __builtin_memcpy(data + range_int{line_start}.template to<i64>(), "Content-Length: ", 16);
    for (u32 i = 0; i < digit_count; ++i)
        data[range_int{line_start}.template to<i64>() + 16 + range_int{i}.template to<i64>()] =
            u8(digits[range_int{digit_count}.template to<i64>() - 1 -
                      range_int{i}.template to<i64>()]);
    data[range_int{line_start}.template to<i64>() + 16 +
         range_int{digit_count}.template to<i64>()] = '\r';
    data[range_int{line_start}.template to<i64>() + 17 +
         range_int{digit_count}.template to<i64>()] = '\n';
    if (tail_len_u32 != 0)
        __builtin_memmove(data + range_int{tail_destination}.template to<i64>(),
                          data + range_int{new_header_end}.template to<i64>() +
                              range_int{old_body_len}.template to<i64>(),
                          tail_len_u32);
    if (body.len.value() != 0)
        __builtin_memcpy(
            data + range_int{new_header_end}.template to<i64>(), body.ptr, body.len.value());
    *total = new_total_u32;
    *header_end = new_header_end;
    return true;
}
}  // namespace rut
