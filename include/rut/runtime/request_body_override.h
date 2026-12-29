#pragma once

#include "rut/common/http_header_validation.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/format_integer.h"
#include "rut/runtime/http_parser.h"

namespace rut {
// Bounded replacement for one fully buffered HTTP/1 Content-Length body.
inline constexpr i64 kMaxForwardBodyOverride = 65536;

namespace request_body_override_detail {
using ParserSize = range_int<0, __int128_t{UINT32_MAX} + 1>;
[[nodiscard]] inline bool content_length_line(const u8* data,
                                              ParserSize header_end,
                                              i64* line_start,
                                              i64* line_end) {
    const u8* const limit = data + header_end.index();
    const u8* cursor = data;
    auto skip_line = [&]() {
        while (limit - cursor >= 2 && !(cursor[0] == '\r' && cursor[1] == '\n'))
            cursor += range_constant<1>().index();
        return limit - cursor >= 2;
    };
    if (!skip_line()) return false;
    cursor += range_constant<2>().index();
    bool found = false;
    while (cursor < limit) {
        const u8* const start = cursor;
        if (!skip_line()) return false;
        const u8* const end = cursor;
        cursor += range_constant<2>().index();
        const u8* colon = start;
        while (colon < end && *colon != ':') colon += range_constant<1>().index();
        if (colon == end) continue;
        if (!http_header_name_eq_ci(
                reinterpret_cast<const char*>(start), colon - start, "Content-Length", 14))
            continue;
        if (found) return false;
        found = true;
        *line_start = start - data;
        *line_end = end - data;
    }
    return found;
}
}  // namespace request_body_override_detail

// Rewrites a complete Content-Length request. A negative expected_body_len
// means no expected length was supplied. All checks precede mutation.
[[nodiscard]] inline bool replace_h1_body_in_place(
    u8* data, i64* total, i64 capacity, i64* header_end, i64 expected_body_len, Str body) {
    using request_body_override_detail::ParserSize;
    if (!data || !total || !header_end || (body.len.value() && !body.ptr) ||
        body.len.value() > kMaxForwardBodyOverride || capacity < 0 || *total > capacity ||
        *header_end < 0 || *header_end > *total)
        return false;
    ParserSize old_total, old_header_end;
    if (!old_total.try_set(*total) || !old_header_end.try_set(*header_end)) return false;
    HttpParser parser{};
    ParsedRequest request{};
    parser.reset();
    request.reset();
    if (parser.parse(data, old_total.to<decltype(HttpParser::header_end)>(), &request) !=
            ParseStatus::Complete ||
        range_int{parser.header_end}.value() != old_header_end.value() || request.chunked ||
        request.transfer_encoding != RequestTransferEncoding::None || !request.has_content_length ||
        request.content_length_count != 1)
        return false;
    const auto kAvailableBody = old_total - old_header_end;
    if (request.content_length < 0 || request.content_length > kAvailableBody) return false;
    if (expected_body_len >= 0 && expected_body_len != request.content_length) return false;
    ParserSize old_body_len;
    if (!old_body_len.try_set(request.content_length)) return false;
    range_int<0, kMaxForwardBodyOverride + 1> body_len;
    if (!body_len.try_set(body.len.value())) return false;
    i64 line_start = 0, line_end = 0;
    if (!request_body_override_detail::content_length_line(
            data, old_header_end, &line_start, &line_end))
        return false;
    ParserSize start, end;
    if (!start.try_set(line_start) || !end.try_set(line_end)) return false;
    char digits[kFormatIntegerBufferSize];
    const Str formatted = format_integer(body_len.value(), digits);
    range_int<1, 21> digit_count;
    if (!digit_count.try_set(formatted.len.value())) return false;
    const auto kNewLineLen = range_constant<18>() + digit_count;
    const auto kAfterLine = end + range_constant<2>();
    const auto kHeaderDelta = kNewLineLen - (kAfterLine - start);
    const auto kTailLen = old_total - old_header_end - old_body_len;
    const auto kNewHeaderEnd = old_header_end + kHeaderDelta;
    const auto kNewTotal = kNewHeaderEnd + body_len + kTailLen;
    const auto kIntermediateTotal = old_total + kHeaderDelta.max(range_constant<0>());
    if (kTailLen < 0 || kNewHeaderEnd < 0 || kNewHeaderEnd > UINT32_MAX || kNewTotal < 0 ||
        kNewTotal > capacity || kIntermediateTotal > capacity)
        return false;
    const auto kShiftedLen = old_total - kAfterLine;
    const auto kTailDestination = kNewHeaderEnd + body_len;
    if (kShiftedLen < 0) return false;
    if (kHeaderDelta != 0)
        __builtin_memmove(data + (start + kNewLineLen).value(),
                          data + kAfterLine.value(),
                          kShiftedLen.max(range_constant<0>()).to_u64());
    __builtin_memcpy(data + start.value(), "Content-Length: ", 16);
    __builtin_memcpy(
        data + (start + range_constant<16>()).value(), formatted.ptr, digit_count.to_u64());
    data[(start + range_constant<16>() + digit_count).index()] = '\r';
    data[(start + range_constant<17>() + digit_count).index()] = '\n';
    if (kTailLen != 0)
        __builtin_memmove(data + kTailDestination.value(),
                          data + (kNewHeaderEnd + old_body_len).value(),
                          kTailLen.max(range_constant<0>()).to_u64());
    if (body_len != 0) __builtin_memcpy(data + kNewHeaderEnd.value(), body.ptr, body_len.to_u64());
    *total = kNewTotal.value();
    *header_end = kNewHeaderEnd.value();
    return true;
}
}  // namespace rut
